package action

// Application control (0.269, §272): windows.applocker.apply@1 and
// windows.applocker.enforce@1, sec.application-control.
//
// The portal composes an AppLocker policy from closed rule rows
// (apps/api/src/actions/applocker-policy.ts). The signed plan names those
// rows, the collections, and the SHA-256 and length of the XML composed from
// them; the approval signer recomposes it and refuses a plan whose hash is
// not that composition. The XML itself is delivered beside the envelope,
// through the same courier as a script's content (Options.ScriptContent), and
// this file decides whether it may be applied:
//
//  1. It must hash to the signed policySha256 and be policyBytes long
//     (policy_mismatch).
//  2. It must pass a strict allowlist (policy_invalid): no DOCTYPE, comment,
//     CDATA or processing instruction, no namespace, exactly the elements and
//     attributes AppLocker's rule XML uses for the three rule kinds, and
//     nothing else. Every rule's Id is the GUID the portal derives from what
//     it matches (ruleID), its Description is "Managed by Rem0te", and each
//     collection holds exactly its standard default rules (DefaultALRules:
//     administrators run anything, everyone runs Windows and Program Files)
//     plus the plan's rows for it, matched one for one by content. So the
//     lock-out guard is always there, and no rule the approvers did not see
//     can be.
//  3. apply: every collection AuditOnly. enforce: Enabled exactly for the
//     plan's `enforce`, AuditOnly for the rest, and only on top of the
//     audited policy Rem0te applied here: the device must hold its own
//     record of that policy (auditedSha256), the local policy must still be
//     it, and the plan's rules must be the same rules (only modes differ)
//     (not_audited).
//
// Before anything is written it refuses where another manager is in charge
// (Rem0te never fights one): an MDM (the AppLocker CSP) holds a policy
// (mdm_managed); a domain Group Policy carries AppLocker, or the effective
// policy is not the local one (gpo_managed); the local policy has rules Rem0te
// did not write (set_elsewhere) or that changed since it wrote them
// (changed_elsewhere). A policy or service it cannot read is not_executed:
// unknown is never free.
//
// It writes the local policy (Set-AppLockerPolicy, through AppLockerHost),
// sets the Application Identity service to start automatically and starts it
// (through Options.Services), and reads both the local and the effective
// policy back. "succeeded" only when both are exactly the policy applied (by
// a canonical form: Windows rewrites the XML) and AppIDSvc is running and
// automatic. A policy Windows refuses puts the previous local policy back.
// What Rem0te applied is kept in actions/applocker.json in the agent's
// SYSTEM-only state folder; that record is how it tells its own policy from
// anyone else's.
//
// This package runs no process and touches no registry: AppLockerHost does,
// on Windows (applocker_windows.go). None of it has run on a real Windows
// computer.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// The catalog ids.
const (
	AppLockerApplyAction   = "windows.applocker.apply"
	AppLockerEnforceAction = "windows.applocker.enforce"
)

// AppIDService is the Application Identity service AppLocker needs.
const AppIDService = "AppIDSvc"

// ALCollections: AppLocker's rule collections, in the order Rem0te writes them.
var ALCollections = []string{"Exe", "Msi", "Script", "Dll", "Appx"}

// ALPrincipals: who a rule applies to, a closed list of well-known SIDs.
var ALPrincipals = map[string]string{"everyone": "S-1-1-0", "administrators": "S-1-5-32-544"}

const (
	ALMaxRules       = 60
	ALMaxPolicyBytes = 65536
	ALDescription    = "Managed by Rem0te"
	ALNamePrefix     = "Rem0te: "
	ALDefaultPrefix  = "Rem0te default: "
	ALPathInstaller  = `%WINDIR%\Installer\*`
)

// The closed vocabulary: the same expressions, character for character, as
// applocker-policy.ts (§272 checks they agree).
var (
	ALNameRE      = regexp.MustCompile(`^[A-Za-z0-9 ._()+,-]{1,80}$`)
	ALPublisherRE = regexp.MustCompile(`^(?:CN|O|OU|L|S|C)=[\p{L}\p{N} .'()_+&®™©-]{1,64}(?:, (?:CN|O|OU|L|S|C)=[\p{L}\p{N} .'()_+&®™©-]{1,64}){0,7}$`)
	ALProductRE   = regexp.MustCompile(`^(?:\*|[\p{L}\p{N} .'()_+®™©-]{1,128})$`)
	ALVersionRE   = regexp.MustCompile(`^(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){3}$`)
	ALHashRE      = regexp.MustCompile(`^0x[0-9A-F]{64}$`)
	ALFileNameRE  = regexp.MustCompile(`^[\p{L}\p{N} .'()_+-]{1,128}$`)
	ALPFFolderRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._()+-]{0,63}$`)
	alPFPathRE    = regexp.MustCompile(`^%PROGRAMFILES%\\([^\\*]+)\\\*$`)
	alGUIDRE      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	alHex64RE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	alLengthRE    = regexp.MustCompile(`^(?:0|[1-9][0-9]{0,15})$`)
)

// ALPathsFixed: the locations an allow-by-path rule may name in any collection.
var ALPathsFixed = []string{`%WINDIR%\*`, `%PROGRAMFILES%\*`}

// ALPathAllowed is applocker-policy.ts pathAllowed: the Windows folder,
// Program Files, a folder directly under Program Files, and (Windows
// Installer files only) the Installer folder. Never a user profile, temp,
// removable or network location.
func ALPathAllowed(path, collection string) bool {
	for _, p := range ALPathsFixed {
		if path == p {
			return true
		}
	}
	if path == ALPathInstaller {
		return collection == "Msi"
	}
	m := alPFPathRE.FindStringSubmatch(path)
	if m == nil {
		return false
	}
	f := m[1]
	return ALPFFolderRE.MatchString(f) && strings.Trim(f, ".") != ""
}

func alVersionValid(v string) bool {
	if !ALVersionRE.MatchString(v) {
		return false
	}
	for _, p := range strings.Split(v, ".") {
		if n, _ := strconv.Atoi(p); n > 65535 {
			return false
		}
	}
	return true
}

func alVersionCompare(a, b string) int {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 4; i++ {
		p, _ := strconv.Atoi(x[i])
		q, _ := strconv.Atoi(y[i])
		if p != q {
			if p < q {
				return -1
			}
			return 1
		}
	}
	return 0
}

func alCollectionIndex(c string) int {
	for i, x := range ALCollections {
		if x == c {
			return i
		}
	}
	return -1
}

// ALRule is one rule: a plan's row, a default rule, or one read from XML.
// Name is the row's own name (without Rem0te's prefix); it is not part of
// what the rule matches.
type ALRule struct {
	Kind, Collection, Action, Principal, Name string
	Publisher, Product, Binary                string
	VersionLow, VersionHigh                   string
	Path                                      string
	Hash, FileName                            string
	FileLength                                int64
}

// content is applocker-policy.ts ruleContent: what the rule matches.
func (r ALRule) content() [][2]any {
	base := [][2]any{{"action", r.Action}, {"collection", r.Collection}, {"kind", r.Kind}, {"principal", r.Principal}}
	switch r.Kind {
	case "publisher":
		base = append(base, [2]any{"binary", r.Binary}, [2]any{"product", r.Product}, [2]any{"publisher", r.Publisher}, [2]any{"versionHigh", r.VersionHigh}, [2]any{"versionLow", r.VersionLow})
	case "path":
		base = append(base, [2]any{"path", r.Path})
	default:
		base = append(base, [2]any{"fileLength", r.FileLength}, [2]any{"fileName", r.FileName}, [2]any{"hash", r.Hash})
	}
	sort.Slice(base, func(i, j int) bool { return base[i][0].(string) < base[j][0].(string) })
	return base
}

// stable is applocker-policy.ts stable(): JSON of the sorted [key, value] pairs.
func (r ALRule) stable() string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	pairs := make([][]any, 0, 9)
	for _, kv := range r.content() {
		pairs = append(pairs, []any{kv[0], kv[1]})
	}
	_ = enc.Encode(pairs)
	return strings.TrimSuffix(b.String(), "\n")
}

// ruleID is applocker-policy.ts ruleId: a GUID derived from what the rule matches.
func ruleID(r ALRule, isDefault bool) string {
	kind := "row"
	if isDefault {
		kind = "default"
	}
	sum := sha256.Sum256([]byte("rem0te-applocker-rule/1\n" + kind + "\n" + r.stable()))
	h := hex.EncodeToString(sum[:])
	n, _ := strconv.ParseUint(h[16:17], 16, 8)
	variant := strconv.FormatUint((n&0x3)|0x8, 16)
	return h[0:8] + "-" + h[8:12] + "-5" + h[13:16] + "-" + variant + h[17:20] + "-" + h[20:32]
}

// DefaultALRules: Microsoft's standard default rules per collection, the
// same list as applocker-policy.ts DEFAULT_RULES. A policy without them is
// refused: they are what keeps administrators and Windows itself running.
var DefaultALRules = map[string][]ALRule{
	"Exe": {
		alPathDef("Exe", "everyone", `%PROGRAMFILES%\*`, "Program Files"),
		alPathDef("Exe", "everyone", `%WINDIR%\*`, "Windows folder"),
		alPathDef("Exe", "administrators", "*", "administrators run anything"),
	},
	"Msi": {
		alSignedDef("Msi", "signed Windows Installer files"),
		alPathDef("Msi", "everyone", ALPathInstaller, "Windows Installer folder"),
		alPathDef("Msi", "administrators", "*.*", "administrators run anything"),
	},
	"Script": {
		alPathDef("Script", "everyone", `%PROGRAMFILES%\*`, "Program Files"),
		alPathDef("Script", "everyone", `%WINDIR%\*`, "Windows folder"),
		alPathDef("Script", "administrators", "*", "administrators run anything"),
	},
	"Dll": {
		alPathDef("Dll", "everyone", `%PROGRAMFILES%\*`, "Program Files"),
		alPathDef("Dll", "everyone", `%WINDIR%\*`, "Windows folder"),
		alPathDef("Dll", "administrators", "*", "administrators run anything"),
	},
	"Appx": {alSignedDef("Appx", "signed packaged apps")},
}

func alPathDef(c, principal, path, name string) ALRule {
	return ALRule{Kind: "path", Collection: c, Action: "Allow", Principal: principal, Name: name, Path: path}
}
func alSignedDef(c, name string) ALRule {
	return ALRule{Kind: "publisher", Collection: c, Action: "Allow", Principal: "everyone", Name: name, Publisher: "*", Product: "*", Binary: "*", VersionLow: "0.0.0.0", VersionHigh: "*"}
}

// ── Parameters ──────────────────────────────────────────────────────────────

// ALParams is a parsed plan.
type ALParams struct {
	Enforce       bool // which action
	Collections   []string
	Rules         []ALRule
	EnforceList   []string
	AuditedSHA256 string
	PolicySHA256  string
	PolicyBytes   int
}

func alInt(v any, lo, hi float64) (int64, bool) {
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || f < lo || f > hi {
		return 0, false
	}
	return int64(f), true
}

func alCollectionList(v any, within []string, min int) ([]string, bool) {
	raw, ok := v.([]any)
	if !ok || len(raw) < min || len(raw) > len(ALCollections) {
		return nil, false
	}
	idx := func(c string) int {
		for i, x := range within {
			if x == c {
				return i
			}
		}
		return -1
	}
	last := -1
	var out []string
	for _, x := range raw {
		s, ok := x.(string)
		i := idx(s)
		if !ok || i < 0 || i <= last {
			return nil, false
		}
		last = i
		out = append(out, s)
	}
	return out, true
}

// ParseALRow checks one row exactly as applocker-policy.ts RuleRow does.
func ParseALRow(m map[string]any) (ALRule, error) {
	var r ALRule
	kind, _ := strField(m, "kind")
	switch kind {
	case "publisher":
		if !exactKeys(m, "kind", "collection", "action", "principal", "name", "publisher", "product", "binary", "versionLow", "versionHigh") {
			return r, paramErr("a publisher rule is exactly kind, collection, action, principal, name, publisher, product, binary, versionLow and versionHigh")
		}
	case "path":
		if !exactKeys(m, "kind", "collection", "action", "principal", "name", "path") {
			return r, paramErr("a path rule is exactly kind, collection, action, principal, name and path")
		}
	case "hash":
		if !exactKeys(m, "kind", "collection", "action", "principal", "name", "hash", "fileName", "fileLength") {
			return r, paramErr("a hash rule is exactly kind, collection, action, principal, name, hash, fileName and fileLength")
		}
	default:
		return r, paramErr("a rule's kind is publisher, path or hash")
	}
	r.Kind = kind
	var ok1, ok2, ok3, ok4 bool
	r.Collection, ok1 = strField(m, "collection")
	r.Action, ok2 = strField(m, "action")
	r.Principal, ok3 = strField(m, "principal")
	r.Name, ok4 = strField(m, "name")
	if !ok1 || !ok2 || !ok3 || !ok4 || alCollectionIndex(r.Collection) < 0 || (r.Action != "Allow" && r.Action != "Deny") || ALPrincipals[r.Principal] == "" || !ALNameRE.MatchString(r.Name) {
		return r, paramErr("a rule's collection, action, principal or name is outside the closed list")
	}
	return r, alCheckRow(&r, m)
}

func alCheckRow(r *ALRule, m map[string]any) error {
	switch r.Kind {
	case "publisher":
		var ok [5]bool
		r.Publisher, ok[0] = strField(m, "publisher")
		r.Product, ok[1] = strField(m, "product")
		r.Binary, ok[2] = strField(m, "binary")
		r.VersionLow, ok[3] = strField(m, "versionLow")
		r.VersionHigh, ok[4] = strField(m, "versionHigh")
		for _, b := range ok {
			if !b {
				return paramErr("a publisher rule's fields are strings")
			}
		}
	case "path":
		var ok bool
		if r.Path, ok = strField(m, "path"); !ok {
			return paramErr("path is a string")
		}
	case "hash":
		var ok1, ok2, ok3 bool
		r.Hash, ok1 = strField(m, "hash")
		r.FileName, ok2 = strField(m, "fileName")
		r.FileLength, ok3 = alInt(m["fileLength"], 0, 9007199254740991)
		if !ok1 || !ok2 || !ok3 {
			return paramErr("a hash rule's hash and fileName are strings and fileLength a whole number")
		}
	}
	return alRowValues(*r)
}

// alRowValues: a row's values against the closed vocabulary (never a default's * values).
func alRowValues(r ALRule) error {
	switch r.Kind {
	case "publisher":
		if utf8.RuneCountInString(r.Publisher) > 256 || !ALPublisherRE.MatchString(r.Publisher) || !ALProductRE.MatchString(r.Product) || !ALProductRE.MatchString(r.Binary) {
			return paramErr("the publisher, product or binary name is outside the closed vocabulary")
		}
		if !alVersionValid(r.VersionLow) || (r.VersionHigh != "*" && !alVersionValid(r.VersionHigh)) {
			return paramErr("versions are four-part versions (the highest may be *)")
		}
		if r.VersionHigh != "*" && alVersionCompare(r.VersionLow, r.VersionHigh) > 0 {
			return paramErr("the lowest version is above the highest")
		}
		if r.Binary != "*" && r.Product == "*" {
			return paramErr("a binary name needs a product name")
		}
	case "path":
		if utf8.RuneCountInString(r.Path) > 100 || r.Action != "Allow" || !ALPathAllowed(r.Path, r.Collection) {
			return paramErr("a path rule only allows, and only one of the safe locations")
		}
	case "hash":
		if !ALHashRE.MatchString(r.Hash) || !ALFileNameRE.MatchString(r.FileName) || r.FileLength < 0 || r.FileLength > 9007199254740991 {
			return paramErr("the hash, file name or length is outside the closed vocabulary")
		}
	default:
		return paramErr("a rule's kind is publisher, path or hash")
	}
	return nil
}

// ParseALParams parses an apply (enforce false) or enforce plan's parameters.
func ParseALParams(p map[string]any, enforce bool) (ALParams, error) {
	out := ALParams{Enforce: enforce}
	if enforce {
		if !exactKeys(p, "collections", "rules", "enforce", "auditedSha256", "policySha256", "policyBytes") {
			return out, paramErr("params must be exactly collections, rules, enforce, auditedSha256, policySha256 and policyBytes")
		}
	} else if !exactKeys(p, "collections", "rules", "policySha256", "policyBytes") {
		return out, paramErr("params must be exactly collections, rules, policySha256 and policyBytes")
	}
	var ok bool
	if out.Collections, ok = alCollectionList(p["collections"], ALCollections, 1); !ok {
		return out, paramErr("collections are one to five of Exe, Msi, Script, Dll, Appx, each once, in that order")
	}
	if out.PolicySHA256, ok = strField(p, "policySha256"); !ok || !alHex64RE.MatchString(out.PolicySHA256) {
		return out, paramErr("policySha256 is 64 lower-case hex")
	}
	n, ok := alInt(p["policyBytes"], 1, ALMaxPolicyBytes)
	if !ok {
		return out, paramErr("policyBytes is 1 to 65536")
	}
	out.PolicyBytes = int(n)
	if enforce {
		if out.EnforceList, ok = alCollectionList(p["enforce"], out.Collections, 1); !ok {
			return out, paramErr("enforce names collections of this policy, each once, in its order")
		}
		if out.AuditedSHA256, ok = strField(p, "auditedSha256"); !ok || !alHex64RE.MatchString(out.AuditedSHA256) {
			return out, paramErr("auditedSha256 is 64 lower-case hex")
		}
	}
	raw, ok := p["rules"].([]any)
	if !ok || len(raw) > ALMaxRules {
		return out, paramErr("rules is a list of at most 60 rules")
	}
	seen := map[string]bool{}
	for _, c := range out.Collections {
		for _, d := range DefaultALRules[c] {
			seen[d.stable()] = true
		}
	}
	for _, x := range raw {
		m, ok := x.(map[string]any)
		if !ok {
			return out, paramErr("a rule is an object")
		}
		r, err := ParseALRow(m)
		if err != nil {
			return out, err
		}
		in := false
		for _, c := range out.Collections {
			in = in || c == r.Collection
		}
		if !in {
			return out, paramErr("a rule names the " + r.Collection + " collection, which the policy does not include")
		}
		if seen[r.stable()] {
			return out, paramErr("a rule repeats another rule or a default rule")
		}
		seen[r.stable()] = true
		out.Rules = append(out.Rules, r)
	}
	return out, nil
}

func alApplyParamsOK(p map[string]any) bool {
	_, err := ParseALParams(p, false)
	return err == nil
}
func alEnforceParamsOK(p map[string]any) bool {
	_, err := ParseALParams(p, true)
	return err == nil
}

// ── XML ─────────────────────────────────────────────────────────────────────

type xnode struct {
	name     string
	attrs    map[string]string
	order    []string
	children []*xnode
}

// parseXMLTree reads the XML into a tree. strict: no declaration, no
// namespaces, no duplicate attribute (the caller has refused "<!" and "<?").
func parseXMLTree(b []byte, strict bool) (*xnode, error) {
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = true
	var stack []*xnode
	var root *xnode
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Space != "" {
				return nil, errors.New("a namespace is not allowed")
			}
			n := &xnode{name: t.Name.Local, attrs: map[string]string{}}
			for _, a := range t.Attr {
				if a.Name.Space != "" || a.Name.Local == "xmlns" {
					if strict {
						return nil, errors.New("a namespace is not allowed")
					}
					continue
				}
				if _, dup := n.attrs[a.Name.Local]; dup {
					return nil, errors.New("an attribute appears twice")
				}
				n.attrs[a.Name.Local] = a.Value
				n.order = append(n.order, a.Name.Local)
			}
			if len(stack) == 0 {
				if root != nil {
					return nil, errors.New("more than one root element")
				}
				root = n
			} else {
				p := stack[len(stack)-1]
				p.children = append(p.children, n)
			}
			stack = append(stack, n)
			if len(stack) > 16 {
				return nil, errors.New("nested too deep")
			}
		case xml.EndElement:
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(bytes.TrimSpace(t)) > 0 {
				return nil, errors.New("text outside an attribute is not allowed")
			}
		case xml.ProcInst:
			if strict || t.Target != "xml" || root != nil {
				return nil, errors.New("a processing instruction is not allowed")
			}
		case xml.Comment:
			if strict {
				return nil, errors.New("a comment is not allowed")
			}
		case xml.Directive:
			return nil, errors.New("a directive is not allowed")
		}
	}
	if root == nil {
		return nil, errors.New("no element")
	}
	return root, nil
}

func (n *xnode) exactAttrs(keys ...string) bool {
	if len(n.attrs) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := n.attrs[k]; !ok {
			return false
		}
	}
	return true
}

// xmlRule is one rule element as read.
type xmlRule struct {
	ID, Name, Description, SID string
	Rule                       ALRule
	Other                      []string // lenient only: what the strict check would refuse
}

type xmlCollection struct {
	Type, Mode string
	Rules      []xmlRule
}

var ruleElems = map[string]string{"FilePathRule": "path", "FilePublisherRule": "publisher", "FileHashRule": "hash"}

func sidPrincipal(sid string) string {
	for k, v := range ALPrincipals {
		if v == sid {
			return k
		}
	}
	return ""
}

// readRule reads one rule element. strict refuses anything outside the
// allowlist; lenient keeps it in Other (so it can never compare equal).
func readRule(n *xnode, collection string, strict bool) (xmlRule, error) {
	var x xmlRule
	bad := func(why string) (xmlRule, error) {
		if strict {
			return x, errors.New(why)
		}
		x.Other = append(x.Other, why)
		return x, nil
	}
	kind := ruleElems[n.name]
	x.ID, x.Name, x.Description, x.SID = n.attrs["Id"], n.attrs["Name"], n.attrs["Description"], n.attrs["UserOrGroupSid"]
	x.Rule = ALRule{Kind: kind, Collection: collection, Action: n.attrs["Action"], Principal: sidPrincipal(x.SID)}
	if strict && !n.exactAttrs("Id", "Name", "Description", "UserOrGroupSid", "Action") {
		return bad(n.name + " has attributes outside Id, Name, Description, UserOrGroupSid and Action")
	}
	var conds *xnode
	for _, c := range n.children {
		switch {
		case c.name == "Conditions" && conds == nil:
			conds = c
		case c.name == "Exceptions" && !strict && len(c.children) == 0:
			// an empty Exceptions is what Windows writes for none
		default:
			if _, err := bad(n.name + " contains " + c.name); err != nil {
				return x, err
			}
		}
	}
	if conds == nil || len(conds.children) != 1 || len(conds.attrs) != 0 {
		return bad(n.name + " must hold exactly one condition")
	}
	c := conds.children[0]
	switch kind {
	case "path":
		if c.name != "FilePathCondition" || !c.exactAttrs("Path") || len(c.children) != 0 {
			return bad("a FilePathRule holds one FilePathCondition with a Path")
		}
		x.Rule.Path = c.attrs["Path"]
	case "publisher":
		if c.name != "FilePublisherCondition" || !c.exactAttrs("PublisherName", "ProductName", "BinaryName") || len(c.children) != 1 {
			return bad("a FilePublisherRule holds one FilePublisherCondition with a BinaryVersionRange")
		}
		v := c.children[0]
		if v.name != "BinaryVersionRange" || !v.exactAttrs("LowSection", "HighSection") || len(v.children) != 0 {
			return bad("a FilePublisherCondition holds one BinaryVersionRange")
		}
		x.Rule.Publisher, x.Rule.Product, x.Rule.Binary = c.attrs["PublisherName"], c.attrs["ProductName"], c.attrs["BinaryName"]
		x.Rule.VersionLow, x.Rule.VersionHigh = v.attrs["LowSection"], v.attrs["HighSection"]
	case "hash":
		if c.name != "FileHashCondition" || len(c.attrs) != 0 || len(c.children) != 1 {
			return bad("a FileHashRule holds one FileHashCondition with one FileHash")
		}
		h := c.children[0]
		if h.name != "FileHash" || !h.exactAttrs("Type", "Data", "SourceFileName", "SourceFileLength") || h.attrs["Type"] != "SHA256" || len(h.children) != 0 {
			return bad("a FileHashCondition holds one SHA256 FileHash")
		}
		x.Rule.Hash, x.Rule.FileName = h.attrs["Data"], h.attrs["SourceFileName"]
		if !alLengthRE.MatchString(h.attrs["SourceFileLength"]) {
			return bad("SourceFileLength is not a whole number")
		}
		x.Rule.FileLength, _ = strconv.ParseInt(h.attrs["SourceFileLength"], 10, 64)
	}
	return x, nil
}

// readPolicy reads an AppLocker policy document into its collections.
// strict: the plan's policy, every element and attribute on the allowlist.
// lenient: what Windows reads back, which may carry a declaration,
// RuleCollectionExtensions and empty NotConfigured collections (dropped).
func readPolicy(b []byte, strict bool) ([]xmlCollection, error) {
	root, err := parseXMLTree(b, strict)
	if err != nil {
		return nil, err
	}
	if root.name != "AppLockerPolicy" || root.attrs["Version"] != "1" || (strict && !root.exactAttrs("Version")) {
		return nil, errors.New("the root is not AppLockerPolicy Version 1")
	}
	var out []xmlCollection
	seen := map[string]bool{}
	for _, c := range root.children {
		if c.name != "RuleCollection" || (strict && !c.exactAttrs("Type", "EnforcementMode")) {
			return nil, errors.New("only RuleCollection elements, each with Type and EnforcementMode, are allowed")
		}
		col := xmlCollection{Type: c.attrs["Type"], Mode: c.attrs["EnforcementMode"]}
		if seen[col.Type] {
			return nil, errors.New("a rule collection appears twice")
		}
		seen[col.Type] = true
		if strict && (alCollectionIndex(col.Type) < 0 || (col.Mode != "AuditOnly" && col.Mode != "Enabled")) {
			return nil, errors.New("a rule collection's type or mode is outside the closed list")
		}
		for _, r := range c.children {
			if r.name == "RuleCollectionExtensions" && !strict {
				continue
			}
			if ruleElems[r.name] == "" {
				if strict {
					return nil, errors.New("element " + r.name + " is not allowed in a rule collection")
				}
				col.Rules = append(col.Rules, xmlRule{Other: []string{"element " + r.name}})
				continue
			}
			x, err := readRule(r, col.Type, strict)
			if err != nil {
				return nil, err
			}
			col.Rules = append(col.Rules, x)
		}
		if !strict && len(col.Rules) == 0 && col.Mode == "NotConfigured" {
			continue
		}
		out = append(out, col)
	}
	return out, nil
}

// ALPolicyProblem is the strict check of the plan's policy against its
// parameters: nil when it may be applied.
func ALPolicyProblem(content []byte, ap ALParams) error {
	if len(content) == 0 || len(content) > ALMaxPolicyBytes {
		return errors.New("the policy is empty or over 65536 bytes")
	}
	if !utf8.Valid(content) || bytes.HasPrefix(content, []byte("\xef\xbb\xbf")) {
		return errors.New("the policy is not UTF-8 without a byte order mark")
	}
	if bytes.Contains(content, []byte("<!")) || bytes.Contains(content, []byte("<?")) {
		return errors.New("a DOCTYPE, comment, CDATA section or processing instruction is not allowed")
	}
	cols, err := readPolicy(content, true)
	if err != nil {
		return err
	}
	if len(cols) != len(ap.Collections) {
		return errors.New("the policy's collections are not the plan's")
	}
	ids := map[string]bool{}
	for i, c := range cols {
		if c.Type != ap.Collections[i] {
			return errors.New("the policy's collections are not the plan's, in order")
		}
		want := "AuditOnly"
		for _, e := range ap.EnforceList {
			if e == c.Type {
				want = "Enabled"
			}
		}
		if c.Mode != want {
			return fmt.Errorf("%s is %s, the plan says %s", c.Type, c.Mode, want)
		}
		// What this collection must hold, exactly: its defaults and the plan's rows for it.
		type expect struct {
			r         ALRule
			isDefault bool
			used      bool
		}
		var exp []*expect
		for _, d := range DefaultALRules[c.Type] {
			exp = append(exp, &expect{r: d, isDefault: true})
		}
		for _, r := range ap.Rules {
			if r.Collection == c.Type {
				exp = append(exp, &expect{r: r})
			}
		}
		if len(c.Rules) != len(exp) {
			return fmt.Errorf("%s holds %d rules; its default rules and the plan's rows are %d", c.Type, len(c.Rules), len(exp))
		}
		for _, x := range c.Rules {
			if !alGUIDRE.MatchString(x.ID) || ids[x.ID] {
				return errors.New("a rule's Id is not a unique lower-case GUID")
			}
			ids[x.ID] = true
			if x.Description != ALDescription || x.Rule.Principal == "" || (x.Rule.Action != "Allow" && x.Rule.Action != "Deny") {
				return errors.New("a rule's Description, UserOrGroupSid or Action is outside the closed list")
			}
			var match *expect
			for _, e := range exp {
				if !e.used && e.r.stable() == x.Rule.stable() {
					match = e
					break
				}
			}
			if match == nil {
				return fmt.Errorf("%s holds a rule that is neither a default rule nor one of the plan's rows", c.Type)
			}
			match.used = true
			prefix := ALNamePrefix
			if match.isDefault {
				prefix = ALDefaultPrefix
			} else if err := alRowValues(x.Rule); err != nil {
				return err
			}
			if x.Name != prefix+match.r.Name {
				return errors.New("a rule's Name is not the one the plan gives it")
			}
			if x.ID != ruleID(match.r, match.isDefault) {
				return errors.New("a rule's Id is not the one derived from what it matches")
			}
		}
	}
	return nil
}

// ── The canonical form ──────────────────────────────────────────────────────

// alCanon is a policy as Rem0te compares it: Windows rewrites the XML it is
// given (attribute order, declaration, empty collections), so read-back is
// compared by this form, never by bytes.
type alCanon struct {
	Collections []alCanonCollection `json:"collections"`
}
type alCanonCollection struct {
	Type  string        `json:"type"`
	Mode  string        `json:"mode"`
	Rules []alCanonRule `json:"rules"`
}
type alCanonRule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	SID         string   `json:"sid"`
	Content     string   `json:"content"`
	Other       []string `json:"other,omitempty"`
}

// alPolicy is a read policy: its canonical digests and counts.
type alPolicy struct {
	Digest      string // the canonical form
	Stripped    string // the same with every mode removed
	Rules       int
	Rem0teRules int
	Modes       string // "Exe=AuditOnly,Msi=AuditOnly"
}

func canonicalPolicy(b []byte, strict bool) (alPolicy, error) {
	var out alPolicy
	if len(bytes.TrimSpace(b)) == 0 {
		return out, errors.New("the policy read was empty")
	}
	cols, err := readPolicy(bytes.TrimPrefix(b, []byte("\xef\xbb\xbf")), strict)
	if err != nil {
		return out, err
	}
	c := alCanon{}
	var modes []string
	for _, col := range cols {
		cc := alCanonCollection{Type: col.Type, Mode: col.Mode, Rules: []alCanonRule{}}
		for _, r := range col.Rules {
			id := strings.ToLower(strings.Trim(r.ID, "{}"))
			cc.Rules = append(cc.Rules, alCanonRule{ID: id, Name: r.Name, Description: r.Description, SID: r.SID, Content: r.Rule.stable() + "|" + r.Rule.Action, Other: r.Other})
			out.Rules++
			if r.Description == ALDescription {
				out.Rem0teRules++
			}
		}
		sort.Slice(cc.Rules, func(i, j int) bool { return cc.Rules[i].ID+cc.Rules[i].Content < cc.Rules[j].ID+cc.Rules[j].Content })
		c.Collections = append(c.Collections, cc)
		modes = append(modes, col.Type+"="+col.Mode)
	}
	sort.Slice(c.Collections, func(i, j int) bool { return c.Collections[i].Type < c.Collections[j].Type })
	sort.Strings(modes)
	out.Modes = strings.Join(modes, ",")
	digest := func(v alCanon) string {
		b, _ := json.Marshal(v)
		s := sha256.Sum256(b)
		return hex.EncodeToString(s[:])
	}
	out.Digest = digest(c)
	for i := range c.Collections {
		c.Collections[i].Mode = ""
	}
	out.Stripped = digest(c)
	return out, nil
}

// emptyALPolicy is what an empty local policy is written as.
const emptyALPolicy = `<AppLockerPolicy Version="1" />`

// ── The host ────────────────────────────────────────────────────────────────

// AppLockerHost is what this action reads and writes on Windows. Tests and
// the simulator fake it. The Application Identity service goes through
// Options.Services.
type AppLockerHost interface {
	// MDMPolicy: whether an MDM (the AppLocker CSP) holds an AppLocker policy
	// here, and a short description of what was found.
	MDMPolicy() (present bool, detail string, err error)
	// DomainGPOs names the domain Group Policy objects (an LDAP path, not
	// the local GPO, which is where Rem0te's own policy lives) that carry
	// the AppLocker extension on this computer.
	DomainGPOs() ([]string, error)
	// LocalPolicy and EffectivePolicy: Get-AppLockerPolicy -Local / -Effective -Xml.
	LocalPolicy() ([]byte, error)
	EffectivePolicy() ([]byte, error)
	// SetLocalPolicy replaces the local policy with the file at xmlPath
	// (Set-AppLockerPolicy -XmlPolicy, no -Merge). xmlPath is always a file
	// this action wrote in its own state folder.
	SetLocalPolicy(xmlPath string) error
}

// ── Rem0te's own record ─────────────────────────────────────────────────────

type alRecord struct {
	Action        string `json:"action"`
	PolicySHA256  string `json:"policySha256"`
	AuditedSHA256 string `json:"auditedSha256"`
	Canonical     string `json:"canonical"`
	Stripped      string `json:"stripped"`
	Modes         string `json:"modes"`
	XML           string `json:"xml"`
	JobID         string `json:"jobId"`
	At            string `json:"at"`
}

func alRecordPath(o Options) string { return filepath.Join(o.StateDir, "actions", "applocker.json") }
func alDir(o Options) string        { return filepath.Join(o.StateDir, "actions", "applocker") }

// loadALRecord: nil when there is none or it is unusable, so every policy
// found is treated as someone else's (the refusing side).
func loadALRecord(o Options) *alRecord {
	b, err := os.ReadFile(alRecordPath(o))
	if err != nil || len(b) > 256<<10 {
		return nil
	}
	var r alRecord
	if json.Unmarshal(b, &r) != nil || !alHex64RE.MatchString(r.PolicySHA256) || !alHex64RE.MatchString(r.AuditedSHA256) || !alHex64RE.MatchString(r.Canonical) || !alHex64RE.MatchString(r.Stripped) {
		return nil
	}
	return &r
}

// ── Deciding ────────────────────────────────────────────────────────────────

func alAction(enforce bool) string {
	if enforce {
		return AppLockerEnforceAction
	}
	return AppLockerApplyAction
}

// alPlan is a plan's checked policy.
type alPlan struct {
	params ALParams
	xml    []byte
	policy alPolicy
}

// checkALContent: the delivered policy against the signed hash and the strict allowlist.
func checkALContent(ap ALParams, content []byte) (*alPlan, *Result) {
	sum := sha256.Sum256(content)
	if content == nil || hex.EncodeToString(sum[:]) != ap.PolicySHA256 || len(content) != ap.PolicyBytes {
		return nil, &Result{Outcome: "refused", Reason: "policy_mismatch",
			Detail: "the policy delivered with the plan is not the one the approvers signed (its SHA-256 or length differs); nothing was applied"}
	}
	if err := ALPolicyProblem(content, ap); err != nil {
		return nil, &Result{Outcome: "refused", Reason: "policy_invalid", Detail: "the policy failed this computer's strict check: " + trim(err.Error()) + "; nothing was applied"}
	}
	pol, err := canonicalPolicy(content, true)
	if err != nil {
		return nil, &Result{Outcome: "refused", Reason: "policy_invalid", Detail: "the policy failed this computer's strict check: " + trim(err.Error()) + "; nothing was applied"}
	}
	return &alPlan{params: ap, xml: content, policy: pol}, nil
}

// alState is what was read before anything is written.
type alState struct {
	localXML []byte
	local    alPolicy
	svc      ServiceInfo
	svcFound bool
	record   *alRecord
}

func alServiceOK(s ServiceInfo) bool { return s.State == "running" && s.StartType == "automatic" }

// decideAL reads the computer and returns what it found, or the final Result
// that ends the job here. noop: the policy is already exactly in place and
// the service already running and automatic.
func decideAL(o Options, pl *alPlan, obs map[string]string) (st alState, noop bool, final *Result) {
	ap := pl.params
	obs["policySha256"] = ap.PolicySHA256
	obs["collections"] = strings.Join(ap.Collections, ",")
	obs["modes"] = pl.policy.Modes
	obs["rules"] = fmt.Sprint(pl.policy.Rules)
	if ap.Enforce {
		obs["enforce"] = strings.Join(ap.EnforceList, ",")
		obs["auditedSha256"] = ap.AuditedSHA256
	}
	ne := func(reason, detail string) (alState, bool, *Result) {
		return st, false, &Result{Outcome: "not_executed", Reason: reason, Observed: obs, Detail: detail + "; nothing was applied"}
	}
	ref := func(reason, detail string) (alState, bool, *Result) {
		return st, false, &Result{Outcome: "refused", Reason: reason, Observed: obs, Detail: detail + "; nothing was applied"}
	}
	present, detail, err := o.AppLocker.MDMPolicy()
	if err != nil {
		return ne("mdm_unreadable", "whether an MDM sets AppLocker policy here could not be read: "+trim(err.Error()))
	}
	if present {
		obs["mdm"] = clip80(detail)
		return ref("mdm_managed", "an MDM sets AppLocker policy on this computer ("+obs["mdm"]+"); change it there. Rem0te does not overwrite another manager's policy")
	}
	gpos, err := o.AppLocker.DomainGPOs()
	if err != nil {
		return ne("gpo_unreadable", "whether a domain Group Policy sets AppLocker policy here could not be read: "+trim(err.Error()))
	}
	if len(gpos) > 0 {
		sort.Strings(gpos)
		obs["gpo"] = clip80(strings.Join(gpos, ","))
		return ref("gpo_managed", "a domain Group Policy sets AppLocker policy on this computer ("+obs["gpo"]+"); change it there. Rem0te does not fight Group Policy")
	}
	if st.svc, st.svcFound, err = o.Services.Service(AppIDService); err != nil {
		return ne("service_unreadable", "the Application Identity service could not be read: "+trim(err.Error()))
	}
	if !st.svcFound {
		return ref("not_supported", "the Application Identity service (AppIDSvc) is not on this computer, so AppLocker cannot work here (an edition without AppLocker)")
	}
	obs["before.appIdSvc"], obs["before.appIdSvcStart"] = st.svc.State, st.svc.StartType
	if st.localXML, err = o.AppLocker.LocalPolicy(); err == nil {
		st.local, err = canonicalPolicy(st.localXML, false)
	}
	if err != nil {
		return ne("policy_unreadable", "the local AppLocker policy could not be read: "+trim(err.Error()))
	}
	effXML, err := o.AppLocker.EffectivePolicy()
	var eff alPolicy
	if err == nil {
		eff, err = canonicalPolicy(effXML, false)
	}
	if err != nil {
		return ne("policy_unreadable", "the effective AppLocker policy could not be read: "+trim(err.Error()))
	}
	obs["before.localRules"], obs["before.rem0teRules"], obs["before.effectiveRules"] = fmt.Sprint(st.local.Rules), fmt.Sprint(st.local.Rem0teRules), fmt.Sprint(eff.Rules)
	obs["before.modes"] = st.local.Modes
	if eff.Digest != st.local.Digest {
		return ref("gpo_managed", "the effective AppLocker policy is not the local one: a Group Policy or another manager adds to it. Change it where it is managed")
	}
	st.record = loadALRecord(o)
	if st.local.Rules > 0 {
		switch {
		case st.record == nil:
			return ref("set_elsewhere", fmt.Sprintf("the local AppLocker policy has %d rule(s) Rem0te did not write (a person, a script or another tool did); remove them at the computer or manage AppLocker there", st.local.Rules))
		case st.record.Canonical != st.local.Digest:
			return ref("changed_elsewhere", "the local AppLocker policy is not the one Rem0te last applied: something else has changed it since")
		}
	}
	if ap.Enforce {
		r := st.record
		if r == nil || r.AuditedSHA256 != ap.AuditedSHA256 || st.local.Rules == 0 || r.Stripped != pl.policy.Stripped {
			return ref("not_audited", "enforcement changes only the audit-mode policy Rem0te applied here, unchanged: this computer does not hold that audited policy, or the plan's rules are not its rules")
		}
	}
	if st.local.Digest == pl.policy.Digest && alServiceOK(st.svc) {
		return st, true, nil
	}
	return st, false, nil
}

func alPrecheck(enforce bool) func(p *Plan, o Options) *Result {
	return func(p *Plan, o Options) *Result {
		if p.Policy.Approval != "" {
			return refuse("direct_not_allowed", "application control always needs its approvers; it is never signed in direct mode")
		}
		if o.AppLocker == nil || o.Services == nil {
			return &Result{Outcome: "failed", Reason: "no_applocker", Detail: "this agent cannot manage AppLocker here"}
		}
		ap, err := ParseALParams(p.Params, enforce)
		if err != nil {
			return &Result{Outcome: "refused", Reason: "params_not_allowed", Detail: err.Error()}
		}
		pl, final := checkALContent(ap, o.ScriptContent)
		if final != nil {
			return final
		}
		if _, _, final := decideAL(o, pl, map[string]string{"action": alAction(enforce)}); final != nil {
			return final
		}
		return nil
	}
}

// ── Applying ────────────────────────────────────────────────────────────────

func writeALFile(o Options, name string, b []byte) (string, error) {
	if err := os.MkdirAll(alDir(o), 0o700); err != nil {
		return "", err
	}
	p := filepath.Join(alDir(o), name)
	return p, os.WriteFile(p, b, 0o600)
}

func alExecute(enforce bool) func(p *Plan, o Options) Result {
	return func(p *Plan, o Options) Result {
		r := started(o)
		r.Observed["action"] = alAction(enforce)
		ap, err := ParseALParams(p.Params, enforce) // verified already; checked again before use
		if err != nil || o.AppLocker == nil || o.Services == nil {
			r.Outcome, r.Reason, r.Detail = "refused", "params_not_allowed", "the parameters are outside this agent's catalog"
			return r
		}
		pl, final := checkALContent(ap, o.ScriptContent)
		if final != nil {
			final.ExecutedAt, final.AgentSHA256 = r.ExecutedAt, r.AgentSHA256
			return *final
		}
		// Decided again, from what the computer says now.
		st, noop, final := decideAL(o, pl, r.Observed)
		if final != nil {
			final.ExecutedAt, final.AgentSHA256 = r.ExecutedAt, r.AgentSHA256
			return *final
		}
		if noop {
			r.Observed["readback"], r.Observed["effective"], r.Observed["changed"] = "match", "true", "false"
			r.Outcome, r.Detail = "succeeded", "already in place: the local and effective AppLocker policy are exactly this policy and the Application Identity service is running; nothing was changed"
			return r
		}
		r.Observed["changed"] = "true"
		if st.local.Digest != pl.policy.Digest {
			journalStep(o, p, "applying")
			prevXML := st.localXML
			if st.local.Rules == 0 {
				prevXML = []byte(emptyALPolicy)
			}
			prevPath, err1 := writeALFile(o, ap.PolicySHA256+".previous.xml", prevXML)
			planPath, err2 := writeALFile(o, ap.PolicySHA256+".xml", pl.xml)
			if err1 != nil || err2 != nil {
				r.Outcome, r.Reason, r.Detail = "not_executed", "state_unwritable", "the policy could not be staged in the agent's state folder; nothing was applied"
				return r
			}
			if err := o.AppLocker.SetLocalPolicy(planPath); err != nil {
				back := o.AppLocker.SetLocalPolicy(prevPath) == nil
				if back {
					if now, rerr := o.AppLocker.LocalPolicy(); rerr != nil {
						back = false
					} else if c, cerr := canonicalPolicy(now, false); cerr != nil || c.Digest != st.local.Digest {
						back = false
					}
				}
				r.Observed["reverted"] = fmt.Sprint(back)
				r.Outcome, r.Reason, r.Detail = "failed", "apply_failed", "Windows refused the policy: "+trim(err.Error())+
					map[bool]string{true: "; the previous local policy was put back", false: "; putting the previous local policy back could not be confirmed, so check the computer and reconcile"}[back]
				return r
			}
		}
		journalStep(o, p, "service")
		var svcErr error
		if st.svc.StartType != "automatic" {
			svcErr = o.Services.SetStartType(AppIDService, "automatic")
		}
		if svcErr == nil && st.svc.State != "running" {
			svcErr = o.Services.Start(AppIDService, o.stopTimeout())
		}
		journalStep(o, p, "verifying")
		local, err := o.AppLocker.LocalPolicy()
		var lc, ec alPolicy
		if err == nil {
			lc, err = canonicalPolicy(local, false)
		}
		if err == nil {
			var eff []byte
			if eff, err = o.AppLocker.EffectivePolicy(); err == nil {
				ec, err = canonicalPolicy(eff, false)
			}
		}
		if err != nil {
			r.Outcome, r.Reason, r.Detail = "uncertain", "unverified", "the policy was applied, but it could not be read back ("+trim(err.Error())+"), so whether it is in place is unknown. Check the computer and reconcile"
			return r
		}
		r.Observed["after.localRules"], r.Observed["after.modes"] = fmt.Sprint(lc.Rules), lc.Modes
		if lc.Digest != pl.policy.Digest || ec.Digest != pl.policy.Digest {
			r.Observed["readback"] = "different"
			r.Outcome, r.Reason, r.Detail = "failed", "not_effective", "the local or effective AppLocker policy read back is not the policy applied (something else changed it, or Windows did not keep it); nothing more was changed"
			return r
		}
		r.Observed["readback"] = "match"
		// The policy is Rem0te's now, whatever the service does: record it.
		audited := ap.PolicySHA256
		if enforce {
			audited = ap.AuditedSHA256
		}
		rec := alRecord{Action: alAction(enforce), PolicySHA256: ap.PolicySHA256, AuditedSHA256: audited, Canonical: pl.policy.Digest, Stripped: pl.policy.Stripped,
			Modes: pl.policy.Modes, XML: string(pl.xml), JobID: p.JobID, At: o.now().UTC().Format(time.RFC3339)}
		r.Observed["recordSaved"] = fmt.Sprint(atomicWrite(alRecordPath(o), rec) == nil)
		sv, found, serr := o.Services.Service(AppIDService)
		if serr == nil && found {
			r.Observed["after.appIdSvc"], r.Observed["after.appIdSvcStart"] = sv.State, sv.StartType
		}
		if svcErr != nil || serr != nil || !found || !alServiceOK(sv) {
			why := "it is not running and automatic"
			if svcErr != nil {
				why = trim(svcErr.Error())
			}
			r.Outcome, r.Reason, r.Detail = "failed", "service_failed", "the policy is in place and read back as applied, but the Application Identity service could not be set to start automatically and run ("+why+"); AppLocker logs and enforces nothing without it"
			return r
		}
		r.Observed["effective"] = "true"
		r.Outcome, r.Detail = "succeeded", fmt.Sprintf("applied (%s): the local and effective policy read back exactly as applied, %d rule(s), and the Application Identity service is running and automatic", pl.policy.Modes, pl.policy.Rules)
		return r
	}
}

func (o *Options) stopTimeout() time.Duration {
	if o.StopTimeout > 0 {
		return o.StopTimeout
	}
	return 60 * time.Second
}

// alInterrupted says what the local policy is now, against the plan's, from
// the copy this action staged. It reads only.
func alInterrupted(enforce bool) func(params map[string]any, o Options) map[string]string {
	return func(params map[string]any, o Options) map[string]string {
		ap, err := ParseALParams(params, enforce)
		if err != nil || o.AppLocker == nil {
			return nil
		}
		out := map[string]string{"policySha256": ap.PolicySHA256, "now.matchesPlan": "unknown"}
		local, err := o.AppLocker.LocalPolicy()
		if err != nil {
			return out
		}
		lc, err := canonicalPolicy(local, false)
		if err != nil {
			return out
		}
		out["now.localRules"], out["now.modes"] = fmt.Sprint(lc.Rules), lc.Modes
		staged, err := os.ReadFile(filepath.Join(alDir(o), ap.PolicySHA256+".xml"))
		if sum := sha256.Sum256(staged); err == nil && hex.EncodeToString(sum[:]) == ap.PolicySHA256 {
			if pc, err := canonicalPolicy(staged, true); err == nil {
				out["now.matchesPlan"] = fmt.Sprint(pc.Digest == lc.Digest)
			}
		}
		return out
	}
}

// DecideAppLocker is the read-only decision for a plan's params and policy
// on this computer: whether it would change anything, what was read, or the
// Result that would end the job before anything is written. It never
// writes (the Windows lab's dry run, TestLabAppLockerDryRun, uses it).
func DecideAppLocker(o Options, params map[string]any, enforce bool, content []byte) (bool, map[string]string, *Result) {
	if o.AppLocker == nil || o.Services == nil {
		return false, nil, &Result{Outcome: "failed", Reason: "no_applocker"}
	}
	ap, err := ParseALParams(params, enforce)
	if err != nil {
		return false, nil, refuse("params_not_allowed", err.Error())
	}
	pl, final := checkALContent(ap, content)
	if final != nil {
		return false, nil, final
	}
	obs := map[string]string{}
	_, noop, final := decideAL(o, pl, obs)
	return !noop && final == nil, obs, final
}
