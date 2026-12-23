package action

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Application control (0.269, §272): windows.applocker.apply@1 and
// windows.applocker.enforce@1 against a fake AppLocker policy store and the
// fake service manager. The policies are the portal's own compositions
// (testdata/applocker-*.xml, written by applocker-policy.ts composePolicy),
// so the strict check is proved against the bytes the portal sends. Nothing
// here is Windows: Get-/Set-AppLockerPolicy (applocker_windows.go) has not
// run on a real computer.

type fakeAL struct {
	local     string
	effective *string // nil: the same as local
	mdm       bool
	gpos      []string
	mdmErr    error
	gpoErr    error
	localErr  error
	effErr    error
	setErr    error // the plan's policy is refused; putting back still works
	drift     bool  // what is kept is not what was given
	errAfter  bool  // reads fail once something was set
	set       bool
	calls     []string
}

// windowsize writes a policy back as Windows does: a declaration, and the
// collections it does not configure as empty NotConfigured elements.
func windowsize(x string) string {
	var extra strings.Builder
	for _, c := range ALCollections {
		if !strings.Contains(x, `Type="`+c+`"`) {
			extra.WriteString(`<RuleCollection Type="` + c + `" EnforcementMode="NotConfigured" />`)
		}
	}
	if strings.HasSuffix(x, "/>") && !strings.Contains(x, "</AppLockerPolicy>") {
		x = strings.TrimSuffix(x, " />") + "></AppLockerPolicy>"
	}
	x = strings.Replace(x, "</AppLockerPolicy>", extra.String()+"</AppLockerPolicy>", 1)
	return `<?xml version="1.0" encoding="utf-8"?>` + "\r\n" + x
}

func (f *fakeAL) MDMPolicy() (bool, string, error) {
	return f.mdm, "Grouping1/EXE", f.mdmErr
}
func (f *fakeAL) DomainGPOs() ([]string, error) { return f.gpos, f.gpoErr }
func (f *fakeAL) LocalPolicy() ([]byte, error) {
	if f.localErr != nil || (f.errAfter && f.set) {
		return nil, errors.New("Get-AppLockerPolicy: access is denied")
	}
	return []byte(f.local), nil
}
func (f *fakeAL) EffectivePolicy() ([]byte, error) {
	if f.effErr != nil || (f.errAfter && f.set) {
		return nil, errors.New("Get-AppLockerPolicy: access is denied")
	}
	if f.effective != nil {
		return []byte(*f.effective), nil
	}
	return []byte(f.local), nil
}
func (f *fakeAL) SetLocalPolicy(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	f.calls = append(f.calls, "set "+filepath.Base(path))
	if f.setErr != nil && !strings.HasSuffix(path, ".previous.xml") {
		return f.setErr
	}
	f.set = true
	if f.drift && !strings.HasSuffix(path, ".previous.xml") {
		f.local = windowsize(strings.Replace(string(b), "AuditOnly", "NotConfigured", 1))
		return nil
	}
	f.local = windowsize(string(b))
	return nil
}

func (f *fakeAL) sets() int { return len(f.calls) }

type alFixture struct {
	Apply, Enforce, Minimal map[string]any
}

func loadALFixture(t *testing.T) (alFixture, map[string][]byte) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "applocker-params.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx alFixture
	if err := json.Unmarshal(b, &fx); err != nil {
		t.Fatal(err)
	}
	xml := map[string][]byte{}
	for _, n := range []string{"audit", "enforce", "minimal"} {
		if xml[n], err = os.ReadFile(filepath.Join("testdata", "applocker-"+n+".xml")); err != nil {
			t.Fatal(err)
		}
	}
	return fx, xml
}

func cloneParams(p map[string]any) map[string]any {
	b, _ := json.Marshal(p)
	var out map[string]any
	_ = json.Unmarshal(b, &out)
	return out
}

func newALSCM() *fakeSCM {
	s := newSCM()
	s.svcs["AppIDSvc"] = &fakeSvc{ServiceInfo: ServiceInfo{Name: "AppIDSvc", DisplayName: "Application Identity", State: "stopped", StartType: "manual"}}
	return s
}

func (f *fixture) runAL(id, action string, params map[string]any, content []byte, h *fakeAL, scm *fakeSCM) Result {
	f.t.Helper()
	o := f.opts()
	o.AppLocker, o.Services, o.ScriptContent = h, scm, content
	plan := highPlan(action, params)
	r, err := Run(id, f.envelopeFor(id, plan), o)
	if err != nil {
		f.t.Fatalf("run: %v", err)
	}
	return r
}

const (
	alJob1 = "a0000000000000000000000000000001"
	alJob2 = "a0000000000000000000000000000002"
	alJob3 = "a0000000000000000000000000000003"
	alJob4 = "a0000000000000000000000000000004"
)

func TestALPortalCompositionsAreAccepted(t *testing.T) {
	fx, xml := loadALFixture(t)
	for _, c := range []struct {
		name    string
		p       map[string]any
		enforce bool
		x       []byte
	}{{"audit", fx.Apply, false, xml["audit"]}, {"enforce", fx.Enforce, true, xml["enforce"]}, {"minimal", fx.Minimal, false, xml["minimal"]}} {
		ap, err := ParseALParams(c.p, c.enforce)
		if err != nil {
			t.Fatalf("%s params: %v", c.name, err)
		}
		if _, r := checkALContent(ap, c.x); r != nil {
			t.Fatalf("%s: %s %s", c.name, r.Reason, r.Detail)
		}
	}
	// The default rules carry the portal's Ids: the derivation agrees byte for byte.
	if !strings.Contains(string(xml["minimal"]), `Id="`+ruleID(DefaultALRules["Exe"][2], true)+`"`) {
		t.Fatal("ruleID disagrees with the portal's ruleId")
	}
}

func TestALParamsRefusals(t *testing.T) {
	fx, _ := loadALFixture(t)
	row := func(kv ...any) map[string]any {
		m := map[string]any{"kind": "path", "collection": "Exe", "action": "Allow", "principal": "everyone", "name": "x", "path": `%PROGRAMFILES%\Foo\*`}
		for i := 0; i+1 < len(kv); i += 2 {
			if kv[i+1] == nil {
				delete(m, kv[i].(string))
			} else {
				m[kv[i].(string)] = kv[i+1]
			}
		}
		return m
	}
	pub := func(kv ...any) map[string]any {
		m := map[string]any{"kind": "publisher", "collection": "Exe", "action": "Allow", "principal": "everyone", "name": "p", "publisher": "O=ACME, C=US", "product": "ACME", "binary": "A.EXE", "versionLow": "1.0.0.0", "versionHigh": "*"}
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	ok := func(rules ...any) map[string]any {
		return map[string]any{"collections": []any{"Exe", "Msi"}, "rules": rules, "policySha256": strings.Repeat("a", 64), "policyBytes": float64(100)}
	}
	if _, err := ParseALParams(ok(row(), pub()), false); err != nil {
		t.Fatalf("a good plan refused: %v", err)
	}
	many := []any{}
	for i := 0; i < 61; i++ {
		many = append(many, pub("versionLow", "1.0.0."+itoa(i)))
	}
	cases := map[string]map[string]any{
		"a user-writable path":            ok(row("path", `%USERPROFILE%\*`)),
		"a temp path":                     ok(row("path", `%OSDRIVE%\Temp\*`)),
		"a dotted Program Files folder":   ok(row("path", `%PROGRAMFILES%\..\*`)),
		"a nested Program Files folder":   ok(row("path", `%PROGRAMFILES%\A\B\*`)),
		"the Installer folder for Exe":    ok(row("path", ALPathInstaller)),
		"a deny by path":                  ok(row("action", "Deny")),
		"an unknown principal":            ok(row("principal", "users")),
		"a SID as principal":              ok(row("principal", "S-1-1-0")),
		"an extra row key":                ok(row("note", "x")),
		"a missing row key":               ok(row("name", nil)),
		"an unknown kind":                 ok(row("kind", "certificate")),
		"a name with angle brackets":      ok(row("name", "<x>")),
		"low above high":                  ok(pub("versionLow", "2.0.0.0", "versionHigh", "1.0.0.0")),
		"a version part over 65535":       ok(pub("versionLow", "70000.0.0.0")),
		"a binary without a product":      ok(pub("product", "*")),
		"a wildcard publisher":            ok(pub("publisher", "*")),
		"a lower-case hash":               ok(map[string]any{"kind": "hash", "collection": "Exe", "action": "Deny", "principal": "everyone", "name": "h", "hash": "0x" + strings.Repeat("ab", 32), "fileName": "a.exe", "fileLength": float64(1)}),
		"a fractional length":             ok(map[string]any{"kind": "hash", "collection": "Exe", "action": "Deny", "principal": "everyone", "name": "h", "hash": "0x" + strings.Repeat("AB", 32), "fileName": "a.exe", "fileLength": 1.5}),
		"a duplicate rule":                ok(row(), row("name", "y")),
		"a rule repeating a default":      ok(row("path", `%WINDIR%\*`)),
		"a rule for a missing collection": ok(row("collection", "Dll")),
		"sixty-one rules":                 ok(many...),
		"collections out of order":        {"collections": []any{"Msi", "Exe"}, "rules": []any{}, "policySha256": strings.Repeat("a", 64), "policyBytes": float64(1)},
		"an unknown collection":           {"collections": []any{"Exe", "Driver"}, "rules": []any{}, "policySha256": strings.Repeat("a", 64), "policyBytes": float64(1)},
		"an extra parameter":              {"collections": []any{"Exe"}, "rules": []any{}, "policySha256": strings.Repeat("a", 64), "policyBytes": float64(1), "xml": "<x/>"},
		"an upper-case hash":              {"collections": []any{"Exe"}, "rules": []any{}, "policySha256": strings.Repeat("A", 64), "policyBytes": float64(1)},
		"too many bytes":                  {"collections": []any{"Exe"}, "rules": []any{}, "policySha256": strings.Repeat("a", 64), "policyBytes": float64(65537)},
	}
	for name, p := range cases {
		if _, err := ParseALParams(p, false); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Enforce: its own keys, a subset of the collections, in order.
	e := cloneParams(fx.Enforce)
	if _, err := ParseALParams(e, true); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseALParams(e, false); err == nil {
		t.Error("an enforce plan's params parsed as an apply")
	}
	e["enforce"] = []any{"Dll"}
	if _, err := ParseALParams(e, true); err == nil {
		t.Error("enforce named a collection outside the policy")
	}
	e["enforce"] = []any{"Script", "Exe"}
	if _, err := ParseALParams(e, true); err == nil {
		t.Error("enforce out of order")
	}
}

func withHash(p map[string]any, x []byte) map[string]any {
	q := cloneParams(p)
	s := sha256.Sum256(x)
	q["policySha256"], q["policyBytes"] = hex.EncodeToString(s[:]), float64(len(x))
	return q
}

func TestALStrictCheckRefusals(t *testing.T) {
	fx, xml := loadALFixture(t)
	a := string(xml["audit"])
	vendor := `Name="Rem0te: Vendor"`
	cases := map[string]string{
		"a DOCTYPE":                   `<!DOCTYPE x [<!ENTITY e "x">]>` + a,
		"a comment":                   strings.Replace(a, "<RuleCollection", "<!-- x --><RuleCollection", 1),
		"a processing instruction":    `<?xml version="1.0"?>` + a,
		"a CDATA section":             strings.Replace(a, "</Conditions>", "<![CDATA[x]]></Conditions>", 1),
		"a byte order mark":           "\xef\xbb\xbf" + a,
		"an extra attribute":          strings.Replace(a, `Action="Allow">`, `Action="Allow" Extra="1">`, 1),
		"an unknown element":          strings.Replace(a, "</RuleCollection>", "<FileCertificateRule/></RuleCollection>", 1),
		"an Exceptions element":       strings.Replace(a, "</Conditions></FilePublisherRule>", "</Conditions><Exceptions/></FilePublisherRule>", 1),
		"a namespace":                 strings.Replace(a, `<AppLockerPolicy Version="1">`, `<AppLockerPolicy xmlns="urn:x" Version="1">`, 1),
		"a prefixed attribute":        strings.Replace(a, `<AppLockerPolicy Version="1">`, `<AppLockerPolicy Version="1" xml:lang="en">`, 1),
		"text in an element":          strings.Replace(a, "<Conditions>", "<Conditions>calc.exe", 1),
		"a user-writable allow path":  strings.Replace(a, `%PROGRAMFILES%\Vendor App\*`, `%USERPROFILE%\Downloads\*`, 1),
		"a deny by path":              strings.Replace(a, vendor+` Description="Managed by Rem0te" UserOrGroupSid="S-1-1-0" Action="Allow"`, vendor+` Description="Managed by Rem0te" UserOrGroupSid="S-1-1-0" Action="Deny"`, 1),
		"the default admin rule gone": strings.Replace(a, `UserOrGroupSid="S-1-5-32-544" Action="Allow"><Conditions><FilePathCondition Path="*" />`, `UserOrGroupSid="S-1-5-32-544" Action="Allow"><Conditions><FilePathCondition Path="%PROGRAMFILES%\*" />`, 1),
		"Enabled in an apply":         strings.Replace(a, `EnforcementMode="AuditOnly"`, `EnforcementMode="Enabled"`, 1),
		"NotConfigured":               strings.Replace(a, `EnforcementMode="AuditOnly"`, `EnforcementMode="NotConfigured"`, 1),
		"another Description":         strings.Replace(a, `Description="Managed by Rem0te"`, `Description="x"`, 1),
		"a SID outside the list":      strings.Replace(a, `UserOrGroupSid="S-1-1-0"`, `UserOrGroupSid="S-1-5-11"`, 1),
		"another Id":                  strings.Replace(a, `Id="`, `Id="0`, 1),
		"a renamed rule":              strings.Replace(a, `Rem0te: Chrome`, `Rem0te: Chromium`, 1),
		"a collection dropped":        strings.Replace(a, a[strings.Index(a, `<RuleCollection Type="Appx"`):strings.LastIndex(a, "</AppLockerPolicy>")], "", 1),
		"a widened version range":     strings.Replace(a, `HighSection="10.0.65535.65535"`, `HighSection="*"`, 1),
		"a second root":               a + "<AppLockerPolicy Version=\"1\"/>",
		"a Version 2 policy":          strings.Replace(a, `Version="1"`, `Version="2"`, 1),
	}
	// An extra rule: a copy of the Chrome rule with another Id.
	i := strings.Index(a, `<FilePublisherRule Id="`)
	j := strings.Index(a[i:], "</FilePublisherRule>") + i + len("</FilePublisherRule>")
	cases["an extra rule"] = a[:j] + strings.Replace(a[i:j], `Id="`, `Id="1`, 1) + a[j:]
	ap, _ := ParseALParams(fx.Apply, false)
	for name, x := range cases {
		if x == a {
			t.Errorf("%s: the mutation did not apply", name)
			continue
		}
		q, err := ParseALParams(withHash(fx.Apply, []byte(x)), false)
		if err != nil {
			t.Fatal(err)
		}
		if _, r := checkALContent(q, []byte(x)); r == nil || r.Reason != "policy_invalid" {
			t.Errorf("%s: %v", name, r)
		}
	}
	// The signed hash and length.
	if _, r := checkALContent(ap, []byte(strings.Replace(a, "CHROME.EXE", "CHROMX.EXE", 1))); r == nil || r.Reason != "policy_mismatch" {
		t.Errorf("a different policy: %v", r)
	}
	q := cloneParams(fx.Apply)
	q["policyBytes"] = q["policyBytes"].(float64) + 1
	ql, _ := ParseALParams(q, false)
	if _, r := checkALContent(ql, xml["audit"]); r == nil || r.Reason != "policy_mismatch" {
		t.Errorf("another length: %v", r)
	}
	if _, r := checkALContent(ap, nil); r == nil || r.Reason != "policy_mismatch" {
		t.Errorf("no policy: %v", r)
	}
	// The enforce composition is not an apply's.
	if _, r := checkALContent(ap, xml["enforce"]); r == nil {
		t.Error("the enforce policy passed as the apply's")
	}
}

func TestALApplyAuditOnly(t *testing.T) {
	f := newFixture(t)
	fx, xml := loadALFixture(t)
	h, scm := &fakeAL{local: windowsize(emptyALPolicy)}, newALSCM()
	r := f.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h, scm)
	expect(t, r, "succeeded", "")
	if h.sets() != 1 || r.Observed["readback"] != "match" || r.Observed["effective"] != "true" || r.Observed["recordSaved"] != "true" ||
		r.Observed["modes"] != "Appx=AuditOnly,Exe=AuditOnly,Msi=AuditOnly,Script=AuditOnly" || r.Observed["before.localRules"] != "0" ||
		r.Observed["before.appIdSvc"] != "stopped" || r.Observed["after.appIdSvc"] != "running" || r.Observed["after.appIdSvcStart"] != "automatic" {
		t.Fatalf("observed %v, calls %v", r.Observed, h.calls)
	}
	if strings.Join(scm.calls, ";") != "config AppIDSvc automatic;start AppIDSvc" {
		t.Fatalf("service calls %v", scm.calls)
	}
	rec := loadALRecord(f.opts())
	if rec == nil || rec.PolicySHA256 != fx.Apply["policySha256"] || rec.AuditedSHA256 != rec.PolicySHA256 || rec.XML != string(xml["audit"]) {
		t.Fatalf("record %+v", rec)
	}
	// A replay reports the recorded result; a new plan finds it in place.
	if r2 := f.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h, scm); r2.Outcome != "succeeded" || h.sets() != 1 {
		t.Fatalf("replay: %v, %v", r2.Outcome, h.calls)
	}
	r3 := f.runAL(alJob2, AppLockerApplyAction, fx.Apply, xml["audit"], h, scm)
	expect(t, r3, "succeeded", "")
	if h.sets() != 1 || r3.Observed["changed"] != "false" {
		t.Fatalf("second run changed something: %v %v", r3.Observed, h.calls)
	}
	// A new rule set replaces Rem0te's own policy.
	r4 := f.runAL(alJob3, AppLockerApplyAction, fx.Minimal, xml["minimal"], h, scm)
	expect(t, r4, "succeeded", "")
	if r4.Observed["before.rem0teRules"] == "0" || r4.Observed["modes"] != "Exe=AuditOnly" {
		t.Fatalf("observed %v", r4.Observed)
	}
}

func TestALRefusalsChangeNothing(t *testing.T) {
	fx, xml := loadALFixture(t)
	foreign := windowsize(`<AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"><FilePathRule Id="921cc481-6e17-4653-8f75-050b80acca20" Name="(Default Rule) All files located in the Program Files folder" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="%PROGRAMFILES%\*" /></Conditions></FilePathRule></RuleCollection></AppLockerPolicy>`)
	gpo := foreign
	cases := []struct {
		name, outcome, reason string
		h                     func() *fakeAL
		scm                   func() *fakeSCM
		plan                  func(p map[string]any) map[string]any
		content               []byte
	}{
		{"an MDM holds AppLocker", "refused", "mdm_managed", func() *fakeAL { return &fakeAL{local: emptyALPolicy, mdm: true} }, nil, nil, nil},
		{"the MDM cannot be read", "not_executed", "mdm_unreadable", func() *fakeAL { return &fakeAL{local: emptyALPolicy, mdmErr: errors.New("x")} }, nil, nil, nil},
		{"a domain GPO carries AppLocker", "refused", "gpo_managed", func() *fakeAL { return &fakeAL{local: emptyALPolicy, gpos: []string{"Workstations AppLocker"}} }, nil, nil, nil},
		{"the GPOs cannot be read", "not_executed", "gpo_unreadable", func() *fakeAL { return &fakeAL{local: emptyALPolicy, gpoErr: errors.New("x")} }, nil, nil, nil},
		{"the effective policy is not the local one", "refused", "gpo_managed", func() *fakeAL { return &fakeAL{local: emptyALPolicy, effective: &gpo} }, nil, nil, nil},
		{"the local policy cannot be read", "not_executed", "policy_unreadable", func() *fakeAL { return &fakeAL{localErr: errors.New("x")} }, nil, nil, nil},
		{"the local policy is not XML", "not_executed", "policy_unreadable", func() *fakeAL { return &fakeAL{local: "AppLocker is not supported"} }, nil, nil, nil},
		{"the local policy is empty output", "not_executed", "policy_unreadable", func() *fakeAL { return &fakeAL{local: "  "} }, nil, nil, nil},
		{"the effective policy cannot be read", "not_executed", "policy_unreadable", func() *fakeAL { return &fakeAL{local: emptyALPolicy, effErr: errors.New("x")} }, nil, nil, nil},
		{"someone else's local rules", "refused", "set_elsewhere", func() *fakeAL { return &fakeAL{local: foreign} }, nil, nil, nil},
		{"no Application Identity service", "refused", "not_supported", func() *fakeAL { return &fakeAL{local: emptyALPolicy} }, func() *fakeSCM { s := newALSCM(); delete(s.svcs, "AppIDSvc"); return s }, nil, nil},
		{"direct mode", "refused", "direct_not_allowed", func() *fakeAL { return &fakeAL{local: emptyALPolicy} }, nil, func(p map[string]any) map[string]any { return direct(p, "high") }, nil},
		{"no policy delivered", "refused", "policy_mismatch", func() *fakeAL { return &fakeAL{local: emptyALPolicy} }, nil, nil, []byte{}},
		{"another policy delivered", "refused", "policy_mismatch", func() *fakeAL { return &fakeAL{local: emptyALPolicy} }, nil, nil, xml["minimal"]},
		{"one approver", "refused", "too_few_approvals", func() *fakeAL { return &fakeAL{local: emptyALPolicy} }, nil, func(p map[string]any) map[string]any {
			p["approvers"] = p["approvers"].([]any)[:1]
			return p
		}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			h := c.h()
			scm := newALSCM()
			if c.scm != nil {
				scm = c.scm()
			}
			o := f.opts()
			o.AppLocker, o.Services, o.ScriptContent = h, scm, xml["audit"]
			if c.content != nil {
				o.ScriptContent = c.content
			}
			plan := highPlan(AppLockerApplyAction, cloneParams(fx.Apply))
			if c.plan != nil {
				plan = c.plan(plan)
			}
			r, err := Run(alJob1, f.envelopeFor(alJob1, plan), o)
			if err != nil {
				t.Fatal(err)
			}
			expect(t, r, c.outcome, c.reason)
			if h.sets() != 0 || len(scm.calls) != 0 {
				t.Fatalf("changed something after a refusal: %v %v", h.calls, scm.calls)
			}
		})
	}
}

func TestALChangedSinceRem0te(t *testing.T) {
	f := newFixture(t)
	fx, xml := loadALFixture(t)
	h, scm := &fakeAL{local: emptyALPolicy}, newALSCM()
	expect(t, f.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h, scm), "succeeded", "")
	h.local = strings.Replace(h.local, "Rem0te: Chrome", "Edited by hand", 1)
	expect(t, f.runAL(alJob2, AppLockerApplyAction, fx.Minimal, xml["minimal"], h, scm), "refused", "changed_elsewhere")
	if h.sets() != 1 {
		t.Fatalf("calls %v", h.calls)
	}
}

func TestALApplyFailurePutsThePreviousPolicyBack(t *testing.T) {
	f := newFixture(t)
	fx, xml := loadALFixture(t)
	h, scm := &fakeAL{local: emptyALPolicy, setErr: errors.New("The policy is not valid")}, newALSCM()
	r := f.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h, scm)
	expect(t, r, "failed", "apply_failed")
	if r.Observed["reverted"] != "true" || h.sets() != 2 || !strings.HasSuffix(h.calls[1], ".previous.xml") || len(scm.calls) != 0 {
		t.Fatalf("observed %v calls %v %v", r.Observed, h.calls, scm.calls)
	}
	if loadALRecord(f.opts()) != nil {
		t.Fatal("a refused policy was recorded as Rem0te's")
	}
}

func TestALReadBack(t *testing.T) {
	fx, xml := loadALFixture(t)
	t.Run("drift is not_effective", func(t *testing.T) {
		f := newFixture(t)
		h := &fakeAL{local: emptyALPolicy, drift: true}
		r := f.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h, newALSCM())
		expect(t, r, "failed", "not_effective")
		if r.Observed["readback"] != "different" || loadALRecord(f.opts()) != nil {
			t.Fatalf("observed %v", r.Observed)
		}
	})
	t.Run("unreadable afterwards is uncertain", func(t *testing.T) {
		f := newFixture(t)
		h := &fakeAL{local: emptyALPolicy, errAfter: true}
		expect(t, f.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h, newALSCM()), "uncertain", "unverified")
	})
	t.Run("the service does not start", func(t *testing.T) {
		f := newFixture(t)
		scm := newALSCM()
		scm.svcs["AppIDSvc"].startErr = errors.New("Access is denied.")
		h := &fakeAL{local: emptyALPolicy}
		r := f.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h, scm)
		expect(t, r, "failed", "service_failed")
		if r.Observed["readback"] != "match" || r.Observed["recordSaved"] != "true" || r.Observed["effective"] == "true" {
			t.Fatalf("observed %v", r.Observed)
		}
		// The policy is Rem0te's: a second run only fixes the service.
		scm.svcs["AppIDSvc"].startErr = nil
		r2 := f.runAL(alJob2, AppLockerApplyAction, fx.Apply, xml["audit"], h, scm)
		expect(t, r2, "succeeded", "")
		if h.sets() != 1 {
			t.Fatalf("set again: %v", h.calls)
		}
	})
}

func TestALEnforceOnlyTheAuditedPolicy(t *testing.T) {
	f := newFixture(t)
	fx, xml := loadALFixture(t)
	h, scm := &fakeAL{local: emptyALPolicy}, newALSCM()
	// Nothing audited yet.
	expect(t, f.runAL(alJob1, AppLockerEnforceAction, fx.Enforce, xml["enforce"], h, scm), "refused", "not_audited")
	if h.sets() != 0 {
		t.Fatal("enforced without an audit")
	}
	// Audit a different rule set, then try to enforce the fixture's.
	expect(t, f.runAL(alJob2, AppLockerApplyAction, fx.Minimal, xml["minimal"], h, scm), "succeeded", "")
	expect(t, f.runAL(alJob3, AppLockerEnforceAction, fx.Enforce, xml["enforce"], h, scm), "refused", "not_audited")
	// Audit the fixture's, then enforce it.
	f2 := newFixture(t)
	h2, scm2 := &fakeAL{local: emptyALPolicy}, newALSCM()
	expect(t, f2.runAL(alJob1, AppLockerApplyAction, fx.Apply, xml["audit"], h2, scm2), "succeeded", "")
	r := f2.runAL(alJob2, AppLockerEnforceAction, fx.Enforce, xml["enforce"], h2, scm2)
	expect(t, r, "succeeded", "")
	if r.Observed["modes"] != "Appx=AuditOnly,Exe=Enabled,Msi=AuditOnly,Script=Enabled" || r.Observed["enforce"] != "Exe,Script" || !strings.Contains(h2.local, `Type="Exe" EnforcementMode="Enabled"`) {
		t.Fatalf("observed %v", r.Observed)
	}
	rec := loadALRecord(f2.opts())
	if rec == nil || rec.Action != AppLockerEnforceAction || rec.AuditedSHA256 != fx.Apply["policySha256"] {
		t.Fatalf("record %+v", rec)
	}
	// Rollback: the audit-only policy again.
	r2 := f2.runAL(alJob3, AppLockerApplyAction, fx.Apply, xml["audit"], h2, scm2)
	expect(t, r2, "succeeded", "")
	if strings.Contains(h2.local, "Enabled") || r2.Observed["before.modes"] != "Appx=AuditOnly,Exe=Enabled,Msi=AuditOnly,Script=Enabled" {
		t.Fatalf("not rolled back: %v", r2.Observed)
	}
	// Enforcement after someone changed the audited policy is refused.
	h2.local = strings.Replace(h2.local, "Rem0te: Chrome", "Edited", 1)
	expect(t, f2.runAL(alJob4, AppLockerEnforceAction, fx.Enforce, xml["enforce"], h2, scm2), "refused", "changed_elsewhere")
}

func TestALInterruptedReadsOnly(t *testing.T) {
	f := newFixture(t)
	fx, xml := loadALFixture(t)
	o := f.opts()
	h := &fakeAL{local: windowsize(string(xml["audit"]))}
	o.AppLocker = h
	if _, err := writeALFile(o, fx.Apply["policySha256"].(string)+".xml", xml["audit"]); err != nil {
		t.Fatal(err)
	}
	got := alInterrupted(false)(fx.Apply, o)
	if got["now.matchesPlan"] != "true" || got["now.localRules"] == "" || h.sets() != 0 {
		t.Fatalf("interrupted %v", got)
	}
	h.local = emptyALPolicy
	if got := alInterrupted(false)(fx.Apply, o); got["now.matchesPlan"] != "false" {
		t.Fatalf("interrupted %v", got)
	}
}

func TestALDecideIsReadOnly(t *testing.T) {
	f := newFixture(t)
	fx, xml := loadALFixture(t)
	o := f.opts()
	h, scm := &fakeAL{local: emptyALPolicy}, newALSCM()
	o.AppLocker, o.Services = h, scm
	would, obs, final := DecideAppLocker(o, fx.Apply, false, xml["audit"])
	if final != nil || !would || obs["before.localRules"] != "0" || h.sets() != 0 || len(scm.calls) != 0 {
		t.Fatalf("%v %v %v", would, obs, final)
	}
}
