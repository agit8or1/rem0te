package action

import (
	"encoding/json"
	"fmt"
	"math"
	"regexp"
	"time"
)

// The Linux management worker's package actions (0.259, §261,
// linux.packages.*): scan (and its preview and verify modes), refresh,
// download and install. The catalog entries here decide what a plan may
// say; the steps themselves (preflight, re-simulation, the package
// manager, the package-database verification) are internal/linuxpkg's,
// reached through LinuxPackages, which the worker implements
// (internal/linuxworker/packages.go). Nothing here runs a program.
//
// Parameters are closed, like every catalog action's:
//
//	linux.packages.scan@1      {"mode":"scan"}
//	                           {"mode":"preview","downloadOnly":bool,"packages":[{name,arch,version}]}
//	                           {"mode":"verify","packages":[{name,arch,version}]}
//	linux.packages.refresh@1   {}
//	linux.packages.download@1  {"manifest":<rem0te-linux-txn/1, downloadOnly true>,"bandwidthKBps":int|null}
//	linux.packages.install@1   {"manifest":<rem0te-linux-txn/1, downloadOnly false>,"bandwidthKBps":int|null}
//
// A package name, version and architecture are the programme's tokens; a
// manifest is checked here for its shape and again, in full (its hash, its
// computer), by the worker before anything is simulated.

// LinuxPkgRef is one package at one version, as a plan names it.
type LinuxPkgRef struct {
	Name    string `json:"name"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
}

// LinuxPkgVersion is a package and its installed version (nil: none).
type LinuxPkgVersion struct {
	Name    string  `json:"name"`
	Arch    string  `json:"arch"`
	Version *string `json:"version"`
}

// LinuxPkgCheck is one package against the package database.
type LinuxPkgCheck struct {
	Name      string  `json:"name"`
	Arch      string  `json:"arch"`
	Want      string  `json:"want"`
	Installed *string `json:"installed"`
	OK        *bool   `json:"ok"`
}

type LinuxScanSummary struct {
	ScannedAt string   `json:"scannedAt"`
	Posted    bool     `json:"posted"`
	PostError *string  `json:"postError"`
	Updates   int      `json:"updates"`
	Errors    []string `json:"errors"`
}

type LinuxRepoRefresh struct {
	Repo  string  `json:"repo"`
	OK    *bool   `json:"ok"`
	Error *string `json:"error"`
}

type LinuxRefresh struct {
	OK     *bool              `json:"ok"`
	At     *string            `json:"at"`
	Repos  []LinuxRepoRefresh `json:"repos"`
	Errors []string           `json:"errors"`
}

type LinuxPreflight struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type LinuxRecovery struct {
	State     string `json:"state"`
	Procedure string `json:"procedure"`
}

type LinuxBandwidth struct {
	RequestedKBps *int    `json:"requestedKBps"`
	Applied       bool    `json:"applied"`
	Note          *string `json:"note"`
}

// LinuxPkgResult is the result's linuxPackages field. Every field is always
// present; null is unknown or not applicable, never "fine". Bounds are the
// portal's (apps/api AgentResult.linuxPackages): change both together.
type LinuxPkgResult struct {
	Kind            string            `json:"kind"`
	Scan            *LinuxScanSummary `json:"scan"`
	Refresh         *LinuxRefresh     `json:"refresh"`
	Manifest        json.RawMessage   `json:"manifest"`
	ManifestSha256  *string           `json:"manifestSha256"`
	DownloadBytes   *int64            `json:"downloadBytes"`
	Changes         []string          `json:"changes"`
	Preflight       []LinuxPreflight  `json:"preflight"`
	Before          []LinuxPkgVersion `json:"before"`
	After           []LinuxPkgVersion `json:"after"`
	Packages        []LinuxPkgCheck   `json:"packages"`
	Verified        *bool             `json:"verified"`
	VerifiedBy      *string           `json:"verifiedBy"`
	RebootRequired  *bool             `json:"rebootRequired"`
	RestartServices []string          `json:"restartServices"`
	Recovery        *LinuxRecovery    `json:"recovery"`
	Bandwidth       *LinuxBandwidth   `json:"bandwidth"`
	LockWaitedSec   *int64            `json:"lockWaitedSec"`
}

// LinuxPkgOutcome is what the worker's package library did for one plan.
type LinuxPkgOutcome struct {
	Outcome string
	Reason  string
	Detail  string
	Result  LinuxPkgResult
}

// LinuxPackages is the worker's package library, as the actions use it.
// internal/linuxworker implements it; tests fake it.
type LinuxPackages interface {
	// Scan scans and posts the signed rem0te-linux-scan/1 statement; with
	// mode "preview" it then simulates pkgs and returns the manifest, with
	// mode "verify" it reads the package database for pkgs.
	Scan(mode string, pkgs []LinuxPkgRef, downloadOnly bool) LinuxPkgOutcome
	Refresh() LinuxPkgOutcome
	// Transaction downloads or installs exactly the approved manifest (its
	// downloadOnly says which), or refuses and runs nothing.
	Transaction(manifest json.RawMessage, bandwidthKBps *int) LinuxPkgOutcome
	// Interrupted describes the computer after a transaction that was
	// running when the worker stopped. It only reads.
	Interrupted(manifest json.RawMessage) LinuxPkgOutcome
	// Software (0.315, linuxsoftware.go) installs ("install") or removes
	// ("remove") exactly one package at exactly its edition, or refuses and
	// runs nothing; SoftwareInterrupted describes it after an interrupted
	// change, and only reads.
	Software(op, name, edition string) LinuxPkgOutcome
	SoftwareInterrupted(op, name, edition string) LinuxPkgOutcome
}

// MaxLinuxPkgs is the most packages a scan plan names and the most
// operations a manifest carries (linuxpkg.MaxTxnOps), so a plan stays
// inside the envelope bound.
const MaxLinuxPkgs = 200

var (
	lpNameRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$`)
	lpVersionRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}$`)
	lpArchRE    = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	lpOpArchRE  = regexp.MustCompile(`^[A-Za-z0-9_]{0,32}$`)
	lpOSIDRE    = regexp.MustCompile(`^[a-z0-9._-]{1,32}$`)
	lpOSVerRE   = regexp.MustCompile(`^[A-Za-z0-9._~+-]{0,32}$`)
	lpHex64RE   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	lpEPRE      = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
	lpTimeRE    = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`)
	lpPMs       = map[string]bool{"apt": true, "dnf4": true, "dnf5": true, "yum": true, "zypper": true, "apk": true}
)

func keysExactly(m map[string]any, keys ...string) bool {
	if len(m) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := m[k]; !ok {
			return false
		}
	}
	return true
}

func printable(s string, min, max int) bool {
	if len(s) < min || len(s) > max {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return false
		}
	}
	return true
}

// linuxPkgRefs reads a plan's package list: 1 to MaxLinuxPkgs, each exactly
// {name, arch, version} in the token rules, no package and architecture twice.
func linuxPkgRefs(v any) ([]LinuxPkgRef, bool) {
	arr, ok := v.([]any)
	if !ok || len(arr) < 1 || len(arr) > MaxLinuxPkgs {
		return nil, false
	}
	seen := map[string]bool{}
	out := make([]LinuxPkgRef, 0, len(arr))
	for _, x := range arr {
		m, ok := x.(map[string]any)
		if !ok || !keysExactly(m, "name", "arch", "version") {
			return nil, false
		}
		n, _ := m["name"].(string)
		a, _ := m["arch"].(string)
		ver, _ := m["version"].(string)
		if !lpNameRE.MatchString(n) || !lpArchRE.MatchString(a) || !lpVersionRE.MatchString(ver) || seen[n+"|"+a] {
			return nil, false
		}
		seen[n+"|"+a] = true
		out = append(out, LinuxPkgRef{Name: n, Arch: a, Version: ver})
	}
	return out, true
}

func linuxScanParamsOK(p map[string]any) bool {
	mode, _ := p["mode"].(string)
	switch mode {
	case "scan":
		return keysExactly(p, "mode")
	case "preview":
		_, isBool := p["downloadOnly"].(bool)
		_, ok := linuxPkgRefs(p["packages"])
		return keysExactly(p, "mode", "downloadOnly", "packages") && isBool && ok
	case "verify":
		_, ok := linuxPkgRefs(p["packages"])
		return keysExactly(p, "mode", "packages") && ok
	}
	return false
}

// bandwidthParam reads bandwidthKBps: null, or a whole number 0..1000000.
func bandwidthParam(v any) (*int, bool) {
	if v == nil {
		return nil, true
	}
	f, ok := v.(float64)
	if !ok || f != math.Trunc(f) || f < 0 || f > 1000000 {
		return nil, false
	}
	n := int(f)
	return &n, true
}

// linuxManifestShapeOK checks a rem0te-linux-txn/1 manifest's shape and
// tokens. The worker verifies its hash and its computer before using it.
func linuxManifestShapeOK(v any, downloadOnly bool) bool {
	m, ok := v.(map[string]any)
	if !ok || !keysExactly(m, "schema", "endpointId", "identity", "pm", "os", "arch", "repos", "ops", "removals", "kernel", "downloadOnly", "simulatedAt", "manifestSha256") {
		return false
	}
	str := func(k string) string { s, _ := m[k].(string); return s }
	if str("schema") != "rem0te-linux-txn/1" || !lpEPRE.MatchString(str("endpointId")) || !lpHex64RE.MatchString(str("identity")) || !lpPMs[str("pm")] ||
		!lpArchRE.MatchString(str("arch")) || !lpTimeRE.MatchString(str("simulatedAt")) || !lpHex64RE.MatchString(str("manifestSha256")) {
		return false
	}
	if d, ok := m["downloadOnly"].(bool); !ok || d != downloadOnly {
		return false
	}
	if _, ok := m["kernel"].(bool); !ok {
		return false
	}
	osm, ok := m["os"].(map[string]any)
	if !ok || !keysExactly(osm, "id", "versionId") {
		return false
	}
	oid, _ := osm["id"].(string)
	over, isStr := osm["versionId"].(string)
	if !lpOSIDRE.MatchString(oid) || !isStr || !lpOSVerRE.MatchString(over) {
		return false
	}
	if rem, ok := m["removals"].([]any); !ok || len(rem) != 0 {
		return false
	}
	repos, ok := m["repos"].([]any)
	if !ok || len(repos) > 100 {
		return false
	}
	for _, x := range repos {
		r, ok := x.(map[string]any)
		if !ok || !keysExactly(r, "id", "origin", "signed") {
			return false
		}
		id, _ := r["id"].(string)
		or, isStr := r["origin"].(string)
		_, isBool := r["signed"].(bool)
		if !printable(id, 1, 200) || !isStr || !printable(or, 0, 200) || !isBool {
			return false
		}
	}
	ops, ok := m["ops"].([]any)
	if !ok || len(ops) < 1 || len(ops) > MaxLinuxPkgs {
		return false
	}
	upgrades := 0
	for _, x := range ops {
		o, ok := x.(map[string]any)
		if !ok || !keysExactly(o, "op", "name", "arch", "from", "to") {
			return false
		}
		op, _ := o["op"].(string)
		n, _ := o["name"].(string)
		a, isStr := o["arch"].(string)
		to, _ := o["to"].(string)
		if (op != "upgrade" && op != "install") || !lpNameRE.MatchString(n) || !isStr || !lpOpArchRE.MatchString(a) || !lpVersionRE.MatchString(to) {
			return false
		}
		if o["from"] != nil {
			f, ok := o["from"].(string)
			if !ok || !lpVersionRE.MatchString(f) {
				return false
			}
		}
		if op == "upgrade" {
			upgrades++
		}
	}
	return upgrades > 0
}

func linuxTxnParamsOK(downloadOnly bool) func(map[string]any) bool {
	return func(p map[string]any) bool {
		if !keysExactly(p, "manifest", "bandwidthKBps") {
			return false
		}
		_, ok := bandwidthParam(p["bandwidthKBps"])
		return ok && linuxManifestShapeOK(p["manifest"], downloadOnly)
	}
}

// emptyLinuxResult has every list present and empty.
func emptyLinuxResult(kind string) LinuxPkgResult {
	return LinuxPkgResult{Kind: kind, Manifest: json.RawMessage("null"), Changes: []string{}, Preflight: []LinuxPreflight{}, Before: []LinuxPkgVersion{}, After: []LinuxPkgVersion{}, Packages: []LinuxPkgCheck{}}
}

func clipStr(s string, n int) string { return inert(s, n) }

// Bounded returns r as a result may carry it: every list capped and every
// string inert and clamped, the same bounds as the portal's.
func (r LinuxPkgResult) Bounded() LinuxPkgResult {
	out := r
	if len(out.Manifest) == 0 || len(out.Manifest) > 48<<10 || !json.Valid(out.Manifest) {
		out.Manifest = json.RawMessage("null")
	}
	capS := func(in []string, n, l int) []string {
		o := []string{}
		for _, s := range in {
			if len(o) >= n {
				break
			}
			o = append(o, clipStr(s, l))
		}
		return o
	}
	out.Changes = capS(r.Changes, 50, 300)
	out.Preflight = []LinuxPreflight{}
	for _, p := range r.Preflight {
		if len(out.Preflight) < 20 {
			out.Preflight = append(out.Preflight, LinuxPreflight{Code: clipStr(p.Code, 64), Message: clipStr(p.Message, 300)})
		}
	}
	capV := func(in []LinuxPkgVersion) []LinuxPkgVersion {
		o := []LinuxPkgVersion{}
		for _, v := range in {
			if len(o) < MaxLinuxPkgs {
				o = append(o, v)
			}
		}
		return o
	}
	out.Before, out.After = capV(r.Before), capV(r.After)
	out.Packages = []LinuxPkgCheck{}
	for _, p := range r.Packages {
		if len(out.Packages) < MaxLinuxPkgs {
			out.Packages = append(out.Packages, p)
		}
	}
	if r.RestartServices != nil {
		out.RestartServices = capS(r.RestartServices, 200, 255)
	}
	if r.Scan != nil {
		s := *r.Scan
		s.Errors = capS(s.Errors, 20, 64)
		if s.PostError != nil {
			e := clipStr(*s.PostError, 200)
			s.PostError = &e
		}
		out.Scan = &s
	}
	if r.Refresh != nil {
		f := *r.Refresh
		f.Errors = capS(f.Errors, 20, 300)
		f.Repos = []LinuxRepoRefresh{}
		for _, x := range r.Refresh.Repos {
			if len(f.Repos) >= 50 {
				break
			}
			x.Repo = clipStr(x.Repo, 200)
			if x.Error != nil {
				e := clipStr(*x.Error, 300)
				x.Error = &e
			}
			f.Repos = append(f.Repos, x)
		}
		out.Refresh = &f
	}
	if r.Bandwidth != nil && r.Bandwidth.Note != nil {
		b := *r.Bandwidth
		n := clipStr(*b.Note, 200)
		b.Note = &n
		out.Bandwidth = &b
	}
	if r.Recovery != nil {
		out.Recovery = &LinuxRecovery{State: r.Recovery.State, Procedure: clipStr(r.Recovery.Procedure, 120)}
	}
	return out
}

func linuxPkgResult(kind string, lo LinuxPkgOutcome, o Options) Result {
	r := Result{ExecutedAt: o.now().UTC().Format(time.RFC3339), Observed: map[string]string{"kind": kind}}
	if s, err := o.Platform.SelfSHA256(); err == nil {
		r.AgentSHA256 = s
	}
	r.Outcome, r.Reason, r.Detail = lo.Outcome, inert(lo.Reason, 64), inert(lo.Detail, 480)
	switch r.Outcome {
	case "succeeded", "failed", "refused", "uncertain":
	default:
		r.Outcome, r.Reason = "failed", "no_outcome"
	}
	res := lo.Result
	res.Kind = kind
	b := res.Bounded()
	r.LinuxPackages = &b
	if b.ManifestSha256 != nil {
		r.Observed["manifest"] = inert(*b.ManifestSha256, 16)
	}
	if b.Verified != nil {
		r.Observed["verified"] = fmt.Sprint(*b.Verified)
	}
	return r
}

func needLinuxPkgs(_ *Plan, o Options) *Result {
	if o.LinuxPkgs == nil {
		return &Result{Outcome: "failed", Reason: "no_package_library", Detail: "this worker cannot manage packages here"}
	}
	return nil
}

func linuxPackagesScan(p *Plan, o Options) Result {
	mode, _ := p.Params["mode"].(string)
	var pkgs []LinuxPkgRef
	if mode != "scan" {
		pkgs, _ = linuxPkgRefs(p.Params["packages"])
	}
	dl, _ := p.Params["downloadOnly"].(bool)
	return linuxPkgResult(mode, o.LinuxPkgs.Scan(mode, pkgs, dl), o)
}

func linuxPackagesRefresh(_ *Plan, o Options) Result {
	return linuxPkgResult("refresh", o.LinuxPkgs.Refresh(), o)
}

func linuxPackagesTxn(kind string) func(p *Plan, o Options) Result {
	return func(p *Plan, o Options) Result {
		raw, err := json.Marshal(p.Params["manifest"])
		if err != nil {
			return linuxPkgResult(kind, LinuxPkgOutcome{Outcome: "refused", Reason: "manifest_invalid", Detail: "the manifest does not encode", Result: emptyLinuxResult(kind)}, o)
		}
		bw, _ := bandwidthParam(p.Params["bandwidthKBps"])
		return linuxPkgResult(kind, o.LinuxPkgs.Transaction(raw, bw), o)
	}
}

// linuxTxnInterrupted fills an interrupted download or install's result:
// uncertain, with what the package database shows now and the
// technician's recovery procedure. It only reads; nothing is re-run and
// nothing is repaired (no dpkg --configure -a).
func linuxTxnInterrupted(kind string) func(params map[string]any, o Options, r *Result) {
	return func(params map[string]any, o Options, r *Result) {
		res := emptyLinuxResult(kind)
		res.Recovery = &LinuxRecovery{State: "interrupted", Procedure: "docs/linux-updates.md#recovery"}
		if o.LinuxPkgs != nil {
			if raw, err := json.Marshal(params["manifest"]); err == nil {
				lo := o.LinuxPkgs.Interrupted(raw)
				res = lo.Result
				res.Kind = kind
				if res.Recovery == nil {
					res.Recovery = &LinuxRecovery{State: "interrupted", Procedure: "docs/linux-updates.md#recovery"}
				}
				if lo.Detail != "" {
					r.Detail = inert(r.Detail+". "+lo.Detail, 480)
				}
			}
		}
		b := res.Bounded()
		r.LinuxPackages = &b
	}
}
