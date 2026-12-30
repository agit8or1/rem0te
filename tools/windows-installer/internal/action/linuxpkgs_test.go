package action

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The Linux package actions (0.259, §261): closed parameters, their risk,
// and what internal/action does around the package library (which is
// faked here; internal/linuxpkg's own tests drive the real steps over
// fixtures).

type fakePkgs struct {
	scans, refreshes, txns, interrupted int
	lastMode                            string
	lastPkgs                            []LinuxPkgRef
	lastManifest                        json.RawMessage
	lastBW                              *int
	out                                 LinuxPkgOutcome
}

func (f *fakePkgs) Scan(mode string, pkgs []LinuxPkgRef, dl bool) LinuxPkgOutcome {
	f.scans++
	f.lastMode, f.lastPkgs = mode, pkgs
	return f.out
}
func (f *fakePkgs) Refresh() LinuxPkgOutcome { f.refreshes++; return f.out }
func (f *fakePkgs) Transaction(m json.RawMessage, bw *int) LinuxPkgOutcome {
	f.txns++
	f.lastManifest, f.lastBW = m, bw
	return f.out
}
func (f *fakePkgs) Interrupted(m json.RawMessage) LinuxPkgOutcome {
	f.interrupted++
	o := LinuxPkgOutcome{Outcome: "uncertain", Reason: "interrupted", Detail: "the package database reports unfinished packages", Result: emptyLinuxResult("install")}
	o.Result.Recovery = &LinuxRecovery{State: "interrupted", Procedure: "docs/linux-updates.md#recovery-apt"}
	return o
}

func testManifest(downloadOnly bool) map[string]any {
	return map[string]any{
		"schema": "rem0te-linux-txn/1", "endpointId": wEndpoint, "identity": SecretSHA256("device-secret"), "pm": "apt",
		"os": map[string]any{"id": "debian", "versionId": "12"}, "arch": "amd64",
		"repos":    []any{map[string]any{"id": "Debian-Security:12/stable-security [amd64]", "origin": "", "signed": false}},
		"ops":      []any{map[string]any{"op": "upgrade", "name": "openssl", "arch": "amd64", "from": "3.0.14-1~deb12u2", "to": "3.0.15-1~deb12u1"}, map[string]any{"op": "install", "name": "openssl-provider-legacy", "arch": "amd64", "from": nil, "to": "3.0.15-1~deb12u1"}},
		"removals": []any{}, "kernel": false, "downloadOnly": downloadOnly, "simulatedAt": "2026-12-21T12:00:00Z",
		"manifestSha256": strings.Repeat("ab", 32),
	}
}

// roundTrip gives params as a verified plan carries them (numbers as float64).
func roundTrip(t *testing.T, v map[string]any) map[string]any {
	b, _ := json.Marshal(v)
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestLinuxPackageParamsAreClosed(t *testing.T) {
	scan := Lookup("linux.packages.scan", 1)
	pk := []any{map[string]any{"name": "openssl", "arch": "amd64", "version": "3.0.15-1~deb12u1"}}
	ok := []map[string]any{
		{"mode": "scan"},
		{"mode": "preview", "downloadOnly": false, "packages": pk},
		{"mode": "preview", "downloadOnly": true, "packages": pk},
		{"mode": "verify", "packages": pk},
	}
	for _, p := range ok {
		if !scan.ParamsOK(roundTrip(t, p)) {
			t.Fatalf("refused %v", p)
		}
	}
	many := []any{}
	for i := 0; i < 201; i++ {
		many = append(many, map[string]any{"name": "p" + strings.Repeat("x", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)), "arch": "amd64", "version": "1.0"})
	}
	bad := []map[string]any{
		{}, {"mode": "scan", "refresh": true}, {"mode": "shell"}, {"mode": "verify", "packages": []any{}},
		{"mode": "preview", "packages": pk},
		{"mode": "preview", "downloadOnly": false, "packages": []any{map[string]any{"name": "openssl;id", "arch": "amd64", "version": "1"}}},
		{"mode": "preview", "downloadOnly": false, "packages": []any{map[string]any{"name": "-oops", "arch": "amd64", "version": "1"}}},
		{"mode": "preview", "downloadOnly": false, "packages": []any{map[string]any{"name": "openssl", "arch": "amd64", "version": "-1"}}},
		{"mode": "preview", "downloadOnly": false, "packages": []any{map[string]any{"name": "openssl", "arch": "amd64", "version": "1", "extra": "x"}}},
		{"mode": "verify", "packages": append(append([]any{}, pk...), pk...)},
		{"mode": "verify", "packages": many},
	}
	for _, p := range bad {
		if scan.ParamsOK(roundTrip(t, p)) {
			t.Fatalf("accepted %v", p)
		}
	}
	if !Lookup("linux.packages.refresh", 1).ParamsOK(map[string]any{}) || Lookup("linux.packages.refresh", 1).ParamsOK(map[string]any{"repo": "x"}) {
		t.Fatal("refresh params")
	}
	inst, dl := Lookup("linux.packages.install", 1), Lookup("linux.packages.download", 1)
	kb := 500
	if !inst.ParamsOK(roundTrip(t, map[string]any{"manifest": testManifest(false), "bandwidthKBps": nil})) || !inst.ParamsOK(roundTrip(t, map[string]any{"manifest": testManifest(false), "bandwidthKBps": kb})) {
		t.Fatal("install params refused")
	}
	if !dl.ParamsOK(roundTrip(t, map[string]any{"manifest": testManifest(true), "bandwidthKBps": nil})) {
		t.Fatal("download params refused")
	}
	mut := func(f func(m map[string]any)) map[string]any {
		m := testManifest(false)
		f(m)
		return roundTrip(t, map[string]any{"manifest": m, "bandwidthKBps": nil})
	}
	for name, p := range map[string]map[string]any{
		"a download-only manifest":   roundTrip(t, map[string]any{"manifest": testManifest(true), "bandwidthKBps": nil}),
		"a removal":                  mut(func(m map[string]any) { m["removals"] = []any{"libc6"} }),
		"no hash":                    mut(func(m map[string]any) { delete(m, "manifestSha256") }),
		"an extra key":               mut(func(m map[string]any) { m["argv"] = []any{"sh", "-c", "id"} }),
		"another schema":             mut(func(m map[string]any) { m["schema"] = "rem0te-linux-txn/2" }),
		"a remove op":                mut(func(m map[string]any) { m["ops"].([]any)[0].(map[string]any)["op"] = "remove" }),
		"no upgrade":                 mut(func(m map[string]any) { m["ops"] = m["ops"].([]any)[1:] }),
		"a bad version":              mut(func(m map[string]any) { m["ops"].([]any)[0].(map[string]any)["to"] = "1.0 && reboot" }),
		"an unknown package manager": mut(func(m map[string]any) { m["pm"] = "pip" }),
		"a bandwidth out of range":   roundTrip(t, map[string]any{"manifest": testManifest(false), "bandwidthKBps": 1000001}),
		"a fractional bandwidth":     roundTrip(t, map[string]any{"manifest": testManifest(false), "bandwidthKBps": 1.5}),
		"a missing bandwidth":        roundTrip(t, map[string]any{"manifest": testManifest(false)}),
	} {
		if inst.ParamsOK(p) {
			t.Fatalf("install accepted %s", name)
		}
	}
	if dl.ParamsOK(roundTrip(t, map[string]any{"manifest": testManifest(false), "bandwidthKBps": nil})) {
		t.Fatal("download accepted an install manifest")
	}
}

func TestLinuxPackageRisk(t *testing.T) {
	for id, want := range map[string]string{"linux.packages.scan": "low", "linux.packages.refresh": "low", "linux.packages.download": "high", "linux.packages.install": "high"} {
		a := Lookup(id, 1)
		if a == nil || !a.Linux || a.MaxTargets != 1 || a.Risk(3, 1) != want || a.Risk(1, 1) != want {
			t.Fatalf("%s: %+v", id, a)
		}
	}
}

func pkgPlan(action string, params map[string]any, high bool) map[string]any {
	p := linuxPlan()
	p["action"] = map[string]any{"id": action, "version": 1}
	p["params"] = params
	if high {
		p["policy"] = map[string]any{"risk": "high", "approvalsRequired": 2, "customerSignoff": false}
		signed := p["signedAt"]
		p["approvers"] = []any{
			map[string]any{"userId": "user-approver1", "name": "Olivia", "role": "approver", "credentialSha256": selfSHA, "at": signed},
			map[string]any{"userId": "user-approver2", "name": "Priya", "role": "approver", "credentialSha256": selfSHA, "at": signed},
		}
	}
	return p
}

func TestInstallNeedsTwoApproversAndRunsTheApprovedManifest(t *testing.T) {
	f, _, opts := workerFixture(t)
	fp := &fakePkgs{out: LinuxPkgOutcome{Outcome: "succeeded", Detail: "installed and verified", Result: emptyLinuxResult("install")}}
	ok := true
	fp.out.Result.Verified = &ok
	o := opts()
	o.LinuxPkgs = fp
	params := map[string]any{"manifest": testManifest(false), "bandwidthKBps": 250}
	// One approver is not enough, whatever the plan claims.
	low := pkgPlan("linux.packages.install", params, false)
	expect(t, runWith(t, f, o, f.envelope(low, nil)), "refused", "risk_understated")
	if fp.txns != 0 {
		t.Fatal("a refused plan ran")
	}
	f2, _, opts2 := workerFixture(t)
	o2 := opts2()
	o2.LinuxPkgs = fp
	r := runWith(t, f2, o2, f2.envelope(pkgPlan("linux.packages.install", params, true), nil))
	expect(t, r, "succeeded", "")
	if fp.txns != 1 || fp.lastBW == nil || *fp.lastBW != 250 || !strings.Contains(string(fp.lastManifest), `"manifestSha256":"abab`) {
		t.Fatalf("txn %d bw %v manifest %s", fp.txns, fp.lastBW, fp.lastManifest)
	}
	if r.LinuxPackages == nil || r.LinuxPackages.Kind != "install" || r.LinuxPackages.Verified == nil || r.Signed == nil {
		t.Fatalf("result %+v", r)
	}
	b, _ := json.Marshal(r.LinuxPackages)
	for _, k := range []string{`"manifest":null`, `"changes":[]`, `"preflight":[]`, `"before":[]`, `"packages":[]`, `"recovery":null`, `"restartServices":null`} {
		if !strings.Contains(string(b), k) {
			t.Fatalf("%s missing from %s", k, b)
		}
	}
}

func TestAnInterruptedInstallIsUncertainNeverRerun(t *testing.T) {
	f, _, opts := workerFixture(t)
	fp := &fakePkgs{}
	o := opts()
	o.LinuxPkgs = fp
	params := map[string]any{"manifest": testManifest(false), "bandwidthKBps": nil}
	// The worker died while the package manager was running: the journal says executing.
	dir := filepath.Join(o.StateDir, "actions", "journal")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	j, _ := json.Marshal(journal{JobID: job, State: "executing", At: time.Now().UTC().Format(time.RFC3339), ActionID: "linux.packages.install", ActionVersion: 1, Params: roundTrip(t, params)})
	if err := os.WriteFile(filepath.Join(dir, job+".json"), j, 0o600); err != nil {
		t.Fatal(err)
	}
	r := runWith(t, f, o, f.envelope(pkgPlan("linux.packages.install", params, true), nil))
	expect(t, r, "uncertain", "interrupted")
	if fp.txns != 0 || fp.interrupted != 1 {
		t.Fatalf("re-ran: txns %d interrupted %d", fp.txns, fp.interrupted)
	}
	if r.LinuxPackages == nil || r.LinuxPackages.Recovery == nil || r.LinuxPackages.Recovery.State != "interrupted" || r.LinuxPackages.Recovery.Procedure != "docs/linux-updates.md#recovery-apt" {
		t.Fatalf("recovery %+v", r.LinuxPackages)
	}
	if !strings.Contains(r.Detail, "will not run it again") {
		t.Fatalf("detail %q", r.Detail)
	}
}

func TestScanModesReachTheLibraryAndOutcomesAreClosed(t *testing.T) {
	f, _, opts := workerFixture(t)
	fp := &fakePkgs{out: LinuxPkgOutcome{Outcome: "exploded", Result: emptyLinuxResult("preview")}}
	o := opts()
	o.LinuxPkgs = fp
	pk := []any{map[string]any{"name": "openssl", "arch": "amd64", "version": "3.0.15-1~deb12u1"}}
	r := runWith(t, f, o, f.envelope(pkgPlan("linux.packages.scan", map[string]any{"mode": "preview", "downloadOnly": false, "packages": pk}, false), nil))
	if fp.scans != 1 || fp.lastMode != "preview" || len(fp.lastPkgs) != 1 || fp.lastPkgs[0].Version != "3.0.15-1~deb12u1" {
		t.Fatalf("scan %d %s %+v", fp.scans, fp.lastMode, fp.lastPkgs)
	}
	// An outcome outside the closed list is a failure, never a success.
	expect(t, r, "failed", "no_outcome")
	// No library: refused before journaling, nothing runs.
	f2, _, opts2 := workerFixture(t)
	r2 := runWith(t, f2, opts2(), f2.envelope(pkgPlan("linux.packages.refresh", map[string]any{}, false), nil))
	expect(t, r2, "failed", "no_package_library")
}

func TestLinuxResultIsBounded(t *testing.T) {
	r := emptyLinuxResult("refresh")
	long := strings.Repeat("x", 1000)
	r.Changes = make([]string, 80)
	for i := range r.Changes {
		r.Changes[i] = long
	}
	r.Refresh = &LinuxRefresh{Repos: make([]LinuxRepoRefresh, 70), Errors: []string{long}}
	b := r.Bounded()
	if len(b.Changes) != 50 || len(b.Changes[0]) > 300 || len(b.Refresh.Repos) != 50 || len(b.Refresh.Errors[0]) > 300 || string(b.Manifest) != "null" {
		t.Fatalf("bounded: %d %d %d", len(b.Changes), len(b.Changes[0]), len(b.Refresh.Repos))
	}
}
