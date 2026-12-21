package action

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Uninstalling an installed Windows update (0.252, §253):
// windows.update.uninstall@1 against a fake servicing stack. The refusals
// run nothing; success is claimed only when DISM's own list afterwards no
// longer shows the package installed; anything it cannot read afterwards is
// uncertain, and a removal Windows finishes at the next restart is
// restart_required, never succeeded.

type fakePkg struct {
	ID, State, Release string
	// Manifest is the .mum's text; "" means it cannot be read.
	Manifest string
}

type fakeServicing struct {
	pkgs []fakePkg
	// listFails: the list errors; listFailsAfter: it errors from the Nth call on (1-based).
	listFails      bool
	listFailsAfter int
	lists          int
	// what the removal does
	exit     int
	runErr   error
	timeout  bool
	noEffect bool
	pending  bool
	removed  []string
	manReads int
}

func (s *fakeServicing) PackageTable() ([]byte, error) {
	s.lists++
	if s.listFails || (s.listFailsAfter > 0 && s.lists >= s.listFailsAfter) {
		return nil, errors.New("Error: 740 Elevated permissions are required to run DISM.")
	}
	var b strings.Builder
	b.WriteString("Deployment Image Servicing and Management tool\nVersion: 10.0.26100.1\n\nPackages listing:\n\n")
	b.WriteString("------------------------------------------------------- | -------------- | --------------- | -----------------\n")
	b.WriteString("Package Identity                                        | State          | Release Type    | Install Time\n")
	b.WriteString("------------------------------------------------------- | -------------- | --------------- | -----------------\n")
	for _, p := range s.pkgs {
		fmt.Fprintf(&b, "%-55s | %-14s | %-15s | 1/14/2026 9:12 AM\r\n", p.ID, p.State, p.Release)
	}
	b.WriteString("\nThe operation completed successfully.\n")
	return []byte(b.String()), nil
}

func (s *fakeServicing) Manifest(id string, max int) ([]byte, error) {
	s.manReads++
	for _, p := range s.pkgs {
		if p.ID == id {
			if p.Manifest == "" {
				return nil, errors.New("Access is denied.")
			}
			return []byte(p.Manifest), nil
		}
	}
	return nil, errors.New("The system cannot find the file specified.")
}

type fakeTimeout struct{}

func (fakeTimeout) Error() string { return "timed out" }
func (fakeTimeout) Timeout() bool { return true }

func (s *fakeServicing) RemovePackage(id string, _ time.Duration) (int, []byte, error) {
	if !PackageIdentityRE.MatchString(id) {
		return -1, nil, errors.New("bad identity reached RemovePackage")
	}
	s.removed = append(s.removed, id)
	if s.runErr != nil {
		return -1, nil, s.runErr
	}
	if s.timeout {
		return -1, nil, fakeTimeout{}
	}
	if s.noEffect || s.exit != 0 && s.exit != 3010 {
		return s.exit, []byte("Error: 0x800f0825\r\nThe package could not be uninstalled."), nil
	}
	for i := range s.pkgs {
		if s.pkgs[i].ID == id {
			if s.pending || s.exit == 3010 {
				s.pkgs[i].State = StateUninstallPending
			} else {
				s.pkgs = append(s.pkgs[:i], s.pkgs[i+1:]...)
			}
			break
		}
	}
	return s.exit, nil, nil
}

func mum(kb, release, permanence string) string {
	perm := ""
	if permanence != "" {
		perm = ` permanence="` + permanence + `"`
	}
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v3" manifestVersion="1.0" displayName="default" company="Microsoft Corporation" copyright="Microsoft Corporation"` + perm + ` supportInformation="https://support.microsoft.com/help/` + strings.TrimPrefix(kb, "KB") + `">
  <assemblyIdentity name="Package_for_RollupFix" version="26100.2894.1.10" language="neutral" processorArchitecture="amd64" publicKeyToken="31bf3856ad364e35" buildType="release"/>
  <package identifier="` + kb + `" releaseType="` + release + `" restart="possible" targetPartition="MainOS" binaryPartition="false">
    <parent integrate="separate" disposition="detect"><assemblyIdentity name="Microsoft-Windows-Foundation-Package"/></parent>
  </package>
</assembly>`
}

const (
	lcuID = "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2894.1.10"
	ssuID = "Package_for_ServicingStack_2890~31bf3856ad364e35~amd64~~26100.2890.1.1"
	netID = "Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9294.1"
	lcuKB = "KB5050009"
	ssuKB = "KB5050412"
)

// A combined SSU + LCU as DISM lists it once installed: the cumulative update
// (removable), its servicing stack (permanent), a .NET rollup, and Windows'
// own feature and language packages.
func combined() *fakeServicing {
	return &fakeServicing{pkgs: []fakePkg{
		{ID: "Microsoft-Windows-Foundation-Package~31bf3856ad364e35~amd64~~10.0.26100.1", State: "Installed", Release: "Foundation", Manifest: mum("", "Foundation", "permanent")},
		{ID: "Microsoft-Windows-Client-LanguagePack-Package~31bf3856ad364e35~amd64~en-US~10.0.26100.1", State: "Installed", Release: "Language Pack", Manifest: mum("", "Language Pack", "")},
		{ID: ssuID, State: "Installed", Release: "Update", Manifest: mum(ssuKB, "Update", "permanent")},
		{ID: lcuID, State: "Installed", Release: "Security Update", Manifest: mum(lcuKB, "Security Update", "")},
		{ID: "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2605.1.7", State: "Superseded", Release: "Security Update", Manifest: mum("KB5048667", "Security Update", "")},
		{ID: netID, State: "Installed", Release: "Update", Manifest: mum("KB5050187", "Update", "")},
	}}
}

func uninstallPlan(kb string) map[string]any {
	return highPlan(UpdateUninstallAction, map[string]any{"kb": kb})
}

func (f *fixture) runUninstall(plan map[string]any, s *fakeServicing) Result {
	o := f.opts()
	if s != nil {
		o.Servicing = s
	}
	r, err := Run(job, f.envelope(plan, nil), o)
	if err != nil {
		f.t.Fatalf("run: %v", err)
	}
	return r
}

func TestUninstallRemovesTheCumulativeUpdateOfACombinedPackage(t *testing.T) {
	f := newFixture(t)
	s := combined()
	r := f.runUninstall(uninstallPlan(lcuKB), s)
	expect(t, r, "succeeded", "")
	if len(s.removed) != 1 || s.removed[0] != lcuID {
		t.Fatalf("removed %v, want only the cumulative update's package", s.removed)
	}
	if r.Observed["kb"] != lcuKB || r.Observed["stateBefore"] != "Installed" || r.Observed["stateAfter"] != "absent" || r.Observed["effective"] != "true" || r.Observed["permanent"] != "false" {
		t.Fatalf("observed %v", r.Observed)
	}
	// A replay reports the recorded result and runs nothing again.
	r2 := f.runUninstall(uninstallPlan(lcuKB), s)
	if r2.Outcome != "succeeded" || len(s.removed) != 1 {
		t.Fatalf("replay ran again: %v, removed %v", r2.Outcome, s.removed)
	}
}

func TestUninstallRefusals(t *testing.T) {
	cases := []struct {
		name, kb, outcome, reason string
		s                         func() *fakeServicing
	}{
		{"the servicing stack of a combined package is permanent", ssuKB, "refused", "permanent", combined},
		{"a package named ServicingStack is refused even unmarked", "KB5050413", "refused", "permanent", func() *fakeServicing {
			return &fakeServicing{pkgs: []fakePkg{{ID: "Package_for_ServicingStack_9~31bf3856ad364e35~amd64~~26100.9.1.1", State: "Installed", Release: "Update", Manifest: mum("KB5050413", "Update", "")}}}
		}},
		{"a package marked permanent", "KB5050187", "refused", "permanent", func() *fakeServicing {
			s := combined()
			s.pkgs[5].Manifest = mum("KB5050187", "Update", "permanent")
			return s
		}},
		{"a KB no package names (Defender, Office, driver, or removed already)", "KB2267602", "refused", "not_found", combined},
		{"a superseded update", "KB5048667", "refused", "not_installed", combined},
		{"an install still pending", lcuKB, "refused", "not_installed", func() *fakeServicing {
			s := combined()
			s.pkgs[3].State = StateInstallPending
			return s
		}},
		{"two installed packages for one KB", lcuKB, "refused", "ambiguous", func() *fakeServicing {
			s := combined()
			s.pkgs = append(s.pkgs, fakePkg{ID: "Package_for_RollupFix_wow64~31bf3856ad364e35~amd64~~26100.2894.1.10", State: "Installed", Release: "Security Update", Manifest: mum(lcuKB, "Security Update", "")})
			return s
		}},
		{"its manifest cannot be read", "KB5050999", "refused", "manifest_unreadable", func() *fakeServicing {
			return &fakeServicing{pkgs: []fakePkg{{ID: "Package_for_KB5050999~31bf3856ad364e35~amd64~~10.0.1.0", State: "Installed", Release: "Update"}}}
		}},
		{"not an update (a feature pack named for the KB)", "KB5050777", "refused", "not_an_update", func() *fakeServicing {
			return &fakeServicing{pkgs: []fakePkg{{ID: "Package_for_KB5050777~31bf3856ad364e35~amd64~~10.0.1.0", State: "Installed", Release: "Feature Pack", Manifest: mum("KB5050777", "Feature Pack", "")}}}
		}},
		{"the package list cannot be read", lcuKB, "not_executed", "servicing_unreadable", func() *fakeServicing {
			s := combined()
			s.listFails = true
			return s
		}},
		{"already marked for removal: restart pending, nothing run", lcuKB, "restart_required", "uninstall_pending", func() *fakeServicing {
			s := combined()
			s.pkgs[3].State = StateUninstallPending
			return s
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			s := c.s()
			r := f.runUninstall(uninstallPlan(c.kb), s)
			expect(t, r, c.outcome, c.reason)
			if len(s.removed) != 0 {
				t.Fatalf("ran DISM after a refusal: %v", s.removed)
			}
			if r.Outcome == "succeeded" {
				t.Fatal("a refusal reported success")
			}
		})
	}
}

func TestUninstallPlanRefusals(t *testing.T) {
	cases := []struct {
		name, reason string
		plan         func() map[string]any
	}{
		{"direct mode", "direct_not_allowed", func() map[string]any { return direct(uninstallPlan(lcuKB), "high") }},
		{"one approver", "too_few_approvals", func() map[string]any {
			p := uninstallPlan(lcuKB)
			p["approvers"] = p["approvers"].([]any)[:1]
			return p
		}},
		{"low risk claimed", "risk_understated", func() map[string]any {
			p := uninstallPlan(lcuKB)
			p["policy"] = map[string]any{"risk": "low", "approvalsRequired": 2, "customerSignoff": false}
			return p
		}},
	}
	for _, kb := range []string{"5050009", "kb5050009", "KB505", "KB0050009", "KB123456789", "KB5050009 /quiet", "KB5050009;calc", "KB5050009\n", `..\KB5050009`, "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2894.1.10"} {
		kb := kb
		cases = append(cases, struct {
			name, reason string
			plan         func() map[string]any
		}{"kb " + fmt.Sprintf("%q", kb), "params_not_allowed", func() map[string]any { return uninstallPlan(kb) }})
	}
	cases = append(cases, struct {
		name, reason string
		plan         func() map[string]any
	}{"an extra parameter", "params_not_allowed", func() map[string]any {
		return highPlan(UpdateUninstallAction, map[string]any{"kb": lcuKB, "package": lcuID})
	}}, struct {
		name, reason string
		plan         func() map[string]any
	}{"a number for the KB", "params_not_allowed", func() map[string]any {
		return highPlan(UpdateUninstallAction, map[string]any{"kb": 5050009})
	}})
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			s := combined()
			r := f.runUninstall(c.plan(), s)
			expect(t, r, "refused", c.reason)
			if len(s.removed) != 0 || s.lists != 0 {
				t.Fatalf("touched the servicing stack: lists %d removed %v", s.lists, s.removed)
			}
		})
	}
	// An agent without the servicing stack fails, final, and touches nothing.
	f := newFixture(t)
	expect(t, f.runUninstall(uninstallPlan(lcuKB), nil), "failed", "no_servicing")
}

func TestUninstallNeverClaimsWhatItDidNotSee(t *testing.T) {
	cases := []struct {
		name, outcome, reason string
		mod                   func(*fakeServicing)
	}{
		{"DISM asks for a restart (3010)", "restart_required", "restart_pending", func(s *fakeServicing) { s.exit = 3010 }},
		{"left Uninstall Pending", "restart_required", "restart_pending", func(s *fakeServicing) { s.pending = true }},
		{"the list cannot be read afterwards", "uncertain", "unverified", func(s *fakeServicing) { s.listFailsAfter = 3 }},
		{"DISM fails and it is still installed", "failed", "uninstall_failed", func(s *fakeServicing) { s.exit = -2146498523 }},
		{"DISM says success and it is still installed", "failed", "not_effective", func(s *fakeServicing) { s.noEffect = true }},
		{"DISM cannot be run", "failed", "uninstall_failed", func(s *fakeServicing) { s.runErr = errors.New("file not found") }},
		{"DISM times out", "uncertain", "timeout", func(s *fakeServicing) { s.timeout = true }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			s := combined()
			c.mod(s)
			r := f.runUninstall(uninstallPlan(lcuKB), s)
			expect(t, r, c.outcome, c.reason)
			if r.Observed["effective"] == "true" || strings.Contains(r.Detail, "uninstalled:") {
				t.Fatalf("claimed removal: %+v", r)
			}
			if len(s.removed) != 1 {
				t.Fatalf("removed %v", s.removed)
			}
		})
	}
}

func TestUninstallCatalogEntry(t *testing.T) {
	a := Lookup(UpdateUninstallAction, 1)
	if a == nil || a.Risk(1, 1) != "high" || a.MaxTargets != 1 || !a.Repeatable || a.Rollback.Kind != RollbackNone || a.Precheck == nil {
		t.Fatalf("catalog entry %+v", a)
	}
	if in := Lookup("windows.update.install", 1); in.Rollback.Kind != RollbackInverse || in.Rollback.Via != UpdateUninstallAction {
		t.Fatalf("install's rollback %+v", in.Rollback)
	}
	if got := strings.Join(DismRemoveArgs(lcuID), " "); got != "/English /Online /Remove-Package /PackageName:"+lcuID+" /Quiet /NoRestart" {
		t.Fatalf("remove args %q", got)
	}
}

func TestParseDismPackagesSkipsWhatIsNotARow(t *testing.T) {
	raw := "Package Identity | State | Release Type | Install Time\n----|----|----|----\n" +
		lcuID + " | Installed | Security Update | 1/1/2026\n" +
		`..\..\Windows\System32\evil | Installed | Update | x` + "\n" +
		"no pipes here\n" +
		"Package_for_KB1~31bf3856ad364e35~amd64~~1.0 | Staged | Update | x\r\n"
	got := ParseDismPackages([]byte(raw))
	if len(got) != 2 || got[0].Identity != lcuID || got[0].State != "Installed" || got[0].ReleaseType != "Security Update" || got[1].State != "Staged" {
		t.Fatalf("rows %+v", got)
	}
}

func TestParseServicingManifest(t *testing.T) {
	m, err := ParseServicingManifest([]byte(mum(lcuKB, "Security Update", "")))
	if err != nil || m.KB != lcuKB || m.ReleaseType != "Security Update" || m.Permanent {
		t.Fatalf("%+v %v", m, err)
	}
	m, err = ParseServicingManifest([]byte(mum(ssuKB, "Update", "permanent")))
	if err != nil || !m.Permanent || m.KB != ssuKB {
		t.Fatalf("%+v %v", m, err)
	}
	if _, err := ParseServicingManifest([]byte(`<assembly></assembly>`)); err == nil {
		t.Fatal("a manifest with no package was accepted")
	}
	if m, _ := ParseServicingManifest([]byte(`<assembly><package identifier="Microsoft-Windows-Foo" releaseType="Update"/></assembly>`)); m.KB != "" {
		t.Fatalf("a non-KB identifier was taken for a KB: %q", m.KB)
	}
}

// Interrupted mid-removal: the journal says executing; the agent reports
// uncertain with what it lists now and runs nothing again.
func TestUninstallInterruptedIsUncertain(t *testing.T) {
	s := combined()
	got := updateUninstallInterrupted(map[string]any{"kb": lcuKB}, Options{Servicing: s})
	if got["kb"] != lcuKB || got["statesNow"] != "Installed" {
		t.Fatalf("%v", got)
	}
	if updateUninstallInterrupted(map[string]any{"kb": "nope"}, Options{Servicing: s}) != nil {
		t.Fatal("bad params were read")
	}
}
