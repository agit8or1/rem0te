package action

import (
	"strings"
	"testing"
)

// linux.software.install@1 and uninstall@1 (0.315, pm.linux-new-package-install):
// closed parameters, never direct, two approvers, and what internal/action
// does around the package library (faked; internal/linuxpkg's pkgchange_test
// drives the real steps over fixtures).

var softwareCalls []string

func (f *fakePkgs) Software(op, name, edition string) LinuxPkgOutcome {
	f.txns++
	softwareCalls = append(softwareCalls, op+" "+name+" "+edition)
	return f.out
}

func (f *fakePkgs) SoftwareInterrupted(op, name, edition string) LinuxPkgOutcome {
	f.interrupted++
	o := LinuxPkgOutcome{Outcome: "uncertain", Reason: "interrupted", Detail: "the package database reports " + name + " half-installed", Result: emptyLinuxResult(LinuxSoftwareKind(op))}
	o.Result.Recovery = &LinuxRecovery{State: "interrupted", Procedure: "docs/linux-updates.md#recovery-apt"}
	return o
}

func TestLinuxSoftwareParamsAreClosed(t *testing.T) {
	for _, id := range []string{LinuxSoftwareInstallAction, LinuxSoftwareUninstallAction} {
		a := Lookup(id, 1)
		if a == nil || !a.Linux || a.MaxTargets != 1 || a.Risk(1, 1) != "high" || a.Risk(3, 1) != "high" || !a.Repeatable || a.Rollback.Kind != RollbackInverse {
			t.Fatalf("%s: %+v", id, a)
		}
		if !a.ParamsOK(map[string]any{"name": "htop", "edition": "3.2.2-2"}) || !a.ParamsOK(map[string]any{"name": "docker-ce-cli", "edition": "5:26.1.3-1~debian.12~bookworm"}) {
			t.Fatalf("%s refused a package", id)
		}
		for name, p := range map[string]map[string]any{
			"empty":                 {},
			"no edition":            {"name": "htop"},
			"an extra key":          {"name": "htop", "edition": "1", "argv": "x"},
			"a shell token":         {"name": "htop;id", "edition": "1"},
			"a flag as name":        {"name": "-oAPT::x", "edition": "1"},
			"a flag as edition":     {"name": "htop", "edition": "-y"},
			"a space":               {"name": "htop", "edition": "1 2"},
			"a number":              {"name": "htop", "edition": 1.0},
			"the kernel":            {"name": "linux-image-amd64", "edition": "6.1.90-1"},
			"the package manager":   {"name": "dpkg", "edition": "1.21.22"},
			"RustDesk":              {"name": "rustdesk", "edition": "1.4.0"},
			"the worker":            {"name": "rem0te-linux-worker", "edition": "0.315.0"},
			"the init system":       {"name": "systemd", "edition": "252"},
			"a Proxmox VE platform": {"name": "pve-manager", "edition": "8.2.4"},
		} {
			if a.ParamsOK(p) {
				t.Fatalf("%s accepted %s", id, name)
			}
		}
	}
	if Lookup(LinuxSoftwareInstallAction, 1).Rollback.Via != LinuxSoftwareUninstallAction || Lookup(LinuxSoftwareUninstallAction, 1).Rollback.Via != LinuxSoftwareInstallAction {
		t.Fatal("each is the other's inverse")
	}
	for _, x := range Supported() {
		if strings.HasPrefix(x, "linux.software.") {
			t.Fatal("the Windows agent never offers a Linux action")
		}
	}
}

func TestLinuxSoftwareNeedsTwoApproversNeverDirect(t *testing.T) {
	softwareCalls = nil
	params := map[string]any{"name": "htop", "edition": "3.2.2-2"}
	f, _, opts := workerFixture(t)
	fp := &fakePkgs{out: LinuxPkgOutcome{Outcome: "succeeded", Detail: "installed htop 3.2.2-2", Result: emptyLinuxResult("software_install")}}
	ok := true
	fp.out.Result.Verified = &ok
	o := opts()
	o.LinuxPkgs = fp
	expect(t, runWith(t, f, o, f.envelope(pkgPlan(LinuxSoftwareInstallAction, params, false), nil)), "refused", "risk_understated")
	f2, _, opts2 := workerFixture(t)
	o2 := opts2()
	o2.LinuxPkgs = fp
	direct := pkgPlan(LinuxSoftwareInstallAction, params, false)
	direct["policy"] = map[string]any{"risk": "high", "approvalsRequired": 0, "customerSignoff": false, "approval": "direct"}
	direct["approvers"] = []any{}
	r := runWith(t, f2, o2, f2.envelope(direct, nil))
	if r.Outcome != "refused" || fp.txns != 0 {
		t.Fatalf("a direct plan: %+v (ran %d)", r, fp.txns)
	}
	f3, _, opts3 := workerFixture(t)
	o3 := opts3()
	o3.LinuxPkgs = fp
	r = runWith(t, f3, o3, f3.envelope(pkgPlan(LinuxSoftwareInstallAction, params, true), nil))
	expect(t, r, "succeeded", "")
	if strings.Join(softwareCalls, "|") != "install htop 3.2.2-2" || r.LinuxPackages == nil || r.LinuxPackages.Kind != "software_install" || r.Observed["package"] != "htop 3.2.2-2" || r.Signed == nil {
		t.Fatalf("calls %v result %+v", softwareCalls, r)
	}
	f4, _, opts4 := workerFixture(t)
	o4 := opts4()
	o4.LinuxPkgs = fp
	r = runWith(t, f4, o4, f4.envelope(pkgPlan(LinuxSoftwareUninstallAction, map[string]any{"name": "docker-ce-cli", "edition": "5:26.1.3-1~debian.12~bookworm"}, true), nil))
	if r.Outcome != "succeeded" || softwareCalls[len(softwareCalls)-1] != "remove docker-ce-cli 5:26.1.3-1~debian.12~bookworm" || r.LinuxPackages.Kind != "software_uninstall" {
		t.Fatalf("uninstall: %+v %v", r, softwareCalls)
	}
}
