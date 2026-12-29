package action

import (
	"errors"
	"strings"
	"testing"
)

// linux.rustdesk.reinstall@1 (0.315.1, ra.linux-reinstall): the signed
// release is read again on the worker and must be the plan's; the package is
// kept only with its signed digest; the password is drawn, escrowed and set
// only after the package database shows the version; never direct.

type fakeRDPkgs struct {
	rel        RustdeskRelease
	relErr     error
	fetchErr   error
	installErr error
	fetched    []RustdeskRelease
	installed  []string
}

func (f *fakeRDPkgs) SignedRustdeskRelease() (RustdeskRelease, error) { return f.rel, f.relErr }
func (f *fakeRDPkgs) FetchRustdeskPackage(rel RustdeskRelease) (string, error) {
	f.fetched = append(f.fetched, rel)
	if f.fetchErr != nil {
		return "", f.fetchErr
	}
	return "/var/lib/rem0te-worker/rustdesk-package/rustdesk-" + rel.Version + "-" + rel.Arch + ".deb", nil
}
func (f *fakeRDPkgs) InstallRustdeskPackage(path, version string) (string, error) {
	f.installed = append(f.installed, path+"@"+version)
	if f.installErr != nil {
		return "", f.installErr
	}
	return version, nil
}

var (
	rdSHAx = strings.Repeat("a1", 32)
	rdSHAa = strings.Repeat("b2", 32)
)

func reinstallParams(t *testing.T) ([]byte, map[string]any) {
	priv, p := escrowPair(t)
	p["version"] = "1.4.9"
	p["sha256"] = map[string]any{"x86_64": rdSHAx, "aarch64": rdSHAa}
	return priv, p
}

func reinstallPlan(params map[string]any) map[string]any {
	p := rustdeskPlan(params)
	p["action"] = map[string]any{"id": RustdeskReinstallAction, "version": 1}
	return p
}

func runReinstall(t *testing.T, plan map[string]any, rd *fakeRustdesk, pk *fakeRDPkgs) Result {
	t.Helper()
	f, _, opts := workerFixture(t)
	o := opts()
	if rd != nil {
		o.Rustdesk = rd
	}
	if pk != nil {
		o.RustdeskPkgs = pk
	}
	return runWith(t, f, o, f.envelope(plan, nil))
}

func TestRustdeskReinstallInstallsTheSignedPackageThenEscrowsTheNewPassword(t *testing.T) {
	priv, params := reinstallParams(t)
	rd := &fakeRustdesk{installed: true}
	pk := &fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: rdSHAx}}
	r := runReinstall(t, reinstallPlan(params), rd, pk)
	expect(t, r, "succeeded", "")
	if len(pk.fetched) != 1 || pk.fetched[0].SHA256 != rdSHAx || len(pk.installed) != 1 || !strings.HasSuffix(pk.installed[0], "rustdesk-1.4.9-x86_64.deb@1.4.9") {
		t.Fatalf("fetched %v installed %v", pk.fetched, pk.installed)
	}
	if r.Rustdesk == nil || !r.Rustdesk.Set || r.Rustdesk.Escrow == nil || r.Rustdesk.Installed != "1.4.9" || len(rd.got) != 1 {
		t.Fatalf("result %+v", r.Rustdesk)
	}
	pw, err := OpenEscrow(*r.Rustdesk.Escrow, priv, EscrowAAD(job, wEndpoint, RustdeskEscrowAccount, params["escrowKid"].(string)))
	if err != nil || string(pw) != string(rd.got[0]) || strings.Contains(r.Detail, string(pw)) || r.Signed == nil {
		t.Fatalf("the escrow does not open to the applied password, or it leaked: %v", err)
	}
}

func TestRustdeskReinstallRefusesWhatIsNotTheSignedRelease(t *testing.T) {
	_, params := reinstallParams(t)
	for name, c := range map[string]struct {
		pk     *fakeRDPkgs
		reason string
		out    string
	}{
		"another version":      {&fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.8", Arch: "x86_64", SHA256: rdSHAx}}, "rustdesk_release_changed", "refused"},
		"another digest":       {&fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: strings.Repeat("c3", 32)}}, "rustdesk_release_changed", "refused"},
		"paused":               {&fakeRDPkgs{relErr: ErrUpdatesPaused}, "paused", "refused"},
		"unreadable":           {&fakeRDPkgs{relErr: errors.New("no signed target")}, "release_unavailable", "failed"},
		"a digest that misses": {&fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: rdSHAx}, fetchErr: errors.New("digest_mismatch")}, "download_failed", "failed"},
	} {
		rd := &fakeRustdesk{installed: true}
		r := runReinstall(t, reinstallPlan(params), rd, c.pk)
		if r.Outcome != c.out || r.Reason != c.reason || len(rd.got) != 0 || len(c.pk.installed) != 0 {
			t.Fatalf("%s: %s %s (%s); set %d installed %v", name, r.Outcome, r.Reason, r.Detail, len(rd.got), c.pk.installed)
		}
	}
	// No package for this architecture in the release: refused, nothing fetched.
	_, p2 := reinstallParams(t)
	p2["sha256"] = map[string]any{"x86_64": "", "aarch64": rdSHAa}
	pk := &fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: ""}}
	expect(t, runReinstall(t, reinstallPlan(p2), &fakeRustdesk{installed: true}, pk), "refused", "no_package_for_arch")
	if len(pk.fetched) != 0 {
		t.Fatal("fetched without a digest")
	}
}

func TestRustdeskReinstallInstallFailureSetsNoPassword(t *testing.T) {
	_, params := reinstallParams(t)
	rd := &fakeRustdesk{installed: true}
	pk := &fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: rdSHAx}, installErr: errors.New("package_manager_failed: apt-get exited 100")}
	r := runReinstall(t, reinstallPlan(params), rd, pk)
	expect(t, r, "uncertain", "install_failed")
	if len(rd.got) != 0 || r.Rustdesk == nil || r.Rustdesk.Escrow != nil || r.Rustdesk.Set {
		t.Fatalf("a password was drawn or set after a failed install: %+v", r.Rustdesk)
	}
	// rustdesk --password refuses after the install: uncertain, the escrow reported unconfirmed.
	pk2 := &fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: rdSHAx}}
	r = runReinstall(t, reinstallPlan(params), &fakeRustdesk{installed: true, err: errors.New("rustdesk --password exited 1")}, pk2)
	expect(t, r, "uncertain", "set_failed")
	if r.Rustdesk == nil || r.Rustdesk.Set || r.Rustdesk.Escrow == nil || r.Rustdesk.Installed != "1.4.9" {
		t.Fatalf("result %+v", r.Rustdesk)
	}
}

func TestRustdeskReinstallParamsAndDirectMode(t *testing.T) {
	_, params := reinstallParams(t)
	a := Lookup(RustdeskReinstallAction, 1)
	if a == nil || !a.Linux || a.MaxTargets != 1 || a.Risk(1, 1) != "high" || !a.ParamsOK(params) {
		t.Fatalf("%+v", a)
	}
	for name, mut := range map[string]func(p map[string]any){
		"a URL":            func(p map[string]any) { p["url"] = "https://example.com/x.deb" },
		"a version":        func(p map[string]any) { p["version"] = "1.4.9; reboot" },
		"no digest":        func(p map[string]any) { p["sha256"] = map[string]any{"x86_64": "", "aarch64": ""} },
		"a third arch":     func(p map[string]any) { p["sha256"] = map[string]any{"x86_64": rdSHAx, "aarch64": rdSHAa, "armv7": rdSHAa} },
		"a short digest":   func(p map[string]any) { p["sha256"] = map[string]any{"x86_64": "abc", "aarch64": ""} },
		"another key's id": func(p map[string]any) { p["escrowKid"] = "0000000000000000" },
		"a path":           func(p map[string]any) { p["path"] = "/tmp/x.deb" },
	} {
		_, p := reinstallParams(t)
		mut(p)
		if a.ParamsOK(p) {
			t.Fatalf("accepted %s", name)
		}
	}
	direct := reinstallPlan(params)
	direct["policy"] = map[string]any{"risk": "high", "approvalsRequired": 0, "customerSignoff": false, "approval": "direct"}
	direct["approvers"] = []any{}
	pk := &fakeRDPkgs{rel: RustdeskRelease{Version: "1.4.9", Arch: "x86_64", SHA256: rdSHAx}}
	r := runReinstall(t, direct, &fakeRustdesk{installed: true}, pk)
	if r.Outcome != "refused" || len(pk.fetched) != 0 {
		t.Fatalf("a direct plan: %+v", r)
	}
	expect(t, runReinstall(t, reinstallPlan(params), &fakeRustdesk{installed: true}, nil), "failed", "no_rustdesk_host")
}
