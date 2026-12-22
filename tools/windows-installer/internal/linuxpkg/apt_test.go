package linuxpkg

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestDebianScan(t *testing.T) {
	st, run := scanScenario(t, "debian12", true)
	noMisses(t, run)
	if st.Schema != ScanSchema || st.OS.ID != "debian" || st.OS.Family != FamilyDebian || st.OS.VersionID != "12" || st.OS.Codename == nil || *st.OS.Codename != "bookworm" {
		t.Fatalf("os: %+v", st.OS)
	}
	if st.Arch != "x86_64" || st.Virt.Kind != "kvm" || st.Virt.Container == nil || *st.Virt.Container || st.Proxmox != nil {
		t.Fatalf("arch/virt: %s %+v %+v", st.Arch, st.Virt, st.Proxmox)
	}
	if st.PM.Kind != PMApt || st.PM.Version != "2.6.1" || st.PM.Caps.Security != "partial" || !st.PM.Caps.VersionSelect {
		t.Fatalf("pm: %+v", st.PM)
	}
	if st.Refresh.OK == nil || !*st.Refresh.OK || len(st.Refresh.Errors) != 0 {
		t.Fatalf("refresh: %+v", st.Refresh)
	}
	if st.BootID == "" || st.UptimeSec != 86412 {
		t.Fatalf("boot: %q %d", st.BootID, st.UptimeSec)
	}
	if st.Kernel.Running != "6.1.0-18-amd64" || st.Kernel.NewestInstalled == nil || *st.Kernel.NewestInstalled != "6.1.0-21-amd64" {
		t.Fatalf("kernel: %+v", st.Kernel)
	}
	want := map[string]struct {
		sec       *bool
		kernel    bool
		essential bool
		held      bool
	}{
		"libc6":                      {ptr(true), false, false, false},
		"libc-bin":                   {ptr(true), false, true, false},
		"tzdata":                     {ptr(false), false, true, false},
		"openssh-client":             {ptr(true), false, false, false}, // a newer-than-installed version is in bookworm-security
		"linux-image-amd64":          {ptr(true), true, false, false},
		"linux-image-6.1.0-21-amd64": {ptr(true), true, false, false},
		"docker-ce-cli":              {nil, false, false, false}, // a vendor repository: unknown, never "not security"
		"nginx":                      {ptr(true), false, false, true},
	}
	if len(st.Updates) != len(want) {
		t.Fatalf("updates: %d, want %d: %+v", len(st.Updates), len(want), st.Updates)
	}
	for n, w := range want {
		u := findUpdate(st.Updates, n)
		if u == nil {
			t.Fatalf("missing %s", n)
		}
		if (u.Security == nil) != (w.sec == nil) || (u.Security != nil && *u.Security != *w.sec) {
			t.Errorf("%s security = %v, want %v", n, deref(u.Security), deref(w.sec))
		}
		if u.Kernel != w.kernel || u.Essential != w.essential || u.Held != w.held {
			t.Errorf("%s flags kernel=%v essential=%v held=%v", n, u.Kernel, u.Essential, u.Held)
		}
		if u.Severity != nil || len(u.CVEs) != 0 {
			t.Errorf("%s: APT has no severity or CVEs, got %v %v", n, u.Severity, u.CVEs)
		}
	}
	if u := findUpdate(st.Updates, "linux-image-6.1.0-21-amd64"); u.Installed != nil {
		t.Errorf("a new kernel package has no installed version")
	}
	if u := findUpdate(st.Updates, "nginx"); u.Arch != "amd64" {
		t.Errorf("a held update's architecture comes from dpkg: %+v", u)
	}
	if u := findUpdate(st.Updates, "libc6"); u.SizeBytes == nil || *u.SizeBytes != 2757936 || u.Origin == nil || *u.Origin != "Debian" {
		t.Errorf("libc6 size/origin: %+v", u)
	}
	if len(st.Holds) != 2 || st.Holds[0] != (Hold{"nginx", HoldAptMark}) || st.Holds[1] != (Hold{"postgresql-15", HoldPin}) {
		t.Errorf("holds: %+v", st.Holds)
	}
	if st.Reboot.Required == nil || !*st.Reboot.Required || st.Reboot.Mechanism != "/run/reboot-required" {
		t.Errorf("reboot: %+v", st.Reboot)
	}
	if strings.Join(st.RestartServices, ",") != "cron.service,ssh.service" {
		t.Errorf("restart: %v", st.RestartServices)
	}
	if st.Health.PMLock != LockFree || st.Health.PMDbOK == nil || !*st.Health.PMDbOK || st.Health.RootFreeBytes == nil {
		t.Errorf("health: %+v", st.Health)
	}
	if len(st.AutoUpdaters) != 3 {
		t.Errorf("auto-updaters: %+v", st.AutoUpdaters)
	}
	for _, a := range st.AutoUpdaters {
		if a.Active == nil || *a.Active {
			t.Errorf("%s: an armed timer is not a running updater: %+v", a.Name, a)
		}
	}
	sec, unknown := SecurityOnly(st.Updates)
	if len(sec) != 6 || unknown != 1 {
		t.Errorf("security-only: %d known security, %d unknown; want 6 and 1", len(sec), unknown)
	}
	for _, u := range sec {
		if u.Name == "tzdata" || u.Name == "docker-ce-cli" {
			t.Errorf("security-only kept %s", u.Name)
		}
	}
}

func deref(b *bool) string {
	if b == nil {
		return "null"
	}
	if *b {
		return "true"
	}
	return "false"
}

func TestDebianRefreshFailure(t *testing.T) {
	st, run := scanScenario(t, "debian12/refresh-failure", true)
	noMisses(t, run)
	if st.Refresh.OK == nil || *st.Refresh.OK {
		t.Fatalf("a repository that failed is not a successful refresh: %+v", st.Refresh)
	}
	if len(st.Refresh.Errors) < 2 || !hasErr(st.Errors, ErrRefreshFailed) {
		t.Fatalf("errors: %+v / %+v", st.Refresh.Errors, st.Errors)
	}
}

func TestDebianSimulationAndArgv(t *testing.T) {
	e, a, run := envFor(t, "debian12")
	sim, err := a.Simulate(context.Background(), SimRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sim.Ops) != 7 || len(sim.Removals) != 0 {
		t.Fatalf("ops: %+v", sim.Ops)
	}
	m, err := NewManifest(ManifestMeta{EndpointID: "ep-1", Identity: "id-1", PM: PMApt, OS: e.Det.OS, Arch: e.Det.Arch, SimulatedAt: "2026-12-21T12:00:00Z"}, sim, a.Repos(context.Background()))
	if err != nil {
		t.Fatal(err)
	}
	if !m.Kernel || m.Verify() != nil {
		t.Fatalf("manifest: kernel=%v verify=%v", m.Kernel, m.Verify())
	}
	signed := 0
	for _, r := range m.Repos {
		if r.Signed {
			signed++
		}
	}
	if len(m.Repos) == 0 {
		t.Fatalf("no repositories in the manifest")
	}
	c, err := a.InstallArgv(OpsFromManifest(m))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(c.Argv(), " ")
	if !strings.HasPrefix(got, "/usr/bin/apt-get -y -q --no-remove -o Dpkg::Options::=--force-confold install --only-upgrade ") || !c.Install {
		t.Fatalf("install argv: %s", got)
	}
	if strings.Contains(got, "linux-image-6.1.0-21-amd64=") {
		t.Errorf("a new dependency is not named (it would be marked manually installed): %s", got)
	}
	if !strings.Contains(got, " libc6:amd64=2.36-9+deb12u7") || !strings.Contains(got, " tzdata=2025b-0+deb12u1") {
		t.Errorf("pinned versions missing: %s", got)
	}
	d, err := a.DownloadArgv(OpsFromManifest(m))
	if err != nil || !strings.Contains(strings.Join(d.Argv(), " "), "--download-only") || strings.Contains(strings.Join(d.Argv(), " "), "force-confold") {
		t.Fatalf("download argv: %v %v", d.Argv(), err)
	}
	// Nothing was run to build them.
	for _, r := range run.ran {
		if strings.Contains(strings.Join(r.Args, " "), "--only-upgrade") && !strings.Contains(strings.Join(r.Args, " "), "-s") {
			t.Fatalf("an install ran: %v", r.Argv())
		}
	}
	// A hostile value never reaches an argv.
	for _, bad := range []TxnOp{
		{Op: "upgrade", Name: "-o", Arch: "amd64", To: "1"},
		{Op: "upgrade", Name: "pkg;rm", Arch: "amd64", To: "1"},
		{Op: "upgrade", Name: "pkg", Arch: "amd64", To: "--force"},
		{Op: "upgrade", Name: "pkg", Arch: "am d64", To: "1"},
		{Op: "remove", Name: "pkg", Arch: "amd64", To: "1"},
	} {
		if _, err := a.InstallArgv([]TxnOp{bad}); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

func TestDebianSimulationRemovesIsRefused(t *testing.T) {
	_, a, run := envFor(t, "debian12/sim-removes")
	_, err := a.Simulate(context.Background(), SimRequest{})
	var se *SimError
	if !errors.As(err, &se) || se.Code != ErrSimulationRemoves || strings.Join(se.Removals, ",") != "libssl1.1,openssl-legacy" {
		t.Fatalf("got %v", err)
	}
	noMisses(t, run)
}

func TestDebianDependencyChangeBetweenSimulations(t *testing.T) {
	e, a, run := envFor(t, "debian12/dep-change")
	meta := ManifestMeta{EndpointID: "ep-1", Identity: "id-1", PM: PMApt, OS: e.Det.OS, Arch: e.Det.Arch}
	p, _ := NewPkgSpec("openssl", "3.0.15-1~deb12u1", "")
	req := SimRequest{Packages: []PkgSpec{p}}
	s1, err := a.Simulate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	meta.SimulatedAt = "2026-12-21T12:00:00Z"
	approved, _ := NewManifest(meta, s1, a.Repos(context.Background()))
	s2, err := a.Simulate(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	meta.SimulatedAt = "2026-12-21T13:00:00Z"
	fresh, _ := NewManifest(meta, s2, a.Repos(context.Background()))
	same, diff := SameTransaction(approved, fresh)
	if same {
		t.Fatal("a new dependency between simulations was not detected")
	}
	if approved.ManifestSha256 == fresh.ManifestSha256 {
		t.Fatal("hashes match")
	}
	joined := strings.Join(diff, "\n")
	if !strings.Contains(joined, "op added: install libssl3t64.amd64") || !strings.Contains(joined, "op changed: upgrade libssl3.amd64") {
		t.Fatalf("diff: %s", joined)
	}
	// The same simulation twice is the same transaction, whatever the time.
	s3, _ := a.Simulate(context.Background(), req)
	meta.SimulatedAt = "2026-12-21T14:00:00Z"
	again, _ := NewManifest(meta, s3, a.Repos(context.Background()))
	if ok, d := SameTransaction(fresh, again); !ok {
		t.Fatalf("identical simulations differ: %v", d)
	}
	noMisses(t, run)
}

func TestDebianLockedAndLowDisk(t *testing.T) {
	st, run := scanScenario(t, "debian12/locked", false)
	noMisses(t, run)
	if st.Health.PMLock != LockHeld || !hasErr(st.Errors, ErrPMLocked) {
		t.Fatalf("lock: %+v %+v", st.Health, st.Errors)
	}
	pf := Preflight(st.Health, 0, st.AutoUpdaters)
	if !hasErr(pf, ErrPMLocked) {
		t.Fatalf("preflight: %+v", pf)
	}
	st2, run2 := scanScenario(t, "debian12/low-disk", false)
	noMisses(t, run2)
	pf2 := Preflight(st2.Health, 200<<20, st2.AutoUpdaters)
	if !hasErr(pf2, ErrInsufficientDisk) || !hasErr(pf2, ErrInsufficientInode) || !hasErr(pf2, ErrCompetingUpdater) {
		t.Fatalf("preflight: %+v", pf2)
	}
	if hasErr(Preflight(Health{RootFreeBytes: ptr(int64(10 << 30)), VarFreeBytes: ptr(int64(10 << 30)), PMLock: LockFree}, 0, nil), ErrInsufficientDisk) {
		t.Fatal("enough disk refused")
	}
	if !hasErr(Preflight(Health{PMLock: LockFree}, 0, nil), ErrDiskUnknown) {
		t.Fatal("unknown disk is not enough disk")
	}
}

func TestMinimalContainerWithoutSystemd(t *testing.T) {
	st, run := scanScenario(t, "debian12/lxc-minimal", false)
	noMisses(t, run)
	if st.Virt.Kind != "lxc" || st.Virt.Container == nil || !*st.Virt.Container || st.Virt.Privileged == nil || *st.Virt.Privileged {
		t.Fatalf("virt: %+v", st.Virt)
	}
	if st.Reboot.Required != nil || !hasErr(st.Errors, ErrRebootUnknown) {
		t.Fatalf("a container's reboot state is its host's kernel: %+v", st.Reboot)
	}
	if st.RestartServices != nil || !hasErr(st.Errors, ErrRestartUnknown) {
		t.Fatalf("no needrestart: restart services must be unknown, got %v", st.RestartServices)
	}
	if st.Kernel.NewestInstalled != nil {
		t.Fatalf("newest installed kernel in a container: %v", *st.Kernel.NewestInstalled)
	}
	for _, a := range st.AutoUpdaters {
		if strings.HasSuffix(a.Name, ".timer") || strings.HasSuffix(a.Name, ".service") {
			t.Errorf("no systemd, but a unit was reported: %+v", a)
		}
	}
	if len(st.Updates) == 0 {
		t.Fatal("no updates read")
	}
}

func TestUbuntuSecurityPocket(t *testing.T) {
	st, run := scanScenario(t, "ubuntu2404", false)
	noMisses(t, run)
	if st.OS.ID != "ubuntu" || st.OS.Codename == nil || *st.OS.Codename != "noble" || st.PM.Version != "2.7.14build2" {
		t.Fatalf("os: %+v %+v", st.OS, st.PM)
	}
	for n, want := range map[string]string{"openssl": "true", "libssl3t64": "true", "systemd": "false", "snapd": "false"} {
		u := findUpdate(st.Updates, n)
		if u == nil || deref(u.Security) != want {
			t.Errorf("%s: %+v", n, u)
		}
	}
	// snapd's installed version came from noble-security; the candidate is a
	// newer -updates build with no newer security version: not security.
	if st.Reboot.Required == nil || *st.Reboot.Required || st.Reboot.Mechanism != "needrestart" {
		t.Errorf("reboot: %+v", st.Reboot)
	}
	if len(st.RestartServices) != 0 || st.RestartServices == nil {
		t.Errorf("needrestart answered with no services: empty, not unknown: %v", st.RestartServices)
	}
}
