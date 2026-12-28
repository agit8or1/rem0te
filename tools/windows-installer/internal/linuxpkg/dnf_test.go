package linuxpkg

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestRockyDNF4Scan(t *testing.T) {
	st, run := scanScenario(t, "rocky9", true)
	noMisses(t, run)
	if st.OS.ID != "rocky" || st.OS.Family != FamilyRHEL || st.OS.VersionID != "9.9" || st.OS.Codename != nil {
		t.Fatalf("os: %+v", st.OS)
	}
	if st.PM.Kind != PMDnf4 || st.PM.Version != "4.14.0" || st.Virt.Kind != "vmware" {
		t.Fatalf("pm/virt: %+v %+v", st.PM, st.Virt)
	}
	if st.Refresh.OK == nil || !*st.Refresh.OK {
		t.Fatalf("refresh: %+v", st.Refresh)
	}
	ossl := findUpdate(st.Updates, "openssl-libs")
	if ossl == nil || ossl.Security == nil || !*ossl.Security || ossl.Severity == nil || *ossl.Severity != "important" ||
		strings.Join(ossl.CVEs, ",") != "CVE-2024-5535" || len(ossl.Advisories) != 2 || *ossl.Installed != "1:3.0.7-27.el9" || ossl.Candidate != "1:3.2.2-6.el9_5" {
		t.Fatalf("openssl-libs: %+v", ossl)
	}
	k := findUpdate(st.Updates, "kernel")
	if k == nil || !k.Kernel || k.Security == nil || !*k.Security || *k.Severity != "important" || *k.Installed != "5.14.0-427.13.1.el9_4" {
		t.Fatalf("kernel: %+v", k)
	}
	if tz := findUpdate(st.Updates, "tzdata"); tz.Security == nil || *tz.Security {
		t.Errorf("tzdata from a repository with updateinfo and no advisory is not security: %+v", tz)
	}
	if d := findUpdate(st.Updates, "docker-ce-cli"); d.Security != nil {
		t.Errorf("docker-ce-stable publishes no updateinfo: security must be unknown, got %v", *d.Security)
	}
	if d := findUpdate(st.Updates, "dnf"); !d.Protected {
		t.Errorf("dnf is in /etc/dnf/protected.d")
	}
	if !hasErr(st.Errors, ErrSecurityUnknown) {
		t.Errorf("the unknown repository is named in errors: %+v", st.Errors)
	}
	if len(st.Holds) != 1 || st.Holds[0] != (Hold{"nginx", HoldVersionLck}) {
		t.Errorf("holds: %+v", st.Holds)
	}
	if st.Reboot.Required == nil || !*st.Reboot.Required || st.Reboot.Mechanism != "needs-restarting -r" {
		t.Errorf("reboot: %+v", st.Reboot)
	}
	if strings.Join(st.RestartServices, ",") != "NetworkManager.service,sshd.service" {
		t.Errorf("restart: %v", st.RestartServices)
	}
	if st.Health.PMDbOK == nil || !*st.Health.PMDbOK || st.Health.PMLock != LockFree {
		t.Errorf("health: %+v", st.Health)
	}
	sec, unknown := SecurityOnly(st.Updates)
	if len(sec) != 4 || unknown != 1 {
		t.Errorf("security-only: %d, unknown %d", len(sec), unknown)
	}
}

func TestRockyDNF4SimulationAndArgv(t *testing.T) {
	e, a, run := envFor(t, "rocky9")
	sim, err := a.Simulate(context.Background(), SimRequest{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]SimOp{}
	for _, o := range sim.Ops {
		got[o.Name] = o
	}
	if len(sim.Ops) != 8 || got["kernel"].Op != "install" || got["openssl"].Op != "upgrade" || got["openssl"].From == nil || *got["openssl"].From != "1:3.0.7-27.el9" {
		t.Fatalf("ops: %+v", sim.Ops)
	}
	if o := got["docker-ce-cli"]; o.To != "1:27.4.0-1.el9" || o.Repo != "docker-ce-stable" {
		t.Fatalf("a wrapped row was not read: %+v", o)
	}
	if o := got["crypto-policies-scripts-extra-long-name-for-wrapping"]; o.Op != "install" || o.To != "20240828-2.git626aa59.el9_5" {
		t.Fatalf("a wrapped name was not read: %+v", o)
	}
	m, err := NewManifest(ManifestMeta{EndpointID: "ep", Identity: "id", PM: PMDnf4, OS: e.Det.OS, Arch: "x86_64", SimulatedAt: "2026-12-21T12:00:00Z"}, sim, a.Repos(context.Background()))
	if err != nil || !m.Kernel {
		t.Fatal(err, m.Kernel)
	}
	for _, r := range m.Repos {
		if !r.Signed {
			t.Errorf("repository %s has gpgcheck=1: %+v", r.ID, r)
		}
	}
	c, err := a.InstallArgv(OpsFromManifest(m))
	if err != nil {
		t.Fatal(err)
	}
	argv := strings.Join(c.Argv(), " ")
	if argv != "/usr/bin/dnf -y upgrade dnf-4.14.0-17.el9.noarch docker-ce-cli-1:27.4.0-1.el9.x86_64 openssl-1:3.2.2-6.el9_5.x86_64 openssl-libs-1:3.2.2-6.el9_5.x86_64 tzdata-2024b-2.el9.noarch" {
		t.Fatalf("install argv: %s", argv)
	}
	d, _ := a.DownloadArgv(OpsFromManifest(m))
	if !strings.Contains(strings.Join(d.Argv(), " "), " upgrade --downloadonly ") {
		t.Fatalf("download argv: %v", d.Argv())
	}
	noMisses(t, run)
}

func TestRockyDNF4SimulationRemovesIsRefused(t *testing.T) {
	_, a, run := envFor(t, "rocky9/sim-removes")
	p, _ := NewPkgSpec("openssl-libs", "1:3.2.2-6.el9_5", "x86_64")
	_, err := a.Simulate(context.Background(), SimRequest{Packages: []PkgSpec{p}})
	var se *SimError
	if !errors.As(err, &se) || se.Code != ErrSimulationRemoves || strings.Join(se.Removals, ",") != "compat-openssl11,openssl1.1" {
		t.Fatalf("got %v", err)
	}
	noMisses(t, run)
}

func TestFedoraDNF5Scan(t *testing.T) {
	st, run := scanScenario(t, "fedora45", true)
	noMisses(t, run)
	if st.OS.ID != "fedora" || st.OS.Codename != nil || st.PM.Kind != PMDnf5 || st.PM.Version != "5.2.16.0" {
		t.Fatalf("os/pm: %+v %+v", st.OS, st.PM)
	}
	o := findUpdate(st.Updates, "openssl-libs")
	if o == nil || o.Security == nil || !*o.Security || *o.Severity != "moderate" || strings.Join(o.CVEs, ",") != "CVE-2026-10001" || o.Advisories[0].ID != "FEDORA-2026-1a2b3c4d" {
		t.Fatalf("openssl-libs: %+v", o)
	}
	if c := findUpdate(st.Updates, "curl"); c.Security == nil || !*c.Security || c.Severity == nil || *c.Severity != "none" {
		t.Fatalf("curl: %+v", c)
	}
	if f := findUpdate(st.Updates, "ffmpeg-libs"); f.Security != nil {
		t.Fatalf("rpmfusion has no updateinfo: unknown, got %v", *f.Security)
	}
	if st.Health.RootInodesFree != nil {
		t.Fatalf("btrfs counts no inodes: unknown, got %d", *st.Health.RootInodesFree)
	}
	if st.Reboot.Required == nil || *st.Reboot.Required {
		t.Fatalf("reboot: %+v", st.Reboot)
	}
	if len(st.Holds) != 1 || st.Holds[0].Name != "kernel" {
		t.Fatalf("holds: %+v", st.Holds)
	}
	pk := false
	for _, a := range st.AutoUpdaters {
		if a.Name == "packagekit.service" && a.Active != nil && *a.Active {
			pk = true
		}
	}
	if !pk || !hasErr(Preflight(st.Health, 0, st.AutoUpdaters), ErrCompetingUpdater) {
		t.Fatalf("a running PackageKit is a competing updater: %+v", st.AutoUpdaters)
	}
	_, a, run2 := envFor(t, "fedora45")
	sim, err := a.Simulate(context.Background(), SimRequest{})
	if err != nil {
		t.Fatal(err)
	}
	if len(sim.Ops) != 3 || sim.Ops[0].Name != "crypto-policies-scripts" || sim.Ops[2].Name != "openssl-libs" || *sim.Ops[2].From != "1:3.2.4-1.fc45" {
		t.Fatalf("dnf5 ops: %+v", sim.Ops)
	}
	for _, r := range a.Repos(context.Background()) {
		if !r.Signed {
			t.Errorf("%s: pkg_gpgcheck=True in the distribution's defaults: %+v", r.ID, r)
		}
	}
	noMisses(t, run2)
}

func TestFedoraRefreshFailure(t *testing.T) {
	st, run := scanScenario(t, "fedora45/refresh-failure", true)
	noMisses(t, run)
	if st.Refresh.OK == nil || *st.Refresh.OK || len(st.Refresh.Errors) < 2 {
		t.Fatalf("refresh: %+v", st.Refresh)
	}
}

// 0.300 (pm.linux-dnf-excludepkgs-holds): excludepkgs / exclude in [main]
// and in a repository section are holds of their own kind; a wildcard is
// each installed package it matches; anything odd in the list is dropped.
func TestDNFExcludesAreHolds(t *testing.T) {
	sys, run := loadScenario(t, "rocky9")
	conf, _ := sys.ReadFile("/etc/dnf/dnf.conf")
	sys.addFile("/etc/dnf/dnf.conf", append(conf, []byte("excludepkgs=kernel*, postgresql16 ,bad\"name\nexclude=tzdata\n")...))
	repo, _ := sys.ReadFile("/etc/yum.repos.d/docker-ce.repo")
	sys.addFile("/etc/yum.repos.d/docker-ce.repo", append(repo, []byte("\nexclude=docker-ce-cli /etc/passwd\n")...))
	det := Detect(context.Background(), sys, run)
	a, err := NewAdapter(Env{Sys: sys, Run: run, Det: det, Now: fixedNow})
	if err != nil {
		t.Fatal(err)
	}
	hs, herr := a.Holds(context.Background())
	if herr != nil {
		t.Fatal(herr)
	}
	got := []string{}
	for _, h := range hs {
		got = append(got, h.Name+":"+h.Kind)
	}
	want := "docker-ce-cli:excludepkgs,kernel:excludepkgs,kernel-core:excludepkgs,nginx:versionlock,postgresql16:excludepkgs,tzdata:excludepkgs"
	if strings.Join(got, ",") != want {
		t.Fatalf("holds:\n got %s\nwant %s", strings.Join(got, ","), want)
	}
}

func TestDNFNoExcludesNoExtraCommand(t *testing.T) {
	st, run := scanScenario(t, "rocky9", true)
	noMisses(t, run)
	for _, h := range st.Holds {
		if h.Kind == HoldExclude {
			t.Fatalf("no exclude configured, yet %+v", h)
		}
	}
}
