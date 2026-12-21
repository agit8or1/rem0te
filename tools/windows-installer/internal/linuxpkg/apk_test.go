package linuxpkg

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestAlpineNoSecurityMetadata(t *testing.T) {
	st, run := scanScenario(t, "alpine325", true)
	noMisses(t, run)
	if st.OS.ID != "alpine" || st.OS.VersionID != "3.25.1" || st.PM.Kind != PMApk || st.PM.Version != "3.0.3" || st.PM.Caps.Security != "none" || st.PM.Caps.VersionSelect || st.PM.Caps.DownloadOnly {
		t.Fatalf("os/pm: %+v %+v", st.OS, st.PM)
	}
	if st.Virt.Container == nil || !*st.Virt.Container || st.Virt.Kind != "other" {
		t.Fatalf("virt: %+v", st.Virt)
	}
	if len(st.Updates) != 4 {
		t.Fatalf("updates: %+v", st.Updates)
	}
	for _, u := range st.Updates {
		if u.Security != nil {
			t.Errorf("%s: Alpine has no security metadata; security must be null, never false", u.Name)
		}
		if u.Repo != "https://cdn.alpinelinux.org/v3.25/main" {
			t.Errorf("%s repo %q", u.Name, u.Repo)
		}
	}
	if b := findUpdate(st.Updates, "busybox"); b == nil || !b.Essential || *b.Installed != "1.37.0-r19" || b.Candidate != "1.37.0-r20" {
		t.Fatalf("busybox: %+v", b)
	}
	if n := findUpdate(st.Updates, "nginx"); n == nil || !n.Held {
		t.Fatalf("nginx is pinned in world: %+v", n)
	}
	if !hasErr(st.Errors, ErrSecurityUnknown) {
		t.Fatalf("the scan must say security is unknown: %+v", st.Errors)
	}
	sec, unknown := SecurityOnly(st.Updates)
	if len(sec) != 0 || unknown != 4 {
		t.Fatalf("security-only on Alpine: %d known, %d unknown", len(sec), unknown)
	}
	if len(st.Holds) != 2 || st.Holds[0] != (Hold{"nginx", HoldApkPin}) || st.Holds[1] != (Hold{"postgresql17", HoldApkPin}) {
		t.Fatalf("holds: %+v", st.Holds)
	}
	if st.Reboot.Required != nil || st.RestartServices != nil {
		t.Fatalf("reboot/restart must be unknown in a container: %+v %v", st.Reboot, st.RestartServices)
	}
	if len(st.AutoUpdaters) != 1 || st.AutoUpdaters[0].Enabled == nil || !*st.AutoUpdaters[0].Enabled {
		t.Fatalf("the periodic apk upgrade is a competing updater: %+v", st.AutoUpdaters)
	}
	_, a, run2 := envFor(t, "alpine325")
	sim, err := a.Simulate(context.Background(), SimRequest{})
	if err != nil || len(sim.Ops) != 3 || sim.Ops[0].Repo == "" {
		t.Fatalf("sim: %+v %v", sim, err)
	}
	p, _ := NewPkgSpec("busybox", "1.37.0-r20", "")
	if _, err := a.Simulate(context.Background(), SimRequest{Packages: []PkgSpec{p}}); err == nil {
		t.Fatal("apk cannot select a version; a pinned simulation must be refused")
	}
	m, _ := NewManifest(ManifestMeta{PM: PMApk}, sim, a.Repos(context.Background()))
	c, err := a.InstallArgv(m.Ops)
	if err != nil || strings.Join(c.Argv(), " ") != "/sbin/apk upgrade busybox libcrypto3 libssl3" {
		t.Fatalf("argv: %v %v", c.Argv(), err)
	}
	if _, err := a.DownloadArgv(m.Ops); err == nil {
		t.Fatal("apk download-only is not supported")
	}
	noMisses(t, run2)
}

func TestAlpineSimulationRemovesIsRefused(t *testing.T) {
	_, a, run := envFor(t, "alpine325/sim-removes")
	_, err := a.Simulate(context.Background(), SimRequest{})
	var se *SimError
	if !errors.As(err, &se) || se.Code != ErrSimulationRemoves || se.Removals[0] != "libretls" {
		t.Fatalf("got %v", err)
	}
	noMisses(t, run)
}

func TestSplitAPKPkgver(t *testing.T) {
	for in, want := range map[string][2]string{
		"busybox-1.37.0-r20":       {"busybox", "1.37.0-r20"},
		"py3-foo-bar-2.1_rc1-r0":   {"py3-foo-bar", "2.1_rc1-r0"},
		"lib-2fa-1.0-r0":           {"lib-2fa", "1.0-r0"},
		"font-misc-1-1.0.4-r2":     {"font-misc-1", "1.0.4-r2"},
		"perl-net-ssleay-1.94-r10": {"perl-net-ssleay", "1.94-r10"},
	} {
		n, v, ok := splitAPKPkgver(in)
		if !ok || n != want[0] || v != want[1] {
			t.Errorf("%s -> %s %s %v", in, n, v, ok)
		}
	}
}
