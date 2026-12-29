package linuxpkg

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestLeapZypperScan(t *testing.T) {
	st, run := scanScenario(t, "leap156", true)
	noMisses(t, run)
	if st.OS.ID != "opensuse-leap" || st.OS.Family != FamilySUSE || st.PM.Kind != PMZypper || st.PM.Version != "1.14.77" || st.Virt.Kind != "hyperv" {
		t.Fatalf("os/pm/virt: %+v %+v %+v", st.OS, st.PM, st.Virt)
	}
	if st.Refresh.OK == nil || !*st.Refresh.OK {
		t.Fatalf("refresh: %+v", st.Refresh)
	}
	ssl := findUpdate(st.Updates, "libopenssl3")
	if ssl == nil || ssl.Security == nil || !*ssl.Security || *ssl.Severity != "important" || strings.Join(ssl.CVEs, ",") != "CVE-2025-9230" || ssl.Advisories[0].ID != "SUSE-SLE-Module-Basesystem-15-SP6-2025-1234" {
		t.Fatalf("libopenssl3: %+v", ssl)
	}
	k := findUpdate(st.Updates, "kernel-default")
	if k == nil || !k.Kernel || k.Security == nil || !*k.Security || *k.Severity != "critical" || strings.Join(k.CVEs, ",") != "CVE-2025-38500" {
		t.Fatalf("kernel-default: %+v", k)
	}
	if tz := findUpdate(st.Updates, "timezone"); tz.Security == nil || *tz.Security {
		t.Fatalf("timezone: %+v", tz)
	}
	if v := findUpdate(st.Updates, "vlc"); v.Security != nil || !v.Held {
		t.Fatalf("vlc from packman (no updateinfo, locked): %+v", v)
	}
	if len(st.Holds) != 2 || st.Holds[0] != (Hold{"postgresql16", HoldZypperLock}) {
		t.Fatalf("holds: %+v", st.Holds)
	}
	if st.Reboot.Required == nil || !*st.Reboot.Required || st.Reboot.Mechanism != "zypper needs-rebooting" {
		t.Fatalf("reboot: %+v", st.Reboot)
	}
	if strings.Join(st.RestartServices, ",") != "sshd.service,wickedd.service" {
		t.Fatalf("restart: %v", st.RestartServices)
	}
	if st.Health.PMLock != LockFree {
		t.Fatalf("an empty /run/zypp.pid names no process: %+v", st.Health)
	}
	_, a, run2 := envFor(t, "leap156")
	signed := map[string]bool{}
	for _, r := range a.Repos(context.Background()) {
		signed[r.ID] = r.Signed
	}
	if !signed["repo-sle-update"] || signed["packman"] {
		t.Fatalf("libzypp checks signatures unless gpgcheck=0: %+v", signed)
	}
	p1, _ := NewPkgSpec("libopenssl3", "3.1.4-150600.5.21.1", "x86_64")
	p2, _ := NewPkgSpec("openssl-3", "3.1.4-150600.5.21.1", "x86_64")
	sim, err := a.Simulate(context.Background(), SimRequest{Packages: []PkgSpec{p1, p2}})
	if err != nil || len(sim.Ops) != 3 || sim.Ops[1].Op != "install" || sim.Ops[1].Name != "libopenssl3-hmac" {
		t.Fatalf("sim: %+v %v", sim.Ops, err)
	}
	m, _ := NewManifest(ManifestMeta{PM: PMZypper}, sim, a.Repos(context.Background()))
	c, err := a.InstallArgv(m.Ops)
	if err != nil || strings.Join(c.Argv(), " ") != "/usr/bin/zypper --non-interactive --no-refresh install libopenssl3.x86_64=3.1.4-150600.5.21.1 openssl-3.x86_64=3.1.4-150600.5.21.1" {
		t.Fatalf("install argv: %v %v", c.Argv(), err)
	}
	noMisses(t, run2)
}

func TestLeapZypperRefusalsAndLock(t *testing.T) {
	_, a, run := envFor(t, "leap156/sim-removes")
	p1, _ := NewPkgSpec("libopenssl3", "3.1.4-150600.5.21.1", "x86_64")
	_, err := a.Simulate(context.Background(), SimRequest{Packages: []PkgSpec{p1}})
	var se *SimError
	if !errors.As(err, &se) || se.Code != ErrSimulationRemoves || se.Removals[0] != "openssl-1_1" {
		t.Fatalf("got %v", err)
	}
	noMisses(t, run)
	st, run2 := scanScenario(t, "leap156/locked", false)
	noMisses(t, run2)
	if st.Health.PMLock != LockHeld {
		t.Fatalf("/run/zypp.pid names a live zypper: %+v", st.Health)
	}
}

func TestLeapDryRunConfirmation(t *testing.T) {
	// Reduced from the Leap 15.6 non-interactive timezone upgrade in CI.
	const prompt = `<prompt id="0"><text>Backend:  classic_rpmtrans --dry-run
Continue?</text><option default="1" value="y"/><option value="n"/>
<option value="v"/><option value="a"/><option value="r"/><option value="m"/>
<option value="d"/><option value="g"/></prompt>`
	const summary = `<install-summary><to-upgrade><solvable type="package" name="timezone"/></to-upgrade></install-summary>`
	const done = `<progress id="fileconflict-check" done="1"/>`
	for _, tc := range []struct {
		name string
		xml  string
		want bool
	}{
		{"finished", summary + prompt + done, true},
		{"ordinary", summary, true},
		{"no summary", prompt + done, false},
		{"unfinished", summary + prompt, false},
		{"extra prompt", summary + prompt + prompt + done, false},
		{"other id", summary + strings.Replace(prompt, `id="0"`, `id="1"`, 1) + done, false},
		{"other text", summary + strings.Replace(prompt, "Continue?", "Trust key?", 1) + done, false},
		{"other default", summary + strings.Replace(prompt, `default="1"`, `default="0"`, 1) + done, false},
		{"error", summary + prompt + done + `<message type="error">failed</message>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := parseZypperXML([]byte("<stream>" + tc.xml + "</stream>"))
			if err != nil || s.dryRunComplete() != tc.want {
				t.Fatalf("dryRunComplete = %v, want %v, parse error: %v", s.dryRunComplete(), tc.want, err)
			}
		})
	}
}
