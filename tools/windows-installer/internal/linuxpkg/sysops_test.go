package linuxpkg

import (
	"context"
	"strings"
	"testing"
)

// 0.261 (§263): the service-restart and reboot commands, against recorded
// and transcribed fixtures (testdata/debian12/reboot*, each fixture's
// "source" says which). Every argv is the exact one the fixture names, so a
// command the library builds differently has no fixture and fails.

func TestRebootFactsFromTheMachine(t *testing.T) {
	sys, run := loadScenario(t, "debian12/reboot")
	f := ReadRebootFacts(context.Background(), sys, run)
	if f.Required == nil || !*f.Required || f.Mechanism != "/run/reboot-required" || f.Init != "systemd" || f.BootID != "5b1c7a3e-2f4d-4a59-9d0e-7c3f1e2a9b10" {
		t.Fatalf("facts %+v", f)
	}
	if f.Container == nil || *f.Container || f.ProxmoxNode || f.Scheduled == nil || *f.Scheduled {
		t.Fatalf("container/proxmox/scheduled %+v", f)
	}
	if f.NewestInstalled == nil || *f.NewestInstalled != "6.1.0-21-amd64" {
		t.Fatalf("newest %v", f.NewestInstalled)
	}
	sys.addFile("/run/systemd/shutdown/scheduled", []byte("USEC=1\n"))
	if g := ReadRebootFacts(context.Background(), sys, run); g.Scheduled == nil || !*g.Scheduled {
		t.Fatal("a pending shutdown was not seen")
	}
}

func TestUnreadableRebootStateIsUnknownNeverFalse(t *testing.T) {
	sys, run := loadScenario(t, "debian12/reboot-busted")
	f := ReadRebootFacts(context.Background(), sys, run)
	if f.Required != nil {
		t.Fatalf("required = %v, want unknown (nil)", *f.Required)
	}
}

func TestProxmoxNodeAndContainerAreDetected(t *testing.T) {
	sys, run := loadScenario(t, "proxmox8")
	if f := ReadRebootFacts(context.Background(), sys, run); !f.ProxmoxNode {
		t.Fatalf("a Proxmox VE node was not detected: %+v", f)
	}
	sys2, run2 := loadScenario(t, "debian12/lxc-minimal")
	if f := ReadRebootFacts(context.Background(), sys2, run2); f.Container == nil || !*f.Container {
		t.Fatalf("an LXC container was not detected: %+v", f)
	}
}

func TestSessionsFromLoginctlCountPeopleNotManagers(t *testing.T) {
	sys, run := loadScenario(t, "debian12/reboot")
	s, src, err := Sessions(context.Background(), sys, run)
	if err != nil || src != "loginctl" || len(s) != 2 || s[0].User != "alice" || s[1].User != "root" {
		t.Fatalf("sessions %+v %s %v", s, src, err)
	}
	s2, _, err := Sessions(context.Background(), sys, run)
	if err != nil || len(s2) != 0 {
		t.Fatalf("second answer (nobody) %+v %v", s2, err)
	}
	noMissesOf(t, run, "list-sessions")
}

func TestSessionsFallBackToWhoOnlyWithoutLoginctl(t *testing.T) {
	sys, run := loadScenario(t, "debian12/reboot-who")
	s, src, err := Sessions(context.Background(), sys, run)
	if err != nil || src != "who" || len(s) != 2 || s[0].User != "bob" || s[1].TTY != "tty1" {
		t.Fatalf("who %+v %s %v", s, src, err)
	}
	// A loginctl that is present but fails is unknown: who is not asked.
	sys2, run2 := loadScenario(t, "debian12/reboot-busted")
	if _, _, err := Sessions(context.Background(), sys2, run2); err == nil {
		t.Fatal("a failing loginctl counted nobody")
	}
	for _, c := range run2.ran {
		if c.Tool == ToolWho {
			t.Fatal("who was asked after loginctl failed")
		}
	}
	// Neither tool: unknown.
	sys3, run3 := loadScenario(t, "debian12")
	if _, _, err := Sessions(context.Background(), sys3, run3); err == nil {
		t.Fatal("no session tool counted nobody")
	}
}

func TestUnitStateAndTryRestartAreFixedArgv(t *testing.T) {
	sys, run := loadScenario(t, "debian12/reboot")
	ctx := context.Background()
	if st := UnitState(ctx, sys, run, "ssh.service"); st != "active" {
		t.Fatalf("ssh %s", st)
	}
	if st := UnitState(ctx, sys, run, "cron.service"); st != "inactive" {
		t.Fatalf("cron %s (is-active exits 3 for inactive; the word is still the answer)", st)
	}
	if st := UnitState(ctx, sys, run, "ssh; reboot"); st != "unknown" {
		t.Fatalf("an invalid unit was asked about: %s", st)
	}
	if err := TryRestart(ctx, sys, run, "ssh.service"); err != nil {
		t.Fatal(err)
	}
	if err := TryRestart(ctx, sys, run, "nginx.service"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("a failing try-restart: %v", err)
	}
	for _, bad := range []string{"rem0te-linux-worker.service", "dbus.service", "user@1000.service", "--force", "ssh", "a b.service"} {
		if err := TryRestart(ctx, sys, run, bad); err == nil {
			t.Errorf("%q was restarted", bad)
		}
	}
	for _, c := range run.ran {
		if c.Tool == ToolSystemctl && c.Args[0] == "restart" {
			t.Fatal("systemctl restart (which starts a stopped unit) was run")
		}
	}
	want := []string{"/usr/bin/systemctl is-active ssh.service", "/usr/bin/systemctl is-active cron.service", "/usr/bin/systemctl try-restart ssh.service", "/usr/bin/systemctl try-restart nginx.service"}
	if got := argvs(run); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("argv %q", got)
	}
}

func TestScheduleRebootIsAFixedArgvWithAFixedMessage(t *testing.T) {
	sys, run := loadScenario(t, "debian12/reboot")
	ctx := context.Background()
	if err := ScheduleReboot(ctx, sys, run, 10); err != nil {
		t.Fatal(err)
	}
	got := run.ran[len(run.ran)-1].Argv()
	if len(got) != 4 || got[0] != "/usr/sbin/shutdown" || got[1] != "-r" || got[2] != "+10" || got[3] != RebootMessage(10) {
		t.Fatalf("argv %q", got)
	}
	for _, m := range []int{0, -1, 241} {
		if err := ScheduleReboot(ctx, sys, run, m); err == nil {
			t.Errorf("%d minutes accepted", m)
		}
	}
	noMissesOf(t, run, "shutdown")
}

func argvs(r *fakeRunner) []string {
	out := []string{}
	for _, c := range r.ran {
		out = append(out, strings.Join(c.Argv(), " "))
	}
	return out
}

func noMissesOf(t *testing.T, r *fakeRunner, word string) {
	t.Helper()
	for _, m := range r.misses {
		if strings.Contains(m, word) {
			t.Errorf("no fixture for %s", m)
		}
	}
}

// 0.309 (§313): linux.rustdesk.rotate's one argv, `rustdesk --password <pw>`,
// only for a password of the drawn shape, and nothing of rustdesk's output in
// the error.
func TestSetRustdeskPasswordArgv(t *testing.T) {
	sys := newMemSys()
	run := &fakeRunner{cmds: map[string]*fixtureCmd{}, dir: map[string]string{}, calls: map[string]int{}}
	ctx := context.Background()
	pw := []byte("Ab3dEf5hJk7mNp9qRs2t")
	if err := SetRustdeskPassword(ctx, sys, run, pw); err == nil || !strings.Contains(err.Error(), ErrToolMissing) {
		t.Fatalf("without rustdesk installed: %v", err)
	}
	sys.tools["/usr/bin/rustdesk"] = true
	run.cmds["/usr/bin/rustdesk --password "+string(pw)] = &fixtureCmd{Exit: 0}
	if err := SetRustdeskPassword(ctx, sys, run, pw); err != nil {
		t.Fatal(err)
	}
	got := run.ran[len(run.ran)-1].Argv()
	if len(got) != 3 || got[0] != "/usr/bin/rustdesk" || got[1] != "--password" || got[2] != string(pw) {
		t.Fatalf("argv %q", got)
	}
	for _, bad := range []string{"", "short", "Ab3dEf5hJk7mNp9qRs2t--", "Ab3dEf5hJk7mNp9qRs;t", "--config=Ab3dEf5hJk7"} {
		if err := SetRustdeskPassword(ctx, sys, run, []byte(bad)); err == nil {
			t.Errorf("%q was given to rustdesk", bad)
		}
	}
	other := []byte("Zz3dEf5hJk7mNp9qRs2t")
	run.cmds["/usr/bin/rustdesk --password "+string(other)] = &fixtureCmd{Exit: 1}
	if err := SetRustdeskPassword(ctx, sys, run, other); err == nil || strings.Contains(err.Error(), string(other)) || err.Error() != "rustdesk --password exited 1" {
		t.Fatalf("a refusal: %v", err)
	}
}
