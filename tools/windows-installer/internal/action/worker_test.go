package action

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// The Linux management worker's binding (0.256, §258): a plan names a
// headless computer by its endpoint id, its enrolment identity and its
// management ID; a RustDesk computer's worker by its endpoint id, identity
// and RustDesk ID. Each negative control changes one thing and must be
// refused before anything runs.

const (
	wEndpoint = "ep-linux01"
	wMgmt     = "rm-0123456789abcdef0123456789abcdef"
	wArtifact = "linux/amd64/rem0te-linux-worker"
)

type fakeLinux struct {
	h     LinuxHealth
	calls int
}

func (f *fakeLinux) Health() LinuxHealth { f.calls++; return f.h }

func healthyLinux() *fakeLinux {
	up, free, inodes, total := int64(3600), uint64(10<<30), uint64(500000), uint64(1000000)
	ok := true
	return &fakeLinux{h: LinuxHealth{
		BootID: "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6", Kernel: "6.8.0-155-generic", UptimeSec: &up,
		Root: &FSFree{Path: "/", FreeBytes: &free, InodesFree: &inodes, InodesTotal: &total},
		Var:  &FSFree{Path: "/var", FreeBytes: &free, InodesFree: &inodes, InodesTotal: &total},
		PM:   "dpkg", PMLock: "free", PMDBOK: &ok, PMDBDetail: "dpkg --audit: no problems reported",
		Updaters: []AutoUpdater{{Name: "unattended-upgrades", Enabled: &ok, Active: &ok}},
	}}
}

// workerFixture: a headless Linux computer whose worker pinned wEndpoint.
func workerFixture(t *testing.T) (*fixture, *fakeLinux, func() Options) {
	f := newFixture(t)
	f.p.rid = ""
	f.p.product = 3
	lx := healthyLinux()
	return f, lx, func() Options {
		o := f.opts()
		o.Worker = &Worker{EndpointID: wEndpoint, ManagementID: wMgmt, ArtifactTarget: wArtifact}
		o.Linux = lx
		return o
	}
}

func linuxPlan() map[string]any {
	p := basePlan()
	p["action"] = map[string]any{"id": "linux.health.check", "version": 1}
	p["artifact"] = map[string]any{"target": wArtifact, "sha256": selfSHA}
	p["params"] = map[string]any{}
	p["targets"] = []any{map[string]any{"endpointId": wEndpoint, "businessId": "biz-aaaaaaa", "businessName": "Acme", "hostname": "pve-01",
		"deviceClass": "SERVER", "rustdeskId": "", "managementId": wMgmt, "deviceSecretSha256": SecretSHA256("device-secret")}}
	return p
}

func wTarget(p map[string]any) map[string]any { return p["targets"].([]any)[0].(map[string]any) }

func runWith(t *testing.T, f *fixture, o Options, env []byte) Result {
	t.Helper()
	r, err := Run(job, env, o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return r
}

func TestWorkerRunsTheHealthCheckForItsOwnHeadlessIdentity(t *testing.T) {
	f, lx, opts := workerFixture(t)
	r := runWith(t, f, opts(), f.envelope(linuxPlan(), nil))
	expect(t, r, "succeeded", "")
	if lx.calls != 1 || r.LinuxHealth == nil || r.LinuxHealth.PM != "dpkg" || r.LinuxHealth.PMLock != "free" || r.Observed["pmDb"] != "ok" {
		t.Fatalf("health %+v observed %v calls %d", r.LinuxHealth, r.Observed, lx.calls)
	}
	if r.Signed == nil {
		t.Fatal("the worker's result must be signed like the agent's")
	}
	// At most once: a replay answers from the journal and reads nothing again.
	r2 := runWith(t, f, opts(), f.envelope(linuxPlan(), nil))
	if lx.calls != 1 || r2.Outcome != "succeeded" {
		t.Fatalf("replay re-ran: calls %d, %s", lx.calls, r2.Outcome)
	}
}

// Negative controls: each changes one fact of the target, and the plan is
// refused before the probe is read.
func TestWorkerRefusesAPlanForAnotherComputer(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(tg map[string]any)
		reason string
	}{
		{"another enrolment identity", func(tg map[string]any) { tg["deviceSecretSha256"] = SecretSHA256("someone-elses-secret") }, "wrong_target"},
		{"another endpoint", func(tg map[string]any) { tg["endpointId"] = "ep-linux02" }, "wrong_target"},
		{"another management ID", func(tg map[string]any) { tg["managementId"] = "rm-ffffffffffffffffffffffffffffffff" }, "wrong_target"},
		{"no management ID (digest and endpoint alone)", func(tg map[string]any) { delete(tg, "managementId") }, "wrong_target"},
		{"a RustDesk ID this headless computer does not have", func(tg map[string]any) { tg["rustdeskId"] = "123456789" }, "wrong_target"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, lx, opts := workerFixture(t)
			p := linuxPlan()
			c.mutate(wTarget(p))
			r := runWith(t, f, opts(), f.envelope(p, nil))
			expect(t, r, "refused", c.reason)
			if lx.calls != 0 {
				t.Fatal("refused plan must read nothing")
			}
		})
	}
}

func TestWorkerOnARustdeskComputerBindsItsRustdeskID(t *testing.T) {
	f, lx, opts := workerFixture(t)
	f.p.rid = "123456789"
	o := opts()
	o.Worker.ManagementID = ""
	p := linuxPlan()
	delete(wTarget(p), "managementId")
	wTarget(p)["rustdeskId"] = "123456789"
	expect(t, runWith(t, f, o, f.envelope(p, nil)), "succeeded", "")
	// The same plan naming a management ID as well is another computer.
	f2, lx2, opts2 := workerFixture(t)
	f2.p.rid = "123456789"
	o2 := opts2()
	o2.Worker.ManagementID = ""
	p2 := linuxPlan()
	wTarget(p2)["rustdeskId"] = "123456789"
	expect(t, runWith(t, f2, o2, f2.envelope(p2, nil)), "refused", "wrong_target")
	if lx.calls != 1 || lx2.calls != 0 {
		t.Fatalf("calls %d / %d", lx.calls, lx2.calls)
	}
}

func TestWorkerWithoutAPinnedEndpointOrWithTwoNamesRunsNothing(t *testing.T) {
	f, lx, opts := workerFixture(t)
	o := opts()
	o.Worker.EndpointID = ""
	expect(t, runWith(t, f, o, f.envelope(linuxPlan(), nil)), "refused", "no_identity")
	f2, _, opts2 := workerFixture(t)
	f2.p.rid = "123456789" // a management ID AND a RustDesk ID: which computer is this?
	expect(t, runWith(t, f2, opts2(), f2.envelope(linuxPlan(), nil)), "refused", "no_identity")
	f3, _, opts3 := workerFixture(t)
	o3 := opts3()
	o3.Worker.ManagementID = "rm-NOT-HEX"
	expect(t, runWith(t, f3, o3, f3.envelope(linuxPlan(), nil)), "refused", "no_identity")
	if lx.calls != 0 {
		t.Fatal("nothing may be read")
	}
}

func TestWorkerAndWindowsCatalogsAreDisjoint(t *testing.T) {
	// A Windows action delivered to the worker, even signed for it, is unknown there.
	f, _, opts := workerFixture(t)
	p := linuxPlan()
	p["action"] = map[string]any{"id": "windows.service.start", "version": 1}
	p["params"] = map[string]any{"service": "Spooler"}
	expect(t, runWith(t, f, opts(), f.envelope(p, nil)), "refused", "unknown_action")
	// A Linux action delivered to the Windows agent is unknown there.
	g := newFixture(t)
	q := basePlan()
	q["action"] = map[string]any{"id": "linux.health.check", "version": 1}
	q["params"] = map[string]any{}
	expect(t, g.run(g.envelope(q, nil)), "refused", "unknown_action")
	if got := SupportedLinux(); !reflect.DeepEqual(got, []string{"linux.health.check@1", "linux.packages.scan@1", "linux.packages.refresh@1", "linux.packages.download@1", "linux.packages.install@1", "linux.services.restart@1", "linux.reboot@1",
		"linux.pve.discover@1", "linux.pve.node.maintenance@1", "linux.pve.node.reboot@1", "linux.pve.ct.packages.scan@1", "linux.pve.ct.packages.install@1", "linux.pve.ct.restart@1", "linux.pve.snapshot@1", "linux.rustdesk.rotate@1", "linux.script.run@1",
		// 0.315 (pm.linux-new-package-install), at the owner's decision of 2026-12-28.
		"linux.software.install@1", "linux.software.uninstall@1",
		// 0.315.1 (ra.linux-reinstall), at the owner's decision of 2026-12-28.
		"linux.rustdesk.reinstall@1"}) {
		t.Fatalf("SupportedLinux = %v", got)
	}
	for _, s := range Supported() {
		if strings.HasPrefix(s, "linux.") {
			t.Fatalf("the Windows agent reports %s", s)
		}
	}
}

func TestWorkerRefusesTheWindowsArtifactAndAnotherWorkerBuild(t *testing.T) {
	f, lx, opts := workerFixture(t)
	p := linuxPlan()
	p["artifact"] = map[string]any{"target": "windows/rem0te-agent.exe", "sha256": selfSHA}
	expect(t, runWith(t, f, opts(), f.envelope(p, nil)), "refused", "artifact_mismatch")
	f2, _, opts2 := workerFixture(t)
	p2 := linuxPlan()
	p2["artifact"] = map[string]any{"target": "linux/arm64/rem0te-linux-worker", "sha256": selfSHA}
	expect(t, runWith(t, f2, opts2(), f2.envelope(p2, nil)), "refused", "artifact_mismatch")
	if lx.calls != 0 {
		t.Fatal("nothing may be read")
	}
}

func TestHealthCheckParamsAreClosedAndItIsLowRisk(t *testing.T) {
	f, lx, opts := workerFixture(t)
	p := linuxPlan()
	p["params"] = map[string]any{"command": "id"}
	expect(t, runWith(t, f, opts(), f.envelope(p, nil)), "refused", "params_not_allowed")
	a := Lookup("linux.health.check", 1)
	if a == nil || !a.Linux || a.Risk(3, 1) != "low" || a.MaxTargets != 1 || a.Rollback.Kind != RollbackReadOnly || !a.Repeatable {
		t.Fatalf("catalog entry %+v", a)
	}
	if lx.calls != 0 {
		t.Fatal("nothing may be read")
	}
}

func TestHealthCheckUnknownIsNeverFine(t *testing.T) {
	// No probe: failed, not succeeded.
	f, _, opts := workerFixture(t)
	o := opts()
	o.Linux = nil
	expect(t, runWith(t, f, o, f.envelope(linuxPlan(), nil)), "failed", "no_probe")
	// Nothing readable: failed.
	f2, _, opts2 := workerFixture(t)
	o2 := opts2()
	o2.Linux = &fakeLinux{h: LinuxHealth{PMLock: "unknown", Errors: []string{"boot_id: permission denied"}}}
	expect(t, runWith(t, f2, o2, f2.envelope(linuxPlan(), nil)), "failed", "unreadable")
	// A database whose check did not run is unknown, and a lock word outside
	// the closed list is unknown.
	h := healthyLinux().h
	h.PMDBOK = nil
	h.PMLock = "probably-free"
	b := h.Bounded()
	if b.PMDBOK != nil || b.PMLock != "unknown" {
		t.Fatalf("bounded %+v", b)
	}
	// A held lock is held whatever the word said.
	h.PMLocksHeld = []string{"/var/lib/dpkg/lock-frontend"}
	if h.Bounded().PMLock != "held" {
		t.Fatal("a named lock is held")
	}
}

func TestHealthBoundsEverythingItReports(t *testing.T) {
	h := healthyLinux().h
	h.BootID = "not-a-boot-id"
	h.Kernel = strings.Repeat("k", 500) + "\x1b[31m"
	h.PM = "pacman"
	for i := 0; i < 40; i++ {
		h.Updaters = append(h.Updaters, AutoUpdater{Name: "u" + strings.Repeat("x", i%3)})
		h.Errors = append(h.Errors, strings.Repeat("e", 900))
		h.PMLocksHeld = append(h.PMLocksHeld, "/var/lib/dpkg/lock")
	}
	h.Updaters = append(h.Updaters, AutoUpdater{Name: "bad name; rm -rf /"})
	b := h.Bounded()
	if b.BootID != "" || len(b.Kernel) > 64 || strings.ContainsAny(b.Kernel, "\x1b") || b.PM != "none" ||
		len(b.Updaters) != maxHealthUpdaters || len(b.Errors) != maxHealthErrors || len(b.PMLocksHeld) != maxHealthLocks || len(b.Errors[0]) > maxHealthText {
		t.Fatalf("not bounded: %+v", b)
	}
	for _, u := range b.Updaters {
		if strings.ContainsAny(u.Name, " ;/") {
			t.Fatalf("updater name %q", u.Name)
		}
	}
	if _, err := json.Marshal(b); err != nil {
		t.Fatal(err)
	}
}

// 0.310: the macOS worker checks a plan's signature like the Linux worker,
// then refuses every genuine plan: its catalog is empty.
func TestTheMacOSWorkerRefusesEveryPlanAfterCheckingItsSignature(t *testing.T) {
	f, lx, opts := workerFixture(t)
	o := opts()
	o.Worker.MacOS = true
	o.Worker.ArtifactTarget = MacosWorkerArtifacts["arm64"]
	r := runWith(t, f, o, f.envelope(linuxPlan(), nil))
	expect(t, r, "refused", "unknown_action")
	f2, lx2, opts2 := workerFixture(t)
	o2 := opts2()
	o2.Worker.MacOS = true
	o2.Keys = nil // no approval key this worker trusts: refused before the catalog
	expect(t, runWith(t, f2, o2, f2.envelope(linuxPlan(), nil)), "refused", "unknown_key")
	if lx.calls != 0 || lx2.calls != 0 {
		t.Fatal("the macOS worker must read and run nothing")
	}
	if MacosWorkerArtifacts["amd64"] != "macos/amd64/rem0te-macos-worker" || MacosWorkerArtifacts["arm64"] != "macos/arm64/rem0te-macos-worker" {
		t.Fatalf("macOS targets: %v", MacosWorkerArtifacts)
	}
}
