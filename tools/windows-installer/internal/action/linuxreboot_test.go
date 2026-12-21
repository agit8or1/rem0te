package action

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// linux.services.restart@1 and linux.reboot@1 (0.261, §263): the decisions
// the worker makes on the computer, with a fake LinuxOps; the argv the real
// one runs is proved in internal/linuxpkg/sysops_test.go.

type fakeOps struct {
	facts      linuxpkg.RebootFacts
	candidates []string
	units      map[string][]string // state answers, in order (the last repeats)
	reads      map[string]int
	sessions   int
	sessErr    error
	post       linuxpkg.PostBoot
	restarted  []string
	scheduled  []int
	schedErr   error
}

func bp(b bool) *bool { return &b }
func sp(s string) *string { return &s }

const (
	bootA = "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6"
	bootB = "7c1e2d3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f"
)

func plainVM() *fakeOps {
	return &fakeOps{
		facts: linuxpkg.RebootFacts{Required: bp(true), Reason: "kernel 6.1.0-21-amd64 is installed", Mechanism: "file", BootID: bootA,
			Kernel: "6.1.0-18-amd64", NewestInstalled: sp("6.1.0-21-amd64"), Init: "systemd", Container: bp(false), VirtKind: "kvm", Scheduled: bp(false)},
		candidates: []string{"cron.service", "ssh.service"},
		units:      map[string][]string{"cron.service": {"active"}, "ssh.service": {"active"}, "nginx.service": {"active"}},
		reads:      map[string]int{},
		post:       linuxpkg.PostBoot{BootID: bootB, Kernel: "6.1.0-21-amd64", NewestInstalled: sp("6.1.0-21-amd64"), PM: linuxpkg.PMApt, PMDbOK: bp(true), Errors: []string{}},
	}
}

func (f *fakeOps) RebootFacts() linuxpkg.RebootFacts { return f.facts }
func (f *fakeOps) RestartCandidates() []string       { return f.candidates }
func (f *fakeOps) UnitState(u string) string {
	a, ok := f.units[u]
	if !ok || len(a) == 0 {
		return "unknown"
	}
	i := f.reads[u]
	f.reads[u]++
	if i >= len(a) {
		i = len(a) - 1
	}
	return a[i]
}
func (f *fakeOps) TryRestart(u string) error {
	f.restarted = append(f.restarted, u)
	return nil
}
func (f *fakeOps) Sessions() (int, string, error) { return f.sessions, "loginctl", f.sessErr }
func (f *fakeOps) ScheduleReboot(m int) error {
	if f.schedErr != nil {
		return f.schedErr
	}
	f.scheduled = append(f.scheduled, m)
	return nil
}
func (f *fakeOps) PostBoot() linuxpkg.PostBoot { return f.post }
func (f *fakeOps) Sleep(time.Duration)         {}

func linuxRebootPlan(params map[string]any) map[string]any {
	p := linuxPlan()
	p["action"] = map[string]any{"id": "linux.reboot", "version": 1}
	p["params"] = params
	p["policy"] = map[string]any{"risk": "high", "approvalsRequired": 2, "customerSignoff": false}
	signed := now.Add(-time.Minute).Format(time.RFC3339Nano)
	p["approvers"] = []any{
		map[string]any{"userId": "user-approver1", "name": "Olivia", "role": "approver", "credentialSha256": selfSHA, "at": signed},
		map[string]any{"userId": "user-approver2", "name": "Priya", "role": "approver", "credentialSha256": selfSHA, "at": signed},
	}
	return p
}

func rebootParams(basis string) map[string]any {
	return map[string]any{"basis": basis, "graceMinutes": float64(10), "ignoreSessions": false, "expectedKernel": "6.1.0-21-amd64", "requiredUnits": []any{"ssh.service"}}
}

func runLinux(t *testing.T, plan map[string]any, ops *fakeOps) (Result, *fixture) {
	t.Helper()
	f, _, opts := workerFixture(t)
	o := opts()
	o.LinuxOps = ops
	return runWith(t, f, o, f.envelope(plan, nil)), f
}

func TestRebootRequiredSchedulesAWarnedRebootAndRecordsTheComputer(t *testing.T) {
	ops := plainVM()
	r, f := runLinux(t, linuxRebootPlan(rebootParams("required")), ops)
	expect(t, r, "succeeded", "")
	if !reflect.DeepEqual(ops.scheduled, []int{10}) {
		t.Fatalf("scheduled %v", ops.scheduled)
	}
	if r.Observed["bootIdBefore"] != bootA || r.Observed["kernelBefore"] != "6.1.0-18-amd64" || r.Observed["basis"] != "required" || r.Observed["scheduledFor"] == "" {
		t.Fatalf("observed %v", r.Observed)
	}
	rec, ok := ReadRebootRecord(f.dir)
	if !ok || rec.JobID != job || rec.BootIDBefore != bootA || rec.ExpectedKernel != "6.1.0-21-amd64" || !reflect.DeepEqual(rec.RequiredUnits, []string{"ssh.service"}) {
		t.Fatalf("record %+v %v", rec, ok)
	}
}

// The owner's rule: unknown never reboots. required:null under the
// "required" basis is not_executed, and nothing is scheduled or recorded.
func TestUnknownRebootRequirementNeverReboots(t *testing.T) {
	ops := plainVM()
	ops.facts.Required = nil
	ops.facts.Reason = "no /run/reboot-required and needrestart is absent"
	r, f := runLinux(t, linuxRebootPlan(rebootParams("required")), ops)
	expect(t, r, "not_executed", "reboot_state_unknown")
	if len(ops.scheduled) != 0 {
		t.Fatal("an unknown requirement scheduled a reboot")
	}
	if _, ok := ReadRebootRecord(f.dir); ok {
		t.Fatal("an unknown requirement left a reboot record")
	}
	// And "not required" is no change, not a reboot.
	ops2 := plainVM()
	ops2.facts.Required = bp(false)
	r2, _ := runLinux(t, linuxRebootPlan(rebootParams("required")), ops2)
	expect(t, r2, "no_change", "no_reboot_required")
	if len(ops2.scheduled) != 0 {
		t.Fatal("rebooted a computer that needs none")
	}
}

// A person's signed authorization reboots whatever the detection says.
func TestAuthorizedRebootDoesNotNeedTheRequirement(t *testing.T) {
	ops := plainVM()
	ops.facts.Required = nil
	r, _ := runLinux(t, linuxRebootPlan(rebootParams("authorized")), ops)
	expect(t, r, "succeeded", "")
	if r.Observed["rebootRequired"] != "unknown" || len(ops.scheduled) != 1 {
		t.Fatalf("observed %v scheduled %v", r.Observed, ops.scheduled)
	}
}

func TestLoggedInSessionDefersTheReboot(t *testing.T) {
	ops := plainVM()
	ops.sessions = 2
	r, _ := runLinux(t, linuxRebootPlan(rebootParams("required")), ops)
	expect(t, r, "not_executed", "users_logged_in")
	if len(ops.scheduled) != 0 || r.Observed["sessions"] != "2" {
		t.Fatalf("scheduled %v observed %v", ops.scheduled, r.Observed)
	}
	// Sessions that cannot be counted defer too.
	ops2 := plainVM()
	ops2.sessErr = linuxpkg.ErrSessionsUnknown
	r2, _ := runLinux(t, linuxRebootPlan(rebootParams("required")), ops2)
	expect(t, r2, "not_executed", "session_state_unknown")
	// Only the signed ignoreSessions goes on, and says so.
	ops3 := plainVM()
	ops3.sessions = 1
	p := rebootParams("authorized")
	p["ignoreSessions"] = true
	r3, _ := runLinux(t, linuxRebootPlan(p), ops3)
	expect(t, r3, "succeeded", "")
	if r3.Observed["sessionOverride"] != "true" || r3.Observed["sessions"] != "1" {
		t.Fatalf("observed %v", r3.Observed)
	}
}

func TestContainerAndProxmoxNodeAreRefused(t *testing.T) {
	for _, c := range []struct {
		name   string
		mut    func(f *linuxpkg.RebootFacts)
		reason string
		says   string
	}{
		{"lxc container", func(f *linuxpkg.RebootFacts) { f.Container = bp(true); f.VirtKind = "lxc" }, "lxc_container", "restart the container from its host"},
		{"container unknown", func(f *linuxpkg.RebootFacts) { f.Container = nil; f.VirtKind = "unknown" }, "container_unknown", ""},
		{"proxmox node", func(f *linuxpkg.RebootFacts) { f.ProxmoxNode = true; f.VirtKind = "none" }, "proxmox_node", "batch 12"},
		{"openrc", func(f *linuxpkg.RebootFacts) { f.Init = "openrc"; f.Scheduled = nil }, "not_supported", "does not guess"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ops := plainVM()
			c.mut(&ops.facts)
			// Even a person's authorization does not reboot these.
			r, _ := runLinux(t, linuxRebootPlan(rebootParams("authorized")), ops)
			expect(t, r, "refused", c.reason)
			if len(ops.scheduled) != 0 || !strings.Contains(r.Detail, c.says) {
				t.Fatalf("scheduled %v detail %q", ops.scheduled, r.Detail)
			}
		})
	}
}

func TestOneRebootInFlight(t *testing.T) {
	// A shutdown already pending on the computer.
	ops := plainVM()
	ops.facts.Scheduled = bp(true)
	r, _ := runLinux(t, linuxRebootPlan(rebootParams("authorized")), ops)
	expect(t, r, "failed", "reboot_already_scheduled")
	// A pending shutdown that cannot be read.
	ops2 := plainVM()
	ops2.facts.Scheduled = nil
	r2, _ := runLinux(t, linuxRebootPlan(rebootParams("authorized")), ops2)
	expect(t, r2, "not_executed", "shutdown_state_unknown")
	// An earlier reboot by this worker not yet checked.
	f, _, opts := workerFixture(t)
	if err := os.MkdirAll(f.dir+"/actions", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := WriteRebootRecord(f.dir, LinuxRebootRecord{JobID: "ffffffffffffffffffffffffffffffff", BootIDBefore: bootA}); err != nil {
		t.Fatal(err)
	}
	o := opts()
	ops3 := plainVM()
	o.LinuxOps = ops3
	r3 := runWith(t, f, o, f.envelope(linuxRebootPlan(rebootParams("authorized")), nil))
	expect(t, r3, "refused", "reboot_in_flight")
	if len(ops3.scheduled) != 0 {
		t.Fatal("a second reboot was scheduled")
	}
}

func TestRebootParamsAreClosed(t *testing.T) {
	good := rebootParams("required")
	if _, ok := ParseRebootParams(good); !ok {
		t.Fatal("good params refused")
	}
	bad := []func(p map[string]any){
		func(p map[string]any) { p["basis"] = "whenever" },
		func(p map[string]any) { p["graceMinutes"] = float64(0) },
		func(p map[string]any) { p["graceMinutes"] = float64(241) },
		func(p map[string]any) { p["graceMinutes"] = 2.5 },
		func(p map[string]any) { delete(p, "expectedKernel") },
		func(p map[string]any) { p["expectedKernel"] = "6.1; reboot" },
		func(p map[string]any) { p["requiredUnits"] = []any{"ssh"} },
		func(p map[string]any) { p["requiredUnits"] = []any{"ssh.service", "ssh.service"} },
		func(p map[string]any) { p["message"] = "free text" },
		func(p map[string]any) { p["ignoreSessions"] = "yes" },
	}
	for i, m := range bad {
		p := rebootParams("required")
		m(p)
		if _, ok := ParseRebootParams(p); ok {
			t.Errorf("case %d accepted: %v", i, p)
		}
	}
}

func servicesPlan(units ...any) map[string]any {
	p := linuxRebootPlan(nil)
	p["action"] = map[string]any{"id": "linux.services.restart", "version": 1}
	p["params"] = map[string]any{"units": units}
	return p
}

// try-restart only on units the computer's own detection lists, only when
// running, each checked active afterwards.
func TestServicesRestartOnlyListedRunningUnits(t *testing.T) {
	ops := plainVM()
	ops.units["ssh.service"] = []string{"inactive"}
	r, _ := runLinux(t, servicesPlan("cron.service", "ssh.service", "nginx.service"), ops)
	expect(t, r, "succeeded", "")
	if !reflect.DeepEqual(ops.restarted, []string{"cron.service"}) {
		t.Fatalf("restarted %v", ops.restarted)
	}
	if r.Observed["unit:cron.service"] != "restarted:active" || r.Observed["unit:ssh.service"] != "not_running:inactive" || r.Observed["unit:nginx.service"] != "not_listed" {
		t.Fatalf("observed %v", r.Observed)
	}
}

func TestServicesRestartFailsWhenAUnitDoesNotStayActive(t *testing.T) {
	ops := plainVM()
	ops.units["cron.service"] = []string{"active", "active", "failed"}
	r, _ := runLinux(t, servicesPlan("cron.service"), ops)
	expect(t, r, "failed", "did_not_remain_active")
}

func TestServicesRestartRefusals(t *testing.T) {
	// Unknown detection restarts nothing.
	ops := plainVM()
	ops.candidates = nil
	r, _ := runLinux(t, servicesPlan("cron.service"), ops)
	expect(t, r, "not_executed", "restart_state_unknown")
	if len(ops.restarted) != 0 {
		t.Fatal("restarted with unknown detection")
	}
	// No systemd: not supported, never guessed.
	ops2 := plainVM()
	ops2.facts.Init = "openrc"
	r2, _ := runLinux(t, servicesPlan("cron.service"), ops2)
	expect(t, r2, "refused", "not_supported")
	// Units never restartable through Rem0te, whatever a scan says.
	for _, u := range []string{"rem0te-linux-worker.service", "dbus.service", "user@1000.service", "getty@tty1.service", "ssh", "../x.service", "-x.service"} {
		if RestartUnits(map[string]any{"units": []any{u}}) != nil {
			t.Errorf("%s accepted", u)
		}
	}
}

func TestRebootCheckVerdicts(t *testing.T) {
	rec := LinuxRebootRecord{JobID: job, BootIDBefore: bootA, KernelBefore: "6.1.0-18-amd64", ExpectedKernel: "6.1.0-21-amd64",
		RequiredUnits: []string{"ssh.service"}, ScheduledFor: now.Format(time.RFC3339)}
	later := now.Add(20 * time.Minute)
	ops := plainVM()
	c, ready := BuildRebootCheck(rec, ops, wEndpoint, SecretSHA256("device-secret"), later)
	if !ready || !c.Verified || !c.Rebooted || len(c.Failures) != 0 {
		t.Fatalf("good reboot: %+v", c)
	}
	// Boot id unchanged: too early, then failed.
	ops2 := plainVM()
	ops2.post.BootID = bootA
	if _, ready := BuildRebootCheck(rec, ops2, wEndpoint, "x", now.Add(5*time.Minute)); ready {
		t.Fatal("decided before the reboot was overdue")
	}
	c2, ready := BuildRebootCheck(rec, ops2, wEndpoint, "x", later)
	if !ready || c2.Verified || !reflect.DeepEqual(c2.Failures, []string{"boot_id_unchanged"}) {
		t.Fatalf("unchanged boot id: %+v", c2)
	}
	// The wrong kernel.
	ops3 := plainVM()
	ops3.post.Kernel = "6.1.0-18-amd64"
	c3, _ := BuildRebootCheck(rec, ops3, wEndpoint, "x", later)
	if c3.Verified || !reflect.DeepEqual(c3.Failures, []string{"kernel_mismatch"}) {
		t.Fatalf("wrong kernel: %+v", c3)
	}
	// An unknown package database never passes; a unit not active fails.
	ops4 := plainVM()
	ops4.post.PMDbOK = nil
	ops4.units["ssh.service"] = []string{"failed"}
	c4, _ := BuildRebootCheck(rec, ops4, wEndpoint, "x", later)
	if c4.Verified || !reflect.DeepEqual(c4.Failures, []string{"pm_db_unknown", "unit_not_active:ssh.service"}) {
		t.Fatalf("db unknown + unit: %+v", c4)
	}
	// A unit still starting is waited for, a few polls.
	ops5 := plainVM()
	ops5.units["ssh.service"] = []string{"activating"}
	if _, ready := BuildRebootCheck(rec, ops5, wEndpoint, "x", later); ready {
		t.Fatal("decided while a unit was starting")
	}
	rec.Checks = MaxSettleChecks
	c5, ready := BuildRebootCheck(rec, ops5, wEndpoint, "x", later)
	if !ready || c5.Verified {
		t.Fatalf("a unit that never finished starting passed: %+v", c5)
	}
}

func TestScheduleFailureLeavesNoRecord(t *testing.T) {
	ops := plainVM()
	ops.schedErr = errors.New("shutdown exited 1")
	r, f := runLinux(t, linuxRebootPlan(rebootParams("required")), ops)
	expect(t, r, "failed", "schedule_failed")
	if _, ok := ReadRebootRecord(f.dir); ok {
		t.Fatal("a reboot that was not scheduled left a record")
	}
}

func TestNeitherActionIsInTheWindowsCatalog(t *testing.T) {
	for _, s := range Supported() {
		if strings.HasPrefix(s, "linux.") {
			t.Fatalf("the Windows agent reports %s", s)
		}
	}
	f := newFixture(t)
	q := basePlan()
	q["action"] = map[string]any{"id": "linux.reboot", "version": 1}
	q["params"] = rebootParams("authorized")
	expect(t, f.run(f.envelope(q, nil)), "refused", "unknown_action")
}
