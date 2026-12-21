package agent_test

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
)

// The console's approved removal (0.250, §251): the same removal as the
// command, entered only as SYSTEM with a job id, and the command still
// refusing SYSTEM (TestUninstallRefusesSystemAndUnelevated).

const approvedJob = "0123456789abcdef0123456789abcdef"

func asSystem(f *fakeUninstall) *fakeUninstall {
	f.name, f.elevated, f.system = `NT AUTHORITY\SYSTEM`, true, true
	return f
}

func TestApprovedRemovalRemovesTheSameAndNamesTheJob(t *testing.T) {
	p, pd, f := uninstallFixture(t)
	asSystem(f)
	plan := agent.RemovalPlan(agent.ApprovedRemoval{Paths: p, JobID: approvedJob}, f)
	if plan["rustdesk"] != "keep" || plan["tasks"] != "Rem0teHeartbeat,Rem0teEnrollment" || plan["folders"] != "3" || plan["finalReport"] != "portal" || plan["rustdeskInstalled"] != "true" {
		t.Fatalf("plan %v", plan)
	}
	for k, v := range plan {
		if len(v) > 80 || strings.ContainsAny(v, `\/`) {
			t.Fatalf("plan %s=%q is not a short word or count", k, v)
		}
	}
	if !f.tasks["Rem0teHeartbeat"] || !exists(p.StateDir) {
		t.Fatal("the plan changed something")
	}
	r, err := agent.RemoveForApprovedAction(agent.ApprovedRemoval{Paths: p, JobID: approvedJob}, f)
	if err != nil || len(r.Errors) != 0 {
		t.Fatalf("%v %v", err, r.Errors)
	}
	for _, gone := range []string{p.InstallDir, p.StateDir, filepath.Join(pd, "Rem0te-install-"+strings.Repeat("ab", 16))} {
		if exists(gone) {
			t.Fatalf("%s is still there", gone)
		}
	}
	if f.tasks["Rem0teHeartbeat"] || f.tasks["Rem0teEnrollment"] || !f.tasks["Other"] || f.run["Rem0teTray"] || f.reg["64"] {
		t.Fatalf("left: tasks %v run %v reg %v", f.tasks, f.run, f.reg)
	}
	if !f.rustdesk || r.Rustdesk != "kept" {
		t.Fatal("RustDesk was not kept as the plan said")
	}
	if len(f.reported) != 1 || f.reported[0].JobID != approvedJob || f.reported[0].Operator != agent.ApprovedOperator || f.reported[0].Rustdesk != "kept" {
		t.Fatalf("report %+v", f.reported)
	}
}

func TestApprovedRemovalRemovesRustdeskWhenThePlanSaysSo(t *testing.T) {
	p, _, f := uninstallFixture(t)
	asSystem(f)
	r, err := agent.RemoveForApprovedAction(agent.ApprovedRemoval{Paths: p, JobID: approvedJob, RemoveRustdesk: true}, f)
	if err != nil || r.Rustdesk != "removed" || f.rustdesk {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestApprovedRemovalRunsOnlyAsSystemWithAJob(t *testing.T) {
	cases := map[string]func(f *fakeUninstall, o *agent.ApprovedRemoval){
		"an elevated administrator": func(f *fakeUninstall, _ *agent.ApprovedRemoval) { f.system = false },
		"unknown owner":             func(f *fakeUninstall, _ *agent.ApprovedRemoval) { f.opErr = errors.New("no token") },
		"no job":                    func(_ *fakeUninstall, o *agent.ApprovedRemoval) { o.JobID = "" },
		"not a job id":              func(_ *fakeUninstall, o *agent.ApprovedRemoval) { o.JobID = "../../x" },
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			p, _, f := uninstallFixture(t)
			asSystem(f)
			o := agent.ApprovedRemoval{Paths: p, JobID: approvedJob}
			set(f, &o)
			if _, err := agent.RemoveForApprovedAction(o, f); !errors.Is(err, agent.ErrRefuse) {
				t.Fatalf("not refused: %v", err)
			}
			if !exists(p.AgentExe()) || !f.tasks["Rem0teHeartbeat"] || len(f.reported) != 0 {
				t.Fatal("a refusal changed something")
			}
		})
	}
	// And the command, as SYSTEM, is still refused (§236 unchanged).
	p, _, f := uninstallFixture(t)
	asSystem(f)
	if _, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f); !errors.Is(err, agent.ErrRefuse) || !exists(p.AgentExe()) {
		t.Fatalf("the command ran as SYSTEM: %v", err)
	}
}

func TestApprovedRemovalRefusesToKeepRustdeskAfterManagedSecureAccess(t *testing.T) {
	p, _, f := uninstallFixture(t)
	asSystem(f)
	os.MkdirAll(p.MsaEnforceDir(), 0o700)
	o := agent.ApprovedRemoval{Paths: p, JobID: approvedJob}
	if err := agent.ApprovedRemovalRefusal(o, f); !errors.Is(err, agent.ErrRefuse) {
		t.Fatalf("refusal %v", err)
	}
	if _, err := agent.RemoveForApprovedAction(o, f); !errors.Is(err, agent.ErrRefuse) || !exists(p.AgentExe()) {
		t.Fatalf("kept RustDesk with MSA settings in place: %v", err)
	}
	o.RemoveRustdesk = true
	if _, err := agent.RemoveForApprovedAction(o, f); err != nil || exists(p.StateDir) {
		t.Fatalf("with RustDesk going too it proceeds: %v", err)
	}
}

// The action holds its job lock and its log open; both go at the restart,
// with the folders that hold them, rather than failing the removal.
func TestApprovedRemovalLeavesHeldFilesForRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a read-only directory does not stop deletion on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	p, _, f := uninstallFixture(t)
	asSystem(f)
	locks := filepath.Join(p.StateDir, "actions", "locks")
	os.MkdirAll(locks, 0o700)
	lock := filepath.Join(locks, approvedJob+".lock")
	os.WriteFile(lock, nil, 0o600)
	if err := os.Chmod(locks, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(locks, 0o700)
	r, err := agent.RemoveForApprovedAction(agent.ApprovedRemoval{Paths: p, JobID: approvedJob, Held: []string{lock}}, f)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Errors) != 0 || len(r.AtRestart) == 0 || r.AtRestart[0] != lock {
		t.Fatalf("restart %v errors %v", r.AtRestart, r.Errors)
	}
	if f.reported[0].Leftovers != len(r.AtRestart) || f.reported[0].Failed != 0 {
		t.Fatalf("report %+v", f.reported[0])
	}
}
