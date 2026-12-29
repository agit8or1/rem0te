//go:build windows && labwindows

package main

// The Windows lab for `rem0te-agent.exe uninstall` (0.240, §236,
// dm.windows-agent-removal). On a disposable GitHub runner only
// (REM0TE_LAB=1), in its own job.
//
// What is real and what is not, exactly:
//   - REAL: the agent binary, built from this checkout and run from its
//     installed path as `uninstall --yes --keep-rustdesk` by the runner's
//     elevated administrator; the Task Scheduler (schtasks.exe), the HKLM Run
//     key and HKLM\SOFTWARE\Rem0te in both registry views; the process table
//     (two running copies of the agent and one of the tray, which must be
//     ended); NTFS, including a SYSTEM-only folder like msa\enforce and a
//     junction that must be removed as a link and never followed;
//     MoveFileEx's delete-at-restart list for the running program itself.
//   - STAND-IN: the install. A signed install needs a portal and a signed
//     release, which the runner has neither of, so the layout is made here
//     by the exact names the signed install script and agent use (tasks,
//     Run value, folders, registry keys). RustDesk is not installed, so
//     --remove-rustdesk and the portal report are not exercised: the report
//     has no portal to reach and says so.

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

func labRun(t *testing.T, name string, args ...string) (string, int) {
	t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("%s %v: %v", name, args, err)
	}
	return string(out), code
}

func taskThere(t *testing.T, name string) bool {
	_, code := labRun(t, "schtasks.exe", "/Query", "/TN", name)
	return code == 0
}

func TestLabAgentUninstall(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "agent/uninstall")
	p := defaultPaths()
	pd := filepath.Dir(p.StateDir)
	if _, err := os.Stat(p.StateDir); err == nil {
		t.Fatalf("%s already exists: this runner is not fresh", p.StateDir)
	}

	// 1. The agent, built from this checkout, at its installed path.
	if err := os.MkdirAll(filepath.Join(p.InstallDir, "tray"), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", p.AgentExe(), ".").CombinedOutput(); err != nil {
		t.Fatalf("building the agent: %v\n%s", err, out)
	}
	// The tray: a copy of this test binary, so it can run and be ended.
	self, _ := os.Executable()
	raw, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.TrayExe(), raw, 0o755); err != nil {
		t.Fatal(err)
	}
	// Two running trays, which must be ended. (The agent's own image is
	// ended by the same call; a copy of it cannot run here without a
	// portal, and this run's own process must never be ended.)
	var procs []*exec.Cmd
	for i := 0; i < 2; i++ {
		c := exec.Command(p.TrayExe(), "--lab-sleep", "600")
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		procs = append(procs, c)
	}
	t.Cleanup(func() {
		for _, c := range procs {
			_ = c.Process.Kill()
		}
	})

	// 2. State: files, a SYSTEM-only folder, a junction to a folder that
	//    must survive, and the verified bootstrap's folder.
	for _, d := range []string{filepath.Join(p.StateDir, "tuf"), filepath.Join(p.StateDir, "Logs"), filepath.Join(p.StateDir, "msa", "enforce"), filepath.Join(p.StateDir, "actions", "results")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for f, body := range map[string]string{
		p.PinFile(): `{"host":"relay.lab.invalid","key":"k","portalHost":"portal.lab.invalid"}`,
		filepath.Join(p.StateDir, "heartbeat.dat"):                `{"host":"portal.lab.invalid","agentSecret":"lab-secret-lab-secret"}`,
		filepath.Join(p.StateDir, "heartbeat.ps1"):                "# lab",
		filepath.Join(p.StateDir, "Logs", "agent.log"):            "lab",
		filepath.Join(p.StateDir, "msa", "enforce", "saved.json"): "{}",
	} {
		if err := os.WriteFile(f, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out, code := labRun(t, "icacls.exe", filepath.Join(p.StateDir, "msa", "enforce"), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F"); code != 0 {
		t.Fatalf("icacls: %s", out)
	}
	precious := filepath.Join(pd, "Rem0teLabPrecious")
	os.MkdirAll(precious, 0o755)
	os.WriteFile(filepath.Join(precious, "keep.txt"), []byte("keep"), 0o644)
	t.Cleanup(func() { os.RemoveAll(precious) })
	if out, code := labRun(t, "cmd.exe", "/c", "mklink", "/J", filepath.Join(p.StateDir, "Logs", "junction"), precious); code != 0 {
		t.Fatalf("mklink /J: %s", out)
	}
	boot := filepath.Join(pd, "Rem0te-install-"+strings.Repeat("0a", 16))
	os.MkdirAll(boot, 0o755)
	os.WriteFile(filepath.Join(boot, "rem0te-agent.exe"), []byte("MZ"), 0o644)
	decoyBoot := filepath.Join(pd, "Rem0te-install-lab")
	os.MkdirAll(decoyBoot, 0o755)
	t.Cleanup(func() { os.RemoveAll(decoyBoot) })

	// 3. Tasks, the Run value and the registry, with neighbours that must stay.
	for _, task := range []string{"Rem0teHeartbeat", "Rem0teEnrollment", "Rem0teLabNeighbour"} {
		if out, code := labRun(t, "schtasks.exe", "/Create", "/F", "/TN", task, "/SC", "DAILY", "/ST", "03:00", "/RU", "SYSTEM", "/TR", `C:\Windows\System32\whoami.exe`); code != 0 {
			t.Fatalf("schtasks /Create %s: %s", task, out)
		}
	}
	t.Cleanup(func() { labRun(t, "schtasks.exe", "/Delete", "/TN", "Rem0teLabNeighbour", "/F") })
	rk, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE|registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	rk.SetStringValue("Rem0teTray", `"`+p.TrayExe()+`" --standard`)
	rk.SetStringValue("Rem0teLabNeighbour", "x")
	rk.Close()
	t.Cleanup(func() {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE); err == nil {
			k.DeleteValue("Rem0teLabNeighbour")
			k.Close()
		}
	})
	for _, path := range []string{`SOFTWARE\Rem0te\InstallTrust`, `SOFTWARE\WOW6432Node\Rem0te\InstallTrust`, `SOFTWARE\Rem0teLabNeighbour`} {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		k.SetDWordValue("timestamp", 5)
		k.Close()
	}
	t.Cleanup(func() { registry.DeleteKey(registry.LOCAL_MACHINE, `SOFTWARE\Rem0teLabNeighbour`) })
	n.Logf("stand-in install made: 2 running trays, 2 tasks, Run value, HKLM\\SOFTWARE\\Rem0te in both views, a SYSTEM-only folder and a junction")

	// 4. The real command, from its installed path, as an administrator.
	out, code := labRun(t, p.AgentExe(), "uninstall", "--yes", "--keep-rustdesk")
	n.Logf("rem0te-agent.exe uninstall --yes --keep-rustdesk exited %d", code)
	t.Logf("%s", out)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}

	// 5. Nothing left but the running program's own file and folder, marked
	//    for the restart; the neighbours all still there.
	for _, task := range []string{"Rem0teHeartbeat", "Rem0teEnrollment"} {
		if taskThere(t, task) {
			t.Errorf("task %s is still there", task)
		}
	}
	if !taskThere(t, "Rem0teLabNeighbour") {
		t.Error("a task that is not the agent's was removed")
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, registry.QUERY_VALUE); err == nil {
		if _, _, err := k.GetStringValue("Rem0teTray"); err == nil {
			t.Error("the Rem0teTray Run value is still there")
		}
		if _, _, err := k.GetStringValue("Rem0teLabNeighbour"); err != nil {
			t.Error("a Run value that is not the agent's was removed")
		}
		k.Close()
	}
	for _, path := range []string{`SOFTWARE\Rem0te`, `SOFTWARE\WOW6432Node\Rem0te`} {
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE|registry.WOW64_64KEY); err == nil {
			k.Close()
			t.Errorf("HKLM\\%s is still there", path)
		}
	}
	if k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Rem0teLabNeighbour`, registry.QUERY_VALUE); err != nil {
		t.Error("a registry key that is not the agent's was removed")
	} else {
		k.Close()
	}
	for _, gone := range []string{p.StateDir, boot, p.TrayExe(), filepath.Join(p.InstallDir, "tray")} {
		if _, err := os.Lstat(gone); err == nil {
			t.Errorf("%s is still there", gone)
		}
	}
	if _, err := os.Stat(filepath.Join(precious, "keep.txt")); err != nil {
		t.Error("the junction was followed: a folder outside the agent's lost its contents")
	}
	if _, err := os.Stat(decoyBoot); err != nil {
		t.Error("a folder that only looks like the bootstrap's was removed")
	}
	for i, c := range procs {
		if err := c.Wait(); err == nil {
			t.Errorf("tray %d exited cleanly: it should have been ended", i)
		}
	}
	// The running program's own file: still there, and on Windows'
	// delete-at-restart list with its folder.
	if _, err := os.Stat(p.AgentExe()); err != nil {
		t.Logf("the agent's own file is already gone (%v)", err)
	}
	sm, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Control\Session Manager`, registry.QUERY_VALUE)
	if err != nil {
		t.Fatal(err)
	}
	pending, _, _ := sm.GetStringsValue("PendingFileRenameOperations")
	sm.Close()
	joined := strings.ToLower(strings.Join(pending, "|"))
	for _, want := range []string{p.AgentExe(), p.InstallDir} {
		if !strings.Contains(joined, strings.ToLower(want)) {
			t.Errorf("%s is not on the delete-at-restart list: %v", want, pending)
		}
	}
	if !strings.Contains(out, "The portal was not told") {
		t.Error("the summary should say the portal was not told (the lab has no portal)")
	}
	n.Logf("after: tasks, Run value, both registry views, state, tray, bootstrap folder gone; junction target kept; agent file and folder on the restart list")

	// 6. The operator check read the real token: an elevated administrator,
	//    not SYSTEM (the refusals themselves are internal/agent's unit tests).
	name, elevated, system, err := (&winPlatform{paths: p}).Operator()
	if err != nil || !elevated || system {
		t.Fatalf("the lab's operator: %q elevated=%v system=%v err=%v", name, elevated, system, err)
	}
	if !strings.Contains(out, "Run by "+name) {
		t.Errorf("the summary does not name %s", name)
	}
}

// TestLabApprovedRemovalDryRun (0.250, §251, dm.windows-agent-removal-console):
// the console's path into the same removal, as a DRY RUN only. It never
// removes anything, so it runs after TestLabAgentUninstall in the same job.
//
// What it proves on real Windows, and only this:
//   - RemovalPlan, the starting report's contents, reads the real Task
//     Scheduler by the exact task names and the stand-in folders, and
//     changes nothing;
//   - the approved entry (RemoveForApprovedAction) reads the runner's real
//     token, an elevated administrator that is not SYSTEM, and refuses it
//     before it touches anything: an administrator at the computer cannot
//     enter the console's path (the command is the way for them, §236).
//
// What it does NOT prove: a removal as SYSTEM started by a real heartbeat,
// the starting report's round trip through a real portal, the agent's last
// report, or anything about RustDesk (not installed here). Those need a lab
// computer with a portal (lab.windows-agent-removal-console).
func TestLabApprovedRemovalDryRun(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "agent/remove-approved-dry-run")
	root := t.TempDir()
	p := agent.Paths{InstallDir: filepath.Join(root, "Program Files", "Rem0te"), StateDir: filepath.Join(root, "ProgramData", "Rem0te")}
	for _, d := range []string{filepath.Join(p.InstallDir, "tray"), filepath.Join(p.StateDir, "actions", "journal")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(p.PinFile(), []byte(`{"host":"relay.lab.invalid","key":"k","portalHost":"portal.lab.invalid"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The real task names, created for this test and removed after it.
	for _, task := range agent.UninstallTasks {
		if out, code := labRun(t, "schtasks.exe", "/Create", "/F", "/TN", task, "/SC", "DAILY", "/ST", "03:00", "/RU", "SYSTEM", "/TR", `C:\Windows\System32\whoami.exe`); code != 0 {
			t.Fatalf("schtasks /Create %s: %s", task, out)
		}
		task := task
		t.Cleanup(func() { labRun(t, "schtasks.exe", "/Delete", "/TN", task, "/F") })
	}
	ops := winUninstall{w: &winPlatform{paths: p}}
	o := agent.ApprovedRemoval{Paths: p, JobID: strings.Repeat("ab", 16)}

	plan := agent.RemovalPlan(o, ops)
	n.Logf("RemovalPlan on real Windows: %v", plan)
	if plan["tasks"] != "Rem0teHeartbeat,Rem0teEnrollment" || plan["folders"] != "2" || plan["finalReport"] != "portal" || plan["rustdesk"] != "keep" {
		t.Fatalf("plan %v", plan)
	}

	_, err := agent.RemoveForApprovedAction(o, ops)
	if !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "only as SYSTEM") {
		t.Fatalf("the runner's administrator was not refused: %v", err)
	}
	for _, task := range agent.UninstallTasks {
		if !taskThere(t, task) {
			t.Errorf("task %s was removed by a refused dry run", task)
		}
	}
	for _, d := range []string{p.InstallDir, p.StateDir, p.PinFile()} {
		if _, err := os.Stat(d); err != nil {
			t.Errorf("%s was removed by a refused dry run", d)
		}
	}
	n.Logf("the approved entry refused the runner's elevated administrator (not SYSTEM) and changed nothing")
}
