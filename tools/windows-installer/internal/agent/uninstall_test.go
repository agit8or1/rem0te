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

// fakeUninstall is Windows for Uninstall: tasks, the Run key, the registry
// tree in two views, processes by image, RustDesk, and the portal.
type fakeUninstall struct {
	name             string
	elevated, system bool
	opErr            error
	tasks            map[string]bool
	run              map[string]bool
	reg              map[string]bool // view -> present
	procs            map[string]int  // image -> running count
	rustdesk         bool
	rustdeskFails    bool
	rid, secret      string
	reportErr        error
	reported         []agent.RemovalReport
	reportedTo       []string
	unlocked         []string
	atRestart        []string
	calls            []string
	stopped          []string
}

func (f *fakeUninstall) Operator() (string, bool, bool, error) {
	return f.name, f.elevated, f.system, f.opErr
}
func (f *fakeUninstall) TaskExists(n string) (bool, error) {
	f.calls = append(f.calls, "exists "+n)
	return f.tasks[n], nil
}
func (f *fakeUninstall) DeleteTask(n string) error {
	f.calls = append(f.calls, "delete "+n)
	delete(f.tasks, n)
	return nil
}
func (f *fakeUninstall) DeleteRunValue(n string) (bool, error) {
	f.calls = append(f.calls, "run "+n)
	had := f.run[n]
	delete(f.run, n)
	return had, nil
}
func (f *fakeUninstall) DeleteRegistryTree(view string) (bool, error) {
	f.calls = append(f.calls, "reg "+view)
	had := f.reg[view]
	delete(f.reg, view)
	return had, nil
}
func (f *fakeUninstall) StopImages(paths []string) (int, error) {
	n := 0
	for _, p := range paths {
		f.stopped = append(f.stopped, p)
		n += f.procs[p]
		delete(f.procs, p)
	}
	return n, nil
}
func (f *fakeUninstall) Unlock(dir string) error {
	f.unlocked = append(f.unlocked, dir)
	return nil
}
func (f *fakeUninstall) DeleteAtRestart(p string) error {
	f.atRestart = append(f.atRestart, p)
	return nil
}
func (f *fakeUninstall) RustdeskInstalled() bool { return f.rustdesk }
func (f *fakeUninstall) RemoveRustdesk() error {
	f.calls = append(f.calls, "remove rustdesk")
	if f.rustdeskFails {
		return errors.New("rustdesk.exe is still there")
	}
	f.rustdesk = false
	return nil
}
func (f *fakeUninstall) Identity() (string, string, error) { return f.rid, f.secret, nil }
func (f *fakeUninstall) Report(portal, rid, secret string, r agent.RemovalReport) error {
	if rid != f.rid || secret != f.secret {
		return errors.New("reported as another computer")
	}
	f.reportedTo = append(f.reportedTo, portal)
	f.reported = append(f.reported, r)
	return f.reportErr
}

func uninstallFixture(t *testing.T) (agent.Paths, string, *fakeUninstall) {
	t.Helper()
	root := t.TempDir()
	pd := filepath.Join(root, "ProgramData")
	p := agent.Paths{InstallDir: filepath.Join(root, "Program Files", "Rem0te"), StateDir: filepath.Join(pd, "Rem0te")}
	for _, d := range []string{filepath.Join(p.InstallDir, "tray"), filepath.Join(p.StateDir, "tuf"), filepath.Join(p.StateDir, "actions", "results"), filepath.Join(p.StateDir, "Logs"), filepath.Join(p.StateDir, "tray", "users")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, body string) {
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(p.AgentExe(), "MZagent")
	write(p.TrayExe(), "MZtray")
	write(p.PinFile(), `{"host":"relay.example.com","key":"k","portalHost":"portal.example.com"}`)
	write(filepath.Join(p.StateDir, "heartbeat.dat"), "\ufeff"+`{"host":"portal.example.com","agentSecret":"s3cr3t-s3cr3t-s3cr3t"}`)
	write(filepath.Join(p.StateDir, "heartbeat.ps1"), "# heartbeat")
	write(filepath.Join(p.StateDir, "tuf", "root.json"), "{}")
	write(filepath.Join(p.StateDir, "Logs", "agent.log"), "log")
	// The verified bootstrap's folder, and neighbours that must survive.
	boot := filepath.Join(pd, "Rem0te-install-"+strings.Repeat("ab", 16))
	os.MkdirAll(boot, 0o700)
	write(filepath.Join(boot, "rem0te-agent.exe"), "MZ")
	os.MkdirAll(filepath.Join(pd, "Rem0te-install-notaguid"), 0o700)
	os.MkdirAll(filepath.Join(pd, "Rem0teOther"), 0o700)
	os.MkdirAll(filepath.Join(pd, "RustDesk"), 0o700)
	f := &fakeUninstall{
		name: `WKS1\admin`, elevated: true,
		tasks:    map[string]bool{"Rem0teHeartbeat": true, "Rem0teEnrollment": true, "Rem0teHeartbeatX": true, "Other": true},
		run:      map[string]bool{"Rem0teTray": true, "Rem0teTrayOther": true},
		reg:      map[string]bool{"64": true, "32": false},
		procs:    map[string]int{p.AgentExe(): 2, p.TrayExe(): 1},
		rustdesk: true, rid: "123456789", secret: "s3cr3t-s3cr3t-s3cr3t",
	}
	return p, pd, f
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

func TestUninstallRemovesEverythingAndKeepsRustdeskByDefault(t *testing.T) {
	p, pd, f := uninstallFixture(t)
	r, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
	if err != nil {
		t.Fatal(err)
	}
	if r.ExitCode() != 0 || len(r.Errors) != 0 {
		t.Fatalf("errors: %v", r.Errors)
	}
	for _, gone := range []string{p.InstallDir, p.StateDir, filepath.Join(pd, "Rem0te-install-"+strings.Repeat("ab", 16))} {
		if exists(gone) {
			t.Fatalf("%s is still there", gone)
		}
	}
	for _, kept := range []string{filepath.Join(pd, "Rem0te-install-notaguid"), filepath.Join(pd, "Rem0teOther"), filepath.Join(pd, "RustDesk")} {
		if !exists(kept) {
			t.Fatalf("%s was removed: it is not the agent's", kept)
		}
	}
	if f.tasks["Rem0teHeartbeat"] || f.tasks["Rem0teEnrollment"] || !f.tasks["Rem0teHeartbeatX"] || !f.tasks["Other"] {
		t.Fatalf("tasks left: %v", f.tasks)
	}
	if f.run["Rem0teTray"] || !f.run["Rem0teTrayOther"] {
		t.Fatalf("Run values: %v", f.run)
	}
	if f.reg["64"] {
		t.Fatal("HKLM\\SOFTWARE\\Rem0te is still there")
	}
	if len(f.procs) != 0 || strings.Join(f.stopped, "|") != p.AgentExe()+"|"+p.TrayExe() {
		t.Fatalf("processes: stopped %v, left %v (the agent before the tray)", f.stopped, f.procs)
	}
	if !f.rustdesk || r.Rustdesk != "kept" {
		t.Fatal("RustDesk is kept unless asked")
	}
	for _, c := range f.calls {
		if c == "remove rustdesk" {
			t.Fatal("RustDesk's uninstaller ran without being asked")
		}
	}
	if !r.Reported || len(f.reported) != 1 || f.reportedTo[0] != "portal.example.com" {
		t.Fatalf("report: %+v to %v (%s)", f.reported, f.reportedTo, r.ReportErr)
	}
	if got := f.reported[0]; got.Operator != `WKS1\admin` || got.Rustdesk != "kept" || got.Leftovers != 0 || got.Failed != 0 {
		t.Fatalf("report body %+v", got)
	}
	// SYSTEM-only folders are unlocked before they are read.
	if len(f.unlocked) == 0 || f.unlocked[0] != p.StateDir {
		t.Fatalf("unlocked %v", f.unlocked)
	}
	// Idempotent: a second run finds nothing and fails on nothing.
	r2, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
	if err != nil || len(r2.Errors) != 0 {
		t.Fatalf("second run: %v %v", err, r2.Errors)
	}
}

func TestUninstallRefusesSystemAndUnelevated(t *testing.T) {
	cases := map[string]func(f *fakeUninstall){
		"SYSTEM":        func(f *fakeUninstall) { f.system = true },
		"not elevated":  func(f *fakeUninstall) { f.elevated = false },
		"unknown owner": func(f *fakeUninstall) { f.opErr = errors.New("no token") },
	}
	for name, set := range cases {
		t.Run(name, func(t *testing.T) {
			p, _, f := uninstallFixture(t)
			set(f)
			_, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
			if !errors.Is(err, agent.ErrRefuse) {
				t.Fatalf("err = %v", err)
			}
			if !exists(p.AgentExe()) || !exists(p.StateDir) || len(f.calls) != 0 || len(f.reported) != 0 {
				t.Fatal("a refusal changed something")
			}
		})
	}
}

func TestUninstallNeedsConfirmation(t *testing.T) {
	p, _, f := uninstallFixture(t)
	if _, err := agent.Uninstall(agent.UninstallOptions{Paths: p}, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("no console and no --yes: %v", err)
	}
	if _, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Interactive: true, In: strings.NewReader("n\n")}, f); !errors.Is(err, agent.ErrRefuse) {
		t.Fatalf("answered no: %v", err)
	}
	if _, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Interactive: true, In: strings.NewReader("")}, f); !errors.Is(err, agent.ErrRefuse) {
		t.Fatalf("no answer: %v", err)
	}
	if !exists(p.AgentExe()) || len(f.calls) != 0 {
		t.Fatal("removed without confirmation")
	}
	// Yes, then no to RustDesk.
	r, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Interactive: true, In: strings.NewReader("y\nn\n")}, f)
	if err != nil || exists(p.StateDir) || r.Rustdesk != "kept" || !f.rustdesk {
		t.Fatalf("%v %+v", err, r)
	}
}

func TestUninstallRemovesRustdeskWhenAsked(t *testing.T) {
	p, _, f := uninstallFixture(t)
	r, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Interactive: true, In: strings.NewReader("yes\ny\n")}, f)
	if err != nil || f.rustdesk || r.Rustdesk != "removed" || f.reported[0].Rustdesk != "removed" {
		t.Fatalf("%v %+v", err, r)
	}
	p, _, f = uninstallFixture(t)
	f.rustdeskFails = true
	r, _ = agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true, Rustdesk: agent.RustdeskRemove}, f)
	if r.Rustdesk != "not_removed" || r.ExitCode() != 1 || f.reported[0].Failed != 1 {
		t.Fatalf("%+v", r)
	}
}

func TestUninstallRefusesToKeepRustdeskAfterManagedSecureAccess(t *testing.T) {
	p, _, f := uninstallFixture(t)
	os.MkdirAll(p.MsaEnforceDir(), 0o700)
	_, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true, Rustdesk: agent.RustdeskKeep}, f)
	if !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "--remove-rustdesk") || !exists(p.AgentExe()) {
		t.Fatalf("kept RustDesk with MSA settings in place: %v", err)
	}
	if _, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true, Rustdesk: agent.RustdeskRemove}, f); err != nil || exists(p.StateDir) {
		t.Fatalf("with RustDesk going too it proceeds: %v", err)
	}
}

func TestUninstallNeverFollowsALink(t *testing.T) {
	p, pd, f := uninstallFixture(t)
	outside := filepath.Join(pd, "Precious")
	os.MkdirAll(outside, 0o700)
	os.WriteFile(filepath.Join(outside, "keep.txt"), []byte("x"), 0o600)
	if err := os.Symlink(outside, filepath.Join(p.StateDir, "Logs", "link")); err != nil {
		t.Skip("no symlinks here:", err)
	}
	r, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
	if err != nil || len(r.Errors) != 0 {
		t.Fatalf("%v %v", err, r.Errors)
	}
	if !exists(filepath.Join(outside, "keep.txt")) {
		t.Fatal("followed a link out of the agent's folder")
	}
	// A state directory that is itself a link is refused, not followed.
	p2, pd2, f2 := uninstallFixture(t)
	os.RemoveAll(p2.StateDir)
	target := filepath.Join(pd2, "Elsewhere")
	os.MkdirAll(target, 0o700)
	os.WriteFile(filepath.Join(target, "keep.txt"), []byte("x"), 0o600)
	os.Symlink(target, p2.StateDir)
	r2, _ := agent.Uninstall(agent.UninstallOptions{Paths: p2, Yes: true}, f2)
	if !exists(filepath.Join(target, "keep.txt")) || r2.ExitCode() != 1 {
		t.Fatalf("followed a linked state directory: %+v", r2)
	}
}

func TestUninstallLeavesItsOwnRunningFileForRestart(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("a read-only directory does not stop deletion on Windows; the lab runs the real case (TestLabAgentUninstall)")
	}
	p, _, f := uninstallFixture(t)
	self := p.AgentExe()
	// A directory that refuses to give up one file, as Windows refuses a
	// running program: make the file undeletable by removing write on its
	// directory is not portable, so stand in with a read-only directory.
	os.RemoveAll(filepath.Join(p.InstallDir, "tray"))
	if err := os.Chmod(p.InstallDir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(p.InstallDir, 0o700)
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	r, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true, Self: self}, f)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(r.AtRestart, "|") != self+"|"+p.InstallDir || len(r.Errors) != 0 || r.ExitCode() != 0 {
		t.Fatalf("left for restart: %v; errors %v", r.AtRestart, r.Errors)
	}
	if f.reported[0].Leftovers != len(r.AtRestart) {
		t.Fatalf("report leftovers %d", f.reported[0].Leftovers)
	}
}

func TestUninstallReportNeedsPortalAndIdentity(t *testing.T) {
	p, _, f := uninstallFixture(t)
	os.Remove(p.PinFile())
	os.WriteFile(filepath.Join(p.StateDir, "heartbeat.dat"), []byte(`{"host":"not a host!"}`), 0o600)
	r, err := agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
	if err != nil || r.Reported || len(f.reported) != 0 || !strings.Contains(r.ReportErr, "no portal") {
		t.Fatalf("%v %+v", err, r)
	}
	p, _, f = uninstallFixture(t)
	f.secret = ""
	r, _ = agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
	if r.Reported || len(f.reported) != 0 {
		t.Fatal("reported without a device secret")
	}
	// The legacy heartbeat state's host when there is no pin.
	p, _, f = uninstallFixture(t)
	os.Remove(p.PinFile())
	r, _ = agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
	if !r.Reported || f.reportedTo[0] != "portal.example.com" {
		t.Fatalf("%+v %v", r, f.reportedTo)
	}
	// An unreachable portal costs the record, never the removal.
	p, _, f = uninstallFixture(t)
	f.reportErr = errors.New("dial tcp: refused")
	r, _ = agent.Uninstall(agent.UninstallOptions{Paths: p, Yes: true}, f)
	if r.Reported || exists(p.StateDir) || r.ExitCode() != 0 {
		t.Fatalf("%+v", r)
	}
}

func TestUninstallNamesAreExact(t *testing.T) {
	if strings.Join(agent.UninstallTasks, "|") != "Rem0teHeartbeat|Rem0teEnrollment" || agent.UninstallRunValue != "Rem0teTray" || agent.RegistryKey != `SOFTWARE\Rem0te` {
		t.Fatal("the uninstall's names changed")
	}
	for _, ok := range []string{"Rem0te-install-" + strings.Repeat("0", 32), "Rem0te-install-0123456789abcdef0123456789abcdef"} {
		if !agent.BootstrapDirRE.MatchString(ok) {
			t.Fatalf("%s", ok)
		}
	}
	for _, no := range []string{"Rem0te-install-", "Rem0te-install-" + strings.Repeat("0", 31), "Rem0te-install-" + strings.Repeat("A", 32), "Rem0te-install-" + strings.Repeat("0", 33), "Rem0te", "x/Rem0te-install-" + strings.Repeat("0", 32)} {
		if agent.BootstrapDirRE.MatchString(no) {
			t.Fatalf("%s matched", no)
		}
	}
}
