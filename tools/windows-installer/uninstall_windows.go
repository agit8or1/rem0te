//go:build windows

package main

// `rem0te-agent.exe uninstall [--yes] [--keep-rustdesk | --remove-rustdesk]`
// (0.240, §236, dm.windows-agent-removal): the Windows side of
// agent.Uninstall. Every name it acts on is one of agent's constants and is
// checked again here; programs run from System32 or RustDesk's installed
// path with an argument array and no shell.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
)

type winUninstall struct {
	w *winPlatform
}

func allowedUninstallTask(name string) bool {
	for _, t := range agent.UninstallTasks {
		if name == t {
			return true
		}
	}
	return false
}

func (u winUninstall) Operator() (string, bool, bool, error) { return u.w.Operator() }

func (u winUninstall) TaskExists(name string) (bool, error) {
	if !allowedUninstallTask(name) {
		return false, fmt.Errorf("refusing to look up task %q", name)
	}
	code, err := schtasks("/Query", "/TN", name)
	if err != nil {
		return false, err
	}
	return code == 0, nil
}

func (u winUninstall) DeleteTask(name string) error {
	if !allowedUninstallTask(name) {
		return fmt.Errorf("refusing to delete task %q", name)
	}
	// A heartbeat running now would write its state again after the folder
	// went: end the running instance first (no instance is not an error).
	_, _ = schtasks("/End", "/TN", name)
	code, err := schtasks("/Delete", "/TN", name, "/F")
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("schtasks /Delete exit %d", code)
	}
	return nil
}

func (u winUninstall) DeleteRunValue(name string) (bool, error) {
	if name != agent.UninstallRunValue {
		return false, fmt.Errorf("refusing to delete Run value %q", name)
	}
	return winRetire{}.DeleteRunValue(name)
}

// DeleteRegistryTree: HKLM\SOFTWARE\Rem0te (view "64") or
// HKLM\SOFTWARE\WOW6432Node\Rem0te (view "32"), subkeys first.
func (u winUninstall) DeleteRegistryTree(view string) (bool, error) {
	parent := `SOFTWARE`
	switch view {
	case "64":
	case "32":
		parent = `SOFTWARE\WOW6432Node`
	default:
		return false, fmt.Errorf("refusing registry view %q", view)
	}
	name := strings.TrimPrefix(agent.RegistryKey, `SOFTWARE\`)
	if name != "Rem0te" {
		return false, fmt.Errorf("refusing registry key %q", agent.RegistryKey)
	}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, parent, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	defer k.Close()
	if err := deleteKeyTree(k, name, 0); err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func deleteKeyTree(parent registry.Key, name string, depth int) error {
	if depth > 16 {
		return errors.New("registry tree deeper than 16 levels; left alone")
	}
	k, err := registry.OpenKey(parent, name, registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return err
	}
	subs, err := k.ReadSubKeyNames(-1)
	if err != nil {
		k.Close()
		return err
	}
	for _, s := range subs {
		if err := deleteKeyTree(k, s, depth+1); err != nil {
			k.Close()
			return err
		}
	}
	k.Close()
	return registry.DeleteKey(parent, name)
}

// enableDebugPrivilege: an elevated administrator holds SeDebugPrivilege,
// disabled; it is what lets it end the SYSTEM tray host. Best effort.
func enableDebugPrivilege() {
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		return
	}
	defer tok.Close()
	var luid windows.LUID
	if windows.LookupPrivilegeValue(nil, windows.StringToUTF16Ptr("SeDebugPrivilege"), &luid) != nil {
		return
	}
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	tp.Privileges[0] = windows.LUIDAndAttributes{Luid: luid, Attributes: windows.SE_PRIVILEGE_ENABLED}
	_ = windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil)
}

func imagePath(h windows.Handle) string {
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// StopImages ends every process whose full image path is exactly one of
// paths (case-insensitive, as Windows compares paths), never this one.
func (u winUninstall) StopImages(paths []string) (int, error) {
	want := map[string]bool{}
	for _, p := range paths {
		want[strings.ToLower(filepath.Clean(p))] = true
	}
	enableDebugPrivilege()
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return 0, err
	}
	defer windows.CloseHandle(snap)
	self := uint32(os.Getpid())
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	ended := 0
	var errs []string
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		if e.ProcessID == self || e.ProcessID == 0 || e.ProcessID == 4 {
			continue
		}
		h, oerr := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.PROCESS_TERMINATE|windows.SYNCHRONIZE, false, e.ProcessID)
		if oerr != nil {
			continue // not ours to see, or gone
		}
		img := imagePath(h)
		if img == "" || !want[strings.ToLower(filepath.Clean(img))] {
			windows.CloseHandle(h)
			continue
		}
		if terr := windows.TerminateProcess(h, 1); terr != nil {
			errs = append(errs, fmt.Sprintf("pid %d: %v", e.ProcessID, terr))
		} else if ev, _ := windows.WaitForSingleObject(h, 10000); ev == windows.WAIT_OBJECT_0 {
			ended++
		} else {
			errs = append(errs, fmt.Sprintf("pid %d did not exit within 10 seconds", e.ProcessID))
		}
		windows.CloseHandle(h)
	}
	if len(errs) > 0 {
		return ended, errors.New(strings.Join(errs, "; "))
	}
	return ended, nil
}

// Unlock takes one of the agent's directories back for this administrator
// (SecureDir: owner Administrators, SYSTEM and Administrators only, with
// the backup, restore and take-ownership privileges), so a SYSTEM-only one
// (msa\enforce) can be read and emptied. A reparse point is refused.
func (u winUninstall) Unlock(dir string) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	attrs, aerr := windows.GetFileAttributes(windows.StringToUTF16Ptr(dir))
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 || !fi.IsDir() || aerr != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("not a plain directory; left alone")
	}
	enableOwnerPrivileges()
	return u.w.SecureDir(dir)
}

func (u winUninstall) DeleteAtRestart(path string) error {
	return windows.MoveFileEx(windows.StringToUTF16Ptr(path), nil, windows.MOVEFILE_DELAY_UNTIL_REBOOT)
}

func (u winUninstall) RustdeskInstalled() bool {
	_, ok := regularFile(installedRustdeskExe())
	return ok
}

// RemoveRustdesk runs RustDesk's own uninstaller (`rustdesk.exe --uninstall`,
// what its Programs and Features entry runs), from its installed path, and
// waits up to two minutes for rustdesk.exe to be gone.
func (u winUninstall) RemoveRustdesk() error {
	exe := installedRustdeskExe()
	if _, ok := regularFile(exe); !ok {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- an absolute or fixed program with an argument array and no shell; each site is held by its invariant section (0.187)
	cmd := exec.CommandContext(ctx, exe, "--uninstall")
	cmd.Dir = filepath.Dir(exe)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	_ = cmd.Run() // its exit code says little; whether the file is gone says it
	for i := 0; i < 60; i++ {
		if _, err := os.Lstat(exe); errors.Is(err, os.ErrNotExist) {
			return nil
		}
		time.Sleep(2 * time.Second)
	}
	return errors.New("rustdesk.exe is still installed after its uninstaller ran")
}

func (u winUninstall) Identity() (string, string, error) {
	if !u.RustdeskInstalled() {
		secret, err := readDeviceSecret(u.w.paths)
		return "", secret, err
	}
	return chatIdentity(u.w.paths)
}

// Report: POST https://<portal>/api/v1/enrollment/agent-removed, with the
// device secret, 20 seconds at most.
func (u winUninstall) Report(portal, rid, secret string, r agent.RemovalReport) error {
	if !agent.ValidPortal(portal) {
		return fmt.Errorf("portal %q is not a host name", portal)
	}
	return agent.PostRemoval("https://"+portal+"/api/v1", rid, secret, r)
}

// consoleInteractive: a person can answer at this console.
func consoleInteractive() bool {
	var mode uint32
	return windows.GetConsoleMode(windows.Handle(os.Stdin.Fd()), &mode) == nil
}

func cmdUninstall(args []string) int {
	fs := flag.NewFlagSet("uninstall", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "do not ask for confirmation")
	keep := fs.Bool("keep-rustdesk", false, "keep RustDesk (the default when nobody is asked)")
	remove := fs.Bool("remove-rustdesk", false, "also remove RustDesk, with its own uninstaller")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || (*keep && *remove) {
		fmt.Fprintln(os.Stderr, "usage: rem0te-agent.exe uninstall [--yes] [--keep-rustdesk | --remove-rustdesk]")
		return 2
	}
	choice := agent.RustdeskAsk
	if *keep {
		choice = agent.RustdeskKeep
	} else if *remove {
		choice = agent.RustdeskRemove
	}
	paths := defaultPaths()
	self, _ := (&winPlatform{paths: paths}).SelfPath()
	// The log goes with the state directory; this run's lines go to the
	// console only.
	wp := &winPlatform{paths: paths}
	setTitle("Remove the Rem0te agent")
	interactive := consoleInteractive()
	res, err := agent.Uninstall(agent.UninstallOptions{
		Paths: paths, Rustdesk: choice, Yes: *yes, Interactive: interactive,
		In: os.Stdin, Out: os.Stdout, Self: self,
	}, winUninstall{w: wp})
	if err != nil {
		fmt.Fprintf(os.Stderr, "  %v\n", err)
		if interactive && !*yes {
			pause()
		}
		if errors.Is(err, agent.ErrRefuse) {
			return 3
		}
		return 1
	}
	fmt.Print(res.Summary())
	if interactive && !*yes {
		pause()
	}
	return res.ExitCode()
}

// winAgentRemover is windows.agent.remove's AgentRemover (0.250, §251): the
// same winUninstall, entered through agent.RemoveForApprovedAction, which
// accepts only SYSTEM (the action runner) and a job id. The job's lock and
// the agent log this process holds open are left for the restart.
type winAgentRemover struct {
	w *winPlatform
}

func (r winAgentRemover) approved(job string, rm bool) agent.ApprovedRemoval {
	self, _ := r.w.SelfPath()
	return agent.ApprovedRemoval{
		Paths: r.w.paths, JobID: job, RemoveRustdesk: rm, Self: self,
		Held: []string{
			filepath.Join(r.w.paths.StateDir, "actions", "locks", job+".lock"),
			filepath.Join(r.w.paths.StateDir, "Logs", "agent.log"),
		},
	}
}

func (r winAgentRemover) Refusal(job string, rm bool) string {
	if err := agent.ApprovedRemovalRefusal(r.approved(job, rm), winUninstall{w: r.w}); err != nil {
		return err.Error()
	}
	return ""
}

func (r winAgentRemover) Plan(job string, rm bool) map[string]string {
	return agent.RemovalPlan(r.approved(job, rm), winUninstall{w: r.w})
}

func (r winAgentRemover) Remove(job string, rm bool) (action.RemovalOutcome, error) {
	res, err := agent.RemoveForApprovedAction(r.approved(job, rm), winUninstall{w: r.w})
	if err != nil {
		return action.RemovalOutcome{}, err
	}
	return action.RemovalOutcome{Removed: len(res.Removed), AtRestart: len(res.AtRestart), Failed: len(res.Errors), Rustdesk: res.Rustdesk, Reported: res.Reported}, nil
}
