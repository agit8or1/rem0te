package agent

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Removing the signed agent at the computer (0.240, §236,
// dm.windows-agent-removal): `rem0te-agent.exe uninstall`.
//
// Who may run it: an elevated administrator at the computer, never SYSTEM.
// The heartbeat task and everything it starts (updates, approved actions,
// the background terminal) run as SYSTEM, so refusing SYSTEM keeps every
// path the portal drives away from this command, as `repin` does (§214).
// A Platform that cannot say who runs it cannot uninstall (fail closed).
//
// What it removes, by exact name and never by pattern, except the verified
// bootstrap's own folders, which carry a fixed prefix and a 32-hex suffix:
//
//	scheduled tasks     Rem0teHeartbeat, Rem0teEnrollment
//	HKLM Run value      Rem0teTray (the standard tray)
//	processes           the agent and the tray, by their exact installed
//	                    paths; never this process
//	directories         C:\Program Files\Rem0te (the agent and tray)
//	                    C:\ProgramData\Rem0te (state, keys, logs, journals)
//	                    C:\ProgramData\Rem0te-install-<32 hex> (the verified
//	                    bootstrap's folders)
//	registry            HKLM\SOFTWARE\Rem0te in the 64- and 32-bit views,
//	                    with InstallTrust (the bootstrap's rollback floor)
//
// A reparse point (symbolic link or junction) met inside those directories is
// removed as a link and never followed; one at a directory's own path is
// refused. RustDesk is kept unless the administrator asks for it to go
// (--remove-rustdesk, or yes at the prompt): it may predate Rem0te. The
// computer's record in the console is not touched: archiving or forgetting
// it is a separate step there.
//
// Last, with the identity read before anything was removed, the agent tells
// the portal (POST /enrollment/agent-removed, with its device secret) so the
// console's audit log records it. Best effort: an unreachable portal costs
// the record, never the removal.

// UninstallTasks are the scheduled tasks the uninstall deletes.
var UninstallTasks = []string{SharedHeartbeatTask, "Rem0teEnrollment"}

// UninstallRunValue is the HKLM Run value the uninstall deletes.
const UninstallRunValue = StandardRunValue

// RegistryKey is the one registry tree the uninstall deletes (under HKLM).
const RegistryKey = `SOFTWARE\Rem0te`

// BootstrapDirRE names the verified bootstrap's folders under ProgramData
// (tools/windows-bootstrap/rem0te-install-verified.ps1: 'Rem0te-install-' and
// a GUID in 'N' form).
var BootstrapDirRE = regexp.MustCompile(`^Rem0te-install-[0-9a-f]{32}$`)

// RustdeskChoice is what happens to RustDesk.
type RustdeskChoice int

const (
	RustdeskAsk RustdeskChoice = iota
	RustdeskKeep
	RustdeskRemove
)

// UninstallOps is what Uninstall needs from Windows. Every name it is handed
// is one of the constants above; the Windows side refuses any other.
type UninstallOps interface {
	LocalOperator
	TaskExists(name string) (bool, error)
	DeleteTask(name string) error
	DeleteRunValue(name string) (bool, error)
	// DeleteRegistryTree deletes HKLM\<RegistryKey> in one view ("64" or
	// "32"), reporting whether it was there.
	DeleteRegistryTree(view string) (bool, error)
	// StopImages ends every process whose image is exactly one of these
	// paths, except this one, and says how many it ended.
	StopImages(paths []string) (int, error)
	// Unlock makes a directory of the agent's (SYSTEM-only ones included)
	// readable and deletable by this administrator before it is listed. It
	// refuses a reparse point.
	Unlock(dir string) error
	// DeleteAtRestart marks a file or empty directory that cannot go now
	// (this running program) for removal when Windows next starts.
	DeleteAtRestart(path string) error
	RustdeskInstalled() bool
	// RemoveRustdesk runs RustDesk's own uninstaller and says whether
	// rustdesk.exe is gone afterwards.
	RemoveRustdesk() error
	// Identity is this computer's RustDesk ID and device secret, read before
	// anything is removed. Either may be empty.
	Identity() (rustdeskID, secret string, err error)
	// Report tells the portal the agent was removed, as the computer the
	// identity read at the start names.
	Report(portalHost, rustdeskID, secret string, r RemovalReport) error
}

// RemovalReport is the body of the last report (with the identity added by
// the Windows side). No path, file name or error text: the operator's
// inert account name, what happened to RustDesk, and how many items are
// left until a restart or could not be removed.
type RemovalReport struct {
	Operator  string `json:"operator"`
	Rustdesk  string `json:"rustdesk"` // kept | removed | not_removed
	Leftovers int    `json:"leftovers"`
	Failed    int    `json:"failed"`
	// JobID (0.250, §251): the approved action this removal ran for, when
	// the console asked for it (RemoveForApprovedAction); empty for the
	// command an administrator runs at the computer.
	JobID string `json:"jobId,omitempty"`
}

// UninstallOptions are the command's choices.
type UninstallOptions struct {
	Paths    Paths
	Rustdesk RustdeskChoice
	// Yes skips the confirmation (for a script run by an administrator).
	Yes bool
	// Interactive: a person is at a console to answer the questions. When
	// false, a missing --yes refuses and RustDesk is kept.
	Interactive bool
	In          io.Reader
	Out         io.Writer
	// Self is this running program, so its own file is left for a restart
	// rather than reported as a failure.
	Self string
	// ProgramData is the folder that holds StateDir and the bootstrap's
	// folders (filepath.Dir(StateDir) when empty).
	ProgramData string
	// Held (0.250): files this process holds open that Windows will not
	// delete while it runs (the approved action's job lock and its log),
	// left for the next restart like Self. Empty for the command.
	Held []string
	// approvedJob is set only by RemoveForApprovedAction (§251): the job
	// the last report names. The command never sets it.
	approvedJob string
}

// UninstallResult says what happened.
type UninstallResult struct {
	Operator  string
	Removed   []string
	AtRestart []string
	Errors    []string
	Rustdesk  string
	Reported  bool
	ReportErr string
}

// ExitCode: 0 removed (perhaps with files left for a restart), 1 something
// could not be removed.
func (r UninstallResult) ExitCode() int {
	if len(r.Errors) > 0 {
		return 1
	}
	return 0
}

// uninstallOperator: an elevated administrator, never SYSTEM (as repin, §214).
func uninstallOperator(lo LocalOperator) (string, error) {
	name, elevated, system, err := lo.Operator()
	switch {
	case err != nil:
		return "", fmt.Errorf("%w: uninstall cannot tell who is running it: %v", ErrRefuse, err)
	case system:
		return "", fmt.Errorf("%w: uninstall is run by an administrator at the computer, never as SYSTEM (the heartbeat and everything the portal starts run as SYSTEM)", ErrRefuse)
	case !elevated:
		return "", fmt.Errorf("%w: uninstall needs an elevated administrator (Run as administrator)", ErrRefuse)
	}
	name = operatorUnsafe.ReplaceAllString(name, "_")
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		name = "an unnamed administrator"
	}
	return name, nil
}

func ask(o UninstallOptions, sc *bufio.Scanner, q string) bool {
	fmt.Fprint(o.Out, q)
	if !sc.Scan() {
		return false
	}
	a := strings.ToLower(strings.TrimSpace(sc.Text()))
	return a == "y" || a == "yes"
}

// MsaEnforceDir is where Managed Secure Access keeps the RustDesk settings it
// changed (msa_poller_windows.go). While it exists, keeping RustDesk would
// keep whatever a grant last set there.
func (p Paths) MsaEnforceDir() string { return filepath.Join(p.StateDir, "msa", "enforce") }

// Uninstall removes the agent. A refusal (ErrRefuse) changes nothing.
func Uninstall(o UninstallOptions, ops UninstallOps) (UninstallResult, error) {
	var res UninstallResult
	if o.Out == nil {
		o.Out = io.Discard
	}
	if o.In == nil {
		o.In = strings.NewReader("")
	}
	op, err := uninstallOperator(ops)
	if err != nil {
		return res, err
	}
	res.Operator = op
	sc := bufio.NewScanner(o.In)

	if !o.Yes {
		if !o.Interactive {
			return res, fmt.Errorf("%w: nobody is at a console to confirm; run it again with --yes to remove the agent", ErrRefuse)
		}
		if !ask(o, sc, "  Remove the Rem0te agent from this computer? The console keeps its record until you archive it there. [y/N] ") {
			return res, fmt.Errorf("%w: not confirmed; nothing was removed", ErrRefuse)
		}
	}
	choice := o.Rustdesk
	if choice == RustdeskAsk {
		choice = RustdeskKeep
		if o.Interactive && ops.RustdeskInstalled() && ask(o, sc, "  Also remove RustDesk? It may have been installed before Rem0te; the default keeps it. [y/N] ") {
			choice = RustdeskRemove
		}
	}
	if err := msaKeepRefusal(o, ops, choice); err != nil {
		return res, err
	}
	removeInstall(o, ops, choice, &res)
	return res, nil
}

// msaKeepRefusal: fail closed (§236). A Managed Secure Access grant may have
// changed RustDesk's settings, and the saved originals are in a folder only
// SYSTEM can read. Kept, RustDesk would keep whatever the grant set. The
// command and the approved action (§251) refuse alike.
func msaKeepRefusal(o UninstallOptions, ops UninstallOps, choice RustdeskChoice) error {
	if choice == RustdeskKeep && ops.RustdeskInstalled() {
		if _, err := os.Lstat(o.Paths.MsaEnforceDir()); err == nil || !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("%w: Managed Secure Access has changed RustDesk's settings on this computer, and keeping RustDesk would keep them; end the grant from the console and run this again, or add --remove-rustdesk", ErrRefuse)
		}
	}
	return nil
}

// removeInstall is the removal itself, shared by the command at the computer
// (Uninstall) and the console's approved action (RemoveForApprovedAction):
// the same names, in the same order, with the same link and restart rules.
// Whoever calls it has already decided it may run; res.Operator is set.
func removeInstall(o UninstallOptions, ops UninstallOps, choice RustdeskChoice, res *UninstallResult) {
	jobID := o.approvedJob
	// What the last report needs, read while it is still here.
	portal := uninstallPortal(o.Paths)
	rid, secret, idErr := ops.Identity()

	for _, t := range UninstallTasks {
		ok, err := ops.TaskExists(t)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("task %s: %v", t, err))
			continue
		}
		if !ok {
			continue
		}
		if err := ops.DeleteTask(t); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("task %s: %v", t, err))
			continue
		}
		res.Removed = append(res.Removed, "task "+t)
	}
	if ok, err := ops.DeleteRunValue(UninstallRunValue); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("Run value %s: %v", UninstallRunValue, err))
	} else if ok {
		res.Removed = append(res.Removed, "Run value "+UninstallRunValue)
	}
	// The agent first (the tray host starts trays), then the tray.
	for _, img := range []string{o.Paths.AgentExe(), o.Paths.TrayExe()} {
		if n, err := ops.StopImages([]string{img}); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("ending %s: %v", filepath.Base(img), err))
		} else if n > 0 {
			res.Removed = append(res.Removed, fmt.Sprintf("%d running %s", n, filepath.Base(img)))
		}
	}

	res.Rustdesk = "kept"
	if choice == RustdeskRemove {
		if !ops.RustdeskInstalled() {
			res.Rustdesk = "removed"
		} else if err := ops.RemoveRustdesk(); err != nil {
			res.Rustdesk = "not_removed"
			res.Errors = append(res.Errors, "RustDesk: "+err.Error())
		} else {
			res.Rustdesk = "removed"
			res.Removed = append(res.Removed, "RustDesk")
		}
	}

	pd := o.ProgramData
	if pd == "" {
		pd = filepath.Dir(o.Paths.StateDir)
	}
	dirs := []string{o.Paths.StateDir, o.Paths.InstallDir}
	if ents, err := os.ReadDir(pd); err == nil {
		for _, e := range ents {
			if BootstrapDirRE.MatchString(e.Name()) {
				dirs = append(dirs, filepath.Join(pd, e.Name()))
			}
		}
	}
	for _, d := range dirs {
		removeTree(d, held(o), ops, res)
	}
	for _, view := range []string{"64", "32"} {
		if ok, err := ops.DeleteRegistryTree(view); err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf(`HKLM\%s (%s-bit): %v`, RegistryKey, view, err))
		} else if ok {
			res.Removed = append(res.Removed, fmt.Sprintf(`HKLM\%s (%s-bit)`, RegistryKey, view))
		}
	}

	switch {
	case portal == "":
		res.ReportErr = "no portal recorded on this computer"
	case idErr != nil || rid == "" || secret == "":
		res.ReportErr = "this computer's identity could not be read"
		if idErr != nil {
			res.ReportErr += ": " + idErr.Error()
		}
	default:
		if err := ops.Report(portal, rid, secret, RemovalReport{Operator: res.Operator, Rustdesk: res.Rustdesk, Leftovers: len(res.AtRestart), Failed: len(res.Errors), JobID: jobID}); err != nil {
			res.ReportErr = err.Error()
		} else {
			res.Reported = true
		}
	}
}

// uninstallPortal: the portal this computer pinned, then the legacy
// heartbeat state's host (as pinnedPortal in main.go). "" when neither.
func uninstallPortal(p Paths) string {
	var pin Pin
	if raw, err := os.ReadFile(p.PinFile()); err == nil && json.Unmarshal(raw, &pin) == nil && ValidPortal(pin.PortalHost) {
		return pin.PortalHost
	}
	if raw, err := os.ReadFile(filepath.Join(p.StateDir, "heartbeat.dat")); err == nil {
		raw = []byte(strings.TrimPrefix(string(raw), "\ufeff"))
		var st struct {
			Host string `json:"host"`
		}
		if json.Unmarshal(raw, &st) == nil && ValidPortal(st.Host) {
			return st.Host
		}
	}
	return ""
}

func isLink(fi os.FileInfo) bool {
	return fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0
}

// held: this program's own file and anything else it holds open (§251), in
// the order given; empty entries dropped.
func held(o UninstallOptions) []string {
	var out []string
	for _, p := range append([]string{o.Self}, o.Held...) {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

func isHeld(p string, held []string) bool {
	for _, h := range held {
		if strings.EqualFold(filepath.Clean(p), filepath.Clean(h)) {
			return true
		}
	}
	return false
}

func holdsWithin(held []string, dir string) bool {
	for _, h := range held {
		if within(h, dir) {
			return true
		}
	}
	return false
}

// removeTree deletes dir and everything under it. A link inside is removed
// as a link, never followed; dir itself being a link is refused. This
// program's own file, which Windows will not delete while it runs, and the
// directories that hold it, are left for the next restart; so is anything
// else in held (the approved action's open lock and log, 0.250).
func removeTree(dir string, held []string, ops UninstallOps, res *UninstallResult) {
	fi, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", dir, err))
		return
	}
	if isLink(fi) || !fi.IsDir() {
		res.Errors = append(res.Errors, dir+": not a plain directory; left alone")
		return
	}
	if walk(dir, held, ops, res) {
		res.Removed = append(res.Removed, dir)
	}
}

// walk empties and removes dir; false when something was left.
func walk(dir string, held []string, ops UninstallOps, res *UninstallResult) bool {
	if err := ops.Unlock(dir); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", dir, err))
		return false
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", dir, err))
		return false
	}
	clean := true
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		fi, err := os.Lstat(p)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", p, err))
			clean = false
			continue
		}
		if fi.IsDir() && !isLink(fi) {
			if !walk(p, held, ops, res) {
				clean = false
			}
			continue
		}
		if err := os.Remove(p); err != nil {
			if isHeld(p, held) {
				if derr := ops.DeleteAtRestart(p); derr == nil {
					res.AtRestart = append(res.AtRestart, p)
				} else {
					res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", p, derr))
				}
			} else {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", p, err))
			}
			clean = false
		}
	}
	if !clean {
		// A directory still holding this program goes at the restart too,
		// after its contents (Windows applies the list in order).
		if holdsWithin(held, dir) && onlyRestartsLeft(dir, res) {
			if err := ops.DeleteAtRestart(dir); err == nil {
				res.AtRestart = append(res.AtRestart, dir)
			}
		}
		return false
	}
	if err := os.Remove(dir); err != nil {
		res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", dir, err))
		return false
	}
	return true
}

func within(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}

// onlyRestartsLeft: nothing under dir failed for good.
func onlyRestartsLeft(dir string, res *UninstallResult) bool {
	for _, e := range res.Errors {
		if strings.HasPrefix(e, dir) {
			return false
		}
	}
	return true
}

// Summary is what the command prints.
func (r UninstallResult) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "  Run by %s.\n", r.Operator)
	if len(r.Removed) > 0 {
		b.WriteString("  Removed:\n")
		for _, x := range r.Removed {
			b.WriteString("    " + x + "\n")
		}
	}
	switch r.Rustdesk {
	case "kept":
		b.WriteString("  RustDesk was kept. Remove it from Settings > Apps if it is no longer needed.\n")
	case "removed":
		b.WriteString("  RustDesk was removed.\n")
	case "not_removed":
		b.WriteString("  RustDesk could not be removed.\n")
	}
	if len(r.AtRestart) > 0 {
		b.WriteString("  Left until Windows next starts (this program was running from it):\n")
		for _, x := range r.AtRestart {
			b.WriteString("    " + x + "\n")
		}
	}
	if len(r.Errors) > 0 {
		b.WriteString("  Could not remove:\n")
		for _, x := range r.Errors {
			b.WriteString("    " + x + "\n")
		}
	}
	if r.Reported {
		b.WriteString("  The portal was told; its audit log records the removal.\n")
	} else {
		b.WriteString("  The portal was not told (" + r.ReportErr + "); nothing in its audit log records this removal.\n")
	}
	b.WriteString("  Archive or forget the computer in the console when you no longer need its record.\n")
	return b.String()
}
