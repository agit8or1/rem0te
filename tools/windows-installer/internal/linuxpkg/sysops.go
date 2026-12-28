package linuxpkg

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Service restarts and reboots (0.261, §263, pm.linux-services-restart,
// pm.linux-reboot). The library reads what linux.services.restart@1 and
// linux.reboot@1 decide from, and builds and runs their few commands: every
// one a fixed argv from the allowlist (tools.go), with a unit name checked
// against ServiceUnitRE and a minute count checked here. Nothing is ever taken
// from a plan as text: a unit name reaches an argv only through ValidUnit,
// and the shutdown message is RebootMessage, a constant and the minutes.
//
// Unknown stays unknown. A reboot requirement that cannot be read is nil
// (never false and never true), logged-in sessions that cannot be counted
// are an error (callers treat it as "someone may be logged in"), and an
// init system that is not systemd is "openrc" or "unknown", never guessed.

// ServiceUnitRE is a systemd service unit the restart action may name: the
// characters systemd allows in a unit name (no escapes), a template
// instance allowed, ".service" only. The portal holds the same pattern
// (linux-reboot.ts UNIT_RE).
var ServiceUnitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,190}\.service$`)

// neverRestart are units a restart through Rem0te refuses whatever a scan
// says: this worker and the read-only agent (a restart ends the job that
// asked for it), the message bus, the journal, logind and every unit whose
// restart ends people's sessions. A reboot is how they are restarted.
var neverRestart = []*regexp.Regexp{
	regexp.MustCompile(`^rem0te-`),
	regexp.MustCompile(`^(dbus|dbus-broker|systemd-journald|systemd-logind|systemd-udevd|rustdesk|display-manager|gdm|gdm3|sddm|lightdm|xdm)\.service$`),
	regexp.MustCompile(`^(user|getty|serial-getty|container-getty|autovt)@`),
}

// RestartableUnit reports whether u may be named to systemctl by these actions.
func RestartableUnit(u string) bool {
	if !ServiceUnitRE.MatchString(u) || strings.Contains(u, "..") {
		return false
	}
	for _, re := range neverRestart {
		if re.MatchString(u) {
			return false
		}
	}
	return true
}

// MinRebootMinutes and MaxRebootMinutes bound the warning before a reboot.
// Never 0: shutdown -r +0 is "now", and a reboot always warns first.
const (
	MinRebootMinutes = 1
	MaxRebootMinutes = 240
)

// RebootMessage is the one wall message a reboot shows: a compiled-in
// sentence and the minutes. Nothing from a plan, a person or a scan is in it.
func RebootMessage(minutes int) string {
	return fmt.Sprintf("Rem0te: this computer restarts in %d minute(s) for approved maintenance. Save your work and log out.", minutes)
}

// Init is the init system: "systemd" when /run/systemd/system exists (how
// sd_booted(3) decides), "openrc" when /run/openrc does, else "unknown".
func Init(s System) string {
	switch {
	case exists(s, "/run/systemd/system"):
		return "systemd"
	case exists(s, "/run/openrc"):
		return "openrc"
	}
	return "unknown"
}

// RebootFacts is what linux.reboot@1 decides from, read now on this machine.
type RebootFacts struct {
	Required  *bool
	Reason    string
	Mechanism string
	BootID    string
	Kernel    string
	// NewestInstalled is the newest kernel under /lib/modules; nil in a
	// container or when there is none.
	NewestInstalled *string
	Init            string
	// Container is nil when it could not be told.
	Container   *bool
	VirtKind    string
	ProxmoxNode bool
	// Scheduled: a shutdown is already pending (systemd's
	// /run/systemd/shutdown/scheduled). Nil when it cannot be told (not systemd).
	Scheduled *bool
}

// ReadRebootFacts detects the machine and asks its package manager's
// adapter whether a reboot is required. An adapter that cannot be had leaves
// Required nil.
func ReadRebootFacts(ctx context.Context, s System, r Runner) RebootFacts {
	det := Detect(ctx, s, r)
	f := RebootFacts{Kernel: det.Kernel, Init: Init(s), Container: det.Virt.Container, VirtKind: det.Virt.Kind, ProxmoxNode: det.Proxmox != nil, Mechanism: "none"}
	if t, ok := readText(s, "/proc/sys/kernel/random/boot_id"); ok {
		f.BootID = strings.TrimSpace(t)
	}
	if f.Container == nil || !*f.Container {
		f.NewestInstalled = newestModules(s)
	}
	if f.Init == "systemd" {
		f.Scheduled = ptr(exists(s, "/run/systemd/shutdown/scheduled"))
	}
	a, err := NewAdapter(Env{Sys: s, Run: r, Det: det})
	if err != nil {
		f.Reason = "not assessed: " + err.Error()
		return f
	}
	ri := a.Reboot(ctx)
	f.Required, f.Mechanism = ri.Required, ri.Mechanism
	if ri.Reason != nil {
		f.Reason = *ri.Reason
	}
	return f
}

// RestartCandidates are the services this machine's own detection says need
// a restart now (needrestart, needs-restarting, zypper ps); nil when that
// cannot be known.
func RestartCandidates(ctx context.Context, s System, r Runner) []string {
	det := Detect(ctx, s, r)
	a, err := NewAdapter(Env{Sys: s, Run: r, Det: det})
	if err != nil {
		return nil
	}
	svcs, serr := a.RestartServices(ctx)
	if serr != nil {
		return nil
	}
	return svcs
}

// UnitState is systemctl is-active's one word for a unit ("active",
// "inactive", "failed", "activating", ...), or "unknown" when it could not
// be asked. is-active exits non-zero for anything but active; the word is
// still its answer.
func UnitState(ctx context.Context, s System, r Runner, unit string) string {
	if !ServiceUnitRE.MatchString(unit) {
		return "unknown"
	}
	c, err := newCmd(s, ToolSystemctl, "is-active", unit)
	if err != nil {
		return "unknown"
	}
	res := r.Run(ctx, c)
	if res.Err != nil {
		return "unknown"
	}
	w := strings.TrimSpace(string(res.Stdout))
	if !regexp.MustCompile(`^[a-z-]{1,24}$`).MatchString(w) {
		return "unknown"
	}
	return w
}

// TryRestart runs `systemctl try-restart <unit>`: systemd restarts the unit
// only if it is running, and never starts a stopped one.
func TryRestart(ctx context.Context, s System, r Runner, unit string) error {
	if !RestartableUnit(unit) {
		return fmt.Errorf("%s: %q is not a unit this action may restart", ErrInvalidToken, unit)
	}
	c, err := newCmd(s, ToolSystemctl, "try-restart", unit)
	if err != nil {
		return err
	}
	res := r.Run(ctx, c)
	if res.Err != nil {
		return res.Err
	}
	if res.Exit != 0 {
		return fmt.Errorf("systemctl try-restart exited %d: %s", res.Exit, firstLine(res.Stderr))
	}
	return nil
}

// rustdeskPasswordRE: what linux.rustdesk.rotate draws (alphanumeric, 20).
var rustdeskPasswordRE = regexp.MustCompile(`^[A-Za-z0-9]{20}$`)

// SetRustdeskPassword runs exactly `rustdesk --password <pw>` (0.309, §313),
// the one argv the rustdesk tool is ever given. The password never reaches an
// error, a log or the result: a failure says only how rustdesk ended.
func SetRustdeskPassword(ctx context.Context, s System, r Runner, pw []byte) error {
	if !rustdeskPasswordRE.Match(pw) {
		return fmt.Errorf("%s: not a password this action draws", ErrInvalidToken)
	}
	c, err := newCmd(s, ToolRustdesk, "--password", string(pw))
	if err != nil {
		return err
	}
	c.Timeout = 2 * time.Minute
	res := r.Run(ctx, c)
	if res.Err != nil {
		return errors.New("rustdesk --password did not run to an exit status")
	}
	if res.Exit != 0 {
		return fmt.Errorf("rustdesk --password exited %d", res.Exit)
	}
	return nil
}

// ScheduleReboot runs `shutdown -r +<minutes> <RebootMessage(minutes)>`.
func ScheduleReboot(ctx context.Context, s System, r Runner, minutes int) error {
	if minutes < MinRebootMinutes || minutes > MaxRebootMinutes {
		return fmt.Errorf("%s: a reboot warns %d to %d minutes ahead", ErrInvalidToken, MinRebootMinutes, MaxRebootMinutes)
	}
	c, err := newCmd(s, ToolShutdown, "-r", "+"+strconv.Itoa(minutes), RebootMessage(minutes))
	if err != nil {
		return err
	}
	res := r.Run(ctx, c)
	if res.Err != nil {
		return res.Err
	}
	if res.Exit != 0 {
		return fmt.Errorf("shutdown exited %d: %s", res.Exit, firstLine(res.Stderr))
	}
	return nil
}

// Session is one logged-in session, as loginctl or who reported it.
type Session struct {
	User  string `json:"user"`
	TTY   string `json:"tty"`
	Class string `json:"class"`
}

// ErrSessionsUnknown: the sessions could not be counted. Callers treat it
// as "someone may be logged in".
var ErrSessionsUnknown = errors.New("logged-in sessions could not be read")

// Sessions lists people logged in: `loginctl list-sessions --output=json`,
// or, only where loginctl is absent, `who`. A loginctl that is present but
// fails or prints something else is unknown, never "nobody": falling back to
// who there would trust the weaker answer exactly when the better one broke.
// Sessions of systemd's own managers and background classes are not people.
func Sessions(ctx context.Context, s System, r Runner) ([]Session, string, error) {
	if HasTool(s, ToolLoginctl) {
		c, err := newCmd(s, ToolLoginctl, "list-sessions", "--output=json")
		if err != nil {
			return nil, "loginctl", fmt.Errorf("%w: %v", ErrSessionsUnknown, err)
		}
		res := r.Run(ctx, c)
		if res.Err != nil || res.Exit != 0 {
			return nil, "loginctl", fmt.Errorf("%w: loginctl exited %d %s", ErrSessionsUnknown, res.Exit, firstLine(res.Stderr))
		}
		var raw []struct {
			User  string  `json:"user"`
			TTY   *string `json:"tty"`
			Class *string `json:"class"`
		}
		if err := json.Unmarshal(res.Stdout, &raw); err != nil {
			return nil, "loginctl", fmt.Errorf("%w: loginctl did not print JSON", ErrSessionsUnknown)
		}
		out := []Session{}
		for _, x := range raw {
			cls := ""
			if x.Class != nil {
				cls = *x.Class
			}
			if cls != "" && !strings.HasPrefix(cls, "user") {
				continue // manager, background, greeter, lock-screen: not a person
			}
			tty := ""
			if x.TTY != nil {
				tty = *x.TTY
			}
			out = append(out, Session{User: clampWord(x.User), TTY: clampWord(tty), Class: clampWord(cls)})
		}
		return out, "loginctl", nil
	}
	if !HasTool(s, ToolWho) {
		return nil, "none", fmt.Errorf("%w: neither loginctl nor who is installed", ErrSessionsUnknown)
	}
	c, err := newCmd(s, ToolWho)
	if err != nil {
		return nil, "who", fmt.Errorf("%w: %v", ErrSessionsUnknown, err)
	}
	res := r.Run(ctx, c)
	if res.Err != nil || res.Exit != 0 {
		return nil, "who", fmt.Errorf("%w: who exited %d", ErrSessionsUnknown, res.Exit)
	}
	out := []Session{}
	for _, l := range lines(res.Stdout) {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		out = append(out, Session{User: clampWord(f[0]), TTY: clampWord(f[1])})
	}
	return out, "who", nil
}

func clampWord(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r > 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
		if b.Len() >= 32 {
			break
		}
	}
	return b.String()
}

func firstLine(b []byte) string {
	l := lines(b)
	if len(l) == 0 {
		return ""
	}
	return clampText(l[0], 160)
}

func clampText(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f {
			b.WriteRune(r)
		}
		if b.Len() >= n {
			break
		}
	}
	return b.String()
}

// PostBoot is what a fresh, read-only scan says after a reboot: the boot
// and kernel, and the package database's own check. Units are checked by
// the caller with UnitState.
type PostBoot struct {
	BootID string
	Kernel string
	// NewestInstalled: the newest kernel installed now.
	NewestInstalled *string
	PM              PMKind
	// PMDbOK: dpkg --audit (which lists half-configured and half-installed
	// packages), rpmdb --verifydb or the APK database check; nil when it did
	// not run or could not decide.
	PMDbOK *bool
	// Errors: the scan's error codes (a held lock, a refresh failure, ...).
	Errors []string
}

// FreshPostBoot runs a scan (no repository refresh) and keeps what a
// reboot's verification reads.
func FreshPostBoot(ctx context.Context, s System, r Runner) PostBoot {
	st := Scan(ctx, s, r, ScanOptions{})
	p := PostBoot{BootID: st.BootID, Kernel: st.Kernel.Running, NewestInstalled: st.Kernel.NewestInstalled, PM: st.PM.Kind, PMDbOK: st.Health.PMDbOK, Errors: []string{}}
	for _, e := range st.Errors {
		p.Errors = append(p.Errors, e.Code)
	}
	return p
}
