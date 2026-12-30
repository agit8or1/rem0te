//go:build linux

// Package linuxhost is what the Linux management worker reads on its own
// computer for linux.health.check@1 (0.256, §258). It implements
// action.LinuxProbe, and (0.261, ops.go) action.LinuxOps through
// internal/linuxpkg, which runs its commands itself.
//
// It only reads. Files are read at fixed paths under Root ("/" on a real
// computer; a fixture tree in the tests). A package manager's lock is never
// taken, deleted or broken, and no process is signalled: a lock is "held"
// when /proc/locks lists a lock on its file (fcntl, OFD or flock, whoever
// holds it) or its pid file names a live process. Three programs may run,
// each from a compiled-in absolute path with a fixed argument list and no
// shell: `dpkg --audit`, `rpmdb --verifydb` and `systemctl is-enabled|
// is-active <unit>` for the units in updaterUnits. Anything that cannot be
// read is reported as unknown (null), never as fine.
package linuxhost

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

// Runner runs one allowlisted program. The default runs it without a shell.
type Runner func(ctx context.Context, exe string, args ...string) (out []byte, exitCode int, err error)

// Host reads one Linux computer. The zero value reads this one.
type Host struct {
	// Root is where the computer's filesystem is ("" or "/": this one).
	Root string
	// Run runs the allowlisted programs. Nil: exec, but only when Root is
	// this computer; a fixture tree never runs anything.
	Run Runner
	Now func() time.Time
	// Timeout bounds each program; 60 seconds by default.
	Timeout time.Duration
}

// Programs: the only executables this package may start, by absolute path,
// first one present wins. Nothing else is ever run.
var Programs = map[string][]string{
	"dpkg":      {"/usr/bin/dpkg"},
	"rpmdb":     {"/usr/bin/rpmdb"},
	"systemctl": {"/usr/bin/systemctl", "/bin/systemctl"},
}

// The fixed argument lists.
var (
	argsDpkgAudit   = []string{"--audit"}
	argsRpmVerifyDB = []string{"--verifydb"}
)

// Lock files, by package manager family. fcntlLocks are checked in
// /proc/locks; pidLocks hold the PID of the process that holds them.
var (
	fcntlLocks = map[string][]string{
		"dpkg": {"/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock", "/var/cache/apt/archives/lock"},
		"rpm":  {"/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock"},
		"apk":  {"/lib/apk/db/lock"},
	}
	pidLocks = map[string][]string{
		"rpm": {"/var/lib/dnf/rpmdb_lock.pid", "/var/cache/dnf/metadata_lock.pid", "/var/cache/dnf/download_lock.pid", "/run/zypp.pid", "/var/run/zypp.pid"},
	}
)

// updaterUnits: the automatic updaters looked for, by name, with the
// systemd units that run them. A unit that is not installed is not listed.
var updaterUnits = []struct {
	name  string
	units []string
}{
	{"unattended-upgrades", []string{"apt-daily-upgrade.timer", "unattended-upgrades.service"}},
	{"dnf-automatic", []string{"dnf-automatic.timer", "dnf-automatic-install.timer", "dnf-automatic-download.timer", "dnf-automatic-notifyonly.timer"}},
	{"dnf5-automatic", []string{"dnf5-automatic.timer"}},
	{"packagekit", []string{"packagekit.service", "packagekit-offline-update.service"}},
	{"transactional-update", []string{"transactional-update.timer"}},
}

var unknownOptionRE = regexp.MustCompile(`(?i)unknown option|unrecognized option|invalid option`)

var unitRE = regexp.MustCompile(`^[a-z0-9][a-z0-9.@_-]{0,62}\.(service|timer)$`)

func (h Host) root() string {
	if h.Root == "" {
		return "/"
	}
	return h.Root
}

func (h Host) live() bool { return h.root() == "/" }

func (h Host) path(p string) string { return filepath.Join(h.root(), p) }

func (h Host) read(p string, max int64) ([]byte, error) {
	f, err := os.Open(h.path(p))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, max))
}

func (h Host) exists(p string) bool {
	_, err := os.Stat(h.path(p))
	return err == nil
}

// run starts one allowlisted program with a fixed argument list.
func (h Host) run(prog string, args ...string) ([]byte, int, error) {
	var exe string
	for _, c := range Programs[prog] {
		if h.exists(c) {
			exe = c
			break
		}
	}
	if exe == "" {
		return nil, -1, fmt.Errorf("%s is not installed", prog)
	}
	runner := h.Run
	if runner == nil {
		if !h.live() {
			return nil, -1, errors.New("not run against a fixture tree")
		}
		runner = execRunner
	}
	t := h.Timeout
	if t <= 0 {
		t = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(context.Background(), t)
	defer cancel()
	return runner(ctx, exe, args...)
}

func execRunner(ctx context.Context, exe string, args ...string) ([]byte, int, error) {
	cmd := literalCommand(ctx, exe, args...)
	if cmd == nil {
		return nil, -1, errors.New("unrecognized health executable")
	}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return out, ee.ExitCode(), nil
	}
	if err != nil {
		return out, -1, err
	}
	return out, 0, nil
}

// Health reads everything linux.health.check reports.
func (h Host) Health() action.LinuxHealth {
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	out := action.LinuxHealth{CheckedAt: now().UTC().Format(time.RFC3339), PMLocksHeld: []string{}, Updaters: []action.AutoUpdater{}, Errors: []string{}}
	fail := func(code string, err error) { out.Errors = append(out.Errors, code+": "+err.Error()) }

	if b, err := h.read("/proc/sys/kernel/random/boot_id", 64); err == nil {
		out.BootID = strings.TrimSpace(string(b))
	} else {
		fail("boot_id", err)
	}
	if b, err := h.read("/proc/sys/kernel/osrelease", 128); err == nil {
		out.Kernel = strings.TrimSpace(string(b))
	} else {
		fail("kernel", err)
	}
	if b, err := h.read("/proc/uptime", 128); err == nil {
		f := strings.Fields(string(b))
		if len(f) > 0 {
			if v, err := strconv.ParseFloat(f[0], 64); err == nil && v >= 0 {
				s := int64(v)
				out.UptimeSec = &s
			}
		}
	} else {
		fail("uptime", err)
	}
	out.Root = h.fs("/", fail)
	out.Var = h.fs("/var", fail)

	out.PM = h.family()
	out.PMLock, out.PMLocksHeld = h.locks(out.PM, fail)
	out.PMDBOK, out.PMDBDetail = h.dbCheck(out.PM, out.PMLock)
	out.Updaters = h.updaters()
	return out
}

func (h Host) fs(p string, fail func(string, error)) *action.FSFree {
	var st unix.Statfs_t
	if err := unix.Statfs(h.path(p), &st); err != nil {
		fail("statfs "+p, err)
		return nil
	}
	free := st.Bavail * uint64(st.Bsize)
	ifree, itotal := st.Ffree, st.Files
	r := &action.FSFree{Path: p, FreeBytes: &free}
	// A filesystem without inodes to count (btrfs reports 0) is unknown, not full.
	if itotal > 0 {
		r.InodesFree, r.InodesTotal = &ifree, &itotal
	}
	return r
}

// family: dpkg, rpm, apk or none, from the package databases present.
func (h Host) family() string {
	switch {
	case h.exists("/var/lib/dpkg/status"):
		return "dpkg"
	case h.exists("/var/lib/rpm") || h.exists("/usr/lib/sysimage/rpm"):
		return "rpm"
	case h.exists("/lib/apk/db/installed"):
		return "apk"
	}
	return "none"
}

// procLock is one /proc/locks entry's file.
type procLock struct {
	major, minor uint32
	inode        uint64
}

// parseProcLocks reads /proc/locks: "1: POSIX ADVISORY WRITE 1234 08:01:131090 0 EOF".
// Lines for waiters ("1: -> POSIX ...") name a lock someone else holds and are skipped.
func parseProcLocks(b []byte) (map[procLock]bool, error) {
	held := map[procLock]bool{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 6 || f[1] == "->" {
			continue
		}
		dev := strings.Split(f[5], ":")
		if len(dev) != 3 {
			continue
		}
		maj, e1 := strconv.ParseUint(dev[0], 16, 32)
		min, e2 := strconv.ParseUint(dev[1], 16, 32)
		ino, e3 := strconv.ParseUint(dev[2], 10, 64)
		if e1 != nil || e2 != nil || e3 != nil {
			continue
		}
		held[procLock{uint32(maj), uint32(min), ino}] = true
	}
	return held, sc.Err()
}

func (h Host) locks(family string, fail func(string, error)) (string, []string) {
	names := fcntlLocks[family]
	pids := pidLocks[family]
	if len(names) == 0 && len(pids) == 0 {
		return "unknown", []string{}
	}
	heldNames := []string{}
	state := "free"
	raw, err := h.read("/proc/locks", 1<<20)
	if err != nil {
		fail("proc_locks", err)
		state = "unknown"
	}
	table, perr := parseProcLocks(raw)
	if err == nil && perr != nil {
		fail("proc_locks", perr)
		state = "unknown"
	}
	for _, n := range names {
		var st unix.Stat_t
		if err := unix.Stat(h.path(n), &st); err != nil {
			continue // no lock file: nobody holds it
		}
		if table[procLock{unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), st.Ino}] {
			heldNames = append(heldNames, n)
		}
	}
	for _, n := range pids {
		b, err := h.read(n, 64)
		if err != nil {
			continue
		}
		pid := strings.TrimSpace(string(b))
		if v, err := strconv.Atoi(pid); err == nil && v > 0 && h.exists(filepath.Join("/proc", strconv.Itoa(v))) {
			heldNames = append(heldNames, n)
		}
	}
	if len(heldNames) > 0 {
		return "held", heldNames
	}
	return state, heldNames
}

// dbCheck runs the package database's own read-only check, unless a package
// manager holds its lock (the check would wait or read a half-written state).
func (h Host) dbCheck(family, lock string) (*bool, string) {
	if lock == "held" {
		return nil, "not checked: a package manager holds its lock"
	}
	var prog string
	var args []string
	switch family {
	case "dpkg":
		prog, args = "dpkg", argsDpkgAudit
	case "rpm":
		prog, args = "rpmdb", argsRpmVerifyDB
	default:
		return nil, "no database check for this package manager"
	}
	out, code, err := h.run(prog, args...)
	if err != nil {
		return nil, "not checked: " + err.Error()
	}
	text := strings.TrimSpace(string(out))
	// A check this version of the tool does not have, or one that could not
	// run, decides nothing: unknown, never "problems" and never "ok".
	if code > 1 || unknownOptionRE.MatchString(text) {
		return nil, fmt.Sprintf("not checked: %s %s is not available here (exit %d)", prog, strings.Join(args, " "), code)
	}
	ok := code == 0 && (prog != "dpkg" || text == "")
	first := text
	if i := strings.IndexByte(first, '\n'); i >= 0 {
		first = first[:i]
	}
	if ok {
		return &ok, prog + " " + strings.Join(args, " ") + ": no problems reported"
	}
	return &ok, fmt.Sprintf("%s %s: exit %d: %s", prog, strings.Join(args, " "), code, first)
}

func (h Host) unitInstalled(u string) bool {
	for _, d := range []string{"/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"} {
		if h.exists(filepath.Join(d, u)) {
			return true
		}
	}
	return false
}

// systemctlWord asks systemctl one fixed question about one listed unit.
func (h Host) systemctlWord(verb, unit string) (string, bool) {
	if (verb != "is-enabled" && verb != "is-active") || !unitRE.MatchString(unit) {
		return "", false
	}
	out, _, err := h.run("systemctl", verb, unit)
	if err != nil {
		return "", false
	}
	w := strings.TrimSpace(string(out))
	if i := strings.IndexByte(w, '\n'); i >= 0 {
		w = w[:i]
	}
	return w, w != ""
}

func boolp(b bool) *bool { return &b }

func (h Host) updaters() []action.AutoUpdater {
	out := []action.AutoUpdater{}
	for _, u := range updaterUnits {
		var installed []string
		for _, unit := range u.units {
			if h.unitInstalled(unit) {
				installed = append(installed, unit)
			}
		}
		if len(installed) == 0 {
			continue
		}
		a := action.AutoUpdater{Name: u.name}
		enabledKnown, activeKnown := false, false
		enabled, active := false, false
		for _, unit := range installed {
			if w, ok := h.systemctlWord("is-enabled", unit); ok {
				enabledKnown = true
				// PackageKit's daemon is D-Bus activated ("static"): installed is enabled.
				enabled = enabled || w == "enabled" || w == "enabled-runtime" || (w == "static" && unit == "packagekit.service")
			}
			if w, ok := h.systemctlWord("is-active", unit); ok {
				activeKnown = true
				active = active || w == "active" || w == "activating"
			}
		}
		if enabledKnown {
			a.Enabled = boolp(enabled)
		}
		if activeKnown {
			a.Active = boolp(active)
		}
		// unattended-upgrades runs from the timer only when APT says so.
		if u.name == "unattended-upgrades" {
			if v, ok := h.aptPeriodic(); ok {
				a.Enabled = boolp(v && (a.Enabled == nil || *a.Enabled))
			}
		}
		out = append(out, a)
	}
	// YaST's automatic online update (openSUSE, SLES): a cron job set in sysconfig.
	if b, err := h.read("/etc/sysconfig/automatic_online_update", 1<<16); err == nil {
		on := aouRE.Match(b)
		out = append(out, action.AutoUpdater{Name: "yast-online-update", Enabled: boolp(on)})
	}
	return out
}

var aouRE = regexp.MustCompile(`(?m)^AOU_ENABLE_CRONJOB="?(true|yes)"?\s*$`)

var aptPeriodicRE = regexp.MustCompile(`(?m)^\s*APT::Periodic::Unattended-Upgrade\s+"([0-9]+)"\s*;`)

// aptPeriodic: whether APT's periodic job runs unattended-upgrades, from
// the files Debian and Ubuntu set it in. ok false when none says.
func (h Host) aptPeriodic() (bool, bool) {
	for _, f := range []string{"/etc/apt/apt.conf.d/20auto-upgrades", "/etc/apt/apt.conf.d/10periodic", "/etc/apt/apt.conf.d/02periodic"} {
		b, err := h.read(f, 1<<16)
		if err != nil {
			continue
		}
		if m := aptPeriodicRE.FindSubmatch(b); m != nil {
			return string(m[1]) != "0", true
		}
	}
	return false, false
}

// literalCommand constructs but never starts the process. Fail closed even
// if the path table changes without a matching reviewed executable here.
func literalCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	switch path {
	case "/usr/bin/dpkg":
		return exec.CommandContext(ctx, "/usr/bin/dpkg", args...)
	case "/usr/bin/rpmdb":
		return exec.CommandContext(ctx, "/usr/bin/rpmdb", args...)
	case "/usr/bin/systemctl":
		return exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	case "/bin/systemctl":
		return exec.CommandContext(ctx, "/bin/systemctl", args...)
	default:
		return nil
	}
}
