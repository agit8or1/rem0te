//go:build linux

package linuxhost

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// A fixture tree shaped like a Debian computer's, read with the worker's own
// probe. The runner is fake and records every program it is asked to start.

type call struct {
	exe  string
	args []string
}

type fakeRun struct {
	calls []call
	reply map[string]string // "exe args" -> output
	codes map[string]int
}

func (f *fakeRun) run(_ context.Context, exe string, args ...string) ([]byte, int, error) {
	f.calls = append(f.calls, call{exe, args})
	k := exe + " " + strings.Join(args, " ")
	return []byte(f.reply[k]), f.codes[k], nil
}

func write(t *testing.T, root, p, body string) string {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return full
}

func procLockLine(t *testing.T, full string, kind string) string {
	t.Helper()
	var st unix.Stat_t
	if err := unix.Stat(full, &st); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("1: %s  ADVISORY  WRITE 4242 %02x:%02x:%d 0 EOF\n", kind, unix.Major(uint64(st.Dev)), unix.Minor(uint64(st.Dev)), st.Ino)
}

func debianTree(t *testing.T) string {
	root := t.TempDir()
	write(t, root, "/proc/sys/kernel/random/boot_id", "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6\n")
	write(t, root, "/proc/sys/kernel/osrelease", "6.8.0-155-generic\n")
	write(t, root, "/proc/uptime", "12345.67 54321.00\n")
	write(t, root, "/var/lib/dpkg/status", "Package: base-files\n")
	write(t, root, "/var/lib/dpkg/lock-frontend", "")
	write(t, root, "/var/lib/dpkg/lock", "")
	write(t, root, "/usr/bin/dpkg", "")
	write(t, root, "/usr/bin/systemctl", "")
	write(t, root, "/lib/systemd/system/apt-daily-upgrade.timer", "")
	write(t, root, "/lib/systemd/system/packagekit.service", "")
	write(t, root, "/etc/apt/apt.conf.d/20auto-upgrades", "APT::Periodic::Update-Package-Lists \"1\";\nAPT::Periodic::Unattended-Upgrade \"1\";\n")
	write(t, root, "/proc/locks", "")
	return root
}

func debianRunner() *fakeRun {
	return &fakeRun{reply: map[string]string{
		"/usr/bin/dpkg --audit":                                 "",
		"/usr/bin/systemctl is-enabled apt-daily-upgrade.timer": "enabled\n",
		"/usr/bin/systemctl is-active apt-daily-upgrade.timer":  "active\n",
		"/usr/bin/systemctl is-enabled packagekit.service":      "static\n",
		"/usr/bin/systemctl is-active packagekit.service":       "inactive\n",
	}, codes: map[string]int{"/usr/bin/systemctl is-active packagekit.service": 3}}
}

func TestDebianHealthReadsEverythingAndRunsOnlyFixedArgv(t *testing.T) {
	root := debianTree(t)
	fr := debianRunner()
	h := Host{Root: root, Run: fr.run}.Health()
	if h.BootID != "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6" || h.Kernel != "6.8.0-155-generic" || h.UptimeSec == nil || *h.UptimeSec != 12345 {
		t.Fatalf("basic facts %+v", h)
	}
	if h.Root == nil || h.Root.FreeBytes == nil || h.Var == nil {
		t.Fatalf("filesystems %+v %+v", h.Root, h.Var)
	}
	if h.PM != "dpkg" || h.PMLock != "free" || h.PMDBOK == nil || !*h.PMDBOK {
		t.Fatalf("package manager %s lock %s db %v (%s)", h.PM, h.PMLock, h.PMDBOK, h.PMDBDetail)
	}
	names := map[string][2]*bool{}
	for _, u := range h.Updaters {
		names[u.Name] = [2]*bool{u.Enabled, u.Active}
	}
	uu, pk := names["unattended-upgrades"], names["packagekit"]
	if uu[0] == nil || !*uu[0] || uu[1] == nil || !*uu[1] || pk[0] == nil || !*pk[0] || pk[1] == nil || *pk[1] {
		t.Fatalf("updaters %+v", h.Updaters)
	}
	// Every program started is from Programs, with one of the fixed argument lists.
	for _, c := range fr.calls {
		okExe := false
		for _, list := range Programs {
			for _, p := range list {
				okExe = okExe || p == c.exe
			}
		}
		fixed := reflect.DeepEqual(c.args, []string{"--audit"}) || reflect.DeepEqual(c.args, []string{"--verifydb"}) ||
			(len(c.args) == 2 && (c.args[0] == "is-enabled" || c.args[0] == "is-active") && unitRE.MatchString(c.args[1]))
		if !okExe || !fixed {
			t.Fatalf("ran %s %v", c.exe, c.args)
		}
	}
}

func TestAHeldLockIsReportedAndNeverTouched(t *testing.T) {
	root := debianTree(t)
	lock := filepath.Join(root, "/var/lib/dpkg/lock-frontend")
	before, _ := os.Stat(lock)
	write(t, root, "/proc/locks", procLockLine(t, lock, "POSIX")+"2: -> FLOCK  ADVISORY  WRITE 99 00:00:1 0 EOF\n")
	fr := debianRunner()
	h := Host{Root: root, Run: fr.run}.Health()
	if h.PMLock != "held" || len(h.PMLocksHeld) != 1 || h.PMLocksHeld[0] != "/var/lib/dpkg/lock-frontend" {
		t.Fatalf("lock %s %v", h.PMLock, h.PMLocksHeld)
	}
	// The database check does not run while a package manager works.
	if h.PMDBOK != nil || !strings.Contains(h.PMDBDetail, "holds its lock") {
		t.Fatalf("db %v %q", h.PMDBOK, h.PMDBDetail)
	}
	for _, c := range fr.calls {
		if strings.HasSuffix(c.exe, "dpkg") {
			t.Fatal("dpkg ran while its lock was held")
		}
	}
	after, err := os.Stat(lock)
	if err != nil || !after.ModTime().Equal(before.ModTime()) || after.Size() != before.Size() {
		t.Fatal("the lock file was changed")
	}
}

func TestAnUnreadableLockTableIsUnknownNotFree(t *testing.T) {
	root := debianTree(t)
	os.Remove(filepath.Join(root, "/proc/locks"))
	h := Host{Root: root, Run: debianRunner().run}.Health()
	if h.PMLock != "unknown" {
		t.Fatalf("lock %s", h.PMLock)
	}
}

func TestDpkgAuditProblemsAreNotOK(t *testing.T) {
	root := debianTree(t)
	fr := debianRunner()
	fr.reply["/usr/bin/dpkg --audit"] = "The following packages are only half configured:\n openssl\n"
	h := Host{Root: root, Run: fr.run}.Health()
	if h.PMDBOK == nil || *h.PMDBOK || !strings.Contains(h.PMDBDetail, "half configured") {
		t.Fatalf("db %v %q", h.PMDBOK, h.PMDBDetail)
	}
}

func TestACheckTheToolDoesNotHaveIsUnknownNotAProblem(t *testing.T) {
	root := debianTree(t)
	fr := debianRunner()
	fr.reply["/usr/bin/dpkg --audit"] = "dpkg: error: unknown option --audit\n"
	fr.codes["/usr/bin/dpkg --audit"] = 2
	h := Host{Root: root, Run: fr.run}.Health()
	if h.PMDBOK != nil || !strings.Contains(h.PMDBDetail, "not available") {
		t.Fatalf("db %v %q", h.PMDBOK, h.PMDBDetail)
	}
}

func TestRpmFamilyUsesPidLocksAndVerifydb(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/sys/kernel/osrelease", "5.14.0-503.el9.x86_64\n")
	if err := os.MkdirAll(filepath.Join(root, "/var/lib/rpm"), 0o755); err != nil {
		t.Fatal(err)
	}
	write(t, root, "/usr/bin/rpmdb", "")
	write(t, root, "/proc/locks", "")
	write(t, root, "/var/lib/dnf/rpmdb_lock.pid", "4242\n")
	fr := &fakeRun{}
	// The pid file names no live process: free, and the check runs.
	h := Host{Root: root, Run: fr.run}.Health()
	if h.PM != "rpm" || h.PMLock != "free" || len(fr.calls) != 1 || fr.calls[0].exe != "/usr/bin/rpmdb" || !reflect.DeepEqual(fr.calls[0].args, []string{"--verifydb"}) {
		t.Fatalf("pm %s lock %s calls %+v", h.PM, h.PMLock, fr.calls)
	}
	// A live process holds it: held, and nothing runs.
	write(t, root, "/proc/4242/status", "Name: dnf\n")
	fr2 := &fakeRun{}
	h2 := Host{Root: root, Run: fr2.run}.Health()
	if h2.PMLock != "held" || len(fr2.calls) != 0 {
		t.Fatalf("lock %s calls %+v", h2.PMLock, fr2.calls)
	}
}

func TestAFixtureTreeNeverRunsAProgram(t *testing.T) {
	root := debianTree(t)
	h := Host{Root: root}.Health() // no Run: nothing may start
	if h.PMDBOK != nil || !strings.Contains(h.PMDBDetail, "fixture") {
		t.Fatalf("db %v %q", h.PMDBOK, h.PMDBDetail)
	}
	for _, u := range h.Updaters {
		if u.Enabled != nil && u.Name != "unattended-upgrades" || u.Active != nil {
			t.Fatalf("updater %+v read without systemctl", u)
		}
	}
}

func TestParseProcLocksSkipsWaitersAndJunk(t *testing.T) {
	got, err := parseProcLocks([]byte("1: POSIX  ADVISORY  WRITE 1 fd:01:12 0 EOF\n1: -> POSIX  ADVISORY  WRITE 2 fd:01:13 0 EOF\nnonsense\n2: OFDLCK ADVISORY READ -1 08:01:99 0 EOF\n"))
	if err != nil || len(got) != 2 || !got[procLock{0xfd, 1, 12}] || !got[procLock{8, 1, 99}] || got[procLock{0xfd, 1, 13}] {
		t.Fatalf("%v %v", got, err)
	}
}

func TestUnitNamesAreOnlyTheListedOnes(t *testing.T) {
	h := Host{Root: debianTree(t), Run: debianRunner().run}
	for _, bad := range []string{"--now", "x.service; reboot", "../../etc/passwd", "reboot.target"} {
		if _, ok := h.systemctlWord("is-enabled", bad); ok {
			t.Fatalf("asked systemctl about %q", bad)
		}
	}
	if _, ok := h.systemctlWord("stop", "apt-daily-upgrade.timer"); ok {
		t.Fatal("a verb other than is-enabled or is-active")
	}
}
