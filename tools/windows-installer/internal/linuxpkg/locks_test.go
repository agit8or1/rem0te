package linuxpkg

import (
	"fmt"
	"testing"
)

func TestProbeLocksTakesNothing(t *testing.T) {
	sys := newMemSys()
	sys.addFile("/var/lib/dpkg/lock-frontend", nil)
	sys.inodes["/var/lib/dpkg/lock-frontend"] = [3]uint64{0xfd, 0x01, 777}
	files := []LockFile{{Path: "/var/lib/dpkg/lock-frontend"}, {Path: "/var/lib/apt/lists/lock"}}
	if p := ProbeLocks(sys, files); p.State != LockUnknown {
		t.Fatalf("no /proc/locks: %+v", p)
	}
	sys.addFile("/proc/locks", []byte("1: OFDLCK ADVISORY  WRITE -1 fd:01:777 0 EOF\n"))
	if p := ProbeLocks(sys, files); p.State != LockHeld {
		t.Fatalf("an OFD lock on the inode: %+v", p)
	}
	sys.addFile("/proc/locks", []byte("1: FLOCK  ADVISORY  WRITE 99 fd:01:778 0 EOF\n2: POSIX  ADVISORY  WRITE 4242 fd:01:777 0 EOF\n"))
	if p := ProbeLocks(sys, files); p.State != LockFree {
		t.Fatalf("another inode, and our own pid, are not a holder: %+v", p)
	}
	sys.addFile("/proc/locks", []byte("1: POSIX  ADVISORY  WRITE 31337 fd:01:777 0 EOF\n1: -> POSIX  ADVISORY  WRITE 31338 fd:01:777 0 EOF\n"))
	if p := ProbeLocks(sys, files); p.State != LockHeld || p.Holder != "/var/lib/dpkg/lock-frontend (pid 31337)" {
		t.Fatalf("held: %+v", p)
	}
	// A PID file names a live process: held. A dead one, or our own: free.
	pf := []LockFile{{Path: "/run/zypp.pid", PIDFile: true}}
	sys.addFile("/run/zypp.pid", []byte("5150\n"))
	if p := ProbeLocks(sys, pf); p.State != LockFree {
		t.Fatalf("dead pid: %+v", p)
	}
	sys.addFile("/proc/5150/comm", []byte("zypper\n"))
	if p := ProbeLocks(sys, pf); p.State != LockHeld {
		t.Fatalf("live pid: %+v", p)
	}
	sys.addFile("/run/zypp.pid", []byte("4242\n"))
	if p := ProbeLocks(sys, pf); p.State != LockFree {
		t.Fatalf("own pid: %+v", p)
	}
	if devMajor(0xfd01) != 0xfd || devMinor(0xfd01) != 1 {
		t.Fatal("dev_t")
	}
}

// pm.linux-dnf5-lock (0.312.0): DNF 5 is probed by its own transaction lock
// and system-repository lock as well as the rpm database lock; DNF 4 keeps
// its PID files and never reads DNF 5's paths.
func TestDNF5LocksAreProbed(t *testing.T) {
	five, four := &dnfAdapter{five: true}, &dnfAdapter{}
	has := func(fs []LockFile, p string) bool {
		for _, f := range fs {
			if f.Path == p {
				return true
			}
		}
		return false
	}
	for _, p := range []string{"/run/dnf/rpmtransaction.lock", "/var/lib/dnf/system-repo.lock", "/var/lib/rpm/.rpm.lock", "/usr/lib/sysimage/rpm/.rpm.lock"} {
		if !has(five.LockFiles(), p) {
			t.Fatalf("dnf5 does not probe %s: %+v", p, five.LockFiles())
		}
	}
	if has(four.LockFiles(), "/run/dnf/rpmtransaction.lock") || !has(four.LockFiles(), "/var/cache/dnf/rpmdb_lock.pid") {
		t.Fatalf("dnf4: %+v", four.LockFiles())
	}
	for _, f := range five.LockFiles() {
		if f.PIDFile {
			t.Fatalf("dnf5 has no PID-file locks: %+v", f)
		}
	}
	for _, c := range []struct {
		path string
		ino  uint64
	}{{"/run/dnf/rpmtransaction.lock", 9001}, {"/var/lib/dnf/system-repo.lock", 9002}} {
		sys := newMemSys()
		sys.addFile("/proc/locks", []byte("1: POSIX  ADVISORY  WRITE 777 fd:01:9 0 EOF\n"))
		sys.addFile(c.path, nil)
		sys.inodes[c.path] = [3]uint64{0xfd, 0x01, c.ino}
		if p := ProbeLocks(sys, five.LockFiles()); p.State != LockFree {
			t.Fatalf("%s unlocked: %+v", c.path, p)
		}
		sys.addFile("/proc/locks", []byte(fmt.Sprintf("1: POSIX  ADVISORY  WRITE 5150 fd:01:%d 0 EOF\n", c.ino)))
		if p := ProbeLocks(sys, five.LockFiles()); p.State != LockHeld || p.Holder != c.path+" (pid 5150)" {
			t.Fatalf("%s held by dnf5: %+v", c.path, p)
		}
		// The same inode under DNF 4 is not a DNF lock.
		if p := ProbeLocks(sys, four.LockFiles()); p.State != LockFree {
			t.Fatalf("dnf4 reads dnf5's lock: %+v", p)
		}
	}
}
