package linuxpkg

import "testing"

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
