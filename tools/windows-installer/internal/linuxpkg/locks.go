package linuxpkg

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// LockFile is a package manager's lock. A PID file is held while the
// process it names is alive; any other lock is held while /proc/locks shows
// a lock on its inode.
type LockFile struct {
	Path    string
	PIDFile bool
}

// LockProbe is what ProbeLocks found.
type LockProbe struct {
	State  string // free, held, unknown
	Holder string // the lock (and the process holding it, when known)
}

var procLocksRE = regexp.MustCompile(`^\d+:\s+(POSIX|FLOCK|OFDLCK|LEASE|DELEG)\s+\S+\s+\S+\s+(-?\d+)\s+([0-9a-fA-F]+):([0-9a-fA-F]+):(\d+)\s`)

type lockKey struct {
	major, minor uint64
	ino          uint64
}

// devMajor and devMinor decode a Linux dev_t (the glibc encoding).
func devMajor(d uint64) uint64 { return ((d >> 8) & 0xfff) | ((d >> 32) &^ 0xfff) }
func devMinor(d uint64) uint64 { return (d & 0xff) | ((d >> 12) &^ 0xff) }

// ProbeLocks says whether any of the package manager's locks is held, and
// takes none: it reads /proc/locks (every fcntl, OFD and flock lock on the
// machine, by device and inode) and the PID files, and never opens a lock
// file for writing, never deletes one and never signals a process. A lock
// it cannot read is unknown, which a caller treats as not free.
func ProbeLocks(s System, files []LockFile) LockProbe {
	var held map[lockKey]string
	readLocks := func() bool {
		if held != nil {
			return true
		}
		t, ok := readText(s, "/proc/locks")
		if !ok {
			return false
		}
		held = map[lockKey]string{}
		for _, l := range strings.Split(t, "\n") {
			m := procLocksRE.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			maj, e1 := strconv.ParseUint(m[3], 16, 64)
			min, e2 := strconv.ParseUint(m[4], 16, 64)
			ino, e3 := strconv.ParseUint(m[5], 10, 64)
			if e1 != nil || e2 != nil || e3 != nil {
				continue
			}
			if m[2] == strconv.Itoa(s.Pid()) {
				continue
			}
			// A "->" line is a process waiting for the lock; the line
			// before it is the holder, so waiters are not read.
			if _, seen := held[lockKey{maj, min, ino}]; !seen {
				held[lockKey{maj, min, ino}] = m[2]
			}
		}
		return true
	}
	unknown := ""
	for _, f := range files {
		fi, err := s.Stat(f.Path)
		if err != nil {
			// No lock file: nobody holds it.
			continue
		}
		if f.PIDFile {
			t, ok := readText(s, f.Path)
			if !ok {
				unknown = f.Path
				continue
			}
			pid := strings.TrimSpace(t)
			if n, err := strconv.Atoi(pid); err == nil && n > 0 && n != s.Pid() && exists(s, "/proc/"+pid) {
				return LockProbe{State: LockHeld, Holder: fmt.Sprintf("%s (pid %s)", f.Path, pid)}
			}
			continue
		}
		if !readLocks() {
			unknown = "/proc/locks"
			continue
		}
		if pid, ok := held[lockKey{devMajor(fi.Dev), devMinor(fi.Dev), fi.Ino}]; ok {
			return LockProbe{State: LockHeld, Holder: fmt.Sprintf("%s (pid %s)", f.Path, pid)}
		}
	}
	if unknown != "" {
		return LockProbe{State: LockUnknown, Holder: unknown}
	}
	return LockProbe{State: LockFree}
}
