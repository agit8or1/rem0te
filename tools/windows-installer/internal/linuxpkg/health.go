package linuxpkg

import (
	"context"
	"fmt"
)

// Minimums before an install (docs/linux-packages.md). An install needs room
// for the downloads twice over in /var (the archive and the unpacked
// files), and never runs with less than these left.
const (
	MinRootFreeBytes  int64 = 512 << 20
	MinVarFreeBytes   int64 = 512 << 20
	MinRootInodesFree int64 = 10000
)

// ReadHealth reads free space and inodes on / and /var, the lock state and
// the package database's health.
func ReadHealth(ctx context.Context, s System, a Adapter) Health {
	h := Health{PMLock: LockUnknown}
	if st, err := s.Statfs("/"); err == nil {
		h.RootFreeBytes = ptr(st.FreeBytes)
		if st.TotalInodes > 0 {
			h.RootInodesFree = ptr(st.FreeInodes)
		}
	}
	if st, err := s.Statfs("/var"); err == nil {
		h.VarFreeBytes = ptr(st.FreeBytes)
	}
	if a != nil {
		h.PMLock = ProbeLocks(s, a.LockFiles()).State
		h.PMDbOK = a.DBHealthy(ctx)
	}
	return h
}

// Preflight is what stops an install before anything runs: too little
// space or inodes (or space that cannot be read), a package-manager lock
// that is held or cannot be read, a package database that is not healthy,
// or another updater running now. downloadBytes is the transaction's
// download size, or 0 when unknown. Inodes on a filesystem that does not
// count them (btrfs) are not checked.
func Preflight(h Health, downloadBytes int64, updaters []AutoUpdater) []ScanError {
	var out []ScanError
	if h.RootFreeBytes == nil || h.VarFreeBytes == nil {
		out = append(out, ScanError{ErrDiskUnknown, "free space on / or /var could not be read"})
	} else {
		if *h.RootFreeBytes < MinRootFreeBytes {
			out = append(out, ScanError{ErrInsufficientDisk, fmt.Sprintf("/ has %d bytes free; at least %d are required", *h.RootFreeBytes, MinRootFreeBytes)})
		}
		need := MinVarFreeBytes
		if downloadBytes > 0 && 2*downloadBytes+MinVarFreeBytes > need {
			need = 2*downloadBytes + MinVarFreeBytes
		}
		if *h.VarFreeBytes < need {
			out = append(out, ScanError{ErrInsufficientDisk, fmt.Sprintf("/var has %d bytes free; this transaction needs %d", *h.VarFreeBytes, need)})
		}
	}
	if h.RootInodesFree != nil && *h.RootInodesFree < MinRootInodesFree {
		out = append(out, ScanError{ErrInsufficientInode, fmt.Sprintf("/ has %d inodes free; at least %d are required", *h.RootInodesFree, MinRootInodesFree)})
	}
	switch h.PMLock {
	case LockHeld:
		out = append(out, ScanError{ErrPMLocked, "the package manager's lock is held by another process; nothing is deleted or killed, the install waits"})
	case LockFree:
	default:
		out = append(out, ScanError{ErrLockUnknown, "the package manager's lock state could not be read"})
	}
	if h.PMDbOK != nil && !*h.PMDbOK {
		out = append(out, ScanError{ErrPMDbUnhealthy, "the package database reports unfinished or broken packages"})
	}
	for _, u := range updaters {
		if u.Active != nil && *u.Active {
			out = append(out, ScanError{ErrCompetingUpdater, u.Name + " is running now"})
		}
	}
	return out
}
