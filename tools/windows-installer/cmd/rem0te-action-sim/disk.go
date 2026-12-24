package main

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

// simDisk is windows.disk.cleanup's simulated computer (0.293, -disk): each
// category is a directory under root. Only the roots are simulated; what is
// deleted, and how, is the agent's own code (internal/action cleanDisk).
type simDisk struct{ root string }

// simDiskSize is the simulated system drive's size.
const simDiskSize = 64 << 30

func (d simDisk) CleanupRoot(category string) (string, error) {
	for _, c := range action.CleanupCategories {
		if c == category {
			p := filepath.Join(d.root, c)
			if _, err := os.Lstat(p); err != nil {
				return "", fs.ErrNotExist
			}
			return p, nil
		}
	}
	return "", errors.New("not a cleanup category")
}

func (d simDisk) FreeBytes() (uint64, error) {
	var used int64
	err := filepath.WalkDir(d.root, func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if e.Type().IsRegular() {
			if fi, err := e.Info(); err == nil {
				used += fi.Size()
			}
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return uint64(simDiskSize - used), nil
}
