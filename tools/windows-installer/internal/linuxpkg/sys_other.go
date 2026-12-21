//go:build !linux

package linuxpkg

import (
	"errors"
	"io/fs"
)

// The library is for Linux; elsewhere it compiles (the module is built for
// Windows) and reports what it cannot read as unknown.
func statfs(string) (FSStat, error) { return FSStat{}, errors.New("linuxpkg: statfs is Linux only") }

func fillSys(*FileInfo, fs.FileInfo) {}
