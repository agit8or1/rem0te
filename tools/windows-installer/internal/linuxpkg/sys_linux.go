//go:build linux

package linuxpkg

import (
	"io/fs"
	"syscall"
)

func statfs(p string) (FSStat, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(p, &st); err != nil {
		return FSStat{}, err
	}
	return FSStat{
		FreeBytes:   int64(st.Bavail) * int64(st.Bsize),
		FreeInodes:  int64(st.Ffree),
		TotalInodes: int64(st.Files),
	}, nil
}

func fillSys(out *FileInfo, fi fs.FileInfo) {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		out.UID = int(st.Uid)
		out.Dev = uint64(st.Dev)
		out.Ino = uint64(st.Ino)
	}
}
