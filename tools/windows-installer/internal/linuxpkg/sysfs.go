package linuxpkg

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// FileInfo is what the library needs to know about a file.
type FileInfo struct {
	Regular bool
	Dir     bool
	Symlink bool
	Mode    fs.FileMode
	UID     int // -1 when unknown
	Dev     uint64
	Ino     uint64
	// Size in bytes (0.300, pm.linux-download-cache-verify): a regular
	// file's length.
	Size int64
}

// FSStat is a filesystem's free space.
type FSStat struct {
	FreeBytes  int64
	FreeInodes int64
	// TotalInodes 0 means the filesystem does not count inodes (btrfs).
	TotalInodes int64
}

// System is everything the library reads from the machine, other than
// running a command. Tests replace it with a directory of recorded files.
type System interface {
	ReadFile(path string) ([]byte, error)
	// ReadDir lists the names in a directory, sorted.
	ReadDir(path string) ([]string, error)
	// Stat follows links; Lstat does not.
	Stat(path string) (FileInfo, error)
	Lstat(path string) (FileInfo, error)
	Statfs(path string) (FSStat, error)
	// Readlink reads a symbolic link (for /proc/<pid>/fd entries).
	Readlink(path string) (string, error)
	// Getenv reads the worker's own environment (proxy settings only).
	Getenv(key string) string
	// Pid is the worker's own process id.
	Pid() int
}

// RootFS is a System over a directory: "/" on a real machine, a fixture
// directory in tests. Paths are absolute and are joined under Root.
type RootFS struct {
	Root string
	// StatfsFunc, when set, answers Statfs (fixtures have no real disks).
	StatfsFunc func(path string) (FSStat, error)
	Env        map[string]string
	SelfPid    int
}

// Host is the real machine.
func Host() *RootFS { return &RootFS{Root: "/"} }

func (r *RootFS) path(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.Contains(p, "\x00") {
		return "", errors.New("linuxpkg: path must be absolute")
	}
	clean := filepath.Clean(p)
	if r.Root == "/" || r.Root == "" {
		return clean, nil
	}
	return filepath.Join(r.Root, clean), nil
}

func (r *RootFS) ReadFile(p string) ([]byte, error) {
	q, err := r.path(p)
	if err != nil {
		return nil, err
	}
	// The library reads small text files; never more than 8 MiB of one.
	f, err := os.Open(q)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	const max = 8 << 20
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if len(b) > max {
		return nil, errors.New("linuxpkg: file too large")
	}
	return b, nil
}

func (r *RootFS) ReadDir(p string) ([]string, error) {
	q, err := r.path(p)
	if err != nil {
		return nil, err
	}
	es, err := os.ReadDir(q)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(es))
	for _, e := range es {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out, nil
}

func (r *RootFS) Stat(p string) (FileInfo, error) {
	q, err := r.path(p)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := os.Stat(q)
	if err != nil {
		return FileInfo{}, err
	}
	return fileInfo(fi), nil
}

func (r *RootFS) Lstat(p string) (FileInfo, error) {
	q, err := r.path(p)
	if err != nil {
		return FileInfo{}, err
	}
	fi, err := os.Lstat(q)
	if err != nil {
		return FileInfo{}, err
	}
	return fileInfo(fi), nil
}

func (r *RootFS) Statfs(p string) (FSStat, error) {
	if r.StatfsFunc != nil {
		return r.StatfsFunc(p)
	}
	q, err := r.path(p)
	if err != nil {
		return FSStat{}, err
	}
	return statfs(q)
}

func (r *RootFS) Readlink(p string) (string, error) {
	q, err := r.path(p)
	if err != nil {
		return "", err
	}
	return os.Readlink(q)
}

func (r *RootFS) Getenv(k string) string {
	if r.Env != nil {
		return r.Env[k]
	}
	if r.Root != "/" && r.Root != "" {
		return ""
	}
	return os.Getenv(k)
}

func (r *RootFS) Pid() int {
	if r.SelfPid != 0 {
		return r.SelfPid
	}
	return os.Getpid()
}

func fileInfo(fi fs.FileInfo) FileInfo {
	out := FileInfo{Regular: fi.Mode().IsRegular(), Dir: fi.IsDir(), Symlink: fi.Mode()&fs.ModeSymlink != 0, Mode: fi.Mode(), UID: -1, Size: fi.Size()}
	fillSys(&out, fi)
	return out
}

func exists(s System, p string) bool {
	_, err := s.Lstat(p)
	return err == nil
}

func readText(s System, p string) (string, bool) {
	b, err := s.ReadFile(p)
	if err != nil {
		return "", false
	}
	return string(b), true
}
