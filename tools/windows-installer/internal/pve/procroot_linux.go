//go:build linux

package pve

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// ProcRoot is a container's own files as the package library reads them
// (linuxpkg.System), through /proc/<pid>/root of its init process with
// os.Root: a path, or a link inside the container, that leads out of the
// container's root is refused, never followed onto the node. Owners are
// translated through the container's uid_map, so "owned by root" means the
// container's root (an unprivileged container's root is a high uid on the
// node). A uid the map does not cover is unknown (-1), and the package
// library then trusts no tool owned by it.
type ProcRoot struct {
	root *os.Root
	uids [][3]int64
}

// OpenProcRoot opens a container's root by its init pid, and checks the
// process belongs to that container (its cgroup names the CTID), so a pid
// reused by something else is not read.
func OpenProcRoot(pid int, ctid string) (*ProcRoot, error) {
	if pid < 2 || !ValidVMID(ctid) {
		return nil, errors.New("pve: bad container process")
	}
	base := "/proc/" + strconv.Itoa(pid)
	cg, err := os.ReadFile(base + "/cgroup")
	if err != nil || !(strings.Contains(string(cg), "/lxc/"+ctid+"/") || strings.Contains(string(cg), "/lxc.payload."+ctid+"/") || strings.HasSuffix(strings.TrimSpace(string(cg)), "/lxc.payload."+ctid) || strings.HasSuffix(strings.TrimSpace(string(cg)), "/lxc/"+ctid)) {
		return nil, errors.New("pve: that process is not container " + ctid + "'s")
	}
	r, err := os.OpenRoot(base + "/root")
	if err != nil {
		return nil, err
	}
	p := &ProcRoot{root: r}
	if m, err := os.ReadFile(base + "/uid_map"); err == nil {
		for _, l := range strings.Split(string(m), "\n") {
			f := strings.Fields(l)
			if len(f) != 3 {
				continue
			}
			a, e1 := strconv.ParseInt(f[0], 10, 64)
			b, e2 := strconv.ParseInt(f[1], 10, 64)
			c, e3 := strconv.ParseInt(f[2], 10, 64)
			if e1 == nil && e2 == nil && e3 == nil {
				p.uids = append(p.uids, [3]int64{a, b, c})
			}
		}
	}
	return p, nil
}

// Close releases the container's root.
func (p *ProcRoot) Close() error { return p.root.Close() }

func rel(path string) (string, error) {
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "\x00") {
		return "", errors.New("pve: path must be absolute")
	}
	r := strings.TrimPrefix(path, "/")
	if r == "" {
		r = "."
	}
	return r, nil
}

func (p *ProcRoot) inside(hostUID int64) int {
	for _, m := range p.uids {
		if hostUID >= m[1] && hostUID < m[1]+m[2] {
			return int(m[0] + hostUID - m[1])
		}
	}
	return -1
}

func (p *ProcRoot) info(fi fs.FileInfo) linuxpkg.FileInfo {
	out := linuxpkg.FileInfo{Regular: fi.Mode().IsRegular(), Dir: fi.IsDir(), Symlink: fi.Mode()&fs.ModeSymlink != 0, Mode: fi.Mode().Perm(), UID: -1}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		out.UID = p.inside(int64(st.Uid))
		out.Dev, out.Ino = uint64(st.Dev), uint64(st.Ino)
	}
	return out
}

func (p *ProcRoot) ReadFile(path string) ([]byte, error) {
	r, err := rel(path)
	if err != nil {
		return nil, err
	}
	f, err := p.root.Open(r)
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
		return nil, errors.New("pve: file too large")
	}
	return b, nil
}

func (p *ProcRoot) ReadDir(path string) ([]string, error) {
	r, err := rel(path)
	if err != nil {
		return nil, err
	}
	f, err := p.root.Open(r)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	names, err := f.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	sort.Strings(names)
	return names, nil
}

func (p *ProcRoot) Stat(path string) (linuxpkg.FileInfo, error) {
	r, err := rel(path)
	if err != nil {
		return linuxpkg.FileInfo{}, err
	}
	fi, err := p.root.Stat(r)
	if err != nil {
		return linuxpkg.FileInfo{}, err
	}
	return p.info(fi), nil
}

func (p *ProcRoot) Lstat(path string) (linuxpkg.FileInfo, error) {
	r, err := rel(path)
	if err != nil {
		return linuxpkg.FileInfo{}, err
	}
	fi, err := p.root.Lstat(r)
	if err != nil {
		return linuxpkg.FileInfo{}, err
	}
	return p.info(fi), nil
}

func (p *ProcRoot) Statfs(path string) (linuxpkg.FSStat, error) {
	r, err := rel(path)
	if err != nil {
		return linuxpkg.FSStat{}, err
	}
	f, err := p.root.Open(r)
	if err != nil {
		return linuxpkg.FSStat{}, err
	}
	defer f.Close()
	var st syscall.Statfs_t
	if err := syscall.Fstatfs(int(f.Fd()), &st); err != nil {
		return linuxpkg.FSStat{}, err
	}
	return linuxpkg.FSStat{FreeBytes: int64(st.Bavail) * int64(st.Bsize), FreeInodes: int64(st.Ffree), TotalInodes: int64(st.Files)}, nil
}

func (p *ProcRoot) Readlink(path string) (string, error) {
	r, err := rel(path)
	if err != nil {
		return "", err
	}
	return p.root.Readlink(r)
}

// Getenv: nothing of the worker's environment is the container's.
func (p *ProcRoot) Getenv(string) string { return "" }

// Pid: the worker is not a process of the container.
func (p *ProcRoot) Pid() int { return 0 }
