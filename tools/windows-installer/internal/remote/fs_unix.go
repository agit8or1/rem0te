//go:build !windows

package remote

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// RootFS is the simulator's and the tests' file system: a Windows path
// C:\a\b is the file <Root>/C/a/b. SIMULATION — on Windows the path is used
// as it is (WinFS), and a reparse point is FILE_ATTRIBUTE_REPARSE_POINT;
// here it is a symlink.
type RootFS struct{ Root string }

// Resolve maps a path CheckPath accepted.
func (r RootFS) Resolve(p string) (string, []string, error) {
	if r.Root == "" || CheckPath(p) != "" {
		return "", nil, errors.New("refused")
	}
	cur := filepath.Join(r.Root, strings.ToUpper(p[:1]))
	if _, err := os.Stat(cur); err != nil {
		return "", nil, errors.New("no such drive")
	}
	var prefixes []string
	for _, c := range components(p) {
		cur = filepath.Join(cur, c)
		prefixes = append(prefixes, cur)
	}
	return cur, prefixes, nil
}

func isReparse(_ string, fi os.FileInfo) bool { return fi.Mode()&os.ModeSymlink != 0 }

// finalPath: where an open handle really is. Linux reads /proc. Elsewhere
// (macOS has no /proc) the handle must be the same file, by device and inode,
// as its name with every link resolved, or the answer is an error.
func finalPath(f *os.File) (string, error) {
	if p, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(f.Fd()))); err == nil {
		return p, nil
	}
	dir, err := filepath.EvalSymlinks(filepath.Dir(f.Name()))
	if err != nil {
		return "", err
	}
	p := filepath.Join(dir, filepath.Base(f.Name()))
	hi, err := f.Stat()
	if err != nil {
		return "", err
	}
	ni, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if !os.SameFile(hi, ni) {
		return "", errors.New("the handle is not the named file")
	}
	return p, nil
}

func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(filepath.Dir(b))
	if err1 != nil {
		return false
	}
	return filepath.Clean(a) == filepath.Join(ra, filepath.Base(b))
}

// destDir is the simulator's held folder (0.184): an os.Root, so the
// temporary file is made, renamed and removed relative to the folder that
// was opened, never by a path looked up again. SIMULATION — on Windows it is
// a handle without FILE_SHARE_DELETE, NtCreateFile relative to it with no
// sharing and a SYSTEM + Administrators DACL, and a rename by handle
// (fs_windows.go).
type destDir struct {
	dir  *os.File
	root *os.Root
	path string
}

func openDestDir(dir string) (*destDir, string) {
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, "no_folder"
	}
	if isReparse(dir, fi) {
		return nil, "reparse_point"
	}
	if !fi.IsDir() {
		return nil, "no_folder"
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, "write_failed"
	}
	r, err := os.OpenRoot(dir)
	if err != nil {
		f.Close()
		return nil, "write_failed"
	}
	d := &destDir{dir: f, root: r, path: dir}
	if !d.StillAt(dir) {
		d.Close()
		return nil, "path_changed"
	}
	return d, ""
}

// StillAt: the held folder is still the one at dir.
func (d *destDir) StillAt(dir string) bool {
	hi, err := d.dir.Stat()
	if err != nil {
		return false
	}
	ni, err := os.Lstat(dir)
	return err == nil && ni.IsDir() && os.SameFile(hi, ni)
}

func (d *destDir) Close() {
	_ = d.root.Close()
	_ = d.dir.Close()
}

// Create makes name in the held folder, exclusively, readable by its owner only.
func (d *destDir) Create(name string) (*os.File, error) {
	return d.root.OpenFile(name, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

// Place puts tmp in place as name: replacing name only when replace is set,
// and otherwise failing with ErrExists if it appeared (a hard link cannot
// replace).
func (d *destDir) Place(_ *os.File, tmp, name string, replace bool) error {
	if replace {
		return d.root.Rename(tmp, name)
	}
	if err := d.root.Link(tmp, name); err != nil {
		if os.IsExist(err) {
			return ErrExists
		}
		return err
	}
	return d.root.Remove(tmp)
}

// Placed: where the placed file is. A hard link leaves the handle's own name
// deleted, so the name is opened in the held folder and must be the same
// file as the handle.
func (d *destDir) Placed(f *os.File, name string) (string, error) {
	g, err := d.root.Open(name)
	if err != nil {
		return "", err
	}
	defer g.Close()
	gi, err1 := g.Stat()
	fi, err2 := f.Stat()
	if err1 != nil || err2 != nil || !os.SameFile(gi, fi) {
		return "", errors.New("the placed name is not the uploaded file")
	}
	return finalPath(g)
}

// Discard removes the temporary file and closes it.
func (d *destDir) Discard(f *os.File, tmp string) {
	_ = f.Close()
	_ = d.root.Remove(tmp)
}

// Release: on Windows the placed file takes the folder's permissions; here
// it keeps 0600, which the tests do not depend on.
func (d *destDir) Release(*os.File) error { return nil }
