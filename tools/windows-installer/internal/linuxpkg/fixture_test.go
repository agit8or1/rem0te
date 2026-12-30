package linuxpkg

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// The test harness: a machine made of files (testdata/<distro>/<scenario>/root)
// and a runner that answers from recorded or transcribed command output
// (fixture.json). testdata/README.md says where each came from.

type fixtureCmd struct {
	Argv []string `json:"argv"`
	// Out is a file (relative to the scenario) with the stdout; Outs is a
	// sequence, one per call, for a command whose answer changes.
	Out  string   `json:"out"`
	Outs []string `json:"outs"`
	Err  string   `json:"err"`
	Exit int      `json:"exit"`
}

type fixtureFile struct {
	Source   string               `json:"source"`
	Base     string               `json:"base"`
	Tools    []string             `json:"tools"`
	NoTools  []string             `json:"noTools"`
	Dirs     []string             `json:"dirs"`
	Remove   []string             `json:"remove"`
	Statfs   map[string][3]int64  `json:"statfs"`
	Inodes   map[string][3]uint64 `json:"inodes"`
	Pid      int                  `json:"pid"`
	Commands []fixtureCmd         `json:"commands"`
	Env      map[string]string    `json:"env"`
}

// memSys is a System over an in-memory tree.
type memSys struct {
	files  map[string][]byte
	dirs   map[string]bool
	tools  map[string]bool
	statfs map[string][3]int64
	inodes map[string][3]uint64
	env    map[string]string
	pid    int
}

func newMemSys() *memSys {
	return &memSys{files: map[string][]byte{}, dirs: map[string]bool{"/": true}, tools: map[string]bool{}, statfs: map[string][3]int64{}, inodes: map[string][3]uint64{}, env: map[string]string{}, pid: 4242}
}

func (m *memSys) addFile(p string, b []byte) {
	m.files[p] = b
	for d := path.Dir(p); ; d = path.Dir(d) {
		m.dirs[d] = true
		if d == "/" {
			break
		}
	}
}

func (m *memSys) addDir(p string) {
	for d := p; ; d = path.Dir(d) {
		m.dirs[d] = true
		if d == "/" {
			break
		}
	}
}

func (m *memSys) remove(p string) {
	delete(m.files, p)
	delete(m.dirs, p)
	delete(m.tools, p)
	for f := range m.files {
		if strings.HasPrefix(f, p+"/") {
			delete(m.files, f)
		}
	}
	for d := range m.dirs {
		if strings.HasPrefix(d, p+"/") {
			delete(m.dirs, d)
		}
	}
}

func (m *memSys) ReadFile(p string) ([]byte, error) {
	if b, ok := m.files[path.Clean(p)]; ok {
		return b, nil
	}
	return nil, fs.ErrNotExist
}

func (m *memSys) ReadDir(p string) ([]string, error) {
	p = path.Clean(p)
	if !m.dirs[p] {
		return nil, fs.ErrNotExist
	}
	set := map[string]bool{}
	add := func(x string) {
		if path.Dir(x) == p && x != p {
			set[path.Base(x)] = true
		}
	}
	for f := range m.files {
		add(f)
	}
	for d := range m.dirs {
		add(d)
	}
	for t := range m.tools {
		add(t)
	}
	var out []string
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func (m *memSys) Stat(p string) (FileInfo, error) {
	p = path.Clean(p)
	if m.tools[p] {
		return FileInfo{Regular: true, Mode: 0o755, UID: 0}, nil
	}
	if b, ok := m.files[p]; ok {
		fi := FileInfo{Regular: true, Mode: 0o644, UID: 0, Size: int64(len(b))}
		if in, ok := m.inodes[p]; ok {
			fi.Dev = (in[0] << 8) | in[1]
			fi.Ino = in[2]
		}
		return fi, nil
	}
	if m.dirs[p] {
		return FileInfo{Dir: true, Mode: fs.ModeDir | 0o755, UID: 0}, nil
	}
	return FileInfo{}, fs.ErrNotExist
}

func (m *memSys) Lstat(p string) (FileInfo, error) { return m.Stat(p) }

func (m *memSys) Statfs(p string) (FSStat, error) {
	if v, ok := m.statfs[path.Clean(p)]; ok {
		return FSStat{FreeBytes: v[0], FreeInodes: v[1], TotalInodes: v[2]}, nil
	}
	return FSStat{}, errors.New("no statfs fixture")
}

func (m *memSys) Readlink(p string) (string, error) { return "", fs.ErrNotExist }
func (m *memSys) Getenv(k string) string            { return m.env[k] }
func (m *memSys) Pid() int                          { return m.pid }

// fakeRunner answers from fixtures and records every call.
type fakeRunner struct {
	mu     sync.Mutex
	cmds   map[string]*fixtureCmd
	dir    map[string]string
	calls  map[string]int
	ran    []Cmd
	misses []string
}

func (f *fakeRunner) Run(_ context.Context, c Cmd) Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, err := buildCmd(c.Tool, c.Path, c.Args); err != nil {
		return Result{Exit: -1, Err: err}
	}
	f.ran = append(f.ran, c)
	k := strings.Join(c.Argv(), " ")
	fc, ok := f.cmds[k]
	if !ok {
		f.misses = append(f.misses, k)
		return Result{Exit: -1, Err: errors.New("no fixture for " + k)}
	}
	n := f.calls[k]
	f.calls[k] = n + 1
	read := func(name string) []byte {
		if name == "" {
			return nil
		}
		b, err := os.ReadFile(filepath.Join(f.dir[k], name))
		if err != nil {
			panic("fixture output missing: " + name)
		}
		return b
	}
	out := fc.Out
	if len(fc.Outs) > 0 {
		if n >= len(fc.Outs) {
			n = len(fc.Outs) - 1
		}
		out = fc.Outs[n]
	}
	return Result{Stdout: read(out), Stderr: read(fc.Err), Exit: fc.Exit}
}

// loadScenario loads testdata/<name> (and its bases) into a memSys and a
// fakeRunner.
func loadScenario(t *testing.T, name string) (*memSys, *fakeRunner) {
	t.Helper()
	sys := newMemSys()
	run := &fakeRunner{cmds: map[string]*fixtureCmd{}, dir: map[string]string{}, calls: map[string]int{}}
	var load func(dir string)
	load = func(dir string) {
		b, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
		if err != nil {
			t.Fatalf("%s: %v", dir, err)
		}
		var fx fixtureFile
		if err := json.Unmarshal(b, &fx); err != nil {
			t.Fatalf("%s/fixture.json: %v", dir, err)
		}
		if fx.Base != "" {
			load(filepath.Join(dir, fx.Base))
		}
		for _, r := range fx.Remove {
			sys.remove(r)
		}
		root := filepath.Join(dir, "root")
		_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || p == root {
				return nil
			}
			rel := "/" + filepath.ToSlash(strings.TrimPrefix(p, root+string(filepath.Separator)))
			if d.IsDir() {
				sys.addDir(rel)
				return nil
			}
			if d.Name() == ".keep" {
				return nil
			}
			c, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			// Fixture files keep NUL-separated /proc files readable: "\0" is NUL.
			if strings.HasSuffix(rel, "/environ") {
				c = []byte(strings.ReplaceAll(string(c), `\0`, "\x00"))
			}
			sys.addFile(rel, c)
			return nil
		})
		for _, d := range fx.Dirs {
			sys.addDir(d)
		}
		for _, tl := range fx.Tools {
			sys.tools[tl] = true
			sys.addDir(path.Dir(tl))
		}
		for _, tl := range fx.NoTools {
			delete(sys.tools, tl)
		}
		for k, v := range fx.Statfs {
			sys.statfs[k] = v
		}
		for k, v := range fx.Inodes {
			sys.inodes[k] = v
		}
		for k, v := range fx.Env {
			sys.env[k] = v
		}
		if fx.Pid != 0 {
			sys.pid = fx.Pid
		}
		for i := range fx.Commands {
			c := fx.Commands[i]
			k := strings.Join(c.Argv, " ")
			run.cmds[k] = &c
			run.dir[k] = dir
		}
	}
	load(filepath.Join("testdata", filepath.FromSlash(name)))
	return sys, run
}

func fixedNow() time.Time { return time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC) }

func scanScenario(t *testing.T, name string, refresh bool) (ScanStatement, *fakeRunner) {
	t.Helper()
	sys, run := loadScenario(t, name)
	st := Scan(context.Background(), sys, run, ScanOptions{EndpointID: "ep-1", Identity: "id-1", Refresh: refresh, Now: fixedNow})
	return st, run
}

func envFor(t *testing.T, name string) (Env, Adapter, *fakeRunner) {
	t.Helper()
	sys, run := loadScenario(t, name)
	det := Detect(context.Background(), sys, run)
	e := Env{Sys: sys, Run: run, Det: det, Now: fixedNow}
	a, err := NewAdapter(e)
	if err != nil {
		t.Fatalf("%s: %v (%+v)", name, err, det.Limitations)
	}
	return e, a, run
}

func noMisses(t *testing.T, r *fakeRunner) {
	t.Helper()
	if len(r.misses) > 0 {
		t.Errorf("commands with no fixture:\n  %s", strings.Join(r.misses, "\n  "))
	}
}

func findUpdate(us []Update, name string) *Update {
	for i := range us {
		if us[i].Name == name {
			return &us[i]
		}
	}
	return nil
}

func hasErr(es []ScanError, code string) bool {
	for _, e := range es {
		if e.Code == code {
			return true
		}
	}
	return false
}
