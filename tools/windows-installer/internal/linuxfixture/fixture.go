// Package linuxfixture is a machine made of recorded files and transcribed
// command output, for the action simulator (cmd/rem0te-action-sim
// linux-worker -pkg-fixture, 0.259, §261). It reads the same fixture
// directories as internal/linuxpkg's tests (testdata/<distro>/<scenario>,
// fixture.json; testdata/README.md says where each came from) so an
// end-to-end run drives the worker's real package code against them. It
// runs nothing: a command is answered from the fixture or refused.
//
// It is a port of linuxpkg's test harness (fixture_test.go), which a test
// file cannot export. The Linux worker never imports it.
package linuxfixture

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
	"github.com/agit8or1/rem0te/windows-installer/internal/pve"
)

type fixtureCmd struct {
	Argv []string `json:"argv"`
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
	// Containers (0.275): a Proxmox VE node's containers, by CTID, each a
	// scenario directory (relative to this one) of its own. `pct exec
	// <ctid> -- <tool> ...` is answered from that container's fixture.
	Containers map[string]string `json:"containers"`
}

// Sys is a linuxpkg.System over an in-memory tree.
type Sys struct {
	files  map[string][]byte
	dirs   map[string]bool
	tools  map[string]bool
	statfs map[string][3]int64
	inodes map[string][3]uint64
	env    map[string]string
	pid    int
}

func newSys() *Sys {
	return &Sys{files: map[string][]byte{}, dirs: map[string]bool{"/": true}, tools: map[string]bool{}, statfs: map[string][3]int64{}, inodes: map[string][3]uint64{}, env: map[string]string{}, pid: 4242}
}

func (m *Sys) addFile(p string, b []byte) {
	m.files[p] = b
	for d := path.Dir(p); ; d = path.Dir(d) {
		m.dirs[d] = true
		if d == "/" {
			break
		}
	}
}

func (m *Sys) addDir(p string) {
	for d := p; ; d = path.Dir(d) {
		m.dirs[d] = true
		if d == "/" {
			break
		}
	}
}

func (m *Sys) remove(p string) {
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

func (m *Sys) ReadFile(p string) ([]byte, error) {
	if b, ok := m.files[path.Clean(p)]; ok {
		return b, nil
	}
	return nil, fs.ErrNotExist
}

func (m *Sys) ReadDir(p string) ([]string, error) {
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
	out := make([]string, 0, len(set))
	for n := range set {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func (m *Sys) Stat(p string) (linuxpkg.FileInfo, error) {
	p = path.Clean(p)
	if m.tools[p] {
		return linuxpkg.FileInfo{Regular: true, Mode: 0o755, UID: 0}, nil
	}
	if _, ok := m.files[p]; ok {
		fi := linuxpkg.FileInfo{Regular: true, Mode: 0o644, UID: 0}
		if in, ok := m.inodes[p]; ok {
			fi.Dev = (in[0] << 8) | in[1]
			fi.Ino = in[2]
		}
		return fi, nil
	}
	if m.dirs[p] {
		return linuxpkg.FileInfo{Dir: true, Mode: fs.ModeDir | 0o755, UID: 0}, nil
	}
	return linuxpkg.FileInfo{}, fs.ErrNotExist
}

func (m *Sys) Lstat(p string) (linuxpkg.FileInfo, error) { return m.Stat(p) }

func (m *Sys) Statfs(p string) (linuxpkg.FSStat, error) {
	if v, ok := m.statfs[path.Clean(p)]; ok {
		return linuxpkg.FSStat{FreeBytes: v[0], FreeInodes: v[1], TotalInodes: v[2]}, nil
	}
	return linuxpkg.FSStat{}, errors.New("no statfs fixture")
}

func (m *Sys) Readlink(string) (string, error) { return "", fs.ErrNotExist }
func (m *Sys) Getenv(k string) string          { return m.env[k] }
func (m *Sys) Pid() int                        { return m.pid }

// Empty is a machine with nothing on it: no package manager, no files.
func Empty() *Sys { return newSys() }

// Runner answers allowlisted commands from the fixture, never runs one, and
// records every call (Ran) for the caller to report.
type Runner struct {
	mu    sync.Mutex
	cmds  map[string]*fixtureCmd
	dir   map[string]string
	calls map[string]int
	Ran   []linuxpkg.Cmd
	cts   map[string]*container
}

type container struct {
	sys *Sys
	run *Runner
}

// Container is a node fixture's container's machine, or nil.
func (f *Runner) Container(ctid string) linuxpkg.System {
	if c, ok := f.cts[ctid]; ok {
		return c.sys
	}
	return nil
}

func allowed(c linuxpkg.Cmd) error {
	ok := false
	for _, p := range linuxpkg.ToolPaths[c.Tool] {
		if p == c.Path {
			ok = true
		}
	}
	// 0.275: Proxmox VE's own tools, at internal/pve's allowlisted paths.
	if pve.ToolPaths[c.Tool] != "" && pve.ToolPaths[c.Tool] == c.Path {
		ok = true
	}
	if !ok {
		return fmt.Errorf("%s is not an allowlisted path for %s", c.Path, c.Tool)
	}
	for _, a := range c.Args {
		if a == "" || len(a) > 512 || strings.ContainsAny(a, "\x00\n\r") {
			return fmt.Errorf("argument %q", a)
		}
	}
	return nil
}

func (f *Runner) Run(_ context.Context, c linuxpkg.Cmd) linuxpkg.Result {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := allowed(c); err != nil {
		return linuxpkg.Result{Exit: -1, Err: err}
	}
	f.Ran = append(f.Ran, c)
	// 0.275: `pct exec <ctid> -- <path> <args>` is the container's own fixture's answer.
	if c.Tool == pve.ToolPct && len(c.Args) >= 4 && c.Args[0] == "exec" && c.Args[2] == "--" {
		ct, ok := f.cts[c.Args[1]]
		if !ok {
			return linuxpkg.Result{Exit: -1, Err: errors.New("no container fixture for " + c.Args[1])}
		}
		var tool linuxpkg.Tool
		for t, ps := range linuxpkg.ToolPaths {
			for _, p := range ps {
				if p == c.Args[3] {
					tool = t
				}
			}
		}
		inner := linuxpkg.Cmd{Tool: tool, Path: c.Args[3], Args: append([]string(nil), c.Args[4:]...), Install: c.Install, Timeout: c.Timeout}
		f.mu.Unlock()
		res := ct.run.Run(context.Background(), inner)
		f.mu.Lock()
		return res
	}
	k := strings.Join(c.Argv(), " ")
	fc, ok := f.cmds[k]
	if !ok {
		return linuxpkg.Result{Exit: -1, Err: errors.New("no fixture for " + k)}
	}
	n := f.calls[k]
	f.calls[k] = n + 1
	read := func(name string) []byte {
		if name == "" {
			return nil
		}
		b, err := os.ReadFile(filepath.Join(f.dir[k], name))
		if err != nil {
			return nil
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
	return linuxpkg.Result{Stdout: read(out), Stderr: read(fc.Err), Exit: fc.Exit}
}

// Load reads a scenario directory (and its bases) into a machine and a runner.
func Load(dir string) (*Sys, *Runner, error) {
	sys := newSys()
	run := &Runner{cmds: map[string]*fixtureCmd{}, dir: map[string]string{}, calls: map[string]int{}, cts: map[string]*container{}}
	var load func(dir string, depth int) error
	load = func(dir string, depth int) error {
		if depth > 8 {
			return errors.New("fixture bases nest too deep")
		}
		b, err := os.ReadFile(filepath.Join(dir, "fixture.json"))
		if err != nil {
			return err
		}
		var fx fixtureFile
		if err := json.Unmarshal(b, &fx); err != nil {
			return fmt.Errorf("%s/fixture.json: %w", dir, err)
		}
		if fx.Base != "" {
			if err := load(filepath.Join(dir, fx.Base), depth+1); err != nil {
				return err
			}
		}
		for _, r := range fx.Remove {
			sys.remove(r)
		}
		root := filepath.Join(dir, "root")
		werr := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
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
				return err
			}
			if strings.HasSuffix(rel, "/environ") {
				c = []byte(strings.ReplaceAll(string(c), `\0`, "\x00"))
			}
			sys.addFile(rel, c)
			return nil
		})
		if werr != nil {
			return werr
		}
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
		for id, sub := range fx.Containers {
			if !pve.ValidVMID(id) {
				return fmt.Errorf("%s/fixture.json: container %q is not a CTID", dir, id)
			}
			cs, cr, err := Load(filepath.Join(dir, sub))
			if err != nil {
				return fmt.Errorf("container %s: %w", id, err)
			}
			run.cts[id] = &container{sys: cs, run: cr}
		}
		for i := range fx.Commands {
			c := fx.Commands[i]
			k := strings.Join(c.Argv, " ")
			run.cmds[k] = &c
			run.dir[k] = dir
		}
		return nil
	}
	if err := load(dir, 0); err != nil {
		return nil, nil, err
	}
	return sys, run, nil
}
