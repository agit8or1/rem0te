//go:build linuxpkg_real && linux

package linuxpkg

// The real-distro tests (0.257, §259, .github/workflows/linux-packages.yml).
// They run the real package manager as root inside a throwaway container of
// an official image: refresh, list, holds, simulate, and an install of a
// deliberately downgraded package through the library's own install argv,
// verified afterwards against the package database, never by the exit
// code. They refuse to run anywhere else: LINUXPKG_REAL_CONTAINER=1 and a
// container marker are both required, so they cannot touch a real machine.
//
// LINUXPKG_RECORD_DIR records every command the library ran (argv, exit,
// stdout, stderr) for turning into fixtures; LINUXPKG_RESULT is where the
// gate result for scripts/check-result.mjs is written.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingRunner struct {
	inner Runner
	dir   string
	mu    sync.Mutex
	n     int
}

func (r *recordingRunner) Run(ctx context.Context, c Cmd) Result {
	res := r.inner.Run(ctx, c)
	if r.dir == "" {
		return res
	}
	r.mu.Lock()
	r.n++
	n := r.n
	r.mu.Unlock()
	rec := map[string]any{"argv": c.Argv(), "exit": res.Exit, "stdout": string(res.Stdout), "stderr": string(res.Stderr)}
	if res.Err != nil {
		rec["error"] = res.Err.Error()
	}
	b, _ := json.MarshalIndent(rec, "", " ")
	_ = os.WriteFile(filepath.Join(r.dir, fmt.Sprintf("%03d-%s.json", n, c.Tool)), b, 0o644)
	return res
}

func inThrowawayContainer() bool {
	if os.Getenv("LINUXPKG_REAL_CONTAINER") != "1" || os.Getuid() != 0 {
		return false
	}
	for _, p := range []string{"/.dockerenv", "/run/.containerenv"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// setup runs a fixed argv for the test's own preparation (never a shell).
func setup(t *testing.T, argv ...string) (string, int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = CommandEnv(Host(), true)
	out, err := cmd.CombinedOutput()
	code := 0
	if err != nil {
		code = -1
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
	}
	t.Logf("setup: %s -> %d", strings.Join(argv, " "), code)
	return string(out), code
}

type gateResult struct {
	State  string `json:"state"`
	Detail string `json:"detail"`
}

func writeGate(t *testing.T, g gateResult) {
	if p := os.Getenv("LINUXPKG_RESULT"); p != "" {
		if err := writeGateFile(p, g); err != nil {
			t.Errorf("writing the result: %v", err)
		}
	}
}

func writeGateFile(p string, g gateResult) error {
	b, _ := json.Marshal(g)
	return os.WriteFile(p, b, 0o644)
}

func TestRealPackageManager(t *testing.T) {
	if !inThrowawayContainer() {
		t.Fatal("refusing to run: these tests change packages and run only as root in a throwaway container (LINUXPKG_REAL_CONTAINER=1 and /.dockerenv)")
	}
	ctx := context.Background()
	sys := Host()
	rec := &recordingRunner{inner: ExecRunner{Sys: sys}, dir: os.Getenv("LINUXPKG_RECORD_DIR")}
	if rec.dir != "" {
		_ = os.MkdirAll(rec.dir, 0o755)
	}
	det := Detect(ctx, sys, rec)
	t.Logf("detected: %+v", det)
	if !det.Supported() {
		t.Fatalf("an image the programme names was not supported: %+v", det.Limitations)
	}
	env := Env{Sys: sys, Run: rec, Det: det}
	a, err := NewAdapter(env)
	if err != nil {
		t.Fatal(err)
	}
	ri := a.Refresh(ctx)
	if ri.OK == nil || !*ri.OK {
		t.Fatalf("refresh: %+v", ri)
	}
	st := Scan(ctx, sys, rec, ScanOptions{EndpointID: "ci", Identity: "ci"})
	js, _ := json.MarshalIndent(st, "", " ")
	t.Logf("scan statement:\n%s", js)
	if st.Schema != ScanSchema || st.PM.Kind != det.PM || st.Health.PMLock != LockFree {
		t.Fatalf("scan: %s", js)
	}
	for _, u := range st.Updates {
		if !ValidPackageName(u.Name) || !ValidVersion(u.Candidate) {
			t.Errorf("an update outside the token rules: %+v", u)
		}
		if det.PM == PMApk && u.Security != nil {
			t.Errorf("apk has no security metadata; %s must be unknown", u.Name)
		}
	}
	if st.Virt.Container == nil || !*st.Virt.Container {
		t.Errorf("a container was not detected as one: %+v", st.Virt)
	}

	pkg, oldV, newV, reason := prepareDowngrade(t, det.PM)
	if pkg == "" {
		writeGate(t, gateResult{State: "WARNING", Detail: fmt.Sprintf("%s %s: refresh, scan and simulation passed; the install round-trip was NOT RUN: %s", det.OS.ID, det.OS.VersionID, reason)})
		t.Skipf("install round-trip NOT RUN: %s", reason)
	}
	ups, errs := a.Upgradable(ctx)
	t.Logf("errors: %+v", errs)
	u := findUpdate(ups, pkg)
	if u == nil || u.Installed == nil || a.Compare(*u.Installed, oldV) != 0 || a.Compare(u.Candidate, newV) < 0 {
		t.Fatalf("%s %s -> %s is not listed as upgradable: %+v", pkg, oldV, newV, u)
	}
	version := u.Candidate
	if det.PM == PMApk {
		version = ""
	}
	spec, err := NewPkgSpec(pkg, version, "")
	if err != nil {
		t.Fatal(err)
	}
	sim, err := a.Simulate(ctx, SimRequest{Packages: []PkgSpec{spec}})
	if err != nil {
		t.Fatalf("simulate: %v", err)
	}
	meta := ManifestMeta{EndpointID: "ci", Identity: "ci", PM: det.PM, OS: det.OS, Arch: det.Arch, SimulatedAt: time.Now().UTC().Format(time.RFC3339)}
	m, err := NewManifest(meta, sim, a.Repos(ctx))
	if err != nil {
		t.Fatal(err)
	}
	mj, _ := json.MarshalIndent(m, "", " ")
	t.Logf("manifest:\n%s", mj)
	found := false
	for _, o := range m.Ops {
		if o.Name == pkg && o.To == u.Candidate {
			found = true
		}
	}
	if !found {
		t.Fatalf("the simulation does not upgrade %s to %s", pkg, u.Candidate)
	}
	sim2, err := a.Simulate(ctx, SimRequest{Packages: []PkgSpec{spec}})
	if err != nil {
		t.Fatal(err)
	}
	meta.SimulatedAt = time.Now().UTC().Format(time.RFC3339)
	m2, _ := NewManifest(meta, sim2, a.Repos(ctx))
	if ok, d := SameTransaction(m, m2); !ok {
		t.Fatalf("two simulations a moment apart differ: %v", d)
	}
	c, err := a.InstallArgv(m.Ops)
	if err != nil {
		t.Fatal(err)
	}
	c.Path, err = ResolveTool(sys, c.Tool)
	if err != nil {
		t.Fatal(err)
	}
	res := rec.Run(ctx, c)
	t.Logf("install %v -> exit %d\n%s\n%s", c.Argv(), res.Exit, res.Stdout, res.Stderr)
	got := installedVersion(t, det.PM, pkg)
	if got == "" || a.Compare(got, u.Candidate) != 0 {
		t.Fatalf("the package database says %s is %q after the install, not %s (exit code %d is not evidence)", pkg, got, u.Candidate, res.Exit)
	}
	writeGate(t, gateResult{State: "PASS", Detail: fmt.Sprintf("%s %s: refresh, scan, simulation, and %s %s -> %s installed and read back from the package database", det.OS.ID, det.OS.VersionID, pkg, oldV, got)})
}

// candidates are small packages likely to have an older version in the
// image's own repositories (a point release next to its updates).
var candidates = map[PMKind][]string{
	PMApt:    {"tzdata", "distro-info-data", "ca-certificates", "libexpat1", "curl", "openssl", "gzip", "less"},
	PMDnf4:   {"tzdata", "ca-certificates", "less", "which", "gzip", "curl", "tar", "openssl"},
	PMDnf5:   {"tzdata", "ca-certificates", "less", "which", "gzip", "curl", "tar", "openssl"},
	PMZypper: {"timezone", "ca-certificates", "less", "which", "gzip", "curl", "tar"},
	PMApk:    {"tzdata", "ca-certificates-bundle", "less", "gzip", "curl", "zlib"},
}

// prepareDowngrade installs an older version of a candidate and returns it,
// or says why none could be.
func prepareDowngrade(t *testing.T, pm PMKind) (pkg, oldV, newV, reason string) {
	for _, p := range candidates[pm] {
		vs := availableVersions(t, pm, p)
		if len(vs) < 2 {
			continue
		}
		cmp := CompareDpkg
		switch pm {
		case PMDnf4, PMDnf5, PMZypper:
			cmp = CompareRPM
		case PMApk:
			cmp = CompareAPK
		}
		sort.Slice(vs, func(i, j int) bool { return cmp(vs[i].v, vs[j].v) < 0 })
		old, newest := vs[0], vs[len(vs)-1]
		if cmp(old.v, newest.v) >= 0 {
			continue
		}
		if !installOld(t, pm, p, old) {
			continue
		}
		if got := installedVersion(t, pm, p); got == "" || cmp(got, old.v) != 0 {
			t.Logf("%s: the older version did not install (%q)", p, got)
			continue
		}
		return p, old.v, newest.v, ""
	}
	return "", "", "", "no candidate package had an older version installable from this image's repositories"
}

type avail struct{ v, repo string }

func availableVersions(t *testing.T, pm PMKind, p string) []avail {
	var out []avail
	switch pm {
	case PMApt:
		o, code := setup(t, "/usr/bin/apt-cache", "madison", p)
		if code != 0 {
			return nil
		}
		for _, l := range strings.Split(o, "\n") {
			f := strings.Split(l, "|")
			if len(f) >= 3 && strings.TrimSpace(f[0]) == p {
				out = append(out, avail{v: strings.TrimSpace(f[1])})
			}
		}
	case PMDnf4, PMDnf5:
		tool := "/usr/bin/dnf"
		if pm == PMDnf5 {
			tool = "/usr/bin/dnf5"
		}
		o, code := setup(t, tool, "-q", "repoquery", "--showduplicates", "--available", "--queryformat=%{evr}\n", p)
		if code != 0 {
			return nil
		}
		seen := map[string]bool{}
		for _, l := range strings.Split(o, "\n") {
			l = strings.TrimSpace(l)
			if l != "" && ValidVersion(l) && !seen[l] {
				seen[l] = true
				out = append(out, avail{v: l})
			}
		}
	case PMZypper:
		o, code := setup(t, "/usr/bin/zypper", "--non-interactive", "search", "-s", "--match-exact", "-t", "package", p)
		if code != 0 {
			return nil
		}
		for _, l := range strings.Split(o, "\n") {
			f := strings.Split(l, "|")
			if len(f) >= 6 && strings.TrimSpace(f[1]) == p && ValidVersion(strings.TrimSpace(f[3])) {
				out = append(out, avail{v: strings.TrimSpace(f[3])})
			}
		}
	case PMApk:
		// Alpine keeps one version per branch: the previous branch's main
		// repository is the older version.
		prev := previousAlpineRepo(t)
		if prev == "" {
			return nil
		}
		o, code := setup(t, "/sbin/apk", "--repository", prev, "search", "-x", "-a", p)
		if code != 0 {
			return nil
		}
		for _, l := range strings.Split(o, "\n") {
			if n, v, ok := splitAPKPkgver(strings.TrimSpace(l)); ok && n == p {
				out = append(out, avail{v: v, repo: prev})
			}
		}
	}
	return out
}

func previousAlpineRepo(t *testing.T) string {
	b, err := os.ReadFile("/etc/apk/repositories")
	if err != nil {
		return ""
	}
	re := regexp.MustCompile(`^(https?://\S+/v)(\d+)\.(\d+)(/main)\s*$`)
	for _, l := range strings.Split(string(b), "\n") {
		m := re.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		var maj, min int
		fmt.Sscanf(m[2]+" "+m[3], "%d %d", &maj, &min)
		if min == 0 {
			return ""
		}
		return fmt.Sprintf("%s%d.%d%s", m[1], maj, min-1, m[4])
	}
	return ""
}

func installOld(t *testing.T, pm PMKind, p string, old avail) bool {
	var code int
	switch pm {
	case PMApt:
		_, code = setup(t, "/usr/bin/apt-get", "install", "-y", "-q", "--allow-downgrades", "--no-install-recommends", p+"="+old.v)
	case PMDnf4, PMDnf5:
		tool := "/usr/bin/dnf"
		if pm == PMDnf5 {
			tool = "/usr/bin/dnf5"
		}
		if installedVersion(t, pm, p) != "" {
			_, code = setup(t, tool, "-y", "downgrade", p+"-"+old.v)
		} else {
			_, code = setup(t, tool, "-y", "install", p+"-"+old.v)
		}
	case PMZypper:
		_, code = setup(t, "/usr/bin/zypper", "--non-interactive", "install", "--oldpackage", "--no-recommends", p+"="+old.v)
	case PMApk:
		// Install the older build from the previous branch, then make the
		// world entry unversioned again, so nothing stays pinned.
		_, code = setup(t, "/sbin/apk", "add", "--repository", old.repo, p+"="+old.v)
		if code == 0 {
			_, code = setup(t, "/sbin/apk", "add", p)
		}
	}
	return code == 0
}

// installedVersion reads the package database, never a command's exit code.
func installedVersion(t *testing.T, pm PMKind, p string) string {
	switch pm {
	case PMApt:
		o, code := setup(t, "/usr/bin/dpkg-query", "-W", "--showformat=${db:Status-Abbrev}|${Version}", p)
		if code == 0 && strings.HasPrefix(o, "ii") {
			return strings.TrimSpace(o[strings.IndexByte(o, '|')+1:])
		}
	case PMDnf4, PMDnf5, PMZypper:
		o, code := setup(t, "/usr/bin/rpm", "-q", "--qf", "%{EPOCHNUM}:%{VERSION}-%{RELEASE}\n", p)
		if code == 0 {
			ls := strings.Fields(o)
			if len(ls) > 0 {
				v := ls[len(ls)-1]
				return strings.TrimPrefix(v, "0:")
			}
		}
	case PMApk:
		o, code := setup(t, "/sbin/apk", "list", "--installed", p)
		if code == 0 {
			for _, l := range strings.Split(o, "\n") {
				f := strings.Fields(l)
				if len(f) == 0 {
					continue
				}
				if n, v, ok := splitAPKPkgver(f[0]); ok && n == p {
					return v
				}
			}
		}
	}
	return ""
}
