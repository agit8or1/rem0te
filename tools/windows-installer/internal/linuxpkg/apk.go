package linuxpkg

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// apkAdapter is APK (Alpine). Alpine's repositories publish no security
// metadata a client can read, so every update's security is unknown (nil),
// and the scan says so; apk cannot install a chosen version without pinning
// it in /etc/apk/world, so versionSelect is false and the manifest binding
// rests on the re-simulation.
type apkAdapter struct{ e Env }

func (a *apkAdapter) Kind() PMKind { return PMApk }

func (a *apkAdapter) Caps() Caps {
	return Caps{Security: "none", Severity: false, CVEs: false, DownloadOnly: false, VersionSelect: false, Simulate: true, Holds: true}
}

func (a *apkAdapter) Compare(x, y string) int { return CompareAPK(x, y) }

var apkErrRE = regexp.MustCompile(`^(ERROR|WARNING): `)

func (a *apkAdapter) Refresh(ctx context.Context) RefreshInfo {
	at := a.e.now().Format("2006-01-02T15:04:05Z")
	ri := RefreshInfo{At: &at, Errors: []string{}}
	res, err := a.e.run(ctx, ToolApk, "update")
	if err != nil {
		ri.Errors = append(ri.Errors, err.Error())
		ri.OK = ptr(false)
		return ri
	}
	for _, l := range lines(append(append([]byte{}, res.Stdout...), res.Stderr...)) {
		if apkErrRE.MatchString(strings.TrimSpace(l)) {
			ri.Errors = append(ri.Errors, strings.TrimSpace(l))
		}
	}
	if res.Err != nil {
		ri.Errors = append(ri.Errors, res.Err.Error())
	}
	if res.Exit != 0 && len(ri.Errors) == 0 {
		ri.Errors = append(ri.Errors, "apk update exited "+strconv.Itoa(res.Exit))
	}
	ri.Errors = capLines(ri.Errors, 20)
	ri.OK = ptr(res.Err == nil && res.Exit == 0 && len(ri.Errors) == 0)
	return ri
}

// splitAPKPkgver splits name-version (busybox-1.37.0-r20): the first '-'
// followed by a digit whose remainder is a valid apk version.
func splitAPKPkgver(s string) (name, ver string, ok bool) {
	for i := 0; i+1 < len(s); i++ {
		if s[i] == '-' && isDigit(s[i+1]) && ValidAPKVersion(s[i+1:]) {
			return s[:i], s[i+1:], i > 0
		}
	}
	return "", "", false
}

var apkListRE = regexp.MustCompile(`^(\S+) (\S+) \{([^}]*)\} \(([^)]*)\) \[upgradable from: (\S+)\]$`)

// apkPolicy reads apk policy: per package, per version, its repositories.
func parseAPKPolicy(out []byte) map[string]map[string][]string {
	res := map[string]map[string][]string{}
	var pkg, ver string
	for _, l := range strings.Split(string(out), "\n") {
		l = strings.TrimRight(l, "\r")
		switch {
		case strings.HasSuffix(l, " policy:") && !strings.HasPrefix(l, " "):
			pkg = strings.TrimSuffix(l, " policy:")
			res[pkg] = map[string][]string{}
			ver = ""
		case pkg != "" && strings.HasPrefix(l, "  ") && !strings.HasPrefix(l, "   ") && strings.HasSuffix(l, ":"):
			ver = strings.TrimSuffix(strings.TrimSpace(l), ":")
		case pkg != "" && ver != "" && strings.HasPrefix(l, "    "):
			f := strings.Fields(l)
			if len(f) > 0 {
				res[pkg][ver] = append(res[pkg][ver], f[len(f)-1])
			}
		}
	}
	return res
}

func (a *apkAdapter) Upgradable(ctx context.Context) ([]Update, []ScanError) {
	errs := []ScanError{{ErrSecurityUnknown, "Alpine's repositories publish no security metadata: every update's security is unknown (null), never clean"}}
	res, err := a.e.run(ctx, ToolApk, "--no-network", "list", "--upgradable")
	if err != nil {
		return nil, []ScanError{{ErrToolMissing, err.Error()}}
	}
	if res.Err != nil || res.Exit != 0 {
		return nil, append(errs, ScanError{ErrListFailed, "apk list --upgradable: " + errFromResult("apk", res).Error()})
	}
	holds, herr := a.Holds(ctx)
	held := map[string]bool{}
	for _, h := range holds {
		held[h.Name] = true
	}
	var ups []Update
	for _, l := range lines(res.Stdout) {
		m := apkListRE.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		name, cand, ok := splitAPKPkgver(m[1])
		if !ok {
			continue
		}
		u := Update{Name: name, Arch: m[2], Candidate: cand, Held: held[name]}
		if n2, inst, ok := splitAPKPkgver(m[5]); ok && n2 == name {
			u.Installed = ptr(inst)
		}
		a.e.classify(&u)
		u.Essential = apkEssential[name]
		ups = append(ups, u)
	}
	if len(ups) > 0 {
		names := make([]string, 0, len(ups))
		for _, u := range ups {
			if ValidPackageName(u.Name) {
				names = append(names, u.Name)
			}
		}
		if pr, err := a.e.run(ctx, ToolApk, append([]string{"--no-network", "policy"}, names...)...); err == nil && pr.Err == nil && pr.Exit == 0 {
			pol := parseAPKPolicy(pr.Stdout)
			for i := range ups {
				for _, r := range pol[ups[i].Name][ups[i].Candidate] {
					if strings.Contains(r, "://") || strings.HasPrefix(r, "/") && !strings.Contains(r, "lib/apk/db") {
						ups[i].Repo = r
						break
					}
				}
			}
		}
	}
	if herr != nil {
		errs = append(errs, *herr)
	}
	sort.Slice(ups, func(i, j int) bool { return ups[i].Name < ups[j].Name })
	return ups, errs
}

// apkEssential is Alpine's base: what alpine-base and the image cannot be
// without.
var apkEssential = map[string]bool{"alpine-base": true, "alpine-baselayout": true, "alpine-baselayout-data": true, "alpine-keys": true, "apk-tools": true, "busybox": true, "musl": true, "libc-utils": true}

var apkConstraintRE = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9+._:-]*)(@[A-Za-z0-9_-]+)?([<>=~].*)?$`)

// Holds reads /etc/apk/world: an entry with a version constraint (=, <, >,
// ~) or pinned to a tagged repository (@tag) is held there.
func (a *apkAdapter) Holds(ctx context.Context) ([]Hold, *ScanError) {
	t, ok := readText(a.e.Sys, "/etc/apk/world")
	if !ok {
		return nil, &ScanError{ErrHoldsUnknown, "/etc/apk/world could not be read; holds unknown"}
	}
	out := []Hold{}
	for _, w := range strings.Fields(t) {
		if strings.HasPrefix(w, "!") {
			continue
		}
		m := apkConstraintRE.FindStringSubmatch(w)
		if m == nil || (m[2] == "" && m[3] == "") {
			continue
		}
		if ValidPackageName(m[1]) {
			out = append(out, Hold{Name: m[1], Kind: HoldApkPin})
		}
	}
	return dedupeHolds(out), nil
}

var apkSimRE = regexp.MustCompile(`^\(\s*\d+/\d+\)\s+(\S+)\s+(\S+)\s+\(([^)]*)\)`)

func (a *apkAdapter) Simulate(ctx context.Context, req SimRequest) (Simulation, error) {
	args := []string{"upgrade", "--simulate"}
	for _, p := range req.Packages {
		if p.Version() != "" {
			return Simulation{}, &SimError{Code: ErrNotSupportedByPM, Message: "apk cannot select a version without pinning it in /etc/apk/world; name packages without versions"}
		}
		args = append(args, p.Name())
	}
	c, err := newCmd(a.e.Sys, ToolApk, args...)
	if err != nil {
		return Simulation{}, &SimError{Code: ErrToolMissing, Message: err.Error()}
	}
	res := a.e.Run.Run(ctx, c)
	sim := Simulation{Argv: c.Argv(), Removals: []string{}}
	if res.Err != nil || res.Exit != 0 {
		return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult("apk upgrade --simulate", res).Error()}
	}
	var unexpected []string
	for _, l := range lines(res.Stdout) {
		m := apkSimRE.FindStringSubmatch(strings.TrimSpace(l))
		if m == nil {
			continue
		}
		verb, name, vers := m[1], m[2], m[3]
		switch verb {
		case "Upgrading":
			p := strings.SplitN(vers, " -> ", 2)
			if len(p) != 2 {
				unexpected = append(unexpected, "upgrade "+name+" ("+vers+")")
				continue
			}
			sim.Ops = append(sim.Ops, SimOp{Op: "upgrade", Name: name, From: ptr(p[0]), To: p[1]})
		case "Installing":
			sim.Ops = append(sim.Ops, SimOp{Op: "install", Name: name, To: vers})
		case "Purging", "Removing", "Deleting":
			sim.Removals = append(sim.Removals, name)
		default:
			unexpected = append(unexpected, strings.ToLower(verb)+" "+name)
		}
	}
	a.opRepos(ctx, sim.Ops)
	return checkSim(sim, unexpected)
}

// opRepos fills each operation's repository from apk policy, so the
// manifest records where every version comes from.
func (a *apkAdapter) opRepos(ctx context.Context, ops []SimOp) {
	var names []string
	for _, o := range ops {
		if ValidPackageName(o.Name) {
			names = append(names, o.Name)
		}
	}
	if len(names) == 0 {
		return
	}
	pr, err := a.e.run(ctx, ToolApk, append([]string{"--no-network", "policy"}, names...)...)
	if err != nil || pr.Err != nil || pr.Exit != 0 {
		return
	}
	pol := parseAPKPolicy(pr.Stdout)
	for i := range ops {
		for _, r := range pol[ops[i].Name][ops[i].To] {
			if strings.Contains(r, "://") {
				ops[i].Repo = r
				break
			}
		}
	}
}

// InstallArgv: apk upgrade of the named packages. apk installs the
// candidate, so the worker must re-simulate immediately before and compare
// the versions with the manifest.
func (a *apkAdapter) InstallArgv(ops []TxnOp) (Cmd, error) {
	up, err := upgradeOps(ops)
	if err != nil {
		return Cmd{}, err
	}
	args := []string{"upgrade"}
	for _, o := range up {
		p, err := NewPkgSpec(o.Name, o.To, "")
		if err != nil {
			return Cmd{}, err
		}
		args = append(args, p.Name())
	}
	c, err := buildCmd(ToolApk, ToolPaths[ToolApk][0], args)
	c.Install = true
	return c, err
}

func (a *apkAdapter) DownloadArgv(ops []TxnOp) (Cmd, error) {
	return Cmd{}, &SimError{Code: ErrNotSupportedByPM, Message: "apk has no download-only install that a later upgrade uses"}
}

func (a *apkAdapter) Reboot(ctx context.Context) RebootInfo { return a.e.kernelReboot() }

func (a *apkAdapter) RestartServices(ctx context.Context) ([]string, *ScanError) {
	return nil, &ScanError{ErrRestartUnknown, "Alpine has no tool that lists services needing a restart; unknown"}
}

func (a *apkAdapter) LockFiles() []LockFile {
	return []LockFile{{Path: "/lib/apk/db/lock"}}
}

// DBHealthy: apk has no read-only database check; unknown.
func (a *apkAdapter) DBHealthy(ctx context.Context) *bool { return nil }

// Repos reads /etc/apk/repositories. apk verifies every index and package
// signature against /etc/apk/keys unless told --allow-untrusted, which the
// library never passes.
func (a *apkAdapter) Repos(ctx context.Context) []TxnRepo {
	t, ok := readText(a.e.Sys, "/etc/apk/repositories")
	if !ok {
		return nil
	}
	var out []TxnRepo
	for _, l := range strings.Split(t, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Fields(l)
		out = append(out, TxnRepo{ID: f[len(f)-1], Origin: f[len(f)-1], Signed: true})
	}
	return out
}
