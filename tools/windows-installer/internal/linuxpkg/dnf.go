package linuxpkg

import (
	"context"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// dnfAdapter is DNF 4 (RHEL 8/9 and rebuilds) and DNF 5 (Fedora 41 and
// later). They share the rpm database and most of their command line; the
// differences are the binary, the advisory command and the query tags.
type dnfAdapter struct {
	e    Env
	five bool
}

func (d *dnfAdapter) Kind() PMKind {
	if d.five {
		return PMDnf5
	}
	return PMDnf4
}

func (d *dnfAdapter) tool() Tool {
	if d.five {
		return ToolDnf5
	}
	return ToolDnf
}

func (d *dnfAdapter) Caps() Caps {
	// Full where the repository publishes updateinfo; an update from one
	// that does not is unknown (nil), never "not security".
	return Caps{Security: "full", Severity: true, CVEs: true, DownloadOnly: true, VersionSelect: true, Simulate: true, Holds: true}
}

func (d *dnfAdapter) Compare(a, b string) int { return CompareRPM(a, b) }

func (d *dnfAdapter) cacheDir() string {
	if d.five {
		return "/var/cache/libdnf5"
	}
	return "/var/cache/dnf"
}

var dnfErrRE = regexp.MustCompile(`(?i)(^error|failed to download|curl error|cannot download|status code: [45]\d\d|cannot find a valid baseurl|no more mirrors to try)`)

// Refresh: makecache with skip_if_unavailable off for this run, so a
// repository that cannot be read is an error and not a silent skip
// (Fedora's own default is on).
func (d *dnfAdapter) Refresh(ctx context.Context) RefreshInfo {
	at := d.e.now().Format("2006-01-02T15:04:05Z")
	ri := RefreshInfo{At: &at, Errors: []string{}}
	opt := "--setopt=skip_if_unavailable=False"
	if d.five {
		opt = "--setopt=skip_if_unavailable=false"
	}
	res, err := d.e.run(ctx, d.tool(), opt, "--refresh", "makecache")
	if err != nil {
		ri.Errors = append(ri.Errors, err.Error())
		ri.OK = ptr(false)
		return ri
	}
	for _, l := range lines(append(append([]byte{}, res.Stdout...), res.Stderr...)) {
		if dnfErrRE.MatchString(strings.TrimSpace(l)) {
			ri.Errors = append(ri.Errors, strings.TrimSpace(l))
		}
	}
	if res.Err != nil {
		ri.Errors = append(ri.Errors, res.Err.Error())
	}
	if res.Exit != 0 && len(ri.Errors) == 0 {
		ri.Errors = append(ri.Errors, "makecache exited "+strconv.Itoa(res.Exit))
	}
	ri.Errors = capLines(ri.Errors, 20)
	ri.OK = ptr(res.Err == nil && res.Exit == 0 && len(ri.Errors) == 0)
	return ri
}

func (d *dnfAdapter) queryFormat() string {
	if d.five {
		return `--queryformat=%{name}|%{arch}|%{epoch}|%{version}|%{release}|%{repoid}|%{download_size}\n`
	}
	return `--qf=%{name}|%{arch}|%{epoch}|%{version}|%{release}|%{repoid}|%{downloadsize}\n`
}

type dnfAdv struct {
	ID       string
	Severity *string
	EVR      string
	CVE      bool
}

// parseDnfAdvisories reads `dnf updateinfo list` (DNF 4: id, type/severity,
// NEVRA) and `dnf5 advisory list` (DNF 5: id, type, severity, NEVRA,
// issued) into advisories per name.arch.
func parseDnfAdvisories(out []byte) map[string][]dnfAdv {
	res := map[string][]dnfAdv{}
	for _, l := range lines(out) {
		f := strings.Fields(l)
		if len(f) < 3 || f[0] == "Name" {
			continue
		}
		var id, sev, nevra string
		switch {
		case strings.HasSuffix(f[1], "Sec.") && len(f) >= 3:
			id, nevra = f[0], f[2]
			if i := strings.IndexByte(f[1], '/'); i > 0 {
				sev = f[1][:i]
			}
		case f[1] == "security" && len(f) >= 4:
			id, sev, nevra = f[0], f[2], f[3]
		default:
			continue
		}
		name, evr, arch, ok := splitNEVRA(nevra)
		if !ok {
			continue
		}
		res[name+"."+arch] = append(res[name+"."+arch], dnfAdv{ID: id, Severity: normSeverity(sev), EVR: evr, CVE: cveRE.MatchString(id)})
	}
	return res
}

var sevRank = map[string]int{"none": 1, "low": 2, "moderate": 3, "important": 4, "critical": 5}

func (d *dnfAdapter) advisories(ctx context.Context) (map[string][]dnfAdv, bool) {
	var base []string
	if d.five {
		base = []string{"-q", "--cacheonly", "advisory", "list", "--security"}
	} else {
		base = []string{"-q", "--cacheonly", "updateinfo", "list", "--security"}
	}
	r1, err := d.e.run(ctx, d.tool(), base...)
	if err != nil || r1.Err != nil || r1.Exit != 0 {
		return nil, false
	}
	adv := parseDnfAdvisories(r1.Stdout)
	r2, err := d.e.run(ctx, d.tool(), append(append([]string{}, base...), "--with-cve")...)
	if err == nil && r2.Err == nil && r2.Exit == 0 {
		for k, v := range parseDnfAdvisories(r2.Stdout) {
			adv[k] = append(adv[k], v...)
		}
	}
	return adv, true
}

func (d *dnfAdapter) Upgradable(ctx context.Context) ([]Update, []ScanError) {
	var errs []ScanError
	res, err := d.e.run(ctx, d.tool(), "-q", "--cacheonly", "repoquery", "--upgrades", "--latest-limit=1", d.queryFormat())
	if err != nil {
		return nil, []ScanError{{ErrToolMissing, err.Error()}}
	}
	if res.Err != nil || res.Exit != 0 {
		return nil, []ScanError{{ErrListFailed, "repoquery --upgrades (refresh the repositories first): " + errFromResult(string(d.tool()), res).Error()}}
	}
	inst, ierr := rpmInstalled(ctx, d.e)
	if ierr != nil {
		errs = append(errs, ScanError{ErrCommandFailed, "rpm -qa: installed versions unknown: " + ierr.Error()})
	}
	adv, advOK := d.advisories(ctx)
	if !advOK {
		errs = append(errs, ScanError{ErrSecurityUnknown, "the security advisory list could not be read; every update's security is unknown"})
	}
	protected := d.protectedNames()
	holds, herr := d.Holds(ctx)
	held := map[string]bool{}
	for _, h := range holds {
		held[h.Name] = true
	}
	noInfo := map[string]bool{}
	var ups []Update
	for _, l := range lines(res.Stdout) {
		f := strings.Split(strings.TrimSpace(l), "|")
		if len(f) != 7 {
			continue
		}
		e := EVR{Epoch: f[2], Version: f[3], Release: f[4]}
		u := Update{Name: f[0], Arch: f[1], Candidate: e.String(), Repo: f[5], Origin: ptr(f[5]), Held: held[f[0]]}
		if n, ok := atoi64(f[6]); ok && n > 0 {
			u.SizeBytes = ptr(n)
		}
		if p, ok := inst[f[0]+"."+f[1]]; ok {
			u.Installed = ptr(p.EVR.String())
		}
		u.Protected = protected[u.Name]
		if advOK {
			if has := d.e.cacheHas(d.cacheDir(), u.Repo, "updateinfo"); has != nil && *has {
				u.Security = ptr(false)
				best := 0
				for _, a := range adv[u.Name+"."+u.Arch] {
					if CompareRPM(a.EVR, u.Candidate) > 0 || (u.Installed != nil && CompareRPM(a.EVR, *u.Installed) <= 0) {
						continue
					}
					u.Security = ptr(true)
					if a.CVE {
						u.CVEs = appendUnique(u.CVEs, a.ID)
					} else {
						u.Advisories = appendAdv(u.Advisories, a.ID)
					}
					if a.Severity != nil && sevRank[*a.Severity] > best {
						best = sevRank[*a.Severity]
						u.Severity = a.Severity
					}
				}
			} else {
				noInfo[u.Repo] = true
			}
		}
		d.e.classify(&u)
		u.Protected = u.Protected || protected[u.Name]
		ups = append(ups, u)
	}
	if len(noInfo) > 0 {
		var rs []string
		for r := range noInfo {
			rs = append(rs, r)
		}
		sort.Strings(rs)
		errs = append(errs, ScanError{ErrSecurityUnknown, "no updateinfo cached for " + strings.Join(rs, ", ") + ": security of their updates is unknown"})
	}
	if herr != nil {
		errs = append(errs, *herr)
	}
	sort.Slice(ups, func(i, j int) bool {
		if ups[i].Name != ups[j].Name {
			return ups[i].Name < ups[j].Name
		}
		return ups[i].Arch < ups[j].Arch
	})
	return ups, errs
}

func appendUnique(s []string, v string) []string {
	for _, x := range s {
		if x == v {
			return s
		}
	}
	return append(s, v)
}

func appendAdv(s []Advisory, id string) []Advisory {
	for _, x := range s {
		if x.ID == id {
			return s
		}
	}
	return append(s, Advisory{ID: id})
}

// protectedNames reads DNF's protected packages: /etc/dnf/protected.d
// (one name per line) and protected_packages in the configuration files.
func (d *dnfAdapter) protectedNames() map[string]bool {
	out := map[string]bool{"dnf": true, "dnf5": true, "rpm": true}
	if ns, err := d.e.Sys.ReadDir("/etc/dnf/protected.d"); err == nil {
		for _, n := range ns {
			if t, ok := readText(d.e.Sys, "/etc/dnf/protected.d/"+n); ok {
				for _, l := range strings.Split(t, "\n") {
					l = strings.TrimSpace(l)
					if l != "" && !strings.HasPrefix(l, "#") && ValidPackageName(l) {
						out[l] = true
					}
				}
			}
		}
	}
	for _, sec := range d.mainConfigs() {
		for _, k := range []string{"protected_packages"} {
			for _, n := range strings.FieldsFunc(sec[k], func(r rune) bool { return r == ',' || r == ' ' }) {
				if ValidPackageName(n) {
					out[n] = true
				}
			}
		}
	}
	return out
}

// mainConfigs are the [main] sections DNF reads, in order of precedence
// (later wins): the distribution's drop-ins, then /etc/dnf/dnf.conf, then
// the administrator's drop-ins.
func (d *dnfAdapter) mainConfigs() []map[string]string {
	var out []map[string]string
	add := func(t string) {
		if m := iniSections(t)["main"]; m != nil {
			out = append(out, m)
		}
	}
	for _, dir := range []string{"/usr/share/dnf5/libdnf.conf.d"} {
		if ns, err := d.e.Sys.ReadDir(dir); err == nil {
			for _, n := range ns {
				if t, ok := readText(d.e.Sys, dir+"/"+n); ok {
					add(t)
				}
			}
		}
	}
	if t, ok := readText(d.e.Sys, "/etc/dnf/dnf.conf"); ok {
		add(t)
	}
	for _, dir := range []string{"/etc/dnf/libdnf5.conf.d"} {
		if ns, err := d.e.Sys.ReadDir(dir); err == nil {
			for _, n := range ns {
				if t, ok := readText(d.e.Sys, dir+"/"+n); ok {
					add(t)
				}
			}
		}
	}
	return out
}

// Holds reads the versionlock list (DNF 4's plugin file, DNF 5's TOML) and,
// from 0.300 (pm.linux-dnf-excludepkgs-holds), the excludepkgs / exclude
// lists in [main] and in every repository file. No file means nothing is
// locked. An excluded package never appears in the upgradable list at all
// (DNF hides it), so without this it was simply absent instead of held.
func (d *dnfAdapter) Holds(ctx context.Context) ([]Hold, *ScanError) {
	out := d.versionLocks()
	out = append(out, d.excludeHolds(ctx)...)
	return dedupeHolds(out), nil
}

func (d *dnfAdapter) versionLocks() []Hold {
	out := []Hold{}
	if d.five {
		t, ok := readText(d.e.Sys, "/etc/dnf/versionlock.toml")
		if !ok {
			return out
		}
		for _, m := range regexp.MustCompile(`(?m)^\s*name\s*=\s*"([^"]+)"`).FindAllStringSubmatch(t, -1) {
			if ValidPackageName(m[1]) {
				out = append(out, Hold{Name: m[1], Kind: HoldVersionLck})
			}
		}
		return out
	}
	t, ok := readText(d.e.Sys, "/etc/dnf/plugins/versionlock.list")
	if !ok {
		return out
	}
	for _, l := range strings.Split(t, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "!") {
			continue
		}
		l = strings.TrimSuffix(l, ".*")
		r := strings.LastIndexByte(l, '-')
		if r <= 0 {
			continue
		}
		v := strings.LastIndexByte(l[:r], '-')
		if v <= 0 {
			continue
		}
		if n := l[:v]; ValidPackageName(n) {
			out = append(out, Hold{Name: n, Kind: HoldVersionLck})
		}
	}
	return out
}

// excludeGlob is a DNF exclude pattern with a wildcard: the shell glob
// characters and nothing a package name cannot hold besides.
var excludeGlob = regexp.MustCompile(`^[A-Za-z0-9+._:~*?\[\]-]{1,200}$`)

// excludePatterns gathers excludepkgs and exclude from every [main] DNF
// reads and from every repository section (enabled or not: a disabled
// repository's exclude holds nothing back, but it costs nothing to show and
// it holds again the day the repository is enabled). Lists are separated by
// commas or white space; a pattern with a quote, slash or anything else odd
// is dropped.
func (d *dnfAdapter) excludePatterns() []string {
	var out []string
	add := func(kv map[string]string) {
		for _, k := range []string{"excludepkgs", "exclude"} {
			for _, p := range strings.FieldsFunc(kv[k], func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				if excludeGlob.MatchString(p) {
					out = append(out, p)
				}
			}
		}
	}
	for _, m := range d.mainConfigs() {
		add(m)
	}
	for _, dir := range []string{"/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d"} {
		for _, kv := range readIniDir(d.e.Sys, dir, ".repo") {
			add(kv)
		}
	}
	sort.Strings(out)
	return out
}

// excludeHolds is excludePatterns as holds: a plain name as itself; a
// pattern with a wildcard as each installed package it matches (rpm -qa,
// read only when there is a wildcard; unreadable, the wildcard holds
// nothing shown). A pattern matching nothing installed holds nothing on
// this computer.
func (d *dnfAdapter) excludeHolds(ctx context.Context) []Hold {
	pats := d.excludePatterns()
	var out []Hold
	var globs []string
	for _, p := range pats {
		if strings.ContainsAny(p, "*?[") {
			globs = append(globs, p)
		} else if ValidPackageName(p) {
			out = append(out, Hold{Name: p, Kind: HoldExclude})
		}
	}
	if len(globs) == 0 {
		return out
	}
	inst, err := rpmInstalled(ctx, d.e)
	if err != nil {
		return out
	}
	names := map[string]bool{}
	for _, p := range inst {
		names[p.Name] = true
	}
	for n := range names {
		for _, g := range globs {
			if ok, err := path.Match(g, n); err == nil && ok && ValidPackageName(n) {
				out = append(out, Hold{Name: n, Kind: HoldExclude})
				break
			}
		}
	}
	return out
}

func dnfSpecs(specs []PkgSpec) []string {
	var out []string
	for _, p := range specs {
		s := p.Name()
		if p.Version() != "" {
			s += "-" + p.Version()
		}
		if p.Arch() != "" {
			s += "." + p.Arch()
		}
		out = append(out, s)
	}
	return out
}

var dnfSectionRE = regexp.MustCompile(`^([A-Z][A-Za-z /-]+):$`)

// parseDnfTransaction reads the transaction table DNF 4 and DNF 5 print
// before asking (and, with --assumeno, refusing). DNF 4 wraps a long name
// onto a line of its own; DNF 5 lists the version an upgrade replaces on a
// "replacing" line under it.
func parseDnfTransaction(out []byte) (ops []SimOp, removals []string, unexpected []string, nothing bool) {
	section := ""
	var pending []string
	for _, raw := range strings.Split(string(out), "\n") {
		l := strings.TrimRight(raw, "\r ")
		t := strings.TrimSpace(l)
		switch {
		case t == "":
			continue
		case strings.HasPrefix(t, "Nothing to do"):
			nothing = true
			continue
		case strings.HasPrefix(t, "Transaction Summary"):
			section = "end"
			continue
		}
		if section == "end" {
			continue
		}
		if !strings.HasPrefix(l, " ") {
			if m := dnfSectionRE.FindStringSubmatch(t); m != nil {
				section = strings.ToLower(m[1])
				pending = nil
			}
			continue
		}
		if section == "" {
			continue
		}
		f := strings.Fields(t)
		if len(pending) == 0 && len(f) <= 2 && isDigit(f[0][0]) {
			// The size of a row DNF 4 wrapped.
			continue
		}
		if len(pending) > 0 {
			f = append(pending, f...)
			pending = nil
		}
		if f[0] != "replacing" && len(f) < 4 {
			// DNF 4 wraps a long name or version onto lines of their own.
			pending = f
			continue
		}
		if f[0] == "replacing" && len(f) >= 3 {
			// The package this one replaces. DNF 5 prints name, arch and
			// version in columns under every upgrade; DNF 4 prints
			// name.arch and version, only for an obsoleted package.
			var name, evr string
			if len(f) >= 4 && !strings.ContainsAny(f[2], "-:") {
				name, evr = f[1], f[3]
			} else {
				name, evr = f[1], f[2]
				if i := strings.LastIndexByte(name, '.'); i > 0 {
					name = name[:i]
				}
			}
			if n := len(ops); n > 0 && ops[n-1].Name == name && ops[n-1].Op == "upgrade" {
				ops[n-1].From = ptr(evr)
			} else {
				removals = append(removals, name)
			}
			continue
		}
		op := SimOp{Name: f[0], Arch: f[1], To: f[2], Repo: strings.TrimPrefix(f[3], "@")}
		switch {
		case section == "upgrading" || section == "upgrade":
			op.Op = "upgrade"
			ops = append(ops, op)
		case strings.HasPrefix(section, "installing"):
			op.Op = "install"
			ops = append(ops, op)
		case strings.HasPrefix(section, "removing") || strings.HasPrefix(section, "erasing") || strings.HasPrefix(section, "obsoleting"):
			removals = append(removals, f[0])
		case strings.Contains(section, "grad") || strings.Contains(section, "reinstall") || strings.Contains(section, "chang") || strings.Contains(section, "replac"):
			unexpected = append(unexpected, section+" "+f[0])
		default:
			// Not part of the transaction: "Skipping packages with broken
			// dependencies", DNF 5's "Updating and loading repositories"
			// progress lines.
		}
	}
	return ops, removals, unexpected, nothing
}

func (d *dnfAdapter) Simulate(ctx context.Context, req SimRequest) (Simulation, error) {
	args := append([]string{"--assumeno", "upgrade"}, dnfSpecs(req.Packages)...)
	c, err := newCmd(d.e.Sys, d.tool(), args...)
	if err != nil {
		return Simulation{}, &SimError{Code: ErrToolMissing, Message: err.Error()}
	}
	res := d.e.Run.Run(ctx, c)
	sim := Simulation{Argv: c.Argv(), Removals: []string{}}
	all := append(append([]byte{}, res.Stdout...), res.Stderr...)
	if res.Err != nil || regexp.MustCompile(`(?m)^\s*(Error|Problem)\b`).Match(all) || (res.Exit != 0 && res.Exit != 1) {
		return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult(string(d.tool())+" --assumeno", res).Error()}
	}
	ops, rem, unexpected, nothing := parseDnfTransaction(res.Stdout)
	if len(ops) == 0 && len(rem) == 0 && len(unexpected) == 0 && !nothing && res.Exit != 0 {
		return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult(string(d.tool())+" --assumeno", res).Error()}
	}
	inst, _ := rpmInstalled(ctx, d.e)
	for i := range ops {
		if ops[i].Op == "upgrade" && ops[i].From == nil {
			if p, ok := inst[ops[i].Name+"."+ops[i].Arch]; ok {
				ops[i].From = ptr(p.EVR.String())
			}
		}
		if ops[i].Op == "upgrade" && ops[i].From != nil && CompareRPM(ops[i].To, *ops[i].From) <= 0 {
			unexpected = append(unexpected, "downgrade or reinstall "+ops[i].Name)
		}
	}
	sim.Ops = ops
	sim.Removals = append(sim.Removals, rem...)
	return checkSim(sim, unexpected)
}

func dnfOpSpecs(ops []TxnOp) ([]string, error) {
	up, err := upgradeOps(ops)
	if err != nil {
		return nil, err
	}
	var specs []PkgSpec
	for _, o := range up {
		p, err := NewPkgSpec(o.Name, o.To, o.Arch)
		if err != nil {
			return nil, err
		}
		specs = append(specs, p)
	}
	return dnfSpecs(specs), nil
}

// InstallArgv: dnf upgrade of the approved NEVRAs, with the same arguments
// the simulation used apart from -y; package signatures are checked as the
// repository configures (gpgcheck is never turned off here).
func (d *dnfAdapter) InstallArgv(ops []TxnOp) (Cmd, error) {
	sp, err := dnfOpSpecs(ops)
	if err != nil {
		return Cmd{}, err
	}
	c, err := buildCmd(d.tool(), ToolPaths[d.tool()][0], append([]string{"-y", "upgrade"}, sp...))
	c.Install = true
	return c, err
}

func (d *dnfAdapter) DownloadArgv(ops []TxnOp) (Cmd, error) {
	sp, err := dnfOpSpecs(ops)
	if err != nil {
		return Cmd{}, err
	}
	c, err := buildCmd(d.tool(), ToolPaths[d.tool()][0], append([]string{"-y", "upgrade", "--downloadonly"}, sp...))
	c.Install = true
	return c, err
}

// needsRestarting runs needs-restarting (dnf-utils for DNF 4, the dnf5
// plugin for DNF 5) with one flag.
func (d *dnfAdapter) needsRestarting(ctx context.Context, flag string) (Result, bool) {
	var res Result
	var err error
	if d.five {
		res, err = d.e.run(ctx, ToolDnf5, "needs-restarting", flag)
	} else {
		res, err = d.e.run(ctx, ToolNeedsRestarting, flag)
	}
	if err != nil || res.Err != nil {
		return res, false
	}
	if strings.Contains(string(res.Stderr), "Unknown argument") || strings.Contains(string(res.Stderr), "No such command") {
		return res, false
	}
	return res, true
}

func (d *dnfAdapter) Reboot(ctx context.Context) RebootInfo {
	if res, ok := d.needsRestarting(ctx, "-r"); ok && (d.e.Det.Virt.Container == nil || !*d.e.Det.Virt.Container) {
		switch res.Exit {
		case 0:
			return RebootInfo{Required: ptr(false), Mechanism: "needs-restarting -r"}
		case 1:
			reason := "needs-restarting -r: core libraries or the kernel were updated"
			for _, l := range lines(res.Stdout) {
				if strings.Contains(l, "*") || strings.Contains(l, "kernel") {
					reason = "needs-restarting -r: " + strings.TrimSpace(l)
					break
				}
			}
			return RebootInfo{Required: ptr(true), Mechanism: "needs-restarting -r", Reason: ptr(reason)}
		}
	}
	return d.e.kernelReboot()
}

func (d *dnfAdapter) RestartServices(ctx context.Context) ([]string, *ScanError) {
	res, ok := d.needsRestarting(ctx, "-s")
	if !ok || res.Exit != 0 {
		return nil, &ScanError{ErrRestartUnknown, "needs-restarting is not available; services needing a restart are unknown"}
	}
	out := []string{}
	for _, l := range lines(res.Stdout) {
		s := strings.TrimSpace(l)
		if !strings.Contains(s, ".") {
			s += ".service"
		}
		if ValidUnit(s) {
			out = appendUnique(out, s)
		}
	}
	sort.Strings(out)
	return out, nil
}

// DNF 5's own locks (libdnf5 include/libdnf5/conf/const.hpp, read at
// dnf5 commit 326309fa): TRANSACTION_LOCK_FILEPATH, the rpm transaction lock
// a transaction takes before rpm's own, and SYSTEM_REPO_LOCK_FILENAME in the
// default persistdir (PERSISTDIR, /var/lib/dnf), which dnf5 takes to read or
// write the system repository. Both are fcntl locks (libdnf5/utils/locker.cpp,
// F_SETLK/F_SETLKW), so /proc/locks shows them by inode like the rpm lock. A
// persistdir moved in dnf.conf is not followed; the rpm lock still is.
var dnf5LockFiles = []LockFile{
	{Path: "/run/dnf/rpmtransaction.lock"},
	{Path: "/var/lib/dnf/system-repo.lock"},
}

func (d *dnfAdapter) LockFiles() []LockFile {
	out := rpmLockFiles()
	if d.five {
		return append(out, dnf5LockFiles...)
	}
	for _, n := range []string{"rpmdb_lock.pid", "metadata_lock.pid", "download_lock.pid"} {
		out = append(out, LockFile{Path: "/var/cache/dnf/" + n, PIDFile: true})
	}
	return out
}

func (d *dnfAdapter) DBHealthy(ctx context.Context) *bool { return rpmDBHealthy(ctx, d.e) }

// Repos reads the enabled repositories. A repository checks package
// signatures when its own gpgcheck/pkg_gpgcheck says so, or, when it says
// nothing, when [main] does; nothing said anywhere is unsigned (DNF's
// built-in default is off).
func (d *dnfAdapter) Repos(ctx context.Context) []TxnRepo {
	mainSigned := false
	for _, m := range d.mainConfigs() {
		for _, k := range []string{"gpgcheck", "pkg_gpgcheck"} {
			if v, ok := iniBool(m[k]); ok {
				mainSigned = v
			}
		}
	}
	var out []TxnRepo
	seen := map[string]bool{}
	for _, dir := range []string{"/etc/yum.repos.d", "/etc/distro.repos.d", "/usr/share/dnf5/repos.d"} {
		for id, kv := range readIniDir(d.e.Sys, dir, ".repo") {
			if seen[id] {
				continue
			}
			if v, ok := iniBool(kv["enabled"]); ok && !v {
				continue
			}
			signed := mainSigned
			for _, k := range []string{"gpgcheck", "pkg_gpgcheck"} {
				if v, ok := iniBool(kv[k]); ok {
					signed = v
				}
			}
			seen[id] = true
			out = append(out, TxnRepo{ID: id, Origin: id, Signed: signed})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
