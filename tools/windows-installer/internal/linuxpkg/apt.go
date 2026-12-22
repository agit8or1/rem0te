package linuxpkg

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// aptAdapter is APT and dpkg (Debian, Ubuntu, Proxmox VE).
type aptAdapter struct{ e Env }

func (a *aptAdapter) Kind() PMKind { return PMApt }

func (a *aptAdapter) Caps() Caps {
	// Security is partial: it is read from the candidate's archive (the
	// -security pocket, the Debian-Security label) and from whether any
	// version newer than the installed one comes from it. APT has no
	// severity or CVE metadata.
	return Caps{Security: "partial", Severity: false, CVEs: false, DownloadOnly: true, VersionSelect: true, Simulate: true, Holds: true}
}

func (a *aptAdapter) Compare(x, y string) int { return CompareDpkg(x, y) }

// errLineRE is what apt-get update prints for a repository it could not
// read: Err: lines, E: lines, and the W: lines that report a failed fetch.
var aptUpdateErrRE = regexp.MustCompile(`^(Err:\d+ |E: |W: (Failed to fetch|Some index files failed|GPG error|The repository .* is not signed|An error occurred during the signature verification))`)

func (a *aptAdapter) Refresh(ctx context.Context) RefreshInfo {
	at := a.e.now().Format("2006-01-02T15:04:05Z")
	ri := RefreshInfo{At: &at, Errors: []string{}}
	res, err := a.e.run(ctx, ToolAptGet, "-q", "update")
	if err != nil {
		ri.Errors = append(ri.Errors, err.Error())
		ri.OK = ptr(false)
		return ri
	}
	for _, l := range lines(append(append([]byte{}, res.Stdout...), res.Stderr...)) {
		if aptUpdateErrRE.MatchString(l) {
			ri.Errors = append(ri.Errors, l)
		}
		if len(ri.Output) < 400 {
			ri.Output = append(ri.Output, l)
		}
	}
	if res.Err != nil {
		ri.Errors = append(ri.Errors, res.Err.Error())
	}
	ri.Errors = capLines(ri.Errors, 20)
	ri.OK = ptr(res.Err == nil && res.Exit == 0 && len(ri.Errors) == 0)
	if res.Exit != 0 && len(ri.Errors) == 0 {
		ri.Errors = append(ri.Errors, "apt-get update exited "+strconv.Itoa(res.Exit))
	}
	return ri
}

// aptRelease is one entry of a candidate's release list as apt-get -s
// prints it (Label:Version/Archive).
type aptRelease struct {
	Label   string
	Archive string
	Raw     string
}

var (
	aptInstRE = regexp.MustCompile(`^Inst (\S+) (?:\[([^\]]*)\] )?\((\S+) (.*)\)(?: \[[^\]]*\])?$`)
	aptRemvRE = regexp.MustCompile(`^(Remv|Purg) (\S+)(?: \[([^\]]*)\])?`)
	aptArchRE = regexp.MustCompile(`\s*\[([A-Za-z0-9_]+)\]$`)
)

type aptLine struct {
	Name     string
	Arch     string
	From     *string
	To       string
	Releases []aptRelease
}

// parseAptSim reads apt-get -s output: Inst lines are upgrades or new
// installs (a downgrade is an Inst whose new version is lower), Remv and
// Purg lines are removals.
func parseAptSim(out []byte) (inst []aptLine, removals []string) {
	for _, l := range lines(out) {
		if m := aptInstRE.FindStringSubmatch(l); m != nil {
			al := aptLine{Name: m[1], To: m[3]}
			if m[2] != "" {
				al.From = ptr(m[2])
			}
			rest := m[4]
			if am := aptArchRE.FindStringSubmatch(rest); am != nil {
				al.Arch = am[1]
				rest = rest[:len(rest)-len(am[0])]
			}
			if i := strings.IndexByte(al.Name, ':'); i > 0 {
				if al.Arch == "" {
					al.Arch = al.Name[i+1:]
				}
				al.Name = al.Name[:i]
			}
			for _, r := range strings.Split(rest, ", ") {
				r = strings.TrimSpace(r)
				if r == "" {
					continue
				}
				rel := aptRelease{Raw: r}
				body := r
				if i := strings.IndexByte(r, ':'); i > 0 && !strings.Contains(r[:i], "/") {
					rel.Label = r[:i]
					body = r[i+1:]
				}
				if i := strings.IndexByte(body, '/'); i >= 0 {
					rel.Archive = body[i+1:]
				} else {
					rel.Archive = body
				}
				al.Releases = append(al.Releases, rel)
			}
			inst = append(inst, al)
			continue
		}
		if m := aptRemvRE.FindStringSubmatch(l); m != nil {
			n := m[2]
			if i := strings.IndexByte(n, ':'); i > 0 {
				n = n[:i]
			}
			removals = append(removals, n)
		}
	}
	return inst, removals
}

// officialLabels are the release labels whose archives say whether a
// version is a security update. A candidate from any other label (a
// vendor's repository, Proxmox's, a local one) has no security pocket, so
// its security is unknown.
var officialLabels = map[string]bool{"Debian": true, "Debian-Security": true, "Ubuntu": true, "Debian Backports": true}

func isSecurityRelease(r aptRelease) bool {
	return r.Label == "Debian-Security" || strings.HasSuffix(r.Archive, "-security")
}

// aptSecurity classifies a candidate from its releases: true when one is a
// security pocket, false when every one is an official non-security
// archive, nil otherwise.
func aptSecurity(rels []aptRelease) *bool {
	if len(rels) == 0 {
		return nil
	}
	official := true
	for _, r := range rels {
		if isSecurityRelease(r) {
			return ptr(true)
		}
		if !officialLabels[r.Label] {
			official = false
		}
	}
	if official {
		return ptr(false)
	}
	return nil
}

// aptPolicy is apt-cache policy <names>: per package, the installed and
// candidate versions and, per version, the archives it is in.
type aptPolicy struct {
	Installed string
	Candidate string
	Versions  map[string][]string // version -> "archive" (noble-security, bookworm-updates, now)
}

var (
	aptPolPkgRE = regexp.MustCompile(`^(\S+):$`)
	aptPolVerRE = regexp.MustCompile(`^ (?:\*\*\*| {3}) (\S+) (-?\d+)$`)
	aptPolSrcRE = regexp.MustCompile(`^\s+(-?\d+) (\S+) (\S+) (\S+)(?: Packages)?$`)
)

func parseAptPolicy(out []byte) map[string]*aptPolicy {
	res := map[string]*aptPolicy{}
	var cur *aptPolicy
	var ver string
	for _, l := range lines(out) {
		if m := aptPolPkgRE.FindStringSubmatch(l); m != nil {
			n := m[1]
			if i := strings.IndexByte(n, ':'); i > 0 {
				n = n[:i]
			}
			cur = &aptPolicy{Versions: map[string][]string{}}
			res[n] = cur
			ver = ""
			continue
		}
		if cur == nil {
			continue
		}
		t := strings.TrimSpace(l)
		switch {
		case strings.HasPrefix(t, "Installed: "):
			cur.Installed = strings.TrimPrefix(t, "Installed: ")
		case strings.HasPrefix(t, "Candidate: "):
			cur.Candidate = strings.TrimPrefix(t, "Candidate: ")
		default:
			if m := aptPolVerRE.FindStringSubmatch(l); m != nil {
				ver = m[1]
				cur.Versions[ver] = cur.Versions[ver]
				continue
			}
			if ver == "" {
				continue
			}
			if m := aptPolSrcRE.FindStringSubmatch(l); m != nil {
				if m[2] == "/var/lib/dpkg/status" {
					cur.Versions[ver] = append(cur.Versions[ver], "now")
					continue
				}
				arch := m[3]
				if i := strings.IndexByte(arch, '/'); i >= 0 {
					arch = arch[:i]
				}
				cur.Versions[ver] = append(cur.Versions[ver], arch)
			} else if strings.HasSuffix(t, "/var/lib/dpkg/status") {
				cur.Versions[ver] = append(cur.Versions[ver], "now")
			}
		}
	}
	return res
}

// dpkgInfo is one installed package's dpkg fields.
type dpkgInfo struct {
	Arch      string
	Version   string
	Essential bool
	Priority  string
}

func (a *aptAdapter) installed(ctx context.Context) (map[string]dpkgInfo, error) {
	res, err := a.e.run(ctx, ToolDpkgQuery, "-W", `--showformat=${db:Status-Abbrev}\t${Package}\t${Architecture}\t${Version}\t${Essential}\t${Priority}\n`)
	if err != nil {
		return nil, err
	}
	if res.Err != nil || res.Exit != 0 {
		return nil, errFromResult("dpkg-query", res)
	}
	out := map[string]dpkgInfo{}
	for _, l := range lines(res.Stdout) {
		f := strings.Split(l, "\t")
		if len(f) < 6 || !strings.HasPrefix(f[0], "ii") {
			continue
		}
		out[f[1]] = dpkgInfo{Arch: f[2], Version: f[3], Essential: f[4] == "yes", Priority: f[5]}
	}
	return out, nil
}

func (a *aptAdapter) Upgradable(ctx context.Context) ([]Update, []ScanError) {
	var errs []ScanError
	res, err := a.e.run(ctx, ToolAptGet, "-s", "-q", "dist-upgrade")
	if err != nil {
		return nil, []ScanError{{ErrToolMissing, err.Error()}}
	}
	if res.Err != nil || res.Exit != 0 {
		code := ErrListFailed
		if strings.Contains(string(res.Stderr), "Could not get lock") {
			code = ErrPMLocked
		}
		return nil, []ScanError{{code, "apt-get -s dist-upgrade: " + errFromResult("apt-get", res).Error()}}
	}
	inst, _ := parseAptSim(res.Stdout)
	dpkg, derr := a.installed(ctx)
	if derr != nil {
		errs = append(errs, ScanError{ErrCommandFailed, "dpkg-query: essential flags unknown: " + derr.Error()})
	}
	var ups []Update
	for _, l := range inst {
		u := Update{Name: l.Name, Arch: l.Arch, Installed: l.From, Candidate: l.To, Security: aptSecurity(l.Releases)}
		if len(l.Releases) > 0 {
			u.Repo = l.Releases[0].Raw
			if l.Releases[0].Label != "" {
				u.Origin = ptr(l.Releases[0].Label)
			}
		}
		if d, ok := dpkg[l.Name]; ok {
			u.Essential = d.Essential || d.Priority == "required"
		}
		a.e.classify(&u)
		ups = append(ups, u)
	}
	holds, herr := a.Holds(ctx)
	held := map[string]bool{}
	if herr == nil {
		for _, h := range holds {
			held[h.Name] = true
		}
	}
	// Held packages are not in apt-get's plan; their newer candidates are
	// listed from apt-cache policy, marked held.
	var heldNames []string
	for n := range held {
		if ValidPackageName(n) {
			heldNames = append(heldNames, n)
		}
	}
	sort.Strings(heldNames)
	names := []string{}
	for _, u := range ups {
		names = append(names, u.Name)
	}
	pol := map[string]*aptPolicy{}
	if q := append(append([]string{}, names...), heldNames...); len(q) > 0 {
		if r, err := a.e.run(ctx, ToolAptCache, append([]string{"policy"}, q...)...); err == nil && r.Err == nil && r.Exit == 0 {
			pol = parseAptPolicy(r.Stdout)
		} else {
			errs = append(errs, ScanError{ErrCommandFailed, "apt-cache policy: intermediate security versions not checked"})
		}
	}
	for i := range ups {
		u := &ups[i]
		u.Held = held[u.Name]
		// A candidate from -updates may supersede a fix first published in
		// -security: a newer-than-installed version in a security pocket
		// makes the update a security update.
		if p := pol[u.Name]; p != nil && (u.Security == nil || !*u.Security) && u.Installed != nil {
			for v, archives := range p.Versions {
				if CompareDpkg(v, *u.Installed) <= 0 || CompareDpkg(v, u.Candidate) > 0 {
					continue
				}
				for _, ar := range archives {
					if strings.HasSuffix(ar, "-security") {
						u.Security = ptr(true)
					}
				}
			}
		}
	}
	for _, n := range heldNames {
		p := pol[n]
		if p == nil || p.Installed == "" || p.Installed == "(none)" || p.Candidate == "" || p.Candidate == "(none)" || CompareDpkg(p.Candidate, p.Installed) <= 0 {
			continue
		}
		u := Update{Name: n, Installed: ptr(p.Installed), Candidate: p.Candidate, Held: true}
		if ar := p.Versions[p.Candidate]; len(ar) > 0 {
			u.Repo = ar[0]
			for _, x := range ar {
				if strings.HasSuffix(x, "-security") {
					u.Security = ptr(true)
				}
			}
		}
		if d, ok := dpkg[n]; ok {
			u.Arch = d.Arch
			u.Essential = d.Essential || d.Priority == "required"
		}
		a.e.classify(&u)
		ups = append(ups, u)
	}
	a.sizes(ctx, ups)
	sort.Slice(ups, func(i, j int) bool { return ups[i].Name < ups[j].Name })
	if herr != nil {
		errs = append(errs, *herr)
	}
	return ups, errs
}

// sizes reads each candidate's download size from apt-cache show.
func (a *aptAdapter) sizes(ctx context.Context, ups []Update) {
	var args []string
	for _, u := range ups {
		if ValidPackageName(u.Name) && ValidVersion(u.Candidate) {
			args = append(args, u.Name+"="+u.Candidate)
		}
	}
	if len(args) == 0 {
		return
	}
	res, err := a.e.run(ctx, ToolAptCache, append([]string{"show", "--no-all-versions"}, args...)...)
	if err != nil || res.Err != nil {
		return
	}
	size := map[string]int64{}
	var pkg, ver string
	for _, l := range strings.Split(string(res.Stdout), "\n") {
		switch {
		case strings.HasPrefix(l, "Package: "):
			pkg, ver = strings.TrimPrefix(l, "Package: "), ""
		case strings.HasPrefix(l, "Version: "):
			ver = strings.TrimPrefix(l, "Version: ")
		case strings.HasPrefix(l, "Size: "):
			if n, ok := atoi64(strings.TrimPrefix(l, "Size: ")); ok {
				size[pkg+"="+ver] = n
			}
		}
	}
	for i := range ups {
		if n, ok := size[ups[i].Name+"="+ups[i].Candidate]; ok {
			ups[i].SizeBytes = ptr(n)
		}
	}
}

var aptPinRE = regexp.MustCompile(`^\s+(\S+) -> (\S+) with priority (-?\d+)$`)

func (a *aptAdapter) Holds(ctx context.Context) ([]Hold, *ScanError) {
	out := []Hold{}
	res, err := a.e.run(ctx, ToolAptMark, "showhold")
	if err != nil || res.Err != nil || res.Exit != 0 {
		return nil, &ScanError{ErrHoldsUnknown, "apt-mark showhold failed; holds unknown"}
	}
	for _, l := range lines(res.Stdout) {
		n := strings.TrimSpace(l)
		if i := strings.IndexByte(n, ':'); i > 0 {
			n = n[:i]
		}
		if ValidPackageName(n) {
			out = append(out, Hold{Name: n, Kind: HoldAptMark})
		}
	}
	pol, err := a.e.run(ctx, ToolAptCache, "policy")
	if err != nil || pol.Err != nil || pol.Exit != 0 {
		return out, &ScanError{ErrHoldsUnknown, "apt-cache policy failed; pins unknown"}
	}
	in := false
	for _, l := range strings.Split(string(pol.Stdout), "\n") {
		if strings.HasPrefix(l, "Pinned packages:") {
			in = true
			continue
		}
		if !in {
			continue
		}
		if m := aptPinRE.FindStringSubmatch(l); m != nil {
			n := m[1]
			if i := strings.IndexByte(n, ':'); i > 0 {
				n = n[:i]
			}
			if ValidPackageName(n) {
				out = append(out, Hold{Name: n, Kind: HoldPin})
			}
		}
	}
	return dedupeHolds(out), nil
}

func dedupeHolds(hs []Hold) []Hold {
	seen := map[Hold]bool{}
	out := []Hold{}
	for _, h := range hs {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Kind < out[j].Kind
	})
	return out
}

func aptPkgArgs(specs []PkgSpec) []string {
	var out []string
	for _, p := range specs {
		s := p.Name()
		// An Architecture: all package is named without a qualifier.
		if p.Arch() != "" && p.Arch() != "all" {
			s += ":" + p.Arch()
		}
		if p.Version() != "" {
			s += "=" + p.Version()
		}
		out = append(out, s)
	}
	return out
}

func (a *aptAdapter) Simulate(ctx context.Context, req SimRequest) (Simulation, error) {
	args := []string{"-s", "-q"}
	if len(req.Packages) == 0 {
		args = append(args, "dist-upgrade")
	} else {
		args = append(append(args, "install", "--only-upgrade"), aptPkgArgs(req.Packages)...)
	}
	c, err := newCmd(a.e.Sys, ToolAptGet, args...)
	if err != nil {
		return Simulation{}, &SimError{Code: ErrToolMissing, Message: err.Error()}
	}
	res := a.e.Run.Run(ctx, c)
	sim := Simulation{Argv: c.Argv(), Removals: []string{}}
	if res.Err != nil || res.Exit != 0 {
		return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult("apt-get -s", res).Error()}
	}
	inst, rem := parseAptSim(res.Stdout)
	sim.Removals = append(sim.Removals, rem...)
	var unexpected []string
	for _, l := range inst {
		op := SimOp{Op: "upgrade", Name: l.Name, Arch: l.Arch, From: l.From, To: l.To}
		if len(l.Releases) > 0 {
			op.Repo = l.Releases[0].Raw
		}
		if l.From == nil {
			op.Op = "install"
		} else if CompareDpkg(l.To, *l.From) < 0 {
			unexpected = append(unexpected, "downgrade "+l.Name)
			continue
		} else if CompareDpkg(l.To, *l.From) == 0 {
			unexpected = append(unexpected, "reinstall "+l.Name)
			continue
		}
		sim.Ops = append(sim.Ops, op)
	}
	return checkSim(sim, unexpected)
}

func aptOpArgs(ops []TxnOp) ([]string, error) {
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
	return aptPkgArgs(specs), nil
}

// InstallArgv: apt-get install --only-upgrade of the approved versions.
// --no-remove makes apt-get stop rather than remove anything, and
// --force-confold keeps every configuration file the administrator changed.
func (a *aptAdapter) InstallArgv(ops []TxnOp) (Cmd, error) {
	pk, err := aptOpArgs(ops)
	if err != nil {
		return Cmd{}, err
	}
	args := append([]string{"-y", "-q", "--no-remove", "-o", "Dpkg::Options::=--force-confold", "install", "--only-upgrade"}, pk...)
	c, err := buildCmd(ToolAptGet, ToolPaths[ToolAptGet][0], args)
	c.Install = true
	return c, err
}

func (a *aptAdapter) DownloadArgv(ops []TxnOp) (Cmd, error) {
	pk, err := aptOpArgs(ops)
	if err != nil {
		return Cmd{}, err
	}
	args := append([]string{"-y", "-q", "--no-remove", "--download-only", "install", "--only-upgrade"}, pk...)
	c, err := buildCmd(ToolAptGet, ToolPaths[ToolAptGet][0], args)
	c.Install = true
	return c, err
}

// needrestartB reads needrestart -b: the kernel state and the services.
// Output without its NEEDRESTART-VER line is not trusted.
func needrestartB(ctx context.Context, e Env) (ksta *int, kexp string, svcs []string, ok bool) {
	res, err := e.run(ctx, ToolNeedrestart, "-b")
	if err != nil || res.Err != nil || res.Exit != 0 {
		return nil, "", nil, false
	}
	svcs = []string{}
	for _, l := range lines(res.Stdout) {
		switch {
		case strings.HasPrefix(l, "NEEDRESTART-VER:"):
			ok = true
		case strings.HasPrefix(l, "NEEDRESTART-KSTA:"):
			if n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(l, "NEEDRESTART-KSTA:"))); err == nil {
				ksta = &n
			}
		case strings.HasPrefix(l, "NEEDRESTART-KEXP:"):
			kexp = strings.TrimSpace(strings.TrimPrefix(l, "NEEDRESTART-KEXP:"))
		case strings.HasPrefix(l, "NEEDRESTART-SVC:"):
			if s := strings.TrimSpace(strings.TrimPrefix(l, "NEEDRESTART-SVC:")); ValidUnit(s) {
				svcs = append(svcs, s)
			}
		}
	}
	if !ok {
		return nil, "", nil, false
	}
	sort.Strings(svcs)
	return ksta, kexp, svcs, true
}

// Reboot: /run/reboot-required (Ubuntu's update-notifier and Debian's
// unattended-upgrades write it), then needrestart's kernel state, then the
// running kernel against the newest installed one.
func (a *aptAdapter) Reboot(ctx context.Context) RebootInfo {
	if exists(a.e.Sys, "/run/reboot-required") {
		ri := RebootInfo{Required: ptr(true), Mechanism: "/run/reboot-required"}
		if t, ok := readText(a.e.Sys, "/run/reboot-required.pkgs"); ok {
			pk := strings.Fields(t)
			sort.Strings(pk)
			ri.Reason = ptr("packages: " + strings.Join(capLines(pk, 20), ", "))
		} else {
			ri.Reason = ptr("/run/reboot-required is present")
		}
		return ri
	}
	if ksta, kexp, _, ok := needrestartB(ctx, a.e); ok && ksta != nil && (a.e.Det.Virt.Container == nil || !*a.e.Det.Virt.Container) {
		switch *ksta {
		case 1:
			return RebootInfo{Required: ptr(false), Mechanism: "needrestart"}
		case 2, 3:
			return RebootInfo{Required: ptr(true), Mechanism: "needrestart", Reason: ptr("needrestart: kernel " + kexp + " is pending")}
		}
	}
	ri := a.e.kernelReboot()
	if ri.Required != nil && !*ri.Required && !exists(a.e.Sys, "/usr/share/update-notifier/notify-reboot-required") && !exists(a.e.Sys, "/usr/bin/unattended-upgrade") {
		// The kernel is current, but no tool here writes
		// /run/reboot-required for a library update: say so in the reason.
		ri.Reason = ptr("the newest installed kernel is running; nothing on this machine records reboots needed by other packages")
	}
	return ri
}

func (a *aptAdapter) RestartServices(ctx context.Context) ([]string, *ScanError) {
	if !HasTool(a.e.Sys, ToolNeedrestart) {
		return nil, &ScanError{ErrRestartUnknown, "needrestart is not installed; services needing a restart are unknown"}
	}
	_, _, svcs, ok := needrestartB(ctx, a.e)
	if !ok {
		return nil, &ScanError{ErrRestartUnknown, "needrestart -b gave no answer; services needing a restart are unknown"}
	}
	return svcs, nil
}

func (a *aptAdapter) LockFiles() []LockFile {
	return []LockFile{
		{Path: "/var/lib/dpkg/lock-frontend"},
		{Path: "/var/lib/dpkg/lock"},
		{Path: "/var/lib/apt/lists/lock"},
		{Path: "/var/cache/apt/archives/lock"},
	}
}

// DBHealthy: dpkg --audit prints nothing when every package is fully
// installed and configured.
func (a *aptAdapter) DBHealthy(ctx context.Context) *bool {
	res, err := a.e.run(ctx, ToolDpkg, "--audit")
	if err != nil || res.Err != nil {
		return nil
	}
	return ptr(res.Exit == 0 && strings.TrimSpace(string(res.Stdout)) == "")
}

var aptPolFileRE = regexp.MustCompile(`^\s*(-?\d+) (\S+) (\S+) (\S+) Packages$`)

// Repos reads apt-cache policy's package files. APT refuses an unsigned
// repository unless the source says trusted=yes (apt-secure(8)), so a
// repository is signed unless a source for its URI says so.
func (a *aptAdapter) Repos(ctx context.Context) []TxnRepo {
	res, err := a.e.run(ctx, ToolAptCache, "policy")
	if err != nil || res.Err != nil || res.Exit != 0 {
		return nil
	}
	trusted := a.trustedURIs()
	var out []TxnRepo
	ls := strings.Split(string(res.Stdout), "\n")
	for i, l := range ls {
		m := aptPolFileRE.FindStringSubmatch(l)
		if m == nil {
			continue
		}
		r := TxnRepo{ID: m[2] + " " + m[3], Signed: true}
		if i+1 < len(ls) {
			for _, kv := range strings.Split(strings.TrimPrefix(strings.TrimSpace(ls[i+1]), "release "), ",") {
				if strings.HasPrefix(kv, "l=") {
					r.Origin = strings.TrimPrefix(kv, "l=")
				}
			}
		}
		for _, t := range trusted {
			if strings.HasPrefix(m[2], t) {
				r.Signed = false
			}
		}
		out = append(out, r)
	}
	return out
}

var trustedOneLine = regexp.MustCompile(`^deb\s+\[[^\]]*\b(trusted=yes|allow-insecure=yes)\b[^\]]*\]\s+(\S+)`)

func (a *aptAdapter) trustedURIs() []string {
	var out []string
	files := []string{"/etc/apt/sources.list"}
	if ns, err := a.e.Sys.ReadDir("/etc/apt/sources.list.d"); err == nil {
		for _, n := range ns {
			files = append(files, "/etc/apt/sources.list.d/"+n)
		}
	}
	for _, f := range files {
		t, ok := readText(a.e.Sys, f)
		if !ok {
			continue
		}
		if strings.HasSuffix(f, ".sources") {
			for _, stanza := range strings.Split(t, "\n\n") {
				lt := strings.ToLower(stanza)
				if !strings.Contains(lt, "trusted: yes") && !strings.Contains(lt, "allow-insecure: yes") {
					continue
				}
				for _, l := range strings.Split(stanza, "\n") {
					if strings.HasPrefix(strings.ToLower(l), "uris:") {
						out = append(out, strings.Fields(l[5:])...)
					}
				}
			}
			continue
		}
		for _, l := range strings.Split(t, "\n") {
			if m := trustedOneLine.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
				out = append(out, m[2])
			}
		}
	}
	return out
}
