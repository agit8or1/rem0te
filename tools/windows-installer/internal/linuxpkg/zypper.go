package linuxpkg

import (
	"context"
	"encoding/xml"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// zypperAdapter is Zypper (openSUSE Leap, SLES). It reads zypper's XML
// output (--xmlout), which zypper documents as its machine interface.
type zypperAdapter struct{ e Env }

func (z *zypperAdapter) Kind() PMKind { return PMZypper }

func (z *zypperAdapter) Caps() Caps {
	return Caps{Security: "full", Severity: true, CVEs: true, DownloadOnly: true, VersionSelect: true, Simulate: true, Holds: true}
}

func (z *zypperAdapter) Compare(a, b string) int { return CompareRPM(a, b) }

type zMessage struct {
	Type string `xml:"type,attr"`
	Text string `xml:",chardata"`
}

type zSource struct {
	URL   string `xml:"url,attr"`
	Alias string `xml:"alias,attr"`
}

type zIssue struct {
	Type string `xml:"type,attr"`
	ID   string `xml:"id,attr"`
}

type zUpdate struct {
	Kind       string   `xml:"kind,attr"`
	Name       string   `xml:"name,attr"`
	Edition    string   `xml:"edition,attr"`
	EditionOld string   `xml:"edition-old,attr"`
	Arch       string   `xml:"arch,attr"`
	Status     string   `xml:"status,attr"`
	Category   string   `xml:"category,attr"`
	Severity   string   `xml:"severity,attr"`
	Source     zSource  `xml:"source"`
	Issues     []zIssue `xml:"issue-list>issue"`
}

type zSolvable struct {
	Type       string `xml:"type,attr"`
	Name       string `xml:"name,attr"`
	Edition    string `xml:"edition,attr"`
	EditionOld string `xml:"edition-old,attr"`
	Arch       string `xml:"arch,attr"`
	Repository string `xml:"repository,attr"`
}

type zSummary struct {
	Upgrade    []zSolvable `xml:"to-upgrade>solvable"`
	Install    []zSolvable `xml:"to-install>solvable"`
	Remove     []zSolvable `xml:"to-remove>solvable"`
	Downgrade  []zSolvable `xml:"to-downgrade>solvable"`
	Reinstall  []zSolvable `xml:"to-reinstall>solvable"`
	ChangeArch []zSolvable `xml:"to-change-arch>solvable"`
	Vendor     []zSolvable `xml:"to-change-vendor>solvable"`
}

type zPrompt struct {
	ID      string `xml:"id,attr"`
	Text    string `xml:"text"`
	Options []struct {
		Value   string `xml:"value,attr"`
		Default string `xml:"default,attr"`
	} `xml:"option"`
}

type zProgress struct {
	ID   string `xml:"id,attr"`
	Done string `xml:"done,attr"`
}

type zStream struct {
	XMLName  xml.Name    `xml:"stream"`
	Messages []zMessage  `xml:"message"`
	Updates  []zUpdate   `xml:"update-status>update-list>update"`
	Summary  []zSummary  `xml:"install-summary"`
	Prompts  []zPrompt   `xml:"prompt"`
	Progress []zProgress `xml:"progress"`
}

// Leap 15.6 records its routine confirmation even with --non-interactive.
// Recognize only the completed classic RPM dry run. Never answer a prompt,
// accept a key or license, or apply this rule to the install command.
func (s zStream) dryRunComplete() bool {
	for _, m := range s.Messages {
		if m.Type == "error" {
			return false
		}
	}
	if len(s.Prompts) == 0 {
		return true
	}
	if len(s.Prompts) != 1 || len(s.Summary) != 1 {
		return false
	}
	p := s.Prompts[0]
	if p.ID != "0" || p.Text != "Backend:  classic_rpmtrans --dry-run\nContinue?" || len(p.Options) != 8 {
		return false
	}
	for i, value := range []string{"y", "n", "v", "a", "r", "m", "d", "g"} {
		wantDefault := ""
		if i == 0 {
			wantDefault = "1"
		}
		if p.Options[i].Value != value || p.Options[i].Default != wantDefault {
			return false
		}
	}
	for _, step := range s.Progress {
		if step.ID == "fileconflict-check" && step.Done == "1" {
			return true
		}
	}
	return false
}

func parseZypperXML(b []byte) (zStream, error) {
	var s zStream
	// zypper prints the stream after an XML declaration; anything before
	// the first '<' is not XML.
	if i := strings.IndexByte(string(b), '<'); i > 0 {
		b = b[i:]
	}
	err := xml.Unmarshal(b, &s)
	return s, err
}

// zypperInfoExit: 100 and 101 are zypper's "updates (security updates) are
// needed", informational exits of a successful listing.
func zypperInfoExit(code int) bool { return code == 0 || code == 100 || code == 101 }

func (z *zypperAdapter) base(extra ...string) []string {
	return append([]string{"--non-interactive", "--no-refresh", "--xmlout"}, extra...)
}

// Refresh: zypper refresh. Exit 106 is "some repositories were skipped
// because of an error": a failure, not a success.
func (z *zypperAdapter) Refresh(ctx context.Context) RefreshInfo {
	at := z.e.now().Format("2006-01-02T15:04:05Z")
	ri := RefreshInfo{At: &at, Errors: []string{}}
	res, err := z.e.run(ctx, ToolZypper, "--non-interactive", "--xmlout", "refresh")
	if err != nil {
		ri.Errors = append(ri.Errors, err.Error())
		ri.OK = ptr(false)
		return ri
	}
	if s, perr := parseZypperXML(res.Stdout); perr == nil {
		for _, m := range s.Messages {
			if m.Type == "error" || m.Type == "warning" && strings.Contains(strings.ToLower(m.Text), "skipping repository") {
				ri.Errors = append(ri.Errors, strings.TrimSpace(m.Text))
			}
		}
	}
	if res.Err != nil {
		ri.Errors = append(ri.Errors, res.Err.Error())
	}
	if res.Exit != 0 && len(ri.Errors) == 0 {
		ri.Errors = append(ri.Errors, "zypper refresh exited "+strconv.Itoa(res.Exit))
	}
	ri.Errors = capLines(ri.Errors, 20)
	ri.OK = ptr(res.Err == nil && res.Exit == 0 && len(ri.Errors) == 0)
	return ri
}

var zConflictRE = regexp.MustCompile(`^\s+(\S+?)(?:\.([A-Za-z0-9_]+))? < (\S+)\s*$`)

// patchPackages reads `zypper info -t patch` for the patches named: each
// patch's Conflicts block lists the packages (name.arch < fixed version) it
// updates.
func (z *zypperAdapter) patchPackages(ctx context.Context, names []string) map[string][][2]string {
	out := map[string][][2]string{}
	for i := 0; i < len(names); i += 50 {
		j := i + 50
		if j > len(names) {
			j = len(names)
		}
		res, err := z.e.run(ctx, ToolZypper, append([]string{"--non-interactive", "--no-refresh", "info", "-t", "patch"}, names[i:j]...)...)
		if err != nil || res.Err != nil || res.Exit != 0 {
			continue
		}
		cur, inConf := "", false
		for _, l := range strings.Split(string(res.Stdout), "\n") {
			if strings.HasPrefix(l, "Information for patch ") {
				cur = strings.TrimSuffix(strings.TrimPrefix(l, "Information for patch "), ":")
				inConf = false
				continue
			}
			if strings.HasPrefix(l, "Conflicts") {
				inConf = true
				continue
			}
			if inConf {
				m := zConflictRE.FindStringSubmatch(l)
				if m == nil {
					if !strings.HasPrefix(l, " ") {
						inConf = false
					}
					continue
				}
				if strings.HasPrefix(m[1], "srcpackage:") {
					continue
				}
				out[cur] = append(out[cur], [2]string{m[1] + "." + m[2], m[3]})
			}
		}
	}
	return out
}

func (z *zypperAdapter) Upgradable(ctx context.Context) ([]Update, []ScanError) {
	var errs []ScanError
	res, err := z.e.run(ctx, ToolZypper, z.base("list-updates")...)
	if err != nil {
		return nil, []ScanError{{ErrToolMissing, err.Error()}}
	}
	s, perr := parseZypperXML(res.Stdout)
	if res.Err != nil || !zypperInfoExit(res.Exit) || perr != nil {
		return nil, []ScanError{{ErrListFailed, "zypper list-updates: " + errFromResult("zypper", res).Error()}}
	}
	// Security: the needed security patches and the packages they fix.
	type fix struct {
		patch string
		sev   *string
		cves  []string
		evr   string
	}
	fixes := map[string][]fix{}
	secOK := false
	pr, err := z.e.run(ctx, ToolZypper, z.base("list-patches", "--category", "security")...)
	if err == nil && pr.Err == nil && zypperInfoExit(pr.Exit) {
		if ps, perr := parseZypperXML(pr.Stdout); perr == nil {
			secOK = true
			var names []string
			byName := map[string]zUpdate{}
			for _, p := range ps.Updates {
				if p.Kind == "patch" && ValidPackageName(p.Name) {
					names = append(names, p.Name)
					byName[p.Name] = p
				}
			}
			sort.Strings(names)
			for patch, pkgs := range z.patchPackages(ctx, names) {
				p := byName[patch]
				var cves []string
				for _, is := range p.Issues {
					if is.Type == "cve" {
						id := is.ID
						if !strings.HasPrefix(id, "CVE-") {
							id = "CVE-" + id
						}
						if cveRE.MatchString(id) {
							cves = append(cves, id)
						}
					}
				}
				for _, pk := range pkgs {
					fixes[pk[0]] = append(fixes[pk[0]], fix{patch: patch, sev: normSeverity(p.Severity), cves: cves, evr: pk[1]})
				}
			}
		}
	}
	if !secOK {
		errs = append(errs, ScanError{ErrSecurityUnknown, "zypper list-patches --category security failed; every update's security is unknown"})
	}
	holds, herr := z.Holds(ctx)
	held := map[string]bool{}
	for _, h := range holds {
		held[h.Name] = true
	}
	noInfo := map[string]bool{}
	var ups []Update
	for _, u := range s.Updates {
		if u.Kind != "" && u.Kind != "package" {
			continue
		}
		up := Update{Name: u.Name, Arch: u.Arch, Candidate: u.Edition, Repo: u.Source.Alias, Held: held[u.Name]}
		if u.EditionOld != "" {
			up.Installed = ptr(u.EditionOld)
		}
		if u.Source.URL != "" {
			up.Origin = ptr(u.Source.URL)
		}
		if secOK {
			if has := z.e.cacheHas("/var/cache/zypp/raw", up.Repo, "updateinfo"); has != nil && *has {
				up.Security = ptr(false)
				best := 0
				for _, f := range append(append([]fix{}, fixes[up.Name+"."+up.Arch]...), fixes[up.Name+"."]...) {
					// The patch fixes this package at f.evr; the candidate
					// reaches it and the installed version does not.
					if CompareRPM(f.evr, up.Candidate) > 0 || (up.Installed != nil && CompareRPM(f.evr, *up.Installed) <= 0) {
						continue
					}
					up.Security = ptr(true)
					up.Advisories = appendAdv(up.Advisories, f.patch)
					for _, c := range f.cves {
						up.CVEs = appendUnique(up.CVEs, c)
					}
					if f.sev != nil && sevRank[*f.sev] > best {
						best = sevRank[*f.sev]
						up.Severity = f.sev
					}
				}
			} else {
				noInfo[up.Repo] = true
			}
		}
		z.e.classify(&up)
		ups = append(ups, up)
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
	sort.Slice(ups, func(i, j int) bool { return ups[i].Name+"."+ups[i].Arch < ups[j].Name+"."+ups[j].Arch })
	return ups, errs
}

// Holds reads /etc/zypp/locks (zypper addlock writes it). No file means no
// lock.
func (z *zypperAdapter) Holds(ctx context.Context) ([]Hold, *ScanError) {
	out := []Hold{}
	t, ok := readText(z.e.Sys, "/etc/zypp/locks")
	if !ok {
		return out, nil
	}
	for _, stanza := range regexp.MustCompile(`\n\s*\n`).Split(t, -1) {
		kind := "package"
		name := ""
		for _, l := range strings.Split(stanza, "\n") {
			l = strings.TrimSpace(l)
			switch {
			case strings.HasPrefix(l, "type:"):
				kind = strings.TrimSpace(strings.TrimPrefix(l, "type:"))
			case strings.HasPrefix(l, "solvable_name:"):
				name = strings.TrimSpace(strings.TrimPrefix(l, "solvable_name:"))
			}
		}
		if kind == "package" && ValidPackageName(name) {
			out = append(out, Hold{Name: name, Kind: HoldZypperLock})
		}
	}
	return dedupeHolds(out), nil
}

func zypperSpecs(specs []PkgSpec) []string {
	var out []string
	for _, p := range specs {
		s := p.Name()
		if p.Arch() != "" {
			s += "." + p.Arch()
		}
		if p.Version() != "" {
			s += "=" + p.Version()
		}
		out = append(out, s)
	}
	return out
}

func (z *zypperAdapter) Simulate(ctx context.Context, req SimRequest) (Simulation, error) {
	var args []string
	if len(req.Packages) == 0 {
		args = z.base("update", "--dry-run")
	} else {
		args = append(z.base("install", "--dry-run"), zypperSpecs(req.Packages)...)
	}
	c, err := newCmd(z.e.Sys, ToolZypper, args...)
	if err != nil {
		return Simulation{}, &SimError{Code: ErrToolMissing, Message: err.Error()}
	}
	res := z.e.Run.Run(ctx, c)
	sim := Simulation{Argv: c.Argv(), Removals: []string{}}
	s, perr := parseZypperXML(res.Stdout)
	if res.Err != nil || res.Exit != 0 || perr != nil || !s.dryRunComplete() {
		return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult("zypper --dry-run", res).Error()}
	}
	var unexpected []string
	for _, sum := range s.Summary {
		for _, v := range sum.Upgrade {
			if v.Type == "package" || v.Type == "" {
				op := SimOp{Op: "upgrade", Name: v.Name, Arch: v.Arch, To: v.Edition, Repo: v.Repository}
				if v.EditionOld != "" {
					op.From = ptr(v.EditionOld)
				}
				sim.Ops = append(sim.Ops, op)
			}
		}
		for _, v := range sum.Install {
			if v.Type == "package" || v.Type == "" {
				sim.Ops = append(sim.Ops, SimOp{Op: "install", Name: v.Name, Arch: v.Arch, To: v.Edition, Repo: v.Repository})
			}
		}
		for _, v := range sum.Remove {
			sim.Removals = append(sim.Removals, v.Name)
		}
		for _, l := range [][]zSolvable{sum.Downgrade, sum.Reinstall, sum.ChangeArch, sum.Vendor} {
			for _, v := range l {
				unexpected = append(unexpected, "change "+v.Name+" (downgrade, reinstall, architecture or vendor change)")
			}
		}
	}
	return checkSim(sim, unexpected)
}

func zypperOpSpecs(ops []TxnOp) ([]string, error) {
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
	return zypperSpecs(specs), nil
}

// InstallArgv: zypper install of the approved editions, without a refresh
// (refreshing is its own action, and the simulation read the same
// metadata). Signature checks stay as the repositories configure them.
func (z *zypperAdapter) InstallArgv(ops []TxnOp) (Cmd, error) {
	sp, err := zypperOpSpecs(ops)
	if err != nil {
		return Cmd{}, err
	}
	c, err := buildCmd(ToolZypper, ToolPaths[ToolZypper][0], append([]string{"--non-interactive", "--no-refresh", "install"}, sp...))
	c.Install = true
	return c, err
}

func (z *zypperAdapter) DownloadArgv(ops []TxnOp) (Cmd, error) {
	sp, err := zypperOpSpecs(ops)
	if err != nil {
		return Cmd{}, err
	}
	c, err := buildCmd(ToolZypper, ToolPaths[ToolZypper][0], append([]string{"--non-interactive", "--no-refresh", "install", "--download-only"}, sp...))
	c.Install = true
	return c, err
}

// Reboot: zypper needs-rebooting exits 102 when a reboot is needed and 0
// when it is not; /run/reboot-needed is what libzypp writes.
func (z *zypperAdapter) Reboot(ctx context.Context) RebootInfo {
	ctr := z.e.Det.Virt.Container == nil || *z.e.Det.Virt.Container
	if exists(z.e.Sys, "/run/reboot-needed") {
		return RebootInfo{Required: ptr(true), Mechanism: "/run/reboot-needed", Reason: ptr("an installed update asked for a reboot")}
	}
	if res, err := z.e.run(ctx, ToolZypper, "needs-rebooting"); err == nil && res.Err == nil && !ctr {
		switch res.Exit {
		case 0:
			return RebootInfo{Required: ptr(false), Mechanism: "zypper needs-rebooting"}
		case 102:
			return RebootInfo{Required: ptr(true), Mechanism: "zypper needs-rebooting", Reason: ptr("zypper needs-rebooting: core libraries or the kernel were updated")}
		}
	}
	return z.e.kernelReboot()
}

// RestartServices: zypper ps -sss prints only the services using deleted
// files (it needs lsof).
func (z *zypperAdapter) RestartServices(ctx context.Context) ([]string, *ScanError) {
	res, err := z.e.run(ctx, ToolZypper, "ps", "-sss")
	if err != nil || res.Err != nil || res.Exit != 0 {
		return nil, &ScanError{ErrRestartUnknown, "zypper ps failed (lsof missing?); services needing a restart are unknown"}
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

func (z *zypperAdapter) LockFiles() []LockFile {
	return append(rpmLockFiles(), LockFile{Path: "/run/zypp.pid", PIDFile: true}, LockFile{Path: "/var/run/zypp.pid", PIDFile: true})
}

func (z *zypperAdapter) DBHealthy(ctx context.Context) *bool { return rpmDBHealthy(ctx, z.e) }

// Repos reads /etc/zypp/repos.d. libzypp checks signatures unless a
// repository (or zypp.conf) turns gpgcheck off.
func (z *zypperAdapter) Repos(ctx context.Context) []TxnRepo {
	def := true
	if t, ok := readText(z.e.Sys, "/etc/zypp/zypp.conf"); ok {
		if v, ok := iniBool(iniSections(t)["main"]["gpgcheck"]); ok {
			def = v
		}
	}
	var out []TxnRepo
	for id, kv := range readIniDir(z.e.Sys, "/etc/zypp/repos.d", ".repo") {
		if v, ok := iniBool(kv["enabled"]); ok && !v {
			continue
		}
		signed := def
		if v, ok := iniBool(kv["gpgcheck"]); ok {
			signed = v
		}
		out = append(out, TxnRepo{ID: id, Origin: kv["baseurl"], Signed: signed})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
