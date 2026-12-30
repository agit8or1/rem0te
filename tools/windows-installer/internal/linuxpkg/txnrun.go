package linuxpkg

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Running a transaction (0.259, §261, linux.packages.*): the steps the
// Linux management worker takes for a preview, a download, an install, a
// verification and a repository refresh, over the adapters. The worker's
// action layer (internal/action) has already verified the signed plan, the
// pause and the revocations before any of this runs.
//
// An install, in order:
//
//  1. The approved manifest must verify (its manifestSha256 is the hash of
//     the rest) and name this computer and its enrolment identity.
//  2. Preflight, in the programme's order: the package manager's lock (a
//     held lock is waited for, a bounded time, then refused pm_locked;
//     nothing is deleted and no process is signalled), free space and
//     inodes against the download size, the package database's health,
//     then any automatic updater running now.
//  3. A package the approval names that is now held on the computer is
//     refused: a hold is respected, never overridden.
//  4. Re-simulation: the same request is simulated again and its manifest
//     compared with the approved one (SameTransaction). Any difference in
//     the operations, a version, a repository or its signing, the kernel
//     flag or download-only refuses with transaction_changed, and nothing
//     runs: a new preview and a new approval are needed.
//  5. The package manager runs the approved operations, pinned to their
//     approved versions, through the adapter's argv (no shell), with the
//     bandwidth limit where the package manager has one. It is never
//     killed (ExecRunner): if the plan's window closes while it runs, it
//     finishes.
//  6. The package database is read again. Success is every operation's
//     approved version installed, as the database says; the exit code
//     alone never makes an install succeed.

// Error codes a transaction reports, in addition to the library's.
const (
	ErrPackageHeld         = "package_held"
	ErrHoldsUnreadable     = "holds_unknown"
	ErrCandidateChanged    = "candidate_changed"
	ErrPMDbUnreadable      = "pm_db_unreadable"
	ErrManifestInvalid     = "manifest_invalid"
	ErrManifestWrongDevice = "manifest_wrong_device"
	ErrPMFailed            = "package_manager_failed"
	ErrVerificationFailed  = "verification_failed"
	ErrVerificationUnknown = "verification_unknown"
)

// MaxTxnOps is the most operations one manifest may carry, so a signed plan
// stays inside the envelope bound.
const MaxTxnOps = 200

// Default lock wait: how long a held package-manager lock is waited for
// before an install or download is refused, and how often it is looked at.
const (
	DefaultLockWait = 10 * time.Minute
	DefaultLockPoll = 15 * time.Second
)

// RecoveryProcedure is the technician-reviewed procedure for a package
// manager, an anchor in docs/linux-updates.md. The worker never runs any
// of it (no dpkg --configure -a, no rpm --rebuilddb): it names it.
func RecoveryProcedure(pm PMKind) string {
	switch pm {
	case PMApt:
		return "docs/linux-updates.md#recovery-apt"
	case PMDnf4, PMDnf5, PMYum:
		return "docs/linux-updates.md#recovery-dnf"
	case PMZypper:
		return "docs/linux-updates.md#recovery-zypper"
	case PMApk:
		return "docs/linux-updates.md#recovery-apk"
	}
	return "docs/linux-updates.md#recovery"
}

// PkgWant is one package at one version, as a plan names it.
type PkgWant struct {
	Name    string `json:"name"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
}

// PkgVersion is a package and the version installed (nil: not installed).
type PkgVersion struct {
	Name    string  `json:"name"`
	Arch    string  `json:"arch"`
	Version *string `json:"version"`
}

// PkgCheck is one package checked against the package database.
type PkgCheck struct {
	Name      string  `json:"name"`
	Arch      string  `json:"arch"`
	Want      string  `json:"want"`
	Installed *string `json:"installed"`
	OK        *bool   `json:"ok"`
}

// Recovery says a transaction did not finish cleanly and where the
// technician's procedure is.
type Recovery struct {
	State     string `json:"state"` // interrupted, failed
	Procedure string `json:"procedure"`
}

// RefreshResult is a refresh, whole and per repository.
type RefreshResult struct {
	OK     *bool         `json:"ok"`
	At     *string       `json:"at"`
	Repos  []RepoRefresh `json:"repos"`
	Errors []string      `json:"errors"`
}

// TxnOutcome is what one step did. Outcome is the action result's word:
// succeeded, failed, refused (nothing ran) or uncertain.
type TxnOutcome struct {
	Outcome        string
	Reason         string
	Detail         string
	Manifest       *Manifest
	ManifestSha256 string
	DownloadBytes  *int64
	Changes        []string
	Preflight      []ScanError
	Before         []PkgVersion
	After          []PkgVersion
	Packages       []PkgCheck
	Verified       *bool
	// VerifiedBy says what Verified was read from: "" is the package
	// database; "package-cache" (0.300) is a download checked in the cache.
	VerifiedBy      string
	RebootRequired  *bool
	RestartServices []string // nil: unknown
	Recovery        *Recovery
	Bandwidth       *BandwidthInfo
	LockWaited      time.Duration
	Refresh         *RefreshResult
}

// TxnEnv is what a transaction runs with: the machine, its adapter, and
// what this computer is called.
type TxnEnv struct {
	Env        Env
	A          Adapter
	EndpointID string
	Identity   string
	// Sleep waits between lock probes (time.Sleep by default; tests).
	Sleep    func(time.Duration)
	LockWait time.Duration
	LockPoll time.Duration
}

func (t TxnEnv) now() time.Time { return t.Env.now() }

func (t TxnEnv) meta(downloadOnly bool) ManifestMeta {
	return ManifestMeta{
		EndpointID: t.EndpointID, Identity: t.Identity, PM: t.Env.Det.PM, OS: t.Env.Det.OS, Arch: t.Env.Det.Arch,
		DownloadOnly: downloadOnly, SimulatedAt: t.now().Format("2006-01-02T15:04:05Z"),
	}
}

func refuseTxn(code, detail string) TxnOutcome {
	return TxnOutcome{Outcome: "refused", Reason: code, Detail: clip(detail, 480)}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// specs turns wanted packages into validated specs; the version is named
// only where the package manager can select one (APK cannot: its version is
// compared afterwards instead).
func (t TxnEnv) specs(ws []PkgWant) ([]PkgSpec, error) {
	vs := t.A.Caps().VersionSelect
	out := make([]PkgSpec, 0, len(ws))
	for _, w := range ws {
		v := w.Version
		if !vs {
			v = ""
		}
		arch := w.Arch
		if arch == "all" || arch == "noarch" {
			arch = ""
		}
		p, err := NewPkgSpec(w.Name, v, arch)
		if err != nil {
			return nil, err
		}
		if w.Version != "" && !ValidVersion(w.Version) {
			return nil, &TokenError{"version", w.Version}
		}
		out = append(out, p)
	}
	return out, nil
}

func sameArch(want, got string) bool {
	return want == got || want == "" || got == "" || want == "all" || got == "all" || want == "noarch" || got == "noarch"
}

// heldAmong names the wanted packages held on this computer now. ok is
// false when the holds could not be read.
func (t TxnEnv) heldAmong(ctx context.Context, names []string) (held []string, ok bool) {
	hs, herr := t.A.Holds(ctx)
	if herr != nil {
		return nil, false
	}
	set := map[string]bool{}
	for _, h := range hs {
		set[h.Name] = true
	}
	for _, n := range names {
		if set[n] {
			held = append(held, n)
		}
	}
	sort.Strings(held)
	return held, true
}

// downloadBytes sums the candidate sizes of the operations from the
// package manager's own list; nil when any is unknown.
func (t TxnEnv) downloadBytes(ctx context.Context, ops []TxnOp) *int64 {
	ups, _ := t.A.Upgradable(ctx)
	size := map[string]*int64{}
	for _, u := range ups {
		size[u.Name+"="+u.Candidate] = u.SizeBytes
	}
	var total int64
	for _, o := range ops {
		s, ok := size[o.Name+"="+o.To]
		if !ok || s == nil {
			return nil
		}
		total += *s
	}
	return &total
}

// Preview simulates the wanted packages at their versions and returns the
// exact manifest an approval will bind. It changes nothing.
func (t TxnEnv) Preview(ctx context.Context, want []PkgWant, downloadOnly bool) TxnOutcome {
	if len(want) == 0 || len(want) > MaxTxnOps {
		return TxnOutcome{Outcome: "failed", Reason: ErrInvalidToken, Detail: fmt.Sprintf("a preview names 1 to %d packages", MaxTxnOps)}
	}
	if downloadOnly && !t.A.Caps().DownloadOnly {
		return TxnOutcome{Outcome: "failed", Reason: ErrNotSupportedByPM, Detail: string(t.Env.Det.PM) + " has no download-only staging"}
	}
	sp, err := t.specs(want)
	if err != nil {
		return TxnOutcome{Outcome: "failed", Reason: ErrInvalidToken, Detail: err.Error()}
	}
	names := make([]string, 0, len(want))
	for _, w := range want {
		names = append(names, w.Name)
	}
	if held, ok := t.heldAmong(ctx, names); !ok {
		return TxnOutcome{Outcome: "failed", Reason: ErrHoldsUnreadable, Detail: "the package manager's holds could not be read, so whether any of these is held is unknown"}
	} else if len(held) > 0 {
		return TxnOutcome{Outcome: "failed", Reason: ErrPackageHeld, Detail: "held on this computer, and a hold is respected: " + strings.Join(held, ", ")}
	}
	sim, err := t.A.Simulate(ctx, SimRequest{Packages: sp})
	if err != nil {
		code := ErrSimulationFailed
		if se, ok := err.(*SimError); ok {
			code = se.Code
		}
		return TxnOutcome{Outcome: "failed", Reason: code, Detail: clip(err.Error(), 480)}
	}
	if len(sim.Ops) > MaxTxnOps {
		return TxnOutcome{Outcome: "failed", Reason: ErrSimulationOp, Detail: fmt.Sprintf("the transaction has %d operations; at most %d are allowed in one plan", len(sim.Ops), MaxTxnOps)}
	}
	m, err := NewManifest(t.meta(downloadOnly), sim, t.A.Repos(ctx))
	if err != nil {
		return TxnOutcome{Outcome: "failed", Reason: ErrSimulationRemoves, Detail: err.Error()}
	}
	// Every package asked for must be in the transaction at the version
	// asked for: an inventory older than the repositories is not previewed.
	var moved []string
	for _, w := range want {
		found := false
		for _, o := range m.Ops {
			if o.Name == w.Name && sameArch(w.Arch, o.Arch) {
				found = true
				if !SameVersion(t.Env.Det.PM, o.To, w.Version) {
					moved = append(moved, fmt.Sprintf("%s: %s now resolves to %s", w.Name, w.Version, o.To))
				}
			}
		}
		if !found {
			moved = append(moved, w.Name+": no longer upgradable to "+w.Version)
		}
	}
	out := TxnOutcome{Manifest: &m, ManifestSha256: m.ManifestSha256, DownloadBytes: t.downloadBytes(ctx, m.Ops)}
	if len(moved) > 0 {
		sort.Strings(moved)
		out.Outcome, out.Reason, out.Changes = "failed", ErrCandidateChanged, capStrings(moved, 50)
		out.Detail = "the package manager now resolves a different version than the inventory showed; scan again and preview again"
		return out
	}
	deps := 0
	for _, o := range m.Ops {
		if o.Op == "install" {
			deps++
		}
	}
	out.Outcome = "succeeded"
	out.Detail = fmt.Sprintf("simulated: %d operation(s), %d new dependenc(ies), kernel %v; nothing was changed", len(m.Ops), deps, m.Kernel)
	return out
}

func capStrings(ss []string, n int) []string {
	out := []string{}
	for _, s := range ss {
		if len(out) >= n {
			break
		}
		out = append(out, clip(s, 300))
	}
	return out
}

// preflightRank is the programme's order: lock, disk and inodes, package
// database, then a competing updater.
func preflightRank(code string) int {
	switch code {
	case ErrPMLocked, ErrLockUnknown:
		return 0
	case ErrDiskUnknown, ErrInsufficientDisk:
		return 1
	case ErrInsufficientInode:
		return 2
	case ErrPMDbUnhealthy:
		return 3
	case ErrCompetingUpdater:
		return 4
	}
	return 5
}

// waitForLock waits, a bounded time, for the package manager's lock to be
// free. It only reads (/proc/locks, pid files): it never deletes a lock
// file and never signals the process that holds it.
func (t TxnEnv) waitForLock() (LockProbe, time.Duration) {
	wait, poll := t.LockWait, t.LockPoll
	if wait <= 0 {
		wait = DefaultLockWait
	}
	if poll <= 0 {
		poll = DefaultLockPoll
	}
	sleep := t.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	var waited time.Duration
	for {
		p := ProbeLocks(t.Env.Sys, t.A.LockFiles())
		if p.State != LockHeld || waited >= wait {
			return p, waited
		}
		sleep(poll)
		waited += poll
	}
}

// Execute downloads or installs (as the approved manifest says) exactly the
// approved transaction, or refuses and runs nothing.
func (t TxnEnv) Execute(ctx context.Context, approved Manifest, bandwidthKBps *int) TxnOutcome {
	pm := t.Env.Det.PM
	// 1. The approved manifest.
	if err := approved.Verify(); err != nil {
		return refuseTxn(ErrManifestInvalid, "the approved manifest does not verify: "+err.Error())
	}
	if approved.EndpointID != t.EndpointID || !strings.EqualFold(approved.Identity, t.Identity) {
		return refuseTxn(ErrManifestWrongDevice, "the approved manifest names another computer or another enrolment identity")
	}
	if len(approved.Ops) == 0 || len(approved.Ops) > MaxTxnOps {
		return refuseTxn(ErrManifestInvalid, fmt.Sprintf("the approved manifest has %d operations; 1 to %d are allowed", len(approved.Ops), MaxTxnOps))
	}
	out := TxnOutcome{ManifestSha256: approved.ManifestSha256}
	// 2. Preflight: the lock first, waited for a bounded time.
	lp, waited := t.waitForLock()
	out.LockWaited = waited
	switch lp.State {
	case LockHeld:
		r := refuseTxn(ErrPMLocked, fmt.Sprintf("the package manager's lock is still held after waiting %s (%s); nothing was deleted or killed, nothing ran", waited, lp.Holder))
		r.ManifestSha256, r.LockWaited = approved.ManifestSha256, waited
		r.Preflight = []ScanError{{ErrPMLocked, clip("held: "+lp.Holder, 300)}}
		return r
	case LockUnknown:
		r := refuseTxn(ErrLockUnknown, "the package manager's lock state could not be read ("+lp.Holder+"); nothing ran")
		r.ManifestSha256, r.Preflight = approved.ManifestSha256, []ScanError{{ErrLockUnknown, clip(lp.Holder, 300)}}
		return r
	}
	dl := t.downloadBytes(ctx, approved.Ops)
	out.DownloadBytes = dl
	var need int64
	if dl != nil {
		need = *dl
	}
	h := ReadHealth(ctx, t.Env.Sys, t.A)
	pf := Preflight(h, need, AutoUpdaters(ctx, t.Env))
	sort.SliceStable(pf, func(i, j int) bool { return preflightRank(pf[i].Code) < preflightRank(pf[j].Code) })
	if len(pf) > 0 {
		r := refuseTxn(pf[0].Code, pf[0].Message+"; nothing ran")
		r.ManifestSha256, r.Preflight, r.DownloadBytes, r.LockWaited = approved.ManifestSha256, pf, dl, waited
		return r
	}
	// 3. Holds, read now.
	var upNames []string
	var wants []PkgWant
	for _, o := range approved.Ops {
		if o.Op == "upgrade" {
			upNames = append(upNames, o.Name)
			wants = append(wants, PkgWant{Name: o.Name, Arch: o.Arch, Version: o.To})
		}
	}
	if held, ok := t.heldAmong(ctx, upNames); !ok {
		r := refuseTxn(ErrHoldsUnreadable, "the package manager's holds could not be read; nothing ran")
		r.ManifestSha256 = approved.ManifestSha256
		return r
	} else if len(held) > 0 {
		r := refuseTxn(ErrPackageHeld, "held on this computer since the approval, and a hold is respected: "+strings.Join(held, ", ")+"; nothing ran")
		r.ManifestSha256 = approved.ManifestSha256
		return r
	}
	if len(wants) == 0 {
		return refuseTxn(ErrManifestInvalid, "the approved manifest upgrades nothing")
	}
	// 4. Re-simulate and compare.
	sp, err := t.specs(wants)
	if err != nil {
		return refuseTxn(ErrInvalidToken, err.Error())
	}
	sim, err := t.A.Simulate(ctx, SimRequest{Packages: sp})
	if err != nil {
		code := ErrSimulationFailed
		if se, ok := err.(*SimError); ok {
			code = se.Code
		}
		// A simulation that now removes something or fails is a changed
		// transaction too: nothing runs.
		r := refuseTxn(ErrTransactionChange, "the re-simulation did not resolve the approved transaction ("+code+"): "+err.Error())
		r.ManifestSha256, r.Changes = approved.ManifestSha256, []string{clip(code+": "+err.Error(), 300)}
		return r
	}
	fresh, err := NewManifest(t.meta(approved.DownloadOnly), sim, t.A.Repos(ctx))
	if err != nil {
		r := refuseTxn(ErrTransactionChange, "the re-simulation would remove packages: "+err.Error())
		r.ManifestSha256 = approved.ManifestSha256
		return r
	}
	out.Manifest = &fresh
	if same, diff := SameTransaction(approved, fresh); !same {
		r := refuseTxn(ErrTransactionChange, "the transaction changed since it was approved; nothing ran. Preview it again and approve the new transaction")
		r.ManifestSha256, r.Manifest, r.Changes, r.DownloadBytes = approved.ManifestSha256, &fresh, capStrings(diff, 50), dl
		return r
	}
	// 5. The approved operations, pinned, through the adapter's argv.
	ops := OpsFromManifest(approved)
	var c Cmd
	if approved.DownloadOnly {
		c, err = t.A.DownloadArgv(ops)
	} else {
		c, err = t.A.InstallArgv(ops)
	}
	if err != nil {
		code := ErrInvalidToken
		if se, ok := err.(*SimError); ok {
			code = se.Code
		}
		r := refuseTxn(code, err.Error())
		r.ManifestSha256 = approved.ManifestSha256
		return r
	}
	c, bi := WithBandwidth(pm, c, bandwidthKBps)
	out.Bandwidth = &bi
	if c.Path == "" {
		r := refuseTxn(ErrInvalidToken, "the bandwidth limit could not be applied: "+bi.Note)
		r.ManifestSha256, r.Bandwidth = approved.ManifestSha256, &bi
		return r
	}
	if p, rerr := ResolveTool(t.Env.Sys, c.Tool); rerr != nil {
		r := refuseTxn(ErrToolMissing, rerr.Error())
		r.ManifestSha256 = approved.ManifestSha256
		return r
	} else if p != c.Path {
		inst := c.Install
		if c, err = buildCmd(c.Tool, p, c.Args); err != nil {
			r := refuseTxn(ErrInvalidToken, err.Error())
			r.ManifestSha256 = approved.ManifestSha256
			return r
		}
		c.Install = inst
	}
	var before *InstalledDB
	if !approved.DownloadOnly {
		if before, err = ReadInstalled(ctx, t.Env); err != nil {
			r := refuseTxn(ErrPMDbUnreadable, "the package database could not be read before the install, so the result could not be verified; nothing ran: "+err.Error())
			r.ManifestSha256 = approved.ManifestSha256
			return r
		}
		for _, o := range approved.Ops {
			out.Before = append(out.Before, PkgVersion{Name: o.Name, Arch: o.Arch, Version: before.Version(o.Name, o.Arch)})
		}
	}
	res := t.Env.Run.Run(ctx, c)
	ran := res.Err == nil && res.Exit == 0
	if approved.DownloadOnly {
		if ran {
			// 0.300 (pm.linux-download-cache-verify): each file in the cache.
			checks, v, missing := VerifyCache(t.Env.Sys, pm, ops)
			out.Packages, out.Verified, out.VerifiedBy = checks, v, "package-cache"
			switch {
			case v == nil:
				out.Outcome = "succeeded"
				out.Detail = fmt.Sprintf("downloaded %d package(s); nothing was installed. The package manager's cache could not be read, so the files were not checked one by one: the install re-simulates, and the package manager verifies each package's signature when it installs it", len(ops))
			case *v:
				out.Outcome = "succeeded"
				out.Detail = fmt.Sprintf("downloaded %d package(s) into the package manager's cache and found each file there; nothing was installed. The package manager verifies each package's signature when it installs it", len(ops))
			default:
				out.Outcome, out.Reason = "failed", ErrVerificationFailed
				out.Detail = clip("the package manager exited 0, but "+cacheWords(missing, len(ops))+"; an exit code is not success. Nothing was installed", 480)
			}
		} else {
			out.Outcome, out.Reason = "failed", ErrPMFailed
			out.Detail = clip(errFromResult(string(c.Tool), res).Error(), 480)
		}
		return out
	}
	// 6. Verify against the package database.
	after, aerr := ReadInstalled(ctx, t.Env)
	allOK := aerr == nil
	for _, o := range approved.Ops {
		pc := PkgCheck{Name: o.Name, Arch: o.Arch, Want: o.To}
		if aerr == nil {
			pc.Installed = after.Version(o.Name, o.Arch)
			ok := pc.Installed != nil && SameVersion(pm, *pc.Installed, o.To)
			pc.OK = &ok
			if !ok {
				allOK = false
			}
			out.After = append(out.After, PkgVersion{Name: o.Name, Arch: o.Arch, Version: pc.Installed})
		}
		out.Packages = append(out.Packages, pc)
	}
	if aerr == nil {
		out.Verified = ptr(allOK)
	}
	out.RebootRequired = t.A.Reboot(ctx).Required
	if svcs, serr := t.A.RestartServices(ctx); serr == nil {
		out.RestartServices = svcs
	}
	proc := &Recovery{State: "failed", Procedure: RecoveryProcedure(pm)}
	switch {
	case aerr != nil:
		out.Outcome, out.Reason, out.Recovery = "uncertain", ErrVerificationUnknown, proc
		out.Detail = clip("the package manager "+exitWords(res)+", but the package database could not be read afterwards, so what is installed is not known: "+aerr.Error(), 480)
	case ran && allOK:
		out.Outcome = "succeeded"
		out.Detail = fmt.Sprintf("installed and verified: the package database shows the approved version of all %d package(s)", len(approved.Ops))
	case !ran:
		out.Outcome, out.Reason, out.Recovery = "failed", ErrPMFailed, proc
		out.Detail = clip("the package manager "+exitWords(res)+"; "+verifiedWords(out.Packages)+": "+errFromResult(string(c.Tool), res).Error(), 480)
	default:
		out.Outcome, out.Reason, out.Recovery = "failed", ErrVerificationFailed, proc
		out.Detail = "the package manager exited 0, but the package database does not show the approved version of every package (" + verifiedWords(out.Packages) + "); an exit code is not success"
	}
	return out
}

func exitWords(r Result) string {
	if r.Err != nil {
		return "did not finish (" + clip(r.Err.Error(), 120) + ")"
	}
	return fmt.Sprintf("exited %d", r.Exit)
}

func verifiedWords(ps []PkgCheck) string {
	ok, n := 0, 0
	for _, p := range ps {
		n++
		if p.OK != nil && *p.OK {
			ok++
		}
	}
	return fmt.Sprintf("%d of %d package(s) at the approved version", ok, n)
}

// Verify reads the package database and compares it with the wanted
// versions. It changes nothing.
func (t TxnEnv) Verify(ctx context.Context, want []PkgWant) TxnOutcome {
	if len(want) == 0 || len(want) > MaxTxnOps {
		return TxnOutcome{Outcome: "failed", Reason: ErrInvalidToken, Detail: fmt.Sprintf("a verification names 1 to %d packages", MaxTxnOps)}
	}
	for _, w := range want {
		if !ValidPackageName(w.Name) || !ValidVersion(w.Version) {
			return TxnOutcome{Outcome: "failed", Reason: ErrInvalidToken, Detail: "a package or version outside the token rules"}
		}
	}
	db, err := ReadInstalled(ctx, t.Env)
	if err != nil {
		return TxnOutcome{Outcome: "failed", Reason: ErrPMDbUnreadable, Detail: clip("the package database could not be read: "+err.Error(), 480)}
	}
	out := TxnOutcome{}
	all := true
	for _, w := range want {
		pc := PkgCheck{Name: w.Name, Arch: w.Arch, Want: w.Version, Installed: db.Version(w.Name, w.Arch)}
		ok := pc.Installed != nil && SameVersion(t.Env.Det.PM, *pc.Installed, w.Version)
		pc.OK = &ok
		all = all && ok
		out.Packages = append(out.Packages, pc)
	}
	out.Verified = ptr(all)
	out.RebootRequired = t.A.Reboot(ctx).Required
	if svcs, serr := t.A.RestartServices(ctx); serr == nil {
		out.RestartServices = svcs
	}
	if all {
		out.Outcome, out.Detail = "succeeded", fmt.Sprintf("the package database shows the expected version of all %d package(s)", len(want))
	} else {
		out.Outcome, out.Reason = "failed", ErrVerificationFailed
		out.Detail = "the package database does not show the expected version of every package (" + verifiedWords(out.Packages) + ")"
	}
	return out
}

// Refresh refreshes the repository metadata and reports each repository.
// It is ok only when the package manager said so with no error line.
func (t TxnEnv) Refresh(ctx context.Context) TxnOutcome {
	ri := t.A.Refresh(ctx)
	rr := &RefreshResult{OK: ri.OK, At: ri.At, Repos: RefreshByRepo(t.Env.Det.PM, ri, t.A.Repos(ctx)), Errors: capStrings(ri.Errors, 20)}
	out := TxnOutcome{Refresh: rr}
	failed := 0
	for _, r := range rr.Repos {
		if r.OK != nil && !*r.OK {
			failed++
		}
	}
	if ri.OK != nil && *ri.OK {
		out.Outcome, out.Detail = "succeeded", fmt.Sprintf("refreshed %d repositor(ies)", len(rr.Repos))
		return out
	}
	out.Outcome, out.Reason = "failed", ErrRefreshFailed
	out.Detail = fmt.Sprintf("the refresh failed: %d repositor(ies) reported a failure; the update list may be missing updates", failed)
	return out
}

// Interrupted describes the computer after an install or download that was
// running when the worker stopped. It only reads; the recovery is a
// technician's, never the worker's.
func (t TxnEnv) Interrupted(ctx context.Context, approved *Manifest) TxnOutcome {
	pm := t.Env.Det.PM
	out := TxnOutcome{Outcome: "uncertain", Reason: "interrupted", Recovery: &Recovery{State: "interrupted", Procedure: RecoveryProcedure(pm)}}
	if approved != nil {
		out.ManifestSha256 = approved.ManifestSha256
	}
	h := ReadHealth(ctx, t.Env.Sys, t.A)
	db, err := ReadInstalled(ctx, t.Env)
	if approved != nil && err == nil {
		all := true
		for _, o := range approved.Ops {
			pc := PkgCheck{Name: o.Name, Arch: o.Arch, Want: o.To, Installed: db.Version(o.Name, o.Arch)}
			ok := pc.Installed != nil && SameVersion(pm, *pc.Installed, o.To)
			pc.OK = &ok
			all = all && ok
			out.Packages = append(out.Packages, pc)
			out.After = append(out.After, PkgVersion{Name: o.Name, Arch: o.Arch, Version: pc.Installed})
		}
		if !approved.DownloadOnly {
			out.Verified = ptr(all)
		}
	}
	db1 := "unknown"
	if h.PMDbOK != nil {
		db1 = map[bool]string{true: "reports no unfinished packages", false: "reports unfinished or broken packages"}[*h.PMDbOK]
	}
	out.Detail = "the worker stopped while the package manager was running; it does not run it again and does not repair anything itself. The package database " + db1 + ". A technician follows " + out.Recovery.Procedure
	return out
}
