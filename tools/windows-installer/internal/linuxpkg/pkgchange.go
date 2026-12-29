package linuxpkg

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Installing a package that is not there, or removing one (0.315,
// pm.linux-new-package-install; changed in 0.315.0 at the owner's decision of
// 2026-12-28): linux.software.install@1 and linux.software.uninstall@1.
//
// The update path (txnrun.go) never removes a package and never installs one
// that is not a dependency of an upgrade; that stays as it is. This file is
// the one other way the worker changes packages, and it is narrower still:
// one package, named with its exact edition (version) in the signed plan,
// through its own simulation, which refuses anything but
//
//	install  new packages only (the named one, at exactly that edition, and
//	         its new dependencies): no upgrade, downgrade, reinstall or removal
//	         of anything already installed;
//	remove   exactly the named package, installed now at exactly that edition,
//	         and nothing else (a package another one depends on is refused,
//	         as is any automatic removal of its dependencies).
//
// A package that is protected (NeverChanged: the kernel, the package manager,
// the bootloaders, the init system and the C library, a Proxmox VE node's
// platform, RustDesk and Rem0te's own) is refused both ways, and a removal of
// one the package manager calls essential or required (dpkg's Essential and
// Priority, DNF's protected_packages) is refused too. The commands are the
// adapter's fixed argv through the one exec site (ExecRunner), no shell; the
// package and edition reach the argv only through NewPkgSpec. Success is read
// from the package database afterwards, never from an exit code. APK is
// refused: it can pin a chosen version only by writing it into /etc/apk/world.

// Change operations.
const (
	ChangeInstall = "install"
	ChangeRemove  = "remove"
)

// Error codes a change reports, in addition to the transaction's.
const (
	ErrPackageProtected = "package_protected"
	ErrPackageNeeded    = "package_needed_by_system"
	ErrAlreadyInstalled = "package_already_installed"
	ErrNotInstalled     = "package_not_installed"
	ErrEditionChanged   = "edition_changed"
	ErrChangeTooWide    = "change_too_wide"
)

// neverChangedNames are refused by name on every package manager: the init
// system, the C library and the shells and tools a system cannot work
// without, the remote-support client and Rem0te's own packages.
var neverChangedNames = map[string]bool{
	"systemd": true, "systemd-sysv": true, "init": true, "sysvinit-core": true, "openrc": true,
	"libc6": true, "libc-bin": true, "glibc": true, "glibc-common": true, "musl": true,
	"coreutils": true, "util-linux": true, "busybox": true,
	"base-files": true, "base-passwd": true, "filesystem": true, "setup": true, "login": true, "passwd": true, "shadow-utils": true,
	"openssh-server": true, "openssh": true, "sudo": true, "ca-certificates": true, "gnupg": true, "debian-archive-keyring": true,
	"rustdesk": true,
}

var neverChangedPrefixes = []string{"rem0te", "rustdesk", "linux-libc", "systemd-", "libsystemd"}

// NeverChanged reports a package this action never installs or removes:
// the kernel and IsProtected's infrastructure (the package manager, the
// bootloaders, a Proxmox VE node's platform), and neverChangedNames.
func NeverChanged(pm PMKind, name string, proxmox bool) bool {
	if neverChangedNames[name] || IsKernelPackage(pm, name) || IsProtected(pm, name, proxmox) {
		return true
	}
	for _, p := range neverChangedPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// ChangeSim is a change's simulation: the packages it would install and the
// ones it would remove, sorted.
type ChangeSim struct {
	Installs []SimOp
	Removals []string
	Argv     []string
}

var dnfFailRE = regexp.MustCompile(`(?m)^\s*(Error|Problem)\b`)

// changeSpec is the plan's package as the package manager names it: with its
// edition for an install, and, where the package manager accepts one, for a
// removal too.
func changeSpec(name, edition string) (PkgSpec, error) {
	if edition == "" {
		return PkgSpec{}, &TokenError{"version", edition}
	}
	return NewPkgSpec(name, edition, "")
}

// changeArgs is the argv after the tool for the simulation (sim) or the
// change itself. The two differ only in the simulation flag.
func changeArgs(pm PMKind, op string, p PkgSpec, sim bool) (Tool, []string, error) {
	switch pm {
	case PMApt:
		if op == ChangeInstall {
			if sim {
				return ToolAptGet, append([]string{"-s", "-q", "install"}, aptPkgArgs([]PkgSpec{p})...), nil
			}
			return ToolAptGet, append([]string{"-y", "-q", "--no-remove", "install"}, aptPkgArgs([]PkgSpec{p})...), nil
		}
		if sim {
			return ToolAptGet, []string{"-s", "-q", "remove", p.Name()}, nil
		}
		return ToolAptGet, []string{"-y", "-q", "remove", p.Name()}, nil
	case PMDnf4, PMDnf5:
		t := ToolDnf
		if pm == PMDnf5 {
			t = ToolDnf5
		}
		verb := "install"
		if op == ChangeRemove {
			verb = "remove"
		}
		flag := "-y"
		if sim {
			flag = "--assumeno"
		}
		return t, append([]string{flag, verb}, dnfSpecs([]PkgSpec{p})...), nil
	case PMZypper:
		if op == ChangeInstall {
			if sim {
				return ToolZypper, append([]string{"--non-interactive", "--no-refresh", "--xmlout", "install", "--dry-run"}, zypperSpecs([]PkgSpec{p})...), nil
			}
			return ToolZypper, append([]string{"--non-interactive", "--no-refresh", "install"}, zypperSpecs([]PkgSpec{p})...), nil
		}
		if sim {
			return ToolZypper, []string{"--non-interactive", "--no-refresh", "--xmlout", "remove", "--dry-run", p.Name()}, nil
		}
		return ToolZypper, []string{"--non-interactive", "--no-refresh", "remove", p.Name()}, nil
	}
	return "", nil, &SimError{Code: ErrNotSupportedByPM, Message: string(pm) + " cannot install or remove one chosen package at a pinned edition here (APK pins a version only by writing it into /etc/apk/world)"}
}

// SimulateChange simulates installing or removing one package and returns
// what it would do. It changes nothing; ChangeAllowed decides whether that
// is inside the plan.
func SimulateChange(ctx context.Context, e Env, op string, p PkgSpec) (ChangeSim, error) {
	t, args, err := changeArgs(e.Det.PM, op, p, true)
	if err != nil {
		return ChangeSim{}, err
	}
	c, err := newCmd(e.Sys, t, args...)
	if err != nil {
		return ChangeSim{}, &SimError{Code: ErrToolMissing, Message: err.Error()}
	}
	res := e.Run.Run(ctx, c)
	sim := ChangeSim{Argv: c.Argv(), Installs: []SimOp{}, Removals: []string{}}
	var unexpected []string
	switch e.Det.PM {
	case PMApt:
		if res.Err != nil || res.Exit != 0 {
			return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult("apt-get -s", res).Error()}
		}
		inst, rem := parseAptSim(res.Stdout)
		sim.Removals = append(sim.Removals, rem...)
		for _, l := range inst {
			op := SimOp{Op: "install", Name: l.Name, Arch: l.Arch, From: l.From, To: l.To}
			if len(l.Releases) > 0 {
				op.Repo = l.Releases[0].Raw
			}
			if l.From != nil {
				unexpected = append(unexpected, "change the installed "+l.Name)
				continue
			}
			sim.Installs = append(sim.Installs, op)
		}
	case PMDnf4, PMDnf5:
		all := append(append([]byte{}, res.Stdout...), res.Stderr...)
		if res.Err != nil || dnfFailRE.Match(all) || (res.Exit != 0 && res.Exit != 1) {
			return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult(string(t)+" --assumeno", res).Error()}
		}
		ops, rem, unx, nothing := parseDnfTransaction(res.Stdout)
		if len(ops) == 0 && len(rem) == 0 && len(unx) == 0 && !nothing && res.Exit != 0 {
			return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult(string(t)+" --assumeno", res).Error()}
		}
		unexpected = append(unexpected, unx...)
		sim.Removals = append(sim.Removals, rem...)
		for _, o := range ops {
			if o.Op != "install" {
				unexpected = append(unexpected, "change the installed "+o.Name)
				continue
			}
			sim.Installs = append(sim.Installs, o)
		}
	case PMZypper:
		s, perr := parseZypperXML(res.Stdout)
		if res.Err != nil || res.Exit != 0 || perr != nil || !s.dryRunComplete() {
			return sim, &SimError{Code: ErrSimulationFailed, Message: errFromResult("zypper --dry-run", res).Error()}
		}
		for _, sum := range s.Summary {
			for _, v := range sum.Install {
				if v.Type == "package" || v.Type == "" {
					sim.Installs = append(sim.Installs, SimOp{Op: "install", Name: v.Name, Arch: v.Arch, To: v.Edition, Repo: v.Repository})
				}
			}
			for _, v := range sum.Remove {
				sim.Removals = append(sim.Removals, v.Name)
			}
			for _, l := range [][]zSolvable{sum.Upgrade, sum.Downgrade, sum.Reinstall, sum.ChangeArch, sum.Vendor} {
				for _, v := range l {
					unexpected = append(unexpected, "change the installed "+v.Name)
				}
			}
		}
	}
	sort.Strings(sim.Removals)
	sort.Slice(sim.Installs, func(i, j int) bool { return sim.Installs[i].Name < sim.Installs[j].Name })
	if len(unexpected) > 0 {
		sort.Strings(unexpected)
		return sim, &SimError{Code: ErrSimulationOp, Message: "the change would " + strings.Join(capStrings(unexpected, 10), ", ") + "; only new packages are installed, and only the named one is removed"}
	}
	for _, o := range sim.Installs {
		if !ValidPackageName(o.Name) || !ValidVersion(o.To) || (o.Arch != "" && !ValidArch(o.Arch)) {
			return sim, &SimError{Code: ErrInvalidToken, Message: "the package manager named a package or version outside the token rules"}
		}
	}
	for _, n := range sim.Removals {
		if !ValidPackageName(n) {
			return sim, &SimError{Code: ErrInvalidToken, Message: "the package manager named a package outside the token rules"}
		}
	}
	return sim, nil
}

// ChangeAllowed decides whether a simulation is exactly what the plan names:
// an install adds the named package at its edition and only new packages,
// none of them protected or a kernel; a removal removes the named package and
// nothing else. The empty string is allowed; anything else is the reason.
func ChangeAllowed(pm PMKind, op, name, edition string, proxmox bool, sim ChangeSim) (code, detail string) {
	if op == ChangeRemove {
		if len(sim.Installs) > 0 {
			return ErrChangeTooWide, "removing " + name + " would install packages"
		}
		if len(sim.Removals) != 1 || sim.Removals[0] != name {
			others := []string{}
			for _, r := range sim.Removals {
				if r != name {
					others = append(others, r)
				}
			}
			if len(others) > 0 {
				return ErrChangeTooWide, "removing " + name + " would also remove " + strings.Join(capStrings(others, 20), ", ") + " (they depend on it, or are its unused dependencies); only the named package is ever removed"
			}
			return ErrNotInstalled, "the package manager would not remove " + name
		}
		return "", ""
	}
	if len(sim.Removals) > 0 {
		return ErrSimulationRemoves, "installing " + name + " would remove " + strings.Join(capStrings(sim.Removals, 20), ", ")
	}
	if len(sim.Installs) > MaxTxnOps {
		return ErrChangeTooWide, fmt.Sprintf("installing %s would add %d packages; at most %d", name, len(sim.Installs), MaxTxnOps)
	}
	found := false
	for _, o := range sim.Installs {
		if o.Name == name {
			if !SameVersion(pm, o.To, edition) {
				return ErrCandidateChanged, fmt.Sprintf("the package manager resolves %s to %s, not the approved %s", name, o.To, edition)
			}
			found = true
			continue
		}
		if NeverChanged(pm, o.Name, proxmox) {
			return ErrPackageProtected, "installing " + name + " would also install " + o.Name + ", a kernel or infrastructure package that is installed only through the update path"
		}
	}
	if !found {
		return ErrCandidateChanged, "the package manager would not install " + name + " " + edition
	}
	return "", ""
}

// neededBySystem reports a package the package manager itself calls
// essential or required (dpkg's Essential: yes and Priority: required; DNF's
// protected_packages, including /etc/dnf/protected.d). Unknown is needed.
func (t TxnEnv) neededBySystem(ctx context.Context, name string) (bool, string) {
	switch t.Env.Det.PM {
	case PMApt:
		a := &aptAdapter{t.Env}
		got, err := a.installed(ctx)
		if err != nil {
			return true, "dpkg's essential and priority flags could not be read"
		}
		if i, ok := got[name]; ok && (i.Essential || i.Priority == "required") {
			return true, "dpkg marks " + name + " essential or of required priority"
		}
	case PMDnf4, PMDnf5:
		d := &dnfAdapter{e: t.Env, five: t.Env.Det.PM == PMDnf5}
		if d.protectedNames()[name] {
			return true, "DNF lists " + name + " in protected_packages"
		}
	}
	return false, ""
}

// Change installs or removes exactly one package at exactly the plan's
// edition, or refuses and runs nothing. In order: the plan's tokens and the
// protection rules; the package database (an install of a package already
// there, or a removal of one at another edition, is refused); the lock (waited
// for a bounded time), free space and inodes, the package database's health
// and any automatic updater; a hold is respected; the simulation must be
// exactly the plan (ChangeAllowed); then the adapter's argv, and the package
// database again, which alone decides success.
func (t TxnEnv) Change(ctx context.Context, op, name, edition string) TxnOutcome {
	pm := t.Env.Det.PM
	proxmox := t.Env.Det.Proxmox != nil
	if op != ChangeInstall && op != ChangeRemove {
		return refuseTxn(ErrInvalidToken, "the operation is install or remove")
	}
	spec, err := changeSpec(name, edition)
	if err != nil {
		return refuseTxn(ErrInvalidToken, err.Error())
	}
	if NeverChanged(pm, name, proxmox) {
		return refuseTxn(ErrPackageProtected, name+" is a kernel, infrastructure, remote-support or Rem0te package; this action never "+op+"s it")
	}
	if _, _, err := changeArgs(pm, op, spec, false); err != nil {
		code := ErrNotSupportedByPM
		if se, ok := err.(*SimError); ok {
			code = se.Code
		}
		return refuseTxn(code, err.Error())
	}
	before, err := ReadInstalled(ctx, t.Env)
	if err != nil {
		return refuseTxn(ErrPMDbUnreadable, "the package database could not be read, so nothing can be checked; nothing ran: "+err.Error())
	}
	have := before.Version(name, "")
	out := TxnOutcome{Before: []PkgVersion{{Name: name, Version: have}}}
	if op == ChangeInstall && have != nil {
		r := refuseTxn(ErrAlreadyInstalled, name+" is already installed ("+*have+"); a newer version comes through the update path; nothing ran")
		r.Before = out.Before
		return r
	}
	if op == ChangeRemove {
		if have == nil {
			r := refuseTxn(ErrNotInstalled, name+" is not installed (or is installed for more than one architecture); nothing ran")
			r.Before = out.Before
			return r
		}
		if !SameVersion(pm, *have, edition) {
			r := refuseTxn(ErrEditionChanged, name+" is installed at "+*have+", not the approved "+edition+"; nothing ran")
			r.Before = out.Before
			return r
		}
		if need, why := t.neededBySystem(ctx, name); need {
			r := refuseTxn(ErrPackageNeeded, why+"; the system needs it, so it is never removed; nothing ran")
			r.Before = out.Before
			return r
		}
	}
	lp, waited := t.waitForLock()
	out.LockWaited = waited
	switch lp.State {
	case LockHeld:
		r := refuseTxn(ErrPMLocked, fmt.Sprintf("the package manager's lock is still held after waiting %s (%s); nothing was deleted or killed, nothing ran", waited, lp.Holder))
		r.LockWaited, r.Before = waited, out.Before
		r.Preflight = []ScanError{{ErrPMLocked, clip("held: "+lp.Holder, 300)}}
		return r
	case LockUnknown:
		r := refuseTxn(ErrLockUnknown, "the package manager's lock state could not be read ("+lp.Holder+"); nothing ran")
		r.Preflight, r.Before = []ScanError{{ErrLockUnknown, clip(lp.Holder, 300)}}, out.Before
		return r
	}
	h := ReadHealth(ctx, t.Env.Sys, t.A)
	pf := Preflight(h, 0, AutoUpdaters(ctx, t.Env))
	sort.SliceStable(pf, func(i, j int) bool { return preflightRank(pf[i].Code) < preflightRank(pf[j].Code) })
	if len(pf) > 0 {
		r := refuseTxn(pf[0].Code, pf[0].Message+"; nothing ran")
		r.Preflight, r.LockWaited, r.Before = pf, waited, out.Before
		return r
	}
	if held, ok := t.heldAmong(ctx, []string{name}); !ok {
		r := refuseTxn(ErrHoldsUnreadable, "the package manager's holds could not be read; nothing ran")
		r.Before = out.Before
		return r
	} else if len(held) > 0 {
		r := refuseTxn(ErrPackageHeld, name+" is held on this computer, and a hold is respected; nothing ran")
		r.Before = out.Before
		return r
	}
	sim, err := SimulateChange(ctx, t.Env, op, spec)
	if err != nil {
		code := ErrSimulationFailed
		if se, ok := err.(*SimError); ok {
			code = se.Code
		}
		r := refuseTxn(code, "the simulation did not resolve the approved change: "+err.Error()+"; nothing ran")
		r.Before = out.Before
		return r
	}
	for _, o := range sim.Installs {
		out.Changes = append(out.Changes, "install "+o.Name+" "+o.To)
	}
	for _, n := range sim.Removals {
		out.Changes = append(out.Changes, "remove "+n)
	}
	if code, why := ChangeAllowed(pm, op, name, edition, proxmox, sim); code != "" {
		r := refuseTxn(code, why+"; nothing ran")
		r.Before, r.Changes = out.Before, capStrings(out.Changes, 50)
		return r
	}
	tool, args, _ := changeArgs(pm, op, spec, false)
	p, rerr := ResolveTool(t.Env.Sys, tool)
	if rerr != nil {
		r := refuseTxn(ErrToolMissing, rerr.Error())
		r.Before = out.Before
		return r
	}
	c, err := buildCmd(tool, p, args)
	if err != nil {
		r := refuseTxn(ErrInvalidToken, err.Error())
		r.Before = out.Before
		return r
	}
	c.Install = true
	res := t.Env.Run.Run(ctx, c)
	ran := res.Err == nil && res.Exit == 0
	after, aerr := ReadInstalled(ctx, t.Env)
	pc := PkgCheck{Name: name, Want: edition}
	ok := false
	if aerr == nil {
		pc.Installed = after.Version(name, "")
		if op == ChangeInstall {
			ok = pc.Installed != nil && SameVersion(pm, *pc.Installed, edition)
		} else {
			ok = pc.Installed == nil
		}
		pc.OK = &ok
		out.After = []PkgVersion{{Name: name, Version: pc.Installed}}
		out.Verified = ptr(ok)
	}
	out.Packages = []PkgCheck{pc}
	out.Changes = capStrings(out.Changes, 50)
	out.RebootRequired = t.A.Reboot(ctx).Required
	if svcs, serr := t.A.RestartServices(ctx); serr == nil {
		out.RestartServices = svcs
	}
	proc := &Recovery{State: "failed", Procedure: RecoveryProcedure(pm)}
	done := map[string]string{ChangeInstall: "installed", ChangeRemove: "removed"}[op]
	switch {
	case aerr != nil:
		out.Outcome, out.Reason, out.Recovery = "uncertain", ErrVerificationUnknown, proc
		out.Detail = clip("the package manager "+exitWords(res)+", but the package database could not be read afterwards, so whether "+name+" is "+done+" is not known: "+aerr.Error(), 480)
	case ran && ok:
		out.Outcome = "succeeded"
		out.Detail = fmt.Sprintf("%s %s %s, verified in the package database (%d package(s) changed)", done, name, edition, len(sim.Installs)+len(sim.Removals))
	case !ran:
		out.Outcome, out.Reason, out.Recovery = "failed", ErrPMFailed, proc
		out.Detail = clip("the package manager "+exitWords(res)+": "+errFromResult(string(c.Tool), res).Error(), 480)
	default:
		out.Outcome, out.Reason, out.Recovery = "failed", ErrVerificationFailed, proc
		out.Detail = "the package manager exited 0, but the package database does not show " + name + " " + done + "; an exit code is not success"
	}
	return out
}

// ChangeInterrupted describes the computer after a change that was running
// when the worker stopped: the package's state in the database now. It only
// reads; nothing is re-run or repaired.
func (t TxnEnv) ChangeInterrupted(ctx context.Context, op, name, edition string) TxnOutcome {
	out := t.Interrupted(ctx, nil)
	if !ValidPackageName(name) || !ValidVersion(edition) {
		return out
	}
	if db, err := ReadInstalled(ctx, t.Env); err == nil {
		v := db.Version(name, "")
		ok := (op == ChangeInstall && v != nil && SameVersion(t.Env.Det.PM, *v, edition)) || (op == ChangeRemove && v == nil)
		out.Packages = []PkgCheck{{Name: name, Want: edition, Installed: v, OK: &ok}}
		out.After = []PkgVersion{{Name: name, Version: v}}
		out.Verified = ptr(ok)
	}
	return out
}
