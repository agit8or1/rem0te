package action

// Installing a new package, or removing one, on Linux (0.315,
// pm.linux-new-package-install): linux.software.install@1 and
// linux.software.uninstall@1, run by the Linux management worker. Changed in
// 0.315.0 at the owner's decision of 2026-12-28.
//
// Parameters are closed: exactly {"name": <package>, "edition": <version>},
// the programme's token rules (the same as linux.packages.*), and nothing
// else. A name this action never touches (NeverChangedName: the kernel, the
// package manager, the bootloaders, the init system and C library, RustDesk,
// Rem0te's own) is refused here, before anything is read, and again by the
// package library (linuxpkg.NeverChanged), which also refuses removing a
// package the package manager calls essential or required. Never direct: two
// approvers always (the precheck refuses a direct plan). One computer. The
// steps (lock, space, holds, the simulation that must be exactly the plan,
// the adapter's fixed argv, the package database afterwards) are
// internal/linuxpkg's TxnEnv.Change, reached through LinuxPackages.Software.
// Nothing here runs a program.

import (
	"fmt"
	"strings"
)

// The two catalog ids.
const (
	LinuxSoftwareInstallAction   = "linux.software.install"
	LinuxSoftwareUninstallAction = "linux.software.uninstall"
)

// LinuxSoftwareKind is the result's linuxPackages.kind for an operation.
func LinuxSoftwareKind(op string) string {
	if op == "remove" {
		return "software_uninstall"
	}
	return "software_install"
}

// neverChangedNames and prefixes: the same list as linuxpkg.NeverChanged's
// own names and as the portal's LINUX_SOFTWARE_NEVER (catalog.ts). The
// library adds the kernel and IsProtected's infrastructure per package
// manager; these are the ones a plan is refused for before anything runs.
var softwareNeverNames = map[string]bool{
	"systemd": true, "systemd-sysv": true, "init": true, "sysvinit-core": true, "openrc": true,
	"libc6": true, "libc-bin": true, "glibc": true, "glibc-common": true, "musl": true,
	"coreutils": true, "util-linux": true, "busybox": true,
	"base-files": true, "base-passwd": true, "filesystem": true, "setup": true, "login": true, "passwd": true, "shadow-utils": true,
	"openssh-server": true, "openssh": true, "ca-certificates": true, "gnupg": true, "debian-archive-keyring": true,
	"rustdesk": true,
	"apt": true, "dpkg": true, "rpm": true, "dnf": true, "dnf5": true, "libdnf": true, "libdnf5": true, "yum": true, "zypper": true, "libzypp": true, "apk-tools": true,
	"kernel": true, "kernel-core": true, "kernel-default": true, "proxmox-ve": true,
}

var softwareNeverPrefixes = []string{"rem0te", "rustdesk", "linux-image", "linux-modules", "linux-signed", "linux-headers", "linux-libc", "kernel-", "pve-", "proxmox-", "grub", "shim", "systemd-", "libsystemd", "efibootmgr"}

// NeverChangedName reports a package name a linux.software.* plan is refused
// for on any computer.
func NeverChangedName(name string) bool {
	if softwareNeverNames[name] {
		return true
	}
	for _, p := range softwareNeverPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// linuxSoftwareParams reads exactly {name, edition} in the token rules.
func linuxSoftwareParams(p map[string]any) (name, edition string, ok bool) {
	if !keysExactly(p, "name", "edition") {
		return "", "", false
	}
	name, _ = p["name"].(string)
	edition, _ = p["edition"].(string)
	if !lpNameRE.MatchString(name) || !lpVersionRE.MatchString(edition) || NeverChangedName(name) {
		return "", "", false
	}
	return name, edition, true
}

func linuxSoftwareParamsOK(p map[string]any) bool {
	_, _, ok := linuxSoftwareParams(p)
	return ok
}

// linuxSoftwarePrecheck: never in direct mode (two approvers always), and a
// package library to act with.
func linuxSoftwarePrecheck(p *Plan, o Options) *Result {
	if p.Policy.Approval != "" {
		return refuse("direct_not_allowed", "installing or removing a Linux package always needs two approvers; it is never signed in direct mode")
	}
	if _, _, ok := linuxSoftwareParams(p.Params); !ok {
		return refuse("params_not_allowed", "the package name or edition is not one this action accepts")
	}
	return needLinuxPkgs(p, o)
}

func linuxSoftware(op string) func(p *Plan, o Options) Result {
	return func(p *Plan, o Options) Result {
		name, edition, _ := linuxSoftwareParams(p.Params)
		journalStep(o, p, op+"ing "+name)
		r := linuxPkgResult(LinuxSoftwareKind(op), o.LinuxPkgs.Software(op, name, edition), o)
		r.Observed["package"] = inert(fmt.Sprintf("%s %s", name, edition), 200)
		return r
	}
}

// linuxSoftwareInterrupted fills an interrupted change's result: uncertain,
// with the package's state now and the recovery procedure. It only reads.
func linuxSoftwareInterrupted(op string) func(params map[string]any, o Options, r *Result) {
	return func(params map[string]any, o Options, r *Result) {
		res := emptyLinuxResult(LinuxSoftwareKind(op))
		res.Recovery = &LinuxRecovery{State: "interrupted", Procedure: "docs/linux-updates.md#recovery"}
		if name, edition, ok := linuxSoftwareParams(params); ok && o.LinuxPkgs != nil {
			lo := o.LinuxPkgs.SoftwareInterrupted(op, name, edition)
			res = lo.Result
			res.Kind = LinuxSoftwareKind(op)
			if res.Recovery == nil {
				res.Recovery = &LinuxRecovery{State: "interrupted", Procedure: "docs/linux-updates.md#recovery"}
			}
			if lo.Detail != "" {
				r.Detail = inert(r.Detail+". "+lo.Detail, 480)
			}
		}
		b := res.Bounded()
		r.LinuxPackages = &b
	}
}
