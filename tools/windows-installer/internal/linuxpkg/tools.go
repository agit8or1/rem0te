package linuxpkg

import (
	"errors"
	"fmt"
	"io/fs"
)

// Tool is an executable the library may run. Each has a short, fixed list of
// absolute paths compiled in; nothing is looked up on PATH, and no path
// comes from a plan, a scan or the environment.
type Tool string

const (
	ToolAptGet          Tool = "apt-get"
	ToolAptCache        Tool = "apt-cache"
	ToolAptMark         Tool = "apt-mark"
	ToolDpkg            Tool = "dpkg"
	ToolDpkgQuery       Tool = "dpkg-query"
	ToolDnf             Tool = "dnf"
	ToolDnf5            Tool = "dnf5"
	ToolYum             Tool = "yum"
	ToolRpm             Tool = "rpm"
	ToolRpmdb           Tool = "rpmdb"
	ToolNeedsRestarting Tool = "needs-restarting"
	ToolZypper          Tool = "zypper"
	ToolApk             Tool = "apk"
	ToolNeedrestart     Tool = "needrestart"
	ToolSystemctl       Tool = "systemctl"
	ToolDetectVirt      Tool = "systemd-detect-virt"
	ToolPveversion      Tool = "pveversion"
	ToolUname           Tool = "uname"
	// 0.261 (§263): linux.services.restart@1 and linux.reboot@1.
	ToolShutdown Tool = "shutdown"
	ToolLoginctl Tool = "loginctl"
	ToolWho      Tool = "who"
	// 0.309 (§313, the owner's decision of 2026-12-28): linux.rustdesk.rotate@1
	// runs exactly `rustdesk --password <pw>` (SetRustdeskPassword).
	ToolRustdesk Tool = "rustdesk"
)

// ToolPaths is the absolute-path allowlist (§259). Order is preference.
var ToolPaths = map[Tool][]string{
	ToolAptGet:          {"/usr/bin/apt-get"},
	ToolAptCache:        {"/usr/bin/apt-cache"},
	ToolAptMark:         {"/usr/bin/apt-mark"},
	ToolDpkg:            {"/usr/bin/dpkg"},
	ToolDpkgQuery:       {"/usr/bin/dpkg-query"},
	ToolDnf:             {"/usr/bin/dnf"},
	ToolDnf5:            {"/usr/bin/dnf5"},
	ToolYum:             {"/usr/bin/yum"},
	ToolRpm:             {"/usr/bin/rpm", "/bin/rpm"},
	ToolRpmdb:           {"/usr/bin/rpmdb", "/bin/rpmdb"},
	ToolNeedsRestarting: {"/usr/bin/needs-restarting"},
	ToolZypper:          {"/usr/bin/zypper"},
	ToolApk:             {"/sbin/apk", "/usr/sbin/apk", "/usr/bin/apk"},
	ToolNeedrestart:     {"/usr/sbin/needrestart"},
	ToolSystemctl:       {"/usr/bin/systemctl", "/bin/systemctl"},
	ToolDetectVirt:      {"/usr/bin/systemd-detect-virt", "/bin/systemd-detect-virt"},
	ToolPveversion:      {"/usr/bin/pveversion"},
	ToolUname:           {"/usr/bin/uname", "/bin/uname"},
	ToolShutdown:        {"/usr/sbin/shutdown", "/sbin/shutdown"},
	ToolLoginctl:        {"/usr/bin/loginctl", "/bin/loginctl"},
	ToolWho:             {"/usr/bin/who", "/bin/who"},
	ToolRustdesk:        {"/usr/bin/rustdesk"},
}

// ErrNoTool means none of the tool's allowlisted paths is a usable
// executable on this machine.
var ErrNoTool = errors.New(ErrToolMissing)

// ResolveTool returns the first allowlisted path that is an executable,
// root-owned file nobody but root can write (links followed: /bin/uname on
// Alpine is busybox, /usr/bin/dnf on Fedora is dnf5). A file another user
// owns or can write is not run.
func ResolveTool(s System, t Tool) (string, error) {
	paths, ok := ToolPaths[t]
	if !ok {
		return "", fmt.Errorf("linuxpkg: %q is not an allowlisted tool", t)
	}
	for _, p := range paths {
		fi, err := s.Stat(p)
		if err != nil || !fi.Regular {
			continue
		}
		if fi.Mode&0o111 == 0 {
			continue
		}
		if fi.UID > 0 || fi.Mode&(fs.FileMode(0o022)) != 0 {
			continue
		}
		return p, nil
	}
	return "", fmt.Errorf("%w: %s", ErrNoTool, t)
}

// HasTool reports whether ResolveTool would find the tool.
func HasTool(s System, t Tool) bool {
	_, err := ResolveTool(s, t)
	return err == nil
}
