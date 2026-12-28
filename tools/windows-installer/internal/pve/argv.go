// Package pve is the Linux management worker's Proxmox VE library (0.275,
// §278, §279, §280): discovery of a node's cluster, HA, Ceph and guests,
// the node-maintenance steps of a rolling maintenance, and the restricted
// container operations of LXC Method B.
//
// It runs Proxmox's own command-line tools and nothing else, each as a fixed
// argv: an executable from the compiled-in absolute-path allowlist below and
// arguments of one of a closed set of shapes (checkArgv), built from
// validated tokens (node names, VMIDs). There is no shell, no PATH lookup and
// no free-form argument anywhere. `pct exec` is admitted in one shape only:
// `pct exec <ctid> -- <path>` where <path> is a package-library tool's own
// absolute path (internal/linuxpkg's allowlist, which holds no shell and no
// command runner), so a container is only ever asked to run its package
// manager, systemd-detect-virt, uname and the like, never a shell.
//
// Everything here was tested against recorded and transcribed command
// output shaped from Proxmox VE's documented API schema and manual pages
// (testdata/README.md). None of it has run on a real Proxmox VE node.
package pve

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// Tools: Proxmox VE's command-line tools. Paths are Proxmox VE 8's.
const (
	ToolPvesh     linuxpkg.Tool = "pvesh"
	ToolPvecm     linuxpkg.Tool = "pvecm"
	ToolHaManager linuxpkg.Tool = "ha-manager"
	ToolCeph      linuxpkg.Tool = "ceph"
	ToolPct       linuxpkg.Tool = "pct"
	ToolQm        linuxpkg.Tool = "qm"
)

// ToolPaths is this package's absolute-path allowlist (§278).
var ToolPaths = map[linuxpkg.Tool]string{
	ToolPvesh:     "/usr/bin/pvesh",
	ToolPvecm:     "/usr/bin/pvecm",
	ToolHaManager: "/usr/sbin/ha-manager",
	ToolCeph:      "/usr/bin/ceph",
	ToolPct:       "/usr/sbin/pct",
	ToolQm:        "/usr/sbin/qm",
}

// Tokens (the programme's rules, 2026-12-21). A node name is a DNS label;
// a VMID or CTID is 100 to 999999999.
var (
	nodeRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	vmidRE = regexp.MustCompile(`^[1-9][0-9]{2,8}$`)
	// 0.276 (§281): a storage id is Proxmox's pve-storage-id format.
	storageRE = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$`)
	// 0.276 (§282): a snapshot Rem0te takes is always named rem0te-g<generation>-<n>.
	snapNameRE = regexp.MustCompile(`^rem0te-g[1-9][0-9]{0,5}-[1-9][0-9]{0,5}$`)
)

// ValidStorage reports whether s is a Proxmox storage id.
func ValidStorage(s string) bool { return storageRE.MatchString(s) }

// ValidSnapName reports whether s is a snapshot name Rem0te takes (§282).
func ValidSnapName(s string) bool { return snapNameRE.MatchString(s) }

// ValidNode reports whether s is a Proxmox node name.
func ValidNode(s string) bool { return nodeRE.MatchString(s) }

// ValidVMID reports whether s is a VMID (a CTID is one).
func ValidVMID(s string) bool { return vmidRE.MatchString(s) }

// ErrArgv is a command this package refuses to build or run.
var ErrArgv = errors.New("pve: argv not allowed")

// pveshPaths are the only API paths pvesh is asked for, always with `get`.
var pveshPaths = []*regexp.Regexp{
	regexp.MustCompile(`^/cluster/status$`),
	regexp.MustCompile(`^/cluster/resources$`),
	regexp.MustCompile(`^/cluster/tasks$`),
	regexp.MustCompile(`^/nodes/[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?/(lxc|qemu)/[1-9][0-9]{2,8}/config$`),
	regexp.MustCompile(`^/nodes/[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?/lxc/[1-9][0-9]{2,8}/status/current$`),
	// 0.276 (§281): backup evidence. A node's storages, one storage's content, the guests no backup job covers, and a
	// guest's snapshots. All `get`, all read-only.
	regexp.MustCompile(`^/nodes/[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?/storage$`),
	regexp.MustCompile(`^/nodes/[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?/storage/[a-z][a-z0-9_.-]{0,62}[a-z0-9]/content$`),
	regexp.MustCompile(`^/cluster/backup-info/not-backed-up$`),
	regexp.MustCompile(`^/nodes/[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?/(lxc|qemu)/[1-9][0-9]{2,8}/snapshot$`),
	// 0.305.2 (pm.pve-snapshot-space-check, space.go): the cluster's storage configuration and a node's LVM thin
	// pools, for the space a snapshot would take. Both `get`, both read-only.
	regexp.MustCompile(`^/storage$`),
	regexp.MustCompile(`^/nodes/[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?/disks/lvmthin$`),
}

func innerToolPath(p string) bool {
	for _, paths := range linuxpkg.ToolPaths {
		for _, q := range paths {
			if q == p {
				return true
			}
		}
	}
	return false
}

// checkArgv is the closed set of command shapes (§278). Every command this
// package builds passes it, and ExecRunner checks it again before running.
func checkArgv(t linuxpkg.Tool, path string, a []string) error {
	if ToolPaths[t] == "" || ToolPaths[t] != path {
		return fmt.Errorf("%w: %s is not the allowlisted path of %s", ErrArgv, path, t)
	}
	for _, x := range a {
		if x == "" || len(x) > 512 || strings.ContainsAny(x, "\x00\n\r") {
			return fmt.Errorf("%w: argument %q", ErrArgv, x)
		}
	}
	eq := func(want ...string) bool {
		if len(a) != len(want) {
			return false
		}
		for i := range want {
			if want[i] != "*" && a[i] != want[i] {
				return false
			}
		}
		return true
	}
	ok := false
	switch t {
	case ToolPvesh:
		if len(a) >= 4 && a[0] == "get" && a[len(a)-2] == "--output-format" && a[len(a)-1] == "json" {
			for _, re := range pveshPaths {
				if re.MatchString(a[1]) {
					ok = len(a) == 4 || (len(a) == 6 && a[1] == "/cluster/resources" && a[2] == "--type" && (a[3] == "vm" || a[3] == "node"))
				}
			}
		}
	case ToolPvecm:
		ok = eq("status")
	case ToolHaManager:
		ok = eq("status") || (eq("crm-command", "node-maintenance", "*", "*") && (a[2] == "enable" || a[2] == "disable") && ValidNode(a[3]))
	case ToolCeph:
		ok = eq("status", "--format", "json")
	case ToolQm:
		ok = eq("migrate", "*", "*", "--online", "1") && ValidVMID(a[1]) && ValidNode(a[2])
		// 0.276 (§282): one named snapshot of one guest, never a rollback, a deletion or a restore.
		ok = ok || (eq("snapshot", "*", "*") && ValidVMID(a[1]) && ValidSnapName(a[2]))
	case ToolPct:
		switch {
		case eq("migrate", "*", "*", "--restart", "1"):
			ok = ValidVMID(a[1]) && ValidNode(a[2])
		case eq("reboot", "*", "--timeout", "120"):
			ok = ValidVMID(a[1])
		case eq("snapshot", "*", "*"):
			// 0.276 (§282): one named snapshot of one container.
			ok = ValidVMID(a[1]) && ValidSnapName(a[2])
		case len(a) >= 4 && a[0] == "exec" && a[2] == "--":
			// The one shape: a package-library tool, by its own absolute path, inside the container.
			ok = ValidVMID(a[1]) && innerToolPath(a[3])
		}
	}
	if !ok {
		return fmt.Errorf("%w: %s %s", ErrArgv, t, strings.Join(a, " "))
	}
	return nil
}

// ResolveTool returns the tool's allowlisted path when it is an executable,
// root-owned file nobody but root can write, as linuxpkg.ResolveTool does.
func ResolveTool(s linuxpkg.System, t linuxpkg.Tool) (string, error) {
	p := ToolPaths[t]
	if p == "" {
		return "", fmt.Errorf("%w: %s is not a Proxmox tool", ErrArgv, t)
	}
	fi, err := s.Stat(p)
	if err != nil || !fi.Regular || fi.Mode&0o111 == 0 || fi.UID != 0 || fi.Mode&fs.FileMode(0o022) != 0 {
		return "", fmt.Errorf("%w: %s", linuxpkg.ErrNoTool, t)
	}
	return p, nil
}

// HasTool reports whether ResolveTool finds t.
func HasTool(s linuxpkg.System, t linuxpkg.Tool) bool { _, err := ResolveTool(s, t); return err == nil }

// command builds one checked command for a tool on this machine.
func command(s linuxpkg.System, t linuxpkg.Tool, timeout time.Duration, args ...string) (linuxpkg.Cmd, error) {
	p, err := ResolveTool(s, t)
	if err != nil {
		return linuxpkg.Cmd{}, err
	}
	if err := checkArgv(t, p, args); err != nil {
		return linuxpkg.Cmd{}, err
	}
	return linuxpkg.Cmd{Tool: t, Path: p, Args: append([]string(nil), args...), Timeout: timeout}, nil
}

func pveshGet(s linuxpkg.System, apiPath string, extra ...string) (linuxpkg.Cmd, error) {
	args := append([]string{"get", apiPath}, extra...)
	return command(s, ToolPvesh, 2*time.Minute, append(args, "--output-format", "json")...)
}

func itoa(n int) string { return strconv.Itoa(n) }
