package pve

import (
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// The backup argument tests run on every OS, including hosts without the Linux executor.
func toolOf(name string) linuxpkg.Tool { return linuxpkg.Tool(name) }

// 0.276 (§281, §282): the backup-evidence reads and the snapshot are closed
// shapes too, and nothing that rolls back, deletes or restores is admitted.
func TestBackupAndSnapshotArgvShapes(t *testing.T) {
	ok := [][]string{
		{"pvesh", "get", "/nodes/pve1/storage", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/storage/pbs-main/content", "--output-format", "json"},
		{"pvesh", "get", "/cluster/backup-info/not-backed-up", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/lxc/200/snapshot", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/qemu/101/snapshot", "--output-format", "json"},
		{"pct", "snapshot", "200", "rem0te-g2-1"},
		{"qm", "snapshot", "101", "rem0te-g1-12"},
	}
	bad := [][]string{
		{"pvesh", "get", "/nodes/pve1/storage/pbs/content", "--content", "backup", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/storage/../content", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/storage/PBS/content", "--output-format", "json"},
		{"pvesh", "create", "/nodes/pve1/vzdump", "--output-format", "json"},
		{"pvesh", "delete", "/nodes/pve1/lxc/200/snapshot/rem0te-g2-1", "--output-format", "json"},
		{"pvesh", "get", "/nodes/pve1/lxc/200/snapshot/rem0te-g2-1/rollback", "--output-format", "json"},
		{"pct", "snapshot", "200", "before-upgrade"},
		{"pct", "snapshot", "200", "rem0te-g2-1", "--vmstate", "1"},
		{"pct", "rollback", "200", "rem0te-g2-1"},
		{"pct", "delsnapshot", "200", "rem0te-g2-1"},
		{"pct", "restore", "200", "/var/lib/vz/dump/vzdump-lxc-200.tar.zst"},
		{"qm", "rollback", "101", "rem0te-g1-1"},
		{"qm", "delsnapshot", "101", "rem0te-g1-1"},
		{"qm", "snapshot", "99", "rem0te-g1-1"},
		{"qm", "snapshot", "101", "rem0te-g0-1"},
		{"qm", "snapshot", "101", "rem0te-g1-1", "--vmstate", "1"},
	}
	for _, a := range ok {
		if err := checkArgv(toolOf(a[0]), ToolPaths[toolOf(a[0])], a[1:]); err != nil {
			t.Errorf("refused %v: %v", a, err)
		}
	}
	for _, a := range bad {
		if err := checkArgv(toolOf(a[0]), ToolPaths[toolOf(a[0])], a[1:]); err == nil {
			t.Errorf("allowed %v", a)
		}
	}
	for tool := range ToolPaths {
		for _, never := range []string{"vzdump", "qmrestore", "pct-restore", "proxmox-backup-client"} {
			if string(tool) == never {
				t.Errorf("%s is in the allowlist: Rem0te never backs up or restores through it", never)
			}
		}
	}
}
