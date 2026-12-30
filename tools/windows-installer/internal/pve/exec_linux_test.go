//go:build linux

package pve

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// Construct commands only. No node or installed Proxmox tools are needed.
func TestCheckedCommand(t *testing.T) {
	for _, tc := range []struct {
		tool linuxpkg.Tool
		path string
		args []string
	}{
		{ToolPvesh, "/usr/bin/pvesh", []string{"get", "/cluster/status", "--output-format", "json"}},
		{ToolPvecm, "/usr/bin/pvecm", []string{"status"}},
		{ToolHaManager, "/usr/sbin/ha-manager", []string{"status"}},
		{ToolCeph, "/usr/bin/ceph", []string{"status", "--format", "json"}},
		{ToolPct, "/usr/sbin/pct", []string{"reboot", "101", "--timeout", "120"}},
		{ToolQm, "/usr/sbin/qm", []string{"migrate", "101", "node2", "--online", "1"}},
	} {
		c := linuxpkg.Cmd{Tool: tc.tool, Path: tc.path, Args: slices.Clone(tc.args)}
		cmd, err := checkedCommand(context.Background(), c)
		if err != nil {
			t.Fatalf("%s: %v", tc.tool, err)
		}
		c.Args[0] = "invalid"
		if cmd.Path != tc.path || !slices.Equal(cmd.Args, append([]string{tc.path}, tc.args...)) || cmd.Process != nil {
			t.Fatalf("%s: unexpected command", tc.tool)
		}
		if _, err := checkedCommand(context.Background(), c); !errors.Is(err, ErrArgv) {
			t.Fatalf("%s: invalid arguments accepted", tc.tool)
		}
		c.Path, c.Args = "/invalid", tc.args
		if _, err := checkedCommand(context.Background(), c); !errors.Is(err, ErrArgv) {
			t.Fatalf("%s: wrong executable accepted", tc.tool)
		}
	}
}
