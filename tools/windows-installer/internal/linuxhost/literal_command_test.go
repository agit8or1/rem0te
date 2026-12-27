//go:build linux

package linuxhost

import (
	"context"
	"testing"
)

func TestLiteralCommandPaths(t *testing.T) {
	ctx := context.Background()
	for _, paths := range Programs {
		for _, path := range paths {
			cmd := literalCommand(ctx, path, "fixture argument")
			if cmd == nil || cmd.Path != path || len(cmd.Args) != 2 || cmd.Args[0] != path || cmd.Args[1] != "fixture argument" {
				t.Fatalf("wrong command for %q", path)
			}
		}
	}
	for _, path := range []string{"", "systemctl", "/tmp/systemctl", "/usr/bin/../bin/dpkg", "/bin/sh"} {
		if literalCommand(ctx, path) != nil {
			t.Fatalf("accepted unlisted path %q", path)
		}
	}
}
