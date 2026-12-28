//go:build linux

package linuxhost

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The §258 exception's one shell (0.309.1, §313a): the bytes on stdin of
// `/bin/sh -s`, no argument, its own folder and environment, stopped at the
// timeout with what it started, each stream capped.
func TestShellRunsTheScriptOnStdinInItsOwnFolder(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	t.Setenv("REM0TE_SECRET_TEST", "leak")
	r := Shell{TempRoot: t.TempDir()}.RunShell([]byte("echo \"args=$#\"\npwd\necho \"secret=${REM0TE_SECRET_TEST:-none}\"\necho oops >&2\nexit 7\n"), 10*time.Second, 1024)
	out := string(r.Stdout)
	if r.Err != nil || r.ExitCode != 7 || r.TimedOut || !strings.Contains(out, "args=0") || !strings.Contains(out, "rem0te-script-") || !strings.Contains(out, "secret=none") || string(r.Stderr) != "oops\n" {
		t.Fatalf("run %+v out %q", r, out)
	}
}

func TestShellStopsAtTheTimeoutWithWhatItStarted(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	start := time.Now()
	r := Shell{TempRoot: t.TempDir()}.RunShell([]byte("sleep 30 &\nsleep 30\n"), 500*time.Millisecond, 1024)
	if !r.TimedOut || time.Since(start) > 10*time.Second {
		t.Fatalf("not stopped: %+v after %s", r, time.Since(start))
	}
}

func TestShellCapsOutput(t *testing.T) {
	if _, err := os.Stat("/bin/sh"); err != nil {
		t.Skip("no /bin/sh")
	}
	r := Shell{TempRoot: t.TempDir()}.RunShell([]byte("i=0; while [ $i -lt 200 ]; do echo 0123456789; i=$((i+1)); done\n"), 10*time.Second, 100)
	if len(r.Stdout) != 100 || r.StdoutTotal != 2200 {
		t.Fatalf("kept %d of %d", len(r.Stdout), r.StdoutTotal)
	}
}
