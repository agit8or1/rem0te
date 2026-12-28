//go:build linux

package linuxhost

// The §258 exception (0.309.1, the owner's decision of 2026-12-28; §313a):
// the one place in the Linux management worker that starts a shell. It runs
// exactly `/bin/sh -s` (no other argument, ever), with the approved script's
// bytes on stdin, for linux.script.run@1 only, after internal/action has
// checked them against the signed plan's SHA-256. Its own empty working and
// temporary directory, a fixed environment, a process group stopped at the
// timeout with everything it started, each output stream capped.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

// Shell is internal/action's LinuxShell on a real computer.
type Shell struct {
	// TempRoot: where each run's own directory is made; os.TempDir() when "".
	TempRoot string
}

type capBuf struct {
	mu    sync.Mutex
	max   int
	buf   []byte
	total int64
}

func (w *capBuf) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total += int64(len(p))
	if room := w.max - len(w.buf); room > 0 {
		if len(p) < room {
			room = len(p)
		}
		w.buf = append(w.buf, p[:room]...)
	}
	return len(p), nil
}

// shellEnv is the whole environment a script gets: nothing of the worker's.
func shellEnv(dir string) []string {
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "LANG=C", "HOME=" + dir, "TMPDIR=" + dir, "TERM=dumb"}
}

func (s Shell) RunShell(script []byte, timeout time.Duration, maxOutput int) action.ScriptRun {
	dir, err := os.MkdirTemp(s.TempRoot, "rem0te-script-")
	if err != nil {
		return action.ScriptRun{Err: err}
	}
	defer os.RemoveAll(dir)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", "-s")
	cmd.Dir = dir
	cmd.Env = shellEnv(dir)
	cmd.Stdin = bytes.NewReader(script)
	out, errw := &capBuf{max: maxOutput}, &capBuf{max: maxOutput}
	cmd.Stdout, cmd.Stderr = out, errw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	start := time.Now()
	if err := cmd.Start(); err != nil {
		return action.ScriptRun{Err: err}
	}
	err = cmd.Wait()
	r := action.ScriptRun{Duration: time.Since(start), TimedOut: errors.Is(ctx.Err(), context.DeadlineExceeded)}
	// Whatever the script started and left running goes with it.
	if syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) == nil && !r.TimedOut {
		r.Leftovers = true
	}
	if !r.TimedOut && errors.Is(err, exec.ErrWaitDelay) {
		r.Leftovers = true
	}
	if cmd.ProcessState != nil {
		r.ExitCode = cmd.ProcessState.ExitCode()
	}
	r.Stdout, r.Stderr, r.StdoutTotal, r.StderrTotal = out.buf, errw.buf, out.total, errw.total
	return r
}
