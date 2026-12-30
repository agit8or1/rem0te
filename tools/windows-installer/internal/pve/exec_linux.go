//go:build linux

package pve

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// Env is the forced environment of every Proxmox command. It carries no
// proxy setting and nothing else from the worker's own environment: through
// `pct exec`, whatever the worker passes may reach a container, and a host's
// proxy credentials never do (the directive's "never expose host
// credentials in CTs").
var Env = []string{
	"LC_ALL=C", "LANG=C", "LANGUAGE=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin",
	"DEBIAN_FRONTEND=noninteractive", "APT_LISTCHANGES_FRONTEND=none", "SYSTEMD_PAGER=", "PAGER=cat", "TERM=dumb",
}

// ExecRunner runs this package's commands on the node: argv only, never a
// shell, re-checked against checkArgv before it runs (§278). A command that
// changes packages inside a container (Install) is never killed, as
// linuxpkg.ExecRunner never kills one.
type ExecRunner struct{}

// checkedCommand never starts a process. The caller cannot choose the
// executable via a supplied path or an accidental edit of ToolPaths.
func checkedCommand(ctx context.Context, c linuxpkg.Cmd) (*exec.Cmd, error) {
	c.Args = append([]string(nil), c.Args...)
	if err := checkArgv(c.Tool, c.Path, c.Args); err != nil {
		return nil, err
	}
	var cmd *exec.Cmd
	switch c.Tool {
	case ToolPvesh:
		cmd = exec.CommandContext(ctx, "/usr/bin/pvesh", c.Args...)
	case ToolPvecm:
		cmd = exec.CommandContext(ctx, "/usr/bin/pvecm", c.Args...)
	case ToolHaManager:
		cmd = exec.CommandContext(ctx, "/usr/sbin/ha-manager", c.Args...)
	case ToolCeph:
		cmd = exec.CommandContext(ctx, "/usr/bin/ceph", c.Args...)
	case ToolPct:
		cmd = exec.CommandContext(ctx, "/usr/sbin/pct", c.Args...)
	case ToolQm:
		cmd = exec.CommandContext(ctx, "/usr/sbin/qm", c.Args...)
	default:
		return nil, ErrArgv
	}
	if cmd.Path != c.Path {
		return nil, ErrArgv
	}
	return cmd, nil
}

func (ExecRunner) Run(ctx context.Context, c linuxpkg.Cmd) linuxpkg.Result {
	to := c.Timeout
	if to <= 0 {
		to = linuxpkg.DefaultTimeout
	}
	if c.Install {
		ctx = context.WithoutCancel(ctx)
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, to)
		defer cancel()
	}
	cmd, err := checkedCommand(ctx, c)
	if err != nil {
		return linuxpkg.Result{Exit: -1, Err: err}
	}
	env := append([]string(nil), Env...)
	if c.Install {
		env = append(env, "NEEDRESTART_SUSPEND=1")
	}
	cmd.Env = env
	cmd.Dir = "/"
	cmd.Stdin = nil
	var out, errb bytes.Buffer
	cmd.Stdout = &limited{b: &out}
	cmd.Stderr = &limited{b: &errb}
	err = cmd.Run()
	res := linuxpkg.Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee) && ctx.Err() == nil && ee.ExitCode() >= 0:
		res.Exit = ee.ExitCode()
	default:
		res.Exit = -1
		if ctx.Err() != nil {
			res.Err = fmt.Errorf("%s: timed out after %s", c.Tool, to)
		} else {
			res.Err = err
		}
	}
	return res
}

type limited struct{ b *bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if room := linuxpkg.MaxOutput - l.b.Len(); room > 0 {
		if len(p) > room {
			l.b.Write(p[:room])
		} else {
			l.b.Write(p)
		}
	}
	return len(p), nil
}
