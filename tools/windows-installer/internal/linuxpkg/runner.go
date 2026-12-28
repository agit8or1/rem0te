package linuxpkg

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// Cmd is one fixed argv: an allowlisted absolute path and its arguments.
// Build it with newCmd; the worker never builds one from portal text.
type Cmd struct {
	Tool    Tool
	Path    string
	Args    []string
	Timeout time.Duration
	// Install marks a command that changes packages (built by an install or
	// download argv builder); only it runs with NEEDRESTART_SUSPEND=1.
	Install bool
}

// Argv is the whole command line, for logs and the manifest's evidence.
func (c Cmd) Argv() []string { return append([]string{c.Path}, c.Args...) }

// Key is the argv joined with a unit separator; fixtures are looked up by it.
func (c Cmd) Key() string { return strings.Join(c.Argv(), "\x1f") }

// Result is what a command printed and how it ended. Err is set only when
// the command did not run to an exit status (not started, killed, timed
// out); a non-zero exit is Exit, and every caller reads it.
type Result struct {
	Stdout []byte
	Stderr []byte
	Exit   int
	Err    error
}

// Runner runs a Cmd. The real one is ExecRunner; tests inject recorded
// output.
type Runner interface {
	Run(ctx context.Context, c Cmd) Result
}

// DefaultTimeout bounds every command that does not set its own.
const DefaultTimeout = 10 * time.Minute

// MaxOutput caps what is kept of a command's output (each stream).
const MaxOutput = 16 << 20

// newCmd builds a Cmd for an allowlisted tool, resolved on this machine.
// Every argument is checked again here: no NUL, no newline, no empty
// argument, and none longer than 512 bytes. Values from outside the library
// reach args only through PkgSpec (tokens.go) or the other validators.
func newCmd(s System, t Tool, args ...string) (Cmd, error) {
	p, err := ResolveTool(s, t)
	if err != nil {
		return Cmd{}, err
	}
	return buildCmd(t, p, args)
}

// buildCmd is newCmd without resolving the tool on this machine: the
// install and download argv builders use it so their output is the same
// on any host, and the worker resolves it before running.
func buildCmd(t Tool, p string, args []string) (Cmd, error) {
	allowed := false
	for _, a := range ToolPaths[t] {
		if a == p {
			allowed = true
		}
	}
	if !allowed {
		return Cmd{}, fmt.Errorf("linuxpkg: %s is not an allowlisted path for %s", p, t)
	}
	for _, a := range args {
		if a == "" || len(a) > 512 || strings.ContainsAny(a, "\x00\n\r") {
			return Cmd{}, fmt.Errorf("%s: argument %q", ErrInvalidToken, a)
		}
	}
	return Cmd{Tool: t, Path: p, Args: append([]string(nil), args...)}, nil
}

// proxyVars are the only variables taken from the worker's own environment
// (its systemd unit's), so a host behind a proxy can still reach its
// repositories. Nothing from a plan sets them.
var proxyVars = []string{"http_proxy", "https_proxy", "no_proxy", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"}

// CommandEnv is the forced environment every command runs with. LC_ALL=C keeps the
// output the parsers read in one language; DEBIAN_FRONTEND=noninteractive
// stops debconf asking; APT_LISTCHANGES_FRONTEND=none stops apt-listchanges
// paging. An install command also gets NEEDRESTART_SUSPEND=1, which stops
// needrestart's APT hook restarting services on its own (restarts are their
// own authorized action, linux.services.restart@1); a read never does, so
// `needrestart -b` still answers.
func CommandEnv(s System, install bool) []string {
	env := []string{
		"LC_ALL=C",
		"LANG=C",
		"LANGUAGE=C",
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"DEBIAN_FRONTEND=noninteractive",
		"APT_LISTCHANGES_FRONTEND=none",
		"SYSTEMD_PAGER=",
		"PAGER=cat",
		"TERM=dumb",
	}
	if install {
		env = append(env, "NEEDRESTART_SUSPEND=1")
	}
	for _, k := range proxyVars {
		if v := s.Getenv(k); v != "" && !strings.ContainsAny(v, "\x00\n\r") {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// ExecRunner runs commands on this machine with os/exec: argv only, never a
// shell, with the forced environment, an empty stdin and a timeout.
type ExecRunner struct {
	Sys System
}

func (r ExecRunner) Run(ctx context.Context, c Cmd) Result {
	if _, err := buildCmd(c.Tool, c.Path, c.Args); err != nil {
		return Result{Exit: -1, Err: err}
	}
	to := c.Timeout
	if to <= 0 {
		to = DefaultTimeout
	}
	if c.Install {
		// 0.259 (§261): a command that changes packages is never killed: not
		// by a timeout, not by the plan's window closing, not by the worker's
		// own context. A package manager stopped halfway leaves the package
		// database half-configured, which is worse than any overrun; an
		// install that never ends is reported uncertain by the journal when
		// the worker restarts, never "fixed" by killing it.
		ctx = context.WithoutCancel(ctx)
		to = 0
	} else {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, to)
		defer cancel()
	}
	cmd := literalCommand(ctx, c.Path, c.Args...)
	if cmd == nil {
		return Result{Exit: -1, Err: errors.New("unrecognized package executable")}
	}
	cmd.Env = CommandEnv(r.Sys, c.Install)
	cmd.Dir = "/"
	cmd.Stdin = nil
	var out, errb capped
	cmd.Stdout = &out
	cmd.Stderr = &errb
	err := cmd.Run()
	res := Result{Stdout: out.Bytes(), Stderr: errb.Bytes()}
	var ee *exec.ExitError
	switch {
	case err == nil:
		res.Exit = 0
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

type capped struct{ bytes.Buffer }

func (c *capped) Write(p []byte) (int, error) {
	if room := MaxOutput - c.Len(); room > 0 {
		if len(p) > room {
			c.Buffer.Write(p[:room])
		} else {
			c.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// lines splits output into trimmed, non-empty lines.
func lines(b []byte) []string {
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		if strings.TrimSpace(l) != "" {
			out = append(out, l)
		}
	}
	return out
}

// literalCommand constructs but never starts the process. Fail closed even
// if the path table changes without a matching reviewed executable here.
func literalCommand(ctx context.Context, path string, args ...string) *exec.Cmd {
	switch path {
	case "/usr/bin/apt-get":
		return exec.CommandContext(ctx, "/usr/bin/apt-get", args...)
	case "/usr/bin/apt-cache":
		return exec.CommandContext(ctx, "/usr/bin/apt-cache", args...)
	case "/usr/bin/apt-mark":
		return exec.CommandContext(ctx, "/usr/bin/apt-mark", args...)
	case "/usr/bin/dpkg":
		return exec.CommandContext(ctx, "/usr/bin/dpkg", args...)
	case "/usr/bin/dpkg-query":
		return exec.CommandContext(ctx, "/usr/bin/dpkg-query", args...)
	case "/usr/bin/dnf":
		return exec.CommandContext(ctx, "/usr/bin/dnf", args...)
	case "/usr/bin/dnf5":
		return exec.CommandContext(ctx, "/usr/bin/dnf5", args...)
	case "/usr/bin/yum":
		return exec.CommandContext(ctx, "/usr/bin/yum", args...)
	case "/usr/bin/rpm":
		return exec.CommandContext(ctx, "/usr/bin/rpm", args...)
	case "/bin/rpm":
		return exec.CommandContext(ctx, "/bin/rpm", args...)
	case "/usr/bin/rpmdb":
		return exec.CommandContext(ctx, "/usr/bin/rpmdb", args...)
	case "/bin/rpmdb":
		return exec.CommandContext(ctx, "/bin/rpmdb", args...)
	case "/usr/bin/needs-restarting":
		return exec.CommandContext(ctx, "/usr/bin/needs-restarting", args...)
	case "/usr/bin/zypper":
		return exec.CommandContext(ctx, "/usr/bin/zypper", args...)
	case "/sbin/apk":
		return exec.CommandContext(ctx, "/sbin/apk", args...)
	case "/usr/sbin/apk":
		return exec.CommandContext(ctx, "/usr/sbin/apk", args...)
	case "/usr/bin/apk":
		return exec.CommandContext(ctx, "/usr/bin/apk", args...)
	case "/usr/sbin/needrestart":
		return exec.CommandContext(ctx, "/usr/sbin/needrestart", args...)
	case "/usr/bin/systemctl":
		return exec.CommandContext(ctx, "/usr/bin/systemctl", args...)
	case "/bin/systemctl":
		return exec.CommandContext(ctx, "/bin/systemctl", args...)
	case "/usr/bin/systemd-detect-virt":
		return exec.CommandContext(ctx, "/usr/bin/systemd-detect-virt", args...)
	case "/bin/systemd-detect-virt":
		return exec.CommandContext(ctx, "/bin/systemd-detect-virt", args...)
	case "/usr/bin/pveversion":
		return exec.CommandContext(ctx, "/usr/bin/pveversion", args...)
	case "/usr/bin/uname":
		return exec.CommandContext(ctx, "/usr/bin/uname", args...)
	case "/bin/uname":
		return exec.CommandContext(ctx, "/bin/uname", args...)
	case "/usr/sbin/shutdown":
		return exec.CommandContext(ctx, "/usr/sbin/shutdown", args...)
	case "/sbin/shutdown":
		return exec.CommandContext(ctx, "/sbin/shutdown", args...)
	case "/usr/bin/loginctl":
		return exec.CommandContext(ctx, "/usr/bin/loginctl", args...)
	case "/bin/loginctl":
		return exec.CommandContext(ctx, "/bin/loginctl", args...)
	case "/usr/bin/who":
		return exec.CommandContext(ctx, "/usr/bin/who", args...)
	case "/bin/who":
		return exec.CommandContext(ctx, "/bin/who", args...)
	case "/usr/bin/rustdesk":
		return exec.CommandContext(ctx, "/usr/bin/rustdesk", args...)
	default:
		return nil
	}
}
