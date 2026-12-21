package linuxpkg

import (
	"context"
	"os"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestToolAllowlistIsAbsoluteAndShellFree(t *testing.T) {
	for tool, paths := range ToolPaths {
		if len(paths) == 0 {
			t.Errorf("%s has no path", tool)
		}
		for _, p := range paths {
			if !strings.HasPrefix(p, "/") || strings.Contains(p, "..") {
				t.Errorf("%s: %q is not absolute", tool, p)
			}
			base := p[strings.LastIndexByte(p, '/')+1:]
			switch base {
			case "sh", "bash", "dash", "ash", "zsh", "busybox", "env", "sudo", "su", "pct", "lxc-attach", "nsenter", "chroot", "xargs":
				t.Errorf("%s: %q is a shell or a command runner", tool, p)
			}
		}
	}
	sys := newMemSys()
	if _, err := newCmd(sys, ToolAptGet, "update"); err == nil {
		t.Fatal("a tool that is not installed resolved")
	}
	sys.tools["/usr/bin/apt-get"] = true
	if _, err := buildCmd(ToolAptGet, "/tmp/apt-get", []string{"update"}); err == nil {
		t.Fatal("a path outside the allowlist was accepted")
	}
	if _, err := buildCmd(ToolAptGet, "/usr/bin/apt-get", []string{"update\nrm"}); err == nil {
		t.Fatal("a newline in an argument was accepted")
	}
	if _, err := buildCmd(ToolAptGet, "/usr/bin/apt-get", []string{""}); err == nil {
		t.Fatal("an empty argument was accepted")
	}
	if _, err := buildCmd(Tool("sh"), "/bin/sh", []string{"-c", "id"}); err == nil {
		t.Fatal("sh was accepted")
	}
}

func TestResolveToolRefusesFilesOthersCanWrite(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("ownership is read on Linux")
	}
	dir := t.TempDir()
	p := dir + "/apt-get"
	if err := os.WriteFile(p, []byte("#!/bin/false\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The test's own file is owned by the user running the test, not root:
	// it must not resolve as an allowlisted tool.
	fs := &RootFS{Root: dir}
	old := ToolPaths[ToolAptGet]
	ToolPaths[ToolAptGet] = []string{"/apt-get"}
	defer func() { ToolPaths[ToolAptGet] = old }()
	if _, err := ResolveTool(fs, ToolAptGet); err == nil && os.Getuid() != 0 {
		t.Fatal("a file not owned by root resolved")
	}
}

func TestTokens(t *testing.T) {
	good := []string{"libc6", "g++", "libstdc++6", "python3.11", "kernel-core", "openssl-libs", "a", "perl-Net-SSLeay", "gcc-c++", "xorg-x11-server-Xorg"}
	bad := []string{"", "-o", "--force", ".hidden", "pkg name", "pkg;rm", "pkg|x", "pkg$(id)", "pkg`id`", "pkg>x", "pkg/x", "pkg\nx", strings.Repeat("a", 201), "*", "pkg*"}
	for _, s := range good {
		if !ValidPackageName(s) {
			t.Errorf("refused %q", s)
		}
	}
	for _, s := range bad {
		if ValidPackageName(s) {
			t.Errorf("accepted %q", s)
		}
	}
	for _, s := range []string{"1.0", "1:2.36-9+deb12u7", "3.0.13-0ubuntu3.4", "1.0~rc1", "5.14.0-503.21.1.el9_5", "1.37.0-r20"} {
		if !ValidVersion(s) {
			t.Errorf("refused version %q", s)
		}
	}
	for _, s := range []string{"", "-1", "--force", "1 0", "1;0", "1/0", "1*", strings.Repeat("1", 129)} {
		if ValidVersion(s) {
			t.Errorf("accepted version %q", s)
		}
	}
	if !ValidCTID("101") || ValidCTID("99") || ValidCTID("0101") || ValidCTID("1234567890") {
		t.Error("CTID rules")
	}
	if !ValidUnit("ssh.service") || ValidUnit("ssh") || ValidUnit("-x.service") || ValidUnit("a b.service") {
		t.Error("unit rules")
	}
	if _, err := NewPkgSpec("ok", "1.0", "x86 64"); err == nil {
		t.Error("bad arch accepted")
	}
}

func TestForcedEnvironment(t *testing.T) {
	sys := newMemSys()
	sys.env = map[string]string{"https_proxy": "http://proxy.example.com:3128", "LD_PRELOAD": "/tmp/evil.so", "LC_ALL": "de_DE.UTF-8", "HOME": "/root", "no_proxy": "bad\nvalue"}
	read := CommandEnv(sys, false)
	joined := strings.Join(read, "\n")
	for _, want := range []string{"LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "https_proxy=http://proxy.example.com:3128"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %s", want)
		}
	}
	for _, not := range []string{"LD_PRELOAD", "de_DE", "HOME=", "bad", "NEEDRESTART_SUSPEND"} {
		if strings.Contains(joined, not) {
			t.Errorf("leaked %s", not)
		}
	}
	if !strings.Contains(strings.Join(CommandEnv(sys, true), "\n"), "NEEDRESTART_SUSPEND=1") {
		t.Error("an install suspends needrestart's hook")
	}
}

// ExecRunner runs the binary itself, never a shell: an argument full of
// shell syntax reaches the program as one literal argument.
func TestExecRunnerPassesArgumentsLiterally(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux only")
	}
	if _, err := os.Stat("/usr/bin/uname"); err != nil {
		t.Skip("no /usr/bin/uname")
	}
	r := ExecRunner{Sys: Host()}
	res := r.Run(context.Background(), Cmd{Tool: ToolUname, Path: "/usr/bin/uname", Args: []string{"-m"}})
	if res.Err != nil || res.Exit != 0 || len(strings.TrimSpace(string(res.Stdout))) == 0 {
		t.Fatalf("uname -m: %+v", res)
	}
	res = r.Run(context.Background(), Cmd{Tool: ToolUname, Path: "/usr/bin/uname", Args: []string{"-m; touch /tmp/linuxpkg-pwned"}})
	if res.Exit == 0 {
		t.Fatal("a shell interpreted the argument")
	}
	if _, err := os.Stat("/tmp/linuxpkg-pwned"); err == nil {
		t.Fatal("a shell ran")
	}
	res = r.Run(context.Background(), Cmd{Tool: ToolUname, Path: "/bin/sh", Args: []string{"-c", "id"}})
	if res.Err == nil {
		t.Fatal("ExecRunner ran a path outside the allowlist")
	}
}

// No source file in the package names a shell, a -c, or exec by PATH.
func TestNoShellInSource(t *testing.T) {
	ents, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	bad := regexp.MustCompile(`"/bin/(ba)?sh"|"sh"|"bash"|"-c"|exec\.LookPath|exec\.Command\(|syscall\.Exec|os\.StartProcess`)
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		b, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		if m := bad.Find(b); m != nil {
			t.Errorf("%s: %s", n, m)
		}
	}
}
