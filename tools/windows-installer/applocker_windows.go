//go:build windows

package main

// Application control for the signed agent (0.269, windows.applocker.apply@1
// and windows.applocker.enforce@1, §272): the local and effective AppLocker
// policy, Set-AppLockerPolicy, and whether an MDM or a domain Group Policy
// carries AppLocker here. Every decision — what is refused, what may be
// applied, what counts as in place — is in internal/action/applocker.go;
// this file only reads and writes.
//
// AppLocker has no documented Win32 API for its local policy, so this runs
// Windows PowerShell 5.1 from System32 by absolute path, -NoProfile
// -NonInteractive, with fixed command text: Get-AppLockerPolicy -Local -Xml,
// Get-AppLockerPolicy -Effective -Xml, and Set-AppLockerPolicy -XmlPolicy
// with a file this action wrote in the agent's own SYSTEM-only state folder
// (the path is checked against a strict charset and that folder, then
// supplied on standard input). Nothing from the portal reaches a command line.
//
// This has never run on a real Windows computer. The tests and the
// simulator exercise the decisions against a simulated policy store; the
// lab workflow's dry run (TestLabAppLockerDryRun) reads the real policy and
// writes nothing.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

type winAppLocker struct{ stateDir string }

// appLockerCSE is the AppLocker Group Policy client-side extension.
const appLockerCSE = `SOFTWARE\Microsoft\Windows\CurrentVersion\Group Policy\History\{F312195E-3D9D-447A-A3F5-08DFFA24735E}`

const (
	alPSTimeout = 90 * time.Second
	alMaxOutput = 1 << 20
)

var alPathCharset = regexp.MustCompile(`^[A-Za-z]:\\[A-Za-z0-9\\ ._()-]+\.xml$`)

func powershellExe() (string, error) {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "WindowsPowerShell", "v1.0", "powershell.exe"), nil
}

type capped struct {
	b    bytes.Buffer
	over bool
}

func (c *capped) Write(p []byte) (int, error) {
	if c.b.Len()+len(p) > alMaxOutput {
		c.over = true
		return len(p), nil
	}
	return c.b.Write(p)
}

type alOperation uint8

const (
	alReadLocal alOperation = iota + 1
	alReadEffective
	alSetLocal
)

// Keep all three commands literal. Even an accepted path is input data.
func (w winAppLocker) appLockerCommand(ctx context.Context, op alOperation, xmlPath string) (*exec.Cmd, error) {
	if op != alSetLocal && xmlPath != "" {
		return nil, errors.New("unexpected policy path for a read")
	}
	expected, err := powershellExe()
	if err != nil {
		return nil, err
	}
	// Refuse search-path shadowing. Require both the system path and the
	// same file, even on hosts with case-sensitive directories.
	exe, err := exec.LookPath("powershell.exe")
	if err != nil {
		return nil, err
	}
	if !filepath.IsAbs(exe) || !strings.EqualFold(exe, expected) {
		return nil, errors.New("PowerShell must resolve to the System32 installation")
	}
	trusted, err := os.Stat(expected)
	if err != nil {
		return nil, err
	}
	resolved, err := os.Stat(exe)
	if err != nil || !resolved.Mode().IsRegular() || !os.SameFile(trusted, resolved) {
		return nil, errors.New("cannot verify System32 PowerShell identity")
	}
	var cmd *exec.Cmd
	switch op {
	case alReadLocal:
		cmd = exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command",
			"$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [Text.Encoding]::UTF8; [Console]::Out.Write((Get-AppLockerPolicy -Local -Xml))")
	case alReadEffective:
		cmd = exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command",
			"$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [Text.Encoding]::UTF8; [Console]::Out.Write((Get-AppLockerPolicy -Effective -Xml))")
	case alSetLocal:
		dir := filepath.Join(w.stateDir, "actions", "applocker") + `\`
		p := filepath.Clean(xmlPath)
		if !alPathCharset.MatchString(p) || !strings.HasPrefix(strings.ToLower(p), strings.ToLower(dir)) || strings.Contains(p, "..") || strings.ContainsAny(p, "'`$;") {
			return nil, fmt.Errorf("refusing a policy file outside the agent's state folder: %q", xmlPath)
		}
		if _, err := os.Stat(p); err != nil {
			return nil, err
		}
		cmd = exec.CommandContext(ctx, exe, "-NoProfile", "-NonInteractive", "-Command",
			"$ErrorActionPreference = 'Stop'; [Console]::OutputEncoding = [Text.Encoding]::UTF8; Set-AppLockerPolicy -XmlPolicy ([Console]::In.ReadToEnd())")
		cmd.Stdin = strings.NewReader(p)
	default:
		return nil, errors.New("unknown AppLocker operation")
	}
	return cmd, nil
}

func (w winAppLocker) runPS(op alOperation, xmlPath string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), alPSTimeout)
	defer cancel()
	cmd, err := w.appLockerCommand(ctx, op, xmlPath)
	if err != nil {
		return nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	var out, errb capped
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errb.b.String())
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("powershell: %v: %s", err, msg)
	}
	if out.over {
		return nil, errors.New("the policy read is larger than this agent reads")
	}
	return out.b.Bytes(), nil
}

func (w winAppLocker) LocalPolicy() ([]byte, error) {
	return w.runPS(alReadLocal, "")
}

func (w winAppLocker) EffectivePolicy() ([]byte, error) {
	return w.runPS(alReadEffective, "")
}

// SetLocalPolicy replaces the local policy (no -Merge) with a file this
// action staged in StateDir\actions\applocker.
func (w winAppLocker) SetLocalPolicy(xmlPath string) error {
	_, err := w.runPS(alSetLocal, xmlPath)
	return err
}

// MDMPolicy: the AppLocker CSP keeps what an MDM pushes in
// System32\AppLocker\MDM, one folder per grouping.
func (winAppLocker) MDMPolicy() (bool, string, error) {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return false, "", err
	}
	es, err := os.ReadDir(filepath.Join(d, "AppLocker", "MDM"))
	if errors.Is(err, os.ErrNotExist) {
		return false, "", nil
	}
	if err != nil {
		return false, "", err
	}
	var names []string
	for _, e := range es {
		if e.IsDir() {
			names = append(names, e.Name())
			if len(names) >= 8 {
				break
			}
		}
	}
	return len(names) > 0, strings.Join(names, ","), nil
}

// DomainGPOs: the Group Policy objects in the AppLocker extension's history
// whose DSPath is a directory (LDAP) path. The local GPO, where Rem0te's own
// policy is, has none.
func (winAppLocker) DomainGPOs() ([]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, appLockerCSE, registry.ENUMERATE_SUB_KEYS|registry.WOW64_64KEY)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer k.Close()
	subs, err := k.ReadSubKeyNames(64)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var out []string
	for _, s := range subs {
		g, err := registry.OpenKey(registry.LOCAL_MACHINE, appLockerCSE+`\`+s, registry.QUERY_VALUE|registry.WOW64_64KEY)
		if err != nil {
			return nil, err
		}
		ds, _, derr := g.GetStringValue("DSPath")
		name, _, _ := g.GetStringValue("DisplayName")
		if name == "" {
			name, _, _ = g.GetStringValue("GPOName")
		}
		g.Close()
		if derr != nil && !errors.Is(derr, registry.ErrNotExist) {
			return nil, derr
		}
		if strings.HasPrefix(strings.ToUpper(ds), "LDAP:") {
			if name == "" {
				name = s
			}
			out = append(out, name)
		}
	}
	return out, nil
}
