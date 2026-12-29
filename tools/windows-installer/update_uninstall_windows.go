//go:build windows

package main

// Uninstalling an installed Windows update for the signed agent (0.252,
// windows.update.uninstall@1, §253): DISM's package list, one package's
// servicing manifest, and DISM's removal of that one package. Every decision
// — which package the KB is, what is refused, what counts as removed — is in
// internal/action/updateuninstall.go; this file only reads and starts
// System32's dism.exe, from exactly one exec site, with an argument array
// and no shell.
//
// This has not run on a real Windows computer. The tests and the simulator
// exercise the decisions against a simulated servicing stack; the lab
// workflow's dry run (TestLabUpdateServicingDryRun) reads a real package
// list and manifests and removes nothing.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

type winServicing struct{}

const dismListTimeout = 5 * time.Minute

// runDism runs System32\dism.exe with one of internal/action's closed
// argument lists. The one exec site.
func runDism(args []string, timeout time.Duration) (int, []byte, error) {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		return -1, nil, err
	}
	path := filepath.Join(d, "dism.exe")
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	// nosemgrep: go.lang.security.audit.dangerous-exec-command.dangerous-exec-command -- System32 dism.exe with internal/action's closed argument lists (DismListArgs, DismRemoveArgs), no shell; held by §253 (0.252)
	cmd := exec.CommandContext(ctx, path, args...)
	var out cappedOut
	cmd.Stdout, cmd.Stderr = &out, &out
	cmd.WaitDelay = 5 * time.Second
	err = cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return -1, out.Bytes(), removeTimeout{}
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return ee.ExitCode(), out.Bytes(), nil
	}
	if err != nil {
		return -1, out.Bytes(), err
	}
	return 0, out.Bytes(), nil
}

// PackageTable lists the servicing packages. It only reads.
func (winServicing) PackageTable() ([]byte, error) {
	code, out, err := runDism(action.DismListArgs(), dismListTimeout)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, errors.New("dism.exe /Get-Packages exited " + exitText(code))
	}
	return out, nil
}

// Manifest reads %SystemRoot%\servicing\Packages\<identity>.mum, a regular
// file reached through no reparse point. It only reads.
func (winServicing) Manifest(identity string, max int) ([]byte, error) {
	if !action.PackageIdentityRE.MatchString(identity) {
		return nil, errors.New("refusing a package identity outside the closed charset")
	}
	win, err := windows.GetWindowsDirectory()
	if err != nil {
		return nil, err
	}
	p := filepath.Join(win, "servicing", "Packages", identity+".mum")
	st, err := os.Lstat(p)
	if err != nil || !st.Mode().IsRegular() || reparse(p) || reparse(filepath.Dir(p)) {
		return nil, errors.New("the package manifest is not a regular file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, int64(max)))
}

// RemovePackage runs dism.exe /English /Online /Remove-Package
// /PackageName:<identity> /Quiet /NoRestart. It never restarts the computer.
func (winServicing) RemovePackage(identity string, timeout time.Duration) (int, []byte, error) {
	if !action.PackageIdentityRE.MatchString(identity) {
		return -1, nil, errors.New("refusing a package identity outside the closed charset")
	}
	return runDism(action.DismRemoveArgs(identity), timeout)
}

func exitText(code int) string { return fmt.Sprintf("0x%08X", uint32(code)) }
