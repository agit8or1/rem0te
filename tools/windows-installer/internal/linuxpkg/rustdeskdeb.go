package linuxpkg

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Reinstalling RustDesk from its signed package (0.315.1, ra.linux-reinstall;
// changed in 0.315.1 at the owner's decision of 2026-12-28): the worker has
// downloaded the package for the signed release's version and kept it only
// with the signed SHA-256 (linuxworker/rustdeskpkg.go). This installs that
// file with APT's own argv, no shell: first a simulation, which may install or
// replace RustDesk and add new dependencies, and nothing else (no removal, no
// change to another installed package); then the same with -y and
// --no-remove; then the package database must show RustDesk at that version.
// APT only: RustDesk's Linux package in the signed release is a .deb.

var (
	rustdeskDebRE     = regexp.MustCompile(`^/[A-Za-z0-9._/-]{1,300}/rustdesk-[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}-(x86_64|aarch64)\.deb$`)
	rustdeskVersionRE = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
)

// RustdeskPackageName is the package RustDesk's .deb installs.
const RustdeskPackageName = "rustdesk"

// InstallRustdeskDeb installs the verified RustDesk package at path and
// returns the version the package database shows.
func InstallRustdeskDeb(ctx context.Context, s System, r Runner, path, version string) (string, error) {
	if !rustdeskDebRE.MatchString(path) || strings.Contains(path, "/../") || strings.Contains(path, "/./") || !strings.HasSuffix(path, "/rustdesk-"+version+"-x86_64.deb") && !strings.HasSuffix(path, "/rustdesk-"+version+"-aarch64.deb") {
		return "", fmt.Errorf("%s: not the RustDesk package this action downloaded", ErrInvalidToken)
	}
	if !rustdeskVersionRE.MatchString(version) {
		return "", fmt.Errorf("%s: version", ErrInvalidToken)
	}
	if !HasTool(s, ToolAptGet) {
		return "", fmt.Errorf("%s: RustDesk's signed Linux package is a .deb; this computer has no APT", ErrNotSupportedByPM)
	}
	sim, err := newCmd(s, ToolAptGet, "-s", "-q", "install", "--reinstall", path)
	if err != nil {
		return "", err
	}
	res := r.Run(ctx, sim)
	if res.Err != nil || res.Exit != 0 {
		return "", fmt.Errorf("%s: %v", ErrSimulationFailed, errFromResult("apt-get -s", res))
	}
	inst, rem := parseAptSim(res.Stdout)
	if len(rem) > 0 {
		return "", fmt.Errorf("%s: installing RustDesk would remove %s", ErrSimulationRemoves, strings.Join(capStrings(rem, 10), ", "))
	}
	seen := false
	for _, l := range inst {
		if l.Name == RustdeskPackageName {
			seen = true
			continue
		}
		if l.From != nil {
			return "", fmt.Errorf("%s: installing RustDesk would change the installed %s", ErrSimulationOp, l.Name)
		}
	}
	if !seen {
		return "", fmt.Errorf("%s: the simulation does not install RustDesk", ErrSimulationOp)
	}
	c, err := newCmd(s, ToolAptGet, "-y", "-q", "--no-remove", "install", "--reinstall", path)
	if err != nil {
		return "", err
	}
	c.Install = true
	c.Timeout = 15 * time.Minute
	run := r.Run(ctx, c)
	if run.Err != nil || run.Exit != 0 {
		return "", fmt.Errorf("%s: apt-get %s", ErrPMFailed, exitWords(run))
	}
	db, err := ReadInstalled(ctx, Env{Sys: s, Run: r, Det: Detection{PM: PMApt}})
	if err != nil {
		return "", fmt.Errorf("%s: %v", ErrVerificationUnknown, err)
	}
	v := db.Version(RustdeskPackageName, "")
	if v == nil || !SameVersion(PMApt, *v, version) {
		got := "none"
		if v != nil {
			got = *v
		}
		return "", errors.New(ErrVerificationFailed + ": the package database shows rustdesk " + got + ", not " + version)
	}
	return *v, nil
}
