//go:build linux

package linuxhost

import (
	"context"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// Ops is internal/action's LinuxOps on a real computer (0.261, §263): the
// service restart and reboot actions, through internal/linuxpkg's
// allowlisted tools and fixed argv. It runs nothing itself: every command
// goes through linuxpkg's one exec site (ExecRunner), which re-checks the
// argv against the allowlist before it runs.
type Ops struct {
	Sys linuxpkg.System
	Run linuxpkg.Runner
}

// NewOps is the real machine.
func NewOps() Ops {
	s := linuxpkg.Host()
	return Ops{Sys: s, Run: linuxpkg.ExecRunner{Sys: s}}
}

func ctx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 5*time.Minute)
}

func (o Ops) RebootFacts() linuxpkg.RebootFacts {
	c, cancel := ctx()
	defer cancel()
	return linuxpkg.ReadRebootFacts(c, o.Sys, o.Run)
}

func (o Ops) RestartCandidates() []string {
	c, cancel := ctx()
	defer cancel()
	return linuxpkg.RestartCandidates(c, o.Sys, o.Run)
}

func (o Ops) UnitState(unit string) string {
	c, cancel := ctx()
	defer cancel()
	return linuxpkg.UnitState(c, o.Sys, o.Run, unit)
}

func (o Ops) TryRestart(unit string) error {
	c, cancel := ctx()
	defer cancel()
	return linuxpkg.TryRestart(c, o.Sys, o.Run, unit)
}

func (o Ops) Sessions() (int, string, error) {
	c, cancel := ctx()
	defer cancel()
	s, src, err := linuxpkg.Sessions(c, o.Sys, o.Run)
	return len(s), src, err
}

func (o Ops) ScheduleReboot(minutes int) error {
	c, cancel := ctx()
	defer cancel()
	return linuxpkg.ScheduleReboot(c, o.Sys, o.Run, minutes)
}

func (o Ops) PostBoot() linuxpkg.PostBoot {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	return linuxpkg.FreshPostBoot(c, o.Sys, o.Run)
}

func (o Ops) Sleep(d time.Duration) { time.Sleep(d) }

// RustdeskInstalled and SetRustdeskPassword are internal/action's
// LinuxRustdesk (0.309, §313): the allowlisted rustdesk and its one argv.
func (o Ops) RustdeskInstalled() bool { return linuxpkg.HasTool(o.Sys, linuxpkg.ToolRustdesk) }

// InstallRustdeskDeb is linux.rustdesk.reinstall's install of the verified
// package (0.315.1, ra.linux-reinstall): linuxpkg's fixed APT argv.
func (o Ops) InstallRustdeskDeb(path, version string) (string, error) {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	return linuxpkg.InstallRustdeskDeb(c, o.Sys, o.Run, path, version)
}

func (o Ops) SetRustdeskPassword(pw []byte) error {
	c, cancel := ctx()
	defer cancel()
	return linuxpkg.SetRustdeskPassword(c, o.Sys, o.Run, pw)
}
