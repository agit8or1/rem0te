//go:build linux

package main

// The simulated computer behind linux.services.restart@1 and linux.reboot@1
// (0.261, §263), for e2e-linux-reboot.mjs. With REM0TE_SIM_LINUX_OPS naming a
// JSON file, the linux-worker poll gets an action.LinuxOps that answers from
// that file, re-read on every call so a test can "reboot" the computer
// between polls by changing its boot id, and appends every change it is
// asked to make (try-restart, shutdown) to the file named by its "log". It
// runs nothing. The argv the real worker would run is proved by the Go unit
// tests (internal/linuxpkg/sysops_test.go), with recorded and transcribed
// fixtures.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

type simOpsFile struct {
	Required        *bool             `json:"required"`
	Reason          string            `json:"reason"`
	BootID          string            `json:"bootId"`
	Kernel          string            `json:"kernel"`
	NewestInstalled *string           `json:"newestInstalled"`
	Init            string            `json:"init"`
	Container       *bool             `json:"container"`
	VirtKind        string            `json:"virtKind"`
	ProxmoxNode     bool              `json:"proxmoxNode"`
	Scheduled       *bool             `json:"scheduled"`
	Candidates      []string          `json:"candidates"`
	Units           map[string]string `json:"units"`
	Sessions        *int              `json:"sessions"`
	PMDbOK          *bool             `json:"pmDbOk"`
	ScanErrors      []string          `json:"scanErrors"`
	Log             string            `json:"log"`
}

type simOps struct{ path string }

// simNow is the worker's clock: REM0TE_SIM_CLOCK_AHEAD_MINUTES moves it on,
// so a test can reach "the reboot is overdue" without waiting for it.
func simNow() time.Time {
	if m, err := strconv.Atoi(os.Getenv("REM0TE_SIM_CLOCK_AHEAD_MINUTES")); err == nil && m > 0 && m <= 24*60 {
		return time.Now().Add(time.Duration(m) * time.Minute)
	}
	return time.Now()
}

func simLinuxOps() action.LinuxOps {
	p := os.Getenv("REM0TE_SIM_LINUX_OPS")
	if p == "" {
		return nil
	}
	return simOps{path: p}
}

func (s simOps) read() simOpsFile {
	var f simOpsFile
	b, err := os.ReadFile(s.path)
	if err == nil {
		_ = json.Unmarshal(b, &f)
	}
	return f
}

func (s simOps) log(line string) {
	f := s.read()
	if f.Log == "" {
		return
	}
	fh, err := os.OpenFile(f.Log, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer fh.Close()
	fmt.Fprintln(fh, line)
}

func (s simOps) RebootFacts() linuxpkg.RebootFacts {
	f := s.read()
	return linuxpkg.RebootFacts{Required: f.Required, Reason: f.Reason, Mechanism: "sim", BootID: f.BootID, Kernel: f.Kernel,
		NewestInstalled: f.NewestInstalled, Init: f.Init, Container: f.Container, VirtKind: f.VirtKind, ProxmoxNode: f.ProxmoxNode, Scheduled: f.Scheduled}
}

func (s simOps) RestartCandidates() []string { return s.read().Candidates }

func (s simOps) UnitState(u string) string {
	if st, ok := s.read().Units[u]; ok {
		return st
	}
	return "unknown"
}

func (s simOps) TryRestart(u string) error {
	if !linuxpkg.RestartableUnit(u) {
		return errors.New("not restartable")
	}
	s.log("systemctl try-restart " + u)
	return nil
}

func (s simOps) Sessions() (int, string, error) {
	f := s.read()
	if f.Sessions == nil {
		return 0, "loginctl", linuxpkg.ErrSessionsUnknown
	}
	return *f.Sessions, "loginctl", nil
}

func (s simOps) ScheduleReboot(minutes int) error {
	s.log(fmt.Sprintf("shutdown -r +%d %s", minutes, linuxpkg.RebootMessage(minutes)))
	return nil
}

func (s simOps) PostBoot() linuxpkg.PostBoot {
	f := s.read()
	errs := f.ScanErrors
	if errs == nil {
		errs = []string{}
	}
	return linuxpkg.PostBoot{BootID: f.BootID, Kernel: f.Kernel, NewestInstalled: f.NewestInstalled, PM: linuxpkg.PMApt, PMDbOK: f.PMDbOK, Errors: errs}
}

func (s simOps) Sleep(time.Duration) {}
