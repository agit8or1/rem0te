package main

// Removing the agent from the console (0.250, §251, windows.agent.remove):
// -removal STATE.json is the rest of the simulated computer the removal
// touches, kept OUTSIDE -state because the removal deletes -state (the
// journal and results folder) as it deletes C:\ProgramData\Rem0te:
//
//	installDir   the stand-in C:\Program Files\Rem0te (real files, deleted)
//	tasks        scheduled task name -> present
//	run          HKLM Run value name -> present
//	registry     view ("64", "32") -> HKLM\SOFTWARE\Rem0te present
//	rustdesk     RustDesk installed; rustdeskFails: its uninstaller fails
//	notSystem    the runner is not SYSTEM (the approved path refuses)
//	reportBase   where the last report goes (http://127.0.0.1:PORT/api/v1);
//	             the Windows agent sends it to https://<pinned portal>/api/v1
//	calls        appended: every change, in order
//
// The removal is the agent's own (agent.RemoveForApprovedAction and
// removeInstall over real directories); the task scheduler, Run key,
// registry, process table and RustDesk's uninstaller are simulated. The
// last report is a real HTTP POST through agent.PostRemoval. With -removal
// the simulator sleeps for real while it waits for the starting report to be
// acknowledged (-ack-wait, -ack-poll), so a test can acknowledge it from a
// heartbeat meanwhile.

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
)

type removalState struct {
	InstallDir    string          `json:"installDir"`
	Tasks         map[string]bool `json:"tasks"`
	Run           map[string]bool `json:"run"`
	Registry      map[string]bool `json:"registry"`
	Rustdesk      bool            `json:"rustdesk"`
	RustdeskFails bool            `json:"rustdeskFails,omitempty"`
	NotSystem     bool            `json:"notSystem,omitempty"`
	ReportBase    string          `json:"reportBase"`
	Calls         []string        `json:"calls"`
}

type simUninstall struct {
	st          *removalState
	file        string
	rid, secret string
}

func (u *simUninstall) save() {
	b, _ := json.Marshal(u.st)
	_ = os.WriteFile(u.file, b, 0o600)
}
func (u *simUninstall) call(c string) { u.st.Calls = append(u.st.Calls, c); u.save() }

func (u *simUninstall) Operator() (string, bool, bool, error) {
	if u.st.NotSystem {
		return `WKS\admin`, true, false, nil
	}
	return `NT AUTHORITY\SYSTEM`, true, true, nil
}
func (u *simUninstall) TaskExists(n string) (bool, error) { return u.st.Tasks[n], nil }
func (u *simUninstall) DeleteTask(n string) error {
	delete(u.st.Tasks, n)
	u.call("delete task " + n)
	return nil
}
func (u *simUninstall) DeleteRunValue(n string) (bool, error) {
	had := u.st.Run[n]
	delete(u.st.Run, n)
	if had {
		u.call("delete run " + n)
	}
	return had, nil
}
func (u *simUninstall) DeleteRegistryTree(view string) (bool, error) {
	had := u.st.Registry[view]
	delete(u.st.Registry, view)
	if had {
		u.call("delete registry " + view)
	}
	return had, nil
}
func (u *simUninstall) StopImages(paths []string) (int, error) {
	for _, p := range paths {
		u.call("stop " + filepath.Base(p))
	}
	return 0, nil
}
func (u *simUninstall) Unlock(string) error          { return nil }
func (u *simUninstall) DeleteAtRestart(string) error { return nil }
func (u *simUninstall) RustdeskInstalled() bool      { return u.st.Rustdesk }
func (u *simUninstall) RemoveRustdesk() error {
	u.call("remove rustdesk")
	if u.st.RustdeskFails {
		return errors.New("rustdesk.exe is still installed after its uninstaller ran")
	}
	u.st.Rustdesk = false
	u.save()
	return nil
}
func (u *simUninstall) Identity() (string, string, error) { return u.rid, u.secret, nil }
func (u *simUninstall) Report(_ string, rid, secret string, r agent.RemovalReport) error {
	u.call("report " + r.JobID)
	return agent.PostRemoval(u.st.ReportBase, rid, secret, r)
}

// simRemover is the action's AgentRemover over simUninstall.
type simRemover struct {
	u     *simUninstall
	paths agent.Paths
}

func (r simRemover) approved(job string, rm bool) agent.ApprovedRemoval {
	return agent.ApprovedRemoval{Paths: r.paths, JobID: job, RemoveRustdesk: rm, ProgramData: filepath.Dir(r.paths.StateDir)}
}
func (r simRemover) Refusal(job string, rm bool) string {
	if err := agent.ApprovedRemovalRefusal(r.approved(job, rm), r.u); err != nil {
		return err.Error()
	}
	return ""
}
func (r simRemover) Plan(job string, rm bool) map[string]string {
	return agent.RemovalPlan(r.approved(job, rm), r.u)
}
func (r simRemover) Remove(job string, rm bool) (action.RemovalOutcome, error) {
	res, err := agent.RemoveForApprovedAction(r.approved(job, rm), r.u)
	if err != nil {
		return action.RemovalOutcome{}, err
	}
	return action.RemovalOutcome{Removed: len(res.Removed), AtRestart: len(res.AtRestart), Failed: len(res.Errors), Rustdesk: res.Rustdesk, Reported: res.Reported}, nil
}

func loadRemoval(file, stateDir, rid, secret string) (simRemover, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return simRemover{}, err
	}
	st := &removalState{}
	if err := json.Unmarshal(b, st); err != nil {
		return simRemover{}, err
	}
	if st.InstallDir == "" || st.ReportBase == "" {
		return simRemover{}, errors.New("-removal needs installDir and reportBase")
	}
	u := &simUninstall{st: st, file: file, rid: rid, secret: secret}
	return simRemover{u: u, paths: agent.Paths{InstallDir: st.InstallDir, StateDir: stateDir}}, nil
}
