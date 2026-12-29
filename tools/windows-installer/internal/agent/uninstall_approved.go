package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Removing the signed agent from the console (0.250, §251,
// dm.windows-agent-removal-console): the approved action
// windows.agent.remove@1, which internal/action verifies (signature,
// target, window, two distinct approvers, never direct mode) and then hands
// to RemoveForApprovedAction through its AgentRemover.
//
// It is the same removal as the command at the computer (removeInstall:
// the same names, order, link rule and restart rule) with the other entry
// rule. `rem0te-agent.exe uninstall` refuses SYSTEM, so nothing the portal
// starts can run it (§236); this entry accepts ONLY SYSTEM, because the one
// thing that may call it is the action runner the heartbeat starts, after a
// plan two approvers signed. Neither entry reaches the other's: an
// administrator at the computer cannot name a job, and the action runner
// cannot pass the command's checks.
//
// RustDesk follows the plan's signed choice, as --keep-rustdesk and
// --remove-rustdesk do, and keeping it after Managed Secure Access changed
// it is refused, as at the computer.

// ApprovedJobRE is the job id the approved path carries: the plan's own.
var ApprovedJobRE = regexp.MustCompile(`^[a-f0-9]{32}$`)

// ApprovedOperator is what the last report names as the operator (the
// portal's AgentRemovedDto charset): no Windows account ran it.
const ApprovedOperator = "approved action"

// ApprovedRemoval is what the action runner passes.
type ApprovedRemoval struct {
	Paths          Paths
	JobID          string
	RemoveRustdesk bool
	// Self is this running program; Held, files this process holds open
	// (the job's lock and the agent log), each left for the next restart.
	Self        string
	Held        []string
	ProgramData string
}

func approvedChoice(remove bool) RustdeskChoice {
	if remove {
		return RustdeskRemove
	}
	return RustdeskKeep
}

// approvedOperator: SYSTEM only, the reverse of uninstallOperator.
func approvedOperator(lo LocalOperator) error {
	_, _, system, err := lo.Operator()
	switch {
	case err != nil:
		return fmt.Errorf("%w: the approved removal cannot tell who is running it: %v", ErrRefuse, err)
	case !system:
		return fmt.Errorf("%w: the approved removal runs only as SYSTEM, from the action runner; at the computer use `rem0te-agent.exe uninstall`", ErrRefuse)
	}
	return nil
}

// ApprovedRemovalRefusal is why the approved removal would refuse here now,
// without changing anything: not SYSTEM, a job id that is not one, or
// keeping RustDesk after Managed Secure Access changed it. Nil when it
// would run.
func ApprovedRemovalRefusal(o ApprovedRemoval, ops UninstallOps) error {
	if err := approvedOperator(ops); err != nil {
		return err
	}
	if !ApprovedJobRE.MatchString(o.JobID) {
		return fmt.Errorf("%w: not an approved job id", ErrRefuse)
	}
	return msaKeepRefusal(UninstallOptions{Paths: o.Paths}, ops, approvedChoice(o.RemoveRustdesk))
}

// RemovalPlan is what the removal would touch on this computer now, read
// only: the starting report the portal records before anything is removed.
// Values are short words and counts (the result's observed map holds 80
// characters a value), never a path.
func RemovalPlan(o ApprovedRemoval, ops UninstallOps) map[string]string {
	plan := map[string]string{"rustdesk": "keep"}
	if o.RemoveRustdesk {
		plan["rustdesk"] = "remove"
	}
	if ops.RustdeskInstalled() {
		plan["rustdeskInstalled"] = "true"
	} else {
		plan["rustdeskInstalled"] = "false"
	}
	tasks := []string{}
	for _, t := range UninstallTasks {
		if ok, err := ops.TaskExists(t); err == nil && ok {
			tasks = append(tasks, t)
		}
	}
	plan["tasks"] = strings.Join(tasks, ",")
	if plan["tasks"] == "" {
		plan["tasks"] = "none"
	}
	dirs := 0
	for _, d := range []string{o.Paths.StateDir, o.Paths.InstallDir} {
		if fi, err := os.Lstat(d); err == nil && fi.IsDir() {
			dirs++
		}
	}
	pd := o.ProgramData
	if pd == "" {
		pd = filepath.Dir(o.Paths.StateDir)
	}
	if ents, err := os.ReadDir(pd); err == nil {
		for _, e := range ents {
			if BootstrapDirRE.MatchString(e.Name()) {
				dirs++
			}
		}
	}
	plan["folders"] = strconv.Itoa(dirs)
	if uninstallPortal(o.Paths) != "" {
		plan["finalReport"] = "portal"
	} else {
		plan["finalReport"] = "none"
	}
	return plan
}

// RemoveForApprovedAction removes the agent for the approved action o.JobID.
// A refusal (ErrRefuse) changes nothing. The last report names the job, so
// the portal can record the action's outcome after the journal and the
// results folder are gone.
func RemoveForApprovedAction(o ApprovedRemoval, ops UninstallOps) (UninstallResult, error) {
	var res UninstallResult
	if err := ApprovedRemovalRefusal(o, ops); err != nil {
		return res, err
	}
	res.Operator = ApprovedOperator
	removeInstall(UninstallOptions{
		Paths: o.Paths, Rustdesk: approvedChoice(o.RemoveRustdesk), Yes: true, Out: io.Discard, In: strings.NewReader(""),
		Self: o.Self, Held: o.Held, ProgramData: o.ProgramData, approvedJob: o.JobID,
	}, ops, approvedChoice(o.RemoveRustdesk), &res)
	return res, nil
}

// PostRemoval sends the last report: POST <base>/enrollment/agent-removed
// with the device secret, 20 seconds at most. base is
// https://<portal>/api/v1 on Windows (the simulator's is http on loopback).
// The command and the approved action send the same body; the approved one
// adds its job id.
func PostRemoval(base, rid, secret string, r RemovalReport) error {
	body := map[string]any{"rustdeskId": rid, "agentSecret": secret, "operator": r.Operator, "rustdesk": r.Rustdesk, "leftovers": r.Leftovers, "failed": r.Failed}
	if r.JobID != "" {
		body["jobId"] = r.JobID
	}
	raw, _ := json.Marshal(body)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/enrollment/agent-removed", bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("the portal answered HTTP %d", resp.StatusCode)
	}
	return nil
}
