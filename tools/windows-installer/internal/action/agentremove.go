package action

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Removing this agent from the console (0.250, §251): windows.agent.remove@1.
//
// The removal deletes the journal, the results folder and the heartbeat task
// that would report a result, so a result written afterwards may never
// leave the computer. The action therefore reports twice, both times through
// the channels the agent already has:
//
//  1. Before anything is removed, it writes a "removal_started" result (what
//     the removal will touch, AgentRemover.Plan) to the results folder,
//     where the heartbeat sends it like any result, and waits for the portal
//     to acknowledge it: the heartbeat deletes an acknowledged result's
//     file. Not acknowledged within AckWait, nothing is removed and the job
//     ends not_executed (start_not_acknowledged), reported normally.
//  2. After the removal, the agent's last report (POST
//     /enrollment/agent-removed, the one `rem0te-agent.exe uninstall`
//     sends) names the job, and the portal records the outcome from it.
//
// If the second never arrives, the portal says the outcome is unknown: the
// agent went silent after starting the removal. It never records success
// it did not see. The parameters are one closed choice, RustDesk kept or
// removed, as the command's --keep-rustdesk and --remove-rustdesk.

// AgentRemoveAction is the catalog id.
const AgentRemoveAction = "windows.agent.remove"

// RemovalStarted is the outcome of the starting report. The portal records
// it without ending the job.
const RemovalStarted = "removal_started"

// AgentRemover is the agent's own removal (internal/agent), wired by the
// Windows agent and the simulator; nil where not available.
type AgentRemover interface {
	// Refusal: why the removal would refuse here now, without changing
	// anything ("" when it would run). Read only.
	Refusal(jobID string, removeRustdesk bool) string
	// Plan: what the removal would touch now, short words and counts. Read only.
	Plan(jobID string, removeRustdesk bool) map[string]string
	// Remove runs the removal and the last report naming jobID.
	Remove(jobID string, removeRustdesk bool) (RemovalOutcome, error)
}

// RemovalOutcome is what the removal reports, counts only.
type RemovalOutcome struct {
	Removed, AtRestart, Failed int
	Rustdesk                   string // kept | removed | not_removed
	Reported                   bool
}

func agentRemoveParamsOK(p map[string]any) bool {
	if len(p) != 1 {
		return false
	}
	s, ok := p["rustdesk"].(string)
	return ok && (s == "keep" || s == "remove")
}

func removeRustdesk(p map[string]any) bool { s, _ := p["rustdesk"].(string); return s == "remove" }

// agentRemovePrecheck runs after verify, which has checked the signature,
// the target, the window and, for a plan not signed in direct mode, two
// distinct approvers. A plan the signer signed in direct mode (no approvers)
// is refused here: removing the agent always needs its approvers (§251);
// the signer refuses such a plan too (direct_not_allowed).
func agentRemovePrecheck(p *Plan, o Options) *Result {
	if p.Policy.Approval != "" {
		return refuse("direct_not_allowed", "removing the agent always needs two approvers; it is never signed in direct mode")
	}
	if o.Remover == nil {
		return &Result{Outcome: "failed", Reason: "no_removal", Detail: "this agent cannot remove itself here"}
	}
	if why := o.Remover.Refusal(p.JobID, removeRustdesk(p.Params)); why != "" {
		return refuse("removal_refused", trim(why))
	}
	return nil
}

// AckWait is how long the action waits for the portal to acknowledge the
// starting report: several heartbeats (every 3 minutes).
const AckWait = 20 * time.Minute

func removeAgent(p *Plan, o Options) Result {
	rm := removeRustdesk(p.Params)
	started := o.now().UTC().Format(time.RFC3339)
	plan := o.Remover.Plan(p.JobID, rm)
	start := Result{JobID: p.JobID, Outcome: RemovalStarted, ExecutedAt: started, Observed: plan,
		Detail: "the agent is about to remove itself; the outcome comes in its last report"}
	if s, err := o.Platform.SelfSHA256(); err == nil {
		start.AgentSHA256 = s
	}
	file := filepath.Join(o.dir("results"), p.JobID+".json")
	if _, err := report(o, start); err != nil {
		return Result{Outcome: "not_executed", Reason: "start_not_reported", Detail: trim("the starting report could not be written: " + err.Error()), ExecutedAt: started}
	}
	wait, poll := o.AckWait, o.AckPoll
	if wait <= 0 {
		wait = AckWait
	}
	if poll <= 0 {
		poll = 10 * time.Second
	}
	acked := false
	for waited := time.Duration(0); ; waited += poll {
		if _, err := os.Stat(file); errors.Is(err, os.ErrNotExist) {
			acked = true
			break
		}
		if waited >= wait {
			break
		}
		o.Platform.Sleep(poll)
	}
	if !acked {
		// final() overwrites the starting report with this one, so the portal
		// sees the job end here even if the start was never recorded.
		return Result{Outcome: "not_executed", Reason: "start_not_acknowledged", ExecutedAt: started, Observed: plan,
			Detail: "the portal did not acknowledge the starting report within " + wait.String() + "; nothing was removed"}
	}
	out, err := o.Remover.Remove(p.JobID, rm)
	r := Result{ExecutedAt: started, Observed: map[string]string{
		"rustdesk": out.Rustdesk, "removed": strconv.Itoa(out.Removed), "leftovers": strconv.Itoa(out.AtRestart),
		"failed": strconv.Itoa(out.Failed), "reported": strconv.FormatBool(out.Reported),
	}}
	switch {
	case err != nil:
		r.Outcome, r.Reason, r.Detail = "refused", "removal_refused", trim(err.Error())
	case out.Failed > 0:
		r.Outcome, r.Reason, r.Detail = "partial", "removal_incomplete", "some of the agent could not be removed"
	default:
		r.Outcome, r.Detail = "succeeded", "the agent removed itself"
	}
	return r
}

// agentRemoveInterrupted: a job journaled "executing" that a later run of
// this agent finds (it was ended part-way). Read only.
func agentRemoveInterrupted(params map[string]any, o Options) map[string]string {
	if o.Remover == nil || !agentRemoveParamsOK(params) {
		return nil
	}
	return o.Remover.Plan("", removeRustdesk(params))
}
