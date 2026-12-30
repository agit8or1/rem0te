package action

// linux.script.run@1 (0.309.1, §258 exception, §313a, sc.run linux): run one
// approved script-library version on the Linux management worker. Changed in
// 0.309.1 at the owner's decision of 2026-12-28.
//
// The same checks as windows.script.run before the job is journaled (the
// signed script block names the content's SHA-256 and length, the content
// delivered beside the envelope is exactly those bytes, SAME_PERSON), with
// two more: the block is a POSIX sh script for Linux, and it declares no
// parameters and the plan passes none, because nothing from the portal may
// reach the shell. The worker then hands the approved bytes to `/bin/sh -s`
// on stdin (LinuxShell; linuxhost/shell.go is the only place in the worker
// that names a shell), stops the run at its timeout with everything it
// started, and reports each output stream capped and redacted like a Windows
// run.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

// LinuxScriptAction is the catalog id.
const LinuxScriptAction = "linux.script.run"

// LinuxShell runs approved script bytes with `/bin/sh -s`, the script on
// stdin and no argument; nil where not available. linuxhost.Shell is the
// real one.
type LinuxShell interface {
	RunShell(script []byte, timeout time.Duration, maxOutput int) ScriptRun
}

// linuxScriptParamsOK: windows.script.run's four closed parameters, with no
// arguments at all.
func linuxScriptParamsOK(p map[string]any) bool {
	args, ok := p["parameters"].(map[string]any)
	return ok && len(args) == 0 && scriptParamsOK(p)
}

func linuxScriptPrecheck(p *Plan, o Options) *Result {
	if o.LinuxShell == nil {
		return &Result{Outcome: "failed", Reason: "no_script_host", Detail: "this worker cannot run scripts here"}
	}
	s := p.Script
	if s == nil {
		return refuse("script_missing", "the plan carries no script block")
	}
	if p.Params["sha256"] != s.ContentSHA256 || p.Params["scriptVersionId"] != s.VersionID || !hex64RE.MatchString(s.ContentSHA256) {
		return refuse("script_mismatch", "the plan's parameters do not name its script block")
	}
	if s.Language != "sh" || s.TargetOS != "linux" {
		return refuse("script_mismatch", "not a POSIX sh script for Linux")
	}
	if len(s.Parameters) != 0 {
		return refuse("arguments_not_allowed", "a Linux script takes no parameters: nothing from the portal reaches the shell")
	}
	if p.Policy.Approval != "direct" {
		for _, ap := range p.Approvers {
			for _, c := range s.Contributors {
				if ap.UserID == c {
					return refuse("contributor_approved", "an approver wrote or edited this script")
				}
			}
		}
	}
	if o.ScriptContent == nil {
		return refuse("no_content", "the script was not delivered with the plan")
	}
	if len(o.ScriptContent) > MaxScriptBytes || len(o.ScriptContent) != s.ContentBytes {
		return refuse("content_mismatch", "the delivered script is not the signed length")
	}
	sum := sha256.Sum256(o.ScriptContent)
	if hex.EncodeToString(sum[:]) != s.ContentSHA256 {
		return refuse("content_mismatch", "the delivered script does not hash to the signed SHA-256")
	}
	return nil
}

func runLinuxScript(p *Plan, o Options) Result {
	start := o.now()
	r := Result{ExecutedAt: start.UTC().Format(time.RFC3339), Observed: map[string]string{"script": p.Script.Name + " v" + itoa(p.Script.Version)}}
	if s, err := o.Platform.SelfSHA256(); err == nil {
		r.AgentSHA256 = s
	}
	sr := &ScriptResult{ContentSHA256: p.Script.ContentSHA256}
	r.Script = sr
	// The bytes were checked in the precheck; check again right before they run.
	sum := sha256.Sum256(o.ScriptContent)
	if hex.EncodeToString(sum[:]) != p.Script.ContentSHA256 {
		r.Outcome, r.Reason, r.Detail = "refused", "content_mismatch", "the delivered script does not hash to the signed SHA-256"
		return r
	}
	run := o.LinuxShell.RunShell(o.ScriptContent, timeoutOf(p, o), MaxScriptOutput)
	sr.DurationMs = run.Duration.Milliseconds()
	sr.Stdout, sr.StdoutTruncated = streamOut(run.Stdout, run.StdoutTotal)
	sr.Stderr, sr.StderrTruncated = streamOut(run.Stderr, run.StderrTotal)
	sr.StdoutBytes, sr.StderrBytes = run.StdoutTotal, run.StderrTotal
	sr.TimedOut = run.TimedOut
	sr.Cleanup = "removed"
	if run.Leftovers {
		r.Observed["leftovers"] = "stopped"
	}
	switch {
	case run.Err != nil:
		r.Outcome, r.Reason, r.Detail = "failed", "start_failed", trim(run.Err.Error())
	case run.TimedOut:
		r.Outcome, r.Reason = "timed_out", "timed_out"
		t, _ := p.Params["timeoutMinutes"].(float64)
		r.Detail = fmt.Sprintf("stopped after %d minute(s), with everything it started; it may have done part of its work", int(t))
	default:
		code := int64(run.ExitCode)
		sr.ExitCode = &code
		r.Observed["exitCode"] = fmt.Sprint(code)
		if code == 0 {
			r.Outcome, r.Detail = "succeeded", "the script exited with code 0"
		} else {
			r.Outcome, r.Reason, r.Detail = "failed", "exit_code", fmt.Sprintf("the script exited with code %d", code)
		}
	}
	return r
}
