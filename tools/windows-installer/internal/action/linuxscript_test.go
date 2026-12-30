package action

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
)

// linux.script.run@1 (0.309.1, §258 exception, §313a): the worker hands the
// approved bytes, and nothing else, to its LinuxShell; the real `/bin/sh -s`
// is proved in internal/linuxhost/shell_test.go.

const testSh = "#!/bin/sh\necho hello\necho password=hunter2\n"

type fakeShell struct {
	got     [][]byte
	timeout time.Duration
	run     ScriptRun
}

func (f *fakeShell) RunShell(script []byte, timeout time.Duration, max int) ScriptRun {
	f.got = append(f.got, append([]byte(nil), script...))
	f.timeout = timeout
	return f.run
}

func shBlock(content []byte) map[string]any {
	b := scriptBlock(content)
	b["language"], b["targetOs"], b["parameters"] = "sh", "linux", []any{}
	return b
}

func linuxScriptPlan(content []byte, args map[string]any) map[string]any {
	p := rustdeskPlan(map[string]any{"scriptVersionId": "version-0001", "sha256": sum(content), "parameters": args, "timeoutMinutes": float64(5)})
	p["action"] = map[string]any{"id": LinuxScriptAction, "version": 1}
	p["script"] = shBlock(content)
	return p
}

func runLinuxScriptPlan(t *testing.T, plan map[string]any, sh *fakeShell, content []byte) Result {
	t.Helper()
	f, _, opts := workerFixture(t)
	o := opts()
	if sh != nil {
		o.LinuxShell = sh
	}
	o.ScriptContent = content
	o.ScriptMinute = time.Second
	return runWith(t, f, o, f.envelope(plan, nil))
}

func TestLinuxScriptRunsTheApprovedBytesOnly(t *testing.T) {
	sh := &fakeShell{run: ScriptRun{ExitCode: 0, Stdout: []byte("hello\npassword=hunter2\n"), StdoutTotal: 23}}
	r := runLinuxScriptPlan(t, linuxScriptPlan([]byte(testSh), map[string]any{}), sh, []byte(testSh))
	expect(t, r, "succeeded", "")
	if len(sh.got) != 1 || string(sh.got[0]) != testSh || sh.timeout != 5*time.Second {
		t.Fatalf("the shell was given %q (timeout %s)", sh.got, sh.timeout)
	}
	out, _ := base64.StdEncoding.DecodeString(r.Script.Stdout)
	if !strings.Contains(string(out), "hello") || strings.Contains(string(out), "hunter2") || r.Signed == nil {
		t.Fatalf("output %q not redacted, or unsigned", out)
	}
}

func TestLinuxScriptRefusals(t *testing.T) {
	c := []byte(testSh)
	// An argument from the portal never reaches the shell: the catalog refuses it.
	expect(t, runLinuxScriptPlan(t, linuxScriptPlan(c, map[string]any{"x": "id"}), &fakeShell{}, c), "refused", "params_not_allowed")
	// Bytes that are not the signed ones.
	expect(t, runLinuxScriptPlan(t, linuxScriptPlan(c, map[string]any{}), &fakeShell{}, []byte(testSh+"rm -rf /\n")), "refused", "content_mismatch")
	// A PowerShell block on the worker.
	p := linuxScriptPlan(c, map[string]any{})
	p["script"].(map[string]any)["language"], p["script"].(map[string]any)["targetOs"] = "powershell", "windows"
	expect(t, runLinuxScriptPlan(t, p, &fakeShell{}, c), "refused", "script_mismatch")
	// A block that declares parameters.
	p = linuxScriptPlan(c, map[string]any{})
	p["script"].(map[string]any)["parameters"] = scriptBlock(c)["parameters"]
	expect(t, runLinuxScriptPlan(t, p, &fakeShell{}, c), "refused", "arguments_not_allowed")
	// An author among the approvers.
	p = linuxScriptPlan(c, map[string]any{})
	p["script"].(map[string]any)["contributors"] = []any{"user-approver1"}
	expect(t, runLinuxScriptPlan(t, p, &fakeShell{}, c), "refused", "contributor_approved")
	// No shell here, and no content delivered.
	expect(t, runLinuxScriptPlan(t, linuxScriptPlan(c, map[string]any{}), nil, c), "failed", "no_script_host")
	expect(t, runLinuxScriptPlan(t, linuxScriptPlan(c, map[string]any{}), &fakeShell{}, nil), "refused", "no_content")
}

func TestLinuxScriptTimeoutAndExitCode(t *testing.T) {
	c := []byte(testSh)
	expect(t, runLinuxScriptPlan(t, linuxScriptPlan(c, map[string]any{}), &fakeShell{run: ScriptRun{TimedOut: true}}, c), "timed_out", "timed_out")
	r := runLinuxScriptPlan(t, linuxScriptPlan(c, map[string]any{}), &fakeShell{run: ScriptRun{ExitCode: 3}}, c)
	expect(t, r, "failed", "exit_code")
}

func TestLinuxScriptIsNotInTheWindowsCatalog(t *testing.T) {
	f := newFixture(t)
	p := linuxScriptPlan([]byte(testSh), map[string]any{})
	p["artifact"] = map[string]any{"target": "windows/rem0te-agent.exe", "sha256": selfSHA}
	expect(t, f.run(f.envelope(p, nil)), "refused", "unknown_action")
}
