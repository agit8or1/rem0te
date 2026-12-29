package action

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// windows.agent.remove@1 (0.250, §251) against a fake remover. The removal
// itself (internal/agent removeInstall) has its own tests; these prove the
// action's rules: two approvers, never direct, the closed choice, the
// starting report before anything is removed, and nothing removed unless
// the portal acknowledged that report.

type fakeRemover struct {
	refusal  string
	removed  []string // job ids Remove ran for
	rustdesk []bool
	err      error
	out      RemovalOutcome
	// seenStart: the starting report was on disk when Remove ran.
	resultsDir string
	seenStart  bool
	// wipe: a folder Remove deletes, as the real removal deletes the state.
	wipe string
}

func (r *fakeRemover) Refusal(string, bool) string { return r.refusal }
func (r *fakeRemover) Plan(_ string, rm bool) map[string]string {
	if rm {
		return map[string]string{"rustdesk": "remove", "tasks": "Rem0teHeartbeat", "folders": "2"}
	}
	return map[string]string{"rustdesk": "keep", "tasks": "Rem0teHeartbeat", "folders": "2"}
}
func (r *fakeRemover) Remove(job string, rm bool) (RemovalOutcome, error) {
	r.removed = append(r.removed, job)
	r.rustdesk = append(r.rustdesk, rm)
	if r.resultsDir != "" {
		_, err := os.Stat(filepath.Join(r.resultsDir, job+".json"))
		r.seenStart = err == nil
	}
	if r.wipe != "" {
		os.RemoveAll(r.wipe)
	}
	return r.out, r.err
}

// ackPlatform acknowledges the starting report after `after` sleeps, as the
// heartbeat does by deleting the acknowledged result's file.
type ackPlatform struct {
	*fakePlatform
	file   string
	after  int
	sleeps int
	seen   []byte
}

func (a *ackPlatform) Sleep(time.Duration) {
	a.sleeps++
	if a.after > 0 && a.sleeps == a.after {
		a.seen, _ = os.ReadFile(a.file)
		os.Remove(a.file)
	}
}

func removalPlan(rustdesk string) map[string]any {
	p := basePlan()
	p["action"] = map[string]any{"id": AgentRemoveAction, "version": 1}
	p["params"] = map[string]any{"rustdesk": rustdesk}
	p["reason"] = "the computer is being handed back to its owner"
	p["policy"] = map[string]any{"risk": "high", "approvalsRequired": 2, "customerSignoff": false}
	signed := p["signedAt"]
	p["approvers"] = []any{
		map[string]any{"userId": "user-approver1", "name": "Olivia", "role": "approver", "credentialSha256": selfSHA, "at": signed},
		map[string]any{"userId": "user-approver2", "name": "Quinn", "role": "approver", "credentialSha256": selfSHA, "at": signed},
	}
	return p
}

func (f *fixture) removalOpts(rm *fakeRemover, ackAfter int) (Options, *ackPlatform) {
	o := f.opts()
	ap := &ackPlatform{fakePlatform: f.p, file: filepath.Join(f.dir, "actions", "results", job+".json"), after: ackAfter}
	o.Platform = ap
	o.Remover = rm
	o.AckWait, o.AckPoll = time.Minute, time.Second
	rm.resultsDir = filepath.Join(f.dir, "actions", "results")
	return o, ap
}

func TestAgentRemoveReportsStartThenRemovesOnceAcknowledged(t *testing.T) {
	f := newFixture(t)
	rm := &fakeRemover{out: RemovalOutcome{Removed: 9, AtRestart: 2, Rustdesk: "kept", Reported: true}}
	o, ap := f.removalOpts(rm, 3)
	r, err := Run(job, f.envelope(removalPlan("keep"), nil), o)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, r, "succeeded", "")
	if len(rm.removed) != 1 || rm.removed[0] != job || rm.rustdesk[0] {
		t.Fatalf("removed %v rustdesk %v", rm.removed, rm.rustdesk)
	}
	if rm.seenStart {
		t.Fatal("the removal ran while the starting report was still unacknowledged")
	}
	// What the portal acknowledged: a removal_started report with the plan.
	if len(ap.seen) == 0 || !strings.Contains(string(ap.seen), `"outcome":"removal_started"`) || !strings.Contains(string(ap.seen), `"rustdesk":"keep"`) {
		t.Fatalf("starting report %s", ap.seen)
	}
	if r.Observed["leftovers"] != "2" || r.Observed["failed"] != "0" || r.Observed["reported"] != "true" || r.Observed["rustdesk"] != "kept" {
		t.Fatalf("observed %v", r.Observed)
	}
}

func TestAgentRemoveWithoutAcknowledgementRemovesNothing(t *testing.T) {
	f := newFixture(t)
	rm := &fakeRemover{}
	o, _ := f.removalOpts(rm, 0) // never acknowledged
	r, err := Run(job, f.envelope(removalPlan("remove"), nil), o)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, r, "not_executed", "start_not_acknowledged")
	if len(rm.removed) != 0 {
		t.Fatal("removed without an acknowledged starting report")
	}
	// The final result replaces the starting report, so it is what the heartbeat sends.
	raw, _ := os.ReadFile(filepath.Join(f.dir, "actions", "results", job+".json"))
	if !strings.Contains(string(raw), "start_not_acknowledged") {
		t.Fatalf("results file %s", raw)
	}
	// A replay answers from the journal and still removes nothing.
	r2, _ := Run(job, f.envelope(removalPlan("remove"), nil), o)
	expect(t, r2, "not_executed", "start_not_acknowledged")
	if len(rm.removed) != 0 {
		t.Fatal("a replay removed")
	}
}

func TestAgentRemoveRustdeskChoiceIsTheSignedOne(t *testing.T) {
	f := newFixture(t)
	rm := &fakeRemover{out: RemovalOutcome{Rustdesk: "removed", Reported: true}}
	o, _ := f.removalOpts(rm, 1)
	r, _ := Run(job, f.envelope(removalPlan("remove"), nil), o)
	expect(t, r, "succeeded", "")
	if len(rm.rustdesk) != 1 || !rm.rustdesk[0] {
		t.Fatalf("rustdesk %v", rm.rustdesk)
	}
}

func TestAgentRemovePartialAndRefusedAreReportedAsSuch(t *testing.T) {
	f := newFixture(t)
	rm := &fakeRemover{out: RemovalOutcome{Removed: 3, Failed: 2, Rustdesk: "kept"}}
	o, _ := f.removalOpts(rm, 1)
	r, _ := Run(job, f.envelope(removalPlan("keep"), nil), o)
	expect(t, r, "partial", "removal_incomplete")

	f2 := newFixture(t)
	rm2 := &fakeRemover{err: errors.New("refused: the approved removal runs only as SYSTEM")}
	o2, _ := f2.removalOpts(rm2, 1)
	r2, _ := Run(job, f2.envelope(removalPlan("keep"), nil), o2)
	expect(t, r2, "refused", "removal_refused")
}

func TestAgentRemoveRefusals(t *testing.T) {
	cases := []struct {
		name, reason string
		plan         func() map[string]any
		rm           *fakeRemover
		noRemover    bool
	}{
		{"one approver", "too_few_approvals", func() map[string]any {
			p := removalPlan("keep")
			p["approvers"] = p["approvers"].([]any)[:1]
			return p
		}, &fakeRemover{}, false},
		{"the same approver twice", "too_few_approvals", func() map[string]any {
			p := removalPlan("keep")
			a := p["approvers"].([]any)
			p["approvers"] = []any{a[0], a[0]}
			return p
		}, &fakeRemover{}, false},
		{"the requester approving", "requester_approved", func() map[string]any {
			p := removalPlan("keep")
			p["approvers"].([]any)[1].(map[string]any)["userId"] = "user-requester"
			return p
		}, &fakeRemover{}, false},
		{"low risk claimed", "risk_understated", func() map[string]any {
			p := removalPlan("keep")
			p["policy"] = map[string]any{"risk": "low", "approvalsRequired": 2, "customerSignoff": false}
			return p
		}, &fakeRemover{}, false},
		{"direct mode", "direct_not_allowed", func() map[string]any {
			return direct(removalPlan("keep"), "high")
		}, &fakeRemover{}, false},
		{"a third RustDesk choice", "params_not_allowed", func() map[string]any {
			p := removalPlan("keep")
			p["params"] = map[string]any{"rustdesk": "ask"}
			return p
		}, &fakeRemover{}, false},
		{"an extra parameter", "params_not_allowed", func() map[string]any {
			p := removalPlan("keep")
			p["params"] = map[string]any{"rustdesk": "keep", "path": `C:\Windows`}
			return p
		}, &fakeRemover{}, false},
		{"Managed Secure Access changed RustDesk and it is kept", "removal_refused", func() map[string]any {
			return removalPlan("keep")
		}, &fakeRemover{refusal: "refused: Managed Secure Access has changed RustDesk's settings"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			o, _ := f.removalOpts(c.rm, 1)
			r, err := Run(job, f.envelope(c.plan(), nil), o)
			if err != nil {
				t.Fatal(err)
			}
			expect(t, r, "refused", c.reason)
			if len(c.rm.removed) != 0 {
				t.Fatal("removed after a refusal")
			}
		})
	}
	// An agent built without a remover fails, final, and touches nothing.
	f := newFixture(t)
	o := f.opts()
	r, _ := Run(job, f.envelope(removalPlan("keep"), nil), o)
	expect(t, r, "failed", "no_removal")
}

func TestAgentRemoveIsNeverDirectAndAlwaysHigh(t *testing.T) {
	a := Lookup(AgentRemoveAction, 1)
	if a == nil || a.Risk(1, 1) != "high" || a.MaxTargets != 1 || a.Repeatable || a.Rollback.Kind != RollbackNone || a.Precheck == nil {
		t.Fatalf("catalog entry %+v", a)
	}
}

// The removal deletes the state folder, journal and results with it: Run
// still answers with the outcome, which the last report carries, and no error.
func TestAgentRemoveSurvivesItsOwnStateGoing(t *testing.T) {
	f := newFixture(t)
	rm := &fakeRemover{out: RemovalOutcome{Removed: 9, Rustdesk: "kept", Reported: true}, wipe: f.dir}
	o, _ := f.removalOpts(rm, 1)
	r, err := Run(job, f.envelope(removalPlan("keep"), nil), o)
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	expect(t, r, "succeeded", "")
	// Nothing is written back: no journal, no result, no new result key.
	// The one file that may outlive the wipe is this job's own lock, which
	// Run holds open across Remove: Windows cannot delete an open file (the
	// real removal marks it DeleteAtRestart), while POSIX unlinks it.
	held := filepath.Join(f.dir, "actions", "locks", job+".lock")
	if _, err := os.Stat(f.dir); errors.Is(err, os.ErrNotExist) {
		return
	}
	var left []string
	filepath.WalkDir(f.dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && p != held {
			left = append(left, p)
		}
		return nil
	})
	if len(left) > 0 {
		t.Fatalf("the removal wrote state back: %v", left)
	}
}
