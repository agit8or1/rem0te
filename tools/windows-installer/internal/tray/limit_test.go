package tray

import (
	"sync"
	"testing"
	"time"
)

// 0.191 (code scanning #52, #53): tool and AllowSupport take the lock with a
// deferred unlock. A refusal, an allowance and a check-only call each leave
// the mutex free, under concurrent callers, and the counts are unchanged.
func TestLimitsReleaseTheLockOnEveryPath(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	l := &Limits{Now: func() time.Time { return now }, seen: map[string][]time.Time{}}
	tool := SelfHelpTool{ID: "x.check", PerWindow: 2, Window: time.Minute}

	var wg sync.WaitGroup
	allowed := make(chan bool, 40)
	for i := 0; i < 20; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); l.ToolOK(tool) }()
		go func() { defer wg.Done(); allowed <- l.AllowTool(tool) }()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a Limits call kept the mutex")
	}
	close(allowed)
	n := 0
	for ok := range allowed {
		if ok {
			n++
		}
	}
	if n != tool.PerWindow {
		t.Fatalf("allowed %d runs, want %d", n, tool.PerWindow)
	}
	// Refused support requests leave the lock free too.
	for i := 0; i < 5; i++ {
		l.AllowSupport(`A\one`)
	}
	l.RecordTool(tool) // would deadlock if a refusal had kept the lock
	if l.AllowSupport(`A\one`) {
		t.Fatal("a third support request from one user in an hour was allowed")
	}
}
