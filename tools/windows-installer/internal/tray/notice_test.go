package tray

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// 0.253 (§254): patch notices — the frame, the state, the words, and the
// round trip through the host. The tray only shows and asks; the portal
// decides every deferral.

const noticeID = "clx0000000000000000000042"

func goodNotice() *NoticeState {
	return &NoticeState{ID: noticeID, Kind: "install", Round: 0, Policy: "Weekly patching", DeferralsLeft: 2, DeferralMinutes: 240, Deadline: "2026-12-23T09:00:00.000Z"}
}

func TestNoticeFrameRules(t *testing.T) {
	good := []Frame{
		{T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: AnswerShown},
		{T: FrameNotice, ID: "0011aabb", Notice: noticeID, Round: 2, Answer: AnswerDefer},
		{T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: AnswerContinue},
		{T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: AnswerCannotShow, Reason: "no window"},
	}
	for _, f := range good {
		if _, err := CheckFromTray(f); err != nil {
			t.Errorf("%+v refused: %v", f, err)
		}
	}
	bad := map[string]Frame{
		"no request id":         {T: FrameNotice, Notice: noticeID, Answer: AnswerShown},
		"not a portal id":       {T: FrameNotice, ID: "0011aabb", Notice: "../../x", Answer: AnswerShown},
		"unknown answer":        {T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: "install_now"},
		"round out of range":    {T: FrameNotice, ID: "0011aabb", Notice: noticeID, Round: 11, Answer: AnswerDefer},
		"negative round":        {T: FrameNotice, ID: "0011aabb", Notice: noticeID, Round: -1, Answer: AnswerDefer},
		"reason on a deferral":  {T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: AnswerDefer, Reason: "because"},
		"a tool riding along":   {T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: AnswerShown, Tool: "dns.flush"},
		"a user it cannot name": {T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: AnswerShown, Text: `PC\admin`},
	}
	for name, f := range bad {
		if _, err := CheckFromTray(f); !errors.Is(err, ErrFrame) {
			t.Errorf("%s: want ErrFrame, got %v", name, err)
		}
	}
	// The host never sends a notice frame; the tray refuses one.
	if _, err := CheckFromHost(Frame{T: FrameNotice, ID: "0011aabb", Notice: noticeID, Answer: AnswerDefer}); !errors.Is(err, ErrFrame) {
		t.Errorf("host notice frame: %v", err)
	}
}

func TestCleanStateNotice(t *testing.T) {
	if s := CleanState(State{Notice: goodNotice()}); s.Notice == nil || s.Notice.ID != noticeID {
		t.Fatalf("a good notice was dropped: %+v", s.Notice)
	}
	for name, mut := range map[string]func(n *NoticeState){
		"bad id":         func(n *NoticeState) { n.ID = "x" },
		"bad kind":       func(n *NoticeState) { n.Kind = "uninstall" },
		"bad deadline":   func(n *NoticeState) { n.Deadline = "tomorrow" },
		"too many left":  func(n *NoticeState) { n.DeferralsLeft = 11 },
		"too short":      func(n *NoticeState) { n.DeferralMinutes = 1 },
		"round too high": func(n *NoticeState) { n.Round = 11 },
	} {
		n := goodNotice()
		mut(n)
		if s := CleanState(State{Notice: n}); s.Notice != nil {
			t.Errorf("%s: kept %+v", name, s.Notice)
		}
	}
	n := goodNotice()
	n.Policy = "Weekly\npatching\x07"
	if s := CleanState(State{Notice: n}); strings.ContainsAny(s.Notice.Policy, "\n\x07") {
		t.Errorf("policy name not made inert: %q", s.Notice.Policy)
	}
}

func TestNoticeWords(t *testing.T) {
	n := *goodNotice()
	txt := NoticeText(n, "Acme IT", time.UTC)
	for _, want := range []string{"Acme IT is about to install Windows updates", "Weekly patching", "Put it off for 4 hours?", "2 more times", "Wed 23 Dec 09:00", "Yes: put it off", "No: go ahead as planned."} {
		if !strings.Contains(txt, want) {
			t.Errorf("notice text lacks %q:\n%s", want, txt)
		}
	}
	if !NoticeAsks(n) || NoticeTitle(n) != "Updates planned" {
		t.Error("a notice with deferrals left asks, titled Updates planned")
	}
	n.Kind, n.DeferralsLeft, n.DeferralMinutes = "restart", 0, 90
	txt = NoticeText(n, "", time.UTC)
	if NoticeAsks(n) || strings.Contains(txt, "Put it off") || !strings.Contains(txt, "restart this computer") || !strings.Contains(txt, "can no longer be put off") || NoticeTitle(n) != "Restart planned" {
		t.Errorf("no deferral left: only information\n%s", txt)
	}
	if NoticeKey(n) != noticeID+"#0" {
		t.Errorf("key %q", NoticeKey(n))
	}
	if got := NoticeReplyText(AnswerDefer, NoticeReply{Until: "2026-12-21T15:00:00.000Z"}); !strings.HasPrefix(got, "Put off until ") {
		t.Errorf("reply %q", got)
	}
	if got := NoticeReplyText(AnswerContinue, NoticeReply{}); got != "" {
		t.Errorf("continue says nothing, got %q", got)
	}
}

func TestNoticeThroughTheHost(t *testing.T) {
	c, p, _ := newCore(t, deviceCred, true)
	p.notice = map[string]any{"id": noticeID, "kind": "install", "round": 0, "policy": "Weekly patching", "deferralsLeft": 1, "deferralMinutes": 60, "deadline": "2026-12-23T09:00:00.000Z"}
	downR, downW := io.Pipe()
	upR, upW := io.Pipe()
	nonce := NewNonce()
	sess := Session{ID: 3, User: `PC\carol`, Console: true}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		r := NewReader(upR)
		if Attach(r, nonce) == nil {
			_ = Serve(ctx, c, sess, r, downW, nil)
		}
	}()
	b, err := NewPipeBackend(downR, upW, nonce, func() { upW.Close(); downR.Close() })
	if err != nil {
		t.Fatal(err)
	}
	states := make(chan State, 4)
	b.Start(func(s State) { states <- s })
	select {
	case s := <-states:
		if s.Notice == nil || s.Notice.ID != noticeID || s.Notice.DeferralsLeft != 1 {
			t.Fatalf("notice not in the state: %+v", s.Notice)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no state")
	}
	if _, err := b.Notice(ctx, noticeID, 0, AnswerShown, ""); err != nil {
		t.Fatal(err)
	}
	// The host takes one request of a kind at a time and frees it just after
	// replying; a person reading the notice is never this fast.
	time.Sleep(100 * time.Millisecond)
	msg, err := b.Notice(ctx, noticeID, 0, AnswerDefer, "")
	if err != nil || !strings.HasPrefix(msg, "Put off until ") {
		t.Fatalf("deferral: %q %v", msg, err)
	}
	// The portal refuses the next one, and the tray is told in the portal's words.
	time.Sleep(100 * time.Millisecond)
	if _, err := b.Notice(ctx, noticeID, 1, AnswerDefer, ""); err == nil || !strings.Contains(err.Error(), "the most this policy allows") {
		t.Fatalf("refusal not passed on: %v", err)
	}
	// A frame the tray may not send never reaches the portal.
	if _, err := b.Notice(ctx, noticeID, 0, "install_now", ""); !errors.Is(err, ErrFrame) {
		t.Fatalf("bad answer: %v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.notices) != 3 {
		t.Fatalf("portal saw %d notice calls, want 3", len(p.notices))
	}
	for _, call := range p.notices {
		// The account is the session's, as the host read it: never the tray's word.
		if call["localUser"] != `PC\carol` || call["noticeId"] != noticeID || call["agentSecret"] != deviceCred.Secret {
			t.Errorf("call %v", call)
		}
		if _, has := call["reason"]; has {
			t.Errorf("a reason sent without cannot_show: %v", call)
		}
	}
}

func TestLocalBackendNotice(t *testing.T) {
	c, p, _ := newCore(t, Credential{TrayKey: "tk_" + strings.Repeat("a", 24) + "." + strings.Repeat("B", 43)}, false)
	b := NewLocalBackend(c, `PC\dave`)
	if _, err := b.Notice(context.Background(), noticeID, 0, AnswerCannotShow, "no desktop"); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.notices) != 1 || p.notices[0]["answer"] != "cannot_show" || p.notices[0]["reason"] != "no desktop" || p.notices[0]["localUser"] != `PC\dave` {
		t.Fatalf("%v", p.notices)
	}
}
