package tray

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"image"
	"image/color"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
	"github.com/agit8or1/rem0te/windows-installer/internal/recording"
)

// 0.262 (§265): session recording — the frames, the state, the words, and
// the round trip through the host with the real recording controller.

const recID = "clrec0000000000000000042"

func TestRecordingFrameRules(t *testing.T) {
	good := []Frame{
		{T: FrameRecNotice, ID: "0011aabb", Rec: recID, Answer: RecShown},
		{T: FrameRecNotice, ID: "0011aabb", Rec: recID, Answer: RecCannotShow, Reason: "no window"},
		{T: FrameRecNotice, ID: "0011aabb", Rec: recID, Answer: RecLost},
		{T: FrameRecFrame, Rec: recID, Shot: "/9j/AAAA"},
	}
	for _, f := range good {
		if _, err := CheckFromTray(f); err != nil {
			t.Errorf("%+v refused: %v", f, err)
		}
	}
	bad := []Frame{
		{T: FrameRecNotice, ID: "0011aabb", Rec: "not-an-id", Answer: RecShown},
		{T: FrameRecNotice, ID: "0011aabb", Rec: recID, Answer: "dismissed"},
		{T: FrameRecNotice, ID: "0011aabb", Rec: recID, Answer: RecShown, Reason: "why"},
		{T: FrameRecNotice, Rec: recID, Answer: RecShown},
		{T: FrameRecNotice, ID: "0011aabb", Rec: recID, Answer: RecShown, Text: "x"},
		{T: FrameRecFrame, Rec: recID},
		{T: FrameRecFrame, Rec: recID, Shot: "not base64!"},
		{T: FrameRecFrame, Rec: recID, Shot: strings.Repeat("A", (MaxRecFrameBytes*4)/3+8)},
		{T: FrameRecFrame, Rec: recID, Shot: "/9j/AAAA", ID: "0011aabb"},
	}
	for _, f := range bad {
		if _, err := CheckFromTray(f); !errors.Is(err, ErrFrame) {
			t.Errorf("%+v taken", f.T)
		}
	}
	// A frame near the cap crosses the pipe (it is over the small-frame limit).
	var buf bytes.Buffer
	big := Frame{T: FrameRecFrame, Rec: recID, Shot: strings.Repeat("A", 600<<10)}
	if err := WriteFrame(&buf, big); err != nil {
		t.Fatal(err)
	}
	if f, err := NewReader(&buf).Next(); err != nil || f.T != FrameRecFrame {
		t.Fatalf("large recframe refused: %v", err)
	}
}

func TestCleanStateRecording(t *testing.T) {
	ok := &RecordingState{ID: recID, Fps: 2, MaxWidth: 1600, Quality: 60}
	if s := CleanState(State{Recording: ok}); s.Recording == nil || *s.Recording != *ok {
		t.Fatal("a good request was dropped")
	}
	for _, r := range []*RecordingState{
		{ID: "x", Fps: 2, MaxWidth: 1600, Quality: 60},
		{ID: recID, Fps: 0, MaxWidth: 1600, Quality: 60},
		{ID: recID, Fps: 6, MaxWidth: 1600, Quality: 60},
		{ID: recID, Fps: 2, MaxWidth: 100, Quality: 60},
		{ID: recID, Fps: 2, MaxWidth: 1600, Quality: 99},
	} {
		if s := CleanState(State{Recording: r}); s.Recording != nil {
			t.Errorf("%+v kept", r)
		}
	}
}

func TestRecordingNoticeWords(t *testing.T) {
	if RecordingNoticeTitle != "This session is being recorded" {
		t.Fatal(RecordingNoticeTitle)
	}
	want := "Prov is connected to this computer and is recording the screen.\n\nRecording stops when the remote session ends. This notice stays on the screen for as long as recording continues."
	if got := RecordingNoticeText("Prov"); got != want {
		t.Fatalf("%q", got)
	}
	if got := RecordingNoticeText(""); !strings.HasPrefix(got, "Your IT provider is connected") {
		t.Fatalf("%q", got)
	}
	if RecordingPolicy("all") != recording.PolicyAll || RecordingPolicy("unattended") != recording.PolicyUnattended || RecordingPolicy("off") != recording.PolicyOff || RecordingPolicy("on") != "" {
		t.Fatal("policy")
	}
}

func TestFrameGate(t *testing.T) {
	g := &FrameGate{KeepAlive: 10 * time.Second}
	t0 := time.Unix(1000, 0)
	a, b := []byte{1, 2, 3}, []byte{1, 2, 4}
	if !g.Want(a, t0) || g.Want(a, t0.Add(time.Second)) || !g.Want(b, t0.Add(2*time.Second)) || g.Want(b, t0.Add(5*time.Second)) || !g.Want(b, t0.Add(13*time.Second)) {
		t.Fatal("gate: unchanged frames are skipped, a changed one is sent, and one is sent at least every KeepAlive")
	}
}

func TestEncodeFrame(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 2400, 1200))
	for y := 0; y < 1200; y++ {
		for x := 0; x < 2400; x++ {
			img.Set(x, y, color.RGBA{uint8(x * 7), uint8(y * 13), uint8(x ^ y), 255})
		}
	}
	j, err := EncodeFrame(img, 1600, 60)
	if err != nil || len(j) > MaxRecFrameBytes || !recording.IsJPEG(j) {
		t.Fatalf("%d bytes, %v", len(j), err)
	}
	if _, err := EncodeFrame(image.NewRGBA(image.Rect(0, 0, 0, 0)), 1600, 60); err == nil {
		t.Fatal("an empty capture encoded")
	}
}

type recAPI struct {
	mu     sync.Mutex
	segs   int
	frames int
	ends   []*devsig.Signed
}

func (a *recAPI) Start(context.Context, *devsig.Signed) (recording.StartReply, error) {
	return recording.StartReply{Record: true, RecordingID: recID, Fps: 2, MaxWidth: 1600, Quality: 60, SegmentSeconds: 10, MaxMinutes: 60}, nil
}
func (a *recAPI) Segment(_ context.Context, _ string, _ *devsig.Signed, body []byte) error {
	fr, err := recording.Decode(body)
	if err != nil {
		return err
	}
	a.mu.Lock()
	a.segs++
	a.frames += len(fr)
	a.mu.Unlock()
	return nil
}
func (a *recAPI) End(_ context.Context, _ string, s *devsig.Signed) error {
	a.mu.Lock()
	a.ends = append(a.ends, s)
	a.mu.Unlock()
	return nil
}

// TestRecordingThroughTheHost runs the tray host's Serve with the real
// recording controller: only the console session is asked, frames count
// only after the notice is shown, and the request goes when the session ends.
func TestRecordingThroughTheHost(t *testing.T) {
	c, p, _ := newCore(t, deviceCred, true)
	p.recMode = "all"
	api := &recAPI{}
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	rc := &recording.Controller{API: api, Key: key, RustdeskID: deviceCred.RustdeskID, SecretSHA256: "ab"}
	c.Rec = RecAdapter{C: rc}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serve := func(sess Session) (*PipeBackend, chan State) {
		downR, downW := io.Pipe()
		upR, upW := io.Pipe()
		nonce := NewNonce()
		go func() {
			r := NewReader(upR)
			if Attach(r, nonce) == nil {
				_ = Serve(ctx, c, sess, r, downW, nil)
			}
			downW.Close()
		}()
		b, err := NewPipeBackend(downR, upW, nonce, func() { upW.Close(); downR.Close() })
		if err != nil {
			t.Fatal(err)
		}
		states := make(chan State, 16)
		b.Start(func(s State) { states <- s })
		return b, states
	}
	wait := func(states chan State, ok func(State) bool, what string) State {
		t.Helper()
		deadline := time.After(8 * time.Second)
		for {
			select {
			case s := <-states:
				if ok(s) {
					return s
				}
			case <-deadline:
				t.Fatalf("no state: %s", what)
			}
		}
	}
	console, cs := serve(Session{ID: 1, User: `PC\carol`, Console: true})
	other, os := serve(Session{ID: 2, User: `PC\rdp`, Console: false})
	wait(cs, func(s State) bool { return s.Business == "Acme" }, "first state")
	wait(os, func(s State) bool { return s.Business == "Acme" }, "first state (other)")
	if c.RecPolicy() != "all" {
		t.Fatalf("policy %q", c.RecPolicy())
	}
	rc.Poll(ctx, 1, recording.Policy(c.RecPolicy()))
	s := wait(cs, func(s State) bool { return s.Recording != nil }, "the recording request")
	if s.Recording.ID != recID || s.Recording.Fps != 2 {
		t.Fatalf("%+v", s.Recording)
	}
	// Frames before "shown" are not kept.
	jpg := []byte{0xFF, 0xD8, 1, 2, 3, 0xFF, 0xD9}
	_ = console.RecFrame(recID, jpg)
	if err := other.RecNotice(ctx, recID, RecShown, ""); err == nil {
		t.Fatal("a session that is not the console started the recording")
	}
	if err := console.RecNotice(ctx, recID, RecShown, ""); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		jpg[3] = byte(i)
		if err := console.RecFrame(recID, jpg); err != nil {
			t.Fatal(err)
		}
		_ = other.RecFrame(recID, jpg) // dropped: not the session showing the notice
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	rc.Poll(ctx, 0, recording.PolicyAll)
	wait(cs, func(s State) bool { return s.Recording == nil }, "the request withdrawn")
	ctx2, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	rc.Stop(ctx2)
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.segs != 1 || api.frames != 3 || len(api.ends) != 1 {
		t.Fatalf("%d segments, %d frames, %d ends", api.segs, api.frames, len(api.ends))
	}
	b, err := devsig.Open(api.ends[0], devsig.PublicB64(key), devsig.RecordingEndPrefix)
	if err != nil || !strings.Contains(string(b), `"reason":"session_ended"`) {
		t.Fatalf("%s %v", b, err)
	}
	// The other session's tray never saw a request.
	for {
		select {
		case s := <-os:
			if s.Recording != nil {
				t.Fatal("a session that is not the console was asked to record")
			}
			continue
		default:
		}
		break
	}
}

func TestLocalBackendRecordsNothing(t *testing.T) {
	c, _, _ := newCore(t, Credential{TrayKey: "tk_" + strings.Repeat("a", 24) + "." + strings.Repeat("B", 43)}, false)
	b := NewLocalBackend(c, `PC\dave`)
	if err := b.RecNotice(context.Background(), recID, RecShown, ""); !errors.Is(err, ErrNoRecording) {
		t.Fatal(err)
	}
	if err := b.RecFrame(recID, []byte{0xFF, 0xD8, 0xFF, 0xD9}); !errors.Is(err, ErrNoRecording) {
		t.Fatal(err)
	}
}
