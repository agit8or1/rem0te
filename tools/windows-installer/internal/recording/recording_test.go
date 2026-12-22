package recording

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
)

// jpeg is a minimal byte string with JPEG start and end markers: the format
// checks the markers, not the image (the portal never decodes a frame).
func jpeg(tag byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = tag
	}
	b[0], b[1], b[n-2], b[n-1] = 0xFF, 0xD8, 0xFF, 0xD9
	return b
}

func TestSegmentRoundTrip(t *testing.T) {
	var s Segmenter
	if s.Seal() != nil {
		t.Fatal("an empty segmenter sealed something")
	}
	if err := s.Add(100, jpeg(1, 50)); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(50, jpeg(2, 60)); err != nil { // goes back: taken as 100
		t.Fatal(err)
	}
	if err := s.Add(900, jpeg(3, 70)); err != nil {
		t.Fatal(err)
	}
	if err := s.Add(1000, []byte("not a jpeg")); err == nil {
		t.Fatal("a non-JPEG frame was taken")
	}
	sealed := s.Seal()
	if sealed == nil || sealed.Frames != 3 || sealed.StartMs != 100 || sealed.EndMs != 900 {
		t.Fatalf("sealed %+v", sealed)
	}
	fr, err := Decode(sealed.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 3 || fr[0].OffsetMs != 100 || fr[1].OffsetMs != 100 || fr[2].OffsetMs != 900 || !bytes.Equal(fr[2].JPEG, jpeg(3, 70)) {
		t.Fatalf("decoded %+v", fr)
	}
	if s.Frames() != 0 || s.Len() != 0 {
		t.Fatal("seal did not start a new segment")
	}
}

func TestDecodeRefusesMalformed(t *testing.T) {
	var s Segmenter
	_ = s.Add(0, jpeg(1, 40))
	_ = s.Add(10, jpeg(2, 40))
	good := s.Seal().Body
	cases := map[string][]byte{
		"bad magic":     append([]byte("R0SEG2\n"), good[len(SegmentMagic):]...),
		"cut short":     good[:len(good)-5],
		"empty":         []byte(SegmentMagic),
		"half a header": append(append([]byte(nil), good...), 0, 0, 0),
		"offset goes back": func() []byte {
			b := append([]byte(nil), good...)
			// second frame's offset (after magic, header 8, first jpeg 40) to 0, first to 5000
			b[len(SegmentMagic)+3] = 0x88
			b[len(SegmentMagic)+2] = 0x13
			return b
		}(),
		"not a jpeg": func() []byte {
			b := append([]byte(nil), good...)
			b[len(SegmentMagic)+8] = 0x00
			return b
		}(),
	}
	for name, b := range cases {
		if _, err := Decode(b); err == nil {
			t.Errorf("%s: decoded", name)
		}
	}
}

func TestSegmentLimits(t *testing.T) {
	var s Segmenter
	big := jpeg(7, MaxFrameBytes)
	if err := s.Add(0, jpeg(7, MaxFrameBytes+1)); err == nil {
		t.Fatal("a frame over MaxFrameBytes was taken")
	}
	n := 0
	for s.Fits(len(big)) {
		if err := s.Add(int64(n), big); err != nil {
			t.Fatal(err)
		}
		n++
	}
	if s.Len() > MaxSegmentBytes || n != MaxSegmentBytes/(MaxFrameBytes+8) {
		t.Fatalf("%d frames, %d bytes", n, s.Len())
	}
	if err := s.Add(int64(n), big); err == nil {
		t.Fatal("a frame past the segment limit was taken")
	}
}

// ── The controller, with a fake portal and clock ────────────────────────────

type fakeAPI struct {
	mu       sync.Mutex
	starts   []*devsig.Signed
	reply    StartReply
	startErr error
	segs     []*devsig.Signed
	bodies   [][]byte
	ends     []*devsig.Signed
	segErr   func(n int) error
	block    chan struct{}
}

func (f *fakeAPI) Start(_ context.Context, s *devsig.Signed) (StartReply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts = append(f.starts, s)
	return f.reply, f.startErr
}

func (f *fakeAPI) Segment(_ context.Context, _ string, s *devsig.Signed, body []byte) error {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.segErr != nil {
		if err := f.segErr(len(f.segs)); err != nil {
			f.segs = append(f.segs, nil)
			return err
		}
	}
	f.segs = append(f.segs, s)
	f.bodies = append(f.bodies, body)
	return nil
}

func (f *fakeAPI) End(_ context.Context, _ string, s *devsig.Signed) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ends = append(f.ends, s)
	return nil
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); c.t = c.t.Add(d); c.mu.Unlock() }

const recID = "clrec0000000000000000001"

func setup(t *testing.T) (*Controller, *fakeAPI, *clock, ed25519.PrivateKey) {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	api := &fakeAPI{reply: StartReply{Record: true, RecordingID: recID, Fps: 2, MaxWidth: 1600, Quality: 60, SegmentSeconds: 10, MaxMinutes: 60}}
	clk := &clock{t: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)}
	c := &Controller{API: api, Key: key, RustdeskID: "123456789", SecretSHA256: "ab", Version: "0.262.0", Now: clk.now}
	return c, api, clk, key
}

func drain(t *testing.T, c *Controller) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for c.Pending() > 0 {
		select {
		case <-ctx.Done():
			t.Fatal("the upload queue never drained")
		case <-time.After(10 * time.Millisecond):
		}
	}
	time.Sleep(20 * time.Millisecond)
}

func open[T any](t *testing.T, s *devsig.Signed, key ed25519.PrivateKey, prefix string) (T, []byte) {
	t.Helper()
	var v T
	b, err := devsig.Open(s, devsig.PublicB64(key), prefix)
	if err != nil {
		t.Fatalf("statement does not verify under %q: %v", prefix, err)
	}
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v, b
}

func TestPolicyOffAsksNothing(t *testing.T) {
	c, api, _, _ := setup(t)
	c.Poll(context.Background(), 1, PolicyOff)
	if len(api.starts) != 0 || c.Active() != "" {
		t.Fatal("asked to record with recording off")
	}
}

func TestRecordingWholeChain(t *testing.T) {
	c, api, clk, key := setup(t)
	c.Poll(context.Background(), 1, PolicyAll)
	if len(api.starts) != 1 || c.Active() != recID {
		t.Fatalf("start not asked: %d %q", len(api.starts), c.Active())
	}
	st, stBytes := open[StartStatement](t, api.starts[0], key, devsig.RecordingStartPrefix)
	if st.Schema != StartSchema || st.RustdeskID != "123456789" || len(st.Nonce) != 32 || st.RemoteSessions != 1 {
		t.Fatalf("start statement %+v", st)
	}
	if c.StateFor(2, false) != nil {
		t.Fatal("a session that is not the console was asked to show the notice")
	}
	req := c.StateFor(1, true)
	if req == nil || req.ID != recID || req.Fps != 2 {
		t.Fatalf("console request %+v", req)
	}
	// Frames before the notice is shown are not kept.
	c.Frame(1, recID, jpeg(9, 100))
	if err := c.Notice(1, true, recID, NoticeShown, ""); err != nil {
		t.Fatal(err)
	}
	if err := c.Notice(1, true, recID, NoticeShown, ""); err == nil {
		t.Fatal("a second shown was accepted")
	}
	for i := 0; i < 25; i++ { // 25 frames, 1 s apart: 10 s segments -> 3
		clk.add(time.Second)
		c.Frame(1, recID, jpeg(byte(i), 200+i))
		c.Frame(2, recID, jpeg(byte(i), 300))                 // another session: dropped
		c.Frame(1, "clother000000000000000001", jpeg(1, 300)) // another recording: dropped
	}
	clk.add(time.Second)
	c.Poll(context.Background(), 1, PolicyAll)
	c.Poll(context.Background(), 0, PolicyAll)
	if c.Active() != "" || c.StateFor(1, true) != nil {
		t.Fatal("the recording did not end when the session did")
	}
	drain(t, c)
	if len(api.segs) != 3 || len(api.ends) != 1 {
		t.Fatalf("%d segments, %d ends", len(api.segs), len(api.ends))
	}
	prev := SHA256Hex(stBytes)
	frames := 0
	for i, s := range api.segs {
		ss, _ := open[SegmentStatement](t, s, key, devsig.RecordingSegmentPrefix)
		if ss.Seq != i || ss.RecordingID != recID || ss.PrevSHA256 != prev || ss.SHA256 != SHA256Hex(api.bodies[i]) || ss.Bytes != len(api.bodies[i]) {
			t.Fatalf("segment %d: %+v", i, ss)
		}
		fr, err := Decode(api.bodies[i])
		if err != nil || len(fr) != ss.Frames || fr[0].OffsetMs != ss.StartMs || fr[len(fr)-1].OffsetMs != ss.EndMs {
			t.Fatalf("segment %d body: %v", i, err)
		}
		if _, err := devsig.Open(s, devsig.PublicB64(key), devsig.RecordingEndPrefix); err == nil {
			t.Fatal("a segment statement verified as an end statement")
		}
		prev = ss.SHA256
		frames += ss.Frames
	}
	end, _ := open[EndStatement](t, api.ends[0], key, devsig.RecordingEndPrefix)
	if end.Reason != EndSessionEnded || end.Segments != 3 || end.LastSHA256 != prev || end.Frames != 25 || frames != 25 || end.Dropped != 0 {
		t.Fatalf("end %+v (frames %d)", end, frames)
	}
	// Still connected after it ended, then connected again: one ask per run.
	c.Poll(context.Background(), 1, PolicyAll)
	if len(api.starts) != 2 {
		t.Fatalf("a new run of sessions was not asked about (%d)", len(api.starts))
	}
	c.Poll(context.Background(), 1, PolicyAll)
	if len(api.starts) != 2 {
		t.Fatal("asked twice in one run of sessions")
	}
}

func endOf(t *testing.T, c *Controller, api *fakeAPI, key ed25519.PrivateKey) EndStatement {
	t.Helper()
	drain(t, c)
	if len(api.ends) != 1 {
		t.Fatalf("%d end statements", len(api.ends))
	}
	e, _ := open[EndStatement](t, api.ends[0], key, devsig.RecordingEndPrefix)
	return e
}

func TestNoNoticeNoRecording(t *testing.T) {
	c, api, clk, key := setup(t)
	c.Poll(context.Background(), 1, PolicyAll)
	clk.add(31 * time.Second)
	c.Poll(context.Background(), 1, PolicyAll)
	e := endOf(t, c, api, key)
	if e.Reason != EndNoticeUnavailable || e.Segments != 0 || e.Frames != 0 || len(api.segs) != 0 {
		t.Fatalf("%+v", e)
	}
}

func TestCannotShowEndsIt(t *testing.T) {
	c, api, _, key := setup(t)
	c.Poll(context.Background(), 1, PolicyAll)
	if err := c.Notice(1, true, recID, NoticeCannotShow, "no tray"); err != nil {
		t.Fatal(err)
	}
	if e := endOf(t, c, api, key); e.Reason != EndNoticeUnavailable {
		t.Fatalf("%+v", e)
	}
}

func TestTrayGoneEndsIt(t *testing.T) {
	c, api, clk, key := setup(t)
	c.Poll(context.Background(), 1, PolicyAll)
	_ = c.Notice(1, true, recID, NoticeShown, "")
	clk.add(time.Second)
	c.Frame(1, recID, jpeg(1, 100))
	c.TrayGone(2) // another session: nothing
	if c.Active() == "" {
		t.Fatal("another session's tray ended the recording")
	}
	c.TrayGone(1)
	e := endOf(t, c, api, key)
	if e.Reason != EndNoticeLost || e.Segments != 1 || e.Frames != 1 {
		t.Fatalf("%+v", e)
	}
}

func TestNoticeLostAndStall(t *testing.T) {
	c, api, clk, key := setup(t)
	c.Poll(context.Background(), 1, PolicyAll)
	_ = c.Notice(1, true, recID, NoticeShown, "")
	if err := c.Notice(2, true, recID, NoticeLost, ""); err == nil {
		t.Fatal("another session said the notice was lost")
	}
	clk.add(46 * time.Second)
	c.Poll(context.Background(), 1, PolicyAll)
	if e := endOf(t, c, api, key); e.Reason != EndCaptureStalled {
		t.Fatalf("%+v", e)
	}
}

func TestPolicyTurnedOffEndsIt(t *testing.T) {
	c, api, _, key := setup(t)
	c.Poll(context.Background(), 1, PolicyAll)
	_ = c.Notice(1, true, recID, NoticeShown, "")
	c.Poll(context.Background(), 1, PolicyOff)
	if e := endOf(t, c, api, key); e.Reason != EndPolicyOff {
		t.Fatalf("%+v", e)
	}
}

func TestPortalDeclines(t *testing.T) {
	c, api, _, _ := setup(t)
	api.reply = StartReply{Record: false, Reason: "attended"}
	c.Poll(context.Background(), 1, PolicyUnattended)
	if c.Active() != "" || c.StateFor(1, true) != nil {
		t.Fatal("recording although the portal declined")
	}
	api.reply, api.startErr = StartReply{}, errors.New("unreachable")
	c.Poll(context.Background(), 0, PolicyAll)
	c.Poll(context.Background(), 1, PolicyAll)
	if c.Active() != "" {
		t.Fatal("recording without the portal's recording id")
	}
}

func TestRefusedSegmentStopsIt(t *testing.T) {
	c, api, clk, key := setup(t)
	api.segErr = func(n int) error {
		if n == 0 {
			return &APIError{Status: 413, Code: "RECORDING_TOO_LARGE", Message: "no"}
		}
		return nil
	}
	c.Poll(context.Background(), 1, PolicyAll)
	_ = c.Notice(1, true, recID, NoticeShown, "")
	for i := 0; i < 12; i++ {
		clk.add(time.Second)
		c.Frame(1, recID, jpeg(1, 100))
	}
	drain(t, c)
	c.Poll(context.Background(), 1, PolicyAll)
	if e := endOf(t, c, api, key); e.Reason != EndRefused {
		t.Fatalf("%+v", e)
	}
	if len(api.segs) != 1 {
		t.Fatalf("segments after a refusal were still sent: %d", len(api.segs))
	}
}

func TestBacklogStopsRatherThanDrops(t *testing.T) {
	c, api, clk, key := setup(t)
	api.block = make(chan struct{})
	c.QueueMax = 3000
	c.Poll(context.Background(), 1, PolicyAll)
	_ = c.Notice(1, true, recID, NoticeShown, "")
	for i := 0; i < 40 && c.Active() != ""; i++ {
		clk.add(time.Second)
		c.Frame(1, recID, jpeg(1, 400))
	}
	if c.Active() != "" {
		t.Fatal("a backlog did not stop the recording")
	}
	close(api.block)
	e := endOf(t, c, api, key)
	if e.Reason != EndUploadBacklog || e.Dropped == 0 {
		t.Fatalf("%+v", e)
	}
}

func TestStopFlushes(t *testing.T) {
	c, api, clk, key := setup(t)
	c.Poll(context.Background(), 1, PolicyAll)
	_ = c.Notice(1, true, recID, NoticeShown, "")
	clk.add(time.Second)
	c.Frame(1, recID, jpeg(1, 100))
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c.Stop(ctx)
	if e := endOf(t, c, api, key); e.Reason != EndHostStopping || e.Segments != 1 {
		t.Fatalf("%+v", e)
	}
}

// ── The HTTP client ─────────────────────────────────────────────────────────

func TestHTTPClient(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, 32))
	signed, _ := devsig.Sign(key, devsig.RecordingSegmentPrefix, map[string]string{"x": "y"})
	var got struct {
		path, ctype, rid, secret, rec, stmt string
		body                                []byte
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.path, got.ctype, got.body = r.URL.Path, r.Header.Get("Content-Type"), b
		got.rid, got.secret, got.rec, got.stmt = r.Header.Get("X-Rustdesk-Id"), r.Header.Get("X-Agent-Secret"), r.Header.Get("X-Recording-Id"), r.Header.Get("X-Recording-Statement")
		switch r.URL.Path {
		case "/api/v1/tray/recordings/start":
			_, _ = w.Write([]byte(`{"success":true,"data":{"record":true,"recordingId":"` + recID + `","fps":2}}`))
		case "/api/v1/tray/recordings/segment":
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"success":false,"code":"RECORDING_CHAIN_BROKEN","message":"no"}`))
		default:
			w.WriteHeader(502)
			_, _ = w.Write([]byte(`<html>proxy</html>`))
		}
	}))
	defer srv.Close()
	c := &HTTPClient{Base: srv.URL + "/api/v1", RustdeskID: "123456789", Secret: "s3cret-s3cret-s3cret"}
	r, err := c.Start(context.Background(), signed)
	if err != nil || !r.Record || r.RecordingID != recID {
		t.Fatalf("start: %+v %v", r, err)
	}
	var body map[string]any
	_ = json.Unmarshal(got.body, &body)
	if body["rustdeskId"] != "123456789" || body["agentSecret"] != "s3cret-s3cret-s3cret" || body["signed"] == nil {
		t.Fatalf("start body %v", body)
	}
	err = c.Segment(context.Background(), recID, signed, []byte("R0SEG1\n"))
	var ae *APIError
	if !errors.As(err, &ae) || ae.Code != "RECORDING_CHAIN_BROKEN" || !Refused(err) {
		t.Fatalf("segment: %v", err)
	}
	st, _ := base64.StdEncoding.DecodeString(got.stmt)
	var env devsig.Signed
	if got.ctype != SegmentContentType || got.rid != "123456789" || got.secret == "" || got.rec != recID || json.Unmarshal(st, &env) != nil || env.Sig != signed.Sig || string(got.body) != "R0SEG1\n" {
		t.Fatalf("segment request %+v", got)
	}
	if err := c.End(context.Background(), recID, signed); err == nil || Refused(err) {
		t.Fatalf("a proxy's page was read as the portal's answer: %v", err)
	}
}

// ── The vector the portal's verifier reads (apps/api/scripts/unit-session-recording.mjs) ──

// TestVector writes or checks testdata/vector.json: a recording made by this
// package with a fixed key and fixed nonce, so the portal's TypeScript
// verifier is tested against bytes the agent's own code produced.
// REC_VECTOR_WRITE=1 rewrites it.
func TestVector(t *testing.T) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, 32))
	start := StartStatement{Schema: StartSchema, RustdeskID: "987654321", DeviceSecretSHA256: SHA256Hex([]byte("vector-device-secret")),
		Nonce: "000102030405060708090a0b0c0d0e0f", StartedAt: "2026-12-22T10:00:00.000Z", RemoteSessions: 1, AgentVersion: "0.262.0"}
	ss, _ := devsig.Sign(key, devsig.RecordingStartPrefix, start)
	sb, _ := decodeB64(ss.Statement)
	prev := SHA256Hex(sb)
	type seg struct {
		Signed *devsig.Signed `json:"signed"`
		Body   string         `json:"body"`
	}
	var segs []seg
	for i := 0; i < 2; i++ {
		var s Segmenter
		for f := 0; f < 3; f++ {
			_ = s.Add(int64(i*30000+f*1000), jpeg(byte(i*3+f+1), 64))
		}
		sl := s.Seal()
		sum := SHA256Hex(sl.Body)
		st := SegmentStatement{Schema: SegmentSchema, RecordingID: recID, Seq: i, SHA256: sum, PrevSHA256: prev, Bytes: len(sl.Body), Frames: sl.Frames, StartMs: sl.StartMs, EndMs: sl.EndMs}
		sg, _ := devsig.Sign(key, devsig.RecordingSegmentPrefix, st)
		segs = append(segs, seg{Signed: sg, Body: base64.StdEncoding.EncodeToString(sl.Body)})
		prev = sum
	}
	end := EndStatement{Schema: EndSchema, RecordingID: recID, Segments: 2, LastSHA256: prev, EndedAt: "2026-12-22T10:01:00.000Z", DurationMs: 60000, Reason: EndSessionEnded, Frames: 6}
	es, _ := devsig.Sign(key, devsig.RecordingEndPrefix, end)
	v := map[string]any{
		"note": "Written by internal/recording TestVector (REC_VECTOR_WRITE=1). Read by apps/api/scripts/unit-session-recording.mjs.",
		"key":  devsig.PublicB64(key), "recordingId": recID, "start": ss, "segments": segs, "end": es,
	}
	raw, _ := json.MarshalIndent(v, "", "  ")
	raw = append(raw, '\n')
	p := filepath.Join("testdata", "vector.json")
	if os.Getenv("REC_VECTOR_WRITE") == "1" {
		_ = os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(p, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	old, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (REC_VECTOR_WRITE=1 writes it)", err)
	}
	if !bytes.Equal(old, raw) {
		t.Fatal("testdata/vector.json differs from what this package produces now: the portal's verifier would be tested against stale bytes")
	}
}
