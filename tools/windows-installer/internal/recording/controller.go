package recording

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
)

// Policy is the computer's recording setting as the portal last named it in
// the tray status: "off", "all", "unattended", or "" (not heard yet).
type Policy string

const (
	PolicyOff        Policy = "off"
	PolicyAll        Policy = "all"
	PolicyUnattended Policy = "unattended"
)

// Notice answers from the tray.
const (
	NoticeShown      = "shown"
	NoticeCannotShow = "cannot_show"
	NoticeLost       = "lost"
)

// Request is what the tray in the console session is asked to do: show the
// notice and capture. Nil: nothing to show.
type Request struct {
	ID       string
	Fps      int
	MaxWidth int
	Quality  int
}

const (
	phaseNotice = iota + 1 // waiting for the tray to say the notice is on the screen
	phaseRecording
)

type active struct {
	id        string
	reply     StartReply
	started   time.Time
	startSHA  string
	phase     int
	deadline  time.Time // phaseNotice: no notice by then, no recording
	session   uint32    // the tray session showing the notice
	seg       Segmenter
	segOpened time.Time
	seq       int
	prev      string
	frames    int
	dropped   int
	lastFrame time.Time
	refused   bool
}

type job struct {
	recID  string
	seq    int // -1: the end statement
	signed *devsig.Signed
	body   []byte
}

// Controller decides when to record and keeps the chain. One per tray host.
// Poll is called every few seconds with the number of incoming RustDesk
// sessions; the tray sessions call StateFor, Notice, Frame and TrayGone.
type Controller struct {
	API          API
	Key          ed25519.PrivateKey
	RustdeskID   string
	SecretSHA256 string
	Version      string
	Now          func() time.Time
	// Kick asks every tray session to push its state now (the notice appears
	// or goes at once, not at the next poll).
	Kick func()
	Logf func(string, ...any)
	// NoticeWait: how long the tray has to put the notice on the screen.
	NoticeWait time.Duration
	// StallAfter: no frame for this long ends the recording.
	StallAfter time.Duration
	// QueueMax: bytes waiting to upload before the recording is stopped.
	QueueMax int
	// GiveUpAfter: how long an upload is retried while the portal cannot be reached.
	GiveUpAfter time.Duration

	mu       sync.Mutex
	cur      *active
	episode  bool // a recording was asked for during this run of incoming sessions
	queue    []job
	queued   int
	wake     chan struct{}
	started  bool
	refused  map[string]bool
	inflight bool
}

func (c *Controller) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func (c *Controller) logf(f string, a ...any) {
	if c.Logf != nil {
		c.Logf(f, a...)
	}
}

func (c *Controller) kick() {
	if c.Kick != nil {
		c.Kick()
	}
}

func (c *Controller) noticeWait() time.Duration {
	if c.NoticeWait > 0 {
		return c.NoticeWait
	}
	return 30 * time.Second
}

func (c *Controller) stallAfter() time.Duration {
	if c.StallAfter > 0 {
		return c.StallAfter
	}
	return 45 * time.Second
}

func (c *Controller) queueMax() int {
	if c.QueueMax > 0 {
		return c.QueueMax
	}
	return 64 << 20
}

func (c *Controller) giveUpAfter() time.Duration {
	if c.GiveUpAfter > 0 {
		return c.GiveUpAfter
	}
	return 30 * time.Minute
}

// Active: the recording in progress, "" when none.
func (c *Controller) Active() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cur == nil {
		return ""
	}
	return c.cur.id
}

// Poll is the host's tick. remote is the number of RustDesk connection
// managers running (incoming sessions), or -1 when it could not be read.
func (c *Controller) Poll(ctx context.Context, remote int, policy Policy) {
	c.mu.Lock()
	now := c.now()
	if remote == 0 {
		c.episode = false
		if c.cur != nil {
			c.finishLocked(EndSessionEnded)
		}
		c.mu.Unlock()
		return
	}
	if remote < 0 {
		c.mu.Unlock()
		return
	}
	if a := c.cur; a != nil {
		switch {
		case policy == PolicyOff:
			c.finishLocked(EndPolicyOff)
		case a.refused || c.refused[a.id]:
			c.finishLocked(EndRefused)
		case a.phase == phaseNotice && now.After(a.deadline):
			c.finishLocked(EndNoticeUnavailable)
		case a.phase == phaseRecording && now.Sub(a.lastFrame) > c.stallAfter():
			c.finishLocked(EndCaptureStalled)
		case a.reply.MaxMinutes > 0 && now.Sub(a.started) > time.Duration(a.reply.MaxMinutes)*time.Minute:
			c.finishLocked(EndMaxDuration)
		case a.phase == phaseRecording && a.seg.Frames() > 0 && now.Sub(a.segOpened) >= c.span(a):
			c.sealLocked(a)
		}
		c.mu.Unlock()
		return
	}
	// Someone is connected and nothing is recording. One ask per run of
	// incoming sessions; a recording off by policy is not asked for.
	if c.episode || policy == PolicyOff {
		c.mu.Unlock()
		return
	}
	c.episode = true
	c.mu.Unlock()

	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		c.logf("recording: %v", err)
		return
	}
	st := StartStatement{
		Schema: StartSchema, RustdeskID: c.RustdeskID, DeviceSecretSHA256: c.SecretSHA256, Nonce: hex.EncodeToString(nonce),
		StartedAt: now.UTC().Format(TimeFormat), RemoteSessions: remote, AgentVersion: c.Version,
	}
	signed, err := devsig.Sign(c.Key, devsig.RecordingStartPrefix, st)
	if err != nil {
		c.logf("recording: sign start: %v", err)
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	r, err := c.API.Start(sctx, signed)
	cancel()
	if err != nil {
		// Not reached, or refused: nothing is recorded this session. The
		// portal's own view (no recording for a confirmed session) is what
		// it shows.
		c.logf("recording: start: %v", err)
		return
	}
	if !r.Record {
		c.logf("recording: the portal does not record this session (%s)", clip(r.Reason, 64))
		return
	}
	stmt, _ := devsigStatementBytes(signed)
	a := &active{
		id: r.RecordingID, reply: clampReply(r), started: now, startSHA: SHA256Hex(stmt),
		phase: phaseNotice, deadline: now.Add(c.noticeWait()),
	}
	a.prev = a.startSHA
	c.mu.Lock()
	if c.cur != nil { // a second Poll raced this one
		c.mu.Unlock()
		return
	}
	c.cur = a
	c.mu.Unlock()
	c.logf("recording: %s asked for; waiting for the notice", a.id)
	c.kick()
}

func devsigStatementBytes(s *devsig.Signed) ([]byte, error) {
	return decodeB64(s.Statement)
}

func clampReply(r StartReply) StartReply {
	if r.Fps < 1 {
		r.Fps = 1
	}
	if r.Fps > 5 {
		r.Fps = 5
	}
	if r.MaxWidth < 640 || r.MaxWidth > 2560 {
		r.MaxWidth = 1600
	}
	if r.Quality < 30 || r.Quality > 90 {
		r.Quality = 60
	}
	if r.SegmentSeconds < 5 || r.SegmentSeconds > 120 {
		r.SegmentSeconds = int(SegmentSpan / time.Second)
	}
	if r.MaxMinutes < 0 || r.MaxMinutes > 24*60 {
		r.MaxMinutes = 8 * 60
	}
	return r
}

func (c *Controller) span(a *active) time.Duration {
	return time.Duration(a.reply.SegmentSeconds) * time.Second
}

// StateFor is what the tray in a session should show: the request in the
// console session while a recording is asked for or running, nil elsewhere.
func (c *Controller) StateFor(session uint32, console bool) *Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.cur
	if a == nil || !console {
		return nil
	}
	if a.phase == phaseRecording && a.session != session {
		return nil
	}
	return &Request{ID: a.id, Fps: a.reply.Fps, MaxWidth: a.reply.MaxWidth, Quality: a.reply.Quality}
}

// ErrNotThisRecording: a tray spoke about a recording that is not the one in progress.
var ErrNotThisRecording = errors.New("no such recording in progress")

// Notice: what the tray in session did with the notice. Shown starts the
// recording (frames are kept from now on); anything else ends it.
func (c *Controller) Notice(session uint32, console bool, recID, answer, reason string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.cur
	if a == nil || a.id != recID {
		return ErrNotThisRecording
	}
	switch answer {
	case NoticeShown:
		if !console || a.phase != phaseNotice {
			return errors.New("the notice cannot start this recording now")
		}
		now := c.now()
		a.phase, a.session, a.lastFrame, a.segOpened = phaseRecording, session, now, now
		c.logf("recording: %s: notice shown in session %d; recording", a.id, session)
		return nil
	case NoticeCannotShow:
		if a.phase == phaseRecording && a.session != session {
			return ErrNotThisRecording
		}
		c.logf("recording: %s: the notice could not be shown (%s)", a.id, clip(reason, 120))
		c.finishLocked(EndNoticeUnavailable)
		return nil
	case NoticeLost:
		if a.phase != phaseRecording || a.session != session {
			return ErrNotThisRecording
		}
		c.logf("recording: %s: the notice went away (%s)", a.id, clip(reason, 120))
		c.finishLocked(EndNoticeLost)
		return nil
	}
	return errors.New("unknown notice answer")
}

// Frame keeps one JPEG from the session showing the notice. The time is the
// host's, never the tray's. Anything else is dropped.
func (c *Controller) Frame(session uint32, recID string, jpeg []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	a := c.cur
	if a == nil || a.id != recID || a.phase != phaseRecording || a.session != session {
		return
	}
	if !IsJPEG(jpeg) || len(jpeg) > MaxFrameBytes {
		return
	}
	now := c.now()
	a.lastFrame = now
	off := now.Sub(a.started).Milliseconds()
	if !a.seg.Fits(len(jpeg)) {
		c.sealLocked(a)
		if c.cur != a {
			return
		}
	}
	if a.seg.Frames() == 0 {
		a.segOpened = now
	}
	if err := a.seg.Add(off, jpeg); err != nil {
		a.dropped++
		return
	}
	a.frames++
	if now.Sub(a.segOpened) >= c.span(a) {
		c.sealLocked(a)
	}
}

// TrayGone: the tray in session disconnected. If it was showing the notice,
// the recording ends: no notice, no recording.
func (c *Controller) TrayGone(session uint32) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if a := c.cur; a != nil && a.phase == phaseRecording && a.session == session {
		c.finishLocked(EndNoticeLost)
	}
}

// Stop ends any recording (the host is stopping) and waits for the queue
// to drain until ctx ends.
func (c *Controller) Stop(ctx context.Context) {
	c.mu.Lock()
	if c.cur != nil {
		c.finishLocked(EndHostStopping)
	}
	c.mu.Unlock()
	for {
		c.mu.Lock()
		empty := len(c.queue) == 0 && !c.inflight
		c.mu.Unlock()
		if empty {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// sealLocked chains, signs and queues the open segment.
func (c *Controller) sealLocked(a *active) {
	s := a.seg.Seal()
	if s == nil {
		return
	}
	sum := SHA256Hex(s.Body)
	st := SegmentStatement{
		Schema: SegmentSchema, RecordingID: a.id, Seq: a.seq, SHA256: sum, PrevSHA256: a.prev,
		Bytes: len(s.Body), Frames: s.Frames, StartMs: s.StartMs, EndMs: s.EndMs,
	}
	signed, err := devsig.Sign(c.Key, devsig.RecordingSegmentPrefix, st)
	if err != nil {
		a.dropped += s.Frames
		c.logf("recording: %s: sign segment %d: %v", a.id, a.seq, err)
		return
	}
	if c.queued+len(s.Body) > c.queueMax() {
		// Too much is waiting: stop rather than keep a recording with a
		// silent hole. The end statement says how many frames were lost,
		// and the portal sees the chain end early.
		a.dropped += s.Frames
		c.logf("recording: %s: upload backlog over %d MB; stopping", a.id, c.queueMax()>>20)
		c.finishLocked(EndUploadBacklog)
		return
	}
	c.enqueueLocked(job{recID: a.id, seq: a.seq, signed: signed, body: s.Body})
	a.prev, a.seq = sum, a.seq+1
}

// finishLocked seals what is open, signs and queues the end statement, and
// clears the recording, so the tray takes the notice down and stops.
func (c *Controller) finishLocked(reason string) {
	a := c.cur
	if a == nil {
		return
	}
	if reason != EndUploadBacklog {
		c.sealLocked(a)
		if c.cur != a {
			return // sealing found a backlog and has already ended it
		}
	}
	c.cur = nil
	now := c.now()
	st := EndStatement{
		Schema: EndSchema, RecordingID: a.id, Segments: a.seq, LastSHA256: a.prev, EndedAt: now.UTC().Format(TimeFormat),
		DurationMs: now.Sub(a.started).Milliseconds(), Reason: reason, Frames: a.frames, Dropped: a.dropped,
	}
	if signed, err := devsig.Sign(c.Key, devsig.RecordingEndPrefix, st); err == nil {
		c.enqueueLocked(job{recID: a.id, seq: -1, signed: signed})
	} else {
		c.logf("recording: %s: sign end: %v", a.id, err)
	}
	c.logf("recording: %s ended (%s): %d segments, %d frames, %d dropped", a.id, reason, a.seq, a.frames, a.dropped)
	go c.kick()
}

func (c *Controller) enqueueLocked(j job) {
	c.queue = append(c.queue, j)
	c.queued += len(j.body)
	if !c.started {
		c.started = true
		c.wake = make(chan struct{}, 1)
		go c.uploader()
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

// Pending: jobs waiting to upload.
func (c *Controller) Pending() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.queue)
}

// uploader sends the queue in order. The portal not answering is retried
// with a back-off, up to GiveUpAfter; a refusal drops that recording's
// remaining segments (the portal has already marked it incomplete) but
// still sends its end statement, so the portal hears why it stopped.
func (c *Controller) uploader() {
	for {
		c.mu.Lock()
		if len(c.queue) == 0 {
			c.inflight = false
			wake := c.wake
			c.mu.Unlock()
			<-wake
			continue
		}
		j := c.queue[0]
		c.inflight = true
		skip := j.seq >= 0 && c.refused[j.recID]
		c.mu.Unlock()

		if !skip {
			c.send(j)
		}
		c.mu.Lock()
		c.queue = c.queue[1:]
		c.queued -= len(j.body)
		c.mu.Unlock()
	}
}

func (c *Controller) send(j job) {
	first := c.now()
	wait := 2 * time.Second
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		var err error
		if j.seq < 0 {
			err = c.API.End(ctx, j.recID, j.signed)
		} else {
			err = c.API.Segment(ctx, j.recID, j.signed, j.body)
		}
		cancel()
		if err == nil {
			return
		}
		if Refused(err) {
			c.logf("recording: %s: the portal refused %s: %v", j.recID, what(j), err)
			if j.seq >= 0 {
				c.mu.Lock()
				if c.refused == nil {
					c.refused = map[string]bool{}
				}
				c.refused[j.recID] = true
				if c.cur != nil && c.cur.id == j.recID {
					c.cur.refused = true
				}
				c.mu.Unlock()
			}
			return
		}
		if c.now().Sub(first) > c.giveUpAfter() {
			c.logf("recording: %s: gave up on %s after %s: %v", j.recID, what(j), c.giveUpAfter(), err)
			return
		}
		time.Sleep(wait)
		if wait < time.Minute {
			wait *= 2
		}
	}
}

func what(j job) string {
	if j.seq < 0 {
		return "the end statement"
	}
	return "segment " + itoa(j.seq)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
