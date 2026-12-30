package tray

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"
)

// NewNonce is a per-launch tray nonce: 32 random bytes, hex.
func NewNonce() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func newReqID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// Session is the person a tray runs for. User is the Windows account as the
// host read it from the session's token — never what the tray says.
type Session struct {
	ID      uint32
	User    string
	Console bool
}

// ErrNoUser: nobody is signed in where a tray could run.
var ErrNoUser = errors.New("no interactive user")

// Attach waits for the tray's hello and checks its nonce. The caller closes
// the pipes on timeout, which unblocks the read.
func Attach(r *Reader, nonce string) error {
	f, err := r.Next()
	if err != nil {
		return err
	}
	f, err = CheckFromTray(f)
	if err != nil {
		return err
	}
	if f.T != FrameHello || subtle.ConstantTimeCompare([]byte(f.Nonce), []byte(nonce)) != 1 {
		return fmt.Errorf("%w: the first frame was not this launch's hello", ErrFrame)
	}
	return nil
}

// Serve is the signed tray host's side of one session's tray, after Attach:
// it sends the state as it changes, and answers the tray's requests through
// Core with the session's user as the host read it. It returns when the tray
// disconnects, sends anything CheckFromTray refuses, or ctx ends.
func Serve(ctx context.Context, c *Core, s Session, r *Reader, w io.Writer, kick <-chan struct{}) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// 0.262 (§265): this tray going away takes its recording notice with it,
	// and a recording without its notice ends.
	if c.Rec != nil {
		defer c.Rec.TrayGone(s.ID)
	}
	var wmu sync.Mutex
	send := func(f Frame) error {
		wmu.Lock()
		defer wmu.Unlock()
		return WriteFrame(w, f)
	}
	frames := make(chan Frame)
	readErr := make(chan error, 1)
	go func() {
		for {
			f, err := r.Next()
			if err == nil {
				f, err = CheckFromTray(f)
			}
			if err == nil && f.T == FrameHello {
				err = fmt.Errorf("%w: a second hello", ErrFrame)
			}
			if err != nil {
				readErr <- err
				return
			}
			select {
			case frames <- f:
			case <-ctx.Done():
				return
			}
		}
	}()

	var last []byte
	var portalState State
	// show sends the portal's last state with the host's recording request,
	// if that changed anything.
	show := func(st State) {
		if c.Rec != nil {
			// The recording request is the host's own, never the portal's:
			// only the console session's tray is asked to show the notice.
			st.Recording = cleanRecording(c.Rec.StateFor(s.ID, s.Console))
		}
		b, _ := json.Marshal(st)
		if !bytes.Equal(b, last) {
			if err := send(Frame{T: FrameState, State: &st}); err != nil {
				cancel()
			}
			last = b
		}
	}
	pushState := func() time.Duration {
		st, poll, err := c.Refresh(ctx, s.User, s.Console)
		if err != nil {
			c.logf("tray: status for session %d: %v", s.ID, err)
		} else {
			c.FlushPending(ctx)
		}
		portalState = st
		show(st)
		return poll
	}
	// 0.262 (§265): the recording request is checked every two seconds
	// without asking the portal, so the notice appears and goes promptly.
	var recTick <-chan time.Time
	if c.Rec != nil {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		recTick = t.C
	}
	timer := time.NewTimer(pushState())
	defer timer.Stop()

	// One request of each kind at a time: a second while one runs is refused.
	busy := map[string]bool{}
	var bmu sync.Mutex
	handle := func(f Frame) {
		bmu.Lock()
		if busy[f.T] {
			bmu.Unlock()
			_ = send(Frame{T: FrameReply, ID: f.ID, Reason: "Still working on the last one."})
			return
		}
		busy[f.T] = true
		bmu.Unlock()
		go func() {
			defer func() { bmu.Lock(); delete(busy, f.T); bmu.Unlock() }()
			_ = send(FitReply(Answer(ctx, c, s.User, f)))
		}()
	}

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-readErr:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-kick:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(pushState())
		case <-timer.C:
			timer.Reset(pushState())
		case <-recTick:
			show(portalState)
		case f := <-frames:
			if f.T == FrameSeen {
				c.Seen(f.IDs)
				continue
			}
			if f.T == FrameRecFrame {
				// A frame is kept only for the recording whose notice this
				// session's tray said it shows (the controller checks).
				if c.Rec != nil {
					if b, err := base64.StdEncoding.DecodeString(f.Shot); err == nil {
						c.Rec.Frame(s.ID, f.Rec, b)
					}
				}
				continue
			}
			if f.T == FrameRecNotice {
				rep := Frame{T: FrameReply, ID: f.ID}
				if c.Rec == nil {
					rep.Reason = "This agent does not record sessions."
				} else if err := c.Rec.Notice(s.ID, s.Console, f.Rec, f.Answer, f.Reason); err != nil {
					rep.Reason = CleanLine(err.Error(), 200)
				} else {
					rep.OK = true
				}
				_ = send(rep)
				show(portalState)
				continue
			}
			handle(f)
		}
	}
}

// Answer is the reply to one request frame (already through CheckFromTray).
func Answer(ctx context.Context, c *Core, user string, f Frame) Frame {
	rep := Frame{T: FrameReply, ID: f.ID}
	switch f.T {
	case FrameCode:
		u, err := c.OpenChat(ctx, user)
		if err != nil {
			rep.Reason = reason(err, "The chat could not be opened")
			return rep
		}
		rep.OK, rep.URL = true, u
	case FrameSupport:
		var shot []byte
		if f.Shot != "" {
			b, err := base64.StdEncoding.DecodeString(f.Shot)
			if err != nil {
				rep.Reason = "The screenshot could not be read."
				return rep
			}
			shot = b
		}
		sent, err := c.Support(ctx, user, f.Text, f.Usage, shot)
		if err != nil {
			rep.Reason = reason(err, "The request could not be sent")
			return rep
		}
		rep.OK, rep.Ticket = true, sent.Ticket
	case FrameNotice:
		// 0.253 (§254): the user is the session's, as the host read it from the token — never the tray's word.
		msg, err := c.Notice(ctx, user, f.Notice, f.Round, f.Answer, f.Reason)
		if err != nil {
			rep.Reason = reason(err, "The answer could not be sent")
			return rep
		}
		rep.OK, rep.Summary = true, msg
	case FrameSelfHelp:
		r := c.SelfHelp(ctx, user, f.Tool)
		rep.OK, rep.Outcome, rep.Summary, rep.Lines = r.Outcome == OutcomeSucceeded, r.Outcome, r.Summary, r.Lines
	default:
		rep.Reason = "Unknown request."
	}
	return rep
}

// reason is what the person is told: the portal's own message for a
// refusal, a fixed sentence when the portal could not be reached.
func reason(err error, what string) string {
	var ae *APIError
	if errors.As(err, &ae) && ae.Message != "" {
		return ae.Message
	}
	if errors.Is(err, ErrLimited) || errors.Is(err, ErrRequestText) {
		return err.Error()
	}
	if Unreachable(err) {
		return what + ": your IT provider's portal could not be reached. Check the network and try again."
	}
	return what + "."
}
