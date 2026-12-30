package tray

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"image"
	"image/jpeg"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/recording"
)

// Session recording (0.262, §265): the tray's part. The SYSTEM tray host
// decides when a recording is asked for (recording.Controller); the tray in
// the console session shows the notice and, only while the notice is on the
// screen, captures the screen and sends JPEG frames. No notice, no frames:
// privacy fails closed.

// Recorder is what Serve needs from the host's recording controller.
type Recorder interface {
	StateFor(session uint32, console bool) *RecordingState
	Notice(session uint32, console bool, rec, answer, reason string) error
	Frame(session uint32, rec string, jpeg []byte)
	TrayGone(session uint32)
}

// RecAdapter makes a recording.Controller a Recorder.
type RecAdapter struct{ C *recording.Controller }

func (a RecAdapter) StateFor(session uint32, console bool) *RecordingState {
	r := a.C.StateFor(session, console)
	if r == nil {
		return nil
	}
	return cleanRecording(&RecordingState{ID: r.ID, Fps: r.Fps, MaxWidth: r.MaxWidth, Quality: r.Quality})
}

func (a RecAdapter) Notice(session uint32, console bool, rec, answer, reason string) error {
	return a.C.Notice(session, console, rec, answer, reason)
}

func (a RecAdapter) Frame(session uint32, rec string, jpeg []byte) { a.C.Frame(session, rec, jpeg) }
func (a RecAdapter) TrayGone(session uint32)                       { a.C.TrayGone(session) }

// RecordingPolicy reads the status's sessionRecording.mode: off, all,
// unattended; anything else is "" (not known).
func RecordingPolicy(mode string) recording.Policy {
	switch recording.Policy(mode) {
	case recording.PolicyOff, recording.PolicyAll, recording.PolicyUnattended:
		return recording.Policy(mode)
	}
	return ""
}

// RecordingNoticeTitle and RecordingNoticeText are what the person at the
// computer reads for the whole recording (docs/session-recording.md quotes
// them). Pure, so tray_test.go checks the exact words.
const RecordingNoticeTitle = "This session is being recorded"

func RecordingNoticeText(provider string) string {
	return ProviderTitle(provider) + " is connected to this computer and is recording the screen.\n\n" +
		"Recording stops when the remote session ends. This notice stays on the screen for as long as recording continues."
}

// RecordingTip is the tray icon's tooltip line while recording.
const RecordingTip = "Recording this session"

// FrameGate decides which captured frames are sent: a frame identical to the
// last one sent is skipped, except that one is sent at least every KeepAlive
// so the host can tell a still screen from a stopped capture.
type FrameGate struct {
	KeepAlive time.Duration
	last      [32]byte
	have      bool
	lastSent  time.Time
}

// Want reports whether a frame with these pixels should be sent now, and
// remembers it if so.
func (g *FrameGate) Want(pix []byte, now time.Time) bool {
	sum := sha256.Sum256(pix)
	keep := g.KeepAlive
	if keep <= 0 {
		keep = 10 * time.Second
	}
	if g.have && sum == g.last && now.Sub(g.lastSent) < keep {
		return false
	}
	g.last, g.have, g.lastSent = sum, true, now
	return true
}

// EncodeFrame scales a capture to maxWidth and encodes it as JPEG at
// quality, lowering the quality and then the size until it fits
// MaxRecFrameBytes. It never sends a frame cut short.
func EncodeFrame(img image.Image, maxWidth, quality int) ([]byte, error) {
	b := img.Bounds()
	if b.Dx() <= 0 || b.Dy() <= 0 {
		return nil, errors.New("empty screen capture")
	}
	w := b.Dx()
	if w > maxWidth {
		w = maxWidth
	}
	for w >= 320 {
		src := scale(img, w)
		for q := quality; q >= 25; q -= 15 {
			var buf bytes.Buffer
			if err := jpeg.Encode(&buf, src, &jpeg.Options{Quality: q}); err != nil {
				return nil, err
			}
			if buf.Len() <= MaxRecFrameBytes {
				return buf.Bytes(), nil
			}
		}
		w = w * 3 / 4
	}
	return nil, errors.New("the screen capture does not fit in a recording frame")
}
