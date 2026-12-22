// Package recording is the signed agent's session recording (0.262, §265):
// what the SYSTEM tray host does with the frames the tray captures while a
// RustDesk session is connected and the recording notice is on the screen.
//
//	tray (the user's session)                tray host (SYSTEM)                     portal
//	  notice window shown ──recnotice──▶  Controller: phase recording
//	  JPEG frame (1–5 a second) ─recframe─▶ Segmenter ─▶ sealed segment
//	                                        sha256, chained to the one before,
//	                                        signed with the device key ─────────▶ POST /tray/recordings/segment
//	  notice gone / session over ───────▶  end statement, signed ───────────────▶ POST /tray/recordings/end
//
// The format is honest about what it is: a sequence of still JPEG frames with
// their times, at most a few a second, unchanged frames skipped — not video,
// no audio, no codec. A segment is
//
//	"R0SEG1\n" then, per frame: offset (uint32 big-endian, milliseconds from
//	the recording's start) · length (uint32 big-endian) · JPEG bytes
//
// and the portal checks every frame (a JPEG start and end marker, offsets
// that never go back, the count and the span the statement names).
//
// Integrity: each segment's statement carries its sha256 and the sha256 of
// the segment before it; segment 0 chains to the sha256 of the start
// statement. The end statement names how many segments there were and the
// last one's sha256. The device key (devsig) signs all three, under three
// prefixes of their own. The portal marks a recording complete only when the
// chain is whole, every signature verifies under the key the start was
// signed with, and a verified end statement agrees — anything else is
// incomplete, with the reason.
//
// Everything here runs, and is tested, on any OS. The capture and the notice
// are the tray's (cmd/rem0te-tray, Windows only).
package recording

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	// SegmentMagic opens every segment.
	SegmentMagic = "R0SEG1\n"
	// StartSchema, SegmentSchema and EndSchema are the three statements.
	StartSchema   = "rem0te-recording-start/1"
	SegmentSchema = "rem0te-recording-segment/1"
	EndSchema     = "rem0te-recording-end/1"

	// MaxFrameBytes: the largest JPEG frame a segment may carry (the tray
	// lowers its quality, then its size, until a frame fits).
	MaxFrameBytes = 900 << 10
	// MaxSegmentBytes: a segment is sealed before it would pass this. The
	// portal refuses a larger one rather than cutting it.
	MaxSegmentBytes = 4 << 20
	// SegmentSpan: a segment is sealed once it spans this long.
	SegmentSpan = 30 * time.Second
	// MaxFrames: a segment never holds more frames than this.
	MaxFrames = 600
)

// End reasons. Only session_ended can end a recording the portal calls
// complete; every other reason says why it is not.
const (
	EndSessionEnded      = "session_ended"      // RustDesk's connection manager left: nobody is connected
	EndNoticeUnavailable = "notice_unavailable" // no tray could show the notice: nothing was recorded
	EndNoticeLost        = "notice_lost"        // the notice (or the tray showing it) went away: recording stopped
	EndCaptureStalled    = "capture_stalled"    // no frame from the tray for too long
	EndMaxDuration       = "max_duration"       // the recording reached its longest allowed length
	EndUploadBacklog     = "upload_backlog"     // too much waiting to upload: stopped rather than drop silently
	EndRefused           = "refused_by_portal"  // the portal refused a segment
	EndHostStopping      = "host_stopping"      // the tray host is stopping (an update, its lifetime)
	EndPolicyOff         = "policy_off"         // recording was turned off for this computer during the session
)

// ValidEndReason is one of the reasons above.
func ValidEndReason(r string) bool {
	switch r {
	case EndSessionEnded, EndNoticeUnavailable, EndNoticeLost, EndCaptureStalled, EndMaxDuration, EndUploadBacklog, EndRefused, EndHostStopping, EndPolicyOff:
		return true
	}
	return false
}

// StartStatement is what the computer signs when an incoming session begins
// and its recording is asked for.
type StartStatement struct {
	Schema             string `json:"schema"`
	RustdeskID         string `json:"rustdeskId"`
	DeviceSecretSHA256 string `json:"deviceSecretSha256"`
	Nonce              string `json:"nonce"` // 16 random bytes, hex: no two starts are the same bytes
	StartedAt          string `json:"startedAt"`
	RemoteSessions     int    `json:"remoteSessions"`
	AgentVersion       string `json:"agentVersion"`
}

// SegmentStatement is what the computer signs about one segment.
type SegmentStatement struct {
	Schema      string `json:"schema"`
	RecordingID string `json:"recordingId"`
	Seq         int    `json:"seq"`
	SHA256      string `json:"sha256"`
	PrevSHA256  string `json:"prevSha256"`
	Bytes       int    `json:"bytes"`
	Frames      int    `json:"frames"`
	StartMs     int64  `json:"startMs"`
	EndMs       int64  `json:"endMs"`
}

// EndStatement is what the computer signs when a recording ends.
type EndStatement struct {
	Schema      string `json:"schema"`
	RecordingID string `json:"recordingId"`
	Segments    int    `json:"segments"`
	LastSHA256  string `json:"lastSha256"`
	EndedAt     string `json:"endedAt"`
	DurationMs  int64  `json:"durationMs"`
	Reason      string `json:"reason"`
	Frames      int    `json:"frames"`
	// Dropped: frames this computer captured and could not keep (an upload
	// backlog). Anything above zero means the recording is not whole.
	Dropped int `json:"dropped"`
}

// TimeFormat: UTC, milliseconds (devsig.TimeFormat).
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// SHA256Hex is the lower-case hex sha256 of b.
func SHA256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// IsJPEG: a JPEG start-of-image marker first and an end-of-image marker last.
func IsJPEG(b []byte) bool {
	return len(b) >= 4 && b[0] == 0xFF && b[1] == 0xD8 && b[len(b)-2] == 0xFF && b[len(b)-1] == 0xD9
}

// Frame is one decoded frame.
type Frame struct {
	OffsetMs int64
	JPEG     []byte
}

// Segmenter collects frames into one segment.
type Segmenter struct {
	buf     bytes.Buffer
	frames  int
	startMs int64
	endMs   int64
}

// Frames: how many frames the open segment holds.
func (s *Segmenter) Frames() int { return s.frames }

// StartMs: the first frame's offset (0 when empty).
func (s *Segmenter) StartMs() int64 { return s.startMs }

// Len: the open segment's size if sealed now.
func (s *Segmenter) Len() int {
	if s.frames == 0 {
		return 0
	}
	return s.buf.Len()
}

// Fits: whether one more frame of n bytes keeps the segment within limits.
func (s *Segmenter) Fits(n int) bool {
	size := s.buf.Len()
	if s.frames == 0 {
		size = len(SegmentMagic)
	}
	return s.frames < MaxFrames && size+8+n <= MaxSegmentBytes
}

// Add appends one frame. Offsets never go back: an earlier one is taken as
// the last one's. A frame that is not a JPEG, is over MaxFrameBytes, or does
// not fit is refused (the caller seals first).
func (s *Segmenter) Add(offMs int64, jpeg []byte) error {
	if !IsJPEG(jpeg) || len(jpeg) > MaxFrameBytes {
		return errors.New("not a JPEG frame within the size limit")
	}
	if !s.Fits(len(jpeg)) {
		return errors.New("the segment is full")
	}
	if offMs < 0 {
		offMs = 0
	}
	if offMs > 0xFFFFFFFF {
		return errors.New("frame offset past the format's range")
	}
	if s.frames == 0 {
		s.buf.Reset()
		s.buf.WriteString(SegmentMagic)
		s.startMs = offMs
		s.endMs = offMs
	}
	if offMs < s.endMs {
		offMs = s.endMs
	}
	var h [8]byte
	binary.BigEndian.PutUint32(h[0:4], uint32(offMs))
	binary.BigEndian.PutUint32(h[4:8], uint32(len(jpeg)))
	s.buf.Write(h[:])
	s.buf.Write(jpeg)
	s.frames++
	s.endMs = offMs
	return nil
}

// Sealed is one finished segment, not yet chained or signed.
type Sealed struct {
	Body    []byte
	Frames  int
	StartMs int64
	EndMs   int64
}

// Seal returns the open segment and starts a new one. Nil when empty.
func (s *Segmenter) Seal() *Sealed {
	if s.frames == 0 {
		return nil
	}
	out := &Sealed{Body: append([]byte(nil), s.buf.Bytes()...), Frames: s.frames, StartMs: s.startMs, EndMs: s.endMs}
	s.buf.Reset()
	s.frames, s.startMs, s.endMs = 0, 0, 0
	return out
}

// Decode reads a segment back, checking it exactly as the portal does.
func Decode(b []byte) ([]Frame, error) {
	if len(b) > MaxSegmentBytes {
		return nil, fmt.Errorf("segment of %d bytes is over %d", len(b), MaxSegmentBytes)
	}
	if !bytes.HasPrefix(b, []byte(SegmentMagic)) {
		return nil, errors.New("not a recording segment")
	}
	var out []Frame
	rest := b[len(SegmentMagic):]
	last := int64(-1)
	for len(rest) > 0 {
		if len(rest) < 8 {
			return nil, errors.New("a frame header is cut short")
		}
		off := int64(binary.BigEndian.Uint32(rest[0:4]))
		n := int(binary.BigEndian.Uint32(rest[4:8]))
		rest = rest[8:]
		if n <= 0 || n > MaxFrameBytes || n > len(rest) {
			return nil, errors.New("a frame's length is out of range")
		}
		if off < last {
			return nil, errors.New("a frame's offset goes back")
		}
		j := rest[:n]
		if !IsJPEG(j) {
			return nil, errors.New("a frame is not a JPEG")
		}
		out = append(out, Frame{OffsetMs: off, JPEG: j})
		last = off
		rest = rest[n:]
		if len(out) > MaxFrames {
			return nil, errors.New("too many frames in one segment")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("an empty segment")
	}
	return out, nil
}

func decodeB64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
