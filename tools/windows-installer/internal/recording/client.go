package recording

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
)

// SegmentContentType is what a segment upload is sent as. The portal parses
// only this type as raw bytes, and only on the segment route.
const SegmentContentType = "application/x-rem0te-recording-segment"

// StartReply is POST /tray/recordings/start's data. Record false: the portal
// does not want this session recorded (recording off, an attended session
// under "unattended only", storage not configured, the customer's quota
// full), and Reason says which.
type StartReply struct {
	Record         bool   `json:"record"`
	Reason         string `json:"reason"`
	RecordingID    string `json:"recordingId"`
	Fps            int    `json:"fps"`
	MaxWidth       int    `json:"maxWidth"`
	Quality        int    `json:"quality"`
	MaxMinutes     int    `json:"maxMinutes"`
	SegmentSeconds int    `json:"segmentSeconds"`
}

// API is what the controller needs from the portal. HTTPClient is the real
// one; the tests use a fake.
type API interface {
	Start(ctx context.Context, signed *devsig.Signed) (StartReply, error)
	Segment(ctx context.Context, recordingID string, signed *devsig.Signed, body []byte) error
	End(ctx context.Context, recordingID string, signed *devsig.Signed) error
}

// APIError is the portal's refusal. Anything else means it was not reached.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("portal %d %s: %s", e.Status, e.Code, e.Message)
}

// Refused: the portal answered, and said no.
func Refused(err error) bool {
	var ae *APIError
	return errors.As(err, &ae)
}

var cuidRE = regexp.MustCompile(`^[a-z0-9]{20,40}$`)

// ValidRecordingID is a portal id (cuid).
func ValidRecordingID(s string) bool { return cuidRE.MatchString(s) }

// HTTPClient speaks to /tray/recordings/* with the device secret, which only
// the SYSTEM tray host holds.
type HTTPClient struct {
	Base       string // https://<portal>/api/v1
	RustdeskID string
	Secret     string
	HTTP       *http.Client
}

func (c *HTTPClient) client() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 60 * time.Second}
}

func (c *HTTPClient) do(req *http.Request, out any) error {
	req.Header.Set("User-Agent", "rem0te-recording/1")
	resp, err := c.client().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Code    string `json:"code"`
			Message any    `json:"message"`
		}
		_ = json.Unmarshal(b, &e)
		msg := ""
		switch m := e.Message.(type) {
		case string:
			msg = m
		case map[string]any:
			if s, ok := m["message"].(string); ok {
				msg = s
			}
			if s, ok := m["code"].(string); ok && e.Code == "" {
				e.Code = s
			}
		}
		if e.Code == "" && msg == "" {
			// A proxy's page, not the portal's answer: not reached.
			return fmt.Errorf("portal returned HTTP %d without a portal error", resp.StatusCode)
		}
		return &APIError{Status: resp.StatusCode, Code: clip(e.Code, 64), Message: clip(msg, 300)}
	}
	var env struct {
		Success bool            `json:"success"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil || !env.Success {
		return errors.New("portal answered without a success envelope")
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(env.Data, out)
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (c *HTTPClient) postJSON(ctx context.Context, path string, body map[string]any, out any) error {
	body["rustdeskId"] = c.RustdeskID
	body["agentSecret"] = c.Secret
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+path, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	return c.do(req, out)
}

// Start asks the portal whether to record, with the signed start statement.
func (c *HTTPClient) Start(ctx context.Context, signed *devsig.Signed) (StartReply, error) {
	var r StartReply
	err := c.postJSON(ctx, "/tray/recordings/start", map[string]any{"signed": signed}, &r)
	if err == nil && r.Record && !ValidRecordingID(r.RecordingID) {
		return StartReply{}, errors.New("the portal named no valid recording id")
	}
	return r, err
}

// Segment uploads one segment: the bytes as the body, the device secret and
// the signed statement in headers (the statement as base64 of its JSON).
func (c *HTTPClient) Segment(ctx context.Context, recordingID string, signed *devsig.Signed, body []byte) error {
	st, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Base+"/tray/recordings/segment", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", SegmentContentType)
	req.Header.Set("X-Rustdesk-Id", c.RustdeskID)
	req.Header.Set("X-Agent-Secret", c.Secret)
	req.Header.Set("X-Recording-Id", recordingID)
	req.Header.Set("X-Recording-Statement", base64.StdEncoding.EncodeToString(st))
	return c.do(req, nil)
}

// End sends the signed end statement.
func (c *HTTPClient) End(ctx context.Context, recordingID string, signed *devsig.Signed) error {
	return c.postJSON(ctx, "/tray/recordings/end", map[string]any{"recordingId": recordingID, "signed": signed}, nil)
}
