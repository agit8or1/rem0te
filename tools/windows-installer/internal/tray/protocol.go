// Package tray is the platform-independent part of the tray (0.36): the tray
// icon that runs in every signed-in session on a managed Windows computer, and
// — on the signed agent — the SYSTEM tray host that speaks for it.
//
//	signed agent
//	  portal ── HTTPS, device secret ──▶ tray host (SYSTEM, `rem0te-agent.exe tray-host`)
//	                                        │ two named pipes per session, ACL'd to that
//	                                        │ session's user, first instance, local only,
//	                                        │ client PID checked, a per-launch nonce first
//	                                        ▼
//	                                     tray (the user, `rem0te-tray.exe --down P --up P --nonce N`)
//
//	standard agent
//	  portal ── HTTPS, tray key ──▶ tray (the user, `rem0te-tray.exe --standard`, Run key)
//
// The tray never holds the device secret. On the signed agent it holds no
// credential at all: it asks the host, which mints a one-time chat code,
// sends a support request, or runs a self-help tool from a closed catalog.
// On the standard agent it holds the tray key, which the portal accepts only
// for what the person at the computer can do through the tray.
//
// Everything that decides is here, and tested; the Windows calls are in the
// _windows.go files and in cmd/rem0te-tray.
package tray

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"
)

// ProtocolVersion is what agent-status.json reports as `tray` (signed agent)
// and what the standard heartbeat reports as agentTray once its tray is in place.
const ProtocolVersion = 1

// Frame size limits. A support frame carries a base64 screenshot (at most
// MaxScreenshotBytes decoded); every other frame is small.
const (
	MaxFrameBytes        = 16 << 10
	MaxSupportFrameBytes = 1 << 20
	MaxScreenshotBytes   = 700 << 10 // the portal's SCREENSHOT_MAX_BYTES
)

// Frame types.
const (
	// tray → host
	FrameHello    = "hello"    // first frame: the nonce from the command line
	FrameCode     = "code"     // open the chat: mint a one-time code (ID)
	FrameSupport  = "support"  // a support request: ID, Text, Usage, Shot
	FrameSelfHelp = "selfhelp" // run a tool: ID, Tool
	FrameSeen     = "seen"     // the tray showed these unread technician messages (badge or balloon): IDs
	FrameNotice   = "notice"   // 0.253 (§254): what the person did with a patch notice: ID, Notice, Round, Answer, Reason (cannot_show only)
	// 0.262 (§265): session recording. recnotice: the recording notice is on
	// the screen (shown), could not be shown, or went away (lost): ID, Rec,
	// Answer, Reason. recframe: one captured JPEG while the notice is shown:
	// Rec, Shot. No reply to a frame.
	FrameRecNotice = "recnotice"
	FrameRecFrame  = "recframe"
	// host → tray
	FrameState = "state" // State
	FrameReply = "reply" // the answer to ID: OK, Reason, URL, Outcome, Summary, Lines
)

// Frame is one line of JSON on a pipe. Unknown fields are refused.
type Frame struct {
	T       string   `json:"t"`
	Nonce   string   `json:"nonce,omitempty"`
	ID      string   `json:"id,omitempty"`
	Text    string   `json:"text,omitempty"`
	Usage   bool     `json:"usage,omitempty"`
	Shot    string   `json:"shot,omitempty"`
	Tool    string   `json:"tool,omitempty"`
	IDs     []string `json:"ids,omitempty"`
	OK      bool     `json:"ok,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	URL     string   `json:"url,omitempty"`
	Outcome string   `json:"outcome,omitempty"`
	Summary string   `json:"summary,omitempty"`
	Lines   []string `json:"lines,omitempty"`
	// Ticket (0.51) is the PSA's reference for the ticket a support request
	// became, on the reply to a support frame. Shown as text, never a link.
	Ticket string `json:"ticket,omitempty"`
	State  *State `json:"state,omitempty"`
	// 0.253 (§254): a notice frame names the portal's notice, the round the
	// tray saw, and the answer. The portal decides every deferral.
	Notice string `json:"notice,omitempty"`
	Round  int    `json:"round,omitempty"`
	Answer string `json:"answer,omitempty"`
	// Rec (0.262, §265) names the recording a recnotice or recframe is about.
	Rec string `json:"rec,omitempty"`
}

// State is what the tray shows: who it is for, whether a chat is open (and
// unread), whether chat is recorded, what is paused, and which tools exist.
// It comes from the portal; the tray draws nothing a message can set.
type State struct {
	Business    string      `json:"business"`
	Provider    string      `json:"provider"`
	SupportText string      `json:"supportText"`
	Accent      string      `json:"accent"`
	Agent       string      `json:"agent"` // signed | standard
	Version     string      `json:"version"`
	Portal      string      `json:"portal"`
	HasBusiness bool        `json:"hasBusiness"`
	// SupportRequests (0.51): the portal offers "Open a support request" only
	// when a PSA connector is set up for this computer's business. False
	// (the zero value, and an offline tray's default) hides the menu item.
	SupportRequests bool `json:"supportRequests"`
	Chat        ChatState   `json:"chat"`
	RecordNew   bool        `json:"recordNew"`
	Remote      string      `json:"remote,omitempty"`  // a `remote` pause, in words
	Actions     string      `json:"actions,omitempty"` // an `actions` pause, in words
	Tools       []ToolState `json:"tools"`
	Console     bool        `json:"console"` // this session is the one at the screen
	Offline     bool        `json:"offline"` // the portal could not be reached
	// Notice (0.253, §254): a patch policy is about to install updates or
	// restart, and the person may be asked. Nil: nothing to show.
	Notice *NoticeState `json:"notice,omitempty"`
	// Recording (0.262, §265): this session's screen is to be recorded while
	// the recording notice is shown. Only the console session's tray is
	// asked. Nil: show no notice and capture nothing.
	Recording *RecordingState `json:"recording,omitempty"`
}

// RecordingState is a recording the tray host asks this tray to show the
// notice for and capture. The tray captures only while its notice is on
// the screen; it tells the host when it is not (recnotice).
type RecordingState struct {
	ID       string `json:"id"`
	Fps      int    `json:"fps"`
	MaxWidth int    `json:"maxWidth"`
	Quality  int    `json:"quality"`
}

// Recording notice answers (0.262, §265).
const (
	RecShown      = "shown"
	RecCannotShow = "cannot_show"
	RecLost       = "lost"
)

// MaxRecFrameBytes: the largest JPEG frame a tray sends (its base64 fits a
// support-size frame).
const MaxRecFrameBytes = MaxScreenshotBytes

// NoticeState is one patch notice as the portal named it. The tray shows it
// once per round; the deferral itself is the portal's decision.
type NoticeState struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"` // install | restart
	Round           int    `json:"round"`
	Policy          string `json:"policy"`
	DeferralsLeft   int    `json:"deferralsLeft"`
	DeferralMinutes int    `json:"deferralMinutes"`
	Deadline        string `json:"deadline"` // RFC 3339
}

// Notice answers (0.253, §254).
const (
	AnswerShown      = "shown"
	AnswerDefer      = "defer"
	AnswerContinue   = "continue"
	AnswerCannotShow = "cannot_show"
)

// ValidAnswer is one of the four answers a tray may send.
func ValidAnswer(a string) bool {
	return a == AnswerShown || a == AnswerDefer || a == AnswerContinue || a == AnswerCannotShow
}

type ChatState struct {
	Open           bool     `json:"open"`
	ConversationID string   `json:"conversationId,omitempty"`
	StartedBy      string   `json:"startedBy,omitempty"`
	Recorded       bool     `json:"recorded"`
	Unread         []string `json:"unread,omitempty"`
	AutoOpen       bool     `json:"autoOpen,omitempty"`
	OtherUser      bool     `json:"otherUser,omitempty"`
}

type ToolState struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Elevated bool   `json:"elevated"`
	Blocked  string `json:"blocked,omitempty"`
}

var (
	idRE    = regexp.MustCompile(`^[a-z0-9]{20,40}$`)
	reqRE   = regexp.MustCompile(`^[a-f0-9]{8,32}$`)
	nonceRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	b64RE   = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	// ErrFrame is any frame that is not one the other side may send.
	ErrFrame = errors.New("refused tray frame")
)

// ValidID is a portal id (cuid).
func ValidID(s string) bool { return idRE.MatchString(s) }

// ValidNonce is the per-launch tray nonce (32 random bytes, hex).
func ValidNonce(s string) bool { return nonceRE.MatchString(s) }

// WriteFrame writes one frame and a newline.
func WriteFrame(w io.Writer, f Frame) error {
	b, err := json.Marshal(f)
	if err != nil {
		return err
	}
	limit := MaxFrameBytes
	if f.T == FrameSupport || f.T == FrameRecFrame {
		limit = MaxSupportFrameBytes
	}
	if len(b)+1 > limit {
		return fmt.Errorf("%w: frame of %d bytes", ErrFrame, len(b))
	}
	_, err = w.Write(append(b, '\n'))
	return err
}

// Reader reads frames, refusing any line over MaxSupportFrameBytes, and any
// frame but a support frame over MaxFrameBytes.
type Reader struct{ r *bufio.Reader }

func NewReader(r io.Reader) *Reader { return &Reader{r: bufio.NewReaderSize(r, 4096)} }

// Next returns the next frame, io.EOF at the end, or ErrFrame for a line that
// is too long, is not JSON, carries an unknown field or trailing data.
func (r *Reader) Next() (Frame, error) {
	var line []byte
	for {
		chunk, err := r.r.ReadSlice('\n')
		line = append(line, chunk...)
		if len(line) > MaxSupportFrameBytes {
			return Frame{}, fmt.Errorf("%w: line over %d bytes", ErrFrame, MaxSupportFrameBytes)
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) && len(line) > 0 {
			return Frame{}, fmt.Errorf("%w: unterminated frame", ErrFrame)
		}
		return Frame{}, err
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	var f Frame
	if err := d.Decode(&f); err != nil {
		return Frame{}, fmt.Errorf("%w: %v", ErrFrame, err)
	}
	if d.More() {
		return Frame{}, fmt.Errorf("%w: trailing data", ErrFrame)
	}
	if f.T != FrameSupport && f.T != FrameRecFrame && len(line) > MaxFrameBytes {
		return Frame{}, fmt.Errorf("%w: %s frame of %d bytes", ErrFrame, f.T, len(line))
	}
	return f, nil
}

func onlyFields(f Frame, allowed ...string) error {
	set := map[string]bool{}
	for _, a := range allowed {
		set[a] = true
	}
	present := map[string]bool{
		"nonce": f.Nonce != "", "id": f.ID != "", "text": f.Text != "", "usage": f.Usage, "shot": f.Shot != "", "tool": f.Tool != "",
		"ids": len(f.IDs) > 0, "ok": f.OK, "reason": f.Reason != "", "url": f.URL != "", "outcome": f.Outcome != "",
		"summary": f.Summary != "", "lines": len(f.Lines) > 0, "ticket": f.Ticket != "", "state": f.State != nil,
		"notice": f.Notice != "", "round": f.Round != 0, "answer": f.Answer != "", "rec": f.Rec != "",
	}
	for k, v := range present {
		if v && !set[k] {
			return fmt.Errorf("%w: %s frame carries %s", ErrFrame, f.T, k)
		}
	}
	return nil
}

// CheckFromTray is the host's rule for what a tray may say. Only the fields
// its type uses may be set; a tool must be in the catalog; a screenshot must
// be base64 within the cap. The tray is code running as an unprivileged user
// — anything else closes it.
func CheckFromTray(f Frame) (Frame, error) {
	needID := func() error {
		if !reqRE.MatchString(f.ID) {
			return fmt.Errorf("%w: bad request id", ErrFrame)
		}
		return nil
	}
	switch f.T {
	case FrameHello:
		if err := onlyFields(f, "nonce"); err != nil {
			return Frame{}, err
		}
		if !ValidNonce(f.Nonce) {
			return Frame{}, fmt.Errorf("%w: bad nonce", ErrFrame)
		}
	case FrameCode:
		if err := onlyFields(f, "id"); err != nil {
			return Frame{}, err
		}
		if err := needID(); err != nil {
			return Frame{}, err
		}
	case FrameSupport:
		if err := onlyFields(f, "id", "text", "usage", "shot"); err != nil {
			return Frame{}, err
		}
		if err := needID(); err != nil {
			return Frame{}, err
		}
		t, err := CleanRequestText(f.Text)
		if err != nil {
			return Frame{}, err
		}
		f.Text = t
		if f.Shot != "" && (!b64RE.MatchString(f.Shot) || len(f.Shot) > (MaxScreenshotBytes*4)/3+4) {
			return Frame{}, fmt.Errorf("%w: screenshot is not base64 within %d bytes", ErrFrame, MaxScreenshotBytes)
		}
	case FrameSelfHelp:
		if err := onlyFields(f, "id", "tool"); err != nil {
			return Frame{}, err
		}
		if err := needID(); err != nil {
			return Frame{}, err
		}
		if _, ok := Tool(f.Tool); !ok {
			return Frame{}, fmt.Errorf("%w: %q is not a self-help tool", ErrFrame, f.Tool)
		}
	case FrameNotice:
		if err := onlyFields(f, "id", "notice", "round", "answer", "reason"); err != nil {
			return Frame{}, err
		}
		if err := needID(); err != nil {
			return Frame{}, err
		}
		if !ValidID(f.Notice) || f.Round < 0 || f.Round > 10 || !ValidAnswer(f.Answer) {
			return Frame{}, fmt.Errorf("%w: bad notice answer", ErrFrame)
		}
		if f.Reason != "" && f.Answer != AnswerCannotShow {
			return Frame{}, fmt.Errorf("%w: a reason only says why a notice could not be shown", ErrFrame)
		}
		f.Reason = CleanLine(f.Reason, 200)
	case FrameRecNotice:
		if err := onlyFields(f, "id", "rec", "answer", "reason"); err != nil {
			return Frame{}, err
		}
		if err := needID(); err != nil {
			return Frame{}, err
		}
		if !ValidID(f.Rec) || (f.Answer != RecShown && f.Answer != RecCannotShow && f.Answer != RecLost) {
			return Frame{}, fmt.Errorf("%w: bad recording notice", ErrFrame)
		}
		if f.Reason != "" && f.Answer == RecShown {
			return Frame{}, fmt.Errorf("%w: a reason only says why a recording notice is not shown", ErrFrame)
		}
		f.Reason = CleanLine(f.Reason, 200)
	case FrameRecFrame:
		if err := onlyFields(f, "rec", "shot"); err != nil {
			return Frame{}, err
		}
		if !ValidID(f.Rec) || f.Shot == "" || !b64RE.MatchString(f.Shot) || len(f.Shot) > (MaxRecFrameBytes*4)/3+4 {
			return Frame{}, fmt.Errorf("%w: a recording frame is not base64 within %d bytes", ErrFrame, MaxRecFrameBytes)
		}
	case FrameSeen:
		if err := onlyFields(f, "ids"); err != nil {
			return Frame{}, err
		}
		if len(f.IDs) == 0 || len(f.IDs) > 100 {
			return Frame{}, fmt.Errorf("%w: %d ids", ErrFrame, len(f.IDs))
		}
		for _, id := range f.IDs {
			if !ValidID(id) {
				return Frame{}, fmt.Errorf("%w: bad id", ErrFrame)
			}
		}
	default:
		return Frame{}, fmt.Errorf("%w: type %q", ErrFrame, f.T)
	}
	return f, nil
}

// CheckFromHost is the tray's rule for what the host may say. It draws
// nothing that has not passed it.
func CheckFromHost(f Frame) (Frame, error) {
	switch f.T {
	case FrameState:
		if err := onlyFields(f, "state"); err != nil {
			return Frame{}, err
		}
		if f.State == nil {
			return Frame{}, fmt.Errorf("%w: state frame without a state", ErrFrame)
		}
		s := CleanState(*f.State)
		f.State = &s
	case FrameReply:
		if err := onlyFields(f, "id", "ok", "reason", "url", "outcome", "summary", "lines", "ticket"); err != nil {
			return Frame{}, err
		}
		if !reqRE.MatchString(f.ID) {
			return Frame{}, fmt.Errorf("%w: bad reply id", ErrFrame)
		}
		f.Reason, f.Summary = CleanLine(f.Reason, 300), CleanLine(f.Summary, 300)
		f.Lines = cleanLines(f.Lines)
		f.Ticket = CleanTicketRef(f.Ticket)
		if f.Outcome != "" && f.Outcome != OutcomeSucceeded && f.Outcome != OutcomeFailed && f.Outcome != OutcomeRefused {
			return Frame{}, fmt.Errorf("%w: outcome %q", ErrFrame, f.Outcome)
		}
	default:
		return Frame{}, fmt.Errorf("%w: type %q", ErrFrame, f.T)
	}
	return f, nil
}

// CleanState makes every string the tray draws inert, and drops unread ids
// that are not portal ids and tools not in the catalog.
func CleanState(s State) State {
	s.Business, s.Provider = CleanLine(s.Business, 64), CleanLine(s.Provider, 64)
	s.SupportText = CleanLine(s.SupportText, 200)
	if !accentRE.MatchString(s.Accent) {
		s.Accent = "#3B82F6"
	}
	if s.Agent != "signed" {
		s.Agent = "standard"
	}
	s.Version = CleanLine(s.Version, 32)
	if !ValidPortal(s.Portal) {
		s.Portal = ""
	}
	s.Remote, s.Actions = CleanLine(s.Remote, 300), CleanLine(s.Actions, 300)
	if !ValidID(s.Chat.ConversationID) {
		s.Chat.ConversationID = ""
	}
	var ids []string
	for _, id := range s.Chat.Unread {
		if ValidID(id) && len(ids) < 100 {
			ids = append(ids, id)
		}
	}
	s.Chat.Unread = ids
	if s.Chat.StartedBy != "technician" && s.Chat.StartedBy != "end_user" {
		s.Chat.StartedBy = ""
	}
	var tools []ToolState
	for _, t := range s.Tools {
		def, ok := Tool(t.ID)
		if !ok {
			continue
		}
		tools = append(tools, ToolState{ID: def.ID, Title: def.Title, Elevated: def.Elevated, Blocked: CleanLine(t.Blocked, 300)})
	}
	s.Tools = tools
	s.Notice = cleanNotice(s.Notice)
	s.Recording = cleanRecording(s.Recording)
	return s
}

// cleanRecording keeps a recording request only if it names a portal id and
// bounded capture settings; anything else is dropped, and the tray records
// nothing.
func cleanRecording(r *RecordingState) *RecordingState {
	if r == nil || !ValidID(r.ID) || r.Fps < 1 || r.Fps > 5 || r.MaxWidth < 640 || r.MaxWidth > 2560 || r.Quality < 30 || r.Quality > 90 {
		return nil
	}
	c := *r
	return &c
}

// cleanNotice keeps a notice only if every field is one the portal could
// have sent: a portal id, a known kind, bounded numbers and an RFC 3339
// deadline. Anything else is dropped: the tray shows no notice rather than
// a wrong one.
func cleanNotice(n *NoticeState) *NoticeState {
	if n == nil || !ValidID(n.ID) || (n.Kind != "install" && n.Kind != "restart") || n.Round < 0 || n.Round > 10 ||
		n.DeferralsLeft < 0 || n.DeferralsLeft > 10 || n.DeferralMinutes < 15 || n.DeferralMinutes > 72*60 {
		return nil
	}
	if _, err := time.Parse(time.RFC3339, n.Deadline); err != nil {
		return nil
	}
	c := *n
	c.Policy = CleanLine(c.Policy, 120)
	return &c
}

var accentRE = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)

// ticketRE is the portal's cleanRef charset (apps/api/src/psa/ticket.ts).
var ticketRE = regexp.MustCompile(`^[A-Za-z0-9#._:/-]{1,64}$`)

// CleanTicketRef is a ticket reference the tray may show, or "".
func CleanTicketRef(s string) string {
	if ticketRE.MatchString(s) {
		return s
	}
	return ""
}

// OffersSupport is whether the menu shows "Open a support request…" (0.51):
// only once the portal has answered, for a computer with a business, and
// only when the portal said a PSA is set up. Otherwise the item is hidden.
func OffersSupport(s State, have bool) bool {
	return have && s.HasBusiness && s.SupportRequests
}

// SupportSentText is what the tray says after a support request was sent:
// the ticket it became when the PSA named one, and who will be in touch
// (the provider the portal named, else "your IT provider").
func SupportSentText(ref, provider string) string {
	if ref = CleanTicketRef(ref); ref != "" {
		return "Ticket " + ref + " opened. " + ProviderTitle(provider) + " will be in touch."
	}
	return "Your request was sent to " + ProviderOr(provider) + "'s ticketing system. They will be in touch."
}

func cleanLines(in []string) []string {
	var out []string
	for _, l := range in {
		if len(out) >= 60 {
			break
		}
		out = append(out, CleanLine(l, 200))
	}
	return out
}
