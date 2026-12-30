//go:build windows

package main

// Session recording (0.262, §265): the notice and the capture, in the
// signed-in person's own session. The SYSTEM tray host decides when a
// recording is asked for and keeps, chains, signs and uploads the frames;
// this file only shows the notice and, while it is on the screen, captures.
//
// Privacy fails closed:
//   - the notice window is created and shown first; if it cannot be, the
//     tray says so (cannot_show) and captures nothing;
//   - the host keeps frames only after the tray says the notice is shown;
//   - before every capture the notice must still be visible; if it is not,
//     capturing stops and the tray says the notice was lost;
//   - the window has no close button and ignores WM_CLOSE: it goes when the
//     host stops asking (the session ended), never because someone
//     dismissed it into "not recording".

import (
	"context"
	"errors"
	"image"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/agit8or1/rem0te/windows-installer/internal/tray"
)

const recNoticeClass = "Rem0teRecordingNotice"

var (
	pIsWindowVisible = user32.NewProc("IsWindowVisible")
	pSetWindowPos    = user32.NewProc("SetWindowPos")
)

const (
	wmSysCommand = 0x0112
	scClose      = 0xF060
	wsPopup      = 0x80000000
	wsExToolWin  = 0x00000080
	wsExNoActive = 0x08000000
	swShowNoAct  = 4
	hwndTopmost  = ^uintptr(0) // (HWND)-1
	swpNoMove    = 0x0002
	swpNoSize    = 0x0001
	swpNoActive  = 0x0010
	swpShow      = 0x0040
)

type recorder struct {
	id     string
	hwnd   windows.HWND
	stop   chan struct{}
	once   sync.Once
	shown  bool
	failed bool
}

func registerRecNoticeClass() error { return registerClass(recNoticeClass, recNoticeProc) }

// recNoticeProc: the notice cannot be closed by the person or by WM_CLOSE.
func recNoticeProc(hwnd windows.HWND, m uint32, w, l uintptr) uintptr {
	switch m {
	case wmClose:
		return 0
	case wmSysCommand:
		if w&0xFFF0 == scClose {
			return 0
		}
	}
	r, _, _ := pDefWindowProcW.Call(uintptr(hwnd), uintptr(m), w, l)
	return r
}

// applyRecording starts or stops the recording the host asks for. Window
// thread only.
func (a *app) applyRecording(s tray.State) {
	want := s.Recording
	if a.rec != nil && (want == nil || want.ID != a.rec.id) {
		a.stopRecording()
	}
	if want != nil && a.rec == nil && !a.recDone[want.ID] {
		a.recDone[want.ID] = true
		a.startRecording(*want, s.Provider)
	}
}

func (a *app) startRecording(req tray.RecordingState, provider string) {
	r := &recorder{id: req.ID, stop: make(chan struct{})}
	a.rec = r
	// Bottom right of the primary screen, above the taskbar.
	sw, _, _ := pGetSystemMetrics.Call(smCxScreen)
	sh, _, _ := pGetSystemMetrics.Call(smCyScreen)
	const w, h = 420, 150
	x, y := int32(sw)-w-16, int32(sh)-h-64
	r.hwnd = createWindow(wsExTopmost|wsExToolWin|wsExNoActive, recNoticeClass, clipU16(tray.RecordingNoticeTitle, maxWindowTitle),
		wsPopup|wsCaption|wsBorder, x, y, w, h, 0, 0)
	if r.hwnd != 0 {
		c := createWindow(0, "STATIC", tray.RecordingNoticeText(provider), wsChild|wsVisible, 12, 10, w-24, h-46, r.hwnd, 0)
		setFont(c)
		pShowWindow.Call(uintptr(r.hwnd), swShowNoAct)
		pSetWindowPos.Call(uintptr(r.hwnd), hwndTopmost, 0, 0, 0, 0, swpNoMove|swpNoSize|swpNoActive|swpShow)
	}
	visible := r.hwnd != 0 && isVisible(r.hwnd)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if !visible {
			_ = a.backend.RecNotice(ctx, req.ID, tray.RecCannotShow, "the recording notice window could not be shown in this session")
			a.onUI(func() { a.stopRecordingIf(r) })
			return
		}
		if err := a.backend.RecNotice(ctx, req.ID, tray.RecShown, ""); err != nil {
			// The host did not take "shown": nothing is captured.
			a.onUI(func() { a.stopRecordingIf(r) })
			return
		}
		r.shown = true
		a.capture(r, req)
	}()
}

func isVisible(hwnd windows.HWND) bool {
	v, _, _ := pIsWindowVisible.Call(uintptr(hwnd))
	return v != 0
}

// capture runs until stop: a frame every 1/fps seconds, each one only after
// checking the notice is still on the screen.
func (a *app) capture(r *recorder, req tray.RecordingState) {
	gate := &tray.FrameGate{KeepAlive: 10 * time.Second}
	t := time.NewTicker(time.Second / time.Duration(req.Fps))
	defer t.Stop()
	fails := 0
	for {
		select {
		case <-r.stop:
			return
		case <-t.C:
		}
		if !isVisible(r.hwnd) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			_ = a.backend.RecNotice(ctx, req.ID, tray.RecLost, "the recording notice is no longer on the screen")
			cancel()
			a.onUI(func() { a.stopRecordingIf(r) })
			return
		}
		img, err := captureScreen()
		if err != nil {
			// A locked screen or the secure desktop cannot be copied; the
			// host ends the recording if this goes on (capture_stalled).
			fails++
			continue
		}
		fails = 0
		pix := pixels(img)
		if !gate.Want(pix, time.Now()) {
			continue
		}
		jpg, err := tray.EncodeFrame(img, req.MaxWidth, req.Quality)
		if err != nil {
			continue
		}
		if err := a.backend.RecFrame(req.ID, jpg); err != nil {
			if errors.Is(err, tray.ErrHostGone) {
				a.onUI(func() { a.stopRecordingIf(r) })
				return
			}
		}
	}
}

func pixels(img image.Image) []byte {
	if m, ok := img.(*image.RGBA); ok {
		return m.Pix
	}
	return nil
}

func (a *app) stopRecordingIf(r *recorder) {
	if a.rec == r {
		a.stopRecording()
	}
}

// stopRecording ends the capture and takes the notice down. Window thread only.
func (a *app) stopRecording() {
	r := a.rec
	if r == nil {
		return
	}
	a.rec = nil
	r.once.Do(func() { close(r.stop) })
	if r.hwnd != 0 {
		pDestroyWindow.Call(uintptr(r.hwnd))
	}
}
