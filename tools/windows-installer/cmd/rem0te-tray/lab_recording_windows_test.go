//go:build windows && labwindows

package main

// The Windows lab for session recording (0.262, §265, rec.windows-capture,
// rec.recording-notice). On a disposable GitHub runner only (REM0TE_LAB=1),
// in its own job (lab-windows.yml, agent-lab-windows-recording).
//
// What is real and what is not, exactly:
//   - REAL: GDI capture of the runner's desktop (captureScreen), the JPEG
//     encoding and its size cap, the notice window (created topmost with no
//     close button, WM_CLOSE ignored, visibility read back from Windows), and
//     the capture loop: frames only while the notice is visible, and a lost
//     notice reported when it is hidden.
//   - STAND-IN: the tray host. The backend here is a recorder in this test,
//     not the SYSTEM host over named pipes, and no RustDesk session is
//     connected: what starts a recording on a real computer (the host seeing
//     rustdesk.exe --cm) is not exercised. The runner's desktop is a service
//     session's, which may not be what a signed-in person's looks like.

import (
	"context"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
	"github.com/agit8or1/rem0te/windows-installer/internal/recording"
	"github.com/agit8or1/rem0te/windows-installer/internal/tray"
)

type labBackend struct {
	tray.Backend
	mu      sync.Mutex
	notices []string
	frames  int
	bad     int
}

func (b *labBackend) RecNotice(_ context.Context, _ string, answer, _ string) error {
	b.mu.Lock()
	b.notices = append(b.notices, answer)
	b.mu.Unlock()
	return nil
}

func (b *labBackend) RecFrame(_ string, jpg []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if recording.IsJPEG(jpg) && len(jpg) <= tray.MaxRecFrameBytes {
		b.frames++
	} else {
		b.bad++
	}
	return nil
}

func TestLabRecordingCaptureAndNotice(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "tray/session-recording")

	img, err := captureScreen()
	if err != nil {
		t.Fatalf("captureScreen: %v", err)
	}
	b := img.Bounds()
	jpg, err := tray.EncodeFrame(img, 1600, 60)
	if err != nil || !recording.IsJPEG(jpg) || len(jpg) > tray.MaxRecFrameBytes {
		t.Fatalf("EncodeFrame: %d bytes, %v", len(jpg), err)
	}
	n.Logf("captured %dx%d, encoded %d bytes", b.Dx(), b.Dy(), len(jpg))

	// Win32 dispatches synchronous window calls on the creating thread.
	// Keep that thread through the sleep, hide and deferred destruction.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := registerRecNoticeClass(); err != nil {
		t.Fatal(err)
	}
	const w, h = 420, 150
	hwnd := createWindow(wsExTopmost|wsExToolWin|wsExNoActive, recNoticeClass, tray.RecordingNoticeTitle, wsPopup|wsCaption|wsBorder, 100, 100, w, h, 0, 0)
	if hwnd == 0 {
		t.Fatal("the notice window was not created")
	}
	defer pDestroyWindow.Call(uintptr(hwnd))
	pShowWindow.Call(uintptr(hwnd), swShowNoAct)
	if !isVisible(hwnd) {
		t.Fatal("the notice window is not visible after ShowWindow")
	}
	pSendMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
	if !isVisible(hwnd) {
		t.Fatal("WM_CLOSE dismissed the notice")
	}
	n.Logf("notice shown, WM_CLOSE ignored")

	be := &labBackend{}
	a := &app{backend: be}
	r := &recorder{id: "cllab000000000000000001", hwnd: hwnd, stop: make(chan struct{})}
	done := make(chan struct{})
	defer close(r.stop)
	go func() { a.capture(r, tray.RecordingState{ID: r.id, Fps: 2, MaxWidth: 1600, Quality: 60}); close(done) }()
	time.Sleep(3 * time.Second)
	be.mu.Lock()
	got, bad := be.frames, be.bad
	be.mu.Unlock()
	if got < 1 || bad != 0 {
		t.Fatalf("frames while the notice is shown: %d good, %d bad", got, bad)
	}
	n.Logf("%d frames in 3 s at 2 fps (unchanged frames skipped)", got)

	// Hidden notice: capture stops and says the notice was lost.
	pShowWindow.Call(uintptr(hwnd), swHide)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("capture went on with the notice hidden")
	}
	be.mu.Lock()
	defer be.mu.Unlock()
	if len(be.notices) == 0 || be.notices[len(be.notices)-1] != tray.RecLost {
		t.Fatalf("no lost notice reported: %v", be.notices)
	}
	n.Logf("hidden notice: capture stopped, %q reported", tray.RecLost)
}
