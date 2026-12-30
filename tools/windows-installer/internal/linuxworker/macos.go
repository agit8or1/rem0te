//go:build linux || darwin

package linuxworker

// The macOS management worker (0.310, the owner's decision of 2026-12-28).
// The loop is the Linux worker's (worker.go); what differs is decided here:
// its files (the macOS agent's, under /Library/Rem0te, root-owned), its
// signed targets (macos/<arch>/rem0te-macos-worker), an empty catalog (it
// reports no action and internal/action refuses every plan for it after the
// signature), and where it finds the RustDesk ID. This file builds on Linux
// too, so its tests run there; cmd/rem0te-macos-worker is darwin only.

import (
	"crypto/rand"
	"errors"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

const (
	PlatformLinux = "linux"
	PlatformMacOS = "macos"
)

// The macOS paths: the macOS agent's (apps/api/src/public/macos-agent.ts)
// and the worker's own (posix-installers.ts). Never /usr/local, which
// Homebrew makes admin-writable (§32).
const (
	MacConfPath      = "/Library/Rem0te/agent.conf"
	MacSecretPath    = "/Library/Rem0te/agent.secret"
	MacRotDir        = "/Library/Rem0te/rotation"
	MacStateDir      = "/Library/Rem0te/worker"
	MacInstalledPath = "/Library/Rem0te/rem0te-macos-worker"
)

// macRustdeskPrefs is where RustDesk keeps its ID on a Mac, under a home directory.
const macRustdeskPrefs = "Library/Preferences/com.carriez.RustDesk"

func (o *Options) macos() bool { return o.Platform == PlatformMacOS }

func (o *Options) workerOS() string {
	if o.macos() {
		return PlatformMacOS
	}
	return ""
}

// artifacts: this worker's signed targets, by GOARCH.
func (o *Options) artifacts() map[string]string {
	if o.macos() {
		return action.MacosWorkerArtifacts
	}
	return action.WorkerArtifacts
}

// supportedActions: what the poll reports. The macOS catalog is empty.
func (o *Options) supportedActions() []string {
	if o.macos() {
		return []string{}
	}
	return action.SupportedLinux()
}

// checkPlatform: a darwin build is only ever the macOS worker; on Linux the
// simulator and the tests may drive the macOS mode.
func (o *Options) checkPlatform() error {
	switch o.Platform {
	case "", PlatformLinux:
		if isDarwin() {
			return errors.New("this is the macOS worker: Platform must be macos")
		}
		return nil
	case PlatformMacOS:
		return nil
	}
	return errors.New("unknown worker platform")
}

// MacRustdeskConfigs lists where the RustDesk ID may be, as the macOS agent
// looks (macos-agent.ts): RustDesk's own service (root's home) first, then
// the person at the console. That person is the owner of consoleDev
// (/dev/console), and their home is the one directory under usersDir
// (/Users) they own; nothing is run to find either. Root at the console, or
// no such directory: root's paths only. The ID read here only names the
// computer; the device secret authenticates it.
func MacRustdeskConfigs(rootHome, consoleDev, usersDir string) []string {
	out := []string{filepath.Join(rootHome, macRustdeskPrefs, "RustDesk.toml"), filepath.Join(rootHome, macRustdeskPrefs, "RustDesk2.toml")}
	fi, err := os.Stat(consoleDev)
	if err != nil {
		return out
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid == 0 {
		return out
	}
	ents, err := os.ReadDir(usersDir)
	if err != nil {
		return out
	}
	for _, e := range ents {
		home := filepath.Join(usersDir, e.Name())
		hi, err := os.Lstat(home)
		if err != nil || !hi.IsDir() {
			continue
		}
		if hs, ok := hi.Sys().(*syscall.Stat_t); ok && hs.Uid == st.Uid {
			return append(out, filepath.Join(home, macRustdeskPrefs, "RustDesk.toml"), filepath.Join(home, macRustdeskPrefs, "RustDesk2.toml"))
		}
	}
	return out
}

// PollDelay is the macOS worker's wait between polls: about a minute,
// spread so a fleet does not poll in step (the Linux command's own copy is
// the same). A failed read waits a minute rather than looping.
func PollDelay(source io.Reader) time.Duration {
	if source == nil {
		source = rand.Reader
	}
	jitter, err := rand.Int(source, big.NewInt(20_000))
	if err != nil {
		return time.Minute
	}
	return 50*time.Second + time.Duration(jitter.Int64())*time.Millisecond
}

func isDarwin() bool { return runtime.GOOS == "darwin" }
