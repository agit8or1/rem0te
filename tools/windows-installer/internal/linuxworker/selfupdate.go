//go:build linux || darwin

package linuxworker

// The worker's signed self-update (0.308, §312, dm.agent-update on Linux).
//
// The portal only asks: its poll answer carries `"updateWorker":true` when
// this computer's automatic agent updates allow one (Patching → Client
// updates, the computer's and its policies' setting, an updates pause or
// containment) and the worker reported a digest other than the signed
// build's. The answer names nothing to install. What is installed is
// decided here, from the signed update chain alone: this architecture's
// target (action.WorkerArtifacts), fetched and verified against the signed
// metadata under the root built into this binary, refused under a signed
// pause that covers updates.
//
// The swap is atomic: the verified build is copied beside the installed
// one and renamed over it, after the installed build was kept as `.prev`.
// The worker then leaves (Summary.Restart) and systemd starts the new build
// (Restart=on-failure; on macOS launchd's KeepAlive, 0.310). The new build commits after its first authenticated
// poll and removes `.prev`; a build that cannot complete one within
// maxUnconfirmedStarts polls puts `.prev` back and leaves again (rollback).
// A build that cannot start at all is not rolled back by this code: it is
// the same signed release lineage, and systemd keeps retrying it.
//
// Nothing here runs a program, takes a path, URL or digest from the portal,
// or touches the sh agent.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

// Updater is the signed update chain as the self-update uses it. Fetch
// writes the verified target to dst and returns its signed SHA-256 and the
// signed pause; under a pause covering updates it fetches nothing and
// returns an empty digest. cmd/rem0te-linux-worker fills it with
// agent.FetchTarget; the simulator with the same, against a test repository.
type Updater struct {
	// Exe is the installed worker, the file systemd runs.
	Exe   string
	Fetch func(apiBase, target, dst string) (sha string, pause *action.Pause, err error)
}

const maxUnconfirmedStarts = 5

// updateState is StateDir/update/state.json.
type updateState struct {
	Phase  string `json:"phase"` // installed, committed, rolled_back, refused, failed
	From   string `json:"from"`
	To     string `json:"to"`
	At     string `json:"at"`
	Starts int    `json:"starts"`
}

var hex64RE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (o *Options) updateDir() string { return filepath.Join(o.StateDir, "update") }

func (o *Options) readUpdateState() (updateState, bool) {
	b, err := os.ReadFile(filepath.Join(o.updateDir(), "state.json"))
	if err != nil {
		return updateState{}, false
	}
	var s updateState
	if json.Unmarshal(b, &s) != nil || !hex64RE.MatchString(s.From) || !hex64RE.MatchString(s.To) {
		return updateState{}, false
	}
	return s, true
}

func (o *Options) writeUpdateState(s updateState) error {
	if err := os.MkdirAll(o.updateDir(), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(o.updateDir(), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(s)
	p := filepath.Join(o.updateDir(), "state.json")
	if err := os.WriteFile(p+".tmp", b, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// UpdateReport is what the poll says about the last self-update:
// "<phase> <from 12 hex> <to 12 hex>", or "" when there was none.
func (o *Options) UpdateReport() string {
	s, ok := o.readUpdateState()
	if !ok {
		return ""
	}
	return fmt.Sprintf("%s %s %s", s.Phase, s.From[:12], s.To[:12])
}

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// installedFile: the installed worker must be a regular file (not a link)
// owned by this account and writable by nobody else.
func installedFile(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.Mode().IsRegular() || !ok || int(st.Uid) != os.Geteuid() || fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing %s: it must be a regular file this account owns that nobody else can write", p)
	}
	return nil
}

func fileSHA(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// placeAtomically copies src to a sibling of dst, syncs it, and renames it
// over dst: dst is the old file or the new one, never a partial one.
func placeAtomically(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	_ = os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return err
	}
	if d, err := os.Open(filepath.Dir(dst)); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// ErrRestart: this process must leave so systemd starts the installed build.
var ErrRestart = errors.New("the installed worker changed; restarting")

// beforePoll runs first in every poll: an update this build has not yet
// committed counts one more start, and past maxUnconfirmedStarts the
// previous build goes back (ErrRestart).
func (o *Options) beforePoll(self string) error {
	if o.Update == nil {
		return nil
	}
	s, ok := o.readUpdateState()
	if !ok || s.Phase != "installed" {
		return nil
	}
	if self != s.To {
		// The swap never happened (or another build was put in place by
		// hand): this update is over, and a later one may start.
		s.Phase = "failed"
		return o.writeUpdateState(s)
	}
	s.Starts++
	if s.Starts <= maxUnconfirmedStarts {
		return o.writeUpdateState(s)
	}
	prev := o.Update.Exe + ".prev"
	if sum, err := fileSHA(prev); err != nil || sum != s.From {
		s.Phase = "failed"
		_ = o.writeUpdateState(s)
		return fmt.Errorf("the updated worker never completed a poll and the previous build is missing or changed; staying on this one")
	}
	if err := placeAtomically(prev, o.Update.Exe); err != nil {
		return fmt.Errorf("rolling back: %w", err)
	}
	_ = os.Remove(prev)
	s.Phase, s.At = "rolled_back", o.now().UTC().Format(time.RFC3339)
	if err := o.writeUpdateState(s); err != nil {
		return err
	}
	o.logf("the updated worker %s never completed a poll; rolled back to %s", s.To[:12], s.From[:12])
	return ErrRestart
}

// afterGoodPoll commits an installed update once the build it installed has
// completed an authenticated poll.
func (o *Options) afterGoodPoll(self string) {
	if o.Update == nil {
		return
	}
	s, ok := o.readUpdateState()
	if !ok || s.Phase != "installed" || self != s.To {
		return
	}
	_ = os.Remove(o.Update.Exe + ".prev")
	s.Phase, s.At = "committed", o.now().UTC().Format(time.RFC3339)
	_ = o.writeUpdateState(s)
	o.logf("updated %s to %s", s.From[:12], s.To[:12])
}

// selfUpdate fetches and installs the signed build for this architecture.
// It returns true when a different build was installed (leave and restart).
func (o *Options) selfUpdate(apiBase, self string) (bool, error) {
	if o.Update == nil || o.Update.Fetch == nil {
		return false, errors.New("this worker cannot update itself here")
	}
	// 0.310: this worker's own targets (macos/<arch>/rem0te-macos-worker on a Mac).
	target, ok := o.artifacts()[o.Arch]
	if !ok {
		return false, fmt.Errorf("no signed worker target for %q", o.Arch)
	}
	if s, ok := o.readUpdateState(); ok && s.Phase == "installed" {
		return false, errors.New("an update is still waiting for its first poll")
	}
	if err := installedFile(o.Update.Exe); err != nil {
		return false, err
	}
	if sum, err := fileSHA(o.Update.Exe); err != nil || sum != self {
		return false, fmt.Errorf("the installed worker is not the running build; nothing is replaced")
	}
	if err := os.MkdirAll(o.updateDir(), 0o700); err != nil {
		return false, err
	}
	if err := os.Chmod(o.updateDir(), 0o700); err != nil {
		return false, err
	}
	staged := filepath.Join(o.updateDir(), filepath.Base(o.Update.Exe)+".verified")
	_ = os.Remove(staged)
	defer os.Remove(staged)
	sha, pause, err := o.Update.Fetch(apiBase, target, staged)
	refuse := func(why string) (bool, error) {
		_ = o.writeUpdateState(updateState{Phase: "refused", From: self, To: self, At: o.now().UTC().Format(time.RFC3339)})
		return false, errors.New(why)
	}
	if err != nil {
		return refuse("fetching the signed worker: " + err.Error())
	}
	if pause.UpdatesPaused() || sha == "" {
		return refuse("updates are paused by the signed pause")
	}
	if !hex64RE.MatchString(sha) {
		return refuse("the signed target has no SHA-256")
	}
	if sha == self {
		return false, nil
	}
	// Verified by the update chain already; checked again on the bytes that are installed.
	if got, err := fileSHA(staged); err != nil || got != sha {
		return refuse("the staged worker does not match its signed digest")
	}
	if err := placeAtomically(o.Update.Exe, o.Update.Exe+".prev"); err != nil {
		return false, fmt.Errorf("keeping the previous build: %w", err)
	}
	st := updateState{Phase: "installed", From: self, To: sha, At: o.now().UTC().Format(time.RFC3339)}
	if err := o.writeUpdateState(st); err != nil {
		return false, err
	}
	if err := placeAtomically(staged, o.Update.Exe); err != nil {
		st.Phase = "failed"
		_ = o.writeUpdateState(st)
		return false, fmt.Errorf("installing the verified worker: %w", err)
	}
	o.logf("installed the signed worker %s (was %s); restarting", sha[:12], self[:12])
	return true, nil
}
