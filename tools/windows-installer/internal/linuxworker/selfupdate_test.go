//go:build linux

package linuxworker

// 0.308 (§312): the worker's signed self-update — asked by the portal,
// installed only from the signed chain, atomic, committed after a good poll,
// rolled back when the new build never completes one.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

func hexsum(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

type updPortal struct {
	mu    sync.Mutex
	ask   bool
	fail  bool
	polls []map[string]any
}

func (p *updPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	_ = json.Unmarshal(raw, &body)
	p.polls = append(p.polls, body)
	if p.fail || body["agentSecret"] != secret {
		w.WriteHeader(401)
		return
	}
	data := map[string]any{"endpointId": "ep-linux01", "actions": []any{}, "actionAcks": []string{}}
	if p.ask {
		data["updateWorker"] = true
	}
	json.NewEncoder(w).Encode(map[string]any{"success": true, "data": data})
}

type updFixture struct {
	o       Options
	p       *updPortal
	exe     string
	oldBin  []byte
	newBin  []byte
	running *string
	fetched []string
	pause   *action.Pause
	lie     bool
}

func updSetup(t *testing.T) *updFixture {
	f := &updFixture{p: &updPortal{ask: true}}
	srv := httptest.NewServer(f.p)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	conf := filepath.Join(dir, "rem0te-agent.conf")
	os.WriteFile(conf, []byte("API_BASE="+srv.URL+"/api/v1\nMANAGEMENT_ID="+mgmt+"\n"), 0o644)
	sec := filepath.Join(dir, "rem0te-agent.secret")
	os.WriteFile(sec, []byte(secret), 0o600)
	os.MkdirAll(filepath.Join(dir, "lib"), 0o755)
	f.exe = filepath.Join(dir, "lib", "rem0te-linux-worker")
	f.oldBin = []byte("\x7fELF worker build A")
	f.newBin = []byte("\x7fELF worker build B, signed")
	os.WriteFile(f.exe, f.oldBin, 0o755)
	running := hexsum(f.oldBin)
	f.running = &running
	f.o = Options{Conf: conf, SecretFile: sec, RotDir: filepath.Join(dir, "rot"), StateDir: filepath.Join(dir, "state"),
		Arch: "amd64", Version: "test", Now: time.Now,
		SelfSHA256: func() (string, error) { return *f.running, nil },
		Trust:      func(string) ([]action.Key, *action.Pause, error) { return nil, nil, errors.New("no plans here") },
		Update: &Updater{Exe: f.exe, Fetch: func(apiBase, target, dst string) (string, *action.Pause, error) {
			f.fetched = append(f.fetched, target)
			if f.pause.UpdatesPaused() {
				return "", f.pause, nil
			}
			if err := os.WriteFile(dst, f.newBin, 0o600); err != nil {
				return "", nil, err
			}
			if f.lie {
				return hexsum([]byte("something else")), nil, nil
			}
			return hexsum(f.newBin), nil, nil
		}},
	}
	return f
}

func (f *updFixture) installed(t *testing.T) []byte {
	b, err := os.ReadFile(f.exe)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestAskedTheWorkerInstallsTheSignedBuildAtomicallyAndRestarts(t *testing.T) {
	f := updSetup(t)
	s, err := PollOnce(f.o)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Restart || s.Update != "installed" || len(f.fetched) != 1 || f.fetched[0] != "linux/amd64/rem0te-linux-worker" {
		t.Fatalf("summary %+v fetched %v", s, f.fetched)
	}
	if !bytes.Equal(f.installed(t), f.newBin) {
		t.Fatal("the signed build is not installed")
	}
	if prev, _ := os.ReadFile(f.exe + ".prev"); !bytes.Equal(prev, f.oldBin) {
		t.Fatal("the previous build is not kept for a rollback")
	}
	if fi, _ := os.Stat(f.exe); fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if _, err := os.Stat(f.exe + ".new"); !os.IsNotExist(err) {
		t.Fatal("a staging file was left beside the worker")
	}
	if r := f.o.UpdateReport(); r != "installed "+hexsum(f.oldBin)[:12]+" "+hexsum(f.newBin)[:12] {
		t.Fatalf("report %q", r)
	}
	// The new build starts, polls, and commits: .prev goes, the poll says so.
	*f.running = hexsum(f.newBin)
	f.p.ask = false
	s, err = PollOnce(f.o)
	if err != nil || s.Restart {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := os.Stat(f.exe + ".prev"); !os.IsNotExist(err) {
		t.Fatal(".prev kept after commit")
	}
	last := f.p.polls[len(f.p.polls)-1]
	if !strings.HasPrefix(f.o.UpdateReport(), "committed ") || !strings.HasPrefix(last["workerUpdate"].(string), "installed ") {
		t.Fatalf("report %q, last poll said %v", f.o.UpdateReport(), last["workerUpdate"])
	}
}

func TestNotAskedNothingIsFetched(t *testing.T) {
	f := updSetup(t)
	f.p.ask = false
	s, err := PollOnce(f.o)
	if err != nil || s.Restart || s.Update != "" || len(f.fetched) != 0 || !bytes.Equal(f.installed(t), f.oldBin) {
		t.Fatalf("%+v %v fetched %v", s, err, f.fetched)
	}
	if _, has := f.p.polls[0]["workerUpdate"]; has {
		t.Fatal("a poll reported an update that never happened")
	}
}

func TestTheSignedPauseRefusesTheUpdate(t *testing.T) {
	f := updSetup(t)
	f.pause = &action.Pause{Updates: action.PauseScope{All: true}}
	s, err := PollOnce(f.o)
	if err != nil || s.Restart || !strings.Contains(s.Update, "paused") || !bytes.Equal(f.installed(t), f.oldBin) {
		t.Fatalf("%+v %v", s, err)
	}
	if !strings.HasPrefix(f.o.UpdateReport(), "refused ") {
		t.Fatalf("report %q", f.o.UpdateReport())
	}
}

func TestBytesThatDoNotMatchTheSignedDigestAreNeverInstalled(t *testing.T) {
	f := updSetup(t)
	f.lie = true
	s, _ := PollOnce(f.o)
	if s.Restart || !strings.Contains(s.Update, "signed digest") || !bytes.Equal(f.installed(t), f.oldBin) {
		t.Fatalf("%+v", s)
	}
	if _, err := os.Stat(f.exe + ".prev"); !os.IsNotExist(err) {
		t.Fatal("a refused update touched the install")
	}
}

func TestTheSameBuildIsLeftInPlace(t *testing.T) {
	f := updSetup(t)
	f.newBin = f.oldBin
	s, err := PollOnce(f.o)
	if err != nil || s.Restart || s.Update != "current" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := os.Stat(f.exe + ".prev"); !os.IsNotExist(err) {
		t.Fatal(".prev written for no change")
	}
}

func TestAnInstalledFileThatIsNotTheRunningBuildIsNotReplaced(t *testing.T) {
	f := updSetup(t)
	os.WriteFile(f.exe, []byte("hand-placed"), 0o755)
	s, _ := PollOnce(f.o)
	if s.Restart || !strings.Contains(s.Update, "not the running build") || string(f.installed(t)) != "hand-placed" {
		t.Fatalf("%+v", s)
	}
}

func TestALinkOrAWritableInstallIsRefused(t *testing.T) {
	f := updSetup(t)
	os.Chmod(f.exe, 0o777)
	if s, _ := PollOnce(f.o); s.Restart || !strings.Contains(s.Update, "nobody else can write") {
		t.Fatalf("%+v", s)
	}
	os.Chmod(f.exe, 0o755)
	real := f.exe + ".real"
	os.Rename(f.exe, real)
	os.Symlink(real, f.exe)
	if s, _ := PollOnce(f.o); s.Restart || !strings.Contains(s.Update, "regular file") {
		t.Fatalf("%+v", s)
	}
}

func TestANewBuildThatNeverCompletesAPollIsRolledBack(t *testing.T) {
	f := updSetup(t)
	if s, err := PollOnce(f.o); err != nil || !s.Restart {
		t.Fatalf("%+v %v", s, err)
	}
	*f.running = hexsum(f.newBin)
	f.p.fail = true
	for i := 0; i < maxUnconfirmedStarts; i++ {
		s, _ := PollOnce(f.o)
		if s.Restart {
			t.Fatalf("rolled back after %d starts", i+1)
		}
	}
	s, err := PollOnce(f.o)
	if err != nil || !s.Restart {
		t.Fatalf("no rollback: %+v %v", s, err)
	}
	if !bytes.Equal(f.installed(t), f.oldBin) || !strings.HasPrefix(f.o.UpdateReport(), "rolled_back ") {
		t.Fatalf("installed %q report %q", f.installed(t), f.o.UpdateReport())
	}
	// The previous build runs again and reports the rollback; the portal may ask again later.
	*f.running = hexsum(f.oldBin)
	f.p.fail, f.p.ask = false, false
	if s, err := PollOnce(f.o); err != nil || s.Restart {
		t.Fatalf("%+v %v", s, err)
	}
	if got := f.p.polls[len(f.p.polls)-1]["workerUpdate"]; !strings.HasPrefix(got.(string), "rolled_back ") {
		t.Fatalf("poll said %v", got)
	}
}

func TestARollbackIsRefusedWhenThePreviousBuildChanged(t *testing.T) {
	f := updSetup(t)
	PollOnce(f.o)
	*f.running = hexsum(f.newBin)
	f.p.fail = true
	os.WriteFile(f.exe+".prev", []byte("tampered"), 0o755)
	for i := 0; i <= maxUnconfirmedStarts; i++ {
		if s, _ := PollOnce(f.o); s.Restart {
			t.Fatal("rolled back to a changed file")
		}
	}
	if !bytes.Equal(f.installed(t), f.newBin) || !strings.HasPrefix(f.o.UpdateReport(), "failed ") {
		t.Fatalf("report %q", f.o.UpdateReport())
	}
}

func TestAnUpdateWhoseSwapNeverHappenedEndsAndAnotherMayStart(t *testing.T) {
	f := updSetup(t)
	f.o.writeUpdateState(updateState{Phase: "installed", From: hexsum(f.oldBin), To: hexsum(f.newBin)})
	s, err := PollOnce(f.o)
	if err != nil || !s.Restart || !bytes.Equal(f.installed(t), f.newBin) {
		t.Fatalf("%+v %v", s, err)
	}
}

func TestWithoutAnUpdaterTheAskIsIgnored(t *testing.T) {
	f := updSetup(t)
	f.o.Update = nil
	s, err := PollOnce(f.o)
	if err != nil || s.Restart || !strings.Contains(s.Update, "cannot update itself") || !bytes.Equal(f.installed(t), f.oldBin) {
		t.Fatalf("%+v %v", s, err)
	}
}
