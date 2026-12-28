//go:build linux || darwin

package linuxworker

// 0.310: the macOS management worker's mode of the shared loop, driven on
// Linux (and on the macOS CI runner) against a fake portal: it names itself
// by the macOS agent's files and RustDesk ID, reports workerOs "macos" and
// no action, checks a delivered plan's signature and has it refused, and
// reads where RustDesk keeps its ID without running anything.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

const (
	macRID    = "123456789"
	macSecret = "a-mac-device-secret-of-forty-three-chars-xx"
	macSelf   = "cd0000000000000000000000000000000000000000000000000000000000abef"
	macJob    = "fedcba9876543210fedcba9876543210"
)

type macPortal struct {
	mu        sync.Mutex
	pub       ed25519.PublicKey
	priv      ed25519.PrivateKey
	polls     []map[string]any
	handed    bool
	ask       bool
	endpoint  string
	sendPlans bool
}

func (p *macPortal) kid() string { s := sha256.Sum256(p.pub); return hex.EncodeToString(s[:])[:16] }

// envelope: a genuine signed plan naming this Mac exactly, as a Linux plan would.
func (p *macPortal) envelope() json.RawMessage {
	now := time.Now().UTC()
	signed := now.Add(-time.Minute).Format(time.RFC3339Nano)
	plan := map[string]any{
		"schema": action.PlanSchema, "jobId": macJob,
		"action":   map[string]any{"id": "linux.health.check", "version": 1},
		"artifact": map[string]any{"target": action.MacosWorkerArtifacts["arm64"], "sha256": macSelf},
		"params":   map[string]any{},
		"targets": []any{map[string]any{"endpointId": p.endpoint, "businessId": "biz-aaaaaaa", "businessName": "Acme", "hostname": "mac-01",
			"deviceClass": "WORKSTATION", "rustdeskId": macRID, "deviceSecretSha256": action.SecretSHA256(macSecret)}},
		"requestedBy": map[string]any{"userId": "user-requester", "name": "Dana", "via": "portal"},
		"origin":      map[string]any{"kind": "technician", "ticketRef": nil},
		"reason":      "should never run on a Mac",
		"policy":      map[string]any{"risk": "low", "approvalsRequired": 1, "customerSignoff": false},
		"window":      map[string]any{"notBefore": now.Add(-time.Hour).Format(time.RFC3339Nano), "notAfter": now.Add(time.Hour).Format(time.RFC3339Nano)},
		"createdAt":   now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
		"approvers":   []any{map[string]any{"userId": "user-approver1", "name": "Olivia", "role": "approver", "credentialSha256": macSelf, "at": signed}},
		"signedAt":    signed,
	}
	pb, _ := json.Marshal(plan)
	sig := ed25519.Sign(p.priv, append([]byte(action.SigningPrefix), pb...))
	b, _ := json.Marshal(map[string]any{"schema": action.EnvelopeSchema, "kid": p.kid(), "plan": base64.StdEncoding.EncodeToString(pb), "sig": base64.StdEncoding.EncodeToString(sig)})
	return b
}

func (p *macPortal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil || r.URL.Path != "/api/v1"+PollPath {
		w.WriteHeader(400)
		return
	}
	p.polls = append(p.polls, body)
	if body["rustdeskId"] != macRID || body["agentSecret"] != macSecret || body["managementId"] != nil {
		w.WriteHeader(401)
		return
	}
	acks := []string{}
	for _, res := range body["actionResults"].([]any) {
		acks = append(acks, res.(map[string]any)["jobId"].(string))
	}
	actions := []any{}
	if p.sendPlans && !p.handed {
		actions = append(actions, map[string]any{"jobId": macJob, "envelope": p.envelope()})
		p.handed = true
	}
	data := map[string]any{"endpointId": p.endpoint, "actions": actions, "actionAcks": acks}
	if p.ask {
		data["updateWorker"] = true
	}
	json.NewEncoder(w).Encode(map[string]any{"success": true, "data": data})
}

// macSetup lays out the macOS agent's files in a temp directory: agent.conf
// (API_BASE only: a Mac has no management ID), root's 0600 secret, and a
// RustDesk.toml under a fake root home.
func macSetup(t *testing.T) (*macPortal, Options) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := &macPortal{pub: pub, priv: priv, endpoint: "ep-mac0001"}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	conf := filepath.Join(dir, "agent.conf")
	os.WriteFile(conf, []byte("API_BASE="+srv.URL+"/api/v1\n"), 0o644)
	sec := filepath.Join(dir, "agent.secret")
	os.WriteFile(sec, []byte(macSecret), 0o600)
	rootHome := filepath.Join(dir, "var-root")
	os.MkdirAll(filepath.Join(rootHome, macRustdeskPrefs), 0o700)
	os.WriteFile(filepath.Join(rootHome, macRustdeskPrefs, "RustDesk.toml"), []byte("id = '"+macRID+"'\n"), 0o600)
	o := Options{Platform: PlatformMacOS, Conf: conf, SecretFile: sec, RotDir: filepath.Join(dir, "rotation"), StateDir: filepath.Join(dir, "worker"),
		RustdeskConfigs: MacRustdeskConfigs(rootHome, filepath.Join(dir, "no-console"), filepath.Join(dir, "Users")),
		Arch:            "arm64", Version: "test", Now: time.Now,
		SelfSHA256: func() (string, error) { return macSelf, nil },
		Trust: func(string) ([]action.Key, *action.Pause, error) {
			return []action.Key{{Kid: p.kid(), Ed25519: base64.StdEncoding.EncodeToString(pub)}}, nil, nil
		},
	}
	return p, o
}

func TestTheMacOSWorkerPollsAsAMacAndReportsNoAction(t *testing.T) {
	p, o := macSetup(t)
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if s.EndpointID != "ep-mac0001" || len(s.Ran) != 0 || s.RebootCheck != "" || s.Restart {
		t.Fatalf("summary %+v", s)
	}
	if len(p.polls) != 1 {
		t.Fatalf("%d polls", len(p.polls))
	}
	b := p.polls[0]
	if b["workerOs"] != "macos" || b["arch"] != "arm64" || b["workerSha256"] != macSelf || b["rustdeskId"] != macRID {
		t.Fatalf("poll %v", b)
	}
	if acts, _ := b["actions"].([]any); acts == nil || len(acts) != 0 {
		t.Fatalf("the macOS worker must report an empty catalog, got %v", b["actions"])
	}
}

func TestTheLinuxWorkerStillSendsNoWorkerOS(t *testing.T) {
	var o Options
	if o.workerOS() != "" || len(o.supportedActions()) == 0 || o.artifacts()["amd64"] != "linux/amd64/rem0te-linux-worker" {
		t.Fatal("the Linux worker's poll must not change")
	}
	o.Platform = PlatformMacOS
	if o.workerOS() != "macos" || len(o.supportedActions()) != 0 || o.artifacts()["arm64"] != "macos/arm64/rem0te-macos-worker" {
		t.Fatal("macOS mode")
	}
}

func TestADeliveredPlanIsVerifiedAndRefusedOnAMac(t *testing.T) {
	p, o := macSetup(t)
	p.sendPlans = true
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Ran) != 1 || s.Ran[0].Outcome != "refused" || s.Ran[0].Reason != "unknown_action" {
		t.Fatalf("ran %+v", s.Ran)
	}
	if s.Reported != 1 || len(p.polls) != 2 {
		t.Fatalf("the refusal goes back on the same poll: reported %d, polls %d", s.Reported, len(p.polls))
	}
	// An envelope signed by a key this Mac does not trust: refused before the catalog.
	p2, o2 := macSetup(t)
	p2.sendPlans = true
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	p2.priv = other
	s2, err := PollOnce(o2)
	if err != nil {
		t.Fatal(err)
	}
	if len(s2.Ran) != 1 || s2.Ran[0].Reason != "bad_signature" {
		t.Fatalf("ran %+v", s2.Ran)
	}
}

func TestTheMacOSWorkerRefusesAReadableSecret(t *testing.T) {
	_, o := macSetup(t)
	os.Chmod(o.SecretFile, 0o644)
	if _, err := PollOnce(o); err == nil {
		t.Fatal("a secret others can read must be refused")
	}
}

func TestMacRustdeskConfigsFindsTheConsoleUsersHomeWithoutRunningAnything(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("the console owner here would be root")
	}
	dir := t.TempDir()
	console := filepath.Join(dir, "console")
	os.WriteFile(console, nil, 0o600) // owned by this (non-root) account, like /dev/console at a login
	users := filepath.Join(dir, "Users")
	os.MkdirAll(filepath.Join(users, "dana"), 0o755)
	got := MacRustdeskConfigs("/var/root", console, users)
	want := []string{"/var/root/" + macRustdeskPrefs + "/RustDesk.toml", "/var/root/" + macRustdeskPrefs + "/RustDesk2.toml",
		filepath.Join(users, "dana", macRustdeskPrefs, "RustDesk.toml"), filepath.Join(users, "dana", macRustdeskPrefs, "RustDesk2.toml")}
	if len(got) != 4 || got[0] != want[0] || got[2] != want[2] || got[3] != want[3] {
		t.Fatalf("got %v", got)
	}
	// No console (nobody logged in): root's paths only.
	if got := MacRustdeskConfigs("/var/root", filepath.Join(dir, "none"), users); len(got) != 2 {
		t.Fatalf("got %v", got)
	}
	// A link where a home should be is not followed.
	os.RemoveAll(filepath.Join(users, "dana"))
	os.Symlink(dir, filepath.Join(users, "dana"))
	if got := MacRustdeskConfigs("/var/root", console, users); len(got) != 2 {
		t.Fatalf("a link was followed: %v", got)
	}
}

func TestPlatformAndPollDelay(t *testing.T) {
	for _, pl := range []string{"", PlatformLinux, PlatformMacOS} {
		o := Options{Platform: pl}
		if err := o.checkPlatform(); (err != nil) != (pl != PlatformMacOS && isDarwin()) {
			t.Fatalf("%q: %v", pl, err)
		}
	}
	if (&Options{Platform: "windows"}).checkPlatform() == nil {
		t.Fatal("an unknown platform must be refused")
	}
	if d := PollDelay(bytes.NewReader([]byte{0, 0})); d != 50*time.Second {
		t.Fatal(d)
	}
	if d := PollDelay(bytes.NewReader([]byte{1})); d != time.Minute {
		t.Fatal(d)
	}
}

// 0.310 (§312 on macOS): asked, the macOS worker fetches its own signed
// target, never the Linux one, and swaps it in like the Linux worker.
func TestTheMacOSWorkerUpdatesFromItsOwnSignedTarget(t *testing.T) {
	p, o := macSetup(t)
	p.ask = true
	dir := filepath.Dir(o.Conf)
	exe := filepath.Join(dir, "rem0te-macos-worker")
	oldBin, newBin := []byte("\xcf\xfa\xed\xfe build A"), []byte("\xcf\xfa\xed\xfe build B, signed")
	os.WriteFile(exe, oldBin, 0o755)
	running := hexsumMac(oldBin)
	o.SelfSHA256 = func() (string, error) { return running, nil }
	var fetched []string
	o.Update = &Updater{Exe: exe, Fetch: func(apiBase, target, dst string) (string, *action.Pause, error) {
		fetched = append(fetched, target)
		if err := os.WriteFile(dst, newBin, 0o600); err != nil {
			return "", nil, err
		}
		return hexsumMac(newBin), nil, nil
	}}
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Restart || s.Update != "installed" || len(fetched) != 1 || fetched[0] != "macos/arm64/rem0te-macos-worker" {
		t.Fatalf("summary %+v, fetched %v", s, fetched)
	}
	if got, _ := os.ReadFile(exe); !bytes.Equal(got, newBin) {
		t.Fatal("the signed build was not installed")
	}
	if got, _ := os.ReadFile(exe + ".prev"); !bytes.Equal(got, oldBin) {
		t.Fatal("the previous build was not kept")
	}
	// The new build's first poll commits it.
	running = hexsumMac(newBin)
	p.ask = false
	if _, err := PollOnce(o); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(exe + ".prev"); !os.IsNotExist(err) {
		t.Fatal("committed: .prev must be gone")
	}
	if r := o.UpdateReport(); len(r) < 10 || r[:10] != "committed " {
		t.Fatalf("report %q", r)
	}
}

func hexsumMac(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
