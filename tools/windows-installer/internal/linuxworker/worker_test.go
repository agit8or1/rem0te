//go:build linux

package linuxworker

import (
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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
)

const (
	mgmt    = "rm-0123456789abcdef0123456789abcdef"
	secret  = "a-device-secret-of-forty-three-characters-x"
	selfSHA = "ab0000000000000000000000000000000000000000000000000000000000cdef"
	jobID   = "0123456789abcdef0123456789abcdef"
)

type health struct{ n int }

func (h *health) Health() action.LinuxHealth {
	h.n++
	return action.LinuxHealth{Kernel: "6.8.0", PM: "dpkg", PMLock: "free"}
}

type portal struct {
	mu       sync.Mutex
	t        *testing.T
	pub      ed25519.PublicKey
	priv     ed25519.PrivateKey
	endpoint string
	planEP   string
	polls    []map[string]any
	handed   bool
	// 0.305.1 (§210): the secret the portal holds and the digest its plan names (empty: the setup secret's).
	secret, planDigest string
}

func (p *portal) envelope() json.RawMessage {
	now := time.Now().UTC()
	signed := now.Add(-time.Minute).Format(time.RFC3339Nano)
	plan := map[string]any{
		"schema": action.PlanSchema, "jobId": jobID,
		"action":   map[string]any{"id": "linux.health.check", "version": 1},
		"artifact": map[string]any{"target": "linux/amd64/rem0te-linux-worker", "sha256": selfSHA},
		"params":   map[string]any{},
		"targets": []any{map[string]any{"endpointId": p.planEP, "businessId": "biz-aaaaaaa", "businessName": "Acme", "hostname": "pve-01",
			"deviceClass": "SERVER", "rustdeskId": "", "managementId": mgmt, "deviceSecretSha256": p.digest()}},
		"requestedBy": map[string]any{"userId": "user-requester", "name": "Dana", "via": "portal"},
		"origin":      map[string]any{"kind": "technician", "ticketRef": nil},
		"reason":      "health before patching",
		"policy":      map[string]any{"risk": "low", "approvalsRequired": 1, "customerSignoff": false},
		"window":      map[string]any{"notBefore": now.Add(-time.Hour).Format(time.RFC3339Nano), "notAfter": now.Add(time.Hour).Format(time.RFC3339Nano)},
		"createdAt":   now.Add(-2 * time.Hour).Format(time.RFC3339Nano),
		"approvers":   []any{map[string]any{"userId": "user-approver1", "name": "Olivia", "role": "approver", "credentialSha256": selfSHA, "at": signed}},
		"signedAt":    signed,
	}
	pb, _ := json.Marshal(plan)
	sig := ed25519.Sign(p.priv, append([]byte(action.SigningPrefix), pb...))
	b, _ := json.Marshal(map[string]any{"schema": action.EnvelopeSchema, "kid": p.kid(), "plan": base64.StdEncoding.EncodeToString(pb), "sig": base64.StdEncoding.EncodeToString(sig)})
	return b
}

func (p *portal) revocations() []byte {
	body, _ := json.Marshal(map[string]any{"schema": action.RevocationSchema, "seq": 0, "asOf": time.Now().UTC().Format(time.RFC3339Nano), "scripts": []string{}, "software": []string{}})
	sig := ed25519.Sign(p.priv, append([]byte(action.RevocationPrefix), body...))
	env, _ := json.Marshal(map[string]any{"schema": action.RevocationEnvelopeSchema, "kid": p.kid(), "statement": base64.StdEncoding.EncodeToString(body), "sig": base64.StdEncoding.EncodeToString(sig)})
	return env
}

func (p *portal) digest() string {
	if p.planDigest != "" {
		return p.planDigest
	}
	return action.SecretSHA256(secret)
}

func (p *portal) kid() string {
	s := sha256.Sum256(p.pub)
	return hex.EncodeToString(s[:])[:16]
}

func (p *portal) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if r.URL.Path != "/api/v1"+PollPath || r.Method != http.MethodPost {
		w.WriteHeader(404)
		return
	}
	raw, _ := io.ReadAll(r.Body)
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		w.WriteHeader(400)
		return
	}
	p.polls = append(p.polls, body)
	want := secret
	if p.secret != "" {
		want = p.secret
	}
	if body["managementId"] != mgmt || body["agentSecret"] != want {
		w.WriteHeader(401)
		return
	}
	acks := []string{}
	for _, res := range body["actionResults"].([]any) {
		acks = append(acks, res.(map[string]any)["jobId"].(string))
	}
	actions := []any{}
	if !p.handed {
		actions = append(actions, map[string]any{"jobId": jobID, "envelope": p.envelope()})
		p.handed = true
	}
	json.NewEncoder(w).Encode(map[string]any{"success": true, "data": map[string]any{"endpointId": p.endpoint, "actions": actions, "actionAcks": acks}})
}

func setup(t *testing.T) (*portal, Options, *health) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p := &portal{t: t, pub: pub, priv: priv, endpoint: "ep-linux01", planEP: "ep-linux01"}
	srv := httptest.NewServer(p)
	t.Cleanup(srv.Close)
	dir := t.TempDir()
	conf := filepath.Join(dir, "rem0te-agent.conf")
	os.WriteFile(conf, []byte("API_BASE="+strings.Replace(srv.URL, "http://127.0.0.1", "http://127.0.0.1", 1)+"/api/v1\nMANAGEMENT_ID="+mgmt+"\n"), 0o644)
	sec := filepath.Join(dir, "rem0te-agent.secret")
	os.WriteFile(sec, []byte(secret), 0o600)
	h := &health{}
	o := Options{Conf: conf, SecretFile: sec, RotDir: filepath.Join(dir, "rot"), StateDir: filepath.Join(dir, "state"),
		Arch: "amd64", Version: "test", Probe: h, Now: time.Now,
		SelfSHA256: func() (string, error) { return selfSHA, nil },
		Trust: func(string) ([]action.Key, *action.Pause, error) {
			return []action.Key{{Kid: p.kid(), Ed25519: base64.StdEncoding.EncodeToString(pub)}}, nil, nil
		},
		// A fresh, empty signed revocation statement, as the signer relays one.
		Revocations: func(string) []byte { return p.revocations() },
	}
	return p, o, h
}

func TestHeadlessRoundTripReportsTheResultOnTheSamePoll(t *testing.T) {
	p, o, h := setup(t)
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if h.n != 1 || len(s.Ran) != 1 || s.Ran[0].Outcome != "succeeded" || s.EndpointID != "ep-linux01" {
		t.Fatalf("summary %+v health reads %d", s, h.n)
	}
	// Two polls: the first took the plan, the second reported its result and it was acknowledged.
	if len(p.polls) != 2 || s.Reported != 1 || s.Acked != 1 {
		t.Fatalf("polls %d reported %d acked %d", len(p.polls), s.Reported, s.Acked)
	}
	first := p.polls[0]
	if _, has := first["rustdeskId"]; has || first["arch"] != "amd64" || first["workerSha256"] != selfSHA {
		t.Fatalf("first poll %v", first)
	}
	acts := first["actions"].([]any)
	// 0.275: and the six Proxmox VE actions after them; 0.276 the snapshot (§282); 0.309.0 the RustDesk rotation (§313); 0.309.1 the script run;
	// 0.315 installing and removing a package (§324).
	// 0.315.1 reinstalling RustDesk (§325).
	if len(acts) != 19 || acts[16] != "linux.software.install@1" || acts[17] != "linux.software.uninstall@1" || acts[18] != "linux.rustdesk.reinstall@1" || acts[13] != "linux.pve.snapshot@1" || acts[14] != "linux.rustdesk.rotate@1" || acts[15] != "linux.script.run@1" || acts[0] != "linux.health.check@1" || acts[4] != "linux.packages.install@1" || acts[5] != "linux.services.restart@1" || acts[6] != "linux.reboot@1" || acts[7] != "linux.pve.discover@1" || acts[12] != "linux.pve.ct.restart@1" {
		t.Fatalf("reported actions %v", acts)
	}
	if ents, _ := os.ReadDir(filepath.Join(o.StateDir, "actions", "results")); len(ents) != 0 {
		t.Fatal("an acknowledged result stays on disk")
	}
	// Pinned.
	if pinnedEndpoint(o.StateDir) != "ep-linux01" {
		t.Fatal("endpoint not pinned")
	}
}

func TestAPlanForAnotherEndpointIsRefusedEvenWithThisIdentity(t *testing.T) {
	p, o, h := setup(t)
	p.planEP = "ep-linux02"
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if h.n != 0 || len(s.Ran) != 1 || s.Ran[0].Outcome != "refused" || s.Ran[0].Reason != "wrong_target" {
		t.Fatalf("summary %+v", s)
	}
}

func TestTheEndpointPinIsNeverMovedByTheAnswer(t *testing.T) {
	p, o, h := setup(t)
	if err := pinEndpoint(mustMkdir(t, o.StateDir), "ep-other01"); err != nil {
		t.Fatal(err)
	}
	_, err := PollOnce(o)
	if err == nil || !strings.Contains(err.Error(), "pinned to ep-other01") || h.n != 0 || pinnedEndpoint(o.StateDir) != "ep-other01" {
		t.Fatalf("err %v reads %d pin %s", err, h.n, pinnedEndpoint(o.StateDir))
	}
	_ = p
}

func mustMkdir(t *testing.T, d string) string {
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func TestItRefusesAReadableSecretABadServerAndAFakeManagementID(t *testing.T) {
	_, o, _ := setup(t)
	os.Chmod(o.SecretFile, 0o644)
	if _, err := ReadIdentity(o); err == nil {
		t.Fatal("a world-readable secret was used")
	}
	os.Chmod(o.SecretFile, 0o600)
	os.WriteFile(o.Conf, []byte("API_BASE=http://portal.example.com/api/v1\nMANAGEMENT_ID="+mgmt+"\n"), 0o644)
	if _, err := ReadIdentity(o); err == nil {
		t.Fatal("plain http to another host was used")
	}
	os.WriteFile(o.Conf, []byte("API_BASE=https://portal.example.com/api/v1\nMANAGEMENT_ID=123456789\n"), 0o644)
	if _, err := ReadIdentity(o); err == nil {
		t.Fatal("a RustDesk-looking management ID was used")
	}
	// No management ID and no RustDesk: no name, nothing sent.
	os.WriteFile(o.Conf, []byte("API_BASE=https://portal.example.com/api/v1\n"), 0o644)
	if _, err := ReadIdentity(o); err == nil {
		t.Fatal("a computer with no name was used")
	}
	// A RustDesk computer: its ID from the config, as the sh agent reads it.
	rd := filepath.Join(filepath.Dir(o.Conf), "RustDesk.toml")
	os.WriteFile(rd, []byte("id = '123456789'\n"), 0o600)
	o.RustdeskConfigs = []string{rd}
	id, err := ReadIdentity(o)
	if err != nil || id.RustdeskID != "123456789" || id.ManagementID != "" {
		t.Fatalf("%+v %v", id, err)
	}
}

func TestARotatedSecretIsUsedOnlyFromAPrivateDirectory(t *testing.T) {
	_, o, _ := setup(t)
	os.MkdirAll(o.RotDir, 0o755)
	os.WriteFile(filepath.Join(o.RotDir, "secret.current"), []byte("rotated-secret-of-forty-three-characters-xy"), 0o600)
	id, _ := ReadIdentity(o)
	if id.Secret != secret {
		t.Fatal("a rotated secret in a directory others can write was used")
	}
	os.Chmod(o.RotDir, 0o700)
	id, _ = ReadIdentity(o)
	if id.Secret != "rotated-secret-of-forty-three-characters-xy" {
		t.Fatal("the rotated secret was not used")
	}
}

// 0.288 (ClientSt0r feature 18): results that waited for the portal go back
// oldest first, in the order their jobs finished, not by job id.
func TestPendingResultsGoBackInTheOrderTheJobsFinished(t *testing.T) {
	dir := t.TempDir()
	ids := []string{"ffff0000000000000000000000000000", "0000ffff000000000000000000000000", "8888000000000000000000000000ffff"}
	base := time.Now().Add(-time.Hour)
	for i, id := range ids {
		p := filepath.Join(dir, id+".json")
		if err := os.WriteFile(p, []byte(`{"jobId":"`+id+`","outcome":"succeeded"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, base.Add(time.Duration(i)*time.Minute), base.Add(time.Duration(i)*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "not-a-job.json"), []byte(`{}`), 0o600)
	got, err := pendingResults(dir)
	if err != nil || len(got) != 3 {
		t.Fatalf("%d results: %v", len(got), err)
	}
	for i, raw := range got {
		var r struct{ JobID string }
		json.Unmarshal(raw, &r)
		if r.JobID != ids[i] {
			t.Fatalf("result %d is %s, want %s (finish order)", i, r.JobID, ids[i])
		}
	}
}

// 0.305.1 (§210, linux.worker-identity-across-rotation): a plan approved before
// a device-secret rotation the sh agent carried (enrolment.sha256 in its
// private directory) still names this computer; one that was not carried, a
// malformed or foreign record, and another computer's digest are refused.
func carried(t *testing.T, o Options, rotated, record string, mode os.FileMode) {
	t.Helper()
	mustMkdir(t, o.RotDir)
	os.Chmod(o.RotDir, 0o700)
	os.WriteFile(filepath.Join(o.RotDir, "secret.current"), []byte(rotated), 0o600)
	if record != "" {
		os.WriteFile(filepath.Join(o.RotDir, "enrolment.sha256"), []byte(record), mode)
		os.Chmod(filepath.Join(o.RotDir, "enrolment.sha256"), mode)
	}
}

const rotated = "rotated-secret-of-forty-three-characters-xy"

func TestAPlanApprovedBeforeACarriedRotationStillRuns(t *testing.T) {
	p, o, h := setup(t)
	p.secret = rotated
	carried(t, o, rotated, action.SecretSHA256(secret)+"\n", 0o600)
	id, err := ReadIdentity(o)
	if err != nil || id.Secret != rotated || id.Digest() != action.SecretSHA256(secret) {
		t.Fatalf("identity %+v %v", id, err)
	}
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if h.n != 1 || len(s.Ran) != 1 || s.Ran[0].Outcome != "succeeded" {
		t.Fatalf("summary %+v", s)
	}
	if p.polls[0]["agentEnrolmentIdentity"] != float64(action.EnrolmentIdentityProtocol) {
		t.Fatalf("the poll did not report the enrolment identity: %v", p.polls[0]["agentEnrolmentIdentity"])
	}
}

func TestAnUncarriedRotationRefusesAPlanForTheOldSecret(t *testing.T) {
	p, o, h := setup(t)
	p.secret = rotated
	carried(t, o, rotated, "", 0)
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if h.n != 0 || len(s.Ran) != 1 || s.Ran[0].Reason != "wrong_target" {
		t.Fatalf("summary %+v", s)
	}
}

func TestACarriedRecordForAnotherComputerIsRefused(t *testing.T) {
	p, o, h := setup(t)
	p.secret = rotated
	carried(t, o, rotated, action.SecretSHA256("another-computers-secret-of-43-characters-x"), 0o600)
	s, err := PollOnce(o)
	if err != nil {
		t.Fatal(err)
	}
	if h.n != 0 || len(s.Ran) != 1 || s.Ran[0].Reason != "wrong_target" {
		t.Fatalf("summary %+v", s)
	}
}

func TestAMalformedOrForeignRecordIsAnErrorNeverAFallback(t *testing.T) {
	_, o, _ := setup(t)
	carried(t, o, rotated, "not-a-digest", 0o600)
	if _, err := ReadIdentity(o); err == nil {
		t.Fatal("a malformed enrolment record fell back to the secret's digest")
	}
	carried(t, o, rotated, action.SecretSHA256(secret), 0o644)
	if _, err := ReadIdentity(o); err == nil {
		t.Fatal("an enrolment record others can read was used")
	}
	// In a directory others can write it is not the sh agent's: not read at all, as secret.current is not.
	os.Chmod(o.RotDir, 0o755)
	id, err := ReadIdentity(o)
	if err != nil || id.Enrolment != "" || id.Secret != secret {
		t.Fatalf("%+v %v", id, err)
	}
}
