package action

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

// linux.rustdesk.rotate@1 (0.309, §313): the worker draws the password,
// escrows it to the portal's key before anything changes, applies it with
// its one argv, and reports only the ciphertext and its commitment.

type fakeRustdesk struct {
	installed bool
	err       error
	got       [][]byte
}

func (f *fakeRustdesk) RustdeskInstalled() bool { return f.installed }
func (f *fakeRustdesk) SetRustdeskPassword(pw []byte) error {
	f.got = append(f.got, append([]byte(nil), pw...))
	return f.err
}

func escrowPair(t *testing.T) (priv []byte, params map[string]any) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	return k.Bytes(), map[string]any{"escrowKey": base64.RawURLEncoding.EncodeToString(pub), "escrowKid": EscrowKid(pub)}
}

func rustdeskPlan(params map[string]any) map[string]any {
	p := linuxPlan()
	p["action"] = map[string]any{"id": RustdeskRotateAction, "version": 1}
	p["params"] = params
	p["policy"] = map[string]any{"risk": "high", "approvalsRequired": 2, "customerSignoff": false}
	signed := now.Add(-time.Minute).Format(time.RFC3339Nano)
	p["approvers"] = []any{
		map[string]any{"userId": "user-approver1", "name": "Olivia", "role": "approver", "credentialSha256": selfSHA, "at": signed},
		map[string]any{"userId": "user-approver2", "name": "Priya", "role": "approver", "credentialSha256": selfSHA, "at": signed},
	}
	return p
}

func runRustdesk(t *testing.T, plan map[string]any, rd *fakeRustdesk) Result {
	t.Helper()
	f, _, opts := workerFixture(t)
	o := opts()
	if rd != nil {
		o.Rustdesk = rd
	}
	return runWith(t, f, o, f.envelope(plan, nil))
}

func TestRustdeskRotationEscrowsTheAppliedPasswordAndReportsNoPlaintext(t *testing.T) {
	priv, params := escrowPair(t)
	rd := &fakeRustdesk{installed: true}
	r := runRustdesk(t, rustdeskPlan(params), rd)
	expect(t, r, "succeeded", "")
	if len(rd.got) != 1 || len(rd.got[0]) != RustdeskPasswordLength {
		t.Fatalf("rustdesk was given %d passwords", len(rd.got))
	}
	if r.Rustdesk == nil || !r.Rustdesk.Set || r.Rustdesk.Escrow == nil {
		t.Fatalf("result %+v", r.Rustdesk)
	}
	pw, err := OpenEscrow(*r.Rustdesk.Escrow, priv, EscrowAAD(job, wEndpoint, RustdeskEscrowAccount, params["escrowKid"].(string)))
	if err != nil || string(pw) != string(rd.got[0]) {
		t.Fatalf("the escrow does not open to the applied password: %v", err)
	}
	// Bound to the job: another job's associated data does not open it.
	if _, err := OpenEscrow(*r.Rustdesk.Escrow, priv, EscrowAAD(strings.Repeat("f", 32), wEndpoint, RustdeskEscrowAccount, params["escrowKid"].(string))); err == nil {
		t.Fatal("the escrow opened for another job")
	}
	if strings.Contains(r.Detail, string(pw)) || strings.Contains(r.Observed["set"], string(pw)) {
		t.Fatal("the password reached the result")
	}
	if r.Signed == nil {
		t.Fatal("the result is not signed")
	}
}

func TestRustdeskRotationRefusesWhatItCannotDo(t *testing.T) {
	_, params := escrowPair(t)
	expect(t, runRustdesk(t, rustdeskPlan(params), nil), "failed", "no_rustdesk_host")
	expect(t, runRustdesk(t, rustdeskPlan(params), &fakeRustdesk{}), "not_executed", "rustdesk_missing")
	bad := map[string]any{"escrowKey": params["escrowKey"], "escrowKid": "0000000000000000"}
	expect(t, runRustdesk(t, rustdeskPlan(bad), &fakeRustdesk{installed: true}), "refused", "params_not_allowed")
	extra := map[string]any{"escrowKey": params["escrowKey"], "escrowKid": params["escrowKid"], "password": "x"}
	expect(t, runRustdesk(t, rustdeskPlan(extra), &fakeRustdesk{installed: true}), "refused", "params_not_allowed")
}

func TestRustdeskRotationFailureIsUncertainWithTheEscrow(t *testing.T) {
	_, params := escrowPair(t)
	rd := &fakeRustdesk{installed: true, err: errors.New("rustdesk --password exited 1")}
	r := runRustdesk(t, rustdeskPlan(params), rd)
	expect(t, r, "uncertain", "set_failed")
	if r.Rustdesk == nil || r.Rustdesk.Set || r.Rustdesk.Escrow == nil {
		t.Fatalf("result %+v", r.Rustdesk)
	}
}

func TestRustdeskRotationIsNotInTheWindowsCatalog(t *testing.T) {
	_, params := escrowPair(t)
	f := newFixture(t)
	p := rustdeskPlan(params)
	p["artifact"] = map[string]any{"target": "windows/rem0te-agent.exe", "sha256": selfSHA}
	expect(t, f.run(f.envelope(p, nil)), "refused", "unknown_action")
}
