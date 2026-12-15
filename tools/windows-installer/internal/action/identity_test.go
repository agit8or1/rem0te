package action

import (
	"encoding/json"
	"strings"
	"testing"
)

func stateJSON(t *testing.T, m map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestIdentityFromState(t *testing.T) {
	s0, s1 := "initial-secret-0123456789abcdefghijklmnop", "rotated-secret-0123456789abcdefghijklmnop"
	// Never rotated, or rotated by an agent that does not carry it: the secret's digest, as before 0.215.
	if id, err := IdentityFromState(stateJSON(t, map[string]any{"agentSecret": s0, "host": "h"})); err != nil || id != SecretSHA256(s0) {
		t.Fatalf("plain: %q %v", id, err)
	}
	// With a byte-order mark, as PowerShell's Set-Content -Encoding UTF8 writes it.
	if id, err := IdentityFromState(append([]byte("\xef\xbb\xbf"), stateJSON(t, map[string]any{"agentSecret": s0})...)); err != nil || id != SecretSHA256(s0) {
		t.Fatalf("bom: %q %v", id, err)
	}
	// Rotated with the identity carried: the digest it held before, not the new secret's.
	if id, err := IdentityFromState(stateJSON(t, map[string]any{"agentSecret": s1, "enrolmentSecretSha256": SecretSHA256(s0)})); err != nil || id != SecretSHA256(s0) {
		t.Fatalf("carried: %q %v", id, err)
	}
	// A malformed identity is refused, never replaced by the secret's digest.
	for _, bad := range []any{"", "ABC", strings.ToUpper(SecretSHA256(s0)), SecretSHA256(s0) + "00", 7} {
		if id, err := IdentityFromState(stateJSON(t, map[string]any{"agentSecret": s1, "enrolmentSecretSha256": bad})); err == nil {
			t.Fatalf("malformed %v accepted as %q", bad, id)
		}
	}
	for _, raw := range [][]byte{nil, []byte("{}"), []byte(`{"agentSecret":""}`), []byte("not json")} {
		if _, err := IdentityFromState(raw); err == nil {
			t.Fatalf("no secret accepted: %q", raw)
		}
	}
}

// The plan's verdict across a rotation and a re-enrolment, through the
// agent's real Run: the identity is read from heartbeat.dat's bytes, as
// action_windows.go reads it, and compared with the signed plan's target.
func TestEnrolmentIdentityAcrossRotation(t *testing.T) {
	s0, s1, s2 := "device-secret", "rotated-secret-0123456789abcdefghijklmnop", "reenrolled-secret-0123456789abcdefghijklm"
	approved := SecretSHA256(s0) // what basePlan's target names: every plan and approval before the rotation
	run := func(state map[string]any, target string) Result {
		f := newFixture(t)
		id, err := IdentityFromState(stateJSON(t, state))
		f.p.sec = id
		if err != nil {
			f.p.sec = ""
		}
		plan := basePlan()
		plan["targets"].([]any)[0].(map[string]any)["deviceSecretSha256"] = target
		return f.run(f.envelope(plan, nil))
	}
	expect(t, run(map[string]any{"agentSecret": s0}, approved), "succeeded", "")
	// Rotated, identity carried: the plan approved before still names this computer, and runs.
	expect(t, run(map[string]any{"agentSecret": s1, "enrolmentSecretSha256": approved}, approved), "succeeded", "")
	// ... and a plan naming the new secret's digest does not: one identity, never either.
	expect(t, run(map[string]any{"agentSecret": s1, "enrolmentSecretSha256": approved}, SecretSHA256(s1)), "refused", "wrong_target")
	// Rotated by an agent that does not carry it (0.201's behaviour, unchanged): the new secret's digest only.
	expect(t, run(map[string]any{"agentSecret": s1}, approved), "refused", "wrong_target")
	expect(t, run(map[string]any{"agentSecret": s1}, SecretSHA256(s1)), "succeeded", "")
	// Re-enrolled: the installer wrote a new secret and dropped the identity.
	expect(t, run(map[string]any{"agentSecret": s2}, approved), "refused", "wrong_target")
	// Another computer, carrying its own identity, is never this one.
	expect(t, run(map[string]any{"agentSecret": s2, "enrolmentSecretSha256": SecretSHA256("another-computer-secret-0123456789abcdef")}, approved), "refused", "wrong_target")
	// A damaged identity names nothing.
	expect(t, run(map[string]any{"agentSecret": s1, "enrolmentSecretSha256": "nope"}, approved), "refused", "no_identity")
}
