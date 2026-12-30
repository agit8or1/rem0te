package agent_test

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
)

// 0.311 (§271, sec.local-admin-escrow-key-pinned): the escrow key list comes
// only from the signed update chain. Not published: nil (the plan's key is
// used as before). Published: parsed. Listed but unreadable: fail closed.
func TestActionTrustEscrowKeysBothStates(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pub)
	keys := `{"schema":"rem0te-approval-keys/1","keys":[{"kid":"` + hex.EncodeToString(sum[:])[:16] + `","ed25519":"` + base64.StdEncoding.EncodeToString(pub) + `"}]}`
	p.publish(map[string][]byte{action.KeysTarget: []byte(keys)}, nil)

	ts, err := agent.ActionTrustAll(o, f)
	if err != nil {
		t.Fatal(err)
	}
	if len(ts.Keys) != 1 || ts.EscrowKeys != nil {
		t.Fatalf("no list published must give nil, got %+v", ts.EscrowKeys)
	}

	xk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	raw := xk.PublicKey().Bytes()
	doc := `{"schema":"rem0te-laps-escrow-keys/1","keys":[{"kid":"` + action.EscrowKid(raw) + `","x25519":"` + base64.RawURLEncoding.EncodeToString(raw) + `"}]}`
	p.publish(map[string][]byte{action.EscrowKeysTarget: []byte(doc)}, nil)
	ts, err = agent.ActionTrustAll(o, f)
	if err != nil {
		t.Fatal(err)
	}
	if ts.EscrowKeys == nil || ts.EscrowKeys.Unreadable {
		t.Fatalf("a published list must be read, got %+v", ts.EscrowKeys)
	}

	p.publish(map[string][]byte{action.EscrowKeysTarget: []byte(`{"schema":"rem0te-laps-escrow-keys/1","keys":[]}`)}, nil)
	ts, err = agent.ActionTrustAll(o, f)
	if err != nil {
		t.Fatal(err)
	}
	if ts.EscrowKeys == nil || !ts.EscrowKeys.Unreadable {
		t.Fatalf("a listed list that does not parse must fail closed, got %+v", ts.EscrowKeys)
	}
}
