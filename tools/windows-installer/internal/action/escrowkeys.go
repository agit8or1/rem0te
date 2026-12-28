package action

// The escrow public key list (0.311, §271, sec.local-admin-escrow-key-pinned;
// the owner's decision of 2026-12-28).
//
// A local administrator rotation encrypts the new password to the escrow
// public key named in its signed plan. Approvers see that key's id, but a
// portal that got two approvers to sign a plan naming a key of its own would
// receive a ciphertext it can open. So the release owner may publish the
// portal's escrow public keys in the signed update chain, as
// laps/escrow-keys.json, beside approval/keys.json; the agent learns them
// only from there, never from the portal.
//
// With fallback: until a list is published (the target is not in the signed
// targets) the agent trusts the key the plan names, as before 0.311. Once the
// verified chain lists the target, a plan naming a key that is not on the
// list (the whole key, not only its id) is refused, and a listed target that
// cannot be fetched or parsed refuses every rotation: fail closed, like the
// signed pause.

import (
	"bytes"
	"crypto/ecdh"
	"encoding/base64"
	"errors"
	"fmt"
)

const (
	// EscrowKeysTarget is the signed target the release owner publishes.
	EscrowKeysTarget = "laps/escrow-keys.json"
	// EscrowKeysSchema is its document schema.
	EscrowKeysSchema = "rem0te-laps-escrow-keys/1"
	// MaxEscrowKeys bounds the list: a current key and the ones retiring.
	MaxEscrowKeys = 8
)

// EscrowKeyList is the published list as the agent verified it.
type EscrowKeyList struct {
	keys map[string][]byte // kid -> raw X25519 public key
	// Unreadable: the signed targets list the file but it could not be
	// fetched or parsed. Every rotation is refused.
	Unreadable bool
}

// UnreadableEscrowKeys is the list a listed-but-unreadable target yields.
func UnreadableEscrowKeys() *EscrowKeyList { return &EscrowKeyList{Unreadable: true} }

type escrowKeysDoc struct {
	Schema string `json:"schema"`
	Keys   []struct {
		Kid    string `json:"kid"`
		X25519 string `json:"x25519"`
	} `json:"keys"`
}

// ParseEscrowKeys reads laps/escrow-keys.json (already verified by the trust
// client): 1 to 8 X25519 public keys, each with its own key id.
func ParseEscrowKeys(raw []byte) (*EscrowKeyList, error) {
	var d escrowKeysDoc
	if err := strictJSON(raw, &d); err != nil || d.Schema != EscrowKeysSchema {
		return nil, errors.New("laps/escrow-keys.json is not a rem0te escrow key list")
	}
	if len(d.Keys) == 0 || len(d.Keys) > MaxEscrowKeys {
		return nil, fmt.Errorf("laps/escrow-keys.json must list 1 to %d keys", MaxEscrowKeys)
	}
	out := &EscrowKeyList{keys: map[string][]byte{}}
	for _, k := range d.Keys {
		if !escrowKeyRE.MatchString(k.X25519) {
			return nil, fmt.Errorf("escrow key %q is not a 32-byte key", k.Kid)
		}
		pub, err := base64.RawURLEncoding.DecodeString(k.X25519)
		if err != nil || len(pub) != 32 {
			return nil, fmt.Errorf("escrow key %q is not a 32-byte key", k.Kid)
		}
		if _, err := ecdh.X25519().NewPublicKey(pub); err != nil {
			return nil, fmt.Errorf("escrow key %q is not an X25519 public key", k.Kid)
		}
		if k.Kid != EscrowKid(pub) {
			return nil, fmt.Errorf("escrow key id %q does not match its key", k.Kid)
		}
		if _, dup := out.keys[k.Kid]; dup {
			return nil, fmt.Errorf("escrow key %q is listed twice", k.Kid)
		}
		out.keys[k.Kid] = pub
	}
	return out, nil
}

// escrowKeyRefusal is nil when the plan's escrow key may be used: no list is
// published (nil), or the published list carries exactly that key.
func escrowKeyRefusal(l *EscrowKeyList, lp LocalAdminParams) *Result {
	if l == nil {
		return nil
	}
	if l.Unreadable {
		return refuse("escrow_keys_unreadable", "the signed escrow key list is published but could not be read; nothing was changed")
	}
	if pub, ok := l.keys[lp.EscrowKid]; !ok || !bytes.Equal(pub, lp.EscrowKey) {
		return refuse("escrow_key_not_published", "the plan's escrow key is not in the escrow key list published in the signed update chain; nothing was changed")
	}
	return nil
}
