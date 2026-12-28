package action

import (
	"fmt"
	"strings"
	"testing"
)

// 0.311 (§271, sec.local-admin-escrow-key-pinned): the escrow public key
// list published in the signed update chain. Both states: with no list the
// plan's key is used as before; with one, only a listed key, and a listed
// file that cannot be read refuses every rotation.

func escrowListDoc(entries ...[2]string) []byte {
	parts := []string{}
	for _, e := range entries {
		parts = append(parts, fmt.Sprintf(`{"kid":%q,"x25519":%q}`, e[0], e[1]))
	}
	return []byte(`{"schema":"rem0te-laps-escrow-keys/1","keys":[` + strings.Join(parts, ",") + `]}`)
}

func (f *fixture) runLocalAdminWith(id string, plan map[string]any, h *fakeLocalAdmin, l *EscrowKeyList) Result {
	f.t.Helper()
	plan["jobId"] = id
	o := f.opts()
	o.LocalAdmin = h
	o.EscrowKeys = l
	r, err := Run(id, f.envelope(plan, nil), o)
	if err != nil {
		f.t.Fatalf("run: %v", err)
	}
	return r
}

func TestEscrowKeyListAbsentKeepsThePlansKey(t *testing.T) {
	f := newFixture(t)
	_, pub, kid := escrowKeys(t)
	h := newLocalAdmin()
	r := f.runLocalAdminWith(laJob(60), highPlan(LocalAdminAction, laParams(pub, kid)), h, nil)
	expect(t, r, "succeeded", "")
}

func TestEscrowKeyListPublishedPinsTheKey(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	_, other, otherKid := escrowKeys(t)
	listed, err := ParseEscrowKeys(escrowListDoc([2]string{otherKid, other}, [2]string{kid, pub}))
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	h := newLocalAdmin()
	expect(t, f.runLocalAdminWith(laJob(61), highPlan(LocalAdminAction, laParams(pub, kid)), h, listed), "succeeded", "")

	onlyOther, err := ParseEscrowKeys(escrowListDoc([2]string{otherKid, other}))
	if err != nil {
		t.Fatal(err)
	}
	f = newFixture(t)
	h = newLocalAdmin()
	r := f.runLocalAdminWith(laJob(62), highPlan(LocalAdminAction, laParams(pub, kid)), h, onlyOther)
	expect(t, r, "refused", "escrow_key_not_published")
	if len(h.calls) != 0 {
		t.Fatalf("an unlisted key must be refused before anything is read: %v", h.calls)
	}

	f = newFixture(t)
	h = newLocalAdmin()
	r = f.runLocalAdminWith(laJob(63), highPlan(LocalAdminAction, laParams(pub, kid)), h, UnreadableEscrowKeys())
	expect(t, r, "refused", "escrow_keys_unreadable")
	if h.changed() || len(h.calls) != 0 {
		t.Fatalf("an unreadable list must refuse before anything is read: %v", h.calls)
	}
}

func TestEscrowKeyListRefusedAtTheExecutionStepToo(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	_, other, otherKid := escrowKeys(t)
	l, _ := ParseEscrowKeys(escrowListDoc([2]string{otherKid, other}))
	lp, err := ParseLocalAdminParams(laParams(pub, kid))
	if err != nil {
		t.Fatal(err)
	}
	if r := escrowKeyRefusal(l, lp); r == nil || r.Reason != "escrow_key_not_published" {
		t.Fatalf("got %+v", r)
	}
	if r := escrowKeyRefusal(nil, lp); r != nil {
		t.Fatalf("no list must allow: %+v", r)
	}
}

func TestParseEscrowKeysIsStrict(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	_, other, _ := escrowKeys(t)
	nine := [][2]string{}
	for i := 0; i < 9; i++ {
		_, p, k := escrowKeys(t)
		nine = append(nine, [2]string{k, p})
	}
	for name, raw := range map[string][]byte{
		"schema":      []byte(`{"schema":"rem0te-approval-keys/1","keys":[{"kid":"` + kid + `","x25519":"` + pub + `"}]}`),
		"empty":       escrowListDoc(),
		"nine":        escrowListDoc(nine...),
		"wrong kid":   escrowListDoc([2]string{kid, other}),
		"short key":   escrowListDoc([2]string{kid, pub[:40]}),
		"duplicate":   escrowListDoc([2]string{kid, pub}, [2]string{kid, pub}),
		"extra field": []byte(`{"schema":"rem0te-laps-escrow-keys/1","keys":[{"kid":"` + kid + `","x25519":"` + pub + `","private":"x"}]}`),
		"not json":    []byte(`nope`),
	} {
		if _, err := ParseEscrowKeys(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ParseEscrowKeys(escrowListDoc([2]string{kid, pub})); err != nil {
		t.Fatal(err)
	}
}
