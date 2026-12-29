package linuxpkg

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

func sampleSim() Simulation {
	return Simulation{Ops: []SimOp{
		{Op: "upgrade", Name: "openssl", Arch: "amd64", From: ptr("3.0.14-1~deb12u2"), To: "3.0.15-1~deb12u1", Repo: "http://deb.debian.org/debian-security bookworm-security/main"},
		{Op: "install", Name: "linux-image-6.1.0-21-amd64", Arch: "amd64", To: "6.1.90-1", Repo: "http://deb.debian.org/debian-security bookworm-security/main"},
		{Op: "upgrade", Name: "custom", Arch: "amd64", From: ptr("1.0"), To: "1.1", Repo: "file:/srv/local ./"},
	}}
}

func TestManifestCanonicalAndHash(t *testing.T) {
	repos := []TxnRepo{{ID: "http://deb.debian.org/debian-security bookworm-security/main", Origin: "Debian-Security", Signed: true}}
	m, err := NewManifest(ManifestMeta{EndpointID: "ep-1", Identity: "sha256:abc", PM: PMApt, OS: OSInfo{ID: "debian", VersionID: "12"}, Arch: "x86_64", SimulatedAt: "2026-12-21T12:00:00Z"}, sampleSim(), repos)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := m.Canonical()
	s := string(c)
	if strings.Contains(s, "manifestSha256") || strings.ContainsAny(s, "\n ") && strings.Contains(s, ": ") {
		t.Fatalf("not canonical: %s", s)
	}
	if !strings.HasPrefix(s, `{"arch":"x86_64","downloadOnly":false,"endpointId":"ep-1","identity":"sha256:abc","kernel":true,"ops":[{"arch":"amd64","from":"1.0","name":"custom","op":"upgrade","to":"1.1"},{"arch":"amd64","from":null,"name":"linux-image-6.1.0-21-amd64"`) {
		t.Fatalf("keys or ops not sorted: %s", s)
	}
	if !strings.Contains(s, `"removals":[]`) || !strings.HasSuffix(s, `"schema":"rem0te-linux-txn/1","simulatedAt":"2026-12-21T12:00:00Z"}`) {
		t.Fatalf("shape: %s", s)
	}
	sum := sha256.Sum256(c)
	if m.ManifestSha256 != hex.EncodeToString(sum[:]) || m.Verify() != nil {
		t.Fatal("hash")
	}
	// A repository the list does not know is recorded unsigned, never assumed signed.
	for _, r := range m.Repos {
		if r.ID == "file:/srv/local ./" && (r.Signed || r.Origin != "") {
			t.Fatalf("unknown repository: %+v", r)
		}
	}
	// Tampering with anything breaks Verify.
	bad := m
	bad.Ops = append([]TxnOp(nil), m.Ops...)
	bad.Ops[0].To = "9.9"
	if bad.Verify() == nil {
		t.Fatal("a changed version verified")
	}
	bad = m
	bad.Removals = []string{"libc6"}
	var se *SimError
	if err := bad.Verify(); !errors.As(err, &se) || se.Code != ErrSimulationRemoves {
		t.Fatalf("removals: %v", err)
	}
	if _, err := NewManifest(ManifestMeta{}, Simulation{Removals: []string{"x"}}, nil); err == nil {
		t.Fatal("a manifest with removals was built")
	}
	// Order of input does not change the hash.
	rev := sampleSim()
	rev.Ops[0], rev.Ops[2] = rev.Ops[2], rev.Ops[0]
	m2, _ := NewManifest(ManifestMeta{EndpointID: "ep-1", Identity: "sha256:abc", PM: PMApt, OS: OSInfo{ID: "debian", VersionID: "12"}, Arch: "x86_64", SimulatedAt: "2026-12-21T12:00:00Z"}, rev, repos)
	if m2.ManifestSha256 != m.ManifestSha256 {
		t.Fatal("hash depends on input order")
	}
}

func TestSameTransactionDetectsEveryChange(t *testing.T) {
	repos := []TxnRepo{{ID: "http://deb.debian.org/debian-security bookworm-security/main", Origin: "Debian-Security", Signed: true}}
	meta := ManifestMeta{EndpointID: "ep-1", Identity: "id", PM: PMApt, OS: OSInfo{ID: "debian", VersionID: "12"}, Arch: "x86_64", SimulatedAt: "t1"}
	a, _ := NewManifest(meta, sampleSim(), repos)
	meta.SimulatedAt = "t2"
	b, _ := NewManifest(meta, sampleSim(), repos)
	if ok, d := SameTransaction(a, b); !ok {
		t.Fatalf("only the time differs: %v", d)
	}
	mut := []func(*Manifest){
		func(m *Manifest) { m.Ops[0].To = "1.2" },
		func(m *Manifest) { m.Ops = m.Ops[1:] },
		func(m *Manifest) { m.Ops = append(m.Ops, TxnOp{Op: "install", Name: "newdep", Arch: "amd64", To: "1"}) },
		func(m *Manifest) { m.Repos[0].Signed = !m.Repos[0].Signed },
		func(m *Manifest) { m.Repos = append(m.Repos, TxnRepo{ID: "evil", Signed: true}) },
		func(m *Manifest) { m.Removals = []string{"x"} },
		func(m *Manifest) { m.EndpointID = "ep-2" },
		func(m *Manifest) { m.Arch = "aarch64" },
		func(m *Manifest) { m.Kernel = false },
		func(m *Manifest) { m.DownloadOnly = true },
		func(m *Manifest) { m.OS.VersionID = "13" },
	}
	for i, f := range mut {
		c := b
		c.Ops = append([]TxnOp(nil), b.Ops...)
		c.Repos = append([]TxnRepo(nil), b.Repos...)
		f(&c)
		if ok, _ := SameTransaction(a, c); ok {
			t.Errorf("mutation %d not detected", i)
		}
	}
}
