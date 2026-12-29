package action

// Publisher verification for curated applications (0.255, §257).

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/winget/stub"
)

// The decision, over the fixture the portal's copy (curated.ts
// publisherMatches) runs too.
func TestPublisherDecisionCases(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("testdata", "publisher-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []struct {
			Name, Status, Signer string
			Expected             []string
			Error                bool
			OK                   bool
			Reason               string
		}
	}
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) < 15 {
		t.Fatalf("fixture: %v (%d cases)", err, len(f.Cases))
	}
	for _, c := range f.Cases {
		var e error
		if c.Error {
			e = errors.New("WinVerifyTrust could not be called")
		}
		ok, reason, detail := PublisherDecision(Signature{Status: c.Status, Signer: c.Signer}, e, c.Expected)
		if ok != c.OK || reason != c.Reason {
			t.Errorf("%s: got ok=%v reason=%q, want ok=%v reason=%q", c.Name, ok, reason, c.OK, c.Reason)
		}
		if !ok && !strings.Contains(detail, "nothing was installed") {
			t.Errorf("%s: a refusal must say nothing was installed: %q", c.Name, detail)
		}
	}
}

// The compiled-in table is exactly the catalog's: every package, every signer.
func TestCuratedPublishersMatchCatalog(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "apps", "api", "src", "software", "curated-apps.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cat struct {
		CatalogVersion string `json:"catalogVersion"`
		Entries        []struct {
			WingetID     string `json:"wingetId"`
			Authenticode struct {
				Signers []string `json:"signers"`
			} `json:"authenticode"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(b, &cat); err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{}
	for _, e := range cat.Entries {
		want[strings.ToLower(e.WingetID)] = e.Authenticode.Signers
	}
	if !reflect.DeepEqual(want, curatedPublishers) || cat.CatalogVersion != CuratedCatalogVersion {
		t.Fatalf("curated_publishers.go differs from curated-apps.json: run node scripts/gen-curated-publishers.mjs")
	}
	if len(want) == 0 {
		t.Fatal("the catalog names no package")
	}
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if p, ok := ExpectedPublishers(strings.ToUpper(k)); !ok || len(p) == 0 {
			t.Fatalf("ExpectedPublishers(%q) must find it case-insensitively", k)
		}
	}
	// 7-Zip's installer is not Authenticode signed, so it is not curated
	// and installs as before (hash-pinned only).
	if _, ok := ExpectedPublishers("7zip.7zip"); ok {
		t.Fatal("7zip.7zip must not be curated")
	}
}

// ── Installing a curated package ───────────────────────────────────────────

const ffBytes = "MZ Firefox 130.0 x64 installer stand-in"

type sigAdapter struct{ v stub.Signatures }

func (a sigAdapter) Verify(p string) (Signature, error) {
	s, err := a.v.Verify(p)
	return Signature{Status: s.Status, Signer: s.Signer}, err
}

func ffParams() map[string]any {
	return swParams(map[string]any{"packageId": "Mozilla.Firefox", "version": "130.0", "installerSha256": sha(ffBytes),
		"detection": map[string]any{"kind": "display_name", "name": "Mozilla Firefox", "match": "prefix", "compare": "gte", "version": "130.0"}})
}

func newFF(t *testing.T, sig *stub.Signature) *swFixture {
	return newSW(t, &stub.State{Version: "v1.9.25200", Packages: map[string]*stub.Package{
		"Mozilla.Firefox@130.0": {Installer: ffBytes, DisplayName: "Mozilla Firefox (x64 en-US)", DisplayVersion: "130.0", UninstallKey: "Mozilla Firefox", Signature: sig},
	}})
}

func (s *swFixture) runSigned(env []byte, withVerifier bool) Result {
	o := s.opts()
	self, _ := os.Executable()
	o.Winget = stub.New(self, s.state)
	o.Software = probeAdapter{stub.Probe{State: s.state}}
	if withVerifier {
		o.Signatures = sigAdapter{stub.Signatures{State: s.state}}
	}
	r, err := Run(job, env, o)
	if err != nil {
		s.t.Fatalf("run: %v", err)
	}
	return r
}

// Nothing past the download: no settings change, no install.
func ranNothing(t *testing.T, s *swFixture) {
	t.Helper()
	for _, c := range s.calls() {
		if c == "install" || c == "settings" {
			t.Fatalf("winget was asked to %s after a refusal: %v", c, s.calls())
		}
	}
	if st, _ := stub.Load(s.state); len(st.Installed) != 0 {
		t.Fatalf("something was installed: %+v", st.Installed)
	}
}

func TestCuratedInstallWithExpectedPublisherSucceeds(t *testing.T) {
	s := newFF(t, &stub.Signature{Status: "valid", Signer: "Mozilla Corporation"})
	r := s.runSigned(s.envelope(swPlan(install, ffParams()), nil), true)
	expect(t, r, "succeeded", "")
	if r.Observed["publisherVerified"] != "true" || r.Observed["signer"] != "Mozilla Corporation" || r.Observed["signature"] != "valid" || r.Observed["publisherExpected"] != "Mozilla Corporation" {
		t.Fatalf("observed %+v", r.Observed)
	}
	if got := s.calls(); !reflect.DeepEqual(got, []string{"--version", "--version", "download", "settings", "settings", "install", "settings"}) {
		t.Fatalf("calls %v", got)
	}
}

func TestCuratedInstallRefusesAnotherPublisher(t *testing.T) {
	s := newFF(t, &stub.Signature{Status: "valid", Signer: "Evil Corp"})
	r := s.runSigned(s.envelope(swPlan(install, ffParams()), nil), true)
	expect(t, r, "refused", "publisher_mismatch")
	if r.Observed["signer"] != "Evil Corp" || r.Observed["publisherVerified"] != "" || !strings.Contains(r.Detail, `"Evil Corp"`) {
		t.Fatalf("observed %+v detail %q", r.Observed, r.Detail)
	}
	ranNothing(t, s)
}

func TestCuratedInstallRefusesUnsignedInvalidAndUnverifiable(t *testing.T) {
	for _, c := range []struct {
		sig    *stub.Signature
		reason string
	}{
		{nil, "publisher_unsigned"},
		{&stub.Signature{Status: "invalid", Signer: "Mozilla Corporation"}, "signature_invalid"},
		{&stub.Signature{Status: "untrusted", Signer: "Mozilla Corporation"}, "signature_invalid"},
		{&stub.Signature{Error: "CryptQueryObject failed"}, "signature_unverifiable"},
	} {
		s := newFF(t, c.sig)
		r := s.runSigned(s.envelope(swPlan(install, ffParams()), nil), true)
		expect(t, r, "refused", c.reason)
		ranNothing(t, s)
	}
}

// An agent with no Authenticode check refuses a curated package, rather
// than install it unchecked.
func TestCuratedInstallWithoutVerifierRefuses(t *testing.T) {
	s := newFF(t, &stub.Signature{Status: "valid", Signer: "Mozilla Corporation"})
	r := s.runSigned(s.envelope(swPlan(install, ffParams()), nil), false)
	expect(t, r, "refused", "signature_unverifiable")
	ranNothing(t, s)
}

// The hash is checked first: a wrong installer is hash_mismatch whatever
// its signature says.
func TestCuratedInstallHashFirst(t *testing.T) {
	s := newFF(t, &stub.Signature{Status: "valid", Signer: "Mozilla Corporation"})
	r := s.runSigned(s.envelope(swPlan(install, swParams(map[string]any{"packageId": "Mozilla.Firefox", "version": "130.0", "installerSha256": sha("something else"),
		"detection": map[string]any{"kind": "display_name", "name": "Mozilla Firefox", "match": "prefix", "compare": "gte", "version": "130.0"}})), nil), true)
	expect(t, r, "refused", "hash_mismatch")
	if r.Observed["signature"] != "" {
		t.Fatalf("the signature was checked before the hash: %+v", r.Observed)
	}
	ranNothing(t, s)
}

// A package the catalog does not name is unchanged: hash-pinned, no
// signature asked for, even with no verifier at all.
func TestUncuratedInstallUnchanged(t *testing.T) {
	s := newSW(t, &stub.State{Version: "v1.9.25200"})
	r := s.runSigned(s.envelope(swPlan(install, swParams(nil)), nil), false)
	expect(t, r, "succeeded", "")
	if _, ok := r.Observed["publisherExpected"]; ok {
		t.Fatalf("an uncurated package was checked: %+v", r.Observed)
	}
}

// Uninstalling never asks for a signature.
func TestCuratedUninstallNeedsNoSignature(t *testing.T) {
	s := newSW(t, &stub.State{Version: "v1.9.25200", Installed: []stub.Entry{{Key: "Mozilla Firefox", DisplayName: "Mozilla Firefox (x64 en-US)", DisplayVersion: "130.0", PackageID: "Mozilla.Firefox"}},
		Packages: map[string]*stub.Package{"Mozilla.Firefox@130.0": {Installer: ffBytes, DisplayName: "Mozilla Firefox (x64 en-US)", DisplayVersion: "130.0", UninstallKey: "Mozilla Firefox"}}})
	r := s.runSigned(s.envelope(swPlan(uninstall, ffParams()), nil), false)
	expect(t, r, "succeeded", "")
}
