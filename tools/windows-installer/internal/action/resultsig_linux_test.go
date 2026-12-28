package action

import (
	"encoding/json"
	"os"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
)

// 0.300 (pm.linux-txn-result-signature): the result statement carries the
// digest of the package-level result, and the digest is the one the portal
// computes (testdata/linux-packages-digest.json, which
// apps/api/scripts/unit-linux-packages.mjs checks too).
func TestLinuxPackagesDigestMatchesThePortal(t *testing.T) {
	raw, err := os.ReadFile("testdata/linux-packages-digest.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		LinuxPackages LinuxPkgResult `json:"linuxPackages"`
		SHA256        string         `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if got := LinuxPackagesSHA256(&f.LinuxPackages); got != f.SHA256 || len(got) != 64 {
		t.Fatalf("digest %s, the portal's %s", got, f.SHA256)
	}
	if LinuxPackagesSHA256(nil) != "" {
		t.Fatal("no linuxPackages, no digest")
	}
	r := Result{JobID: "0123456789abcdef0123456789abcdef", Outcome: "succeeded", LinuxPackages: &f.LinuxPackages}
	st := ResultStatement(r, "", "rm-x", "AB", "2026-12-27T00:00:00.000Z")
	if st.LinuxPackagesSHA256 != f.SHA256 {
		t.Fatalf("statement: %+v", st)
	}
	// Any change to the package-level result changes the digest the device signed.
	ok := false
	f.LinuxPackages.Packages[0].OK = &ok
	if LinuxPackagesSHA256(&f.LinuxPackages) == f.SHA256 {
		t.Fatal("an altered package result keeps the digest")
	}
	// A Windows result carries none, and its statement bytes are unchanged.
	w := ResultStatement(Result{JobID: r.JobID, Outcome: "succeeded"}, "", "123", "ab", "2026-12-27T00:00:00.000Z")
	b, _ := json.Marshal(w)
	if w.LinuxPackagesSHA256 != "" || json.Valid(b) && containsKey(b, "linuxPackagesSha256") {
		t.Fatalf("windows statement: %s", b)
	}
	_ = devsig.ResultStatementSchema
}

func containsKey(b []byte, k string) bool {
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	_, ok := m[k]
	return ok
}
