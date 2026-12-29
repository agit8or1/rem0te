package action

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/winget/stub"
)

// 0.317 (§328, pm.third-party-signed-policy): the curated version feed the
// release tool checks before signing, and the agent's refusal to install an
// older version under a third-party policy. Simulated: a stub winget and a
// stub Programs and Features list, never a real Windows computer.

var feedNow = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)

func feedApp() map[string]any {
	return map[string]any{
		"id": "mozilla-firefox", "wingetId": "Mozilla.Firefox", "version": "130.0", "detectionVersion": "130.0",
		"manifestSha256": strings.Repeat("ab", 32),
		"detection":      map[string]any{"kind": "display_name", "name": "Mozilla Firefox", "match": "prefix"},
		"installers":     []any{map[string]any{"architecture": "x64", "sha256": strings.Repeat("cd", 32), "url": "https://download-installer.cdn.mozilla.net/x.exe"}},
	}
}

func feedDoc(mut func(d map[string]any)) []byte {
	d := map[string]any{
		"schema": CuratedVersionsSchema, "sequence": 3, "issuedAt": "2026-12-29T00:00:00Z", "expiresAt": "2027-01-28T00:00:00Z",
		"catalogVersion": CuratedCatalogVersion, "apps": []any{feedApp()},
	}
	if mut != nil {
		mut(d)
	}
	b, _ := json.Marshal(d)
	return b
}

func TestCuratedFeedAccepted(t *testing.T) {
	f, err := ParseCuratedVersions(feedDoc(nil), feedNow)
	if err != nil || f.Sequence != 3 || len(f.Apps) != 1 || f.Apps[0].Installers[0].Architecture != "x64" {
		t.Fatalf("a well-formed feed must be accepted: %v %+v", err, f)
	}
}

func TestCuratedFeedRefusals(t *testing.T) {
	app := func(m func(a map[string]any)) func(d map[string]any) {
		return func(d map[string]any) { a := feedApp(); m(a); d["apps"] = []any{a} }
	}
	cases := map[string]func(d map[string]any){
		"wrong schema":  func(d map[string]any) { d["schema"] = "rem0te-curated-versions/2" },
		"unknown field": func(d map[string]any) { d["extra"] = true },
		"no sequence":   func(d map[string]any) { d["sequence"] = 0 },
		"expired":       func(d map[string]any) { d["expiresAt"] = "2026-12-29T06:00:00Z" },
		"too long":      func(d map[string]any) { d["expiresAt"] = "2027-03-01T00:00:00Z" },
		"issued in the future": func(d map[string]any) {
			d["issuedAt"] = "2026-12-30T00:00:00Z"
			d["expiresAt"] = "2027-01-10T00:00:00Z"
		},
		"another catalog": func(d map[string]any) { d["catalogVersion"] = "1999.01.01" },
		"no apps":         func(d map[string]any) { d["apps"] = []any{} },
		"unknown app":     app(func(a map[string]any) { a["id"] = "7zip" }),
		"other winget id": app(func(a map[string]any) { a["wingetId"] = "Evil.Firefox" }),
		"other detection": app(func(a map[string]any) {
			a["detection"] = map[string]any{"kind": "display_name", "name": "Mozilla", "match": "prefix"}
		}),
		"detection version": app(func(a map[string]any) { a["detectionVersion"] = "999.0" }),
		"bad version":       app(func(a map[string]any) { a["version"] = "-1"; a["detectionVersion"] = "-1" }),
		"bad hash": app(func(a map[string]any) {
			a["installers"] = []any{map[string]any{"architecture": "x64", "sha256": "ABC"}}
		}),
		"duplicate arch": app(func(a map[string]any) {
			i := map[string]any{"architecture": "x64", "sha256": strings.Repeat("cd", 32)}
			a["installers"] = []any{i, i}
		}),
		"unknown arch": app(func(a map[string]any) {
			a["installers"] = []any{map[string]any{"architecture": "mips", "sha256": strings.Repeat("cd", 32)}}
		}),
		"plain http url": app(func(a map[string]any) {
			a["installers"] = []any{map[string]any{"architecture": "x64", "sha256": strings.Repeat("cd", 32), "url": "http://x/y.exe"}}
		}),
		"manifest hash missing": app(func(a map[string]any) { delete(a, "manifestSha256") }),
		"listed twice":          func(d map[string]any) { d["apps"] = []any{feedApp(), feedApp()} },
	}
	for name, m := range cases {
		if _, err := ParseCuratedVersions(feedDoc(m), feedNow); err == nil {
			t.Errorf("%s: refused expected", name)
		}
	}
	if _, err := ParseCuratedVersions([]byte("not json"), feedNow); err == nil {
		t.Error("garbage must be refused")
	}
}

// Every application the generated table names is what curated-apps.json
// says (TestCuratedPublishersMatchCatalog covers the signers; this the ids,
// winget ids and rules the feed is checked against).
func TestCuratedAppsTableCoversThePublishers(t *testing.T) {
	if len(curatedApps) != len(curatedPublishers) {
		t.Fatalf("curatedApps has %d entries, curatedPublishers %d", len(curatedApps), len(curatedPublishers))
	}
	for id, a := range curatedApps {
		if _, ok := curatedPublishers[strings.ToLower(a.WingetID)]; !ok {
			t.Fatalf("%s: %s has no publisher entry", id, a.WingetID)
		}
	}
}

func tpPlan(params map[string]any, policy bool) map[string]any {
	p := swPlan(install, params)
	if policy {
		d := p["display"].(map[string]any)
		d["policy"] = map[string]any{"id": strings.Repeat("a", 32), "name": "Acme third-party", "digest": strings.Repeat("b", 64)}
	}
	return p
}

func TestThirdPartyPolicyNeverInstallsOlder(t *testing.T) {
	newer := []stub.Entry{{Key: "7-Zip", DisplayName: "7-Zip 24.09 (x64)", DisplayVersion: "24.09", PackageID: "7zip.7zip"}}
	// eq: Detect would call 24.09 "outdated" against 24.08 and install the older one.
	eq := swParams(map[string]any{"detection": map[string]any{"kind": "display_name", "name": "7-Zip", "match": "prefix", "compare": "eq", "version": "24.08"}})

	s := newSW(t, &stub.State{Version: "v1.9.25200", Installed: newer})
	r := s.runSW(s.envelope(tpPlan(eq, true), nil), 0)
	expect(t, r, "refused", "older_than_installed")
	if c := s.calls(); len(c) != 1 || c[0] != "--version" {
		t.Fatalf("nothing may run but the version probe: %v", c)
	}
	if r.Observed["versionBefore"] != "24.09" {
		t.Fatalf("observed %+v", r.Observed)
	}

	// The same plan with no third-party policy is a person's decision, as before 0.317.
	s2 := newSW(t, &stub.State{Version: "v1.9.25200", Installed: newer})
	r2 := s2.runSW(s2.envelope(tpPlan(eq, false), nil), 0)
	if r2.Outcome == "refused" && r2.Reason == "older_than_installed" {
		t.Fatalf("a plan without a third-party policy is not held to the rule: %+v", r2)
	}

	// Under a policy, the same version already installed is no change, and an older one present installs.
	s3 := newSW(t, &stub.State{Version: "v1.9.25200", Installed: []stub.Entry{{Key: "7-Zip", DisplayName: "7-Zip 24.08 (x64)", DisplayVersion: "24.08"}}})
	expect(t, s3.runSW(s3.envelope(tpPlan(swParams(nil), true), nil), 0), "no_change", "")
	s4 := newSW(t, &stub.State{Version: "v1.9.25200", Installed: []stub.Entry{{Key: "7-Zip", DisplayName: "7-Zip 23.01 (x64)", DisplayVersion: "23.01"}}})
	expect(t, s4.runSW(s4.envelope(tpPlan(swParams(nil), true), nil), 0), "succeeded", "")
	s5 := newSW(t, &stub.State{Version: "v1.9.25200"})
	expect(t, s5.runSW(s5.envelope(tpPlan(swParams(nil), true), nil), 0), "succeeded", "")
}
