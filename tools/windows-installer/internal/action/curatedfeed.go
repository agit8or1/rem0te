package action

// The curated version feed (0.317, §328, pm.third-party-signed-policy; the
// owner's decision of 2026-12-29).
//
// A customer's curated third-party update policy is approved once on the
// approval signer, which then signs ring plans inside it. The version and
// installer hash each plan installs come from this feed, never from the
// portal: the release owner publishes it in the signed update chain as
// thirdparty/curated-versions.json (rem0te-signed-publish --curated-versions,
// rem0te-release -add), and the approval signer verifies it against its own
// pinned root of the update repository before it signs anything under a
// policy.
//
// ParseCuratedVersions is what rem0te-release runs before it signs the file:
// a malformed list, an application that is not in the curated catalog this
// build carries (curatedApps), a winget id or detection rule that is not the
// catalog's, or an expired list is refused, so the release owner cannot sign
// a feed the signer would refuse. The agent does not read the feed: the plan
// it receives is already held to it by the signer, and the agent's own check
// is thirdPartyOlderRefusal below.

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	// CuratedVersionsTarget is the signed target the release owner publishes.
	CuratedVersionsTarget = "thirdparty/curated-versions.json"
	// CuratedVersionsSchema is its document schema.
	CuratedVersionsSchema = "rem0te-curated-versions/1"
	// MaxCuratedFeedDays: a feed expires at most this long after it is issued.
	MaxCuratedFeedDays = 45
	maxFeedApps        = 100
	maxFeedInstallers  = 3
)

// curatedApp is one curated application as this build's catalog has it
// (generated into curated_publishers.go).
type curatedApp struct {
	WingetID, Kind, Name, Match, Key, VersionFrom string
}

// FeedDetection is the detection rule a feed entry names, without its
// version: exactly the curated catalog's.
type FeedDetection struct {
	Kind  string `json:"kind"`
	Name  string `json:"name,omitempty"`
	Match string `json:"match,omitempty"`
	Key   string `json:"key,omitempty"`
}

// FeedInstaller is one installer of an application's version.
type FeedInstaller struct {
	Architecture string `json:"architecture"`
	SHA256       string `json:"sha256"`
	URL          string `json:"url,omitempty"`
}

// FeedApp is one application's version in the feed.
type FeedApp struct {
	ID               string          `json:"id"`
	WingetID         string          `json:"wingetId"`
	Version          string          `json:"version"`
	DetectionVersion string          `json:"detectionVersion"`
	ManifestSHA256   string          `json:"manifestSha256"`
	Detection        FeedDetection   `json:"detection"`
	Installers       []FeedInstaller `json:"installers"`
}

// CuratedFeed is the published list as rem0te-release checked it.
type CuratedFeed struct {
	Schema         string    `json:"schema"`
	Sequence       int64     `json:"sequence"`
	IssuedAt       string    `json:"issuedAt"`
	ExpiresAt      string    `json:"expiresAt"`
	CatalogVersion string    `json:"catalogVersion"`
	Apps           []FeedApp `json:"apps"`
}

var feedArchs = map[string]bool{"x64": true, "x86": true, "arm64": true}

// ParseCuratedVersions reads thirdparty/curated-versions.json and refuses
// anything the approval signer would refuse, at `now`.
func ParseCuratedVersions(raw []byte, now time.Time) (*CuratedFeed, error) {
	if len(raw) == 0 || len(raw) > 256<<10 {
		return nil, errors.New("thirdparty/curated-versions.json must be 1 byte to 256 KiB")
	}
	var f CuratedFeed
	if err := strictJSON(raw, &f); err != nil || f.Schema != CuratedVersionsSchema {
		return nil, errors.New("thirdparty/curated-versions.json is not a rem0te curated version feed (" + CuratedVersionsSchema + ")")
	}
	if f.Sequence < 1 || f.Sequence > 1<<40 {
		return nil, errors.New("sequence must be a positive integer, larger than the last published feed's")
	}
	iss, err1 := time.Parse(time.RFC3339, f.IssuedAt)
	exp, err2 := time.Parse(time.RFC3339, f.ExpiresAt)
	if err1 != nil || err2 != nil {
		return nil, errors.New("issuedAt and expiresAt must be RFC 3339 times")
	}
	if !exp.After(iss) || exp.Sub(iss) > MaxCuratedFeedDays*24*time.Hour {
		return nil, fmt.Errorf("expiresAt must be after issuedAt and at most %d days later", MaxCuratedFeedDays)
	}
	if iss.After(now.Add(5 * time.Minute)) {
		return nil, errors.New("issuedAt is in the future")
	}
	if !now.Before(exp) {
		return nil, errors.New("the feed has already expired")
	}
	if f.CatalogVersion != CuratedCatalogVersion {
		return nil, fmt.Errorf("catalogVersion %q is not this build's curated catalog (%s)", f.CatalogVersion, CuratedCatalogVersion)
	}
	if len(f.Apps) == 0 || len(f.Apps) > maxFeedApps {
		return nil, fmt.Errorf("the feed must list 1 to %d applications", maxFeedApps)
	}
	seen := map[string]bool{}
	for _, a := range f.Apps {
		if err := checkFeedApp(a); err != nil {
			return nil, err
		}
		if seen[a.ID] {
			return nil, fmt.Errorf("%s is listed twice", a.ID)
		}
		seen[a.ID] = true
	}
	return &f, nil
}

func checkFeedApp(a FeedApp) error {
	c, ok := curatedApps[a.ID]
	if !ok {
		return fmt.Errorf("%q is not an application of the curated catalog", a.ID)
	}
	if !strings.EqualFold(a.WingetID, c.WingetID) || !ValidPackageID(a.WingetID) {
		return fmt.Errorf("%s: winget id %q is not the catalog's (%s)", a.ID, a.WingetID, c.WingetID)
	}
	if !PkgVersionRE.MatchString(a.Version) || !PkgVersionRE.MatchString(a.DetectionVersion) {
		return fmt.Errorf("%s: version and detectionVersion must be versions the agent accepts", a.ID)
	}
	if c.VersionFrom == "package" && a.DetectionVersion != a.Version {
		return fmt.Errorf("%s: its detection rule reads the package version, so detectionVersion must be %s", a.ID, a.Version)
	}
	if !sha256RE.MatchString(a.ManifestSHA256) {
		return fmt.Errorf("%s: manifestSha256 must be 64 lower-case hex", a.ID)
	}
	d := a.Detection
	if d.Kind != c.Kind || d.Name != c.Name || d.Match != c.Match || d.Key != c.Key {
		return fmt.Errorf("%s: the detection rule is not the curated catalog's", a.ID)
	}
	if len(a.Installers) == 0 || len(a.Installers) > maxFeedInstallers {
		return fmt.Errorf("%s: 1 to %d installers", a.ID, maxFeedInstallers)
	}
	archs := map[string]bool{}
	for _, in := range a.Installers {
		if !feedArchs[in.Architecture] || archs[in.Architecture] {
			return fmt.Errorf("%s: each installer names a different architecture (x64, x86 or arm64)", a.ID)
		}
		archs[in.Architecture] = true
		if !sha256RE.MatchString(in.SHA256) {
			return fmt.Errorf("%s: installer sha256 must be 64 lower-case hex", a.ID)
		}
		if in.URL != "" && (len(in.URL) > 500 || !strings.HasPrefix(in.URL, "https://")) {
			return fmt.Errorf("%s: an installer url is an https URL of at most 500 characters", a.ID)
		}
	}
	return nil
}

// thirdPartyPolicyPlan: a software install the approval signer signed under
// a curated third-party update policy. The signer requires such a plan to
// name the policy in its signed display (display.policy); no other software
// install carries one.
func thirdPartyPolicyPlan(p *Plan) bool {
	if p.Action.ID != "windows.software.install" || len(p.Display) == 0 {
		return false
	}
	var d struct {
		Policy *struct {
			ID string `json:"id"`
		} `json:"policy"`
	}
	if err := json.Unmarshal(p.Display, &d); err != nil {
		return false
	}
	return d.Policy != nil && d.Policy.ID != ""
}

// thirdPartyOlderRefusal (0.317, §328): an update signed under a third-party
// policy never installs a version older than the one the device has. The
// detection rule's version is what the plan installs (the signer held it to
// the feed); what the device has is the rule's own reading. Refused before
// anything runs, and reported as refused — never as succeeded or no change.
func thirdPartyOlderRefusal(p *Plan, s *SoftwareSpec, state, found string) *Result {
	if !thirdPartyPolicyPlan(p) || state == "absent" || found == "" {
		return nil
	}
	if CompareVersions(found, s.Detection.Version) > 0 {
		return &Result{Outcome: "refused", Reason: "older_than_installed",
			Detail: fmt.Sprintf("this device has %s, newer than %s; an update under a third-party policy never installs an older version, and nothing was run", clip80(found), clip80(s.Detection.Version))}
	}
	return nil
}
