//go:build windows && labwindows

package main

// The Windows lab for windows.applocker.apply@1 (0.269, §272,
// sec.application-control), on a disposable GitHub runner (REM0TE_LAB=1).
// WRITTEN, NOT RUN: no Windows runner has executed it yet.
//
// What it would prove on real Windows, and only this:
//   - the agent's AppLocker host reads the local and effective policy
//     (Get-AppLockerPolicy through System32's PowerShell 5.1), the MDM
//     groupings folder and the AppLocker Group Policy history as the
//     runner's account;
//   - the read-back parser and canonical form accept what Windows writes;
//   - DecideAppLocker decides on the portal's own composition
//     (internal/action/testdata/applocker-minimal.xml) without writing.
//
// It writes nothing: no policy is set and the Application Identity service
// is not touched. What it does NOT prove: that Set-AppLockerPolicy accepts
// the composed XML, that read-back then matches, that audit events are
// logged or that enforcement blocks anything. Those need a lab computer
// (sec.application-control-windows-validation).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

func TestLabAppLockerDryRun(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "security/application-control")
	h := winAppLocker{stateDir: t.TempDir()}
	mdm, detail, err := h.MDMPolicy()
	if err != nil {
		t.Fatalf("MDM: %v", err)
	}
	gpos, err := h.DomainGPOs()
	if err != nil {
		t.Fatalf("domain GPOs: %v", err)
	}
	local, err := h.LocalPolicy()
	if err != nil {
		t.Fatalf("local policy: %v", err)
	}
	eff, err := h.EffectivePolicy()
	if err != nil {
		t.Fatalf("effective policy: %v", err)
	}
	n.Logf("MDM %v (%s); domain GPOs %v; local %d bytes; effective %d bytes", mdm, detail, gpos, len(local), len(eff))
	dir := filepath.Join("internal", "action", "testdata")
	xml, err := os.ReadFile(filepath.Join(dir, "applocker-minimal.xml"))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "applocker-params.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fx struct{ Minimal map[string]any }
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	o := action.Options{AppLocker: h, Services: winServices{}, StateDir: t.TempDir()}
	would, obs, final := action.DecideAppLocker(o, fx.Minimal, false, xml)
	n.Logf("decision: would change %v, observed %v, final %+v", would, obs, final)
	if final != nil && final.Reason == "policy_unreadable" {
		t.Fatalf("the policy Windows wrote did not parse: %s", final.Detail)
	}
}
