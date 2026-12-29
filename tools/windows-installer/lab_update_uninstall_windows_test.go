//go:build windows && labwindows

package main

// The Windows lab for windows.update.uninstall@1 (0.252, §253,
// pm.update-rollback), as a DRY RUN only. On a disposable GitHub runner
// (REM0TE_LAB=1). Nothing is ever removed: RemovePackage is not called.
//
// What it proves on real Windows, and only this:
//   - System32's dism.exe runs from the agent's one exec site with the closed
//     list arguments, and ParseDismPackages reads its real /English table;
//   - the servicing manifests are read from %SystemRoot%\servicing\Packages
//     and ParseServicingManifest finds a KB in real ones;
//   - the decision refuses a KB no package names (not_found), and a
//     servicing stack update, when the runner has one listed, as permanent.
//
// What it does NOT prove: that a real removal succeeds, that DISM's exit
// codes and the "Uninstall Pending" state appear as the agent expects after
// one, or the restart that finishes it. Those need a disposable lab computer
// where an update may really be removed (lab.update-uninstall-real-device).

import (
	"strings"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

func TestLabUpdateServicingDryRun(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "patch/update-uninstall-dry-run")
	s := winServicing{}
	raw, err := s.PackageTable()
	if err != nil {
		t.Fatalf("dism /Get-Packages: %v", err)
	}
	rows := action.ParseDismPackages(raw)
	n.Logf("DISM listed %d servicing packages", len(rows))
	if len(rows) == 0 {
		t.Fatalf("no rows parsed from DISM's table:\n%s", raw)
	}
	read, withKB, ssuKB := 0, 0, ""
	for _, r := range rows {
		if read >= 40 {
			break
		}
		b, err := s.Manifest(r.Identity, action.MaxManifestBytes)
		if err != nil {
			continue
		}
		read++
		m, err := action.ParseServicingManifest(b)
		if err != nil {
			continue
		}
		if m.KB != "" {
			withKB++
		}
		if m.KB != "" && strings.Contains(strings.ToLower(r.Identity), "servicingstack") && strings.EqualFold(r.State, action.StateInstalled) {
			ssuKB = m.KB
		}
	}
	n.Logf("read %d manifests, %d named a KB", read, withKB)
	if read == 0 {
		t.Fatal("no servicing manifest could be read")
	}
	o := action.Options{Servicing: s}
	if id, r := action.DecideUpdateUninstall(o, "KB9999999"); id != "" || r == nil || r.Reason != "not_found" {
		t.Fatalf("a KB nothing names: %q %+v", id, r)
	}
	if ssuKB != "" {
		if id, r := action.DecideUpdateUninstall(o, ssuKB); id != "" || r == nil || r.Reason != "permanent" {
			t.Fatalf("the servicing stack update %s: %q %+v", ssuKB, id, r)
		}
		n.Logf("the servicing stack update %s was refused as permanent", ssuKB)
	} else {
		n.Logf("no installed servicing stack package listed on this runner; the permanent refusal was not exercised")
	}
}
