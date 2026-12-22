//go:build windows && labwindows

package main

// The Windows lab for windows.storage.removable@1 (0.267, §270,
// sec.removable-storage), on a disposable GitHub runner (REM0TE_LAB=1).
//
// What it proves on real Windows, and only this:
//   - the agent's registry access reads the Removable Storage Access values,
//     the MDM's removable-storage settings and the local GPO's Registry.pol
//     (parsed by action.ParseRegistryPol) as SYSTEM-equivalent on a runner;
//   - DecideRemovableStorage decides from them without writing;
//   - on the disposable runner, Deny_Read and Deny_Write for removable disks
//     are written, read back as written, and removed again, through
//     winRemovableStorage itself. Only when the runner has neither an MDM nor
//     a local GPO setting for removable storage, and no value set already.
//
// What it does NOT prove: that a USB drive is then refused reading or
// writing, that a domain Group Policy refresh leaves the values alone, or
// what happens on a computer an MDM manages. Those need a lab computer with
// a real drive (sec.removable-storage-windows-validation).

import (
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/labevidence"
)

func TestLabRemovableStorageDryRun(t *testing.T) {
	labevidence.Require(t)
	n := labevidence.Track(t, "security/removable-storage")
	s := winRemovableStorage{}
	mdm, err := s.MDMSettings()
	if err != nil {
		t.Fatalf("MDM settings: %v", err)
	}
	raw, err := s.LocalGPO()
	if err != nil {
		t.Fatalf("local GPO: %v", err)
	}
	if raw != nil {
		if _, err := action.ParseRegistryPol(raw); err != nil {
			t.Fatalf("the local GPO's Registry.pol did not parse: %v", err)
		}
	}
	n.Logf("MDM settings %v; local GPO %d bytes", mdm, len(raw))
	o := action.Options{Storage: s, StateDir: t.TempDir()}
	changes, obs, final := action.DecideRemovableStorage(o, map[string]any{"mode": "block", "classes": []any{"removable_disks"}})
	n.Logf("decision for block: %d change(s), observed %v, final %+v", changes, obs, final)
	if final != nil || changes != 2 {
		n.Logf("the runner already has removable-storage policy; the write and read-back were not exercised")
		return
	}
	disks := action.StorageClasses[0].GUID
	t.Cleanup(func() {
		_ = s.Delete(disks, action.ValueDenyRead)
		_ = s.Delete(disks, action.ValueDenyWrite)
	})
	for _, v := range []string{action.ValueDenyRead, action.ValueDenyWrite} {
		if err := s.Set(disks, v, 1); err != nil {
			t.Fatalf("set %s: %v", v, err)
		}
		if p, d, x, err := s.Read(disks, v); err != nil || !p || !d || x != 1 {
			t.Fatalf("read back %s: %v %v %d %v", v, p, d, x, err)
		}
	}
	for _, v := range []string{action.ValueDenyRead, action.ValueDenyWrite} {
		if err := s.Delete(disks, v); err != nil {
			t.Fatalf("delete %s: %v", v, err)
		}
		if p, _, _, err := s.Read(disks, v); err != nil || p {
			t.Fatalf("after delete %s: present %v, %v", v, p, err)
		}
	}
	n.Logf("Deny_Read and Deny_Write for removable disks were written, read back and removed")
}
