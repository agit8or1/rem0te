package action

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Removable storage (0.267, §270): windows.storage.removable@1 against a
// fake registry. Refusals write nothing; another manager (an MDM, the local
// Group Policy object, a value Rem0te did not set) is refused, never
// overwritten; "succeeded" only when every value reads back as written; a
// value it cannot read back is uncertain; a failed write puts back what it
// had already written; a restore names the recorded values.

type fakeStorage struct {
	vals map[string]uint32 // "sub|name" -> DWORD
	// other: "sub|name" present but not a REG_DWORD.
	other     map[string]bool
	mdm       []string
	mdmErr    error
	gpo       []byte
	gpoErr    error
	readErr   error
	failSetAt int // the Nth Set/Delete fails (1-based), 0 never
	// readBackErr: reads fail once any write happened; lie: writes do not hold.
	readBackErr bool
	lie         bool
	writes      []string
	bad         []string
}

func newStorage() *fakeStorage {
	return &fakeStorage{vals: map[string]uint32{}, other: map[string]bool{}}
}

func (s *fakeStorage) check(sub, name string) bool {
	if _, err := StoragePolicyPath(sub, name); err != nil {
		s.bad = append(s.bad, sub+"|"+name)
		return false
	}
	return true
}

func (s *fakeStorage) Read(sub, name string) (bool, bool, uint32, error) {
	if !s.check(sub, name) {
		return false, false, 0, errors.New("outside the list")
	}
	if s.readErr != nil || (s.readBackErr && len(s.writes) > 0) {
		return false, false, 0, errors.New("Access is denied.")
	}
	k := sub + "|" + name
	if s.other[k] {
		return true, false, 0, nil
	}
	v, ok := s.vals[k]
	return ok, ok, v, nil
}

func (s *fakeStorage) write(sub, name, what string, f func()) error {
	if !s.check(sub, name) {
		return errors.New("outside the list")
	}
	s.writes = append(s.writes, what+" "+sub+"|"+name)
	if s.failSetAt > 0 && len(s.writes) == s.failSetAt {
		return errors.New("Access is denied.")
	}
	if !s.lie {
		f()
	}
	return nil
}

func (s *fakeStorage) Set(sub, name string, v uint32) error {
	return s.write(sub, name, fmt.Sprintf("set=%d", v), func() { s.vals[sub+"|"+name] = v })
}

func (s *fakeStorage) Delete(sub, name string) error {
	return s.write(sub, name, "delete", func() { delete(s.vals, sub+"|"+name) })
}

func (s *fakeStorage) MDMSettings() ([]string, error) { return s.mdm, s.mdmErr }
func (s *fakeStorage) LocalGPO() ([]byte, error)      { return s.gpo, s.gpoErr }

const disks = "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"
const cdrom = "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}"

func storagePlan(id string, params map[string]any) map[string]any {
	p := highPlan(RemovableStorageAction, params)
	p["jobId"] = id
	return p
}

func classes(c ...string) []any {
	out := []any{}
	for _, x := range c {
		out = append(out, x)
	}
	return out
}

func (f *fixture) runStorage(id string, params map[string]any, s *fakeStorage) Result {
	return f.runStoragePlan(id, storagePlan(id, params), s)
}

func (f *fixture) runStoragePlan(id string, plan map[string]any, s *fakeStorage) Result {
	f.t.Helper()
	o := f.opts()
	o.Storage = s
	r, err := Run(id, f.envelope(plan, nil), o)
	if err != nil {
		f.t.Fatalf("run: %v", err)
	}
	if len(s.bad) > 0 {
		f.t.Fatalf("a value outside the closed list reached the registry: %v", s.bad)
	}
	return r
}

func jobN(n int) string { return fmt.Sprintf("%032x", n) }

func TestStorageBlockThenReadOnlyThenRestore(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	r := f.runStorage(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}, s)
	expect(t, r, "succeeded", "")
	if s.vals[disks+"|Deny_Read"] != 1 || s.vals[disks+"|Deny_Write"] != 1 || len(s.writes) != 2 {
		t.Fatalf("values %v writes %v", s.vals, s.writes)
	}
	if r.Observed["before.removable_disks.read"] != "absent" || r.Observed["before.removable_disks.write"] != "absent" ||
		r.Observed["after.removable_disks.read"] != "1" || r.Observed["after.removable_disks.write"] != "1" || r.Observed["effective"] != "true" || r.Observed["recordSaved"] != "true" {
		t.Fatalf("observed %v", r.Observed)
	}
	// A replay of the same job reports the recorded result and writes nothing.
	if r2 := f.runStorage(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}, s); r2.Outcome != "succeeded" || len(s.writes) != 2 {
		t.Fatalf("replay wrote again: %v %v", r2.Outcome, s.writes)
	}
	// Rem0te's own values may be changed by Rem0te.
	r = f.runStorage(jobN(2), map[string]any{"mode": "read_only", "classes": classes("removable_disks")}, s)
	expect(t, r, "succeeded", "")
	if _, ok := s.vals[disks+"|Deny_Read"]; ok || s.vals[disks+"|Deny_Write"] != 1 || r.Observed["changed"] != "1" {
		t.Fatalf("read_only: %v %v", s.vals, r.Observed)
	}
	// Restore what the first run found: both absent.
	prev := map[string]any{"removable_disks": map[string]any{"read": "absent", "write": "absent"}}
	r = f.runStorage(jobN(3), map[string]any{"mode": "restore", "classes": classes("removable_disks"), "previous": prev}, s)
	expect(t, r, "succeeded", "")
	if len(s.vals) != 0 {
		t.Fatalf("restore left %v", s.vals)
	}
}

func TestStorageRestoreOfRecordedNumbers(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	expect(t, f.runStorage(jobN(1), map[string]any{"mode": "allow", "classes": classes("removable_disks", "cd_dvd")}, s), "succeeded", "")
	prev := map[string]any{"removable_disks": map[string]any{"read": "0", "write": "1"}, "cd_dvd": map[string]any{"read": "absent", "write": "0"}}
	r := f.runStorage(jobN(2), map[string]any{"mode": "restore", "classes": classes("removable_disks", "cd_dvd"), "previous": prev}, s)
	expect(t, r, "succeeded", "")
	if v, ok := s.vals[disks+"|Deny_Read"]; !ok || v != 0 || s.vals[disks+"|Deny_Write"] != 1 || s.vals[cdrom+"|Deny_Write"] != 0 {
		t.Fatalf("restored %v", s.vals)
	}
	if _, ok := s.vals[cdrom+"|Deny_Read"]; ok {
		t.Fatalf("cd_dvd read should stay absent: %v", s.vals)
	}
}

func TestStorageAlreadyInPlaceWritesNothing(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	s.vals[disks+"|Deny_Write"] = 1 // set by someone else, and already what read_only wants
	r := f.runStorage(jobN(1), map[string]any{"mode": "read_only", "classes": classes("removable_disks")}, s)
	expect(t, r, "succeeded", "")
	if len(s.writes) != 0 || r.Observed["changed"] != "0" || !strings.Contains(r.Detail, "already in place") {
		t.Fatalf("writes %v observed %v", s.writes, r.Observed)
	}
	// It did not write it, so it is still not Rem0te's to change.
	r = f.runStorage(jobN(2), map[string]any{"mode": "allow", "classes": classes("removable_disks")}, s)
	expect(t, r, "refused", "set_elsewhere")
}

func TestStorageRefusalsWriteNothing(t *testing.T) {
	pol := func(key, val string) []byte { return BuildRegistryPol([]PolEntry{{Key: key, Value: val}}) }
	cases := []struct {
		name, mode, outcome, reason string
		set                         func(s *fakeStorage)
	}{
		{"an MDM sets it", "block", "refused", "mdm_managed", func(s *fakeStorage) { s.mdm = []string{"Storage/RemovableDiskDenyWriteAccess"} }},
		{"the MDM cannot be read", "block", "not_executed", "mdm_unreadable", func(s *fakeStorage) { s.mdmErr = errors.New("Access is denied.") }},
		{"the local GPO sets it", "block", "refused", "gpo_managed", func(s *fakeStorage) {
			s.gpo = pol(`Software\Policies\Microsoft\Windows\RemovableStorageDevices\`+disks, "Deny_Write")
		}},
		{"the local GPO deletes it (a **del. entry is managing it too)", "allow", "refused", "gpo_managed", func(s *fakeStorage) {
			s.gpo = pol(`SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`, "**del.Deny_All")
		}},
		{"the local GPO cannot be parsed", "block", "not_executed", "gpo_unreadable", func(s *fakeStorage) { s.gpo = []byte("PReg garbage") }},
		{"the local GPO cannot be read", "block", "not_executed", "gpo_unreadable", func(s *fakeStorage) { s.gpoErr = errors.New("Access is denied.") }},
		{"a domain GPO (or anyone) set Deny_Write", "allow", "refused", "set_elsewhere", func(s *fakeStorage) { s.vals[disks+"|Deny_Write"] = 1 }},
		{"someone set Deny_Read to 0", "block", "refused", "set_elsewhere", func(s *fakeStorage) { s.vals[disks+"|Deny_Read"] = 0 }},
		{"Deny_All is set and the mode is not block", "read_only", "refused", "deny_all_set", func(s *fakeStorage) { s.vals["|Deny_All"] = 1 }},
		{"Deny_All is not a DWORD", "block", "refused", "unexpected_value", func(s *fakeStorage) { s.other["|Deny_All"] = true }},
		{"Deny_Write is a REG_SZ", "block", "refused", "unexpected_value", func(s *fakeStorage) { s.other[disks+"|Deny_Write"] = true }},
		{"Deny_Read is 2", "block", "refused", "unexpected_value", func(s *fakeStorage) { s.vals[disks+"|Deny_Read"] = 2 }},
		{"the policy cannot be read", "block", "not_executed", "registry_unreadable", func(s *fakeStorage) { s.readErr = errors.New("Access is denied.") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			s := newStorage()
			c.set(s)
			r := f.runStorage(jobN(1), map[string]any{"mode": c.mode, "classes": classes("removable_disks")}, s)
			expect(t, r, c.outcome, c.reason)
			if len(s.writes) != 0 {
				t.Fatalf("a refusal wrote %v", s.writes)
			}
		})
	}
}

func TestStorageUnrelatedGPOAndDenyAllWithBlock(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	s.gpo = BuildRegistryPol([]PolEntry{{Key: `Software\Policies\Microsoft\Windows\WindowsUpdate\AU`, Value: "NoAutoUpdate"}, {Key: `Software\Policies\Microsoft\Windows\RemovableStorageDevicesX`, Value: "Deny_All"}})
	s.vals["|Deny_All"] = 1
	r := f.runStorage(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}, s)
	expect(t, r, "succeeded", "")
	if r.Observed["denyAll"] != "1" || len(s.writes) != 2 {
		t.Fatalf("observed %v writes %v", r.Observed, s.writes)
	}
}

func TestStorageChangedSinceRem0teSetIt(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	expect(t, f.runStorage(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}, s), "succeeded", "")
	s.vals[disks+"|Deny_Read"] = 0 // a GPO refresh, a script or a person
	n := len(s.writes)
	r := f.runStorage(jobN(2), map[string]any{"mode": "allow", "classes": classes("removable_disks")}, s)
	expect(t, r, "refused", "changed_elsewhere")
	if len(s.writes) != n {
		t.Fatalf("wrote %v", s.writes[n:])
	}
}

func TestStorageFailedWritePutsBackWhatItWrote(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	s.failSetAt = 2
	r := f.runStorage(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}, s)
	expect(t, r, "failed", "write_failed")
	if r.Observed["reverted"] != "true" || len(s.vals) != 0 {
		t.Fatalf("observed %v values %v writes %v", r.Observed, s.vals, s.writes)
	}
}

func TestStorageNeverSucceedsWithoutReadBack(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	s.readBackErr = true
	expect(t, f.runStorage(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}, s), "uncertain", "unverified")

	f = newFixture(t)
	s = newStorage()
	s.lie = true
	r := f.runStorage(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}, s)
	expect(t, r, "failed", "not_effective")
	if r.Observed["effective"] == "true" || r.Observed["after.removable_disks.write"] != "absent" {
		t.Fatalf("observed %v", r.Observed)
	}
}

func TestStorageDirectPlanRefused(t *testing.T) {
	f := newFixture(t)
	s := newStorage()
	r := f.runStoragePlan(jobN(1), direct(storagePlan(jobN(1), map[string]any{"mode": "block", "classes": classes("removable_disks")}), "high"), s)
	expect(t, r, "refused", "direct_not_allowed")
	if len(s.writes) != 0 {
		t.Fatalf("wrote %v", s.writes)
	}
}

func TestStorageParamsAreClosed(t *testing.T) {
	ok := []map[string]any{
		{"mode": "block", "classes": classes("removable_disks")},
		{"mode": "allow", "classes": classes("removable_disks", "cd_dvd", "wpd", "tape")},
		{"mode": "restore", "classes": classes("wpd"), "previous": map[string]any{"wpd": map[string]any{"read": "0", "write": "absent"}}},
	}
	for _, p := range ok {
		if !storageParamsOK(p) {
			t.Fatalf("refused %v", p)
		}
	}
	bad := []map[string]any{
		{},
		{"mode": "Block", "classes": classes("removable_disks")},
		{"mode": "deny", "classes": classes("removable_disks")},
		{"mode": "block"},
		{"mode": "block", "classes": classes()},
		{"mode": "block", "classes": classes("floppy")},
		{"mode": "block", "classes": classes("cd_dvd", "removable_disks")},
		{"mode": "block", "classes": classes("removable_disks", "removable_disks")},
		{"mode": "block", "classes": classes("removable_disks", "cd_dvd", "wpd", "tape", "tape")},
		{"mode": "block", "classes": "removable_disks"},
		{"mode": "block", "classes": classes("removable_disks"), "denyAll": true},
		{"mode": "block", "classes": classes("removable_disks"), "previous": map[string]any{}},
		{"mode": "block", "classes": classes(`{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`)},
		{"mode": "allow", "classes": classes(`removable_disks\..\..\Run`)},
		{"mode": "restore", "classes": classes("removable_disks")},
		{"mode": "restore", "classes": classes("removable_disks"), "previous": map[string]any{"removable_disks": map[string]any{"read": "2", "write": "1"}}},
		{"mode": "restore", "classes": classes("removable_disks"), "previous": map[string]any{"removable_disks": map[string]any{"read": "1"}}},
		{"mode": "restore", "classes": classes("removable_disks"), "previous": map[string]any{"removable_disks": map[string]any{"read": "1", "write": "1", "execute": "1"}}},
		{"mode": "restore", "classes": classes("removable_disks"), "previous": map[string]any{"removable_disks": map[string]any{"read": "1", "write": "1"}, "cd_dvd": map[string]any{"read": "1", "write": "1"}}},
		{"mode": "restore", "classes": classes("removable_disks"), "previous": map[string]any{"cd_dvd": map[string]any{"read": "1", "write": "1"}}},
		{"mode": "restore", "classes": classes("removable_disks"), "previous": map[string]any{"removable_disks": map[string]any{"read": 1, "write": "1"}}},
	}
	for _, p := range bad {
		if storageParamsOK(p) {
			t.Fatalf("accepted %v", p)
		}
	}
	f := newFixture(t)
	s := newStorage()
	expect(t, f.runStorage(jobN(1), bad[6], s), "refused", "")
	if len(s.writes) != 0 {
		t.Fatalf("wrote %v", s.writes)
	}
}

func TestStoragePolicyPathIsClosed(t *testing.T) {
	for _, c := range [][2]string{{"", ValueDenyAll}, {disks, ValueDenyRead}, {cdrom, ValueDenyWrite}} {
		if _, err := StoragePolicyPath(c[0], c[1]); err != nil {
			t.Fatalf("%v: %v", c, err)
		}
	}
	for _, c := range [][2]string{{"", ValueDenyRead}, {disks, ValueDenyAll}, {disks, "Deny_Execute"}, {`..\Run`, ValueDenyWrite}, {"{53f56311-b6bf-11d0-94f2-00a0c91efb8b}", ValueDenyRead}} {
		if _, err := StoragePolicyPath(c[0], c[1]); err == nil {
			t.Fatalf("accepted %v", c)
		}
	}
}

func TestRegistryPolRoundTripAndMalformed(t *testing.T) {
	in := []PolEntry{{Key: `Software\Policies\Microsoft\Windows\RemovableStorageDevices\` + disks, Value: "Deny_Write"}, {Key: `Software\Policies\Ünïcode`, Value: "x"}}
	got, err := ParseRegistryPol(BuildRegistryPol(in))
	if err != nil || len(got) != 2 || got[0] != in[0] || got[1] != in[1] {
		t.Fatalf("got %v %v", got, err)
	}
	if e, err := ParseRegistryPol(BuildRegistryPol(nil)); err != nil || len(e) != 0 {
		t.Fatalf("an empty Registry.pol: %v %v", e, err)
	}
	good := BuildRegistryPol(in)
	for _, b := range [][]byte{nil, []byte("PReg"), append([]byte("PReg\x02\x00\x00\x00"), good[8:]...), good[:len(good)-2], append(append([]byte{}, good...), 'x', 0)} {
		if _, err := ParseRegistryPol(b); err == nil {
			t.Fatalf("accepted %q", b)
		}
	}
}

func TestStorageInterruptedAndDryRunOnlyRead(t *testing.T) {
	s := newStorage()
	s.vals[disks+"|Deny_Write"] = 1
	o := Options{Storage: s, StateDir: t.TempDir()}
	m := removableStorageInterrupted(map[string]any{"mode": "block", "classes": classes("removable_disks")}, o)
	if m["now.removable_disks.write"] != "1" || m["now.removable_disks.read"] != "absent" {
		t.Fatalf("interrupted %v", m)
	}
	n, _, final := DecideRemovableStorage(o, map[string]any{"mode": "read_only", "classes": classes("removable_disks")})
	if n != 0 || final != nil {
		t.Fatalf("dry run: %d %v", n, final)
	}
	if _, _, final = DecideRemovableStorage(o, map[string]any{"mode": "allow", "classes": classes("removable_disks")}); final == nil || final.Reason != "set_elsewhere" {
		t.Fatalf("dry run: %v", final)
	}
	if len(s.writes) != 0 {
		t.Fatalf("wrote %v", s.writes)
	}
}
