package action

// Removable storage (0.267, §270): windows.storage.removable@1,
// sec.removable-storage.
//
// It sets the Windows "Removable Storage Access" policy values for a closed
// list of device classes, under
// HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{class GUID}:
// Deny_Read and Deny_Write, REG_DWORD 1 (denied), or removed (not
// configured). Nothing else is ever written: not Deny_All, not
// Deny_Execute, not a custom class, not a device instance, and no other key.
//
// The parameters are closed: a mode (block, read_only, allow, restore) and
// one to four classes from StorageClasses, in that order; restore also
// names, per class, the two values to put back ("absent", "0" or "1"),
// which the portal copies from an earlier run's recorded "before" values.
//
//	block      Deny_Read 1, Deny_Write 1
//	read_only  Deny_Read removed, Deny_Write 1
//	allow      Deny_Read removed, Deny_Write removed
//	restore    each value as the plan names it
//
// What it refuses, before anything is written:
//   - an MDM (the PolicyManager's Storage RemovableDiskDenyWriteAccess, or
//     any ADMX_RemovableStorage value) or the local Group Policy object (an
//     entry for the key in its machine Registry.pol) sets removable-storage
//     policy here: mdm_managed / gpo_managed. Rem0te never fights another
//     manager; the other manager is where the change belongs.
//   - a value is set (0 or 1) to something other than what the plan wants,
//     and Rem0te did not write it (set_elsewhere: a domain GPO, an MDM, a
//     script or a person did), or Rem0te wrote something else and it has
//     changed since (changed_elsewhere). A value that is absent is free.
//   - Deny_All is set to 1 and the mode is not block (deny_all_set): every
//     class is denied whatever is written here, and Deny_All is not Rem0te's.
//   - any value is of another type or another number (unexpected_value), or
//     cannot be read (not_executed, nothing written).
//   - a plan signed in direct mode (direct_not_allowed).
//
// Afterwards it reads every value back. Only when each one is exactly what
// the mode wants is the result "succeeded"; a value it cannot read back is
// uncertain, never succeeded; one that differs is failed. A write that
// fails part way puts the values already written back to what they were.
// The values before are reported (Observed "before.<class>.read" and
// ".write"), and that is what a restore plan names. What Rem0te wrote is
// kept in its own record (actions/removable-storage.json in the agent's
// SYSTEM-only state folder), which is how it tells its own values from
// anyone else's.
//
// This package touches no registry: RemovableStoragePolicy does, on Windows
// (removable_storage_windows.go).

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode/utf16"
)

// RemovableStorageAction is the catalog id.
const RemovableStorageAction = "windows.storage.removable"

// StoragePolicyKey is the one key this action writes under (HKLM).
const StoragePolicyKey = `SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices`

// The values. Only Deny_Read and Deny_Write are ever written; Deny_All is read.
const (
	ValueDenyAll   = "Deny_All"
	ValueDenyRead  = "Deny_Read"
	ValueDenyWrite = "Deny_Write"
)

// StorageClass is one device class of the Removable Storage Access policy,
// by its Group Policy ADMX GUID.
type StorageClass struct{ ID, GUID string }

// StorageClasses: the closed list, in the order a plan names them.
var StorageClasses = []StorageClass{
	{"removable_disks", "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}"},
	{"cd_dvd", "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}"},
	{"wpd", "{6AC27878-A6FA-4155-BA85-F98F491D4F33}"},
	{"tape", "{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}"},
}

// StorageModes: the closed list of modes.
var StorageModes = []string{"block", "read_only", "allow", "restore"}

// StorageTokens: what one value is, as read, written or named by a restore.
// "absent" is no value (or no key); "0" and "1" a REG_DWORD of that number.
var StorageTokens = []string{"absent", "0", "1"}

// StoragePair is one class's two values.
type StoragePair struct {
	Read  string `json:"read"`
	Write string `json:"write"`
}

// StorageParams is a parsed plan.
type StorageParams struct {
	Mode     string
	Classes  []string
	Previous map[string]StoragePair
}

// RemovableStoragePolicy is the registry and the two other managers this
// action looks for. Tests and the simulator fake it.
type RemovableStoragePolicy interface {
	// Read reads one value under StoragePolicyKey (sub "" for the key itself,
	// or a class GUID; StoragePolicyPath checks both). present is false when
	// the key or the value does not exist; dword is false when it exists but
	// is not a REG_DWORD.
	Read(sub, name string) (present, dword bool, value uint32, err error)
	// Set writes a REG_DWORD, creating the class key if it is missing.
	Set(sub, name string, value uint32) error
	// Delete removes a value; one that does not exist is not an error.
	Delete(sub, name string) error
	// MDMSettings names the removable-storage settings an MDM holds here
	// (bounded); an error when they could not be read.
	MDMSettings() ([]string, error)
	// LocalGPO is the local Group Policy object's machine Registry.pol, nil
	// when there is none.
	LocalGPO() ([]byte, error)
}

// StoragePolicyPath is the key a (sub, name) pair lives under, or an error
// for anything outside the closed lists: Deny_All only on the key itself,
// Deny_Read and Deny_Write only on a listed class.
func StoragePolicyPath(sub, name string) (string, error) {
	if sub == "" {
		if name != ValueDenyAll {
			return "", fmt.Errorf("value %q is not read on the policy key", name)
		}
		return StoragePolicyKey, nil
	}
	if name != ValueDenyRead && name != ValueDenyWrite {
		return "", fmt.Errorf("value %q is not a class value", name)
	}
	for _, c := range StorageClasses {
		if c.GUID == sub {
			return StoragePolicyKey + `\` + sub, nil
		}
	}
	return "", fmt.Errorf("class %q is not in the closed list", sub)
}

func classGUID(id string) string {
	for _, c := range StorageClasses {
		if c.ID == id {
			return c.GUID
		}
	}
	return ""
}

func classIndex(id string) int {
	for i, c := range StorageClasses {
		if c.ID == id {
			return i
		}
	}
	return -1
}

func tokenOK(s string) bool {
	for _, t := range StorageTokens {
		if s == t {
			return true
		}
	}
	return false
}

// ParseStorageParams parses exactly {mode, classes} or, for restore,
// {mode, classes, previous}.
func ParseStorageParams(p map[string]any) (StorageParams, error) {
	var out StorageParams
	mode, ok := strField(p, "mode")
	if !ok {
		return out, paramErr("mode is one of block, read_only, allow, restore")
	}
	switch mode {
	case "block", "read_only", "allow":
		if !exactKeys(p, "mode", "classes") {
			return out, paramErr("params must be exactly mode and classes")
		}
	case "restore":
		if !exactKeys(p, "mode", "classes", "previous") {
			return out, paramErr("a restore is exactly mode, classes and previous")
		}
	default:
		return out, paramErr("mode is one of block, read_only, allow, restore")
	}
	out.Mode = mode
	raw, ok := p["classes"].([]any)
	if !ok || len(raw) < 1 || len(raw) > len(StorageClasses) {
		return out, paramErr("classes is one to four of removable_disks, cd_dvd, wpd, tape")
	}
	last := -1
	for _, x := range raw {
		s, ok := x.(string)
		i := classIndex(s)
		if !ok || i < 0 || i <= last {
			return out, paramErr("classes are from the closed list, each once, in its order")
		}
		last = i
		out.Classes = append(out.Classes, s)
	}
	if mode != "restore" {
		return out, nil
	}
	prev, ok := p["previous"].(map[string]any)
	if !ok || len(prev) != len(out.Classes) {
		return out, paramErr("previous names exactly the plan's classes")
	}
	out.Previous = map[string]StoragePair{}
	for _, c := range out.Classes {
		v, ok := prev[c].(map[string]any)
		if !ok || !exactKeys(v, "read", "write") {
			return out, paramErr("previous." + c + " is exactly read and write")
		}
		r, ok1 := strField(v, "read")
		w, ok2 := strField(v, "write")
		if !ok1 || !ok2 || !tokenOK(r) || !tokenOK(w) {
			return out, paramErr("previous values are absent, 0 or 1")
		}
		out.Previous[c] = StoragePair{Read: r, Write: w}
	}
	return out, nil
}

func storageParamsOK(p map[string]any) bool {
	_, err := ParseStorageParams(p)
	return err == nil
}

// StorageTarget is what a mode wants for one class.
func StorageTarget(sp StorageParams, class string) StoragePair {
	switch sp.Mode {
	case "block":
		return StoragePair{Read: "1", Write: "1"}
	case "read_only":
		return StoragePair{Read: "absent", Write: "1"}
	case "allow":
		return StoragePair{Read: "absent", Write: "absent"}
	}
	return sp.Previous[class]
}

// ── Registry.pol (the local Group Policy object) ────────────────────────────

// PolEntry is one entry of a Registry.pol: its key and value name.
type PolEntry struct{ Key, Value string }

const (
	polSignature = 0x67655250 // "PReg"
	polVersion   = 1
	// MaxRegistryPol bounds what is read of the local GPO's file.
	MaxRegistryPol = 4 << 20
	maxPolEntries  = 20000
)

// ParseRegistryPol reads a Registry.pol (Microsoft's documented "Registry
// Policy File Format", PReg version 1): a header, then entries
// [key;value;type;size;data] in UTF-16LE. Only keys and value names are
// kept; the data is skipped. Anything malformed is an error.
func ParseRegistryPol(b []byte) ([]PolEntry, error) {
	if len(b) < 8 || binary.LittleEndian.Uint32(b[0:4]) != polSignature || binary.LittleEndian.Uint32(b[4:8]) != polVersion {
		return nil, errors.New("not a PReg version 1 file")
	}
	i := 8
	u16 := func() (uint16, bool) {
		if i+2 > len(b) {
			return 0, false
		}
		v := binary.LittleEndian.Uint16(b[i:])
		i += 2
		return v, true
	}
	want := func(c uint16) bool { v, ok := u16(); return ok && v == c }
	str := func() (string, bool) {
		var s []uint16
		for len(s) < 1024 {
			v, ok := u16()
			if !ok {
				return "", false
			}
			if v == 0 {
				return string(utf16.Decode(s)), true
			}
			s = append(s, v)
		}
		return "", false
	}
	u32 := func() (uint32, bool) {
		if i+4 > len(b) {
			return 0, false
		}
		v := binary.LittleEndian.Uint32(b[i:])
		i += 4
		return v, true
	}
	var out []PolEntry
	for i < len(b) {
		if len(out) >= maxPolEntries {
			return nil, errors.New("too many entries")
		}
		if !want('[') {
			return nil, errors.New("malformed entry")
		}
		k, ok1 := str()
		ok2 := want(';')
		v, ok3 := str()
		ok4 := want(';')
		_, ok5 := u32()
		ok6 := want(';')
		size, ok7 := u32()
		ok8 := want(';')
		if !(ok1 && ok2 && ok3 && ok4 && ok5 && ok6 && ok7 && ok8) || uint64(i)+uint64(size) > uint64(len(b)) {
			return nil, errors.New("malformed entry")
		}
		i += int(size)
		if !want(']') {
			return nil, errors.New("malformed entry")
		}
		out = append(out, PolEntry{Key: k, Value: v})
	}
	return out, nil
}

// BuildRegistryPol writes entries as a Registry.pol, each a REG_DWORD 1 (the
// tests' and the simulator's local GPO; Windows writes its own).
func BuildRegistryPol(entries []PolEntry) []byte {
	var b bytes.Buffer
	w16 := func(v uint16) { _ = binary.Write(&b, binary.LittleEndian, v) }
	ws := func(s string) {
		for _, u := range utf16.Encode([]rune(s)) {
			w16(u)
		}
		w16(0)
	}
	_ = binary.Write(&b, binary.LittleEndian, uint32(polSignature))
	_ = binary.Write(&b, binary.LittleEndian, uint32(polVersion))
	for _, e := range entries {
		w16('[')
		ws(e.Key)
		w16(';')
		ws(e.Value)
		w16(';')
		_ = binary.Write(&b, binary.LittleEndian, uint32(4)) // REG_DWORD
		w16(';')
		_ = binary.Write(&b, binary.LittleEndian, uint32(4))
		w16(';')
		_ = binary.Write(&b, binary.LittleEndian, uint32(1))
		w16(']')
	}
	return b.Bytes()
}

// gpoStorageEntries: the local GPO's entries for removable-storage policy.
func gpoStorageEntries(entries []PolEntry) []string {
	var out []string
	key := strings.ToLower(StoragePolicyKey)
	for _, e := range entries {
		k := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(e.Key), `\`))
		if k == key || strings.HasPrefix(k, key+`\`) {
			out = append(out, clip80(e.Value))
			if len(out) >= 8 {
				break
			}
		}
	}
	return out
}

// ── Rem0te's own record ─────────────────────────────────────────────────────

// storageRecord is what Rem0te last wrote, per class and value ("absent"
// for a value it removed). A value it never wrote is not in it.
type storageRecord struct {
	Applied map[string]map[string]string `json:"applied"`
	JobID   string                       `json:"jobId,omitempty"`
	At      string                       `json:"at,omitempty"`
}

func storageRecordPath(o Options) string {
	return filepath.Join(o.StateDir, "actions", "removable-storage.json")
}

// loadStorageRecord: a missing or unreadable record is an empty one, so
// every value set is treated as someone else's (the refusing side).
func loadStorageRecord(o Options) storageRecord {
	rec := storageRecord{Applied: map[string]map[string]string{}}
	b, err := os.ReadFile(storageRecordPath(o))
	if err != nil || len(b) > 64<<10 {
		return rec
	}
	var r storageRecord
	if json.Unmarshal(b, &r) != nil || r.Applied == nil {
		return rec
	}
	for c, m := range r.Applied {
		if classIndex(c) < 0 {
			continue
		}
		vals := map[string]string{}
		for k, v := range m {
			if (k == "read" || k == "write") && tokenOK(v) {
				vals[k] = v
			}
		}
		rec.Applied[c] = vals
	}
	return rec
}

// ── Reading ─────────────────────────────────────────────────────────────────

// errUnexpected marks a value of another type or number.
var errUnexpected = errors.New("unexpected value")

// readToken reads one value as a token; errUnexpected for another type or number.
func readToken(o Options, sub, name string) (string, error) {
	if _, err := StoragePolicyPath(sub, name); err != nil {
		return "", err
	}
	present, dword, v, err := o.Storage.Read(sub, name)
	switch {
	case err != nil:
		return "", err
	case !present:
		return "absent", nil
	case !dword || v > 1:
		return "", errUnexpected
	}
	return fmt.Sprint(v), nil
}

// storageChange is one value the plan changes.
type storageChange struct {
	Class, Field, Name, From, To string
}

// decideStorage reads the computer and returns the changes the plan makes,
// or the final Result that ends the job here. obs gains what was seen.
func decideStorage(o Options, sp StorageParams, obs map[string]string) ([]storageChange, *Result) {
	obs["mode"] = sp.Mode
	obs["classes"] = strings.Join(sp.Classes, ",")
	names, err := o.Storage.MDMSettings()
	if err != nil {
		return nil, &Result{Outcome: "not_executed", Reason: "mdm_unreadable", Observed: obs,
			Detail: "whether an MDM sets removable-storage policy here could not be read: " + trim(err.Error()) + "; nothing was written"}
	}
	if len(names) > 0 {
		sort.Strings(names)
		obs["mdm"] = clip80(strings.Join(names, ","))
		return nil, &Result{Outcome: "refused", Reason: "mdm_managed", Observed: obs,
			Detail: "an MDM sets removable-storage policy on this computer (" + obs["mdm"] + "); change it there. Rem0te does not overwrite another manager's policy; nothing was written"}
	}
	raw, err := o.Storage.LocalGPO()
	if err != nil {
		return nil, &Result{Outcome: "not_executed", Reason: "gpo_unreadable", Observed: obs,
			Detail: "the local Group Policy object could not be read: " + trim(err.Error()) + "; nothing was written"}
	}
	if raw != nil {
		entries, err := ParseRegistryPol(raw)
		if err != nil {
			return nil, &Result{Outcome: "not_executed", Reason: "gpo_unreadable", Observed: obs,
				Detail: "the local Group Policy object's Registry.pol could not be parsed (" + trim(err.Error()) + "), so whether it sets removable-storage policy is unknown; nothing was written"}
		}
		if g := gpoStorageEntries(entries); len(g) > 0 {
			obs["gpo"] = clip80(strings.Join(g, ","))
			return nil, &Result{Outcome: "refused", Reason: "gpo_managed", Observed: obs,
				Detail: "the local Group Policy object sets removable-storage policy on this computer (" + obs["gpo"] + "); change it there. Rem0te does not overwrite Group Policy; nothing was written"}
		}
	}
	all, err := readToken(o, "", ValueDenyAll)
	if errors.Is(err, errUnexpected) {
		return nil, &Result{Outcome: "refused", Reason: "unexpected_value", Observed: obs,
			Detail: "Deny_All is not a REG_DWORD of 0 or 1; nothing was written"}
	}
	if err != nil {
		return nil, &Result{Outcome: "not_executed", Reason: "registry_unreadable", Observed: obs,
			Detail: "the removable-storage policy could not be read: " + trim(err.Error()) + "; nothing was written"}
	}
	obs["denyAll"] = all
	if all == "1" && sp.Mode != "block" {
		return nil, &Result{Outcome: "refused", Reason: "deny_all_set", Observed: obs,
			Detail: "All Removable Storage classes: Deny all access (Deny_All) is set on this computer, so every class stays denied whatever is written here, and Deny_All is not Rem0te's to change; nothing was written"}
	}
	rec := loadStorageRecord(o)
	var changes []storageChange
	for _, c := range sp.Classes {
		want := StorageTarget(sp, c)
		for _, f := range []struct{ field, name, want string }{{"read", ValueDenyRead, want.Read}, {"write", ValueDenyWrite, want.Write}} {
			cur, err := readToken(o, classGUID(c), f.name)
			if errors.Is(err, errUnexpected) {
				return nil, &Result{Outcome: "refused", Reason: "unexpected_value", Observed: obs,
					Detail: c + " " + f.name + " is not a REG_DWORD of 0 or 1; nothing was written"}
			}
			if err != nil {
				return nil, &Result{Outcome: "not_executed", Reason: "registry_unreadable", Observed: obs,
					Detail: "the removable-storage policy could not be read: " + trim(err.Error()) + "; nothing was written"}
			}
			obs["before."+c+"."+f.field] = cur
			if cur == f.want {
				continue
			}
			if cur != "absent" {
				mine, ok := rec.Applied[c][f.field]
				switch {
				case !ok:
					return nil, &Result{Outcome: "refused", Reason: "set_elsewhere", Observed: obs,
						Detail: c + " " + f.name + " is " + cur + " and Rem0te did not set it (a domain Group Policy, an MDM, a script or a person did); change it where it is managed. Nothing was written"}
				case mine != cur:
					return nil, &Result{Outcome: "refused", Reason: "changed_elsewhere", Observed: obs,
						Detail: c + " " + f.name + " is " + cur + ", not the " + mine + " Rem0te set: something else has changed it since. Nothing was written"}
				}
			}
			changes = append(changes, storageChange{Class: c, Field: f.field, Name: f.name, From: cur, To: f.want})
		}
	}
	return changes, nil
}

func removableStoragePrecheck(p *Plan, o Options) *Result {
	if p.Policy.Approval != "" {
		return refuse("direct_not_allowed", "changing removable-storage policy always needs its approvers; it is never signed in direct mode")
	}
	if o.Storage == nil {
		return &Result{Outcome: "failed", Reason: "no_storage_policy", Detail: "this agent cannot change removable-storage policy here"}
	}
	sp, err := ParseStorageParams(p.Params)
	if err != nil {
		return &Result{Outcome: "refused", Reason: "params_not_allowed", Detail: err.Error()}
	}
	if _, final := decideStorage(o, sp, map[string]string{}); final != nil {
		return final
	}
	return nil
}

// ── Writing ─────────────────────────────────────────────────────────────────

func writeToken(o Options, c storageChange, tok string) error {
	sub := classGUID(c.Class)
	if _, err := StoragePolicyPath(sub, c.Name); err != nil {
		return err
	}
	switch tok {
	case "absent":
		return o.Storage.Delete(sub, c.Name)
	case "0":
		return o.Storage.Set(sub, c.Name, 0)
	case "1":
		return o.Storage.Set(sub, c.Name, 1)
	}
	return fmt.Errorf("token %q is not a value", tok)
}

func applyRemovableStorage(p *Plan, o Options) Result {
	r := started(o)
	sp, err := ParseStorageParams(p.Params) // verified already; checked again before use
	if err != nil || o.Storage == nil {
		r.Outcome, r.Reason, r.Detail = "refused", "params_not_allowed", "the parameters are outside this agent's catalog"
		return r
	}
	// Decided again, from what the computer says now.
	changes, final := decideStorage(o, sp, r.Observed)
	if final != nil {
		final.ExecutedAt, final.AgentSHA256 = r.ExecutedAt, r.AgentSHA256
		return *final
	}
	r.Observed["changed"] = fmt.Sprint(len(changes))
	if len(changes) > 0 {
		journalStep(o, p, "writing")
		for i, c := range changes {
			if err := writeToken(o, c, c.To); err != nil {
				// Put back what was already written, and say whether that held.
				back := true
				for _, d := range changes[:i] {
					if writeToken(o, d, d.From) != nil {
						back = false
					}
				}
				r.Observed["reverted"] = fmt.Sprint(back)
				r.Outcome, r.Reason, r.Detail = "failed", "write_failed", "writing "+c.Class+" "+c.Name+" failed: "+trim(err.Error())+
					map[bool]string{true: "; the values already written were put back", false: "; putting back the values already written failed too, so check the computer and reconcile"}[back]
				return r
			}
		}
	}
	journalStep(o, p, "verifying")
	ok := true
	for _, c := range sp.Classes {
		want := StorageTarget(sp, c)
		for _, f := range []struct{ field, name, want string }{{"read", ValueDenyRead, want.Read}, {"write", ValueDenyWrite, want.Write}} {
			got, err := readToken(o, classGUID(c), f.name)
			if err != nil && !errors.Is(err, errUnexpected) {
				r.Outcome, r.Reason, r.Detail = "uncertain", "unverified", "the values were written, but "+c+" "+f.name+" could not be read back ("+trim(err.Error())+"), so whether the policy is in place is unknown. Check the computer and reconcile"
				return r
			}
			if errors.Is(err, errUnexpected) {
				got = "other"
			}
			r.Observed["after."+c+"."+f.field] = got
			if got != f.want {
				ok = false
			}
		}
	}
	if !ok {
		r.Outcome, r.Reason, r.Detail = "failed", "not_effective", "the values read back are not the ones written (something else changed them, or the write did not hold); nothing more was written"
		return r
	}
	if len(changes) > 0 {
		rec := loadStorageRecord(o)
		for _, c := range changes {
			if rec.Applied[c.Class] == nil {
				rec.Applied[c.Class] = map[string]string{}
			}
			rec.Applied[c.Class][c.Field] = c.To
		}
		rec.JobID, rec.At = p.JobID, o.now().UTC().Format(time.RFC3339)
		r.Observed["recordSaved"] = fmt.Sprint(atomicWrite(storageRecordPath(o), rec) == nil)
	}
	r.Observed["effective"] = "true"
	if len(changes) == 0 {
		r.Outcome, r.Detail = "succeeded", "already in place: every value read is already what "+sp.Mode+" sets; nothing was written"
		return r
	}
	r.Outcome, r.Detail = "succeeded", fmt.Sprintf("%s applied to %s: %d value(s) written and every value read back as set", sp.Mode, strings.Join(sp.Classes, ", "), len(changes))
	return r
}

// removableStorageInterrupted says what the plan's values are now. It reads only.
func removableStorageInterrupted(params map[string]any, o Options) map[string]string {
	sp, err := ParseStorageParams(params)
	if err != nil || o.Storage == nil {
		return nil
	}
	out := map[string]string{"mode": sp.Mode}
	for _, c := range sp.Classes {
		for _, f := range []struct{ field, name string }{{"read", ValueDenyRead}, {"write", ValueDenyWrite}} {
			t, err := readToken(o, classGUID(c), f.name)
			if err != nil {
				t = "unknown"
			}
			out["now."+c+"."+f.field] = t
		}
	}
	return out
}

// DecideRemovableStorage is the read-only decision for params on this
// computer: the number of values it would write, or the Result that would
// end the job before anything is written. It never writes (the Windows lab's
// dry run, TestLabRemovableStorageDryRun, uses it).
func DecideRemovableStorage(o Options, params map[string]any) (int, map[string]string, *Result) {
	sp, err := ParseStorageParams(params)
	if err != nil || o.Storage == nil {
		return 0, nil, refuse("params_not_allowed", "no policy access, or parameters outside the catalog")
	}
	obs := map[string]string{}
	changes, final := decideStorage(o, sp, obs)
	return len(changes), obs, final
}
