package pve_test

import (
	"context"
	"strings"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/pve"
)

// 0.276 (§281): backup evidence from transcribed fixtures (SIMULATED).

func guestOf(b *pve.Backups, kind string, vmid int) *pve.GuestBackup {
	for i := range b.Guests {
		if b.Guests[i].Kind == kind && b.Guests[i].VMID == vmid {
			return &b.Guests[i]
		}
	}
	return nil
}

func TestBackupEvidence(t *testing.T) {
	h, run := load(t, "cluster3")
	d := pve.Discover(context.Background(), h, opts)
	if len(d.Errors) != 0 {
		t.Fatalf("errors: %+v", d.Errors)
	}
	b := d.Backups
	if b == nil || !b.Complete || len(b.Storages) != 2 || b.Storages[0].ID != "local" || b.Storages[1].ID != "pbs" || b.Storages[1].Type != "pbs" || !*b.Storages[1].Shared || !b.Storages[1].Read {
		t.Fatalf("storages: %+v", b)
	}
	// Templates are not listed; every other guest is, cluster-wide.
	if len(b.Guests) != 5 || guestOf(b, "lxc", 202) != nil {
		t.Fatalf("guests: %+v", b.Guests)
	}
	vm100 := guestOf(b, "qemu", 100)
	if vm100.Backups != 1 || *vm100.LastBackupAt != "2026-12-21T02:00:00.000Z" || *vm100.LastBackupStorage != "pbs" || *vm100.LastVerification != "ok" || *vm100.LastVerifiedAt != "2026-12-21T02:00:00.000Z" {
		t.Fatalf("vm 100: %+v", vm100)
	}
	// Its snapshot is a snapshot, not a backup: counted apart.
	if *vm100.Snapshots != 1 || *vm100.LastSnapshotAt != "2026-12-18T02:00:00.000Z" {
		t.Fatalf("vm 100 snapshots: %+v", vm100)
	}
	// The newest backup of 101 failed verification; the one before it passed: verified is the older time.
	vm101 := guestOf(b, "qemu", 101)
	if vm101.Backups != 2 || *vm101.LastBackupAt != "2026-12-21T02:05:00.000Z" || *vm101.LastVerification != "failed" || *vm101.LastVerifiedAt != "2026-12-20T02:00:00.000Z" {
		t.Fatalf("vm 101: %+v", vm101)
	}
	// 102 has none, and no job covers it.
	vm102 := guestOf(b, "qemu", 102)
	if vm102.Backups != 0 || vm102.LastBackupAt != nil || len(b.NotCovered) != 1 || b.NotCovered[0] != 102 {
		t.Fatalf("vm 102: %+v, not covered %v", vm102, b.NotCovered)
	}
	// 200: on local (vzdump) and PBS; the newest wins; its mp0 is left out of backups.
	ct200 := guestOf(b, "lxc", 200)
	if ct200.Backups != 2 || *ct200.LastBackupStorage != "local" || ct200.LastVerification != nil || *ct200.LastVerifiedAt != "2026-12-14T02:10:00.000Z" || strings.Join(ct200.ExcludedVolumes, ",") != "mp0" {
		t.Fatalf("ct 200: %+v", ct200)
	}
	// 201 is on pve2: its backups are on the shared PBS, its snapshots are not read from pve1.
	ct201 := guestOf(b, "lxc", 201)
	if ct201.Backups != 1 || ct201.Snapshots != nil || ct201.LastVerification != nil {
		t.Fatalf("ct 201: %+v", ct201)
	}
	for _, a := range ran(run) {
		if strings.Contains(a, "snapshot") && !strings.HasPrefix(a, "/usr/bin/pvesh get ") {
			t.Fatalf("discovery ran %q", a)
		}
	}
}

func TestBackupEvidenceIncompleteIsNotMissing(t *testing.T) {
	h, _ := load(t, "backup-pbs-down")
	d := pve.Discover(context.Background(), h, opts)
	b := d.Backups
	if b == nil || b.Complete || b.Storages[1].Read {
		t.Fatalf("an unreadable PBS leaves the evidence incomplete: %+v", b)
	}
	found := false
	for _, e := range d.Errors {
		found = found || (e.Code == "backup_content_unreadable" && strings.Contains(e.Message, "pbs"))
	}
	if !found {
		t.Fatalf("errors: %+v", d.Errors)
	}
	// vm 100 is only on PBS: no backup found, but the evidence is incomplete (the portal says unknown, not missing).
	if g := guestOf(b, "qemu", 100); g.Backups != 0 || g.LastBackupAt != nil {
		t.Fatalf("vm 100: %+v", g)
	}
}

func TestSnapshotTakesOneNamedSnapshotAndVerifiesIt(t *testing.T) {
	h, run := load(t, "cluster3-snap")
	r := pve.Snapshot(context.Background(), h, pve.SnapshotParams{Node: "pve1", Kind: "lxc", VMID: "200", Name: "rem0te-g2-1"})
	if r.Outcome != "succeeded" || r.Snapshot == nil || !r.Snapshot.Verified || r.Snapshot.Name != "rem0te-g2-1" {
		t.Fatalf("%+v", r)
	}
	var changes []string
	for _, a := range ran(run) {
		if !strings.HasPrefix(a, "/usr/bin/pvesh get ") {
			changes = append(changes, a)
		}
	}
	if strings.Join(changes, "|") != "/usr/sbin/pct snapshot 200 rem0te-g2-1" {
		t.Fatalf("ran %v", changes)
	}
	h, run = load(t, "cluster3-snap")
	if r := pve.Snapshot(context.Background(), h, pve.SnapshotParams{Node: "pve1", Kind: "qemu", VMID: "101", Name: "rem0te-g1-1"}); r.Outcome != "succeeded" {
		t.Fatalf("vm: %+v", r)
	}
	_ = run
}

func TestSnapshotRefusals(t *testing.T) {
	cases := []struct {
		scn  string
		p    pve.SnapshotParams
		want string
	}{
		{"cluster3", pve.SnapshotParams{Node: "pve2", Kind: "lxc", VMID: "200", Name: "rem0te-g1-1"}, "not_this_node"},
		{"cluster3", pve.SnapshotParams{Node: "pve1", Kind: "lxc", VMID: "202", Name: "rem0te-g1-1"}, "guest_template"},
		{"ct-migrated", pve.SnapshotParams{Node: "pve1", Kind: "lxc", VMID: "201", Name: "rem0te-g1-1"}, "guest_not_on_this_node"},
		{"cluster3", pve.SnapshotParams{Node: "pve1", Kind: "lxc", VMID: "200", Name: "pre-upgrade"}, "params_not_allowed"},
		// The snapshot list after taking it names it already: a second request of the same name is refused, never overwritten.
		{"cluster3-snap-again", pve.SnapshotParams{Node: "pve1", Kind: "lxc", VMID: "200", Name: "rem0te-g2-1"}, "snapshot_exists"},
		// 0.305.2 (pm.pve-snapshot-space-check): a thin pool with under 15% of its metadata free, or one not read, refuses.
		{"thin-full", pve.SnapshotParams{Node: "pve1", Kind: "qemu", VMID: "102", Name: "rem0te-g1-1"}, "snapshot_space_low"},
		{"thin-unread", pve.SnapshotParams{Node: "pve1", Kind: "qemu", VMID: "102", Name: "rem0te-g1-1"}, "snapshot_space_unknown"},
	}
	for _, c := range cases {
		h, run := load(t, c.scn)
		r := pve.Snapshot(context.Background(), h, c.p)
		if r.Outcome != "refused" || r.Reason != c.want {
			t.Errorf("%s %+v: %+v", c.scn, c.p, r)
		}
		for _, a := range ran(run) {
			if strings.Contains(a, " snapshot ") && !strings.HasPrefix(a, "/usr/bin/pvesh") {
				t.Errorf("%s: ran %q", c.scn, a)
			}
		}
	}
}

// 0.305.2 (pm.pve-snapshot-space-check): the space rule itself, at its edges.
func TestSnapshotSpaceRule(t *testing.T) {
	G := int64(1 << 30)
	n := func(v int64) *int64 { return &v }
	yes, no := true, false
	sp := &pve.Space{Storages: []pve.StorageSpace{
		{ID: "rbd", Type: "rbd", Active: &yes, Shared: &yes, AvailBytes: n(15 * G), TotalBytes: n(100 * G)},
		{ID: "low", Type: "rbd", Active: &yes, Shared: &yes, AvailBytes: n(149 * G / 10), TotalBytes: n(100 * G)},
		{ID: "off", Type: "rbd", Active: &no, Shared: &yes, AvailBytes: n(90 * G), TotalBytes: n(100 * G)},
		{ID: "thin", Type: "lvmthin", Active: &yes, Shared: &no, AvailBytes: n(90 * G), TotalBytes: n(100 * G), Thin: &pve.ThinPool{DataSize: n(100 * G), DataUsed: n(10 * G), MetaSize: n(G), MetaUsed: n(G * 86 / 100)}},
		{ID: "nothin", Type: "lvmthin", Active: &yes, Shared: &no, AvailBytes: n(90 * G), TotalBytes: n(100 * G)},
	}}
	code := func(r *pve.Refusal) string {
		if r == nil {
			return ""
		}
		return r.Code
	}
	for _, c := range []struct {
		st    []string
		paths int
		want  string
	}{
		{[]string{"rbd"}, 0, ""}, {[]string{"low"}, 0, "snapshot_space_low"}, {[]string{"off"}, 0, "snapshot_space_unknown"},
		{[]string{"thin"}, 0, "snapshot_space_low"}, {[]string{"nothin"}, 0, "snapshot_space_unknown"}, {[]string{"gone"}, 0, "snapshot_space_unknown"},
		{[]string{"rbd"}, 1, "snapshot_space_unknown"}, {nil, 0, "snapshot_space_unknown"}, {[]string{"rbd", "low"}, 0, "snapshot_space_low"},
	} {
		if got := code(pve.SnapshotSpaceRefusal(sp, c.st, c.paths, "vm 100")); got != c.want {
			t.Errorf("%v %d: %q, want %q", c.st, c.paths, got, c.want)
		}
	}
	if code(pve.SnapshotSpaceRefusal(nil, []string{"rbd"}, 0, "vm 100")) != "snapshot_space_unknown" {
		t.Error("no space read must refuse")
	}
}
