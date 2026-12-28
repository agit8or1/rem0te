package pve

import (
	"context"
	"encoding/json"
	"time"
)

// A snapshot before patching (0.276, §282, pve.pre-patch-snapshot): one
// named snapshot of one guest on this node, `pct snapshot <ctid> <name>` or
// `qm snapshot <vmid> <name>` (checkArgv's only snapshot shapes; the name is
// always rem0te-g<generation>-<n>). It adds a recovery point and nothing
// else. Nothing in this package rolls a guest back to a snapshot, deletes
// one or restores a backup: there is no argv for it, and no action asks for
// one (the owner's rule: never restore automatically, never delete recovery
// points).
//
// It is taken only when the guest is on this node, is not a template and is
// not locked (a backup, a migration or another snapshot holds it), when each
// of its storages and thin pools keeps SnapshotMinFreePercent free (0.305.2,
// space.go; not known refuses), and when no snapshot of that name exists. It is never killed once started: an
// interrupted snapshot leaves the guest locked. It succeeds only when the
// node's own snapshot list then names it.

// SnapshotParams is linux.pve.snapshot@1's: the node, the guest and the name.
type SnapshotParams struct {
	Node string
	Kind string
	VMID string
	Name string
}

// SnapshotFact is what the snapshot result says.
type SnapshotFact struct {
	Kind     string `json:"kind"`
	VMID     string `json:"vmid"`
	Name     string `json:"name"`
	TakenAt  string `json:"takenAt"`
	Verified bool   `json:"verified"`
}

// SnapshotResult is the step's outcome.
type SnapshotResult struct {
	Outcome  string
	Reason   string
	Detail   string
	Snapshot *SnapshotFact
}

// SnapshotTimeout bounds a snapshot (it is not killed at the bound: see Run's Install).
const SnapshotTimeout = 30 * time.Minute

// Snapshot takes the snapshot, or says why not.
func Snapshot(ctx context.Context, h Host, p SnapshotParams) SnapshotResult {
	refuse := func(code, detail string) SnapshotResult {
		return SnapshotResult{Outcome: "refused", Reason: code, Detail: detail}
	}
	if (p.Kind != "lxc" && p.Kind != "qemu") || !ValidVMID(p.VMID) || !ValidNode(p.Node) || !ValidSnapName(p.Name) {
		return refuse("params_not_allowed", "not a guest and snapshot name this worker takes")
	}
	node, r := LocalNode(ctx, h)
	if r != nil {
		return refuse(r.Code, r.Message)
	}
	if node != p.Node {
		return refuse("not_this_node", "this worker is "+node+", not "+p.Node)
	}
	c, err := pveshGet(h.Sys, "/nodes/"+node+"/"+p.Kind+"/"+p.VMID+"/config")
	out, msg := run(ctx, h.Run, c, err)
	if msg != "" {
		return refuse("guest_not_on_this_node", p.Kind+" "+p.VMID+" is not on "+node+" (moved to another node, or removed): "+clip(msg))
	}
	var cf map[string]any
	if json.Unmarshal(out, &cf) != nil {
		return refuse("discovery_failed", "the guest's configuration does not parse")
	}
	if t := jbool(cf["template"]); t != nil && *t {
		return refuse("guest_template", p.Kind+" "+p.VMID+" is a template")
	}
	if l := jstr(cf["lock"]); l != "" {
		return refuse("guest_locked", p.Kind+" "+p.VMID+" is locked ("+clean(l)+"): a backup, migration or snapshot holds it")
	}
	// 0.305.2 (pm.pve-snapshot-space-check): the guest's storages and thin pools, read now, must each keep
	// SnapshotMinFreePercent free; anything not known refuses (space.go).
	storages, paths := guestVolumes(cf)
	sp, _ := ReadSpace(ctx, h.Sys, h.Run, node, h.now())
	if r := SnapshotSpaceRefusal(sp, storages, paths, p.Kind+" "+p.VMID); r != nil {
		return refuse(r.Code, r.Message)
	}
	before, why := GuestSnapshots(ctx, h, node, p.Kind, p.VMID)
	if why != "" {
		return refuse("discovery_failed", "the guest's snapshots could not be read: "+clip(why))
	}
	for _, n := range before {
		if n == p.Name {
			return refuse("snapshot_exists", "a snapshot named "+p.Name+" already exists: nothing is overwritten")
		}
	}
	tool := ToolPct
	if p.Kind == "qemu" {
		tool = ToolQm
	}
	cmd, err := command(h.Sys, tool, SnapshotTimeout, "snapshot", p.VMID, p.Name)
	if err != nil {
		return SnapshotResult{Outcome: "failed", Reason: "no_tool", Detail: err.Error()}
	}
	// Never killed once started: an interrupted snapshot leaves the guest locked.
	cmd.Install = true
	takenAt := h.now().UTC().Format("2006-01-02T15:04:05.000Z")
	res := h.Run.Run(ctx, cmd)
	if res.Err != nil || res.Exit != 0 {
		d := string(res.Stderr)
		if res.Err != nil {
			d = res.Err.Error()
		}
		return SnapshotResult{Outcome: "failed", Reason: "snapshot_failed", Detail: clip(d)}
	}
	after, why := GuestSnapshots(ctx, h, node, p.Kind, p.VMID)
	fact := &SnapshotFact{Kind: p.Kind, VMID: p.VMID, Name: p.Name, TakenAt: takenAt}
	if why != "" {
		return SnapshotResult{Outcome: "failed", Reason: "snapshot_not_verified", Detail: "the snapshot list could not be read afterwards: " + clip(why), Snapshot: fact}
	}
	for _, n := range after {
		if n == p.Name {
			fact.Verified = true
			return SnapshotResult{Outcome: "succeeded", Detail: p.Kind + " " + p.VMID + ": snapshot " + p.Name + " taken and listed on " + node, Snapshot: fact}
		}
	}
	return SnapshotResult{Outcome: "failed", Reason: "snapshot_not_verified", Detail: "the command ended but the node's snapshot list does not name " + p.Name, Snapshot: fact}
}
