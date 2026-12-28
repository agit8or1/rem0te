package pve

import (
	"sort"
	"strings"
)

// The cluster safety rules (0.275, §279). The portal holds the same rules
// (proxmox/pve-model.ts clusterRefusals) and decides from the latest signed
// discovery before it asks for a step; the worker decides again here from a
// discovery it makes the moment the step runs, so a cluster that changed
// since is refused on the node. Unknown always refuses.

// Purposes a check is made for.
const (
	PurposeEnter  = "enter"
	PurposeReboot = "reboot"
	PurposeExit   = "exit"
)

// Refusal is one failed safety rule.
type Refusal struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// UnresolvedHA are HA states a person must resolve first.
var UnresolvedHA = map[string]bool{"error": true, "fence": true, "recovery": true}

// InMaintenance reports whether a node's HA local resource manager is in
// maintenance mode (nil when it cannot be told).
func InMaintenance(n *Node) *bool {
	if n == nil || n.LRM == nil {
		return nil
	}
	return ptr(strings.HasPrefix(*n.LRM, "maintenance"))
}

func fatalErrors(d *Discovery) bool {
	for _, e := range d.Errors {
		switch e.Code {
		case "not_proxmox", "cluster_status_unreadable", "local_node_unknown", "guests_unreadable":
			return true
		}
	}
	return false
}

// Safety returns every rule the cluster breaks for this purpose on this
// node; none means it may go ahead. downtime: people authorized downtime
// (a standalone node's guests stop when it reboots).
func Safety(d *Discovery, node, purpose string, downtime bool) []Refusal {
	var out []Refusal
	add := func(code, msg string) { out = append(out, Refusal{code, msg}) }
	if fatalErrors(d) {
		add("discovery_failed", "the cluster could not be read, so nothing about its safety is known")
		return out
	}
	n := d.NodeOf(node)
	if n == nil {
		add("node_unknown", "the cluster does not list "+node)
		return out
	}
	if d.Cluster == nil {
		// A standalone host: no quorum to keep, but its guests stop with it.
		if purpose != PurposeExit && !downtime {
			add("standalone_needs_downtime", "this is a standalone Proxmox VE host: its guests stop while it is maintained, so its maintenance needs an explicit downtime authorization")
		}
	} else {
		c := d.Cluster
		switch {
		case c.Quorate == nil:
			add("quorum_unknown", "whether the cluster is quorate could not be read")
		case !*c.Quorate:
			add("not_quorate", "the cluster is not quorate")
		}
		if len(d.Nodes) == 2 && (c.QDevice == nil || !*c.QDevice) {
			add("two_node_no_qdevice", "a two-node cluster without a QDevice loses quorum when one node goes down: Rem0te never maintains one (add a QDevice first)")
		}
		if purpose != PurposeExit {
			var off []string
			for _, o := range d.Nodes {
				if o.Name != node && (o.Online == nil || !*o.Online) {
					off = append(off, o.Name)
				}
			}
			if len(off) > 0 {
				sort.Strings(off)
				add("node_offline", "other nodes are offline or unknown: "+strings.Join(off, ", "))
			}
			// Quorum with this node offline, counted from votes, never from node counts.
			switch {
			case c.TotalVotes == nil || n.Votes == nil || (c.Quorum == nil && c.ExpectedVotes == nil):
				add("votes_unknown", "the votes could not be read, so quorum without this node cannot be shown")
			default:
				q := 0
				if c.Quorum != nil {
					q = *c.Quorum
				} else {
					q = *c.ExpectedVotes/2 + 1
				}
				if *c.TotalVotes-*n.Votes < q {
					add("quorum_without_node", "without "+node+" the cluster would have "+itoa(*c.TotalVotes-*n.Votes)+" of the "+itoa(q)+" votes quorum needs")
				}
			}
		} else if n.Online == nil || !*n.Online {
			add("node_not_back", node+" is not online in the cluster")
		}
		if d.HA == nil {
			add("ha_unknown", "the HA manager's state could not be read")
		} else {
			switch {
			case d.HA.Quorum == nil:
				add("ha_unknown", "the HA manager's quorum could not be read")
			case *d.HA.Quorum != "ok":
				add("ha_quorum_lost", "the HA manager reports no quorum")
			}
			var bad []string
			for _, r := range d.HA.Resources {
				if UnresolvedHA[r.State] {
					bad = append(bad, r.SID+" ("+r.State+")")
				}
			}
			if len(bad) > 0 {
				add("ha_unresolved", "HA resources need a person first: "+strings.Join(bad, ", "))
			}
			if purpose == PurposeEnter {
				for _, o := range d.Nodes {
					if m := InMaintenance(&o); o.Name != node && m != nil && *m {
						add("another_node_in_maintenance", o.Name+" is already in maintenance mode: one node at a time")
					}
				}
			}
		}
	}
	if d.Ceph != nil {
		switch {
		case d.Ceph.Health == nil:
			add("ceph_unknown", "Ceph is configured but its health could not be read")
		case *d.Ceph.Health != "HEALTH_OK":
			add("ceph_not_healthy", "Ceph reports "+*d.Ceph.Health+checks(d.Ceph.Checks))
		}
		if d.Ceph.PGsTotal == nil || d.Ceph.PGsActiveClean == nil {
			add("ceph_unknown", "Ceph's placement groups could not be read")
		} else if *d.Ceph.PGsActiveClean != *d.Ceph.PGsTotal {
			add("ceph_pgs_not_clean", itoa(*d.Ceph.PGsTotal-*d.Ceph.PGsActiveClean)+" placement group(s) are not active+clean")
		}
	}
	if purpose == PurposeEnter {
		if d.Tasks == nil {
			add("tasks_unknown", "running migrations and backups could not be read")
		} else {
			if len(d.Tasks.Migrations) > 0 {
				add("migration_running", "a migration is running in the cluster")
			}
			for _, b := range d.Tasks.Backups {
				if b.Node == node {
					add("backup_running", "a backup is running on "+node)
					break
				}
			}
		}
	}
	return out
}

func checks(cs []string) string {
	if len(cs) == 0 {
		return ""
	}
	return " (" + strings.Join(cs, ", ") + ")"
}

// Move is one guest moved off a node (or back).
type Move struct {
	Kind string `json:"kind"`
	VMID int    `json:"vmid"`
	From string `json:"from"`
	To   string `json:"to"`
}

// Guest policies (closed lists, the catalog's too).
const (
	VMMigrate       = "migrate"
	VMOperator      = "operator"
	CTMigrateReboot = "migrate_restart"
	CTOperator      = "operator"
)

// Evacuation decides how a node is emptied before maintenance: each running
// guest that HA does not manage is moved to the online node with the most
// free memory that has room for it (VMs online; containers by a restart
// migration, which is downtime, only when people authorized it), or, under
// the operator policy, must already be gone. HA-managed guests are left to
// the HA manager's maintenance mode, but counted against the room left.
func Evacuation(d *Discovery, node, vmPolicy, ctPolicy string, downtime bool) ([]Move, []Refusal) {
	var out []Refusal
	add := func(code, msg string) { out = append(out, Refusal{code, msg}) }
	if d.Cluster == nil {
		return nil, nil // a standalone host is maintained with its guests down (downtime)
	}
	free := map[string]int64{}
	cpus := map[string]int{}
	var names []string
	for _, o := range d.Nodes {
		if o.Name == node || o.Online == nil || !*o.Online {
			continue
		}
		if m := InMaintenance(&o); m != nil && *m {
			continue
		}
		if o.MaxMem == nil || o.Mem == nil {
			add("capacity_unknown", "the free memory of "+o.Name+" could not be read")
			continue
		}
		// 0.305.3 (pm.pve-capacity-beyond-memory): and its CPUs.
		if o.MaxCPU == nil {
			add("capacity_unknown", "the CPUs of "+o.Name+" could not be read")
			continue
		}
		free[o.Name] = *o.MaxMem - *o.Mem
		cpus[o.Name] = *o.MaxCPU
		names = append(names, o.Name)
	}
	sort.Strings(names)
	type want struct {
		g     Guest
		ha    bool
		bytes int64
		cpu   int
	}
	var ws []want
	var operator, locked, noDowntime, local []string
	for _, g := range d.Guests {
		if g.Node != node || g.Status != "running" || g.Template {
			continue
		}
		label := g.Kind + " " + itoa(g.VMID)
		if g.Lock != nil {
			locked = append(locked, label+" ("+*g.Lock+")")
			continue
		}
		_, ha := d.HAManaged(g.Kind, g.VMID)
		if !ha {
			if (g.Kind == "qemu" && vmPolicy != VMMigrate) || (g.Kind == "lxc" && ctPolicy != CTMigrateReboot) {
				operator = append(operator, label)
				continue
			}
			if g.Kind == "lxc" && !downtime {
				noDowntime = append(noDowntime, label)
				continue
			}
		}
		if g.MaxMem == nil {
			add("capacity_unknown", "the memory of "+label+" could not be read")
			continue
		}
		if g.MaxCPU == nil {
			add("capacity_unknown", "the vCPUs of "+label+" could not be read")
			continue
		}
		// 0.305.3: a guest with a volume on storage only this node has (or a host path) cannot migrate. Known
		// only from the node's own discovery, which reads its guests' configuration; the node decides at the step.
		if d.Node == node {
			isLocal, ok := false, false
			if g.Detail != nil && g.Detail.Storages != nil {
				isLocal, ok = LocalStorage(d.Space, g.Detail.Storages, g.Detail.PathVolumes)
			}
			if !ok {
				add("capacity_unknown", "the storages of "+label+" could not be read")
				continue
			}
			if isLocal {
				local = append(local, label)
				continue
			}
		}
		ws = append(ws, want{g, ha, *g.MaxMem, *g.MaxCPU})
	}
	if len(locked) > 0 {
		add("guest_locked", "guests on "+node+" are locked (a backup, snapshot or migration): "+strings.Join(locked, ", "))
	}
	if len(operator) > 0 {
		add("operator_evacuation_incomplete", "under the operator policy these guests must be moved off "+node+" first: "+strings.Join(operator, ", "))
	}
	if len(noDowntime) > 0 {
		add("ct_downtime_not_authorized", "moving a running container restarts it (downtime), which was not authorized: "+strings.Join(noDowntime, ", "))
	}
	if len(local) > 0 {
		add("guest_on_local_storage", "these guests have a volume on storage only "+node+" has, or on a host path, and cannot migrate: "+strings.Join(local, ", "))
	}
	sort.SliceStable(ws, func(i, j int) bool { return ws[i].bytes > ws[j].bytes })
	var moves []Move
	var nowhere, noCPU []string
	for _, w := range ws {
		best, fits := "", false
		for _, nm := range names {
			// 0.305.3: a hard limit, no load threshold: a node with fewer CPUs than the guest's vCPUs is never a target.
			if cpus[nm] < w.cpu {
				continue
			}
			fits = true
			if free[nm] >= w.bytes+w.bytes/10 && (best == "" || free[nm] > free[best]) {
				best = nm
			}
		}
		if !fits {
			noCPU = append(noCPU, w.g.Kind+" "+itoa(w.g.VMID))
			continue
		}
		if best == "" {
			nowhere = append(nowhere, w.g.Kind+" "+itoa(w.g.VMID))
			continue
		}
		free[best] -= w.bytes
		if !w.ha {
			moves = append(moves, Move{Kind: w.g.Kind, VMID: w.g.VMID, From: node, To: best})
		}
	}
	if len(nowhere) > 0 {
		add("insufficient_capacity", "the other nodes have no room (with 10% headroom) for: "+strings.Join(nowhere, ", "))
	}
	if len(noCPU) > 0 {
		add("insufficient_cpu", "no other node has as many CPUs as these guests have vCPUs: "+strings.Join(noCPU, ", "))
	}
	sort.Slice(moves, func(i, j int) bool { return moves[i].VMID < moves[j].VMID })
	return moves, out
}

// RunningOn lists the guests still running on a node.
func RunningOn(d *Discovery, node string) []string {
	var out []string
	for _, g := range d.Guests {
		if g.Node == node && g.Status == "running" {
			out = append(out, g.Kind+" "+itoa(g.VMID))
		}
	}
	return out
}
