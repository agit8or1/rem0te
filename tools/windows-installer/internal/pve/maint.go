package pve

import (
	"context"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// The node-maintenance steps of a rolling maintenance (0.275, §279). Each
// is one signed plan; the portal's orchestrator asks for them one node at a
// time and never past a failed one. Each step makes its own discovery
// first and refuses, changing nothing, on any failed safety rule.
//
//	enter:  HA maintenance mode on (`ha-manager crm-command node-maintenance
//	        enable`, which the HA manager evacuates HA guests for), then each
//	        running guest HA does not manage moved per the plan's policy
//	        (`qm migrate <vmid> <node> --online 1`; `pct migrate <ctid> <node>
//	        --restart 1` only when downtime was authorized), then a bounded
//	        wait until nothing runs on the node. Anything left is a failure;
//	        the node stays in maintenance mode for a person.
//	reboot: (NodeReboot) only while the node is in maintenance mode with
//	        nothing running on it, a warned `shutdown -r`.
//	exit:   the node is back (online, a new boot id, the expected kernel,
//	        its cluster services active), Ceph has recovered (bounded wait),
//	        quorum and HA are sound; then maintenance mode off and the guests
//	        it moved moved back.
//
// Never: quorum votes changed, fencing disabled, a node's corosync
// touched, a guest stopped or started, a stopped guest migrated.

// StepParams are a plan's, checked by internal/action.
type StepParams struct {
	Step               string
	Cluster            string // "" for a standalone host
	Node               string
	VMPolicy           string
	CTPolicy           string
	Downtime           bool
	ExpectedKernel     string
	BootIDBefore       string
	Restore            []Move
	RebootGraceMinutes int
}

// MoveResult is one migration this step ran.
type MoveResult struct {
	Move
	OK    bool    `json:"ok"`
	Error *string `json:"error"`
}

// StepResult is what a step did. Discovery is the last one it made (the
// worker signs and posts it).
type StepResult struct {
	Outcome   string
	Reason    string
	Detail    string
	Refusals  []Refusal
	Moved     []MoveResult
	Remaining []string
	BootID    string
	Kernel    string
	Discovery *Discovery
}

func (h Host) sleep(d time.Duration) {
	if h.Sleep != nil {
		h.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (h Host) poll() time.Duration {
	if h.Poll > 0 {
		return h.Poll
	}
	return 15 * time.Second
}

func dur(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

// BootID and Kernel read this node's own.
func BootID(s linuxpkg.System) string { return readTrim(s, "/proc/sys/kernel/random/boot_id") }
func Kernel(s linuxpkg.System) string { return readTrim(s, "/proc/sys/kernel/osrelease") }

func readTrim(s linuxpkg.System, p string) string {
	b, err := s.ReadFile(p)
	if err != nil {
		return ""
	}
	return clean(string(b))
}

func refused(code, detail string, rs []Refusal, d *Discovery) StepResult {
	return StepResult{Outcome: "refused", Reason: code, Detail: detail, Refusals: rs, Discovery: d}
}

func joinRefusals(rs []Refusal) string {
	parts := make([]string, 0, len(rs))
	for _, r := range rs {
		parts = append(parts, r.Message)
	}
	s := strings.Join(parts, "; ")
	if len(s) > 440 {
		s = s[:440] + "…"
	}
	return s
}

// identify checks the step names this node and its cluster as discovered.
func identify(d *Discovery, p StepParams) *StepResult {
	if fatalErrors(d) {
		r := refused("discovery_failed", "the cluster could not be read: "+joinErrs(d), nil, d)
		return &r
	}
	if d.Node != p.Node {
		r := refused("wrong_node", "this plan names "+p.Node+" but this worker runs on "+d.Node, nil, d)
		return &r
	}
	have := ""
	if d.Cluster != nil {
		have = d.Cluster.Name
	}
	if have != p.Cluster {
		r := refused("wrong_cluster", "this plan names cluster \""+p.Cluster+"\" but this node is in \""+have+"\"", nil, d)
		return &r
	}
	return nil
}

func joinErrs(d *Discovery) string {
	var p []string
	for _, e := range d.Errors {
		p = append(p, e.Code)
	}
	return strings.Join(p, ", ")
}

func (h Host) runPve(ctx context.Context, t linuxpkg.Tool, timeout time.Duration, args ...string) string {
	c, err := command(h.Sys, t, timeout, args...)
	_, msg := run(ctx, h.Run, c, err)
	return msg
}

// Enter puts this node into maintenance (see the package comment).
func Enter(ctx context.Context, h Host, o Options, p StepParams) StepResult {
	d := Discover(ctx, h, o)
	if r := identify(&d, p); r != nil {
		return *r
	}
	rs := Safety(&d, p.Node, PurposeEnter, p.Downtime)
	moves, rs2 := Evacuation(&d, p.Node, p.VMPolicy, p.CTPolicy, p.Downtime)
	rs = append(rs, rs2...)
	if len(rs) > 0 {
		return refused(rs[0].Code, joinRefusals(rs), rs, &d)
	}
	res := StepResult{Moved: []MoveResult{}, Remaining: []string{}, BootID: BootID(h.Sys), Kernel: Kernel(h.Sys)}
	if d.Cluster == nil {
		// A standalone host: its guests stop when it reboots, which people authorized.
		res.Outcome, res.Detail, res.Discovery = "succeeded", "standalone host: nothing to evacuate; its guests stop with the authorized downtime", &d
		res.Remaining = RunningOn(&d, p.Node)
		return res
	}
	if d.HA != nil {
		if msg := h.runPve(ctx, ToolHaManager, 2*time.Minute, "crm-command", "node-maintenance", "enable", p.Node); msg != "" {
			res.Outcome, res.Reason, res.Detail, res.Discovery = "failed", "maintenance_enable_failed", "ha-manager could not put the node into maintenance mode: "+msg, &d
			return res
		}
	}
	for _, m := range moves {
		mr := MoveResult{Move: m, OK: true}
		var msg string
		if m.Kind == "qemu" {
			msg = h.runPve(ctx, ToolQm, 2*time.Hour, "migrate", itoa(m.VMID), m.To, "--online", "1")
		} else {
			msg = h.runPve(ctx, ToolPct, 2*time.Hour, "migrate", itoa(m.VMID), m.To, "--restart", "1")
		}
		if msg != "" {
			mr.OK, mr.Error = false, ptr(clip(msg))
		}
		res.Moved = append(res.Moved, mr)
		if !mr.OK {
			after := Discover(ctx, h, o)
			res.Outcome, res.Reason, res.Discovery = "failed", "migration_failed", &after
			res.Detail = m.Kind + " " + itoa(m.VMID) + " could not be moved to " + m.To + "; the node stays in maintenance mode and nothing further was moved: " + *mr.Error
			res.Remaining = RunningOn(&after, p.Node)
			return res
		}
	}
	// The HA manager moves its own guests on its own schedule: wait, bounded.
	deadline := h.now().Add(dur(h.EvacWait, 40*time.Minute))
	for {
		after := Discover(ctx, h, o)
		left := RunningOn(&after, p.Node)
		if after.Guests != nil && len(left) == 0 {
			res.Outcome, res.Discovery = "succeeded", &after
			res.Detail = "in maintenance mode with nothing running; " + itoa(len(res.Moved)) + " guest(s) moved by Rem0te, the rest by the HA manager"
			return res
		}
		if !h.now().Before(deadline) {
			res.Outcome, res.Reason, res.Discovery, res.Remaining = "failed", "evacuation_incomplete", &after, left
			res.Detail = "guests still run on " + p.Node + " (" + strings.Join(left, ", ") + "); the node stays in maintenance mode for a person"
			return res
		}
		h.sleep(h.poll())
	}
}

// NodeRebootRefusals decides whether this node may reboot now.
func NodeRebootRefusals(d *Discovery, p StepParams) []Refusal {
	rs := Safety(d, p.Node, PurposeReboot, p.Downtime)
	if d.Cluster != nil {
		if m := InMaintenance(d.NodeOf(p.Node)); d.HA != nil && (m == nil || !*m) {
			rs = append(rs, Refusal{"not_in_maintenance", p.Node + " is not in HA maintenance mode: enter maintenance first"})
		}
		if left := RunningOn(d, p.Node); len(left) > 0 {
			rs = append(rs, Refusal{"guests_running", "guests still run on " + p.Node + ": " + strings.Join(left, ", ")})
		}
	}
	return rs
}

// NodeReboot schedules this node's warned reboot (linuxpkg's shutdown argv
// and fixed message) after the checks.
func NodeReboot(ctx context.Context, h Host, o Options, p StepParams) StepResult {
	d := Discover(ctx, h, o)
	if r := identify(&d, p); r != nil {
		return *r
	}
	if rs := NodeRebootRefusals(&d, p); len(rs) > 0 {
		return refused(rs[0].Code, joinRefusals(rs), rs, &d)
	}
	res := StepResult{Moved: []MoveResult{}, Remaining: []string{}, BootID: BootID(h.Sys), Kernel: Kernel(h.Sys), Discovery: &d}
	if res.BootID == "" {
		res.Outcome, res.Reason, res.Detail = "refused", "boot_id_unknown", "this node's boot id cannot be read, so its return could not be checked: not rebooted"
		return res
	}
	if err := linuxpkg.ScheduleReboot(ctx, h.Sys, h.PkgRun, p.RebootGraceMinutes); err != nil {
		res.Outcome, res.Reason, res.Detail = "failed", "reboot_failed", "the reboot could not be scheduled: "+clip(err.Error())
		return res
	}
	res.Outcome, res.Detail = "succeeded", "reboot scheduled in "+itoa(p.RebootGraceMinutes)+" minute(s)"
	return res
}

// ClusterServices are the units a node must have active again after maintenance.
func ClusterServices(clustered bool) []string {
	u := []string{"pve-cluster.service", "pvedaemon.service", "pveproxy.service", "pvestatd.service"}
	if clustered {
		u = append(u, "corosync.service")
	}
	return u
}

// Exit verifies this node is back and sound and takes it out of maintenance.
func Exit(ctx context.Context, h Host, o Options, p StepParams) StepResult {
	d := Discover(ctx, h, o)
	if r := identify(&d, p); r != nil {
		return *r
	}
	res := StepResult{Moved: []MoveResult{}, Remaining: []string{}, BootID: BootID(h.Sys), Kernel: Kernel(h.Sys), Discovery: &d}
	var rs []Refusal
	if p.BootIDBefore != "" && (res.BootID == "" || res.BootID == p.BootIDBefore) {
		rs = append(rs, Refusal{"did_not_reboot", "the boot id has not changed since the reboot was scheduled"})
	}
	if p.ExpectedKernel != "" && res.Kernel != p.ExpectedKernel {
		rs = append(rs, Refusal{"wrong_kernel", "running kernel " + res.Kernel + ", expected " + p.ExpectedKernel})
	}
	for _, u := range ClusterServices(d.Cluster != nil) {
		if st := linuxpkg.UnitState(ctx, h.Sys, h.PkgRun, u); st != "active" {
			rs = append(rs, Refusal{"cluster_service_down", u + " is " + st})
		}
	}
	if len(rs) > 0 {
		res.Outcome, res.Reason, res.Detail, res.Refusals = "failed", rs[0].Code, joinRefusals(rs), rs
		return res
	}
	// Ceph recovers on its own after a node returns: wait for it, bounded, never by changing a flag.
	if d.Ceph != nil {
		deadline := h.now().Add(dur(h.CephWait, 30*time.Minute))
		for !(d.Ceph != nil && d.Ceph.Health != nil && *d.Ceph.Health == "HEALTH_OK" && d.Ceph.PGsTotal != nil && d.Ceph.PGsActiveClean != nil && *d.Ceph.PGsTotal == *d.Ceph.PGsActiveClean) {
			if !h.now().Before(deadline) {
				res.Outcome, res.Reason, res.Discovery = "failed", "ceph_not_recovered", &d
				res.Detail = "Ceph has not returned to HEALTH_OK with every placement group active+clean; the node stays in maintenance mode"
				return res
			}
			h.sleep(h.poll())
			d = Discover(ctx, h, o)
		}
		res.Discovery = &d
	}
	if rs := Safety(&d, p.Node, PurposeExit, p.Downtime); len(rs) > 0 {
		res.Outcome, res.Reason, res.Detail, res.Refusals = "failed", rs[0].Code, joinRefusals(rs), rs
		return res
	}
	if d.Cluster != nil && d.HA != nil {
		if msg := h.runPve(ctx, ToolHaManager, 2*time.Minute, "crm-command", "node-maintenance", "disable", p.Node); msg != "" {
			res.Outcome, res.Reason, res.Detail = "failed", "maintenance_disable_failed", "ha-manager could not take the node out of maintenance mode: "+msg
			return res
		}
	}
	// Restore what this rollout moved, where it still is and still runs; HA restores its own.
	var failed []string
	for _, m := range p.Restore {
		if d.Cluster == nil || m.From != p.Node {
			continue
		}
		var g *Guest
		for i := range d.Guests {
			if d.Guests[i].Kind == m.Kind && d.Guests[i].VMID == m.VMID {
				g = &d.Guests[i]
			}
		}
		if _, ha := d.HAManaged(m.Kind, m.VMID); g == nil || ha || g.Node != m.To || g.Status != "running" || g.Lock != nil {
			continue
		}
		if m.Kind == "lxc" && !p.Downtime {
			continue
		}
		back := Move{Kind: m.Kind, VMID: m.VMID, From: m.To, To: p.Node}
		mr := MoveResult{Move: back, OK: true}
		var msg string
		if m.Kind == "qemu" {
			msg = h.runPve(ctx, ToolQm, 2*time.Hour, "migrate", itoa(m.VMID), p.Node, "--online", "1")
		} else {
			msg = h.runPve(ctx, ToolPct, 2*time.Hour, "migrate", itoa(m.VMID), p.Node, "--restart", "1")
		}
		if msg != "" {
			mr.OK, mr.Error = false, ptr(clip(msg))
			failed = append(failed, m.Kind+" "+itoa(m.VMID))
		}
		res.Moved = append(res.Moved, mr)
	}
	after := Discover(ctx, h, o)
	res.Discovery = &after
	if len(failed) > 0 {
		res.Outcome, res.Reason = "failed", "restore_incomplete"
		res.Detail = "the node is out of maintenance mode, but these guests could not be moved back: " + strings.Join(failed, ", ")
		return res
	}
	res.Outcome, res.Detail = "succeeded", "back in service: maintenance mode off, "+itoa(len(res.Moved))+" guest(s) moved back"
	return res
}

func clip(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return s[:300] + "…"
	}
	return s
}
