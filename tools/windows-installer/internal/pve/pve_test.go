package pve_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/linuxfixture"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
	"github.com/agit8or1/rem0te/windows-installer/internal/pve"
)

// Every scenario here is a transcribed fixture (testdata/README.md):
// SIMULATED, never a real Proxmox VE node.

func load(t *testing.T, name string) (pve.Host, *linuxfixture.Runner) {
	t.Helper()
	sys, run, err := linuxfixture.Load("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 21, 22, 0, 0, 0, time.UTC)
	return pve.Host{Sys: sys, Run: run, PkgRun: run, Sleep: func(d time.Duration) { clock = clock.Add(d) }, Now: func() time.Time { return clock },
		Poll: time.Minute, EvacWait: 5 * time.Minute, CephWait: 5 * time.Minute}, run
}

var opts = pve.Options{EndpointID: "ep-pve1-0001", Identity: strings.Repeat("ab", 32), Now: func() time.Time { return time.Date(2026, 12, 21, 22, 0, 0, 0, time.UTC) }}

func codes(rs []pve.Refusal) map[string]bool {
	m := map[string]bool{}
	for _, r := range rs {
		m[r.Code] = true
	}
	return m
}

func ran(run *linuxfixture.Runner) []string {
	var out []string
	for _, c := range run.Ran {
		out = append(out, strings.Join(c.Argv(), " "))
	}
	return out
}

func changed(run *linuxfixture.Runner) []string {
	var out []string
	for _, a := range ran(run) {
		if strings.Contains(a, "crm-command") || strings.Contains(a, " migrate ") || strings.Contains(a, "shutdown") || strings.Contains(a, "pct reboot") {
			out = append(out, a)
		}
	}
	return out
}

func TestDiscoverThreeNodeCluster(t *testing.T) {
	h, _ := load(t, "cluster3")
	d := pve.Discover(context.Background(), h, opts)
	if len(d.Errors) != 0 {
		t.Fatalf("errors: %+v", d.Errors)
	}
	if d.Schema != pve.DiscoverySchema || d.Node != "pve1" || d.PveVersion == nil || *d.PveVersion != "8.3.2" || d.EndpointID != opts.EndpointID {
		t.Fatalf("head: %+v", d)
	}
	c := d.Cluster
	if c == nil || c.Name != "lab" || c.Quorate == nil || !*c.Quorate || *c.ExpectedVotes != 3 || *c.TotalVotes != 3 || *c.Quorum != 2 || c.QDevice == nil || *c.QDevice {
		t.Fatalf("cluster: %+v", c)
	}
	if len(d.Nodes) != 3 || !d.Nodes[0].Local || *d.Nodes[1].Votes != 1 || *d.Nodes[2].MaxMem-*d.Nodes[2].Mem != 50<<30 || *d.Nodes[0].LRM != "active" {
		t.Fatalf("nodes: %+v", d.Nodes)
	}
	if d.HA == nil || *d.HA.Quorum != "ok" || *d.HA.Master != "pve2" || len(d.HA.Resources) != 1 || d.HA.Resources[0].SID != "vm:100" {
		t.Fatalf("ha: %+v", d.HA)
	}
	if d.Ceph == nil || *d.Ceph.Health != "HEALTH_OK" || *d.Ceph.PGsTotal != 129 || *d.Ceph.PGsActiveClean != 129 {
		t.Fatalf("ceph: %+v", d.Ceph)
	}
	if len(d.Guests) != 6 || d.Tasks == nil || len(d.Tasks.Backups) != 0 || len(d.Tasks.Migrations) != 0 {
		t.Fatalf("guests %d, tasks %+v (a finished backup is not running)", len(d.Guests), d.Tasks)
	}
	byID := map[int]pve.Guest{}
	for _, g := range d.Guests {
		byID[g.VMID] = g
	}
	if g := byID[101]; g.Detail == nil || *g.Detail.UUID != "7b4f0d2f-1c8e-4d3b-a04f-2e3d4c5b6a71" || *g.Detail.CTime != 1712345999 || g.HAState != nil {
		t.Errorf("vm 101: %+v %+v", g, g.Detail)
	}
	if g := byID[200]; g.Kind != "lxc" || g.Detail == nil || g.Detail.Unprivileged == nil || !*g.Detail.Unprivileged || g.Detail.HWAddrs[0] != "bc:24:11:aa:00:c8" {
		t.Errorf("ct 200: %+v %+v", g, g.Detail)
	}
	if g := byID[202]; !g.Template {
		t.Errorf("ct 202 is a template: %+v", g)
	}
	if g := byID[201]; g.Detail != nil {
		t.Error("a guest on another node is not read in detail by this node")
	}
	if rs := pve.Safety(&d, "pve1", pve.PurposeEnter, false); len(rs) != 0 {
		t.Fatalf("a healthy three-node cluster refuses: %+v", rs)
	}
}

func TestEvacuationPlansAndCapacity(t *testing.T) {
	h, _ := load(t, "cluster3")
	d := pve.Discover(context.Background(), h, opts)
	moves, rs := pve.Evacuation(&d, "pve1", pve.VMMigrate, pve.CTMigrateReboot, true)
	if len(rs) != 0 || len(moves) != 2 || moves[0] != (pve.Move{Kind: "qemu", VMID: 101, From: "pve1", To: "pve3"}) || moves[1] != (pve.Move{Kind: "lxc", VMID: 200, From: "pve1", To: "pve2"}) {
		t.Fatalf("moves %+v refusals %+v (the HA VM is the HA manager's, stopped and template guests stay)", moves, rs)
	}
	if _, rs := pve.Evacuation(&d, "pve1", pve.VMMigrate, pve.CTMigrateReboot, false); !codes(rs)["ct_downtime_not_authorized"] {
		t.Errorf("a running container moved without downtime authorization: %+v", rs)
	}
	if _, rs := pve.Evacuation(&d, "pve1", pve.VMOperator, pve.CTOperator, true); !codes(rs)["operator_evacuation_incomplete"] {
		t.Errorf("operator policy with guests still running: %+v", rs)
	}
	hf, _ := load(t, "full")
	df := pve.Discover(context.Background(), hf, opts)
	if _, rs := pve.Evacuation(&df, "pve1", pve.VMMigrate, pve.CTMigrateReboot, true); !codes(rs)["insufficient_capacity"] {
		t.Errorf("no room on the other nodes: %+v", rs)
	}
}

func TestUnsafeClustersAreRefused(t *testing.T) {
	for _, tc := range []struct {
		scenario string
		downtime bool
		want     []string
		not      []string
	}{
		{"cluster2", false, []string{"two_node_no_qdevice"}, nil},
		{"cluster2-qdevice", false, nil, []string{"two_node_no_qdevice", "quorum_without_node"}},
		{"ceph-warn", false, []string{"ceph_not_healthy", "ceph_pgs_not_clean"}, nil},
		{"not-quorate", false, []string{"not_quorate", "node_offline"}, nil},
		{"ha-error", false, []string{"ha_unresolved"}, nil},
		{"standalone", false, []string{"standalone_needs_downtime"}, nil},
		{"standalone", true, nil, []string{"standalone_needs_downtime", "quorum_unknown"}},
		{"cluster3-maint", false, nil, nil},
	} {
		h, _ := load(t, tc.scenario)
		d := pve.Discover(context.Background(), h, opts)
		got := codes(pve.Safety(&d, "pve1", pve.PurposeEnter, tc.downtime))
		for _, w := range tc.want {
			if !got[w] {
				t.Errorf("%s: want %s, got %v", tc.scenario, w, got)
			}
		}
		for _, n := range tc.not {
			if got[n] {
				t.Errorf("%s: did not want %s, got %v", tc.scenario, n, got)
			}
		}
		if len(tc.want) == 0 && tc.scenario != "cluster3-maint" && len(got) != 0 {
			t.Errorf("%s: want nothing refused, got %v", tc.scenario, got)
		}
	}
}

func TestEnterMovesGuestsInOrder(t *testing.T) {
	h, run := load(t, "cluster3")
	r := pve.Enter(context.Background(), h, opts, pve.StepParams{Step: "enter", Cluster: "lab", Node: "pve1", VMPolicy: pve.VMMigrate, CTPolicy: pve.CTMigrateReboot, Downtime: true})
	if r.Outcome != "succeeded" || len(r.Moved) != 2 || !r.Moved[0].OK || r.Discovery == nil || len(r.Remaining) != 0 {
		t.Fatalf("enter: %+v", r)
	}
	want := []string{
		"/usr/sbin/ha-manager crm-command node-maintenance enable pve1",
		"/usr/sbin/qm migrate 101 pve3 --online 1",
		"/usr/sbin/pct migrate 200 pve2 --restart 1",
	}
	if strings.Join(changed(run), "\n") != strings.Join(want, "\n") {
		t.Fatalf("changes, in order:\n%s", strings.Join(changed(run), "\n"))
	}
}

func TestEnterRefusedChangesNothing(t *testing.T) {
	for _, sc := range []string{"ceph-warn", "cluster2", "not-quorate", "ha-error", "full"} {
		h, run := load(t, sc)
		cl := "lab"
		r := pve.Enter(context.Background(), h, opts, pve.StepParams{Step: "enter", Cluster: cl, Node: "pve1", VMPolicy: pve.VMMigrate, CTPolicy: pve.CTMigrateReboot, Downtime: true})
		if r.Outcome != "refused" || len(r.Refusals) == 0 || len(changed(run)) != 0 {
			t.Errorf("%s: %s %s, changes %v", sc, r.Outcome, r.Reason, changed(run))
		}
	}
	h, run := load(t, "cluster3")
	if r := pve.Enter(context.Background(), h, opts, pve.StepParams{Step: "enter", Cluster: "lab", Node: "pve2", VMPolicy: pve.VMMigrate, CTPolicy: pve.CTOperator}); r.Reason != "wrong_node" || len(changed(run)) != 0 {
		t.Errorf("another node's plan: %+v", r)
	}
	h, run = load(t, "cluster3")
	if r := pve.Enter(context.Background(), h, opts, pve.StepParams{Step: "enter", Cluster: "other", Node: "pve1", VMPolicy: pve.VMMigrate, CTPolicy: pve.CTOperator}); r.Reason != "wrong_cluster" || len(changed(run)) != 0 {
		t.Errorf("another cluster's plan: %+v", r)
	}
}

func TestNodeRebootOnlyInMaintenance(t *testing.T) {
	h, run := load(t, "cluster3")
	r := pve.NodeReboot(context.Background(), h, opts, pve.StepParams{Step: "reboot", Cluster: "lab", Node: "pve1", RebootGraceMinutes: 5})
	if r.Outcome != "refused" || !codes(r.Refusals)["not_in_maintenance"] || !codes(r.Refusals)["guests_running"] || len(changed(run)) != 0 {
		t.Fatalf("a node not in maintenance rebooted: %+v %v", r, changed(run))
	}
	h, run = load(t, "cluster3-maint")
	r = pve.NodeReboot(context.Background(), h, opts, pve.StepParams{Step: "reboot", Cluster: "lab", Node: "pve1", RebootGraceMinutes: 5})
	if r.Outcome != "succeeded" || r.BootID != "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6" {
		t.Fatalf("reboot: %+v", r)
	}
	if c := changed(run); len(c) != 1 || !strings.HasPrefix(c[0], "/usr/sbin/shutdown -r +5 Rem0te:") {
		t.Fatalf("the only change is the warned shutdown: %v", c)
	}
	h, run = load(t, "standalone")
	if r := pve.NodeReboot(context.Background(), h, opts, pve.StepParams{Step: "reboot", Cluster: "", Node: "pve1", RebootGraceMinutes: 5}); r.Outcome != "refused" || !codes(r.Refusals)["standalone_needs_downtime"] || len(changed(run)) != 0 {
		t.Fatalf("a standalone host without downtime: %+v", r)
	}
}

func TestExitVerifiesThenRestores(t *testing.T) {
	restore := []pve.Move{{Kind: "qemu", VMID: 101, From: "pve1", To: "pve3"}, {Kind: "lxc", VMID: 200, From: "pve1", To: "pve2"}}
	h, run := load(t, "cluster3-maint")
	r := pve.Exit(context.Background(), h, opts, pve.StepParams{Step: "exit", Cluster: "lab", Node: "pve1", BootIDBefore: "11111111-2222-4333-8444-555555555555", ExpectedKernel: "6.8.12-5-pve", Restore: restore, Downtime: true})
	if r.Outcome != "succeeded" || len(r.Moved) != 2 {
		t.Fatalf("exit: %+v", r)
	}
	want := []string{"/usr/sbin/ha-manager crm-command node-maintenance disable pve1", "/usr/sbin/qm migrate 101 pve1 --online 1", "/usr/sbin/pct migrate 200 pve1 --restart 1"}
	if strings.Join(changed(run), "\n") != strings.Join(want, "\n") {
		t.Fatalf("changes:\n%s", strings.Join(changed(run), "\n"))
	}
	// Without downtime the container stays where it is: moving it back restarts it.
	h, run = load(t, "cluster3-maint")
	r = pve.Exit(context.Background(), h, opts, pve.StepParams{Step: "exit", Cluster: "lab", Node: "pve1", Restore: restore})
	if r.Outcome != "succeeded" || strings.Contains(strings.Join(changed(run), " "), "pct migrate") {
		t.Fatalf("a container moved back without downtime: %+v %v", r, changed(run))
	}
	// The same boot id: it never rebooted. Nothing changes; the node stays in maintenance.
	h, run = load(t, "cluster3-maint")
	r = pve.Exit(context.Background(), h, opts, pve.StepParams{Step: "exit", Cluster: "lab", Node: "pve1", BootIDBefore: "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6", Restore: restore})
	if r.Outcome != "failed" || r.Reason != "did_not_reboot" || len(changed(run)) != 0 {
		t.Fatalf("did not reboot: %+v %v", r, changed(run))
	}
	h, run = load(t, "cluster3-maint")
	r = pve.Exit(context.Background(), h, opts, pve.StepParams{Step: "exit", Cluster: "lab", Node: "pve1", ExpectedKernel: "6.8.12-9-pve"})
	if r.Reason != "wrong_kernel" || len(changed(run)) != 0 {
		t.Fatalf("wrong kernel: %+v", r)
	}
}

func TestExitWaitsForCephThenFails(t *testing.T) {
	h, run := load(t, "ceph-warn")
	r := pve.Exit(context.Background(), h, opts, pve.StepParams{Step: "exit", Cluster: "lab", Node: "pve1"})
	if r.Outcome != "failed" || r.Reason != "ceph_not_recovered" || len(changed(run)) != 0 {
		t.Fatalf("Ceph not recovered: %+v %v", r, changed(run))
	}
}

func TestLocateContainer(t *testing.T) {
	h, _ := load(t, "cluster3")
	ct, why := pve.LocateCT(context.Background(), h, "200")
	if why != nil || ct.PID != 4242 || ct.Node != "pve1" {
		t.Fatalf("ct 200: %+v %+v", ct, why)
	}
	for sc, code := range map[string]string{"ct-migrated": pve.CTNotOnNode, "ct-stopped": pve.CTNotRunning, "ct-locked": pve.CTLocked, "cluster3-maint": pve.CTNodeMaintenance} {
		h, _ := load(t, sc)
		if _, why := pve.LocateCT(context.Background(), h, "200"); why == nil || why.Code != code {
			t.Errorf("%s: want %s, got %+v", sc, code, why)
		}
	}
	if _, why := pve.LocateCT(context.Background(), h, "20; reboot"); why == nil || why.Code != "params_not_allowed" {
		t.Errorf("a CTID that is not a token: %+v", why)
	}
}

func TestContainerIdentityAndMethodA(t *testing.T) {
	_, run := load(t, "cluster3")
	a := pve.Fingerprint(run.Container("200"), "200")
	if len(a) != 64 || pve.ManagedInside(run.Container("200")) {
		t.Fatalf("fingerprint %q", a)
	}
	_, reused := load(t, "ct-reused")
	if b := pve.Fingerprint(reused.Container("200"), "200"); b == "" || b == a {
		t.Fatalf("a new container under CTID 200 has its own fingerprint: %q vs %q", b, a)
	}
	if pve.Fingerprint(run.Container("200"), "201") == a {
		t.Fatal("the CTID is part of the fingerprint")
	}
	_, ma := load(t, "ct-method-a")
	if !pve.ManagedInside(ma.Container("200")) {
		t.Fatal("a container with the worker inside it is Method A")
	}
}

func TestCTRunnerIsPctExecOfAPackageTool(t *testing.T) {
	h, run := load(t, "cluster3")
	cr := &pve.CTRunner{Host: run, HostSys: h.Sys, CTID: "200"}
	res := cr.Run(context.Background(), linuxpkg.Cmd{Tool: linuxpkg.ToolUname, Path: "/usr/bin/uname", Args: []string{"-m"}})
	if res.Err != nil || strings.TrimSpace(string(res.Stdout)) == "" {
		t.Fatalf("uname in the container: %+v", res)
	}
	last := strings.Join(run.Ran[len(run.Ran)-1].Argv(), " ")
	if last != "/usr/sbin/pct exec 200 -- /usr/bin/uname -m" {
		t.Fatalf("argv: %s", last)
	}
	for _, bad := range []linuxpkg.Cmd{{Tool: "sh", Path: "/bin/sh", Args: []string{"-c", "id"}}, {Tool: linuxpkg.ToolUname, Path: "/tmp/uname"}} {
		if r := cr.Run(context.Background(), bad); r.Err == nil {
			t.Errorf("ran %v in a container", bad.Argv())
		}
	}
	if r := (&pve.CTRunner{Host: run, HostSys: h.Sys, CTID: "1; reboot"}).Run(context.Background(), linuxpkg.Cmd{Tool: linuxpkg.ToolUname, Path: "/usr/bin/uname", Args: []string{"-m"}}); r.Err == nil {
		t.Error("a CTID that is not a token reached pct")
	}
}

func TestContainerScanThroughPctExec(t *testing.T) {
	h, run := load(t, "cluster3")
	cr := &pve.CTRunner{Host: run, HostSys: h.Sys, CTID: "200"}
	st := linuxpkg.Scan(context.Background(), run.Container("200"), cr, linuxpkg.ScanOptions{EndpointID: opts.EndpointID, Identity: opts.Identity, Now: opts.Now})
	if st.PM.Kind != linuxpkg.PMApt || st.Virt.Container == nil || !*st.Virt.Container || len(st.Updates) == 0 {
		t.Fatalf("scan of the container: pm %s virt %+v updates %d errors %+v", st.PM.Kind, st.Virt, len(st.Updates), st.Errors)
	}
	for _, c := range run.Ran {
		if c.Tool != pve.ToolPct && c.Tool != pve.ToolPvesh {
			t.Errorf("a command outside pct exec on the node: %v", c.Argv())
		}
	}
}

// 0.305.3 (pm.pve-capacity-beyond-memory): a guest whose vCPUs exceed every
// other node's CPUs, or with a volume on storage only its node has, is never
// moved; vCPUs or storages that are not known refuse.
func TestEvacuationBeyondMemory(t *testing.T) {
	codes := func(sc string, mut func(*pve.Discovery)) []string {
		h, _ := load(t, sc)
		d := pve.Discover(context.Background(), h, opts)
		if mut != nil {
			mut(&d)
		}
		_, rs := pve.Evacuation(&d, "pve1", pve.VMMigrate, pve.CTMigrateReboot, true)
		var out []string
		for _, r := range rs {
			out = append(out, r.Code)
		}
		return out
	}
	if c := codes("cpu-small", nil); len(c) != 1 || c[0] != "insufficient_cpu" {
		t.Errorf("cpu-small: %v", c)
	}
	if c := codes("local-disk", nil); len(c) != 1 || c[0] != "guest_on_local_storage" {
		t.Errorf("local-disk: %v", c)
	}
	if c := codes("cluster3", func(d *pve.Discovery) { d.Guests[1].MaxCPU = nil }); len(c) != 1 || c[0] != "capacity_unknown" {
		t.Errorf("guest vCPUs not known: %v", c)
	}
	if c := codes("cluster3", func(d *pve.Discovery) { d.Nodes[1].MaxCPU = nil }); len(c) == 0 || c[0] != "capacity_unknown" {
		t.Errorf("node CPUs not known: %v", c)
	}
	if c := codes("cluster3", func(d *pve.Discovery) { d.Space = nil }); len(c) == 0 || c[0] != "capacity_unknown" {
		t.Errorf("storages not known on the node's own discovery: %v", c)
	}
	// Equal CPUs are enough: a hard limit, not a load threshold.
	if c := codes("cluster3", func(d *pve.Discovery) { n := 16; d.Guests[1].MaxCPU = &n }); len(c) != 0 {
		t.Errorf("16 vCPUs on 16-CPU nodes: %v", c)
	}
}
