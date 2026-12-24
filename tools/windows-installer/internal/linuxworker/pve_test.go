//go:build linux

package linuxworker

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxfixture"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
	"github.com/agit8or1/rem0te/windows-installer/internal/pve"
)

// The bridge between linux.pve.* and internal/pve (0.275), over the
// transcribed Proxmox fixtures (SIMULATED) and a portal that opens the
// signed statements as /proxmox/discovery and /proxmox/ct-scan do.

type pvePortal struct {
	mu        sync.Mutex
	t         *testing.T
	discovery []pve.Discovery
	ctScans   []CTScan
}

func (s *pvePortal) handler(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var body struct {
		EndpointID  string        `json:"endpointId"`
		AgentSecret string        `json:"agentSecret"`
		Signed      devsig.Signed `json:"signed"`
	}
	raw, _ := io.ReadAll(r.Body)
	if json.Unmarshal(raw, &body) != nil || body.EndpointID != "ep-pve1-0001" || body.AgentSecret != secret {
		w.WriteHeader(401)
		return
	}
	switch r.URL.Path {
	case "/api/v1" + DiscoveryPath:
		b, err := devsig.Open(&body.Signed, body.Signed.Key, devsig.PveDiscoveryPrefix)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		if _, err := devsig.Open(&body.Signed, body.Signed.Key, devsig.LinuxScanPrefix); err == nil {
			s.t.Error("a discovery verified under the Linux scan prefix")
		}
		var d pve.Discovery
		_ = json.Unmarshal(b, &d)
		s.discovery = append(s.discovery, d)
	case "/api/v1" + CTScanPath:
		b, err := devsig.Open(&body.Signed, body.Signed.Key, devsig.PveCTScanPrefix)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		var c CTScan
		_ = json.Unmarshal(b, &c)
		s.ctScans = append(s.ctScans, c)
	default:
		http.NotFound(w, r)
		return
	}
	_, _ = w.Write([]byte(`{"success":true}`))
}

func pveBridge(t *testing.T, scenario string) (action.PveOps, *linuxfixture.Runner, *pvePortal) {
	t.Helper()
	pp := &pvePortal{t: t}
	srv := httptest.NewServer(http.HandlerFunc(pp.handler))
	t.Cleanup(srv.Close)
	sys, run, err := linuxfixture.Load("../pve/testdata/" + scenario)
	if err != nil {
		t.Fatal(err)
	}
	clock := time.Date(2026, 12, 21, 22, 0, 0, 0, time.UTC)
	o := &Options{StateDir: t.TempDir(), PveSys: sys, PveRun: run, CTSys: run.Container, Sleep: func(d time.Duration) { clock = clock.Add(d) },
		Now: func() time.Time { return clock }, PvePoll: time.Minute, PveEvacWait: 5 * time.Minute, PveCephWait: 5 * time.Minute}
	return NewPve(o, Identity{APIBase: srv.URL + "/api/v1", ManagementID: "rm-" + strings.Repeat("0", 32), Secret: secret}, "ep-pve1-0001"), run, pp
}

func TestPveDiscoverPostsTheSignedStatement(t *testing.T) {
	ops, _, pp := pveBridge(t, "cluster3")
	out := ops.Discover()
	if out.Outcome != "succeeded" || out.Result.Posted == nil || !*out.Result.Posted || len(pp.discovery) != 1 {
		t.Fatalf("%+v %+v", out, out.Result)
	}
	d := pp.discovery[0]
	if d.Schema != pve.DiscoverySchema || d.Node != "pve1" || d.Identity != action.SecretSHA256(secret) || d.Cluster == nil || d.Cluster.Name != "lab" || len(d.Guests) != 6 {
		t.Fatalf("posted: %+v", d)
	}
}

func TestPveEnterPostsWhatItLeft(t *testing.T) {
	ops, _, pp := pveBridge(t, "cluster3")
	s, _ := action.ParsePveStep(map[string]any{"step": "enter", "cluster": "lab", "node": "pve1", "vmPolicy": "migrate", "ctPolicy": "migrate_restart", "downtime": true, "expectedKernel": nil, "bootIdBefore": nil, "restore": []any{}})
	out := ops.NodeStep(s)
	if out.Outcome != "succeeded" || len(out.Result.Moved) != 2 || len(pp.discovery) != 1 || len(pve.RunningOn(&pp.discovery[0], "pve1")) != 0 {
		t.Fatalf("%+v", out)
	}
	ops, run, pp := pveBridge(t, "ceph-warn")
	out = ops.NodeStep(s)
	if out.Outcome != "refused" || out.Reason != "ceph_not_healthy" || len(pp.discovery) != 1 {
		t.Fatalf("degraded Ceph: %+v", out)
	}
	for _, c := range run.Ran {
		if c.Tool == pve.ToolQm || (c.Tool == pve.ToolHaManager && len(c.Args) > 1) {
			t.Fatalf("a refused step changed something: %v", c.Argv())
		}
	}
}

func TestPveContainerScanPreviewAndRefusals(t *testing.T) {
	ops, run, pp := pveBridge(t, "cluster3")
	out := ops.CTPackages("200", "", "scan", nil, false)
	if out.Outcome != "succeeded" || len(pp.ctScans) != 1 || pp.ctScans[0].CTID != "200" || pp.ctScans[0].Fingerprint == nil || pp.ctScans[0].Scan.PM.Kind != linuxpkg.PMApt {
		t.Fatalf("scan: %+v", out)
	}
	fp := *pp.ctScans[0].Fingerprint
	for _, c := range run.Ran {
		if c.Tool != pve.ToolPct && c.Tool != pve.ToolPvesh && c.Tool != pve.ToolHaManager {
			t.Fatalf("a command on the node that is not pct exec, pvesh or ha-manager: %v", c.Argv())
		}
		if c.Tool == pve.ToolPct && c.Args[0] != "exec" {
			t.Fatalf("pct %v", c.Args)
		}
	}
	// Another container under the same CTID is not the one the plan names.
	ops2, _, _ := pveBridge(t, "ct-reused")
	if r := ops2.CTPackages("200", fp, "verify", []action.LinuxPkgRef{{Name: "openssl", Arch: "amd64", Version: "1"}}, false); r.Reason != pve.CTIdentityChanged {
		t.Fatalf("CTID reuse: %+v", r)
	}
	ops3, _, _ := pveBridge(t, "ct-method-a")
	if r := ops3.CTPackages("200", "", "scan", nil, false); r.Reason != pve.CTManagedInside {
		t.Fatalf("Method A: %+v", r)
	}
	ops4, _, _ := pveBridge(t, "ct-migrated")
	if r := ops4.CTRestart("200", fp); r.Reason != pve.CTNotOnNode {
		t.Fatalf("migrated: %+v", r)
	}
	ops5, _, _ := pveBridge(t, "ct-stopped")
	if r := ops5.CTPackages("200", "", "scan", nil, false); r.Reason != pve.CTNotRunning {
		t.Fatalf("stopped: %+v", r)
	}
}

func TestPveContainerInstallRefusesAKernel(t *testing.T) {
	ops, run, _ := pveBridge(t, "cluster3")
	m := map[string]any{"schema": "rem0te-linux-txn/1", "endpointId": "ep-pve1-0001", "identity": action.SecretSHA256(secret), "pm": "apt", "os": map[string]any{"id": "debian", "versionId": "12"},
		"arch": "amd64", "repos": []any{}, "ops": []any{map[string]any{"op": "upgrade", "name": "linux-image-amd64", "arch": "amd64", "from": "6.1.76-1", "to": "6.1.90-1"}},
		"removals": []any{}, "kernel": true, "downloadOnly": false, "simulatedAt": "2026-12-21T21:00:00Z", "manifestSha256": strings.Repeat("0", 64)}
	raw, _ := json.Marshal(m)
	r := ops.CTInstall("200", strings.Repeat("ab", 32), raw, nil)
	if r.Outcome != "refused" || r.Reason != "kernel_in_container" {
		t.Fatalf("%+v", r)
	}
	if len(run.Ran) != 0 {
		t.Fatalf("a kernel install reached the node: %v", run.Ran[0].Argv())
	}
}

func TestPveContainerRestartIsOnlyThatContainer(t *testing.T) {
	ops, run, _ := pveBridge(t, "cluster3")
	fp := pve.Fingerprint(run.Container("200"), "200")
	r := ops.CTRestart("200", fp)
	if r.Outcome != "succeeded" {
		t.Fatalf("%+v", r)
	}
	var changes []string
	for _, c := range run.Ran {
		a := strings.Join(c.Argv(), " ")
		if strings.Contains(a, "reboot") || strings.Contains(a, "shutdown") {
			changes = append(changes, a)
		}
	}
	if len(changes) != 1 || changes[0] != "/usr/sbin/pct reboot 200 --timeout 120" {
		t.Fatalf("changes: %v", changes)
	}
	if r := ops.CTRestart("200", strings.Repeat("cd", 32)); r.Reason != pve.CTIdentityChanged {
		t.Fatalf("a restart of another container under the CTID: %+v", r)
	}
}

// 0.276 (§282): linux.pve.snapshot through the worker: the named snapshot and nothing else, verified in the list.
func TestPveSnapshotIsOneNamedSnapshot(t *testing.T) {
	ops, run, _ := pveBridge(t, "cluster3-snap")
	r := ops.Snapshot(pve.SnapshotParams{Node: "pve1", Kind: "lxc", VMID: "200", Name: "rem0te-g2-1"})
	if r.Outcome != "succeeded" || r.Result.Kind != "snapshot" || r.Result.Snapshot == nil || !r.Result.Snapshot.Verified {
		t.Fatalf("%+v", r)
	}
	for _, c := range run.Ran {
		a := strings.Join(c.Argv(), " ")
		if !strings.HasPrefix(a, "/usr/bin/pvesh get ") && a != "/usr/sbin/pct snapshot 200 rem0te-g2-1" {
			t.Fatalf("ran %q", a)
		}
	}
	ops, _, _ = pveBridge(t, "cluster3-snap-again")
	if r := ops.Snapshot(pve.SnapshotParams{Node: "pve1", Kind: "lxc", VMID: "200", Name: "rem0te-g2-1"}); r.Outcome != "refused" || r.Reason != "snapshot_exists" {
		t.Fatalf("again: %+v", r)
	}
}
