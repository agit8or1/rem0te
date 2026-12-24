package action

import (
	"strings"
	"testing"
)

// 0.275 (§278–§280): the Proxmox VE actions' parameters are closed, a node's
// maintenance and reboot are never direct, and every one is the worker's.

func stepParams(over map[string]any) map[string]any {
	p := map[string]any{"step": "enter", "cluster": "lab", "node": "pve1", "vmPolicy": "migrate", "ctPolicy": "operator", "downtime": false,
		"expectedKernel": nil, "bootIdBefore": nil, "restore": []any{}}
	for k, v := range over {
		if v == "DELETE" {
			delete(p, k)
			continue
		}
		p[k] = v
	}
	return p
}

func TestPveStepParamsAreClosed(t *testing.T) {
	if _, ok := ParsePveStep(stepParams(nil)); !ok {
		t.Fatal("a valid enter step")
	}
	exit := stepParams(map[string]any{"step": "exit", "expectedKernel": "6.8.12-5-pve", "bootIdBefore": "0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6",
		"restore": []any{map[string]any{"kind": "qemu", "vmid": float64(101), "from": "pve1", "to": "pve3"}}})
	if s, ok := ParsePveStep(exit); !ok || len(s.Restore) != 1 || s.Restore[0].VMID != 101 {
		t.Fatalf("a valid exit step: %+v", s)
	}
	for name, bad := range map[string]map[string]any{
		"unknown step":            stepParams(map[string]any{"step": "reboot"}),
		"extra key":               stepParams(map[string]any{"command": "id"}),
		"missing key":             stepParams(map[string]any{"restore": "DELETE"}),
		"node not a token":        stepParams(map[string]any{"node": "pve1; reboot"}),
		"cluster not a token":     stepParams(map[string]any{"cluster": "lab$(id)"}),
		"open vm policy":          stepParams(map[string]any{"vmPolicy": "shutdown"}),
		"open ct policy":          stepParams(map[string]any{"ctPolicy": "stop"}),
		"downtime not a bool":     stepParams(map[string]any{"downtime": "yes"}),
		"enter with a restore":    stepParams(map[string]any{"restore": []any{map[string]any{"kind": "qemu", "vmid": float64(101), "from": "pve1", "to": "pve3"}}}),
		"enter with a kernel":     stepParams(map[string]any{"expectedKernel": "6.8.12-5-pve"}),
		"restore vmid too small":  stepParams(map[string]any{"step": "exit", "restore": []any{map[string]any{"kind": "qemu", "vmid": float64(99), "from": "pve1", "to": "pve3"}}}),
		"restore twice":           stepParams(map[string]any{"step": "exit", "restore": []any{map[string]any{"kind": "lxc", "vmid": float64(200), "from": "pve1", "to": "pve2"}, map[string]any{"kind": "lxc", "vmid": float64(200), "from": "pve1", "to": "pve3"}}}),
		"restore extra key":       stepParams(map[string]any{"step": "exit", "restore": []any{map[string]any{"kind": "lxc", "vmid": float64(200), "from": "pve1", "to": "pve2", "force": true}}}),
		"boot id not a boot id":   stepParams(map[string]any{"step": "exit", "bootIdBefore": "x"}),
		"kernel with a separator": stepParams(map[string]any{"step": "exit", "expectedKernel": "6.8;id"}),
	} {
		if _, ok := ParsePveStep(bad); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := ParsePveReboot(map[string]any{"cluster": "", "node": "pve1", "downtime": true, "graceMinutes": float64(5)}); !ok {
		t.Error("a standalone reboot")
	}
	for _, g := range []any{float64(0), float64(61), float64(2.5), "5"} {
		if _, ok := ParsePveReboot(map[string]any{"cluster": "lab", "node": "pve1", "downtime": false, "graceMinutes": g}); ok {
			t.Errorf("grace %v accepted", g)
		}
	}
}

func TestPveContainerParamsAreClosed(t *testing.T) {
	fp := strings.Repeat("ab", 32)
	if _, mode, _, ok := ParsePveCTScan(map[string]any{"ctid": "200", "fingerprint": nil, "mode": "scan"}); !ok || mode != "scan" {
		t.Fatal("a first scan names no fingerprint")
	}
	pk := []any{map[string]any{"name": "openssl", "arch": "amd64", "version": "3.0.15-1~deb12u1"}}
	if _, _, _, ok := ParsePveCTScan(map[string]any{"ctid": "200", "fingerprint": fp, "mode": "preview", "downloadOnly": false, "packages": pk}); !ok {
		t.Fatal("a preview")
	}
	for name, bad := range map[string]map[string]any{
		"preview without fingerprint": {"ctid": "200", "fingerprint": nil, "mode": "preview", "downloadOnly": false, "packages": pk},
		"download only":               {"ctid": "200", "fingerprint": fp, "mode": "preview", "downloadOnly": true, "packages": pk},
		"ctid not a token":            {"ctid": "20", "fingerprint": nil, "mode": "scan"},
		"ctid with a command":         {"ctid": "200 && id", "fingerprint": nil, "mode": "scan"},
		"fingerprint not hex":         {"ctid": "200", "fingerprint": "XYZ", "mode": "scan"},
		"extra key":                   {"ctid": "200", "fingerprint": nil, "mode": "scan", "exec": "/bin/sh"},
	} {
		if _, _, _, ok := ParsePveCTScan(bad); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, ok := ParsePveCTRestart(map[string]any{"ctid": "200", "fingerprint": nil}); ok {
		t.Error("a restart names the container's fingerprint")
	}
	if _, _, _, ok := ParsePveCTInstall(map[string]any{"ctid": "200", "fingerprint": fp, "manifest": map[string]any{}, "bandwidthKBps": nil}); ok {
		t.Error("an install names a valid manifest")
	}
}

func TestPveNodeStepsAreNeverDirect(t *testing.T) {
	for _, id := range []string{"linux.pve.node.maintenance", "linux.pve.node.reboot"} {
		a := Lookup(id, 1)
		if a == nil || !a.Linux || a.Risk(3, 1) != "high" || a.MaxTargets != 1 {
			t.Fatalf("%s: %+v", id, a)
		}
		p := &Plan{}
		p.Policy.Approval = "direct"
		if r := a.Precheck(p, Options{}); r == nil || r.Reason != "direct_not_allowed" {
			t.Fatalf("%s in direct mode: %+v", id, r)
		}
	}
	for _, id := range []string{"linux.pve.discover", "linux.pve.ct.packages.scan", "linux.pve.ct.packages.install", "linux.pve.ct.restart", "linux.pve.snapshot"} {
		a := Lookup(id, 1)
		if a == nil || !a.Linux {
			t.Fatalf("%s is not the worker's", id)
		}
		if r := a.Precheck(&Plan{}, Options{}); r == nil || r.Reason != "no_proxmox" {
			t.Fatalf("%s without the Proxmox library: %+v", id, r)
		}
	}
}

// 0.276 (§282): the snapshot's parameters are closed: a node, a kind, a VMID and a Rem0te name, nothing else.
func TestPveSnapshotParamsAreClosed(t *testing.T) {
	good := map[string]any{"node": "pve1", "kind": "lxc", "vmid": "200", "name": "rem0te-g2-1"}
	if s, ok := ParsePveSnapshot(good); !ok || s.Name != "rem0te-g2-1" || s.Kind != "lxc" {
		t.Fatalf("%+v %v", s, ok)
	}
	bad := []map[string]any{
		{"node": "pve1", "kind": "lxc", "vmid": "200"},
		{"node": "pve1", "kind": "lxc", "vmid": "200", "name": "rem0te-g2-1", "vmstate": true},
		{"node": "pve1", "kind": "lxc", "vmid": "200", "name": "nightly"},
		{"node": "pve1", "kind": "openvz", "vmid": "200", "name": "rem0te-g2-1"},
		{"node": "pve1", "kind": "qemu", "vmid": 200, "name": "rem0te-g2-1"},
		{"node": "pve1;id", "kind": "qemu", "vmid": "200", "name": "rem0te-g2-1"},
	}
	for _, p := range bad {
		if _, ok := ParsePveSnapshot(p); ok {
			t.Errorf("accepted %v", p)
		}
	}
	a := Lookup("linux.pve.snapshot", 1)
	if a == nil || !a.Linux || a.Risk(1, 1) != "high" || a.Repeatable || a.Rollback.Kind != RollbackNone {
		t.Fatalf("%+v", a)
	}
}
