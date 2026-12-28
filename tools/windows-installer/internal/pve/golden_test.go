package pve_test

import (
	"context"
	"encoding/json"
	"os"
	"sort"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/pve"
)

// testdata/golden.json holds, for every fixture scenario, the discovery the
// library makes of it and what the safety rules and the evacuation plan say
// for each node and purpose. This test holds the worker to it; the portal's
// unit test (apps/api/scripts/unit-proxmox.mjs) holds proxmox/pve-model.ts to
// the same file, so the two copies of the rules cannot drift apart.
// PVE_GOLDEN_UPDATE=1 rewrites it from the worker's answers.

type goldenCheck struct {
	Node     string     `json:"node"`
	Purpose  string     `json:"purpose"`
	Downtime bool       `json:"downtime"`
	VM       string     `json:"vmPolicy"`
	CT       string     `json:"ctPolicy"`
	Refusals []string   `json:"refusals"`
	Moves    []pve.Move `json:"moves"`
}

// goldenSnap (0.305.2): what the snapshot space rule says for each of the
// discovering node's own guests (empty: allowed).
type goldenSnap struct {
	Kind    string `json:"kind"`
	VMID    int    `json:"vmid"`
	Refusal string `json:"refusal"`
}

type goldenScenario struct {
	Scenario  string        `json:"scenario"`
	Discovery pve.Discovery `json:"discovery"`
	Checks    []goldenCheck `json:"checks"`
	Snapshots []goldenSnap  `json:"snapshots"`
}

var goldenScenarios = []string{"cluster3", "cluster3-maint", "cluster2", "cluster2-qdevice", "ceph-warn", "not-quorate", "full", "ha-error", "standalone", "thin-full", "thin-unread", "cpu-small", "local-disk"}

func goldenFor(t *testing.T) []goldenScenario {
	var out []goldenScenario
	for _, sc := range goldenScenarios {
		h, _ := load(t, sc)
		d := pve.Discover(context.Background(), h, opts)
		g := goldenScenario{Scenario: sc, Discovery: d, Snapshots: []goldenSnap{}}
		for _, x := range d.Guests {
			if x.Detail == nil || x.Template {
				continue
			}
			code := ""
			if r := pve.SnapshotSpaceRefusal(d.Space, x.Detail.Storages, x.Detail.PathVolumes, x.Kind); r != nil {
				code = r.Code
			}
			g.Snapshots = append(g.Snapshots, goldenSnap{Kind: x.Kind, VMID: x.VMID, Refusal: code})
		}
		for _, n := range d.Nodes {
			for _, purpose := range []string{pve.PurposeEnter, pve.PurposeReboot, pve.PurposeExit} {
				for _, downtime := range []bool{false, true} {
					for _, pol := range [][2]string{{pve.VMMigrate, pve.CTMigrateReboot}, {pve.VMOperator, pve.CTOperator}} {
						codes := []string{}
						for _, r := range pve.Safety(&d, n.Name, purpose, downtime) {
							codes = append(codes, r.Code)
						}
						moves := []pve.Move{}
						if purpose == pve.PurposeEnter {
							mv, rs := pve.Evacuation(&d, n.Name, pol[0], pol[1], downtime)
							for _, r := range rs {
								codes = append(codes, r.Code)
							}
							if mv != nil {
								moves = mv
							}
						}
						sort.Strings(codes)
						g.Checks = append(g.Checks, goldenCheck{Node: n.Name, Purpose: purpose, Downtime: downtime, VM: pol[0], CT: pol[1], Refusals: codes, Moves: moves})
					}
				}
			}
		}
		out = append(out, g)
	}
	return out
}

func TestGoldenSafetyIsTheShared(t *testing.T) {
	got := goldenFor(t)
	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if os.Getenv("PVE_GOLDEN_UPDATE") == "1" {
		if err := os.WriteFile("testdata/golden.json", b, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(want) != string(b) {
		t.Fatal("testdata/golden.json is not what the worker's rules say now: if the rules changed on purpose, PVE_GOLDEN_UPDATE=1 go test ./internal/pve and change proxmox/pve-model.ts the same way")
	}
	// The file is not vacuous: each unsafe scenario refuses something somewhere, and cluster3 enters cleanly.
	for _, g := range got {
		refused := false
		for _, s := range g.Snapshots {
			if s.Refusal != "" {
				refused = true
			}
		}
		for _, c := range g.Checks {
			if len(c.Refusals) > 0 {
				refused = true
			}
			if g.Scenario == "cluster3" && c.Node == "pve1" && c.Purpose == "enter" && c.Downtime && c.VM == pve.VMMigrate && (len(c.Refusals) != 0 || len(c.Moves) != 2) {
				t.Errorf("cluster3 pve1: %+v", c)
			}
		}
		if !refused && g.Scenario != "cluster3" {
			t.Errorf("%s refuses nothing anywhere", g.Scenario)
		}
	}
}
