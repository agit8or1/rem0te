package action

import (
	"encoding/json"
	"regexp"

	"github.com/agit8or1/rem0te/windows-installer/internal/pve"
)

// The Linux management worker's Proxmox VE actions (0.275, §278, §279,
// §280). The catalog entries here decide what a plan may say; discovery,
// the node-maintenance steps and the container operations are
// internal/pve's, reached through PveOps, which the worker implements
// (internal/linuxworker/pve.go). Nothing here runs a program.
//
// Their ids start with "linux." like every action of the worker: the
// portal hands the worker's poll exactly the actions whose id starts with
// "linux." (§258), so the Proxmox actions are "linux.pve.*" rather than the
// programme brief's "pve.*" (reported in the 0.275 changelog).
//
//	linux.pve.discover@1            {}
//	linux.pve.node.maintenance@1    {"step":"enter"|"exit","cluster","node","vmPolicy","ctPolicy","downtime",
//	                                 "expectedKernel":str|null,"bootIdBefore":str|null,"restore":[{kind,vmid,from,to}]}
//	linux.pve.node.reboot@1         {"cluster","node","downtime","graceMinutes"}
//	linux.pve.ct.packages.scan@1    {"ctid","fingerprint":hex|null,"mode":"scan"}
//	                                {"ctid","fingerprint":hex,"mode":"preview","downloadOnly":false,"packages":[...]}
//	                                {"ctid","fingerprint":hex,"mode":"verify","packages":[...]}
//	linux.pve.ct.packages.install@1 {"ctid","fingerprint":hex,"manifest":<rem0te-linux-txn/1>,"bandwidthKBps":int|null}
//	linux.pve.ct.restart@1          {"ctid","fingerprint":hex}
//	linux.pve.snapshot@1            {"node","kind":"lxc"|"qemu","vmid","name":"rem0te-g<gen>-<n>"}  (0.276, §282)

// PveResult is the result's pve field. Null is unknown or not applicable.
// Bounds are the portal's (proxmox/pve-model.ts PveResultShape).
type PveResult struct {
	Kind         string           `json:"kind"`
	Node         *string          `json:"node"`
	Cluster      *string          `json:"cluster"`
	Posted       *bool            `json:"posted"`
	PostError    *string          `json:"postError"`
	DiscoveredAt *string          `json:"discoveredAt"`
	Refusals     []pve.Refusal    `json:"refusals"`
	Moved        []pve.MoveResult `json:"moved"`
	Remaining    []string         `json:"remaining"`
	BootID       *string          `json:"bootId"`
	Kernel       *string          `json:"kernel"`
	CTID         *string          `json:"ctid"`
	Fingerprint  *string          `json:"fingerprint"`
	Packages     *LinuxPkgResult  `json:"packages"`
	// Snapshot (0.276, §282): linux.pve.snapshot's snapshot, named, timed and whether the node lists it.
	Snapshot *pve.SnapshotFact `json:"snapshot"`
}

// PveOutcome is what the worker's Proxmox library did for one plan.
type PveOutcome struct {
	Outcome string
	Reason  string
	Detail  string
	Result  PveResult
}

// PveOps is the worker's Proxmox library, as the actions use it.
type PveOps interface {
	Discover() PveOutcome
	NodeStep(p pve.StepParams) PveOutcome
	CTPackages(ctid, fingerprint, mode string, pkgs []LinuxPkgRef, downloadOnly bool) PveOutcome
	CTInstall(ctid, fingerprint string, manifest json.RawMessage, bandwidthKBps *int) PveOutcome
	CTRestart(ctid, fingerprint string) PveOutcome
	// Snapshot (0.276, §282): one named snapshot of one guest on this node.
	Snapshot(p pve.SnapshotParams) PveOutcome
}

var (
	pveNodeRE   = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	pveCTIDRE   = regexp.MustCompile(`^[1-9][0-9]{2,8}$`)
	pveKernelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]{0,63}$`)
)

// MaxPveRestore is the most guests one exit step moves back.
const MaxPveRestore = 200

func intIn(v any, lo, hi int) (int, bool) {
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) || int(f) < lo || int(f) > hi {
		return 0, false
	}
	return int(f), true
}

func optString(v any, re *regexp.Regexp) (string, bool) {
	switch x := v.(type) {
	case nil:
		return "", true
	case string:
		return x, re.MatchString(x)
	}
	return "", false
}

func clusterOK(v any) (string, bool) {
	s, ok := v.(string)
	return s, ok && (s == "" || pveNodeRE.MatchString(s))
}

// ParsePveStep accepts linux.pve.node.maintenance@1's closed parameters.
func ParsePveStep(p map[string]any) (pve.StepParams, bool) {
	var s pve.StepParams
	if !exactKeys(p, "step", "cluster", "node", "vmPolicy", "ctPolicy", "downtime", "expectedKernel", "bootIdBefore", "restore") {
		return s, false
	}
	s.Step, _ = p["step"].(string)
	if s.Step != pve.PurposeEnter && s.Step != pve.PurposeExit {
		return s, false
	}
	var ok bool
	if s.Cluster, ok = clusterOK(p["cluster"]); !ok {
		return s, false
	}
	if s.Node, _ = p["node"].(string); !pveNodeRE.MatchString(s.Node) {
		return s, false
	}
	s.VMPolicy, _ = p["vmPolicy"].(string)
	s.CTPolicy, _ = p["ctPolicy"].(string)
	if (s.VMPolicy != pve.VMMigrate && s.VMPolicy != pve.VMOperator) || (s.CTPolicy != pve.CTMigrateReboot && s.CTPolicy != pve.CTOperator) {
		return s, false
	}
	if s.Downtime, ok = p["downtime"].(bool); !ok {
		return s, false
	}
	if s.ExpectedKernel, ok = optString(p["expectedKernel"], pveKernelRE); !ok {
		return s, false
	}
	if s.BootIDBefore, ok = optString(p["bootIdBefore"], bootIDRE); !ok {
		return s, false
	}
	arr, isArr := p["restore"].([]any)
	if !isArr || len(arr) > MaxPveRestore {
		return s, false
	}
	seen := map[string]bool{}
	for _, x := range arr {
		m, isMap := x.(map[string]any)
		if !isMap || !exactKeys(m, "kind", "vmid", "from", "to") {
			return s, false
		}
		k, _ := m["kind"].(string)
		vmid, vok := intIn(m["vmid"], 100, 999999999)
		from, _ := m["from"].(string)
		to, _ := m["to"].(string)
		key := k + ":" + itoa(vmid)
		if (k != "qemu" && k != "lxc") || !vok || !pveNodeRE.MatchString(from) || !pveNodeRE.MatchString(to) || seen[key] {
			return s, false
		}
		seen[key] = true
		s.Restore = append(s.Restore, pve.Move{Kind: k, VMID: vmid, From: from, To: to})
	}
	// Entering names nothing to verify or restore; those are the exit step's.
	if s.Step == pve.PurposeEnter && (s.ExpectedKernel != "" || s.BootIDBefore != "" || len(s.Restore) > 0) {
		return s, false
	}
	return s, true
}

// ParsePveReboot accepts linux.pve.node.reboot@1's closed parameters.
func ParsePveReboot(p map[string]any) (pve.StepParams, bool) {
	var s pve.StepParams
	if !exactKeys(p, "cluster", "node", "downtime", "graceMinutes") {
		return s, false
	}
	var ok bool
	if s.Cluster, ok = clusterOK(p["cluster"]); !ok {
		return s, false
	}
	if s.Node, _ = p["node"].(string); !pveNodeRE.MatchString(s.Node) {
		return s, false
	}
	if s.Downtime, ok = p["downtime"].(bool); !ok {
		return s, false
	}
	if s.RebootGraceMinutes, ok = intIn(p["graceMinutes"], 1, 60); !ok {
		return s, false
	}
	s.Step = pve.PurposeReboot
	return s, true
}

// PveCTRef is a container as a plan names it.
type PveCTRef struct {
	CTID        string
	Fingerprint string
}

func parseCT(p map[string]any, fpRequired bool) (PveCTRef, bool) {
	var r PveCTRef
	r.CTID, _ = p["ctid"].(string)
	if !pveCTIDRE.MatchString(r.CTID) {
		return r, false
	}
	switch f := p["fingerprint"].(type) {
	case nil:
		if _, present := p["fingerprint"]; !present || fpRequired {
			return r, false
		}
	case string:
		if !hex64RE.MatchString(f) {
			return r, false
		}
		r.Fingerprint = f
	default:
		return r, false
	}
	return r, true
}

// ParsePveCTScan accepts linux.pve.ct.packages.scan@1's parameters.
func ParsePveCTScan(p map[string]any) (PveCTRef, string, []LinuxPkgRef, bool) {
	mode, _ := p["mode"].(string)
	switch mode {
	case "scan":
		if !exactKeys(p, "ctid", "fingerprint", "mode") {
			return PveCTRef{}, "", nil, false
		}
		r, ok := parseCT(p, false)
		return r, mode, nil, ok
	case "preview", "verify":
		keys := []string{"ctid", "fingerprint", "mode", "packages"}
		if mode == "preview" {
			keys = append(keys, "downloadOnly")
			if d, ok := p["downloadOnly"].(bool); !ok || d {
				return PveCTRef{}, "", nil, false // a container's packages are installed, never staged apart
			}
		}
		if !exactKeys(p, keys...) {
			return PveCTRef{}, "", nil, false
		}
		r, ok := parseCT(p, true)
		pk, pok := linuxPkgRefs(p["packages"])
		return r, mode, pk, ok && pok
	}
	return PveCTRef{}, "", nil, false
}

// ParsePveCTInstall accepts linux.pve.ct.packages.install@1's parameters.
func ParsePveCTInstall(p map[string]any) (PveCTRef, json.RawMessage, *int, bool) {
	if !exactKeys(p, "ctid", "fingerprint", "manifest", "bandwidthKBps") {
		return PveCTRef{}, nil, nil, false
	}
	r, ok := parseCT(p, true)
	sub := map[string]any{"manifest": p["manifest"], "bandwidthKBps": p["bandwidthKBps"]}
	if !ok || !linuxTxnParamsOK(false)(sub) {
		return r, nil, nil, false
	}
	// A container shares its node's kernel: a manifest naming one is never a container's (the portal's refine too).
	if m, isMap := p["manifest"].(map[string]any); !isMap || m["kernel"] != false {
		return r, nil, nil, false
	}
	raw, err := json.Marshal(p["manifest"])
	if err != nil {
		return r, nil, nil, false
	}
	var bw *int
	if f, isNum := p["bandwidthKBps"].(float64); isNum {
		n := int(f)
		bw = &n
	}
	return r, raw, bw, true
}

// ParsePveCTRestart accepts linux.pve.ct.restart@1's parameters.
func ParsePveCTRestart(p map[string]any) (PveCTRef, bool) {
	if !exactKeys(p, "ctid", "fingerprint") {
		return PveCTRef{}, false
	}
	return parseCT(p, true)
}

// ParsePveSnapshot accepts linux.pve.snapshot@1's closed parameters (§282).
func ParsePveSnapshot(p map[string]any) (pve.SnapshotParams, bool) {
	var s pve.SnapshotParams
	if !exactKeys(p, "node", "kind", "vmid", "name") {
		return s, false
	}
	s.Node, _ = p["node"].(string)
	s.Kind, _ = p["kind"].(string)
	s.VMID, _ = p["vmid"].(string)
	s.Name, _ = p["name"].(string)
	return s, pveNodeRE.MatchString(s.Node) && (s.Kind == "lxc" || s.Kind == "qemu") && pveCTIDRE.MatchString(s.VMID) && pve.ValidSnapName(s.Name)
}

func needPve(o Options) *Result {
	if o.Pve == nil {
		return &Result{Outcome: "failed", Reason: "no_proxmox", Detail: "this worker cannot act on Proxmox VE here"}
	}
	return nil
}

// pveNeverDirect: a node's maintenance or reboot touches every guest and
// the cluster's quorum, so it always carries its two approvers (§279), as
// removing the agent does (§251); the signer refuses a direct plan too.
func pveNeverDirect(p *Plan, o Options) *Result {
	if p.Policy.Approval != "" {
		return refuse("direct_not_allowed", "Proxmox VE node maintenance always needs two approvers; it is never signed in direct mode")
	}
	return needPve(o)
}

func pvePrecheck(_ *Plan, o Options) *Result { return needPve(o) }

func fromPve(o PveOutcome, r *Result) {
	r.Outcome, r.Reason, r.Detail = o.Outcome, o.Reason, trim(o.Detail)
	res := o.Result
	boundPve(&res)
	r.Pve = &res
}

func clipTo(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// boundPve holds the result to the portal's bounds (PveResultShape): a
// result over them would be refused whole and the job left uncertain.
func boundPve(r *PveResult) {
	if len(r.Refusals) > 40 {
		r.Refusals = r.Refusals[:40]
	}
	for i := range r.Refusals {
		r.Refusals[i].Message = clipTo(r.Refusals[i].Message, 480)
	}
	if len(r.Moved) > 200 {
		r.Moved = r.Moved[:200]
	}
	for i := range r.Moved {
		if r.Moved[i].Error != nil {
			e := clipTo(*r.Moved[i].Error, 380)
			r.Moved[i].Error = &e
		}
	}
	if len(r.Remaining) > 200 {
		r.Remaining = r.Remaining[:200]
	}
	for _, p := range []**string{&r.PostError} {
		if *p != nil {
			e := clipTo(**p, 480)
			*p = &e
		}
	}
	for _, p := range []**string{&r.Node, &r.Cluster, &r.BootID, &r.Kernel} {
		if *p != nil && len(**p) > 64 {
			*p = nil
		}
	}
}

func pveDiscover(_ *Plan, o Options) Result {
	r := started(o)
	fromPve(o.Pve.Discover(), &r)
	return r
}

func pveNodeStep(p *Plan, o Options) Result {
	r := started(o)
	s, ok := ParsePveStep(p.Params)
	if !ok {
		return Result{JobID: p.JobID, Outcome: "refused", Reason: "params_not_allowed"}
	}
	fromPve(o.Pve.NodeStep(s), &r)
	return r
}

func pveNodeReboot(p *Plan, o Options) Result {
	r := started(o)
	s, ok := ParsePveReboot(p.Params)
	if !ok {
		return Result{JobID: p.JobID, Outcome: "refused", Reason: "params_not_allowed"}
	}
	fromPve(o.Pve.NodeStep(s), &r)
	return r
}

func pveCTPackages(p *Plan, o Options) Result {
	r := started(o)
	ct, mode, pk, ok := ParsePveCTScan(p.Params)
	if !ok {
		return Result{JobID: p.JobID, Outcome: "refused", Reason: "params_not_allowed"}
	}
	fromPve(o.Pve.CTPackages(ct.CTID, ct.Fingerprint, mode, pk, false), &r)
	return r
}

func pveCTInstall(p *Plan, o Options) Result {
	r := started(o)
	ct, m, bw, ok := ParsePveCTInstall(p.Params)
	if !ok {
		return Result{JobID: p.JobID, Outcome: "refused", Reason: "params_not_allowed"}
	}
	fromPve(o.Pve.CTInstall(ct.CTID, ct.Fingerprint, m, bw), &r)
	return r
}

func pveCTRestart(p *Plan, o Options) Result {
	r := started(o)
	ct, ok := ParsePveCTRestart(p.Params)
	if !ok {
		return Result{JobID: p.JobID, Outcome: "refused", Reason: "params_not_allowed"}
	}
	fromPve(o.Pve.CTRestart(ct.CTID, ct.Fingerprint), &r)
	return r
}

func pveSnapshot(p *Plan, o Options) Result {
	r := started(o)
	s, ok := ParsePveSnapshot(p.Params)
	if !ok {
		return Result{JobID: p.JobID, Outcome: "refused", Reason: "params_not_allowed"}
	}
	fromPve(o.Pve.Snapshot(s), &r)
	return r
}

// The closed parameter checks the catalog entries name (catalog.go).
func pveStepParamsOK(p map[string]any) bool      { _, ok := ParsePveStep(p); return ok }
func pveRebootParamsOK(p map[string]any) bool    { _, ok := ParsePveReboot(p); return ok }
func pveCTScanParamsOK(p map[string]any) bool    { _, _, _, ok := ParsePveCTScan(p); return ok }
func pveCTInstallParamsOK(p map[string]any) bool { _, _, _, ok := ParsePveCTInstall(p); return ok }
func pveCTRestartParamsOK(p map[string]any) bool { _, ok := ParsePveCTRestart(p); return ok }
func pveSnapshotParamsOK(p map[string]any) bool  { _, ok := ParsePveSnapshot(p); return ok }
