//go:build linux

package linuxworker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
	"github.com/agit8or1/rem0te/windows-installer/internal/pve"
)

// The worker's Proxmox VE library, as linux.pve.* reaches it (0.275, §278,
// §279, §280). internal/action has verified the plan, the pause and the
// revocations; this file turns the plan's parameters into internal/pve's
// calls and posts what they read, signed with this computer's device key:
// a node's discovery to DiscoveryPath, a container's scan to CTScanPath.

const (
	DiscoveryPath = "/proxmox/discovery"
	CTScanPath    = "/proxmox/ct-scan"
	// CTScanSchema wraps a container's rem0te-linux-scan/1 with the
	// container it came from.
	CTScanSchema = "rem0te-pve-ct-scan/1"
)

// CTScan is rem0te-pve-ct-scan/1: the node that read it, the container and
// its fingerprint, and the package library's own scan of the container.
type CTScan struct {
	Schema      string                 `json:"schema"`
	EndpointID  string                 `json:"endpointId"`
	Identity    string                 `json:"identity"`
	Node        string                 `json:"node"`
	CTID        string                 `json:"ctid"`
	Fingerprint *string                `json:"fingerprint"`
	ScannedAt   string                 `json:"scannedAt"`
	Scan        linuxpkg.ScanStatement `json:"scan"`
}

type pveLib struct {
	o          *Options
	id         Identity
	endpointID string
}

func (p *pveLib) host() pve.Host {
	s := p.o.PveSys
	if s == nil {
		s = linuxpkg.Host()
	}
	var run linuxpkg.Runner = pve.ExecRunner{}
	if p.o.PveRun != nil {
		run = p.o.PveRun
	}
	var pkg linuxpkg.Runner = linuxpkg.ExecRunner{Sys: s}
	if p.o.PveRun != nil {
		pkg = p.o.PveRun // a recorded node answers both
	}
	return pve.Host{Sys: s, Run: run, PkgRun: pkg, Sleep: p.o.Sleep, Now: p.o.Now, Poll: p.o.PvePoll, EvacWait: p.o.PveEvacWait, CephWait: p.o.PveCephWait}
}

func (p *pveLib) opts() pve.Options {
	return pve.Options{EndpointID: p.endpointID, Identity: p.id.Digest(), Now: p.o.Now}
}

// post signs a statement and posts it with the device secret. "" when the
// portal accepted it, else why not.
func (p *pveLib) post(path, prefix string, statement any) string {
	key, err := devsig.Load(p.o.StateDir)
	if err != nil {
		return "this computer's device key is unavailable: " + err.Error()
	}
	signed, err := devsig.Sign(key, prefix, statement)
	if err != nil {
		return "the statement could not be signed: " + err.Error()
	}
	body, _ := json.Marshal(map[string]any{"endpointId": p.endpointID, "agentSecret": p.id.Secret, "signed": signed})
	hc := p.o.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Post(p.id.APIBase+path, "application/json", bytes.NewReader(body))
	if err != nil {
		return "the portal could not be reached: " + err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		var e struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		return strings.TrimSpace(fmt.Sprintf("HTTP %d %s %s", resp.StatusCode, e.Code, e.Message))
	}
	return ""
}

func sp(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func bp(b bool) *bool { return &b }

func newResult(kind string) action.PveResult {
	return action.PveResult{Kind: kind, Refusals: []pve.Refusal{}, Moved: []pve.MoveResult{}, Remaining: []string{}}
}

// postDiscovery posts d (when there is one) and records it on r.
func (p *pveLib) postDiscovery(d *pve.Discovery, r *action.PveResult) {
	if d == nil {
		return
	}
	r.DiscoveredAt = sp(d.DiscoveredAt)
	r.Node = sp(d.Node)
	if d.Cluster != nil {
		r.Cluster = sp(d.Cluster.Name)
	}
	if d.Node == "" {
		r.Posted = bp(false)
		r.PostError = sp("nothing to post: the node could not be read")
		return
	}
	if e := p.post(DiscoveryPath, devsig.PveDiscoveryPrefix, d); e != "" {
		r.Posted, r.PostError = bp(false), sp(e)
	} else {
		r.Posted = bp(true)
	}
}

func (p *pveLib) Discover() action.PveOutcome {
	d := pve.Discover(context.Background(), p.host(), p.opts())
	r := newResult("discover")
	p.postDiscovery(&d, &r)
	out := action.PveOutcome{Result: r}
	switch {
	case d.Node == "":
		out.Outcome, out.Reason, out.Detail = "failed", "discovery_failed", "this node could not be read: "+errCodes(d.Errors)
	case r.Posted == nil || !*r.Posted:
		out.Outcome, out.Reason, out.Detail = "failed", "discovery_post_failed", "the discovery was made but the portal did not accept it: "+deref(r.PostError)
	default:
		out.Outcome, out.Detail = "succeeded", fmt.Sprintf("discovered and posted: %d node(s), %d guest(s), %d error(s)", len(d.Nodes), len(d.Guests), len(d.Errors))
	}
	return out
}

func errCodes(es []pve.ScanError) string {
	var c []string
	for _, e := range es {
		c = append(c, e.Code)
	}
	return strings.Join(c, ", ")
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (p *pveLib) NodeStep(s pve.StepParams) action.PveOutcome {
	ctx := context.Background()
	h := p.host()
	var sr pve.StepResult
	switch s.Step {
	case pve.PurposeEnter:
		sr = pve.Enter(ctx, h, p.opts(), s)
	case pve.PurposeExit:
		sr = pve.Exit(ctx, h, p.opts(), s)
	case pve.PurposeReboot:
		sr = pve.NodeReboot(ctx, h, p.opts(), s)
	default:
		return action.PveOutcome{Outcome: "refused", Reason: "params_not_allowed", Result: newResult(s.Step)}
	}
	r := newResult(s.Step)
	if sr.Refusals != nil {
		r.Refusals = sr.Refusals
	}
	if sr.Moved != nil {
		r.Moved = sr.Moved
	}
	if sr.Remaining != nil {
		r.Remaining = sr.Remaining
	}
	r.BootID, r.Kernel = sp(sr.BootID), sp(sr.Kernel)
	// The portal decides the next step from a signed discovery, never from this result's word.
	p.postDiscovery(sr.Discovery, &r)
	return action.PveOutcome{Outcome: sr.Outcome, Reason: sr.Reason, Detail: sr.Detail, Result: r}
}

// ct finds the container, opens its files and checks everything a Method B
// operation needs. The closer must be called.
func (p *pveLib) ct(ctx context.Context, h pve.Host, ctid, fingerprint string, need bool, r *action.PveResult) (pve.CT, linuxpkg.System, *pve.CTRunner, string, func(), *action.PveOutcome) {
	r.CTID = sp(ctid)
	refuse := func(code, msg string) (pve.CT, linuxpkg.System, *pve.CTRunner, string, func(), *action.PveOutcome) {
		r.Refusals = append(r.Refusals, pve.Refusal{Code: code, Message: msg})
		return pve.CT{}, nil, nil, "", func() {}, &action.PveOutcome{Outcome: "refused", Reason: code, Detail: msg, Result: *r}
	}
	ct, why := pve.LocateCT(ctx, h, ctid)
	if why != nil {
		return refuse(why.Code, why.Message)
	}
	r.Node = sp(ct.Node)
	var sys linuxpkg.System
	closer := func() {}
	if p.o.CTSys != nil {
		sys = p.o.CTSys(ctid)
		if sys == nil {
			return refuse("ct_unreadable", "the container's files cannot be read")
		}
	} else {
		pr, err := pve.OpenProcRoot(ct.PID, ctid)
		if err != nil {
			return refuse("ct_unreadable", "the container's files cannot be read: "+err.Error())
		}
		sys, closer = pr, func() { _ = pr.Close() }
	}
	if pve.ManagedInside(sys) {
		closer()
		return refuse(pve.CTManagedInside, "container "+ctid+" runs Rem0te's management worker itself (Method A): it is managed from inside, never also from its node")
	}
	fp := pve.Fingerprint(sys, ctid)
	r.Fingerprint = sp(fp)
	if need && fp == "" {
		closer()
		return refuse(pve.CTIdentityUnknown, "container "+ctid+"'s identity (its /etc/machine-id) cannot be read, so nothing is changed in it")
	}
	if fingerprint != "" && fp != fingerprint {
		closer()
		return refuse(pve.CTIdentityChanged, "container "+ctid+" is not the container this plan names: its fingerprint changed (a new container reusing the CTID, or a rebuilt one)")
	}
	return ct, sys, &pve.CTRunner{Host: h.Run, HostSys: h.Sys, CTID: ctid}, fp, closer, nil
}

func (p *pveLib) postCTScan(ctx context.Context, ct pve.CT, sys linuxpkg.System, run *pve.CTRunner, fp string) *string {
	st := linuxpkg.Scan(ctx, sys, run, linuxpkg.ScanOptions{EndpointID: p.endpointID, Identity: p.id.Digest(), Now: p.o.Now})
	at := time.Now().UTC()
	if p.o.Now != nil {
		at = p.o.Now().UTC()
	}
	// Milliseconds: a node's statements only move forward, and two in one second must still be told apart.
	w := CTScan{Schema: CTScanSchema, EndpointID: p.endpointID, Identity: p.id.Digest(), Node: ct.Node, CTID: ct.CTID, Fingerprint: sp(fp), ScannedAt: at.Format("2006-01-02T15:04:05.000Z"), Scan: st}
	if e := p.post(CTScanPath, devsig.PveCTScanPrefix, w); e != "" {
		return &e
	}
	return nil
}

func (p *pveLib) txn(ctx context.Context, sys linuxpkg.System, run linuxpkg.Runner) (linuxpkg.TxnEnv, error) {
	det := linuxpkg.Detect(ctx, sys, run)
	now := func() time.Time { return time.Now().UTC() }
	if p.o.Now != nil {
		now = func() time.Time { return p.o.Now().UTC() }
	}
	e := linuxpkg.Env{Sys: sys, Run: run, Det: det, Now: now}
	a, err := linuxpkg.NewAdapter(e)
	if err != nil {
		return linuxpkg.TxnEnv{}, err
	}
	return linuxpkg.TxnEnv{Env: e, A: a, EndpointID: p.endpointID, Identity: p.id.Digest(), LockWait: p.o.LockWait, LockPoll: p.o.LockPoll, Sleep: p.o.Sleep}, nil
}

// kernelRefusal: a container shares its node's kernel; a transaction that
// names one is never run in a container (the directive's "never install
// host kernel updates through container policies").
func kernelRefusal(m *linuxpkg.Manifest, r *action.PveResult) *action.PveOutcome {
	if m == nil || !m.Kernel {
		return nil
	}
	msg := "the transaction names a kernel package: a container shares its node's kernel, which is maintained with the node"
	r.Refusals = append(r.Refusals, pve.Refusal{Code: "kernel_in_container", Message: msg})
	return &action.PveOutcome{Outcome: "refused", Reason: "kernel_in_container", Detail: msg, Result: *r}
}

func (p *pveLib) CTPackages(ctid, fingerprint, mode string, pkgs []action.LinuxPkgRef, downloadOnly bool) action.PveOutcome {
	ctx := context.Background()
	h := p.host()
	r := newResult("ct-" + mode)
	ct, sys, run, fp, closer, no := p.ct(ctx, h, ctid, fingerprint, mode != "scan", &r)
	if no != nil {
		return *no
	}
	defer closer()
	if mode == "scan" {
		if e := p.postCTScan(ctx, ct, sys, run, fp); e != nil {
			r.Posted, r.PostError = bp(false), e
			return action.PveOutcome{Outcome: "failed", Reason: "scan_post_failed", Detail: "the container was scanned but the portal did not accept it: " + *e, Result: r}
		}
		r.Posted = bp(true)
		return action.PveOutcome{Outcome: "succeeded", Detail: "container " + ctid + " scanned and posted", Result: r}
	}
	tx, err := p.txn(ctx, sys, run)
	if err != nil {
		o := unsupported(mode, err)
		r.Packages = &o.Result
		return action.PveOutcome{Outcome: o.Outcome, Reason: o.Reason, Detail: o.Detail, Result: r}
	}
	var t linuxpkg.TxnOutcome
	if mode == "preview" {
		t = tx.Preview(ctx, toWants(pkgs), downloadOnly)
		if no := kernelRefusal(t.Manifest, &r); no != nil {
			return *no
		}
	} else {
		t = tx.Verify(ctx, toWants(pkgs))
	}
	o := fromTxn(mode, t)
	r.Packages = &o.Result
	return action.PveOutcome{Outcome: o.Outcome, Reason: o.Reason, Detail: o.Detail, Result: r}
}

func (p *pveLib) CTInstall(ctid, fingerprint string, raw json.RawMessage, bandwidthKBps *int) action.PveOutcome {
	ctx := context.Background()
	h := p.host()
	r := newResult("ct-install")
	m, err := decodeManifest(raw)
	if err != nil || m.DownloadOnly {
		return action.PveOutcome{Outcome: "refused", Reason: linuxpkg.ErrManifestInvalid, Detail: "the approved manifest does not decode as an install", Result: r}
	}
	if no := kernelRefusal(&m, &r); no != nil {
		return *no
	}
	ct, sys, run, fp, closer, no := p.ct(ctx, h, ctid, fingerprint, true, &r)
	if no != nil {
		return *no
	}
	defer closer()
	tx, err := p.txn(ctx, sys, run)
	if err != nil {
		o := unsupported("install", err)
		r.Packages = &o.Result
		return action.PveOutcome{Outcome: o.Outcome, Reason: o.Reason, Detail: o.Detail, Result: r}
	}
	o := fromTxn("install", tx.Execute(ctx, m, bandwidthKBps))
	r.Packages = &o.Result
	if o.Outcome != "refused" {
		if e := p.postCTScan(ctx, ct, sys, run, fp); e != nil {
			r.Posted, r.PostError = bp(false), e
		} else {
			r.Posted = bp(true)
		}
	}
	return action.PveOutcome{Outcome: o.Outcome, Reason: o.Reason, Detail: o.Detail, Result: r}
}

func (p *pveLib) CTRestart(ctid, fingerprint string) action.PveOutcome {
	ctx := context.Background()
	h := p.host()
	r := newResult("ct-restart")
	ct, _, _, _, closer, no := p.ct(ctx, h, ctid, fingerprint, true, &r)
	if no != nil {
		return *no
	}
	closer()
	before := ct.PID
	if e := pve.RebootCT(ctx, h, ctid); e != "" {
		return action.PveOutcome{Outcome: "failed", Reason: "ct_restart_failed", Detail: "pct reboot failed: " + e, Result: r}
	}
	deadline := time.Now().Add(5 * time.Minute)
	if p.o.Now != nil {
		deadline = p.o.Now().Add(5 * time.Minute)
	}
	for {
		now, why := pve.LocateCT(ctx, h, ctid)
		if why == nil && now.PID != before {
			return action.PveOutcome{Outcome: "succeeded", Detail: "container " + ctid + " restarted and running again", Result: r}
		}
		t := time.Now()
		if p.o.Now != nil {
			t = p.o.Now()
		}
		if !t.Before(deadline) {
			msg := "container " + ctid + " has not come back running with a new init process"
			if why != nil {
				msg += ": " + why.Message
			}
			return action.PveOutcome{Outcome: "failed", Reason: "ct_not_back", Detail: msg, Result: r}
		}
		sleep := p.o.Sleep
		if sleep == nil {
			sleep = time.Sleep
		}
		sleep(5 * time.Second)
	}
}

// NewPve is the Proxmox library as the worker's actions reach it.
func NewPve(o *Options, id Identity, endpointID string) action.PveOps {
	return &pveLib{o: o, id: id, endpointID: endpointID}
}

// Snapshot is linux.pve.snapshot@1 (0.276, §282): one named snapshot of one
// guest on this node, through internal/pve's fixed argv. Nothing here rolls
// back, deletes or restores.
func (p *pveLib) Snapshot(s pve.SnapshotParams) action.PveOutcome {
	r := newResult("snapshot")
	r.Node = sp(s.Node)
	res := pve.Snapshot(context.Background(), p.host(), s)
	r.Snapshot = res.Snapshot
	return action.PveOutcome{Outcome: res.Outcome, Reason: res.Reason, Detail: res.Detail, Result: r}
}
