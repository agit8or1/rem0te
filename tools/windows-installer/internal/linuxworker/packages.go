//go:build linux

package linuxworker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// The worker's package library, as linux.packages.* reaches it (0.259,
// §261). internal/action has verified the plan, the pause and the
// revocations; this file turns the plan's parameters into the package
// library's calls (internal/linuxpkg: detection, preflight, re-simulation,
// the package manager through a fixed argv, the package-database
// verification) and posts the signed scan statement. It runs no program
// itself: every command is the library's, through its allowlist.

// ScanPath is where the signed rem0te-linux-scan/1 statement is posted.
const ScanPath = "/linux-updates/scan"

type packages struct {
	o          *Options
	id         Identity
	endpointID string
}

func (p *packages) sys() linuxpkg.System {
	if p.o.PkgSys != nil {
		return p.o.PkgSys
	}
	return linuxpkg.Host()
}

func (p *packages) runner(s linuxpkg.System) linuxpkg.Runner {
	if p.o.PkgRun != nil {
		return p.o.PkgRun
	}
	return linuxpkg.ExecRunner{Sys: s}
}

func (p *packages) now() time.Time {
	if p.o.Now != nil {
		return p.o.Now().UTC()
	}
	return time.Now().UTC()
}

// txn detects this computer and returns its transaction environment.
func (p *packages) txn(ctx context.Context) (linuxpkg.TxnEnv, error) {
	s := p.sys()
	r := p.runner(s)
	det := linuxpkg.Detect(ctx, s, r)
	e := linuxpkg.Env{Sys: s, Run: r, Det: det, Now: p.now}
	a, err := linuxpkg.NewAdapter(e)
	if err != nil {
		return linuxpkg.TxnEnv{}, err
	}
	return linuxpkg.TxnEnv{Env: e, A: a, EndpointID: p.endpointID, Identity: p.id.Digest(), LockWait: p.o.LockWait, LockPoll: p.o.LockPoll, Sleep: p.o.Sleep}, nil
}

// postScan scans, signs the statement with this computer's device key and
// posts it with the device secret. It returns the summary for the result.
func (p *packages) postScan(ctx context.Context) (*action.LinuxScanSummary, linuxpkg.PMKind) {
	s := p.sys()
	st := linuxpkg.Scan(ctx, s, p.runner(s), linuxpkg.ScanOptions{EndpointID: p.endpointID, Identity: p.id.Digest(), Now: p.now})
	sum := &action.LinuxScanSummary{ScannedAt: st.ScannedAt, Updates: len(st.Updates), Errors: []string{}}
	for _, e := range st.Errors {
		sum.Errors = append(sum.Errors, e.Code)
	}
	fail := func(msg string) (*action.LinuxScanSummary, linuxpkg.PMKind) {
		sum.PostError = &msg
		return sum, st.PM.Kind
	}
	key, err := devsig.Load(p.o.StateDir)
	if err != nil {
		return fail("this computer's device key is unavailable: " + err.Error())
	}
	signed, err := devsig.Sign(key, devsig.LinuxScanPrefix, st)
	if err != nil {
		return fail("the statement could not be signed: " + err.Error())
	}
	body, _ := json.Marshal(map[string]any{"endpointId": p.endpointID, "agentSecret": p.id.Secret, "signed": signed})
	hc := p.o.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Post(p.id.APIBase+ScanPath, "application/json", bytes.NewReader(body))
	if err != nil {
		return fail("the portal could not be reached: " + err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		var e struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(raw, &e)
		return fail(strings.TrimSpace(fmt.Sprintf("HTTP %d %s %s", resp.StatusCode, e.Code, e.Message)))
	}
	sum.Posted = true
	return sum, st.PM.Kind
}

func strp(s string) *string { return &s }

// fromTxn turns the library's outcome into the action's result.
func fromTxn(kind string, t linuxpkg.TxnOutcome) action.LinuxPkgOutcome {
	r := action.LinuxPkgResult{Kind: kind, Manifest: json.RawMessage("null"), Changes: append([]string{}, t.Changes...), Preflight: []action.LinuxPreflight{},
		Before: []action.LinuxPkgVersion{}, After: []action.LinuxPkgVersion{}, Packages: []action.LinuxPkgCheck{}}
	if t.Manifest != nil {
		if b, err := json.Marshal(t.Manifest); err == nil {
			r.Manifest = b
		}
	}
	if t.ManifestSha256 != "" {
		r.ManifestSha256 = strp(t.ManifestSha256)
	}
	r.DownloadBytes = t.DownloadBytes
	for _, e := range t.Preflight {
		r.Preflight = append(r.Preflight, action.LinuxPreflight{Code: e.Code, Message: e.Message})
	}
	for _, v := range t.Before {
		r.Before = append(r.Before, action.LinuxPkgVersion{Name: v.Name, Arch: v.Arch, Version: v.Version})
	}
	for _, v := range t.After {
		r.After = append(r.After, action.LinuxPkgVersion{Name: v.Name, Arch: v.Arch, Version: v.Version})
	}
	for _, c := range t.Packages {
		r.Packages = append(r.Packages, action.LinuxPkgCheck{Name: c.Name, Arch: c.Arch, Want: c.Want, Installed: c.Installed, OK: c.OK})
	}
	r.Verified = t.Verified
	if t.Verified != nil {
		// 0.300 (pm.linux-download-cache-verify): a download is verified in
		// the package cache, never by the package database.
		by := "package-db"
		if t.VerifiedBy != "" {
			by = t.VerifiedBy
		}
		r.VerifiedBy = strp(by)
	}
	r.RebootRequired = t.RebootRequired
	r.RestartServices = t.RestartServices
	if t.Recovery != nil {
		r.Recovery = &action.LinuxRecovery{State: t.Recovery.State, Procedure: t.Recovery.Procedure}
	}
	if t.Bandwidth != nil {
		b := &action.LinuxBandwidth{RequestedKBps: t.Bandwidth.RequestedKBps, Applied: t.Bandwidth.Applied}
		if t.Bandwidth.Note != "" {
			b.Note = strp(t.Bandwidth.Note)
		}
		r.Bandwidth = b
	}
	if t.LockWaited > 0 {
		n := int64(t.LockWaited / time.Second)
		r.LockWaitedSec = &n
	}
	if t.Refresh != nil {
		f := &action.LinuxRefresh{OK: t.Refresh.OK, At: t.Refresh.At, Repos: []action.LinuxRepoRefresh{}, Errors: append([]string{}, t.Refresh.Errors...)}
		for _, x := range t.Refresh.Repos {
			f.Repos = append(f.Repos, action.LinuxRepoRefresh{Repo: x.Repo, OK: x.OK, Error: x.Error})
		}
		r.Refresh = f
	}
	return action.LinuxPkgOutcome{Outcome: t.Outcome, Reason: t.Reason, Detail: t.Detail, Result: r}
}

func unsupported(kind string, err error) action.LinuxPkgOutcome {
	o := fromTxn(kind, linuxpkg.TxnOutcome{})
	o.Outcome, o.Reason, o.Detail = "failed", linuxpkg.ErrUnsupported, "this computer's package manager is not one the worker manages: "+err.Error()
	return o
}

func toWants(pkgs []action.LinuxPkgRef) []linuxpkg.PkgWant {
	out := make([]linuxpkg.PkgWant, 0, len(pkgs))
	for _, x := range pkgs {
		out = append(out, linuxpkg.PkgWant{Name: x.Name, Arch: x.Arch, Version: x.Version})
	}
	return out
}

func (p *packages) Scan(mode string, pkgs []action.LinuxPkgRef, downloadOnly bool) action.LinuxPkgOutcome {
	ctx := context.Background()
	sum, pm := p.postScan(ctx)
	var out action.LinuxPkgOutcome
	switch mode {
	case "scan":
		out = fromTxn("scan", linuxpkg.TxnOutcome{})
		switch {
		case pm == linuxpkg.PMNone:
			out.Outcome, out.Reason, out.Detail = "failed", linuxpkg.ErrNoPackageManager, "no supported package manager was found; the scan says what was detected"
		case !sum.Posted:
			out.Outcome, out.Reason, out.Detail = "failed", "scan_post_failed", "the scan was made but the portal did not accept it: "+*sum.PostError
		default:
			out.Outcome, out.Detail = "succeeded", fmt.Sprintf("scanned and posted the signed statement: %d update(s), %d error(s)", sum.Updates, len(sum.Errors))
		}
	case "preview", "verify":
		tx, err := p.txn(ctx)
		if err != nil {
			out = unsupported(mode, err)
			break
		}
		if mode == "preview" {
			out = fromTxn(mode, tx.Preview(ctx, toWants(pkgs), downloadOnly))
		} else {
			out = fromTxn(mode, tx.Verify(ctx, toWants(pkgs)))
		}
	default:
		out = fromTxn(mode, linuxpkg.TxnOutcome{Outcome: "failed", Reason: "params_not_allowed", Detail: "unknown scan mode"})
	}
	out.Result.Scan = sum
	return out
}

func (p *packages) Refresh() action.LinuxPkgOutcome {
	ctx := context.Background()
	tx, err := p.txn(ctx)
	if err != nil {
		return unsupported("refresh", err)
	}
	return fromTxn("refresh", tx.Refresh(ctx))
}

func decodeManifest(raw json.RawMessage) (linuxpkg.Manifest, error) {
	var m linuxpkg.Manifest
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&m); err != nil {
		return m, err
	}
	if m.ManifestSha256 == "" {
		return m, errors.New("no manifestSha256")
	}
	return m, nil
}

func (p *packages) Transaction(raw json.RawMessage, bandwidthKBps *int) action.LinuxPkgOutcome {
	ctx := context.Background()
	m, err := decodeManifest(raw)
	kind := "install"
	if m.DownloadOnly {
		kind = "download"
	}
	if err != nil {
		o := fromTxn(kind, linuxpkg.TxnOutcome{})
		o.Outcome, o.Reason, o.Detail = "refused", linuxpkg.ErrManifestInvalid, "the approved manifest does not decode: "+err.Error()
		return o
	}
	tx, err := p.txn(ctx)
	if err != nil {
		return unsupported(kind, err)
	}
	out := fromTxn(kind, tx.Execute(ctx, m, bandwidthKBps))
	if kind == "install" && out.Outcome != "refused" {
		// What the portal shows next is a fresh scan, signed, not this
		// result's word for it.
		sum, _ := p.postScan(ctx)
		out.Result.Scan = sum
	}
	return out
}

func (p *packages) Interrupted(raw json.RawMessage) action.LinuxPkgOutcome {
	ctx := context.Background()
	kind := "install"
	m, err := decodeManifest(raw)
	if err == nil && m.DownloadOnly {
		kind = "download"
	}
	tx, terr := p.txn(ctx)
	if terr != nil {
		o := fromTxn(kind, linuxpkg.TxnOutcome{Outcome: "uncertain", Reason: "interrupted", Recovery: &linuxpkg.Recovery{State: "interrupted", Procedure: linuxpkg.RecoveryProcedure(linuxpkg.PMNone)}})
		return o
	}
	var mp *linuxpkg.Manifest
	if err == nil {
		mp = &m
	}
	return fromTxn(kind, tx.Interrupted(ctx, mp))
}

// Software installs or removes one package at its edition
// (linux.software.install@1 / uninstall@1, 0.315, pm.linux-new-package-install;
// changed in 0.315.0 at the owner's decision of 2026-12-28) through
// linuxpkg's TxnEnv.Change, and after anything ran sends a fresh signed scan.
func (p *packages) Software(op, name, edition string) action.LinuxPkgOutcome {
	ctx := context.Background()
	kind := action.LinuxSoftwareKind(op)
	tx, err := p.txn(ctx)
	if err != nil {
		return unsupported(kind, err)
	}
	out := fromTxn(kind, tx.Change(ctx, op, name, edition))
	if out.Outcome != "refused" {
		sum, _ := p.postScan(ctx)
		out.Result.Scan = sum
	}
	return out
}

// SoftwareInterrupted describes the package after a change that was running
// when the worker stopped. It only reads.
func (p *packages) SoftwareInterrupted(op, name, edition string) action.LinuxPkgOutcome {
	ctx := context.Background()
	kind := action.LinuxSoftwareKind(op)
	tx, err := p.txn(ctx)
	if err != nil {
		return fromTxn(kind, linuxpkg.TxnOutcome{Outcome: "uncertain", Reason: "interrupted", Recovery: &linuxpkg.Recovery{State: "interrupted", Procedure: linuxpkg.RecoveryProcedure(linuxpkg.PMNone)}})
	}
	return fromTxn(kind, tx.ChangeInterrupted(ctx, op, name, edition))
}

// NewPackages is the package library as the worker's actions reach it, for
// a computer named endpointID (the worker's real-distro test drives the
// install path through internal/action with it; PollOnce makes its own).
func NewPackages(o *Options, id Identity, endpointID string) action.LinuxPackages {
	return &packages{o: o, id: id, endpointID: endpointID}
}
