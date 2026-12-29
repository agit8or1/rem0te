package action

// RustDesk permanent password rotation on Linux (0.309, §313,
// ra.credentials linux): linux.rustdesk.rotate@1, run by the Linux management
// worker. Changed in 0.309 at the owner's decision of 2026-12-28.
//
// The worker draws the new password here (crypto/rand), encrypts it to the
// server's escrow key named in the signed plan (the same X25519 key, HKDF and
// AES-256-GCM as windows.localadmin.rotate, SealToEscrow, bound to the job,
// the device and the fixed label RustdeskEscrowAccount), keeps the ciphertext
// in its own state folder before anything changes, then applies the password
// with the one fixed argv `rustdesk --password <pw>` (linuxpkg.ToolRustdesk).
// Only the ciphertext and its commitment are reported; the plaintext lives
// only in this process's memory and is wiped. The server never sends a
// password to the device, and the sh agent (§24) still acts on nothing.

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// RustdeskRotateAction is the catalog id.
const RustdeskRotateAction = "linux.rustdesk.rotate"

// RustdeskEscrowAccount is the label the escrow's associated data names in
// place of an account. A ':' is in no local account name LocalAdminAccountRE
// allows, so a RustDesk ciphertext can never be read as a LAPS one.
const RustdeskEscrowAccount = "rustdesk:permanent"

// RustdeskPasswordLength: alphanumeric, without characters easily misread.
const RustdeskPasswordLength = 20

// LinuxRustdesk is what linux.rustdesk.rotate does on the worker's machine;
// nil where not available. linuxhost.Ops is the real one.
type LinuxRustdesk interface {
	// RustdeskInstalled: the allowlisted rustdesk executable resolves here.
	RustdeskInstalled() bool
	// SetRustdeskPassword runs `rustdesk --password <pw>` and nothing else.
	SetRustdeskPassword(pw []byte) error
}

// RustdeskRotateResult is linux.rustdesk.rotate's report. Never the password.
type RustdeskRotateResult struct {
	// Set: rustdesk accepted the new password (exit status 0).
	Set bool `json:"set"`
	// Escrow: present once the password may be RustDesk's.
	Escrow *Escrow `json:"escrow,omitempty"`
	// Installed: linux.rustdesk.reinstall only (0.315.1): the RustDesk
	// version the package database shows after the reinstall.
	Installed string `json:"installed,omitempty"`
}

// RustdeskRotateParams is a verified plan's escrow key.
type RustdeskRotateParams struct {
	EscrowKey []byte
	EscrowKid string
}

// ParseRustdeskRotateParams accepts exactly escrowKey and escrowKid, a key id
// that is the key's own and an X25519 public key.
func ParseRustdeskRotateParams(p map[string]any) (RustdeskRotateParams, error) {
	if len(p) != 2 {
		return RustdeskRotateParams{}, errors.New("exactly two parameters")
	}
	k, ok := p["escrowKey"].(string)
	if !ok || !escrowKeyRE.MatchString(k) {
		return RustdeskRotateParams{}, errors.New("escrowKey is not a 32-byte key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil || len(raw) != 32 {
		return RustdeskRotateParams{}, errors.New("escrowKey is not a 32-byte key")
	}
	kid, ok := p["escrowKid"].(string)
	if !ok || !escrowKidRE.MatchString(kid) || kid != EscrowKid(raw) {
		return RustdeskRotateParams{}, errors.New("escrowKid does not name escrowKey")
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return RustdeskRotateParams{}, errors.New("escrowKey is not an X25519 public key")
	}
	return RustdeskRotateParams{EscrowKey: raw, EscrowKid: kid}, nil
}

func rustdeskRotateParamsOK(p map[string]any) bool {
	_, err := ParseRustdeskRotateParams(p)
	return err == nil
}

func rustdeskPendingPath(o Options, jobID string) string {
	return filepath.Join(o.dir("rustdesk"), jobID+".json")
}

func rustdeskRotatePrecheck(p *Plan, o Options) *Result {
	if o.Rustdesk == nil {
		return &Result{Outcome: "failed", Reason: "no_rustdesk_host", Detail: "this worker cannot set the RustDesk password here"}
	}
	if _, err := ParseRustdeskRotateParams(p.Params); err != nil {
		return refuse("params_not_allowed", err.Error())
	}
	if !o.Rustdesk.RustdeskInstalled() {
		return &Result{Outcome: "not_executed", Reason: "rustdesk_missing", Detail: "RustDesk is not installed at its allowlisted path on this computer, so nothing was changed"}
	}
	return nil
}

func rotateRustdeskLinux(p *Plan, o Options) Result {
	r := started(o)
	rp, _ := ParseRustdeskRotateParams(p.Params)
	rr := &RustdeskRotateResult{}
	r.Rustdesk = rr
	pw, err := GeneratePassword(RustdeskPasswordLength, "alnum", cryptoIntn)
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "generate_failed", "the worker could not draw a password; nothing was changed"
		return r
	}
	defer wipe(pw)
	endpointID := ""
	if len(p.Targets) > 0 {
		endpointID = p.Targets[0].EndpointID
	}
	esc, err := SealToEscrow(pw, rp.EscrowKey, rp.EscrowKid, EscrowAAD(p.JobID, endpointID, RustdeskEscrowAccount, rp.EscrowKid))
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "escrow_failed", "the worker could not encrypt the password to the escrow key; nothing was changed"
		return r
	}
	// The ciphertext is kept before RustDesk changes, so an interrupted run
	// still reports what it may have set (rustdeskRotateInterrupted).
	if err := os.MkdirAll(o.dir("rustdesk"), 0o700); err != nil || atomicWrite(rustdeskPendingPath(o, p.JobID), pendingEscrow{JobID: p.JobID, Account: RustdeskEscrowAccount, Escrow: esc, At: o.now().UTC().Format(time.RFC3339)}) != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "escrow_not_kept", "the worker could not keep the encrypted password before changing it; nothing was changed"
		return r
	}
	journalStep(o, p, "setting_password")
	if err := o.Rustdesk.SetRustdeskPassword(pw); err != nil {
		// The password may or may not have reached RustDesk's configuration.
		rr.Escrow = &esc
		r.Outcome, r.Reason, r.Detail = "uncertain", "set_failed", "rustdesk --password did not succeed: "+trim(scrub(err.Error(), pw))+"; the encrypted password is reported as unconfirmed"
		return r
	}
	rr.Set, rr.Escrow = true, &esc
	r.Outcome, r.Detail = "succeeded", "rustdesk --password exited 0; the new password is escrowed to the server"
	r.Observed["set"] = "true"
	return r
}

// rustdeskRotateInterrupted reports the ciphertext kept before the change, as
// unconfirmed: the password may or may not have been set.
func rustdeskRotateInterrupted(params map[string]any, o Options, r *Result) {
	if _, err := ParseRustdeskRotateParams(params); err != nil {
		return
	}
	var pe pendingEscrow
	raw, err := os.ReadFile(rustdeskPendingPath(o, r.JobID))
	if err != nil || json.Unmarshal(raw, &pe) != nil || pe.JobID != r.JobID || pe.Account != RustdeskEscrowAccount {
		r.Rustdesk = &RustdeskRotateResult{}
		return
	}
	esc := pe.Escrow
	r.Rustdesk = &RustdeskRotateResult{Escrow: &esc}
	r.Detail += "; the password may have been changed, so its encrypted copy is reported as unconfirmed"
}
