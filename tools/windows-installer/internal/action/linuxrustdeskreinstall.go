package action

// Reinstalling RustDesk on Linux (0.315.1, ra.linux-reinstall):
// linux.rustdesk.reinstall@1, run by the Linux management worker. Changed in
// 0.315.1 at the owner's decision of 2026-12-28.
//
// The plan names the RustDesk version and the SHA-256 of each architecture's
// package exactly as the signed release's posix/rustdesk.txt says them
// (§207), and the escrow key of §271/§313; nothing else, and no URL or path.
// The worker reads posix/rustdesk.txt again itself, through the signed update
// chain under the root built into it (refused under a signed pause covering
// updates), and refuses a plan whose version or digest is not what that file
// says now. It downloads only that version's package for its own architecture
// from the one fixed location the verified installer uses, and keeps it only
// if its SHA-256 is the signed one. The package is installed with the
// package library's fixed argv (linuxpkg.InstallRustdeskDeb, no shell). Only
// once the package database shows that version does the worker draw a new
// permanent password, escrow it to the server's key before anything changes
// and apply it with `rustdesk --password` (as linux.rustdesk.rotate does), so
// the server stores a password only once the device confirms it; until then
// the previous one stays stored. Never direct: two approvers always.

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"regexp"
	"time"
)

// RustdeskReinstallAction is the catalog id.
const RustdeskReinstallAction = "linux.rustdesk.reinstall"

var (
	rdVersionRE = regexp.MustCompile(`^[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}$`)
	rdShaRE     = regexp.MustCompile(`^([0-9a-f]{64})?$`)
)

// RustdeskRelease is what the signed posix/rustdesk.txt says for this
// computer: the version, this computer's architecture (x86_64 or aarch64)
// and its package's SHA-256 (empty when the release has none for it).
type RustdeskRelease struct {
	Version string
	Arch    string
	SHA256  string
}

// ErrUpdatesPaused is a signed pause covering updates: nothing is fetched.
var ErrUpdatesPaused = errors.New("updates are paused by the signed pause")

// LinuxRustdeskPackages is how linux.rustdesk.reinstall reaches the signed
// chain, the download and the package manager. internal/linuxworker
// implements it; tests fake it.
type LinuxRustdeskPackages interface {
	// SignedRustdeskRelease reads posix/rustdesk.txt through the signed
	// update chain (ErrUpdatesPaused under a pause covering updates).
	SignedRustdeskRelease() (RustdeskRelease, error)
	// FetchRustdeskPackage downloads rel's package and returns its local
	// path only when its SHA-256 is rel.SHA256. The caller removes it.
	FetchRustdeskPackage(rel RustdeskRelease) (string, error)
	// InstallRustdeskPackage installs it with the package library's fixed
	// argv and returns the version the package database shows.
	InstallRustdeskPackage(path, version string) (string, error)
}

// RustdeskReinstallParams is a verified plan's release and escrow key.
type RustdeskReinstallParams struct {
	Version   string
	SHA256    map[string]string // x86_64, aarch64
	EscrowKey []byte
	EscrowKid string
}

// ParseRustdeskReinstallParams accepts exactly version, sha256 {x86_64,
// aarch64} (at least one digest), escrowKey and escrowKid.
func ParseRustdeskReinstallParams(p map[string]any) (RustdeskReinstallParams, error) {
	if !keysExactly(p, "version", "sha256", "escrowKey", "escrowKid") {
		return RustdeskReinstallParams{}, errors.New("exactly version, sha256, escrowKey and escrowKid")
	}
	v, _ := p["version"].(string)
	if !rdVersionRE.MatchString(v) {
		return RustdeskReinstallParams{}, errors.New("version is not x.y.z")
	}
	sm, ok := p["sha256"].(map[string]any)
	if !ok || !keysExactly(sm, "x86_64", "aarch64") {
		return RustdeskReinstallParams{}, errors.New("sha256 names exactly x86_64 and aarch64")
	}
	shas := map[string]string{}
	for _, a := range []string{"x86_64", "aarch64"} {
		s, ok := sm[a].(string)
		if !ok || !rdShaRE.MatchString(s) {
			return RustdeskReinstallParams{}, errors.New("a package digest is not 64 hex or empty")
		}
		shas[a] = s
	}
	if shas["x86_64"] == "" && shas["aarch64"] == "" {
		return RustdeskReinstallParams{}, errors.New("no package digest")
	}
	k, ok := p["escrowKey"].(string)
	if !ok || !escrowKeyRE.MatchString(k) {
		return RustdeskReinstallParams{}, errors.New("escrowKey is not a 32-byte key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil || len(raw) != 32 {
		return RustdeskReinstallParams{}, errors.New("escrowKey is not a 32-byte key")
	}
	kid, ok := p["escrowKid"].(string)
	if !ok || !escrowKidRE.MatchString(kid) || kid != EscrowKid(raw) {
		return RustdeskReinstallParams{}, errors.New("escrowKid does not name escrowKey")
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return RustdeskReinstallParams{}, errors.New("escrowKey is not an X25519 public key")
	}
	return RustdeskReinstallParams{Version: v, SHA256: shas, EscrowKey: raw, EscrowKid: kid}, nil
}

func rustdeskReinstallParamsOK(p map[string]any) bool {
	_, err := ParseRustdeskReinstallParams(p)
	return err == nil
}

func rustdeskReinstallPrecheck(p *Plan, o Options) *Result {
	if p.Policy.Approval != "" {
		return refuse("direct_not_allowed", "reinstalling RustDesk always needs two approvers; it is never signed in direct mode")
	}
	if _, err := ParseRustdeskReinstallParams(p.Params); err != nil {
		return refuse("params_not_allowed", err.Error())
	}
	if o.Rustdesk == nil || o.RustdeskPkgs == nil {
		return &Result{Outcome: "failed", Reason: "no_rustdesk_host", Detail: "this worker cannot reinstall RustDesk here"}
	}
	return nil
}

func reinstallRustdeskLinux(p *Plan, o Options) Result {
	r := started(o)
	rp, _ := ParseRustdeskReinstallParams(p.Params)
	rr := &RustdeskRotateResult{}
	r.Rustdesk = rr
	rel, err := o.RustdeskPkgs.SignedRustdeskRelease()
	if errors.Is(err, ErrUpdatesPaused) {
		r.Outcome, r.Reason, r.Detail = "refused", "paused", "updates are paused by the signed pause; nothing was fetched or changed"
		return r
	}
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "release_unavailable", trim("the signed RustDesk release could not be read: "+err.Error())+"; nothing was changed"
		return r
	}
	want, known := rp.SHA256[rel.Arch]
	if !known || rel.Version != rp.Version || rel.SHA256 != want {
		r.Outcome, r.Reason, r.Detail = "refused", "rustdesk_release_changed", "the signed release now names RustDesk "+rel.Version+" or another package digest for "+rel.Arch+" than the approved plan; nothing was fetched. Ask again for the release signed now"
		return r
	}
	if rel.SHA256 == "" {
		r.Outcome, r.Reason, r.Detail = "refused", "no_package_for_arch", "the signed release has no RustDesk package for "+rel.Arch+"; nothing was changed"
		return r
	}
	journalStep(o, p, "downloading")
	path, err := o.RustdeskPkgs.FetchRustdeskPackage(rel)
	if path != "" {
		defer os.Remove(path)
	}
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "download_failed", trim("the package was not downloaded with its signed digest: "+err.Error())+"; nothing was changed"
		return r
	}
	journalStep(o, p, "installing")
	installed, err := o.RustdeskPkgs.InstallRustdeskPackage(path, rel.Version)
	if err != nil {
		// The package manager may have changed RustDesk; the stored password stays.
		r.Outcome, r.Reason, r.Detail = "uncertain", "install_failed", trim("installing RustDesk "+rel.Version+" did not finish as approved: "+err.Error())+"; no password was set, the stored one stays"
		return r
	}
	rr.Installed = installed
	r.Observed["installed"] = inert(installed, 40)
	pw, err := GeneratePassword(RustdeskPasswordLength, "alnum", cryptoIntn)
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "uncertain", "generate_failed", "RustDesk "+installed+" is installed, but the worker could not draw a password; the stored one stays"
		return r
	}
	defer wipe(pw)
	endpointID := ""
	if len(p.Targets) > 0 {
		endpointID = p.Targets[0].EndpointID
	}
	esc, err := SealToEscrow(pw, rp.EscrowKey, rp.EscrowKid, EscrowAAD(p.JobID, endpointID, RustdeskEscrowAccount, rp.EscrowKid))
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "uncertain", "escrow_failed", "RustDesk "+installed+" is installed, but the password could not be encrypted to the escrow key; no password was set"
		return r
	}
	if err := os.MkdirAll(o.dir("rustdesk"), 0o700); err != nil || atomicWrite(rustdeskPendingPath(o, p.JobID), pendingEscrow{JobID: p.JobID, Account: RustdeskEscrowAccount, Escrow: esc, At: o.now().UTC().Format(time.RFC3339)}) != nil {
		r.Outcome, r.Reason, r.Detail = "uncertain", "escrow_not_kept", "RustDesk "+installed+" is installed, but the encrypted password could not be kept before setting it; no password was set"
		return r
	}
	journalStep(o, p, "setting_password")
	if err := o.Rustdesk.SetRustdeskPassword(pw); err != nil {
		rr.Escrow = &esc
		r.Outcome, r.Reason, r.Detail = "uncertain", "set_failed", "RustDesk "+installed+" is installed, but rustdesk --password did not succeed: "+trim(scrub(err.Error(), pw))+"; the encrypted password is reported as unconfirmed"
		return r
	}
	rr.Set, rr.Escrow = true, &esc
	r.Outcome, r.Detail = "succeeded", "RustDesk "+installed+" reinstalled from the signed release's package (SHA-256 checked), and a new permanent password set and escrowed to the server"
	r.Observed["set"] = "true"
	return r
}

// rustdeskReinstallInterrupted reports the ciphertext kept before the
// password changed, as unconfirmed, if the run got that far.
func rustdeskReinstallInterrupted(params map[string]any, o Options, r *Result) {
	if _, err := ParseRustdeskReinstallParams(params); err != nil {
		return
	}
	var pe pendingEscrow
	raw, err := os.ReadFile(rustdeskPendingPath(o, r.JobID))
	if err != nil || json.Unmarshal(raw, &pe) != nil || pe.JobID != r.JobID || pe.Account != RustdeskEscrowAccount {
		r.Rustdesk = &RustdeskRotateResult{}
		r.Detail += "; RustDesk may be partly reinstalled; no password was set"
		return
	}
	esc := pe.Escrow
	r.Rustdesk = &RustdeskRotateResult{Escrow: &esc}
	r.Detail += "; the password may have been changed, so its encrypted copy is reported as unconfirmed"
}
