package action

// Local administrator password rotation with escrow (0.268, §271,
// sec.local-admin-passwords): windows.localadmin.rotate@1.
//
// One managed local administrator account on one Windows computer, named by
// the customer's policy and nothing else. The computer:
//
//  1. reads whether Microsoft's Windows LAPS (its CSP, Group Policy or local
//     configuration root, with a backup directory of Entra ID or Active
//     Directory) or legacy Microsoft LAPS (AdmPwd) manages local
//     administrator passwords here, and refuses if either does, or if it
//     cannot tell (unknown is never "not configured"): Rem0te never fights
//     Windows LAPS;
//  2. reads the account: it must exist and be in the local Administrators
//     group, or be missing with create-if-missing signed in the plan (then
//     it is created and added to Administrators);
//  3. generates the password here, from crypto/rand, with the length and
//     character set the plan names (closed values), with at least one
//     character of each class;
//  4. encrypts it to the portal's escrow public key named in the signed
//     plan (X25519, HKDF-SHA256, AES-256-GCM, bound to the job, the device,
//     the account and the key id) and writes only that ciphertext to its own
//     SYSTEM-only state folder — before it changes anything, so an
//     interruption still reports what it set;
//  5. sets it (NetUserSetInfo, or NetUserAdd with the group membership);
//  6. checks it with a network logon (LogonUser, LOGON32_LOGON_NETWORK),
//     which opens no session and loads no profile, and closes the token.
//
// The plaintext password exists only in this process's memory: it is never
// logged, journaled, reported or written. The result carries the ciphertext
// and a salted SHA-256 commitment; the signed statement carries the
// commitment and the ciphertext's SHA-256. "succeeded" only when the logon
// check accepted the password. The server never sends a password to the
// device.
//
// High impact on any computer, one computer per plan, never in direct mode
// (its Precheck refuses a direct plan; the signer and the portal refuse it
// first). Refused on a domain controller, which has no local accounts.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// LocalAdminAction is the catalog id.
const LocalAdminAction = "windows.localadmin.rotate"

// EscrowSchema names the ciphertext envelope; EscrowInfo is the HKDF info
// and the first line of the AEAD's associated data; CommitPrefix is the
// commitment's domain separation. The portal's copy is
// apps/api/src/local-admin/escrow.ts; keep them in step.
const (
	EscrowSchema = "rem0te-laps-escrow/1"
	EscrowInfo   = "rem0te-laps-escrow-v1"
	CommitPrefix = "rem0te-laps-commit-v1\n"
)

// LocalAdminLengths and LocalAdminCharsets are the closed values a plan may
// name (the portal's LOCAL_ADMIN_LENGTHS and LOCAL_ADMIN_CHARSETS).
var LocalAdminLengths = []int{16, 20, 24, 32}
var LocalAdminCharsets = []string{"alnum", "alnum_symbols"}

const (
	upperChars  = "ABCDEFGHJKLMNPQRSTUVWXYZ"
	lowerChars  = "abcdefghijkmnopqrstuvwxyz"
	digitChars  = "23456789"
	symbolChars = "!#%+-=?@^_~*"
)

// LocalAdminAccountRE: a local account name Windows accepts and a plan may
// name — a letter first, then letters, digits, '.', '_' or '-', at most 20
// characters, not ending in '.'. Never a domain account, a path or a SID.
var LocalAdminAccountRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._-]{0,19}$`)

// reservedAccounts are never managed: Windows' own service and guest accounts.
var reservedAccounts = map[string]bool{"guest": true, "defaultaccount": true, "wdagutilityaccount": true, "krbtgt": true}

var escrowKeyRE = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
var escrowKidRE = regexp.MustCompile(`^[0-9a-f]{16}$`)

// LocalAdminParams is a verified plan's closed parameters.
type LocalAdminParams struct {
	Account   string
	Create    bool
	Length    int
	Charset   string
	EscrowKey []byte // the portal's X25519 public key, 32 bytes
	EscrowKid string // hex of the first 8 bytes of its SHA-256
}

// ParseLocalAdminParams accepts exactly account, create, length, charset,
// escrowKey and escrowKid, each of its type and closed value, and a key id
// that is the key's own.
func ParseLocalAdminParams(p map[string]any) (LocalAdminParams, error) {
	var out LocalAdminParams
	if len(p) != 6 {
		return out, errors.New("exactly six parameters")
	}
	acct, ok := p["account"].(string)
	if !ok || !LocalAdminAccountRE.MatchString(acct) || strings.HasSuffix(acct, ".") || reservedAccounts[strings.ToLower(acct)] {
		return out, errors.New("account is not a local account name the policy may name")
	}
	create, ok := p["create"].(bool)
	if !ok {
		return out, errors.New("create must be true or false")
	}
	ln, ok := p["length"].(float64)
	if !ok || ln != float64(int(ln)) || !containsInt(LocalAdminLengths, int(ln)) {
		return out, errors.New("length is not one of the closed values")
	}
	cs, ok := p["charset"].(string)
	if !ok || !containsStr(LocalAdminCharsets, cs) {
		return out, errors.New("charset is not one of the closed values")
	}
	k, ok := p["escrowKey"].(string)
	if !ok || !escrowKeyRE.MatchString(k) {
		return out, errors.New("escrowKey is not a 32-byte key")
	}
	raw, err := base64.RawURLEncoding.DecodeString(k)
	if err != nil || len(raw) != 32 {
		return out, errors.New("escrowKey is not a 32-byte key")
	}
	kid, ok := p["escrowKid"].(string)
	if !ok || !escrowKidRE.MatchString(kid) || kid != EscrowKid(raw) {
		return out, errors.New("escrowKid does not name escrowKey")
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return out, errors.New("escrowKey is not an X25519 public key")
	}
	return LocalAdminParams{Account: acct, Create: create, Length: int(ln), Charset: cs, EscrowKey: raw, EscrowKid: kid}, nil
}

func localAdminParamsOK(p map[string]any) bool { _, err := ParseLocalAdminParams(p); return err == nil }

// EscrowKid is the key id of an escrow public key: the first 16 hex of its SHA-256.
func EscrowKid(pub []byte) string { s := sha256.Sum256(pub); return hex.EncodeToString(s[:8]) }

func containsInt(a []int, v int) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}
func containsStr(a []string, v string) bool {
	for _, x := range a {
		if x == v {
			return true
		}
	}
	return false
}

// ── What the device reads ───────────────────────────────────────────────────

// RegDword is one REG_DWORD as read: Present false when the value is absent.
type RegDword struct {
	Present bool
	Value   uint32
}

// LapsRoot is one Windows LAPS policy root: whether its key exists, how many
// values it holds, and its BackupDirectory and AdministratorAccountName.
type LapsRoot struct {
	Exists          bool
	Values          int
	BackupDirectory RegDword
	AccountName     string
}

// LapsReading is what LocalAdminHost.Laps reads: the three Windows LAPS
// roots in Windows' own order of precedence (CSP, Group Policy, local
// configuration) and legacy Microsoft LAPS's AdmPwdEnabled.
type LapsReading struct {
	CSP, GPO, Local LapsRoot
	LegacyExists    bool
	LegacyEnabled   RegDword
}

// AccountInfo is what LocalAdminHost.Account reads about one local account.
type AccountInfo struct {
	Exists        bool
	Administrator bool // a member of the local Administrators group (S-1-5-32-544)
	Disabled      bool
	BuiltIn       bool // RID 500
}

// Logon check outcomes: the password was accepted (Verified), accepted but a
// logon restriction applies after it (Restricted: a disabled account, a
// logon type not granted, logon hours; Windows checks those only once the
// password is right), or refused (Rejected).
const (
	LogonVerified   = "verified"
	LogonRestricted = "restricted"
	LogonRejected   = "rejected"
)

// LocalAdminHost is everything that touches Windows; tests and the
// simulator fake it (localadmin_windows.go is the real one).
type LocalAdminHost interface {
	// Laps reads the Windows LAPS and legacy LAPS policy roots. An error is
	// "cannot tell", never "not configured".
	Laps() (LapsReading, error)
	// Account reads one local account and its Administrators membership.
	Account(name string) (AccountInfo, error)
	// Create adds the local account with this password and puts it in the
	// local Administrators group, or leaves no account behind.
	Create(name, password string) error
	// SetPassword sets an existing local account's password.
	SetPassword(name, password string) error
	// VerifyLogon checks the password with a network logon that opens no
	// session and closes its token: LogonVerified, LogonRestricted or
	// LogonRejected, with Windows' words; an error is "cannot tell".
	VerifyLogon(name, password string) (string, string, error)
}

// LapsState is the device's reading in words: who manages local
// administrator passwords here.
type LapsState struct {
	// WindowsLaps: configured (a backup directory of Entra ID or Active
	// Directory), disabled (a policy root with backup directory 0 or
	// none), not_configured (no root), or unknown.
	WindowsLaps string `json:"windowsLaps"`
	// Source: csp, gpo or local — the root Windows LAPS reads; "" if none.
	Source string `json:"source,omitempty"`
	// BackupDirectory: entra, active_directory, disabled; "" if none.
	BackupDirectory string `json:"backupDirectory,omitempty"`
	// AccountName: the account Windows LAPS manages, as its policy names it.
	AccountName string `json:"accountName,omitempty"`
	// LegacyLaps: enabled (AdmPwdEnabled 1), not_configured, or unknown.
	LegacyLaps string `json:"legacyLaps"`
}

// Conflict reports the refusal a reading gives, "" when Rem0te may manage.
// Unknown is never "not configured".
func (s LapsState) Conflict() (string, string) {
	switch {
	case s.WindowsLaps == "unknown" || s.LegacyLaps == "unknown":
		return "laps_unreadable", "the device could not read whether Windows LAPS manages local administrator passwords, so nothing was changed"
	case s.WindowsLaps == "configured":
		where := map[string]string{"entra": "Microsoft Entra ID", "active_directory": "Active Directory"}[s.BackupDirectory]
		return "windows_laps_configured", "Windows LAPS manages local administrator passwords on this device (its " + s.Source + " policy backs them up to " + where + "); Rem0te does not compete with it"
	case s.LegacyLaps == "enabled":
		return "legacy_laps_configured", "legacy Microsoft LAPS (AdmPwd) manages the local administrator password on this device; Rem0te does not compete with it"
	}
	return "", ""
}

// ReadLapsState reads the roots and decides in words. Windows LAPS reads the
// first root that exists and holds a value; its BackupDirectory 1 is Entra
// ID, 2 Active Directory, 0 or none disabled. Any other value is unknown.
func ReadLapsState(h LocalAdminHost) LapsState {
	r, err := h.Laps()
	if err != nil {
		return LapsState{WindowsLaps: "unknown", LegacyLaps: "unknown"}
	}
	s := LapsState{WindowsLaps: "not_configured", LegacyLaps: "not_configured"}
	for _, x := range []struct {
		name string
		root LapsRoot
	}{{"csp", r.CSP}, {"gpo", r.GPO}, {"local", r.Local}} {
		if !x.root.Exists || x.root.Values == 0 {
			continue
		}
		s.Source = x.name
		s.AccountName = trimTo(x.root.AccountName, 64)
		switch {
		case !x.root.BackupDirectory.Present || x.root.BackupDirectory.Value == 0:
			s.WindowsLaps, s.BackupDirectory = "disabled", "disabled"
		case x.root.BackupDirectory.Value == 1:
			s.WindowsLaps, s.BackupDirectory = "configured", "entra"
		case x.root.BackupDirectory.Value == 2:
			s.WindowsLaps, s.BackupDirectory = "configured", "active_directory"
		default:
			s.WindowsLaps, s.BackupDirectory = "unknown", ""
		}
		break
	}
	if r.LegacyExists && r.LegacyEnabled.Present {
		switch r.LegacyEnabled.Value {
		case 1:
			s.LegacyLaps = "enabled"
		case 0:
			s.LegacyLaps = "not_configured"
		default:
			s.LegacyLaps = "unknown"
		}
	}
	return s
}

// ── The result ──────────────────────────────────────────────────────────────

// Escrow is the password encrypted to the portal's escrow key, and its
// commitment. Never the password.
type Escrow struct {
	Schema string `json:"schema"`
	Kid    string `json:"kid"`
	// Epk: the one-time X25519 public key, base64url (no padding).
	Epk string `json:"epk"`
	// Nonce and Ct: AES-256-GCM's 12-byte nonce and the ciphertext with its tag, base64url.
	Nonce string `json:"nonce"`
	Ct    string `json:"ct"`
	// CommitSalt (16 bytes, hex) and Commitment: SHA-256 of CommitPrefix,
	// the salt and the password, hex. The portal checks it after opening.
	CommitSalt string `json:"commitSalt"`
	Commitment string `json:"commitment"`
}

// CiphertextSHA256 is the SHA-256 of the ciphertext bytes, hex: what the
// signed statement names.
func (e Escrow) CiphertextSHA256() string {
	b, _ := base64.RawURLEncoding.DecodeString(e.Ct)
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// LocalAdminResult is windows.localadmin.rotate's report.
type LocalAdminResult struct {
	Laps    LapsState `json:"laps"`
	Account string    `json:"account"`
	// Existed: the account was there before; Created: this run created it.
	Existed bool `json:"existed"`
	Created bool `json:"created"`
	// Disabled and BuiltIn as read before the change.
	Disabled bool `json:"disabled"`
	BuiltIn  bool `json:"builtIn"`
	// Set: Windows accepted the new password. Check: verified, restricted,
	// rejected or unverified.
	Set   bool   `json:"set"`
	Check string `json:"check,omitempty"`
	// Escrow: present only when the password may now be the account's.
	Escrow *Escrow `json:"escrow,omitempty"`
}

// ── The password ────────────────────────────────────────────────────────────

func charsetClasses(cs string) []string {
	if cs == "alnum_symbols" {
		return []string{upperChars, lowerChars, digitChars, symbolChars}
	}
	return []string{upperChars, lowerChars, digitChars}
}

// GeneratePassword draws length characters uniformly from the charset with
// crypto/rand, and draws again until every class appears (so each valid
// password is equally likely). Characters easily misread (O 0 I l 1) are
// not in the charset.
func GeneratePassword(length int, charset string, rnd func(max int) (int, error)) ([]byte, error) {
	classes := charsetClasses(charset)
	all := strings.Join(classes, "")
	for attempt := 0; attempt < 1000; attempt++ {
		pw := make([]byte, length)
		for i := range pw {
			n, err := rnd(len(all))
			if err != nil {
				return nil, err
			}
			pw[i] = all[n]
		}
		ok := true
		for _, c := range classes {
			if !strings.ContainsAny(string(pw), c) {
				ok = false
				break
			}
		}
		if ok {
			return pw, nil
		}
		wipe(pw)
	}
	return nil, errors.New("could not draw a password with every class")
}

func cryptoIntn(max int) (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0, err
	}
	return int(n.Int64()), nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// EscrowAAD binds a ciphertext to its job, device, account and key.
func EscrowAAD(jobID, endpointID, account, kid string) []byte {
	return []byte(EscrowInfo + "\n" + jobID + "\n" + endpointID + "\n" + account + "\n" + kid)
}

// SealToEscrow encrypts the password to the escrow public key: a one-time
// X25519 key, HKDF-SHA256 over the shared secret (salt: the one-time key
// then the escrow key; info EscrowInfo) for an AES-256-GCM key, a random
// nonce, and EscrowAAD as associated data.
func SealToEscrow(password, recipient []byte, kid string, aad []byte) (Escrow, error) {
	curve := ecdh.X25519()
	pub, err := curve.NewPublicKey(recipient)
	if err != nil {
		return Escrow{}, err
	}
	eph, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return Escrow{}, err
	}
	shared, err := eph.ECDH(pub)
	if err != nil {
		return Escrow{}, err
	}
	salt := append(append([]byte{}, eph.PublicKey().Bytes()...), recipient...)
	key, err := hkdf.Key(sha256.New, shared, salt, EscrowInfo, 32)
	wipe(shared)
	if err != nil {
		return Escrow{}, err
	}
	block, err := aes.NewCipher(key)
	wipe(key)
	if err != nil {
		return Escrow{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return Escrow{}, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return Escrow{}, err
	}
	commitSalt := make([]byte, 16)
	if _, err := rand.Read(commitSalt); err != nil {
		return Escrow{}, err
	}
	ct := gcm.Seal(nil, nonce, password, aad)
	return Escrow{
		Schema: EscrowSchema, Kid: kid,
		Epk:   base64.RawURLEncoding.EncodeToString(eph.PublicKey().Bytes()),
		Nonce: base64.RawURLEncoding.EncodeToString(nonce), Ct: base64.RawURLEncoding.EncodeToString(ct),
		CommitSalt: hex.EncodeToString(commitSalt), Commitment: Commitment(commitSalt, password),
	}, nil
}

// Commitment is hex SHA-256 of CommitPrefix, the salt and the password.
func Commitment(salt, password []byte) string {
	h := sha256.New()
	h.Write([]byte(CommitPrefix))
	h.Write(salt)
	h.Write(password)
	return hex.EncodeToString(h.Sum(nil))
}

// OpenEscrow decrypts an escrow with the escrow private key and checks its
// commitment. The device never holds that key: the tests and the simulator
// use it to prove the round trip, as the portal does.
func OpenEscrow(e Escrow, priv []byte, aad []byte) ([]byte, error) {
	if e.Schema != EscrowSchema {
		return nil, errors.New("not an escrow")
	}
	curve := ecdh.X25519()
	sk, err := curve.NewPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	epk, err1 := base64.RawURLEncoding.DecodeString(e.Epk)
	nonce, err2 := base64.RawURLEncoding.DecodeString(e.Nonce)
	ct, err3 := base64.RawURLEncoding.DecodeString(e.Ct)
	salt, err4 := hex.DecodeString(e.CommitSalt)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return nil, errors.New("malformed escrow")
	}
	pk, err := curve.NewPublicKey(epk)
	if err != nil {
		return nil, err
	}
	shared, err := sk.ECDH(pk)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Key(sha256.New, shared, append(append([]byte{}, epk...), sk.PublicKey().Bytes()...), EscrowInfo, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pw, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, err
	}
	if Commitment(salt, pw) != e.Commitment {
		wipe(pw)
		return nil, errors.New("commitment does not match")
	}
	return pw, nil
}

// ── The run ─────────────────────────────────────────────────────────────────

// pendingEscrowPath: the ciphertext written before anything changes, so an
// interrupted run still reports it (never the password).
func pendingEscrowPath(o Options, jobID string) string {
	return filepath.Join(o.dir("localadmin"), jobID+".json")
}

type pendingEscrow struct {
	JobID   string `json:"jobId"`
	Account string `json:"account"`
	Escrow  Escrow `json:"escrow"`
	At      string `json:"at"`
}

// PendingEscrowKeep: how long a ciphertext written before a change is kept
// in the state folder once its job is long done.
const PendingEscrowKeep = 30 * 24 * time.Hour

func prunePendingEscrows(o Options, keep string) {
	ents, err := os.ReadDir(o.dir("localadmin"))
	if err != nil {
		return
	}
	for _, e := range ents {
		if e.Name() == keep+".json" {
			continue
		}
		if fi, err := e.Info(); err == nil && o.now().Sub(fi.ModTime()) > PendingEscrowKeep {
			_ = os.Remove(filepath.Join(o.dir("localadmin"), e.Name()))
		}
	}
}

// localAdminPrecheck: never direct; a host to act with; not a domain
// controller; no Windows LAPS or legacy LAPS (and not unknown); the account
// present and an administrator, or missing with create signed.
func localAdminPrecheck(p *Plan, o Options) *Result {
	if p.Policy.Approval != "" {
		return refuse("direct_not_allowed", "rotating a local administrator password always needs its approvers; it is never signed in direct mode")
	}
	if o.LocalAdmin == nil {
		return &Result{Outcome: "failed", Reason: "no_local_admin", Detail: "this agent cannot manage local administrator passwords here"}
	}
	lp, err := ParseLocalAdminParams(p.Params)
	if err != nil {
		return refuse("params_not_allowed", err.Error())
	}
	// 0.311 (§271): once the release owner publishes the escrow key list in
	// the signed update chain, only a listed key is used (escrowkeys.go).
	if r := escrowKeyRefusal(o.EscrowKeys, lp); r != nil {
		return r
	}
	if pt, err := o.Platform.ProductType(); err != nil || pt == 2 {
		return refuse("domain_controller", "a domain controller has no local accounts; Rem0te does not manage its passwords")
	}
	st := ReadLapsState(o.LocalAdmin)
	if reason, detail := st.Conflict(); reason != "" {
		r := refuse(reason, detail)
		r.LocalAdmin = &LocalAdminResult{Laps: st, Account: lp.Account}
		return r
	}
	acct, err := o.LocalAdmin.Account(lp.Account)
	if err != nil {
		return &Result{Outcome: "not_executed", Reason: "account_unreadable", Detail: "the device could not read the account, so nothing was changed", LocalAdmin: &LocalAdminResult{Laps: st, Account: lp.Account}}
	}
	la := &LocalAdminResult{Laps: st, Account: lp.Account, Existed: acct.Exists, Disabled: acct.Disabled, BuiltIn: acct.BuiltIn}
	switch {
	case !acct.Exists && !lp.Create:
		r := refuse("account_missing", "the account does not exist here and the plan does not create it")
		r.LocalAdmin = la
		return r
	case acct.Exists && !acct.Administrator:
		r := refuse("not_administrator", "the account exists but is not in the local Administrators group; Rem0te manages only an administrator and never adds an existing account to the group")
		r.LocalAdmin = la
		return r
	}
	return nil
}

func rotateLocalAdmin(p *Plan, o Options) Result {
	r := started(o)
	lp, _ := ParseLocalAdminParams(p.Params)
	st := ReadLapsState(o.LocalAdmin)
	la := &LocalAdminResult{Laps: st, Account: lp.Account}
	r.LocalAdmin = la
	// Read again right before acting: the precheck's reading may be seconds old.
	if reason, detail := st.Conflict(); reason != "" {
		r.Outcome, r.Reason, r.Detail = "refused", reason, detail
		return r
	}
	acct, err := o.LocalAdmin.Account(lp.Account)
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "not_executed", "account_unreadable", "the device could not read the account, so nothing was changed"
		return r
	}
	la.Existed, la.Disabled, la.BuiltIn = acct.Exists, acct.Disabled, acct.BuiltIn
	if (!acct.Exists && !lp.Create) || (acct.Exists && !acct.Administrator) {
		r.Outcome, r.Reason, r.Detail = "refused", "account_changed", "the account changed since the device checked it; nothing was changed"
		return r
	}
	if er := escrowKeyRefusal(o.EscrowKeys, lp); er != nil {
		r.Outcome, r.Reason, r.Detail = er.Outcome, er.Reason, er.Detail
		return r
	}
	pw, err := GeneratePassword(lp.Length, lp.Charset, cryptoIntn)
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "generate_failed", "the device could not draw a password; nothing was changed"
		return r
	}
	defer wipe(pw)
	endpointID := ""
	if len(p.Targets) > 0 {
		endpointID = p.Targets[0].EndpointID
	}
	esc, err := SealToEscrow(pw, lp.EscrowKey, lp.EscrowKid, EscrowAAD(p.JobID, endpointID, lp.Account, lp.EscrowKid))
	if err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "escrow_failed", "the device could not encrypt the password to the escrow key; nothing was changed"
		return r
	}
	// The ciphertext is on disk before the password changes: an interrupted
	// run reports it (InterruptedResult), so a password set is never lost.
	if err := os.MkdirAll(o.dir("localadmin"), 0o700); err == nil {
		err = atomicWrite(pendingEscrowPath(o, p.JobID), pendingEscrow{JobID: p.JobID, Account: lp.Account, Escrow: esc, At: o.now().UTC().Format(time.RFC3339)})
		if err != nil {
			r.Outcome, r.Reason, r.Detail = "failed", "escrow_not_kept", "the device could not keep the encrypted password before changing it; nothing was changed"
			return r
		}
	} else {
		r.Outcome, r.Reason, r.Detail = "failed", "escrow_not_kept", "the device could not keep the encrypted password before changing it; nothing was changed"
		return r
	}
	prunePendingEscrows(o, p.JobID)
	journalStep(o, p, "setting_password")
	if !acct.Exists {
		if err := o.LocalAdmin.Create(lp.Account, string(pw)); err != nil {
			r.Outcome, r.Reason, r.Detail = "failed", "create_failed", "creating the account failed: "+trim(scrub(err.Error(), pw))+"; no account was left behind"
			return r
		}
		la.Created = true
	} else if err := o.LocalAdmin.SetPassword(lp.Account, string(pw)); err != nil {
		r.Outcome, r.Reason, r.Detail = "failed", "set_failed", "Windows refused the new password: "+trim(scrub(err.Error(), pw))+"; the old one is unchanged"
		return r
	}
	la.Set = true
	// From here the password may be the account's: the escrow goes with every outcome.
	la.Escrow = &esc
	journalStep(o, p, "checking_logon")
	check, words, err := o.LocalAdmin.VerifyLogon(lp.Account, string(pw))
	switch {
	case err != nil:
		la.Check = "unverified"
		r.Outcome, r.Reason, r.Detail = "uncertain", "unverified", "the password was set, but the logon check could not tell whether it works: "+trim(scrub(err.Error(), pw))
	case check == LogonVerified:
		la.Check = LogonVerified
		r.Outcome, r.Detail = "succeeded", "set and accepted by a network logon check (no session opened)"
	case check == LogonRestricted:
		la.Check = LogonRestricted
		r.Outcome, r.Detail = "succeeded", "set and accepted; Windows then applied a logon restriction ("+trim(scrub(words, pw))+"), which it checks only once the password is right"
	default:
		la.Check = LogonRejected
		r.Outcome, r.Reason, r.Detail = "uncertain", "logon_rejected", "Windows said the password was set, but a logon check refused it ("+trim(scrub(words, pw))+"); the escrowed password may not be the account's"
	}
	r.Observed["account"] = lp.Account
	r.Observed["check"] = la.Check
	if la.Created {
		r.Observed["created"] = "true"
	}
	return r
}

// scrub removes the password from any text Windows returned, so it can
// never reach a result even if an error echoed it.
func scrub(s string, pw []byte) string {
	if len(pw) == 0 {
		return s
	}
	return strings.ReplaceAll(s, string(pw), "[redacted]")
}

// unreadLaps: an interrupted job does not read again; what it saw is unknown.
var unreadLaps = LapsState{WindowsLaps: "unknown", LegacyLaps: "unknown"}

// localAdminInterrupted reports, for a job the agent stopped during, the
// ciphertext it kept before changing anything: the password may or may not
// have been set, so the portal keeps it escrowed as unconfirmed.
func localAdminInterrupted(params map[string]any, o Options, r *Result) {
	lp, err := ParseLocalAdminParams(params)
	if err != nil {
		return
	}
	var pe pendingEscrow
	raw, err := os.ReadFile(pendingEscrowPath(o, r.JobID))
	if err != nil || json.Unmarshal(raw, &pe) != nil || pe.JobID != r.JobID || pe.Account != lp.Account {
		r.LocalAdmin = &LocalAdminResult{Laps: unreadLaps, Account: lp.Account, Check: "unverified"}
		return
	}
	esc := pe.Escrow
	r.LocalAdmin = &LocalAdminResult{Laps: unreadLaps, Account: lp.Account, Check: "unverified", Escrow: &esc}
	r.Detail += "; the password may have been changed, so its encrypted copy is reported as unconfirmed"
}
