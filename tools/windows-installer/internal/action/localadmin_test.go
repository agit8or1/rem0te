package action

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Local administrator passwords (0.268, §271): windows.localadmin.rotate@1
// against a fake host. Windows LAPS or legacy LAPS (or not being able to
// tell) is refused with nothing changed; the password is drawn here,
// encrypted to the escrow key before anything changes, set, and checked; the
// result and the signed statement carry only the ciphertext and a
// commitment; direct mode is refused.

type fakeLocalAdmin struct {
	laps      LapsReading
	lapsErr   error
	accounts  map[string]*AccountInfo
	acctErr   error
	pw        map[string]string
	setErr    error
	createErr error
	check     string
	checkErr  error
	calls     []string
}

func newLocalAdmin() *fakeLocalAdmin {
	return &fakeLocalAdmin{accounts: map[string]*AccountInfo{"rem0te-admin": {Exists: true, Administrator: true}}, pw: map[string]string{}, check: LogonVerified}
}

func (h *fakeLocalAdmin) Laps() (LapsReading, error) {
	h.calls = append(h.calls, "laps")
	return h.laps, h.lapsErr
}
func (h *fakeLocalAdmin) Account(name string) (AccountInfo, error) {
	h.calls = append(h.calls, "account "+name)
	if h.acctErr != nil {
		return AccountInfo{}, h.acctErr
	}
	if a, ok := h.accounts[name]; ok {
		return *a, nil
	}
	return AccountInfo{}, nil
}
func (h *fakeLocalAdmin) Create(name, pw string) error {
	h.calls = append(h.calls, "create "+name)
	if h.createErr != nil {
		return h.createErr
	}
	h.accounts[name] = &AccountInfo{Exists: true, Administrator: true}
	h.pw[name] = pw
	return nil
}
func (h *fakeLocalAdmin) SetPassword(name, pw string) error {
	h.calls = append(h.calls, "set "+name)
	if h.setErr != nil {
		return h.setErr
	}
	h.pw[name] = pw
	return nil
}
func (h *fakeLocalAdmin) VerifyLogon(name, pw string) (string, string, error) {
	h.calls = append(h.calls, "logon "+name)
	if h.checkErr != nil {
		return "", "", h.checkErr
	}
	if h.pw[name] != pw {
		return LogonRejected, "The user name or password is incorrect.", nil
	}
	return h.check, "", nil
}

func (h *fakeLocalAdmin) changed() bool {
	for _, c := range h.calls {
		if strings.HasPrefix(c, "set ") || strings.HasPrefix(c, "create ") {
			return true
		}
	}
	return false
}

// escrowKeys: the portal's X25519 pair, as the tests hold it.
func escrowKeys(t *testing.T) (priv []byte, pubB64, kid string) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub := k.PublicKey().Bytes()
	return k.Bytes(), base64.RawURLEncoding.EncodeToString(pub), EscrowKid(pub)
}

func laParams(pub, kid string) map[string]any {
	return map[string]any{"account": "rem0te-admin", "create": false, "length": float64(20), "charset": "alnum_symbols", "escrowKey": pub, "escrowKid": kid}
}

func (f *fixture) runLocalAdmin(id string, plan map[string]any, h *fakeLocalAdmin) Result {
	f.t.Helper()
	plan["jobId"] = id
	o := f.opts()
	if h != nil {
		o.LocalAdmin = h
	}
	r, err := Run(id, f.envelope(plan, nil), o)
	if err != nil {
		f.t.Fatalf("run: %v", err)
	}
	return r
}

func TestLocalAdminParamsAreClosed(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	if _, err := ParseLocalAdminParams(laParams(pub, kid)); err != nil {
		t.Fatalf("valid params refused: %v", err)
	}
	_, other, otherKid := escrowKeys(t)
	bad := []func(p map[string]any){
		func(p map[string]any) { p["command"] = "net user" },
		func(p map[string]any) { delete(p, "create") },
		func(p map[string]any) { p["account"] = "DOMAIN\\admin" },
		func(p map[string]any) { p["account"] = "admin." },
		func(p map[string]any) { p["account"] = "Guest" },
		func(p map[string]any) { p["account"] = "krbtgt" },
		func(p map[string]any) { p["account"] = "a-name-much-too-long-x" },
		func(p map[string]any) { p["account"] = "1admin" },
		func(p map[string]any) { p["account"] = "ad min" },
		func(p map[string]any) { p["create"] = "true" },
		func(p map[string]any) { p["length"] = float64(15) },
		func(p map[string]any) { p["length"] = float64(20.5) },
		func(p map[string]any) { p["length"] = "20" },
		func(p map[string]any) { p["charset"] = "any" },
		func(p map[string]any) { p["escrowKey"] = other },
		func(p map[string]any) { p["escrowKid"] = otherKid },
		func(p map[string]any) { p["escrowKey"] = pub + "=" },
		func(p map[string]any) { p["escrowKey"] = "AAAA" },
	}
	for i, m := range bad {
		p := laParams(pub, kid)
		m(p)
		if localAdminParamsOK(p) {
			t.Fatalf("variant %d accepted: %v", i, p)
		}
	}
}

func TestGeneratePasswordUsesEveryClassAndOnlyTheCharset(t *testing.T) {
	for _, cs := range LocalAdminCharsets {
		for _, n := range LocalAdminLengths {
			for i := 0; i < 50; i++ {
				pw, err := GeneratePassword(n, cs, cryptoIntn)
				if err != nil || len(pw) != n {
					t.Fatalf("%s/%d: %v %d", cs, n, err, len(pw))
				}
				all := strings.Join(charsetClasses(cs), "")
				for _, c := range pw {
					if !strings.ContainsRune(all, rune(c)) {
						t.Fatalf("%q outside %s", c, cs)
					}
				}
				for _, cls := range charsetClasses(cs) {
					if !strings.ContainsAny(string(pw), cls) {
						t.Fatalf("%s/%d: no character of %q in %q", cs, n, cls, pw)
					}
				}
				if cs == "alnum" && strings.ContainsAny(string(pw), symbolChars) {
					t.Fatal("a symbol in an alphanumeric password")
				}
				if strings.ContainsAny(string(pw), "O0Il1 \"'\\$`&|<>") {
					t.Fatalf("an ambiguous or shell character in %q", pw)
				}
			}
		}
	}
	// Two draws are never the same (20 characters from 69 is ~120 bits).
	a, _ := GeneratePassword(20, "alnum_symbols", cryptoIntn)
	b, _ := GeneratePassword(20, "alnum_symbols", cryptoIntn)
	if string(a) == string(b) {
		t.Fatal("two draws were equal")
	}
	// A random source that fails stops it.
	if _, err := GeneratePassword(20, "alnum", func(int) (int, error) { return 0, errors.New("no entropy") }); err == nil {
		t.Fatal("generated without entropy")
	}
}

func TestEscrowRoundTripAndBinding(t *testing.T) {
	priv, pubB64, kid := escrowKeys(t)
	pub, _ := base64.RawURLEncoding.DecodeString(pubB64)
	aad := EscrowAAD(job, "ep-aaaaaaaa", "rem0te-admin", kid)
	pw := []byte("Xy7#correct-horse-42")
	e, err := SealToEscrow(pw, pub, kid, aad)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(e.Ct, string(pw)) || e.Schema != EscrowSchema || e.Kid != kid || len(e.Commitment) != 64 || len(e.CommitSalt) != 32 {
		t.Fatalf("escrow %+v", e)
	}
	got, err := OpenEscrow(e, priv, aad)
	if err != nil || string(got) != string(pw) {
		t.Fatalf("open: %v %q", err, got)
	}
	// Bound to the job, device, account and key.
	for _, other := range [][]byte{EscrowAAD("f"+job[1:], "ep-aaaaaaaa", "rem0te-admin", kid), EscrowAAD(job, "ep-bbbbbbbb", "rem0te-admin", kid), EscrowAAD(job, "ep-aaaaaaaa", "other", kid)} {
		if _, err := OpenEscrow(e, priv, other); err == nil {
			t.Fatal("opened under other associated data")
		}
	}
	// Another key cannot open it.
	priv2, _, _ := escrowKeys(t)
	if _, err := OpenEscrow(e, priv2, aad); err == nil {
		t.Fatal("opened with another key")
	}
	// A tampered ciphertext or commitment is refused.
	ct, _ := base64.RawURLEncoding.DecodeString(e.Ct)
	ct[0] ^= 1
	t2 := e
	t2.Ct = base64.RawURLEncoding.EncodeToString(ct)
	if _, err := OpenEscrow(t2, priv, aad); err == nil {
		t.Fatal("opened a tampered ciphertext")
	}
	t3 := e
	t3.Commitment = strings.Repeat("0", 64)
	if _, err := OpenEscrow(t3, priv, aad); err == nil {
		t.Fatal("accepted a wrong commitment")
	}
	// Two seals of one password differ (one-time key, nonce and salt).
	e2, _ := SealToEscrow(pw, pub, kid, aad)
	if e2.Ct == e.Ct || e2.Epk == e.Epk || e2.Commitment == e.Commitment {
		t.Fatal("a seal repeated")
	}
}

func TestLapsStateDecides(t *testing.T) {
	dw := func(v uint32) RegDword { return RegDword{Present: true, Value: v} }
	root := func(bd RegDword) LapsRoot {
		return LapsRoot{Exists: true, Values: 2, BackupDirectory: bd, AccountName: "LapsAdmin"}
	}
	cases := []struct {
		name   string
		r      LapsReading
		err    error
		win    string
		src    string
		legacy string
		reason string
	}{
		{"nothing", LapsReading{}, nil, "not_configured", "", "not_configured", ""},
		{"csp entra", LapsReading{CSP: root(dw(1))}, nil, "configured", "csp", "not_configured", "windows_laps_configured"},
		{"gpo ad", LapsReading{GPO: root(dw(2))}, nil, "configured", "gpo", "not_configured", "windows_laps_configured"},
		{"local disabled", LapsReading{Local: root(dw(0))}, nil, "disabled", "local", "not_configured", ""},
		{"root with no backup value", LapsReading{GPO: LapsRoot{Exists: true, Values: 1}}, nil, "disabled", "gpo", "not_configured", ""},
		{"an empty csp root does not hide gpo", LapsReading{CSP: LapsRoot{Exists: true}, GPO: root(dw(2))}, nil, "configured", "gpo", "not_configured", "windows_laps_configured"},
		{"csp wins over gpo", LapsReading{CSP: root(dw(0)), GPO: root(dw(2))}, nil, "disabled", "csp", "not_configured", ""},
		{"backup directory 3", LapsReading{CSP: root(dw(3))}, nil, "unknown", "csp", "not_configured", "laps_unreadable"},
		{"legacy enabled", LapsReading{LegacyExists: true, LegacyEnabled: dw(1)}, nil, "not_configured", "", "enabled", "legacy_laps_configured"},
		{"legacy off", LapsReading{LegacyExists: true, LegacyEnabled: dw(0)}, nil, "not_configured", "", "not_configured", ""},
		{"legacy odd", LapsReading{LegacyExists: true, LegacyEnabled: dw(7)}, nil, "not_configured", "", "unknown", "laps_unreadable"},
		{"unreadable", LapsReading{}, errors.New("Access is denied."), "unknown", "", "unknown", "laps_unreadable"},
	}
	for _, c := range cases {
		h := newLocalAdmin()
		h.laps, h.lapsErr = c.r, c.err
		s := ReadLapsState(h)
		reason, _ := s.Conflict()
		if s.WindowsLaps != c.win || s.Source != c.src || s.LegacyLaps != c.legacy || reason != c.reason {
			t.Fatalf("%s: got %+v reason %q", c.name, s, reason)
		}
	}
}

func TestLocalAdminRotateEscrowsAndVerifies(t *testing.T) {
	f := newFixture(t)
	priv, pub, kid := escrowKeys(t)
	h := newLocalAdmin()
	r := f.runLocalAdmin(laJob(1), highPlan(LocalAdminAction, laParams(pub, kid)), h)
	expect(t, r, "succeeded", "")
	la := r.LocalAdmin
	if la == nil || la.Escrow == nil || !la.Set || la.Check != LogonVerified || la.Created || !la.Existed || la.Laps.WindowsLaps != "not_configured" {
		t.Fatalf("result %+v", la)
	}
	set := h.pw["rem0te-admin"]
	if len(set) != 20 {
		t.Fatalf("set %d characters", len(set))
	}
	// The escrow opens to exactly the password set, bound to this job and device.
	got, err := OpenEscrow(*la.Escrow, priv, EscrowAAD(laJob(1), "ep-aaaaaaaa", "rem0te-admin", kid))
	if err != nil || string(got) != set {
		t.Fatalf("escrow does not open to the password set: %v", err)
	}
	// The password appears nowhere in the result, the journal, the results
	// folder or the state folder: only the ciphertext and the commitment.
	b, _ := json.Marshal(r)
	if strings.Contains(string(b), set) {
		t.Fatal("the password is in the result")
	}
	_ = filepath.Walk(f.dir, func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			raw, _ := os.ReadFile(p)
			if strings.Contains(string(raw), set) {
				t.Fatalf("the password is on disk in %s", p)
			}
		}
		return nil
	})
	// The signed statement names the ciphertext's hash and the commitment.
	if r.Signed == nil {
		t.Fatal("unsigned result")
	}
	raw, _ := base64.StdEncoding.DecodeString(r.Signed.Statement)
	var st map[string]any
	_ = json.Unmarshal(raw, &st)
	lc, _ := st["localAdmin"].(map[string]any)
	if lc["ciphertextSha256"] != la.Escrow.CiphertextSHA256() || lc["commitment"] != la.Escrow.Commitment || lc["kid"] != kid || lc["account"] != "rem0te-admin" || strings.Contains(string(raw), la.Escrow.Ct) {
		t.Fatalf("statement %s", raw)
	}
	// A replay reports the recorded result and sets nothing again.
	n := len(h.calls)
	r2 := f.runLocalAdmin(laJob(1), highPlan(LocalAdminAction, laParams(pub, kid)), h)
	if r2.Outcome != "succeeded" || len(h.calls) != n || h.pw["rem0te-admin"] != set {
		t.Fatalf("replay acted again: %v", h.calls[n:])
	}
	// A second rotation draws a different password.
	r3 := f.runLocalAdmin(laJob(2), highPlan(LocalAdminAction, laParams(pub, kid)), h)
	expect(t, r3, "succeeded", "")
	if h.pw["rem0te-admin"] == set {
		t.Fatal("the same password twice")
	}
}

func TestLocalAdminRefusesWindowsLapsAndUnknown(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	for i, c := range []struct {
		laps   LapsReading
		err    error
		reason string
	}{
		{LapsReading{CSP: LapsRoot{Exists: true, Values: 1, BackupDirectory: RegDword{true, 1}}}, nil, "windows_laps_configured"},
		{LapsReading{GPO: LapsRoot{Exists: true, Values: 3, BackupDirectory: RegDword{true, 2}}}, nil, "windows_laps_configured"},
		{LapsReading{LegacyExists: true, LegacyEnabled: RegDword{true, 1}}, nil, "legacy_laps_configured"},
		{LapsReading{}, errors.New("Access is denied."), "laps_unreadable"},
	} {
		f := newFixture(t)
		h := newLocalAdmin()
		h.laps, h.lapsErr = c.laps, c.err
		r := f.runLocalAdmin(laJob(10+i), highPlan(LocalAdminAction, laParams(pub, kid)), h)
		expect(t, r, "refused", c.reason)
		if h.changed() || r.LocalAdmin == nil || r.LocalAdmin.Escrow != nil {
			t.Fatalf("%s: changed %v / %+v", c.reason, h.calls, r.LocalAdmin)
		}
	}
}

func TestLocalAdminAccountRules(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	// Missing, not created: refused.
	f := newFixture(t)
	h := newLocalAdmin()
	p := laParams(pub, kid)
	p["account"] = "lapsadmin"
	expect(t, f.runLocalAdmin(laJob(20), highPlan(LocalAdminAction, p), h), "refused", "account_missing")
	if h.changed() {
		t.Fatal("changed on a refusal")
	}
	// Missing, create signed: created as an administrator with the escrowed password.
	p["create"] = true
	r := f.runLocalAdmin(laJob(21), highPlan(LocalAdminAction, p), h)
	expect(t, r, "succeeded", "")
	if !r.LocalAdmin.Created || r.LocalAdmin.Existed || !h.accounts["lapsadmin"].Administrator || r.Observed["created"] != "true" {
		t.Fatalf("not created: %+v", r.LocalAdmin)
	}
	// Exists but not an administrator: never added to the group.
	h.accounts["helpdesk"] = &AccountInfo{Exists: true}
	p["account"] = "helpdesk"
	expect(t, f.runLocalAdmin(laJob(22), highPlan(LocalAdminAction, p), h), "refused", "not_administrator")
	// Unreadable: nothing done.
	h2 := newLocalAdmin()
	h2.acctErr = errors.New("Access is denied.")
	expect(t, f.runLocalAdmin(laJob(23), highPlan(LocalAdminAction, laParams(pub, kid)), h2), "not_executed", "account_unreadable")
	if h2.changed() {
		t.Fatal("changed on an unreadable account")
	}
	// A failed create leaves nothing and returns no escrow.
	h3 := newLocalAdmin()
	h3.createErr = errors.New("The password does not meet the password policy requirements.")
	p3 := laParams(pub, kid)
	p3["account"], p3["create"] = "newadmin", true
	r = f.runLocalAdmin(laJob(24), highPlan(LocalAdminAction, p3), h3)
	expect(t, r, "failed", "create_failed")
	if r.LocalAdmin.Escrow != nil || r.LocalAdmin.Set {
		t.Fatal("escrow returned for a password never set")
	}
	// A refused set: the old password stands, no escrow.
	h4 := newLocalAdmin()
	h4.setErr = errors.New("Access is denied.")
	r = f.runLocalAdmin(laJob(25), highPlan(LocalAdminAction, laParams(pub, kid)), h4)
	expect(t, r, "failed", "set_failed")
	if r.LocalAdmin.Escrow != nil {
		t.Fatal("escrow returned for a refused set")
	}
	// A domain controller is refused.
	f2 := newFixture(t)
	f2.p.product = 2
	expect(t, f2.runLocalAdmin(laJob(26), highPlan(LocalAdminAction, laParams(pub, kid)), newLocalAdmin()), "refused", "domain_controller")
}

func TestLocalAdminLogonCheckOutcomes(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	f := newFixture(t)
	h := newLocalAdmin()
	h.check = LogonRestricted
	r := f.runLocalAdmin(laJob(30), highPlan(LocalAdminAction, laParams(pub, kid)), h)
	expect(t, r, "succeeded", "")
	if r.LocalAdmin.Check != LogonRestricted {
		t.Fatal(r.LocalAdmin.Check)
	}
	// The check cannot tell: uncertain, with the escrow (the password may be set).
	h2 := newLocalAdmin()
	h2.checkErr = errors.New("RPC server unavailable")
	r = f.runLocalAdmin(laJob(31), highPlan(LocalAdminAction, laParams(pub, kid)), h2)
	expect(t, r, "uncertain", "unverified")
	if r.LocalAdmin.Escrow == nil || !r.LocalAdmin.Set {
		t.Fatal("an unverified set must still report its escrow")
	}
	// Windows says set, the logon refuses it: uncertain, never succeeded.
	h3 := &rejectingLocalAdmin{newLocalAdmin()}
	o := f.opts()
	o.LocalAdmin = h3
	plan := highPlan(LocalAdminAction, laParams(pub, kid))
	plan["jobId"] = laJob(33)
	r, _ = Run(laJob(33), f.envelope(plan, nil), o)
	expect(t, r, "uncertain", "logon_rejected")
	if r.LocalAdmin.Escrow == nil {
		t.Fatal("escrow missing")
	}
}

func laJob(n int) string { return fmt.Sprintf("%032x", 0x1a00+n) }

type rejectingLocalAdmin struct{ *fakeLocalAdmin }

func (h *rejectingLocalAdmin) VerifyLogon(string, string) (string, string, error) {
	return LogonRejected, "The user name or password is incorrect.", nil
}

func TestLocalAdminNeverDirectAndNeedsAHost(t *testing.T) {
	_, pub, kid := escrowKeys(t)
	f := newFixture(t)
	h := newLocalAdmin()
	expect(t, f.runLocalAdmin(laJob(40), direct(highPlan(LocalAdminAction, laParams(pub, kid)), "high"), h), "refused", "direct_not_allowed")
	if len(h.calls) != 0 {
		t.Fatalf("read before refusing direct mode: %v", h.calls)
	}
	// One approver is not enough on any computer.
	one := highPlan(LocalAdminAction, laParams(pub, kid))
	one["approvers"] = one["approvers"].([]any)[:1]
	expect(t, f.runLocalAdmin(laJob(41), one, h), "refused", "too_few_approvals")
	// Without a host: failed, nothing done.
	expect(t, f.runLocalAdmin(laJob(42), highPlan(LocalAdminAction, laParams(pub, kid)), nil), "failed", "no_local_admin")
	// Outside the catalog's parameters: refused before anything.
	bad := laParams(pub, kid)
	bad["length"] = float64(64)
	expect(t, f.runLocalAdmin(laJob(43), highPlan(LocalAdminAction, bad), h), "refused", "params_not_allowed")
	if h.changed() {
		t.Fatal("changed")
	}
}

func TestLocalAdminInterruptedReportsTheKeptCiphertext(t *testing.T) {
	priv, pub, kid := escrowKeys(t)
	f := newFixture(t)
	o := f.opts()
	h := newLocalAdmin()
	o.LocalAdmin = h
	plan := highPlan(LocalAdminAction, laParams(pub, kid))
	plan["jobId"] = laJob(50)
	pp, _ := json.Marshal(plan)
	var verified Plan
	_ = json.Unmarshal(pp, &verified)
	// What rotateLocalAdmin does before it changes anything, then the agent stops.
	pw := []byte("Kept#Before-Set-1234")
	pubRaw, _ := base64.RawURLEncoding.DecodeString(pub)
	esc, _ := SealToEscrow(pw, pubRaw, kid, EscrowAAD(laJob(50), "ep-aaaaaaaa", "rem0te-admin", kid))
	_ = os.MkdirAll(o.dir("localadmin"), 0o700)
	_ = os.MkdirAll(o.dir("journal"), 0o700)
	_ = atomicWrite(pendingEscrowPath(o, laJob(50)), pendingEscrow{JobID: laJob(50), Account: "rem0te-admin", Escrow: esc, At: now.Format(time.RFC3339)})
	_ = writeJournal(o, journal{JobID: laJob(50), State: "executing", Step: "setting_password", ActionID: LocalAdminAction, ActionVersion: 1, Params: verified.Params})
	r, err := Run(laJob(50), f.envelope(plan, nil), o)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, r, "uncertain", "interrupted")
	if r.LocalAdmin == nil || r.LocalAdmin.Escrow == nil {
		t.Fatalf("no escrow after an interruption: %+v", r.LocalAdmin)
	}
	got, err := OpenEscrow(*r.LocalAdmin.Escrow, priv, EscrowAAD(laJob(50), "ep-aaaaaaaa", "rem0te-admin", kid))
	if err != nil || string(got) != string(pw) {
		t.Fatal("the kept ciphertext does not open")
	}
	if h.changed() {
		t.Fatal("an interrupted job ran again")
	}
}

// The shared vector (testdata/laps-escrow-vector.json) opens here as it does
// in the portal's unit test: the two implementations agree.
func TestEscrowVectorOpens(t *testing.T) {
	raw, err := os.ReadFile("testdata/laps-escrow-vector.json")
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		SeedLabel, Kid, JobID, EndpointID, Account, Expected string
		Escrow                                               Escrow
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	seed := sha256.Sum256([]byte(v.SeedLabel))
	k, _ := ecdh.X25519().NewPrivateKey(seed[:])
	if EscrowKid(k.PublicKey().Bytes()) != v.Kid {
		t.Fatal("the vector's key id is not its key's")
	}
	pw, err := OpenEscrow(v.Escrow, seed[:], EscrowAAD(v.JobID, v.EndpointID, v.Account, v.Kid))
	if err != nil || string(pw) != v.Expected {
		t.Fatalf("the vector does not open: %v", err)
	}
}
