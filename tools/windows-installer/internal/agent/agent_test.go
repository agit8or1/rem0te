package agent_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
	"github.com/agit8or1/rem0te/windows-installer/internal/release"
	"github.com/agit8or1/rem0te/windows-installer/internal/trust"
)

const (
	relayKey  = "OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	relayKey2 = "AAAAKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw="
	token     = "0123456789abcdef0123456789abcdef"
	nonce     = "nonce_ABCDEFGH12345678"
)

// ---------------------------------------------------------------- portal fake

type portal struct {
	t        *testing.T
	repo     *release.Repo
	dir      string
	k        map[string]*release.Key
	srv      *httptest.Server
	host     string
	params   agent.Params
	root1    []byte
	agentBin []byte
	// paramsHook lets a test play a compromised portal.
	paramsHook func(q url.Values) (int, any)
}

func newPortal(t *testing.T) *portal {
	t.Helper()
	base := t.TempDir()
	kd := filepath.Join(base, "keys")
	os.MkdirAll(kd, 0o700)
	k := map[string]*release.Key{}
	for _, n := range []string{"r1", "r2", "targets", "snapshot", "timestamp"} {
		key, err := release.GenerateKey(filepath.Join(kd, n+".pem"))
		if err != nil {
			t.Fatal(err)
		}
		k[n] = key
	}
	p := &portal{t: t, dir: filepath.Join(base, "repo"), k: k, agentBin: []byte("MZ signed agent build 1")}
	p.repo = release.Open(p.dir)
	if err := p.repo.Init(release.InitOptions{RootKeys: []*release.Key{k["r1"], k["r2"]}, RootThreshold: 2, TargetsKeys: []*release.Key{k["targets"]}, SnapshotKey: k["snapshot"], TimestampKey: k["timestamp"]}); err != nil {
		t.Fatal(err)
	}
	p.root1, _ = os.ReadFile(filepath.Join(p.dir, "metadata", "1.root.json"))
	p.publish(map[string][]byte{
		agent.TargetInstaller:             []byte("# signed installer v1"),
		agent.TargetAgent:                 p.agentBin,
		trust.RustdeskTargetName("1.4.5"): []byte("rustdesk 1.4.5"),
		trust.RustdeskTargetName("1.4.6"): []byte("rustdesk 1.4.6"),
	}, nil)
	mux := http.NewServeMux()
	mux.Handle("/api/v1/public/updates/", http.StripPrefix("/api/v1/public/updates", http.FileServer(http.Dir(p.dir))))
	mux.HandleFunc("/api/v1/public/install/windows-params.json", func(w http.ResponseWriter, r *http.Request) {
		if p.paramsHook != nil {
			code, body := p.paramsHook(r.URL.Query())
			w.WriteHeader(code)
			json.NewEncoder(w).Encode(body)
			return
		}
		prm := p.params
		prm.UpdateNonce = r.URL.Query().Get("updateNonce")
		json.NewEncoder(w).Encode(map[string]any{"success": true, "data": prm})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	u, _ := url.Parse(p.srv.URL)
	p.host = u.Host
	p.params = agent.Params{Schema: agent.ParamsSchema, Host: "relay.example.com", Key: relayKey, RustdeskVersion: "1.4.6"}
	return p
}

func (p *portal) publish(files map[string][]byte, custom map[string]map[string]any) {
	p.t.Helper()
	src := p.t.TempDir()
	specs := []release.TargetSpec{}
	for name, body := range files {
		f := filepath.Join(src, strings.ReplaceAll(name, "/", "_"))
		os.WriteFile(f, body, 0o644)
		specs = append(specs, release.TargetSpec{Name: name, File: f, Custom: custom[name]})
	}
	if err := p.repo.Release(release.ReleaseOptions{Add: specs, TargetsKeys: []*release.Key{p.k["targets"]}, SnapshotKey: p.k["snapshot"], TimestampKey: p.k["timestamp"]}); err != nil {
		p.t.Fatal(err)
	}
}

// ---------------------------------------------------------------- platform fake

type fakeWin struct {
	t         *testing.T
	self      string
	rdVersion string
	priorHost string
	priorKey  string
	ranScript string
	params    agent.ScriptParams
	stage2Ran bool
	opts      agent.Options // for the in-process "exec" of stage 2
	exitCode  int
	agentArgs []string // what stage 1 passed to the installed binary
	// Who runs the process (0.219, §214, agent.LocalOperator).
	opName     string
	opElevated bool
	opSystem   bool
	opErr      error
	opCalls    int
}

func (f *fakeWin) Operator() (string, bool, bool, error) {
	f.opCalls++
	return f.opName, f.opElevated, f.opSystem, f.opErr
}

func (f *fakeWin) RustdeskVersion() string      { return f.rdVersion }
func (f *fakeWin) SecureDir(d string) error     { return os.MkdirAll(d, 0o700) }
func (f *fakeWin) SelfPath() (string, error)    { return f.self, nil }
func (f *fakeWin) PriorRelay() (string, string) { return f.priorHost, f.priorKey }
func (f *fakeWin) InstallAgent(src, dst string) error {
	os.MkdirAll(filepath.Dir(dst), 0o755)
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	return os.WriteFile(dst, b, 0o755)
}
func (f *fakeWin) RunAgent(exe string, args []string) (int, error) {
	// "exec" the installed binary: stage 2 runs with SelfPath = exe.
	f.stage2Ran = true
	f.self = exe
	f.agentArgs = append([]string(nil), args...)
	o := f.opts
	o.Stage2 = true
	return agent.Run(o, f)
}
func (f *fakeWin) RunInstaller(script, params string) (int, error) {
	b, _ := os.ReadFile(script)
	f.ranScript = string(b)
	raw, _ := os.ReadFile(params)
	json.Unmarshal(raw, &f.params)
	return f.exitCode, nil
}

func setup(t *testing.T, mode agent.Mode) (*portal, *fakeWin, agent.Options) {
	p := newPortal(t)
	base := t.TempDir()
	boot := filepath.Join(base, "Downloads", "rem0te-setup.exe")
	os.MkdirAll(filepath.Dir(boot), 0o755)
	os.WriteFile(boot, []byte("MZ portal-patched bootstrap"), 0o755)
	o := agent.Options{
		Mode: mode, PortalHost: p.host, Root: p.root1, Scheme: "http",
		Paths: agent.Paths{InstallDir: filepath.Join(base, "Program Files", "Rem0te"), StateDir: filepath.Join(base, "ProgramData", "Rem0te")},
	}
	if mode == agent.ModeInstall {
		o.ClaimToken = token
	}
	f := &fakeWin{t: t, self: boot, opts: o}
	return p, f, o
}

// ---------------------------------------------------------------- tests

func TestInstallRunsOnlySignedCode(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	code, err := agent.Run(o, f)
	if err != nil || code != 0 {
		t.Fatalf("install: %d %v", code, err)
	}
	if !f.stage2Ran || f.ranScript != "# signed installer v1" {
		t.Fatalf("stage2=%v script=%q", f.stage2Ran, f.ranScript)
	}
	installed, _ := os.ReadFile(o.Paths.AgentExe())
	if string(installed) != string(p.agentBin) {
		t.Fatal("installed agent is not the signed target (it must never be the patched bootstrap)")
	}
	sp := f.params
	if sp.Host != "relay.example.com" || sp.Key != relayKey || sp.ClaimToken != token || sp.RustdeskVersion != "1.4.6" || len(sp.RustdeskSHA256) != 64 || sp.TrustRoot != 1 {
		t.Fatalf("script params %+v", sp)
	}
	if rd, _ := os.ReadFile(sp.RustdeskExe); string(rd) != "rustdesk 1.4.6" {
		t.Fatalf("RustDesk file %q", rd)
	}
	var st agent.Status
	raw, _ := os.ReadFile(o.Paths.StatusFile())
	json.Unmarshal(raw, &st)
	if st.Channel != "signed" || st.TrustRoot != 1 || st.AgentSHA256 == "" {
		t.Fatalf("status %+v", st)
	}
}

// Stage 2 refuses to run privileged steps from anything but the signed binary.
func TestStage2RefusesUnsignedSelf(t *testing.T) {
	_, f, o := setup(t, agent.ModeInstall)
	o.Stage2 = true // as if a tampered/patched binary claimed to be stage 2
	_, err := agent.Run(o, f)
	if !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "not the signed agent") {
		t.Fatalf("got %v", err)
	}
	if f.ranScript != "" {
		t.Fatal("installer ran")
	}
}

func TestUnsignedRustdeskVersionRefused(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	p.params.RustdeskVersion = "1.9.9"
	_, err := agent.Run(o, f)
	if !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "not a signed release") {
		t.Fatalf("got %v", err)
	}
}

// The portal can choose which *signed* build to roll out, but not walk a
// machine back to an older one.
func TestDowngradeRefusedUnlessSignedAsRollback(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	f.rdVersion = "1.4.6"
	p.params.RustdeskVersion = "1.4.5"
	if _, err := agent.Run(o, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "older than installed") {
		t.Fatalf("downgrade: %v", err)
	}
	p.publish(map[string][]byte{trust.RustdeskTargetName("1.4.5"): []byte("rustdesk 1.4.5")}, map[string]map[string]any{trust.RustdeskTargetName("1.4.5"): {"allowDowngrade": true}})
	f.self = filepath.Join(filepath.Dir(o.Paths.InstallDir), "x") // re-run from stage 1
	if code, err := agent.Run(o, f); err != nil || code != 0 || f.params.RustdeskVersion != "1.4.5" {
		t.Fatalf("signed rollback: %d %v %+v", code, err, f.params)
	}
}

// A compromised portal changes the relay in its parameters. An installed
// machine keeps its pin and reports the request instead.
func TestUpdateKeepsPinnedRelay(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	if _, err := agent.Run(o, f); err != nil {
		t.Fatal(err)
	}
	p.params.Host, p.params.Key = "evil-relay.example.net", relayKey2
	u := o
	u.Mode, u.ClaimToken, u.Nonce = agent.ModeUpdate, "", nonce
	f.opts = u
	if code, err := agent.Run(u, f); err != nil || code != 0 {
		t.Fatalf("update: %d %v", code, err)
	}
	if f.params.Host != "relay.example.com" || f.params.Key != relayKey || f.params.UpdateNonce != nonce {
		t.Fatalf("relay was repointed: %+v", f.params)
	}
	var st agent.Status
	raw, _ := os.ReadFile(o.Paths.StatusFile())
	json.Unmarshal(raw, &st)
	if !st.RelayChangeAsked {
		t.Fatal("relay change request not reported")
	}
}

func TestUpdateWithoutPinRefused(t *testing.T) {
	_, f, o := setup(t, agent.ModeUpdate)
	if _, err := agent.Run(o, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "migrate") {
		t.Fatalf("got %v", err)
	}
}

// Migration pins the relay the legacy install already uses, not the portal's.
func TestMigratePinsPriorRelay(t *testing.T) {
	p, f, o := setup(t, agent.ModeMigrate)
	f.priorHost, f.priorKey = "relay.example.com", relayKey
	p.params.Host = "other.example.org"
	if code, err := agent.Run(o, f); err != nil || code != 0 {
		t.Fatalf("migrate: %d %v", code, err)
	}
	if f.params.Host != "relay.example.com" || f.params.ClaimToken != "" || f.params.Mode != agent.ModeMigrate {
		t.Fatalf("params %+v", f.params)
	}
}

func TestNonceMismatchRefused(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	agent.Run(o, f)
	p.paramsHook = func(q url.Values) (int, any) {
		prm := p.params
		prm.UpdateNonce = "nonce_SOMEOTHERJOB00000"
		return 200, map[string]any{"data": prm}
	}
	u := o
	u.Mode, u.ClaimToken, u.Nonce = agent.ModeUpdate, "", nonce
	f.opts = u
	if _, err := agent.Run(u, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "nonce") {
		t.Fatalf("got %v", err)
	}
}

// Every parameter is validated: a portal cannot smuggle script syntax.
func TestHostileParamsRefused(t *testing.T) {
	bad := []agent.Params{
		{Schema: agent.ParamsSchema, Host: "a.example.com'; iex x", Key: relayKey, RustdeskVersion: "1.4.6"},
		{Schema: agent.ParamsSchema, Host: "a.example.com", Key: "not base64 !", RustdeskVersion: "1.4.6"},
		{Schema: agent.ParamsSchema, Host: "a.example.com", Key: relayKey, RustdeskVersion: "1.4.6; calc"},
		{Schema: "something-else", Host: "a.example.com", Key: relayKey, RustdeskVersion: "1.4.6"},
	}
	for i, b := range bad {
		p, f, o := setup(t, agent.ModeInstall)
		p.params = b
		if _, err := agent.Run(o, f); !errors.Is(err, agent.ErrRefuse) {
			t.Fatalf("case %d accepted: %v", i, err)
		}
		if f.ranScript != "" {
			t.Fatalf("case %d ran the installer", i)
		}
	}
}

func TestOptionValidation(t *testing.T) {
	_, f, o := setup(t, agent.ModeInstall)
	for _, mut := range []func(*agent.Options){
		func(o *agent.Options) { o.PortalHost = "https://x" },
		func(o *agent.Options) { o.PortalHost = "a..b" },
		func(o *agent.Options) { o.ClaimToken = "zz" },
		func(o *agent.Options) { o.Nonce = "short" },
		func(o *agent.Options) { o.Mode = "shell" },
	} {
		oo := o
		mut(&oo)
		if _, err := agent.Run(oo, f); !errors.Is(err, agent.ErrRefuse) {
			t.Fatalf("accepted %+v: %v", oo, err)
		}
	}
}

// A mirror that serves a forged agent binary stops stage 1 before anything runs.
func TestTamperedAgentBinaryStopsStage1(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	m, _ := filepath.Glob(filepath.Join(p.dir, "targets", "windows", "*.rem0te-agent.exe"))
	for _, x := range m {
		os.WriteFile(x, []byte("MZ evil agent build 1!!"), 0o644)
	}
	if _, err := agent.Run(o, f); err == nil {
		t.Fatal("forged agent binary accepted")
	}
	if f.stage2Ran {
		t.Fatal("stage 2 ran")
	}
	if _, err := os.Stat(o.Paths.AgentExe()); err == nil {
		t.Fatal("forged binary was installed")
	}
}

func TestParamsHTTPErrorFailsClosed(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	p.paramsHook = func(url.Values) (int, any) { return 404, map[string]any{"code": "NOT_FOUND"} }
	if _, err := agent.Run(o, f); err == nil || f.ranScript != "" {
		t.Fatalf("got %v, script=%q", err, f.ranScript)
	}
	_ = io.EOF
}

func TestParseSlotURL(t *testing.T) {
	ok := []struct{ in, host, tok string }{
		{"https://remote.example.com/api/v1/public/install/windows.ps1?token=" + token, "remote.example.com", token},
		{"https://remote.example.com:8443/api/v1/public/install/windows.ps1", "remote.example.com:8443", ""},
	}
	for _, c := range ok {
		h, tk, good := agent.ParseSlotURL(c.in)
		if !good || h != c.host || tk != c.tok {
			t.Fatalf("%s -> %q %q %v", c.in, h, tk, good)
		}
	}
	for _, bad := range []string{
		"http://remote.example.com/api/v1/public/install/windows.ps1",
		"https://u:p@remote.example.com/api/v1/public/install/windows.ps1",
		"https://remote.example.com/evil.ps1",
		"https://remote.example.com/api/v1/public/install/windows.ps1?token=zz'",
		"https://a..b/api/v1/public/install/windows.ps1",
	} {
		if _, _, good := agent.ParseSlotURL(bad); good {
			t.Fatalf("accepted %s", bad)
		}
	}
}

// v0.28: a signed pause stops the update command before anything is fetched
// or run, and a pause that cannot be read is treated as a pause.
func TestSignedPauseStopsUpdate(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	if _, err := agent.Run(o, f); err != nil {
		t.Fatal(err)
	}
	u := o
	u.Mode, u.ClaimToken, u.Nonce = agent.ModeUpdate, "", nonce
	f.opts = u
	p.publish(map[string][]byte{"control/pause.json": []byte(`{"schema":"rem0te-pause/1","issuedAt":"2026-11-10T00:00:00Z","reason":"incident 7","actions":{"all":true},"updates":{"all":true}}`)}, nil)
	f.ranScript = ""
	if _, err := agent.Run(u, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "incident 7") {
		t.Fatalf("got %v", err)
	}
	if f.ranScript != "" {
		t.Fatal("the installer ran under a signed pause")
	}
	_, pz, err := agent.ActionTrust(u, f)
	if err == nil {
		// approval/keys.json is not published in this fixture; the pause is read only alongside keys.
		t.Logf("keys present; pause %+v", pz)
	}

	p.publish(map[string][]byte{"control/pause.json": []byte(`{"schema":"rem0te-pause/1","issuedAt":"2026-11-10T00:00:00Z","reason":"","actions":{"all":false},"updates":{"all":false}}`)}, nil)
	if code, err := agent.Run(u, f); err != nil || code != 0 {
		t.Fatalf("after lifting: %d %v", code, err)
	}

	p.publish(map[string][]byte{"control/pause.json": []byte(`not json`)}, nil)
	if _, err := agent.Run(u, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "could not be read") {
		t.Fatalf("unreadable pause must fail closed, got %v", err)
	}
}

// FetchRevocations (v0.36) is a courier: the bytes as served, from the
// portal's relay path, bounded; an error status or an oversized body is an
// error, never a partial statement.
func TestFetchRevocations(t *testing.T) {
	var path string
	body := `{"schema":"rem0te-revocations-envelope/1","kid":"k","statement":"e30=","sig":"AA=="}`
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	got, err := agent.FetchRevocations(agent.Options{PortalHost: host, Scheme: "http"})
	if err != nil || string(got) != body || path != "/api/v1/public/approval/revocations.json" {
		t.Fatalf("got %q %v from %s", got, err, path)
	}
	status = 503
	if _, err := agent.FetchRevocations(agent.Options{PortalHost: host, Scheme: "http"}); err == nil {
		t.Fatal("a 503 is not a statement")
	}
	status, body = 200, strings.Repeat("x", (1<<20)+10)
	if _, err := agent.FetchRevocations(agent.Options{PortalHost: host, Scheme: "http"}); err == nil {
		t.Fatal("an oversized body is refused")
	}
	if _, err := agent.FetchRevocations(agent.Options{PortalHost: "bad host/x", Scheme: "http"}); err == nil {
		t.Fatal("an invalid portal host is refused")
	}
}

// ---------------------------------------------------------------- 0.217, §212

func readPinFile(t *testing.T, o agent.Options) agent.Pin {
	t.Helper()
	var pin agent.Pin
	raw, err := os.ReadFile(o.Paths.PinFile())
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(raw, &pin)
	return pin
}

func withRelay(f *fakeWin, o agent.Options, host, key string) agent.Options {
	o.RelayHost, o.RelayKey = host, key
	f.opts = o
	return o
}

// The relay on the command line is the one pinned and written for the signed
// script; a portal offering another one is reported, never used.
func TestInstallPinsCommandRelayOverPortal(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	p.params.Host, p.params.Key = "evil-relay.example.net", relayKey2
	o = withRelay(f, o, "relay.example.com", relayKey)
	if code, err := agent.Run(o, f); err != nil || code != 0 {
		t.Fatalf("install: %d %v", code, err)
	}
	if f.params.Host != "relay.example.com" || f.params.Key != relayKey {
		t.Fatalf("the portal chose the relay: %+v", f.params)
	}
	if f.params.RustdeskVersion != "1.4.6" {
		t.Fatalf("RustDesk version is still the portal's (signed) one: %+v", f.params)
	}
	want := []string{"--relay-host", "relay.example.com", "--relay-key", relayKey}
	if got := strings.Join(f.agentArgs, " "); !strings.Contains(got, strings.Join(want, " ")) || !strings.HasPrefix(got, "install --stage2") {
		t.Fatalf("stage 1 did not pass the relay to stage 2: %q", got)
	}
	pin := readPinFile(t, o)
	if pin.Host != "relay.example.com" || pin.Key != relayKey || pin.Source != agent.PinSourceCommand {
		t.Fatalf("pin %+v", pin)
	}
	st := readStatus(t, o)
	if !st.RelayChangeAsked || !strings.HasPrefix(st.LastResult, "installer exit 0; relay pin kept") {
		t.Fatalf("mismatch not reported: %+v", st)
	}

	// A later update (the heartbeat's, no flags) keeps the command's pin.
	u := o
	u.Mode, u.ClaimToken, u.Nonce, u.RelayHost, u.RelayKey = agent.ModeUpdate, "", nonce, "", ""
	f.opts = u
	if code, err := agent.Run(u, f); err != nil || code != 0 {
		t.Fatalf("update: %d %v", code, err)
	}
	if f.params.Host != "relay.example.com" || f.params.Key != relayKey {
		t.Fatalf("an update repointed the relay: %+v", f.params)
	}
	if st := readStatus(t, o); !st.RelayChangeAsked {
		t.Fatalf("update did not report the portal's differing relay: %+v", st)
	}
}

// Matching values: nothing to report.
func TestInstallCommandRelayMatchingPortal(t *testing.T) {
	_, f, o := setup(t, agent.ModeInstall)
	o = withRelay(f, o, "relay.example.com", relayKey)
	if code, err := agent.Run(o, f); err != nil || code != 0 {
		t.Fatalf("install: %d %v", code, err)
	}
	if st := readStatus(t, o); st.RelayChangeAsked || strings.Contains(st.LastResult, "relay") {
		t.Fatalf("reported a change that is not there: %+v", st)
	}
}

// With the relay pinned, the portal's relay fields are not used, so even
// hostile ones neither refuse the install nor reach the script; the rest of
// the parameters are still checked.
func TestInstallCommandRelayIgnoresHostilePortalRelay(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	p.params.Host, p.params.Key = "a.example.com'; iex x", "not base64 !"
	o = withRelay(f, o, "relay.example.com", relayKey)
	if code, err := agent.Run(o, f); err != nil || code != 0 {
		t.Fatalf("install: %d %v", code, err)
	}
	if f.params.Host != "relay.example.com" || f.params.Key != relayKey {
		t.Fatalf("params %+v", f.params)
	}
	p2, f2, o2 := setup(t, agent.ModeInstall)
	p2.params.RustdeskVersion = "1.4.6; calc"
	o2 = withRelay(f2, o2, "relay.example.com", relayKey)
	if _, err := agent.Run(o2, f2); !errors.Is(err, agent.ErrRefuse) || f2.ranScript != "" {
		t.Fatalf("a hostile RustDesk version was accepted with a pinned relay: %v", err)
	}
}

// No install rewrites an existing pin, even from its own command line; the
// difference is reported.
func TestInstallCommandRelayKeepsExistingPin(t *testing.T) {
	_, f, o := setup(t, agent.ModeInstall)
	if _, err := agent.Run(o, f); err != nil {
		t.Fatal(err)
	}
	o2 := withRelay(f, o, "other-relay.example.org", relayKey2)
	if code, err := agent.Run(o2, f); err != nil || code != 0 {
		t.Fatalf("reinstall: %d %v", code, err)
	}
	if f.params.Host != "relay.example.com" || f.params.Key != relayKey {
		t.Fatalf("an install rewrote the pin: %+v", f.params)
	}
	if pin := readPinFile(t, o); pin.Host != "relay.example.com" || pin.Source != "" {
		t.Fatalf("pin %+v", pin)
	}
	if st := readStatus(t, o); !st.RelayChangeAsked {
		t.Fatalf("difference not reported: %+v", st)
	}
}

func TestRelayFlagValidation(t *testing.T) {
	for i, c := range []struct {
		mode      agent.Mode
		host, key string
	}{
		{agent.ModeInstall, "relay.example.com", ""},
		{agent.ModeInstall, "", relayKey},
		{agent.ModeInstall, "relay.example.com:21117", relayKey},
		{agent.ModeInstall, "https://relay.example.com", relayKey},
		{agent.ModeInstall, "relay..example.com", relayKey},
		{agent.ModeInstall, ".relay.example.com", relayKey},
		{agent.ModeInstall, "relay.example.com'; calc", relayKey},
		{agent.ModeInstall, "relay.example.com", "not base64 !"},
		{agent.ModeInstall, "relay.example.com", "c2hvcnQ="},
		{agent.ModeInstall, "relay.example.com", relayKey + "'"},
		{agent.ModeUpdate, "relay.example.com", relayKey},
		{agent.ModeMigrate, "relay.example.com", relayKey},
	} {
		_, f, o := setup(t, c.mode)
		o = withRelay(f, o, c.host, c.key)
		if _, err := agent.Run(o, f); !errors.Is(err, agent.ErrRefuse) {
			t.Fatalf("case %d accepted: %v", i, err)
		}
		if f.stage2Ran || f.ranScript != "" {
			t.Fatalf("case %d ran something", i)
		}
	}
	if !agent.ValidRelayHost("relay.example.com") || !agent.ValidRelayKey(relayKey) {
		t.Fatal("the stored form is refused")
	}
}

// An install without the flags (an older bootstrap, a GPO command line)
// pins the portal's relay as before 0.217, and passes no relay flag on.
func TestInstallWithoutRelayFlagsUnchanged(t *testing.T) {
	p, f, o := setup(t, agent.ModeInstall)
	p.params.Host = "portal-relay.example.com"
	if code, err := agent.Run(o, f); err != nil || code != 0 {
		t.Fatalf("install: %d %v", code, err)
	}
	if strings.Contains(strings.Join(f.agentArgs, " "), "--relay") {
		t.Fatalf("args %q", f.agentArgs)
	}
	if pin := readPinFile(t, o); pin.Host != "portal-relay.example.com" || pin.Source != "" {
		t.Fatalf("pin %+v", pin)
	}
	if st := readStatus(t, o); st.RelayChangeAsked {
		t.Fatalf("status %+v", st)
	}
}

// ------------------------------------------------- repin (0.219, §214)

// installed: a computer installed with the verified command's relay, then an
// administrator at it, ready to re-pin.
func installed(t *testing.T) (*portal, *fakeWin, agent.Options) {
	t.Helper()
	p, f, o := setup(t, agent.ModeInstall)
	o = withRelay(f, o, "relay.example.com", relayKey)
	if code, err := agent.Run(o, f); err != nil || code != 0 {
		t.Fatalf("install: %d %v", code, err)
	}
	f.opName, f.opElevated = `CONTOSO\admin`, true
	return p, f, o
}

func repinOpts(f *fakeWin, o agent.Options, host, key string) agent.Options {
	o.Mode, o.ClaimToken, o.Nonce, o.RelayHost, o.RelayKey = agent.ModeRepin, "", "", host, key
	f.opts = o
	return o
}

// The deliberate move: the portal now names the new relay (so the installed
// pin is reported as differing), an administrator re-pins to it, and the pin,
// the signed script's parameters and the status all follow.
func TestRepinMovesPinAndReconfigures(t *testing.T) {
	p, f, o := installed(t)
	p.params.Host, p.params.Key = "new-relay.example.org", relayKey2
	u := o
	u.Mode, u.ClaimToken, u.RelayHost, u.RelayKey = agent.ModeUpdate, "", "", ""
	f.opts = u
	if _, err := agent.Run(u, f); err != nil {
		t.Fatal(err)
	}
	if st := readStatus(t, o); !st.RelayChangeAsked {
		t.Fatalf("before the repin the difference should be reported: %+v", st)
	}
	f.ranScript, f.params = "", agent.ScriptParams{}

	r := repinOpts(f, o, "new-relay.example.org", relayKey2)
	if code, err := agent.Run(r, f); err != nil || code != 0 {
		t.Fatalf("repin: %d %v", code, err)
	}
	got := strings.Join(f.agentArgs, " ")
	if !strings.HasPrefix(got, "repin --stage2") || !strings.Contains(got, "--relay-host new-relay.example.org --relay-key "+relayKey2) || strings.Contains(got, "--token") {
		t.Fatalf("stage 1 args %q", got)
	}
	if f.ranScript != "# signed installer v1" || f.params.Host != "new-relay.example.org" || f.params.Key != relayKey2 || f.params.Mode != agent.ModeUpdate || f.params.ClaimToken != "" {
		t.Fatalf("the signed script was not run as an update with the new relay: %q %+v", f.ranScript, f.params)
	}
	pin := readPinFile(t, o)
	if pin.Host != "new-relay.example.org" || pin.Key != relayKey2 || pin.Source != agent.PinSourceRepin || pin.RepinnedBy != `CONTOSO\admin` {
		t.Fatalf("pin %+v", pin)
	}
	if pin.Previous == nil || pin.Previous.Host != "relay.example.com" || pin.Previous.Key != relayKey || pin.Previous.Source != agent.PinSourceCommand || pin.Previous.PinnedAt.IsZero() {
		t.Fatalf("previous pin not recorded: %+v", pin.Previous)
	}
	st := readStatus(t, o)
	if st.RelayChangeAsked {
		t.Fatalf("relayChangeRequested not cleared once the pin matches the portal: %+v", st)
	}
	want := "installer exit 0; " + agent.RepinMarker + `CONTOSO\admin: relay.example.com -> new-relay.example.org`
	if st.LastResult != want {
		t.Fatalf("lastResult %q, want %q", st.LastResult, want)
	}
	if f.opCalls < 3 {
		t.Fatalf("the operator was not checked in both stages (%d calls)", f.opCalls)
	}

	// The heartbeat's next update keeps the new pin.
	f.opts = u
	if _, err := agent.Run(u, f); err != nil {
		t.Fatal(err)
	}
	if f.params.Host != "new-relay.example.org" || readStatus(t, o).RelayChangeAsked {
		t.Fatalf("update after repin: %+v", f.params)
	}
}

// Repin takes the relay from its command line only: a portal naming another
// (hostile or malformed) relay neither refuses it nor reaches the script, and
// the difference is still reported.
func TestRepinIgnoresPortalRelay(t *testing.T) {
	p, f, o := installed(t)
	p.params.Host, p.params.Key = "evil.example.net'; iex", "not base64 !"
	r := repinOpts(f, o, "new-relay.example.org", relayKey2)
	if code, err := agent.Run(r, f); err != nil || code != 0 {
		t.Fatalf("repin: %d %v", code, err)
	}
	if f.params.Host != "new-relay.example.org" || readPinFile(t, o).Host != "new-relay.example.org" {
		t.Fatalf("params %+v", f.params)
	}
	st := readStatus(t, o)
	if !st.RelayChangeAsked || !strings.Contains(st.LastResult, agent.RepinMarker) || !strings.Contains(st.LastResult, "relay pin kept") {
		t.Fatalf("status %+v", st)
	}
	if strings.Index(st.LastResult, agent.RepinMarker) > strings.Index(st.LastResult, "relay pin kept") {
		t.Fatalf("the repin line must come first: %q", st.LastResult)
	}
}

// Only an elevated administrator, never SYSTEM, and never on a platform that
// cannot say who runs it. Nothing is fetched, written or run otherwise.
func TestRepinOperatorRefused(t *testing.T) {
	for i, c := range []struct {
		elevated, system bool
		err              error
		plain            bool
	}{
		{elevated: false},
		{elevated: true, system: true},
		{elevated: true, err: errors.New("token unreadable")},
		{elevated: true, plain: true},
	} {
		_, f, o := installed(t)
		before, _ := os.ReadFile(o.Paths.PinFile())
		f.opElevated, f.opSystem, f.opErr = c.elevated, c.system, c.err
		f.ranScript, f.stage2Ran = "", false
		r := repinOpts(f, o, "new-relay.example.org", relayKey2)
		var pl agent.Platform = f
		if c.plain {
			pl = struct{ agent.Platform }{f}
		}
		if _, err := agent.Run(r, pl); !errors.Is(err, agent.ErrRefuse) {
			t.Fatalf("case %d accepted: %v", i, err)
		}
		if f.stage2Ran || f.ranScript != "" {
			t.Fatalf("case %d ran something", i)
		}
		if after, _ := os.ReadFile(o.Paths.PinFile()); string(after) != string(before) {
			t.Fatalf("case %d changed the pin", i)
		}
	}
}

// Stage 2 checks again: a stage 2 started as SYSTEM refuses on its own.
func TestRepinStage2ChecksOperator(t *testing.T) {
	_, f, o := installed(t)
	r := repinOpts(f, o, "new-relay.example.org", relayKey2)
	r.Stage2 = true
	f.self = o.Paths.AgentExe()
	f.opSystem = true
	f.ranScript = ""
	before, _ := os.ReadFile(o.Paths.PinFile())
	if _, err := agent.Run(r, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "SYSTEM") {
		t.Fatalf("got %v", err)
	}
	if after, _ := os.ReadFile(o.Paths.PinFile()); string(after) != string(before) || f.ranScript != "" {
		t.Fatal("stage 2 as SYSTEM changed something")
	}
}

func TestRepinFlagValidation(t *testing.T) {
	for i, c := range []struct {
		host, key, token, nonce string
	}{
		{"", "", "", ""},
		{"new-relay.example.org", "", "", ""},
		{"", relayKey2, "", ""},
		{"new-relay.example.org:21117", relayKey2, "", ""},
		{"relay..example.org", relayKey2, "", ""},
		{"new-relay.example.org", "not base64 !", "", ""},
		{"new-relay.example.org", relayKey2, token, ""},
		{"new-relay.example.org", relayKey2, "", nonce},
	} {
		_, f, o := installed(t)
		f.ranScript, f.stage2Ran = "", false
		r := repinOpts(f, o, c.host, c.key)
		r.ClaimToken, r.Nonce = c.token, c.nonce
		if _, err := agent.Run(r, f); !errors.Is(err, agent.ErrRefuse) {
			t.Fatalf("case %d accepted: %v", i, err)
		}
		if f.stage2Ran || f.ranScript != "" {
			t.Fatalf("case %d ran something", i)
		}
	}
}

// Nothing to move: a computer without a pin is told to install.
func TestRepinWithoutPinRefused(t *testing.T) {
	_, f, o := setup(t, agent.ModeInstall)
	f.opName, f.opElevated = "admin", true
	r := repinOpts(f, o, "new-relay.example.org", relayKey2)
	if _, err := agent.Run(r, f); !errors.Is(err, agent.ErrRefuse) || !strings.Contains(err.Error(), "no relay pin") {
		t.Fatalf("got %v", err)
	}
	if _, err := os.Stat(o.Paths.PinFile()); !os.IsNotExist(err) || f.ranScript != "" {
		t.Fatal("a pin was written or the script ran")
	}
}

// The new pin is written only after every check passed: a RustDesk build the
// release did not sign stops the repin with the old pin in place.
func TestRepinWritesPinOnlyAfterVerification(t *testing.T) {
	p, f, o := installed(t)
	p.params.RustdeskVersion = "1.9.9"
	f.ranScript = ""
	r := repinOpts(f, o, "new-relay.example.org", relayKey2)
	if _, err := agent.Run(r, f); !errors.Is(err, agent.ErrRefuse) {
		t.Fatalf("got %v", err)
	}
	if pin := readPinFile(t, o); pin.Host != "relay.example.com" || pin.Source != agent.PinSourceCommand {
		t.Fatalf("pin moved before verification: %+v", pin)
	}
}

// Re-pinning to the relay already pinned rewrites nothing and is not reported
// as a move; the script still runs (a repair).
func TestRepinSameRelayIsNotAMove(t *testing.T) {
	_, f, o := installed(t)
	before, _ := os.ReadFile(o.Paths.PinFile())
	r := repinOpts(f, o, "relay.example.com", relayKey)
	if code, err := agent.Run(r, f); err != nil || code != 0 {
		t.Fatalf("repin: %d %v", code, err)
	}
	if after, _ := os.ReadFile(o.Paths.PinFile()); string(after) != string(before) {
		t.Fatal("the pin was rewritten")
	}
	st := readStatus(t, o)
	if strings.Contains(st.LastResult, agent.RepinMarker) || !strings.Contains(st.LastResult, "relay re-applied locally by") || f.params.Host != "relay.example.com" {
		t.Fatalf("status %+v params %+v", st, f.params)
	}
}

// A name the operator's account carries is made inert before it reaches
// lastResult (which the heartbeat sends).
func TestRepinOperatorNameInert(t *testing.T) {
	_, f, o := installed(t)
	f.opName = "EVIL\\x;\u001b[31m" + strings.Repeat("a", 100)
	r := repinOpts(f, o, "new-relay.example.org", relayKey2)
	if _, err := agent.Run(r, f); err != nil {
		t.Fatal(err)
	}
	by := readPinFile(t, o).RepinnedBy
	if len(by) > 64 || strings.ContainsAny(by, ";\x1b[") {
		t.Fatalf("operator name %q", by)
	}
}

// FetchTarget (0.308, §312) is the Linux worker's self-update: one signed
// target, verified by the chain; nothing is fetched under a signed pause
// that covers updates (or one that cannot be read); an unsigned name is an
// error.
func TestFetchTargetForTheLinuxWorker(t *testing.T) {
	p, f, o := setup(t, agent.ModeUpdate)
	worker := []byte("\x7fELF signed linux worker")
	p.publish(map[string][]byte{"linux/amd64/rem0te-linux-worker": worker}, nil)
	dst := filepath.Join(t.TempDir(), "w")
	sha, pz, err := agent.FetchTarget(o, f, "linux/amd64/rem0te-linux-worker", dst)
	sum := sha256.Sum256(worker)
	if err != nil || pz != nil || sha != hex.EncodeToString(sum[:]) {
		t.Fatalf("%s %+v %v", sha, pz, err)
	}
	if got, _ := os.ReadFile(dst); string(got) != string(worker) {
		t.Fatal("not the signed bytes")
	}
	if _, _, err := agent.FetchTarget(o, f, "linux/arm64/rem0te-linux-worker", filepath.Join(t.TempDir(), "x")); err == nil {
		t.Fatal("an unsigned target was fetched")
	}
	p.publish(map[string][]byte{"control/pause.json": []byte(`{"schema":"rem0te-pause/1","issuedAt":"2026-11-10T00:00:00Z","reason":"incident 9","actions":{"all":false},"updates":{"all":true}}`)}, nil)
	os.Remove(dst)
	sha, pz, err = agent.FetchTarget(o, f, "linux/amd64/rem0te-linux-worker", dst)
	if err != nil || sha != "" || !pz.UpdatesPaused() {
		t.Fatalf("under a pause: %s %+v %v", sha, pz, err)
	}
	if _, err := os.Stat(dst); !os.IsNotExist(err) {
		t.Fatal("fetched under a pause")
	}
	p.publish(map[string][]byte{"control/pause.json": []byte(`not json`)}, nil)
	if sha, pz, _ := agent.FetchTarget(o, f, "linux/amd64/rem0te-linux-worker", dst); sha != "" || !pz.UpdatesPaused() {
		t.Fatal("an unreadable pause must hold the update")
	}
}
