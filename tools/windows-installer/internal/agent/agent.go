// Package agent is the platform-independent part of the Windows agent:
// install, update and migrate, as a sequence of verified steps.
//
// Two stages, so that whatever runs privileged steps is the signed binary:
//
//	stage 1  (whatever binary was launched — a downloaded bootstrap, an old
//	          agent, a GPO-copied file): refresh signed metadata, fetch the
//	          signed agent binary into the install directory, run it.
//	stage 2  (the installed binary, which first checks that its own digest is
//	          the signed one): fetch the signed installer script and the signed
//	          RustDesk build, write a parameters file, run the script.
//
// The portal supplies only data (parameters), and on update the RustDesk
// relay host and key are taken from what this machine pinned at install, not
// from the portal — otherwise a compromised portal could repoint the fleet at
// its own relay without touching a byte of signed code.
package agent

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/chat"
	"github.com/agit8or1/rem0te/windows-installer/internal/msa/grant"
	"github.com/agit8or1/rem0te/windows-installer/internal/trust"
)

const (
	TargetInstaller = "windows/install.ps1"
	TargetAgent     = "windows/rem0te-agent.exe"
	// TargetTray (0.36) is the tray program both agents run in each signed-in
	// session. Optional in the signed targets: a release without it installs
	// no tray, and the agent then reports no tray and no chat.
	TargetTray   = "windows/rem0te-tray.exe"
	ParamsSchema = "rem0te-install-params/1"
)

type Mode string

const (
	ModeInstall Mode = "install" // new machine, with a claim token
	ModeUpdate  Mode = "update"  // heartbeat-triggered or scheduled
	ModeMigrate Mode = "migrate" // legacy agent → signed chain, keeps enrolment
	// ModeRepin (0.219, §214, sec.windows-relay-repin): an administrator at
	// the computer moves its pin to another relay on purpose. Never run by
	// the heartbeat or anything else the portal drives (they run as SYSTEM,
	// which repin refuses), and it takes the relay only from its own command
	// line, never from the portal.
	ModeRepin Mode = "repin"
)

// Platform is everything that touches Windows. main.go implements it; tests fake it.
type Platform interface {
	// RustdeskVersion of the installed client, "" if none.
	RustdeskVersion() string
	// SecureDir creates dir (if needed) restricted to SYSTEM and Administrators.
	SecureDir(dir string) error
	// InstallAgent atomically places a verified binary at dst, coping with dst
	// being the running executable.
	InstallAgent(src, dst string) error
	// RunAgent runs the installed agent binary and returns its exit code.
	RunAgent(exe string, args []string) (int, error)
	// RunInstaller runs the verified script with the parameters file.
	RunInstaller(script, params string) (int, error)
	// SelfPath is the running executable.
	SelfPath() (string, error)
	// PriorRelay reads the relay host/key a legacy install left behind
	// (heartbeat.dat / RustDesk2.toml) for migration; "" if unknown.
	PriorRelay() (host, key string)
}

// LocalOperator (0.219, §214) is implemented by a Platform that can say who
// runs this process. `repin` needs it: a Platform without it cannot re-pin
// (fail closed).
type LocalOperator interface {
	// Operator is the account running this process (DOMAIN\user, "" when it
	// cannot be named), whether its token is elevated, and whether it is
	// LocalSystem.
	Operator() (name string, elevated, system bool, err error)
}

// TrayInstaller is implemented by a Platform that can place the tray (0.36)
// in a directory the signed-in users may read and run but not write — the
// agent's own directory is SYSTEM and Administrators only, which a program
// started as the user cannot execute.
type TrayInstaller interface {
	InstallTray(src, dst string) error
}

// TrayProtocol is the tray protocol this build speaks (internal/tray
// ProtocolVersion; a test holds the two equal). Reported as `tray` in
// agent-status.json once the tray is installed.
const TrayProtocol = 1

type Paths struct {
	InstallDir string // C:\Program Files\Rem0te
	StateDir   string // C:\ProgramData\Rem0te
}

func (p Paths) AgentExe() string   { return filepath.Join(p.InstallDir, "rem0te-agent.exe") }
func (p Paths) TrayExe() string    { return filepath.Join(p.InstallDir, "tray", "rem0te-tray.exe") }
func (p Paths) TUFDir() string     { return filepath.Join(p.StateDir, "tuf") }
func (p Paths) Staging() string    { return filepath.Join(p.StateDir, "setup", "signed") }
func (p Paths) PinFile() string    { return filepath.Join(p.StateDir, "agent-pin.json") }
func (p Paths) StatusFile() string { return filepath.Join(p.StateDir, "agent-status.json") }

type Options struct {
	Mode       Mode
	PortalHost string // hostname only; https is implied
	ClaimToken string
	Nonce      string
	Stage2     bool
	// RelayHost and RelayKey (0.217, §212, sec.windows-install-relay-pin):
	// the relay an install pins, from the operator's command rather than from
	// the portal. Install only, both or neither. When given, the relay fields
	// of windows-params.json are ignored (compared, never used), so a portal
	// that is not the real one cannot choose the relay of a new computer.
	RelayHost string
	RelayKey  string
	Root      []byte
	Paths     Paths
	// Test hooks.
	Scheme     string // "https" unless a test sets "http"
	HTTPClient *http.Client
	Now        func() time.Time
}

var (
	hostRE    = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,253}$`)
	keyRE     = regexp.MustCompile(`^[A-Za-z0-9+/]{16,512}={0,2}$`)
	tokenRE   = regexp.MustCompile(`^[A-Fa-f0-9]{16,128}$`)
	nonceRE   = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	portRE    = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)
	ErrRefuse = errors.New("refused")
)

func ValidHost(h string) bool {
	return hostRE.MatchString(h) && !strings.HasPrefix(h, ".") && !strings.Contains(h, "..")
}

// ValidPortal is a hostname with an optional port (a portal on :8443). The
// relay host stays hostname-only: RustDesk takes the port from its own config.
func ValidPortal(h string) bool {
	host, port, found := strings.Cut(h, ":")
	if found && !portRE.MatchString(port) {
		return false
	}
	return ValidHost(host)
}

func (o *Options) scheme() string {
	if o.Scheme != "" {
		return o.Scheme
	}
	return "https"
}

func (o *Options) base() string { return o.scheme() + "://" + o.PortalHost + "/api/v1" }

func (o *Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

func (o *Options) validate() error {
	if !ValidPortal(o.PortalHost) {
		return fmt.Errorf("%w: portal host %q is not a hostname", ErrRefuse, o.PortalHost)
	}
	if o.ClaimToken != "" && !tokenRE.MatchString(o.ClaimToken) {
		return fmt.Errorf("%w: claim token is not hex", ErrRefuse)
	}
	if o.Nonce != "" && !nonceRE.MatchString(o.Nonce) {
		return fmt.Errorf("%w: update nonce has an invalid format", ErrRefuse)
	}
	switch o.Mode {
	case ModeInstall, ModeUpdate, ModeMigrate, ModeRepin:
	default:
		return fmt.Errorf("%w: unknown mode %q", ErrRefuse, o.Mode)
	}
	// 0.219 (§214): repin takes the relay from its command line and nothing
	// else — both flags, no claim token, no update nonce.
	if o.Mode == ModeRepin {
		if o.RelayHost == "" || o.RelayKey == "" {
			return fmt.Errorf("%w: repin needs both --relay-host and --relay-key (the relay to pin, as Settings → General → RustDesk shows it)", ErrRefuse)
		}
		if o.ClaimToken != "" || o.Nonce != "" {
			return fmt.Errorf("%w: repin takes no claim token and no update nonce", ErrRefuse)
		}
	}
	if o.RelayHost != "" || o.RelayKey != "" {
		if o.Mode == ModeUpdate || o.Mode == ModeMigrate {
			return fmt.Errorf("%w: --relay-host and --relay-key are for install and repin only (update and migrate keep the relay this computer pinned)", ErrRefuse)
		}
		if !ValidRelayHost(o.RelayHost) {
			return fmt.Errorf("%w: --relay-host must be a host name with no scheme, port or path", ErrRefuse)
		}
		if !ValidRelayKey(o.RelayKey) {
			return fmt.Errorf("%w: --relay-key must be the relay's public key as the portal stores it (base64, 16 to 512 characters)", ErrRefuse)
		}
	}
	return nil
}

// ValidRelayHost is the relay host as the portal stores it (a host name; the
// tenant settings refuse a port, and RustDesk takes the ports from its own
// config) and as the signed installer script checks it again.
func ValidRelayHost(h string) bool { return ValidHost(h) }

// ValidRelayKey is the relay's public key as the portal stores it: base64 of
// hbbs's id_ed25519.pub, the same pattern the signed script checks.
func ValidRelayKey(k string) bool { return keyRE.MatchString(k) }

// RelayPinned reports whether this run was given the relay on its command line.
func (o *Options) RelayPinned() bool { return o.RelayHost != "" }

func (o *Options) trustClient(p Platform) (*trust.Client, error) {
	if err := p.SecureDir(o.Paths.StateDir); err != nil {
		return nil, err
	}
	return trust.New(trust.Config{
		MirrorURL:         o.base() + "/public/updates",
		EmbeddedRoot:      o.Root,
		StateDir:          o.Paths.TUFDir(),
		AllowInsecureHTTP: o.scheme() == "http",
		HTTPClient:        o.HTTPClient,
	})
}

// Run executes one stage and returns the installer's exit code (0 = success).
func Run(o Options, p Platform) (int, error) {
	if err := o.validate(); err != nil {
		return 0, err
	}
	// 0.219 (§214): both stages check who runs a re-pin, before anything is
	// fetched or written. Stage 2 is what writes the pin.
	if o.Mode == ModeRepin {
		if _, err := repinOperator(p); err != nil {
			return 0, err
		}
	}
	c, err := o.trustClient(p)
	if err != nil {
		writeStatus(o, Status{Channel: "signed", LastResult: "metadata-refused: " + err.Error()})
		return 0, err
	}
	// v0.28: the signed pause stops the update command (stage 1 only: a
	// stage 2 already running finishes the install it verified).
	if !o.Stage2 {
		// A listed pause the agent cannot read — including because its state
		// directory cannot be secured — is a pause (fail closed).
		dir := filepath.Join(o.Paths.StateDir, "actions")
		dirErr := p.SecureDir(dir)
		if pz := signedPause(c, dir, dirErr); pz.UpdatesPaused() {
			writeStatus(o, Status{Channel: "signed", LastResult: "paused: " + pz.Reason})
			return 0, fmt.Errorf("%w: updates are paused by the signed pause (%s): %s", ErrRefuse, pz.IssuedAt, pz.Reason)
		}
	}
	if !o.Stage2 {
		return stage1(o, p, c)
	}
	return stage2(o, p, c)
}

func stage1(o Options, p Platform, c *trust.Client) (int, error) {
	if err := p.SecureDir(o.Paths.Staging()); err != nil {
		return 0, err
	}
	tmp := filepath.Join(o.Paths.Staging(), "rem0te-agent.exe")
	if _, err := c.Fetch(TargetAgent, tmp); err != nil {
		return 0, err
	}
	// 0.51: an installed agent that already is the verified build is left in
	// place. Replacing it with identical bytes still changed its timestamp,
	// and the running tray host leaves when its binary changes — taking every
	// session's tray icon with it until the next heartbeat started a new host
	// (DEWEY-WKS2022: two reinstalls in seven minutes, then no icon).
	if sameFile(tmp, o.Paths.AgentExe()) {
		_ = os.Remove(tmp)
	} else if err := p.InstallAgent(tmp, o.Paths.AgentExe()); err != nil {
		return 0, fmt.Errorf("installing the verified agent binary: %w", err)
	}
	args := []string{string(o.Mode), "--stage2", "--portal", o.PortalHost}
	if o.ClaimToken != "" {
		args = append(args, "--token", o.ClaimToken)
	}
	if o.Nonce != "" {
		args = append(args, "--nonce", o.Nonce)
	}
	// 0.217 (§212): stage 2 is this same signed build, so it knows the flags.
	if o.RelayPinned() {
		args = append(args, "--relay-host", o.RelayHost, "--relay-key", o.RelayKey)
	}
	return p.RunAgent(o.Paths.AgentExe(), args)
}

// Params is what the portal sends. All of it is untrusted data; every field
// is validated here and again by the signed script.
type Params struct {
	Schema          string `json:"schema"`
	Host            string `json:"host"`
	Key             string `json:"key"`
	RustdeskVersion string `json:"rustdeskVersion"`
	UpdateNonce     string `json:"updateNonce,omitempty"`
}

// Pin is what this machine trusts for its relay, recorded at install/migrate.
type Pin struct {
	Host       string    `json:"host"`
	Key        string    `json:"key"`
	PortalHost string    `json:"portalHost"`
	PinnedAt   time.Time `json:"pinnedAt"`
	// Source (0.217, §212) is "command" when the install's command line
	// gave the relay; empty when it came from the portal (or, on migrate,
	// from the legacy install), as every pin before 0.217; "repin" (0.219,
	// §214) when an administrator moved it with `rem0te-agent.exe repin`.
	Source string `json:"source,omitempty"`
	// RepinnedBy and Previous (0.219, §214): set by repin only — the local
	// account that ran it and the pin it replaced (one level: the replaced
	// pin's own Previous is not kept).
	RepinnedBy string    `json:"repinnedBy,omitempty"`
	Previous   *PinPrior `json:"previous,omitempty"`
}

// PinPrior is the pin a repin replaced.
type PinPrior struct {
	Host     string    `json:"host"`
	Key      string    `json:"key"`
	Source   string    `json:"source,omitempty"`
	PinnedAt time.Time `json:"pinnedAt"`
}

// PinSourceCommand marks a pin taken from --relay-host/--relay-key.
const PinSourceCommand = "command"

// PinSourceRepin marks a pin an administrator moved with `repin` (0.219, §214).
const PinSourceRepin = "repin"

// RepinMarker begins the part of lastResult that says a repin moved the pin.
// The portal looks for it (enrollment.service.ts) to write
// AGENT_RELAY_REPINNED; keep the two the same.
const RepinMarker = "relay re-pinned locally by "

// ScriptParams is written for the signed installer script.
type ScriptParams struct {
	Schema          string `json:"schema"`
	Mode            Mode   `json:"mode"`
	Host            string `json:"host"`
	Key             string `json:"key"`
	ClaimToken      string `json:"claimToken"`
	RustdeskVersion string `json:"rustdeskVersion"`
	RustdeskExe     string `json:"rustdeskExe"`
	RustdeskSHA256  string `json:"rustdeskSha256"`
	UpdateNonce     string `json:"updateNonce"`
	TrustRoot       int64  `json:"trustRootVersion"`
	TargetsVersion  int64  `json:"targetsVersion"`
	AgentSHA256     string `json:"agentSha256"`
}

// Status is read by the heartbeat and reported to the portal.
type Status struct {
	Channel          string    `json:"channel"`
	TrustRoot        int64     `json:"trustRootVersion,omitempty"`
	TargetsVersion   int64     `json:"targetsVersion,omitempty"`
	AgentSHA256      string    `json:"agentSha256,omitempty"`
	LastCheck        time.Time `json:"lastCheck"`
	LastResult       string    `json:"lastResult"`
	RelayChangeAsked bool      `json:"relayChangeRequested,omitempty"`
	// Actions this build can execute (v0.26), as "id@version". The heartbeat
	// reports them; the portal offers nothing an agent does not list.
	Actions []string `json:"actions,omitempty"`
	// The chat protocol this build speaks (v0.34). The heartbeat reports it as
	// agentChat; the portal offers a chat only to an agent that does. Since
	// 0.36 (protocol 2) chat is the tray's, so it is reported only with a tray.
	Chat int `json:"chat,omitempty"`
	// The tray (0.36): its protocol and the sha256 of the signed tray this
	// install placed. The tray host starts only a file with that hash.
	Tray       int    `json:"tray,omitempty"`
	TraySHA256 string `json:"traySha256,omitempty"`
	// The enrolment identity (0.215, §210): this build names itself in plans
	// and signed statements by heartbeat.dat's carried identity, so the
	// portal may keep it across a secret rotation. Reported as
	// agentEnrolmentIdentity.
	EnrolmentIdentity int `json:"enrolmentIdentity,omitempty"`
}

func stage2(o Options, p Platform, c *trust.Client) (int, error) {
	// 1. The code about to do privileged work must be the signed agent.
	agentT, err := c.Info(TargetAgent)
	if err != nil {
		return 0, err
	}
	self, err := p.SelfPath()
	if err != nil {
		return 0, err
	}
	selfSum, err := FileSHA256(self)
	if err != nil {
		return 0, err
	}
	if selfSum != agentT.SHA256 {
		return 0, fmt.Errorf("%w: stage 2 is running %s (sha256 %s), not the signed agent (%s)", ErrRefuse, self, selfSum[:12], agentT.SHA256[:12])
	}

	// 2. Parameters (data) from the portal.
	prm, err := fetchParams(o)
	if err != nil {
		return 0, err
	}

	// 3. Relay pin. A repin (0.219, §214) plans its new pin here and writes
	//    it only after everything below has verified, just before the script.
	var pin Pin
	var relayChange bool
	var rp *repinPlan
	if o.Mode == ModeRepin {
		rp, err = planRepin(o, p)
		if err != nil {
			return 0, err
		}
		pin = rp.pin
		relayChange = pin.Host != prm.Host || pin.Key != prm.Key
	} else if pin, relayChange, err = resolvePin(o, p, prm); err != nil {
		return 0, err
	}

	// 4. RustDesk build: must be signed, and not older than what is installed
	//    unless the release signer marked that build as a permitted rollback.
	rdName := trust.RustdeskTargetName(prm.RustdeskVersion)
	rdT, err := c.Info(rdName)
	if err != nil {
		return 0, fmt.Errorf("%w: RustDesk %s is not a signed release", ErrRefuse, prm.RustdeskVersion)
	}
	if cur := p.RustdeskVersion(); cur != "" && trust.CompareVersions(prm.RustdeskVersion, cur) < 0 && !rdT.DowngradeAllowed() {
		return 0, fmt.Errorf("%w: RustDesk %s is older than installed %s and is not signed as a permitted rollback", ErrRefuse, prm.RustdeskVersion, cur)
	}

	// 5. Fetch verified files into the locked staging directory.
	st := o.Paths.Staging()
	if err := p.SecureDir(st); err != nil {
		return 0, err
	}
	script := filepath.Join(st, "install.ps1")
	if _, err := c.Fetch(TargetInstaller, script); err != nil {
		return 0, err
	}
	rdExe := filepath.Join(st, "rustdesk-"+prm.RustdeskVersion+"-x86_64.exe")
	if _, err := c.Fetch(rdName, rdExe); err != nil {
		return 0, err
	}

	// 5b. The tray (0.36), when the release signs one. A tray that cannot be
	//     placed costs the tray and chat, never the install.
	traySum, trayNote := "", ""
	if t, err := c.Info(TargetTray); err == nil {
		if ti, ok := p.(TrayInstaller); ok {
			src := filepath.Join(st, "rem0te-tray.exe")
			if _, err := c.Fetch(TargetTray, src); err != nil {
				trayNote = "; tray not installed: " + err.Error()
			} else if err := ti.InstallTray(src, o.Paths.TrayExe()); err != nil {
				trayNote = "; tray not installed: " + err.Error()
			} else {
				traySum = t.SHA256
			}
		}
	}

	// 5c. A repin's new pin is written now, after every check above passed
	//     and before the script reconfigures RustDesk with it. A script that
	//     then fails leaves the new pin, which the next update applies again.
	if rp != nil && rp.changed {
		raw, _ := json.Marshal(rp.pin)
		if err := os.WriteFile(o.Paths.PinFile(), raw, 0o600); err != nil {
			return 0, fmt.Errorf("writing the new relay pin: %w", err)
		}
	}

	// 6. Parameters for the script, then run it. A repin runs the signed
	//    script exactly as an update does: same script, same RustDesk
	//    configuration, from the (new) pin.
	scriptMode := o.Mode
	if scriptMode == ModeRepin {
		scriptMode = ModeUpdate
	}
	sp := ScriptParams{
		Schema: ParamsSchema, Mode: scriptMode, Host: pin.Host, Key: pin.Key, ClaimToken: o.ClaimToken,
		RustdeskVersion: prm.RustdeskVersion, RustdeskExe: rdExe, RustdeskSHA256: rdT.SHA256,
		UpdateNonce: prm.UpdateNonce, TrustRoot: c.RootVersion(), TargetsVersion: c.TargetsVersion(), AgentSHA256: selfSum,
	}
	pf := filepath.Join(st, "params.json")
	raw, _ := json.Marshal(sp)
	if err := os.WriteFile(pf, raw, 0o600); err != nil {
		return 0, err
	}
	code, err := p.RunInstaller(script, pf)
	// 0.219 (§214): a repin's line (who ran it, old and new relay) goes right
	// after the exit code, before the relay note below, so the 200
	// characters the portal keeps always carry it.
	res := fmt.Sprintf("installer exit %d", code)
	if err != nil {
		res = "installer failed: " + err.Error()
	}
	// 0.217 (§212): a portal whose relay differs from the pin is reported
	// here too, not only in relayChangeRequested: lastResult is what the
	// heartbeat sends (agentUpdateResult), so the console sees it. First after
	// the exit code, which the portal reads as a prefix.
	if rp != nil {
		res += "; " + rp.summary()
	}
	if relayChange {
		res += "; relay pin kept: the portal's relay host or key differs from it"
	}
	res += trayNote
	// 0.51: after a successful install, the standard agent's leftovers go
	// (retire.go: exact names, never the shared heartbeat task).
	if code == 0 && err == nil {
		if sr, ok := p.(StandardRetirer); ok {
			if s := RetireStandard(o.Paths, sr.RetireOps()).Summary(); s != "" {
				res += "; " + s
			}
		}
	}
	writeStatus(o, Status{Channel: "signed", TrustRoot: c.RootVersion(), TargetsVersion: c.TargetsVersion(), AgentSHA256: selfSum, LastResult: res, RelayChangeAsked: relayChange, TraySHA256: traySum})
	return code, err
}

func fetchParams(o Options) (*Params, error) {
	q := url.Values{}
	if o.ClaimToken != "" {
		q.Set("token", o.ClaimToken)
	}
	if o.Nonce != "" {
		q.Set("updateNonce", o.Nonce)
	}
	u := o.base() + "/public/install/windows-params.json"
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	hc := o.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Get(u)
	if err != nil {
		return nil, fmt.Errorf("fetching install parameters: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("install parameters: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return nil, err
	}
	var env struct {
		Data *Params `json:"data"`
	}
	var prm Params
	if json.Unmarshal(body, &env) == nil && env.Data != nil {
		prm = *env.Data
	} else if err := json.Unmarshal(body, &prm); err != nil {
		return nil, fmt.Errorf("install parameters are not JSON: %w", err)
	}
	if prm.Schema != ParamsSchema {
		return nil, fmt.Errorf("%w: install parameters schema %q", ErrRefuse, prm.Schema)
	}
	// With the relay on the command line (0.217, §212) the portal's relay
	// fields are not used at all: they are only compared with the pin, so
	// they need not even be valid.
	if !o.RelayPinned() && (!ValidHost(prm.Host) || !keyRE.MatchString(prm.Key)) {
		return nil, fmt.Errorf("%w: install parameters carry an invalid relay host or key", ErrRefuse)
	}
	if !trust.ValidVersion(prm.RustdeskVersion) {
		return nil, fmt.Errorf("%w: install parameters carry an invalid RustDesk version %q", ErrRefuse, prm.RustdeskVersion)
	}
	if prm.UpdateNonce != "" && !nonceRE.MatchString(prm.UpdateNonce) {
		return nil, fmt.Errorf("%w: invalid update nonce in parameters", ErrRefuse)
	}
	if o.Nonce != "" && prm.UpdateNonce != o.Nonce {
		return nil, fmt.Errorf("%w: parameters are for nonce %q, not %q", ErrRefuse, prm.UpdateNonce, o.Nonce)
	}
	return &prm, nil
}

// resolvePin decides which relay this machine talks to.
//   - install with --relay-host/--relay-key (0.217, §212): those are pinned,
//     and the portal's are only compared with them. The bool is then true
//     when the portal's differ, and the install goes on with the command's.
//   - install without them: the portal's values are pinned (trust on first
//     install, the same moment the operator trusts the portal with a claim
//     token), as before 0.217 — an older bootstrap or a GPO command line.
//   - migrate: the values the legacy install already uses are pinned when
//     known, so migration cannot be used to repoint a machine.
//   - update: the pin wins. A differing portal value is reported, not applied.
//
// An existing pin always wins, whatever an install's command line says: no
// install, update or migrate rewrites agent-pin.json once it is there. A
// command line that differs from it is reported as a portal value would be.
func resolvePin(o Options, p Platform, prm *Params) (Pin, bool, error) {
	existing, haveExisting := readPin(o.Paths.PinFile())
	switch {
	case haveExisting:
		return existing, existing.Host != prm.Host || existing.Key != prm.Key || commandDiffers(o, existing), nil
	case o.Mode == ModeUpdate:
		return Pin{}, false, fmt.Errorf("%w: no relay pin on this machine; run `rem0te-agent.exe migrate` locally or via GPO/Intune", ErrRefuse)
	}
	pin := Pin{Host: prm.Host, Key: prm.Key, PortalHost: o.PortalHost, PinnedAt: o.now().UTC()}
	if o.RelayPinned() {
		pin.Host, pin.Key, pin.Source = o.RelayHost, o.RelayKey, PinSourceCommand
	}
	if o.Mode == ModeMigrate {
		if h, k := p.PriorRelay(); h != "" {
			pin.Host = h
			if keyRE.MatchString(k) {
				pin.Key = k
			}
		}
	}
	raw, _ := json.Marshal(pin)
	if err := os.WriteFile(o.Paths.PinFile(), raw, 0o600); err != nil {
		return Pin{}, false, err
	}
	return pin, pin.Host != prm.Host || pin.Key != prm.Key, nil
}

// repinPlan is what a repin will write (0.219, §214).
type repinPlan struct {
	pin     Pin
	prior   Pin
	changed bool
}

func (r *repinPlan) summary() string {
	if !r.changed {
		return "relay re-applied locally by " + r.pin.RepinnedBy + ": the pin already names this relay"
	}
	return RepinMarker + r.pin.RepinnedBy + ": " + r.prior.Host + " -> " + r.pin.Host
}

// planRepin: the new pin is the command's relay (validate checked both), with
// the pin it replaces recorded. A computer with no pin is refused: there is
// nothing to re-pin, and `install` with --relay-host/--relay-key pins one.
func planRepin(o Options, p Platform) (*repinPlan, error) {
	who, err := repinOperator(p)
	if err != nil {
		return nil, err
	}
	existing, ok := readPin(o.Paths.PinFile())
	if !ok {
		return nil, fmt.Errorf("%w: this computer has no relay pin to move; install it with the verified command (or `rem0te-agent.exe install --relay-host … --relay-key …`)", ErrRefuse)
	}
	if existing.Host == o.RelayHost && existing.Key == o.RelayKey {
		same := existing
		same.RepinnedBy = who
		return &repinPlan{pin: same, prior: existing, changed: false}, nil
	}
	pin := Pin{
		Host: o.RelayHost, Key: o.RelayKey, PortalHost: o.PortalHost, PinnedAt: o.now().UTC(),
		Source: PinSourceRepin, RepinnedBy: who,
		Previous: &PinPrior{Host: existing.Host, Key: existing.Key, Source: existing.Source, PinnedAt: existing.PinnedAt},
	}
	return &repinPlan{pin: pin, prior: existing, changed: true}, nil
}

var operatorUnsafe = regexp.MustCompile(`[^A-Za-z0-9 ._@$\\-]`)

// repinOperator: who may re-pin. An elevated administrator, never SYSTEM —
// the heartbeat task and everything it starts (updates, approved actions,
// the background terminal) run as SYSTEM, so refusing it keeps every
// portal-driven path away from this command. Fail closed: a Platform that
// cannot say who runs it cannot re-pin. The name is made inert and short:
// it ends up in lastResult, which the heartbeat sends.
func repinOperator(p Platform) (string, error) {
	lo, ok := p.(LocalOperator)
	if !ok {
		return "", fmt.Errorf("%w: repin cannot tell who is running it on this platform", ErrRefuse)
	}
	name, elevated, system, err := lo.Operator()
	switch {
	case err != nil:
		return "", fmt.Errorf("%w: repin cannot tell who is running it: %v", ErrRefuse, err)
	case system:
		return "", fmt.Errorf("%w: repin is run by an administrator at the computer, never as SYSTEM (the heartbeat and everything the portal starts run as SYSTEM)", ErrRefuse)
	case !elevated:
		return "", fmt.Errorf("%w: repin needs an elevated administrator (Run as administrator)", ErrRefuse)
	}
	name = operatorUnsafe.ReplaceAllString(name, "_")
	if len(name) > 64 {
		name = name[:64]
	}
	if name == "" {
		name = "an unnamed administrator"
	}
	return name, nil
}

// commandDiffers: an install's --relay-host/--relay-key name another relay
// than the pin this computer already has (0.217, §212). Reported, not applied.
func commandDiffers(o Options, pin Pin) bool {
	return o.RelayPinned() && (pin.Host != o.RelayHost || pin.Key != o.RelayKey)
}

func readPin(path string) (Pin, bool) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return Pin{}, false
	}
	var p Pin
	if json.Unmarshal(raw, &p) != nil || !ValidHost(p.Host) || !keyRE.MatchString(p.Key) {
		return Pin{}, false
	}
	return p, true
}

func writeStatus(o Options, s Status) {
	s.LastCheck = o.now().UTC()
	if s.AgentSHA256 != "" {
		s.Actions = action.Supported()
		s.EnrolmentIdentity = action.EnrolmentIdentityProtocol
		if s.TraySHA256 != "" {
			s.Tray = TrayProtocol
			s.Chat = chat.ProtocolVersion
		}
	}
	raw, _ := json.Marshal(s)
	_ = os.WriteFile(o.Paths.StatusFile(), raw, 0o600)
}

// sameFile: both exist and have the same SHA-256.
func sameFile(a, b string) bool {
	x, err := FileSHA256(a)
	if err != nil {
		return false
	}
	y, err := FileSHA256(b)
	return err == nil && x == y
}

func FileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// ApprovalKeys fetches approval/keys.json through the signed update chain
// (v0.26): the only place the agent learns which keys may sign action plans.
// The portal cannot substitute one; it is a target like the agent binary.
func ApprovalKeys(o Options, p Platform) ([]action.Key, error) {
	k, _, err := ActionTrust(o, p)
	return k, err
}

// signedPause reads control/pause.json when the signed targets list it
// (v0.28). Listed but unreadable means paused: fail closed.
func signedPause(c *trust.Client, dir string, dirErr error) *action.Pause {
	listed := false
	for _, t := range c.Targets() {
		if t == action.PauseTarget {
			listed = true
		}
	}
	if !listed {
		return nil
	}
	closed := &action.Pause{Schema: action.PauseSchema, IssuedAt: time.Now().UTC().Format(time.RFC3339), Reason: "the signed pause could not be read",
		Actions: action.PauseScope{All: true}, Updates: action.PauseScope{All: true}}
	if dirErr != nil {
		return closed
	}
	dst := filepath.Join(dir, "pause.json")
	if _, err := c.Fetch(action.PauseTarget, dst); err != nil {
		return closed
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		return closed
	}
	pz, err := action.ParsePause(raw)
	if err != nil {
		return closed
	}
	return pz
}

// signedEscrowKeys (0.311, §271) reads laps/escrow-keys.json when the signed
// targets list it. Not listed: nil, and the plan's escrow key is trusted as
// before. Listed but unreadable: a list that refuses every rotation.
func signedEscrowKeys(c *trust.Client, dir string) *action.EscrowKeyList {
	listed := false
	for _, t := range c.Targets() {
		if t == action.EscrowKeysTarget {
			listed = true
		}
	}
	if !listed {
		return nil
	}
	dst := filepath.Join(dir, "escrow-keys.json")
	if _, err := c.Fetch(action.EscrowKeysTarget, dst); err != nil {
		return action.UnreadableEscrowKeys()
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		return action.UnreadableEscrowKeys()
	}
	l, err := action.ParseEscrowKeys(raw)
	if err != nil {
		return action.UnreadableEscrowKeys()
	}
	return l
}

// ActionTrust is ApprovalKeys plus the signed pause, from one refresh of the
// signed metadata.
func ActionTrust(o Options, p Platform) ([]action.Key, *action.Pause, error) {
	t, err := ActionTrustAll(o, p)
	return t.Keys, t.Pause, err
}

// ActionTrustSet is what one refresh of the signed metadata gives the action
// runner: the approval keys, the signed pause, and (0.311, §271) the escrow
// key list (nil when none is published).
type ActionTrustSet struct {
	Keys       []action.Key
	Pause      *action.Pause
	EscrowKeys *action.EscrowKeyList
}

// ActionTrustAll is ActionTrust plus the escrow key list, from the same refresh.
func ActionTrustAll(o Options, p Platform) (ActionTrustSet, error) {
	if !ValidPortal(o.PortalHost) {
		return ActionTrustSet{}, fmt.Errorf("%w: portal host %q is not a hostname", ErrRefuse, o.PortalHost)
	}
	c, err := o.trustClient(p)
	if err != nil {
		return ActionTrustSet{}, err
	}
	dir := filepath.Join(o.Paths.StateDir, "actions")
	if err := p.SecureDir(dir); err != nil {
		return ActionTrustSet{}, err
	}
	dst := filepath.Join(dir, "keys.json")
	if _, err := c.Fetch(action.KeysTarget, dst); err != nil {
		return ActionTrustSet{}, err
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		return ActionTrustSet{}, err
	}
	keys, err := action.ParseKeys(raw)
	if err != nil {
		return ActionTrustSet{}, err
	}
	return ActionTrustSet{Keys: keys, Pause: signedPause(c, dir, nil), EscrowKeys: signedEscrowKeys(c, dir)}, nil
}

// FetchTarget (0.308, §312, dm.agent-update on Linux) fetches one signed
// target into dst through the update chain, after one refresh of the signed
// metadata, and returns its signed SHA-256 with the signed pause. The Linux
// worker updates itself with it. Under a pause that covers updates nothing
// is fetched (the pause is returned, the digest is empty); a listed pause
// that cannot be read is a pause (signedPause fails closed).
func FetchTarget(o Options, p Platform, name, dst string) (string, *action.Pause, error) {
	if !ValidPortal(o.PortalHost) {
		return "", nil, fmt.Errorf("%w: portal host %q is not a hostname", ErrRefuse, o.PortalHost)
	}
	c, err := o.trustClient(p)
	if err != nil {
		return "", nil, err
	}
	dir := filepath.Join(o.Paths.StateDir, "actions")
	dirErr := p.SecureDir(dir)
	pz := signedPause(c, dir, dirErr)
	if pz.UpdatesPaused() {
		return "", pz, nil
	}
	t, err := c.Fetch(name, dst)
	if err != nil {
		return "", pz, err
	}
	return t.SHA256, pz, nil
}

// MsaTrust (0.72) is the Managed Secure Access grant keys plus the signed
// pause, from one refresh of the signed metadata: msa/grant-keys.json is a
// TUF target the release owner publishes, so a grant key is trusted only
// through the update chain, never because the portal sent it. A key file
// that is not listed, cannot be fetched or does not parse is an error and
// the poller trusts no grant (no_keys).
func MsaTrust(o Options, p Platform) (map[string]ed25519.PublicKey, *action.Pause, error) {
	if !ValidPortal(o.PortalHost) {
		return nil, nil, fmt.Errorf("%w: portal host %q is not a hostname", ErrRefuse, o.PortalHost)
	}
	c, err := o.trustClient(p)
	if err != nil {
		return nil, nil, err
	}
	dir := filepath.Join(o.Paths.StateDir, "msa")
	if err := p.SecureDir(dir); err != nil {
		return nil, nil, err
	}
	dst := filepath.Join(dir, "grant-keys.json")
	if _, err := c.Fetch(grant.KeysTarget, dst); err != nil {
		return nil, nil, err
	}
	raw, err := os.ReadFile(dst)
	if err != nil {
		return nil, nil, err
	}
	keys, err := grant.ParseKeys(raw)
	if err != nil {
		return nil, nil, err
	}
	return keys, signedPause(c, dir, nil), nil
}

// APIBase is the portal's API root for a pinned portal ("https://HOST/api/v1").
func (o *Options) APIBase() string { return o.base() }

// RevocationsPath is where the portal relays the approval signer's signed
// revocation statement (v0.36).
const RevocationsPath = "/public/approval/revocations.json"

// FetchRevocations gets the revocation statement the portal relays, as raw
// bytes, for internal/action to verify against the approval keys: the
// portal is a courier here, as for the update chain, and nothing it sends is
// trusted until the signature checks. An error means none was had; the agent
// then decides from the newest statement it already holds (and runs nothing
// signed after it).
func FetchRevocations(o Options) ([]byte, error) {
	if !ValidPortal(o.PortalHost) {
		return nil, fmt.Errorf("%w: portal host %q is not a hostname", ErrRefuse, o.PortalHost)
	}
	hc := o.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	resp, err := hc.Get(o.base() + RevocationsPath)
	if err != nil {
		return nil, fmt.Errorf("fetching the revocation statement: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("revocation statement: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, action.MaxRevocationBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > action.MaxRevocationBytes {
		return nil, errors.New("revocation statement: too large")
	}
	return body, nil
}
