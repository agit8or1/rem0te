//go:build linux || darwin

// Package linuxworker is the Linux management worker's loop (0.256, §258,
// linux.management-worker): how approved plans reach a Linux computer, and
// how their results go back. Deciding whether a plan runs is not here: it
// is internal/action's, the same verifier the Windows agent runs.
//
// How envelopes reach it. The read-only sh agent (rem0te-agent.timer) keeps
// the heartbeat and the inventory, as before, and still never acts: it reads
// no `actions` field and is handed none (the portal hands envelopes only to
// a heartbeat on the signed channel, which the sh agent never claims). The
// worker does not heartbeat. It polls one route of its own,
// POST /enrollment/worker/poll, authenticated with the same device secret
// and the same identity (management ID or RustDesk ID) the sh agent uses,
// and gets back only what is due for this computer's Linux worker. Its
// results go back on its next poll. There is no spool between the two
// agents: nothing the sh agent writes is ever read here, and nothing here
// is read by the sh agent, so a compromised sh agent cannot hand the worker
// a plan (it would still have to be signed) and the worker never makes the
// sh agent do anything. A poll records only that the worker was seen and
// what it reported about itself; liveness, inventory and the computer's
// online state stay the heartbeat's.
//
// macOS (0.310, the owner's decision of 2026-12-28): the same loop builds
// for darwin as cmd/rem0te-macos-worker (Options.Platform "macos",
// macos.go). It names itself the same way, from the macOS agent's files,
// and checks every envelope's signature through internal/action, which then
// refuses it: the macOS catalog is empty. It runs only its own signed
// self-update (selfupdate.go).
package linuxworker

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
)

// Paths on a real computer, the same files the sh agent and its installer use.
const (
	ConfPath   = "/etc/rem0te-agent.conf"
	SecretPath = "/etc/rem0te-agent.secret"
	RotDir     = "/var/lib/rem0te-agent"
	StateDir   = "/var/lib/rem0te-worker"
	PollPath   = "/enrollment/worker/poll"
	// InstalledPath is where the installer puts the worker (LINUX_WORKER_PATH).
	InstalledPath = "/usr/local/lib/rem0te/rem0te-linux-worker"
)

// RustdeskConfigs are where the sh agent finds the RustDesk ID (linux-agent.ts).
var RustdeskConfigs = []string{"/root/.config/rustdesk/RustDesk.toml", "/root/.config/rustdesk/RustDesk2.toml", "/var/lib/rustdesk/RustDesk.toml", "/var/lib/rustdesk/RustDesk2.toml"}

const (
	maxResponse   = 1 << 20
	maxEnvelope   = 64 << 10
	maxPerPoll    = 4
	maxResultFile = 256 << 10
)

var (
	apiBaseRE   = regexp.MustCompile(`^https://[A-Za-z0-9.-]+(:[0-9]{1,5})?/api/v1$`)
	loopbackRE  = regexp.MustCompile(`^http://(127\.0\.0\.1|localhost)(:[0-9]{1,5})?/api/v1$`)
	secretChars = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	ridLineRE   = regexp.MustCompile(`(?m)^\s*id\s*=\s*['"]([0-9]{6,15})['"]`)
	jobRE       = regexp.MustCompile(`^[a-f0-9]{32}$`)
	epRE        = regexp.MustCompile(`^[A-Za-z0-9_-]{8,64}$`)
)

// Options: where things are, and what the caller supplies. The command
// (cmd/rem0te-linux-worker) fills them for a real computer; the simulator
// (rem0te-action-sim -linux-worker) for the end-to-end test.
type Options struct {
	Conf, SecretFile, RotDir, StateDir string
	RustdeskConfigs                    []string
	Arch, Version                      string
	HTTP                               *http.Client
	// Trust returns the approval keys and the signed pause, from the signed
	// update chain (agent.ActionTrust) on a real computer.
	Trust func(apiBase string) ([]action.Key, *action.Pause, error)
	// Revocations returns the signed revocation statement the portal relays (nil: none had).
	Revocations func(apiBase string) []byte
	Probe       action.LinuxProbe
	// Ops (0.261, §263): linux.services.restart and linux.reboot on this
	// computer, and the check after a reboot (rebootcheck.go); nil where
	// not available.
	Ops action.LinuxOps
	// Rustdesk (0.309, §313): linux.rustdesk.rotate's rustdesk on this
	// computer; nil where not available.
	Rustdesk action.LinuxRustdesk
	// RustdeskInstall (0.315.1, ra.linux-reinstall, rustdeskpkg.go):
	// linux.rustdesk.reinstall's install of the verified package
	// (linuxhost.Ops.InstallRustdeskDeb); nil where not available.
	// RustdeskDownloadBase is set only by the simulator (a loopback stand-in
	// for RustDesk's release downloads); empty is RustdeskDownloadBase.
	RustdeskInstall      func(path, version string) (string, error)
	RustdeskDownloadBase string
	// Shell (0.309.1, §258 exception): linux.script.run's `/bin/sh -s`
	// (linuxhost.Shell); nil where not available.
	Shell action.LinuxShell
	// PkgSys and PkgRun (0.259, §261, packages.go): the machine the package
	// library reads and runs its allowlisted commands on; nil means this
	// computer (linuxpkg.Host and linuxpkg.ExecRunner). The simulator
	// passes recorded fixtures. LockWait, LockPoll and Sleep bound the wait
	// for a held package-manager lock (the library's defaults when zero).
	PkgSys   linuxpkg.System
	PkgRun   linuxpkg.Runner
	LockWait time.Duration
	LockPoll time.Duration
	Sleep    func(time.Duration)
	// PveSys, PveRun and CTSys (0.275, pve.go): the Proxmox VE node and its
	// containers the Proxmox library reads and runs its allowlisted
	// commands on; nil means this node (linuxpkg.Host, pve.ExecRunner and
	// each container's own root through /proc). The simulator passes
	// recorded fixtures. PvePoll, PveEvacWait and PveCephWait bound the
	// maintenance steps' waits (the library's defaults when zero).
	PveSys      linuxpkg.System
	PveRun      linuxpkg.Runner
	CTSys       func(ctid string) linuxpkg.System
	PvePoll     time.Duration
	PveEvacWait time.Duration
	PveCephWait time.Duration
	SelfSHA256  func() (string, error)
	// Platform (0.310): "" or PlatformLinux on Linux, PlatformMacOS for the
	// macOS worker (macos.go). A darwin build runs only as PlatformMacOS.
	Platform string
	// Update (0.308, §312, selfupdate.go): how this worker replaces itself
	// with the signed build when the portal asks; nil where it cannot.
	Update *Updater
	Now    func() time.Time
	Logf   func(format string, a ...any)
}

func (o *Options) logf(f string, a ...any) {
	if o.Logf != nil {
		o.Logf(f, a...)
	}
}

// Identity is what this computer is named by, read from its own files.
type Identity struct {
	APIBase      string
	ManagementID string
	RustdeskID   string
	Secret       string
	// Enrolment (0.305.1, §210): the carried enrolment identity the sh agent
	// wrote to RotDir/enrolment.sha256 when a confirmed rotation kept it;
	// empty when none was carried.
	Enrolment string
}

// Digest is the enrolment identity the portal binds plans to: the carried
// one when a rotation kept it (0.305.1), else sha256 of the device secret.
// One value, never "either", as on Windows (action.IdentityFromState).
func (id Identity) Digest() string {
	if id.Enrolment != "" {
		return id.Enrolment
	}
	return action.SecretSHA256(id.Secret)
}

var enrolmentRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

func confGet(raw []byte, key string) string {
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, key+"=") {
			return strings.TrimSpace(strings.TrimPrefix(l, key+"="))
		}
	}
	return ""
}

// ownedByMe: a regular file (not a link), owned by this process's user, with
// a mode from want. The sh agent refuses the same.
func ownedByMe(p string, want ...os.FileMode) bool {
	fi, err := os.Lstat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || int(st.Uid) != os.Geteuid() {
		return false
	}
	for _, m := range want {
		if fi.Mode().Perm() == m {
			return true
		}
	}
	return false
}

func dirOwnedByMe(p string) bool {
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Geteuid()
}

// ReadIdentity reads the configuration, the device secret (a confirmed
// rotation's first, as the sh agent does) and the name this computer has.
func ReadIdentity(o Options) (Identity, error) {
	raw, err := os.ReadFile(o.Conf)
	if err != nil {
		return Identity{}, fmt.Errorf("reading %s: %w", o.Conf, err)
	}
	id := Identity{APIBase: confGet(raw, "API_BASE"), ManagementID: confGet(raw, "MANAGEMENT_ID")}
	if !apiBaseRE.MatchString(id.APIBase) && !loopbackRE.MatchString(id.APIBase) {
		return Identity{}, fmt.Errorf("API_BASE in %s is missing or not an https URL", o.Conf)
	}
	if id.ManagementID != "" && !action.ManagementIDRE.MatchString(id.ManagementID) {
		return Identity{}, fmt.Errorf("MANAGEMENT_ID in %s is not a management identity", o.Conf)
	}
	secretFile := o.SecretFile
	if cur := filepath.Join(o.RotDir, "secret.current"); dirOwnedByMe(o.RotDir) && ownedByMe(cur, 0o600) {
		secretFile = cur
	}
	if !ownedByMe(secretFile, 0o600, 0o400) {
		return Identity{}, fmt.Errorf("refusing %s: it must be a file this account owns, mode 600", secretFile)
	}
	b, err := os.ReadFile(secretFile)
	if err != nil {
		return Identity{}, err
	}
	id.Secret = secretChars.ReplaceAllString(string(b), "")
	if len(id.Secret) > 128 {
		id.Secret = id.Secret[:128]
	}
	if len(id.Secret) < 16 {
		return Identity{}, errors.New("the device secret is unreadable or too short")
	}
	// 0.305.1 (§210): the carried enrolment identity, only from the sh
	// agent's private directory. Present but not this account's 0600 file,
	// or not 64 lower-case hex: an error, never a fallback to the secret's
	// digest, so this computer names no identity and runs nothing.
	if ef := filepath.Join(o.RotDir, "enrolment.sha256"); dirOwnedByMe(o.RotDir) {
		if _, err := os.Lstat(ef); err == nil {
			if !ownedByMe(ef, 0o600) {
				return Identity{}, fmt.Errorf("refusing %s: it must be a file this account owns, mode 600", ef)
			}
			b, err := os.ReadFile(ef)
			if err != nil {
				return Identity{}, err
			}
			if e := strings.TrimSpace(string(b)); enrolmentRE.MatchString(e) {
				id.Enrolment = e
			} else {
				return Identity{}, fmt.Errorf("%s is not a SHA-256 digest", ef)
			}
		}
	}
	if id.ManagementID == "" {
		for _, f := range o.RustdeskConfigs {
			if b, err := os.ReadFile(f); err == nil {
				if m := ridLineRE.FindSubmatch(b); m != nil {
					id.RustdeskID = string(m[1])
					break
				}
			}
		}
		if id.RustdeskID == "" {
			return Identity{}, errors.New("this computer has neither a management ID nor a RustDesk ID yet")
		}
	}
	return id, nil
}

// pinnedEndpoint is the endpoint id the first authenticated poll answered
// with. It is never replaced by a later answer; re-running the installer
// removes it (a new enrolment may be a new endpoint).
func pinnedEndpoint(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "endpoint"))
	if err != nil {
		return ""
	}
	s := strings.TrimSpace(string(b))
	if !epRE.MatchString(s) {
		return ""
	}
	return s
}

func pinEndpoint(dir, ep string) error {
	p := filepath.Join(dir, "endpoint")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(ep+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

type pollRequest struct {
	RustdeskID    string            `json:"rustdeskId,omitempty"`
	ManagementID  string            `json:"managementId,omitempty"`
	AgentSecret   string            `json:"agentSecret"`
	WorkerVersion string            `json:"workerVersion"`
	WorkerSHA256  string            `json:"workerSha256"`
	Arch          string            `json:"arch"`
	Actions       []string          `json:"actions"`
	ActionResults []json.RawMessage `json:"actionResults"`
	// 0.305.1 (§210): this worker names itself by the carried enrolment identity.
	AgentEnrolmentIdentity int `json:"agentEnrolmentIdentity"`
	// 0.308 (§312): the last self-update, "<phase> <from> <to>" (12 hex each), if any.
	WorkerUpdate string `json:"workerUpdate,omitempty"`
	// 0.310: "macos" from the macOS worker; absent from the Linux one.
	WorkerOS string `json:"workerOs,omitempty"`
}

type pollResponse struct {
	Success bool `json:"success"`
	Data    struct {
		EndpointID string `json:"endpointId"`
		Actions    []struct {
			JobID    string          `json:"jobId"`
			Envelope json.RawMessage `json:"envelope"`
			// Script (0.309.1): a linux.script.run plan's approved bytes,
			// base64; internal/action refuses them unless they are exactly
			// the signed SHA-256 and length.
			Script *struct {
				Content string `json:"content"`
			} `json:"script,omitempty"`
		} `json:"actions"`
		ActionAcks []string `json:"actionAcks"`
		// 0.308 (§312): the portal asks this worker to update itself. It
		// names nothing: what is installed comes from the signed chain.
		UpdateWorker bool `json:"updateWorker"`
	} `json:"data"`
}

// Summary is what one PollOnce did.
type Summary struct {
	EndpointID string
	Reported   int
	Acked      int
	Ran        []action.Result
	// RebootCheck: what the check after a reboot did this poll ("" for nothing).
	RebootCheck string
	// Restart (0.308, §312): the installed worker changed (an update, or its
	// rollback); the caller leaves so systemd starts the installed build.
	Restart bool
	// Update: what a self-update the portal asked for did ("" for none asked).
	Update string
}

// pendingResults reads the results internal/action wrote and has not had
// acknowledged, oldest first (0.288, ClientSt0r feature 18): in the order the
// jobs finished (each file is written once, atomically, when its job ends),
// then by name. Until 0.288 they went by name alone, a job id's random hex,
// so a computer that came back with several results sent them in no
// particular order.
func pendingResults(dir string) ([]json.RawMessage, error) {
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []json.RawMessage{}, nil
	}
	if err != nil {
		return nil, err
	}
	type pending struct {
		name string
		at   time.Time
	}
	found := []pending{}
	for _, e := range ents {
		n := e.Name()
		if strings.HasSuffix(n, ".json") && jobRE.MatchString(strings.TrimSuffix(n, ".json")) {
			fi, ierr := e.Info()
			if ierr != nil {
				continue
			}
			found = append(found, pending{n, fi.ModTime()})
		}
	}
	sort.SliceStable(found, func(i, j int) bool {
		if !found[i].at.Equal(found[j].at) {
			return found[i].at.Before(found[j].at)
		}
		return found[i].name < found[j].name
	})
	names := make([]string, 0, len(found))
	for _, f := range found {
		names = append(names, f.name)
	}
	out := []json.RawMessage{}
	for _, n := range names {
		if len(out) >= 20 {
			break
		}
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil || len(b) > maxResultFile || !json.Valid(b) {
			continue
		}
		out = append(out, json.RawMessage(b))
	}
	return out, nil
}

func (o *Options) post(apiBase string, body any) (*pollResponse, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	hc := o.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 60 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Post(apiBase+PollPath, "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("poll: HTTP %d", resp.StatusCode)
	}
	if len(raw) > maxResponse {
		return nil, errors.New("poll: the answer is too large")
	}
	var pr pollResponse
	if err := json.Unmarshal(raw, &pr); err != nil || !pr.Success {
		return nil, errors.New("poll: the answer does not parse")
	}
	return &pr, nil
}

// PollOnce reports pending results, takes what is due, runs each through
// internal/action, and reports those results at once with a second poll.
func PollOnce(o Options) (Summary, error) {
	var sum Summary
	if err := o.checkPlatform(); err != nil {
		return sum, err
	}
	if err := os.MkdirAll(o.StateDir, 0o700); err != nil {
		return sum, err
	}
	if err := os.Chmod(o.StateDir, 0o700); err != nil {
		return sum, err
	}
	id, err := ReadIdentity(o)
	if err != nil {
		return sum, err
	}
	self, err := o.SelfSHA256()
	if err != nil {
		return sum, fmt.Errorf("reading this worker's own digest: %w", err)
	}
	// 0.308 (§312): an update not yet committed counts this start, and
	// rolls back past its limit.
	if err := o.beforePoll(self); errors.Is(err, ErrRestart) {
		sum.Restart = true
		return sum, nil
	} else if err != nil {
		o.logf("%v", err)
	}
	resultsDir := filepath.Join(o.StateDir, "actions", "results")
	var pr *pollResponse
	askUpdate := false
	for round := 0; round < 2; round++ {
		results, err := pendingResults(resultsDir)
		if err != nil {
			return sum, err
		}
		pr, err = o.post(id.APIBase, pollRequest{
			RustdeskID: id.RustdeskID, ManagementID: id.ManagementID, AgentSecret: id.Secret,
			WorkerVersion: o.Version, WorkerSHA256: self, Arch: o.Arch, Actions: o.supportedActions(), ActionResults: results,
			AgentEnrolmentIdentity: action.EnrolmentIdentityProtocol,
			WorkerUpdate:           o.UpdateReport(),
			WorkerOS:               o.workerOS(),
		})
		if err != nil {
			return sum, err
		}
		sum.Reported += len(results)
		for _, j := range pr.Data.ActionAcks {
			if jobRE.MatchString(j) && os.Remove(filepath.Join(resultsDir, j+".json")) == nil {
				sum.Acked++
			}
		}
		ep := pr.Data.EndpointID
		pinned := pinnedEndpoint(o.StateDir)
		if !epRE.MatchString(ep) {
			return sum, errors.New("poll: the answer names no computer")
		}
		if pinned == "" {
			if err := pinEndpoint(o.StateDir, ep); err != nil {
				return sum, err
			}
			pinned = ep
			o.logf("this worker is computer %s", ep)
		}
		if ep != pinned {
			// Never re-pinned from an answer: a re-enrolment re-runs the
			// installer, which removes the pin.
			return sum, fmt.Errorf("the portal now names this computer %s, but this worker was pinned to %s; nothing runs until the installer is re-run", ep, pinned)
		}
		sum.EndpointID = pinned
		askUpdate = askUpdate || pr.Data.UpdateWorker
		if round == 0 {
			o.afterGoodPoll(self)
			// 0.261 (§263): a reboot this worker scheduled is checked and
			// reported before anything else runs (rebootcheck.go). Linux only.
			if !o.macos() {
				sum.RebootCheck = o.rebootCheck(id, pinned)
			}
		}
		if round == 1 || len(pr.Data.Actions) == 0 {
			break
		}
		if err := o.run(pr, id, pinned, &sum); err != nil {
			return sum, err
		}
	}
	if askUpdate {
		installed, err := o.selfUpdate(id.APIBase, self)
		switch {
		case err != nil:
			sum.Update = "not updated: " + err.Error()
			o.logf("self-update: %v", err)
		case installed:
			sum.Update, sum.Restart = "installed", true
		default:
			sum.Update = "current"
		}
	}
	return sum, nil
}

func (o *Options) run(pr *pollResponse, id Identity, endpointID string, sum *Summary) error {
	keys, pause, err := o.Trust(id.APIBase)
	if err != nil {
		// Not consumed: nothing is journaled or reported; the portal re-delivers.
		o.logf("approval keys unavailable: %v", err)
		return nil
	}
	var revs []byte
	if o.Revocations != nil {
		revs = o.Revocations(id.APIBase)
	}
	art := o.artifacts()[o.Arch]
	plat := &platform{id: id, self: o.SelfSHA256}
	// 0.310: the macOS worker has no Linux backends; internal/action refuses
	// every plan for it after the signature (Worker.MacOS).
	var pkgs action.LinuxPackages
	var pveOps action.PveOps
	if !o.macos() {
		pkgs, pveOps = NewPackages(o, id, endpointID), NewPve(o, id, endpointID)
	}
	for i, a := range pr.Data.Actions {
		if i >= maxPerPoll {
			break
		}
		if !jobRE.MatchString(a.JobID) || len(a.Envelope) == 0 || len(a.Envelope) > maxEnvelope {
			continue
		}
		var content []byte
		if a.Script != nil && len(a.Script.Content) <= base64.StdEncoding.EncodedLen(action.MaxScriptBytes) {
			if b, err := base64.StdEncoding.DecodeString(a.Script.Content); err == nil {
				content = b
			}
		}
		r, err := action.Run(a.JobID, a.Envelope, action.Options{
			StateDir: o.StateDir, Keys: keys, Platform: plat, Now: o.Now, Pause: pause, Revocations: revs,
			Worker: &action.Worker{EndpointID: endpointID, ManagementID: id.ManagementID, ArtifactTarget: art, MacOS: o.macos()},
			Linux:  o.Probe, LinuxPkgs: pkgs, LinuxOps: o.Ops,
			Pve: pveOps, Rustdesk: o.Rustdesk, RustdeskPkgs: o.rustdeskPackages(id.APIBase), LinuxShell: o.Shell, ScriptContent: content,
		})
		if err != nil {
			o.logf("action %s: %v", a.JobID, err)
			continue
		}
		o.logf("action %s: %s %s", a.JobID, r.Outcome, r.Reason)
		sum.Ran = append(sum.Ran, r)
	}
	return nil
}

// platform is internal/action's view of this computer. No service, process
// or session is touched by any Linux action, so those answer "not here".
// The macOS worker runs no plan at all.
type platform struct {
	id   Identity
	self func() (string, error)
}

var errNotHere = errors.New("not available on the Linux worker")

func (p *platform) ServiceState(string) (string, error) { return "", errNotHere }
func (p *platform) StartService(string) error           { return errNotHere }

// ProductType: a Linux computer counts as a server, so an action whose risk
// depends on it can only need more approvals here, never fewer.
func (p *platform) ProductType() (int, error) { return 3, nil }
func (p *platform) DeviceIdentity() (string, string, error) {
	return p.id.RustdeskID, p.id.Digest(), nil
}
func (p *platform) SelfSHA256() (string, error) { return p.self() }
func (p *platform) Sleep(d time.Duration)       { time.Sleep(d) }

// FileSHA256 is a file's digest, hex.
func FileSHA256(path string) (string, error) {
	f, err := os.Open(path)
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

// PortalHost splits an API base into what agent.Options wants: host[:port]
// and the scheme ("http" only for this computer itself, as in the tests).
func PortalHost(apiBase string) (host, scheme string, err error) {
	u, err := url.Parse(apiBase)
	if err != nil || u.Host == "" {
		return "", "", errors.New("API_BASE does not parse")
	}
	return u.Host, u.Scheme, nil
}
