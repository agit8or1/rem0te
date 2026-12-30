// rem0te-action-sim runs the agent's real action verifier and executor
// (internal/action) against a simulated Windows, for the portal's end-to-end
// test (apps/api/scripts/e2e-approved-action.mjs). The code that decides
// whether an envelope runs is the code the Windows agent ships; only the
// service manager, registry and RustDesk calls are fake.
//
//	rem0te-action-sim -state DIR -keys keys.json -job ID -envelope FILE \
//	    -rustdesk-id 123456789 -secret S -product-type 1 -self-sha HEX \
//	    [-service stopped|running|disabled] [-stops-after N] \
//	    [-wua wua.json] [-registry registry.json]
//	    [-sessions N] [-stop-fails] [-events-dir DIR] [-rustdesk-logs DIR]
//	    [-script FILE -pwsh PATH] [-scm scm.json] [-heartbeat-dat FILE]
//	    [-removal removal.json [-ack-wait D] [-ack-poll D]]
//	    [-servicing servicing.json] [-removable removable.json] [-localadmin localadmin.json] [-applocker applocker.json]
//
//	rem0te-action-sim -scan -wua wua.json [-registry registry.json]     posture, as patch-scan writes it
//	    [-state DIR -rustdesk-id ID -secret S]                          ...signed with DIR's device key (v0.34)
//	rem0te-action-sim -result-key -state DIR                            this computer's result key and fingerprint
//	rem0te-action-sim -restart -wua wua.json                            what a restart does to pending updates
//	rem0te-action-sim -fire-restart -state DIR -wua wua.json [-registry registry.json]
//	                                                                    the restart DIR has scheduled, if any, happens
//
// -wua is a patch.FakeWUA (offered, installed, superseded, results, fail),
// read before and written back after, so an install changes what the next
// scan sees. -registry is a patch.FakeRegistry (WSUS, Configuration Manager,
// pending-restart keys).
//
// Maintenance (v0.32): -sessions is how many RustDesk sessions are open (-1:
// the agent cannot tell); -stop-fails makes a service stop fail as Windows
// does when dependents are running; -events-dir holds System.txt and
// Application.txt (wevtutil /f:text output) and -rustdesk-logs a RustDesk log
// directory. -heartbeat-dat (0.215, §210) reads the identity from a
// heartbeat.dat as the Windows agent does (action.IdentityFromState), in
// place of -secret: a carried enrolment identity, or the secret's digest.
// A scheduled restart is kept in DIR/sim-restart (seconds, then the
// message), so a second schedule finds it and a cancel removes it.
//
// Restarts after updates (0.34): -fire-restart is the scheduled restart's
// delay running out. Only if DIR/sim-restart exists does the simulated
// computer restart (pending restarts clear, in Windows Update and in the
// registry, which is written back) and the file go; otherwise nothing
// changes. It prints {"restarted": true|false}. -clock-offset moves the
// agent's clock (e.g. 7h50m), to run a plan near the end of its window.
//
// Script runs (v0.34): -script is the content as the heartbeat delivers it
// (base64), and -pwsh the PowerShell that runs it — on Linux, PowerShell 7
// (pwsh). The decision code, the wrapper, the timeout kill (a process group
// here, a job object on Windows), the output caps and the redaction are the
// agent's own; only the PowerShell edition and the process-tree mechanism
// differ from Windows. Without -pwsh the agent reports it cannot run scripts.
//
// Software deployment (v0.34): -winget STATE.json is a stub winget's state
// (internal/winget/stub.State: version, packages, installed, files,
// managers, calls). The simulator then runs ITSELF as winget.exe through the
// agent's real exec path (internal/winget.Runner, an argument array, no
// shell), with REM0TE_WINGET_STUB=STATE.json in its environment; every argv
// it receives is appended to the state's "calls". Detection reads the same
// state. A state without "version" is a computer without winget.
// -winget-timeout replaces every winget timeout (e.g. 300ms, to prove the
// timeout path); 0 keeps the agent's defaults. A package's "signature"
// (0.255, §257: status valid | not_signed | invalid | untrusted, signer, or
// error) is what the Authenticode check answers for its installer; a
// package the curated catalog names is installed only when it is valid and
// the signer is the catalog's.
//
// Removing a program (0.41, windows.software.remove): the same state's
// "programs" are the computer's HKLM uninstall keys (view, key, displayName,
// uninstallString, quietUninstallString, windowsInstaller, and what removing
// it does: removeExitCode, noEffect, hang). The agent's decision code reads
// them; the removal it decides on is recorded in "removals" and applied to
// the state. No process is started for it: the Windows registry read and
// process start (software_remove_windows.go) are not exercised here.
//
// Service control and ending a process (0.45, windows.service.control and
// windows.process.stop): -scm STATE.json is a simulated service control
// manager and process table (services: name, displayName, state, startType,
// driver, stopFails, startFails, ignoresStartType; processes: pid, ppid,
// name, created, denied, survives), read before and written back after. The
// agent's decision code reads it; every change it makes is appended to the
// state's "calls" ("start NAME", "stop NAME", "config NAME TYPE",
// "terminate PID"), so a refusal can be shown to have called nothing. The
// Windows service manager and OpenProcess/TerminateProcess calls
// (svcproc_windows.go) are not exercised here.
//
// Uninstalling an update (0.252, windows.update.uninstall): -servicing
// STATE.json is a simulated servicing stack (servicing.go): the packages
// DISM would list and what their manifests say, and what a removal does.
// Every removal asked for is appended to its "calls".
//
// Removable storage (0.267, windows.storage.removable): -removable
// STATE.json is a simulated Removable Storage Access registry (removable.go):
// the policy values, an MDM's settings and the local GPO's entries, and what a
// write does. Every write is appended to its "calls".
//
// Local administrator passwords (0.268, windows.localadmin.rotate):
// -localadmin STATE.json is a simulated computer (localadmin.go): the
// Windows LAPS and legacy LAPS policy, the local accounts (each password
// only as its SHA-256) and what a logon check answers. Every change is
// appended to its "calls".
//
// Application control (0.269, windows.applocker.apply / .enforce):
// -applocker STATE.json is a simulated AppLocker policy store
// (applocker.go): the local and effective policy, an MDM grouping, domain
// GPOs, and what Set-AppLockerPolicy does. Every set is appended to its
// "calls". The policy XML comes with -script FILE (base64), the same courier
// as a script's content; -pwsh is not needed for it. The Application
// Identity service is -scm's AppIDSvc.
//
// Revocation (v0.36): -portal HOST:PORT fetches the approval signer's signed
// revocation statement from that portal's relay with the agent's own code
// (internal/agent.FetchRevocations, over http); -revocations FILE delivers
// one from a file instead. With neither, none is delivered, and the agent
// decides from the newest one held in -state.
//
// Disk cleanup (0.293, windows.disk.cleanup): -disk DIR holds one directory
// per category (temp, windows_update_cache, recycle_bin,
// delivery_optimization), as the Windows agent finds them under
// %SystemRoot% and the system drive; a category without its directory is
// missing on this computer. The free space reported is a fixed size less
// what DIR holds, so a cleanup shows its effect. The Windows Update service
// is the simulated service (-service, DIR/sim-service).
//
// It prints the Result as JSON. The state directory carries the journal, so
// running it twice with the same job is a replay, as on a real machine.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
	"github.com/agit8or1/rem0te/windows-installer/internal/devsig"
	"github.com/agit8or1/rem0te/windows-installer/internal/patch"
	"github.com/agit8or1/rem0te/windows-installer/internal/winget/stub"
)

// swProbe adapts the stub's detection data to the agent's interface.
type swProbe struct{ stub.Probe }

func (p swProbe) UninstallEntries() ([]action.UninstallEntry, error) {
	es, err := p.Entries()
	out := make([]action.UninstallEntry, 0, len(es))
	for _, e := range es {
		out = append(out, action.UninstallEntry{Key: e.Key, DisplayName: e.DisplayName, DisplayVersion: e.DisplayVersion})
	}
	return out, err
}

// signatures adapts the stub's Authenticode answers (0.255, §257): what the
// agent's publisher decision is given for a curated package's installer.
type signatures struct{ v stub.Signatures }

func (s signatures) Verify(path string) (action.Signature, error) {
	sig, err := s.v.Verify(path)
	return action.Signature{Status: sig.Status, Signer: sig.Signer}, err
}

// programs adapts the stub's uninstall registry (0.41, windows.software.remove).
type programs struct{ r stub.Registry }

func (p programs) Program(view, key string) (action.Program, bool, error) {
	sp, ok, err := p.r.Program(view, key)
	return action.Program{DisplayName: sp.DisplayName, DisplayVersion: sp.DisplayVersion, UninstallString: sp.UninstallString,
		QuietUninstallString: sp.QuietUninstallString, WindowsInstaller: sp.WindowsInstaller}, ok, err
}

func (p programs) Remove(c action.RemovalCommand, timeout time.Duration) (int, []byte, error) {
	return p.r.Remove(stub.Removal{Kind: c.Kind, ProductCode: c.ProductCode, Exe: c.Exe, Args: c.Args}, timeout)
}

func (p programs) FileHead(path string, max int) ([]byte, error) { return p.r.FileHead(path, max) }

func (p programs) Exposure(path string) string { return p.r.Exposure(path) }

// scmState is the simulated service manager and process table (0.45, -scm).
type scmState struct {
	Services  []simService `json:"services"`
	Processes []simProcess `json:"processes"`
	Calls     []string     `json:"calls"`
}
type simService struct {
	Name             string `json:"name"`
	DisplayName      string `json:"displayName"`
	State            string `json:"state"`
	StartType        string `json:"startType"`
	Driver           bool   `json:"driver,omitempty"`
	StopFails        bool   `json:"stopFails,omitempty"`
	StartFails       bool   `json:"startFails,omitempty"`
	IgnoresStartType bool   `json:"ignoresStartType,omitempty"`
}
type simProcess struct {
	PID      uint32 `json:"pid"`
	PPID     uint32 `json:"ppid"`
	Name     string `json:"name"`
	Created  string `json:"created,omitempty"`
	Denied   bool   `json:"denied,omitempty"`
	Survives bool   `json:"survives,omitempty"`
}

type simSCM struct{ st *scmState }

func (m simSCM) find(name string) *simService {
	for i := range m.st.Services {
		if strings.EqualFold(m.st.Services[i].Name, name) {
			return &m.st.Services[i]
		}
	}
	return nil
}
func (m simSCM) Service(name string) (action.ServiceInfo, bool, error) {
	v := m.find(name)
	if v == nil {
		return action.ServiceInfo{}, false, nil
	}
	return action.ServiceInfo{Name: v.Name, DisplayName: v.DisplayName, State: v.State, StartType: v.StartType, Driver: v.Driver}, true, nil
}
func (m simSCM) Start(name string, _ time.Duration) error {
	v := m.find(name)
	if v == nil {
		return errors.New("The specified service does not exist as an installed service.")
	}
	m.st.Calls = append(m.st.Calls, "start "+v.Name)
	if v.StartType == "disabled" {
		return errors.New("The service cannot be started, either because it is disabled or because it has no enabled devices associated with it.")
	}
	if v.StartFails {
		return errors.New("The service did not respond to the start or control request in a timely fashion.")
	}
	v.State = "running"
	return nil
}
func (m simSCM) Stop(name string, _ time.Duration) error {
	v := m.find(name)
	if v == nil {
		return errors.New("The specified service does not exist as an installed service.")
	}
	m.st.Calls = append(m.st.Calls, "stop "+v.Name)
	if v.StopFails {
		return errors.New("A stop control has been sent to a service that other running services are dependent on.")
	}
	v.State = "stopped"
	return nil
}
func (m simSCM) SetStartType(name, t string) error {
	v := m.find(name)
	if v == nil {
		return errors.New("The specified service does not exist as an installed service.")
	}
	m.st.Calls = append(m.st.Calls, "config "+v.Name+" "+t)
	if !v.IgnoresStartType {
		v.StartType = t
	}
	return nil
}
func (m simSCM) Processes() ([]action.ProcessInfo, error) {
	out := make([]action.ProcessInfo, 0, len(m.st.Processes))
	for _, p := range m.st.Processes {
		q := action.ProcessInfo{PID: p.PID, ParentPID: p.PPID, Name: p.Name}
		if t, err := time.Parse(time.RFC3339Nano, p.Created); err == nil && !p.Denied {
			q.Created = t
		}
		out = append(out, q)
	}
	return out, nil
}
func (m simSCM) Terminate(pid uint32, created time.Time, _ time.Duration) error {
	for i, p := range m.st.Processes {
		if p.PID != pid {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, p.Created)
		if err != nil || !action.SameCreation(t, created.UTC().Truncate(time.Millisecond)) {
			return action.ErrProcessChanged
		}
		m.st.Calls = append(m.st.Calls, fmt.Sprintf("terminate %d", pid))
		if p.Denied {
			return errors.New("Access is denied.")
		}
		if !p.Survives {
			m.st.Processes = append(m.st.Processes[:i], m.st.Processes[i+1:]...)
		}
		return nil
	}
	return action.ErrProcessGone
}

type sim struct {
	stateFile string
	state     string
	stopAfter int
	reads     int
	product   int
	rid, sec  string
	hbDat     string
	self      string
	started   bool
	// realSleep (0.250, -removal): wait for real, so a test can acknowledge
	// the starting report from a heartbeat while the action waits.
	realSleep bool
}

func (s *sim) ServiceState(string) (string, error) {
	if s.started && s.stopAfter > 0 {
		s.reads++
		if s.reads >= s.stopAfter {
			s.state = "stopped"
		}
	}
	return s.state, nil
}

func (s *sim) StartService(string) error {
	if s.state == "disabled" {
		return errors.New("The service cannot be started, either because it is disabled or because it has no enabled devices associated with it.")
	}
	s.started = true
	s.state = "running"
	return nil
}

type simMaint struct {
	s          *sim
	stateDir   string
	sessions   int
	stopFails  bool
	eventsDir  string
	rustdeskLD string
}

func (m *simMaint) StopService(string, time.Duration) error {
	if m.stopFails {
		return errors.New("A stop control has been sent to a service that other running services are dependent on.")
	}
	if m.s.state != "disabled" { // a disabled service is already stopped, and stays disabled
		m.s.state = "stopped"
	}
	return nil
}
func (m *simMaint) restartFile() string { return filepath.Join(m.stateDir, "sim-restart") }
func (m *simMaint) ScheduleRestart(seconds int, message string) error {
	if _, err := os.Stat(m.restartFile()); err == nil {
		return action.ErrRestartScheduled
	}
	return os.WriteFile(m.restartFile(), []byte(fmt.Sprintf("%d\n%s", seconds, message)), 0o600)
}
func (m *simMaint) CancelRestart() error {
	if err := os.Remove(m.restartFile()); err != nil {
		return action.ErrNoRestartScheduled
	}
	return nil
}
func (m *simMaint) RemoteSessions() (int, error) {
	if m.sessions < 0 {
		return 0, errors.New("Access is denied.")
	}
	return m.sessions, nil
}
func (m *simMaint) Events(log string, _ time.Duration, _ int) ([]byte, error) {
	if m.eventsDir == "" {
		return nil, errors.New("wevtutil exit 15007")
	}
	return os.ReadFile(filepath.Join(m.eventsDir, log+".txt"))
}
func (m *simMaint) RustdeskLogDirs() []string {
	if m.rustdeskLD == "" {
		return nil
	}
	return []string{m.rustdeskLD}
}

func (s *sim) ProductType() (int, error) { return s.product, nil }
func (s *sim) DeviceIdentity() (string, string, error) {
	if s.hbDat != "" {
		raw, err := os.ReadFile(s.hbDat)
		if err != nil {
			return "", "", err
		}
		id, err := action.IdentityFromState(raw)
		return s.rid, id, err
	}
	return s.rid, action.SecretSHA256(s.sec), nil
}
func (s *sim) SelfSHA256() (string, error) { return s.self, nil }
func (s *sim) Sleep(d time.Duration) {
	if s.realSleep {
		time.Sleep(d)
	}
}

func main() {
	// Re-executed as the stub winget (see -winget).
	if os.Getenv(stub.EnvVar) != "" {
		os.Exit(stub.Main(os.Args[1:]))
	}
	// 0.256 (§258): one poll of the Linux management worker (linuxworker_linux.go).
	if len(os.Args) > 1 && os.Args[1] == "linux-worker" {
		os.Exit(linuxWorkerMain(os.Args[2:]))
	}
	// 0.288 (agent.offline-metric-buffer): the agent's own metric-buffer
	// command (internal/metricbuf.Main), against -state, at -now (this
	// computer's clock; the real one when absent).
	if len(os.Args) > 1 && os.Args[1] == "metric-buffer" {
		os.Exit(metricBufferMain(os.Args[2:]))
	}
	state := flag.String("state", "", "agent state directory (journal and results)")
	keysPath := flag.String("keys", "", "approval/keys.json")
	pausePath := flag.String("pause", "", "control/pause.json (the signed pause), if published")
	escrowKeysPath := flag.String("escrow-keys", "", "laps/escrow-keys.json (0.311, §271), if published; one that does not parse is a list that refuses every rotation")
	job := flag.String("job", "", "job id")
	envPath := flag.String("envelope", "", "envelope JSON file, or - for an envelope and optional base64 content on stdin")
	rid := flag.String("rustdesk-id", "", "this machine's RustDesk ID")
	secret := flag.String("secret", "", "this machine's device secret")
	hbDat := flag.String("heartbeat-dat", "", "heartbeat.dat to read the identity from, as the Windows agent does (in place of -secret)")
	pt := flag.Int("product-type", 1, "1 workstation, 2 domain controller, 3 server")
	self := flag.String("self-sha", "", "sha256 of 'this' agent build")
	svc := flag.String("service", "stopped", "Spooler state before the action: stopped, running, disabled")
	stops := flag.Int("stops-after", 0, "the service stops again after N state reads (0 = stays up)")
	wuaPath := flag.String("wua", "", "simulated Windows Update state (patch.FakeWUA JSON)")
	regPath := flag.String("registry", "", "simulated registry (patch.FakeRegistry JSON)")
	sessions := flag.Int("sessions", 0, "open RustDesk sessions (-1: cannot tell)")
	stopFails := flag.Bool("stop-fails", false, "stopping a service fails (running dependents)")
	eventsDir := flag.String("events-dir", "", "directory with System.txt and Application.txt (wevtutil text)")
	rdLogs := flag.String("rustdesk-logs", "", "a RustDesk service log directory")
	scriptPath := flag.String("script", "", "script content, base64, as the heartbeat delivers it (windows.script.run)")
	pwsh := flag.String("pwsh", "", "PowerShell to run scripts with (pwsh on Linux)")
	scriptMinute := flag.Duration("script-minute", time.Minute, "how long one minute of a script timeout lasts (shortened by the e2e)")
	wingetState := flag.String("winget", "", "stub winget state (internal/winget/stub.State JSON); the sim runs itself as winget")
	wingetTimeout := flag.Duration("winget-timeout", 0, "replace every winget timeout (0: the agent's defaults)")
	scmPath := flag.String("scm", "", "simulated service manager and process table (0.45, windows.service.control / windows.process.stop)")
	scan := flag.Bool("scan", false, "print this computer's patch posture and exit")
	restart := flag.Bool("restart", false, "simulate a restart (clears pending restarts) and exit")
	fire := flag.Bool("fire-restart", false, "if a restart is scheduled in -state, it happens; then exit")
	offset := flag.Duration("clock-offset", 0, "added to the agent's clock")
	resultKey := flag.Bool("result-key", false, "print this computer's result-signing key (created in -state if absent) and exit")
	revPath := flag.String("revocations", "", "a revocation statement envelope, as delivered (v0.36)")
	portal := flag.String("portal", "", "fetch the revocation statement from this portal (host:port, http), as the Windows agent does (v0.36)")
	removalPath := flag.String("removal", "", "simulated rest of the computer the agent removal touches (0.250, windows.agent.remove)")
	ackWait := flag.Duration("ack-wait", 30*time.Second, "how long windows.agent.remove waits for the starting report to be acknowledged")
	ackPoll := flag.Duration("ack-poll", 200*time.Millisecond, "how often it looks")
	servicingPath := flag.String("servicing", "", "simulated servicing stack (0.252, windows.update.uninstall)")
	removablePath := flag.String("removable", "", "simulated Removable Storage Access registry (0.267, windows.storage.removable)")
	localAdminPath := flag.String("localadmin", "", "simulated local accounts and LAPS policy (0.268, windows.localadmin.rotate)")
	appLockerPath := flag.String("applocker", "", "simulated AppLocker policy store (0.269, windows.applocker.apply / .enforce)")
	diskDir := flag.String("disk", "", "simulated system caches, one directory per cleanup category (0.293, windows.disk.cleanup)")
	flag.Parse()

	fail := func(err error) {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	if *resultKey {
		k, err := devsig.Load(*state)
		if err != nil {
			fail(err)
		}
		out, _ := json.Marshal(map[string]string{"publicKey": devsig.PublicB64(k), "fingerprint": devsig.Fingerprint(k.Public().(ed25519.PublicKey))})
		fmt.Println(string(out))
		return
	}
	var wua *patch.FakeWUA
	reg := &patch.FakeRegistry{}
	if *wuaPath != "" {
		wua = &patch.FakeWUA{}
		if b, err := os.ReadFile(*wuaPath); err == nil {
			if err := json.Unmarshal(b, wua); err != nil {
				fail(err)
			}
		}
	}
	if *regPath != "" {
		b, err := os.ReadFile(*regPath)
		if err != nil {
			fail(err)
		}
		if err := json.Unmarshal(b, reg); err != nil {
			fail(err)
		}
	}
	saveWUA := func() {
		if wua != nil {
			wua.Calls = nil
			b, _ := json.Marshal(wua)
			_ = os.WriteFile(*wuaPath, b, 0o600)
		}
	}
	if *fire {
		if wua == nil || *state == "" {
			fail(errors.New("-fire-restart needs -state and -wua"))
		}
		f := filepath.Join(*state, "sim-restart")
		if _, err := os.Stat(f); err != nil {
			fmt.Println(`{"restarted":false}`)
			return
		}
		wua.Restart()
		reg.Keys = nil
		saveWUA()
		if *regPath != "" {
			b, _ := json.Marshal(reg)
			_ = os.WriteFile(*regPath, b, 0o600)
		}
		_ = os.Remove(f)
		fmt.Println(`{"restarted":true}`)
		return
	}
	if *scan || *restart {
		if wua == nil {
			fail(errors.New("-scan and -restart need -wua"))
		}
		if *restart {
			wua.Restart()
			reg.Keys = nil
			saveWUA()
			return
		}
		p := patch.Scan(wua, reg, time.Now())
		// v0.34: with -state and an identity, the scan is signed by the
		// computer's own key (kept in -state), as patch-scan signs it.
		if *state != "" && *rid != "" && (*secret != "" || *hbDat != "") {
			k, err := devsig.Load(*state)
			if err != nil {
				fail(err)
			}
			_, id, err := (&sim{rid: *rid, sec: *secret, hbDat: *hbDat}).DeviceIdentity()
			if err != nil {
				fail(err)
			}
			if err := patch.SignScan(&p, k, *rid, id); err != nil {
				fail(err)
			}
		}
		out, _ := json.Marshal(p)
		fmt.Println(string(out))
		return
	}
	kr, err := os.ReadFile(*keysPath)
	if err != nil {
		fail(err)
	}
	keys, err := action.ParseKeys(kr)
	if err != nil {
		fail(err)
	}
	env, content, err := readDelivery(*envPath, *scriptPath, os.Stdin)
	if err != nil {
		fail(err)
	}
	if err := os.MkdirAll(*state, 0o700); err != nil {
		fail(err)
	}
	// The simulated service remembers its state between runs, as Windows would.
	sf := filepath.Join(*state, "sim-service")
	cur := *svc
	if b, err := os.ReadFile(sf); err == nil && *svc == "stopped" {
		cur = string(b)
	}
	p := &sim{state: cur, stopAfter: *stops, product: *pt, rid: *rid, sec: *secret, hbDat: *hbDat, self: *self}
	clock := func() time.Time { return time.Now().Add(*offset) }
	o := action.Options{StateDir: *state, Keys: keys, Platform: p, Now: clock,
		Checks: []time.Duration{time.Millisecond, time.Millisecond}, WUAWait: time.Second,
		Maint: &simMaint{s: p, stateDir: *state, sessions: *sessions, stopFails: *stopFails, eventsDir: *eventsDir, rustdeskLD: *rdLogs}}
	if *pausePath != "" {
		raw, err := os.ReadFile(*pausePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if o.Pause, err = action.ParsePause(raw); err != nil {
			fmt.Fprintln(os.Stderr, "pause:", err)
			os.Exit(2)
		}
	}
	if wua != nil {
		o.WUA, o.Registry = wua, reg
	} else if *regPath != "" {
		// 0.54: windows.reboot.schedule's onlyIfRequired reads the pending-restart keys alone.
		o.Registry = reg
	}
	if content != "" {
		if o.ScriptContent, err = base64.StdEncoding.DecodeString(strings.TrimSpace(content)); err != nil {
			fail(err)
		}
	}
	if *pwsh != "" {
		o.Scripts = action.ExecHost{PowerShell: *pwsh}
		o.ScriptMinute = *scriptMinute
	}
	if *wingetState != "" {
		self, err := os.Executable()
		if err != nil {
			fail(err)
		}
		abs, err := filepath.Abs(*wingetState)
		if err != nil {
			fail(err)
		}
		o.Winget = stub.New(self, abs)
		o.Software = swProbe{stub.Probe{State: abs}}
		o.Programs = programs{stub.Registry{State: abs}}
		o.Signatures = signatures{stub.Signatures{State: abs}}
		o.SoftwareTimeout = *wingetTimeout
	}
	var scm *scmState
	if *scmPath != "" {
		scm = &scmState{}
		b, err := os.ReadFile(*scmPath)
		if err != nil {
			fail(err)
		}
		if err := json.Unmarshal(b, scm); err != nil {
			fail(err)
		}
		o.Services, o.Processes = simSCM{scm}, simSCM{scm}
	}
	if *removalPath != "" {
		rm, err := loadRemoval(*removalPath, *state, *rid, *secret)
		if err != nil {
			fail(err)
		}
		o.Remover, o.AckWait, o.AckPoll = rm, *ackWait, *ackPoll
		p.realSleep = true
	}
	var servicing *servicingState
	if *servicingPath != "" {
		if servicing, err = loadServicing(*servicingPath); err != nil {
			fail(err)
		}
		o.Servicing = simServicing{servicing}
	}
	var removable *removableState
	if *removablePath != "" {
		if removable, err = loadRemovable(*removablePath); err != nil {
			fail(err)
		}
		o.Storage = simRemovable{removable}
	}
	var localAdmin *localAdminState
	if *localAdminPath != "" {
		if localAdmin, err = loadLocalAdmin(*localAdminPath); err != nil {
			fail(err)
		}
		o.LocalAdmin = simLocalAdmin{localAdmin}
	}
	// 0.311 (§271): as agent.signedEscrowKeys: published and readable, the list;
	// published and unreadable, a list that refuses every rotation; absent, nil.
	if *escrowKeysPath != "" {
		o.EscrowKeys = action.UnreadableEscrowKeys()
		if raw, err := os.ReadFile(*escrowKeysPath); err == nil {
			if l, err := action.ParseEscrowKeys(raw); err == nil {
				o.EscrowKeys = l
			}
		}
	}
	var appLocker *appLockerState
	if *appLockerPath != "" {
		if appLocker, err = loadAppLocker(*appLockerPath); err != nil {
			fail(err)
		}
		o.AppLocker = simAppLocker{appLocker}
	}
	// 0.293 (§300): windows.disk.cleanup's categories as directories under -disk.
	if *diskDir != "" {
		abs, err := filepath.Abs(*diskDir)
		if err != nil {
			fail(err)
		}
		o.Disk = simDisk{root: abs}
	}
	// v0.36: the revocation statement, either fetched through the agent's own
	// code from the portal's relay or given as a file (a test's forgery).
	switch {
	case *revPath != "":
		if o.Revocations, err = os.ReadFile(*revPath); err != nil {
			fail(err)
		}
	case *portal != "":
		if o.Revocations, err = agent.FetchRevocations(agent.Options{PortalHost: *portal, Scheme: "http"}); err != nil {
			fmt.Fprintln(os.Stderr, "revocations:", err)
			o.Revocations = nil
		}
	}
	r, err := action.Run(*job, env, o)
	if err != nil {
		fail(err)
	}
	saveWUA()
	if scm != nil {
		b, _ := json.Marshal(scm)
		_ = os.WriteFile(*scmPath, b, 0o600)
	}
	if servicing != nil {
		saveServicing(*servicingPath, servicing)
	}
	if removable != nil {
		saveRemovable(*removablePath, removable)
	}
	if localAdmin != nil {
		saveLocalAdmin(*localAdminPath, localAdmin)
	}
	if appLocker != nil {
		saveAppLocker(*appLockerPath, appLocker)
	}
	_ = os.WriteFile(sf, []byte(p.state), 0o600)
	out, _ := json.Marshal(r)
	fmt.Println(string(out))
}
