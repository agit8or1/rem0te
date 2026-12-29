//go:build linux

package main

// rem0te-action-sim linux-worker (0.256, §258): one poll of the Linux
// management worker, with the worker's own code (internal/linuxworker and
// internal/action), against a portal on this computer. Only what a test
// cannot have is replaced: the approval keys come from -keys (and the pause
// from -pause) instead of the signed update chain, "this build" is -self-sha,
// and the health the probe reads is -health (a LinuxHealth JSON) or, with
// -host-root, the worker's real probe (internal/linuxhost) over a fixture
// tree, which runs no program.
//
//	rem0te-action-sim linux-worker -conf FILE -secret-file FILE -state DIR -keys keys.json \
//	    -self-sha HEX [-arch amd64|arm64] [-rot-dir DIR] [-rustdesk-config FILE]
//	    [-pause FILE] [-health health.json | -host-root DIR] [-pkg-fixture DIR]
//
// It prints {endpointId, reported, acked, ran} as JSON; the state directory
// carries the journal and the endpoint pin, as on a real computer.
//
// 0.259 (§261): -pkg-fixture names a linuxpkg fixture scenario
// (internal/linuxpkg/testdata/...); linux.packages.* then run the worker's
// real package code against it through internal/linuxfixture, which runs
// no program. Without it the package actions have no machine to act on and
// fail (no fixture), so the simulator can never touch this host's packages.
// The output then also carries "pkgCommands": every argv the package code
// asked for, and whether it would have changed packages.
//
// 0.275 (§278–§280): -pve-fixture names an internal/pve fixture scenario (a
// Proxmox VE node and its containers, transcribed: SIMULATED); linux.pve.*
// then run the worker's real Proxmox code against it, which runs no
// program. Without it the node has no Proxmox tools at all (not_proxmox),
// so the simulator can never touch this host. The output then also carries
// "pveCommands": every argv the Proxmox code asked for on the node.
// -pve-fast shortens the maintenance steps' waits to nothing.
//
// 0.310: -platform macos drives the macOS management worker's mode
// (e2e-macos-worker.mjs).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxfixture"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxhost"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxpkg"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxworker"
)

type fixedHealth struct{ h action.LinuxHealth }

// simRustdesk is the stand-in RustDesk (0.309, §313): it runs nothing, and
// keeps only the SHA-256 of the password, so a test can compare it with what
// the server stored. "fail" in the file makes it refuse.
type simRustdesk struct{ path string }

func (s simRustdesk) RustdeskInstalled() bool { return true }
func (s simRustdesk) SetRustdeskPassword(pw []byte) error {
	if b, _ := os.ReadFile(s.path); strings.TrimSpace(string(b)) == "fail" {
		return fmt.Errorf("rustdesk --password exited 1")
	}
	sum := sha256.Sum256(pw)
	return os.WriteFile(s.path, []byte(hex.EncodeToString(sum[:])), 0o600)
}

func (f fixedHealth) Health() action.LinuxHealth { return f.h }

func linuxWorkerMain(args []string) int {
	fs := flag.NewFlagSet("linux-worker", flag.ContinueOnError)
	conf := fs.String("conf", "", "rem0te-agent.conf (API_BASE, MANAGEMENT_ID)")
	secretFile := fs.String("secret-file", "", "the device secret file")
	rotDir := fs.String("rot-dir", "", "the rotated-secret directory")
	state := fs.String("state", "", "the worker's state directory")
	rdConf := fs.String("rustdesk-config", "", "RustDesk config files, comma-separated (a computer with RustDesk)")
	keysPath := fs.String("keys", "", "approval/keys.json")
	pausePath := fs.String("pause", "", "control/pause.json, if published")
	self := fs.String("self-sha", "", "sha256 of 'this' worker build")
	arch := fs.String("arch", "amd64", "this build's architecture")
	healthPath := fs.String("health", "", "what the probe reads (action.LinuxHealth JSON)")
	hostRoot := fs.String("host-root", "", "read health with internal/linuxhost from this fixture tree (runs nothing)")
	pkgFixture := fs.String("pkg-fixture", "", "a linuxpkg fixture scenario directory the package actions run against (runs nothing)")
	pveFixture := fs.String("pve-fixture", "", "an internal/pve fixture scenario directory the Proxmox actions run against (runs nothing)")
	// 0.308 (§312): the worker's self-update, through the real signed chain
	// (agent.FetchTarget) from the portal's /public/updates, under -root,
	// into -install (the "installed" worker; -self-sha must be its digest).
	updRoot := fs.String("update-root", "", "1.root.json of the signed repository the portal serves (enables the self-update)")
	install := fs.String("install", "", "the installed worker file the self-update replaces")
	// 0.309 (§313): linux.rustdesk.rotate against a stand-in RustDesk that
	// runs nothing and writes the SHA-256 of the password it was given here.
	// 0.309.1 (§258 exception): linux.script.run with the worker's real
	// `/bin/sh -s` (linuxhost.Shell), as the Windows simulator runs pwsh.
	shell := fs.Bool("shell", false, "run linux.script.run with /bin/sh -s (the approved test script on stdin)")
	rdSim := fs.String("rustdesk-sim", "", "a file the stand-in RustDesk writes the SHA-256 of the password it was given to (runs nothing)")
	// 0.315.1 (ra.linux-reinstall): linux.rustdesk.reinstall with the worker's
	// real signed-release read (needs -update-root) and download, from a
	// loopback stand-in for RustDesk's release downloads, and a stand-in
	// install that runs nothing and writes the package's SHA-256 and version.
	rdBase := fs.String("rustdesk-base", "", "a loopback URL standing in for RustDesk's release downloads (http://127.0.0.1:PORT/)")
	rdInstall := fs.String("rustdesk-install-sim", "", "a file the stand-in install writes the package's SHA-256 and version to (runs nothing)")
	// 0.310: the macOS worker's mode of the same loop (Platform macos): the
	// macOS agent's files given as -conf/-secret-file/-rot-dir, a RustDesk ID
	// from -rustdesk-config, no Linux backends, and its own signed targets.
	platform := fs.String("platform", "", "macos: drive the macOS management worker's mode")
	if err := fs.Parse(args); err != nil || *conf == "" || *secretFile == "" || *state == "" || *keysPath == "" || *self == "" {
		fmt.Fprintln(os.Stderr, "usage: rem0te-action-sim linux-worker -conf FILE -secret-file FILE -state DIR -keys keys.json -self-sha HEX [...]")
		return 2
	}
	rawKeys, err := os.ReadFile(*keysPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	keys, err := action.ParseKeys(rawKeys)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	var pause *action.Pause
	if *pausePath != "" {
		raw, err := os.ReadFile(*pausePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		if pause, err = action.ParsePause(raw); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	var probe action.LinuxProbe
	switch {
	case *healthPath != "":
		raw, err := os.ReadFile(*healthPath)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		var h action.LinuxHealth
		if err := json.Unmarshal(raw, &h); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		probe = fixedHealth{h}
	case *hostRoot != "":
		probe = linuxhost.Host{Root: *hostRoot}
	}
	var rds []string
	if *rdConf != "" {
		rds = strings.Split(*rdConf, ",")
	}
	o := linuxworker.Options{
		Conf: *conf, SecretFile: *secretFile, RotDir: *rotDir, StateDir: *state, RustdeskConfigs: rds,
		Arch: *arch, Version: "sim", Probe: probe, Now: simNow, Ops: simLinuxOps(), Platform: *platform,
		SelfSHA256: func() (string, error) { return *self, nil },
		Logf:       func(f string, a ...any) { fmt.Fprintf(os.Stderr, "linux-worker: "+f+"\n", a...) },
		Trust:      func(string) ([]action.Key, *action.Pause, error) { return keys, pause, nil },
		Revocations: func(apiBase string) []byte {
			host, scheme, err := linuxworker.PortalHost(apiBase)
			if err != nil {
				return nil
			}
			b, err := agent.FetchRevocations(agent.Options{PortalHost: host, Scheme: scheme})
			if err != nil {
				return nil
			}
			return b
		},
	}
	if *shell {
		o.Shell = linuxhost.Shell{TempRoot: *state}
	}
	if *rdSim != "" {
		o.Rustdesk = simRustdesk{path: *rdSim}
	}
	if *rdBase != "" {
		if !strings.HasPrefix(*rdBase, "http://127.0.0.1:") || !strings.HasSuffix(*rdBase, "/") {
			fmt.Fprintln(os.Stderr, "-rustdesk-base must be a loopback http://127.0.0.1:PORT/ URL")
			return 2
		}
		o.RustdeskDownloadBase = *rdBase
	}
	if *rdInstall != "" {
		o.RustdeskInstall = func(path, version string) (string, error) {
			b, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			if s, _ := os.ReadFile(*rdInstall); strings.TrimSpace(string(s)) == "fail" {
				return "", fmt.Errorf("package_manager_failed: apt-get exited 100")
			}
			sum := sha256.Sum256(b)
			return version, os.WriteFile(*rdInstall, []byte(hex.EncodeToString(sum[:])+" "+version), 0o600)
		}
	}
	// 0.315.1: the signed chain alone (no -install) reads posix/rustdesk.txt for a reinstall.
	if *updRoot != "" && *install == "" {
		root, err := os.ReadFile(*updRoot)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		o.Update = &linuxworker.Updater{Fetch: func(apiBase, target, dst string) (string, *action.Pause, error) {
			host, scheme, err := linuxworker.PortalHost(apiBase)
			if err != nil {
				return "", nil, err
			}
			return agent.FetchTarget(agent.Options{PortalHost: host, Scheme: scheme, Root: root, Paths: agent.Paths{StateDir: *state}}, simTrustDir{}, target, dst)
		}}
	}
	if *updRoot != "" && *install != "" {
		root, err := os.ReadFile(*updRoot)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		o.Update = &linuxworker.Updater{Exe: *install, Fetch: func(apiBase, target, dst string) (string, *action.Pause, error) {
			host, scheme, err := linuxworker.PortalHost(apiBase)
			if err != nil {
				return "", nil, err
			}
			return agent.FetchTarget(agent.Options{PortalHost: host, Scheme: scheme, Root: root, Paths: agent.Paths{StateDir: *state}}, simTrustDir{}, target, dst)
		}}
	}
	var fxRun *linuxfixture.Runner
	if *pkgFixture != "" {
		fsys, frun, err := linuxfixture.Load(*pkgFixture)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		o.PkgSys, o.PkgRun, fxRun = fsys, frun, frun
	} else {
		// Never this host's package manager.
		empty := &linuxfixture.Runner{}
		o.PkgSys, o.PkgRun = linuxfixture.Empty(), empty
	}
	var pveRun *linuxfixture.Runner
	if *pveFixture != "" {
		psys, prun, err := linuxfixture.Load(*pveFixture)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		o.PveSys, o.PveRun, o.CTSys, pveRun = psys, prun, prun.Container, prun
		o.PvePoll, o.PveEvacWait, o.PveCephWait = time.Millisecond, 50*time.Millisecond, 50*time.Millisecond
	} else {
		// Never this host's Proxmox tools (it has none) or its processes.
		empty := &linuxfixture.Runner{}
		o.PveSys, o.PveRun, o.CTSys = linuxfixture.Empty(), empty, func(string) linuxpkg.System { return nil }
	}
	o.LockWait, o.LockPoll, o.Sleep = 3*time.Second, time.Second, time.Sleep
	s, err := linuxworker.PollOnce(o)
	out := map[string]any{"endpointId": s.EndpointID, "reported": s.Reported, "acked": s.Acked, "ran": s.Ran, "rebootCheck": s.RebootCheck,
		"restart": s.Restart, "update": s.Update, "updateReport": o.UpdateReport()}
	if fxRun != nil {
		cmds := []map[string]any{}
		for _, c := range fxRun.Ran {
			cmds = append(cmds, map[string]any{"argv": c.Argv(), "changesPackages": c.Install})
		}
		out["pkgCommands"] = cmds
	}
	if pveRun != nil {
		cmds := []string{}
		for _, c := range pveRun.Ran {
			cmds = append(cmds, strings.Join(c.Argv(), " "))
		}
		out["pveCommands"] = cmds
	}
	if s.Ran == nil {
		out["ran"] = []action.Result{}
	}
	if err != nil {
		out["error"] = err.Error()
	}
	b, _ := json.Marshal(out)
	fmt.Println(string(b))
	if err != nil {
		return 1
	}
	return 0
}

// simTrustDir is what agent.FetchTarget needs from a platform here: a
// private directory. It installs and runs nothing.
type simTrustDir struct{}

func (simTrustDir) RustdeskVersion() string { return "" }
func (simTrustDir) SecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}
func (simTrustDir) InstallAgent(string, string) error        { return errSimNo }
func (simTrustDir) RunAgent(string, []string) (int, error)   { return 0, errSimNo }
func (simTrustDir) RunInstaller(string, string) (int, error) { return 0, errSimNo }
func (simTrustDir) SelfPath() (string, error)                { return os.Executable() }
func (simTrustDir) PriorRelay() (string, string)             { return "", "" }

var errSimNo = fmt.Errorf("the simulator installs and runs nothing through the update chain")
