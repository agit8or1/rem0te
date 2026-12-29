//go:build linux

// rem0te-linux-worker is the Linux management worker (0.256, §258,
// linux.management-worker): the one process on a Linux computer that may
// execute an approved plan. It is opt-in at install time (install.sh
// --worker), published as signed TUF targets linux/amd64/rem0te-linux-worker
// and linux/arm64/rem0te-linux-worker, and runs as rem0te-linux-worker.service.
//
//	rem0te-linux-worker run       poll for approved plans, every minute (systemd)
//	rem0te-linux-worker once      one poll, then exit
//	rem0te-linux-worker version   this build's version and SHA-256
//	rem0te-linux-worker actions   the catalog actions this build implements
//
// What it trusts comes from the signed update chain only: approval keys
// (approval/keys.json) and the signed pause, through the root of trust the
// release signer builds into it (-ldflags -X main.trustRootB64). A build
// without one (CI, development) runs nothing. Every plan goes through
// internal/action, the verifier the Windows agent runs: signature, catalog,
// target (this computer's endpoint id, enrolment identity and management ID
// or RustDesk ID), window, artifact (this build), approvals, pause,
// revocations, then the journal.
//
// In 0.256 its catalog was linux.health.check@1 alone: it reads this
// computer's health and changes nothing (internal/linuxhost). 0.259 (§261)
// adds linux.packages.scan@1 (scan, preview and verify), refresh@1,
// download@1 and install@1, through the package library
// (internal/linuxpkg): an install runs only an approved rem0te-linux-txn/1
// manifest, after a preflight and a re-simulation that must match it, and
// succeeds only when the package database shows every approved version. It
// runs no shell and takes no command, path, URL or argument from the
// portal: package names and versions are validated tokens in a fixed argv.
package main

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"math/big"
	"os"
	"runtime"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxhost"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxworker"
	"github.com/agit8or1/rem0te/windows-installer/internal/trust"
)

// Set by rem0te-signed-publish: -X main.version=x.y.z -X main.trustRootB64=<base64 of 1.root.json>.
var (
	version      = "dev"
	trustRootB64 = ""
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	log.SetFlags(0)
	log.SetPrefix("rem0te-linux-worker: ")
	switch os.Args[1] {
	case "version":
		sha, _ := selfSHA256()
		fmt.Printf("%s %s %s\n", version, runtime.GOARCH, sha)
	case "actions":
		for _, a := range action.SupportedLinux() {
			fmt.Println(a)
		}
	case "once":
		restart, err := poll()
		if err != nil {
			log.Print(err)
			os.Exit(1)
		}
		if restart {
			os.Exit(exitRestart)
		}
	case "run":
		if os.Geteuid() != 0 {
			log.Fatal("run as root (rem0te-linux-worker.service)")
		}
		for {
			restart, err := poll()
			if err != nil {
				log.Print(err)
			}
			if restart {
				// 0.308 (§312): the installed build changed; systemd
				// (Restart=on-failure) starts it.
				os.Exit(exitRestart)
			}
			// About a minute, spread so a fleet does not poll in step.
			time.Sleep(pollDelay(rand.Reader))
		}
	default:
		usage()
	}
}

func pollDelay(source io.Reader) time.Duration {
	jitter, err := rand.Int(source, big.NewInt(20_000))
	if err != nil {
		// A failed read must not cause a tight retry loop.
		return time.Minute
	}
	return 50*time.Second + time.Duration(jitter.Int64())*time.Millisecond
}

// exitRestart: EX_TEMPFAIL, so Restart=on-failure starts the installed build.
const exitRestart = 75

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rem0te-linux-worker run|once|version|actions")
	os.Exit(2)
}

func selfSHA256() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	return linuxworker.FileSHA256(exe)
}

func root() []byte {
	b, err := base64.StdEncoding.DecodeString(trustRootB64)
	if err != nil || !trust.HasRoot(b) {
		return nil
	}
	return b
}

func poll() (bool, error) {
	r := root()
	if r == nil {
		return false, fmt.Errorf("this build carries no update-signing root; it cannot verify approval keys and runs nothing")
	}
	o := linuxworker.Options{
		Conf: linuxworker.ConfPath, SecretFile: linuxworker.SecretPath, RotDir: linuxworker.RotDir, StateDir: linuxworker.StateDir,
		RustdeskConfigs: linuxworker.RustdeskConfigs, Arch: runtime.GOARCH, Version: version,
		Probe: linuxhost.Host{}, Ops: linuxhost.NewOps(), Rustdesk: linuxhost.NewOps(), Shell: linuxhost.Shell{}, SelfSHA256: selfSHA256, Now: time.Now, Logf: log.Printf,
		// 0.315.1 (ra.linux-reinstall): linux.rustdesk.reinstall's install of the verified package.
		RustdeskInstall: linuxhost.NewOps().InstallRustdeskDeb,
		Trust: func(apiBase string) ([]action.Key, *action.Pause, error) {
			host, scheme, err := linuxworker.PortalHost(apiBase)
			if err != nil {
				return nil, nil, err
			}
			return agent.ActionTrust(agent.Options{PortalHost: host, Scheme: scheme, Root: r, Paths: agent.Paths{StateDir: linuxworker.StateDir}}, trustPlatform{})
		},
		// 0.308 (§312): the signed self-update, from the same chain and root.
		Update: &linuxworker.Updater{
			Exe: linuxworker.InstalledPath,
			Fetch: func(apiBase, target, dst string) (string, *action.Pause, error) {
				host, scheme, err := linuxworker.PortalHost(apiBase)
				if err != nil {
					return "", nil, err
				}
				return agent.FetchTarget(agent.Options{PortalHost: host, Scheme: scheme, Root: r, Paths: agent.Paths{StateDir: linuxworker.StateDir}}, trustPlatform{}, target, dst)
			},
		},
		Revocations: func(apiBase string) []byte {
			host, scheme, err := linuxworker.PortalHost(apiBase)
			if err != nil {
				return nil
			}
			b, err := agent.FetchRevocations(agent.Options{PortalHost: host, Scheme: scheme})
			if err != nil {
				log.Printf("revocation statement unavailable: %v", err)
				return nil
			}
			return b
		},
	}
	s, err := linuxworker.PollOnce(o)
	if err != nil {
		return s.Restart, err
	}
	if len(s.Ran) > 0 || s.Reported > 0 {
		log.Printf("computer %s: %d result(s) reported, %d acknowledged, %d plan(s) handled", s.EndpointID, s.Reported, s.Acked, len(s.Ran))
	}
	return s.Restart, nil
}

// trustPlatform is what the signed-chain client needs here: a private
// directory. The worker never installs or runs anything through it.
type trustPlatform struct{}

func (trustPlatform) RustdeskVersion() string { return "" }
func (trustPlatform) SecureDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}
func (trustPlatform) InstallAgent(string, string) error { return errNo }
func (trustPlatform) RunAgent(string, []string) (int, error) {
	return 0, errNo
}
func (trustPlatform) RunInstaller(string, string) (int, error) { return 0, errNo }
func (trustPlatform) SelfPath() (string, error)                { return os.Executable() }
func (trustPlatform) PriorRelay() (string, string)             { return "", "" }

var errNo = fmt.Errorf("the Linux worker does not install or run anything through the update chain")
