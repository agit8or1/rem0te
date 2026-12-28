//go:build darwin

// rem0te-macos-worker is the macOS management worker (0.310, the owner's
// decision of 2026-12-28; macos.management-worker): the signed Go program
// on a Mac, beside the read-only sh agent (§32), which stays read-only. It
// is opt-in at install time (the macOS installer's --worker), published as
// signed TUF targets macos/amd64/rem0te-macos-worker and
// macos/arm64/rem0te-macos-worker, installed at /Library/Rem0te and run by
// the com.rem0te.worker LaunchDaemon (root, KeepAlive).
//
//	rem0te-macos-worker run       poll every minute (launchd)
//	rem0te-macos-worker once      one poll, then exit
//	rem0te-macos-worker version   this build's version and SHA-256
//
// It is the Linux worker's loop (internal/linuxworker, Platform macos):
// the same poll, the same identity rules (the macOS agent's device secret,
// root's 0600 file, and its carried enrolment identity), the same verifier
// for any envelope (internal/action, which refuses every plan for it: the
// macOS catalog is empty). What it trusts comes from the signed update
// chain only, through the root of trust the release signer builds into it
// (-ldflags -X main.trustRootB64); a build without one runs nothing. It runs
// no shell and no program.
package main

import (
	"encoding/base64"
	"fmt"
	"log"
	"os"
	"runtime"
	"time"

	"github.com/agit8or1/rem0te/windows-installer/internal/action"
	"github.com/agit8or1/rem0te/windows-installer/internal/agent"
	"github.com/agit8or1/rem0te/windows-installer/internal/linuxworker"
	"github.com/agit8or1/rem0te/windows-installer/internal/trust"
)

// Set by rem0te-signed-publish: -X main.version=x.y.z -X main.trustRootB64=<base64 of 1.root.json>.
var (
	version      = "dev"
	trustRootB64 = ""
)

// exitRestart: the installed build changed; launchd (KeepAlive) starts it.
const exitRestart = 75

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	log.SetFlags(0)
	log.SetPrefix("rem0te-macos-worker: ")
	switch os.Args[1] {
	case "version":
		sha, _ := selfSHA256()
		fmt.Printf("%s %s %s\n", version, runtime.GOARCH, sha)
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
			log.Fatal("run as root (the com.rem0te.worker LaunchDaemon)")
		}
		for {
			restart, err := poll()
			if err != nil {
				log.Print(err)
			}
			if restart {
				os.Exit(exitRestart)
			}
			time.Sleep(linuxworker.PollDelay(nil))
		}
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: rem0te-macos-worker run|once|version")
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

func chain(r []byte, apiBase string) (agent.Options, error) {
	host, scheme, err := linuxworker.PortalHost(apiBase)
	if err != nil {
		return agent.Options{}, err
	}
	return agent.Options{PortalHost: host, Scheme: scheme, Root: r, Paths: agent.Paths{StateDir: linuxworker.MacStateDir}}, nil
}

func poll() (bool, error) {
	r := root()
	if r == nil {
		return false, fmt.Errorf("this build carries no update-signing root; it cannot verify anything and runs nothing")
	}
	o := linuxworker.Options{
		Platform: linuxworker.PlatformMacOS,
		Conf:     linuxworker.MacConfPath, SecretFile: linuxworker.MacSecretPath, RotDir: linuxworker.MacRotDir, StateDir: linuxworker.MacStateDir,
		RustdeskConfigs: linuxworker.MacRustdeskConfigs("/var/root", "/dev/console", "/Users"),
		Arch:            runtime.GOARCH, Version: version, SelfSHA256: selfSHA256, Now: time.Now, Logf: log.Printf,
		Trust: func(apiBase string) ([]action.Key, *action.Pause, error) {
			c, err := chain(r, apiBase)
			if err != nil {
				return nil, nil, err
			}
			return agent.ActionTrust(c, trustPlatform{})
		},
		// The signed self-update (§312 on macOS, 0.310), from the same chain and root.
		Update: &linuxworker.Updater{
			Exe: linuxworker.MacInstalledPath,
			Fetch: func(apiBase, target, dst string) (string, *action.Pause, error) {
				c, err := chain(r, apiBase)
				if err != nil {
					return "", nil, err
				}
				return agent.FetchTarget(c, trustPlatform{}, target, dst)
			},
		},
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
	s, err := linuxworker.PollOnce(o)
	if err != nil {
		return s.Restart, err
	}
	if s.Update != "" {
		log.Printf("computer %s: self-update %s", s.EndpointID, s.Update)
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
func (trustPlatform) InstallAgent(string, string) error        { return errNo }
func (trustPlatform) RunAgent(string, []string) (int, error)   { return 0, errNo }
func (trustPlatform) RunInstaller(string, string) (int, error) { return 0, errNo }
func (trustPlatform) SelfPath() (string, error)                { return os.Executable() }
func (trustPlatform) PriorRelay() (string, string)             { return "", "" }

var errNo = fmt.Errorf("the macOS worker does not install or run anything through the update chain")
