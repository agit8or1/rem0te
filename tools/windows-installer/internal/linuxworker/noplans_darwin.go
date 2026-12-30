//go:build darwin

package linuxworker

// On macOS (0.310) the worker has no Linux backends: worker.go passes none
// when Options.Platform is macos, and checkPlatform refuses any other
// platform in a darwin build, so these are never reached. They exist so the
// shared loop compiles without the Linux package, Proxmox and reboot code.

import "github.com/agit8or1/rem0te/windows-installer/internal/action"

func NewPackages(*Options, Identity, string) action.LinuxPackages { return nil }

func NewPve(*Options, Identity, string) action.PveOps { return nil }

func (o *Options) rebootCheck(Identity, string) string { return "" }

// No RustDesk reinstall on macOS (0.315.1): the macOS worker acts on nothing
// of RustDesk's.
func (o *Options) rustdeskPackages(string) action.LinuxRustdeskPackages { return nil }
