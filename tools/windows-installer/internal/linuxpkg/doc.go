// Package linuxpkg detects a Linux system and drives its package manager
// (APT/dpkg, DNF 4, DNF 5, Zypper, APK) through one interface, for the Linux
// management worker (0.257, §259, docs/linux-packages.md).
//
// It is a library. Nothing in it installs anything on its own: the install
// and download-only functions build an argv and return it, and the worker
// (batch 11) decides whether to run it, after re-simulating and comparing the
// rem0te-linux-txn/1 manifest a person approved.
//
// The rules it keeps, which §259 checks:
//
//   - No shell. Every command is a fixed argv: an executable from the
//     compiled-in absolute-path allowlist (tools.go) and arguments that are
//     literals or validated tokens (tokens.go). Nothing here names sh, bash,
//     a -c flag or a PATH lookup.
//   - The environment is forced (LC_ALL=C, DEBIAN_FRONTEND=noninteractive,
//     and NEEDRESTART_SUSPEND=1 for an install), never inherited, except the
//     proxy variables.
//   - Unknown is nil, never false or clean. Missing security metadata, an
//     unreadable reboot state or an absent tool is a nil pointer, and the
//     scan says why in its errors.
//   - A simulation that would remove a package is refused, and so is any
//     operation other than an upgrade or a new dependency.
//   - Locks are probed without taking them: /proc/locks and pid files are
//     read, nothing is deleted or killed.
package linuxpkg
