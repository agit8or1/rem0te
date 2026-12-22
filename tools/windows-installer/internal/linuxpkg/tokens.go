package linuxpkg

import (
	"fmt"
	"regexp"
)

// The programme's token rules (2026-12-21, architecture decision 4). A
// value from a plan, a scan or a package manager's output reaches an argv
// only through these. Versions are held to a leading letter or digit as
// well, which is stricter than the contract's pattern: a version is never
// an argument of its own, but it cannot start with '-' either.
var (
	pkgNameRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$`)
	versionRE  = regexp.MustCompile(`^[A-Za-z0-9.+:~_-]{1,128}$`)
	versionLed = regexp.MustCompile(`^[A-Za-z0-9]`)
	archRE     = regexp.MustCompile(`^[A-Za-z0-9_]{1,32}$`)
	ctidRE     = regexp.MustCompile(`^[1-9][0-9]{2,8}$`)
	unitRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.@-]{0,199}\.(service|socket|timer|target)$`)
)

// TokenError is a value refused before any argv was built.
type TokenError struct {
	Kind  string
	Value string
}

func (e *TokenError) Error() string {
	v := e.Value
	if len(v) > 64 {
		v = v[:64] + "…"
	}
	return fmt.Sprintf("%s: %s %q is not a valid token", ErrInvalidToken, e.Kind, v)
}

// ValidPackageName reports whether s may be used as a package name.
func ValidPackageName(s string) bool { return pkgNameRE.MatchString(s) }

// ValidVersion reports whether s may be used as a version.
func ValidVersion(s string) bool { return versionRE.MatchString(s) && versionLed.MatchString(s) }

// ValidArch reports whether s may be used as an architecture.
func ValidArch(s string) bool { return archRE.MatchString(s) }

// ValidCTID reports whether s is a Proxmox container id (for batch 12).
func ValidCTID(s string) bool { return ctidRE.MatchString(s) }

// ValidUnit reports whether s may be named as a systemd unit.
func ValidUnit(s string) bool { return unitRE.MatchString(s) }

// PkgSpec is one package, optionally pinned to a version, both validated.
// Build it with NewPkgSpec; nothing else in the package constructs one.
type PkgSpec struct {
	name    string
	version string
	arch    string
}

// NewPkgSpec validates a package name, an optional version and an optional
// architecture.
func NewPkgSpec(name, version, arch string) (PkgSpec, error) {
	if !ValidPackageName(name) {
		return PkgSpec{}, &TokenError{"package name", name}
	}
	if version != "" && !ValidVersion(version) {
		return PkgSpec{}, &TokenError{"version", version}
	}
	if arch != "" && !ValidArch(arch) {
		return PkgSpec{}, &TokenError{"architecture", arch}
	}
	return PkgSpec{name: name, version: version, arch: arch}, nil
}

func (p PkgSpec) Name() string    { return p.name }
func (p PkgSpec) Version() string { return p.version }
func (p PkgSpec) Arch() string    { return p.arch }
