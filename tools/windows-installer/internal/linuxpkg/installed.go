package linuxpkg

import (
	"context"
	"errors"
	"strings"
)

// The package database, read (0.259): what is installed, for the version
// checks before and after a transaction. Success of an install is decided
// here, from the database, never from the package manager's exit code.

// InstalledDB is one reading of the package database.
type InstalledDB struct {
	pm    PMKind
	exact map[string]string // name|arch -> version
	any   map[string]string // name -> version (a single architecture installed)
	multi map[string]bool   // name installed for more than one architecture
}

func (d *InstalledDB) put(name, arch, ver string) {
	d.exact[name+"|"+arch] = ver
	if old, ok := d.any[name]; ok && old != ver {
		d.multi[name] = true
	}
	d.any[name] = ver
}

// Version is the installed version of name for arch, or nil when it is not
// installed (or, with no arch, installed for more than one architecture in
// different versions: then the answer is not one version).
func (d *InstalledDB) Version(name, arch string) *string {
	if d == nil {
		return nil
	}
	if arch != "" {
		if v, ok := d.exact[name+"|"+arch]; ok {
			return &v
		}
		// An Architecture: all package (APT) is recorded as "all".
		if v, ok := d.exact[name+"|all"]; ok {
			return &v
		}
		if v, ok := d.exact[name+"|noarch"]; ok {
			return &v
		}
	}
	if d.multi[name] {
		return nil
	}
	if v, ok := d.any[name]; ok {
		return &v
	}
	return nil
}

// SameVersion compares two versions by the package manager's own rules:
// dpkg's algorithm for APT, epoch:version-release for the rpm family (a
// missing epoch is 0), and apk's for APK.
func SameVersion(pm PMKind, a, b string) bool {
	switch pm {
	case PMApt:
		return CompareDpkg(a, b) == 0
	case PMDnf4, PMDnf5, PMYum, PMZypper:
		return ParseEVR(a).String() == ParseEVR(b).String()
	case PMApk:
		return CompareAPK(a, b) == 0
	}
	return a == b
}

// ReadInstalled reads the package database. It only reads: dpkg-query,
// rpm -qa or apk info, each a fixed argv.
func ReadInstalled(ctx context.Context, e Env) (*InstalledDB, error) {
	d := &InstalledDB{pm: e.Det.PM, exact: map[string]string{}, any: map[string]string{}, multi: map[string]bool{}}
	switch e.Det.PM {
	case PMApt:
		a := &aptAdapter{e}
		got, err := a.installed(ctx)
		if err != nil {
			return nil, err
		}
		for n, i := range got {
			d.put(n, i.Arch, i.Version)
		}
	case PMDnf4, PMDnf5, PMZypper:
		got, err := rpmInstalled(ctx, e)
		if err != nil {
			return nil, err
		}
		for _, p := range got {
			d.put(p.Name, p.Arch, p.EVR.String())
		}
	case PMApk:
		res, err := e.run(ctx, ToolApk, "--no-network", "info", "-v")
		if err != nil {
			return nil, err
		}
		if res.Err != nil || res.Exit != 0 {
			return nil, errFromResult("apk info -v", res)
		}
		for _, l := range lines(res.Stdout) {
			if n, v, ok := splitAPKPkgver(strings.TrimSpace(l)); ok {
				d.put(n, "", v)
			}
		}
	default:
		return nil, errors.New(ErrNoPackageManager)
	}
	return d, nil
}
