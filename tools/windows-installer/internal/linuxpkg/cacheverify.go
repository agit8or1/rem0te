package linuxpkg

import (
	"fmt"
	"sort"
	"strings"
)

// Download-only staging checked file by file (0.300,
// pm.linux-download-cache-verify).
//
// Until 0.300 a download succeeded on the package manager's exit code alone;
// the later install re-simulated and the package manager checked each
// package's signature then. Now, after a download that exited 0, the
// package manager's own cache is read for every approved operation's file:
// present, a regular file (not a link), and not empty. That is what this
// checks and all it checks: the signature is still the package manager's to
// verify at install time, and a size is not compared (the approved
// manifest carries none per package).
//
// Where each package manager keeps a downloaded package, by default:
//
//	apt     /var/cache/apt/archives/<name>_<version, ':' as %3a>_<arch>.deb
//	dnf 4   /var/cache/dnf/<repo>-<hash>/packages/<name>-<version>-<release>.<arch>.rpm
//	dnf 5   /var/cache/libdnf5/<repo>-<hash>/packages/…rpm
//	yum     /var/cache/yum/<arch>/<releasever>/<repo>/packages/…rpm
//	zypper  /var/cache/zypp/packages/<repo>/<arch>/…rpm
//
// The rpm caches are searched to a bounded depth rather than by repository,
// because the approved manifest does not say which repository each
// package comes from. From 0.306 a cache moved by configuration (apt's
// Dir::Cache, DNF's cachedir, zypp.conf's packagesdir) is read where it was
// moved (cachedirs.go); a file not found is reported missing, never assumed
// present.

// cacheWalkDepth and cacheWalkMax bound the search.
const (
	cacheWalkDepth = 5
	cacheWalkMax   = 50000
)

// CachedFileName is the file a package manager writes for one operation, or
// "" when this package manager stages nothing (apk) or the version cannot
// be one.
func CachedFileName(pm PMKind, op TxnOp) string {
	if !ValidPackageName(op.Name) || !ValidVersion(op.To) || (op.Arch != "" && !ValidArch(op.Arch)) {
		return ""
	}
	switch pm {
	case PMApt:
		if op.Arch == "" {
			return ""
		}
		return op.Name + "_" + strings.ReplaceAll(op.To, ":", "%3a") + "_" + op.Arch + ".deb"
	case PMDnf4, PMDnf5, PMYum, PMZypper:
		v := op.To
		if i := strings.IndexByte(v, ':'); i >= 0 {
			v = v[i+1:]
		}
		if op.Arch == "" {
			return ""
		}
		return op.Name + "-" + v + "." + op.Arch + ".rpm"
	}
	return ""
}

func cacheRoots(pm PMKind) []string {
	switch pm {
	case PMApt:
		return []string{"/var/cache/apt/archives"}
	case PMDnf4:
		return []string{"/var/cache/dnf"}
	case PMDnf5:
		return []string{"/var/cache/libdnf5"}
	case PMYum:
		return []string{"/var/cache/yum"}
	case PMZypper:
		return []string{"/var/cache/zypp/packages"}
	}
	return nil
}

// cacheIndex is the set of package file names under the roots that are
// regular, non-empty files, not links. ok is false when no root could be
// read at all.
func cacheIndex(s System, roots []string) (found map[string]bool, ok bool) {
	found = map[string]bool{}
	seen := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		if depth > cacheWalkDepth || seen >= cacheWalkMax {
			return
		}
		names, err := s.ReadDir(dir)
		if err != nil {
			return
		}
		for _, n := range names {
			if seen++; seen > cacheWalkMax {
				return
			}
			p := dir + "/" + n
			fi, err := s.Lstat(p)
			if err != nil || fi.Symlink {
				continue
			}
			if fi.Dir {
				walk(p, depth+1)
				continue
			}
			if fi.Regular && fi.Size > 0 && (strings.HasSuffix(n, ".deb") || strings.HasSuffix(n, ".rpm")) {
				found[n] = true
			}
		}
	}
	for _, r := range roots {
		if fi, err := s.Lstat(r); err == nil && fi.Dir && !fi.Symlink {
			ok = true
			walk(r, 1)
		}
	}
	return found, ok
}

// VerifyCache reads the package cache for every operation. checks has one
// entry per operation (Installed is always nil: nothing was installed);
// verified is nil when the cache could not be read at all.
func VerifyCache(s System, pm PMKind, ops []TxnOp) (checks []PkgCheck, verified *bool, missing []string) {
	found, ok := cacheIndex(s, configuredCacheRoots(s, pm))
	all := true
	for _, o := range ops {
		pc := PkgCheck{Name: o.Name, Arch: o.Arch, Want: o.To}
		if ok {
			f := CachedFileName(pm, o)
			present := f != "" && found[f]
			pc.OK = ptr(present)
			if !present {
				all = false
				missing = append(missing, o.Name)
			}
		}
		checks = append(checks, pc)
	}
	sort.Strings(missing)
	if !ok {
		return checks, nil, nil
	}
	return checks, ptr(all), missing
}

func cacheWords(missing []string, n int) string {
	if len(missing) == 0 {
		return fmt.Sprintf("all %d package file(s) are in the package manager's cache", n)
	}
	return fmt.Sprintf("%d of %d package file(s) are not in the package manager's cache (%s)", len(missing), n, strings.Join(capStrings(missing, 10), ", "))
}
