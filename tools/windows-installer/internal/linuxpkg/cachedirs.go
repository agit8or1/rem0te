package linuxpkg

import (
	"path"
	"strings"
)

// The package cache where the administrator moved it (0.306,
// pm.linux-download-cache-custom-dir).
//
// 0.300 looked only in each package manager's default directory, so a cache
// moved by configuration made a good download read as missing
// (verification_failed). The configured directory is now read from the same
// files the package manager reads, with the same precedence, and replaces
// the default; nothing is run to ask for it:
//
//	apt     Dir, Dir::Cache, Dir::Cache::archives in /etc/apt/apt.conf.d/*
//	        (the names apt reads: no extension, or .conf) then
//	        /etc/apt/apt.conf; a relative value is under its parent, as
//	        apt's FindDir resolves it
//	dnf 4   [main] cachedir in /etc/dnf/dnf.conf
//	dnf 5   [main] system_cachedir (the worker runs as root), else cachedir,
//	        in the libdnf5 drop-ins and /etc/dnf/dnf.conf, later wins
//	yum     [main] cachedir in /etc/yum.conf
//	zypper  [main] packagesdir, else cachedir + /packages, in
//	        /etc/zypp/zypp.conf
//
// A value carrying a variable ($basearch, $releasever) is searched from the
// part before it: the search is bounded and by file name anyway. A value
// that is not an absolute path after resolution is ignored and the default
// is used. apk has no download-only install (apk.go), so it has no cache to
// check. APT_CONFIG, ZYPP_CONF and command-line overrides are not read: the
// worker's own download sets none of them.

const (
	aptConfMaxFiles = 200
	aptConfMaxBytes = 256 << 10
)

// configuredCacheRoots is where this package manager keeps downloaded
// packages on this machine: the configured directory when one is set,
// otherwise the default (cacheRoots).
func configuredCacheRoots(s System, pm PMKind) []string {
	var dir string
	switch pm {
	case PMApt:
		dir = aptArchivesDir(s)
	case PMDnf4:
		dir = iniMainValue(s, []string{"/etc/dnf/dnf.conf"}, "cachedir")
	case PMDnf5:
		files := append(confDirFiles(s, "/usr/share/dnf5/libdnf.conf.d"), "/etc/dnf/dnf.conf")
		files = append(files, confDirFiles(s, "/etc/dnf/libdnf5.conf.d")...)
		if dir = iniMainValue(s, files, "system_cachedir"); dir == "" {
			dir = iniMainValue(s, files, "cachedir")
		}
	case PMYum:
		dir = iniMainValue(s, []string{"/etc/yum.conf"}, "cachedir")
	case PMZypper:
		if dir = iniMainValue(s, []string{"/etc/zypp/zypp.conf"}, "packagesdir"); dir == "" {
			if c := iniMainValue(s, []string{"/etc/zypp/zypp.conf"}, "cachedir"); c != "" {
				dir = strings.TrimRight(c, "/") + "/packages"
			}
		}
	}
	if d, ok := cacheDirOf(dir); ok {
		return []string{d}
	}
	return cacheRoots(pm)
}

// cacheDirOf cleans a configured directory: absolute, no NUL, cut before
// the first path element carrying a variable.
func cacheDirOf(v string) (string, bool) {
	v = strings.TrimSpace(v)
	if v == "" || !strings.HasPrefix(v, "/") || strings.ContainsAny(v, "\x00\n") {
		return "", false
	}
	if i := strings.IndexByte(v, '$'); i >= 0 {
		v = v[:strings.LastIndexByte(v[:i], '/')+1]
	}
	v = path.Clean(v)
	if v == "/" {
		return "", false // never a walk of the whole machine
	}
	return v, true
}

// confDirFiles lists a drop-in directory's files, sorted (ReadDir sorts).
func confDirFiles(s System, dir string) []string {
	ns, err := s.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ns))
	for _, n := range ns {
		if strings.HasSuffix(n, ".conf") {
			out = append(out, dir+"/"+n)
		}
	}
	return out
}

// iniMainValue is key in the [main] section of the last of files that sets
// it.
func iniMainValue(s System, files []string, key string) string {
	v := ""
	for _, f := range files {
		if t, ok := readText(s, f); ok {
			if m := iniSections(t)["main"]; m != nil {
				if x, ok := m[key]; ok {
					v = x
				}
			}
		}
	}
	return v
}

// aptConfName is a file in apt.conf.d that apt reads: letters, digits, _ - .
// only, and no extension or .conf.
func aptConfName(n string) bool {
	if n == "" {
		return false
	}
	for _, r := range n {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.') {
			return false
		}
	}
	if i := strings.LastIndexByte(n, '.'); i >= 0 {
		return n[i:] == ".conf"
	}
	return true
}

// aptArchivesDir resolves Dir::Cache::archives as apt does, or "" when it
// cannot be read (the default is then used).
func aptArchivesDir(s System) string {
	vals := map[string]string{}
	read := 0
	if ns, err := s.ReadDir("/etc/apt/apt.conf.d"); err == nil {
		for _, n := range ns {
			if read >= aptConfMaxFiles {
				break
			}
			if !aptConfName(n) {
				continue
			}
			if t, ok := readText(s, "/etc/apt/apt.conf.d/"+n); ok && len(t) <= aptConfMaxBytes {
				read++
				parseAptConf(t, vals)
			}
		}
	}
	if t, ok := readText(s, "/etc/apt/apt.conf"); ok && len(t) <= aptConfMaxBytes {
		parseAptConf(t, vals)
	}
	get := func(k, def string) string {
		if v, ok := vals[k]; ok && v != "" {
			return v
		}
		return def
	}
	root := get("dir", "/")
	cache := get("dir::cache", "var/cache/apt/")
	arch := get("dir::cache::archives", "archives/")
	join := func(parent, v string) string {
		if strings.HasPrefix(v, "/") {
			return v
		}
		return strings.TrimRight(parent, "/") + "/" + v
	}
	return join(join(root, cache), arch)
}

// parseAptConf reads apt.conf(5) syntax into vals, keyed by the full,
// lower-cased name: `A::B "v";` and `A { B "v"; };`, with //, # and /* */
// comments. Lists, #include and #clear are not followed (a #clear line is a
// comment here); only plain string values are kept.
func parseAptConf(t string, vals map[string]string) {
	toks := aptTokens(t)
	var stack []string
	prefix := func() string { return strings.Join(stack, "::") }
	full := func(k string) string {
		k = strings.ToLower(strings.Trim(k, ":"))
		if p := prefix(); p != "" {
			return p + "::" + k
		}
		return k
	}
	for i := 0; i < len(toks); i++ {
		tk := toks[i]
		switch {
		case tk == "}":
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case tk == ";" || tk == "{":
			// stray
		case strings.HasPrefix(tk, "\""):
			// a list element ("a"; inside a block): not a directory
		default:
			if i+1 < len(toks) && toks[i+1] == "{" {
				stack = append(stack, strings.ToLower(strings.Trim(tk, ":")))
				i++
				continue
			}
			if i+1 < len(toks) && strings.HasPrefix(toks[i+1], "\"") {
				vals[full(tk)] = strings.Trim(toks[i+1], "\"")
				i++
			}
		}
		if len(stack) > 16 {
			return
		}
	}
}

// aptTokens splits apt.conf text into words, quoted strings, { } and ;.
func aptTokens(t string) []string {
	var out []string
	for i := 0; i < len(t); {
		c := t[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '#' || (c == '/' && i+1 < len(t) && t[i+1] == '/'):
			for i < len(t) && t[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(t) && t[i+1] == '*':
			if j := strings.Index(t[i+2:], "*/"); j >= 0 {
				i += j + 4
			} else {
				i = len(t)
			}
		case c == '{' || c == '}' || c == ';':
			out = append(out, string(c))
			i++
		case c == '"':
			j := strings.IndexByte(t[i+1:], '"')
			if j < 0 {
				return out
			}
			out = append(out, t[i:i+j+2])
			i += j + 2
		default:
			j := i
			for j < len(t) && !strings.ContainsRune(" \t\r\n{};\"", rune(t[j])) {
				j++
			}
			out = append(out, t[i:j])
			i = j
		}
		if len(out) > 100000 {
			return out
		}
	}
	return out
}
