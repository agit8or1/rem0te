package linuxpkg

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// What DNF and Zypper share: the rpm database, NEVRA strings, ini-style
// repository files and severity words.

// rpmPkg is one installed package's newest version per name and arch.
type rpmPkg struct {
	Name, Arch string
	EVR        EVR
}

func rpmInstalled(ctx context.Context, e Env) (map[string]rpmPkg, error) {
	res, err := e.run(ctx, ToolRpm, "-qa", `--qf=%{NAME}|%{ARCH}|%{EPOCHNUM}|%{VERSION}|%{RELEASE}\n`)
	if err != nil {
		return nil, err
	}
	if res.Err != nil || res.Exit != 0 {
		return nil, errFromResult("rpm -qa", res)
	}
	out := map[string]rpmPkg{}
	for _, l := range lines(res.Stdout) {
		f := strings.Split(strings.TrimSpace(l), "|")
		if len(f) != 5 {
			continue
		}
		p := rpmPkg{Name: f[0], Arch: f[1], EVR: EVR{Epoch: f[2], Version: f[3], Release: f[4]}}
		k := f[0] + "." + f[1]
		if old, ok := out[k]; !ok || CompareRPM(p.EVR.String(), old.EVR.String()) > 0 {
			out[k] = p
		}
	}
	return out, nil
}

// splitNEVRA splits name-[epoch:]version-release.arch.
func splitNEVRA(s string) (name, evr, arch string, ok bool) {
	i := strings.LastIndexByte(s, '.')
	if i <= 0 {
		return "", "", "", false
	}
	arch = s[i+1:]
	s = s[:i]
	r := strings.LastIndexByte(s, '-')
	if r <= 0 {
		return "", "", "", false
	}
	v := strings.LastIndexByte(s[:r], '-')
	if v <= 0 {
		return "", "", "", false
	}
	return s[:v], s[v+1:], arch, true
}

// iniSections reads an ini file (yum/dnf/zypper repository files) into
// sections of lower-cased keys.
func iniSections(t string) map[string]map[string]string {
	out := map[string]map[string]string{}
	cur := ""
	for _, l := range strings.Split(t, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == ';' {
			continue
		}
		if l[0] == '[' && l[len(l)-1] == ']' {
			cur = strings.TrimSpace(l[1 : len(l)-1])
			if out[cur] == nil {
				out[cur] = map[string]string{}
			}
			continue
		}
		if cur == "" {
			continue
		}
		if i := strings.IndexByte(l, '='); i > 0 {
			out[cur][strings.ToLower(strings.TrimSpace(l[:i]))] = strings.TrimSpace(l[i+1:])
		}
	}
	return out
}

// iniBool reads a yum/zypp boolean; ok is false when it is not one.
func iniBool(v string) (val, ok bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "yes", "true", "on":
		return true, true
	case "0", "no", "false", "off":
		return false, true
	}
	return false, false
}

func readIniDir(s System, dir, suffix string) map[string]map[string]string {
	out := map[string]map[string]string{}
	ns, err := s.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, n := range ns {
		if !strings.HasSuffix(n, suffix) {
			continue
		}
		t, ok := readText(s, dir+"/"+n)
		if !ok {
			continue
		}
		for k, v := range iniSections(t) {
			out[k] = v
		}
	}
	return out
}

// normSeverity maps a vendor's severity word to the contract's. An absent
// or unrecognised one is nil.
func normSeverity(s string) *string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return ptr("critical")
	case "important", "high":
		return ptr("important")
	case "moderate", "medium":
		return ptr("moderate")
	case "low":
		return ptr("low")
	case "none":
		return ptr("none")
	}
	return nil
}

var cveRE = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

func errFromResult(what string, r Result) error {
	if r.Err != nil {
		return fmt.Errorf("%s: %v", what, r.Err)
	}
	msg := strings.TrimSpace(string(r.Stderr))
	if msg == "" {
		msg = strings.TrimSpace(string(r.Stdout))
	}
	if len(msg) > 400 {
		msg = msg[:400] + "…"
	}
	if msg == "" {
		return fmt.Errorf("%s exited %d", what, r.Exit)
	}
	return errors.New(what + " exited " + fmt.Sprint(r.Exit) + ": " + msg)
}

func rpmLockFiles() []LockFile {
	return []LockFile{
		{Path: "/var/lib/rpm/.rpm.lock"},
		{Path: "/usr/lib/sysimage/rpm/.rpm.lock"},
	}
}

// rpmDBHealthy: rpmdb --verifydb checks the database without changing it.
func rpmDBHealthy(ctx context.Context, e Env) *bool {
	res, err := e.run(ctx, ToolRpmdb, "--verifydb")
	if err != nil || res.Err != nil {
		return nil
	}
	return ptr(res.Exit == 0)
}
