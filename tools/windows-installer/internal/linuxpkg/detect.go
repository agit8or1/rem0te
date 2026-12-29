package linuxpkg

import (
	"context"
	"regexp"
	"strconv"
	"strings"
)

// Detection is what the library knows about the machine before it touches
// the package manager. Limitations say, in the scan's own error codes, what
// it cannot manage here and why; a caller never guesses past them.
type Detection struct {
	OS          OSInfo
	Arch        string
	Kernel      string
	Virt        VirtInfo
	Proxmox     *ProxmoxInfo
	PM          PMKind
	PMVersion   string
	Systemd     bool
	Limitations []ScanError
}

// Supported reports whether the library can manage packages here.
func (d Detection) Supported() bool {
	for _, l := range d.Limitations {
		if l.Code == ErrUnsupported || l.Code == ErrNoPackageManager {
			return false
		}
	}
	return true
}

// ParseOSRelease reads os-release(5) text as data: KEY=VALUE lines, values
// unquoted and unescaped as the format defines. It is never sourced.
func ParseOSRelease(text string) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		i := strings.IndexByte(l, '=')
		if i <= 0 {
			continue
		}
		k, v := l[:i], l[i+1:]
		if !regexp.MustCompile(`^[A-Z0-9_]+$`).MatchString(k) {
			continue
		}
		out[k] = unquoteOSRelease(v)
	}
	return out
}

func unquoteOSRelease(v string) string {
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
		q := v[0]
		v = v[1 : len(v)-1]
		if q == '\'' {
			return v
		}
		var b strings.Builder
		for i := 0; i < len(v); i++ {
			if v[i] == '\\' && i+1 < len(v) && strings.IndexByte("\"\\$`", v[i+1]) >= 0 {
				i++
			}
			b.WriteByte(v[i])
		}
		return b.String()
	}
	return v
}

// FamilyOf maps an os-release ID and ID_LIKE to a family. Only the
// distributions the programme names are recognised; anything else is
// unknown, which is a limitation, not a guess.
func FamilyOf(id string, idLike []string) Family {
	byID := func(x string) Family {
		switch x {
		case "debian", "ubuntu":
			return FamilyDebian
		case "rhel", "fedora", "centos", "rocky", "almalinux":
			return FamilyRHEL
		case "suse", "opensuse", "sles", "sled", "opensuse-leap", "opensuse-tumbleweed":
			return FamilySUSE
		case "alpine":
			return FamilyAlpine
		}
		return FamilyUnknown
	}
	if f := byID(id); f != FamilyUnknown {
		return f
	}
	for _, x := range idLike {
		if f := byID(x); f != FamilyUnknown {
			return f
		}
	}
	return FamilyUnknown
}

// DetectOS reads /etc/os-release, then /usr/lib/os-release.
func DetectOS(s System) (OSInfo, bool) {
	text, ok := readText(s, "/etc/os-release")
	if !ok {
		text, ok = readText(s, "/usr/lib/os-release")
	}
	if !ok {
		return OSInfo{ID: "unknown", IDLike: []string{}, Family: FamilyUnknown}, false
	}
	kv := ParseOSRelease(text)
	o := OSInfo{ID: kv["ID"], VersionID: kv["VERSION_ID"], Pretty: kv["PRETTY_NAME"], IDLike: strings.Fields(kv["ID_LIKE"])}
	if o.ID == "" {
		o.ID = "linux" // os-release(5)'s default
	}
	if o.IDLike == nil {
		o.IDLike = []string{}
	}
	if c := kv["VERSION_CODENAME"]; c != "" {
		o.Codename = ptr(c)
	} else if c := kv["UBUNTU_CODENAME"]; c != "" {
		o.Codename = ptr(c)
	}
	o.Family = FamilyOf(o.ID, o.IDLike)
	return o, true
}

var vmKinds = map[string]string{
	"kvm": "kvm", "qemu": "qemu", "vmware": "vmware", "microsoft": "hyperv", "xen": "xen", "none": "none",
}

// DetectVirt says what the machine runs on. systemd-detect-virt answers when
// it is installed; without it the library reads PID 1's environment,
// /run/systemd/container, /proc/self/cgroup and the DMI vendor strings. What
// none of them settles is "unknown" and nil, never "none".
func DetectVirt(ctx context.Context, s System, r Runner) VirtInfo {
	v := VirtInfo{Kind: "unknown"}
	ctr, ctrKnown := "", false
	if c, err := newCmd(s, ToolDetectVirt, "--container"); err == nil {
		res := r.Run(ctx, c)
		if res.Err == nil && (res.Exit == 0 || res.Exit == 1) {
			out := strings.TrimSpace(string(res.Stdout))
			if out == "none" || out == "" {
				ctrKnown = true
			} else if res.Exit == 0 {
				ctr, ctrKnown = out, true
			}
		}
	}
	if !ctrKnown {
		ctr, ctrKnown = containerFromFiles(s)
	}
	if ctrKnown {
		v.Container = ptr(ctr != "")
	}
	if ctr != "" {
		if strings.HasPrefix(ctr, "lxc") {
			v.Kind = "lxc"
		} else {
			v.Kind = "other"
		}
		v.Privileged = lxcPrivileged(s)
		return v
	}
	if c, err := newCmd(s, ToolDetectVirt, "--vm"); err == nil {
		res := r.Run(ctx, c)
		if res.Err == nil && (res.Exit == 0 || res.Exit == 1) {
			out := strings.TrimSpace(string(res.Stdout))
			if k, ok := vmKinds[out]; ok {
				v.Kind = k
			} else if out != "" {
				v.Kind = "other"
			}
			return v
		}
	}
	v.Kind = vmFromDMI(s)
	return v
}

func containerFromFiles(s System) (string, bool) {
	if b, err := s.ReadFile("/proc/1/environ"); err == nil {
		for _, kv := range strings.Split(string(b), "\x00") {
			if strings.HasPrefix(kv, "container=") && len(kv) > len("container=") {
				return kv[len("container="):], true
			}
		}
		if t, ok := readText(s, "/run/systemd/container"); ok && strings.TrimSpace(t) != "" {
			return strings.TrimSpace(t), true
		}
		if exists(s, "/.dockerenv") {
			return "docker", true
		}
		if c := containerFromCgroup(s); c != "" {
			return c, true
		}
		return "", true
	}
	if t, ok := readText(s, "/run/systemd/container"); ok && strings.TrimSpace(t) != "" {
		return strings.TrimSpace(t), true
	}
	if exists(s, "/.dockerenv") {
		return "docker", true
	}
	if c := containerFromCgroup(s); c != "" {
		return c, true
	}
	return "", false
}

func containerFromCgroup(s System) string {
	t, ok := readText(s, "/proc/self/cgroup")
	if !ok {
		return ""
	}
	switch {
	case strings.Contains(t, "/lxc/") || strings.Contains(t, "/lxc.payload"):
		return "lxc"
	case strings.Contains(t, "/docker/") || strings.Contains(t, "docker-"):
		return "docker"
	case strings.Contains(t, "/kubepods"):
		return "kubernetes"
	}
	return ""
}

// lxcPrivileged reads /proc/self/uid_map: a container whose uid 0 is the
// host's uid 0 is privileged; one whose uid 0 maps elsewhere is not.
func lxcPrivileged(s System) *bool {
	t, ok := readText(s, "/proc/self/uid_map")
	if !ok {
		return nil
	}
	for _, l := range lines([]byte(t)) {
		f := strings.Fields(l)
		if len(f) != 3 || f[0] != "0" {
			continue
		}
		return ptr(f[1] == "0")
	}
	return nil
}

func vmFromDMI(s System) string {
	vendor, ok1 := readText(s, "/sys/class/dmi/id/sys_vendor")
	product, ok2 := readText(s, "/sys/class/dmi/id/product_name")
	if !ok1 && !ok2 {
		return "unknown"
	}
	all := strings.ToLower(vendor + " " + product)
	switch {
	case strings.Contains(all, "qemu"):
		return "qemu"
	case strings.Contains(all, "kvm"):
		return "kvm"
	case strings.Contains(all, "vmware"):
		return "vmware"
	case strings.Contains(all, "microsoft") && strings.Contains(all, "virtual"):
		return "hyperv"
	case strings.Contains(all, "xen"):
		return "xen"
	case strings.Contains(all, "virtualbox") || strings.Contains(all, "innotek"):
		return "other"
	}
	if t, ok := readText(s, "/proc/cpuinfo"); ok && regexp.MustCompile(`(?m)^flags\s*:.*\bhypervisor\b`).MatchString(t) {
		return "other"
	}
	return "none"
}

var pveVersionRE = regexp.MustCompile(`pve-manager/([0-9][0-9A-Za-z.+~-]*)/`)

// DetectProxmox reports a Proxmox VE node from pveversion and /etc/pve,
// read-only. It is nil on anything else, and inside a container on a node.
func DetectProxmox(ctx context.Context, s System, r Runner) *ProxmoxInfo {
	hasPve := exists(s, "/etc/pve")
	c, err := newCmd(s, ToolPveversion)
	if err != nil && !hasPve {
		return nil
	}
	p := &ProxmoxInfo{}
	if h, ok := readText(s, "/proc/sys/kernel/hostname"); ok {
		p.Node = strings.TrimSpace(h)
	}
	if err == nil {
		res := r.Run(ctx, c)
		if res.Err == nil && res.Exit == 0 {
			if m := pveVersionRE.FindStringSubmatch(string(res.Stdout)); m != nil {
				p.PveVersion = m[1]
			}
		}
	}
	if t, ok := readText(s, "/etc/pve/corosync.conf"); ok {
		if m := regexp.MustCompile(`(?m)^\s*cluster_name\s*:\s*(\S+)`).FindStringSubmatch(t); m != nil {
			p.Cluster = ptr(m[1])
		}
	}
	return p
}

// DetectPM finds the package manager and its version. DNF 5 is told from
// DNF 4 by its own binary and by what `dnf --version` says.
func DetectPM(ctx context.Context, s System, r Runner) (PMKind, string) {
	run := func(t Tool, args ...string) string {
		c, err := newCmd(s, t, args...)
		if err != nil {
			return ""
		}
		res := r.Run(ctx, c)
		if res.Err != nil || res.Exit != 0 {
			return ""
		}
		return string(res.Stdout)
	}
	switch {
	case HasTool(s, ToolAptGet) && HasTool(s, ToolDpkg):
		return PMApt, firstMatch(run(ToolAptGet, "--version"), `(?m)^apt ([0-9][^ ]*)`)
	case HasTool(s, ToolDnf5):
		return PMDnf5, firstMatch(run(ToolDnf5, "--version"), `(?m)^dnf5 version ([0-9][^ \n]*)`)
	case HasTool(s, ToolDnf):
		out := run(ToolDnf, "--version")
		if v := firstMatch(out, `(?m)^dnf5 version ([0-9][^ \n]*)`); v != "" {
			return PMDnf5, v
		}
		v := firstMatch(out, `^\s*([0-9][0-9.]*)`)
		if strings.HasPrefix(v, "5.") {
			return PMDnf5, v
		}
		return PMDnf4, v
	case HasTool(s, ToolYum):
		return PMYum, firstMatch(run(ToolYum, "--version"), `^\s*([0-9][0-9.]*)`)
	case HasTool(s, ToolZypper):
		return PMZypper, firstMatch(run(ToolZypper, "--version"), `zypper ([0-9][0-9.]*)`)
	case HasTool(s, ToolApk):
		return PMApk, firstMatch(run(ToolApk, "--version"), `apk-tools ([0-9][0-9.a-z_-]*)`)
	}
	return PMNone, ""
}

func firstMatch(s, re string) string {
	m := regexp.MustCompile(re).FindStringSubmatch(s)
	if m == nil {
		return ""
	}
	return strings.TrimRight(m[1], ",")
}

// Detect runs every detector and records the limitations.
func Detect(ctx context.Context, s System, r Runner) Detection {
	d := Detection{}
	o, ok := DetectOS(s)
	d.OS = o
	if !ok {
		d.Limitations = append(d.Limitations, ScanError{ErrUnsupported, "no /etc/os-release or /usr/lib/os-release: the distribution cannot be identified"})
	} else if o.Family == FamilyUnknown {
		d.Limitations = append(d.Limitations, ScanError{ErrUnsupported, "distribution " + o.ID + " is not one Rem0te manages (Debian, Ubuntu, RHEL and rebuilds, Fedora, SLES, openSUSE Leap, Alpine)"})
	}
	if c, err := newCmd(s, ToolUname, "-m"); err == nil {
		if res := r.Run(ctx, c); res.Err == nil && res.Exit == 0 {
			d.Arch = strings.TrimSpace(string(res.Stdout))
		}
	}
	if !ValidArch(d.Arch) {
		d.Arch = "unknown"
	}
	if k, ok := readText(s, "/proc/sys/kernel/osrelease"); ok {
		d.Kernel = strings.TrimSpace(k)
	}
	d.Systemd = exists(s, "/run/systemd/system")
	d.Virt = DetectVirt(ctx, s, r)
	d.Proxmox = DetectProxmox(ctx, s, r)
	d.PM, d.PMVersion = DetectPM(ctx, s, r)
	switch d.PM {
	case PMNone:
		d.Limitations = append(d.Limitations, ScanError{ErrNoPackageManager, "no supported package manager (apt, dnf, zypper, apk) at its allowlisted path"})
	case PMYum:
		d.Limitations = append(d.Limitations, ScanError{ErrUnsupported, "yum without dnf (RHEL/CentOS 7 and older) is not managed: it is past its vendor's end of maintenance"})
	}
	if ok && d.PM != PMNone && d.PM != PMYum && !familyMatchesPM(o.Family, d.PM) {
		d.Limitations = append(d.Limitations, ScanError{ErrUnsupported, "package manager " + string(d.PM) + " does not belong to the " + string(o.Family) + " family; not managed"})
	}
	if d.Proxmox != nil && d.PM != PMApt {
		d.Limitations = append(d.Limitations, ScanError{ErrUnsupported, "a Proxmox VE node without APT"})
	}
	return d
}

func familyMatchesPM(f Family, pm PMKind) bool {
	switch f {
	case FamilyDebian:
		return pm == PMApt
	case FamilyRHEL:
		return pm == PMDnf4 || pm == PMDnf5
	case FamilySUSE:
		return pm == PMZypper
	case FamilyAlpine:
		return pm == PMApk
	}
	return false
}

// atoi64 parses a non-negative decimal, or reports that it could not.
func atoi64(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}
