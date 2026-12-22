package linuxpkg

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Adapter is one package manager behind one interface. Every method that
// reads returns what it could not establish as nil or as a ScanError, never
// as an empty "clean" answer.
type Adapter interface {
	Kind() PMKind
	Caps() Caps
	// Compare compares two versions by this package manager's own rules.
	Compare(a, b string) int
	// Refresh updates the repository metadata. It is its own action:
	// Upgradable never refreshes.
	Refresh(ctx context.Context) RefreshInfo
	// Upgradable lists packages with a newer candidate, classified, from the
	// metadata already on the machine.
	Upgradable(ctx context.Context) ([]Update, []ScanError)
	// Holds lists holds and pins. A nil slice with an error is unknown.
	Holds(ctx context.Context) ([]Hold, *ScanError)
	// Simulate resolves a transaction without changing anything and refuses
	// one that would remove a package or do anything but upgrade and add
	// dependencies.
	Simulate(ctx context.Context, req SimRequest) (Simulation, error)
	// InstallArgv and DownloadArgv build, and never run, the command that
	// would install (or only download) exactly these operations.
	InstallArgv(ops []TxnOp) (Cmd, error)
	DownloadArgv(ops []TxnOp) (Cmd, error)
	Reboot(ctx context.Context) RebootInfo
	// RestartServices is nil when it cannot be known (the tool is absent).
	RestartServices(ctx context.Context) ([]string, *ScanError)
	LockFiles() []LockFile
	// DBHealthy is nil when this package manager has no read-only check.
	DBHealthy(ctx context.Context) *bool
	// Repos are the enabled repositories, with whether packages from them
	// are signature-checked.
	Repos(ctx context.Context) []TxnRepo
}

// SimRequest is what to simulate: the named packages, each optionally at a
// version, or every available upgrade when Packages is empty.
type SimRequest struct {
	Packages []PkgSpec
}

// SimOp is one operation a simulation would perform.
type SimOp struct {
	Op   string // upgrade, install
	Name string
	Arch string
	From *string
	To   string
	Repo string
}

// Simulation is a resolved transaction that removes nothing.
type Simulation struct {
	Ops      []SimOp
	Removals []string
	Argv     []string
}

// SimError is a simulation the library refused or could not complete.
type SimError struct {
	Code     string
	Message  string
	Removals []string
}

func (e *SimError) Error() string { return e.Code + ": " + e.Message }

// Env is what an adapter reads the machine through.
type Env struct {
	Sys System
	Run Runner
	Det Detection
	Now func() time.Time
}

func (e Env) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

// NewAdapter returns the adapter for the detected package manager, or an
// error that names the limitation.
func NewAdapter(e Env) (Adapter, error) {
	if !e.Det.Supported() {
		return nil, errors.New(ErrUnsupported)
	}
	switch e.Det.PM {
	case PMApt:
		return &aptAdapter{e}, nil
	case PMDnf4:
		return &dnfAdapter{e: e, five: false}, nil
	case PMDnf5:
		return &dnfAdapter{e: e, five: true}, nil
	case PMZypper:
		return &zypperAdapter{e}, nil
	case PMApk:
		return &apkAdapter{e}, nil
	}
	return nil, fmt.Errorf("%s: %s", ErrUnsupported, e.Det.PM)
}

// run runs an allowlisted tool with literal or validated arguments.
func (e Env) run(ctx context.Context, t Tool, args ...string) (Result, error) {
	c, err := newCmd(e.Sys, t, args...)
	if err != nil {
		return Result{}, err
	}
	return e.Run.Run(ctx, c), nil
}

// checkSim refuses removals and unexpected operations, and sorts the rest.
func checkSim(s Simulation, unexpected []string) (Simulation, error) {
	sort.Strings(s.Removals)
	if len(s.Removals) > 0 {
		return s, &SimError{Code: ErrSimulationRemoves, Message: "the transaction would remove " + strings.Join(s.Removals, ", ") + "; refused", Removals: s.Removals}
	}
	if len(unexpected) > 0 {
		sort.Strings(unexpected)
		return s, &SimError{Code: ErrSimulationOp, Message: "the transaction would " + strings.Join(unexpected, ", ") + "; only upgrades and new dependencies are allowed"}
	}
	for _, o := range s.Ops {
		if !ValidPackageName(o.Name) || !ValidVersion(o.To) || (o.Arch != "" && !ValidArch(o.Arch)) || (o.From != nil && !ValidVersion(*o.From)) {
			return s, &SimError{Code: ErrInvalidToken, Message: "the package manager named a package or version outside the token rules: " + o.Name}
		}
	}
	sort.Slice(s.Ops, func(i, j int) bool {
		if s.Ops[i].Name != s.Ops[j].Name {
			return s.Ops[i].Name < s.Ops[j].Name
		}
		return s.Ops[i].Arch < s.Ops[j].Arch
	})
	return s, nil
}

// upgradeOps keeps the operations a person asked for: upgrades. New
// dependencies are resolved by the package manager itself and checked by
// the re-simulation, so they are not named (naming them would mark them
// manually installed).
func upgradeOps(ops []TxnOp) ([]TxnOp, error) {
	var out []TxnOp
	for _, o := range ops {
		switch o.Op {
		case "upgrade":
			out = append(out, o)
		case "install":
		default:
			return nil, fmt.Errorf("%s: operation %q", ErrSimulationOp, o.Op)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("linuxpkg: no upgrade to build a command for")
	}
	return out, nil
}

// ---- classification ----

// IsKernelPackage reports whether a package is a kernel image (or its
// metapackage or modules), whose update needs a reboot to take effect.
func IsKernelPackage(pm PMKind, name string) bool {
	switch pm {
	case PMApt:
		for _, p := range []string{"linux-image-", "linux-modules-", "linux-signed-", "proxmox-kernel-", "pve-kernel-"} {
			if strings.HasPrefix(name, p) {
				return true
			}
		}
		return name == "linux-image-amd64" || name == "linux-image-arm64" || name == "linux-generic" || name == "linux-virtual" || name == "linux-image-generic" || name == "proxmox-default-kernel"
	case PMDnf4, PMDnf5, PMZypper:
		return name == "kernel" || strings.HasPrefix(name, "kernel-core") || strings.HasPrefix(name, "kernel-modules") ||
			name == "kernel-default" || name == "kernel-default-base" || strings.HasPrefix(name, "kernel-uek") || name == "kernel-rt" || name == "kernel-preempt" || name == "kernel-64k"
	case PMApk:
		return strings.HasPrefix(name, "linux-") && name != "linux-firmware" && !strings.HasPrefix(name, "linux-firmware-") && !strings.HasPrefix(name, "linux-headers") && !strings.HasPrefix(name, "linux-pam")
	}
	return false
}

// IsProtected reports a package whose update is infrastructure: the package
// manager itself and the bootloaders everywhere, and on a Proxmox VE node
// the platform, its kernels, Ceph, ZFS and LVM. A protected package makes
// an install high risk (the catalog's rule); it is never silently skipped.
func IsProtected(pm PMKind, name string, proxmox bool) bool {
	always := []string{"apt", "dpkg", "rpm", "dnf", "dnf5", "libdnf", "libdnf5", "yum", "zypper", "libzypp", "apk-tools"}
	for _, a := range always {
		if name == a {
			return true
		}
	}
	for _, p := range []string{"grub", "shim", "systemd-boot", "efibootmgr"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	if pm == PMZypper && strings.HasPrefix(name, "patterns-base-") {
		return true
	}
	if !proxmox {
		return false
	}
	if name == "proxmox-ve" || name == "qemu-server" || name == "lxc-pve" || name == "lxcfs" || name == "corosync" || name == "lvm2" {
		return true
	}
	for _, p := range []string{"pve-", "proxmox-", "libpve-", "ceph", "libcephfs", "librados", "librbd", "python3-ceph", "libcorosync", "liblvm"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return strings.Contains(name, "zfs") || IsKernelPackage(pm, name)
}

// classify sets the kernel and protected flags.
func (e Env) classify(u *Update) {
	u.Kernel = IsKernelPackage(e.Det.PM, u.Name)
	u.Protected = IsProtected(e.Det.PM, u.Name, e.Det.Proxmox != nil)
	if u.CVEs == nil {
		u.CVEs = []string{}
	}
	if u.Advisories == nil {
		u.Advisories = []Advisory{}
	}
}

// SecurityOnly returns the updates known to be security updates, and how
// many were left out because their security is unknown. Unknown is never
// treated as "not security" by a caller that reads the count.
func SecurityOnly(us []Update) (sec []Update, unknown int) {
	for _, u := range us {
		switch {
		case u.Security == nil:
			unknown++
		case *u.Security:
			sec = append(sec, u)
		}
	}
	return sec, unknown
}

// newestModules is the newest kernel release under /lib/modules, compared
// with dpkg's algorithm, which orders kernel release strings of every
// family the programme names.
func newestModules(s System) *string {
	names, err := s.ReadDir("/lib/modules")
	if err != nil {
		return nil
	}
	var best string
	for _, n := range names {
		if n == "" || !isDigit(n[0]) {
			continue
		}
		if fi, err := s.Stat("/lib/modules/" + n); err != nil || !fi.Dir {
			continue
		}
		if best == "" || dpkgVerrevcmp(n, best) > 0 {
			best = n
		}
	}
	if best == "" {
		return nil
	}
	return &best
}

// kernelReboot compares the running kernel with the newest installed one.
// In a container the kernel is the host's, so it says nothing there.
func (e Env) kernelReboot() RebootInfo {
	if e.Det.Virt.Container == nil || *e.Det.Virt.Container {
		return RebootInfo{Mechanism: "kernel-compare", Reason: ptr("a container shares its host's kernel; no reboot state of its own")}
	}
	n := newestModules(e.Sys)
	if n == nil || e.Det.Kernel == "" {
		return RebootInfo{Mechanism: "kernel-compare", Reason: ptr("no installed kernel found under /lib/modules")}
	}
	if *n != e.Det.Kernel && dpkgVerrevcmp(*n, e.Det.Kernel) > 0 {
		return RebootInfo{Required: ptr(true), Mechanism: "kernel-compare", Reason: ptr("kernel " + *n + " is installed; " + e.Det.Kernel + " is running")}
	}
	return RebootInfo{Required: ptr(false), Mechanism: "kernel-compare"}
}

func (e Env) cacheHas(dir, repo, pattern string) *bool {
	names, err := e.Sys.ReadDir(dir)
	if err != nil {
		return nil
	}
	found := false
	for _, n := range names {
		if n != repo && !strings.HasPrefix(n, repo+"-") {
			continue
		}
		rd, err := e.Sys.ReadDir(dir + "/" + n + "/repodata")
		if err != nil {
			continue
		}
		found = true
		for _, f := range rd {
			if strings.Contains(f, pattern) {
				return ptr(true)
			}
		}
	}
	if !found {
		return nil
	}
	return ptr(false)
}

func capLines(ls []string, n int) []string {
	if len(ls) > n {
		ls = append(ls[:n:n], fmt.Sprintf("… %d more", len(ls)-n))
	}
	for i, l := range ls {
		if len(l) > 300 {
			ls[i] = l[:300] + "…"
		}
	}
	return ls
}
