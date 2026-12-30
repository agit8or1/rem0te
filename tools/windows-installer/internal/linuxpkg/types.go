package linuxpkg

// The rem0te-linux-scan/1 statement (docs/linux-packages.md, the
// programme's contract of 2026-12-21). Pointers are the contract's
// "|null": nil means unknown, and unknown is never reported as false.

const ScanSchema = "rem0te-linux-scan/1"

// Family is the distribution family the adapters are chosen by.
type Family string

const (
	FamilyDebian  Family = "debian"
	FamilyRHEL    Family = "rhel"
	FamilySUSE    Family = "suse"
	FamilyAlpine  Family = "alpine"
	FamilyUnknown Family = "unknown"
)

// PMKind is the package manager.
type PMKind string

const (
	PMApt    PMKind = "apt"
	PMDnf4   PMKind = "dnf4"
	PMDnf5   PMKind = "dnf5"
	PMYum    PMKind = "yum"
	PMZypper PMKind = "zypper"
	PMApk    PMKind = "apk"
	PMNone   PMKind = "none"
)

type OSInfo struct {
	ID        string   `json:"id"`
	IDLike    []string `json:"idLike"`
	VersionID string   `json:"versionId"`
	Codename  *string  `json:"codename"`
	Family    Family   `json:"family"`
	Pretty    string   `json:"pretty"`
}

type KernelInfo struct {
	Running         string  `json:"running"`
	NewestInstalled *string `json:"newestInstalled"`
}

type VirtInfo struct {
	// Kind: none, kvm, qemu, vmware, hyperv, xen, lxc, other, unknown.
	Kind       string `json:"kind"`
	Container  *bool  `json:"container"`
	Privileged *bool  `json:"privileged"`
}

type ProxmoxInfo struct {
	Node       string  `json:"node"`
	PveVersion string  `json:"pveVersion"`
	Cluster    *string `json:"cluster"`
}

// Caps is what this package manager can tell and do, so the portal never
// offers what cannot work.
type Caps struct {
	Security      string `json:"security"` // full, partial, none
	Severity      bool   `json:"severity"`
	CVEs          bool   `json:"cves"`
	DownloadOnly  bool   `json:"downloadOnly"`
	VersionSelect bool   `json:"versionSelect"`
	Simulate      bool   `json:"simulate"`
	Holds         bool   `json:"holds"`
}

type PMInfo struct {
	Kind    PMKind `json:"kind"`
	Version string `json:"version"`
	Caps    Caps   `json:"caps"`
}

type RefreshInfo struct {
	At     *string  `json:"at"`
	OK     *bool    `json:"ok"`
	Errors []string `json:"errors"`
	// Output (0.259): the refresh's own lines, for attributing success and
	// failure to each repository (RefreshByRepo). Never in a statement.
	Output []string `json:"-"`
}

type Advisory struct {
	ID  string  `json:"id"`
	URL *string `json:"url"`
}

// Update is one package with a newer candidate.
type Update struct {
	Name       string     `json:"name"`
	Arch       string     `json:"arch"`
	Installed  *string    `json:"installed"`
	Candidate  string     `json:"candidate"`
	Repo       string     `json:"repo"`
	Origin     *string    `json:"origin"`
	SizeBytes  *int64     `json:"sizeBytes"`
	Security   *bool      `json:"security"`
	Severity   *string    `json:"severity"` // critical, important, moderate, low, none
	CVEs       []string   `json:"cves"`
	Advisories []Advisory `json:"advisories"`
	Kernel     bool       `json:"kernel"`
	Essential  bool       `json:"essential"`
	Held       bool       `json:"held"`
	Protected  bool       `json:"protected"`
}

// Hold kinds.
const (
	HoldAptMark    = "apt-mark"
	HoldPin        = "pin"
	HoldVersionLck = "versionlock"
	// HoldExclude (0.300, pm.linux-dnf-excludepkgs-holds): DNF's
	// excludepkgs / exclude, in [main] or a repository's section.
	HoldExclude    = "excludepkgs"
	HoldZypperLock = "zypper-lock"
	HoldApkPin     = "apk-pin"
)

type Hold struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type RebootInfo struct {
	Required  *bool   `json:"required"`
	Reason    *string `json:"reason"`
	Mechanism string  `json:"mechanism"`
}

type AutoUpdater struct {
	Name    string `json:"name"`
	Enabled *bool  `json:"enabled"`
	Active  *bool  `json:"active"`
}

// Lock states.
const (
	LockFree    = "free"
	LockHeld    = "held"
	LockUnknown = "unknown"
)

type Health struct {
	RootFreeBytes  *int64 `json:"rootFreeBytes"`
	RootInodesFree *int64 `json:"rootInodesFree"`
	VarFreeBytes   *int64 `json:"varFreeBytes"`
	PMLock         string `json:"pmLock"`
	PMDbOK         *bool  `json:"pmDbOk"`
}

type ScanError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// ScanStatement is rem0te-linux-scan/1, before the worker signs it.
type ScanStatement struct {
	Schema          string        `json:"schema"`
	EndpointID      string        `json:"endpointId"`
	Identity        string        `json:"identity"`
	ScannedAt       string        `json:"scannedAt"`
	BootID          string        `json:"bootId"`
	UptimeSec       int64         `json:"uptimeSec"`
	OS              OSInfo        `json:"os"`
	Arch            string        `json:"arch"`
	Kernel          KernelInfo    `json:"kernel"`
	Virt            VirtInfo      `json:"virt"`
	Proxmox         *ProxmoxInfo  `json:"proxmox"`
	PM              PMInfo        `json:"pm"`
	Refresh         RefreshInfo   `json:"refresh"`
	Updates         []Update      `json:"updates"`
	Holds           []Hold        `json:"holds"`
	Reboot          RebootInfo    `json:"reboot"`
	RestartServices []string      `json:"restartServices"` // nil = unknown
	AutoUpdaters    []AutoUpdater `json:"autoUpdaters"`
	Health          Health        `json:"health"`
	Errors          []ScanError   `json:"errors"`
}

// Error codes the library reports. The portal reads them; they are stable.
const (
	ErrUnsupported       = "unsupported_environment"
	ErrNoPackageManager  = "no_package_manager"
	ErrToolMissing       = "tool_missing"
	ErrCommandFailed     = "command_failed"
	ErrRefreshFailed     = "refresh_failed"
	ErrListFailed        = "list_failed"
	ErrSecurityUnknown   = "security_unknown"
	ErrHoldsUnknown      = "holds_unknown"
	ErrRebootUnknown     = "reboot_unknown"
	ErrRestartUnknown    = "restart_unknown"
	ErrPMLocked          = "pm_locked"
	ErrLockUnknown       = "pm_lock_unknown"
	ErrDiskUnknown       = "disk_unknown"
	ErrInsufficientDisk  = "insufficient_disk"
	ErrInsufficientInode = "insufficient_inodes"
	ErrPMDbUnhealthy     = "pm_db_unhealthy"
	ErrCompetingUpdater  = "competing_updater_active"
	ErrSimulationRemoves = "simulation_removes_packages"
	ErrSimulationOp      = "simulation_unexpected_op"
	ErrSimulationFailed  = "simulation_failed"
	ErrTransactionChange = "transaction_changed"
	ErrInvalidToken      = "invalid_token"
	ErrNotSupportedByPM  = "not_supported_by_package_manager"
)

func ptr[T any](v T) *T { return &v }
