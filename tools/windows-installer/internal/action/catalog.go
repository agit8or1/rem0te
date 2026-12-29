package action

import "time"

// The agent's copy of the catalog (v0.26). It is compiled in, so a plan can
// only ever name something this file implements: there is no command, path or
// URL parameter anywhere, and no way to add one without shipping a new signed
// agent build through the offline-rooted update chain. The one action that
// runs a script (v0.34) names its SHA-256, never its text: the bytes come
// beside the envelope and are refused unless they hash to the signed value.
//
// Keep in step with apps/api/src/actions/catalog.ts; the portal and signer
// copy decides what can be proposed, this copy decides what can run.

// ServiceName is the only service windows.service.start touches.
// windows.service.restart has its own allowlist (RestartableServices).
const ServiceName = "Spooler"

// MinApprovals by risk; the same numbers as APPROVALS_REQUIRED in the portal.
var MinApprovals = map[string]int{"low": 1, "high": 2}

type Action struct {
	ID       string
	Version  int
	ParamsOK func(map[string]any) bool
	// Risk from this machine's own product type and the plan's target count:
	// anything but one workstation is high impact, whatever the plan claims.
	Risk func(productType, targets int) string
	// MaxTargets: how many computers one signed plan may name.
	MaxTargets int
	// MaxWindow: the longest signed window this action accepts (0: no
	// limit beyond the portal's 24 hours). A restart must not land hours
	// after the time its approvers had in mind.
	MaxWindow time.Duration
	// Precheck, if set, runs after every verification and the signed pause,
	// before the job is journaled as executing. It only reads; a non-nil
	// Result ends the job there (final, like a refusal).
	Precheck func(p *Plan, o Options) *Result
	// Execute runs the verified plan. Observations only.
	Execute func(p *Plan, o Options) Result
	// Interrupted describes the computer now, for a job whose journal says it
	// was executing when the agent stopped. It must not change anything.
	// params are the plan's, as journaled; check them before use.
	Interrupted func(params map[string]any, o Options) map[string]string
	// InterruptedResult (0.259, §261), if set, adds to an interrupted job's
	// result what Observed cannot carry (a Linux transaction's package
	// states and recovery procedure). It must not change anything; the
	// outcome stays uncertain.
	InterruptedResult func(params map[string]any, o Options, r *Result)
	// Linux (0.256, §258): an action of the Linux management worker. The
	// worker's catalog is exactly the Linux actions and the Windows
	// agent's exactly the others; verify refuses an action from the other
	// one as unknown_action, and each reports only its own (Supported,
	// SupportedLinux).
	Linux bool
	// Rollback and Repeatable (0.79) are data, not behaviour: what undoes
	// this action, and whether running it again for the same plan's
	// parameters is harmless. Nothing on the agent reads them yet; they are
	// here so the closed catalog declares them where the portal's copy is
	// compared against it (§89), and so the bounded retry planned next
	// (roadmap 2.2) has a compiled-in answer to check.
	Rollback   Rollback
	Repeatable bool
}

// Rollback is how an action is undone: by nothing Rem0te can send
// (RollbackNone), by another catalog action or the same one with other
// parameters (RollbackInverse, Via naming it), or not at all because it
// changes nothing (RollbackReadOnly). The words are the portal's
// ROLLBACK_KINDS, in the same order.
type Rollback struct {
	Kind string
	Via  string
}

const (
	RollbackNone     = "none"
	RollbackInverse  = "inverse"
	RollbackReadOnly = "read_only"
)

// RollbackKinds is the closed list, in the portal's order.
var RollbackKinds = []string{RollbackNone, RollbackInverse, RollbackReadOnly}

var catalog = []Action{
	{
		ID: "windows.service.start", Version: 1, MaxTargets: 1,
		ParamsOK: func(p map[string]any) bool {
			if len(p) != 1 {
				return false
			}
			s, ok := p["service"].(string)
			return ok && s == ServiceName
		},
		Risk: func(pt, n int) string {
			if pt == 1 && n == 1 {
				return "low"
			}
			return "high"
		},
		Execute: startSpooler,
		Interrupted: func(_ map[string]any, o Options) map[string]string {
			if st, err := o.Platform.ServiceState(ServiceName); err == nil {
				return map[string]string{"now": st}
			}
			return nil
		},
		Rollback:   Rollback{Kind: RollbackInverse, Via: "windows.service.control"},
		Repeatable: true,
	},
	{
		// Install named Windows updates (v0.27). Software installation is high
		// impact on any computer: two approvers, always. The parameters name
		// update identities and nothing else — no URL, package, path or
		// script. "reboot" admits two fixed values (0.34): never, or a restart
		// after the install only if Windows needs one, through the same
		// warned, session-checked shutdown.exe path as windows.reboot.schedule
		// and only inside the plan's signed window (restartInWindow).
		ID: "windows.update.install", Version: 1, MaxTargets: MaxRingTargets,
		ParamsOK:    updateParamsOK,
		Risk:        func(int, int) string { return "high" },
		Execute:     installUpdates,
		Interrupted: updatesNow,
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.update.uninstall"},
		Repeatable:  true,
	},
	{
		// Restart one service from RestartableServices (v0.32). High impact
		// on any computer: two approvers, always. Restarting RustDesk drops
		// whoever is connected, so that one waits for no open session.
		ID: "windows.service.restart", Version: 1, MaxTargets: 1,
		ParamsOK:    func(p map[string]any) bool { return RestartService(p) != "" },
		Risk:        func(int, int) string { return "high" },
		Precheck:    restartPrecheck,
		Execute:     restartService,
		Interrupted: restartInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  true,
	},
	{
		// Schedule a restart after a warning of 5 minutes to 24 hours
		// (v0.32). Never immediate; the message is fixed text; skipped while a
		// RustDesk session is open or when that cannot be told — unless the
		// signed plan carries ignoreRemoteSession (0.54). With onlyIfRequired
		// (0.54) it restarts only if Windows reports a restart required.
		ID: "windows.reboot.schedule", Version: 1, MaxTargets: 1, MaxWindow: 2 * time.Hour,
		ParamsOK:    func(p map[string]any) bool { return RestartDelay(p) != 0 },
		Risk:        func(int, int) string { return "high" },
		Precheck:    rebootPrecheck,
		Execute:     scheduleRestart,
		Interrupted: scheduleInterrupted,
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.reboot.cancel"},
		Repeatable:  false,
	},
	{
		// Cancel a pending restart (v0.32). No parameters at all.
		ID: "windows.reboot.cancel", Version: 1, MaxTargets: 1,
		ParamsOK:    func(p map[string]any) bool { return len(p) == 0 },
		Risk:        func(int, int) string { return "high" },
		Precheck:    needMaint,
		Execute:     cancelRestart,
		Interrupted: func(map[string]any, Options) map[string]string { return nil },
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.reboot.schedule"},
		Repeatable:  true,
	},
	{
		// Collect the fixed LogSources, bounded and redacted (v0.32). No
		// parameters: nothing can name a file, a log or a time range.
		ID: "windows.logs.collect", Version: 1, MaxTargets: 1,
		ParamsOK:    func(p map[string]any) bool { return len(p) == 0 },
		Risk:        func(int, int) string { return "high" },
		Precheck:    needMaint,
		Execute:     collectLogs,
		Interrupted: func(map[string]any, Options) map[string]string { return nil },
		Rollback:    Rollback{Kind: RollbackReadOnly},
		Repeatable:  true,
	},
	{
		// Run one approved library script (v0.34). The parameters name a
		// version, its content SHA-256, typed arguments and a timeout from a
		// fixed list; the plan's signed script block carries the declared
		// parameters and the contributors. Precheck refuses content that does
		// not hash to the signed SHA-256, arguments outside the declared
		// schema, and a contributor among the approvers. High impact on any
		// computer: two approvers, always.
		ID: "windows.script.run", Version: 1, MaxTargets: MaxRingTargets,
		ParamsOK:    scriptParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    scriptPrecheck,
		Execute:     runScript,
		Interrupted: scriptInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  false,
	},
	{
		// Install one allowlisted winget package at an exact version, pinned
		// by installer hash (v0.34). High impact on any computer: two
		// approvers, always. The agent hashes the downloaded installer
		// itself before winget installs anything (software.go).
		ID: "windows.software.install", Version: 1, MaxTargets: MaxRingTargets,
		ParamsOK:    softwareParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    softwarePrecheck(false),
		Execute:     installSoftware,
		Interrupted: softwareInterrupted,
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.software.uninstall"},
		Repeatable:  true,
	},
	{
		// Uninstall that package (v0.34). Same closed parameters.
		ID: "windows.software.uninstall", Version: 1, MaxTargets: MaxRingTargets,
		ParamsOK:    softwareParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    softwarePrecheck(true),
		Execute:     uninstallSoftware,
		Interrupted: softwareInterrupted,
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.software.install"},
		Repeatable:  true,
	},
	{
		// Remove one program Programs and Features lists, by its uninstall
		// key (0.41). The parameters name the key, its registry view and the
		// DisplayName expected there; the agent reads the key itself and runs
		// only msiexec /x for an MSI product or the key's own
		// QuietUninstallString (remove.go). One computer per plan: a key is
		// one computer's. High impact on any computer: two approvers, always.
		ID: "windows.software.remove", Version: 1, MaxTargets: 1,
		ParamsOK:    removeParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    removePrecheck,
		Execute:     removeProgram,
		Interrupted: removeInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  true,
	},
	{
		// Start, stop or restart one service, or change its startup type and
		// nothing else (0.45, svcctl.go). The plan names the service, the
		// display name the portal saw and the operation; the agent reads the
		// service itself and refuses a driver, a changed display name and a
		// protected service. Never the binary path, account, password,
		// recovery actions or dependencies. One computer per plan. High
		// impact on any computer: two approvers, always.
		ID: "windows.service.control", Version: 1, MaxTargets: 1,
		ParamsOK:    serviceControlParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    servicePrecheck,
		Execute:     controlService,
		Interrupted: serviceInterrupted,
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.service.control"},
		Repeatable:  true,
	},
	{
		// End one process, optionally with the processes it started (0.45,
		// procstop.go). The plan names its id, image name and creation time;
		// the agent refuses unless all three still match (a reused PID) and
		// refuses protected processes. One computer per plan. High impact on
		// any computer: two approvers, always.
		ID: "windows.process.stop", Version: 1, MaxTargets: 1,
		ParamsOK:    processStopParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    processPrecheck,
		Execute:     stopProcess,
		Interrupted: processInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  true,
	},
	{
		// Remove this agent from the computer (0.250, agentremove.go, §251):
		// the same removal as `rem0te-agent.exe uninstall`, run as SYSTEM
		// from an approved plan. The one parameter is RustDesk kept or
		// removed. One computer per plan, high impact anywhere, and never
		// in direct mode (its Precheck refuses a direct plan): two distinct
		// approvers, always. It reports that
		// it is starting before it removes anything, and the outcome in
		// the agent's last report.
		ID: "windows.agent.remove", Version: 1, MaxTargets: 1, MaxWindow: 4 * time.Hour,
		ParamsOK:    agentRemoveParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    agentRemovePrecheck,
		Execute:     removeAgent,
		Interrupted: agentRemoveInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  false,
	},
	{
		// Uninstall one installed Windows update, named by its KB number
		// (0.252, updateuninstall.go, §253). The agent finds the KB's one
		// installed servicing package itself and refuses what Windows cannot
		// remove (permanent, servicing stack, not an update, ambiguous, not
		// installed); it removes it with DISM, never wusa, never restarts,
		// and says "succeeded" only once DISM's own list no longer shows it
		// installed. One computer per plan, high impact anywhere, and never
		// in direct mode (its Precheck refuses a direct plan).
		ID: "windows.update.uninstall", Version: 1, MaxTargets: 1,
		ParamsOK:    updateUninstallParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    updateUninstallPrecheck,
		Execute:     uninstallUpdate,
		Interrupted: updateUninstallInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  true,
	},
	{
		// Removable storage (0.267, removablestorage.go, §270): the Removable
		// Storage Access policy's Deny_Read and Deny_Write for a closed list
		// of classes, block, read-only, allow, or a restore of recorded
		// values. Refused where an MDM or the local Group Policy object sets
		// it, or a value was set by anything but Rem0te; "succeeded" only
		// when every value reads back as written. One computer per plan,
		// high impact anywhere, never in direct mode (its Precheck).
		ID: "windows.storage.removable", Version: 1, MaxTargets: 1,
		ParamsOK:    storageParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    removableStoragePrecheck,
		Execute:     applyRemovableStorage,
		Interrupted: removableStorageInterrupted,
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.storage.removable"},
		Repeatable:  true,
	},
	{
		// Rotate one managed local administrator's password, with escrow
		// (0.268, localadmin.go, §271): refused where Windows LAPS or legacy
		// LAPS manages it, or where that cannot be read; the password is
		// drawn here, encrypted to the portal's escrow key named in the plan
		// before anything changes, set, and checked with a network logon
		// that opens no session. One computer per plan, high impact
		// anywhere, never in direct mode (its Precheck). Repeating it draws
		// a new password: harmless, so repeat-safe.
		ID: "windows.localadmin.rotate", Version: 1, MaxTargets: 1,
		ParamsOK:          localAdminParamsOK,
		Risk:              func(int, int) string { return "high" },
		Precheck:          localAdminPrecheck,
		Execute:           rotateLocalAdmin,
		InterruptedResult: localAdminInterrupted,
		Rollback:          Rollback{Kind: RollbackNone},
		Repeatable:        true,
	},
	{
		// Application control in audit mode (0.269, applocker.go, §272): the
		// customer's AppLocker policy, composed by the portal from closed
		// rule rows, applied as this computer's local policy with every
		// collection AuditOnly, and the Application Identity service set to
		// start automatically. The XML comes beside the envelope and must hash
		// to the signed value and pass the strict allowlist (default rules
		// included). Refused where an MDM, a domain Group Policy or anything
		// but Rem0te sets AppLocker policy; "succeeded" only on read-back.
		// One computer per plan, high impact anywhere, never direct. It is
		// also enforcement's rollback (the audit-only policy again).
		ID: "windows.applocker.apply", Version: 1, MaxTargets: 1,
		ParamsOK:    alApplyParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    alPrecheck(false),
		Execute:     alExecute(false),
		Interrupted: alInterrupted(false),
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.applocker.apply"},
		Repeatable:  true,
	},
	{
		// Enforcing application control (0.269, applocker.go, §272): chosen
		// collections of the audited policy Rem0te applied here switched to
		// Enabled, and nothing else: the computer must hold that audited
		// policy unchanged and the plan's rules must be its rules. The portal
		// refuses it without a recorded review after the audit period.
		// Rolled back by windows.applocker.apply (the audit-only policy).
		ID: "windows.applocker.enforce", Version: 1, MaxTargets: 1,
		ParamsOK:    alEnforceParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    alPrecheck(true),
		Execute:     alExecute(true),
		Interrupted: alInterrupted(true),
		Rollback:    Rollback{Kind: RollbackInverse, Via: "windows.applocker.apply"},
		Repeatable:  true,
	},
	{
		// Clean up disk space (0.293, §300, maintenance.go): delete files
		// from a closed list of system caches (CleanupCategories: the
		// Windows temp folder's files older than a week, the Windows Update
		// download cache with the service stopped around it, the system
		// drive's recycle bin items deleted over a week ago, and the
		// Delivery Optimization cache). The plan names categories and
		// nothing else: no path, pattern, drive or age. Never a user's
		// documents. No process. High impact on any computer: two
		// approvers, always. Repeating it removes only what has appeared
		// since, so it is repeat-safe; nothing removed can be put back.
		ID: "windows.disk.cleanup", Version: 1, MaxTargets: 1,
		ParamsOK:    func(p map[string]any) bool { return DiskCleanupCategories(p) != nil },
		Risk:        func(int, int) string { return "high" },
		Precheck:    diskCleanupPrecheck,
		Execute:     cleanDisk,
		Interrupted: diskCleanupInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  true,
	},
	{
		// The Linux management worker's first action (0.256, §258,
		// linux.health-check): read this computer's health before anything
		// is ever installed on it — boot id, kernel, uptime, free bytes and
		// inodes on / and /var, whether a package manager holds its lock
		// (read from /proc/locks and its pid files; a lock is never taken,
		// deleted or broken, and no process is signalled), the package
		// database's own read-only check, and the automatic updaters that
		// would compete with a patch. It changes nothing: low risk on any
		// computer, no parameters, one computer per plan. linuxhealth.go.
		ID: "linux.health.check", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:   func(p map[string]any) bool { return len(p) == 0 },
		Risk:       func(int, int) string { return "low" },
		Execute:    linuxHealthCheck,
		Rollback:   Rollback{Kind: RollbackReadOnly},
		Repeatable: true,
	},
	{
		// Scan the packages (0.259, §261, linuxpkgs.go): detect, scan, sign
		// and post rem0te-linux-scan/1. Its preview mode then simulates the
		// named packages at their versions and returns the exact
		// rem0te-linux-txn/1 an approval will bind; its verify mode reads
		// the package database for named versions. It changes no package:
		// low risk, one computer.
		ID: "linux.packages.scan", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:   linuxScanParamsOK,
		Risk:       func(int, int) string { return "low" },
		Precheck:   needLinuxPkgs,
		Execute:    linuxPackagesScan,
		Rollback:   Rollback{Kind: RollbackReadOnly},
		Repeatable: true,
	},
	{
		// Refresh the repository metadata (0.259, §261), repository by
		// repository; a failed refresh is never reported as clean. Changes
		// no package: low risk, one computer.
		ID: "linux.packages.refresh", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:   func(p map[string]any) bool { return len(p) == 0 },
		Risk:       func(int, int) string { return "low" },
		Precheck:   needLinuxPkgs,
		Execute:    linuxPackagesRefresh,
		Rollback:   Rollback{Kind: RollbackNone},
		Repeatable: true,
	},
	{
		// Download only (0.259, §261): stage exactly an approved
		// download-only manifest in the package manager's cache, after the
		// preflight and a re-simulation that must match it. Nothing is
		// installed. High risk (two approvers): the signed plan has two
		// tiers and the programme's "medium" is folded up, never down.
		ID: "linux.packages.download", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:          linuxTxnParamsOK(true),
		Risk:              func(int, int) string { return "high" },
		Precheck:          needLinuxPkgs,
		Execute:           linuxPackagesTxn("download"),
		InterruptedResult: linuxTxnInterrupted("download"),
		Rollback:          Rollback{Kind: RollbackNone},
		Repeatable:        true,
	},
	{
		// Install exactly an approved manifest (0.259, §261): preflight
		// (lock, disk and inodes, package database, competing updater),
		// holds, a re-simulation that must match the manifest or it is
		// refused transaction_changed, the pinned versions through the
		// adapter's argv (never a shell, never killed), then the package
		// database must show every approved version: the exit code alone
		// never succeeds. High risk on any computer (two approvers). Not
		// repeatable from the same plan: a second install is previewed and
		// approved again.
		ID: "linux.packages.install", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:          linuxTxnParamsOK(false),
		Risk:              func(int, int) string { return "high" },
		Precheck:          needLinuxPkgs,
		Execute:           linuxPackagesTxn("install"),
		InterruptedResult: linuxTxnInterrupted("install"),
		Rollback:          Rollback{Kind: RollbackNone},
		Repeatable:        false,
	},
	{
		// Restart named systemd services (0.261, §263,
		// pm.linux-services-restart): `systemctl try-restart <unit>` for each
		// unit the plan names that this computer's own detection still lists
		// as needing a restart, and only if it is running; never a stopped
		// unit started, never a unit outside linuxpkg.RestartableUnit, never
		// without systemd. Each is checked active afterwards. The contract
		// calls it medium risk; the catalog has two levels, so it is high
		// (two approvers), the stricter of the two. linuxreboot.go.
		ID: "linux.services.restart", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:    servicesRestartParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    servicesRestartPrecheck,
		Execute:     servicesRestart,
		Interrupted: servicesRestartInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  true,
	},
	{
		// Reboot after a warning (0.261, §263, pm.linux-reboot): `shutdown
		// -r +N <fixed message>`. Only when this computer says a reboot is
		// required now (basis "required"; unknown is never required) or
		// when people authorized it (basis "authorized", signed). Refused on
		// a container and on a Proxmox VE node, without systemd, while a
		// shutdown is pending or an earlier reboot is unchecked; deferred
		// while anyone is logged in unless the plan says otherwise. High
		// risk: two approvers. linuxreboot.go.
		ID: "linux.reboot", Version: 1, MaxTargets: 1, Linux: true, MaxWindow: 4 * time.Hour,
		ParamsOK:    linuxRebootParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    rebootPrecheckLinux,
		Execute:     rebootLinux,
		Interrupted: rebootLinuxInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  false,
	},
	{
		// Discover this Proxmox VE node (0.275, §278, pve.go): its cluster
		// (membership, votes, QDevice), HA, Ceph, guests and running
		// migrations and backups, read with pvesh, pvecm, ha-manager and
		// ceph in fixed argv, posted as the signed rem0te-pve-discovery/1.
		// It changes nothing: low risk.
		ID: "linux.pve.discover", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:   func(p map[string]any) bool { return len(p) == 0 },
		Risk:       func(int, int) string { return "low" },
		Precheck:   pvePrecheck,
		Execute:    pveDiscover,
		Rollback:   Rollback{Kind: RollbackReadOnly},
		Repeatable: true,
	},
	{
		// One step of a rolling maintenance (0.275, §279, internal/pve
		// maint.go): enter (HA maintenance mode, guests moved per the
		// signed policy, a bounded wait until nothing runs on the node) or
		// exit (the node back, Ceph recovered, quorum and HA sound, then
		// maintenance mode off and moved guests moved back). Each step
		// discovers first and refuses on any failed safety rule. High risk
		// and never direct: it always carries two approvers.
		ID: "linux.pve.node.maintenance", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:   pveStepParamsOK,
		Risk:       func(int, int) string { return "high" },
		Precheck:   pveNeverDirect,
		Execute:    pveNodeStep,
		Rollback:   Rollback{Kind: RollbackInverse, Via: "linux.pve.node.maintenance"},
		Repeatable: false,
	},
	{
		// Reboot a Proxmox VE node (0.275, §279): only in HA maintenance mode
		// with nothing running on it and quorum without it, a warned
		// shutdown -r with linuxpkg's fixed message. High risk, never
		// direct, a four-hour window.
		ID: "linux.pve.node.reboot", Version: 1, MaxTargets: 1, Linux: true, MaxWindow: 4 * time.Hour,
		ParamsOK:   pveRebootParamsOK,
		Risk:       func(int, int) string { return "high" },
		Precheck:   pveNeverDirect,
		Execute:    pveNodeReboot,
		Rollback:   Rollback{Kind: RollbackNone},
		Repeatable: false,
	},
	{
		// LXC Method B (0.275, §280): scan, preview or verify the packages of
		// one container this node hosts, through pct exec of the package
		// library's own tools. Only a running, unlocked, non-template
		// container whose fingerprint matches, never one with the worker
		// inside it (Method A). Reads only: low risk.
		ID: "linux.pve.ct.packages.scan", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:   pveCTScanParamsOK,
		Risk:       func(int, int) string { return "low" },
		Precheck:   pvePrecheck,
		Execute:    pveCTPackages,
		Rollback:   Rollback{Kind: RollbackReadOnly},
		Repeatable: true,
	},
	{
		// LXC Method B (0.275, §280): install exactly one approved manifest in
		// one container, re-simulated inside it first (transaction_changed
		// otherwise) and never one that names a kernel: a container shares
		// its node's kernel. High risk.
		ID: "linux.pve.ct.packages.install", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:   pveCTInstallParamsOK,
		Risk:       func(int, int) string { return "high" },
		Precheck:   pvePrecheck,
		Execute:    pveCTInstall,
		Rollback:   Rollback{Kind: RollbackNone},
		Repeatable: false,
	},
	{
		// Restart one container (0.275, §280): `pct reboot <ctid> --timeout
		// 120`, never its node, never a stopped container started. High risk.
		ID: "linux.pve.ct.restart", Version: 1, MaxTargets: 1, Linux: true, MaxWindow: 4 * time.Hour,
		ParamsOK:   pveCTRestartParamsOK,
		Risk:       func(int, int) string { return "high" },
		Precheck:   pvePrecheck,
		Execute:    pveCTRestart,
		Rollback:   Rollback{Kind: RollbackNone},
		Repeatable: false,
	},
	{
		// A snapshot before patching (0.276, §282, internal/pve snapshot.go):
		// `pct snapshot` or `qm snapshot` of one guest on this node, under
		// a name of the form rem0te-g<generation>-<n>, never over an
		// existing one, never of a template or a locked guest, and verified
		// in the node's own snapshot list. It adds a recovery point; nothing
		// rolls back, deletes or restores. High risk: a snapshot fills a
		// thin pool, and a full pool stops every guest on it.
		ID: "linux.pve.snapshot", Version: 1, MaxTargets: 1, Linux: true, MaxWindow: 4 * time.Hour,
		ParamsOK:   pveSnapshotParamsOK,
		Risk:       func(int, int) string { return "high" },
		Precheck:   pvePrecheck,
		Execute:    pveSnapshot,
		Rollback:   Rollback{Kind: RollbackNone},
		Repeatable: false,
	},
	{
		// Rotate the RustDesk permanent password (0.309, §313,
		// linuxrustdesk.go): drawn here, escrowed to the portal's key before
		// anything changes, applied with `rustdesk --password <pw>` only.
		// High risk: two approvers unless the customer's policy signs Linux
		// actions directly, as for the other Linux actions.
		ID: "linux.rustdesk.rotate", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:          rustdeskRotateParamsOK,
		Risk:              func(int, int) string { return "high" },
		Precheck:          rustdeskRotatePrecheck,
		Execute:           rotateRustdeskLinux,
		InterruptedResult: rustdeskRotateInterrupted,
		Rollback:          Rollback{Kind: RollbackNone},
		Repeatable:        true,
	},
	{
		// Run one approved script-library version on Linux (0.309.1, §258
		// exception, linuxscript.go): a POSIX sh script with no parameters,
		// its bytes checked against the signed SHA-256 and handed to
		// `/bin/sh -s` on stdin. High impact: two approvers, never the
		// script's own authors. One computer per plan.
		ID: "linux.script.run", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:    linuxScriptParamsOK,
		Risk:        func(int, int) string { return "high" },
		Precheck:    linuxScriptPrecheck,
		Execute:     runLinuxScript,
		Interrupted: scriptInterrupted,
		Rollback:    Rollback{Kind: RollbackNone},
		Repeatable:  false,
	},
	{
		// Install one package that is not installed, at exactly the signed
		// edition (0.315, pm.linux-new-package-install, linuxsoftware.go;
		// changed in 0.315.0 at the owner's decision of 2026-12-28). New
		// packages only: its simulation may add dependencies and nothing
		// else. Never a kernel, infrastructure, RustDesk or Rem0te package.
		// High impact, two approvers, never direct, one computer.
		ID: "linux.software.install", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:          linuxSoftwareParamsOK,
		Risk:              func(int, int) string { return "high" },
		Precheck:          linuxSoftwarePrecheck,
		Execute:           linuxSoftware("install"),
		InterruptedResult: linuxSoftwareInterrupted("install"),
		Rollback:          Rollback{Kind: RollbackInverse, Via: "linux.software.uninstall"},
		Repeatable:        true,
	},
	{
		// Remove one installed package at exactly the signed edition, and
		// nothing else (0.315, linuxsoftware.go): a package another depends
		// on, one the package manager calls essential or required, and the
		// protected ones are refused. High impact, two approvers, never
		// direct, one computer.
		ID: "linux.software.uninstall", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:          linuxSoftwareParamsOK,
		Risk:              func(int, int) string { return "high" },
		Precheck:          linuxSoftwarePrecheck,
		Execute:           linuxSoftware("remove"),
		InterruptedResult: linuxSoftwareInterrupted("remove"),
		Rollback:          Rollback{Kind: RollbackInverse, Via: "linux.software.install"},
		Repeatable:        true,
	},
	{
		// Reinstall RustDesk from the signed release (0.315.1,
		// ra.linux-reinstall, linuxrustdeskreinstall.go; changed in 0.315.1 at
		// the owner's decision of 2026-12-28): the version and package digest
		// the plan names must be what the signed posix/rustdesk.txt says now;
		// the package is kept only with that digest and installed with the
		// package library's fixed argv; then a new password is drawn,
		// escrowed and set. High impact, two approvers, never direct.
		ID: "linux.rustdesk.reinstall", Version: 1, MaxTargets: 1, Linux: true,
		ParamsOK:          rustdeskReinstallParamsOK,
		Risk:              func(int, int) string { return "high" },
		Precheck:          rustdeskReinstallPrecheck,
		Execute:           reinstallRustdeskLinux,
		InterruptedResult: rustdeskReinstallInterrupted,
		Rollback:          Rollback{Kind: RollbackNone},
		Repeatable:        true,
	},
}

func needMaint(_ *Plan, o Options) *Result {
	if o.Maint == nil {
		return &Result{Outcome: "failed", Reason: "no_maintenance", Detail: "this agent cannot perform maintenance actions"}
	}
	return nil
}

// MaxRingTargets is the most computers one signed patch plan (one ring) may name.
const MaxRingTargets = 25

func Lookup(id string, version int) *Action {
	for i := range catalog {
		if catalog[i].ID == id && catalog[i].Version == version {
			return &catalog[i]
		}
	}
	return nil
}

// Supported is what the heartbeat reports, as "id@version": the Windows
// agent's actions (0.256: the Linux worker's are SupportedLinux).
func Supported() []string {
	out := make([]string, 0, len(catalog))
	for _, a := range catalog {
		if !a.Linux {
			out = append(out, a.ID+"@"+itoa(a.Version))
		}
	}
	return out
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
