# Linux updates: inventory, approval rules and approvals

Release 0.258 (*Keel*) adds three things for Linux devices:

- a per-device **update inventory**;
- **approval rules**, which each customer edits from a template;
- **package approvals** that people request and decide.

Release 0.259 (*Plumb*) adds signed actions: **Scan now**, **Refresh
repositories**, **Preview updates**, **Download**, **Install** and **Verify
installation** run on the Linux management worker through approved, signed
plans ([Signed package actions](#signed-package-actions-0259)). Reboots and
scheduling came in later releases.

## Where the inventory comes from

The device page always says which of two sources it shows.

| Source | What it reports | Security metadata |
|---|---|---|
| **The Linux management worker** (signed, opt-in) | A signed `rem0te-linux-scan/1` statement: every available update with its installed and available version, architecture, repository and origin, size, security flag, severity, CVEs and advisories, and whether it is a kernel, essential, held or protected package. It also reports holds, the restart requirement and its mechanism, services to restart, automatic updaters, disk and package-database health, and errors. | Whatever the package manager reports (`full`, `partial` or `none`). If it reports none, every update's security is **not known**. |
| **The read-only agent** (the default install) | Its existing update scan (UPDATE_SCAN), every 12 hours: package name, available version and, for apt and zypper, the installed version. | **Never known.** Security and severity are always empty, and the repository and architecture read `unknown`. The agent's apt `-security` pocket hint is not treated as security metadata. |

A read-only agent scan never replaces a signed inventory, which is
authoritative and goes stale if the worker stops reporting. Read-only agent rows
are **Not managed**: nothing can approve or install them until the worker
reports the device.

### The signed scan statement

The worker signs it with its own device key (generated on the device, never
sent to the server) in the Windows signed agent's envelope
(`rem0te-device-signed/1`, `internal/devsig`), under its own prefix
`rem0te-device-linux-scan-v1\n`, so a Linux scan, a Windows scan and an action
result can never be read as one another.

The worker posts it to `POST /api/v1/linux-updates/scan` as
`{ endpointId, agentSecret, signed }`. The server then:

1. **Authenticates the device secret.** A wrong secret is refused and
   audited (`LINUX_SCAN_REFUSED`, rate-limited).
2. **Binds the statement to this device.** It must name this device's
   endpoint id and its **enrolment identity**: the §210 digest that signed
   plans and approvals use, not a RustDesk ID.
3. **Verifies the signature under the key pinned for that identity**, never
   under the key the statement names. The first verified statement for an
   identity pins its key, audited as `LINUX_SCAN_KEY_PINNED`. This is trust
   on first use, bound to the authenticated device secret.
4. **Refuses a statement signed with any other key** (`scan_key_changed`)
   until someone who may edit the device chooses **Forget the pinned worker
   key** on its Patches tab (audited `LINUX_SCAN_KEY_FORGOTTEN`), which clears
   the inventory so the next signed scan pins its key. Use it only after
   reinstalling the worker.
5. **Refuses a stale or replayed statement:** a scan older than the stored
   one, dated in the future, or more than seven days old. The same statement
   sent twice is acknowledged and stored once.
6. **Bounds every field strictly.** Package names match
   `^[A-Za-z0-9][A-Za-z0-9+._:~-]{0,199}$` and versions match
   `^[A-Za-z0-9.+:~_-]{1,128}$`. The statement carries at most 2,000 updates,
   the same package and architecture may appear only once, and advisory links
   must be https. One field outside the contract refuses the whole statement.

The statement's fields are the programme's contract, `rem0te-linux-scan/1`:
`schema`, `endpointId`, `identity`, `scannedAt`, `bootId`, `uptimeSec`, `os`,
`arch`, `kernel`, `virt`, `proxmox`, `pm`, `refresh`, `updates`, `holds`,
`reboot`, `restartServices`, `autoUpdaters`, `health` and `errors`.
**Unknown is `null`, never `false`.**

## Compliance: unknown is never compliant

A Linux device is **compliant** only when every fact below is known and none
counts against it. Missing information makes it **unknown**, which is not
compliant.

| Reason | State |
|---|---|
| No scan received | unknown |
| The last scan failed or reported errors | unknown |
| The last scan is more than 24 hours old | unknown |
| The repositories could not be refreshed, or whether they were is not known | unknown |
| Security metadata is missing or partial, an update's security is not known, or the inventory is the read-only agent's | unknown |
| Whether a restart is needed is not known | unknown |
| A restart is required | not compliant |
| Security updates are available | not compliant |

Ordinary (non-security) updates alone do not make a device non-compliant.

## CVEs, advisories and backports

Each CVE the scan lists against an update is a **possible match**, never a
confirmed one. The version compared is the one the distribution fixed it in
(the update's), never the upstream version, because distributions backport
fixes. A CVE on the CISA Known Exploited Vulnerabilities list is marked **known
exploited**, only while the KEV feed is on.

Rem0te's distribution advisory feed (OSV.dev, `docs/vulnerabilities.md`),
which might say the installed build already carries a fix, is not read here:
§140 and §149 keep its tables to the feed and the third-party vulnerability
view. Reading it here needs the owner's decision
(`pm.linux-cve-osv-candidates`).

## Approval rules

A customer's rules decide when an update is approved without a person. They
are **edited from a template, never applied by default**; with no rules a
person approves every update. Set them under **Patching → Linux patching**:

| Template | Critical security | Other security | Ordinary |
|---|---|---|---|
| Security first, ordinary updates held a week | 24 hours after first seen | 72 hours | held 7 days |
| A person approves every update | a person | a person | a person |

A rule left blank means a person approves those updates. The rules also
hold:

- **How long a person's approval stands:** 1 to 90 days (14 in the
  templates).
- **Who approves:** anyone who may approve for this customer, or **only its
  Business Owners**. This is a customer-specific approval requirement.
- **A person approves every update:** no rule approves anything for this
  customer.
- **Excluded packages:** never approved, indefinitely or until a date, when
  the rules apply again.
- **Repository rules:** updates from a named repository either always need a
  person (`manual`) or are never approved (`exclude`).
- **An emergency policy:** until a date (at most 30 days ahead), security
  updates are approved this many hours (0 to 24) after they are first seen.

**Never approved by a rule**, whatever the rules say, emergency policy
included:

- kernel updates;
- protected (infrastructure) packages;
- essential packages;
- updates whose security is not known.

A customer requiring a person for every update keeps that under an emergency
policy too.

**Package age** counts from when the server first saw this exact available
version on the device, by the server's clock, never the device's; a new
version starts its own count.

Saving or removing the rules is audited with the rules before and after
(`LINUX_APPROVAL_RULES_CHANGED`). A save over rules someone else changed in
the meantime is refused (`RULES_CHANGED`).

## Requests and approvals

Every update on a device page or in **Pending Linux approvals** has a decision:

| State | Means |
|---|---|
| **Needs approval** | A person must approve it, and the reason is given: no rules, a kernel update, a protected or essential package, security not known, the customer requires a person, or a repository rule. |
| **Waiting for its rule** | A rule approves it at the time shown. |
| **Approved by rule** | Its rule's delay has passed. |
| **Pending approval** | Someone requested it, and someone else must decide. |
| **Approved** | A person approved this exact version, until the date shown. |
| **Denied** / **Deferred** | A person denied it, or deferred it until a date. Both carry a reason. |
| **Excluded** | Excluded by a package or repository rule. |
| **Held on the device** | The package manager holds or pins it. Rem0te respects that. |
| **Not managed** | It was reported by the read-only agent. |

**Who may do what.** Requesting and approving are separate permissions:

| Action | Who |
|---|---|
| Read | Anyone with View devices on the device. |
| Request an approval | `actions:request` on the device. |
| Approve, deny, defer, revoke, set the rules | Approver reach over the whole customer: a Business Owner, the MSP, or a technician whose whole-customer assignment grants `computers:edit` and `actions:request`. If the customer's rules say so, its Business Owners only. |

An API key does none of these.

- **No one approves their own request.** The API refuses it
  (`self_approval`), and a database check refuses an approval whose decider is
  its requester.
- **An approval binds the exact version and repository**, never a later
  version: a newly reported version shows the old approval's version and needs
  a new approval. A request or decision naming any version other than the one
  the device now reports is refused (`version_changed`).
- **Kernel updates are approved separately**, as a kernel approval with kernel
  packages alone.
- **Bulk.** Up to 200 updates on one customer's devices per call, each checked
  on its own; refused ones are listed with why. A device you cannot see refuses
  the whole call.
- **Deny and defer** need a reason. A deferral ends in the future, at most 90
  days ahead, then the rules or a person decide again.
- **Expiry and revocation.** An approval expires after the rules' validity
  (14 days without rules). An approver may revoke an approval, denial, deferral
  or request, with a reason.

Each is audited in the transaction that makes it:

- `LINUX_UPDATE_APPROVAL_REQUESTED`
- `LINUX_UPDATE_APPROVED`
- `LINUX_UPDATE_DENIED`
- `LINUX_UPDATE_DEFERRED`
- `LINUX_UPDATE_APPROVAL_REVOKED`

Each row records the version, the repository, the reason and, for an
approval, who requested it.

An approval records the decision for one exact version. From 0.259 an
install names only approved versions, through a signed plan bound to the exact
transaction that the approval signer signs
([Signed package actions](#signed-package-actions-0259)).

## Signed package actions (0.259)

The Linux management worker (opt-in, `install.sh --worker`,
[connecting](connecting.md)) runs four catalog actions, requested from the
device's **Patches** tab (Linux updates card) or **Patching → Linux patching**.
Each becomes a plan the approval signer signs, and runs only after the worker
verifies the signature, catalog, this computer's endpoint id and enrolment
identity, window, worker build, approvals, signed pause and revocations
(`internal/action`, the Windows agent's verifier). There is no other way to
run them.

| Action | Risk | What it does |
|---|---|---|
| `linux.packages.scan@1`, mode `scan` | low (1 approver) | Detects the system, scans, signs the `rem0te-linux-scan/1` statement and posts it to `POST /linux-updates/scan`. **Scan now.** |
| `linux.packages.scan@1`, mode `preview` | low | Scans, then **simulates** the named packages at their versions and returns the exact `rem0te-linux-txn/1` manifest and its `manifestSha256`. Changes nothing. **Preview updates**, and the first step of **Install selected** and **Install all eligible**. |
| `linux.packages.scan@1`, mode `verify` | low | Scans, then reads the package database for named versions. **Verify installation.** |
| `linux.packages.refresh@1` | low | Refreshes the repository metadata and reports each repository. **Refresh repositories.** |
| `linux.packages.download@1` | high (2 approvers) | Stages exactly an approved download-only manifest in the package manager's cache. **Download.** |
| `linux.packages.install@1` | high (2 approvers) | Installs exactly an approved manifest. **Install.** |

**Why download and install are high.** The programme's contract calls them
medium (high with a kernel or protected package, or on a Proxmox node). A
signed plan has two tiers only, so medium is folded **up**: every download and
install needs two approvers, like a Windows update install. The approval page
still says when a kernel or protected package or a Proxmox node is involved.

### Preview: the exact transaction

The preview is a mode of the scan action, not the install, so it is low risk
and never one flag away from changing anything. The server sends the packages
**eligible now**: in the worker's signed scan, at the reported version,
approved (by a person or a rule), not held and not excluded. The worker
simulates exactly those
(`apt-get -s install --only-upgrade name:arch=version`, `dnf --assumeno
upgrade name-version.arch`, `zypper install --dry-run name=version`,
`apk upgrade --simulate name`), refuses a simulation that would remove a
package, and returns the manifest.

The server checks the manifest's hash, that it names this device and its
enrolment identity and removes nothing, and stores it. The console shows its
operations (installed → new version), new **dependencies**, the repositories
and whether each is signature-checked, the download size, and whether it
touches the kernel.

A preview whose package now resolves to another version than the inventory
showed is refused (`candidate_changed`): scan again.

### Install: the manifest or nothing

An install is requested from a preview, never a package list, and refused
unless every **upgrade** in the manifest is approved now at exactly its
version and none is held or excluded (`NOT_APPROVED`, with the names). New
dependencies are listed and allowed. The approvers sign the plan, which
carries the whole manifest and its `manifestSha256`.

On the device, in order:

1. The manifest must hash to its `manifestSha256` and name this computer and
   its enrolment identity (`manifest_invalid`, `manifest_wrong_device`).
2. **Preflight**, in this order:
   - **The package manager's lock** (from `/proc/locks` and pid files),
     waited for up to ten minutes, then refused (`pm_locked`). **A lock file
     is never deleted and no process is ever signalled.**
   - **Free space and inodes** on `/` and `/var`, against twice the download
     size (`insufficient_disk`, `insufficient_inodes`, `disk_unknown`).
   - **The package database's health** (`dpkg --audit`, `rpmdb --verifydb`;
     `pm_db_unhealthy`).
   - **An automatic updater running now** (`competing_updater_active`).
   The signed pause and the revocations have already been checked by the
   verifier.
3. **Holds.** A package held since the approval is refused (`package_held`):
   a hold is respected, never overridden.
4. **Re-simulation**, compared with the approved manifest: every operation,
   version, repository and its signing, the kernel flag and download-only. Any
   difference refuses with `transaction_changed` and **nothing runs**; the
   console shows what changed and that a new preview and approval are needed.
5. **The package manager** installs the approved versions, pinned, through
   the library's fixed argv (no shell). `bandwidthKBps` is applied where the
   package manager has a limit (APT `Acquire::http::Dl-Limit` and
   `Acquire::https::Dl-Limit`, DNF `throttle`); Zypper and APK have none, and
   the result says so. **A running package manager is never killed**: not by
   a timeout and not when the plan's window closes. The transaction finishes.
6. **Verification.** The install succeeds only when the package database,
   read again, shows every approved version; **the exit code alone never
   makes an install succeed.** The worker then posts a fresh signed scan.

The result carries `manifestSha256`, each package before and after, whether
it was verified (`verifiedBy: "package-db"`), the restart requirement and the
services to restart (as the package manager reports them; null when not
known), and, when it did not finish cleanly, a recovery procedure (below).

| Outcome | Means |
|---|---|
| succeeded | Verified from the package database. |
| refused | Nothing ran: a preflight, a hold or a changed transaction. **Retry safely** previews again. |
| failed | The package manager failed (`package_manager_failed`) or the database does not show every approved version (`verification_failed`). The result names the recovery procedure. |
| uncertain | The worker stopped while the package manager ran (`interrupted`), or the database could not be read afterwards. Never re-run; follow the procedure and reconcile. |

**Download** does the same, but only downloads (`--download-only`). From
0.300 the worker then reads the cache for every approved package's file
(`/var/cache/apt/archives`, `/var/cache/dnf`, `/var/cache/libdnf5`,
`/var/cache/yum`, `/var/cache/zypp/packages`): present, regular, not a link,
not empty. All there: verified (`verifiedBy: "package-cache"`); one missing
fails it (`verification_failed`) despite exit 0. An unreadable cache is said
and left unverified. Signatures are checked at install, which re-simulates. From 0.306 a moved cache is read where configured:
APT `Dir::Cache::archives` (and its parents), DNF `cachedir` (DNF 5
`system_cachedir`), yum `cachedir`, zypp.conf `packagesdir`.

**Retry safely**, offered only after a refused or failed install or
download, makes a **new preview** of the same packages, which needs its own
approval. **Verify installation** scans and reads the package database for
the install's versions.

**One at a time.** A second install or download for a device while one is
awaiting approval or running is refused, as is a second request for the same
manifest (`DUPLICATE_TRANSACTION`).

**Several devices.** **Install all eligible** on **Patching → Linux patching**
makes one preview, plan and exact manifest per device, never a shared one.

### Install or remove a chosen package (0.315)

At the owner's decision of 2026-12-28 (`pm.linux-new-package-install`, §324),
**Install or remove a package** on the card names one package and its exact
edition: a `linux.software.install@1` or `uninstall@1` plan, two approvers
always (never direct), one device. The name and edition are the token rules
above on the portal, the signer and the worker; the kernel, package manager,
bootloaders, init system, C library, Proxmox VE platform, RustDesk and Rem0te's
own packages are refused. The worker refuses an install of a package already
there, a removal at another edition, of an essential, required, protected or
held package, then simulates: an install may add new packages only, a removal
removes the one package and nothing that depends on it; anything else runs
nothing. It runs the package manager's own argv (no shell), keeps configuration
files, and the package database decides success. APK is not offered
(`pm.linux-new-package-install-apk`). Simulated only.

## Recovery

Procedures for a technician to review and run by hand. **The worker never
runs any of them**: no `dpkg --configure -a`, `rpm --rebuilddb`, `zypper
verify` or `apk fix`, never deleting a lock or stopping a process. A result
whose recovery is `interrupted` or `failed` names a section below.

Before anything, on every distribution:

1. **Do not kill a package manager that is still running.** Check with
   `ps -ef | grep -E 'apt|dpkg|dnf|rpm|zypper|apk' | grep -v grep` and wait
   for it to finish. A held lock (`lslocks`, `fuser -v <lock file>`) means
   something is still working.
2. Note what the result says was installed (`before`, `after`, `packages`).
3. After the repair, run **Verify installation** (or **Scan now**) and
   reconcile the action (**Reconcile** on the job) with what you found.

### Recovery: APT

For Debian, Ubuntu and Proxmox VE (`apt`, `dpkg`).

1. `dpkg --audit` lists packages left unpacked or half-configured.
2. If it lists any, review them, then run `dpkg --configure -a`. Answer
   configuration prompts by keeping the installed configuration unless you
   know otherwise (the worker installs with `--force-confold`).
3. Simulate the repair first: `apt-get -s -f install`. If it would **remove**
   anything, stop and investigate; otherwise run `apt-get -f install`.
4. Check the versions: `dpkg-query -W <package>`.
5. Never delete `/var/lib/dpkg/lock*`, `/var/lib/apt/lists/lock` or
   `/var/cache/apt/archives/lock`.

### Recovery: DNF

For RHEL, Rocky, AlmaLinux and Fedora (`dnf`, `dnf5`, `rpm`).

1. `dnf history info last` shows the last transaction and whether it
   finished.
2. `rpmdb --verifydb` checks the database. Only if it fails, copy
   `/var/lib/rpm` (or `/usr/lib/sysimage/rpm`) aside and run
   `rpm --rebuilddb`.
3. `dnf check` lists duplicate packages and broken dependencies. Review
   `dnf remove --duplicates --assumeno` before running it without
   `--assumeno`.
4. Check the versions: `rpm -q <package>`.

### Recovery: Zypper

For SLES and openSUSE Leap.

1. `zypper verify --dry-run` shows what a dependency repair would do. Review
   it; run `zypper verify` only if it removes nothing you need.
2. `rpmdb --verifydb` as for DNF.
3. Check the versions: `rpm -q <package>`; `zypper ps -s` lists services
   using replaced files.

### Recovery: APK

For Alpine.

1. `apk audit --system` lists changed system files.
2. `apk fix --simulate` shows what a repair would do; review it before
   `apk fix`.
3. Check the versions: `apk info -v | grep <package>`.

## Reboots and service restarts (0.261)

Two worker actions change something other than packages, each a signed plan
its approvers approve; the console itself reboots or restarts nothing. Both
are refused without systemd: Rem0te does not guess another init system
(OpenRC on Alpine is not supported, `pm.linux-openrc-restart`).

### Restart services

`linux.services.restart@1` restarts services the latest signed scan listed
(`restartServices`, from needrestart, needs-restarting or `zypper ps`), as
ticked on the device's **Reboot and services** card (**Restart services**).

- **Only listed units.** The portal refuses a unit the scan did not list
  (`UNIT_NOT_LISTED`) and asks for none when the scan could not tell
  (`RESTART_STATE_UNKNOWN`). It never names this worker, the message bus, the
  journal, logind or a unit whose restart ends people's sessions
  (`UNIT_NOT_RESTARTABLE`): a reboot restarts those.
- **On the computer.** The worker re-runs its detection and restarts only
  units it still lists and that are running, with `systemctl try-restart
  <unit>` (never starting a stopped unit). Each is checked with `systemctl
  is-active` twice afterwards; "succeeded" only when every one was active at
  every check.
- **Risk.** Two approvers: the contract's medium is high in a two-level
  catalog until the owner decides (`pm.linux-risk-medium`).

### Reboot

`linux.reboot@1` schedules a reboot after a warning: `shutdown -r +N` with a
fixed message ("Rem0te: this computer restarts in N minute(s) for approved
maintenance. Save your work and log out."). N is the policy's warning, 1 to
240 minutes. No text from a person, a plan or a scan is ever in the message.

| Basis | When |
|---|---|
| **Required** | The latest scan says `reboot.required: true`, and the computer says so again when the plan runs. Unknown (`null`) is never required: the portal refuses to ask (`REBOOT_STATE_UNKNOWN`) and the worker refuses to run it (`reboot_state_unknown`) |
| **Authorized** | People authorize a reboot whatever the detection says. Only where the policy allows it, and the plan still needs its approvers |

**Never through this action:**

- **A Proxmox VE node**, authorized or not. Node reboots belong to rolling
  maintenance (one node per cluster, quorum, HA and migrations checked; batch
  12). Meanwhile reboot a node by hand following Proxmox's procedure.
- **An LXC container**: "restart the container from its host" (through the
  Proxmox host from batch 12).
- **A computer that cannot tell whether it is a container.**

**Deferral.** The reboot waits while anyone is logged in
(`loginctl list-sessions --output=json`, or `who` where loginctl is absent; a
loginctl that fails counts as "someone may be logged in") or while a
technician has a remote support or terminal session open. Deferrals are
counted; at the policy's maximum it **escalates**: the customer's confirmed
email recipients are told, automation stops asking, and the reboot is never
forced. A person may then reboot over logged-in users only if the policy says
so (**After the last deferral, a person may reboot over logged-in users**).

**Loops and duplicates.** One reboot in flight per computer (requested or
scheduled; a database index holds it). The worker refuses while a shutdown is
pending or its previous reboot is unchecked. None inside the policy's cooldown
or past its daily limit: automation stops there, and a person may override
both only explicitly (audited).

### The reboot policy

**Patching → Linux patching → Linux reboot policy**, per customer, from a
template, never applied until saved. With none, nothing reboots on its own and
people ask for and approve every reboot.

| Mode | Meaning |
|---|---|
| Never reboot through Rem0te | Every request is refused |
| Reboot as soon as people authorize it | Either basis; the plan's window starts now (4 hours) |
| Only when the computer says a reboot is required | The required basis only |
| Only when required, inside the install plan's window | The plan's window is the device's install plan's window |
| Only when required, inside a separate reboot window | The next occurrence of the policy's weekly reboot window (the owner's template: Sundays 2–3 AM, America/New_York) |
| Every reboot needs people's approval, never direct mode | Either basis; refused for a customer in direct mode on the approval signer |

It also sets the warning, maximum deferrals, cooldown, daily limit, return
timeout and the services that must be active afterwards, and from 0.301 when a
required reboot is **overdue** (*A required reboot is overdue after*, 12 to
720 hours; 72 when unset or with no policy), which the overview, its
per-customer row and the `reboot_overdue` notice use. Changes are audited
(`LINUX_REBOOT_POLICY_CHANGED`, before and after). A scheduled reboot (the
[maintenance schedule](linux-maintenance.md)'s reboot phase) needs both
windows: the policy's reboot window and the maintenance schedule's; it is
asked for only where they overlap (the owner's decision of 2026-12-29).

### After the reboot

The worker records the boot id and kernel before scheduling the reboot.
Afterwards it runs a read-only scan (no repository refresh), reads each
required service, signs the result with its device key and posts it to
`POST /linux-updates/reboot-check`. The portal verifies it under the key the
first signed scan pinned, and decides itself:

| Check | Fails as |
|---|---|
| The computer reported what it did with the reboot plan | `outcome_unknown` (it took the plan and never answered) |
| The computer came back and reported within the policy's return timeout | `did_not_return` |
| The boot id changed | `boot_id_unchanged` |
| The expected kernel is running (the newest installed one, when the reboot was for a kernel) | `kernel_mismatch` |
| The package database is consistent (`dpkg --audit`, which lists half-configured packages, or `rpmdb --verifydb`) | `pm_db_unhealthy`; `pm_db_unknown` when the check could not run |
| Each required service is active | `unit_not_active`, `unit_not_reported` |

The device card and **Linux reboots** show each reboot's verification in
words.

### Failed reboot recovery

A failed reboot is left for a person; nothing reboots, rolls back or
restarts on its own.

1. Open the device's **Reboot and services** card and read the failure.
2. **Did not come back:** check its console or hypervisor for a boot stuck
   at a disk check, a missing root filesystem or a kernel that does not boot;
   boot the previous kernel if needed.
3. **Boot id unchanged:** the computer did not reboot. Someone may have
   cancelled the shutdown (`shutdown -c`), or another shutdown was pending.
   Check `journalctl -b -1` and `last -x`.
4. **Wrong kernel:** the boot loader chose another kernel. Check the default
   entry (`grub-editenv list`, or `grubby --default-kernel`) and that the new
   kernel's initramfs exists.
5. **Package database:** run `dpkg --audit` (or `rpm --verifydb`) on the
   computer and finish what it lists (`dpkg --configure -a`). Never delete a
   package manager's lock files.
6. **A service not active:** `systemctl status <unit>` and its journal.
7. Then **Record recovery** on the failed reboot with what you found and did.
   It is audited, and the computer may be rebooted again.

## Proxmox VE nodes and containers (0.275)

A Proxmox VE node (its worker discovered itself as one, or its scan says it
runs Proxmox VE) is not installed on from here or a maintenance window:
install and download are refused with `PVE_NODE_NEEDS_ROLLOUT` unless its
cluster's rolling maintenance is at that node's install step, which asks for
the install itself. A device inside a container waits while the container's
node is under maintenance (`HOST_IN_MAINTENANCE`) or changing that container
(`MANAGED_FROM_NODE`). See [Proxmox VE](proxmox.md).

## Overview, report and notices (0.277)

**Patching → Linux overview** (`/patching/linux/overview`) shows every
customer you can see at once (a Platform Admin may narrow it to one): how many
of its Linux devices are compliant, not compliant and **not known** (counted
as not compliant), how many have security updates pending, reboots required,
overdue (required for more than the customer's bound: **72 hours** unless its
reboot policy sets another, from 0.301) or escalated, its
Linux deployment rings running or paused (and paused automatically), its
Proxmox VE rolling maintenance running or halted (where and why), its guests
not recently backed up under a cluster's backup policy, failed steps in the
last seven days and open notices. Below it, the **maintenance calendar** puts
every customer's windows on a 7, 14 or 28 day grid, each on the day it starts
in its own time zone, with any blackout or excluded day that holds it, and the
rolling maintenance in progress.

**The report** has one row per Linux device, scoped like the device list: distribution, package manager, running and newest kernel, last scan and
its source, compliance with its reasons, updates (security, and security not
known), reboot required and since when, and its Proxmox VE node. It is a CSV
or JSON download (*Export CSV*, *Export JSON*) or a **print view**
(`/patching/linux/report`, *Print*). Each is audited (`REPORT_EXPORTED`,
format `csv`, `json` or `print`) before it is sent, or not sent; more than
10,000 devices is refused (choose one customer).

**Notices.** Five things open a customer notice, emailed once to its
confirmed email recipients (Settings → Email) when it opens and closed on the
overview when it clears:

| Notice | Opens | Closes |
|---|---|---|
| Proxmox maintenance halted | a rolling maintenance halts (at once) | resumed, canceled or completed |
| Linux deployment paused | a deployment is suspended by its failure threshold | resumed, canceled or completed |
| A step failed | an install or download failed, ended uncertain or unknown; a container change, a reboot check or a snapshot failed (last 7 days) | a later success of the same kind on the device, or after 7 days |
| Backups not recent | a cluster's backup policy finds a guest missing, old, unverified or not known | every guest is recent again |
| Reboot overdue | required for more than the customer's bound (72 hours unless its reboot policy sets 12–720), or escalated | no longer required |

One notice per subject, not mailed again while open. With no confirmed
recipient it is recorded as told nobody, never as sent; a notifications
containment pause holds the mail. A notice never resumes, reboots or installs. A ClientSt0r ticket per notice
is only proposed ([INTEGRATION_COORDINATION.md](https://github.com/agit8or1/rem0te/blob/main/INTEGRATION_COORDINATION.md), P23).

## What the programme's evidence is (batch 13, final pass)

The Linux patch-management programme (0.256 to 0.277) is built; none of it is
validated on a real machine:

| Evidence | What it covers |
|---|---|
| **Lab-validated** | **Nothing.** No real Linux computer, Proxmox VE node or cluster, container or Proxmox Backup Server has run any of it. |
| **CI containers** | The package library's adapters (APT, DNF 4 and 5, Zypper, APK) against official distribution images in GitHub Actions (0.257's job), which is automated testing, never a managed machine. |
| **Simulated** | Everything else: the worker's own code in the action simulator against recorded or transcribed package-manager output and transcribed `pvesh`, `pvecm`, `ha-manager` and `ceph` output; the portal against scratch databases; mail against a loopback sink. |

Readiness for every Linux and Proxmox item is none, and each says what real
machine it needs (`pm.linux-scan-real-machine`,
`pm.linux-worker-real-distros`, `pm.linux-reboot-real-machine`,
`pm.pve-lab-validation`).

## Routes

| Route | Access |
|---|---|
| `GET /endpoints/:id/linux-updates` | View devices on the device |
| `POST /endpoints/:id/linux-updates/forget-key` | `computers:edit` on the device |
| `GET /linux-updates/pending?businessId=` | View devices; the devices you see |
| `GET /linux-updates/rule-templates` | signed in |
| `GET /linux-updates/rules?businessId=` | the customer in scope |
| `PUT /linux-updates/rules` | approver reach |
| `POST /linux-updates/decisions` | request: `actions:request`; the rest: approver reach |
| `POST /linux-updates/revoke` | approver reach |
| `POST /linux-updates/scan` | the device secret, and a statement signed by the pinned key |
| `GET /endpoints/:id/linux-packages` | View devices on the device: controls (each with its reason), eligible updates, transactions |
| `GET /endpoints/:id/linux-packages/history?name=&arch=` | View devices: per-package history |
| `POST /endpoints/:id/linux-packages/scan`, `/refresh`, `/preview` | `actions:request` on the device (a signed plan through the approval signer) |
| `POST /linux-packages/preview-many` | the same, per device: one plan and one manifest each |
| `GET /linux-packages/transactions?businessId=`, `GET /linux-packages/transactions/:id` | View devices; the devices you see |
| `POST /linux-packages/transactions/:id/install`, `/download`, `/verify`, `/retry` | `actions:request` on the device |
| `POST /endpoints/:id/linux-packages/software` | `actions:request` on the device; a `linux.software.install@1` or `linux.software.uninstall@1` plan, two approvers (0.315) |
| `GET /endpoints/:id/linux-reboot` | `computers:view` |
| `POST /endpoints/:id/linux-reboot` | `actions:request` and higher-risk access on the device; becomes a `linux.reboot@1` plan |
| `POST /endpoints/:id/linux-services/restart` | the same; becomes a `linux.services.restart@1` plan |
| `GET`/`PUT /linux-updates/reboot-policy` | the customer in scope to read; approver reach to change |
| `GET /linux-updates/reboots` | the customer in scope; only the devices you see |
| `POST /linux-updates/reboots/:id/resolve` | approver reach |
| `GET`/`POST /linux-updates/deployments`, `GET /linux-updates/deployments/:id`, `POST …/advance`, `…/pause`, `…/resume`, `…/cancel` | the customer in scope; approver reach to change ([Staged patching, Linux rings](staged-patching.md#linux-rings-0261)) |
| `POST /linux-updates/reboot-check` | the device secret, and a check signed by the pinned key |
| `GET /linux-overview/summary`, `/calendar`, `/notices` | View devices; scoped like the device list (0.277) |
| `GET /linux-overview/report?format=csv\|json[&purpose=print]` | the same; audited before it is sent (0.277) |

## Known limits

- **No real Linux machine has sent a signed scan or run a package action**:
  only the simulator over transcribed APT and dpkg output, and the real-distro
  CI job has not run on GitHub. Readiness is none
  (`pm.linux-scan-real-machine`, `pm.linux-worker-real-distros`).
- **Download and install need two approvers** (`pm.linux-medium-approval-tier`).
- **The package-level result is signed from 0.300** (`pm.linux-txn-result-signature`):
  the worker's signed result statement carries `linuxPackagesSha256`, the
  SHA-256 of the canonical JSON of the `linuxPackages` it reports (before,
  after, packages, verified, the manifest). The portal verifies it under the
  key the first signed scan pinned (never the key the envelope names) and
  recomputes the digest. A bad signature, another job, outcome or identity, or
  different packages is recorded **uncertain** (`result_signature_invalid`),
  never succeeded. From 0.312 (`pm.linux-txn-result-signature-required`) a
  signed statement with no digest (`absent`, a worker before 0.300) is
  recorded **uncertain** too (`result_digest_missing`): no worker before 0.300
  shipped with a Linux package action to a deployed server. A computer with
  no pinned key cannot be checked (`unverifiable`) and is recorded as before;
  the audit row's `packagesSignature` says which.
- **A download is checked for its files, not their signatures** (0.300,
  `pm.linux-download-cache-verify`): a moved cache reads as missing, and the
  signatures are checked at install. Not run on a real machine.
- **No scheduling, rings, restarts or reboots** here: those are their own
  releases.
- **Trust on first use.** The first statement for an enrolment identity pins
  its key, authenticated only by the device secret: anyone holding it before
  the worker first reported could pin their own key (`docs/staged-patching.md`, "Signed results", has
  the same window for Windows).
- **Who may approve** (0.258.1, `pm.linux-approver-capability`): approving,
  denying, deferring, revoking and editing the rules is its own permission,
  *Approve Linux updates* (`patching:approve`), apart from `actions:request`
  and `computers:edit`. Business Owners and the MSP hold it; a Business User
  only when granted. No technician preset produces it, and a technician needs
  it on a whole-customer assignment. A customer's rules can narrow approving
  to its Business Owners. Nobody approves their own request.
- **When an approved update installs** is decided by the device's maintenance
  schedule ([linux-maintenance.md](linux-maintenance.md), 0.260).
- **Pending approvals are not in the header's pending-approvals indicator**
  (`pm.linux-pending-indicator`).
- **No real Linux computer has rebooted or restarted a service through
  Rem0te**: only the simulator against a scratch API, with shutdown,
  systemctl, loginctl and who checked against transcribed output
  (`pm.linux-reboot-real-machine`).
