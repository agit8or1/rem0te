# Linux package management (library)

Rem0te 0.257 adds the part of the Linux management worker that reads and drives a Linux computer's package manager:
the Go library `tools/windows-installer/internal/linuxpkg`. It is a **library**. Nothing in 0.257 calls it from an
action, and nothing in it installs anything by itself: the install and download-only functions only *build* a
command, and the worker decides whether to run it after re-simulating the approved transaction. The actions that use
it (`linux.packages.scan@1`, `refresh@1`, `download@1`, `install@1`) arrive with the next release batch.

The read-only Linux agent is unchanged: it still reports inventory and never acts.

## What it detects

| Fact | Where it comes from | When it cannot tell |
|---|---|---|
| Distribution, version, codename, family | `/etc/os-release`, then `/usr/lib/os-release`, read as data (never sourced) | `unsupported_environment`, with the reason |
| Architecture | `uname -m` | `unknown` |
| Virtualization | `systemd-detect-virt --container` and `--vm` when installed; otherwise PID 1's `container=`, `/run/systemd/container`, `/.dockerenv`, `/proc/self/cgroup` and the DMI vendor | `unknown`, and *container* is null |
| Privileged or unprivileged LXC | `/proc/self/uid_map`: uid 0 mapped to the host's uid 0 is privileged | null |
| Proxmox VE node | `pveversion` and `/etc/pve`, read only; the cluster name from `/etc/pve/corosync.conf` | not a Proxmox node |
| Package manager and version | the allowlisted binaries: APT/dpkg, DNF 5 (its own binary, or `dnf --version` saying 5), DNF 4, Zypper, APK | `no_package_manager` |

Debian, Ubuntu, RHEL and its rebuilds (Rocky, AlmaLinux), Fedora, SLES, openSUSE Leap and Alpine are recognised,
by `ID` or `ID_LIKE`. Anything else, `yum` without DNF (RHEL and CentOS 7), a package manager that does not belong to
the family, or a Proxmox node without APT is reported as a limitation with its reason. Nothing is guessed past it.

## What each package manager gives

| | APT (Debian, Ubuntu, Proxmox VE) | DNF 4 (RHEL 8/9 family) | DNF 5 (Fedora 41+) | Zypper (Leap, SLES) | APK (Alpine) |
|---|---|---|---|---|---|
| Refresh | `apt-get update` | `dnf makecache --refresh` | `dnf5 makecache --refresh` | `zypper refresh` | `apk update` |
| Upgradable list | `apt-get -s dist-upgrade` | `dnf repoquery --upgrades` | `dnf5 repoquery --upgrades` | `zypper list-updates` | `apk list --upgradable` |
| Security | partial: the candidate's archive (`-security`, `Debian-Security`), or a newer-than-installed version in a security pocket | `updateinfo list --security` with severity and CVEs | `advisory list --security` with severity and CVEs | `list-patches --category security` with severity and CVEs | **none**: always unknown |
| Holds and pins | `apt-mark showhold`, pin priorities from `apt-cache policy` | the versionlock list; `excludepkgs` / `exclude` (0.300) | `versionlock.toml`; `excludepkgs` / `exclude` (0.300) | `/etc/zypp/locks` | `/etc/apk/world` entries with a version or `@tag` |
| Simulation | `apt-get -s` | `dnf --assumeno` | `dnf5 --assumeno` | `zypper --dry-run` (XML) | `apk upgrade --simulate` |
| Version selection | yes | yes | yes | yes | **no** (it would pin the version in `world`) |
| Download only | yes | yes | yes | yes | **no** |
| Reboot needed | `/run/reboot-required`, then `needrestart`, then the kernel | `needs-restarting -r`, then the kernel | `dnf5 needs-restarting -r`, then the kernel | `/run/reboot-needed`, `zypper needs-rebooting`, then the kernel | the running kernel against the newest in `/lib/modules` |
| Services to restart | `needrestart -b` | `needs-restarting -s` | `dnf5 needs-restarting -s` | `zypper ps -sss` | unknown |
| Package database check | `dpkg --audit` | `rpmdb --verifydb` | `rpmdb --verifydb` | `rpmdb --verifydb` | unknown |

Every update carries its installed and candidate version, repository, origin, download size where the package
manager reports one, security, severity, CVEs and advisories, and four flags: **kernel**, **essential** (dpkg's
`Essential: yes` or `Priority: required`; Alpine's base), **held**, and **protected**. Protected means
infrastructure: the package manager itself and the bootloaders everywhere, DNF's protected packages and SUSE's base
patterns, and on a Proxmox VE node `proxmox-ve`, `pve-*`, `proxmox-*`, `libpve-*`, the Proxmox kernels, Ceph, ZFS and
LVM. A protected package is never skipped silently; it makes an install high risk.

## Unknown is never clean

A security status, severity, reboot need or list of services that cannot be read is **null**, and the scan's
errors say why. Alpine's repositories publish no security metadata, so every Alpine update's security is null. A DNF
or Zypper repository that publishes no `updateinfo` gives null for its updates; an APT candidate from a repository
with no security pocket (a vendor's, Proxmox's) gives null. The security-only filter keeps only updates *known* to be
security updates and counts the unknown ones separately, so a caller can never mistake them for "not security". A
container's reboot state is its host's kernel, so it is null there.

## Transactions

A simulation becomes a **`rem0te-linux-txn/1` manifest**: the target, package manager, distribution, architecture,
every operation (upgrade or new dependency) with its versions, the repositories they come from and whether those
repositories check signatures, removals, and whether a kernel is involved. It is canonical JSON (keys sorted, arrays
in a fixed order) with `manifestSha256` over it. Two manifests are compared operation by operation; a version, a new
dependency or a repository that changed is listed. Before an install the worker simulates again and refuses with
`transaction_changed` if anything differs, so a new authorization is needed.

A simulation that would **remove** any package is refused, and so is one that would downgrade, reinstall, or change
an architecture or vendor. The install command names only the approved upgrades at their simulated versions
(`apt-get --no-remove … --only-upgrade`, `dnf upgrade` of exact NEVRAs, `zypper install name=edition`, `apk upgrade`
by name), so new dependencies stay marked as automatically installed. APT keeps every changed configuration file
(`--force-confold`); package signature checks stay as each repository configures them.

### Running a transaction (0.259)

From 0.259 the library also runs the worker's transactions (`txnrun.go`, [Linux updates](linux-updates.md#signed-package-actions-0259)):

- **Preview** simulates the named packages at their versions and returns the manifest; a package that now resolves
  to another version is refused (`candidate_changed`), and a held package is never previewed.
- **Execute** (install or download-only) verifies the approved manifest's hash and computer, then runs the preflight
  in the programme's order (lock, waited for a bounded time and then refused `pm_locked`; disk and inodes against the
  download size; package-database health; a competing updater), refuses a package held since the approval
  (`package_held`), **re-simulates** and compares (`transaction_changed`, nothing runs), runs the adapter's install or
  download argv with the bandwidth limit where the package manager has one (`bandwidth.go`: APT
  `Acquire::http(s)::Dl-Limit`, DNF `throttle`; Zypper and APK say "not supported"), and reads the package database
  again (`installed.go`): success is every approved version installed, never the exit code alone.
- **A command that changes packages is never killed.** `ExecRunner` gives it no timeout and detaches it from the
  caller's cancellation, so a closing window or a stopping worker lets it finish.
- **Refresh** reports each repository (`refreshrepos.go`): APT's `Hit`/`Get` lines are read as read, `Err`/`Failed
  to fetch` as failed, and an error line naming no repository is kept as "(unattributed)". A failed refresh is never
  clean.
- **Interrupted** describes the computer after a transaction the worker stopped in, and names a recovery procedure
  ([Recovery](linux-updates.md#recovery)). It runs no repair.

## Safety rules

- **No shell.** Every command is an executable from a compiled-in list of absolute paths, accepted only as a
  root-owned file nobody else can write, with arguments that are fixed words or validated values. Package names,
  versions and Proxmox container ids follow fixed patterns; anything else is refused before a command is built.
- **A forced environment**: `LC_ALL=C`, `DEBIAN_FRONTEND=noninteractive` and a fixed `PATH`; only the proxy variables
  come from the worker's own service. An install also sets `NEEDRESTART_SUSPEND=1`, so services are not restarted
  behind the technician's back; restarting them is its own action.
- **Locks are looked at, never taken.** The dpkg, APT, rpm, DNF, Zypper and APK locks are probed through
  `/proc/locks` and PID files. Nothing deletes a lock file or stops a process. A lock that cannot be read is
  *unknown*, which stops an install like a held one.
- **Before an install**: at least 512 MiB free on `/`, 512 MiB plus twice the download in `/var`, and 10,000 free
  inodes (where the filesystem counts them); a healthy package database; and no competing automatic updater running
  (unattended-upgrades, the APT timers' services, dnf-automatic, PackageKit, transactional-update, YaST online
  update, a periodic `apk upgrade`). They are reported, never disabled.

## Evidence

- **Unit tests** run in CI on every push (the `installer` job): version comparison against Rem0te's own vectors, written from each
  package manager's documented ordering rules; detection; each adapter over fixtures for security-only filtering, holds, a failed
  refresh, a held lock, too little disk, a refused removal, a dependency that changed between two simulations, a
  minimal container without systemd, and Alpine's unknown security.
- **The fixtures' command output is transcribed** from each tool's documented output, not recorded from a machine.
  The `os-release` files and repository configuration in them are recorded from the official images. The library's
  `testdata/README.md` lists which is which.
- **Real package managers** run in `.github/workflows/linux-packages.yml`: debian:12, ubuntu:24.04, ubuntu:22.04,
  Rocky 9, AlmaLinux 9, Fedora 45 (DNF 5), openSUSE Leap 15.6 and Alpine 3.25, each pinned by digest. Inside each
  throwaway container, as root, the tests refresh, scan, simulate twice, install an older version of a small package
  and then upgrade it through the library's own command, and read the result back from the package database (the
  exit code is not evidence). **This job had not run on GitHub when 0.257 was written.** A container in CI is
  automated testing; it is not a managed machine, so nothing here counts as a lab or production result.
- **The worker's install path** (0.259, `real_worker_test.go`) runs in the same job, in a fresh container of each
  image: a `linux.packages.install@1` plan signed in the container with a key made there goes through the worker's
  verifier and package bridge and is checked against the package database. It reports its own result,
  `linuxpkg-worker-<image>`. **It had not run on GitHub when 0.259 was written either.**
- **The worker's transaction steps** are unit-tested over fixtures (`txnrun_test.go`): the exact manifest, a changed
  version and a new dependency after approval (`transaction_changed`, nothing runs), a held package, too little disk, a
  lock waited for then refused (and one released while waiting), a package manager that fails half way, an exit code 0
  the database contradicts, an interrupted install, a repository failure and security-only filtering.
- **The fixtures' repository caches** (`*/root/var/cache`) were dropped from 0.257's commit by the root `.gitignore`'s
  `cache/` rule, so the DNF 4, DNF 5 and Zypper scans failed their security checks everywhere but the machine that
  wrote them. 0.259 commits them, with a `testdata/.gitignore` that re-includes them.
- **Proxmox VE** is tested only against transcribed output; there is no Proxmox lab.

## Known limits

- APK cannot install a chosen version, so an Alpine install depends on the re-simulation just before it.
- From 0.312 DNF 5's own locks are probed beside the rpm database lock: `/run/dnf/rpmtransaction.lock` and
  `system-repo.lock` in the default persistdir, `/var/lib/dnf` (the paths libdnf5's source names). A persistdir moved
  in `dnf.conf` is not followed (`pm.linux-dnf5-persistdir-lock`), and neither path has been seen held on a real
  Fedora machine.
- `zypper install name=edition` marks an upgraded package as installed by the user (read from zypper's and libsolv's
  source in 0.312; zypper has no command to set the mark back), which changes what a later `zypper rm --clean-deps`
  removes. This stays so: no agent writes to package-manager files (the owner's decision of 2026-12-29,
  `pm.linux-zypper-autoinstalled`).
- From 0.300 DNF's `excludepkgs` and `exclude`, in `[main]` (`dnf.conf` and its drop-ins) and in every repository file,
  are holds of kind `excludepkgs`. A name is held as itself; a pattern with a wildcard (`kernel*`) is each installed package
  it matches (read from `rpm -qa`), so an excluded package not installed here is not listed. A repository's exclude is
  shown even when that repository is disabled. `includepkgs` (the reverse) is not read. Deploy the server before a worker
  that reports the kind: an older server refuses it.
- From 0.300 a download is checked in the cache for each approved package's file (present, regular, not empty); its
  signature is the package manager's to check at install, and a cache moved from its default place reads as missing.
