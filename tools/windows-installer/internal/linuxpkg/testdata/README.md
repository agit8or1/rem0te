# linuxpkg fixtures: where each file came from

Each directory is one machine (`debian12`, `rocky9`, …) or a scenario that overlays its parent (`debian12/locked`).
`fixture.json` lists the allowlisted tools present, `statfs` and inode values, and, for each exact argv the library
runs, the file holding its output and its exit code. `root/` holds the machine's files. Every fixture's own
`source` field repeats what is said here for it.

## Recorded from the official images

These files were read out of the images' layers (downloaded from Docker Hub by digest, amd64; no container was run)
and copied byte for byte:

| Fixture | Image (amd64 manifest) | Files |
|---|---|---|
| `debian12` | `library/debian:12`, `sha256:33fc44453a598baa52b37ff6508fda79efcf6a2accca7c211eb59251ced5c300` | `usr/lib/os-release`, `etc/apt/sources.list.d/debian.sources` |
| `ubuntu2404` | `library/ubuntu:24.04`, `sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a` | `usr/lib/os-release`, `etc/apt/sources.list.d/ubuntu.sources`, `etc/apt/apt.conf.d/*` |
| `ubuntu2204` | `library/ubuntu:22.04`, `sha256:9040fa528ca1bf83869d9572c53fa2047335e980ac5606774b369d3363d97591` | `usr/lib/os-release`, `etc/apt/sources.list` |
| `rocky9` | `rockylinux/rockylinux:9`, `sha256:7b2eba7b6bf1c5c93f343c5f03a582e4e32ffd7c19187010c6aa2a848bce295a` | `usr/lib/os-release`, `etc/dnf/dnf.conf`, `etc/dnf/protected.d/*`, the five `rocky*.repo` files |
| `alma9` | `library/almalinux:9`, `sha256:1a53e1f464e0c45e33fa151792506425d07daed052ede38b106a3926f1a73019` | `usr/lib/os-release`, `etc/yum.repos.d/*` |
| `fedora45` | `library/fedora:45`, `sha256:53d138f25f6738257c78553d51369b662efc0e0eb1cd1556a2fe0ad5a115be88` | `usr/lib/os-release`, `etc/dnf/dnf.conf`, `etc/dnf/protected.d/*`, `usr/share/dnf5/libdnf.conf.d/*` |
| `leap156` | `opensuse/leap:15.6`, `sha256:ca2942f9510c3e30fd322017782cdf6c067b2183dd7d56b39d0c697a9808ce2a` | `usr/lib/os-release`, five `etc/zypp/repos.d/*.repo` files |
| `alpine325` | `library/alpine:3.25`, `sha256:4982316723c1242097cdb63f1362899011d8f95168da8a619a774453b7d9e1c1` | `usr/lib/os-release`, `etc/apk/repositories` |

## Transcribed, not recorded

**Every command's output (`out/`) is transcribed by hand** from the tools' documented output formats: `apt-get -s`,
`apt-cache policy` and `show`, `apt-mark`, `dpkg-query`, `needrestart -b`; `dnf`/`dnf5` `repoquery`,
`updateinfo list` / `advisory list`, the `--assumeno` transaction table, `needs-restarting`; `zypper --xmlout`
`list-updates`, `list-patches`, `install --dry-run`, `info -t patch`, `needs-rebooting`, `ps -sss`; `apk list`,
`apk policy`, `apk upgrade --simulate`. So are the machine files not listed above (`/proc`, `/sys`, `/run`, caches,
locks, `world` and `versionlock` entries, `corosync.conf`), the Proxmox VE node (`proxmox8`; there is no Proxmox
lab), CentOS 7 and the unknown distribution. No machine was scanned to make them, and the host that wrote them has
no package manager of these distributions it could run.

They are evidence that the parsers read the formats as documented, not that the formats are what each version
prints. The real-distro job (`.github/workflows/linux-packages.yml`) runs the library against the real package
managers and keeps every command it ran (argv, exit code, stdout, stderr) as the `linuxpkg-real-<image>`
artifact's `record/`; replacing these transcriptions with those recordings is roadmap item
`pm.linux-pkg-recorded-fixtures`.

## Version-ordering vectors (`vectors/`)

Rem0te's own cases, written for this library (0.257): `dpkg-version.txt`, `rpm-vercmp.txt`, `rpm-evr.txt` and
`apk-version.txt`. Each case states one fact about a documented ordering rule (tilde, caret, epoch, release, digit
versus letter segments, apk's suffixes and `-rN`, the version grammars), in our own format and our own selection.
Each file's header names the documentation its rules come from (Debian Policy 5.6.12 and deb-version(7); rpm.org's
version comparison and the Fedora Packaging Guidelines; Alpine's APKBUILD reference, apk-package(5) and
apk-version(8)). No project's test file, test case list or code is copied: the owner's policy denies strong
copyleft, and the repository is MIT.

## The worker's transaction scenarios (0.259)

`debian12/worker` and its scenarios (`changed`, `dep-added`, `held`, `installed`, `locked`, `pm-fails`,
`verify-wrong`) drive the worker's preview, install, download and verification (`txnrun_test.go`, the worker's
bridge tests and `apps/api/scripts/e2e-linux-packages.mjs` through `rem0te-action-sim linux-worker -pkg-fixture`).
**Their command output is transcribed by hand** from APT 2.6 and dpkg 1.21's documented formats (`apt-get -s`,
`apt-get install` and `--download-only`, `apt-cache policy` and `show`, `dpkg-query`), like the rest of this
directory: openssl and libssl3 from 3.0.14-1~deb12u2 to 3.0.15-1~deb12u1. Nothing was installed to make them.
`debian12/worker/software` and `software/remove` (0.315, `pm.linux-new-package-install`) drive `linux.software.install@1` and
`uninstall@1` (`pkgchange_test.go`, `e2e-linux-packages.mjs`): htop 3.2.2-2 with one new dependency, curl (which would upgrade
libssl3), an edition the repository lacks, and removing docker-ce-cli and libssl3 (openssl depends on it). **Transcribed by
hand** from APT 2.6 and dpkg 1.21's documented formats; nothing was installed or removed to make them.
`*/root/var/cache` are repository caches the scans read (the library's `cacheHas`); `.gitignore` here re-includes
them, because the root `.gitignore`'s `cache/` rule kept them out of 0.257's commit.

