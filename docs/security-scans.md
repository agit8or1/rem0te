# Security scans

The record of every full scan of this repository: what ran, on what, what each
tool found, and the verdict on every finding. It is for maintainers, and is not
in the in-app docs bundle. The scans that run on every push and pull request are
in [`.github/workflows/security-scans.yml`](../.github/workflows/security-scans.yml)
(invariant §177); this page is where their findings are triaged.

**Secrets are never written here.** A secret-looking finding is named by its
rule, file, line or commit and at most its first four characters.

A clean result means the tool found nothing it looks for. It is not a proof of
security, and nothing below is marked clean that was not scanned.

## What runs where

| Tool | Here (2026-12-10) | CI (`security-scans.yml`) | Blocks CI when |
|---|---|---|---|
| Gitleaks 8.30.1 | Every ref's full history (`--log-opts=--all`) | The pull request's or push's commit range; full history weekly | Any finding but `generic-api-key` |
| TruffleHog 3.100.1 | Every ref's full history, `--no-verification` | Not wired (Gitleaks covers history in CI) | — |
| OSV-Scanner 2.7.1 | Every lockfile (`pnpm-lock.yaml`, `go.sum`) | Same | High or critical with a fixed version |
| `pnpm audit` (pnpm 11.27.0) | `--prod` and full | Not wired (OSV reads the same lockfile) | — |
| Trivy 0.77.0 | `fs`: vuln, secret, misconfig | Same | High or critical vulnerability with a fixed version; high or critical secret |
| Semgrep 1.189.0 | `p/default`, `p/typescript`, `p/nodejs`, `p/golang`, `p/secrets`, `p/github-actions`, `semgrep-rules/nodejs-security.yml`, `--metrics=off` | Same rulesets, digest-pinned image | From 0.195: an unsuppressed error-level result not tagged low or medium confidence, an incomplete run, an unlisted unscanned file, a missing or malformed report (`.semgrep-gate.json` holds the exceptions) |
| govulncheck v1.11.0 | Symbol level, `GOOS=linux` and `GOOS=windows`; binary mode on `dist/windows-installer.exe` (until 0.193) | Symbol level, both GOOS; from 0.193 also binary mode on the Windows agent built as `rem0te-signed-publish` builds it, whose embedded Go version must be the go.mod toolchain | A called vulnerability with a fixed version |
| CodeQL (`security-extended`) | **Not run** (cannot run on this host) | JavaScript/TypeScript, Go (linux and windows builds) | Code scanning's own rules |
| OWASP ZAP 2.17.1 | Baseline of the console and an authenticated active scan of the public API, against a disposable stack (`scripts/dast-zap.sh`) | `dast.yml`, weekly and on demand | A High alert fails the job |
| `systemd-analyze security --offline` | Every unit in `deploy/systemd/` and the release timestamp-refresh unit | Not wired | — |
| `caddy validate` (Caddy 2.11.9) | `deploy/caddy/Caddyfile` | Not wired | — |
| ShellCheck v0.12.0 (from 0.224) | Every tracked shell script and the signed installers and agents (2026-12-16) | Same: `scripts/shell-files.mjs`, the installers built `--from-source` | An error or warning; a run without its file list |
| cargo-audit 0.23.0 (from 0.224) | `apps/launcher/src-tauri/Cargo.lock` (2026-12-16) | Same, against a freshly fetched RustSec database | A vulnerability with a patched version not accepted in `.scan-exceptions.json`; a report with no database or lockfile |
| Bandit 1.9.4 (from 0.224) | Every tracked `*.py` (2026-12-16) | Same, from hash-pinned wheels | Medium or high severity at medium or high confidence; a file it could not parse |
| Ruff 0.17.6 (from 0.224) | Every tracked `*.py`, `ruff.toml`'s rules (2026-12-16) | Same | Any result |
| actionlint 1.7.12 (from 0.232) | Every workflow, with ShellCheck v0.12.0 over each `run:` block (2026-12-17) | Same | Any finding |
| PSScriptAnalyzer 1.25.0 (from 0.232) | The tracked PowerShell and the generated Windows installers and heartbeats, under PowerShell 7.7.1 (2026-12-17) | Same, under the runner's `pwsh` | An Error or ParseError; more Warnings than `.psscriptanalyzer-baseline.json` |
| Dependency review (`actions/dependency-review-action` v5.0.1, from 0.232) | **Not run** (it needs a pull request on GitHub) | Pull requests only: the dependency graph's diff between base and head | A new or changed dependency with a high or critical advisory, any scope |
| clippy (from 0.232; `ci.yml`, `launcher-rust`) | **Not run** (no Rust toolchain or Tauri system libraries on this host) | The launcher crate, `--locked --all-targets`, the runner's stable toolchain | A compile error; more warnings than `apps/launcher/src-tauri/clippy-baseline.json` (none measured yet: any warning) |

Why the gate is drawn there: a secret in a commit cannot be taken back by a
later commit, so it must stop the merge; a high or critical vulnerability with
a fix available is fixable now. A finding with no fixed version, or of medium
severity or lower, is reported to code scanning instead, so that one upstream
advisory with no fix cannot block every merge while it waits.
`generic-api-key` is reported but does not block because it matches any long
random-looking string (fixture ids, hashes, test keys); every one of its 162
historical matches was a false positive. An unreadable report blocks.

## The launcher's Rust dependencies

From 0.197.3 `apps/launcher/src-tauri/Cargo.lock` is committed
(`sec.launcher-cargo-lock`, §190). OSV-Scanner reads it with the other
lockfiles, Trivy finds it in its filesystem scan, and Dependabot's cargo entry
proposes updates against it. Its first scan, 449 crates (tauri 2.13.1,
reqwest 0.12.28, tokio 1.54.2), found nothing. CI's `launcher-rust` job
compiles the crate with `cargo check --locked`, so the lockfile and
`Cargo.toml` cannot drift apart and a cargo update is compiled before it is
merged.

## ShellCheck, cargo-audit, Bandit and Ruff (0.224)

The owner's engineering standards (`ENGINEERING_STANDARDS.md` §5) name
ShellCheck, cargo-audit, Bandit and Ruff among the scanners to use where the
technology is present. All four were missing although the repository ships
each technology: shell is what the release host signs with
(`deploy/release`), what installs the server (`deploy/scripts`) and what a
Linux or macOS customer computer runs (the bootstrap, the signed installers
and the read-only agent they install); the launcher is Rust; the operator's
diagnostics are Python. From 0.224 each is a job in `security-scans.yml`
(§219), and each was run here, checksum verified, before the release.

**What each job reads.**

- *ShellCheck* (`--external-sources --source-path=SCRIPTDIR`, so a command
  is read with the `lib.sh` it sources): the 23 tracked shell scripts that
  `scripts/shell-files.mjs` finds by name or by shebang, the five
  extensionless `deploy/release` commands and the two `deploy/sbin` wrappers
  among them, plus `linux/install.sh` and `macos/install.sh` exactly as
  `build-signed-posix-installers.mjs --from-source` builds them for signing,
  and the read-only agent each installs, cut out of its `REM0TE_AGENT_EOF`
  heredoc byte for byte. ShellCheck writes no SARIF; its rows are in the job
  summary.
- *cargo-audit*: the launcher's `Cargo.lock` (450 crates), JSON for the gate
  and SARIF for code scanning.
- *Bandit* and *Ruff*: every tracked `*.py`: `deploy/scripts/hbbs-probe.py`,
  `deploy/scripts/rem0te-external-check.py` and the three
  `scripts/clientst0r-interop/` scripts. Ruff runs `ruff.toml`'s rules
  (syntax, pyflakes, bugbear, pylint errors), chosen so that a Ruff upgrade
  cannot change what blocks; security rules are Bandit's.

**Exceptions** are one rule on one line, inline (`# shellcheck
disable=SCnnnn # why`, `# noqa: CODE # why`, `# nosec Bnnn # why`), and each
is in `.scan-exceptions.json` with its reason, evidence, scope (tool, rule,
file and how many lines), owner and a review date at most a year ahead.
cargo-audit has no inline form: an advisory it accepts is named there by id
and lockfile. `check-security-invariants.mjs` §219 reconciles the file with
every inline suppression: an unlisted or miscounted one, a stale entry, a
blanket one (`disable=all`, a bare `# noqa` or `# nosec`, `# ruff: noqa`,
any per-file or global ignore in `ruff.toml`) or a passed review date fails
CI, and the finding is triaged again.

### 2026-12-16 — the first run (0.224)

Tree: bf648140 (v0.223.1). On it, with the CI options, the new gates block on
18 ShellCheck findings, one Bandit finding and two Ruff findings; on 0.224 on
none. No finding was a confirmed exploitable vulnerability.

| Tool | Finding | Where | Level | Verdict | What and why |
|---|---|---|---|---|---|
| ShellCheck | SC2337 | `rem0te-signed-setup.sh:165` | warning | **fixed** | The check that the release user is not in the portal's group was `id -nG \| tr \| grep -qx` under `pipefail`: if `grep` matched and exited before `tr` finished writing, the pipeline failed and the refusal was skipped. A race in a security check, not known to have happened (the output is a few bytes). Now one `[[ … == *" $PUB_GROUP "* ]]` over `id -nG`, the same exact-name match. |
| ShellCheck | SC2337 ×2 | `posix-installers.ts:255`, `:511` (the signed `linux/install.sh:206`, `macos/install.sh:228`) | warning | **fixed** | The RustDesk ID check was `echo \| grep -qE` under `pipefail`; a lost race would discard a valid ID. Now `[[ "${CAND}" =~ ^[0-9]{6,15}$ ]]` (bash 3.2 on macOS has `=~`). The signed installers' bytes change with this release, as they do every release. |
| ShellCheck | SC2164 ×3 | `run-e2e.sh:281`, `compat-wire.sh:29`, `compat-agents.sh:42` | warning | **fixed** | These scripts run with `set -uo pipefail` and no `-e`, so a failed `cd` would have run every suite from the wrong directory. `\|\| exit 1`. |
| ShellCheck | SC2337, SC2034 | `dast-zap.sh:116–117` | warning | **fixed** | The readiness loop's `curl \| grep -qE` race and an unused counter: `[[ $(curl …) =~ ^[234] ]]`, `for _ in`. |
| ShellCheck | SC2046 | `rem0te-restore.sh:38` | warning | **fixed** | The backup directory name `$(date +%s)` unquoted; quoted. |
| ShellCheck | SC1090, SC2337 ×2 | `.oss-scanner/start-services.sh:16`, `:28`, `:30` | warning | **fixed** | The OSS scanner's container: a `source=/dev/null` directive on the env file (written when the container is built), and the two `psql \| grep -q` checks read from a here-string. |
| ShellCheck | SC2086 | `run-e2e.sh:384` | info | **fixed** | `PORT="$PORT"`. |
| ShellCheck | SC2034 ×4 | `deploy/release/lib.sh:24`, `:25`, `:51`, `:82` | warning | excepted | Library globals the sourcing commands read (ROOT_KEYS, ROLE_KEYS, DEFAULT_RUSTDESK_API, CONF_FILE). Each command is read with `lib.sh`, so a really unused variable would still be reported there. |
| ShellCheck | SC2043 | `run-e2e.sh:320` | warning | excepted | A loop over one suite, written that way because §194's check reads the line. |
| ShellCheck | SC2337 | `deploy/scripts/install.sh:210` | warning | excepted | The Redis note's `dpkg-query \| grep -q`: §180 holds the line verbatim, and losing the race only skips an informational note. |
| ShellCheck | SC2059 | `rem0te-install-verified.sh:141` | — | excepted (already inline) | Its printf format is the octal escapes `hex2bin` built; now registered. |
| ShellCheck | SC1003 ×2, SC2015 ×2, SC2086, SC2016 | the shipped Linux and macOS agents | info | listed, not changed | Deliberate: `tr -d '"\\'` deletes quotes and backslashes; `(write) && mv \|\| { clean up; }` cleans up when either fails; `$gq` is split into group names on purpose; awk programs are single-quoted. Changing the agent script would change every agent's bytes for no behaviour. |
| ShellCheck | SC2015, SC2016, SC1091 ×3, SC2012 | `rem0te-install-verified.sh:381`, `dast-zap.sh:165`, `install.sh:573`, `:599`, `setup-db.sh:12`, `start-services.sh` | info | listed, not changed | `mkdir && chmod \|\| true` tolerates either failing; a single-quoted Node program; `api.env` exists only on the host; `ls` of PostgreSQL version directories. |
| Bandit | B310 | `rem0te-external-check.py:40` | medium, high confidence | **hardened**, then excepted | `urlopen` also opens `file:` and custom schemes, and nothing checked the scheme of `--portal` or `--signer` (the comment said "https by default"). Not exploitable as written: the operator supplies the origin and a fixed path is appended. `fetch()` now refuses anything but http and https; run with `--portal file:///etc/passwd` it reports *not an http(s) URL* and exits 1. The remaining B310 is `# nosec B310`, registered. |
| Ruff | E401 | `hbbs-probe.py:24` | — | **fixed** | Seven imports on one line, split. |
| Ruff | F401 | `cs_interop_settings.py:4` | — | **fixed** | `from config import settings as _base` was never used; the star import above it already loads the module. Removed, and `F401` taken off the star import's `noqa` (it suppressed nothing). |
| Ruff | F403, F405, E402 ×8 | the ClientSt0r interop scripts | — | excepted (already inline) | A Django settings overlay star-imports ClientSt0r's settings; Django needs `django.setup()` before model imports. Now registered. |
| Ruff | `noqa: S310`, `noqa: BLE001` ×3 | `rem0te-external-check.py` | — | removed | Suppressions of rules `ruff.toml` does not select, so they suppressed nothing; the reasons stay as plain comments. |
| cargo-audit | none | `apps/launcher/src-tauri/Cargo.lock` (450 crates) | — | clean | RustSec database of 2026-12-16 (1654 advisories, commit 34c4348e): no vulnerability and no warning. The gtk-rs GTK3 *unmaintained* advisories (RUSTSEC-2024-0411 to -0420) are withdrawn in that database; `glib` is 0.22.11, past RUSTSEC-2024-0429. |

**Not run here.** The jobs had not run on GitHub when 0.224 was written; the
first run there is the evidence that the downloads, checksums and pip's hash
check work on the runner. ShellCheck, cargo-audit and Ruff ran here from the
same release files the workflow downloads (SHA-256 checked); Bandit from the
same hash-pinned requirements, installed with uv instead of pip (this host
has no pip).

## One register for every scanner's exceptions (0.225)

The engineering standards (§9) ask every retained exception for a
justification, evidence, scope, review date and owner. 0.224's
`.scan-exceptions.json` did that for ShellCheck, Ruff, Bandit and
cargo-audit; from 0.225 (§220) it covers every scanner's exceptions:

| Exception | Where the tool reads it | In the register as | Review date |
|---|---|---|---|
| Inline Semgrep suppression (the `nosemgrep` comment, `: <rule-id> -- <reason>`) | the line itself | `semgrep`, one rule at one file, with how many lines | 2027-06-16 |
| Trivy ignore | `.trivyignore.yaml` | `trivy`, one section (`secrets`, `misconfigurations`, …), id and path | the entry's own `expired_at` (2027-06-10), one date in both files |
| Gitleaks allowlist | `.gitleaks.toml` | `gitleaks`, the allowlist's `description` and the rules it targets | 2027-06-16 |
| Semgrep path ignore | `.semgrepignore` | `semgrepignore`, the pattern exactly | 2027-06-16 |
| Semgrep gate exception | `.semgrep-gate.json` | stays in that file, with `evidence`, `owner` and `review` added to each entry | 2027-06-16 |
| A decipher without a fixed 16-byte GCM tag (0.303, the owner's decision of 2026-12-27; two: SNMPv3 AES-128-CFB in `snmp.ts`, the vendored Connect keystore) | `unit-security-scans.mjs` and §177 | `decipher`, the exact cipher at one file of `apps/api/src`, with how many calls | 2027-06-27 |

**Why the native files stay.** Trivy and Gitleaks read their own formats, and
a field they do not know is either ignored or, in a later release, an
error. So those files are byte-for-byte what they were, and the register
holds the §9 fields beside them, reconciled one to one: an ignore or
allowlist added without its entry fails, and so does an entry whose
exception is gone. `.semgrep-gate.json` is read only by `scan-gate.mjs`, so
its entries simply carry the fields, and `scan-gate.mjs` refuses the file
(and blocks the Semgrep gate) when one is missing or has passed.

**Inline Semgrep suppressions: the least intrusive design that can be
enforced.** The 42 comments keep their present form and their short reason;
none was edited. Putting evidence, owner and a date into each comment would
have rewritten 42 lines of shipped code, the Windows agent's included, and
spread the review dates through the tree. Instead each rule at each file is
an entry with a count, as ShellCheck's are, and the check counts the
comments: a new one without its entry, a miscounted one or a stale entry
fails. The check finds them as Semgrep does: the word after a space, any
case, on any line of any file `.semgrepignore` does not exclude (matched
with git's own ignore rules), Markdown and JSON included, because Semgrep
honours it outside comments too. One naming no rule silences every rule on
its line and is refused as a blanket. That is why this page now writes the
word in backticks: 58 table rows here, a comment in `scan-gate.mjs` and a
roadmap note had been real, if harmless, blanket suppressions of their own
lines.

**What fails, where.** `check-security-invariants.mjs` §219 and §220, in
CI's required `check` job: an entry without a reason (20 characters or
more), evidence, an owner or a valid review date; a review date that has
passed (on the day CI runs) or is more than a year away; a duplicate; any
mismatch between the register and the files. The shared validator is
`governanceProblems()` in `scripts/lib/scan-exceptions.mjs`;
`scripts/lib/scan-exceptions-repo.mjs` gathers the files for both the check
and `unit-security-scans.mjs`. Not changed: what any scanner reads, what
blocks, and every exception's scope. Nothing was dropped or widened, and
Trivy's expiries were not moved.

## Keeping the scanners current (0.226)

Every downloaded scanner is pinned by version and SHA-256 in the `env:` block
of `security-scans.yml`; govulncheck by version (the Go checksum database
checks it at `go install`); Bandit by `.github/bandit-requirements.txt`, every
wheel hash-pinned. Until 0.226 nothing noticed when one fell behind.

**Finding out.** `.github/workflows/scanner-versions.yml`, weekly on Tuesday
and by hand, runs `node scripts/scanner-versions.mjs check --max-behind-days
14`. For each tool it reads the latest stable release upstream (GitHub
releases; for cargo-audit the newest `cargo-audit/v*` tag of the rustsec
monorepo; PyPI for Bandit, yanked and pre-releases left out; the Go proxy
for govulncheck), and every checksum upstream publishes for the pinned
asset. The job fails, with a table in its summary, when:

- a pinned SHA-256 disagrees with GitHub's asset digest or the project's own
  checksums file (the pin no longer matches what upstream serves), or upstream
  publishes no checksum to compare;
- a newer release has been out more than 14 days. A release under seven days
  old is not counted, the same cooldown Dependabot uses here.

It holds `contents: read` and nothing else, opens no issue and changes no
pin; a failed scheduled run notifies the repository's owner. CI's required
`check` job makes no network call for any of this: it runs
`unit-scanner-versions.mjs`, which feeds the same decisions fixtures.

**Updating.** On a branch:

```bash
node scripts/scanner-versions.mjs update trivy            # the latest stable release
node scripts/scanner-versions.mjs update ruff 0.17.7      # or a named one
```

It downloads the release asset, computes its SHA-256 and writes the new
version and hash into `security-scans.yml` only when the hash equals every
checksum upstream publishes for that file. Otherwise it writes nothing and
says which source disagreed. Then: the version in the table at the top of
this page, a changelog entry, and the pull request's own run of the scans,
which installs the new release through the same `sha256sum -c` step.

| Tool | Published checksums the update and check compare |
|---|---|
| Gitleaks | GitHub asset digest; `gitleaks_<v>_checksums.txt` |
| OSV-Scanner | GitHub asset digest; `osv-scanner_SHA256SUMS` |
| Trivy | GitHub asset digest; `trivy_<v>_checksums.txt` |
| Ruff | GitHub asset digest; `<asset>.sha256` |
| ShellCheck | GitHub asset digest only (the project publishes no checksums file) |
| cargo-audit | GitHub asset digest only (the project publishes no checksums file) |
| actionlint (0.232) | GitHub asset digest; `actionlint_<v>_checksums.txt` |
| PSScriptAnalyzer (0.232) | GitHub asset digest only. The same `.nupkg` is what PowerShell Gallery serves; its published SHA-512 `PackageHash` was compared by hand when 1.25.0 was pinned, and matched |
| govulncheck | none here: `go install` checks the Go checksum database |
| Bandit | Dependabot's pip pull request regenerates the wheel hashes from PyPI |

**Bandit** is in `.github/dependabot.yml` as a `pip` entry for `/.github`, one
group so the whole `--no-deps` set moves in one pull request, weekly on
Friday with the seven-day cooldown. The bandit job runs on that pull request
and installs with `--require-hashes`, so a set that does not install or
does not run fails there.

**First run, here, 2026-12-17** (not on GitHub; the scheduled workflow has
not run yet): every pin matched every checksum upstream publishes. OSV-Scanner
2.8.0 (published that day) and Ruff 0.17.7 (six days old) were newer but
inside the cooldown, so nothing was stale. `update` re-run for the pinned
Ruff, ShellCheck and cargo-audit versions downloaded each asset and
reproduced the pinned hash.

## Remediation targets (0.227)

The engineering standards (§9) set remediation targets: critical 48 hours,
high 7 days, medium 30 days, low 90 days. From 0.227 (§222) the clock is kept
in `.scan-findings.json`, and the `remediation` job of `security-scans.yml`
measures every finding against it.

**What is measured, and how severe it counts** (`scripts/lib/findings.mjs`):

| Tool | Finding | Severity |
|---|---|---|
| Gitleaks | a secret by format | critical |
| Gitleaks | `generic-api-key` (an entropy guess) | medium: 30 days to triage it |
| OSV-Scanner | an advisory | CVSS 9+ critical, 7+ high, 4+ medium, else low; none given: high |
| Trivy | a vulnerability, secret or misconfiguration | Trivy's own; UNKNOWN: high |
| govulncheck | a vulnerability the code calls / only imports | high / low |
| Semgrep | a result | `error` high, `warning` medium, else low |
| cargo-audit | a vulnerability / unmaintained, unsound or yanked | high (RustSec seldom scores) / low |
| Bandit | an issue | Bandit's severity |

A finding's id is its tool, rule and where, without the line, the commit or
the installed version, so it keeps one id from run to run and one clock.
When the same finding is reported more severe than recorded, the stricter
target applies from the first date.

**Not measured.** CodeQL (its alerts are in code scanning only), Dependabot
alerts, the weekly DAST run, external audits and anything found by hand:
none passes through `scan-gate.mjs`, and a finding from them is dated only
if someone adds it to the ledger. Nothing here knows whether a vulnerability
is actively exploited, which the standards ask to triage immediately.
ShellCheck and Ruff are not tracked: their blocking results stop the merge,
and their info and style notes are code quality, not vulnerabilities.

**How it runs.** Each tracked job's gate writes what it reported
(`--findings-out`) and keeps it as a `findings-<tool>` artifact for 30 days,
even when the gate fails. The `remediation` job reads them all and fails
when:

- an open finding is past its target and has no valid `finding` exception
  in `.scan-exceptions.json` (`{ "tool": "finding", "finding": "<id>" }` with
  the reason, evidence, owner and review date every exception has);
- a tracked tool sent no report (its findings are unknown, not none);
- on a schedule, by hand or on a push to main: a reported finding is not in
  the ledger yet. On a pull request it is listed, not failed.

**Recording.** On a branch, from a run's artifacts:

```bash
gh run download <run-id> -p 'findings-*' -D /tmp/run-findings
node scripts/findings-ledger.mjs record --findings /tmp/run-findings
```

New findings are dated from that run; an open finding a full run of its tool
no longer reports is marked fixed with that run's time; a fixed finding that
comes back is reopened with its first date kept. Gitleaks on a pull request
or push reads only a commit range, so its runs are partial and mark nothing
fixed; the weekly full-history run does. Give several runs at once and they
are applied oldest first. The age is counted from the first run *recorded*,
so recording late understates it: record from the earliest run that has the
finding.

**Start.** The ledger is empty in 0.227, so the first run on main will fail
with every current finding unrecorded until that run is recorded. As a
preview, OSV-Scanner and Gitleaks were run here on 2026-12-17 with the
workflow's pinned releases (checksum verified) and options, and their
reports passed through `scan-gate.mjs --findings-out`: OSV-Scanner reported
nothing; Gitleaks over the full history reported ten `generic-api-key`
matches, six findings by id, all in test files
(`e2e-posix-verified-install.mjs`, `e2e-windows-verified-install.mjs`,
`unit-posix-verify.mjs`, `unit-windows-verify.mjs`, `unit-posix-verified.mjs`,
`identity_test.go`). They are not triaged here; once recorded, each is due for
triage in 30 days. The other tracked scanners were not run here.

## Per-pull-request checks: actionlint, PSScriptAnalyzer, dependency review, clippy (0.232)

The owner's directive of 2026-12-17 lists what every pull request must check.
Against what already ran, four were missing and applicable: workflow
validation, a linter for the PowerShell the product ships, a review of the
dependencies a pull request changes, and a linter for the launcher's Rust.
From 0.232 (§224) each is a job, or steps of one, with only `contents: read`.

**What each reads, and what blocks.**

- *actionlint* (`security-scans.yml`, job `actionlint`): every tracked
  workflow, given by name (`git ls-files '.github/workflows/*.yml'`), with the
  pinned ShellCheck reading each `run:` block. Any finding blocks. There is
  no `.github/actionlint.yaml` and no `-ignore`: a false positive would get a
  narrowly scoped entry with its reason, owner and review date, as §219's
  register asks, and none was needed. No workflow step runs Python, so
  actionlint's pyflakes pass is off (`-pyflakes=`).
- *PSScriptAnalyzer* (job `psscriptanalyzer`), the default rules at every
  severity, over the five tracked `*.ps1` and this repository's own runner
  (`scripts/psscriptanalyzer.ps1`), and over what the server generates for a
  Windows computer: `scripts/powershell-files.mjs --generated` builds the
  signed installer exactly as the release host does
  (`build-signed-installer.mjs --from-source`, the bytes that are signed),
  the legacy installer with synthetic host, key and token, and the heartbeat
  each one writes, cut from its here-string with the byte-order mark
  `Set-Content -Encoding UTF8` gives it on Windows PowerShell 5.1. An Error or
  ParseError blocks. Warnings are counted, and the count may fall, never
  rise above `.psscriptanalyzer-baseline.json`; a fall is a WARNING asking
  for the baseline to be lowered. Information is counted, not gated. The
  gate also refuses a scan whose file list lacks the bootstrap, `wua.ps1` or
  a generated script, or a report that skipped a listed file. The module is
  the release's `.nupkg`, checksum verified and imported by path; nothing is
  installed from PowerShell Gallery at run time.
- *Dependency review* (job `dependency-review`, pull requests only):
  `actions/dependency-review-action` compares the dependency graph at the
  pull request's base and head (npm, Go, Cargo, pip and Actions: the
  repository's graph lists all five). A new or changed dependency with a
  high or critical advisory blocks, in runtime, development and unknown
  scope; each change's licence is listed in the job summary. From 0.235.1
  (§230), the owner's licence policy of 2026-12-19 is enforced: a new or
  changed dependency under a strong or network copyleft licence blocks.
  Those are GPL-1.0/2.0/3.0, AGPL-1.0/3.0 (every `-only` and `-or-later`
  form, and the deprecated bare ids), SSPL-1.0, OSL-3.0, RPL-1.1/1.5 and
  CPAL-1.0. LGPL, MPL, EPL and every permissive licence (MIT, BSD, Apache,
  ISC, 0BSD and the like) pass. Only what the pull request changes is
  reviewed, so nothing already in the tree is failed. At 0.235.1 the one
  copyleft licence in the tree is LGPL-3.0-or-later (libvips, through sharp),
  which the policy allows. A dependency that must be taken anyway goes in
  the action's `allow-dependencies-licenses`, by purl. Its exception needs
  the justification, evidence, scope, owner and review date of §219, and
  that is a change of its own that names them. It posts no comment (the token is read-only) and looks nothing up
  in OpenSSF Scorecard (no outside service). On a push or a schedule there is
  nothing to compare, and the job says NOT APPLICABLE.
  **It does not repeat the audit job.** `pnpm audit` (ci.yml) and OSV-Scanner
  read the whole tree as it is; dependency review reads only what a pull
  request changes, adds Go, Cargo, pip and Actions to npm in that diff, and
  reports licences, which nothing else here does. A vulnerable dependency
  already on `main` is theirs to report.
- *clippy* (`ci.yml`, job `launcher-rust`, after `cargo test`):
  `cargo clippy --locked --all-targets --message-format=json` with clippy's
  default lints. A compile error blocks. Warnings are counted once each
  (`--all-targets` reports a library warning for every target) against
  `apps/launcher/src-tauri/clippy-baseline.json`, which may fall, never rise.
  That baseline is `null` in 0.232 because clippy could not run here; until
  a run's count is read and recorded with its date, **any warning blocks**:
  an unmeasured baseline is not a clean one. Clippy is the runner's stable
  toolchain's, as `cargo check`'s compiler already is, so a new Rust release
  can bring new lints; they show as a rise, to be fixed or, read and
  justified, recorded.

**One result per check.** Each ends with `scripts/check-result.mjs`, run
whatever happened before it, which writes one of six states to the job
summary and a JSON record (repository, commit, ref, event, run, date, tool
and version, state, detail) kept as the `check-result-<check>` artifact for
30 days:

| State | When |
|---|---|
| PASS | Every step succeeded and the gate passed |
| WARNING | Every step succeeded; nothing blocks, but the gate asks for attention (a baseline that can be lowered) |
| FAIL | The scan or its gate failed |
| UNAVAILABLE | An install step failed: the tool, or what it needs, could not be downloaded, verified or started |
| NOT RUN | A step was skipped or cancelled, or the gate wrote no result |
| NOT APPLICABLE | Not meaningful for this event (dependency review outside a pull request), with the reason |

Only PASS, WARNING and NOT APPLICABLE exit 0. A download that fails its
checksum is UNAVAILABLE and fails the job; it is never a pass.

**Pinning.** actionlint and PSScriptAnalyzer are in `security-scans.yml`'s
`env:` block by version and SHA-256 and in `scripts/scanner-versions.mjs`, so
the weekly staleness check and `update` cover them (§221). actionlint's
SHA-256 is GitHub's asset digest and its own checksums file, both of which
agreed with the download. PSScriptAnalyzer's is GitHub's asset digest for the
release's `.nupkg`; the same file's SHA-512 equals PowerShell Gallery's
published `PackageHash`. ShellCheck for actionlint is the existing
`SHELLCHECK_*` pin. The dependency review action is pinned to commit
`bbc44d14a204704ccc493733616cd1e93a0321ec`, which
`gh api repos/actions/dependency-review-action/git/ref/tags/v5.0.1` gives
for the tag (a lightweight tag on a commit).

### 2026-12-17 — the first run (0.232)

Tree: `stack-1217` at 6ff38087 (v0.230.0) plus this change.

| Tool | Result here | Verdict |
|---|---|---|
| actionlint 1.7.12 + ShellCheck v0.12.0 | 4 findings on 9 workflows before 0.232, 0 after | All four fixed, none excepted (below) |
| PSScriptAnalyzer 1.25.0 (PowerShell 7.7.1) | 10 files: 0 Error, 0 ParseError, 313 Warning, 176 Information | Baseline recorded at 313 |
| Dependency review | Not run | Needs a pull request on GitHub |
| clippy | Not run | No Rust toolchain here; baseline `null` |

**actionlint's four findings**, all ShellCheck findings in `run:` blocks:

| Finding | Where | Level | Verdict |
|---|---|---|---|
| SC2034 | `lab-screen-reader.yml`, the PostgreSQL wait loop | warning | **fixed**: the unused loop variable is `_` |
| SC2129 | `ci.yml`, the `e2e` job's simulator build | style | **fixed**: the three `>> "$GITHUB_ENV"` lines are one grouped redirect |
| SC2016 | `ci.yml`, the `pg_dump`/`pg_restore` wrapper | info | **fixed**: the wrapper's `$(id -u):$(id -g)` and `"$@"` (for the wrapper, not this shell, to expand) are passed as escaped `printf` arguments instead of sitting in single quotes. The written wrapper is byte-identical (compared with `cmp` here) |
| SC2016 | `dev-status.yml`, the summary step | info | **fixed**: the JavaScript, whose template literals ShellCheck took for shell, is a quoted heredoc to `node -`; run here, it writes the same summary |

**PSScriptAnalyzer's warnings by rule**: PSAvoidUsingEmptyCatchBlock 166,
PSAvoidUsingWriteHost 54, PSUseSingularNouns 40, PSReviewUnusedParameter 21,
PSAvoidOverwritingBuiltInCmdlets 9, PSUseApprovedVerbs 9,
PSUseShouldProcessForStateChangingFunctions 6,
PSUseDeclaredVarsMoreThanAssignments 6, PSUseBOMForUnicodeEncodedFile 2. By
file, 252 of the 313 are in the four generated scripts (the signed installer
54, its heartbeat 81, the legacy installer 52, its heartbeat 65) and 61 in
the five tracked scripts (the compat capture prelude 24, the bootstrap 17,
`wua.ps1` 6, the two RustDesk lab scripts 14); the runner has none. None was
triaged as a vulnerability: the empty `catch` blocks are the installers'
best-effort clean-ups and probes, `Write-Host` is their console output. They
are recorded, not fixed: changing the generated scripts changes the signed
installer's bytes, and that is its own change. No Error-level rule (for
example a plain-text password converted to a secure string) fired.

**Not covered.** The PowerShell the API assembles at run time rather than
from a module that builds on its own: RustdeskService's `joinPs()` command
strings and the diagnostics, monitoring and script-library bodies. Their own
unit suites parse them under `pwsh`; PSScriptAnalyzer does not read them. (0.236: covered now, see *Large files and run-time PowerShell*.)

**Not run on GitHub.** None of the four jobs had run on GitHub when 0.232 was
written. Their first run there is the evidence that the downloads, the runner's
`pwsh`, the dependency graph comparison and clippy work, and clippy's first
count is what its baseline is to record.

## Large files and run-time PowerShell (0.236)

Two gaps, both found by reading what a scanner was given rather than what it
reported (§231, `sec.semgrep-large-files`,
`sec.psscriptanalyzer-runtime-powershell`).

**What Semgrep skipped.** Semgrep skips a file over `--max-target-bytes`,
1,000,000 bytes by default, and `security-scans.yml` did not set it. The
evidence is a run, not the documentation: Semgrep 1.189 run here with the
workflow's exact configuration wrote a SARIF byte-identical to CI run
50506340736's (`stack-1219`, 2026-12-19), and its summary said *Files larger
than 1.0 MB: 4*. The SARIF has no list of skipped files at all, which is why
the gate never saw them. Semgrep lists them only in its JSON report and only
with `--verbose`; there all four were `exceeded_size_limit`:

| File | Size | Now |
|---|---|---|
| `scripts/check-security-invariants.mjs` | 1.99 MB | excluded by name: CI-only tooling (the owner's decision, below) |
| `apps/web/lib/docs-content.generated.ts` | 4.57 MB | scanned (it ships, so it is not excluded) |
| `CHANGELOG.md` | 2.42 MB | excluded by name: prose |
| `apps/web/public/world-basemap-detail.json` | 2.35 MB | excluded by name: data written by `scripts/gen-basemap.mjs`, which is scanned |

Each exclusion is registered in `.scan-exceptions.json` with its reason,
evidence, owner and review date (§220).

**The invariants script, excluded by the owner's decision.** With the limit
raised, Semgrep read the invariants script and reported 174 results, all at
warning level:

- 108 were the repository's own `semgrep-rules.regex-dos`;
- 66 were `detect-non-literal-regexp`, at low confidence.

All are regular expressions the script builds from its own constants. It is
CI-only tooling, like `check-versions.mjs` and `check-design-tokens.mjs`,
which `.semgrepignore` already lists for the same reason. The owner chose on
2026-12-19 to exclude it rather than triage them. It is named in
`.semgrepignore`, so the size guard still holds: it is not skipped for its
size.

**The fix.** The scan sets `--max-target-bytes 8000000`,
`--timeout 360 --timeout-threshold 0` and `--verbose`, and writes
`--json-output=semgrep.json` beside the SARIF, kept in the same artifact.
`scan-gate.mjs --semgrep` now needs `--semgrep-json` and blocks:

- a file skipped for its size (`exceeded_size_limit`): raise the limit, or
  exclude the file by name in `.semgrepignore` with its `.scan-exceptions.json`
  entry (reason, evidence, owner, review date; §220);
- a rule that timed out on a file, or a file Semgrep gave up on after
  timeouts. Every rule must finish, including both slow rules on the
  generated documentation. The repository requires an empty `knownTimeouts` list.
- a JSON report with no skipped list (no `--verbose`) or from another
  Semgrep version than the SARIF.

`check-security-invariants.mjs` §231 also lists every tracked file over the
old default and fails when one would be skipped, so a file that grows past
the limit fails locally before a pull request does.

**What it costs.** These measurements were taken on this host, which is
shared and was under load, with the original 0.236 settings:

- At the default 5 s, three rules time out on the docs bundle, and Semgrep
  then gives up on the rest of the file.
- At 60 s, every rule finishes on the bundle except two generic ones.
  `detected-username-and-password-in-uri` timed out in both runs;
  `bash_reverse_shell` timed out in one of two. Both were listed in
  `knownTimeouts`, and both read every `docs/*.md` source in full.
  `--timeout-threshold 0` keeps one slow rule from ending the file's scan.
- The whole scan took 9.9 minutes (1.7 before), peaked at 1.8 GB, and found
  0 results. The job keeps its 30-minute timeout.
- The gate over that run passes. Over the old-limit run it blocks the four
  files.

In 0.237.3 the scan allows up to 360 seconds per rule per file.
[The prior gate report](https://github.com/agit8or1/rem0te/actions/runs/52118782857/job/161168287852)
showed a timeout on the URI secrets rule and a completed reverse-shell rule.
Neither timeout is accepted now. The new runtime needs measurement in CI.

**The findings ledger.** `findings-ledger.mjs record`, run on CI run
50506340736's `findings-semgrep` artifact (a full scan), marks as fixed the
three medium findings that 0.233.1 fixed, which that run no longer reports.

**What PSScriptAnalyzer now reads.** 0.232 covered the tracked PowerShell and
what `windows-script.ts` builds. The diagnostics, monitoring, palette and
snapshot bodies are blocks of the heartbeat, so they were already read. The
rest of what the API hands a Windows computer or a person is assembled
inside Nest providers. `scripts/powershell-runtime-files.mjs` writes it from
the compiled API with synthetic values (example.com, pattern keys and
tokens), with no database and no network:

- RustDesk: the PowerShell under the marker of the setup, Connect and
  technician-check `.cmd` files, the elevated repair script they carry, and
  the loader line each `.cmd` hands to `powershell -Command`;
- what `windows.ps1` serves: the migration script, `MIGRATION_UNAVAILABLE`,
  the signed install with a token, `SIGNED_ONLY_REFUSAL` and
  `STANDARD_INSTALL_CLOSED`;
- the PowerShell commands the console shows a person (the repair plan's,
  the standard-agent retirement, the token reinstall);
- the 26 scripts of the library's starter catalog, the rows it seeds.

The PSScriptAnalyzer job builds the API (`pnpm db:generate`, then the API's
`nest build`) and runs the analyser over those 37 files as a second report,
gated against its own baseline, `.psscriptanalyzer-runtime-baseline.json`,
so neither count hides the other. The gate requires every fixed file and at
least 25 starter scripts in the list. An Error or ParseError blocks.

**The baseline, measured.** With the release's `.nupkg` (SHA-256 checked
against the workflow's pin) on PowerShell 7.7.1, the same setup gives the
existing 10 files exactly their recorded 313 warnings. The 37 runtime files
give 0 Error, 0 ParseError and 119 Warning: PSAvoidUsingWriteHost 94,
PSAvoidUsingEmptyCatchBlock 17, PSAvoidUsingCmdletAliases 3,
PSAvoidUsingInvokeExpression 2, PSUseShouldProcessForStateChangingFunctions 2,
PSUseDeclaredVarsMoreThanAssignments 1. Triaged, none is a vulnerability:

- the two `Invoke-Expression`s are the `.cmd` loader (it runs the body of
  its own file) and the documented `irm … | iex` token reinstall;
- the aliases are in the commands shown to a person;
- the unused variable is `$portable` in the setup script, set by the shared
  RustDesk finder and read only by Connect.

They are recorded, not fixed. A broken file was shown to block (a
`MissingEndCurlyBrace` ParseError).

**Not covered**: a library script a person writes, terminal input, and the
Go agent's own PowerShell strings (see *Not scanned*). **Not run on GitHub
yet**: the first CI run is the evidence for the build step, the runner's
`pwsh` and Semgrep's time with the new flags.

## PSScriptAnalyzer warnings reduced (0.314)

`quality.psscriptanalyzer-warnings`. Measured locally on 2026-12-28 with the
release's `.nupkg` (SHA-256 matched the workflow's pin) on portable
PowerShell 7.4.6, through `scripts/psscriptanalyzer.ps1` and `scan-gate.mjs`
exactly as the job runs them. On this tree before the change the tracked set
gave 303 warnings (the recorded baseline was still 313) and the runtime set
119. After: **284** and **105**, 0 Error and 0 ParseError in both; both
baselines are lowered to those counts. What changed:

- **Approved verbs (9 → 0).** The installer's `Ensure-RdService`,
  `Verify-AllConfigs` and `Get-AllConfigs` are `Repair-RdService`,
  `Find-RdConfigDrift` and `Get-RdConfigPath` (same bodies; in both the signed
  and the legacy installer). The lab scripts' `Rd-Pids`, `Server-Up`,
  `Seed-Config`, `Line-Hash`, `Rd-State` and `Read-Files` have approved verbs
  and singular nouns.
- **Empty catches whose failure is worth seeing (17 removed).** The
  transcript start and stop in the Setup, Connect and technician-check
  scripts, and the elevated repair's own log and result writes, keep the
  reason on the verbose stream (`Write-Verbose`) instead of discarding it;
  behaviour and output are otherwise unchanged. The same in the two lab
  scripts.
- **Aliases (3 → 0).** The migration rescue command says `Select-Object`, and
  the token reinstall command shown on a computer's Agent card says
  `Invoke-RestMethod … | Invoke-Expression` (it still pipes the installer
  into PowerShell, so its `Invoke-Expression` warning stays).
- **BOM.** The lab script's box-drawing comment rules are ASCII now.

**Triaged, not changed.** The heartbeats' empty catches (55 and 41) are
best-effort reads whose fallback is the default value; several test suites
and a pending fixture fix slice the heartbeat at `} catch {}`, so they are left
for a change of their own. `Write-Host` is the installers' and RustDesk
scripts' console output. The heartbeat's plural function names are referred
to by invariant checks and the diagnostics catalog. The compat prelude's
overridden cmdlets and unused parameters are a capture mock's signatures.
`$UPDATE_CHANNEL`, `$RD_LOCAL` and the tray paths are markers other code and
tests read. None was a vulnerability. Every generated script still parses
(the analyzer reports no ParseError, and the unit suites that parse
generated PowerShell under `pwsh` pass). **Not run on GitHub yet**: the
first CI run of the job on this change is its evidence there.

## The weekly quality run (0.233)

`weekly-quality.yml` (§225) runs these scans once more each weekend by
calling this workflow (`workflow_call`), never a copy of its jobs, and adds
what only runs weekly: pnpm audit of production and of development
dependencies recorded separately, deprecated packages in the lockfile,
toolchain support, every unit suite under coverage, duplication,
complexity and the web bundle size, each against the measured figures in
`docs/quality-baseline.json`. Its report, `quality-report.json`, states
PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE or UNAVAILABLE per check and is
kept for 30 days. What it measures, how, and the current figures are in
[quality-metrics.md](quality-metrics.md).

The Monday schedule here stays: §177 requires this workflow to keep its own
weekly trigger, so until the owner agrees to change that rule the scans run
twice a week (Monday on their own, Saturday inside the weekly run).

## Not scanned

- **CodeQL** cannot run on this host. Its first run on GitHub (2026-12-11) is
  triaged below, in *GitHub code scanning, first run*.
- **The Caddyfile and the systemd units** have no scanner in Trivy's set; they
  were checked by `caddy validate` and `systemd-analyze security` instead.
- **Three large files, by Semgrep, by name** (0.236): `CHANGELOG.md`
  (prose), `apps/web/public/world-basemap-detail.json` (map data) and
  `scripts/check-security-invariants.mjs` (CI-only tooling, the owner's
  decision), excluded in `.semgrepignore` and registered in
  `.scan-exceptions.json`. Until 0.236 Semgrep skipped these and the docs
  bundle for their size, silently; see *Large files and run-time
  PowerShell*.
- **PowerShell nothing static holds** (0.236): a library script a person
  writes (a database row; `sec.script-library-pssa-review`, future),
  what a person types into a background terminal, and the PowerShell the Go
  agent builds in its own code (`sec.psscriptanalyzer-agent-powershell`).
- **The production host itself.** Nothing here scanned `/opt/reboot-remote` or
  a live server; Admin → Security (§84) reads the host.

## 2026-12-10 — the full scan (0.187)

Tree: 415d8ca2 (v0.175.0) plus this release's changes; history: every ref, 629
commits (630 on the re-run).

| Date | Tool | Version | Finding | Severity | File | Verdict | Evidence |
|---|---|---|---|---|---|---|---|
| 2026-12-10 | Gitleaks | 8.30.1 | `jwt` ×61, `generic-api-key` ×17 | high | `docs/contracts/ticket-rmm-v1/examples/**/*.json` | false positive | Contract examples signed with the committed `*.TEST-ONLY.pem` keys, never used by any server. Allowlisted by path for `jwt` and `generic-api-key` in `.gitleaks.toml`. |
| 2026-12-10 | Gitleaks | 8.30.1 | `private-key` ×3 | high | `docs/contracts/ticket-rmm-v1/examples/keys/*.TEST-ONLY.pem` | false positive | Test-only contract keys, named so; allowlisted by that path pattern only. |
| 2026-12-10 | Gitleaks | 8.30.1 | `private-key` ×1 | high | `apps/api/scripts/unit-warranty-vendors.mjs` | false positive | A throwaway EC key the unit test builds against the Apple stand-in. Allowlisted by path for `private-key`. |
| 2026-12-10 | Gitleaks | 8.30.1 | `stripe-access-token` ×1 (`rk_l…`) | high | `apps/api/scripts/unit-ai-timeline.mjs` | false positive | A made-up token the redaction test proves is removed before text reaches an AI provider. Allowlisted by path for that rule. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×62 | medium | `tools/windows-installer/internal/msa/testdata/msa-grants.json` | false positive | The shared grant fixture, generated with test-only keys by `gen-msa-grant-fixture.mjs`. Allowlisted by path. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×45 | medium | unit/e2e scripts, Go tests, `gen-r3-examples.mjs`, `capture-wire.mjs`, `screenshots.mjs` | false positive | Fixture values in tests and capture tooling; allowlisted by each file's own path in `.gitleaks.toml`, or by the placeholder shape below. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×37 | medium | `CHANGELOG.md`, `docs/setup.md`, `docs-content.generated.ts`, `check-security-invariants.mjs`, `warranty.service.ts`, `mdm-setup.service.ts`, `removal-kinds.json` | false positive | Secret-box purpose labels (`rem0…`, e.g. `rem0te-…-v1`) and `0123…` placeholders. Allowlisted by those two exact value shapes, not by path. |
| 2026-12-10 | Gitleaks | 8.30.1 | `generic-api-key` ×1 (`LJ9s…`), commit 560ffcd2 | medium | `apps/api/__APPDATA__/RustDesk/config/RustDesk2.toml` (history only) | false positive; no rotation | The RustDesk relay server's **public** key, which every client is given. The file was removed in 94b6427e and no password was in it. Allowlisted by that path for history. |
| 2026-12-10 | Gitleaks (re-run with `.gitleaks.toml`) | 8.30.1 | none | — | every ref | clean | 630 commits, "no leaks found". |
| 2026-12-10 | TruffleHog | 3.100.1 | `JWT` ×61, unverified | — | contract examples | false positive | The same TEST-ONLY examples as Gitleaks' `jwt`. 0 verified. |
| 2026-12-10 | TruffleHog | 3.100.1 | `URI` ×1 (`bob:…`), unverified | — | `apps/api/scripts/unit-ai-timeline.mjs:38` | false positive | A made-up `https://user:pass@files.example.com` the redaction test removes. |
| 2026-12-10 | OSV-Scanner | 2.7.1 | none | — | `pnpm-lock.yaml` (978 packages), `tools/windows-installer/go.sum` (17) | clean | |
| 2026-12-10 | pnpm audit | 11.27.0 | none | — | `--prod` and full | clean | 0 advisories at any severity. |
| 2026-12-10 | govulncheck | v1.11.0 | none | — | `tools/windows-installer`, `GOOS=linux` and `GOOS=windows` | clean | go1.27.5, vulnerability database of 2026-12-04, symbol level. |
| 2026-12-10 | govulncheck (binary) | v1.11.0 | GO-2026-6859 / CVE-2026-97054 | high | `dist/windows-installer.exe` (tracked, go1.26.10) | **needs owner** | net/http's MaxBytesReader header race, fixed in go1.26.11. The legacy bootstrap stub is served by `public.controller.ts` only when no signed agent target is published, and is an HTTP client, so the server-side path is unlikely to be reachable. Rebuilding it is a production artifact change to verify on Windows: `sec.legacy-installer-stub-go`. **0.193: removed** (daily audit 2026-12-12): the stub is no longer committed or served, the .exe is the signed agent (go1.27.5) or a 503, and CI scans the built agent binary. The copy on an existing host is an owner step (`docs/setup.md`, *Upgrading to 0.193*). |
| 2026-12-10 | Trivy (vuln) | 0.77.0 | none | — | repository | clean | |
| 2026-12-10 | Trivy (secret) | 0.77.0 | `gcp-service-account` | critical | `apps/web/app/(app)/settings/mobile-devices/page.tsx:431` | false positive | Help text listing the fields of a service-account file; no key. `.trivyignore.yaml` names the rule and the path, expiring 2027-06-10. |
| 2026-12-10 | Trivy (misconfig) | 0.77.0 | DS-0002 (high), DS-0013 ×2 (medium), DS-0026 (low) | high | `.oss-scanner/Dockerfile` | accepted | The OSS scanner's build environment: runs as root, `WORKDIR` and no `HEALTHCHECK`. Never built or deployed by this project. Suppressed by id and path, expiring 2027-06-10. |
| 2026-12-10 | Trivy (re-run with `.trivyignore.yaml`) | 0.77.0 | none | — | repository | clean | |
| 2026-12-10 | Semgrep | 1.189.0 | `gcm-no-tag-length` ×6 | error | `secret-box.ts`, `email.service.ts`, `sso.service.ts`, `enrollment.service.ts`, `endpoints.service.ts`, `mfa.service.ts` | **fixed** | AES-GCM decryption took the tag length from the stored value (Node accepts 4 bytes). Every site now passes `authTagLength: 16`; `unit-security-scans.mjs` refuses a 4-byte tag and holds the sites. The two e2e helpers got the same option. |
| 2026-12-10 | Semgrep | 1.189.0 | `contains-bidirectional-characters` ×12 | warning | `saved-filters.ts`, `policies.ts`, `remediation-request.ts` | **fixed** | Literal bidi override characters inside refusal patterns, there to be refused; now `\u` escapes, matching the same characters. |
| 2026-12-10 | Semgrep | 1.189.0 | `dependabot-missing-cooldown` ×4 | medium | `.github/dependabot.yml` | **fixed** | `cooldown: default-days: 7` on every ecosystem (security updates are not delayed). |
| 2026-12-10 | Semgrep | 1.189.0 | `dangerous-exec-command` ×18 | error | `tools/windows-installer/**` | false positive | Each site runs an absolute or fixed program with an argument array and no shell, and is held by its own invariant section (§14, §39, §40, §59, §61, §64, §80, §82, §87). Inline `nosemgrep` with the reason. |
| 2026-12-10 | Semgrep | 1.189.0 | `missing-unlock-before-return` ×2 | error | `internal/tray/limit.go` | false positive | The `return` is inside a closure; the mutex is released after it. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `detect-child-process` ×3 | error | `admin.service.ts`, `update.service.ts` | false positive | `df`, `systemctl`, the fixed sudo wrappers and `/usr/bin/hbbs --version`, argument arrays, `shell: false`. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `bypass-tls-verification` ×2, `no-disable-tls-validation` ×2 | error | `admin/host-security/host-runner.ts` | false positive | Admin → Security reads this host's own certificate over loopback to report on it (`authorized` is reported, not trusted), and probes its own headers; no credential is sent. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `regex-dos` ×13, `detect-non-literal-regexp` ×6 | warning | `host-runner.ts`, `parsers.ts`, `redact.ts`, `text.ts`, `catalog.ts`, `mail-content.ts`, `pki.ts`, `windows-script.ts`, `static-checks.ts`, `docs-browser.tsx`, `diagnostic-params.ts` | false positive | Patterns built from constants, from escaped input, or bounded label patterns on length-capped input. Inline `nosemgrep` with the reason at each. |
| 2026-12-10 | Semgrep | 1.189.0 | `path-join-resolve-traversal` ×4, `express-res-sendfile` ×2 | warning | `update-trust.service.ts`, `update-trust.controller.ts`, `rustdesk.service.ts` | false positive | The update repository's paths pass a strict charset and a realpath containment check before `sendFile`; the RustDesk version passed `^\d+\.\d+\.\d+$`. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `raw-html-format` ×1 | warning | `approval-signer/page.ts` | false positive | Every value goes through `esc()`. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `detected-google-gcm-service-account` ×2 | error | `mdm/setup/pki.ts`, the mobile devices page | false positive | One builds the sealed JSON from the uploaded key; the other is help text. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `curl-pipe-bash` ×1 | warning | `deploy/scripts/install.sh:69` | accepted | NodeSource's installer over HTTPS, run once by the operator at install, as NodeSource documents. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `detect-insecure-websocket` ×1, `dynamic-urllib-use-detected` ×1 | warning | `deploy/scripts/hbbs-probe.py`, `rem0te-external-check.py` | false positive | Operator diagnostics: an unencrypted WebSocket only with `--no-tls` against the local port; a URL built from this host's own name, https with verification. Inline `nosemgrep`. |
| 2026-12-10 | Semgrep | 1.189.0 | `pnpm-trust-policy`, `pnpm-block-exotic-sub-dependencies`, `pnpm-minimum-release-age` | medium | `pnpm-workspace.yaml` | **needs owner** | The workspace relies on pnpm 11's defaults. Setting these can refuse installs: `sec.pnpm-install-policy`. |
| 2026-12-10 | Semgrep | 1.189.0 | 239 findings (`regex-dos`, `no-new-function`, `detected-jwt-token`, `detected-google-oauth-access-token`, `unknown-value-with-script-tag`, `hardcoded-*`, …) | mixed | unit and e2e suites, `apps/web/scripts/`, `test-pki.mjs`, the contract's examples | false positive | Tests and capture tooling that never ship: made-up secrets, bidi and control characters fed to refusal paths, patterns from their own constants, `new Function` over the page under test. Ignored by path in `.semgrepignore`. |
| 2026-12-10 | Semgrep | 1.189.0 | 13 findings | warning | `build-signed-installer.mjs`, `check-design-tokens.mjs`, `check-versions.mjs`, `compat-wire.mjs`, `compat/capture-wire.mjs`, `compat-agents.sh`, `gen-api-reference.mjs` | false positive | Repository tooling over its own inputs; each file and reason listed in `.semgrepignore`. |
| 2026-12-10 | Semgrep | 1.189.0 | Go `*_test.go` files | — | `tools/windows-installer/**` | not scanned by the first run; false positive on the re-run | The first run used Semgrep's built-in ignore list, which skips `*_test.go`. `.semgrepignore` replaces that list, so the re-run read them: 18 `dangerous-exec-command`, one `math-random-used` and one `string-to-int-signedness-cast`, all in unit and Windows lab tests that start processes on purpose. Ignored by `*_test.go` in `.semgrepignore`. |
| 2026-12-10 | Semgrep | 1.189.0 | 7 parse errors | — | `lab-windows.yml` ×4, `lab-screen-reader.yml` ×2, `unit-backup-setup.mjs` | not scanned | Semgrep's internal matching errors on two workflows and a syntax it does not parse; those files were not covered by Semgrep (Gitleaks, Trivy and §177's audit still read them). |
| 2026-12-10 | Semgrep (re-run with `.semgrepignore` and `nosemgrep`) | 1.189.0 | 3: the pnpm install-policy findings | — | repository | needs owner (the 3 above); nothing else | |
| 2026-12-10 | ZAP | 2.17.1 | 10055 CSP: `script-src 'unsafe-inline'`, `style-src 'unsafe-inline'`, wildcard `img-src https:` | medium | the console (every page) | accepted | The App Router inlines its hydration payload; `next.config.js` records why. A nonce-based policy is `sec.csp-nonce`. *2026-12-12 (0.192.1):* `script-src 'unsafe-inline'` fixed by a per-request nonce; `style-src 'unsafe-inline'` stays accepted (inline style attributes; a style runs no code); `img-src https:` stays accepted until `sec.csp-image-origins`. |
| 2026-12-10 | ZAP | 2.17.1 | 10021 X-Content-Type-Options missing ×5 | low | `/_next/static/**` | false positive | The DAST stack serves the standalone build directly; in production Caddy adds `nosniff` to every response (`deploy/caddy/Caddyfile`). |
| 2026-12-10 | ZAP | 2.17.1 | 10019 Content-Type missing (1–3 per run), 10109 Modern Web Application, 10104 User Agent Fuzzer | informational | `/`, `/robots.txt`, `/sitemap.xml`; the public API | false positive | Bodyless redirects; a single-page app; the fuzzer's differing answers are the API's own 401/404s. |
| 2026-12-10 | ZAP (API active scan) | 2.17.1 | no alert above informational | — | 26 public API routes from `openapi.json`, authenticated with a 12-scope fixture key | clean | Two runs. The second run checked first that the key opens the API (200, 401 without). 15-minute cap; about 2 minutes used. |
| 2026-12-10 | systemd-analyze | 255 | `reboot-remote-web` exposure 5.8 | medium | `deploy/systemd/reboot-remote-web.service` | fixed (0.198.1) | The API unit scores 4.5 with `SystemCallFilter=@system-service`; the web unit had none (`sec.web-unit-syscall-filter`). From 0.198.1 it has the same filter and scores 4.5 on the production host. Before the filter went on, the server ran under `SystemCallLog=~@system-service` and logged nothing outside the set. API 4.5, worker 2.7, signer 1.3, release timestamp refresh 3.2 (placeholders substituted): OK. |
| 2026-12-10 | caddy validate | 2.11.9 | none | — | `deploy/caddy/Caddyfile` | clean | Adapts; HSTS, nosniff, `X-Frame-Options DENY`, Referrer-Policy, Permissions-Policy, `-Server` present. |
| 2026-12-17 | Gitleaks | 8.30.1 | `generic-api-key` ×10 | medium | `apps/api/scripts/{unit,e2e}-windows-verify*.mjs`, `apps/api/scripts/{unit-posix-verify,e2e-posix-verified-install}.mjs`, `apps/web/scripts/unit-posix-verified.mjs`, `tools/windows-installer/internal/action/identity_test.go` | false positive | A full-history run (every ref) of the pinned release. The matches are RustDesk's published relay public key, 32-character `abcdef…` placeholder tokens and literal words in a Go test. The six files were added, one anchored path each, to the "made-up values in test fixtures and test scripts" allowlist. A rerun found nothing (0.227). |

### Secrets in history

None needs rotating. The one non-test value in history is the RustDesk relay's
public key (`LJ9s…`, `generic-api-key`, commit 560ffcd2,
`apps/api/__APPDATA__/RustDesk/config/RustDesk2.toml`, removed in 94b6427e): it
is published to every client by design. Every other match is a test fixture, a
TEST-ONLY contract key, a purpose label or a placeholder. History was not
rewritten.

## GitHub code scanning, first run (2026-12-11)

The first run of `security-scans.yml` on GitHub uploaded **263 open alerts**
to code scanning: 199 from CodeQL (`security-extended`, JavaScript/TypeScript
and Go) and 64 from Semgrep OSS. Tree: 1a7496f8 (v0.187.1). Every alert was
read against its code, and 0.191 records a disposition for each:

| Disposition | Alerts | What it means |
|---|---|---|
| **fixed** | 39 | Changed in 0.191; `apps/api/scripts/unit-code-scanning.mjs` (CI) or the Go tests prove the product fixes. |
| false positive | 84 | Product code or configuration whose reason is given against that code. Includes one *won't fix now* (#45). |
| used in tests | 140 | Unit and e2e suites, stand-ins, capture and lab tooling, and repository scripts that never ship. |

The machine-readable copy the owner dismisses from is one line per alert,
`{number, disposition, reason}`, generated with this table.

**Why GitHub shows Semgrep findings 0.187 already triaged.** 0.187 marked
shipped code's false positives with inline `nosemgrep` comments, which the
local runs honour. The SARIF GitHub received still lists them as open, so 60
of the 64 Semgrep alerts are 0.187's own verdicts again. Two of those (#52,
#53) are fixed now; the rest keep their 0.187 reason, restated per alert
below. No suppression comment was added in 0.191, and `security-scans.yml`'s rules, paths and gates are unchanged.

### What was real, and the fix

- **#73 `js/request-forgery` (critical), `platform/public-url.service.ts`.**
  The public-address reachability check (Platform Admin, rate-limited) fetched
  whatever host and port the admin typed. It could not refuse private
  addresses, because an install's address may rightly be on its LAN or reach
  this host by loopback, but it would also fetch link-local addresses such as
  the cloud metadata service, and `fetch` resolved the name itself, so a
  second resolution could differ from anything checked. Now `probeTarget`
  resolves the name once and judges every address with smtp-host's
  `classifyAddress`: public, private and loopback are allowed; link-local,
  unspecified, multicast, documentation and tunnel ranges are refused without
  any connection. The GET goes to the judged address with the name kept for
  SNI, certificate verification and `Host`, no redirect is followed, the
  8-second bound covers the body, and the answer is still read through
  `readCapped(res, 2000, 'truncate')` (§173).
- **#69 `js/polynomial-redos`, `chat/chat-attachment.ts`.** An uploaded file
  name's leading and trailing dots and spaces were removed by
  `/^[\s.]+|[\s.]+$/g`, which is quadratic on a long run of dots and spaces
  that does not reach the end, before anything had bounded the name.
  `trimDotsAndSpaces` does it by index (also at the 120-character cut).
- **#70 `js/polynomial-redos`, `remote-ops/file-policy.ts`.** `/ +$/` on each
  path component; bounded by the 1,024-character cap but quadratic. An index
  loop now; the Go side and the shared fixture agree as before.
- **#161–#164 `js/remote-property-injection`, `device-views/group-rule.ts`
  and `rules.ts`.** Keys were already refused unless on the filter list; the
  object they are copied into is now prototype-less, so `__proto__` can never
  reach `Object.prototype` whatever the list becomes.
- **#154, #155 `js/file-system-race`, the approval signer's and the audit
  CLI's `keygen`.** `existsSync`, then a write with `flag: 'wx'`. The `wx`
  was already atomic; the separate check is gone and `EEXIST` is the refusal.
- **#156, #157 `js/file-system-race`, `public/windows-msi.ts` and
  `public.controller.ts` (`trayExe`).** A path was checked with `stat` and
  then read by path again. Each is now opened once, and the size and type are
  checked on that descriptor before its bytes are read or hashed, so the
  pinned SHA-256 is of the bytes whose size was checked.
- **#52, #53 Semgrep `missing-unlock-before-return`,
  `internal/tray/limit.go`.** Not a missing unlock (the `return` was a
  closure's), but the shape is gone: the closure is `Limits.recent()`, and
  `tool` and `AllowSupport` take the lock with a deferred unlock.
  `limit_test.go` runs forty concurrent callers and proves the lock is freed
  on every path.
- **#1 `go/allocation-size-overflow`, `internal/remote/spawn_windows.go`.**
  `make([]byte, 0, len(b)+8)` now has no capacity arithmetic.
- **#93 `js/xss-through-dom`, #177, #178 `js/client-side-request-forgery`,
  the web.** A business id in the New schedule link, and a script version id
  and a schedule id from the address bar, are each `encodeURIComponent`-ed,
  so none can add a query parameter or name another API path.
- **#43, #44 Semgrep pnpm policy, `pnpm-workspace.yaml`.**
  `minimumReleaseAge: 1440` (pnpm 11's own default, now written down) and
  `blockExoticSubdeps: true`; `pnpm install --frozen-lockfile` passes with
  both. **#45 `trustPolicy: no-downgrade` was not adopted:** pnpm 11.27
  refuses three locked versions under it (chokidar 4.0.3,
  eslint-import-resolver-typescript 3.10.1, semver 6.3.1) and fails the
  install. It waits as `sec.pnpm-trust-policy`. **Adopted in 0.195**, with
  those three exact versions in `trustPolicyExclude` (below).
- **Scripts and labs.** The four Windows and POSIX lab scripts wrote their
  evidence to the predictable `tmpdir()/lab-part` when neither `--part` nor
  `RUNNER_TEMP` was given (#168–#176); they now make a fresh 0700
  `mkdtempSync` directory. Six Markdown table writers escaped `|` but not
  `\` (#128, #130–#134), `check-versions.mjs` escaped only dots in the
  version (#129), `gen-docs-bundle.mjs` decoded `&amp;` before `&#39;`
  (#125), `unit-msa-grants.mjs` replaced only the first newline (#127),
  `unit-terminal.mjs` had a no-op replace (#140) and the test SMTP sink's
  header map had a prototype (#160).

### Real risk not fixed here

None found in product code. Two notes for the owner:

- **#72**: Admin → Security's header probe over loopback does not verify the
  certificate. That is deliberate (a host whose certificate is the finding
  would otherwise report no headers), it sends no credential and it never
  leaves 127.0.0.1; recorded as a false positive.
- **#126, #135–#137**: small escaping defects inside
  `scripts/check-security-invariants.mjs`, over the repository's own
  constants. They are left alone because that file is a validator and is
  changed only in a commit of its own (CLAUDE.md).

### Every alert

| # | Tool | Rule | Where | Disposition | Reason |
|---|---|---|---|---|---|
| 1 | CodeQL | `go/allocation-size-overflow` | `tools/windows-installer/internal/remote/spawn_windows.go:186` | **fixed** | Fixed in 0.191: crlf.Write allocates make([]byte, 0, len(b)) and lets append grow it; no capacity arithmetic. |
| 2 | Semgrep | `regex-dos` | `apps/api/scripts/bench-console.mjs:213` | used in tests | bench-console.mjs builds a pattern from its own route list for a benchmark on a scratch stack. |
| 3 | Semgrep | `detect-child-process` | `apps/api/src/admin/admin.service.ts:79` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). runAsync spawns only df and systemctl with argument arrays and no shell; cmd is never request data. |
| 4 | Semgrep | `detect-non-literal-regexp` | `apps/api/src/admin/host-security/host-runner.ts:361` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). The sshd Include name passed ^[A-Za-z0-9_.*-]+$ and is escaped; only * becomes .*, on directory entries. |
| 5 | Semgrep | `regex-dos` | `apps/api/src/admin/host-security/host-runner.ts:361` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). The sshd Include name passed ^[A-Za-z0-9_.*-]+$ and is escaped; only * becomes .*, on directory entries. |
| 6 | Semgrep | `bypass-tls-verification` | `apps/api/src/admin/host-security/host-runner.ts:381` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). rejectUnauthorized: false only for reading this host's own certificate and headers over loopback to report them (§84); nothing is sent but the handshake or a credential-free GET. |
| 7 | Semgrep | `no-disable-tls-validation` | `apps/api/src/admin/host-security/host-runner.ts:381` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). rejectUnauthorized: false only for reading this host's own certificate and headers over loopback to report them (§84); nothing is sent but the handshake or a credential-free GET. |
| 8 | Semgrep | `bypass-tls-verification` | `apps/api/src/admin/host-security/host-runner.ts:410` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). rejectUnauthorized: false only for reading this host's own certificate and headers over loopback to report them (§84); nothing is sent but the handshake or a credential-free GET. |
| 9 | Semgrep | `no-disable-tls-validation` | `apps/api/src/admin/host-security/host-runner.ts:410` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). rejectUnauthorized: false only for reading this host's own certificate and headers over loopback to report them (§84); nothing is sent but the handshake or a credential-free GET. |
| 10 | Semgrep | `detect-non-literal-regexp` | `apps/api/src/admin/host-security/parsers.ts:227` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). k is one of two constant APT key names; the text read is this host's apt config. |
| 11 | Semgrep | `regex-dos` | `apps/api/src/admin/host-security/parsers.ts:227` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). k is one of two constant APT key names; the text read is this host's apt config. |
| 12 | Semgrep | `detect-child-process` | `apps/api/src/admin/update.service.ts:363` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). spawn of /usr/bin/hbbs or /usr/bin/hbbr --version, binary typed as that two-value union, shell: false. |
| 13 | Semgrep | `detect-non-literal-regexp` | `apps/api/src/ai/redact.ts:81` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Each known name is escaped (escapeRe) before the RegExp: a literal match, on input capped at 100,000 characters. |
| 14 | Semgrep | `regex-dos` | `apps/api/src/ai/redact.ts:81` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Each known name is escaped (escapeRe) before the RegExp: a literal match, on input capped at 100,000 characters. |
| 15 | Semgrep | `raw-html-format` | `apps/api/src/approval-signer/page.ts:109` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Every value in the approval page goes through esc(); the host part is the signer's configured origin, not request data. |
| 16 | Semgrep | `path-join-resolve-traversal` | `apps/api/src/common/rustdesk.service.ts:740` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). version passed ^\\d+\\.\\d+\\.\\d+$ before cachedWindowsClient builds the cache path. |
| 17 | Semgrep | `regex-dos` | `apps/api/src/common/text.ts:10` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). A character class built from constant code points; no input reaches the pattern. |
| 18 | Semgrep | `regex-dos` | `apps/api/src/common/text.ts:14` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). A character class built from constant code points; no input reaches the pattern. |
| 19 | Semgrep | `regex-dos` | `apps/api/src/diagnostics-catalog/catalog.ts:472` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). HOSTNAME_RE has bounded label lengths separated by literal dots, on input capped at 253 characters first. |
| 20 | Semgrep | `regex-dos` | `apps/api/src/email/mail-content.ts:23` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). A character class built from constant code points; no input reaches the pattern. |
| 21 | Semgrep | `detect-non-literal-regexp` | `apps/api/src/mdm/setup/pki.ts:166` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). label is a constant PEM label of pki.ts; the pattern is anchored on the literal BEGIN line. |
| 22 | Semgrep | `regex-dos` | `apps/api/src/mdm/setup/pki.ts:166` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). label is a constant PEM label of pki.ts; the pattern is anchored on the literal BEGIN line. |
| 23 | Semgrep | `detect-non-literal-regexp` | `apps/api/src/mdm/setup/pki.ts:351` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). k is one of three constant plist key names (PushCertRequestCSR, …). |
| 24 | Semgrep | `regex-dos` | `apps/api/src/mdm/setup/pki.ts:351` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). k is one of three constant plist key names (PushCertRequestCSR, …). |
| 25 | Semgrep | `detected-google-gcm-service-account` | `apps/api/src/mdm/setup/pki.ts:397` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). pki.ts builds the sealed service-account JSON from the uploaded key; no credential is in the source. |
| 26 | Semgrep | `regex-dos` | `apps/api/src/public/installer-base.ts:17` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). HOST, PORT and the path class are constants of installer-base.ts with bounded repetition; no input builds the pattern. |
| 27 | Semgrep | `regex-dos` | `apps/api/src/public/installer-base.ts:18` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). HOST, PORT and the path class are constants of installer-base.ts with bounded repetition; no input builds the pattern. |
| 28 | Semgrep | `regex-dos` | `apps/api/src/public/installer-base.ts:19` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). HOST, PORT and the path class are constants of installer-base.ts with bounded repetition; no input builds the pattern. |
| 29 | Semgrep | `detect-non-literal-regexp` | `apps/api/src/public/windows-script.ts:118` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). The variable name comes from the generated script's own literals, matched by [A-Za-z0-9]+. |
| 30 | Semgrep | `regex-dos` | `apps/api/src/public/windows-script.ts:118` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). The variable name comes from the generated script's own literals, matched by [A-Za-z0-9]+. |
| 31 | Semgrep | `regex-dos` | `apps/api/src/script-library/static-checks.ts:23` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). W is a constant word-boundary fragment of static-checks.ts; the rules are constants. |
| 32 | Semgrep | `express-res-sendfile` | `apps/api/src/update-trust/update-trust.controller.ts:40` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Update mirror paths pass a strict charset and realpath containment before sendFile; loadServed reads constant metadata names. |
| 33 | Semgrep | `express-res-sendfile` | `apps/api/src/update-trust/update-trust.controller.ts:53` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Update mirror paths pass a strict charset and realpath containment before sendFile; loadServed reads constant metadata names. |
| 34 | Semgrep | `path-join-resolve-traversal` | `apps/api/src/update-trust/update-trust.service.ts:94` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Update mirror paths pass a strict charset and realpath containment before sendFile; loadServed reads constant metadata names. |
| 35 | Semgrep | `path-join-resolve-traversal` | `apps/api/src/update-trust/update-trust.service.ts:94` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Update mirror paths pass a strict charset and realpath containment before sendFile; loadServed reads constant metadata names. |
| 36 | Semgrep | `path-join-resolve-traversal` | `apps/api/src/update-trust/update-trust.service.ts:113` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Update mirror paths pass a strict charset and realpath containment before sendFile; loadServed reads constant metadata names. |
| 37 | Semgrep | `detected-google-gcm-service-account` | `apps/web/app/(app)/settings/mobile-devices/page.tsx:432` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Help text naming the fields of a service-account file; no key (also .trivyignore.yaml's entry). |
| 38 | Semgrep | `regex-dos` | `apps/web/components/docs/docs-browser.tsx:64` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Every search term is escaped before the alternation is built: a literal match. |
| 39 | Semgrep | `regex-dos` | `apps/web/lib/diagnostic-params.ts:16` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). The web copy of HOSTNAME_RE: bounded label lengths separated by literal dots, input capped at 253 characters first. |
| 40 | Semgrep | `detect-insecure-websocket` | `deploy/scripts/hbbs-probe.py:176` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). hbbs-probe.py is an operator diagnostic: an unencrypted WebSocket only with --no-tls against the local hbbs port. |
| 41 | Semgrep | `curl-pipe-bash` | `deploy/scripts/install.sh:70` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). NodeSource's installer over HTTPS, run once by the operator at install, as NodeSource documents. |
| 42 | Semgrep | `dynamic-urllib-use-detected` | `deploy/scripts/rem0te-external-check.py:40` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). rem0te-external-check.py builds an https URL from this host's own configured name, with certificate verification. |
| 43 | Semgrep | `pnpm-block-exotic-sub-dependencies` | `pnpm-workspace.yaml:1` | **fixed** | Fixed in 0.191: blockExoticSubdeps: true; pnpm install --frozen-lockfile still passes. |
| 44 | Semgrep | `pnpm-minimum-release-age` | `pnpm-workspace.yaml:1` | **fixed** | Fixed in 0.191: minimumReleaseAge: 1440 written down (pnpm 11's default); pnpm install --frozen-lockfile still passes. |
| 45 | Semgrep | `pnpm-trust-policy` | `pnpm-workspace.yaml:1` | **fixed** | Fixed in 0.195: `trustPolicy: no-downgrade` with the three refused versions excluded by exact version (lint/build tooling only); the frozen install passes and §183 holds the policy |
| 46 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/action_windows.go:232` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: installedRustdeskExe() (%ProgramFiles%\\RustDesk) with the constant --get-id (§80). |
| 47 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/action_windows.go:301` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: System32 shutdown.exe or wevtutil.exe only, arguments from the closed maintenance catalog (§14, §32). |
| 48 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/cmd/rem0te-tray/main_windows.go:529` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the tray starts its own executable for the chat window with --chat-window and the pinned portal (§45, §55). |
| 49 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/internal/action/scriptexec.go:57` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the one script exec: PowerShell with a constant wrapper command line, never built from the plan (§39). |
| 50 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/internal/remote/spawn_unix.go:34` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the non-Windows build used only by the REMOTE_SIM test stand-in; the Windows site is §87's. |
| 51 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/internal/remote/spawn_windows.go:43` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: System32 cmd.exe /D or powershell.exe with constant arguments, suspended in a kill-on-close Job Object (§87). |
| 52 | Semgrep | `missing-unlock-before-return` | `tools/windows-installer/internal/tray/limit.go:72` | **fixed** | Fixed in 0.191: the counting closure became Limits.recent(); tool() and AllowSupport() lock with defer Unlock. The old code did unlock (the return was the closure's), but the shape is gone. limit_test.go proves the lock is freed. |
| 53 | Semgrep | `missing-unlock-before-return` | `tools/windows-installer/internal/tray/limit.go:102` | **fixed** | Fixed in 0.191: the counting closure became Limits.recent(); tool() and AllowSupport() lock with defer Unlock. The old code did unlock (the return was the closure's), but the shape is gone. limit_test.go proves the lock is freed. |
| 54 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/internal/tray/os_windows.go:153` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: System32 ipconfig.exe or ping.exe for the tray's closed self-help catalog (§55). |
| 55 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/internal/winget/winget.go:69` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the one winget exec site, always --exact --source winget --scope machine, no override flag (§40). |
| 56 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/msa_poller_windows.go:68` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the enforcement runner: installed rustdesk.exe, only arguments enforce.Valid accepts (§82). |
| 57 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/patch_windows.go:127` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: System32 powershell.exe -File the agent's own wua.ps1, no restart or download in it (§15). |
| 58 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/platform_windows.go:356` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the bootstrap runs the agent executable it just verified against the signed targets (§43, §56). |
| 59 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/platform_windows.go:363` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: System32 powershell.exe -File the verified install script with a params file (§56). |
| 60 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/platform_windows.go:409` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: System32 powershell.exe reading FileVersion of installedRustdeskExe(), the path single-quote escaped. |
| 61 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/retire_windows.go:43` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: System32 schtasks.exe with the exact-name allowlist checked in both calls (§64). |
| 62 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/rustdesk_preflight_windows.go:179` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the preflight's installed rustdesk.exe with msa.ReadArgs: only --option and one of eleven keys (§80). |
| 63 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/software_remove_windows.go:177` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: the one removal exec: System32 msiexec /x of the key's own product, or a recognised silent uninstaller form (§59). |
| 64 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/trayhost_windows.go:147` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: a tray host replaced on disk starts its successor, paths.AgentExe() tray-host (§55, 0.51). |
| 65 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/trayhost_windows.go:205` | false positive | Triaged in 0.187 (inline `nosemgrep`, not applied by the upload). Absolute or fixed program, argument array, no shell: installed rustdesk.exe --get-id for the tray's status (§55). |
| 66 | CodeQL | `js/redos` | `apps/api/scripts/unit-signed-installer.mjs:68` | used in tests | A test or invariant-check regex run over this repository's own source and config files, not over outside input. |
| 67 | CodeQL | `js/redos` | `scripts/check-security-invariants.mjs:2751` | used in tests | A test or invariant-check regex run over this repository's own source and config files, not over outside input. |
| 68 | CodeQL | `js/redos` | `scripts/check-security-invariants.mjs:8631` | used in tests | A test or invariant-check regex run over this repository's own source and config files, not over outside input. |
| 69 | CodeQL | `js/polynomial-redos` | `apps/api/src/chat/chat-attachment.ts:86` | **fixed** | Fixed in 0.191: /^[\\s.]+\|[\\s.]+$/ was quadratic on a long run of dots and spaces in an uploaded file name; trimDotsAndSpaces() trims by index (also at the 120-character cut). |
| 70 | CodeQL | `js/polynomial-redos` | `apps/api/src/remote-ops/file-policy.ts:54` | **fixed** | Fixed in 0.191: / +$/ on each path component replaced by an index loop; the 1,024-character cap made it bounded but quadratic. |
| 71 | CodeQL | `js/disabling-certificate-validation` | `apps/api/src/admin/host-security/host-runner.ts:381` | false positive | Admin → Security reads this host's own certificate over 127.0.0.1:443 to report on it, invalid ones included; authorized is reported, never trusted, and nothing but the handshake is sent (§84). |
| 72 | CodeQL | `js/disabling-certificate-validation` | `apps/api/src/admin/host-security/host-runner.ts:410` | false positive | Admin → Security probes this host's own response headers over 127.0.0.1:443 with no credential; verification would hide the headers of a host whose certificate is the finding being reported (§84). |
| 73 | CodeQL | `js/request-forgery` | `apps/api/src/platform/public-url.service.ts:180` | **fixed** | Fixed in 0.191: the reachability probe resolves the name once, refuses link-local (169.254.169.254), unspecified, multicast and reserved addresses, connects to the judged address with SNI and Host kept, verifies TLS, follows no redirect and reads 2,000 bytes. |
| 74 | CodeQL | `js/clear-text-storage-of-sensitive-data` | `apps/api/src/auth/auth.controller.ts:269` | false positive | The access_token cookie is the session JWT minted after a password change, never the password: HttpOnly, Secure in production, SameSite=Strict. A session cookie is where it belongs. |
| 75 | CodeQL | `js/clear-text-storage-of-sensitive-data` | `apps/api/src/tray/tray.controller.ts:260` | false positive | The /assist cookie is the chat page's one session token (HttpOnly; Secure; SameSite=Strict; Path=/assist, §55), exchanged from a one-time code; storing it in a cookie is the design. |
| 76 | CodeQL | `js/clear-text-logging` | `apps/api/scripts/e2e-host-security.mjs:82` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 77 | CodeQL | `js/clear-text-logging` | `apps/api/scripts/e2e-host-security.mjs:487` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 78 | CodeQL | `js/clear-text-logging` | `apps/api/scripts/e2e-patch-references.mjs:56` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 79 | CodeQL | `js/clear-text-logging` | `apps/api/scripts/e2e-patch-references.mjs:239` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 80 | CodeQL | `js/clear-text-logging` | `apps/api/scripts/e2e-vuln-sentry.mjs:72` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 81 | CodeQL | `js/clear-text-logging` | `apps/api/scripts/e2e-vuln-sentry.mjs:505` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 82 | CodeQL | `js/clear-text-logging` | `apps/api/scripts/unit-host-security.mjs:323` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 83 | CodeQL | `js/clear-text-logging` | `tools/lab/merge-evidence.mjs:309` | used in tests | Test or lab output naming a fixture field (password_auth, apikey, noAuth) or a check's detail on a scratch stack; no real credential exists there. |
| 84 | CodeQL | `js/regex-injection` | `apps/api/src/public/windows-script.ts:118` | false positive | The variable names matched in windows-script.ts's self-check come from the generated script's own row literals, matched by [A-Za-z0-9]+ first: no metacharacter can reach the RegExp. |
| 85 | CodeQL | `js/shell-command-injection-from-environment` | `apps/api/scripts/unit-signed-release.mjs:106` | used in tests | unit-signed-release.mjs sources the repository's own deploy/release/lib.sh by an absolute path to test it. |
| 86 | CodeQL | `js/shell-command-injection-from-environment` | `apps/api/scripts/unit-signed-release.mjs:108` | used in tests | unit-signed-release.mjs sources the repository's own deploy/release/lib.sh by an absolute path to test it. |
| 87 | CodeQL | `js/command-line-injection` | `apps/api/scripts/e2e-macos-agent.mjs:363` | used in tests | Test or capture script running a command built from its own fixture or an operator-set environment variable (the binary path under test) on a scratch machine. |
| 88 | CodeQL | `js/insufficient-password-hash` | `apps/api/scripts/e2e-adoption.mjs:75` | used in tests | Test or compat script hashing a fixture API key or password the way the server stores it (API keys are SHA-256 of 256-bit randoms; argon2 elsewhere) to seed a scratch database. |
| 89 | CodeQL | `js/insufficient-password-hash` | `apps/api/scripts/e2e-remote-access.mjs:110` | used in tests | Test or compat script hashing a fixture API key or password the way the server stores it (API keys are SHA-256 of 256-bit randoms; argon2 elsewhere) to seed a scratch database. |
| 90 | CodeQL | `js/insufficient-password-hash` | `scripts/compat-wire.mjs:74` | used in tests | Test or compat script hashing a fixture API key or password the way the server stores it (API keys are SHA-256 of 256-bit randoms; argon2 elsewhere) to seed a scratch database. |
| 91 | CodeQL | `js/insecure-randomness` | `apps/api/scripts/e2e-macos-agent.mjs:176` | used in tests | e2e suite: Math.random picks a fixture 10.x address and RustDesk id for a scratch database; nothing secret. |
| 92 | CodeQL | `js/insecure-randomness` | `apps/api/scripts/e2e-linux-agent.mjs:134` | used in tests | e2e suite: Math.random picks a fixture 10.x address and RustDesk id for a scratch database; nothing secret. |
| 93 | CodeQL | `js/xss-through-dom` | `apps/web/app/(app)/automation/schedules/page.tsx:58` | **fixed** | Fixed in 0.191: the business id put in the New schedule link is encodeURIComponent-ed (it came from the select, which React escapes, but it is now one query value whatever it holds). |
| 94 | CodeQL | `js/xss-through-dom` | `apps/web/components/reports/customer-report-branding-card.tsx:118` | false positive | The img src is URL.createObjectURL of the file the person just picked (a blob: URL, revoked on change); no text is reinterpreted as HTML. |
| 95 | CodeQL | `js/reflected-xss` | `apps/api/scripts/e2e-signed-release.mjs:143` | used in tests | The e2e-signed-release loopback stand-in echoes a test path back to the suite; never served to a browser. |
| 96 | CodeQL | `js/reflected-xss` | `apps/api/src/public/public.controller.ts:444` | false positive | res.send(script) answers text/plain with Content-Disposition attachment and helmet nosniff; installer scripts, never HTML. |
| 97 | CodeQL | `js/reflected-xss` | `apps/api/src/security-center/security-vulnerabilities.controller.ts:79` | false positive | The export is text/csv or application/json with Content-Disposition attachment and nosniff; filters pass parseVulnQuery's closed lists first. |
| 98 | CodeQL | `js/reflected-xss` | `apps/api/src/security-center/vuln-apps.controller.ts:59` | false positive | The export is text/csv or application/json with Content-Disposition attachment and nosniff; filters pass parseAppsQuery's closed lists first. |
| 99 | CodeQL | `js/useless-regexp-character-escape` | `apps/api/src/public/windows-script.ts:0` | false positive | \\$ in windows-script.ts is the escape that keeps a PowerShell $ from opening a ${…} in a JS template literal; the text is a PowerShell script, never used as a regular expression. |
| 100 | CodeQL | `js/useless-regexp-character-escape` | `apps/api/src/public/windows-script.ts:0` | false positive | \\$ in windows-script.ts is the escape that keeps a PowerShell $ from opening a ${…} in a JS template literal; the text is a PowerShell script, never used as a regular expression. |
| 101 | CodeQL | `js/useless-regexp-character-escape` | `apps/api/src/public/windows-script.ts:1320` | false positive | \\$ in windows-script.ts is the escape that keeps a PowerShell $ from opening a ${…} in a JS template literal; the text is a PowerShell script, never used as a regular expression. |
| 102 | CodeQL | `js/useless-regexp-character-escape` | `apps/api/src/public/windows-script.ts:0` | false positive | \\$ in windows-script.ts is the escape that keeps a PowerShell $ from opening a ${…} in a JS template literal; the text is a PowerShell script, never used as a regular expression. |
| 103 | CodeQL | `js/useless-regexp-character-escape` | `apps/api/src/public/windows-script.ts:0` | false positive | \\$ in windows-script.ts is the escape that keeps a PowerShell $ from opening a ${…} in a JS template literal; the text is a PowerShell script, never used as a regular expression. |
| 104 | CodeQL | `js/incomplete-url-substring-sanitization` | `apps/api/scripts/e2e-integration.mjs:444` | used in tests | A test asserting a redirect target from the loopback mock IdP; it checks the suite's own fixture, not an allowlist. |
| 105 | CodeQL | `js/path-injection` | `apps/api/src/update-trust/update-trust.controller.ts:53` | false positive | Update mirror paths: every segment must match a strict charset with no "..", at most five, then realpath containment under metadata/ or targets/ and a regular-file check (0.187 triage) before sendFile. |
| 106 | CodeQL | `js/path-injection` | `apps/api/src/update-trust/update-trust.service.ts:99` | false positive | Update mirror paths: every segment must match a strict charset with no "..", at most five, then realpath containment under metadata/ or targets/ and a regular-file check (0.187 triage) before sendFile. |
| 107 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-apikey-identity.mjs:64` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 108 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-apikey-identity.mjs:65` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 109 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-invite-accept.mjs:66` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 110 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-invite-accept.mjs:67` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 111 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-mfa-enrol.mjs:57` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 112 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-mfa-enrol.mjs:58` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 113 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-public-api-limits.mjs:54` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 114 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-public-api-limits.mjs:55` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 115 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-remediation-act.mjs:63` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 116 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-remediation-act.mjs:64` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 117 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-remediation-webhooks.mjs:66` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 118 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-remediation-webhooks.mjs:67` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 119 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-security-public-api.mjs:69` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 120 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-security-public-api.mjs:70` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 121 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-security-requests.mjs:71` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 122 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-security-requests.mjs:72` | used in tests | e2e suite picking a fixture IP block (randomBytes(1)[0] % 200) under 198.51.100.0/24; uniformity does not matter and nothing is secret. |
| 123 | CodeQL | `js/bad-tag-filter` | `apps/api/scripts/e2e-integration.mjs:420` | used in tests | A test asserting no <script> tag appears in a page or export it fetched; the stricter real escaping is in the product, the test pattern only reads. |
| 124 | CodeQL | `js/bad-tag-filter` | `apps/api/scripts/e2e-system-inventory.mjs:257` | used in tests | A test asserting no <script> tag appears in a page or export it fetched; the stricter real escaping is in the product, the test pattern only reads. |
| 125 | CodeQL | `js/double-escaping` | `apps/web/scripts/gen-docs-bundle.mjs:168` | **fixed** | Fixed in 0.191: gen-docs-bundle decodes &amp; last, so &amp;#39; is no longer unescaped twice in a heading's slug and table of contents. |
| 126 | CodeQL | `js/double-escaping` | `scripts/check-security-invariants.mjs:15436` | used in tests | check-security-invariants.mjs unescapes JS string literals from this repository's own source to compare text; a validator, not edited here (CLAUDE.md), and no outside input. |
| 127 | CodeQL | `js/incomplete-sanitization` | `apps/api/scripts/unit-msa-grants.mjs:58` | **fixed** | Fixed in 0.191: the prefix comparison uses replaceAll, so every newline is escaped (the prefix has one; the check is now right for any). |
| 128 | CodeQL | `js/incomplete-sanitization` | `apps/web/scripts/screen-reader/judge.mjs:176` | **fixed** | Fixed in 0.191: the Markdown table cell escapes backslashes before pipes (check-versions.mjs: the version is fully regex-escaped). |
| 129 | CodeQL | `js/incomplete-sanitization` | `scripts/check-versions.mjs:47` | **fixed** | Fixed in 0.191: the Markdown table cell escapes backslashes before pipes (check-versions.mjs: the version is fully regex-escaped). |
| 130 | CodeQL | `js/incomplete-sanitization` | `scripts/dev-status.mjs:303` | **fixed** | Fixed in 0.191: the Markdown table cell escapes backslashes before pipes (check-versions.mjs: the version is fully regex-escaped). |
| 131 | CodeQL | `js/incomplete-sanitization` | `scripts/scan-gate.mjs:161` | **fixed** | Fixed in 0.191: the Markdown table cell escapes backslashes before pipes (check-versions.mjs: the version is fully regex-escaped). |
| 132 | CodeQL | `js/incomplete-sanitization` | `scripts/video-captions.mjs:47` | **fixed** | Fixed in 0.191: the Markdown table cell escapes backslashes before pipes (check-versions.mjs: the version is fully regex-escaped). |
| 133 | CodeQL | `js/incomplete-sanitization` | `tools/lab/posix/security-lab.mjs:199` | **fixed** | Fixed in 0.191: the Markdown table cell escapes backslashes before pipes (check-versions.mjs: the version is fully regex-escaped). |
| 134 | CodeQL | `js/incomplete-sanitization` | `tools/lab/merge-evidence.mjs:307` | **fixed** | Fixed in 0.191: the Markdown table cell escapes backslashes before pipes (check-versions.mjs: the version is fully regex-escaped). |
| 135 | CodeQL | `js/incomplete-sanitization` | `scripts/check-security-invariants.mjs:7626` | used in tests | check-security-invariants.mjs builds patterns from this repository's own constants (ids, method names) that contain no backslash; a validator, not edited here. |
| 136 | CodeQL | `js/incomplete-sanitization` | `scripts/check-security-invariants.mjs:8183` | used in tests | check-security-invariants.mjs builds patterns from this repository's own constants (ids, method names) that contain no backslash; a validator, not edited here. |
| 137 | CodeQL | `js/incomplete-sanitization` | `scripts/check-security-invariants.mjs:12294` | used in tests | check-security-invariants.mjs builds patterns from this repository's own constants (ids, method names) that contain no backslash; a validator, not edited here. |
| 138 | CodeQL | `js/incomplete-multi-character-sanitization` | `apps/web/scripts/capture-video.mjs:126` | used in tests | capture-video.mjs strips tags from its own caption strings for the capture log; the HTML is the script's own. |
| 139 | CodeQL | `js/incomplete-multi-character-sanitization` | `apps/web/scripts/gen-docs-bundle.mjs:168` | used in tests | gen-docs-bundle.mjs strips tags from marked's rendering of this repository's own docs to make heading slugs; no outside input, and React escapes the TOC text. |
| 140 | CodeQL | `js/identity-replacement` | `apps/api/scripts/unit-terminal.mjs:38` | **fixed** | Fixed in 0.191: the no-op .replace(/<</g, '<<') is gone; the Go constant is evaluated as it is. |
| 141 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-remediation-webhooks.mjs:62` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 142 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-remediation-webhooks.mjs:305` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 143 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-security-webhooks.mjs:71` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 144 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-security-webhook-events.mjs:62` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 145 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-security-webhooks.mjs:477` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 146 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-security-webhook-events.mjs:506` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 147 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-tray.mjs:85` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 148 | CodeQL | `js/log-injection` | `apps/api/scripts/e2e-tray.mjs:716` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 149 | CodeQL | `js/log-injection` | `apps/api/scripts/unit-warranty-vendors.mjs:33` | used in tests | Test stand-in (loopback webhook receiver, tray or vendor stub) logging what the suite itself sent it. |
| 150 | CodeQL | `js/file-system-race` | `apps/api/scripts/e2e-linux-agent.mjs:384` | used in tests | Test or repository script checking then reading or writing its own scratch or generated file; no other user writes there. |
| 151 | CodeQL | `js/file-system-race` | `apps/api/scripts/e2e-linux-agent.mjs:394` | used in tests | Test or repository script checking then reading or writing its own scratch or generated file; no other user writes there. |
| 152 | CodeQL | `js/file-system-race` | `apps/api/scripts/e2e-panel-upgrade.mjs:97` | used in tests | Test or repository script checking then reading or writing its own scratch or generated file; no other user writes there. |
| 153 | CodeQL | `js/file-system-race` | `apps/api/scripts/e2e-signed-release.mjs:117` | used in tests | Test or repository script checking then reading or writing its own scratch or generated file; no other user writes there. |
| 154 | CodeQL | `js/file-system-race` | `apps/api/src/approval-signer/main.ts:75` | **fixed** | Fixed in 0.191: signer keygen no longer checks existsSync before writing; the wx flag alone decides, and EEXIST is the refusal. |
| 155 | CodeQL | `js/file-system-race` | `apps/api/src/cli/rem0te-audit.ts:71` | **fixed** | Fixed in 0.191: audit-key keygen no longer checks existsSync before writing; the wx flag alone decides, and EEXIST is the refusal. |
| 156 | CodeQL | `js/file-system-race` | `apps/api/src/public/windows-msi.ts:220` | **fixed** | Fixed in 0.191: the built .msi is opened once and its size checked and bytes read through that handle (it was stat then readFile on the path, in a private 0700 directory). |
| 157 | CodeQL | `js/file-system-race` | `apps/api/src/public/public.controller.ts:509` | **fixed** | Fixed in 0.191: the tray binary is opened once, then fstat-ed and hashed through that descriptor, so the bytes hashed are the bytes whose type and size were checked. |
| 158 | CodeQL | `js/file-system-race` | `scripts/gen-basemap.mjs:48` | used in tests | Test or repository script checking then reading or writing its own scratch or generated file; no other user writes there. |
| 159 | CodeQL | `js/file-system-race` | `scripts/release-evidence.mjs:331` | used in tests | Test or repository script checking then reading or writing its own scratch or generated file; no other user writes there. |
| 160 | CodeQL | `js/remote-property-injection` | `apps/api/scripts/lib/smtp-sink.mjs:23` | **fixed** | Fixed in 0.191: the test SMTP sink's header map is Object.create(null). CodeQL does not model `Object.create(null)` and still reports it on 0.191.2, so it was dismissed as used in tests on 2026-12-11. |
| 161 | CodeQL | `js/remote-property-injection` | `apps/api/src/device-views/group-rule.ts:68` | **fixed** | Fixed in 0.191: keys were already refused unless on RULE_KEYS; the object they are copied into is now Object.create(null), so no key can reach Object.prototype whatever the list becomes. CodeQL does not model `Object.create(null)` and still reports it on 0.191.2, so it was dismissed as false positive on 2026-12-11. |
| 162 | CodeQL | `js/remote-property-injection` | `apps/api/src/device-views/group-rule.ts:69` | **fixed** | Fixed in 0.191: keys were already refused unless on RULE_KEYS; the object they are copied into is now Object.create(null), so no key can reach Object.prototype whatever the list becomes. CodeQL does not model `Object.create(null)` and still reports it on 0.191.2, so it was dismissed as false positive on 2026-12-11. |
| 163 | CodeQL | `js/remote-property-injection` | `apps/api/src/device-views/rules.ts:99` | **fixed** | Fixed in 0.191: keys were already refused unless on LIST_FILTER_KEYS; the object they are copied into is now Object.create(null). CodeQL does not model `Object.create(null)` and still reports it on 0.191.2, so it was dismissed as false positive on 2026-12-11. |
| 164 | CodeQL | `js/remote-property-injection` | `apps/api/src/device-views/rules.ts:100` | **fixed** | Fixed in 0.191: keys were already refused unless on LIST_FILTER_KEYS; the object they are copied into is now Object.create(null). CodeQL does not model `Object.create(null)` and still reports it on 0.191.2, so it was dismissed as false positive on 2026-12-11. |
| 165 | CodeQL | `js/remote-property-injection` | `apps/api/src/monitoring/false-positive.service.ts:175` | false positive | reason is z.enum(FP_REASONS)-validated before recommend(); only those closed keys are ever written into the reasons tally. |
| 166 | CodeQL | `js/remote-property-injection` | `apps/api/src/monitoring/false-positive.service.ts:188` | false positive | reason is z.enum(FP_REASONS)-validated before recommend(); only those closed keys are ever written into the reasons tally. |
| 167 | CodeQL | `js/remote-property-injection` | `apps/api/src/security-center/posix-facts.ts:119` | false positive | A key is copied only after Object.prototype.hasOwnProperty.call(spec, k) against the constant POSIX_FACTS list (§119) and its value is checked against that key's closed value list. |
| 168 | CodeQL | `js/insecure-temporary-file` | `tools/lab/posix/security-lab.mjs:237` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 169 | CodeQL | `js/insecure-temporary-file` | `tools/lab/posix/security-lab.mjs:293` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 170 | CodeQL | `js/insecure-temporary-file` | `tools/lab/posix/security-lab.mjs:294` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 171 | CodeQL | `js/insecure-temporary-file` | `tools/lab/windows/install-detect-lab.mjs:287` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 172 | CodeQL | `js/insecure-temporary-file` | `tools/lab/windows/diagnostics-lab.mjs:417` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 173 | CodeQL | `js/insecure-temporary-file` | `tools/lab/windows/diagnostics-lab.mjs:435` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 174 | CodeQL | `js/insecure-temporary-file` | `tools/lab/windows/install-detect-lab.mjs:402` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 175 | CodeQL | `js/insecure-temporary-file` | `tools/lab/windows/security-lab.mjs:274` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 176 | CodeQL | `js/insecure-temporary-file` | `tools/lab/windows/security-lab.mjs:370` | **fixed** | Fixed in 0.191: without --part or RUNNER_TEMP the lab writes into a fresh mkdtempSync directory (0700) under the temp dir, never the predictable tmpdir()/lab-part. |
| 177 | CodeQL | `js/client-side-request-forgery` | `apps/web/lib/api-client.ts:1494` | **fixed** | Fixed in 0.191: the script version id from the address bar is encodeURIComponent-ed into one path segment, so it cannot name another API path. |
| 178 | CodeQL | `js/client-side-request-forgery` | `apps/web/lib/api-client.ts:1522` | **fixed** | Fixed in 0.191: the schedule id from the address bar is encodeURIComponent-ed into one path segment, so it cannot name another API path. |
| 179 | CodeQL | `js/indirect-command-line-injection` | `apps/api/scripts/e2e-macos-agent.mjs:143` | used in tests | Test or capture script running a command built from its own fixture or an operator-set environment variable (the binary path under test) on a scratch machine. |
| 180 | CodeQL | `js/indirect-command-line-injection` | `apps/web/scripts/capture-media.mjs:63` | used in tests | Test or capture script running a command built from its own fixture or an operator-set environment variable (the binary path under test) on a scratch machine. |
| 181 | CodeQL | `js/indirect-command-line-injection` | `apps/web/scripts/capture-video.mjs:268` | used in tests | Test or capture script running a command built from its own fixture or an operator-set environment variable (the binary path under test) on a scratch machine. |
| 182 | CodeQL | `js/file-access-to-http` | `apps/api/scripts/bench-heartbeat.mjs:130` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 183 | CodeQL | `js/file-access-to-http` | `apps/api/scripts/e2e-add-device.mjs:124` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 184 | CodeQL | `js/file-access-to-http` | `apps/api/scripts/e2e-linux-agent.mjs:101` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 185 | CodeQL | `js/file-access-to-http` | `apps/api/scripts/e2e-mdm-apple.mjs:120` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 186 | CodeQL | `js/file-access-to-http` | `apps/api/scripts/e2e-mdm-apple.mjs:215` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 187 | CodeQL | `js/file-access-to-http` | `apps/api/scripts/e2e-route-access.mjs:201` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 188 | CodeQL | `js/file-access-to-http` | `apps/api/scripts/e2e-signed-release.mjs:166` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 189 | CodeQL | `js/file-access-to-http` | `apps/api/src/integration/signer.ts:79` | false positive | Integration peers come from the root-owned peers file (§16); requests are Ed25519-signed, redirect: error, time and size bounded. Reading the destination from that file is the design. |
| 190 | CodeQL | `js/file-access-to-http` | `scripts/compat-wire.mjs:123` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 191 | CodeQL | `js/file-access-to-http` | `scripts/compat-wire.mjs:123` | used in tests | Test or tooling script: sends a fixture or file the test itself wrote to its loopback scratch API or stand-in. Never shipped. |
| 192 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/bench-console.mjs:228` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 193 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-action-retry.mjs:151` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 194 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-action-retry.mjs:215` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 195 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-add-device.mjs:304` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 196 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-add-device.mjs:305` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 197 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-add-device.mjs:312` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 198 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-approved-action.mjs:203` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 199 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-approved-action.mjs:319` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 200 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-approved-action.mjs:436` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 201 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-automation-schedule.mjs:193` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 202 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-automation-schedule.mjs:195` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 203 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-automation-schedule.mjs:282` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 204 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-containment.mjs:179` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 205 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-containment.mjs:404` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 206 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-linux-agent.mjs:230` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 207 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-linux-agent.mjs:236` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 208 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-maintenance-actions.mjs:162` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 209 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-macos-agent.mjs:318` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 210 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-macos-agent.mjs:324` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 211 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-maintenance-actions.mjs:253` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 212 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-macos-agent.mjs:334` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 213 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-mdm-apple.mjs:372` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 214 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-mdm-apple.mjs:452` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 215 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-patch-policies.mjs:203` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 216 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-restart-window-settings.mjs:178` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 217 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-restart-windows.mjs:169` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 218 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-revocation.mjs:171` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 219 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-revocation.mjs:173` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 220 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-revocation.mjs:175` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 221 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-revocation.mjs:249` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 222 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-script-run.mjs:189` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 223 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-script-run.mjs:192` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 224 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-script-run.mjs:263` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 225 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-service-process.mjs:192` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 226 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-service-process.mjs:291` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 227 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-service-process.mjs:497` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 228 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-software-catalog.mjs:279` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 229 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-software-catalog.mjs:379` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 230 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-software-deploy.mjs:232` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 231 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-software-deploy.mjs:342` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 232 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-staged-patching.mjs:167` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 233 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-task-progress.mjs:161` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 234 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/interop-clientst0r.mjs:85` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 235 | CodeQL | `js/http-to-file-access` | `scripts/gen-basemap.mjs:48` | used in tests | Test, benchmark or capture script: writes what a loopback test API or stand-in returned into its own scratch directory. Never shipped; scratch databases only. |
| 236 | CodeQL | `js/regex/missing-regexp-anchor` | `apps/api/scripts/e2e-mdm-android.mjs:481` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 237 | CodeQL | `js/regex/missing-regexp-anchor` | `apps/api/scripts/e2e-signed-release.mjs:191` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 238 | CodeQL | `js/regex/missing-regexp-anchor` | `apps/api/scripts/unit-signed-installer.mjs:63` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 239 | CodeQL | `js/regex/missing-regexp-anchor` | `apps/api/scripts/unit-signed-installer.mjs:64` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 240 | CodeQL | `js/regex/missing-regexp-anchor` | `apps/api/scripts/unit-sso-identity.mjs:87` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 241 | CodeQL | `js/regex/missing-regexp-anchor` | `apps/api/scripts/unit-warranty.mjs:88` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 242 | CodeQL | `js/regex/missing-regexp-anchor` | `apps/web/scripts/e2e-ui.mjs:4600` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 243 | CodeQL | `js/regex/missing-regexp-anchor` | `scripts/check-security-invariants.mjs:5815` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 244 | CodeQL | `js/regex/missing-regexp-anchor` | `scripts/check-security-invariants.mjs:8583` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 245 | CodeQL | `js/regex/missing-regexp-anchor` | `scripts/check-security-invariants.mjs:8882` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 246 | CodeQL | `js/regex/missing-regexp-anchor` | `scripts/check-security-invariants.mjs:9557` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 247 | CodeQL | `js/regex/missing-regexp-anchor` | `scripts/check-security-invariants.mjs:13714` | used in tests | A test assertion or invariant check matching source text or a stand-in path, not validating a URL or host; an unanchored match only makes the check looser in its own file. |
| 248 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-integration-r3.mjs:103` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 249 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-integration-r3.mjs:107` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 250 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-integration.mjs:110` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 251 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-security-kev-events.mjs:236` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 252 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-security-kev-events.mjs:261` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 253 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-security-kev-events.mjs:261` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 254 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-security-webhook-events.mjs:448` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 255 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-sso-identity.mjs:194` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 256 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-ticket-workflow.mjs:100` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 257 | CodeQL | `js/user-controlled-bypass` | `apps/api/scripts/e2e-ticket-workflow.mjs:135` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |
| 258 | CodeQL | `js/user-controlled-bypass` | `apps/api/src/auth/auth.service.ts:617` | false positive | updateProfile asks for the current password only when the email actually changes (compared with the stored one); an unchanged email changes nothing, so no sensitive action is skipped. |
| 259 | CodeQL | `js/user-controlled-bypass` | `apps/api/src/auth/auth.service.ts:622` | false positive | updateProfile asks for the current password only when the email actually changes (compared with the stored one); an unchanged email changes nothing, so no sensitive action is skipped. |
| 260 | CodeQL | `js/user-controlled-bypass` | `apps/api/src/auth/auth.service.ts:718` | false positive | verifyStepUp: the caller chooses TOTP or password, but an account with an authenticator is refused without a TOTP code (TOTP_REQUIRED) and whichever proof is given is verified before ok. |
| 261 | CodeQL | `js/user-controlled-bypass` | `apps/api/src/auth/auth.service.ts:721` | false positive | verifyStepUp: the caller chooses TOTP or password, but an account with an authenticator is refused without a TOTP code (TOTP_REQUIRED) and whichever proof is given is verified before ok. |
| 262 | CodeQL | `js/user-controlled-bypass` | `apps/api/src/offboarding/offboarding.service.ts:199` | false positive | scope is the business returned by authorize(), which has already checked the actor against it; isPlatformAdmin is from the session, not the request. |
| 263 | CodeQL | `js/user-controlled-bypass` | `apps/web/scripts/e2e-ui.mjs:2968` | used in tests | Loopback test stand-in (peer, IdP, receiver) deciding its answer from the suite's own request; it guards nothing real. |

## GitHub code scanning, after 0.191 (2026-12-11)

The owner dismissed 0.191's dispositions on GitHub on 2026-12-11: 222 alerts
(83 false positive, 139 used in tests), each with its reason as the comment.
GitHub closed 34 of 0.191's fixes itself; five more (#160–#164, above) were
dismissed because CodeQL does not model the prototype-less object that fixes
them. The run on 0.191 itself raised seven new alerts:

| # | Tool | Rule | Location | Disposition | Reason |
|---|---|---|---|---|---|
| 264 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-policy-expiry.mjs:189` | used in tests | The suite writes the approval keys its own loopback scratch API served to a temporary folder for the agent simulator. |
| 265 | CodeQL | `js/http-to-file-access` | `apps/api/scripts/e2e-policy-expiry.mjs:273` | used in tests | As #264. |
| 266 | Semgrep | `detect-insecure-websocket` | `docs/security-scans.md:257` | false positive | A row of this page's table describing #40 (`hbbs-probe.py --no-tls`); documentation, no code. |
| 267 | Semgrep | `pnpm-trust-policy` | `pnpm-workspace.yaml:1` | **fixed** | Fixed in 0.195: `trustPolicy: no-downgrade` with the three refused versions excluded by exact version (lint/build tooling only); the frozen install passes and §183 holds the policy |
| 268 | Semgrep | `pnpm-minimum-release-age` | `pnpm-workspace.yaml:12` | won't fix now | The rule asks for 10080 minutes. Tried on 2026-12-11: pnpm 11.27 then refuses 52 locked entries published after 2026-12-04 (Next 16.5.1, Radix) and fails every frozen install. It stays 1440; Dependabot's seven-day cooldown already holds its own updates back a week (`sec.pnpm-release-age-7d`). |
| 269 | CodeQL | `js/incomplete-multi-character-sanitization` | `apps/web/scripts/gen-docs-bundle.mjs:169` | **fixed** | Fixed in 0.191.3: a heading's table-of-contents text has tags stripped until none is left, then any stray `<` or `>`. Build time, over this repository's own pages. |
| 270 | CodeQL | `js/log-injection` | `apps/api/scripts/unit-code-scanning.mjs:20` | used in tests | A CI unit test printing its own check names. |
| 273 | CodeQL | `js/insufficient-password-hash` | `apps/api/scripts/e2e-rotate-after-use.mjs:113` | used in tests | As #88 (0.194): the suite seeds its scratch database with a fixture device secret hashed the way the server stores it (SHA-256 of a random secret) and checks the staged password's SHA-256 the heartbeat hands out. No user password is hashed. |

### Triaged 2026-12-29 (0.311.6)

The owner asked for these to be recorded and dismissed on GitHub (2026-12-29).
Raised on the stack pull requests' merge refs and on `main`:

| # | Tool | Rule | Location | Disposition | Reason |
|---|---|---|---|---|---|
| 283 | CodeQL | `js/clear-text-storage-of-sensitive-data` | `apps/api/src/tray/tray.controller.ts:276` | false positive | As #75: the /assist cookie is the chat page's one session token (HttpOnly; Secure; SameSite=Strict; Path=/assist, §55); the alert was raised again when the line moved. |
| 465 | CodeQL | `go/weak-sensitive-data-hashing` | `tools/windows-installer/internal/action/localadmin.go:466` | false positive | `Commitment` is a domain-separated SHA-256 of a random salt and a password the agent drew itself (crypto/rand, §271), sent beside the escrow ciphertext so the portal can check the plaintext it opens. It is not stored password hashing and the input is not guessable. |
| 477 | Semgrep | `trailofbits.go.invalid-usage-of-modified-variable` | `tools/windows-installer/cmd/rem0te-linux-worker/main.go:176` | false positive | `linuxworker.PollOnce` returns `(Summary, error)`: a value, never a nil pointer, so reading `s.Restart` on the error path cannot dereference nil. |
| 479 | Semgrep | `trailofbits.go.invalid-usage-of-modified-variable` | `tools/windows-installer/cmd/rem0te-macos-worker/main.go:155` | false positive | As #477 (the macOS worker's copy of the same loop, 0.310). |
| 480 | CodeQL | `go/weak-sensitive-data-hashing` | `tools/windows-installer/cmd/rem0te-action-sim/linuxworker_linux.go:70` | used in tests | The action simulator's stand-in RustDesk writes the SHA-256 of the test password it was given so the e2e can compare it (0.309, §313). Never shipped. |
| 481 | CodeQL | `js/insufficient-password-hash` | `apps/api/scripts/e2e-linux-worker.mjs:85` | used in tests | As #273: the suite hashes its own random test password to compare with the simulator's record. |

### Triaged 2027-01-01 (0.325.10)

Raised on pull request #461's merge ref. The repository's own Semgrep gate
passed, because it honours the inline `nosemgrep` annotations. GitHub's
code-scanning check does not, so it failed. The eight fixed alerts close when
the next analysis runs. The false positives are recorded here and are **not
dismissed on GitHub**: dismissing them is for the owner.

| # | Tool | Rule | Location | Disposition | Reason |
|---|---|---|---|---|---|
| 497 | CodeQL | `js/identity-replacement` | `apps/api/scripts/unit-defensive-contracts.mjs:140` | fixed | A no-op `.replace` left in a test's expected value; removed. |
| 498–501 | CodeQL | `js/biased-cryptographic-random` | `apps/api/scripts/e2e-authz-matrix.mjs:55`, `e2e-username-sign-in.mjs:57` | fixed | A test's address-block offset used `randomBytes(1)[0] % 200`, which is slightly biased. It is not a secret, but `randomInt(200)` is the right call. |
| 502 | CodeQL | `js/incomplete-sanitization` | `scripts/gen-security-matrix.mjs:48` | fixed | A table cell escaped `\|` but not `\\`, so a backslash before a pipe could split the cell. Backslashes are now escaped first. The generated files are unchanged. |
| 503 | CodeQL | `js/incomplete-sanitization` | `scripts/release-decision.mjs:288` | fixed | As #502, in the job summary's table. `unit-release-decision.mjs` now covers it. |
| 504 | CodeQL | `js/incomplete-sanitization` | `scripts/check-security-invariants.mjs` (§340) | fixed | The key was regex-escaped for `.` only. Every key comes from a constant list, but it is now fully escaped. The check's meaning is unchanged. |
| 505 | CodeQL | `js/http-to-file-access` | `apps/api/src/tenants/tenants.controller.ts:134` | false positive | Storing the uploaded logo is the feature. The stored name is server-generated (`randomBytes`), not taken from the request. The bytes are judged by their signature before writing (§351), and the temporary file is created exclusively (`wx`). |
| 508 | Semgrep | `path-join-resolve-traversal` | `apps/api/src/tenants/tenants.controller.ts:135` | false positive | As #505: both joined names are random hex the server drew, under a fixed `UPLOAD_DIR`. |
| 506, 507 | CodeQL | `js/user-controlled-bypass` | `apps/api/src/auth/auth.service.ts:656,662` | false positive | The condition skips the current-password check only when the submitted username equals the current one. In that case nothing is written (`usernameChange` stays null). Any real change requires the password (§343, `e2e-username-sign-in.mjs`). |
| 509, 510 | Semgrep | `dangerous-exec-command` | `tools/windows-installer/action_windows.go:250`, `platform_windows.go:432` | false positive | As the 18 earlier dismissals of this rule: a fixed or absolute program, an argument array and no shell. Both sites carry the reviewed `nosemgrep` and are counted by §348. |
| 488, 489 | Semgrep | `detect-non-literal-regexp`, `regex-dos` | `apps/api/src/event-log-collection/redact.ts:78` | false positive | The expressions are compiled from the module's constant table, never from input. Each message is cut to `MESSAGE_MAX` (2,000) characters before any expression runs. |

## Semgrep gate and the 2026-12-12 audit (0.195)

The independent audit of 2026-12-12 noted that Semgrep reported six findings
while the workflow passed. Checked against HEAD (ec74c65c) on 2026-12-13, in
GitHub's processed SARIF of the last main run (62 results, 56 of them carrying
an inline `nosemgrep` suppression), the six unsuppressed results were:

| Rule | Location | Before 0.195 | 0.195 |
|---|---|---|---|
| `regex-dos` | `apps/api/src/public/installer-base.ts:17`, `:18`, `:19` | false positive (#26–#28): HOST and PORT are constants | **fixed**: `isHostPort` and `isConfiguredBase` parse the address, same strings accepted |
| `regex-dos` | `apps/api/scripts/bench-console.mjs:213` | used in tests (#2) | unchanged: a benchmark's own route list on a scratch stack; warning level, below the gate |
| `pnpm-trust-policy` | `pnpm-workspace.yaml:1` | won't fix now (#267) | unchanged (`sec.pnpm-trust-policy`) |
| `pnpm-minimum-release-age` | `pnpm-workspace.yaml:12` | won't fix now (#268) | unchanged |

The audit's five ESLint warnings were four `new RegExp` built from a variable
(`host-runner.ts:361`, `parsers.ts:227`, `pki.ts:166`, `pki.ts:351`, each
suppressed for Semgrep in 0.187 as constant input) and one `any`
(`key-throttler.guard.ts:41`). All five are fixed in code rather than
suppressed: a `*`-only glob matcher, one literal pattern per APT key, string
scanning for the PEM block and the plist value, and `Record<string, unknown>`.
`unit-text-match.mjs` compares each replacement with the pattern it replaced,
malformed input included. Lint now runs with `--max-warnings 0` (API and web:
0 problems).

**What blocks now** (`scripts/scan-gate.mjs --semgrep`, the `semgrep-gate`
job):

- a result with no inline suppression whose rule is at `error` level and not
  tagged LOW or MEDIUM CONFIDENCE (Semgrep's own tags; our rules in
  `semgrep-rules/` state none and so count), unless `.semgrep-gate.json`
  accepts that rule at that exact path with a reason;
- a run that did not complete (`executionSuccessful: false`);
- a file Semgrep could not fully read (an error notification, or a syntax or
  internal matching error, which Semgrep reports at warning level) that
  `.semgrep-gate.json` does not list as a known parse error, with a reason;
- a report that is missing (the upload step uses `if-no-files-found: error`),
  unreadable, not SARIF 2.1.0, not Semgrep's, without a results array, or
  from a run with no rules.

Everything else is listed in the job summary and stays in code scanning.
`.semgrep-gate.json` starts with no accepted results and eight known parse
errors, as the gate's first run on GitHub listed them (PR #350, run
49044578500). Four are workflows where Semgrep cannot parse a `${{ }}`
expression in a run step; the workflow audit (§177) reads them in full. Four
are shell scripts with valid Bash that Semgrep rejects: base-8 arithmetic, a
command substitution in a parameter default, a `/dev/tcp` redirection.
`unit-security-scans.mjs` runs `bash -n` on each. Before 0.195 these partial
scans were invisible. On that real report the gate lists 37 rows and blocks
none; with an empty exceptions file, the same report blocks on 34 rows. Existing code-scanning dismissals are kept as
they are: they are the historical record.

## Secret scanner review, 2026-12-13 (0.195)

The audit's redacted scan reported 109 candidate matches. The same review
here, with Gitleaks 8.30.1 (checksum verified). No value was printed:
findings were classified by rule, file and line, with values redacted.

| Scan | Matches | Verdict |
|---|---|---|
| Working tree, Gitleaks' default rules only (no allowlists) | 131: 126 in tracked files, 5 in untracked build output (`dist/`) | 123 in tests, fixtures, test keys and tooling; 1 in docs; 7 in other files, all false positives: 4 are `rem0te-…` encryption purpose labels in `mdm-setup.service.ts` and `warranty.service.ts`, 3 are made-up ids in the fixture generators `gen-msa-grant-fixture.mjs` and `gen-r3-examples.mjs` |
| Working tree, `.gitleaks.toml` | 5 before 0.195 → 1 after (untracked `dist/` only, which CI does not scan) | `e2e-mfa-enrol.mjs` ×2 (a route path), `unit-security-scans.mjs` (the gate test's fake finding), and a `private-key` in `e2e-signed-release.mjs`: a PEM header around made-up base64 that no key parser accepts, written to prove the release tool refuses key material. Each is now allowlisted by its exact path for that rule |
| Full history, every ref, `.gitleaks.toml` (what Monday's scheduled run reads) | 12, all `generic-api-key` | none blocks |

**Every private key in the repository is synthetic.** The public half of each
PEM private key in a tracked file was compared with production's public keys
(the six update-root keys, the approval signer's key and the MDM intermediate
CA), by fingerprint only. Result: 3 parseable keys, all the contract's
`*.TEST-ONLY.pem` examples, none matching; 2 blocks that are not keys at all
(placeholders). Nothing to escalate, and nothing to rotate.

**Test material cannot ship** (§183): the API compiles only `src` and
`prisma`; no file under `apps/api/src` names a TEST-ONLY key; the agent embeds
only its trust root, its icons and `wua.ps1`, and Go never builds `_test.go`
or `testdata/`; the in-app docs bundle reads only `docs/*.md`, so
`docs/contracts/.../examples/keys/` stays out.

### Follow-up on the owner's acceptance (0.195)

The owner accepted the remaining recommendations, and two of the exceptions turned out to be fixable after all:

- **`bench-console.mjs` regex-dos.** `BENCH_ONLY` is now a `|`-separated list of label fragments matched as
  plain text, in the same `A|B` form the docs already used. Nothing builds a regular expression from the
  environment any more.
- **`pnpm-trust-policy`.** `trustPolicy: no-downgrade` is on. A locked version whose trust evidence is weaker
  than an earlier release of the same package (lost provenance, a possible takeover) now fails the install.
  pnpm 11.27 refuses exactly three locked versions under it, all lint or build tooling and none in a production
  install: chokidar 4.0.3, eslint-import-resolver-typescript 3.10.1 and semver 6.3.1. Each is excluded by exact
  version, so a new release of any of them is still checked. With the exclusions,
  `pnpm install --frozen-lockfile` passes (975 entries); without them, it fails on exactly those three.

**`pnpm-minimum-release-age` stays a warning.** The setting is one day; Semgrep suggests seven. Seven would
reject 60 entries already locked since 2026-12-07 (Next 16.5.1 and Radix) and fail every install. Dependabot
already waits seven days before it proposes a version (cooldown). §183 holds the floor at one day.

## Suppressions

Each is narrow: a path, or an exact value shape, for a named rule. None turns
off a rule everywhere.

- **`.gitleaks.toml`** extends the default rules. Its allowlists: two value
  shapes (`rem0te-…` labels, `0123…` placeholders); the contract's examples
  and TEST-ONLY keys by path; each test fixture file by its own path for
  `generic-api-key` (and one each for `private-key` and
  `stripe-access-token`, and from 0.195 the signed-release test's placeholder
  key block); the removed RustDesk config for history.
- **`.trivyignore.yaml`**: one secret rule on one page, three Dockerfile checks
  on `.oss-scanner/Dockerfile`; each with a statement and an expiry.
- **`.semgrepignore`**: tests, capture tooling, the contract's examples and
  seven tooling scripts, each with its reason. Shipped code has none; its
  false positives are inline `nosemgrep: <rule> -- <reason> (0.187)`.
- **`.semgrep-gate.json`** (0.195): what the Semgrep gate accepts: one rule at
  one exact path, or one known parse error, each with its reason.
- **`.scan-exceptions.json`** (0.224, §219): every inline ShellCheck, Ruff and
  Bandit suppression and any cargo-audit advisory accepted, one rule at one
  file, each with its reason, evidence, owner and a review date at most a
  year ahead. CI fails on an unlisted, miscounted, stale, blanket or expired
  one. `ruff.toml` ignores nothing. From 0.225 (§220) it also holds every
  inline Semgrep suppression and the §9 fields of every `.trivyignore.yaml`
  entry, `.gitleaks.toml` allowlist and `.semgrepignore` pattern, reconciled
  one to one with those files; `.semgrep-gate.json`'s entries carry the same
  fields in place (*One register for every scanner's exceptions*, above).

When a suppression's expiry passes, the finding returns and is triaged again.
