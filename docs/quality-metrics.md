# Quality metrics and the weekly run

From 0.233 (§225) `.github/workflows/weekly-quality.yml` measures the whole
tree once a week and on demand, compares what it measures with the figures
committed in [`quality-baseline.json`](quality-baseline.json), and writes one
report. This page says what each measurement is, how it is taken, what the
baselines are, and what is not measured. The rules every change follows are
in [`ENGINEERING_STANDARDS.md`](../ENGINEERING_STANDARDS.md); the scans
themselves are [security-scans.md](security-scans.md).

## What the weekly run does

| Job | What it runs | Judged against |
|---|---|---|
| `scans` | `security-scans.yml` itself, through `workflow_call`: CodeQL, Gitleaks over all history, OSV-Scanner, Trivy, Semgrep, govulncheck, ShellCheck, cargo-audit, Bandit, Ruff, the remediation clock and the SBOM | its own gates; reported as that workflow's overall result |
| `dependencies` | `pnpm audit --prod` and `pnpm audit --dev`, recorded separately; deprecated packages in `pnpm-lock.yaml`, each marked production or not; toolchain support | a production critical or high advisory is FAIL, any other advisory WARNING; any deprecated package WARNING |
| `maintainability` | jscpd duplication; ESLint `complexity` and `max-lines` in a run of their own | the baseline (below) |
| `regression` | `pnpm build`, then every unit suite CI's `check` job runs, under coverage; the client bundle size from that build; API start-up time | a failing suite is FAIL; the baseline (below) |
| `report` | `scripts/quality-report.mjs` over every job's result and file | — |

The Go, Cargo and Python dependencies are covered by the called scans:
govulncheck and OSV-Scanner read `tools/windows-installer/go.mod`,
cargo-audit and OSV-Scanner the launcher's `Cargo.lock`. The only pinned
Python requirements are Bandit's own (`.github/bandit-requirements.txt`,
hash-pinned, a CI tool); Trivy's filesystem scan is the scanner that would
read them, and whether it does for that path has not been verified.

Toolchain support is decided offline from the repository's own pins: each
`node-version` in `ci.yml` against the Node.js release schedule written into
`scripts/quality-measure.mjs` (PASS, WARNING within 120 days of end of life,
FAIL after it). Go supports its two newest releases and the launcher has no
Rust toolchain pin, so neither can be decided without the network: both are
UNAVAILABLE, and `scanner-versions.yml` and govulncheck are what see the Go
toolchain.

## The report

`quality-report.json` (an artifact of the run, kept 30 days) and the run's
step summary carry the repository, version, commit and date; the tools and
their versions; tests passed, failed and skipped; coverage; dependency
findings; quality warnings; performance; the checks that did not run; and
the limitations. Each check is one of PASS, FAIL, WARNING, NOT RUN,
NOT APPLICABLE or UNAVAILABLE.

A check is PASS only when its job's result is `success` **and** the check
itself wrote PASS. A job that was cancelled, skipped or is missing is NOT RUN
whatever it left behind; one that failed is FAIL; one that succeeded without
writing its result is UNAVAILABLE, as is a state the report does not know.
Unavailable, skipped, cancelled or incomplete is never PASS. The overall
state is PASS only when every check is PASS or NOT APPLICABLE; FAIL wins;
anything else is WARNING. The report job fails the run when the overall
state is FAIL.

Measuring steps continue on error, so one tool that crashes leaves its
check UNAVAILABLE and the others still run. Each measurement exits 0 once its
result is written (the report judges); `--exit-code` makes it exit 1 on FAIL
for a local run.

`apps/api/scripts/unit-quality-report.mjs` (CI's `check` job) proves the
mapping for every job result against every file state, and the baseline
judgements at their boundaries; `check-security-invariants.mjs` (§225) runs
the same matrix against the module.

## Baselines

Every figure below was measured on the development host on 2026-12-17, on
the 0.233 branch, whose application code (`apps/api/src`, `apps/web`) is that
of commit `6ff38087` (0.230.0); `quality-baseline.json` records the date,
commit and method beside each. None was estimated.

### Coverage

| Scope | Files | Lines (compared) | Functions | Branches |
|---|---|---|---|---|
| API overall | 713 | 63.9% (91912 of 143835) | 38.89% (2512 of 6460) | 87.05% |
| Security-sensitive | 137 | 64.01% (16601 of 25933) | 47.51% (543 of 1143) | 82.41% |

c8 12.0.0. Statements equal lines here: V8 coverage maps to lines, not statements. The branch figure is V8's, which counts only the branches of functions that ran, so it reads far higher than the line figure and is not compared; the function figure counts every arrow function and callback. Measured with 182 of 184 suites passing: the two failures were this change's own unfinished state at the time (the roadmap's generated files not yet regenerated, and this baseline not yet written), neither of which loads API code.

How: `node scripts/quality-measure.mjs regression` reads `ci.yml`'s `check`
job and runs every unit suite it names (184 suites), each with
`NODE_V8_COVERAGE` set, against a fresh `nest build` of `apps/api`. Then
`c8 report --all` over `apps/api/dist`: every compiled file counts, whether a
suite loaded it or not, and c8's default exclusions (`test/**`, `*.spec.*`
and the rest) are replaced so no production file is dropped by its name. The
build's source maps put the figures on `apps/api/src`. A run whose report
holds fewer files than the compiled tree fails. Security-sensitive is the
same report restricted to the API directories that decide who may do what
or prove what was done: `auth`, `mfa`, `passkeys`, `sso`, `sessions`,
`apikeys`, `rbac`, `effective-permissions`, `msa`, `offboarding`,
`enrollment`, `approval-signer`, `update-trust`, `audit`, `containment`,
`remote-access`, `launcher` and `config`.

Judged: line coverage, overall and security-sensitive, may not fall more
than 0.5 points below the baseline (FAIL). While a target is unmet the check
is a WARNING, never a failure on the legacy figure.

| Target (the owner's directive, 2026-12-17) | Now | Roadmap |
|---|---|---|
| Overall 80% | 63.9% | `quality.coverage-target-80` |
| Long term 90% | 63.9% | `quality.coverage-target-90` (future) |
| Security-sensitive 95% | 64.01% | `quality.coverage-security-95` |
| New code 90% | not measured | `quality.coverage-new-code-90` |

The end-to-end suites (`scripts/run-e2e.sh`) exercise much of the API
against a real database but are not under coverage, so these figures
understate what is tested; they are what the unit suites alone reach.

### Duplication

**3.09%** of lines duplicated: 661 clones, 6805 of 219991 lines, in 1047 files (by tokens, 2.77%). jscpd 5.4.3. Under the directive's 5% target.

How: `node scripts/quality-measure.mjs duplication` runs jscpd (a pinned
devDependency) with its default detection, exact clones of at least 50
tokens, over the TypeScript and TSX of `apps/api/src`, `apps/web/app`,
`apps/web/components` and `apps/web/lib`, leaving out `*.generated.ts` (the
docs bundle and the roadmap figures, which are data). The figure is
duplicated lines as a share of all lines. jscpd leaves files smaller than
its 50-token minimum out of the denominator (30 files, 686 lines here),
which makes the share very slightly higher, not lower.

Judged: FAIL above the baseline plus 0.25 points; WARNING at or above the
directive's 5% target.

### Complexity and oversized modules

**476** functions over complexity 20 (291 in the API, 185 in the web app; the highest 229) and **6** files over 1000 code lines, of 1077 files. ESLint 10.16.0.

| File | Code lines |
|---|---|
| `apps/api/src/public/windows-script.ts` | 3004 |
| `apps/web/app/(app)/help/page.tsx` | 2552 |
| `apps/web/app/(app)/admin/technicians/page.tsx` | 1441 |
| `apps/api/src/enrollment/enrollment.service.ts` | 1342 |
| `apps/web/lib/api-client.ts` | 1305 |
| `apps/api/src/endpoints/endpoints.service.ts` | 1293 |

The ten most complex functions:

| Where | Function | Complexity |
|---|---|---|
| `apps/api/src/enrollment/enrollment.service.ts:772` | Async method 'heartbeat' | 229 |
| `apps/api/src/dashboard/overview.service.ts:116` | Async method 'overview' | 201 |
| `apps/api/src/admin/security.service.ts:460` | Async method 'buildPosture' | 193 |
| `apps/web/components/endpoints/add-device/add-device-flow.tsx:232` | Function 'AddDeviceFlow' | 155 |
| `apps/web/components/endpoints/endpoint-specs.tsx:358` | Function 'EndpointSpecs' | 132 |
| `apps/web/app/(app)/dashboard/page.tsx:246` | Function 'Dashboard' | 127 |
| `apps/web/components/endpoints/list/device-list.tsx:84` | Function 'DeviceList' | 124 |
| `apps/web/app/(app)/endpoints/[id]/page.tsx:70` | Function 'EndpointDetailPage' | 116 |
| `apps/web/app/(app)/reports/schedules/page.tsx:139` | Function 'ReportSchedulesPage' | 111 |
| `apps/api/src/monitoring/explain.ts:78` | Function 'explainAlert' | 106 |

Bringing these down is `quality.complexity-reduction` (future); this release only stops the counts rising.

How: `node scripts/quality-measure.mjs complexity` runs ESLint (the API's own
version) through its Node API with a configuration of its own, not the lint
configuration: two rules, `complexity` above 20 per function (ESLint's
default) and `max-lines` above 1000 code lines per file (blank lines and
comments not counted), the typescript-eslint parser without type
information, inline directives ignored so a disable comment cannot hide a
function. Over `apps/api/src` and `apps/web/{app,components,lib}`, leaving
out `*.generated.ts`. Each run lists every function and file over the
thresholds in its result.

Judged: report only on the legacy counts; FAIL when either count rises.

### Web client bundle

**9935200 bytes** of client JavaScript (2819429 gzipped) in 168 files, Next.js 16.5.1 (Turbopack). Built on a copy of the 0.233 tree with its own `pnpm install --frozen-lockfile`, because Turbopack does not follow a git worktree's symlinked `node_modules`; the build is the one CI runs, `prebuild` included.

How: `node scripts/quality-measure.mjs bundle` after `next build`: the sum of
every `.js` file under `apps/web/.next/static`, which is all client
JavaScript a browser can load, raw and gzip -9. Per-route first-load size is
not measured.

Judged: WARNING above +10% of the baseline; it never fails on size.

### API start-up time

NOT RUN. The API does not start without PostgreSQL and its secrets, and the
weekly run provisions neither; measured on the development host it would
share the CPU with production and say nothing repeatable. The roadmap item
is `quality.startup-time`.

## Moving a baseline

A figure moves only when a person commits a new measurement, with the reason
in the changelog: `node scripts/quality-measure.mjs <check> --record` writes
it into `quality-baseline.json` with the date, commit and method. A baseline
is never moved to make a run pass: a coverage fall or a new complex function
is fixed, or explained in the changelog when the measurement itself changed
(a new directory, a new tool version).

For a local run, `C8_BIN` and `JSCPD_BIN` point at other copies of the
tools, and the regression measurement needs a built API (`nest build`) and,
for the Windows Installer suite, `wixl` and `msitools`.

## Limitations

- Only the API has a coverage figure. The web app's unit suites and the Go
  agent's `go test` are not measured (`quality.coverage-web-agent`).
- Test counts are what each suite prints (`N passed, M failed`); a suite that
  prints no count is counted by its exit status only.
- The security scans are reported as their workflow's overall result; their
  findings are in code scanning and their own summaries.
- The Monday schedule of `security-scans.yml` stays (§177 requires it), so
  the scans run twice a week.
- None of this is evidence from a real machine: it is CI evidence. **The
  weekly workflow has not run on GitHub yet**; the first scheduled run is the
  first measurement from a runner, and a runner's figures may differ slightly
  from the host's (a suite that skips without a tool, for instance).
