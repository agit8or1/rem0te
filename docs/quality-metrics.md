# Quality metrics and the weekly run

From 0.233 (§225) `.github/workflows/weekly-quality.yml` measures the whole
tree once a week and on demand, compares what it measures with the figures
committed in [`quality-baseline.json`](quality-baseline.json), and writes one
report. This page covers each measurement, how it is taken, the baselines
and what is not measured. The rules every change follows are in [`ENGINEERING_STANDARDS.md`](../ENGINEERING_STANDARDS.md); the scans
themselves are [security-scans.md](security-scans.md).

## What the weekly run does

| Job | What it runs | Judged against |
|---|---|---|
| `scans` | `security-scans.yml` itself, through `workflow_call`: CodeQL, Gitleaks over all history, OSV-Scanner, Trivy, Semgrep, govulncheck, ShellCheck, cargo-audit, Bandit, Ruff, the remediation clock and the SBOM | its own gates; reported as that workflow's overall result |
| `dependencies` | `pnpm audit --prod` and `pnpm audit --dev`, recorded separately; deprecated packages in `pnpm-lock.yaml`, each marked production or not; toolchain support; from 0.302 the end-of-support tables' review dates (`lifecycle-tables`) | a production critical or high advisory is FAIL, any other advisory WARNING; any deprecated package WARNING; a table checked more than 180 days ago WARNING, more than 365 FAIL |
| `maintainability` | jscpd duplication; ESLint `complexity` and `max-lines` in a run of their own | the baseline (below) |
| `regression` | `pnpm build`, then every unit suite CI's `check` job runs, under coverage; the client bundle size from that build; API start-up time against the job's scratch PostgreSQL service | a failing suite is FAIL; a failed start is FAIL; the baseline (below) |
| `alone-sample` | From 0.253.1 (§255): six end-to-end suites, each alone on a fresh scratch database, chosen by the ISO week (below) | a suite that fails alone is FAIL; one that did not run is NOT RUN, never PASS |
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

The end-of-support tables (0.302, `sec.app-lifecycle-table-review`) are kept
by hand: applications in `apps/api/src/security-center/app-lifecycle.ts`
(`LIFECYCLE_TABLE_REVIEWED`), Windows end of servicing in
`apps/api/src/diagnostics-catalog/interpret.ts` (`OS_TABLE_REVIEWED`). Vendors
move dates (.NET 9's end moved to match .NET 8's), and after 365 days the
product stops trusting a table and turns every match Unknown.
`lifecycle-tables` is WARNING once either date is over 180 days old (re-check
every row against its source and move the date) and FAIL past 365. It reads
the dates only, never a row against a vendor.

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

Measuring steps continue on error: a crashed tool leaves its check
UNAVAILABLE and the others run. Each measurement exits 0 once its result is
written (the report judges); `--exit-code` exits 1 on FAIL for a local run.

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

c8 12.0.0. Statements equal lines here (V8 coverage maps to lines). The branch figure is V8's, counting only branches of functions that ran, so it reads far higher and is not compared; the function figure counts every arrow function and callback. Measured with 182 of 184 suites passing: the two failures were this change's own unfinished state (roadmap files not yet regenerated, this baseline not yet written), neither loading API code.

How: `node scripts/quality-measure.mjs regression` reads `ci.yml`'s `check`
job and runs every unit suite it names (184 suites), each with
`NODE_V8_COVERAGE` set, against a fresh `nest build` of `apps/api`. Then
`c8 report --all` over `apps/api/dist`: every compiled file counts, loaded or
not, and c8's default exclusions (`test/**`, `*.spec.*`, …) are replaced so no
production file is dropped by name. Source maps put the figures on
`apps/api/src`. A report with fewer files than the compiled tree fails.
Security-sensitive is the same report restricted to the API directories that
decide who may do what or prove what was done: `auth`, `mfa`, `passkeys`, `sso`, `sessions`,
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

**0.314, measured locally (not a baseline).** On the 0.314 branch the same
`regression` run gave 64.21% overall (928 files) and 64.91%
security-sensitive (143 files) before batch O's new suite,
`unit-auth-session-mfa.mjs` (JwtStrategy.validate, MfaService and
ApiKeysService, each now 100% of lines); with it, 64.49% and 66.8%. The
baseline above is the weekly run's to record; the targets are still unmet.

The end-to-end suites (`scripts/run-e2e.sh`) are not under coverage, so these
figures understate what is tested: they are the unit suites' alone.

**Web and Go agent (0.307), reported only** (no baseline, no threshold).
`coverage-web`: the web suites run under `scripts/lib/web-coverage-preload.cjs`,
which compiles the `apps/web` TypeScript they transpile under a file with an
inline source map, so c8 maps it back; only files a suite loads count.
`coverage-agent`: `go test -coverprofile ./...` in `tools/windows-installer`,
the Linux build (no `*_windows.go`). Local run of 2026-12-28: web 96.45% of
lines in 29 files (28 of 88 `apps/web/lib` files loaded); agent 72.02% of
16553 statements in 29 packages. c8 now runs by `node_modules/c8/bin/c8.js`:
`node` cannot run pnpm's `.bin` shell shim (checked locally; without
`C8_BIN` the API coverage step would be UNAVAILABLE, not a figure).

### Duplication

**3.09%** of lines duplicated: 661 clones, 6805 of 219991 lines, in 1047 files (by tokens, 2.77%). jscpd 5.4.3. Under the directive's 5% target.

How: `node scripts/quality-measure.mjs duplication` runs jscpd (a pinned
devDependency) with its default detection, exact clones of at least 50
tokens, over the TypeScript and TSX of `apps/api/src`, `apps/web/app`,
`apps/web/components` and `apps/web/lib`, leaving out `*.generated.ts` (data:
the docs bundle and roadmap figures). The figure is duplicated lines as a
share of all lines; jscpd leaves files under its 50-token minimum out of the
denominator (30 files, 686 lines here), making it very slightly higher.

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

How: `node scripts/quality-measure.mjs complexity` runs ESLint (the API's
version) with its own configuration, not the lint one: two rules, `complexity` above 20 per function (ESLint's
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

From 0.236.1 (§232) the `regression` job measures it. The job has a
PostgreSQL 16 service (`postgres:16.16`, pinned by digest), and only the
start-up step is given its URL, a database named `rem0te_quality_scratch`.
`node scripts/quality-measure.mjs startup --migrate`:

1. refuses a `DATABASE_URL` whose database name has neither `scratch` nor
   `test` in it (UNAVAILABLE), and needs a built `apps/api/dist`;
2. runs `prisma migrate deploy` on it (a failure is FAIL, and nothing is
   started);
3. starts `node dist/main.js` five times. Each start gets a free loopback
   port (never 443, 3000, 3001, 4000 or 4001) and new scratch secrets: three
   different 32-byte keys, checked against the API's own `secret-rules.ts`,
   so the launcher secret is never the JWT secret. It also gets
   `NODE_ENV=test` and every background switch the API's source reads set
   to `off`. The switches are found by name in `apps/api/src` (29 today, a
   superset of what `run-e2e.sh` turns off), plus `AGENT_AUTO_UPDATE` and
   `MSA_GRANTS`. Nothing else is inherited from the job's environment;
4. times each start from spawn to the first `200 {"status":"ok"}` from
   `/api/v1/healthz` (polled every 25 ms; the route an outside monitor reads,
   which also queries the database), records when the API logged
   `listening on`, and stops it. A start that exits, or does not answer
   within 120 s, is a failed start.

The figure is the median of the five starts, spawn to healthy. Judged: FAIL
if the migration or any start failed. Otherwise it is compared with a
committed baseline from the same kind of environment (CI runner with CI
runner): WARNING above +50% (shared runners are noisy), PASS otherwise,
WARNING with no such baseline. The report trusts a PASS or WARNING only when
it carries its runs, no failed one and a median; a PASS recording a failed
start is FAIL.

**No CI runner has measured it yet**, so the baseline's start-up entry is
NOT RUN and every weekly run is WARNING until a run is recorded. The first
run's result is recorded from its `quality-regression` artifact:

```bash
node scripts/quality-measure.mjs startup --record-from startup.json
```

That command refuses a result with a failed start, or one measured anywhere
but CI (roadmap `quality.startup-ci-baseline`).

**Local, development-host figure (not a CI figure, never compared):** a
median of **4738 ms** from spawn to a healthy `/api/v1/healthz` (listening at
a median of 4678 ms) over five starts: 6741, 5166, 4738, 4318 and 4067 ms,
on 2026-12-19, the 0.236.1 tree (API `80a5005e`), a fresh
`rem0te_startup_scratch` database on the host's PostgreSQL; a 16-vCPU QEMU
guest with 7.8 GB, Node 22.22.1, sharing CPU and memory with the production
API. It is what this host did that day, not what a runner will measure.
`quality-baseline.json` keeps it under `startup.local`.

It is not production start-up: `NODE_ENV=test`, every sweep off, an empty,
freshly migrated database.

## End-to-end suites alone

From 0.253.1 (§255) the `alone-sample` job runs a sample of the end-to-end
suites each **alone**: a database of its own, migrated, seeded and given
`run-e2e.sh`'s preamble, and then that one suite (`run-e2e.sh` with
`E2E_ONLY` naming it). `run-e2e.sh` runs every suite on one database in turn,
so a suite relying on an earlier one's leftovers passes there and fails
anywhere else; three were found by hand (0.236.2, 0.248.1).

The sample is decided by the ISO week, so a failure can be reproduced. The
pool is every suite `run-e2e.sh` runs (read from the script, never a second
list), sorted; from 0.302 that includes `mdm-apple` and `assist-caddy`, whose
tools the weekly job fetches through CI's own pinned steps. It is cut into groups of six; week *N*, counted from Monday 1970-01-05, takes group
*N* mod the number of groups, so every suite is sampled once per rotation
(171 suites, 29 weeks, in 0.253.1). The report names the week, the commit,
each suite's state and the command that runs the same sample:

```bash
pnpm install && pnpm db:generate && pnpm --filter @reboot-remote/api build
DATABASE_URL=postgresql://…/rem0te_alone_scratch node scripts/e2e-alone-sample.mjs --week 2026-W52
node scripts/e2e-alone-sample.mjs --list --week 2026-W52       # the sample only
node scripts/e2e-alone-sample.mjs --suites presets,credentials  # named suites
```

Each suite's database is `<DATABASE_URL's name>_alone<i>`, dropped before and
after; every name must contain `scratch` or `test`. The role in
`DATABASE_URL` makes them, as CI's service user can; where it may not create
databases, `ALONE_RECREATE_DB` names a command called as `<cmd> drop <name>`
and `<cmd> create <name>` that does. The tools CI's `e2e` job builds for the
agent's decision code (`RELEASE_BIN`, `ACTION_SIM`, `REMOTE_SIM`) are passed
through. Each suite is PASS only when `run-e2e.sh` ran it and it exited 0;
a suite it skipped for a missing tool, or whose database could not be made,
is NOT RUN; the check is FAIL when any suite failed, PASS only when every
sampled suite passed, NOT RUN when none ran, and WARNING otherwise.

A suite found failing alone gets a roadmap item, even before it is fixed.

## Moving a baseline

A figure moves only when a person commits a new measurement, with the reason
in the changelog (`node scripts/quality-measure.mjs <check> --record` writes
it to `quality-baseline.json` with date, commit and method). A baseline is
never moved to make a run pass: a coverage fall or a new complex function is
fixed, or explained when the measurement itself changed (a new directory, a
new tool version).

For a local run, `C8_BIN` and `JSCPD_BIN` point at other copies of the
tools, and the regression measurement needs a built API (`nest build`) and,
for the Windows Installer suite, `wixl` and `msitools`.

## Limitations

- Only the API's coverage is judged. The web figure counts only files a web
  unit suite loads (pages and components are the browser suite's, unmeasured);
  the agent figure leaves out every `*_windows.go` file.
- Test counts are what each suite prints (`N passed, M failed`); a suite that
  prints no count is counted by its exit status only.
- The security scans are reported as their workflow's overall result; their
  findings are in code scanning and their own summaries.
- The Monday schedule of `security-scans.yml` stays (§177 requires it), so
  the scans run twice a week.
- API start-up time is a test stack's, on an empty database with every
  sweep off; it is a trend for this repository, not production start-up.
- The end-to-end suites alone are a sample of six a week: a suite is
  checked alone once per rotation, not every week. From 0.302 every suite
  `run-e2e.sh` runs is in the pool: the job runs CI's e2e job's own two tool
  fetch steps (mdmb and step-ca, Caddy), read from `ci.yml` by
  `scripts/ci-run-step.mjs`, so the pins are written once. A suite that passes alone may still depend on
  the preamble `run-e2e.sh` writes before every suite; that is by design.
- None of this is evidence from a real machine: it is CI evidence. **The
  weekly workflow has not run on GitHub yet**; the first scheduled run is the
  first measurement from a runner, and a runner's figures may differ slightly
  from the host's (a suite that skips without a tool, for instance).
