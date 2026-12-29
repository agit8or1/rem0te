# Testing

How Rem0te is tested: every layer, what each one proves and what it does not,
and how to run each safely. The rules behind it are
[`ENGINEERING_STANDARDS.md`](../ENGINEERING_STANDARDS.md) §7 and §13. CI's
definition is `.github/workflows/ci.yml`; when this page and that file
disagree, the file is right.

**One rule above all: test against scratch only.** Every suite that writes
data runs against a database whose name contains `scratch` or `test`, and
against an API and web server it starts itself on its own ports. Never point a
test at port 3000, 3001 or 443, at a live database, or at a real outside
service (an AI provider, a PSA, a warranty vendor, a vulnerability feed, an
MDM provider or a real ClientSt0r). Each outside service has a loopback
stand-in, read only under `NODE_ENV=test`. The suites refuse the obvious
mistakes themselves, but those refusals are a safety net, not the plan.

## The layers

| Layer | Where | Runs in CI | What it proves |
|---|---|---|---|
| Static checks | `pnpm lint`, `pnpm typecheck`, `scripts/check-*.mjs` | `check` job (required) | The code compiles, lints with no warnings, and keeps the design and version rules |
| Security invariants | `scripts/check-security-invariants.mjs` | `check` job (required) | Each protection that once failed silently is still in place |
| Unit suites | `apps/api/scripts/unit-*.mjs`, `apps/web/scripts/unit-*.mjs`, `scripts/unit-*.mjs` | `check` job (required) | Pure logic, generated scripts, parsers and validators, with no database |
| Agent and launcher | `go test ./...` in `tools/windows-installer`; `cargo test` in `apps/launcher/src-tauri` | `installer` (required), `agent-real-os`, `launcher-rust` | The agent's and launcher's own code, on Linux, Windows and macOS runners |
| End-to-end suites | `apps/api/scripts/e2e-*.mjs`, through `scripts/run-e2e.sh` | `e2e` job | The real API against a disposable PostgreSQL, through its HTTP routes |
| Browser suite | `apps/web/scripts/e2e-ui.mjs` | `e2e` job | The console in Chromium at desktop and phone width, light and dark, with axe on every page |
| Compatibility | `compat-*` jobs, `scripts/compat/supported-agents.json` | `compat-matrix`, `compat-agents`, `compat-wire` | Older released agents still work with this server ([Compatibility](compatibility.md)) |
| Labs | `lab-windows.yml`, `lab-posix.yml`, `lab-screen-reader.yml` | on pull requests and pushes to `main`; not required | Agent code and RustDesk on disposable real operating systems ([Windows lab](lab-testing.md)) |
| Security scans | `security-scans.yml`, `dast.yml` | every pull request and push to `main`; weekly | Static analysis, dependency advisories, secrets, and a dynamic scan of a disposable stack ([Security scans](security-scans.md)) |
| Benchmarks | `apps/api/scripts/bench-*.mjs` | not in CI | Measured cost of hot paths on a scratch stack, by hand |

The required checks on `main` are `check`, `audit` and `installer`. The other
jobs run on every pull request, and a failure in them is a finding to resolve,
not something to merge past.

## Static checks and security invariants

```bash
pnpm lint && pnpm typecheck
node scripts/check-versions.mjs
node scripts/check-design-tokens.mjs
node scripts/check-security-invariants.mjs
node scripts/dev-status.mjs --check && node scripts/roadmap-reconcile.mjs
node scripts/check-markdown-links.mjs
node scripts/check-migration-integrity.mjs
```

None of these writes anything.

From 0.234 (§228) two of them guard what used to be convention:

- `check-markdown-links.mjs` resolves every relative link, image and `#anchor`
  in the tracked markdown, with GitHub's heading slugs. It skips external links
  and code, and fetches nothing. A link that is unresolvable on purpose, such as
  a console route in a page the in-app docs also carry, is listed by exact
  string, with its reason, in `scripts/markdown-links-allowlist.json`. An entry
  that excuses nothing fails the run.
  From 0.236.1 (§232) the in-app docs bundle gives every heading the same
  anchor, made by the same functions, so a `page.md#anchor` link that passes
  here also works at `/docs/page#anchor`. `apps/web/scripts/unit-docs-anchors.mjs`
  checks that page by page, along with every hard-coded `/docs/…#…` in the
  console and the API.
- `check-migration-integrity.mjs` compares every migration with the SHA-256
  recorded for it in `apps/api/prisma/migration-hashes.json`. It fails on a
  changed, deleted or unrecorded migration. CI also passes `--base`, so a hash
  recorded at the base commit cannot be rewritten. A new migration is recorded
  in the same commit with `node scripts/check-migration-integrity.mjs --record`,
  which adds new ones and never rewrites an existing hash. A released migration
  is never edited: put the change in a new one. The invariants are described section by section
in [`security-invariants.md`](security-invariants.md); read a section before
changing what it covers, and change the check in the same commit as the code.
Never edit a check to make a change pass.

## Unit suites

Plain Node scripts with no framework: each prints its checks and exits non-zero
on a failure.

```bash
node apps/api/scripts/unit-<name>.mjs
node apps/web/scripts/unit-<name>.mjs
node scripts/unit-<name>.mjs
```

Some API suites read the compiled API (`pnpm --filter @reboot-remote/api build`
first). A few use the PowerShell parser to check generated scripts; without
`pwsh` they report that part as skipped, and a skip is not a pass. A new unit
suite counts as tested only once `ci.yml` runs it; the roadmap validators
refuse a test file that CI does not run.

## End-to-end suites

`scripts/run-e2e.sh` runs every end-to-end suite against one scratch
database. Each suite starts its own API from `apps/api/dist` on its own port.

```bash
pnpm install && pnpm db:generate && pnpm --filter @reboot-remote/api build
DATABASE_URL=postgresql://…/rem0te_e2e_scratch scripts/run-e2e.sh
```

- It refuses a database whose name does not contain `scratch` or `test`, and
  it migrates and seeds the database itself: give it a fresh, empty one, and
  drop it afterwards.
- The suites that drive the Windows agent's decision code need the tools built
  from `tools/windows-installer` (`RELEASE_BIN`, `ACTION_SIM`, `REMOTE_SIM`),
  and the script suites need `pwsh`. Without them those suites report SKIPPED
  and the run fails. `E2E_ALLOW_SKIP=1` accepts the skips for a local run; it is
  never set in CI, and a skipped suite is never reported as passing.
- To run one suite, point the same environment at a scratch database and run
  `node apps/api/scripts/e2e-<name>.mjs` from `apps/api`.
- **A suite sets up its own preconditions, so it passes alone on a fresh
  database.** `run-e2e.sh` writes some state before any suite and every
  earlier suite leaves more behind, which can hide a suite that relies on it.
  The helpers in `apps/api/scripts/lib/` write that state from the API's own
  definitions: `allowPasswordFallback(prisma)` (the permanent-password
  fallback, §153), `confirmEverythingAsks(prisma)` (every step-up set to ask)
  and, from 0.248.1, `seedBuiltInPresets(prisma)`. The API writes the built-in
  technician presets (`l1-help-desk`, `l2-technician`, `l3-senior`, …) at
  start-up, so a suite that reads one before its own API has started calls
  `seedBuiltInPresets` first. It runs the API's own `ControlsStore.seed()`
  from `dist`, so there is no second preset list to drift. A suite that
  starts its API first and then reads a preset needs no helper; it checks the
  preset is there, and that check proves the start-up seeding.
  `check-security-invariants.mjs` §248 fails a suite that reads a preset with
  neither before it.
  From 0.253.1 the weekly quality run checks this: it runs six suites a
  week, each alone on a fresh database, chosen by the ISO week
  (`scripts/e2e-alone-sample.mjs`; [quality-metrics.md](quality-metrics.md#end-to-end-suites-alone)).
  `E2E_ONLY="a b"` makes `run-e2e.sh` run only the named suites after its
  preamble.
- The sweeps that act on the whole database (`STALE_SWEEP`, `MONITOR_SWEEP`,
  retention and the others) are switched off or on per suite by the runner.
  Those switches are for test stacks only and must never be set in production
  ([`CLAUDE.md`](https://github.com/agit8or1/rem0te/blob/main/CLAUDE.md)).

## Browser suite and accessibility

`apps/web/scripts/e2e-ui.mjs` starts its own API and a patched copy of the web
build, seeds its own fixtures and removes them afterwards. It covers desktop
(1440 × 900) and phone (375 × 812) widths in the light and dark themes, a
keyboard walk, and six widths for sideways scrolling.

```bash
pnpm --filter @reboot-remote/web build
(cd apps/web && npx playwright install chromium-headless-shell)
DATABASE_URL=postgresql://…/rem0te_ui_scratch node apps/web/scripts/e2e-ui.mjs
```

- It refuses a database not named for testing, any `https://` target, and the
  production and docs-stack ports.
- axe runs on every page it opens, compared with
  `apps/web/scripts/a11y-baseline.json`, which is zero. Fix the page, never the
  baseline.
- `UI_COMBOS` and `UI_SECTIONS` narrow a debugging run to some combinations or
  sections. A narrowed run always counts as partial and fails, so it can never
  be mistaken for the full suite.
- `apps/web/scripts/unit-a11y.mjs` checks every token text pair against WCAG AA
  (4.5:1) without a browser.

## Labs

The lab workflows run the agent's operating-system code on GitHub's
disposable hosted runners: Windows Server (`lab-windows.yml`), Linux and macOS
(`lab-posix.yml`), and screen readers (`lab-screen-reader.yml`). Each runner is
created for one job and thrown away, so the lab can change it freely. They run
on pull requests, on pushes to `main` and by hand, and are not required
checks. A lab run is evidence about a disposable runner, not about a
customer's computer: the roadmap counts it as lab evidence, never as
production ([Readiness](readiness.md)).

## Security scans

`security-scans.yml` runs the static, dependency and secret scanners on every
pull request and push to `main`, and weekly; `dast.yml` runs a dynamic scan
weekly against a disposable stack filled with synthetic data, never a live
server. What each scanner covers, how results are triaged and every
exception's reason are in [Security scans](security-scans.md).

## Benchmarks

`apps/api/scripts/bench-heartbeat.mjs`, `bench-console.mjs` and
`bench-group-policy.mjs` measure the cost of hot paths on a scratch stack. They
are run by hand; nothing in CI measures performance. A figure is published only
with the run that produced it, in the changelog entry of the change it
measured.

## Coverage

From 0.233 the weekly quality run (`weekly-quality.yml`,
[quality-metrics.md](quality-metrics.md)) measures the API's unit suites
under c8, with every compiled file in the denominator. The targets come from
the standards (§13.6); the baselines are the committed figures in
`docs/quality-baseline.json`, measured on 2026-12-17:

| Scope | Target | Baseline |
|---|---|---|
| Overall (API lines) | 80% | 63.9% — under target |
| Long term | 90% | 63.9% — under target |
| Security-sensitive code (API) | 95% | 64.01% — under target |
| New code | 90% | not measured per change |
| Duplication (API and web TypeScript) | under 5% | 3.09% |

The web app, the Go agent and the end-to-end suites are not measured. The
weekly run fails when coverage falls more than 0.5 points below the
baseline or duplication rises more than 0.25 points above it; the legacy gap
to the targets is reported, not enforced. No untested production file may be
excluded from measurement, and no test may be weakened to reach a target.

## Reporting results

Report a run as what it was: passed and failed counts, and anything skipped
listed separately. A suite that did not run is NOT RUN, and one that could not
run (a missing tool or service) is UNAVAILABLE; neither is ever reported as
passed. The six states are defined in the standards (§13.7).
