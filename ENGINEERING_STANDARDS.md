# AGIT0R ENGINEERING, SECURITY & CODE QUALITY STANDARDS

## Purpose

All development in this repository must follow consistent security, software engineering, performance and reliability standards.

These requirements apply to:
- Claude Code
- OpenAI Codex
- Other AI coding agents
- Human developers
- Automated development and CI/CD workflows

Security and code quality are ongoing development requirements, not activities performed only before a release.

The goal is to prevent vulnerabilities, exploitable defects, poor code construction, dependency risks, performance problems and regressions before they reach production.

## 1. Secure Development Requirements

Before implementing changes, understand the existing architecture, security controls, dependencies and application behavior.

Review new and modified code for:

- SQL injection and unsafe database queries.
- Command injection and unsafe process execution.
- Cross-site scripting (XSS).
- Cross-site request forgery (CSRF).
- Server-side request forgery (SSRF).
- Path traversal and unsafe file operations.
- Authentication and authorization bypasses.
- Insecure session and token handling.
- Cross-customer or cross-tenant data exposure.
- Insecure cryptography and TLS validation.
- Unsafe deserialization and input handling.
- Privilege escalation.
- Exposed secrets, passwords and API credentials.
- Insecure defaults and configuration.
- Race conditions and concurrency problems.
- Resource exhaustion and denial-of-service conditions.

Use secure, framework-supported implementations rather than custom security mechanisms when reliable established solutions exist.

Follow OWASP guidance and applicable industry security standards.

## 2. CVE and Dependency Management

Continuously review direct and transitive dependencies.

Check applicable:
- CVE records.
- GitHub Security Advisories.
- OSV vulnerability database.
- CISA Known Exploited Vulnerabilities.
- EPSS exploitability information where available.
- Language-specific dependency advisories.
- Container and operating system package vulnerabilities.

Include runtime, development, testing, build and CI dependencies.

Determine whether an affected dependency is actually used in a production or shipped component.

Requirements:
- Maintain current, supported dependency versions.
- Prefer security patches and compatible maintenance releases.
- Remove obsolete and unnecessary dependencies.
- Keep lockfiles synchronized.
- Preserve reproducible builds.
- Review abandoned and unsupported packages.
- Validate dependency licenses and provenance.
- Generate and maintain an SBOM where appropriate.

Never blindly upgrade major dependencies without compatibility testing.

## 3. Code Construction and Best Practices

All new and modified code must be maintainable, efficient and consistent with the project's established architecture.

Require:

- Strong typing and appropriate validation.
- Clear function and module responsibilities.
- Consistent naming and formatting.
- Appropriate error handling.
- Safe database transactions.
- Efficient database queries.
- Proper resource and connection cleanup.
- Secure logging and error messages.
- Appropriate concurrency controls.
- Timeouts and retry limits.
- No hardcoded credentials.
- No unnecessary duplication.
- No unused or abandoned code.
- No unnecessary dependencies.
- No unexplained security suppressions.

Avoid excessively complex functions, deeply nested logic, unnecessary abstraction and inefficient processing.

Do not introduce shortcuts that compromise maintainability or security.

## 4. Performance and Efficiency

Review code for unnecessary resource consumption.

Consider:
- N+1 database queries.
- Missing or inefficient indexes.
- Repeated API requests.
- Excessive polling.
- Blocking operations in asynchronous code.
- Memory leaks.
- Unbounded queues.
- Inefficient algorithms.
- Excessive frontend rendering.
- Large initial application bundles.
- Unnecessary background processing.

Use profiling and benchmarks when making material performance changes.

Preserve application functionality, monitoring accuracy and security controls.

## 5. Automated Security and Quality Checks

Maintain appropriate automated checks for the languages and technologies used by this project.

Use applicable tools such as:

- CodeQL.
- Semgrep.
- OSV-Scanner.
- Trivy.
- Gitleaks.
- Bandit.
- Ruff.
- ESLint.
- PHPStan.
- Composer audit.
- npm audit.
- govulncheck.
- cargo-audit.
- ShellCheck.
- Language-specific type checkers and linters.

Also validate:
- GitHub Actions security and permissions.
- Dockerfiles and container dependencies.
- Infrastructure configuration.
- Dependency lockfiles.
- Release and update integrity.
- Secret handling.
- Installation and upgrade procedures.

Do not assume every tool applies to every repository. Select the appropriate scanners for the actual technology stack.

Ensure security checks execute successfully. A scanner that fails to execute must never be reported as passing.

## 6. ExploitHound Independent Security Scanning

ExploitHound.com is an independent repository scanning service used alongside this project's own security checks.

When its results or supported integration are available:

- Review its findings.
- Correlate findings with existing scanners.
- Investigate potentially exploitable code.
- Remove duplicate reports while retaining evidence.
- Track confirmed findings through remediation.
- Verify fixes with appropriate regression tests.

Do not assume ExploitHound findings are automatically correct or automatically false positives.

Do not treat ExploitHound as a replacement for dependency audits, static analysis, testing or independent code review.

Never claim an ExploitHound scan completed without actual evidence.

**Prepared public line** *(added by 0.231, the owner's directive of
2026-12-17)*. When, and only when, this repository holds evidence that
ExploitHound is configured and operational for it (its results recorded, for
example in `docs/security-scans.md`), this sentence may be added to the
"Security & Code Quality" sections of `README.md` and `docs/README.md`, and an
ExploitHound link to the About page:

> Additional repository security analysis is performed using
> [ExploitHound](https://exploithound.com), providing another layer of
> automated vulnerability detection and code review.

Until then it is not published anywhere. As of 0.231 there is no such evidence
(see *In this repository*, §6 row), so it is not.

## 7. Testing and Regression Prevention

Every meaningful code change must include appropriate tests.

Depending on the change, verify:

- Unit tests.
- Integration tests.
- Authentication and authorization.
- Customer and tenant isolation.
- Database migrations.
- API compatibility.
- Installation and upgrades.
- Backup and recovery.
- Error handling.
- Concurrency.
- Cross-platform compatibility.
- Existing application functionality.

Security fixes must include regression tests demonstrating that the original vulnerability or failure is prevented.

Do not remove or weaken tests merely to achieve a passing build.

Do not introduce new warnings or failures without documenting and resolving them.

Existing technical debt should be tracked and reduced progressively.

## 8. Continuous Security and Audit Schedule

This project participates in the following independent review processes:

**Every development change**
- Review security implications.
- Run applicable tests and quality checks.
- Check new dependencies.
- Preserve existing security controls.

**Daily**
- Incremental GitHub security and code review by ChatGPT.
- Review recent changes, advisories, alerts and outstanding findings.

**Weekly**
- Comprehensive repository security and code-quality audit.
- Full dependency and CVE review.
- Static analysis and secret scanning.
- Performance and maintainability review.
- Regression and test coverage review.
- ExploitHound findings correlation.
- Comparison with previous audit results.

**Monthly**
- Architecture and technical debt review.
- Dependency lifecycle review.
- Security control and release process review.

These audits are independent. Passing one does not establish that the others passed.

## 9. Vulnerability Severity and Remediation

Use severity, exploitability, exposure and business impact to prioritize findings.

Internal remediation targets:

- Actively exploited vulnerabilities: immediate triage.
- Critical: 48 hours.
- High: 7 days.
- Medium: 30 days.
- Low: 90 days.

Never silently dismiss a finding.

Every retained exception must have:
- A clear justification.
- Supporting evidence.
- An identifiable scope.
- A review date.
- A documented owner or responsible team.

Do not use blanket exclusions to achieve green security dashboards.

## 10. Development and Release Rules

Before completing development work:

1. Review existing implementation and requirements.
2. Identify security and compatibility implications.
3. Implement the change using established project conventions.
4. Add appropriate regression tests.
5. Run relevant static analysis and dependency checks.
6. Run applicable unit and integration tests.
7. Review the final changes for unintended effects.
8. Update relevant documentation and changelog.
9. Report actual verification results.
10. Identify remaining limitations.

Do not deploy to production, alter customer data, rotate live credentials, weaken security policies or publish releases without appropriate authorization.

Use focused commits and preserve unrelated work.

## 11. Reporting Requirements

At the end of each meaningful development task, report:

- What changed.
- Security implications.
- Vulnerabilities discovered and corrected.
- Dependencies added or updated.
- Tests executed and results.
- New warnings or technical debt.
- Performance implications.
- Remaining limitations.

Distinguish confirmed vulnerabilities from potential issues and false positives.

Never claim a test, scan, benchmark or security review was performed unless it actually was.

## 12. Project-Specific Requirements

In addition to these shared standards, follow the security and reliability requirements specific to this product.

Preserve existing architecture and functionality. Identify product-specific risks before making changes.

**Final principle: Security, maintainability, performance and reliability are mandatory characteristics of every feature, not optional improvements to be postponed until release.**

## 13. Security & Code Quality Program

*Added by 0.231 from the owner's directive of 2026-12-17, condensed. It is
permanent and binding like everything above, on human developers and on every
AI agent. `AGENTS.md` and `CLAUDE.md` point here and do not repeat it.*

Every claim this project makes about its security or quality must be
verifiable from this repository. Anything not verified is said to be not
verified.

### 13.1 Engineering requirements

Every new or changed piece of code must:

- follow secure practices and the project's existing conventions;
- use supported, maintained libraries;
- validate its input and check authorization on the server;
- keep customers (tenants) isolated, and protect credentials;
- use encryption where data needs it, and never disable certificate
  validation;
- use the database efficiently: no N+1 queries, no unbounded reads;
- add no duplication and no excess complexity;
- handle errors, clean up resources, and use timeouts with retry limits;
- stay backward compatible and preserve existing functionality;
- carry regression tests, and document any significant change;
- resolve every new warning instead of leaving it;
- keep builds reproducible (lockfiles, pinned versions, pinned actions);
- keep migrations intact: forward-only, applied in order, never edited after
  they ship.

### 13.2 Rem0te-specific requirements

A change that touches one of these must preserve it and show that it still
holds, with the tests that cover it:

- **Agent identity and enrollment.** Enrollment is bound to one customer by a
  single-use, expiring token; every heartbeat authenticates with the device's
  own secret, never its RustDesk ID.
- **Remote session authorization.** The server decides who may launch a
  session to which computer, on every request (`docs/security-model.md`,
  `docs/connecting.md`).
- **Customer isolation.** A person or key of one customer never reads,
  changes or learns of another customer's objects
  (`apps/api/scripts/e2e-business-access.mjs`,
  `apps/api/scripts/e2e-isolation-review.mjs`).
- **Administrative approval requirements.** Changes on an endpoint run only
  as approved and signed (`docs/approved-actions.md`); no outage, peer or
  convenience relaxes approval, signing, revocation or containment.
- **Signed software updates.** The agent and installers update only through
  the signed chain (`docs/update-signing.md`,
  `apps/api/scripts/e2e-signed-release.mjs`).
- **Agent compatibility.** Older agents still installed keep working with a
  new server (`docs/compatibility.md`, `scripts/compat/supported-agents.json`).
- **Operating system compatibility.** What runs on Windows, Linux or macOS is
  tested where it runs (`docs/lab-testing.md`, the lab workflows).
- **Audit logging.** Security-relevant actions are recorded in the sealed
  audit log, and a failure to record is never silent
  (`docs/containment.md`).

### 13.3 Automation

Keep what already works, add only what is missing and applicable, and do not
run the same scan twice.

**On every pull request:** syntax, build, lint and type checks; the tests;
review of dependency changes; the security regression tests; secret scanning;
and validation of the workflows themselves.

**Weekly**, a comprehensive run on a staggered weekend schedule that can also
be started by hand: the whole tree; CVE review of runtime, development, CI and
container dependencies; static analysis; quality and maintainability; the
regression tests; coverage reporting; an SBOM; deprecated and unsupported
components; and performance regressions where a measurement exists.

**Constraints:** no paid services; no external accounts or integrations; no
source code uploaded to third parties; actions pinned by commit SHA;
least-privilege permissions; synthetic data only.

### 13.4 Quality and performance

Keep automated or documented checks for: complex functions and oversized
modules; duplicate and dead code, and unused imports; deprecated APIs;
compiler and runtime warnings; unnecessary dependencies; resource management;
N+1 and excessive queries; excessive network calls or polling; unbounded
background work; bundle size and startup time; and error handling.

Establish measured baselines and track them over time. **Never invent a
benchmark**: a figure is published only with the run that produced it.

### 13.5 Release targets

A release meets all of these, or says which it does not and why:

- zero unresolved critical vulnerabilities;
- zero unapproved high vulnerabilities (an approved one is a registered
  exception, §9);
- zero confirmed exposed credentials;
- zero unexpected failures of required tests;
- zero new unexplained warnings or lint violations;
- install, upgrade and migration tests pass;
- no unexplained drop in coverage.

### 13.6 Coverage targets

| Scope | Target |
|---|---|
| Overall | 80% |
| Long term | 90% |
| Security-sensitive code | 95% |
| New code | 90% |
| Duplication | under 5% |

These are targets, not measurements. Measure a baseline before enforcing
anything on legacy code, and make sure new work adds no debt. Never exclude an
untested production file from measurement, and never weaken a test to reach a
target.

### 13.7 Audit reporting

Every automated audit produces a machine-readable result (JSON) and a
human-readable one (the job's step summary). Each result names the
repository, version, commit SHA and date; the tools and their versions; tests
passed, failed and skipped; coverage; dependency findings; quality warnings;
performance; the checks that did not run; and the limitations.

Each check reports exactly one of six states:

| State | Meaning |
|---|---|
| PASS | The check ran to completion and found nothing that blocks. |
| FAIL | The check ran and found something that blocks. |
| WARNING | The check ran and found something to review that does not block. |
| NOT RUN | The check applies but did not run: skipped, cancelled or not started. |
| NOT APPLICABLE | The check does not apply to this change or this repository. |
| UNAVAILABLE | The check could not run: the tool, a network service or a required input was missing. |

Unavailable, skipped, cancelled or incomplete is **never** reported as PASS.

### 13.8 Public statements

The "Security & Code Quality" sections of `README.md`, `docs/README.md` and
the console's About page state only what this repository can verify. Each
claim there must map to a row of *In this repository* below; a claim whose
evidence goes away is removed in the same change.

**Never published:** internal scan configuration; exact schedules; internal
exceptions; sensitive findings; infrastructure; any certification (SOC 2,
ISO), penetration testing, or a claim to be vulnerability-free; and invented
audits or results. Internal reviews are called internal reviews, never
independent audits. The ExploitHound line is published only as §6 says.
Existing accurate documentation, credits and licences are preserved.

## In this repository

*Added by 0.224 (2026-12-16). Sections 1 to 12 are the owner's text,
verbatim, except the prepared ExploitHound line marked in §6 (0.231); §13 is
the owner's directive of 2026-12-17, condensed (0.231). This section only
maps each standard to where Rem0te already enforces it, and says plainly what
is not in place. When a mapping here and the file it names disagree, the file
is right and this section is stale.*

| Standard | Where it is enforced here |
|---|---|
| §1 Secure development | `docs/security-invariants.md`, one section per protection that once failed silently (§1 to §219), each checked statically by `scripts/check-security-invariants.mjs` in CI's required `check` job and proved by a named test. CodeQL (`security-extended`) and Semgrep, including `semgrep-rules/nodejs-security.yml`, in `.github/workflows/security-scans.yml`. |
| §2 CVE and dependencies | OSV-Scanner over `pnpm-lock.yaml`, `tools/windows-installer/go.mod` and the launcher's `Cargo.lock`; Trivy's filesystem scan; govulncheck at symbol level and on the built Windows agent; cargo-audit (0.224); `pnpm audit` in CI's required `audit` job; a CycloneDX SBOM of production dependencies (`scripts/sbom.mjs`). Dependabot covers npm, cargo, gomod, GitHub Actions and, from 0.226, Bandit's hash-pinned pip requirements, with a seven-day cooldown; the scanners `security-scans.yml` downloads by version and SHA-256 are checked weekly against upstream by `scanner-versions.yml` and moved by `scripts/scanner-versions.mjs update`, which writes a hash only when the download matches every checksum upstream publishes (§221); `pnpm-workspace.yaml` sets a seven-day `minimumReleaseAge` and `trustPolicy: no-downgrade`. `scripts/check-target-manifest.mjs` keeps the deploy target's npm tree the one CI tested. CLAUDE.md's deploy notes require npm to resolve the production tree before a dependency change is deployed. |
| §3 Code construction | ESLint with `--max-warnings 0` and `tsc --noEmit` for the API and web (`pnpm lint`, `pnpm typecheck` in `check`); `scripts/check-design-tokens.mjs` for the shared design rules; ShellCheck and Ruff (0.224) for shell and Python. Suppressions carry their reason: `.semgrep-gate.json`, `.trivyignore.yaml` (with expiry), `.gitleaks.toml`, inline `nosemgrep -- reason`, and from 0.224 `.scan-exceptions.json` for ShellCheck, Ruff, Bandit and cargo-audit; from 0.225 every one of them is in that register or carries its fields (§9 row). |
| §4 Performance | `apps/api/scripts/bench-heartbeat.mjs`, `bench-console.mjs` and `bench-group-policy.mjs`, run by hand on a scratch stack; changelog entries record their figures. From 0.248 (§247) `capacity-matrix.mjs` runs both benchmarks over a named matrix of 100 to 25,000 simulated endpoints against a scratch stack only and writes a JSON result and a report labelling every figure simulated (`unit-capacity-matrix.mjs`, CI, tests its guards and labels; the runs stay by hand, and 5,000 and up need a dedicated machine). From 0.233 (§225) `weekly-quality.yml` measures the web client's JavaScript size each week against `docs/quality-baseline.json` (warns above +10%); API start-up time is not measured (NOT RUN, with its reason), and nothing in CI measures request or heartbeat performance. |
| §5 Automated checks | `security-scans.yml`: CodeQL, Gitleaks, OSV-Scanner, Trivy (vulnerabilities, secrets, Dockerfile misconfigurations), Semgrep, govulncheck, and from 0.224 ShellCheck, cargo-audit, Bandit and Ruff, each pinned by version and SHA-256 or digest. `scripts/scan-gate.mjs` decides what blocks, and an unreadable or missing report blocks (a scanner that did not run is not clean). Every workflow is audited by `scripts/lib/workflow-audit.mjs` (§177): actions pinned by commit SHA, top-level `permissions:`, no event values interpolated into `run:`, no `pull_request_target`. `dast.yml` runs OWASP ZAP weekly against a disposable stack. Release and update integrity: signed releases and their tests (`e2e-signed-release.mjs`, `e2e-posix-verified-install.mjs`, the `installer` job). From 0.232 (§224): actionlint over every workflow (ShellCheck over each `run:` block), PSScriptAnalyzer over the tracked and the generated Windows PowerShell (errors block; warnings may not rise above `.psscriptanalyzer-baseline.json`), GitHub's dependency review of each pull request's dependency changes (high and critical block), and clippy in `ci.yml`'s `launcher-rust` job (warnings may not rise above its baseline: 0, measured on the first CI run in 0.233); each reports PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE or UNAVAILABLE (`scripts/check-result.mjs`), and none had run on GitHub when 0.232 was written. |
| §6 ExploitHound | **Not in place.** No ExploitHound integration, configuration or results exist in this repository as of 2026-12-17 (0.231), and none may be claimed until its findings are recorded with evidence (for example in `docs/security-scans.md`). The prepared public line in §6 is therefore not published in the README, the docs or the About page. Roadmap: `sec.exploithound` (future). |
| §7 Testing | Unit suites in CI's `check` job and the end-to-end suites in `scripts/run-e2e.sh` against a disposable Postgres; the browser suite runs axe on every page against a zero baseline. The roadmap validators (`scripts/dev-status.mjs --check`, `scripts/roadmap-reconcile.mjs`) refuse a feature graded as tested unless it names a test file CI runs, and refuse lab or production readiness without a real machine. `docs/TESTING.md` (0.231) describes every layer and how to run it safely. |
| §8 Audit schedule | Every change: CI on every push and pull request, and CLAUDE.md's per-change rules (version, changelog, roadmap, checks). Weekly and automated: `security-scans.yml` on Monday 04:17 UTC (Gitleaks over all history), `dast.yml` on Monday 05:41 UTC, Dependabot weekly, and from 0.233 (§225) `weekly-quality.yml` on Saturday: the scans again through `workflow_call`, pnpm audit of production and development dependencies, deprecated packages, toolchain support, every unit suite under coverage, duplication, complexity and bundle size against measured baselines, reported as `quality-report.json` (`docs/quality-metrics.md`). **The daily ChatGPT review, the weekly comprehensive audit and the monthly reviews are external processes that this repository cannot evidence**; where one led to a change, the changelog and `docs/security-scans.md` record it (for example the 2026-12-12 audit in 0.193 and 0.195). |
| §9 Severity and exceptions | `scan-gate.mjs` blocks fixable high and critical vulnerabilities, secrets, high-confidence Semgrep errors and, from 0.224, ShellCheck errors and warnings, fixable RustSec advisories, medium-or-higher Bandit issues and every Ruff result. Exceptions are narrow (one rule at one path, an allowlist naming its rules, or one ignore pattern) and, from 0.225, every one has a justification, evidence, scope, owner and review date: inline ShellCheck, Ruff, Bandit and Semgrep suppressions, cargo-audit advisories, and each `.trivyignore.yaml` entry, `.gitleaks.toml` allowlist and `.semgrepignore` pattern in `.scan-exceptions.json`, reconciled one to one with the code and those files; `.semgrep-gate.json`'s entries carry the fields in place. A missing field, an unlisted or stale exception, a blanket suppression or a passed review date fails CI's `check` job (§219, §220; one validator, `scripts/lib/scan-exceptions.mjs`). From 0.227 the remediation targets (48 hours, 7, 30 and 90 days) are measured from `.scan-findings.json`, which records when each finding CI's gated scanners report was first raised; `security-scans.yml`'s `remediation` job fails on one past its target without a `finding` exception (§222). **It sees only those scanners' findings**: not CodeQL, Dependabot alerts, DAST, external audits or whether a vulnerability is actively exploited. Open deficiencies are roadmap items. |
| §10 Development and release | CLAUDE.md and AGENTS.md: every change bumps the version and writes its changelog entry; the roadmap moves with the work; `main` is protected (`check`, `audit` and `installer` must pass, no direct pushes, no bypass actors); merging and deploying happen only when the owner says so. `scripts/release-evidence.mjs` records what a release is. `docs/RELEASE_CHECKLIST.md` (0.231) is the release procedure in order, and `CONTRIBUTING.md` the summary for contributors. |
| §11 Reporting | CLAUDE.md asks every session's final report for these sections. |
| §12 Product-specific | CLAUDE.md: standalone operation is release-blocking (`docs/ux/STANDALONE_REQUIREMENTS.md`), the production-only switches that must never be set, the security invariants, and `docs/readiness.md` (a UI that works is not evidence of production readiness). |
| §13.1 Engineering requirements | Input validation, authorization and tenant isolation: the security invariants (§1 row) and the isolation suites. Credentials: AES-256-GCM at rest (`apps/api/src/common/secret-box.ts`), `config/secret-rules.ts` at start-up (§173, §176), Gitleaks and Trivy's secret scan. Warnings: ESLint `--max-warnings 0`. Reproducible builds: `pnpm install --frozen-lockfile`, actions pinned by SHA (§177), scanners pinned by hash (§221). Timeouts toward peers: CLAUDE.md's standalone rules. Efficient database use: the benchmarks in the §4 row and the `perf.*` roadmap items. Migration integrity: from 0.234 (§228) `check-migration-integrity.mjs` in CI's `check` job refuses a released migration that changed, went or was never recorded, against the SHA-256 per migration in `apps/api/prisma/migration-hashes.json`, and a hash recorded at the base commit that was rewritten. Duplication and complexity have no automated measure (§13.4 row). |
| §13.2 Rem0te-specific | Each item names its documentation and suites in §13.2 itself. Agent compatibility: the `compat-*` jobs in `ci.yml`. Operating systems: `lab-windows.yml`, `lab-posix.yml` and the `agent-real-os` job, on GitHub's hosted runners; real-machine evidence is four production Windows computers (`docs/readiness.md`). |
| §13.3 Automation | In place in 0.231: on every push and pull request, `ci.yml` (build, lint, types, unit, end-to-end and browser suites, `pnpm audit`, govulncheck, the invariants) and `security-scans.yml` (CodeQL, Gitleaks, OSV-Scanner, Trivy, Semgrep, ShellCheck, cargo-audit, Bandit, Ruff); weekly, `security-scans.yml`'s full-history secret scan, `dast.yml` and `scanner-versions.yml`. Constraints: every tool above is free and runs on GitHub's runners; SARIF goes to the repository's own code scanning, and no source is uploaded to another service; actions pinned and permissions least-privilege (§177); DAST uses synthetic data. **Not in place in 0.231**: a dependency-review step for pull requests, workflow validation with actionlint, and the weekly comprehensive run (coverage, SBOM, deprecated components and regression tests on one schedule). From 0.232 (§224) actionlint and dependency review run on pull requests (see the §5 row). From 0.233 (§225) `weekly-quality.yml` is the weekly comprehensive run, on Saturdays and by hand: it calls `security-scans.yml` (with its SBOM) and adds `pnpm audit` over production and development dependencies separately, deprecated packages, toolchain support, coverage, duplication, complexity, the unit regression suites and bundle size; none of it had run on GitHub when 0.233 was written. |
| §13.4 Quality and performance | ESLint with `--max-warnings 0` and `tsc --noEmit`, `check-design-tokens.mjs`, the console's measured scale figures (`perf.*` roadmap items, from `bench-*.mjs` runs recorded in the changelog). **No automated measure of complexity, duplication, bundle size or startup time existed in 0.231.** From 0.233 (§225) the weekly run measures duplication (jscpd, 3.09%), complexity (476 functions over 20, 6 files over 1,000 code lines; may not rise) and client JavaScript size (warns above +10%) against `docs/quality-baseline.json`. **Startup time is still not measured** (`quality.startup-time`), and nothing performance-related runs on every pull request. Markdown links: from 0.234 (§228) `check-markdown-links.mjs` in the `check` job resolves every relative link and anchor in the tracked markdown. |
| §13.5 Release targets | Critical and high: `scan-gate.mjs` and `pnpm audit` block fixable ones; an approved one is a registered exception (§9 row). Exposed credentials: Gitleaks and Trivy's secret scan block. Required tests: `main`'s ruleset requires `check`, `audit` and `installer`. Warnings: ESLint `--max-warnings 0`. Install, upgrade and migration: the `installer` job, the `e2e` job (migrates a fresh database), the compatibility jobs. **Coverage was not measured in 0.231**; from 0.233 the weekly run fails on a fall of more than 0.5 points below the committed baseline, though nothing checks it per pull request. `docs/RELEASE_CHECKLIST.md` lists the targets for each release. |
| §13.6 Coverage | **Not measured in 0.231.** From 0.233 (§225) the API's unit suites are measured under c8 with every compiled file in the denominator: 63.9% of lines overall and 64.01% in the security-sensitive directories (`docs/quality-baseline.json`). **Both are under the targets** (80% overall, 95% security-sensitive; roadmap `quality.coverage-target-80`, `quality.coverage-security-95`); the web app, the Go agent and the end-to-end suites are not measured, and new-code coverage is not measured per change (`quality.coverage-new-code-90`). |
| §13.7 Audit reporting | Partly: `scan-gate.mjs` treats a missing or unreadable report as blocking, `release-evidence.mjs` writes JSON evidence per release, and the remediation job reads `.scan-findings.json`. **No single JSON and step-summary audit result with the six states existed in 0.231.** From 0.232 the per-pull-request checks report one of the six states (`scripts/check-result.mjs`, §224), and from 0.233 `scripts/quality-report.mjs` writes the weekly run's `quality-report.json` and step summary, in which a job that was cancelled, skipped or missing is NOT RUN and a success with no result is UNAVAILABLE, never PASS (§225). The older scanners in `security-scans.yml` do not report the six states yet. |
| §13.8 Public statements | `README.md`, `docs/README.md` and the About page (`apps/web/app/(app)/about/page.tsx`) carry the "Security & Code Quality" section from 0.231; each bullet there maps to a row above. The browser suite (`apps/web/scripts/e2e-ui.mjs`) checks the About section's links and that it shows no pass or fail. Nothing checks the README's wording automatically. |
