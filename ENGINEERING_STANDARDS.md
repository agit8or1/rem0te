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

### In this repository

*Added by 0.224 (2026-12-16). Everything above is the owner's text, verbatim.
This subsection only maps each standard to where Rem0te already enforces it,
and says plainly what is not in place. When a mapping here and the file it
names disagree, the file is right and this subsection is stale.*

| Standard | Where it is enforced here |
|---|---|
| §1 Secure development | `docs/security-invariants.md`, one section per protection that once failed silently (§1 to §219), each checked statically by `scripts/check-security-invariants.mjs` in CI's required `check` job and proved by a named test. CodeQL (`security-extended`) and Semgrep, including `semgrep-rules/nodejs-security.yml`, in `.github/workflows/security-scans.yml`. |
| §2 CVE and dependencies | OSV-Scanner over `pnpm-lock.yaml`, `tools/windows-installer/go.mod` and the launcher's `Cargo.lock`; Trivy's filesystem scan; govulncheck at symbol level and on the built Windows agent; cargo-audit (0.224); `pnpm audit` in CI's required `audit` job; a CycloneDX SBOM of production dependencies (`scripts/sbom.mjs`). Dependabot covers npm, cargo, gomod, GitHub Actions and, from 0.226, Bandit's hash-pinned pip requirements, with a seven-day cooldown; the scanners `security-scans.yml` downloads by version and SHA-256 are checked weekly against upstream by `scanner-versions.yml` and moved by `scripts/scanner-versions.mjs update`, which writes a hash only when the download matches every checksum upstream publishes (§221); `pnpm-workspace.yaml` sets a seven-day `minimumReleaseAge` and `trustPolicy: no-downgrade`. `scripts/check-target-manifest.mjs` keeps the deploy target's npm tree the one CI tested. CLAUDE.md's deploy notes require npm to resolve the production tree before a dependency change is deployed. |
| §3 Code construction | ESLint with `--max-warnings 0` and `tsc --noEmit` for the API and web (`pnpm lint`, `pnpm typecheck` in `check`); `scripts/check-design-tokens.mjs` for the shared design rules; ShellCheck and Ruff (0.224) for shell and Python. Suppressions carry their reason: `.semgrep-gate.json`, `.trivyignore.yaml` (with expiry), `.gitleaks.toml`, inline `nosemgrep -- reason`, and from 0.224 `.scan-exceptions.json` for ShellCheck, Ruff, Bandit and cargo-audit; from 0.225 every one of them is in that register or carries its fields (§9 row). |
| §4 Performance | `apps/api/scripts/bench-heartbeat.mjs`, `bench-console.mjs` and `bench-group-policy.mjs`, run by hand on a scratch stack; changelog entries record their figures. Nothing in CI measures performance. |
| §5 Automated checks | `security-scans.yml`: CodeQL, Gitleaks, OSV-Scanner, Trivy (vulnerabilities, secrets, Dockerfile misconfigurations), Semgrep, govulncheck, and from 0.224 ShellCheck, cargo-audit, Bandit and Ruff, each pinned by version and SHA-256 or digest. `scripts/scan-gate.mjs` decides what blocks, and an unreadable or missing report blocks (a scanner that did not run is not clean). Every workflow is audited by `scripts/lib/workflow-audit.mjs` (§177): actions pinned by commit SHA, top-level `permissions:`, no event values interpolated into `run:`, no `pull_request_target`. `dast.yml` runs OWASP ZAP weekly against a disposable stack. Release and update integrity: signed releases and their tests (`e2e-signed-release.mjs`, `e2e-posix-verified-install.mjs`, the `installer` job). |
| §6 ExploitHound | **Not in place.** No ExploitHound integration, configuration or results exist in this repository as of 2026-12-16, and none may be claimed until its findings are recorded with evidence (for example in `docs/security-scans.md`). |
| §7 Testing | Unit suites in CI's `check` job and the end-to-end suites in `scripts/run-e2e.sh` against a disposable Postgres; the browser suite runs axe on every page against a zero baseline. The roadmap validators (`scripts/dev-status.mjs --check`, `scripts/roadmap-reconcile.mjs`) refuse a feature graded as tested unless it names a test file CI runs, and refuse lab or production readiness without a real machine. |
| §8 Audit schedule | Every change: CI on every push and pull request, and CLAUDE.md's per-change rules (version, changelog, roadmap, checks). Weekly and automated: `security-scans.yml` on Monday 04:17 UTC (Gitleaks over all history), `dast.yml` on Monday 05:41 UTC, Dependabot weekly. **The daily ChatGPT review, the weekly comprehensive audit and the monthly reviews are external processes that this repository cannot evidence**; where one led to a change, the changelog and `docs/security-scans.md` record it (for example the 2026-12-12 audit in 0.193 and 0.195). |
| §9 Severity and exceptions | `scan-gate.mjs` blocks fixable high and critical vulnerabilities, secrets, high-confidence Semgrep errors and, from 0.224, ShellCheck errors and warnings, fixable RustSec advisories, medium-or-higher Bandit issues and every Ruff result. Exceptions are narrow (one rule at one path, an allowlist naming its rules, or one ignore pattern) and, from 0.225, every one has a justification, evidence, scope, owner and review date: inline ShellCheck, Ruff, Bandit and Semgrep suppressions, cargo-audit advisories, and each `.trivyignore.yaml` entry, `.gitleaks.toml` allowlist and `.semgrepignore` pattern in `.scan-exceptions.json`, reconciled one to one with the code and those files; `.semgrep-gate.json`'s entries carry the fields in place. A missing field, an unlisted or stale exception, a blanket suppression or a passed review date fails CI's `check` job (§219, §220; one validator, `scripts/lib/scan-exceptions.mjs`). From 0.227 the remediation targets (48 hours, 7, 30 and 90 days) are measured from `.scan-findings.json`, which records when each finding CI's gated scanners report was first raised; `security-scans.yml`'s `remediation` job fails on one past its target without a `finding` exception (§222). **It sees only those scanners' findings**: not CodeQL, Dependabot alerts, DAST, external audits or whether a vulnerability is actively exploited. Open deficiencies are roadmap items. |
| §10 Development and release | CLAUDE.md and AGENTS.md: every change bumps the version and writes its changelog entry; the roadmap moves with the work; `main` is protected (`check`, `audit` and `installer` must pass, no direct pushes, no bypass actors); merging and deploying happen only when the owner says so. `scripts/release-evidence.mjs` records what a release is. |
| §11 Reporting | CLAUDE.md asks every session's final report for these sections. |
| §12 Product-specific | CLAUDE.md: standalone operation is release-blocking (`docs/ux/STANDALONE_REQUIREMENTS.md`), the production-only switches that must never be set, the security invariants, and `docs/readiness.md` (a UI that works is not evidence of production readiness). |
