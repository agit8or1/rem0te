# Security Policy

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/agit8or1/rem0te/security/advisories/new)
for this repository. That opens a draft advisory only you and the maintainers can see.

If you cannot use GitHub's reporting, email **agit8or@gmail.com** instead. This is
also the security contact on record for automated scanning services that report to
the project privately, such as Anthropic's OSS Scanner.

Please include, as far as you can:

- what the issue is, and which component it affects (API, web, installer scripts,
  the Windows agent and tray, launcher, approval signer, deploy scripts);
- the version — see `version.json`, or **About** in the running app;
- steps to reproduce, or a proof of concept;
- what an attacker gains, and what access they need to start.

What to expect, and by when (from 0.199, the owner's commitment of 2026-12-14):

| Step | Within |
|---|---|
| An acknowledgement that the report arrived | 3 business days |
| An assessment: reproduced or not, and how severe | 10 business days |
| A fix released, or a coordinated disclosure agreed with you | 90 days |

If a fix needs longer, for example because it depends on a third party, you will be
told why and given a new date before the 90 days run out. If a report turns out to
be a duplicate or not a vulnerability, you will be told why rather than left waiting.

## Scope

In scope: authentication and session handling, the business isolation boundary,
capability and permission enforcement, credential storage and release, enrollment
and launcher tokens, API keys, the generated installer scripts, the signed Windows
agent and its update chain (`tools/windows-installer`), the approval signer, and
the deploy and sudoers configuration in `deploy/`.

Out of scope: vulnerabilities in RustDesk itself (report those to the
[RustDesk project](https://github.com/rustdesk/rustdesk)), and findings that require
an already-compromised server or physical access to it.

## Supported versions

Fixes land on the latest version, the one `version.json` on `main` names. This
project has not yet reached 1.0, and older minor versions do not receive backported
patches — upgrade to the current version. The GitHub Releases page can lag behind
`main`; when the two differ, `version.json` and `CHANGELOG.md` on `main` name the
current version.

## What this project does and does not claim

The review history in [`docs/SECURITY-AUDIT.md`](../docs/SECURITY-AUDIT.md) is an
**internal review by the project**. It is **not** an independent third-party audit,
and nothing here should be read as one. From 0.164 it is an evidence table: each
finding of each review names the check that covers it today, or says it has none
and which roadmap item tracks the gap, and invariant §155 checks the table in CI.
Some findings can be proven only on a real endpoint: endpoint consent, ending a
live session, and rotating passwords disclosed before a fix. The page says which,
and none of those has been verified yet.

Business isolation is covered by automated suites
(`apps/api/scripts/e2e-business-access.mjs`; from 0.208
`apps/api/scripts/e2e-isolation-review.mjs`, which refuses a Business User, a
technician named on one computer and an API key another computer's and another
customer's objects on every route family, and checks that no response or audit
record carries a password) and by static invariant checks
(`scripts/check-security-invariants.mjs`). CI runs the invariants in its `check`
job, and every end-to-end suite — business isolation among them — in its `e2e`
job against a disposable Postgres (`scripts/run-e2e.sh`), on every push and pull
request. Until 0.30.1 the end-to-end suites were run by hand only. From 0.34 the same job also
runs the console in a browser (`apps/web/scripts/e2e-ui.mjs`), which starts its own
API and web server and refuses production ports and any database not named for testing. Those are
regression tests, not a proof of correctness.

## Automated scanning (0.187)

Every push to `main`, every pull request and a weekly schedule run
[`.github/workflows/security-scans.yml`](workflows/security-scans.yml): CodeQL
(`security-extended`, JavaScript/TypeScript and Go), Gitleaks (the pull
request's or push's own commits; the full history on the schedule),
OSV-Scanner over every lockfile, Trivy (vulnerabilities, secrets,
misconfiguration), Semgrep and govulncheck for both GOOS targets of the agent.
Results go to code scanning as SARIF. A high-confidence secret, or a critical
or high vulnerability with a fixed version, fails the job; everything else is
reported. A weekly OWASP ZAP baseline and authenticated API scan
([`dast.yml`](workflows/dast.yml)) runs against a disposable stack with
synthetic data, never a live server. Every release gets a CycloneDX SBOM of
the production dependencies (API, web, Go agent), build provenance and SBOM
attestations ([`release-assets.yml`](workflows/release-assets.yml)).

Every third-party action is pinned to a full commit SHA, every workflow starts
from `permissions: contents: read`, and §177 of the security invariants checks
both. The dated record of every full scan, with the verdict on each finding
and every suppression's reason, is
[`docs/security-scans.md`](../docs/security-scans.md). A clean scan is the
absence of what those tools look for, not a proof of security.
