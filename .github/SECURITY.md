# Security Policy

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Report it privately through GitHub's
[private vulnerability reporting](https://github.com/agit8or1/rem0te/security/advisories/new)
for this repository. That opens a draft advisory only you and the maintainers can see.
It needs a GitHub account: signed out, the link goes to GitHub's sign-in page (checked
2026-12-29, nothing submitted). Reporting was enabled on that date.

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

## How a report is triaged

1. **Acknowledged** within the times above, and kept private while it is
   worked on.
2. **Reproduced** against the current version, and given a severity from what
   an attacker gains, what access they need to start, whether it is reachable in
   a default installation, and whether it is known to be exploited.
3. **Fixed** with a regression test that shows the original problem can no
   longer happen, and released with a changelog entry.
4. **Disclosed** in coordination with you.

A finding is never closed silently. If it is not fixed, the reason is recorded,
together with who is responsible and when it will be looked at again.

### Remediation targets

Once a report is confirmed, these are the project's targets for a fix, by
severity (from 0.231, the owner's standards of 2026-12-16):

| Severity | Target |
|---|---|
| Actively exploited | Triage at once |
| Critical | 48 hours |
| High | 7 days |
| Medium | 30 days |
| Low | 90 days |

They are targets, not guarantees: a fix that depends on a third party can take
longer, and you will be told why and given a new date, as above.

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
patches — upgrade to the current version. There is no long-term support line.

The GitHub Releases page lags behind `main`. On 2026-12-29 the latest published
release was v0.191.2 (2026-12-11) while `main` named 0.238.10; when the two differ,
`version.json` and `CHANGELOG.md` on `main` name the current version.

## After a fix: fixed versions, upgrading and following updates

- **Fixed versions.** The changelog entry for the release that fixes a reported
  problem says what it fixes; once the reporter agrees, a GitHub security advisory
  names the affected and fixed versions. No advisory had been published as of
  2026-12-29.
- **Upgrading.** [`docs/updates.md`](../docs/updates.md) describes upgrading the server,
  and how agents follow. The console's *Updates* page compares the installed version
  with the latest release.
- **Following updates.** Watch the repository on GitHub with *Security alerts* and
  *Releases* selected, or read [`CHANGELOG.md`](../CHANGELOG.md). Dated evidence for
  each check is in [`docs/security-evidence.md`](../docs/security-evidence.md).
- **Confidentiality.** A report stays private while it is triaged and fixed. Its
  details are published only in coordination with the reporter, after a fixed
  version is available.

## Commitments

The owner approved these four statements on 2026-12-30. They are the owner's
policy statements, not test results, and say no more than they say.

- **Rem0te contains no intentional backdoor or hidden administrative access.**
  The internal review of 0.318 documents every privileged path it found:
  Platform Admin, break-glass accounts, and the recovery command on the host
  ([security transparency](../docs/security-transparency.md)). No independent
  assessment has checked this yet.
- **Rem0te sends no telemetry or usage data to the project.** CI's
  `scripts/check-outbound.mjs` fails when shipped code names an external host
  that the [outbound inventory](../docs/outbound-connections.md) does not list.
  No listed destination is a telemetry endpoint of the project. That check
  covers host names in the code of the build it runs on. It is not a network
  observation. The optional update check asks GitHub's public API for this
  project's releases, and GitHub sees the server's address.
- **The project does not collect or sell customer data.** Rem0te is
  self-hosted. Integrations you turn on send data to their own providers, as
  the inventory lists, not to the project.
- **Fixed vulnerabilities are published as GitHub Security Advisories.** This
  describes the process. No advisory had been published as of 2026-12-30.

Each one is a claim in [`security/trust-v1.json`](../security/trust-v1.json),
with its status and limits.

## How new code is held to this

Every new feature, route, job, agent action, outbound call or stored secret
carries a security contract in its pull request: its authorization, input
contract, side effects, failure behaviour, secret handling and tests
([`docs/feature-security-contract.md`](../docs/feature-security-contract.md),
the *Security contract* section of the
[pull request template](pull_request_template.md)). Code generated by a tool
or edited by an AI assistant gets the same contract, tests and review. A
scanner exception names one rule at one place with its justification,
evidence, owner and review date. Which checks run for each language and
which tests cover each control area are listed in
[`docs/security-stack-profiles.md`](../docs/security-stack-profiles.md) and
[`docs/security-control-matrix.md`](../docs/security-control-matrix.md); a
listed test or configured check is not a result, and the dated results are in
[`docs/security-evidence.md`](../docs/security-evidence.md).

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
synthetic data, never a live server. When a GitHub release is published,
[`release-assets.yml`](workflows/release-assets.yml) is meant to attach a CycloneDX
SBOM of the production dependencies (API, web, Go agent), checksums, and build
provenance and SBOM attestations for the SBOM. It has run once, for v0.191.2
(2026-12-11): the SBOM and both attestations were made and attaching the checksums
failed; no release has been published since. Separately,
[`msz-source-evidence.yml`](workflows/msz-source-evidence.yml) attests a source
archive and its source SBOM on every push to `main`; that covers the source, not
any installer or agent.

Every third-party action is pinned to a full commit SHA, every workflow starts
from `permissions: contents: read`, and §177 of the security invariants checks
both. The dated record of every full scan, with the verdict on each finding
and every suppression's reason, is
[`docs/security-scans.md`](../docs/security-scans.md). A clean scan is the
absence of what those tools look for, not a proof of security.

How the project approaches security and quality more broadly, and the
standards every change follows, are in the README's
[Security & Code Quality](../README.md#security--code-quality) section and
[`ENGINEERING_STANDARDS.md`](../ENGINEERING_STANDARDS.md).
