# Security transparency: an overview for evaluators

Reviewed 2026-12-29 by the project (an internal review, not an independent
one). It describes **0.233.8**, the release in production (commit
[`edd87690`](https://github.com/agit8or1/rem0te/commit/edd87690cdd6c11f9c04415d069af3651b1df19d)),
and says where later, **unreleased** work on `main` and the 0.3xx stack
changes it. Every statement with a security implication is traced in the
[claim inventory](security-claims.md). The dated checks are on the
[security evidence](security-evidence.md) page, and the machine-readable form
of both is [`security/trust-v1.json`](../security/trust-v1.json).

## In plain terms

**What is protected.** Which person may see, reach or change which computer,
per customer. The decision is made on the server for every request. Hiding a
button is never the control.

**From whom.**
- Technicians reaching customers they are not assigned to.
- One customer's staff reaching another customer.
- A stolen or replayed launch link.
- A tampered agent update.
- On the signed Windows agent: a compromised portal running arbitrary
  changes. A change needs a plan the separate approval signer signed.

**Who keeps power.**
- **A Platform Admin can see and do everything, across every customer.** That
  is the design.
- A Business Owner has the same power within their own customer.
- Anyone on the server host with root can read the database, the secrets in
  `/etc/reboot-remote/api.env` and the stored RustDesk passwords. If the
  approval signer runs on the same host, root can also use the signer's key.
- Break-glass accounts and the recovery command on the host exist, and are
  documented in [break-glass.md](break-glass.md).

**On by default.**
- Customer isolation, capability checks and audit.
- The hash-chained audit log, verified hourly.
- Single-use, expiring launch and enrolment tokens.
- The API refuses to start with a weak or reused secret.
- Signed-only update trust (from 0.202).
- Containment pauses are available, and nothing is paused by default.

**What operators must configure.**
- HTTPS on their own domain. The installer sets up Caddy.
- Every RustDesk client pinned to the server's key.
- An authenticator or passkey on every account, and the tenant's *Require
  MFA* policy.
- *Confirm it is you* set to *Ask* for the sensitive actions. On a new
  installation most do not ask, revealing a computer's password among them.
  Making a policy that never expires and opening a terminal do ask.
- An off-host audit export with a checkpoint key.
- Backups.
- The approval signer and the signed agent, before any approved change can
  run.

**What remains exposed.**
- On today's endpoints the RustDesk **permanent password** is the credential.
  Anyone who has seen it connects without Rem0te until it is rotated.
- Rem0te cannot end a session already open on a Legacy computer, and cannot
  enforce consent, view-only, clipboard or file transfer. Launches that would
  need them are refused for preset technicians, and everyone else gets
  RustDesk's defaults.
- Standard (legacy) agents trust the portal on TLS alone.
- The relay sees who connects to whom, from where and when.
- [Managed Secure Access](managed-secure-access.md), which closes most of this
  on the device, is built but **off**.

**How to verify it yourself.**
- Read the linked source at the exact commit.
- Run the suites on a disposable stack ([TESTING.md](TESTING.md)).
- Check the workflow runs on the [evidence page](security-evidence.md).
- Use the read-only views in the console: *Security → Security features*,
  *Server security* and *Offboarding*. The
  [installation health](installation-health.md)
  checks (0.319, unreleased) cover this installation's own accounts, keys and
  settings.

## Controls by area

| Area | What the application does | What it leaves to the operator, OS, database or proxy | Read more |
|---|---|---|---|
| Authentication and MFA | Passwords (argon2), TOTP, passkeys with user verification, OIDC SSO, lockout. Once an authenticator is enrolled, a password alone is refused | Enrolling every account, *Require MFA*, the identity provider's own security | [sign-in.md](sign-in.md) |
| Sessions and step-up | Signed session tokens. Step-up lasts 10 minutes, applies to one sign-in, and is configurable per action. A pre-MFA token is never a session | Turning on *Ask* for sensitive actions; secret rotation | [sign-in.md](sign-in.md#which-functions-ask-049) |
| API and integration permissions | An API key acts as a Business Owner of one customer, within its scopes, while its creator still is one. Integration requests are signed and mapped | Revoking keys you no longer use, and protecting peers files | [PUBLIC-API.md](PUBLIC-API.md), [integration-clientst0r.md](integration-clientst0r.md) |
| Tenant boundaries | Every device route resolves the customer on the server. Out-of-scope ids answer *not found* | Assigning technicians narrowly | [access-control.md](access-control.md), [security-model.md](security-model.md) |
| Privileged access | Platform Admin is platform-wide. Temporary grants need someone else's approval. Fleet abuse limits pause an identity | Keeping few Platform Admins, and reviewing them | [technician-access.md](technician-access.md) |
| Audit | Hash chain, sealed rows guarded by a trigger, hourly verification, optional signed checkpoints and export. Never pruned by retention | A database superuser can still delete rows. Only an off-host export makes that detectable | [containment.md](containment.md), [data-retention.md](data-retention.md) |
| Encryption in transit | HTTPS through Caddy. Agents and the launcher use the server's address over TLS. RustDesk handles the remote session itself | Certificates (Caddy obtains them), the firewall | [rustdesk-security.md](rustdesk-security.md) |
| Encryption at rest | Stored secrets (RustDesk passwords, vendor and SMTP credentials and similar) are sealed with AES-256-GCM under `ENCRYPTION_KEY` | The rest of the database and backups are only as protected as the disk and the backup store | [incident-recovery.md](incident-recovery.md) |
| Key custody and rotation | Release keys are offline or held by a separate release user. The signer key is on the signer host. The portal holds neither | Where the signer runs, the rotation procedures, root on each host | [update-signing.md](update-signing.md), [incident-recovery.md](incident-recovery.md#rotating-secrets-after-a-compromise) |
| Backups and recovery | `rem0te-backup` and `rem0te-restore`. Verifying the audit chain against an off-host export after a restore | Scheduling backups, keeping them off the host, testing restores | [incident-recovery.md](incident-recovery.md#restoring-from-backup) |
| Update trust | A signed agent verifies updates and plans against its compiled-in root (TUF) | Moving computers off the standard agent | [update-signing.md](update-signing.md), [agent trust](agent-trust.md) |
| Compromise impact | Portal compromised: signed agents run only signed plans; standard agents can be told to reinstall; known RustDesk passwords are exposed. Signer and release keys are not on the portal | The containment steps on the signer and release machine | [incident-recovery.md](incident-recovery.md#the-portal-or-its-database-may-be-compromised) |

## Hardening checklist

Each step says how to check it without changing anything, and how to undo
it.

1. **HTTPS on your own name.** Check: `curl -sI https://<your host>/` answers
   over TLS with a valid certificate. Undo: not applicable.
2. **Pin the RustDesk key on every client.** Check: the client's ID/relay
   server settings show your key. Undo: none needed. A client with no key
   accepts any server.
3. **MFA for every account.** Check: *Users* lists who has an authenticator or
   passkey. Turn on *Require MFA* for each tenant. Undo: turn the policy off.
   Accounts keep their factors.
4. **Confirm it is you.** Under *Settings → Confirm it is you*, set *Ask* for
   `credential.reveal`, `temporary.access`, `apikey.create`,
   `permissions.change`, `containment.lift` and any other action you want
   re-confirmed. Check: `GET /auth/step-up` lists them. Undo: set *Don't ask*.
   Lowering is not re-confirmed, so audit who changed it.
5. **Rotate RustDesk passwords after use.** Turn on *rotate after use* in the
   remote access policy. Existing policies were set to off at the upgrade.
   Check: Offboarding shows fewer computers whose password someone saw. Undo:
   turn it off.
6. **Off-host audit export.** Set `AUDIT_EXPORT_URL` or `AUDIT_EXPORT_FILE`
   and a checkpoint key. Check: `rem0te-audit verify --export … --pub …`.
   Undo: unset them. Nothing already exported changes.
7. **Backups.** Schedule `rem0te-backup` to off-host storage, and test
   `rem0te-restore` on a scratch host, never the live one.
8. **Move to the signed agent and keep `MSA_GRANTS` off** until its build step
   ships. Check: the console counts the standard agents left.
9. **Review the outbound list** ([outbound-connections.md](outbound-connections.md)).
   Turn off what you do not use, for example `WINGET_INDEX_SWEEP=off`.
10. **Keep the server current.** See [updates.md](updates.md). Never set the
    sweeps named in [`CLAUDE.md`](../CLAUDE.md) to `off` in production.

## AI-assisted development and product AI

These are two separate things.

**AI-assisted development.** Much of Rem0te is written with AI coding
assistants:
- 321 of the 550 commits on `main` on 2026-12-29 carry a `Co-Authored-By:
  Claude` trailer. That is a lower bound, since a commit without the trailer
  may also have been assisted.
- [SECURITY-ASSURANCE.md](../SECURITY-ASSURANCE.md) treats such code as
  untrusted until it is reviewed, tested and scanned.

What is evidenced:
- Every change reaches `main` through a pull request whose required checks
  (`check`, `audit`, `installer`) must pass.
- CI runs the unit, end-to-end, browser and installer suites and the security
  scanners ([evidence](security-evidence.md)).
- Dependencies are pinned. New npm versions wait seven days. Dependabot opens
  update pull requests.
- The project's maintainer merges and releases.

What is not evidenced:
- **Independent human code review.** The repository's rules require status
  checks, not an approving review, and the project has one maintainer. AI or
  automated review is never described here as independent review.

**Product AI.** Rem0te's own AI features are **off by default**:
- A Platform Admin turns them on under *Administration → AI*, with a provider
  and key.
- The provider can be OpenAI, Anthropic, a compatible HTTPS endpoint, or a
  local model on a listed private address.
- What each feature sends is listed in [ai-and-tickets.md](ai-and-tickets.md).
  It is built by the server from listed, redacted fields, never from
  arbitrary text.
- AI output is text. It is never a command. A suggestion that leads to a
  change goes through the same approvals as any other request.
- Through ClientSt0r, the provider key stays in ClientSt0r.
- Nothing is sent to an AI provider unless it is configured.
- The traffic is listed in [outbound-connections.md](outbound-connections.md).

## Independent review

**Status on 2026-12-29: none.** No independent security audit or penetration
test of Rem0te has been performed or published. The review passes in
[SECURITY-AUDIT.md](SECURITY-AUDIT.md) are the project's own. The OpenSSF
Scorecard grades repository practices, not the product. Nothing here is a
certification.

**Proposed assessment scope**, in priority order, for the owner to commission:

1. **Tenant isolation and authorization.** Every route family for a Business
   User, each technician preset, a technician limited to named computers, a
   temporary grant, an API key, and a revoked or expired grant. Include
   exports, live events and cached data.
2. **Remote access credential release.** Connect script, launcher tokens,
   password release and rotation, and Quick Connect. Also MSA, with it on in
   the test environment only.
3. **Agent trust.** Enrolment, device secrets, the TUF update chain, signed
   plan verification, the approval signer (roster, passkeys, key custody) and
   containment.
4. **Authentication.** Sign-in, TOTP, passkeys, OIDC, step-up defaults,
   lockout, break-glass and the recovery command.
5. **Generated code.** Windows PowerShell and POSIX installers, and the Tauri
   launcher's link handling.
6. **The server host.** `deploy/` (host helper, sudo rules, Caddy), secret
   handling, backup and restore.
7. **Outbound requests.** The SSRF guards (`safe-https`, `safe-listed`),
   webhooks and the ClientSt0r and Connect signing.
8. **Audit chain** integrity and export.

**Exclusions** to agree:
- RustDesk itself, which is upstream.
- Customer environments and real customer data.
- Social engineering.
- Volumetric denial of service.

**Method:**
- Grey-box, with source.
- OWASP ASVS Level 2 as the reference.
- On a disposable installation with synthetic data, pinned to one release
  commit.
- The report names the version, scope, exclusions and dates.

**Retest plan:**
- Each fixed finding is retested on the release that fixes it.
- A full retest after a change to authentication, isolation or agent trust.
- The cadence and budget are the owner's decision. No date is promised here.

## Public commitments review

The owner approved four commitments on 2026-12-30. Their wording is in
[SECURITY.md](../.github/SECURITY.md#commitments) and in the table below. Each
is the owner's policy statement. Technical support is bound to evidence and
to the build it covers; nothing here goes beyond the approved wording.


| Topic | Where it is stated today | Technical basis checked | Status |
|---|---|---|---|
| Disclosure, triage times, remediation targets | [SECURITY.md](../.github/SECURITY.md) | Owner-approved (2026-12-14 and 2026-12-16); private reporting enabled, checked 2026-12-29 | Kept as written |
| No paid tiers or licence keys | README ("no licence keys or tiers"), MIT [LICENSE](../LICENSE) | No licence check found in the code ([outbound](outbound-connections.md)) | Kept |
| No telemetry | From 0.322, [SECURITY.md](../.github/SECURITY.md#commitments): "Rem0te sends no telemetry or usage data to the project." | `check-outbound.mjs` (CI) and the [outbound inventory](outbound-connections.md), bounded to the build they cover; no network observation. The build tools' own telemetry is off from 0.318 | Owner-approved wording, 2026-12-30. Claim `commitment.no-telemetry`, partial |
| No backdoor or hidden administrative access | From 0.322, SECURITY.md: "Rem0te contains no intentional backdoor or hidden administrative access." | Every privileged path found is documented (Platform Admin, break-glass, recovery command on the host). Internal review only | Owner-approved wording, 2026-12-30. Claim `commitment.no-backdoor`, partial |
| Not collecting or selling customer data | From 0.322, SECURITY.md: "The project does not collect or sell customer data." | Self-hosted. No listed destination sends customer data to the project | Owner-approved wording, 2026-12-30 (a business commitment). Claim `commitment.no-customer-data-sale`, partial |
| Security advisories for fixed vulnerabilities | From 0.322, SECURITY.md: "Fixed vulnerabilities are published as GitHub Security Advisories." | A process statement. None published as of 2026-12-30 (read-only API query) | Owner-approved wording, 2026-12-30. Claim `commitment.security-advisories`, unknown until one is published |
| Maintenance windows | Not applicable: the project runs no hosted service | — | — |
| Dependencies | README *Security & Code Quality* | Pinned actions, frozen lockfiles and the seven-day npm wait are in the repository | Kept |
| Limitations | README notice, [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | — | Kept |

## Policy compared with practice

Compared with [agit8or1/security-assurance](https://github.com/agit8or1/security-assurance)
(read on 2026-12-29 at `ccabeb43`; this repository pins MSZ-SDS v1.0 at
`f3d602f4` in [SECURITY-ASSURANCE.md](../SECURITY-ASSURANCE.md)). There is no
runtime dependency on that repository.

| Requirement | Practice here | Gap |
|---|---|---|
| Release evidence: checksums, release SBOM, per-artifact provenance and signatures | Source snapshot attested on every push to `main`. `release-assets.yml` ran once (v0.191.2), and attaching its checksums failed; 0.320 (unreleased) fixes the step, not yet run on a release | No public release since v0.191.2. Per-artifact evidence for installers and agents: [release verification](release-verification.md) |
| Critical findings: 24–48 h | SECURITY.md: 48 h target | Compatible (an upper bound) |
| No self-approval represented as independent review | Stated above; no required reviewers | Matches |
| Scans reported unknown when incomplete | Six report states (ENGINEERING_STANDARDS §13) | The older scanners do not report six states yet |
| ASVS L2 requirement-by-requirement tests | Not done | Gap. In the proposed assessment scope |
| Pinned central revision | `f3d602f4`; central `main` is now `ccabeb43` (its standard adds per-project threat models) | Review the update and adopt it by pull request |

## Related pages

- [Outbound connections](outbound-connections.md)
- [Security evidence](security-evidence.md)
- [Claim inventory](security-claims.md)
- [Installation health](installation-health.md)
- [Remote access trust](remote-access-trust.md),
  [Agent trust](agent-trust.md) and
  [Release verification](release-verification.md)
