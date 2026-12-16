# Rem0te security review — findings and their evidence

This page is the project's **internal** security review history. It is not an
independent third-party audit, and nothing here should be read as one
([`.github/SECURITY.md`](../.github/SECURITY.md) is the disclosure policy).

Three full reviews were written up: the first pass (August 2026), a second
pass on 2026-08-31 (0.13.0, *Deadbolt*) and a third on 2026-10-22 (0.18.22).
Their text is kept unchanged under [History](#history-the-reviews-as-written),
with a dated note where a statement is no longer true. Since 0.26 each
security-relevant release has written its review as an invariant section in
`scripts/check-security-invariants.mjs` and a paragraph in `CLAUDE.md`; those
are indexed under [Later controls](#later-controls-026-onward), not re-audited
here.

**As of 0.164.0 (2026-12-09)** every historical finding has a row in the
evidence table below. A row names what checks it today, or says `none` with
the roadmap item that will. The table is read by invariant §155
(`node scripts/check-security-invariants.mjs`), which CI runs on every push:
every row must name evidence or a roadmap id, every invariant section it names
must exist, and every test file it names must exist and run in CI
(`.github/workflows/ci.yml` or `scripts/run-e2e.sh`).

## How to read the evidence

- **`§n`** is a static check in `scripts/check-security-invariants.mjs`, run by
  CI's `check` job. A static check proves the code still has the shape of the
  fix. It does not run it.
- **A `.mjs` file** is a behavioural test. `unit-*.mjs` runs against the built
  API with no database, from `ci.yml`. `e2e-*.mjs` and `security-regression.mjs`
  run against a scratch API and database, from `scripts/run-e2e.sh` in CI's
  `e2e` job. Each one exercises the route or function the way the finding
  described.
- **`ci:audit`** is CI's `audit` job (`pnpm audit`), which fails on any
  published advisory in the dependency tree.
- **`none`** means no automated check exists. The row names the roadmap item
  that tracks the work, and says why (usually that only a real machine can
  show it).
- **CI** is `yes` when everything the row names runs in CI, `no` when nothing
  automated exists.

None of these is evidence from a real Windows endpoint or the production
fleet. Where that is what is missing, the row says so.

## Evidence table

<!-- §155 reads this table. One row per finding. Columns: ID | Pass | Severity | Finding | Fixed in | Evidence | CI.
     Evidence: backticked `§n` sections, backticked test files, `ci:audit`, or `none` followed by a backticked roadmap id.
     n/a is allowed only for a finding the review itself said was not a security issue. -->

| ID | Pass | Severity | Finding | Fixed in | Evidence | CI |
|---|---|---|---|---|---|---|
| P1-C1 | First | Critical | Notes: a comment could be written onto another tenant's note by id | first pass | `security-regression.mjs` | yes |
| P1-C2 | First | Critical | Computer responses carried the RustDesk password ciphertext | first pass, 0.30.1 | `§19`, `security-regression.mjs`, `e2e-credentials.mjs` | yes |
| P1-C3 | First | Critical | `ENCRYPTION_KEY` silently defaulted to 32 zero bytes | first pass | `§155`, `unit-audit-findings.mjs` | yes |
| P1-C4 | First | Critical | The in-app updater checked out unsigned tags through a shell | first pass, 0.30.1 | `§19`, `unit-update-signing.mjs` | yes |
| P1-H1 | First | High | `RustdeskNode` queries not scoped by tenant | first pass | `security-regression.mjs` | yes |
| P1-H2 | First | High | JWTs kept stale role, Platform Admin and business claims for 8 hours | first pass | `§155`, `e2e-security-audit.mjs` | yes |
| P1-H3 | First | High | sudoers allowed any package install and any Caddy config | first pass | `§4` | yes |
| P1-H4 | First | High | Installer scripts interpolated tenant settings unescaped | first pass | `§155` | yes |
| P1-H5 | First | High | Windows installer failed on PowerShell 5.1 | first pass | n/a: the review itself says it is not a security issue | n/a |
| P1-M1 | First | Medium | Recovery codes could be brute-forced | first pass, 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| P1-M2 | First | Medium | Auth cookies not Secure in production by default | first pass | `§155`, `unit-audit-findings.mjs`, `e2e-security-audit.mjs` | yes |
| P1-M3 | First | Medium | Trust proxy not set: `X-Forwarded-For` spoofable | first pass | `§155` | yes |
| P1-M4 | First | Medium | Placeholder `JWT_SECRET` / `LAUNCHER_TOKEN_SECRET` accepted | first pass | `§155`, `unit-audit-findings.mjs` | yes |
| P1-L1 | First | Low | `PermissionsGuard` allowed a route that declares no permission (deferred until 0.176) | 0.176 | `§166`, `unit-route-access.mjs` | yes |
| P2-H1 | 0.13.0 | High | Pre-MFA `partial` token accepted as a session (MFA bypass) | 0.13.0 | `§2` | yes |
| P2-H2 | 0.13.0 | High | Every per-route rate limit inert; no account lockout | 0.13.0 | `§1`, `e2e-security-audit.mjs` | yes |
| P2-H3 | 0.13.0 | High | Heartbeat authenticated by RustDesk ID alone (plaintext rotation disclosed) | 0.13.0 | `§3`, `§3b`, `e2e-security-audit.mjs` | yes |
| P2-H4 | 0.13.0 | High | `sudo fail2ban-client` unrestricted: API compromise to root | 0.13.0, 0.18.22 | `§4`, `§4b`, `§84` | yes |
| P2-H5 | 0.13.0 | High | Launcher trusted `api=` from the deep link | 0.13.0 | `§5` | yes |
| P2-M1 | 0.13.0 | Medium | rustdesk-server `.deb` installed as root without an integrity check | 0.13.0, 0.18.22 | `§4b` | yes |
| P2-M2 | 0.13.0 | Medium | Launcher tokens and connection grants not atomically single-use | 0.13.0 | `§6`, `e2e-security-audit.mjs`, `e2e-credentials.mjs` | yes |
| P2-M3 | 0.13.0 | Medium | Open redirect through `returnTo` after sign-in | 0.13.0, 0.18.22, 0.164 | `§155`, `unit-audit-findings.mjs` | yes |
| P2-M4 | 0.13.0 | Medium | `/download` matched as a prefix, so `/downloads` skipped the auth gate | 0.13.0 | `§155`, `unit-audit-findings.mjs` | yes |
| P2-M5 | 0.13.0 | Medium | Logo upload wrote the file before the Platform Admin check | 0.13.0 | `§155`, `e2e-security-audit.mjs` | yes |
| P2-L1 | 0.13.0 | Low | Launcher tokens stored in plaintext | 0.13.0 | `§155` | yes |
| P2-L2 | 0.13.0 | Low | A `DELETED` account could complete a sign-in | 0.13.0 | `§155` | yes |
| P2-L3 | 0.13.0 | Low | A tenant-less token kept its frozen claims | 0.13.0 | `§155` | yes |
| P2-L4 | 0.13.0 | Low | AES-GCM with a 16-byte nonce | 0.13.0 | `§155`, `unit-audit-findings.mjs` | yes |
| P2-L5 | 0.13.0 | Low | The Windows installer accepted a non-https script URL | 0.13.0 | `§155` | yes |
| P2-L6 | 0.13.0 | Low | Stale `next@14.2.18` in the dev store | 0.13.0 | `ci:audit` | yes |
| P3-C1 | 0.18.22 | Critical | A device-reported hostname injected commands into the Connect `.cmd` | 0.18.22 | `§3d`, `e2e-security-audit.mjs` | yes |
| P3-C2 | 0.18.22 | Critical | `sudo dpkg -i` on an API-writable path: root | 0.18.22 | `§4b` | yes |
| P3-C3 | 0.18.22 | Critical | `C:\ProgramData\Rem0te` pre-created by a standard user: SYSTEM | 0.18.22 | `§155`; on real Windows none: `sec.programdata-acl-windows` | yes |
| P3-H1 | 0.18.22 | High | A Business Owner could register another business's RustDesk ID | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-H2 | 0.18.22 | High | sudoers `*` let the fail2ban rules admit `actionban` | 0.18.22 | `§4`, `§4b` | yes |
| P3-H3 | 0.18.22 | High | The served Windows installer predated its own source's fix | 0.18.22 | `§7` | yes |
| P3-M1 | 0.18.22 | Medium | `returnTo` open redirect (`/%09/…`, `/..//…`) | 0.18.22, 0.164 | `§155`, `unit-audit-findings.mjs` | yes |
| P3-M2 | 0.18.22 | Medium | TOTP: per-IP limit only, and a code could be replayed | 0.18.22 | `§155`, `e2e-security-audit.mjs` | yes |
| P3-M3 | 0.18.22 | Medium | TOTP setup silently switched MFA off; self MFA reset without a code | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-M4 | 0.18.22 | Medium | `computers:edit` bypassed per-computer grants for credentials | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-M5 | 0.18.22 | Medium | Business detail listed computers to members with no capability | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-M6 | 0.18.22 | Medium | A note could be attached to another business's session | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-M7 | 0.18.22 | Medium | A computer could point at another business's site | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-M8 | 0.18.22 | Medium | Claim tokens reusable under a race; pool adoption without the secret | 0.18.22 | `§3c`, `e2e-security-audit.mjs` | yes |
| P3-M9 | 0.18.22 | Medium | An unbound node was bound by the first heartbeat | 0.18.22 | `§3b`, `e2e-security-audit.mjs` | yes |
| P3-L1 | 0.18.22 | Low | No session revocation | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-L2 | 0.18.22 | Low | Profile body unvalidated | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-L3 | 0.18.22 | Low | Email change without the current password | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-L4 | 0.18.22 | Low | API keys outlived their creator's role | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-L5 | 0.18.22 | Low | Launcher: `sessionId` scope, Quick Connect switches, `?token=` | 0.18.22 | `§5`, `e2e-security-audit.mjs` | yes |
| P3-L6 | 0.18.22 | Low | The heartbeat told an unauthenticated caller which record an ID was | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-L7 | 0.18.22 | Low | Public routes without a DTO | 0.18.22 | `§155` | yes |
| P3-L8 | 0.18.22 | Low | SVG uploads and name-derived extensions | 0.18.22 | `e2e-security-audit.mjs` | yes |
| P3-L9 | 0.18.22 | Low | No console CSP; `X-Powered-By` sent | 0.18.22 | `§55`, `e2e-security-audit.mjs` | yes |
| P3-L10 | 0.18.22 | Low | Next.js listening on `0.0.0.0` | 0.18.22 | `§155` | yes |
| P3-L11 | 0.18.22 | Low | Cleartext console on the server's LAN address | 0.18.22 | `§155` | yes |
| P3-L12 | 0.18.22 | Low | Host firewall off | 0.18.22 | `§155`, `§84` | yes |
| CR-1 | 0.30.1 | High | `GET /endpoints/:id/password` released the password without a durable record | 0.30.1 | `§19`, `e2e-credentials.mjs` | yes |
| CR-2 | 0.30.1 | High | The Connect script carried the password without a durable record | 0.30.1 | `§19`, `e2e-credentials.mjs` | yes |
| CR-3 | 0.30.1 | High | The launcher's grant redemption released the password without a durable record | 0.30.1 | `§19`, `e2e-credentials.mjs` | yes |
| CR-4 | 0.30.1 | High | `POST /endpoints/:id/connect` returned the password to the browser | 0.30.1 | `§19`, `e2e-credentials.mjs` | yes |
| CR-5 | 0.164 | Medium | Minting a launcher grant withholds it when its audit entry fails (code since 0.30.1, untested until 0.164) | 0.30.1 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-6 | 0.164 | Medium | A launcher token was handed out when its audit entry failed | 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-7 | 0.164 | Medium | An invitation token was handed out when its audit entry failed | 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-8 | 0.164 | Medium | Reset access handed out its invitation token when its audit entry failed | 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-9 | 0.164 | Medium | Recovery codes were handed out when their audit entry failed | 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-10 | 0.164 | Medium | An enrolment token was handed out when its audit entry failed | 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-11 | 0.164 | Medium | A deployment key was handed out when its audit entry failed | 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-12 | 0.164 | Medium | An API key was handed out when its audit entry failed (`apikeys.service.ts`) | 0.176 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-13 | 0.164 | Medium | Managed Secure Access test-session and Connect passwords under audit failure | 0.73 (code), 0.162 (tests) | `§153`, `e2e-msa-managed.mjs`, `e2e-msa-sessions.mjs` | yes |
| CR-14 | 0.164 | Low | A one-time recovery-code mistype locked the recovery path for 15 minutes (the lockout counted from the first failure) | 0.164 | `§155`, `e2e-credential-release.mjs` | yes |
| CR-15 | 0.164 | Low | The API's `safeReturnTo` (SSO) admitted a tab and `/..//`, which the console's own check refuses | 0.164 | `§155`, `unit-audit-findings.mjs` | yes |
| R183-C1 | 0.183 | Critical | A Business Owner could attach an existing account (a technician, a Platform Admin) to their customer, or act on a member holding authority elsewhere, then reset its password, two-factor, access or email and sign in as it | 0.183 | `§173`, `e2e-security-audit-0183.mjs`, `unit-security-audit-0183.mjs` | yes |
| R183-M1 | 0.183 | Medium | Offboarding reached a technician through a revoked, pending or group assignment, and suspended an account that held work elsewhere | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-M2 | 0.183 | Medium | `GET /businesses/:id` listed every computer of the customer, with every column | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-M3 | 0.183 | Medium | Notes by customer or session ignored the reader's computers, and MSP-internal notes were shown to the customer's people | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-M4 | 0.183 | Medium | Session history showed colleagues' sessions on any computer to a holder of history from any grant | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-M5 | 0.183 | Medium | Automation schedules were readable without View devices, and a run's results named every computer | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-L1 | 0.183 | Low | Diagnostics, AI alert explanations, a note's write and PSA subject links checked a capability held anywhere, not through the grant on the device | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-L2 | 0.183 | Low | A maintenance exception could name any device id | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-L3 | 0.183 | Low | `GET /sites/:id` listed every computer of the site | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-L4 | 0.183 | Low | The support-request queue ignored a technician's grants | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-L5 | 0.183 | Low | The authenticator and recovery-code lockouts were kept in memory, so a restart reset them | 0.183 | `§173`, `e2e-security-audit-0183.mjs` | yes |
| R183-I1 | 0.183 | Info | The session strategy accepted a token carrying `type` or `purpose` (a launcher token, an enrolment ticket) signed with the session secret | 0.183 | `§173`, `unit-security-audit-0183.mjs` | yes |
| R183-I2 | 0.183 | Info | `LAUNCHER_TOKEN_SECRET` could equal `JWT_SECRET` | 0.183 | `§173`, `unit-security-audit-0183.mjs` | yes |
| R183-O1 | 0.183 | Low | Monitoring and security alert webhooks were a plain fetch after a syntax check, not resolved and judged on each send | 0.183 | `§173`, `unit-security-audit-0183.mjs` | yes |
| R183-O2 | 0.183 | Low | The address judge treated 6to4, Teredo, site-local, discard-only, SIIT and the 6to4 relay range as public | 0.183 | `§173`, `unit-security-audit-0183.mjs` | yes |
| R183-O3 | 0.183 | Low | The JWKS read and the public-address check read the whole response before checking its size | 0.183 | `§173`, `unit-security-audit-0183.mjs` | yes |
| W-H1 | 0.184 | High | The agent kept a standard user as owner of a pre-created `C:\ProgramData\Rem0te`, and trusted a local TUF `root.json` without verifying it from the embedded root | 0.184 | `§174` | yes |
| W-H2 | 0.184 | High | A file upload's temporary file and final move went by path, so a user who could rename the folder could redirect SYSTEM's write | 0.184 | `§174` | yes |
| W-M2 | 0.184 | Medium | A software install ran `winget install --id`, which could install bytes other than the ones the agent hashed | 0.184 | `§174`, `e2e-software-deploy.mjs` | yes |
| W-L2 | 0.184 | Low | Program removal ran an uninstaller a standard user could replace, as SYSTEM | 0.184 | `§174` | yes |
| A189-1 | 0.189 | Medium | The Connect script copied the RustDesk password to the clipboard | 0.189 | `§179`, `unit-security-audit-0189.mjs`, `e2e-security-audit-0189.mjs` | yes |
| A189-2 | 0.189 | Medium | Technician Connect and setup scripts ran (and elevated) a RustDesk download or cache with no checksum or signature check | 0.189 | `§179`, `unit-security-audit-0189.mjs`, `e2e-security-audit-0189.mjs` | yes |
| A189-3 | 0.189 | Low | The served Windows client was cached without checking GitHub's published digest | 0.189 | `§179`, `unit-security-audit-0189.mjs` | yes |
| A189-4 | 0.189 | Low | A launcher token could name a RustDesk ID that `rustdesk.exe` reads as an option | 0.189 | `§179`, `unit-security-audit-0189.mjs`, `e2e-security-audit-0189.mjs` | yes |
| A189-5 | 0.189 | Medium | Linux and macOS installers downloaded as root to a fixed `/tmp` name and installed with no checksum | 0.189 | `§179`, `unit-security-audit-0189.mjs`, `e2e-security-audit-0189.mjs` | yes |
| A189-6 | 0.189 | Low | The reverse proxy access log kept one-time credentials from URLs | 0.189 | `§179`, `unit-security-audit-0189.mjs` | yes |
| A189-7 | 0.189 | Low | The signed agent could restore a saved RustDesk option value starting with `-` | 0.189 (needs `rem0te-signed-publish`) | `§179` | yes |
| A189-8 | 0.189 | Medium | A peer advertising a proposed ClientSt0r feature switched Rem0te's sending on with no decision on Rem0te's side | 0.189 | `§179`, `unit-security-audit-0189.mjs`, `e2e-security-audit-0189.mjs` | yes |
| A189-L1 | 0.189 | Low | The Legacy Connect script passes the permanent password in `rustdesk.exe`'s URI argument (RustDesk limitation) | open | none: `sec.rustdesk-password-argv` | no |
| A189-L2 | 0.189 | Low | An agent's device secret is never rotated; `heartbeat.dat` holds the RustDesk password in clear under a SYSTEM/Administrators ACL | open | none: `sec.agent-device-secret-rotation` | no |
| A189-L3 | 0.189 | Medium | Linux and macOS installs run `curl … \| sudo bash`, trusting the portal's TLS alone | open | none: `sec.posix-install-trust` | no |
| A189-L4 | 0.189 | High | The standard (legacy) Windows agent runs whatever heartbeat script the portal serves, so a compromised portal is SYSTEM on every standard agent | open | none: `sec.standard-agent-portal-trust` | no |
| A193-1 | 0.193 | High | With signed releases configured, the update-trust setting still defaulted to *Legacy allowed*, so legacy agents kept running portal-served PowerShell until someone switched it off | 0.193 | `§181`, `unit-update-trust-default.mjs`, `e2e-signed-updates.mjs` | yes |
| A193-2 | 0.193 | High | A committed, unsigned Windows bootstrap stub built with go1.26.10 (GO-2026-6859) was served as the `.exe` whenever no signed agent was published | 0.193 | `§181`, `e2e-signed-updates.mjs` | yes |
| A194-1 | 0.194 | Medium | A Legacy computer's permanent RustDesk password, once handed out, was never rotated unless someone did it by hand, so it kept working in RustDesk indefinitely | 0.194 | `§181`, `unit-rotate-after-use.mjs`, `e2e-rotate-after-use.mjs` | yes |

Counts (§155 recomputes them): 107 rows. 102 name automated evidence that CI
runs; one of them (P3-C3) also needs a real Windows machine. 1 is not a
security finding (P1-H5). 4 have none: the four residual risks 0.189
recorded (A189-L1 to A189-L4). P1-L1 (open since the first pass) and CR-12
were closed in 0.176, and CR-13's tests, which 0.162 added
(`e2e-msa-managed.mjs`, `e2e-msa-sessions.mjs`), are named here from 0.176.

CR-14 and CR-15 were found while writing this table. Both are fixed in 0.164.
Neither was exploitable: CR-14 made the lockout stricter than designed, and
CR-15's redirect is always prefixed with the console's own origin.

## 2026-12-12 — 0.193: legacy agent script trust and the Windows stub

Items 1 and 3 of the daily audit of 2026-12-12. The question for item 1 was:
what does the standard (legacy) Windows agent run because the portal told it
to? It cannot verify a signature, so every such path is portal code running
as SYSTEM, trusted on TLS alone. Rem0te does not get a second signing scheme
for it. The signed agent is the trust model:
- TUF metadata with root rotation;
- plans approved on the approval signer, bound to their business and
  computers, with a window, a replay journal and revocation statements.

0.193 makes the legacy path something a person chooses, and never the
default once signing is configured.

| Path on a standard agent | What it runs | Before 0.193 | From 0.193 |
|---|---|---|---|
| First install (`irm …/windows.ps1 \| iex`) | The portal's legacy installer | Served while *Legacy allowed*, which was the default even with signing configured | Served only while *Legacy allowed* is chosen, or while no signed repository exists. In *Signed only* (the default once one exists) it is a refusal that runs nothing. New devices install the signed agent. |
| First install (`windows.exe`) | The committed go1.26.10 stub, which only ran `irm \| iex` of the same script | Served whenever no signed agent was published | Gone. The `.exe` is the signed agent, or a 503 (`WINDOWS_EXE_NEEDS_SIGNED_AGENT`). |
| Heartbeat `reinstallAgent` / `updateRustdesk` (the `updateHook`, `irm \| iex`) | The portal's legacy installer, again | Handed out while *Legacy allowed* (the default) | Handed out only while *Legacy allowed* is chosen. *Signed only* withholds it. |
| Portal migration (a nonce-bound script) | Downloads the signed agent, checks it against the digest pinned in the signed targets, runs `migrate` | Only when someone allowed portal migration (reviewed) | Unchanged |
| `commands` (inventory refresh, update scan, event-log query) | Fixed code already in `heartbeat.ps1`, chosen by a closed key | Safe | Unchanged |
| `diagnostics`, `monitor` | Fixed code chosen by catalog keys; names checked against fixed rules | Safe | Unchanged |
| `rotate` | Data: a password passed to `rustdesk.exe --password` after a SHA-256 check | Safe | Unchanged |
| `chat`, `trayHook` | A signal file for the tray; nothing downloaded | Safe | Unchanged |
| `retireStandard` | The installed **signed** agent's own `update` | Safe | Unchanged |

The setting is a choice now (A193-1). Nobody choosing reads as:
- *Signed only* once a signed repository is configured, recorded once by a
  conditional write from NULL and audited as `PLATFORM_SETTINGS_UPDATED`
  with reason `signing_configured_default`;
- *Legacy allowed*, shown as *Unsigned: no signing configured*, while no
  repository exists.

Choosing *Legacy allowed* afterwards is the same reviewed, freshly confirmed
widening as before, and the console labels it. Migration 0164 keeps a
*Legacy allowed* that the audit log shows someone chose, and clears the rest.

**Residual risk (A189-L4 stays open).** While *Legacy allowed* is chosen, or
on a server with no signing, a compromised portal still runs code on every
standard agent. The way out is the staged migration in
[update-signing.md](update-signing.md) ("The default is signed only once
signing is configured"). Production has been in *Signed only* since
2026-12-11, with every computer on the signed agent. No real Windows machine
ran these changes.

**0.202 (§194).** *Legacy allowed* is retired: it can no longer be chosen,
and a stored one is moved to *Signed only* at start-up, audited once. An
honest portal now hands a standard agent nothing that runs code or changes
the computer (no installer re-run, RustDesk update or password rotation) in
any mode, with or without signing; it reports until it is migrated. A
*compromised* portal can still answer a standard agent's heartbeat with a
reinstall flag and serve its own script, so A189-L4 stays open until no
standard agent is left.

**The stub (A193-2).** `dist/windows-installer.exe` was a go1.26.10 build of
the installer with no trust root. It carries GO-2026-6859, the net/http
MaxBytesReader header race. It was never rebuilt from source in CI, and
`install.sh` copied it to every server. Rebuilding it would have kept an
unsigned binary that only pipes portal PowerShell into `iex`, which the
PowerShell command already does in the open. It was removed instead.
`install.sh` deletes an earlier copy. CI now builds the Windows agent as
`rem0te-signed-publish` does, checks its embedded Go version against the
go.mod toolchain, and runs govulncheck over the binary.

## 2026-12-12 — 0.194: Legacy credentials and session termination

Item 2 of the owner's daily audit of 2026-12-12: short-lived, per-session
credentials; automatic expiry and invalidation; verified termination; no
reusable credential shown or logged; and, where the integration cannot
guarantee termination or revocation, the limit stated and no false success
in the console. Invariant §182; unit `unit-rotate-after-use.mjs` (CI); e2e
`e2e-rotate-after-use.mjs` (`run-e2e.sh`). **Nothing here has run against a
real Windows computer or RustDesk client.**

What was found, re-read in the code at 0.192.1:

- **A194-1 (Medium): no automatic invalidation.** The permanent password is
  handed out by three paths, each audited (`ENDPOINT_PASSWORD_REVEALED` with
  `logOrFail`) and each recording the release (`recordDisclosure`): the
  reveal (`GET /endpoints/:id/password`), the Connect script, and a launcher
  grant's redemption. Nothing then changed the password unless a person did,
  one device at a time or through Offboarding. **Fixed:** rotate after use, a
  remote access policy setting (site > customer > server; off or 1–72 hours;
  24 with no policy). Some hours after the last release, the sweep stages a
  rotation through the same staging as *Rotate credential*, by one
  conditional write, audited (`ENDPOINT_CREDENTIAL_ROTATION_STAGED`, source
  `after_use`) without the password. The upgrade sets every existing policy
  to off, so the owner turns it on (`docs/connecting.md`, "Rotate after use").
- **The session table understated Legacy.** It said Legacy ends no session.
  From 0.192, *Unlock remote desktop* (an approved action) restarts RustDesk
  and ends every session on the device once the agent runs it. The table now
  says so, as `partial`, with what it cannot do: end one session, or anything
  while the device is offline. Both copies are byte-identical (§153).
- **False success in the console (Low).** Marking a Legacy session cancelled
  or completed said *Session canceled* / *Session completed*, and Quick
  Connect's *Mark finished* said *Session closed*, though none of them ends
  the RustDesk connection. Revoking a technician assignment said only that new
  connections are refused. Each now says that the session on the device is
  not ended (and, for the assignment, that a password they had keeps working
  until a rotation is acknowledged).

What it still cannot do, stated in the console and the docs:

- A Legacy credential is not per session: it is the device's permanent
  password, and a rotation takes effect only when the device acknowledges
  it. An offline device keeps the old one.
- Rem0te cannot end one Legacy session, or any while the device is offline.
- Per-session credentials, enforced consent and view-only, and a session
  ended by a signed revocation exist only under Managed Secure Access, which
  is off in production (`MSA_GRANTS`) until the owner switches it on.

The migration path is Legacy → Legacy with rotate after use on → Managed
Secure Access (`docs/connecting.md`, `docs/managed-secure-access.md` §3.13).

## 2026-12-10 — 0.189: RustDesk, remote access and the agents

R06 of the 2026-12-10 review (RustDesk and remote access), the parts of the
agent review that 0.184 did not cover, and the ClientSt0r capability section.
Every item was re-read in the code at 0.175.0 before it was fixed or
recorded. Invariant §179; unit `unit-security-audit-0189.mjs` (CI); e2e
`e2e-security-audit-0189.mjs` (`run-e2e.sh`); the page for operators is
`docs/rustdesk-security.md`. **Nothing here has run on real Windows, a real
Mac, a real Linux host, a real RustDesk session or a real ClientSt0r**
(`sec.rustdesk-real-proof`).

| ID | Severity | Confidence | Files | Root cause | Fix | Test |
|---|---|---|---|---|---|---|
| A189-1 | Medium | High (read in the generated script) | `common/rustdesk.service.ts` `buildConnectCmd` | `Set-Clipboard -Value $pw` as a fallback for a client that ignored the URI password | Removed; no generated script names `Set-Clipboard` or `clip.exe` | unit (generated script), e2e (served setup script), §179 |
| A189-2 | Medium | High | `common/rustdesk.service.ts` `findOrFetchRustdesk`, `elevatedRepairScript`; the three callers | A RustDesk downloaded or cached in the technician's own writable folder was run, and the elevated repair ran it as administrator, unchecked | `$rdVerify`: GitHub's SHA-256 (`windowsClientSha256`) or a valid Authenticode signature; a failed cache is refetched and a failed download deleted; the elevated step checks and runs a copy in its own `%SystemRoot%\Temp` folder | unit (script text, a malformed digest never interpolated), e2e, §179 |
| A189-3 | Low | High | `common/rustdesk.service.ts` `cachedWindowsClient` | The GitHub download behind Quick Connect and the client downloads was cached as received | Checked against GitHub's digest; a mismatch is refused and not cached; no digest is logged and the scripts check the signature | §179 (source), unit |
| A189-4 | Low | Medium (needs a hostile ID to reach a token; RustDesk's own argument parsing was not tested) | `launcher/launcher.service.ts`, `launcher/dto` | `adHocRustdeskId` was any string; the stored target went to `rustdesk --connect <id>` unchecked | `LAUNCH_PEER_ID_RE` (a letter or digit first) at issue, for ad-hoc and a computer's ID, and at redemption before `recheckAuthorization` | unit, e2e (400 at issue, 401 at redemption, token unused), §179 |
| A189-5 | Medium (High with other local accounts) | High | `public/public.controller.ts`, `public/posix-download.ts` | Root downloaded to `/tmp/rustdesk-install.deb` / `/tmp/rustdesk.dmg`, which another account could own or swap, and installed with no checksum | A private `mktemp -d` folder (root always under sticky `/tmp`), GitHub's per-architecture SHA-256 checked before `dpkg -i` / `hdiutil attach`, stop when there is none | unit (the prelude run under bash: match, changed, unpinned; 0700 folder), e2e (served scripts), §179 |
| A189-6 | Low | High (reproduced against a scratch Caddy) | `deploy/caddy/Caddyfile`, `deploy/scripts/install.sh` | `format json` logged full URIs, including enrolment tokens, update nonces, the assist code, support status tokens and Apple enrolment links | A `multi_regexp` filter redacting them in query and path; run once against Caddy 2.11.9 on loopback, every credential read back `REDACTED`, the fail2ban login pattern unchanged | unit (configuration), §179 |
| A189-7 | Low | Medium (needs write access to the SYSTEM-only saved settings) | `tools/windows-installer/internal/msa/enforce/args.go` | `restoreRE` allowed a leading `-` | Refused; a signed agent release (`rem0te-signed-publish`) | Go `restore0189_test.go` (CI `go test ./...`), §179 |
| A189-8 | Medium | High | `integration/proposed-features.ts` and the five gates and three senders | A proposed feature was active as soon as a peer's signed capabilities listed it | Also needs `CLIENTST0R_PROPOSED_FEATURES` to name it; checked before the peer is asked; senders refuse while off; proposal P19 | unit (no capabilities fetch with the switch off), e2e (a reference peer advertising every proposal and an unknown feature), §179 |

### Re-verified and found sound

- **Legacy reveal and rotation**: `assertPasswordAccess`, `getPassword`
  (`logOrFail`, then `recordDisclosure`), the 20-character rotation through
  `pendingPassword`, heartbeat delivery and the conditional, digest-checked
  `confirmRotation`. A failed rotation keeps the old password and the pending
  one, and the old one is never reused once confirmed. Offboarding rotates
  disclosed passwords (0.183).
- **`authorizeConnect`'s order** (scope, capability, pool, customer state,
  `remote` pause, access policy, credential mode), view-only and consent
  enforceable only under Managed Secure Access, connection grants (90 s,
  hashed, conditional claim, re-authorized, `logOrFail`).
- **Launcher tokens**: 120 s, stored as SHA-256, single use by a conditional
  update, re-authorized at redemption, header only; the launcher uses its
  built-in API address (invariant 0.13) and an argument array; redemption
  returns no password.
- **Audit metadata and the browser**: no audit row or log line carries a
  password; the console never calls the reveal route, so nothing is kept in
  browser storage.
- **Managed Secure Access** (behind `MSA_GRANTS`, off): grants bound to the
  computer and the technician, the ceiling compiled into the agent, signed
  revocation (§81–§83).
- **The tray pipes** (§55) and the signed agent's update chain (TUF from a
  pinned root, no downgrade) and signed plans (§14).

### Residual risks and limitations

- **A189-L1**, the URI password: visible to the same user's processes while
  RustDesk starts (`sec.rustdesk-password-argv`, future).
- **A189-L2**, the device secret: never rotated; `heartbeat.dat` holds it and
  the RustDesk password in clear under a SYSTEM/Administrators ACL
  (`sec.agent-device-secret-rotation`).
- **A189-L3**, `curl … | sudo bash`: the script is trusted on the portal's TLS;
  only the package it installs is verified (`sec.posix-install-trust`).
- **A189-L4**, the standard agent: a compromised portal runs arbitrary code as
  SYSTEM on every computer still on the standard agent. Signed agents verify
  TUF and signed plans (`sec.standard-agent-portal-trust`).
- **RustDesk itself**: the permanent password works without Rem0te until
  rotated; Rem0te cannot end a Legacy session; `maxSessionMinutes` is
  advisory on Legacy; the accept window can widen permissions; the remote
  user sees nothing of Rem0te's policy; privacy mode needs 1.4.7; hbbs has no
  per-peer authentication, so the server key is the only thing between a
  client and an impostor, and a stolen `id_ed25519` lets its holder
  impersonate the rendezvous server.
- **Not changed here**: the Tauri launcher (no Rust toolchain on this host),
  an existing install's Caddyfile (operators copy the block), and the
  standard agent's heartbeat script.

## R05: signed approvals (0.188)

The owner's directive of 2026-12-10, R05, asked for a secure default expiry on
signed policies and for the rest of the signed-approval model to be verified.
The expiry is the owner's decision of the same day (0.188, §178): 90 days by
default, *never expires* only as an audited, step-up exception reviewed every
90 days, existing never-expiring policies kept and flagged. The rest was
verified against the tests below; nothing in the signer or the agent had to
change. A *gap* names the roadmap item that holds it.

| R05 point | Evidence | Gap |
|---|---|---|
| Secure default expiry; never only as an explicit, audited exception | `§178`, `§76`, `unit-policy-expiry.mjs`, `e2e-policy-expiry.mjs` (90-day default; exception refused without a fresh sign-in, nothing written; `POLICY_NEVER_EXPIRE_GRANTED` before the policy row; review; reminders; 0160 on one row), `unit-patch-policy.mjs`, `unit-automation-schedule.mjs` (a date and "never" signed, unknown and conflicting values refused) | none |
| Approval binds the exact action, params, script hash, targets, customer, window and policy revision | `§14`, `§25`, `§110`; `unit-approval-signer.mjs` (admission refusals for action, params, targets, business, window; script hash; a retry bound to its original); Go `internal/action` `TestRefusals`, `TestScriptRefusals`; `e2e-approved-action.mjs` (`wrong_target`) | one plan naming two customers' computers: `sec.r05-cross-business-plan` |
| No change after approval (digests) | `unit-patch-policy.mjs`, `unit-automation-schedule.mjs` (`policy_digest_mismatch` on a forged field), `e2e-patch-policies.mjs`, Go `TestDirectCannotBeAddedAfterSigning` | none |
| No replay, duplicate execution or approval reuse | Go `TestReplayNeverRunsTwice`, `TestCrashMidActionIsUncertainNotRerun`, `TestRedeliveryWhileRunningIsInProgress`; `unit-approval-signer.mjs` (`job_id_reused`, `challenge_used`); `e2e-approved-action.mjs`; `e2e-patch-policies.mjs` (`ring_already_signed`); `e2e-policy-expiry.mjs` (one prompt posted twice at once counts once; two heartbeats hand out one envelope and the journal answers the second run without running it) | none |
| Challenges single-use and time-limited | Single-use: `unit-approval-signer.mjs`, `e2e-policy-expiry.mjs` (concurrent). Bound to the signer's origin: `unit-approval-signer.mjs` | the five-minute expiry is untested: `sec.r05-challenge-expiry` |
| Quorum and separation of duties | `unit-approval-signer.mjs` (requester, author, contributor and the same approver twice refused; roster per business); Go `TestRefusals`; `e2e-approved-action.mjs`; `e2e-policy-expiry.mjs` (one approver deciding twice at once adds nothing) | none |
| Revocation re-checked before dispatch and on the agent | `§52`, `e2e-revocation.mjs`, `e2e-approved-action.mjs`, `unit-approval-signer.mjs`, Go `internal/action` revocation tests | none |
| Direct mode only by explicit policy; integrations never direct | `§58`, `unit-approval-signer.mjs` (direct section), Go `direct_test.go`, `e2e-approved-action.mjs` (`DIRECT_MODE_PORTAL_ONLY`) | none |
| Race: approve against revoke or cancel | `e2e-policy-expiry.mjs` (approve and the portal's cancel at once: a canceled plan is never handed out). The run recorded the signer signing the plan in the same moment the portal canceled it (both 200); the portal's canceled target is what keeps it from the device, and the signed envelope is never handed out | none |
| Race: two dispatchers at once | `e2e-policy-expiry.mjs` (two heartbeats: the same signed bytes; the agent's journal) | none |
| Race: containment against dispatch | `e2e-policy-expiry.mjs` (an `actions` pause set while a heartbeat dispatches; once in, nothing is handed out; lifted, it is) | none |
| Race: retry against revoke; policy revoked while its sweep dispatches | `e2e-r05-races.mjs` (0.192.2, 2026-12-12): the retry sweep against `roster disable` of an approver, and a portal revoke against the patch policy sweep, each ten times. Software and script plans, the only ones the signed revocation statement covers, never carry retries. Before 0.192.1 these ran only one after the other (`e2e-action-retry.mjs`, `e2e-revocation.mjs`, `e2e-patch-policies.mjs`). The revoke race found a ring plan signed after revoke had cancelled what it could see, and that plan was then handed out; fixed in 0.192.2 (`dispatchBlock` refuses a plan whose policy is not in force) | none |

None of this has run on a real fleet; the agent side is `rem0te-action-sim`,
the agent's own verifier and executor against a simulated Windows.

## Windows agent review — 2026-12-10 (v0.184.0)

Four findings in the Windows agent (Go), fixed in 0.184 (*Barbican*, §174).
The portal is unchanged. **None of the fixes has run on real Windows**: the
evidence is Go tests in CI (simulations where Windows is needed), `go vet`
for `GOOS=windows`, and lab tests written for `lab-windows.yml` with no
recorded run (`agent.windows-fixes-lab`). The agent must be published
(`sudo rem0te-signed-publish`) before any computer has them.

- **W-H1 (High): state directory ownership and the local TUF root.**
  `SecureDir` replaced the DACL of `C:\ProgramData\Rem0te` but kept its
  owner. A standard user who created the folder before the first install
  stayed its owner, and an owner may always rewrite the DACL, so they could
  later replace what SYSTEM reads or runs from it: the staged agent exe,
  `agent-pin.json`, `heartbeat.dat`, the action journal and
  `patch\run\wua-*.ps1`. Separately, `chooseRoot` used
  `tuf\metadata\root.json` whenever its version was at least the embedded
  root's; go-tuf checks a starting root only against its own keys, so a
  planted self-signed root became the trust anchor for agent updates.
  *Fix:* `SecureDir` now leaves an already-locked directory alone and
  otherwise takes it back (owner Administrators, SYSTEM + Administrators
  only, set by handle on every entry opened as itself, never through a
  junction), removing anything a non-administrator owned — everything, when
  the directory was theirs. The local root is trusted only when it verifies
  forward from the embedded root by go-tuf's root-update rule. *Cost:* a
  computer whose state directory a non-administrator owned enrols again.
  *Tests:* `internal/fsguard/fsguard_test.go`, `internal/trust/chain_test.go`
  (both new root tests fail against the 0.183 client); lab `TestLabSecureDir`.
- **W-H2 (High): file upload placement.** The temporary file was created by
  path, inheriting the folder's permissions and shareable, and moved with
  `MoveFileEx` by path, as SYSTEM, up to an hour later. A user who could
  rename the folder could swap it for a mount point to `\RPC Control` with
  object-manager links and have SYSTEM put the bytes anywhere, or rewrite
  the file after it was hashed. *Fix:* the folder is held by handle without
  `FILE_SHARE_DELETE`; the temporary file is `NtCreateFile` relative to it,
  `FILE_CREATE`, share mode 0, SYSTEM + Administrators only; the deciding
  SHA-256 is read back through its handle; it is renamed by handle into the
  held folder, replacing only on overwrite. *Tests:*
  `internal/remote/files_held_test.go` (an `os.Root` simulation); lab
  `TestLabFilesHeldFolder`.
- **W-M2 (Medium): software installs.** The agent downloaded and hashed the
  installer, then ran `winget install --id`, which looked the package up
  again. winget-pkgs edits a version's manifest in place, so a manifest
  changed between the two steps installed bytes nobody approved. *Fix:*
  `winget install --manifest` of the manifest the agent verified (hashed again
  just before), so winget refuses any installer that is not the pinned hash.
  The agent turns `LocalManifestFiles` on for the install only when it was
  off, and back off afterwards; it never falls back to `--id`. *Tests:*
  `internal/action/software_test.go`, `e2e-software-deploy.mjs` (an installer
  swapped upstream is refused).
- **W-L2 (Low): uninstallers.** Removal ran a registered uninstaller as SYSTEM
  wherever it was, including a folder every user may write to. *Fix:* any
  uninstaller other than msiexec whose file or folder up to the drive root
  is owned by, or writable by, anyone but SYSTEM, Administrators or
  TrustedInstaller is refused `uninstaller_not_protected`, in the precheck
  and again just before it runs. *Tests:* `internal/action/remove_test.go`;
  lab `TestLabUninstallerGuard`.

## Fourth review — 2026-12-10 (v0.183.0)

An internal review of authorization across accounts, customers and
technician grants, and of outbound requests. Sixteen findings (rows
`R183-*` above), all fixed in 0.183 and held by invariant §173.

**C1 (Critical), account takeover.** A Business Owner could add any email
to their customer. If the email already had an account, `createMember`
attached it, and the owner could then reset its password, two-factor or
access, or change its email, and sign in as it. A technician's account
carries its assignments at other customers, its technician groups and any
platform permissions, so the owner inherited all of them; a member who
already held such authority was exposed the same way. Fix: only a Platform
Admin attaches an existing account (`409 ACCOUNT_EXISTS`), and
`assertMayManage` refuses every change to an account holding authority
outside the caller's customer unless a Platform Admin asks (`403
PERSON_HAS_OUTSIDE_AUTHORITY`); credential resets and email changes of
another person also ask `permissions.change`. No database trigger was added:
whether an attach is allowed depends on who asks, which the database cannot
see. Test: `e2e-security-audit-0183.mjs` (the attach refused and a Platform
Admin's allowed; eight routes refused on three kinds of account; the
password unchanged; a plain member reset after a confirmation).

**M1–M5, L1–L4, authorization.** Offboarding, the customer and site pages,
notes, session history, automation schedules, the support-request queue,
maintenance exceptions, diagnostics, AI alert explanations and PSA subject
links each checked a capability held anywhere, or read the whole customer.
Each now reads through the reader's visibility or asks the capability
through the grant on the device. Test: `e2e-security-audit-0183.mjs`, one
section per finding (AI explanations and PSA subject links: §173's static
check only).

**L5, lockouts.** Moved to the database (`MfaLockout`, migration 0156). Test:
the suite locks an account, restarts its API and is still refused.

**I1–I2, tokens; O1–O3, outbound.** Tokens with `type` or `purpose` are never
sessions and the two secrets must differ; alert webhooks go through
`safePost`; the address judge refuses tunnel and translated forms; two reads
are byte-capped. Test: `unit-security-audit-0183.mjs`.

None of it has been used on a real fleet.

## Credential release under audit failure

Every Legacy path that hands a person a credential writes its audit entry
first, with `AuditService.logOrFail`, and is refused with
`503 AUDIT_UNAVAILABLE` when that write fails. A release nobody can see
afterwards is the one outcome worse than a refused one (0.30.1).

| Credential | Route | Audit action | Proof |
|---|---|---|---|
| RustDesk password | `GET /endpoints/:id/password` | `ENDPOINT_PASSWORD_REVEALED` | `e2e-credentials.mjs` |
| RustDesk password | `GET /endpoints/:id/connect.cmd` | `ENDPOINT_PASSWORD_REVEALED` | `e2e-credentials.mjs` |
| RustDesk password | `POST /endpoints/grants/redeem` (launcher) | `CONNECTION_GRANT_REDEEMED`, `ENDPOINT_PASSWORD_REVEALED` | `e2e-credentials.mjs` |
| Launcher grant | `POST /endpoints/:id/connect` | `CONNECTION_GRANT_CREATED` | `e2e-credential-release.mjs` |
| Launcher token | `POST /launcher/token` | `LAUNCHER_TOKEN_ISSUED` (0.164) | `e2e-credential-release.mjs` |
| Invitation token | `POST /businesses/:id/users`, `POST /pub/v1/users/invite` | `USER_INVITED` (0.164) | `e2e-credential-release.mjs` |
| Invitation token | `POST /businesses/:id/users/:userId/reset-access` | `MFA_RESET` (0.164) | `e2e-credential-release.mjs` |
| Recovery codes | `POST /mfa/totp/confirm` | `MFA_ENROLLED` (0.164) | `e2e-credential-release.mjs` |
| Enrolment token | `POST /enrollment/tokens` | `CLAIM_TOKEN_CREATED` (0.164) | `e2e-credential-release.mjs` |
| Deployment key | `POST /adoption/deployment-keys` | `DEPLOYMENT_KEY_CREATED` (0.164) | `e2e-credential-release.mjs` |
| API key | `POST /apikeys` | `API_KEY_CREATED` (0.176) | `e2e-credential-release.mjs` |
| MSA one-time password | test session reveal, Connect release | `MSA_PASSWORD_REVEALED`, `MSA_PASSWORD_RELEASED` (`logOrFail` since 0.72–0.73) | `e2e-msa-managed.mjs`, `e2e-msa-sessions.mjs` (0.162) |

Until 0.164 the six marked (0.164) wrote their entry with `log`, which swallows
a failure, so the credential left whatever happened to the record, and the API
key did until 0.176. Now each
writes with `logOrFail`. A failure withholds the credential and removes what it
would have redeemed: the invitation, the token row or the key row. Two cases
differ:

- **Recovery codes.** The entry is written before the second factor is
  switched on. A failure leaves MFA off with no code made.
- **Reset access.** The reset itself has already happened, so the person stays
  signed out until it is repeated.

`e2e-credential-release.mjs` (port 4711, in `run-e2e.sh`) proves each one with
a scratch-only trigger that refuses that action's audit insert for the suite's
own people. Then, with the log writable again, it proves the same requests
succeed and are recorded. §155 checks statically that each of these functions
calls `logOrFail` before it returns the credential.

Credentials Rem0te's other modules hand out already wrote their entry with
`logOrFail`, each under its own invariant: MDM enrolment links (§93), Android
enrolment tokens (§94) and backup push tokens (§91). None of them has an
audit-failure test.

## Three verification cases

The owner's directive of 2026-12-09 asks for these to be kept apart, because
each needs different evidence and none follows from the others.

### 1. Actual endpoint consent

**Proven, and by what:**

- Under Managed Secure Access a Connect carries the access controls' consent
  mode (attended or unattended) in the signed grant. The signed agent applies
  RustDesk's approve-mode settings for it and reads them back.
  `e2e-msa-sessions.mjs` proves this against a fake agent, and
  `TestLabRustdeskEnforce` against real RustDesk on GitHub's Windows Server
  runner.
- A launch that requires consent on a computer that cannot enforce it is
  refused (`endpoint_cannot_enforce_consent`).

**Not proven:**

- That a person at the computer was actually asked and accepted. The agent
  cannot see RustDesk's accept window (`msa/access-facts.ts` says so in the
  console).
- **Legacy** computers cannot require consent at all: RustDesk's own setting
  applies.
- Business members and Platform Admins are never asked: the access policy
  applies consent to technician presets only.

**Still needed:** a disposable Windows 10 or 11 desktop with RustDesk and the
signed agent, a reachable hbbs/hbbr, and a second machine as the technician.
On these, record an attended Connect showing the prompt, its acceptance and a
refusal. This host cannot run virtual machines. Roadmap
`sec.verify-endpoint-consent`, not started.

### 2. Session termination

**Proven, and by what:**

- Under Managed Secure Access a revocation is signed (§83). The agent verifies
  it and ends the session: `e2e-msa-sessions.mjs` against a fake agent, and
  `TestLabRustdeskEnforce` on GitHub's Windows Server runner (revocation, then
  session end).
- A `remote` containment pause revokes every delivered or applied grant
  (§83). The background terminal and file transfers end on revocation, the
  pause and their time limits (§87, §88; `e2e-terminal.mjs` and `e2e-files.mjs`
  against the agent's own worker code).

**Not proven:**

- No run has ended a session with a real technician connected through RustDesk.
- **Legacy** computers have no way to end a session. Offboarding's password
  rotation only stops new sessions with the old password; a session already
  open continues until RustDesk ends it.
  *Note, 2026-12-12 (0.194):* since 0.192, *Unlock remote desktop* ends every
  session on a Legacy device at once, after approval, once the agent runs it.
  It cannot end one session and does nothing while the device is offline, and
  it has not been run against a real connected session.

**Still needed:** the same disposable desktop and technician machine. On
these, a connected session is revoked and the time to disconnect is recorded,
plus the agent offline at revocation and its time-limit end. Roadmap
`sec.verify-session-termination`, not started.

### 3. Previously disclosed credentials

**What was disclosed, before each fix:**

- **Before 0.13.0 (H3):** a computer's staged password rotation could be read
  in plaintext by anyone who knew its RustDesk ID.
- **Before 0.18.22 (H1):** a Business Owner could capture another business's
  computer password by registering its RustDesk ID first.
- **Before 0.30.1:** `POST /endpoints/:id/connect` returned the permanent
  password to the browser. It reached browser memory, extensions and anything
  logging responses, with no reveal recorded.
- **First pass:** computer responses carried the password ciphertext.
  Captures from that time are only as safe as `ENCRYPTION_KEY`.

**Proven:** every current release path withholds and records (the section
above). Nothing in the current code discloses a password the old ways.

**Not proven:** that the passwords disclosed then were changed. A fix stops new
disclosure and does nothing for a password already seen. The audit log covers
only what happened after each audit action existed, so it cannot list who saw
what before.

**Still needed, from the owner:**

1. Rotate the permanent RustDesk password of every Legacy computer enrolled
   before 0.30.1 (2026-11-10), or every computer, since the date of exposure is
   not recorded per computer. Release 0.162 adds a bulk rotate; until then it
   is one computer at a time from its page.
2. Keep the record that it was done: the `ENDPOINT_CREDENTIAL_ROTATED` entries
   and their count against the fleet.
3. Treat a computer that is offline during the rotation as still exposed
   until its agent confirms (offboarding's pending state shows it).

Roadmap `sec.verify-disclosed-credentials`, not started. It moves to done only
on the production record.

## Corrections to the history

The history below is kept as written. These statements in it are no longer
true. Each is also marked where it appears.

- **Ephemeral RustDesk connection grants "not implemented".** They were
  built as Managed Secure Access in 0.71–0.73 (§81–§83): signed one-time
  grants, enforcement, revocation and cutover. It ships behind `MSA_GRANTS`,
  which is off, and Legacy remains the default.
- **The password reveal "requires MFA-verified sessions … step-up".** Since
  0.64 the `credential.reveal` step-up defaults to **off** (§62). A Platform
  Admin can switch it on in *Settings → Confirm it is you*. The reveal asks
  for the authenticator only when the person has one enrolled. What has not
  changed: it is throttled, audited first with `logOrFail`, and refused when
  the record fails. The line reference `endpoints.service.ts:116` is stale;
  the helper is `stripSecrets()`.
- **"Every finding has a check" (0.18.22).** Until 0.164 about twenty findings
  had none; the evidence table above now gives each one.
- **The Verification block** at the end of the first pass is from August 2026
  and describes a build of that time (`security:regression`, "6/6 pass"). It
  is not current evidence. The suite now runs in CI as `secreg`.
- **"Full jest+supertest suite"** was overtaken by the end-to-end suites:
  127 of them, run by CI's `e2e` job against a scratch database since
  0.30.1.
- **"Signed release manifest / SBOM".** Signed releases exist since 0.37
  (§56). Signed release evidence and an SBOM report are release 0.163's work.
  Authenticode and Apple notarization still need certificates.
- **Nothing after 0.18.22 was mentioned.** The 0.30.1 credential-release
  hardening appeared only as an inline note. It now has rows CR-1 to CR-4, and
  the later reviews are indexed below.

## Deferred items, then and now

| Deferred in | Item | Now |
|---|---|---|
| First pass | `PermissionsGuard` implicit allow | Closed in 0.176: `PermissionsGuard` denies a route that declares no access (`ROUTE_ACCESS_UNDECLARED`), and the API refuses to start with one (§166). Roadmap `sec.permissions-guard-deny-default`. |
| First pass | GeoIP policy engine | Not enforced. Admin → Security reports it as such (§84). Roadmap `sec.geoip-policy`, future scope. |
| First pass | Ephemeral RustDesk grants | Built as Managed Secure Access (0.71–0.73), off by default (`ra.msa-sessions`). |
| First pass | Full test bootstrap | Superseded by the scripted suites in CI. |
| First pass | Signed releases, SBOM, Authenticode, notarization | Signed releases 0.37 (§56); release evidence and SBOM are 0.163's; certificates still needed. |
| 0.18.22 | `script-src 'unsafe-inline'` | Unchanged, for the reason given in the third pass. *2026-12-12 (0.192.1):* removed. The console sends a per-request nonce with `'strict-dynamic'` (`sec.csp-nonce`). |

## Later controls (0.26 onward)

From 0.26 each review is an invariant section and a `CLAUDE.md` paragraph,
written in the same commit as the feature. This is an index, not a
re-audit. The full statement of each is in `CLAUDE.md`, and the checks are in
`scripts/check-security-invariants.mjs`.

| Sections | Releases | Subject |
|---|---|---|
| §14–§16 | 0.26–0.28 | Approved actions and the approval signer, staged patching, containment and audit sealing |
| §17–§19 | 0.29–0.30.1 | Monitoring, capture-script refusals, credential release and the updater |
| §20–§32 | 0.31–0.33 | Diagnostics, client updates, reports, scripts, read-only Linux and macOS agents, visibility, enrolment step-up, search, bulk actions |
| §33–§45 | 0.34 | Retention, API keys, rule groups, hbbs snapshot, restarts, signed results, script runs, software, AI and PSA, email, agent upgrade, the browser suite, chat |
| §46–§55 | 0.35–0.36 | Group policies, reachability, snapshots, agent health, signed revocation, self-update, the tray |
| §56–§61 | 0.37–0.45 | Signed releases, signed-agent migration, direct mode, winget and removal, service and process control |
| §62–§77 | 0.49–0.65 | Confirm-it-is-you policy, company-wide patching, agent identity, schedules, restart windows, alerts and tickets, warranty, adoption, automation, SSO identity, staging, non-expiring policies |
| §78–§88 | 0.66–0.78 | Alert classification and quality, Managed Secure Access (readiness, grants, enforcement, sessions), host security, the Tools panel, the diagnostics palette, the terminal and file transfer |
| §89–§101 | 0.79–0.97 | Rollback data, MDM (read-only, setup, Apple, Android, lost-device), backups, navigation, guided UX, setup |
| §102–§108 | 0.102–0.111 | Standalone checks and integration fault isolation, guided UX, the script master catalog and who enables a script |
| §109–§132 | 0.113–0.140 | Integrations overview, bounded retry, blackouts, KB/CVE references, the Security & Compliance Center (findings, scores, roll-ups, exceptions, vulnerabilities, policies, authority, API, reports, webhooks, alerts, retention, certificates) |
| §133–§151 | 0.141–0.159 | Later Security Center, vulnerability, remediation, ClientSt0r revision 3 and screen-reader lab sections, each with its `CLAUDE.md` paragraph |
| §155 | 0.164 | This page: the evidence table, the historical findings' checks and credential release under audit failure |
| §174 | 0.184 | Windows agent: locked state directories, a verified local TUF root, uploads placed by handle, installs from the verified manifest, protected uninstallers |
| §175 | 0.185 | The 2026-12-10 portal and host-deployment review: the host helper and the API sandbox, per-user tray keys, the pool caps, intake matching, Quick Connect's platform list, the mTLS marker, the attested Apple identifier and input hardening (below) |

## Portal and host-deployment review — 2026-12-10 (0.185)

Found in the owner's review of 2026-12-10 and fixed in 0.185 (*Bulkhead*).
Each fix is checked by invariant §175 and by
`apps/api/scripts/unit-security-audit-0185.mjs` (CI) and
`apps/api/scripts/e2e-security-audit-0185.mjs` (`run-e2e.sh`). Severity and
confidence are the review's.

| ID | Severity | Confidence | Root cause | Fix | Evidence | Not shown here |
|---|---|---|---|---|---|---|
| M | Medium | High | The shipped API unit's sandbox (`NoNewPrivileges`, `ProtectSystem=strict`, no capabilities) makes `sudo` unable to gain root, so every host feature failed and this server's unit was edited with the sandbox off. | The API has no sudo. `deploy/sbin/rem0te-hostd`, a socket-activated root helper (`/run/rem0te-hostd.sock`, `root:reboot` 0660), runs eight closed operations, each the old sudoers line, arguments checked whole, every request journaled. `install.sh` installs it and deletes `/etc/sudoers.d/reboot-remote`. The posture's `host.api_sandbox` fails when the running unit differs from the shipped one. Files: `host-runner.ts`, `update.service.ts`, `security.service.ts`, `deploy/systemd/*`, `install.sh`. | unit-host-security, unit-security-audit-0185 (runner and helper over a real socket), e2e (posture on the fixture host) | Never installed on a real host; the production unit is still the edited one (`sec.host-helper-production-verify`). |
| M1 | Medium | High | A standard computer's tray key was one per computer, in `tray.json` readable by every local user, and the local account was whatever the caller said, so one user could take over another's support chat. | Per-account keys (`TrayUserKey`, migration 0163) paired by the SYSTEM heartbeat for each `explorer.exe` owner SID, written to `tray\users\<SID>.json` readable only by that account; the server takes the account from the key; the per-computer key opens no chat; a chat with no known account binds none. Files: `tray.service.ts`, `assist.service.ts`, `chat.service.ts`, `windows-script.ts`, the Go tray. | e2e (Bob refused Alice's chat, the body's account ignored), unit (ACLs, pwsh parse), Go `TestUserTrayFile` | Never run on Windows (`ra.tray-user-keys-windows`). |
| L1 | Low | High | The token-less pool took any unknown ID with a self-chosen secret, bounded only by the rate limit; its reply said whether hbbs knew the ID; every refusal was a sealed audit row. | At most 1,000 pending token-less arrivals, 50 per source address, under one advisory lock (`429 POOL_FULL`); no hbbs answer; refusals aggregated to one row a minute per computer and reason. Files: `enrollment.service.ts`, `common/pool-limits.ts`, `common/rejection-audit.ts`. | e2e, unit | — |
| L3 | Low | High | A public support request's typed ID was matched against every computer the technician could see. | Matched only within the request's business. File: `support-requests.service.ts`. | e2e, unit | — |
| L4 | Low | High | `os in enabled` read the prototype: `download/toString` served the Linux launcher. | A closed platform list compared by value (`quick-connect/platform.ts`). | e2e, unit | — |
| L5 | Low | Medium | Caddy forwards request headers, so on the ordinary site a peer could send the pinned client-certificate fingerprint itself. | The fingerprint counts only from loopback with the mTLS site's marker (`INTEGRATION_MTLS_MARKER`, at least 32 characters, constant-time); the shipped Caddyfile strips both headers. Files: `integration/client-cert.ts`, the guard, `Caddyfile`. | unit | No real mTLS site or peer (`in.mtls-site-marker-real`). |
| L6 | Low | Medium | Apple `Authenticate` trusted the body's UDID, superseded its live enrollment in any business, and returned inside its transaction, so a refusal committed and spent the link. | When the signer certificate carries a PermanentIdentifier, the UDID or serial must match; another business's live enrollment refuses; supersede is limited to the link's business; refusals throw so the transaction rolls back. Files: `mdm/apple/attested-id.ts`, `apple-mdm.service.ts`. | unit (the DER reader and the transaction's shape) | `e2e-mdm-apple.mjs` was not run for this release; no real device (`dm.apple-attested-identity-real`). |
| Info | Info | High | The installer base was matched by prefix; device text kept bidi and zero-width characters; `csvCell` missed a formula after leading spaces or a cell starting with a line feed. | Whole-string matches (`public/installer-base.ts`); `deviceText` strips them; `CSV_FORMULA_RE`. | e2e, unit | — |

Compatibility: an older standard tray that only knows `tray.json` keeps its
status, self-help and support requests (the per-computer key still pairs)
but cannot open a chat until its computer runs the 0.185 heartbeat script,
which pairs per-account keys and removes `tray.json`.

---

# History: the reviews as written

*Kept unchanged except for dated notes in italics. The statements the notes
correct are listed under [Corrections to the history](#corrections-to-the-history).*

# Rem0te Security Audit — August 2026

Scope: full-repository security review focused on multi-tenant isolation,
authentication, remote-access credentials, installer/updater supply chain,
and privileged operations. This document records what was fixed, what was
verified, and what remains as future work.

Two passes are recorded here: the original review, and a second full pass on
2026-08-31 (v0.13.0, *Deadbolt*) which is written up first because it found the
more serious problems of the two.

Three passes are recorded here, newest first: 2026-10-22 (v0.18.22), which
covered everything added since 0.13.0; 2026-08-31 (v0.13.0, *Deadbolt*); and
the original review.

## Fourth pass — 2026-12-10 (v0.186.0): R01, R07, R08

Three findings of the 2026-12-10 review, fixed in 0.186.0 (invariant §176).
Releases on the same base fix the rest of that review:

- 0.176 adds the permissions guard;
- 0.183 adds the scoped businesses, notes and sessions, alert webhooks over
  safe-https, the MFA lockout and the first secret-equality check.

0.186 builds on 0.183's secret check and does not repeat it.

### R01 — P0 / High — cross-grant capability on security sharing, and the API-wide sweep

- **Confidence:** high. It was reproduced by the e2e suite before the fix:
  the "split grants" send on SRV went through.
- **Affected:** `integration/security-share.service.ts` (preview, status,
  send). Instances of the same pattern were found in:
  - `endpoints/endpoints.service.ts` (access mode);
  - `offboarding/access-review.service.ts`;
  - `endpoints/trmm-resolver.service.ts`;
  - `enrollment/enrollment.service.ts` (re-enrolment token);
  - `software/software.service.ts` (four reads and the deployment view);
  - `chat/chat.service.ts` (support-request link);
  - `support-requests/support-requests.service.ts` (attachments);
  - `tray/tray.service.ts` (the request list);
  - `psa/psa.service.ts` (ticket create and its flag);
  - `psa/subject-links.service.ts` (`canLink`);
  - `patching/series.service.ts` (`mayEdit`);
  - `restart-windows/restart-windows.service.ts` (`computerRefusal`, flagged
    Low by the review);
  - `integration/timeline.service.ts` (the AI timeline status and request);
  - `integration/revision3.service.ts` (a diagnostic result and the alert
    counts);
  - `automation/automation.service.ts` (three reads).
- **Root cause:** a technician's capabilities are the union of every active
  grant. A check of the form "`assertEndpointInScope(cap A)`, then
  `acl.can(cap B)`" found A in the grant that reaches the computer and B in
  any grant, including one restricted to other computers. Sending a security
  summary needed `security:view` and `computers:edit`. A technician with view
  on every computer and edit on one server could send any computer's summary,
  and a technician with each capability in a different grant could send one
  that neither grant allowed.
- **Fix:** every capability an action needs on one computer must come from
  one active grant that reaches it.
  - `technicianGrantAllowsAll`, `canOnEndpoint` and
    `assertEndpointCapabilities` were added to `AccessControlService`.
  - A computer the caller cannot see is a `404`. `403 NO_CAPABILITY` is
    returned only for a computer the caller can see.
  - Security sharing uses them for its preview, status and send.
  - Every instance above was moved to them. Where a route needs `computers:view`
    and only the guard read it, the read now asks for it through the grant.
- **Test:**
  - `e2e-security-audit-0186.mjs` covers split grants both ways, a
    restricted technician group plus a direct grant, another customer,
    revoked and expired assignments, a suspended user, a capability removed
    and then a grant revoked between preview and send, a send that succeeds
    with one grant, and the access review.
  - `unit-security-audit-0186.mjs` checks the grant logic and the 404/403
    order.
  - §176 pins every swept site.

### R07 — P1 / Medium — integration sends were authorized once, not at each transmission

- **Confidence:** high.
- **Affected:** `integration/worker.service.ts`, both
  `integration/security-share.*` files,
  `integration/ticket-request.client.ts` and `psa/connectors/clientst0r.ts`.
- **Root cause:** a job, an event or a summary was authorized when it was
  asked for or queued. Its delivery and its retries minutes later trusted
  that. A device moved to another customer, a revoked organization mapping, a
  removed peer, a requester who lost access and a pause put on after queueing
  were all ignored. Any 4xx from the peer was retried for seven days. Event
  ids were random, so a resend after a lost answer was a second event at the
  peer.
- **Fix:**
  - **The decision.** The pure `outbound-guard.ts` decides in order: peer,
    mapping, the mapping's customer, the device's customer, the requester,
    then the pause.
  - **The worker.** It revalidates before every inference call. A failure
    is final and never requeued. Each of its three delivery loops rechecks
    before each push and retry.
  - **Pauses** hold an event without spending a try.
  - **Withheld events** are parked for good and audited as
    `INTEGRATION_EVENT_WITHHELD`, with ids and the reason only.
  - **Refusals.** A `401` or `403` from the peer is permanent.
  - **The security summary** is rechecked after its snapshot. It is built
    only from rows of the device's current customer, and audited
    (`SECURITY_SHARE_REFUSED`, `stage: before_send`).
  - **The ClientSt0r ticket connector** re-reads the device's business
    immediately before sending.
  - **Event ids.** Snapshot and ticket request ids come from their content.
    Remediation requests already allow one open per computer and control,
    and inbound R3 requests already carry idempotency keys.
- **Test:**
  - The e2e worker section covers delivered, `DEVICE_MOVED`,
    `REQUESTER_REVOKED`, held under a pause and then delivered, a `401`
    pushed once and never again, a `503` kept, `NOT_MAPPED`, a pending retry
    withheld, an alert for a moved device withheld, and a summary sent twice
    with the same id.
  - The unit test covers the decision table and the ids.

### R08 — P1 / Medium — step-up secrets and session binding

- **Confidence:** high.
- **Affected:** `auth/step-up.service.ts`, `auth/auth.module.ts`,
  `auth/strategies/jwt.strategy.ts`, `auth/auth.service.ts`,
  `auth/auth.controller.ts`, `launcher/launcher.service.ts`,
  `sso/sso.service.ts`, `config/configuration.ts`, `common/secret-box.ts`,
  `email/email.service.ts`, `support-requests/support-requests.service.ts`
  and both suspension paths.
- **Root cause:**
  - **Empty-key fallback.** The step-up key was `HMAC(JWT_SECRET ?? '', …)`,
    and three services opened sealed values with `ENCRYPTION_KEY ?? ''`. A
    missing secret silently became an empty key.
  - **One key, three jobs.** `JWT_SECRET` signed sessions directly and was
    the root of the step-up key.
  - **Proofs not tied to a session.** A proof was bound only to the user and
    the session's `iat` second. A second session opened in the same second
    accepted it, and so did a session that survived a password change.
  - **Logout and suspension.** Sign-out left the cookie in place, and
    suspension did not move the revocation point.
- **Fix:**
  - **Boot.** `config/secret-rules.ts` refuses a missing secret, a
    `LAUNCHER_TOKEN_SECRET` under 32 characters, fewer than 8 distinct
    characters, a reused `ENCRYPTION_KEY`, and a short or reused optional
    `HEALTH_TOKEN` / `AUDIT_EXPORT_TOKEN`. This extends 0.183's equality
    check.
  - **Keys.** `common/purpose-keys.ts` derives the session, step-up and
    launcher keys, each HMAC-SHA256(secret, purpose label).
  - **Proofs.** A session carries a random `sid`. Proof v2 is bound to the
    user, the `iat`, the `sid` and its issue time, and is refused after the
    user's revocation point, for an API key and for an integration peer.
  - **Logout** clears the proof, and both suspension paths set
    `sessionsValidAfter`.
  - **SSO step-up** stores the session id (0158).
  - **Cookies** were reviewed. The session and step-up cookies stay
    `HttpOnly`, `SameSite=Strict` and `Secure` in production. That, together
    with JSON-only bodies, is the CSRF defence, and nothing in 0.186 loosens
    it.
- **Test:**
  - The e2e covers invalid, tampered, replayed into another session,
    another user's, expired, the pre-0.186 shape, after a password change,
    after sign-out, an API key, and boot refused for a missing JWT, launcher
    or encryption secret, a 24-character launcher secret, a repetitive
    secret, equal secrets and a short `HEALTH_TOKEN`, with no secret echoed.
  - The unit test covers the same cases, plus a static scan for fallbacks.

**Upgrade:** set a `LAUNCHER_TOKEN_SECRET` of at least 32 characters, and
distinct secrets, before restarting. The installer has always generated
64-character hex secrets. Every session ends once, because the session key
changed.

## Third pass — 2026-10-22 (v0.18.22)

Scope: the whole repository again, including what came after 0.13.0 —
inventory and the command queue, event-log reading, agent reinstall, host
metrics and the Tactical RMM resolver. The live deployment's ports, TLS,
headers and file permissions were checked too, as were `pnpm audit`,
`govulncheck` and Dependabot.

| Severity | Found | Fixed |
|----------|------:|------:|
| Critical | 3     | 3     |
| High     | 3     | 3     |
| Medium   | 9     | 9     |
| Low      | 12    | 12    |

Every finding has a check, either in `apps/api/scripts/e2e-security-audit.mjs`
(it needs a running API against a scratch database, and refuses port 3001) or
in `scripts/check-security-invariants.mjs`.
*(Note 0.164: not every one did. The evidence table at the top of this page
gives each finding's check today.)* The changelog entry for 0.18.22
gives each one's symptom and the reasoning behind its fix. This is the summary.

| # | Severity | Finding | Fix |
|---|---|---|---|
| C1 | Critical | A device-reported hostname reached `title`/`rem` lines of the Connect `.cmd`; `PC&<cmd>` ran `<cmd>` as the technician | `buildConnectCmd` reduces name and ID to `[A-Za-z0-9._ -]`; claim DTO bounded |
| C2 | Critical | `sudo dpkg -i` on an API-writable path → root | Root-owned `rem0te-rustdesk-server-upgrade` downloads, verifies and installs |
| C3 | Critical | `C:\ProgramData\Rem0te` could be pre-created by a standard user → SYSTEM via `heartbeat.ps1` | Ownership + SID-based ACL + verification before any write; planted items removed; client pinned by digest or signature |
| H1 | High | A Business Owner could register another business's RustDesk ID and receive its secret and password | RustDesk IDs typed in by Platform Admins only |
| H2 | High | sudoers `*` matches spaces, so the fail2ban rules admitted `actionban` | Root-owned `rem0te-f2b` with anchored, per-operation argument checks |
| H3 | High | Served Windows installer predated its own source's security fix | Rebuilt with Go 1.26.10, which `go.mod` now names |
| M1 | Medium | Sign-in `returnTo` open redirect (`/%09/…`, `/..//…`) | Resolved with `URL`, same-origin and non-protocol-relative only |
| M2 | Medium | TOTP: per-IP limit only; replay within the window | Per-account lockout; `lastTotpStep` single-use |
| M3 | Medium | TOTP setup silently deactivated active MFA; self MFA reset without a code | Refused while active; self reset refused |
| M4 | Medium | `computers:edit` bypassed per-computer grants for credentials | Same reach as connecting; company-wide needs `users:manage` |
| M5 | Medium | Business detail listed computers to members with no capabilities | Needs `computers:view` |
| M6 | Medium | Note attachable to another business's session | Session checked against the note's business |
| M7 | Medium | Computer pointable at another business's site | Site checked against the computer's business |
| M8 | Medium | Claim tokens reusable under a race; pool adoption without the secret | Conditional consume; existing secret required |
| M9 | Medium | Unbound nodes bound by the first heartbeat | Only a claim binds; a token minted for that computer can re-bind |
| L1–L12 | Low | No session revocation; unvalidated profile body; email change without re-auth; API keys outliving their creator's role; launcher `sessionId` scope, Quick Connect switches and `?token=`; heartbeat oracle; DTO-less public routes; SVG and name-derived extensions on uploads; no console CSP; Next on `0.0.0.0`; cleartext LAN site; firewall off | See the 0.18.22 changelog |

**Not changed, deliberately:** `script-src` keeps `'unsafe-inline'`, because
the App Router inlines its hydration payload and a nonce-based CSP would need
dynamic rendering of every page. The policy still blocks foreign script
origins, plugins, `<base>` hijacking, framing and off-origin form posts and
fetches.

*Note, 2026-12-12 (0.192.1):* no longer true. `proxy.ts` sends the console's
CSP with a fresh nonce on every page, every page renders per request, and
`script-src` is `'self' 'nonce-…' 'strict-dynamic'`. `style-src
'unsafe-inline'` and `img-src https:` remain, for the reasons in
`apps/web/lib/csp.ts`.

## Second pass — 2026-08-31 (v0.13.0)

Scope: every authentication, authorization, crypto, privileged-process and
unauthenticated surface in `apps/api`, `apps/web`, `apps/launcher`,
`tools/windows-installer`, `deploy` and `scripts`; the deployed configuration;
and the dependency graph (`pnpm audit`: clean; semgrep: nine findings, all
false positives or test fixtures).

| Severity | Found | Fixed |
|----------|------:|------:|
| High     | 5     | 5     |
| Medium   | 5     | 5     |
| Low      | 6     | 6     |

Every finding and its fix is written up in `CHANGELOG.md` under 0.13.0. In
short:

| # | Finding | CWE |
|---|---------|-----|
| H1 | Pre-MFA `partial` token accepted as a session token — MFA bypass for platform admins and owners | 287 |
| H2 | All per-route rate limits inert (`@Throttle({default})` vs named throttlers); no account lockout despite configurable policy | 307 |
| H3 | `/enrollment/heartbeat` authenticated by RustDesk ID alone — plaintext rotation disclosure, password overwrite, metadata spoofing, unbounded row creation | 306 |
| H4 | `sudo fail2ban-client` unrestricted — API compromise escalates to root | 269 |
| H5 | Launcher trusted `api=` from the deep link — token exfiltration and hostile RustDesk reconfiguration | 601/522 |
| M1 | rustdesk-server .debs installed as root with no integrity check | 494 |
| M2 | Launcher tokens and connection grants not atomically single-use | 367 |
| M3 | Open redirect via `returnTo` after sign-in | 601 |
| M4 | `/download` prefix exempted `/downloads` from the web auth gate | 288 |
| M5 | Logo upload wrote the file before the platform-admin check | 285 |
| L1–L6 | Launcher tokens stored in plaintext; `DELETED` accounts could complete login; tenant-less tokens kept frozen claims; 16-byte GCM nonce; installer accepted a non-https script URL; stale `next@14.2.18` in the dev store | — |

Verified sound in this pass, and worth recording: business isolation through
`AccessControlService` on every scoped read; JWT claims re-read from the
database on every request; argon2id passwords; CSPRNG tokens stored hashed;
AES-256-GCM with the tag verified and a boot-time key check; no SQL injection
(two `$queryRaw`, both parameterised); no `eval` and no shell — every `spawn`
uses a fixed argv with `shell: false`; anchored allowlists on every value
interpolated into an installer script; and a deployed configuration with
`PUBLIC_API_URL` set, the in-app updater off, loopback-only proxy trust and a
root-owned `0600` environment file.

## First pass — earlier August 2026

## Summary

| Severity  | Found | Fixed in this pass | Remaining |
|-----------|------:|-------------------:|----------:|
| Critical  | 4     | 4                  | 0         |
| High      | 6     | 6                  | 0         |
| Medium    | 5     | 5                  | 0         |
| Low       | 3     | 2                  | 1         |

Regression coverage: `apps/api/scripts/security-regression.mjs` locks in the
tenant-isolation, password-leak, and rustdesk-node scoping fixes. Run with
`pnpm --filter api security:regression` against a dev DB.

## Fixed vulnerabilities

### CRITICAL — Notes: cross-tenant comment bypass
- **Files**: `apps/api/src/notes/notes.service.ts:148`,
  `apps/api/src/notes/notes.controller.ts:96`
- **CWE**: 639 (Authorization Bypass Through User-Controlled Key / IDOR)
- **Exploit**: `POST /notes/:id/comments` looked up the note by ID only
  (`prisma.note.findUnique({ where: { id: noteId } })`). Any authenticated
  tenant with the `notes:write` permission could write comments onto notes
  belonging to any other tenant simply by supplying the note ID.
- **Fix**: controller now passes `user.tenantId`; the service uses
  `findFirst({ id, tenantId })` and audits the comment with
  `NOTE_COMMENT_ADDED`.
- **Regression test**: `scripts/security-regression.mjs` asserts that the
  cross-tenant `findFirst` returns `null`.

### CRITICAL — Endpoints: RustDesk password ciphertext leaked in responses
- **Files**: `apps/api/src/endpoints/endpoints.service.ts:116` (findOne),
  and the browser-side references in `apps/web/app/(app)/connect/page.tsx`.
- **CWE**: 200 (Exposure of Sensitive Information)
- **Exploit**: `findOne` returned the `RustdeskNode` model with
  `permanentPassword: "iv:tag:cipher"` embedded in the response body. If
  the `ENCRYPTION_KEY` were compromised (or later weakened), all endpoint
  passwords could be decrypted from any historical HTTP capture.
- **Fix**: introduced `stripSecrets()` helper on the service. All list and
  detail queries strip the ciphertext into a `hasPassword: boolean` flag.
  The plaintext password is only reachable through the dedicated audited
  route `GET /endpoints/:id/password`, which now requires MFA-verified
  sessions, is throttled, and emits `ENDPOINT_PASSWORD_REVEALED`.
  *(Note 0.164: since 0.64 the `credential.reveal` step-up defaults to off
  (§62), and MFA is asked for only when the person has an authenticator
  enrolled. See Corrections to the history.)*
  *(Updated 0.30.1.)* The same release also happens in the Connect script
  (`GET /endpoints/:id/connect.cmd`) and to the desktop launcher when it redeems
  a single-use grant. Both now need the same step-up and MFA check as the
  route above, and are recorded as `ENDPOINT_PASSWORD_REVEALED` before the
  password leaves; `POST /endpoints/:id/connect` itself never returns it.
- **Regression test**: asserts the response has `hasPassword=true` and
  no `permanentPassword` field.

### CRITICAL — ENCRYPTION_KEY silently defaulted to 32 zero bytes
- **Files**: `apps/api/src/config/configuration.ts:12`,
  `apps/api/src/{endpoints,mfa,enrollment}/*.service.ts`.
- **CWE**: 321 (Use of Hard-coded Cryptographic Key)
- **Exploit**: three services fell back to `'0'.repeat(64)` if the env var
  was missing, producing predictable ciphertext across installations.
- **Fix**: `ENCRYPTION_KEY` is now validated at boot (must be 64 hex chars
  and not all-zeros) via zod schema. Each service also refuses to start if
  the key is missing at construction time.

### CRITICAL — Update service blindly checked out unsigned GitHub tags with sudo
- **Files**: `apps/api/src/admin/update.service.ts`
- **CWE**: 494 (Download of Code Without Integrity Check)
- **Exploit**: `applyUpdate` fetched an arbitrary version string from the
  GitHub releases API and passed it directly to
  `bash -c "git fetch origin tag v${version}"`, then
  `git checkout`, then `pnpm build`, then `sudo systemctl restart`. A
  compromised or spoofed GitHub response could inject shell metacharacters
  via the tag name, and any push to a matching tag would result in root
  code execution.
- **Fix**:
  - In-app updater now gated by `ALLOW_IN_APP_UPDATE=true`; refuses to
    run otherwise, with a clear operator message.
  - Version string is regex-validated (semver only) before any shell.
  - Downgrade rejected.
  - `git tag --verify` runs before checkout — refuses to build if the
    tag is unsigned or the signature is not in the server's GPG keyring.
  - All shell calls converted from `spawn('bash', ['-c', cmd])` to
    `spawn(binary, args, { shell: false })`.

### HIGH — RustdeskNode queries not scoped by tenantId
- **Files**: `apps/api/src/endpoints/endpoints.service.ts:41,51,311`
- **CWE**: 639 (IDOR — insufficient defense in depth)
- **Fix**: `setPassword`, `getPassword`, and `setRustdeskNode` now include
  `tenantId` in the `RustdeskNode` where-clause in addition to the
  `assertOwnership()` pre-check. `setRustdeskNode` also refuses to touch a
  node whose stored `tenantId` differs from the caller's.

### HIGH — JWT trusted stale role / platform-admin / customerId claims
- **File**: `apps/api/src/auth/strategies/jwt.strategy.ts`
- **CWE**: 613 (Insufficient Session Expiration) / 285
- **Exploit**: JWTs have an 8-hour TTL. Role changes, revocation of a
  membership, or removal of platform-admin were not honored until the
  token expired.
- **Fix**: `validate()` now re-reads `user.isPlatformAdmin`, verifies the
  tenant exists and is active, and requires an active `Membership` row
  (unless the user is a platform admin). Role and customerId in the
  request-scoped `JwtPayload` come from the current database row, not the
  frozen JWT claim.

### HIGH — Sudoers granted arbitrary package installation and caddy config
- **File**: `/etc/sudoers.d/reboot-remote` (deployed live),
  `deploy/scripts/install.sh:398`
- **CWE**: 269 (Improper Privilege Management)
- **Exploit**: `apt-get install *` and `caddy reload *` wildcards let a
  compromised API process install arbitrary packages and reload caddy with
  any config file path.
- **Fix**: sudoers now allowlists the exact command lines the API runs
  (`apt-get install -y fail2ban`, `apt-get upgrade -y --allow-downgrades
  -o Dpkg::Options::=--force-confold`, `systemctl restart
  reboot-remote-api reboot-remote-web`, `systemctl reload caddy`). Live
  file replaced with `install -m 440 -o root -g root` after
  `visudo -c` validation; installer script's block updated to match.

### HIGH — Public installer scripts interpolated tenant settings unescaped
- **File**: `apps/api/src/public/public.controller.ts` (buildWindowsScript,
  buildLinuxScript, buildMacosScript)
- **CWE**: 78 (OS Command Injection)
- **Exploit**: `rustdeskRelayHost`, `rustdeskPublicKey`, and the enrollment
  token were interpolated straight into single-quoted PowerShell / bash
  strings. A hostile setting like `evil'; rm -rf /#` would break out and
  execute on every endpoint that ran the installer.
- **Fix**: added `safeHost`, `safeKey`, `safeToken`, `safeVersion`
  validators that reject anything outside strict allowlists. The
  `windows.exe` binary-patch path now prefers `PUBLIC_API_URL` env config
  over spoofable `X-Forwarded-Host` headers.

### HIGH — Windows installer failed on PowerShell 5.1
- Not a security bug per se, but a live-service blocker discovered during
  this pass. `-ProgressAction SilentlyContinue` is PS 7.4+. Replaced with
  `$ProgressPreference = 'SilentlyContinue'`. Always prints the permanent
  password now (previously only shown when the RustDesk ID extraction
  succeeded), and warns clearly when no enrollment token was supplied.

### MEDIUM — Recovery-code brute force
- **File**: `apps/api/src/mfa/mfa.controller.ts` +
  `apps/api/src/mfa/mfa.service.ts`
- **Fix**: `@Throttle({ limit: 5, ttl: 60_000 })` on `POST
  /mfa/recovery/verify`, plus per-user in-process backoff (5 failures →
  15 min lockout, logged as `RECOVERY_CODE_LOCKOUT`).

### MEDIUM — Auth cookies not marked Secure in production by default
- **File**: `apps/api/src/auth/auth.controller.ts`
- **Fix**: `secure: true` when `NODE_ENV=production`, independent of the
  now-optional `COOKIE_SECURE` env var.

### MEDIUM — Trust-proxy not configured; X-Forwarded-For spoofable
- **File**: `apps/api/src/main.ts`
- **Fix**: `TRUSTED_PROXIES` env drives Express `trust proxy`. Defaults
  to `loopback` (matches same-host Caddy). Direct clients cannot forge
  `X-Forwarded-For` to influence rate-limit or audit source IPs.

### MEDIUM — Config placeholders accepted for JWT_SECRET / LAUNCHER_TOKEN_SECRET
- **File**: `apps/api/src/config/configuration.ts`
- **Fix**: zod refinements reject `change_me` / `changeme*` placeholders.

## Remaining / deferred

- **LOW** — The `PermissionsGuard` implicit-allow when no
  `@RequirePermissions()` decorator is present is a footgun but not a
  live exposure. Every controller currently declares its permission
  explicitly. Consider deny-by-default in a follow-up.

- **GeoIP policy engine + world-map UI** — requested by the operator but
  not implemented in this pass. The existing `PlatformSecurityConfig`
  table has stubs (`geoipBlockEnabled`, `blockedCountries`) but no
  enforcement code. The full requested feature — global∩customer
  policy inheritance, IPv4+IPv6 lookup, interactive map, per-scope
  policy — is a multi-week project. Trusted-proxy work (above) is the
  correct precondition and is done.

- **Ephemeral RustDesk connection grants** — architecture is described in
  `docs/REMOTE-SESSION-SECURITY.md`. Not implemented; requires either
  RustDesk credential rotation on demand or a broker service, which is
  out of scope here.
  *(Note 0.164: built as Managed Secure Access in 0.71–0.73, behind
  `MSA_GRANTS`, off by default.)*

- **Full jest+supertest suite** — added a standalone Prisma-level
  regression script instead. A proper Nest testing bootstrap remains to
  be added.

- **Signed release manifest / SBOM / Authenticode / Apple notarization** —
  architecture prepared (see `docs/UPDATES.md`), external certificates
  required.

## Verification

*(Note 0.164: this block is from August 2026 and is not current evidence. The
evidence table at the top of this page is.)*

```
cd apps/api
pnpm typecheck                 # clean
pnpm build                     # nest build succeeds
DATABASE_URL=... pnpm security:regression   # 6/6 pass
sudo visudo -c                                # sudoers file parses OK
systemctl is-active reboot-remote-api         # active
curl -sf .../api/v1/public/rustdesk-config    # 200
```
