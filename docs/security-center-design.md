# Endpoint Security & Compliance Center — audit, architecture and plan

The owner's directive of 2026-12-03 asks for a native Endpoint Security & Compliance Center: a
policy engine, firewall, application, USB and local-administrator control, OS hardening,
antivirus and browser policies, basic data controls, automated assessments, two scores,
drift, baselines, vulnerability management, a dashboard, a vendor-neutral PSA API and
webhooks, ClientSt0r integration, optional AI, safe rollback, coexistence with other
management platforms, and reports.

Its §23 says to audit first and design before building. This page does that:

1. what exists;
2. what is reused;
3. the OS capability matrix;
4. the control framework;
5. the data model, APIs and security boundaries;
6. a phased plan;
7. the decisions only the owner can make.

**Status (0.128):** built so far are the Windows, macOS and Linux assessments (S1, S1b), stored
findings, both scores, the Center's roll-ups and reports, exceptions, vulnerability exposure,
the policy engine in audit mode (S4a, `docs/security-policies.md`), and management authority
on Windows and drift history (S4b, §3.6). Drift alerts, authority on macOS and Linux, and
everything that changes a device are not started. Each part is a roadmap item
(`docs/roadmap.json`, `sec.*`, `in.security-api`, `ux.security-center`, `cs.security`), graded
there.

The directive's own limits hold throughout:

- **No new restriction without an explicit assignment.** Nothing restricts an existing
  device until an administrator assigns and enables a policy.
- **Missing, stale or unsupported evidence is never passing.**
- **No compliance claims.** Templates never claim to establish compliance or certification.
- **Rem0te stands alone.** Everything works without AI, ClientSt0r, Active Directory or
  Intune.

## 1. What exists today (the audit)

Five read-only audits of the code base. The precise symbols are in the sections below; the
short version:

| Directive area | What exists | Where |
|---|---|---|
| Policy precedence | One pure resolver: computer > group > site > business > global, with priority and an explanation of why a policy won. Used by client-update policies, monitors, restart windows and agent auto-update. | `apps/api/src/group-policy/precedence.ts` (`resolve`, `explain`, `applies`), §46 |
| Exceptions, expiry, conflicts, simulation | Only in alert quality rules: OS and platform scopes, conflict detection, temporary rules with expiry, simulation before approval, a different second approver for high risk | `apps/api/src/monitoring/quality-rules.ts` (`pickRule`, `conflictsAmong`, `inForce`, `simulateRule`, `riskOf`), §79 |
| Device targeting | Static and rule-based device groups, computed on read, never stored | `device-views/group-rule.ts`, `group-policy/membership.service.ts` (`snapshot`) |
| Signed documents and approvals | The approval signer signs plans, patch policy documents, automation documents, script allowlist entries, revocations and retries, with passkey approvals, direct or signed mode per customer, a write-once ledger and capability flags | `apps/api/src/approval-signer/`, `actions/patch-policy.ts`, `actions/automation-policy.ts` |
| Rollout | Rings and canary, all-at-once, ring gates, automatic pause after failures (three separate copies), bounded retry, blackouts, containment pauses, scheduled `notBefore` | `patching/assignment.ts`, `actions/retry.ts`, `blackouts/blackout.ts`, `containment/pause.ts`, `common/schedule.ts` |
| Audit | Sealed, hash-chained `ActivityLog`; `logOrFail` for anything that releases a secret | `audit/`, §16, §28 |
| Server security score | Findings with evidence, `checkedAt`, a fix, a fingerprint, accepted risks with expiry and a closed acceptable list, a severity-weighted score over decided checks only, and coverage. **For this one host, not for devices.** | `admin/host-security/posture.ts` (`scoreOf`), `acceptance.ts`, §84 |
| Device health | A four-state verdict (healthy / attention / unhealthy / unknown) with 14 reason codes, where a missing fact is never healthy. Computed on read, never stored, no number. | `reports/endpoint-health.ts` |
| Windows security facts | Defender (`Get-MpComputerStatus`, SecurityCenter2), firewall profiles, BitLocker volumes, Secure Boot and TPM, local administrators, scheduled tasks, sessions, time sync, activation, unexpected shutdowns. **On request only**, interpreted on read. | the read-only palette, §86; `diagnostics-catalog/interpret.ts` |
| Patches and CVEs | Patch posture (updates, history, reboot sources, other update managers), patch compliance, CVE ids from `IUpdate.CveIDs`. No vulnerability feed. | `patching/posture.ts`, `patching/compliance.ts`, `patching/references.ts` |
| Software and drift | Software inventory on Windows, Linux and macOS; inventory change history (`EndpointChange`, `diffInventory`) | `endpoint-inventory/`, `monitoring/engine.ts` |
| Findings to tickets | Alerts with evidence and freshness (the eight questions), false-positive reports, quality rules, one PSA ticket per alert with dedup | `monitoring/alert-questions.ts`, `alert-tickets.service.ts` |
| Public API | `pub/v1` with immutable, scoped API keys bound to one customer; Markdown reference generated and checked against the route table | `public-api/`, `apikeys/`, `scripts/gen-api-reference.mjs` |
| Signed outbound events | Sequenced, signed, retried and gap-filled alert events — **ClientSt0r only**. Alert and security webhooks to other destinations are unsigned and sent once. | `monitoring/alert-events.service.ts`, `integration/worker.service.ts`, `psa/connectors/webhook.ts` (HMAC) |
| RBAC and tenancy | Tenant > customer > site; 26 business capabilities, three platform-only ones; technician grants per customer with optional device lists; `endpointVisibilityWhere`. **A site is not a permission boundary.** | `rbac/` |
| Credentials | Sealed secrets by purpose; the RustDesk password reveal (capability, MFA, `credential.reveal`, `logOrFail`) | `common/secret-box.ts`, `endpoints.service.ts` |
| AI | One egress point, server-built redacted payloads, per-user budget, off until configured | `ai/` (§41) |
| Console | A platform-admin-only *Security centre* about the portal's own posture (`/security`, `ux.p1-13`); report kit with customer and site filters and audited CSV | `apps/web/lib/security-centre.ts`, `components/reports/report-kit.tsx` |

What does not exist anywhere:

- Data and scoring:
  - a stored endpoint finding;
  - an endpoint score of either kind;
  - score history;
  - scheduled security reads.
- Policy:
  - a generic policy revision model;
  - OS, device-type and user scopes in the shared resolver;
  - a single shared window model.
- Integrations:
  - a vulnerability feed or version matching;
  - generic signed webhooks with delivery records;
  - OpenAPI for the public API;
  - cursor or incremental sync;
  - per-key rate limits (today's limits are per address).
- Reports: PDF or branded reports.
- Enforcement: **any code that changes a security setting on any OS.**

## 2. The OS capability matrix

Each cell says what Rem0te can do **today**, and what this plan would add. Today's columns are
strict: *reads* only where the code was found.

The levels:

- **Audit:** read and judge.
- **Configure:** apply once.
- **Enforce:** keep applied and correct drift.
- **Remediate:** fix automatically on a finding.

| Control | Windows today | Windows planned | macOS / Linux today | macOS / Linux planned |
|---|---|---|---|---|
| Firewall enabled per profile, default in/out | reads on request | audit (S1); configure, enforce (S6, D3) | — | audit (S1b); change needs D5 |
| Firewall rules (unauthorised rules, logging) | — | audit (S1); configure (S6) | — | audit (S1b) |
| Defender / AV status, signatures, tamper | reads on request | audit (S1) | — | audit (S1b): XProtect version / installed AV |
| Defender configuration (ASR, exclusions, PUA, cloud, network protection, CFA) | — | audit via `Get-MpPreference` (S1); configure (S6, D3) | n/a | n/a |
| Third-party AV / EDR presence and health | SecurityCenter2 name only | audit by service and product (S1) | — | audit (S1b) |
| Disk encryption | BitLocker on request | audit (S1); escrow and configure (S6, D3/D4) | — | FileVault / LUKS audit (S1b) |
| Secure Boot, TPM | reads on request | audit (S1) | — | audit where readable (S1b) |
| Local administrators | reads on request | audit (S1); remove unauthorised (S6, D3) | — | audit `admin` / `sudo` group (S1b) |
| Local admin password (LAPS-style) | — | rotate, escrow, reveal (S6, **D4**) | — | not planned (D5) |
| UAC, SMBv1, NTLM, RDP, LSASS RunAsPPL, Credential Guard / VBS, PowerShell logging, AutoRun, guest, anonymous | — | audit from registry and CIM (S1); configure (S6, D3) | n/a | equivalents audited where they exist (S1b) |
| Password, lockout and screen-lock policy | — | audit (`net accounts`, registry) (S1); configure (S6) | — | audit (S1b) |
| Listening ports, startup items, services | services snapshot | audit (S1) | — | audit (S1b) |
| Scheduled tasks | names on request | audit (S1) | — | cron / launchd names (S1b) |
| Certificates (expiry, unexpected roots) | — | audit (S1) | — | audit (S1b) |
| USB and peripherals | — | audit connected devices and policy (S1); control (S6, D3) | — | audit (S1b) |
| Application control | — | audit AppLocker / App Control state (S1); allow / deny (S6, D3) | — | — |
| Browser extensions and policy | — | audit (S1); configure via browser policy keys (S6, D3) | — | audit (S1b) |
| Software inventory | reads; installs and removes (§40, §59) | — | reads (§113) | — |
| Patches and CVEs | reads; installs (§15) | CVE / KEV / EPSS matching (S3) | updates list, no CVEs | OS-vendor advisories later (S3b) |

Every S1 read is **read-only**:

- **On Windows:** it is a heartbeat-script read under §86's guard (only `Get-*` and a short
  read-only list). It reaches signed agents at the next publish, with no Go build.
- **On Linux and macOS:** it stays inside §24 and §32.

## 3. Architecture

### 3.1 The control framework

A **control** is one row of a closed, versioned catalog
(`apps/api/src/security-center/controls.ts`, pure). It declares:

- **Identity:**
  - `id`: dotted and stable, for example `win.firewall.profile.domain.enabled`;
  - `category`: one of the nine scoring categories;
  - `platforms`, with OS versions;
  - `title`, `why` and `fix`: plain words.
- **Evidence:**
  - `read`: which collector key supplies the evidence, and the path within it;
  - `judge(evidence, params)` → `pass | fail | unknown | not_applicable`, with a one-line
    `evidence` and a `basis`. It is pure and versioned.
  - `severity` by default, and whether a failure is **critical**, which caps the score (§3.4).
- **Authority:** `authorities`, meaning how to tell whether something else manages the
  setting (§3.6).
- **Change** (only for controls that can be configured, S6):
  - `capture`, `apply`, `verify`, `disable`, `remove`, `restore` and `defaults` as distinct
    operations. The directive's §19 says these are not equivalent, and the catalog never
    treats them as such.
  - `reboot` (none / required / recommended);
  - `reversible` (yes / partial / no);
  - `connectivityRisk` (none / low / high);
  - `conflicts` with other controls;
  - `dependencies`.

Adding a control is one catalog entry plus its collector path. A control that can change
anything is also an agent catalog entry (§14), which is a signed agent release (§3.7).

### 3.2 Assessment (S1)

- **Collectors:** the palette's read blocks, extended with the reads in §2, become **collector
  keys** that can run without a requester.
- **When they run:**
  - on a schedule (default daily, randomised per device);
  - after enrolment;
  - after an update install, software change or policy change (the server already knows these
    moments);
  - on demand;
  - after a detected change (an `EndpointChange` row, a service stopping).
- **Storage:**
  - Results land in `DiagnosticRun`, as automatic snapshots do today (§50).
  - Assessment turns the newest result per collector into **findings**, stored in
    `EndpointSecurityFinding`, one row per device and control. It records the status,
    severity, evidence, `basis`, `fingerprint`, `method` (which collector and command family),
    `checkedAt` (when the evidence was read on the device) and `assessedAt`.
- **History:** a change in status is a `SecurityFindingEvent` row, which is what drift and
  history read.
- **Freshness:** a finding older than its control's freshness limit is **stale**, and stale
  counts as unknown.

### 3.3 Exceptions and risk acceptance

This generalises `acceptance.ts`.

- An exception names a control, and a scope (one device, a group, a customer); it has a
  reason and an expiry (at most 365 days, as host findings).
- It holds only while the finding's fingerprint is unchanged. A changed fingerprint re-opens
  it, as for host findings.
- A closed list of controls can never be excepted: critical identity and encryption controls,
  named in the catalog.
- An excepted finding keeps its status and carries no penalty. It is counted separately and
  never as passing.

### 3.4 Scores (S2)

**Security Posture Score (0–100).**

- **Categories and weights:** the directive's nine categories and default weights. Weights are
  configurable per customer, and they must sum to 100.
- **Category score:** passed severity weight ÷ decided severity weight, over decided controls
  only. Unknown, stale, unsupported and excepted controls never count as passing.
- **The score:** the weighted mean of category scores, re-normalised over the categories that
  have any decided control.
- **Critical failure caps it.** A failed critical control caps the score at 49 (Critical). The
  cap is configurable downwards only.
- **What is shown with it:**
  - **coverage:** decided ÷ applicable controls;
  - **freshness:** the oldest `checkedAt` that contributed;
  - **confidence:** high, medium or low, from coverage and freshness, with the rule in words.
- **No score below 50 % coverage.** The score is shown as *Not enough evidence*. A missing fact
  never becomes a number.

**Endpoint Health Score (0–100), independent.**

- **Inputs:**
  - `endpointHealth`'s facts;
  - metric history (CPU, memory, disk);
  - unexpected shutdowns;
  - service health;
  - backup verdicts (`backups/state.ts`);
  - agent version and connectivity;
  - pending restarts.
- SMART, battery and thermal data are new collectors (S1). Until they exist, those inputs are
  absent and lower coverage, never the score.
- It has the same coverage, freshness and confidence, and the same five bands.

**Bands:** Excellent 90–100, Good 80–89, Needs Attention 70–79, Poor 50–69, Critical 0–49.

**Storage:** daily snapshots per device (`EndpointScoreDaily`), and roll-ups per site, customer
and tenant computed from them, so trends never recompute history.

### 3.5 Policies (S4: audit-only first)

- **The data model:**
  - A **security policy** is a named set of control settings (desired values and parameters)
    with a mode: `audit` or `enforce`. **`enforce` cannot be chosen until S6.**
  - Each save is a new immutable **revision** (`SecurityPolicyRevision`), with a digest, who
    made it and why. Duplicate, import and export work on revisions as JSON, schema-checked.
- **Assignment:**
  - Levels: global, customer, site, device group, OS, device type and single device. *User and
    user group* are not planned: Rem0te does not manage OS users.
  - It uses `precedence.ts`, widened with `os` and `deviceType` scopes between group and site,
    in its pure, unit-tested form.
  - Exclusions are an assignment with `exclude: true`.
- **Effective policy and conflicts:**
  - For each device and control, the winning setting and the reason, in `explain()`'s words.
  - Two assignments at the same rank with different values are a **conflict**, shown and never
    silently resolved, using the quality-rule approach.
- **Compliance:** compliance is a finding judged against the effective desired value, so
  *compliant* comes from the same evidence as the score.
- **Approval:** an enforce-mode revision is signed by the approval signer (D3).
- **Lifecycle:** expiry and scheduled starts reuse `PolicyWindow` and `common/schedule.ts`. No
  fifth window type is added.

### 3.6 Coexistence and management authority (S4)

Each control declares how to detect another authority:

- Group Policy: the `HKLM\SOFTWARE\Policies\…` value is present;
- Intune or MDM: `PolicyManager\current\device\…`, or enrolment;
- WSUS, ConfigMgr and update policy: already detected (`patch.Managers`);
- Defender managed by Intune or ConfigMgr;
- third-party EDR and other RMMs: by service names on a closed list;
- an existing Windows LAPS: `LAPS` policy keys.

The finding records `authority`:

- A setting another authority manages is **audited only**. It is shown as *Managed by Group
  Policy* (or whichever).
- Rem0te never enforces against another authority. A conflict is flagged, not fought, so no
  remediation loop can start.
- The management authority per control is a policy setting: *Rem0te*, *external, audit only*,
  or *external, ignore*.

**Built in 0.128 (S4b, audit only; §121).** Group Policy and MDM are read by the presence of
their values from one closed list (`AUTHORITY_HINTS` and the registry specs already read), and
Defender's tamper protection source names Intune, ConfigMgr or the Defender portal. Every
settable Windows control declares its detection or why none is possible; anything unread or
undetectable is *unknown*, never none, and there is no *Rem0te* value. Not built: enrolment as a
signal (nothing reads it yet), third-party EDR and other RMMs by service name, LAPS policy keys,
and macOS and Linux (`sec.posix-authority`, built in 0.145 from presence facts: a macOS managed
preference names an MDM, enrollment, profiles and Linux configuration management only make it
*unknown*). WSUS and ConfigMgr updates stay with
`patch.Managers`. The policy setting is `rem0te`, `external_audit` (default, not stored) or
`external_ignore`; ignored controls are counted apart and never compliant. Drift is a history
of each device's state per policy, written by the score sweep on a change and shown in the
console; it raises nothing (`sec.policy-drift-alerts`).

### 3.7 Enforcement (S6, each family needs D3)

**Delivery** reuses the signed-plan path, which already gives:

- per-device identity (the RustDesk ID plus the device secret hash);
- Ed25519 signatures with keys only from the signed update chain;
- the signed pause and revocations;
- at-most-once execution by job id (replay protection);
- approvals in signed mode.

**What changes:**

- **One new closed agent action per control family:** for example
  `windows.firewall.apply@1`, `windows.hardening.apply@1` and `windows.defender.apply@1`.
- **Parameters are a closed setting enum and values:** never a command, path or free text.
- **The action applies settings through Win32, registry and CIM APIs, never a process.** This
  follows §61's `ChangeServiceConfig` precedent and keeps §14's "the action package runs no
  process".
- **Every action follows the same steps:**
  1. **capture** the prior value into the journal;
  2. **apply**;
  3. **read back and verify**;
  4. report the result signed with the device key.
- **Restore** is the inverse action, from the captured value. **Remove** stops enforcing
  without touching the value. **Defaults** restores the OS default. Each is its own operation.
- **Lockout guards are part of the agent's `Precheck`**, refused before *executing*:
  - a firewall change that would block the portal's address or port, the relay, or the
    device's own management;
  - removing the last local administrator;
  - disabling RDP while it is the only management path the policy names.
- **Continuous enforcement is drift detection plus re-application.**
  - It is bounded by the existing automatic-pause-after-failures pattern, unified into one
    module instead of three copies.
  - It stops when another authority takes the setting (§3.6).
- **Offline:** the agent keeps the last signed policy document and the captured values
  locally, under the agent's protected directory. It re-applies only that signed document. It
  reconciles on reconnect by reporting, never by guessing.
- **Rollout:** canary and rings, maintenance windows, blackouts and the emergency pause reuse
  §75, §111 and §16. Dual approval is signed mode's two passkeys.

### 3.8 Local administrators and passwords (S6, D4)

*0.268 built the rotation, escrow and reveal below (D4, decided 2026-12-22); see
[local-admin-passwords.md](local-admin-passwords.md) for what shipped and how it differs.*

- **Native Windows LAPS** backs up to AD or Entra ID only. A standalone device has neither, so
  Rem0te's own rotation is needed there. Where Windows LAPS already runs, Rem0te audits it and
  does not compete (§3.6).
- **The proposed design:**
  1. The agent generates the password on the device.
  2. It encrypts it to a portal escrow key: an X25519 public key published in the signed
     update chain, like `approval/keys.json`.
  3. It sets it with `NetUserSetInfo`.
  4. It reports only the ciphertext.
- **On the portal:**
  - The password is sealed under its own purpose and never logged.
  - Revealing it follows the RustDesk password reveal: capability, MFA, a new
    `credential.laps.reveal` confirm key that defaults to *ask*, and `logOrFail`.
  - Rotation after use and expiry is scheduled.
  - Just-in-time elevation is a timed group membership the agent removes at expiry, from its
    own clock, and also on the next check-in.
- **What never carries the password:** reports, PSA tickets, AI, webhooks and the general API.

### 3.9 Vulnerabilities (S3, D2)

**Feeds** (first-time external hosts, D2):

- NVD CVE API 2.0, for CVSS;
- the CISA KEV JSON;
- FIRST EPSS.

They are fetched through `safe-https`, on a daily sweep, behind an off switch.

**Matching starts only where it is reliable:**

1. **Windows:** CVE ids that Windows Update itself attaches to missing updates
   (`IUpdate.CveIDs`). The vendor's own statement, no name matching.
2. **Windows:** OS build to the Microsoft security update that supersedes it (MSRC CVRF),
   which handles backports by build number.
3. **Third-party software:** only for a curated list of products with vendor-specific version
   rules. Name-only matching is never a finding; at most it is a *possible* match, which is
   shown as such and never scored.

**Lifecycle:** exceptions, risk acceptance with expiry, false-positive reports and history
follow §3.3. Reassessment follows the next scan.

### 3.10 PSA API and webhooks (S5)

- **Read routes** under `pub/v1/security/*`, with new key scopes:
  - `security:read` (the default for a PSA key);
  - `security:reassess`;
  - `security:remediation:request`, which proposes only, never executes.
- **Paging and sync:** cursor pagination and `updatedSince`.
- **Per-key throttling:** a key tracker, replacing today's per-address limit.
- **OpenAPI:** generated from the zod schemas, as the ClientSt0r contract already is.
- **Generic signed webhooks** reuse `AlertEventsService`'s pipeline:
  - sequence, `event_id`, stored body and backoff;
  - HMAC signing with `X-Rem0te-Timestamp` and `X-Rem0te-Signature`, as `psa/connectors/webhook.ts`;
  - per-customer subscriptions, a delivery log, and integration health.

  *As built (0.132, `sec.webhooks`, [security-webhooks.md](security-webhooks.md)):* the
  signing, the event id, the sequence, the stored body and the backoff are as above, but
  the pipeline is its own outbox (`security-webhooks/`), not `AlertEventsService`'s. That
  pipeline is ClientSt0r's signed contract, with its own peer keys and gap-filling. The
  security outbox reads the Center's existing history (finding events, exceptions, drift)
  from a sweep, so no Center writer changed. Four events at first; score bands and
  vulnerability exposure are `sec.webhooks-score-events`.
- **ClientSt0r** gets the same, plus a contract proposal in `INTEGRATION_COORDINATION.md`
  first. Nothing depends on ClientSt0r agreeing.
- **What never leaves:** passwords, recovery keys or file contents. Findings leave in their
  redacted form.

### 3.11 RBAC and security boundaries

- **New business capabilities:**
  - `security:view`;
  - `security:configure` (policies in audit mode, exceptions);
  - `security:enforce`, which is never in a preset, as with credential reveal;
  - `security:credentials`, the LAPS reveal, never in a preset.
- **New confirm keys:**
  - `security.policy.enforce` (ask by default);
  - `security.exception`;
  - `credential.laps.reveal` (ask; phishing-resistant optional).
- **Isolation:** every read goes through `endpointVisibilityWhere` and `requireScope`. Every
  table carries `customerId` with same-business triggers (the 0057, 0078 and 0086 pattern), so
  a policy cannot be assigned across customers. Sites stay a filter, not a boundary, unless
  the owner asks otherwise.
- **Agent trust:** the agent rejects unsigned, expired, replayed or revoked instructions
  exactly as it rejects plans today. No new listener is added on the device.

### 3.12 Console (S2)

- The **Security & Compliance Center** is a new page group under the existing *Security* menu.
  - `/security` stays the portal-posture page for Platform Admins.
  - The new pages sit under `/security/compliance/…` and are shown with `security:view`.
- **Page layout:**
  1. A drill-down: organisation, then customer, then site, then device, then finding.
  2. One summary row per level: security, health, coverage and confidence.
  3. Lists for findings, vulnerabilities, exceptions, approvals and failed deployments.
  4. A device **Security** tab group after *Health*.
- **Charts** use the existing hand-drawn SVG history chart, so gaps show as gaps.

### 3.13 AI (S7, off by default)

- **Payload:** summaries and explanations use `ai/` unchanged, with server-built, redacted
  payloads of findings (never evidence that names users or hosts beyond what `redactForAi`
  keeps).
- **Labelling:** AI text is always labelled and never stored as a finding.
- **No authority:** AI cannot request, approve or run anything.

### 3.14 Reports (S2–S5)

- **Formats:**
  - JSON and CSV come first, with the existing report kit and audited export.
  - Scheduled delivery uses `report-schedules`.
  - PDF and customer branding are new: a server-side HTML-to-PDF renderer, chosen in S5, with
    no external service.
- **Compliance mappings** say *aligned with*, never *compliant with*.

### 3.15 Baselines and templates

- **What they are:** templates are policy revisions shipped as data. The first set is *Basic
  Endpoint Security*, *Standard Business Workstation* and *Ransomware Hardening*, written in
  Rem0te's own words and citing public Microsoft guidance.
- **CIS Benchmarks are licensed content.**
  - CIS's terms restrict redistribution of benchmark content in commercial products.
  - Until that is checked with CIS (or a SecureSuite membership), templates may say only *CIS
    Benchmark-aligned* in their own words, and never reproduce benchmark text or numbering.
- **The other baselines:**
  - The Microsoft Security Baseline: its redistribution terms are to be checked before any
    setting list is copied.
  - NIST, HIPAA, PCI DSS and CMMC: mappings name the control a setting supports, never claim
    compliance.

## 4. Phased plan

| Phase | What | Changes any device? | Needs |
|---|---|---|---|
| S0 | This page, the capability matrix, roadmap items | no | — |
| S1 | Windows security collectors and stored findings with evidence, freshness and exceptions | no (reads only) | D1 |
| S1b | macOS and Linux security reads within §24 / §32 | no | — |
| S2 | Both scores with coverage and confidence; daily history; the Security & Compliance Center; device Security tab; JSON/CSV reports | no | — |
| S3 | Vulnerabilities: Windows Update CVEs + KEV + EPSS + CVSS; MSRC build matching; exceptions | no | D2 |
| S4 | Policy engine in audit mode: revisions, assignment, precedence with OS and device type, exclusions, conflicts, effective-policy preview, compliance, drift, management authority, templates | no | — |
| S5 | PSA API (`pub/v1/security`), OpenAPI, cursor sync, per-key throttling, generic signed webhooks, ClientSt0r proposal, PDF and branded reports | no | — |
| S6 | Enforcement, one family at a time (firewall, Defender, OS hardening, BitLocker, local admins and passwords, USB, application control, browser), each a signed agent release with capture, apply, verify, restore and lockout guards | **yes** | D3 per family, D4 for passwords |
| S7 | Optional AI analysis | no | — |

S1 to S5 never change a device. That is deliberate. Measuring comes before changing, and
everything up to S5 can ship without reversing an invariant except D1.

## 5. Decisions for the owner

Each of these reverses or widens a standing rule in `CLAUDE.md`, so each needs the owner's
explicit agreement. It is recorded the way §41, §62, §67, §75, §76 and §87 were.

- **D1. Scheduled security reads.** Today only `process_list`, `service_list` and
  `network_adapters` may run with no requester (§50, migration 0059). S1 needs the read-only
  security collectors to run on a schedule too. They stay read-only under §86's guard.
- **D2. Vulnerability feeds.** The server would fetch NVD, CISA KEV, FIRST EPSS and MSRC CVRF
  daily: its first calls to those hosts. Should it be on by default, or off until a Platform
  Admin turns it on?
- **D3. Enforcement, per family.** Each family adds closed actions to §14's catalog (twelve
  today) and is a signed agent release. Which families, in which order? Should enforce mode
  require signed mode (two passkey approvals), or may direct mode enforce?
- **D4. Local administrator passwords.** Rem0te would hold a recoverable password for a local
  administrator on every device it rotates. That is a new class of secret. Agree the escrow
  design (§3.8), its reveal rules, and whether just-in-time elevation is wanted.
  *Decided 2026-12-22 (the owner): build rotation, escrow and reveal now, Windows first. Built
  in 0.268 (§271, [local-admin-passwords.md](local-admin-passwords.md)): as §3.8 below, except
  that the escrow key travels in the signed plan (pinning it in the update chain is
  `sec.local-admin-escrow-key-pinned`), the reveal capability is `computers:local_admin_reveal`,
  and its confirm key `localadmin.reveal` defaults to off like every key but the owner's two
  (asking by default is left to the owner). Just-in-time elevation is not built
  (`sec.local-admin-jit-elevation`, future).*
- **D5. macOS and Linux changes.** Any change on those platforms reverses §24 and §32's
  read-only agents. The plan keeps them audit-only until the owner decides otherwise.
- **D6. Sites as a permission boundary.** Today a technician grant is per customer (optionally
  per device), never per site. Should the Center add site-level grants?
- **D7. Licensed benchmark content.** Pursue a CIS SecureSuite membership for CIS-numbered
  templates, or keep to *aligned* templates in Rem0te's own words?

### Decided (2026-12-03)

- **D1: yes, daily.** The read-only security checks run once a day per device, randomised,
  after enrolment and after a change, and on demand. They stay read-only under §86's guard.
  This widens §50's list of what may run with no requester, and that change lands in S1's
  own release with its invariant.
- **D2: off until enabled.** The vulnerability feeds are fetched only after a Platform Admin
  turns them on. Until then, vulnerabilities show only the CVE ids Windows Update reports.
- **D3: decide later.** S1 to S5 come first. The first enforcement family is chosen once real
  findings exist.
- D4 to D7 are still open.

## 6. What this changes now

Nothing runs differently. This page and the roadmap items are the start; each phase is its
own release with its own invariants, tests and changelog entry.
