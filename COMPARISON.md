# How Rem0te compares

Rem0te is a self-hosted remote monitoring, management and support platform for MSPs, built around a
self-hosted RustDesk server. This page sets its documented capabilities beside ten other products' published
documentation, so you can see where it is genuinely different and where an established product will serve you
better.

↩︎ [Back to the README](README.md) · [What each agent can do](docs/capabilities.md) ·
[Readiness and evidence](docs/readiness.md) · [Roadmap](ROADMAP.md)

> **Reviewed 2026-12-11.** Competitor facts come from each vendor's own documentation, pricing pages, official
> GitHub repositories and licence files, all accessed **2026-12-10**. Products change often: check the linked
> source before you rely on any cell. Corrections are welcome as an
> [issue](https://github.com/agit8or1/rem0te/issues) with a link to the vendor's page.

## How to read this page

| Word | Meaning |
|---|---|
| **Native** | Built into the product. |
| **Integration** | A separate product connected to this one, including the vendor's own separately sold product. |
| **Add-on** | Costs extra, or is only in a higher tier or edition. |
| **Partial** | Part of the dimension is documented. |
| **Planned** | On the product's published roadmap, not shipped. |
| **Not found (2026-12-10)** | We did not find it in the official documentation we searched on that date. **It never means the product lacks it.** Each product's searches are listed in the research notes behind this page. |
| **Unclear** | The vendor's own sources disagree, or could not be opened. |

**Rem0te's own column is graded by evidence, not by what exists.** Rem0te measures three things separately for
every feature (built, tested, in production; [method](docs/development-status.md)), and much of what it has built
has been proven only against a simulated Windows endpoint, the Windows Server lab or a loopback stand-in for an
external service. Where that is the case the cell says so. A competitor's cell, by contrast, reports what the
vendor documents; we have not tested any competing product.

Some vendor pages could not be read directly: `action1.com` refused automated requests, and
`docs.connectwise.com` pages redirected to a sign-in. Facts from those come from search excerpts of the official
pages and are marked *(excerpt)*.

---

## Where Rem0te is different

These are the points the evidence supports. Each names what was found elsewhere.

### 1. Independent, per-action approval, signed outside the portal

In Rem0te's **signed mode**, a change on a Windows computer (a service, a process, a restart, a script, a
software install or removal, a Windows update ring) is a plan that people on an **approval roster** approve with a
**passkey**, on a page served by a separate **approval signer** that the portal does not control. The requester can never approve; a workstation action needs one approver,
and a server, a script run or a software ring needs two different people. The signed Windows agent
checks the signer's signature, its own identity, the time window and the approvals again before it runs
anything. A compromised portal can propose, delay or withhold a plan, but cannot sign one.
[Approved actions](docs/approved-actions.md)

**What was found elsewhere:**

- **Action1's Endpoint Takeover Prevention is the closest prior art and should be credited.** High-risk actions
  are signed with customer-held keys (Ed25519 by default) and the agent verifies each signature before acting;
  Action1 states it cannot create valid authorizations itself. Its second-person approval applies to adding a
  signing key, not to each action, and it is "rolling out in stages". *(excerpt)* [A1-ETP] [A1-KEYS]
- **Multi-person approval of individual scripts or actions: not found (2026-12-10)** for NinjaOne, Datto RMM,
  Atera, ConnectWise RMM, N-central, N-sight, Syncro, Tactical RMM or MeshCentral. Where these document
  approval, it is patch approval (N-able, Syncro, Action1), device approval (Datto RMM), or one technician
  confirming an AI-suggested step (Atera, Syncro, Datto RMM's MCP server). [NJ-SCRIPTS] [DT-1530] [AT-RN]
  [NC-PATCH] [SY-GTR]

**Limits on Rem0te's side, stated plainly:**

- **Direct mode** exists for a single operator. The signer's operator can switch a customer (or every
  customer) to direct mode on the signer's command line; the signer then signs each request at admission with
  **no approvers**. The plan records that it was direct. Independent approval is therefore **not** enforced in
  every configuration. Without a policy entry a customer is in signed mode.
- **No real authenticator has approved a plan on a real fleet yet.** The approval path is proven against a
  simulated Windows endpoint (the agent's real decision code with a fake service manager, Windows Update,
  registry and winget) and, for service control and ending a process, on Windows Server in a lab. The paired
  lab with a real workstation and a real authenticator has not been run.
  [What has been proven](docs/approved-actions.md#what-has-been-proven-and-what-hasnt)

### 2. Customer-scoped technician governance with expiry and per-device scope

A technician's assignment names **one customer**, a set of capabilities (or an L1, L2 or L3 preset), optionally
**specific computers**, and optionally a **time limit** (a start, an expiry and a weekly schedule in a named time zone). Interactive control under
a preset needs a **temporary grant that someone else approved**, activated with a fresh sign-in. Every check is
made on the server, per request. [MSP technicians](docs/technicians.md) ·
[Security model](docs/security-model.md)

**What was found elsewhere:** per-customer scope is common (Syncro's Select Customers, Tactical RMM's Allowed
Clients and Sites, Action1's organization scope), and per-device scope exists in NinjaOne (device roles) and
N-central ("Remote Control only to specific devices"). **Time-limited technician access was not found
(2026-12-10)** for NinjaOne, Datto RMM, Atera, ConnectWise RMM, N-central, N-sight, Action1, Syncro or Tactical RMM.
MeshCentral documents time-limited *guest* sharing links. [NJ-PERM] [NC-DEV] [SY-SG] [TR-PERM] [MC-SCHEMA]

### 3. A tamper-evident audit log across the whole console

Every audit entry is hash-chained, a database trigger refuses edits to sealed rows, the chain is verified hourly,
and it can be streamed off the host with signed checkpoints and checked with `rem0te-audit verify`.
This is in production use. It detects tampering; on its own it cannot stop someone with full database access
rewriting the whole chain, which is what the off-host checkpoints are for. [Containment and evidence](docs/containment.md) ·
[Incident recovery](docs/incident-recovery.md)

**What was found elsewhere:** NinjaOne documents a SHA-256 hash-chained audit log on its on-premises
Disconnected Client Controller only. N-central's Common Audit Log describes records as "immutable" (a vendor claim,
public preview). Atera says its audit log "cannot be edited", with no cryptographic claim. A tamper-evidence claim
was not found (2026-12-10) for Datto RMM, ConnectWise RMM, Action1, Syncro's RMM/PSA log, Tactical RMM or
MeshCentral. [NJ-RELAY] [NC-CAL] [AT-AUDIT]

### 4. Self-hosted, MIT-licensed, with no paid tier

Rem0te runs on your own Ubuntu or Debian server, against the open-source RustDesk server, under the
[MIT licence](LICENSE): no licence key, seat count, per-device fee or feature tier, and you may host it for
customers. Optional hosting and support are offered separately by MSPReboot.

**What was found elsewhere:** NinjaOne, Datto RMM, Atera, ConnectWise RMM, N-sight, Syncro and (with one
conflicting mention) Action1 are documented as hosted services; N-central is the main commercial RMM with an
on-premises option, priced by quote. Among self-hosted alternatives, Tactical RMM's licence "is not an open-source
software license", forbids offering its functionality in a commercial or for-profit service without written
approval, and needs a paid sponsorship for code-signed Windows agents, Linux and macOS agents and SSO; MeshCentral
(Apache-2.0) documents no patch management; RustDesk is remote access rather than an RMM, with technician
permissions, 2FA and audit logs in its paid Server Pro. [TR-LIC] [TR-SIGN] [MC-REPO] [RD-PRICING] [NC-FEAT]

**This is not a claim that self-hosting is cheaper.** You supply the server, backups, updates, monitoring of
the server itself and the administration time.

### Not differentiators on the evidence

- **Phishing-resistant MFA on its own.** MeshCentral documents FIDO keys as a second factor, NinjaOne and Syncro
  name hardware security keys, and Atera offers optional passkeys. What was not found elsewhere is the narrower
  point: passkeys required for **approving** an endpoint change on a separate signer.
- **AI.** Every major hosted RMM now ships AI features, several of them able to act with one technician's
  confirmation. Rem0te's Ask AI is deliberately narrower (explain an event or alert; never act), and it has been
  tested only against a stand-in provider.
- **Patch rings.** Action1 has update rings, and NinjaOne documents ring deployment as a pattern.

## Where other products are stronger

Be clear-eyed about these before you choose Rem0te:

- **Maturity and evidence.** The commercial products run on very large fleets. Rem0te's production fleet is
  four Windows computers, and most endpoint changes have been proven against a simulated Windows endpoint or a
  Windows Server lab, not on Windows 10 or 11 desktops. [Readiness](docs/readiness.md)
- **Linux and macOS management.** Rem0te's Linux and macOS agents are **read-only** (inventory, pending updates,
  security facts) and have never been installed on a real Linux host or a real Mac. Most competitors document
  scripting and patching on all three.
- **Third-party application patching.** Rem0te updates the twelve applications of its curated Windows catalogue
  (Chrome, Firefox, Acrobat Reader, Zoom and others) to the winget index's newest version, hash-pinned and
  publisher-checked on the device, through signed approved plans, by hand or requested automatically in a
  maintenance window. It is twelve applications, not the hundreds NinjaOne, ConnectWise RMM, N-central, Atera,
  Action1 and Syncro document, it is Windows only, and it has not run on a real Windows computer.
- **Remote control transport.** Rem0te authorizes RustDesk connections; it does not carry them. There is no
  in-browser remote desktop, no session recording, and on today's endpoints the portal cannot end a RustDesk
  session or restrict what happens inside it. Several competitors document browser remote control, session
  recording or ending a session from the console.
- **PSA.** Rem0te has no ticketing system of its own. It sends tickets by email, signed webhook or to
  ClientSt0r. Atera, N-sight, Syncro and NinjaOne document native ticketing.
- **Mobile devices.** Rem0te's own Apple MDM server and Android EMM are built but **no real device has enrolled**.
  N-central and N-sight document mobile device management in use.
- **Hosted service and vendor support.** Rem0te is self-hosted by default; hosting and support are optional and
  come from a small consultancy.

---

## Side by side

Rem0te's column summarises its documentation and its roadmap grades; the other columns summarise each vendor's
documentation as of 2026-12-10. Wide tables scroll sideways on narrow screens.

### Commercial hosted RMMs

| | **Rem0te** | NinjaOne | Datto RMM | Atera | ConnectWise RMM | N-able N-central | N-able N-sight | Action1 | Syncro |
|---|---|---|---|---|---|---|---|---|---|
| **Deployment** | Self-hosted only (Ubuntu / Debian, systemd) | Hosted (on-premises controller only for disconnected endpoints) | Hosted (AWS regions) | Hosted (Azure) | Hosted; on-premises only through separate Automate or ScreenConnect | **On-premises or hosted** | Hosted | Hosted (self-hosted: unclear) *(excerpt)* | Hosted |
| **Licensing** | MIT, no fee or tiers | Per device; range published, exact price by quote | Quote only | Per technician, unlimited devices | Quote only | Quote only, device-based | Quote only | Free to 200 endpoints, per endpoint above *(excerpt)* | Per technician, unlimited endpoints |
| **Remote control** | Integration: self-hosted RustDesk, launched and authorized by the portal | Native, plus Splashtop | Native, plus Splashtop | Integration (Splashtop, AnyDesk and others) | Integration (ScreenConnect) | Native (Take Control) | Native (Take Control) | Native, Windows only *(excerpt)* | Integration (bundled Splashtop) |
| **Technician scope** | Native: per customer, per capability, per computer, **time-limited**, L1/L2/L3 presets | Native: per organization and device role | Native: security levels by site and group | Native: roles limited to customers | Unclear (role docs not found) | Native, including per device | Partial: roles and client groups | Native: organization and enterprise scopes *(excerpt)* | Partial: per customer |
| **Approval of each change** | Native: **per-plan passkey approvals on a separate signer**, agent-verified (signed mode); none in direct mode. Simulated and Windows Server lab only | Not found | Partial: device approval | Partial: one technician confirms; protected-action MFA | Not found | Partial: patch approval | Partial: patch approval | Partial: patch approval; **customer-key signing (ETP)** *(excerpt)* | Partial: patch approval |
| **MFA, passkeys, SSO** | TOTP and passkeys at sign-in and per function; OIDC SSO (mock provider only) | Mandatory MFA, hardware key, SAML, SCIM | TOTP mandatory, KaseyaOne SSO | 2FA, optional passkey, OIDC on top plans | MFA required *(excerpt)* | TOTP, OIDC, LDAP | Authenticator app, N-able Login SSO | Authenticator or email code, OIDC; passkeys planned *(excerpt)* | TOTP and hardware keys, SSO |
| **Windows patching** | Native: policies, all-at-once or canary rings, monthly and restart windows, blackouts (signed agent; one fleet install, rest simulated) | Native | Native | Native | Native | Native | Native | Native, update rings | Native |
| **Third-party patching** | Built, not proven on real Windows: twelve curated Windows applications, signed plans | Native | Native (Software Management) | Native (WinGet, Homebrew) | Native | Native | Native (macOS via Munki) | Native | Native (Chocolatey) |
| **macOS / Linux** | Read-only agents (inventory, pending updates, security facts); never run on a real Mac or Linux host | Native | Native | Native | Native | Native | Native | Native *(excerpt)* | Native (Linux since May 2026) |
| **Scripting** | Native, Windows: approved library versions allowlisted by hash on the signer; simulated only | Native | Native | Native | Native | Native | Native | Native *(excerpt)* | Native |
| **Audit log** | **Hash-chained, sealed, verified hourly, signed off-host checkpoints** (in production) | Partial: hash chain on the on-prem controller only | Native activity log; no tamper claim found | "Cannot be edited"; no cryptographic claim | Native; no tamper claim found | "Immutable" Common Audit Log, public preview | User audit report | Native; no immutability claim found *(excerpt)* | Partial |
| **PSA** | Integration: email, signed webhook, ClientSt0r (stand-ins only) | Native, plus integrations | Integration | Native | Integration | Integration | Native, plus integrations | Integration (API, Zapier) *(excerpt)* | Native |
| **AI** | Optional: explains one event or alert with your own key; never acts (stand-in only) | Native | Partial: early access | Native (Robin is an add-on) | Native | Native (preview, read-only assistant) | Native | Native (read-only MCP server) *(excerpt)* | Native |

### Self-hosted and open alternatives

| | **Rem0te** | Tactical RMM | MeshCentral | RustDesk |
|---|---|---|---|---|
| **What it is** | RMM and remote support around a self-hosted RustDesk server | Self-hosted RMM | Self-hosted remote management | Remote desktop (client and server) |
| **Licence** | MIT | "Tactical RMM License", source-available, **not open source**; commercial or for-profit service needs written approval | Apache-2.0 | AGPL-3.0 (client and OSS server); commercial Server Pro |
| **Paid parts** | None | Sponsorship for code-signed Windows agents, Linux and macOS agents, SSO | None found | Server Pro (annual) for technician permissions, 2FA, OIDC/LDAP and audit logs |
| **Remote control** | Integration: RustDesk OSS, launched by the portal | Integration (MeshCentral) | Native | Native |
| **Technician scope** | Per customer, capability and computer, time-limited | Allowed clients and sites | User and device groups; time-limited guest sharing | Pro only: users, groups, control roles |
| **Approval of each change** | Per-plan passkey approvals on a separate signer (signed mode); none in direct mode | Not found | Not found | N/A (no action layer) |
| **Patch management** | Windows, signed agent | Partial: Windows Update by policy; the docs call it "relatively simple" | Not found | N/A |
| **Audit log** | Hash-chained, sealed | Native; no tamper claim found | Native, session recording; no tamper claim found | Pro only |
| **Agent platforms** | Windows (full), Linux and macOS (read-only, unproven on real hosts) | Windows; Linux and macOS with sponsorship | Windows, Linux/BSD, macOS, Android | Windows, macOS, Linux, Android, iOS (cannot be controlled) |

---

## Rem0te's own evidence, by dimension

The grades come from [`docs/roadmap.json`](docs/roadmap.json) and [readiness.md](docs/readiness.md).

| Area | Built | Strongest evidence |
|---|---|---|
| Remote access through RustDesk (Connect, presets, grants) | Complete | Windows: production fleet. Linux, macOS: automated tests only |
| Sign-in with MFA and passkeys, step-ups | Complete | Production |
| Sealed audit chain | Complete | Production |
| Approved actions, services and processes, restarts | Complete | Simulated Windows in CI; service control and ending a process also on Windows Server in the lab |
| Windows update deployment | Complete | One direct-mode install on the fleet; the rest simulated |
| Software install and removal (winget) | Complete (Windows) | Simulated; one removal on the fleet |
| Script runs | Complete (Windows) | Simulated, with PowerShell 7 on Linux |
| Linux and macOS agents | Complete, read-only | Integration tests; never on a real host |
| Ask AI, PSA tickets | Complete | Loopback stand-ins only; no real provider or PSA called |
| SSO (OIDC, Keycloak) | Complete | Mock provider only |
| ClientSt0r integration | Complete (Rem0te side) | Against a contract-conformant reference peer; no recorded run against a real ClientSt0r |
| Mobile devices (own Apple MDM, Android EMM) | Built | Simulated device and stand-ins; no real device enrolled |

---

## Sources

All accessed 2026-12-10. *(excerpt)*: read through the search engine's excerpt of the official page.

**NinjaOne**
- [NJ-PRICING] Pricing — <https://www.ninjaone.com/pricing/>
- [NJ-RELAY] Disconnected Client Controller (hash-chained audit) — <https://www.ninjaone.com/docs/administration/ninjaone-relay/>
- [NJ-REMOTE] Remote access — <https://www.ninjaone.com/docs/remote-and-quick-connect/getting-started-with-remote-access/>
- [NJ-PERM] Technician permissions — <https://www.ninjaone.com/docs/getting-started/users-and-permissions/technician-permission-settings-access-control/>
- [NJ-SCRIPTS] Script library — <https://www.ninjaone.com/docs/administration/script-library/>
- [NJ-MFA] Multi-factor authentication — <https://www.ninjaone.com/docs/new-to-ninjaone/identity-access-management-saml-sso-mfa-scim/multi-factor-2-factor-authentication/>
- [NJ-PATCH] OS patch guide — <https://www.ninjaone.com/docs/patch-management/os-patch-guide/>

**Datto RMM**
- [DT-INFRA] Infrastructure and security — <https://rmm.datto.com/help/en/Content/1INTRODUCTION/Infrastructure/INFRASTRUCTUREANDSECURITY.htm>
- [DT-SEC] Security levels — <https://rmm.datto.com/help/en/Content/3NEWUI/Setup/SecurityLevels.htm>
- [DT-1530] Release notes 15.3.0 (device approval) — <https://rmm.datto.com/help/en/Content/0HOME/ReleaseNotes/2026/ReleaseNotesDattoRMMv15.3.0.htm>
- [DT-PATCH] Patch management — <https://rmm.datto.com/help/en/Content/3NEWUI/Management/PatchManagement.htm>

**Atera**
- [AT-PRICE] Pricing model — <https://support.atera.com/hc/en-us/articles/209358127-What-is-your-pricing-model>
- [AT-REMOTE] Remote access FAQ — <https://support.atera.com/hc/en-us/articles/10811809441564-Remote-access-FAQ>
- [AT-ROLES] Roles and permissions — <https://support.atera.com/hc/en-us/articles/218007917-Roles-and-permissions>
- [AT-RN] Release notes 2026 — <https://support.atera.com/hc/en-us/articles/25381421604124-Release-Notes-2026>
- [AT-AUDIT] Audit logs — <https://support.atera.com/hc/en-us/articles/217808448-Analyze-audit-logs>

**ConnectWise RMM**
- [CW-RMM] Platform page — <https://www.connectwise.com/platform/rmm>
- [CW-PKG] RMM packages — <https://www.connectwise.com/rmm-packages>
- [CW-SC] ScreenConnect security — <https://www.screenconnect.com/support/features/security>

**N-able N-central and N-sight**
- [NC-FEAT] N-central features — <https://documentation.n-able.com/N-central/userguide/Content/Introduction-GettingStarted/Features-and-functionality.htm>
- [NC-DEV] Remote control to specific devices — <https://documentation.n-able.com/N-central/userguide/Content/User_Management/Role%20Based%20Permissions/Permission_Examples/PE_report_remote_control_specific_devices.htm>
- [NC-PATCH] Patch approval — <https://documentation.n-able.com/N-central/userguide/Content/Patch-Management/PatchManagement_Patch_Approval.html>
- [NC-CAL] Common Audit Log — <https://documentation.n-able.com/N-central/userguide/Content/common-audit-log/common-audit-log.htm>
- [NS-PROD] N-sight RMM — <https://www.n-able.com/products/n-sight-rmm>

**Action1** *(excerpts)*
- [A1-ETP] Endpoint Takeover Prevention — <https://www.action1.com/endpoint-takeover-prevention/>
- [A1-KEYS] Managing ETP keys — <https://www.action1.com/documentation/getting-started-with-endpoint-takeover-prevention/manage-keys/>
- [A1-FREE] Free edition — <https://www.action1.com/free-edition/>
- [A1-RD] Remote desktop — <https://www.action1.com/documentation/remote-desktop/>

**Syncro**
- [SY-PRICE] Pricing — <https://syncrosecure.com/pricing-packages/>
- [SY-SG] Security groups — <https://docs.syncrosecure.com/security/security-group>
- [SY-GTR] Guided ticket resolution — <https://docs.syncrosecure.com/en_US/work-tickets/guided-ticket-resolution>
- [SY-PATCH] Windows update management — <https://docs.syncrosecure.com/windows-update-management>

**Tactical RMM**
- [TR-LIC] Licence — <https://github.com/amidaware/tacticalrmm/blob/develop/LICENSE.md>
- [TR-SIGN] Code signing (sponsorship) — <https://docs.tacticalrmm.com/code_signing/>
- [TR-PERM] Permissions — <https://docs.tacticalrmm.com/functions/permissions/>
- [TR-HOW] How it all works (patching) — <https://docs.tacticalrmm.com/howitallworks/>

**MeshCentral**
- [MC-REPO] Repository and licence — <https://github.com/Ylianst/MeshCentral>
- [MC-SCHEMA] Configuration schema (guest sharing, FIDO 2FA) — <https://github.com/Ylianst/MeshCentral/blob/master/meshcentral-config-schema.json>
- [MC-DOCS] User guide — <https://github.com/Ylianst/MeshCentralDocs/blob/main/docs/meshcentral/index.md>

**RustDesk**
- [RD-PRICING] Pricing — <https://rustdesk.com/pricing>
- [RD-SERVER] OSS server — <https://github.com/rustdesk/rustdesk-server>
- [RD-PERM] Server Pro permissions — <https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/permissions/>
- [RD-AUDIT] Server Pro audit logs — <https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/audit-logs/>

---

<sub>Rem0te is published by [MSPReboot](https://mspreboot.com). Every product name is a trademark of its owner;
this page summarises their public documentation and implies no endorsement.</sub>
