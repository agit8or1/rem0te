# Rem0te documentation

Start with the page that matches what you are doing. All of this is also inside
the product under **Documentation** at the bottom of the sidebar (and **Help (?) →
Documentation** in the top bar), as a grouped index with a contents panel on every
page and search across all of it (press <kbd>/</kbd>).

![The sidebar with Documentation pinned at its foot, above the version](screenshots/guide/sidebar-docs.png)

1. **Documentation**, always in the menu, for everyone, in every mode and workspace.
2. The version this server runs. It opens *Updates* (or *About*).

## Something is broken

- **[troubleshooting.md](troubleshooting.md)** — start here. Especially for
  *"the target device is offline or does not exist"*, which almost never means
  what it says.

## Using it

- **[technician-guide.md](technician-guide.md)** — day-to-day: find a device,
  connect, help someone unenrolled, review sessions; which Devices-list columns show on narrower windows (0.48.1).
- **[NAVIGATION_MIGRATION.md](NAVIGATION_MIGRATION.md)** — where every menu entry went in 0.87,
  Standard and Advanced modes, favourites and the Ctrl+K palette. No address changed.
- **[clients.md](clients.md)** — every RustDesk client Rem0te hands out, who each
  is for, and how it learns where this server is.
- **[deployment.md](deployment.md)** — rolling the agent out to many devices:
  multi-use deployment keys, ready-made instructions for Group Policy, Intune, an
  existing RMM, Linux and macOS, the Unassigned devices list, assignment rules
  (suggestions only) and adoption (0.57).
- **[connecting.md](connecting.md)** — what actually happens when you click
  Connect, the three connect paths, and why they are not equivalent.
- **[rustdesk-security.md](rustdesk-security.md)** — what Rem0te
  authorizes and what RustDesk only carries, RustDesk's limits, the threat
  model and what an operator must configure.
- **[capabilities.md](capabilities.md)** — what each agent type can do (standard,
  signed, Linux/macOS, Quick Connect), what needs configuring first, and what has
  been tested on real Windows versus simulated (0.30).
- **[lab-testing.md](lab-testing.md)** — the Windows lab (0.68.3): what runs on a disposable GitHub Windows runner
  (RustDesk's command line as SYSTEM, the agent's service, process, removal, update-scan and script code), how to
  read the `lab-evidence-windows` artifact, and what it cannot prove.
- **[rmm-expansion-audit.md](rmm-expansion-audit.md)** — the 0.73.2 audit of the full-RMM directive: each item's
  status and strongest evidence, where it conflicts with a security invariant, the P0 release sequence, and what
  still needs a real device to prove it.
- **[session-maintenance-mdm-backup-audit.md](session-maintenance-mdm-backup-audit.md)** — the 0.76.1 audit of
  the four-phase directive: what RustDesk can and cannot enforce for clipboard, file transfer, elevation and
  session length (with sources), the owner's decision on a background terminal and file transfer, MDM and backup
  provider options, owner decisions 8–20, and the phased roadmap.
- **[inventory.md](inventory.md)** — the specs a managed device reports, its
  installed software and change history, its pending Windows updates, and how
  to read a slice of its event log.
- **[diagnostics.md](diagnostics.md)** — one-click read-only diagnostics: disk space,
  services, recent errors, top processes, network and DNS, pending updates and
  restart status, and what the agent will and will not read (0.31); the Processes,
  Services and Network snapshot tabs (0.33), and the buttons on them that start, stop or restart a service, change
  its startup type, or end a process (0.45).
- **[remote-terminal.md](remote-terminal.md)** — the background terminal (0.77): a cmd or PowerShell on a Windows
  device as SYSTEM with no screen sharing, for Platform Admins only; how it reaches the device (outbound, up to
  three minutes to start), the 15-minute idle and 60-minute limits, ending and revocation, opt-in transcripts, and
  exactly which rules it reverses.
- **[file-transfer.md](file-transfer.md)** — background file transfer (0.78): send a file to, or fetch one from, a
  Windows device as SYSTEM, for Platform Admins only (sending and fetching separately); the path rule, SHA-256 at
  both ends, never over an existing file unless asked, the size limit (100 MB default, 2 GB at most), the clocks,
  and what is kept (the hash, never the content).
- **[monitoring.md](monitoring.md)** — monitors (offline, disk, CPU, memory,
  services, event log, pending restart), inheritance, alerts, site outages,
  maintenance windows, escalation and ClientSt0r tickets (0.29).
- **[network-monitoring.md](network-monitoring.md)** — basic network monitors (0.270): ping, TCP, HTTP(S) and
  SNMP v2c/v3 checks per customer, from the server or (TCP) an agent, feeding the ordinary alerts; what the server
  never probes, the Platform Admin's allowlist, and how SNMP secrets are kept.
- **[templates.md](templates.md)** — templates and presets (0.109): where each template lives, the
  workstation, server and critical-infrastructure monitoring profiles, and starting presets for five kinds of organisation.
- **[event-log-search.md](event-log-search.md)** — Monitoring → Event log search (0.265): one search across the
  event records the server stores (monitor-received events and fetched pages; whole logs are not collected),
  filters, who sees what and the audited CSV/JSON export.
- **[group-policies.md](group-policies.md)** — monitors and client-update policies for a device group (0.35):
  device > group > site > customer, priorities between groups, membership computed at each evaluation,
  what the pages show, and the measured cost at 5,000 devices.
- **[metric-history.md](metric-history.md)** — CPU, memory and disk over 24 hours to 90 days on a device's
  Performance tab: what is recorded, gaps, roll-up and retention settings, storage per 1,000 devices (0.33).
- **[reports.md](reports.md)** — patch compliance, agent coverage, alert frequency and offline time per
  customer and site, what each is computed from and what it cannot tell you, and the audited CSV export (0.32);
  software version compliance per catalog entry (0.34).
- **[warranty.md](warranty.md)** — hardware warranty and support links (0.56): links to each vendor's support,
  warranty and driver pages, warranty dates entered by hand or looked up from Dell or Lenovo (off by default; the
  serial is sent), the device-list filter, the Warranty report, the dashboard tile and the opt-in expiring monitor.
- **[mobile-devices.md](mobile-devices.md)** — mobile devices through an MDM provider (0.80): what Intune, the Android
  Management API and native Apple MDM each need first, who can see phones and tablets (`mobile:view`), what is kept
  (never an IMEI, no serial for a personal device), and commands accepted by the provider versus completed on the
  device. Read-only, and **requires setup**: no real provider can be connected yet.
- **[own-mdm.md](own-mdm.md)** — Rem0te as its own MDM (design, 0.81.1; the owner's decision of 2026-11-21): the
  Apple MDM server and the Android EMM, what the owner must obtain from Apple and Google (with cost and lead time),
  the Administration → Mobile device setup wizard, the security model, and the order of work. Nothing is built yet.
- **[backups.md](backups.md)** — backup status from a provider (0.81): completion, integrity and a verified
  restore kept apart, the St0r push and its token, Comet (planned), RPO/RTO against target, the four opt-in backup
  monitors and the UrBackup and Comet service templates. Read-only: nothing starts a backup, restore or failover.
  From 0.82, **Administration → Backup connections** sets St0r up per customer, step by step: the token shown once, the push
  address, a test push, rotation and revocation, and linking an asset to a device by hand.
- **[st0r-push-contract.md](st0r-push-contract.md)** — for St0r's developers (0.82): how St0r pushes backup status
  to Rem0te, contract version 1. The token, the exact body
  ([JSON Schema](https://github.com/agit8or1/rem0te/blob/main/docs/st0r-push-contract.schema.json)), limits, idempotency, the dry run, error codes, retries and
  clocks, with worked examples that CI checks against the API.
- **[email.md](email.md)** — outbound email (0.34): the SMTP relay and which hosts it may be, confirmed recipients,
  alert emails, scheduled reports (exactly once per period, evaluated as their owner), and stopping all mail.
- **[install-detection.md](install-detection.md)** — install detection (0.172): installers, package managers,
  Windows servicing and remote-access tools seen in what devices already report. Off by default, a fixed
  signature list (no AI provider), suggestions only.
- **[ai-and-tickets.md](ai-and-tickets.md)** — Ask AI and Create ticket on event-log entries and alerts (0.48):
  the AI provider and how its key is kept, what is redacted before anything is sent, and the PSA connectors.
- **[tactical-rmm.md](tactical-rmm.md)** — connecting and querying from inside
  Tactical RMM: URL Actions, agent matching, and the Collector Task.
- **[connected-applications.md](connected-applications.md)** — Connected applications (0.271): Agit8or Connect with
  ClientSt0r, off by default: switching it on, Quick Connect or a pairing code, the verification code, approval and the
  host-side test, the controls, and what a connected application can and cannot do here.
- **[integration-clientst0r.md](integration-clientst0r.md)** — ClientSt0r ticket
  analysis (contract ticket-rmm-v1): staff-only findings, what a job can and
  cannot touch, peers file, mappings. Contract: [contracts/ticket-rmm-v1](contracts/ticket-rmm-v1/README.md).
- **[chat.md](chat.md)** — chatting with the person at a Windows device: receipts, recording, limits,
  containment, audit and 400-day retention; emoji, files and pictures, and the chat inbox in the header (0.44);
  not yet run on real Windows (0.34, through the tray from 0.36).
- **[tray.md](tray.md)** — the tray icon on Windows devices, with either agent: chat, support requests with
  usage and a screenshot, self-help tools, the credentials each part holds; not yet run on real Windows (0.36).
- **[support-requests.md](support-requests.md)** — the customer support link,
  the status page, and the technician queue.
- **[technicians.md](technicians.md)** — MSP technicians: per-customer,
  time-limited and scheduled access, groups, approval, the customer switcher.

## Running it

- **[security-model.md](security-model.md)** — which technician can reach a customer's PC and what evidence you will
  have afterwards: the portal / RustDesk / device boundary, what each session mode really does, roles vs presets,
  and the roadmap. The same controls, with effective state, are in Security → Security features.
- **[update-signing.md](update-signing.md)** — the offline-signed update chain (0.24): what a compromised portal can
  and cannot do, key ceremony, shipping a release, signed-only containment, migrating legacy agents, rotation, recovery.
- Evaluator pages (on GitHub, 0.320): [remote-access-trust.md](https://github.com/agit8or1/rem0te/blob/main/docs/remote-access-trust.md) (attended and
  unattended access, mid-session changes, what each server sees), [agent-trust.md](https://github.com/agit8or1/rem0te/blob/main/docs/agent-trust.md),
  [release-verification.md](https://github.com/agit8or1/rem0te/blob/main/docs/release-verification.md).
- **[approved-actions.md](approved-actions.md)** — the first approved action (0.26): starting the Print Spooler once,
  approved by passkey on a separate approval signer and verified by the agent; setup, the roster ceremony, results,
  reconciliation, and what is and is not proven. Also the maintenance actions (0.32), direct mode for a single
  operator (0.40), service control and ending a process (0.45), the Spooler's state on the Actions tab (0.47.1), and
  which functions ask you to confirm it is you, set per function since 0.49 and off by default since 0.64 ([sign-in.md](sign-in.md#which-functions-ask-049)).
- **[session-recording.md](session-recording.md)** — session recording (0.262): the signed Windows agent records the
  screen during incoming RustDesk sessions (off by default; all or unattended only, 90-day retention), with a notice
  at the computer, signed hash-chained segments, encrypted storage and audited playback. Capture not yet run on Windows.
- **[linux-updates.md](linux-updates.md)** — Linux updates (0.258): each device's update inventory, compliance
  (unknown is never compliant), approval rules edited from templates and package approvals bound to an exact version.
- **[linux-maintenance.md](linux-maintenance.md)** — Linux maintenance schedules (0.260): separate scan, download,
  install and reboot windows in a named zone with DST handled, assignment by customer, site, tag, group and device,
  each device's next runs, the maintenance calendar, and why a missed window is never run late.
- **[proxmox.md](proxmox.md)** — Proxmox VE (0.275): discovery of clusters, nodes and guests from each node's
  signed statement, rolling maintenance one node per cluster that halts on any failure, and container patching
  from inside (Method A) or from the node (Method B), never both. Simulated only: no Proxmox VE lab.
- **[staged-patching.md](staged-patching.md)** — Windows updates in stages (0.27): a canary, then rings, each a
  signed plan two approvers authorize; what is installed and refused, the promotion gate, what *effective* means,
  and what is and is not proven. Since 0.32 it also covers installing from one device's Patches tab and patch
  policies, which are approved once and then signed ring by ring by the signer inside a maintenance window.
- **[linux-packages.md](linux-packages.md)** — the Linux management worker's package library (0.257): detection of
  the distribution, virtualization, LXC and Proxmox VE; APT, DNF 4, DNF 5, Zypper and APK behind one interface;
  security from each distribution's own metadata, unknown kept null; simulations that refuse removals, and the
  transaction manifest an approval binds to. A library: no action uses it yet.
- **[software-deployment.md](software-deployment.md)** — software deployment (0.34): a catalog of allowlisted winget
  packages pinned by version and installer SHA-256, installed or uninstalled on one device or by canary and rings
  as signed two-approver actions; detection rules, version compliance, who verifies what, and what is not proven.
  Searching winget and adding with one click (0.41), browsing the whole catalog and adding up to 25 at once (0.43),
  and removing an installed program from the Software tab (0.41, more uninstaller kinds in 0.42).
- **[software-catalog-format.md](software-catalog-format.md)** — the curated application catalog (0.255): its
  schema, how the API and the agent read it and refuse it whole when malformed, how to add an entry, and how the
  twelve shipped entries were checked. Every entry is untested on a real device.
- **[third-party-patching.md](third-party-patching.md)** — third-party application patching (0.264): the curated
  applications on each Windows device as update available, current or unknown (never counted current), the
  customer's setting (off by default; manual, automatic in a maintenance window, or excluded per application),
  updates through the curated install path verified only by a later inventory, deferrals, and what is not proven.
- **[script-library.md](script-library.md)**: the script library. PowerShell scripts with immutable, hashed
  versions, static-check warnings, and review by someone other than the author. From 0.34 an approved version
  runs on Windows as the signed action `windows.script.run@1`, only once its hash is on the approval signer's own
  allowlist; the page covers that path, its limits, the threat model, and that it hasn't run on real Windows yet.
- **[automation.md](automation.md)** — automation schedules (0.58): an approved script or a catalog package run
  every few hours, daily, weekly or monthly on named devices or a device group. Two passkey approvers approve the
  schedule once on the approval signer, which signs each run under it and holds it to the same task, devices,
  window and offline rule, one run at a time. Pause, revoke, revisions, history, and one-time scheduling of a run.
- **[auto-remediation.md](auto-remediation.md)** — automatic remediation (0.266, §269): a remediation rule runs one
  approved catalog action when a monitor fires, off by default per customer, a dry run first, within a cooldown and
  limits the approval signer counts itself, and counted as working only when the monitor clears.
- **[restart-windows.md](restart-windows.md)** — restart windows (0.60): "restart if Windows needs it, nightly
  02:00–04:00" on a customer, a device group or one device (or *No automatic restarts*), device > group >
  customer. Approved once on the approval signer; each restart a signed plan with the 15-minute warning, deferred
  for a RustDesk session and tried again. With nothing set, nothing restarts a device automatically.
- **[patching-setup.md](patching-setup.md)** — turning on signed patching in production, in order (0.32): signed
  release, signed channel, signer, approvers, the first policy; where each key lives; the live pre-flight.
- **[containment.md](containment.md)** — stopping writes during an incident (0.28): a global write pause and
  per-customer suspension, enforced by the portal, the approval signer and a signed pause the agents obey; the
  tamper-evident audit log, its off-host export and verification; watching from outside.
- **[server-security.md](server-security.md)** — Security → Server security (0.74): a posture score over SSH, firewall,
  listening ports, updates, restarts, fail2ban, certificates, security headers, MFA coverage, API keys, the audit
  chain and the API's own off switches; audited, confirmed fail2ban and OS-update actions; unknown is never OK.
- **[security-findings.md](security-findings.md)** — security findings (0.120): daily read-only checks on every
  Windows computer, judged per control into pass, fail, unknown or not applicable, with freshness, coverage and
  history; unknown and stale are never pass.
- **[security-scores.md](security-scores.md)** — security and health scores (0.122): the Security Posture and
  Endpoint Health scores per device, 0–100 with bands, coverage, freshness and confidence; no number below 50%
  coverage, a failed critical control caps posture at 49, and a daily history.
- **[security-center.md](security-center.md)** — the Security & Compliance Center (0.123): both scores rolled up by
  customer and site with a 90-day trend, every finding across devices (stale marked stale), and audited JSON and CSV
  exports, under `security:view`; a device without a number never moves a mean.
- **[security-reports.md](security-reports.md)** — security reports (0.131): the Center's view as a PDF, with the
  MSP's name and logo (a PNG or JPEG stored by Rem0te, never fetched), downloaded or emailed on a schedule to
  confirmed addresses; unknown and stale never pass, every report audited before it leaves.
- **[security-webhooks.md](security-webhooks.md)** — security webhooks (0.132): signed security events sent to a
  PSA or another receiver (a control failing or recovering, an exception granted or ended, policy drift), ids and
  listed values only, HMAC-SHA256 with an event id, retried with backoff and held by a containment pause; off until
  added, under `security:configure`.
- **[installation-health.md](installation-health.md)** — this installation's own configuration (0.319).
- **[security-exceptions.md](security-exceptions.md)** — security exceptions (0.124): accepting the risk of a failing
  control until a date, at most a year, for a device, a group or a customer; never on a critical control, never
  counted as passing, ended by expiry or changed evidence, under `security:configure`.
- **[local-admin-passwords.md](local-admin-passwords.md)** — local administrator passwords (0.268): a customer
  policy (off by default), rotation through the approved action `windows.localadmin.rotate@1` (two approvers, never
  direct), the password drawn on the device and escrowed encrypted to the server's key, the audited reveal and the
  rotation after it, and Windows LAPS left alone. Simulated only.
- **[security-policies.md](security-policies.md)** — security policies (0.127): what each device should have, in
  audit mode only; immutable revisions, assignments to a customer, site, group, OS, device type or device, the most
  specific winning, conflicts shown and never resolved, compliance only from a current pass; two templates.
- **[application-control.md](application-control.md)** — application control (0.269): AppLocker on Windows from a
  customer's rule set of closed rule kinds, composed by Rem0te with the default rules; applied in audit mode first,
  enforced only after the audit period and a recorded review of the would-have-been-blocked events, two approvers,
  never direct, never over a Group Policy or MDM; rolled back by returning to audit mode.
- **[vulnerabilities.md](vulnerabilities.md)** — vulnerabilities (0.125): the CVEs Windows Update names on pending
  updates, by computer, with Unknown counted apart and never as not exposed; ranked by the CISA KEV and FIRST EPSS
  feeds, which are off until a Platform Admin switches one on; audited exports under `security:view`.
- **[incident-recovery.md](incident-recovery.md)** — the runbook: a compromised account, portal or database; key
  rotation; restoring from backup and checking the audit chain against the export.
- **[technician-access.md](technician-access.md)** — technician presets (L1/L2/L3),
  launch policy, protected device classes, fleet-abuse limits, independent
  review of trust changes, and what this build can and cannot enforce.
- **[setup.md](setup.md)** — installation, configuration, ports, operations.
- **[server-sizing.md](server-sizing.md)** — how big a server for 50 to 5,000 devices, from measured heartbeat cost and row sizes.
- **[development-status.md](development-status.md)** — how the three progress figures (development, testing, production readiness) are measured from the roadmap.
- **[data-retention.md](data-retention.md)** — what ages out of the database and when, what never does (the audit log), and the `RETENTION_*` settings.
- **[updates.md](updates.md)** — the three things that can be out of date
  (Rem0te, the RustDesk clients, hbbs/hbbr) and how each is updated; automatic agent updates, and turning them on
  or off for one device or one customer (0.46).
- **[architecture.md](architecture.md)** — what runs where, the data model, and
  the RustDesk configuration chain.
- **[NAVIGATION_ARCHITECTURE.md](NAVIGATION_ARCHITECTURE.md)** — how the console's menu, header,
  palette, favourites and device tabs are built, and why they are presentation only (0.87).
- **[UI_DESIGN_SYSTEM.md](UI_DESIGN_SYSTEM.md)** — the colour tokens with their WCAG contrast,
  type, spacing, density, focus and motion (0.87).
- **[access-control.md](access-control.md)** — the permission model in full.
- **[offboarding.md](offboarding.md)** — who can reach a device and why, and
  removing someone's access — including what revocation cannot undo.
- **[sign-in.md](sign-in.md)** — passwords, SSO (OIDC), passkeys, step-up and which
  functions ask for it (*Settings → Confirm it is you*, 0.49), and
  recovering from a sign-in misconfiguration.
- **[sso-keycloak.md](sso-keycloak.md)** — trusting a self-hosted Keycloak (0.59):
  PKCE, private_key_jwt, back-channel logout, ACR-to-LoA levels and the
  organization claim. Not yet run against a real Keycloak.
- **[break-glass.md](break-glass.md)** — the at-most-two Platform Admin accounts
  that can always sign in, and the runbook for when one is used (0.59).

## Building on it

- **[API-REFERENCE.md](API-REFERENCE.md)** — every route, its access level and the
  capability it needs. Generated from the controllers and checked against the
  running route table, so it cannot quietly fall behind.
- **[PUBLIC-API.md](PUBLIC-API.md)** — the API guide: scopes, request and
  response shapes, errors, worked examples.
- **[SECURITY-AUDIT.md](SECURITY-AUDIT.md)** — security posture and findings.

## Where it stands (0.238)

Generated from data and checked in CI, so none of these can drift from the evidence behind it:

- **[PRODUCTION_READINESS.md](PRODUCTION_READINESS.md)**: five separate measures. They are development, automated tests, integration, real device and production, each per phase, and never combined into one figure.
- **[COMPETITIVE_FEATURE_MATRIX.md](COMPETITIVE_FEATURE_MATRIX.md)**: Rem0te beside twelve RMM and remote-support products, each claim sourced from the vendor's own documentation.
- **[IMPLEMENTATION_TRACKER.md](IMPLEMENTATION_TRACKER.md)**, **[TEST_EVIDENCE.md](TEST_EVIDENCE.md)** and **[KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md)**: every capability, its evidence and what blocks it.
- **[CLIENTST0R_COMPATIBILITY.md](CLIENTST0R_COMPATIBILITY.md)**: both sides of the integration, and where they disagree.

## Security & Code Quality

Security, reliability and code quality are ongoing priorities throughout Rem0te's
development process. We use multiple layers of automated testing, code analysis
and routine security reviews to help identify potential vulnerabilities, improve
performance and maintain reliable software.

- **Reviews and audits.** The project's own recorded security reviews (internal,
  not an independent audit: [SECURITY-AUDIT.md](SECURITY-AUDIT.md)), static
  security checks on every change, and a weekly dynamic scan of a disposable
  copy of the application.
- **Code analysis and dependencies.** CodeQL, Semgrep and linters on every
  change; npm, Go and Rust dependencies checked against public advisory
  databases; actions pinned and lockfiles frozen.
- **Credentials.** Secret scanning on every change, credentials encrypted at
  rest, and a server that refuses weak or reused secrets.
- **Testing.** Unit, end-to-end and browser suites (with accessibility checks)
  on every change, and benchmarks for performance-sensitive work
  ([Testing](https://github.com/agit8or1/rem0te/blob/main/docs/TESTING.md)).
- **AI-assisted review.** AI coding assistants help write and review changes,
  which must pass the same required checks as any other.
- **Responsible vulnerability management.** Private reports, triage by severity
  against remediation targets, and every accepted exception recorded with its
  reason, owner and review date.

[Security Policy](https://github.com/agit8or1/rem0te/blob/main/.github/SECURITY.md) ·
[Report a vulnerability](https://github.com/agit8or1/rem0te/security/advisories/new) ·
[Engineering standards](https://github.com/agit8or1/rem0te/blob/main/ENGINEERING_STANDARDS.md) ·
[Contributing](https://github.com/agit8or1/rem0te/blob/main/CONTRIBUTING.md) ·
[Release checklist](https://github.com/agit8or1/rem0te/blob/main/docs/RELEASE_CHECKLIST.md)

Transparency (0.318): [overview for evaluators](https://github.com/agit8or1/rem0te/blob/main/docs/security-transparency.md) ·
[outbound connections](https://github.com/agit8or1/rem0te/blob/main/docs/outbound-connections.md) ·
[dated evidence](https://github.com/agit8or1/rem0te/blob/main/docs/security-evidence.md) ·
[claims and their evidence](https://github.com/agit8or1/rem0te/blob/main/docs/security-claims.md)

While no software can be guaranteed free of vulnerabilities, we are committed to
continually improving its security, reliability and quality. If you discover a
potential security concern, please follow the Security Policy to report it
privately.

---

## The one thing worth knowing up front

Rem0te decides *who may connect to what* and hands out the credential. RustDesk
carries the session. They have **separate ideas of whether a device is
online**, and a Connect depends only on RustDesk's.

When they disagree — a green dot in Rem0te and "offline" from RustDesk — ask
hbbs directly rather than guessing:

```bash
sudo deploy/scripts/hbbs-probe.py <rustdesk-id>
```

Most of [troubleshooting.md](troubleshooting.md) is downstream of that one
command.
