# Navigation migration (0.87)

0.87 *Compass* regrouped the console's menu: from eight jobs plus a
twenty-item **Settings** group to nine groups. **No URL changed.** A bookmark,
an alert e-mail's link or a link in a ticket opens the same page as before; only
where the page is listed moved. The design is in
[NAVIGATION_ARCHITECTURE.md](NAVIGATION_ARCHITECTURE.md).

If you cannot find something, press **Ctrl+K** (⌘K on a Mac) and type its
name: the palette's *Pages and settings* group lists every page you may
open, whatever the menu mode.

## Summary

| | Before (0.86) | After (0.87) |
|---|---|---|
| Top-level entries | 9 (Dashboard, Devices, Alerts, Automation, Patching, Backups, Remote Support, Reports, Settings) | 9 groups (Dashboard, Devices, Remote support, Monitoring, Patching, Automation, Reports, Security, Administration) |
| Menu entries | 51, plus 3 in the sidebar footer | 58 in the menu, 4 in the header's profile and help menus |
| Pages reached only from a Settings tab | 7 | 0 |
| Entries in Settings / Administration | 20 | 15 (Security pages moved to their own group) |
| Places called "Security" | 3 (a Settings tab, Settings → Security pages, Admin → Security) | 1 group |
| URLs changed | — | 0 |

**Standard** mode (the default) lists each group's everyday pages; the rest
are tabs along the top of the same pages and in Ctrl+K. **Advanced** lists
every page. Both reach the same pages; switch in the profile menu
(top right) under *Menu*.

## Every old entry

`unit-nav-model.mjs` reads this table: every URL in it must still be in the
menu or the palette, and the *Now* column must name the group it is in.

| Was | Where it was | URL | Now |
|---|---|---|---|
| Dashboard | Dashboard | `/dashboard` | Dashboard |
| All devices | Devices | `/endpoints` | Devices → All devices |
| My devices | Devices | `/my-computers` | Devices → My devices |
| All assigned | Devices | `/technician` | Devices → All assigned |
| Add device | Devices (shortcut) | `/endpoints/enroll` | Devices → Add device (also header + Quick actions) |
| Unassigned | Devices | `/admin/unassigned` | Devices → Unassigned (Advanced; a tab of All devices) |
| Deploy agents | Devices | `/admin/deploy` | Devices → Deploy agents (Advanced; a tab of All devices) |
| Full agent | Devices | `/endpoints/full-agent` | Devices → Full agent (Advanced; a tab of All devices) |
| Agent migrations | Devices | `/endpoints/agent-migrations` | Devices → Agent migrations (Advanced; a tab of All devices) |
| Remote access readiness | Devices | `/endpoints/remote-readiness` | Remote support → Remote access readiness (Advanced; a tab of Sessions) |
| Managed sessions | Devices | `/endpoints/managed-sessions` | Remote support → Managed sessions (Advanced; a tab of Sessions) |
| Mobile devices | Devices | `/mobile-devices` | Devices → Mobile devices |
| Alerts | Alerts | `/alerts` | Monitoring → Alerts |
| False positives & rules | Alerts | `/alerts/quality` | Monitoring → False positives & rules (Advanced; a tab of Alerts) |
| Script library | Automation | `/automation/scripts` | Automation → Script library |
| Software catalog | Automation | `/automation/software` | Automation → Software catalog |
| Tasks | Automation | `/automation/tasks` | Automation → Tasks |
| Schedules | Automation | `/automation/schedules` | Automation → Schedules |
| Patching | Patching | `/patching` | Patching → Patch management |
| Backups | Backups | `/backups` | Monitoring → Backups |
| Sessions | Remote Support | `/sessions` | Remote support → Sessions |
| Quick Connect | Remote Support | `/quick-connect` | Remote support → Quick Connect |
| Support requests | Remote Support | `/support-requests` | Remote support → Support requests |
| Technician client | Remote Support | `/downloads` | Remote support → Technician client (Advanced; a tab of Sessions) |
| Patch compliance | Reports | `/reports/patch-compliance` | Reports → Patch compliance |
| Agent coverage | Reports | `/reports/agent-coverage` | Reports → Agent coverage |
| Alert frequency | Reports | `/reports/alert-frequency` | Reports → Alert frequency |
| Offline time | Reports | `/reports/offline-time` | Reports → Offline time (Advanced; a tab of every report) |
| Software compliance | Reports | `/reports/software-compliance` | Reports → Software compliance (Advanced; a tab of every report) |
| Warranty | Reports | `/reports/warranty` | Reports → Warranty (Advanced; a tab of every report) |
| Inventory counts (0.285) | New | `/reports/inventory-counts` | Reports → Inventory counts (Advanced; with View devices over the whole business) |
| Period summary (0.301) | New | `/reports/period-summary` | Reports → Period summary (Advanced; with View devices) |
| Scheduled reports | Reports | `/reports/schedules` | Reports → Scheduled reports (Advanced; a tab of every report) |
| Configuration | Settings | `/settings` | Administration → Settings |
| Users | Settings | `/users` | Administration → Users |
| Offboarding | Settings | `/offboarding` | Administration → Offboarding (Advanced; a tab of Settings) |
| Technician approvals | Settings | `/technician-approvals` | Administration → Technician approvals (Advanced; a tab of Settings) |
| Audit log | Settings | `/audit` | Security → Audit log |
| Businesses | Settings | `/businesses` | Devices → Customers |
| Technicians | Settings | `/admin/technicians` | Administration → Technicians |
| Access control | Settings | `/admin/access` | Security → Access control (Advanced; a tab of Containment) |
| Single sign-on | Settings | `/admin/sso` | Security → Single sign-on (Advanced; a tab of Containment) |
| Client updates | Settings | `/settings/client-updates` | Patching → Client updates (Advanced; a tab of Patch management) |
| Client rollouts | Settings | `/admin/rollouts` | Patching → Client rollouts (Advanced; a tab of Patch management) |
| Email | Settings | `/settings/email` | Administration → Integrations → Email (from 0.113 a tab of Settings and linked from Integrations, no menu row) |
| AI | Settings | `/settings/ai` | Administration → Integrations → AI (from 0.113 a tab of Settings and linked from Integrations, no menu row) |
| Warranty | Settings | `/settings/warranty` | Administration → Integrations → Warranty (from 0.113 a tab of Settings and linked from Integrations, no menu row) |
| Backups | Settings | `/settings/backups` | Administration → Integrations → Backup connections (from 0.113 a tab of Settings and linked from Integrations, no menu row) |
| Mobile devices | Settings | `/settings/mobile-devices` | Administration → Integrations → Mobile device setup (from 0.113 a tab of Settings and linked from Integrations, no menu row) |
| PSA / ticketing | Settings | `/settings/psa` | Administration → PSA / ticketing (Advanced; a tab of Settings) |
| Security | Settings | `/admin/security` | Security → Server security |
| System status | Settings | `/admin/status` | Administration → System status |
| Guided setup (0.96) | New | `/setup` | Administration → Guided setup |
| Design system (0.99) | New | `/admin/ux` | Ctrl+K → Design system (Platform Admin) |
| Security centre (0.105) | New | `/security` | Security → Security centre (Platform Admin) |
| Security & Compliance (0.123) | New | `/security/compliance` | Security → Security & Compliance (with `security:view`) |
| Security findings (0.123) | New | `/security/compliance/findings` | Security → Security findings (Advanced; a tab of Security & Compliance; with `security:view`) |
| Security exceptions (0.124) | New | `/security/compliance/exceptions` | Security → Security exceptions (Advanced; linked from Security findings; with `security:view`) |
| Security policies (0.127) | New | `/security/compliance/policies` | Security → Security policies (Advanced; linked from Security & Compliance and a device's Security tab; with `security:view`) |
| Application control (0.269) | New | `/security/compliance/application-control` | Security → Application control (Advanced; a tab of Security & Compliance; with `security:view`) |
| Vulnerabilities (0.125) | New | `/security/compliance/vulnerabilities` | Security → Vulnerabilities (Advanced; linked from Security & Compliance; with `security:view`) |
| Security webhooks (0.132) | New | `/security/compliance/webhooks` | Security → Security webhooks (Advanced; linked from Administration → Integrations; with `security:configure`) |
| Vulnerability feeds (0.125) | New | `/settings/security/vulnerability-feeds` | Administration → Vulnerability feeds (Advanced; linked from Vulnerabilities; Platform Admin) |
| Device health (0.106) | New | `/reports/endpoint-health` | Reports → Device health (Reports opens it) |
| Templates and presets (0.109) | New | `/settings/templates` | Ctrl+K → Templates and presets; linked from Settings and Monitoring policies |
| Integrations (0.113) | New | `/settings/integrations` | Administration → Integrations (a tab of Settings; Platform Admin) |
| Effective permissions (0.172) | New | `/admin/effective-permissions` | Administration → Effective permissions (Advanced; Platform Admin, and a Business Owner for their own customer) |
| Feature upgrades (0.247) | New | `/patching/feature-upgrades` | Patching → Feature upgrades (Advanced; a tab of Patch management; with View devices) |
| Event log search (0.265) | New | `/event-logs` | Monitoring → Event log search (with Read event logs) |
| Linux patching (0.258) | New | `/patching/linux` | Patching → Linux patching (Advanced; a tab of Patch management; with View devices) |
| Session recordings (0.262) | New | `/sessions/recordings` | Remote support → Session recordings (Advanced; a tab of Sessions; with View session recordings) |
| Possible duplicates (0.283) | New | `/endpoints/duplicates` | Devices → Possible duplicates (Advanced; with View devices) |
| Third-party updates (0.264) | New | `/patching/third-party` | Patching → Third-party updates (Advanced; a tab of Patch management; with View devices) |
| Remediation rules (0.266) | New | `/automation/remediation` | Automation → Remediation rules (with View devices) |
| Proxmox VE (0.275) | New | `/patching/proxmox` | Patching → Proxmox VE (Advanced; a tab of Patch management; with View devices) |
| Linux overview (0.277) | New | `/patching/linux/overview` | Patching → Linux overview (print view `/patching/linux/report`; Advanced; a tab of Patch management; with View devices) |
| Updates | Settings | `/about` | Administration → Updates (others: profile menu → About) |
| Security features | Settings → Security tab | `/settings/security/features` | Security → Security features (Advanced; a tab of Containment) |
| Remote access (0.162) | New | `/settings/security/remote-access` | Security → Remote access (Advanced; a tab of Containment; linked from Settings → Security and a device's Remote access readiness card) |
| Technician access | Settings → Security tab | `/settings/security/technician-access` | Security → Technician access (Advanced; a tab of Containment) |
| Containment | Settings → Security tab | `/settings/security/containment` | Security → Containment |
| Update signing | Settings → Security tab | `/settings/security/update-signing` | Administration → Update signing (Advanced; a tab of Updates for a Platform Admin) |
| Monitoring policies | Settings → Monitoring & API tab | `/settings/monitoring` | Monitoring → Monitoring policies |
| API keys | Settings → Monitoring & API tab | `/settings/api-keys` | Administration → API keys (Advanced; a tab of Settings) |
| Branding | Settings → Branding tab | `/settings/branding` | Administration → Branding (Advanced; a tab of Settings) |
| My Account | Sidebar footer | `/account` | Profile menu → My account (Account & help) |
| Help & docs | Sidebar footer | `/help` | Header → Help (Account & help) |
| About | Sidebar footer | `/about` | Profile menu → About; Administration → Updates for a Platform Admin |

The **Settings** page keeps its tabs (General, Security pages, Confirm it is
you, Monitoring & API, Quick Connect, RustDesk, Branding, Network / ports).
Its *Access Control* tab is gone: it was a tab that left the page
(UX_AUDIT.md F-13). Access control is in the Security group.

## Wording (0.87.1)

The menu already said *Customers* and *Devices* in 0.87; from 0.87.1 the pages
say it too (UX_ROADMAP.md P1-1). Nothing in this table changed: the *Was*
column keeps the old names, because that is what someone looking for a page
remembers.

| You may remember | It says now |
|---|---|
| Business, businesses | Customer, customers |
| Computer, endpoint | Device |
| Awaiting approval, Waiting for approval | Pending approval |
| *Settings → Security → Containment* (and the other Security pages) | *Security → Containment* |
| *Settings → Monitoring* | *Monitoring → Monitoring policies* |
| *Settings → Client updates*, *Client rollouts* | *Patching → Client updates*, *Client rollouts* |
| *Settings → Warranty*, *Backups*, *API keys*, *Email*, *AI*, *PSA / ticketing*, *System status* | *Administration → …* (*Backups* is *Backup connections*) |
| *Admin → Security* | *Security → Server security* |
| *Remote Support → …* | *Remote support → …* |

The role names *Business Owner* and *Business User* are unchanged, and so are
URLs, API fields and codes (`/businesses`, `/endpoints`, `businessId`,
`computers:view`). The words, and what was kept and why, are in
[UI_DESIGN_SYSTEM.md](UI_DESIGN_SYSTEM.md#words).

## Shared wording with ClientSt0r (0.173)

From 0.173 the console follows the shared MSPZero wording at the commit
recorded in [docs/ux/CLIENTST0R_HANDOFF.md](ux/CLIENTST0R_HANDOFF.md). No URL
changed. The full list is in the 0.173 changelog entry.

| You may remember | It says now |
|---|---|
| *Every customer* (the Backups filter) | *All customers*, as every other customer filter and the customer selector |
| *Business* (Mobile device setup's enrollment forms) | *Customer* |
| *Paired applications* (Administration → Integrations) | *Ticket integration pairings* (contract §2: a ticket-rmm-v1 pairing) |
| *Paused*, *Not known* (a peer's capabilities) | One badge per connection: *Connected*, *Degraded*, *Offline*, *Action needed*, *Security Blocked*, or *Status unknown*, with the time it was read |

## Deep links other applications use (0.173)

These addresses are built by another application, or by Rem0te for one, and
must keep working. Each one opens the page with the person's own Rem0te
sign-in, and the page checks access itself: a link is a hint, never a grant
(CROSS_APP_UX_CONTRACT.md §4.2). None carries a token, a user or a role.
`unit-nav-model.mjs` checks that each page exists.

| Object | Address | Built by | Page |
|---|---|---|---|
| Device | `/endpoints/{id}` | ClientSt0r's console link (`{site root}/endpoints/{external_id}`), and Rem0te's own tickets and emails | app/(app)/endpoints/[id] |
| Customer | `/businesses/{id}` | Rem0te (Integrations' mapping table); proposed for CX-1 `ui_links.customer` | app/(app)/businesses/[id] |
| Remote launch | `/integration-launch/{id}` | Rem0te, for a revision 3 launch link (P6) | app/(app)/integration-launch/[id] |

The general form, target-owned templates in discovery (CX-1) and context
parameters (CX-2), is a proposal in
[INTEGRATION_COORDINATION.md](../INTEGRATION_COORDINATION.md) §12 and is not
built: Rem0te reads no `ctx_*` parameter.

## Moved out of the sidebar footer

| Was | Now |
|---|---|
| Theme (light ↔ dark toggle) | Profile menu → Theme: Light, Dark or **Match system** (UX_AUDIT.md F-8: the toggle could never get back to System) |
| Support Rem0te menu | Profile menu, for the MSP's staff only (owner decision 2) |
| Sign out | Profile menu → Sign out |
| Version line | Still at the bottom of the sidebar |
| Business switcher (technicians) | Header → customer selector |

## The device page

The fifteen tabs are seven groups now: **Overview** (Overview, Performance),
**Health** (Monitoring, Event logs), **Software & updates** (Software,
Patches), **System** (Processes, Services, Network), **Tools** (Diagnostics,
Actions), **Remote** (Terminal, Files, Chat) and **History**. Every
`?tab=` link still works, including the pre-0.31 values. A **Terminal**
button sits beside Connect.

## For scripts and tests

- `[data-nav="<group>"]` is now a group's toggle button (or the link, for
  a one-entry group such as Dashboard); entries are `a[data-nav-item="<href>"]`.
- `nav-shortcut-devices`, `brand-header`, `nav-drawer`, `nav-drawer-trigger`,
  `global-search-trigger` and every `tab-<id>` are unchanged.
- A device tab outside the open group is opened by clicking its group,
  `[data-tabs~="<id>"]`, first.
