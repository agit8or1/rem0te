# Reports

**Reports** (in the menu from 0.32) answer four questions over a customer, a site and a period, from data
Rem0te really stores. Nothing on these pages is estimated, sampled or filled in: a figure with no evidence
behind it says *No data*, and an empty report says what is missing.

| Report | Answers | Needs |
|---|---|---|
| **Device health** (0.106) | One state per device, from reporting, agent, updates, disk space and open alerts; *Reports* opens it | View devices (alerts count only with monitoring:alerts) |
| **Patch compliance** | Which devices are up to date with Windows Update, per customer and site, and which have no current scan | View devices |
| **Agent coverage** | Which agent each device runs and at what version; devices without a device secret; devices not heard from in N days; non-Windows devices with no inventory | View devices |
| **Alert frequency** | How many alerts each customer, site, device and monitor type raised in a period, and how long they took to resolve | monitoring:alerts |
| **Offline time** | How long devices were unreachable, from the offline episodes the Offline monitor recorded | monitoring:alerts |
| **Software compliance** (0.34) | For each software catalog entry, how many Windows devices are compliant, outdated, missing or unknown | View devices |

Each report shows only what you can already see elsewhere:

- **Devices** are the ones on your device list: a Business User sees only the devices granted to them (and
  company-wide ones), a technician only their assignment's.
- **Alerts** are the ones on your Alerts page, and in addition only on devices you can see. A site outage
  alert, which belongs to no device, is in an owner's or technician's report but never a Business User's.
- Archived and not-yet-enrolled devices are not counted, as on the dashboard. Alerts raised on a device that
  was archived later are still counted in alert frequency: they happened.
- A customer you cannot address is refused (403), never answered with an empty report.

Filters: **Customer** (a Platform Admin, or anyone who works in several), **Site**, and for the alert reports a
**Period** (24 hours, 7, 30, 90 or 365 days). Agent coverage has its own *Not heard from in* choice (1 to 90
days). The filters stay in the address bar, so a report can be bookmarked; whoever opens the link sees it with
their own permissions.

![Reports, on Patch compliance](screenshots/guide/reports.png)

1. **The reports** — one tab each.
2. **Offline time** — the one the next screenshot opens.
3. **Customer** — then Site; the filters stay in the address bar.
4. **Export CSV** — the report as on screen, with the same visibility.
5. **The totals** — each a count of devices, with *No data* where there is no scan to count from.

## Device health

*Reports* opens on this report, and **Export CSV** is one click from there. Each device gets one state,
decided by the server (`apps/api/src/reports/endpoint-health.ts`) from what it stores:

| State | When |
|---|---|
| **Unhealthy** | An open critical alert; the system disk under 5% free; not heard from for the *Not heard from in* period (7 days by default) |
| **Needs attention** | No heartbeat in the last 30 minutes; updates waiting or a Windows Update scan out of date; a restart pending; an open warning alert; the system disk under 10% free (the recommended monitor's threshold); no agent |
| **Unknown** | Nothing above, but a fact is missing: never reported, a Windows device with no scan, disk space not reported, or alerts you may not read |
| **Healthy** | Every fact present, and none of the above |

- **A missing fact is never healthy.** Without monitoring:alerts the alert counts are *not visible*, so no
  device can be Healthy for you, and the export says *not visible* rather than 0.
- Open means open or acknowledged, as on the Alerts page. Informational alerts are not a reason.
- Linux and macOS devices have no Windows Update scan to have, so updates are not judged for them.
- The page lists the devices that are not healthy, worst first, with every reason in words. The export has
  every device, healthy ones too.
- It cannot be scheduled yet; the other device reports can.

## Patch compliance

The definition is the dashboard's, from the same code (`apps/api/src/patching/compliance.ts`), so the two
cannot disagree:

> A device is **up to date** when its latest Windows Update scan is under **36 hours** old and lists no pending
> updates. **Compliance** counts only devices with such a scan; **coverage** is how many devices have one.

So a device with a stale scan or none at all is a **coverage gap**: it is not counted as compliant or as
non-compliant, because nothing current is known about it. Per customer and per site the report shows devices,
compliance, up to date over fresh scans, devices needing updates, coverage, stale scans, no scan, and restarts
pending (from fresh scans). *No scan* includes devices that are not Windows, which have no Windows Update to
scan; the report says how many.

The scan is the signed agent's patch scan when there is one, otherwise the standard agent's 12-hourly update
scan. Both are read-only evidence; see [Staged patching](staged-patching.md) and the device's *Patches* tab.

Below the tables, every device that is not up to date (needing updates first, then stale scans, then no scan)
links to its Patches tab.

## Agent coverage

- **Agent type and version.** *Signed*: the agent reports the signed update channel. *Standard*: it reports an
  agent version on the standard channel. *No agent report*: no agent has ever reported a version (a
  RustDesk-only machine, or one that never checked in). The same definition as the device list's Agent column.
- **No device secret.** The installer generates a secret per device and the server binds it. Without one, the
  heartbeat is accepted as "online" but nothing it reports is written, and no credential rotation is handed to
  it. The report tells *not bound* apart from *no RustDesk record at all*. It never shows the secret or its
  hash.
- **Not heard from in N days.** No heartbeat in that long, or never. Oldest first.
- **Non-Windows with no inventory.** Devices whose platform is not Windows (or was never reported) that have
  never sent an inventory pass. The read-only Linux (0.32) and macOS (0.33) agents send one, so this is now the
  Linux and macOS devices installed before their agent existed (or a Mac installed without `sudo`), and
  anything else that registered once; re-running the installer on them adds the agent.

### Services by customer (0.286)

Under the agent figures, the report lists what each customer's devices (the
ones you can see) are covered by: agent type, how many have a signed agent or
Linux worker that offers approved actions, patch policy (named live by a
policy, or excluded), devices with a linked backup, local administrator
password policy and escrowed passwords, the customer's own and the global
monitor rules, MDM connectors and mobile devices, session recording (the
customer's own mode, or the MSP default it inherits) and automatic
remediation. A setting with no row is *Not configured*, never *Off*. These are
counts and settings: never a price, an eligibility decision or a figure for an
invoice (ClientSt0r owns quoting and billing). The roll-up is counted in the
database over the same visible devices as the rest of the report.

From 0.297.1 the customer-wide settings (monitor rules, MDM, session
recording, LAPS policy and automatic remediation) are shown only to someone
who can see **every** device of that customer: a Platform Admin, its Business
Owner, or a technician assigned to the whole customer. A technician assigned
to some of its devices, or a Business User with limited access, sees the
device counts for their own devices and *Not shown* for those settings. The
server leaves them out of its answer; the page does not hide them.

## Alert frequency

An alert counts in the period it was **first raised**. A repeat of the same open problem is the same alert (its
*occurrences* go up), so this counts problems, not readings. A site outage and each device's offline alert
grouped under it are each counted.

Per customer, site, device and monitor type: alerts raised, by severity, still open, resolved, and **time to
resolve**, from first raised to resolved (by the monitor reading normal again or by a person). Alerts still
open are not in the time. The median, mean and longest are shown; read the median, because one alert left open
over a weekend moves the mean a long way. Alerts raised in a maintenance window are counted and marked.

## Offline time

`isOnline` on a device is a flag the staleness sweep overwrites. It keeps no history, so it cannot be turned
into a time series and the report does not try. What is recorded is the **Offline monitor's alerts**: each
stores the device's last heartbeat before the silence, when the monitor noticed, and when it cleared because
the device reconnected. Offline time is measured from those:

- an episode runs from the **last heartbeat** before the silence to the moment the device **reconnected**,
  or to now if it has not;
- the part outside the chosen period is not counted;
- if a person resolved the alert while the device was still silent, the monitor raised a new one; the two
  overlap and are counted once;
- an alert closed because the monitor stopped applying (it was switched off, or the device was retired) is
  measured to the close and marked *closed without reconnecting*: the device may still have been offline.

What this cannot tell you, and why there is **no availability percentage**:

- Only devices with an enabled Offline monitor have records. The report lists which visible devices have
  one **today**; it cannot say which had one last month, because monitor settings keep no history.
- Only silences longer than the monitor's threshold (15 minutes by default) are recorded.
- Records begin with the oldest offline alert in view; the report says when.

An availability percentage needs the time each device was monitored, which is not recorded, so any
percentage would be invented. From 0.284 that time *is* recorded, from then on, for the
[period summary](#period-summary-0284): see below. This report is unchanged.

## How far back the alert reports can see

Resolved alerts are deleted `RETENTION_ALERT_DAYS` (default 400) days after they were resolved
([data-retention.md](data-retention.md)). Every alert first raised inside that many days is still stored, so with the
default the 365-day period is complete. If the setting is lower than the period you choose, Alert frequency and
Offline time say so above the report, and say how many days they cover. Patch compliance and agent coverage
read each device's current record, which retention never removes, and have no window.

## Software compliance

Per [software catalog](software-deployment.md) entry, over the Windows devices it applies to (a customer's entries
over that customer's devices, global entries over every device you can see), from the newest evidence:

- the inventory's installed-software list, for a **display name** detection rule only; the inventory carries no
  uninstall key names or file versions, so the other two rules are never answered from it;
- the detection the device reported when a software plan ran there (before, after, or at a timeout), for any
  rule, counted only for the same package under the same rule.

| State | Means |
|---|---|
| **Compliant** | The detection rule holds |
| **Outdated** | Found, at a version the rule does not accept |
| **Missing** | Not found |
| **Unknown** | No evidence, or none newer than 14 days (counted separately as *stale*) |

Unknown is never folded into compliant or missing. A rule nothing has evidence for is honestly all unknown. The page
shows the totals, each entry's counts, how many visible devices are not Windows (and so not counted), and the
devices needing attention (outdated, then missing, then unknown). The export has one row per entry and device.

![Offline time over 30 days](screenshots/guide/reports-offline.png)

1. **The filters** — customer, site and period.
2. **By site** — devices, episodes and time offline; *By device* below it lists each device, its longest
   episode and when it last went offline.
3. **Export CSV** — the report as on screen.

## Exporting

Every report has **Export CSV**. The export is the whole report as rows (one per device for patch compliance
and agent coverage, one per alert raised in the period for alert frequency, one per device with offline time)
with the same scoping and filters as the page.

- Capped at **10,000 rows**. A larger report is refused with a request to narrow it; it is never silently cut.
- Cells a spreadsheet would read as a formula (starting `=`, `+`, `-`, `@`, tab or carriage return) are
  prefixed with an apostrophe. Device names, hostnames and alert titles come from the devices, so this matters.
- Each export is written to the audit log as **`REPORT_EXPORTED`** (who, which customer, which report, how many
  rows and with which filters) *before* the file is sent. If the audit log cannot be written, the export is
  refused.

## Scheduled reports

From 0.34 any report can be emailed weekly or monthly to confirmed addresses, with a link and optionally this
same CSV export (same row cap, same `REPORT_EXPORTED` audit row, naming the schedule). It is computed with the
schedule owner's access when it is sent, and fails closed if they have lost it. See
[Email and scheduled reports](email.md).

**Deliveries (0.174).** Each schedule has **Deliveries**: its last 20 runs, each as one outcome in words (sent,
partly sent, held by a pause, too large to export, no confirmed recipient, outbound mail off, the mail server
refused, the owner lost access, interrupted, missed), with the export's own code where there is one, and whether
the current and next periods are already claimed. It only reads. A Platform Admin or someone who may set the
schedule up sees which (masked) addresses each outcome was for and the recipient list; anyone else in the
customer who can read the report sees the outcomes and counts, with no address.

The Security & Compliance Center's exports can be scheduled the same way, as CSV or JSON: findings, device scores,
the vulnerability lists, the third-party possible matches and (0.251) application end of support. See
[Security reports](security-reports.md#scheduling-one-reports--scheduled-reports).

From 0.35 each schedulable report (patch compliance, agent coverage, alert frequency, offline time) has
**Schedule this report** beside *Export CSV*. It opens *Reports → Scheduled reports* with the form prefilled:
the report, its customer (a site implies its customer), its site, and *silent days* for agent coverage. A
schedule covers the last 7 days (weekly) or 30 days (monthly), so a report open on another period says so and
picks the nearer. The link is shown only to those who may own a schedule — a Platform Admin, or a Customer
Owner in their own right — the same rule the API applies; software compliance cannot be scheduled and has no
link.

## Saved filters (0.174)

Each report's filter bar (and the Security & Compliance Center's findings page) has **Saved filters**: pick one to
fill the filters, or **Save filter** to keep the current ones under a name.

- **Yours, or the customer's.** A filter is yours unless you share it with the customer. Sharing is for a
  Platform Admin or that customer's Business Owner; a shared filter is offered to everyone in the customer who can
  read the report, and only its owner, the Business Owner or a Platform Admin can delete it.
- **Only the report's own filters.** A filter keeps the keys its report takes (site, period, silent days; for
  findings the status, severity, category and control), each checked by the report's own rules when it is saved.
  A site must be the filter's own customer's. A filter is never a permission: opening one runs the report as you,
  with your access.
- **Limits.** 50 filters per person, 100 shared per customer, one name per report. Saving and deleting are in the
  audit log as `SAVED_REPORT_FILTER_CHANGED` (the report, the keys and who; never the name). The schedule form can
  fill its filters from one.

## From a figure to the devices (0.174)

On Patch compliance, Agent coverage and Warranty, a figure links to **Devices** with exactly the computers it
counts: the same customer and site, the report's own rule (worked out by the same database query that counted
it), and your own access. The device list says *From a report: …* and offers **Show every device**; any other
filter only narrows it further. A drill-down is a link, never a saved view or a group rule.

From 0.182 the other four device reports link too, and so do the two 0.174 figures that did not (Patch
compliance's *Coverage*, which opens the devices with a fresh scan, and Agent coverage's *Devices*). The list asks
the report itself which computers a figure counts, as you, with the link's customer, site and window, and keeps
only devices it would show you anyway; neither side can widen the other.

- **Device health.** Each state and each reason in *Why devices are not healthy* opens its devices, judged with
  the open alerts *you* may see. Without the *View alerts* permission no device is Healthy (alerts not visible),
  on the report and on the list alike.
- **Alert frequency** and **Offline time** count alerts, minutes and episodes, not devices. Their figures are
  not links; the *N devices* link under each one is, and N is the server's own count of the computers behind it
  (an alert on a retired computer, or a site-wide outage, names no device you can open). *Devices with an alert
  raised in this period* links critical, warning and information separately. Monitored and not monitored are
  as of now. These links need the *View alerts* permission, as the reports do. *Median time to resolve* and
  *Resolved by* are times and alert counts and have no device link.
- **Software compliance.** The four figures count catalog entry × device pairs; the *N devices* link under each
  opens the devices with any entry in that state. In *By catalog entry* each count is already a number of
  devices and opens that entry's devices in that state.

## Period summary (0.284)

One customer's figures over a period, as data: what a quarterly review, an assessment or an asset history
starts from. There is no layout, score or verdict, and nothing is sent anywhere.

`GET /api/v1/reports/period-summary?businessId=…&from=YYYY-MM-DD&to=YYYY-MM-DD` (whole UTC days, both
included, at most 400; with no dates, the last 30 whole days). `…/export.json` is the same as a file, recorded
in the audit log (`REPORT_EXPORTED`) before it is sent. It needs *View devices*. A Business Owner or a
customer's user reads their own customer; a Platform Admin names one (a summary is always one customer's). It
can be **scheduled** weekly or monthly as a JSON attachment, for one customer and no site: it covers the 7 or
30 whole days before it is sent.

Two histories are kept for it from 0.284 on (there is no backfill: earlier days are unknown):

- **Patch compliance per day.** The score sweep writes one row per device per UTC day beside the daily
  scores: *compliant* (a fresh Windows Update scan listing nothing pending, or a Linux scan with no security
  update pending and everything known), *not compliant*, or *unknown* (no scan, a stale or failed scan, an
  update whose security is not known, or macOS, which reports no patch evidence). **Unknown is never
  compliant.**
- **Availability per day.** Every minute the staleness sweep marks devices offline, it also credits each
  device one minute as *online*, *agent silent* or *offline* (the console's own three words). The minutes it
  observed are the row's coverage. **A minute nobody observed is unknown, never online**, and a day with no
  row is a day nobody observed.

Both are kept 400 days. Every figure has the same five fields:

| Field | Meaning |
|---|---|
| `source` | where it came from (`staleness_sweep`, `patch_history`, `security_scores`, `security_findings`, `warranty`, `os_servicing`, `monitor_alerts`, `support_sessions`, `auto_remediation`, `monitor_rules`, `endpoints`) |
| `observed_at` | the newest evidence behind it |
| `completeness_percent` | how much of what it covers is known (never over 100) |
| `unknown` | how much is not known (minutes, device-days or devices) |
| `values` | the numbers, each named |

The figures: **device counts** (active now, by platform, enrolled in the period), **availability minutes**
(online, agent silent, offline, observed, unobserved, and online as a share of *observed* minutes only),
**patch compliance** (device-days compliant, not compliant, unknown and unobserved, and compliant as a share of
*known* days only), **security** and **health score bands** (each device's newest daily band in the period),
**encryption coverage**, **warranty** and **end of support** (as they stand now), **alerts by kind** (with the
devices that had two or more of one kind), **remote support** (sessions, and only measured minutes),
**remediation outcomes** and **monitoring coverage**. A `series` gives availability and patch compliance for
each day; a day nobody observed shows 0 observed of its expected minutes.

A figure needs the permission of its data: alerts need *View alerts*, remote support the session history,
security bands and encryption the Security & Compliance Center. Without it the figure is left out with the
reason (`included: false`), never shown as zero. History rows belong to the customer the device had that day,
and only devices you can see now are read, so one customer's history never appears in another's summary.
A device archived on or after the period's first day counts in the history figures up to its archiving
(`retired_in_period`, `retired_since_period`), not in figures as they stand now (0.305).

**In the console (0.301).** *Reports → Period summary* draws it, read-only: choose the customer (a Platform
Admin, or a technician assigned to several) and a period (both dates, or neither for the last 30 whole days).
Four headline tiles (active devices, online as a share of observed minutes, compliant as a share of known
days, alerts raised), one stacked column a day for availability and for patch compliance (point at a day, or
focus the chart and use the arrow keys, for its numbers; each chart has its table), and every figure with its
source, completeness, unknowns and newest evidence. A figure left out says why. *Export JSON* is the same
audited file as the API's.

## Not done

- **Availability before 0.284**: see above; the period summary has it from 0.284 on.
- **Trends over time** for the other reports (agent versions are still stored as the latest value). Patch
  compliance and availability have a daily history from 0.284 (the period summary).

## API

`GET /api/v1/reports/{endpoint-health|patch-compliance|agent-coverage|alert-frequency|offline-time|software-compliance}` and the same path with
`/export.csv`, taking `businessId`, `siteId`, `days` (1, 7, 30, 90, 365) and `silentDays` (1, 3, 7, 14, 30,
90). Other values are a 400. See the [API reference](API-REFERENCE.md).

0.284: `GET /api/v1/reports/period-summary` and `/export.json`, taking `businessId`, `from` and `to`; see
[Period summary](#period-summary-0284).

0.174: `GET/POST /api/v1/reports/saved-filters`, `DELETE /api/v1/reports/saved-filters/{id}`,
`GET /api/v1/reports/schedules/{id}/deliveries`, and `drill` (with `drillDays` for silent agents) on
`GET /api/v1/endpoints/list`.

0.182: `drill` also takes `health.*`, `alerts.*`, `offline.*`, `software.*`, `patch.fresh` and `agent.all`;
`drillDays` goes with every drill that has a window (the silent days for `agent.silent` and `health.*`, the period
for `alerts.*`, `offline.recorded` and `offline.still_offline`), and `drillEntry` (a catalog entry id) only with
`software.*`. Anything else is a 400. The alert frequency and offline time reports carry `drills`, each link's
device count (null without *View devices*); software compliance carries `drills` too.
