# Event log search

**Monitoring → Event log search** (`/event-logs`, from 0.265) searches Windows
event records across every device you can read event logs on, in one place.
It needs the **Read event logs** permission (`computers:event_logs`), the
same one a device's *Event logs* tab needs.

## What is searched, and what is not

The search covers what the server stores, and nothing else:

| Stored by | What it is | How long it is kept |
|---|---|---|
| **Collected** | From 0.316: every event a device forwarded because its customer turned on *event log collection* (below), at the logs and levels the customer's policy names. Security log text is redacted on the device and again on the server; such a row says *Redacted*. | 30 days, and up to the customer's size cap (oldest dropped first). |
| **Monitor match** | Every event an event-log monitor received ([monitoring.md](monitoring.md), *Event log match*): each distinct event once per device and monitor, with its newest sample (at most 300 characters; Security log text redacted from 0.321), how often it was seen and when it was first and last seen. Events the classifier judged harmless are included, even though they never raised an alert. | As long as the device and the monitor exist. |
| **Fetch** | The events a technician fetched on a device's *Event logs* tab ([inventory.md](inventory.md)); a Security page is redacted from 0.321. Two fetches of the same hours show each event once. | The agent-command retention window (90 days by default; the newest page per device always). |

An event that was not collected, matched by a monitor or fetched is **not on
the server and cannot be found here**. The page and the API say so in the same
sentence. To make an event searchable, turn on collection for its log and
level, add an event-log monitor that matches it, or fetch it on the device's
tab.

Event logs are Windows-only; Linux and macOS devices have none to search.

## Event log collection

From 0.316 a customer can have its Windows devices forward whole event logs
here (the owner's decision of 2026-12-28):

- **Off by default.** Each customer turns it on, on the card at the top of
  this page. Until then devices forward nothing.
- **A policy chooses what is forwarded**: which logs and which levels. A new
  policy proposes Application and System at Critical, Error and Warning.
  Anything else a device sends is refused and counted.
- **The Security log only when the policy names it.** Its text is redacted on
  the device and again on the server: account, domain, security ID, logon ID,
  workstation and address values, e-mail and IPv4 addresses, domain SIDs,
  profile paths, long tokens and anything written as a password or key. What
  the event was (a logon, its type) stays searchable. From 0.321 (the owner's
  decision of 2026-12-29) technicians now see redacted Security log text in
  event-monitor samples and alerts and in pages fetched on the *Event logs*
  tab too, redacted the same way on the device and the server. Text stored
  before 0.321 is not rewritten.
- **Bounded on the device.** At each check-in the agent reads, oldest first,
  from where the server says it stopped (the last 24 hours the first time),
  and sends at most 500 events and the policy's cap (16 to 512 KB) within 20
  seconds. The rest waits for the next check-in. It never changes a log.
- **Bounded on the server.** Kept 30 days. Above the customer's size cap
  (`EVENT_COLLECT_CUSTOMER_MAX_MB`, 512 MiB by default) the oldest are dropped
  first; the card counts what was dropped, expired and refused. The sweep
  deletes collected events only, never an audit record.
- **Audited.** Turning it on or off and every policy change is recorded
  (*EVENT_COLLECTION_ENABLED*, *_DISABLED*, *_POLICY_CHANGED*, before and
  after) and needs Read event logs plus a Business Owner, Configure
  monitoring for the whole customer, or the MSP. An API key cannot. From 0.321
  a change asks you to confirm it is you (*Event log collection* under
  *Confirm it is you*; from 0.322 on by default on a new installation, kept
  as it was on an upgrade); reading it never does.
- **Off again** stops forwarding; what was collected stays until it expires.

Security notes: [security-invariants.md](security-invariants.md) §327. No
real Windows computer has forwarded a log yet; every test is simulated.

## Filters

| Filter | Notes |
|---|---|
| Customer | A Platform Admin can search every customer or pick one; everyone else searches their own. |
| Device, site, device group, tag | A rule (dynamic) group's members are computed at the moment of the search, as policies compute them. A rule group that picks devices by their alerts cannot be used here (*GROUP_NOT_SEARCHABLE*). |
| Log | Application, System, Security, Setup, Windows PowerShell. |
| Level | Critical, Error, Warning, Information (Windows level 4, and level 0, which is what most Security log entries are), Verbose. |
| Source (provider) | Part of the provider's name, any case. |
| Event ID | An exact number. |
| Time range | Last 24 hours to last 90 days in the console; the API takes any `from`/`to` up to 400 days apart, 7 days by default. A monitor event counts when the span between its first and last sighting overlaps the range; a collected or fetched event when it happened inside it. |
| Text | 2 to 200 characters, matched anywhere in the message or provider, any case. `%` and `_` are ordinary characters. |
| Stored by | Collected, Monitor match, Fetch, or any of them. |

Results are newest first, 50 a page (200 at most through the API).

## Who sees what

Exactly the devices the device list shows you, narrowed to those you may read
event logs on:

- a **Business Owner** sees every device of their customer;
- a **Business User** with Read event logs sees only the devices granted to
  them and the company-wide ones;
- a **technician** sees only the devices of assignments that carry Read event
  logs;
- another customer's id is refused, and another customer's group is the same
  *not found* as a group that does not exist;
- archived devices are never searched.

A search over more than 10,000 devices is refused (*TOO_MANY_DEVICES*): pick a
customer, site or group.

## Export

**Export CSV** and **Export JSON** download every row that matches, not just
the page. An export of more than 10,000 events is refused
(*EXPORT_TOO_LARGE*), never cut short: narrow the search and export again.
Each export is recorded in the audit log (*REPORT_EXPORTED*) before it is sent,
with the filters as ids and fixed values; text, provider and tag filters are
recorded only as used or not, never their words. Event text came from the
device, so every CSV cell that a spreadsheet would read as a formula is
neutralised.

## Every search is recorded

Each search, and each page of one, is recorded in the audit log as
*EVENT_LOG_SEARCHED* before its results are sent: who searched, the customer,
how many events and devices it covered, the page, and the filters as ids and
fixed values. As with exports, text, provider and tag filters are recorded only
as used or not, never their words. If the record cannot be written the search
is refused (*AUDIT_UNAVAILABLE*) rather than answered unrecorded.

## API

```
GET /api/v1/event-logs/search?customerId=&siteId=&endpointId=&groupId=&tag=&source=collected,monitored,fetched
    &log=System,Security&level=error,critical&provider=&eventId=&text=&from=&to=&page=&pageSize=
GET /api/v1/event-logs/search/export?…same filters…&format=csv|json
GET /api/v1/event-logs/collection?customerId=
PUT /api/v1/event-logs/collection   {"customerId", "enabled", "logs": [...], "levels": [0-5...], "maxBatchKb": 16-512}
```

Both need `computers:event_logs`. The search is limited to 60 requests a
minute and the export to 10. An unknown value in any filter is a 400
(*BAD_FILTER*), never widened into a default. The collection routes need
`computers:event_logs` too; the `PUT` also needs the monitoring configuration
reach, is limited to 10 a minute and refuses an unknown field, log or level
(*BAD_POLICY*). Devices post their batches to `POST /api/v1/enrollment/event-collect`
with their device secret. Security notes:
[security-invariants.md](security-invariants.md) §268, §327, §337 and §338.
