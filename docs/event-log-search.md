# Event log search

**Monitoring → Event log search** (`/event-logs`, from 0.265) searches Windows
event records across every device you can read event logs on, in one place.
It needs the **Read event logs** permission (`computers:event_logs`), the
same one a device's *Event logs* tab needs.

## What is searched, and what is not

**Rem0te does not collect whole event logs.** The search covers only what the
server already stores:

| Stored by | What it is | How long it is kept |
|---|---|---|
| **Monitor** | Every event an event-log monitor received ([monitoring.md](monitoring.md), *Event log match*): each distinct event once per device and monitor, with its newest sample (the message as the agent sent it, at most 300 characters), how often it was seen and when it was first and last seen. Events the classifier judged harmless are included, even though they never raised an alert. | As long as the device and the monitor exist. |
| **Fetched page** | The events a technician fetched on a device's *Event logs* tab ([inventory.md](inventory.md)). Two fetches of the same hours show each event once. | The agent-command retention window (90 days by default; the newest page per device always). |

An event that no monitor matched and nobody fetched is **not on the server and
cannot be found here**. The page and the API say so in the same sentence. To
make an event searchable, add an event-log monitor that matches it (by log,
event id, level or provider) or fetch it on the device's tab. Forwarding whole
logs to the server is not built (roadmap `mon.event-log-collection`).

Event logs are Windows-only; Linux and macOS devices have none to search.

## Filters

| Filter | Notes |
|---|---|
| Customer | A Platform Admin can search every customer or pick one; everyone else searches their own. |
| Device, site, device group, tag | A rule (dynamic) group's members are computed at the moment of the search, as policies compute them. A rule group that picks devices by their alerts cannot be used here (*GROUP_NOT_SEARCHABLE*). |
| Log | Application, System, Security, Setup, Windows PowerShell. |
| Level | Critical, Error, Warning, Information (Windows level 4, and level 0, which is what most Security log entries are), Verbose. |
| Source (provider) | Part of the provider's name, any case. |
| Event ID | An exact number. |
| Time range | Last 24 hours to last 90 days in the console; the API takes any `from`/`to` up to 400 days apart, 7 days by default. A monitor event counts when the span between its first and last sighting overlaps the range; a fetched event when it happened inside it. |
| Text | 2 to 200 characters, matched anywhere in the message or provider, any case. `%` and `_` are ordinary characters. |
| Stored by | Monitor, Fetched page, or both. |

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
GET /api/v1/event-logs/search?customerId=&siteId=&endpointId=&groupId=&tag=&source=monitored,fetched
    &log=System,Security&level=error,critical&provider=&eventId=&text=&from=&to=&page=&pageSize=
GET /api/v1/event-logs/search/export?…same filters…&format=csv|json
```

Both need `computers:event_logs`. The search is limited to 60 requests a
minute and the export to 10. An unknown value in any filter is a 400
(*BAD_FILTER*), never widened into a default. Security notes:
[security-invariants.md](security-invariants.md) §268.
