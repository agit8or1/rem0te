# Data retention

*Added in 0.34.* Before 0.34 nothing that grows was ever pruned: commands, inventory changes, alerts and
diagnostics accumulated at about 1.3 MB per device per year ([server-sizing.md](server-sizing.md)). The
**retention sweep** now ages out operational history and transient rows on a schedule. The audit log is never
pruned.

Every table that grows with time falls into one of three kinds:

- **Evidence** is kept for ever. Retention never deletes or changes it.
- **Operational history** ages out after a window you can configure.
- **Transient** rows only mean something until they expire, and are removed some time after that.

**Administration → System status → Data retention** (Platform Admin only) lists each table with its real row count,
its oldest row, its window and what removes it. The counts are taken when the page loads and are cached for a
minute. The refresh button recounts.

## What is kept, and for how long

| Data | Kind | Kept (default) | Variable (min – max) | Never removed |
|---|---|---|---|---|
| Audit log (`ActivityLog`) and its checkpoints (`AuditCheckpoint`) | Evidence | For ever | — | Everything: see *The audit log* |
| Approved actions, patch deployments, remote sessions, security alerts | Evidence | For ever | — | Everything |
| Agent commands (`EndpointCommand`: inventory, update scan, event-log query) | History | 90 days after they were requested | `RETENTION_COMMAND_DAYS` (7 – 3650) | Pending and dispatched commands; the newest command of each type per device, and the newest that succeeded |
| Diagnostic runs (`DiagnosticRun`, including the Processes/Services/Network snapshots) | History | 90 days after they were requested | `RETENTION_DIAGNOSTIC_DAYS` (7 – 3650) | Runs not finished; the newest run of each diagnostic per device, and the newest that completed. *Automatic* snapshot runs (0.35, no requester) are also pruned as soon as they are superseded: only the newest completed one per key per device is kept ([diagnostics.md](diagnostics.md#automatic-snapshots)) |
| Inventory change history (`EndpointChange`) | History | 400 days | `RETENTION_CHANGE_DAYS` (30 – 3650) | — |
| Monitor alerts and their events (`MonitorAlert`, `MonitorAlertEvent`) | History | 400 days after they were resolved | `RETENTION_ALERT_DAYS` (30 – 3650) | Open and acknowledged alerts; a site-outage alert with a device alert under it that is still open |
| Session event detail (`SupportSessionEvent.metadata`) | History | 400 days | `RETENTION_SESSION_DETAIL_DAYS` (30 – 3650) | The session and event rows themselves; anything on a session that has not ended |
| Unused launcher tokens and connection grants | Transient | 30 days after they expired | `RETENTION_TOKEN_DAYS` (1 – 365) | A token or grant that was used |
| Abuse-guard window (`PrivilegedActivity`) | Transient | 30 days | `RETENTION_PRIVILEGED_ACTIVITY_DAYS` (2 – 365) | — |
| Metric samples and roll-ups | History | 48 hours raw, 90 days hourly | `METRIC_*` (the [metric sweep](metric-history.md#downsampling-and-retention)) | — |
| Support requests | History | Rows kept; contact details erased 30 days after closing | (the support-request sweep) | — |
| Client update jobs, ClientSt0r jobs and alert events | History | Not pruned in 0.34 | — | — |
| Security finding history (`SecurityFindingEvent`) (0.139) | History | 400 days | Fixed: not configurable | The current finding of every control on every device (`EndpointSecurityFinding`) |
| Daily security scores (`EndpointScoreDaily`) (0.139) | History | 400 days, by day | Fixed: not configurable | Each device's newest row, at any age |
| Security webhook delivery log (`SecurityWebhookDelivery`, with its resend records `SecurityWebhookResend`) (0.139) | History | 400 days after its last activity, final deliveries only | Fixed: not configurable | A delivery still waiting; one finished, created or last tried within 400 days, and its resend records |
| KEV exposure history (`SecurityKevExposureChange`) (0.144) | History | 400 days | Fixed: not configurable | The newest change of each device and CVE, at any age (an exposure still open, or the last end) |
| Score band changes (`SecurityScoreBandChange`) (0.144) | History | 400 days | Fixed: not configurable | The newest move of each device's posture and health score, at any age |
| Security policy drift history (`SecurityPolicyDrift`) (0.144) | History | 400 days | Fixed: not configurable | The newest change of each device and policy, at any age |
| Dismissed remediation requests (`SecurityRemediationRequest`) (0.152) | History | 400 days after they were dismissed | Fixed: not configurable | Every open request, at any age |
| Daily patch compliance (`EndpointPatchDaily`) (0.284) | History | 400 days, by day | Fixed: not configurable | — (a day with no row is reported as unknown) |
| Daily availability minutes (`EndpointAvailabilityDaily`) (0.284) | History | 400 days, by day | Fixed: not configurable | — (a day with no row was not observed, and is reported as unknown) |

A value outside its range is clamped to the nearest limit. A value that is missing or not a number takes the
default. So `RETENTION_ALERT_DAYS=0` means 30 days, not "delete everything", and a typo cannot turn retention off.
The System status card shows the windows in force after clamping.

### Why these defaults

- **Alerts, 400 days.** The alert reports ([reports.md](reports.md)) offer periods up to 365 days. 400 days covers
  the longest period with a month to spare. An alert is deleted only once it has been resolved for that long, so
  every alert first raised in the last 400 days is still stored. If you set it below 365, the Alert frequency and
  Offline time pages say how far back they can see. A 365-day report under 90-day retention says it covers only
  the last 90 days and that resolved alerts older than that are not counted.
- **Inventory changes, 400 days.** The same reasoning: a year of software history plus a margin. They are the
  second-largest source of growth (≈ 0.15 MB per device per year).
- **Commands and diagnostics, 90 days.** These are most of the growth (≈ 1.0 MB per device per year for
  automatic collections). An automatic inventory or update-scan row is a work order. What it produced is already
  stored on the device's record, so the row matters only while someone is debugging the agent. 90 days covers a
  quarter of that. The newest of each type, and the newest that succeeded, are kept at any age, because the Event
  Log tab and the diagnostic panels show "the last result", and a six-month-old result is still the last one.
- **Session detail, 400 days; sessions kept.** Remote sessions are evidence of who connected to what. Offboarding
  reads them, and the session history shows measured connection times. They are small (≈ 0.11 MB per device per
  year with their events). Only an event's free-form detail (at most a few hundred bytes, for example the
  attribution note "only recent launch for this device") is cleared. The event, its time, its source and the
  state change stay.
- **Tokens and grants, 30 days after expiry, unused only.** An unused, expired token is useless. A used one is
  kept, because offboarding lists the devices a person reached through it.
- **Security history, 400 days, fixed (0.139).** The owner's decision of 2026-12-08. Pruning the Security &
  Compliance Center's history deletes evidence, so the window is a constant in the code
  (`SECURITY_HISTORY_RETENTION_DAYS` in `retention-policy.ts`), not a `RETENTION_*` variable, and not a console
  setting. Changing it is a release. What reads the history needs far less: the device's Security tab and the
  Center's trends read 90 days of scores and the device's finding history its newest 50 changes, while the score
  sweep's band change reads the device's newest earlier row and drift-alert freshness its newest score row, which
  is why the newest row of each device is kept at any age. The public API's score history (`pub/v1/security`) pages back
  through whatever is stored, so it now ends at 400 days.
- **Abuse guard, 30 days.** The guard and the bulk-action budget read at most the last 24 hours (`windowMinutes`
  is capped at 1,440). The 2-day floor keeps every row either of them could read.

### What pruning changes

- **Reports.** Alert frequency and offline time can see back `RETENTION_ALERT_DAYS`, and their pages say so.
  Patch compliance and agent coverage read each device's current record, which retention never removes.
- **The device workspace.** The Inventory tab's change history goes back `RETENTION_CHANGE_DAYS`. The diagnostic
  history and the command list go back their windows, but always show the latest result.
- **Audit entries keep their references.** An audit entry such as `MONITOR_ALERT_RESOLVED` or
  `ENDPOINT_DIAGNOSTIC_COMPLETED` names the alert or device it was about, and its metadata carries the facts (who,
  which monitor, the note). Once the alert itself has aged out, the entry still says what happened, but the link to
  the alert is to a row that no longer exists. The entry is the record. The deleted row was operational detail.

### The security webhook delivery log (0.139)

From 0.121 the delivery log was history the database would not let anyone delete while the customer existed.
Migration 0128 allows exactly one more deletion and keeps every other refusal: the delete must happen in a
transaction that set `rem0te.security_prune` to `on` locally (only the retention sweep sets it), the delivery must be
final (*delivered*, *failed*, *expired* or *cancelled*, never *waiting*), its finish, creation and last try must all
be older than 400 days, and its resend records must already be gone. A resend record goes only with such a delivery.
The webhook itself (`SecurityWebhook`) is never deleted this way.

Pruning a delivery never makes the event go out again. The sending sweep reads the Center's history only within its
two-hour scan window, and a delivery is made from an event inside that window, so the event behind a 400-day-old
delivery is 400 days outside it. Its *seen* mark has long been pruned by the sending sweep itself, and nothing needs
it.

KEV exposure history (`SecurityKevExposureChange`) is not pruned in 0.139: it follows in 0.144, below.

### Chained security history (0.144)

The KEV exposure history, the score band changes and the security policy drift history are kept for the same 400
days, the owner's decision of 2026-12-08. Each is a chain: every device and CVE, every device and score, every device
and policy has a sequence of changes, and the newest one is read. The KEV exposure writer reads each chain's newest
change as what is open now and names it as the change the next one follows; the drift writer, the drift alerts and the
policy page's "changed from …" read the newest drift change of each policy on each device. So the retention sweep
deletes a change only when it is older than 400 days **and** a newer change of the same chain exists. The newest
change of every chain stays at any age: an exposure opened two years ago that is still open stays open, with its own
start date.

Migration 0133 adds a guard to each of the three tables that acts only inside the retention sweep's transaction (the
same transaction-local `rem0te.security_prune` flag as 0128) and refuses anything but that shape. Outside it nothing
changed: a device that moves to another customer still leaves its history behind, and deleting a device or a policy
still takes its history with it. No change is ever edited. The sending sweep reads only its two-hour window, so no
pruned change is sent again.

## The audit log

The audit log is **never pruned and never modified** by retention. Its rows are sealed into a hash chain, a
database trigger refuses changes, and a deleted row is reported by the verifier as tampering
([containment.md](containment.md)). The retention sweep does not name `ActivityLog`, `AuditCheckpoint` or
`AuditChainState` in any statement (`check-security-invariants` §33).

Each pass that removed or trimmed anything writes **one** audit entry, `RETENTION_PRUNED`, with the counts per
table, the windows in force and which tables had more to do. That entry is an insert into the chain, which is how
the chain records anything. A pass that found nothing to do writes nothing.

The audit log is the one table that keeps growing, at about 0.76 KB per entry once sealed. If its size becomes a
problem, the answer is the off-host export (`AUDIT_EXPORT_FILE` / `AUDIT_EXPORT_URL`) and a deliberate archive
procedure, not retention. No such procedure exists yet.

## How the sweep works

It runs inside the API process every `RETENTION_SWEEP_SECONDS` (default 3600, range 2 – 86400). The first pass
starts two minutes after the API does, so a restart is not also the moment a large delete runs. For each table,
in order:

1. Select up to `RETENTION_BATCH` (2,000) rows past the window and in a finished state, oldest first, and delete
   (or, for session detail, clear) exactly those.
2. Repeat until a statement removes fewer than a batch, at most `RETENTION_BATCHES` (10) times.

So one pass removes at most 20,000 rows per table by default. A larger backlog is cleared over several passes. The
first pass after upgrading to 0.34 on a long-running server is where that shows: a year of commands on 1,000
devices is about 2 million rows, of which about 1.6 million are past 90 days. At 20,000 an hour that takes about
three and a half days. Raise `RETENTION_BATCHES` for a while if you want it faster.

Each statement deletes by cutoff and state, so it is **idempotent**: a second pass, or a second API process, finds
nothing more to do. Alerts are deleted with their events in one transaction per batch, locked `SKIP LOCKED`, so two
sweepers never wait on each other.

| Variable | Default | Meaning |
|---|---|---|
| `RETENTION_SWEEP` | on | `off` stops the sweep in this process. Nothing is pruned until it is on again |
| `RETENTION_SWEEP_SECONDS` | 3600 | how often a pass runs (2 – 86400) |
| `RETENTION_BATCH` | 2000 | rows per statement (1 – 50,000) |
| `RETENTION_BATCHES` | 10 | statements per table per pass (1 – 100) |

The windows are in the table above. Set them in `/etc/reboot-remote/api.env` and restart the API.

**Measured** on 2026-11-11 against a scratch PostgreSQL 16 database on a shared, loaded host (load average 6–7),
with 540,000 commands (500 devices × 180 days × 6 a day) and 180,000 changes:

| Statement | Per 2,000-row batch |
|---|---|
| Commands (the "newest of each type" check included) | 180 – 460 ms |
| Inventory changes | 30 – 50 ms |
| Commands, nothing due | 5 ms |

A full default pass over a backlog is a few seconds of database time an hour. A pass with nothing due costs
milliseconds. Migration 0046 adds the indexes these cutoffs use.

**Disk space.** PostgreSQL does not return deleted space to the operating system. Autovacuum marks it reusable,
so the tables stop growing rather than shrink. To get the space back after the first large clean-up, run
`VACUUM (FULL, ANALYZE)` on the tables concerned in a maintenance window. It locks each table while it runs.

## Testing it

- `apps/api/scripts/unit-retention.mjs`: defaults, clamps and parsing of every variable, cutoffs, the per-pass cap
  and batch loop, report coverage, and the table inventory (CI).
- `apps/api/scripts/e2e-retention.mjs`: seeds aged and current rows in every swept table for two customers,
  starts its own API three times (sweep off, sweep on with two rows per pass, clamped settings). It proves that
  aged rows go and open, newest, used and in-window rows stay. It also proves that the audit chain verifies the same
  before and after, with every sealed entry and checkpoint intact, that each removing pass wrote one entry and later
  passes write none, that the status route is Platform Admin only, and that the reports state their coverage.
  `scripts/run-e2e.sh` runs it. Every other suite runs with `RETENTION_SWEEP=off`, because the sweep acts on the
  whole database.
- `scripts/check-security-invariants.mjs` §33: the sweep never names the audit chain and writes only to the
  allow-listed tables, every statement names the finished states, every statement is bounded, `RETENTION_SWEEP=off`
  is honoured, and the status route is a Platform Admin read with no route that runs or changes the sweep.
- `apps/api/scripts/e2e-security-retention.mjs` (0.139, port 4341): finding history, daily scores and the delivery
  log at 401 days go and at 399 days stay; the current finding and a device's newest score row stay at any age; a
  waiting delivery 500 days old stays; the database refuses a direct delete without the prune's flag, and with it
  everything but the exact shape; the sending sweep, with every seen mark gone, never queues a pruned delivery's
  event again.
- `scripts/check-security-invariants.mjs` §131: the 400 days agree in the code and migration 0128, the trigger's
  exact shape, and what is never pruned.
- `apps/api/scripts/e2e-security-chain-retention.mjs` (0.144, port 4351): KEV exposure, band change and drift rows
  older than 400 days that a newer row of their chain follows go; each chain's newest row (450 and 900 days old) and
  rows 399 days old stay; under the prune's flag the guards refuse a newest row and a young row, and without it a
  delete is unchanged; the device's KEV history still lists every open exposure; new changes still follow the kept
  rows; and the sending sweep queues only fresh changes.
- `scripts/check-security-invariants.mjs` §136: the three statements' exact shape, the chain columns, the guards'
  400 days, and that nothing else deletes from the three tables.

## Not done

- **Archiving before deleting.** Rows past their window are deleted, not exported. Back up the database
  ([setup.md](setup.md)) if you need history beyond the windows.
- **Per-customer windows.** Windows are server-wide. A customer that needs a longer alert history needs the server
  setting raised for everyone.
- **ClientSt0r job and alert-event outboxes.** These are signed, sequenced streams the peer may read from any
  point. Pruning them needs the peer's agreement on a horizon. They grow with alerts sent to mapped customers.
- **Pruning KEV exposure history.** `SecurityKevExposureChange` (0.136) is kept; it follows in a later release.
- **Changing windows from the console.** Retention is set in the server's environment on purpose: a stolen admin
  session cannot shorten it to erase history.
