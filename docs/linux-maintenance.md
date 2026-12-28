# Linux maintenance schedules

Release 0.260 (*Plumb*) adds maintenance schedules for Linux devices:

- **maintenance policies**, each with separate scan, download, install and
  reboot windows;
- **assignments**, by customer, site, tag, device group or device, with
  inheritance, overrides and exclusions;
- each device's **effective policy and next runs**, in the device's own time
  zone;
- a **maintenance calendar** of one customer's upcoming windows and reboots.

A schedule decides **when**, never **what**. What a device installs is decided
by its approvals ([linux-updates.md](linux-updates.md)). The plan that does it
is still signed by the approval signer, and still held by blackouts and
containment like any other plan.

**What a window asks for** (batch 11 integration, `pm.linux-schedule-dispatch`,
`pm.linux-reboot-automation`). When a phase's window opens, the sweep asks for
its action as the person who last saved the policy, through the same request
path a person's request uses, so people approve the plan and the signer,
blackouts, containment and the ring gate all apply. The plan's window ends with
the maintenance window.

- **Scan:** a `linux.packages.scan@1` plan.
- **Download / install:** the newest completed preview of that kind that is
  still installable (fresh, every operation approved at exactly its version) and
  not already used, as `linux.packages.download@1` or `install@1` of exactly
  that manifest. With none, a preview of every eligible approved update is
  asked for and the run is retried inside the window, once the preview has run.
  With nothing eligible, nothing is sent and the run says so. An install meets
  its Linux deployment ring (`RING_HOLDS_INSTALL`).
- **Reboot:** only when the device's signed scan says a reboot is required,
  through the reboot policy's automation rules (trigger `schedule`: never on
  unknown, never over logged-in users, never past the limits), in the
  intersection of the reboot policy's window and this one.

If the policy's last editor can no longer act for the customer, nothing is sent
and the run says so; someone with access saves the policy again.

## Where it runs: no second scheduler

Nothing here has a timer of its own. The patch policy sweep
(`PATCH_POLICY_SWEEP`, every `PATCH_POLICY_SWEEP_SECONDS`, 60 by default) calls
`LinuxMaintenanceService.tick` once per pass, after Windows policies and their
company-wide revisions. `PATCH_POLICY_SWEEP=off` stops Linux windows too.

Each pass records one row per device, phase and window occurrence
(`LinuxMaintenanceRun`). The database's unique (device, phase, window) and a
claimed attempt number stop a second sweep or a second API process from
asking twice in one window.

## A policy

| Field | Meaning |
|---|---|
| Time zone | An IANA name. Blank: the device's site's zone, then its customer's. With none of the three, nothing is scheduled, and the device page says why. |
| Scan, Download, Install, Reboot when required | One window each, or *Not scheduled*. |
| No install or reboot on | Excluded weekdays. They hold the two disruptive phases only. |
| Retries inside the window | 0 to 5. The first after *backoff* minutes, then doubling, capped at a day. Never past the window. |
| Random start within | 0 to 240 minutes (jitter). |
| Installs at once | Per policy and per site. Blank is no limit. From 0.301 the per-site limit counts every install in flight at the site, under any policy. |
| Download limit | KB/s, passed to the download and install actions as `bandwidthKBps`. APT applies it as `Acquire::http::Dl-Limit` and DNF as `throttle`. Zypper and APK have no such setting, and the device page says "not supported by this package manager". |
| Install approved updates within | A deadline, in days from an approval. It is reported on the device page (on track, at risk, overdue). Nothing is ever installed outside a window to meet it. |

### Window kinds

| Kind | Example |
|---|---|
| Once | 5 June 2027, 23:00–01:00 |
| Every day | 02:00–04:00 |
| Weekly | Saturdays, 22:00–02:00 |
| Monthly, on a day | Day 15 of each month (1 to 28, so every month has it) |
| Monthly, on a weekday | The second Tuesday, the last Friday, the fifth Monday |

A window whose close is at or before its opening ends the next day (it
crosses midnight). A *fifth* weekday skips the months that have only four.
*Last* is the fourth in those months and the fifth in the others.

*Run immediately* is not a schedule. It is a person's request from the
device, through the same approval chain.

### The owner's template

The editor offers one template, **Weekend nights, New York**. It is a starting
point: every field stays editable, and nothing is saved until you save. It is
never applied by itself, and no customer gets it by default.

- installs Saturday 22:00 to Sunday 02:00;
- reboots Sunday 02:00 to 03:00, only when the device reports a restart is required;
- America/New_York;
- no install or reboot on Mondays;
- scan and download not scheduled (the template does not name them).

## Daylight saving time

Windows are wall-clock times in a named zone. They are read through the
runtime's own zone data (`Intl`), never a fixed offset.

- **A skipped hour.** A time that does not exist moves to the first valid
  instant after it: the moment the clocks change. In New York on 14 March
  2027, 02:30 is 03:00 EDT.
- **A repeated hour.** A time that happens twice is read once, at its first
  (earlier) instant. A window opens once that night, never twice.
- **A window wholly inside the gap** does not happen that day. The owner's
  template's Sunday 02:00–03:00 reboot window does not exist on 14 March 2027
  (both edges are 03:00 EDT), so the next reboot window is 21 March. This is
  deliberate: running it at 03:00–04:00 instead would restart computers
  outside the hour the policy authorizes.

The Windows patch policy's window (0.32) handles a skipped hour differently:
02:30 there reads as 03:30. That rule is in the signed policy document the
approval signer enforces, and it is left as it is. A Linux window is the
portal's own and is not signed.

## Holds

- **Blackouts** ([staged-patching.md](staged-patching.md)) hold download,
  install and reboot, never a scan. A window that a blackout overlaps is cut
  around it. One that a blackout covers is skipped, and the device page counts
  the skipped windows.
- **Excluded weekdays** hold install and reboot from that local day's
  midnight to the next. A Sunday 22:00–02:00 window with Mondays excluded
  stops at midnight.

## Missed windows

A device that is offline during its window is never installed on or restarted
outside an authorized window. The run waits while the window is open, in case
the device comes back. When the window closes, it is recorded **missed**, and
the disruptive work waits for the next window.

Only a scan runs when the device comes back, because a scan changes nothing.
The database refuses a caught-up run of any other phase
(`LinuxMaintenanceRun_catchup_scan_only`).

A failed plan is retried with backoff, at most the policy's number of
retries, and only while the same window is open.

## Reboots

The reboot phase plans a restart only when the device's latest scan says one
is required. *Not known* never restarts a device. What the restart does, and
how it is verified, is the reboot action's (part F of this release batch).

## Assignment: which policy wins

The most specific assignment that applies wins:

device > device group > tag > site > customer

Two group (or tag) assignments that both apply are decided by priority: 1
first. Priorities are unique per customer and kind, so they never tie. An
**exclusion** is an assignment like any other. A device excluded through its
group is still scheduled if it has its own assignment. A device excluded on
its own is never scheduled by its customer's policy.

The device page lists every assignment that applies, which won, and why each
other one lost.

**Proxmox clusters, nodes and containers** (a later release) slot in as three
more target kinds, ranked between group and device. Ranks 5 to 7 are left
free for them, and each needs one `applies` case and one value in the
assignment CHECK. They are not accepted before their models exist, and the
console draws no control for them.

## Who may do what

| Route | Access |
|---|---|
| `GET /linux-maintenance/templates` | signed in |
| `GET /linux-maintenance/policies?businessId=` | View devices in the customer |
| `POST /linux-maintenance/policies` | the Linux approvers |
| `PUT /linux-maintenance/policies/:id` | the Linux approvers |
| `POST /linux-maintenance/policies/:id/delete` | the Linux approvers |
| `PUT /linux-maintenance/timezone` | the Linux approvers |
| `POST /linux-maintenance/assignments` | the Linux approvers |
| `DELETE /linux-maintenance/assignments/:id` | the Linux approvers |
| `GET /linux-maintenance/calendar?businessId=&days=` | View devices; the devices you see |
| `GET /endpoints/:id/linux-maintenance` | View devices on the device |

*The Linux approvers* are the people who may approve Linux updates for the
customer ([linux-updates.md](linux-updates.md), "Requests and approvals"). If
the customer's rules say Business Owners only, only they may change its
schedules. Every write is audited with what it replaced:
`LINUX_MAINTENANCE_POLICY_CREATED`, `_CHANGED`, `_DELETED`,
`LINUX_MAINTENANCE_ASSIGNED`, `_UNASSIGNED` and
`LINUX_MAINTENANCE_TIMEZONE_CHANGED`.

## For the package-action releases

A release that brings an action registers what a phase runs:

```ts
linuxMaintenance.registerDispatcher('install', async (req) => {
  // req: { phase, runId, tenantId, customerId, endpointId, policyId, policyRevision,
  //        windowKey, window, notAfter, attempt, catchUp, bandwidthKBps }
  // Create the plan through the same request path a person's request uses.
  return { ok: true, code: 'requested', message: '…', jobId };
});
```

- The plan must not be valid after `notAfter`, the end of the window segment.
- `bandwidthKBps` is set for download and install only.
- `ok` with a `jobId`: the sweep follows the job. If it fails, the sweep
  retries within the window, or records the failure.
- `ok` without a `jobId`: nothing was needed (say why in `message`).
- Not `ok`: say whether it is `retryable`.

## Known limits

- **No real Linux machine has run a scheduled window.** The dispatchers are
  registered (batch 11 integration) and tested against a simulated worker only.
  Testing is automated: a unit suite with time travel, and an end-to-end suite
  on a scratch database. Readiness is none.
- **The approval signer does not see a Linux schedule.** Like a blackout, it
  is the portal's own hold. A plan the signer signed under another path is not
  stopped by it (`pm.linux-schedule-signer-window`).
- **The calendar is a list, not a grid**, of up to 31 days and 500 entries.
- **Concurrency counts plans in flight** under one policy, and from 0.301 per
  site across every policy: a policy's per-site limit is checked against all
  installs in flight at the site, whichever policy started them, and the
  waiting run says so (`under every policy`). A policy with no per-site limit
  is never held by it, though its installs count against one that has one.
