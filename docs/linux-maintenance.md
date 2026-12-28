# Linux maintenance schedules

Release 0.260 (*Plumb*) adds maintenance schedules for Linux devices:

- **maintenance policies**, each with separate scan, download, install and
  reboot windows;
- **assignments**, by customer, site, tag, device group or device, with
  inheritance, overrides and exclusions;
- each device's **effective policy and next runs**, in the device's own time
  zone;
- a **maintenance calendar** of one customer's upcoming windows and reboots.

A schedule decides **when**, never **what**: approvals decide what
([linux-updates.md](linux-updates.md)), and each plan is still signed and held
like any other.

**What a window asks for** (batch 11 integration, `pm.linux-schedule-dispatch`,
`pm.linux-reboot-automation`). When a phase's window opens, the sweep asks for
its action as the policy's last editor, through a person's request path: people
approve the plan, and blackouts, containment and the ring gate apply. The plan
ends with the window.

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

One `LinuxMaintenanceRun` per device, phase and occurrence (unique) and a
claimed attempt stop a second sweep or API process asking twice.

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

The Windows patch policy's window (0.32) reads a skipped 02:30 as 03:30; that
rule is in its signed document and is left as it is.

## A signed schedule (0.304)

**Send to approval signer** signs the windows, excluded weekdays and zones
into a document the signer holds (`rem0te-linux-schedule/1`), approved there
by two people other than the sender (direct mode: at once). The signer then
refuses a scheduled plan not wholly inside its phase's signed window
(`outside_signed_window`); the plan still needs its own approvers. A change
revokes it and proposes the new revision. Until signed (every schedule before
0.304 included), or after a zone changes, the window is the portal's hold and
each plan's reason says *window held by the portal only, not signed*. A scan
on return is never bound; blackouts stay the portal's.

## Holds

- **Blackouts** ([staged-patching.md](staged-patching.md)) hold download,
  install and reboot, never a scan. A window that a blackout overlaps is cut
  around it. One that a blackout covers is skipped, and the device page counts
  the skipped windows.
- **Excluded weekdays** hold install and reboot from that local day's
  midnight to the next. A Sunday 22:00–02:00 window with Mondays excluded
  stops at midnight.

## Missed windows

An offline device's run waits while the window is open; when it closes the
run is **missed** and the work waits for the next window. Only a scan, which
changes nothing, runs on return (the database refuses any other:
`LinuxMaintenanceRun_catchup_scan_only`). A failed plan is retried with
backoff, at most the policy's retries, only inside the same window.

## Reboots

Only when the latest scan says one is required; *not known* never restarts.
The restart and its check are the reboot action's.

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
| `POST /linux-maintenance/policies/:id/sign` | the Linux approvers |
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

A release registers a phase's dispatcher
(`linuxMaintenance.registerDispatcher(phase, fn)`). It requests the plan
through a person's request path, never valid past `notAfter`, and returns
`ok` with a `jobId` (followed), `ok` without one (nothing needed, said in
`message`), or not `ok` with `retryable`.

## Known limits

- **No real Linux machine has run a scheduled window.** The dispatchers are
  registered (batch 11 integration) and tested against a simulated worker only.
  Testing is automated: a unit suite with time travel, and an end-to-end suite
  on a scratch database. Readiness is none.
- **A signed window bounds scheduled plans only.** A person's own request is
  an ordinary plan, approved as before.
- **The calendar is a list, not a grid**, of up to 31 days and 500 entries.
- **Concurrency counts plans in flight** under one policy, and from 0.301 per
  site across every policy: a policy's per-site limit is checked against all
  installs in flight at the site, whichever policy started them, and the
  waiting run says so (`under every policy`). A policy with no per-site limit
  is never held by it, though its installs count against one that has one.
