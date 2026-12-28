# Monitoring and alerts

Since 0.29, Rem0te watches the devices it manages and raises an **alert**
when something needs a person: a device offline, a disk nearly full, a
Windows service stopped, matching events in an event log, a restart pending
for days. Alerts are deduplicated, a site-wide outage is recognised as one
problem, alerts can be held for maintenance, and unacknowledged alerts
escalate to further destinations — including a ticket in ClientSt0r.

**Monitoring only reads.** A monitor never changes a device. Everything it
uses is something the agent already reports: the heartbeat (CPU, memory,
disk, restart pending), the inventory, and a small monitor report listing
the services and event queries the server asked about.

**Network devices** (a switch, a printer, a web site) are watched by
[network monitors](network-monitoring.md) (0.270): ping, TCP, HTTP(S) and SNMP
checks of a customer's network whose failures are alerts like these.

Monitors judge each reading as it arrives. The same readings are also kept
over time (0.33) and charted on a device's **Performance** tab — see
[metric-history.md](metric-history.md). History raises no alerts, and
monitoring does not read it.

![Alerts page: severity totals, the filter, and an expanded site-outage alert with its history](screenshots/guide/alerts.png)

1. **Alerts** in the sidebar — shown to anyone with `monitoring:alerts`.
2. Totals for what is open now, including how many are held by a maintenance window.
3. Filter by state and severity. The default is open and acknowledged.
4. A site outage lists the devices it gathered; they are not notified on their own while it is open.
5. **Acknowledge** stops escalation; **Resolve** needs a note.

## Where things are

| What | Where | Who |
|---|---|---|
| Alerts | **Alerts** in the sidebar | anyone with `monitoring:alerts` |
| One device's alerts, monitors, change history and software | Device → **Monitoring** tab | anyone who can see the device |
| Monitors, maintenance windows, notifications | **Settings → Monitoring & API → Monitoring** | `monitoring:configure` for the whole customer, a Business Owner, or the MSP |

Presets that allow viewing inventory also grant `monitoring:alerts`. A
technician sees alerts only for devices their grant covers; a site-outage
alert needs the whole customer in view.

## Monitors

A monitor has a **key**, a **kind**, a **severity** (info, warning,
critical) and parameters.

| Kind | Raises when | Clears when |
|---|---|---|
| Device offline | no heartbeat for *minutes* (default 15) | the device reports again |
| Disk space | system disk below *minFreePercent* free | two good heartbeats in a row |
| Processor busy / Memory used | above *percent* for *samples* heartbeats in a row | two good heartbeats |
| Windows service stopped | the named service is not Running (optionally: missing; disabled ignored by default) | it is Running again |
| Event log match | at least *threshold* events since the last report match *ids*, *levels* or *provider* in one of System, Application, Security, Setup | no match for *clearAfterMinutes* |
| Restart pending | Windows has wanted a restart for *hours* | the restart happens |
| Agent silent (0.36; recommended from 0.36.1) | RustDesk still reaches the device but its agent has not checked in for *minutes* (default 60, 30 – 10,080) | the agent checks in again |
| Drive space, every fixed drive (0.55; recommended) | any fixed drive (C:, D:, …) or, from 0.246, Linux or macOS mount point (except `/` by default) the inventory reports is below *minFreePercent* (default 10) or *minFreeMb* — **one alert per drive or mount** | that drive is 2 points above the line, or is no longer reported |
| Not restarted (0.55) | the device has been up for *days* (default 30, 1 – 365) | it restarts |
| Security updates outstanding (0.55; recommended) | a security or critical update has been offered for *days* (default 30, 1 – 180) | it is installed, or no longer offered |
| Update install failed (0.55; recommended) | an update failed to install in the last *days* (default 7, 1 – 90) | it installs, or the failure is older than the window |
| Disk forecast to fill (0.239; opt-in) | a fixed drive's or (0.246) a mount point's stored history says it will be full within *days* (default 14, 1 – 180), drawn from the last *windowDays* (7, 14 or 30; default 14) — **one alert per drive or mount** | space was freed, the drive stopped filling, or the forecast is a quarter beyond the line (at least two days) |

Every event an event-log monitor receives is stored (each distinct event once per device and monitor) and can be searched across devices in **Monitoring → Event log search** ([event-log-search.md](event-log-search.md), 0.265).

An event-log monitor must name at least one of IDs, levels or provider — a
monitor on every event in a log is a flood, not a monitor. The agent asks
for at most 100 events per query and sends the count and the newest event
(its ID, level, provider and the first 300 characters of its message); from
0.66 it also sends the five newest, so each can be classified (see *Alert
classification* below). An agent older than 0.66 keeps working with one.

**Add recommended** creates a starter set — offline, disk, CPU, memory,
restart pending, disk errors (System log IDs 7, 11, 51, 52, 55 and 153 at
levels Critical, Error and Warning; before 0.66 IDs 7, 11, 51 and 153 at any
level — see below), from 0.36.1
agent silent (60 minutes, *warning*), and from 0.55 other fixed drives
(10 %, C: excepted), security updates outstanding (30 days) and failed update
installs (7 days), all *warning* — as ordinary monitors you then adjust.
Nothing is created without that click: no monitor is installed at startup, by
an upgrade or by the seed, and the click adds only the starters missing at that
scope. A scope where someone pressed *Add recommended* before 0.36.1 has no
agent-silent monitor until someone presses it again or adds it by hand.

### Monitoring profiles (0.109)

*Monitoring policies → Monitors → Monitoring profiles* offers three starting
sets, each an ordinary list of monitors with the reason for every value:

| Profile | For | Highlights |
|---|---|---|
| Workstations | desktops and laptops | offline after 60 minutes (*info*), restart pending for 7 days, updates outstanding for 30 days |
| Servers | servers that should always be on | offline after 5 minutes (*critical*), data drives at 15 %, 10 busy samples, not restarted for 45 days, updates outstanding for 14 days |
| Critical infrastructure | domain controllers, DNS, DHCP, Hyper-V hosts | thresholds at 20 % and *critical*, updates outstanding for 7 days, and the `NTDS`, `DNS`, `DHCPServer` and `vmms` services where those roles are installed |

A profile is added to the whole scope (global, or the customer picked) or to
one device group with a priority, the usual way to give workstations and
servers different thresholds inside one customer. It works in three steps:

1. **Preview** asks the server what it would do and writes nothing. It lists
   each monitor to add, and each key already at that scope, which is **kept
   exactly as it is**. Where yours differs, it shows both values so you can
   edit yours afterwards. A priority another group of the customer already uses
   for one of the keys is named here.
2. **Add** asks you to confirm the count, then adds exactly the monitors the
   preview listed. If the scope changed in between, nothing is written and you
   are asked to preview again (`409 PROFILE_CHANGED`). Each monitor is created
   through the same path as *New monitor*: the same permission, validation and
   audit entry (`MONITOR_RULE_CHANGED`, `op: create`).
3. **Undo** removes the monitors that profile added, one ordinary delete
   each, after its own confirmation. Monitors that were there before are not
   touched. It is offered until you leave the page; after that, remove them
   from the list like any other monitor.

The keys are the recommended set's where they mean the same thing, so a
profile and *Add recommended* never watch one thing twice. Every kind only
reads what the agent or the inventory already reports. The role services use
`alertIfMissing: false`, so a device without the role raises nothing. No
profile runs anything on a device, changes who is notified or grants anyone
access. The [Templates and presets](templates.md) page lists every template
area and where to find it.

### Agent silent (0.36)

A device can be *reachable* without *reporting*. `isOnline` stays true while
hbbs sees its RustDesk peer, so a device whose agent died but whose RustDesk
still runs shows amber *Reachable (RustDesk) · agent silent* on its page
(0.35, [architecture.md](architecture.md#two-meanings-of-online)) — and its
monitoring, patch and inventory values stop updating. The **Offline** monitor
cannot see this: it watches `isOnline`, which is true. The agent-silent monitor
raises when:

- `isOnline` is true (RustDesk reaches it), and
- the agent's last heartbeat is at least *minutes* ago (default 60).

It is **never on by default**, and nothing creates it for you. Since 0.36.1 it
is one of the monitors **Add recommended** creates (the owner's decision; in
0.36 it was offered only on its own); you can also create it alone under
**New monitor → Agent silent (RustDesk still reachable)**, which fills in the
key `agent-silent`, 60 minutes and *warning*. It follows the usual scopes —
global, customer, site, device group (by priority) and device — so you can
turn it on for one customer, give kiosks a longer threshold, or switch it off
for a site.

- **Threshold** 30 minutes to 7 days. Not below 30 minutes: that is the window
  in which the page still says *Online*, and an alert would contradict it.
- **The alert** reads "*PC*: agent silent for 3 d — remote control should still
  work", and its detail says what to do: **Update agent** on the device's
  Agent card, or re-run the installer on the machine. The title's age is
  rewritten as it grows (tens of minutes, then hours, then days), not every
  sweep.
- **Clears** on the first sweep after the agent checks in.
- **Not reachable any more** — the device drops off RustDesk too: no new
  agent-silent alert is raised (that is the Offline monitor's case), and an open
  one stays open rather than resolving and re-raising every time hbbs restarts.
- **Never reported** — a device whose agent has never checked in (RustDesk
  only, or an install that never completed) is not this monitor's case.
- **Where it shows** — the alert list, the device's Monitoring tab, an
  *Agent silent alert* chip at the top of the device's page, and a line on
  its Agent card, the last two linking straight to the alert.
- **Not sent to ClientSt0r.** The integration contract lists the alert kinds it
  carries and this is not one; with ticketing on, an agent-silent alert is
  notified as usual but not offered for a ticket. Carrying it needs a contract
  revision agreed with ClientSt0r.

### Drives, uptime and updates (0.55)

These four read only what the server already stores, so they need no agent
update. The sweep looks at them at most every five minutes
(`MONITOR_INVENTORY_SECONDS`, default 300).

- **Drive space (every fixed drive).** This reads the drive list from the
  inventory pass. On Windows that is every `Win32_LogicalDisk` of type 3 (a
  fixed drive), and the pass runs about every six hours. A pass older than 48
  hours is not used. **Each drive gets its own alert**, keyed
  `<monitor>:<computer>:<letter>`, so D: and E: filling up are two problems.
  Only a single letter and a colon counts as a drive; a malformed entry is
  ignored. From 0.246 a Linux or macOS mount point is a volume too, with its
  own alert — see [Linux and macOS volumes](#linux-and-macos-volumes-0246).
  - *Only these drives* narrows the monitor to the drives you name.
  - *Except these drives* leaves drives out.
  - *Only these mount points* and *Except these mount points* do the same for
    mounts. *Except these mount points* defaults to `/`.
  - **How it relates to Disk space.** The older *Disk space* monitor reads the
    system disk from every heartbeat, so it is quicker. The recommended
    drive-space monitor therefore leaves C: out, so a full C: is not alerted
    twice.
  - It clears only at the line plus 2 points, so a drive hovering on the line
    does not flap.
  - A drive that disappears from the inventory, such as a removed disk,
    resolves its alert.
- **Not restarted.** This uses the boot time from the device's heartbeat.
  An offline device is not judged, because it may have restarted since.
  This monitor is *not* in the recommended set.
- **Security updates outstanding.** This needs the **signed agent's patch
  scan**. On a standard agent, or with a scan more than 36 hours old, the
  monitor does nothing.
  - An update's age counts from **when Rem0te first saw it offered**. Windows
    does not say when an update was released. On a device that is new to
    Rem0te, the clock starts at its first scan.
  - Only the Security and Critical classifications count. A browse-only
    (optional) update never does.
- **Update install failed.** This reads Windows Update's own install history
  from the patch scan, and the results of Rem0te patch deployments to that
  device.
  - A failure followed by a later successful install of the same update is
    forgotten.
  - The alert lists up to ten failures with their KB and error code.

### Backups (0.81)

Four more kinds read only what a backup provider reported and Rem0te stored
([backups.md](backups.md)), on the same cadence as the ones above. None is in
*Add recommended*.

- **Backup stale**: no successful job for `hours` (default 26), or for the
  asset's or customer's RPO target when one is set.
- **Backup failed**: the newest `consecutive` finished jobs failed.
- **Restore drill failed**: a real (not simulated) drill failed within `days`
  and none has passed since.
- **RPO exceeded**: the newest recovery point is older than the target. An
  asset with no target is skipped unless `fallbackHours` is set.

Each alert is one per backup asset, keyed `<monitor>:<computer>:<asset>`, on
the device the asset is linked to. An asset linked to no device raises no
alert. **Backup agent templates** add *Windows service stopped* monitors for
the UrBackup client (`UrBackupClientBackend`) and Comet's delegate service
(`backup.delegate`), with *alert if missing* off.

### Security policy drift (0.133)

**Security policy drift** alerts when a device stays out of a security policy's compliance for `hours`
(default 24, at most 168), from the drift history the score sweep records
([security-policies.md](security-policies.md#drift-alerts-0133)). `conflicts` (default on) also alerts on
assignments in conflict. It is not in *Add recommended*, and it has its own kind set, so the 0.55 and
0.36 sweeps above are unchanged. It runs on the same cadence as the kinds above.

Each alert is one per device and policy, keyed `<monitor>:<computer>:<policy>`, and names the policy by
id only. It clears when the device is compliant again, when an exception covers the failure (the note says
it is accepted risk, not a pass), or when the policy no longer requires anything there or no longer
reaches the device. **Unknown or stale compliance never clears it and never raises it**: an open alert
stays open and its title says compliance is unknown or not re-checked. Its evidence is stored history,
never fresh telemetry, and the alert says so.

From 0.142 the monitor can **group a mass drift** (`group`, 2 to 1,000, off when empty or 0; `groupMinutes`,
default 60). When at least `group` devices of one customer drift from the same policy, one grouped alert
(kind `SECURITY_POLICY_DRIFT_GROUP`, keyed `<monitor>:policy-group:<customer>:<policy>`, no device) is the
one notification, as a site outage is for offline devices. Each device's own alert is unchanged and is
listed under it; a new one waits `groupMinutes` before anyone is told, so devices drifting within that
window become one notification. The group clears when fewer than half `group` (and fewer than two) are
still drifting or unknown, and releases the rest to be told about on their own. It is never ticketed
automatically, and a Business User does not see it but still sees each device's alert
([security-policies.md](security-policies.md#grouping-a-mass-drift-0142)).

### Credential rotation (0.211)

**Credential rotation** alerts when a device's RustDesk password should have been replaced and has not
been ([connecting.md](connecting.md#rotate-after-use-0194)). Five causes, one alert per device, keyed
`<monitor>:<computer>`:

- **overdue**: a rotation was staged (by rotate after use, by someone losing access, or with *Rotate
  credential*) and the device has not acknowledged it for `hours` (default 24, at least 24 — the console's
  own overdue window — and at most 720);
- **failed**: rotate after use gave up on the password in force after five failed stagings, and the device
  has not acknowledged a rotation since the password was handed out (`failed`, default on);
- **refused** (0.218): the device confirmed the rotation staged now and the server refused the
  confirmation, because its digest did not match the staged password or the server could not read the
  staged password (`ENDPOINT_CREDENTIAL_ROTATION_FAILED`). Raised on the next monitoring pass (every 5
  minutes), not after `hours`. The rotation stays staged and is offered again (`refused`, default on);
- **not staged** (0.218): access was revoked from someone the device's permanent password had been shown
  to, and the rotation that had to follow could not be staged ([connecting.md](connecting.md)): the staging
  failed, a remote containment pause held it, the device has no device secret, or it runs the read-only
  standard agent (`notStaged`, default on). It ends only when the device acknowledges a rotation at or after
  that revocation: remove the cause (retry, lift the pause, re-run the installer, migrate to the signed
  agent), then *Rotate credential*. An archived or unassigned device is **not** raised. Until 0.222 a Linux,
  macOS or Managed Secure Access device was not raised either;
- **cannot be rotated** (0.222, cause `unrotatable`): the same revocation on a Linux or macOS device, or one in
  Managed Secure Access, where the server can never stage a rotation. The alert says so plainly: someone must
  change the RustDesk permanent password **on the device**. Its end is one the server can record: a person
  with `computers:edit` on the device opens the offboarding case and chooses *Attest password changed*
  (asking to confirm it is you when *Attesting a password changed on the device*, `credential.attest`, is on
  under *Settings → Confirm it is you*; off by default, like every key but two). The attestation is audited
  first (`ENDPOINT_PASSWORD_CHANGE_ATTESTED`, with the person's address and `verifiedByServer: false`) and
  written on the case's row, and on every other open case's row for that device; the alert then clears on
  the next monitoring pass with *Cleared: attested by &lt;person&gt; at &lt;time&gt; that the password was changed on
  the device. The server did not change it and cannot verify it.* The server never says it rotated or
  verified anything here. It also ends if the device acknowledges a rotation after the revocation (a Managed
  device rolled back to Legacy is rotated), and a rotation staged since holds it. For a **Managed Secure
  Access** device the alert says what the server knows about the disclosed password, from the agent's own
  report only: if the agent reported replacing the permanent password with one nobody is told after it was
  shown, the alert is not raised (or clears) because, as far as the server knows, it no longer opens the
  device. If it did not, as far as the server knows the password still opens the device. The server never
  reads RustDesk's password back, so it cannot tell whether someone changed it there. Changing a password does not end a session
  already open with it. Governed by the same `notStaged` toggle.

`refused` and `notStaged` arrived in 0.218 and are on by default, so a monitor added in 0.211 raises them
too; untick them on the monitor to keep the 0.211 behaviour. When several causes hold, the alert names the
first of overdue, refused, failed, not staged, cannot be rotated.

It is not in *Add recommended* and has its own kind set; it runs on the same cadence as the kinds above and
reads only what the server already stores (the rotation columns, the rotate-after-use job, the server's
refusals of a confirmation and the open offboarding cases' rotation rows), so nothing
is asked of the agent. **Staged is not done**: while an open alert's device has a rotation staged again,
the alert stays open and its title says a new rotation is staged and not acknowledged. It clears when the
device acknowledges a new password (*Cleared: the device acknowledged a new password*), or when nothing is
pending, refused, given up or left unstaged any more (*Cleared: no rotation is overdue, refused, given up or
left unstaged …*, which says no acknowledgement was recorded), or, for a password the server cannot rotate,
when a person attests the change (*Cleared: attested by …*). Its evidence is the server's stored record, never fresh telemetry.

The alert carries the device's name, the cause, when the rotation was staged or the password handed out,
whether it reached the device, the last acknowledgement, the attempt count, when a confirmation was
refused and why (`digest_mismatch` or `decrypt_failed`), and when access was revoked and the reason the
rotation was not staged (one of four fixed words). **Never a password, its
ciphertext, the device secret, the RustDesk ID or the staging error** (an exception's text is not under
the monitor's control; it is on the device's audit history). The same holds for the email and webhook it
sends. **No real device or mail server has been through it**: the proof is `unit-rotation-alerts.mjs` and
`e2e-rotation-alerts.mjs` (a scratch API, synthetic rotation rows, the real confirm-rotation route, a
loopback mail sink and webhook receiver).

### Disk forecast (0.239)

Drive space says a drive *is* nearly full. **Disk forecast to fill** says when one *will* be, at the rate it
has been filling, so there is time to act. It reads no new data: the inventory pass already records each
fixed volume's used share about every six hours (`EndpointDiskSample`, [metric-history.md](metric-history.md)),
and the forecast is drawn through that history. Nothing is asked of the agent and nothing on the device is
changed.

**The method.** A Theil–Sen line through the volume's readings over the last *windowDays* (7, 14 or 30): the
slope is the median of the slopes between every pair of readings, so a few wild readings (a temporary file,
a reporting glitch) barely move it, where a least-squares line would follow them. The level is where that
line is at the newest reading, and the days to full are (100 − level) ÷ slope. The slope's 95% interval
(Sen's rank interval) gives the soonest and latest of a range, and the confidence: **high** when the latest
is within 1.5× the soonest and there are at least 20 readings, **medium** within 3×, otherwise **low**. More
than 120 readings are first reduced to time-bucket medians, so a pass costs at most 7,140 pairs per drive.
`apps/api/src/metrics/disk-forecast.ts` is the whole of it, and the Performance tab shows the same answer.

**It never invents a date.** There is no forecast, and the reason is given, when:

| Reason | When |
|---|---|
| not enough history | fewer than 8 readings (two days of six-hourly passes), or under 3 days between the first and the newest |
| no recent reports | the newest reading is more than 48 hours old: the rate is history, not now |
| space was freed | the drive dropped 5 points or more and stayed down (a clean-up, a deleted backup); the trend restarts from the readings after the drop, and until there are enough of them there is no forecast. One low reading between normal ones is an outlier, not a clean-up |
| not growing / shrinking | the line is level, or the whole interval is below zero |
| too small to tell from noise | the slope is positive but its interval reaches zero |

A forecast further out than ten years says "not full within ten years" and has no date.

**The alert.** One per drive letter, and from 0.246 one per Linux or macOS mount point (like Drive space; see
[Linux and macOS volumes](#linux-and-macos-volumes-0246) — until 0.246 a mount point had a forecast on the
Performance tab but no alert). It is **raised** when the point forecast is
within *days* and its confidence is not low; its title says how many days ("PC-7: drive D: forecast full in
about 9 days"), and its detail carries the range, the rate, the window, the readings used, the method, the
sentence the Performance tab shows, and the drive's free and total space from the latest inventory. It
**clears** when space is freed, when the drive stops filling, or when the forecast moves past *days* × 1.25 (at
least two days past the line, so a forecast hovering at the line does not flap). Anything else **holds**: a
low-confidence forecast, between the line and the margin, or no forecast for want of evidence. **Missing
evidence never raises or clears an alert.** A drive with no readings left in the last 30 days, or no longer
covered by the monitor, closes its alert.

It goes through the ordinary lifecycle: notification policies, maintenance windows (a raised alert is held,
not notified), alert quality rules and automatic tickets. It is **opt-in**: no code or migration creates it,
and *Add recommended* does not include it. The sweep redraws it at most every `MONITOR_FORECAST_SECONDS`
(default 3,600: the readings arrive six-hourly), reading at most 30 days of readings for the computers the
monitor covers, 200 computers per query.

It is a trend, not a measurement: one large copy can bring the date forward, and a disk that fills in bursts
(a monthly backup) may forecast early between them. **No real device has been through it**: the proof is
`unit-disk-forecast.mjs` (linear growth, noise, outliers, a clean-up step, flat, decreasing, too few
readings, too short a span, a silent device, a large disk, a nearly full disk) and `e2e-disk-forecast.mjs` (a
scratch API, synthetic volume history, a loopback webhook: raised, held in a maintenance window, recovered
after a clean-up, closed when the monitor goes).

### Linux and macOS volumes (0.246)

Until 0.246, *Drive space* and *Disk forecast to fill* took drive letters only. The Linux and macOS agents
report their volumes by mount point (`/`, `/home`, `/Volumes/Backup`), so a filling `/` on a Linux server was
forecast on the Performance tab and never alerted. From 0.246 both monitors judge mount points too, with
**one alert per mount**.

**What the agents send, and so what is read.** Nothing new is asked of an agent. The inventory pass reports
each volume's mount point (up to 64 characters from 0.300; cut to 16 before), its device, its filesystem
type, whether it is mounted read-only (0.300), and its total and free bytes. On Linux the type comes from
`df -T` (none if `df` has no `-T`) and read-only from the mount table's options (`/proc/self/mounts`); on
macOS both come from `mount`. The Linux agent already leaves out memory-backed and pseudo filesystems, and
the macOS agent leaves out the APFS system volumes.

**Never a volume.** Whatever the agent sent and whatever the monitor names, these are not judged:

- filesystem types `tmpfs`, `devtmpfs`, `ramfs`, `squashfs` (snaps), `overlay`, `aufs`, `proc`, `sysfs`,
  `cgroup`/`cgroup2`, `devfs`, `autofs`, the other kernel pseudo-filesystems, `fuse.*`, and optical media
  (`iso9660`, `cd9660`, `udf`);
- mount points under `/proc`, `/sys`, `/dev`, `/run/user`, `/run/lock`, `/snap`, `/var/lib/docker`,
  `/var/lib/containers`, `/private/var/vm`, and `/run` itself (not `/run/media`, where some distributions
  mount USB drives);
- the macOS system volumes (`/System/Volumes/…`, `/Library/Developer/…`), which share the startup disk's
  container;
- from 0.300, a volume the agent reports read-only (a mounted disk image under `/Volumes`, a read-only bind
  mount), except `/`: macOS reports its sealed system volume read-only while its free space is the startup
  container's. An agent before 0.300, and the Windows agent, report no flag, and their volumes are judged
  as before.

**Which mounts a monitor covers.** Two parameters, beside *drives* and *exceptDrives*:

| Parameter | Meaning | Drive space default | Disk forecast default |
|---|---|---|---|
| *mounts* (Only these mount points) | if set, only these mounts | none (every mount) | none (every mount) |
| *exceptMounts* (Except these mount points) | leave these out | `/` | none |

A monitor that names any volume, in *drives* or *mounts*, covers only the volumes it names. So a monitor
narrowed to `D:` before 0.246 stays narrowed to D: and covers no mount, and a monitor that names `/srv/data`
covers that mount alone. A monitor that names none covers every drive and every mount except the ones it
leaves out.

*Drive space* leaves `/` out by default for the same reason the recommended monitor leaves C: out: `/` is the
system disk on Linux and macOS, which the *Disk space* monitor already reads on every heartbeat. Set *Except
these mount points* to nothing to include it. *Disk forecast* covers `/` by default, because no other monitor
forecasts it.

Mount points are case-sensitive (`/Data` and `/data` are two volumes). A trailing `/` is ignored, and a mount
point is compared on its first 64 characters, which is all the inventory keeps.

**Long mount points (0.300).** Until 0.300 the agents and the inventory kept 16 characters of a mount
point, so `/mnt/backup-disk1` and `/mnt/backup-disk2` were one volume `/mnt/backup-disk`. From 0.300 each is
itself. A mount of 16 characters or fewer is the same string as before, so its history, forecast and alert
key do not move. For a longer one:

- a monitor saved before 0.300 that names the 16-character cut (`/mnt/backup-disk`) still covers every mount
  it covered then; save it again with the full mount point to narrow it to one;
- its volume history starts again under the full mount point, and the forecast stops reading the old cut
  series once the inventory reports the full one (the Performance tab shows both until the old one ages
  out);
- an alert open under the cut's key closes as no longer covered, and the full mount raises under its own
  key if it still breaches.

**What changes for existing monitors.** A *Drive space* or *Disk forecast* monitor that named no drives now
also covers its Linux and macOS computers' mounts (except `/` for Drive space). To keep one on Windows only,
name its drives, or scope it to a group.

**The alert key.** A Windows drive keeps exactly the key it had: `<monitor>:<computer>:<letter>`. Every
alert open before 0.246 goes on deduplicating, clearing and escalating as before. A mount's key is
`<monitor>:<computer>:<mount>` when the mount is made only of letters, digits, `.`, `_`, `-` and `/` and is
at most 48 characters (`disk-forecast:<computer>:/home`). Anything else, such as a space, is
`<monitor>:<computer>:~` followed by 16 hex characters of the mount's SHA-256. The key is stable, at most 48
characters past the computer, and never a single letter, so a mount cannot collide with a drive.

Titles say *volume*: "SRV-1: volume /home 4.0% free", "SRV-1: volume / forecast full in about 10 days". A
drive's title still says *drive*, so an open alert's title does not change under it.

**Limits.**

- **Not proven on a real Linux or macOS computer.** The proof is unit tests (`unit-disk-forecast.mjs`,
  `unit-alert-conditions.mjs`) and `e2e-disk-forecast.mjs` on a scratch database, with the volume lists
  written as the agents write them.
- Two mount points with the same first 64 characters are one volume (before 0.300, the same first 16).
- A computer whose agent is older than 0.300 still sends 16 characters and no read-only flag; a read-only
  disk image on such a Mac reads as full until it is ejected or the agent updates (name it in *Except these
  mount points* meanwhile).

### Automatic tickets (0.55)

**Monitoring → Monitoring policies → Automatic tickets** opens a ticket in the PSA when
an alert opens. You set this at the platform level, and a customer can have
its own rule. A customer's rule *replaces* the platform rule there, even when
it is switched off. The rule says:

- the lowest severity that opens a ticket (default *critical*);
- optionally, which kinds open one (none ticked means every kind).

The ticket goes through the PSA connector under **Administration → PSA /
ticketing**: the customer's own, or else the platform default. It is the
ticket **Create ticket** on that alert would make: the alert's title, kind and
severity, the device, the customer and a link back to the alert. It carries
no alert detail, no note and no AI text (see
[ai-and-tickets.md](ai-and-tickets.md#create-ticket)). It is marked as
requested by *Rem0te monitoring (automatic)*.

**When an alert is ticketed:**

- **Once.** There is never more than one automatic ticket per alert; the
  database holds one row per alert.
- **Only alerts that open after the rule is switched on.** Switching it on
  does not ticket the backlog.
- **After the alert's notification hold.** An *Offline* alert waits for the
  site-outage correlation hold, as its notification does.
- **Never** for an alert in a maintenance window, for a site outage itself,
  or for a device gathered under an open site outage.
- **Never under a `notifications` containment pause.** An alert held by a
  pause is ticketed when the pause is lifted, if it is still open.
- **At most 10 sends per customer an hour** (`PSA_AUTO_TICKETS_PER_HOUR`).
  An alert over the budget waits for a later sweep.

**When a send fails:**

- The failure is recorded on the alert's history and in the audit log.
- It is tried again after 5, 30 and then 120 minutes, four sends in all.
  After that it is *not sent*.
- A send interrupted by an API restart is given up rather than repeated,
  because the PSA may already have made the ticket.
- It stops being retried once the alert resolves or the rule no longer asks
  for it.

**Where the ticket shows:** the reference, with the PSA's link when the PSA
returned one, appears on the alert in **Alerts**, on the device's
**Monitoring** tab and in the dashboard's **Alerts** tab. Resolving the
alert does not close the ticket, because no connector supports that yet.

**Who may change the rule, and what is recorded:**

- The rule follows *who is notified* (below). The platform rule belongs to
  the MSP. A customer rule belongs to the MSP, that Business Owner, or
  someone with `monitoring:configure` for the whole customer.
- Saving or removing it asks you to confirm it is you
  (`monitoring.autoticket` under *Settings → Confirm it is you*).
- Each change is audited (`MONITOR_TICKET_POLICY_CHANGED`, before and after).
- Each send is audited **before** it leaves (`PSA_AUTO_TICKET_REQUESTED`),
  then as `PSA_TICKET_CREATED` or `PSA_TICKET_FAILED`. These entries carry
  ids, the kind, the severity and the reference, never the subject or the
  body.

The pass runs inside the monitoring sweep, so `MONITOR_SWEEP=off` stops it.

![Monitoring settings for one customer: its own monitors above the inherited global ones](screenshots/guide/monitoring-settings.png)

1. **Customer** — the MSP picks one; blank is the global layer every customer inherits. A Business Owner sees only their own.
2. Monitors, maintenance windows and notifications are separate tabs.
3. **Add recommended** — the starter set, added as ordinary monitors.
4. *Overridden below* — this customer has its own monitor with the same key, so the global one does not apply here.
5. **Switch off for this customer** — adds a disabled override with the same key.

### Inheritance

Monitors are set at five levels: **global** (the MSP, for every customer),
**customer**, **site**, **device group** (0.35) and **device**. For each
key, the most specific monitor wins — device, then group, then site, then
customer, then global. So to change the offline threshold for one customer,
add a customer monitor with the key `offline`; to switch it off there, add it
disabled ("Switch off for this customer" does exactly that). Removing the
override brings the inherited one back.

A **device-group** monitor applies to the devices in that group *now* — a
rule group's members are computed at each evaluation — and carries a
**priority**: a device in two groups with a monitor of the same key follows
the lower number (1 first), and two group monitors with the same key cannot
share one. A group that picks devices by their alerts cannot carry a
monitor. See [Device-group policies](group-policies.md) for the full rule,
what the pages show and the measured cost.

A device's **Monitoring** tab leads with its alerts (open ones first, worst
severity first; resolved ones folded away), then lists the monitors actually in
effect — by name and kind, with what each watches for in words — and where each
came from. Its open alerts also show in the attention strip at the top of the
device's page. From 0.31 installed software has its own **Software** tab.

![A device's Monitoring tab: its open alerts first, the monitors in effect, and change history](screenshots/guide/endpoint-monitoring.png)

1. The **Monitoring** tab on a device's page (`?tab=monitoring` links straight to it).
2. Its open alerts, first.
3. Monitors in effect, where each came from, and what the agent last reported for services and event queries.
4. Changes between inventories. Installed software is on the **Software** tab (`?tab=software`) from 0.31.

## Alert classification (0.66)

Every event an event-log monitor matches is judged before anything is raised,
by one deterministic, versioned classifier (`apps/api/src/monitoring/classify.ts`).
It never needs AI, and it gives the same answer for the same event every time.

| Class | Means | Alert |
|---|---|---|
| Critical | a catalogued event that strongly indicates a failure (disk bad block, controller error, the disk's own SMART prediction, NTFS corruption) | critical |
| Warning | a catalogued event worth investigating (paging error, I/O retried, a device reset) | warning; critical when it recurs 5 or more times in one report |
| Informational | Windows logged it as Information or Verbose, and the monitor did not ask for that level | info |
| Benign | a **known harmless pattern**, matched on every structured field | none: the event is recorded, not raised |
| Unknown | Rem0te does not know the event | the monitor's own severity |

The rules that keep this safe:

- **Never above the monitor.** The severity you set on a monitor is the ceiling.
  The classifier can lower an alert only on positive evidence: a known-harmless
  pattern, a catalogued event, or an Information/Verbose event under a monitor
  that did not ask for that level.
- **An event Rem0te does not know keeps the monitor's severity.** Your own
  monitors (a backup product's failure event, an application's error) are
  never lowered.
- **The Security log is never lowered by level**, and neither is level 0
  (LogAlways), which is what audit events use.
- **Counted but not seen.** An agent older than 0.66 sends only the newest of
  the matching events. When the agent counted more than it sent, the rest
  cannot be called harmless, so the alert stays at least *warning*.
- **A harmless event cannot hide a real one.** A report holding a harmless
  event and a disk error raises the disk error; the harmless one is only taken
  out of the count the monitor's threshold sees.
- **Known-harmless patterns are narrow.** Each names the log, provider, event
  ID, level (Information or Verbose only), an 8-digit status code and the
  affected component, and every one of them must match. The status code and
  component are read from the device path and the `0x…` code in the message,
  which Windows does not translate — never from words in the message.

### The first known-harmless pattern: TxR inside a shadow copy

`Microsoft-Windows-Kernel-General` event **11**, level **4** (Information),
status **0xC00000A2** (STATUS_MEDIA_WRITE_PROTECTED), on a
`\Device\HarddiskVolumeShadowCopy<n>` path: *"TxR init phase for hive …
finished with result=0xC00000A2"*. Windows tried to start the transactional
registry for a hive inside a Volume Shadow Copy, which is a read-only snapshot.
Backup and System Restore software causes it. It is not a disk error. Any
shadow-copy number matches; another provider, level, status code or component
does not. **Event ID 11 is not suppressed**: `disk` 11 and every storage
controller driver's own 11 (atapi, iaStor…, storahci, stornvme, LSI, megasas…)
are critical.

### Why the disk-errors monitor changed

Before 0.66 the recommended *disk errors* monitor watched IDs 7, 11, 51 and
153 in the System log **from any provider at any level**. On 2026-11-18 it
raised a critical disk alert on DS-HOME1 for the TxR event above. From 0.66 it
asks the agent only for levels Critical, Error and Warning (the genuine disk
events are Error or Warning), and adds 52 (the disk's SMART failure
prediction) and 55 (NTFS corruption). It deliberately names no provider:
"controller error" (11) is logged by each storage controller driver under its
own name, and naming only `disk` would have dropped them. The classifier then
judges each event by provider.

On upgrade, the API corrects every stored `disk-errors` monitor whose
parameters are still exactly the old recommended ones, and records it in the
audit log (*Monitor changed*, `op: corrected`, before and after). A
`disk-errors` monitor whose parameters someone changed is left alone — review
it under Monitoring → Monitoring policies.

Open event alerts raised before 0.66 are classified again on start from the
event they stored. An alert's severity moves to the classifier's; one whose
every counted event was a known-harmless pattern is resolved by the monitor
with a note. Each change is in the alert's history (*Reclassified*) and the
audit log. Nothing is deleted.

### What is not monitored

Rem0te reads only what the agent's event-log monitors and inventory report.
There is **no SMART polling** (only the disk's own event 52, if the monitor
asks for it), **no backup-product integration** (a backup failure is
monitored only if you add an event-log monitor for that product's event), and
**no RAID-controller health beyond the Windows event log**. One event is never
treated as proof that hardware is failing; the explanation says so.

### Event fingerprints

Every event the agent sends gets a fingerprint: its log, provider, event ID,
level, status code and component, and its message with what varies taken out
(shadow-copy numbers, GUIDs, dates and times, process IDs, temporary paths,
user-profile names, block addresses and long hexadecimal values). Status codes,
disk numbers and internal codes stay. Each device, monitor and fingerprint is
one row (*MonitorEventFingerprint*), counted every time it is reported, with
the newest raw event — including the harmless events that never became an
alert, so nothing reported is lost. *View similar alerts* on an alert lists the
alerts with the same fingerprint that you can see.

### What an alert says

From 0.92 every alert opens on the eight questions of the UX directive's §16,
answered by the server (`apps/api/src/monitoring/alert-questions.ts`):

| Question | Answered from |
|---|---|
| What happened? | the explanation below |
| Which customer and device are affected? | the alert's customer, site and device; a site outage counts its devices |
| When was it observed? | first and last seen, how many times, and whether a maintenance window is holding notifications |
| How fresh is the evidence? | where it comes from. An alert from the device's agent is **Current** only while the agent has reported inside the 30-minute heartbeat window, and **Stale** after it: it then shows the device as it was, cannot clear, and is not "healthy". Offline and agent-silent alerts are the lack of reports; warranty and backup alerts are stored data |
| Why does it matter? | a sentence per kind, then how serious the severity makes it |
| What can I safely do? | the recommended action, and that Acknowledge and Resolve change nothing on the device and need no ticket. A link opens the device tab where it is investigated (Services, Processes, Event log, Patches, Performance) |
| Is there a related ticket? | only when a ticket connector is configured or a ticket exists: the PSA, automatic and ClientSt0r tickets made for this alert |
| Was it verified as resolved? | **Verified** only when the monitor measured it clear while the agent was reporting. A person's resolve is *By a person* (their note, not a measurement; the monitor raises a new alert if it sees the problem again). A monitor that was closed (no longer applies, device retired) or a clear while the agent was silent is **Not verified** |

![An alert's eight questions: what happened, which device, when, how fresh the evidence is, why it matters, what to do, the ticket, and whether it was verified](screenshots/guide/alert-questions.png)

1. **What happened?** In plain words, from the monitor's own reading.
2. **How fresh is the evidence?** *Current* only while the device's agent is
   reporting; *Stale* evidence is never treated as healthy.
3. **What can I safely do?** The next step, and that acknowledging or
   resolving changes nothing on the device.
4. **Was it verified as resolved?** *Verified* only from a measurement, never
   from a person's resolve.

The alert list marks an open alert whose agent has gone quiet *evidence
stale* (or *no recent report*), and a resolved one says whether the monitor or
a person resolved it.

### What the monitor measured (0.281)

From 0.281 every monitor writes its evidence beside the detail it always
wrote (`apps/api/src/monitoring/evidence.ts`, security-invariants §288), and
the alert shows it as **What the monitor measured**:

| Field | Meaning |
|---|---|
| metric, value, threshold, unit | the reading and the monitor's own line: free space 4.2% against 10%, 3 matching events against 1, 47 days since a restart against 30 |
| subject | what it was about, from the monitor's own configuration: a drive (`C:`, `/home`), a service, an event log, a backup drill's scope, a policy id |
| observed at | when the reading was taken: the live sample, the agent's check, the inventory pass, the patch scan, the provider's newest report, the newest volume sample; never later than when it arrived |
| source | the heartbeat, the monitor report, the server noticing silence, the inventory pass, the patch scan, update-install results, the stored warranty date, the backup provider, the security score sweep, the rotation record, the volume history, a network check |
| freshness | **current** while the reading is inside its source's window (a live sample 15 minutes, a monitor report 30 minutes, the inventory 48 hours, a backup report 48 hours, a patch scan 7 days, …), **stale** after it, in words |

A resolve adds the **recovery**: when it ended and how. *The monitor read
normal again*, with the reading that cleared it (free space back at 31%,
the service running, no matching events for the quiet period); *the
condition no longer applies* when the monitor, the drive or the computer
went away or a quality rule closed it, with nothing measured; or *a person
resolved it*, with nothing measured. A person's resolve is never a
measurement.

**A delayed observation never overwrites newer evidence.** An open alert is
updated by a new observation only when it is not older than what the alert
already holds: its *last seen* time or its evidence's observed time. A
report that arrives late, a sweep that started before a heartbeat it lost
the race to, or an agent resending an older report changes nothing; the
write itself is a compare-and-set on *last seen*. A device whose clock runs
fast cannot pin the evidence in the future: an observation is never later
than the moment the server received it.

Alerts raised before 0.281 have no structured evidence; their detail reads
as before. The field names follow proposal P26 to ClientSt0r
(`INTEGRATION_COORDINATION.md`), but nothing new is sent to ClientSt0r in
0.281: the revision 3 alert is unchanged. The whole workflow is local: acknowledge while you
investigate, then resolve with a note. A ticket is never required.

Under the questions, **Why was this alert generated?** (the monitor, what it
watches, and how the severity was decided) and **Classification details** (a
known pattern, a catalogued event, the event level, or "unverified"), then
*View raw event*, *View similar alerts* and *View matching monitor rule*. The
alert list shows a small badge for an event alert's class (*known failure*,
*known warning*, *informational*, *unverified*, *partly checked*).

## False positives and alert quality rules (0.67)

An alert that was not a real problem is **reported**, not silenced. Fixing
the cause is a **rule**, which is proposed, tested and approved before it
changes anything. The two are kept apart on purpose.

### Report false positive

On any alert (except a site outage), *Report false positive* shows the alert,
its monitor and classification, the original event, how many similar alerts
you can see and on which devices, and asks why:

*Known harmless event*, *Incorrect severity*, *Duplicate alert*, *Expected
activity*, *Incorrect threshold*, *Monitoring rule too broad*, *Incorrect
correlation*, or *Other* (which needs a comment).

- **Also resolve this alert** resolves that one alert, nothing else.
- **Recommend preventing similar alerts in the future** adds the report to a
  recommendation for that monitor and event signature in that customer. It
  shows the proposed handling as a suggestion.
- **A report changes no monitor and creates no rule.** Anyone who can see
  the alert can report it, once. The report is in the alert's history and
  audited (`ALERT_FALSE_POSITIVE_REPORTED`, without the comment).

### Recommendations

*Monitoring → False positives & rules* lists open recommendations: the issue, the
recommendation, its impact and a caution. More reports, from more people and
on more devices, raise its priority. **They never approve anything.**
*Preview matching events* tests the suggested rule against stored alerts
without saving it. *Edit scope and propose* turns it into a proposed rule;
*Dismiss* closes it with a note.

### Alert quality rules

A rule names:

| | |
|---|---|
| **Scope** | one device, a device group, a customer, one monitor, an operating system, or every customer (*platform*, Platform Admin only). It never reaches outside its customer. |
| **Which alerts** | the monitor key and, for an event-log monitor, the event fingerprint or both the provider and the event id (plus optional levels, status code, component). A rule on a monitor's every event is refused (`RULE_TOO_BROAD`). A threshold monitor (disk space, offline…) takes no event conditions and cannot be changed everywhere at once. |
| **What it does** | *suppress* (the event is still recorded, no alert), *lower* to warning or info, *alert only at a count* in one report, or *alert only after repeated reports*. |
| **How long** | *temporary* (ends by itself, at most 90 days) or *permanent* with a review date (at most a year). |

A rule only ever makes an alert quieter: it never raises one above the
monitor's severity, and the classifier's own rules (0.66) still apply first.

**Precedence.** When two active rules match, the narrower scope wins
(device, group, customer, monitor, OS, platform); then the one with more
conditions; then the one that keeps more of the alert. There is one active
rule per scope and conditions (`RULE_CONFLICT`).

**Proposing and testing.** A proposal changes nothing. While pending, a rule
is evaluated in **shadow**: it is counted on matching alerts but not applied.
*Test proposed rule* replays it over the last 90 days of stored alerts (at
most 5,000) and the recorded event signatures, and shows what would have
been suppressed or lowered, on which devices and customers, and any
**dangerous matches**: events the classifier knows as genuine failures, or
Security-log events.

**Approving.** Approval needs a test of the current revision less than seven
days old (`SIMULATION_REQUIRED`), an explicit acceptance of any dangerous
matches (`DANGEROUS_MATCHES`), and someone who may configure monitoring for
that scope. A **high-risk** rule — one that lowers a critical monitor, or
touches the Security log, a backup monitor, storage events, every customer,
or has dangerous matches — needs a **second, different approver**
(`SECOND_APPROVER_REQUIRED`). Approving may ask you to confirm it is you
(*Settings → Confirm it is you*, *Approving alert quality rules*, off by
default). On approval, open alerts it covers are re-checked at once, each
change recorded as *Reclassified*.

**Rolling back, revising, expiring.** *Roll back now* ends a rule at once; if
it had replaced an earlier version, that version is restored. *Revise* makes
a new proposal that replaces the active rule only once approved; the old
version is kept. A temporary rule expires in the monitoring sweep; a
permanent one past its review date is flagged *review overdue* and keeps
working. Every step is in the rule's history and the audit log
(`ALERT_QUALITY_RULE_PROPOSED`, `_EDITED`, `_APPROVED`, `_REJECTED`,
`_ROLLED_BACK`, `_EXPIRED`).

**Notifications and tickets.** Rules apply before an alert is raised, so a
suppressed alert notifies nobody and opens no ticket. A lowered alert is
notified at its new severity. Automatic tickets are also de-duplicated: the
same event signature on the same device within 24 hours links to the
earlier ticket instead of sending a new one.

**Who hears about it.** A proposal, approval, rollback or expiry is mailed to
confirmed recipients: Platform Admins for a platform rule, the customer's
owners for a customer's. A `notifications` pause stops the mail.

### The page

*Monitoring → False positives & rules* also shows totals (reports, pending
recommendations, rules awaiting approval, approved rules, temporary
exceptions, expiring in 7 days, review due, alerts prevented), the most
reported monitors, devices, customers and reasons, a 12-week accuracy
trend (the share of alerts nobody reported — unreported is not the same as
confirmed), filters, and **monitoring-quality checks**: monitors with a high
volume, flapping, never triggering, duplicated, with a sensitive threshold,
escalating informational events, often reported, or alerting after an agent
update; conflicting rules; rules that suppressed known failures; and rules
due for review. The checks are recommendations only.

### AI

The alert's *Ask AI* (Administration → AI) is advisory only. It can help read an
event; it never reports, proposes or approves anything. With no AI
configured, everything above works the same.

### Limits

- A customer with one person who configures monitoring cannot approve a
  high-risk rule: it needs a second approver.
- A backup monitor is recognised (for risk) by its key, name or provider
  containing "backup".
- The agent-update check uses each device's current agent version.
- A threshold rule is not shadow-counted while pending; the test covers it.
- *Alert only after repeated reports* is approximated in the test from the
  stored alerts.

## Alerts

There is **one alert per problem**, not per occurrence: while an alert is
open, a repeat raises its count (×3) and moves *last seen*. When the
monitor sees the problem clear, the alert resolves itself ("resolved
(cleared)").

- **Acknowledge** — "someone has this." Stops escalation. A note is optional.
- **Resolve** — closes it with a note (at least three characters). If the
  problem is still there, the next check raises a new alert.

Offline alerts wait three minutes before anyone is notified, so a device
that restarts does not page anybody.

### Site outages

When three or more devices at one site are offline and they are at least
half of that site, Rem0te raises a single critical **site outage** alert and
groups the offline alerts under it. While it is open the grouped alerts are
not notified on their own — one page for a site that lost its internet, not
forty. It clears when fewer than a quarter (or fewer than two) remain
offline; the grouped alerts still open are then notified normally.

Sites need at least three devices for this to apply.

## Maintenance windows

A maintenance window **holds notifications** for a customer (or every
customer), optionally only for some monitor keys, for up to 14 days and
scheduled up to 90 days ahead. Alerts are still raised and shown, marked
*maintenance*; anything still open when the window ends is notified then.
Ending a window early releases what it held at once.

A maintenance window is **not containment**. It changes who is told, not
what reaches a device. To stop changes reaching devices during an
incident, use [containment](containment.md).

## Who is notified

**Monitoring → Monitoring policies → Notifications** holds up to four escalation
levels. Each fires once an alert has been open (and unacknowledged) that
many minutes, for alerts at or above its severity, and sends to each of its
destinations (up to five): a JSON `POST` to a webhook (Slack- or Teams-style
incoming webhooks, a ticketing relay, your own device), or, from 0.34, an
email to a **confirmed recipient** — picked from the customer's (or the
global) list of addresses whose owners clicked a confirmation link, never
typed. The email carries only the alert's title and severity, the device
(or site), the customer and a link; see [Email and scheduled reports](email.md).
A level is fired once per alert; when the alert resolves, every level that
was notified is told.

```json
{ "type": "alert.notify", "level": 0, "alert": { "id": "…", "title": "PC-12 has been offline for 15 minutes", "severity": "warning", "state": "open", "business": "…", "computer": "PC-12", "firstSeenAt": "…" } }
```

![Notifications: two escalation levels, the ClientSt0r ticket option, and Save](screenshots/guide/monitoring-notify.png)

1. Level 1 fires at once for warnings and above.
2. Level 2 fires after 30 minutes unacknowledged, for critical alerts only.
3. Offer alerts at or above a severity to ClientSt0r for a ticket.
4. **Save** — asks you to confirm it is you only when *Settings → Confirm it is you* asks for
   `monitoring.notify` (off by default from 0.64).

A customer uses its own policy if it has one, otherwise the global one.

- A customer's policy is set by a **Business Owner** of that customer or the
  MSP; the global one by the MSP.
- **Saving can ask you to re-authenticate** (`monitoring.notify` in *Settings → Confirm it is you*, off by
  default from 0.64): a destination receives alert text, including device names.
- A customer destination must be `https` on a public host name — no IP
  addresses, `localhost` or internal names. The audit log records hosts only,
  because a webhook URL's path is often its secret; people who cannot change
  the policy see addresses shortened.
- An email destination must be a confirmed recipient of the policy's own
  scope, checked when the policy is saved and again when mail is sent. A
  `notifications` containment pause stops alert emails; webhooks keep going.

### Tickets in ClientSt0r

With **Offer alerts to ClientSt0r** on, alerts at or above the chosen
severity are sent to ClientSt0r as signed alert events (`alert.raised`,
`alert.updated`, `alert.resolved`). `alert.raised` is sent when the first
notification would be, so a maintenance window holds it as well. ClientSt0r decides whether to open a
ticket and links it back; the alert then shows the ticket. A *restart pending* alert also carries a redacted
patch summary (0.30) for the ticket. Details and the
contract routes are in [the ClientSt0r integration](integration-clientst0r.md).

**Nothing is lost when a write fails (0.281, §288).** Each event is recorded
as owed before it is signed and stored, and the owed record is deleted once
every mapped organization has its event. If storing it fails (until 0.281
that was only logged, and that event was lost), the monitoring sweep tries
again, the alert's owed events in order, backing off to at most an hour
between tries, until it is stored. The database allows one event per owed
record per organization, so a retry, a restart or two API instances never
send ClientSt0r a second one. A retried event carries the alert as it is
when it is written. Events are kept (never pruned), so ClientSt0r can poll
from any sequence; pushing them stops after 7 days, polling never does.
`MONITOR_SWEEP=off` stops the retries with the rest of the sweep.

## Change history and software

Every inventory is compared with the one before. Changes to hardware,
operating system, disks, network adapters and installed software are kept
on the device's **Monitoring** tab — "software added: 7-Zip 24.08",
"memory changed: 16 GB → 32 GB". The first inventory is the baseline and
records no changes.

Installed software comes from the Windows uninstall registry (64- and 32-bit),
skipping system components and updates, up to 500 entries. Agents older than
0.29 do not report it; the tab says so.

From 0.284 the history also records:

- **Hostname** (category *identity*): when the agent that acts for the device
  reports a new name on its heartbeat (a change of case alone is not one), and
  when someone renames the device in the console (*Name*).
- **Adapter addresses** (category *network*): an adapter's IPv4 address,
  gateway, and DHCP or static addressing, compared only when both inventories
  carried the value, so a reading that was missing is never a change. A laptop
  on DHCP records a change each time its address moves.
- **Warranty end date** (category *warranty*): entered, changed or cleared by
  hand, or moved by a vendor lookup.
- **Re-enrolment and agent replacement** (category *agent*): the installer run
  with an enrolment token made for this device (*re-enrolled*), and the move
  from the standard to the signed agent (*replaced*).

Each is written beside the audit-log row the same action already writes. The
audit log stays the record of who did it; this is the device's own history.

## Operator settings

| Variable | Default | Meaning |
|---|---|---|
| `MONITOR_SWEEP` | on | `off` stops the sweep (offline, agent silent, restart pending, outage correlation, notification) |
| `MONITOR_SWEEP_SECONDS` | 60 | how often the sweep runs |
| `MONITOR_OFFLINE_HOLD_SECONDS` | 180 | how long an offline alert waits before notifying |
| `MONITOR_FORECAST_SECONDS` | 3600 | how often the disk forecast is redrawn (0.239) |

## Troubleshooting

- **No alerts at all** — check Monitoring → Monitoring policies has monitors (add the
  recommended ones), and that the device's Monitoring tab lists them.
- **A service monitor never fires** — the service name is the short name
  (`Spooler`, not *Print Spooler*). The tab shows what the agent reported.
- **Nobody was notified** — the alert's history shows each notification and
  its HTTP result. Check for an active maintenance window, an acknowledged
  alert, or a level whose minimum severity is above the alert's.
- **A device shows "agent silent" but no alert** — the agent-silent monitor
  exists only where someone added it — with *Add recommended* (0.36.1) or
  under New monitor. The Offline monitor does not fire for
  it, because RustDesk still reaches the device.
- **A disk-errors alert that is not about a disk** — open it and read *Classification
  details*. *Unverified* means Rem0te does not know that provider's event: the
  alert has the monitor's severity. If the event is harmless, resolve the alert
  and narrow the monitor (levels or a provider). A `disk-errors` monitor someone
  edited before 0.66 still has its old parameters — compare it with the
  recommended ones above.
- **An alert was not raised although the event is in the log** — open the
  device's Monitoring tab: the event's signature is recorded. Then *Alerts →
  False positives & rules*: an active rule for that scope may suppress it. An
  alert a rule changed says *changed by a rule* and names it.
- **Approve is greyed out** — the rule has not been tested, or the test is for
  an older revision or more than a week old: *Test proposed rule* again. A
  high-risk rule you approved first waits for someone else.
- **`RULE_TOO_BROAD`** — name the event fingerprint (or the provider and event
  id), or scope a threshold rule to a customer, group or device.
- **An alert says "partly checked"** — the agent counted more matching events
  than it sent (agents older than 0.66 send one). Look in the device's event
  log at the time of the alert for the others.
- **Forty offline alerts for one site** — the site needs at least three
  devices assigned to it for outage grouping to apply.
