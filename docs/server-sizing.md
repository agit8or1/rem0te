# Server sizing

*Added in 0.33; heartbeat figures re-measured in 0.34; the automatic-snapshot cost measured in 0.36; the console's reads measured in 0.108; the dashboard and the device reports counted in the database in 0.150, and the health report's open alerts in 0.152.* How big a server to give Rem0te for 50, 250, 1,000 and 5,000 devices, and why.

Every figure here is labelled:

- **measured** — taken on 2026-11-11 with `apps/api/scripts/bench-heartbeat.mjs` (a load script that starts its
  own API against a scratch database) or by inserting and rolling back synthetic rows in a scratch PostgreSQL 16
  database. The host was a shared 16-core, 8 GB Ubuntu 24.04 machine running other work (load average 4–5 in
  0.33, 3–17 during the 0.34 runs), so treat measured CPU and latency as *this host under load*, not a lower bound.
- **estimated** — worked out from a measured figure and a cadence in the code, or from RustDesk's documented
  behaviour. Nothing labelled estimated was observed on a real fleet.

Nothing here has been observed on a production fleet of these sizes. The largest measured run was 5,000
synthetic devices (0.34).

## The short answer

| Devices | vCPU | RAM | Disk (SSD) | PostgreSQL | Notes |
|---|---|---|---|---|---|
| 50 | 2 | 2 GB | 20 GB | same host, defaults | Anything that runs Ubuntu 22.04 runs this |
| 250 | 2 | 4 GB | 40 GB | same host, `shared_buffers` 512 MB | |
| 1,000 | 4 | 8 GB | 80 GB | same host, `shared_buffers` 2 GB | Heartbeats use about 0.2 of a core |
| 5,000 | 8 | 16 GB | 200 GB | separate host or dedicated cores, `shared_buffers` 4 GB | One API process measured 49–72 heartbeats/s against the 27.8 needed — see below |

The disk column is for a year of history with room for backups and client downloads; the database part of it is
far smaller (see *Database growth*). Relay bandwidth depends on concurrent remote sessions, not on the number of
devices, and is sized separately.

## Sizing calculator (0.239)

**Administration → Server sizing** (Platform Admins; linked from System status, found with Ctrl+K) and
`node scripts/sizing.mjs` work the figures on this page out for your fleet: devices, customers, heartbeat
interval, the retention windows ([data-retention.md](data-retention.md), [metric-history.md](metric-history.md)),
remote sessions a month, sessions at once and how many are relayed, and terminal transcripts. They give
processor, memory, disk, PostgreSQL `shared_buffers`, the database once every retention window is full and its
growth a month, one API process's headroom, and relay bandwidth. Both run `apps/web/lib/sizing.ts`; nothing is
read from or written to the server.

```bash
node scripts/sizing.mjs --endpoints 1200 --customers 60 --concurrent-sessions 15
node scripts/sizing.mjs --endpoints 5000 --metric-hourly-days 400 --json
```

**Every figure says how it was reached**, and where its coefficient comes from:

| Basis | Meaning |
|---|---|
| measured | a coefficient this page records from a benchmark (bench-heartbeat, bench-console, rows inserted and rolled back) at that size |
| interpolated | between two measured or documented sizes — 1,200 devices is interpolated: the calculator has not been recalibrated from the 0.248 capacity matrix's simulated run at 1,200 across 60 customers, which disagrees with it on API memory (see *The capacity matrix*) |
| extrapolated | past the largest measured size. **Above 5,000 devices every heartbeat-driven figure is extrapolated** until the capacity matrix is run at 10,000 and 25,000 on a dedicated machine (`ops.capacity-large-runs`); the page and the command say so |
| estimated | measured row sizes × the cadences in the code × your retention windows; never observed on a fleet |
| documented | the recommendation in *The short answer*, or RustDesk's own documentation |

The coefficients:

| Coefficient | Value | Source |
|---|---|---|
| API CPU per heartbeat | 35–39 ms at 1,000, 46–51 ms at 5,000; interpolated between, the 1,000 figure below it, a straight line past 5,000 | measured, *Heartbeats* (0.34) |
| PostgreSQL CPU per heartbeat | 7–9 ms | measured at 1,000 (0.34) |
| Transactions per heartbeat | 23.5–28.5 | measured at 1,000 (0.195) |
| One API process's throughput | 109–136 /s at 1,000, 49–72 /s at 5,000; the lower end is used, and past 5,000 the 5,000 figure is held (optimistic: it fell between the two) | measured (0.34) |
| API memory | 300 MB idle, 510 at 1,000, 575 at 5,000 (bench-heartbeat); 935 at 10,000 and 1,302 at 25,000 (bench-console, heap capped) | measured |
| vCPU, RAM, disk, `shared_buffers` | *The short answer* at 50, 250, 1,000 and 5,000; between two sizes interpolated and rounded up (vCPU to an even number, RAM to 2 GB, disk to 10 GB); past 5,000 the 5,000 size scaled | documented |
| Bytes per row | the *Database growth* table and metric-history.md's (196 / 223 / 200 B for the metric tables) | measured |
| Rows per device | 6 commands and 2 changes a day, 1 diagnostic and 2 alerts (3 events each) a month, one metric sample per heartbeat (at most one a minute), 24 hourly rows a day, one volume row per volume per six-hourly pass, ≈ 78 KB of automatic snapshots | estimated, from the code's cadences |
| Remote sessions | 369 B + 6 events × 209 B + 4 audit entries × ≈ 760 B, kept for ever | measured rows; the sealed audit size estimated |
| Terminal transcripts | at most 9 MB per session (1 MB typed + 8 MB printed, `remote-ops/limits.ts`) × sessions kept; an upper bound, because no typical size has been measured | the code's caps |
| Relay per session | 30 K/s – 3 M/s at 1920×1080, about 100 K/s for office work, read as bytes per second | RustDesk's documentation; not measured by Rem0te |
| Heartbeat traffic | ≈ 1.5 KB on the wire | estimated (820 B of JSON measured) |

The calculator reproduces this page's figures at 1,000 and 5,000 devices (5.6 and 27.8 heartbeats a second,
about 0.2 and 1.4 cores of API CPU, 510 and 575 MB, 4 / 8 / 80 and 8 / 16 / 200), metric-history.md's ≈ 770 MB
per 1,000 devices, and the per-device growth below; `apps/web/scripts/unit-sizing.mjs` (CI) checks each. What
it does not model: audit entries other than sessions' (count your own on System status → Data retention),
chat, client downloads, backups of the database, and customers, which have no measured effect (the benchmarks
used one customer per 30 devices; the 0.248 capacity matrix ran 1,200 across 60 customers, simulated, and the calculator does not yet use it). A heartbeat interval other
than 180 s is a what-if: the agent's is fixed.

## Heartbeats: the load that scales with devices

The Windows agent heartbeats every **3 minutes** (`Rem0teHeartbeat` scheduled task). That is the only work every
enrolled device does all the time.

| Devices | Heartbeats per second (estimated: N ÷ 180) | API CPU for them (estimated from the measured ≈ 35 ms each; ≈ 50 ms at 5,000) |
|---|---|---|
| 50 | 0.3 | 1% of one core |
| 250 | 1.4 | 5% of one core |
| 1,000 | 5.6 | 20% of one core |
| 5,000 | 27.8 | 1.4 cores |

Per steady-state heartbeat (nothing due; measured in 0.34, 1,000 devices, rounds after warm-up, load average
3–11; 0.33's figures in brackets):

| What | Measured |
|---|---|
| API CPU, total | **≈ 35–39 ms** [≈ 70 ms]; 61–71 ms in one run at load average 10. All of it in the Node process, including Prisma's query engine: no `sqlite3` child per heartbeat since 0.34 (see below) |
| PostgreSQL CPU (the backends serving the API) | ≈ 7–9 ms [≈ 9 ms] |
| Database work | ≈ 24–27 transactions, 4 rows updated, ≈ 0 inserted [unchanged] |
| Request / response body | 451 B / 369 B of JSON (plus HTTP and TLS overhead) |
| Latency at 4 in flight | p50 45–50 ms, p95 55–140 ms [p50 160 ms, p95 290–490 ms] |
| Latency at 16 in flight | p50 113–126 ms, p95 150–255 ms [p50 330–370 ms, p95 680–840 ms] |
| **Throughput of one API process** | **61–83 /s at 4 in flight; 109–136 /s at 16 in flight** (61–71 /s in the run at load average 10) [18–23 /s; 34–41 /s] |
| API memory (RSS) | ≈ 300 MB idle, 415–510 MB under this load |

At 5,000 devices (measured, 16 in flight, two rounds, load average 6–7): **49–72 heartbeats a second at 46–51 ms
of API CPU each**, p50 190–245 ms, RSS ≈ 575 MB. The 0.33 build on the same host and fleet, immediately after (load
average 11–15): 26–34 a second at 84–118 ms.

A heartbeat inserts nothing in steady state: it updates the device's node, device and live-state rows. The
growth comes from the work it hands out (inventory every 6 hours, update scans every 12 hours) and from people.

### 5,000 devices on one API process

5,000 devices need 27.8 heartbeats a second, sustained. In 0.33 one API process measured 18–41 a second, which
fit without headroom. Most of that cost was one thing: **every heartbeat ran a `sqlite3` process** to ask hbbs's
peer table whether the device's RustDesk ID had ever registered (`peerRegisteredWithHbbs`). The query was
trivial; starting a process for it was not, and it cost the Node process as much again as the child.

Since 0.34 one `sqlite3` reads the whole peer table at most once every `HBBS_PEER_CACHE_SECONDS` (default 10,
clamped to 1–30) and every heartbeat in between answers from memory — one process per 10 seconds instead of 28 a
second. The answer cannot be staler than that window; an unreadable database still answers *unknown* (see
[architecture.md](architecture.md)). Measured at 5,000 devices, one process did 49–72 heartbeats a second: 1.8–2.6×
what 5,000 need, on a host that was busy with other work.

That headroom is for the steady state. After an outage every agent comes back within the same few minutes, and a
device's first heartbeat with its inventory costs ≈ 77 ms of API CPU (**measured** at 5,000 in 0.34), so a fleet
reconnecting at once is still worth watching: heartbeat latency is in the API log. More than 5,000 has been
run only once, simulated, on a shared host (below).

**10,000 devices on one API process (simulated, 2026-12-25).** 10,000 devices need 55.6 heartbeats a second.
`bench-heartbeat.mjs`, run directly with the capacity matrix's parameters on a 0.283 build (500 customers,
3 rounds at 16 in flight, scratch database, loopback only), carried **64–78 a second**: in its slowest round
**1.15×** what 10,000 need, against 2.7× at 5,000 in the same run (74–79 /s). p95 was 249–452 ms, API CPU
48–57 ms and 25 transactions per heartbeat, and the API held about 700 MB. Treat 10,000 on one API process as
**the ceiling with no margin**, not a target. A reconnect after an outage, at ≈ 77 ms of API CPU per first heartbeat, would exceed it.
A single API process cannot be scaled out (next paragraph), so above about 8,000 devices
plan for a dedicated host with faster cores. The figures are simulated, from the shared 8 GB host that also runs
production, with a load average of 2–3. The capacity matrix itself was not used, because it refuses 10,000 on that host. So
they are not the dedicated-machine run `ops.capacity-large-runs` asks for, and the calculator still labels
everything past 5,000 extrapolated.

Running two API processes behind the proxy is **not supported**: the stale-device sweep, monitoring sweep,
client-update sweep and audit sealer run inside the API process and would run twice. More cores help PostgreSQL
and the web process, not the API's single event loop.

### First contact and inventory

A device's first heartbeat and its first inventory (a synthetic 150-application list) cost ≈ 110–125 ms of API
CPU together in 0.33 and ≈ 77 ms in 0.34 at 5,000 devices (**measured**), and the inventory upload took 55–125 ms. The inventory request is ≈ 14 KB of JSON
(**measured** for 150 applications). Enrolling a few hundred devices in an hour is not a sizing concern; a mass
re-install across 5,000 devices is, for the same reason as above.


### Chat (0.34)

Chat adds almost nothing per device. A heartbeat from a signed agent that can chat makes one more indexed lookup:
is a chat open here? It uses the partial unique index on open conversations. Other devices do no extra work.

An **open** chat adds a long-poll: one request every 25 s or less while the window is up, each a few indexed
queries. While the poll is held the API keeps a timer and re-reads the database every 10 s; it holds no database
connection. Fifty chats open at once come to about two requests a second, small next to 27.8 heartbeats a second at
5,000 devices. `CHAT_MAX_WAITERS` (default 500) caps how many polls are held at once; past it, polls are answered at
once and the agent backs off. The held polls live in the API process, which is one more reason it runs as a single
process. These are **estimates** from the code path; chat has not been load-tested
([chat.md](chat.md#capacity)).

### Automatic snapshots (0.35)

From 0.35 the server asks each current Windows device for its process list, service list and network adapters on
its own ([diagnostics.md](diagnostics.md#automatic-snapshots)): every 6 hours per key by default, and every 5 minutes
for a key whose tab someone has open. The request rides on the heartbeat the device already sends; there is no
sweep over the fleet.

| What | Figure |
|---|---|
| Stored size of one snapshot (**computed** by `unit-snapshot-schedule.mjs` from the real sanitiser, rows shaped like a desktop's) | processes (250) ≈ 35 KB, services (280) ≈ 41 KB, adapters (4) ≈ 2 KB; each capped at 128 KB |
| Uploads at 5,000 devices, every 6 h (**estimated**) | 3 × 4 × 5,000 = 60,000 a day: **0.7 a second**, beside the 27.8 heartbeats a second |
| Data uploaded and written (**estimated**) | ≈ 1.6 GB a day |
| Kept (**estimated**) | one completed automatic run per key per device: ≈ 78 KB × 5,000 ≈ **400 MB**, flat |
| Extra work per heartbeat when nothing is due (**measured** in 0.36, below) | 0.35 as shipped: ≈ 3 more database transactions per heartbeat (≈ 30–31 against ≈ 27–28 with snapshots off). From 0.36: none — the same ≈ 26–28 as with snapshots off |
| After an upgrade or an outage | every device is due at once; `SNAPSHOT_MAX_PER_MINUTE` (default 120) spreads 15,000 runs at 5,000 devices over ≈ 2 hours (2 uploads a second) |

Processes every hour instead would be 120,000 uploads and ≈ 4 GB a day for a list that is out of date within minutes
of being taken; that is why it has the open-tab interval instead.

#### Measured in 0.36

0.35 shipped with the per-heartbeat cost estimated, not measured. 0.36 re-ran `bench-heartbeat.mjs` with automatic
snapshots on (`BENCH_SNAPSHOTS=on`, the default): during warm-up every synthetic device is asked for, and
answers, all three keys with desktop-sized results (250 processes, 280 services, 4 adapters), and the steady-state
rounds then measure heartbeats with nothing due. 16 in flight, three rounds each, on the shared host at load average
4–12 (2026-11-12):

| Build, fleet | Snapshots | Transactions per heartbeat | API CPU per heartbeat | Throughput |
|---|---|---|---|---|
| 0.35, 1,000 | off | 25.9–27.9 | 37.3–37.7 ms (56 ms in a round during a load spike) | 71–126 /s |
| 0.35, 1,000 | on | **29.6–30.9** | 41.0–42.0 ms (56 ms in one round) | 86–113 /s |
| 0.35, 5,000 | off | 27.4–28.7 | 42.6–45.6 ms | 92–120 /s |
| 0.35, 5,000 | on | **30.4–31.1** | 43.6–65.4 ms | 55–93 /s |
| 0.36, 1,000 | on | **25.7–28.6** | 37.6–37.9 ms (49 ms in one round) | 98–122 /s |
| 0.36, 1,000 | on, `SNAPSHOT_QUIET=off` | 29.7–30.3 | 40.1–51.2 ms | 75–115 /s |
| 0.36, 1,000 | off | 27.1–28.1 | 43–86 ms (load average 7–11 during this run) | 42–60 /s |
| 0.36, 5,000 | on | **26.9–28.2** | 38.9–72.0 ms | 43–121 /s |
| 0.36, 5,000 | off | 27.7–29.0 | 39.8–63.1 ms | 67–88 /s |

The transaction count is the steady figure; CPU and throughput moved with the host's other work by more than the
difference being measured, so read them as a range, not a comparison. Every round asked for no snapshot (the
*asked* column was 0 throughout), so the difference is purely the cost of deciding nothing was due.

**What regressed, and the fix.** In 0.35 every authenticated heartbeat from an eligible device ran three reads to
decide whether a snapshot was due: the device, its node, and a grouped query over its snapshot runs — about three
more transactions and, on the quieter runs, roughly 3–4 ms of API CPU per heartbeat, against the 1–2 ms 0.35
estimated. Almost every one of those heartbeats concluded *nothing is due*, because a key is due every 6 hours and a
device heartbeats every 3 minutes. From 0.36 the API remembers, per device and in memory only, when the soonest
key falls due (capped at an hour) and skips the three reads until then. Anything that would make a key due sooner
ends the window at once: a tab being opened (checked on every heartbeat, from memory), a result arriving, a run
expiring, a change to the intervals. The one thing it cannot see is a row changed in the database behind the API's
back (by hand, or by the retention sweep); that is picked up when the window ends, at most an hour later. With
snapshots on, a steady-state heartbeat now costs what it did with them off. `SNAPSHOT_QUIET=off` restores the 0.35
behaviour, which is what the row above measures. The map holds at most 50,000 devices and is emptied if it
reaches that; a restart empties it too, which costs one full check per device.

Warm-up with snapshots on (**measured**, 0.35 build): the result upload averaged 47–83 ms at 1,000 and 76–79 ms at
5,000, and the first heartbeat, inventory and three snapshots together cost ≈ 194–205 ms of API CPU per device
(≈ 100–124 ms without the snapshots). That is the cost the `SNAPSHOT_MAX_PER_MINUTE` pacer spreads out after an
upgrade. A stored snapshot measured 4,776 bytes per row (heap plus indexes) for the bench's results, whose payloads
are smaller than a real desktop's; the ≈ 78 KB per device above is the computed figure for real ones.

#### Measured in 0.195

The 2026-12-12 audit asked for a performance pass with before-and-after measurements. A CPU profile of the API
under `bench-heartbeat.mjs` showed most heartbeat time is Prisma query work. A query log of the steady rounds
showed three reads repeated within one heartbeat:
- the monitoring step read the computer and its monitors twice, once for live-sample alerts and again for the
  agent's `monitor` block;
- a legacy-channel heartbeat read the update-trust mode twice, once for the update gate and again for the
  migration step.

0.195 reads each once (`MonitoringService.heartbeatStep`; the gate's answer is reused). The result is unchanged:
resolving both kinds of monitor together evaluates the same groups for every key (see `rulesFor`), and
`e2e-monitoring` (142/0), `e2e-group-policies`, `e2e-alert-quality`, `e2e-dual-agent`, `e2e-agent-upgrade`,
`e2e-auto-migration` and `e2e-signed-updates` all pass.

1,000 computers, 16 in flight, three rounds, automatic snapshots on, on the shared host at load average 3–5
(2026-12-13):

| Build | Transactions per heartbeat | API CPU per heartbeat | Throughput |
|---|---|---|---|
| 0.194.3 | 26.6–28.5 | 53.9–86.6 ms | 43–94 /s |
| 0.195.0, run 1 | 23.5–25.3 | 46.3–58.8 ms | 74–99 /s |
| 0.195.0, run 2 | 24.3–24.4 | 44.5–46.9 ms | 95–106 /s |

As in 0.36, the transaction count is the steady figure: about three fewer per heartbeat, which is about 11%.
CPU and throughput moved with the host's other work by more than the difference, so they are not claimed as a
gain. The bench answers no security scan, so every steady heartbeat also paid the scheduled security check's
three reads (its quiet window starts only once nothing is due). A real agent answers them, so production
heartbeats do not pay these reads.

## Database growth

Measured on-disk cost per row, **heap plus every index**, from 20,000 synthetic rows per table shaped like what the
services write (5,000 for diagnostics), inserted and rolled back in one transaction:

| Table | What a row is | Bytes per row (measured) |
|---|---|---|
| `Endpoint` | one per device | 531 |
| `RustdeskNode` | one per device | 634 |
| `EndpointEnrollment` | one per device | 274 |
| `EndpointInventory` | one per device, overwritten each pass; 150 applications | 4,266 (of which the software list ≈ 2,600) |
| `EndpointCommand` | an inventory, update-scan, event-log or diagnostic instruction | 472 |
| `EndpointChange` | one inventory difference (software version, disk, …) | 196 |
| `ActivityLog` | one audit entry (browser user agent, ~100 B of metadata) | 551, plus ≈ 209 once sealed (**estimated** from the sealer's three fields) |
| `MonitorAlert` | one alert | 466 |
| `MonitorAlertEvent` | raised / notified / acknowledged / resolved | 174 |
| `SupportSession` | one remote session | 369 |
| `SupportSessionEvent` | one session state change | 209 |
| `DiagnosticRun` | one diagnostic with a 4 KB result (results are capped at 32 KB) | 4,491 |

**From 0.34 these tables are pruned** by the retention sweep ([data-retention.md](data-retention.md)): finished
commands and diagnostics after 90 days, inventory changes and resolved alerts after 400, unused tokens after 30 days
past expiry; session rows are kept and only their events' detail is trimmed after 400 days. Before 0.34 nothing here
was pruned. The audit log *cannot* be pruned in place: rows are sealed into a hash chain and a trigger refuses
changes (see [containment.md](containment.md)); deleting rows is detected as tampering. It is the one table that
keeps growing.

### What grows, and how fast (estimated)

| Source | Rate assumed | Per device per year |
|---|---|---|
| Automatic collections (`EndpointCommand`) | 4 inventories + 2 update scans a day (the 6 h / 12 h cadences in `endpoint-inventory.service.ts`) | ≈ 1.0 MB |
| Inventory changes (`EndpointChange`) | 2 a day (software updates) | ≈ 0.15 MB |
| Remote sessions | 2 a month, each 1 session + ~6 events + ~4 audit entries | ≈ 0.11 MB |
| Monitor alerts | 2 a month, each 1 alert + 3 events | ≈ 0.02 MB |
| Diagnostics | 1 a month at 4 KB | ≈ 0.05 MB |
| **Total** | | **≈ 1.3 MB per device per year** |

So roughly: 50 devices ≈ 70 MB a year, 250 ≈ 330 MB, 1,000 ≈ 1.3 GB, 5,000 ≈ 6.5 GB, plus the fixed ≈ 6 KB per
device. That is the rate *without* retention (every release before 0.34). With the 0.34 defaults the
history levels off (**estimated** from the rates above and the windows): commands at 90 days' worth (≈ 0.25 MB per
device), changes at 400 days' (≈ 0.16 MB), alerts and diagnostics at a few tens of KB, so a device's pruned
history settles at about **0.45 MB** after its first year. Remote sessions and their audit entries (≈ 0.11 MB a
year) are kept, and grow, as does every other audit entry. See [data-retention.md](data-retention.md) for the windows and how to change them. Your rates will differ: a fleet with heavy software churn, frequent diagnostics or many sessions grows
faster. Measure your own with:

```sql
SELECT relname, n_live_tup, pg_size_pretty(pg_total_relation_size(relid))
FROM pg_stat_user_tables ORDER BY pg_total_relation_size(relid) DESC LIMIT 15;
```

### The 0.32 additions that grow with time

| Feature | What it writes | Growth |
|---|---|---|
| Audit chain (0.28) | every audit row gains its hash and sealed references; an `AuditCheckpoint` every 15 minutes | ≈ 0.2 KB more per audit row; checkpoints ≈ 35,000 a year, a few MB |
| Monitor alerts | `MonitorAlert` + `MonitorAlertEvent`; one open alert per problem (partial unique index), so a problem that persists counts occurrences on its open alert rather than adding rows | ≈ 1 KB per alert with its events |
| Scheduled client updates | one `CLIENT_UPDATE_AUTO_QUEUED` audit entry per device each time a policy queues an update | ≈ 0.76 KB × devices per client release |
| Report exports | one `REPORT_EXPORTED` audit entry per CSV; the CSV itself is streamed and not stored | ≈ 0.76 KB per export |
| Metric history | **does not exist.** CPU, memory and disk are latest values on the device's row, overwritten each heartbeat | none |
| Chat (0.34) | `ChatConversation` + `ChatMessage`; two audit rows per chat (start, end) and one per prune pass that deleted anything | ≈ 0.3 KB per message plus the text; deleted 400 days after the chat ends |

## PostgreSQL

- **Connections.** Prisma's pool defaults to `2 × CPU cores + 1` per process. The bench opened 7 backends at 4
  requests in flight and 22 at 16 (**measured**). PostgreSQL's default `max_connections` of 100 is enough for one API,
  the web process and maintenance at every size here; add `?connection_limit=` to `DATABASE_URL` only if the
  database is shared.
- **Memory.** `shared_buffers` at about 25% of RAM on a dedicated database host, or 512 MB – 2 GB on a shared one.
  The whole working set at 5,000 devices (the per-device rows, about 30 MB, plus recent history) fits in memory.
- **Write load.** ≈ 24 commits and 4 row updates per heartbeat (**measured**): ≈ 670 commits a second at 5,000
  devices. Those updates rewrite the same rows over and over, so leave autovacuum on; the rows a heartbeat updates
  are small. Put the database on SSD.
- **Backups** grow with the history above. `pg_dump` of a 1,000-device, one-year database is in the low gigabytes
  (**estimated**).

## RustDesk: hbbs and hbbr

The ID server (hbbs) and relay (hbbr) are separate programs; Rem0te only reads hbbs's database.

- **hbbs** handles registration and hole-punching. Each RustDesk client re-registers every few seconds and is
  treated as online for 30 s after its last registration (`REG_TIMEOUT`; **estimated**, not measured here — this
  page's measurements never contacted a real hbbs). The traffic is small UDP packets: for 5,000 clients, on the order
  of a few hundred packets a second and well under 1 Mbit/s (**estimated**). hbbs CPU and memory are negligible next
  to the API at every size here.
- **hbbr** carries a session only when the two ends cannot connect directly. Its bandwidth is **per concurrent
  relayed session**, not per device. RustDesk's own documentation (self-host install) says: "The traffic of a relay
  connection is between 30 K/s and 3 M/s (1920x1080 screen)" and "if it is only for office work demand, the traffic
  is around 100 K/s". It does not say bits or bytes; read as bytes per second (the larger reading), that is 0.24 to
  24 Mbit/s a session, about 0.8 for office work (**documented**, not measured by Rem0te). Size the uplink as *peak
  concurrent sessions × relayed share × the per-session figure*, each way: ten fully relayed office sessions are
  ≈ 8 Mbit/s, and 240 Mbit/s at the documented worst. The calculator above works it out.
- **The API's own traffic** is small: ≈ 1.5 KB per heartbeat on the wire (**estimated**: the measured 820 B of JSON
  plus headers and TLS), ≈ 0.35 Mbit/s at 5,000 devices, plus ≈ 14 KB per inventory every 6 hours. Client
  downloads (the RustDesk installer, tens of MB each) dominate during a rollout.

## The console at 1,200 and 5,000 devices (0.108)

*Measured on 2026-12-01* with `apps/api/scripts/bench-console.mjs`, on the same shared host as above (load
average 0.7–1.5 during the runs). The script starts its own API against a scratch database, creates synthetic
customers (one per 30 devices), two sites each, devices with inventory (an 80-entry software list), patch
evidence and alerts (one open alert per 12 devices, two resolved per device), signs in as a Platform Admin and times
each read the console makes, as the browser makes it, seven times. The figures are medians in milliseconds,
for the Platform Admin, who sees every device.

"Before" is 0.107.0. "After" at 5,000 is the range over two runs, because reads that did not change moved by
up to 60 ms between runs on this host. A dash is a read that was not recorded before.

| Read at 5,000 devices | 0.107.0 | 0.108.0 |
|---|---|---|
| Device list, first page | 813 ms | about 300 ms |
| Device list, 200 rows | 2,100 ms | about 300 ms (the shared-name check alone went from 1.8 s) |
| Dashboard overview | 662 ms | about 500 ms |
| Patch compliance | 580 ms | 355–386 ms |
| Agent coverage | 669 ms | 355 ms |
| Alert frequency | 1,306 ms | about 690 ms |

The 1,200-device run and the rest of the 5,000-device table were printed by the script but not kept; these are
the figures the 0.108 changelog recorded.

**What changed in 0.108:**

- **The device list's shared-name check.** A row's name is marked when another device you can see has the
  same name (0.89). It was one case-insensitive match per name, evaluated against every visible device: 1.8 s
  of a 200-row page at 5,000. It now finds the few devices with those names first, then applies the same
  visibility rule to them.
- **Large report and dashboard reads.** Prisma built each row's customer, site, endpoint and inventory as a
  nested object, row by row, and on thousands of rows that cost more than the query: the alert-frequency report
  spent 1.1 s of 1.3 s doing it, against 32 ms of SQL. They are now loaded once each, by id, after the scoped
  read (`apps/api/src/common/related.ts`). The visibility rule is still the report's own `where`.

**What was left in 0.108** (`ux.large-fleet-aggregates`): the dashboard and the device reports still read
every visible device into the API and counted there, growing linearly with the fleet. 0.150 counts them in the
database (below).

**The console's own traffic.** Polling stops in a hidden tab except the chat inbox's unread count (0.87). One
task poll serves your own tasks everywhere (0.108): the top bar's watcher polls them every 5 s while one moves
and refreshes the other task views when it changes, so a device page with your own task running makes one
request every 5 s and one every 15 s, not two every 5 s. And every page asks the API for each URL once per
load: the browser suite checks twelve pages for it.

None of this has been measured on a real fleet of this size.

## The dashboard and the device reports counted in the database (0.150)

*Measured on 2026-12-08* with `apps/api/scripts/e2e-fleet-aggregates.mjs` in its benchmark mode
(`FLEET_BENCH=5000`), on the same shared host, against a scratch database. The mode seeds 5,000 devices in a
business of their own (4,948 active, the rest archived and never counted) with varied heartbeats, patch postures
and scans, disks, warranties, agents and open alerts. For that business's owner, it times each read through the
API and through the 0.149 code path (every visible device read, with its inventory, and judged in the API), five
times each. The figures are medians.

| Read | 0.149 path | 0.150 (API) |
|---|---|---|
| Dashboard overview | 1,306 ms | **592 ms** |
| Patch compliance | 1,291 ms | **509 ms** |
| Endpoint health | 1,445 ms | **1,366 ms** |
| Agent coverage | 2,062 ms | **762 ms** |

Every figure, list and reason agreed between the two paths. The API's peak resident memory was 473 MB.

**What changed.** `apps/api/src/reports/fleet-sql.ts` classifies and counts in PostgreSQL: connectivity (the
heartbeat window, §49), patch compliance, warranty state, endpoint-health reasons and agent coverage. It writes
the shared rules once more in SQL, and `e2e-fleet-aggregates.mjs` proves them equal field by field for a
Platform Admin, a Business Owner, a site and a technician whose grant names a third of the computers. Only
figures, groups and the rows a list shows leave the database. The list rows are still judged by the same
TypeScript functions. The visibility rule has not changed: the dashboard's and the reports' own scoped `where`
selects the ids, and every query reads only those.

**What was left, and 0.152.** Endpoint health barely moved in 0.150, because its time was the alert read: every
open alert the person could see was loaded into the API and counted there. 0.152 counts them in the database,
behind the same rule the alert list uses (the business, a technician's alert grants, and for a Business User only
the computers they can see), on the visible ids only, and the health query reads only the columns its figures use.
At 5,000 devices and about 3,600 open alerts, the 0.151 and 0.152 builds run alternately twice on the same scratch
database (median of five, every figure equal to the in-memory reference):

| Endpoint health (API) | 0.151 | 0.152 |
|---|---|---|
| First pair | 2,108 ms | **631 ms** |
| Second pair | 1,299 ms | **621 ms** |

The open-alert read alone went from 218 and 229 ms to 60 and 68 ms. The host was shared (load 4 to 8), so the
0.151 figures vary. Each read still pays one indexed read of the visible ids, which grows with the fleet but
costs little.

None of it has been measured on a real fleet.

## The console at 10,000 and 25,000 devices (0.174)

*Measured on 2026-12-10* with `apps/api/scripts/bench-console.mjs` (0.174 build), against a scratch database
(`rem0te_r174_test`) on the same shared host: 16 vCPUs (QEMU Virtual CPU 2.5+), 8 GB of memory, no swap, Node
22.22.1, PostgreSQL on the same machine, production running alongside. Load average 2.5–3.4 during the 10,000 run
and 0.8–2.0 during the 25,000 run. The generator is the script's own: one customer per 30 devices, two sites each,
devices with inventory, patch evidence and warranties, one open alert per 12 devices and two resolved per device
(10,000: 333 customers, 834 open and 20,000 resolved alerts, built in 86 s; 25,000: 833 customers, 2,084 open
and 50,000 resolved, 182 s). It signs in as a Platform Admin, who sees every device, and times each read 20 times
at 10,000 and 12 at 25,000 (exports 8 and 5). The 25,000 run capped the API's heap at 2 GB
(`NODE_OPTIONS=--max-old-space-size=2048`); its peak resident memory was 1,302 MB, against 935 MB at 10,000.

```bash
cd apps/api && npx nest build
DATABASE_URL=postgresql://…/rem0te_bench_test BENCH_DEVICES=25000 BENCH_ROUNDS=12 BENCH_EXPORT_ROUNDS=5 \
  NODE_OPTIONS=--max-old-space-size=2048 BENCH_OUT=bench-25k.json node scripts/bench-console.mjs
```

Milliseconds. A status in brackets is a refusal, which is what was timed: above 10,000 rows the every-device
patch export refuses (`EXPORT_MAX_ROWS`), above 50,000 alerts in the period alert frequency refuses
(`REPORT_TOO_LARGE`), and above 20,000 devices the Security & Compliance Center's summary refuses
(`TOO_MANY_DEVICES`); none of them is ever cut. A dash is a read the 10,000 run did not make (the drill-downs were
added to the script after it).

| Page | Read | 10,000 p50 | 10,000 p95 | 25,000 p50 | 25,000 p95 |
|---|---|---|---|---|---|
| Every page (the shell) | Signed-in user | 25 | 28 | 22 | 27 |
|  | Tasks (task watcher) | 28 | 41 | 31 | 46 |
|  | Chat inbox | 63 | 83 | 18 | 20 |
|  | Alerts bell | 82 | 101 | 29 | 30 |
|  | Menu preferences | 59 | 91 | 19 | 41 |
| Dashboard (with the work queue) | Overview | 1,351 | 1,978 | 3,462 | 5,054 |
|  | Overview, one customer | 86 | 93 | 238 | 323 |
|  | Map | 454 | 477 | 1,808 | 2,073 |
| Fleet list | First page, default sort (50 rows) | 584 | 641 | 3,179 | 4,108 |
|  | Search by name | 221 | 354 | 517 | 891 |
|  | Filter: offline | 190 | 197 | 445 | 487 |
|  | Sort by health | 575 | 617 | 1,452 | 2,761 |
|  | Drill: patch coverage gaps | — | — | 934 | 950 |
|  | Drill, one customer | — | — | 274 | 304 |
|  | 200 rows | 527 | 557 | 1,467 | 1,587 |
|  | One customer | 131 | 151 | 274 | 293 |
|  | Last page | 646 | 682 | 1,801 | 2,680 |
|  | Saved views | 20 | 25 | 16 | 19 |
|  | Groups | 55 | 67 | 15 | 17 |
|  | Export, one customer (CSV) | 85 | 104 | 27 | 29 |
| Alerts | Summary | 56 | 78 | 21 | 23 |
|  | Active alerts (100) | 104 | 119 | 49 | 51 |
| Search | Palette: device name prefix | 221 | 251 | 310 | 351 |
|  | Palette: one exact name | 221 | 291 | 311 | 499 |
|  | Palette: no match | 250 | 280 | 299 | 494 |
|  | Palette: customer name | 253 | 268 | 494 | 584 |
| Reports | Device health | 1,951 | 2,530 | 3,414 | 3,822 |
|  | Patch compliance | 601 | 695 | 1,404 | 1,644 |
|  | Agent coverage | 1,096 | 1,751 | 2,658 | 4,082 |
|  | Alert frequency, 30 days | 1,385 | 2,143 | 3,273 (400) | 3,598 |
|  | Offline time, 30 days | 667 | 732 | 1,775 | 2,746 |
|  | Patch compliance, one customer | 66 | 73 | 124 | 306 |
|  | Patch compliance CSV, every device | 705 | 725 | 1,633 (400) | 1,678 |
|  | Patch compliance CSV, one customer | 89 | 110 | 28 | 32 |
|  | Device health CSV, one customer | 93 | 107 | 31 | 36 |
| Security reports | Center summary | 423 | 485 | 406 (400) | 427 |
|  | Findings (first page) | 119 | 212 | 162 | 178 |
|  | Findings, failing only | 83 | 88 | 163 | 164 |
|  | Findings CSV, one customer | 47 | 48 | 39 | 42 |
|  | Security PDF, one customer | 58 | 186 | 55 | 59 |
| Elsewhere | Customers | 84 | 101 | 66 | 70 |
|  | Onboarding | 100 | 135 | 127 | 137 |
|  | Report schedules | 37 | 55 | 13 | 16 |

**What this says.**

- **One customer stays fast.** Every read scoped to one customer (30 devices) is under 350 ms at 25,000, and its
  exports under 60 ms; the shell (signed-in user, tasks, bell, chat, menu) stays under 50 ms at the median.
- **Every-customer reads grow with the fleet, some faster.** The device list's first page went from 584 to
  3,179 ms (5.4 times for 2.5 times the devices), the map from 454 to 1,808 and offline time from 667 to 1,775;
  the dashboard overview, agent coverage and patch compliance grew about in proportion, and the overview and
  device health pass 3 s at 25,000. These are roadmap items with these numbers: `perf.fleet-list-large`, `perf.dashboard-large`,
  `perf.reports-large`.
- **A refusal costs nearly as much as the report** (`perf.refusal-cost`): alert frequency spends 3.3 s and the
  every-device patch export 1.6 s before saying the answer is too large, because the size is known only after
  the read.
- **The drill-downs (0.174)** add the report's own classification to the list's read: 934 ms for the whole
  fleet and 274 ms for one customer, the same as the customer's undrilled list.

Nothing was changed for speed in 0.174: each slow read needs a profile and its own bounded fix, and the
measurements above are the baseline they will be compared with. None of this has been measured on a real fleet.

## The large-fleet reads at 25,000 devices (0.179)

*Measured on 2026-12-11* with `bench-console.mjs`, against a scratch database with the 0.174 generator's 25,000
devices (833 customers, 1,666 sites, 2,084 open and 50,000 resolved alerts), a Platform Admin, the API heap capped at
1.5 GB, on the same shared host (load 1.5–2.3). To keep host noise out of the comparison the 0.178 build (`HEAD`
before the change) and the 0.179 build were run alternately against the same rows, twice each, eight rounds a read
(exports three); the heartbeats were refreshed before each run (`BENCH_REUSE`).

```bash
DATABASE_URL=postgresql://…/rem0te_bench_test BENCH_DEVICES=25000 BENCH_REUSE=<tag> BENCH_DIST=<a build's dist> \
  BENCH_SNAPSHOT=<dir> BENCH_ONLY='Overview|Map|…' node scripts/bench-console.mjs
```

Milliseconds, median of eight; the two runs of each build side by side. A status in brackets is a refusal.

| Read | 0.178, run 1 | 0.178, run 2 | 0.179, run 1 | 0.179, run 2 |
|---|---|---|---|---|
| Dashboard overview | 4,978 | 3,486 | 3,282 | 3,184 |
| Overview, one customer | 257 | 97 | 87 | 78 |
| Map | 1,797 | 1,241 | 35 | 26 |
| Device list, first page (50 rows) | 1,794 | 1,586 | 551 | 623 |
| Device list, sort by health | 3,291 | 3,124 | 719 | 824 |
| Device list, 200 rows | 1,555 | 1,528 | 703 | 643 |
| Device list, last page | 1,950 | 1,946 | 793 | 783 |
| Device health | 3,363 | 3,365 | 1,413 | 1,402 |
| Agent coverage | 2,549 | 2,790 | 1,643 | 1,684 |
| Patch compliance | 1,426 | 1,467 | 1,087 | 1,079 |
| Offline time, 30 days | 1,813 | 1,857 | 1,841 | 1,910 |
| Alert frequency, 30 days (400) | 2,430 | 2,345 | 103 | 105 |
| Patch compliance CSV, every device (400) | 1,836 | 1,729 | 27 | 25 |

**What changed, and what did not.**

- **The device list** chooses its page first (the ids and the total, by the same conditions and order), then reads
  those rows whole. The single statement before it built every column of all 25,000 rows, groups and RustDesk record
  included, before the `LIMIT`, because the total is a window over all of them.
- **A refusal is now a count.** Alert frequency, offline time and the one-row-per-device exports count under the
  read's own where and refuse before reading; the codes and messages are unchanged.
- **Device health and agent coverage** are one statement each, classifying the computers once. Agent coverage
  also stopped reading every listed computer whole (all 25,000 here, none of which has a device secret) and reads
  only the rows a list shows.
- **The map** counts every visible computer and reads only those with a recorded address. The benchmark's devices
  have none and the test API loads no GeoIP database, so this figure is the best case: on a fleet where every
  computer reports an address, the map still reads each one and looks it up.
- **The overview** is one statement for its figures and starts its alert reads beside it. It went from about
  3.5 s to 3.2 s and is still over 3 s at 25,000: the figures were not its only cost (the work queue's causes and
  the named computers read after it). It stays open.
- **Offline time** is unchanged (about 1.8 s); its cost is the episodes themselves, not the refusal.
- **Deleting alerts** no longer scans the alert table once per alert. `MonitorAlert.parentId` had no index, and
  deleting an alert unlinks its children (`ON DELETE SET NULL`): 50,001 alerts from a table of about 180,000 ran
  past ten minutes. Migration 0162 indexes it; the same delete took 2.9 s.

**Every answer was compared.** `BENCH_SNAPSHOT` wrote each read's answer for both builds. After taking out the
times the two runs were made at (time stamps, and ages such as "last seen 3 h ago" that moved by the hour between
runs), every answer is identical, the overview included. `e2e-fleet-large.mjs` and `e2e-fleet-aggregates.mjs`
prove the same for an admin, an owner and a restricted technician. None of it has been measured on a real fleet.

## The overview's work queue at 25,000 devices (0.197.4)

*Measured on 2026-12-14* with `bench-console.mjs` against a scratch database with the same generator's 25,000
devices (833 customers, 1,666 sites, 2,084 open and 50,000 resolved alerts), as a Platform Admin. Each stage of
`/dashboard/overview` was timed inside a copy of the build, five to six requests each. The table gives the
milliseconds from the start of the request.

| Stage | 0.197.3 | 0.197.4 |
|---|---|---|
| Figures (`overviewCounts`) done | 1,140–1,350 | 1,125–1,275 |
| Work queue causes done | 3,200–3,800 | 2,625–2,990 |
| of which, the coverage cause | 1,310–1,460 | 900–1,020 |
| Site filter list | 360–400 | 13–16 |

- **The coverage cause** read the critical findings, then the same 16,668 computers again by an id list. Those
  were two Prisma reads, and nearly all of their cost was Prisma building 16,668 objects twice: the database
  answered the join in 0.15 s. It now chooses the Security Center's computers through Prisma (ids only, the
  same rule) and reads the findings with the device columns it uses in one statement (`fleet-sql.ts`
  `criticalFindings`).
- **The site list** used Prisma's `distinct`, which reads every visible computer and removes duplicates in
  JavaScript. It is now a `groupBy` in the database.
- **Whole requests** on this shared host gave medians of 2.6–3.7 s for both builds across four alternating
  runs, so the gain is within the host's noise there. The stage timings above are the measurement. Every
  answer equals 0.197.3's once times and ages are taken out, the 500-site list included.
- **Still open** (`perf.dashboard-large`): the figures statement, about 1.1 s, and the coverage cause's
  16,668 rows, about 0.9 s. On this generator every computer has a stale critical finding, which is the worst
  case for that cause.

## The overview and offline time at 25,000 devices (0.199)

*Measured on 2026-12-15* with `bench-console.mjs` against a scratch database with the same generator's 25,000
devices (833 customers, 1,666 sites, 2,084 open and 50,000 resolved alerts), plus `BENCH_OFFLINE_EPISODES=1`: 19,180
OFFLINE alerts (16,055 in the last 30 days, on 7,353 computers, 1,471 still open) and the Offline monitors they came
from (customer, site-override and per-computer rules, about 1,500 in all). Until 0.199 the generator wrote no OFFLINE
alert, so offline time was timed over an empty period and its cost was misread as the episodes. As a Platform Admin,
the 0.198.1 build and this one run alternately twice, eight rounds a read, the API's clock fixed at one instant for
every run (a test preload) and the heartbeats pinned, so that every answer could be compared byte for byte.

| Read | 0.198.1, run 1 | 0.198.1, run 2 | 0.199, run 1 | 0.199, run 2 |
|---|---|---|---|---|
| Dashboard overview | 2,902 | 2,778 | 1,690 | 1,903 |
| Overview, one customer | 233 | 88 | 83 | 80 |
| Offline time, 30 days | 7,102 | 5,215 | 1,629 | 1,645 |
| Agent coverage (unchanged) | 2,250 | 1,691 | 1,749 | 1,802 |
| Map (unchanged) | 76 | 32 | 35 | 37 |

**What changed.**

- **The overview's figures** are one pass over the classified computers. 0.179 materialised them a second time and
  read them four times; the flagged list is now the same scan's aggregate, offline per customer is counted from it,
  and the flagged rows come back as arrays in one text value. The statement went from about 965 to 730 ms.
- **The work queue's coverage cause** gets the same findings grouped by computer, in one text value instead of
  16,668 rows, and words each site's link and each evidence time once. `groupQueue` appends to a group in place: it
  copied the group's list for every item, which is quadratic in a group's size (one site's 16,000 rows).
- **The causes, the site list and the restart reads** start beside the figures instead of after them.
- **Offline time** read every OFFLINE alert whole through Prisma (`detail` included), then each computer's customer
  and site through Prisma relations, and decided every computer's monitors over every rule. It now chooses the alerts'
  ids through Prisma under the same where, count and cap, reads what it uses of them per computer in one statement
  (`fleet-sql.ts` `offlineAlertsByDevice`), reads the computers without their relations, decides each distinct
  customer, site and group case once (`kindApplies`), and no longer reads the coverage's 25,000 ids again to keep
  every one (`inReport`). Coverage starts beside the episodes.

**Every answer is identical** to 0.198.1's across the four runs, the overview, offline time, agent coverage and the
map included. `e2e-fleet-aggregates`, `e2e-fleet-large`, `e2e-work-queue`, `e2e-reports` and
`e2e-report-drilldowns-health` prove the same against their references. What remains at 25,000 is the classification
of every computer (about 0.5 s of SQL), the coverage cause's 16,667 rows of work and offline time's episodes (about
0.5 s of SQL for 16,055 alerts): proportional to the fleet, and not measured on a real one.

## The capacity matrix (0.248)

*Run on 2026-12-21* with `apps/api/scripts/capacity-matrix.mjs` (`ops.capacity-matrix`, §247).
Every figure in it is **simulated**: synthetic agents (`bench-heartbeat.mjs`) and synthetic fixtures (`bench-console.mjs`) on one
host, with the API and PostgreSQL on the same machine, over loopback, with no TLS and no proxy. Not real
endpoints, not a production result and not lab-proven. The machine-readable result is
[capacity-results.json](capacity-results.json).

**What it is.** One command runs a named matrix of sizes through the two existing benchmarks; it simulates
nothing itself. For each size it records heartbeat throughput, p50 / p95 / p99 latency, API and PostgreSQL CPU
and transactions per heartbeat, API memory idle, in the steady rounds and at its peak, the database's growth
through the warm-up (one 150-application inventory and the three automatic snapshots per endpoint), and the
console's key reads (median and p95 of ten, as a Platform Admin). It sets each figure beside what the sizing
calculator assumes at that size and says where they are more than 25% apart. It writes a JSON result and a
markdown report, both labelling every figure simulated, with the host, the commit and the date.

| Size | Endpoints | Customers | Here |
|---|---|---|---|
| `100` | 100 | 4 | run |
| `500` | 500 | 17 | run |
| `1200x60` | 1,200 | 60 | run |
| `5000` | 5,000 | 167 | **NOT RUN**: needs a dedicated machine |
| `10000` | 10,000 | 333 | **NOT RUN**: needs a dedicated machine |
| `25000` | 25,000 | 833 | **NOT RUN**: needs a dedicated machine |

**What it refuses.** A database whose name lacks `scratch`, the benchmarks' API on port 3001 or another
production or shared port, https and a non-loopback API URL. On a shared host it reads `/proc/meminfo` every
second and stops the size (SIGTERM to its process group: each benchmark stops its API and removes its fixtures)
when MemAvailable falls below 1.5 GB; the floor can be raised, never lowered. Each size runs under `flock` (with
`--lock`), `nice -n 19` and `ionice -c3`. Sizes from 5,000 need `--dedicated-host`, at least 16 GB (32 GB for
25,000) and no production service on the host (port 3001 answering, or `/opt/reboot-remote`); otherwise they are
NOT RUN with the reason. A size not run has no figures and is never read as a pass.

**On GitHub (0.302, `ops.capacity-ci-run`).** `.github/workflows/capacity.yml` runs the `ci` matrix, the `100`
size alone, on a GitHub-hosted runner: by hand (*Run workflow*) and weekly, never on a push or a pull request. It
starts the runner's own PostgreSQL with a scratch database (a service container would hide its backends from the
CPU reading), builds the API, migrates and seeds, and runs the harness with its refusals unchanged. The report is
the run's step summary and an artifact kept 30 days. Its figures are simulated like every other here, and the
report's **Shared** row says the host is a GitHub-hosted runner, a virtual machine on shared hardware whose
figures move from run to run: a trend for this repository, never a dedicated machine's result or a sizing figure.
It has not yet run on GitHub; until it has, no figure from it exists.

### The first runs (simulated)

Build 0.248.0 (base commit `79ad986d` with this release's changes uncommitted), the shared host above: QEMU
Virtual CPU 2.5+, 16 vCPUs, 8 GB, no swap, Node 22.22.1, PostgreSQL 16.16 on the same machine, production
running alongside, every size niced and serialised behind other work on the heavy lock. Load average 1.7–2.0 at
the start; MemAvailable never fell below 3.4 GB. Heartbeats: three rounds, 16 in flight, automatic snapshots on.

| Size | Needed /s | Carried /s | p50 ms | p95 ms | p99 ms | API CPU ms/hb | PG CPU ms/hb | Tx/hb | API RSS idle / steady / peak MB |
|---|---|---|---|---|---|---|---|---|---|
| 100 | 0.6 | 97–100 | 155–159 | 174–191 | 187–208 | 49.0–51.2 | 7.5–7.8 | 14.9–23.3 | 345 / 469–477 / 477 |
| 500 | 2.8 | 53–97 | 163–296 | 202–389 | 232–424 | 47.7–78.1 | 8.5–18.3 | 23.1–24.8 | 341 / 705 / 712 |
| 1,200 / 60 | 6.7 | 105 | 148–151 | 175–185 | 196–297 | 43.7–45.3 | 7.6–7.9 | 23.1–23.6 | 343 / 700–701 / 717 |

At 500 the first round ran at 53 /s and 78 ms of API CPU per heartbeat while the host was busy; the third ran at
97 /s and 48 ms. Read the ranges, not a single figure. At 100 a round is 100 heartbeats, about a second, so its
throughput says more about the client's 16 in flight than about the API.

Database growth through the warm-up (simulated): 4.2 MB at 100 (42.6 KB per endpoint), 15.5 MB at 500 (31.8 KB),
23.4 MB at 1,200 (20.0 KB). The smaller sizes carry a larger share of fixed overhead (new index pages, the
scratch database's own churn), so the per-endpoint figure falls with size; the warm-up's snapshots are the bench's
small payloads, not the ≈ 78 KB per device a real desktop's would be (*Automatic snapshots* above).

The console's key reads (simulated; median / p95 ms, ten of each, Platform Admin):

| Read | 100 | 500 | 1,200 / 60 |
|---|---|---|---|
| Signed-in user (every page) | 25 / 30 | 25 / 29 | 28 / 30 |
| Dashboard overview | 76 / 90 | 104 / 124 | 144 / 168 |
| Device list, first page (50) | 46 / 56 | 51 / 62 | 65 / 83 |
| Device list, search by name | 31 / 42 | 50 / 53 | 60 / 71 |
| Device list, offline filter | 32 / 43 | 47 / 56 | 71 / 74 |
| Device list, 200 rows | 46 / 58 | 72 / 78 | 154 / 158 |
| Active alerts (100) | 24 / 27 | 34 / 36 | 43 / 44 |
| Search palette, name prefix | 29 / 32 | 52 / 58 | 59 / 65 |
| Device health report | 46 / 56 | 86 / 100 | 122 / 175 |
| Patch compliance report | 36 / 38 | 53 / 56 | 84 / 93 |
| Agent coverage report | 52 / 62 | 92 / 98 | 140 / 150 |
| Security Center summary | 33 / 36 | 38 / 42 | 54 / 57 |
| Customers | 19 / 21 | 20 / 21 | 24 / 27 |

The API's peak resident memory over the console reads was 407–408 MB at every size.

### Where it disagrees with earlier figures and with the calculator

- **API memory is higher than the calculator assumes.** In the steady heartbeat rounds the 0.248 API held
  ≈ 700 MB at 500 and at 1,200 (peak 712–717 MB, reached in the warm-up), against the calculator's 405 and 513 MB,
  which interpolate 0.34's 510 MB at 1,000. That is 37–74% more. The calculator's RAM recommendation (10 GB at
  1,200) still covers it many times over, but its *API memory* figure is low for this build. The capacity
  matrix did not change `sizing.ts` (`ops.sizing-recalibrate`).
- **API CPU per heartbeat below 1,000 is higher than assumed.** The calculator holds 0.34's 35–39 ms from
  1,000 downwards; the runs measured 49–51 ms at 100 and 48–78 ms at 500, against 44–45 ms at 1,200. At small
  sizes there are few heartbeats to spread fixed costs over and the host's other work weighs more. At 1,200,
  44.5 ms is 19% above the calculator's 37.5: inside the 25% the report allows, and within the 44.5–58.8 ms
  0.195 measured at 1,000.
- **Throughput and transactions agree at 1,200.** 105 heartbeats a second against the calculator's 106
  (0.34's lower bound at 1,000), and 23.1–23.6 transactions per heartbeat, within 0.195's 23.5–25.3. At 500 the
  busy first round (53 /s) is below the calculator's 109; the other rounds were 77 and 97.
- **The console at 1,200 against 0.108.** 0.108's 1,200-device run was not kept, so there is no earlier
  figure at 1,200 to compare. The 60-customer shape (rather than 40) made no visible difference to any read
  here; that is a statement about these synthetic fixtures only.

### ClientSt0r's capabilities call at many organizations (0.298.1)

A later simulated run (2026-12-25) found ticket-rmm-v1's `GET /capabilities` reading containment pauses five
times per mapped organization, one after another: 2,507 queries and 3.2 s (median) at 500 organizations.
From 0.298.1 it reads every mapped business's pauses in one query, whatever their number, with the same
answers (`e2e-capabilities-pauses.mjs`: one query at 1, 60, 250 and 500 businesses, against 5 per business
before). The call's time at 500 has not been measured again. The alert frequency report, which aggregated in
the API (1.6 s at 10,000 devices in the same run), is counted in the database from 0.299 (below).

### Alert frequency counted in the database (0.299)

Until 0.299 the alert frequency report read every alert of the period through Prisma, with its customer,
site and computer, and counted it in the API: 1.6 s of API CPU a call at 10,000 devices in the R16 run
(simulated). From 0.299 the report still chooses its alerts through Prisma under the same scope, ids only,
after the same count and cap, and one SQL statement (`fleet-sql.ts` `alertFrequencyFigures`) counts and
groups them; the API keeps the rounding, the median's and mean's arithmetic and the sorts. The answer is
the in-memory report's, byte for byte as JSON (`e2e-alert-frequency-sql.mjs`, run by `run-e2e.sh`).

Measured 2026-12-27, **simulated**: `e2e-alert-frequency-sql.mjs` with `ALERT_FREQ_BENCH=10000` (10,000
synthetic computers in one customer, 20,000 alerts over 30 days, a Platform Admin, both paths called in the
test's own process on the API's `ReportsService`, alternately, 10 rounds), on the shared 8 GB host that also
runs production. Not over HTTP and not on a real fleet:

| 30-day alert frequency, 10,000 devices | Wall p50 | Wall max | API process CPU p50 | Queries |
|---|---|---|---|---|
| In memory (until 0.299) | 1,642 ms | 2,477 ms | 1,542 ms | 9 |
| In SQL (0.299) | 1,033 ms | 1,308 ms | 401 ms | 7 |

Most of what remains is the statement itself, now in PostgreSQL rather than the API: about 0.6 s of the
1.0 s on this host. A first version that grouped with one ordered aggregate per grouping was *slower* than
the in-memory report (1,773 ms wall) although it cut the API's CPU to 479 ms; the shape that shipped
groups customer, site and monitor in one `GROUPING SETS` pass, cuts the computer groups to the page in
the database, and sorts each group's times in TypeScript.

### Running it

```bash
cd apps/api && npx nest build
DATABASE_URL=postgresql://…/rem0te_capacity_scratch \
  node scripts/capacity-matrix.mjs --matrix local --lock /path/to/heavy.lock --out /tmp/capacity
```

`--matrix` takes `local` (100, 500, 1200x60), `large` (5000, 10000, 25000), `full`, `ci` (100) or a list such
as `100,1200x60`. The database must be migrated and seeded (`npx prisma migrate deploy && npx prisma db seed`),
and `sqlite3` installed. `--port` moves the benchmarks' API (default 3347), `--rounds` the heartbeat rounds (3),
`--floor-mb` raises the memory floor, `--no-console` / `--no-heartbeat` run one half.

**The larger sizes need a dedicated machine**: no production service on it, 16 GB for 5,000 and 10,000, 32 GB
for 25,000, PostgreSQL tuned as *The short answer* says for that size. Then:

```bash
DATABASE_URL=postgresql://…/rem0te_capacity_scratch \
  node scripts/capacity-matrix.mjs --matrix large --dedicated-host --out /tmp/capacity
```

Record the JSON beside [capacity-results.json](capacity-results.json) and the figures here, labelled simulated,
with the machine's specification. None of the larger sizes has been run through the harness yet
(`ops.capacity-large-runs`): the earlier 5,000 heartbeat and 10,000 / 25,000 console figures above came from the
benchmarks run by hand.

## Re-measuring

The capacity matrix above runs both scripts below at a named set of sizes. The numbers above come from a script you can run against your own hardware — on a **scratch** database, never
production (it refuses a database whose name lacks `scratch` or `test`, and ports 3000/3001/443/4000/4001):

```bash
cd apps/api && npx nest build
DATABASE_URL=postgresql://…/rem0te_bench_test \
  BENCH_ENDPOINTS=1000 BENCH_ROUNDS=3 BENCH_CONCURRENCY=4 \
  node scripts/bench-heartbeat.mjs
```

It creates synthetic devices with bound device secrets and a scratch hbbs peer database (so the shared `sqlite3`
peer read runs as it would in production, without touching the real one), warms them up with one inventory each, measures
steady-state heartbeats, prints table sizes, and removes its fixtures. It needs `sqlite3` installed.

The console's reads (0.108) have their own script, with the same refusals:

```bash
cd apps/api && npx nest build
DATABASE_URL=postgresql://…/rem0te_bench_test BENCH_DEVICES=5000 node scripts/bench-console.mjs
```

`BENCH_ROUNDS` and `BENCH_EXPORT_ROUNDS` set how often each read and export is timed (0.174), `BENCH_OFFLINE_EPISODES=1` adds OFFLINE alerts and their monitors (0.199), and a read that answers something unexpected is recorded as not measured rather than ending the run. `BENCH_OUT=<file>` also writes the results as JSON. It removes its fixtures at the end; `BENCH_KEEP=1` keeps them
for profiling and prints the tag that `BENCH_CLEANUP=<tag>` removes.

The 0.150 comparison (the dashboard and the device reports, the database against the 0.149 path) is the
fleet-aggregates suite's benchmark mode, with the same refusals. It removes its business afterwards:

```bash
cd apps/api && npx nest build
DATABASE_URL=postgresql://…/rem0te_bench_test FLEET_BENCH=5000 node scripts/e2e-fleet-aggregates.mjs
```
