# Updates

Rem0te has three independent things that can be out of date. They are updated
separately, from different places, and confusing them wastes time.

| What | Where | Restart blast radius |
|---|---|---|
| **Rem0te itself** | By an operator, with [the documented upgrade](#upgrading-the-panel); the Updates page only checks and shows versions | API + web restart; sessions in flight are unaffected |
| **RustDesk clients on devices** | Updates → *RustDesk Clients*, or automatically in a window: Settings → *Client updates* | Per-device, applied on its next heartbeat (automatic ones only inside the customer's update window) |
| **RustDesk server (hbbs/hbbr)** | Updates → *RustDesk Server* | **Every device reads offline for ~30s** |

All three live at **/about** in the UI, reachable from the sidebar as
**Administration → Updates** (Platform Admin only). Automatic client updates are set
per customer at **Patching → Client updates**, by that customer's owner, a
technician with `computers:edit` over the whole customer, or the MSP. The running version is also in the sidebar
footer and on the About page, for everyone signed in — "which version are you
on?" is the first question asked about every problem.

Two more things can be out of date and are **not** on that page. The **Rem0te
agent** on a managed device keeps itself up to date (0.36, on by default — see
[The Rem0te agent: automatic updates](#the-rem0te-agent-automatic-updates-036)),
and can still be updated by hand from the device's Agent card with *Update
agent* — staging a client upgrade will not do it, because that skips any
device already on the latest client, which is usually most of them.
And **Windows updates pending on a device**. Those belong to the machine, not to this
platform, and Rem0te reports them without installing them — see
[inventory.md](inventory.md).

![Updates](screenshots/updates-light.png)

---

## Upgrading the panel

**The panel never upgrades itself (0.163).** The Updates page checks for a
newer release and shows versions; it has no *Apply* button and no route that
applies anything. The in-app updater it replaced could not work and was
unsafe to leave in place:

- every published tag is a lightweight tag, so its `git verify-tag` check
  refused every release even when it was configured;
- it built the API but deployed only the web app: no API `dist`, no
  `prisma migrate deploy`, no Prisma client at the target, no production
  manifest and no `npm install --omit=dev`, so an upgrade across a schema
  change would have put new web code on an old API and schema;
- it was started by a `GET` (`/admin/update/progress`), with no fresh
  confirmation and no audit row, and it rewrote `version.json`'s release date.

That `GET` now answers `410 PANEL_UPDATE_REFUSED`, names this section, and
runs and writes nothing. `ALLOW_IN_APP_UPDATE`, `SOURCE_DIR`,
`UPDATE_SIGNING_KEY_FINGERPRINT` and `UPDATE_GNUPGHOME` are no longer read,
and the installer no longer grants the API user `sudo systemctl restart` of
its own units. From 0.185 it grants the API user no sudo at all and removes
`/etc/sudoers.d/reboot-remote` (see [Server security](server-security.md)).

### What the Updates page shows

**Versions**, each from its own source, never inferred from another:

| Row | Source |
|---|---|
| Panel | `version.json` shipped with the build (and `BUILD_COMMIT` when set) |
| Server installer | `install-record.json`, which `deploy/scripts/install.sh` writes beside `version.json` each time it runs (from 0.163). *Not recorded* on a server installed earlier or only ever upgraded by hand |
| Windows installer | the signed `windows/install.ps1` target's SHA-256, and the release it was published with |
| Agent | the signed `windows/rem0te-agent.exe` target's release label and SHA-256, as the isolated signing process published it (read through `UpdateTrustService`, which writes nothing) |

**Release check.** *Check for update* compares `version.json` with the newest
of two sources: GitHub's latest published release, and the release label the
isolated signing process recorded on the published agent. It says, in words:

| State | Meaning |
|---|---|
| Newer release published | either source names a newer version |
| Up to date | the panel matches the newest published release |
| GitHub is behind this panel | GitHub's latest release is older than the panel: releases were deployed without a published GitHub release ([releases.md](releases.md)) |
| GitHub not read | GitHub could not be reached; only the signed record is known |
| Unknown | neither source could be read |

Before 0.163 an unreadable GitHub, and a GitHub behind the code, both read as
"up to date". The check is read-only: it applies nothing.

### The supported upgrade

Run as an operator on the server, from a checkout of the release's commit.
This is the same procedure `CLAUDE.md` ("Deploying") holds for maintainers.

1. **Back up first.** `sudo rem0te-backup` writes Postgres (custom format),
   `/etc/reboot-remote` and the hbbs key pair to `/var/backups/rem0te/`.
   Keep it until the new release has run for a day.
2. **Read the release evidence** for the target version
   (`node scripts/release-evidence.mjs <version>`): it lists the migrations
   the upgrade will apply and whether each is additive or destructive.
3. **Build** in the checkout: `cd apps/api && npx nest build`, then
   `cd ../web && npx next build`.
4. **Migrate** before the new API starts:
   `cd apps/api && DATABASE_URL=… npx prisma migrate deploy`.
5. **Deploy the API and the web app** by rsync (the API's `dist`, the web's
   standalone build, then its static chunks *added, never deleted*, and
   `public/`), then `version.json` and `CHANGELOG.md`.
6. **When the schema changed**, copy `apps/api/prisma/` to the target and run
   `npx prisma generate` there. **When a production dependency changed**,
   regenerate the manifest (`pnpm deploy:manifest`), check that
   `npm install --omit=dev --package-lock-only` exits 0, then install it at
   the target.
7. **Restart** `reboot-remote-api` and `reboot-remote-web`, and check
   `/api/v1/healthz`.
8. **Publish the signed agent** when signed releases are set up:
   `sudo rem0te-signed-publish` (it builds the committed HEAD).

A server many releases behind upgrades the same way: `prisma migrate deploy`
applies every migration since the database's last one, in order. The
upgrade from v0.103.0 to the current release is tested on every pull request
on a disposable database (below).

Re-running `deploy/scripts/install.sh` on an installed server also upgrades
it (it baselines, then runs `prisma migrate deploy`), but it reinstalls
packages and rewrites configuration, and has been run only on fresh hosts.

From 0.177 the installer installs the API's runtime dependencies the same way
step 6 does: it generates the production manifest
(`scripts/make-prod-manifest.mjs`, what `pnpm deploy:manifest` runs) in a
scratch directory, checks that `npm install --omit=dev --package-lock-only`
exits 0 there **before anything under `/opt/reboot-remote` is touched**, then
copies that manifest and the lockfile npm resolved to the target and runs
`npm install --omit=dev`. Before 0.177 it copied `apps/api/package.json`,
whose devDependencies carry a peer conflict npm refuses, and whose
pnpm-style overrides npm ignores. A tree npm cannot resolve now stops the
installer with the running release untouched.

### Recovering from a failed upgrade

There is no automatic rollback: migrations only move forward, and a release's
code expects its own schema.

- **The new API will not start, or misbehaves, and no migration ran:**
  redeploy the previous release's build (step 5 from the previous commit) and
  restart.
- **Migrations ran:** restore the backup taken in step 1
  (`sudo rem0te-restore <archive> --i-mean-it`, which uses
  `pg_restore --clean --if-exists`), then redeploy the previous release's
  build. Data written between the backup and the restore is lost.
- **Signed agent published:** the signed repository never goes backwards
  (publish refuses an older version). Agents that already updated stay on
  the newer agent, which speaks to older portals within its contract
  ([compatibility.md](compatibility.md)).

`apps/api/scripts/e2e-panel-upgrade.mjs` exercises the database half of
this on every pull request: v0.103.0's migrations on a scratch database, data
written, `prisma migrate deploy` to the current release, the current API
started against it and read from, then a `pg_dump --format=custom` and
`pg_restore --clean --if-exists` round trip into a second scratch database.
It does not run the installer, systemd, Caddy or a second host. **A full
install and upgrade from v0.103.0 on a disposable VM has not been done**:
this host has no VM runtime (roadmap `ops.upgrade-vm-from-0103`).

### Release evidence

`node scripts/release-evidence.mjs <version|commit>` writes a deterministic
bundle to `release-evidence/<version>/` (gitignored). See
[releases.md](releases.md#release-evidence).
From 0.320, given `--repo` and `--root-sha256`, it also writes
`signed-targets.sha256` for the verified signed targets, so a download can be
checked with `sha256sum -c --ignore-missing`. Every distributed format and how
to verify it: [release-verification.md](https://github.com/agit8or1/rem0te/blob/main/docs/release-verification.md).

---

## RustDesk clients on devices

**Updates → RustDesk Clients** lists every managed device with its installed
RustDesk version against the latest release, and stages upgrades per machine or
for everything that is behind.

### How staging works

There is no push channel to a device, and inventing one would mean a second
protocol to secure. This reuses the credential-rotation channel already in
place:

1. You stage an upgrade. The device's record gets a target version.
2. On its next heartbeat (~3 minutes) the device is told to re-run the
   installer, which is idempotent and pins the version this server serves.
3. The device reports its version on the following heartbeat. When it matches
   the target, the staging clears.

Consequences worth knowing:

- **A failed install retries rather than being lost** — the target stays set
  until the device actually reports that version.
- **A device will not reinstall more than once every 30 minutes.** Without
  that floor, any install that did not land on exactly the target version
  became a ~40 MB download every three minutes, indefinitely.
- **Devices that have never reported a version show as *Unknown*, not
  *Outdated*.** Flagging every pre-v0.8.2 machine as out of date would be pure
  noise.

### Automatic updates in a window (0.32)

Staging by hand applies on the next heartbeat, whatever the time. A customer
can instead let the server do it, outside working hours:
**Patching → Client updates** (`/settings/client-updates`).

| Setting | Default | Meaning |
|---|---|---|
| On / off | **Off** | Nothing is queued automatically until it is turned on |
| Update window | — | Days of the week, a start and an end, in a stated IANA time zone (e.g. `Europe/London`). Up to 7 windows, each at least 30 minutes |
| Skip a device with an open session | **On** | The install restarts RustDesk, which ends the session |
| Skip a device with someone logged on | Off | When on, an agent that does not report who is logged on is skipped too — unknown is not "nobody" |

A **site** can have its own policy. It replaces the customer policy for that
site's devices entirely, including being off when the customer is on.

A **device group** (0.35) can have one too, with a **priority** (1 first). A
group policy beats a site override, which beats the customer policy; a
device in several groups with a policy follows the lowest number, and two
group policies of a customer cannot share one. Membership is evaluated at each
decision — a device that leaves a rule group follows its site or customer
policy at the next sweep and heartbeat. Turning a group policy on, and
removing one, need fresh authentication, and a group that carries a policy
cannot be deleted. The **Device groups** card lists them in precedence order
with their current member counts; the **Policy** column of the Devices table
and the device's own page say which policy governs each device and why.
See [Device-group policies](group-policies.md).

![Patching → Client updates for one customer: its policy, a site's override, a device-group policy and each device's state](screenshots/guide/client-updates.png)

1. **Customer** — the policy is per customer.
2. **The sweep notice** — shown when this server has `CLIENT_UPDATE_SWEEP=off`: policies are saved, nothing is queued.
3. **The customer policy** — on or off, the windows and their zone, the two skip rules.
4. **A site override** — replaces the customer policy for that site's devices.
5. **A device-group policy** (0.35) — here Harbor's *Remote depots*, priority 10, updating nightly; it beats the site
   override and the customer policy for its members (see [group-policies.md](group-policies.md)).
6. **Auto, waiting** — a device the policy will update in its next window, with the reason it is held if one applies.
7. **Not automatic** — a device no policy covers, or one whose policy is off.

**The window.** Same rules as every other weekly window in Rem0te
(`rbac/schedule.ts`): days are 0 = Sunday … 6 = Saturday, times are wall-clock
in the policy's zone, and an end earlier than the start crosses midnight and
belongs to the day it starts on (22:00–05:00 on Friday is Friday night into
Saturday). Daylight saving is never computed with local-time arithmetic, so
on a spring-forward night a window starting in the missing hour opens when
the clock reaches the next real time (02:30–05:00 in New York on 8 March opens
at 03:00 EDT), and on a fall-back night 01:00–02:00 covers both hours that
read 01:xx. The page shows when the window next opens and closes.

**The sweep** (`client-updates/client-update-sweep.service.ts`) runs every
`CLIENT_UPDATE_SWEEP_SECONDS` (default 120). For each enabled policy whose
window is open *now*, it queues that scope's devices through the same
`updateRequestedAt` path a click on Update uses, marked **POLICY**. A device
is queued only if it is Windows, not archived, online, has a device secret,
has reported a RustDesk version older than the target (the version pin, else
the latest release), has nothing queued already, has no staged-rollout job
and — per the policy — no open session and nobody logged on. At most
`CLIENT_UPDATE_SWEEP_BATCH` (default 25) devices are queued per sweep, across
every customer, so a fleet is spread over successive sweeps. Outside the
window it queues nothing. `CLIENT_UPDATE_SWEEP=off` turns it off in that
process; run scratch and capture APIs with it off, because it acts on every
enabled policy in the database.

**The heartbeat** hands a POLICY request out only inside the window, and,
when the policy says so, not during an open session (the device's own
session count, a confirmed session, or a launch in the last two hours never
confirmed or closed — the same evidence staged rollouts use) or with someone
logged on. Otherwise it is withheld and the reason recorded, so the console
can say *auto, waiting for the window* or *waiting: a remote session is open*.

**A request made by hand still goes immediately.** Clicking Update marks it
**MANUAL**, with who clicked, and the next heartbeat carries it as before.
Clicking Update on a device the policy queued turns it into a manual
request. The Updates page, the device's page and Patching → Client updates
all say which kind each queued update is, and who queued a manual one.
Requests staged before 0.32 are recorded as manual.

**Turning a policy off withdraws** the POLICY requests it queued that have not
completed; manual requests are left alone. So does removing a site override
or a group policy when what governs those devices next is off.

**Every sweep re-checks what is queued (0.36).** Each POLICY request records
the policy that queued it. On every tick, before queuing anything, the sweep
works out which policy governs each queued device *now* — group membership
as it is this tick — in every customer, including one with no policy on and
one under an `updates` pause (withdrawing installs nothing):

| Now | What happens | Audit |
|---|---|---|
| the policy that queued it still governs it, and is on | nothing | — |
| another policy governs it, and is on (it left the group; its site's override applies; a higher-priority group policy now does) | the request stays, under that policy's window and conditions | `CLIENT_UPDATE_AUTO_REPLANNED` |
| nothing that is on governs it | the request is withdrawn | `CLIENT_UPDATE_AUTO_WITHDRAWN` |
| queued before 0.36 (no policy recorded) and a policy that is on governs it | that policy is recorded; nothing else changes | — |

Each entry records the reason — `no_longer_applies` (the policy is still
there and on, but no longer governs the device), `policy_off`,
`policy_removed`, or `no_policy_recorded` — with the policy it came from and
the one it moved to. Before 0.36 only a policy save re-checked queued requests,
so a device that left a group kept its request queued, held by the heartbeat
as *the update policy that queued it is now off*, until someone next saved a
policy in its customer.

**Containment.** An `updates` pause (global, or for the customer) stops the
sweep queuing anything there and the heartbeat handing anything out, as it
already did for manual requests and rollouts.

**Who can change a policy.** It makes the server re-run an installer on every
device in the customer without anyone clicking Update, so:

- a **Business Owner**, for their own customer only;
- a **technician** whose assignment grants `computers:edit` over the *whole*
  customer — an assignment limited to named devices cannot set a policy that
  reaches all of them;
- the **MSP** (Platform Admin, or `technicians:manage` when not acting as a
  technician).

A Business User cannot, whatever they hold: they may see only some of the
customer's devices and the policy reaches all of them. Turning a policy on,
saving one that stays on, or removing a site override needs fresh
authentication (`STEP_UP_REQUIRED`, action `updates.schedule`); turning one
off never does. Anyone with `computers:view` can read the policy and the
device list, for the devices they can see.

**Audit.** Every change is `CLIENT_UPDATE_POLICY_CHANGED` with the policy
before and after, the window in words, and how many requests it withdrew. Every
device the sweep queues is `CLIENT_UPDATE_AUTO_QUEUED`, with no actor, the
policy, and the from/to versions.

**Devices that will never update automatically** are listed with the reason:
not Windows, never authenticated with a device secret (re-run the installer on
the machine once), or never reported a RustDesk version (an agent older than
0.8.2 — see below). An offline device is not "never": it is queued when it
is next online inside the window.

### The pre-v0.8.2 trap

Only installers from v0.8.2 onward report a RustDesk version, *and* only those
understand the staged-upgrade instruction in the heartbeat response. An older
device can therefore be staged for an upgrade it will never apply, and the
staging will never clear.

Those machines need the installer re-run — which they need anyway, for the
service-config fix in v0.8.2. From v0.15.0 that can be done from the console
with *Reinstall agent* on the device's Overview tab, provided the machine has
authenticated with a device secret; one that never has needs a single local
run first. See [inventory.md](inventory.md). See [clients.md](clients.md#managed-installer).

Archived devices are skipped when an update is staged.

> **Before 0.19.0 an update could lock a Windows machine out.** Re-running
> the installer on a device first enrolled before 0.18.22 lost its device
> secret, so every heartbeat after that was refused and the machine showed
> offline. The installer no longer does this. Machines it already happened to
> can be recovered from the console. See
> [troubleshooting.md](troubleshooting.md#a-device-went-offline-right-after-update-or-reinstall-agent).

---

## The Rem0te agent: automatic updates (0.36)

**On by default.** When a Windows device's agent is older than what this
server serves, the server asks it to update itself at a check-in — paced across
the platform, inside the customer's policy, a bounded number of times. Nobody
has to click *Update agent*. Code: `apps/api/src/agent-auto-update/`
(`schedule.ts` holds every decision, unit-tested on its own).

**What "older" means.** A standard agent reports the platform version of the
installer that wrote it; it is outdated when that is older than this server's
`version.json` (compared as numbers: 0.9 is older than 0.35). A signed agent is
outdated when the build it reports is not the one the signed repository
publishes. Because the standard agent's version is the platform version, **every
release counts as an agent update**, whether or not the heartbeat script
changed in it — the price of an exact answer to "is this the agent this server
would install?". Each attempt downloads the RustDesk client again (≈ 40 MB),
which is what the pace below is for.

**Which version the console shows for a signed agent (0.70.1).** The signed
agent is built reproducibly and carries no version of its own, so a release
that changes nothing in the agent publishes **the same binary** under a new
release label: `windows/rem0te-agent.exe` was byte-identical from 0.63.0
through 0.68.3. A device records a release label only at its once-a-day
update check, and when the binary it would install is the one it already
runs, nothing moves that label. So a signed device is **current when it
runs the published agent binary, whatever release label it last recorded**,
and the console shows it at the published release (the `custom.version` the
release recorded in the signed targets), with the recorded label as detail —
"0.69.0 · installed as 0.67.0; the same agent". A signed device on another
binary shows its recorded label and *update due*. A standard, Linux or macOS
agent, a signed agent that has not reported its build, and any device when
no signed agent is published, show the recorded label exactly as before. This
is display only: automatic updates still compare the reported build with the
published one (above), and nothing about when or whether a device is asked
changed. The stored `agentVersion` is unchanged; the API adds `versionView`
(`agentVersionView` on the device record) beside it, and the device list and
agent coverage CSVs carry *Agent version* (shown), *Agent version recorded*
and *Agent current*. The rule is `apps/api/src/common/agent-version-view.ts`.

**How it is asked.** The heartbeat response carries the flag that agent already
acts on — nothing new has to be installed first:

| Agent | Flag | Since | What runs |
|---|---|---|---|
| Standard, 0.15.0 and later | `reinstallAgent` | 0.15.0 | the current `windows.ps1`, as *Update agent* does |
| Standard, 0.13.x–0.14.x (no version reported, but a device secret) | `updateRustdesk` | 0.11.0 | the same installer: those heartbeats re-run it on that flag alone |
| Signed | `reinstallAgent` | 0.24 | `rem0te-agent.exe update`, which installs only what signed metadata lists |
| Standard, older than 0.13.0 (no device secret) | — | — | **update manually**: nothing such a device says is believed and nothing is handed to it; re-run the installer with an enrolment token from *Add device* (the Agent card gives the command) |
| Linux, macOS | — | — | **update manually**: those agents are read-only by design and act on no flag (invariants §24, §32); the Agent card gives the `curl … \| sudo bash` command |
| Linux management worker (`--worker`) | `updateWorker` on its own poll | 0.308 | the worker fetches its signed build through the chain, swaps it atomically and restarts; commits on its first poll, rolls back after five without one (§312) |
| macOS management worker (`--worker`) | `updateWorker` on its own poll | 0.310 | the same, from `macos/<arch>/rem0te-macos-worker`; launchd restarts it (§312) |

**Where the worker's update shows (0.313).** Once a Linux computer's or a Mac's
management worker has polled, the device's Agent card has a *management worker*
block: its build and architecture, whether it is the published signed build
(current, out of date, not checking in, or no published build), when it last
checked in, and its last self-update in words (installed and confirming,
updated, rolled back, refused or failed). The page header shows a *Linux
worker* chip as it does for the Mac's. No digest, or part of one, is shown.
The attempt history below it is the same as the Windows agent's.

Production's 0.30.1 and 0.18.25 agents are both in the first row. The table was
worked out from every tagged `heartbeat.ps1` (`git show <tag>:…`): `reinstallAgent`
is honoured from v0.15.0, `updateRustdesk` from v0.11.0, and device secrets
arrived in v0.13.0. Every version since v0.11.0 keeps the same 30-minute floor
between installer runs.

**Bounded, so a release never becomes a download loop:**

- **One attempt hands the flag out for 20 minutes** — shorter than the agent's
  own 30-minute floor, so an attempt is at most one installer run.
- **Then it waits an hour** for the device to report the new version, and
  backs off: attempt 2 no sooner than 2 hours after attempt 1, attempt 3 no
  sooner than 8 hours after attempt 2.
- **After the last attempt (3 by default, 1–10) it stops** and the device is
  shown **Auto-update failing** on its Agent card and in the settings card's
  failing list. It is not asked again until the next release (a new target
  starts from zero) or someone clicks *Update agent* (which also resets it).
- **A global pace**: at most *N* attempts start per hour across the whole
  platform (default 120, 1–2,000), counted from the history table under a
  database lock, so it holds across API processes. 5,000 outdated devices
  take about 42 hours at the default.

**Holds** — nothing goes out, and the Agent card says which: an *updates*
containment pause (customer or global); a staged rollout owning the device;
another request that re-runs the installer already queued (a RustDesk client
update, *Update agent*, a move to the signed agent — each updates the agent
too); a remote session open (the install restarts RustDesk); outside the
policy's window when the policy says *only inside the window*; someone logged on
when that policy also skips devices with a user; and the pace.

**Settings.**

- **Platform:** Patching → Client updates → *Keep agents up to date
  automatically — every customer* (Platform Admin): on/off, starts per hour,
  attempts per device per release. `GET`/`PUT /admin/agent-auto-update`.
  A change needs fresh authentication and is audited as
  `AGENT_AUTO_UPDATE_SETTINGS_CHANGED` (before and after).
- **Per customer, site or device group:** the client-update policy's *Keep
  agents up to date automatically*: *Any time, paced* (the default), *Only
  inside this policy's window*, *Off*, or (site and group) *Inherit*. The most
  specific policy that sets one decides — group, then site, then customer — and
  one left on *Inherit* passes to the next. It is independent of the RustDesk
  checkbox. Changing it to anything but *Off* needs fresh authentication;
  opting out never does. Audited as `CLIENT_UPDATE_POLICY_CHANGED`, with
  `agentMode` in before and after.
  **On the customer's own page (0.46)** the *Automatic agent updates* card
  sets the same customer-level mode: *Inherit global (On)*, *On*, *Off* or
  *In maintenance window*. It writes only the customer policy's agent mode
  (`PUT /client-updates/policy/agent-mode`), with the same people, fresh
  authentication and audit as above. It never changes the RustDesk checkbox:
  a customer with no policy gets one created with RustDesk updates **off** and
  the default night window (22:00–05:00 UTC). Windows, sites and groups are on
  Patching → Client updates.
- **Per device (0.46):** the Agent card's *For this device* selector —
  *Inherit (currently: On, from …)*, *On* or *Off* (`Endpoint.agentAutoUpdate`,
  `PUT /endpoints/:id/agent/auto-update`). It beats every policy:
  - **Off** never updates this agent automatically, whatever its group, site
    or customer say. It also stops an attempt already open, and keeps the
    device out of the automatic move to the signed agent below.
  - **On** turns any policy opt-out into *any time, paced*. A *maintenance
    window* set by the policy that would otherwise govern is kept: On
    overrides an opt-out, it does not take a device out of its window.
  - **Inherit** follows the policies, as before.

  It needs `computers:edit` on that device. *On*, and *Inherit* (which may
  turn it back on), need fresh authentication; *Off* never does. Every change
  is audited as `AGENT_AUTO_UPDATE_COMPUTER_SET`, with before and after.

  ![The Agent card's Automatic updates block, with the device set to On](screenshots/guide/agent-auto-update-computer.png)

  1. **Automatic updates** — the state (*Up to date*, *Update queued*, *Opted out*…) and why.
  2. **For this device** — *Inherit*, *On* or *Off*; here *On*.
  3. **Effective** — what applies and where it comes from. The demo server runs with `AGENT_AUTO_UPDATE=off`,
     so it says *Off* and that the server switch wins over the device's *On*, as it does.

  ![A customer's page: the Automatic agent updates card, set to On](screenshots/guide/agent-auto-update-business.png)

  1. **For this customer** — *Inherit global*, *On*, *Off* or *In maintenance window*; here *On*.
  2. **Effective for this customer** — *Off* on the demo server, for the same reason.
- **Precedence**, top wins: the platform switch and `AGENT_AUTO_UPDATE=off`
  (either off means nothing is updated) → the device's own setting → device
  group → site → customer → the platform default, **On**. With nothing set
  anywhere every device updates, including a new customer's new device.
- **Per process:** `AGENT_AUTO_UPDATE=off` stops it in this API process
  (`scripts/run-e2e.sh` and the browser suite set it).
- **Canary first is not built.** The client-update machinery has no canary
  notion to reuse cheaply; a cautious customer can set *Off* on its customer
  policy and *Any time* on a pilot device group's policy, which has the same
  effect by hand.

**Records.** Each attempt is an `AgentAutoUpdateAttempt` row with no requester —
the device's *Automatic update history* on its Agent card — and is **not** an
audit entry: one per device per release would bury a log that can never be
pruned. The settings and the policies that cause them are audited.

**The signed agent's own check.** Before 0.36 a signed agent updated only when
the portal set a flag. Its heartbeat now also runs `rem0te-agent.exe update`
by itself about once a day (every 20 hours plus up to 8 hours of jitter), on a
heartbeat where the portal says it may (`agentSelfCheck`: not opted out, inside
a *window* policy's window, no updates pause, no rollout, no session). The
signed pause still stops it inside the agent. This is part of the signed
`windows/install.ps1`, so **it takes effect only once a signed release built
from 0.36 is published with the owner's keys**; until then signed agents update
when the portal asks them to (the `reinstallAgent` row above), which works
today wherever a signed build is published.

**The device list** has *Agent: Agent outdated* (`agent=outdated`): standard
Windows agents reporting an older version, and signed agents not on the
published build. An agent that reports no version is under *No agent report*,
not here — it cannot be told from a RustDesk-only device.

**Evidence: I** (`e2e-agent-auto-update.mjs` through the real heartbeat route,
`unit-agent-auto-update.mjs`, the generated PowerShell parsed and the signed
self-check run under pwsh against a stub agent). It has not run on a real
Windows device.

## The Rem0te agent: moving to the signed agent automatically (0.37)

**On by default** once a signed agent is published: standard Windows agents are
moved to the signed agent without anyone pressing *Upgrade to full agent* —
one device first (the canary), the rest only after it has reported the
published build for a soak (default 60 minutes) with no failed update, paced by
the same per-hour number as automatic updates above. The same opt-out applies:
a device set to *Off* on its Agent card (0.46), or a customer, site or
device-group policy whose agent mode is *Off*, opts its
devices out of this too, and *Window* holds them to the window. A failure
halts it, with its reason, until a Platform Admin resumes or restarts it. In
**Signed only** it does nothing.

Every move is an ordinary per-device migration request (the same nonce and
the same fixed script); nothing new runs on a device. The whole process —
signing set up, a signed agent published, the timestamp kept fresh, devices
moved — is on **Devices → Full agent**, with the command for each step that is
not done. Details: [update-signing.md](update-signing.md#moving-devices-automatically-037).
`AUTO_MIGRATION_SWEEP=off` stops it in one API process.

## One device, one agent (0.51)

Once a device's signed agent has reported, it **stays signed** for seven
days after its last signed heartbeat (`signedSeenAt`), whatever else reports
from it. Before 0.51 every authenticated report rewrote the update channel,
and the signed install script's own check-ins (*Register*, *Test-Registered*)
say no channel. So a signed device read *legacy* for a moment and was handed
standard things: a `standard_pre015` automatic update, a queued reinstall, the
old migration again. Its signed tray host was refused as well
(`TRAY_KEY_REQUIRED`).

From 0.51, on a signed device:

- **The installer's own check-ins** change nothing about the agent and get no
  flag. They still get `rustdeskRegistered`. No automatic update starts from
  an installer check-in on any device.
- **A leftover standard heartbeat** (a standard `heartbeat.ps1` still running)
  gets nothing and writes no agent field. It is recorded (`legacySeenAt`,
  audited as `AGENT_DUAL_REPORT` at most once a day) and answered
  `retireStandard`. A 0.51 standard heartbeat then runs the installed signed
  agent's own `update` (at most every 30 minutes, and only when a signed build
  is installed). The signed agent reinstalls its heartbeat and removes the
  standard leftovers. A standard heartbeat older than 0.51 cannot be told; the
  Agent card says *Two agents are reporting from this device* and gives the
  command to run.
- **The signed agent removes the standard leftovers** after every successful
  install, update or migration, and when its tray host starts. By exact name,
  they are the `Rem0teEnrollment` task, `retry-enroll.ps1`, `enroll.dat`,
  `tray\tray.json` and the HKLM `Run` value `Rem0teTray`. The shared
  `Rem0teHeartbeat` task is never deleted: the signed installer has just
  rewritten it.

A device that really went back to the standard agent is standard again
seven days after its last signed heartbeat.

**Evidence: I** (`e2e-dual-agent.mjs` through the real heartbeat, tray and
Agent card routes; `unit-agent-identity.mjs`, with the generated PowerShell
parsed and the hand-over run under pwsh against a stub agent; Go tests for the
removal). It has not run on a real Windows computer.

## Signed updates (v0.24)

Windows agents that run `rem0te-agent.exe` update only through the offline-signed repository this portal mirrors:
- *Update* and *Reinstall agent* still trigger them.
- What they install is decided by signed metadata, not by the portal.
- Older (standard) agents are read-only from 0.202: they report, and are updated only by migrating them to the signed agent.

**From 0.193, signed only is the default once a signed repository is
configured.** Standard (legacy) agents run unsigned PowerShell that the portal
serves, so in *signed only* they get nothing to run. A server that never chose
records *signed only* the first time it reads the setting with a repository
present. **From 0.202 (§194) *Legacy allowed* is retired**: a standard agent is
read-only until it is migrated (it reports; it is handed no RustDesk update,
reinstall, agent update or password rotation), a stored *Legacy allowed* is
moved to *Signed only* at start-up and audited once, and the only thing that
still runs on a standard agent is its migration to the signed agent. See
*Containment of the legacy path* in [update-signing.md](update-signing.md).
**From 0.208 (§202) no new computer gets the standard agent**, in any mode: a
new Windows computer is installed only as the signed agent, and a server
that publishes none installs no Windows agent until signed releases are set
up. Standard agents still in the fleet are marked as reduced security on the
device list (*read-only, needs migration*), on the device page and, for a
Platform Admin, on the dashboard.

Move legacy agents in stages:
1. allow portal migration (reviewed);
2. move devices one at a time from the console, or automatically, canary
   first (below);
3. when Administration → Update signing lists no legacy agents, switch portal
   migration off.

The `.exe` download is the signed agent, or a 503 when none is published.
See *The default is signed only once signing is configured* in
[update-signing.md](update-signing.md).

All of this is described in [update-signing.md](update-signing.md).

**Linux and macOS installers (0.204).** Every publish from 0.204 also signs
`linux/install.sh`, `macos/install.sh` and `posix/bootstrap.sh` with the
release's `{version, commit}`, built from the same commit (`git archive`) by
`apps/api/scripts/build-signed-posix-installers.mjs`; anyone can rebuild them
from the tag and compare SHA-256s. Nothing per server or per computer is in
them, so one signature covers every server. Add device then offers the
verified command ([clients.md](clients.md)), and `sudo rem0te-signed-status`
prints the two values it pins. A server published before 0.204 has none of
these targets until the next `sudo rem0te-signed-publish` (or `--republish`);
until then the console offers only the one-liner, labelled unverified. The
Linux and macOS sh agents still do not update themselves: re-run the command. The Linux and macOS management workers do (0.308, 0.310, the table above); it is held by the same switches, policies, per-computer Off and updates pause as the Windows agent, and never updates under the signed pause.

## Staged rollouts (v0.20)

**Patching → Client rollouts** controls **which** version, **when**, to
**whom**, and what counts as done. One-click staging above is still there for
a single machine. While a device has a rollout job, the rollout owns its
updates and one-click staging does not also fire.

### Supported version pin

*Supported version pin* makes every installer, Connect script and Quick
Connect download install exactly that RustDesk version instead of the latest
release. An exact `x.y.z` only. Clear it to go back to latest. Devices
running an agent older than 0.20.0 ignore the pin, and a rollout that sees one
install something newer marks that job failed (see below) rather than retrying.

### A rollout

Creating one resolves, up front:

- **The exact version and artifact.** The target and the SHA-256 of
  `rustdesk-<v>-x86_64.exe` are fetched from GitHub and stored. The installer
  a device fetches for its job installs that version with that digest,
  never "latest". If GitHub publishes no digest, the rollout is refused unless
  you allow **signature-only**, in which case the installer requires a valid
  Authenticode signature instead. That is weaker: any signature Windows
  reports as valid is accepted, and the signer is logged but not pinned.
- **The targets.** Specific devices, whole customers, or both. Both means
  only the listed devices that are in the listed customers. Neither means
  **every** managed device. A device is
  **skipped** with a reason if it is not Windows (staged updates are
  Windows-only), has no device secret, is already on the target, would need a
  downgrade, is already in another rollout for the same component, or runs
  the read-only standard agent (0.210: *not delivered: standard agent,
  migrate to the signed agent*; a job already open on one is skipped and
  audited, see [Update signing](update-signing.md#containment-of-the-legacy-path)).
- **Batches.** A pilot group goes first (batch 0), then the rest in batches of
  the size you set.

Agent rollouts can only target this server's own version: the server can only
serve its own agent.

### What happens

| Job state | Moved there by |
|---|---|
| Requested | created; waiting for its batch, window, backoff or an idle session |
| Dispatched | handed out in one heartbeat response; a concurrent heartbeat cannot dispatch it twice |
| Installing | the device fetched the installer for this job's nonce |
| Awaiting verification | an **authenticated** heartbeat reports the approved version |
| Succeeded | version reported, plus hbbs registration, or registration recorded as *unavailable* (not independently verified) |
| Failed | attempts exhausted, or an outcome retrying cannot fix |
| Canceled / Skipped | operator, or nothing to do |

- **Deferral.** A job waits while the device reports an incoming RustDesk
  session, while a session on it is confirmed, outside the maintenance window,
  and (by default) while a recent launch on it has not been confirmed or
  closed.
- **Retries are bounded.** An install that ran but left the old version, or a
  job with no evidence before the verify timeout, retries with exponential
  backoff up to *max attempts*, then fails. Nothing re-runs an installer on
  every heartbeat.
- **Newer than approved fails at once**, without retrying. It means the
  device's agent predates the pin.
- **The failure threshold pauses the rollout.** It is checked on every failure
  and again before each new batch, so a failed pilot stops the fleet.
- **Cancel** stops jobs that have not been dispatched. A dispatched job cannot
  be recalled, because the installer may already be running. It is marked
  canceled and no longer tracked, so check that device's reported version
  afterwards.

Each device's page shows its update history with the evidence for every step.

### Recovery (there is no rollback)

RustDesk's installer has no tested downgrade, so Rem0te does not offer a
rollback. If a version misbehaves:

1. **Pause** the rollout (or cancel it). Nothing further is dispatched.
2. **Set the version pin** to the last good version, so nothing newly installed
   or re-run picks up the bad one.
3. For an affected device: **uninstall RustDesk on it first**, then re-run
   the Rem0te installer, which installs the pinned version and keeps the
   enrolment. The installer only ever upgrades. With a newer RustDesk present
   it leaves it alone, so *Reinstall agent* by itself does not downgrade. The
   uninstall needs someone at the machine, or a tool other than RustDesk:
   uninstalling RustDesk over a RustDesk session ends that session.
4. Check the device's **Test connection** panel (Diagnostics tab): registration, version and
   heartbeat.

**Agents on the signed chain (0.24)** work differently:
- The installer refuses an older RustDesk build unless the release signer signed that build with
  `allowDowngrade`. There, a rollback is the signer's decision and needs no uninstall.
- A pin or rollout can only name a build that the signed metadata lists.

See [update-signing.md](update-signing.md).

---

## RustDesk server — hbbs and hbbr

**Updates → RustDesk Server** shows the installed version of each binary
against the latest `rustdesk-server` release, and upgrades both in place.

### Why this exists

`install.sh` originally installed hbbs only when none was present. Re-running
it reported "already installed" and left whatever version first landed —
forever. A deployment could sit two releases behind with nothing anywhere
surfacing the fact. That is how the WebSocket routes shipped in v0.8.2 came to
be dead on arrival: 1.1.15 accepts the upgrade on `/ws/id` and immediately
drops the connection, and nothing said the server was old.

`install.sh` now converges to the latest release on every run, and the Updates
page can do it without shell access.

### What the upgrade does

1. Downloads the `hbbs` and `hbbr` `.deb` pair for the latest release to
   `/var/lib/reboot-remote/rustdesk-server/`
2. `dpkg -i` both in **one call**, so a half-failed install cannot leave the
   two binaries on different versions
3. Restarts `rustdesk-hbbs` and `rustdesk-hbbr`

Root comes from the host helper (`rem0te-hostd`, 0.185): its
`rustdesk-server.upgrade` operation runs only the root-owned
`/usr/local/sbin/rem0te-rustdesk-server-upgrade` with a checked version,
architecture and the two published SHA-256 digests, and
`rustdesk-server.restart` runs only `systemctl restart rustdesk-hbbs
rustdesk-hbbr`. `dpkg` cannot be steered at any other package. (Until 0.185
these were two sudoers rules.)

The systemd drop-ins that pass `-k _` are **not** disturbed. They are drop-ins
precisely because the `rustdesk-server` package owns those unit files and an
in-place edit is silently reverted on upgrade, which would reopen registration
and the relay to anyone who found the host.

### The restart window

> hbbs holds its online-peer map **in memory only**. Restarting it empties that
> map, and every device reads as offline until it re-registers — about 30
> seconds. A Connect attempted inside that window fails with *"the target
> device is offline or does not exist"* and looks exactly like a broken
> device.

Do not upgrade mid-session. After upgrading, wait half a minute before
believing anything the online dots tell you, and confirm with:

```bash
sudo deploy/scripts/hbbs-probe.py <rustdesk-id>
```

### Version floor worth knowing

**1.1.16** is the minimum for RustDesk over WebSocket on 443. The Updates page
flags anything older with *No WebSocket support*, because the failure mode is
otherwise invisible — the routes answer, then hang up.

### By hand

```bash
V=1.1.16
ARCH=amd64   # arm64 on ARM hosts
cd /tmp
wget -q "https://github.com/rustdesk/rustdesk-server/releases/download/$V/rustdesk-server-hbbs_${V}_${ARCH}.deb"
wget -q "https://github.com/rustdesk/rustdesk-server/releases/download/$V/rustdesk-server-hbbr_${V}_${ARCH}.deb"
sudo dpkg -i rustdesk-server-hbbs_${V}_${ARCH}.deb rustdesk-server-hbbr_${V}_${ARCH}.deb
sudo systemctl restart rustdesk-hbbs rustdesk-hbbr
hbbs --version && hbbr --version
```

Back up `/var/lib/rustdesk-server/` first — it holds the server keypair and the
peer database. Losing `id_ed25519` invalidates every configured client.

---

## See also

- [clients.md](clients.md) — which client is which
- [inventory.md](inventory.md) — pending Windows updates on a device, and
  the rest of what the agent collects
- [connecting.md](connecting.md) — the connect paths and their failure modes
- [setup.md](setup.md) — installation and operations
