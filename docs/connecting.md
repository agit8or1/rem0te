# Connecting

How a click in Rem0te becomes a remote desktop session, what each path needs to
be true, and why the most common failure blames the wrong device.

If you are here because of *"Failed to connect: the target device is offline or
does not exist"*, skip to [When it fails](#when-it-fails) — but read
[The thing that surprises everyone](#the-thing-that-surprises-everyone) first,
because that message is usually about the device you are sitting at.

---

## The pieces

Rem0te does not carry remote-desktop traffic. RustDesk does. Rem0te decides
*who may connect to what*, hands out the credential, and gets out of the way.

| Piece | What it does |
|---|---|
| **Rem0te API / web** | Access control, credentials, audit. Knows nothing about the live connection. |
| **hbbs** (port 21116) | RustDesk *rendezvous*. Every client registers here; every connection starts by asking it "where is peer X?" |
| **hbbr** (port 21117) | RustDesk *relay*. Carries the session when the two ends cannot reach each other directly. |
| **RustDesk client** | The actual remote desktop, on both ends. |

Two independent notions of "online" follow from this, and they are the source
of most confusion:

- **Rem0te's online dot** is an HTTP heartbeat from the device every ~3
  minutes. The API marks a device offline after ~10 minutes without one.
- **RustDesk's idea of online** is a live registration with hbbs. hbbs holds
  that map **in memory only**.

A Connect uses *only the second one*. They can disagree — and when they do, the
UI shows a green dot next to a machine that RustDesk will tell you is offline.
[`hbbs-probe.py`](#asking-hbbs-directly) exists to settle that argument.

---

## The connect paths

There are three, and they are not equivalent. A fourth, support invitations
(0.241), is Quick Connect started from a single-use link.

![Connect, on a device you have access to](screenshots/guide/tech-03-connect.png)

1. **Devices → My devices** — the devices this account may connect to. Platform Admins
   and Business Owners get the full list under **Devices**.
2. **Connect** — downloads the script described below.

### 1. The Connect button — a downloaded script

Clicking **Connect** asks you to confirm it is you when the launch carries the
device's password (step-up, `credential.reveal` — once per 10 minutes), then
hands you one file, named for the target machine. The password is in that file
and nowhere else: the browser never receives it, and releasing it is recorded as
a reveal (0.30.1). It uses
the RustDesk already on the device — or fetches a portable copy once into
`%LOCALAPPDATA%\Rem0te` — points it at this server, then opens the session
with the password applied. It deletes itself afterwards, because it carries a
live credential.

It installs nothing, so there is no elevation prompt, and only the first run on
a machine without RustDesk pays the download.

It assumes nothing about the machine it runs on. That is deliberate, and it is
what the alternative could not do:

> The obvious implementation is to open
> `rustdesk://connection/new/<id>?password=<pw>` and let Windows route it to
> the installed RustDesk. That is what Rem0te used to do, and it works **only**
> on a client that already knows this server — because **the URI scheme has no
> field for a server address.** There is no way to carry
> "use `remote.example.net`" in the link. A stock client asks `rustdesk.com`
> instead, is told the ID is unknown, and reports *"the target device is
> offline or does not exist"* about a device that is online.

Once a machine has run the script once its RustDesk is configured, so a plain
`rustdesk://` link would work there from then on.

### 2. The desktop launcher — `reboot-remote://`

The Tauri launcher, if installed, handles `reboot-remote://launch#token=…`.
It validates a single-use 120-second token with the API, receives the target ID
*and this server's RustDesk config*, applies the config with
`rustdesk --config`, then spawns `rustdesk --connect <id>`. From 0.200 it
reports what it saw while doing so (see
[What the launcher reports](#what-the-launcher-reports-0200)).

Because it can apply the config, this path is self-contained — it works on a
RustDesk that has never heard of your server. It is also the only path that
does, which is why the launcher is worth installing on a shared or rebuilt
technician machine.

### 3. Quick Connect — the unattended customer

For someone with no enrolled machine and no account. They download a client
from the public `/quick` page, read you a 9-digit ID, and you connect to it.
The client configures itself: its server settings travel **in its filename**,
which RustDesk reads on first run.

### 4. Support invitations (0.241) — a link instead of a phone call

The same attended path as Quick Connect, started by a link instead of a phone
call. A technician sends one person a single-use, expiring link. They open it,
run the same preconfigured client, and send their ID back through the page.
The technician connects with it, and RustDesk on the person's screen asks them
to accept. See [Support invitations](support-requests.md#support-invitations-0241).

---

## The thing that surprises everyone

> The Connect button uses the RustDesk on **your** device, with **your**
> device's server settings.

A stock RustDesk — a fresh install, or an auto-update that replaced a
preconfigured build — points at `rustdesk.com`'s public rendezvous servers.
Your device IDs do not exist there. RustDesk asks, is told the ID is unknown,
and reports:

> *Failed to connect: the target device is offline or does not exist.*

The device is online. The server is fine. The client you clicked from was
never told where to look.

**This is why Connect hands you a script instead of a link.** The script
configures the client before connecting, so it works the first time on a
machine that has never seen this server.

If you would rather prepare a machine in advance, **Remote support → Technician client** →
*Set up this computer for Connect* does the configuration on its own. See
[clients.md](clients.md).

---

## Remote access policy (0.162)

Verified one-time access is preferred. On a device that is managed and
verified under [Managed Secure Access](managed-secure-access.md), Connect
issues a signed grant with a one-time password and the permanent password is
never handed out. Everywhere else Connect is **Legacy**, and the permanent
RustDesk password is a **fallback** that the remote access policy allows or
not (*Settings → Security → Remote access*).

- **Where it is set.** Server-wide (a Platform Admin), per customer and per
  site (the customer's Business Owner or a Platform Admin). The most specific
  one wins: a site, then the customer, then the server. **No policy means
  off.**
- **What existed was not changed.** The 0.162 migration allowed the fallback
  for every customer that existed, so Connect works there as before. A
  customer added later has no policy of its own and follows the server-wide
  one; with none, its devices do not hand out the password. **This is the
  owner's confirmed default** (2026-12-10): a new customer gets no permanent
  RustDesk password until a remote access policy allows it.
- **What off does.** Reveal is refused (`PASSWORD_FALLBACK_OFF`, audited).
  Connect still opens RustDesk, without the password, and says so. A device
  installed by Rem0te accepts only its permanent password, so in practice a
  Legacy Connect there does not sign in unless someone types a password they
  already know.
- **Nobody bypasses it.** It binds Platform Admins, Business Owners, members
  and custom assignments alike; a preset technician is never handed the
  password either way. The explicit, audited way round it is to change the
  policy.
- **Changing it.** Allowing the password (or removing a policy that does not
  allow it) may ask you to confirm it is you (*Permanent password fallback*
  in *Settings → Confirm it is you*, off by default). Not allowing it never
  asks. Every change is audited (`REMOTE_ACCESS_POLICY_CHANGED`).
- **Managed Secure Access is off in production** (`MSA_GRANTS`), so today
  every device connects the Legacy way and this policy alone decides.

### Rotate after use (0.194)

The permanent password is reusable: whoever was handed it (a reveal, a
Connect, a launcher grant) can keep using it in RustDesk until it changes.
**Rotate after use** changes it for them. It is a second setting of the same
remote access policy, at the same levels and with the same precedence (a
site, then the customer, then the server; a level left unset takes the next
one up):

- **What it does.** Some hours after the permanent password was **last**
  handed out on a device (every release starts the hold again), the
  rotate-after-use sweep stages a rotation, exactly as *Rotate credential* on
  the device page does. The device picks up the new password at its next
  check-in and acknowledges it; only then does the old one stop working.
  Rem0te's own Connect keeps working throughout, because it hands out
  whatever the current password is.
- **The values.** Off, or 1 to 72 hours. **With no policy anywhere it is 24
  hours.** That is the secure default: a password nobody asked to keep
  should not live for ever.
- **What existed was not changed.** The 0.194 migration (0165) set every
  server-wide and customer policy that existed to **off**, so an upgrade
  rotates nothing until someone turns it on; a site's existing policy follows
  its customer's. Only a customer with no policy of its own, under no
  server-wide policy, takes the 24-hour default, and such a customer does not
  hand the password out at all unless a policy allows the fallback. To turn it
  on, set a number of hours on the server-wide policy or a customer's.
- **Never.** A device under Managed Secure Access (its password is the
  agent's), a Linux or macOS device (the agent only reports), a device without
  a device secret, an unassigned or archived device. A `remote` containment
  pause holds it until the pause is lifted.
- **Changing it.** Turning it off, or a longer hold, or removing a policy so
  that a looser one governs, may ask you to confirm it is you (the same
  *Permanent password fallback* key); a shorter hold never asks. Every change
  is audited (`REMOTE_ACCESS_POLICY_CHANGED`, both settings before and after),
  and every rotation it stages is `ENDPOINT_CREDENTIAL_ROTATION_STAGED` with
  `source: after_use`, the hold and the policy that governed. No record or
  log carries a password.
- **When someone loses access** (0.207). Separately from the hold above,
  revoking a person's access (offboarding, suspension, removal, a technician
  assignment or per-device grant revoked or expired) stages a rotation at once
  on every device whose password they were shown and that has not been
  rotated since. See [RustDesk security](rustdesk-security.md), *When someone
  loses access*.
- **What it does not do.** It never ends a session that is already open. An
  offline device keeps the old password until it checks in and acknowledges.
  The Offboarding page's *Pending rotations* shows each one as staged, handed
  to the device, or acknowledged, and only acknowledged is done.
- **Every due device is reached (0.205).** Until 0.205 the sweep read the
  200 oldest releases and only then dropped the ones it would not rotate
  (Linux and macOS, a hold not yet passed, a policy that is off, a release
  already acknowledged, a containment pause). Those never stop matching, so
  200 of them starved every device behind them, with nothing to say so. Now
  the database drops everything it can decide (none staged, a device secret,
  no acknowledgement since the release, assigned and not archived, not
  Managed Secure Access, not Linux or macOS, not a standard agent that is
  read-only, not waiting out a retry) before any limit. The policy's hours
  and a pause are decided page by page, in a fixed order, from where the last
  pass stopped; at the end it starts again from the beginning. A pass visits
  at most 2,000 devices and stages at most 200, so every due device is
  staged within a bounded number of passes, whatever sorts ahead of it.
- **One server at a time.** A pass takes a lease on the sweep's row in the
  database (two minutes, renewed every page), so two API instances never
  sweep at once. A lease left by an instance that died runs out by itself.
- **Failures are retried, then reported.** A staging that fails (the
  database, or its audit record) is tried again after 5 minutes, then 10, 20
  and 40; after the fifth failure it stops for that release and is
  **failed**. A later release starts again. Each device's record keeps what
  was staged, the attempts, the last error and when it will try next.
- **Staged is not done.** A rotation is done only when the device
  acknowledges it; one pending for more than a day is **overdue**.
  *Settings → Remote access* counts what is pending, overdue, retrying,
  failed and held by a pause, and when the last pass ran. Overdue and failed
  devices are on the dashboard's work queue (*Password rotation overdue*,
  for anyone who may edit the device).
- **Being told (0.211).** The work queue is read only when someone opens it.
  To be emailed or sent a webhook, add the **Credential rotation** monitor
  (*Settings → Monitoring → New monitor*; it is not in *Add recommended*). It
  raises one alert per device when a staged rotation (from rotate after use,
  from someone losing access, or by hand) has waited more than `hours` for the
  device's acknowledgement (default 24, never less, at most 720), or when
  rotate after use gave up on the password in force (`failed`, on by
  default). The alert then follows the notification policy, maintenance
  windows and automatic tickets like any other. It clears **only** when the
  device acknowledges a new password, or when nothing is pending or given up
  any more, and the resolve note says which: staging the rotation again keeps
  it open, saying a new rotation is staged and not acknowledged. The alert
  names the device, the cause, the times and the attempt count, never a
  password, the RustDesk ID or the staging error. See
  [Monitoring](monitoring.md#credential-rotation-0211).
- **Refused and not staged (0.218).** The same monitor also raises, without
  waiting the 24 hours, when the server refuses the device's confirmation of
  the rotation staged now (a digest that does not match:
  `ENDPOINT_CREDENTIAL_ROTATION_FAILED`, `refused`), and when access was
  revoked from someone the password had been shown to and the rotation that
  had to follow could not be staged: a failed staging, a containment pause,
  no device secret, or the read-only standard agent (`notStaged`). Both are on
  by default. Either ends only with the device's acknowledgement; a rotation
  staged in the meantime keeps the alert open. Linux, macOS and Managed
  Secure Access devices are not raised for a revocation, because the server
  can never rotate them nor hear an acknowledgement; their offboarding case
  says what to change on the device.
- `ROTATE_AFTER_USE_SWEEP=off` stops it. It is a test switch: never set it in
  production. Admin → Security flags it.

**The way off the permanent password** is, in order: Legacy with the fallback
allowed (today); the same with rotate after use on, so a handed-out password
dies within hours; then [Managed Secure Access](managed-secure-access.md),
where each session gets its own one-time password and the permanent one is
never handed out. Managed Secure Access is off in production until the owner
switches it on.

### What each way of connecting enforces

| Way of connecting | Consent at the device | View-only | Ends a session already open | Blocks new sessions |
|---|---|---|---|---|
| Legacy, permanent password | No | No (refused, not recorded) | **Only all at once**: *Unlock remote desktop* (an approved action, agent 0.192 or later) restarts RustDesk and ends every session on the device once the agent runs it. It cannot end one session, and does nothing while the device is offline. Revoking or rotating ends nothing | Partly: rotating or revoking stops new Connects from Rem0te, not someone who already has the password, until the device acknowledges a rotation (rotate after use stages one automatically) |
| Legacy, no password | No | No (refused) | **Only all at once**, as above | Partly, as above |
| Managed Secure Access, one-time | Yes, for preset technicians when the policy requires it | Yes | **Once the agent polls**: a signed revocation ends it then, not before | Yes: each session needs its own signed grant |
| Quick Connect or a support invitation (0.241) | **RustDesk's own**: the person reads out the password, or accepts on their screen. Rem0te cannot see which | No | No: the person closes RustDesk | Revoking an invitation stops its Connect in Rem0te, not someone who already has the ID and password |

Marking a Legacy session cancelled or completed on the Sessions page, or a
Quick Connect session finished, is a record in Rem0te. It does not end the
RustDesk connection, and from 0.194 the console says so when you do it.

The device page shows which row its Connect takes, and Settings → Security →
Remote access shows the whole table. A member's or Platform Admin's
**view-only** Connect is refused on a Legacy device from 0.162; until then it
was recorded as view-only and opened with full control.

---

## What the session status means (v0.20)

Rem0te hands out a credential and RustDesk carries the connection. Nothing in
that handoff proves a remote desktop connection happened, so each status names
the evidence behind it and nothing more:

From 0.91 the console names them in the UX directive's eight stages
(`apps/web/lib/remote-states.ts`; the API's `STATUS_LABEL` uses the same
words):

| Shown as | Means | Set by |
|---|---|---|
| Launch requested | the session was recorded; no credential released yet | the server |
| Authorization granted | a credential was released for this session, or the launcher redeemed its token, or the Connect script checked in. **Not** a session | the server |
| Client opened | RustDesk started on the technician's device. **Not** a connection | the launcher or Connect script |
| Session active | the device's agent sees a RustDesk connection that can only belong to this launch, and reported it within the last 10 minutes | the device's agent (0.20.0+) |
| Device connection confirmed | the agent saw it once and nothing has seen it in 10 minutes; or *Connection confirmed by you*: the technician said so, recorded as theirs and never shown as active | the agent, or the technician |
| Session ended | the connection ended (measured), the technician completed or canceled it (reported), or a timeout (inferred, and it says so) | the agent, technician or timeout |
| Session failed | a reported failure before any confirmation | the launcher, script or technician |
| Connection state unknown | no confirming or failing signal arrived in time: 30 minutes after a launch, 12 hours after a client opened | timeout |

A session's details list each step with the time its own signal arrived and
"not seen" for the rest. Quick Connect computers have no Rem0te agent, so a
Quick Connect session never gets past *Authorization granted* on evidence:
the page says so instead of "Session open".

**Duration is shown only when it was measured**: a confirmed start and an
observed end, both from the device. Otherwise it reads *unknown* and the
session says how the times it has were obtained. A finished session cannot be
reopened; a late event is recorded but changes nothing. Confirmation from the
device needs an agent from 0.20.0, which counts RustDesk's incoming
connection processes (`rustdesk.exe --cm`). This is a heuristic: it cannot tell
two simultaneous incoming sessions apart, so with more than one open launch
for a device it confirms neither.

## Three facts, never one (0.171)

Whether you can reach a device is three separate questions, and the device page
(**Remote support and agent health**, on the Overview) and the device list show
each with its own state and age. None of them is folded into an "online" figure.

| Fact | What it is | States |
|---|---|---|
| **Agent check-in** | The device's last heartbeat, against the 30-minute window (`HEARTBEAT_STALE_MS`, the same as *agent silent*) | Checking in · Not checking in · Never checked in |
| **Relay (this server)** | Whether hbbs (21116) and hbbr (21117) accept a TCP connection **from the Rem0te server**, probed at most once a minute. The same for every device, so the list says it once, above the table | Reachable · Relay down · Rendezvous down · Unreachable · Unknown |
| **RustDesk transport** | Whether hbbs had the device's RustDesk ID registered when it was last asked (the presence question the stale sweep already asks every minute; the device page asks for its one device too) | Registered · Not registered · Unknown |

- **Unknown is never fine.** A relay probe older than 5 minutes, a presence
  answer older than 3, hbbs not answering, no RustDesk ID, or no relay host
  configured are all *Unknown*, with the reason.
- **The list keeps the last time a device was seen registered**
  (`Endpoint.hbbsSeenAt`, written at most every five minutes by the sweep).
  That is history only: whether it is registered *now* comes from the latest
  answer, and a restart reads Unknown until the next sweep.
- **The relay is seen from the server**, not from the device's network or
  yours. The Connect script checks your side (below).
- **None of the three says a session would connect.** That also needs a
  direct path or the relay, and the right password.
- **Registered, but not answering (0.198).** When your own Connect to the
  device opened RustDesk at least two minutes ago, nothing confirmed a
  connection, and hbbs has the device registered, the card adds a note
  beside the three facts. It is not a fourth state:
  [troubleshooting.md](troubleshooting.md#registered-but-not-answering-0198)
  explains it.

When the agent is not checking in, the same card lists the local repair steps
for that device, with the documented commands to copy. Rem0te runs none of them
([troubleshooting.md](troubleshooting.md#the-agent-stopped-checking-in-local-repair-0171)).

## What a Connect shows (0.171)

Each Legacy Connect's details, and the device page's **Recent Connect
attempts**, show its stages as evidence allows:

1. **Requested**, then **authorized** — or **refused before launch**, with the
   policy's reason in words. A refusal makes no session; it is read from its
   audit row (`CONNECTION_GRANT_DENIED`, `PRIVILEGED_WORK_DENIED`). You see
   your own refusals, and everyone's if you may read colleagues' sessions.
2. **Launcher link handed out** and **launcher opened** — when the launcher
   redeemed it or the Connect script started.
3. **RustDesk opened on your computer** — never a connection.
4. **Transport** — before it starts RustDesk, the Connect script tries a TCP
   connection to this server's 21116 and 21117 (two seconds each) and reports
   one that fails (`rendezvous_unreachable`, `relay_unreachable`). It warns
   you and carries on; it is evidence, not a gate. The session also records
   what hbbs said about the device when the Connect was made.
5. **Connected** — only with a confirmation, labelled with who gave it: the
   device's agent, or you (*I'm connected*).
6. **Failed**, with a reason from a closed list: the script's
   (`client_download_failed`, `client_start_failed`) or yours, picked under
   *It failed* (`peer_offline`, `wrong_password`, `consent_declined`,
   `key_mismatch`, `relay_failed`, `other`). Anything else is refused, never
   repaired; migration 0152 holds the same lists.

**Consent**: Legacy Connect enforces none. Whether RustDesk asked the person at
the device, or what they answered, is not reported. Only Managed Secure Access
enforces it.

**What Rem0te cannot see**, said with every timeline: whether RustDesk reached
the device through this server (hbbs and hbbr log nothing Rem0te can read about
one connection), consent, who is at the other end and what happened in the
session, and when RustDesk closed on your computer.

### What the launcher reports (0.200)

Until 0.200 the launcher (`reboot-remote://`) reported only that it redeemed
its link: its launcher token is single-use and spent on redemption, so it had
nothing to report with afterwards. Redeeming a link that names an open session
now also hands it a **report credential** (security invariant §195):

- 32 random bytes; the server stores only their SHA-256, on the spent launcher
  token's row, which names exactly one session;
- it lives **five minutes** from the redemption (migration 0168 holds that
  bound), and revoking the launcher token revokes it;
- it is sent only as `Authorization: Bearer` to `POST /api/v1/launcher/report`
  on the launcher's own configured server, never to an address from the link,
  and no other route accepts it (not the Connect script's telemetry, not
  validate, not any signed-in route). The report body cannot name a session.

With it the launcher reports, in one pass of a few seconds after it starts
RustDesk, only what it can see on your computer:

| Report | What it means | State |
|---|---|---|
| `client_opened` | `rustdesk --connect` started, with what `rustdesk --config` did first (`applied`, `failed`, `timed_out`, `not_sent`) | Client opened |
| `client_launch_failed` · `client_start_failed` | RustDesk could not be started (the OS's error, printable characters only) | Failed |
| `transport_reported` · `rendezvous_unreachable` / `relay_unreachable` | a TCP connect from your computer to this server's hbbs (21116) or hbbr (21117) got no answer in two seconds, as the Connect script's probe | none |
| `client_process_observed` | the RustDesk process was still `running` after about four seconds, or had `exited`, with the exit code the OS gave | none |

The reasons are the Connect script's closed lists; anything else, a reason on
an event that takes none, or a field an event does not take, is a 400.

**What the launcher cannot see**, and so never reports: whether RustDesk
connected, whether the person at the device was asked or answered (consent),
or when the session ends. RustDesk does not tell the program that started it
any of those. An exit code 0 within a few seconds is usual: `rustdesk
--connect` often hands the request to a RustDesk that is already running and
exits, and the launcher cannot see what that one did. A launch failure after a
connection was confirmed ends nothing.

The Sessions page's **Open now** count is open sessions only; reachable
devices are listed under it and counted apart (*agent checking in*, *agent
silent*). `GET /sessions/stats`' `active` counts only sessions the device's
agent confirmed and saw in the last 10 minutes, as *Session active* does.

## Test connection (v0.20)

Every device has a **Test connection** panel, on its **Diagnostics** tab (0.31; **Diagnose** in the header opens it). It runs read-only checks and
says, for each, what was found, where the problem is (server, device or your
device) and what to do:

- **Server**: RustDesk settings configured; hbbs (21116), hbbr (21117) and
  the NAT test port (21115) reachable.
- **Device**: the agent's last heartbeat and device secret; agent and
  RustDesk versions; live registration with hbbs; stored credential state;
  incoming sessions.
- **Your device**: *Check my device* downloads a read-only helper `.cmd`.
  It reports this machine's RustDesk install, version, server address and key,
  and whether it can reach the server. The result appears in the panel.

Fixes that change something (reinstall the agent, accept a device secret,
rotate the credential) are labeled as such and are never run by the test.
*Download report* gives a text report with credentials, keys and addresses
redacted, safe to attach to a ticket.

---

## When it fails

Work in this order. Each step rules something out for good.

### 1. Ask hbbs directly

```bash
sudo deploy/scripts/hbbs-probe.py <rustdesk-id>
```

| Verdict | Means | Do this |
|---|---|---|
| `ONLINE` | hbbs found the peer and returned a connection path. **The server and the device are both fine.** | The problem is the client you are connecting *from* — go to step 2. |
| `OFFLINE` | hbbs knows the ID but has no live registration right now. | Step 3. |
| `ID_NOT_EXIST` | hbbs has never seen this ID. | Step 4. |
| `LICENSE_MISMATCH` | The key does not match the one hbbs was started with. | Step 5. |

### 2. `ONLINE`, but Connect still fails — fix the technician's client

Nothing is wrong with the device. Your RustDesk is talking to someone else's
rendezvous server.

1. **Quit RustDesk completely** — from the system tray, not just the window. A
   running client will not pick up a configuration change.
2. Click **Connect** again and run the file it gives you. It reapplies the
   configuration every time, so a client that drifted gets corrected.
3. If that still fails, Rem0te → **Remote support → Technician client** → *Set up this device for
   Connect*, and watch its output — it prints which RustDesk it found.

If it still fails, confirm what the client thinks: RustDesk → **Settings →
Network → ID/Relay Server**. The ID Server must be your Rem0te host, and the
Key must match **Settings → RustDesk → Public Key** in Rem0te exactly.

Reinstalling RustDesk does *not* clear this. `%APPDATA%\RustDesk` survives an
uninstall and a fresh install picks the old server straight back up — delete
that folder before reinstalling.

### 3. `OFFLINE`

- **Within ~30 seconds of an hbbs restart, this is normal and not a fault.**
  The online-peer map is in memory; a restart empties it and clients
  re-register on their next cycle. Any `rustdesk-server` upgrade or
  `systemctl restart rustdesk-hbbs` opens that window. Wait, probe again.
- Otherwise the device's RustDesk is not running, or the machine is off, or
  it has lost its route to port 21116. Check whether the Rem0te heartbeat is
  still arriving (the device's **Last seen**). Heartbeat arriving but hbbs
  offline means RustDesk specifically is stopped or misconfigured on that
  machine.

### 4. `ID_NOT_EXIST`

hbbs has never seen this ID, so the device is registering somewhere else —
usually `rustdesk.com`.

Re-run the Rem0te installer on the device. Installs from before **v0.8.2**
wrote the RustDesk service config to a path the service never reads, leaving it
on defaults pointing at the public servers while every check passed. That fix
only lands by reinstalling.

### 5. `LICENSE_MISMATCH`

The key the client presented is not the one hbbs was started with. Compare:

```bash
cat /var/lib/rustdesk-server/id_ed25519.pub
```

against **Settings → RustDesk → Public Key** in Rem0te. They must be identical.
If you regenerated the server keypair, every installer and every client
configured before that moment is now wrong and must be reconfigured.

### 6. Connected, but the password is rejected

Rem0te stores the device's permanent password encrypted and hands it to the
client in the `rustdesk://` link. It desyncs if someone ran
`rustdesk --password` on the device by hand. Stage a credential rotation from
the device's page, or re-run the installer.

### 7. "Someone turns on privacy mode, exit"

RustDesk refuses every new connection while any open session on the device
has privacy mode on. Privacy mode blanks the device's screen for the person
sitting at it; it also locks out every other connection, including yours from
a second computer. Close the session that holds it if you can reach it. If you
cannot (it was left open on a laptop elsewhere, or the client is stuck), use
**Unlock remote desktop** on the device page, beside the remote health card or
in **Tools**. It asks first, then requests the approved RustDesk restart with
the signed exception that ends every RustDesk session on the device: whoever
is connected is disconnected, privacy mode ends with them, and the next
connection is accepted. It runs at the device's next check-in, after approval
(or at once in direct mode), and needs the 0.192 signed agent. The rules are
in [Approved actions → Unlock remote desktop](approved-actions.md#unlock-remote-desktop-0192).

---

## Asking hbbs directly

hbbs writes **nothing** to its log when a connection request fails — no line
for an unknown ID, none for an offline peer, none for a key mismatch. The only
way to see its answer is to ask it.

```bash
# native rendezvous, TCP 21116
sudo deploy/scripts/hbbs-probe.py 123456789

# the WebSocket path on 443, end to end through Caddy
sudo deploy/scripts/hbbs-probe.py 123456789 --ws --host remote.example.net

# check a client key rather than the server's own
deploy/scripts/hbbs-probe.py 123456789 --key '<base64 key>'
```

It sends a real `PunchHoleRequest` and decodes the reply. Exit status is 0 for
`ONLINE`, 1 for any other verdict, so it drops into a monitoring check as-is.

---

## Ports

| Port | Protocol | Used by |
|---|---|---|
| 443 | TCP | Rem0te web + API, and RustDesk over WebSocket (see below) |
| 21115 | TCP | hbbs NAT type test |
| 21116 | **TCP + UDP** | hbbs rendezvous — UDP registration, TCP connection requests |
| 21117 | TCP | hbbr relay |
| 21118 | TCP | hbbs WebSocket (`/ws/id`) |
| 21119 | TCP | hbbr WebSocket (`/ws/relay`) |

**Port 21116 needs UDP as well as TCP.** Device registration is UDP; a
firewall that forwards only TCP produces devices that appear briefly and then
go offline.

### RustDesk over 443 only

For sites that permit nothing but 443 outbound, Caddy proxies `/ws/id` to hbbs
and `/ws/relay` to hbbr, matching `hbb_common`'s own `wss://<host>/ws/id`
convention. Clients find it without extra configuration.

This requires **rustdesk-server 1.1.16 or newer**. 1.1.15 accepts the WebSocket
upgrade and then immediately drops the connection, so the routes look present
and do nothing. Check under **Updates → RustDesk Server**, or:

```bash
hbbs --version
sudo deploy/scripts/hbbs-probe.py <id> --ws --host <your-host>
```

---

## Working together on a device (0.278)

Two technicians on one machine without knowing it is how a fix gets undone.
Rem0te now says who else is there, and keeps a note history for the hand-over.

**Who else is on this device.** While a device's page is open and visible, the
console says so once every 30 seconds; a hidden tab says nothing and nothing is
sent per keystroke. Under the device header a line names anyone else whose page
is open (*Viewing this device*) or who has a remote session open there
(*Remote session: client opened* or *connection confirmed*, read from the
session's own record when it moved in the last 30 minutes). From 0.301 it
also names anyone with a **background terminal** open there (*Background
terminal (PowerShell)* or *(cmd)*), a **file transfer** in progress (*to* or
*from the device*), or a **Managed Secure Access session** applied on it
(*ready* or *connected*), each read from its own record while it is in use and
before its hard limit; never a command, a path or a password. It says nothing
when nobody else is there. Someone who closed the page stops being shown at
once; someone whose tab just vanished, after 75 seconds. Who you see follows
the device page's own rule, and a customer's own people see only their own
colleagues, never the MSP's. Anyone who may view the device takes part,
including someone with *View devices* only: they are shown to the others and
see them (the owner's decision of 2026-12-24).

**Handoff notes.** The device's *Handoff notes* tab, and the same thread on
every alert, hold notes for the next person: what you found, what you changed,
what is left. Tick *This hands the work over* to mark one **Handoff**. A note
is plain text of up to 4,000 characters. Control characters are removed, and
anything that looks like a password, a token or a profile path is replaced
with `[redacted]` before it is stored, so do not paste secrets. Notes are never
deleted or overwritten: replying adds under the note, and editing your own adds
a new version, with every earlier one still readable. Only people who can see
the device (with *Edit devices* to write) or the alert can read or add notes,
and the audit log records each note and each new version (sizes, not text).

**Mentions.** *Mention someone* lists the people who can see this device or
alert. Mentioning them shows them the note and mails them who mentioned them
and where, with a link; the mail never contains the note. With mail off the
note says so (*not mailed: mail is off*).

**Not offered: joining a colleague's session.** RustDesk has no server-side
join or shadow of a session in progress, and a second technician's own Connect
already goes through approval, consent and containment. Each person connects
with their own Connect; the presence line shows that two are connected.
Tracked as `ra.collaboration-session-join`.

---

## See also

- [clients.md](clients.md) — which client to hand to whom, and how each gets configured
- [updates.md](updates.md) — keeping Rem0te, the RustDesk clients and hbbs/hbbr current
- [troubleshooting.md](troubleshooting.md) — everything else
