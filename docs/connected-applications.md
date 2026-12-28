# Connected applications (Agit8or Connect)

From 0.271 Rem0te can pair with another application over **Agit8or Connect**
(`agit8or-connect/1`, revision 1.1 with Quick Connect): each pair of
installations gets its own connection, Ed25519 keys and approvals, with no
shared secret typed into two screens. 0.271 (K1) is the **host foundation**:
pairing, keys, tokens, signed events, revocation and the Connected
Applications page. 0.272 (K2) adds the **sync engine**: a transactional
outbox, durable receipts, background delivery with retries and dead letters,
reconciliation, and a connection's Synchronization controls, but **no domain
profile**: customer directory sync is 0.273 (K3), endpoint alerts, device
health and ClientSt0r ticket status 0.274 (K4, below), device inventory
K5–K6. Nothing of the engine is drawn until a connection has something to
synchronize.

**It is off by default**, and Rem0te works fully without it. The existing
ClientSt0r ticket integration (`ticket-rmm-v1`, [integration-clientst0r.md](integration-clientst0r.md))
is separate and stays the default: revoking one never touches the other, and
from 0.274 a business's alerts move from it to Agit8or Connect only when an
administrator switches that business ([Alerts and tickets](#alerts-and-tickets-rem0te-clientst0r1-0274)).

> Status: the protocol and SDK are upstream drafts that have not been
> independently security-reviewed. This host has been tested only against
> synthetic peers on loopback; **no live ClientSt0r has paired with it.**

## What it is built from

The official host kit of [agit8or-connect](https://github.com/agit8or1/agit8or-connect)
at commit `34da9982e3990275e0b738a4558086252b5474b1` (SDK `@agit8or/connect`
1.3.0-rc.1, catalog 0.4.0, MIT), generated with
`python tools/host_kit.py --app rem0te`, is vendored byte for byte in
`apps/api/src/connect/vendor/agit8or-connect` with `VENDOR.json` (the commit,
the catalog digest and a SHA-256 for every file). The catalog's manifest
digest is pinned separately in the code and checked at start; if anything
differs, Connect stays off. Rem0te's own code (`apps/api/src/connect`) sits
outside that tree.

The kit's `host.json` allows exactly one peer application: **ClientSt0r, the
hub**. Rem0te never connects to another spoke (OPNMGR, St0r) directly.

## Switching it on (operator)

Connect is configured in `/etc/reboot-remote/api.env`, never from the
console, because switching it on exposes new routes to the network. Do not
do this on a production server without the owner's approval.

```bash
AGIT8OR_CONNECT=on
CONNECT_MASTER_KEY=<openssl rand -hex 32>          # seals every connection's private keys; never in the database
CONNECT_PUBLIC_BASE=https://rmm.example.com/api/v1/connect
CONNECT_EGRESS=198.51.100.5                         # this server's outbound address as peers see it (Quick Connect)
CONNECT_SOURCE_ALLOW=203.0.113.0/24                 # who may reach Connect at all; empty refuses everyone
CONNECT_DISPLAY_NAME=Example MSP Rem0te             # optional
```

- `CONNECT_MASTER_KEY` must be 64 random hex characters and differ from every
  other secret; the API refuses to start otherwise. Back it up with
  `api.env`: without it, every connection's keys are unreadable and each
  connection must be paired again. To change it, see below.
- `CONNECT_PUBLIC_BASE` must be the canonical https address at which peers
  reach `/api/v1/connect` (lower-case host, no trailing slash, port 443).
- The reverse proxy must pass `/api/v1/connect/` to the API and set
  `X-Forwarded-For`; `TRUSTED_PROXIES` must name the proxy.

With Connect off, every Connect route answers 404 and the console shows
nothing for it.

### Changing the master key (0.302)

1. Set the new key as `CONNECT_MASTER_KEY`, the old one as
   `CONNECT_MASTER_KEY_PREVIOUS`, and restart the API.
2. At start, and every minute while a previous key is set, the API rewraps
   every sealed private key, Quick Connect verifier and (0.303) pending queued
   event body still under the previous key. A value is replaced only if still
   the one read; a queued body only if it opens to the same bytes (§275). A
   run that changed anything writes one `CONNECT_MASTER_KEY_REWRAPPED` audit
   row (counts and key ids, never a key).
3. **This installation** on the Connected applications page counts what is
   still under the previous key; when it says so, remove it and restart.

A value sealed under a key the server does not hold is counted on the page
and never changed.

## The Connected Applications page

**Settings → Integrations → Connected applications** (Platform Admins). Each
connection belongs to the operator tenant of the administrator who made it;
administrators of another tenant never see it.

### Adding a ClientSt0r installation (this server starts)

1. **Add an application**: a name and its https address. This server resolves
   the name once and pins those addresses, verifies the certificate (a private
   CA under *Advanced*), refuses loopback, link-local and metadata addresses,
   asks you to approve private addresses, follows no redirect, and reads the
   other side's identity and offer. An application other than the hub, or a ClientSt0r older
   than the catalog's minimum protocol revision (1.1), is refused.
2. **Pair**: choose what to ask for (nothing is selected by default; elevated
   permissions are never offered, because this server has no
   second-administrator approval), then either
   - **Quick Connect** (when both sides offer it): your browser goes to the
     other application, you sign in *there* and approve, and it returns here.
     This server then completes the exchange itself (PKCE, a DPoP-bound
     request from its declared egress address); or
   - **a pairing code** the other administrator gave you.
3. **Compare the verification code** (`NNNN-NNNN`) with the other
   administrator by voice, not by pasting; a different code means something in
   between substituted a key.
4. When the other side has approved (**Check approval**), **Approve** here:
   tick that the codes match and choose what the other application may do
   here (again nothing by default).
5. **Test and activate**: active only if the connection test passes in that
   step: discovery and identity, a token
   with the active key, the permissions committed, capabilities, the
   authorised test call, a signed `connect.test` event and, when both sides
   offer it, the reverse-connectivity probe.

### Letting a ClientSt0r installation pair with this one (the other side starts)

- **By code**: *Let another application pair with this one* creates a
  single-use code, valid for 10 minutes, usable only from the egress address
  you name. Five wrong codes burn every open code. The request then appears
  as a connection: **Verify identity** (this server reads the requester's
  discovery for the first time, on your action, and checks the id), compare
  the code, **Approve**, then **Test and activate**.
- **By Quick Connect**: the other administrator's browser arrives at
  *Authorise a connected application*. You review the claimed identity, its
  egress addresses and what it asks for, then approve or decline. Approval
  admits exactly that egress, for 15 minutes, to the pairing exchange; the
  rest is as above.

Pairing, authorising, creating a code and approving ask you to **confirm it
is you** (`connect.pair`, on by default because the protocol asks for a fresh
sign-in at pairing; a Platform Admin can relax it under Settings → Security).

### A connection's page

Status (Pending Setup, Awaiting Approval, Testing, Connected, Degraded,
Offline, Paused, Security Blocked, Revoked), last successful communication,
negotiated extensions, protocol and software versions, compatibility, the
pinned destination and certificate (with a warning when it expires within 21
days), the source addresses admitted, the keys and their states, the last
test step by step, and the audit history. The controls are only those the
connection's state allows:

| Control | What it does |
|---|---|
| Test connection | Runs the connection test; a security failure (the other side's identity, address or certificate changed) blocks the connection with its evidence and never reconnects by itself. |
| Pause / Resume | Pause refuses tokens and calls from the other side at once, including tokens already issued. Resume re-tests before it is active again. |
| Rotate keys | Makes a new key, proves it by obtaining a token with it through the other side's check of this server's endorsed key set, then switches; the old key stays valid for 24 hours. |
| Disconnect | Tells the other side (a signed `connect.connection.revoked`, best effort), then revokes. |
| Revoke | At once: state revoked, every private key wiped, source rules removed. History is kept. |

From 0.272 a connection that has something to synchronize (a negotiated
profile that this server implements, and customers granted on it) also shows
a **Synchronization** card and two more controls; with nothing to
synchronize, neither is drawn:

| Shown | Meaning |
|---|---|
| Last synchronization | When the worker last ran for this connection; also the last delivery to it, the last change received from it and the last full reconciliation. |
| Delivery | *Delivering*; or *Waiting to retry* when the other side could not be reached, with the next attempt. |
| Queue depth | Changes waiting to be sent, and the queue's limit. When the limit is reached, work here is never held up: the changes that did not fit are sent later from the current state. |
| Failed deliveries | Changes the other side refused for good (or that failed 12 times after reaching it, or waited 7 days), with the last error. |
| Conflicts and changes not applied | A change received at the same revision as one already applied but with different data (*Conflict*: nothing here was changed), or one that could not be applied (*Not applied*: nothing was changed). Each can be marked reviewed. |

| Control | What it does |
|---|---|
| Sync now | Asks for a full reconciliation now: every object is read again from this server's own records and sent at its current revision. The other side ignores what it already has. |
| Retry failed | Queues every failed delivery again with its original id (the other side ignores one it already has). Asks first; recorded in the audit log. |

From 0.287 the **Diagnostics** card also shows, from this server's own
records (opening the page never contacts the other side): the last send and
the last receive, the inbound cursors (how many, and the highest revision),
the queue depth (waiting, failed, limit), the last error (of the connection
and of the sync worker), what the other side offers (its software, protocol
and revision, the negotiated extensions and the scopes its discovery listed),
and whether the kill switch is engaged.

### Scheduled health check (0.314)

While a connection is active, this server asks the other side's health
address once a minute (`CONNECT_HEALTH_CHECK_SECONDS`, 30 to 3600, default 60)
through the same guarded path as every other call: the pinned address and
certificate, no redirects, a 5-second connect and 15-second total limit. The
**Diagnostics** card shows the result in its own row, **Scheduled health
check**: *Reachable*, *Not reached*, *Answered wrongly* (a wrong status, an
unknown protocol, an unreadable answer or a clock more than five minutes
off) or *Security failure: blocked*, with its code, when it ran, and how many
failed in a row.

- **Not reached** sets the connection **Offline**; a later pass sets it back
  to **Connected**, and if deliveries were waiting out the retry ladder the
  next one is tried at once. **Answered wrongly** sets it **Degraded**. A
  change of health is recorded in the audit log (*Health changed*).
- **It only reports.** It never resumes a paused connection, never unblocks
  a blocked one, never releases the kill switch and never clears a failed
  connection test's *Degraded*: only an administrator's action or a passing
  test does that. A paused, blocked or revoked connection is not checked,
  and while the kill switch is engaged nothing is asked.
- **Another installation answering**, or a certificate or address that no
  longer matches, blocks the connection (*Security Blocked*) as a failed
  delivery would.
- **It never holds up anything else.** It runs on its own timer, apart from
  delivery, with at most eight checks in flight; a silent server delays only
  its own check, and local work never waits for it.

`CONNECT_SYNC_SWEEP=off` (test stacks only) stops it with the rest of the
worker.

### Key rotation (0.287)

Every connection's key is due for rotation 90 days after activation or its
last rotation. From 14 days before, the page says **Due within 14 days** and
the audit log records one reminder per cycle. Past the date the sync worker
rotates it **automatically**, as **Rotate keys** does (the old key valid for
24 hours): at most one attempt a day, never while the kill switch is engaged;
a failed attempt leaves the current key. **Remind only** on the connection page switches the
automatic rotation off for that connection (the reminder stays); **Rotate
automatically** switches it back on. Both are recorded in the audit log.
`CONNECT_SYNC_SWEEP=off` (test stacks only) stops the schedule with the rest
of the worker.

### Asset links (0.287, ready for endpoint inventory)

An **Asset links** card links a computer here to the other side's asset id.
Nothing creates one yet: suggestions arrive with the endpoint inventory
contract (`connect.k5-endpoint-inventory`, waiting for agit8or-connect #39
and #43), so with no suggestion the card is not drawn. When it is:

- A suggestion always rests on a **strong identifier** that matches exactly:
  a real serial number (placeholders such as *To be filled by O.E.M.* never
  count), the management id, or the other side naming this computer's own id.
  A matching host name, address or MAC address is shown beside it and is
  **never enough on its own**; a strong identifier that disagrees refuses the
  suggestion whatever else matches. The database refuses any other basis.
- Only a computer of a business **linked on that connection** can be
  suggested, and only within that business.
- **Only you link it.** *Link* confirms a suggestion, *Dismiss* rejects it for
  good (it is not suggested again), *Unlink* ends a link and keeps it as
  history. One computer links to at most one asset per connection, and one
  asset to at most one computer. Each decision is in the audit log
  (`CONNECT_ASSET_LINK`) with ids, never a name or a serial.

## What another application can do here

Very little. A connected application can fetch a short-lived
token (DPoP-bound, at most 5 minutes, checked against the live connection on
every call), read its own connection (`connection:read`), run the test, and
send two connection-level events: `connect.test`, and
`connect.connection.revoked`, which only ever removes access. **No message
from another application authorizes anything on a device**: not remote
control, a shell, a script, a patch, a software deployment, a reboot or any
policy change. Every other event type is refused unless an administrator
linked the customer and approved operational access for it (below). From
0.273 it can also be granted `customers:discover` (read the businesses this
server explicitly offers it: id and name only) and `events:publish` (send
events for a linked, granted business). Both are granted only when the other
application asked for them and an administrator approves them, at pairing or
later under **Permissions**; neither is granted by default. From 0.274 a
granted business may also receive `clientst0r.ticket.status` (below), which is
shown as a ticket and decides nothing.

## Customers (customer-directory/1, 0.273)

A connection whose other side also offers `customer-directory/1` has a
**Customers** card on its page and a **Customers** page, a wizard with six
options. Upstream's `CUSTOMER_DIRECTORY.md` is the contract; rem0te uses the
SDK's own `customerDirectory`, `previewCustomers` and `applyCustomer`.
Opening the page never contacts the other installation; **Preview** does.

| Option | What it does |
|---|---|
| 1. Import from ClientSt0r | Reads the customers ClientSt0r offers this connection (at most 500 per batch) and lists them: source, source customer id, name, a local match, match confidence, the proposed action, conflicts and the last synchronization. **Every row starts at Skip.** Choose *Create new customer*, *Link existing customer* or *Approve rename* per row, or bulk-create the selected rows that have no conflict; **Preview changes** shows what Commit would write, and **Commit** writes it all together or nothing. |
| 2. Populate ClientSt0r | The businesses ClientSt0r may read from this server: nothing by default, at most 500, id and name only. A business ClientSt0r already names on this connection is not offered back. Saving asks for a fresh sign-in. |
| 3. Link existing | The rows not yet linked, to link each to the business here that **is** that customer. A business with the same name is only a suggestion. |
| 4. Unmapped | Businesses here not linked on this connection, and customers there not linked here. |
| 5. Conflicts | Rows renamed on both sides since the last synchronization, and rows whose name matches a business here. A conflict is never applied as a rename: take ClientSt0r's name, or keep this one for now. |
| 6. Ongoing synchronization | Scheduled previews (off, every 6, 12 or 24 hours, or weekly: they only count, nothing is applied), each link's name authority, operational access, Permissions, unlink, and the mapping history. |

**What is guaranteed, whatever the console sends.**

- **Nothing is linked or merged by name.** A link names a business an
  administrator chose. Identical names belonging to different customers stay
  different businesses.
- **No duplicates.** A link is unique per operator, connection, installation
  and remote id, and a business is linked once per connection, in the
  database. Commit re-reads ClientSt0r's offer, then locks the connection and
  the records it touches, and a stale decision, a concurrent import or any
  conflict rolls the whole batch back ("Preview again"). A preview is the
  administrator's own, for 30 minutes, used once.
- **One name authority per link.** ClientSt0r by default. Making this server
  the authority for one business (**Name it here instead**) is an approval
  that asks for a fresh sign-in; the business is then offered to ClientSt0r so
  it can read the name, and ClientSt0r's renames of it are shown but not
  offered. A name never bounces between the two.
- **Nothing is deleted because it is missing.** A customer ClientSt0r stops
  offering is counted as "no longer offered"; its link and its business stay.
  Deletions, merges and permissions are never propagated.
- **An import grants nothing.** It never creates an operator tenant, a
  person, a computer assignment or operational access. **Operational access**
  (events for that business on this connection) is a separate approval on a
  link, asks for a fresh sign-in, offers only the event types the connection
  can carry, and the database refuses it for a business that is not linked.
  Unlinking revokes it at once; the business and its history stay.
- **The record.** Every link, unlink, rename, resolution, offer, authority
  change, approval and permission change is in the audit log with ids and
  counts, never a company name.

Revoking or pausing the connection stops every import and every read of the
offered businesses; links and history are kept.

### Conflicts (0.287)

A **conflict** is a customer whose name was changed on both sides since the
last synchronization. Every preview (yours, or a scheduled one) records the
conflicts it finds, so **5. Conflicts** lists them without a new preview, with
this server's name, ClientSt0r's name and the last synchronized one. Nothing
resolves a conflict by itself, and no name is overwritten until you choose,
per field (customer-directory/1 carries one field, the name):

- **Take ClientSt0r's name**: this customer takes the other side's name.
- **Keep this name**: this name stays and becomes the last synchronized one;
  the next preview offers ClientSt0r's name as a rename to approve or skip.

If either name changed after the conflict was recorded, the choice is
refused ("Preview again") and the new conflict replaces it, so a choice never
applies to something you did not see. A conflict no longer one (the names
now agree) is cleared. Each resolution records who chose which side, audited
without the names.
A customer named here (the approved reverse direction) is never a conflict to
resolve: ClientSt0r's rename is shown and not applied.

## Alerts and tickets (rem0te-clientst0r/1, 0.274)

A connection whose other side also offers `rem0te-clientst0r/1` gets an
**Alerts and tickets** card and page. The profile is the catalog's, at the
pinned upstream commit:

| Direction | Event | What it carries |
|---|---|---|
| to ClientSt0r | `alert.raised`, `alert.updated`, `alert.resolved` | the alert id (the incident id), the computer id, a severity, and a condition: `device_offline` (the Offline monitor) or `patch_overdue` (Security updates missing). Nothing else: no name, no title, no address. |
| to ClientSt0r | `rem0te.device.health` | each active computer's id and `online`, `offline` or `unknown`, as this server measured it, every 5 minutes; an unchanged state is not re-sent |
| from ClientSt0r | `clientst0r.ticket.status` | the incident id, the ticket id and `open`, `acknowledged`, `resolved` or `closed` |

What flows for a business is its **operational access** on the connection
(Customers, Ongoing synchronization), which names the event types.

**Where a business's alerts go.** Until you switch it, a business's alerts
reach ClientSt0r over `ticket-rmm-v1` exactly as before. **Switch to Agit8or
Connect** (asks first, then the `connect.pair` confirmation; audited) needs
the business linked on this connection and operational access that includes
`alert.raised`. After the switch:

- a new device-offline or overdue-patch alert goes over Agit8or Connect and
  **never over both**; other alert kinds stay on `ticket-rmm-v1`, which stays
  configured;
- every alert keeps the path it was raised on for its whole life: an alert
  raised before the switch finishes on `ticket-rmm-v1`, and one raised over
  Connect finishes there even if you switch back;
- if no connection can take the alert when it is raised (operational access
  revoked, Connect switched off), it goes over `ticket-rmm-v1` instead, so the
  switch never loses an alert; the page says so;
- a maintenance window holds the alert on both paths, exactly as before, and
  it is sent when the window ends. A containment pause is a separate thing and
  is not involved.

**Back to ticket-rmm-v1** (asks first; audited) restores the default for new
alerts.

**Before you switch a business whose ClientSt0r customer also has an active
`ticket-rmm-v1` pairing:** ClientSt0r (as read at its `c90962f2`, 2026-12-24)
opens no ticket from an Agit8or Connect alert for a customer with an active
Rem0te ticket integration, unless it already holds a ticket for the same
alert id. Alerts sent over Connect after the switch could therefore reach
ClientSt0r without opening a ticket. Rem0te has proposed that ClientSt0r
suppress only on the same alert id (`INTEGRATION_COORDINATION.md` P31, not
agreed); until ClientSt0r changes, leave such a business on `ticket-rmm-v1`.
From 0.295 (§302) the switch page says so for such a business and enables
**Switch to Agit8or Connect** only after you tick *I understand, and want to
switch this customer anyway*; the API refuses the switch
(`acknowledgement_required`) without that acknowledgement, and the audit row
records it.

**Tickets are a view.** A ticket status is matched by incident id, only to
an alert of the business the event was granted for, and shown on the alert,
the computer's Monitoring tab, the business and this page. It never
acknowledges, resolves or reopens an alert or marks a computer healthy: a
resolved or closed ticket leaves both as this server measured them. No ticket status
starts anything on a computer. The contract carries no ticket address, so
the ticket number is shown as text.

The connection's capabilities answer now lists its tenant grants (each
granted customer's id on both sides and what it may do), as PROTOCOL.md §10
describes.

## Synchronization (the sync engine, 0.272)

How changes move once a profile (K3 onwards) uses the engine. The rules are
upstream's `HOST_SYNC.md`; the engine is built on the SDK's `prepareSync`,
`applySync` (PostgreSQL), PostgreSQL event queue and rate limiter.

- **Sending.** A change to a customer's data, its object's next revision and
  one queued event per connection that maps that customer and negotiated the
  event are written in **one database transaction**. Queued bodies are
  encrypted under `CONNECT_MASTER_KEY`. The same data twice is not sent again.
  Nothing about Connect (off, peer paused or offline, a full queue, an engine
  error) can make the local change fail; it still commits.
- **Delivery.** A background worker in every API process sends queued events
  in order, each with a fresh signature, after checking **right then** that
  the connection is active, the customer is still granted, the permission is
  still there and the profile still negotiated. Two API processes never send
  the same event (database leases). When the other side cannot be reached
  nothing is spent: delivery waits on a 10 s → 15 min ladder and drains when
  it is back. A temporary error is retried with backoff (30 s doubling to
  1 h, with jitter); a permanent refusal is a failed delivery at once.
  Pausing stops delivery at once and changes keep queuing; revoking cancels
  everything queued (kept as history) and makes every grant inactive.
- **Receiving.** A change from the other side is accepted only for a
  customer granted on that connection and an event type it negotiated, and is
  applied in one transaction with its receipt. The same event again, an older
  revision or the same data again are accepted and change nothing. The same
  revision with different data is a conflict for review. A change that came
  from a connection is never sent back to it.
- **Schedules.** Alerts and customer changes are sent as they happen; health
  every 5 minutes; inventory every 15 minutes; a full reconciliation every
  24 hours (and on Sync now). Reconciliation reads this server's own records;
  something no longer there is never treated as deleted, and silence never
  means recovered.
- **Limits.** `CONNECT_SYNC_RATE_PER_MINUTE` (600 sends per connection per
  minute), `CONNECT_SYNC_INBOUND_PER_MINUTE` (1 200 received; above it the
  other side is answered 429), `CONNECT_SYNC_QUEUE_CAP` (10 000 waiting per
  connection), `CONNECT_SYNC_HEALTH_SECONDS` (300), `CONNECT_SYNC_INVENTORY_SECONDS`
  (900), `CONNECT_SYNC_RECONCILE_SECONDS` (86 400), `CONNECT_SYNC_TICK_SECONDS`
  (5), `CONNECT_SYNC_BATCH` (20), `CONNECT_SYNC_RETENTION_DAYS` (30). A value
  out of its range takes the default. `CONNECT_SYNC_SWEEP=off` stops the
  worker and is for test stacks only: **never set it in production.**
- **Load (0.307).** `e2e-connect-sync-soak.mjs` (`SOAK_PROFILE=full`) fills
  the 10 000 cap with the hub down, drains, then soaks. One simulated run
  (test clocks, shared host): the queue stopped at exactly 10 000, drained in
  812 s with no duplicate, and 600 s at 10 writes/s held under 110 pending.
  One worker sends one batch per tick, about 240 a minute at the defaults.

## The kill switch (0.287)

**Kill switch** on Connected applications stops **every** Agit8or Connect
send and receive of your organisation's connections at once, for an
emergency. Engaged:

- nothing is sent: no event, no test, no directory read, no key rotation;
  changes keep queuing here, no delivery attempt is spent;
- nothing is received: every call from another application that names one
  of your connections (tokens, events, the directory, keys, pairing) is
  answered `503 kill_switch`, and tokens issued before are never accepted
  again (the other side asks for new ones after release);
- **nothing is deleted, revoked or cancelled**: connections keep their
  state, and links, grants, cursors, queued changes and history stay;
- the connection pages draw no control that would contact the other side
  (Revoke and Pause stay).

**Release the kill switch** lets traffic flow again; the queue is sent from
where it stopped. From 0.297 releasing also asks you to confirm it is you
(**Settings → Confirm it is you → Releasing the Agit8or Connect kill
switch**, `connect.killswitch.release`, on by default; a Platform Admin may
turn it off, which itself asks). Engaging never asks for that: stopping
traffic is always safe. Both ask first and are recorded in the audit log
(`CONNECT_KILL_SWITCH`, who and when; the reason you type is kept on the
switch, not in the log). The switch belongs to one organisation (operator
tenant): it never stops another's connections. Discovery and the health
answer, which name no connection, are unchanged. Rem0te itself keeps working
throughout. `AGIT8OR_CONNECT=off` in `api.env` remains the server-wide stop.

## What is not offered

Elevated scopes (`high_risk`, `admin`) need a second administrator's approval
(PROTOCOL.md §7.3). This server offers no elevated scope at all, and never
will offer one that lets another application start anything on a computer,
so that approval is not built; any elevated scope stays unavailable
(`connect.second-admin-elevated`, future).

## Security notes

- Every Connect route, discovery and health included, admits a caller only
  when both the installation allowlist and the connection's own rules admit
  its address, before anything else is checked.
- Private keys are sealed (AES-256-GCM) under `CONNECT_MASTER_KEY` with the
  database row bound into the encryption; the database alone holds no usable
  key.
- Single-use values (assertion, proof, pairing, invitation, exchange, code and
  event ids) are recorded in the same database transaction as the change they
  authorise; a replay refuses and rolls the change back.
- Audit rows never hold a token, assertion, proof, code, signature or key.
- **Signed checkpoints and export (0.307).** Each Connect audit row, once
  sealed in the audit log, is copied into the protocol's own append-only
  chain (redacted as the SDK does it). With `AUDIT_CHECKPOINT_KEY_FILE` set,
  a signed `audit-checkpoint+jwt` is made at its head every
  `AUDIT_CHECKPOINT_INTERVAL_SECONDS`. On the host:
  `rem0te-audit.js connect-export --pub checkpoint.pub --out FILE [--after N]`
  writes `agit8or-connect-audit-export/1` (verified first);
  `connect-verify-export FILE --pub … --issuer ID [--checkpoints FILE]`
  checks one anywhere; `connect-verify` checks the database. The export spans
  every tenant, so no console page serves it.
- Every queued event, receipt, cursor, grant and review item belongs to the
  connection's operator tenant, and the database enforces it.
- A change received from another application is applied as data only; it
  never starts anything on a computer here (§275).
- Passwords, agent secrets, private keys, API tokens and remote-session
  credentials are refused before anything is queued.
- An alert is never sent over both Agit8or Connect and `ticket-rmm-v1`, and a
  ClientSt0r ticket never resolves an alert or heals a computer (§277).
- The kill switch stops both directions and deletes nothing; a conflict is
  never resolved without a person; an asset link needs a person and a strong
  identifier; no conflict field or asset basis can be a credential (§294).

The security rules and their checks are §274 to §277 and §294 of
[security-invariants.md](security-invariants.md).
