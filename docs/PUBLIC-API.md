# Rem0te Public API

RMM / PSA integration surface at `https://<your-host>/api/v1/pub/v1/*`.

## Authentication

All endpoints require an **API key** in the `Authorization` header:

```
Authorization: Bearer rk_<48-hex>
```

Keys are created under **Settings → Monitoring & API → API keys**
(`/settings/api-keys`, added in 0.29 — before that the screen did not exist
and keys could only be made with the admin API `POST /api/v1/apikeys`, which
still works). A Business Owner creates keys for their own business; a Platform
Admin picks the business. The raw key is shown **once** at creation;
server-side we store only a SHA-256 hash. Keys support:

![Administration → API keys: business, name, scopes, and the key list](screenshots/guide/api-keys.png)

1. **Business** — Platform Admins only; a key always belongs to one business.
2. A name you will recognise in the audit log.
3. Scopes — tick only what the integration needs.
4. **Create key** — the key is shown once, with a Copy button.
5. Existing keys: prefix, scopes, last use, expiry, and **Revoke**.

- **name** — human label
- **businessId** — the business the key belongs to. **Required.** A key acts
  *within that business and nowhere else*, as itself: from 0.161 it is a machine
  principal, never its creator, never a Business Owner and never a Platform
  Admin, and it can do only what its scopes allow (see
  [Compatibility and migration for existing keys](#compatibility-and-migration-for-existing-keys)). Keys created before v0.8.0 had no business and were revoked by migration
  `0009` — re-issue them per business.
- **scopes** — one or more of `companies:read`, `companies:write`, `users:read`,
  `users:write`, `computers:read`, `enrollment:write`, `security:read` (0.130,
  the [security read routes](#security-read-only-for-psa-tools)),
  `security:reassess` and `security:remediation:request` (0.149, the
  [security request routes](#security-requests-re-check-and-request-a-fix)), and the three
  reserved scopes below. **Creating a key asks you to confirm it is you only when
  Settings → Confirm it is you says so** for *API keys* (`apikey.create`). From
  0.322 it is on by default on a new installation (the owner's decision of
  2026-12-30); an upgraded installation keeps what it had (off from 0.64
  unless changed), and a Platform Admin can change it. When it is on,
  the API answers `403 STEP_UP_REQUIRED` (`apikey.create`), the console asks you
  to confirm it is you and sends the same request again, so the form is kept.
  It covers every scope, not only the one that enrols computers, because a key
  is long-lived access that keeps working after you sign out. Access is checked
  first: another business is a 403, an unknown one a 404, no valid scope a
  400 — none of them prompts. `API_KEY_CREATED` records the step-up method, or
  none.
- **Reserved scopes** — `computers:write`, `sessions:read` and `audit:read` are
  accepted on a key but **no route requires them yet**, so they grant nothing.
  They are kept rather than removed so that keys already holding them stay valid
  (a key's scopes can never be edited); a future route may use them, and a key
  that holds one then gains that route. Tick them only if you want that.
- **expiresInDays** — optional TTL (1–3650), null = never expires

Revocation is immediate and never needs a step-up. **Keys cannot be edited**: there
is no route that changes a key's scopes or restores a revoked key, so creating one is
the only way to get a key's access. To change what a key may do, create a new key
(which may ask you to confirm it is you) and revoke the old one. See
[Rate limits](#rate-limits).

Every route enforces its declared scope; missing scopes → HTTP 401.

## Rate limits

From 0.121 the public API counts requests **per API key**, not per client
address: two integrations behind one NAT address no longer share a budget, and
one key spread over many addresses no longer gets one budget per address. The
budgets are the server's global ones, per route:

| Window | Limit | Headers on every answer |
| --- | --- | --- |
| 1 second | 20 requests | `X-RateLimit-Limit-burst`, `X-RateLimit-Remaining-burst`, `X-RateLimit-Reset-burst` |
| 1 minute | 300 requests | `X-RateLimit-Limit-main`, `X-RateLimit-Remaining-main`, `X-RateLimit-Reset-main` |

"Per route" means each path has its own budget for a key (`/computers` and
`/users` do not draw on each other; `/businesses` and its `/companies` alias
share one). Two routes have a tighter budget of their own (0.149): asking for a
security re-check is 6 a minute per key, and requesting a fix 30 a minute per
key; the per-second budget is unchanged. Over a limit the answer is `429 TOO_MANY_REQUESTS` with
`Retry-After-burst` or `Retry-After-main` in seconds.

A request with no key, or with a key the server does not know (malformed,
unknown, revoked or expired), is counted by client address as before, so a
made-up key buys no fresh budget. The counter holds the key's record id, never
the key itself. Counters live in the API process's memory, so a restart starts
every budget again.

## OpenAPI

The machine-readable description is
[`docs/contracts/public-api/openapi.json`](https://github.com/agit8or1/rem0te/blob/main/docs/contracts/public-api/openapi.json)
(OpenAPI 3.1). It is generated from the controller, its request classes and the
rate limits by `scripts/gen-public-openapi.mjs`, and CI fails when it and the
code disagree. Each operation names its scopes (in its security requirement and
`x-required-scopes`) and its rate limit (`x-rate-limit`). Response shapes list
the documented fields and leave objects open: a new field is not a break.

## Endpoints

### System

- `GET /pub/v1/whoami` → `{ kind: "apikey", businessId, apiKeyId, scopes, timestamp }`.
  The one route that needs no scope: it is the reviewed *identity-only* route
  (`x-identity-only` in the OpenAPI document). Every other route names its
  scopes, and a route that declares neither is refused (403
  `ROUTE_NOT_DECLARED`); the API will not start with one.

### Businesses

`businesses` is the current path; `companies` remains as an alias for integrations
built against v0.6/v0.7.

- `GET  /pub/v1/businesses?search=…` — scope `companies:read`
  Returns **only the key's own business.**
- `GET  /pub/v1/businesses/:id` — scope `companies:read`
  Another business's id returns 404.
- `POST /pub/v1/businesses` — scope `companies:write`
  **Always 403** (`MACHINE_CREDENTIAL_REFUSED` from 0.161). Creating a business is
  a platform-operator action and an API key is never a Platform Admin. Use the web
  UI.

### Users

- `GET  /pub/v1/users` — scope `users:read`
  The people in the key's business.
- `POST /pub/v1/users/invite` — scope `users:write`
  ```json
  {
    "email": "john@acme.example",
    "firstName": "John",
    "lastName": "Smith",
    "level": "BUSINESS_USER",
    "capabilities": ["computers:view", "computers:connect"]
  }
  ```
  From 0.161 (the owner's decision of 2026-12-09) a key adds **Business Users
  only**, and the person is invited **by email**:

  - `level` must be `BUSINESS_USER`; `BUSINESS_OWNER` is 400
    `API_KEY_OWNER_REFUSED`.
  - `capabilities` may be the Business User defaults (`computers:view`,
    `computers:connect`) or fewer; omitting it applies the defaults. Anything
    else is 400 `API_KEY_CAPABILITIES_REFUSED`, naming what was refused. It is
    never trimmed.
  - Outbound email must be on (Settings → Email), or the call is 409
    `EMAIL_NOT_CONFIGURED` and nothing is written.
  - An email that already has an account is 409 `ACCOUNT_EXISTS`; one that is
    already a member is 409.
  - The answer is `{ membership, invitation: { delivery: "email", sent, status } }`.
    **No invite token is ever returned to the key**: the link goes only to the
    person's mailbox. From 0.166 the link opens `/accept-invite`, where the
    person sets their password once (see
    [Accepting an invitation](access-control.md#accepting-an-invitation-0166)).
  - At most 10 a minute per key. Each invite is audited as `USER_INVITED`
    with the key as the actor.

  See [access-control.md](access-control.md) for the capability vocabulary.

### Computers

- `GET  /pub/v1/computers?search=…&status=…&platform=…&cursor=&updated_since=…&limit=50`
  — scope `computers:read`
  Scoped to the key's business; there is no cross-business listing.
  **Paging by id (0.285, stable):** pass `cursor=` (empty) to start, then each
  page's `nextCursor`; the list is ordered by device id, so no device moves
  between pages while you read, and the answer is `{endpoints, nextCursor,
  limit, asOf}` (`nextCursor` is null on the last page). `updated_since`
  (strict ISO 8601 with a zone) keeps devices changed at or after it, for an
  incremental sweep: keep the first page's `asOf` and pass it as the next
  sweep's `updated_since`. **Paging by number (`page`, unstable):** without
  `cursor` and `updated_since` the list pages by number, ordered by last change;
  heartbeats move devices between pages while you read, so a full listing can
  skip or repeat one. It is kept for clients built on it; use the cursor for
  reconciliation. `page` together with `cursor` is a 400. Archived (retired)
  devices are listed in both, with `status` `ARCHIVED`. The computer view does
  not carry the inventory state, retirement reason, exclusion or replacement
  link (see *Inventory snapshots* below, which does).
- `GET  /pub/v1/computers/:id` — scope `computers:read`
  Another business's id returns 404.

### Inventory snapshots (0.285, read only)

- `GET  /pub/v1/inventory/snapshots?from=…&to=…&cursor=…&limit=50` — scope
  `computers:read`. The key's business's snapshots, newest first, `from` ≤
  `taken_at` < `to`, paged by `cursor` (the previous page's `nextCursor`).
  Headers only.
- `GET  /pub/v1/inventory/snapshots/:id?cursor=…&limit=500` — scope
  `computers:read`. One snapshot and a page of its members (at most 1,000;
  `cursor` is the previous page's `nextCursor`, the last member's device id).
  Another business's snapshot is a 404.

A snapshot is every device of the business at one moment, retired ones
included: one a day (taken after 00:00 UTC) and any taken in the console
(*Reports → Inventory counts*). It never changes, and is kept for 400 days (a
business's newest is kept longer). The field names follow ClientSt0r proposal
P24 (not yet agreed; nothing here is signed):

- header: `snapshot_id`, `customer_id`, `taken_at`, `day` (a daily one's UTC
  day; null for one taken by hand), `trigger` (`daily` | `on_demand`),
  `rule_version`, `stale_after_days`, `member_count`, `totals` (by state),
  `counts` (`[{inventory_state, device_class, platform, excluded, count}]`),
  `digest`, `changes` (since the business's previous snapshot: `added`,
  `removed`, `retired`, `moved` with the ids, each list capped at 1,000 with
  `truncated`);
- member: `rem0te_endpoint_id`, `site_id`, `platform` (`windows`, `linux`,
  `macos`, `other`, `unknown`), `os {caption, build}`, `device_class`,
  `agent {type, version}`, `enrolment`, `connectivity` (`online`,
  `agent_silent`, `offline`), `inventory_state` (`active`, `offline`, `stale`,
  `retired`, `pending`), `last_check_in_at`, `retired_at`, `retired_reason`
  (`archived`, `decommissioned`, `replaced`, `agent_removed`), `replaced_by`
  and `replaces` (devices of the same snapshot only), `exclusion` (`none`,
  `lab`, `spare`, `customer_owned_unmanaged`, `other`; never the note) and
  `serial_present`. No hostname, address, user, serial or secret.

**Verifying a count.** Read every page in order and compute sha256 over the
UTF-8 JSON of the whole member array exactly as served (no whitespace; in
Python `json.dumps(members, separators=(',', ':'), ensure_ascii=False)`): it
equals `digest`. Then count what you need from the members yourself — for
example active devices with `exclusion` `none`. Rem0te states facts; it
decides no billing eligibility, price or invoice. A re-enrolled device is one
member; a re-imaged one that was confirmed as a duplicate is a retired member
with `retired_reason` `replaced` and `replaced_by` its successor, so it is
never counted twice. Offline (not reachable now) and stale (no report for
`stale_after_days`) are different states.

### Security (read only, for PSA tools)

0.130. Ten GET routes under `/pub/v1/security`, each needing the scope
`security:read`, for a PSA or reporting tool to read what the
[Security & Compliance Center](security-center.md) knows about the key's
devices. **Read only**: these ten write nothing, nothing is sent to a device,
and like every other public read nothing is audited. `security:read` is granted
only when a key is created with it; keys are immutable, so no existing key
gains it. Asking for a re-check or a fix is two other routes with scopes of
their own ([below](#security-requests-re-check-and-request-a-fix), 0.149);
`security:read` grants neither. From 0.132 a PSA need not poll for changes:
[security webhooks](security-webhooks.md) send it signed events carrying the ids
these routes look up.

| Route | What it reads | Filters |
|---|---|---|
| `GET /pub/v1/security/findings` | Findings across the key's devices | `status`, `severity`, `category`, `controlId`, `deviceId`, `updatedSince` |
| `GET /pub/v1/security/devices/:id/findings` | One device's findings | as above, without `deviceId` |
| `GET /pub/v1/security/scores` | Each device's latest posture and health score | `deviceId`, `updatedSince` |
| `GET /pub/v1/security/devices/:id/scores` | One device's daily score history, newest first | `updatedSince` |
| `GET /pub/v1/security/customers` | The roll-ups of both scores (a key: its own business, one row) | — |
| `GET /pub/v1/security/exceptions` | Finding exceptions, read only | `state` (`active`, `ended`, `all`; default `all`), `controlId`, `deviceId`, `updatedSince` |
| `GET /pub/v1/security/vulnerabilities` | CVEs per CVE: devices exposed and unconfirmed, KEV and EPSS when that feed is on | `kev=only` |
| `GET /pub/v1/security/vulnerabilities/devices` | Each device's exposure | `state`, `deviceId`, `updatedSince` |
| `GET /pub/v1/security/policies` | Security policies (audit mode) with their current settings and assignments | `updatedSince` |
| `GET /pub/v1/security/compliance` | Each device's effective policy and compliance | `deviceId` |

**Scope.** Every route reads through the Center's own scope: the key's business
and the devices in it. A device id from another business is a 404, and nothing
of another business appears in a list. `customerId` is not a parameter.

**Paging.** Every route answers `{ items, nextCursor, limit, asOf }` inside
`data`. Pass `nextCursor` back as `cursor` until it is null. The cursor is
opaque and tied to the route and the filters of the first page: reusing it on
another route, or with other filters, is `400 BAD_CURSOR`, never a page of a
different question. Order is stable (by record id; CVEs by CVE id; score
history by day, newest first). `limit` defaults to 50 and above 200 is 200
(compliance: 25, capped at 50). There are no page numbers.

**Syncing.** `updatedSince` is strict ISO 8601 with a zone (`2026-12-01T00:00:00Z`
or `+02:00`); anything else, including a date alone or a day that does not
exist, is `400 BAD_UPDATED_SINCE`. Keep the first page's `asOf` and use it as
the next sync's `updatedSince`. A finding's `updatedAt` is when Rem0te last
assessed it. **Going stale writes nothing**, so a sync by `updatedSince` does
not see a finding become stale: read `staleAt` and compare it with the clock.

**Unknown, stale and excepted are fields of their own, and never pass:**

- a finding's `status` is as read now: past its freshness limit it is
  `unknown` with `stale: true`, and what the device last said is kept apart in
  `storedStatus`;
- `excepted: true` is a current failure an exception holds on. Its `status`
  stays `fail`, and `status=fail` includes it;
- `passing` is true only for a fresh `pass` that is not excepted;
- a device score is a number only when `state` is `scored`. `no_snapshot`
  (nothing from today or yesterday, UTC) is `stale: true`, and
  `not_enough_evidence` (under 50% coverage) has no number;
- a vulnerable device that is `unknown` (no scan, a stale scan, an agent too
  old) is never `none_reported`, and a stale scan's CVEs are `unconfirmedCves`,
  never exposure;
- compliance is `compliant` only from a current pass.

**Never returned:** a finding's basis or fingerprint, an exception's reason
(only `hasReason`) or fingerprint, a policy revision's reason, and who created,
granted or ended anything.

An unknown parameter is `400 UNKNOWN_PARAMETER`, and a repeated one is a 400.

```bash
# Every failing, current finding of the business, a page at a time.
cursor=''
while :; do
  body=$(curl -s -H "Authorization: Bearer $KEY" \
    "$HOST/api/v1/pub/v1/security/findings?status=fail&limit=200${cursor:+&cursor=$cursor}")
  echo "$body" | jq -r '.data.items[] | [.device.name, .controlId, .severity, .excepted] | @tsv'
  cursor=$(echo "$body" | jq -r '.data.nextCursor // empty')
  [ -z "$cursor" ] && break
done
```

### Security requests: re-check and request a fix

0.149. Two POST routes, the only security routes that are not reads, each with
its own scope. **A PSA asks; Rem0te decides and does.** Neither route creates
an approved action, asks the approval signer or runs anything new on a device.

| Route | Scope | Budget per key | Answer |
|---|---|---|---|
| `POST /pub/v1/security/devices/:id/reassess` | `security:reassess` | 6 a minute | `202` |
| `POST /pub/v1/security/findings/:id/remediation-requests` | `security:remediation:request` | 30 a minute | `201` |
| `GET /pub/v1/security/remediation-requests/:id` (0.153) | `security:remediation:request` | the class's 300 a minute | `200` |

Both scopes are granted only when a key is created (keys are immutable), and
neither implies `security:read`. Both read through the same scope as the read
routes: another business's device or finding is a 404. A computer still in the
unassigned pool is never reached. **An `integration` containment pause** on the
business (or everywhere) refuses both with `403 CONTAINED`, before anything is
written.

**Re-check a device** asks the device to run its read-only security checks now
(Defender, firewall, BitLocker, Secure Boot and TPM, local administrators and
the security settings) instead of at its daily time. They are the same checks
as the daily ones, delivered the same way at the device's next check-in, and the results
update the findings as usual.
The answer says what was queued, what was already waiting, and which checks the
device's agent is too old to run:

```json
{ "success": true, "data": { "deviceId": "…", "queued": ["defender_status", "…"], "alreadyPending": [],
  "notAvailable": [], "deduplicated": false, "expiresAt": "2026-12-09T10:00:00.000Z" } }
```

Asking again while the checks are waiting queues nothing (`deduplicated: true`)
and records nothing. Each ask that queues something is audited
(`SECURITY_REASSESS_REQUESTED`: the device, the key and the checks). Refused:
a device that is not Windows (`409 REASSESS_NOT_SUPPORTED`), one whose agent
never authenticated (`409 AGENT_NOT_BOUND`) and an agent too old for any check
(`409 DIAGNOSTIC_NEEDS_NEWER_AGENT`). A re-check never makes an offline device
answer: the runs expire unanswered.

**Request a fix** records that the PSA wants one failing finding fixed. The body
is optional: `externalRef` (your ticket reference: 1–64 letters, digits and
`. _ : # / -`) and `note` (1–500 characters, no control characters or direction
overrides). Anything else in the body, or a value outside those rules, is a 400:
nothing is trimmed or repaired.

- Only a **current failure** can be asked about: a pass, an unknown or a stale
  finding is `409 FINDING_NOT_FAILING` (re-check it first).
- There is **one open request per device and control**: asking again answers
  the open one with `deduplicated: true`.
- The answer never echoes the note (only `hasNote`), and the audit row
  (`SECURITY_REMEDIATION_REQUESTED`) carries ids and flags, never the note or the
  reference.
- People with *Configure security* see open requests on the device's Security
  tab and may dismiss one (audited, `SECURITY_REMEDIATION_DISMISSED`). The fix
  itself goes through Rem0te's own tools (approved actions, scripts, policies),
  with their approvals. After a dismissal the PSA may ask again.
- A dismissed request is kept 400 days after its dismissal, then deleted by the
  retention sweep (0.152, [data retention](data-retention.md)). An open request
  is never deleted, however old.

```bash
curl -s -X POST -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  -d '{"externalRef":"CW-4711","note":"Customer asked for BitLocker on this laptop"}' \
  "$HOST/api/v1/pub/v1/security/findings/$FINDING/remediation-requests"
```

**What became of a request** (0.153). The key that may ask for a fix reads one
back by its id, inside the same scope (another business's request is a 404):

```bash
curl -s -H "Authorization: Bearer $KEY" "$HOST/api/v1/pub/v1/security/remediation-requests/$REQUEST"
```

```json
{ "success": true, "data": { "id": "…", "findingId": "…", "deviceId": "…", "controlId": "win.defender.realtime",
  "externalRef": "CW-4711", "hasNote": true, "state": "resolved", "requestedAt": "2026-12-09T09:00:00.000Z",
  "closedAt": "2026-12-09T11:02:10.000Z", "resolvedEvidenceAt": "2026-12-09T11:02:09.000Z" } }
```

- `state` is `open`; `dismissed` (a person in Rem0te dismissed it); or
  `resolved`: **Rem0te closed it itself** when the finding next read a fresh
  pass taken after the request was made. `resolvedEvidenceAt` is when that
  passing reading was taken, and `closedAt` is when the request left `open`.
  A failure, an unknown or stale reading, and an excepted failure never
  resolve a request; a dismissed request is never resolved afterwards.
- It never returns the note or who dismissed it, and reading writes nothing
  and is not audited. A resolution is audited
  (`SECURITY_REMEDIATION_RESOLVED`, with no actor: ids and the reading's time).
- When the control fails again, ask again: a new request.
- To be told when a request closes, subscribe a
  [security webhook](security-webhooks.md) to `remediation.closed` (0.156):
  the request id, device, control, state and times, never the note. Or
  poll this route.

**Acting on a request in the console** (0.153). Each open request on the
device's Security tab links to the flows that can fix its control: for a
Windows control, *Run an approved script* (Automation → Scripts), *Schedule a
script for this customer* (a new schedule with the customer chosen) and, for
antivirus signatures, *Install definition updates* (the device's Patches tab);
for any control, *Require it in a security policy*. They are links and nothing
else: each flow asks for every approval, signature and confirmation it always
asks for, and a containment pause holds it as usual. The macOS and Linux
agents only read, so for their controls the card says to fix the setting on the
device or through the tool that manages it.

### Managed enrollment (one-command installers)

- `POST /pub/v1/enrollment/tokens` — scope `enrollment:write`. No step-up: an API key
  can never satisfy one (0.161 refuses every fresh-authentication check for a key
  with `MACHINE_CREDENTIAL_REFUSED`, whatever the policy says), so this route asks
  for none. The scope itself is the gate: only a key with `enrollment:write` may
  mint without a fresh sign-in, *creating* that key asks you to confirm it is you when
  Settings → Confirm it is you says so (on by default on a new installation from 0.322), and every token a
  key mints is audited with `mintedVia: "api-key"` and the key's id. See [sign-in.md](sign-in.md#install-links-and-api-keys).
  **The answer is a working install token** (0.288, §295): anyone holding a key with
  `enrollment:write` can enrol a computer into its customer. Never give such a key to
  ClientSt0r, a PSA or any other integration; none of them needs it and none of their
  setup asks for it. Settings → API keys marks a live `enrollment:write` key in a
  customer mapped to ClientSt0r (ticket-rmm-v1) or connected over Agit8or Connect.
  ```json
  {
    "accessMode":       "ASSIGNED_USERS" | "COMPANY_WIDE",
    "assignedUserIds":  ["usr_..."],
    "platform":         "windows" | "linux" | "macos",
    "expiresInDays":    1,
    "description":      "RMM deployment 2026-08-25",
    "headless":         false,
    "worker":           false
  }
  ```
  `headless` and `worker` (0.300, Linux only) add the Linux installer's
  `--headless` (enrol with no RustDesk) and `--worker` (the signed Linux
  management worker) to both `install.command` and `install.verifiedCommand`.
  From 0.313 `worker` also works with `platform: "macos"` (the macOS
  installer's `--worker`, the signed macOS management worker); `headless`
  stays Linux only. An option the platform's installer does not take is
  refused with `LINUX_ONLY_OPTION` and no token is minted.

  The token is bound to the key's own business — there is no `businessId` to pass
  and no way to mint one for a different business. Every id in `assignedUserIds`
  must be an active member of that same business or the request is rejected.

  The machine that later redeems the token cannot influence which business it
  lands in or who gets access; both are stamped from the token at mint time.
  Returns:
  ```json
  {
    "success": true,
    "data": {
      "id":         "tok_...",
      "token":      "raw-token-shown-once",
      "expiresAt":  "…",
      "install": {
        "platform": "windows",
        "url":      "https://.../api/v1/public/install/win/<token>",
        "command":  "irm https://.../api/v1/public/install/win/<token> | iex",
        "commandVerified": false,
        "verifiedCommand": null
      }
    }
  }
  ```
  Pass the `command` to your RMM script deployer or Intune Win32-app payload.

  **Linux and macOS: the verified command (0.212, §207).** Two fields were
  added to `install`; nothing was removed or renamed, and a client that reads
  only `command` keeps working:

  | Field | Meaning |
  |---|---|
  | `verifiedCommand` | For `linux` and `macos`: the command that downloads the signed bootstrap (`rem0te-install-verified.sh`), refuses it unless its SHA-256 is the one in the command, and runs only an installer the server's signed release names, checked from the pinned root of trust, with the RustDesk version and package digest that release signs (`docs/rustdesk-security.md`). `null` for Windows, and when this server publishes no verified install (no signed release, or one from before 0.204), or the relay host and key are not set |
  | `commandVerified` | `true` when `command` *is* `verifiedCommand` |
  | `command` | Unchanged where the unverified one-liner is offered (`curl … \| sudo bash`, which trusts this portal's address and TLS). With the update trust mode **signed_only** and the verified command available, `command` is the verified command, as the console offers only that one there |
  | `url` | Unchanged: the address of the plain (unverified) script |

  Prefer `verifiedCommand` whenever it is not null. It is a multi-line shell
  command (`\`-continued); run it as one. The two values it pins (the root of
  trust's and the bootstrap's SHA-256) are what `sudo rem0te-signed-status`
  prints on the server: compare them once, since this answer reaches you over
  the same TLS the command guards against. On a Mac, macOS's own openssl
  cannot verify the signatures: from 0.229 the bootstrap uses its own
  verifier under `osascript` (macOS 11 or later), and otherwise needs OpenSSL
  3 (`brew install openssl@3`); with no verifier that passes its known-answer
  checks it stops before installing.

- `GET /pub/v1/enrollment/tokens` — scope `enrollment:write` — list active tokens.

## Curl example

```bash
KEY='rk_...'                                                   # from Admin → API Keys

# Whoami
curl -s -H "Authorization: Bearer $KEY" \
  https://remote.example/api/v1/pub/v1/whoami

# The key's own business
curl -s -H "Authorization: Bearer $KEY" \
  https://remote.example/api/v1/pub/v1/businesses

# Mint a Windows install command for a specific user
curl -sX POST -H "Authorization: Bearer $KEY" -H "content-type: application/json" \
  https://remote.example/api/v1/pub/v1/enrollment/tokens \
  -d '{"assignedUserIds":["usr_..."], "platform":"windows"}'
```

## Response shapes

Every response is wrapped in `{ "success": true, "data": ... }`. **What sits
under `data` is not uniform**, and this trips integrators up:

| Route | `data` is |
| --- | --- |
| `GET /pub/v1/whoami` | *no `data` wrapper* — fields are at the top level |
| `GET /pub/v1/businesses` | an **array** of businesses |
| `GET /pub/v1/users` | an **array** of memberships |
| `GET /pub/v1/enrollment/tokens` | an **array** of tokens |
| `GET /pub/v1/computers` | an **object**: `{ endpoints, total, page, limit, pages }` |

Only `computers` is paginated, and only it nests its array under a key. Treat
`data.endpoints` as the list there and `data` as the list everywhere else.

### whoami

```json
{
  "success": true,
  "kind": "apikey",
  "businessId": "cmtaiwkcv000rza3semyybks5",
  "apiKeyId": "cmtaj6l5g0007rjrpd756sliz",
  "scopes": ["companies:read", "computers:read", "users:read", "enrollment:write"],
  "timestamp": "2026-08-26T20:13:11.632Z"
}
```

Note there is no `data` key here — read `businessId` and `scopes` directly. This
is the cheapest call for verifying a key works and discovering what it may do.

### businesses

```json
{
  "success": true,
  "data": [
    {
      "id": "cmtaiwkcv000rza3semyybks5",
      "name": "Cascade Accounting",
      "code": "CASC",
      "email": "it@casc.example.com",
      "city": "Seattle",
      "state": "WA",
      "country": "US",
      "isActive": true,
      "quickConnectEnabled": true,
      "createdAt": "2026-08-26T20:05:12.079Z",
      "_count": { "endpoints": 3, "sites": 0 }
    }
  ]
}
```

Always exactly one element — the key's own business. Use `_count.endpoints` for
a machine count instead of listing computers just to count them.

### computers

```json
{
  "success": true,
  "data": {
    "endpoints": [
      {
        "id": "cmtaiwkdb0017za3stnccaho1",
        "name": "BACKOFFICE-01",
        "hostname": "BACKOFFICE-01",
        "status": "OFFLINE",
        "platform": "Windows",
        "osVersion": "Microsoft Windows NT 10.0.26100.0",
        "ipAddress": "203.0.113.26",
        "isOnline": false,
        "isManaged": true,
        "lastSeenAt": "2026-08-24T20:05:12.095Z",
        "accessMode": "ASSIGNED_USERS",
        "customerId": "cmtaiwkcv000rza3semyybks5",
        "rustdeskNode": {
          "rustdeskId": "145925926",
          "lastSeenAt": "2026-08-24T20:05:12.095Z",
          "hasPassword": true
        },
        "tags": [],
        "aliases": []
      }
    ],
    "total": 3, "page": 1, "limit": 50, "pages": 1
  }
}
```

Two things worth knowing:

- **The RustDesk ID is nested under `rustdeskNode`**, not on the endpoint. A
  machine that has not completed enrolment has `rustdeskNode: null`.
- **The password is never returned.** `hasPassword` tells you whether one is
  stored; the credential itself is not exposed through this API at all.
- **No credential field is returned (0.233.6).** Until 0.233.6 the list and
  `GET /pub/v1/computers/:id` also carried `trayKeyId` and `trayKeyHash`, the
  lookup id and SHA-256 digest of the standard tray's device key. Neither was
  ever meant for an integration, and neither is returned now, by these routes
  or by the console's own computer answers. An integration that stored them
  should drop them; nothing reads them back.

`status` is the administrative state (`ACTIVE`, `OFFLINE`, `ARCHIVED`,
`PENDING_ENROLLMENT`); `isOnline` is reachability — the agent heartbeat **or** a
live RustDesk registration. They can disagree — an `ACTIVE` machine that stopped
checking in, and that RustDesk cannot reach, is `isOnline: false`. From 0.35
`connectivity` says which kind of online: `online` (the agent checked in within
30 minutes), `agent_silent` (reachable through RustDesk, agent silent — remote
control works, nothing the agent reports is current) or `offline`.

### users

`data` is an array of *memberships*, each wrapping the person under `user`:

```json
{
  "success": true,
  "data": [
    {
      "id": "cmtaiwkcy000uza3saz93v5jm",
      "userId": "cmtaiwkcw000sza3shgvnvoy9",
      "customerId": "cmtaiwkcv000rza3semyybks5",
      "isActive": true,
      "capabilities": [],
      "role": { "name": "Business Owner" },
      "user": {
        "id": "cmtaiwkcw000sza3shgvnvoy9",
        "email": "owner@casc.example.com",
        "firstName": "Dana",
        "lastName": "Cascade",
        "jobTitle": "IT Manager",
        "status": "ACTIVE"
      }
    }
  ]
}
```

An empty `capabilities` array means the role defaults apply, not that the person
has none.

## Errors

Errors share one envelope:

```json
{
  "success": false,
  "statusCode": 401,
  "code": "UNAUTHORIZED",
  "message": "Missing required scopes: companies:write",
  "path": "/api/v1/pub/v1/companies",
  "timestamp": "2026-08-26T20:13:11.836Z"
}
```

| Situation | Status | `message` |
| --- | --- | --- |
| No or malformed `Authorization` header | 401 | `Missing or malformed API key` |
| Revoked, expired or unknown key; or its creator no longer an active owner of its business, its business inactive or archived, or its platform container disabled (each read on every request, 0.325.2) | 401 | `API key invalid, revoked, or expired` |
| Key lacks the route's scope | **401** | `Missing required scopes: <list>` |
| Action needs Platform Admin, an owner, a fresh sign-in, a step-up or an approval | 403 | `MACHINE_CREDENTIAL_REFUSED` (0.161) |
| Route declares no scope (never expected; the API refuses to start with one) | 403 | `ROUTE_NOT_DECLARED` |
| An API key sent to a console (session-only) route | 401 | `API_KEY_NOT_ACCEPTED` |
| `page`, `limit` or `status` malformed (not a whole number, below 1, repeated, or not a known status; 0.325.3) | 400 | `BAD_QUERY`, the message naming the parameter |
| Id belongs to another business | 404 | `Not found` |
| Over 20 a second or 300 a minute on a route, per key | 429 | rate limit; `Retry-After-burst` / `Retry-After-main` |

**A missing scope returns 401, not 403.** Branch on `message`, or check
`whoami` first — retrying a 401 as if the key were invalid will not help.

## Worked example: sync computers into an RMM

Verified against a live instance; only ids and hostnames are anonymised.

```bash
KEY='rk_...'
HOST='https://remote.example'

# 1. Confirm the key works and see what it may do.
curl -s -H "Authorization: Bearer $KEY" "$HOST/api/v1/pub/v1/whoami"

# 2. Page through the computers by id (0.285): stable while heartbeats
#    arrive. Keep the first page's asOf for the next sweep's updated_since.
cursor=''
while :; do
  body=$(curl -s -H "Authorization: Bearer $KEY" \
    "$HOST/api/v1/pub/v1/computers?cursor=$cursor&limit=200")
  echo "$body" | jq -r '.data.endpoints[]
    | [.name, .rustdeskNode.rustdeskId // "not-enrolled", .isOnline, .lastSeenAt]
    | @tsv'
  cursor=$(echo "$body" | jq -r '.data.nextCursor // empty')
  [ -z "$cursor" ] && break
done

# 3. Mint a Windows install command for a new machine.
curl -sX POST -H "Authorization: Bearer $KEY" -H 'content-type: application/json' \
  "$HOST/api/v1/pub/v1/enrollment/tokens" \
  -d '{"platform":"windows","accessMode":"COMPANY_WIDE","expiresInDays":1,
       "description":"RMM rollout"}' \
  | jq -r '.data.install.command'
```

Step 3 prints a one-liner to hand to your deployment tool. The token is
single-use and carries the business and access rules with it, so the machine
running it cannot choose which business it joins.

Polling guidance: `lastSeenAt` only moves every 3 minutes (the agent heartbeat),
so polling faster than that gains nothing and will hit the key's 300-a-minute
limit on any fleet of size.

## Security notes

- Every request is confined to the key's business by the same
  `AccessControlService` scope rule that governs interactive sessions — there is
  no separate code path for API keys.
- Enrollment tokens are single-use and expire in 24h by default. The endpoint
  that redeems the token **cannot** influence which company / user gets access
  — those are stamped on the token at mint time.
- Bearer tokens must be transmitted over HTTPS. Keys are hashed at rest
  (SHA-256); the raw value is only returned to the caller at creation.
- Rate limits are per key (see [Rate limits](#rate-limits)); the counter holds
  the key's record id, never the key.
- All key issuance and revocation is audited (`API_KEY_CREATED`, `API_KEY_REVOKED`).
- From 0.161 a key is a machine principal: no role, never MFA-verified, never
  fresh, never an owner or a Platform Admin. Every audit row written during a
  key's request names the key and its business (`principal`) and keeps the
  person who created it apart (`apiKeyCreatedById`); `actorId` is empty.

## Compatibility and migration for existing keys

0.161 changes **who a key is**, not the key. Nothing needs re-issuing.

**Unchanged:** the keys themselves, their hashes, scopes, business, expiry and
revocation; every route and path (the `companies` aliases too); the creator
must still be an active owner of the key's business, or the key stops working;
per-key rate limits; minting enrollment tokens with `enrollment:write`; the
security read and request routes.

**Changed:**

| Before 0.161 | From 0.161 |
| --- | --- |
| The key acted as its creator, a Business Owner, with `mfaVerified: true` | The key acts as itself (`kind: "apikey"` in `whoami`): no role, not MFA-verified |
| An owner's capabilities, whatever the scopes | Only what its scopes give: `users:read` → `users:view`, `computers:read` → `computers:view`, `enrollment:write` → `computers:add`, the `security:*` scopes → `security:view`. So `GET /businesses/:id` lists the business's computers only for a key with `computers:read` |
| `POST /users/invite` returned the membership and the invite token, and allowed any capability | Business Users with the defaults or fewer, by email only, no token in the answer; needs outbound email on; an existing account is 409 `ACCOUNT_EXISTS`; 10 a minute |
| Audit rows named the creator as `actorId` | `actorId` empty; `metadata.principal` names the key and business, `metadata.apiKeyCreatedById` the creator. Rows written before 0.161 are sealed and unchanged |
| `POST /businesses` was 403 with a generic message | 403 `MACHINE_CREDENTIAL_REFUSED` |
| A key sent to a console route was a generic 401 | 401 `API_KEY_NOT_ACCEPTED` |
| A route without `@RequireScopes` admitted any valid key | Refused (403 `ROUTE_NOT_DECLARED`); the API checks every route at start |

**What to do:** an integration that invites people must expect the invitation
in the person's mailbox, not in the answer, and must turn outbound email on
first. One that read computers through `GET /businesses/:id` needs
`computers:read` (create a new key with it; keys cannot be edited). One that
filtered the audit log by the creator's id for key activity should read
`metadata.principal.apiKeyId` instead.

## Regression test

`apps/api/scripts/e2e-public-api.mjs` walks the full API-key flow (mint → whoami
→ list → create → mint enrollment → scope-enforcement → revoke → verify
revocation blocks). Run with `DATABASE_URL=... node apps/api/scripts/e2e-public-api.mjs`.

`apps/api/scripts/e2e-public-api-limits.mjs` (0.121, its own API on port 4151)
proves the per-key limits — two keys from one address are independent, one key
from two addresses shares a budget, unknown and revoked keys count by address —
and calls every read operation in the OpenAPI document against the running API.
`apps/api/scripts/unit-public-api-limits.mjs` runs the throttler with no
database. Both run in CI.

`apps/api/scripts/e2e-apikey-identity.mjs` (0.161, its own API on port 4631)
proves the machine principal: missing scopes, another business on every route
family, expired, revoked and suspended-creator keys, every privileged and
session-only route refusing a key, the invite returning no token and creating
no owner, and the audit attribution. `apps/api/scripts/unit-apikey-identity.mjs`
(in CI) proves the route inventory catches an undeclared route in a fixture.

`apps/api/scripts/e2e-security-public-api.mjs` (0.130, port 4231) proves the
security routes: a key without `security:read` is refused on all ten, another
business's device is a 404, paging reaches every record exactly once,
`updatedSince` selects what changed, stale and unknown never read as pass, no
response carries a fingerprint, basis or reason, and the routes are throttled
per key. `apps/api/scripts/unit-security-public-api.mjs` tests the cursor and
the strict parsing with no database. The first runs in `scripts/run-e2e.sh`,
the second in CI.

`apps/api/scripts/e2e-security-requests.mjs` (0.149, port 4411) proves the two
request routes: each needs its own scope, another business and the pool are
404s, the `integration` pause refuses both, a re-check queues the six security
checks once and is audited first, its own budget refuses the seventh in a
minute, a fix request is one open record with the note never echoed, and only
*Configure security* lists or dismisses one. `unit-security-requests.mjs` runs
the order, the audit and the one writer with no database; it runs in CI.
