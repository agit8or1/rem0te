# Architecture

What runs, where state lives, and which component decides what.

---

## Shape

Rem0te is a **sidecar around upstream RustDesk**. It does not fork RustDesk, does
not carry session traffic, and does not proxy the remote desktop protocol. It
owns identity, authorisation, credentials and audit; RustDesk owns the pixels.

```
        Browser                          Technician's RustDesk
           |                                      |
      443  |  (Caddy)                             |  21116/21117
           v                                      v
   +----------------+                    +--------------------+
   |  Next.js web   |                    |  hbbs  (21116)     |
   |    :3000       |                    |  rendezvous        |
   +----------------+                    |  hbbr  (21117)     |
           |                             |  relay             |
      /api/v1                            +--------------------+
           v                                      ^
   +----------------+                             |
   |  NestJS API    |                             |  21116/21117
   |    :3001       |                             |
   +----------------+                    +--------------------+
      |                                  |  Endpoint RustDesk |
      v                                  +--------------------+
  Postgres                                       |
                                            ~3 min HTTP
                                            heartbeat
                                                 |
                                                 v
                                         (back to the API)
```

The two vertical paths never meet. The API never talks to hbbs during a
connection, and hbbs never asks the API whether a connection is allowed —
authorisation happens *before*, when the API decides whether to hand out the
device's credential.

---

## Processes

| Unit | What | Port |
|---|---|---|
| `reboot-remote-api` | NestJS API, global prefix `/api/v1` | 3001 |
| `reboot-remote-web` | Next.js 16 (App Router), standalone build. Its one authentication gate is `apps/web/proxy.ts` (Next 16's `proxy` file convention; `middleware.ts` before 0.177) | 3000 |
| `rustdesk-hbbs` | RustDesk rendezvous | 21115, 21116 tcp+udp, 21118 |
| `rustdesk-hbbr` | RustDesk relay | 21117, 21119 |
| `caddy` | TLS termination and reverse proxy | 80, 443 |
| `postgresql` | Everything Rem0te knows | local |
| `redis` | Not used, and not installed from 0.190. Sign-in is signed (HS256) token cookies checked against Postgres, and rate limits are counted in the API's memory (the throttler's default storage); 0.177 removed the unused `ioredis` dependency and 0.190 the server itself (`ops.unused-redis-server`). A host installed before 0.190 still has `redis-server`, which nothing connects to: see "Upgrading to 0.190" in `docs/setup.md` | — |
| `reboot-remote-integration-worker` | Optional (0.22). ClientSt0r ticket-analysis worker; no HTTP listener | — |

No Docker. Deployment is systemd units and a build on disk.

### The integration worker is deliberately small

`dist/integration/worker.main.js` loads Prisma, RBAC and audit and nothing else —
no sessions, launcher, enrollment, device-command or admin modules — so a job
built from an untrusted ticket has no code path to any of them. Its only outbound
HTTP goes to the two URLs in the root-owned peers file, with redirects refused.
`scripts/check-security-invariants.mjs` (section 10) holds both properties. See
[integration-clientst0r.md](integration-clientst0r.md).

### The portal mirrors updates; it does not sign them (0.24)

Agent code reaches Windows devices through a TUF repository signed with `rem0te-release`
(`tools/windows-installer`). The signing happens offline on a release machine, or, from 0.37, on the portal host under
a separate `rem0te-release` user the API can't read (`deploy/release/`,
[update-signing.md](update-signing.md#the-easy-way-single-host-037)). Either way the API only serves the copy under
`UPDATE_REPO_DIR`:
- the metadata and targets come from `update-trust/update-trust.service.ts`;
- the parameters route, `/public/install/windows-params.json`, carries data only.

`rem0te-agent.exe` verifies everything against a root compiled into it and runs only signed targets. The legacy
`windows.ps1` route, which every pre-0.24 heartbeat pipes into a SYSTEM PowerShell, is contained by the platform's
update-trust mode. Section 12 of `scripts/check-security-invariants.mjs` holds the static properties:
- no signing code or key in the mirror;
- realpath containment;
- a no-store timestamp;
- no `iex` or download in the signed installer;
- the heartbeat gate.

See [update-signing.md](update-signing.md).

### hbbs and hbbr are locked to the server key

Both run with `-k _`, which reads `/var/lib/rustdesk-server/id_ed25519.pub` and
rejects any client presenting a different key. Without it, any client that
reached the host could register a peer and the relay would carry traffic for any
pair that found port 21117.

This is applied as **systemd drop-ins**, not edits to the unit files, because
the `rustdesk-server` package owns those units and an in-place edit is silently
reverted on package upgrade — reopening registration with no warning.

---

## Data model

```
Tenant  ─┬─ Customer (a BUSINESS — the security boundary)
         │     ├── Membership ── User
         │     ├── Site
         │     └── Endpoint ── RustdeskNode
         └── TenantSettings / TenantBranding / TenantPolicy
```

- **`Customer` is the customer**, and the security boundary. Every
  customer-scoped query goes through `AccessControlService`.
- **`Tenant`** is an internal platform container, not a boundary.
- **`Endpoint`** is a managed device; **`RustdeskNode`** holds its RustDesk
  identity — the peer ID, reported version, and the AES-256-GCM encrypted
  permanent password.
- **`EndpointInventory`** is what that device reports about itself — one row,
  rewritten in place, a snapshot rather than a history. **`EndpointCommand`** is
  the queue that asks it: the console stages a row, the device's next
  heartbeat carries it out. There is no push channel and no command type that
  runs arbitrary code. See [inventory.md](inventory.md).
- **`ChatConversation` / `ChatMessage`** (0.34) are chats with the person at a
  device. They are the one exception to "the next heartbeat": while a chat is
  open, the signed agent long-polls `/enrollment/chat/poll` with the device
  secret, and the API holds each poll up to 25 s in memory. The poll carries
  chat text and receipts only, never commands. See [chat.md](chat.md).
- **The tray** (0.36) is the person's side of chat, support requests and
  self-help on Windows. The signed agent's SYSTEM tray host speaks for it with
  the device secret on `/tray/*`. The standard agent's tray speaks for itself
  with a tray key that opens only `/tray/*`. The chat window is the API's
  `/assist` page, which Caddy sends straight to the API as `/api/v1/assist/*`
  (0.190; before, the web app's rewrite, which cut a body over 10 MB), with a
  one-time code and a cookie on `/assist`. `AssistCode`, `AssistSession`,
  `SupportRequestAttachment` and `TraySelfHelpRun` hold its state. See
  [tray.md](tray.md).

Full model in [access-control.md](access-control.md).

---

## Identity and credentials

- JWT in an `access_token` cookie, and accepted as `Authorization: Bearer`.
- Payload: `{ sub, email, tenantId, businessId, roleType, capabilities,
  isPlatformAdmin, mfaVerified, partial? }`.
- **Role, customer and capabilities are re-read from the database on every
  request.** The token is never trusted for authorisation — only for identity.
- TOTP secrets: AES-256-GCM, stored as `iv:authTag:ciphertext` hex.
- Keys (0.186): the session JWT, the step-up proof and the launcher token are
  each signed with their own key, HMAC-SHA256(secret, purpose label), derived
  in `common/purpose-keys.ts`. The API refuses to start with a missing, short
  (`LAUNCHER_TOKEN_SECRET` under 32 characters), repetitive or reused secret
  (`config/secret-rules.ts`).
- Launcher tokens: signed with a **separate** `LAUNCHER_TOKEN_SECRET`, 120s TTL,
  single-use, and carried in a URL *fragment* so they never reach a server log
  or a proxy access log.
- Audit log is append-only, and a failure to write it never breaks the request
  path.
- **Step-up** (v0.20): a 10-minute HMAC token in an httpOnly `step_up` cookie,
  bound to the user and to the session's `iat`, minted after a password, TOTP or
  passkey check. From 0.186 it is also bound to the session's random `sid`, and
  it is refused after sign-out, a password change or a suspension, for an API
  key and for an integration peer. Which functions need it is a per-function policy (0.49:
  `security-controls/confirm-catalog.ts`, `ConfirmPolicy` rows, Settings → Confirm
  it is you); an unknown key or an unread policy asks.
- **SSO** (v0.20): OIDC authorization code + PKCE via `openid-client`;
  `OidcLoginState` rows (single-use, 10 minutes) bound to the browser by a
  `sso_state` cookie; identities in `ExternalIdentity`, keyed by
  `(issuer, subject)` and never by email. Client secrets AES-256-GCM.
- **Passkeys** (v0.20): `@simplewebauthn/server`; credentials are
  `UserMfaMethod` rows of type `WEBAUTHN`; challenges in `WebAuthnChallenge`,
  single-use, 5 minutes; user verification required.
- **Technician scope** (v0.20): `TechnicianAssignment` rows (per user or
  group, per customer, capabilities, optional devices, window and schedule)
  resolved on every request by `ActorResolverService`, which also honours the
  `rem0te_business` cookie / `X-Rem0te-Business` header only for a customer
  the person can reach right now.
- **Presets and the launch policy** (v0.23): `TechnicianPreset` rows give a
  preset-backed assignment its capabilities live; capability and device
  scope are evaluated per grant (`technicianGrantAllows`).
  `AccessPolicyService.evaluateLaunch` runs inside
  `EndpointsService.authorizeConnect`, so connect, `connect.cmd`, grant
  redemption and the launcher (issue and redemption) share one decision; the
  launch mode is stored on `ConnectionGrant` / `LauncherToken` and re-checked
  at redemption. `AbuseGuardService.admit` counts privileged work in
  `PrivilegedActivity` under a per-identity `pg_advisory_xact_lock`, writing an
  `IdentityPause` on a trip. Trust-widening changes are `TrustChangeRequest`
  rows applied only by a second person. Queued `EndpointCommand`s are
  re-authorized at heartbeat dispatch. See
  [technician-access.md](technician-access.md).

- **Device identity** (0.256, §258): a computer's device secret
  (`RustdeskNode.agentSecretHash`) is bound to one name, its RustDesk ID or,
  for a Linux computer enrolled headless, a **management ID** (`rm-` and 32
  hex, made by its installer). `rustdeskId` is nullable and `managementId` a
  unique column of its own; a CHECK holds that every node has one. Every
  device route takes exactly one name (`common/management-id.ts`). The
  RustDesk ID is a remote-access attribute, never a management prerequisite.

### How plans reach a Linux computer (0.256, §258)

The Windows agent is handed its envelopes on its heartbeat. A Linux computer
has two separate processes, and they share nothing but the device secret
file:

- the **read-only sh agent** (`rem0te-agent.timer`, every 3 minutes) keeps
  the one heartbeat and the inventory. It is never on the signed channel, so
  `ActionsService.forHeartbeat` hands it no envelope, and it reads none (§24).
- the **Linux management worker** (`rem0te-linux-worker.service`, opt-in,
  signed Go from `tools/windows-installer/cmd/rem0te-linux-worker`) polls its
  own route, `POST /enrollment/worker/poll`, about once a minute, with the
  same device secret and name. The portal hands it the Linux actions due for
  this computer through the same delivery code (`forHeartbeat` with the
  `linux_worker` channel; no heartbeat is ever handed a Linux plan), and
  takes its results on the next poll. The poll records what the worker says
  about itself (version, digest, architecture, actions) and nothing else: it
  is not a second heartbeat, and moves no liveness.

Polling was chosen over a spool the sh agent would write for the worker to
read: a spool would make the read-only agent the courier of plans (writing
what the server sent, so no longer read-only in the §24 sense), would add a
directory both must trust, and would tie the worker's latency to the agent's
3-minute timer. Polling adds one small authenticated request a minute and no
second heartbeat or inventory path. The worker runs every envelope through
`internal/action` (the Windows agent's verifier) with `Options.Worker`, which
binds the plan to this computer's endpoint id, enrolment identity and
management ID or RustDesk ID, and requires its own TUF target
(`linux/<arch>/rem0te-linux-worker`) as the artifact.

---

## The RustDesk configuration chain

One value, delivered five ways. Getting this wrong is the most common cause of
"cannot connect", so it is worth seeing whole.

```
  /var/lib/rustdesk-server/id_ed25519.pub   ← the source of truth
        |
        ├─→ hbbs / hbbr  -k _               (rejects any other key)
        |
        └─→ TenantSettings.rustdeskPublicKey (Rem0te's copy — must match)
                 |
                 ├─→ Managed installer          → rustdesk --config
                 ├─→ Technician setup .cmd      → rustdesk --config
                 ├─→ Preconfigured download     → config in the filename
                 ├─→ Quick Connect download     → config in the filename
                 └─→ Desktop launcher           → rustdesk --config, then --connect
```

Everything derives from one file. Regenerating the keypair invalidates every
client configured before that moment.

Note what is **not** on that list: the `rustdesk://` link behind the Connect
button. That URI scheme has no field for a server address, so it cannot carry
configuration — it relies entirely on the local client already being correct.
See [connecting.md](connecting.md).

---

## Host metrics and what "in use" can mean

System status's host health — CPU, memory, disk, bandwidth (on the dashboard until 0.31) — is `HostMetricsService`
reading `/proc/stat`, `/proc/net/dev` and `/proc/net/tcp` on a two-second timer.
No subprocess and no privilege: the API runs no privileged command itself (the
host helper replaced its fixed-command sudo grants in 0.185), and this needed none.

Both throughput and CPU utilisation are **rates**, and those files hold
monotonic counters — a single read says nothing about the current rate, which is
why a timer samples and each request reads the last computed value. CPU
utilisation is reported alongside `loadavg` rather than instead of it: load
average counts uninterruptible-sleep tasks, so a host blocked on disk shows a
load of 8 at 2% CPU.

**"Sessions in use" is relay-only, and that is a hard limit, not an omission.**
It counts paired established connections on the relay port, because a relayed
session holds one from each side. RustDesk prefers a direct peer-to-peer
connection and only falls back to the relay when hole-punching fails, so a
direct session never passes through this host and cannot be observed from it —
the API hands out a credential and never touches the session again. Any number
presented as "sessions in progress" would read low; the tile says *relayed*.

---

## Two meanings of "online"

| Signal | Owner | Lifetime |
|---|---|---|
| Agent heartbeat (`Endpoint.lastSeenAt`) | Rem0te — HTTP heartbeat every ~3 min | Stale after 30 min |
| RustDesk peer registration | hbbs — **in memory only** | 30 s; empty after any hbbs restart |

Since 0.19.3 `Endpoint.isOnline` is true when **either** holds. Every minute the
API sends hbbs the same `OnlineRequest` the RustDesk client uses for its
address-book dots (TCP 21115, from a non-loopback address — hbbs treats
loopback on that port as its text console; override with `HBBS_PRESENCE_HOST`
/ `HBBS_PRESENCE_PORT`). A machine whose agent is broken but whose RustDesk is
connected therefore shows online, which is what Connect actually needs; the
device page's "last seen" stays the agent's own check-in so a dead agent is
still visible. If hbbs cannot be asked, liveness falls back to heartbeat only.

**The console shows three states, not two (0.35).** `isOnline` alone means
*reachable*, so it no longer draws as "Online". `connectivity`
(`apps/api/src/common/connectivity.ts`) is derived from `isOnline` and
`lastSeenAt` against `HEARTBEAT_STALE_MS` (30 minutes), the same window the
stale sweep uses: **online** (green) when the agent heartbeat is inside it;
**agent_silent** (amber, "Reachable (RustDesk) · agent silent 12 d") when
`isOnline` holds with no heartbeat inside it, never reported included; and
**offline** (grey). The device list, device page, `GET /endpoints`, My
devices, search, the dashboard and its map, and the RustDesk client-update
list send it. The list's `online` filter takes `online`, `silent` or
`offline` server-side, and an "online" rule group means the first. The sweep
is unchanged — `isOnline` stays true for a silent agent, because Connect still
works. The web copy of the window (`apps/web/lib/connectivity.ts`) must equal
the API's; §49 of the security invariants checks it.
An **agent-silent monitor** (0.36, `AGENT_SILENT`; off unless someone adds
it, and one of *Add recommended*'s starters from 0.36.1,
[monitoring.md](monitoring.md#agent-silent-036)) alerts on the same state, from a
threshold no shorter than this window; the Offline monitor still keys on
`isOnline` alone.
`STALE_SWEEP=off` stops the sweep in that process — for a test stack whose
fixtures must keep `isOnline` with no hbbs to keep them reachable; never in
production, where machines would then never go offline.
`deploy/scripts/hbbs-probe.py` still exists to test the full punch-hole path.

A second, different question — *has hbbs ever accepted a registration from
this ID?* — is answered from hbbs's peer table (`db_v2.sqlite3`, read-only;
`RUSTDESK_DB_PATH` overrides the path). It is the `rustdeskRegistered` field of
an authenticated heartbeat response, which the Windows installer polls before
it will report success, and the "has registered before" line in a device's
diagnostics. Until 0.34 every heartbeat started a `sqlite3` process for it.
Since 0.34 one `sqlite3` reads every digits-only peer ID at most once per
`HBBS_PEER_CACHE_SECONDS` (default 10, clamped to 1–30) and heartbeats in that
window answer from memory. The window is the only staleness: a newly
registered or deleted peer is reflected within it, a snapshot is never used
after it, and a failed read answers *unknown* (`null`) for everyone rather than
falling back to an older snapshot — so an unreadable or missing database
behaves as before, and is not re-read on every heartbeat to learn the same
thing.

---

## Paths

```
/opt/reboot-remote/
  api/dist/                       API build
  web/standalone/                 Next.js standalone build
  cache/rustdesk-clients/         Cached RustDesk client binaries
  version.json                    Drives the version banner and update check

/etc/reboot-remote/
  api.env                         API secrets (mode 600)
  web.env

/var/lib/rustdesk-server/
  id_ed25519, id_ed25519.pub      Server keypair
  db_v2.sqlite3                   hbbs peer database

/var/lib/reboot-remote/
  rustdesk-server/                .deb staging for in-app server upgrades

/var/log/rustdesk-server/
  hbbs.log, hbbr.log              Note: nothing is logged for a failed connect

/usr/local/sbin/rem0te-hostd      Root host helper (0.185): the only way the API reaches root
/run/rem0te-hostd.sock            Its socket, root:reboot 0660 (rem0te-hostd.socket)
```

---

## Deliberate constraints

- **No sudo, and a sandboxed API (0.185).** The API runs under its systemd
  sandbox (`NoNewPrivileges`, `ProtectSystem=strict`, `PrivateTmp`, no
  capabilities) and has no sudo grant. The few things it may ask root to do
  are eight closed operations of the root-owned host helper
  (`deploy/sbin/rem0te-hostd`), each the exact command line the old sudoers
  rules granted, with every argument checked whole. A compromise of the Node
  process must not become arbitrary package installation or arbitrary systemd
  control. Before 0.185 these were sudoers rules, and sudo cannot gain root
  under `NoNewPrivileges`, so a working install ran with the sandbox off.
- **The deploy target is not a git checkout.** Builds happen in `SOURCE_DIR`
  and are rsynced across.
- **Client chunks are added, never deleted, on deploy.** Deleting them breaks
  every browser that already had the app open.
- **No signing key on the portal host.** The update repository is signed offline. A key here would mean a
  compromised portal could ship code, which is exactly what the signed chain exists to prevent.
- **Failures in telemetry never block the user.** Audit writes and session
  events are best-effort by design.

---

## See also

- [access-control.md](access-control.md) — the permission model in full
- [connecting.md](connecting.md) — the connect paths
- [setup.md](setup.md) — installation and operations
- [PUBLIC-API.md](PUBLIC-API.md) — the API surface
