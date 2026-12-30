# RustDesk security: what Rem0te decides and what RustDesk carries

Rem0te uses RustDesk for the screen. This page sets out what Rem0te
authorizes, what RustDesk only transports, the limits of RustDesk that Rem0te
cannot work around, the threat model, and what an operator has to configure.
It was written for 0.189 (R06 of the 2026-12-10 security review). The audit
record behind it is in `docs/SECURITY-AUDIT.md`, section "2026-12-10 — 0.189".

**None of the 0.189 changes below has run on real Windows, a real Mac, a
real Linux host or a real RustDesk session.** They are proven by unit and
end-to-end tests on this host. The roadmap item `sec.rustdesk-real-proof`
tracks the real runs. Reviewed again on 2026-12-29 (0.318): the encryption
statements below are RustDesk's design as RustDesk documents it, not a result
this project measured; what each relay observes, traced per path, is in
[remote access trust](https://github.com/agit8or1/rem0te/blob/main/docs/remote-access-trust.md).

## Who decides what

| Step | Who decides | Where |
|---|---|---|
| Whether this person may connect to this computer now | Rem0te | `authorizeConnect`: scope, capability, the pool, the customer's state, containment (`remote` pause), the access policy (hours, attended consent, view-only, credential mode) |
| Which connect path is used (launcher, Connect script, browser handoff, MSA grant) | Rem0te | the access policy's controls (`AccessPolicy.controls`, `RemoteAccessPolicy`) and whether the computer is Managed |
| The permanent RustDesk password (Legacy) | Rem0te keeps it, encrypted; RustDesk checks it | `RustdeskNode.permanentPassword` (AES-256-GCM), revealed only through `assertPasswordAccess`, every reveal audited and recorded as a disclosure |
| A one-time session password (Managed, `MSA_GRANTS=on` only) | Rem0te issues a signed grant; the signed agent sets it in RustDesk | §81–§83 |
| Finding the computer, NAT traversal, carrying the session | RustDesk (hbbs, hbbr, the client) | the RustDesk server on this host |
| What the remote user is shown and asked | RustDesk's own accept window | — |
| Ending a session | RustDesk; Rem0te can end one only on a Managed computer (a signed revocation) | §83 |

Rem0te decides **whether** a connection is started. Once RustDesk holds a
working password, RustDesk alone decides whether a connection is accepted.

## RustDesk's limits that Rem0te cannot remove

- **The legacy password is permanent.** On a Legacy computer the RustDesk
  permanent password is the credential. Anyone who has once seen it (a
  revealed password, an old Connect script on a disk) can connect without
  Rem0te until it is rotated, whatever Rem0te's policy says, as long as they
  can reach the relay. Rem0te records every disclosure
  (`passwordDisclosedAt`), and from 0.207 (§201) any loss of access —
  offboarding, suspension, removal, a technician assignment or per-device
  grant revoked or expired, leaving a technician group — stages a rotation on
  every computer whose password that person was shown and that has not been
  rotated since (see *When someone loses access* below). From 0.194 the remote access policy's **rotate after
  use** stages a rotation automatically some hours after each release (24
  hours with no policy; existing policies were set to off at the upgrade, so
  turn it on), and the old password stops working once the device
  acknowledges the new one. Managed Secure Access replaces the permanent
  password with a one-time one per session.
- **No per-session end on Legacy.** Rem0te cannot end one Legacy session.
  Revoking a person or a grant, or rotating, stops new connections only.
  *Unlock remote desktop* (0.192, an approved action) restarts RustDesk and
  ends every session on the device at once, once the agent runs it, and does
  nothing while the device is offline. `maxSessionMinutes` is advisory on
  Legacy and enforced only under MSA. Marking a session finished in Rem0te
  is a record, and the console says it ends nothing on the device.
- **The accept window can widen permissions.** The person at the computer
  can tick keyboard, clipboard, file transfer and so on in RustDesk's accept
  window, past what Rem0te asked for. No `--option` sets that window (§82).
- **The remote user sees nothing of Rem0te's policy.** RustDesk shows who is
  connecting by RustDesk ID and name only: not the Rem0te user, the reason
  or the session's limits.
- **Privacy mode needs RustDesk 1.4.7.** `enable-privacy-mode` is ignored by
  older clients.
- **`access-mode=full` turns every permission on.** Rem0te never sets it
  (§82, F1).
- **hbbs has no per-peer authentication.** The open-source rendezvous server
  accepts any client that knows its public key. It cannot tell a Rem0te
  technician from anyone else with RustDesk and the key.

## Threat model

| Attacker | What they get | What stops more |
|---|---|---|
| A network attacker between a technician and the relay | Addresses, timing and volume. RustDesk's design encrypts session content between the peers and pins the server key; this project has not verified that independently | The client must hold this server's key (below). A client with no key accepts any server: that is the configuration to avoid |
| A network attacker with the portal's TLS broken | Install scripts, Connect scripts and legacy agent scripts it serves | TLS; signed agents verify signed updates and signed plans (TUF, §56) and are not exposed to this |
| Someone who stole the hbbs private key (`id_ed25519`) | They can impersonate the rendezvous server to clients that pin that key: misdirect or relay connections | Keep the key `0600`, owned by the RustDesk service user; rotating it means re-keying every client |
| Someone who controls hbbs or hbbr | Who connects to whom, from where, when and how much; they can drop or misroute connections. By RustDesk's design not the content of a session (not independently verified here) | Patch RustDesk server; the host's own hardening |
| A technician who was offboarded, or whose access was revoked or expired | Every legacy password they were shown, until the device confirms a rotation; any Legacy session they already have open, until it ends | New connections are refused at once (every grant, launcher token and MSA release re-authorizes); a rotation is staged automatically on each device they were shown (0.207, §201); a managed session is revoked by signed revocation. A Legacy session already open is not ended |
| A local user on a technician's computer | Before 0.189: the clipboard copy of the password; a RustDesk executable in a folder they could write, which the elevated repair ran as administrator | 0.189: no clipboard copy; every downloaded client is checked against GitHub's SHA-256 (or a valid Authenticode signature) before it is run, and the elevated step runs a checked copy in `%SystemRoot%\Temp` |
| A local user on a Linux or macOS computer being enrolled | Before 0.189: the fixed `/tmp` download name, which root then installed | 0.189: a private `mktemp -d` folder and GitHub's SHA-256, checked before install |
| Someone who serves the portal's address to a Linux or macOS computer installed with the verified command | Before 0.212: the RustDesk version installed, any genuine older release (a downgrade) | 0.212 (§207): the version and package digests are signed into the release and read from there; an older file or older metadata is refused |
| A hostile enrolled computer | It reports its own RustDesk ID and name | Both are reduced to an inert charset before they reach a script (0.18.22); from 0.189 an ID must start with a letter or digit, so it can never be read as a rustdesk.exe option |
| A compromised portal | On computers running the **standard** (legacy) agent: anything as SYSTEM, because the standard agent trusts what the portal answers on TLS alone. From 0.202 (§194) an honest portal hands a standard agent nothing that runs code or changes the computer (it is read-only until migrated, and *Legacy allowed* is retired), but a compromised one could still answer its heartbeat with a reinstall flag and serve its own script: the standard agent cannot tell. On **signed** agents: the signed catalog, the approval signer and TUF bound what runs as a plan or an update, but the remote terminal and file transfer are driven through the portal and are not bound by them ([remote access trust](https://github.com/agit8or1/rem0te/blob/main/docs/remote-access-trust.md)) | Move computers to the signed agent (§57); the console counts the standard agents left |

## When someone loses access (0.207, §201)

**Managed Secure Access and Legacy access are different, and the console
says which it is talking about.**

- **New connections are refused at once**, on both. Every launcher grant,
  launcher token and managed password release is re-authorized at the moment
  it is redeemed, so a grant or token minted before the revocation — or
  stolen — is refused afterwards.
- **Legacy (permanent password).** Every computer whose password was shown to
  the person (a reveal, a Connect script, a launcher grant that carried it)
  and that has not been rotated since gets a rotation staged automatically:
  offboarding, suspending or removing the person, moving them to another
  customer, revoking or the expiry of a technician assignment or a per-device
  grant, or removing them from a technician group. Not on a computer they
  still reach another way, and never on a Managed, Linux, macOS, read-only
  standard-agent, secretless, unassigned or archived computer: those are
  listed as *not staged*, with the reason, because the password they saw
  still works there. A `remote` containment pause holds it. Each rotation's
  state comes from the device: *staged*, *handed to the device*, *confirmed by
  the agent at* a time, *failed* (the device sent back a password that did
  not match, or the staging was refused), and *overdue* after 24 hours. **Until
  the agent confirms, the old password still works**, and an offline device
  keeps it until it comes back.
- **A Legacy connection already established with a permanent password
  continues until it ends.** Rem0te cannot end one Legacy session, and
  neither revoking access nor rotating ends it. *Unlock remote desktop* (an
  approved action) restarts RustDesk and ends every session on that device
  at once, once the agent runs it; nothing else does. The offboarding case
  says so, and never says a Legacy session was terminated.
- **Managed Secure Access.** With `MSA_GRANTS=on`, the person's live managed
  sessions are revoked with a signed revocation. A session is shown as ended
  only when the agent reports that it ended; until then it is "revoked,
  waiting for the agent".
- What was staged or could not be staged after an automatic revocation is an
  automatic case on the Offboarding page, per customer, audited as
  `ACCESS_REVOCATION_ROTATIONS`. Each staging is
  `ENDPOINT_CREDENTIAL_ROTATION_STAGED` with `source: access_revoked`; if that
  row cannot be written, nothing is staged.

Every path that hands out a RustDesk password, a one-time password or a
grant writes its audit row first and refuses if it cannot (§155; from 0.207
the launcher's token redemption too).

## Connect paths and what each exposes

- **The launcher** (`reboot-remote://`): a 120-second single-use token,
  stored hashed, re-authorized when it is redeemed. The launcher uses only the
  API address it was built with (invariant 0.13), never the link's. It
  receives no password, and runs `rustdesk --config <server> ` then
  `rustdesk --connect <id>` as an argument array. From 0.189 the ID must match
  `LAUNCH_PEER_ID_RE` at issue and at redemption, so it can never start with
  `-`.
- **The Connect script** (`.cmd`): carries the password base64-encoded,
  deletes itself, and passes the password to `rustdesk.exe` in the
  `rustdesk://connection/new/<id>?password=…` argument. **That argument is
  visible to other processes of the same user while RustDesk starts.** From
  0.189 the script no longer copies the password to the clipboard, and it
  checks the RustDesk client it downloads before running it.
- **Support invitations** (0.241, §237): the person's link carries a
  256-bit token in its fragment, stored as its SHA-256, used once, expiring in
  at most two hours. It hands out only the relay's host and public key and
  takes back a RustDesk ID. Connect is Quick Connect's launch, for the
  technician who made it. The person's consent is RustDesk's accept prompt on
  their screen, which Rem0te cannot observe. See
  [support-requests.md](support-requests.md#support-invitations-0241).
- **Managed Secure Access**: a one-time password per session, applied by the
  signed agent and handed once to the grant's own technician (§83). Behind
  `MSA_GRANTS`, off.

## What an operator must configure

1. **Pin the server key on every client.** Rem0te writes `key=` into the
   client's configuration (the executable's name or `RustDesk2.toml`) from
   *Settings → RustDesk*. Check that the key there is this server's
   `id_ed25519.pub`. A client with no key will talk to any server.
2. **Run hbbs with the key required.** The shipped units run `hbbs -k _` and
   `hbbr -k _`, which refuse clients without the key. Do not remove `-k`.
3. **Relay only, if you need it.** RustDesk tries a direct connection first.
   To force every session through hbbr (for logging or a firewall that allows
   only the relay), set `relay-server` in the client configuration and block
   direct peer traffic at the network edge. Rem0te does not set this for you.
4. **Firewall.** Open only 21115–21117/TCP, 21116/UDP (and 21118–21119/TCP
   only if you use the web client) to the internet; keep the API and the
   database on loopback.
5. **Keep the key file private.** `/var/lib/rustdesk-server/id_ed25519` (or
   wherever your install keeps it) `0600`, owned by the RustDesk user.
6. **Caddy's access log.** From 0.189 the shipped Caddyfile replaces
   one-time credentials in logged URLs with `REDACTED`: the enrolment token
   (in `?token=` and in `/public/install/<os>/<token>`), the `updateNonce`,
   the chat page's `?c=` code, a support request's status token and an Apple
   enrolment link's token. An existing install keeps its own Caddyfile:
   copy the `format filter` block from `deploy/caddy/Caddyfile`, run
   `caddy validate`, then reload.

## RustDesk's permissions on the computer

From 0.191.3 the Windows, Linux and macOS installers write every RustDesk
permission explicitly into the computer's `RustDesk2.toml`, beside the server
settings: `access-mode = 'custom'` and `enable-keyboard`, `-clipboard`,
`-file-transfer`, `-audio`, `-tunnel`, `-remote-restart`, `-terminal`,
`-camera`, `-remote-printer`, `-block-input`, `-privacy-mode` and
`-record-session`, each `'Y'` (`RUSTDESK_PERMISSION_KEYS` in `apps/api/src/public/windows-script.ts`,
the same twelve keys the signed agent governs under Managed Secure Access).
RustDesk's own default for each is already on; writing them means a setting
changed on the computer, or an earlier install, cannot leave one off. The
file is rewritten on every install, RustDesk upgrade and reinstall, so an
existing computer takes them at its next one. Never `access-mode = 'full'`,
which RustDesk reads as every permission whatever the keys say (§82).

Rem0te still authorizes who connects; these are what a connection that
Rem0te let through may do. **Privacy mode** is in the technician's RustDesk
**Display** menu (the monitor icon), at the bottom: on Windows 10 2004 and
later with RustDesk installed as a service it is a submenu of two choices,
and it is drawn only with keyboard control and this permission. A verified
Managed Secure Access computer still sets its own values per grant (privacy
mode off, §82), and its rollback restores what it saved.

## The agents

- **The device secret** is generated on the computer, stored in
  `heartbeat.dat` (standard agent) or the signed agent's state folder, both
  readable only by SYSTEM and Administrators, and sent only over HTTPS.
  From 0.201.0 (§198) it can be **rotated without re-enrolling**: *Rotate
  device secret* on the device page (anyone who may edit the computer) asks
  the agent to make a new secret, send its SHA-256 under the current one,
  then prove it holds it. The old secret works until that proof and is
  refused after it (offered again: audited `secret_retired`, never offered to
  an operator). A lost answer does not lock the computer out. Plans, patch
  policies, automation schedules and restart windows name a computer by its
  **enrolment identity**. From 0.215 (§210) a signed Windows agent that
  reports `agentEnrolmentIdentity`, and from 0.305.1 a Linux agent whose
  worker reports it too, carries it over: the computer keeps the SHA-256 of
  the secret it held before its first such rotation (`heartbeat.dat`; on
  Linux `enrolment.sha256`), written from its own secret (the server only
  says whether to keep it), the server keeps the same digest, and approvals,
  plans in flight and pinned result keys still name the computer; such a
  rotation is not held for a plan in flight. A re-enrolment (a new secret)
  is a new identity and needs approving again. Any other agent (standard,
  signed before 0.215, macOS, Linux before 0.305.1) keeps 0.201's behaviour:
  its identity is its current secret's digest, approvals skip it after a
  rotation until approved again, and its rotation waits for plans in flight.
  No bulk or scheduled rotation (`sec.agent-secret-rotation-bulk`). Linux
  and macOS keep the rotated secret root-only in `/var/lib/rem0te-agent` or
  `/Library/Rem0te/rotation`; their installers fold it back on a re-run.
  Not yet run on a real computer. `heartbeat.dat` also holds the RustDesk
  password in clear under the same ACL.
- **Standard (legacy) agent updates** trust the portal and TLS, so from 0.202
  (§194) the portal sends a standard agent none: it is read-only (reporting
  only, no update, reinstall or password rotation) until it is migrated to the
  signed agent, which is the one thing that may still run on it. From 0.208
  (§202) no new computer is enrolled as a standard agent: `windows.ps1` serves
  the standard installer only under the test switch, and a server that
  publishes no signed agent installs no Windows agent at all. The plain
  first install of a Windows computer (`irm … | iex`, the `.exe`, the
  `.msi`) trusts the portal's TLS for the short script that fetches the
  signed agent and the digest it checks it against. From 0.209 (§204,
  `sec.windows-install-pinned-bootstrap`) Add device and Deploy agents show
  a **verified Windows command** when the release includes it: a PowerShell
  bootstrap pinned by its SHA-256 checks the release from the pinned root of
  trust, with its own Ed25519 verifier (Windows PowerShell 5.1 has none),
  and runs the signed agent only by its signed length and digest; in
  *signed only* it is the only Windows install offered
  ([clients.md](clients.md)). From 0.217 (§212,
  `sec.windows-install-relay-pin`) that command also carries the relay host
  and key, as the Linux and macOS one does: the agent pins those
  (`--relay-host`/`--relay-key`) and only compares the portal's relay with
  them, reporting a difference (`relayChangeRequested`, and the agent's last
  result) rather than using it, so a portal that is not the real one cannot
  point a new computer's RustDesk at its own relay. Without the flags (an
  older release, or a GPO command line without them) the agent pins the
  portal's relay at first install, as before; after that no update rewrites
  the pin. Linux and macOS
  have had a pinned bootstrap since 0.204 (§197). **Signed
  agent** updates verify TUF metadata from a root pinned at build time, refuse
  a downgrade, and run only plans the approval signer signed.
- **The tray pipes** are local only, with a DACL naming SYSTEM and the session
  user, and the client PID checked (§55).
- **Linux and macOS agents** are read-only: they report and never act on
  anything the server sends. The one-line install (`curl … | sudo bash`)
  trusts the portal's TLS; from 0.189 the RustDesk package it installs is
  checked against GitHub's published SHA-256, and the script stops without
  installing when it has none. From 0.204, with the Linux and macOS
  installers in the signed release, Add device shows a **verified command**:
  a signed bootstrap pinned by its SHA-256 checks the release from the pinned
  root of trust (the Windows agent's) and runs only the signed installer,
  with the relay, key and token as arguments ([clients.md](clients.md)). In
  *signed only* it is the only command offered. Until 0.212 the portal
  still chose the RustDesk version (a genuine GitHub release checked against
  GitHub's digest, so at worst an older one). From 0.212 (§207) the release
  signer signs the version and GitHub's SHA-256 for each Linux `.deb` and
  macOS `.dmg` in as `posix/rustdesk.txt`, and the verified install takes
  them from there and never from the portal: an older genuine package served
  in its place fails its signed digest, and replaying an earlier release's
  metadata is refused as a rollback. A release published before 0.212 has
  no such file; the 0.212 bootstrap refuses it with the command to republish
  (`sudo rem0te-signed-publish --republish`) rather than ask the portal. The
  verified command is also on the public `/download` page and in the public
  API's enrolment answer (`install.verifiedCommand`). Not yet run on a real
  Linux or macOS endpoint (`docs/security-invariants.md` §197, §207).

## Customer and endpoint isolation (0.208)

The 2026-12-15 audit asked for a review of every remote access, script,
file transfer, monitoring, endpoint management and policy API for
customer- and computer-level authorization (§202, `sec.isolation-review-1215`).
The map is the route inventory (§196: every route declares its object scope),
and the proof is `apps/api/scripts/e2e-isolation-review.mjs`, against a
scratch API and database:

- **A Business User of one customer, given one computer**, and **a
  technician whose one assignment names one computer**, are refused (404, the
  same as an id that does not exist) the customer's other computer and every
  computer of another customer, on Connect, the Connect script, password
  reveal and rotation, approved actions and diagnostics, script runs, file
  transfers, the terminal, monitoring, the device record, its inventory and
  agent card, an edit, and every per-computer policy read. Starting a file
  transfer or a terminal is a Platform Admin capability (0.77, 0.78): every
  other caller is refused it outright (403). A transfer of another computer
  addressed through one the caller may use is a 404, and so are another
  customer's alerts, scripts and policies by their own ids; none appears in
  a list.
- **A Business Owner** reaches every computer of their own customer and none
  of another's; moving a computer into another customer, or onto another
  customer's site, is refused and changes nothing.
- **An API key** is a machine principal of one customer (0.161): no console
  route accepts it, and on the public API another customer's computers are a
  404 and in no list. A key has no per-computer scope: it reads every
  computer of its own customer through `/pub/v1/computers`, by design, and
  never a password.
- **No credential crosses a boundary.** No response to any of them carries a
  RustDesk password, or the RustDesk ID of a computer the caller may not see;
  no activity-log row written during the run carries a password, and the
  API's own output carries no password, API key or sign-in password.
- **Nothing logs a secret.** `scripts/lib/secret-logging.mjs` (§202, in CI)
  reads every Logger and console call and every activity-log `meta` in the
  API and fails on a password, token, key or secret used as a value; a
  yes/no about one (`credentialReleased: !!password`) passes, and an audit
  `meta` that is a whole object must be reviewed by name.

The ClientSt0r connector's boundary (a peer reaches only the customers it is
mapped to) is proved by `e2e-integration.mjs` (§5, §150), unchanged here.
Nothing in this review was refused on a real server; the suite runs only
against a scratch database.

## ClientSt0r features that are only proposed

Three ClientSt0r features are built on Rem0te's side and only proposed in the
contract: `device_timeline_v1`, `ticket_create_request_v1` and
`security_findings_v1`. From 0.189 each is off until this server's
`CLIENTST0R_PROPOSED_FEATURES` names it **and** the peer's signed
capabilities list it. With the switch off Rem0te does not ask the peer, so a
peer advertising a proposal changes nothing. See `docs/integration-clientst0r.md`.
