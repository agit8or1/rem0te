# ClientSt0r integration (ticket analysis)

rem0te can analyse a ClientSt0r ticket, optionally with evidence from one enrolled computer, and hand back
**staff-only** findings and draft replies. Since 0.34 the device page's AI summary is also written through
ClientSt0r ([below](#the-device-pages-ai-summary-034)): **rem0te holds no model-provider key anywhere.** This is contract **ticket-rmm-v1**, defined in
[`docs/contracts/ticket-rmm-v1/`](contracts/ticket-rmm-v1/README.md).

> **Status (0.30.0): proved against a reference peer; the real ClientSt0r does not pair yet.** Every behaviour
> on this page is exercised against a simulated ClientSt0r by `e2e-integration.mjs` and `e2e-approved-action.mjs`,
> and the whole workflow by `e2e-ticket-workflow.mjs`, with the real API, worker and approval signer. Run against
> ClientSt0r 3.17.659's own code (`interop-clientst0r.mjs`), pairing fails: ClientSt0r signs with HMAC and expects
> another capabilities and job shape. The four measured gaps, and what ClientSt0r should consume, are in
> [CLIENTST0R.md](contracts/ticket-rmm-v1/CLIENTST0R.md). Ticket analysis is read-only. An
> [action proposal](#proposing-an-approved-action-026) runs nothing until people on the approval roster approve
> it, outside ClientSt0r.

## Who owns what

| ClientSt0r | rem0te |
|---|---|
| The ticket, the customer conversation, what is sent to the customer | Which ClientSt0r organization is which business, and which technician is which user |
| AI configuration, model choice, **every provider key**, usage limits | Collecting bounded evidence from an enrolled computer |
| The inference gateway (`POST /api/integration/v1/inference`) | Running the job durably, checking every model output, signing results |
| Receiving events (`POST /api/integration/v1/events`) | `GET /capabilities`, `POST /jobs`, `GET /jobs/{id}`, `GET /jobs/{id}/events` |

rem0te never receives a provider key. It asks the gateway for a *profile* (for example `triage-fast`), and
ClientSt0r decides which model and key that means. There is no model-provider SDK, endpoint or key variable in
rem0te's API at all (`check-security-invariants.mjs` §41); an `ANTHROPIC_API_KEY` left in `api.env` from before
0.34 is ignored and can be deleted.

## Credentials stay on rem0te's side (0.288)

ClientSt0r keeps its own vault; rem0te keeps the device side's. Nothing that opens a computer is ever sent to
ClientSt0r, over ticket-rmm-v1, Agit8or Connect or the public API: no install token, no device secret or its
digest, no RustDesk password in any form, no local administrator password or escrow, no tray key, no private
key and no decrypted vault contents. The redaction on ticket-rmm-v1 and the credential filter on the Connect
outbox both refuse rem0te's own credential formats, and the tests seed a recognisable value in every
credential column of a computer and look for it in every answer (`check-security-invariants.mjs` §295).

Nothing in this integration needs a public-API key, and nothing in its setup asks for one. In particular,
never give ClientSt0r (or a PSA) a key with `enrollment:write`: that scope answers a working install token, which
enrols a computer into the key's customer. Settings → API keys marks such a key when its customer is mapped to
ClientSt0r on ticket-rmm-v1 or connected over Agit8or Connect; create a key without that scope for the
integration and revoke the marked one. The warning revokes nothing by itself.

A remote launch link from a ticket carries no credential: the technician opens the computer's page in rem0te,
signed in as themselves, and Connect there decides as it always does (see *Diagnostics, fixes, launch links and
handoffs from a ticket* below).

## What a job can and cannot do

**Can:** read the ticket text ClientSt0r sent; read one computer's heartbeat freshness, agent version, OS
build, uptime, memory and system-disk headroom, pending updates and reboot-required flag; call the inference
gateway once per profile; return a signed result.

**Cannot:** run a shell or any command, fetch any URL except the two in the peers file, open a remote session,
issue a launcher token, queue an endpoint command, reveal a credential, or approve anything. (Proposing a
catalog action, below, is a separate route, and it can't approve anything either.) The worker
process does not load the modules that do those things, and `scripts/check-security-invariants.mjs` fails
CI if that changes.

IP and MAC addresses, serial numbers, the logged-on user and the domain are **never** sent to the gateway.
A device-reported computer name is reduced to a plain character set first.

Tickets, Windows-reported values and model output are all treated as untrusted:

- prompt-injection patterns in the ticket are reported as `untrusted_input_flags`;
- a model "fact" whose evidence reference rem0te cannot resolve becomes an `unsupported_claim`;
- unknown fields in model output are dropped and counted;
- next steps are text (`executable: false`), and suggestions to extract credentials, disable defenses,
  delete backups, grant admin, wipe disks or run commands are labelled `blocked_category`;
- link hosts in draft replies are listed for the reviewer;
- a gateway response not signed for this exact request, job, organization and profile is rejected.

## Setting it up

### 1. Keys and the peers file (root, on the server)

```bash
sudo install -d -m 0750 -o root -g reboot /etc/reboot-remote/integration
sudo openssl genpkey -algorithm ed25519 -out /etc/reboot-remote/integration/rem0te-signing.pem
sudo chown root:reboot /etc/reboot-remote/integration/rem0te-signing.pem
sudo chmod 0640 /etc/reboot-remote/integration/rem0te-signing.pem
```

ClientSt0r generates **two** Ed25519 key pairs — one for signing requests and responses, one for minting
technician delegation tokens — and gives you only the public halves.

`/etc/reboot-remote/integration/peers.json` (root:reboot, 0640):

```json
{
  "self": { "keyId": "rem0te-2026-11", "privateKeyFile": "/etc/reboot-remote/integration/rem0te-signing.pem" },
  "peers": [{
    "id": "clientst0r",
    "audience": "rem0te:remote.example.com",
    "peerAudience": "clientst0r:tickets.example.com",
    "requestKeys":    [{ "kid": "req-2026-11", "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n…" }],
    "delegationKeys": [{ "kid": "del-2026-11", "publicKeyPem": "-----BEGIN PUBLIC KEY-----\n…" }],
    "inferenceUrl": "https://tickets.example.com/api/integration/v1/inference",
    "eventsUrl":    "https://tickets.example.com/api/integration/v1/events",
    "capabilitiesUrl": "https://tickets.example.com/api/integration/v1/capabilities",
    "modelProfiles": ["triage-fast", "triage-deep", "summary-fast"],
    "clientCertSha256": []
  }]
}
```

Add `INTEGRATION_PEERS_FILE=/etc/reboot-remote/integration/peers.json` to `/etc/reboot-remote/api.env`. URLs
must be `https` (plain `http` is accepted only for loopback, for the lab simulator) and may carry no
credentials, query or fragment. The file is read once at start: restart the API and the worker after editing it.
`capabilitiesUrl` is optional (0.34) and is only used for the [device summary](#the-device-pages-ai-summary-034);
without it that summary stays off.

**Nothing in the portal can edit this file.** That is the point: a compromised database or Platform Admin
account cannot add a peer, swap a key or redirect the worker.

### 2. Optional mTLS

To pin ClientSt0r's client certificate in addition to request signatures, terminate mTLS in Caddy on a
site of its own and forward the fingerprint together with that site's marker. The API honours the
fingerprint only from the loopback proxy **and** only when the request carries
`X-Rem0te-Mtls-Site` equal to `INTEGRATION_MTLS_MARKER` (0.185). Generate the marker once
(`openssl rand -hex 32`), put `INTEGRATION_MTLS_MARKER=<it>` in `/etc/reboot-remote/api.env` and the
same value in the mTLS site below:

```caddy
integration.example.com {
    tls { client_auth { mode require_and_verify; trusted_ca_cert_file /etc/caddy/clientst0r-ca.pem } }
    handle /api/integration/* {
        reverse_proxy localhost:3001 {
            header_up X-Client-Cert-Sha256 {http.request.tls.client.fingerprint}
            header_up X-Rem0te-Mtls-Site <the marker>
        }
    }
    handle { respond 404 }
}
```

Every other site must strip both headers — the shipped `deploy/caddy/Caddyfile` does, with
`request_header -X-Client-Cert-Sha256` and `request_header -X-Rem0te-Mtls-Site`. Before 0.185 the
fingerprint was taken from any proxied request, so on the ordinary site a client could send the pinned
value itself and skip the certificate. A peer with pins and no marker configured is refused, never
let through.

and list the SHA-256 fingerprint(s) in `clientCertSha256`.

### 3. The worker

```bash
sudo cp deploy/systemd/reboot-remote-integration-worker.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now reboot-remote-integration-worker
```

For a single-box lab, `INTEGRATION_WORKER_INLINE=true` runs it inside the API process instead.

**A ClientSt0r restart no longer ends queued jobs (0.154, R11).** A model run that fails with a transient
`GATEWAY_UNREACHABLE` is retried with backoff (2 s, doubling to at most 60 s) until the job expires or the retry
window ends: `INTEGRATION_TRANSIENT_RETRY_MS` in the worker's environment, default 30 minutes, at most 6 hours
(anything that is not a plain number is the default). Before 0.154 the third attempt, about 13 s in, ended the job
as `ALL_PROFILES_FAILED`.

### 4. Map organizations and technicians (Platform Admin, step-up)

```
POST /api/v1/admin/integration/mappings/organizations  { "peerId", "externalOrgId", "businessId" }
POST /api/v1/admin/integration/mappings/technicians    { "peerId", "externalOrgId", "externalTechnicianId", "userId" }
GET  /api/v1/admin/integration/mappings
GET  /api/v1/admin/integration/peers
```

A mapping grants nothing on its own. The user must also reach that business — as a member or through a
current [technician assignment](technicians.md) — and hold **Ticket analysis (ClientSt0r)**
(`integration:ticket_analysis`) there. Business Owners hold it automatically; Business Users and technician
assignments need it granted. Removing it stops in-flight jobs before their next model call.

### 5. Check it in the console (0.113)

**Administration → Integrations** (`/settings/integrations`, Platform Admin) shows what the server loaded,
read-only:

- whether `INTEGRATION_PEERS_FILE` is set and loads, and for each peer its audience, the inference, events and
  capabilities hosts, the model profiles, whether a client certificate is pinned, and the request and
  delegation key **ids** (never a key);
- what the peer says it offers: its signed capabilities document, read through the same cache as everything
  else (at most once a minute per peer, five seconds each, never under a global *Integrations* pause), with
  the reason in words when it cannot be read;
- the organization and technician mappings, each with its customer or user.

**Health (0.173).** Each peer has one badge in the words both applications use (ClientSt0r's CX-4, adopted
as wording only), with the time its capabilities were last read:

| Badge | When |
|---|---|
| Connected | Its signed capabilities document was read and verified within the last ten minutes |
| Degraded | It answered with an error, or Rem0te's own *Integrations* pause stops asking it |
| Offline | It could not be reached (never "Disconnected", CX-5) |
| Action needed | Something to configure: no capabilities address, or an answer that is not the contract |
| Security Blocked | The answer's signature did not verify, or it named another peer |
| Status unknown | The last answer is over ten minutes old, or has no time; "not checked yet" before the first |

The reason in words stays under the badge. A badge is presentation: nothing else in Rem0te reads it.

Nothing on the page changes anything. Peers are changed in the file and mappings through the routes above;
that is deliberate, so a signed-in session cannot add a peer or swap its key. With no peers file the page says
so in one line. The same page links every other integration (API keys, PSA, AI, Email, single sign-on,
warranty, backups, mobile devices).

The other direction, ClientSt0r *reading devices from* Rem0te, needs no peer: create an API key with the
`computers:read` scope for the customer under **Administration → API keys** and give it to ClientSt0r.

## When something goes wrong

| Symptom | Cause |
|---|---|
| Every call 404 `NOT_CONFIGURED` | `INTEGRATION_PEERS_FILE` not set, or no enabled peers |
| 401 `UNAUTHENTICATED` | Clock skew over 120 s, wrong `audience`, wrong key id, or body changed after signing |
| 401 `REPLAYED` | Nonce or delegation `jti` reused — retries must sign afresh |
| 403 on submit | Organization or technician not mapped, no current access to the business, or capability missing |
| 409 `IDEMPOTENCY_CONFLICT` | Same idempotency key, different payload (for example a new ticket revision) |
| 423 `CONTAINED` on submit, or job `failed` / `CONTAINED` | ClientSt0r jobs are paused for that business or globally ([Containment](containment.md)). Retry after the pause is lifted; queued jobs are ended, not held |
| Job `failed` / `ACTOR_REVOKED` | The technician lost access while the job ran |
| Run `RESPONSE_SIGNATURE_INVALID` / `RESPONSE_MISMATCH` | Gateway response not signed for this request, or echoes a different job/org/profile |
| Events not arriving | Check `lastDeliveryError` on `IntegrationEvent`; ClientSt0r can always poll `GET /jobs/{id}/events` |

Audit actions: `INTEGRATION_JOB_ACCEPTED`, `INTEGRATION_JOB_REJECTED`, `INTEGRATION_JOB_FINISHED`,
`INTEGRATION_MAPPING_CHANGED`, and for the device summary `AI_TIMELINE_REQUESTED`, `AI_TIMELINE_FINISHED`,
`AI_TIMELINE_REFUSED`.

## Proposing an approved action (0.26)

ClientSt0r can **propose** a catalog action on one computer, today only `windows.service.start@1` with
`{"service":"Spooler"}`. The 0.32 maintenance actions (service restart, restart schedule and cancel, log
collection) are not offered to ClientSt0r and a proposal naming one is `ACTION_NOT_IN_CATALOG`: advertising them is a
change to the ticket-rmm contract that has not been agreed. It can't approve, dispatch or run one. The proposal goes through the same path as the
portal's own **Request approval** button, as the delegated technician, and it gets the same live access check
and the same approval signer.

| Route | Delegation scope | What it does |
|---|---|---|
| `POST /api/integration/v1/action-proposals` | `actions:propose` | Creates a plan awaiting approval, and returns its `approval_url` and `plan_digest` |
| `GET /api/integration/v1/action-proposals/{job_id}` | `actions:read` | Status, outcome and what the computer observed |

`GET /capabilities` lists the proposable actions under `features.actions`. The list is empty until an approval
signer is configured.

**What is advertised is what is accepted (0.280).** An action is proposable only when it is allowed for
ClientSt0r *and* requestable from one computer's Request path (`peerProposable` in `actions/catalog.ts`).
`capabilities`, the proposal check and a revision 3 fix all read that one rule. From 0.26 to 0.279
`windows.update.install@1` was listed, but the Request path refuses it (`ACTION_NOT_DIRECT`: updates are installed
through a patch deployment), so every proposal for it failed. It is no longer listed, and a proposal naming it is
answered `ACTION_NOT_IN_CATALOG` before anything else is looked up. A revision 3 fix naming it becomes a staff note
(a referral), as any fix whose action ClientSt0r may not propose does. Making update installs proposable through a
one-computer patch deployment is proposal P25 in `INTEGRATION_COORDINATION.md`; it is not built.

**Recovery verification (0.280, local only).** A device reporting `succeeded` says the action completed. It
does not say the problem is gone. When a proposal or fix succeeds, rem0te checks the alert the request was raised
for: an open alert on the same computer that this peer linked to the ticket the request names
(`POST /alerts/{alert_id}/ticket` with that `ticket_id`; a proposal's `ticket_ref`, a fix's `ticket.id` or
`ticket.ref`). The monitor's next evaluation decides:

| Verdict | When |
|---|---|
| `verified` | The monitor resolved the alert itself after the action |
| `unresolved` | The monitor evaluated the alert after the action and still saw the problem. It becomes `verified` if the monitor clears it within the window, and stays `unresolved` once the window closes |
| `unavailable` | No open alert was named, a person closed the alert, the alert is gone, or the monitor did not evaluate it again before the window closed |

The window is 15 minutes after the result (`INTEGRATION_RECOVERY_MINUTES`, 1–1440). The check is a step of the
monitoring sweep (`MONITOR_SWEEP=off` stops it with the monitor). The automatic remediation verifier uses the same
judgement (`monitoring/recovery-verify.ts`). The verdict is shown on the action in the device's **Actions** tab and
audited as `ACTION_RECOVERY_VERIFIED`. **It is not sent to ClientSt0r**: no ticket-rmm-v1 response or event carries
it, and `GET /action-proposals/{id}` and the fix view are unchanged. Sending it is proposals P25 and P28. A plan
that did not succeed gets no verdict. Its failure and the device's evidence are its status.

- **No command field, ever.** The request schema is strict: an `action` names a catalog id and version, and
  `params` must equal the catalog's. A `command`, a `script`, or a target given as a hostname is a schema
  error.
- **An AI suggestion gets no shortcut.** `origin: "ai_suggestion"` with a `ticket_ref` is shown to the
  approvers as such, and needs exactly the approvals a person's request needs.
- **Idempotent.** The same `idempotency_key` returns the same proposal; a different request under it is
  `409 IDEMPOTENCY_CONFLICT`.
- **Refusals pass through with the portal's codes:** `ACTION_NOT_IN_CATALOG`, `PARAMS_NOT_ALLOWED`,
  `ACTION_NOT_GRANTED`, `PROTECTED_DEVICE_CLASS`, `ENDPOINT_NOT_READY`, `ACTION_PENDING`,
  `ACTION_UNRECONCILED`, and `CONTAINED` while actions are paused. Each is audited as `ACTION_DISPATCH_BLOCKED` with `stage: proposal`.

The technician needs **Request approved actions** (`actions:request`) in that business, in addition to the
mapping. Show `approval_url` to the people who will approve. Approval happens there, never in ClientSt0r.
The whole lifecycle is described in [approved-actions.md](approved-actions.md).

### More proposable actions, switched off (P25, 0.293)

Proposal P25 (`actions_r8_v1`) asks ClientSt0r to agree six more proposable actions with parameter schemas. Rem0te
has built its side, and it is **off**. These become proposable only when **both** this server's
`CLIENTST0R_PROPOSED_FEATURES` names `actions_r8_v1` **and** ClientSt0r's signed capabilities document lists it
(P19's double opt-in, below):

| Action | How a proposal is handled |
|---|---|
| `windows.service.restart@1` | The Request path, as the portal's button (the allowlisted services only) |
| `windows.reboot.schedule@1` | The Request path |
| `windows.reboot.cancel@1` | The Request path |
| `windows.disk.cleanup@1` | The Request path (closed categories, [approved-actions.md](approved-actions.md)) |
| `linux.services.restart@1` | The device's Linux updates workflow: only units its latest signed scan lists |
| `linux.reboot@1` | The Linux reboot workflow under the customer's reboot policy. A peer proposes only `{"basis": "required" \| "authorized"}`; the grace, kernel and required units come from the policy and the scan, and a proposal never overrides the limits or logged-in users |

With the switch off (the default), nothing changes: `features.actions` is today's set, there is no `action_schemas`,
rem0te does not ask the peer for its capabilities on this account, a proposal for any of the six is
`ACTION_NOT_IN_CATALOG`, and `CONTRACT_REVISION` stays 3. With both on, `GET /capabilities` lists them under
`features.actions` and adds `action_schemas`: for each proposable action, a JSON Schema of the parameters a
proposal carries, its platforms, the oldest agent that runs it, the most risk it can carry and the approvals that
needs, how it is undone and whether a repeat is harmless (`proposed/capabilities-r8.schema.json`). A parameter
may then be a short list of strings (disk cleanup's `categories`, a restart's `units`), which revision 3's request
cannot carry: rem0te accepts P25's request shape (`action-proposal-request-r8`, without `alert_id`, which is not
built) only while the feature is active, and the revision 3 shape otherwise. They are
proposals like any other: they need **Request approved actions** in the business, they get rem0te's approvals, signer,
scope checks, containment and blackout rules, and nothing runs until rem0te's approvers sign. A ticket, an AI
suggestion or the integration credential is never authorization. A revision 3 fix keeps today's set: the gate
applies to `action-proposals` only. The rest of P25 (update installs as a patch deployment, `alert_id`,
`scheduled_for`, `verification` on the proposal) is not built.

**Maintenance windows and blackouts hold proposals (0.293, the owner's decision of 2026-12-24).** A proposal (any
action, switch on or off) for a computer covered by an active maintenance window (the whole MSP, the customer, the
computer's site or the computer, whichever monitors the window names) or an active patch blackout (the customer's or
every customer's) is **held**: `409 PROPOSAL_HELD`, with the window and when it ends. No plan is made, so nothing is
approved or dispatched; the hold never rejects the proposal and never skips an approval. When the window ends, a step
of the monitoring sweep asks it again as the delegated technician through the ordinary path, which checks everything
again (the catalog, P25's gate, access, the computer, the approval signer); the peer can also ask again with the same
`idempotency_key` and a fresh delegation token, which returns `PROPOSAL_HELD` while the window lasts and then the
proposal (`201`), or the ordinary path's refusal. Only that ordinary refusal (a 4xx) ends a held proposal; a server-side
failure leaves it held. The hold is audited as `ACTION_DISPATCH_BLOCKED` (`reason: PROPOSAL_HELD`). It never touches
a containment pause. Revision 3 fixes are not held by it (unchanged).

## Alerts and tickets (0.29)

rem0te can offer monitoring alerts to ClientSt0r so it opens a ticket, and show that ticket on the alert. Turn it
on per business, or globally, in **Monitoring → Monitoring policies → Notifications → Offer alerts to ClientSt0r**, with a
severity floor (critical by default). Only alerts at or above it are sent. Nothing else is needed on the rem0te
side: the peer's existing `eventsUrl` receives the alert events, and the existing organization mapping decides
which business is which organization.

| Route | What it does |
|---|---|
| (push) `POST {eventsUrl}` | `{alert_event, signature}` — `alert.raised`, `alert.updated`, `alert.resolved` |
| `GET /api/integration/v1/alerts/events?organization_id=&after=` | Signed alert events after a sequence, for a gap |
| `GET /api/integration/v1/alerts/{alert_id}?organization_id=` | The alert now |
| `POST /api/integration/v1/alerts/{alert_id}/ticket` | Record the ticket opened for it |

- **Service-level, not delegated.** No technician token: nothing here acts for a person or reaches a computer.
  The only write is the ticket link, and it grants nothing.
- **One ticket per alert.** A different ticket for an already-linked alert is `409 TICKET_ALREADY_LINKED`;
  changing it is done in rem0te.
- **What ClientSt0r learns.** The alert title, severity, state, the computer's and site's names, the rem0te
  computer id and the times. Not inventory, not event-log text beyond the alert title.
- **When it is sent.** `alert.raised` goes out with the first notification level, so it waits like a
  notification does: offline alerts are held for three minutes, an alert grouped under an open site outage is
  never sent on its own (the outage is), and a **maintenance window holds it until the window ends** — and then
  only if the alert is still open. Planned work does not open tickets.
- **Containment does not stop alert events.** They report; they change nothing on a computer.
- **Kept, and never lost to a failed write (0.281, §288; answers CX-9).** Alert events are not pruned and are not
  deleted with their alert, so `GET /alerts/events?after=n` works from any sequence, `after=0` included, 100 a
  page. Pushing an event stops after 7 days; polling never does. Each event is recorded as owed before it is
  signed and stored, and from 0.292 that record is written in the same database transaction as the alert
  change that owes it (an acknowledgement, a resolve, a ticket link, an escalation, a severity change, a
  remediation step), so a crash between the two can no longer lose the event: either both happened or neither
  did. If storing it fails, rem0te's monitoring sweep retries it (oldest first per alert, backing
  off to at most an hour) until it is stored, and the database allows one event per owed record per
  organization, so a retry, an API restart or two API instances never produce a second event. Sequences stay
  without gaps: a failed write takes no sequence. A retried event carries the alert as it is when written, and
  its `occurred_at` is that time. Deduplicate on `event_id` and order by `sequence`, as before.
- **Only the kinds the contract names (0.36).** `alert.kind` is an enum in the contract; an alert of a kind
  outside it is not signed or sent at all. The 0.36 *agent silent* monitor (`AGENT_SILENT`) is such a kind:
  with ticketing on it is notified as usual but never offered to ClientSt0r. Carrying it means adding it to the
  enum — a contract revision ClientSt0r must accept first, since a strict validator would refuse the event.
  That revision is **proposed, not agreed** (revision 5, `INTEGRATION_COORDINATION.md` §5B, 0.36.1): `AGENT_SILENT`
  alerts and a signed `support_request.created` event for tray requests, sent only to a peer that declares it
  implements revision 5. Nothing of it is sent by default.
- **Revision 5 alert kinds, built and switched off (0.294, §301).** rem0te's side of P13's `AGENT_SILENT` and
  P26's ten other kinds (drive free space, long uptime, missing and failed updates, warranty expiring, backup
  stale and failed, disk forecast, network monitors, security policy drift) with P26's `evidence`, `observed_at`,
  `freshness`, `recovery` and `maintenance` is built. It is active only when **all three** hold: this server's
  `CLIENTST0R_PROPOSED_FEATURES` names `alert_events_r5`; the peer's signed capabilities document lists
  `alert_events_r5` in `features`; and the same document declares `contract_revision` of 5 or more. Those events
  have their own sequence and their own gap fill, `GET /api/integration/v1/alerts/events?organization_id=&after=&revision=5`
  (a 404 for any other peer). A peer that is not a revision 5 peer receives none of them and its feed has no gap;
  reading such an alert is a 404. The eight revision 3 kinds are unchanged for every peer, a revision 5 one
  included. Tray support requests (P14, P15) are not built, `/capabilities.contract_revision` stays 3, and rem0te
  advertises nothing. Not agreed by ClientSt0r; proved only against loopback peers.
- **Ticket state, built and switched off (0.295, §302; proposal P27).** While this server's
  `CLIENTST0R_PROPOSED_FEATURES` names `ticket_state_v1` and the peer's signed capabilities list it, the ticket
  link may carry `ticket_state` (`open`, `acknowledged`, `resolved`, `closed`) with its `state_at`; a newer
  `state_at` wins, an older one changes nothing, one more than five minutes ahead is refused. The alert page shows
  it as what ClientSt0r says. It never acknowledges, resolves or holds the alert and sends no event back. Without the
  feature the field is refused, as before.
- **A business switched to Agit8or Connect (0.274).** The contract above is unchanged and stays the default.
  When an administrator switches a business under *Connected applications → a connection → Alerts and
  tickets*, its new *offline* and *security updates missing* alerts go to ClientSt0r over Agit8or Connect
  (`rem0te-clientst0r/1`) instead, and are never sent here as well; its other alerts still come here. An alert
  keeps the path it was raised on for its whole life, so an `alert.updated` or `alert.resolved` follows its
  `alert.raised`. See [connected-applications.md](connected-applications.md#alerts-and-tickets-rem0te-clientst0r1-0274).

- **Patch summary (0.30).** A *restart pending* alert carries `patch_summary`, a redacted summary of the
  computer's Patches tab: evidence source and age, freshness, last boot, who manages patching, restart pending,
  pending KB numbers and which KBs were confirmed by a later scan, failed or await confirmation. No update titles,
  error text, identifiers, user names or addresses. See [What each agent can do](capabilities.md).

## The device page's AI summary (0.34)

**History → AI-written summary** on a computer asks ClientSt0r's gateway to summarise that computer's notes and
remote sessions. Before 0.34 rem0te called a model provider itself, with `ANTHROPIC_API_KEY` in its own
environment, and sent the computer's name, hostname, business, site, tags and every note verbatim. That call and
the `@anthropic-ai/sdk` dependency are gone.

> **Status: built on rem0te's side, unavailable against the real ClientSt0r.** The operation it needs,
> `device_timeline_v1`, and the ClientSt0r capabilities document that advertises it, are **proposals ClientSt0r has
> not agreed** (P11 and P12 in [INTEGRATION_COORDINATION.md](../INTEGRATION_COORDINATION.md) §5A; schemas in
> [`contracts/ticket-rmm-v1/proposed/`](contracts/ticket-rmm-v1/proposed/)). Until ClientSt0r's capabilities list
> it, the button is disabled and the panel says *Needs ClientSt0r support for device_timeline_v1*. No summary is
> invented in the meantime. `e2e-ai-timeline.mjs` proves the behaviour against a reference peer, which is not
> ClientSt0r.

**How a request goes**

1. The computer's business must be mapped to exactly one ClientSt0r organization (the same mapping as ticket
   analysis). Mapped to none: `NOT_MAPPED`. To two peers: `AMBIGUOUS_MAPPING` — rem0te will not guess.
2. An `integration` [containment](containment.md) pause for the business, or a global one, stops it (`CONTAINED`)
   before rem0te contacts ClientSt0r for anything, capabilities included.
3. rem0te reads ClientSt0r's capabilities document from the peers file's `capabilitiesUrl`: a signed `GET`, whose
   response must be signed by ClientSt0r over rem0te's nonce and name this peer. It is believed for 60 seconds
   (`INTEGRATION_CAPABILITIES_TTL_MS`). From 0.102 one cache serves every reader (this summary and the ClientSt0r
   PSA connector): a failure keeps ClientSt0r from being asked again for 60 seconds, and views that arrive while a
   request is out share it, so a slow or down ClientSt0r is asked once a minute however many History tabs are open. No `capabilitiesUrl`, or a document that does not list
   `device_timeline_v1`: `PEER_UNSUPPORTED`. Unreadable or badly signed: `PEER_UNREACHABLE`.
4. The profile is the first one ClientSt0r offers for the task that the peers file's `modelProfiles` also lists.
   None: `PROFILE_NOT_ALLOWED`.
5. `AI_TIMELINE_REQUESTED` is written to the audit log; if it cannot be written, nothing is sent.
6. One signed `POST {inferenceUrl}` with `task: "device_timeline_v1"`, the organization, the profile and the
   redacted payload. The answer is accepted only if signed by ClientSt0r over the nonce and echoing the same
   request id, organization, profile and task. Its `output.summary` (at most 4,000 characters, control and
   bidi characters stripped, any other field dropped and counted) is stored on the computer. A forged, mismatched,
   refused or malformed answer saves nothing and returns `502` with the reason.
7. `AI_TIMELINE_FINISHED` records the outcome, model, latency and token usage.

**Who may.** Seeing the panel and the preview needs `computers:view`. Requesting a summary needs
`computers:edit` (it replaces the stored summary) **and** `integration:ticket_analysis` (it sends the computer's
notes to ClientSt0r's AI) in that business. Business Owners hold both. Another business's computer is a 404.

**What leaves rem0te.** The panel's *What is sent to ClientSt0r* lists it, shows the redaction counts, and
*Show the exact text* displays the segments exactly as they are sent (the preview and the request are built by the
same function from the same rows):

| Sent | Never sent |
|---|---|
| The computer's rem0te id (opaque), platform, OS version and agent version (plain character set only), enrolment state, online flag, last seen and enrolled dates | The computer's name and hostname; the business, site and tags |
| The 30 newest notes: date, pinned, text (each cut to 2,000 characters) | Who wrote a note or ran a session |
| The 20 newest remote sessions: date, state, minutes, issue and resolution text | A session's contact name and e-mail, its separate notes field, telemetry and events |
| How many values of each kind were redacted (counts) | IP and MAC addresses, the logged-on user and domain, the RustDesk ID and any password |

The payload is capped at 24,000 characters; the oldest notes and sessions are dropped first.

**Redaction** (`integration/timeline.ts`, `redactForPeer`), applied to every note and every session issue and
resolution: `key=value` / `key: value` credentials and *"password is …"* in prose; `Bearer`/`Basic` tokens and
credentials in URLs; prefixed keys (`rk_…`, `sk-…`, `ghp_…`, `xox…`); e-mail addresses; **every** IPv4 and IPv6
address, private ranges included (stricter than screenshot masking, because the integration's rule is that
addresses never reach the gateway); MAC addresses; 9–10-digit RustDesk IDs; hex of 32+ and opaque strings of
40+ characters; Windows user-profile paths. It is pattern-based: a secret written in a shape none of these
match (a password spelled out in a sentence without the word "password", say) is sent as written.

**Audit.** `AI_TIMELINE_REQUESTED` (peer, organization, profile, request id, field list, note and session counts,
characters, redaction counts), `AI_TIMELINE_FINISHED` (status, code, model, latency, usage, summary length) and
`AI_TIMELINE_REFUSED` (the code). None of them holds a note, a session's text or the summary.

| Code | Meaning |
|---|---|
| `NOT_CONFIGURED` | No `INTEGRATION_PEERS_FILE` |
| `NO_BUSINESS` / `NOT_MAPPED` / `AMBIGUOUS_MAPPING` | The computer's business is not mapped to exactly one organization |
| `CONTAINED` (403) | An `integration` pause covers the business |
| `PEER_UNSUPPORTED` | No `capabilitiesUrl`, or ClientSt0r does not list `device_timeline_v1` — *Needs ClientSt0r support for device_timeline_v1* |
| `PEER_UNREACHABLE` (503) | The capabilities document could not be read or was not signed by the peer |
| `PROFILE_NOT_ALLOWED` | ClientSt0r offers the task only with profiles the peers file does not allow |
| `NO_CAPABILITY` (403) | Missing `computers:edit` or `integration:ticket_analysis` |
| `RESPONSE_SIGNATURE_INVALID`, `RESPONSE_MISMATCH`, `MODEL_REFUSED`, `OUTPUT_SCHEMA_INVALID`, `GATEWAY_UNAVAILABLE` (502) | ClientSt0r's answer was not usable; nothing was saved |

Routes: `GET /api/v1/endpoints/{id}/timeline` (status and preview) and
`POST /api/v1/endpoints/{id}/timeline/generate` (10 a minute).

## Sharing a device's security summary (0.154)

A device's **Security** tab has a **Share with ClientSt0r** card that sends, once, when a person asks, the device's
security findings and its stored daily scores to the ClientSt0r organization the customer is mapped to, so a ticket
can show them. It is a **proposed** contract addition (P17, revision 7, `INTEGRATION_COORDINATION.md` §5D, schemas
`security-snapshot-event` and `security-snapshot-response` under `docs/contracts/ticket-rmm-v1/proposed/`) that
ClientSt0r has not agreed. It is offered only when ClientSt0r's signed capabilities document lists
`security_findings_v1`; until then the card says *Needs ClientSt0r support for security_findings_v1* and has no
button. With no integration configured the card is not drawn at all.

- **Who.** `security:view` to see the card, and `computers:edit` as well to send. For a technician (0.186), both
  must come from **one** assignment that covers this computer: view on every computer and edit on another one is
  refused (`403 NO_CAPABILITY`). Another business's device, or one no assignment covers, is a 404.
- **Checked again before it leaves (0.186).** After the summary is built, the requester's access, the device's
  business, the organization mapping, the peer and the pause are read again. Anything that changed refuses the
  send (`SECURITY_SHARE_REFUSED`, `stage: before_send`). The summary holds only the device's current customer's
  findings, and its `event_id` is derived from its content, so sending the same summary twice is one event.
- **Containment.** An `integration` pause on the customer, or a global one, stops it before ClientSt0r is asked
  anything (`403 CONTAINED`).
- **What is sent.** The device's rem0te id and platform; for each finding its control id, the catalog's title,
  category, severity, status as read now (a stale pass is *unknown*), stale, excepted (only on a current failure)
  and passing (only a fresh pass with no exception); each score's number, band, coverage and confidence only where
  the Security & Compliance Center shows a number; and counts. At most 200 findings. **Never sent:** the device's
  name or hostname, the customer, site or tags, a finding's evidence, basis or fingerprint, who manages a setting,
  an exception's reason or who granted it, or anything a person typed. The card lists both under *What is sent*.
- **Signed.** The request is signed like every other Rem0te → ClientSt0r request, and the event as data under
  `rem0te-security-event-v1`, so it cannot be replayed as a job, alert or ticket event. ClientSt0r's answer must be
  signed over Rem0te's nonce and echo the event id; anything else is `502 PEER_REFUSED` with the reason.
- **Audit.** `SECURITY_SHARE_REQUESTED` is written before it leaves (ids, counts and closed values; nothing leaves
  if it cannot be written), `SECURITY_SHARE_FINISHED` after, `SECURITY_SHARE_REFUSED` for a refusal.

| Code | Meaning |
|---|---|
| `NOT_CONFIGURED` | No peers file: the integration is not set up (the card is not drawn) |
| `NO_BUSINESS`, `NOT_MAPPED`, `AMBIGUOUS_MAPPING` | The device's customer has no single ClientSt0r organization |
| `CONTAINED` (403) | An `integration` pause |
| `PEER_UNSUPPORTED` | `CLIENTST0R_PROPOSED_FEATURES` does not name `security_findings_v1` (0.189), ClientSt0r's capabilities do not list it, or the peers file names no `capabilitiesUrl` |
| `PEER_UNREACHABLE` (503) | The capabilities document could not be read |
| `NO_CAPABILITY` (403) | Missing `security:view` or `computers:edit` |
| `PEER_REFUSED` (502) | ClientSt0r's answer was not usable or said refused |

Routes: `GET /api/v1/endpoints/{id}/security-share` (status and preview) and
`POST /api/v1/endpoints/{id}/security-share` (10 a minute). **No summary has been sent to a real ClientSt0r.**

## Diagnostics, fixes, launch links and handoffs from a ticket (0.158)

Contract revision 3 lets ClientSt0r ask for more from a ticket. Each one is a request made **for the technician the
ticket's technician is mapped to**, through the same path the console uses for the same thing, with that person's
access as it is now. Nothing runs, approves or opens because ClientSt0r asked.

- **Diagnostics.** ClientSt0r may ask for any read-only check in the Diagnostics catalog that takes no input (it is
  listed in `/capabilities`). It becomes an ordinary diagnostic run on the computer, requested by that technician, and
  counts against their rate limit. If the catalog refuses it (a computer that is not Windows, an agent that is too old
  or never enrolled, too many runs), ClientSt0r is told why. The result it receives has e-mail addresses, IP and MAC
  addresses, credentials, tokens and user paths taken out, and is cut to the size it asked for.
- **Fixes.** A fix that names an approved action ClientSt0r may propose becomes an ordinary request on the Actions tab,
  labelled as from ClientSt0r, awaiting approval on the approval signer exactly like any other. ClientSt0r is told when
  it is approved (only after the approvers' passkeys), when it runs and what the computer reported. Any other fix is a
  staff note on the computer for a technician to read; nothing runs from it.
- **Remote launch links.** ClientSt0r receives a link to the computer's page here, good for ten minutes and only for the
  technician it was made for, signed in to Rem0te. The link carries no password or RustDesk ID. Opening it shows the
  computer's page with a note naming the ticket; **Connect** there is the ordinary Connect, so the launch policy and any
  confirmation still apply, and the session it starts is recorded against the ticket. A view-only link is refused,
  because view-only is not enforced on this path. A **remote** pause refuses new links.
- **Handoffs.** A handoff is one staff note in the computer's History naming the ticket, with personal details taken
  out, and nothing else.
- **Computer summary.** ClientSt0r may read a computer's connectivity, agent, last restart, open alert counts (only
  for a technician who may see alerts) and patch summary, each with when it was last observed.

An **integration** pause refuses all of these, and holds the progress messages for diagnostics and fixes until it is
lifted. Every request is in the audit log by its ids, never its text. `INTEGRATION_REQUEST_SWEEP=off` stops the
progress messages and must never be set in production.

## Linking a ticket to a finding or the device state (0.173)

On a device's **Security** tab, *Tickets about this device* links a ticket the device already has to one of its
security findings or to its connectivity (online, reachable with the agent silent, offline). The ticket is either
a PSA ticket made with *Create ticket*, or a ClientSt0r request that reached this device over revision 3. Nothing
is sent anywhere, and nothing changes on the device.

A link keeps **stable ids and a time**, never text: the device id and the security control's id (the same pair the
public security API and the security webhooks use), or the device, plus the status observed and when it was
checked (a finding's last check, or the last check-in). No evidence, basis, fingerprint, title, name, host name,
ticket subject or reference is stored; the reference is read from the ticket's own row when the card shows it.

Each read says whether the device still reports what the ticket was opened for:

| Freshness | Meaning |
|---|---|
| Still the same | The finding (or state) is what it was, and the finding is within its control's freshness limit |
| Changed since linked | It now reports something else, shown with both states and their times |
| Not re-checked: unknown now | The finding is past its control's freshness limit. Never read as still failing, and never as fixed |
| No longer reported | The device has no such finding any more |

Who: reading needs *View computers* on the device. Linking and removing a link need *Create tickets* as well.
Another customer's device is not found. A link and its removal are audited (`TICKET_SUBJECT_LINKED`,
`TICKET_SUBJECT_UNLINKED`) with ids and closed values only. A removed link stays as history, and a device that
moves to another customer loses its links. The card is drawn only when the device has a ticket or a link, so a
Rem0te with no PSA connector and no ClientSt0r shows nothing.

Telling ClientSt0r about a link is proposed as revision 8 (P18,
[INTEGRATION_COORDINATION.md](../INTEGRATION_COORDINATION.md) §5E) and is not built.

## The contract, verified (0.173)

`apps/api/scripts/e2e-integration.mjs` checks the agreed contract property by property against a reference peer
on loopback (not ClientSt0r):

- **identity mapping**: a revoked organization or technician mapping refuses (403), and restored it accepts;
- **duplicate delivery**: every re-push of an event after a lost acknowledgement is byte-identical, so the peer's
  `event_id` de-duplication is safe;
- **failures and retries**: refused pushes are retried with backoff until acknowledged. From 0.186, a `401` or `403`
  from the peer is permanent and never retried. Before every push and retry the worker checks again that the
  peer, the organization mapping, the device's business and the requester still hold. A pause holds the event,
  and anything else withholds it for good (`INTEGRATION_EVENT_WITHHELD`), so a moved device's events never reach
  either business's organization (`e2e-security-audit-0186.mjs`);
- **revocation**: a request key removed from the peers file refuses (401) after the restart that loads it;
- **resync**: after a receiver outage, what the peer pulls by polling equals what is pushed once it is back.

Running the same against a real ClientSt0r on a scratch stack is `cs.contract-live-peer` (not started): it needs
a ClientSt0r checkout beside Rem0te and the owner's consent, because these sessions never call a real ClientSt0r.

## Which business a request is for

The binding is `(peer, organization_id) → business`, one to one, created here by a Platform Admin with step-up.
A ClientSt0r serving several customers is **one peer with one organization per customer**; every request names its
`organization_id`, and computers are named by `rem0te_endpoint_id`, never by name, so two customers' `FRONTDESK`
PCs never meet. `GET /capabilities` (contract revision 2) lists the calling peer's `organizations`, each with
`business_id`, `business_name` and the containment kinds in force (`paused`), so the peer can check the mapping.

## Examples and the version to build against

`docs/contracts/ticket-rmm-v1/examples/` holds real signed exchanges recorded from rem0te by
`e2e-ticket-workflow.mjs --write-examples`, with the TEST-ONLY keys that verify them;
`gen-integration-contracts.mjs --check` re-verifies every one in CI. ClientSt0r should build against revision 2,
rem0te 0.30.0.

The schemas, fixtures and examples are in the [contract](contracts/ticket-rmm-v1/README.md).

### Proposal status as signed events, built and switched off (0.295, §302; proposal P28)

While `CLIENTST0R_PROPOSED_FEATURES` names `proposal_events_v1` and the peer's signed capabilities list it, every
recent proposal that peer made gets signed `proposal.*` events (`rem0te-event-v1`, envelope `proposal_event`, its own
sequence from 1): `awaiting_approval`, `approved`, `scheduled` (approved for a later window), `dispatched`,
`succeeded`, `failed`, `rejected`, `canceled`, `expired`, `not_executed`, `unknown`, and after a success the
monitor's final verdict, `verified` or `unresolved` (a finished action is never "fixed" on its own). Each step is
written once. The event carries the proposal view plus `alert_id`, `scheduled_for` and `verification`. Gap fill:
`GET /api/integration/v1/action-proposals/{job_id}/events?after=` (delegated `actions:read`, as polling; a 404 for a
peer without the feature). Polling `GET /action-proposals/{job_id}` is unchanged. The events report rem0te's
decisions; they approve, schedule or run nothing.

## Proposed features are switched off on this server (0.189)

The features rem0te built ahead of an agreement — `device_timeline_v1` (the device page's AI summary),
`ticket_create_request_v1` (Create ticket in ClientSt0r), `security_findings_v1` (sharing a device's security
summary), `device_identity_v1` (0.282, device identifiers in the computer summary) and `actions_r8_v1` (0.293, the
six more proposable actions above) — are each active only when **both**:

- this server's `CLIENTST0R_PROPOSED_FEATURES` names it (in `/etc/reboot-remote/api.env`, comma-separated, exact
  names; absent means none, and any other word is ignored); and
- ClientSt0r's signed capabilities document lists it.

With the switch off, rem0te does not ask the peer for its capabilities for that feature and sends nothing; the
card says the feature is switched off on this server (`PEER_UNSUPPORTED`). A peer that advertises a proposal, or a
feature rem0te does not know, changes nothing on its own. Switch one on only once ClientSt0r has shipped it, then
restart the API. It is not a console setting, for the same reason `MSA_GRANTS` is not. The proposal is P19 in
`INTEGRATION_COORDINATION.md` §12A.

From 0.289 a fourth, `inventory_snapshots_v1` (P24, below), follows the same rule.

## Inventory snapshots for ClientSt0r (0.289, proposed P24, off by default)

**Status: rem0te side built behind P19 in 0.289; P24 is NOT AGREED by ClientSt0r; off unless both switches are on.**
Proposal P24 (`INTEGRATION_COORDINATION.md` §12F) lets ClientSt0r count a customer's managed computers itself from
signed facts: rem0te states what each computer is (inventory state, class, platform, retirement and replacement,
billing exclusion), ClientSt0r decides what is billable, at what price. Rem0te never sends a price, an eligibility
verdict or an invoice figure.

It is active only when `CLIENTST0R_PROPOSED_FEATURES` names `inventory_snapshots_v1` **and** ClientSt0r's signed
capabilities list it. Then, and only then:

- rem0te's `/capabilities` carries `proposed_features: ["inventory_snapshots_v1"]` (`contract_revision` stays 3);
- `GET /api/integration/v1/inventory/snapshots?organization_id=&after=` lists the organization's snapshots, oldest
  first, 100 a page (`snapshot_id`, `taken_at`, `trigger`, `rule_version`, `stale_after_days`, `member_count`,
  `counts`, `digest`), and `GET /api/integration/v1/inventory/snapshots/{snapshot_id}?organization_id=&cursor=`
  returns one snapshot's members, 500 a page, in id order;
- each snapshot taken afterwards (the daily one at 00:00 UTC and any taken on request under Reports → Inventory
  counts) becomes one signed `inventory.snapshot_taken` event on the organization's own sequence, sent to the
  peer's events URL; `GET /api/integration/v1/inventory/events?organization_id=&after=` returns the stored, signed
  events after a sequence.

Each request is signed as every ticket-rmm-v1 request is and carries a single-use delegation token with scope
`inventory:read` for a mapped technician who sees **every** computer of the business (a Business Owner, or a
technician assigned to the whole business); its `organization_id` must be the token's. Another business's
snapshot is 404. An `integration` pause refuses the reads (403 `CONTAINED`). Every 200 answer is signed by rem0te
(`rem0te-key-id: rem0te/<kid>`, `rem0te-response-signature` = Ed25519 over `rem0te-http-resp-v1`, the request's
nonce and the sha256 of the body), with the same integration key the events use; verify it with a key from
`/capabilities.signing_keys`.

A member is P24's sixteen fields and nothing else: `rem0te_endpoint_id`, `site_id`, `platform`, `os {caption,
build}`, `device_class`, `agent {type, version}`, `enrolment`, `connectivity`, `inventory_state`,
`last_check_in_at`, `retired_at`, `retired_reason`, `replaced_by`, `replaces`, `exclusion`, `serial_present`. No
name, hostname, address, user, serial or note. `digest` is the sha256 of ticket-rmm-v1's canonical JSON (keys
sorted, no whitespace) of the members ordered by `rem0te_endpoint_id`, so a reader re-computes it from the pages it
read. `rule_version` (`1.p24-1`) names rem0te's counting rules and the peer mapping; a re-enrolled computer is one
member, a re-imaged one replaced by a newer one is a retired member with `replaced_by`, and a retired one stays
listed with its reason. The console's own snapshot digest (Reports → Inventory counts, `/pub/v1`) is over
rem0te's stored member form and differs from the P24 digest; both are written once with the snapshot.

Proved against a loopback reference peer only (`apps/api/scripts/e2e-inventory-peer.mjs`); no real ClientSt0r has
read it. Agit8or Connect's `msp-endpoint-inventory/1` (K5) is a separate, later release that needs upstream work.

## Period summaries and summary groups (0.296, proposed, off)

rem0te's side of proposals P32 (`period_summary_v1`) and P33 (`summary_assets_v1`) is built and **switched off**.
Each works only when `CLIENTST0R_PROPOSED_FEATURES` names it and ClientSt0r's signed capabilities list it; neither
is agreed. With P32 on, ClientSt0r can read `GET /api/integration/v1/organizations/{organization_id}/period-summary`
(the business's period summary, the same figures as Reports, for a technician who sees the whole business; device
counts from its inventory snapshot) and `GET /api/integration/v1/computers/{id}/changes` (a computer's change
history, with names, hostnames, serials and addresses left out). Both answers are signed. With P33 on, the computer
summary adds hardware, warranty, backup (only for a technician who may view backups; never a restore claim) and a
protection reference. Off, both routes are 404 and the summary is unchanged. Details: `INTEGRATION_COORDINATION.md`
§12N–12O.

## Revision status

| Revision | State |
|---|---|
| 2 | Built (0.30). A revision 2 peer keeps working unchanged |
| 3 (P1–P10: capabilities list and diagnostic catalog, diagnostic requests and events, fix referrals and events, remote launch, handoff notes, `Idempotency-Key`, device health summary) | **Current** (0.158): what `/capabilities.contract_revision` reports. Agreed by ClientSt0r on 2026-11-11; built on rem0te's side, with ClientSt0r's P10 note (agent version and `observed_at` per group). Proved against a loopback peer, not yet against ClientSt0r. ClientSt0r's signed remote-session events (P6, its R6) are not part of revision 3 and are not built (roadmap `cs.remote-session-events`) |
| 4 (P11–P12: the device page's AI summary through ClientSt0r) | **Proposed, not agreed.** Rem0te's side built behind `device_timeline_v1` (0.34) |
| 5 (P13–P15: agent-silent alerts, tray support requests; P26: ten more alert kinds and evidence) | **Proposed, not agreed.** Rem0te's side of the alert kinds and evidence built behind `alert_events_r5` and the peer's declared `contract_revision` 5 (0.294; roadmap `cs.revision5-events`, `cs.alert-evidence-peer`); tray support requests not built |
| 6 (P16: Create ticket in ClientSt0r) | **Proposed, not agreed.** Rem0te's side built behind `ticket_create_request_v1` (0.48; roadmap `cs.ticket-create-agreed`) |
| 7 (P17: a device's security summary) | **Proposed, not agreed** (0.154). Rem0te's side built behind `security_findings_v1` (roadmap `cs.security-peer`) |
| 8 (P18: ticket links for findings and device state) | **Proposed, not agreed** (0.173). The local half is built; nothing is sent (roadmap `cs.ticket-links-peer`) |
| — (P24: signed inventory snapshots, feature `inventory_snapshots_v1`) | **Proposed, not agreed** (0.278.1). Rem0te's side built behind P19 (0.289), off by default; no revision number until agreed (roadmap `cs.billable-inventory-peer`) |

ClientSt0r also sent fourteen requests (R2–R16): how a peer handles fields from a newer revision, a
technician-mapping probe, no pause reason in `CONTAINED` bodies, proposal-status events, more ticket-proposable
actions, ticket state back, longer retry of a restarting gateway, structured alert metrics, diagnostics without
AI, maintenance windows, account and software reads. Only R11, the longer retry, is built (0.154); none of the
others is agreed or built. ClientSt0r reports revision 2 released since 3.17.664 and its own two-application CI at
141 passed, 0 failed against Rem0te 0.68.0 (2026-11-19); Rem0te has not reproduced that run. Its later proposals
(CR-1 to CR-3, CX-1 to CX-10, SR-27, SR-33) are recorded, not agreed, except CX-4 and CX-5, which Rem0te adopted
as wording in 0.173. Every pending change, with its status and roadmap id, is in one table:
[INTEGRATION_COORDINATION.md](../INTEGRATION_COORDINATION.md) §12. The full record is §6, §8, §9, §9A and §9B there.

