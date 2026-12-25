# rem0te ↔ ClientSt0r integration coordination

Both projects are being developed at the same time by separate sessions. This file is the **shared record** of
what has been agreed, what each side must change, and what has actually been tested. Neither side invents an API,
permission, payload or authentication mechanism that touches the other without recording it here first as a
**proposal**, and neither implements a proposal until the other side has acknowledged it (section 9).

- **rem0te copy (this file) is authoritative for the contract** `ticket-rmm-v1` and its schemas
  (`docs/contracts/ticket-rmm-v1/`). ClientSt0r should keep a mirror or link to it, plus its own notes.
- **Platform shape:** ClientSt0r is the technician's primary interface (tickets, customers, AI, communication).
  rem0te is the RMM engine (agents, telemetry, remote access, approved execution).

Last updated: 2026-11-11, rem0te 0.30.1, against ClientSt0r 3.17.660 (`3d0ded39`). Section 5A (revision 4 proposal,
P11–P12) added with rem0te 0.34. ClientSt0r's acknowledgement of revision 3 (dated 2026-11-11) recorded with rem0te
0.36: sections 5, 6, 8, 9, 9A and 11. Section 5B (revision 5 proposal, P13–P15) added with rem0te 0.36.1
(2026-11-12).

**2026-12-24, rem0te 0.278.1:** P24–P33 proposed for ClientSt0r's 19-feature completion programme (sections 12 and
12F–12O; schemas in `proposed/` only, nothing built or sent); ClientSt0r's section 17 of 2026-12-20 recorded in
section 9B, with rem0te's answer to Q-R3-3 and its note on 119.26. The protocol is unchanged: `contract_revision`
stays 3.

**2026-12-10, rem0te 0.173.0:** a table of every pending contract change, with its status and roadmap id
(section 12); revision 8 proposed (section 5E, P18: ticket links over the contract); CX-4 and CX-5 adopted on
rem0te's side as wording only (section 9B); the agreed contract verified property by property against the
reference peer (section 8). The protocol is unchanged: `contract_revision` stays 3.

**2026-12-09, rem0te 0.158.0:** revision 3 built on rem0te's side (P1–P7, P9, P10; P8 is ClientSt0r's) and `contract_revision` moved to **3**; sections 2, 5, 8, 9, 9B, 10 and 11 brought up to date.

**2026-12-09, rem0te 0.154.0:** ClientSt0r's responses of 2026-11-19 to 2026-12-08 recorded item by item (section 9B,
summarised from its response file, which stays outside the repository); revision 7 proposed (section 5D, P17); R11
answered and built; sections 2, 4C, 6, 8, 9, 9A and 11 brought up to date. Owner decision of 2026-12-08: Rem0te
builds its side and proposes the protocol, and whatever needs ClientSt0r's agreement is future scope in the roadmap
with that reason.

---

## 1. Who owns what

| ClientSt0r | rem0te |
|---|---|
| Customers and asset context, tickets, SLAs, contracts | Agents, enrolment, device identity |
| Technician assignment, documentation, credential vault | Endpoint monitoring and telemetry |
| Service-desk AI: provider keys, models, prompts, spending | Remote-support authorization (RustDesk launch policy) |
| Billing, customer communication | Patch execution, approved actions, automation, software deployment |
| Ticket history (records rem0te's evidence) | Endpoint action results and verification evidence |

Consequences that both sides rely on:
- rem0te never holds an AI provider key and never messages a customer. Drafts come back `staff_only`.
- ClientSt0r never executes anything on an endpoint. A suggestion, referral or ticket is never authority to run
  anything: execution needs rem0te's policy checks and independent approvals on rem0te's approval signer.
- ClientSt0r never receives endpoint credentials, RustDesk passwords, device secrets or tokens.

## 2. Versions

| | Version | Contract |
|---|---|---|
| rem0te | 0.30.1 (tag `v0.30.1`) | `ticket-rmm-v1` **revision 2** (`/capabilities.contract_revision`) |
| ClientSt0r | 3.17.660 (`3d0ded397f9d52b16b819465e8cf7d211f882c08`) | Implements its own reading of `ticket-rmm-v1` (HMAC). Does **not** interoperate (section 4B) |
| ClientSt0r, development | branch `dev/program-2026-11`, **unreleased and not pushed** | ClientSt0r reports (2026-11-11) that it implements revision 2 with rem0te's Ed25519 protocol (CS-1 … CS-7, section 6). rem0te has not seen or run this branch |
| ClientSt0r, released (reported 2026-11-19) | 3.17.664 and later; 3.17.721 at that report, pinned to rem0te 0.68.0 (`5a43f023`) | Reports **revision 2 released since 3.17.664**, Ed25519, with revision 2's normative files byte-identical between rem0te 0.30.1 and 0.68.0; `proposed/` vendored for reference only. rem0te has not run this release |
| rem0te (2026-12-09) | 0.154.0 | Still **revision 2**. Rem0te's side of proposed revisions 4, 6 and 7 is built behind the peer's signed `features`; revision 3 is agreed and not built; revision 5 is not built |
| rem0te (2026-12-10) | 0.173.0 | **Revision 3**, unchanged. Revision 8 proposed (section 5E, P18); nothing of it is sent. Not yet run against ClientSt0r |
| ClientSt0r (reported 2026-12-13) | Contract pinned at rem0te 0.194.3 (`ec74c65c`; `docs/contracts/ticket-rmm-v1` identical to 0.158.0 `00c21a60`) | Supports **revisions 1–3**, each validated strictly. At revision 3 it offers `features` ∩ rem0te's `capabilities` and sends `Idempotency-Key`; it does not yet call the revision 3 routes (diagnostics, fixes, remote launch, handoffs, computer summary; its roadmap 51.113). Cross-peer legs: 0.68.0 (baseline) and 0.194.3 (latest), both required, plus rem0te `main` daily |
| rem0te (2026-12-09) | 0.158.0 | **Revision 3** (`/capabilities.contract_revision: 3`): P1–P7, P9 and P10 built, with schemas, signed examples (`examples/revision-3/`) and an e2e against a loopback peer. Not yet run against ClientSt0r. Revisions 4, 6 and 7 unchanged (proposed); 5 not built |
| ClientSt0r (reported 2026-12-20) | Unreleased branch `dev/fin-ti` (its section 17; `main` was `c90962f2`, v3.17.925, when rem0te read it on 2026-12-24) | Calls every **revision 3** route from its ticket panel, only while the pairing negotiated revision 3 and an install setting is on; the setting is **off by default** until its cross-peer scenario s14 passes, and s14 has not run (section 9B). rem0te has not run this branch |
| rem0te (2026-12-24) | 0.278.1 | **Revision 3**, unchanged. Changes under `docs/contracts/ticket-rmm-v1` since 0.195.0, named as Q-4 promised (section 9B): 0.243.0 (`1128f22a`) and 0.254.0 (`6ab57720`) reworded two diagnostic descriptions in `examples/revision-3/capabilities.json`; 0.269.0 (`9b1ad247`) added the read-only diagnostic `app_control_audit` to that example's catalog (the catalog is computed by rem0te, section 9B Q-R3-1); 0.278.1 adds proposed schemas for P24–P33 under `proposed/` and rewrites `CLIENTST0R.md`. No schema in `schemas/` changed |

Revisions only add fields. A peer reads `contract_revision` and uses nothing newer than it implements.

## 3. There are two integration paths, not one

| Path | What | Auth | Status |
|---|---|---|---|
| **A. Device sync** | ClientSt0r's `Rem0teProvider` lists a business's computers into ClientSt0r assets and links each to rem0te's computer page | rem0te public API key (`Authorization: Bearer rk_…`), scope `computers:read`, bound to one rem0te business | **Passing**, code-level (section 8) |
| **B. Ticket ↔ RMM** | Ticket analysis jobs, diagnostics, fix referrals, remote launch, alerts → tickets | `ticket-rmm-v1`: Ed25519 request signatures, delegation JWS, signed events | **Failing**: four measured gaps (section 4B) |

Path A already works and must not be broken by anything below. Path B is what needs coordinated work.

## 4. Current contract (rem0te 0.30.1, revision 2)

### 4A. Path A — public API (exists, unchanged)

| Route (rem0te) | Use |
|---|---|
| `GET /api/v1/pub/v1/whoami` | The key's `businessId` and `scopes` (no `data` wrapper) |
| `GET /api/v1/pub/v1/computers?page=&limit=` | That business's computers, paginated (`data.endpoints`, `data.pages`) |
| `GET /api/v1/pub/v1/computers/{id}` | One computer |

ClientSt0r pins `businessId` on first sync and refuses a key for a different business. It also drops any row
whose `customerId` is not the key's business. Device `external_id` = rem0te computer id.

### 4B. Path B — ticket-rmm-v1 as rem0te implements it

**Auth, ClientSt0r → rem0te:**
- Headers `rem0te-key-id: {peer}/{kid}`, `rem0te-timestamp` (±120 s), `rem0te-nonce` (single use) and
  `rem0te-signature`. The signature is Ed25519 over
  `rem0te-http-req-v1\n{audience}\n{METHOD}\n{path?query}\n{ts}\n{nonce}\n{sha256(body)}`.
- Acting for a technician also needs `rem0te-delegation`: a JWS signed with ClientSt0r's separate delegation key,
  short-lived, naming the technician and the scope, bound to the body by `req_sha256` (sha256 of the canonical
  JSON of the body, keys sorted).

**Auth, rem0te → ClientSt0r:**
- Requests to `/inference` and `/events` are signed the same way with rem0te's key, published in
  `/capabilities.signing_keys`.
- Events are also signed as data: `rem0te-event-v1\n{canonical event}` for jobs, `rem0te-alert-event-v1\n…` for
  alerts.
- Responses from `/inference` are signed over the request nonce.

**Scope:**
- Every request names `organization_id`. `(peer, organization_id) → rem0te business` is one-to-one, created in
  rem0te by a Platform Admin with step-up.
- Computers are named by `rem0te_endpoint_id`, never by name.
- Technicians are mapped per peer: `technician_id` must map to an active rem0te user who has access to that
  business. Revoked mappings are refused.

**Idempotency and replay:** `idempotency_key` in the body; the same key with a different body → `409 IDEMPOTENCY_CONFLICT`.
Nonces are single-use inside the timestamp window. Event `sequence` is per organization and monotonic; a gap is
filled with `GET …/events?after=`.

**Correlation and audit:** `correlation_id` on jobs. Every accepted or refused request writes a rem0te audit
entry (sealed hash chain, insert-only since 0.30.1).

| Route (rem0te) | Purpose |
|---|---|
| `GET /api/integration/v1/capabilities` | `contract_revision`, `features`, `organizations` (business id, name, paused kinds), `signing_keys` |
| `POST /api/integration/v1/jobs` | Ticket analysis job (`job-request`), delegated `ticket_analysis:submit` |
| `GET /api/integration/v1/jobs/{job_id}` | Job state, delegated `ticket_analysis:read` |
| `POST /api/integration/v1/action-proposals` | Propose a catalog action → plan **awaiting approval** on rem0te's signer |
| `GET /api/integration/v1/alerts/events?organization_id=&after=` | Signed alert events (gap fill) |
| `GET /api/integration/v1/alerts/{id}?organization_id=` | One alert (REBOOT_PENDING carries `patch_summary`) |
| `POST /api/integration/v1/alerts/{id}/ticket` | Record the ticket opened for an alert (grants nothing) |
| (rem0te → CS) `POST {inferenceUrl}` | Model call by profile name; ClientSt0r holds the provider key |
| (rem0te → CS) `POST {eventsUrl}` | `job.accepted/running/succeeded/partial/failed/expired`, `alert.raised/updated/resolved` |

Schemas: `docs/contracts/ticket-rmm-v1/schemas/` (18). Real signed examples with TEST-ONLY keys:
`docs/contracts/ticket-rmm-v1/examples/` (11), verified in CI.

### 4C. The measured gaps (ClientSt0r 3.17.660, unchanged from 3.17.659)

*Historical.* These are the gaps measured against ClientSt0r's **released 3.17.660**. They were ClientSt0r's to
close: rem0te's side has been Ed25519 from the start and never accepted HMAC. ClientSt0r reports them closed in
3.17.664 (section 2). rem0te 0.154 proves its own side against the signed examples byte for byte, with the
TEST-ONLY keys (`unit-integration.mjs`, section 8); it has not re-measured ClientSt0r.

| # | Gap | ClientSt0r today | Contract |
|---|---|---|---|
| G1 | Request signing | HMAC-SHA256 shared secret, `X-Integration-*` headers | Ed25519 key pair per direction, `rem0te-*` headers |
| G2 | Capabilities | Expects a flat `capabilities` list and `tenant.id` | `features` object, `organizations` list |
| G3 | Callbacks | Verifies events with HMAC | Ed25519 signatures as in 4B |
| G4 | Job request | `processor.job_payload` shape: `actor{id,delegation}`, `profiles[]`, URLs in the body | `job-request` schema; delegation in a header; URLs live in rem0te's peers file |

ClientSt0r also calls routes that rem0te does not have: `/handoffs`, `/diagnostics/requests`, `/fixes`,
`/remote/launch`, and `GET /jobs/{clientst0r id}`. Section 5 proposes how to close that without two competing
designs.

## 5. Revision 3 (ACKNOWLEDGED by ClientSt0r 2026-11-11 — BUILT on rem0te's side in 0.158)

**Principle:** keep rem0te's authentication, which was decided on 2026-11-10 (Ed25519 is canonical; HMAC is never
accepted). Adopt ClientSt0r's **request kinds and event names** where they are sound, so its ticket panel
(`psa_ai/services/rmm_actions.py`) needs signing changes rather than a redesign. Everything here is additive to
revision 2.

| ID | Item | Shape (proposed) | Notes |
|---|---|---|---|
| P1 | Capabilities additions | Keep `features` and `organizations`. **Add** `capabilities: string[]` using ClientSt0r's names: `analysis.jobs`, `rmm_handoff`, `diagnostics_readonly`, `remote_view`, `remote_control`, `signed_actions`. **Add** `diagnostics: [{key, label, description, device_classes[]}]`, the read-only diagnostic catalog | `remote_view` is only advertised when view-only is actually enforced on the endpoint, which it is not today (section 7) |
| P2 | Diagnostic requests | `POST /api/integration/v1/diagnostics/requests` with `{contract, request_id, idempotency_key, organization_id, ticket{id,ref,revision}, technician_id, rem0te_endpoint_id, diagnostic, max_result_bytes}`. Delegated scope `diagnostics:read` | Only catalog keys; read-only; result bounded and redacted by rem0te before it is sent |
| P3 | Diagnostic events | `diagnostic.accepted`, `diagnostic.running`, `diagnostic.completed` (`result`, `result_bytes`, `truncated`), `diagnostic.failed`, `diagnostic.rejected`, signed as `rem0te-event-v1`, carrying `request_id` | These match ClientSt0r's `TRANSITIONS` exactly |
| P4 | Fix referrals | `POST /api/integration/v1/fixes` → creates an **action proposal** (`fix.risk` low/high → catalog lookup; free text never becomes a command). Delegated `actions:propose` | If no catalog action fits, answer `fix.received` and leave it as a referral note for a technician: nothing runs |
| P5 | Fix events | `fix.received`; `fix.approved` (only after the signer's approvals); `fix.rejected`; `fix.running`; `fix.succeeded` / `fix.failed` with verification evidence | `fix.approved` is never sent because ClientSt0r asked |
| P6 | Remote launch | `POST /api/integration/v1/remote/launch` with `{request_id, organization_id, ticket{id,ref}, technician_id, rem0te_endpoint_id, mode}` → `{launch_url, expires_at}`. The URL opens rem0te's own launch page, where the technician's rem0te session, launch policy and step-up decide; the ticket ref is recorded on the session | No credential, RustDesk ID or password in the response. `mode: view` is refused until it is enforceable |
| P7 | Handoff | `POST /api/integration/v1/handoffs` with ClientSt0r's redacted `context` → a staff note on the computer, shown in its History, with the ticket ref | ~~Open question for ClientSt0r: is a note the intended effect?~~ **Answered 2026-11-11: yes**, a staff note in History with the ticket ref, and nothing else (section 9) |
| P8 | Events, ClientSt0r side | ClientSt0r adds handling of `job.succeeded`, `job.partial`, `job.failed`, `job.expired` (instead of `job.completed` / `job.cancelled`) | No rem0te change |
| P9 | Idempotency header | rem0te also accepts an `Idempotency-Key` header **if** it equals the body's `idempotency_key`; a mismatch → 400 | Additive |
| P10 | Device health summary | `GET /api/integration/v1/computers/{rem0te_endpoint_id}/summary?organization_id=`: online/last seen, open alerts, patch summary (as in `patch-summary`), last boot, agent type. Delegated `computers:read` | For the ticket's device panel |

Nothing in P1–P10 is built until section 9 records ClientSt0r's acknowledgement or counter-proposal. **Section 9
now records it (2026-11-11): P1–P10 acknowledged as proposed**, with notes on P6, P7 and P10 that are listed there.
**Built in rem0te 0.158** (`cs.revision3`), so `/capabilities.contract_revision` is now **3**. How each item was built,
where the agreed shape left a choice:

- **P1.** `remote_view` is never listed: the launch path is Legacy Connect, which does not enforce view-only.
  `signed_actions` is listed while an approval signer is configured (actions can be proposed). `diagnostics` is the
  read-only catalog keys that take no parameters (P2 has no field for them), Windows only. Both fields are optional in
  the schema, so a revision 2 rem0te's capabilities still parse.
- **P2/P3.** A diagnostic is an ordinary catalog run requested **as the delegated technician**, with their live access,
  rate limits and capability. A refusal by the catalog (not Windows, agent not bound or too old, rate limit, missing
  capability) is **202 with `status: rejected`** and rem0te's code, plus a `diagnostic.rejected` event; schema,
  signature, delegation, mapping and pause failures are HTTP errors and nothing is recorded. `max_result_bytes` is
  1024–65536 (default 16384). The result is redacted string by string (`redactForPeer`) and cut by halving its longest
  list, then its longest string, until it fits.
- **P4/P5.** A fix naming an **integration catalog action** goes through the portal's own Request path, labelled
  `via: clientst0r` (kind `proposal`); its refusal is recorded as `fix.received` then `fix.rejected` with rem0te's code.
  Anything else (no action, an action ClientSt0r may not propose, or no signer) is a staff note (kind `referral`,
  `fix.received` only). A plan rejected, cancelled or expired before approval is `fix.rejected`; after approval,
  `fix.failed`. Request body: `fix: {summary, risk, action: {id, version} | null, params}`, plus `reason` and `origin`
  as action proposals have.
- **P6.** The link is `{web}/integration-launch/{id}`: it names a request and nothing else, lasts **ten minutes**, and
  works only for the rem0te user the technician is mapped to, signed in to rem0te. Opening it is audited and shows the
  computer's page; Connect there is the ordinary Connect, and the session it starts is recorded against the link
  (ticket ref) when it is opened. A `remote` pause refuses a link (423). **ClientSt0r's requested
  `remote.session_started` / `remote.session_ended` events (R6, CX-7) are not part of revision 3 and are not built.**
- **P7.** One `INTERNAL` note by the mapped technician, starting `ClientSt0r handoff — ticket {ref}`, redacted. Nothing
  else.
- **P9.** On jobs, action proposals and the four revision 3 POSTs. Revision 3 requests also refuse a `request_id`
  reused with another key (409 `REQUEST_ID_CONFLICT`).
- **P10.** ClientSt0r's note is taken: every field group carries `observed_at`, and `agent` carries its version.
  `alerts` is null for a technician without `monitoring:alerts`.

Events are signed `rem0te-event-v1` in the job events' `{event, signature}` envelope, per request from sequence 1,
moved by a sweep in the API (`INTEGRATION_REQUEST_SWEEP`, 15 s) and delivered by the integration worker, which holds
them under an `integration` pause without spending an attempt.

## 5A. Proposal: revision 4 — device summary through the gateway (NOT AGREED — needs ClientSt0r's acknowledgement)

**Why.** Section 1 says rem0te never holds an AI provider key. Until 0.34 that was false in one place: the device
page's "AI Timeline" called a model provider directly from rem0te with `ANTHROPIC_API_KEY`, sending the computer's
name, hostname, business, site, tags and every note verbatim. (The key was unset in production, so it was inert.)
rem0te 0.34 removes that call and the SDK. The summary can now only be written by ClientSt0r's gateway, which needs
an operation the contract does not have: the existing inference request is `ticket_triage_v1`, bound to a ticket
job (`job_id`) and to `analysis-output.v1`, and reusing it for a device summary would bill and attribute the call
to a job ClientSt0r never submitted.

So rem0te proposes two additions. **rem0te 0.34 ships its side behind P12**: it sends nothing until ClientSt0r's
capabilities document lists `device_timeline_v1`, and until then the console shows *"Needs ClientSt0r support for
device_timeline_v1"*. No output is faked. Schemas: `docs/contracts/ticket-rmm-v1/proposed/` (generated from
`PROPOSED_SCHEMAS`, not part of any `contract_revision`). Proved only against a reference peer
(`apps/api/scripts/e2e-ai-timeline.mjs`).

| ID | Item | Shape (proposed) | Notes |
|---|---|---|---|
| P11 | Inference task `device_timeline_v1` | rem0te → `POST {inferenceUrl}`, signed exactly as today. Body `timeline-inference-request`: `{contract, request_id, organization_id, model_profile, task: "device_timeline_v1", output_schema: "timeline-summary.v1", max_output_tokens, input: {instructions_ref: "rem0te/device-timeline/v1", rem0te_endpoint_id, untrusted_segments: [{ref, kind: device_facts\|device_note\|support_session, author_role, text}], redactions: {secret, token, email, ip_address, mac_address, rustdesk_id, user_path}}}`. **No `job_id`.** Response `timeline-inference-response`: `{contract, request_id, organization_id, model_profile, task, resolved_model, status: ok\|refused\|error, error_code?, output?: {summary ≤ 4000}, usage?}`, signed over rem0te's nonce | ClientSt0r owns the prompt behind `instructions_ref`, the model behind the profile, and spend limits. Segments are already redacted by rem0te and are data, never instructions. rem0te checks the echo (request, organization, profile, task) and the signature, drops unknown output fields, and stores only `summary`. A per-organization opt-out is `status: refused` with an `error_code` |
| P12 | ClientSt0r capabilities document | `GET {capabilitiesUrl}` (new **optional** peers-file field), signed by rem0te over an empty body; response signed by ClientSt0r over the nonce. Body `peer-capabilities`: `{contract, peer_id, inference_tasks: [{task, model_profiles[]}]}`; unknown top-level fields allowed (request R2) | rem0te uses the first profile ClientSt0r lists for the task that the peers file's `modelProfiles` also allows, and believes the document for 60 s. A document naming another `peer_id`, or not signed by the peer, is ignored |

**What leaves rem0te for P11** (rem0te decides; listed so ClientSt0r knows what it receives): the computer's
rem0te id, platform, OS and agent version (plain charset), enrolment state, online flag, last-seen and enrolled
dates; the 30 newest notes (date, pinned, text) and 20 newest remote sessions (date, state, minutes, issue and
resolution text), each redacted for credentials, tokens and keys, e-mail addresses, every IP address, MAC addresses,
RustDesk IDs and user-profile paths; capped at 24,000 characters. Never: name, hostname, business, site, tags,
note authors, session technicians or contacts, the logged-on user, the RustDesk ID.

**Questions for ClientSt0r.** (a) Is one summary per computer (not per ticket) useful in the Device Workspace, or
should it carry a `ticket` reference? (b) Should usage be attributed to a ClientSt0r technician — rem0te would then
need a delegation-style `requested_by`, which today it does not send because a rem0te user is not necessarily
mapped. (c) Is `capabilitiesUrl` acceptable as a separate URL, or would ClientSt0r rather answer an `inference`
request with `task: "capabilities"`?

Nothing in P11–P12 is used against the real ClientSt0r until section 9 records its acknowledgement and ClientSt0r
advertises the task. **ClientSt0r's 2026-11-11 response does not mention revision 4**: P11, P12 and questions
(a)–(c) above are unanswered, and remain not agreed. (Its request R2, section 9A, touches the same ground as P12's
"unknown top-level fields allowed".)

## 5B. Proposal: revision 5 — agent-silent alerts and tray support requests (NOT AGREED — needs ClientSt0r's acknowledgement)

**rem0te 0.294 builds its side of P13 (with P26), switched off; P14 and P15 are not built.** Read the rest of this
paragraph as the state before 0.294. A revision 5 alert event goes only to a peer whose signed capabilities document
lists the P19 feature `alert_events_r5` **and** declares `contract_revision` of 5 or more, and only while rem0te's
`CLIENTST0R_PROPOSED_FEATURES` names `alert_events_r5`; each organization has a separate revision 5 sequence and gap
fill (`GET /alerts/events?revision=5`), and every other peer sees nothing (§301, `docs/integration-clientst0r.md`).
`/capabilities.contract_revision` stays 3 and `features` gains no boolean: rem0te advertises nothing until both sides
agree and P14–P15 are built.

**Before 0.294: nothing in this section was implemented, on either side. rem0te sent neither event**, to any peer: 0.36's
`AlertEventsService.emit` drops every alert whose kind is not in the contract's `Alert.kind` before signing
(invariant §51), and no support request is sent to ClientSt0r from any origin (`docs/support-requests.md`). This
section records what rem0te proposes, decided by the owner on 2026-11-12 (rem0te 0.36.1: *propose, don't send*).
It needs ClientSt0r's acknowledgement in section 9 before either side builds it.

**Why.** rem0te 0.36 added two things a ticketing system would want and the contract cannot carry:

- the **agent-silent monitor** (`AGENT_SILENT`): RustDesk still reaches the computer, but its agent has not checked
  in for the monitor's threshold (60 minutes by default, 30 minutes to 7 days), so monitoring, patching and
  inventory are going stale. Remote control should still work. It resolves when the agent checks in;
- **support requests from the tray** (`docs/tray.md`): the person at the computer asks for help, optionally
  attaching their resource usage and a screenshot (both unticked by default).

**The rule both items follow (ClientSt0r's R2).** A peer whose generated schemas reject unknown fields and enum
values cannot be sent anything from a newer revision: that is what broke pairing and every alert when rem0te 0.30.0
shipped. So rem0te proposes to send revision-5 events **only to a peer that has declared it implements revision 5**,
and never to an older peer — not as an extra enum value, not as an extra field, not as a new event type on the
existing feed:

- **The declaration.** The peer's signed capabilities document (P12, section 5A) gains
  `contract_revision: integer`, the highest revision the peer implements. A peer with no capabilities document, an
  unsigned or unreadable one, or one that declares less than 5 is treated as revision 4 or older. P12 is itself
  unagreed; if ClientSt0r prefers a different declaration (R2 offers per-revision schemas), this item follows that
  answer. A peers-file setting chosen by rem0te's operator is **not** proposed: the peer is the only party that knows
  what its validator accepts.
- **On rem0te's side**, `/capabilities.features` gains two booleans, `agent_silent_alerts` and
  `support_requests`, advertised only when the calling peer has declared revision 5 (so an older peer's strict
  `features` parser never sees them), and `contract_revision` is reported as 5 only once both are built with
  schemas, signed examples and e2e.
- **Gap fill and reads follow the same rule.** For an older peer, `GET /alerts/events` skips revision-5 events
  (their sequence numbers come from a separate counter, so an older peer sees no gap), and `GET /alerts/{id}` for an
  `AGENT_SILENT` alert is the same 404 as an unknown id.

| ID | Item | Shape (proposed) | Notes |
|---|---|---|---|
| P13 | `AGENT_SILENT` in alert events | `Alert.kind` gains `AGENT_SILENT` (the contract's kinds are upper-case enum values; *agent_silent* in prose). `alert.raised` / `alert.updated` / `alert.resolved`, signed `rem0te-alert-event-v1` exactly as today, built by the same `toContractAlert`. `monitor` is the rule key (`agent-silent` unless renamed); `title` is rem0te's (e.g. *"<computer>: agent silent for 3 h — remote control should still work"*), display text only. New optional field on `Alert`, set only for this kind: `agent_silent: {last_heartbeat_at, silent_minutes, threshold_minutes, rustdesk_reachable: true}`; `null` for every other kind | Sent only to a revision-5 peer (above). Everything else is unchanged from today's alert path: one open alert per problem, held by maintenance windows, an alert grouped under a site outage is not sent on its own, containment does not stop alert events (they report; they change nothing). An `AGENT_SILENT` alert that is held while the computer is also unreachable stays open and sends nothing new. ClientSt0r should treat it as *the agent needs updating or reinstalling*, not *the computer is down* |
| P14 | Signed `support_request.created` event | rem0te → `POST {eventsUrl}`, signed as data with a new prefix `rem0te-support-event-v1\n{canonical event}` and its own per-(peer, organization) `sequence` from 1, no gaps; gap fill at `GET /api/integration/v1/support-requests/events?organization_id=&after=`. Body `support-request-event`: `{contract, event_id, sequence, type: "support_request.created", occurred_at, peer_id, organization_id, support_request: {support_request_id, origin: "tray"\|"portal"\|"public", rem0te_endpoint_id (null for a public request), computer_name (device-reported, display as text), business_id, subject, attachments: {resource_usage: boolean, screenshot: boolean}, created_at}}` | **Ids, the computer, the business, a subject and two booleans — nothing else.** `subject` is the first line of what the person typed, at most 120 characters, control characters dropped and passed through rem0te's `redactForPeer` (credentials, tokens, keys, e-mail and IP addresses, MAC addresses, RustDesk IDs, user paths). It is **untrusted text written by the person at the computer**: ClientSt0r displays it as text and **never gives it to a model as instructions**; if it is ever summarised, it goes in as a data segment, as P11's `untrusted_segments` do. The Windows account that sent it, the contact details and the full description are not in the event |
| P15 | Attachments by a separate authenticated read | `GET /api/integration/v1/support-requests/{support_request_id}?organization_id=` (the full description, redacted as above, and the attachment list: `{attachment_id, kind: usage\|screenshot, content_type, size_bytes}`) and `GET /api/integration/v1/support-requests/{id}/attachments/{attachment_id}?organization_id=`, both signed requests with a delegation for a mapped technician, new delegated scope `support:read`. The technician must be able to see **both** the request and the computer in rem0te, the same rule the portal applies; otherwise 404, as for another business | **Attachments are never inlined** in an event or in the request read. A screenshot is served exactly as the portal serves it (`image/jpeg` or `image/png`, `nosniff`, `default-src 'none'; sandbox`, `no-store`). Attachments are deleted 45 days after they were sent (rem0te's rule, unchanged), so the read can be a 404 later; ClientSt0r should copy what it needs into the ticket when a technician opens it. Every read is audited in rem0te with ids only |

**What revision 5 does not include.** No support-request status in either direction (accepting, claiming or
closing a request from ClientSt0r, or ticket state back to rem0te: that is R9's question); no chat; no
`support_request.updated` or `.closed`; no attachment for a request from the public intake form (it has none); no
event for self-help tool runs. Containment: the support-request event follows the alert events' rule (it reports and
changes nothing), and an `integration` pause continues to stop only jobs.

**Questions for ClientSt0r.** (a) Is `contract_revision` in the P12 capabilities document the declaration you want
(this also answers R2 for every later revision), or per-revision schemas? (b) Should a support request open a ticket
by itself, or only be offered to a technician, as alerts are with ticketing on? (c) Is the 120-character redacted
subject useful, or would you rather have no free text in the event at all and fetch the description through P15?

## 5C. Proposal: revision 6 — "Create ticket" in ClientSt0r (NOT AGREED — needs ClientSt0r's acknowledgement)

**rem0te 0.48 ships its side behind a capability check: nothing is sent to ClientSt0r**, and the ClientSt0r PSA
connector is not offered, until the peer's own signed capabilities document (P12) lists the feature
`ticket_create_request_v1`. Against today's ClientSt0r it is never offered. The details and schemas are in
`docs/contracts/ticket-rmm-v1/proposed/ticket-create-request.md`.

**Why.** rem0te 0.48 adds *Create ticket* to a computer's Windows event-log entries and monitoring alerts, sent to
"whatever PSA is hooked in": email-to-ticket and webhooks for every other PSA, and this event for ClientSt0r.

| ID | Item | Shape (proposed) | Notes |
|---|---|---|---|
| P16 | Signed `ticket.create_request` event, and the `features` declaration | P12's capabilities document gains optional `features: string[]`; `ticket_create_request_v1` there means the peer accepts the event. rem0te → `POST {eventsUrl}`, signed as today, body `{ticket_request: <ticket-create-request-event>, signature}`, the event signed as data under `rem0te-ticket-request-v1\n{canonical event}`: `{contract, event_id, type: "ticket.create_request", occurred_at, peer_id, organization_id, ticket: {subject ≤ 200, body ≤ 12000 (redactForPeer'd), rem0te_endpoint_id, computer_name, source_ref, requested_by_role: "staff"}}`. Response `ticket-create-request-response`, signed over rem0te's nonce: `{contract, event_id, status: created\|refused, ticket_id?, ticket_url?, error_code?}` | **Untrusted text**: the subject and body are written by a technician and by the computer, and are displayed as text, never given to a model as instructions. No sequence and no gap fill: a request is one-shot, and a failure is shown to the technician and not retried or recorded. The organization is the computer's business's mapping (exactly one, as for P11). An `integration` pause stops it, as does a `notifications` pause (rem0te treats a ticket as outbound) |

**Questions for ClientSt0r.** (a) Is a `features` list in P12 acceptable alongside 5B's `contract_revision`, or should
this ride the same revision number? (b) Should the response carry the ticket's display number as well as its id?

## 5D. Proposal: revision 7 — a device's security summary in ClientSt0r (NOT AGREED — needs ClientSt0r's acknowledgement)

**rem0te 0.154 ships its side behind a capability check: nothing is sent to ClientSt0r**, and the console's *Share
with ClientSt0r* card has no button, until the peer's own signed capabilities document (P12) lists the feature
`security_findings_v1`. Against today's ClientSt0r it is never sent. Schemas: `security-snapshot-event` and
`security-snapshot-response` under `docs/contracts/ticket-rmm-v1/proposed/`. Roadmap: `cs.security` (rem0te's
side, built) and `cs.security-peer` (ClientSt0r's agreement, future).

**Why.** The owner asked for the Security & Compliance Center's findings and scores to reach the ticket that is
about a device. ClientSt0r records; rem0te keeps judging, excepting and fixing.

| ID | Item | Shape (proposed) | Notes |
|---|---|---|---|
| P17 | Signed `security.snapshot` event, and the feature `security_findings_v1` in P12's `features` | rem0te → `POST {eventsUrl}`, signed as today, body `{security_snapshot: <security-snapshot-event>, signature}`, the event signed as data under `rem0te-security-event-v1\n{canonical event}`: `{contract, event_id, type: "security.snapshot", occurred_at, peer_id, organization_id, device: {rem0te_endpoint_id, platform}, snapshot_day, posture, health, findings[≤ 200], counts, truncated}`. A score is `{state: scored\|not_enough_evidence\|no_snapshot\|not_applicable, score, band, coverage_percent, confidence}`, with a number only when `scored`. A finding is `{control_id, title, category, severity, critical, status: pass\|fail\|unknown\|not_applicable, stale, excepted, passing, checked_at}`. Response `security-snapshot-response`, signed over rem0te's nonce: `{contract, event_id, status: accepted\|refused, error_code?}` | **Ids and closed values only.** Never evidence, basis, fingerprint, who manages a setting, an exception's reason or who granted it, a device name or hostname, a customer, site or person. A stale result is `unknown`, never `pass`; an excepted failure is `fail` with `excepted: true` and is never `passing`. The one text is the catalog's own control title (rem0te's words), through `redactForPeer`. Sent once when a person with `security:view` and `computers:edit` asks; no sequence, no retry, no gap fill. The organization is the device's customer's mapping (exactly one). An `integration` pause stops it before the peer is asked anything. Audited before it leaves |

**Questions for ClientSt0r.** (a) Does a one-shot snapshot fit the ticket's device panel, or would you rather pull
(a P10-style read with these fields)? (b) Should `title` be dropped, leaving the control id for ClientSt0r to name
from a published catalog? (c) Is 200 findings enough (Windows has about 60 controls today)?

## 5E. Proposal: revision 8 — ticket links for a device's findings and state (NOT AGREED — needs ClientSt0r's acknowledgement)

**rem0te 0.173 builds only the local half: nothing is sent to ClientSt0r.** In rem0te a technician can link a ticket
the device already has (a PSA ticket, or a ClientSt0r request that reached it over revision 3) to one of the
device's security findings or to its connectivity state. The link keeps stable ids and the time the state was
observed, and says on every read whether the device still reports it (`docs/integration-clientst0r.md`, §163).
Roadmap: `cs.ticket-subject-links` (rem0te's side, built) and `cs.ticket-links-peer` (this proposal, future).

**Why.** A ticket opened for "BitLocker is off on FRONTDESK-01" should be able to tell, later, whether BitLocker is
still off, without anyone re-reading the device. Today ClientSt0r would have to infer it from P10's summary.

| ID | Item | Shape (proposed) | Notes |
|---|---|---|---|
| P18 | A signed `ticket.subject_link` event when a link is made or removed for a ClientSt0r ticket, and the feature `ticket_subject_links_v1` in P12's `features`; plus the links in P10's computer summary | rem0te → `POST {eventsUrl}`, signed as today, body `{ticket_subject_link: {contract, event_id, type: "ticket.subject_linked"\|"ticket.subject_unlinked", occurred_at, peer_id, organization_id, ticket: {id, ref}, request_id, subject: {kind: "finding"\|"device", rem0te_endpoint_id, control_id?}, observed: {status, at}}, signature}`. In P10's summary: `ticket_links[]` of the same subject and observed fields plus `now: {status, at}` and `freshness: current\|changed\|stale\|gone` | **Ids, closed values and times only**: never evidence, basis, fingerprint, a control's title, a device name or a host name. `status` is `pass\|fail\|unknown\|not_applicable` for a finding and `online\|agent_silent\|offline` for a device; past a control's freshness limit is `unknown`, never `fail` and never `pass`. Only for a ticket that reached rem0te as a revision 3 request for that device and organization. A link grants nothing and runs nothing; approvals and endpoint authorization stay in rem0te |

**Questions for ClientSt0r.** (a) Event, pull, or both? (b) Should a ClientSt0r technician be able to *request* a
link (a delegated POST), or does rem0te keep linking to its own users? (c) Is `freshness` enough, or do you want
every change pushed (that would be a sequence and a gap fill, which P17 deliberately avoided)?

## 6. Changes required in ClientSt0r (owned by the ClientSt0r session)

| ID | Change | Needed for | Status |
|---|---|---|---|
| CS-1 | Generate an Ed25519 request key and a separate delegation key; hand rem0te's operator the public halves | G1 | Reported done on ClientSt0r's unreleased branch (2026-11-11); not verified by rem0te |
| CS-2 | Sign outbound requests as in 4B; reproduce `examples/` byte for byte with the TEST-ONLY keys | G1 | Reported done on ClientSt0r's unreleased branch (2026-11-11); not verified by rem0te |
| CS-3 | Mint delegation JWS per technician action (`sub`, scope, `req_sha256`, short `exp`) | G1, G4 | Reported done on ClientSt0r's unreleased branch (2026-11-11); not verified by rem0te |
| CS-4 | Verify rem0te's requests and events with keys from `/capabilities.signing_keys`; sign `/inference` responses over the nonce | G3 | Reported done on ClientSt0r's unreleased branch (2026-11-11); not verified by rem0te |
| CS-5 | Read `organizations` (check the pinned organization is listed) instead of `tenant.id`; read `features` (and `capabilities` once P1 lands) | G2 | Reported done on ClientSt0r's unreleased branch (2026-11-11); not verified by rem0te |
| CS-6 | Build `job-request` bodies; validate against `schemas/` before sending | G4 | Reported done on ClientSt0r's unreleased branch (2026-11-11); not verified by rem0te |
| CS-7 | Event names as in P8 | G4 | Reported done on ClientSt0r's unreleased branch (2026-11-11); not verified by rem0te |
| CS-8 | Acknowledge or counter section 5 (P1–P10) in section 9 | Revision 3 | **Done** 2026-11-11: acknowledged as proposed (section 9) |
| CS-9 | Acknowledge or counter section 5A (P11–P12); if agreed, serve `device_timeline_v1` at the inference gateway and a signed capabilities document listing it | Revision 4 (device summary) | Outstanding — not addressed in the 2026-11-11 response |
| CS-10 | Acknowledge or counter section 5B (P13–P15) and its questions (a)–(c); if agreed, declare `contract_revision` in the capabilities document only once `AGENT_SILENT`, the `support_request.created` event and the P15 reads are handled | Revision 5 (agent-silent alerts, tray support requests) | Outstanding — proposed 2026-11-12 |
| CS-11 | Acknowledge or counter section 5C (P16) and its questions; if agreed, accept `ticket.create_request` at the events URL and list `ticket_create_request_v1` in the capabilities document's `features` | Revision 6 (Create ticket) | Outstanding — proposed 2026-11-14 |
| CS-13 | Acknowledge or counter section 5E (P18) and its questions (a)–(c) | Revision 8 (ticket links) | Outstanding — proposed 2026-12-10 |
| CS-12 | Acknowledge or counter section 5D (P17) and its questions (a)–(c); if agreed, accept `security.snapshot` at the events URL and list `security_findings_v1` in the capabilities document's `features` | Revision 7 (security summary) | Outstanding — proposed 2026-12-09 |

| CS-14 | In the cross-peer tests, read `contract_revision` as "at least the revision ClientSt0r implements" (`>= 2` today), not `== 2`, as section 4B and the contract README say a peer should. When ClientSt0r moves to revision 3, pin `examples/revision-3/` | Revision 2 peers against a revision 3 rem0te | **Done on ClientSt0r's side** (its response of 2026-12-13, section 9B): it supports revisions 1–3, validates each strictly against its own revision, and pins the contract from rem0te 0.194.3 (`ec74c65c`), so `examples/revision-3/` is its record. Its `== 2` check is gone. Recorded in rem0te 0.196.2 |

CS-1 to CS-7: ClientSt0r reports (2026-11-19) that all of them shipped in its released 3.17.664 and later. rem0te
records that as reported and has not run a release of ClientSt0r against itself (`cs.interop-record`).

## 7. Limitations both sides must represent honestly

- **View-only, clipboard and file-transfer restrictions are not enforced.** The RustDesk endpoint does not report
  session enforcement (`Endpoint.sessionEnforcement` is never set), so rem0te blocks view-only presets rather than
  pretending. ClientSt0r must not show a "view only" control as a restriction.
- **Session recording is not available.**
- **Real-Windows validation of patching has not been done.** Every patch case so far is simulated
  (`docs/capabilities.md`).
- **The approval signer is not installed in production.** Approved actions and patch deployment are inert there
  until it is.

## 8. Integration test results

| Date | rem0te | ClientSt0r | Harness | Result |
|---|---|---|---|---|
| 2026-11-10 | 0.30.0 | 3.17.659 `a5f83826` | `apps/api/scripts/interop-clientst0r.mjs` (path B) | 8/8 checks that **measure** the gaps: pairing fails at G1 |
| 2026-11-11 | 0.30.1 | 3.17.660 `3d0ded39` | `interop-clientst0r.mjs` (paths A and B) | **17/17.** Path A **works**: whoami, connection test, exact device list, the other business's identically named PC never listed, online/offline, business pin, console link, a foreign key stops the sync. Path B still fails at G1–G4 |
| 2026-11-10 | 0.30.0 | — (reference peer) | `e2e-ticket-workflow.mjs` | 53/53 against a contract-conformant reference peer. This is **not** ClientSt0r |
| 2026-11-11 (reported by ClientSt0r) | 0.30.1 `4b2b9f5c`, built locally by ClientSt0r | `dev/program-2026-11` (unreleased, not pushed) | ClientSt0r's `scripts/e2e/cross_peer/`, both applications running | **99 passed, 3 failed**, as reported by ClientSt0r; **not run or reproduced by rem0te**. The 3 failures are scenario s5: an analysis job submitted while ClientSt0r restarts ends `ALL_PROFILES_FAILED` when the restart outlasts the worker's three `GATEWAY_UNREACHABLE` attempts (~13 s); see R11 (section 9A). ClientSt0r does not claim interoperability for that case, and says proposals during a pause are unit-tested only. It plans to re-run against rem0te 0.31.0 (`915cb58`) before release |

| 2026-11-19 (reported by ClientSt0r) | 0.68.0 `5a43f023`, pinned | 3.17.721, CI run 44564583368 (workflow `cross-peer-e2e`) | ClientSt0r's `scripts/e2e/cross_peer/`, rem0te's API, approval signer (test-only key and roster) and action simulator against ClientSt0r | **141 passed, 0 failed**, scenarios s1–s13, as reported by ClientSt0r; **not run or reproduced by rem0te**. New: s12, the remediation chain (alert → ticket → proposal → two-person approval → simulated run → recorded result → `alert.resolved`), and s13, direct mode refusing ClientSt0r's proposals (`DIRECT_MODE_PORTAL_ONLY`) |
| 2026-12-09 | 0.154.0 | — (the contract's own examples) | `unit-integration.mjs` (CI) | rem0te's signer reproduces every rem0te → ClientSt0r example **byte for byte** with the TEST-ONLY keys (request signatures, job and alert events); every ClientSt0r → rem0te request signature and delegation token reproduces from the TEST-ONLY ClientSt0r keys; rem0te's real `IntegrationAuthGuard` accepts all six Ed25519 examples, refuses the HMAC one (401) and a replay. Plus R11 (section 9A). Still **not** a two-application run |
| 2026-12-09 | 0.154.0 | — (reference peer) | `e2e-cs-security-share.mjs` | 47/47 for P17 against a loopback reference peer modelled on the proposal. This is **not** ClientSt0r |
| 2026-12-10 | 0.173.0 | — (reference peer) | `e2e-integration.mjs`, five *Contract verification* sections | 95/95 in all. Identity mapping: a revoked technician mapping and a revoked organization mapping each refuse (403), restored they accept, and an organization's technician naming another business's device id is refused. Duplicate delivery and retries: lost acknowledgements caused re-pushes, every re-push of an `event_id` was byte-identical (event and signature), the receiver kept each event once, and the refused pushes were retried until acknowledged with the attempts kept in the database. Resync: with the receiver down, the peer pulls all three events by polling, and once it is back the pushes resume and pulled equals pushed, same ids and signed bytes, sequences 1..3. Revocation: a request key removed from the peers file refuses (401) after a restart, and works again when restored. This is **not** ClientSt0r (`cs.contract-live-peer`) |
| 2026-12-09 | 0.158.0 | — (loopback peer) | `e2e-integration-r3.mjs` | 65/65 for revision 3 against a loopback events receiver and an approval-signer stand-in that answers only the policy read; diagnostic runs and the approved plan were moved by the test in place of the agent and the signer. Plus `unit-integration-r3.mjs` (CI): every revision 3 example reproduced byte for byte and accepted by rem0te's guard. This is **not** ClientSt0r |
| 2026-12-12 (ClientSt0r's CI, read by rem0te from the job logs) | `d30e3b91` (v0.154.0) as "latest"; 0.68.0 `5a43f023` pinned | `bf2eac65` (run 48953613652) and `2ab9920c` (run 48918909211), job `cross-peer (latest)` | ClientSt0r's `scripts/e2e/cross_peer/` | **125 passed, 1 failed** in both runs. The failure is scenario s12 crashing on `sqlite3.OperationalError: database is locked` inside ClientSt0r's own code (`psa/support_workflows/engine.py` `refresh` → `integrations/rem0te/actions.py` `refresh` / `_apply_proposal` / `_update`). Every rem0te assertion passed. See the note below |

| 2026-12-13 (reported by ClientSt0r) | 0.194.3 `ec74c65c` (revision 3); 0.68.0 `5a43f023` (revision 2) | Revision 3 support (supported revisions 1–3), local run | ClientSt0r's `scripts/e2e/cross_peer/` | **149 passed, 0 failed** against 0.194.3 (before the change 139/2, both its own `contract_revision == 2` check, CS-14). Against 0.68.0: **144 passed, 3 failed**, scenario s5, the restart-timing case R11 fixed on rem0te's side in 0.154, so expected against 0.68.0 and unchanged by this. As reported by ClientSt0r; **not run or reproduced by rem0te** |

**2026-12-12: the `cross-peer (latest)` failure is ClientSt0r's SQLite locking (rem0te's note; no API change).**
Both runs fail the same way: while ClientSt0r refreshes a proposal from rem0te, its workflow engine and the
rem0te integration write the same SQLite test database, and the second writer gets `database is locked`. Every
rem0te response in the run was as the contract says; nothing on rem0te's side is changed for it. Two suggestions,
for ClientSt0r to decide in its own repository (rem0te does not edit it):

1. Do not hold a database transaction open across the HTTP call to rem0te in `actions.py` (`refresh` →
   `_apply_proposal` → `_update`): read, call rem0te, then open a short transaction for the write.
2. Give the cross-peer test database a busy timeout (Django's SQLite `OPTIONS: {"timeout": 20}`) or WAL mode,
   so a second writer waits rather than failing at once.

Separately, "latest" resolved to rem0te `d30e3b91` (v0.154.0, 2026-12-10), which is well behind rem0te's `main`
(0.192 and later on 2026-12-12). It looks like the job picks the newest GitHub **release**, and rem0te has not
published releases for every version since. ClientSt0r may prefer the newest `v*` tag on `main`.
Nothing in this note is a contract change.

**2026-12-13: "rem0te advertises revision 3, ClientSt0r's tests expect revision 2" (rem0te 0.195; no API change).**
The independent audit of 2026-12-12 reported this as a contract mismatch. Checked on rem0te's side:
- Revision 3 is the revision both sides agreed on 2026-11-11 (section 5), built in 0.158. `/capabilities` has
  reported `contract_revision: 3` since then.
- Revisions only add fields. A revision 2 peer keeps working: every field of the revision 2 capabilities example
  is still present at revision 3 with the same JSON type. The only new top-level fields are `capabilities` and
  `diagnostics`, both optional in the runtime schema. `unit-integration-r3.mjs` (CI) now checks exactly this.
  Approvals, signing, delegation, and the organization-to-business binding are unchanged.
- `examples/*.json` is the revision 2 record and `examples/revision-3/` the revision 3 set. Each `index.json` says
  which revision it is.

So the mismatch is an equality assertion in a peer's test, not a change on rem0te's side. The proposal is CS-14
(section 6). rem0te does not edit ClientSt0r's repository.

**Level of proof.** The 2026-11-11 cross-peer row is ClientSt0r's report of its own harness; rem0te records it as
reported. Path A ran ClientSt0r's real provider code inside ClientSt0r's Django against the real rem0te
API over HTTP: real code on both sides, at code level. It did not go through ClientSt0r's web UI or its scheduled
sync task. **Successful interoperability is not claimed** for path B, or for the end-to-end ticket workflow, until
both running applications pass `e2e-ticket-workflow`'s scenarios with ClientSt0r in place of the reference peer.

## 9. Acknowledgements and decisions

| Date | Who | Decision |
|---|---|---|
| 2026-11-10 | Owner (user) | rem0te's Ed25519 protocol is canonical; ClientSt0r adopts it |
| 2026-11-10 | rem0te | Binding is `(peer, organization_id) → business`, one to one; shown in `/capabilities.organizations` (revision 2) |
| 2026-11-11 | rem0te | Revision 3 proposed (section 5). Acknowledged by ClientSt0r the same day (row below) |
| 2026-11-11 | rem0te | Revision 4 proposed (section 5A, P11–P12): the device summary through the gateway. rem0te 0.34 ships its side gated on P12, so nothing is sent until ClientSt0r advertises it. **Awaiting ClientSt0r** |
| 2026-11-11 | ClientSt0r | Revision 3 P1–P10 acknowledged as proposed, with the notes in ClientSt0r's response (P6 session events, P7 = staff note, P10 freshness) |
| 2026-11-11 | rem0te (recorded in 0.36) | Recorded from ClientSt0r's response file (`INTEGRATION_COORDINATION.clientst0r-response.md`, kept outside the repository). What it says, item by item, is below. **`contract_revision` stays 2**: revision 3 is agreed but not built. P11–P12 (revision 4) were not addressed and stay **awaiting ClientSt0r** |
| 2026-11-12 | Owner (user), recorded in rem0te 0.36.1 | Agent-silent alerts and tray support requests: **propose, don't send.** Revision 5 proposed (section 5B, P13–P15), sent only to a peer that declares revision 5. Nothing implemented; rem0te sends neither. **Awaiting ClientSt0r** |
| 2026-11-14 | Owner (user), recorded in rem0te 0.48.0 | "Create ticket in whatever PSA is hooked in." Revision 6 proposed (section 5C, P16). rem0te 0.48 ships its side behind P12's `features` list, so nothing is sent until ClientSt0r advertises `ticket_create_request_v1`. **Awaiting ClientSt0r** |
| 2026-11-19 | ClientSt0r (recorded in rem0te 0.154) | Revision 2 released since 3.17.664; two-application CI 141/0 against rem0te 0.68.0; requests CR-1 to CR-3 (section 9B) |
| 2026-12-08 | Owner (user), recorded in rem0te 0.154.0 | For the ClientSt0r items: rem0te builds its side and files the protocol here; whatever needs ClientSt0r's agreement becomes future scope in the roadmap with that reason. Never edit ClientSt0r's repository; never call a real ClientSt0r |
| 2026-12-09 | rem0te 0.154.0 | Revision 7 proposed (section 5D, P17), Rem0te's side built behind `security_findings_v1`. R11 built (section 9A). **Awaiting ClientSt0r** on P17 |
| 2026-12-09 | rem0te 0.158.0 | Revision 3 built on rem0te's side (section 5) and `contract_revision` moved to 3. P10 takes ClientSt0r's `observed_at` and agent-version note. P6's session events (R6, CX-7) are not built |
| 2026-12-10 | rem0te 0.173.0 | CX-4 and CX-5 adopted on rem0te's side as **wording only**, with no protocol change: one health badge per connection on *Administration → Integrations* (Connected, Degraded, Offline, Action needed, Security Blocked, *Status unknown* with the time it was read), and an unreachable peer is *Offline*, never *Disconnected*. Revision 8 proposed (section 5E, P18). Section 12 lists every pending change. **Awaiting ClientSt0r** on P18 |
| 2026-12-10 | Owner (user), recorded in rem0te 0.175.0 | Recommendation accepted: revision 8 (section 5E, P18, `cs.ticket-links-peer`) and the contract verification against a real ClientSt0r (`cs.contract-live-peer`) **stay future** until a ClientSt0r checkout exists on a scratch stack and ClientSt0r agrees revision 8 here (CS-13). Nothing of P18 is sent meanwhile; the proposal in section 5E is unchanged |
| 2026-12-24 | rem0te 0.278.1 | ClientSt0r's section 17 of 2026-12-20 recorded (section 9B: revision 3 routes built behind a setting that stays off until its scenario s14 passes; Q-R3-3 answered; 119.26 recorded). P24–P33 proposed for the ClientSt0r 19-feature programme (sections 12F–12O); schemas in `proposed/` only, nothing built or sent, `contract_revision` stays 3. **Awaiting ClientSt0r** on P24–P33 |
| | ClientSt0r | *(acknowledge / counter P11–P12 here)* |
| | ClientSt0r | *(acknowledge / counter P16 and P17 here)* |
| | ClientSt0r | *(acknowledge / counter P13–P15 and section 5B's questions (a)–(c) here)* |
| | ClientSt0r | *(acknowledge / counter P24–P33 and P24's questions (a)–(c) here)* |

**What ClientSt0r acknowledged (revision 3), in its words where they matter.** It *"acknowledges P1–P10 as
proposed"*, and *"none of [its notes] changes rem0te's authentication"*. Nothing was declined.

| ID | ClientSt0r's response | What it means for rem0te |
|---|---|---|
| P1 | Agreed, including `remote_view` only when view-only is actually enforced; ClientSt0r never shows view-only as a restriction unless advertised. The `diagnostics` catalog with `device_classes` matches what its ticket panel and Device Workspace read | As proposed |
| P2 | Agreed. Sends only catalog keys; shows results as untrusted device output and never feeds them to AI as instructions | As proposed |
| P3 | Agreed; matches its transitions | As proposed |
| P4 | Agreed. Already uses `action-proposals` for catalog actions; wants `/fixes` for referrals with `fix.received` when nothing fits. Free text never becomes a command on either side | As proposed |
| P5 | Agreed. Treats `fix.succeeded` as "verifying" until monitoring confirms recovery | As proposed |
| P6 | Agreed (no credentials; `view` refused until enforceable). **Asks for** a signed `remote.session_started` / `remote.session_ended` event carrying `request_id` and the ticket ref; until then it shows "link issued — session not confirmed" | An addition rem0te has not agreed to; the same as R6 below. P6 itself does not depend on it |
| P7 | **Yes**: a staff note on the computer, in its History, with the ticket ref, is the intended effect of a handoff. *"Nothing else should happen"* | Closes the open question in section 5 |
| P8 | Already done for rem0te connections on its development branch | No rem0te change (as proposed) |
| P9 | Agreed | As proposed |
| P10 | Agreed; would use it for the Device Workspace and ticket panel. **Asks for** agent version and data freshness (`observed_at`) per field group | An addition to the P10 shape for rem0te to decide when it builds P10 |

### 9A. Requests from ClientSt0r (2026-11-11) — proposals, not agreed, not implemented on either side

ClientSt0r lists these as requests and says rem0te decides their shape; until rem0te advertises one, ClientSt0r
shows it as "not supported by the connected rem0te". rem0te has not answered them yet. (Numbering is
ClientSt0r's; there is no R1 or R5.)

| ID | Request | ClientSt0r's reason |
|---|---|---|
| R2 | State how a peer implementing revision N handles fields from N+1: per-revision schemas, or a declared peer revision | The generated schemas reject unknown fields, which broke pairing and every alert when 0.30.0 shipped. Interim on its side: accept unknown fields only when `contract_revision` is newer than it implements, and log them |
| R3 | A documented technician-mapping probe | Today it infers mapping from a delegated `GET /jobs/{nil uuid}` (404 = mapped, 403 = not), which spends a delegation id |
| R4 | Leave the pause reason out of 423/403 `CONTAINED` bodies, as `/capabilities` already does | It never stores the reason, but it crosses the wire |
| R6 | Remote-session confirmation events | See P6 |
| R7 | Push action-proposal status changes as signed events | It polls proposals today |
| R8 | More catalog actions, with parameter schemas in capabilities, proposable from a ticket: disk cleanup, reboot for pending-reboot, `windows.update.install@1` from a ticket | Only `windows.service.start@1` is remediable from a ticket today. (Adding an action is an agent release and a review here: CLAUDE.md, §14) |
| R9 | Accept ticket state back (opened, resolved, closed), or confirm it is out of scope | — |
| R10 | `examples/index.json` says rem0te 0.29.1 although it is labelled revision 2 | Cosmetic. **Confirmed** (`"rem0te_version": "0.29.1"`, `"contract_revision": 2`); the file is generated by `e2e-ticket-workflow.mjs --write-examples` and is corrected when the examples are next recorded |
| R11 | Keep retrying a transient `GATEWAY_UNREACHABLE` model run until the job expires, or for a configurable window | A ClientSt0r restart longer than ~13 s ends every job queued during it as `ALL_PROFILES_FAILED` (section 8, s5). **Built in rem0te 0.154** (no contract change): retried with backoff (2 s doubling to 60 s) until the job expires or `INTEGRATION_TRANSIENT_RETRY_MS` ends (default 30 minutes, at most 6 hours). Only transient gateway failures are retried; a refusal, a schema failure or a bad signature still ends the run |
| R12 | Structured metrics on alerts: disk free % and GB per volume, CPU %, memory % | It parses alert titles today |
| R13 | Read-only evidence and diagnostics that do not need `model_profiles` | Jobs are AI-only today; read-only diagnostics must work with AI disabled |
| R14 | A route listing active maintenance windows per organization | To show which alerts rem0te itself is holding |
| R15 | Read access to local and endpoint user accounts per computer | Its offboarding check must mark rem0te "not verifiable" |
| R16 | Services, processes, event-log excerpts and installed software via `computers/{id}/summary` or a read-only diagnostic | Its Device Workspace shows them as unsupported for rem0te |

ClientSt0r also *"would welcome rem0te running its own `e2e-ticket-workflow` with this branch in place of the
reference peer once it is pushed"* (section 11).

### 9B. ClientSt0r's later responses (2026-11-19 to 2026-12-20) — recorded, not agreed unless said

Summarised from ClientSt0r's response file (kept outside this repository), in rem0te 0.154. Each item is a proposal
until both sides record agreement in section 9. Roadmap ids are rem0te's.

| ID | From ClientSt0r | rem0te's answer (0.154) |
|---|---|---|
| — | 2026-11-19: revision 2 released since 3.17.664; pin 0.68.0; CI 141/0 (section 8); refusal wording for rem0te's codes; rem0te monitor kinds outside revision 2 listed as not sent | Recorded as reported. No change asked of rem0te |
| CR-1 | Prebuilt per-revision `rem0te-release` and `rem0te-action-sim` artefacts, or a documented build target | Not agreed yet (`cs.cross-app-proposals`). Releases are built from `git archive` on the release host (§56); a test-only artefact would need its own review |
| CR-2 | A machine-readable view of the approval page | Not agreed yet (`cs.cross-app-proposals`). The approval page belongs to the approval signer, whose surface is deliberately small (§14) |
| CR-3 | Carry the newer monitor kinds in a future revision | That is revision 5 (section 5B), still not agreed (`cs.revision5-events`) |
| — | 2026-11-20(b): ClientSt0r is finished first, then rem0te's Stage 8; rem0te's own documents decide rem0te's order; suggests reading MDM and backup state through ClientSt0r | Recorded. rem0te 0.80–0.86 already read MDM and backups itself, standalone first (§90–§95); a duplicate provider integration is avoided per installation, not by depending on ClientSt0r |
| CX-1, CX-2, CX-3 | Connect discovery `ui_links` deep-link templates, context parameters, `app.icon` / `app.ui_base` | Not agreed yet (`cs.cross-app-proposals`; the console side is `ux.p1-12-clientst0r`) |
| CX-4, CX-5 | One health vocabulary; "Offline" for an unreachable peer | **Adopted on rem0te's side in 0.173** (wording only, no protocol): the Integrations page's badge uses the six words, an answer older than ten minutes reads *Status unknown*, and unreachable is *Offline*. *Revoked* has no source in rem0te yet: a peer an administrator removes from the peers file is no longer listed |
| CX-6 | Coordinated logout through a shared IdP's back-channel logout | rem0te already supports back-channel logout (§72); nothing needed between the applications |
| CX-7 | Signed remote-session started/ended events (R6 / P6) | Not agreed yet. Not part of revision 3 as agreed, so not built in 0.158 (`cs.remote-session-events`, future) |
| CX-8 | `technician.mapped` in delegated `/capabilities` | Not agreed yet (R3 asks the same) |
| CX-9 | Document how long alert events are kept for `?after=n` | **Answered in rem0te 0.281 (documentation only, no protocol change).** Alert events are kept: `IntegrationAlertEvent` is not pruned (the retention policy's `integrationAlertEvents` entry, `sweep: 'none'`), and is not deleted with the alert, so `GET /alerts/events?organization_id=…&after=n` can start from any sequence ever sent to that organization, `after=0` included, 100 a page. Push stops retrying after 7 days; polling still returns the event. From 0.281 an event rem0te could not write when the alert changed (a database failure, which until then was only logged) is owed and retried by rem0te's monitoring sweep until written (§288), so such a failure no longer leaves a sequence without its event: a retried event takes the next sequence when it is written, carries the alert as it is then, and its `occurred_at` is when it was written. Retention of these events, if ever introduced, would be announced here first |
| CX-10 | A signed elevation request and `elevation.*` events | Not agreed yet. rem0te has no elevation grant today; any such grant would be rem0te's to decide and end |
| 56.5, 56.6, 57.6 | Handoffs and diagnostics with receipts, fix review to approval and execution, time-limited launch grants: tracked on rem0te's side | Revision 3's P2–P7 are built in 0.158 (`cs.revision3`); anything in these items beyond revision 3 as agreed stays out. Approval and execution stay on rem0te's signer |
| SR-33 | Regenerate the two-application interop record at the pinned commit | Needs a running ClientSt0r beside rem0te; these sessions never call one (`cs.interop-record`, future) |
| SR-27 | One alert opens two tickets when an automatic PSA connector points at ClientSt0r and contract alert events flow too; suppress, or expose the setting read-only | A proposal; not agreed (`cs.double-tickets`, future). Until then an operator should not point an automatic ticket connector at ClientSt0r for a mapped customer |
| — | 2026-12-10: supported revisions and the test matrix recorded in ClientSt0r's `PIN.json`; 141/141 against 0.154.0 and 0.68.0; pairing kill switch, two-pairing refusal, per-call technician re-check, `400 UNSUPPORTED_EVENT` (no protocol change) | Recorded as reported (rem0te 0.196.2). No change asked of rem0te |
| Q-1 | P17 (`security_findings_v1`): if it goes ahead, a revision number with the schemas out of `proposed/`, a per-pairing opt-in off by default, and a cross-peer scenario for the right organization and the refusals (other organization, unknown device, switched-off pairing, replay, bad signature) | Fits rem0te's plan. P19 (section 12A) already makes a proposed feature opt-in on both sides, and rem0te's sending side is tested against a loopback peer in `e2e-cs-security-share.mjs`: another business's device (404), a business not mapped to an organization (`NOT_MAPPED`), an integration pause (`CONTAINED`, before the peer is asked), a peer that does not advertise the feature (`PEER_UNSUPPORTED`), and refused or malformed peer responses. Replay and bad-signature refusal are the receiver's checks, so ClientSt0r's under P17; each event carries an `event_id` and an Ed25519 signature that is not valid as a job event. A cross-peer scenario for all of it is welcome. P17 stays proposed (CS-12) until both sides agree it here and it gets a revision number; nothing of it is sent meanwhile |
| Q-2 | Sign rem0te's HTTP responses (job acknowledgement, proposal status and `approval_url`, `GET /alerts/{id}`) as `rem0te-http-resp-v1` over ClientSt0r's request nonce, in a later revision | A proposal, not agreed (`cs.cross-app-proposals`). It would be a new revision: rem0te signs responses today only where the contract says so, and results already arrive as signed events. Recorded for the next revision discussion |
| Q-3 | Publish tags or releases for every rem0te release after 0.103.0 | Not agreed yet; the owner decides how rem0te tags (`cs.cross-app-proposals`). Today tags and GitHub releases are made for some releases only (the newest is `v0.191.2`). Pinning by commit SHA, as ClientSt0r does, is exact; section 2 and Q-4 name the commits that matter |
| Q-4 | Name every rem0te release that changes a normative contract file in this document | **Yes, from rem0te 0.196.2.** Since revision 3 (0.158.0 `00c21a60`) the only change under `docs/contracts/ticket-rmm-v1` is 0.195.0 (`0ab8d1b9`): the README's compatibility paragraph (prose; no schema, example or field changed). Section 2 will name each later one |
| — | 2026-12-13: revision 3 supported (revisions 1–3, each strict), contract pinned at 0.194.3; 149/0 against 0.194.3 (section 8). This closes CS-14 | Recorded (rem0te 0.196.2) |
| Q-R3-1 | Is `/capabilities.capabilities` per peer? | **Server-wide** in revision 3: rem0te computes the list from its own configuration (the proposable catalog for `signed_actions`, the peer-requestable diagnostics for `diagnostics_readonly`), so every peer gets the same list. What does differ per peer is enforced per request: the organization and technician mappings, the delegation's scope, and `model_profiles` (from that peer's entry in the peers file). Reading it as "what this rem0te offers this peer" therefore gives the right answer today |
| Q-R3-2 | §11's "ClientSt0r runs its revision 3 handling against rem0te 0.158": schemas, examples and the capabilities and `Idempotency-Key` parts are covered; P2–P7 and P10 flows are not built yet (its 51.113) | Recorded. The section 11 item stays open until those flows run against rem0te |
| R2 | (Still open) how a peer treats fields from a newer revision | **The two sides' rules now agree.** rem0te's contract README (0.195): a peer reads `contract_revision` as at least the revision it implements, and may ignore the newer optional fields. ClientSt0r validates its own revision strictly and tolerates and logs unknown fields from a newer one. Recorded as converged; per-revision schemas remain the way each revision is published |
| — | 2026-12-20 (its section 17, read through the GitHub API at ClientSt0r `main` `c90962f2`, 2026-12-24; recorded in rem0te 0.278.1): ClientSt0r now calls every revision 3 route from its ticket panel (P2/P3 diagnostics, P4/P5 fix referrals, P6 control launch, P7 handoffs, P10 summary; its 51.113, unreleased, branch `dev/fin-ti`), each only while the pairing negotiated revision 3 **and** its install setting "Use Rem0te revision-3 routes (after the cross-peer test)" is on. **The setting is off by default and stays off** until its new cross-peer scenario s14 (`revision3_routes.py`) passes; s14 has **not run** (it needs a real rem0te). A fix without a catalog action is `POST /fixes` with `action: null` and must be answered `kind: referral`; a fix with an action keeps using `POST /action-proposals`. P10 is read only when a technician asks, never stored | Recorded as reported; nothing asked of rem0te, and nothing in rem0te changes. rem0te's referral answer already matches (a fix with no catalog action, an action ClientSt0r may not propose, or no approval signer, is a staff note with `fix.received`; `revision3.service.ts`, `e2e-integration-r3.mjs`). Section 11's "ClientSt0r runs its revision 3 handling against rem0te" stays open until s14 runs against a rem0te |
| Q-R3-3 | (Its section 17.) Referrals are offered only while rem0te's `capabilities` list `signed_actions`; README §P4 says a referral is also what happens with no signer. Should ClientSt0r offer referrals to a revision 3 rem0te that does not list `signed_actions`? | **Yes** (rem0te 0.278.1). A referral is a staff note on the computer, in its History, with the ticket ref (P7's agreed effect); it runs nothing, needs no approval signer, and is not an action. rem0te accepts `POST /fixes` with `action: null` at revision 3 whatever its `capabilities` list, under the same checks as every revision 3 request (signature, `Idempotency-Key`, a delegation with `actions:propose` bound to the body, the technician's mapping and access to the computer, the integration pause). `signed_actions` says only whether a catalog action can be **proposed**; without it, a fix that names an action is answered as a referral too, never run. ClientSt0r may relax its rule for referrals and keep it for `POST /action-proposals` |
| 119.26 | (Its section 17.) Threat-intelligence data from Agit8or peers, one optional Agit8or Connect capability per peer, off until both sides agree and an administrator switches it on per pairing: `threat_inventory_v1` (OPNMGR, m0nitor) and `security_findings_v1` (rem0te) "as reviewed in §15, with the six conditions"; staff-only, customer-scoped, aged to stale, never sent to an AI provider. Blocked on ClientSt0r's side until agreed | Recorded; not agreed. rem0te's side of `security_findings_v1` is P17 (section 5D), already built behind P19 over `ticket-rmm-v1` and answering Q-1's six conditions; rem0te does not propose a second copy. Carrying it over Agit8or Connect instead would need an upstream catalog profile first (rem0te's Connect sends only catalog profiles, and §275 refuses credential-shaped members: data only, never a command, a script or a secret). rem0te prefers to settle P17 on `ticket-rmm-v1` first; a Connect profile for it can follow the upstream catalog work that P22 item 4 already names. `threat_inventory_v1` is not rem0te's (OPNMGR, m0nitor) |

## 10. Breaking changes

- Revision 1 → 2: none (additive).
- Revision 3 (0.158): none. Every new field is optional in `/capabilities`, and every new route and event is new; a peer
  that reads only revision 2 sees nothing it does not know, apart from the two optional capability fields. HMAC was
  never accepted by rem0te, so not accepting it is not a break.
- Revision 5 (proposed): none, **provided** it is sent only to a peer that declares revision 5 (section 5B). A new
  `Alert.kind` value or event type sent to an older peer would be a break for any peer with strict generated schemas;
  that is why the proposal never does.
- ClientSt0r side: replacing HMAC with Ed25519 breaks ClientSt0r's own pairing records (`integration_outbound_secret`,
  `integration_inbound_secret`). That is ClientSt0r's migration to plan. ClientSt0r reports (2026-11-11) that its
  development branch keeps revision-1 peers and the generic HMAC "any RMM" path for other providers, and moves
  rem0te pairing records to `Rem0teIdentity` and `Rem0teReplayGuard` (its migrations `integrations 0036–0038`).
  No change is needed in rem0te.

## 11. Task list

**Done**
- [x] Revision 2: `organizations`, `contract_revision`, `patch_summary` (rem0te 0.30.0)
- [x] Signed examples generated from the real implementation, verified in CI
- [x] Path B gaps measured against ClientSt0r's real code
- [x] Path A device sync verified against ClientSt0r's real provider code (2026-11-11)
- [x] rem0te holds no provider key anywhere: the device summary's direct model call and SDK removed (rem0te 0.34);
      its replacement is proposed as P11–P12 and gated on ClientSt0r advertising it
- [x] ClientSt0r acknowledgement of revision 3 (section 9, 2026-11-11: P1–P10 as proposed)
- [x] Revision 5 proposed (section 5B, rem0te 0.36.1); rem0te sends neither event, to any peer
- [x] Revision 7 proposed (section 5D, rem0te 0.154); rem0te's side built behind `security_findings_v1`
- [x] R11 built (rem0te 0.154): transient gateway failures retried until the job expires or the window ends
- [x] rem0te's signer and guard proven against every revision 2 example byte for byte (rem0te 0.154)
- [x] ClientSt0r's responses of 2026-11-19 to 2026-12-08 recorded (section 9B, rem0te 0.154)
- [x] rem0te implements the acknowledged items of revision 3, with schemas, examples and e2e (rem0te 0.158;
      `contract_revision` 3)
- [x] The agreed contract verified against the reference peer: identity mapping, duplicate delivery, failures and
      retries, revocation, resync (rem0te 0.173, section 8)
- [x] CX-4 and CX-5 adopted on rem0te's side, wording only (rem0te 0.173)
- [x] Every pending contract change listed with its status and roadmap id (section 12, rem0te 0.173)

**Outstanding**
- [ ] ClientSt0r acknowledgement of revision 8, P18 (section 5E, CS-13)
- [ ] rem0te runs the five *Contract verification* sections against a real ClientSt0r on a scratch stack
      (`cs.contract-live-peer`)
- [ ] rem0te verifies ClientSt0r CS-1 … CS-7 (reported released since 3.17.664; not run by rem0te)
- [ ] rem0te runs `e2e-ticket-workflow` with a ClientSt0r release in place of the reference peer, and commits the
      record (SR-33, `cs.interop-record`)
- [ ] ClientSt0r acknowledgement of revision 7, P17 (section 5D, CS-12)
- [ ] Both sides decide CX-1 … CX-10, CR-1 … CR-3 and SR-27 (section 9B)
- [ ] rem0te answers ClientSt0r's requests R2–R16 (section 9A), including the P6 session events (R6) and the P10
      per-field-group `observed_at` and agent version
- [ ] ClientSt0r acknowledgement of revision 4, P11–P12 (section 5A); then run `e2e-ai-timeline`'s scenarios with ClientSt0r
      in place of the reference peer
- [ ] ClientSt0r acknowledgement of revision 5, P13–P15 (section 5B) and its questions (a)–(c) (CS-10)
- [ ] Only after that: rem0te implements P13–P15 — `AGENT_SILENT` in `Alert.kind`, the `support_request.created`
      event and its sequence, the P15 reads and `support:read`, gated on the peer's declared revision; schemas,
      signed examples, an e2e proving an older peer receives none of it, and §51's "not a contract kind" check
      changed in the same commit
- [x] ClientSt0r reads revision 3 (CS-14): revisions 1–3 supported, 149/0 against 0.194.3 (2026-12-13, as reported)
- [ ] ClientSt0r runs its revision 3 handling against rem0te 0.158 (diagnostics, fixes, launch, handoffs, summary)
- [ ] Both running applications pass the ticket workflow end to end (pair → diagnose → result in ticket → refer
      fix → approvals → execution → re-check → evidence in ticket → close)
- [ ] Path A run through ClientSt0r's scheduled sync, not only its provider code
- [x] ClientSt0r's section 17 of 2026-12-20 recorded and Q-R3-3 answered (section 9B, rem0te 0.278.1)
- [ ] ClientSt0r acknowledgement of P24–P33 (sections 12F–12O), and P24's questions (a)–(c)
- [ ] ClientSt0r's scenario s14 (revision 3 routes) run against a rem0te, results posted here

## 12. Pending contract changes

Every change to `ticket-rmm-v1` or to how the two applications meet that is proposed and not yet agreed by both
sides, in one place (rem0te 0.173). Nothing here is sent or relied on by rem0te until it is agreed in section 9;
where rem0te built its side, it waits behind the peer's signed `features` list. *Status* is the state on 2026-12-10 for the rows up to P19, and on the date of the release named for each later row.
Roadmap ids are rem0te's (`docs/roadmap.json`).

| ID | What | From | Protocol touched | Status | rem0te's side | Roadmap |
|---|---|---|---|---|---|---|
| P11–P12 | Device summary through the gateway; peer `features` in signed capabilities | rem0te (5A) | Revision 4 | Awaiting ClientSt0r (CS-9) | Built behind `device_timeline_v1` (0.34) | `cs.ai-summary` |
| P13–P15 | Agent-silent alerts, tray support requests, their reads | rem0te (5B) | Revision 5 | Awaiting ClientSt0r (CS-10) | P13 built behind P19 (`alert_events_r5`) and the peer's declared `contract_revision` 5, off by default (0.294, §301); P14–P15 not built; nothing sent by default | `cs.revision5-events` |
| P16 | Create ticket in ClientSt0r | rem0te (5C) | Revision 6 | Awaiting ClientSt0r (CS-11) | Built behind `ticket_create_request_v1` (0.48) | `cs.alerts-tickets`, `cs.ticket-create-agreed` |
| P17 | A device's security summary | rem0te (5D) | Revision 7 | Awaiting ClientSt0r (CS-12) | Built behind `security_findings_v1` (0.154) | `cs.security`, `cs.security-peer` |
| P18 | Ticket links for findings and device state | rem0te (5E) | Revision 8 | Awaiting ClientSt0r (CS-13) | Local half built (0.173); nothing sent | `cs.ticket-subject-links`, `cs.ticket-links-peer` |
| R2 | Handling fields from a newer revision | ClientSt0r (9A) | Versioning rule | Not answered | — | `cs.cross-app-proposals` |
| R3, CX-8 | Technician-mapping probe / `technician.mapped` in capabilities | ClientSt0r (9A, 9B) | `/capabilities` | Not agreed | — | `cs.cross-app-proposals` |
| R4 | No pause reason in `CONTAINED` bodies | ClientSt0r (9A) | Error bodies | Not answered | — | `cs.cross-app-proposals` |
| R6, CX-7 | Signed remote-session started / ended events | ClientSt0r (9A, 9B) | Events | Not agreed; not in revision 3 | Not built | `cs.remote-session-events` |
| R7 | Action-proposal status as signed events | ClientSt0r (9A) | Events | Not answered | — | `cs.cross-app-proposals` |
| R8 | More catalog actions proposable from a ticket | ClientSt0r (9A) | Revision 3 catalog | Not answered (each is an agent release and a review, §14) | — | `cs.cross-app-proposals` |
| R9 | Ticket state back to rem0te | ClientSt0r (9A) | New route | Not answered | — | `cs.cross-app-proposals` |
| R10 | `examples/index.json` version label | ClientSt0r (9A) | None (cosmetic) | Confirmed; fixed when examples are next recorded | — | — |
| R11 | Retry transient gateway failures | ClientSt0r (9A) | None | **Built** (0.154) | Built | `cs.ticket-analysis` |
| R12–R16 | Structured alert metrics, AI-free diagnostics, maintenance windows, accounts, services and software | ClientSt0r (9A) | New fields and routes | Not answered (R13 and R16 partly met by revision 3's P2 and P10) | — | `cs.cross-app-proposals` |
| CR-1 | Prebuilt test artefacts per revision | ClientSt0r (9B) | None | Not agreed | — | `cs.cross-app-proposals` |
| CR-2 | Machine-readable approval page | ClientSt0r (9B) | Approval signer | Not agreed | — | `cs.cross-app-proposals` |
| CR-3 | Newer monitor kinds in a revision | ClientSt0r (9B) | Revision 5 | Same as P13–P15 | — | `cs.revision5-events` |
| CX-1 | `ui_links` deep-link templates in discovery | ClientSt0r (9B) | Connect discovery | Not agreed. rem0te's existing addresses are listed in `docs/NAVIGATION_MIGRATION.md` (0.173) | — | `cs.cross-app-proposals`, `ux.p1-12-clientst0r` |
| CX-2 | `ctx_*` context parameters on a deep link | ClientSt0r (9B) | Browser URL convention | Not agreed; rem0te reads no `ctx_*` parameter | — | `cs.cross-app-proposals` |
| CX-3 | `app.icon`, `app.ui_base` in discovery | ClientSt0r (9B) | Connect discovery | Not agreed | — | `cs.cross-app-proposals` |
| CX-4, CX-5 | Shared health words; *Offline*, never *Disconnected* | ClientSt0r (9B) | None | **Adopted on rem0te's side** (0.173), wording only | Built | `cs.shared-ux-alignment` |
| CX-6 | Coordinated logout through the IdP | ClientSt0r (9B) | None between the applications | Nothing needed: rem0te has back-channel logout (§72) | — | — |
| CX-9 | How long alert events are kept for `?after=n` | ClientSt0r (9B) | Documentation | **Answered by rem0te 0.281**: kept, never pruned (9B) | Nothing to build | `cs.alert-events-durable-emit` |
| CX-10 | Signed elevation request and `elevation.*` events | ClientSt0r (9B) | Events | Not agreed; rem0te has no elevation grant | — | `cs.cross-app-proposals` |
| SR-27 | One ticket per alert with both a PSA connector and ClientSt0r | ClientSt0r (9B) | Settings exposure | Not agreed | — | `cs.double-tickets` |
| SR-33 | Two-application interop record at the pinned commit | ClientSt0r (9B) | None | Needs a running ClientSt0r | — | `cs.interop-record`, `cs.contract-live-peer` |
| P19 | A proposed feature is active only when **both** this server's switch (`CLIENTST0R_PROPOSED_FEATURES`, off by default) names it **and** the peer's signed capabilities list it; with the switch off the peer is not asked | rem0te (12A, 0.189) | None on the wire: no field, route or revision changes | Proposed to ClientSt0r as the answer to its per-pairing opt-in request | **Built on rem0te's side** (0.189): `device_timeline_v1`, `ticket_create_request_v1` and `security_findings_v1` are off until switched on | `cs.proposed-feature-gate` |
| P23 | Linux patch-management incidents (a halted Proxmox maintenance or Linux deployment, a failed step, backups not recent, an overdue reboot) as one ClientSt0r ticket per notice, deduplicated on rem0te's notice id, updated when it clears | rem0te (12E, 0.277) | An additive alert condition or kind; none chosen | Proposed to ClientSt0r; NOT AGREED | **Nothing built on either side**: rem0te records and emails the notices only | `pm.linux-notice-tickets` |
| P24 | Signed managed-device inventory snapshots: facts per device (state, class, platform, retirement, replacement, exclusion) and counts with a digest, so ClientSt0r computes its own billable counts | rem0te (12F, 0.278.1) | New routes, a new signed event (`inventory_snapshots_v1`) | Proposed to ClientSt0r; NOT AGREED | Schemas only (`proposed/inventory-snapshot-*`); nothing built or sent | `cs.billable-inventory-peer` |
| P25 | More proposable catalog actions with parameter schemas, `scheduled_for` and recovery verification; `windows.update.install@1` becomes a patch-deployment proposal (answers R8) | rem0te (12G, 0.278.1) | `/capabilities`, the proposal request and view, a new route (`actions_r8_v1`) | Proposed to ClientSt0r; NOT AGREED | 0.293: rem0te's half of the six gated actions and `action_schemas` built behind P19 (`CLIENTST0R_PROPOSED_FEATURES=actions_r8_v1` and the peer's signed capabilities), off by default, nothing advertised otherwise (`proposed/capabilities-r8`); the patch-deployment route, `alert_id`, `scheduled_for` and `verification` not built | `cs.actions-r8-peer` |
| P26 | Alert evidence, freshness, recovery observation and eleven more kinds, extending P13 (answers R12, CR-3) | rem0te (12H, 0.278.1) | Revision 5 | Proposed to ClientSt0r; NOT AGREED (with P13–P15) | From 0.294 (§301) built for the eleven kinds behind P19 (`alert_events_r5`) and the peer's declared `contract_revision` 5, own sequence, off by default; signed example `proposed/examples/alert-event-r5.drive-free.json`; evidence on the eight revision 3 kinds not built | `cs.alert-evidence-peer` |
| P27 | Ticket state back to rem0te as a view (answers R9) | rem0te (12I, 0.278.1) | The ticket-link route (`ticket_state_v1`) | Proposed to ClientSt0r; NOT AGREED | From 0.295 (§302) built behind P19 (`ticket_state_v1`), off by default: stored and shown as a view, never changes the alert | `cs.ticket-status-r9` |
| P28 | Action-proposal and fix status as signed events (answers R7) | rem0te (12J, 0.278.1) | New event and gap-fill route (`proposal_events_v1`) | Proposed to ClientSt0r; NOT AGREED | From 0.295 (§302) built behind P19 (`proposal_events_v1`), off by default; signed example `proposed/examples/proposal-event.verified.json` | `cs.proposal-status-events` |
| P29 | Device correlation identifiers (serial, Entra device id, MDM enrolment, lineage), read on the device | rem0te (12K, 0.278.1) | P10 summary and P24 members (`device_identity_v1`) | Proposed to ClientSt0r; NOT AGREED | Schema (`proposed/computer-summary-proposed`, the `identity` and `lineage` groups); from 0.282 rem0te's `identity` group in the P10 summary is built behind P19, off by default (`hardware_hash` always null; `lineage` and P24's members not built) | `cs.mdm-correlation-peer` |
| P30 | Path A: retirement, replacement and incremental paging on the public API | rem0te (12L, 0.278.1) | Public API only (additive); not ticket-rmm-v1 | Proposed to ClientSt0r; NOT AGREED (rem0te may ship the additive fields alone) | Nothing built; no contract schema | `cs.path-a-retirement`, `cs.path-a-incremental` |
| P31 | One ticket per alert across ticket-rmm-v1 and Connect: suppress on the incident id, not on a connection existing (complements P22 item 2, SR-27) | rem0te (12M, 0.278.1) | None on the wire (ClientSt0r's rule) | Proposed to ClientSt0r; NOT AGREED | From 0.295 (§302) the Connect switch page warns and the API requires an acknowledgement for a business `ticket-rmm-v1` also maps; ClientSt0r's rule unchanged | `cs.connect-ticket-suppression` |
| P32 | Period summaries and device change history (features 8, 15, 16) | rem0te (12N, 0.278.1) | New routes (`period_summary_v1`) | Proposed to ClientSt0r; NOT AGREED | Schemas (`proposed/period-summary`, `computer-changes`); from 0.296 rem0te's two routes are built behind P19, off by default (12N note) | `cs.period-summary-peer` |
| P33 | Hardware, warranty, backup and protection in the computer summary (features 9, 12, 13) | rem0te (12O, 0.278.1) | P10 summary (`summary_assets_v1`) | Proposed to ClientSt0r; NOT AGREED | Schema (`proposed/computer-summary-proposed`, four groups); from 0.296 rem0te's four groups are built behind P19, off by default (12O note) | `cs.summary-assets-peer` |


### 12A. Proposal P19: proposed features are opt-in on both sides (rem0te 0.189)

**Status: built on rem0te's side; proposed to ClientSt0r; changes nothing on the wire.**

Until 0.189, rem0te turned on each feature it built ahead of an agreement (P11–P12 `device_timeline_v1`, P16
`ticket_create_request_v1`, P17 `security_findings_v1`) as soon as a peer's signed capabilities document listed it.
A peer that advertised a proposal before both sides had agreed it — a test peer, a build reading `proposed/`, a
misconfigured pairing — switched rem0te's sending on with no decision on rem0te's side.

From 0.189 each of the three is active only when both:

1. rem0te's server switch `CLIENTST0R_PROPOSED_FEATURES` (comma-separated exact names; absent means none) names it;
   and
2. the peer's signed capabilities document lists it, as before.

With the switch off, rem0te does not fetch the peer's capabilities for that feature, sends nothing, and the console
says the feature is switched off on this server. A peer listing a name rem0te does not know, or a proposal the
switch does not name, changes nothing. This is the per-pairing opt-in, off by default, that ClientSt0r asked for
(its response of 2026-12-10, read as data): it needs no field, route or revision change, so ClientSt0r may keep P17
inactive on its side and still pair safely with rem0te 0.189. Proposed for ClientSt0r: the same rule on its side
(a feature it serves to rem0te is active only when its own setting and rem0te's capabilities both say so).

Revision numbers are unchanged: `/capabilities.contract_revision` still reports 3, and rem0te never advertises a
proposed feature in its own `PEER_CAPABILITIES`. Evidence: `apps/api/scripts/unit-security-audit-0189.mjs` and
`apps/api/scripts/e2e-security-audit-0189.mjs` (a loopback peer advertising every proposal and an unknown feature;
nothing is fetched or sent). No run against a real ClientSt0r.


### 12B. Proposal P20: Agit8or Connect between ClientSt0r (hub) and rem0te (rem0te 0.271, K1)

**Status: built on rem0te's side, off by default, tested only against synthetic peers; ACCEPTED by rem0te's owner
(2026-12-22, recorded with rem0te 0.273); ClientSt0r's side has not recorded an agreement here; changes nothing in
`ticket-rmm-v1`.**

rem0te 0.271 hosts `agit8or-connect/1` revision 1.1 from the official kit at agit8or-connect
`34da9982e3990275e0b738a4558086252b5474b1` (SDK 1.3.0-rc.1, catalog 0.4.0): Quick Connect as initiator and responder,
the v1 code flow as initiator and responder, DPoP-bound tokens, signed events, the endorsed JWKS and key rotation,
pause, disconnect and revoke (`docs/connected-applications.md`, security-invariants §274). Its `host.json` allows one
peer type, `clientst0r`, and the catalog requires ClientSt0r at protocol revision 1.1 or later.

What rem0te offers a ClientSt0r connection in K1: `connection:read` only (capabilities, test, `qc_probe`), and two
connection-level events (`connect.test`, `connect.connection.revoked`). `events:publish` and `customers:discover` are
advertised `available: false` until K4 (`rem0te-clientst0r/1`) and K3 (`customer-directory/1`); every other event type
is answered `403 event_type_not_allowed`. rem0te advertises no `customer-directory` or `rem0te-clientst0r` extension yet
and has no `high_risk` or `admin` scope (no second-administrator approval on its side).

Asked of ClientSt0r (proposals only):

1. A hub host that pairs with rem0te in both roles (Quick Connect and code), honouring `allowed_peers` on its side.
2. Advertise `qc-diagnostics/1` so rem0te's connection test can include reverse connectivity (optional; rem0te marks
   it "not tested" otherwise).
3. Ask rem0te for `connection:read` only until K3/K4 are agreed; rem0te refuses the rest.
4. Keep `ticket-rmm-v1` (revision 3) running unchanged alongside; a migration path is K4's, after live checks pass.

Evidence: `apps/api/scripts/unit-connect.mjs`, `apps/api/scripts/e2e-connect.mjs` (three synthetic loopback peers built
from the vendored SDK). **No run against a real ClientSt0r.**


### 12C. Proposal P21: customer-directory/1 between ClientSt0r (hub) and rem0te (rem0te 0.273, K3)

**Status: accepted by Rem0te's owner 2026-12-23; awaiting ClientSt0r.** Built on rem0te's side, off by default
(Connect itself is off unless `AGIT8OR_CONNECT=on`), tested only against synthetic loopback hubs; it still needs the
ClientSt0r team; changes nothing in `ticket-rmm-v1`.

rem0te 0.273 implements upstream's `CUSTOMER_DIRECTORY.md` (agit8or-connect `34da998`, catalog 0.4.0) in both
directions with the SDK's `customerDirectory`, `previewCustomers` and `applyCustomer`, and now advertises
`customer-directory/1` in discovery and in the extensions it signs into Quick Connect (security-invariants §276,
`docs/connected-applications.md`, Customers).

What rem0te does:

- **Exporter.** `GET {api_base}/customer-directory` (DPoP-bound, `customers:discover`, the K1 source gate and live
  connection checks): the intersection, read on every request, of an explicit per-connection selection (empty by
  default, at most 500) and the operator's current businesses; never a business the hub itself names on that
  connection. Only `id` (rem0te's business id: stable, never recycled) and `label` leave. `Cache-Control: no-store`.
- **Importer.** Reads the hub's directory with a token asked for `customers:discover` only; every row starts at Skip;
  links are made only by an administrator naming the local business (never by name), unique per operator, connection,
  hub installation and remote id; a batch commits whole or not at all; nothing is deleted when a row disappears.
- **Name authority.** The hub by default after onboarding; rem0te only for a link its administrator explicitly marks
  (then that business is offered to the hub so it can read the name). A business the hub names is never offered back.
- **Operational access** (`ConnectTenantGrant`, the sync engine's grants) is a separate approval on a link; an import
  never creates one. `remote_tenant` is the hub's id for that customer; rem0te's `tenant` in events it sends is its
  business id.
- **Scopes.** `customers:discover` (read) and `events:publish` (write) are available from 0.273, each granted only when
  the hub asked for it and an administrator approved it (pairing approval or Permissions, both a fresh sign-in).

Asked of ClientSt0r (proposals only):

1. Advertise `customer-directory/1` and offer `customers:discover` to rem0te; ask rem0te for `customers:discover`
   (and `events:publish` only once K4's `rem0te-clientst0r/1` is agreed).
2. Export only an explicit per-connection selection of organizations (empty by default), with stable, non-recycled
   organization ids; keep import links separate from TenantGrant on its side, as upstream says.
3. Treat rem0te's business ids as opaque and stable; never match them by name.
4. When ClientSt0r becomes the name authority after onboarding, stop reading a rem0te business it already names
   (rem0te withdraws the offer when a link to the hub's organization is made).
5. Keep `ticket-rmm-v1` (revision 3) running unchanged alongside.

Evidence: `apps/api/scripts/unit-connect-directory.mjs`, `apps/api/scripts/e2e-connect-directory.mjs` (three synthetic
loopback hubs built from the vendored SDK, two operator tenants), and K2's `e2e-connect-sync.mjs`, whose grants are now
made through this path. **No run against a real ClientSt0r.**

### 12D. Proposal P22: rem0te-clientst0r/1 between ClientSt0r (hub) and rem0te, and moving off ticket-rmm-v1 (rem0te 0.274, K4)

**Status: built on rem0te's side, off by default (Connect is off unless `AGIT8OR_CONNECT=on`, and every business stays
on `ticket-rmm-v1` until an administrator switches it), tested only against a synthetic loopback hub; ACCEPTED by Rem0te's owner (2026-12-23, recorded with rem0te 0.274);
awaiting ClientSt0r, whose side has not recorded an agreement here. `ticket-rmm-v1` (revision 3) is unchanged and remains
the default.**

Rem0te's owner decided (2026-12-23): the live checks in item 5 run on a test pairing before any real business is
switched, and until then every business stays on `ticket-rmm-v1`; the upstream catalog change in item 4 is pursued after
agit8or-connect PR #39 merges (rem0te roadmap item `connect.clientst0r-more-conditions`).

rem0te 0.274 implements the catalog's `rem0te-clientst0r/1` (agit8or-connect `34da998`, catalog 0.4.0) and now
advertises it (security-invariants §277, `docs/connected-applications.md`, Alerts and tickets):

- **To ClientSt0r**: `alert.raised`, `alert.updated`, `alert.resolved` (rem0te.alert/1: `incident_id` = rem0te's
  alert id, `asset_id` = rem0te's computer id, `severity`, `condition` `device_offline` or `patch_overdue` only) as
  they happen, and `rem0te.device.health` (`device_id`, `online` / `offline` / `unknown`) every 5 minutes, only when
  the state changed or on the daily reconciliation. `tenant` is rem0te's business id. Only for a business linked over
  customer-directory/1 with operational access that names those event types.
- **From ClientSt0r**: `clientst0r.ticket.status` (msp.ticket/1). rem0te correlates it by `incident_id` with an alert
  of the business the event's tenant grant names, and shows it on the alert, the computer and the business. It never
  acknowledges or resolves an alert, never marks a computer healthy, and starts nothing.
- **Never both.** A business's alerts move from `ticket-rmm-v1` to Agit8or Connect only by an explicit, audited switch
  in rem0te. After it, an alert the profile carries is raised over Connect and never over `ticket-rmm-v1`; other kinds
  stay on `ticket-rmm-v1`; each alert keeps the path it was raised on for its whole life; with no usable connection a
  raise falls back to `ticket-rmm-v1`. The same rem0te alert id is the incident id on both paths.
- **Capabilities** list the connection's tenant grants (`{remote_tenant, local_tenant, scopes}`, PROTOCOL.md §10).

Asked of ClientSt0r (proposals only):

1. Advertise `rem0te-clientst0r/1`; grant rem0te `events:publish`; ask rem0te for `events:publish` to send ticket status.
2. Deduplicate on its side too: an incident id seen over `ticket-rmm-v1` and then over Connect (or the reverse) is
   one incident and one ticket. rem0te never sends the same alert over both, but a hub that received an alert over
   `ticket-rmm-v1` before a switch will keep receiving that alert's updates there.
3. Send `clientst0r.ticket.status` only for incidents rem0te sent it, with `tenant` = the hub's customer id of the
   grant; treat it as informational (MSP_INTEROP.md host step 5).
4. **Contract gaps, for upstream (not for ClientSt0r alone):** msp.ticket/1 carries no ticket URL, so rem0te cannot link
   to the ticket page; rem0te.alert/1 carries only `device_offline` and `patch_overdue`, so disk, CPU, memory, service,
   event-log, reboot-pending, backup and security alerts cannot move off `ticket-rmm-v1` yet. Either needs an additive
   catalog change agreed upstream first.
5. Live checks before any business is switched in production: a staging pair, a switched business, an offline alert
   raised and resolved, a ticket status received, and `ticket-rmm-v1` still carrying every other business.

Evidence: `apps/api/scripts/unit-connect-clientst0r.mjs`, `apps/api/scripts/e2e-connect-tickets.mjs` (a synthetic
loopback hub built from the vendored SDK, `ticket-rmm-v1` configured beside it, the real monitoring sweep, a scratch
database). **No run against a real ClientSt0r.**

### 12E. Proposal P23: Linux patch-management incidents as ClientSt0r tickets (rem0te 0.277, Linux programme batch 13)

**Status: proposed to ClientSt0r; NOT AGREED; nothing is built on either side for it.** rem0te sends nothing new to
ClientSt0r: no event type, field, route or revision changes, and rem0te's `ticket-rmm-v1` path is not used for these
incidents. P20–P22 (Agit8or Connect, customer-directory/1, rem0te-clientst0r/1) are the sections above; this
proposal takes the next number and names how it would ride on whichever path the owners agree.

rem0te 0.277 records five kinds of Linux patch-management incident per customer, each one open notice per subject
until it clears (`LinuxPatchNotice`, security-invariants §284), and emails each once to the customer's confirmed
recipients:

| Kind | Subject | Clears when |
|---|---|---|
| `rollout_halted` | a Proxmox VE rolling maintenance (rem0te's rollout id) | it is resumed, canceled or completed |
| `ring_halted` | a Linux deployment paused automatically by its failure threshold | it is resumed, canceled or completed |
| `step_failed` | a failed Linux install, container change, reboot or snapshot (rem0te's record id) | a later success of the same kind on the same device, or 7 days |
| `backup_stale` | a Proxmox VE cluster whose backup policy one or more guests fail | every guest's backup evidence is recent again |
| `reboot_overdue` | a Linux computer that has reported a required reboot for longer than 72 h, or whose reboot escalated | it no longer requires one |

Asked of ClientSt0r (proposals only):

1. **One ticket per notice, never two.** The notice id is stable for the subject's whole open life and reused when the
   same subject opens again; ClientSt0r would deduplicate on it exactly as on an alert's incident id (P22 item 2), and
   on re-open append to the same ticket rather than open another.
2. **Recovery status updates the ticket.** When the notice clears, rem0te would send the clearing (kind, subject,
   `resolved_at`, and in words what cleared it: "resumed", "verified after reboot", "backups recent"); ClientSt0r
   would add it to the ticket and may close it by its own rule. rem0te never closes a ticket and ClientSt0r never
   clears a notice: a peer records and requests, rem0te authorizes, executes and reports.
3. **Ids and closed values first.** The payload would carry the notice id, kind, customer (as the mapped
   organization), device or cluster id, opened and resolved times, and rem0te's own title and detail through
   `redactForPeer`; never a package manifest, a host credential, a RustDesk ID, an approver's identity or a policy.
4. **Transport.** Either as an additive `condition` of rem0te.alert/1 over Agit8or Connect (needs the upstream
   catalog change P22 item 4 already names: `patch_overdue` exists, `reboot_pending`, `backup` and a maintenance
   condition do not), or as alert events of revision 3 `ticket-rmm-v1` with a new alert kind. rem0te proposes the
   first and will not build either until ClientSt0r answers and the owners choose.
5. **Opt-in on both sides**, like P19: off unless rem0te's switch and the peer's signed capabilities both name it.

Evidence for what rem0te records today: `apps/api/scripts/unit-linux-overview.mjs`,
`apps/api/scripts/e2e-linux-overview.mjs` (a loopback SMTP sink, a scratch database). **No ClientSt0r was run or
changed.**

### 12F–12O. Proposals P24–P33: what the ClientSt0r 19-feature programme needs from the contract (rem0te 0.278.1)

**Status of every proposal below: proposed to ClientSt0r; NOT AGREED; nothing is built, sent, served or advertised by
rem0te for any of them.** rem0te 0.278.1 files the protocol only, as the owner's directive of 2026-12-24 asks
(ClientSt0r's 19-feature completion programme: rem0te supplies endpoint facts, ClientSt0r owns billing, tickets,
quoting, QBRs, procurement and the customer record). Proposed JSON Schemas are generated from `PROPOSED_SCHEMAS` in
`apps/api/src/integration/contract.ts` into `docs/contracts/ticket-rmm-v1/proposed/` (P30 and P31 have none: neither
is a `ticket-rmm-v1` message); `CONTRACT_REVISION` stays 3 and none of them is in `CONTRACT_SCHEMAS`.

Rules common to all ten, so they are not repeated in each:

- **Additive and opt-in on both sides (P19).** rem0te sends, serves or advertises a proposal only to a peer whose
  signed capabilities document (P12) lists its feature **and** when rem0te's `CLIENTST0R_PROPOSED_FEATURES` names it.
  A peer that does not list it sees nothing new; a strict revision-3 validator is never handed an unknown field (R2).
- **No revision until both sides agree here (section 9).** Then each gets a revision number, its schemas move out of
  `proposed/`, and signed examples are recorded and reproduced byte for byte.
- **Authority does not move.** Approval, signing, scoping, maintenance windows, blackouts, containment and execution
  stay in rem0te (section 1). A ticket, an AI suggestion or an integration credential authorizes nothing.
- **Facts, never verdicts or secrets.** Ids and closed values first; any free text passes `redactForPeer`; never a
  price, an eligibility verdict, an invoice figure, a hostname, an address, a user, a RustDesk id, a credential, an
  install token or a decrypted vault value.
- **Not duplicated.** Where an earlier proposal already covers a part, the part is named here and not re-proposed:
  P10 (computer summary), P13–P15 (revision 5), P17 (security summary), P18 (ticket links for findings), P22
  (rem0te-clientst0r/1 and its dedupe item 2), P23 (Linux patch incidents), and ClientSt0r's R7, R8, R9 and R12.

#### 12F. P24 — Signed managed-device inventory snapshots (billable evidence) — feature `inventory_snapshots_v1`

Per mapped organization, rem0te would take an immutable inventory snapshot daily (00:00 UTC) and on request, and
serve it read-only:

- `GET /api/integration/v1/inventory/snapshots?organization_id=&after=` (schema `inventory-snapshot-list`:
  `snapshot_id`, `taken_at`, `trigger`, `rule_version`, `stale_after_days`, `member_count`, `counts`, `digest`) and
  `GET /api/integration/v1/inventory/snapshots/{snapshot_id}?organization_id=&cursor=` (`inventory-snapshot-page`:
  members, 500 per page, ordered by `rem0te_endpoint_id`). Signed requests with a delegation scope `inventory:read`;
  responses signed `rem0te-http-resp-v1` over the request nonce (ClientSt0r's Q-2, for these routes only).
- Signed event `inventory.snapshot_taken` (`inventory-snapshot-event`, signed under `rem0te-inventory-event-v1\n`) on
  its own per-(peer, organization) sequence, gap fill `GET …/inventory/events?after=`.
- A member is `{rem0te_endpoint_id, site_id, platform, os {caption, build}, device_class, agent {type, version},
  enrolment, connectivity, inventory_state (active | offline | stale | retired | pending), last_check_in_at,
  retired_at, retired_reason (archived | decommissioned | replaced | agent_removed), replaced_by, replaces, exclusion
  (none | lab | spare | customer_owned_unmanaged | other), serial_present}`; `identity` only with P29. `counts` are
  by inventory state × device class × platform × excluded; `digest` is sha256 of the canonical member list;
  `rule_version` and `stale_after_days` state the rules the snapshot used.
- Re-reading a snapshot never changes it (replay gives the same digest); a re-enrolled device is one member with
  `replaces`, never two; a retired device stays listed with its reason; Customer A's delegation never reads B.

**ClientSt0r would:** acknowledge; verify signatures; compute its own eligible counts from the members (rem0te states
facts, ClientSt0r decides billing eligibility, pricing and adjustments); store `snapshot_id` and `digest` as its
evidence; use `replaced_by` to avoid double counting; mark a count stale or unverified when the newest snapshot is
older than its own threshold (its 92.2). **Questions:** (a) is daily enough, or month-end only? (b) members, or counts
only, for small customers? (c) this over Connect `msp-endpoint-inventory/1` (agit8or-connect #39) for billing, with
K5 kept for asset sync?

#### 12G. P25 — More proposable catalog actions, parameter schemas and verification (answers R8) — feature `actions_r8_v1`

- `/capabilities` gains `action_schemas` (schema `action-schemas`): for every proposable action `{id, version,
  params_schema, platforms, min_agent, risk, approvals, rollback, repeat_safe}`; `params_schema` is a closed JSON
  Schema.
- Proposable under the feature: `windows.service.restart@1` (closed allowlist), `windows.reboot.schedule@1`,
  `windows.reboot.cancel@1`, `windows.disk.cleanup@1` (new; closed categories, never user documents; an agent release
  and a §14 review first), `linux.services.restart@1`, `linux.reboot@1`. `windows.service.start@1` is unchanged.
- `windows.update.install@1` leaves `features.actions`: it is a patch deployment, never one computer (§15), so a
  single-computer proposal for it can never be accepted today. Instead `POST /api/integration/v1/patch-deployments`
  (`patch-deployment-proposal-request`: `rem0te_endpoint_ids`, `kbs`, reason, origin, `ticket_ref`, `alert_id`)
  becomes a deployment **awaiting rem0te's approvals**.
- The proposal request gains an optional `alert_id` (`action-proposal-request-r8`); the proposal view gains
  `alert_id`, `scheduled_for` (the approved window start) and `verification {state: verified | unresolved |
  unavailable, alert_id, observed_at}` from rem0te's own monitoring after the action ends (`action-proposal-r8`).
  `succeeded` without `verified` is never "fixed"; this is how ClientSt0r's P5 note ("verifying until monitoring
  confirms recovery") becomes a field.

**ClientSt0r would:** read `action_schemas` instead of its `KNOWN_ACTIONS`; render parameters from the schema; show
`verification`; keep treating approval as rem0te's alone (`approval_url` unchanged); acknowledge §14 (maintenance
actions are high risk and always need two approvers) and that an identical repeat runs once.

**rem0te's side (0.293, §300), built and switched off.** The six actions are proposable, and `/capabilities` carries
`action_schemas` (as `proposed/capabilities-r8`: the revision 3 document plus `action_schemas`), only when this
server's `CLIENTST0R_PROPOSED_FEATURES` names `actions_r8_v1` **and** ClientSt0r's signed capabilities list it;
otherwise nothing changes and `CONTRACT_REVISION` stays 3. `linux.reboot@1` is proposed with `{"basis": "required" |
"authorized"}` only: the grace, the logged-in-users rule and the required units come from the customer's Linux reboot
policy, never the peer. Each entry's `risk` is the most the action can carry; the proposal's own `risk` and
`approvals_required` decide for a computer. Not built: the patch-deployment route, `alert_id`, `scheduled_for`,
`verification`. From 0.293 (the owner's decision of 2026-12-24) a maintenance window or patch blackout on the computer holds any proposal: `409 PROPOSAL_HELD` with the window and its end, no plan, re-asked when the window ends (by rem0te's sweep, or the peer re-asking the same key).

#### 12H. P26 — Alert evidence, freshness and recovery observation (extends P13; answers R12 and CR-3) — revision 5

Not a new revision: it adds to the revision 5 already proposed in section 5B and is delivered under P13's rule (only
to a peer declaring revision 5, on a separate sequence, so an older peer sees nothing).

- `Alert` at revision 5 (schemas `alert-r5`, `alert-event-r5`) gains `evidence {metric, value, threshold, unit,
  subject}` (subject: a volume such as `C:` or a service name from the monitor's own allowlisted configuration),
  `observed_at`, `freshness: fresh | stale`, `recovery {observed_at, value, by: monitor | person} | null` and
  `maintenance {held, until}`.
- `Alert.kind` gains, besides P13's `AGENT_SILENT`: `DRIVE_FREE`, `UPTIME_LONG`, `UPDATES_MISSING`, `UPDATE_FAILED`,
  `WARRANTY_EXPIRING`, `BACKUP_STALE`, `BACKUP_FAILED`, `DISK_FORECAST`, `NETWORK_MONITOR`, `SECURITY_POLICY_DRIFT`.
  P23's Linux incidents could ride the same revision if the owners choose that transport.
- A delayed event never overwrites newer evidence: `observed_at` and the per-organization sequence order them.

**ClientSt0r would:** accept the kinds and fields at revision 5; answer P13's questions (a)–(c); keep reading
`alert.resolved` and `recovery` as "recovery observed", never as "ticket done".

**rem0te 0.294 (§301): built, switched off.** The eleven kinds and the fields above are built behind P19
(`alert_events_r5` in `CLIENTST0R_PROPOSED_FEATURES` and in the peer's signed `features`) plus P13's declaration
(`contract_revision` ≥ 5 in the same signed document; added to the proposed `peer-capabilities` schema). They ride
their own per-organization sequence (`revision=5` gap fill); a peer that is not a revision 5 peer gets none and no
gap. Not built: evidence on the eight revision 3 kinds (they stay on the revision 3 feed, unchanged, for every peer;
moving them would make one alert's events depend on which revision a peer declared at the time — a question for
ClientSt0r with (a) of §5B). One signed example: `proposed/examples/alert-event-r5.drive-free.json` (TEST-ONLY keys).

#### 12I. P27 — Ticket state back to rem0te (answers R9) — feature `ticket_state_v1`

`POST /alerts/{alert_id}/ticket` (schema `alert-ticket-link-r9`) accepts an optional `ticket_state: open |
acknowledged | resolved | closed` with its `state_at`; a newer `state_at` wins and an older one is ignored. rem0te
shows it on the alert as a view: it never acknowledges, resolves or suppresses an alert and never marks a computer
healthy — the same rule rem0te 0.274 applies to Connect's `clientst0r.ticket.status` (P22, §277).

**ClientSt0r would:** send state changes for tickets linked to rem0te alerts; accept that rem0te ignores an older
`state_at`; never expect a ticket state to change rem0te's alert.

**rem0te 0.295 (§302): built, switched off.** Behind P19 (`ticket_state_v1` in `CLIENTST0R_PROPOSED_FEATURES` and the
peer's signed `features`); a `state_at` more than five minutes ahead of rem0te's clock is refused (it would pin the
view). Without the feature the body stays revision 3's strict `alert-ticket-link`.

#### 12J. P28 — Action-proposal and fix status as signed events (answers R7) — feature `proposal_events_v1`

Signed `rem0te-event-v1` events (schemas `proposal-event`, `signed-proposal-event`) of the types
`proposal.awaiting_approval | approved | scheduled | dispatched | succeeded | failed | rejected | canceled | expired |
not_executed | unknown | verified | unresolved`, carrying the P25 proposal view, on a per-proposal sequence from 1,
delivered by the existing integration worker (its retry and backoff unchanged), gap fill
`GET /action-proposals/{job_id}/events?after=`. Polling `GET /action-proposals/{job_id}` keeps working. Revision 3's
`fix.*` events (P5) are unchanged.

**ClientSt0r would:** consume the events, keep polling as a fallback, deduplicate on `event_id`, and order by
`sequence`.

**rem0te 0.295 (§302): built, switched off.** Behind P19 (`proposal_events_v1`). Each step a plan passes through is
written once, from rem0te's own state (the approval signer, the agent, the monitor's final verdict); a proposal first
seen after the switch is turned on gets its whole path from `awaiting_approval`. `verified` / `unresolved` follow
`succeeded` only once the monitor's verdict is final. The view carries P25's `alert_id`, `scheduled_for` and
`verification` (P25 itself is still not agreed). Signed example: `proposed/examples/proposal-event.verified.json`.

#### 12K. P29 — Device correlation identifiers for MDM and asset matching — feature `device_identity_v1`

P10's computer summary and P24's members gain `identity {serial, serial_quality: ok | placeholder | missing,
manufacturer, model, hardware_hash, entra_device_id, entra_join: azure_ad | hybrid | workplace | none | unknown,
mdm_enrolment: enrolled | not_enrolled | unknown, mdm_enrolment_id, observed_at}` and `lineage {replaces,
replaced_by}` (schema `computer-summary-proposed`). Every identifier is read **on the device** by rem0te's agent; rem0te
makes no Graph or Intune call (owner decision 2026-11-21; ClientSt0r owns M365 provisioning, licences and its
customers' MDM workflows). `hardware_hash` is a sha256, never the raw SMBIOS value.

**ClientSt0r would:** match its MDM and asset records by `entra_device_id` first and serial second, within the
customer only; send an ambiguous match to its own review; never match by hostname; keep history when rem0te reports
a device retired or replaced.

#### 12L. P30 — Path A: retirement and incremental sync on the public API (additive)

Path A (section 3) is ClientSt0r's `Rem0teProvider` reading rem0te's public API, not `ticket-rmm-v1`, so there is no
contract schema. `GET /api/v1/pub/v1/computers` would gain stable `cursor` paging ordered by id and `updated_since`;
rows would gain `inventoryState`, `retiredAt`, `retiredReason`, `replacedById` and `deviceClass` (`agentVersion` is
already present), documented as the Path A contract; a device hard-deleted from the unassigned pool would be reported
by `GET /pub/v1/computers/removed?since=`. The existing `page` parameter stays, documented as unstable under
concurrent change.

**ClientSt0r would:** retire (not skip) archived and removed rows in `Rem0teProvider`; page with `cursor` and
`updated_since`; read `connectivity` instead of `isOnline`. rem0te may ship the additive fields first (a public-API
addition needs no peer agreement); it is recorded here because ClientSt0r must change to benefit.

#### 12M. P31 — One ticket per alert across ticket-rmm-v1 and Connect (complements P22 item 2 and SR-27)

No message changes, so no schema. Observed in ClientSt0r `connect/profiles.py` at `c90962f2`
(`_rem0te_ticket_integration_handles`, lines 255–275, read through the GitHub API): ClientSt0r already links a
Connect incident to the ticket of the same `incident_id` received over `ticket-rmm-v1` (P22 item 2, as asked), **and**
then suppresses Connect ticket creation for every incident of a customer with any active rem0te `RMMConnection`.
rem0te 0.274 sends a switched business's carried alerts over Connect only (one path per alert, §277), so for that
business no ticket would be opened at all.

**Proposal:** ClientSt0r suppresses a Connect ticket only when it has already received the same `incident_id` over
`ticket-rmm-v1` (the link it already makes), not because a connection exists. rem0te keeps "one path per alert" and
already reports the route per tenant grant in Connect capabilities (§277). Until ClientSt0r answers, rem0te's
documentation tells an operator not to switch a business that also has an active `ticket-rmm-v1` pairing. From
rem0te 0.295 (§302) the switch page warns and the switch requires an explicit acknowledgement (audited) for such a
business; nothing else on rem0te's side changed.
**ClientSt0r would:** change that suppression rule and acknowledge.

#### 12N. P32 — Period summaries and device change history (features 8, 15, 16) — feature `period_summary_v1`

- `GET /api/integration/v1/organizations/{organization_id}/period-summary?from=&to=` (schema `period-summary`,
  delegated `reports:read`): per customer, each figure with `source`, `observed_at`, `completeness_percent` and an
  `unknown` count — device counts by state, class and platform (from P24 snapshots), availability minutes (online,
  agent silent, offline, unobserved), patch compliance per day, security and health score bands, encryption coverage,
  warranty expiring and expired, OS and application end-of-support counts, alerts by kind, remote support (sessions,
  minutes), remediation outcomes (succeeded, verified, unresolved), monitoring coverage. An unobserved period is
  unknown, never 100%.
- `GET /api/integration/v1/computers/{id}/changes?organization_id=&after=` (`computer-changes`, delegated
  `computers:read`): `EndpointChange` rows (category, change, subject, before and after through `redactForPeer`,
  `detected_at`).

**ClientSt0r would:** present QBRs, sales assessments and asset history from these figures; price nothing from
rem0te; show completeness and unknowns as rem0te states them.

#### 12O. P33 — Hardware, warranty, backup and protection in the computer summary (features 9, 12, 13) — feature `summary_assets_v1`

P10's summary (schema `computer-summary-proposed`) gains `hardware {manufacturer, model, cpu_model, memory_mb,
disks_total_bytes, chassis, bios_date, observed_at}`, `warranty {starts_at, ends_at, source, checked_at}`, `backup
{verdict: never | ok | stale | failing | running | unknown, last_success_at, provider_kind, observed_at}` (null
unless the technician may view backups) and `protection {av, encryption, firewall, observed_at}` in P17's closed
values (pass | fail | unknown | not_applicable). The per-finding detail stays P17's.

**ClientSt0r would:** show them in its Device Workspace; never infer restore verification from `backup.verdict`;
treat `unknown` and a stale `observed_at` as unknown, never healthy.

Evidence for this section: the proposed schemas parse and are generated without drift
(`node scripts/gen-integration-contracts.mjs --check`), and `unit-integration.mjs` and `unit-integration-r3.mjs` still
pass with `CONTRACT_REVISION` 3. **No ClientSt0r was run or changed; nothing was sent.**

### 12F (note, rem0te 0.289). P24: rem0te side built behind P19 — status still NOT AGREED

*(This note belongs to §12F, P24, filed in rem0te 0.278.1. It was written on a branch without that section; at
integration of stack-1237 the two met and the note follows the P24–P33 sections, unchanged.)*

**rem0te side built behind P19 in 0.289. P24 remains proposed to ClientSt0r and NOT AGREED; nothing is served,
advertised or sent unless both switches are on, and both are off by default.** rem0te 0.289 builds exactly P24's
proposed shapes (`proposed/inventory-snapshot-list`, `-page`, `-event`, `signed-inventory-snapshot-event`,
unchanged): the two snapshot reads, the signed `inventory.snapshot_taken` event on its own per-(peer, organization)
sequence with gap fill `GET /api/integration/v1/inventory/events?organization_id=&after=`, delegated scope
`inventory:read`, responses signed `rem0te-http-resp-v1` over the request nonce with rem0te's integration key (Q-2,
for these routes only), the event signed under `rem0te-inventory-event-v1\n` with the same key and delivered to
the peer's events URL. It is active only when `CLIENTST0R_PROPOSED_FEATURES` names `inventory_snapshots_v1` and
the peer's signed capabilities list it; rem0te's `/capabilities` then carries `proposed_features:
["inventory_snapshots_v1"]`, and never otherwise. `contract_revision` stays 3.

Details ClientSt0r should check when it answers (a)–(c):

- **digest**: sha256 of ticket-rmm-v1's `canonicalJson` (keys sorted, no whitespace) of the members ordered by
  `rem0te_endpoint_id`, so a reader re-computes it with the contract's own canonicalisation;
- **rule_version** is `1.p24-1`: rem0te's counting rules (1) and the mapping into P24's member (`p24-1`);
- **mappings** from rem0te's stored member, because P24's schema is narrower: platform `unknown` is `other`;
  `enrolment` is `retired` (retired or revoked), `pending` (pending or claimed) or `active`; `replaces` names one
  computer (the first in id order) while each replaced one still says `replaced_by`; the device-reported caption
  passes `redactForPeer`; a version that is not a short version word is null;
- **trigger** `on_request` is a snapshot a person took in the console; the list is oldest first, `after` a
  snapshot id; `identity` (P29) is not sent from this build.

Evidence: `apps/api/scripts/unit-inventory-peer.mjs` and `apps/api/scripts/e2e-inventory-peer.mjs` (a loopback
reference peer: off with either switch alone; with both, signed pages verify, the digest re-computes from the
members, 103 active eligible computers count 103, another business's snapshot is never served, a replay is refused
and a re-read is identical). **No run against a real ClientSt0r.** Roadmap `cs.billable-inventory-peer`.

### 12N–12O (note, rem0te 0.296). P32 and P33: rem0te side built behind P19 — status still NOT AGREED

**rem0te side built behind P19 in 0.296. P32 and P33 remain proposed to ClientSt0r and NOT AGREED; nothing is
served, added or advertised unless both switches are on, and both are off by default.** rem0te 0.296 builds exactly
the proposed shapes (`proposed/period-summary`, `computer-changes`, and the four P33 groups of
`computer-summary-proposed`, unchanged). Each feature is active only when `CLIENTST0R_PROPOSED_FEATURES` names it
(`period_summary_v1`, `summary_assets_v1`) and the peer's signed capabilities list it; rem0te's `/capabilities` then
names the active ones in `proposed_features`, and never otherwise. With P32 off both routes answer the contract's
404 before the delegation token is read; with P33 off the P10 summary is revision 3's. `contract_revision` stays 3.
P32's responses are signed `rem0te-http-resp-v1` over the request nonce with rem0te's integration key (Q-2, as for
P24's reads); the P10 summary stays unsigned, as revision 3 has it.

Details ClientSt0r should check when it answers:

- **period**: `from` and `to` are UTC days (`YYYY-MM-DD`, both included, at most 400; neither means the last 30 whole
  days); the answer's `from`/`to` are the bounds as instants, `to` exclusive. The figures are rem0te's local period
  summary (0.284), computed for the delegated technician, who must see every computer of the business (otherwise 403
  `WHOLE_CUSTOMER_REQUIRED`). A figure that technician may not see has no values, `observed_at` null and
  `completeness_percent` 0: read it as unknown to you, never as zero.
- **device_counts** is the business's newest inventory snapshot taken in the period (P24's facts, as stored):
  `members`, `state:<s>`, `class:<c>`, `platform:<p>`, `excluded`; `unknown` counts members whose platform is unknown.
  No snapshot in the period: 0% complete, no count. No eligibility figure.
- **changes**: delegated `computers:read`; oldest first, `after` a `change_id`, up to 500 a page. rem0te's categories
  map to P32's eight (disk and printer are `hardware`); a re-enrolment and a confirmed duplicate's two rows are
  `lifecycle` with fixed subjects and no values (the other computer is never named); the values of identity rows
  (hostname, console name), serial numbers and domains are withheld (serials are P29's); every other subject and
  value passes `redactForPeer`. A row written while the computer belonged to another business is never served.
- **P33**: groups only with `computers:view` on the computer; `protection` only with `security:view`; `backup` null
  without `backups:view`; `backup.provider_kind` is `multiple` when several providers back it up; `warranty.source`
  is `none` for a source P33 does not name. Under an `integration` pause the groups are left out and P32 is 403
  `CONTAINED`.

Evidence: `apps/api/scripts/unit-period-summary-peer.mjs` and `apps/api/scripts/e2e-period-summary-peer.mjs` (a
loopback reference peer: off with either switch alone, each feature on its own, the token not consumed while off,
signed pages verify, scope, redaction, backup hidden without backup view, pagination). **No run against a real
ClientSt0r.** Roadmap `cs.period-summary-peer`, `cs.summary-assets-peer`.
