# ClientSt0r and ticket-rmm-v1: what to consume, and what is still proposed

**Rem0te's implementation is canonical.** ClientSt0r should consume contract **ticket-rmm-v1, revision 3**, as
built in **rem0te 0.158.0** (`00c21a60`) and unchanged in its schemas since (updated for rem0te 0.278.1,
2026-12-24). This directory is the whole interface:

| File | Use |
|---|---|
| `schemas/*.schema.json` | JSON Schema for every agreed message, generated from rem0te's runtime zod schemas (`CONTRACT_SCHEMAS` in `apps/api/src/integration/contract.ts`) |
| `openapi.yaml` | The routes on both sides |
| `examples/*.json`, `examples/revision-3/` | Real signed exchanges from `e2e-ticket-workflow.mjs` and the revision 3 e2e, with the TEST-ONLY keys that verify them in `examples/keys/`. Reproduce your signer against these byte for byte |
| `proposed/*.schema.json` | **Proposals, not contract**: generated from `PROPOSED_SCHEMAS`, checked for drift, and part of no `contract_revision` until both sides agree them in `INTEGRATION_COORDINATION.md` §9 |
| `clientst0r-interop.json` | The last measured run of ClientSt0r's own code against rem0te (3.17.659, 2026-11-11; historical, below) |

Read `contract_revision` from `/capabilities` and use nothing newer than you implement. Revisions only add fields;
a peer may ignore optional fields from a newer revision (README, and R2 in `INTEGRATION_COORDINATION.md` §9B).

## Revision 3: acknowledged 2026-11-11, built in rem0te 0.158

ClientSt0r acknowledged P1–P10 (`INTEGRATION_COORDINATION.md` §5) on 2026-11-11, and rem0te 0.158.0 built its side
(P1–P7, P9, P10; P8 is ClientSt0r's): `/capabilities` reports `contract_revision: 3`, with `capabilities` and the
read-only `diagnostics` catalog. Since then only `examples/revision-3/capabilities.json`'s diagnostic catalog text
changed (0.243.0, 0.254.0, 0.269.0; §2 of the coordination file names each); no schema in `schemas/` changed.

Where ClientSt0r is, as it reports (rem0te has not run it): revisions 1–3 supported, each validated strictly, 149/0
against rem0te 0.194.3 (2026-12-13). Its ticket panel calls the revision 3 routes (diagnostics, fix referrals, control
launch, handoffs, the computer summary) on an unreleased branch, only while an install setting is on, and that setting
stays off until its cross-peer scenario s14 passes against a real rem0te, which has not run yet (2026-12-20, §9B).

A fix referral does not need `signed_actions`: `POST /fixes` with `action: null` is a staff note on the computer and
runs nothing, so ClientSt0r may offer it to any revision 3 rem0te (its Q-R3-3, answered in rem0te 0.278.1, §9B).

## Proposed, not agreed (nothing below is sent by rem0te until agreed)

Every pending change is in one table, `INTEGRATION_COORDINATION.md` §12, with its status and rem0te's roadmap id.
rem0te builds its side of a proposal only behind P19's double opt-in: its own `CLIENTST0R_PROPOSED_FEATURES` switch
**and** the feature in your signed capabilities document (P12).

| Proposal | What | rem0te's side | Schemas in `proposed/` |
|---|---|---|---|
| Revision 4, P11–P12 (§5A) | Device summary through your gateway (`device_timeline_v1`); your own capabilities document | Built behind P19 (0.34) | `peer-capabilities`, `timeline-*` |
| Revision 5, P13–P15 (§5B) | `AGENT_SILENT` alerts, tray support requests and their reads, only to a peer declaring revision 5 | Not built; nothing sent | — |
| Revision 6, P16 (§5C) | Create ticket in ClientSt0r (`ticket_create_request_v1`) | Built behind P19 (0.48) | `ticket-create-request-*` |
| Revision 7, P17 (§5D) | A device's security summary (`security_findings_v1`); your review of 2026-12-10 set six conditions | Built behind P19 (0.154) | `security-snapshot-*` |
| Revision 8, P18 (§5E) | Ticket links for findings and device state | Local half only | — |
| P19 (§12A) | A proposed feature is on only when both sides switch it on | Built (0.189) | — |
| P20–P22 (§12B–§12D) | Agit8or Connect, customer-directory/1 and rem0te-clientst0r/1 (outside this contract) | Built, off by default (0.271–0.274) | — |
| P24 (§12F) | Signed managed-device inventory snapshots: you compute billable counts from rem0te's facts | Schemas only | `inventory-snapshot-*`, `signed-inventory-snapshot-event` |
| P25 (§12G) | More proposable actions with parameter schemas and recovery verification; patch deployments instead of `windows.update.install@1` (your R8) | Schemas only | `action-schemas`, `action-proposal-request-r8`, `action-proposal-r8`, `patch-deployment-proposal-request` |
| P26 (§12H) | Alert evidence, freshness, recovery and eleven more kinds, at revision 5 with P13 (your R12, CR-3) | Schemas only | `alert-r5`, `alert-event-r5` |
| P27 (§12I) | Ticket state back to rem0te, shown as a view (your R9) | Schema only | `alert-ticket-link-r9` |
| P28 (§12J) | Proposal status as signed events (your R7) | Schemas only | `proposal-event`, `signed-proposal-event` |
| P29 (§12K) | Device identifiers for MDM and asset matching, read on the device | Schema only | `computer-summary-proposed` (`identity`, `lineage`) |
| P30 (§12L) | Path A: retirement, replacement and cursor paging on the public API | Nothing built | — (public API, not this contract) |
| P31 (§12M) | One ticket per alert across this contract and Connect: suppress on the incident id only | Nothing to build on rem0te's side | — |
| P32 (§12N) | Period summaries and device change history | Schemas only | `period-summary`, `computer-changes` |
| P33 (§12O) | Hardware, warranty, backup and protection in the computer summary | Schema only | `computer-summary-proposed` (four groups) |

P23 (§12E, Linux patch-management incidents as tickets) is filed by rem0te 0.277 on the same integration stack.

## Historical: ClientSt0r 3.17.659 did not interoperate (2026-11-11)

Kept as the record of why revision 2 moved ClientSt0r to rem0te's Ed25519 protocol. ClientSt0r reports this closed
since 3.17.664 (revision 2 released, 141/0 against rem0te 0.68.0, 2026-11-19) and revision 3 since 2026-12-13
(`INTEGRATION_COORDINATION.md` §8 and §9B); rem0te has not re-run `interop-clientst0r.mjs` against a later
ClientSt0r, so `clientst0r-interop.json` still records the 3.17.659 run.

`apps/api/scripts/interop-clientst0r.mjs` starts a real rem0te API on a scratch database and runs
`scripts/clientst0r-interop/drive.py` inside a disposable ClientSt0r: its own Django, sqlite, and its own
`psa_ai.services.processor` and `integrations.ticket_rmm` code. Last run against ClientSt0r
**3.17.659, commit `a5f83826c059af20a74f100b74045405c93aa02a`**:

| # | Where | ClientSt0r does | rem0te expects | Observed |
|---|---|---|---|---|
| 1 | **Request signing** | HMAC-SHA256 with a shared secret (`integration_outbound_secret`). Headers `X-Integration-Key-Id`, `-Timestamp` (±300 s), `-Nonce`, `-Signature`. Canonical string `METHOD\nPATH\nTS\nNONCE\nsha256(body)`, path without query and without audience | Ed25519, one key pair per direction. Headers `rem0te-key-id` (`{peer}/{kid}`), `rem0te-timestamp` (±120 s), `rem0te-nonce`, `rem0te-signature`. Canonical string `rem0te-http-req-v1\n{audience}\n{METHOD}\n{path?query}\n{ts}\n{nonce}\n{sha256}` | `refresh_capabilities` → *"The RMM answered HTTP 401."* |
| 2 | **Capabilities** | A flat `capabilities` list (`analysis.jobs`, `rmm_handoff`, …) and a pinned `tenant.id`: one pairing is one customer | `features` (an object), `contract_revision`, and `organizations`: one peer serving several businesses, one organization per business | `record_capabilities(rem0te's real document)` → *"did not say which tenant … cannot be paired"*, and no capabilities recognised |
| 3 | **Callbacks** | Events verified with the HMAC inbound secret and `X-Integration-*` headers | Events signed by rem0te's Ed25519 key over `rem0te-event-v1\n{canonical event}` (jobs) or `rem0te-alert-event-v1\n…` (alerts), sent with rem0te-* request headers | rem0te's signed `job.succeeded` → ClientSt0r `/api/integration/v1/events` **401** *"Request signature not accepted."* |
| 4 | **Job request** | `processor.job_payload`: `job_id`, `kind`, `business_id`, `actor{id,delegation}`, `profiles[{id,name,provider,location}]`, `evidence_digest`, `processing_location`, `inference_url`, `events_url`; `ticket{id,ref,revision}` | `job-request`: `technician_id`, `ticket{id,revision,subject,body,comments}`, `model_profiles` (names rem0te's peers file allows), `evidence`; the delegation token in the `rem0te-delegation` header bound to the body by `req_sha256`; no URLs (they live in rem0te's root-owned peers file) | Schema: missing `technician_id`, `ticket.subject`, `ticket.body`, `model_profiles`; unknown `ticket.ref` and nine top-level keys |

Also in ClientSt0r's code, not exercised by the run because pairing fails first:

| ClientSt0r calls | rem0te |
|---|---|
| `GET /jobs/{ClientSt0r's job.id}` | Jobs are rem0te's: `GET /jobs/{job_id}` takes the `job_id` rem0te returned, with a `ticket_analysis:read` delegation token |
| `POST /handoffs`, `/diagnostics/requests`, `/fixes`, `/remote/launch` | **No such routes.** A fix is an *action proposal* (`POST /action-proposals`, catalog only, independently approved on rem0te's signer). Remote launch is a technician in rem0te's portal. Diagnostics are the evidence in a job |
| Event types `job.completed`, `job.cancelled` | `job.succeeded`, `job.partial`, `job.failed`, `job.expired` (plus `job.accepted`, `job.running`) |
| Idempotency in an `Idempotency-Key` header | `idempotency_key` in the body; the same key with another body is `409 IDEMPOTENCY_CONFLICT` |
| JSON with sorted keys | Signatures cover the bytes sent. The *delegation* binding is `sha256(canonical JSON of the parsed body)`: RFC 8785-style, keys sorted |

## Business binding

The binding is `(peer, organization_id) → business`, one to one in both directions, and a Platform Admin creates
it in rem0te with step-up. A ClientSt0r that serves several customers is **one peer with one organization per
customer**: every request names its `organization_id`, and nothing is ever matched by name. Two customers each
with a PC called `FRONTDESK` stay apart because computers are named by `rem0te_endpoint_id`, and an id from
another organization's business is refused (`e2e-ticket-workflow.mjs`, "Two customers, identically named PCs").
`/capabilities` lists the calling peer's organizations, each with its `business_id`, `business_name` and
`paused` (the containment kinds in force, never the reason), so a peer operator can check the mapping. These are
shown, not accepted: no route takes a business id.

ClientSt0r's single-tenant pin (`tenant.id`) maps onto this as one ClientSt0r customer equals one
`organization_id`. ClientSt0r can keep its one-customer-per-pairing rule by checking that `organizations`
contains exactly the organization it pinned.

## What closed the gap (ClientSt0r side, as of 2026-11-11)

1. Generate an Ed25519 request key and a separate delegation key. Give rem0te's operator the public halves for
   the peers file. Sign requests and delegation tokens as `examples/` shows, and check your output against them.
2. Verify rem0te's requests to `/inference` and `/events` with rem0te's key from `/capabilities.signing_keys`.
   Sign `/inference` responses over the request nonce.
3. Build `job-request` and `action-proposal-request` bodies, and validate them against `schemas/` before sending.
4. Read `organizations` instead of `tenant.id`, and `features` instead of `capabilities`.
5. Then run `e2e-ticket-workflow.mjs`'s scenarios against the real thing. `interop-clientst0r.mjs` is
   expected to *fail* from that point, and should then be turned into the pass.

## Responsibilities that do not move

- AI provider keys, model choice and customer communication stay in ClientSt0r. Rem0te calls ClientSt0r's
  inference endpoint by profile name and holds no provider key. A draft reply comes back `staff_only` with
  `requires_human_review`, and rem0te has no route that messages a customer.
- An AI suggestion or a ticket referral authorizes nothing. A proposal becomes a plan **awaiting approval** on
  rem0te's approval signer: approvers sign it with passkeys on the signer's own origin, the agent verifies that
  signature and the device binding, and every step is in rem0te's sealed audit log. There is no approve route in
  the portal or the integration.
