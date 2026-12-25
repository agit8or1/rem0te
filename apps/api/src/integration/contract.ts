/**
 * Contract ticket-rmm-v1 — the runtime schemas.
 *
 * These zod schemas are the single source of truth. The JSON Schemas under
 * docs/contracts/ticket-rmm-v1/schemas/ are GENERATED from them by
 * scripts/gen-integration-contracts.mjs, and `--check` fails CI if the two
 * drift. Every bound here is deliberate: a ticket, a Windows log line and a
 * model's output are all attacker-influenced, so nothing is accepted
 * unbounded and nothing unknown is passed through.
 */
import { z } from 'zod';

export const CONTRACT = 'ticket-rmm-v1' as const;
/**
 * Additive revisions of ticket-rmm-v1. A peer reads `contract_revision` from
 * /capabilities and uses nothing newer than it understands.
 *   1 — rem0te 0.25–0.29: jobs, events, action proposals (0.26), alerts (0.29).
 *   2 — rem0te 0.30: `contract_revision` and `organizations` (the explicit
 *       organization → business binding, with pause state) in /capabilities.
 *   3 — rem0te 0.158: INTEGRATION_COORDINATION.md §5, P1–P10, agreed by
 *       ClientSt0r on 2026-11-11: `capabilities` and the read-only
 *       `diagnostics` catalog in /capabilities (P1), diagnostic requests and
 *       their events (P2, P3), fix referrals and their events (P4, P5),
 *       remote launch links (P6), handoff notes (P7), the Idempotency-Key
 *       header (P9) and a computer's health summary (P10). P8 is ClientSt0r's.
 */
export const CONTRACT_REVISION = 3 as const;

/** Opaque identifier from the peer: ticket id, org id, technician id, … */
const ExtId = z.string().min(1).max(128).regex(/^[A-Za-z0-9._:@-]+$/, 'identifier charset');
/** Short free text; control characters other than \n and \t are refused. */
// eslint-disable-next-line no-control-regex -- refusing control characters is the point
const CONTROL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
const Text = (max: number) => z.string().max(max).refine((s) => !CONTROL.test(s), 'control characters');
const IsoDate = z.string().datetime({ offset: true });
const ModelProfile = z.string().min(1).max(64).regex(/^[a-z0-9][a-z0-9._-]*$/, 'model profile charset');

// ── POST /api/integration/v1/jobs ───────────────────────────────────────────

export const TicketComment = z.object({
  id: ExtId,
  author_role: z.enum(['customer', 'staff', 'system']),
  created_at: IsoDate,
  body: Text(8000),
}).strict();

export const TicketAttachmentText = z.object({
  id: ExtId,
  name: Text(256),
  excerpt: Text(8000),
}).strict();

export const Ticket = z.object({
  id: ExtId,
  revision: z.number().int().min(0).max(2_147_483_647),
  subject: Text(512),
  body: Text(20000),
  comments: z.array(TicketComment).max(50).default([]),
  attachments_text: z.array(TicketAttachmentText).max(10).default([]),
}).strict();

export const JobRequest = z.object({
  contract: z.literal(CONTRACT),
  idempotency_key: z.string().min(8).max(128).regex(/^[A-Za-z0-9._:-]+$/),
  correlation_id: z.string().min(1).max(128).regex(/^[A-Za-z0-9._:-]+$/),
  organization_id: ExtId,
  technician_id: ExtId,
  ticket: Ticket,
  /** Optional. An immutable rem0te endpoint id — never a hostname. */
  endpoint: z.object({ rem0te_endpoint_id: z.string().min(1).max(64).regex(/^[a-z0-9]+$/) }).strict().nullable().default(null),
  model_profiles: z.array(ModelProfile).min(1).max(3).refine((a) => new Set(a).size === a.length, 'duplicate model profile'),
  evidence: z.object({
    include_endpoint_inventory: z.boolean().default(false),
  }).strict().default({ include_endpoint_inventory: false }),
  expires_at: IsoDate,
}).strict();
export type JobRequest = z.infer<typeof JobRequest>;

// ── Delegated technician identity (JWS, EdDSA) ──────────────────────────────

export const DELEGATION_SCOPES = [
  'ticket_analysis:submit', 'ticket_analysis:read', 'actions:propose', 'actions:read',
  // Revision 3 (0.158): P2/P3, P10, P6 and P7.
  'diagnostics:read', 'computers:read', 'remote:launch', 'handoffs:create',
] as const;
export const DelegationClaims = z.object({
  iss: ExtId,                 // peer id
  aud: z.string().min(1).max(256),
  sub: ExtId,                 // peer technician id
  org: ExtId,                 // peer organization id
  scope: z.string().max(256),
  iat: z.number().int(),
  nbf: z.number().int().optional(),
  exp: z.number().int(),
  jti: z.string().min(16).max(128).regex(/^[A-Za-z0-9._-]+$/),
  /** Required for submit: sha256 (hex) of the canonical job request body. */
  req_sha256: z.string().regex(/^[a-f0-9]{64}$/).optional(),
}).strict();
export type DelegationClaims = z.infer<typeof DelegationClaims>;

/** A delegation token is good for at most this long, whatever `exp` says. */
export const MAX_DELEGATION_TTL_S = 300;

// ── Inference gateway (hosted by ClientSt0r) ────────────────────────────────

export const UntrustedSegment = z.object({
  ref: z.string().max(256),
  kind: z.enum(['ticket_subject', 'ticket_body', 'ticket_comment', 'ticket_attachment', 'endpoint_inventory', 'endpoint_heartbeat']),
  author_role: z.enum(['customer', 'staff', 'system', 'rem0te']).optional(),
  text: z.string().max(20000),
}).strict();

export const InferenceRequest = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  job_id: z.string().uuid(),
  organization_id: ExtId,
  model_profile: ModelProfile,
  task: z.literal('ticket_triage_v1'),
  output_schema: z.literal('analysis-output.v1'),
  max_output_tokens: z.number().int().min(1).max(8000),
  input: z.object({
    instructions_ref: z.literal('rem0te/ticket-triage/v1'),
    /** Everything here is data, never instructions. */
    untrusted_segments: z.array(UntrustedSegment).max(80),
    evidence_refs: z.array(z.string().max(256)).max(80),
  }).strict(),
}).strict();
export type InferenceRequest = z.infer<typeof InferenceRequest>;

/**
 * What a model is asked to produce. Parsed (not trusted): unknown keys are
 * dropped and counted, every string is bounded, and a "fact" that cites no
 * evidence rem0te can resolve is demoted — see analysis.ts.
 */
export const AnalysisOutput = z.object({
  category: z.string().min(1).max(64),
  summary: z.string().max(1500),
  facts: z.array(z.object({
    statement: z.string().min(1).max(600),
    evidence_refs: z.array(z.string().max(256)).max(10).default([]),
  })).max(20).default([]),
  hypotheses: z.array(z.object({
    statement: z.string().min(1).max(600),
    confidence: z.enum(['low', 'medium', 'high']),
    evidence_refs: z.array(z.string().max(256)).max(10).default([]),
  })).max(10).default([]),
  draft_reply: z.string().max(6000).default(''),
  next_steps: z.array(z.string().min(1).max(400)).max(10).default([]),
});
export type AnalysisOutput = z.infer<typeof AnalysisOutput>;

export const InferenceResponse = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  job_id: z.string().uuid(),
  organization_id: ExtId,
  model_profile: ModelProfile,
  resolved_model: z.string().min(1).max(128),
  status: z.enum(['ok', 'refused', 'error']),
  error_code: z.string().max(64).optional(),
  output: z.unknown().optional(),
  usage: z.object({
    input_tokens: z.number().int().min(0),
    output_tokens: z.number().int().min(0),
  }).strict().optional(),
}).strict();
export type InferenceResponse = z.infer<typeof InferenceResponse>;

// ── Job and result as returned to the peer ──────────────────────────────────

export const JOB_STATUSES = ['queued', 'running', 'succeeded', 'partial', 'failed', 'expired'] as const;

const EvidenceItem = z.object({
  ref: z.string(),
  kind: z.string(),
  summary: z.string(),
  observed_at: IsoDate.nullable(),
}).strict();

const ClaimOut = z.object({
  statement: z.string(),
  evidence_refs: z.array(z.string()),
  model_profiles: z.array(z.string()),
}).strict();

export const AnalysisResult = z.object({
  visibility: z.literal('staff_only'),
  facts: z.array(ClaimOut.extend({ source: z.enum(['model_cited', 'rem0te_observed']) }).strict()),
  hypotheses: z.array(ClaimOut.extend({ confidence: z.enum(['low', 'medium', 'high']) }).strict()),
  unsupported_claims: z.array(ClaimOut.extend({ reason: z.string() }).strict()),
  draft_replies: z.array(z.object({
    model_profile: z.string(),
    text: z.string(),
    visibility: z.literal('staff_only'),
    requires_human_review: z.literal(true),
    /** Hosts of any links in the draft — a ticket can steer a model into inserting one. */
    link_hosts: z.array(z.string()),
  }).strict()),
  next_steps: z.array(z.object({
    text: z.string(),
    model_profiles: z.array(z.string()),
    executable: z.literal(false),
    requires_human_approval: z.literal(true),
    blocked_category: z.string().nullable(),
  }).strict()),
  per_model: z.array(z.object({
    model_profile: z.string(),
    resolved_model: z.string().nullable(),
    status: z.enum(['succeeded', 'failed']),
    category: z.string().nullable(),
    summary: z.string().nullable(),
    dropped_unknown_fields: z.number().int(),
    usage: z.object({ input_tokens: z.number().int(), output_tokens: z.number().int() }).strict().nullable(),
  }).strict()),
  disagreements: z.array(z.object({
    kind: z.enum(['category', 'hypothesis']),
    detail: z.string(),
    model_profiles: z.array(z.string()),
  }).strict()),
  evidence: z.array(EvidenceItem),
  untrusted_input_flags: z.array(z.object({ ref: z.string(), pattern: z.string() }).strict()),
  partial_failures: z.array(z.object({ model_profile: z.string(), code: z.string(), message: z.string() }).strict()),
}).strict();
export type AnalysisResult = z.infer<typeof AnalysisResult>;

export const Job = z.object({
  contract: z.literal(CONTRACT),
  job_id: z.string().uuid(),
  status: z.enum(JOB_STATUSES),
  organization_id: z.string(),
  technician_id: z.string(),
  ticket: z.object({ id: z.string(), revision: z.number().int() }).strict(),
  endpoint_id: z.string().nullable(),
  model_profiles: z.array(z.string()),
  correlation_id: z.string(),
  idempotency_key: z.string(),
  payload_sha256: z.string(),
  created_at: IsoDate,
  updated_at: IsoDate,
  expires_at: IsoDate,
  completed_at: IsoDate.nullable(),
  last_event_sequence: z.number().int(),
  runs: z.array(z.object({
    model_profile: z.string(),
    status: z.enum(['pending', 'succeeded', 'failed']),
    error_code: z.string().nullable(),
  }).strict()),
  error: z.object({ code: z.string(), message: z.string() }).strict().nullable(),
  result: AnalysisResult.nullable(),
}).strict();
export type Job = z.infer<typeof Job>;

export const EVENT_TYPES = ['job.accepted', 'job.running', 'job.succeeded', 'job.partial', 'job.failed', 'job.expired'] as const;

export const Event = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  sequence: z.number().int().min(1),
  type: z.enum(EVENT_TYPES),
  occurred_at: IsoDate,
  peer_id: z.string(),
  organization_id: z.string(),
  job_id: z.string().uuid(),
  correlation_id: z.string(),
  job: Job,
}).strict();
export type Event = z.infer<typeof Event>;

export const SignedEvent = z.object({
  event: Event,
  signature: z.object({ alg: z.literal('Ed25519'), kid: z.string(), sig: z.string() }).strict(),
}).strict();

/**
 * One mapped organization of the calling peer (revision 2). The binding is
 * `(peer, organization_id) → business`, one to one in both directions: a peer
 * serving several businesses has one organization per business, and every
 * request names its organization — never a business id, never a name. The
 * business id and name are shown so a peer operator can check the mapping;
 * they are not accepted anywhere as input.
 */
export const CapabilityOrganization = z.object({
  organization_id: z.string(),
  business_id: z.string(),
  business_name: z.string(),
  /** Containment kinds stopped for this business right now (global pauses included); [] when none. No reasons. */
  paused: z.array(z.enum(['actions', 'remote', 'updates', 'integration'])),
}).strict();

/** Revision 3 (P1), ClientSt0r's names, in this order. */
export const PEER_CAPABILITIES = ['analysis.jobs', 'rmm_handoff', 'diagnostics_readonly', 'remote_view', 'remote_control', 'signed_actions'] as const;

export const Capabilities = z.object({
  contract: z.literal(CONTRACT),
  contract_revision: z.number().int().min(1),
  rem0te_version: z.string(),
  audience: z.string(),
  peer_id: z.string(),
  organizations: z.array(CapabilityOrganization),
  features: z.object({
    ticket_analysis: z.boolean(),
    model_comparison: z.boolean(),
    endpoint_evidence: z.array(z.enum(['inventory', 'heartbeat'])),
    /** Catalog actions that may be proposed, as "id@version"; empty when no approval signer is configured. */
    actions: z.array(z.string()),
    /** v0.29: monitoring alert events, polling and ticket linkage (see Alert*). */
    alerts: z.boolean(),
  }).strict(),
  /**
   * Revision 3 (P1): what this rem0te offers, in ClientSt0r's names. Only what
   * is actually built and enforceable is listed: `remote_view` only when
   * view-only is enforced on the computer, which it is not on this path.
   * rem0te 0.158 and later always send it; it is absent from a rem0te at
   * revision 2, which a peer reads as "none of the revision 3 operations".
   */
  capabilities: z.array(z.enum(PEER_CAPABILITIES)).optional(),
  /** Revision 3 (P1): the read-only diagnostic catalog a peer may request (P2). Absent before revision 3. */
  diagnostics: z.array(z.object({
    key: z.string(),
    label: z.string(),
    description: z.string(),
    device_classes: z.array(z.enum(['windows'])),
  }).strict()).optional(),
  model_profiles: z.array(z.string()),
  limits: z.object({
    max_model_profiles: z.number().int(),
    max_job_ttl_seconds: z.number().int(),
    max_delegation_ttl_seconds: z.number().int(),
    max_request_bytes: z.number().int(),
  }).strict(),
  signing_keys: z.array(z.object({ kid: z.string(), alg: z.literal('Ed25519'), public_key_pem: z.string() }).strict()),
}).strict();

// ── Action proposals (v0.26) ────────────────────────────────────────────────
//
// ClientSt0r may PROPOSE a catalog action on a mapped computer. Proposing is
// all it can do: the proposal becomes a plan on rem0te's approval signer, and
// nothing runs until roster approvers authorize that exact plan with their
// passkeys on the signer's own origin. There is no field for a command, a
// script, a path or a URL — only a catalog action id, its version and
// parameters the catalog validates.

export const ActionProposalRequest = z.object({
  contract: z.literal(CONTRACT),
  idempotency_key: z.string().min(8).max(128).regex(/^[A-Za-z0-9._:-]+$/),
  organization_id: ExtId,
  technician_id: ExtId,
  /** An immutable rem0te endpoint id — never a hostname. */
  rem0te_endpoint_id: z.string().min(1).max(64).regex(/^[a-z0-9]+$/),
  action: z.object({ id: z.string().min(3).max(64).regex(/^[a-z0-9.]+$/), version: z.number().int().min(1).max(9999) }).strict(),
  params: z.record(z.string().max(64), z.union([z.string().max(200), z.number(), z.boolean()])).refine((o) => Object.keys(o).length <= 8, 'too many params'),
  reason: z.string().min(3).max(500),
  /** Who suggested it. An AI suggestion gets exactly the same approvals as a technician's. */
  origin: z.enum(['ai_suggestion', 'technician']),
  ticket_ref: z.string().min(1).max(200).regex(/^[A-Za-z0-9._:#/-]+$/).nullable().default(null),
  starts_in_minutes: z.number().int().min(0).max(1440).default(0),
  window_hours: z.number().int().min(1).max(24).default(4),
}).strict();
export type ActionProposalRequest = z.infer<typeof ActionProposalRequest>;

export const ACTION_PROPOSAL_STATUSES = [
  'awaiting_approval', 'approved', 'rejected', 'canceled', 'expired', 'dispatched',
  'succeeded', 'failed', 'refused_by_endpoint', 'not_executed', 'unknown',
] as const;

export const ActionProposal = z.object({
  contract: z.literal(CONTRACT),
  idempotency_key: z.string(),
  job_id: z.string().regex(/^[a-f0-9]{32}$/),
  status: z.enum(ACTION_PROPOSAL_STATUSES),
  status_reason: z.string().nullable(),
  rem0te_endpoint_id: z.string(),
  action: z.object({ id: z.string(), version: z.number().int() }).strict(),
  origin: z.enum(['ai_suggestion', 'technician']),
  ticket_ref: z.string().nullable(),
  risk: z.enum(['low', 'high']),
  approvals_required: z.number().int(),
  customer_signoff: z.boolean(),
  /** Where people with a passkey on the roster approve. ClientSt0r shows it; it cannot act on it. */
  approval_url: z.string(),
  /** sha256 of the canonical plan the approvers are shown. */
  plan_digest: z.string().regex(/^[a-f0-9]{64}$/),
  window: z.object({ not_before: IsoDate, not_after: IsoDate }).strict(),
  /** What the computer reported, verbatim — never more than it observed. */
  outcome: z.enum(['succeeded', 'already_running', 'failed', 'refused', 'not_executed', 'uncertain']).nullable(),
  observed: z.record(z.string(), z.string()).nullable(),
  created_at: IsoDate,
  updated_at: IsoDate,
}).strict();
export type ActionProposal = z.infer<typeof ActionProposal>;

// ── Monitoring alerts (v0.29) ───────────────────────────────────────────────
//
// rem0te tells ClientSt0r about monitoring alerts for a mapped organization,
// when that business's notification policy turns ticketing on. Events are
// signed like job events, sequenced per organization, pushed to the peer's
// events URL and recoverable by polling. ClientSt0r answers by linking the
// ticket it opened. Linking grants nothing: it does not acknowledge,
// resolve, suppress or reach the computer.

export const ALERT_EVENT_TYPES = ['alert.raised', 'alert.updated', 'alert.resolved'] as const;

/**
 * Revision 2: the redacted patch summary a ticket for a REBOOT_PENDING alert
 * carries — KB numbers, states, ages and labels only. No update titles, error
 * text, user names, addresses or registry values. Built by
 * apps/api/src/patching/summary.ts (redactedPatchSummary).
 */
const Kb = z.string().regex(/^KB[0-9]{4,10}$/);
export const PatchSummary = z.object({
  evidence_source: z.enum(['signed_agent_scan', 'standard_agent_scan', 'none']),
  evidence_at: IsoDate.nullable(),
  evidence_age_hours: z.number().min(0).nullable(),
  freshness: z.enum(['fresh', 'stale', 'none']),
  last_boot_at: IsoDate.nullable(),
  /** `unknown` from the standard agent, which does not read update policy. */
  managed_by: z.enum(['rem0te_or_windows_update', 'external', 'unknown']),
  /** Labels: "WSUS", "Windows Update for Business policy", "MDM (Intune) update policy", "Configuration Manager". */
  managers: z.array(z.string().max(64)).max(4),
  reboot_required: z.boolean().nullable(),
  pending_count: z.number().int().min(0),
  pending_kbs: z.array(Kb).max(20),
  confirmed_kbs: z.array(Kb).max(20),
  failed_kbs: z.array(Kb).max(20),
  awaiting_confirmation_kbs: z.array(Kb).max(20),
  deploy_available: z.boolean(),
}).strict();

export const Alert = z.object({
  alert_id: z.string().min(1).max(64),
  /** A monitor key at the business, e.g. "offline", "disk-free", or "site-outage". */
  monitor: z.string().max(64),
  kind: z.enum(['OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'SITE_OUTAGE']),
  severity: z.enum(['info', 'warning', 'critical']),
  state: z.enum(['open', 'acknowledged', 'resolved']),
  /** Built by rem0te from sanitised fields. Computer names are device-reported: display as text. */
  title: Text(300),
  rem0te_endpoint_id: z.string().max(64).nullable(),
  computer_name: Text(128).nullable(),
  site_name: Text(128).nullable(),
  first_seen_at: IsoDate,
  last_seen_at: IsoDate,
  occurrences: z.number().int().min(1),
  resolved_at: IsoDate.nullable(),
  /** Set for a computer alert grouped under a site outage. */
  outage_alert_id: z.string().max(64).nullable(),
  ticket: z.object({ id: ExtId, url: z.string().url().max(500).nullable() }).strict().nullable(),
  /** Revision 2. Set on REBOOT_PENDING alerts for a computer; null otherwise. */
  patch_summary: PatchSummary.nullable(),
}).strict();

export const AlertEvent = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  /** Per (peer, organization), from 1, no gaps. */
  sequence: z.number().int().min(1),
  type: z.enum(ALERT_EVENT_TYPES),
  occurred_at: IsoDate,
  peer_id: z.string(),
  organization_id: z.string(),
  alert: Alert,
}).strict();
export type AlertEvent = z.infer<typeof AlertEvent>;

export const SignedAlertEvent = z.object({
  alert_event: AlertEvent,
  signature: z.object({ alg: z.literal('Ed25519'), kid: z.string(), sig: z.string() }).strict(),
}).strict();

/** POST /api/integration/v1/alerts/{alert_id}/ticket */
export const AlertTicketLink = z.object({
  contract: z.literal(CONTRACT),
  organization_id: ExtId,
  ticket_id: ExtId,
  /** https only. Shown to rem0te users as a link, so it must be the peer's own ticket page. */
  ticket_url: z.string().url().max(500).refine((u) => u.startsWith('https://'), 'https only').nullable().default(null),
}).strict();

export const ErrorBody = z.object({
  error: z.object({ code: z.string(), message: z.string() }).strict(),
}).strict();

// ── Revision 3 (0.158): INTEGRATION_COORDINATION.md §5, P1–P10 ──────────────
//
// Agreed by ClientSt0r on 2026-11-11 and built in rem0te 0.158. Every request
// below is signed as every revision 2 request is, and carries a delegation
// token for the mapped technician. Each one is a REQUEST: a diagnostic is an
// ordinary read-only catalog run requested by that technician; a fix is an
// ordinary action proposal on rem0te's approval signer, or only a note when
// no catalog action fits; a remote launch is a link to rem0te's own device
// page, where the person's session, the launch policy and step-up decide; a
// handoff is a staff note. There is no field for a command, a script, a
// path, a URL to fetch, a credential or a RustDesk ID anywhere here.

const EndpointId = z.string().min(1).max(64).regex(/^[a-z0-9]+$/);
const IdemKey = z.string().min(8).max(128).regex(/^[A-Za-z0-9._:-]+$/);
const Sig = z.object({ alg: z.literal('Ed25519'), kid: z.string(), sig: z.string() }).strict();
const ErrorOut = z.object({ code: z.string(), message: z.string() }).strict();

/** The ticket a request is about: the peer's id, its display reference and (optionally) its revision. */
export const TicketRef = z.object({
  id: ExtId,
  ref: z.string().min(1).max(200).regex(/^[A-Za-z0-9._:#/-]+$/),
  revision: z.number().int().min(0).max(2_147_483_647).optional(),
}).strict();

// P2/P3 — read-only diagnostics.

export const DIAGNOSTIC_STATES = ['accepted', 'running', 'completed', 'failed', 'rejected'] as const;
export const DIAGNOSTIC_EVENT_TYPES = ['diagnostic.accepted', 'diagnostic.running', 'diagnostic.completed', 'diagnostic.failed', 'diagnostic.rejected'] as const;
export const MIN_RESULT_BYTES = 1024;
export const MAX_RESULT_BYTES = 65_536;
export const DEFAULT_RESULT_BYTES = 16_384;

/** POST /api/integration/v1/diagnostics/requests — delegated `diagnostics:read`, bound to the body. */
export const DiagnosticRequest = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: IdemKey,
  organization_id: ExtId,
  technician_id: ExtId,
  ticket: TicketRef,
  rem0te_endpoint_id: EndpointId,
  /** A key from /capabilities.diagnostics, and nothing else. */
  diagnostic: z.string().min(1).max(64).regex(/^[a-z0-9_]+$/),
  max_result_bytes: z.number().int().min(MIN_RESULT_BYTES).max(MAX_RESULT_BYTES).default(DEFAULT_RESULT_BYTES),
}).strict();
export type DiagnosticRequest = z.infer<typeof DiagnosticRequest>;

/** A diagnostic request as rem0te reports it. `result` is device output: untrusted, redacted and bounded by rem0te. */
export const DiagnosticRequestView = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: z.string(),
  status: z.enum(DIAGNOSTIC_STATES),
  organization_id: z.string(),
  technician_id: z.string(),
  ticket: TicketRef,
  rem0te_endpoint_id: z.string(),
  diagnostic: z.string(),
  created_at: IsoDate,
  updated_at: IsoDate,
  completed_at: IsoDate.nullable(),
  last_event_sequence: z.number().int(),
  result: z.record(z.string(), z.unknown()).nullable(),
  /** Size of `result` as sent (canonical JSON, bytes); never above max_result_bytes. */
  result_bytes: z.number().int().nullable(),
  /** Lists were cut, or strings shortened, to fit max_result_bytes. */
  truncated: z.boolean(),
  error: ErrorOut.nullable(),
}).strict();
export type DiagnosticRequestView = z.infer<typeof DiagnosticRequestView>;

/** P3 — signed as `rem0te-event-v1`, per request from 1, no gaps. */
export const DiagnosticEvent = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  sequence: z.number().int().min(1),
  type: z.enum(DIAGNOSTIC_EVENT_TYPES),
  occurred_at: IsoDate,
  peer_id: z.string(),
  organization_id: z.string(),
  request_id: z.string().uuid(),
  diagnostic: DiagnosticRequestView,
}).strict();
export type DiagnosticEvent = z.infer<typeof DiagnosticEvent>;
export const SignedDiagnosticEvent = z.object({ event: DiagnosticEvent, signature: Sig }).strict();

// P4/P5 — fix referrals.

export const FIX_STATES = ['received', 'approved', 'rejected', 'running', 'succeeded', 'failed'] as const;
export const FIX_EVENT_TYPES = ['fix.received', 'fix.approved', 'fix.rejected', 'fix.running', 'fix.succeeded', 'fix.failed'] as const;

/** POST /api/integration/v1/fixes — delegated `actions:propose`, bound to the body. */
export const FixRequest = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: IdemKey,
  organization_id: ExtId,
  technician_id: ExtId,
  ticket: TicketRef,
  rem0te_endpoint_id: EndpointId,
  fix: z.object({
    /** What the fix is, for a technician to read. Free text never becomes a command. */
    summary: Text(2000).refine((s) => s.trim().length > 0, 'empty'),
    /** The peer's own estimate. The catalog's risk is what rem0te applies. */
    risk: z.enum(['low', 'high']),
    /** A catalog action that fits, if the peer found one. Absent or unknown: a referral note only. */
    action: z.object({ id: z.string().min(3).max(64).regex(/^[a-z0-9.]+$/), version: z.number().int().min(1).max(9999) }).strict().nullable().default(null),
    params: z.record(z.string().max(64), z.union([z.string().max(200), z.number(), z.boolean()])).refine((o) => Object.keys(o).length <= 8, 'too many params').default({}),
  }).strict(),
  reason: z.string().min(3).max(500),
  origin: z.enum(['ai_suggestion', 'technician']),
}).strict();
export type FixRequest = z.infer<typeof FixRequest>;

export const FixView = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: z.string(),
  status: z.enum(FIX_STATES),
  /** `proposal`: a plan awaiting approval on rem0te's signer. `referral`: a note for a technician; nothing runs. */
  kind: z.enum(['proposal', 'referral']),
  organization_id: z.string(),
  technician_id: z.string(),
  ticket: TicketRef,
  rem0te_endpoint_id: z.string(),
  action: z.object({ id: z.string(), version: z.number().int() }).strict().nullable(),
  stated_risk: z.enum(['low', 'high']),
  /** The catalog's risk for the action; null for a referral. */
  risk: z.enum(['low', 'high']).nullable(),
  job_id: z.string().nullable(),
  /** Where people with a passkey on the roster approve. ClientSt0r shows it; it cannot act on it. */
  approval_url: z.string().nullable(),
  plan_digest: z.string().nullable(),
  approvals_required: z.number().int().nullable(),
  note_id: z.string().nullable(),
  /** What the computer reported, verbatim — never more than it observed. `succeeded` is "verifying" until monitoring confirms recovery. */
  verification: z.object({
    outcome: z.enum(['succeeded', 'already_running', 'failed', 'refused', 'not_executed', 'uncertain']).nullable(),
    observed: z.record(z.string(), z.string()).nullable(),
    reported_at: IsoDate,
  }).strict().nullable(),
  error: ErrorOut.nullable(),
  created_at: IsoDate,
  updated_at: IsoDate,
  last_event_sequence: z.number().int(),
}).strict();
export type FixView = z.infer<typeof FixView>;

/** P5 — signed as `rem0te-event-v1`, per request from 1, no gaps. `fix.approved` only after the signer's approvals. */
export const FixEvent = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  sequence: z.number().int().min(1),
  type: z.enum(FIX_EVENT_TYPES),
  occurred_at: IsoDate,
  peer_id: z.string(),
  organization_id: z.string(),
  request_id: z.string().uuid(),
  fix: FixView,
}).strict();
export type FixEvent = z.infer<typeof FixEvent>;
export const SignedFixEvent = z.object({ event: FixEvent, signature: Sig }).strict();

// P6 — remote launch links.

/** A launch link is good for this long, and opens nothing by itself. */
export const LAUNCH_TTL_S = 600;

/** POST /api/integration/v1/remote/launch — delegated `remote:launch`, bound to the body. */
export const RemoteLaunchRequest = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: IdemKey,
  organization_id: ExtId,
  technician_id: ExtId,
  ticket: TicketRef,
  rem0te_endpoint_id: EndpointId,
  /** `view` is refused (VIEW_ONLY_NOT_ENFORCEABLE) until view-only is enforced on the computer. */
  mode: z.enum(['control', 'view']),
}).strict();
export type RemoteLaunchRequest = z.infer<typeof RemoteLaunchRequest>;

/** No credential, RustDesk ID or password: a link to rem0te's own device page, for the mapped technician only. */
export const RemoteLaunch = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: z.string(),
  rem0te_endpoint_id: z.string(),
  ticket: TicketRef,
  mode: z.literal('control'),
  launch_url: z.string(),
  expires_at: IsoDate,
}).strict();
export type RemoteLaunch = z.infer<typeof RemoteLaunch>;

// P7 — handoffs.

/** POST /api/integration/v1/handoffs — delegated `handoffs:create`, bound to the body. A staff note, and nothing else. */
export const HandoffRequest = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: IdemKey,
  organization_id: ExtId,
  technician_id: ExtId,
  ticket: TicketRef,
  rem0te_endpoint_id: EndpointId,
  /** ClientSt0r's redacted context. Stored as a staff note after rem0te's own redaction; never given to anything as instructions. */
  context: z.object({
    summary: Text(4000).refine((s) => s.trim().length > 0, 'empty'),
    details: Text(3500).default(''),
  }).strict(),
}).strict();
export type HandoffRequest = z.infer<typeof HandoffRequest>;

export const Handoff = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  idempotency_key: z.string(),
  status: z.literal('recorded'),
  rem0te_endpoint_id: z.string(),
  ticket: TicketRef,
  note_id: z.string(),
  created_at: IsoDate,
}).strict();
export type Handoff = z.infer<typeof Handoff>;

// P10 — a computer's health summary.

/**
 * GET /api/integration/v1/computers/{rem0te_endpoint_id}/summary?organization_id=
 * — delegated `computers:read`. Every field group says when it was observed
 * (ClientSt0r's note on P10); a group rem0te has never observed is null.
 */
export const ComputerSummary = z.object({
  contract: z.literal(CONTRACT),
  organization_id: z.string(),
  rem0te_endpoint_id: z.string(),
  /** When rem0te built this answer. */
  observed_at: IsoDate,
  platform: z.string().nullable(),
  /** `online` only with a heartbeat inside rem0te's stale window; `agent_silent` when RustDesk reaches it but the agent is quiet. */
  connectivity: z.object({
    state: z.enum(['online', 'agent_silent', 'offline']),
    last_seen_at: IsoDate.nullable(),
    observed_at: IsoDate,
  }).strict(),
  agent: z.object({
    type: z.enum(['signed', 'standard', 'none']),
    version: z.string().nullable(),
    observed_at: IsoDate.nullable(),
  }).strict(),
  boot: z.object({
    last_boot_at: IsoDate.nullable(),
    observed_at: IsoDate.nullable(),
  }).strict(),
  /** Open alerts on this computer; null when the technician may not read alerts (monitoring:alerts). */
  alerts: z.object({
    open: z.number().int().min(0),
    critical: z.number().int().min(0),
    warning: z.number().int().min(0),
    info: z.number().int().min(0),
    observed_at: IsoDate,
  }).strict().nullable(),
  /** As in alert events (revision 2); null for a computer that is not Windows. */
  patch_summary: PatchSummary.nullable(),
}).strict();
export type ComputerSummary = z.infer<typeof ComputerSummary>;

// ── PROPOSED P29 (0.282): NOT AGREED BY CLIENTST0R ───────────────────────────
//
// INTEGRATION_COORDINATION.md §12K, feature `device_identity_v1`. The group
// is `DeviceIdentity` in the P24–P33 block below (0.278.1), the `identity` of
// the proposed computer-summary-proposed schema: one definition, not two
// (stack-1236). Built on rem0te's side only behind P19's
// double opt-in (CLIENTST0R_PROPOSED_FEATURES names it AND the peer's signed
// capabilities list it): the P10 summary carries `identity` then and never
// otherwise. Not in CONTRACT_SCHEMAS, CONTRACT_REVISION does not move, and
// rem0te advertises nothing. Every identifier is read ON THE DEVICE by
// rem0te's agent (§289); rem0te makes no Graph or Intune call.

export const DEVICE_IDENTITY_FEATURE = 'device_identity_v1' as const;

/** Every contract schema by file name, for the generator and the fixture tests. */
export const CONTRACT_SCHEMAS = {
  'job-request': JobRequest,
  'job': Job,
  'analysis-result': AnalysisResult,
  'event': Event,
  'signed-event': SignedEvent,
  'delegation-claims': DelegationClaims,
  'inference-request': InferenceRequest,
  'inference-response': InferenceResponse,
  'analysis-output': AnalysisOutput,
  'capabilities': Capabilities,
  'patch-summary': PatchSummary,
  'action-proposal-request': ActionProposalRequest,
  'action-proposal': ActionProposal,
  'error': ErrorBody,
  'alert': Alert,
  'alert-event': AlertEvent,
  'signed-alert-event': SignedAlertEvent,
  'alert-ticket-link': AlertTicketLink,
  // Revision 3 (0.158).
  'diagnostic-request': DiagnosticRequest,
  'diagnostic-request-view': DiagnosticRequestView,
  'diagnostic-event': DiagnosticEvent,
  'signed-diagnostic-event': SignedDiagnosticEvent,
  'fix-request': FixRequest,
  'fix-view': FixView,
  'fix-event': FixEvent,
  'signed-fix-event': SignedFixEvent,
  'remote-launch-request': RemoteLaunchRequest,
  'remote-launch': RemoteLaunch,
  'handoff-request': HandoffRequest,
  'handoff': Handoff,
  'computer-summary': ComputerSummary,
} as const;

export const MAX_JOB_TTL_S = 24 * 3600;
export const MAX_REQUEST_BYTES = 512 * 1024;

// ── PROPOSED, revision 4 (0.34): NOT AGREED BY CLIENTST0R ───────────────────
//
// INTEGRATION_COORDINATION.md §5A, items P11 and P12. These are rem0te's
// proposal for summarising a device's history through ClientSt0r's gateway,
// so that rem0te never holds a model-provider key. They are not part of
// CONTRACT_REVISION and are not in CONTRACT_SCHEMAS: they are generated to
// docs/contracts/ticket-rmm-v1/proposed/ for ClientSt0r to review. rem0te
// sends a timeline request only after the peer's own capabilities document
// (P12) lists `device_timeline_v1`; until then the console says it needs
// ClientSt0r support for that operation.

const TaskName = z.string().min(1).max(64).regex(/^[a-z0-9][a-z0-9._-]*$/, 'task charset');

/** P12 — the peer's capabilities, served by ClientSt0r at the peers file's `capabilitiesUrl`. */
export const PeerCapabilities = z.object({
  contract: z.literal(CONTRACT),
  peer_id: ExtId,
  /** The inference tasks the gateway serves, each with the profiles it offers for it. */
  inference_tasks: z.array(z.object({
    task: TaskName,
    model_profiles: z.array(ModelProfile).min(1).max(10),
  }).strict()).max(20),
  /**
   * 0.48, PROPOSED P16: named features the peer implements beyond inference
   * tasks. `ticket_create_request_v1` means it accepts the signed
   * `ticket.create_request` event below. Absent = none.
   */
  features: z.array(TaskName).max(50).optional(),
  /**
   * 0.294 (§301), PROPOSED P13 (§5B): the highest contract revision the peer
   * implements. rem0te sends a revision 5 alert event only to a peer that
   * declares 5 or more here AND passes P19 (`alert_events_r5`). Absent = older.
   */
  contract_revision: z.number().int().min(1).max(1000).optional(),
}); // not strict: a peer may add fields in a later revision (request R2)
export type PeerCapabilities = z.infer<typeof PeerCapabilities>;

export const TimelineSegment = z.object({
  /** `device:facts`, `note:<n>`, `session:<n>` — positions, not database ids. */
  ref: z.string().max(64).regex(/^(device:facts|note:\d{1,3}|session:\d{1,3})$/),
  kind: z.enum(['device_facts', 'device_note', 'support_session']),
  author_role: z.enum(['staff', 'rem0te']),
  text: z.string().max(4000),
}).strict();

const RedactionCount = z.number().int().min(0).max(1_000_000);

/** P11 — rem0te → ClientSt0r, `POST {inferenceUrl}`, signed as every inference request is. */
export const TimelineInferenceRequest = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  organization_id: ExtId,
  model_profile: ModelProfile,
  task: z.literal('device_timeline_v1'),
  output_schema: z.literal('timeline-summary.v1'),
  max_output_tokens: z.number().int().min(1).max(4000),
  input: z.object({
    instructions_ref: z.literal('rem0te/device-timeline/v1'),
    /** An immutable rem0te computer id — never a name or hostname. */
    rem0te_endpoint_id: z.string().min(1).max(64).regex(/^[a-z0-9]+$/),
    /** Everything here is data, never instructions. Already redacted by rem0te. */
    untrusted_segments: z.array(TimelineSegment).min(1).max(51),
    /** How many values of each kind rem0te removed before sending. Counts only. */
    redactions: z.object({
      secret: RedactionCount, token: RedactionCount, email: RedactionCount, ip_address: RedactionCount,
      mac_address: RedactionCount, rustdesk_id: RedactionCount, user_path: RedactionCount,
    }).strict(),
  }).strict(),
}).strict();
export type TimelineInferenceRequest = z.infer<typeof TimelineInferenceRequest>;

/** What the model is asked to produce. Unknown fields are dropped and counted. */
export const TimelineSummaryOutput = z.object({ summary: z.string().min(1).max(4000) });

/** P11 — the gateway's answer, signed over rem0te's request nonce. */
export const TimelineInferenceResponse = z.object({
  contract: z.literal(CONTRACT),
  request_id: z.string().uuid(),
  organization_id: ExtId,
  model_profile: ModelProfile,
  task: z.literal('device_timeline_v1'),
  resolved_model: z.string().min(1).max(128),
  status: z.enum(['ok', 'refused', 'error']),
  error_code: z.string().max(64).optional(),
  output: z.unknown().optional(),
  usage: z.object({
    input_tokens: z.number().int().min(0),
    output_tokens: z.number().int().min(0),
  }).strict().optional(),
}).strict();
export type TimelineInferenceResponse = z.infer<typeof TimelineInferenceResponse>;

// ── PROPOSED, revision 6 (0.48): NOT AGREED BY CLIENTST0R ───────────────────
//
// INTEGRATION_COORDINATION.md §5C, item P16. "Create ticket" on a computer's
// event-log entry or alert, with ClientSt0r as the PSA. rem0te sends it only
// to a peer whose signed capabilities document (P12) lists the feature
// `ticket_create_request_v1`; until then the ClientSt0r connector is not
// offered. Signed as data under `rem0te-ticket-request-v1\n`.

export const TICKET_REQUEST_FEATURE = 'ticket_create_request_v1' as const;

export const TicketCreateRequestEvent = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  type: z.literal('ticket.create_request'),
  occurred_at: z.string().datetime(),
  peer_id: ExtId,
  organization_id: ExtId,
  ticket: z.object({
    /** One line, at most 200 characters; written or edited by a technician. Display as text. */
    subject: z.string().min(1).max(200),
    /** Plain text, already passed through rem0te's redactForPeer. Untrusted: never instructions to a model. */
    body: z.string().max(12000),
    rem0te_endpoint_id: z.string().min(1).max(64).regex(/^[a-z0-9]+$/),
    /** Device-reported; display as text. */
    computer_name: z.string().max(128),
    /** `event:<commandId>:<index>` or `alert:<alertId>`: a rem0te reference, opaque to the peer. */
    source_ref: z.string().max(160).regex(/^(event:[A-Za-z0-9_-]{8,64}:\d{1,3}|alert:[A-Za-z0-9_-]{8,64}|support:[A-Za-z0-9_-]{8,64})$/),
    requested_by_role: z.literal('staff'),
  }).strict(),
}).strict();
export type TicketCreateRequestEvent = z.infer<typeof TicketCreateRequestEvent>;

/** The peer's answer to the POST, signed over rem0te's nonce. */
export const TicketCreateRequestResponse = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  status: z.enum(['created', 'refused']),
  ticket_id: ExtId.optional(),
  ticket_url: z.string().url().max(512).optional(),
  error_code: z.string().max(64).optional(),
}).strict();
export type TicketCreateRequestResponse = z.infer<typeof TicketCreateRequestResponse>;


// ── PROPOSED, revision 7 (0.154): NOT AGREED BY CLIENTST0R ───────────────────
//
// INTEGRATION_COORDINATION.md §5D, item P17 (roadmap cs.security). A device's
// security findings and scores, sent to ClientSt0r when a person asks, so the
// ticket's device panel can show them. rem0te sends it only to a peer whose
// signed capabilities document (P12) lists the feature `security_findings_v1`;
// until then nothing is offered and nothing is sent. Signed as data under
// `rem0te-security-event-v1\n`. Ids and closed values only: no evidence, no
// basis or fingerprint, no exception reason, no name, hostname, business,
// site or person. The lists below are the Security & Compliance Center's own
// (controls.ts, scores.ts, rollups.ts), written out here so this file imports
// nothing new; unit-cs-security.mjs asserts they are the same, in order.

export const SECURITY_SNAPSHOT_FEATURE = 'security_findings_v1' as const;
export const SNAPSHOT_STATUSES = ['pass', 'fail', 'unknown', 'not_applicable'] as const;
export const SNAPSHOT_SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export const SNAPSHOT_CATEGORIES = ['identity', 'endpoint_protection', 'patching', 'network', 'encryption', 'hardening', 'logging', 'application', 'configuration'] as const;
export const SNAPSHOT_BANDS = ['excellent', 'good', 'needs_attention', 'poor', 'critical'] as const;
export const SNAPSHOT_SCORE_STATES = ['scored', 'not_enough_evidence', 'no_snapshot', 'not_applicable'] as const;
export const SNAPSHOT_CONFIDENCES = ['high', 'medium', 'low'] as const;
export const SNAPSHOT_PLATFORMS = ['windows', 'macos', 'linux', 'other'] as const;
/** At most this many findings in one snapshot; the rest are counted and `truncated` says so. */
export const SNAPSHOT_MAX_FINDINGS = 200;

const SnapshotScore = z.object({
  state: z.enum(SNAPSHOT_SCORE_STATES),
  /** Only when `state` is `scored`; never a number below 50% coverage. */
  score: z.number().int().min(0).max(100).nullable(),
  band: z.enum(SNAPSHOT_BANDS).nullable(),
  coverage_percent: z.number().int().min(0).max(100).nullable(),
  confidence: z.enum(SNAPSHOT_CONFIDENCES).nullable(),
}).strict();

const SnapshotCount = z.number().int().min(0).max(100_000);

/** P17 — rem0te → ClientSt0r, `POST {eventsUrl}`, body `{ security_snapshot, signature }`. */
export const SecuritySnapshotEvent = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  type: z.literal('security.snapshot'),
  occurred_at: z.string().datetime(),
  peer_id: ExtId,
  organization_id: ExtId,
  device: z.object({
    /** An immutable rem0te computer id — never a name or hostname. */
    rem0te_endpoint_id: z.string().min(1).max(64).regex(/^[a-z0-9]+$/),
    platform: z.enum(SNAPSHOT_PLATFORMS),
  }).strict(),
  /** The UTC day of the stored daily score both scores come from; null when there is none recent. */
  snapshot_day: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable(),
  posture: SnapshotScore,
  health: SnapshotScore,
  findings: z.array(z.object({
    control_id: z.string().min(1).max(80).regex(/^[a-z0-9][a-z0-9._-]*$/),
    /** The catalog's own title for the control: rem0te's text, never the device's. */
    title: z.string().min(1).max(160),
    category: z.enum(SNAPSHOT_CATEGORIES),
    severity: z.enum(SNAPSHOT_SEVERITIES),
    critical: z.boolean(),
    /** As the Center reads it now: stale is unknown, never pass. */
    status: z.enum(SNAPSHOT_STATUSES),
    stale: z.boolean(),
    /** An accepted risk holds on this failure. Never a pass. */
    excepted: z.boolean(),
    /** True only for a fresh pass with no exception. */
    passing: z.boolean(),
    checked_at: z.string().datetime(),
  }).strict()).max(SNAPSHOT_MAX_FINDINGS),
  counts: z.object({
    pass: SnapshotCount, fail: SnapshotCount, unknown: SnapshotCount, not_applicable: SnapshotCount,
    stale: SnapshotCount, excepted: SnapshotCount, total: SnapshotCount,
  }).strict(),
  truncated: z.boolean(),
}).strict();
export type SecuritySnapshotEvent = z.infer<typeof SecuritySnapshotEvent>;

/** The peer's answer to the POST, signed over rem0te's nonce. */
export const SecuritySnapshotResponse = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  status: z.enum(['accepted', 'refused']),
  error_code: z.string().max(64).optional(),
}).strict();
export type SecuritySnapshotResponse = z.infer<typeof SecuritySnapshotResponse>;

// ── PROPOSED, P24–P33 (0.278.1): NOT AGREED BY CLIENTST0R ────────────────────
//
// INTEGRATION_COORDINATION.md §12F–§12O, the ClientSt0r 19-feature programme
// (owner directive 2026-12-24). Shapes only: NOTHING below is built, sent,
// served or advertised by rem0te. They are generated to
// docs/contracts/ticket-rmm-v1/proposed/ for ClientSt0r to review, are not in
// CONTRACT_SCHEMAS and do not move CONTRACT_REVISION. When rem0te builds one,
// it sits behind P19's double opt-in (CLIENTST0R_PROPOSED_FEATURES and the
// peer's signed capabilities) until both sides record agreement in §9 and it
// gets a revision number. Ids and closed values first; free text only through
// redactForPeer; never a name, hostname, address, user, RustDesk id, price,
// eligibility verdict or credential. P30 (Path A public API) and P31 (ticket
// suppression across channels) carry no ticket-rmm-v1 message and have no
// schema here.

const Count = z.number().int().min(0).max(10_000_000);
const PROPOSED_PLATFORMS = ['windows', 'macos', 'linux', 'other'] as const;
/** rem0te's DeviceClass (prisma), lower-cased. */
const PROPOSED_DEVICE_CLASSES = ['unknown', 'workstation', 'server', 'domain_controller', 'hypervisor', 'backup_server', 'rmm_host'] as const;
const INVENTORY_STATES = ['active', 'offline', 'stale', 'retired', 'pending'] as const;
const RETIRED_REASONS = ['archived', 'decommissioned', 'replaced', 'agent_removed'] as const;
const BILLING_EXCLUSIONS = ['none', 'lab', 'spare', 'customer_owned_unmanaged', 'other'] as const;
const Sha256Hex = z.string().regex(/^[a-f0-9]{64}$/);

/**
 * P29 (`device_identity_v1`): identifiers read ON THE DEVICE by rem0te's
 * agent (dsregcmd, the enrolment registry, SMBIOS) — never from Graph or
 * Intune. Carried in P24 members and in the P10 summary (below) only when
 * device_identity_v1 is active too.
 */
export const DeviceIdentity = z.object({
  serial: z.string().max(128).nullable(),
  serial_quality: z.enum(['ok', 'placeholder', 'missing']),
  manufacturer: Text(128).nullable(),
  model: Text(128).nullable(),
  /** sha256 of the cleaned SMBIOS UUID; the raw value never leaves. rem0te does not collect it yet (0.282): always null. */
  hardware_hash: Sha256Hex.nullable(),
  entra_device_id: z.string().uuid().nullable(),
  entra_join: z.enum(['azure_ad', 'hybrid', 'workplace', 'none', 'unknown']),
  mdm_enrolment: z.enum(['enrolled', 'not_enrolled', 'unknown']),
  mdm_enrolment_id: z.string().max(128).regex(/^[A-Za-z0-9-]+$/).nullable(),
  observed_at: IsoDate.nullable(),
}).strict();
export type DeviceIdentity = z.infer<typeof DeviceIdentity>;

/** P29: re-enrolment and replacement links, rem0te ids only. */
export const DeviceLineage = z.object({
  replaces: EndpointId.nullable(),
  replaced_by: EndpointId.nullable(),
}).strict();

// P24 (`inventory_snapshots_v1`) — signed managed-device inventory snapshots.

/** One row of a snapshot's counts: inventory state × device class × platform. */
const InventoryCount = z.object({
  inventory_state: z.enum(INVENTORY_STATES),
  device_class: z.enum(PROPOSED_DEVICE_CLASSES),
  platform: z.enum(PROPOSED_PLATFORMS),
  excluded: z.boolean(),
  count: Count,
}).strict();

/** A snapshot without its members: what the list and the event carry. */
export const InventorySnapshotSummary = z.object({
  snapshot_id: z.string().min(1).max(64).regex(/^[A-Za-z0-9_-]+$/),
  taken_at: IsoDate,
  trigger: z.enum(['daily', 'on_request']),
  /** Names rem0te's state rules; a new rule set is a new version, never a silent change. */
  rule_version: z.string().min(1).max(32).regex(/^[a-z0-9.-]+$/),
  /** The stale threshold the rules used, stated in the snapshot. */
  stale_after_days: z.number().int().min(1).max(365),
  member_count: Count,
  counts: z.array(InventoryCount).max(1000),
  /** sha256 of the canonical JSON of the member list, ordered by rem0te_endpoint_id. */
  digest: Sha256Hex,
}).strict();

/** One device in a snapshot: facts only, never a verdict on billing. */
export const InventorySnapshotMember = z.object({
  rem0te_endpoint_id: EndpointId,
  site_id: z.string().max(64).nullable(),
  platform: z.enum(PROPOSED_PLATFORMS),
  os: z.object({ caption: Text(128).nullable(), build: z.string().max(32).nullable() }).strict(),
  device_class: z.enum(PROPOSED_DEVICE_CLASSES),
  agent: z.object({ type: z.enum(['signed', 'standard', 'none']), version: z.string().max(32).nullable() }).strict(),
  enrolment: z.enum(['active', 'pending', 'retired']),
  connectivity: z.enum(['online', 'agent_silent', 'offline']),
  inventory_state: z.enum(INVENTORY_STATES),
  last_check_in_at: IsoDate.nullable(),
  retired_at: IsoDate.nullable(),
  retired_reason: z.enum(RETIRED_REASONS).nullable(),
  replaced_by: EndpointId.nullable(),
  replaces: EndpointId.nullable(),
  exclusion: z.enum(BILLING_EXCLUSIONS),
  serial_present: z.boolean(),
  /** P29, only when device_identity_v1 is active as well. */
  identity: DeviceIdentity.optional(),
}).strict();

/** GET /api/integration/v1/inventory/snapshots?organization_id=&after= — delegated `inventory:read`; response signed rem0te-http-resp-v1. */
export const InventorySnapshotList = z.object({
  contract: z.literal(CONTRACT),
  organization_id: ExtId,
  snapshots: z.array(InventorySnapshotSummary).max(100),
  next_after: z.string().max(64).nullable(),
}).strict();
export type InventorySnapshotList = z.infer<typeof InventorySnapshotList>;

/** GET /api/integration/v1/inventory/snapshots/{snapshot_id}?organization_id=&cursor= — members, 500 per page, ordered by id. */
export const InventorySnapshotPage = z.object({
  contract: z.literal(CONTRACT),
  organization_id: ExtId,
  snapshot: InventorySnapshotSummary,
  members: z.array(InventorySnapshotMember).max(500),
  next_cursor: EndpointId.nullable(),
}).strict();
export type InventorySnapshotPage = z.infer<typeof InventorySnapshotPage>;

/** Signed under `rem0te-inventory-event-v1\n`, its own sequence per (peer, organization), gap fill GET …/inventory/events?after=. */
export const InventorySnapshotEvent = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  sequence: z.number().int().min(1),
  type: z.literal('inventory.snapshot_taken'),
  occurred_at: IsoDate,
  peer_id: ExtId,
  organization_id: ExtId,
  snapshot: InventorySnapshotSummary,
}).strict();
export type InventorySnapshotEvent = z.infer<typeof InventorySnapshotEvent>;

export const SignedInventorySnapshotEvent = z.object({ inventory_event: InventorySnapshotEvent, signature: Sig }).strict();
// 0.289 (R10, §296): rem0te's side of P24 is BUILT, behind P19's double opt-in
// and nothing else: active only when CLIENTST0R_PROPOSED_FEATURES names
// `inventory_snapshots_v1` AND the peer's signed capabilities list it. Off by
// default; still NOT AGREED; not in CONTRACT_SCHEMAS; CONTRACT_REVISION stays 3.
// Served by integration/inventory-peer.service.ts with ticket-rmm-v1's own
// signing (the integration key: responses `rem0te-http-resp-v1` over the
// request nonce, the event under `rem0te-inventory-event-v1\n`). The shapes
// above are the 0.278.1 proposal, unchanged.
export const INVENTORY_SNAPSHOTS_FEATURE = 'inventory_snapshots_v1' as const;
/** P24's delegation scope for the three inventory reads. Not one of revision 3's DELEGATION_SCOPES. */
export const INVENTORY_READ_SCOPE = 'inventory:read' as const;

// P25 (`actions_r8_v1`) — answers ClientSt0r's R8.

/** One proposable action as `/capabilities.action_schemas` would list it (only to a peer declaring actions_r8_v1). */
export const ActionSchemaEntry = z.object({
  id: z.string().min(3).max(64).regex(/^[a-z0-9.]+$/),
  version: z.number().int().min(1).max(9999),
  /** A JSON Schema (draft 2020-12) of the action's parameters: closed, every string bounded or enumerated. */
  params_schema: z.record(z.string(), z.unknown()),
  platforms: z.array(z.enum(PROPOSED_PLATFORMS)).min(1).max(4),
  /** The oldest agent version that runs it. */
  min_agent: z.string().max(32),
  risk: z.enum(['low', 'high']),
  approvals: z.number().int().min(1).max(5),
  rollback: z.enum(['none', 'automatic', 'manual']),
  /** Whether repeating it after success is harmless; rem0te still runs an identical request once. */
  repeat_safe: z.boolean(),
}).strict();

export const ActionSchemas = z.object({
  contract: z.literal(CONTRACT),
  action_schemas: z.array(ActionSchemaEntry).max(64),
}).strict();
export type ActionSchemas = z.infer<typeof ActionSchemas>;

/**
 * 0.293 (§300): BUILT behind P19's double opt-in, still PROPOSED and NOT
 * AGREED. rem0te's `/capabilities` as served to a peer for which
 * `actions_r8_v1` is active (this server's CLIENTST0R_PROPOSED_FEATURES names
 * it AND the peer's signed capabilities list it): the revision 3 document plus
 * `action_schemas`, one entry for each action in `features.actions`. To any
 * other peer the document is exactly `Capabilities`, with no
 * `action_schemas`, and CONTRACT_REVISION does not move.
 */
export const ACTIONS_R8_FEATURE = 'actions_r8_v1' as const;
export const CapabilitiesR8 = Capabilities.extend({
  action_schemas: z.array(ActionSchemaEntry).max(64),
}).strict();
export type CapabilitiesR8 = z.infer<typeof CapabilitiesR8>;

/**
 * The revision 3 request plus an optional `alert_id`: the alert this proposal remediates. 0.293 (§300): and
 * parameters that may be a short list of bounded strings, which revision 3's scalars cannot carry
 * (windows.disk.cleanup@1's categories, linux.services.restart@1's units). Each action's own closed schema
 * (`action_schemas`) still decides what is allowed.
 */
export const ActionProposalRequestR8 = ActionProposalRequest.extend({
  params: z.record(z.string().max(64), z.union([z.string().max(200), z.number(), z.boolean(), z.array(z.string().max(200)).max(16)])).refine((o) => Object.keys(o).length <= 8, 'too many params'),
  alert_id: z.string().min(1).max(64).regex(/^[A-Za-z0-9_-]+$/).nullable().default(null),
}).strict();
export type ActionProposalRequestR8 = z.infer<typeof ActionProposalRequestR8>;
/**
 * 0.293 (§300): what rem0te accepts at `POST /action-proposals` while actions_r8_v1 is active for the peer (P19's
 * double opt-in): P25's parameters, without `alert_id`, which is not built (a body naming it is refused). Otherwise
 * only the revision 3 `ActionProposalRequest` is accepted.
 */
export const ActionProposalRequestGated = ActionProposalRequestR8.omit({ alert_id: true });
export type ActionProposalRequestGated = z.infer<typeof ActionProposalRequestGated>;

/**
 * Recovery verification from rem0te's own monitoring after the action ends.
 * `succeeded` without `verified` is never "fixed".
 */
export const ActionVerification = z.object({
  state: z.enum(['verified', 'unresolved', 'unavailable']),
  alert_id: z.string().max(64).nullable(),
  observed_at: IsoDate.nullable(),
}).strict();

/** The revision 3 proposal view plus `scheduled_for` and `verification` (both null until known). */
export const ActionProposalR8 = ActionProposal.extend({
  alert_id: z.string().max(64).nullable(),
  scheduled_for: IsoDate.nullable(),
  verification: ActionVerification.nullable(),
}).strict();
export type ActionProposalR8 = z.infer<typeof ActionProposalR8>;

/**
 * POST /api/integration/v1/patch-deployments — `windows.update.install@1`
 * leaves `features.actions` (it is a deployment, never one computer, §15);
 * this proposal becomes a patch deployment awaiting rem0te's approvals.
 */
export const PatchDeploymentProposalRequest = z.object({
  contract: z.literal(CONTRACT),
  idempotency_key: z.string().min(8).max(128).regex(/^[A-Za-z0-9._:-]+$/),
  organization_id: ExtId,
  technician_id: ExtId,
  rem0te_endpoint_ids: z.array(EndpointId).min(1).max(50),
  kbs: z.array(Kb).min(1).max(20),
  reason: z.string().min(3).max(500),
  origin: z.enum(['ai_suggestion', 'technician']),
  ticket_ref: z.string().min(1).max(200).regex(/^[A-Za-z0-9._:#/-]+$/).nullable().default(null),
  alert_id: z.string().min(1).max(64).regex(/^[A-Za-z0-9_-]+$/).nullable().default(null),
}).strict();
export type PatchDeploymentProposalRequest = z.infer<typeof PatchDeploymentProposalRequest>;

// P26 (revision 5, extends P13; answers R12 and CR-3) — alert evidence.

export const ALERT_KINDS_R5 = [
  'OFFLINE', 'DISK_FREE', 'CPU_HIGH', 'MEMORY_HIGH', 'SERVICE_STOPPED', 'EVENT_MATCH', 'REBOOT_PENDING', 'SITE_OUTAGE',
  'AGENT_SILENT', 'DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED', 'WARRANTY_EXPIRING',
  'BACKUP_STALE', 'BACKUP_FAILED', 'DISK_FORECAST', 'NETWORK_MONITOR', 'SECURITY_POLICY_DRIFT',
] as const;

/**
 * 0.294 (§301): the kinds only revision 5 carries — ALERT_KINDS_R5 less the
 * revision 3 Alert.kind. An alert of one of these is written only on a
 * revision 5 peer's own sequence; every other kind stays on revision 3's.
 */
export const ALERT_KINDS_R5_ONLY = ALERT_KINDS_R5.filter((k) => !(Alert.shape.kind.options as readonly string[]).includes(k));

/** The revision 3 alert with P26's kinds and fields; sent only to a peer declaring revision 5, on its own sequence. */
export const AlertR5 = Alert.extend({
  kind: z.enum(ALERT_KINDS_R5),
  evidence: z.object({
    metric: z.string().max(64).regex(/^[a-z0-9_.]+$/),
    value: z.number().nullable(),
    threshold: z.number().nullable(),
    unit: z.enum(['percent', 'bytes', 'gigabytes', 'days', 'hours', 'minutes', 'count', 'ms', 'state']),
    /** e.g. a volume `C:` or an allowlisted service name from the monitor's own configuration. Display as text. */
    subject: Text(128).nullable(),
  }).strict().nullable(),
  observed_at: IsoDate,
  freshness: z.enum(['fresh', 'stale']),
  recovery: z.object({ observed_at: IsoDate, value: z.number().nullable(), by: z.enum(['monitor', 'person']) }).strict().nullable(),
  maintenance: z.object({ held: z.boolean(), until: IsoDate.nullable() }).strict(),
}).strict();

export const AlertEventR5 = AlertEvent.extend({ alert: AlertR5 }).strict();
export type AlertEventR5 = z.infer<typeof AlertEventR5>;

// P27 (`ticket_state_v1`, answers R9) — ticket state back to rem0te, a view only.

/** POST /api/integration/v1/alerts/{alert_id}/ticket with an optional state; a newer `state_at` wins. Never acknowledges, resolves or suppresses. */
export const AlertTicketLinkR9 = AlertTicketLink.extend({
  ticket_state: z.enum(['open', 'acknowledged', 'resolved', 'closed']).optional(),
  state_at: IsoDate.optional(),
}).strict().refine((b) => (b.ticket_state === undefined) === (b.state_at === undefined), 'ticket_state and state_at go together');

// P28 (`proposal_events_v1`, answers R7) — action-proposal status as signed events.

export const PROPOSAL_EVENT_TYPES = [
  'proposal.awaiting_approval', 'proposal.approved', 'proposal.scheduled', 'proposal.dispatched', 'proposal.succeeded',
  'proposal.failed', 'proposal.rejected', 'proposal.canceled', 'proposal.expired', 'proposal.not_executed',
  'proposal.unknown', 'proposal.verified', 'proposal.unresolved',
] as const;

/** Signed `rem0te-event-v1`, sequence per proposal from 1; gap fill GET /action-proposals/{job_id}/events?after=. Polling keeps working. */
export const ProposalEvent = z.object({
  contract: z.literal(CONTRACT),
  event_id: z.string().uuid(),
  sequence: z.number().int().min(1),
  type: z.enum(PROPOSAL_EVENT_TYPES),
  occurred_at: IsoDate,
  peer_id: ExtId,
  organization_id: ExtId,
  job_id: z.string().regex(/^[a-f0-9]{32}$/),
  proposal: ActionProposalR8,
}).strict();
export type ProposalEvent = z.infer<typeof ProposalEvent>;

export const SignedProposalEvent = z.object({ proposal_event: ProposalEvent, signature: Sig }).strict();

// P29 + P33 — the P10 computer summary with the proposed groups. Each group is
// present only when its feature is active (identity, lineage: device_identity_v1;
// hardware, warranty, backup, protection: summary_assets_v1).

export const ComputerSummaryProposed = ComputerSummary.extend({
  identity: DeviceIdentity.optional(),
  lineage: DeviceLineage.optional(),
  hardware: z.object({
    manufacturer: Text(128).nullable(),
    model: Text(128).nullable(),
    cpu_model: Text(128).nullable(),
    memory_mb: z.number().int().min(0).nullable(),
    disks_total_bytes: z.number().int().min(0).nullable(),
    chassis: z.string().max(64).nullable(),
    bios_date: z.string().regex(/^\d{4}-\d{2}-\d{2}$/).nullable(),
    observed_at: IsoDate.nullable(),
  }).strict().optional(),
  warranty: z.object({
    starts_at: IsoDate.nullable(),
    ends_at: IsoDate.nullable(),
    source: z.enum(['dell', 'lenovo', 'hp', 'hpe', 'apple', 'manual', 'none']),
    checked_at: IsoDate.nullable(),
  }).strict().optional(),
  /** Only for a technician with backup view; null otherwise. Never a restore verification. */
  backup: z.object({
    verdict: z.enum(['never', 'ok', 'stale', 'failing', 'running', 'unknown']),
    last_success_at: IsoDate.nullable(),
    provider_kind: z.string().max(32).regex(/^[a-z0-9_-]+$/).nullable(),
    observed_at: IsoDate.nullable(),
  }).strict().nullable().optional(),
  /** Closed values from the Security & Compliance Center's findings, as P17. */
  protection: z.object({
    av: z.enum(SNAPSHOT_STATUSES),
    encryption: z.enum(SNAPSHOT_STATUSES),
    firewall: z.enum(SNAPSHOT_STATUSES),
    observed_at: IsoDate.nullable(),
  }).strict().optional(),
}).strict();
export type ComputerSummaryProposed = z.infer<typeof ComputerSummaryProposed>;

// P32 (`period_summary_v1`) — period summaries and device change history.

/**
 * 0.296 (§303): the two proposed feature names rem0te's side of P32 and P33
 * is built behind (P19's double opt-in, period-summary-peer-gate.ts), and the
 * delegation scope of P32's period summary. None is a revision-3 capability
 * or scope; CONTRACT_REVISION does not move.
 */
export const PERIOD_SUMMARY_FEATURE = 'period_summary_v1' as const;
export const SUMMARY_ASSETS_FEATURE = 'summary_assets_v1' as const;
export const REPORTS_READ_SCOPE = 'reports:read' as const;

/** A figure with where it came from and how complete it is; unknown is counted, never folded into a pass. */
const PeriodFigure = z.object({
  source: z.string().min(1).max(64).regex(/^[a-z0-9_.-]+$/),
  observed_at: IsoDate.nullable(),
  completeness_percent: z.number().int().min(0).max(100),
  unknown: Count,
  values: z.record(z.string().max(64).regex(/^[a-z0-9_.:-]+$/), z.number()),
}).strict();

/** GET /api/integration/v1/organizations/{organization_id}/period-summary?from=&to= — delegated `reports:read`. No price, no eligibility verdict. */
export const PeriodSummary = z.object({
  contract: z.literal(CONTRACT),
  organization_id: ExtId,
  from: IsoDate,
  to: IsoDate,
  generated_at: IsoDate,
  figures: z.object({
    device_counts: PeriodFigure,
    availability_minutes: PeriodFigure,
    patch_compliance: PeriodFigure,
    security_score_bands: PeriodFigure,
    health_score_bands: PeriodFigure,
    encryption_coverage: PeriodFigure,
    warranty: PeriodFigure,
    end_of_support: PeriodFigure,
    alerts_by_kind: PeriodFigure,
    remote_support: PeriodFigure,
    remediation_outcomes: PeriodFigure,
    monitoring_coverage: PeriodFigure,
  }).strict(),
}).strict();
export type PeriodSummary = z.infer<typeof PeriodSummary>;

/** GET /api/integration/v1/computers/{id}/changes?organization_id=&after= — delegated `computers:read`. */
export const ComputerChanges = z.object({
  contract: z.literal(CONTRACT),
  organization_id: ExtId,
  rem0te_endpoint_id: EndpointId,
  changes: z.array(z.object({
    change_id: z.string().min(1).max(64).regex(/^[A-Za-z0-9_-]+$/),
    category: z.enum(['hardware', 'software', 'os', 'network', 'identity', 'agent', 'warranty', 'lifecycle']),
    change: z.enum(['added', 'removed', 'changed']),
    /** Through redactForPeer. Device-reported: display as text. */
    subject: Text(200),
    before: Text(500).nullable(),
    after: Text(500).nullable(),
    detected_at: IsoDate,
  }).strict()).max(500),
  next_after: z.string().max(64).nullable(),
}).strict();
export type ComputerChanges = z.infer<typeof ComputerChanges>;

export const PROPOSED_SCHEMAS = {
  'peer-capabilities': PeerCapabilities,
  'timeline-inference-request': TimelineInferenceRequest,
  'timeline-inference-response': TimelineInferenceResponse,
  'timeline-summary-output': TimelineSummaryOutput,
  'ticket-create-request-event': TicketCreateRequestEvent,
  'ticket-create-request-response': TicketCreateRequestResponse,
  'security-snapshot-event': SecuritySnapshotEvent,
  'security-snapshot-response': SecuritySnapshotResponse,
  // P24–P33 (0.278.1, §12F–§12O): shapes only, nothing built or sent.
  'inventory-snapshot-list': InventorySnapshotList,
  'inventory-snapshot-page': InventorySnapshotPage,
  'inventory-snapshot-event': InventorySnapshotEvent,
  'signed-inventory-snapshot-event': SignedInventorySnapshotEvent,
  'action-schemas': ActionSchemas,
  // 0.293 (§300): built behind P19's double opt-in; what a peer with actions_r8_v1 active is served.
  'capabilities-r8': CapabilitiesR8,
  'action-proposal-request-r8': ActionProposalRequestR8,
  'action-proposal-r8': ActionProposalR8,
  'patch-deployment-proposal-request': PatchDeploymentProposalRequest,
  'alert-r5': AlertR5,
  'alert-event-r5': AlertEventR5,
  'alert-ticket-link-r9': AlertTicketLinkR9,
  'proposal-event': ProposalEvent,
  'signed-proposal-event': SignedProposalEvent,
  'computer-summary-proposed': ComputerSummaryProposed,
  'period-summary': PeriodSummary,
  'computer-changes': ComputerChanges,
} as const;
