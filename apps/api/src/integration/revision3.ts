/**
 * Contract ticket-rmm-v1 revision 3 (0.158, cs.revision3) — the pure part.
 *
 * INTEGRATION_COORDINATION.md §5, P1–P10, agreed by ClientSt0r on 2026-11-11.
 * Everything here decides from what it is handed: no database, no clock, no
 * environment, no network. The service (revision3.service.ts) reads and
 * writes; the progress sweep (revision3-sweep.service.ts) moves states; this
 * file says what a state, an event, a result or a summary is.
 *
 * Rules held here (and checked by §150):
 *   - a peer may request only catalog diagnostics that take no parameters,
 *     on Windows (P2);
 *   - a diagnostic result is device output: every string passes
 *     redactForPeer, and the whole is cut to the size the peer asked for,
 *     saying so (`truncated`), never more (P3);
 *   - a fix is approved only when its plan is: `approved` follows the
 *     ActionJob's APPROVED (which only the signer's quorum produces) and
 *     nothing else (P5);
 *   - `remote_view` is never offered: view-only is not enforced on this path
 *     (P1, P6);
 *   - the Idempotency-Key header must equal the body's key (P9).
 */
import { CATALOG } from '../diagnostics-catalog/catalog';
import { connectivityOf } from '../common/connectivity';
import { canonicalJson } from './crypto';
import { redactForPeer } from './timeline';
import {
  CONTRACT, LAUNCH_TTL_S, PEER_CAPABILITIES,
  type ComputerSummary, type DiagnosticEvent, type DiagnosticRequestView, type FixEvent, type FixView, type Handoff, type RemoteLaunch,
} from './contract';

// ── P1: what /capabilities offers ───────────────────────────────────────────

export interface PeerDiagnostic { key: string; label: string; description: string; device_classes: ['windows'] }

/** Catalog keys a peer may request: read-only, Windows, and taking no parameters (P2 has no field for them). */
export function peerDiagnostics(): PeerDiagnostic[] {
  return CATALOG.filter((e) => !e.params && e.risk === 'read_only').map((e) => ({ key: e.key, label: e.label, description: e.description, device_classes: ['windows'] }));
}

export function isPeerDiagnostic(key: string): boolean {
  return peerDiagnostics().some((d) => d.key === key);
}

/**
 * The `capabilities` list (P1), in PEER_CAPABILITIES' order. `remote_view` is
 * never listed: the remote launch path is Legacy Connect, which cannot enforce
 * view-only, so a link for `view` is refused (VIEW_ONLY_NOT_ENFORCEABLE).
 */
export function capabilityList(o: { proposable: boolean }): (typeof PEER_CAPABILITIES)[number][] {
  const on = new Set<string>(['analysis.jobs', 'rmm_handoff', 'remote_control']);
  if (peerDiagnostics().length > 0) on.add('diagnostics_readonly');
  if (o.proposable) on.add('signed_actions');
  return PEER_CAPABILITIES.filter((c) => on.has(c));
}

// ── P9: the Idempotency-Key header ──────────────────────────────────────────

/** null when the header is absent or equals the body's key; otherwise the refusal message. */
export function idempotencyHeaderProblem(header: string | string[] | undefined, bodyKey: unknown): string | null {
  if (header === undefined) return null;
  if (Array.isArray(header)) return 'Idempotency-Key must be sent once';
  if (typeof bodyKey !== 'string' || header !== bodyKey) return 'Idempotency-Key does not equal the body\'s idempotency_key';
  return null;
}

// ── P2/P3: diagnostic states and results ────────────────────────────────────

export type DiagnosticState = DiagnosticRequestView['status'];
const DIAG_RANK: Record<DiagnosticState, number> = { accepted: 0, running: 1, completed: 2, failed: 2, rejected: 2 };

/** A DiagnosticRun's status in revision 3's words. */
export function diagnosticStateFor(runStatus: string): DiagnosticState {
  switch (runStatus) {
    case 'REQUESTED': return 'accepted';
    case 'DELIVERED': case 'RUNNING': return 'running';
    case 'COMPLETED': return 'completed';
    default: return 'failed'; // FAILED, EXPIRED
  }
}

/**
 * The states to report, in order, to go from `last` to where the run is now.
 * A state passed through between two sweeps is still reported (a run that
 * completed before anyone looked reports running, then completed). Final
 * states are final.
 */
export function diagnosticSteps(last: DiagnosticState, runStatus: string): DiagnosticState[] {
  if (DIAG_RANK[last] === 2) return [];
  const next = diagnosticStateFor(runStatus);
  const out: DiagnosticState[] = [];
  if (DIAG_RANK[next] >= 1 && last === 'accepted') out.push('running');
  if (DIAG_RANK[next] === 2) out.push(next);
  return out;
}

const MAX_DEPTH = 8;
const MAX_STRING = 4000;
const SAFE_KEY = /^[A-Za-z0-9_.:-]{1,64}$/;

function scrub(v: unknown, depth: number): unknown {
  if (v === null || typeof v === 'boolean') return v;
  if (typeof v === 'number') return Number.isSafeInteger(v) || (Number.isFinite(v) && !Number.isInteger(v)) ? v : String(v);
  if (typeof v === 'string') return redactForPeer(v.slice(0, MAX_STRING * 2)).text.slice(0, MAX_STRING);
  if (depth >= MAX_DEPTH) return null;
  if (Array.isArray(v)) return v.slice(0, 5000).map((x) => scrub(x, depth + 1));
  if (typeof v === 'object') {
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v as Record<string, unknown>)) if (SAFE_KEY.test(k) && x !== undefined) out[k] = scrub(x, depth + 1);
    return out;
  }
  return null;
}

const bytesOf = (v: unknown) => Buffer.byteLength(canonicalJson(v), 'utf8');

/** The longest array anywhere in v (by element count), or null when none has elements. */
function longestArray(v: unknown, best: unknown[] | null = null): unknown[] | null {
  if (Array.isArray(v)) {
    if (v.length > 0 && (!best || v.length > best.length)) best = v;
    for (const x of v) best = longestArray(x, best);
  } else if (v && typeof v === 'object') {
    for (const x of Object.values(v)) best = longestArray(x, best);
  }
  return best;
}

/** The longest string's holder and key, so it can be shortened in place. */
function longestString(v: unknown, best: { holder: Record<string, unknown> | unknown[]; key: string | number; len: number } | null = null) {
  if (Array.isArray(v)) v.forEach((x, i) => { if (typeof x === 'string' && x.length > (best?.len ?? 16)) best = { holder: v, key: i, len: x.length }; else best = longestString(x, best); });
  else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v as Record<string, unknown>)) { if (typeof x === 'string' && x.length > (best?.len ?? 16)) best = { holder: v as Record<string, unknown>, key: k, len: x.length }; else best = longestString(x, best); }
  return best;
}

/**
 * A run's result as a peer may see it: every string redacted (redactForPeer:
 * credentials, tokens, e-mail, IP and MAC addresses, RustDesk IDs, user
 * paths), keys outside a plain charset dropped, depth bounded, then cut to
 * `maxBytes` of canonical JSON by halving the longest list (then the longest
 * string) until it fits. `truncated` says whether anything was cut.
 */
export function boundResult(raw: unknown, maxBytes: number): { result: Record<string, unknown>; bytes: number; truncated: boolean } {
  let v = scrub(raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : { value: raw ?? null }, 0) as Record<string, unknown>;
  let truncated = false;
  for (let guard = 0; bytesOf(v) > maxBytes && guard < 200; guard++) {
    truncated = true;
    const a = longestArray(v);
    if (a) { a.length = Math.floor(a.length / 2); continue; }
    const s = longestString(v);
    if (s) { (s.holder as Record<string | number, unknown>)[s.key as string] = `${String((s.holder as Record<string | number, unknown>)[s.key as string]).slice(0, Math.floor(s.len / 2))}…`; continue; }
    break;
  }
  if (bytesOf(v) > maxBytes) { v = {}; truncated = true; }
  return { result: v, bytes: bytesOf(v), truncated };
}

// ── P4/P5: fix states ───────────────────────────────────────────────────────

export type FixState = FixView['status'];
const FIX_RANK: Record<FixState, number> = { received: 0, approved: 1, running: 2, succeeded: 3, failed: 3, rejected: 3 };

/**
 * The fix states to report, in order, to go from `last` to where its plan is
 * now. `approved` comes only from the plan's own APPROVED or a later state
 * (the signer's quorum is the only way there). A plan rejected, cancelled or
 * expired before approval is `rejected`; one that ends that way after
 * approval is `failed`. Final states are final.
 */
export function fixSteps(last: FixState, jobStatus: string): FixState[] {
  if (FIX_RANK[last] === 3) return [];
  if (jobStatus === 'REJECTED' || jobStatus === 'CANCELED' || jobStatus === 'EXPIRED') return [last === 'received' ? 'rejected' : 'failed'];
  const target: FixState | null = jobStatus === 'APPROVED' ? 'approved'
    : jobStatus === 'DISPATCHED' || jobStatus === 'UNKNOWN' ? 'running'
      : jobStatus === 'SUCCEEDED' ? 'succeeded'
        : jobStatus === 'FAILED' || jobStatus === 'REFUSED_BY_ENDPOINT' || jobStatus === 'NOT_EXECUTED' ? 'failed'
          : null; // AWAITING_APPROVAL, or anything unknown: nothing to say yet
  if (!target || FIX_RANK[target] <= FIX_RANK[last]) return [];
  const out: FixState[] = [];
  if (FIX_RANK[last] < 1) out.push('approved');
  if (FIX_RANK[last] < 2 && FIX_RANK[target] >= 2) out.push('running');
  if (FIX_RANK[target] === 3) out.push(target);
  return out;
}

/** Why a fix that failed or was rejected ended, from its plan, as a stable code. */
export function fixErrorFor(jobStatus: string, statusReason: string | null): { code: string; message: string } | null {
  const code = { REJECTED: 'REJECTED', CANCELED: 'CANCELED', EXPIRED: 'EXPIRED', FAILED: 'FAILED', REFUSED_BY_ENDPOINT: 'REFUSED_BY_ENDPOINT', NOT_EXECUTED: 'NOT_EXECUTED' }[jobStatus];
  if (!code) return null;
  const words: Record<string, string> = {
    REJECTED: 'An approver rejected the plan on rem0te\'s approval signer.',
    CANCELED: 'The plan was cancelled before it ran.',
    EXPIRED: 'The plan\'s window passed before it ran.',
    FAILED: 'The computer reported that the action failed.',
    REFUSED_BY_ENDPOINT: 'The computer refused the signed plan.',
    NOT_EXECUTED: 'The computer\'s journal shows the action never ran.',
  };
  return { code, message: statusReason && /^[a-z0-9_ .-]{1,80}$/i.test(statusReason) ? `${words[code]} (${statusReason})` : words[code] };
}

// ── Views ───────────────────────────────────────────────────────────────────

/** The columns of an IntegrationRequest row the views read (the Prisma row satisfies it). */
export interface RequestRow {
  requestId: string; idempotencyKey: string; kind: string; state: string; externalOrgId: string; externalTechnicianId: string;
  endpointId: string; ticketId: string; ticketRef: string; ticketRevision: number | null; diagnosticKey: string | null;
  result: unknown; resultBytes: number | null; truncated: boolean; fixKind: string | null; actionId: string | null; actionVersion: number | null;
  statedRisk: string | null; actionJobId: string | null; verification: unknown; noteId: string | null; launchMode: string | null;
  expiresAt: Date | null; errorCode: string | null; errorMessage: string | null; createdAt: Date; updatedAt: Date; completedAt: Date | null;
  lastEventSequence: number;
}

export function ticketOf(r: Pick<RequestRow, 'ticketId' | 'ticketRef' | 'ticketRevision'>) {
  return { id: r.ticketId, ref: r.ticketRef, ...(r.ticketRevision === null ? {} : { revision: r.ticketRevision }) };
}

export function toDiagnosticView(r: RequestRow): DiagnosticRequestView {
  return {
    contract: CONTRACT,
    request_id: r.requestId,
    idempotency_key: r.idempotencyKey,
    status: r.state as DiagnosticState,
    organization_id: r.externalOrgId,
    technician_id: r.externalTechnicianId,
    ticket: ticketOf(r),
    rem0te_endpoint_id: r.endpointId,
    diagnostic: r.diagnosticKey ?? '',
    created_at: r.createdAt.toISOString(),
    updated_at: r.updatedAt.toISOString(),
    completed_at: r.completedAt ? r.completedAt.toISOString() : null,
    last_event_sequence: r.lastEventSequence,
    result: r.state === 'completed' ? ((r.result as Record<string, unknown> | null) ?? null) : null,
    result_bytes: r.state === 'completed' ? r.resultBytes : null,
    truncated: r.truncated,
    error: r.errorCode ? { code: r.errorCode, message: r.errorMessage ?? '' } : null,
  };
}

/** What a fix view shows of its plan; the ActionJob row satisfies it. */
export interface PlanFacts { id: string; risk: string; approvalUrl: string; digest: string; approvalsRequired: number }

export function toFixView(r: RequestRow, plan: PlanFacts | null): FixView {
  const v = r.verification as FixView['verification'];
  return {
    contract: CONTRACT,
    request_id: r.requestId,
    idempotency_key: r.idempotencyKey,
    status: r.state as FixState,
    kind: r.fixKind === 'proposal' ? 'proposal' : 'referral',
    organization_id: r.externalOrgId,
    technician_id: r.externalTechnicianId,
    ticket: ticketOf(r),
    rem0te_endpoint_id: r.endpointId,
    action: r.actionId && r.actionVersion !== null ? { id: r.actionId, version: r.actionVersion } : null,
    stated_risk: r.statedRisk === 'high' ? 'high' : 'low',
    risk: plan ? (plan.risk === 'high' ? 'high' : 'low') : null,
    job_id: plan?.id ?? null,
    approval_url: plan?.approvalUrl ?? null,
    plan_digest: plan?.digest ?? null,
    approvals_required: plan?.approvalsRequired ?? null,
    note_id: r.noteId,
    verification: v ?? null,
    error: r.errorCode ? { code: r.errorCode, message: r.errorMessage ?? '' } : null,
    created_at: r.createdAt.toISOString(),
    updated_at: r.updatedAt.toISOString(),
    last_event_sequence: r.lastEventSequence,
  };
}

/**
 * A diagnostic or fix event (P3, P5) for a request row as it now stands. The
 * row's lastEventSequence is the event's sequence (the caller increments it
 * first, atomically). The event id and time are handed in, so the published
 * examples are built by exactly this function.
 */
export function requestEvent(
  row: RequestRow & { peerId: string },
  type: DiagnosticEvent['type'] | FixEvent['type'],
  plan: PlanFacts | null,
  at: { eventId: string; occurredAt: Date },
): DiagnosticEvent | FixEvent {
  const common = { contract: CONTRACT, event_id: at.eventId, sequence: row.lastEventSequence, occurred_at: at.occurredAt.toISOString(), peer_id: row.peerId, organization_id: row.externalOrgId, request_id: row.requestId };
  return row.kind === 'diagnostic'
    ? { ...common, type: type as DiagnosticEvent['type'], diagnostic: toDiagnosticView(row) }
    : { ...common, type: type as FixEvent['type'], fix: toFixView(row, plan) };
}

/** The device page a launch link opens, for the request's own mapped technician. Never a credential. */
export function launchUrl(webBase: string, requestRowId: string): string {
  return `${webBase.replace(/\/+$/, '')}/integration-launch/${encodeURIComponent(requestRowId)}`;
}

export function launchExpiry(now: number): Date {
  return new Date(now + LAUNCH_TTL_S * 1000);
}

export function toRemoteLaunch(r: RequestRow, rowId: string, webBase: string): RemoteLaunch {
  return {
    contract: CONTRACT,
    request_id: r.requestId,
    idempotency_key: r.idempotencyKey,
    rem0te_endpoint_id: r.endpointId,
    ticket: ticketOf(r),
    mode: 'control',
    launch_url: launchUrl(webBase, rowId),
    expires_at: (r.expiresAt ?? r.createdAt).toISOString(),
  };
}

export function toHandoff(r: RequestRow): Handoff {
  return {
    contract: CONTRACT,
    request_id: r.requestId,
    idempotency_key: r.idempotencyKey,
    status: 'recorded',
    rem0te_endpoint_id: r.endpointId,
    ticket: ticketOf(r),
    note_id: r.noteId ?? '',
    created_at: r.createdAt.toISOString(),
  };
}

/** Notes hold at most this many characters (the notes route's own limit). */
export const NOTE_MAX = 8192;

/**
 * The staff note a handoff (P7) or a fix referral (P4) leaves on the
 * computer: a first line naming the ticket, then the peer's text after
 * rem0te's own redaction. Display text for people; nothing reads it as
 * instructions.
 */
export function noteFor(kind: 'handoff' | 'referral', ticketRef: string, parts: string[]): string {
  const head = kind === 'handoff' ? `ClientSt0r handoff — ticket ${ticketRef}` : `ClientSt0r fix referral — ticket ${ticketRef} (nothing runs from this note)`;
  const body = parts.map((p) => redactForPeer(p).text.trim()).filter(Boolean).join('\n\n');
  return `${head}\n\n${body}`.slice(0, NOTE_MAX);
}

// ── P10: a computer's health summary ────────────────────────────────────────

export interface SummaryInput {
  organizationId: string;
  endpointId: string;
  platform: string | null;
  isOnline: boolean;
  lastSeenAt: Date | null;
  agentVersion: string | null;
  signed: boolean;
  agentBound: boolean;
  inventory: { lastBootAt: Date | null; collectedAt: Date | null } | null;
  alerts: { critical: number; warning: number; info: number } | null;
  patchSummary: ComputerSummary['patch_summary'];
  now: Date;
}

export function computerSummary(i: SummaryInput): ComputerSummary {
  const state = connectivityOf(i.isOnline, i.lastSeenAt, i.now.getTime());
  const iso = (d: Date | null) => (d ? d.toISOString() : null);
  return {
    contract: CONTRACT,
    organization_id: i.organizationId,
    rem0te_endpoint_id: i.endpointId,
    observed_at: i.now.toISOString(),
    platform: i.platform,
    connectivity: { state, last_seen_at: iso(i.lastSeenAt), observed_at: i.now.toISOString() },
    agent: { type: !i.agentBound && !i.agentVersion ? 'none' : i.signed ? 'signed' : 'standard', version: i.agentVersion, observed_at: iso(i.lastSeenAt) },
    boot: { last_boot_at: iso(i.inventory?.lastBootAt ?? null), observed_at: iso(i.inventory?.collectedAt ?? null) },
    alerts: i.alerts ? { open: i.alerts.critical + i.alerts.warning + i.alerts.info, ...i.alerts, observed_at: i.now.toISOString() } : null,
    patch_summary: i.patchSummary,
  };
}
