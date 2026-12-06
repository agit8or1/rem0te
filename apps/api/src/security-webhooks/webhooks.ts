/**
 * Security event webhooks (0.132, sec.webhooks, §124; docs/security-webhooks.md):
 * the pure part. What an event is, what it may carry, how a delivery is
 * signed and when it is tried again. No clock, no environment, no database,
 * no network: every time is passed in.
 *
 * **A closed list of four events**, each the end of something a PSA would
 * open or close a ticket on, and each already a stored history row (so the
 * sweep reads them and no writer changes):
 *
 *   finding.status_changed  a security finding started or stopped failing
 *                           (SecurityFindingEvent, only when from or to is
 *                           `fail`: pass ↔ unknown churn is not sent);
 *   exception.granted       an accepted risk was granted (SecurityException);
 *   exception.ended         one ended: revoked, expired, evidence changed;
 *   policy.drift            a device moved into or out of non-compliance or
 *                           a conflict under a security policy
 *                           (SecurityPolicyDrift, only when from or to is
 *                           `not_compliant` or `conflict`).
 *
 * `webhook.test` is sent only by Send test, and cannot be subscribed to.
 *
 * **What an event carries**: ids, closed-list values, counts and times —
 * never evidence, a fingerprint, a basis, a reason, a name or a person.
 * `eventData` builds each event's `data` from an explicit list of keys, and
 * refuses (returns null) any value that is not an id, a listed value or a
 * time: a caller cannot add a field by passing a wider object.
 *
 * **Signing**: `X-Rem0te-Signature: sha256=<hex HMAC-SHA256(secret,
 * "<timestamp>.<body>")>` with `X-Rem0te-Timestamp` (unix seconds), the PSA
 * webhook's construction (psa/connectors/webhook.ts), so a receiver verifies
 * both the same way. The body carries the event `id` (also
 * `X-Rem0te-Event-Id`); a receiver refuses a timestamp more than five
 * minutes away and an id it has seen, which is replay protection. A retry
 * sends the same body (the same id) under a new timestamp and signature.
 */
import { createHmac, timingSafeEqual } from 'node:crypto';
import { CATEGORIES, CONTROL_STATUSES, SEVERITIES, controlById } from '../security-center/controls';
import { END_REASONS, SCOPE_KINDS } from '../security-center/exceptions';
import { DRIFT_STATES } from '../security-center/policies';

/** The events a webhook may subscribe to, in this order (0121's CHECK names the same list). */
export const WEBHOOK_EVENTS = ['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift'] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];
/** Sent only by Send test; never subscribable, never queued. */
export const TEST_EVENT = 'webhook.test';
/** Every type a body may name: the four, then the test. */
export const BODY_TYPES = [...WEBHOOK_EVENTS, TEST_EVENT] as const;

export const EVENT_LABEL: Readonly<Record<WebhookEvent, string>> = {
  'finding.status_changed': 'A security finding starts or stops failing',
  'exception.granted': 'A security exception is granted',
  'exception.ended': 'A security exception ends',
  'policy.drift': 'A device becomes, or stops being, non-compliant under a security policy',
};

/** A delivery's states, in this order (0121's CHECK). Only `pending` is ever sent. */
export const DELIVERY_STATES = ['pending', 'delivered', 'failed', 'expired', 'cancelled'] as const;
export type DeliveryState = (typeof DELIVERY_STATES)[number];

/** The history rows the sweep reads, and the prefix of each one's source key. */
export const SOURCES = ['finding', 'exception_granted', 'exception_ended', 'drift'] as const;
export type Source = (typeof SOURCES)[number];
export const SOURCE_EVENT: Readonly<Record<Source, WebhookEvent>> = {
  finding: 'finding.status_changed', exception_granted: 'exception.granted', exception_ended: 'exception.ended', drift: 'policy.drift',
};

/** At most this many webhooks per business (not counting deleted ones). */
export const MAX_WEBHOOKS_PER_BUSINESS = 5;
/** At most this many deliveries waiting per webhook; an event beyond it is not queued, and counted. */
export const MAX_PENDING = 1000;
/** Tries per delivery, then `failed`. */
export const MAX_ATTEMPTS = 6;
/** Waits after each failed try (1 min, 5 min, 15 min, 1 h, 4 h). */
export const BACKOFF_MS = [60_000, 300_000, 900_000, 3_600_000, 14_400_000] as const;
/** A delivery not made within this long of its event is `expired`, never sent late. */
export const EXPIRY_MS = 72 * 3_600_000;
/** How far back the sweep looks for history rows not yet seen (a writer's transaction may commit late). */
export const SCAN_WINDOW_MS = 2 * 3_600_000;
/** Source rows read per source per pass, and deliveries sent per pass (per webhook at most PER_WEBHOOK_PER_PASS). */
export const SCAN_BATCH = 250;
export const SEND_BATCH = 100;
export const PER_WEBHOOK_PER_PASS = 10;
/** The outbound bounds: through common/safe-https.ts, these numbers. */
export const SEND_TIMEOUT_MS = 10_000;
export const RESPONSE_MAX_BYTES = 4096;
/** A receiver should refuse a timestamp further than this from its clock. */
export const REPLAY_WINDOW_SECONDS = 300;

const ID = /^[A-Za-z0-9_-]{8,64}$/;
const CONTROL_ID = /^[a-z][a-z0-9_.]{1,63}$/;
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;

const isId = (x: unknown): x is string => typeof x === 'string' && ID.test(x);
const isIso = (x: unknown): x is string => typeof x === 'string' && ISO.test(x) && !Number.isNaN(Date.parse(x));
const oneOf = <T extends string>(x: unknown, list: readonly T[]): x is T => typeof x === 'string' && (list as readonly string[]).includes(x);
const iso = (t: number | Date) => new Date(t).toISOString();

/** The parts of a finding status change an event may carry. */
export interface FindingChange { endpointId: string; controlId: string; fromStatus: string | null; toStatus: string; checkedAt: number | Date }
export interface ExceptionGranted { exceptionId: string; controlId: string; scopeKind: string; endpointId: string | null; groupId: string | null; expiresAt: number | Date }
export interface ExceptionEnded extends ExceptionGranted { cause: string; endedAt: number | Date }
export interface PolicyDrift { policyId: string; revision: number; endpointId: string; fromState: string | null; toState: string }

/** Whether a finding change is one a webhook is told about: from or to a failure. */
export const findingNotable = (fromStatus: string | null, toStatus: string) => fromStatus !== toStatus && (fromStatus === 'fail' || toStatus === 'fail');
/** Whether a drift change is one a webhook is told about: into or out of non-compliance or a conflict. */
const DRIFT_NOTABLE = ['not_compliant', 'conflict'] as const;
export const driftNotable = (fromState: string | null, toState: string) => fromState !== toState
  && ((DRIFT_NOTABLE as readonly string[]).includes(toState) || (fromState !== null && (DRIFT_NOTABLE as readonly string[]).includes(fromState)));

/**
 * One event's `data`, built key by key from the source. Null when any value
 * is not what the event may carry (an id, a listed value, a time, a
 * revision number) — the sweep then queues nothing for that row.
 */
export function eventData(type: 'finding.status_changed', s: FindingChange): Record<string, unknown> | null;
export function eventData(type: 'exception.granted', s: ExceptionGranted): Record<string, unknown> | null;
export function eventData(type: 'exception.ended', s: ExceptionEnded): Record<string, unknown> | null;
export function eventData(type: 'policy.drift', s: PolicyDrift): Record<string, unknown> | null;
export function eventData(type: WebhookEvent, s: FindingChange | ExceptionGranted | ExceptionEnded | PolicyDrift): Record<string, unknown> | null {
  if (type === 'finding.status_changed') {
    const f = s as FindingChange;
    const c = controlById(f.controlId);
    if (!c || !isId(f.endpointId) || !CONTROL_ID.test(f.controlId)) return null;
    if (!(f.fromStatus === null || oneOf(f.fromStatus, CONTROL_STATUSES)) || !oneOf(f.toStatus, CONTROL_STATUSES)) return null;
    if (!oneOf(c.category, CATEGORIES) || !oneOf(c.severity, SEVERITIES)) return null;
    const checked = iso(f.checkedAt);
    if (!isIso(checked)) return null;
    return {
      device_id: f.endpointId, control_id: f.controlId, category: c.category, severity: c.severity, critical: c.critical === true,
      from_status: f.fromStatus, to_status: f.toStatus, checked_at: checked,
    };
  }
  if (type === 'exception.granted' || type === 'exception.ended') {
    const e = s as ExceptionEnded;
    if (!isId(e.exceptionId) || !CONTROL_ID.test(e.controlId) || !controlById(e.controlId) || !oneOf(e.scopeKind, SCOPE_KINDS)) return null;
    if (e.endpointId !== null && !isId(e.endpointId)) return null;
    if (e.groupId !== null && !isId(e.groupId)) return null;
    const expires = iso(e.expiresAt);
    if (!isIso(expires)) return null;
    const base = { exception_id: e.exceptionId, control_id: e.controlId, scope: e.scopeKind, device_id: e.endpointId, group_id: e.groupId, expires_at: expires };
    if (type === 'exception.granted') return base;
    if (!oneOf(e.cause, END_REASONS)) return null;
    const ended = iso(e.endedAt);
    if (!isIso(ended)) return null;
    return { ...base, cause: e.cause, ended_at: ended };
  }
  const d = s as PolicyDrift;
  if (!isId(d.policyId) || !isId(d.endpointId) || !Number.isInteger(d.revision) || d.revision < 1 || d.revision > 1_000_000) return null;
  if (!(d.fromState === null || oneOf(d.fromState, DRIFT_STATES)) || !oneOf(d.toState, DRIFT_STATES)) return null;
  return { policy_id: d.policyId, revision: d.revision, device_id: d.endpointId, from_state: d.fromState, to_state: d.toState };
}

/**
 * The body of one delivery, as the exact bytes that are signed and sent.
 * The same body is sent on every try of that delivery.
 */
export function deliveryBody(e: { id: string; type: (typeof BODY_TYPES)[number]; sequence: number; occurredAt: number | Date; businessId: string; data: Record<string, unknown> }): string {
  return JSON.stringify({
    id: e.id, type: e.type, version: 1, sequence: e.sequence, occurred_at: iso(e.occurredAt), business_id: e.businessId, data: e.data,
  });
}

/** `sha256=<hex HMAC-SHA256(secret, "<timestamp>.<body>")>`, the PSA webhook's construction. */
export function signDelivery(secret: string, timestamp: string, body: string): string {
  return `sha256=${createHmac('sha256', secret).update(`${timestamp}.${body}`).digest('hex')}`;
}

/**
 * What a receiver does (docs/security-webhooks.md has it in Node and
 * Python): the signature over the exact bytes received, in constant time,
 * and the timestamp within REPLAY_WINDOW_SECONDS of its own clock (passed
 * in). Remembering the event id for that window is the receiver's half of
 * replay protection.
 */
export function verifyDelivery(secret: string, timestamp: string, body: string, signature: string, nowSeconds: number): 'ok' | 'bad_signature' | 'stale' {
  if (!/^\d{1,12}$/.test(timestamp) || Math.abs(nowSeconds - Number(timestamp)) > REPLAY_WINDOW_SECONDS) return 'stale';
  const want = Buffer.from(signDelivery(secret, timestamp, body));
  const got = Buffer.from(signature);
  return want.length === got.length && timingSafeEqual(want, got) ? 'ok' : 'bad_signature';
}

/** When to try again after `attempts` failed tries, or null when none is left. `scale` shortens the waits in the tests only. */
export function nextAttemptAt(attempts: number, failedAt: number, scale = 1): number | null {
  if (attempts >= MAX_ATTEMPTS) return null;
  const wait = BACKOFF_MS[Math.min(attempts, BACKOFF_MS.length) - 1] ?? BACKOFF_MS[0];
  return failedAt + Math.max(1, Math.round(wait * scale));
}

/** A delivery that must not be sent any more: older than EXPIRY_MS. */
export const expired = (createdAt: number, now: number) => now - createdAt > EXPIRY_MS;

/** The subscription a person asked for: a non-empty set of the four, in the list's order. Null when anything else is named. */
export function parseEvents(raw: unknown): WebhookEvent[] | null {
  if (!Array.isArray(raw) || raw.length < 1 || raw.length > WEBHOOK_EVENTS.length) return null;
  if (!raw.every((x) => oneOf(x, WEBHOOK_EVENTS))) return null;
  const set = new Set(raw as string[]);
  if (set.size !== raw.length) return null;
  return WEBHOOK_EVENTS.filter((e) => set.has(e));
}

/** A signing secret: 16–256 printable characters, no spaces (the PSA webhook's rule). */
export const secretOk = (s: unknown): s is string => typeof s === 'string' && s.length >= 16 && s.length <= 256 && /^[\x21-\x7e]+$/.test(s);

/** An optional label: 1–60 characters, no control characters, trimmed. Null for none; undefined when refused. */
export function cleanLabel(raw: unknown): string | null | undefined {
  if (raw === null || raw === undefined || raw === '') return null;
  if (typeof raw !== 'string') return undefined;
  const t = raw.trim();
  if (!t) return null;
  // eslint-disable-next-line no-control-regex
  if (t.length > 60 || /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/.test(t)) return undefined;
  return t;
}

/** What a failed try is recorded as: an HTTP status, or the outbound client's short code. Never the server's text. */
export function resultCode(r: { status: number } | { code: string }): string {
  if ('status' in r) return `HTTP ${Math.max(0, Math.min(999, Math.trunc(r.status)))}`;
  return /^[A-Z_]{2,32}$/.test(r.code) ? r.code : 'NETWORK';
}
