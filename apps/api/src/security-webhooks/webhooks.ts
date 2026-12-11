/**
 * Security event webhooks (0.132, sec.webhooks, §124; docs/security-webhooks.md):
 * the pure part. What an event is, what it may carry, how a delivery is
 * signed and when it is tried again. No clock, no environment, no database,
 * no network: every time is passed in.
 *
 * **A closed list of eight events**, each the end of something a PSA would
 * open or close a ticket on, and each a stored history row or a time the
 * stored rows fix (so the sweep reads them and no writer changes):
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
 *   exception.expiring      (0.134) an open exception reached 14, 3 or 1 days
 *                           before it expires: the same thresholds and the
 *                           same "never one it did not live past" rule as
 *                           the mail reminders (exception-reminders.ts),
 *                           fixed by the exception's own expiry, so it does
 *                           not depend on outbound mail being on;
 *   score.band_changed      (0.134) a computer's posture or health band moved
 *                           (SecurityScoreBandChange, written at the score
 *                           sweep's daily upsert); "not enough evidence" is a
 *                           band of its own and its direction is `unknown`.
 *   kev.exposure_changed    (0.136) a computer's exposure to a CISA
 *                           known-exploited (KEV) CVE began or ended
 *                           (SecurityKevExposureChange, written by the score
 *                           sweep only while the KEV feed is on and fresh and
 *                           the computer's scan is decided; an unknown or
 *                           stale scan, or an off or stale feed, is never an
 *                           event either way: security-center/kev-exposure.ts).
 *   remediation.closed      (0.156) a PSA's remediation request closed:
 *                           dismissed by a person, or resolved when its
 *                           finding read a fresh pass (SecurityRemediationClose,
 *                           written in the same transaction as the close).
 *                           Never the note, the PSA's reference or who
 *                           dismissed it.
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
import { DAY_MS, REMINDER_DAYS } from '../security-center/exception-reminders';
import { BANDS } from '../security-center/scores';
import { BAND_DIRECTIONS, UNSCORED_BAND, SCORE_KINDS, bandDirection } from '../security-center/band-changes';
import { CVE_RE, KEV_CAUSES } from '../security-center/kev-exposure';
import { CLOSED_STATES } from '../security-center/remediation-request';

/** The events a webhook may subscribe to, in this order (0121's CHECK names the same list). */
export const WEBHOOK_EVENTS = ['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift', 'exception.expiring', 'score.band_changed', 'kev.exposure_changed', 'remediation.closed'] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];
/** Sent only by Send test; never subscribable, never queued. */
export const TEST_EVENT = 'webhook.test';
/** Every type a body may name: the eight, then the test. */
export const BODY_TYPES = [...WEBHOOK_EVENTS, TEST_EVENT] as const;

export const EVENT_LABEL: Readonly<Record<WebhookEvent, string>> = {
  'finding.status_changed': 'A security finding starts or stops failing',
  'exception.granted': 'A security exception is granted',
  'exception.ended': 'A security exception ends',
  'policy.drift': 'A device becomes, or stops being, non-compliant under a security policy',
  'exception.expiring': 'A security exception expires in 14, 3 or 1 days',
  'score.band_changed': 'A device\'s security posture or health score moves to another band (or to or from not enough evidence)',
  'kev.exposure_changed': 'A device becomes, or stops being, exposed to a CISA known-exploited vulnerability (needs the KEV feed on)',
  'remediation.closed': 'A remediation request from a PSA is dismissed, or resolved when its finding passes',
};

/** A delivery's states, in this order (0121's CHECK). Only `pending` is ever sent. */
export const DELIVERY_STATES = ['pending', 'delivered', 'failed', 'expired', 'cancelled'] as const;
export type DeliveryState = (typeof DELIVERY_STATES)[number];

/** The history rows the sweep reads, and the prefix of each one's source key. */
export const SOURCES = ['finding', 'exception_granted', 'exception_ended', 'drift', 'exception_expiring', 'score_band', 'kev_exposure', 'remediation_closed'] as const;
export type Source = (typeof SOURCES)[number];
export const SOURCE_EVENT: Readonly<Record<Source, WebhookEvent>> = {
  finding: 'finding.status_changed', exception_granted: 'exception.granted', exception_ended: 'exception.ended', drift: 'policy.drift',
  exception_expiring: 'exception.expiring', score_band: 'score.band_changed', kev_exposure: 'kev.exposure_changed',
  remediation_closed: 'remediation.closed',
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

/**
 * Resend (0.134, sec.webhooks-replay). A final delivery — failed after its
 * tries, or expired — may be sent again by a person, at most MAX_RESENDS
 * times, and only within RESEND_WITHIN_MS of when it was queued. Each resend
 * starts a new attempt series on the same delivery row: the same event id,
 * the same body (so the same sequence), a fresh signature at send time.
 * What the series before it ended as is copied into SecurityWebhookResend
 * first, so the history is kept.
 */
export const MAX_RESENDS = 3;
export const RESEND_WITHIN_MS = 30 * 86_400_000;
/** The delivery states a resend starts from. `cancelled` is never resent: the webhook was switched off or deleted, or the computer moved. */
export const RESENDABLE_STATES = ['failed', 'expired'] as const;

const ID = /^[A-Za-z0-9_-]{8,64}$/;
const CONTROL_ID = /^[a-z][a-z0-9_.]{1,63}$/;
/** A remediation request's id (0138's CHECK). */
const REQUEST_ID = /^[0-9a-f]{32}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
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
export interface ExceptionExpiring extends ExceptionGranted { days: number }
export interface KevExposureChange { endpointId: string; cveId: string; exposed: boolean; cause: string; scannedAt: number | Date; kevDateAdded: string | null; kevDueDate: string | null; ransomware: boolean | null; at: number | Date }
/** 0.156 (§148): the parts of a remediation request's close an event may carry (never the note, the reference or a person). */
export interface RemediationClosed { requestId: string; endpointId: string; controlId: string; state: string; requestedAt: number | Date; closedAt: number | Date; passCheckedAt: number | Date | null }
export interface ScoreBandChange { endpointId: string; score: string; fromBand: string | null; toBand: string | null; scoresVersion: number; at: number | Date }

/**
 * When an open exception crosses `days` before its expiry, or null when it
 * does not: the moment `expiresAt - days`, only if the exception was granted
 * before it (a threshold it never lived past is skipped, as
 * exception-reminders.ts dueReminder skips it) and has not ended. The
 * moment is fixed by the exception itself, so every sweep agrees on it and
 * it needs no mail claim.
 */
export function expiringAt(e: { expiresAt: number; createdAt: number; endedAt: number | null }, days: number, now: number): number | null {
  if (!(REMINDER_DAYS as readonly number[]).includes(days) || e.endedAt !== null) return null;
  const at = e.expiresAt - days * DAY_MS;
  if (at > now || !(e.createdAt < at)) return null;
  return at;
}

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
export function eventData(type: 'exception.expiring', s: ExceptionExpiring): Record<string, unknown> | null;
export function eventData(type: 'score.band_changed', s: ScoreBandChange): Record<string, unknown> | null;
export function eventData(type: 'kev.exposure_changed', s: KevExposureChange): Record<string, unknown> | null;
export function eventData(type: 'remediation.closed', s: RemediationClosed): Record<string, unknown> | null;
export function eventData(type: WebhookEvent, s: FindingChange | ExceptionGranted | ExceptionEnded | PolicyDrift | ExceptionExpiring | ScoreBandChange | KevExposureChange | RemediationClosed): Record<string, unknown> | null {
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
  if (type === 'remediation.closed') {
    // 0.156 (§148): a request id of its own shape, a catalog control, a closed state, and the pass's reading time only on a resolution.
    const r = s as RemediationClosed;
    const c = controlById(r.controlId);
    if (!c || typeof r.requestId !== 'string' || !REQUEST_ID.test(r.requestId) || !isId(r.endpointId) || !CONTROL_ID.test(r.controlId) || !oneOf(r.state, CLOSED_STATES)) return null;
    if (!oneOf(c.category, CATEGORIES) || !oneOf(c.severity, SEVERITIES)) return null;
    if ((r.state === 'resolved') !== (r.passCheckedAt !== null)) return null;
    const requested = iso(r.requestedAt), closed = iso(r.closedAt), passed = r.passCheckedAt === null ? null : iso(r.passCheckedAt);
    if (!isIso(requested) || !isIso(closed) || (passed !== null && !isIso(passed))) return null;
    return {
      request_id: r.requestId, device_id: r.endpointId, control_id: r.controlId, category: c.category, severity: c.severity, critical: c.critical === true,
      state: r.state, requested_at: requested, closed_at: closed, pass_checked_at: passed,
    };
  }
  if (type === 'score.band_changed') {
    const b = s as ScoreBandChange;
    if (!isId(b.endpointId) || !oneOf(b.score, SCORE_KINDS)) return null;
    if (!(b.fromBand === null || oneOf(b.fromBand, BANDS)) || !(b.toBand === null || oneOf(b.toBand, BANDS)) || b.fromBand === b.toBand) return null;
    if (!Number.isInteger(b.scoresVersion) || b.scoresVersion < 1 || b.scoresVersion > 1000) return null;
    const direction = bandDirection(b.fromBand, b.toBand);
    if (!oneOf(direction, BAND_DIRECTIONS)) return null;
    const changed = iso(b.at);
    if (!isIso(changed)) return null;
    return {
      device_id: b.endpointId, score: b.score, from_band: b.fromBand ?? UNSCORED_BAND, to_band: b.toBand ?? UNSCORED_BAND,
      direction, scores_version: b.scoresVersion, changed_at: changed,
    };
  }
  if (type === 'kev.exposure_changed') {
    const k = s as KevExposureChange;
    if (!isId(k.endpointId) || typeof k.cveId !== 'string' || !CVE_RE.test(k.cveId) || typeof k.exposed !== 'boolean' || !oneOf(k.cause, KEV_CAUSES)) return null;
    // An open is `offered` and carries the catalogue's facts; an end is one of the two other causes and carries none.
    if (k.exposed !== (k.cause === 'offered')) return null;
    if (k.exposed ? !(typeof k.kevDateAdded === 'string' && DAY.test(k.kevDateAdded) && typeof k.kevDueDate === 'string' && DAY.test(k.kevDueDate) && typeof k.ransomware === 'boolean')
      : !(k.kevDateAdded === null && k.kevDueDate === null && k.ransomware === null)) return null;
    const scanned = iso(k.scannedAt), changed = iso(k.at);
    if (!isIso(scanned) || !isIso(changed)) return null;
    return {
      device_id: k.endpointId, cve_id: k.cveId, exposed: k.exposed, cause: k.cause,
      kev_date_added: k.kevDateAdded, kev_due_date: k.kevDueDate, known_ransomware: k.ransomware, scanned_at: scanned, changed_at: changed,
    };
  }
  if (type === 'exception.granted' || type === 'exception.ended' || type === 'exception.expiring') {
    const e = s as ExceptionEnded & ExceptionExpiring;
    if (!isId(e.exceptionId) || !CONTROL_ID.test(e.controlId) || !controlById(e.controlId) || !oneOf(e.scopeKind, SCOPE_KINDS)) return null;
    if (e.endpointId !== null && !isId(e.endpointId)) return null;
    if (e.groupId !== null && !isId(e.groupId)) return null;
    const expires = iso(e.expiresAt);
    if (!isIso(expires)) return null;
    const base = { exception_id: e.exceptionId, control_id: e.controlId, scope: e.scopeKind, device_id: e.endpointId, group_id: e.groupId, expires_at: expires };
    if (type === 'exception.granted') return base;
    if (type === 'exception.expiring') {
      if (!Number.isInteger(e.days) || !(REMINDER_DAYS as readonly number[]).includes(e.days)) return null;
      return { ...base, threshold_days: e.days };
    }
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

/** The subscription a person asked for: a non-empty set of the eight, in the list's order. Null when anything else is named. */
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

/**
 * Why a delivery may not be resent, or null when it may (0.134,
 * sec.webhooks-replay). The service checks the webhook (on, not deleted, a
 * readable secret), the computer still being the business's and the queue
 * cap itself; this is the delivery's own part.
 */
export function resendRefusal(d: { state: string; series: number; type: string; createdAt: number }, subscribed: readonly string[], now: number): string | null {
  if (d.state === 'cancelled') return 'DELIVERY_CANCELLED';
  if (!(RESENDABLE_STATES as readonly string[]).includes(d.state)) return 'DELIVERY_NOT_FINAL';
  if (!Number.isInteger(d.series) || d.series < 0 || d.series >= MAX_RESENDS) return 'RESEND_LIMIT';
  if (!(now - d.createdAt <= RESEND_WITHIN_MS)) return 'DELIVERY_TOO_OLD';
  if (!subscribed.includes(d.type)) return 'EVENT_NOT_SUBSCRIBED';
  return null;
}

/** What a failed try is recorded as: an HTTP status, or the outbound client's short code. Never the server's text. */
export function resultCode(r: { status: number } | { code: string }): string {
  if ('status' in r) return `HTTP ${Math.max(0, Math.min(999, Math.trunc(r.status)))}`;
  return /^[A-Z_]{2,32}$/.test(r.code) ? r.code : 'NETWORK';
}
