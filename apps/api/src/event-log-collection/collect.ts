import { BadRequestException } from '@nestjs/common';
import { MESSAGE_MAX, redactSecurityEvent } from './redact';
import { AGENT_MAX_BYTES, AGENT_MAX_EVENTS, AGENT_MIN_BYTES } from './agent-block';

/**
 * Event log collection (0.316, §327, mon.event-log-collection): the pure part.
 * No database and no clock but the one passed in, so
 * scripts/unit-event-log-collection.mjs runs these directly.
 *
 * The owner's decision of 2026-12-28:
 *   - collection is a per-customer opt-in, off by default (no policy row is
 *     off, and a new row starts off);
 *   - a policy chooses which Windows logs and levels to forward;
 *   - the agent batches events under a bandwidth cap (maxBatchKb a beat);
 *   - the server keeps them 30 days and under a size cap per customer, the
 *     oldest dropped first, and counts the drop;
 *   - the Security log is excluded unless the policy names it, and when it
 *     does its text is redacted on the device and again on the server
 *     (redact.ts).
 */

export const COLLECT_LOGS = ['Application', 'System', 'Security', 'Setup', 'Windows PowerShell'] as const;
export type CollectLog = (typeof COLLECT_LOGS)[number];
/** Windows levels: 0 LogAlways (most Security entries), 1 Critical, 2 Error, 3 Warning, 4 Information, 5 Verbose. */
export const COLLECT_LEVELS = [0, 1, 2, 3, 4, 5] as const;
/** What a new policy proposes: Application and System, Critical to Warning. Never the Security log. */
export const DEFAULT_LOGS: CollectLog[] = ['Application', 'System'];
export const DEFAULT_LEVELS = [1, 2, 3];
export const DEFAULT_BATCH_KB = 128;
export const BATCH_KB_MIN = AGENT_MIN_BYTES / 1024;
export const BATCH_KB_MAX = AGENT_MAX_BYTES / 1024;
/** The most events the agent sends in one beat, and the server takes from one request. */
export const BATCH_EVENTS_MAX = AGENT_MAX_EVENTS;
export const RETENTION_DAYS = 30;
/** The size cap per customer, in MiB: EVENT_COLLECT_CUSTOMER_MAX_MB, 64 to 102,400; 512 by default. */
export const CUSTOMER_MAX_MB_DEFAULT = 512;
export const CUSTOMER_MAX_MB_MIN = 64;
export const CUSTOMER_MAX_MB_MAX = 102_400;
/** An event dated further ahead than this is refused (a skewed or lying clock). */
export const FUTURE_SLACK_MS = 10 * 60_000;
const DAY = 86_400_000;

/** The customer size cap in bytes, from the environment, bounded. A test stack may set a smaller one (NODE_ENV=test only). */
export function customerMaxBytes(env: Record<string, string | undefined> = process.env): number {
  if (env.NODE_ENV === 'test' && env.EVENT_COLLECT_TEST_CAP_BYTES && /^[0-9]{1,9}$/.test(env.EVENT_COLLECT_TEST_CAP_BYTES)) return Number(env.EVENT_COLLECT_TEST_CAP_BYTES);
  const raw = env.EVENT_COLLECT_CUSTOMER_MAX_MB;
  const n = raw && /^[0-9]{1,6}$/.test(raw) ? Number(raw) : CUSTOMER_MAX_MB_DEFAULT;
  return Math.min(CUSTOMER_MAX_MB_MAX, Math.max(CUSTOMER_MAX_MB_MIN, n)) * 1024 * 1024;
}

export interface CollectionPolicyInput { customerId: string; enabled: boolean; logs: CollectLog[]; levels: number[]; maxBatchKb: number }

const bad = (message: string) => new BadRequestException({ code: 'BAD_POLICY', message });
const ID = /^[A-Za-z0-9_-]{8,64}$/;

/** Parse a policy change. Strict: an unknown field, log or level is a 400, never widened or dropped. */
export function parsePolicy(body: unknown): CollectionPolicyInput {
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw bad('A policy is an object.');
  const b = body as Record<string, unknown>;
  for (const k of Object.keys(b)) if (!['customerId', 'enabled', 'logs', 'levels', 'maxBatchKb'].includes(k)) throw bad(`Unknown field: ${k.slice(0, 40)}.`);
  if (typeof b.customerId !== 'string' || !ID.test(b.customerId)) throw bad('customerId is required.');
  if (typeof b.enabled !== 'boolean') throw bad('enabled must be true or false.');
  if (!Array.isArray(b.logs) || b.logs.length < 1 || b.logs.length > COLLECT_LOGS.length) throw bad(`logs names 1 to ${COLLECT_LOGS.length} of: ${COLLECT_LOGS.join(', ')}.`);
  for (const l of b.logs) if (typeof l !== 'string' || !(COLLECT_LOGS as readonly string[]).includes(l)) throw bad(`logs must be from: ${COLLECT_LOGS.join(', ')}.`);
  if (!Array.isArray(b.levels) || b.levels.length < 1 || b.levels.length > COLLECT_LEVELS.length) throw bad('levels names 1 to 6 Windows levels (0 to 5).');
  for (const l of b.levels) if (typeof l !== 'number' || !Number.isInteger(l) || l < 0 || l > 5) throw bad('levels are whole numbers from 0 to 5.');
  const kb = b.maxBatchKb === undefined ? DEFAULT_BATCH_KB : b.maxBatchKb;
  if (typeof kb !== 'number' || !Number.isInteger(kb) || kb < BATCH_KB_MIN || kb > BATCH_KB_MAX) throw bad(`maxBatchKb is a whole number from ${BATCH_KB_MIN} to ${BATCH_KB_MAX}.`);
  // Fixed order, no repeats: the audit's before/after compare the same way every time.
  const logs = COLLECT_LOGS.filter((l) => (b.logs as string[]).includes(l));
  const levels = COLLECT_LEVELS.filter((l) => (b.levels as number[]).includes(l));
  return { customerId: b.customerId, enabled: b.enabled, logs, levels, maxBatchKb: kb };
}

/** The policy as an audit entry records it, and as the API returns it: closed values only. */
export function policyView(p: { enabled: boolean; logs: string[]; levels: number[]; maxBatchKb: number } | null) {
  if (!p) return { enabled: false, logs: [...DEFAULT_LOGS] as string[], levels: [...DEFAULT_LEVELS], maxBatchKb: DEFAULT_BATCH_KB, security: false };
  return { enabled: p.enabled, logs: [...p.logs], levels: [...p.levels], maxBatchKb: p.maxBatchKb, security: p.logs.includes('Security') };
}

/** Which audit action a change is: on, off, or a change to a policy that stays on (or stays off). */
export function auditActionFor(before: { enabled: boolean } | null, after: { enabled: boolean }): 'EVENT_COLLECTION_ENABLED' | 'EVENT_COLLECTION_DISABLED' | 'EVENT_COLLECTION_POLICY_CHANGED' {
  const was = !!before?.enabled;
  if (!was && after.enabled) return 'EVENT_COLLECTION_ENABLED';
  if (was && !after.enabled) return 'EVENT_COLLECTION_DISABLED';
  return 'EVENT_COLLECTION_POLICY_CHANGED';
}

/** What the heartbeat hands the agent. Logs ordered least recently advanced first, so one busy log cannot starve the rest. */
export function heartbeatInstruction(policy: { logs: string[]; levels: number[]; maxBatchKb: number }, cursors: { log: string; recordId: bigint; lastBatchAt: Date }[]) {
  const by = new Map(cursors.map((c) => [c.log, c]));
  const logs = COLLECT_LOGS.filter((l) => policy.logs.includes(l))
    .map((l) => ({ log: l, after: by.get(l)?.recordId.toString() ?? null, t: by.get(l)?.lastBatchAt.getTime() ?? 0 }))
    .sort((a, b) => a.t - b.t || COLLECT_LOGS.indexOf(a.log) - COLLECT_LOGS.indexOf(b.log))
    .map(({ log, after }) => ({ log, after }));
  return {
    logs,
    levels: COLLECT_LEVELS.filter((l) => policy.levels.includes(l)),
    maxEvents: BATCH_EVENTS_MAX,
    maxBytes: Math.min(AGENT_MAX_BYTES, Math.max(AGENT_MIN_BYTES, policy.maxBatchKb * 1024)),
  };
}

export interface CollectedRow {
  log: CollectLog; recordId: bigint; eventId: bigint | null; level: number | null; provider: string | null;
  message: string | null; at: Date; bytes: number; redacted: boolean;
}

// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/g;
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, fixed-width digit runs and three optional groups none of which repeats or nests
const ISO = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,7})?(?:Z|[+-]\d{2}:\d{2})$/;
const text = (v: unknown, max: number): string | null => {
  if (typeof v !== 'string') return null;
  const t = v.replace(CONTROL, ' ');
  return t.length > max ? t.slice(0, max) : t;
};

/**
 * One batch from a device, made fit to store. Only the logs and levels the
 * customer's policy names are kept (the Security log only when it names it,
 * and then redacted here whatever the device did); everything else, a
 * malformed record, an event older than the retention window or dated in the
 * future is refused and counted. At most BATCH_EVENTS_MAX events and the
 * policy's cap in bytes (the agent's limit, checked again). The cursor is
 * the newest record id taken per log.
 */
export function sanitizeBatch(policy: { logs: string[]; levels: number[]; maxBatchKb: number }, raw: unknown, now: number) {
  const list = Array.isArray(raw) ? raw : [];
  const maxBytes = Math.min(AGENT_MAX_BYTES, Math.max(AGENT_MIN_BYTES, policy.maxBatchKb * 1024));
  const rows: CollectedRow[] = [];
  const seen = new Set<string>();
  const cursors = new Map<string, bigint>();
  let refused = 0;
  let bytes = 0;
  for (const x of list.slice(0, BATCH_EVENTS_MAX)) {
    const o = (x && typeof x === 'object' ? x : {}) as Record<string, unknown>;
    const log = typeof o.log === 'string' && (COLLECT_LOGS as readonly string[]).includes(o.log) && policy.logs.includes(o.log) ? (o.log as CollectLog) : null;
    const rid = typeof o.recordId === 'string' && /^[0-9]{1,19}$/.test(o.recordId) ? BigInt(o.recordId) : typeof o.recordId === 'number' && Number.isSafeInteger(o.recordId) && o.recordId >= 0 ? BigInt(o.recordId) : null;
    if (!log || rid === null || rid > 9_223_372_036_854_775_807n) { refused++; continue; }
    // The cursor moves past what was kept or refused by the policy, so a refused record is not asked for again;
    // never past what did not fit, which the device sends again next time.
    const advance = () => { if (!cursors.has(log) || cursors.get(log)! < rid) cursors.set(log, rid); };
    const level = typeof o.level === 'number' && Number.isInteger(o.level) && o.level >= 0 && o.level <= 5 ? o.level : null;
    if (level === null || !policy.levels.includes(level)) { refused++; advance(); continue; }
    const at = typeof o.at === 'string' && ISO.test(o.at) ? new Date(o.at) : null;
    if (!at || Number.isNaN(at.getTime()) || at.getTime() > now + FUTURE_SLACK_MS || at.getTime() < now - RETENTION_DAYS * DAY) { refused++; advance(); continue; }
    const key = `${log}:${rid}`;
    if (seen.has(key)) { refused++; continue; }
    seen.add(key);
    const eventId = typeof o.eventId === 'number' && Number.isInteger(o.eventId) && o.eventId >= 0 && o.eventId <= 4_294_967_295 ? BigInt(o.eventId) : null;
    const provider = text(o.provider, 128);
    const security = log === 'Security';
    const message = security ? redactSecurityEvent(typeof o.message === 'string' ? o.message : '') : text(o.message, MESSAGE_MAX);
    const size = Buffer.byteLength(message ?? '', 'utf8') + Buffer.byteLength(provider ?? '', 'utf8') + 96;
    if (bytes + size > maxBytes) break;
    bytes += size;
    advance();
    rows.push({ log, recordId: rid, eventId, level, provider, message: message || null, at, bytes: size, redacted: security });
  }
  return { rows, refused, deferred: list.length - rows.length - refused, bytes, cursors: [...cursors.entries()].map(([log, recordId]) => ({ log, recordId })) };
}
