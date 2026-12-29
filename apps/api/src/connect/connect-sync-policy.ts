/**
 * The sync engine's local rules (0.272, §275, K2): pure functions, no I/O, so
 * unit-connect-sync.mjs can pin them. Nothing here is on the wire.
 *
 * Retries (PROTOCOL.md §9, AUTO_RECONNECT.md §2 and §4):
 *   - an attempt that REACHED the peer and failed with a non-permanent status
 *     waits 30 s × 2^(attempts−1), capped at 1 h, ±20 % jitter from a CSPRNG;
 *     the SDK queue dead-letters it after 12 reached attempts, at once on a
 *     permanent status (400, 401, 403, 404, 405, 409, 410, 413, 415, 422) and
 *     by age (7 days);
 *   - an attempt that did NOT reach the peer (DNS, TCP, TLS timeout) spends
 *     nothing: the connection's circuit opens and its ladder (10 s, 30 s,
 *     1 min, 2 min, 5 min, 10 min, 15 min, then 15 min) decides when one
 *     probe delivery is tried; until then nothing is sent to that peer.
 *
 * Cadences (the owner's directive §9): alerts and customer changes near real
 * time (published in the business transaction and delivered on the next
 * tick), health every 5 minutes, inventory every 15 minutes, full
 * reconciliation every 24 hours. Each is configurable in api.env, within
 * bounds, and none can be switched off except by CONNECT_SYNC_SWEEP=off,
 * which is a test switch (§84 lists it; never in production).
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomInt } from 'node:crypto';
import { canonicalJson } from './vendor/agit8or-connect/src/index.ts';

export const LADDER_SECONDS = [10, 30, 60, 120, 300, 600, 900] as const;
export const RETRY_BASE_SECONDS = 30;
export const RETRY_CAP_SECONDS = 3600;
export const MAX_REACHED_ATTEMPTS = 12;
export const MAX_AGE_SECONDS = 7 * 86400;
export const LEASE_SECONDS = 120;

/** Fast clocks for the e2e suites only: every interval divided by 10 (NODE_ENV=test and CONNECT_SYNC_TEST_FAST=on). */
export function timeScale(env: NodeJS.ProcessEnv = process.env): number {
  return env.NODE_ENV === 'test' && env.CONNECT_SYNC_TEST_FAST === 'on' ? 0.1 : 1;
}

/** ±20 % from a CSPRNG (AUTO_RECONNECT.md §2). */
export function jitter(seconds: number, rand: (min: number, max: number) => number = randomInt): number {
  const spread = Math.max(1, Math.floor(seconds * 200));
  return Math.max(0.001, seconds * (1 + (rand(-spread, spread + 1) / spread) * 0.2));
}

/** Seconds before retrying an event whose attempt reached the peer (`attempts` counts this failure). */
export function retryDelaySeconds(attempts: number, rand?: (min: number, max: number) => number): number {
  const n = Math.max(1, Math.floor(attempts));
  const base = Math.min(RETRY_CAP_SECONDS, RETRY_BASE_SECONDS * 2 ** Math.min(n - 1, 20));
  return jitter(base, rand);
}

/** The connection's ladder step after one more unreached failure, and when its next probe is due. */
export function ladderNext(step: number, rand?: (min: number, max: number) => number): { step: number; delaySeconds: number } {
  const s = Math.min(Math.max(0, Math.floor(step)), LADDER_SECONDS.length - 1);
  return { step: Math.min(s + 1, LADDER_SECONDS.length - 1), delaySeconds: jitter(LADDER_SECONDS[s], rand) };
}

export interface SyncConfig {
  tickSeconds: number; healthSeconds: number; inventorySeconds: number; reconcileSeconds: number;
  ratePerMinute: number; inboundPerMinute: number; queueCap: number; lowWater: number; batch: number; retentionDays: number;
}

const bounded = (v: string | undefined, def: number, min: number, max: number) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= min && n <= max ? Math.floor(n) : def;
};

/** api.env: CONNECT_SYNC_* (bounded; an out-of-range value takes the default). */
export function syncConfig(env: NodeJS.ProcessEnv = process.env): SyncConfig {
  const k = timeScale(env);
  const queueCap = bounded(env.CONNECT_SYNC_QUEUE_CAP, 10_000, 10, 1_000_000);
  return {
    tickSeconds: Math.max(0.2, bounded(env.CONNECT_SYNC_TICK_SECONDS, 5, 1, 300) * k),
    healthSeconds: Math.max(1, bounded(env.CONNECT_SYNC_HEALTH_SECONDS, 300, 60, 86_400) * k),
    inventorySeconds: Math.max(1, bounded(env.CONNECT_SYNC_INVENTORY_SECONDS, 900, 60, 86_400) * k),
    reconcileSeconds: Math.max(1, bounded(env.CONNECT_SYNC_RECONCILE_SECONDS, 86_400, 3600, 7 * 86_400) * k),
    ratePerMinute: bounded(env.CONNECT_SYNC_RATE_PER_MINUTE, 600, 1, 100_000),
    inboundPerMinute: bounded(env.CONNECT_SYNC_INBOUND_PER_MINUTE, 1200, 1, 100_000),
    queueCap,
    lowWater: Math.floor(queueCap / 2),
    batch: bounded(env.CONNECT_SYNC_BATCH, 20, 1, 200),
    retentionDays: bounded(env.CONNECT_SYNC_RETENTION_DAYS, 30, 9, 400),
  };
}

/**
 * Catch-up starts below half capacity. Bound the range by that much space so
 * repeated overflows cannot keep replaying the same prefix forever. The
 * customer clock advances once per change, across all its profiles. Snapshot
 * order need not match revision order. Keep new, untracked objects eligible.
 */
export function catchupWindow(after: bigint, latest: bigint, lowWater: number) {
  const limit = after + BigInt(lowWater);
  const through = latest < limit ? latest : limit;
  return {
    through,
    // Secret and schema validation run before a source revision is allocated.
    // An untracked rejection cannot leave a gap in this range. Still retry it
    // on the next snapshot and block on all refusals of a tracked revision.
    blocksRefusal: (revision: bigint | undefined, reason?: string) =>
      revision !== undefined || (reason !== 'secret' && reason !== 'schema'),
    includes: (revision: bigint | undefined) => revision === undefined || (revision > after && revision <= through),
  };
}

/** The sweep switch: exact 'off' stops every sync job in this process (test stacks only, §84 / §275). */
export function sweepEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.CONNECT_SYNC_SWEEP !== 'off';
}

/** Rate-limit window start (one-minute windows) and what is left of a reservation. */
export function windowStart(nowSeconds: number, window = 60): number { return Math.floor(nowSeconds / window) * window; }
export function allowedFromReservation(reserved: number, countAfter: number, limit: number): number {
  const over = Math.max(0, countAfter - limit);
  return Math.max(0, reserved - over);
}

/** Payload hash without the revision: equal data at a new revision is "unchanged" here and is not re-sent. */
export function dataHash(data: Record<string, unknown>): string {
  const { revision: _r, ...rest } = data;
  void _r;
  return createHash('sha256').update(canonicalJson(rest)).digest('hex');
}

// 0.274 (§277): `escrow` too: a local administrator password escrow (LAPS, 0.268) is never synchronized.
const SECRET_KEY = /pass(word|wd|phrase)?|secret|token|private|api[_-]?key|credential|otp|bearer|authorization|cookie|session[_-]?key|seed|mnemonic|escrow|rustdesk[_-]?id/i;
// 0.288 (§295, vault separation): rem0te's own credential formats too, which
// the shapes above did not know: an API key (rk_), a tray key (tk_), and the
// sealed envelope a RustDesk password, a local administrator escrow or a TOTP
// secret is stored in (iv:tag:ciphertext, hex; common/secret-box.ts).
const SECRET_VALUE = /-----BEGIN [A-Z ]*(PRIVATE|RSA|EC|OPENSSH) KEY-----|^eyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}$|^a8c[kq]1\.|^(ghp|gho|xox[abp]|sk|pk)_[A-Za-z0-9_]{16,}$|\brk_[0-9a-f]{48}\b|\btk_[a-z0-9]{24}\.[A-Za-z0-9_-]{43}|\b(?:[0-9a-f]{24}|[0-9a-f]{32}):[0-9a-f]{32}:[0-9a-f]{2,}\b/;

/**
 * Directive §10: passwords, agent secrets, local admin passwords, private
 * keys, API tokens and remote-session credentials are never synced. A
 * payload with a member named like one, or a value shaped like one, is
 * refused before it is queued (the catalog's schemas are the first line;
 * this is the second, for profiles whose schema allows free text).
 */
export function secretFindings(value: unknown, path = '$', out: string[] = []): string[] {
  if (out.length >= 5) return out;
  if (typeof value === 'string') { if (SECRET_VALUE.test(value)) out.push(`${path}: value looks like a credential`); return out; }
  if (Array.isArray(value)) { value.forEach((v, i) => secretFindings(v, `${path}[${i}]`, out)); return out; }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (SECRET_KEY.test(k)) out.push(`${path}.${k}: member named like a credential`);
      secretFindings(v, `${path}.${k}`, out);
    }
  }
  return out;
}

/**
 * Queued bodies are sealed (HOST_SYNC.md: "encrypt durable payloads"):
 * AES-256-GCM under a key derived from CONNECT_MASTER_KEY, with the event id
 * and connection as associated data, so a body copied to another row does
 * not open. `a8cq1.<key id>.<iv>.<tag>.<ciphertext>`, base64url. The
 * migration refuses anything else in connect_event_queue.body.
 */
export const SEAL_PREFIX = 'a8cq1';

function queueKey(master: Buffer): Buffer {
  return createHash('sha256').update('rem0te agit8or-connect outbox v1\n').update(master).digest();
}

export function seal(master: { id: string; key: Buffer }, aad: string, plain: Buffer): string {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', queueKey(master.key), iv);
  c.setAAD(Buffer.from(aad, 'utf8'));
  const ct = Buffer.concat([c.update(plain), c.final()]);
  return [SEAL_PREFIX, master.id, iv.toString('base64url'), c.getAuthTag().toString('base64url'), ct.toString('base64url')].join('.');
}

export function open(keys: (id: string) => Buffer | undefined, aad: string, sealed: string): Buffer {
  const parts = sealed.split('.');
  if (parts.length !== 5 || parts[0] !== SEAL_PREFIX) throw new Error('not a sealed body');
  const key = keys(parts[1]);
  if (!key) throw new Error('sealing key unavailable');
  // The tag length is fixed at 16 bytes (Semgrep gcm-no-tag-length, 0.187): a
  // tag cut short is refused before any guessing can start.
  const d = createDecipheriv('aes-256-gcm', queueKey(key), Buffer.from(parts[2], 'base64url'), { authTagLength: 16 });
  d.setAAD(Buffer.from(aad, 'utf8'));
  d.setAuthTag(Buffer.from(parts[3], 'base64url'));
  return Buffer.concat([d.update(Buffer.from(parts[4], 'base64url')), d.final()]);
}

export const sealAad = (eventId: string, connectionId: string) => `connect_event_queue.body#${eventId}#${connectionId}`;

/**
 * 0.303 (connect.sync-queue-rewrap, §275; the owner's decision of 2026-12-27):
 * re-seal a queued body under `to`, the current master key. The old body is
 * opened with the row's own associated data, sealed again, and the new one
 * opened with `to` alone: it is returned only when that gives back the very
 * same bytes (and SHA-256) under `to`'s key id. Anything else throws, and the
 * caller writes nothing. `sealWith` is for the test that proves a tampered
 * re-seal is refused.
 */
export function reseal(keys: (id: string) => Buffer | undefined, to: { id: string; key: Buffer }, aad: string, sealed: string,
  sealWith: typeof seal = seal): string {
  const plain = open(keys, aad, sealed);
  const next = sealWith(to, aad, plain);
  const parts = next.split('.');
  if (parts.length !== 5 || parts[0] !== SEAL_PREFIX || parts[1] !== to.id) throw new Error('reseal_mismatch');
  const back = open((id) => (id === to.id ? to.key : undefined), aad, next);
  const sha = (b: Buffer) => createHash('sha256').update(b).digest('hex');
  if (!back.equals(plain) || sha(back) !== sha(plain)) throw new Error('reseal_mismatch');
  return next;
}

/** Which connections a change goes to: active grants of live connections, never back to the one it came from. */
export function destinations<T extends { connectionId: string }>(grants: T[], inboundFrom: string | null | undefined): T[] {
  return grants.filter((g) => !inboundFrom || g.connectionId !== inboundFrom);
}
