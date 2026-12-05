import { createHash } from 'node:crypto';

/**
 * The security read API's query rules (0.130, in.security-api, §122). Pure:
 * node:crypto only, no clock, no environment, no I/O.
 *
 *   - **Cursors are opaque.** base64url of `{ v, r, f, k }`: the version,
 *     the route, a digest of the filters the first page was asked with, and
 *     the last key handed out. A cursor from another route, or with other
 *     filters, is refused (`BAD_CURSOR`), never re-read under the new ones,
 *     so a page can never skip or repeat because the question changed.
 *   - **Limits are capped, never refused for being large.** Above the
 *     route's maximum is the maximum (as `GET /pub/v1/computers` does); a
 *     limit that is not a whole number from 1 is a 400.
 *   - **`updatedSince` is strict ISO 8601**: a date, a time to the second
 *     (milliseconds optional) and `Z` or an offset. A day that does not
 *     exist is refused, never rolled into the next month.
 *   - **Everything else is a closed list or an id.** An unknown parameter is
 *     a 400 (`UNKNOWN_PARAMETER`), and a repeated one (`?status=a&status=b`,
 *     an array) is a 400, never its first value.
 *
 * A problem is a `SecurityQueryProblem` with a code; the service turns it
 * into a 400.
 */

export const SECURITY_PAGE = { defaultLimit: 50, maxLimit: 200 } as const;
/** The compliance route decides each device's effective policy on read, so its pages are smaller. */
export const COMPLIANCE_PAGE = { defaultLimit: 25, maxLimit: 50 } as const;
export type PageBounds = { readonly defaultLimit: number; readonly maxLimit: number };

export const CURSOR_VERSION = 1;
/** A cursor longer than this is not one of ours. */
export const CURSOR_MAX = 512;
export const SECURITY_ROUTES = [
  'findings', 'device-findings', 'scores', 'score-history', 'customers', 'exceptions',
  'vulnerabilities', 'vulnerable-devices', 'policies', 'compliance',
] as const;
export type SecurityRoute = (typeof SECURITY_ROUTES)[number];

/** Record ids (cuid, or 32 hex). */
export const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** A score history page's key: its last UTC day. */
export const DAY_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}$/;
/** The same expression as security-center/vulnerabilities.ts's CVE_RE. */
export const CVE_KEY_RE = /^CVE-[0-9]{4}-[0-9]{4,7}$/;

// eslint-disable-next-line security/detect-unsafe-regex -- anchored, fixed-width fields, the one optional group starts with a literal dot and the zone with Z or a sign: nothing to backtrack over
const ISO_RE = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,3})?(Z|[+-]([0-9]{2}):([0-9]{2}))$/;
const LIMIT_RE = /^[0-9]{1,6}$/;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;

export class SecurityQueryProblem extends Error {
  constructor(readonly code: string, message: string) { super(message); }
}
const problem = (code: string, message: string): never => { throw new SecurityQueryProblem(code, message); };

/** A single string value, or null when absent. An array (a repeated parameter) or anything else is refused. */
function one(v: unknown, name: string): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== 'string') return problem('BAD_PARAMETER', `${name} must be given once.`);
  return v === '' ? null : v;
}

/** Refuse any parameter the route does not name. */
export function assertKnown(q: Record<string, unknown>, allowed: readonly string[]): void {
  const extra = Object.keys(q).filter((k) => !allowed.includes(k)).sort();
  if (extra.length) problem('UNKNOWN_PARAMETER', `Unknown parameter${extra.length > 1 ? 's' : ''}: ${extra.join(', ')}. This route takes: ${allowed.join(', ') || 'none'}.`);
}

export function parseLimit(v: unknown, bounds: PageBounds): number {
  const s = one(v, 'limit');
  if (s === null) return bounds.defaultLimit;
  if (!LIMIT_RE.test(s) || Number(s) < 1) return problem('BAD_LIMIT', `limit must be a whole number from 1 (above ${bounds.maxLimit} is ${bounds.maxLimit}).`);
  return Math.min(Number(s), bounds.maxLimit);
}

/** Strict ISO 8601 with a zone, to epoch ms; null when absent. */
export function parseSince(v: unknown): number | null {
  const s = one(v, 'updatedSince');
  if (s === null) return null;
  const m = ISO_RE.exec(s);
  if (!m) return problem('BAD_UPDATED_SINCE', 'updatedSince must be an ISO 8601 date-time with a zone, e.g. 2026-12-01T00:00:00Z.');
  const [y, mo, d, h, mi, se] = [1, 2, 3, 4, 5, 6].map((i) => Number(m[i]));
  const ms = m[7] ? Number(m[7].slice(1).padEnd(3, '0')) : 0;
  const local = Date.UTC(y, mo - 1, d, h, mi, se, ms);
  const back = new Date(local);
  // The day, hour, minute and second must exist as written (no 2026-02-30, no 24:00).
  if (y < 1970 || back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d
    || back.getUTCHours() !== h || back.getUTCMinutes() !== mi || back.getUTCSeconds() !== se) {
    return problem('BAD_UPDATED_SINCE', 'updatedSince names a date or time that does not exist.');
  }
  let offset = 0;
  if (m[8] !== 'Z') {
    const oh = Number(m[9]), om = Number(m[10]);
    if (oh > 23 || om > 59) return problem('BAD_UPDATED_SINCE', 'updatedSince has an offset that does not exist.');
    offset = (m[8].startsWith('-') ? -1 : 1) * (oh * 60 + om) * 60_000;
  }
  return local - offset;
}

export function parseOneOf<T extends string>(v: unknown, list: readonly T[], name: string): T | null {
  const s = one(v, name);
  if (s === null) return null;
  if (!(list as readonly string[]).includes(s)) return problem('BAD_FILTER', `${name} must be one of: ${list.join(', ')}.`);
  return s as T;
}

export function parseId(v: unknown, name: string): string | null {
  const s = one(v, name);
  if (s === null) return null;
  if (!ID_RE.test(s)) return problem('BAD_ID', `${name} is not an id.`);
  return s;
}

/** Canonical JSON: keys sorted at every level. */
function canonical(x: unknown): string {
  if (Array.isArray(x)) return `[${x.map(canonical).join(',')}]`;
  if (x && typeof x === 'object') return `{${Object.keys(x).sort().map((k) => `${JSON.stringify(k)}:${canonical((x as Record<string, unknown>)[k])}`).join(',')}}`;
  return JSON.stringify(x ?? null);
}

/** The filters a page was asked with, as 16 hex characters. Absent and null are the same filter. */
export function filterDigest(route: SecurityRoute, filters: Record<string, string | number | boolean | null | undefined>): string {
  const kept = Object.fromEntries(Object.entries(filters).filter(([, v]) => v !== null && v !== undefined));
  return createHash('sha256').update(canonical([route, kept])).digest('hex').slice(0, 16);
}

export function encodeCursor(route: SecurityRoute, digest: string, key: string): string {
  return Buffer.from(JSON.stringify({ v: CURSOR_VERSION, r: route, f: digest, k: key }), 'utf8').toString('base64url');
}

/**
 * The key after which the next page starts, or null for the first page.
 * Anything not made by encodeCursor for this route and these filters is
 * `BAD_CURSOR`.
 */
export function decodeCursor(v: unknown, route: SecurityRoute, digest: string, keyRe: RegExp): string | null {
  const s = one(v, 'cursor');
  if (s === null) return null;
  const bad = (why: string): never => problem('BAD_CURSOR', `cursor ${why}. Start again without one.`);
  if (s.length > CURSOR_MAX || !B64URL_RE.test(s)) return bad('is not one this API made');
  let o: unknown;
  try { o = JSON.parse(Buffer.from(s, 'base64url').toString('utf8')); } catch { return bad('is not one this API made'); }
  if (!o || typeof o !== 'object' || Array.isArray(o)) return bad('is not one this API made');
  const c = o as Record<string, unknown>;
  if (Object.keys(c).sort().join(',') !== 'f,k,r,v' || c.v !== CURSOR_VERSION) return bad('is not one this API made');
  if (c.r !== route) return bad('belongs to another route');
  if (c.f !== digest) return bad('was made with other filters');
  if (typeof c.k !== 'string' || c.k.length > 64 || !keyRe.test(c.k)) return bad('is not one this API made');
  return c.k;
}

/**
 * One page of a list already sorted by `keyOf` ascending (in-memory lists:
 * customers, CVEs, devices by exposure): the items after `after`, at most
 * `limit`, and whether there are more.
 */
export function pageAfter<T>(sorted: readonly T[], keyOf: (x: T) => string, after: string | null, limit: number): { items: T[]; more: boolean } {
  const rest = after === null ? sorted : sorted.filter((x) => keyOf(x) > after);
  return { items: rest.slice(0, limit), more: rest.length > limit };
}

/** Compare two keys as pageAfter does (code units), for sorting an in-memory list before paging. */
export const byKey = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
