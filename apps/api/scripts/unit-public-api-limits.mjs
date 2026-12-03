#!/usr/bin/env node
/**
 * Unit proof of 0.121 (in.security-api): the public API is rate-limited per
 * API key, never by the raw bearer, and by client address for everything else.
 *
 * Runs the compiled KeyAwareThrottlerGuard with the real ThrottlerGuard
 * underneath, its real in-memory storage and Nest's Reflector, and a
 * stand-in for the one Prisma lookup. No database, no network.
 *
 *   cd apps/api && npx nest build && node scripts/unit-public-api-limits.mjs
 */
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.join(here, '..', 'package.json'));
const dist = path.join(here, '..', 'dist');
require('reflect-metadata');
const { Reflector } = require('@nestjs/core');
const { ThrottlerStorageService, ThrottlerException } = require('@nestjs/throttler');
const B = require(path.join(dist, 'apikeys/bearer.js'));
const T = require(path.join(dist, 'common/throttling.js'));
const { KeyAwareThrottlerGuard } = require(path.join(dist, 'common/key-throttler.guard.js'));
const { PublicApiController } = require(path.join(dist, 'public-api/public-api.controller.js'));

let pass = 0, fail = 0;
const check = (ok, name, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const key = () => `rk_${randomBytes(24).toString('hex')}`;
const sha = (s) => createHash('sha256').update(s).digest('hex');

section('The bearer and the tracker (apikeys/bearer.ts)');
{
  const k = key();
  check(B.bearerFrom(`Bearer ${k}`) === k && B.bearerFrom(`bearer ${k}`) === k, 'a well-formed key is read from the header');
  check([undefined, null, 42, '', k, `Bearer ${k} x`, 'Bearer rk_zz', `Basic ${k}`, `Bearer ${k.slice(0, 20)}`].every((h) => B.bearerFrom(h) === null),
    'anything else is not a key (no header, a bare key, trailing text, a short or non-hex key, another scheme)');
  check(B.apiKeyHash(k) === sha(k), 'the lookup hash is the stored SHA-256 of the raw key');
  check(B.trackerFor('ckey123', '10.0.0.1') === 'apikey:ckey123' && B.trackerFor(null, '10.0.0.1') === '10.0.0.1',
    'a known key is tracked by its record id, anything else by address');
  const now = new Date();
  check(B.keyCounts({ revokedAt: null, expiresAt: null }, now) && B.keyCounts({ revokedAt: null, expiresAt: new Date(now.getTime() + 1000) }, now)
    && !B.keyCounts(null, now) && !B.keyCounts({ revokedAt: now, expiresAt: null }, now) && !B.keyCounts({ revokedAt: null, expiresAt: new Date(now.getTime() - 1) }, now),
    'a revoked, expired or unknown key does not count as a key');
}

// ── The guard, with a stand-in for its one lookup ──────────────────────────
const rows = new Map(); // keyHash -> row
let lookups = 0, failLookup = false;
const prisma = { apiKey: { findUnique: async ({ where, select }) => {
  lookups++;
  if (failLookup) throw new Error('db down');
  if (JSON.stringify(Object.keys(select).sort()) !== JSON.stringify(['expiresAt', 'id', 'revokedAt'])) throw new Error('selects more than it needs');
  return rows.get(where.keyHash) ?? null;
} } };
const addKey = (id, extra = {}) => { const raw = key(); rows.set(sha(raw), { id, revokedAt: null, expiresAt: null, ...extra }); return raw; };

const options = [{ name: T.THROTTLER_BURST, ...T.BURST_DEFAULT }, { name: T.THROTTLER_MAIN, ...T.MAIN_DEFAULT }];
function makeGuard() {
  const storage = new ThrottlerStorageService();
  const g = new KeyAwareThrottlerGuard(options, storage, new Reflector(), prisma);
  g.storage = storage;
  return g;
}
class Unmarked { whoami() {} }
const ctx = (cls, handler, req, res) => ({
  getClass: () => cls, getHandler: () => handler,
  switchToHttp: () => ({ getRequest: () => req, getResponse: () => res }),
});
async function hit(g, { bearer, ip, cls = PublicApiController, handler = PublicApiController.prototype.whoami }) {
  const req = { ip, headers: bearer ? { authorization: `Bearer ${bearer}` } : {} };
  const headers = {};
  const res = { header: (n, v) => { headers[n] = v; } };
  try { await g.canActivate(ctx(cls, handler, req, res)); return { ok: true, headers }; }
  catch (e) { if (e instanceof ThrottlerException) return { ok: false, headers }; throw e; }
}
const rem = (r) => Number(r.headers['X-RateLimit-Remaining-main']);

section('Counted per key on the public API');
{
  check(Reflect.getMetadata(T.THROTTLE_BY_API_KEY, PublicApiController) === true, 'PublicApiController is marked @ThrottleByApiKey()');
  const g = makeGuard();
  const a = addKey('key-a'), b = addKey('key-b');
  const r1 = await hit(g, { bearer: a, ip: '198.51.100.1' });
  const r2 = await hit(g, { bearer: b, ip: '198.51.100.1' });
  check(r1.ok && r2.ok && rem(r1) === 299 && rem(r2) === 299, 'two keys from one address get independent budgets', `remaining ${rem(r1)}, ${rem(r2)}`);
  const r3 = await hit(g, { bearer: a, ip: '198.51.100.2' });
  check(r3.ok && rem(r3) === 298, 'one key from two addresses shares one budget', `remaining ${rem(r3)}`);
  check(r1.headers['X-RateLimit-Limit-main'] === 300 && r1.headers['X-RateLimit-Limit-burst'] === 20 && 'X-RateLimit-Reset-main' in r1.headers,
    'the standard X-RateLimit-* headers carry the configured budgets', JSON.stringify(r1.headers));

  lookups = 0;
  await hit(g, { bearer: a, ip: '198.51.100.3' });
  check(lookups === 1, 'one lookup per request, however many throttlers ask', `${lookups} lookups`);

  const keysSeen = [];
  const orig = g.storage.increment.bind(g.storage);
  g.storage.increment = (k, ...rest) => { keysSeen.push(k); return orig(k, ...rest); };
  const trackers = [];
  const origTracker = g.getTracker.bind(g);
  g.getTracker = async (...args) => { const t = await origTracker(...args); trackers.push(t); return t; };
  g.commonOptions.getTracker = g.getTracker;
  await hit(g, { bearer: a, ip: '198.51.100.4' });
  check(trackers.length === 2 && trackers.every((t) => t === 'apikey:key-a') && !trackers.some((t) => t.includes(a) || t.includes(sha(a))),
    'the tracker is the record id, never the raw key or its hash', JSON.stringify(trackers));
}

section('Counted by address for anything that is not a known key');
{
  const g = makeGuard();
  const revoked = addKey('key-revoked', { revokedAt: new Date() });
  const expired = addKey('key-expired', { expiresAt: new Date(Date.now() - 60_000) });
  const ip = '203.0.113.9';
  const seq = [];
  for (const bearer of [undefined, key(), key(), revoked, expired, 'not-a-key']) seq.push(rem(await hit(g, { bearer, ip })));
  check(JSON.stringify(seq) === JSON.stringify([299, 298, 297, 296, 295, 294]),
    'no key, two made-up keys, a revoked, an expired and a malformed key all share the address budget', JSON.stringify(seq));
  lookups = 0;
  await hit(g, { bearer: 'rk_short', ip });
  check(lookups === 0, 'a malformed bearer is never looked up');
  failLookup = true;
  const r = await hit(g, { bearer: addKey('key-x'), ip });
  failLookup = false;
  check(r.ok && rem(r) === 292, 'a failed lookup counts the request by address');
  const g2 = makeGuard();
  const k = addKey('key-unmarked');
  const u1 = await hit(g2, { bearer: k, ip: '192.0.2.1', cls: Unmarked, handler: Unmarked.prototype.whoami });
  const u2 = await hit(g2, { bearer: k, ip: '192.0.2.2', cls: Unmarked, handler: Unmarked.prototype.whoami });
  check(rem(u1) === 299 && rem(u2) === 299, 'a controller without @ThrottleByApiKey() is counted by address, key or not');
}

section('The limit holds per key');
{
  const g = makeGuard();
  const a = addKey('key-burst-a'), b = addKey('key-burst-b');
  const results = [];
  for (let i = 0; i < 21; i++) results.push(await hit(g, { bearer: a, ip: '198.51.100.7' }));
  check(results.slice(0, 20).every((r) => r.ok) && !results[20].ok && 'Retry-After-burst' in results[20].headers,
    'the 21st request in a second from one key is refused, with Retry-After');
  check(!(await hit(g, { bearer: a, ip: '198.51.100.8' })).ok, 'the same key from another address is refused too');
  check((await hit(g, { bearer: b, ip: '198.51.100.7' })).ok, 'another key from the first address is not');
  check((await hit(g, { ip: '198.51.100.7' })).ok, 'and nor is a keyless request from it');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
