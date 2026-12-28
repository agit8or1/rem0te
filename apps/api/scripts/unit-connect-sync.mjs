#!/usr/bin/env node
// Agit8or Connect sync engine, unit tests (0.272, §275, K2), against dist/ (run `npx nest build` first):
// backoff and the reconnect ladder, jitter bounds, the cadences and their bounds, the sweep switch, rate-limit
// reservations, payload hashing (idempotency), the secret refusal, sealed queue bodies, loop prevention, the
// registration seam and its test gate, the catalog overlay, and the SDK's prepareSync/applySync semantics
// (applied, duplicate, unchanged, stale, conflict, a reused id) on an in-memory store.
import { createRequire } from 'node:module';
import { randomBytes, randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const P = require(join(dist, 'connect', 'connect-sync-policy.js'));
const R = require(join(dist, 'connect', 'connect-sync-registry.js'));
const T = require(join(dist, 'connect', 'connect-sync-test-profile.js'));
const C = require(join(dist, 'connect', 'connect-catalog.js'));
const SY = require(join(dist, 'connect', 'vendor', 'agit8or-connect', 'src', 'sync.js'));
const H = require(join(dist, 'connect', 'connect-health.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);
const lo = (a, b) => a; const hi = (a, b) => b - 1;

section('Backoff, jitter and the reconnect ladder');
const bases = [30, 60, 120, 240, 480, 960, 1920, 3600, 3600, 3600, 3600, 3600];
check(bases.every((b, i) => Math.abs(P.retryDelaySeconds(i + 1, lo) - b * 0.8) < 1e-6 && Math.abs(P.retryDelaySeconds(i + 1, hi) - b * 1.2) < 0.01),
  'reached attempts: 30 s × 2^(n−1), capped at 1 h, ±20 % (both extremes of the CSPRNG)', bases.map((b, i) => P.retryDelaySeconds(i + 1, lo).toFixed(1)).join(','));
const draws = Array.from({ length: 500 }, () => P.retryDelaySeconds(3));
check(draws.every((d) => d >= 96 && d <= 144) && new Set(draws.map((d) => Math.round(d))).size > 10, 'real jitter stays within ±20 % and varies (crypto.randomInt)');
check(P.retryDelaySeconds(10_000, hi) <= 3600 * 1.2 + 0.01 && P.retryDelaySeconds(0, lo) === 30 * 0.8, 'no overflow on a huge attempt count; attempt 0 counts as 1');
let step = 0; const ladder = [];
for (let i = 0; i < 9; i++) { const n = P.ladderNext(step, () => 0); ladder.push(Math.round(n.delaySeconds)); step = n.step; }
check(JSON.stringify(ladder) === JSON.stringify([10, 30, 60, 120, 300, 600, 900, 900, 900]), 'unreached: the connection ladder 10 s, 30 s, 1, 2, 5, 10, 15 min, then stays at 15 min (AUTO_RECONNECT.md §2)', JSON.stringify(ladder));
check(P.MAX_REACHED_ATTEMPTS === 12 && P.MAX_AGE_SECONDS === 7 * 86400 && P.LEASE_SECONDS >= 60, 'dead letter after 12 reached attempts or 7 days; a lease long enough for a batch');

section('Cadences, bounds, the sweep switch and test clocks');
const d = P.syncConfig({});
check(d.healthSeconds === 300 && d.inventorySeconds === 900 && d.reconcileSeconds === 86400 && d.tickSeconds === 5 && d.queueCap === 10000 && d.lowWater === 5000,
  'defaults: health 5 min, inventory 15 min, full reconciliation 24 h, near real time on a 5 s tick, queue cap 10 000', JSON.stringify(d));
const b = P.syncConfig({ CONNECT_SYNC_HEALTH_SECONDS: '5', CONNECT_SYNC_RECONCILE_SECONDS: '60', CONNECT_SYNC_INVENTORY_SECONDS: 'x', CONNECT_SYNC_QUEUE_CAP: '-1', CONNECT_SYNC_RETENTION_DAYS: '1' });
check(b.healthSeconds === 300 && b.reconcileSeconds === 86400 && b.inventorySeconds === 900 && b.queueCap === 10000 && b.retentionDays === 30,
  'an out-of-range or invalid value takes the default (reconciliation at least hourly, receipts kept past the 8-day replay window)', JSON.stringify(b));
check(P.syncConfig({ CONNECT_SYNC_HEALTH_SECONDS: '120', CONNECT_SYNC_RATE_PER_MINUTE: '30' }).healthSeconds === 120 && P.syncConfig({ CONNECT_SYNC_RATE_PER_MINUTE: '30' }).ratePerMinute === 30, 'configurable within bounds');
check(P.timeScale({ CONNECT_SYNC_TEST_FAST: 'on' }) === 1 && P.timeScale({ NODE_ENV: 'production', CONNECT_SYNC_TEST_FAST: 'on' }) === 1 && P.timeScale({ NODE_ENV: 'test', CONNECT_SYNC_TEST_FAST: 'on' }) === 0.1,
  'fast clocks only under NODE_ENV=test');
check(P.sweepEnabled({}) && P.sweepEnabled({ CONNECT_SYNC_SWEEP: 'OFF' }) && P.sweepEnabled({ CONNECT_SYNC_SWEEP: '0' }) && !P.sweepEnabled({ CONNECT_SYNC_SWEEP: 'off' }), 'CONNECT_SYNC_SWEEP stops only on exactly "off"');

section('Rate limiting');
check(P.windowStart(125) === 120 && P.windowStart(119) === 60, 'one-minute windows');
check(P.allowedFromReservation(20, 20, 600) === 20 && P.allowedFromReservation(20, 610, 600) === 10 && P.allowedFromReservation(20, 700, 600) === 0 && P.allowedFromReservation(5, 3, 1) === 3,
  'a reservation past the limit keeps only what fits, never below zero');

section('Idempotency: hashing, and what is a change');
const a1 = { schema: 's', asset_id: 'x', name: 'n', revision: 3 };
const a2 = { revision: 9, name: 'n', asset_id: 'x', schema: 's' };
check(P.dataHash(a1) === P.dataHash(a2) && /^[0-9a-f]{64}$/.test(P.dataHash(a1)), 'the same data at another revision, in another member order, hashes the same (not re-sent)');
check(P.dataHash(a1) !== P.dataHash({ ...a1, name: 'm' }), 'a changed member is a change');

section('Directive §10: no secret is ever queued');
check(P.secretFindings({ schema: 's', asset_id: 'x', name: 'ok', note: 'plain words' }).length === 0, 'ordinary data passes');
for (const [what, v] of [['a password member', { password: 'x' }], ['an api_key member', { nested: { api_key: 'x' } }], ['a RustDesk id member', { rustdesk_id: '1' }], ['a JWT value', { note: `eyJ${'a'.repeat(12)}.${'b'.repeat(12)}.${'c'.repeat(12)}` }],
  ['a PEM private key', { note: '-----BEGIN PRIVATE KEY-----' }], ['a sealed key envelope', { note: 'a8ck1.abc' }], ['a token in an array', { list: [{ token: 'x' }] }],
  // 0.274 (§277): a local administrator password (LAPS, 0.268) or its escrow is never synchronized.
  ['a local administrator password member', { local_admin_password: 'x' }], ['a local administrator password escrow member', { escrow: { ciphertext: 'x' } }]]) {
  check(P.secretFindings(v).length > 0, `refused: ${what}`);
}

section('Sealed queue bodies (encrypt durable payloads)');
const master = { id: 'k1', key: randomBytes(32) };
const ev = randomUUID(); const conn = randomUUID();
const plain = Buffer.from('{"id":"x","data":{"name":"secret-ish"}}');
const sealed = P.seal(master, P.sealAad(ev, conn), plain);
check(sealed.startsWith('a8cq1.k1.') && !sealed.includes('secret-ish'), 'a body is an a8cq1 envelope naming its key, nothing readable');
check(P.open((id) => (id === 'k1' ? master.key : undefined), P.sealAad(ev, conn), sealed).equals(plain), 'it opens with the key and its own row');
const throws = (fn) => { try { fn(); return false; } catch { return true; } };
check(throws(() => P.open((id) => master.key, P.sealAad(randomUUID(), conn), sealed)), 'a body copied to another event does not open (associated data)');
check(throws(() => P.open((id) => master.key, P.sealAad(ev, randomUUID()), sealed)), 'nor to another connection');
check(throws(() => P.open((id) => randomBytes(32), P.sealAad(ev, conn), sealed)), 'nor with another master key');
const parts = sealed.split('.'); parts[4] = Buffer.from('tampered').toString('base64url');
check(throws(() => P.open((id) => master.key, P.sealAad(ev, conn), parts.join('.'))), 'a tampered body is refused');
const short = sealed.split('.'); short[3] = Buffer.from(short[3], 'base64url').subarray(0, 4).toString('base64url');
check(throws(() => P.open((id) => master.key, P.sealAad(ev, conn), short.join('.'))), 'a tag cut to 4 bytes is refused (authTagLength 16)');

// 0.303 (connect.sync-queue-rewrap, §275; the owner's decision of 2026-12-27): a re-seal under the current key, refused unless byte-identical.
section('Re-sealing a queued body under the current master key (0.303)');
{
  const prev = master, cur = { id: 'k2', key: randomBytes(32) };
  const keys = (id) => (id === 'k1' ? prev.key : id === 'k2' ? cur.key : undefined);
  const next = P.reseal(keys, cur, P.sealAad(ev, conn), sealed);
  check(next.startsWith('a8cq1.k2.') && next !== sealed && P.open((id) => (id === 'k2' ? cur.key : undefined), P.sealAad(ev, conn), next).equals(plain), 'the body is sealed again under the current key and opens to the same bytes, with that key alone');
  check(throws(() => P.open((id) => (id === 'k1' ? prev.key : undefined), P.sealAad(ev, conn), next)), 'and no longer with the previous key');
  check(throws(() => P.reseal(keys, cur, P.sealAad(ev, conn), sealed, (to, aad, p) => P.seal(to, aad, Buffer.concat([p, Buffer.from(' ')])))), 'a tampered re-seal (other plaintext) is refused');
  check(throws(() => P.reseal(keys, cur, P.sealAad(ev, conn), sealed, (to, aad, p) => P.seal(to, P.sealAad(randomUUID(), conn), p))), 'a re-seal for another row (other associated data) is refused');
  check(throws(() => P.reseal(keys, cur, P.sealAad(ev, conn), sealed, (to, aad, p) => P.seal({ id: 'k3', key: randomBytes(32) }, aad, p))), 'a re-seal under another key than the current one is refused');
  check(throws(() => P.reseal(keys, cur, P.sealAad(ev, conn), parts.join('.'))), 'a body that does not open is never re-sealed');
  check(throws(() => P.reseal(keys, cur, P.sealAad(randomUUID(), conn), sealed)), 'nor one read with another row\'s associated data');
}

section('Loop prevention');
const grants = [{ connectionId: 'a' }, { connectionId: 'b' }, { connectionId: 'c' }];
check(JSON.stringify(P.destinations(grants, 'b').map((g) => g.connectionId)) === '["a","c"]' && P.destinations(grants, null).length === 3, 'a change caused by connection b goes to every other destination and never back to b');

section('The registration seam and its test gate');
const env0 = { ...process.env };
delete process.env.CONNECT_SYNC_TEST_PROFILE; process.env.NODE_ENV = 'production';
R.resetSyncProfiles();
check(throws(() => R.registerSyncProfile(T.testProfile, { doc: { id: T.TEST_PROFILE_ID }, schemas: {} })) && !T.registerTestProfileIfEnabled() && R.syncProfiles().length === 0,
  'the synthetic profile is refused outside a test process (never offered on a real connection)');
check(throws(() => R.registerSyncProfile({ id: 'made-up/1', outbound: {}, inbound: {} })), 'a profile that is not in the trusted catalog is refused');
check(throws(() => R.registerSyncProfile({ id: 'opnmgr-clientst0r/1', outbound: {}, inbound: {} })), 'a catalog profile that is not a candidate of this kit (host.json) is refused');
R.registerSyncProfile({ id: 'rem0te-clientst0r/1', outbound: {}, inbound: {} });
check(R.usableRoutes('clientst0r', { 'rem0te-clientst0r': 1 }).length === 0, 'a registered profile with no handlers has no usable route (routes ∩ handlers)');
R.resetSyncProfiles();
R.registerSyncProfile({ id: 'rem0te-clientst0r/1', outbound: { 'alert.raised': { cadence: 'realtime' } }, inbound: { 'clientst0r.ticket.status': async () => {} } });
const real = R.usableRoutes('clientst0r', { 'rem0te-clientst0r': 1 });
check(real.length === 2 && real.some((r) => r.direction === 'out' && r.type === 'alert.raised') && real.some((r) => r.direction === 'in' && r.type === 'clientst0r.ticket.status'),
  'K4\'s shape: catalog ∩ negotiated ∩ kit candidates ∩ handlers', JSON.stringify(real));
check(R.usableRoutes('clientst0r', {}).length === 0 && R.usableRoutes('clientst0r', { 'rem0te-clientst0r': 2 }).length === 0 && R.usableRoutes('opnmgr', { 'rem0te-clientst0r': 1 }).length === 0 && R.usableRoutes(null, {}).length === 0,
  'nothing without the negotiated extension, at another version, or with another application');
R.resetSyncProfiles();
process.env.NODE_ENV = 'test'; process.env.CONNECT_SYNC_TEST_PROFILE = 'on';
check(T.registerTestProfileIfEnabled() === true && R.syncProfiles().length === 1, 'under NODE_ENV=test and CONNECT_SYNC_TEST_PROFILE=on the synthetic profile registers');
const tr = R.usableRoutes('clientst0r', { 'rem0te-sync-test': 1 });
check(tr.length === 2 && R.usableRoutes('clientst0r', {}).length === 0, 'its two routes, only where its extension was negotiated', JSON.stringify(tr));
const trusted = C.trustedCatalog();
check(!('error' in trusted) && !(T.TEST_PROFILE_ID in trusted.catalog.profiles) && !('synthetic.widget-1' in trusted.catalog.schemas), 'the trusted catalog is never changed: the profile is an overlay in this process only');
const cat = R.syncCatalog();
check(cat.validateEventData(T.TEST_PROFILE_ID, T.TEST_OUT, { schema: 'synthetic.widget-1', asset_id: 'w1', revision: 1, name: 'n' }).length === 0
  && cat.validateEventData(T.TEST_PROFILE_ID, T.TEST_OUT, { schema: 'synthetic.widget-1', asset_id: 'w1', revision: 1, name: 'n', password: 'x' }).length > 0
  && cat.validateEventData('rem0te-clientst0r/1', 'alert.raised', {}).length > 0, 'sending validates exactly (an undeclared member is refused); real profiles still validate against the trusted catalog');

section('prepareSync and applySync (the SDK), with the overlay catalog');
const inst = randomUUID(); const peer = randomUUID();
const binding = { owner_id: 'tenant-1', connection_id: conn, peer_installation: peer, local_tenant: 'cust-1', remote_tenant: 'org-1', local_app: 'rem0te', peer_app: 'clientst0r',
  negotiated: { 'rem0te-sync-test': 1 }, active: true, scopes: ['events:publish'], inbound_events: [T.TEST_IN] };
const envl = (o = {}) => ({ id: randomUUID(), type: T.TEST_IN, version: 1, tenant: 'org-1', sender: peer, origin: peer, hops: 0, data: { schema: 'synthetic.widget-1', asset_id: 'w1', revision: 2, name: 'n', extra: 'dropped' }, ...o });
const prep = (e, bb = binding) => { try { return SY.prepareSync(cat, bb, e); } catch (x) { return x; } };
const ch = prep(envl());
check(ch.profile === T.TEST_PROFILE_ID && ch.revision === 2 && !('extra' in ch.data) && /^[0-9a-f]{64}$/.test(ch.subject_key), 'a valid event is prepared; unknown members are dropped (receiver rule)');
check(prep(envl({ tenant: 'org-2' })).code === 'event_type_not_allowed', 'another tenant than the grant\'s is refused (cross-tenant)');
check(prep(envl(), { ...binding, scopes: [] }).code === 'event_type_not_allowed', 'without events:publish granted, refused');
check(prep(envl({ origin: inst })).code === 'event_type_not_allowed' && prep(envl({ hops: 1 })).code === 'event_type_not_allowed', 'loop prevention: a forwarded event (origin ≠ sender, hops ≠ 0) is refused');
check(prep(envl(), { ...binding, active: false }).code === 'event_type_not_allowed' && prep(envl(), { ...binding, negotiated: {} }).code === 'event_type_not_allowed', 'an inactive binding or an unnegotiated profile is refused');
const other = prep(envl(), { ...binding, connection_id: randomUUID() });
check(other.subject_key !== ch.subject_key, 'the same object through another connection is another subject (cursors per owner, connection, peer, tenant pair)');

// An in-memory stand-in for the two tables, interpreting the SDK's six statements.
function memoryDb() {
  const receipts = new Map(); const cursors = new Map();
  const q = async (sql, args) => {
    const s = sql.replace(/\s+/g, ' ');
    if (s.startsWith('INSERT INTO connect_sync_receipt')) { if (!receipts.has(args[0])) receipts.set(args[0], { subject_key: args[1], payload_hash: args[2], outcome: args[3] }); return []; }
    if (s.startsWith('SELECT subject_key,payload_hash,outcome FROM connect_sync_receipt')) { const r = receipts.get(args[0]); return r ? [{ ...r }] : []; }
    if (s.startsWith('INSERT INTO connect_sync_cursor')) { if (!cursors.has(args[0])) cursors.set(args[0], { revision: args[1], payload_hash: args[2] }); return []; }
    if (s.startsWith('SELECT revision,payload_hash FROM connect_sync_cursor')) { const r = cursors.get(args[0]); return r ? [{ ...r }] : []; }
    if (s.startsWith('UPDATE connect_sync_cursor')) { cursors.set(args[2], { revision: args[0], payload_hash: args[1] }); return []; }
    if (s.startsWith('UPDATE connect_sync_receipt')) { receipts.get(args[1]).outcome = args[0]; return []; }
    throw new Error(`unexpected SQL ${s}`);
  };
  return { q, receipts, cursors };
}
const db = memoryDb();
const applied = [];
const apply = async (c) => { applied.push(c.revision); };
const run = async (e) => { const c = prep(e); try { return await SY.applySync(db.q, 'postgres', c, apply); } catch (x) { return x; } };
const e1 = envl();
check(await run(e1) === 'applied' && applied.length === 1, 'a new object at revision 2 is applied');
check(await run(e1) === 'duplicate' && applied.length === 1, 'the same event again: duplicate, a successful no-op');
check(await run(envl()) === 'unchanged' && applied.length === 1, 'a new event id, same revision and data: unchanged, a no-op');
check(await run(envl({ data: { schema: 'synthetic.widget-1', asset_id: 'w1', revision: 1, name: 'old' } })) === 'stale' && applied.length === 1, 'a lower revision: stale, a no-op');
check(await run(envl({ data: { schema: 'synthetic.widget-1', asset_id: 'w1', revision: 2, name: 'different' } })) === 'conflict' && applied.length === 1, 'the same revision with different data: conflict, the domain untouched');
const reuse = await run({ ...envl({ data: { schema: 'synthetic.widget-1', asset_id: 'w1', revision: 9, name: 'x' } }), id: e1.id });
check(reuse?.code === 'conflict' && reuse.status === 409 && applied.length === 1, 'an event id reused for other content raises 409 (the host quarantines it after rollback)');
check(await run(envl({ data: { schema: 'synthetic.widget-1', asset_id: 'w1', revision: 3, name: 'n3' } })) === 'applied' && applied.join(',') === '2,3', 'a newer revision is applied again');
check([...db.receipts.values()].every((r) => !('data' in r)) && [...db.cursors.values()].every((r) => Object.keys(r).join() === 'revision,payload_hash'), 'receipts and cursors hold digests, never the event body');

section('The scheduled health check (0.314, §322, CONNECTION_HEALTH.md §4)');
{
  const SEC = new Set(['destination_changed', 'certificate_invalid', 'certificate_name_mismatch', 'spki_mismatch', 'identity_changed', 'security_blocked']);
  const inst = '11111111-2222-4333-8444-555555555555';
  const now = 1_800_000_000;
  const ans = (o, status = 200) => ({ status, body: Buffer.from(typeof o === 'string' ? o : JSON.stringify(o)) });
  const ok = { status: 'ok', protocol: 'agit8or-connect/1', installation_id: inst, time: now };
  const v = (res, err = null) => H.healthVerdict(res, err, { installationId: inst, nowSeconds: now }, SEC);
  check(H.healthCheckSeconds({}) === 60 && H.healthCheckSeconds({ CONNECT_HEALTH_CHECK_SECONDS: '120' }) === 120 && H.healthCheckSeconds({ CONNECT_HEALTH_CHECK_SECONDS: '5' }) === 60
    && H.healthCheckSeconds({ CONNECT_HEALTH_CHECK_SECONDS: '99999' }) === 60 && H.healthCheckSeconds({ CONNECT_HEALTH_CHECK_SECONDS: 'x' }) === 60,
  'every 60 s by default, bounded 30–3600 s; out of range or not a number takes the default');
  check(H.healthCheckSeconds({ NODE_ENV: 'test', CONNECT_SYNC_TEST_FAST: 'on' }) === 6 && H.healthCheckSeconds({ NODE_ENV: 'production', CONNECT_SYNC_TEST_FAST: 'on' }) === 60, 'fast clocks only under NODE_ENV=test');
  check(H.HEALTH_CONCURRENCY >= 1 && H.HEALTH_CONCURRENCY <= 16 && H.HEALTH_MAX_BYTES <= 8192, 'bounded: a few checks in flight per process, a small answer');
  check(JSON.stringify(v(ans(ok))) === JSON.stringify({ result: 'passed', code: null }), 'the right answer: passed');
  check(v(ans({ ...ok, protocol: 'agit8or-connect/1.1' })).result === 'passed' && v(ans({ ...ok, protocol: 'agit8or-connect/2' })).code === 'health_protocol', 'protocol 1 and 1.x pass; another protocol is degraded');
  check(v(null, 'transport_error').result === 'offline' && v(null, 'transport_error').code === 'health_unreachable' && v(null, null).code === 'health_unreachable', 'not reached: offline (health_unreachable)');
  check(['spki_mismatch', 'certificate_invalid', 'destination_changed', 'certificate_name_mismatch'].every((c) => v(null, c).result === 'blocked' && v(null, c).code === c), 'a security failure at the transport: blocked with its own code');
  check(v(ans({ ...ok, installation_id: 'aaaaaaaa-2222-4333-8444-555555555555' })).result === 'blocked' && v(ans({ ...ok, installation_id: 'aaaaaaaa-2222-4333-8444-555555555555' })).code === 'identity_changed', 'another installation answering: blocked (identity_changed)');
  check(H.healthVerdict(ans(ok), null, { installationId: null, nowSeconds: now }, SEC).result === 'blocked', 'no recorded peer identity: never passed');
  check(v(ans(ok, 503)).code === 'health_http' && v(ans('not json')).code === 'health_malformed' && v(ans('[]')).code === 'health_malformed' && v(ans({ status: 'ok' })).code === 'health_malformed'
    && v(ans('x'.repeat(5000))).code === 'health_malformed' && v({ status: 200, body: Buffer.from([0xff, 0xfe]) }).code === 'health_malformed', 'a non-200, not-JSON, not-an-object, incomplete, oversized or non-UTF-8 answer: degraded');
  check(v(ans({ ...ok, status: 'maintenance' })).code === 'health_not_ok' && v(ans({ ...ok, time: now - 301 })).code === 'clock_skew' && v(ans({ ...ok, time: now + 299 })).result === 'passed', 'status not ok, or a clock more than 5 min off: degraded');
  check(v(null, 'health_not_published').result === 'degraded', 'a peer publishing no health endpoint: degraded, not offline');
  const A = H.healthAfter;
  const P = { result: 'passed', code: null };
  check(A(P, { health: 'offline', lastErrorCode: 'transport_error' }) === 'connected' && A(P, { health: 'degraded', lastErrorCode: 'health_not_ok' }) === 'connected',
    'a pass clears offline, and a degraded the check set');
  check(A(P, { health: 'degraded', lastErrorCode: 'token_refused' }) === null && A(P, { health: 'connected', lastErrorCode: null }) === null && A(P, { health: null, lastErrorCode: null }) === null,
    'a pass never clears a failed connection test\'s degraded, and changes nothing that is already fine');
  check(A({ result: 'offline', code: 'health_unreachable' }, { health: 'connected', lastErrorCode: null }) === 'offline' && A({ result: 'offline', code: 'x' }, { health: 'offline', lastErrorCode: 'x' }) === null,
    'unreached: offline once (no rewrite every period)');
  check(A({ result: 'degraded', code: 'health_http' }, { health: 'connected', lastErrorCode: null }) === 'degraded' && A({ result: 'degraded', code: 'health_http' }, { health: 'degraded', lastErrorCode: 'token_refused' }) === null,
    'a wrong answer degrades a connected connection, and leaves a test\'s degraded (and its code) alone');
  check(A({ result: 'blocked', code: 'identity_changed' }, { health: 'connected', lastErrorCode: null }) === null, 'blocked is not a health value: the caller blocks through securityBlock');
  const svc = readFileSync(join(here, '..', 'src', 'connect', 'connect-sync.service.ts'), 'utf8');
  const hcSrc = svc.slice(svc.indexOf('async healthCheck('), svc.indexOf('async tick('));
  check(hcSrc.length > 500 && !/data: \{[^}]*\bstate:/.test(hcSrc) && !/hostConfirmedAt|tokensNotBefore|connectTenantGrant|kill\.release|autoRotate/.test(hcSrc),
    'the check writes no connection state, grant, token cut-off, kill switch or rotation setting (source)');
}

section('Source');
const src = readFileSync(join(here, '..', 'src', 'connect', 'connect-sync.service.ts'), 'utf8');
check(/applySync\(txQuery\(tx\), 'postgres', change,/.test(src) && /prepareSync\(catalog, binding, env\)/.test(src), 'the engine uses the SDK\'s prepareSync and applySync (postgres dialect) on the host transaction');

process.env = env0;
console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
