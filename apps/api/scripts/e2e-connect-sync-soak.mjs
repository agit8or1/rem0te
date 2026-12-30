#!/usr/bin/env node
/* global performance */
/**
 * Load and soak test of the Agit8or Connect sync engine on PostgreSQL (0.307,
 * connect.sync-load-soak). The same real routes, worker, outbox and synthetic
 * loopback hub as e2e-connect-sync.mjs (scripts/lib/connect-peer.mjs, the
 * TEST-ONLY synthetic profile), at volume:
 *
 *   1. fill   the hub is down; OBJECTS objects are written and published (each
 *             several times) until the hub's queue is at its cap and past it:
 *             every local write commits, the queue stops exactly at the cap,
 *             the overflow is recorded and the customer's gap left for catch-up;
 *   2. drain  the hub comes back; the queue drains in order, nothing is
 *             delivered twice, and catch-up from the snapshot brings the hub to
 *             every object's latest revision;
 *   3. soak   SOAK_SECONDS of continuous writes while the hub receives; the
 *             queue depth, the API's resident memory and the delivery lag are
 *             sampled; at the end the queue is empty and the hub has converged.
 *
 * Profiles (SOAK_PROFILE):
 *   ci    (default; scripts/run-e2e.sh) 300 objects, a cap of 200 set for
 *         this run's API only, 20 s of soak.
 *   full  the shipped cap (CONNECT_SYNC_QUEUE_CAP unset: 10 000, the owner's
 *         decision of 2026-12-23, never changed here), SOAK_OBJECTS objects
 *         (3000), the fill past the cap by 20%, SOAK_SECONDS (600) of soak.
 * The send rate limit is raised for the run (SOAK_RATE, default 100 000 a
 * minute) so the engine, not the limiter, is measured; the figures say so.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> \
 *     SOAK_PROFILE=full SOAK_OUT=/path/figures.json node scripts/e2e-connect-sync-soak.mjs
 *
 * Self-starting: its own API from dist/ on CONNECT_SOAK_API_PORT (5193). No
 * live ClientSt0r, nothing beyond loopback. Figures are of a simulated hub on
 * whatever host runs it, never production evidence.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, execFileSync } from 'node:child_process';
import { randomBytes, X509Certificate } from 'node:crypto';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { cpus, tmpdir, totalmem } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SyntheticPeer, loadSdk } from './lib/connect-peer.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.CONNECT_SOAK_API_PORT ?? 5193);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const BASE = 'https://rem0te.test/api/v1/connect';
const MASTER = randomBytes(32).toString('hex');
const sfx = randomBytes(3).toString('hex');
const PW = 'connect-soak-e2e-password-123456';

const FULL = process.env.SOAK_PROFILE === 'full';
const num = (v, d, lo, hi) => { const n = Number(v); return Number.isInteger(n) && n >= lo && n <= hi ? n : d; };
const P = FULL
  ? { profile: 'full', objects: num(process.env.SOAK_OBJECTS, 3000, 100, 100_000), capEnv: null, soakSeconds: num(process.env.SOAK_SECONDS, 600, 10, 86_400), writesPerSecond: num(process.env.SOAK_WPS, 10, 1, 500) }
  : { profile: 'ci', objects: 300, capEnv: '200', soakSeconds: 20, writesPerSecond: 10 };
const RATE = String(num(process.env.SOAK_RATE, 100_000, 1, 100_000));

Object.assign(process.env, { NODE_ENV: 'test', AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: MASTER, CONNECT_PUBLIC_BASE: BASE, CONNECT_SYNC_TEST_PROFILE: 'on', CONNECT_SYNC_TEST_FAST: 'on' });
if (P.capEnv) process.env.CONNECT_SYNC_QUEUE_CAP = P.capEnv; else delete process.env.CONNECT_SYNC_QUEUE_CAP;
const { ConnectSyncOutbox } = require(path.join(dist, 'connect', 'connect-sync-outbox.js'));
const { syncConfig } = require(path.join(dist, 'connect', 'connect-sync-policy.js'));
const TP = require(path.join(dist, 'connect', 'connect-sync-test-profile.js'));
TP.registerTestProfileIfEnabled();
const CAP = syncConfig().queueCap;
const prisma = new PrismaClient();
const outbox = new ConnectSyncOutbox(prisma);
const sdk = loadSdk(dist);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (n) => randomBytes(n).toString('hex');
const pctl = (xs, p) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))]; };
async function until(fn, ms, every = 500) { const end = Date.now() + ms; let v; while (Date.now() < end) { v = await fn(); if (v) return v; await sleep(every); } return v; }

// ── test PKI (as e2e-connect-sync.mjs) ─────────────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'connect-soak-'));
const ossl = (...a) => execFileSync('openssl', a, { cwd: tmp, stdio: ['ignore', 'pipe', 'pipe'] });
const testRoot = new X509Certificate(ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-addext', 'basicConstraints=critical,CA:TRUE', '-days', '2', '-subj', '/CN=connect-soak test CA'));
const CA = testRoot.toString();
writeFileSync(path.join(tmp, 'ca.pem'), CA, { flag: 'wx', mode: 0o600 });
writeFileSync(path.join(tmp, 'leaf.ext'), 'subjectAltName=DNS:peer-s.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=peer-s.test');
ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'leaf.ext');
const pki = { cert: readFileSync(path.join(tmp, 'leaf.pem'), 'utf8'), key: readFileSync(path.join(tmp, 'leaf.key'), 'utf8'), ca: CA };

/** A hub stand-in that keeps, per object, every revision it accepted, in arrival order; and each event id's count. */
class SoakPeer extends SyntheticPeer {
  constructor(o) {
    super(o);
    Object.assign(this, { seen: new Map(), revs: new Map(), lagMs: [], isDown: false, accepted: 0 });
    this.grantToApi = ['connection:read', 'events:publish', 'customers:discover'];
    this.requested = ['connection:read', 'events:publish'];
  }
  async down() { if (this.isDown) return; this.isDown = true; await new Promise((r) => { this.server.close(() => r()); this.server.closeAllConnections?.(); }); }
  async up() { if (!this.isDown) return; await new Promise((r) => this.server.listen(this.port, '127.0.0.1', r)); this.isDown = false; }
  async onEvent(res, headers, raw) {
    const c = this.conns.get(String(headers['agit8or-connection'] ?? ''));
    if (!c) return this.send(res, 401, { error: { code: 'invalid_client' } });
    let env;
    try {
      const flat = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, String(v)]));
      this.sdk.verifyEvent(flat, raw, c.remoteKeys, { sender: this.apiInstallation, receiver: this.installationId, connectionId: c.id });
      env = JSON.parse(raw.toString());
    } catch (e) { return this.send(res, 401, { error: { code: e.code ?? 'invalid_signature' } }); }
    if (env.type.startsWith('synthetic.')) {
      const n = (this.seen.get(env.id) ?? 0) + 1;
      this.seen.set(env.id, n);
      if (n > 1) return this.send(res, 200, { status: 'duplicate' });
      const a = env.data?.asset_id;
      if (!this.revs.has(a)) this.revs.set(a, []);
      this.revs.get(a).push(env.data.revision);
      this.accepted++;
      if (typeof env.occurred_at === 'number') this.lagMs.push(Date.now() - env.occurred_at * 1000);
    }
    return this.send(res, 200, { status: 'accepted' });
  }
  latest(a) { const r = this.revs.get(a); return r ? Math.max(...r) : 0; }
}
const B = new SoakPeer({ sdk, apiOrigin: `http://127.0.0.1:${PORT}`, apiPublicBase: BASE, ...pki, quickConnect: false, directory: true, host: 'peer-s.test', egress: '203.0.113.20/32' });

let api = null;
async function startApi() {
  const env = {
    ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32),
    ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
    VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off',
    METRIC_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
    AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: MASTER, CONNECT_PUBLIC_BASE: BASE, CONNECT_EGRESS: '198.51.100.5/32', CONNECT_SOURCE_ALLOW: '203.0.113.0/24',
    CONNECT_DISPLAY_NAME: 'Rem0te soak scratch', CONNECT_SYNC_TEST_PROFILE: 'on', CONNECT_SYNC_TEST_FAST: 'on', CONNECT_SYNC_SWEEP: 'on',
    CONNECT_SYNC_RATE_PER_MINUTE: RATE,
    CONNECT_TEST_RESOLVE: JSON.stringify({ 'peer-s.test': ['203.0.113.20'] }),
    CONNECT_TEST_DIAL: JSON.stringify({ '203.0.113.20': `127.0.0.1:${B.port}` }),
  };
  if (P.capEnv) env.CONNECT_SYNC_QUEUE_CAP = P.capEnv; else delete env.CONNECT_SYNC_QUEUE_CAP;
  const p = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; const keep = (d) => { p.log = (p.log + d).slice(-200_000); }; p.stdout.on('data', keep); p.stderr.on('data', keep);
  api = p;
  for (let i = 0; i < 600; i++) {
    if (p.exitCode !== null) break;
    try { const r = await fetch(`${API}/health`); if (r.status < 500) return p; } catch { /* not yet */ }
    await sleep(300);
  }
  throw new Error(`api did not come up (exit ${p.exitCode}):\n${p.log.slice(-3000)}`);
}
async function stopApi() { const p = api; api = null; if (!p || p.exitCode !== null) return; await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
const rssMb = () => { try { return Math.round(Number(/VmRSS:\s+(\d+)/.exec(readFileSync(`/proc/${api.pid}/status`, 'utf8'))[1]) / 1024); } catch { return null; } };

let ipN = 1;
async function call(method, p, { s, body, fresh = false } = {}) {
  const h = { 'x-forwarded-for': `192.0.2.${(ipN++ % 250) + 1}` };
  if (s) h.cookie = fresh ? s.fresh : s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined, redirect: 'manual' });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function signIn(email) {
  const ip = '192.0.2.250';
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status}`);
  const cookie = `access_token=${mm[1]}`;
  const st = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', cookie, 'x-forwarded-for': ip }, body: JSON.stringify({ password: PW }) });
  const sm = (st.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  return { cookie, fresh: sm ? `${cookie}; step_up=${sm[1]}` : cookie };
}
const act = (s, id, action, body = {}, fresh = false) => call('POST', `/admin/connect/connections/${id}/${action}`, { s, body, fresh });

async function pair(S) {
  let r = await call('POST', '/admin/connect/connections', { s: S, body: { name: 'Soak hub', url: `https://${B.host}`, caPem: CA } });
  if (r.status !== 201) throw new Error(`add: HTTP ${r.status}`);
  const id = r.data.id;
  r = await act(S, id, 'pair-code', { code: B.createCode(), requestedScopes: ['connection:read', 'events:publish', 'customers:discover'] }, true);
  if (r.status !== 200) throw new Error(`pair: HTTP ${r.status}`);
  B.approveAsResponder();
  await act(S, id, 'check-status');
  r = await act(S, id, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read', 'events:publish'], peerEgress: [B.egress.replace(/\/32$/, '')] }, true);
  if (r.status !== 200) throw new Error(`grant: HTTP ${r.status}`);
  B.activate();
  r = await act(S, id, 'activate');
  if (r.data?.connection?.state !== 'active') throw new Error('activate failed');
  await B.readApiDiscovery();
  return id;
}

const W = 'connect_sync_test_widget';
let T1 = '';
async function write(customerId, objectId, name) {
  const t0 = performance.now();
  const res = await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe(`INSERT INTO ${W} (customer_id, object_id, name, state, note, origin) VALUES ($1, $2, $3, NULL, NULL, 'local')
      ON CONFLICT (customer_id, object_id) DO UPDATE SET name = excluded.name, origin = 'local'`, customerId, objectId, name);
    return outbox.publish(tx, { tenantId: T1, customerId }, TP.TEST_PROFILE_ID, TP.testWidget({ object_id: objectId, name, state: null, note: null }));
  });
  return { res, ms: performance.now() - t0 };
}
/** `total` writes over the objects, round-robin, `conc` transactions at a time. */
async function writeMany(customerId, total, conc, tag) {
  const ms = [], statuses = {};
  let next = 0;
  const worker = async () => {
    for (let i = next++; i < total; i = next++) {
      const r = await write(customerId, `o${i % P.objects}`, `${tag} ${i}`);
      ms.push(r.ms); statuses[r.res.status] = (statuses[r.res.status] ?? 0) + 1;
    }
  };
  const t0 = performance.now();
  await Promise.all(Array.from({ length: conc }, worker));
  return { seconds: (performance.now() - t0) / 1000, ms, statuses };
}
const pending = async (cid) => Number((await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM connect_event_queue WHERE connection_id = $1 AND status = 'pending'`, cid))[0].n);
const statusCounts = async (cid) => Object.fromEntries((await prisma.$queryRawUnsafe(`SELECT status, count(*)::int AS n FROM connect_event_queue WHERE connection_id = $1 GROUP BY status`, cid)).map((r) => [r.status, r.n]));
const latestRevs = async (customerId) => new Map((await prisma.connectSyncSource.findMany({ where: { tenantId: T1, customerId, profile: TP.TEST_PROFILE_ID }, select: { objectId: true, revision: true } })).map((s) => [s.objectId, s.revision]));
async function converged(customerId) {
  const want = await latestRevs(customerId);
  let behind = 0;
  for (const [o, rev] of want) if (B.latest(o) < rev) behind++;
  return { objects: want.size, behind };
}
const dupes = () => [...B.seen.values()].filter((n) => n > 1).length;
const regressions = () => { let n = 0; for (const r of B.revs.values()) for (let i = 1; i < r.length; i++) if (r[i] < r[i - 1]) n++; return n; };

const figures = { item: 'connect.sync-load-soak', evidence: 'simulated: a loopback synthetic hub on a shared host; not production or lab evidence', profile: P.profile, cap: CAP, sendRatePerMinute: Number(RATE), host: { cpus: cpus().length, memoryGb: Math.round(totalmem() / 2 ** 30) }, startedAt: new Date().toISOString() };
const created = { users: [], customers: [] };
let cid = '';

async function all() {
  await B.listen();
  await prisma.$executeRawUnsafe(`CREATE TABLE IF NOT EXISTS ${W} (customer_id TEXT NOT NULL, object_id TEXT NOT NULL, name TEXT NOT NULL, state TEXT, note TEXT, origin TEXT, PRIMARY KEY (customer_id, object_id))`);
  const tenant = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  T1 = tenant.id;
  const admin = await prisma.user.create({ data: { email: `soak-${sfx}@test.invalid`, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: 'Soak', lastName: 'Admin', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  await prisma.confirmPolicy.deleteMany({ where: { key: 'connect.pair' } });
  const cust = await prisma.customer.create({ data: { tenantId: T1, name: `Soak ${sfx}` } });
  created.customers.push(cust.id);
  await startApi();
  const S = await signIn(admin.email);

  section(`Setup (${P.profile}): one synthetic hub, one customer granted; cap ${CAP}, ${P.objects} objects`);
  check(P.capEnv ? CAP === Number(P.capEnv) : CAP === 10_000, P.capEnv ? `the ci profile sets a cap of ${P.capEnv} for this run only` : 'the full profile runs at the shipped cap: 10 000 (CONNECT_SYNC_QUEUE_CAP unset)', String(CAP));
  cid = await pair(S);
  const row = await prisma.connectConnection.findUnique({ where: { id: cid } });
  await prisma.connectConnection.update({ where: { id: cid }, data: { negotiatedExtensions: { ...row.negotiatedExtensions, 'rem0te-sync-test': 1 } } });
  B.offered = [{ id: 'org-1', label: 'Hub one' }];
  const p = await call('POST', `/admin/connect/connections/${cid}/customers/preview`, { s: S });
  const pr = p.data?.rows?.find((x) => x.remoteId === 'org-1');
  if (!pr) throw new Error(`preview: HTTP ${p.status}`);
  await call('POST', `/admin/connect/connections/${cid}/customers/apply`, { s: S, body: { previewId: p.data.previewId, decisions: [{ remoteId: 'org-1', review: pr.review, action: 'link', localId: cust.id }] } });
  const link = await prisma.connectCustomerLink.findFirst({ where: { connectionId: cid, remoteId: 'org-1' } });
  const g = await call('POST', `/admin/connect/connections/${cid}/customers/grants`, { s: S, fresh: true, body: { linkId: link.id, inboundEvents: [TP.TEST_IN], outboundEvents: [TP.TEST_OUT] } });
  check(g.status === 200, 'the customer is linked and granted through the approved path', `HTTP ${g.status}`);

  section('1. Fill: the hub is down; writes past the cap');
  await B.down();
  const total = Math.ceil(CAP * 1.2);
  const fill = await writeMany(cust.id, total, 8, 'fill');
  const pend = await pending(cid);
  const local = Number((await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM ${W} WHERE customer_id = $1`, cust.id))[0].n);
  const state = await prisma.connectSyncState.findUnique({ where: { connectionId: cid } });
  figures.fill = { writes: total, seconds: +fill.seconds.toFixed(1), writesPerSecond: +(total / fill.seconds).toFixed(1), publishMs: { p50: +pctl(fill.ms, 50).toFixed(1), p95: +pctl(fill.ms, 95).toFixed(1), max: +Math.max(...fill.ms).toFixed(1) }, statuses: fill.statuses, pendingAtEnd: pend, overflowCount: state?.overflowCount ?? 0, apiRssMb: rssMb() };
  console.log(`    ${JSON.stringify(figures.fill)}`);
  check(local === Math.min(total, P.objects) && Object.keys(fill.statuses).every((s) => ['queued', 'unavailable'].includes(s)), 'every local write committed; each publish was queued or, past the cap, left for catch-up', JSON.stringify(fill.statuses));
  check(pend === CAP, `the queue stopped exactly at its cap (${CAP}), never past it`, String(pend));
  check((state?.overflowCount ?? 0) >= total - CAP && !!state?.overflowAt, 'every write past the cap was recorded as overflow', String(state?.overflowCount));

  section('2. Drain: the hub is back');
  const d0 = performance.now();
  await B.up();
  const drained = await until(async () => (await pending(cid)) === 0, Math.max(120_000, CAP * 250), 1000);
  const drainS = (performance.now() - d0) / 1000;
  const conv = await until(async () => { const c = await converged(cust.id); return c.behind === 0 ? c : null; }, 180_000, 1000) ?? await converged(cust.id);
  const convS = (performance.now() - d0) / 1000;
  const sc = await statusCounts(cid);
  figures.drain = { seconds: +drainS.toFixed(1), eventsPerSecond: +(CAP / drainS).toFixed(1), convergedSeconds: +convS.toFixed(1), delivered: B.accepted, duplicates: dupes(), revisionRegressions: regressions(), queue: sc, apiRssMb: rssMb() };
  console.log(`    ${JSON.stringify(figures.drain)}`);
  check(drained !== undefined && drained !== false, 'the full queue drained', JSON.stringify(sc));
  check(dupes() === 0, 'no event was delivered twice', String(dupes()));
  check(!sc.dead && !sc.failed, 'nothing went to dead letters', JSON.stringify(sc));
  check(conv.behind === 0 && conv.objects === Math.min(total, P.objects), `catch-up from the snapshot brought the hub to every object's latest revision (${conv.objects} objects)`, `${conv.behind} behind`);

  section(`3. Soak: ${P.soakSeconds} s of writes at ${P.writesPerSecond}/s while the hub receives`);
  const samples = [];
  const soakEnd = Date.now() + P.soakSeconds * 1000;
  let i = 0;
  const soakMs = [];
  const sampler = (async () => { while (Date.now() < soakEnd) { samples.push({ t: Math.round((soakEnd - Date.now()) / 1000), pending: await pending(cid), rssMb: rssMb(), delivered: B.accepted }); await sleep(Math.max(1000, P.soakSeconds * 50)); } })();
  const lag0 = B.lagMs.length;
  while (Date.now() < soakEnd) {
    const tick = Date.now();
    const batch = [];
    for (let k = 0; k < P.writesPerSecond; k++) batch.push(write(cust.id, `o${(i++ * 7) % P.objects}`, `soak ${i}`).then((r) => soakMs.push(r.ms)));
    await Promise.all(batch);
    await sleep(Math.max(0, 1000 - (Date.now() - tick)));
  }
  await sampler;
  const soakDrained = await until(async () => (await pending(cid)) === 0, 120_000, 1000);
  const conv2 = await until(async () => { const c = await converged(cust.id); return c.behind === 0 ? c : null; }, 120_000, 1000) ?? await converged(cust.id);
  const lags = B.lagMs.slice(lag0);
  const rss = samples.map((s) => s.rssMb).filter((x) => typeof x === 'number');
  figures.soak = { seconds: P.soakSeconds, writes: i, publishMs: { p50: +(pctl(soakMs, 50) ?? 0).toFixed(1), p95: +(pctl(soakMs, 95) ?? 0).toFixed(1) }, maxPending: Math.max(0, ...samples.map((s) => s.pending)),
    deliveryLagSeconds: { p50: (pctl(lags, 50) ?? 0) / 1000, p95: (pctl(lags, 95) ?? 0) / 1000, note: 'whole seconds: the envelope carries occurred_at in seconds' },
    apiRssMb: { first: rss[0] ?? null, last: rss[rss.length - 1] ?? null, max: rss.length ? Math.max(...rss) : null }, duplicates: dupes(), revisionRegressions: regressions(), samples: samples.length };
  console.log(`    ${JSON.stringify(figures.soak)}`);
  check(!!soakDrained, 'the queue is empty again after the soak', String(await pending(cid)));
  check(figures.soak.maxPending < CAP, 'the queue never reached its cap while the hub was receiving', String(figures.soak.maxPending));
  check(conv2.behind === 0, 'the hub converged on every object\'s latest revision', `${conv2.behind} behind`);
  check(dupes() === 0, 'still no event delivered twice', String(dupes()));
  check(rss.length > 0 && figures.soak.apiRssMb.max < 1536, 'the API\'s resident memory stayed under 1.5 GB through the soak', JSON.stringify(figures.soak.apiRssMb));
  const audit = JSON.stringify(await prisma.activityLog.findMany({ where: { action: 'CONNECT_SYNC' }, select: { metadata: true }, take: 500 }));
  check(!/fill \d|soak \d/.test(audit) && !(api?.log ?? '').includes(MASTER) && !/a8cq1\./.test(api?.log ?? ''), 'no event data in the audit rows, no key or sealed body in the API log');
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e).slice(0, 2000));
  console.error(e);
  console.error((api?.log ?? '').slice(-4000));
} finally {
  await stopApi();
  await B.close().catch(() => {});
  try {
    if (cid) await prisma.$executeRawUnsafe('DELETE FROM connect_event_queue WHERE connection_id = $1', cid);
    await prisma.connectConnection.deleteMany({ where: { tenantId: T1, name: 'Soak hub' } });
    await prisma.connectSyncSource.deleteMany({ where: { customerId: { in: created.customers } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.customers } } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
    await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS ${W}`);
  } catch (e) { console.error('cleanup:', String(e)); }
  rmSync(tmp, { recursive: true, force: true });
  await prisma.$disconnect();
}
figures.finishedAt = new Date().toISOString();
figures.result = { passed: pass, failed: fail };
if (process.env.SOAK_OUT) writeFileSync(process.env.SOAK_OUT, `${JSON.stringify(figures, null, 2)}\n`);
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
