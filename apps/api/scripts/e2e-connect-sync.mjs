#!/usr/bin/env node
/**
 * End-to-end proof of the Agit8or Connect sync engine (0.272, §275, K2) over
 * the real routes, the real worker and a scratch database, against synthetic
 * loopback peers built from the vendored SDK (scripts/lib/connect-peer.mjs),
 * with the TEST-ONLY synthetic sync profile (NODE_ENV=test,
 * CONNECT_SYNC_TEST_PROFILE=on; K2 ships no domain profile):
 *
 *   - the transactional outbox: business row, revision and sealed queue rows
 *     commit together, roll back together, and never block local work;
 *     unchanged data is not re-sent; secrets and undeclared members refused;
 *   - an offline peer: nothing spent while it cannot be reached, the queue
 *     drains in order on recovery;
 *   - a worker restart mid-queue; two API processes on one database with no
 *     double delivery; the shared send and receive rate limits;
 *   - inbound: applied, duplicate, unchanged, stale, conflict (recorded for
 *     review, domain unchanged), a reused id (409, quarantined), a database
 *     rollback (503, nothing written, quarantined), an ungranted tenant,
 *     loop prevention (never echoed back, sent to the other connection);
 *   - dead letters and an audited Retry Failed with the original id;
 *   - the live grant re-check before every send, pause, revocation mid-queue;
 *   - backpressure at the queue cap, catch-up from the snapshot, Sync Now;
 *   - cross-tenant refusal in the console and in the database;
 *   - no secret, key or event body in the log, the audit rows or the queue;
 *   - 0.287 (§294, R11): the kill switch (both directions stop, the queue only
 *     grows, nothing deleted, tenants apart, audited, reversible); a revoked
 *     grant stops the very next send; a reconnect resumes from the cursors;
 *     the rotation reminder (once per cycle) and the scheduled rotation
 *     through the same path; nothing deleted on revocation.
 *   - 0.297 (§304, the owner's decision of 2026-12-24): engaging asks
 *     nothing; releasing asks connect.killswitch.release (default ask): without
 *     a fresh confirmation it is refused (403 STEP_UP_REQUIRED) and the switch
 *     stays engaged, with no audit row; with one it releases, still per tenant.
 *   - 0.314 (§322): the scheduled health check every period (CONNECTION_HEALTH.md
 *     §4): one check per period across two processes, offline and back, a
 *     silent hub not holding up delivery, a wrong answer degraded in its own
 *     row, paused and kill-switched connections not asked, and another
 *     installation answering blocks the connection for good.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-connect-sync.mjs
 *
 * Self-starting: its own API processes from dist/ on CONNECT_SYNC_API_PORT
 * (5187) and the next port. No live ClientSt0r, nothing beyond loopback.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, execFileSync } from 'node:child_process';
import { randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sampleRateWindow } from './lib/sync-rate-sample.mjs';
import { SyntheticPeer, loadSdk } from './lib/connect-peer.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT1 = Number(process.env.CONNECT_SYNC_API_PORT ?? 5187);
const PORT2 = PORT1 + 1;
for (const p of [PORT1, PORT2]) if ([3000, 3001, 4000, 4001, 443, 5060, 5061, 5071, 5093].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT1}/api/v1`;
const BASE = 'https://rem0te.test/api/v1/connect';
const MASTER = randomBytes(32).toString('hex');
const sfx = randomBytes(3).toString('hex');
const PW = 'connect-sync-e2e-password-123456';

// This process publishes as a domain would, through the compiled outbox: same switches as the API.
Object.assign(process.env, { NODE_ENV: 'test', AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: MASTER, CONNECT_PUBLIC_BASE: BASE, CONNECT_SYNC_TEST_PROFILE: 'on', CONNECT_SYNC_TEST_FAST: 'on' });
delete process.env.CONNECT_SYNC_QUEUE_CAP;
const { ConnectSyncOutbox } = require(path.join(dist, 'connect', 'connect-sync-outbox.js'));
const TP = require(path.join(dist, 'connect', 'connect-sync-test-profile.js'));
TP.registerTestProfileIfEnabled();
const prisma = new PrismaClient();
const outbox = new ConnectSyncOutbox(prisma);
const sdk = loadSdk(dist);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (n) => randomBytes(n).toString('hex');
const J = (v) => JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? Number(x) : x));
const ecode = (r) => r.body?.error?.code ?? r.body?.error ?? r.body?.code ?? r.body?.message?.code;
const msg = (r) => `HTTP ${r.status} ${String(ecode(r) ?? '').replace(/[^A-Za-z_]/g, '')}`;
async function until(fn, ms = 30_000, every = 250) { const end = Date.now() + ms; let v; while (Date.now() < end) { v = await fn(); if (v) return v; await sleep(every); } return v; }

// ── test PKI ───────────────────────────────────────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'connect-sync-e2e-'));
const ossl = (...a) => execFileSync('openssl', a, { cwd: tmp, stdio: ['ignore', 'pipe', 'pipe'] });
// Keep the public test root in memory. Only the local issuer needs a PEM file.
const testRoot = new X509Certificate(ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-addext', 'basicConstraints=critical,CA:TRUE', '-days', '2', '-subj', '/CN=connect-sync-e2e test CA'));
if (!testRoot.ca || !testRoot.verify(testRoot.publicKey)) throw new Error('Invalid test root');
const CA = testRoot.toString();
writeFileSync(path.join(tmp, 'ca.pem'), CA, { flag: 'wx', mode: 0o600 });
writeFileSync(path.join(tmp, 'leaf.ext'), 'subjectAltName=DNS:peer-b.test,DNS:peer-c.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=peer-b.test');
ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'leaf.ext');
check(!CA.includes('PRIVATE KEY') && new X509Certificate(CA).raw.equals(testRoot.raw), 'only the generated public CA is sent to the API');
const pki = { cert: readFileSync(path.join(tmp, 'leaf.pem'), 'utf8'), key: readFileSync(path.join(tmp, 'leaf.key'), 'utf8'), ca: CA };

/** A hub stand-in that records every synthetic event it accepts, and can be down, slow, failing or refusing. */
class SyncPeer extends SyntheticPeer {
  constructor(o) {
    super(o);
    Object.assign(this, { envs: [], seen: new Map(), reject: new Set(), fail503: new Map(), delayMs: 0, isDown: false });
    // 0.273 (§276): the hubs offer customer-directory/1, so customers are linked and granted through the approved path.
    this.grantToApi = ['connection:read', 'events:publish', 'customers:discover'];
    this.requested = ['connection:read', 'events:publish'];
  }
  async down() { if (this.isDown) return; this.isDown = true; await new Promise((r) => { this.server.close(() => r()); this.server.closeAllConnections?.(); }); }
  async up() { if (!this.isDown) return; await new Promise((r) => this.server.listen(this.port, '127.0.0.1', r)); this.isDown = false; }
  async onEvent(res, headers, raw) {
    const S = this.sdk;
    const c = this.conns.get(String(headers['agit8or-connection'] ?? ''));
    if (!c) return this.send(res, 401, { error: { code: 'invalid_client' } });
    let env;
    try {
      const flat = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, String(v)]));
      S.verifyEvent(flat, raw, c.remoteKeys, { sender: this.apiInstallation, receiver: this.installationId, connectionId: c.id });
      env = JSON.parse(raw.toString());
    } catch (e) { return this.send(res, 401, { error: { code: e.code ?? 'invalid_signature' } }); }
    if (this.delayMs) await new Promise((r) => setTimeout(r, this.delayMs));
    this.received.push(env.type);
    if (env.type === 'connect.connection.revoked') c.active = false;
    if (env.type.startsWith('synthetic.')) {
      this.seen.set(env.id, (this.seen.get(env.id) ?? 0) + 1);
      const asset = env.data?.asset_id;
      if (this.reject.has(asset)) return this.send(res, 400, { error: { code: 'invalid_request' } });
      const f = this.fail503.get(asset) ?? 0;
      if (f > 0) { this.fail503.set(asset, f - 1); return this.send(res, 503, { error: { code: 'server_error' } }); }
      if (this.envs.some((x) => x.id === env.id)) return this.send(res, 200, { status: 'duplicate' });
      this.envs.push(env);
    }
    return this.send(res, 200, { status: 'accepted' });
  }
  got(asset, rev) { return this.envs.filter((e) => e.data?.asset_id === asset && (rev === undefined || e.data.revision === rev)); }
}

const peerOpts = { sdk, apiOrigin: `http://127.0.0.1:${PORT1}`, apiPublicBase: BASE, ...pki, quickConnect: false, directory: true };
const B = new SyncPeer({ ...peerOpts, host: 'peer-b.test', egress: '203.0.113.20/32' });
const C = new SyncPeer({ ...peerOpts, host: 'peer-c.test', egress: '203.0.113.40/32' });

// One set of secrets for every API process: sessions survive a restart, and both processes accept them.
const SECRETS = { jwt: hex(32), launcher: hex(32), enc: process.env.ENCRYPTION_KEY ?? hex(32) };
const apis = new Map();
function envFor(port, extra = {}) {
  const e = {
    ...process.env, NODE_ENV: 'test', PORT: String(port), DATABASE_URL: DB, JWT_SECRET: SECRETS.jwt, LAUNCHER_TOKEN_SECRET: SECRETS.launcher,
    ENCRYPTION_KEY: SECRETS.enc, TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
    VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off',
    METRIC_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
    AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: MASTER, CONNECT_PUBLIC_BASE: BASE, CONNECT_EGRESS: '198.51.100.5/32', CONNECT_SOURCE_ALLOW: '203.0.113.0/24',
    CONNECT_DISPLAY_NAME: 'Rem0te sync scratch', CONNECT_SYNC_TEST_PROFILE: 'on', CONNECT_SYNC_TEST_FAST: 'on', CONNECT_SYNC_SWEEP: 'on',
    CONNECT_TEST_RESOLVE: JSON.stringify({ 'peer-b.test': ['203.0.113.20'], 'peer-c.test': ['203.0.113.40'] }),
    CONNECT_TEST_DIAL: JSON.stringify({ '203.0.113.20': `127.0.0.1:${B.port}`, '203.0.113.40': `127.0.0.1:${C.port}` }),
  };
  for (const k of ['CONNECT_SYNC_QUEUE_CAP', 'CONNECT_SYNC_RATE_PER_MINUTE', 'CONNECT_SYNC_INBOUND_PER_MINUTE']) delete e[k];
  return { ...e, ...extra };
}
async function startApi(port, extra) {
  const p = spawn(process.execPath, [path.join(dist, 'main.js')], { env: envFor(port, extra), stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  apis.set(port, p);
  for (let i = 0; i < 600; i++) {
    if (p.exitCode !== null) break;
    try { const r = await fetch(`http://127.0.0.1:${port}/api/v1/health`); if (r.status < 500) return p; } catch { /* not yet */ }
    await sleep(300);
  }
  throw new Error(`api ${port} did not come up (exit ${p.exitCode}):\n${p.log.slice(-3000)}`);
}
const logs = [];
async function stopApi(port) { const p = apis.get(port); if (!p) return; apis.delete(port); logs.push(p.log); if (p.exitCode !== null) return; await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
const allLogs = () => logs.join('\n') + [...apis.values()].map((p) => p.log).join('\n');

let ipN = 1;
const adminIp = () => `192.0.2.${(ipN++ % 250) + 1}`;
async function call(method, p, { s, body, fresh = false } = {}) {
  await sleep(30);
  const h = { 'x-forwarded-for': s?.ip ?? adminIp() };
  if (s) h.cookie = fresh ? s.fresh : s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined, redirect: 'manual' });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function signIn(email) {
  const ip = adminIp();
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status}`);
  const cookie = `access_token=${mm[1]}`;
  const st = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', cookie, 'x-forwarded-for': ip }, body: JSON.stringify({ password: PW }) });
  const sm = (st.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  return { ip, cookie, fresh: sm ? `${cookie}; step_up=${sm[1]}` : cookie };
}
const conn = (s, id) => call('GET', `/admin/connect/connections/${id}`, { s });
const act = (s, id, action, body = {}, fresh = false) => call('POST', `/admin/connect/connections/${id}/${action}`, { s, body, fresh });
const dir = (s, id) => call('GET', `/admin/connect/connections/${id}/customers`, { s });

/** rem0te initiates the v1 code flow with `peer` and activates the connection (K1's flow). */
async function pair(S, peer, name) {
  let r = await call('POST', '/admin/connect/connections', { s: S, body: { name, url: `https://${peer.host}`, caPem: CA } });
  if (r.status !== 201) throw new Error(`add ${name}: ${msg(r)}`);
  const id = r.data.id;
  const code = peer.createCode();
  r = await act(S, id, 'pair-code', { code, requestedScopes: ['connection:read', 'events:publish', 'customers:discover'] }, true);
  if (r.status !== 200) throw new Error(`pair ${name}: ${msg(r)}`);
  peer.approveAsResponder();
  await act(S, id, 'check-status');
  // 0.273 (§276): events:publish is available now, granted here at approval (the approved path; K2 wrote it into the database).
  r = await act(S, id, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read', 'events:publish'], peerEgress: [peer.egress.replace(/\/32$/, '')] }, true);
  if (r.status !== 200) throw new Error(`grant ${name}: ${msg(r)}`);
  peer.activate();
  r = await act(S, id, 'activate');
  if (r.data?.connection?.state !== 'active') throw new Error(`activate ${name}: ${JSON.stringify(r.data?.steps?.filter((x) => x.status === 'fail'))}`);
  await peer.readApiDiscovery();
  return { id, c: peer.current };
}

const W = 'connect_sync_test_widget';
/** A domain write and its publication in ONE transaction, as a real profile's domain code would do it. */
async function write(customerId, objectId, name, { note, state, failAfter, extra } = {}) {
  return prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe(`INSERT INTO ${W} (customer_id, object_id, name, state, note, origin) VALUES ($1, $2, $3, $4, $5, 'local')
      ON CONFLICT (customer_id, object_id) DO UPDATE SET name = excluded.name, state = excluded.state, note = excluded.note, origin = 'local'`, customerId, objectId, name, state ?? null, note ?? null);
    const item = TP.testWidget({ object_id: objectId, name, state: state ?? null, note: note ?? null });
    if (extra) Object.assign(item.data, extra);
    const res = await outbox.publish(tx, { tenantId: T1, customerId }, TP.TEST_PROFILE_ID, item);
    if (failAfter) throw new Error('rolled back on purpose');
    return res;
  });
}
const qrows = (where = '') => prisma.$queryRawUnsafe(`SELECT event_id, connection_id, status, reached_attempts::int AS reached, attempts::int AS attempts, last_error, owner_tenant, body, event_type, tenant FROM connect_event_queue ${where}`);

let T1 = '';
const created = { users: [], tenants: [], roles: [], customers: [] };

async function all() {
  await Promise.all([B.listen(), C.listen()]);
  await prisma.$executeRawUnsafe(`CREATE TABLE IF NOT EXISTS ${W} (customer_id TEXT NOT NULL, object_id TEXT NOT NULL, name TEXT NOT NULL, state TEXT, note TEXT, origin TEXT, PRIMARY KEY (customer_id, object_id))`);
  const tenant1 = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  if (!tenant1) throw new Error('seed the scratch database first (prisma db seed)');
  T1 = tenant1.id;
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin1 = await prisma.user.create({ data: { email: `sync-a1-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Ada', lastName: 'One', status: 'ACTIVE', isPlatformAdmin: true } });
  const tenant2 = await prisma.tenant.create({ data: { name: `Sync T2 ${sfx}`, slug: `sync-t2-${sfx}` } });
  const role2 = await prisma.role.create({ data: { tenantId: tenant2.id, name: 'Platform Admin', type: 'PLATFORM_ADMIN', isSystem: true } });
  const admin2 = await prisma.user.create({ data: { email: `sync-a2-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Bo', lastName: 'Two', status: 'ACTIVE', isPlatformAdmin: true } });
  await prisma.membership.create({ data: { userId: admin2.id, tenantId: tenant2.id, roleId: role2.id, isActive: true } });
  created.users.push(admin1.id, admin2.id); created.tenants.push(tenant2.id); created.roles.push(role2.id);
  await prisma.confirmPolicy.deleteMany({ where: { key: 'connect.pair' } });
  const cust1 = await prisma.customer.create({ data: { tenantId: T1, name: `Sync one ${sfx}` } });
  const cust2 = await prisma.customer.create({ data: { tenantId: T1, name: `Sync two ${sfx}` } });
  const cust9 = await prisma.customer.create({ data: { tenantId: T1, name: `Sync none ${sfx}` } });
  const custT2 = await prisma.customer.create({ data: { tenantId: tenant2.id, name: `Sync other tenant ${sfx}` } });
  created.customers.push(cust1.id, cust2.id, cust9.id, custT2.id);

  const jobs0 = await prisma.actionJob.count();
  await startApi(PORT1);
  const S1 = await signIn(admin1.email);
  const S2 = await signIn(admin2.email);

  section('Setup: two connections to synthetic hubs (K1 pairing), customers linked and granted through K3\'s approved path');
  const cb = await pair(S1, B, 'Sync hub B');
  const cc = await pair(S1, C, 'Sync hub C');
  let r = await conn(S1, cb.id);
  check(r.status === 200 && r.data.sync === null && !r.data.allowedActions.includes('sync_now') && !r.data.allowedActions.includes('retry_failed'),
    'an active connection with no sync route draws nothing: sync null, no Sync now, no Retry failed (standalone: nothing that cannot work)', JSON.stringify(r.data?.allowedActions));
  // The synthetic test-only profile's extension cannot be negotiated by pairing (a test overlay): written here. Everything else
  // goes through the approved path (0.273, §276, K3): events:publish granted at approval above; each customer linked to the
  // hub's directory entry by the administrator, then its operational access approved on that link (stepped up).
  for (const id of [cb.id, cc.id]) {
    const row = await prisma.connectConnection.findUnique({ where: { id } });
    await prisma.connectConnection.update({ where: { id }, data: { negotiatedExtensions: { ...row.negotiatedExtensions, 'rem0te-sync-test': 1 } } });
  }
  B.offered = [{ id: 'org-1', label: 'Hub one' }, { id: 'org-2', label: 'Hub two' }];
  C.offered = [{ id: 'org-9', label: 'Hub nine' }];
  const grant = async (connectionId, customerId, remoteTenant) => {
    const p = await call('POST', `/admin/connect/connections/${connectionId}/customers/preview`, { s: S1 });
    const row = p.data?.rows?.find((x) => x.remoteId === remoteTenant);
    if (!row) throw new Error(`preview ${remoteTenant}: ${msg(p)}`);
    const a = await call('POST', `/admin/connect/connections/${connectionId}/customers/apply`, { s: S1, body: { previewId: p.data.previewId, decisions: [{ remoteId: remoteTenant, review: row.review, action: 'link', localId: customerId }] } });
    if (a.status !== 200) throw new Error(`link ${remoteTenant}: ${msg(a)}`);
    const link = await prisma.connectCustomerLink.findFirst({ where: { connectionId, remoteId: remoteTenant } });
    const g = await call('POST', `/admin/connect/connections/${connectionId}/customers/grants`, { s: S1, fresh: true, body: { linkId: link.id, inboundEvents: [TP.TEST_IN], outboundEvents: [TP.TEST_OUT] } });
    if (g.status !== 200) throw new Error(`grant ${remoteTenant}: ${msg(g)}`);
    return prisma.connectTenantGrant.findFirst({ where: { connectionId, customerId } });
  };
  const gB1 = await grant(cb.id, cust1.id, 'org-1');
  const gB2 = await grant(cb.id, cust2.id, 'org-2');
  await grant(cc.id, cust1.id, 'org-9');
  const refused = await prisma.connectTenantGrant.create({ data: { id: randomUUID(), tenantId: T1, connectionId: cb.id, customerId: custT2.id, localRef: custT2.id, remoteTenant: 'org-x' } }).then(() => null, (e) => e);
  check(refused && /another tenant/.test(String(refused.message)), 'the database refuses a grant naming another tenant\'s customer', String(refused?.message).slice(0, 160));
  r = await conn(S1, cb.id);
  check(r.data.sync && r.data.sync.routes.length === 2 && r.data.sync.grants === 2 && r.data.allowedActions.includes('sync_now') && !r.data.allowedActions.includes('retry_failed'),
    'with a negotiated route, a registered profile and grants: the sync section, Sync now; no Retry failed with nothing failed', JSON.stringify(r.data?.sync?.routes));
  check(r.data.sync.cadence.healthSeconds === 30 && r.data.sync.cadence.inventorySeconds === 90 && r.data.sync.cadence.reconcileSeconds === 8640, 'the cadences (5 min, 15 min, 24 h; test clocks ÷10)', JSON.stringify(r.data.sync.cadence));
  await until(async () => (await prisma.connectSyncState.findUnique({ where: { connectionId: cb.id } }))?.lastReconcileAt, 15_000);
  check(!!(await prisma.connectSyncState.findUnique({ where: { connectionId: cb.id } }))?.lastReconcileAt && B.envs.length === 0, 'a new connection gets its first full reconciliation at once (nothing to send yet)');

  section('Transactional outbox');
  let res = await write(cust1.id, 'w1', 'Widget one');
  check(res.status === 'queued' && res.queued === 2 && res.revision === 1, 'a change is queued for both connections that map the customer, at revision 1', JSON.stringify(res));
  const rows1 = await qrows(`WHERE event_type = '${TP.TEST_OUT}'`);
  check(rows1.length === 2 && rows1.every((x) => x.body.startsWith('a8cq1.') && !x.body.includes('Widget one') && x.owner_tenant === T1),
    'each queue row is a sealed envelope (no readable body) owned by the operator tenant, set by the database', JSON.stringify(rows1.map((x) => x.body.slice(0, 12))));
  await until(() => B.got('w1').length && C.got('w1').length, 20_000);
  const eb = B.got('w1')[0];
  check(eb && eb.tenant === cust1.id && eb.data.revision === 1 && eb.data.name === 'Widget one' && eb.sender === eb.origin && eb.hops === 0 && C.got('w1')[0]?.tenant === cust1.id,
    'both hubs verified and received it: our grant id as tenant, revision 1, origin us, hops 0', JSON.stringify(eb ?? {}).slice(0, 200));
  res = await write(cust1.id, 'w2', 'Rolled back', { failAfter: true }).then(() => null, (e) => e);
  const w2 = await prisma.$queryRawUnsafe(`SELECT 1 FROM ${W} WHERE object_id = 'w2'`);
  check(res && w2.length === 0 && (await prisma.connectSyncSource.count({ where: { objectId: 'w2' } })) === 0 && (await qrows(`WHERE body IS NOT NULL`)).length === 2,
    'a business transaction that fails leaves no row, no revision and no queued event (one transaction)');
  res = await write(cust1.id, 'w1', 'Widget one');
  check(res.status === 'unchanged' && (await qrows()).length === 2, 'the same data again: unchanged, nothing queued');
  res = await write(cust1.id, 'w1', 'Widget one, renamed');
  await until(() => B.got('w1', 2).length && C.got('w1', 2).length, 20_000);
  check(res.revision === 2 && B.got('w1', 2)[0]?.data.name === 'Widget one, renamed', 'a change: revision 2, delivered');
  res = await write(cust1.id, 'w-secret', 'Has a token', { note: `eyJ${'a'.repeat(12)}.${'b'.repeat(12)}.${'c'.repeat(12)}` });
  const committed = (await prisma.$queryRawUnsafe(`SELECT 1 FROM ${W} WHERE object_id = 'w-secret'`)).length === 1;
  check(res.status === 'refused' && res.reason === 'secret' && committed && (await prisma.connectSyncSource.count({ where: { objectId: 'w-secret' } })) === 0, 'a credential-shaped value is refused; the local write still commits (directive §10, never blocks local work)', JSON.stringify(res));
  // 0.288 (§295, vault separation): rem0te's own credentials in a free-text
  // member: an API key, a tray key, the sealed envelope a RustDesk password or
  // a local administrator escrow is stored in, and a private key. Each refused,
  // nothing queued for any of them.
  {
    const vault = { apikey: `rk_${hex(24)}`, traykey: `tk_${hex(12)}.${randomBytes(32).toString('base64url')}`, sealed: `${hex(12)}:${hex(16)}:${hex(9)}`, pem: '-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----' };
    const out = [];
    const q0 = (await qrows()).length;
    for (const [k, v] of Object.entries(vault)) {
      const rr = await write(cust1.id, `w-vault-${k}`, `Vault ${k}`, { note: `kept for the record: ${v}` });
      out.push([k, rr.status, rr.reason, await prisma.connectSyncSource.count({ where: { objectId: `w-vault-${k}` } })]);
    }
    check(out.every(([, st, re, n]) => st === 'refused' && re === 'secret' && n === 0) && (await qrows()).length === q0,
      'an API key, a tray key, a sealed RustDesk or escrow envelope and a private key in free text are each refused, nothing queued', JSON.stringify(out));
  }
  res = await write(cust1.id, 'w-extra', 'Undeclared', { extra: { password: 'x' } });
  check(res.status === 'refused' && res.reason === 'schema', 'a member the catalog schema does not declare is refused (exact sender validation)', JSON.stringify(res));
  res = await write(cust9.id, 'w9', 'No grant');
  check(res.status === 'no_destination', 'a customer no connection maps: nothing queued, nothing blocked', JSON.stringify(res));

  section('Inbound tenant events: applied, duplicate, unchanged, stale, conflict, reused id, rollback, ungranted');
  const env = (asset, rev, name, o = {}) => ({ ...B.envelope(TP.TEST_IN, { tenant: 'org-1' }), data: { schema: 'synthetic.widget-1', asset_id: asset, revision: rev, name }, ...o });
  const e1 = env('r1', 2, 'Remote one');
  r = await B.event(e1);
  const wr1 = await prisma.$queryRawUnsafe(`SELECT name, origin FROM ${W} WHERE customer_id = $1 AND object_id = 'r1'`, cust1.id);
  check(r.status === 200 && r.body.status === 'applied' && wr1[0]?.name === 'Remote one' && wr1[0].origin === 'remote', 'a granted, negotiated event is applied in the domain', msg(r));
  await until(() => C.got('r1').length, 20_000);
  await sleep(1500);
  check(C.got('r1').length === 1 && C.got('r1')[0].causation_id === e1.id && B.got('r1').length === 0, 'loop prevention: the change goes to the other connection (C) and never back to B, which sent it');
  r = await B.event(e1);
  check(r.status === 200 && r.body.status === 'duplicate', 'the same event again: duplicate (a no-op)', msg(r));
  r = await B.event(env('r1', 2, 'Remote one'));
  check(r.status === 200 && r.body.status === 'unchanged', 'same revision and data under a new id: unchanged (a no-op)', msg(r));
  r = await B.event(env('r1', 2, 'Remote one, but different'));
  const conflicts = await prisma.connectSyncIssue.findMany({ where: { connectionId: cb.id, kind: 'conflict' } });
  const wr1b = await prisma.$queryRawUnsafe(`SELECT name FROM ${W} WHERE customer_id = $1 AND object_id = 'r1'`, cust1.id);
  check(r.status === 200 && r.body.status === 'conflict' && conflicts.length === 1 && conflicts[0].revision === 2n && /^[0-9a-f]{64}$/.test(conflicts[0].incomingHash) && wr1b[0].name === 'Remote one',
    'equal revision, different data: a conflict recorded for review (digests only), the domain unchanged', msg(r));
  r = await B.event(env('r1', 4, 'Remote one v4'));
  check(r.body.status === 'applied', 'a newer revision is applied', msg(r));
  r = await B.event(env('r1', 3, 'Remote one v3'));
  check(r.status === 200 && r.body.status === 'stale' && (await prisma.$queryRawUnsafe(`SELECT name FROM ${W} WHERE object_id = 'r1'`))[0].name === 'Remote one v4', 'an older revision: stale (a no-op)', msg(r));
  r = await B.event({ ...env('r1', 9, 'Reused'), id: e1.id });
  check(r.status === 409 && ecode(r) === 'conflict' && (await prisma.connectSyncIssue.count({ where: { connectionId: cb.id, kind: 'quarantined', errorCode: 'event_id_reused' } })) === 1,
    'an event id reused for different content: 409, quarantined after rollback', msg(r));
  const receiptsBefore = await prisma.connectSyncReceipt.count();
  r = await B.event(env('r1', 5, 'FAIL-ROLLBACK'));
  const cur = await prisma.connectSyncCursor.findMany({ where: { connectionId: cb.id } });
  check(r.status === 503 && (await prisma.connectSyncReceipt.count()) === receiptsBefore && cur.some((x) => x.revision === 4n) && (await prisma.$queryRawUnsafe(`SELECT name FROM ${W} WHERE object_id = 'r1'`))[0].name === 'Remote one v4'
    && (await prisma.connectSyncIssue.count({ where: { connectionId: cb.id, kind: 'quarantined', errorCode: 'apply_failed' } })) === 1,
    'a failure inside the domain write rolls back the write, the receipt and the cursor together: 503, quarantined, nothing applied', msg(r));
  r = await B.event(env('r1', 5, 'Remote one v5'));
  check(r.body.status === 'applied', 'the sender\'s retry after the failure is applied', msg(r));
  r = await B.event(env('r2', 1, 'Not granted', { tenant: 'org-404' }));
  check(r.status === 403 && ecode(r) === 'tenant_not_granted', 'a tenant this connection has no grant for: 403 tenant_not_granted', msg(r));
  r = await B.event({ ...B.envelope('alert.raised', { tenant: 'org-1' }), data: {} });
  check(r.status === 403 && ecode(r) === 'event_type_not_allowed', 'a type this connection did not negotiate is refused as in K1', msg(r));
  r = await C.event(env('r1', 6, 'From C under B\'s tenant id', { sender: C.installationId, origin: C.installationId }), C.current);
  check(r.status === 403 && ecode(r) === 'tenant_not_granted', 'another connection cannot use B\'s tenant id (grants are per connection)', msg(r));
  const rec = await prisma.connectSyncReceipt.findMany({ where: { connectionId: cb.id } });
  check(rec.length >= 5 && rec.every((x) => x.ownerTenant === T1) && cur.every((x) => x.ownerTenant === T1), 'every receipt and cursor carries its owner and connection');
  const orphan = await prisma.$executeRawUnsafe(`INSERT INTO connect_sync_receipt (event_key, subject_key, payload_hash, outcome, received_at) VALUES ($1, $1, $1, 'applied', 1)`, 'f'.repeat(64)).then(() => null, (e) => e);
  check(orphan && /owning connection/.test(String(orphan.message)), 'the database refuses to commit a receipt without its owner', String(orphan?.message).slice(0, 120));
  const forged = randomUUID();
  await prisma.$executeRawUnsafe(`INSERT INTO connect_event_queue (event_id, connection_id, seq, event_type, tenant, body, created_at, status, attempts, reached_attempts, next_attempt_at, owner_tenant)
    VALUES ($1, $2, 999999, 'x', 'x', 'a8cq1.x', 1, 'cancelled', 0, 0, 1, $3)`, forged, cb.id, tenant2.id);
  check((await qrows(`WHERE event_id = '${forged}'`))[0]?.owner_tenant === T1, 'a queue row\'s owner comes from its connection, whatever a writer says');
  const plain = await prisma.$executeRawUnsafe(`INSERT INTO connect_event_queue (event_id, connection_id, seq, event_type, tenant, body, created_at, status, attempts, reached_attempts, next_attempt_at, owner_tenant)
    VALUES ($1, $2, 999998, 'x', 'x', '{"plain":true}', 1, 'cancelled', 0, 0, 1, $3)`, randomUUID(), cb.id, T1).then(() => null, (e) => e);
  check(!!plain, 'the database refuses an unsealed queue body');

  section('An offline peer, then recovery');
  await B.down();
  for (const n of [3, 4, 5]) await write(cust1.id, `w${n}`, `Widget ${n}`);
  await until(async () => (await prisma.connectSyncState.findUnique({ where: { connectionId: cb.id } }))?.circuit === 'open', 15_000);
  await sleep(1500);
  let pend = (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`));
  const st = await prisma.connectSyncState.findUnique({ where: { connectionId: cb.id } });
  check(pend.length === 3 && pend.every((x) => x.reached === 0 && x.attempts === 0) && st.circuit === 'open' && st.nextProbeAt, 'while B is unreachable: its events wait, no attempt is spent, its circuit is open', JSON.stringify(pend.map((x) => x.reached)));
  check(C.got('w3').length === 1 || !!(await until(() => C.got('w3').length, 10_000)), 'the other connection is not held up');
  r = await conn(S1, cb.id);
  check(r.data.sync.queue.pending === 3 && r.data.sync.circuit === 'open' && r.data.status === 'Offline', 'the console shows the queue depth and the connection Offline', `${r.data.sync.queue.pending} ${r.data.sync.circuit} ${r.data.status}`);
  await B.up();
  await until(() => B.got('w3').length && B.got('w4').length && B.got('w5').length, 30_000);
  pend = await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`);
  const order = B.envs.filter((e) => /^w[345]$/.test(e.data.asset_id)).map((e) => e.data.asset_id).join(',');
  check(pend.length === 0 && order === 'w3,w4,w5', 'on recovery the queue drains, in creation order', order);
  r = await conn(S1, cb.id);
  check(r.data.sync.circuit === 'closed' && r.data.status === 'Connected' && r.data.sync.lastDeliveryAt, 'and the connection is Connected again with its last delivery', `${r.data.sync.circuit} ${r.data.status}`);

  section('A worker restart mid-queue, and the cursors survive it');
  await B.down();
  for (const n of [6, 7, 8]) await write(cust1.id, `w${n}`, `Widget ${n}`);
  await sleep(1500);
  await stopApi(PORT1);
  check((await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).length === 3, 'the API stopped with three events queued for B');
  await B.up();
  await startApi(PORT1);
  // A lease held at the moment of the kill expires after LEASE_SECONDS (120); then the next worker takes it.
  await until(() => B.got('w6').length && B.got('w7').length && B.got('w8').length, 150_000, 500);
  check(B.got('w8').length === 1 && (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).length === 0, 'after the restart every queued event is delivered once');
  r = await B.event(env('r1', 3, 'Stale after restart'));
  check(r.body.status === 'stale', 'the inbound cursor survived the restart (an older revision is still stale)', msg(r));

  section('Two API processes on one database: no double delivery');
  await startApi(PORT2);
  await B.down();
  B.delayMs = 40;
  await prisma.$transaction(async (tx) => {
    for (let i = 0; i < 60; i++) {
      await tx.$executeRawUnsafe(`INSERT INTO ${W} (customer_id, object_id, name, origin) VALUES ($1, $2, $3, 'local')`, cust2.id, `m${i}`, `Many ${i}`);
      await outbox.publish(tx, { tenantId: T1, customerId: cust2.id }, TP.TEST_PROFILE_ID, TP.testWidget({ object_id: `m${i}`, name: `Many ${i}`, state: null, note: null }));
    }
  }, { timeout: 60_000 });
  const ids60 = (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).map((x) => x.event_id);
  await B.up();
  await until(() => ids60.every((id) => B.seen.get(id)), 60_000);
  const dup = ids60.filter((id) => (B.seen.get(id) ?? 0) !== 1);
  check(ids60.length === 60 && dup.length === 0, 'sixty events, two workers claiming concurrently (SKIP LOCKED leases): each delivered exactly once', `${ids60.length} queued, ${dup.length} seen ≠ 1`);
  B.delayMs = 0;
  await stopApi(PORT2);

  section('Rate limits, shared by every API process through the database');
  await stopApi(PORT1);
  await startApi(PORT1, { CONNECT_SYNC_RATE_PER_MINUTE: '5', CONNECT_SYNC_INBOUND_PER_MINUTE: '3' });
  const pendingB = async () => (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).length;
  check(await until(async () => await pendingB() === 0, 30_000), 'prior deliveries drained before the rate window');
  // Start at the beginning of a fresh minute window, so the whole test sits inside one
  // budget that nothing earlier spent: the deliveries that drained the queue above, and
  // any inbound event of an earlier section, count against the same window's limits.
  // (Integration, 0.274: starting "early" in the current window failed 3 runs in 4 here.)
  await sleep((61 - (Math.floor(Date.now() / 1000) % 60)) * 1000);
  const windowStarted = Date.now();
  const rateCount = () => B.envs.filter((e) => /^rl\d$/.test(e.data.asset_id)).length;
  for (let i = 0; i < 8; i++) await write(cust2.id, `rl${i}`, `Rate ${i}`);
  const sample = await sampleRateWindow(windowStarted, rateCount, sleep);
  const waiting = await pendingB();
  check(sample.ok && waiting === 3 && rateCount() === 5 && Math.floor(Date.now() / 60_000) === Math.floor(windowStarted / 60_000),
    'at most CONNECT_SYNC_RATE_PER_MINUTE (5) sends in a minute; the rest wait', JSON.stringify({ ...sample, waiting }));
  const inb = [];
  for (let i = 0; i < 4; i++) inb.push((await B.event(env('rl-in', 10 + i, `In ${i}`))).status);
  check(inb.slice(0, 3).every((s) => s === 200) && inb[3] === 429, 'the fourth inbound event in a minute (limit 3) is answered 429', inb.join(','));
  await stopApi(PORT1);
  await startApi(PORT1);
  check(await until(() => rateCount() === 8 && Array.from({ length: 8 }, (_, i) => B.got(`rl${i}`).length).every(n => n === 1), 90_000, 500),
    'all eight rate-test assets arrive once after the budget is restored');

  section('Dead letters and Retry Failed (audited, original id)');
  B.reject.add('dl1');
  await write(cust1.id, 'dl1', 'Refused by the hub');
  const dead = await until(async () => (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'dead'`))[0], 20_000);
  check(dead && dead.reached === 1 && /invalid_request/.test(dead.last_error ?? ''), 'a permanent refusal (400) is a dead letter at once', JSON.stringify(dead && { r: dead.reached, e: dead.last_error }));
  B.fail503.set('t503', 2);
  await write(cust1.id, 't503', 'Fails twice');
  await until(() => B.got('t503').length, 60_000);
  const t503id = [...B.seen.keys()].find((id) => B.got('t503').some((e) => e.id === id)) ?? null;
  const t503 = t503id ? (await qrows(`WHERE event_id = '${t503id}'`))[0] : null;
  const t503dbg = JSON.stringify((await prisma.$queryRawUnsafe(`SELECT q.status, q.reached_attempts::int AS r, q.last_error FROM connect_event_queue q WHERE q.connection_id = $1 AND q.status <> 'delivered' AND q.status <> 'cancelled'`, cb.id)));
  check(t503 && t503.status === 'delivered' && t503.reached === 2 && t503.attempts === 2, 'a 503 is retried with backoff, counting attempts that reached the peer, then delivered', `${JSON.stringify(t503 && { s: t503.status, r: t503.reached })} ${t503dbg}`);
  r = await conn(S1, cb.id);
  check(r.data.sync.queue.dead === 1 && r.data.sync.failed[0]?.eventId === dead.event_id && r.data.allowedActions.includes('retry_failed'), 'the console lists the failed delivery and offers Retry failed');
  r = await act(S2, cb.id, 'retry-failed');
  check(r.status === 404, 'another tenant\'s administrator cannot see or retry it (not found)', msg(r));
  B.reject.delete('dl1');
  r = await act(S1, cb.id, 'retry-failed');
  check(r.status === 200 && r.data.requeued === 1, 'Retry failed requeues it', msg(r));
  await until(() => B.got('dl1').length, 20_000);
  const audits = await prisma.activityLog.findMany({ where: { action: 'CONNECT_SYNC', resourceId: cb.id } });
  check(B.got('dl1')[0]?.id === dead.event_id && audits.some((a) => a.metadata?.op === 'redrive' && a.metadata.count === 1 && a.actorId === admin1.id), 'delivered with its original id; the redrive is in the audit log with who did it');
  r = await conn(S1, cb.id);
  check(!r.data.allowedActions.includes('retry_failed'), 'with nothing failed, Retry failed is gone again');

  section('The live grant re-check before every send');
  await B.down();
  await write(cust2.id, 'g1', 'Grant revoked while queued');
  await prisma.connectTenantGrant.update({ where: { id: gB2.id }, data: { status: 'revoked', revokedAt: new Date() } });
  await B.up();
  const gDead = await until(async () => (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'dead' AND last_error = 'grant_revoked'`))[0], 30_000);
  check(gDead && B.got('g1').length === 0, 'a grant revoked after queuing: the event is never sent (dead, grant_revoked)');
  await prisma.connectTenantGrant.update({ where: { id: gB2.id }, data: { status: 'active', revokedAt: null } });

  section('Backpressure at the queue cap, catch-up from the snapshot');
  process.env.CONNECT_SYNC_QUEUE_CAP = '25';
  await stopApi(PORT1);
  await startApi(PORT1, { CONNECT_SYNC_QUEUE_CAP: '25' });
  await B.down();
  const capRes = [];
  for (let i = 0; i < 40; i++) capRes.push(await write(cust1.id, `cap${i}`, `Capped ${i}`));
  const local40 = (await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM ${W} WHERE object_id LIKE 'cap%'`))[0].n;
  const pendB = (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).length;
  const g1 = await prisma.connectTenantGrant.findUnique({ where: { id: gB1.id } });
  const crev = await prisma.connectSyncCustomerRevision.findUnique({ where: { customerId: cust1.id } });
  check(local40 === 40 && pendB === 25 && capRes.filter((x) => (x.skipped ?? 0) >= 1).length >= 15 && g1.syncedRevision < crev.revision,
    'with B unreachable: every local write committed, B\'s queue stopped at its cap (25), the rest left for catch-up', `${local40} local, ${pendB} pending, gap ${g1.syncedRevision}<${crev.revision}`);
  r = await conn(S1, cb.id);
  check(!!r.data.sync.overflowAt && r.data.sync.overflowCount >= 15, 'the console says the queue reached its limit');
  delete process.env.CONNECT_SYNC_QUEUE_CAP;
  await B.up();
  const caught = await until(() => Array.from({ length: 40 }, (_, i) => `cap${i}`).every((a) => B.got(a).length >= 1), 60_000, 500);
  const g1b = await until(async () => { const g = await prisma.connectTenantGrant.findUnique({ where: { id: gB1.id } }); return g.syncedRevision === (await prisma.connectSyncCustomerRevision.findUnique({ where: { customerId: cust1.id } })).revision ? g : null; }, 20_000);
  check(caught && g1b, 'once B is back and the queue drains, catch-up sends the 15 from the current state and closes the gap');
  await stopApi(PORT1);
  await startApi(PORT1);

  section('Sync Now: a full reconciliation from the authoritative snapshot');
  await prisma.$executeRawUnsafe(`DELETE FROM ${W} WHERE object_id = 'w3'`);
  const before = B.envs.length;
  r = await act(S2, cb.id, 'sync-now');
  check(r.status === 404, 'another tenant cannot ask for it', msg(r));
  r = await act(S1, cb.id, 'sync-now');
  check(r.status === 200 && r.data.sync, 'Sync now is accepted', msg(r));
  const widgets = (await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM ${W} WHERE customer_id IN ($1, $2) AND origin = 'local' AND object_id NOT LIKE 'w-%'`, cust1.id, cust2.id))[0].n;
  await until(() => B.envs.length - before >= widgets, 60_000, 500);
  const resent = B.envs.slice(before);
  check(resent.length >= widgets && !resent.some((e) => e.data.asset_id === 'r1') && !resent.some((e) => e.data.asset_id === 'w3'),
    'every local object re-sent at its current revision; nothing B gave us is echoed back; nothing absent is treated as deleted', `${resent.length} of ${widgets}`);
  check((await prisma.connectSyncSource.count({ where: { objectId: 'w3' } })) === 1, 'an object gone from the snapshot keeps its source record (never inferred deleted)');
  check((await prisma.activityLog.count({ where: { action: 'CONNECT_SYNC', resourceId: cb.id, actorId: admin1.id } })) >= 2, 'Sync now is audited');

  await until(async () => (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).length === 0, 30_000);

  // ── 0.287 (§294, R11): the kill switch, scheduled rotation, a revoked grant, reconnect ──
  section('The kill switch: one control stops every send and receive of the tenant, deletes nothing, and is reversible');
  // 0.297 (§304): releasing asks connect.killswitch.release (default ask); `fresh` sends the step-up proof.
  const kill = (s, op, body = {}, fresh = false) => call('POST', `/admin/connect/kill-switch/${op}`, { s, body, fresh });
  r = await kill(S2, 'engage', { reason: 'other tenant drill' });
  check(r.status === 200 && r.data.engaged === true, 'tenant 2 engages its own kill switch (asking nothing: no step-up proof was sent)', msg(r));
  await write(cust1.id, 'k0', 'Other tenant stopped');
  await until(() => B.got('k0').length && C.got('k0').length, 20_000);
  check(B.got('k0').length === 1, 'another tenant\'s kill switch does not touch this tenant\'s connections', String(B.got('k0').length));
  r = await kill(S2, 'release', {}, true);
  check(r.status === 200 && r.data.engaged === false, 'and is released (after confirming it is them)');
  const census = async () => ({
    grants: await prisma.connectTenantGrant.count({ where: { connectionId: { in: [cb.id, cc.id] }, status: 'active' } }),
    links: await prisma.connectCustomerLink.count({ where: { connectionId: { in: [cb.id, cc.id] } } }),
    cursors: await prisma.connectSyncCursor.count({ where: { connectionId: { in: [cb.id, cc.id] } } }),
    receipts: await prisma.connectSyncReceipt.count({ where: { connectionId: { in: [cb.id, cc.id] } } }),
    sources: await prisma.connectSyncSource.count({ where: { tenantId: T1 } }),
    issues: await prisma.connectSyncIssue.count({ where: { connectionId: { in: [cb.id, cc.id] } } }),
    queue: Number((await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM connect_event_queue WHERE connection_id IN ($1, $2)`, cb.id, cc.id))[0].n),
    states: (await prisma.connectConnection.findMany({ where: { id: { in: [cb.id, cc.id] } }, orderBy: { id: 'asc' } })).map((x) => x.state).join(','),
  });
  const before0 = await census();
  const tokB = await B.token();
  check(tokB.status === 200, 'before: the hub gets a token');
  r = await kill(S1, 'engage', { reason: 'incident drill' });
  check(r.status === 200 && r.data.engaged === true && r.data.reason === 'incident drill' && r.data.engagedById === admin1.id, 'engaged, with who and why', msg(r));
  r = await kill(S1, 'engage');
  check(r.status === 200 && r.data.engaged === true, 'engaging again changes nothing');
  await write(cust1.id, 'k1', 'While stopped');
  await sleep(3000);
  const k1 = await qrows(`WHERE connection_id IN ('${cb.id}', '${cc.id}') AND status = 'pending'`);
  check(B.got('k1').length === 0 && C.got('k1').length === 0 && k1.length === 2 && k1.every((x) => x.reached === 0 && x.attempts === 0),
    'nothing is sent to either hub: the change waits in the queue, no attempt spent', JSON.stringify(k1.map((x) => [x.reached, x.attempts])));
  r = await B.event(env('r1', 20, 'While stopped'));
  check(r.status === 503 && ecode(r) === 'kill_switch' && (await prisma.$queryRawUnsafe(`SELECT name FROM ${W} WHERE object_id = 'r1'`))[0].name !== 'While stopped', 'an inbound event: 503 kill_switch, nothing applied', msg(r));
  r = await B.token();
  check(r.status === 503, 'the token endpoint: 503', msg(r));
  r = await B.call('POST', B.apiEndpoints.test, tokB.body.access_token);
  check(r.status === 503, 'a resource call with a token issued before: 503', msg(r));
  r = await conn(S1, cb.id);
  check(r.data.killSwitch === true && r.data.diagnostics.killSwitch === true && !['sync_now', 'test', 'rotate_keys', 'resume'].some((a) => r.data.allowedActions.includes(a)) && r.data.allowedActions.includes('revoke'),
    'the console: engaged, no control that would contact the hub; revoke stays', JSON.stringify(r.data?.allowedActions));
  r = await act(S1, cb.id, 'sync-now');
  check(r.status === 503 && r.body?.code === 'kill_switch' && /nothing was deleted/i.test(r.body?.message ?? ''), 'Sync now is refused (503, says nothing was deleted)', msg(r));
  r = await act(S1, cb.id, 'test');
  check(r.status === 503 && (await prisma.connectConnection.findUnique({ where: { id: cb.id } })).health !== 'degraded', 'a connection test is refused without marking the connection degraded', msg(r));
  const during = await census();
  check(J(during) === J({ ...before0, queue: before0.queue + 2, sources: before0.sources + 1 }), 'nothing deleted, revoked or cancelled: grants, links, cursors, receipts, review items and states as they were; only the new change\'s source record and its two queue rows were added', `${J(before0)} → ${J(during)}`);
  check((await prisma.connectConnection.findUnique({ where: { id: cb.id } })).tokensNotBefore > new Date(Date.now() - 60_000), 'tokens issued before the stop are dead for good (tokensNotBefore moved)');
  r = await kill(S2, 'release', {}, true);
  check(r.status === 200 && (await prisma.connectKillSwitch.findUnique({ where: { tenantId: T1 } })).engaged === true, 'another tenant cannot release it, even confirming it is them');
  // 0.297 (§304): without a fresh confirmation the release is refused before anything is read or written.
  const auditBefore = await prisma.activityLog.count({ where: { action: 'CONNECT_KILL_SWITCH', tenantId: T1 } });
  r = await kill(S1, 'release');
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED' && (await prisma.connectKillSwitch.findUnique({ where: { tenantId: T1 } })).engaged === true
    && (await prisma.activityLog.count({ where: { action: 'CONNECT_KILL_SWITCH', tenantId: T1 } })) === auditBefore && B.got('k1').length === 0,
  'releasing without confirming it is them: 403 STEP_UP_REQUIRED, still engaged, nothing sent, no audit row (§304)', msg(r));
  r = await kill(S1, 'release', {}, true);
  check(r.status === 200 && r.data.engaged === false && r.data.releasedById === admin1.id, 'released after confirming it is them', msg(r));
  await until(() => B.got('k1').length && C.got('k1').length, 30_000);
  check(B.got('k1').length === 1 && C.got('k1').length === 1, 'the queued change is delivered once, to both hubs, after release');
  r = await B.event(env('r1', 21, 'After release'));
  check(r.status === 200 && r.body.status === 'applied', 'inbound works again', msg(r));
  r = await B.token();
  check(r.status === 200, 'the hub gets a new token');
  const ka = await prisma.activityLog.findMany({ where: { action: 'CONNECT_KILL_SWITCH', tenantId: T1 }, orderBy: { createdAt: 'asc' } });
  check(ka.length === 2 && ka[0].metadata?.op === 'engaged' && ka[1].metadata?.op === 'released' && ka.every((a) => a.actorId === admin1.id) && !J(ka).includes('incident drill'),
    'engage and release are audited (CONNECT_KILL_SWITCH) with who; the reason text is not copied into the audit log', J(ka.map((a) => a.metadata)));

  section('A revoked grant stops the very next send; a reconnect resumes from the cursors');
  r = await dir(S1, cb.id);
  const lB2 = r.data.links.find((l) => l.customerId === cust2.id);
  r = await call('POST', `/admin/connect/connections/${cb.id}/customers/grants/revoke`, { s: S1, body: { linkId: lB2.id } });
  check(r.status === 200, 'operational access for business two revoked in the console', msg(r));
  await write(cust2.id, 'gr1', 'Right after the revocation');
  const grDead = await until(async () => (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'dead' AND last_error = 'grant_revoked'`)).find((x) => x.event_type === TP.TEST_OUT), 6_000);
  check(B.got('gr1').length === 0 && (grDead || (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).length === 0), 'the change written right after is never sent to B (the grant is read live before every send)');
  check((await prisma.connectCustomerLink.count({ where: { id: lB2.id } })) === 1, 'the link stays (revoking access deletes nothing)');
  await prisma.connectTenantGrant.update({ where: { id: gB2.id }, data: { status: 'active', revokedAt: null } });
  r = await act(S1, cb.id, 'pause');
  await write(cust1.id, 'rc1', 'Queued while disconnected');
  const curBefore = await prisma.connectSyncCursor.findMany({ where: { connectionId: cb.id } });
  r = await act(S1, cb.id, 'resume');
  check(r.data?.connection?.state === 'active', 'reconnected (Resume, through a passing test)', msg(r));
  await until(() => B.got('rc1').length, 20_000);
  check(B.got('rc1').length === 1, 'what queued while disconnected is delivered once');
  r = await B.event(env('r1', 3, 'Older after reconnect'));
  const curAfter = await prisma.connectSyncCursor.findMany({ where: { connectionId: cb.id } });
  check(r.body?.status === 'stale' && curAfter.length >= curBefore.length && curBefore.every((x) => curAfter.some((y) => y.subjectKey === x.subjectKey && y.revision >= x.revision)), 'the inbound cursors resume where they were (an older revision is still stale)', msg(r));
  r = await B.event(env('r1', 22, 'Newer after reconnect'));
  check(r.body?.status === 'applied', 'and a newer one applies', msg(r));

  section('Scheduled key rotation: a reminder per cycle, then the same rotation path');
  await prisma.connectConnection.update({ where: { id: cb.id }, data: { nextRotationAt: new Date(Date.now() + 5 * 86400_000), rotationRemindedAt: null } });
  await until(async () => (await prisma.connectConnection.findUnique({ where: { id: cb.id } })).rotationRemindedAt, 20_000);
  await sleep(2500);
  let rem = await prisma.activityLog.findMany({ where: { action: 'CONNECT_CREDENTIAL', resourceId: cb.id, metadata: { path: ['op'], equals: 'rotation_due' } } });
  check(rem.length === 1, 'due within 14 days: one reminder, not one per tick', String(rem.length));
  r = await conn(S1, cb.id);
  check(r.data.rotation.state === 'due_soon' && r.data.rotation.autoRotate === true, 'the console says it is due', J(r.data.rotation));
  r = await act(S1, cb.id, 'rotation', { autoRotate: false });
  check(r.status === 200 && r.data.rotation.autoRotate === false, 'scheduled rotation switched off for B (reminder only)', msg(r));
  await prisma.connectConnection.update({ where: { id: cb.id }, data: { nextRotationAt: new Date(Date.now() - 1000) } });
  const kidB = (await prisma.connectKey.findFirst({ where: { connectionId: cb.id, state: 'active' } })).kid;
  const kidC = (await prisma.connectKey.findFirst({ where: { connectionId: cc.id, state: 'active' } })).kid;
  await prisma.connectConnection.update({ where: { id: cc.id }, data: { nextRotationAt: new Date(Date.now() - 1000), rotationAttemptAt: null } });
  const rotatedC = await until(async () => { const k = await prisma.connectKey.findFirst({ where: { connectionId: cc.id, state: 'active' } }); return k && k.kid !== kidC ? k : null; }, 30_000);
  const cRow = await prisma.connectConnection.findUnique({ where: { id: cc.id } });
  const old = await prisma.connectKey.findFirst({ where: { connectionId: cc.id, kid: kidC } });
  const ra = await prisma.activityLog.findFirst({ where: { action: 'CONNECT_CREDENTIAL', resourceId: cc.id, metadata: { path: ['op'], equals: 'rotated' } } });
  check(rotatedC && old.state === 'retiring' && cRow.nextRotationAt > new Date(Date.now() + 80 * 86400_000) && ra?.metadata?.automatic === true && ra.actorId === null,
    'C past its date: rotated automatically through the same path (staged, proven with C, promoted; the old key retires; next in 90 days; audited as automatic)', J({ k: !!rotatedC, old: old?.state, ra: ra?.metadata }));
  await sleep(3000);
  check((await prisma.connectKey.findFirst({ where: { connectionId: cb.id, state: 'active' } })).kid === kidB, 'B, switched to reminders only, is not rotated');
  await write(cust1.id, 'kr1', 'After rotation');
  await until(() => C.got('kr1').length, 20_000);
  check(C.got('kr1').length === 1, 'C accepts events signed with the new key');
  await act(S1, cb.id, 'rotation', { autoRotate: true });
  await prisma.connectConnection.update({ where: { id: cb.id }, data: { nextRotationAt: new Date(Date.now() + 80 * 86400_000) } });

  // ── 0.314 (§322): the scheduled health check (CONNECTION_HEALTH.md §4), against the synthetic hubs only ──
  section('The scheduled health check (0.314, §322): every period, bounded, its own row, never blocking local work or relaxing anything');
  const hst = (id) => prisma.connectSyncState.findUnique({ where: { connectionId: id } });
  const crow = (id) => prisma.connectConnection.findUnique({ where: { id } });
  B.healthHits = 0; C.healthHits = 0;
  const firstB = await until(async () => { if (B.healthHits < 1 || C.healthHits < 1) return null; const x = await hst(cb.id); return x?.healthCheckResult === 'passed' && x.lastHealthCheckAt ? x : null; }, 20_000);
  check(firstB && B.healthHits >= 1 && C.healthHits >= 1, 'both hubs are asked GET {health} on the schedule and answer: passed', J({ r: firstB?.healthCheckResult, b: B.healthHits, c: C.healthHits }));
  r = await conn(S1, cb.id);
  const hc = r.data?.diagnostics?.healthCheck;
  check(hc && hc.result === 'passed' && hc.code === null && hc.failures === 0 && hc.everySeconds === 6 && hc.runs === true && r.data.status === 'Connected',
    'the console shows it in its own row: passed, every 60 s (test clocks ÷10), connected', J(hc));
  await startApi(PORT2);
  await sleep(1500);
  B.healthHits = 0;
  await sleep(13_000);
  check(B.healthHits >= 1 && B.healthHits <= 3, 'two API processes on one database: one check per period between them (compare-and-set), not one each', String(B.healthHits));
  await stopApi(PORT2);

  await B.down();
  const offB = await until(async () => { const x = await hst(cb.id); const c0 = await crow(cb.id); return x?.healthCheckResult === 'offline' && c0.health === 'offline' ? { x, c0 } : null; }, 25_000);
  check(offB && offB.c0.state === 'active' && offB.x.healthCheckCode === 'health_unreachable' && offB.x.healthCheckFailures >= 1,
    'B unreachable: health offline, the check\'s own code; the connection stays active (nothing paused, revoked or blocked)', J({ s: offB?.c0.state, code: offB?.x.healthCheckCode }));
  r = await write(cust1.id, 'h1', 'Written while the hub is down');
  check(r.status === 'queued', 'local work goes on: a change written while the hub is down commits and queues', J(r));
  check((await prisma.activityLog.count({ where: { action: 'CONNECT_CONNECTION_CHANGED', resourceId: cb.id, metadata: { path: ['op'], equals: 'health_changed' } } })) >= 1, 'the change of health is audited (health_changed)');
  await B.up();
  const backB = await until(async () => (await crow(cb.id)).health === 'connected' && (await hst(cb.id)).healthCheckResult === 'passed', 25_000);
  await until(() => B.got('h1').length, 25_000);
  check(backB && B.got('h1').length === 1 && (await crow(cb.id)).state === 'active', 'B back: the check says reachable, health connected again, and the queued change is delivered once');

  // A silent hub: the call is bounded by the transport and runs on its own timer, so delivery to the other hub is not held up.
  const hung = [];
  B.healthAnswer = (res) => { hung.push(res); };
  await until(async () => hung.length >= 1, 15_000);
  const t0 = Date.now();
  await write(cust1.id, 'h2', 'Written while B\'s health answer hangs');
  await until(() => C.got('h2').length && B.got('h2').length, 15_000);
  check(C.got('h2').length === 1 && B.got('h2').length === 1 && Date.now() - t0 < 10_000, 'a health check hanging on a silent hub does not delay delivery (its own timer)', `${Date.now() - t0} ms`);
  const slowB = await until(async () => (await hst(cb.id)).healthCheckResult === 'offline', 30_000, 500);
  check(slowB && hung.length <= 3, 'the hanging call ends at the transport\'s bound (offline), and is not stacked up meanwhile', String(hung.length));
  for (const h of hung) { try { h.destroy(); } catch { /* gone */ } }
  B.healthAnswer = null;
  await until(async () => (await crow(cb.id)).health === 'connected', 25_000);

  // A wrong answer is degraded, in the check's own row; nothing else changes.
  B.healthAnswer = (res) => B.send(res, 200, { status: 'maintenance', protocol: 'agit8or-connect/1', installation_id: B.installationId, time: Math.floor(Date.now() / 1000) });
  const degB = await until(async () => { const c0 = await crow(cb.id); return c0.health === 'degraded' ? c0 : null; }, 20_000);
  r = await conn(S1, cb.id);
  check(degB && degB.state === 'active' && degB.lastErrorCode === 'health_not_ok' && r.data.status === 'Degraded' && r.data.diagnostics.healthCheck.result === 'degraded' && r.data.diagnostics.healthCheck.code === 'health_not_ok',
    'the hub says it is not ok: degraded (health_not_ok), shown in the check\'s row; still active', J({ st: degB?.state, code: degB?.lastErrorCode, hc: r.data?.diagnostics?.healthCheck }));
  B.healthAnswer = null;
  check(await until(async () => (await crow(cb.id)).health === 'connected', 20_000), 'a right answer again clears only the check\'s own degraded');

  // Paused: not checked, and a reachable hub never resumes it.
  r = await act(S1, cb.id, 'pause');
  await sleep(1000);
  B.healthHits = 0;
  await sleep(8000);
  check(r.data?.state === 'suspended' && B.healthHits === 0 && (await crow(cb.id)).state === 'suspended', 'a paused connection is not checked, and stays paused', String(B.healthHits));
  r = await act(S1, cb.id, 'resume');
  check(r.data?.connection?.state === 'active', 'resumed by hand (through a passing test)', msg(r));

  // The kill switch: nothing is asked.
  r = await kill(S1, 'engage', { reason: 'health drill' });
  await sleep(1000);
  B.healthHits = 0; C.healthHits = 0;
  await sleep(8000);
  check(r.status === 200 && B.healthHits === 0 && C.healthHits === 0, 'kill switch engaged: no health call leaves', J({ b: B.healthHits, c: C.healthHits }));
  r = await kill(S1, 'release', {}, true);
  check(r.status === 200 && r.data.engaged === false, 'released', msg(r));
  await until(() => B.healthHits > 0, 15_000);

  section('Pause stops sending; revocation mid-queue cancels it');
  r = await act(S1, cb.id, 'pause');
  check(r.status === 200 && r.data.state === 'suspended', 'paused', msg(r));
  await write(cust1.id, 'p1', 'While paused');
  await sleep(2500);
  check(B.got('p1').length === 0 && (await qrows(`WHERE connection_id = '${cb.id}' AND status = 'pending'`)).length === 1, 'nothing is sent while paused; the change waits');
  r = await act(S1, cb.id, 'resume');
  await until(() => B.got('p1').length, 20_000);
  check(r.data?.connection?.state === 'active' && B.got('p1').length === 1, 'after Resume (a passing test) it is delivered');
  await B.down();
  for (const n of [1, 2, 3]) await write(cust1.id, `x${n}`, `Revoked ${n}`);
  r = await act(S1, cb.id, 'revoke');
  const after = await qrows(`WHERE connection_id = '${cb.id}' AND event_type = '${TP.TEST_OUT}' AND status IN ('pending', 'cancelled')`);
  check(r.status === 200 && r.data.state === 'revoked' && after.filter((x) => x.status === 'pending').length === 0 && after.filter((x) => x.status === 'cancelled').length >= 3
    && (await prisma.connectTenantGrant.count({ where: { connectionId: cb.id, status: 'active' } })) === 0,
    'revoked: in the same transaction every queued event is cancelled (kept, not deleted) and every grant made inactive', msg(r));
  await B.up();
  await sleep(3000);
  check(['x1', 'x2', 'x3'].every((a) => B.got(a).length === 0), 'nothing queued before the revocation is ever sent');
  r = await B.event(env('r9', 1, 'After revoke'));
  check(r.status === 401 || (r.status === 403 && ecode(r) === 'source_not_authorised'), 'and nothing more is accepted from B (its source rules went with the revocation)', msg(r));
  r = await write(cust1.id, 'x4', 'After revoke');
  check(r.status === 'queued' && r.queued === 1, 'C, unaffected, still gets new changes');
  // 0.287 (§294): disconnection never deletes customer or endpoint data, or the sync history.
  check((await prisma.customer.count({ where: { id: { in: [cust1.id, cust2.id] } } })) === 2 && (await prisma.connectCustomerLink.count({ where: { connectionId: cb.id } })) === 2
    && (await prisma.connectSyncCursor.count({ where: { connectionId: cb.id } })) >= 1 && (await prisma.connectSyncReceipt.count({ where: { connectionId: cb.id } })) >= 1
    && (await prisma.connectSyncIssue.count({ where: { connectionId: cb.id } })) >= 1 && (await prisma.connectTenantGrant.count({ where: { connectionId: cb.id } })) === 2
    && (await prisma.$queryRawUnsafe(`SELECT 1 FROM ${W} WHERE customer_id = $1 LIMIT 1`, cust1.id)).length === 1,
    'after revocation nothing is deleted: the businesses, links, cursors, receipts, review items, grants (inactive) and the synchronized data stay');

  section('Cross-tenant, and nothing secret anywhere');
  r = await conn(S2, cc.id);
  check(r.status === 404, 'another tenant\'s administrator does not see the connection or its sync section', msg(r));
  const issue = await prisma.connectSyncIssue.findFirst({ where: { connectionId: cb.id, status: 'open' } });
  r = await act(S2, cb.id, `sync-issues/${issue.id}/review`);
  check(r.status === 404, 'nor mark its review items', msg(r));
  r = await act(S1, cb.id, `sync-issues/${issue.id}/review`);
  check(r.status === 200 && (await prisma.connectSyncIssue.findUnique({ where: { id: issue.id } })).status === 'reviewed', 'its own administrator marks a review item reviewed', msg(r));
  check((await prisma.actionJob.count()) === jobs0, 'no action job was created by any of it (directive §10: a received change never starts anything on a computer)', `${jobs0}`);
  const sa = JSON.stringify(await prisma.activityLog.findMany({ where: { action: 'CONNECT_SYNC' }, select: { metadata: true } }));
  check(!/Widget|Remote one|Capped|Many /.test(sa) && !sa.includes(MASTER), 'sync audit rows hold codes and counts, never event data');
  // 0.314 (§322): a health answer naming another installation is a security failure: blocked, as a delivery would be, and never undone by itself.
  section('The scheduled health check: another installation answering blocks the connection, for good');
  C.healthAnswer = (res) => C.send(res, 200, { status: 'ok', protocol: 'agit8or-connect/1', installation_id: randomUUID(), time: Math.floor(Date.now() / 1000) });
  const blockedC = await until(async () => { const c0 = await prisma.connectConnection.findUnique({ where: { id: cc.id } }); return c0.state === 'security_blocked' ? c0 : null; }, 20_000);
  check(blockedC && blockedC.lastErrorCode === 'identity_changed' && (await prisma.connectSyncState.findUnique({ where: { connectionId: cc.id } })).healthCheckResult === 'blocked'
    && (await prisma.activityLog.count({ where: { action: 'CONNECT_CONNECTION_CHANGED', resourceId: cc.id, metadata: { path: ['op'], equals: 'security_blocked' } } })) === 1,
    'C answers with another installation id: security blocked (identity_changed), audited once', J({ st: blockedC?.state, code: blockedC?.lastErrorCode }));
  C.healthAnswer = null;
  C.healthHits = 0;
  await sleep(8000);
  check((await prisma.connectConnection.findUnique({ where: { id: cc.id } })).state === 'security_blocked' && C.healthHits === 0,
    'a right answer afterwards changes nothing: a blocked connection is not checked and is never unblocked by the schedule', String(C.healthHits));

  const log = allLogs();
  check(!log.includes(MASTER) && !/a8cq1\./.test(log) && !/Widget one|Remote one/.test(log) && !/[\w-]{20,}\.[\w-]{20,}\.[\w-]{20,}/.test(log), 'the API logs carry no key, sealed body, event data or token');
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e).slice(0, 2000));
  console.error(e);
  console.error(allLogs().slice(-4000));
} finally {
  for (const p of [...apis.keys()]) await stopApi(p);
  await Promise.all([B.close().catch(() => {}), C.close().catch(() => {})]);
  try {
    await prisma.connectConnection.deleteMany({ where: { tenantId: { in: [T1, ...created.tenants] }, name: { startsWith: 'Sync hub' } } });
    await prisma.connectKillSwitch.deleteMany({ where: { tenantId: { in: [T1, ...created.tenants] } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.customers } } }).catch(() => {});
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
    await prisma.role.deleteMany({ where: { id: { in: created.roles } } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } }).catch(() => {});
    await prisma.$executeRawUnsafe(`DROP TABLE IF EXISTS ${W}`);
  } catch (e) { console.error('cleanup:', String(e)); }
  rmSync(tmp, { recursive: true, force: true });
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
