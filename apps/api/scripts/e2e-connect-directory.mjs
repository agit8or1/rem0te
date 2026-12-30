#!/usr/bin/env node
/**
 * End-to-end proof of Agit8or Connect customer-directory/1 in both
 * directions (0.273, §276, K3) over the real routes and a scratch database,
 * against synthetic loopback hubs built from the vendored SDK
 * (scripts/lib/connect-peer.mjs). The owner's test list (directive, testing):
 *
 *   - importing into an empty installation (a second operator tenant with no
 *     businesses and no links);
 *   - existing customers in both directions (link existing; populate the hub
 *     from an explicit selection, read back by the hub over DPoP);
 *   - identical company names belonging to different customers (two
 *     businesses, never merged);
 *   - repeated imports without duplicates, and concurrent imports (one wins,
 *     the other is refused, one business and one link);
 *   - 0.287 (§294): conflicts recorded per field and resolved only by a
 *     person (take_remote, keep_local), never by themselves; asset links
 *     suggested only on a strong identifier and confirmed only by a person;
 *   - rename conflicts (rename approved, both sides renamed, resolved; the
 *     approved reverse direction);
 *   - revoked connections; unapproved customer visibility (scope, empty
 *     default, the selection only, another tenant's business, 501);
 *   - multiple installations (the same remote id on two hubs is two links);
 *   - database rollback (a batch with one stale decision writes nothing; the
 *     database refuses a grant without a link, and an offer back to the hub);
 *   - offline recovery (the hub down, then up);
 *   - existing integration compatibility (nothing else changed);
 *
 * plus: operational access as its own stepped-up approval on a link (the
 * approved path K2 lacked: Permissions grants events:publish, the grant route
 * creates the tenant grant), never created by an import; scheduled previews
 * that never apply; nothing deleted because it is missing at the source;
 * cross-tenant refusal; audit rows with ids and counts and no company name.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-connect-directory.mjs
 *
 * Self-starting: its own API process from dist/ on CONNECT_DIR_API_PORT
 * (5197). No live ClientSt0r, nothing beyond loopback.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, execFileSync } from 'node:child_process';
import { randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { SyntheticPeer, loadSdk } from './lib/connect-peer.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
// 0.287 (§294): the K5 groundwork's suggestion writer, used here as K5 will use it.
const { suggestAssetLink } = createRequire(import.meta.url)(path.join(dist, 'connect', 'connect-asset-suggest.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.CONNECT_DIR_API_PORT ?? 5197);
if ([3000, 3001, 4000, 4001, 443, 5060, 5061, 5071, 5093, 5187, 5188].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const BASE = 'https://rem0te.test/api/v1/connect';
const MASTER = randomBytes(32).toString('hex');
const sfx = randomBytes(3).toString('hex');
const PW = 'connect-dir-e2e-password-123456';
const prisma = new PrismaClient();
const sdk = loadSdk(dist);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (n) => randomBytes(n).toString('hex');
const ecode = (r) => r.body?.error?.code ?? r.body?.error ?? r.body?.code ?? r.body?.message?.code;
const msg = (r) => `HTTP ${r.status} ${String(ecode(r) ?? '').replace(/[^A-Za-z_]/g, '')} ${JSON.stringify(r.body).slice(0, 300)}`;
async function until(fn, ms = 30_000, every = 250) { const end = Date.now() + ms; let v; while (Date.now() < end) { v = await fn(); if (v) return v; await sleep(every); } return v; }

// ── test PKI ───────────────────────────────────────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'connect-dir-e2e-'));
const ossl = (...a) => execFileSync('openssl', a, { cwd: tmp, stdio: ['ignore', 'pipe', 'pipe'] });
// Keep the public test root in memory. Only the local issuer needs a PEM file.
const testRoot = new X509Certificate(ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-addext', 'basicConstraints=critical,CA:TRUE', '-days', '2', '-subj', '/CN=connect-dir-e2e test CA'));
if (!testRoot.ca || !testRoot.verify(testRoot.publicKey)) throw new Error('Invalid test root');
const CA = testRoot.toString();
writeFileSync(path.join(tmp, 'ca.pem'), CA, { flag: 'wx', mode: 0o600 });
writeFileSync(path.join(tmp, 'leaf.ext'), 'subjectAltName=DNS:hub-b.test,DNS:hub-c.test,DNS:hub-n.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=hub-b.test');
ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'leaf.ext');
check(!CA.includes('PRIVATE KEY') && new X509Certificate(CA).raw.equals(testRoot.raw), 'only the generated public CA is sent to the API');
const pki = { cert: readFileSync(path.join(tmp, 'leaf.pem'), 'utf8'), key: readFileSync(path.join(tmp, 'leaf.key'), 'utf8'), ca: CA };

class Hub extends SyntheticPeer {
  constructor(o) {
    super(o);
    this.isDown = false;
    const want = o.directory ? ['connection:read', 'customers:discover', 'events:publish'] : ['connection:read'];
    this.grantToApi = want;
    this.requested = want;
  }
  async down() { if (this.isDown) return; this.isDown = true; await new Promise((r) => { this.server.close(() => r()); this.server.closeAllConnections?.(); }); }
  async up() { if (!this.isDown) return; await new Promise((r) => this.server.listen(this.port, '127.0.0.1', r)); this.isDown = false; }
}
const peerOpts = { sdk, apiOrigin: `http://127.0.0.1:${PORT}`, apiPublicBase: BASE, ...pki, quickConnect: false };
const B = new Hub({ ...peerOpts, host: 'hub-b.test', egress: '203.0.113.21/32', directory: true });
const C = new Hub({ ...peerOpts, host: 'hub-c.test', egress: '203.0.113.41/32', directory: true });
const N = new Hub({ ...peerOpts, host: 'hub-n.test', egress: '203.0.113.61/32', directory: false });

let api = null;
async function startApi() {
  const env = {
    ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32), ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32),
    TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2', VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
    MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off',
    SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
    AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: MASTER, CONNECT_PUBLIC_BASE: BASE, CONNECT_EGRESS: '198.51.100.5/32', CONNECT_SOURCE_ALLOW: '203.0.113.0/24',
    CONNECT_DISPLAY_NAME: 'Rem0te directory scratch', CONNECT_SYNC_TEST_PROFILE: 'on', CONNECT_SYNC_TEST_FAST: 'on', CONNECT_SYNC_SWEEP: 'on',
    CONNECT_TEST_RESOLVE: JSON.stringify({ 'hub-b.test': ['203.0.113.21'], 'hub-c.test': ['203.0.113.41'], 'hub-n.test': ['203.0.113.61'] }),
    CONNECT_TEST_DIAL: JSON.stringify({ '203.0.113.21': `127.0.0.1:${B.port}`, '203.0.113.41': `127.0.0.1:${C.port}`, '203.0.113.61': `127.0.0.1:${N.port}` }),
  };
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 600; i++) {
    if (api.exitCode !== null) break;
    try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ }
    await sleep(300);
  }
  throw new Error(`api did not come up (exit ${api.exitCode}):\n${api.log.slice(-3000)}`);
}

let ipN = 1;
const adminIp = () => `192.0.2.${(ipN++ % 250) + 1}`;
async function call(method, p, { s, body, fresh = false } = {}) {
  await sleep(20);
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
const dact = (s, id, action, body = {}, fresh = false) => call('POST', `/admin/connect/connections/${id}/customers/${action}`, { s, body, fresh });

/** rem0te initiates the v1 code flow with `peer` and activates the connection, granting the peer `inbound` here. */
async function pair(S, peer, name, inbound = ['connection:read']) {
  let r = await call('POST', '/admin/connect/connections', { s: S, body: { name, url: `https://${peer.host}`, caPem: CA } });
  if (r.status !== 201) throw new Error(`add ${name}: ${msg(r)}`);
  const id = r.data.id;
  r = await act(S, id, 'pair-code', { code: peer.createCode(), requestedScopes: peer.grantToApi }, true);
  if (r.status !== 200) throw new Error(`pair ${name}: ${msg(r)}`);
  peer.approveAsResponder();
  await act(S, id, 'check-status');
  r = await act(S, id, 'grant', { sasConfirmed: true, inboundScopes: inbound, peerEgress: [peer.egress.replace(/\/32$/, '')] }, true);
  if (r.status !== 200) throw new Error(`grant ${name}: ${msg(r)}`);
  peer.activate();
  r = await act(S, id, 'activate');
  if (r.data?.connection?.state !== 'active') throw new Error(`activate ${name}: ${JSON.stringify(r.data?.steps?.filter((x) => x.status === 'fail'))}`);
  await peer.readApiDiscovery();
  return { id, c: peer.current };
}
/** Preview, then apply `decide(rows)` → [{remoteId, action, localId?}] (the review digests from the preview). */
async function importWith(S, id, decide, { fresh = false } = {}) {
  const p = await dact(S, id, 'preview');
  if (p.status !== 200) return { preview: p, apply: null };
  const ds = decide(p.data.rows).map((d) => ({ ...d, review: p.data.rows.find((r) => r.remoteId === d.remoteId).review }));
  const a = await dact(S, id, 'apply', { previewId: p.data.previewId, decisions: ds }, fresh);
  return { preview: p, apply: a };
}
/** The hub reads rem0te's offered businesses over DPoP. */
async function hubReads(peer, c, scope = 'customers:discover') {
  const t = await peer.token(c, { scope });
  if (t.status !== 200) return t;
  return peer.call('GET', `${BASE}/v1/customer-directory`, t.body.access_token, c);
}

let T1 = '';
const created = { users: [], tenants: [], roles: [], customers: [], endpoints: [] };

async function all() {
  await Promise.all([B.listen(), C.listen(), N.listen()]);
  const tenant1 = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  if (!tenant1) throw new Error('seed the scratch database first (prisma db seed)');
  T1 = tenant1.id;
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin1 = await prisma.user.create({ data: { email: `dir-a1-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Ada', lastName: 'One', status: 'ACTIVE', isPlatformAdmin: true } });
  const tenant2 = await prisma.tenant.create({ data: { name: `Dir T2 ${sfx}`, slug: `dir-t2-${sfx}` } });
  const role2 = await prisma.role.create({ data: { tenantId: tenant2.id, name: 'Platform Admin', type: 'PLATFORM_ADMIN', isSystem: true } });
  const admin2 = await prisma.user.create({ data: { email: `dir-a2-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Bo', lastName: 'Two', status: 'ACTIVE', isPlatformAdmin: true } });
  await prisma.membership.create({ data: { userId: admin2.id, tenantId: tenant2.id, roleId: role2.id, isActive: true } });
  created.users.push(admin1.id, admin2.id); created.tenants.push(tenant2.id); created.roles.push(role2.id);
  await prisma.confirmPolicy.deleteMany({ where: { key: 'connect.pair' } });
  const mk = async (tenantId, name, extra = {}) => { const c = await prisma.customer.create({ data: { tenantId, name, ...extra } }); created.customers.push(c.id); return c; };
  const acme = await mk(T1, `Acme Ltd ${sfx}`);
  const twinLocal = await mk(T1, `Twin Co ${sfx}`);
  const offerA = await mk(T1, `Offer Alpha ${sfx}`);
  const offerB = await mk(T1, `Offer Beta ${sfx}`);
  const archived = await mk(T1, `Archived ${sfx}`, { isArchived: true, isActive: false });
  const badName = await mk(T1, `Bad\u0007name ${sfx}`);
  const otherTenant = await mk(tenant2.id, `T2 own ${sfx}`);
  await prisma.customer.delete({ where: { id: otherTenant.id } }); created.customers.pop(); // tenant 2 starts with ZERO businesses
  const NAMES = [acme.name, twinLocal.name, offerA.name, offerB.name, 'Acme Group', 'Beta Corp', 'Twin Co', 'Hub Only', 'Concurrent', 'Fresh One', 'Fresh Two', 'Fresh Three'];

  const jobs0 = await prisma.actionJob.count();
  const tg0 = await prisma.connectTenantGrant.count();
  const legacy0 = await prisma.psaConnector.count();
  await startApi();
  const S1 = await signIn(admin1.email);
  const S1b = await signIn(admin1.email);
  const S2 = await signIn(admin2.email);

  section('Setup: three hubs (two offer customer-directory/1), K1 pairing');
  const cb = await pair(S1, B, `Dir hub B ${sfx}`);
  const cc = await pair(S1, C, `Dir hub C ${sfx}`);
  const cn = await pair(S1, N, `Dir hub N ${sfx}`);
  let r = await conn(S1, cn.id);
  check(r.status === 200 && r.data.directory === null && !('customer-directory' in r.data.negotiatedExtensions), 'a hub without customer-directory/1: no directory section (nothing drawn that cannot work)', JSON.stringify(r.data?.negotiatedExtensions));
  r = await dir(S1, cn.id);
  check(r.status === 200 && r.data === null, 'and its directory route answers null', msg(r));
  r = await conn(S1, cb.id);
  check(r.data.negotiatedExtensions['customer-directory'] === 1 && r.data.directory?.canImport === true && r.data.directory?.canExport === false && r.data.outboundScopes.includes('customers:discover'),
    'customer-directory/1 negotiated with hub B; import possible (B granted customers:discover); export not yet (nothing granted by default)', JSON.stringify(r.data?.directory));
  check(B.apiDoc.extensions['customer-directory'] === 1 && B.apiDoc.capabilities.find((x) => x.scope === 'customers:discover')?.available === true, 'rem0te\'s discovery advertises customer-directory/1 and customers:discover');

  section('Unapproved customer visibility (rem0te as exporter)');
  r = await B.token(cb.c, { scope: 'customers:discover' });
  check(r.status === 400 && r.body.error === 'invalid_scope', 'before an administrator grants customers:discover, the hub cannot even get a token for it', msg(r));
  r = await act(S1, cb.id, 'permissions', { inboundScopes: ['connection:read', 'customers:discover'] });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'changing permissions asks connect.pair', msg(r));
  r = await act(S1, cb.id, 'permissions', { inboundScopes: ['connection:read', 'remote_actions:execute'] }, true);
  check(r.status === 400 && ecode(r) === 'invalid_scope', 'a scope the hub did not ask for, or this host does not offer, is refused', msg(r));
  r = await act(S1, cb.id, 'permissions', { inboundScopes: ['connection:read', 'customers:discover', 'events:publish'] }, true);
  check(r.status === 200 && r.data.inboundScopes.join() === 'connection:read,customers:discover,events:publish', 'the approved path: customers:discover and events:publish granted to hub B', msg(r));
  r = await hubReads(B, cb.c);
  check(r.status === 200 && Array.isArray(r.body.customers) && r.body.customers.length === 0, 'granted, with nothing offered: an empty list (the default), never the whole directory', msg(r));
  r = await dact(S1, cb.id, 'offers', { customerIds: [offerA.id, offerB.id] });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'offering businesses asks connect.pair', msg(r));
  r = await dact(S1, cb.id, 'offers', { customerIds: [offerA.id, archived.id] }, true);
  check(r.status === 400 && ecode(r) === 'invalid_target', 'an archived business cannot be offered', msg(r));
  r = await dact(S1, cb.id, 'offers', { customerIds: [badName.id] }, true);
  check(r.status === 400 && ecode(r) === 'invalid_label', 'a business whose name the contract cannot carry is refused when offered, not dropped later', msg(r));
  r = await dact(S1, cb.id, 'offers', { customerIds: Array.from({ length: 501 }, () => offerA.id) }, true);
  check(r.status === 400, 'more than 500 in one selection is refused', msg(r));
  r = await dact(S1, cb.id, 'offers', { customerIds: [offerA.id, offerB.id] }, true);
  check(r.status === 200 && r.data.offered === 2 && r.data.added === 2, 'two businesses offered to hub B', msg(r));
  r = await hubReads(B, cb.c);
  const ids = (r.body.customers ?? []).map((x) => x.id).sort();
  check(r.status === 200 && JSON.stringify(ids) === JSON.stringify([offerA.id, offerB.id].sort()) && r.body.customers.every((x) => Object.keys(x).join() === 'id,label') && r.body.customers.some((x) => x.label === offerA.name),
    'populate: hub B reads exactly the selection, id and name only', msg(r));
  check(r.headers.get('cache-control') === 'no-store', 'the answer is not cacheable', String(r.headers.get('cache-control')));
  await prisma.customer.update({ where: { id: offerB.id }, data: { isActive: false } });
  r = await hubReads(B, cb.c);
  check(r.status === 200 && r.body.customers.length === 1 && r.body.customers[0].id === offerA.id, 'the selection is intersected on every request with the businesses this operator has now (a disabled one drops out)', msg(r));
  await prisma.customer.update({ where: { id: offerB.id }, data: { isActive: true } });
  r = await hubReads(C, cc.c);
  check(r.status === 400 && r.body.error === 'invalid_scope', 'hub C, granted nothing here, gets no token for the directory; another connection\'s selection is never served to it', msg(r));
  r = await B.api('GET', `${BASE}/v1/customer-directory`, { egress: '203.0.113.99' });
  check(r.status === 403 && r.body?.error?.code === 'source_not_authorised', 'an unknown source is refused before anything else', msg(r));
  const t = await B.token(cb.c, { scope: 'customers:discover' });
  r = await B.call('GET', `${BASE}/v1/customer-directory`, t.body.access_token, cb.c, { bearer: true });
  check(r.status === 401, 'a Bearer (not DPoP-bound) token is refused', msg(r));

  section('Importing into an empty installation (tenant 2: no businesses, no links)');
  C.offered = [{ id: 'org-c1', label: 'Fresh One' }, { id: 'org-c2', label: 'Fresh Two' }, { id: 'org-c3', label: 'Fresh Three' }];
  const c2 = await pair(S2, C, `Dir hub C for T2 ${sfx}`);
  check((await prisma.customer.count({ where: { tenantId: tenant2.id } })) === 0, 'tenant 2 starts with zero businesses');
  const tenants0 = await prisma.tenant.count();
  let x = await importWith(S2, c2.id, (rows) => rows.map((row) => ({ remoteId: row.remoteId, action: 'create' })));
  check(x.preview.status === 200 && x.preview.data.rows.every((row) => row.state === 'new' && row.proposed === 'skip' && row.confidence === 'none'), 'preview: three new rows, each proposed Skip, no local match', msg(x.preview));
  check(x.apply?.status === 200 && x.apply.data.created === 3, 'three businesses created in one reviewed batch', msg(x.apply ?? x.preview));
  const t2c = await prisma.customer.findMany({ where: { tenantId: tenant2.id }, orderBy: { name: 'asc' } });
  created.customers.push(...t2c.map((c) => c.id));
  check(t2c.length === 3 && (await prisma.connectCustomerLink.count({ where: { connectionId: c2.id } })) === 3 && (await prisma.tenant.count()) === tenants0,
    'tenant 2 now has three businesses, each linked once; no operator tenant was created');
  check((await prisma.connectTenantGrant.count({ where: { connectionId: c2.id } })) === 0 && (await prisma.membership.count({ where: { customerId: { in: t2c.map((c) => c.id) } } })) === 0,
    'an import grants nothing: no tenant grant, no person');
  r = await dir(S1, c2.id);
  check(r.status === 404, 'tenant 1\'s administrator does not see tenant 2\'s connection or its directory', msg(r));
  r = await dact(S1, c2.id, 'preview');
  check(r.status === 404, 'nor preview it', msg(r));

  section('Existing customers, identical names, link existing (rem0te as importer)');
  B.offered = [{ id: 'org-1', label: acme.name }, { id: 'org-2', label: 'Twin Co' }, { id: 'org-3', label: 'Twin Co' }, { id: 'org-4', label: 'Hub Only' }, { id: 'org-5', label: 'Concurrent' }];
  let p = await dact(S1, cb.id, 'preview');
  const row = (id) => p.data.rows.find((x) => x.remoteId === id);
  check(p.status === 200 && p.data.rows.length === 5 && p.data.rows.every((x) => x.proposed === 'skip'), 'preview of hub B: five rows, all at Skip', msg(p));
  check(row('org-1').confidence === 'name_only' && row('org-1').candidates.some((c) => c.id === acme.id) && row('org-1').conflicts.includes('same_name_local') && row('org-1').localId === null,
    'the hub\'s "Acme" and the local Acme share a name: a suggestion, unconfirmed, nothing linked', JSON.stringify(row('org-1')));
  x = await importWith(S1, cb.id, () => [{ remoteId: 'org-1', action: 'link', localId: acme.id }, { remoteId: 'org-2', action: 'create' }, { remoteId: 'org-3', action: 'create' }]);
  check(x.apply?.status === 200 && x.apply.data.linked === 1 && x.apply.data.created === 2, 'link the local Acme; create the two "Twin Co" customers', msg(x.apply ?? x.preview));
  const twins = await prisma.customer.findMany({ where: { tenantId: T1, name: 'Twin Co' } });
  created.customers.push(...twins.map((c) => c.id));
  check(twins.length === 2 && (await prisma.customer.count({ where: { id: twinLocal.id } })) === 1, 'identical names, different customers: two businesses, never merged with each other or with the local one');
  const lk1 = await prisma.connectCustomerLink.findFirst({ where: { connectionId: cb.id, remoteId: 'org-1' } });
  check(lk1?.customerId === acme.id && lk1.lastLabel === acme.name && lk1.authority === 'peer', 'the link: the local business the administrator named, its own name kept, the hub the name authority', JSON.stringify(lk1));

  section('Repeated and concurrent imports never duplicate');
  const before = await prisma.customer.count({ where: { tenantId: T1 } });
  r = await dact(S1, cb.id, 'apply', { previewId: x.preview.data.previewId, decisions: [{ remoteId: 'org-2', review: x.preview.data.rows.find((q) => q.remoteId === 'org-2').review, action: 'create' }] });
  check(r.status === 409 && ecode(r) === 'preview_stale', 'the same preview again: refused (used)', msg(r));
  const p2 = await dact(S1, cb.id, 'preview');
  r = await dact(S1, cb.id, 'apply', { previewId: p2.data.previewId, decisions: [{ remoteId: 'org-2', review: x.preview.data.rows.find((q) => q.remoteId === 'org-2').review, action: 'create' }] });
  check(r.status === 409 && ecode(r) === 'preview_stale' && (await prisma.customer.count({ where: { tenantId: T1 } })) === before, 'a retried decision on a fresh preview: stale (409), no second business', msg(r));
  check(p2.data.rows.filter((q) => ['org-1', 'org-2', 'org-3'].includes(q.remoteId)).every((q) => q.state === 'unchanged'), 'the linked rows are unchanged now');
  const pa = await dact(S1, cb.id, 'preview');
  const pb = await dact(S1b, cb.id, 'preview');
  const dec = (pp) => ({ previewId: pp.data.previewId, decisions: [{ remoteId: 'org-5', review: pp.data.rows.find((q) => q.remoteId === 'org-5').review, action: 'create' }] });
  const [ra, rb] = await Promise.all([dact(S1, cb.id, 'apply', dec(pa)), dact(S1b, cb.id, 'apply', dec(pb))]);
  const conc = await prisma.customer.findMany({ where: { tenantId: T1, name: 'Concurrent' } });
  created.customers.push(...conc.map((c) => c.id));
  check([ra.status, rb.status].sort().join() === '200,409' && conc.length === 1 && (await prisma.connectCustomerLink.count({ where: { connectionId: cb.id, remoteId: 'org-5' } })) === 1,
    'two concurrent imports of the same customer: one commits, the other is refused; one business, one link', `${msg(ra)} / ${msg(rb)}`);
  r = await dact(S1b, cb.id, 'apply', dec(pa));
  check(r.status === 409, 'a preview is used once, whichever session of its administrator sends it', msg(r));

  section('Database rollback: one stale decision, nothing written');
  const pr = await dact(S1, cb.id, 'preview');
  r = await dact(S1, cb.id, 'apply', { previewId: pr.data.previewId, decisions: [
    { remoteId: 'org-4', review: pr.data.rows.find((q) => q.remoteId === 'org-4').review, action: 'create' },
    { remoteId: 'org-1', review: 'f'.repeat(64), action: 'rename' },
  ] });
  check(r.status === 409 && (await prisma.customer.count({ where: { tenantId: T1, name: 'Hub Only' } })) === 0 && (await prisma.connectCustomerLink.count({ where: { connectionId: cb.id, remoteId: 'org-4' } })) === 0,
    'a batch with one stale decision rolls back entirely: the valid create in it is not written either', msg(r));
  r = await dact(S1, cb.id, 'apply', { previewId: pr.data.previewId, decisions: [{ remoteId: 'org-4', review: 'x', action: 'create' }] });
  check(r.status === 400, 'a malformed decision is refused before anything runs', msg(r));
  const pl = await dact(S1, cb.id, 'preview');
  r = await dact(S1, cb.id, 'apply', { previewId: pl.data.previewId, decisions: [{ remoteId: 'org-4', review: pl.data.rows.find((q) => q.remoteId === 'org-4').review, action: 'link', localId: acme.id }] });
  check(r.status === 409 && (await prisma.connectCustomerLink.count({ where: { connectionId: cb.id, customerId: acme.id } })) === 1, 'linking a business already linked on this connection is refused (links are unique)', msg(r));
  const pl2 = await dact(S1, cb.id, 'preview');
  r = await dact(S1, cb.id, 'apply', { previewId: pl2.data.previewId, decisions: [{ remoteId: 'org-4', review: pl2.data.rows.find((q) => q.remoteId === 'org-4').review, action: 'link', localId: (await prisma.customer.findFirst({ where: { tenantId: tenant2.id } })).id }] });
  check(r.status === 400 && ecode(r) === 'invalid_target', 'linking to another tenant\'s business is refused', msg(r));
  const dbGrant = await prisma.connectTenantGrant.create({ data: { id: randomUUID(), tenantId: T1, connectionId: cb.id, customerId: offerA.id, localRef: offerA.id, remoteTenant: 'org-x' } }).then(() => null, (e) => e);
  check(dbGrant && /customer link/.test(String(dbGrant.message)), 'the database refuses an active tenant grant with no link behind it', String(dbGrant?.message).slice(0, 160));

  section('The handover: link a business that was offered');
  B.offered.push({ id: 'org-6', label: offerA.name });
  x = await importWith(S1, cb.id, () => [{ remoteId: 'org-6', action: 'link', localId: offerA.id }]);
  check(x.apply?.status === 200 && x.apply.data.offersWithdrawn === 1, 'linking offered business A to the hub\'s org-6 withdraws its offer in the same change', msg(x.apply ?? x.preview));
  r = await hubReads(B, cb.c);
  check(r.status === 200 && !r.body.customers.some((q) => q.id === offerA.id), 'the hub no longer reads it from rem0te: one name authority, no loop', msg(r));
  r = await dact(S1, cb.id, 'offers', { customerIds: [offerA.id, offerB.id] }, true);
  check(r.status === 400 && ecode(r) === 'named_by_peer', 'a business the hub names cannot be offered back to it', msg(r));
  const dbOffer = await prisma.connectDirectoryOffer.create({ data: { connectionId: cb.id, customerId: offerA.id, tenantId: T1, createdById: admin1.id } }).then(() => null, (e) => e);
  check(dbOffer && /not offered back/.test(String(dbOffer.message)), 'and the database refuses it too', String(dbOffer?.message).slice(0, 160));

  section('Renames and conflicts');
  B.offered = B.offered.map((q) => (q.id === 'org-1' ? { ...q, label: 'Acme Group' } : q));
  p = await dact(S1, cb.id, 'preview');
  check(row('org-1').state === 'rename' && row('org-1').allowed.includes('rename') && row('org-1').proposed === 'skip', 'renamed at the hub: proposed as a rename to approve, starting at Skip', JSON.stringify(row('org-1')));
  check((await prisma.customer.findUnique({ where: { id: acme.id } })).name === acme.name, 'a preview changes nothing');
  r = await dact(S1, cb.id, 'apply', { previewId: p.data.previewId, decisions: [{ remoteId: 'org-1', review: row('org-1').review, action: 'rename' }] });
  check(r.status === 200 && r.data.renamed === 1 && (await prisma.customer.findUnique({ where: { id: acme.id } })).name === 'Acme Group', 'rename approved: the local business takes the hub\'s name', msg(r));
  await prisma.customer.update({ where: { id: acme.id }, data: { name: 'Acme Local Edit' } });
  B.offered = B.offered.map((q) => (q.id === 'org-1' ? { ...q, label: 'Acme Hub Edit' } : q));
  p = await dact(S1, cb.id, 'preview');
  check(row('org-1').state === 'conflict' && row('org-1').conflicts.includes('divergent_edit') && !row('org-1').allowed.includes('rename'), 'renamed on both sides: a conflict, never applied as a rename', JSON.stringify(row('org-1')));
  r = await dact(S1, cb.id, 'apply', { previewId: p.data.previewId, decisions: [{ remoteId: 'org-1', review: row('org-1').review, action: 'rename' }] });
  check(r.status === 409 && (await prisma.customer.findUnique({ where: { id: acme.id } })).name === 'Acme Local Edit', 'a rename decision on a conflict is refused; nothing changed', msg(r));
  p = await dact(S1, cb.id, 'preview');
  r = await dact(S1, cb.id, 'resolve', { remoteId: 'org-1', review: row('org-1').review, resolution: 'source' });
  check(r.status === 200 && (await prisma.customer.findUnique({ where: { id: acme.id } })).name === 'Acme Hub Edit', 'resolved in favour of the hub (the default authority)', msg(r));
  r = await dact(S1, cb.id, 'resolve', { remoteId: 'org-1', review: row('org-1').review, resolution: 'source' });
  check(r.status === 409, 'resolving the same conflict twice is stale', msg(r));

  // 0.287 (§294, connect.sync-conflict-resolution): conflicts are recorded, per field, and only a person resolves them.
  let rec = await prisma.connectSyncConflict.findMany({ where: { connectionId: cb.id, remoteId: 'org-1' } });
  check(rec.length === 1 && rec[0].status === 'resolved' && rec[0].resolution === 'take_remote' && rec[0].resolvedById === admin1.id && rec[0].field === 'name'
    && rec[0].localValue === 'Acme Local Edit' && rec[0].remoteValue === 'Acme Hub Edit' && rec[0].baseValue === 'Acme Group',
    'the preview recorded the conflict once (seen twice, touched, not duplicated): name, both values and the last synchronized one; resolved take_remote by a person', JSON.stringify(rec.map((x) => [x.status, x.resolution, x.localValue, x.remoteValue, x.baseValue])));
  const lkA = await prisma.connectCustomerLink.findFirst({ where: { connectionId: cb.id, remoteId: 'org-6' } });
  await prisma.customer.update({ where: { id: offerA.id }, data: { name: `Offer Alpha Here ${sfx}` } });
  B.offered = B.offered.map((q) => (q.id === 'org-6' ? { ...q, label: `Offer Alpha There ${sfx}` } : q));
  p = await dact(S1, cb.id, 'preview');
  r = await dir(S1, cb.id);
  const oc = r.data.conflicts.find((q) => q.remoteId === 'org-6');
  check(row('org-6').state === 'conflict' && oc && oc.field === 'name' && oc.localValue === `Offer Alpha Here ${sfx}` && oc.remoteValue === `Offer Alpha There ${sfx}` && oc.linkId === lkA.id && r.data.allowedActions.includes('resolve'),
    'a second conflict: listed on the directory page from the record (no preview needed), with both sides and a Resolve control', JSON.stringify(oc));
  await sleep(1500);
  check((await prisma.customer.findUnique({ where: { id: offerA.id } })).name === `Offer Alpha Here ${sfx}` && (await prisma.connectSyncConflict.count({ where: { connectionId: cb.id, remoteId: 'org-6', status: 'open' } })) === 1,
    'nothing resolves it by itself: the local name stands and the record stays open');
  r = await dact(S1, cb.id, 'resolve', { remoteId: 'org-6', review: oc.review, resolution: 'merge' });
  check(r.status === 400, 'only keep_local or take_remote', msg(r));
  r = await dact(S1, cb.id, 'resolve', { remoteId: 'org-6', review: oc.review, resolution: 'keep_local', field: 'password' });
  check(r.status === 400, 'only the name: no other field, never a credential', msg(r));
  r = await dact(S2, cb.id, 'resolve', { remoteId: 'org-6', review: oc.review, resolution: 'take_remote' });
  check(r.status === 404, 'another tenant cannot resolve it', msg(r));
  r = await dact(S1, cb.id, 'resolve', { remoteId: 'org-6', review: oc.review, resolution: 'keep_local', field: 'name' });
  rec = await prisma.connectSyncConflict.findMany({ where: { connectionId: cb.id, remoteId: 'org-6' } });
  check(r.status === 200 && r.data.resolution === 'keep_local' && (await prisma.customer.findUnique({ where: { id: offerA.id } })).name === `Offer Alpha Here ${sfx}`
    && (await prisma.connectCustomerLink.findUnique({ where: { id: lkA.id } })).lastLabel === `Offer Alpha Here ${sfx}` && rec.length === 1 && rec[0].status === 'resolved' && rec[0].resolution === 'keep_local' && rec[0].resolvedById === admin1.id,
    'keep_local: the local name stays and becomes the last synchronized one; the record says who chose which side', msg(r));
  p = await dact(S1, cb.id, 'preview');
  check(row('org-6').state === 'rename' && row('org-6').proposed === 'skip', 'afterwards the source\'s name is only a rename to approve or skip', JSON.stringify(row('org-6')));
  const dbConflict = await prisma.connectSyncConflict.create({ data: { id: randomUUID(), tenantId: T1, connectionId: cb.id, customerId: offerA.id, profile: 'customer-directory/1', field: 'apiToken', remoteId: 'org-6', review: 'a'.repeat(64) } }).then(() => null, (e) => e);
  const dbAuto = await prisma.connectSyncConflict.create({ data: { id: randomUUID(), tenantId: T1, connectionId: cb.id, customerId: offerA.id, profile: 'customer-directory/1', field: 'name', remoteId: 'org-x', review: 'b'.repeat(64), status: 'resolved', resolution: 'take_remote', resolvedAt: new Date() } }).then(() => null, (e) => e);
  check(dbConflict && dbAuto, 'the database refuses a conflict about any other field, and a resolution with no person', `${String(dbConflict?.message).slice(-80)} / ${String(dbAuto?.message).slice(-80)}`);
  B.offered = B.offered.map((q) => (q.id === 'org-6' ? { ...q, label: `Offer Alpha Here ${sfx}` } : q));

  section('The approved reverse direction (rem0te names a linked business)');
  const lk = await prisma.connectCustomerLink.findFirst({ where: { connectionId: cb.id, remoteId: 'org-1' } });
  r = await dact(S1, cb.id, 'authority', { linkId: lk.id, authority: 'local' });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'making rem0te the authority asks connect.pair', msg(r));
  r = await dact(S1, cb.id, 'authority', { linkId: lk.id, authority: 'local' }, true);
  check(r.status === 200 && r.data.changed === true, 'rem0te names Acme on this link now', msg(r));
  r = await hubReads(B, cb.c);
  check(r.body.customers.some((q) => q.id === acme.id && q.label === 'Acme Hub Edit'), 'and offers it, so the hub can read the name (reverse sync)', msg(r));
  B.offered = B.offered.map((q) => (q.id === 'org-1' ? { ...q, label: 'Hub Wants This' } : q));
  p = await dact(S1, cb.id, 'preview');
  check(row('org-1').conflicts.includes('local_authority') && !row('org-1').allowed.includes('rename'), 'the hub\'s rename of a business rem0te names is shown and never offered for applying', JSON.stringify(row('org-1')));
  r = await dact(S1, cb.id, 'authority', { linkId: lk.id, authority: 'peer' }, true);
  check(r.status === 200 && r.data.changed === true, 'the hub is the authority again', msg(r));
  r = await hubReads(B, cb.c);
  check(!r.body.customers.some((q) => q.id === acme.id), 'back to the hub as authority: the offer is withdrawn', msg(r));

  section('Never deleted because it is missing at the source');
  B.offered = B.offered.filter((q) => q.id !== 'org-2');
  p = await dact(S1, cb.id, 'preview');
  check(p.data.counts.missing === 1 && p.data.missing.some((m) => m.remoteId === 'org-2') && (await prisma.connectCustomerLink.count({ where: { connectionId: cb.id, remoteId: 'org-2' } })) === 1
    && (await prisma.customer.count({ where: { id: twins[0].id } })) === 1, 'org-2 no longer offered: counted as missing; the link and the business stay', JSON.stringify(p.data.counts));

  section('Multiple installations: the same remote id on another hub is another link');
  C.offered = [{ id: 'org-1', label: 'Acme at C' }];
  x = await importWith(S1, cc.id, () => [{ remoteId: 'org-1', action: 'link', localId: acme.id }]);
  const both = await prisma.connectCustomerLink.findMany({ where: { remoteId: 'org-1', tenantId: T1 } });
  check(x.apply?.status === 200 && both.length === 2 && new Set(both.map((l) => l.connectionId)).size === 2 && new Set(both.map((l) => l.linkKey)).size === 2,
    'hub C\'s org-1 links to Acme too: two links, two keys, keyed by connection and installation', msg(x.apply ?? x.preview));

  section('Contract violations from a hub change nothing');
  B.directoryBody = { customers: Array.from({ length: 501 }, (_, i) => ({ id: `z${i}`, label: `Z ${i}` })) };
  r = await dact(S1, cb.id, 'preview');
  check(r.status === 409 && ecode(r) === 'invalid_directory', 'more than 500 rows from the hub: refused, never truncated', msg(r));
  B.directoryBody = { customers: [{ id: 'dup', label: 'A' }, { id: 'dup', label: 'B' }] };
  r = await dact(S1, cb.id, 'preview');
  check(r.status === 409 && ecode(r) === 'invalid_directory', 'duplicate ids from the hub: refused', msg(r));
  B.directoryBody = null;

  section('Operational access: a separate, stepped-up approval on a link (the approved path)');
  const lk2 = await prisma.connectCustomerLink.findFirst({ where: { connectionId: cb.id, remoteId: 'org-3' } });
  r = await dact(S1, cb.id, 'grants', { linkId: lk2.id, outboundEvents: ['synthetic.widget.changed'] }, true);
  check(r.status === 400 && ecode(r) === 'route_not_negotiated', 'no grant for an event the connection cannot carry', msg(r));
  const row0 = await prisma.connectConnection.findUnique({ where: { id: cb.id } });
  // The synthetic test-only sync profile's extension cannot be negotiated by pairing (it is a test overlay): written here, as K2's suite does.
  await prisma.connectConnection.update({ where: { id: cb.id }, data: { negotiatedExtensions: { ...row0.negotiatedExtensions, 'rem0te-sync-test': 1 } } });
  r = await dact(S1, cb.id, 'grants', { linkId: lk2.id, inboundEvents: ['synthetic.widget.remote'], outboundEvents: ['synthetic.widget.changed'] });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'approving operational access asks connect.pair', msg(r));
  r = await dact(S1, cb.id, 'grants', { linkId: lk2.id, inboundEvents: ['synthetic.widget.remote'], outboundEvents: ['synthetic.widget.changed'] }, true);
  const g = await prisma.connectTenantGrant.findFirst({ where: { connectionId: cb.id, customerId: lk2.customerId } });
  check(r.status === 200 && g?.status === 'active' && g.remoteTenant === 'org-3' && g.localRef === lk2.customerId && g.inboundEvents.join() === 'synthetic.widget.remote' && g.outboundEvents.join() === 'synthetic.widget.changed',
    'the grant: the link\'s remote id, the business as local reference, the chosen events', JSON.stringify(g, (k, v) => (typeof v === 'bigint' ? Number(v) : v)));
  r = await conn(S1, cb.id);
  check(r.data.sync?.grants === 1 && r.data.allowedActions.includes('sync_now'), 'the sync engine sees it: one granted customer, Sync now offered', JSON.stringify(r.data?.sync?.grants));
  const ev = { ...B.envelope('synthetic.widget.remote', { tenant: 'org-3' }), data: { schema: 'synthetic.widget-1', asset_id: 'd1', revision: 1, name: 'From hub' } };
  await prisma.$executeRawUnsafe('CREATE TABLE IF NOT EXISTS connect_sync_test_widget (customer_id TEXT NOT NULL, object_id TEXT NOT NULL, name TEXT NOT NULL, state TEXT, note TEXT, origin TEXT, PRIMARY KEY (customer_id, object_id))');
  r = await B.event(ev, cb.c);
  check(r.status === 200 && r.body.status === 'applied', 'an event for the granted business is applied by the engine (events:publish granted through Permissions)', msg(r));
  r = await B.event({ ...B.envelope('synthetic.widget.remote', { tenant: 'org-2' }), data: { schema: 'synthetic.widget-1', asset_id: 'd2', revision: 1, name: 'No grant' } }, cb.c);
  check(r.status === 403 && ecode(r) === 'tenant_not_granted', 'a linked business with no grant receives nothing', msg(r));
  r = await dact(S1, cb.id, 'unlink', { linkId: lk2.id });
  check(r.status === 200 && r.data.grantsRevoked === 1 && (await prisma.connectTenantGrant.findUnique({ where: { id: g.id } })).status === 'revoked' && (await prisma.customer.count({ where: { id: lk2.customerId } })) === 1,
    'unlink revokes that business\'s grant in the same change; the business stays', msg(r));
  r = await B.event({ ...B.envelope('synthetic.widget.remote', { tenant: 'org-3' }), data: { schema: 'synthetic.widget-1', asset_id: 'd3', revision: 1, name: 'After unlink' } }, cb.c);
  check(r.status === 403 && ecode(r) === 'tenant_not_granted', 'and nothing more is accepted for it', msg(r));
  await prisma.$executeRawUnsafe('DROP TABLE IF EXISTS connect_sync_test_widget');

  section('Scheduled previews never apply');
  r = await dact(S1, cb.id, 'settings', { previewEveryHours: 5 });
  check(r.status === 400, 'only off, 6, 12, 24 or 168 hours', msg(r));
  r = await dact(S1, cb.id, 'settings', { previewEveryHours: 6 });
  check(r.status === 200 && r.data.previewEveryHours === 6, 'every 6 hours', msg(r));
  B.offered.push({ id: 'org-7', label: 'Scheduled New' });
  const n0 = await prisma.customer.count({ where: { tenantId: T1 } });
  const calls0 = B.directoryCalls;
  await prisma.connectDirectorySettings.update({ where: { connectionId: cb.id }, data: { nextPreviewAt: new Date(Date.now() - 1000) } });
  const st = await until(async () => { const s = await prisma.connectDirectorySettings.findUnique({ where: { connectionId: cb.id } }); return s?.lastPreviewAt ? s : null; }, 30_000);
  check(st?.lastPreview?.new >= 1 && B.directoryCalls > calls0 && (await prisma.customer.count({ where: { tenantId: T1 } })) === n0 && (await prisma.customer.count({ where: { name: 'Scheduled New' } })) === 0,
    'the scheduled preview read the hub and counted the new customer; nothing was created', JSON.stringify(st?.lastPreview));

  section('Offline recovery');
  await B.down();
  r = await dact(S1, cb.id, 'preview');
  check(r.status >= 400 && (await prisma.connectConnection.findUnique({ where: { id: cb.id } })).state === 'active', 'the hub offline: the preview fails, the connection and local work are untouched', msg(r));
  await B.up();
  r = await dact(S1, cb.id, 'preview');
  check(r.status === 200 && r.data.rows.some((q) => q.remoteId === 'org-7'), 'back online: the preview works again', msg(r));

  section('Asset links (K5 groundwork): suggested only on a strong identifier, linked only by a person');
  const mkEp = async (customerId, tag, serial) => { const e = await prisma.endpoint.create({ data: { tenantId: T1, customerId, name: `R11-${tag}-${sfx}`.toUpperCase(), hostname: `r11-${tag}.example.test`, serialNumber: serial, status: 'ACTIVE', accessMode: 'COMPANY_WIDE' } }); created.endpoints.push(e.id); return e; };
  const epA = await mkEp(acme.id, 'a', `SER-A-${sfx}`);
  const epB = await mkEp(acme.id, 'b', `SER-B-${sfx}`);
  const epT = await mkEp(twinLocal.id, 't', `SER-T-${sfx}`);
  const cbRow = await prisma.connectConnection.findUnique({ where: { id: cb.id } });
  r = await conn(S1, cb.id);
  check(r.data.assetLinks === null, 'with no asset link at all, nothing is drawn (nothing makes one before K5)', JSON.stringify(r.data?.assetLinks));
  const sug = (ep, customerId, hub) => prisma.$transaction((tx) => suggestAssetLink(tx, cbRow, customerId, { endpointId: ep.id, serialNumber: ep.serialNumber, hostname: ep.hostname, ips: ['10.9.9.9'] }, hub));
  check((await sug(epA, acme.id, { assetId: 'asset-1', hostname: epA.hostname, ips: ['10.9.9.9'] })) === null, 'the same host name and address: no suggestion');
  check((await sug(epA, acme.id, { assetId: 'asset-1', serialNumber: `OTHER-${sfx}`, hostname: epA.hostname })) === null, 'a disagreeing serial: no suggestion, whatever else matches');
  const s1 = await sug(epA, acme.id, { assetId: 'asset-1', serialNumber: epA.serialNumber.toLowerCase(), hostname: epA.hostname });
  const s2 = await sug(epB, acme.id, { assetId: 'asset-1', endpointRef: epB.id });
  const s3 = await sug(epA, acme.id, { assetId: 'asset-2', serialNumber: epA.serialNumber });
  check(s1 && JSON.stringify(s1.basis) === '["serial","hostname"]' && s2 && JSON.stringify(s2.basis) === '["endpoint_ref"]' && s3, 'a matching serial, or the hub naming the computer\'s id: a suggestion, with its basis', JSON.stringify([s1, s2]));
  check((await sug(epA, acme.id, { assetId: 'asset-1', serialNumber: epA.serialNumber })) === null, 'the same pair again: no second row');
  const twinLinked = await prisma.connectCustomerLink.count({ where: { connectionId: cb.id, customerId: twinLocal.id } });
  const sT = await sug(epT, twinLocal.id, { assetId: 'asset-t', serialNumber: epT.serialNumber }).then((x) => x, (e) => e);
  check(twinLinked > 0 ? !!sT : sT instanceof Error && /linked on that connection/.test(String(sT.message)), 'a business not linked on the connection gets no suggestion (the database refuses it)', String(sT?.message ?? JSON.stringify(sT)).slice(-100));
  const wrongBiz = await prisma.$transaction((tx) => suggestAssetLink(tx, cbRow, acme.id, { endpointId: epT.id, serialNumber: epT.serialNumber }, { assetId: 'asset-x', serialNumber: epT.serialNumber })).then(() => null, (e) => e);
  check(wrongBiz && /another business/.test(String(wrongBiz.message)), 'a computer of another business is refused by the database', String(wrongBiz?.message).slice(-100));
  const weak = await prisma.connectAssetLink.create({ data: { id: randomUUID(), tenantId: T1, connectionId: cb.id, customerId: acme.id, endpointId: epB.id, peerInstallation: cbRow.remoteInstallationId, remoteAssetId: 'asset-h', basis: ['hostname', 'ip'] } }).then(() => null, (e) => e);
  const noPerson = await prisma.connectAssetLink.create({ data: { id: randomUUID(), tenantId: T1, connectionId: cb.id, customerId: acme.id, endpointId: epB.id, peerInstallation: cbRow.remoteInstallationId, remoteAssetId: 'asset-p', basis: ['serial'], status: 'confirmed' } }).then(() => null, (e) => e);
  check(weak && noPerson, 'the database refuses a hostname-and-address basis, and a confirmed link with no person');
  r = await conn(S1, cb.id);
  check(r.data.assetLinks?.suggested === 3 && r.data.assetLinks.confirmed === 0, 'the connection page counts the suggestions', JSON.stringify(r.data?.assetLinks));
  r = await call('GET', `/admin/connect/connections/${cb.id}/asset-links`, { s: S2 });
  check(r.status === 404, 'another tenant sees none', msg(r));
  r = await call('GET', `/admin/connect/connections/${cb.id}/asset-links`, { s: S1 });
  const rowsA = r.data ?? [];
  check(r.status === 200 && rowsA.length === 3 && rowsA.every((x) => x.status === 'suggested' && x.allowed.includes('confirm') && x.allowed.includes('dismiss')), 'listed with Link and Dismiss', msg(r));
  const ad = (id, action, s = S1) => call('POST', `/admin/connect/connections/${cb.id}/asset-links/decide`, { s, body: { assetLinkId: id, action } });
  r = await ad(s1.id, 'confirm', S2);
  check(r.status === 404, 'another tenant cannot link it', msg(r));
  r = await ad(s1.id, 'confirm');
  const l1 = await prisma.connectAssetLink.findUnique({ where: { id: s1.id } });
  check(r.status === 200 && l1.status === 'confirmed' && l1.decidedById === admin1.id, 'a person links computer A to asset-1', msg(r));
  r = await ad(s2.id, 'confirm');
  check(r.status === 409 && (await prisma.connectAssetLink.findUnique({ where: { id: s2.id } })).status === 'suggested', 'asset-1 cannot be linked to a second computer (409, nothing changed)', msg(r));
  r = await ad(s3.id, 'confirm');
  check(r.status === 409, 'computer A cannot be linked to a second asset', msg(r));
  r = await ad(s2.id, 'dismiss');
  check(r.status === 200, 'the other suggestion is dismissed', msg(r));
  check((await sug(epB, acme.id, { assetId: 'asset-1', endpointRef: epB.id })) === null && (await prisma.connectAssetLink.findUnique({ where: { id: s2.id } })).status === 'dismissed', 'a dismissed suggestion is never suggested again');
  r = await ad(s2.id, 'confirm');
  check(r.status === 409, 'and cannot be confirmed afterwards', msg(r));
  r = await ad(s1.id, 'unlink');
  check(r.status === 200 && (await prisma.connectAssetLink.findUnique({ where: { id: s1.id } })).status === 'unlinked', 'unlinking keeps the row (history), status unlinked', msg(r));
  const aa = await prisma.activityLog.findMany({ where: { action: 'CONNECT_ASSET_LINK', resourceId: cb.id } });
  check(aa.length === 3 && aa.every((x) => x.actorId === admin1.id) && !JSON.stringify(aa.map((x) => x.metadata)).includes(epA.name) && !JSON.stringify(aa.map((x) => x.metadata)).includes(epA.serialNumber), 'every decision audited (CONNECT_ASSET_LINK) with ids, never a name or serial', JSON.stringify(aa.map((x) => x.metadata?.op)));
  check((await prisma.endpoint.count({ where: { id: { in: [epA.id, epB.id] } } })) === 2 && (await prisma.actionJob.count()) === jobs0, 'nothing on a computer changed');

  section('Revocation');
  r = await act(S1, cb.id, 'revoke');
  check(r.status === 200 && r.data.state === 'revoked', 'hub B revoked', msg(r));
  r = await dact(S1, cb.id, 'preview');
  check(r.status === 409, 'no import from a revoked connection', msg(r));
  r = await dact(S1, cb.id, 'offers', { customerIds: [offerB.id] }, true);
  check(r.status === 409, 'no offer on a revoked connection', msg(r));
  r = await B.token(cb.c, { scope: 'customers:discover' });
  check(r.status === 401 || r.status === 403, 'the hub gets no token and reads nothing', msg(r));
  check((await prisma.connectCustomerLink.count({ where: { connectionId: cb.id } })) >= 4, 'the links and their history are kept (revocation deletes no local history)');
  check((await prisma.connectAssetLink.count({ where: { connectionId: cb.id } })) === 3 && (await prisma.connectSyncConflict.count({ where: { connectionId: cb.id } })) >= 2 && (await prisma.endpoint.count({ where: { id: { in: created.endpoints } } })) === 3,
    '0.287 (§294): and so are the asset links, the conflict records and every computer');
  r = await dir(S1, cb.id);
  check(r.status === 200 && r.data && !r.data.allowedActions.includes('preview') && !r.data.allowedActions.includes('offer') && r.data.links.length >= 4, 'the directory page still shows the links, with no control that cannot work', JSON.stringify(r.data?.allowedActions));

  section('Audit, compatibility, nothing on a device');
  const rows = await prisma.activityLog.findMany({ where: { action: 'CONNECT_DIRECTORY', tenantId: T1 }, select: { metadata: true, actorId: true } });
  const ops = new Set(rows.map((a) => a.metadata?.op));
  check(['customer_created', 'customer_linked', 'customer_renamed', 'conflict_resolved', 'offer_changed', 'authority_changed', 'grant_approved', 'unlinked', 'permissions_changed', 'import_applied', 'directory_served', 'preview_settings_changed'].every((o) => ops.has(o)),
    'every link, unlink and approval is on the sealed audit log', [...ops].join(','));
  const text = JSON.stringify(rows);
  check(NAMES.every((n) => !text.includes(n)), 'no audit row carries a company name (ids and counts only)');
  const bc = await prisma.activityLog.findMany({ where: { action: 'BUSINESS_CREATED', customerId: { in: twins.map((q) => q.id) } }, select: { metadata: true } });
  check(bc.length === 2 && bc.every((a) => a.metadata?.source === 'agit8or_connect' && !JSON.stringify(a.metadata).includes('Twin')), 'each created business has its BUSINESS_CREATED row, with the source and no name');
  check((await prisma.actionJob.count()) === jobs0 && (await prisma.psaConnector.count()) === legacy0, 'no action job, and the existing integrations untouched');
  check((await prisma.connectTenantGrant.count()) - tg0 === 1, 'exactly one tenant grant was ever made in this run: the one approved on a link');
  const log = api.log;
  check(!log.includes(MASTER) && !/[\w-]{20,}\.[\w-]{20,}\.[\w-]{20,}/.test(log), 'the API log carries no key or token');
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e).slice(0, 2000));
  console.error(e);
  console.error(api?.log?.slice(-4000) ?? '');
} finally {
  if (api && api.exitCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); });
  await Promise.all([B.close().catch(() => {}), C.close().catch(() => {}), N.close().catch(() => {})]);
  try {
    await prisma.connectConnection.deleteMany({ where: { tenantId: { in: [T1, ...created.tenants] }, name: { contains: sfx } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }).catch(() => {});
    await prisma.customer.deleteMany({ where: { id: { in: created.customers } } }).catch(() => {});
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
    await prisma.role.deleteMany({ where: { id: { in: created.roles } } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } }).catch(() => {});
  } catch (e) { console.error('cleanup:', String(e)); }
  rmSync(tmp, { recursive: true, force: true });
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
