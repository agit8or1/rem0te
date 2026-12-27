#!/usr/bin/env node
/**
 * End-to-end proof of Agit8or Connect rem0te-clientst0r/1 (0.274, §277, K4)
 * over the real routes, the real monitoring sweep and a scratch database,
 * against a synthetic loopback hub built from the vendored SDK
 * (scripts/lib/connect-peer.mjs), with ticket-rmm-v1 configured beside it
 * (a loopback peer file; its events are stored, never pushed anywhere):
 *
 *   - negotiation: rem0te-clientst0r/1 advertised and negotiated with a hub
 *     that offers it; a hub that does not gets no Alerts and tickets section;
 *   - the capabilities answer reports this connection's tenant grants only;
 *   - the default is ticket-rmm-v1, unchanged: an offline alert of a business
 *     mapped there is raised over ticket-rmm-v1 and nothing goes over Connect;
 *   - the per-business switch: explicit, stepped up (connect.pair), audited,
 *     refused without a grant carrying alert.raised, refused twice, refused to
 *     another tenant; then a new offline alert goes over Connect and never
 *     over ticket-rmm-v1; an alert raised before the switch stays on
 *     ticket-rmm-v1 for its whole life (its update never goes over Connect);
 *     a kind the contract does not carry stays on ticket-rmm-v1;
 *   - a maintenance window holds alert.raised on Connect as on ticket-rmm-v1
 *     (§17), and it is sent when the window ends;
 *   - clientst0r.ticket.status: correlated by incident id within the granted
 *     business only; a link and a history line; acknowledged, resolved and
 *     closed never acknowledge or resolve the alert, never change the computer
 *     and never make its health "online"; duplicates and stale revisions are
 *     no-ops; ungranted tenants are refused; unknown fields (an "action", a
 *     "password") are dropped and no action job appears;
 *   - alert.resolved over Connect when the alert is resolved here; device
 *     health on its schedule, an unchanged state never re-sent;
 *   - the endpoint, business and alert views show the linked tickets;
 *   - back to ticket-rmm-v1: new alerts go there, an alert already on
 *     Connect finishes there; a revoked grant falls back to ticket-rmm-v1;
 *   - no envelope ever carries a name, address, password, secret or token;
 *   - standalone: with Connect off nothing is drawn and alerts go to
 *     ticket-rmm-v1 (an alert already on Connect is never re-sent there).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-connect-tickets.mjs
 *
 * Self-starting: its own API process from dist/ on CONNECT_TICKETS_API_PORT
 * (5203). No live ClientSt0r, nothing beyond loopback.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, execFileSync } from 'node:child_process';
import { generateKeyPairSync, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import http from 'node:http';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SyntheticPeer, loadSdk } from './lib/connect-peer.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.CONNECT_TICKETS_API_PORT ?? 5203);
if ([3000, 3001, 4000, 4001, 443, 5060, 5061, 5071, 5093, 5187, 5188, 5197].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const BASE = 'https://rem0te.test/api/v1/connect';
const MASTER = randomBytes(32).toString('hex');
const sfx = randomBytes(3).toString('hex');
const PW = 'connect-tickets-e2e-password-123456';
const prisma = new PrismaClient();
const sdk = loadSdk(dist);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (v) => JSON.stringify(v, (k, x) => (typeof x === 'bigint' ? String(x) : x));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (n) => randomBytes(n).toString('hex');
const ecode = (r) => r.body?.error?.code ?? r.body?.error ?? r.body?.code ?? r.body?.message?.code;
const msg = (r) => `HTTP ${r.status} ${String(ecode(r) ?? '').replace(/[^A-Za-z_]/g, '')} ${J(r.body).slice(0, 300)}`;
async function until(fn, ms = 40_000, every = 300) { const end = Date.now() + ms; let v; while (Date.now() < end) { v = await fn(); if (v) return v; await sleep(every); } return v; }

// ── test PKI and the ticket-rmm-v1 peer file (loopback, never contacted by the API process) ──
const tmp = mkdtempSync(path.join(tmpdir(), 'connect-tickets-e2e-'));
const ossl = (...a) => execFileSync('openssl', a, { cwd: tmp, stdio: ['ignore', 'pipe', 'pipe'] });
// Keep the public test root in memory. Only the local issuer needs a PEM file.
const testRoot = new X509Certificate(ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-addext', 'basicConstraints=critical,CA:TRUE', '-days', '2', '-subj', '/CN=connect-tickets-e2e test CA'));
if (!testRoot.ca || !testRoot.verify(testRoot.publicKey)) throw new Error('Invalid test root');
const CA = testRoot.toString();
writeFileSync(path.join(tmp, 'ca.pem'), CA, { flag: 'wx', mode: 0o600 });
writeFileSync(path.join(tmp, 'leaf.ext'), 'subjectAltName=DNS:hub-b.test,DNS:hub-n.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=hub-b.test');
ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'leaf.ext');
check(!CA.includes('PRIVATE KEY') && new X509Certificate(CA).raw.equals(testRoot.raw), 'only the generated public CA is sent to the API');
const pki = { cert: readFileSync(path.join(tmp, 'leaf.pem'), 'utf8'), key: readFileSync(path.join(tmp, 'leaf.key'), 'utf8'), ca: CA };
const legacyHits = [];
const legacyStub = http.createServer((req, res) => { legacyHits.push(req.url); res.writeHead(204).end(); });
await new Promise((r) => legacyStub.listen(0, '127.0.0.1', r));
const LEGACY = 'clientst0r-lab';
const kp = () => generateKeyPairSync('ed25519');
const spki = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const self = kp();
writeFileSync(path.join(tmp, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const peersFile = path.join(tmp, 'peers.json');
writeFileSync(peersFile, J({
  self: { keyId: 'rem0te-k4-1', privateKeyFile: path.join(tmp, 'self.pem') },
  peers: [{ id: LEGACY, audience: 'rem0te:lab', peerAudience: 'clientst0r:lab', requestKeys: [{ kid: 'req-1', publicKeyPem: spki(kp().publicKey) }], delegationKeys: [{ kid: 'del-1', publicKeyPem: spki(kp().publicKey) }],
    inferenceUrl: `http://127.0.0.1:${legacyStub.address().port}/api/integration/v1/inference`, eventsUrl: `http://127.0.0.1:${legacyStub.address().port}/api/integration/v1/events`, modelProfiles: ['triage-fast'] }],
}));

class Hub extends SyntheticPeer {
  constructor(o) {
    super(o);
    const want = ['connection:read', 'customers:discover', 'events:publish'];
    this.grantToApi = want;
    this.requested = want;
  }
}
const peerOpts = { sdk, apiOrigin: `http://127.0.0.1:${PORT}`, apiPublicBase: BASE, ...pki, quickConnect: false };
const B = new Hub({ ...peerOpts, host: 'hub-b.test', egress: '203.0.113.21/32', directory: true, clientst0r: true });
const N = new Hub({ ...peerOpts, host: 'hub-n.test', egress: '203.0.113.61/32', directory: true, clientst0r: false });

let api = null;
async function startApi(connect = true) {
  const env = {
    ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32), ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32),
    TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2', VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
    MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', MONITOR_OFFLINE_HOLD_SECONDS: '1',
    CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off',
    SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', INTEGRATION_REQUEST_SWEEP: 'off', INTEGRATION_PEERS_FILE: peersFile,
    ...(connect ? {
      AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: MASTER, CONNECT_PUBLIC_BASE: BASE, CONNECT_EGRESS: '198.51.100.5/32', CONNECT_SOURCE_ALLOW: '203.0.113.0/24',
      CONNECT_DISPLAY_NAME: 'Rem0te tickets scratch', CONNECT_SYNC_TEST_FAST: 'on', CONNECT_SYNC_SWEEP: 'on',
      CONNECT_TEST_RESOLVE: J({ 'hub-b.test': ['203.0.113.21'], 'hub-n.test': ['203.0.113.61'] }),
      CONNECT_TEST_DIAL: J({ '203.0.113.21': `127.0.0.1:${B.port}`, '203.0.113.61': `127.0.0.1:${N.port}` }),
    } : { AGIT8OR_CONNECT: 'off' }),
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
async function stopApi() {
  if (!api || api.exitCode !== null) return;
  const done = new Promise((r) => api.once('exit', r));
  api.kill('SIGTERM');
  await Promise.race([done, sleep(10_000)]);
  if (api.exitCode === null) api.kill('SIGKILL');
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
const dact = (s, id, action, body = {}, fresh = false) => call('POST', `/admin/connect/connections/${id}/customers/${action}`, { s, body, fresh });
const alerts = (s, id) => call('GET', `/admin/connect/connections/${id}/alerts`, { s });
// 0.295 (§302, P31): `ack` sends the acknowledgement a switch needs when ticket-rmm-v1 also maps the business.
const route = (s, id, how, customerId, fresh = false, ack = false) => call('POST', `/admin/connect/connections/${id}/alerts/${how}`, { s, body: { customerId, ...(ack ? { acknowledgeTicketRmmPairing: true } : {}) }, fresh });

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
  if (r.data?.connection?.state !== 'active') throw new Error(`activate ${name}: ${J(r.data?.steps?.filter((x) => x.status === 'fail'))}`);
  await peer.readApiDiscovery();
  return { id, c: peer.current };
}
async function linkExisting(S, id, remoteId, localId) {
  const p = await dact(S, id, 'preview');
  if (p.status !== 200) throw new Error(`preview: ${msg(p)}`);
  const row = p.data.rows.find((x) => x.remoteId === remoteId);
  const a = await dact(S, id, 'apply', { previewId: p.data.previewId, decisions: [{ remoteId, action: 'link', localId, review: row.review }] });
  if (a.status !== 200) throw new Error(`apply: ${msg(a)}`);
  return prisma.connectCustomerLink.findFirst({ where: { connectionId: id, remoteId } });
}

const created = { users: [], tenants: [], roles: [], customers: [], endpoints: [] };
let T1 = '';
let admin1 = null;

async function mkEndpoint(customerId, tag, online = false) {
  const e = await prisma.endpoint.create({ data: {
    tenantId: T1, customerId, name: `K4-${tag}-${sfx}`.toUpperCase(), hostname: `k4-${tag}-${sfx}.example.test`, osVersion: 'Windows 11 Pro', platform: 'Windows',
    status: 'ACTIVE', isOnline: online, isManaged: true, lastSeenAt: new Date(Date.now() - (online ? 0 : 3_600_000)), accessMode: 'COMPANY_WIDE',
  } });
  created.endpoints.push(e.id);
  return e;
}
const openAlert = (endpointId) => until(async () => prisma.monitorAlert.findFirst({ where: { endpointId, state: { not: 'RESOLVED' } } }), 20_000);
const legacyEvents = (alertId) => prisma.integrationAlertEvent.findMany({ where: { alertId }, orderBy: { sequence: 'asc' } });
const hubEnv = (type, alertId) => B.envelopes.filter((e) => e.type === type && e.data?.incident_id === alertId);

async function all() {
  await Promise.all([B.listen(), N.listen()]);
  const tenant1 = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  if (!tenant1) throw new Error('seed the scratch database first (prisma db seed)');
  T1 = tenant1.id;
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  admin1 = await prisma.user.create({ data: { email: `k4-a1-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Ada', lastName: 'One', status: 'ACTIVE', isPlatformAdmin: true } });
  const tenant2 = await prisma.tenant.create({ data: { name: `K4 T2 ${sfx}`, slug: `k4-t2-${sfx}` } });
  const role2 = await prisma.role.create({ data: { tenantId: tenant2.id, name: 'Platform Admin', type: 'PLATFORM_ADMIN', isSystem: true } });
  const admin2 = await prisma.user.create({ data: { email: `k4-a2-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Bo', lastName: 'Two', status: 'ACTIVE', isPlatformAdmin: true } });
  await prisma.membership.create({ data: { userId: admin2.id, tenantId: tenant2.id, roleId: role2.id, isActive: true } });
  created.users.push(admin1.id, admin2.id); created.tenants.push(tenant2.id); created.roles.push(role2.id);
  await prisma.confirmPolicy.deleteMany({ where: { key: 'connect.pair' } });
  const mk = async (name) => { const c = await prisma.customer.create({ data: { tenantId: T1, name } }); created.customers.push(c.id); return c; };
  const X = await mk(`K4 Acme ${sfx}`);
  const Y = await mk(`K4 Other ${sfx}`);
  const Z = await mk(`K4 NoGrant ${sfx}`);
  // Monitoring: an offline monitor on X, Y and Z, and ClientSt0r ticketing on, at every severity.
  for (const c of [X, Y, Z]) {
    await prisma.monitorRule.create({ data: { scopeKey: `b:${c.id}`, customerId: c.id, key: `k4-offline-${sfx}`, kind: 'OFFLINE', name: 'Offline (K4)', severity: 'CRITICAL', params: { minutes: 5 }, createdById: admin1.id } });
    // A live (heartbeat) monitor, so a CPU alert seeded below stays valid for the sweep.
    await prisma.monitorRule.create({ data: { scopeKey: `b:${c.id}`, customerId: c.id, key: `k4-cpu-${sfx}`, kind: 'CPU_HIGH', name: 'CPU high (K4)', severity: 'WARNING', params: { percent: 95, samples: 5 }, createdById: admin1.id } });
    await prisma.monitorNotifyPolicy.create({ data: { scopeKey: `b:${c.id}`, customerId: c.id, levels: [], ticketing: { enabled: true, minSeverity: 'INFO' }, updatedById: admin1.id } });
    // ticket-rmm-v1 maps every one of them (the legacy integration, configured beside Connect).
    await prisma.integrationOrgMapping.create({ data: { peerId: LEGACY, externalOrgId: `legacy-${c.id.slice(-8)}`, customerId: c.id, tenantId: T1, createdById: admin1.id } });
  }
  const jobs0 = await prisma.actionJob.count();
  await startApi(true);
  const S1 = await signIn(admin1.email);
  const S2 = await signIn(admin2.email);

  section('Negotiation: rem0te-clientst0r/1 with a hub that offers it, nothing drawn with one that does not');
  const cb = await pair(S1, B, `K4 hub B ${sfx}`, ['connection:read', 'customers:discover', 'events:publish']);
  const cn = await pair(S1, N, `K4 hub N ${sfx}`);
  check(B.apiDoc.extensions['rem0te-clientst0r'] === 1, 'rem0te\'s discovery advertises rem0te-clientst0r/1', J(B.apiDoc.extensions));
  let r = await conn(S1, cb.id);
  check(r.status === 200 && r.data.negotiatedExtensions['rem0te-clientst0r'] === 1 && r.data.tickets?.negotiated === true && r.data.tickets.canSend === true && r.data.tickets.canReceive === true,
    'negotiated with hub B: the connection page gets an Alerts and tickets section that can send and receive', J(r.data?.tickets));
  r = await conn(S1, cn.id);
  check(r.status === 200 && r.data.tickets === null && !('rem0te-clientst0r' in r.data.negotiatedExtensions), 'hub N did not offer it: no section (nothing drawn that cannot work)', J(r.data?.tickets));
  r = await alerts(S1, cn.id);
  check(r.status === 200 && r.data === null, 'and its alerts route answers null', msg(r));
  r = await alerts(S2, cb.id);
  check(r.status === 404, 'another tenant\'s administrator does not see this connection\'s alerts', msg(r));

  section('Link and operational access (K3\'s approved path)');
  B.offered = [{ id: 'org-x', label: X.name }, { id: 'org-y', label: Y.name }, { id: 'org-z', label: Z.name }];
  const lx = await linkExisting(S1, cb.id, 'org-x', X.id);
  const ly = await linkExisting(S1, cb.id, 'org-y', Y.id);
  const lz = await linkExisting(S1, cb.id, 'org-z', Z.id);
  const ALL_OUT = ['alert.raised', 'alert.resolved', 'alert.updated', 'rem0te.device.health'];
  r = await dact(S1, cb.id, 'grants', { linkId: lx.id, inboundEvents: ['clientst0r.ticket.status'], outboundEvents: ALL_OUT }, true);
  check(r.status === 200 && r.data.outboundEvents.join() === ALL_OUT.join() && r.data.inboundEvents.join() === 'clientst0r.ticket.status', 'X: alerts and health out, ticket status in, approved (connect.pair)', msg(r));
  r = await dact(S1, cb.id, 'grants', { linkId: ly.id, inboundEvents: ['clientst0r.ticket.status'], outboundEvents: ['rem0te.device.health'] }, true);
  check(r.status === 200, 'Y: device health and ticket status only (no alerts)', msg(r));

  section('Capabilities report this connection\'s tenant grants (PROTOCOL.md §10)');
  let tk = await B.token(cb.c, { scope: 'connection:read' });
  r = await B.call('GET', `${BASE}/v1/capabilities`, tk.body.access_token, cb.c);
  const tg = (r.body?.tenant_grants ?? []).map((g) => `${g.remote_tenant}>${g.local_tenant}:${g.scopes.join('+')}`).sort().join();
  check(r.status === 200 && tg === `org-x>${X.id}:events:publish,org-y>${Y.id}:events:publish` && r.body.events.includes('clientst0r.ticket.status'),
    'tenant_grants: X and Y with events:publish, from this host\'s point of view; Z (no grant) absent; ticket status among the events', J(r.body));
  tk = await N.token(cn.c, { scope: 'connection:read' });
  r = await N.call('GET', `${BASE}/v1/capabilities`, tk.body.access_token, cn.c);
  check(r.status === 200 && Array.isArray(r.body.tenant_grants) && r.body.tenant_grants.length === 0, 'hub N sees none of hub B\'s grants', J(r.body));

  section('Default: ticket-rmm-v1, unchanged');
  const e1 = await mkEndpoint(X.id, 'e1');
  const a1 = await openAlert(e1.id);
  check(!!a1 && a1.kind === 'OFFLINE', 'the sweep raised an offline alert on X', J(a1?.kind));
  const l1 = await until(async () => { const ev = await legacyEvents(a1.id); return ev.some((x) => x.type === 'alert.raised') ? ev : null; });
  check(!!l1 && l1.filter((x) => x.type === 'alert.raised').length === 1, 'raised over ticket-rmm-v1 (one signed, sequenced event for the mapped organization)', J(l1?.map((x) => x.type)));
  await sleep(2500);
  check(hubEnv('alert.raised', a1.id).length === 0 && !(await prisma.connectSyncSource.findFirst({ where: { objectId: a1.id } })), 'nothing went over Agit8or Connect for it: no business was switched');
  r = await alerts(S1, cb.id);
  const rowX = r.data?.businesses?.find((b) => b.customerId === X.id);
  const rowZ = r.data?.businesses?.find((b) => b.customerId === Z.id);
  check(r.status === 200 && rowX?.route === 'legacy' && rowX.legacyMappings === 1 && rowX.canSwitch === true && rowZ?.canSwitch === false && rowZ.reasons.includes('no_grant'),
    'Alerts and tickets: X on ticket-rmm-v1 (mapped there) and switchable; Z not switchable without a grant', J(r.data?.businesses));

  section('The switch: explicit, stepped up, audited');
  r = await route(S1, cb.id, 'switch', X.id);
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'switching asks connect.pair', msg(r));
  r = await route(S1, cb.id, 'switch', Z.id, true);
  check(r.status === 409 && ecode(r) === 'grant_required', 'refused for a business without operational access carrying alert.raised', msg(r));
  r = await route(S1, cb.id, 'switch', Y.id, true);
  check(r.status === 409 && ecode(r) === 'grant_required', 'refused for a business whose grant carries no alerts', msg(r));
  r = await route(S2, cb.id, 'switch', X.id, true);
  check(r.status === 404, 'another tenant\'s administrator cannot switch it', msg(r));
  // 0.295 (§302, P31): X is also mapped over ticket-rmm-v1, so ClientSt0r may suppress its Connect tickets; the switch needs an acknowledgement.
  r = await route(S1, cb.id, 'switch', X.id, true);
  check(r.status === 409 && ecode(r) === 'acknowledgement_required' && /ticket-rmm-v1 is also paired/.test(msg(r)), 'P31: with ticket-rmm-v1 also paired, the switch is refused until acknowledged', msg(r));
  check(!(await prisma.connectAlertRoute.findUnique({ where: { customerId: X.id } })) && (await prisma.activityLog.count({ where: { action: 'CONNECT_ALERT_ROUTE', resourceId: cb.id } })) === 0, 'P31: nothing switched and nothing audited by the refusal');
  r = await call('POST', `/admin/connect/connections/${cb.id}/alerts/switch`, { s: S1, body: { customerId: X.id, acknowledgeTicketRmmPairing: 'yes' }, fresh: true });
  // 0.299.2 (§229): the field is @StrictBoolean(), so a string is now refused at validation (400) before the
  // acknowledgement rule is reached. Require that validation error and an unchanged route.
  const notAck = (x) => x.status === 400 && /acknowledgeTicketRmmPairing must be a boolean/.test(msg(x));
  check(notAck(r), 'P31: only the JSON value true acknowledges ("yes" does not, whatever the validation pipe converts)', msg(r));
  r = await call('POST', `/admin/connect/connections/${cb.id}/alerts/switch`, { s: S1, body: { customerId: X.id, acknowledgeTicketRmmPairing: 'false' }, fresh: true });
  check(notAck(r), 'P31: nor "false"', msg(r));
  check(!(await prisma.connectAlertRoute.findUnique({ where: { customerId: X.id } })), 'P31: neither string switched anything');
  r = await route(S1, cb.id, 'switch', X.id, true, true);
  check(r.status === 200 && r.data.route === 'connect' && r.data.legacyMappings === 1, 'X switched to Agit8or Connect, acknowledged', msg(r));
  r = await route(S1, cb.id, 'switch', X.id, true, true);
  check(r.status === 409 && ecode(r) === 'already_switched', 'switching twice is refused', msg(r));
  const au = await prisma.activityLog.findMany({ where: { action: 'CONNECT_ALERT_ROUTE', resourceId: cb.id } });
  check(au.length === 1 && au[0].actorId === admin1.id && au[0].metadata.op === 'switched_to_connect' && au[0].metadata.customer_id === X.id && au[0].metadata.acknowledged_ticket_rmm_pairing === true && !J(au[0].metadata).includes(X.name),
    'one CONNECT_ALERT_ROUTE audit row: who, which business, the acknowledgement, no company name', J(au.map((x) => x.metadata)));

  section('After the switch: one path per alert');
  const e2 = await mkEndpoint(X.id, 'e2');
  const a2 = await openAlert(e2.id);
  const h2 = await until(() => hubEnv('alert.raised', a2.id)[0]);
  check(!!h2 && h2.tenant === X.id && h2.data.schema === 'rem0te.alert/1' && h2.data.asset_id === e2.id && h2.data.condition === 'device_offline' && h2.data.severity === 'critical' && h2.data.revision === 1,
    'a new offline alert on X reached the hub over Agit8or Connect: tenant = the business id, incident = the alert id, device_offline', J(h2));
  check(J(Object.keys(h2?.data ?? {}).sort()) === '["asset_id","condition","incident_id","observed_at","revision","schema","severity"]', 'exactly the contract\'s fields (no name, no title, no address)');
  await sleep(2500);
  check((await legacyEvents(a2.id)).length === 0, 'and never over ticket-rmm-v1 (no event stored for the mapped organization)');
  check((await prisma.monitorAlertEvent.count({ where: { alertId: a2.id, type: 'ticket_event' } })) >= 1, 'the alert\'s history says it went over Agit8or Connect');
  r = await call('POST', `/monitoring/alerts/${a1.id}/acknowledge`, { s: S1, body: { note: 'k4' } });
  check(r.status === 200 || r.status === 201, 'the pre-switch alert is acknowledged', msg(r));
  const l1b = await until(async () => { const ev = await legacyEvents(a1.id); return ev.some((x) => x.type === 'alert.updated') ? ev : null; }, 15_000);
  await sleep(1500);
  check(!!l1b && hubEnv('alert.updated', a1.id).length === 0 && hubEnv('alert.raised', a1.id).length === 0,
    'an alert raised before the switch stays on ticket-rmm-v1 for its whole life: its update went there and not to the hub', J(l1b?.map((x) => x.type)));

  section('A maintenance window holds alert.raised on Connect (§17); containment is not involved');
  const until8 = new Date(Date.now() + 9000);
  const sup = await prisma.monitorSuppression.create({ data: { scopeKey: `b:${X.id}`, customerId: X.id, ruleKeys: [], reason: 'K4 window', startsAt: new Date(Date.now() - 60_000), endsAt: until8, createdById: admin1.id } });
  const pauses0 = await prisma.containmentPause.count().catch(() => null);
  const e3 = await mkEndpoint(X.id, 'e3');
  const a3 = await openAlert(e3.id);
  const held = await until(async () => (await prisma.monitorAlert.findUnique({ where: { id: a3.id } }))?.suppressed, 15_000);
  check(held === true && hubEnv('alert.raised', a3.id).length === 0 && (await legacyEvents(a3.id)).length === 0, 'inside the window: shown here, suppressed, sent on neither path');
  const h3 = await until(() => hubEnv('alert.raised', a3.id)[0], 40_000);
  check(!!h3 && Date.now() >= until8.getTime() && (await legacyEvents(a3.id)).length === 0, 'when the window ends it is raised over Agit8or Connect (and still not over ticket-rmm-v1)');
  check(pauses0 === null || (await prisma.containmentPause.count()) === pauses0, 'no containment pause was set or lifted');
  await prisma.monitorSuppression.delete({ where: { id: sup.id } });

  section('A kind rem0te-clientst0r/1 does not carry stays on ticket-rmm-v1');
  const now = new Date();
  const cpu = await prisma.monitorAlert.create({ data: { tenantId: T1, customerId: X.id, endpointId: e1.id, ruleKey: `k4-cpu-${sfx}`, kind: 'CPU_HIGH', dedupKey: `k4-cpu-${sfx}:${e1.id}`, severity: 'WARNING', title: 'CPU high (K4)', detail: {}, firstSeenAt: now, lastSeenAt: now, notifyFrom: now, nextCheckAt: now } });
  const lc = await until(async () => { const ev = await legacyEvents(cpu.id); return ev.some((x) => x.type === 'alert.raised') ? ev : null; }, 20_000);
  await sleep(1500);
  check(!!lc && hubEnv('alert.raised', cpu.id).length === 0, 'a CPU alert of a switched business: raised over ticket-rmm-v1, never over Connect', J(lc?.map((x) => x.type)));

  section('Ticket status from the hub: a view, never a decision');
  const tenv = (incident, state, rev, o = {}) => ({ ...B.envelope('clientst0r.ticket.status', { tenant: 'org-x' }), data: { schema: 'msp.ticket/1', revision: rev, observed_at: Math.floor(Date.now() / 1000), incident_id: incident, ticket_id: 'T-1024', state, ...(o.extra ?? {}) }, ...(o.env ?? {}) });
  const ev1 = tenv(a2.id, 'acknowledged', 1, { extra: { action: 'reboot', script: 'shutdown /r', password: 'hunter2-secret' } });
  r = await B.event(ev1);
  check(r.status === 200 || r.status === 202, 'ticket status acknowledged received (unknown fields dropped by the receiver)', msg(r));
  let link = await prisma.connectTicketLink.findFirst({ where: { connectionId: cb.id, incidentId: a2.id } });
  let a2now = await prisma.monitorAlert.findUnique({ where: { id: a2.id } });
  check(link?.ticketId === 'T-1024' && link.state === 'acknowledged' && link.alertId === a2.id && link.endpointId === e2.id && link.customerId === X.id && a2now.state === 'OPEN' && a2now.acknowledgedAt === null,
    'correlated by incident id: a ticket link on the alert and its computer; the alert stays OPEN, not acknowledged', J({ link, state: a2now.state }));
  r = await B.event(ev1);
  check((r.status === 200 || r.status === 202) && (await prisma.connectTicketLink.count({ where: { incidentId: a2.id } })) === 1, 'the same event again is a no-op', msg(r));
  await B.event(tenv(a2.id, 'resolved', 3));
  await B.event(tenv(a2.id, 'closed', 4));
  link = await prisma.connectTicketLink.findFirst({ where: { connectionId: cb.id, incidentId: a2.id } });
  a2now = await prisma.monitorAlert.findUnique({ where: { id: a2.id } });
  const e2now = await prisma.endpoint.findUnique({ where: { id: e2.id } });
  check(link?.state === 'closed' && a2now.state === 'OPEN' && a2now.resolvedAt === null && e2now.isOnline === false,
    'resolved, then closed: the link says closed; the alert is still OPEN and the computer still offline (a ticket never heals or closes anything)', J({ link: link?.state, alert: a2now.state, online: e2now.isOnline }));
  await B.event(tenv(a2.id, 'open', 2));
  link = await prisma.connectTicketLink.findFirst({ where: { connectionId: cb.id, incidentId: a2.id } });
  check(link?.state === 'closed', 'a stale revision changes nothing', J(link?.state));
  check((await prisma.monitorAlertEvent.count({ where: { alertId: a2.id, type: 'ticket_status' } })) === 3, 'three history lines on the alert (acknowledged, resolved, closed)');
  r = await B.event({ ...tenv(a2.id, 'open', 1), tenant: 'org-z' });
  check(r.status === 403, 'a tenant with no grant on this connection is refused', msg(r));
  const ey = await mkEndpoint(Y.id, 'ey');
  const ay = await openAlert(ey.id);
  r = await B.event({ ...tenv(ay.id, 'open', 1), tenant: 'org-x' });
  check((r.status === 200 || r.status === 202) && !(await prisma.connectTicketLink.findFirst({ where: { incidentId: ay.id } })), 'an incident of another business, sent under X\'s grant, is never correlated (nothing stored)', msg(r));
  r = await B.event({ ...tenv('no-such-incident', 'open', 1), tenant: 'org-x' });
  check((r.status === 200 || r.status === 202) && !(await prisma.connectTicketLink.findFirst({ where: { incidentId: 'no-such-incident' } })), 'an unknown incident: accepted, nothing stored', msg(r));
  check((await prisma.actionJob.count()) === jobs0, 'no action job exists that did not before (no inbound event starts anything)');

  section('Health: measured here, on its schedule; a ticket never makes a computer online');
  const hz = await until(() => B.envelopes.find((e) => e.type === 'rem0te.device.health' && e.data.device_id === e2.id), 40_000);
  check(!!hz && hz.tenant === X.id && hz.data.state === 'offline' && hz.data.schema === 'rem0te.device.health/1', 'rem0te.device.health for X\'s computers: e2 offline (its ticket is closed; health is not)', J(hz));
  // 0.295: waited for like X's, not read the instant X's arrives (the health round sends them one after another; seen racing on this host).
  const hy = await until(() => B.envelopes.find((e) => e.type === 'rem0te.device.health' && e.data.device_id === ey.id), 40_000);
  check(!!hy && hy.tenant === Y.id, 'Y (granted health only) gets device health too', J(hy));
  const nHealth = B.envelopes.filter((e) => e.type === 'rem0te.device.health' && e.data.device_id === e2.id).length;
  await sleep(14_000);
  check(B.envelopes.filter((e) => e.type === 'rem0te.device.health' && e.data.device_id === e2.id).length === nHealth, 'an unchanged state is not re-sent on the next health rounds');
  await prisma.endpoint.update({ where: { id: e2.id }, data: { isOnline: true, lastSeenAt: new Date() } });
  const back = await until(() => B.envelopes.find((e) => e.type === 'rem0te.device.health' && e.data.device_id === e2.id && e.data.state === 'online'), 40_000);
  check(!!back && back.data.revision > hz.data.revision, 'when the computer itself reports in, the next round says online (a new revision)', J(back?.data));

  section('Views: the alert, the computer and the business');
  r = await call('GET', `/monitoring/alerts/${a2.id}`, { s: S1 });
  check(r.status === 200 && r.data.connectTickets?.length === 1 && r.data.connectTickets[0].ticketId === 'T-1024' && r.data.connectTickets[0].state === 'closed', 'the alert view lists its ClientSt0r ticket', J(r.data?.connectTickets));
  r = await call('GET', `/monitoring/connect-tickets?endpointId=${e2.id}`, { s: S1 });
  check(r.status === 200 && r.data.enabled === true && r.data.tickets.length === 1 && r.data.tickets[0].alertId === a2.id, 'the computer view', msg(r));
  r = await call('GET', `/monitoring/connect-tickets?businessId=${X.id}`, { s: S1 });
  check(r.status === 200 && r.data.tickets.length === 1, 'the business view', msg(r));
  r = await call('GET', `/monitoring/connect-tickets?businessId=${Y.id}`, { s: S1 });
  check(r.status === 200 && r.data.tickets.length === 0, 'another business shows none of X\'s tickets', msg(r));
  r = await call('GET', '/monitoring/connect-tickets', { s: S1 });
  check(r.status === 400, 'a computer or a business must be named', msg(r));
  r = await alerts(S1, cb.id);
  check(r.status === 200 && r.data.tickets.length === 1 && r.data.businesses.find((b) => b.customerId === X.id)?.route === 'connect', 'the connection\'s Alerts and tickets page lists it', J(r.data?.tickets));

  section('Resolved here: alert.resolved over Connect');
  // The health section brought e2 back online, so the Offline monitor may already have resolved a2 itself.
  r = await call('POST', `/monitoring/alerts/${a2.id}/resolve`, { s: S1, body: { note: 'fixed here' } });
  const a2r = await prisma.monitorAlert.findUnique({ where: { id: a2.id } });
  check(((r.status === 200 || r.status === 201) || (r.status === 409 && a2r.resolvedById === null)) && a2r.state === 'RESOLVED', 'resolved here (by a person, or by the monitor once the computer itself reported in)', msg(r));
  const rz = await until(() => hubEnv('alert.resolved', a2.id)[0], 20_000);
  check(!!rz && rz.data.revision > h2.data.revision && (await legacyEvents(a2.id)).length === 0, 'alert.resolved over Agit8or Connect with a newer revision, and nothing over ticket-rmm-v1', J(rz?.data));

  section('Back to ticket-rmm-v1, and a revoked grant falls back');
  r = await route(S1, cb.id, 'revert', X.id);
  check(r.status === 200 && r.data.route === 'legacy' && r.data.alertsStayingOnConnect >= 2, 'X back on ticket-rmm-v1 (no step-up to restore the default)', msg(r));
  check((await prisma.activityLog.count({ where: { action: 'CONNECT_ALERT_ROUTE', resourceId: cb.id } })) === 2, 'audited');
  await call('POST', `/monitoring/alerts/${a3.id}/acknowledge`, { s: S1, body: { note: 'k4' } });
  const u3 = await until(() => hubEnv('alert.updated', a3.id)[0], 20_000);
  await sleep(1500);
  check(!!u3 && (await legacyEvents(a3.id)).length === 0, 'an alert already on Connect finishes there (its update went to the hub, never to ticket-rmm-v1)');
  const e4 = await mkEndpoint(X.id, 'e4');
  const a4 = await openAlert(e4.id);
  const l4 = await until(async () => { const ev = await legacyEvents(a4.id); return ev.some((x) => x.type === 'alert.raised') ? ev : null; });
  await sleep(1500);
  check(!!l4 && hubEnv('alert.raised', a4.id).length === 0, 'a new alert after going back: ticket-rmm-v1 only');
  r = await route(S1, cb.id, 'switch', X.id, true, true);
  check(r.status === 200, 'switched again (acknowledged again: every switch asks)', msg(r));
  r = await dact(S1, cb.id, 'grants/revoke', { linkId: lx.id });
  check(r.status === 200, 'X\'s operational access revoked', msg(r));
  r = await alerts(S1, cb.id);
  check(r.data.businesses.find((b) => b.customerId === X.id)?.fallingBack === true, 'the page says new alerts fall back to ticket-rmm-v1', J(r.data.businesses.find((b) => b.customerId === X.id)));
  const e5 = await mkEndpoint(X.id, 'e5');
  const a5 = await openAlert(e5.id);
  const l5 = await until(async () => { const ev = await legacyEvents(a5.id); return ev.some((x) => x.type === 'alert.raised') ? ev : null; });
  check(!!l5 && hubEnv('alert.raised', a5.id).length === 0, 'switched with no grant: the alert went over ticket-rmm-v1, never lost and never both');

  section('No envelope carries a name, address or credential');
  const blob = J(B.envelopes);
  check(B.envelopes.length > 0 && ![X.name, Y.name, e1.hostname, e2.hostname, 'hunter2', 'password', 'secret', 'token', 'shutdown'].some((s) => blob.toLowerCase().includes(s.toLowerCase())),
    `${B.envelopes.length} envelopes: ids, states, severities and times only`);
  check(legacyHits.length === 0, 'the ticket-rmm-v1 loopback stand-in was never contacted by the API process (its worker is not part of this suite)');

  section('Standalone: Connect off');
  await stopApi();
  await startApi(false);
  const S1c = await signIn(admin1.email);
  r = await call('GET', '/admin/connect/connections', { s: S1c });
  check(r.status === 404, 'the Connect console routes answer 404', msg(r));
  r = await call('GET', `/monitoring/connect-tickets?endpointId=${e2.id}`, { s: S1c });
  check(r.status === 200 && r.data.enabled === false && r.data.tickets.length === 0, 'the views get { enabled: false } and draw nothing', msg(r));
  r = await call('GET', `/monitoring/alerts/${a2.id}`, { s: S1c });
  check(r.status === 200 && r.data.connectTickets === null, 'the alert view carries no Connect tickets', J(r.data?.connectTickets));
  await prisma.connectAlertRoute.upsert({ where: { customerId: X.id }, create: { customerId: X.id, tenantId: T1, route: 'connect', connectionId: cb.id, switchedById: admin1.id }, update: {} });
  const e6 = await mkEndpoint(X.id, 'e6');
  const a6 = await openAlert(e6.id);
  const l6 = await until(async () => { const ev = await legacyEvents(a6.id); return ev.some((x) => x.type === 'alert.raised') ? ev : null; });
  check(!!l6 && !(await prisma.connectSyncSource.findFirst({ where: { objectId: a6.id } })), 'a switched business\'s new alert goes over ticket-rmm-v1 while Connect is off (never lost)');
  await call('POST', `/monitoring/alerts/${a3.id}/resolve`, { s: S1c, body: { note: 'k4 off' } });
  await sleep(3000);
  check((await legacyEvents(a3.id)).length === 0, 'an alert already on Connect is never re-sent over ticket-rmm-v1, even with Connect off');
}

async function cleanup() {
  try {
    await prisma.connectConnection.deleteMany({ where: { name: { contains: sfx } } });
    await prisma.integrationAlertEvent.deleteMany({ where: { peerId: LEGACY, alert: { customerId: { in: created.customers } } } }).catch(() => undefined);
    await prisma.integrationOrgMapping.deleteMany({ where: { customerId: { in: created.customers } } });
    await prisma.monitorNotifyPolicy.deleteMany({ where: { customerId: { in: created.customers } } });
    await prisma.monitorRule.deleteMany({ where: { customerId: { in: created.customers } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.customers } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.role.deleteMany({ where: { id: { in: created.roles } } });
    await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } });
  } catch (e) { console.error('cleanup:', String(e.message).slice(-300)); }
}

try {
  await all();
} catch (e) {
  fail++; failures.push(`crashed: ${e.stack ?? e}`);
  console.error(e);
  if (api) console.error(api.log.slice(-4000));
} finally {
  await stopApi();
  await cleanup();
  await Promise.all([B.close(), N.close(), new Promise((r) => legacyStub.close(() => r()))]);
  await prisma.$disconnect();
  rmSync(tmp, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
process.exit(0);
