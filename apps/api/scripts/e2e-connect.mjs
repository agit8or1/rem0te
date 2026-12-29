#!/usr/bin/env node
/**
 * End-to-end proof of the Agit8or Connect host (0.271, §274, K1) over the
 * real routes and a scratch database, against synthetic loopback peers built
 * from the vendored upstream SDK (scripts/lib/connect-peer.mjs):
 *
 *   - off by default: every Connect route 404 and the console says disabled;
 *   - the two-layer source policy before anything else, on every route;
 *   - destinations: loopback refused, a private address needs approval, an
 *     application the kit does not allow (not the hub) refused;
 *   - Quick Connect with rem0te as initiator (peer A) and as responder
 *     (peer A into a second operator tenant), the v1 code flow with rem0te as
 *     responder (peer B), with the same SAS on both sides;
 *   - wrong codes refused, five burn every open code, step-up at pairing,
 *     nothing granted by default, unknown/unavailable scopes refused;
 *   - host-side confirmation: active only after a passing test;
 *   - the peer's calls: DPoP tokens, Bearer refused, proof replay refused,
 *     wrong source refused, expired assertion refused, signed events with
 *     duplicates, tampering, stale timestamps and tenant events refused;
 *   - key rotation in both directions through the endorsed JWKS;
 *   - pause/resume, identity change → security block, tampered destination →
 *     fail closed, revoke (keys wiped), disconnect (peer notified), a peer's
 *     revocation event;
 *   - multiple installations and operator tenants, cross-tenant refusal;
 *   - a replayed single-use value rolls the whole pairing back;
 *   - no code, token, assertion, key or envelope in the log, the console
 *     answers or the audit rows.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-connect.mjs
 *
 * Self-starting: its own API from dist/ on CONNECT_API_PORT (5093). No live
 * ClientSt0r and no network beyond loopback: INTEGRATION, synthetic peers.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, execFileSync } from 'node:child_process';
import { createHash, randomBytes, randomUUID, X509Certificate } from 'node:crypto';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { clearConnectFixtures } from './lib/connect-cleanup.mjs';
import { SyntheticPeer, loadSdk } from './lib/connect-peer.mjs';

const { URL, URLSearchParams } = globalThis;

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.CONNECT_API_PORT ?? 5093);
if ([3000, 3001, 4000, 4001, 443, 5060, 5061, 5071].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const PUBLIC = 'https://rem0te.test';
const BASE = `${PUBLIC}/api/v1/connect`;
const prisma = new PrismaClient();
const sdk = loadSdk(dist);
const sfx = randomBytes(3).toString('hex');
const PW = 'connect-e2e-password-123456';
let MASTER = randomBytes(32).toString('hex');
// 0.302 (connect.master-key-rewrap): set while the suite changes the master key.
let PREVIOUS = null;
const oldMasters = [];

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (n) => randomBytes(n).toString('hex');
const ecode = (r) => r.body?.error?.code ?? r.body?.error ?? r.body?.code ?? r.body?.message?.code;
const msg = (r) => `HTTP ${r.status} ${String(ecode(r) ?? '').replace(/[^A-Za-z_]/g, '')}`;

// ── test PKI: a throwaway CA and one leaf for every synthetic peer host ─────
const tmp = mkdtempSync(path.join(tmpdir(), 'connect-e2e-'));
const ossl = (...a) => execFileSync('openssl', a, { cwd: tmp, stdio: ['ignore', 'pipe', 'pipe'] });
// Keep the public test root in memory. Only the local issuer needs a PEM file.
const testRoot = new X509Certificate(ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-addext', 'basicConstraints=critical,CA:TRUE', '-days', '2', '-subj', '/CN=connect-e2e test CA'));
if (!testRoot.ca || !testRoot.verify(testRoot.publicKey)) throw new Error('Invalid test root');
const CA = testRoot.toString();
writeFileSync(path.join(tmp, 'ca.pem'), CA, { flag: 'wx', mode: 0o600 });
writeFileSync(path.join(tmp, 'leaf.ext'), 'subjectAltName=DNS:peer-a.test,DNS:peer-b.test,DNS:peer-x.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n');
ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=peer-a.test');
ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'leaf.ext');
check(!CA.includes('PRIVATE KEY') && new X509Certificate(CA).raw.equals(testRoot.raw), 'only the generated public CA is sent to the API');
const pki = { cert: readFileSync(path.join(tmp, 'leaf.pem'), 'utf8'), key: readFileSync(path.join(tmp, 'leaf.key'), 'utf8'), ca: CA };

const peerOpts = { sdk, apiOrigin: `http://127.0.0.1:${PORT}`, apiPublicBase: BASE, ...pki };
const A = new SyntheticPeer({ ...peerOpts, host: 'peer-a.test', egress: '203.0.113.10/32' });
const B = new SyntheticPeer({ ...peerOpts, host: 'peer-b.test', egress: '203.0.113.20/32', quickConnect: false });
const X = new SyntheticPeer({ ...peerOpts, host: 'peer-x.test', egress: '203.0.113.30/32', appType: 'opnmgr' });

let api;
const apiLog = () => api?.log ?? '';
function envFor(on) {
  const e = {
    ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32),
    ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
    VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off',
    METRIC_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  };
  for (const k of ['AGIT8OR_CONNECT', 'CONNECT_MASTER_KEY', 'CONNECT_MASTER_KEY_PREVIOUS', 'CONNECT_PUBLIC_BASE', 'CONNECT_EGRESS', 'CONNECT_SOURCE_ALLOW', 'CONNECT_TEST_RESOLVE', 'CONNECT_TEST_DIAL']) delete e[k];
  if (!on) return e;
  return {
    ...e, AGIT8OR_CONNECT: 'on', CONNECT_MASTER_KEY: MASTER, CONNECT_PUBLIC_BASE: BASE, CONNECT_EGRESS: '198.51.100.5/32', CONNECT_SOURCE_ALLOW: '203.0.113.0/24',
    CONNECT_DISPLAY_NAME: 'Rem0te scratch', ...(PREVIOUS ? { CONNECT_MASTER_KEY_PREVIOUS: PREVIOUS } : {}),
    CONNECT_TEST_RESOLVE: JSON.stringify({ 'peer-a.test': ['203.0.113.10'], 'peer-b.test': ['203.0.113.20'], 'peer-x.test': ['203.0.113.30'], 'private.test': ['10.20.30.40'], 'loop.test': ['127.0.0.1'] }),
    CONNECT_TEST_DIAL: JSON.stringify({ '203.0.113.10': `127.0.0.1:${A.port}`, '203.0.113.20': `127.0.0.1:${B.port}`, '203.0.113.30': `127.0.0.1:${X.port}` }),
  };
}
function startApi(on) {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: envFor(on), stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 600; i++) {
    if (api.exitCode !== null) break;
    try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ }
    await sleep(300);
  }
  throw new Error(`api did not come up (exit ${api.exitCode}):\n${api.log.slice(-3000)}`);
}

let ipN = 1;
const adminIp = () => `192.0.2.${(ipN++ % 250) + 1}`;
async function call(method, p, { s, body, ip, fresh = false, raw = false } = {}) {
  await sleep(40);
  const h = { 'x-forwarded-for': ip ?? s?.ip ?? adminIp() };
  if (s) h.cookie = fresh ? s.fresh : s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined, redirect: 'manual' });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, headers: r.headers, raw };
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

const created = { seedOwner: null, users: [], tenants: [], roles: [] };
const secrets = [];

async function all() {
  await Promise.all([A.listen(), B.listen(), X.listen()]);
  const tenant1 = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  if (!tenant1) throw new Error('seed the scratch database first (prisma db seed)');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin1 = await prisma.user.create({ data: { email: `connect-a1-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Ada', lastName: 'One', status: 'ACTIVE', isPlatformAdmin: true } });
  const tenant2 = await prisma.tenant.create({ data: { name: `Connect T2 ${sfx}`, slug: `connect-t2-${sfx}` } });
  const role2 = await prisma.role.create({ data: { tenantId: tenant2.id, name: 'Platform Admin', type: 'PLATFORM_ADMIN', isSystem: true } }).catch(async () => prisma.role.create({ data: { tenantId: tenant2.id, name: 'Platform Admin', type: 'PLATFORM_ADMIN' } }));
  const admin2 = await prisma.user.create({ data: { email: `connect-a2-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Bo', lastName: 'Two', status: 'ACTIVE', isPlatformAdmin: true } });
  await prisma.membership.create({ data: { userId: admin2.id, tenantId: tenant2.id, roleId: role2.id, isActive: true } });
  created.seedOwner = { tenantId: tenant1.id, createdById: admin1.id };
  created.users.push(admin1.id, admin2.id); created.tenants.push(tenant2.id); created.roles.push(role2.id);
  // connect.pair asks by default (§274); make sure no earlier suite left a row relaxing it.
  await prisma.confirmPolicy.deleteMany({ where: { key: 'connect.pair' } });

  section('Off by default: nothing served, nothing drawn');
  startApi(false); await waitUp();
  let S1 = await signIn(admin1.email);
  let r = await fetch(`${API}/connect/.well-known/agit8or-connect`, { headers: { 'x-forwarded-for': '203.0.113.10' } });
  check(r.status === 404, 'discovery answers 404 while AGIT8OR_CONNECT is not on', `HTTP ${r.status}`);
  r = await call('GET', '/admin/connect/status', { s: S1 });
  check(r.status === 200 && r.data?.enabled === false && Object.keys(r.data).length === 1, 'the console is told only that Connect is off (it draws nothing)', JSON.stringify(r.body));
  r = await call('GET', '/admin/connect/connections', { s: S1 });
  check(r.status === 404, 'connection routes answer 404 while off', msg(r));
  await stopApi();

  startApi(true); await waitUp();
  S1 = await signIn(admin1.email);
  const S2 = await signIn(admin2.email);
  r = await call('GET', '/admin/connect/status', { s: S1 });
  check(r.data?.enabled === true && r.data.catalog?.ok === true && r.data.catalog.version === '0.4.0' && r.data.egressDeclared === true, 'on: the vendored catalog passed its pinned trust anchor (0.4.0)', JSON.stringify(r.data?.catalog));

  section('Source policy: both layers, before anything else');
  r = await A.api('GET', `${BASE}/.well-known/agit8or-connect`, { egress: '192.0.2.77' });
  check(r.status === 403 && ecode(r) === 'source_not_authorised', 'an address outside the installation layer is refused', msg(r));
  r = await A.api('GET', `${BASE}/.well-known/agit8or-connect`);
  check(r.status === 403 && ecode(r) === 'source_not_authorised', 'an address in the installation layer but in no connection\'s rules is refused too', msg(r));
  r = await A.api('POST', `${BASE}/v1/token`, { form: { client_id: randomUUID(), grant_type: 'client_credentials' } });
  check(r.status === 403 && r.body?.error === 'source_not_authorised', 'naming an unknown connection answers the same 403 (reveals nothing)', msg(r));

  section('Adding a connection: destination policy and compatibility');
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Loop', url: 'https://loop.test' } });
  check(r.status === 400 && r.body?.code === 'blocked_destination', 'a host resolving to loopback is never a destination', msg(r));
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Private', url: 'https://private.test' } });
  check(r.status === 400 && r.body?.code === 'private_destination_requires_approval', 'a private address needs the administrator\'s explicit approval', msg(r));
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Opnmgr', url: 'https://peer-x.test', caPem: CA } });
  check(r.status === 400 && r.body?.code === 'incompatible_peer' && (await prisma.connectConnection.count({ where: { name: 'Opnmgr' } })) === 0, 'an application the kit does not allow (not the hub) is refused and nothing is kept', msg(r));
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Hub A', url: 'https://peer-a.test' } });
  check(r.status === 400 && r.body?.code === 'certificate_invalid' && (await prisma.connectConnection.count({ where: { name: 'Hub A' } })) === 0, 'without the private CA the peer\'s certificate does not verify (TLS verification is never off)', msg(r));
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Hub A', url: 'https://peer-a.test', caPem: CA } });
  const cA1 = r.data;
  check(r.status === 201 && cA1?.flow === 'qc-bootstrap/1' && cA1.remoteInstallationId === A.installationId && cA1.negotiatedExtensions?.['qc-bootstrap'] === 1 && cA1.compatibility?.ok === true,
    'peer A: discovery read through the pinned destination, identity, Quick Connect negotiated, compatible', `${msg(r)} ${JSON.stringify(cA1?.negotiatedExtensions)}`);
  check(cA1?.destination?.addresses?.length === 1 && cA1.destination.addresses[0].net === '203.0.113.10/32' && cA1.destination.privateCa === true, 'the destination is pinned to exactly the resolved address, with the private CA', JSON.stringify(cA1?.destination));
  check(JSON.stringify(cA1?.allowedActions) === JSON.stringify(['pair_code', 'quick_connect', 'revoke']), 'a new connection offers pairing, Quick Connect and revoke only', JSON.stringify(cA1?.allowedActions));
  B.revision = null;
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Hub B', url: 'https://peer-b.test', caPem: CA } });
  B.revision = undefined;
  check(r.status === 400 && r.body?.code === 'incompatible_version', 'a ClientSt0r below the catalog\'s minimum protocol revision (1.1) is refused', msg(r));
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Hub B', url: 'https://peer-b.test', caPem: CA } });
  const cB0 = r.data;
  check(r.status === 201 && cB0?.flow === 'code' && cB0.compatibility?.notes?.some((n) => /Quick Connect not offered/.test(n)), 'peer B (1.1, no Quick Connect offered): the code flow, said plainly', msg(r));
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Hub A', url: 'https://peer-a.test', caPem: CA } });
  check(r.status === 409, 'two connections of one tenant cannot share a name', msg(r));
  r = await act(S1, cB0.id, 'revoke');
  check(r.status === 200 && r.data.state === 'revoked', 'an unused connection can be revoked', msg(r));

  section('Quick Connect, rem0te initiating (tenant 1 → peer A)');
  r = await act(S1, cA1.id, 'quick-connect', { requestedScopes: ['connection:read'] });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'starting Quick Connect asks connect.pair (on by default)', msg(r));
  r = await act(S1, cA1.id, 'quick-connect', { requestedScopes: ['remote_actions:execute'] }, true);
  check(r.status === 400 && r.body?.code === 'invalid_scope', 'an elevated scope is never requestable (no second-administrator approval here)', msg(r));
  r = await act(S1, cA1.id, 'quick-connect', { requestedScopes: ['connection:read'] }, true);
  const authorizeUrl = r.data?.authorizeUrl;
  check(r.status === 200 && typeof authorizeUrl === 'string' && authorizeUrl.startsWith('https://peer-a.test/agit8or-connect/qc-authorize?invitation='), 'the browser goes to peer A\'s own authorisation page', msg(r));
  const callbackUrl = A.authorize(authorizeUrl);
  check(callbackUrl.startsWith(`${PUBLIC}/settings/integrations/connected-applications/callback?accept=`), 'peer A answers to rem0te\'s callback page (same origin as its base)', callbackUrl.slice(0, 80));
  const query = callbackUrl.slice(callbackUrl.indexOf('?'));
  r = await call('POST', '/admin/connect/quick-connect/callback', { s: S2, body: { query } });
  check(r.status === 400 && r.body?.code === 'state_mismatch', 'another administrator\'s session cannot process the callback', msg(r));
  r = await call('POST', '/admin/connect/quick-connect/callback', { s: S1, body: { query } });
  check(r.status === 200 && r.data?.state === 'awaiting_remote_approval' && r.data.sas === A.current.sas && /^\d{4}-\d{4}$/.test(r.data.sas),
    'exchange done: awaiting the peer, and both sides show the same verification code', `${msg(r)} ours=${r.data?.sas} theirs=${A.current.sas}`);
  r = await call('POST', '/admin/connect/quick-connect/callback', { s: S1, body: { query } });
  check(r.status === 400 && r.body?.code === 'state_mismatch', 'a callback is processed at most once', msg(r));
  r = await act(S1, cA1.id, 'check-status');
  check(r.status === 200 && r.data.status === 'pending', 'before peer A\'s administrator decides, the status is pending', msg(r));
  A.approveAsResponder();
  r = await act(S1, cA1.id, 'check-status');
  check(r.status === 200 && r.data.status === 'approved' && r.data.connection.state === 'awaiting_local_approval' && JSON.stringify(r.data.connection.outboundScopes) === '["connection:read"]',
    'peer A approved: its signed result read with our key, granted connection:read', msg(r));
  r = await act(S1, cA1.id, 'grant', { sasConfirmed: false, inboundScopes: [] }, true);
  check(r.status === 400 && r.body?.code === 'sas_not_confirmed', 'approval needs the verification code confirmed', msg(r));
  r = await act(S1, cA1.id, 'grant', { sasConfirmed: true, inboundScopes: ['events:publish'] }, true);
  check(r.status === 400 && r.body?.code === 'invalid_scope', 'a scope the peer did not ask for, or this host does not offer, is refused', msg(r));
  r = await act(S1, cA1.id, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read'] });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'approval asks connect.pair', msg(r));
  r = await act(S1, cA1.id, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read'] }, true);
  check(r.status === 200 && r.data.state === 'testing' && JSON.stringify(r.data.inboundScopes) === '["connection:read"]' && r.data.sourceRules.some((x) => x.net === '203.0.113.10/32' && x.purpose === 'normal'),
    'approved: testing, connection:read granted, peer A\'s signed egress admitted for its calls', msg(r));
  await A.readApiDiscovery();
  r = await A.token(A.current);
  check(r.status === 200 && r.body.token_type === 'DPoP', 'in testing, the peer can already fetch a token for its own test', msg(r));
  r = await act(S1, cA1.id, 'activate');
  check(r.status === 200 && r.data.passed === false && r.data.connection.state === 'testing', 'host-side confirmation refused while the peer\'s side is not active (the test must pass)', JSON.stringify(r.data?.steps?.filter((x) => x.status === 'fail')));
  A.activate();
  r = await act(S1, cA1.id, 'activate');
  const stepsA = r.data?.steps ?? [];
  check(r.status === 200 && r.data.passed === true && r.data.connection.state === 'active' && ['discovery', 'token', 'permissions', 'capabilities', 'test', 'event', 'probe'].every((id) => stepsA.find((x) => x.id === id)?.status === 'pass'),
    'activated only after discovery, token, permissions, capabilities, the test call, a signed event and the probe all passed', JSON.stringify(stepsA.map((x) => `${x.id}:${x.status}:${x.code}`)));
  check(A.received.includes('connect.test'), 'peer A verified rem0te\'s signed connect.test', JSON.stringify(A.received));

  section('Peer A calling rem0te: tokens, DPoP, events');
  await A.readApiDiscovery();
  // 0.273 (§276): customer-directory/1 is implemented now, so it is advertised; nothing else beyond the Quick Connect three.
  // 0.274 (§277): and rem0te-clientst0r/1 (K4), implemented now too.
  check(A.apiDoc.app.type === 'rem0te' && A.apiDoc.extensions['qc-bootstrap'] === 1 && A.apiDoc.endpoints.token === `${BASE}/v1/token` && A.apiDoc.extensions['customer-directory'] === 1
    && Object.keys(A.apiDoc.extensions).sort().join() === 'customer-directory,qc-bootstrap,qc-diagnostics,qc-source-binding,rem0te-clientst0r',
    'discovery: rem0te, revision 1.1, every endpoint on the public base, no extension it does not implement', JSON.stringify(A.apiDoc.extensions));
  r = await A.token();
  const tokA = r.body.access_token;
  check(r.status === 200 && r.body.scope === 'connection:read' && r.body.expires_in === 300, 'a DPoP-bound token for exactly the granted scope', msg(r));
  r = await A.token(A.current, { scope: 'connection:read customers:discover' });
  check(r.status === 400 && r.body.error === 'invalid_scope', 'a scope not granted is refused, never narrowed silently', msg(r));
  r = await A.token(A.current, { now: Math.floor(Date.now() / 1000) - 600 });
  check(r.status === 401 && r.body.error === 'invalid_client', 'an expired client assertion is refused', msg(r));
  r = await A.api('POST', `${BASE}/v1/token`, { egress: '203.0.113.99', form: { client_id: A.current.remoteId } });
  check(r.status === 403 && r.body.error === 'source_not_authorised', 'the right connection from an address outside its rules is refused', msg(r));
  r = await A.call('GET', `${BASE}/v1/capabilities`, tokA);
  check(r.status === 200 && r.body.connection_id === cA1.id && JSON.stringify(r.body.events) === '["connect.test","connect.connection.revoked"]', 'capabilities: this connection only, connection-level events only', msg(r));
  const proof = sdk.buildDpopProof(A.current.key, 'POST', `${BASE}/v1/test`, { accessToken: tokA });
  r = await A.call('POST', `${BASE}/v1/test`, tokA, A.current, { proof, body: {} });
  check(r.status === 200 && r.body.ok === true, 'the authorised test call', msg(r));
  r = await A.call('POST', `${BASE}/v1/test`, tokA, A.current, { proof, body: {} });
  check(r.status === 401 && ecode(r) === 'replayed', 'the same DPoP proof twice is refused as replayed', msg(r));
  r = await A.call('POST', `${BASE}/v1/test`, tokA, A.current, { bearer: true, body: {} });
  check(r.status === 401 && ecode(r) === 'invalid_token', 'Bearer is refused', msg(r));
  const other = sdk.generatePrivateKey();
  r = await A.call('POST', `${BASE}/v1/test`, tokA, A.current, { key: other, body: {} });
  check(r.status === 401 && ecode(r) === 'invalid_dpop_proof', 'a stolen token with a proof from another key is refused', msg(r));
  r = await A.call('POST', `${BASE}/v1/qc/probe`, tokA, A.current, { body: { nonce: 'abcdefghijklmnop' } });
  check(r.status === 200 && r.body.observed_source === '203.0.113.10' && r.body.nonce === 'abcdefghijklmnop', 'qc_probe reports the source it observed and echoes the nonce', msg(r));
  const ev = A.envelope('connect.test');
  r = await A.event(ev);
  check(r.status === 200 && r.body.status === 'accepted', 'a signed connect.test is accepted', msg(r));
  r = await A.event(ev);
  check(r.status === 200 && r.body.status === 'duplicate', 'the same event id again is a duplicate that changes nothing', msg(r));
  r = await A.event(A.envelope('connect.test'), A.current, { tamper: true });
  check(r.status === 401 && ecode(r) === 'invalid_signature', 'a body changed after signing is refused', msg(r));
  r = await A.event(A.envelope('connect.test'), A.current, { timestamp: Math.floor(Date.now() / 1000) - 600 });
  check(r.status === 401 && ecode(r) === 'expired', 'a stale signature timestamp is refused', msg(r));
  r = await A.event(A.envelope('connect.test'), A.current, { key: other, forgeKid: true });
  check(r.status === 401 && ecode(r) === 'invalid_signature', 'an event signed by another key under the peer\'s key id is refused', msg(r));
  const jobsBefore = await prisma.actionJob.count().catch(() => -1);
  r = await A.event(A.envelope('alert.raised', { tenant: 'org-1' }));
  const r2 = await A.event(A.envelope('remote.command', {}));
  check(r.status === 403 && ecode(r) === 'event_type_not_allowed' && r2.status === 403 && ecode(r2) === 'event_type_not_allowed' && (await prisma.actionJob.count().catch(() => -1)) === jobsBefore,
    '§10: a tenant event or any other type is refused and nothing is planned', `${msg(r)} ${msg(r2)}`);
  r = await A.event(A.envelope('connect.test', { origin: (await prisma.connectInstallation.findFirst()).installationId }));
  check(r.status === 200 && r.body.status === 'ignored_loop', 'an event that originated here is ignored (loop guard)', msg(r));

  section('v1 code flow, rem0te responding (tenant 1 ← peer B)');
  r = await call('POST', '/admin/connect/invitations', { s: S1, body: { name: 'Hub B code', peerEgress: ['203.0.113.20'] } });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'creating an invitation code asks connect.pair', msg(r));
  r = await call('POST', '/admin/connect/invitations', { s: S1, body: { name: 'Hub B code', peerEgress: [] }, fresh: true });
  check(r.status === 400 && r.body?.code === 'invalid_egress', 'a code without the peer\'s egress address is not offered', msg(r));
  r = await call('POST', '/admin/connect/invitations', { s: S1, body: { name: 'Hub B code', peerEgress: ['203.0.113.20'] }, fresh: true });
  const codeB = r.data?.code;
  check(r.status === 200 && /^[0-9A-Z]{5}-[0-9A-Z]{5}$/.test(codeB ?? '') && r.data.discoveryUrl === `${BASE}/.well-known/agit8or-connect`, 'a 10-character code, shown once', msg(r));
  secrets.push(codeB);
  check(!(await prisma.connectPairingInvite.findFirst({ where: { name: 'Hub B code' } }))?.codeHash.includes(codeB.replace('-', '')), 'only the peppered HMAC of the code is stored');
  let pr = await B.pairWithCode('ZZZZZ-ZZZZZ');
  check(pr.status === 400 && pr.code === 'invalid_pairing_code', 'a wrong code is refused', `${pr.status} ${pr.code}`);
  pr = await B.pairWithCode(codeB);
  const cBid = pr.c?.remoteId;
  check(pr.status === 202 && !!cBid, 'the right code: request recorded, ack signed by rem0te\'s new key', `${pr.status} ${pr.code}`);
  const replayed = await B.api('POST', `${BASE}/v1/pairing/requests`, { body: { request: pr.request } });
  check(replayed.status >= 400 && (await prisma.connectConnection.count({ where: { tenantId: tenant1.id, name: 'Hub B code' } })) === 1, 'the same request again is refused and creates nothing', msg(replayed));
  r = await conn(S1, cBid);
  check(r.status === 200 && r.data.role === 'responder' && r.data.state === 'awaiting_local_approval' && r.data.sas === B.current.sas, 'rem0te shows the same verification code as peer B', `${r.data?.sas} vs ${B.current.sas}`);
  check(JSON.stringify(r.data.allowedActions) === JSON.stringify(['verify_identity', 'revoke']) && !r.data.identityVerifiedAt, 'nothing was fetched from the requester on arrival: identity is verified only on an administrator\'s action', JSON.stringify(r.data.allowedActions));
  r = await act(S1, cBid, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read'] }, true);
  check(r.status === 409, 'approval waits for the identity check', msg(r));
  r = await act(S1, cBid, 'verify-identity', { caPem: CA });
  check(r.status === 200 && !!r.data.identityVerifiedAt && r.data.remoteAppType === 'clientst0r', 'identity verified from peer B\'s discovery through a pinned destination', msg(r));
  r = await act(S1, cBid, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read'], requestedScopes: ['connection:read'] }, true);
  check(r.status === 200 && r.data.state === 'testing', 'approved on rem0te: testing', msg(r));
  r = await B.poll();
  check(r.status === 200 && r.body.status === 'approved' && B.current.resultStatus === 'approved' && JSON.stringify(B.current.grantedByApi) === '["connection:read"]', 'peer B reads rem0te\'s signed result (granted connection:read)', msg(r));
  B.activate();
  r = await act(S1, cBid, 'activate');
  check(r.status === 200 && r.data.passed === true && r.data.connection.state === 'active' && r.data.steps.find((x) => x.id === 'probe')?.status === 'not_tested', 'active after a passing test; no probe against a peer that does not offer qc-diagnostics (not_tested, never failed)', JSON.stringify(r.data?.steps));

  section('Five wrong codes burn every open code');
  r = await call('POST', '/admin/connect/invitations', { s: S1, body: { name: 'Burn me', peerEgress: ['203.0.113.20'] }, fresh: true });
  const codeBurn = r.data.code; secrets.push(codeBurn);
  const results = [];
  for (let i = 0; i < 5; i++) results.push((await B.pairWithCode(`AAAA${i}-AAAAA`)).code);
  check(results.slice(0, 4).every((x) => x === 'invalid_pairing_code') && results[4] === 'pairing_locked', 'the fifth wrong code locks pairing', JSON.stringify(results));
  pr = await B.pairWithCode(codeBurn);
  check(pr.status >= 400 && !!(await prisma.connectPairingInvite.findFirst({ where: { name: 'Burn me' } }))?.burnedAt, 'the right code no longer works: it burned with the others', `${pr.status} ${pr.code}`);

  section('A replayed single-use value rolls the whole pairing back');
  r = await call('POST', '/admin/connect/invitations', { s: S1, body: { name: 'Rollback', peerEgress: ['203.0.113.20'] }, fresh: true });
  const codeRb = r.data.code; secrets.push(codeRb);
  const kRb = sdk.generatePrivateKey();
  const reqRb = sdk.buildPairingRequest(kRb, { initiatorApp: B.app(), responderInstallation: B.apiInstallation, pairingCode: codeRb, connectionId: randomUUID(), discoveryUrl: `${B.base}/.well-known/agit8or-connect`, requestedScopes: [] });
  await prisma.connectReplay.create({ data: { namespace: 'pairing', key: `${reqRb.claims.iss}:${reqRb.claims.jti}`, expiresAt: new Date(Date.now() + 600_000) } });
  const nBefore = await prisma.connectConnection.count();
  r = await B.api('POST', `${BASE}/v1/pairing/requests`, { body: { request: reqRb.jws } });
  const inv = await prisma.connectPairingInvite.findFirst({ where: { name: 'Rollback' } });
  check(r.status === 401 && ecode(r) === 'replayed' && inv.usedAt === null && (await prisma.connectConnection.count()) === nBefore && (await prisma.connectKey.count({ where: { connection: { name: 'Rollback' } } })) === 0,
    'refused as replayed; the invitation is still unused and no connection or key was written', msg(r));

  section('Quick Connect, rem0te responding (peer A → tenant 2): multiple installations and tenants');
  const rejected = await A.startQuickConnect();
  const decline = { invitation: rejected.invitation, state: rejected.state, name: 'Declined pair' };
  const beforeDecline = await prisma.connectQcGrant.count();
  r = await call('POST', '/admin/connect/quick-connect/decide', { s: S2, body: { ...decline, approve: 'false' } });
  check(r.status === 400, 'a non-boolean decision cannot consume an invitation', msg(r));
  r = await call('POST', '/admin/connect/quick-connect/decide', { s: S2, body: { ...decline, approve: false } });
  check(r.status === 200 && new URL(r.data.redirect).searchParams.get('error') === 'access_denied'
    && !r.data.connectionId && await prisma.connectQcGrant.count() === beforeDecline,
  'declining without step-up consumes the invitation without a grant', msg(r));
  r = await call('POST', '/admin/connect/quick-connect/decide', { s: S2, body: { ...decline, approve: true }, fresh: true });
  check(r.status === 400 && r.body?.code === 'invitation_used', 'even fresh approval cannot revive a declined invitation', msg(r));
  const st = await A.startQuickConnect();
  r = await A.api('GET', st.authorizeUrl.replace(PUBLIC, PUBLIC));
  const loc = r.headers.get('location') ?? '';
  check(r.status === 303 && loc.startsWith('/settings/integrations/connected-applications/authorize?invitation='), 'the conventional entry point 303s to the signed-in review page on the same origin', `${r.status} ${loc.slice(0, 80)}`);
  r = await call('POST', '/admin/connect/quick-connect/review', { s: S2, body: { invitation: st.invitation } });
  check(r.status === 200 && r.data.claimedInstallationId === A.installationId && r.data.allowedPeer === true && r.data.grantable.some((g) => g.scope === 'connection:read') && r.data.egress[0].net === '203.0.113.10/32' && r.data.alreadyConnected === false,
    'the review shows the claimed identity, its egress and what can be granted; it fetched nothing', msg(r));
  r = await call('POST', '/admin/connect/quick-connect/decide', { s: S2, body: { invitation: st.invitation, state: st.state, name: 'Hub A (t2)', approve: true } });
  check(r.status === 403 && ecode(r) === 'STEP_UP_REQUIRED', 'authorising asks connect.pair', msg(r));
  r = await call('POST', '/admin/connect/quick-connect/decide', { s: S2, body: { invitation: st.invitation, state: st.state, name: 'Hub A (t2)', approve: true }, fresh: true });
  const redirect = r.data?.redirect; const cA2id = r.data?.connectionId;
  check(r.status === 200 && redirect?.startsWith('https://peer-a.test/qc/callback?accept=') && !!cA2id, 'authorised: K_B, a 120-second code and a 15-minute rule for exactly peer A\'s egress', msg(r));
  r = await call('POST', '/admin/connect/quick-connect/decide', { s: S2, body: { invitation: st.invitation, state: st.state, name: 'Hub A again', approve: true }, fresh: true });
  check(r.status === 400 && r.body?.code === 'invitation_used', 'the invitation is single-use', msg(r));
  const params = new URL(redirect).searchParams;
  const exSpoof = await A.api('POST', `${BASE}/v1/qc/exchange`, { egress: '203.0.113.99', body: { exchange: sdk.buildExchange(A.current.key, { invitation: A.current.invClaims, accept: sdk.unverifiedPayload(params.get('accept')), acceptJws: params.get('accept'), code: params.get('code'), codeVerifier: A.current.verifier, initiatorApp: A.app(), discoveryUrl: `${A.base}/.well-known/agit8or-connect`, requestedScopes: [] }).jws } });
  check(exSpoof.status === 403 && ecode(exSpoof) === 'source_not_authorised', 'the exchange from an address outside the temporary rule is refused before verification', msg(exSpoof));
  const qc = await A.quickConnectCallback(redirect);
  check(qc.status === 202, 'peer A\'s exchange (PKCE + DPoP + its key) accepted', `${qc.status} ${qc.code}`);
  r = await A.api('POST', `${BASE}/v1/qc/exchange`, { headers: { DPoP: sdk.buildDpopProof(A.current.key, 'POST', `${BASE}/v1/qc/exchange`) }, body: { exchange: qc.exchange } });
  check(r.status === 403, 'the code is spent: the same exchange again is refused', msg(r));
  r = await conn(S2, cA2id);
  check(r.status === 200 && r.data.state === 'awaiting_local_approval' && r.data.sas === A.current.sas && r.data.flow === 'qc-bootstrap/1', 'tenant 2 shows the same verification code as peer A', `${r.data?.sas} vs ${A.current.sas}`);
  r = await act(S2, cA2id, 'verify-identity', { caPem: CA });
  check(r.status === 200 && !!r.data.identityVerifiedAt, 'tenant 2 verified peer A\'s identity from its discovery', msg(r));
  r = await act(S2, cA2id, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read'], requestedScopes: ['connection:read'] }, true);
  check(r.status === 200 && r.data.state === 'testing', 'tenant 2 approved', msg(r));
  r = await A.poll();
  check(r.status === 200 && r.body.status === 'approved', 'peer A reads tenant 2\'s signed result', msg(r));
  A.activate();
  r = await act(S2, cA2id, 'activate');
  check(r.status === 200 && r.data.passed === true && r.data.connection.state === 'active', 'tenant 2 ↔ peer A active after its own test', JSON.stringify(r.data?.steps?.filter((x) => x.status !== 'pass')));
  const tA2 = (await A.token()).body.access_token;
  r = await A.call('GET', `${BASE}/v1/capabilities`, tA2);
  check(r.status === 200 && r.body.connection_id === cA2id, 'the same installation, two connections: each token resolves to its own connection', msg(r));

  section('Cross-tenant refusal');
  r = await conn(S2, cA1.id);
  check(r.status === 404, 'tenant 2 cannot read tenant 1\'s connection', msg(r));
  r = await act(S2, cA1.id, 'revoke');
  check(r.status === 404 && (await prisma.connectConnection.findUnique({ where: { id: cA1.id } })).state === 'active', 'tenant 2 cannot revoke it either', msg(r));
  r = await act(S1, cA2id, 'pause');
  check(r.status === 404, 'and tenant 1 cannot pause tenant 2\'s', msg(r));
  const l1 = (await call('GET', '/admin/connect/connections', { s: S1 })).data.map((c) => c.id);
  const l2 = (await call('GET', '/admin/connect/connections', { s: S2 })).data.map((c) => c.id);
  check(l1.includes(cA1.id) && l1.includes(cBid) && !l1.includes(cA2id) && l2.length === 1 && l2[0] === cA2id, 'each tenant lists only its own connections', `${l1.length}/${l2.length}`);

  section('Key rotation, both directions');
  const aConn1 = [...A.conns.values()].find((c) => c.remoteId === cA1.id);
  const kidBefore = (await conn(S1, cA1.id)).data.keys.find((k) => k.state === 'active').kid;
  r = await act(S1, cA1.id, 'rotate-keys');
  const keysAfter = r.data?.keys ?? [];
  check(r.status === 200 && keysAfter.find((k) => k.state === 'active')?.kid !== kidBefore && keysAfter.find((k) => k.kid === kidBefore)?.state === 'retiring' && aConn1.remoteKeys.size === 2,
    'rotated: peer A accepted a token request signed by the new key via the endorsed JWKS; the old key retires', JSON.stringify(keysAfter.map((k) => k.state)));
  r = await act(S1, cA1.id, 'test');
  check(r.status === 200 && r.data.passed === true, 'the connection test passes with the new key', JSON.stringify(r.data?.steps?.filter((x) => x.status === 'fail')));
  const staged = A.rotateOwnKey(aConn1);
  r = await A.token(aConn1, { key: staged });
  check(r.status === 200, 'peer A rotated: rem0te re-read its endorsed JWKS for the unknown key and issued a token', msg(r));
  A.promoteStaged(aConn1);
  check(((await prisma.connectConnection.findUnique({ where: { id: cA1.id } })).remoteKeys ?? []).length === 2, 'the peer\'s endorsed key set is stored', '');

  section('Pause and resume');
  const bConn = B.current;
  const tB = (await B.token(bConn)).body.access_token;
  r = await act(S1, cBid, 'pause');
  check(r.status === 200 && r.data.state === 'suspended' && JSON.stringify(r.data.allowedActions) === JSON.stringify(['resume', 'disconnect', 'revoke']), 'paused', msg(r));
  r = await B.token(bConn);
  check(r.status === 401 && r.body.error === 'invalid_client', 'a paused connection gets no token', msg(r));
  r = await B.call('POST', `${BASE}/v1/test`, tB, bConn, { body: {} });
  check(r.status === 401, 'and a token issued before the pause is refused', msg(r));
  r = await act(S1, cBid, 'resume');
  check(r.status === 200 && r.data.passed === true && r.data.connection.state === 'active', 'resume re-tests before it is active again', msg(r));

  section('Security failures block, never reconnect');
  const realB = B.installationId;
  B.installationId = randomUUID();
  r = await act(S1, cBid, 'test');
  B.installationId = realB;
  check(r.status === 200 && r.data.passed === false && r.data.connection.state === 'security_blocked' && r.data.connection.securityEvidence?.code === 'identity_changed' && JSON.stringify(r.data.connection.allowedActions) === '["revoke"]',
    'a changed installation identity blocks the connection with its evidence; only revoke is offered', msg(r));
  r = await B.token(bConn);
  check(r.status === 401, 'a blocked connection gets no token', msg(r));
  const d2 = await prisma.connectDestination.findUnique({ where: { connectionId: cA2id } });
  await prisma.connectDestination.update({ where: { connectionId: cA2id }, data: { digest: '0'.repeat(64) } });
  r = await act(S2, cA2id, 'test');
  await prisma.connectDestination.update({ where: { connectionId: cA2id }, data: { digest: d2.digest } });
  check(r.status === 200 && r.data.passed === false && r.data.steps.find((x) => x.id === 'discovery')?.code === 'destination_policy_unavailable', 'a tampered destination record refuses every outbound request (fail closed)', JSON.stringify(r.data?.steps?.[0]));

  section('Revoke, disconnect, and the peer\'s revocation');
  r = await act(S1, cBid, 'revoke');
  const keysB = await prisma.connectKey.findMany({ where: { connectionId: cBid } });
  check(r.status === 200 && r.data.state === 'revoked' && keysB.length > 0 && keysB.every((k) => k.privateKey === null) && (await prisma.connectSourceRule.count({ where: { connectionId: cBid } })) === 0,
    'revoked at once: every private key wiped, source rules removed, the rows kept', msg(r));
  r = await B.token(bConn);
  check(r.status === 403 && r.body.error === 'source_not_authorised', 'peer B is refused at the source layer from then on', msg(r));
  r = await act(S1, cA1.id, 'disconnect');
  check(r.status === 200 && r.data.state === 'revoked' && r.data.revokeReason === 'disconnected' && A.received.includes('connect.connection.revoked'), 'disconnect notified peer A with a signed connect.connection.revoked, then revoked', `${msg(r)} ${r.data?.revokeReason}`);
  const aConn2 = [...A.conns.values()].find((c) => c.remoteId === cA2id);
  r = await A.event(A.envelope('connect.connection.revoked'), aConn2);
  const after = await prisma.connectConnection.findUnique({ where: { id: cA2id } });
  check(r.status === 200 && after.state === 'revoked' && after.revokeReason === 'revoked_by_peer', 'peer A\'s signed revocation revokes tenant 2\'s connection (records kept)', msg(r));
  const hist = await prisma.activityLog.count({ where: { resource: 'connect_connection', resourceId: cA2id } });
  check(hist >= 6, 'the audit history of a revoked connection is kept', String(hist));

  section('v1 code flow, rem0te initiating (tenant 1 → peer B)');
  r = await call('POST', '/admin/connect/connections', { s: S1, body: { name: 'Hub B by code', url: 'https://peer-b.test', caPem: CA } });
  const cB2 = r.data;
  check(r.status === 201 && cB2.flow === 'code' && JSON.stringify(cB2.allowedActions) === '["pair_code","quick_connect","revoke"]', 'added; peer B offers the code flow only', msg(r));
  r = await act(S1, cB2.id, 'quick-connect', { requestedScopes: [] }, true);
  check(r.status === 400 && r.body?.code === 'extension_not_negotiated', 'Quick Connect is refused where it was not negotiated (use a code)', msg(r));
  const codeFromB = B.createCode(); secrets.push(codeFromB);
  r = await act(S1, cB2.id, 'pair-code', { code: 'QQQQQ-QQQQQ', requestedScopes: ['connection:read'] }, true);
  check(r.status === 400 && r.body?.code === 'invalid_pairing_code' && (await prisma.connectKey.count({ where: { connectionId: cB2.id, privateKey: { not: null } } })) === 0, 'a wrong code from peer B is refused and the attempt\'s key wiped', msg(r));
  r = await act(S1, cB2.id, 'pair-code', { code: codeFromB, requestedScopes: ['connection:read'] }, true);
  check(r.status === 200 && r.data.state === 'awaiting_remote_approval' && r.data.sas === B.current.sas, 'the right code: both sides show the same verification code', `${msg(r)} ${r.data?.sas} vs ${B.current.sas}`);
  B.approveAsResponder();
  r = await act(S1, cB2.id, 'check-status');
  check(r.status === 200 && r.data.status === 'approved', 'peer B approved; its signed result read', msg(r));
  r = await act(S1, cB2.id, 'grant', { sasConfirmed: true, inboundScopes: ['connection:read'], peerEgress: ['203.0.113.20'] }, true);
  check(r.status === 200 && r.data.state === 'testing' && r.data.sourceRules.some((x) => x.net === '203.0.113.20/32'), 'approved here, with peer B\'s egress admitted', msg(r));
  B.activate();
  r = await act(S1, cB2.id, 'activate');
  check(r.status === 200 && r.data.passed === true && r.data.connection.state === 'active', 'active after a passing test (code flow, rem0te as initiator)', JSON.stringify(r.data?.steps?.filter((x) => x.status === 'fail')));
  r = await B.token(B.current);
  check(r.status === 200 && r.body.scope === 'connection:read', 'peer B obtains a token here on the new connection', msg(r));

  section('Changing the master key (connect.master-key-rewrap): sealed keys rewrapped, audited, the previous key retired');
  const mkid = (h) => createHash('sha256').update(Buffer.from(h, 'hex')).digest('hex').slice(0, 16);
  const sealedIds = async () => (await prisma.connectKey.findMany({ where: { privateKey: { not: null } }, select: { privateKey: true } })).map((k) => k.privateKey.split('.')[1]);
  let ids = await sealedIds();
  check(ids.length >= 1 && ids.every((i) => i === mkid(MASTER)), 'every live private key is sealed under the master key\'s id', JSON.stringify([...new Set(ids)]));
  r = await call('GET', '/admin/connect/status', { s: S1 });
  check(r.status === 200 && r.data.masterKey && r.data.masterKey.previousConfigured === false && r.data.masterKey.sealedUnderPrevious === 0 && r.data.masterKey.sealedUnderUnknownKey === 0, 'the status shows no master key change in progress', msg(r));
  // 0.303 (connect.sync-queue-rewrap; the owner's decision of 2026-12-27): queued bodies under the old key are re-sealed too.
  const P = (await import(path.join(dist, 'connect', 'connect-sync-policy.js'))).default ?? (await import(path.join(dist, 'connect', 'connect-sync-policy.js')));
  const qPlain = Buffer.from(JSON.stringify({ id: 'q', data: { n: randomBytes(4).toString('hex') } }));
  const qIds = [randomUUID(), randomUUID(), randomUUID()];
  const qIns = (id, n, status, hex = MASTER) => prisma.$executeRawUnsafe(`INSERT INTO connect_event_queue (event_id, connection_id, seq, event_type, tenant, body, created_at, status, attempts, reached_attempts, next_attempt_at, owner_tenant)
    VALUES ($1, $2, $3, 'test.event', 'lr-1', $4, 0, $5, 0, 0, 4102444800, '')`, id, cB2.id, 900000 + n, P.seal({ id: mkid(hex), key: Buffer.from(hex, 'hex') }, P.sealAad(id, cB2.id), qPlain), status);
  await qIns(qIds[0], 0, 'pending'); await qIns(qIds[1], 1, 'pending'); await qIns(qIds[2], 2, 'delivered');
  const qBody = async (id) => (await prisma.$queryRawUnsafe('SELECT body, status, attempts::int AS attempts FROM connect_event_queue WHERE event_id = $1', id))[0];
  await stopApi();
  oldMasters.push(MASTER);
  PREVIOUS = MASTER; MASTER = randomBytes(32).toString('hex');
  const tRewrap = new Date();
  startApi(true); await waitUp();
  S1 = await signIn(admin1.email);
  let rewrapped = false;
  for (let i = 0; i < 60 && !rewrapped; i++) { await sleep(500); ids = await sealedIds(); rewrapped = ids.length > 0 && ids.every((x) => x === mkid(MASTER)); }
  check(rewrapped, 'with the new key and the old one as CONNECT_MASTER_KEY_PREVIOUS, every sealed private key is rewrapped under the new key at start', JSON.stringify([...new Set(ids)]));
  const qcv = (await prisma.connectQcAttempt.findMany({ select: { pkceVerifier: true } })).map((x) => x.pkceVerifier.split('.')[1]);
  check(qcv.length >= 1 && qcv.every((x) => x === mkid(MASTER)), 'and every Quick Connect verifier with them', JSON.stringify([...new Set(qcv)]));
  let rw = null;
  for (let i = 0; i < 40 && !rw; i++) { rw = await prisma.activityLog.findFirst({ where: { action: 'CONNECT_MASTER_KEY_REWRAPPED', createdAt: { gte: tRewrap } } }); if (!rw) await sleep(250); }
  check(!!rw && rw.metadata?.to_key_id === mkid(MASTER) && JSON.stringify(rw.metadata?.from_key_ids) === JSON.stringify([mkid(PREVIOUS)]) && rw.metadata?.keys_rewrapped >= ids.length && rw.metadata?.failed === 0 && !JSON.stringify(rw.metadata).includes(PREVIOUS) && !JSON.stringify(rw.metadata).includes(MASTER), 'audited (CONNECT_MASTER_KEY_REWRAPPED) with counts and key ids, never a key', JSON.stringify(rw?.metadata));
  r = await call('GET', '/admin/connect/status', { s: S1 });
  check(r.status === 200 && r.data.masterKey?.previousConfigured === true && r.data.masterKey.sealedUnderPrevious === 0 && r.data.masterKey.sealedUnderUnknownKey === 0 && !JSON.stringify(r.body).includes(mkid(PREVIOUS)), 'the status says a previous key is configured and nothing is left under it (counts only)', msg(r));
  {
    const openWith = (hex, id, body) => P.open((k) => (k === mkid(hex) ? Buffer.from(hex, 'hex') : undefined), P.sealAad(id, cB2.id), body);
    const [q0, q1, q2] = [await qBody(qIds[0]), await qBody(qIds[1]), await qBody(qIds[2])];
    check([q0, q1].every((q) => q.body.split('.')[1] === mkid(MASTER) && q.status === 'pending' && q.attempts === 0) && openWith(MASTER, qIds[0], q0.body).equals(qPlain) && openWith(MASTER, qIds[1], q1.body).equals(qPlain),
      '0.303: pending queued bodies under the previous key are re-sealed under the new one, the same bytes, nothing else of the row changed', JSON.stringify([q0, q1].map((q) => [q.body.split('.')[1], q.status, q.attempts])));
    check(q2.body.split('.')[1] === mkid(PREVIOUS), '0.303: a delivered one is left as it was');
    check(rw.metadata?.queued_bodies_resealed >= 2 && r.data.masterKey.queuedBodiesUnderPrevious === 0, '0.303: counted in the audit row (queued_bodies_resealed); the page\'s count of queued bodies under the previous key is 0', JSON.stringify([rw.metadata, r.data.masterKey]));
    // 0246's trigger: a body change only as a declared re-seal to the declared key, changing nothing else of a pending row.
    const tryUpd = async (setKey, sql, ...args) => { try { await prisma.$transaction(async (tx) => { if (setKey) await tx.$executeRawUnsafe(`SELECT set_config('rem0te.connect_queue_reseal', $1, true)`, setKey); await tx.$executeRawUnsafe(sql, ...args); }); return 'updated'; } catch (e) { return /keeps its id, connection, owner, tenant, type and body/.test(String(e.message)) ? 'refused' : String(e.message).slice(0, 160); } };
    const other = randomBytes(32);
    const under = (hex, id, plainBytes = qPlain) => P.seal({ id: mkid(hex), key: Buffer.from(hex, 'hex') }, P.sealAad(id, cB2.id), plainBytes);
    const fresh = randomUUID();
    await qIns(fresh, 3, 'pending', PREVIOUS);
    check(await tryUpd(null, 'UPDATE connect_event_queue SET body = $1 WHERE event_id = $2', under(MASTER, fresh), fresh) === 'refused', '0.303: a body change that is not a declared re-seal is refused');
    check(await tryUpd(mkid(MASTER), "UPDATE connect_event_queue SET body = $1, status = 'cancelled' WHERE event_id = $2", under(MASTER, fresh), fresh) === 'refused', '0.303: a re-seal that changes anything else of the row is refused');
    check(await tryUpd(mkid(MASTER), 'UPDATE connect_event_queue SET body = $1 WHERE event_id = $2', P.seal({ id: 'feedfeedfeedfeed', key: other }, P.sealAad(fresh, cB2.id), qPlain), fresh) === 'refused', '0.303: a re-seal under another key than the declared one is refused');
    check(await tryUpd(mkid(MASTER), 'UPDATE connect_event_queue SET body = $1 WHERE event_id = $2', under(MASTER, qIds[2]), qIds[2]) === 'refused', '0.303: a re-seal of a delivered row is refused');
    check(await tryUpd(mkid(MASTER), 'UPDATE connect_event_queue SET body = $1 WHERE event_id = $2', under(MASTER, fresh), fresh) === 'updated', '0.303: a declared re-seal of a pending row, body only, is accepted (the service checked the bytes first)');
    check(await tryUpd(mkid(MASTER), 'UPDATE connect_event_queue SET body = $1 WHERE event_id = $2', under(MASTER, fresh), fresh) === 'refused', '0.303: one already under the target key is not re-sealed again');
    await prisma.$executeRawUnsafe('DELETE FROM connect_event_queue WHERE event_id = ANY($1::text[])', [...qIds, fresh]);
  }
  await stopApi();
  PREVIOUS = null;
  startApi(true); await waitUp();
  S1 = await signIn(admin1.email);
  r = await B.token(B.current);
  check(r.status === 200 && r.body.scope === 'connection:read', 'with the previous key removed, the rewrapped connection key still signs: peer B obtains a token', msg(r));
  r = await call('GET', '/admin/connect/status', { s: S1 });
  check(r.status === 200 && r.data.masterKey?.previousConfigured === false && r.data.masterKey.sealedUnderUnknownKey === 0, 'and nothing is under a key this server does not hold', msg(r));

  section('No secrets in the log, the console or the audit rows');
  const view = JSON.stringify((await conn(S1, cA1.id)).body) + JSON.stringify((await call('GET', '/admin/connect/connections', { s: S1 })).body);
  check(!/a8ck1\.|privateKey|BEGIN PRIVATE|pkceVerifier|client_assertion/.test(view) && !secrets.some((c) => view.includes(c)), 'the console answers carry no key, envelope, verifier or code');
  const rows = await prisma.activityLog.findMany({ where: { resource: 'connect_connection' }, select: { metadata: true } });
  const audit = JSON.stringify(rows);
  check(rows.length > 20 && !/[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}/.test(audit) && !secrets.some((c) => audit.includes(c)) && !audit.includes(tokA), 'no JWS, token or code in any Connect audit row', String(rows.length));
  const log = apiLog();
  check(!log.includes(MASTER) && oldMasters.every((k) => !log.includes(k)) && !secrets.some((c) => log.includes(c)) && !log.includes(tokA) && !/[\w-]{20,}\.[\w-]{20,}\.[\w-]{20,}/.test(log), 'nor in the API\'s log');
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e).slice(0, 2000));
  console.error(e);
  console.error(apiLog().slice(-3000));
} finally {
  await stopApi();
  await Promise.all([A.close(), B.close(), X.close()]);
  try {
    await clearConnectFixtures(prisma, created.seedOwner);
    await prisma.connectConnection.deleteMany({ where: { tenantId: { in: created.tenants } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
    await prisma.role.deleteMany({ where: { id: { in: created.roles } } }).catch(() => {});
    await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } }).catch(() => {});
  } catch (e) { fail++; failures.push('Connect fixture cleanup failed'); console.error('cleanup:', String(e)); }
  rmSync(tmp, { recursive: true, force: true });
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
