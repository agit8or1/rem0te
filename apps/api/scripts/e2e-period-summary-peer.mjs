#!/usr/bin/env node
/**
 * End-to-end proof of 0.296 (§303, cs.period-summary-peer,
 * cs.summary-assets-peer): rem0te's side of PROPOSED P32 (period summaries
 * and device change history) and P33 (hardware, warranty, backup and
 * protection in the P10 summary), behind P19's double opt-in, against a
 * loopback reference peer.
 *
 * Self-contained: TEST-ONLY keys made here, a peers file, a FAKE ClientSt0r
 * (a signed capabilities document whose `features` the suite changes), and the
 * compiled API, started twice:
 *
 *   1. switch OFF (it names other proposals), the peer listing both: both P32
 *      routes are 404 with the contract's body, unsigned, before the
 *      delegation token is consumed; the P10 summary carries none of P33's
 *      groups; nothing is advertised; the peer is not even asked;
 *   2. switch ON for both, and the peer's list changed between steps:
 *      listing neither → off as in 1 (one side alone is off); listing only
 *      period_summary_v1 → P32 on and P33 still off (each is its own
 *      feature); listing both → advertised (contract_revision still 3), the
 *      period summary and every change page signed rem0te-http-resp-v1 over
 *      the request nonce and verifying, parsed against the proposed schemas,
 *      device_counts read from the business's inventory snapshot in the
 *      period, the change history paged with `after`, values naming the
 *      computer withheld and addresses redacted, another business's data 404
 *      (or 403 for the wrong organization), a partial reader refused the
 *      summary, P33's groups present for the owner, `backup` null for a
 *      technician without backups:view and `protection` absent without
 *      security:view, a replay refused, an `integration` pause refusing the
 *      reads; and when the peer stops listing them, off again.
 *
 * It writes rows and starts an API, so it refuses any database whose name
 * does not contain "scratch" or "test", and production ports:
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_ps_scratch node scripts/e2e-period-summary-peer.mjs
 *
 * Ports 5351 (API) and 5352 (reference peer). REFERENCE-PEER-TESTED: a
 * loopback stand-in for ClientSt0r, never a real one; nothing here has been
 * exchanged with a real ClientSt0r.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'integration/crypto.js'));
const K = require(path.join(dist, 'integration/contract.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.PERIOD_PEER_API_PORT ?? 5351);
const PEER_PORT = Number(process.env.PERIOD_PEER_PEER_PORT ?? 5352);
for (const p of [PORT, PEER_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}: that is a production port.`); process.exit(2); }
const BASE = `http://127.0.0.1:${PORT}`;
const API = `${BASE}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const TAG = `PS${sfx}`;
const PW = 'period-peer-e2e-password-1';
const P32 = 'period_summary_v1', P33 = 'summary_assets_v1';
const PAGE = 3;
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;

let pass = 0, fail = 0; const failures = [];
const ok = (n) => { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); };
const bad = (n, d) => { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); };
const check = (c, n, d = '') => (c ? ok(n) : bad(n, d));
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const J = (x) => JSON.stringify(x);
let ipN = 0;
const blk = randomBytes(2).readUInt16BE(0);
const ip = () => { const n = blk + ipN++; return `10.${(n >> 16) & 255 || 9}.${(n >> 8) & 255}.${(n & 255) || 1}`; };
const day = (t) => new Date(t).toISOString().slice(0, 10);

// ── Keys and peers file (TEST-ONLY, made here) ──────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-ps-'));
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const self = pair(), peerReq = pair(), peerDel = pair();
writeFileSync(path.join(tmp, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const AUD = 'rem0te:pslab', PEER_AUD = 'clientst0r:pslab', PEER = 'clientst0r-pslab', SELF_KID = 'rem0te-pslab-1';

// ── Reference ClientSt0r: a signed capabilities document ─────────────────────
const peer = { features: [P32, P33], capsRequests: 0, badSignatures: 0 };
function readBody(req) { return new Promise((r) => { const c = []; req.on('data', (d) => c.push(d)); req.on('end', () => r(Buffer.concat(c))); }); }
function reply(res, req, status, obj) {
  const text = J(obj);
  const sig = C.signEd25519(peerReq.privateKey, C.responseSigningString(req.headers['rem0te-nonce'], C.sha256Hex(Buffer.from(text))));
  res.writeHead(status, { 'content-type': 'application/json', 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-response-signature': sig }).end(text);
}
const fake = createServer(async (req, res) => {
  const body = await readBody(req);
  const okSig = req.headers['rem0te-key-id'] === `rem0te/${SELF_KID}` && C.verifyEd25519(self.publicKey, C.requestSigningString({
    audience: PEER_AUD, method: req.method, pathWithQuery: req.url, timestamp: req.headers['rem0te-timestamp'], nonce: req.headers['rem0te-nonce'], bodySha256: C.sha256Hex(body),
  }), req.headers['rem0te-signature']);
  if (!okSig) { peer.badSignatures++; res.writeHead(401).end(); return; }
  if (req.method === 'GET' && req.url === '/api/integration/v1/capabilities') {
    peer.capsRequests++;
    reply(res, req, 200, { contract: 'ticket-rmm-v1', peer_id: PEER, inference_tasks: [{ task: 'ticket_triage_v1', model_profiles: ['triage-fast'] }], features: peer.features });
    return;
  }
  if (req.method === 'POST' && req.url === '/api/integration/v1/events') { res.writeHead(204).end(); return; }
  res.writeHead(404).end();
});
await new Promise((r) => fake.listen(PEER_PORT, '127.0.0.1', r));
const FAKE = `http://127.0.0.1:${PEER_PORT}`;
const peersFile = path.join(tmp, 'peers.json');
writeFileSync(peersFile, J({
  self: { keyId: SELF_KID, privateKeyFile: path.join(tmp, 'self.pem') },
  peers: [{
    id: PEER, audience: AUD, peerAudience: PEER_AUD,
    requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }],
    delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }],
    inferenceUrl: `${FAKE}/api/integration/v1/inference`, eventsUrl: `${FAKE}/api/integration/v1/events`,
    capabilitiesUrl: `${FAKE}/api/integration/v1/capabilities`, modelProfiles: ['triage-fast'],
  }],
}));

// ── API ─────────────────────────────────────────────────────────────────────
const baseEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  INTEGRATION_PEERS_FILE: peersFile, INTEGRATION_WORKER_INLINE: 'false',
  // Ask the peer every time, so the suite can change its document between steps.
  INTEGRATION_CAPABILITIES_TTL_MS: '0',
  INTEGRATION_CHANGES_PAGE_TEST: String(PAGE),
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', INVENTORY_SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SCORE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off',
  STALE_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', DEVICE_DUPLICATE_SWEEP: 'off',
  FRONTEND_URL: 'https://rem0te.pslab.example', VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
delete baseEnv.CLIENTST0R_PROPOSED_FEATURES;
let api;
function startApi(extra) {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: { ...baseEnv, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null || api.signalCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}

// ── Signed peer client (what a ClientSt0r would do) ──────────────────────────
function token({ sub, org, scope, ttl = 120, jti }) {
  const now = Math.floor(Date.now() / 1000);
  return C.signJws(peerDel.privateKey, 'del-1', { iss: PEER, aud: AUD, sub, org, scope, iat: now, exp: now + ttl, jti: jti ?? randomBytes(16).toString('hex') });
}
function signedHeaders(method, p, delegation, nonce) {
  const t = String(Math.floor(Date.now() / 1000)), n = nonce ?? randomBytes(18).toString('base64url');
  const sig = C.signEd25519(peerReq.privateKey, C.requestSigningString({ audience: AUD, method, pathWithQuery: p, timestamp: t, nonce: n, bodySha256: C.sha256Hex(Buffer.from('')) }));
  return { nonce: n, headers: { 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-timestamp': t, 'rem0te-nonce': n, 'rem0te-signature': sig, ...(delegation ? { 'rem0te-delegation': delegation } : {}) } };
}
async function send(p, headers, nonce) {
  const r = await fetch(`${BASE}${p}`, { method: 'GET', headers });
  const raw = Buffer.from(await r.arrayBuffer());
  let j; try { j = JSON.parse(raw.toString('utf8')); } catch { j = raw.toString('utf8'); }
  const keyId = r.headers.get('rem0te-key-id'), rsig = r.headers.get('rem0te-response-signature');
  const verified = keyId === `rem0te/${SELF_KID}` && !!rsig && C.verifyEd25519(self.publicKey, C.responseSigningString(nonce, C.sha256Hex(raw)), rsig);
  return { status: r.status, body: j, raw, verified, headers: r.headers, signed: !!rsig };
}
async function get(p, { sub = 'cs-owner-a', org, scope, jti, delegation } = {}) {
  const d = delegation === undefined ? token({ sub, org, scope, jti }) : delegation;
  const h = signedHeaders('GET', p, d);
  return send(p, h.headers, h.nonce);
}
const code = (r) => r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
async function capabilities() {
  const p = '/api/integration/v1/capabilities';
  const h = signedHeaders('GET', p, null);
  return send(p, h.headers, h.nonce);
}
/** The contract's own 404 body: the off answer, unsigned. */
const isOff = (r) => r.status === 404 && J(r.body) === J({ error: { code: 'NOT_FOUND', message: 'Not found' } }) && !r.signed;

// ── Console client ──────────────────────────────────────────────────────────
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
async function takeSnapshot(s, businessId) {
  const r = await fetch(`${API}/inventory/snapshots`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), cookie: s.cookie }, body: J({ businessId }) });
  const j = await r.json().catch(() => null);
  if (r.status !== 201 && r.status !== 200) throw new Error(`take snapshot: ${r.status} ${J(j)}`);
  return j.data;
}

const created = { businesses: [], users: [] };
let A, B;

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Business A and B, owners, two Business Users of A, history rows, mappings');
  A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `ps-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'PS', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), partA = await mkUser('part-a'), secA = await mkUser('sec-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  // partA: sees computers, no security:view, no backups:view; secA: security:view too, still no backups:view.
  await prisma.membership.create({ data: { userId: partA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'integration:ticket_analysis'] } });
  await prisma.membership.create({ data: { userId: secA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'security:view', 'integration:ticket_analysis'] } });
  const now = Date.now();
  const base = { tenantId: tenant.id, customerId: A.id, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now - 2 * MIN), createdAt: new Date(now - 60 * DAY), deviceClass: 'WORKSTATION', updateChannel: 'signed', agentVersion: '0.296.0' };
  const mk = (n, name, extra = {}) => Array.from({ length: n }, (_, i) => ({ ...base, name: `${TAG}-${name}-${i}`, hostname: `${TAG}-${name}-${i}.corp.example`.toLowerCase(), ...extra }));
  await prisma.endpoint.createMany({ data: [
    ...mk(4, 'ws', { warrantyStartsAt: new Date('2024-01-01T00:00:00Z'), warrantyEndsAt: new Date(now + 400 * DAY), warrantySource: 'dell', warrantyCheckedAt: new Date(now - DAY) }),
    ...mk(2, 'srv', { deviceClass: 'SERVER', platform: 'Linux', updateChannel: null }),
    // Visible to the owner only: a Business User sees an ASSIGNED_USERS computer only when assigned.
    ...mk(1, 'hidden', { accessMode: 'ASSIGNED_USERS' }),
  ] });
  await prisma.endpoint.createMany({ data: Array.from({ length: 3 }, (_, i) => ({ ...base, customerId: B.id, name: `${TAG}-b-${i}`, hostname: `${TAG}-b-${i}.corp.example`.toLowerCase() })) });
  const a0 = await prisma.endpoint.findFirst({ where: { customerId: A.id, name: `${TAG}-ws-0` } });
  const hidden = await prisma.endpoint.findFirst({ where: { customerId: A.id, name: `${TAG}-hidden-0` } });
  const b0 = await prisma.endpoint.findFirst({ where: { customerId: B.id } });
  await prisma.endpointInventory.create({ data: {
    endpointId: a0.id, manufacturer: 'Dell Inc.', model: 'Latitude 7440', cpuModel: '13th Gen Intel(R) Core(TM) i7-1365U', memoryTotalMb: 16384,
    disks: [{ drive: 'C:', label: 'OS', fsType: 'NTFS', totalBytes: 512_000_000_000, freeBytes: 100_000_000_000 }], chassisType: 'Notebook',
    biosDate: new Date('2025-03-01T00:00:00Z'), serialNumber: `${TAG}SERIAL9`, collectedAt: new Date(now - HOUR),
  } });
  // a0's change history, oldest first; one row written while it belonged to B (customer B) must never be read for A.
  const at = (m) => new Date(now - 3 * DAY + m * MIN);
  const H = [
    { category: 'software', change: 'added', subject: '7-Zip', before: null, after: '24.08' },
    { category: 'identity', change: 'changed', subject: 'Hostname', before: `${TAG}-old-host`, after: `${TAG}-ws-0` },
    { category: 'network', change: 'changed', subject: 'Ethernet ipv4', before: '192.168.10.5', after: '10.20.30.40' },
    { category: 'network', change: 'added', subject: 'Wi-Fi', before: null, after: 'aa:bb:cc:dd:ee:ff' },
    { category: 'hardware', change: 'changed', subject: 'Serial number', before: `${TAG}OLDSERIAL`, after: `${TAG}SERIAL9` },
    { category: 'agent', change: 'reenrolled', subject: 'with the same device secret', before: `${TAG}-ws-0`, after: `${TAG}-ws-0` },
    { category: 'agent', change: 'replaces', subject: `${TAG}-ws-0-old` },
    { category: 'identity', change: 'changed', subject: 'Name', before: `${TAG} Reception`, after: `${TAG} Jane laptop` },
  ];
  for (let i = 0; i < H.length; i++) await prisma.endpointChange.create({ data: { endpointId: a0.id, customerId: A.id, detectedAt: at(i), ...H[i] } });
  const foreign = await prisma.endpointChange.create({ data: { endpointId: a0.id, customerId: B.id, detectedAt: at(3.5), category: 'software', change: 'added', subject: `${TAG}-written-under-B`, after: '1.0' } });
  const bChange = await prisma.endpointChange.create({ data: { endpointId: b0.id, customerId: B.id, detectedAt: at(1), category: 'software', change: 'added', subject: `${TAG}-b-software`, after: '1' } });
  const ORG_A = `org-a-${sfx}`, ORG_B = `org-b-${sfx}`, ORG_X = `org-unmapped-${sfx}`;
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_A, customerId: A.id, tenantId: tenant.id, createdById: 'ps' } });
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_B, customerId: B.id, tenantId: tenant.id, createdById: 'ps' } });
  const mapT = (org, ext, u) => prisma.integrationTechnicianMapping.create({ data: { peerId: PEER, externalOrgId: org, externalTechnicianId: ext, userId: u.id, createdById: 'ps' } });
  await mapT(ORG_A, 'cs-owner-a', ownerA); await mapT(ORG_B, 'cs-owner-b', ownerB); await mapT(ORG_A, 'cs-part-a', partA); await mapT(ORG_A, 'cs-sec-a', secA);
  await mapT(ORG_A, 'cs-owner-b-in-a', ownerB); // mapped in A, but no access to A
  const names = (await prisma.endpoint.findMany({ where: { customerId: { in: [A.id, B.id] } }, select: { name: true, hostname: true } })).flatMap((e) => [e.name, e.hostname]);
  const leaks = (text) => names.filter((s) => s && text.includes(s)).length + (text.includes(TAG) ? 1 : 0)
    + ['192.168.10.5', '10.20.30.40', 'aa:bb:cc:dd:ee:ff', 'SERIAL'].filter((s) => text.includes(s)).length;
  check(true, `A: 7 computers (one ASSIGNED_USERS), B: 3; a0 has ${H.length} change rows of A and one written under B`);

  const today = day(now), weekAgo = day(now - 6 * DAY);
  const psPath = (org, q = `?from=${weekAgo}&to=${today}`) => `/api/integration/v1/organizations/${encodeURIComponent(org)}/period-summary${q}`;
  const chPath = (id, org, after) => `/api/integration/v1/computers/${id}/changes?organization_id=${encodeURIComponent(org)}${after ? `&after=${after}` : ''}`;
  const sumPath = (id, org) => `/api/integration/v1/computers/${id}/summary?organization_id=${encodeURIComponent(org)}`;
  const P33_KEYS = ['hardware', 'warranty', 'backup', 'protection'];
  const offChecks = async (label) => {
    const jti = randomBytes(16).toString('hex');
    const r1 = await get(psPath(ORG_A), { org: ORG_A, scope: 'reports:read', jti });
    const r2 = await get(chPath(a0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(isOff(r1) && isOff(r2), `${label}: the period summary and the change history are 404 with the contract's body, unsigned`, `${msg(r1)} | ${msg(r2)}`);
    check(await prisma.integrationReplayGuard.findUnique({ where: { key: `${PEER}:jti:${jti}` } }) === null, `${label}: the delegation token was not consumed (404 before it is read)`);
    const s = await get(sumPath(a0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(s.status === 200 && P33_KEYS.every((k) => !(k in s.body)) && K.ComputerSummary.safeParse(s.body).success, `${label}: the P10 summary is revision 3's, without hardware, warranty, backup or protection`, msg(s));
  };

  // ── 1. switch off, peer on ─────────────────────────────────────────────────
  section('1 — CLIENTST0R_PROPOSED_FEATURES does not name them (the peer lists both): off, not advertised, the peer not asked');
  startApi({ CLIENTST0R_PROPOSED_FEATURES: 'security_findings_v1,device_identity_v1' });
  await waitUp();
  {
    const caps0 = peer.capsRequests;
    const c = await capabilities();
    check(c.status === 200 && c.body.contract_revision === 3 && !('proposed_features' in c.body) && K.Capabilities.safeParse(c.body).success, '/capabilities: revision 3, no proposed_features, the strict revision-3 schema still parses', msg(c));
    await offChecks('switch off');
    // device_identity_v1 is on in the switch and the peer does not list it: the summary asks the peer for that one only.
    check(peer.capsRequests - caps0 <= 1, 'the peer was not asked about P32 or P33 (the switch is checked first)', `${peer.capsRequests - caps0} asks`);
  }
  await stopApi();

  // ── 2. switch on, the peer's list changes ──────────────────────────────────
  startApi({ CLIENTST0R_PROPOSED_FEATURES: `security_findings_v1,${P32},${P33}` });
  await waitUp();
  const S = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email) };

  section('2a — the switch names both, the peer lists neither: off');
  peer.features = ['security_findings_v1'];
  {
    const caps0 = peer.capsRequests;
    const c = await capabilities();
    check(c.status === 200 && !('proposed_features' in c.body) && K.Capabilities.safeParse(c.body).success, '/capabilities: not advertised', msg(c));
    await offChecks('peer off');
    check(peer.capsRequests > caps0, 'the peer\'s signed capabilities were read');
  }

  section('2b — the peer lists only period_summary_v1: P32 on, P33 still off (each is its own feature)');
  peer.features = ['security_findings_v1', P32];
  {
    const c = await capabilities();
    check(c.status === 200 && J(c.body.proposed_features) === J([P32]), '/capabilities names period_summary_v1 only', msg(c));
    const r = await get(psPath(ORG_A), { org: ORG_A, scope: 'reports:read' });
    check(r.status === 200 && r.verified, 'the period summary answers, signed', msg(r));
    const s = await get(sumPath(a0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(s.status === 200 && P33_KEYS.every((k) => !(k in s.body)), 'the P10 summary still has none of P33\'s groups', msg(s));
  }

  section('3 — both: advertised; the period summary, signed, from the stored figures and the snapshot');
  peer.features = ['security_findings_v1', P32, P33];
  const snapA = await takeSnapshot(S.ownerA, A.id);
  await takeSnapshot(S.ownerB, B.id);
  {
    const c = await capabilities();
    check(c.status === 200 && c.body.contract_revision === 3 && J(c.body.proposed_features) === J([P32, P33]) && !c.body.capabilities.includes(P32) && !c.body.capabilities.includes(P33),
      '/capabilities names both in proposed_features only (contract_revision 3, not revision-3 capabilities)', msg(c));
    const r = await get(psPath(ORG_A), { org: ORG_A, scope: 'reports:read' });
    check(r.status === 200 && r.verified, 'the period summary answers 200, signed rem0te-http-resp-v1 over our nonce with rem0te\'s integration key, and verifies', msg(r));
    const p = K.PeriodSummary.safeParse(r.body);
    check(p.success && r.body.organization_id === ORG_A, 'it parses against P32\'s proposed (strict) schema: no field beyond P32', J(p.error?.issues?.slice(0, 3)));
    check(r.body.from === `${weekAgo}T00:00:00.000Z` && r.body.to === new Date(Date.parse(`${today}T00:00:00Z`) + DAY).toISOString(), 'from and to are the period\'s UTC day bounds (to exclusive)', `${r.body.from} ${r.body.to}`);
    const dc = r.body.figures?.device_counts;
    const snapRow = await prisma.inventorySnapshot.findUnique({ where: { id: snapA.snapshot_id } });
    check(dc?.source === 'inventory_snapshots' && dc.values.members === 7 && dc.values['state:active'] === 7 && dc.values['class:server'] === 2 && dc.values['platform:linux'] === 2
      && dc.observed_at === snapRow.takenAt.toISOString() && dc.completeness_percent === 100, 'device_counts is A\'s inventory snapshot in the period (7 members: 5 workstations, 2 servers), observed when it was taken', J(dc));
    const av = r.body.figures.availability_minutes;
    check(av.source === 'staleness_sweep' && typeof av.completeness_percent === 'number' && 'expected' in av.values, 'the other figures are the local period summary\'s (availability from the staleness sweep\'s history)', J(av));
    check(!/eligib|billab|price|invoice/i.test(r.raw.toString()), 'no price, eligibility or invoice word anywhere');
    check(leaks(r.raw.toString()) === 0, 'no computer name, hostname, address or serial anywhere');
    const old = await get(psPath(ORG_A, `?from=${day(now - 40 * DAY)}&to=${day(now - 30 * DAY)}`), { org: ORG_A, scope: 'reports:read' });
    check(old.status === 200 && old.body.figures.device_counts.completeness_percent === 0 && J(old.body.figures.device_counts.values) === '{}' && old.body.figures.device_counts.observed_at === null,
      'a period with no snapshot: device_counts 0% complete with no count, never zero devices', msg(old));
    const badP = await get(psPath(ORG_A, `?from=${today}&to=${weekAgo}`), { org: ORG_A, scope: 'reports:read' });
    check(badP.status === 400 && !badP.signed, 'a backwards period is 400, unsigned', msg(badP));
    const bOwn = await get(psPath(ORG_B), { org: ORG_B, sub: 'cs-owner-b', scope: 'reports:read' });
    check(bOwn.status === 200 && bOwn.verified && bOwn.body.organization_id === ORG_B && bOwn.body.figures.device_counts.values.members === 3, 'B\'s own organization reads B\'s figures (3 members), never A\'s', msg(bOwn));
  }

  section('3 — the change history: signed pages, paged with after, A\'s rows only, redacted');
  {
    const pages = []; let after = null;
    for (let i = 0; i < 10; i++) {
      const r = await get(chPath(a0.id, ORG_A, after), { org: ORG_A, scope: 'computers:read' });
      if (r.status !== 200) { bad('a change page answers', msg(r)); break; }
      pages.push(r);
      after = r.body.next_after;
      if (!after) break;
    }
    const rows = pages.flatMap((r) => r.body.changes);
    check(pages.length === 3 && pages.every((r) => r.verified), `${PAGE} rows a page: 3 pages, every one signed and verifying`, `${pages.length} pages`);
    check(pages.every((r) => K.ComputerChanges.safeParse(r.body).success && r.body.rem0te_endpoint_id === a0.id && r.body.organization_id === ORG_A), 'every page parses against P32\'s proposed (strict) changes schema');
    check(rows.length === H.length && new Set(rows.map((c) => c.change_id)).size === H.length, `all ${H.length} of A's rows, none twice`, String(rows.length));
    check(!rows.some((c) => c.change_id === foreign.id), 'the row written while the computer belonged to B is never read for A');
    check(rows.map((c) => c.detected_at).every((d, i, a) => i === 0 || a[i - 1] <= d), 'oldest first');
    const host = rows.find((c) => c.subject === 'Hostname'), name = rows.find((c) => c.subject === 'Name'), ser = rows.find((c) => c.subject === 'Serial number');
    check(host?.category === 'identity' && host.before === null && host.after === null && name?.before === null && ser?.before === null && ser?.after === null, 'hostname, console name and serial: subject kept, values withheld');
    const net = rows.find((c) => c.subject === 'Ethernet ipv4'), wifi = rows.find((c) => c.subject === 'Wi-Fi');
    check(net?.before === '[ip]' && net.after === '[ip]' && wifi?.after === '[mac]', 'addresses are redacted', J([net, wifi]));
    const life = rows.filter((c) => c.category === 'lifecycle');
    check(life.length === 2 && life.every((c) => c.before === null && c.after === null), 're-enrolment and the duplicate link are lifecycle rows with no values', J(life));
    check(pages.every((r) => leaks(r.raw.toString()) === 0), 'no computer name, hostname, address or serial in any page');
    const badAfter = await get(chPath(a0.id, ORG_A, bChange.id), { org: ORG_A, scope: 'computers:read' });
    check(badAfter.status === 400 && !badAfter.signed, 'after naming another computer\'s (B\'s) change is 400', msg(badAfter));
  }

  section('3 — scope: exactly the peer\'s mapped business');
  {
    const other = await get(chPath(b0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(other.status === 404 && code(other) === 'NOT_FOUND' && !other.signed, 'B\'s computer asked through A\'s organization is 404', msg(other));
    const missing = await get(chPath('cnosuchcomputer000', ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(missing.status === 404 && J(missing.body) === J(other.body), '… indistinguishable from a computer that does not exist', msg(missing));
    const hid = await get(chPath(hidden.id, ORG_A), { org: ORG_A, sub: 'cs-part-a', scope: 'computers:read' });
    check(hid.status === 404, 'a computer of A the technician cannot see is 404', msg(hid));
    const cross = await get(psPath(ORG_B), { org: ORG_A, scope: 'reports:read' });
    check(cross.status === 403, 'organization_id other than the token\'s is 403', msg(cross));
    const noAccess = await get(psPath(ORG_A), { org: ORG_A, sub: 'cs-owner-b-in-a', scope: 'reports:read' });
    check(noAccess.status === 403, 'a technician mapped in A with no access to A is 403', msg(noAccess));
    const part = await get(psPath(ORG_A), { org: ORG_A, sub: 'cs-part-a', scope: 'reports:read' });
    check(part.status === 403 && code(part) === 'WHOLE_CUSTOMER_REQUIRED', 'a Business User who sees only part of A is refused the summary (403 WHOLE_CUSTOMER_REQUIRED)', msg(part));
    const unmapped = await get(psPath(ORG_X), { org: ORG_X, scope: 'reports:read' });
    check(unmapped.status === 403, 'an organization not mapped to this peer is 403', msg(unmapped));
    const scope = await get(psPath(ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(scope.status === 401 && code(scope) === 'DELEGATION_INVALID', 'a summary token without reports:read is refused', msg(scope));
    const scope2 = await get(chPath(a0.id, ORG_A), { org: ORG_A, scope: 'reports:read' });
    check(scope2.status === 401, 'a changes token without computers:read is refused', msg(scope2));
    const none = await get(psPath(ORG_A), { org: ORG_A, delegation: null });
    check(none.status === 401, 'no delegation token is refused', msg(none));
  }

  section('3 — P33 in the P10 summary: present for the owner, backup only with backups:view, protection only with security:view');
  {
    const s = await get(sumPath(a0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    const p = K.ComputerSummaryProposed.safeParse(s.body);
    check(s.status === 200 && p.success, 'the owner\'s summary parses against the proposed summary schema', J(p.error?.issues?.slice(0, 3)) + msg(s));
    check(s.body.hardware?.manufacturer === 'Dell Inc.' && s.body.hardware.memory_mb === 16384 && s.body.hardware.disks_total_bytes === 512_000_000_000 && s.body.hardware.bios_date === '2025-03-01',
      'hardware: the inventory facts', J(s.body.hardware));
    check(s.body.warranty?.source === 'dell' && s.body.warranty.ends_at !== null, 'warranty: the stored dates and source', J(s.body.warranty));
    check(s.body.backup !== null && typeof s.body.backup === 'object' && s.body.backup.verdict === 'unknown' && !('restore' in s.body.backup),
      'backup for the owner (backups:view): an object; no linked asset is unknown, never "not backed up"; no restore claim', J(s.body.backup));
    check(['pass', 'fail', 'unknown', 'not_applicable'].includes(s.body.protection?.av) && Object.keys(s.body.protection).length === 4, 'protection: P17\'s closed values only', J(s.body.protection));
    check(leaks(s.raw.toString()) === 0, 'no name, hostname or serial in the summary');
    const sec = await get(sumPath(a0.id, ORG_A), { org: ORG_A, sub: 'cs-sec-a', scope: 'computers:read' });
    check(sec.status === 200 && sec.body.backup === null && 'protection' in sec.body && K.ComputerSummaryProposed.safeParse(sec.body).success, 'a technician without backups:view: backup null; with security:view, protection present', msg(sec));
    const part = await get(sumPath(a0.id, ORG_A), { org: ORG_A, sub: 'cs-part-a', scope: 'computers:read' });
    check(part.status === 200 && part.body.backup === null && !('protection' in part.body) && 'hardware' in part.body, 'without security:view either: backup null and no protection', msg(part));
    const otherB = await get(sumPath(b0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(otherB.status === 404 && !('hardware' in (otherB.body ?? {})), 'B\'s computer\'s summary through A is 404', msg(otherB));
  }

  section('3 — replay: refused when replayed');
  {
    const p = psPath(ORG_A);
    const d = token({ sub: 'cs-owner-a', org: ORG_A, scope: 'reports:read' });
    const h = signedHeaders('GET', p, d);
    const r1 = await send(p, h.headers, h.nonce);
    const r2 = await send(p, h.headers, h.nonce);
    check(r1.status === 200 && r1.verified && r2.status === 401 && code(r2) === 'REPLAYED' && !r2.signed, 'the same signed request sent twice: the second is 401 REPLAYED, unsigned', `${r1.status} ${msg(r2)}`);
    const h3 = signedHeaders('GET', p, d);
    const r3 = await send(p, h3.headers, h3.nonce);
    check(r3.status === 401, 'a fresh nonce with the same delegation token (jti) is refused too', msg(r3));
  }

  section('3 — containment: an integration pause refuses the reads and drops P33\'s groups');
  {
    const p = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['integration'], reason: `${TAG} pause`, setById: ownerA.id, setBy: 'msp' } });
    const r = await get(psPath(ORG_A), { org: ORG_A, scope: 'reports:read' });
    const c = await get(chPath(a0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(r.status === 403 && code(r) === 'CONTAINED' && !r.signed && c.status === 403 && code(c) === 'CONTAINED', 'both reads are 403 CONTAINED while A is paused', `${msg(r)} | ${msg(c)}`);
    const s = await get(sumPath(a0.id, ORG_A), { org: ORG_A, scope: 'computers:read' });
    check(s.status === 200 && P33_KEYS.every((k) => !(k in s.body)), 'the summary carries none of P33\'s groups while paused', msg(s));
    await prisma.containmentPause.delete({ where: { id: p.id } });
    const back = await get(psPath(ORG_A), { org: ORG_A, scope: 'reports:read' });
    check(back.status === 200, 'and served again once the pause ends', msg(back));
  }

  // ── 4. the peer stops listing them ─────────────────────────────────────────
  section('4 — the peer stops listing them: off again (one side only)');
  peer.features = ['security_findings_v1'];
  {
    const c = await capabilities();
    check(c.status === 200 && !('proposed_features' in c.body), 'no longer advertised', msg(c));
    await offChecks('peer stopped');
  }
  await stopApi();
}

async function cleanup() {
  try {
    await prisma.containmentPause.deleteMany({ where: { reason: { startsWith: TAG } } });
    await prisma.integrationTechnicianMapping.deleteMany({ where: { peerId: PEER } });
    await prisma.integrationOrgMapping.deleteMany({ where: { peerId: PEER } });
    await prisma.integrationReplayGuard.deleteMany({ where: { key: { startsWith: `${PEER}:` } } }).catch(() => {});
    // Snapshots are immutable (0232): they go only with their customer.
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => { /* scratch database */ });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => { /* audit rows keep the user on a scratch database */ });
  } catch (e) { console.error('cleanup failed:', e.message); }
}

try {
  await all();
} catch (e) {
  bad('suite crashed', `${e.stack}\n${api?.log?.slice(-2500) ?? ''}`);
} finally {
  await stopApi().catch(() => {});
  await cleanup();
  fake.close();
  rmSync(tmp, { recursive: true, force: true });
  await prisma.$disconnect();
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exitCode = 1; }
}
