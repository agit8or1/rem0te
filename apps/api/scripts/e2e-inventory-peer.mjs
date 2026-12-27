#!/usr/bin/env node
/**
 * End-to-end proof of 0.289 (§296, cs.billable-inventory-peer): rem0te's
 * side of PROPOSED P24, signed inventory snapshots for ClientSt0r, behind
 * P19's double opt-in, against a loopback reference peer.
 *
 * Self-contained: TEST-ONLY keys made here, a peers file, a FAKE ClientSt0r
 * (a signed capabilities document whose `features` the suite changes, and an
 * events receiver that verifies every signature), and the compiled API with
 * the integration worker inline, started three times:
 *
 *   1. switch OFF, the peer listing the feature: every P24 route is 404, the
 *      feature is not advertised, the peer is not even asked for its
 *      capabilities, taking a snapshot writes and sends no event;
 *   2. switch ON, the peer NOT listing it: the same (one side only is off);
 *   3. switch ON and the peer listing it: advertised (contract_revision still
 *      3); a snapshot taken on request becomes one signed
 *      inventory.snapshot_taken event, delivered and verified; the list and
 *      the member pages are signed `rem0te-http-resp-v1` over the request
 *      nonce and verify; the digest re-computed from the paged members
 *      equals the snapshot's; a reader counting active, not excluded,
 *      not replaced computers gets 103 for 103 (a re-enrolled pair is one
 *      active member and one retired one; offline and stale stay apart);
 *      another business's snapshot is never served; a business user who sees
 *      part of the business is refused; a replayed request is refused and a
 *      fresh read of the same page is byte-identical; gap fill returns the
 *      signed events; an `integration` pause refuses the reads; and when the
 *      peer stops listing it, everything is off again.
 *
 * It writes rows and starts an API, so it refuses any database whose name
 * does not contain "scratch" or "test", and production ports:
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_ip_scratch node scripts/e2e-inventory-peer.mjs
 *
 * Ports 5321 (API) and 5322 (reference peer). REFERENCE-PEER-TESTED: a
 * loopback stand-in for ClientSt0r, never a real one; nothing here has been
 * exchanged with a real ClientSt0r.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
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
const PORT = Number(process.env.INVENTORY_PEER_API_PORT ?? 5321);
const PEER_PORT = Number(process.env.INVENTORY_PEER_PEER_PORT ?? 5322);
for (const p of [PORT, PEER_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}: that is a production port.`); process.exit(2); }
const BASE = `http://127.0.0.1:${PORT}`;
const API = `${BASE}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const TAG = `IP${sfx}`;
const PW = 'inventory-peer-e2e-password-1';
const FEAT = 'inventory_snapshots_v1';
const PAGE = 40;
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;

let pass = 0, fail = 0; const failures = [];
const ok = (n) => { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); };
const bad = (n, d) => { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); };
const check = (c, n, d = '') => (c ? ok(n) : bad(n, d));
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const J = (x) => JSON.stringify(x);
const sha = (s) => createHash('sha256').update(s).digest('hex');
let ipN = 0;
const blk = randomBytes(2).readUInt16BE(0);
const ip = () => { const n = blk + ipN++; return `10.${(n >> 16) & 255 || 9}.${(n >> 8) & 255}.${(n & 255) || 1}`; };
async function waitFor(fn, ms = 20000, step = 200) {
  const end = Date.now() + ms;
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(step); }
}

// ── Keys and peers file (TEST-ONLY, made here) ──────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-ip-'));
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const self = pair(), peerReq = pair(), peerDel = pair();
writeFileSync(path.join(tmp, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const AUD = 'rem0te:iplab', PEER_AUD = 'clientst0r:iplab', PEER = 'clientst0r-iplab', SELF_KID = 'rem0te-iplab-1';

// ── Reference ClientSt0r: a signed capabilities document and an events receiver ──
const peer = { features: [FEAT], capsRequests: 0, badSignatures: 0, events: [], eventIds: new Set(), badEventSigs: 0, otherEnvelopes: 0 };
function readBody(req) { return new Promise((r) => { const c = []; req.on('data', (d) => c.push(d)); req.on('end', () => r(Buffer.concat(c))); }); }
function reply(res, req, status, obj) {
  const text = J(obj);
  const sig = C.signEd25519(peerReq.privateKey, C.responseSigningString(req.headers['rem0te-nonce'], C.sha256Hex(Buffer.from(text))));
  res.writeHead(status, { 'content-type': 'application/json', 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-response-signature': sig }).end(text);
}
function validInventoryDelivery(msg) {
  return K.SignedInventorySnapshotEvent.safeParse(msg).success
    && !['event', 'alert_event', 'proposal_event'].some((key) => Object.hasOwn(msg, key))
    && msg.signature.kid === SELF_KID
    && C.verifyEd25519(self.publicKey, C.inventoryEventSigningString(msg.inventory_event), msg.signature.sig);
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
  if (req.method !== 'POST' || req.url !== '/api/integration/v1/events') { res.writeHead(404).end(); return; }
  let msg;
  try { msg = JSON.parse(body.toString()); } catch { res.writeHead(400).end(); return; }
  if (!msg?.inventory_event) { peer.otherEnvelopes++; res.writeHead(400).end(); return; }
  if (!validInventoryDelivery(msg)) { peer.badEventSigs++; res.writeHead(401).end(); return; }
  const event = msg.inventory_event;
  if (!peer.eventIds.has(event.event_id)) { peer.eventIds.add(event.event_id); peer.events.push(event); }
  res.writeHead(204).end();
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
  INTEGRATION_PEERS_FILE: peersFile, INTEGRATION_WORKER_INLINE: 'true', INTEGRATION_WORKER_INTERVAL_MS: '200',
  // Ask the peer every time, so the suite can change its document between steps.
  INTEGRATION_CAPABILITIES_TTL_MS: '0',
  INTEGRATION_INVENTORY_PAGE_TEST: String(PAGE),
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', INVENTORY_SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SCORE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off',
  STALE_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', DEVICE_DUPLICATE_SWEEP: 'off',
  FRONTEND_URL: 'https://rem0te.iplab.example', VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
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
function token({ sub, org, scope = 'inventory:read', ttl = 120, jti }) {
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

/** Every member of a snapshot, page by page, each page's signature checked. */
async function readAll(id, org, sub = 'cs-owner-a') {
  const members = []; let cursor = null, snapshot = null, pages = 0, allVerified = true, allParse = true;
  for (let i = 0; i < 100; i++) {
    const p = `/api/integration/v1/inventory/snapshots/${id}?organization_id=${encodeURIComponent(org)}${cursor ? `&cursor=${cursor}` : ''}`;
    const r = await get(p, { sub, org });
    if (r.status !== 200) return { error: msg(r), members, snapshot, pages, allVerified, allParse };
    pages++;
    allVerified &&= r.verified;
    allParse &&= K.InventorySnapshotPage.safeParse(r.body).success;
    snapshot ??= r.body.snapshot;
    members.push(...r.body.members);
    cursor = r.body.next_cursor;
    if (!cursor) break;
  }
  return { members, snapshot, pages, allVerified, allParse, error: null };
}
/** What ClientSt0r would compute from the members alone (its rule, not rem0te's). */
const recompute = (members) => ({
  digest: sha(C.canonicalJson([...members].sort((a, b) => (a.rem0te_endpoint_id < b.rem0te_endpoint_id ? -1 : 1)))),
  eligible: members.filter((m) => m.inventory_state === 'active' && m.exclusion === 'none' && m.replaced_by === null).length,
});

const created = { businesses: [], users: [] };
let A, B;

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Business A (103 active eligible and others) and B, owners, a partial user, mappings');
  A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `ip-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'IP', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), partA = await mkUser('part-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: partA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'integration:ticket_analysis'] } });
  const now = Date.now();
  const base = { tenantId: tenant.id, customerId: A.id, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(now - 2 * MIN), createdAt: new Date(now - 60 * DAY), deviceClass: 'WORKSTATION', updateChannel: 'signed', agentVersion: '0.289.0' };
  const mk = (n, name, extra = {}) => Array.from({ length: n }, (_, i) => ({ ...base, name: `${TAG}-${name}-${i}`, hostname: `${TAG}-${name}-${i}.corp.example`.toLowerCase(), ...extra }));
  await prisma.endpoint.createMany({ data: [
    ...mk(93, 'ws'),
    ...mk(10, 'srv', { deviceClass: 'SERVER', platform: 'Linux', updateChannel: null }),
    ...mk(2, 'lab', { billingExclusion: 'lab', billingExclusionAt: new Date() }),
    ...mk(2, 'off', { isOnline: false, lastSeenAt: new Date(now - 3 * HOUR) }),
    ...mk(2, 'stale', { isOnline: true, lastSeenAt: new Date(now - 20 * DAY) }),
    ...mk(1, 'gone', { status: 'ARCHIVED', retiredReason: 'decommissioned', retiredAt: new Date(now - 5 * DAY), isOnline: false }),
    ...mk(1, 'new', { status: 'PENDING_ENROLLMENT', isOnline: false, lastSeenAt: null, createdAt: new Date(now - HOUR), agentVersion: null, updateChannel: null }),
  ] });
  // A re-imaged computer enrolled again: the newer one is one of the 103; the older one, confirmed a duplicate, is retired as replaced by it.
  const newer = await prisma.endpoint.findFirst({ where: { customerId: A.id, name: `${TAG}-ws-0` } });
  await prisma.endpoint.create({ data: { ...mk(1, 'reimaged', { status: 'ARCHIVED', retiredReason: 'replaced', retiredAt: new Date(now - 2 * DAY), isOnline: false, replacedById: newer.id })[0] } });
  await prisma.endpoint.createMany({ data: Array.from({ length: 7 }, (_, i) => ({ ...base, customerId: B.id, name: `${TAG}-b-${i}`, hostname: `${TAG}-b-${i}.corp.example`.toLowerCase() })) });
  const nA = await prisma.endpoint.count({ where: { customerId: A.id } });
  check(nA === 112, 'A has 112 computers: 103 active eligible, 2 lab-excluded, 2 offline, 2 stale, 1 decommissioned, 1 pending, 1 retired as replaced', String(nA));
  const ORG_A = `org-a-${sfx}`, ORG_B = `org-b-${sfx}`, ORG_X = `org-unmapped-${sfx}`;
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_A, customerId: A.id, tenantId: tenant.id, createdById: 'ip' } });
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_B, customerId: B.id, tenantId: tenant.id, createdById: 'ip' } });
  const mapT = (org, ext, u) => prisma.integrationTechnicianMapping.create({ data: { peerId: PEER, externalOrgId: org, externalTechnicianId: ext, userId: u.id, createdById: 'ip' } });
  await mapT(ORG_A, 'cs-owner-a', ownerA); await mapT(ORG_B, 'cs-owner-b', ownerB); await mapT(ORG_A, 'cs-part-a', partA);
  await mapT(ORG_A, 'cs-owner-b-in-a', ownerB); // mapped in A, but no access to A
  const secrets = (await prisma.endpoint.findMany({ where: { customerId: { in: [A.id, B.id] } }, select: { name: true, hostname: true } })).flatMap((e) => [e.name, e.hostname]);
  const leaks = (text) => secrets.filter((s) => s && text.includes(s)).length + (text.includes(TAG) ? 1 : 0);

  const p24 = (q = '') => `/api/integration/v1/inventory/snapshots${q}`;

  // ── 1. switch off, peer on ─────────────────────────────────────────────────
  section('1 — CLIENTST0R_PROPOSED_FEATURES does not name it (the peer lists it): off, not advertised, the peer not asked');
  startApi({ CLIENTST0R_PROPOSED_FEATURES: 'security_findings_v1' });
  await waitUp();
  let S = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email) };
  {
    const caps0 = peer.capsRequests;
    const c = await capabilities();
    check(c.status === 200 && c.body.contract_revision === 3 && !('proposed_features' in c.body) && K.Capabilities.safeParse(c.body).success, '/capabilities: revision 3, no proposed_features, the strict revision-3 schema still parses', msg(c));
    const off = [await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A }), await get(p24(`/x1?organization_id=${ORG_A}`), { org: ORG_A }), await get(`/api/integration/v1/inventory/events?organization_id=${ORG_A}`, { org: ORG_A })];
    check(off.every((r) => r.status === 404 && code(r) === 'NOT_FOUND' && !r.signed), 'list, page and events are 404, unsigned', off.map(msg).join(' | '));
    const snap = await takeSnapshot(S.ownerA, A.id);
    await sleep(800);
    check(peer.capsRequests === caps0, 'the peer was never asked for its capabilities (the switch is checked first)', `${peer.capsRequests - caps0} asks`);
    check(await prisma.integrationInventoryEvent.count({ where: { peerId: PEER } }) === 0 && peer.events.length === 0, 'taking a snapshot wrote and sent no inventory event', snap.snapshot_id);
    const row = await prisma.inventorySnapshot.findUnique({ where: { id: snap.snapshot_id } });
    check(/^[a-f0-9]{64}$/.test(row?.peerDigest ?? '') && Array.isArray(row?.peerCounts), 'the snapshot still records its P24 peer-form digest and counts (written once, with it)');
  }
  await stopApi();

  // ── 2. switch on, peer off ─────────────────────────────────────────────────
  section('2 — the switch names it, the peer does not list it: off');
  peer.features = ['security_findings_v1'];
  startApi({ CLIENTST0R_PROPOSED_FEATURES: `security_findings_v1,${FEAT}` });
  await waitUp();
  S = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email) };
  {
    const caps0 = peer.capsRequests;
    const c = await capabilities();
    check(c.status === 200 && !('proposed_features' in c.body) && K.Capabilities.safeParse(c.body).success, '/capabilities: not advertised', msg(c));
    const r = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A });
    check(r.status === 404 && code(r) === 'NOT_FOUND' && !r.signed, 'the list is 404', msg(r));
    await takeSnapshot(S.ownerA, A.id);
    await sleep(800);
    check(peer.capsRequests > caps0, 'the peer\'s signed capabilities were read', `${peer.capsRequests - caps0}`);
    check(await prisma.integrationInventoryEvent.count({ where: { peerId: PEER } }) === 0 && peer.events.length === 0, 'no inventory event written or sent');
  }

  // ── 3. both on ─────────────────────────────────────────────────────────────
  section('3 — both: advertised, signed event, signed pages, 103 → 103');
  peer.features = ['security_findings_v1', FEAT];
  let snapA, snapB;
  {
    const c = await capabilities();
    check(c.status === 200 && c.body.contract_revision === 3 && J(c.body.proposed_features) === J([FEAT]) && !c.body.capabilities.includes(FEAT),
      '/capabilities names it in proposed_features only (contract_revision 3, not a revision-3 capability)', msg(c));
    snapA = await takeSnapshot(S.ownerA, A.id);
    snapB = await takeSnapshot(S.ownerB, B.id);
    const got = await waitFor(() => peer.events.filter((e) => e.snapshot.snapshot_id === snapA.snapshot_id || e.snapshot.snapshot_id === snapB.snapshot_id).length >= 2);
    check(!!got && peer.badEventSigs === 0 && peer.otherEnvelopes === 0, 'the worker delivered one signed inventory.snapshot_taken per business, each verifying under rem0te-inventory-event-v1', `${peer.events.length} events, ${peer.badEventSigs} bad`);
    const evA = peer.events.find((e) => e.snapshot.snapshot_id === snapA.snapshot_id);
    const evB = peer.events.find((e) => e.snapshot.snapshot_id === snapB.snapshot_id);
    check(evA?.organization_id === ORG_A && evA.sequence === 1 && evB?.organization_id === ORG_B && evB.sequence === 1 && K.InventorySnapshotEvent.safeParse(evA).success,
      'each on its own organization\'s sequence, from 1; the event parses against P24\'s proposed schema', J([evA?.sequence, evB?.sequence]));
    check(peer.events.every((e) => e.snapshot.snapshot_id !== undefined) && (await prisma.integrationInventoryEvent.count({ where: { peerId: PEER } })) === 2, 'snapshots taken while it was off have no event (nothing written then)');
    const acked = await waitFor(async () => (await prisma.integrationInventoryEvent.count({ where: { peerId: PEER, ackedAt: { not: null } } })) === 2);
    check(!!acked, 'both events are acknowledged (the peer answered 2xx)');
  }
  let firstPage;
  {
    const r = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A });
    check(r.status === 200 && r.verified, 'the list answers 200, signed rem0te-http-resp-v1 over our nonce with rem0te\'s integration key, and verifies', msg(r));
    check(K.InventorySnapshotList.safeParse(r.body).success && r.body.organization_id === ORG_A, 'it parses against P24\'s proposed list schema', J(K.InventorySnapshotList.safeParse(r.body).error?.issues?.slice(0, 2)));
    const ids = r.body.snapshots.map((s) => s.snapshot_id);
    check(ids.length === 3 && ids[2] === snapA.snapshot_id && r.body.next_after === null, 'all three of A\'s snapshots, oldest first (the two taken while it was off included)', J(ids));
    check(!ids.includes(snapB.snapshot_id), 'never B\'s');
    const head = r.body.snapshots[2];
    check(head.trigger === 'on_request' && head.rule_version === '1.p24-1' && head.member_count === 112 && head.stale_after_days === 14, 'trigger on_request, rule_version 1.p24-1, 112 members, stale after 14 days', J({ ...head, counts: undefined }));
    const after = await get(p24(`?organization_id=${ORG_A}&after=${ids[1]}`), { org: ORG_A });
    check(after.status === 200 && J(after.body.snapshots.map((s) => s.snapshot_id)) === J([snapA.snapshot_id]), 'after= returns only the later ones', msg(after));
    check(leaks(r.raw.toString()) === 0, 'no computer name or hostname anywhere in the list');

    const all3 = await readAll(snapA.snapshot_id, ORG_A);
    check(!all3.error && all3.pages === 3 && all3.members.length === 112, `the members, ${PAGE} a page: 3 pages, 112 members`, all3.error ?? `${all3.pages} pages, ${all3.members.length}`);
    check(all3.allVerified, 'every page is signed and verifies');
    check(all3.allParse, 'every page parses against P24\'s proposed (strict) page schema: no field beyond P24\'s member');
    const re = recompute(all3.members);
    check(re.digest === head.digest && re.digest === all3.snapshot.digest, 'the digest re-computed from the paged members equals the snapshot\'s', `${re.digest} vs ${head.digest}`);
    check(re.eligible === 103, '103 active eligible computers → 103 counted from the members (ClientSt0r\'s rule: active, not excluded, not replaced)', String(re.eligible));
    const sum = head.counts.filter((c) => c.inventory_state === 'active' && !c.excluded).reduce((a, c) => a + c.count, 0);
    check(sum === 103, '… and the signed counts say the same', String(sum));
    const by = all3.members.reduce((o, m) => ({ ...o, [m.inventory_state]: (o[m.inventory_state] ?? 0) + 1 }), {});
    check(by.offline === 2 && by.stale === 2 && by.retired === 2 && by.pending === 1 && by.active === 105, 'offline and stale stay apart; the retired are listed (2), with the pending (1)', J(by));
    const re1 = all3.members.find((m) => m.rem0te_endpoint_id === newer.id);
    const old = all3.members.find((m) => m.replaced_by === newer.id);
    check(re1?.inventory_state === 'active' && re1.replaces === old?.rem0te_endpoint_id && old.inventory_state === 'retired' && old.retired_reason === 'replaced',
      'the re-imaged pair: one active member that replaces one retired member (replaced): not counted twice', J([re1?.replaces, old?.retired_reason]));
    const gone = all3.members.find((m) => m.retired_reason === 'decommissioned');
    check(!!gone && gone.retired_at !== null && gone.enrolment === 'retired', 'a decommissioned computer stays traceable with its reason and date');
    check(all3.members.every((m) => !('hostname' in m) && !('name' in m) && !('serial' in m)), 'no hostname, name or serial key in any member');
    firstPage = `/api/integration/v1/inventory/snapshots/${snapA.snapshot_id}?organization_id=${ORG_A}`;
  }

  section('3 — scope: exactly the peer\'s mapped business, the whole of it');
  {
    const other = await get(`/api/integration/v1/inventory/snapshots/${snapB.snapshot_id}?organization_id=${ORG_A}`, { org: ORG_A });
    check(other.status === 404 && code(other) === 'NOT_FOUND' && !other.signed, 'B\'s snapshot asked through A\'s organization is 404', msg(other));
    const cross = await get(p24(`?organization_id=${ORG_B}`), { org: ORG_A });
    check(cross.status === 403, 'organization_id other than the token\'s is 403', msg(cross));
    const noAccess = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A, sub: 'cs-owner-b-in-a' });
    check(noAccess.status === 403, 'a technician mapped in A with no access to A is 403', msg(noAccess));
    const part = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A, sub: 'cs-part-a' });
    check(part.status === 403 && code(part) === 'WHOLE_CUSTOMER_REQUIRED', 'a Business User who sees only part of A is 403 WHOLE_CUSTOMER_REQUIRED', msg(part));
    const unmapped = await get(p24(`?organization_id=${ORG_X}`), { org: ORG_X });
    check(unmapped.status === 403, 'an organization not mapped to this peer is 403', msg(unmapped));
    const scope = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A, scope: 'computers:read' });
    check(scope.status === 401 && code(scope) === 'DELEGATION_INVALID', 'a token without inventory:read is refused', msg(scope));
    const none = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A, delegation: null });
    check(none.status === 401, 'no delegation token is refused', msg(none));
    const bOwn = await get(p24(`?organization_id=${ORG_B}`), { org: ORG_B, sub: 'cs-owner-b' });
    check(bOwn.status === 200 && bOwn.verified && J(bOwn.body.snapshots.map((s) => s.snapshot_id)) === J([snapB.snapshot_id]) && bOwn.body.snapshots.every((s) => s.snapshot_id !== snapA.snapshot_id), 'B\'s own organization reads B\'s snapshots, never A\'s', msg(bOwn));
    const badCursor = await get(`${firstPage}&cursor=${(await prisma.endpoint.findFirst({ where: { customerId: B.id } })).id}`, { org: ORG_A });
    check(badCursor.status === 400, 'a cursor that is not a member of the snapshot (B\'s computer) is 400', msg(badCursor));
  }

  section('3 — replay: refused when replayed, identical when read again');
  {
    const d = token({ sub: 'cs-owner-a', org: ORG_A });
    const h = signedHeaders('GET', firstPage, d);
    const r1 = await send(firstPage, h.headers, h.nonce);
    const r2 = await send(firstPage, h.headers, h.nonce);
    check(r1.status === 200 && r1.verified && r2.status === 401 && code(r2) === 'REPLAYED' && !r2.signed, 'the same signed request sent twice: the second is 401 REPLAYED, unsigned, nothing served', `${r1.status} ${msg(r2)}`);
    const h3 = signedHeaders('GET', firstPage, d);
    const r3 = await send(firstPage, h3.headers, h3.nonce);
    check(r3.status === 401, 'a fresh nonce with the same delegation token (jti) is refused too', msg(r3));
    const r4 = await get(firstPage, { org: ORG_A });
    check(r4.status === 200 && r4.verified && r4.raw.equals(r1.raw), 'a fresh request for the same page returns byte-identical members and digest (replay does not change the result)');
    const again = await readAll(snapA.snapshot_id, ORG_A);
    check(recompute(again.members).digest === r1.body.snapshot.digest && recompute(again.members).eligible === 103, 'read through again: the same digest, still 103');
    check(await prisma.integrationInventoryEvent.count({ where: { peerId: PEER } }) === 2, 'reading writes no event');
  }

  section('3 — gap fill and the next snapshot');
  {
    const ev = await get(`/api/integration/v1/inventory/events?organization_id=${ORG_A}&after=0`, { org: ORG_A });
    check(ev.status === 200 && ev.verified && ev.body.last_sequence === 1 && ev.body.events.length === 1, 'GET …/inventory/events?after=0: signed, one event, last_sequence 1', msg(ev));
    const e0 = ev.body.events[0];
    check(validInventoryDelivery(e0) && !validInventoryDelivery({ ...e0, event: {} })
      && !validInventoryDelivery({ ...e0, signature: { ...e0.signature, sig: '' } }),
    'the peer requires exactly one signed inventory event');
    check(!!e0 && K.SignedInventorySnapshotEvent.safeParse(e0).success && C.verifyEd25519(self.publicKey, C.inventoryEventSigningString(e0.inventory_event), e0.signature.sig)
      && e0.signature.kid === SELF_KID && e0.inventory_event.snapshot.digest === recompute((await readAll(snapA.snapshot_id, ORG_A)).members).digest,
      'the stored event verifies with rem0te\'s integration key, and its digest is the members\' digest');
    const more = await takeSnapshot(S.ownerA, A.id);
    const got = await waitFor(() => peer.events.find((e) => e.snapshot.snapshot_id === more.snapshot_id));
    check(got?.sequence === 2 && got.organization_id === ORG_A, 'the next snapshot of A is sequence 2 of A\'s stream', J(got?.sequence));
    const ev2 = await get(`/api/integration/v1/inventory/events?organization_id=${ORG_A}&after=1`, { org: ORG_A });
    check(ev2.status === 200 && ev2.body.events.length === 1 && ev2.body.events[0].inventory_event.sequence === 2, 'after=1 returns only sequence 2');
    check(new Set(peer.events.map((e) => e.event_id)).size === peer.events.length, 'no event was delivered as two');
  }

  section('3 — containment: an integration pause refuses the reads');
  {
    const p = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['integration'], reason: `${TAG} pause`, setById: ownerA.id, setBy: 'msp' } });
    const r = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A });
    check(r.status === 403 && code(r) === 'CONTAINED' && !r.signed, 'reads are 403 CONTAINED while A is paused', msg(r));
    await prisma.containmentPause.delete({ where: { id: p.id } });
    const back = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A });
    check(back.status === 200, 'and served again once the pause ends', msg(back));
  }

  // ── 4. the peer stops listing it ───────────────────────────────────────────
  section('4 — the peer stops listing it: off again (one side only)');
  peer.features = ['security_findings_v1'];
  {
    const c = await capabilities();
    check(c.status === 200 && !('proposed_features' in c.body), 'no longer advertised', msg(c));
    const r = await get(p24(`?organization_id=${ORG_A}`), { org: ORG_A });
    check(r.status === 404 && code(r) === 'NOT_FOUND' && !r.signed, 'the list is 404 again', msg(r));
    const before = await prisma.integrationInventoryEvent.count({ where: { peerId: PEER } });
    await takeSnapshot(S.ownerA, A.id);
    await sleep(800);
    check(await prisma.integrationInventoryEvent.count({ where: { peerId: PEER } }) === before, 'a new snapshot writes no event');
  }
  await stopApi();
}

async function cleanup() {
  try {
    await prisma.containmentPause.deleteMany({ where: { reason: { startsWith: TAG } } });
    await prisma.integrationInventoryEvent.deleteMany({ where: { peerId: PEER } });
    await prisma.integrationTechnicianMapping.deleteMany({ where: { peerId: PEER } });
    await prisma.integrationOrgMapping.deleteMany({ where: { peerId: PEER } });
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
