#!/usr/bin/env node
/**
 * End-to-end proof of 0.186 (§176):
 *
 *   R01  sending a device's security summary needs security:view AND
 *        computers:edit on that device, from ONE technician grant: two grants
 *        that each carry one never add up; another business's computer and a
 *        computer no grant reaches are 404, a visible one missing a capability
 *        403 NO_CAPABILITY; revoked and expired assignments, a suspended
 *        user, a technician group's grant and a permission taken away between
 *        the preview and the send are all honoured; the access review (a
 *        swept instance) is judged the same way.
 *   R07  the integration worker reads the mapping, the device's business, the
 *        requester and the pause again before every push and every retry: a
 *        moved device's event is withheld (never sent to either business), a
 *        revoked mapping or requester withholds, a pause holds without
 *        spending a try, a 401 from the peer is permanent and never retried,
 *        a 503 is; every withheld event is audited with ids only. A summary
 *        sent twice carries the same event id (idempotent at the peer).
 *   R08  step-up proofs: invalid, expired, replayed into another session,
 *        another user's, after sign-out and after a password change are all
 *        refused; an API key never satisfies one; the API refuses to start
 *        with a missing or short secret.
 *
 * The peer is a REFERENCE peer on loopback, not ClientSt0r.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=…/reboot_remote_r186_test node scripts/e2e-security-audit-0186.mjs
 *
 * API on SA186_API_PORT (4791), the peer on 4792, the boot probes on 4793;
 * 4794–4799 reserved.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createHash, createHmac, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { withheldAudit, movedDeviceAuditOK } from './lib/maintenance-fixtures.mjs';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'integration/crypto.js'));
const CT = require(path.join(dist, 'security-center/controls.js'));
const SC = require(path.join(dist, 'security-center/scores.js'));
const PK = require(path.join(dist, 'common/purpose-keys.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SA186_API_PORT ?? 4791);
const PEER_PORT = Number(process.env.SA186_PEER_PORT ?? 4792);
const BOOT_PORT = Number(process.env.SA186_BOOT_PORT ?? 4793);
for (const p of [PORT, PEER_PORT, BOOT_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
// PW2 is set through change-password, so it meets 0.178's default rule (mixed
// case and a symbol); PW is only ever hashed into a fixture.
const PW = 'sa186-e2e-password-1', PW2 = 'Sa186-e2e-password-2-changed';
const TAG = `SA186${sfx}`;
const HOUR = 3_600_000, DAY = 24 * HOUR;

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

// ── Keys and the reference peer ─────────────────────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-sa186-'));
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const self = pair(), peerReq = pair(), peerDel = pair();
writeFileSync(path.join(tmp, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const PEER_AUD = 'clientst0r:sa186', PEER = 'clientst0r-sa186';

// workerMode: what /events answers for a worker push ('ok' | '401' | '503').
const peer = { features: ['security_findings_v1'], workerMode: 'ok', snapshots: [], pushes: [] };
function readBody(req) { return new Promise((r) => { const c = []; req.on('data', (d) => c.push(d)); req.on('end', () => r(Buffer.concat(c))); }); }
function verifyIncoming(req, body) {
  if (req.headers['rem0te-key-id'] !== 'rem0te/rem0te-sa186-1') return false;
  return C.verifyEd25519(self.publicKey, C.requestSigningString({
    audience: PEER_AUD, method: req.method, pathWithQuery: req.url, timestamp: req.headers['rem0te-timestamp'],
    nonce: req.headers['rem0te-nonce'], bodySha256: C.sha256Hex(body),
  }), req.headers['rem0te-signature']);
}
function reply(res, req, status, obj) {
  const text = J(obj);
  const sig = C.signEd25519(peerReq.privateKey, C.responseSigningString(req.headers['rem0te-nonce'], C.sha256Hex(Buffer.from(text))));
  res.writeHead(status, { 'content-type': 'application/json', 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-response-signature': sig }).end(text);
}
const fake = createServer(async (req, res) => {
  const body = await readBody(req);
  if (!verifyIncoming(req, body)) { res.writeHead(401).end('bad sig'); return; }
  if (req.method === 'GET' && req.url === '/api/integration/v1/capabilities') {
    reply(res, req, 200, { contract: 'ticket-rmm-v1', peer_id: PEER, inference_tasks: [{ task: 'ticket_triage_v1', model_profiles: ['triage-fast'] }], features: peer.features, clientst0r_version: 'reference' });
    return;
  }
  if (req.method !== 'POST' || req.url !== '/api/integration/v1/events') { res.writeHead(404).end(); return; }
  const r = JSON.parse(body.toString());
  if (r.security_snapshot) {
    peer.snapshots.push(r.security_snapshot);
    reply(res, req, 200, { contract: 'ticket-rmm-v1', event_id: r.security_snapshot.event_id, status: 'accepted' });
    return;
  }
  const ev = r.event ?? r.alert_event;
  peer.pushes.push({ id: ev?.event_id ?? ev?.id ?? null, marker: ev?.marker ?? null, mode: peer.workerMode });
  if (peer.workerMode === '401') { res.writeHead(401).end('unauthorized'); return; }
  if (peer.workerMode === '503') { res.writeHead(503).end('busy'); return; }
  reply(res, req, 200, { contract: 'ticket-rmm-v1', status: 'accepted' });
});
await new Promise((r) => fake.listen(PEER_PORT, '127.0.0.1', r));
const FAKE = `http://127.0.0.1:${PEER_PORT}`;
const peersFile = path.join(tmp, 'peers.json');
writeFileSync(peersFile, J({
  self: { keyId: 'rem0te-sa186-1', privateKeyFile: path.join(tmp, 'self.pem') },
  peers: [{
    id: PEER, audience: 'rem0te:sa186', peerAudience: PEER_AUD,
    requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }],
    delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }],
    inferenceUrl: `${FAKE}/api/integration/v1/inference`, eventsUrl: `${FAKE}/api/integration/v1/events`,
    capabilitiesUrl: `${FAKE}/api/integration/v1/capabilities`, modelProfiles: ['triage-fast'],
  }],
}));

// ── API and worker ──────────────────────────────────────────────────────────
const JWT_SECRET = randomBytes(32).toString('hex');
const baseEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  // 0.189 (§179): security_findings_v1 is a proposed ClientSt0r feature, off
  // unless switched on; the R01 sends below need it on, as e2e-cs-security-share does.
  CLIENTST0R_PROPOSED_FEATURES: 'security_findings_v1',
  JWT_SECRET, LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SCORE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'off', INTEGRATION_CAPABILITIES_TTL_MS: '0',
  INTEGRATION_PEERS_FILE: peersFile, INTEGRATION_WORKER_INTERVAL_MS: '300',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
const kids = {};
function startChild(name, file, env) {
  const p = spawn(process.execPath, [file], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  kids[name] = p; return p;
}
async function stopChild(name) { const p = kids[name]; if (!p || p.exitCode !== null || p.signalCode !== null) return; await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${kids.api.log.slice(-3000)}`);
}
async function waitFor(fn, ms = 15_000) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(250); } return null; }

async function req(method, p, s, body, extraHeaders = {}) {
  const h = { 'x-forwarded-for': ip(), ...extraHeaders };
  const cookies = [s?.cookie, s?.stepUp ? `step_up=${s.stepUp}` : null].filter(Boolean);
  if (cookies.length) h.cookie = cookies.join('; ');
  if (body) h['content-type'] = 'application/json';
  await sleep(40);
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email, password = PW) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { email, cookie: `access_token=${mm[1]}`, token: mm[1] };
}
async function stepUp(s, password = PW) {
  const r = await req('POST', '/auth/step-up', s, { password });
  const mm = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return mm[1];
}
const claims = (s) => JSON.parse(Buffer.from(s.token.split('.')[1], 'base64url').toString());
const stepUpActive = async (s, proof) => { const r = await req('GET', '/auth/step-up', { ...s, stepUp: proof }); return r.status === 200 && r.data?.active === true; };
const status = (s, id) => req('GET', `/endpoints/${id}/security-share`, s);
const share = (s, id) => req('POST', `/endpoints/${id}/security-share`, s);
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 300)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.data?.code;
const created = { businesses: [], users: [], endpoints: [], groups: [], jobs: [], requests: [], alertEvents: [], keys: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): business A mapped to an organization, business B not');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme Dental` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch Legal` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `sa186-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SA', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  const mkEp = async (biz, name) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name, hostname: `${name.toLowerCase()}.example`, platform: 'Windows', osVersion: 'Windows 11 Pro 23H2',
      status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 120_000), agentVersion: '0.186.0',
    } });
    created.endpoints.push(e.id); return e;
  };
  const PC = await mkEp(A, `${TAG}-PC`), SRV = await mkEp(A, `${TAG}-SRV`), MOVER = await mkEp(A, `${TAG}-MOVER`), BPC = await mkEp(B, `${TAG}-BIRCH`);
  const win = CT.CONTROLS.filter((c) => c.platform === 'windows');
  for (const ep of [PC, SRV]) {
    await prisma.endpointSecurityFinding.createMany({ data: win.map((c, i) => ({
      endpointId: ep.id, tenantId: tenant.id, customerId: A.id, controlId: c.id, category: c.category, severity: c.severity,
      status: i === 0 ? 'fail' : 'pass', evidence: 'synthetic', basis: { fixture: TAG }, fingerprint: randomBytes(32).toString('hex'),
      method: c.method, checkedAt: new Date(Date.now() - HOUR), statusSince: new Date(Date.now() - HOUR),
    })) });
    await prisma.endpointScoreDaily.create({ data: {
      endpointId: ep.id, tenantId: tenant.id, customerId: A.id, day: new Date(SC.utcDay(Date.now())), scoresVersion: SC.SCORES_VERSION,
      postureScore: 80, postureBand: 'good', postureCoverage: 0.9, postureConfidence: 'high', healthScore: null, healthBand: null, healthCoverage: 0.3, healthConfidence: 'low', computedAt: new Date(),
    } });
  }
  const ORG_A = `org-a-${sfx}`;
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_A, customerId: A.id, tenantId: tenant.id, createdById: 'sa186' } });

  // Technicians. VIEW = security:view + computers:view; EDIT = computers:edit + computers:view.
  const grant = (userId, capabilities, endpointIds = [], extra = {}) => prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId, capabilities, endpointIds, ...extra } });
  const techSplit = await mkUser('tech-split');      // view on every computer, edit on SRV only
  await grant(techSplit.id, ['security:view', 'computers:view', 'users:view']);
  await grant(techSplit.id, ['computers:edit', 'computers:view'], [SRV.id]);
  const techSplit2 = await mkUser('tech-split2');    // the reverse: edit everywhere, view on SRV only
  await grant(techSplit2.id, ['computers:edit', 'computers:view']);
  await grant(techSplit2.id, ['security:view', 'computers:view'], [SRV.id]);
  const techBoth = await mkUser('tech-both');        // one grant with both, SRV only
  const bothGrant = await grant(techBoth.id, ['security:view', 'computers:edit', 'computers:view'], [SRV.id]);
  const techOther = await mkUser('tech-other');      // both, but in business B
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: B.id, userId: techOther.id, capabilities: ['security:view', 'computers:edit', 'computers:view'] } });
  const techRevoked = await mkUser('tech-revoked');
  await grant(techRevoked.id, ['security:view', 'computers:edit', 'computers:view'], [], { revokedAt: new Date(Date.now() - 60_000), revokeReason: 'e2e' });
  const techExpired = await mkUser('tech-expired');
  await grant(techExpired.id, ['security:view', 'computers:edit', 'computers:view'], [], { startsAt: new Date(Date.now() - 2 * DAY), expiresAt: new Date(Date.now() - DAY) });
  const techSusp = await mkUser('tech-suspended');
  await grant(techSusp.id, ['security:view', 'computers:edit', 'computers:view']);
  const techGroupy = await mkUser('tech-group');     // group grant: view everywhere; direct grant: edit on SRV
  const group = await prisma.technicianGroup.create({ data: { tenantId: tenant.id, name: `${TAG} restricted L1`, capabilities: ['security:view', 'computers:view'] } });
  created.groups.push(group.id);
  await prisma.technicianGroupMember.create({ data: { groupId: group.id, userId: techGroupy.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, groupId: group.id, capabilities: ['security:view', 'computers:view'] } });
  await grant(techGroupy.id, ['computers:edit', 'computers:view'], [SRV.id]);
  check(true, `business A ${A.id} (PC, SRV, MOVER), B ${B.id}; seven technicians`);

  kids.api = startChild('api', path.join(dist, 'main.js'), baseEnv); await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ ownerA, ownerB, techSplit, techSplit2, techBoth, techOther, techSusp, techGroupy })) S[k] = await login(u.email);
  const sent = () => peer.snapshots.length;

  section('R01: capabilities from different grants never add up');
  {
    const n0 = sent();
    let st = await status(S.techSplit, PC.id);
    check(st.status === 200 && st.data.canShare === false, 'split grants: the preview is readable on PC, canShare false (edit is only on SRV)', msg(st));
    let r = await share(S.techSplit, PC.id);
    check(r.status === 403 && code(r) === 'NO_CAPABILITY', 'split grants: send on PC → 403 NO_CAPABILITY', msg(r));
    st = await status(S.techSplit, SRV.id);
    check(st.status === 200 && st.data.canShare === false, 'split grants: on SRV both capabilities exist, but in two grants → canShare false', msg(st));
    r = await share(S.techSplit, SRV.id);
    check(r.status === 403 && code(r) === 'NO_CAPABILITY', 'split grants: send on SRV → 403 NO_CAPABILITY (the pre-0.186 union would have sent)', msg(r));
    r = await share(S.techSplit2, PC.id);
    check(r.status === 404 || r.status === 403, 'reverse split: security:view only on SRV → PC preview refused', msg(r));
    st = await status(S.techSplit2, PC.id);
    check(st.status === 404 || (st.status === 403 && code(st) === 'NO_CAPABILITY'), 'reverse split: status on PC is refused (no grant carries security:view there)', msg(st));
    r = await share(S.techSplit2, SRV.id);
    check(r.status === 403 && code(r) === 'NO_CAPABILITY', 'reverse split: send on SRV → 403 NO_CAPABILITY', msg(r));
    r = await share(S.techGroupy, SRV.id);
    check(r.status === 403 && code(r) === 'NO_CAPABILITY', 'restricted technician group (view) + a direct grant (edit) → 403 NO_CAPABILITY', msg(r));
    check(sent() === n0, 'nothing reached the peer from any refused send', `${sent() - n0} sent`);
    const audits = await prisma.activityLog.count({ where: { action: 'SECURITY_SHARE_REFUSED', actorId: { in: [techSplit.id, techSplit2.id, techGroupy.id] } } });
    check(audits >= 4, 'each refusal is audited (SECURITY_SHARE_REFUSED)', `${audits}`);
  }

  section('R01: one grant carrying both, on the computer it reaches');
  {
    const st = await status(S.techBoth, SRV.id);
    check(st.status === 200 && st.data.canShare === true, 'one grant with both on SRV: canShare true', msg(st));
    const n0 = sent();
    const r = await share(S.techBoth, SRV.id);
    check(r.status === 200 && r.data?.sent === true && sent() === n0 + 1, 'send on SRV → sent once', msg(r));
    const again = await share(S.techBoth, SRV.id);
    check(again.status === 200 && again.data.eventId === r.data.eventId, 'the same summary again carries the same event id (the peer de-duplicates)', `${r.data?.eventId} / ${again.data?.eventId}`);
    const pc = await share(S.techBoth, PC.id);
    check(pc.status === 404, 'PC (no grant reaches it) → 404, not 403', msg(pc));
    const done = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_SHARE_REQUESTED', actorId: techBoth.id }, orderBy: { createdAt: 'desc' } });
    check(done && J(done.metadata).includes(r.data.eventId) && !J(done.metadata).includes('synthetic'), 'REQUESTED audit names the event id, never evidence', J(done?.metadata ?? null));
  }

  section('R01: different customers, revoked, expired, suspended');
  {
    let r = await share(S.techOther, SRV.id);
    check(r.status === 404, 'a grant in business B → A\'s computer is 404', msg(r));
    r = await share(S.ownerB, SRV.id);
    check(r.status === 404, 'business B\'s owner → 404', msg(r));
    for (const [label, u] of [['revoked', techRevoked], ['expired', techExpired]]) {
      let s; try { s = await login(u.email); } catch { s = null; }
      if (!s) { check(true, `${label} assignment: cannot sign in to any business`); continue; }
      const x = await share(s, SRV.id);
      check([401, 403, 404].includes(x.status), `${label} assignment → refused (${x.status})`, msg(x));
    }
    const ok = await status(S.techSusp, SRV.id);
    check(ok.status === 200, 'control: the soon-suspended technician can read the preview', msg(ok));
    await prisma.user.update({ where: { id: techSusp.id }, data: { status: 'SUSPENDED' } });
    r = await share(S.techSusp, SRV.id);
    check(r.status === 401 || r.status === 403, 'suspended user → refused before the share', msg(r));
  }

  section('R01: a permission taken away between the preview and the send');
  {
    const st = await status(S.techBoth, SRV.id);
    check(st.status === 200 && st.data.canShare === true, 'preview says canShare', msg(st));
    await prisma.technicianAssignment.update({ where: { id: bothGrant.id }, data: { capabilities: ['security:view', 'computers:view'] } });
    const n0 = sent();
    const r = await share(S.techBoth, SRV.id);
    check(r.status === 403 && code(r) === 'NO_CAPABILITY' && sent() === n0, 'computers:edit removed → 403 NO_CAPABILITY, nothing sent', msg(r));
    await prisma.technicianAssignment.update({ where: { id: bothGrant.id }, data: { capabilities: ['security:view', 'computers:edit', 'computers:view'] } });
    await prisma.technicianAssignment.update({ where: { id: bothGrant.id }, data: { revokedAt: new Date(), revokeReason: 'e2e' } });
    const r2 = await share(S.techBoth, SRV.id);
    check((r2.status === 404 || r2.status === 401) && sent() === n0, `grant revoked after the preview → refused (${r2.status}), nothing sent`, msg(r2));
  }

  section('R01 sweep: the access review needs both capabilities from one grant');
  {
    const r = await req('GET', `/endpoints/${PC.id}/access-review`, S.techSplit2);
    check(r.status === 403 || r.status === 404, 'edit-everywhere + view-on-SRV without users:view → refused on PC', msg(r));
    const own = await req('GET', `/endpoints/${PC.id}/access-review`, S.techSplit);
    check(own.status === 200, 'control: one grant with computers:view and users:view → 200', msg(own));
  }

  section('R07: the integration worker revalidates before every push and retry');
  kids.worker = startChild('worker', path.join(dist, 'integration/worker.main.js'), baseEnv);
  const tech = await prisma.integrationTechnicianMapping.create({ data: { peerId: PEER, externalOrgId: ORG_A, externalTechnicianId: `t-${sfx}`, userId: ownerA.id, createdById: 'sa186' } });
  let seq = 1;
  const mkJob = async (endpointId) => {
    const id = randomBytes(16).toString('hex');
    await prisma.integrationJob.create({ data: {
      id, peerId: PEER, tenantId: tenant.id, customerId: A.id, actorUserId: ownerA.id, externalOrgId: ORG_A, externalTechnicianId: `t-${sfx}`,
      ticketId: `T${sfx}`, ticketRevision: 1, endpointId, modelProfiles: ['triage-fast'], correlationId: id, idempotencyKey: id,
      payloadSha256: '0'.repeat(64), input: {}, status: 'SUCCEEDED', expiresAt: new Date(Date.now() + DAY), completedAt: new Date(),
    } });
    created.jobs.push(id); return id;
  };
  const mkJobEvent = async (jobId, type, marker) => {
    const id = randomBytes(16).toString('hex');
    await prisma.integrationEvent.create({ data: { id, jobId, peerId: PEER, sequence: seq++, type, body: { event_id: id, type, marker }, signature: 'x', keyId: 'rem0te-sa186-1' } });
    return id;
  };
  const evRow = (id) => prisma.integrationEvent.findUnique({ where: { id } });
  const pushedMarker = (m) => peer.pushes.some((p) => p.marker === m);
  {
    const job = await mkJob(SRV.id);
    const ok = await mkJobEvent(job, 'job.succeeded', `ok-${sfx}`);
    const acked = await waitFor(async () => (await evRow(ok))?.ackedAt);
    check(!!acked && pushedMarker(`ok-${sfx}`), 'control: a result event for a mapped business, its device and a live requester is delivered');

    const moverJob = await mkJob(MOVER.id);
    await prisma.endpoint.update({ where: { id: MOVER.id }, data: { customerId: B.id } });
    const moved = await mkJobEvent(moverJob, 'job.status', `moved-${sfx}`);
    const w = await waitFor(async () => { const e = await evRow(moved); return e?.lastDeliveryError?.startsWith('withheld') ? e : null; });
    check(w?.lastDeliveryError === 'withheld: DEVICE_MOVED' && !pushedMarker(`moved-${sfx}`), 'a moved device\'s event is withheld (DEVICE_MOVED) and reaches no peer', J(w));
    check(w && w.nextDeliveryAt.getTime() > Date.now() + 365 * DAY, 'withheld means never retried');
    const audit = await withheldAudit(waitFor, prisma.activityLog, moved);
    check(movedDeviceAuditOK(audit, PEER) && !J(audit.metadata).includes('marker'),
      'audited INTEGRATION_EVENT_WITHHELD with ids and the reason only',
      audit ? 'unexpected audit metadata' : 'missing audit entry');
    await prisma.endpoint.update({ where: { id: MOVER.id }, data: { customerId: A.id } });

    await prisma.integrationTechnicianMapping.update({ where: { id: tech.id }, data: { revokedAt: new Date() } });
    const req1 = await mkJobEvent(job, 'job.succeeded', `revoked-${sfx}`);
    const w2 = await waitFor(async () => { const e = await evRow(req1); return e?.lastDeliveryError?.startsWith('withheld') ? e : null; });
    check(w2?.lastDeliveryError === 'withheld: REQUESTER_REVOKED' && !pushedMarker(`revoked-${sfx}`), 'requester\'s technician link revoked → a result event is withheld (REQUESTER_REVOKED)', J(w2));
    await prisma.integrationTechnicianMapping.update({ where: { id: tech.id }, data: { revokedAt: null } });

    const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['integration'], reason: `${TAG} pause`, setById: ownerA.id, setBy: 'msp' } });
    const held = await mkJobEvent(job, 'job.succeeded', `held-${sfx}`);
    const h = await waitFor(async () => { const e = await evRow(held); return e?.lastDeliveryError?.startsWith('held') ? e : null; });
    check(h && h.deliveryAttempts === 0 && !pushedMarker(`held-${sfx}`), 'an integration pause holds the event without spending a try', J(h));
    await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearedById: ownerA.id, clearReason: 'e2e' } });
    await prisma.integrationEvent.update({ where: { id: held }, data: { nextDeliveryAt: new Date() } });
    const delivered = await waitFor(async () => (await evRow(held))?.ackedAt);
    check(!!delivered && pushedMarker(`held-${sfx}`), 'once the pause is lifted it is delivered');

    peer.workerMode = '401';
    const refused = await mkJobEvent(job, 'job.succeeded', `401-${sfx}`);
    const w3 = await waitFor(async () => { const e = await evRow(refused); return e?.lastDeliveryError?.startsWith('withheld') ? e : null; });
    check(w3?.lastDeliveryError === 'withheld: PEER_REFUSED_UNAUTHORIZED', 'a 401 from the peer is a permanent refusal: withheld', J(w3));
    await sleep(1500);
    check(peer.pushes.filter((p) => p.marker === `401-${sfx}`).length === 1, 'and never retried (one push)', `${peer.pushes.filter((p) => p.marker === `401-${sfx}`).length}`);
    peer.workerMode = '503';
    const busy = await mkJobEvent(job, 'job.succeeded', `503-${sfx}`);
    const b = await waitFor(async () => { const e = await evRow(busy); return e?.deliveryAttempts >= 1 ? e : null; });
    check(b && b.lastDeliveryError === 'HTTP 503' && !b.ackedAt && b.nextDeliveryAt > new Date(), 'a 503 is transient: kept for a retry', J(b));
    peer.workerMode = 'ok';

    await prisma.integrationOrgMapping.updateMany({ where: { peerId: PEER, externalOrgId: ORG_A }, data: { revokedAt: new Date() } });
    const unmapped = await mkJobEvent(job, 'job.status', `unmapped-${sfx}`);
    const w4 = await waitFor(async () => { const e = await evRow(unmapped); return e?.lastDeliveryError?.startsWith('withheld') ? e : null; });
    check(w4?.lastDeliveryError === 'withheld: NOT_MAPPED' && !pushedMarker(`unmapped-${sfx}`), 'organization mapping revoked → withheld (NOT_MAPPED)', J(w4));
    // The retry of the 503 event is now also withheld: decided on today's facts.
    await prisma.integrationEvent.update({ where: { id: busy }, data: { nextDeliveryAt: new Date() } });
    const w5 = await waitFor(async () => { const e = await evRow(busy); return e?.lastDeliveryError?.startsWith('withheld') ? e : null; });
    check(w5?.lastDeliveryError === 'withheld: NOT_MAPPED', 'a pending retry is revalidated too: withheld once the mapping is revoked', J(w5));
    await prisma.integrationOrgMapping.updateMany({ where: { peerId: PEER, externalOrgId: ORG_A }, data: { revokedAt: null } });
  }
  {
    // Alert events: the alert's business, its device and the mapping, again.
    const mkAlert = (endpointId) => prisma.monitorAlert.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId, ruleKey: 'e2e', kind: 'SERVICE_STOPPED', dedupKey: randomBytes(8).toString('hex'), severity: 'WARNING', title: 'synthetic', detail: {} } });
    const mapping = await prisma.integrationOrgMapping.findUnique({ where: { peerId_externalOrgId: { peerId: PEER, externalOrgId: ORG_A } } });
    let aseq = mapping.lastAlertSequence + 1000;
    const mkAlertEvent = async (alertId, marker) => {
      const id = randomBytes(16).toString('hex');
      await prisma.integrationAlertEvent.create({ data: { id, peerId: PEER, externalOrgId: ORG_A, sequence: aseq++, alertId, type: 'alert.raised', body: { event_id: id, marker }, signature: 'x', keyId: 'rem0te-sa186-1' } });
      created.alertEvents.push(id); return id;
    };
    const row = (id) => prisma.integrationAlertEvent.findUnique({ where: { id } });
    const a1 = await mkAlert(SRV.id);
    const e1 = await mkAlertEvent(a1.id, `alert-ok-${sfx}`);
    check(!!(await waitFor(async () => (await row(e1))?.ackedAt)), 'control: an alert event for an unmoved device is delivered');
    const a2 = await mkAlert(MOVER.id);
    await prisma.endpoint.update({ where: { id: MOVER.id }, data: { customerId: B.id } });
    const e2 = await mkAlertEvent(a2.id, `alert-moved-${sfx}`);
    const w = await waitFor(async () => { const e = await row(e2); return e?.lastDeliveryError?.startsWith('withheld') ? e : null; });
    check(w?.lastDeliveryError === 'withheld: DEVICE_MOVED' && !pushedMarker(`alert-moved-${sfx}`), 'an alert event whose device moved is withheld, never sent to the old organization', J(w));
    await prisma.endpoint.update({ where: { id: MOVER.id }, data: { customerId: A.id } });
  }
  if (fail) console.log(`--- worker log tail ---\n${kids.worker.log.slice(-4000)}`);
  await stopChild('worker');

  section('R08: step-up proofs are bound to the session');
  {
    const s1 = await login(ownerA.email), s2 = await login(ownerA.email), sb = await login(ownerB.email);
    const proof = await stepUp(s1);
    check(await stepUpActive(s1, proof), 'control: a proof is honoured in its own session');
    check(!(await stepUpActive(s1, 'not.a-proof')), 'invalid proof → not active');
    check(!(await stepUpActive(s1, `${proof.split('.')[0]}x.${proof.split('.')[1]}`)), 'tampered proof → not active');
    check(!(await stepUpActive(s2, proof)), 'replayed into another session of the same user → not active');
    check(!(await stepUpActive(sb, proof)), 'another user\'s session → not active');
    const c = claims(s1);
    check(typeof c.sid === 'string' && c.sid.length >= 16, 'the session token carries a session id (sid)');
    const key = PK.purposeKey(JWT_SECRET, 'step-up');
    const forge = (p) => { const body = Buffer.from(J(p)).toString('base64url'); return `${body}.${createHmac('sha256', key).update(body).digest('base64url')}`; };
    const now = Date.now();
    check(await stepUpActive(s1, forge({ v: 2, sub: c.sub, sid: c.iat, ssid: c.sid, at: now - 1000, exp: now + 60_000, m: 'password' })), 'control: a well-formed proof under the derived key is honoured');
    check(!(await stepUpActive(s1, forge({ v: 2, sub: c.sub, sid: c.iat, ssid: c.sid, at: now - 6 * 60_000, exp: now - 60_000, m: 'password' }))), 'expired proof → not active');
    const legacyKey = createHmac('sha256', JWT_SECRET).update('rem0te-step-up-v1').digest();
    const legacyBody = Buffer.from(J({ sub: c.sub, sid: c.iat, exp: now + 60_000, m: 'password' })).toString('base64url');
    check(!(await stepUpActive(s1, `${legacyBody}.${createHmac('sha256', legacyKey).update(legacyBody).digest('base64url')}`)), 'a pre-0.186 proof shape and key → not active');
    // Password change: this session gets a new token; the old proof is dead.
    const cp = await req('POST', '/auth/change-password', s1, { currentPassword: PW, newPassword: PW2 });
    const mm = cp.setCookie.match(/access_token=([^;]+)/);
    check(cp.status === 200 && !!mm, 'password changed', msg(cp));
    const s1b = { email: ownerA.email, cookie: `access_token=${mm?.[1]}`, token: mm?.[1] };
    check(!(await stepUpActive(s1b, proof)), 'after a password change the earlier proof → not active');
    const proof2 = await stepUp(s1b, PW2);
    check(await stepUpActive(s1b, proof2), 'a new proof in the surviving session works');
    const out = await req('POST', '/auth/logout', s1b);
    check(out.status === 200 && /step_up=;|step_up=[^;]*;[^,]*Expires=Thu, 01 Jan 1970/i.test(out.setCookie), 'sign-out clears the step-up cookie', out.setCookie.slice(0, 200));
    const s3 = await login(ownerA.email, PW2);
    check(!(await stepUpActive(s3, proof2)), 'after sign-out the proof is refused in the next session');
    // An API key never satisfies a step-up.
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const k = await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: A.id, createdById: ownerA.id, name: `sa186 ${sfx}`, keyHash: createHash('sha256').update(raw).digest('hex'), keyPrefix: raw.slice(0, 12), scopes: ['computers:read'] } });
    created.keys.push(k.id);
    const proof3 = await stepUp(s3, PW2);
    const viaKey = await req('GET', '/auth/step-up', { stepUp: proof3 }, undefined, { authorization: `Bearer ${raw}` });
    check(!(viaKey.status === 200 && viaKey.data?.active === true), `an API key with a live proof cookie is never stepped up (${viaKey.status})`, msg(viaKey));
    const issueKey = await req('POST', '/auth/step-up', null, { password: PW2 }, { authorization: `Bearer ${raw}` });
    check(issueKey.status === 401 || issueKey.status === 403, `an API key cannot obtain a proof (${issueKey.status})`, msg(issueKey));
  }
  await stopChild('api');

  section('R08: the API refuses to start with a missing or weak secret');
  {
    const boot = async (over, label, expect) => {
      const env = { ...baseEnv, PORT: String(BOOT_PORT), ...over };
      for (const [k, v] of Object.entries(over)) if (v === undefined) delete env[k];
      const p = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
      let log = ''; p.stdout.on('data', (d) => { log += d; }); p.stderr.on('data', (d) => { log += d; });
      const exit = await Promise.race([new Promise((r) => p.once('exit', (c) => r(c))), sleep(25_000).then(() => 'running')]);
      if (exit === 'running') { await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
      const secrets = [baseEnv.JWT_SECRET, baseEnv.LAUNCHER_TOKEN_SECRET, baseEnv.ENCRYPTION_KEY, ...Object.values(over).filter((v) => typeof v === 'string' && v.length >= 16)];
      check(exit !== 'running' && exit !== 0 && expect.test(log), `${label} → refused at boot`, `exit ${exit}; ${log.split('\n').filter((l) => /Invalid|must|repetitive|equal|Required|expected/i.test(l)).slice(0, 2).join(' | ').slice(0, 200)}`);
      check(!secrets.some((s) => log.includes(s)), `${label}: no secret in the boot output`);
    };
    await boot({ JWT_SECRET: undefined }, 'JWT_SECRET missing', /JWT_SECRET/);
    await boot({ LAUNCHER_TOKEN_SECRET: undefined }, 'LAUNCHER_TOKEN_SECRET missing', /LAUNCHER_TOKEN_SECRET/);
    await boot({ ENCRYPTION_KEY: undefined }, 'ENCRYPTION_KEY missing', /ENCRYPTION_KEY/);
    await boot({ LAUNCHER_TOKEN_SECRET: randomBytes(12).toString('hex') }, 'a 24-character LAUNCHER_TOKEN_SECRET', /LAUNCHER_TOKEN_SECRET/);
    await boot({ JWT_SECRET: 'a'.repeat(64) }, 'a repetitive JWT_SECRET', /JWT_SECRET/);
    await boot({ LAUNCHER_TOKEN_SECRET: baseEnv.JWT_SECRET }, 'LAUNCHER_TOKEN_SECRET equal to JWT_SECRET', /LAUNCHER_TOKEN_SECRET/);
    await boot({ HEALTH_TOKEN: 'short' }, 'a short HEALTH_TOKEN', /HEALTH_TOKEN/);
  }
}

async function cleanup() {
  console.log('\ncleanup: stopping children');
  await stopChild('worker'); await stopChild('api');
  fake.closeAllConnections?.(); fake.close();
  console.log('cleanup: removing fixtures');
  try {
    await prisma.containmentPause.deleteMany({ where: { reason: { startsWith: TAG } } });
    await prisma.integrationAlertEvent.deleteMany({ where: { id: { in: created.alertEvents } } });
    await prisma.integrationJob.deleteMany({ where: { id: { in: created.jobs } } });
    await prisma.integrationTechnicianMapping.deleteMany({ where: { peerId: PEER } });
    await prisma.integrationOrgMapping.deleteMany({ where: { peerId: PEER } });
    await prisma.apiKey.deleteMany({ where: { id: { in: created.keys } } });
    await prisma.monitorAlert.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.technicianAssignment.deleteMany({ where: { OR: [{ userId: { in: created.users } }, { groupId: { in: created.groups } }] } });
    await prisma.technicianGroup.deleteMany({ where: { id: { in: created.groups } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => { /* audit rows may keep a user (scratch database) */ });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => { /* scratch database */ });
  } catch (e) { console.error('cleanup failed:', e.message); }
  await prisma.$disconnect();
  rmSync(tmp, { recursive: true, force: true });
  console.log('cleanup: done');
}

try {
  await all();
} catch (e) {
  check(false, 'suite crashed', e.stack ?? String(e));
  for (const [n, p] of Object.entries(kids)) console.log(`--- ${n} log tail ---\n${p.log.slice(-2500)}`);
} finally {
  await Promise.race([cleanup(), sleep(60_000).then(() => console.log('cleanup: timed out after 60 s'))]);
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
process.exit(0);
