#!/usr/bin/env node
/**
 * End-to-end proof of 0.154 (§146): a device's security summary sent to
 * ClientSt0r (cs.security, PROPOSED P17), and "Open in the PSA" ticket links
 * (ux.p1-12).
 *
 *   - standalone: with no peers file the status says NOT_CONFIGURED and a
 *     send is refused before anything else;
 *   - rem0te sends only after the peer's own signed capabilities document
 *     lists `security_findings_v1`; until then PEER_UNSUPPORTED and nothing
 *     reaches the peer's events URL;
 *   - an `integration` pause (business or global) stops it before the peer is
 *     even asked for its capabilities;
 *   - capabilities: security:view to read the status, and computers:edit as
 *     well to send; another business's device is a 404;
 *   - the request is signed, the event is signed under
 *     `rem0te-security-event-v1\n`, matches the proposed schema, and carries
 *     no evidence, basis, fingerprint, exception reason, name or hostname;
 *     stale is unknown and an excepted failure is never passing;
 *   - audit: REQUESTED before it leaves, FINISHED after, REFUSED for a
 *     refusal; no title or text in the meta;
 *   - a forged response signature or a mismatched event id is a failure;
 *   - a connector's ticket link host makes a ticket URL a link only when it
 *     is https to exactly that host; a bad host is refused and audited
 *     nowhere.
 *
 * The peer is a REFERENCE peer on loopback modelled on the proposal, not
 * ClientSt0r: nothing here shows ClientSt0r implements P17.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=…/reboot_remote_cs_security_test node scripts/e2e-cs-security-share.mjs
 *
 * API on CSS_API_PORT (4521), the reference peer on 4522, 4523 reserved.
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
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'integration/crypto.js'));
const K = require(path.join(dist, 'integration/contract.js'));
const CT = require(path.join(dist, 'security-center/controls.js'));
const SC = require(path.join(dist, 'security-center/scores.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.CSS_API_PORT ?? 4521);
const PEER_PORT = Number(process.env.CSS_PEER_PORT ?? 4522);
for (const p of [PORT, PEER_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
// Every "confirm it is you" function asks (0.64): the ticket link host is saved under psa.connector's step-up.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'cs-security-e2e-password-1';
const TAG = `CSS${sfx}`;
const HOUR = 3_600_000, DAY = 24 * HOUR;

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

// ── Keys and the reference peer ─────────────────────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-css-'));
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const self = pair(), peerReq = pair(), peerDel = pair(), rogue = pair();
writeFileSync(path.join(tmp, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const PEER_AUD = 'clientst0r:css', PEER = 'clientst0r-css';

const peer = { features: [], mode: 'ok', capsRequests: 0, badSignatures: 0, events: [] };
function readBody(req) { return new Promise((r) => { const c = []; req.on('data', (d) => c.push(d)); req.on('end', () => r(Buffer.concat(c))); }); }
function verifyIncoming(req, body) {
  if (req.headers['rem0te-key-id'] !== 'rem0te/rem0te-css-1') return false;
  return C.verifyEd25519(self.publicKey, C.requestSigningString({
    audience: PEER_AUD, method: req.method, pathWithQuery: req.url, timestamp: req.headers['rem0te-timestamp'],
    nonce: req.headers['rem0te-nonce'], bodySha256: C.sha256Hex(body),
  }), req.headers['rem0te-signature']);
}
function reply(res, req, status, obj, signer = peerReq.privateKey) {
  const text = J(obj);
  const sig = C.signEd25519(signer, C.responseSigningString(req.headers['rem0te-nonce'], C.sha256Hex(Buffer.from(text))));
  res.writeHead(status, { 'content-type': 'application/json', 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-response-signature': sig }).end(text);
}
const fake = createServer(async (req, res) => {
  const body = await readBody(req);
  if (!verifyIncoming(req, body)) { peer.badSignatures++; res.writeHead(401).end('bad sig'); return; }
  if (req.method === 'GET' && req.url === '/api/integration/v1/capabilities') {
    peer.capsRequests++;
    reply(res, req, 200, { contract: 'ticket-rmm-v1', peer_id: PEER, inference_tasks: [{ task: 'ticket_triage_v1', model_profiles: ['triage-fast'] }], features: peer.features, clientst0r_version: 'reference' });
    return;
  }
  if (req.method !== 'POST' || req.url !== '/api/integration/v1/events') { res.writeHead(404).end(); return; }
  const r = JSON.parse(body.toString());
  peer.events.push(r);
  const ev = r.security_snapshot;
  const out = { contract: 'ticket-rmm-v1', event_id: peer.mode === 'wrong_id' ? '00000000-0000-4000-8000-000000000000' : ev?.event_id, status: peer.mode === 'refuse' ? 'refused' : 'accepted', ...(peer.mode === 'refuse' ? { error_code: 'ORG_UNKNOWN' } : {}) };
  reply(res, req, 200, out, peer.mode === 'forged' ? rogue.privateKey : peerReq.privateKey);
});
await new Promise((r) => fake.listen(PEER_PORT, '127.0.0.1', r));
const FAKE = `http://127.0.0.1:${PEER_PORT}`;

const peersFile = path.join(tmp, 'peers.json');
writeFileSync(peersFile, J({
  self: { keyId: 'rem0te-css-1', privateKeyFile: path.join(tmp, 'self.pem') },
  peers: [{
    id: PEER, audience: 'rem0te:css', peerAudience: PEER_AUD,
    requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }],
    delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }],
    inferenceUrl: `${FAKE}/api/integration/v1/inference`, eventsUrl: `${FAKE}/api/integration/v1/events`,
    capabilitiesUrl: `${FAKE}/api/integration/v1/capabilities`, modelProfiles: ['triage-fast'],
  }],
}));

// ── API ─────────────────────────────────────────────────────────────────────
const baseEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  // 0.189 (§179): the proposed ClientSt0r features this suite drives are off unless switched on.
  CLIENTST0R_PROPOSED_FEATURES: 'device_timeline_v1,ticket_create_request_v1,security_findings_v1',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SCORE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'off', INTEGRATION_CAPABILITIES_TTL_MS: '0',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
let api;
function startApi(extra) {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: { ...baseEnv, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const S = {};
async function restart(extra) { await stopApi(); startApi(extra); await waitUp(); for (const u of Object.values(S)) Object.assign(u, await login(u.email)); }
async function req(method, p, s, body) {
  const h = { 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (body) h['content-type'] = 'application/json';
  await sleep(60);
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', s, { password: PW });
  const mm = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: mm[1] };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { email, cookie: `access_token=${mm[1]}` };
}
const status = (s, id) => req('GET', `/endpoints/${id}/security-share`, s);
const share = (s, id) => req('POST', `/endpoints/${id}/security-share`, s);
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 300)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.data?.code;
const created = { businesses: [], users: [], endpoints: [], exceptions: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): business A mapped to a ClientSt0r organization, business B not');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme Dental` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch Legal` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `css-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'CSS', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), secA = await mkUser('sec-a'), viewA = await mkUser('view-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: secA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'security:view'] } });
  await prisma.membership.create({ data: { userId: viewA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (biz, name) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name, hostname: `${name.toLowerCase()}.corp.acme-dental.example`, platform: 'Windows', osVersion: 'Windows 11 Pro 23H2',
      status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 120_000), agentVersion: '0.150.0', ipAddress: '203.0.113.77',
    } });
    created.endpoints.push(e.id);
    return e;
  };
  const epA = await mkEp(A, `${TAG}-FRONTDESK-JSMITH`);
  const epB = await mkEp(B, `${TAG}-BIRCH-PC`);
  const win = CT.CONTROLS.filter((c) => c.platform === 'windows');
  const FAIL = win.find((c) => !c.critical), STALE = win.find((c) => c.id !== FAIL.id);
  const FP = randomBytes(32).toString('hex');
  const EVIDENCE = `${TAG}-EVIDENCE-NEVER-SENT`;
  await prisma.endpointSecurityFinding.createMany({
    data: win.map((c) => {
      const at = new Date(Date.now() - (c.id === STALE.id ? 30 * DAY : HOUR));
      return {
        endpointId: epA.id, tenantId: tenant.id, customerId: A.id, controlId: c.id, category: c.category, severity: c.severity,
        status: c.id === FAIL.id ? 'fail' : 'pass', evidence: EVIDENCE, basis: { fixture: TAG }, fingerprint: c.id === FAIL.id ? FP : randomBytes(32).toString('hex'),
        method: c.method, checkedAt: at, statusSince: at,
      };
    }),
  });
  const REASON = `${TAG}-EXCEPTION-REASON-NEVER-SENT`;
  const ex = await prisma.securityException.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, controlId: FAIL.id, scopeKind: 'endpoint', endpointId: epA.id, fingerprint: FP, reason: REASON, createdById: ownerA.id, expiresAt: new Date(Date.now() + 30 * DAY) } });
  created.exceptions.push(ex.id);
  await prisma.endpointScoreDaily.create({ data: {
    endpointId: epA.id, tenantId: tenant.id, customerId: A.id, day: new Date(SC.utcDay(Date.now())), scoresVersion: SC.SCORES_VERSION,
    postureScore: 84, postureBand: 'good', postureCoverage: 0.9, postureConfidence: 'high', healthScore: null, healthBand: null, healthCoverage: 0.3, healthConfidence: 'low', computedAt: new Date(),
  } });
  const ORG_A = `org-a-${sfx}`;
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_A, customerId: A.id, tenantId: tenant.id, createdById: 'css' } });
  check(true, `businesses ${A.id} / ${B.id}; computers ${epA.id} / ${epB.id}; ${win.length} findings, one failing (excepted), one stale`);

  section('Standalone: no peers file');
  startApi({ INTEGRATION_PEERS_FILE: '' }); await waitUp();
  for (const [k, u] of Object.entries({ ownerA, ownerB, secA, viewA })) S[k] = await login(u.email);
  {
    const st = await status(S.ownerA, epA.id);
    check(st.status === 200 && st.data.configured === false && st.data.code === 'NOT_CONFIGURED', 'status: not configured (the console draws nothing)', msg(st));
    const g = await share(S.ownerA, epA.id);
    check(g.status === 409 && code(g) === 'NOT_CONFIGURED' && peer.events.length === 0 && peer.capsRequests === 0, 'send → 409 NOT_CONFIGURED; nothing reached any peer', msg(g));
  }

  await restart({ INTEGRATION_PEERS_FILE: peersFile });
  section('The peer does not advertise security_findings_v1');
  {
    const st = await status(S.ownerA, epA.id);
    check(st.status === 200 && st.data.configured === true && st.data.available === false && st.data.code === 'PEER_UNSUPPORTED' && /Needs ClientSt0r support for security_findings_v1/.test(st.data.message), 'status: PEER_UNSUPPORTED, "Needs ClientSt0r support for security_findings_v1"', msg(st));
    check(peer.capsRequests >= 1 && peer.badSignatures === 0, `the capabilities document was asked for, signed (${peer.capsRequests})`);
    const g = await share(S.ownerA, epA.id);
    check(g.status === 409 && code(g) === 'PEER_UNSUPPORTED' && peer.events.length === 0, 'send → 409 PEER_UNSUPPORTED; nothing sent', msg(g));
    const ref = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_SHARE_REFUSED', resourceId: epA.id }, orderBy: { createdAt: 'desc' } });
    check(ref?.metadata?.code === 'PEER_UNSUPPORTED' && ref.customerId === A.id, 'refusal audited as SECURITY_SHARE_REFUSED', J(ref?.metadata));
  }

  peer.features = ['security_findings_v1'];
  section('Who may see and send');
  {
    const v = await status(S.viewA, epA.id);
    check(v.status === 403, 'computers:view alone cannot read the status (security:view needed)', msg(v));
    const sv = await status(S.secA, epA.id);
    check(sv.status === 200 && sv.data.available === true && sv.data.canShare === false, 'security:view reads it, canShare false without computers:edit', msg(sv));
    const sg = await share(S.secA, epA.id);
    check(sg.status === 403 && code(sg) === 'NO_CAPABILITY' && peer.events.length === 0, 'security:view without computers:edit → 403 NO_CAPABILITY; nothing sent', msg(sg));
    const other = await share(S.ownerB, epA.id);
    check(other.status === 404 && peer.events.length === 0, "another business's device is a 404", msg(other));
    const unmapped = await share(S.ownerB, epB.id);
    check(unmapped.status === 409 && code(unmapped) === 'NOT_MAPPED', 'a business not mapped to an organization → NOT_MAPPED', msg(unmapped));
  }

  section('Containment: an integration pause stops it before the peer is asked');
  {
    for (const scope of ['BUSINESS', 'GLOBAL']) {
      const caps = peer.capsRequests;
      const p = await prisma.containmentPause.create({ data: { scope, ...(scope === 'BUSINESS' ? { customerId: A.id } : {}), kinds: ['integration'], reason: `${TAG} ${scope}`, setById: ownerA.id, setBy: 'msp' } });
      const g = await share(S.ownerA, epA.id);
      check(g.status === 403 && code(g) === 'CONTAINED' && peer.events.length === 0 && peer.capsRequests === caps, `${scope.toLowerCase()} pause → 403 CONTAINED; the peer was not even asked`, msg(g));
      await prisma.containmentPause.update({ where: { id: p.id }, data: { clearedAt: new Date(), clearedById: ownerA.id } });
    }
  }

  section('Sent: signed, ids and closed values only');
  {
    const st = await status(S.ownerA, epA.id);
    check(st.data?.available === true && st.data.canShare === true && st.data.organizationId === ORG_A, 'status: available, to organization A', msg(st));
    const g = await share(S.ownerA, epA.id);
    check(g.status === 200 && g.data?.sent === true && peer.events.length === 1, 'send → 200, one event at the peer', msg(g));
    const body = peer.events[0];
    const ev = body?.security_snapshot;
    check(K.SecuritySnapshotEvent.safeParse(ev).success, 'the event matches the proposed schema (strict)', J(K.SecuritySnapshotEvent.safeParse(ev).error?.issues?.slice(0, 3)));
    check(body?.signature?.alg === 'Ed25519' && body.signature.kid === 'rem0te-css-1' && C.verifyEd25519(self.publicKey, C.securityEventSigningString(ev), body.signature.sig), 'signed under rem0te-security-event-v1 with rem0te\'s key');
    check(!C.verifyEd25519(self.publicKey, C.eventSigningString(ev), body.signature.sig), 'and not valid as a job event');
    check(ev?.organization_id === ORG_A && ev.device.rem0te_endpoint_id === epA.id && ev.device.platform === 'windows', 'names organization A and the device by its rem0te id', J(ev?.device));
    const text = J(body);
    for (const [what, s] of [['evidence', EVIDENCE], ['exception reason', REASON], ['fingerprint', FP], ['name', `${TAG}-FRONTDESK-JSMITH`], ['hostname', 'acme-dental'], ['business', 'Acme Dental'], ['address', '203.0.113.77'], ['OS string', '23H2']]) {
      check(!text.includes(s), `no ${what} in what was sent`);
    }
    const f = Object.fromEntries(ev.findings.map((x) => [x.control_id, x]));
    check(f[FAIL.id]?.status === 'fail' && f[FAIL.id].excepted === true && f[FAIL.id].passing === false, 'the excepted failure is sent as fail, excepted, never passing', J(f[FAIL.id]));
    check(f[STALE.id]?.status === 'unknown' && f[STALE.id].stale === true && f[STALE.id].passing === false, 'the stale pass is sent as unknown, stale', J(f[STALE.id]));
    check(ev.posture.state === 'scored' && ev.posture.score === 84 && ev.health.state === 'not_enough_evidence' && ev.health.score === null, 'posture 84; health has no number below 50% coverage', J([ev.posture, ev.health]));
    const rq = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_SHARE_REQUESTED', resourceId: epA.id }, orderBy: { createdAt: 'desc' } });
    const fin = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_SHARE_FINISHED', resourceId: epA.id }, orderBy: { createdAt: 'desc' } });
    check(rq && fin && rq.createdAt <= fin.createdAt && rq.metadata?.eventId === ev.event_id && fin.metadata?.status === 'accepted', 'audited: REQUESTED before, FINISHED accepted after', J([rq?.metadata, fin?.metadata]));
    const metaText = J([rq?.metadata, fin?.metadata]);
    check(!metaText.includes(FAIL.title) && !metaText.includes(EVIDENCE) && !metaText.includes(REASON), 'the audit meta carries no title, evidence or reason');
  }

  section('Response integrity');
  {
    for (const [mode, want] of [['forged', 'RESPONSE_SIGNATURE_INVALID'], ['wrong_id', 'RESPONSE_INVALID'], ['refuse', 'REFUSED_ORG_UNKNOWN']]) {
      peer.mode = mode;
      const g = await share(S.ownerA, epA.id);
      check(g.status === 502 && code(g) === 'PEER_REFUSED' && String(g.body?.message ?? '').includes(`(${want})`), `${mode} → 502 PEER_REFUSED (${want})`, msg(g));
    }
    peer.mode = 'ok';
    const fails = await prisma.activityLog.count({ where: { action: 'SECURITY_SHARE_FINISHED', resourceId: epA.id, metadata: { path: ['status'], equals: 'failed' } } });
    check(fails === 3, `each audited as SECURITY_SHARE_FINISHED failed (${fails})`);
  }

  section('"Open in the PSA": a ticket link only to the connector\'s own host (ux.p1-12)');
  {
    const hook = (o = {}) => ({ scope: 'business', businessId: A.id, kind: 'webhook', enabled: true, webhookUrl: `http://127.0.0.1:${PEER_PORT}/hook`, ...o });
    let r = await req('PUT', '/psa/connectors', S.ownerA, hook({ ticketLinkHost: 'psa.example.com' }));
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'setting a ticket link host needs fresh authentication (psa.connector)', msg(r));
    const up = await stepUp(S.ownerA);
    r = await req('PUT', '/psa/connectors', up, hook({ ticketLinkHost: 'https://psa.example.com/x' }));
    check(r.status === 400 && code(r) === 'BAD_TICKET_LINK_HOST', 'a URL instead of a host is refused (400 BAD_TICKET_LINK_HOST)', msg(r));
    r = await req('PUT', '/psa/connectors', up, hook({ ticketLinkHost: 'PSA.Example.com' }));
    check(r.status === 200 && r.data?.connector?.ticketLinkHost === 'psa.example.com', 'a plain host is saved, lower-cased', msg(r));
    const au = await prisma.activityLog.findFirst({ where: { action: 'PSA_CONNECTOR_CHANGED', customerId: A.id }, orderBy: { createdAt: 'desc' } });
    check(au?.metadata?.after?.ticketLinkHost === 'psa.example.com', 'audited with the host after', J(au?.metadata));
    let refused = null;
    try { await prisma.$executeRawUnsafe(`UPDATE "PsaConnector" SET "ticketLinkHost" = 'https://evil.example' WHERE "scopeKey" = $1`, `b:${A.id}`); } catch (e) { refused = e; }
    check(!!refused && /PsaConnector_ticketLinkHost/.test(String(refused.message)), "0142's CHECK refuses anything but a host", String(refused?.message).slice(0, 200));
    const mk = (url, ref) => prisma.psaTicket.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: epA.id, sourceRef: `alert:${TAG}-${ref}`, fingerprint: randomBytes(8).toString('hex'), connectorKind: 'webhook', connectorScope: 'business', ref, url, createdById: ownerA.id } });
    await mk('https://psa.example.com/tickets/1', 'T1');
    await mk('https://evil.example.net/tickets/2', 'T2');
    await mk('https://psa.example.com:8443/tickets/3', 'T3');
    const t = await req('GET', `/endpoints/${epA.id}/tickets`, S.ownerA);
    const byRef = Object.fromEntries((t.data?.tickets ?? []).map((x) => [x.ref, x]));
    check(byRef.T1?.link === 'https://psa.example.com/tickets/1', 'https to the host → a link', J(byRef.T1));
    check(byRef.T2?.link === null && byRef.T2.url === 'https://evil.example.net/tickets/2', 'another host → no link, the URL stays text', J(byRef.T2));
    check(byRef.T3?.link === null, 'a port → no link', J(byRef.T3));
    check(!('connectorScope' in (byRef.T1 ?? {})), 'the status shape is unchanged apart from `link`');
    r = await req('PUT', '/psa/connectors', up, hook({ ticketLinkHost: null }));
    const t2 = await req('GET', `/endpoints/${epA.id}/tickets`, S.ownerA);
    check(r.status === 200 && (t2.data?.tickets ?? []).every((x) => x.link === null), 'host removed → no ticket is a link', msg(t2));
  }
}

async function cleanup() {
  await stopApi();
  fake.close();
  try {
    await prisma.containmentPause.deleteMany({ where: { reason: { startsWith: TAG } } });
    await prisma.integrationOrgMapping.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.psaTicket.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.psaConnector.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => { /* exceptions keep the customer (0115); scratch database */ });
  } catch (e) { console.error('cleanup failed:', e.message); }
  await prisma.$disconnect();
  rmSync(tmp, { recursive: true, force: true });
}

try {
  await all();
} catch (e) {
  check(false, 'suite crashed', e.stack ?? String(e));
  if (api) console.log('--- api log tail ---\n' + api.log.slice(-2500));
} finally {
  await cleanup();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
