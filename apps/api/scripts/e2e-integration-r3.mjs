#!/usr/bin/env node
/**
 * End-to-end proof of contract ticket-rmm-v1 revision 3 on rem0te's side
 * (0.158, cs.revision3; INTEGRATION_COORDINATION.md §5, P1–P10).
 *
 * Self-contained: generates TEST-ONLY keys, writes a peers file, runs a FAKE
 * ClientSt0r (events receiver) and an approval-signer stand-in that answers
 * only the policy read on loopback, starts the compiled API with the
 * integration worker inline and the request sweep on, and removes its
 * fixtures at the end. Never a real ClientSt0r, signer or PSA.
 *
 *   P1  /capabilities lists `capabilities` (never remote_view) and the
 *       read-only, parameterless diagnostics;
 *   P2  a diagnostic is the delegated technician's own catalog run; a refusal
 *       from the catalog is recorded as `rejected`; another business's
 *       computer, a technician without access, an unknown key and a pause are
 *       refused before anything is recorded;
 *   P3  accepted → running → completed events, signed, in order, delivered by
 *       the worker, the result redacted and cut to max_result_bytes; held
 *       under an `integration` pause, delivered after it ends;
 *   P4  a fix naming a catalog action goes to the portal's own Request path
 *       (here refused ENDPOINT_NOT_READY, recorded `rejected`); anything else
 *       is a staff note and nothing runs;
 *   P5  fix events follow the plan: `approved` only from APPROVED (a plan row
 *       moved by the test stands in for the signer's quorum), then running
 *       and succeeded with the computer's verification;
 *   P6  a launch link: no credential, ten minutes, `view` refused, a `remote`
 *       pause refused; in the console only its own user may open it, once,
 *       audited, and an expired one is 410;
 *   P7  a handoff is one staff note with the ticket ref, redacted;
 *   P9  an Idempotency-Key header equal to the body's key is accepted, a
 *       different one is 400 and nothing is recorded;
 *   P10 the computer summary, with alerts only for monitoring:alerts.
 *
 * It writes rows and starts an API, so it refuses any database whose name
 * does not contain "scratch" or "test", and production ports:
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-integration-r3.mjs
 *
 * FIXTURE-TESTED against a simulated peer. The diagnostic runs and the
 * approved plan are moved by the test, standing in for the agent and the
 * signer; the agent and signer paths are proven by their own suites.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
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
const R3 = require(path.join(dist, 'integration/revision3.js'));
const PZ = require(path.join(dist, 'containment/pause.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.R3_API_PORT ?? 4621);
const PEER_PORT = Number(process.env.R3_PEER_PORT ?? 4622);
const SIGNER_PORT = Number(process.env.R3_SIGNER_PORT ?? 4623);
for (const p of [PORT, PEER_PORT, SIGNER_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}: that is a production port.`); process.exit(2); }
const BASE = `http://127.0.0.1:${PORT}`;
const API = `${BASE}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const TAG = `R3${sfx}`;
const PW = 'r3-integration-e2e-password-1';

let pass = 0, fail = 0; const failures = [];
const ok = (n) => { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); };
const bad = (n, d) => { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); };
const check = (c, n, d = '') => (c ? ok(n) : bad(n, d));
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const J = (x) => JSON.stringify(x);
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
async function waitFor(fn, ms = 20000, step = 250) {
  const end = Date.now() + ms;
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(step); }
}

// ── Keys and peers file (TEST-ONLY, made here) ──────────────────────────────
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-r3-'));
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const self = pair(), peerReq = pair(), peerDel = pair();
writeFileSync(path.join(tmp, 'self.pem'), self.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const AUD = 'rem0te:r3lab', PEER_AUD = 'clientst0r:r3lab', PEER = 'clientst0r-r3lab';

// ── Fake ClientSt0r: the events receiver ────────────────────────────────────
const received = { events: [], ids: new Set(), badSigs: 0 };
function readBody(req) { return new Promise((r) => { const c = []; req.on('data', (d) => c.push(d)); req.on('end', () => r(Buffer.concat(c))); }); }
const fake = createServer(async (req, res) => {
  const body = await readBody(req);
  const okSig = req.headers['rem0te-key-id'] === 'rem0te/rem0te-r3lab-1' && C.verifyEd25519(self.publicKey, C.requestSigningString({
    audience: PEER_AUD, method: req.method, pathWithQuery: req.url, timestamp: req.headers['rem0te-timestamp'], nonce: req.headers['rem0te-nonce'], bodySha256: C.sha256Hex(body),
  }), req.headers['rem0te-signature']);
  if (!okSig) { res.writeHead(401).end(); return; }
  if (req.url === '/api/integration/v1/events') {
    const msg = JSON.parse(body.toString());
    if (msg.event?.request_id) {
      if (!C.verifyEd25519(self.publicKey, C.eventSigningString(msg.event), msg.signature.sig)) received.badSigs++;
      if (!received.ids.has(msg.event.event_id)) { received.ids.add(msg.event.event_id); received.events.push(msg.event); }
    }
    res.writeHead(204).end();
    return;
  }
  res.writeHead(404).end();
});
await new Promise((r) => fake.listen(PEER_PORT, '127.0.0.1', r));
const FAKE = `http://127.0.0.1:${PEER_PORT}`;

// ── Approval-signer stand-in: answers the policy read, signs nothing ────────
const signer = createServer(async (req, res) => {
  await readBody(req);
  if (req.method === 'GET' && req.url.startsWith('/internal/v1/policy/')) { res.writeHead(200, { 'content-type': 'application/json' }).end(J({ customerSignoff: false, approval: 'signed' })); return; }
  if (req.method === 'GET' && req.url === '/internal/v1/capabilities') { res.writeHead(200, { 'content-type': 'application/json' }).end(J({ roster: { approvers: 2 } })); return; }
  res.writeHead(404, { 'content-type': 'application/json' }).end(J({ error: 'not_in_stand_in' }));
});
await new Promise((r) => signer.listen(SIGNER_PORT, '127.0.0.1', r));

const peersFile = path.join(tmp, 'peers.json');
writeFileSync(peersFile, J({
  self: { keyId: 'rem0te-r3lab-1', privateKeyFile: path.join(tmp, 'self.pem') },
  peers: [{
    id: PEER, audience: AUD, peerAudience: PEER_AUD,
    requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }],
    delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }],
    inferenceUrl: `${FAKE}/api/integration/v1/inference`, eventsUrl: `${FAKE}/api/integration/v1/events`,
    modelProfiles: ['triage-fast'],
  }],
}));

// ── API ─────────────────────────────────────────────────────────────────────
const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  INTEGRATION_PEERS_FILE: peersFile, INTEGRATION_WORKER_INLINE: 'true', INTEGRATION_WORKER_INTERVAL_MS: '200',
  INTEGRATION_REQUEST_SWEEP: 'on', INTEGRATION_REQUEST_POLL_MS: '1000',
  APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${SIGNER_PORT}`, FRONTEND_URL: 'https://rem0te.r3lab.example',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SCORE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off',
  STALE_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
const api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}

// ── Signed client ───────────────────────────────────────────────────────────
function token({ sub, org, scope, req_sha256, ttl = 120 }) {
  const now = Math.floor(Date.now() / 1000);
  return C.signJws(peerDel.privateKey, 'del-1', { iss: PEER, aud: AUD, sub, org, scope, iat: now, exp: now + ttl, jti: randomBytes(16).toString('hex'), ...(req_sha256 ? { req_sha256 } : {}) });
}
async function call(method, p, { body, delegation, extra = {} } = {}) {
  const text = body ? J(body) : '';
  const t = String(Math.floor(Date.now() / 1000)), n = randomBytes(18).toString('base64url');
  const sig = C.signEd25519(peerReq.privateKey, C.requestSigningString({ audience: AUD, method, pathWithQuery: p, timestamp: t, nonce: n, bodySha256: C.sha256Hex(Buffer.from(text)) }));
  const headers = { 'content-type': 'application/json', 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-timestamp': t, 'rem0te-nonce': n, 'rem0te-signature': sig, ...(delegation ? { 'rem0te-delegation': delegation } : {}), ...extra };
  const r = await fetch(`${BASE}${p}`, { method, headers, body: text || undefined });
  const out = await r.text(); let j; try { j = JSON.parse(out); } catch { j = out; }
  return { status: r.status, body: j, headers: r.headers };
}
const SCHEMA = { diagnostic: K.DiagnosticRequest, fix: K.FixRequest, launch: K.RemoteLaunchRequest, handoff: K.HandoffRequest };
const SCOPE = { diagnostic: 'diagnostics:read', fix: 'actions:propose', launch: 'remote:launch', handoff: 'handoffs:create' };
const PATH = { diagnostic: '/api/integration/v1/diagnostics/requests', fix: '/api/integration/v1/fixes', launch: '/api/integration/v1/remote/launch', handoff: '/api/integration/v1/handoffs' };
const hashOf = (kind, b) => { const r = SCHEMA[kind].safeParse(b); return C.sha256Hex(C.canonicalJson(r.success ? r.data : b)); };
const post = (kind, b, { idem, sub = b.technician_id, org = b.organization_id } = {}) =>
  call('POST', PATH[kind], { body: b, delegation: token({ sub, org, scope: SCOPE[kind], req_sha256: hashOf(kind, b) }), extra: idem === undefined ? {} : { 'idempotency-key': idem } });
const read = (p, sub, org, scope) => call('GET', p, { delegation: token({ sub, org, scope }) });
const code = (r) => r.body?.error?.code ?? r.body?.code;
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 300)}`;

// ── Console client ──────────────────────────────────────────────────────────
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
async function req(method, p, s) {
  await sleep(60);
  const r = await fetch(`${API}${p}`, { method, headers: { 'x-forwarded-for': ip(), cookie: s.cookie } });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}

const created = { businesses: [], users: [], endpoints: [] };
async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, mapped technicians, Windows and Linux computers');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme Dental` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch Legal` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `r3-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'R3', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const techA = await mkUser('tech-a'), techA2 = await mkUser('tech-a2'), techB = await mkUser('tech-b'), quiet = await mkUser('no-alerts');
  const caps = ['computers:view', 'computers:connect', 'computers:event_logs', 'integration:ticket_analysis', 'monitoring:alerts', 'actions:request'];
  await prisma.membership.create({ data: { userId: techA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: caps } });
  await prisma.membership.create({ data: { userId: techA2.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: caps } });
  await prisma.membership.create({ data: { userId: techB.id, tenantId: tenant.id, customerId: B.id, roleId: roleUser.id, capabilities: caps } });
  await prisma.membership.create({ data: { userId: quiet.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'integration:ticket_analysis'] } });
  const mkEp = async (biz, name, platform) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name, hostname: `${name.toLowerCase()}.corp.example`, platform, status: 'ACTIVE', isOnline: true, isManaged: true,
      accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(Date.now() - 120_000), agentVersion: '0.150.0', updateChannel: 'signed',
    } });
    created.endpoints.push(e.id);
    await prisma.rustdeskNode.create({ data: { endpointId: e.id, rustdeskId: String(800000000 + Math.floor(Math.random() * 99999999)), agentSecretHash: randomBytes(32).toString('hex') } });
    return e;
  };
  const epA = await mkEp(A, `${TAG}-WIN`, 'Windows'), epLinux = await mkEp(A, `${TAG}-LNX`, 'Linux'), epB = await mkEp(B, `${TAG}-BWIN`, 'Windows');
  await prisma.endpointInventory.create({ data: { endpointId: epA.id, collectedAt: new Date(Date.now() - 3600_000), lastBootAt: new Date(Date.now() - 86_400_000), osCaption: 'Microsoft Windows 11 Pro' } });
  const ORG_A = `org-a-${sfx}`, ORG_B = `org-b-${sfx}`;
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_A, customerId: A.id, tenantId: tenant.id, createdById: 'r3' } });
  await prisma.integrationOrgMapping.create({ data: { peerId: PEER, externalOrgId: ORG_B, customerId: B.id, tenantId: tenant.id, createdById: 'r3' } });
  const mapT = (org, ext, u) => prisma.integrationTechnicianMapping.create({ data: { peerId: PEER, externalOrgId: org, externalTechnicianId: ext, userId: u.id, createdById: 'r3' } });
  await mapT(ORG_A, 'cs-a', techA); await mapT(ORG_A, 'cs-a2', techA2); await mapT(ORG_B, 'cs-b', techB); await mapT(ORG_A, 'cs-quiet', quiet);
  await mapT(ORG_A, 'cs-b-in-a', techB); // mapped, but no access to business A
  ok(`businesses ${A.id} / ${B.id}; computers ${epA.id} (Windows), ${epLinux.id} (Linux), ${epB.id} (B)`);

  await waitUp();
  const ticket = { id: `T-${sfx}-77`, ref: `#${sfx}-77`, revision: 4 };
  const base = (over = {}) => ({ contract: 'ticket-rmm-v1', request_id: randomUUID(), idempotency_key: `idem-${randomBytes(6).toString('hex')}`, organization_id: ORG_A, technician_id: 'cs-a', ticket, rem0te_endpoint_id: epA.id, ...over });
  const eventsFor = (rid) => received.events.filter((e) => e.request_id === rid).sort((a, b) => a.sequence - b.sequence);

  // ── P1 ────────────────────────────────────────────────────────────────────
  section('P1 — /capabilities: revision 3, the capability list and the diagnostic catalog');
  {
    const r = await call('GET', '/api/integration/v1/capabilities');
    check(r.status === 200 && r.body.contract_revision === 3, 'contract_revision is 3', msg(r));
    check(K.Capabilities.safeParse(r.body).success, 'the answer matches the Capabilities schema', J(K.Capabilities.safeParse(r.body).error?.issues?.slice(0, 2)));
    check(J(r.body.capabilities) === J(['analysis.jobs', 'rmm_handoff', 'diagnostics_readonly', 'remote_control', 'signed_actions']), 'capabilities: analysis.jobs, rmm_handoff, diagnostics_readonly, remote_control, signed_actions — never remote_view', J(r.body.capabilities));
    const keys = r.body.diagnostics?.map((d) => d.key) ?? [];
    check(keys.length > 10 && !keys.includes('dns_lookup') && !keys.includes('tcp_port') && r.body.diagnostics.every((d) => J(d.device_classes) === '["windows"]'), 'diagnostics: read-only catalog keys with no parameters, Windows only (dns_lookup and tcp_port are not offered)', keys.join(','));
    // 0.280 (§287): only what the Request path accepts is advertised; update install (not direct) is not.
    check(J(r.body.features?.actions) === J(['windows.service.start@1']), 'features.actions is exactly windows.service.start@1: windows.update.install@1 is not advertised', J(r.body.features?.actions));
  }
  {
    // 0.298.1 (perf.capabilities-pause-batch): organizations[].paused comes from one read for every mapped business;
    // each list equals activePause asked kind by kind, in KINDS order (a cleared pause and the other business's apart).
    const made = await Promise.all([
      prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['updates', 'actions'], reason: `${TAG} caps`, setById: techA.id, setBy: 'msp' } }),
      prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['notifications'], reason: `${TAG} caps`, setById: techA.id, setBy: 'customer' } }),
      prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: B.id, kinds: ['remote'], reason: `${TAG} caps`, setById: techB.id, setBy: 'msp', clearedAt: new Date() } }),
    ]);
    try {
      const r = await call('GET', '/api/integration/v1/capabilities');
      const ref = async (id) => { const l = []; for (const k of PZ.KINDS) if (await PZ.activePause(prisma, k, id)) l.push(k); return l; };
      const orgs = r.body?.organizations ?? [];
      const a = orgs.find((o) => o.business_id === A.id), b = orgs.find((o) => o.business_id === B.id);
      check(r.status === 200 && J(a?.paused) === J(await ref(A.id)) && J(a?.paused) === J(['actions', 'updates', 'notifications']) && J(b?.paused) === J(await ref(B.id)) && J(b?.paused) === J([])
        && (await Promise.all(orgs.map(async (o) => J(o.paused) === J(await ref(o.business_id))))).every(Boolean),
      'organizations[].paused: every mapped business\'s kinds, as activePause gives them kind by kind, in KINDS order (one read since 0.298.1)', J(orgs.map((o) => [o.organization_id, o.paused])));
    } finally {
      await prisma.containmentPause.deleteMany({ where: { id: { in: made.map((x) => x.id) } } });
    }
  }

  // ── P2/P3 ─────────────────────────────────────────────────────────────────
  section('P2 — diagnostic requests');
  const d1 = base({ diagnostic: 'disk_space', max_result_bytes: 1024 });
  let d1Run;
  {
    const r = await post('diagnostic', d1, { idem: d1.idempotency_key });
    check(r.status === 202 && r.body.status === 'accepted' && r.body.request_id === d1.request_id && K.DiagnosticRequestView.safeParse(r.body).success, '202 accepted, with an Idempotency-Key header equal to the body key (P9)', msg(r));
    const row = await prisma.integrationRequest.findFirst({ where: { requestId: d1.request_id } });
    d1Run = row?.diagnosticRunId ? await prisma.diagnosticRun.findUnique({ where: { id: row.diagnosticRunId } }) : null;
    check(!!d1Run && d1Run.requestedById === techA.id && d1Run.key === 'disk_space' && d1Run.status === 'REQUESTED', 'it is an ordinary catalog run, requested by the mapped technician', J(d1Run));
    const again = await post('diagnostic', d1);
    check(again.status === 200 && again.headers.get('idempotent-replayed') === 'true' && again.body.request_id === d1.request_id, 'the same request again is a replay (200), not a second run', msg(again));
    check(await prisma.diagnosticRun.count({ where: { endpointId: epA.id, key: 'disk_space' } }) === 1, 'one run only');
    const changed = await post('diagnostic', { ...d1, max_result_bytes: 2048 });
    check(changed.status === 409 && code(changed) === 'IDEMPOTENCY_CONFLICT', 'the same key with another body is 409', msg(changed));
    const reused = await post('diagnostic', { ...d1, idempotency_key: `idem-${randomBytes(6).toString('hex')}` });
    check(reused.status === 409 && code(reused) === 'REQUEST_ID_CONFLICT', 'the same request_id with another key is 409 REQUEST_ID_CONFLICT', msg(reused));
  }
  {
    const b = base({ diagnostic: 'service_health' });
    const r = await post('diagnostic', b, { idem: 'idem-not-the-same-1' });
    check(r.status === 400 && code(r) === 'IDEMPOTENCY_KEY_MISMATCH', 'P9: an Idempotency-Key header that differs from the body key is 400', msg(r));
    check(await prisma.integrationRequest.count({ where: { requestId: b.request_id } }) === 0, '… and nothing is recorded');
    const unknown = await post('diagnostic', base({ diagnostic: 'dns_lookup' }));
    check(unknown.status === 400 && code(unknown) === 'UNKNOWN_DIAGNOSTIC', 'a key not offered (dns_lookup takes parameters) is 400 UNKNOWN_DIAGNOSTIC', msg(unknown));
    const other = await post('diagnostic', base({ diagnostic: 'service_health', rem0te_endpoint_id: epB.id }));
    check(other.status >= 400 && other.status < 500 && (await prisma.integrationRequest.count({ where: { endpointId: epB.id } })) === 0, "another business's computer is refused and nothing is recorded", msg(other));
    const noAccess = await post('diagnostic', base({ diagnostic: 'service_health', technician_id: 'cs-b-in-a' }));
    check(noAccess.status === 403, 'a mapped technician with no access to the business is 403', msg(noAccess));
    const linux = base({ diagnostic: 'service_health', rem0te_endpoint_id: epLinux.id });
    const lr = await post('diagnostic', linux);
    check(lr.status === 202 && lr.body.status === 'rejected' && lr.body.error?.code === 'DIAGNOSTIC_OS_UNSUPPORTED', "the catalog's own refusal (not Windows) is recorded as rejected, with its code", msg(lr));
    const ev = await waitFor(() => eventsFor(linux.request_id).length >= 1 && eventsFor(linux.request_id));
    check(ev && ev[0].type === 'diagnostic.rejected' && ev[0].sequence === 1, '… and a diagnostic.rejected event is delivered', J(ev));
  }
  {
    const p = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['integration'], reason: `${TAG} pause`, setById: techA.id, setBy: 'msp' } });
    const b = base({ diagnostic: 'reboot_status' });
    const r = await post('diagnostic', b);
    check(r.status === 423 && code(r) === 'CONTAINED' && (await prisma.integrationRequest.count({ where: { requestId: b.request_id } })) === 0, 'under an integration pause: 423 CONTAINED, nothing recorded or run', msg(r));
    await prisma.containmentPause.update({ where: { id: p.id }, data: { liftedAt: new Date(), liftedById: techA.id } }).catch(async () => { await prisma.containmentPause.delete({ where: { id: p.id } }); });
  }

  section('P3 — diagnostic events, result redaction and bounding');
  {
    await prisma.diagnosticRun.update({ where: { id: d1Run.id }, data: { status: 'DELIVERED', deliveredAt: new Date() } });
    const running = await waitFor(() => eventsFor(d1.request_id).some((e) => e.type === 'diagnostic.running'), 15000);
    check(!!running, 'the run delivered to the computer: diagnostic.running follows');
    const big = { drives: Array.from({ length: 200 }, (_, i) => ({ letter: `${String.fromCharCode(67 + (i % 20))}:`, freeGb: i, label: `Data ${i}` })), owner: 'jsmith@acme-dental.example', address: '203.0.113.77', note: 'password=hunter2' };
    await prisma.diagnosticRun.update({ where: { id: d1Run.id }, data: { status: 'COMPLETED', result: big, completedAt: new Date() } });
    const done = await waitFor(() => { const e = eventsFor(d1.request_id); return e.some((x) => x.type === 'diagnostic.completed') && e; }, 15000);
    check(!!done && J(done.map((e) => [e.sequence, e.type])) === J([[1, 'diagnostic.accepted'], [2, 'diagnostic.running'], [3, 'diagnostic.completed']]), 'events accepted → running → completed, sequence 1, 2, 3', J(done?.map((e) => [e.sequence, e.type])));
    check(received.badSigs === 0 && done.every((e) => K.DiagnosticEvent.safeParse(e).success), 'every event is signed rem0te-event-v1 and matches DiagnosticEvent', String(received.badSigs));
    const last = done?.at(-1)?.diagnostic;
    const text = J(last?.result ?? {});
    check(last?.truncated === true && last.result_bytes <= 1024 && Buffer.byteLength(C.canonicalJson(last.result)) === last.result_bytes, 'the result is cut to max_result_bytes (1024) and says truncated', `${last?.result_bytes} ${last?.truncated}`);
    check(!/jsmith@|203\.0\.113\.77|hunter2/.test(text), 'e-mail, IP address and password are redacted before the result leaves', text.slice(0, 300));
    const g = await read(`/api/integration/v1/diagnostics/requests/${d1.request_id}`, 'cs-a', ORG_A, 'diagnostics:read');
    check(g.status === 200 && g.body.status === 'completed' && g.body.result_bytes === last.result_bytes, 'GET returns the same view', msg(g));
    const evs = await read(`/api/integration/v1/diagnostics/requests/${d1.request_id}/events?after=1`, 'cs-a', ORG_A, 'diagnostics:read');
    check(evs.status === 200 && evs.body.events.length === 2 && evs.body.events.every((x) => C.verifyEd25519(self.publicKey, C.eventSigningString(x.event), x.signature.sig)), 'the events can be polled after a sequence, signed', msg(evs));
    const otherOrg = await read(`/api/integration/v1/diagnostics/requests/${d1.request_id}`, 'cs-b', ORG_B, 'diagnostics:read');
    check(otherOrg.status === 404, "another organization's technician reads 404", msg(otherOrg));
  }
  {
    const b = base({ diagnostic: 'service_health' });
    const r = await post('diagnostic', b);
    const row = await prisma.integrationRequest.findFirst({ where: { requestId: b.request_id } });
    await waitFor(() => eventsFor(b.request_id).length === 1);
    const p = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['integration'], reason: `${TAG} hold`, setById: techA.id, setBy: 'msp' } });
    await prisma.diagnosticRun.update({ where: { id: row.diagnosticRunId }, data: { status: 'FAILED', error: 'Agent at 198.51.100.9 failed', completedAt: new Date() } });
    const queued = await waitFor(async () => (await prisma.integrationRequestEvent.findFirst({ where: { requestRowId: row.id, type: 'diagnostic.failed' } })), 15000);
    await sleep(2500);
    const held = await prisma.integrationRequestEvent.findFirst({ where: { requestRowId: row.id, type: 'diagnostic.failed' } });
    check(r.status === 202 && !!queued && !held.ackedAt && /held/.test(held.lastDeliveryError ?? '') && held.deliveryAttempts === 0 && !eventsFor(b.request_id).some((e) => e.type === 'diagnostic.failed'), 'under an integration pause the events wait, with no attempt spent', J(held));
    await prisma.containmentPause.update({ where: { id: p.id }, data: { liftedAt: new Date(), liftedById: techA.id } }).catch(async () => { await prisma.containmentPause.delete({ where: { id: p.id } }); });
    await prisma.integrationRequestEvent.update({ where: { id: held.id }, data: { nextDeliveryAt: new Date() } });
    const sent = await waitFor(() => eventsFor(b.request_id).find((e) => e.type === 'diagnostic.failed'), 15000);
    check(!!sent && sent.diagnostic.error?.code === 'FAILED' && !/198\.51\.100\.9/.test(sent.diagnostic.error.message), 'after the pause ends it is delivered, the failure text redacted', J(sent?.diagnostic?.error));
  }

  // ── P4/P5 ─────────────────────────────────────────────────────────────────
  section('P4 — fix referrals: a catalog action through the Request path, anything else a note');
  {
    const f = base({ fix: { summary: 'Restart the print spooler on the front desk PC.', risk: 'low', action: { id: 'windows.service.start', version: 1 }, params: { service: 'Spooler' } }, reason: 'Ticket says nothing prints.', origin: 'ai_suggestion' });
    const r = await post('fix', f);
    check(r.status === 201 && r.body.kind === 'proposal' && r.body.status === 'rejected' && r.body.error?.code === 'ENDPOINT_NOT_READY', "a catalog action goes through the portal's own Request path, whose refusal (no published signed agent build here) is recorded as rejected", msg(r));
    const ev = await waitFor(() => eventsFor(f.request_id).length >= 2 && eventsFor(f.request_id));
    check(ev && J(ev.map((e) => e.type)) === J(['fix.received', 'fix.rejected']), 'events fix.received, fix.rejected', J(ev?.map((e) => e.type)));
    check(await prisma.actionJob.count({ where: { endpointId: epA.id } }) === 0, 'no plan exists, so nothing can run');
  }
  {
    const f = base({ fix: { summary: 'Clear the queue and call jsmith@acme-dental.example; run del /q C:\\Windows\\System32\\spool\\PRINTERS\\*', risk: 'high', action: null }, reason: 'Model suggestion.', origin: 'ai_suggestion' });
    const r = await post('fix', f);
    const note = r.body.note_id ? await prisma.note.findUnique({ where: { id: r.body.note_id } }) : null;
    check(r.status === 201 && r.body.kind === 'referral' && r.body.status === 'received' && r.body.job_id === null, 'no catalog action: a referral, with no plan', msg(r));
    check(!!note && note.visibility === 'INTERNAL' && note.endpointId === epA.id && note.authorId === techA.id && note.content.includes(ticket.ref) && /nothing runs/.test(note.content) && !/jsmith@/.test(note.content), "a staff note on the computer, by the mapped technician, naming the ticket, redacted", note?.content?.slice(0, 200));
    const ev = await waitFor(() => eventsFor(f.request_id).length >= 1 && eventsFor(f.request_id));
    await sleep(2500);
    check(ev && eventsFor(f.request_id).length === 1 && ev[0].type === 'fix.received', 'one event, fix.received, and nothing after it', J(eventsFor(f.request_id).map((e) => e.type)));
    const reboot = await post('fix', base({ fix: { summary: 'Schedule a restart tonight.', risk: 'high', action: { id: 'windows.reboot.schedule', version: 1 }, params: {} }, reason: 'Pending updates.', origin: 'technician' }));
    check(reboot.status === 201 && reboot.body.kind === 'referral', 'an action ClientSt0r may not propose (integration: false) is only a note', msg(reboot));
    // 0.280 (§287): the rule capabilities advertises. An update install is integration-allowed but not direct, so a fix naming it is a
    // referral (a staff note), never a plan the Request path refuses ACTION_NOT_DIRECT.
    const n0 = await prisma.actionJob.count({ where: { endpointId: epA.id } });
    const upd = await post('fix', base({ fix: { summary: 'Install the pending cumulative update.', risk: 'high', action: { id: 'windows.update.install', version: 1 }, params: {} }, reason: 'Ticket: updates missing.', origin: 'technician' }));
    check(upd.status === 201 && upd.body.kind === 'referral' && upd.body.status === 'received' && upd.body.job_id === null && upd.body.error === null, 'a fix naming windows.update.install@1 is a referral, not a rejected plan (it is not proposable)', msg(upd));
    check(await prisma.actionJob.count({ where: { endpointId: epA.id } }) === n0, 'and no plan exists for it');
  }

  section('P5 — fix events follow the plan (the plan row moved by the test stands in for the signer and the agent)');
  {
    const jobId = randomUUID();
    await prisma.actionJob.create({ data: {
      id: jobId, tenantId: tenant.id, customerId: A.id, endpointId: epA.id, actionId: 'windows.service.start', actionVersion: 1, params: { service: 'Spooler' }, reason: 'r3 fixture',
      requestedById: techA.id, risk: 'low', approvalsRequired: 2, customerSignoff: false, notBefore: new Date(), notAfter: new Date(Date.now() + 3600_000), plan: {}, digest: 'f'.repeat(64),
      approvalUrl: 'https://signer.r3lab.example/approve/x', status: 'AWAITING_APPROVAL', integrationPeer: PEER, origin: 'ai_suggestion', via: 'clientst0r',
    } });
    const rid = randomUUID();
    const row = await prisma.integrationRequest.create({ data: {
      peerId: PEER, kind: 'fix', requestId: rid, idempotencyKey: `idem-fixture-${sfx}`, payloadSha256: '0'.repeat(64), tenantId: tenant.id, customerId: A.id, actorUserId: techA.id,
      externalOrgId: ORG_A, externalTechnicianId: 'cs-a', endpointId: epA.id, ticketId: ticket.id, ticketRef: ticket.ref, state: 'received', fixKind: 'proposal', statedRisk: 'low',
      actionId: 'windows.service.start', actionVersion: 1, actionJobId: jobId,
    } });
    await sleep(2500);
    check(eventsFor(rid).length === 0, 'awaiting approval (the stand-in signer has no decision): no event, nothing claims approval');
    await prisma.actionJob.update({ where: { id: jobId }, data: { status: 'APPROVED' } });
    const ap = await waitFor(() => eventsFor(rid).find((e) => e.type === 'fix.approved'), 15000);
    check(!!ap && ap.fix.approval_url === 'https://signer.r3lab.example/approve/x' && ap.fix.approvals_required === 2, 'fix.approved only once the plan is APPROVED', J(ap?.fix));
    await prisma.actionJob.update({ where: { id: jobId }, data: { status: 'SUCCEEDED', outcome: 'succeeded', result: { observed: { service: 'Spooler', state: 'running' } } } });
    const done = await waitFor(() => { const e = eventsFor(rid); return e.some((x) => x.type === 'fix.succeeded') && e; }, 15000);
    check(!!done && J(done.map((e) => e.type)) === J(['fix.approved', 'fix.running', 'fix.succeeded']) && J(done.map((e) => e.sequence)) === '[1,2,3]', 'then fix.running and fix.succeeded, in order, sequence 1, 2, 3', J(done?.map((e) => [e.sequence, e.type])));
    const v = done?.at(-1)?.fix?.verification;
    check(v?.outcome === 'succeeded' && v.observed?.state === 'running' && K.FixEvent.safeParse(done.at(-1)).success, 'succeeded carries what the computer observed, verbatim', J(v));
    const g = await read(`/api/integration/v1/fixes/${rid}`, 'cs-a', ORG_A, 'actions:read');
    check(g.status === 200 && g.body.status === 'succeeded' && g.body.job_id === jobId, 'GET /fixes/{id} reads it back', msg(g));
    check((await prisma.integrationRequest.findUnique({ where: { id: row.id } })).state === 'succeeded', 'the request row is final');
  }

  // ── P6 ────────────────────────────────────────────────────────────────────
  section('P6 — remote launch links');
  const L = base({ mode: 'control' });
  let launchId;
  {
    const r = await post('launch', L);
    launchId = r.body.launch_url?.split('/').pop();
    check(r.status === 201 && K.RemoteLaunch.safeParse(r.body).success && /^https:\/\/[^/]+\/integration-launch\/[a-z0-9]+$/.test(r.body.launch_url), '201 with a launch_url to the console', msg(r));
    const ttl = new Date(r.body.expires_at).getTime() - Date.now();
    check(ttl > 500_000 && ttl <= 600_000, 'it expires in ten minutes', String(ttl));
    const nodeRow = await prisma.rustdeskNode.findUnique({ where: { endpointId: epA.id } });
    check(!/password|rustdesk/i.test(J(r.body)) && !J(r.body).includes(nodeRow.rustdeskId), 'no password, RustDesk ID or credential in the answer', J(r.body));
    const again = await post('launch', L);
    check(again.status === 200 && again.body.launch_url === r.body.launch_url, 'a replay returns the same link', msg(again));
    const view = await post('launch', base({ mode: 'view' }));
    check(view.status === 400 && code(view) === 'VIEW_ONLY_NOT_ENFORCEABLE', 'mode view is refused: VIEW_ONLY_NOT_ENFORCEABLE', msg(view));
    const p = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['remote'], reason: `${TAG} remote`, setById: techA.id, setBy: 'msp' } });
    const paused = await post('launch', base({ mode: 'control' }));
    check(paused.status === 423 && code(paused) === 'CONTAINED', 'under a remote pause: 423 CONTAINED', msg(paused));
    await prisma.containmentPause.update({ where: { id: p.id }, data: { liftedAt: new Date(), liftedById: techA.id } }).catch(async () => { await prisma.containmentPause.delete({ where: { id: p.id } }); });
  }
  {
    const sa = await login(`r3-tech-a-${sfx}@test.invalid`), sa2 = await login(`r3-tech-a2-${sfx}@test.invalid`);
    const g2 = await req('GET', `/integration-launches/${launchId}`, sa2);
    const o2 = await req('POST', `/integration-launches/${launchId}/open`, sa2);
    check(g2.status === 404 && o2.status === 404, 'another technician of the same business cannot read or open it (404)', `${g2.status} ${o2.status}`);
    const g = await req('GET', `/integration-launches/${launchId}`, sa);
    check(g.status === 200 && g.data.endpointId === epA.id && g.data.ticketRef === ticket.ref && g.data.expired === false, 'its own user reads the computer and the ticket ref', J(g.body));
    const o = await req('POST', `/integration-launches/${launchId}/open`, sa);
    await req('POST', `/integration-launches/${launchId}/open`, sa);
    const opened = await prisma.activityLog.findMany({ where: { action: 'INTEGRATION_LAUNCH_OPENED', resourceId: launchId } });
    check(o.status === 200 && !!o.data.openedAt && opened.length === 1, 'opening it marks it opened, audited once', `${o.status} ${opened.length}`);
    await prisma.integrationRequest.update({ where: { id: launchId }, data: { expiresAt: new Date(Date.now() - 1000) } });
    const late = await req('POST', `/integration-launches/${launchId}/open`, sa);
    check(late.status === 410 && late.body?.code === 'LAUNCH_EXPIRED', 'an expired link is 410 LAUNCH_EXPIRED', J(late.body));
  }

  // ── P7 ────────────────────────────────────────────────────────────────────
  section('P7 — handoffs');
  {
    const h = base({ context: { summary: 'Printer outage; spooler restarted twice. Customer jsmith@acme-dental.example at 203.0.113.50.', details: 'Escalating to on-site.' } });
    const r = await post('handoff', h);
    const note = r.body.note_id ? await prisma.note.findUnique({ where: { id: r.body.note_id } }) : null;
    check(r.status === 201 && K.Handoff.safeParse(r.body).success && r.body.status === 'recorded', '201 recorded', msg(r));
    check(!!note && note.visibility === 'INTERNAL' && note.endpointId === epA.id && note.content.startsWith(`ClientSt0r handoff — ticket ${ticket.ref}`) && /Escalating/.test(note.content) && !/jsmith@|203\.0\.113\.50/.test(note.content), 'one staff note in the History, with the ticket ref, redacted', note?.content?.slice(0, 200));
    const again = await post('handoff', h);
    check(again.status === 200 && again.body.note_id === r.body.note_id && (await prisma.note.count({ where: { endpointId: epA.id, content: { startsWith: 'ClientSt0r handoff' } } })) === 1, 'a replay returns the same note; there is still one', msg(again));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'INTEGRATION_HANDOFF_RECORDED', resourceId: (await prisma.integrationRequest.findFirst({ where: { requestId: h.request_id } })).id } });
    check(!!audit && !/Printer|spooler|jsmith|Escalating/i.test(J(audit.metadata)), 'the audit row carries ids, never the text', J(audit?.metadata));
  }

  // ── P10 ───────────────────────────────────────────────────────────────────
  section('P10 — the computer summary');
  {
    const p = `/api/integration/v1/computers/${epA.id}/summary?organization_id=${ORG_A}`;
    const r = await read(p, 'cs-a', ORG_A, 'computers:read');
    check(r.status === 200 && K.ComputerSummary.safeParse(r.body).success, 'matches ComputerSummary', msg(r));
    check(r.body.connectivity?.state === 'online' && r.body.agent?.type === 'signed' && r.body.agent.version === '0.150.0' && !!r.body.boot?.last_boot_at && !!r.body.boot.observed_at, 'online, signed agent and version, last boot, each with when it was observed', J(r.body));
    check(r.body.alerts && r.body.alerts.open === 0 && !!r.body.patch_summary, 'alerts (zero open) and a patch summary for a Windows computer', J(r.body.alerts));
    const q = await read(p, 'cs-quiet', ORG_A, 'computers:read');
    check(q.status === 200 && q.body.alerts === null, 'alerts are null for a technician without monitoring:alerts', J(q.body?.alerts));
    const wrongOrg = await read(`/api/integration/v1/computers/${epA.id}/summary?organization_id=${ORG_B}`, 'cs-a', ORG_A, 'computers:read');
    check(wrongOrg.status === 403, 'organization_id other than the token\'s is 403', msg(wrongOrg));
    const other = await read(`/api/integration/v1/computers/${epB.id}/summary?organization_id=${ORG_A}`, 'cs-a', ORG_A, 'computers:read');
    check(other.status === 404, "another business's computer is 404", msg(other));
    const scope = await read(p, 'cs-a', ORG_A, 'diagnostics:read');
    check(scope.status === 403 || scope.status === 401, 'a token for another scope is refused', msg(scope));
  }

  section('Audit: ids and closed values only');
  {
    const rows = await prisma.activityLog.findMany({ where: { action: { in: ['INTEGRATION_DIAGNOSTIC_REQUESTED', 'INTEGRATION_FIX_RECEIVED', 'INTEGRATION_HANDOFF_RECORDED', 'INTEGRATION_LAUNCH_ISSUED', 'INTEGRATION_LAUNCH_OPENED', 'INTEGRATION_REQUEST_REFUSED'] }, createdAt: { gte: new Date(Date.now() - 3600_000) } } });
    const kinds = new Set(rows.map((r) => r.action));
    check(kinds.size === 6, 'all six audit actions were written', [...kinds].join(','));
    check(!rows.some((r) => /spooler|jsmith|Printer|Escalating|nothing prints/i.test(J(r.metadata))), 'no audit meta carries ticket, fix, note or result text');
  }
}

async function cleanup() {
  try {
    await prisma.containmentPause.deleteMany({ where: { reason: { startsWith: TAG } } });
    await prisma.integrationRequest.deleteMany({ where: { peerId: PEER } });
    await prisma.actionJob.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.note.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.integrationTechnicianMapping.deleteMany({ where: { peerId: PEER } });
    await prisma.integrationOrgMapping.deleteMany({ where: { peerId: PEER } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => { /* audit rows keep the user on a scratch database */ });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => { /* scratch database */ });
  } catch (e) { console.error('cleanup failed:', e.message); }
}

try {
  await all();
} catch (e) {
  bad('suite crashed', `${e.stack}\n${api.log.slice(-2000)}`);
} finally {
  await cleanup();
  if (api.exitCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); });
  fake.close(); signer.close();
  rmSync(tmp, { recursive: true, force: true });
  await prisma.$disconnect();
  console.log(`\n${pass} passed, ${fail} failed`);
  if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exitCode = 1; }
}
void R3;
