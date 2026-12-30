#!/usr/bin/env node
/**
 * End-to-end proof (0.235, §229, sec.live-session-policy-narrowing) that a
 * live Managed Secure Access session is re-checked when the launch policy
 * narrows what it may do, and revoked when its terms exceed what a fresh
 * Connect would now get (MsaSessionService.recheckLiveTerms), behind
 * MSA_GRANTS=on, with a real signed grant key and a simulated polling agent.
 *
 * Every narrowing path is driven through its own route:
 *
 *   temporary_grant_revoked   POST /security-controls/temporary-access/:id/revoke
 *   temporary_grant_expired   the re-check sweep (once a minute; expiresAt written into the past)
 *   preset_session_narrowed   PUT  /security-controls/presets/:id, and a reviewed change through
 *                             POST /security-controls/trust-changes/:id/decision
 *   access_policy_narrowed    PUT  /security-controls/policy, and a reviewed change
 *   business_policy_narrowed  PUT  /security-controls/policy/business/:businessId
 *   device_class_protected    PATCH /security-controls/endpoints/:id/device-class
 *
 * Each is first driven as a widening, a no-op or a narrowing no session
 * depends on, which must change no grant at all; and in each a session the
 * narrowed policy still allows is left exactly as it was. For a revoked one:
 * `revoked`, reason `technician`, by the system; an MSA_SESSION_REVOKED row
 * names the trigger, the person and who caused it; the computer's next poll
 * hands over a signed revocation the agent's verifier accepts that ends
 * exactly that grant. With MSA_GRANTS unset the same routes succeed and
 * nothing in MSA is touched.
 *
 * What this does NOT show: that a RustDesk session on a real device ended.
 * Only the portal's rows and the simulated agent's poll are evidence.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-msa-policy-narrowing.mjs
 *
 * Self-starting: its API runs from dist/ on MSA_NARROWING_API_PORT (4943,
 * 4944 reserved). It puts the platform access policy back as it found it,
 * removes everything it creates, and fails if any table but ActivityLog holds
 * a row more or fewer than before.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const req_ = createRequire(import.meta.url);
const G = req_(path.join(dist, 'msa', 'grant.js'));
const R = req_(path.join(dist, 'msa', 'revocation.js'));
const M = req_(path.join(dist, 'msa', 'managed.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.MSA_NARROWING_API_PORT ?? 4943);
if ([3000, 3001, 3201, 3202, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'msa-narrowing-e2e-password-235';
const VERSION_FILE = path.resolve(here, '..', '..', '..', 'version.json');
const REPO = mkdtempSync(path.join(tmpdir(), 'rem0te-msa-narrowing-repo-'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));

function writeRepo(grantKeys) {
  rmSync(REPO, { recursive: true, force: true });
  mkdirSync(path.join(REPO, 'metadata'), { recursive: true });
  const targets = {};
  if (grantKeys) {
    const body = Buffer.from(JSON.stringify({ schema: 'rem0te-msa-grant-keys/1', keys: grantKeys }));
    mkdirSync(path.join(REPO, 'targets', 'msa'), { recursive: true });
    writeFileSync(path.join(REPO, 'targets', 'msa', `${sha(body)}.grant-keys.json`), body);
    targets['msa/grant-keys.json'] = { length: body.length, hashes: { sha256: sha(body) } };
  }
  const m = (f, signed) => writeFileSync(path.join(REPO, 'metadata', f), JSON.stringify({ signed, signatures: [] }));
  m('root.json', { _type: 'root', version: 1 });
  m('1.root.json', { _type: 'root', version: 1 });
  m('timestamp.json', { _type: 'timestamp', version: 1, meta: { 'snapshot.json': { version: 1 } } });
  m('1.snapshot.json', { _type: 'snapshot', version: 1, meta: { 'targets.json': { version: 1 } } });
  m('1.targets.json', { _type: 'targets', version: 1, targets });
}
writeRepo(null);

const baseEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE, MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off',
  AUTO_MIGRATION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', STALE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  ROTATE_AFTER_USE_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', MSA_POLL_HOLD_MS: '1500', UPDATE_REPO_DIR: REPO,
  GEOIP_DB_PATH: path.join(here, 'no-such-geoip.mmdb'),
};
delete baseEnv.PUBLIC_API_URL;
delete baseEnv.MSA_GRANTS;
delete baseEnv.INTEGRATION_PEERS_FILE;
let api;
async function startApi(extra) {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: { ...baseEnv, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function stopApi() { if (!api || api.exitCode !== null || api.signalCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }

async function req(method, p, { s, body, business } = {}) {
  await sleep(20);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${m[1]}` };
}
async function stepUp(s) {
  const r = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { cookie: `${s.cookie}; step_up=${m[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 500)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const ok = (r) => r.status === 200 || r.status === 201 || r.status === 204;

const KEYS = ['access-mode', 'enable-keyboard', 'enable-clipboard', 'enable-file-transfer', 'enable-audio', 'enable-tunnel', 'enable-remote-restart',
  'approve-mode', 'verification-method', 'allow-auto-disconnect', 'auto-disconnect-timeout'];
const at = (msAgo) => new Date(Date.now() - msAgo).toISOString().replace(/\.\d{3}Z$/, 'Z');
const preflight = () => ({
  schema: 'rem0te-rustdesk-preflight/1', checkedAt: at(30_000), installed: true, expectedPath: true, version: '1.4.7+65', build: 'flutter',
  service: 'running', cli: 'ok', keys: Object.fromEntries(KEYS.map((k) => [k, 'ok'])), durationMs: 1400,
});
const live = { loggedOnUser: 'PC\\user', uptimeSeconds: 7200, cpuLoadPercent: 4, memoryTotalMb: 16000, memoryFreeMb: 9000, rustdeskSessions: 0 };
const signedBeat = (ep, extra = {}) => req('POST', '/enrollment/heartbeat', { body: {
  rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', agentVersion: ep.agentVersion, rustdeskVersion: '1.4.7',
  updateChannel: 'signed', trustRootVersion: 1, targetsVersion: 7, agentSha256: 'c'.repeat(64), agentActions: ['windows.spooler.start@1'], ...live, ...extra } });
const poll = (ep, extra = {}) => req('POST', '/msa/agent/poll', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, wait: false, ...extra } });
const report = (ep, body) => req('POST', '/msa/agent/report', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, ...body } });
const grantRow = (id) => prisma.msaGrant.findUnique({ where: { id } });

const timings = [];
const created = {
  businesses: [], users: [], endpoints: [], presets: [], keys: [], retiredKeys: [], temps: [],
  tenantSettings: null, platformPin: undefined, countsBefore: null, policy: undefined,
};

async function tableCounts() {
  const tables = await prisma.$queryRawUnsafe(`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name NOT IN ('ActivityLog', '_prisma_migrations') ORDER BY table_name`);
  const out = {};
  for (const { table_name: t } of tables) out[t] = Number((await prisma.$queryRawUnsafe(`SELECT count(*)::bigint AS n FROM "${t}"`))[0].n);
  return out;
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const T = tenant.id;
  const roleUser = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } }) ?? await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  await confirmEverythingAsks(prisma);
  await startApi({ MSA_GRANTS: 'on' });
  const starters = req_(path.join(dist, 'script-library', 'starter-catalog.js')).STARTER_SCRIPTS.map((x) => x.name);
  for (let i = 0; i < 120; i++) {
    if (await prisma.script.count({ where: { scope: 'GLOBAL', name: { in: starters } } }) >= starters.length) break;
    await sleep(500);
  }
  created.countsBefore = await tableCounts();
  const l2 = await prisma.technicianPreset.findUnique({ where: { key: 'l2-technician' } });
  if (!l2) throw new Error('the l2-technician preset is missing');
  const ts = await prisma.tenantSettings.findFirst({ where: { tenantId: T } });
  if (ts) {
    created.tenantSettings = { id: ts.id, rustdeskRelayHost: ts.rustdeskRelayHost, rustdeskPublicKey: ts.rustdeskPublicKey };
    await prisma.tenantSettings.update({ where: { id: ts.id }, data: { rustdeskRelayHost: 'relay.scratch.example.com', rustdeskPublicKey: '' } });
  }
  const ps = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { rustdeskPinnedVersion: true } });
  if (ps) { created.platformPin = ps.rustdeskPinnedVersion; await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { rustdeskPinnedVersion: '1.4.7' } }); }

  // A looser platform policy, so there is something to narrow. Put back at the end.
  const polRow = await prisma.accessPolicy.findUnique({ where: { id: 'singleton' } });
  created.policy = polRow ? polRow.controls : null;
  const loose = { ...(polRow?.controls ?? {}), attendedConsent: 'not_required', unattendedAccess: 'request', clipboard: 'request', fileTransfer: 'request', maxSessionMinutes: 120, alertDestinations: [] };
  await prisma.accessPolicy.update({ where: { id: 'singleton' }, data: { controls: loose } });

  section('Fixtures (synthetic): businesses A and C, two Platform Admins, members and L2 technicians, each with verified managed computers');
  const bizA = await prisma.customer.create({ data: { tenantId: T, name: `MSA-Nar A ${sfx}` } });
  const bizC = await prisma.customer.create({ data: { tenantId: T, name: `MSA-Nar C ${sfx}` } });
  created.businesses.push(bizA.id, bizC.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const memberCaps = ['computers:view', 'computers:connect'];
  const mkUser = async (tag, { biz = null, admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `msanar-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'MsaNar', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (biz) await prisma.membership.create({ data: { userId: u.id, tenantId: T, customerId: biz.id, roleId: roleUser.id, capabilities: memberCaps } });
    return u;
  };
  const admin = await mkUser('admin', { admin: true });
  const adminR = await mkUser('admin-r', { admin: true });
  const mkPreset = (tag) => prisma.technicianPreset.create({ data: { key: `e2e-msanar-${tag}-${sfx}`, name: `MSA-Nar ${tag} ${sfx}`, tier: 'L2', policy: l2.policy, capabilities: l2.capabilities } });
  const presetT = await mkPreset('t'), presetP = await mkPreset('p'), presetR = await mkPreset('r');
  created.presets.push(presetT.id, presetP.id, presetR.id);
  const P = {};
  for (const t of ['t1', 't2', 't3', 'e1', 'e2', 'c1']) P[t] = await mkUser(`tech-${t}`);
  for (const t of ['p1', 'p2', 'r1', 'x1']) P[t] = await mkUser(`tech-${t}`);
  for (const t of ['m1', 'm2', 'd1', 'by']) P[t] = await mkUser(t, { biz: bizA });
  for (const t of ['m3', 'c2']) P[t] = await mkUser(t, { biz: bizC });
  const assign = (u, biz, presetId) => prisma.technicianAssignment.create({ data: { tenantId: T, customerId: biz.id, userId: u.id, presetId, capabilities: [], reason: 'e2e msa narrowing' } });
  for (const t of ['t1', 't2', 't3', 'e1', 'e2']) await assign(P[t], bizA, presetT.id);
  await assign(P.c1, bizC, presetT.id);
  await assign(P.p1, bizA, presetP.id);
  await assign(P.p2, bizA, presetP.id);
  await assign(P.r1, bizA, presetR.id);
  // A technician with a custom assignment that carries Remote connect AND a preset: control comes from the custom one.
  await assign(P.x1, bizA, presetT.id);
  const asgX1 = await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: bizA.id, userId: P.x1.id, capabilities: ['computers:view', 'computers:connect'], reason: 'e2e msa narrowing (custom)' } });

  const mkEp = async (tag, biz) => {
    const hostname = `MSANAR-${tag}-${sfx}`;
    const e = await prisma.endpoint.create({ data: {
      tenantId: T, customerId: biz.id, name: hostname, hostname, platform: 'Windows', status: 'ACTIVE',
      isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), agentVersion: '0.73.0', updateChannel: 'signed',
      signedSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: T, endpointId: e.id, rustdeskId: rid, version: '1.4.7', agentSecretHash: sha(secret) } });
    await prisma.msaManagedComputer.create({ data: {
      endpointId: e.id, state: 'verified', requestedById: admin.id, verifiedAt: new Date(), verifiedById: admin.id, readbackOkAt: new Date(), legacySecuredAt: new Date() } });
    created.endpoints.push(e.id);
    return { id: e.id, rid, secret, hostname, agentVersion: '0.73.0', tag };
  };
  const D = {};
  for (const t of ['T1', 'T1V', 'T2', 'T3', 'E1', 'E2', 'P1', 'P2', 'R1', 'M1', 'M2', 'M4', 'D1', 'BY', 'X1']) D[t] = await mkEp(t, bizA);
  for (const t of ['C1', 'C2', 'M3']) D[t] = await mkEp(t, bizC);
  // Temporary CONTROL grants, approved and activated (the activation route needs a passkey; its rules are e2e-presets'). Revoked through the route.
  const temp = async (u, ep, biz, { status = 'APPROVED', activated = true } = {}) => {
    const row = await prisma.temporaryAccessRequest.create({ data: {
      userId: u.id, customerId: biz.id, endpointId: ep.id, mode: 'CONTROL', reason: 'e2e msa narrowing', durationMinutes: 60, status,
      ...(status === 'APPROVED' ? { decidedById: adminR.id, decidedAt: new Date() } : {}),
      ...(activated ? { activatedAt: new Date(), expiresAt: new Date(Date.now() + 3_600_000) } : {}) } });
    created.temps.push(row.id);
    return row;
  };
  const tmpT1 = await temp(P.t1, D.T1, bizA);
  const tmpT2 = await temp(P.t2, D.T2, bizA);
  const tmpT3 = await temp(P.t3, D.T3, bizA);
  const tmpPending = await temp(P.t2, D.BY, bizA, { status: 'PENDING', activated: false });
  const tmpE1 = await temp(P.e1, D.E1, bizA);
  const tmpE2 = await temp(P.e2, D.E2, bizA);
  await temp(P.p2, D.P2, bizA);
  check(true, `${Object.keys(D).length} verified managed computers (signed agent 0.73.0), ${Object.keys(P).length + 2} people`);

  for (const ep of Object.values(D)) await signedBeat(ep, { rustdeskPreflight: preflight() });
  let SAd = await stepUp(await login(admin.email));
  created.retiredKeys = (await prisma.msaGrantKey.findMany({ where: { retiredAt: null }, select: { id: true } })).map((k) => k.id);
  await prisma.msaGrantKey.updateMany({ where: { id: { in: created.retiredKeys } }, data: { retiredAt: new Date() } });
  let r = await req('POST', '/msa/grants/keys', { s: SAd });
  const key = r.data;
  check(ok(r) && G.KEY_ID_RE.test(key?.keyId ?? ''), 'a signed grant key exists (made by a confirmed Platform Admin)', msg(r));
  created.keys.push(key.keyId);
  writeRepo([{ keyId: key.keyId, publicKey: key.publicKey }]);
  const keys = new Map([[key.keyId, Buffer.from(key.publicKey, 'base64')]]);
  const verifyGrant = (env, ep) => G.verifyEnvelope(env, { keys, endpointId: ep.id, rustdeskId: ep.rid, now: Date.now(), seen: new Set(), remotePaused: false, ceiling: M.MANAGED_CEILING });
  const verifyRev = (env, ep) => R.verifyRevocation(env, { keys, endpointId: ep.id, rustdeskId: ep.rid, now: Date.now(), seen: new Set() });
  for (const ep of Object.values(D)) await poll(ep);

  const sessions = {};
  for (const [k, x] of Object.entries(P)) sessions[k] = await login(x.email);
  const grants = {};
  const connectAs = async (label, who, ep, { business, mode } = {}) => {
    const c = await req('POST', `/msa/sessions/connect/${ep.id}`, { s: sessions[who], business, body: mode ? { mode } : {} });
    if (!ok(c) || !G.GRANT_ID_RE.test(c.data?.grantId ?? '')) { check(false, `${label}: ${who} connects to ${ep.tag} through a grant`, msg(c)); return null; }
    const g = { id: c.data.grantId, ep, who, label, terms: { mode: c.data.mode, permissions: c.data.permissions, consent: c.data.consent, maxMinutes: c.data.maxMinutes } };
    grants[label] = g;
    const p = await poll(ep);
    const env = (p.data?.grants ?? []).find((e) => verifyGrant(e, ep).grant?.grantId === g.id);
    const v = env ? verifyGrant(env, ep) : { ok: false, reason: 'not handed over' };
    await poll(ep, { ack: [g.id] });
    await report(ep, { event: 'received', grantId: g.id });
    await report(ep, { event: 'applied', grantId: g.id });
    const row = await grantRow(g.id);
    check(v.ok && row.state === 'applied' && row.technicianId === P[who].id,
      `${label}: ${who} holds a live, applied ${row.mode} grant on ${ep.tag} (${J(g.terms.permissions)}, consent ${row.consent}, ${row.maxMinutes} min)`, J({ v: v.ok ? 'ok' : v.reason, st: row?.state }));
    return g;
  };

  section('Live grants: one for each session about to be narrowed, and the ones that must stay');
  await connectAs('t1-control', 't1', D.T1, { business: bizA.id, mode: 'control' });
  await connectAs('t1-view', 't1', D.T1V, { business: bizA.id, mode: 'view_only' });
  await connectAs('t2-control', 't2', D.T2, { business: bizA.id, mode: 'control' });
  await connectAs('t3-view', 't3', D.T3, { business: bizA.id, mode: 'view_only' });
  await connectAs('e1-control', 'e1', D.E1, { business: bizA.id, mode: 'control' });
  await connectAs('e2-view', 'e2', D.E2, { business: bizA.id, mode: 'view_only' });
  await connectAs('p1-view', 'p1', D.P1, { business: bizA.id, mode: 'view_only' });
  await connectAs('p2-control', 'p2', D.P2, { business: bizA.id, mode: 'control' });
  await connectAs('r1-view', 'r1', D.R1, { business: bizA.id, mode: 'view_only' });
  await connectAs('m1-control', 'm1', D.M1);
  await connectAs('m2-view', 'm2', D.M2, { mode: 'view_only' });
  await connectAs('d1-view', 'd1', D.D1, { mode: 'view_only' });
  await connectAs('by-view', 'by', D.BY, { mode: 'view_only' });
  await connectAs('m3-control', 'm3', D.M3);
  await connectAs('c1-view', 'c1', D.C1, { business: bizC.id, mode: 'view_only' });
  await connectAs('c2-view', 'c2', D.C2, { mode: 'view_only' });
  await connectAs('x1-control', 'x1', D.X1, { business: bizA.id, mode: 'control' });
  check(grants['m1-control']?.terms.permissions.clipboard === true && grants['m1-control']?.terms.permissions.files === true,
    'a member\'s control grant carries clipboard and file transfer (the loosened policy allows them)', J(grants['m1-control']?.terms));
  check(grants['c1-view']?.terms.consent === 'not_required' && grants['p1-view']?.terms.maxMinutes === 60, 'a preset grant: no consent required, 60 minutes (the preset\'s limit)', J([grants['c1-view']?.terms, grants['p1-view']?.terms]));

  const snapshot = async () => Object.fromEntries((await prisma.msaGrant.findMany({ where: { endpointId: { in: created.endpoints } }, select: { id: true, state: true, revokedAt: true } }))
    .map((g) => [g.id, `${g.state}:${g.revokedAt?.toISOString() ?? '-'}`]));
  const okOr = (x, what) => check(ok(x), what, msg(x));

  const expectUnchanged = async (title, act) => {
    section(`No narrowing of a session: ${title}`);
    const before = await snapshot();
    const revBefore = await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } });
    await act();
    check(J(await snapshot()) === J(before), `${title}: no grant changed`);
    check(await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } }) === revBefore, `${title}: no revocation written`);
  };

  // 0.303 (§201): the row also says which terms the session exceeded, closed names only (live-terms.ts EXCEEDED_TERMS).
  const TERMS = ['control', 'clipboard', 'files', 'audio', 'tunnel', 'restart', 'other_permission', 'consent', 'session_limit', 'launch_refused'];
  const expectRevoked = async (title, labels, trigger, act, { causedBy = null, wait = 0, exceeded = null } = {}) => {
    section(title);
    const before = await snapshot();
    const t0 = new Date(Date.now() - 1000);
    // 0.320 (§334): when the revocation happened, against when the narrowing was asked for and answered.
    const askedAt = Date.now();
    await act();
    const answeredAt = Date.now();
    const atAnswer = await Promise.all(labels.map((l) => grantRow(grants[l]?.id ?? '')));
    if (!wait) {
      check(atAnswer.every((x) => x?.state === 'revoked'), `${title.split(':')[0]}: every exceeding grant was already revoked when the narrowing's answer arrived (the listener is awaited)`, J(atAnswer.map((x) => x?.state)));
    }
    if (wait) {
      for (let i = 0; i < wait; i++) {
        const rows = await Promise.all(labels.map((l) => grantRow(grants[l]?.id ?? '')));
        if (rows.every((x) => x?.state === 'revoked')) break;
        await sleep(1000);
      }
    }
    const ids = labels.map((l) => grants[l]?.id).filter(Boolean);
    const after = await snapshot();
    for (const l of labels) {
      const g = grants[l];
      if (!g) { check(false, `${l}: no grant to check`); continue; }
      const row = await grantRow(g.id);
      check(row.state === 'revoked' && row.revokeReason === 'technician' && row.revokedAt && row.revokedAt >= t0 && row.revokedById === null,
        `${l}: revoked, reason technician, by the system`, J({ st: row.state, why: row.revokeReason, by: row.revokedById }));
      // The sweep's revoke writes its audit row after the grant row and the signed revocation: wait for it (up to 10 s).
      let audit = null;
      for (let i = 0; i < 40 && !audit; i++) { audit = await prisma.activityLog.findFirst({ where: { action: 'MSA_SESSION_REVOKED', resourceId: g.ep.id, createdAt: { gte: t0 } }, orderBy: { createdAt: 'desc' } }); if (!audit) await sleep(250); }
      check(!!audit && audit.actorId === null && audit.metadata?.reason === 'technician' && J(audit.metadata.grantIds) === J([g.id])
        && audit.metadata.trigger === trigger && audit.metadata.subjectUserId === P[g.who].id && audit.metadata.causedById === causedBy,
        `${l}: MSA_SESSION_REVOKED audited (the grant, reason technician, trigger ${trigger}, the person, who caused it)`, J(audit?.metadata));
      const ex = audit?.metadata?.exceeded;
      check(Array.isArray(ex) && ex.length > 0 && ex.every((t) => TERMS.includes(t)) && (exceeded === null || J(ex) === J(exceeded))
        && (ex.includes('launch_refused') ? /^[a-z][a-z0-9_]*$/.test(audit.metadata.launchRefusal ?? '') : audit.metadata.launchRefusal === null),
        `${l}: 0.303: the row names which terms it exceeded${exceeded ? ` (${exceeded.join(', ')})` : ''}, closed names only`, J({ exceeded: ex, launchRefusal: audit?.metadata?.launchRefusal }));
      const p = await poll(g.ep);
      const handed = (p.data?.grants ?? []).some((e) => verifyGrant(e, g.ep).grant?.grantId === g.id);
      const rv = (p.data?.revocations ?? []).map((e) => verifyRev(e, g.ep)).find((x) => x.ok && x.revocation.grantIds.includes(g.id));
      check(ok(p) && !handed && !!rv && rv.revocation.all === false && rv.revocation.endpointId === g.ep.id
        && R.revocationEnds(rv.revocation, { grantId: g.id, notBefore: G.isoSeconds(row.notBefore.getTime()) }) && J(rv.revocation.grantIds) === J([g.id]),
        `${l}: ${g.ep.tag}'s next poll hands over a signed revocation the agent verifies, ending exactly that grant`, J({ status: p.status, handed }));
      timings.push({ trigger, grant: l, viaSweep: !!wait, narrowingMs: answeredAt - askedAt,
        revokedAfterAskMs: row.revokedAt ? row.revokedAt.getTime() - askedAt : null, revokedBeforeAnswer: !!row.revokedAt && row.revokedAt.getTime() <= answeredAt,
        revocationHandedOverAfterAnswerMs: rv ? Date.now() - answeredAt : null });
      if (rv) await poll(g.ep, { ack: [rv.revocation.revocationId] });
      const s = await req('GET', `/msa/sessions/grants/${g.id}`, { s: SAd });
      check(ok(s) && s.data?.state === 'revoked' && /waiting for the agent/.test(s.data?.timeline?.status ?? '') && !/ended on/i.test(s.data?.timeline?.status ?? ''),
        `${l}: the session reads revoked, not ended: that waits for the agent's report`, J(s.data?.timeline));
    }
    const changed = Object.keys(after).filter((id) => after[id] !== before[id]);
    check(J(changed.sort()) === J([...ids].sort()), `${title.split(':')[0]}: no other grant changed`, J({ changed, expected: ids }));
  };
  const still = (l) => grantRow(grants[l].id).then((x) => check(x.state === 'applied' && x.revokedAt === null, `${l}: still applied (it fits the narrowed policy)`, x.state));

  // ── temporary_grant_revoked ──────────────────────────────────────────────
  await expectUnchanged('a pending temporary request withdrawn (it opened nothing)', async () => {
    okOr(await req('POST', `/security-controls/temporary-access/${tmpPending.id}/revoke`, { s: SAd }), 'the pending request is revoked');
  });
  await expectRevoked('temporary_grant_revoked: a Platform Admin revokes the temporary control grant a control session was opened with', ['t1-control'], 'temporary_grant_revoked', async () => {
    okOr(await req('POST', `/security-controls/temporary-access/${tmpT1.id}/revoke`, { s: SAd }), 'revoked');
  }, { causedBy: admin.id });
  await still('t1-view');
  await expectUnchanged('a temporary control grant revoked under a view-only session (view needs none)', async () => {
    okOr(await req('POST', `/security-controls/temporary-access/${tmpT3.id}/revoke`, { s: SAd }), 'revoked');
  });
  {
    const y = await req('POST', `/msa/sessions/connect/${D.T1.id}`, { s: sessions.t1, business: bizA.id, body: { mode: 'control' } });
    check(!ok(y) && /TEMPORARY_GRANT_REQUIRED/.test(J(y.body)), `a new control Connect is refused the same way (HTTP ${y.status})`, msg(y));
  }

  // ── a loss of access the person survives, on narrower terms (§201 → §229) ─
  await expectRevoked('assignment_revoked, still reached through a preset: the custom assignment a control session came from is revoked', ['x1-control'], 'assignment_revoked', async () => {
    okOr(await req('POST', `/technicians/assignments/${asgX1.id}/revoke`, { s: SAd, body: { reason: 'e2e msa narrowing' } }), 'revoked');
  }, { causedBy: admin.id });
  {
    const y = await req('POST', `/msa/sessions/connect/${D.X1.id}`, { s: sessions.x1, business: bizA.id, body: { mode: 'view_only' } });
    check(ok(y), 'the technician still reaches the computer: a view-only Connect is allowed', msg(y));
    if (ok(y)) grants['x1-view'] = { id: y.data.grantId, ep: D.X1, who: 'x1', label: 'x1-view' };
  }

  // ── preset_session_narrowed ──────────────────────────────────────────────
  SAd = await stepUp(await login(admin.email));
  const pol = (over) => ({ ...l2.policy, ...over });
  await expectUnchanged('a preset narrowed in something no session depends on (event logs off)', async () => {
    const x = await req('PUT', `/security-controls/presets/${presetP.id}`, { s: SAd, body: { policy: pol({ eventLogs: 'off' }) } });
    check(ok(x) && x.data?.pendingReview === false, 'applied at once', msg(x));
  });
  await expectUnchanged('a preset widened (a longer session) only requests a review', async () => {
    const x = await req('PUT', `/security-controls/presets/${presetP.id}`, { s: SAd, body: { policy: pol({ eventLogs: 'off', maxSessionMinutes: 90 }) } });
    check(ok(x) && x.data?.pendingReview === true, 'pending independent review', msg(x));
  });
  await expectRevoked('preset_session_narrowed: interactive control turned off in a preset (PUT /security-controls/presets/:id)', ['p2-control'], 'preset_session_narrowed', async () => {
    const x = await req('PUT', `/security-controls/presets/${presetP.id}`, { s: SAd, body: { policy: pol({ eventLogs: 'off', remoteControl: 'off' }) } });
    check(ok(x) && x.data?.pendingReview === false, 'applied at once (a tightening)', msg(x));
  }, { causedBy: admin.id });
  await still('p1-view');
  await expectRevoked('preset_session_narrowed: the same preset\'s session limit shortened, below the live view-only session\'s', ['p1-view'], 'preset_session_narrowed', async () => {
    okOr(await req('PUT', `/security-controls/presets/${presetP.id}`, { s: SAd, body: { policy: pol({ eventLogs: 'off', remoteControl: 'off', maxSessionMinutes: 30 }) } }), 'applied');
  }, { causedBy: admin.id, exceeded: ['session_limit'] });
  {
    const y = await req('POST', `/msa/sessions/connect/${D.P1.id}`, { s: sessions.p1, business: bizA.id, body: { mode: 'view_only' } });
    check(ok(y) && y.data?.maxMinutes === 30, 'a fresh view-only Connect gets the 30 minutes the preset now allows', msg(y));
    if (ok(y)) { grants['p1-view-2'] = { id: y.data.grantId, ep: D.P1, who: 'p1', label: 'p1-view-2' }; }
  }
  {
    const SR = await stepUp(await login(adminR.email));
    await expectUnchanged('a mixed change to another preset (wider diagnostics, view-only off) only requests a review', async () => {
      const x = await req('PUT', `/security-controls/presets/${presetR.id}`, { s: SAd, body: { policy: pol({ diagnostics: 'advanced', remoteViewOnly: 'off' }) } });
      check(ok(x) && x.data?.pendingReview === true, 'pending independent review', msg(x));
    });
    const tc = await prisma.trustChangeRequest.findFirst({ where: { kind: 'preset', target: presetR.id, status: 'PENDING' } });
    await expectRevoked('preset_session_narrowed: another Platform Admin approves it (POST /security-controls/trust-changes/:id/decision)', ['r1-view'], 'preset_session_narrowed', async () => {
      okOr(await req('POST', `/security-controls/trust-changes/${tc?.id}/decision`, { s: SR, body: { decision: 'APPROVE' } }), 'approved and applied');
    }, { causedBy: adminR.id });
  }

  // ── business_policy_narrowed ─────────────────────────────────────────────
  SAd = await stepUp(await login(admin.email));
  await expectUnchanged('a customer override looser than the platform (it changes nothing effective)', async () => {
    okOr(await req('PUT', `/security-controls/policy/business/${bizC.id}`, { s: SAd, body: { maxSessionMinutes: 240 } }), 'saved');
  });
  await expectRevoked('business_policy_narrowed: customer C requires attended consent (PUT /security-controls/policy/business/:id)', ['c1-view'], 'business_policy_narrowed', async () => {
    okOr(await req('PUT', `/security-controls/policy/business/${bizC.id}`, { s: SAd, body: { maxSessionMinutes: 240, attendedConsent: 'required' } }), 'saved');
  }, { causedBy: admin.id, exceeded: ['consent'] });
  await still('c2-view');
  await still('m3-control');

  // ── device_class_protected ───────────────────────────────────────────────
  await expectUnchanged('a computer moved to a class that is not protected', async () => {
    okOr(await req('PATCH', `/security-controls/endpoints/${D.D1.id}/device-class`, { s: SAd, body: { deviceClass: 'SERVER' } }), 'SERVER');
  });
  await expectRevoked('device_class_protected: a computer made a domain controller (PATCH /security-controls/endpoints/:id/device-class)', ['d1-view'], 'device_class_protected', async () => {
    okOr(await req('PATCH', `/security-controls/endpoints/${D.D1.id}/device-class`, { s: SAd, body: { deviceClass: 'DOMAIN_CONTROLLER' } }), 'DOMAIN_CONTROLLER');
  }, { causedBy: admin.id });

  // ── access_policy_narrowed ───────────────────────────────────────────────
  SAd = await stepUp(await login(admin.email));
  const cur = async () => (await prisma.accessPolicy.findUnique({ where: { id: 'singleton' } })).controls;
  await expectUnchanged('the platform policy narrowed in something no session depends on (a lower L1 threshold)', async () => {
    const c = await cur();
    const x = await req('PUT', '/security-controls/policy', { s: SAd, body: { ...c, thresholds: { ...c.thresholds, L1: { ...c.thresholds.L1, launches: Math.max(0, c.thresholds.L1.launches - 1) } } } });
    check(ok(x) && x.data?.pendingReview === false, 'applied at once', msg(x));
  });
  {
    const SR = await stepUp(await login(adminR.email));
    await expectUnchanged('the platform policy widened (a longer session), applied by an independent reviewer', async () => {
      const x = await req('PUT', '/security-controls/policy', { s: SAd, body: { ...(await cur()), maxSessionMinutes: 180 } });
      check(ok(x) && x.data?.pendingReview === true, 'pending independent review', msg(x));
      const tc = await prisma.trustChangeRequest.findFirst({ where: { kind: 'access_policy', status: 'PENDING' } });
      okOr(await req('POST', `/security-controls/trust-changes/${tc?.id}/decision`, { s: SR, body: { decision: 'APPROVE' } }), 'approved and applied');
      check((await cur()).maxSessionMinutes === 180, '…and it took effect');
    });
  }
  await expectRevoked('access_policy_narrowed: clipboard turned off for everyone (PUT /security-controls/policy)', ['m1-control', 'm3-control'], 'access_policy_narrowed', async () => {
    const x = await req('PUT', '/security-controls/policy', { s: SAd, body: { ...(await cur()), clipboard: 'off' } });
    check(ok(x) && x.data?.pendingReview === false, 'applied at once (a tightening)', msg(x));
  }, { causedBy: admin.id });
  for (const l of ['m2-view', 'by-view', 't1-view', 't3-view', 'c2-view']) await still(l);
  await connectAs('m4-control', 'm2', D.M4);
  check(grants['m4-control']?.terms.permissions.clipboard === false && grants['m4-control']?.terms.permissions.files === true, 'a fresh member control grant: no clipboard, file transfer still', J(grants['m4-control']?.terms));
  {
    const SR = await stepUp(await login(adminR.email));
    SAd = await stepUp(await login(admin.email));
    await expectUnchanged('a mixed platform change (a higher L3 threshold, file transfer off) only requests a review', async () => {
      const c = await cur();
      const x = await req('PUT', '/security-controls/policy', { s: SAd, body: { ...c, fileTransfer: 'off', thresholds: { ...c.thresholds, L3: { ...c.thresholds.L3, launches: c.thresholds.L3.launches + 1 } } } });
      check(ok(x) && x.data?.pendingReview === true, 'pending independent review', msg(x));
    });
    const tc = await prisma.trustChangeRequest.findFirst({ where: { kind: 'access_policy', status: 'PENDING' } });
    await expectRevoked('access_policy_narrowed: another Platform Admin approves it', ['m4-control'], 'access_policy_narrowed', async () => {
      okOr(await req('POST', `/security-controls/trust-changes/${tc?.id}/decision`, { s: SR, body: { decision: 'APPROVE' } }), 'approved and applied');
    }, { causedBy: adminR.id });
  }

  // ── temporary_grant_expired (last: it waits for the sweep) ──────────────
  await expectRevoked('temporary_grant_expired: a temporary control grant lapses under its control session (the sweep, once a minute)', ['e1-control'], 'temporary_grant_expired', async () => {
    await prisma.temporaryAccessRequest.update({ where: { id: tmpE1.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
    await prisma.temporaryAccessRequest.update({ where: { id: tmpE2.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
  }, { wait: 100 });
  await still('e2-view');
  await still('t2-control');
  {
    // Another sweep passes over the same lapse: nothing more.
    const before = await snapshot();
    await sleep(65_000);
    check(J(await snapshot()) === J(before), 'the next sweep re-checks nothing again (each lapse once)');
  }

  check(!/failed after|re-check failed/i.test(api.log), 'no re-check logged a failure (MSA_GRANTS on)', api.log.match(/.*(failed after|re-check failed).*/)?.[0] ?? '');
  check(/exceeded the narrowed launch policy \(launch refused: temporary_grant_required\)/.test(api.log) && /exceeded the narrowed launch policy \(clipboard: allowed → off\)/.test(api.log)
    && /exceeded the narrowed launch policy \(maxMinutes: 60 → 30\)/.test(api.log), 'the API log names the term each revoked session exceeded');
  await stopApi();

  // ── Off ───────────────────────────────────────────────────────────────────
  section('MSA_GRANTS unset: the same narrowings succeed, and nothing in MSA is touched');
  await startApi({});
  {
    const SA2 = await stepUp(await login(admin.email));
    const before = await snapshot();
    const revBefore = await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } });
    const t0 = new Date();
    okOr(await req('POST', `/security-controls/temporary-access/${tmpT2.id}/revoke`, { s: SA2 }), 'revoking a temporary grant under a live control grant row: succeeds');
    okOr(await req('PUT', `/security-controls/presets/${presetT.id}`, { s: SA2, body: { policy: pol({ maxSessionMinutes: 20 }) } }), 'shortening a preset\'s sessions: succeeds');
    okOr(await req('PUT', '/security-controls/policy', { s: SA2, body: { ...(await cur()), unattendedAccess: 'off' } }), 'narrowing the platform policy: succeeds');
    check((await prisma.temporaryAccessRequest.findUnique({ where: { id: tmpT2.id } })).status === 'REVOKED', '…and they took effect');
    check(J(await snapshot()) === J(before), 'no grant changed (the MSA module does nothing with the switch off)');
    check(await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } }) === revBefore, 'no revocation written');
    check(await prisma.activityLog.count({ where: { action: 'MSA_SESSION_REVOKED', createdAt: { gte: t0 } } }) === 0, 'no MSA_SESSION_REVOKED audited');
    check(!/failed after/i.test(api.log), 'no listener logged a failure', api.log.match(/.*failed after.*/)?.[0] ?? '');
  }
  await stopApi();
}

async function cleanup() {
  const ids = created.endpoints;
  await prisma.msaRevocation.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.msaGrant.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.msaManagedComputer.deleteMany({ where: { endpointId: { in: ids } } });
  if (created.keys.length) {
    await prisma.msaRevocation.deleteMany({ where: { keyId: { in: created.keys } } });
    await prisma.msaGrant.deleteMany({ where: { keyId: { in: created.keys } } });
    await prisma.msaGrantKey.deleteMany({ where: { keyId: { in: created.keys } } });
  }
  if (created.retiredKeys.length) await prisma.msaGrantKey.updateMany({ where: { id: { in: created.retiredKeys } }, data: { retiredAt: null } });
  if (created.policy !== undefined) {
    if (created.policy === null) await prisma.accessPolicy.deleteMany({ where: { id: 'singleton' } });
    else await prisma.accessPolicy.update({ where: { id: 'singleton' }, data: { controls: created.policy } });
  }
  await prisma.accessPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
  await prisma.trustChangeRequest.deleteMany({ where: { OR: [{ target: { in: [...created.presets, ...ids, 'singleton'] }, requestedById: { in: created.users } }] } });
  await prisma.temporaryAccessRequest.deleteMany({ where: { OR: [{ id: { in: created.temps } }, { userId: { in: created.users } }] } });
  await prisma.technicianAssignment.deleteMany({ where: { OR: [{ customerId: { in: created.businesses } }, { presetId: { in: created.presets } }] } });
  if (created.presets.length) await prisma.technicianPreset.deleteMany({ where: { id: { in: created.presets } } });
  await prisma.connectionGrant.deleteMany({ where: { userId: { in: created.users } } });
  const identities = created.users.map((id) => `user:${id}`);
  await prisma.privilegedActivity.deleteMany({ where: { OR: [{ identity: { in: identities } }, { endpointId: { in: ids } }, { customerId: { in: created.businesses } }] } });
  await prisma.identityPause.deleteMany({ where: { identity: { in: identities } } });
  await prisma.securityAlert.deleteMany({ where: { identity: { in: identities } } });
  await prisma.launcherToken.deleteMany({ where: { userId: { in: created.users } } });
  await prisma.supportSession.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } });
  await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
  await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
  await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
  await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } });
  await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  if (created.tenantSettings) {
    const { id, ...rest } = created.tenantSettings;
    await prisma.tenantSettings.update({ where: { id }, data: rest });
  }
  if (created.platformPin !== undefined) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { rustdeskPinnedVersion: created.platformPin } });
}

try {
  await all();
} catch (err) {
  fail++; failures.push(String(err?.stack ?? err));
  console.error(err);
  if (api?.log) console.error(api.log.slice(-2000));
} finally {
  await stopApi().catch(() => {});
  try {
    await cleanup();
    if (created.countsBefore) {
      section('Clean-up: every table but the sealed audit log holds exactly the rows it held before the suite began');
      const after = await tableCounts();
      const diff = Object.keys({ ...created.countsBefore, ...after }).filter((t) => (created.countsBefore[t] ?? 0) !== (after[t] ?? 0))
        .map((t) => `${t}: ${created.countsBefore[t] ?? 0} → ${after[t] ?? 0}`);
      check(diff.length === 0, 'nothing left behind', diff.join('; '));
    }
  } catch (e) {
    fail++; failures.push(`cleanup: ${e?.stack ?? e}`); console.error('cleanup:', e);
  }
  rmSync(REPO, { recursive: true, force: true });
  await prisma.$disconnect();
}
if (timings.length) {
  console.log('\ntimings (0.320, §334; loopback, one machine: ordering is the claim, not the numbers)');
  for (const t of timings) console.log(`  ${J(t)}`);
  if (process.env.MSA_NARROWING_TIMING_OUT) writeFileSync(process.env.MSA_NARROWING_TIMING_OUT, `${J({ schema: 'rem0te-msa-narrowing-timing/1', measuredAt: new Date().toISOString(), timings })}\n`);
}
console.log(`\nmsa policy narrowing: ${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
