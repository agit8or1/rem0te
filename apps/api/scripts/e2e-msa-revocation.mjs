#!/usr/bin/env node
/**
 * End-to-end proof (0.228, sec.offboarding-msa-revocation-proof) that every
 * way a person loses access revokes their live Managed Secure Access session
 * grants (MsaSessionService.revokeForLostAccess, 0.207 §201), behind
 * MSA_GRANTS=on, with a real signed grant key and a simulated polling agent.
 *
 * Every path that emits AccessRevokedEvent is driven through its own route:
 *
 *   user_suspended         PATCH  /users/:id/suspend
 *   membership_suspended   PATCH  /businesses/:id/users/:userId/active
 *   user_removed           DELETE /users/:id, and DELETE /businesses/:id/users/:userId
 *   user_moved             PATCH  /users/:id/business
 *   assignment_revoked     POST   /technicians/assignments/:id/revoke
 *   group_member_removed   DELETE /technicians/groups/:id/members/:userId
 *   computer_access_revoked DELETE /endpoints/:id/access/:userId
 *   offboarding            POST   /offboarding
 *   assignment_expired     the expiry sweep (once a minute)
 *   computer_access_expired the expiry sweep (once a minute)
 *
 * and, from 0.230 (sec.access-loss-event-gaps), every path that narrows access:
 *
 *   group_deleted          DELETE /technicians/groups/:id
 *   group_narrowed         PATCH  /technicians/groups/:id (a custom group loses computers:connect)
 *   capabilities_narrowed  PATCH  /users/:id/capabilities, and PATCH /businesses/:id/users/:userId/capabilities
 *   owner_demoted          PATCH  /users/:id/level
 *   platform_admin_removed PATCH  /users/:id/platform-admin
 *   access_reset           POST   /businesses/:id/users/:userId/reset-access
 *   access_mode_restricted PATCH  /endpoints/:id/access-mode
 *   computer_access_narrowed POST /endpoints/:id/access (re-granted with a window that does not hold now)
 *   computer_archived      PATCH  /endpoints/:id/archive
 *   business_disabled      PATCH  /businesses/:id { isActive: false }
 *   business_archived      PATCH  /businesses/:id/archive
 *   preset_narrowed        PUT    /security-controls/presets/:id, and a reviewed change through
 *                          POST   /security-controls/trust-changes/:id/decision
 *
 * Each of those is first driven as a widening or a no-op (or a narrowing of
 * something reach does not depend on), which must change no grant at all.
 *
 * For each: the person's grant is `revoked` with reason `technician`, an
 * MSA_SESSION_REVOKED row names it (with the trigger and who caused it), the
 * computer's next poll hands over a signed revocation the agent's verifier
 * accepts and that ends exactly that grant, never the grant itself again, and
 * every other person's grant is unchanged. A grant on a computer the person
 * still reaches another way, or in a customer they did not lose, is left
 * alone. With MSA_GRANTS unset the same revocations succeed and nothing in
 * MSA is touched.
 *
 * What this does NOT show: that a RustDesk session on a real device ended.
 * The agent's side is posted the way the signed agent's poller posts it; only
 * the portal's rows and the simulated agent's poll are evidence here. The
 * expiries are brought forward by writing expiresAt into the past (the sweep
 * itself is not simulated).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-msa-revocation.mjs
 *
 * Self-starting: its API runs from dist/ on MSA_REVOCATION_API_PORT (4941,
 * 4942 reserved) with a stand-in signed update repository in a temp
 * directory. It removes everything it creates (the grant key it made, the
 * keys it retired put back) and fails if any table but ActivityLog (sealed,
 * its rows' references nulled) holds a row more or fewer than before.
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
const PORT = Number(process.env.MSA_REVOCATION_API_PORT ?? 4941);
if ([3000, 3001, 3201, 3202, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'msa-revocation-e2e-password-228';
const VERSION_FILE = path.resolve(here, '..', '..', '..', 'version.json');
const REPO = mkdtempSync(path.join(tmpdir(), 'rem0te-msa-revocation-repo-'));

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

const created = {
  businesses: [], users: [], endpoints: [], groups: [], presets: [], keys: [], retiredKeys: [],
  tenantSettings: null, platformPin: undefined, countsBefore: null,
};

/** Exact row counts of every table but ActivityLog (sealed: its rows stay, references nulled). */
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
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_OWNER' } }) ?? await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } }) ?? await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  await confirmEverythingAsks(prisma);
  // The API writes the built-in technician presets at start, so it starts
  // before the row counts are taken.
  await startApi({ MSA_GRANTS: 'on' });
  // …and seeds the starter script library in the background: wait for it.
  const starters = req_(path.join(dist, 'script-library', 'starter-catalog.js')).STARTER_SCRIPTS.map((x) => x.name);
  for (let i = 0; i < 120; i++) {
    if (await prisma.script.count({ where: { scope: 'GLOBAL', name: { in: starters } } }) >= starters.length) break;
    await sleep(500);
  }
  created.countsBefore = await tableCounts();
  const l2 = await prisma.technicianPreset.findUnique({ where: { key: 'l2-technician' } });
  if (!l2) throw new Error('the l2-technician preset is missing');
  // The Connect path needs a relay host and a pinned client version; both are put back.
  const ts = await prisma.tenantSettings.findFirst({ where: { tenantId: T } });
  if (ts) {
    created.tenantSettings = { id: ts.id, rustdeskRelayHost: ts.rustdeskRelayHost, rustdeskPublicKey: ts.rustdeskPublicKey };
    await prisma.tenantSettings.update({ where: { id: ts.id }, data: { rustdeskRelayHost: 'relay.scratch.example.com', rustdeskPublicKey: '' } });
  }
  const ps = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { rustdeskPinnedVersion: true } });
  if (ps) { created.platformPin = ps.rustdeskPinnedVersion; await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { rustdeskPinnedVersion: '1.4.7' } }); }

  section('Fixtures (synthetic): businesses A and B, a Platform Admin, an owner, members and technicians, each with verified managed computers');
  const bizA = await prisma.customer.create({ data: { tenantId: T, name: `MSA-Rev A ${sfx}` } });
  const bizB = await prisma.customer.create({ data: { tenantId: T, name: `MSA-Rev B ${sfx}` } });
  created.businesses.push(bizA.id, bizB.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const memberCaps = ['computers:view', 'computers:connect'];
  const mkUser = async (tag, { biz = null, role = null, admin = false, caps = [] } = {}) => {
    const u = await prisma.user.create({ data: { email: `msarev-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'MsaRev', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (biz) await prisma.membership.create({ data: { userId: u.id, tenantId: T, customerId: biz.id, roleId: role.id, capabilities: caps } });
    return u;
  };
  const admin = await mkUser('admin', { admin: true });
  const owner = await mkUser('owner', { biz: bizA, role: roleOwner });
  const member = (tag) => mkUser(tag, { biz: bizA, role: roleUser, caps: memberCaps });
  const P = {
    sus: await member('sus'), msus: await member('msus'), rmu: await member('rmu'), rmb: await member('rmb'), mov: await member('mov'),
    cau: await member('cau'), cax: await member('cax'), off: await member('off'), zed: await member('zed'),
    techA: await mkUser('tech-a'), techG: await mkUser('tech-g'), techX: await mkUser('tech-x'), techBy: await mkUser('tech-by'), techOff: await mkUser('tech-off'),
  };
  const assign = (u, biz, extra = {}) => prisma.technicianAssignment.create({ data: { tenantId: T, customerId: biz.id, userId: u.id, presetId: l2.id, capabilities: [], reason: 'e2e msa revocation', ...extra } });
  const asgA = await assign(P.techA, bizA);
  await assign(P.techA, bizB);
  const asgX = await assign(P.techX, bizA);
  await assign(P.techBy, bizA);
  const asgOff = await assign(P.techOff, bizA);
  const grp = await prisma.technicianGroup.create({ data: { tenantId: T, name: `MSA-Rev group ${sfx}` } });
  created.groups.push(grp.id);
  await prisma.technicianGroupMember.create({ data: { groupId: grp.id, userId: P.techG.id, addedById: admin.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: bizA.id, groupId: grp.id, presetId: l2.id, capabilities: [], reason: 'e2e msa revocation (group)' } });

  const mkEp = async (tag, biz, { accessMode = 'COMPANY_WIDE' } = {}) => {
    const hostname = `MSAREV-${tag}-${sfx}`;
    const e = await prisma.endpoint.create({ data: {
      tenantId: T, customerId: biz.id, name: hostname, hostname, platform: 'Windows', status: 'ACTIVE',
      isOnline: true, isManaged: true, accessMode, lastSeenAt: new Date(), agentVersion: '0.73.0', updateChannel: 'signed',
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
  for (const t of ['BY1', 'BY2', 'SUS1', 'SUS2', 'MSUS', 'RMU', 'RMB', 'MOV', 'A1', 'G1', 'X1', 'OFF', 'CAW', 'ZED', 'TOFF']) D[t] = await mkEp(t, bizA);
  D.B1 = await mkEp('B1', bizB);
  D.CA1 = await mkEp('CA1', bizA, { accessMode: 'ASSIGNED_USERS' });
  D.CX1 = await mkEp('CX1', bizA, { accessMode: 'ASSIGNED_USERS' });
  await prisma.computerAccess.create({ data: { tenantId: T, userId: P.cau.id, endpointId: D.CA1.id, grantedBy: owner.id } });
  await prisma.computerAccess.create({ data: { tenantId: T, userId: P.cau.id, endpointId: D.CAW.id, grantedBy: owner.id } });
  const cxAccess = await prisma.computerAccess.create({ data: { tenantId: T, userId: P.cax.id, endpointId: D.CX1.id, grantedBy: owner.id } });

  // 0.230: the narrowing paths. Each grant is on its own computer (one person at a time per computer).
  const bizC = await prisma.customer.create({ data: { tenantId: T, name: `MSA-Rev C ${sfx}` } });
  const bizE = await prisma.customer.create({ data: { tenantId: T, name: `MSA-Rev E ${sfx}` } });
  created.businesses.push(bizC.id, bizE.id);
  Object.assign(P, {
    techGD: await mkUser('tech-gd'), techGN: await mkUser('tech-gn'), techC: await mkUser('tech-c'), techE: await mkUser('tech-e'),
    techP: await mkUser('tech-p'), techQ: await mkUser('tech-q'),
    capu: await member('capu'), capb: await member('capb'), rst: await member('rst'), am: await member('am'), amg: await member('amg'),
    cnw: await member('cnw'), arc: await member('arc'),
    own2: await mkUser('own2', { biz: bizA, role: roleOwner }),
    adminX: await mkUser('admin-x', { admin: true, biz: bizA, role: roleUser, caps: memberCaps }),
    cm: await mkUser('cm', { biz: bizC, role: roleUser, caps: memberCaps }),
    em: await mkUser('em', { biz: bizE, role: roleUser, caps: memberCaps }),
  });
  const adminR = await mkUser('admin-r', { admin: true });
  const grpD = await prisma.technicianGroup.create({ data: { tenantId: T, name: `MSA-Rev group D ${sfx}` } });
  const grpN = await prisma.technicianGroup.create({ data: { tenantId: T, name: `MSA-Rev group N ${sfx}`, capabilities: ['computers:view', 'computers:connect'] } });
  created.groups.push(grpD.id, grpN.id);
  await prisma.technicianGroupMember.create({ data: { groupId: grpD.id, userId: P.techGD.id, addedById: admin.id } });
  await prisma.technicianGroupMember.create({ data: { groupId: grpN.id, userId: P.techGN.id, addedById: admin.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: bizA.id, groupId: grpD.id, presetId: l2.id, capabilities: [], reason: 'e2e msa revocation (group D)' } });
  await assign(P.techGD, bizB);
  // A custom group assignment with no capabilities of its own: the group's are the grant's.
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: bizA.id, groupId: grpN.id, capabilities: [], reason: 'e2e msa revocation (group N, custom)' } });
  await assign(P.techC, bizC);
  await assign(P.techC, bizB);
  await assign(P.techE, bizE);
  const mkPreset = (tag) => prisma.technicianPreset.create({ data: { key: `e2e-msarev-${tag}-${sfx}`, name: `MSA-Rev ${tag} ${sfx}`, tier: 'L2', policy: l2.policy, capabilities: l2.capabilities } });
  const presetP = await mkPreset('p'), presetQ = await mkPreset('q');
  created.presets.push(presetP.id, presetQ.id);
  await assign(P.techP, bizA, { presetId: presetP.id });
  await assign(P.techQ, bizA, { presetId: presetQ.id });
  for (const t of ['GD1', 'GN1', 'CAPU', 'CAPB', 'OD2', 'XW', 'RST', 'AM1', 'AM3', 'AMG', 'ARC1', 'ARC2', 'P1', 'Q1']) D[t] = await mkEp(t, bizA);
  for (const t of ['OD1', 'XA', 'CNW']) D[t] = await mkEp(t, bizA, { accessMode: 'ASSIGNED_USERS' });
  D.B2 = await mkEp('B2', bizB);
  D.B3 = await mkEp('B3', bizB);
  for (const t of ['C1', 'C2']) D[t] = await mkEp(t, bizC);
  for (const t of ['E1', 'E2']) D[t] = await mkEp(t, bizE);
  await prisma.computerAccess.create({ data: { tenantId: T, userId: P.amg.id, endpointId: D.AMG.id, grantedBy: owner.id } });
  await prisma.computerAccess.create({ data: { tenantId: T, userId: P.cnw.id, endpointId: D.CNW.id, grantedBy: owner.id } });
  check(true, `${Object.keys(D).length} verified managed computers (signed agent 0.73.0), ${Object.keys(P).length + 3} people`);


  // ── On ────────────────────────────────────────────────────────────────────
  for (const ep of Object.values(D)) await signedBeat(ep, { rustdeskPreflight: preflight() });
  const SAd = await stepUp(await login(admin.email));
  const SO = await stepUp(await login(owner.email));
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
  for (const [k, u] of Object.entries(P)) sessions[k] = await login(u.email);
  sessions.adminX = await stepUp(sessions.adminX);

  /** Connect as `who` and, unless `apply` is false, play the agent: poll, verify, ack, received, applied. */
  const grants = {};
  const connectAs = async (label, who, ep, { business, mode, apply = true } = {}) => {
    const c = await req('POST', `/msa/sessions/connect/${ep.id}`, { s: sessions[who], business, body: mode ? { mode } : {} });
    if (!ok(c) || !G.GRANT_ID_RE.test(c.data?.grantId ?? '')) { check(false, `${label}: ${who} connects to ${ep.tag} through a grant`, msg(c)); return null; }
    const g = { id: c.data.grantId, ep, who, label };
    grants[label] = g;
    if (!apply) return g;
    const p = await poll(ep);
    const env = (p.data?.grants ?? []).find((e) => verifyGrant(e, ep).grant?.grantId === g.id);
    const v = env ? verifyGrant(env, ep) : { ok: false, reason: 'not handed over' };
    await poll(ep, { ack: [g.id] });
    const a = await report(ep, { event: 'received', grantId: g.id });
    const b = await report(ep, { event: 'applied', grantId: g.id });
    const row = await grantRow(g.id);
    check(v.ok && a.data?.recorded === true && b.data?.recorded === true && row.state === 'applied' && row.technicianId === u(who).id,
      `${label}: ${who} holds a live, applied grant on ${ep.tag} (the agent verified the signed envelope)`, J({ v: v.ok ? 'ok' : v.reason, st: row?.state }));
    return g;
  };
  const u = (who) => P[who] ?? (who === 'owner' ? owner : null);
  sessions.owner = SO;

  section('Live grants: bystanders, and one for each person about to lose access');
  await connectAs('owner-by1', 'owner', D.BY1);
  await connectAs('techBy-by2', 'techBy', D.BY2, { business: bizA.id, mode: 'view_only' });
  await connectAs('sus-1', 'sus', D.SUS1);
  await connectAs('sus-2-issued', 'sus', D.SUS2, { apply: false });
  await connectAs('msus', 'msus', D.MSUS);
  await connectAs('rmu', 'rmu', D.RMU);
  await connectAs('rmb', 'rmb', D.RMB);
  await connectAs('mov', 'mov', D.MOV);
  await connectAs('techA-a1', 'techA', D.A1, { business: bizA.id, mode: 'view_only' });
  await connectAs('techA-b1', 'techA', D.B1, { business: bizB.id, mode: 'view_only' });
  await connectAs('techG', 'techG', D.G1, { business: bizA.id, mode: 'view_only' });
  await connectAs('techX', 'techX', D.X1, { business: bizA.id, mode: 'view_only' });
  await connectAs('cau-ca1', 'cau', D.CA1);
  await connectAs('cau-caw', 'cau', D.CAW);
  await connectAs('cax', 'cax', D.CX1);
  await connectAs('off', 'off', D.OFF);
  await connectAs('zed', 'zed', D.ZED);
  await connectAs('techOff', 'techOff', D.TOFF, { business: bizA.id, mode: 'view_only' });
  // 0.230
  await connectAs('techGD-a', 'techGD', D.GD1, { business: bizA.id, mode: 'view_only' });
  await connectAs('techGD-b', 'techGD', D.B2, { business: bizB.id, mode: 'view_only' });
  await connectAs('techGN', 'techGN', D.GN1, { business: bizA.id, mode: 'control' });
  await connectAs('capu', 'capu', D.CAPU);
  await connectAs('capb', 'capb', D.CAPB);
  await connectAs('own2-assigned', 'own2', D.OD1);
  await connectAs('own2-cw', 'own2', D.OD2);
  await connectAs('adminX-assigned', 'adminX', D.XA);
  await connectAs('adminX-cw', 'adminX', D.XW);
  await connectAs('rst', 'rst', D.RST);
  await connectAs('am-1', 'am', D.AM1);
  await connectAs('am-3', 'am', D.AM3);
  await connectAs('amg', 'amg', D.AMG);
  await connectAs('cnw', 'cnw', D.CNW);
  await connectAs('arc-1', 'arc', D.ARC1);
  await connectAs('arc-2', 'arc', D.ARC2);
  await connectAs('cm', 'cm', D.C1);
  await connectAs('techC-c', 'techC', D.C2, { business: bizC.id, mode: 'view_only' });
  await connectAs('techC-b', 'techC', D.B3, { business: bizB.id, mode: 'view_only' });
  await connectAs('em', 'em', D.E1);
  await connectAs('techE', 'techE', D.E2, { business: bizE.id, mode: 'view_only' });
  await connectAs('techP', 'techP', D.P1, { business: bizA.id, mode: 'view_only' });
  await connectAs('techQ', 'techQ', D.Q1, { business: bizA.id, mode: 'view_only' });
  const sus2Issued = (await grantRow(grants['sus-2-issued']?.id ?? ''))?.state;
  check(sus2Issued === 'issued', 'sus-2: issued and never polled (the agent has not collected it)', sus2Issued);

  // Every grant's state, to prove each revocation changes only what it names.
  const snapshot = async () => Object.fromEntries((await prisma.msaGrant.findMany({ where: { endpointId: { in: created.endpoints } }, select: { id: true, state: true, revokedAt: true } }))
    .map((g) => [g.id, `${g.state}:${g.revokedAt?.toISOString() ?? '-'}`]));

  /**
   * Run `act`; then the grants in `labels` are revoked (reason technician,
   * audited with the trigger), their computers' next poll hands over a signed
   * revocation that ends exactly those grants and never the grant itself,
   * and every other grant is exactly as it was.
   */
  const expectRevoked = async (title, labels, trigger, act, { causedBy } = {}) => {
    section(title);
    const before = await snapshot();
    const t0 = new Date(Date.now() - 1000);
    await act();
    const ids = labels.map((l) => grants[l]?.id).filter(Boolean);
    const after = await snapshot();
    for (const l of labels) {
      const g = grants[l];
      if (!g) { check(false, `${l}: no grant to check`); continue; }
      const row = await grantRow(g.id);
      check(row.state === 'revoked' && row.revokeReason === 'technician' && row.revokedAt && row.revokedAt >= t0 && row.revokedById === null,
        `${l}: revoked, reason technician, by the system`, J({ st: row.state, why: row.revokeReason, by: row.revokedById }));
      const audit = await prisma.activityLog.findFirst({ where: { action: 'MSA_SESSION_REVOKED', resourceId: g.ep.id, createdAt: { gte: t0 } }, orderBy: { createdAt: 'desc' } });
      check(!!audit && audit.actorId === null && audit.metadata?.reason === 'technician' && audit.metadata.grantIds?.includes(g.id)
        && audit.metadata.trigger === trigger && audit.metadata.subjectUserId === u(g.who).id && audit.metadata.causedById === (causedBy ?? null),
        `${l}: MSA_SESSION_REVOKED audited (the grant, reason technician, trigger ${trigger}, the person, who caused it)`, J(audit?.metadata));
      const p = await poll(g.ep);
      const handed = (p.data?.grants ?? []).some((e) => verifyGrant(e, g.ep).grant?.grantId === g.id);
      const revs = (p.data?.revocations ?? []).map((e) => verifyRev(e, g.ep));
      const rv = revs.find((x) => x.ok && x.revocation.grantIds.includes(g.id));
      check(ok(p) && !handed && !!rv && rv.revocation.all === false && rv.revocation.endpointId === g.ep.id
        && R.revocationEnds(rv.revocation, { grantId: g.id, notBefore: G.isoSeconds(row.notBefore.getTime()) }) && J(rv.revocation.grantIds) === J([g.id]),
        `${l}: ${g.ep.tag}'s next poll hands over a signed revocation the agent verifies, ending exactly that grant, and not the grant`, J({ status: p.status, handed, revs }));
      if (rv) {
        await poll(g.ep, { ack: [rv.revocation.revocationId] });
        const again = await poll(g.ep);
        check(ok(again) && (again.data?.revocations ?? []).length === 0 && !(again.data?.grants ?? []).some((e) => verifyGrant(e, g.ep).grant?.grantId === g.id),
          `${l}: acked, then neither the revocation nor the grant is handed over again`, msg(again));
      }
    }
    const changed = Object.keys(after).filter((id) => after[id] !== before[id]);
    check(J(changed.sort()) === J([...ids].sort()), `${title.split(':')[0]}: no other person's grant changed`, J({ changed, expected: ids }));
  };

  // ── Each way a person loses access ───────────────────────────────────────
  await expectRevoked('user_suspended: the owner suspends a member (PATCH /users/:id/suspend)', ['sus-1', 'sus-2-issued'], 'user_suspended', async () => {
    const x = await req('PATCH', `/users/${P.sus.id}/suspend`, { s: SO });
    check(ok(x), 'suspended', msg(x));
  }, { causedBy: owner.id });
  {
    const row = await grantRow(grants['sus-2-issued'].id);
    check(row.deliveredAt === null && row.appliedAt === null, 'sus-2 was revoked before the agent ever collected it: never delivered', J({ d: row.deliveredAt }));
  }

  await expectRevoked('membership_suspended: the owner switches a member off (PATCH /businesses/:id/users/:userId/active)', ['msus'], 'membership_suspended', async () => {
    const x = await req('PATCH', `/businesses/${bizA.id}/users/${P.msus.id}/active`, { s: SO, body: { active: false } });
    check(ok(x), 'switched off', msg(x));
  }, { causedBy: owner.id });

  await expectRevoked('user_removed: the owner deletes a member (DELETE /users/:id)', ['rmu'], 'user_removed', async () => {
    const x = await req('DELETE', `/users/${P.rmu.id}`, { s: SO });
    check(ok(x), 'removed', msg(x));
  }, { causedBy: owner.id });

  await expectRevoked('user_removed: the owner removes a member from the business (DELETE /businesses/:id/users/:userId)', ['rmb'], 'user_removed', async () => {
    const x = await req('DELETE', `/businesses/${bizA.id}/users/${P.rmb.id}`, { s: SO });
    check(ok(x), 'removed from the business', msg(x));
  }, { causedBy: owner.id });

  await expectRevoked('user_moved: a Platform Admin moves a member to business B (PATCH /users/:id/business)', ['mov'], 'user_moved', async () => {
    const x = await req('PATCH', `/users/${P.mov.id}/business`, { s: SAd, body: { businessId: bizB.id } });
    check(ok(x), 'moved to B', msg(x));
  }, { causedBy: admin.id });

  await expectRevoked('assignment_revoked: a Platform Admin revokes a technician\'s assignment to A (POST /technicians/assignments/:id/revoke)', ['techA-a1'], 'assignment_revoked', async () => {
    const x = await req('POST', `/technicians/assignments/${asgA.id}/revoke`, { s: SAd, body: { reason: 'e2e msa revocation' } });
    check(ok(x), 'revoked', msg(x));
  }, { causedBy: admin.id });
  {
    const b1 = await grantRow(grants['techA-b1'].id);
    check(b1.state === 'applied', 'the same technician\'s grant in business B, whose assignment stands, is untouched', b1.state);
    const x = await req('GET', `/msa/sessions/grants/${grants['techA-a1'].id}/connect.cmd`, { s: sessions.techA, business: bizA.id });
    check(!ok(x) && !/\bpassword\b|--password/i.test(x.text), `the revoked grant's Connect script is refused to them (HTTP ${x.status}), carrying nothing`, msg(x));
    const y = await req('POST', `/msa/sessions/connect/${D.A1.id}`, { s: sessions.techA, business: bizA.id, body: { mode: 'view_only' } });
    check(!ok(y), `a new Connect to A's computer is refused (HTTP ${y.status})`, msg(y));
  }

  await expectRevoked('group_member_removed: a Platform Admin removes a technician from the group assigned to A (DELETE /technicians/groups/:id/members/:userId)', ['techG'], 'group_member_removed', async () => {
    const x = await req('DELETE', `/technicians/groups/${grp.id}/members/${P.techG.id}`, { s: SAd });
    check(ok(x), 'removed from the group', msg(x));
  }, { causedBy: admin.id });

  section('computer_access_revoked on a company-wide computer: the person still reaches it, so the grant stands');
  {
    const before = await snapshot();
    const x = await req('DELETE', `/endpoints/${D.CAW.id}/access/${P.cau.id}`, { s: SO });
    check(ok(x), 'the per-computer grant on the company-wide computer is removed', msg(x));
    const after = await snapshot();
    check(J(after) === J(before) && (await grantRow(grants['cau-caw'].id)).state === 'applied', 'no grant changed: the member still reaches it company-wide');
  }
  await expectRevoked('computer_access_revoked: the owner removes the member\'s per-computer access (DELETE /endpoints/:id/access/:userId)', ['cau-ca1'], 'computer_access_revoked', async () => {
    const x = await req('DELETE', `/endpoints/${D.CA1.id}/access/${P.cau.id}`, { s: SO });
    check(ok(x), 'per-computer access removed', msg(x));
  }, { causedBy: owner.id });
  check((await grantRow(grants['cau-caw'].id)).state === 'applied', 'the same member\'s grant on the other computer is untouched (the event named one computer)');

  let caseId = null;
  await expectRevoked('offboarding: the owner offboards a member (POST /offboarding)', ['off'], 'offboarding', async () => {
    const x = await req('POST', '/offboarding', { s: SO, body: { userId: P.off.id, businessId: bizA.id, rotateEndpointIds: [] } });
    check(ok(x), 'offboarded', msg(x));
    caseId = x.data?.id ?? null;
  }, { causedBy: owner.id });
  {
    const g = grants.off;
    let c = await req('GET', `/offboarding/${caseId}`, { s: SO });
    let m = (c.data?.sessions?.managed ?? []).find((x) => x.grantId === g.id);
    check(ok(c) && m?.state === 'revoked_waiting_for_agent' && /waiting for the agent/.test(m.status) && !/terminat/i.test(J(c.data)),
      'the case: revoked, waiting for the agent (not called ended), and nothing says terminated', J(m));
    await report(g.ep, { event: 'ended', grantId: g.id, outcome: 'revoked' });
    c = await req('GET', `/offboarding/${caseId}`, { s: SO });
    m = (c.data?.sessions?.managed ?? []).find((x) => x.grantId === g.id);
    check(ok(c) && m?.state === 'ended_confirmed' && /the agent reported it ended/.test(m.status), 'once the (simulated) agent reports it ended: ended, as the agent reported it', J(m));
  }

  section('The expiry sweep: an assignment and a per-computer grant lapse (expiresAt written into the past)');
  {
    const before = await snapshot();
    const t0 = new Date(Date.now() - 1000);
    await prisma.technicianAssignment.update({ where: { id: asgX.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
    await prisma.computerAccess.update({ where: { id: cxAccess.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
    let done = false;
    for (let i = 0; i < 100 && !done; i++) {
      await sleep(1000);
      done = (await grantRow(grants.techX.id)).state === 'revoked' && (await grantRow(grants.cax.id)).state === 'revoked';
    }
    check(done, 'both grants revoked by the sweep');
    const after = await snapshot();
    const changed = Object.keys(after).filter((id) => after[id] !== before[id]).sort();
    check(J(changed) === J([grants.techX.id, grants.cax.id].sort()), 'expiry: no other person\'s grant changed', J(changed));
    for (const [l, trig] of [['techX', 'assignment_expired'], ['cax', 'computer_access_expired']]) {
      const g = grants[l];
      const row = await grantRow(g.id);
      const audit = await prisma.activityLog.findFirst({ where: { action: 'MSA_SESSION_REVOKED', resourceId: g.ep.id, createdAt: { gte: t0 } } });
      check(row.revokeReason === 'technician' && !!audit && audit.metadata.trigger === trig && audit.metadata.subjectUserId === u(g.who).id && audit.metadata.causedById === null && audit.actorId === null,
        `${l}: revoked, audited as ${trig}, caused by no person`, J(audit?.metadata));
      const p = await poll(g.ep);
      const rv = (p.data?.revocations ?? []).map((e) => verifyRev(e, g.ep)).find((x) => x.ok && x.revocation.grantIds.includes(g.id));
      check(!!rv && !(p.data?.grants ?? []).length, `${l}: ${g.ep.tag}'s next poll hands over the signed revocation, and no grant`, msg(p));
      if (rv) await poll(g.ep, { ack: [rv.revocation.revocationId] });
    }
  }

  // ── 0.230: the paths that narrow access ──────────────────────────────────
  /** Run `act`, which must widen, change nothing, or narrow only what reach does not depend on: no grant changes. */
  const expectUnchanged = async (title, act) => {
    const before = await snapshot();
    const revBefore = await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } });
    await act();
    const after = await snapshot();
    const changed = Object.keys(after).filter((id) => after[id] !== before[id]);
    check(changed.length === 0 && await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } }) === revBefore,
      `${title}: no grant changed and no revocation was written`, J(changed));
  };
  const okOr = (x, what) => check(ok(x), what, msg(x));
  // Step-up lasts ten minutes: confirm again for this part, and again before the presets.
  let SA2 = await stepUp(await login(admin.email));
  const SO2 = await stepUp(await login(owner.email));

  section('group_deleted / group_narrowed: technician groups');
  await expectUnchanged('a group renamed and given one capability more (a widening)', async () => {
    okOr(await req('PATCH', `/technicians/groups/${grpN.id}`, { s: SA2, body: { name: `MSA-Rev group N2 ${sfx}`, capabilities: ['computers:view', 'computers:connect', 'alerts:view'] } }), 'widened');
  });
  await expectUnchanged('the group loses a capability reach does not depend on', async () => {
    okOr(await req('PATCH', `/technicians/groups/${grpN.id}`, { s: SA2, body: { capabilities: ['computers:view', 'computers:connect'] } }), 'alerts:view removed');
  });
  await expectRevoked('group_narrowed: a Platform Admin takes computers:connect from the custom group assigned to A (PATCH /technicians/groups/:id)', ['techGN'], 'group_narrowed', async () => {
    okOr(await req('PATCH', `/technicians/groups/${grpN.id}`, { s: SA2, body: { capabilities: ['computers:view'] } }), 'computers:connect removed');
  }, { causedBy: admin.id });
  await expectRevoked('group_deleted: a Platform Admin deletes the group assigned to A (DELETE /technicians/groups/:id)', ['techGD-a'], 'group_deleted', async () => {
    okOr(await req('DELETE', `/technicians/groups/${grpD.id}`, { s: SAd }), 'group deleted');
  }, { causedBy: admin.id });
  check((await grantRow(grants['techGD-b'].id)).state === 'applied', 'the same technician\'s grant in business B, through their own assignment, is untouched');

  section('capabilities_narrowed: a member\'s capabilities');
  await expectUnchanged('a member given one capability more (a widening)', async () => {
    okOr(await req('PATCH', `/users/${P.capu.id}/capabilities`, { s: SO2, body: { capabilities: [...memberCaps, 'alerts:view'] } }), 'widened');
  });
  await expectUnchanged('the member loses a capability reach does not depend on', async () => {
    okOr(await req('PATCH', `/users/${P.capu.id}/capabilities`, { s: SO2, body: { capabilities: memberCaps } }), 'alerts:view removed');
  });
  await expectRevoked('capabilities_narrowed: the owner takes Remote connect from a member (PATCH /users/:id/capabilities)', ['capu'], 'capabilities_narrowed', async () => {
    okOr(await req('PATCH', `/users/${P.capu.id}/capabilities`, { s: SO2, body: { capabilities: ['computers:view'] } }), 'computers:connect removed');
  }, { causedBy: owner.id });
  await expectRevoked('capabilities_narrowed: the owner takes Remote connect from a member (PATCH /businesses/:id/users/:userId/capabilities)', ['capb'], 'capabilities_narrowed', async () => {
    okOr(await req('PATCH', `/businesses/${bizA.id}/users/${P.capb.id}/capabilities`, { s: SO2, body: { capabilities: ['computers:view'] } }), 'computers:connect removed');
  }, { causedBy: owner.id });

  section('owner_demoted / platform_admin_removed / access_reset: a person\'s level');
  await expectUnchanged('an owner set to Business Owner again (no change)', async () => {
    okOr(await req('PATCH', `/users/${P.own2.id}/level`, { s: SA2, body: { level: 'BUSINESS_OWNER' } }), 'level set');
  });
  await expectRevoked('owner_demoted: a Platform Admin demotes a Business Owner (PATCH /users/:id/level)', ['own2-assigned'], 'owner_demoted', async () => {
    okOr(await req('PATCH', `/users/${P.own2.id}/level`, { s: SA2, body: { level: 'BUSINESS_USER' } }), 'demoted');
  }, { causedBy: admin.id });
  check((await grantRow(grants['own2-cw'].id)).state === 'applied', 'the demoted owner\'s grant on a company-wide computer, which a Business User still reaches, is untouched');
  await expectUnchanged('a Platform Admin made Platform Admin again (no change)', async () => {
    okOr(await req('PATCH', `/users/${P.adminX.id}/platform-admin`, { s: SA2, body: { enabled: true } }), 'set');
  });
  await expectRevoked('platform_admin_removed: a Platform Admin removes another\'s Platform Admin (PATCH /users/:id/platform-admin)', ['adminX-assigned'], 'platform_admin_removed', async () => {
    okOr(await req('PATCH', `/users/${P.adminX.id}/platform-admin`, { s: SA2, body: { enabled: false } }), 'removed');
  }, { causedBy: admin.id });
  check((await grantRow(grants['adminX-cw'].id)).state === 'applied', 'their grant on a company-wide computer of their own business, which they still reach as a member, is untouched');
  await expectRevoked('access_reset: the owner resets a member\'s access (POST /businesses/:id/users/:userId/reset-access)', ['rst'], 'access_reset', async () => {
    okOr(await req('POST', `/businesses/${bizA.id}/users/${P.rst.id}/reset-access`, { s: SO }), 'reset');
  }, { causedBy: owner.id });

  section('access_mode_restricted / computer_access_narrowed / computer_archived: one computer');
  await expectUnchanged('a company-wide computer set company-wide again (no change)', async () => {
    okOr(await req('PATCH', `/endpoints/${D.AM1.id}/access-mode`, { s: SO2, body: { accessMode: 'COMPANY_WIDE' } }), 'set');
  });
  await expectRevoked('access_mode_restricted: the owner switches a computer to assigned users only (PATCH /endpoints/:id/access-mode)', ['am-1'], 'access_mode_restricted', async () => {
    okOr(await req('PATCH', `/endpoints/${D.AM1.id}/access-mode`, { s: SO2, body: { accessMode: 'ASSIGNED_USERS' } }), 'switched');
  }, { causedBy: owner.id });
  check((await grantRow(grants['am-3'].id)).state === 'applied', 'the same member\'s grant on another company-wide computer is untouched (the event named one computer)');
  await expectUnchanged('a computer whose member holds a per-computer grant switched to assigned users only', async () => {
    okOr(await req('PATCH', `/endpoints/${D.AMG.id}/access-mode`, { s: SO2, body: { accessMode: 'ASSIGNED_USERS' } }), 'switched');
  });
  await expectUnchanged('a per-computer grant re-granted with a later end (a widening)', async () => {
    okOr(await req('POST', `/endpoints/${D.CNW.id}/access`, { s: SO2, body: { userId: P.cnw.id, expiresAt: new Date(Date.now() + 30 * 86_400_000).toISOString() } }), 're-granted');
  });
  await expectRevoked('computer_access_narrowed: the owner re-grants a per-computer grant starting tomorrow (POST /endpoints/:id/access)', ['cnw'], 'computer_access_narrowed', async () => {
    okOr(await req('POST', `/endpoints/${D.CNW.id}/access`, { s: SO2, body: { userId: P.cnw.id, startsAt: new Date(Date.now() + 86_400_000).toISOString() } }), 're-granted from tomorrow');
  }, { causedBy: owner.id });
  await expectRevoked('computer_archived: the owner archives a computer (PATCH /endpoints/:id/archive)', ['arc-1'], 'computer_archived', async () => {
    okOr(await req('PATCH', `/endpoints/${D.ARC1.id}/archive`, { s: SO }), 'archived');
  }, { causedBy: owner.id });
  check((await grantRow(grants['arc-2'].id)).state === 'applied', 'the same member\'s grant on another computer is untouched');

  section('business_disabled / business_archived: a whole customer');
  await expectUnchanged('a customer renamed (no change to anyone\'s access)', async () => {
    okOr(await req('PATCH', `/businesses/${bizC.id}`, { s: SA2, body: { name: `MSA-Rev C2 ${sfx}` } }), 'renamed');
  });
  await expectRevoked('business_disabled: a Platform Admin disables customer C (PATCH /businesses/:id)', ['cm', 'techC-c'], 'business_disabled', async () => {
    okOr(await req('PATCH', `/businesses/${bizC.id}`, { s: SA2, body: { isActive: false } }), 'disabled');
  }, { causedBy: admin.id });
  check((await grantRow(grants['techC-b'].id)).state === 'applied', 'the same technician\'s grant in business B is untouched');
  await expectUnchanged('a disabled customer disabled again (no change)', async () => {
    okOr(await req('PATCH', `/businesses/${bizC.id}`, { s: SA2, body: { isActive: false } }), 'disabled again');
  });
  await expectRevoked('business_archived: a Platform Admin archives customer E (PATCH /businesses/:id/archive)', ['em', 'techE'], 'business_archived', async () => {
    okOr(await req('PATCH', `/businesses/${bizE.id}/archive`, { s: SAd }), 'archived');
  }, { causedBy: admin.id });

  section('preset_narrowed: a technician preset stops granting inventory view');
  SA2 = await stepUp(await login(admin.email));
  const SR2 = await stepUp(await login(adminR.email));
  const pol = (p, over) => ({ ...p.policy, ...over });
  // 0.235 (§229): a shorter session is no longer a non-event for a live
  // session (it re-checks the session's terms, e2e-msa-policy-narrowing.mjs),
  // so the narrowing reach does not depend on is event logs.
  await expectUnchanged('a preset narrowed in something reach does not depend on (event logs off)', async () => {
    okOr(await req('PUT', `/security-controls/presets/${presetP.id}`, { s: SA2, body: { policy: pol(l2, { eventLogs: 'off' }) } }), 'narrowed');
  });
  await expectRevoked('preset_narrowed: a Platform Admin turns inventory view off in a preset (PUT /security-controls/presets/:id)', ['techP'], 'preset_narrowed', async () => {
    const x = await req('PUT', `/security-controls/presets/${presetP.id}`, { s: SA2, body: { policy: pol(l2, { eventLogs: 'off', inventoryView: 'off', maxSessionMinutes: Math.max(5, l2.policy.maxSessionMinutes - 5) }) } });
    check(ok(x) && x.data?.pendingReview === false, 'applied at once (a tightening)', msg(x));
  }, { causedBy: admin.id });
  {
    // A change that widens something AND turns inventory view off goes to independent review; the reviewer's approval applies it.
    const widen = l2.policy.eventLogs === 'off' ? { eventLogs: 'allowed' } : l2.policy.supportRequests === 'off' ? { supportRequests: 'allowed' } : { maxSessionMinutes: Math.min(480, l2.policy.maxSessionMinutes + 5) };
    await expectUnchanged('the same change with a widening only requests a review', async () => {
      const x = await req('PUT', `/security-controls/presets/${presetQ.id}`, { s: SA2, body: { policy: pol(l2, { inventoryView: 'off', ...widen }) } });
      check(ok(x) && x.data?.pendingReview !== false, 'pending independent review', msg(x));
    });
    const tc = await prisma.trustChangeRequest.findFirst({ where: { kind: 'preset', target: presetQ.id, status: 'PENDING' } });
    await expectRevoked('preset_narrowed: another Platform Admin approves it (POST /security-controls/trust-changes/:id/decision)', ['techQ'], 'preset_narrowed', async () => {
      okOr(await req('POST', `/security-controls/trust-changes/${tc?.id}/decision`, { s: SR2, body: { decision: 'APPROVE' } }), 'approved and applied');
    }, { causedBy: adminR.id });
  }

  check(!/failed after/i.test(api.log), 'no revocation listener logged a failure (MSA_GRANTS on)', api.log.match(/.*failed after.*/)?.[0] ?? '');

  section('Bystanders, at the end of it all');
  for (const l of ['owner-by1', 'techBy-by2', 'techA-b1', 'cau-caw', 'zed', 'techOff', 'techGD-b', 'own2-cw', 'adminX-cw', 'am-3', 'amg', 'arc-2', 'techC-b']) {
    const row = await grantRow(grants[l].id);
    check(row.state === 'applied' && row.revokedAt === null, `${l}: still applied, never revoked`, row.state);
  }
  {
    const p = await poll(D.BY1);
    check(ok(p) && (p.data?.revocations ?? []).length === 0, 'the owner\'s computer was never sent a revocation', msg(p));
    const revs = await prisma.msaRevocation.findMany({ where: { endpointId: { in: created.endpoints } }, select: { grantIds: true } });
    const bystanders = ['owner-by1', 'techBy-by2', 'techA-b1', 'cau-caw', 'zed', 'techOff', 'techGD-b', 'own2-cw', 'adminX-cw', 'am-3', 'amg', 'arc-2', 'techC-b'].map((l) => grants[l].id);
    check(!revs.some((x) => x.grantIds.some((id) => bystanders.includes(id))), 'no revocation anywhere names a bystander\'s grant');
    check(!J(revs).match(/password/i), 'no revocation carries a password');
  }
  await stopApi();

  // ── Off ───────────────────────────────────────────────────────────────────
  section('MSA_GRANTS unset: the same revocations succeed, and nothing in MSA is touched');
  await startApi({});
  {
    const SO2 = await stepUp(await login(owner.email));
    const SAd2 = await stepUp(await login(admin.email));
    const before = await snapshot();
    const revBefore = await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } });
    const t0 = new Date();
    let x = await req('PATCH', `/users/${P.zed.id}/suspend`, { s: SO2 });
    check(ok(x), 'suspending a member with a live grant row: succeeds', msg(x));
    x = await req('POST', `/technicians/assignments/${asgOff.id}/revoke`, { s: SAd2, body: { reason: 'e2e msa off' } });
    check(ok(x), 'revoking a technician\'s assignment: succeeds', msg(x));
    // 0.230: a narrowing path, with the switch off.
    x = await req('PATCH', `/users/${P.am.id}/capabilities`, { s: SO2, body: { capabilities: ['computers:view'] } });
    check(ok(x), 'narrowing a member\'s capabilities (capabilities_narrowed): succeeds', msg(x));
    check((await prisma.user.findUnique({ where: { id: P.zed.id } })).status === 'SUSPENDED' && !!(await prisma.technicianAssignment.findUnique({ where: { id: asgOff.id } })).revokedAt,
      '…and both took effect');
    check(J(await snapshot()) === J(before), 'no grant changed (the MSA module does nothing with the switch off)');
    check(await prisma.msaRevocation.count({ where: { endpointId: { in: created.endpoints } } }) === revBefore, 'no revocation written');
    check(await prisma.activityLog.count({ where: { action: 'MSA_SESSION_REVOKED', createdAt: { gte: t0 } } }) === 0, 'no MSA_SESSION_REVOKED audited');
    const p = await poll(D.ZED);
    check(p.status === 404 && code(p) === 'MSA_NOT_ENABLED', 'the agent\'s poll: 404 MSA_NOT_ENABLED', msg(p));
    check(!/failed after/i.test(api.log), 'no revocation listener logged a failure', api.log.match(/.*failed after.*/)?.[0] ?? '');
  }
  await stopApi();
}

async function cleanup() {
  const ids = created.endpoints;
  await prisma.offboardingCase.deleteMany({ where: { subjectUserId: { in: created.users } } });
  await prisma.msaRevocation.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.msaGrant.deleteMany({ where: { endpointId: { in: ids } } });
  await prisma.msaManagedComputer.deleteMany({ where: { endpointId: { in: ids } } });
  if (created.keys.length) {
    await prisma.msaRevocation.deleteMany({ where: { keyId: { in: created.keys } } });
    await prisma.msaGrant.deleteMany({ where: { keyId: { in: created.keys } } });
    await prisma.msaGrantKey.deleteMany({ where: { keyId: { in: created.keys } } });
  }
  if (created.retiredKeys.length) await prisma.msaGrantKey.updateMany({ where: { id: { in: created.retiredKeys } }, data: { retiredAt: null } });
  await prisma.technicianAssignment.deleteMany({ where: { OR: [{ customerId: { in: created.businesses } }, { groupId: { in: created.groups } }, { presetId: { in: created.presets } }] } });
  if (created.presets.length) {
    await prisma.trustChangeRequest.deleteMany({ where: { target: { in: created.presets } } });
    await prisma.technicianPreset.deleteMany({ where: { id: { in: created.presets } } });
  }
  await prisma.technicianGroupMember.deleteMany({ where: { groupId: { in: created.groups } } });
  await prisma.technicianGroup.deleteMany({ where: { id: { in: created.groups } } });
  await prisma.computerAccess.deleteMany({ where: { OR: [{ endpointId: { in: ids } }, { userId: { in: created.users } }] } });
  await prisma.connectionGrant.deleteMany({ where: { userId: { in: created.users } } });
  const identities = created.users.map((id) => `user:${id}`);
  await prisma.privilegedActivity.deleteMany({ where: { OR: [{ identity: { in: identities } }, { endpointId: { in: ids } }, { customerId: { in: created.businesses } }] } });
  await prisma.identityPause.deleteMany({ where: { identity: { in: identities } } });
  await prisma.securityAlert.deleteMany({ where: { identity: { in: identities } } });
  const emails = (await prisma.user.findMany({ where: { id: { in: created.users } }, select: { email: true } })).map((x) => x.email);
  await prisma.invitation.deleteMany({ where: { email: { in: emails } } });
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
console.log(`\nmsa revocation: ${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
