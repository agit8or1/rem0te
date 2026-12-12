#!/usr/bin/env node
/**
 * End-to-end proof (0.194, §182) for rotate after use:
 *
 *   - A permanent RustDesk password handed out through the console (a reveal)
 *     is rotated once the remote access policy's hold has passed: the sweep
 *     stages one rotation, once, audited (ENDPOINT_CREDENTIAL_ROTATION_STAGED,
 *     source after_use) with no password in the record. Before the hold,
 *     nothing. A device that acknowledges is not rotated again until the
 *     password is handed out again.
 *   - A Managed Secure Access computer and a read-only (macOS) computer are
 *     never rotated this way.
 *   - A `remote` containment pause holds it; lifting the pause lets it run.
 *   - Precedence: a site's setting beats its customer's; a row that sets only
 *     rotation leaves the fallback to the next level up.
 *   - Letting a password live longer (off, a longer hold, removing a stricter
 *     row) asks to confirm it is you (remote.fallback); a shorter hold never
 *     does. Every change is audited with both settings before and after.
 *   - The session table's two copies are identical, and Legacy says it ends
 *     sessions only all at once (Unlock remote desktop).
 *
 * The device is simulated (heartbeat and confirm-rotation over HTTP); hold
 * periods are passed by moving passwordDisclosedAt back in the scratch
 * database. **No real Windows computer or RustDesk client is involved.**
 *
 * Self-contained: starts dist/main.js on port 4861 (4862–4863 reserved) with
 * ROTATE_AFTER_USE_SWEEP on every second, against a scratch or test database.
 * It removes the global remote access policy while it runs and puts back what
 * it found.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_test node scripts/e2e-rotate-after-use.mjs
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.resolve(here, '..', '..', '..');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.ROTATE_AFTER_USE_API_PORT ?? 4861);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'rotate-after-use-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

const KEY = randomBytes(32);
const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: KEY.toString('hex'), TRUSTED_PROXIES: 'loopback', MONITOR_SWEEP: 'off',
  ROTATE_AFTER_USE_SWEEP: 'on', ROTATE_AFTER_USE_SWEEP_SECONDS: '1',
  VERSION_FILE: path.join(ROOT, 'version.json'),
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS;
let api;
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`API did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
async function up(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 300)}`;
const enc = (text) => {
  const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', KEY, iv);
  const e = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${e.toString('hex')}`;
};
const dec = (data) => {
  const [iv, tag, e] = data.split(':').map((h) => Buffer.from(h, 'hex'));
  const d = createDecipheriv('aes-256-gcm', KEY, iv, { authTagLength: 16 }); d.setAuthTag(tag);
  return d.update(e).toString('utf8') + d.final('utf8');
};
const sha = (t) => createHash('sha256').update(t).digest('hex');
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));
const hoursAgo = (h) => new Date(Date.now() - h * 3_600_000);
const staged = (endpointId, since) => prisma.activityLog.findMany({ where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resourceId: endpointId, createdAt: { gte: since } }, orderBy: { createdAt: 'asc' } });
const node = (endpointId) => prisma.rustdeskNode.findUnique({ where: { endpointId } });
/** Wait long enough for at least two sweep passes (every second). */
const passes = () => sleep(3500);

const created = { businesses: [], users: [] };
let savedGlobal = [];

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic)');
  savedGlobal = await prisma.remoteAccessPolicy.findMany({ where: { scope: 'global' } });
  await prisma.remoteAccessPolicy.deleteMany({ where: { scope: 'global' } });
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RAU Acme ${sfx}` } });
  created.businesses.push(A.id);
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `RAU HQ ${sfx}` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rau-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RAU', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owner = await mkUser('owner');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id, capabilities: [] } });
  const devices = {};
  const mkPc = async (tag, { siteId = null, platform = 'Windows' } = {}) => {
    const pw = `${tag}-permanent-${sfx}`; const secret = randomBytes(32).toString('base64url'); const r = rid();
    const ep = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: A.id, siteId, name: `RAU-${tag}`, hostname: `RAU-${tag}`, platform, status: 'ACTIVE',
      isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
      rustdeskNode: { create: { tenantId: tenant.id, rustdeskId: r, permanentPassword: enc(pw), agentSecretHash: sha(secret) } },
    } });
    devices[tag] = { ...ep, pw, secret, rid: r };
    return devices[tag];
  };
  const desk = await mkPc('DESK');
  const front = await mkPc('FRONT', { siteId: site.id });
  const msa = await mkPc('MSA');
  const mac = await mkPc('MAC', { platform: 'macOS' });
  await prisma.msaManagedComputer.create({ data: { endpointId: msa.id, state: 'verified', requestedById: admin.id, verifiedAt: new Date(), verifiedById: admin.id } });
  check(true, 'Acme (site HQ; DESK, FRONT in HQ, MSA verified-managed, MAC on macOS), an owner and a Platform Admin; no global policy');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = { admin: await login(admin.email), owner: await login(owner.email) };
  const U = { admin: await up(S.admin), owner: await up(S.owner) };

  section('The setting: no policy is 24 hours; a change that loosens asks, one that tightens never does');
  {
    let ov = await req('GET', '/remote-access/policy', { s: S.owner });
    check(ov.status === 200 && ov.body.data.defaultRotateAfterUseHours === 24 && ov.body.data.maxRotateAfterUseHours === 72
      && ov.body.data.business?.rotation?.hours === 24 && ov.body.data.business.rotation.source === 'default',
      'the overview: no policy, rotate after 24 hours from the default', msg(ov));
    const since = new Date();
    let r = await req('PUT', '/remote-access/policy', { s: U.owner, body: { scope: 'business', businessId: A.id, passwordFallback: 'allowed', rotateAfterUseHours: 24 } });
    check(r.status === 200 && r.body.data?.passwordFallback === 'allowed' && r.body.data.rotateAfterUseHours === 24, 'confirmed: Acme allows the fallback and rotates after 24 hours', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.owner, body: { scope: 'business', businessId: A.id, rotateAfterUseHours: 73 } });
    check(r.status === 400 && code(r) === 'BAD_ROTATION', 'more than 72 hours → 400 BAD_ROTATION', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.owner, body: { scope: 'business', businessId: A.id, rotateAfterUseHours: 1.5 } });
    check(r.status === 400, 'a fraction of an hour → 400', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: S.owner, body: { scope: 'business', businessId: A.id, rotateAfterUseHours: 0 } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'turning it off without confirming → 403 STEP_UP_REQUIRED', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: S.owner, body: { scope: 'business', businessId: A.id, rotateAfterUseHours: 48 } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'a longer hold (48) without confirming → 403 STEP_UP_REQUIRED', msg(r));
    check((await prisma.remoteAccessPolicy.findFirst({ where: { customerId: A.id, scope: 'business' } }))?.rotateAfterUseHours === 24, '…and nothing was written');
    r = await req('PUT', '/remote-access/policy', { s: S.owner, body: { scope: 'business', businessId: A.id, rotateAfterUseHours: 12 } });
    check(r.status === 200 && r.body.data?.rotateAfterUseHours === 12 && r.body.data.passwordFallback === 'allowed', 'a shorter hold (12) never asks, and the fallback is kept', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: S.owner, body: { scope: 'business', businessId: A.id, rotateAfterUseHours: 24 } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'back to 24 without confirming asks', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.owner, body: { scope: 'business', businessId: A.id, rotateAfterUseHours: 24 } });
    check(r.status === 200, '…confirmed, 24', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: S.admin, body: { scope: 'global', rotateAfterUseHours: 0 } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'a Platform Admin turning it off server-wide (from the default 24) asks too', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: S.admin, body: { scope: 'global', rotateAfterUseHours: 6 } });
    check(r.status === 200 && r.body.data?.passwordFallback === null && r.body.data.rotateAfterUseHours === 6, 'a server-wide 6 hours (tighter than the default) never asks, and sets no fallback', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: S.admin, body: { scope: 'global', rotateAfterUseHours: null } });
    check(r.status === 400 && code(r) === 'NOTHING_SET', 'a row with neither setting → 400 NOTHING_SET (remove it instead)', msg(r));
    const gid = (await prisma.remoteAccessPolicy.findFirst({ where: { scope: 'global' } })).id;
    r = await req('DELETE', `/remote-access/policy/${gid}`, { s: S.admin });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'removing the server-wide 6 hours (back to the default 24) asks', msg(r));
    r = await req('DELETE', `/remote-access/policy/${gid}`, { s: U.admin });
    check(r.status === 200, '…confirmed, removed', msg(r));
    const changes = await prisma.activityLog.findMany({ where: { action: 'REMOTE_ACCESS_POLICY_CHANGED', createdAt: { gte: since } } });
    check(changes.length === 5 && changes.every((x) => ['before', 'after', 'rotateBefore', 'rotateAfter'].every((k) => k in (x.metadata ?? {}))),
      'five changes, each audited with both settings before and after', JSON.stringify(changes.map((x) => x.metadata)));
  }

  section('Released, then rotated once after the hold (simulated device)');
  {
    const since = new Date();
    const rev = await req('GET', `/endpoints/${desk.id}/password`, { s: U.owner });
    check(rev.status === 200 && rev.body.data?.password === desk.pw, 'the owner reveals DESK’s permanent password', msg(rev));
    const n0 = await node(desk.id);
    check(!!n0.passwordDisclosedAt && n0.pendingPassword === null, '…the release is recorded and nothing is staged');
    await passes();
    check((await node(desk.id)).pendingPassword === null && (await staged(desk.id, since)).length === 0, 'just released: nothing staged after two sweep passes');
    await prisma.rustdeskNode.update({ where: { endpointId: desk.id }, data: { passwordDisclosedAt: hoursAgo(23) } });
    await passes();
    check((await node(desk.id)).pendingPassword === null, 'released 23 hours ago under a 24-hour hold: still nothing');
    await prisma.rustdeskNode.update({ where: { endpointId: desk.id }, data: { passwordDisclosedAt: hoursAgo(25) } });
    await passes();
    const n1 = await node(desk.id);
    check(!!n1.pendingPassword && !!n1.pendingPasswordAt && !!n1.rotationRequestedAt && n1.rotationDeliveredAt === null && dec(n1.permanentPassword) === desk.pw,
      'released 25 hours ago: one rotation is staged; the old password stays in force until the device acknowledges');
    await passes();
    const a = await staged(desk.id, since);
    check(a.length === 1, 'staged exactly once over further passes', `${a.length} rows`);
    const meta = JSON.stringify(a[0]?.metadata ?? {});
    check(a[0]?.metadata?.source === 'after_use' && a[0].metadata.holdHours === 24 && a[0].metadata.policy === 'business' && a[0].actorId === null,
      '…audited as ENDPOINT_CREDENTIAL_ROTATION_STAGED, source after_use, the hold and the governing policy, by nobody', meta);
    check(!meta.includes(desk.pw) && !meta.includes(dec(n1.pendingPassword)) && !/password/i.test(Object.keys(a[0]?.metadata ?? {}).join(',')),
      '…and the record carries neither the old nor the new password');
    check(!api.log.includes(dec(n1.pendingPassword)) && !api.log.includes(desk.pw), 'neither password appears in the API log');

    const beat = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: desk.rid, agentSecret: desk.secret, hostname: 'RAU-DESK', platform: 'Windows', agentVersion: '0.68.3', rustdeskVersion: '1.4.7', updateChannel: 'legacy' } });
    const rot = beat.body?.data?.rotate ?? beat.body?.rotate;
    check(!!rot?.password && rot.sha256 === sha(rot.password), 'the device checks in and is handed the staged password', msg(beat));
    const ack = await req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: desk.rid, sha256: rot.sha256, agentSecret: desk.secret } });
    check(ack.body?.data?.confirmed === true, 'the device acknowledges', msg(ack));
    const n2 = await node(desk.id);
    check(n2.pendingPassword === null && dec(n2.permanentPassword) === rot.password && n2.permanentPassword !== n0.permanentPassword, 'the released password is no longer the one in force');
    await passes();
    check((await node(desk.id)).pendingPassword === null && (await staged(desk.id, since)).length === 1, 'acknowledged after the release: not rotated again');
    // Released again (25 hours ago, after the acknowledgement): due again.
    await prisma.rustdeskNode.update({ where: { endpointId: desk.id }, data: { rotationAckAt: hoursAgo(26), passwordDisclosedAt: hoursAgo(25) } });
    await passes();
    check((await staged(desk.id, since)).length === 2 && !!(await node(desk.id)).pendingPassword, 'handed out again after the acknowledgement: rotated again once the hold passes');
  }

  section('Never a Managed Secure Access or a read-only computer');
  {
    const since = new Date();
    for (const d of [msa, mac]) await prisma.rustdeskNode.update({ where: { endpointId: d.id }, data: { passwordDisclosedAt: hoursAgo(100) } });
    await passes();
    check((await node(msa.id)).pendingPassword === null && (await staged(msa.id, since)).length === 0, 'MSA (verified managed), released 100 hours ago: never staged');
    check((await node(mac.id)).pendingPassword === null && (await staged(mac.id, since)).length === 0, 'MAC (macOS, the agent only reports), released 100 hours ago: never staged');
  }

  section("Precedence: a site's setting beats its customer's; a rotation-only row inherits the fallback");
  {
    const since = new Date();
    let r = await req('PUT', '/remote-access/policy', { s: S.owner, body: { scope: 'site', businessId: A.id, siteId: site.id, rotateAfterUseHours: 2 } });
    check(r.status === 200 && r.body.data?.passwordFallback === null && r.body.data.rotateAfterUseHours === 2, "HQ: 2 hours (tighter) never asks, and leaves the fallback to Acme's", msg(r));
    const rv = await req('GET', `/endpoints/${front.id}/password`, { s: U.owner });
    check(rv.status === 200 && rv.body.data?.password === front.pw, "FRONT (in HQ) still reveals: the fallback is inherited from Acme's policy", msg(rv));
    const ov = await req('GET', `/remote-access/policy?businessId=${A.id}`, { s: S.owner });
    const hq = ov.body?.data?.business?.sites?.find((x) => x.id === site.id);
    check(hq?.rotation?.hours === 2 && hq.rotation.source === 'site' && hq.effective?.value === 'allowed' && hq.effective.source === 'business',
      'the overview: HQ rotates after 2 hours (site), fallback allowed (customer)', msg(ov));

    // A pause holds it: FRONT and DESK both released 3 hours ago.
    const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['remote'], reason: 'e2e: hold rotations', setById: admin.id, setBy: 'msp' } });
    await prisma.rustdeskNode.update({ where: { endpointId: desk.id }, data: { pendingPassword: null, pendingPasswordAt: null } });
    for (const d of [front, desk]) await prisma.rustdeskNode.update({ where: { endpointId: d.id }, data: { passwordDisclosedAt: hoursAgo(3), rotationAckAt: null } });
    await passes();
    check((await node(front.id)).pendingPassword === null && (await staged(front.id, since)).length === 0, 'a remote containment pause on Acme holds FRONT (due under HQ’s 2 hours)');
    await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'e2e' } });
    await passes();
    check(!!(await node(front.id)).pendingPassword && (await staged(front.id, since)).length === 1, 'the pause lifted: FRONT is staged (released 3 hours ago, HQ says 2)');
    check((await node(desk.id)).pendingPassword === null && (await staged(desk.id, since)).length === 0, 'DESK (no site, Acme says 24) released 3 hours ago is not');
    const a = await staged(front.id, since);
    check(a[0]?.metadata?.holdHours === 2 && a[0].metadata.policy === 'site', '…FRONT’s record names the site’s 2 hours', JSON.stringify(a[0]?.metadata));

    const hqId = (await prisma.remoteAccessPolicy.findFirst({ where: { siteId: site.id } })).id;
    r = await req('DELETE', `/remote-access/policy/${hqId}`, { s: S.owner });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', "removing HQ's 2 hours (Acme's 24 would govern) asks", msg(r));
    r = await req('DELETE', `/remote-access/policy/${hqId}`, { s: U.owner });
    check(r.status === 200, '…confirmed, removed', msg(r));
  }

  section('What each way of connecting enforces');
  {
    const api = readFileSync(path.join(ROOT, 'apps/api/src/remote-access/session-modes.ts'), 'utf8');
    const web = readFileSync(path.join(ROOT, 'apps/web/lib/session-modes.ts'), 'utf8');
    check(api === web, 'the two copies of the session table are byte-identical');
    check(/legacy_password: \{[\s\S]*?endCurrent: \{ answer: 'partial'/.test(api) && /Unlock remote desktop/.test(api) && /cannot end one session/.test(api),
      'Legacy ends a session only all at once, through Unlock remote desktop, never one');
  }
}

let crashed = null;
try { await main(); }
catch (e) { crashed = e; console.error('\n\x1b[31mcrashed:\x1b[0m', e?.stack ?? e); if (api) console.error(api.log.slice(-2000)); }
finally {
  try {
    if (api) { api.kill('SIGTERM'); await sleep(500); }
    await prisma.remoteAccessPolicy.deleteMany({ where: { scope: 'global' } });
    for (const g of savedGlobal) await prisma.remoteAccessPolicy.create({ data: g });
    const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
    const ids = eps.map((e) => e.id);
    await prisma.containmentPause.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
    await prisma.msaManagedComputer.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('cleanup endpoints:', e.message));
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => {});
    await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('cleanup users:', e.message));
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('cleanup businesses:', e.message));
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}
console.log(`\n${fail ? '\x1b[31m✗' : '\x1b[32m✓'} ${pass} passed, ${fail} failed\x1b[0m`);
if (failures.length) for (const f of failures) console.log('  - ' + f);
process.exit(fail || crashed ? 1 : 0);
