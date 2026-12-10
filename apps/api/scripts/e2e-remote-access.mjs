#!/usr/bin/env node
/**
 * End-to-end proof (0.162, §153) for the remote access policy, the three
 * defects fixed with it, and durable rotation evidence:
 *
 *   - The permanent RustDesk password is a fallback: with no policy it is
 *     not handed out. Reveal is refused (PASSWORD_FALLBACK_OFF, audited),
 *     Connect and the Connect script carry no password, and a launcher grant
 *     redeems to none. A Platform Admin is bound the same way.
 *   - Allowing it (a business, a site, the server) asks to confirm it is you
 *     (remote.fallback); not allowing it never does. Every change is audited.
 *     A site's policy beats its customer's. Only a Platform Admin sets the
 *     server-wide one; a Business User sets none.
 *   - A member's view-only Connect is refused (it used to be recorded as
 *     view-only and handed the full password).
 *   - GET offboarding/pending-rotations shows only computers the caller can
 *     see (it used to be scoped to the business).
 *   - An offline computer's rotation stays pending: staged, then handed to a
 *     simulated device by its heartbeat (still pending), and done only when
 *     the device acknowledges. Overdue after a day, and `?overdue=1`.
 *   - Rotating previously disclosed passwords in bulk: computers:edit,
 *     scoped, capped, credential.rotate, audited.
 *
 * The device is simulated (heartbeat and confirm-rotation over HTTP). **No
 * real Windows endpoint has applied a rotation in this test.**
 *
 * Self-contained: starts dist/main.js on port 4641 (4642–4643 reserved)
 * against a scratch or test database. It removes the global remote access
 * policy while it proves the default and puts back what it found.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_test node scripts/e2e-remote-access.mjs
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.REMOTE_ACCESS_API_PORT ?? 4641);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'remote-access-e2e-password-123';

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
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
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
const leaks = (text, pw) => text.includes(pw) || text.includes(Buffer.from(pw).toString('base64'));
const audit = (action, since, where = {}) => prisma.activityLog.findMany({ where: { action, createdAt: { gte: since }, ...where }, orderBy: { createdAt: 'asc' } });

const created = { businesses: [], users: [] };
let savedGlobal = [];

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the database first (prisma db seed)');
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic)');
  // The global policy is put back at the end: run-e2e.sh allows it for the other suites.
  savedGlobal = await prisma.remoteAccessPolicy.findMany({ where: { scope: 'global' } });
  await prisma.remoteAccessPolicy.deleteMany({ where: { scope: 'global' } });
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RA Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RA Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `RA HQ ${sfx}` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `ra-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RA', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owner = await mkUser('owner');
  const ownerB = await mkUser('ownerb');
  const pat = await mkUser('pat');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: pat.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  const devices = {};
  const mkPc = async (tag, { online = true, siteId = null } = {}) => {
    const pw = `${tag}-permanent-${sfx}`; const secret = randomBytes(32).toString('base64url'); const r = rid();
    const ep = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: A.id, siteId, name: `RA-${tag}`, hostname: `RA-${tag}`, platform: 'Windows', status: 'ACTIVE',
      isOnline: online, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: online ? new Date() : new Date(Date.now() - 3 * 86_400_000), deviceClass: 'WORKSTATION',
      rustdeskNode: { create: { tenantId: tenant.id, rustdeskId: r, permanentPassword: enc(pw), agentSecretHash: sha(secret) } },
    } });
    devices[tag] = { ...ep, pw, secret, rid: r };
    return devices[tag];
  };
  const front = await mkPc('FRONT', { siteId: site.id });
  const back = await mkPc('BACK', { online: false });
  const spare = await mkPc('SPARE');
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: front.id, userId: pat.id, grantedBy: owner.id } });
  check(true, 'Acme (site HQ; FRONT in HQ, Pat assigned; BACK offline; SPARE), Other, an owner each, Pat (Business User) and a Platform Admin; no global policy');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = { admin: await login(admin.email), owner: await login(owner.email), ownerB: await login(ownerB.email), pat: await login(pat.email) };
  const U = { admin: await up(S.admin), owner: await up(S.owner), ownerB: await up(S.ownerB) };

  section('No policy: the permanent password is not handed out');
  {
    const ov = await req('GET', `/remote-access/policy`, { s: S.owner });
    const b = ov.body?.data?.business;
    check(ov.status === 200 && ov.body.data.global === null && b?.id === A.id && b.policy === null && b.effective.value === 'off' && b.effective.source === 'default' && ov.body.data.msaGrants === false,
      'the overview: no global policy, Acme has none, effective off from the default, MSA off', msg(ov));
    const since = new Date();
    for (const [who, s] of [['the owner', U.owner], ['a Platform Admin', U.admin]]) {
      const r = await req('GET', `/endpoints/${spare.id}/password`, { s });
      check(r.status === 403 && code(r) === 'PASSWORD_FALLBACK_OFF' && !leaks(r.text, spare.pw), `reveal by ${who} → 403 PASSWORD_FALLBACK_OFF, no password`, msg(r));
    }
    const refused = await audit('ENDPOINT_PASSWORD_FALLBACK_REFUSED', since, { resourceId: spare.id });
    check(refused.length === 2 && refused.every((x) => x.metadata?.via === 'reveal' && x.metadata?.source === 'default'), '…each refusal audited (ENDPOINT_PASSWORD_FALLBACK_REFUSED, via reveal, source default)', JSON.stringify(refused.map((x) => x.metadata)));
    check(await audit('ENDPOINT_PASSWORD_REVEALED', since, { resourceId: spare.id }).then((x) => x.length === 0), '…and nothing was revealed');

    const c = await req('POST', `/endpoints/${spare.id}/connect`, { s: U.admin });
    check(c.status === 200 && c.body.data?.hasPassword === false && c.body.data?.passwordFallbackOff === true && !leaks(c.text, spare.pw), 'Connect by a Platform Admin goes ahead with no password (passwordFallbackOff)', msg(c));
    const red = await req('POST', '/endpoints/grants/redeem', { body: { token: c.body.data?.grantToken ?? '0'.repeat(64) } });
    check(red.status === 200 && !red.body.data?.password && !leaks(red.text, spare.pw), '…its launcher grant redeems to no password', msg(red));
    const cmd = await req('GET', `/endpoints/${spare.id}/connect.cmd`, { s: U.owner });
    const viaScript = await audit('ENDPOINT_PASSWORD_REVEALED', since, { resourceId: spare.id });
    check(cmd.status !== 403 && !leaks(cmd.text, spare.pw) && viaScript.length === 0,
      `the Connect script carries no password and records no reveal (HTTP ${cmd.status}${cmd.status === 503 ? ': no relay host on this stack' : ''})`, cmd.text.slice(0, 200));
    const g = await audit('CONNECTION_GRANT_CREATED', since, { actorId: admin.id });
    check(g.some((x) => x.metadata?.fallbackRefused === true && x.metadata?.credentialReleased === false), '…the grant is audited with fallbackRefused and credentialReleased false', JSON.stringify(g.map((x) => x.metadata)));
    check((await prisma.rustdeskNode.findUnique({ where: { endpointId: spare.id } })).passwordDisclosedAt === null, 'no disclosure was recorded');
    const m = await req('GET', `/msa/readiness/${spare.id}`, { s: S.owner });
    check(m.status === 200 && m.body.data?.connect?.mode === 'legacy_no_password' && m.body.data.connect.fallback.value === 'off', 'the device view says Connect is Legacy with no password', msg(m));
  }

  section('Allowing asks to confirm it is you; not allowing never does; both audited');
  {
    const since = new Date();
    let r = await req('PUT', '/remote-access/policy', { s: S.owner, body: { scope: 'business', businessId: A.id, passwordFallback: 'allowed' } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'the owner allowing it without confirming → 403 STEP_UP_REQUIRED', msg(r));
    check(await prisma.remoteAccessPolicy.count({ where: { customerId: A.id } }) === 0, '…and nothing was written');
    r = await req('PUT', '/remote-access/policy', { s: S.pat, body: { scope: 'business', businessId: A.id, passwordFallback: 'allowed' } });
    check(r.status === 403 || r.status === 404, 'a Business User cannot set it', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.ownerB, body: { scope: 'business', businessId: A.id, passwordFallback: 'allowed' } });
    check(r.status === 404, "another customer's owner: 404", msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.owner, body: { scope: 'global', passwordFallback: 'allowed' } });
    check(r.status === 403, 'an owner cannot set the server-wide policy', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.owner, body: { scope: 'business', businessId: A.id, passwordFallback: 'maybe' } });
    check(r.status === 400, 'an unknown value → 400', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.owner, body: { scope: 'business', businessId: A.id, passwordFallback: 'allowed' } });
    check(r.status === 200, 'confirmed: the owner allows it for Acme', msg(r));
    const rev = await req('GET', `/endpoints/${spare.id}/password`, { s: U.owner });
    check(rev.status === 200 && rev.body.data?.password === spare.pw, 'the reveal now works', msg(rev));
    check(!!(await prisma.rustdeskNode.findUnique({ where: { endpointId: spare.id } })).passwordDisclosedAt, '…and the disclosure is recorded on the device (passwordDisclosedAt)');

    r = await req('PUT', '/remote-access/policy', { s: S.owner, body: { scope: 'site', businessId: A.id, siteId: site.id, passwordFallback: 'off' } });
    check(r.status === 200, 'tightening (HQ off) never asks', msg(r));
    const rf = await req('GET', `/endpoints/${front.id}/password`, { s: U.owner });
    check(rf.status === 403 && code(rf) === 'PASSWORD_FALLBACK_OFF', "the site's policy beats its customer's: FRONT (in HQ) refuses", msg(rf));
    const rs = await req('GET', `/endpoints/${spare.id}/password`, { s: U.owner });
    check(rs.status === 200, '…while SPARE (no site) still follows Acme', msg(rs));
    const hqId = (await prisma.remoteAccessPolicy.findFirst({ where: { siteId: site.id } }))?.id;
    r = await req('DELETE', `/remote-access/policy/${hqId}`, { s: S.owner });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', "removing HQ's off (it loosens) asks", msg(r));
    r = await req('DELETE', `/remote-access/policy/${hqId}`, { s: U.owner });
    check(r.status === 200 && await prisma.remoteAccessPolicy.count({ where: { siteId: site.id } }) === 0, '…confirmed, it is removed', msg(r));

    r = await req('PUT', '/remote-access/policy', { s: S.admin, body: { scope: 'global', passwordFallback: 'allowed' } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'a Platform Admin allowing it server-wide asks too', msg(r));
    r = await req('PUT', '/remote-access/policy', { s: U.admin, body: { scope: 'global', passwordFallback: 'off' } });
    check(r.status === 200, 'a Platform Admin sets the server-wide policy (off)', msg(r));
    const changes = await audit('REMOTE_ACCESS_POLICY_CHANGED', since);
    check(changes.length === 4 && changes.every((x) => ['scope', 'before', 'after'].every((k) => k in (x.metadata ?? {}))),
      'four changes, each audited (REMOTE_ACCESS_POLICY_CHANGED, scope, before and after)', JSON.stringify(changes.map((x) => x.metadata)));
    const ov = await req('GET', `/remote-access/policy?businessId=${A.id}`, { s: S.admin });
    check(ov.body?.data?.business?.effective?.value === 'allowed' && ov.body.data.business.effective.source === 'business' && ov.body.data.global?.passwordFallback === 'off',
      "Acme's own policy beats the server's", msg(ov));
  }

  section("A member's view-only Connect is refused");
  {
    const r = await req('POST', `/endpoints/${front.id}/connect?mode=view_only`, { s: S.pat });
    check(r.status === 403 && code(r) === 'ENDPOINT_CANNOT_ENFORCE_VIEW_ONLY' && !r.body?.data, 'Pat (Business User) asking view-only on a Legacy device → 403, no grant', msg(r));
  }

  section('Pending rotations: only computers the caller can see');
  {
    let r = await req('POST', `/endpoints/${back.id}/rotate-credential`, { s: U.owner });
    check(r.status === 200 || r.status === 201, 'the owner stages a rotation on BACK (offline)', msg(r));
    r = await req('POST', `/endpoints/${front.id}/rotate-credential`, { s: U.owner });
    check(r.status === 200 || r.status === 201, '…and on FRONT', msg(r));
    const own = await req('GET', '/offboarding/pending-rotations', { s: S.owner });
    const ids = (own.body?.data ?? []).map((x) => x.endpointId);
    check(own.status === 200 && ids.includes(back.id) && ids.includes(front.id), 'the owner sees both', msg(own));
    const p = await req('GET', '/offboarding/pending-rotations', { s: S.pat });
    const pids = (p.body?.data ?? []).map((x) => x.endpointId);
    check(p.status === 200 && pids.includes(front.id) && !pids.includes(back.id), 'Pat sees FRONT (assigned) and not BACK, which Pat cannot see', msg(p));
    const ob = await req('GET', '/offboarding/pending-rotations', { s: S.ownerB });
    check(ob.status === 200 && !(ob.body?.data ?? []).some((x) => x.endpointId === back.id), "another customer's owner sees none of Acme's", msg(ob));
  }

  section('An offline rotation stays pending until the device acknowledges (simulated device)');
  {
    const row = async () => (await req('GET', '/offboarding/pending-rotations', { s: S.owner })).body?.data?.find((x) => x.endpointId === back.id);
    let b = await row();
    check(b?.state === 'staged' && b.deliveredAt === null && b.overdue === false, 'staged, not handed to the device, not overdue', JSON.stringify(b));
    const node0 = await prisma.rustdeskNode.findUnique({ where: { endpointId: back.id } });
    check(!!node0.rotationRequestedAt && node0.rotationDeliveredAt === null && node0.rotationAckAt === null && dec(node0.permanentPassword) === back.pw,
      'the old password is still in force; requested is recorded, delivered and acknowledged are not');

    const beat = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: back.rid, agentSecret: back.secret, hostname: 'RA-BACK', platform: 'Windows', agentVersion: '0.68.3', rustdeskVersion: '1.4.7', updateChannel: 'legacy' } });
    const rot = beat.body?.data?.rotate ?? beat.body?.rotate;
    check(beat.status === 200 || beat.status === 201, 'the device comes back and checks in', msg(beat));
    check(!!rot?.password && rot.sha256 === sha(rot.password), '…and is handed the staged password', JSON.stringify(rot ?? null).slice(0, 80));
    b = await row();
    check(b?.state === 'delivered' && !!b.deliveredAt && b.lastAcknowledgedAt === null, 'handed to the device is still pending, never done', JSON.stringify(b));
    const kept = await prisma.rustdeskNode.findUnique({ where: { endpointId: back.id } });
    check(dec(kept.permanentPassword) === back.pw && !!kept.pendingPassword, '…the old password is still the one in force');
    const beat2 = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: back.rid, agentSecret: back.secret, hostname: 'RA-BACK', platform: 'Windows', agentVersion: '0.68.3', rustdeskVersion: '1.4.7', updateChannel: 'legacy' } });
    check((await prisma.rustdeskNode.findUnique({ where: { endpointId: back.id } })).rotationDeliveredAt.getTime() === kept.rotationDeliveredAt.getTime() && !!(beat2.body?.data?.rotate ?? beat2.body?.rotate),
      'a second check-in hands it out again and keeps the first delivery time');

    const wrong = await req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: back.rid, sha256: sha('not-it'), agentSecret: back.secret } });
    check(wrong.body?.data?.confirmed !== true, 'an acknowledgement of a different password is not an acknowledgement', msg(wrong));
    const ack = await req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: back.rid, sha256: rot.sha256, agentSecret: back.secret } });
    check(ack.status < 300 && ack.body?.data?.confirmed === true, 'the device acknowledges', msg(ack));
    const done = await prisma.rustdeskNode.findUnique({ where: { endpointId: back.id } });
    check(done.pendingPassword === null && !!done.rotationAckAt && dec(done.permanentPassword) === rot.password, 'only now is it done: the new password is in force and the acknowledgement recorded');
    check(!(await row()), 'BACK is no longer pending');
  }

  section('Overdue');
  {
    const old = new Date(Date.now() - 25 * 3_600_000);
    await prisma.rustdeskNode.update({ where: { endpointId: front.id }, data: { pendingPasswordAt: old, rotationRequestedAt: old } });
    const all = await req('GET', '/offboarding/pending-rotations', { s: S.owner });
    const f = all.body?.data?.find((x) => x.endpointId === front.id);
    check(f?.overdue === true && !!f.overdueSince, 'pending for more than a day is overdue', JSON.stringify(f));
    const od = await req('GET', '/offboarding/pending-rotations?overdue=1', { s: S.owner });
    check(od.status === 200 && od.body.data.length >= 1 && od.body.data.every((x) => x.overdue === true) && od.body.data.some((x) => x.endpointId === front.id), '?overdue=1 lists only overdue rotations', msg(od));
  }

  section('Rotating previously disclosed passwords in bulk');
  {
    const d = await req('GET', '/offboarding/disclosed-credentials', { s: S.owner });
    const sp = d.body?.data?.items?.find((x) => x.endpointId === spare.id);
    check(d.status === 200 && sp?.needsRotation === true && sp.canRotate === true, 'SPARE (revealed earlier) is listed as disclosed and not rotated since', msg(d));
    const pd = await req('GET', '/offboarding/disclosed-credentials', { s: S.pat });
    check(pd.status === 200 && !(pd.body?.data?.items ?? []).some((x) => x.endpointId === spare.id), 'Pat does not see SPARE there', msg(pd));
    let r = await req('POST', '/offboarding/rotate-disclosed', { s: S.pat, body: {} });
    check(r.status === 403, 'Pat (no computers:edit) cannot rotate', msg(r));
    r = await req('POST', '/offboarding/rotate-disclosed', { s: S.owner, body: {} });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'the owner without confirming → STEP_UP_REQUIRED', msg(r));
    check((await prisma.rustdeskNode.findUnique({ where: { endpointId: spare.id } })).pendingPassword === null, '…nothing staged');
    r = await req('POST', '/offboarding/rotate-disclosed', { s: U.owner, body: { endpointIds: [back.id] } });
    check(r.status === 400 && code(r) === 'NOT_DISCLOSED', 'naming a device not disclosed since its rotation → 400 NOT_DISCLOSED', msg(r));
    r = await req('POST', '/offboarding/rotate-disclosed', { s: U.owner, body: { endpointIds: Array.from({ length: 51 }, (_, i) => `x${i}`) } });
    check(r.status === 400, 'more than 50 devices → 400', msg(r));
    r = await req('POST', '/offboarding/rotate-disclosed', { s: U.ownerB, body: { endpointIds: [spare.id] } });
    check(r.status === 400 || r.status === 404, "another customer's owner cannot rotate Acme's", msg(r));
    const since = new Date();
    r = await req('POST', '/offboarding/rotate-disclosed', { s: U.owner, body: { businessId: A.id } });
    check(r.status < 300 && r.body?.data?.staged >= 1 && r.body.data.results.some((x) => x.endpointId === spare.id && x.staged), 'confirmed: the owner stages them', msg(r));
    const n = await prisma.rustdeskNode.findUnique({ where: { endpointId: spare.id } });
    check(!!n.pendingPassword && dec(n.permanentPassword) === spare.pw, '…SPARE has a staged rotation and its old password until it acknowledges');
    const a = await audit('CREDENTIALS_BULK_ROTATION_REQUESTED', since);
    check(a.length === 1 && Array.isArray(a[0].metadata?.endpointIds) && a[0].metadata.endpointIds.includes(spare.id), '…audited once (CREDENTIALS_BULK_ROTATION_REQUESTED, the device ids)', JSON.stringify(a.map((x) => x.metadata)));
    const d2 = await req('GET', '/offboarding/disclosed-credentials', { s: S.owner });
    check(d2.body?.data?.items?.find((x) => x.endpointId === spare.id)?.pending === true, 'the list now says rotation pending, not done', msg(d2));
  }
}

let crashed = null;
try { await main(); }
catch (e) { crashed = e; console.error('\n\x1b[31mcrashed:\x1b[0m', e?.stack ?? e); if (api) console.error(api.log.slice(-2000)); }
finally {
  try {
    await prisma.remoteAccessPolicy.deleteMany({ where: { scope: 'global' } });
    for (const g of savedGlobal) await prisma.remoteAccessPolicy.create({ data: g });
    const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
    const ids = eps.map((e) => e.id);
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.connectionGrant.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.supportSession.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('cleanup endpoints:', e.message));
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => {});
    await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('cleanup users:', e.message));
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('cleanup businesses:', e.message));
  } catch (e) { console.error('cleanup:', e.message); }
  if (api) api.kill('SIGTERM');
  await prisma.$disconnect();
}
console.log(`\n${fail ? '\x1b[31m✗' : '\x1b[32m✓'} ${pass} passed, ${fail} failed\x1b[0m`);
if (failures.length) for (const f of failures) console.log('  - ' + f);
process.exit(fail || crashed ? 1 : 0);
