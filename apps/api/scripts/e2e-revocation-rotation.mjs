#!/usr/bin/env node
/**
 * End-to-end proof (0.207, §201) for rotation after access is revoked, the
 * refusal of a revoked person's credentials, and the honest status:
 *
 *   - A real reveal whose audit row cannot be written releases nothing and
 *     records no disclosure; with the audit log writable it releases and
 *     records one.
 *   - One single-use launcher grant redeemed six times at once succeeds once;
 *     an expired grant is refused; a launcher token whose redemption cannot be
 *     audited hands nothing out and is spent.
 *   - Revoking a technician's assignment stages a rotation on exactly the
 *     devices whose password was disclosed to them and not rotated since:
 *     not one acknowledged after the disclosure, not one they never saw, not
 *     a denied reveal, not a Managed Secure Access device (reported as not
 *     staged, with the reason). Audited (source access_revoked) without a
 *     password, recorded as an automatic case the owner can read.
 *   - After the revocation the stolen grant, the stolen launcher token and a
 *     new Connect are refused at once.
 *   - The status comes from the device: staged (offline: the old password
 *     still works) until it confirms; a wrong digest is "failed" with the
 *     device's time; the right one is "confirmed by the agent at". A device
 *     that never confirms stays staged.
 *   - A staging whose audit row cannot be written is taken back and reported
 *     as failed; the revocation itself still happens.
 *   - A person who still reaches a device another way is left alone until
 *     that access goes too (suspension).
 *   - Offboarding rotates disclosed devices without being asked, and the
 *     case carries the Legacy warning and never says a session ended.
 *   - An assignment that expires stages the same (the expiry sweep, once a
 *     minute).
 *
 * The device is simulated (confirm-rotation over HTTP). **No real Windows
 * computer or RustDesk client is involved.** MSA_GRANTS is off here; the
 * managed-session revocation is proven by unit-revocation-rotation.mjs's
 * shape checks and the e2e-msa-* suites' revoke path, not by this suite.
 *
 * Self-contained: starts dist/main.js on port 4898 (4899 reserved) against a
 * scratch or test database, with ROTATE_AFTER_USE_SWEEP off.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_test node scripts/e2e-revocation-rotation.mjs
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
const ROOT = path.resolve(here, '..', '..', '..');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.REVOCATION_ROTATION_API_PORT ?? 4898);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'revocation-rotation-e2e-password-207';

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
  ROTATE_AFTER_USE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  VERSION_FILE: path.join(ROOT, 'version.json'),
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS;
let api;
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`API did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body, headers = {} } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip(), ...headers };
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
const node = (endpointId) => prisma.rustdeskNode.findUnique({ where: { endpointId } });
const minsAgo = (m) => new Date(Date.now() - m * 60_000);

// A scratch-only trigger that refuses chosen audit inserts (never production).
const FN = `e2e_revrot_refuse_${sfx}`;
async function refuseAudit(where) {
  await prisma.$executeRawUnsafe(`CREATE OR REPLACE FUNCTION ${FN}() RETURNS trigger AS $$ BEGIN IF ${where} THEN RAISE EXCEPTION 'e2e: audit unavailable'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`);
  await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${FN} ON "ActivityLog"`);
  await prisma.$executeRawUnsafe(`CREATE TRIGGER ${FN} BEFORE INSERT ON "ActivityLog" FOR EACH ROW EXECUTE FUNCTION ${FN}()`);
}
async function allowAudit() {
  await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${FN} ON "ActivityLog"`);
  await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS ${FN}()`);
}

const created = { businesses: [], users: [], endpoints: [], groups: [] };

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the database first (prisma db seed)');
  const T = tenant.id;
  await prisma.tenantSettings.upsert({
    where: { tenantId: T },
    update: {},
    create: { tenantId: T, rustdeskRelayHost: 'rd.revrot.example.com', rustdeskPublicKey: 'A'.repeat(43) + '=' },
  });
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic)');
  const A = await prisma.customer.create({ data: { tenantId: T, name: `RevRot Acme ${sfx}`, isActive: true } });
  created.businesses.push(A.id);
  // The fallback is allowed so a reveal works; rotate after use is off so only revocation stages.
  await prisma.remoteAccessPolicy.create({ data: { scope: 'business', tenantId: T, customerId: A.id, passwordFallback: 'allowed', rotateAfterUseHours: 0 } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `revrot-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RevRot', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owner = await mkUser('owner');
  const tech = await mkUser('tech');
  const tech2 = await mkUser('tech2');
  const member = await mkUser('member');
  const leaver = await mkUser('leaver');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: T, customerId: A.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: member.id, tenantId: T, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect', 'computers:edit'] } });
  await prisma.membership.create({ data: { userId: leaver.id, tenantId: T, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  const caps = ['computers:view', 'computers:connect', 'computers:edit'];
  const asg = await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: A.id, userId: tech.id, capabilities: caps, reason: 'e2e revrot' } });
  const devices = {};
  const mkPc = async (tag, { online = true, accessMode = 'ASSIGNED_USERS' } = {}) => {
    const pw = `${tag}-permanent-${sfx}`; const secret = randomBytes(32).toString('base64url'); const r = rid();
    const ep = await prisma.endpoint.create({ data: {
      tenantId: T, customerId: A.id, name: `RR-${tag}-${sfx}`, hostname: `RR-${tag}`, platform: 'Windows', status: 'ACTIVE',
      isOnline: online, isManaged: true, accessMode, lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
      updateChannel: 'signed', signedSeenAt: new Date(),
      rustdeskNode: { create: { tenantId: T, rustdeskId: r, permanentPassword: enc(pw), agentSecretHash: sha(secret) } },
    } });
    created.endpoints.push(ep.id);
    devices[tag] = { ...ep, pw, secret, rid: r };
    return devices[tag];
  };
  const D1 = await mkPc('D1');                     // tech reveals through the API
  const D2 = await mkPc('D2');                     // tech saw it, the device acknowledged a rotation after
  const D3 = await mkPc('D3');                     // tech never saw it
  const D4 = await mkPc('D4');                     // tech saw it, Managed Secure Access
  const D5 = await mkPc('D5');                     // tech's reveal was DENIED
  const D6 = await mkPc('D6', { accessMode: 'COMPANY_WIDE' }); // member saw it, reaches it company-wide
  const D7 = await mkPc('D7');                     // member saw it, through a per-device grant
  const D8 = await mkPc('D8', { online: false });  // tech saw it, offline
  const D9 = await mkPc('D9');                     // the launcher grant race
  const D10 = await mkPc('D10');                   // the leaver saw it (offboarding)
  const D11 = await mkPc('D11');                   // tech2 saw it, their assignment expires
  // 0.230: the narrowing paths (sec.access-loss-event-gaps).
  const D12 = await mkPc('D12');                   // owner2 saw it; owner2 is demoted (assigned users only: lost)
  const D13 = await mkPc('D13', { accessMode: 'COMPANY_WIDE' }); // owner2 saw it; a Business User still reaches it
  const D14 = await mkPc('D14', { accessMode: 'COMPANY_WIDE' }); // member3 saw it; switched to assigned users only
  const D15 = await mkPc('D15', { accessMode: 'COMPANY_WIDE' }); // member4 saw it; member4 loses Remote connect
  const D16 = await mkPc('D16');                   // tech3 saw it through a group; the group is deleted
  await prisma.msaManagedComputer.create({ data: { endpointId: D4.id, state: 'verified', requestedById: admin.id, verifiedAt: new Date(), verifiedById: admin.id } });
  for (const d of [D6, D7]) await prisma.computerAccess.create({ data: { tenantId: T, userId: member.id, endpointId: d.id } });
  await prisma.computerAccess.create({ data: { tenantId: T, userId: leaver.id, endpointId: D10.id } });
  const reveal = (who, d, at, meta) => prisma.activityLog.create({ data: { tenantId: T, customerId: A.id, actorId: who.id, action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: d.id, createdAt: at, ...(meta ? { metadata: meta } : {}) } });
  await reveal(tech, D2, minsAgo(30));
  await prisma.rustdeskNode.update({ where: { endpointId: D2.id }, data: { rotationAckAt: minsAgo(10) } });
  await reveal(tech, D4, minsAgo(25));
  await reveal(tech, D5, minsAgo(20), { denied: 'no_access' });
  await reveal(tech, D8, minsAgo(15));
  await reveal(member, D6, minsAgo(14));
  await reveal(member, D7, minsAgo(13));
  await reveal(leaver, D10, minsAgo(12));
  await reveal(tech2, D11, minsAgo(11));
  const owner2 = await mkUser('owner2');
  const member3 = await mkUser('member3');
  const member4 = await mkUser('member4');
  const tech3 = await mkUser('tech3');
  await prisma.membership.create({ data: { userId: owner2.id, tenantId: T, customerId: A.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: member3.id, tenantId: T, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  await prisma.membership.create({ data: { userId: member4.id, tenantId: T, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  const grp3 = await prisma.technicianGroup.create({ data: { tenantId: T, name: `RevRot group ${sfx}`, capabilities: caps } });
  created.groups.push(grp3.id);
  await prisma.technicianGroupMember.create({ data: { groupId: grp3.id, userId: tech3.id, addedById: admin.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: A.id, groupId: grp3.id, capabilities: [], reason: 'e2e revrot (group)' } });
  await reveal(owner2, D12, minsAgo(10));
  await reveal(owner2, D13, minsAgo(10));
  await reveal(member3, D14, minsAgo(9));
  await reveal(member4, D15, minsAgo(8));
  await reveal(tech3, D16, minsAgo(7));
  check(true, 'Acme: two owners, a Platform Admin, three technicians, three members, a leaver and sixteen Windows devices (signed agent)');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = { admin: await login(admin.email), owner: await login(owner.email), tech: await login(tech.email), member: await login(member.email) };
  const U = { tech: await up(S.tech), owner: await up(S.owner), admin: await up(S.admin) };

  section('Audit first: a reveal whose record cannot be written releases nothing');
  {
    await refuseAudit(`NEW."action"::text = 'ENDPOINT_PASSWORD_REVEALED' AND NEW."actorId" = '${tech.id}'`);
    let r = await req('GET', `/endpoints/${D1.id}/password`, { s: U.tech });
    check(r.status === 503 && code(r) === 'AUDIT_UNAVAILABLE' && !r.text.includes(D1.pw), 'audit refused → 503 AUDIT_UNAVAILABLE and no password in the body', msg(r));
    check((await node(D1.id)).passwordDisclosedAt === null, '…and no disclosure recorded');
    await allowAudit();
    r = await req('GET', `/endpoints/${D1.id}/password`, { s: U.tech });
    check(r.status === 200 && r.body?.data?.password === D1.pw, 'with the audit log writable the technician is shown the password', msg(r));
    check((await node(D1.id)).passwordDisclosedAt !== null, '…the disclosure is recorded');
    check(await prisma.activityLog.count({ where: { actorId: tech.id, action: 'ENDPOINT_PASSWORD_REVEALED', resourceId: D1.id } }) === 1, '…and audited once (the refused one left no row)');
  }

  section('Single-use grants: one redemption of six, an expired one refused');
  let stolenGrant, stolenLauncher, d9Released;
  {
    const g = await req('POST', `/endpoints/${D9.id}/connect`, { s: U.tech });
    const token = g.body?.data?.grantToken;
    check(g.status === 200 && /^[0-9a-f]{64}$/.test(token ?? ''), 'the technician mints a launcher grant', msg(g));
    const rs = await Promise.all(Array.from({ length: 6 }, () => req('POST', '/endpoints/grants/redeem', { body: { token } })));
    const ok = rs.filter((x) => x.status === 200);
    check(ok.length === 1 && rs.filter((x) => x.status === 404).length === 5, 'six redemptions at once: exactly one succeeds', rs.map((x) => x.status).join(','));
    d9Released = !!ok[0]?.body?.data?.password;
    const expiredToken = randomBytes(32).toString('hex');
    await prisma.connectionGrant.create({ data: { tokenHash: sha(expiredToken), tenantId: T, userId: tech.id, endpointId: D3.id, expiresAt: minsAgo(1), launchMode: 'control' } });
    const ex = await req('POST', '/endpoints/grants/redeem', { body: { token: expiredToken } });
    check(ex.status === 404 && /expired/i.test(ex.text) && !ex.text.includes(D3.pw), 'an expired grant is refused and carries no password', msg(ex));
    const g2 = await req('POST', `/endpoints/${D3.id}/connect`, { s: U.tech });
    stolenGrant = g2.body?.data?.grantToken;
    const lt = await req('POST', '/launcher/token', { s: S.tech, body: { endpointId: D3.id } });
    stolenLauncher = lt.body?.data?.token;
    check(!!stolenGrant && !!stolenLauncher, 'a grant and a launcher token are minted and kept (to be "stolen")', `${msg(g2)} ${msg(lt)}`);
    // Audit first on the launcher's redemption (0.207): refused row → nothing handed out, and the token is spent.
    // Minted in the same second as the one above, for the same person and device (0.207: they no longer collide).
    const lt2 = await req('POST', '/launcher/token', { s: S.tech, body: { endpointId: D3.id } });
    const t2 = lt2.body?.data?.token;
    check([200, 201].includes(lt2.status) && !!t2 && t2 !== stolenLauncher, 'a second launcher token for the same device at once is a different token', msg(lt2));
    await refuseAudit(`NEW."action"::text = 'LAUNCHER_TOKEN_USED' AND NEW."actorId" = '${tech.id}'`);
    const v = await req('GET', '/launcher/validate', { headers: { authorization: `Bearer ${t2}` } });
    await allowAudit();
    check(v.status === 503 && code(v) === 'AUDIT_UNAVAILABLE' && !/reportToken|targetRustdeskId/.test(v.text), 'a launcher redemption whose record cannot be written → 503 and nothing handed out', msg(v));
    const v2 = await req('GET', '/launcher/validate', { headers: { authorization: `Bearer ${t2}` } });
    check(v2.status === 401, '…and the token is spent, so it cannot be retried', msg(v2));
  }

  section('Revoking the technician\'s assignment');
  const since = new Date();
  let kase;
  {
    const r = await req('POST', `/technicians/assignments/${asg.id}/revoke`, { s: U.admin, body: { reason: 'left the MSP' } });
    check([200, 201].includes(r.status), 'the Platform Admin revokes the assignment', msg(r));
    const pend = async (d) => !!(await node(d.id)).pendingPassword;
    check(await pend(D1), 'D1 (revealed through the API) has a rotation staged');
    check(await pend(D8), 'D8 (revealed, offline) has a rotation staged');
    check(!(await pend(D2)), 'D2 (acknowledged after the disclosure) is not staged again');
    check(!(await pend(D3)), 'D3 (never shown) is untouched');
    check(!(await pend(D4)), 'D4 (Managed Secure Access) is not staged');
    check(!(await pend(D5)), 'D5 (a denied reveal) is untouched');
    check((await pend(D9)) === d9Released, `D9 is staged exactly when the grant released its password (released: ${d9Released})`);
    check(dec((await node(D1.id)).permanentPassword) === D1.pw, 'the old password stays in force until the device confirms');
    const rows = await prisma.activityLog.findMany({ where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', createdAt: { gte: since }, resourceId: { in: [D1.id, D8.id, D9.id] } } });
    check(rows.length === (d9Released ? 3 : 2) && rows.every((x) => x.metadata?.source === 'access_revoked' && x.metadata?.trigger === 'assignment_revoked' && x.metadata?.subjectUserId === tech.id && x.actorId === admin.id),
      'each staging audited: source access_revoked, the trigger, the person, the actor', JSON.stringify(rows.map((x) => x.metadata)));
    const flat = JSON.stringify(rows.map((x) => ({ metadata: x.metadata, resourceId: x.resourceId })));
    check(!flat.includes(D1.pw) && !flat.includes('pendingPassword'), '…with no password in the record');
    kase = await prisma.offboardingCase.findFirst({ where: { subjectUserId: tech.id, customerId: A.id }, orderBy: { startedAt: 'desc' } });
    check(!!kase && /Automatic/.test(kase.notes ?? ''), 'an automatic case is recorded for the customer');
    check(!!(await prisma.activityLog.findFirst({ where: { action: 'ACCESS_REVOCATION_ROTATIONS', resourceId: tech.id, createdAt: { gte: since } } })), 'audited ACCESS_REVOCATION_ROTATIONS');
  }

  section('After the revocation: stolen credentials and new connections refused at once');
  {
    let r = await req('POST', '/endpoints/grants/redeem', { body: { token: stolenGrant } });
    check(r.status === 404 && !r.text.includes(D3.pw), 'the stolen launcher grant is refused (re-authorized at redemption)', msg(r));
    r = await req('GET', '/launcher/validate', { headers: { authorization: `Bearer ${stolenLauncher}` } });
    check(r.status === 401, 'the stolen launcher token is refused', msg(r));
    r = await req('POST', `/endpoints/${D1.id}/connect`, { s: U.tech });
    check([401, 403, 404].includes(r.status) && !r.body?.data?.grantToken, 'a new Connect is refused', msg(r));
    r = await req('GET', `/endpoints/${D1.id}/password`, { s: U.tech });
    check([401, 403, 404].includes(r.status) && !r.text.includes(D1.pw), 'a new reveal is refused', msg(r));
  }

  section('The status, from the device');
  const caseRow = async (id) => (await req('GET', `/offboarding/${kase.id}`, { s: S.owner })).body?.data?.rotations?.find((x) => x.endpointId === id);
  {
    let c = await req('GET', `/offboarding/${kase.id}`, { s: S.owner });
    check(c.status === 200 && c.body.data.automatic?.trigger === 'assignment_revoked', 'the owner reads the automatic case', msg(c));
    let r1 = await caseRow(D1.id);
    check(r1?.state === 'pending' && /^Staged at /.test(r1.status) && !/Confirmed/i.test(r1.status), 'D1: staged, not confirmed', JSON.stringify(r1));
    const r4 = await caseRow(D4.id);
    check(r4?.state === 'not_staged' && /Managed Secure Access/.test(r4.status), 'D4: not staged, with the reason', JSON.stringify(r4));
    const w = c.body.data.sessions?.legacy?.warning ?? '';
    check(/cannot end one/.test(w) && /continues until it ends/.test(w), 'the case carries the Legacy warning');
    check(!/terminat/i.test(JSON.stringify(c.body.data)), 'nothing in the case says terminated');

    const bad = await req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: D1.rid, sha256: sha('not-the-password'), agentSecret: D1.secret } });
    check(bad.status === 200 && bad.body?.data?.confirmed === false && bad.body.data.reason === 'digest_mismatch', 'a wrong digest is refused', msg(bad));
    r1 = await caseRow(D1.id);
    check(r1?.state === 'failed' && !!r1.failedAt && /^Failed: the device reported/.test(r1.status), 'D1: failed, with the device\'s time', JSON.stringify(r1));
    check(!!(await node(D1.id)).pendingPassword, '…and it stays staged, offered again');
    const n1 = await node(D1.id);
    const good = await req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: D1.rid, sha256: sha(dec(n1.pendingPassword)), agentSecret: D1.secret } });
    check(good.status === 200 && good.body?.data?.confirmed === true, 'the right digest is confirmed', msg(good));
    r1 = await caseRow(D1.id);
    check(r1?.state === 'confirmed' && r1.status.startsWith(`Confirmed by the agent at ${r1.confirmedAt}`), 'D1: confirmed by the agent at a time', JSON.stringify(r1));
    check(dec((await node(D1.id)).permanentPassword) !== D1.pw, '…and the password this person saw is gone');
    const r8 = await caseRow(D8.id);
    check(r8?.state === 'pending' && /offline/.test(r8.status) && r8.confirmedAt === null, 'D8 (offline, never confirmed): still staged, never confirmed', JSON.stringify(r8));
    c = await req('GET', `/offboarding/${kase.id}`, { s: S.owner });
    check(!c.body.data.completedAt, 'the case stays open while a rotation is unconfirmed');
  }

  section('A staging whose audit row cannot be written is taken back');
  {
    await refuseAudit(`NEW."action"::text = 'ENDPOINT_CREDENTIAL_ROTATION_STAGED' AND NEW."resourceId" = '${D7.id}'`);
    const r = await req('DELETE', `/endpoints/${D7.id}/access/${member.id}`, { s: U.owner });
    await allowAudit();
    check([200, 204].includes(r.status), 'removing the member\'s grant on D7 still succeeds', msg(r));
    check(await prisma.computerAccess.count({ where: { userId: member.id, endpointId: D7.id } }) === 0, '…the access is gone');
    const n7 = await node(D7.id);
    check(n7.pendingPassword === null && n7.pendingPasswordAt === null, '…and no rotation is left staged without its record');
    const k = await prisma.offboardingCase.findFirst({ where: { subjectUserId: member.id }, orderBy: { startedAt: 'desc' } });
    const row = k && (await req('GET', `/offboarding/${k.id}`, { s: S.owner })).body?.data?.rotations?.find((x) => x.endpointId === D7.id);
    check(row?.state === 'failed' && /audit log could not be written/.test(row.status), 'reported as failed, saying why', JSON.stringify(row));
  }

  section('Still reaching a device another way: left alone until that goes too');
  {
    const r = await req('DELETE', `/endpoints/${D6.id}/access/${member.id}`, { s: U.owner });
    check([200, 204].includes(r.status), 'removing the member\'s grant on the company-wide D6', msg(r));
    check((await node(D6.id)).pendingPassword === null, 'D6 is not staged: the member still reaches it company-wide');
    const s2 = await req('PATCH', `/users/${member.id}/suspend`, { s: U.owner });
    check([200, 201].includes(s2.status), 'the owner suspends the member', msg(s2));
    check(!!(await node(D6.id)).pendingPassword, 'now D6 is staged (user_suspended)');
    const row = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resourceId: D6.id }, orderBy: { createdAt: 'desc' } });
    check(row?.metadata?.trigger === 'user_suspended', '…audited with that trigger', JSON.stringify(row?.metadata));
  }

  section('Offboarding rotates disclosed devices without being asked');
  {
    const r = await req('POST', '/offboarding', { s: U.owner, body: { userId: leaver.id, businessId: A.id, rotateEndpointIds: [] } });
    check(r.status === 200, 'the owner offboards the leaver, ticking nothing', msg(r));
    const k = r.body?.data ?? {};
    check(!!(await node(D10.id)).pendingPassword, 'D10 (shown to the leaver) is staged anyway');
    const row = (k.rotations ?? []).find((x) => x.endpointId === D10.id);
    check(row?.state === 'pending' && /^Staged at /.test(row.status), 'the case lists it as staged', JSON.stringify(row));
    const ls = (k.steps ?? []).find((x) => x.key === 'legacy_sessions');
    check(!!ls && k.sessions?.legacy?.warning && /continues until it ends/.test(k.sessions.legacy.warning), 'the case has a Legacy sessions step and the warning', JSON.stringify(ls));
    check(!/terminat/i.test(JSON.stringify(k)), 'and never says terminated');
    const pv = await req('GET', `/offboarding/preview?userId=${member.id}&businessId=${A.id}`, { s: S.owner });
    check(pv.status === 200, 'the preview answers', msg(pv));
  }

  section('0.230: the paths that narrow access stage the same');
  {
    const SA = await up(await login(admin.email));
    const SO = await up(await login(owner.email));
    const stagedAs = async (d, trigger, who) => {
      const n = await node(d.id);
      const row = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resourceId: d.id }, orderBy: { createdAt: 'desc' } });
      check(!!n.pendingPassword && row?.metadata?.source === 'access_revoked' && row.metadata.trigger === trigger && row.metadata.subjectUserId === who.id,
        `${d.name.split('-')[1]}: staged, audited as ${trigger} for that person`, JSON.stringify(row?.metadata));
    };
    let r = await req('PATCH', `/users/${owner2.id}/level`, { s: SA, body: { level: 'BUSINESS_USER' } });
    check(r.status === 200, 'a Platform Admin demotes the second owner', msg(r));
    await stagedAs(D12, 'owner_demoted', owner2);
    check((await node(D13.id)).pendingPassword === null, 'D13 is not staged: as a Business User they still reach the company-wide computer');
    r = await req('PATCH', `/endpoints/${D14.id}/access-mode`, { s: SO, body: { accessMode: 'ASSIGNED_USERS' } });
    check(r.status === 200, 'the owner switches D14 to assigned users only', msg(r));
    await stagedAs(D14, 'access_mode_restricted', member3);
    r = await req('PATCH', `/users/${member4.id}/capabilities`, { s: SO, body: { capabilities: ['computers:view'] } });
    check(r.status === 200, 'the owner takes Remote connect from member4', msg(r));
    await stagedAs(D15, 'capabilities_narrowed', member4);
    r = await req('DELETE', `/technicians/groups/${grp3.id}`, { s: SA });
    check(r.status === 200, 'a Platform Admin deletes tech3\'s group', msg(r));
    await stagedAs(D16, 'group_deleted', tech3);
    const k = await prisma.offboardingCase.findFirst({ where: { subjectUserId: owner2.id, customerId: A.id }, orderBy: { startedAt: 'desc' } });
    check(!!k && (k.steps)?.automatic?.trigger === 'owner_demoted', 'an automatic case is recorded for the demotion', JSON.stringify(k?.steps?.automatic));
  }

  section('An expired assignment stages the same (the expiry sweep, once a minute)');
  {
    const a2 = await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: A.id, userId: tech2.id, capabilities: caps, reason: 'e2e revrot expiry', expiresAt: new Date(Date.now() + 1500) } });
    let staged = false;
    for (let i = 0; i < 90 && !staged; i++) { await sleep(1000); staged = !!(await node(D11.id)).pendingPassword; }
    check(staged, 'D11 is staged after tech2\'s assignment expired');
    const row = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resourceId: D11.id }, orderBy: { createdAt: 'desc' } });
    check(row?.metadata?.trigger === 'assignment_expired' && row.actorId === null, '…audited as assignment_expired, by the system', JSON.stringify(row?.metadata));
    check(!!(await prisma.technicianAssignment.findUnique({ where: { id: a2.id } })).expiryAuditedAt, '…once (the expiry is claimed)');
  }
}

async function cleanup() {
  await allowAudit().catch(() => {});
  await prisma.offboardingCase.deleteMany({ where: { subjectUserId: { in: created.users } } });
  await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
  await prisma.technicianGroup.deleteMany({ where: { id: { in: created.groups } } });
  await prisma.computerAccess.deleteMany({ where: { endpointId: { in: created.endpoints } } });
  await prisma.connectionGrant.deleteMany({ where: { userId: { in: created.users } } });
  await prisma.launcherToken.deleteMany({ where: { userId: { in: created.users } } });
  await prisma.supportSession.deleteMany({ where: { endpointId: { in: created.endpoints } } });
  await prisma.msaManagedComputer.deleteMany({ where: { endpointId: { in: created.endpoints } } });
  await prisma.remoteAccessPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
  await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: created.endpoints } } });
  await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } });
  await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
  await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
  await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
  await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } });
  await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('cleanup users:', e.message));
}

try {
  await main();
} catch (e) {
  fail++; failures.push(String(e?.stack || e)); console.error(e);
  if (api?.log) console.error(api.log.slice(-3000));
} finally {
  if (api) api.kill('SIGTERM');
  await cleanup().catch((e) => console.error('cleanup:', e));
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
