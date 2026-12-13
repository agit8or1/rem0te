#!/usr/bin/env node
/**
 * End-to-end proof of 0.183 (§173), the 2026-12-10 security review: the
 * account-takeover fix (C1) and the authorization findings (M1–M5, L1–L5),
 * each as the attack refused and the legitimate use still working.
 *
 *   C1  A Business Owner cannot attach an existing account to their customer
 *       (409 ACCOUNT_EXISTS; a Platform Admin can), and cannot reset the
 *       password, two-factor or access, change the email, suspend, change
 *       capabilities or remove a member whose account holds authority
 *       outside the customer (a technician assignment in any state, another
 *       membership): 403 PERSON_HAS_OUTSIDE_AUTHORITY, nothing changed. On a
 *       plain member it works, after a confirmation (permissions.change).
 *  M1  Offboarding: such a member may be offboarded from the customer but the
 *       account is never suspended by the owner; a technician whose only
 *       assignment into the customer is revoked or pending is not the
 *       customer's to offboard (404).
 *  M2  GET /businesses/:id lists only the computers the reader can see.
 *  M3  Notes: per computer through the grant, and an MSP-internal note is
 *       not a Business User's to read.
 *  M4  Session history: a technician sees colleagues' sessions only at
 *       computers a grant carrying history gives them.
 *  M5  Automation schedules: no read without View devices; the detail names
 *       only computers the reader can see.
 *  L1  A note is written on a computer only through a grant carrying Edit on it.
 *  L2  A maintenance exception names only devices the requester can see.
 *  L3  A site's computers are the visible ones.
 *  L4  The support-request queue: a technician sees requests at computers a
 *       grant carrying support:requests gives them, and unattached ones.
 *  L5  Five wrong authenticator codes lock sign-in, and the lock survives an
 *       API restart (MfaLockout).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-audit-0183.mjs
 *
 * Port 4581 (the API; 4582–4589 reserved). INTEGRATION, not Windows: the
 * computers are rows.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { authenticator } from './lib/test-authenticator.mjs';
import { freshTotp } from './lib/totp-fresh.mjs';
import { spawn } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.AUDIT183_API_PORT ?? 4581);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'Audit-0183-e2e-Password-123';
const ENC = randomBytes(32);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);
const hex32 = () => randomBytes(16).toString('hex');
const encrypt = (text) => {
  const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', ENC, iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${enc.toString('hex')}`;
};

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: ENC.toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
  AUTOMATION_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RETENTION_SWEEP: 'off',
};
delete env.APPROVAL_SIGNER_URL;
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, business, body } = {}) {
  await sleep(20);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await fetch(`${BASE}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: J({ password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { ip: s.ip, cookie: `${s.cookie}; step_up=${m[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const outside = (r) => r.status === 403 && code(r) === 'PERSON_HAS_OUTSIDE_AUTHORITY';
const ok = (r) => r.status === 200 || r.status === 201;
const created = { businesses: [], users: [], endpoints: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  await confirmEverythingAsks(prisma);

  section('Fixtures (synthetic): two customers, an owner, members, technicians, computers');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AU Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AU Birch ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `au-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'AU', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, { capabilities: ['computers:view'] });
  const userNoView = await mkUser('user-noview', A, roleUser, { capabilities: [] });
  const techB = await mkUser('tech-b', null, null);             // technician for B, not a member anywhere
  const techMember = await mkUser('tech-member', A, roleUser);  // member of A AND technician for B
  const revokedMember = await mkUser('revoked-member', A, roleUser); // member of A with only a revoked assignment on B
  const techPending = await mkUser('tech-pending', null, null); // only a pending assignment into A
  const techS = await mkUser('tech-split', null, null);         // split grants on A
  const mfaUser = await mkUser('mfa', A, roleUser, { capabilities: ['computers:view'] });
  // The 0.151.1 hotfix's fixtures (e2e-account-takeover.mjs, carried forward here): a member of another
  // customer only, a member of A holding a platform permission, and a plain member to suspend and activate.
  const memberB = await mkUser('member-b', B, roleUser, { capabilities: ['computers:view'] });
  const permMember = await mkUser('perm-member', A, roleUser, { capabilities: ['computers:view'] });
  await prisma.user.update({ where: { id: permMember.id }, data: { platformPermissions: ['technicians:manage'] } });
  const plainA = await mkUser('plain-a', A, roleUser, { capabilities: ['computers:view'] });
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `AU Site ${sfx}` } });
  const mkEp = async (hostname, { customer = A, accessMode = 'ASSIGNED_USERS' } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, siteId: customer.id === A.id ? site.id : null, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode, lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const X = await mkEp(`AU-X-${sfx}`);                              // techS: view + edit + history + requests
  const Y = await mkEp(`AU-Y-${sfx}`);                              // techS: view only
  const W = await mkEp(`AU-WIDE-${sfx}`, { accessMode: 'COMPANY_WIDE' });
  const Z = await mkEp(`AU-BIRCH-${sfx}`, { customer: B });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: B.id, userId: techB.id, capabilities: ['computers:view'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: B.id, userId: techMember.id, capabilities: ['computers:view'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: B.id, userId: revokedMember.id, capabilities: ['computers:view'], revokedAt: new Date() } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techPending.id, capabilities: ['computers:view'], approvalStatus: 'PENDING' } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techS.id, capabilities: ['computers:view', 'computers:edit', 'support:sessions_view', 'support:history_view', 'support:requests'], endpointIds: [X.id] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techS.id, capabilities: ['computers:view'], endpointIds: [Y.id] } });
  const totp = authenticator.generateSecret();
  await prisma.userMfaMethod.create({ data: { userId: mfaUser.id, type: 'TOTP', isActive: true, totpSecret: encrypt(totp) } });
  check(true, 'fixtures written');

  await startApi();
  const S = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), userA: await login(userA.email),
    userNoView: await login(userNoView.email), techS: await login(techS.email),
  };
  S.ownerUp = await stepUp(S.ownerA);
  S.adminUp = await stepUp(S.admin);

  // ── C1 ─────────────────────────────────────────────────────────────────────
  section('C1: a Business Owner cannot attach an existing account to their customer');
  let r = await req('POST', `/businesses/${A.id}/users`, { s: S.ownerUp, body: { email: techB.email, level: 'BUSINESS_USER' } });
  check(r.status === 409 && code(r) === 'ACCOUNT_EXISTS', 'owner adds a technician\'s email: 409 ACCOUNT_EXISTS', msg(r));
  check(!(await prisma.membership.findFirst({ where: { userId: techB.id, customerId: A.id } })), 'no membership was created');
  r = await req('POST', `/businesses/${A.id}/users`, { s: S.ownerUp, body: { email: admin.email, level: 'BUSINESS_USER' } });
  check(r.status === 409 && code(r) === 'ACCOUNT_EXISTS', 'owner adds a Platform Admin\'s email: 409 ACCOUNT_EXISTS', msg(r));
  r = await req('POST', `/businesses/${A.id}/users`, { s: S.ownerUp, body: { email: `au-new-${sfx}@test.invalid`, level: 'BUSINESS_USER' } });
  check(ok(r), 'owner invites a new email: still works', msg(r));
  const fresh = await prisma.user.findUnique({ where: { email: `au-new-${sfx}@test.invalid` } });
  if (fresh) created.users.push(fresh.id);
  r = await req('POST', `/businesses/${A.id}/users`, { s: S.adminUp, body: { email: techB.email, level: 'BUSINESS_USER' } });
  check(ok(r) && !!(await prisma.membership.findFirst({ where: { userId: techB.id, customerId: A.id } })), 'a Platform Admin attaches the existing account: works', msg(r));

  section('C1: an owner cannot take over a member who holds authority elsewhere (the already-a-member variant)');
  const before = (await prisma.user.findUnique({ where: { id: techMember.id } })).passwordHash;
  for (const [label, who] of [['a live technician assignment on another customer', techMember], ['only a revoked assignment', revokedMember], ['an account a Platform Admin attached', techB]]) {
    r = await req('POST', `/users/${who.id}/reset-password`, { s: S.ownerUp, body: { password: 'attacker-chosen-pass-1' } });
    check(outside(r), `reset-password on a member with ${label}: 403 PERSON_HAS_OUTSIDE_AUTHORITY`, msg(r));
  }
  check((await prisma.user.findUnique({ where: { id: techMember.id } })).passwordHash === before, 'the password is unchanged');
  for (const [m, p, body] of [
    ['POST', `/users/${techMember.id}/mfa/reset`, undefined],
    ['PATCH', `/users/${techMember.id}`, { email: `au-attacker-${sfx}@test.invalid` }],
    ['PATCH', `/users/${techMember.id}/suspend`, undefined],
    ['PATCH', `/users/${techMember.id}/capabilities`, { capabilities: ['computers:view'] }],
    ['POST', `/businesses/${A.id}/users/${techMember.id}/reset-access`, undefined],
    ['DELETE', `/users/${techMember.id}`, undefined],
  ]) {
    r = await req(m, p, { s: S.ownerUp, body });
    check(outside(r), `${m} ${p.replace(techMember.id, ':member').replace(A.id, ':A')}: 403 PERSON_HAS_OUTSIDE_AUTHORITY`, msg(r));
  }
  const tm = await prisma.user.findUnique({ where: { id: techMember.id } });
  check(tm.status === 'ACTIVE' && tm.email === techMember.email, 'the account is still active with its own email');
  r = await req('POST', `/users/${techMember.id}/reset-password`, { s: S.adminUp, body: { password: 'Admin-chosen-pass-123' } });
  check(ok(r), 'a Platform Admin may still reset it', msg(r));

  // The 0.151.1 hotfix's assertions (e2e-account-takeover.mjs), kept when 0.183's fix superseded its code.
  section('C1 (0.151.1 hotfix assertions): every existing account, every manage route, nothing changes');
  r = await req('POST', `/businesses/${A.id}/users`, { s: S.ownerUp, body: { email: memberB.email, level: 'BUSINESS_USER' } });
  check(r.status === 409 && code(r) === 'ACCOUNT_EXISTS', 'owner adds a member of another customer\'s email: 409 ACCOUNT_EXISTS', msg(r));
  check(!(await prisma.membership.findFirst({ where: { userId: { in: [memberB.id, admin.id] }, customerId: A.id } })), 'neither the other customer\'s member nor the Platform Admin became a member of A');
  for (const [label, who] of [['a member with only a revoked assignment elsewhere', revokedMember], ['a member with a platform permission', permMember]]) {
    const before = await prisma.user.findUnique({ where: { id: who.id } });
    for (const [m, p, body] of [
      ['POST', `/users/${who.id}/reset-password`, { password: 'attacker-chosen-pass-1' }],
      ['POST', `/users/${who.id}/mfa/reset`, undefined],
      ['PATCH', `/users/${who.id}`, { email: `au-attacker2-${sfx}@test.invalid` }],
      ['POST', `/businesses/${A.id}/users/${who.id}/reset-access`, undefined],
      ['PATCH', `/users/${who.id}/suspend`, undefined],
      ['DELETE', `/users/${who.id}`, undefined],
    ]) {
      r = await req(m, p, { s: S.ownerUp, body });
      check(outside(r), `${label}: ${m} ${p.replace(who.id, ':member').replace(A.id, ':A')} is 403 PERSON_HAS_OUTSIDE_AUTHORITY`, msg(r));
    }
    const after = await prisma.user.findUnique({ where: { id: who.id } });
    check(after.passwordHash === before.passwordHash && after.email === before.email && after.status === before.status, `${label}: password, email and status unchanged`);
    check(!!(await prisma.membership.findFirst({ where: { userId: who.id, customerId: A.id } })), `${label}: still a member of A`);
  }
  check(!!(await prisma.membership.findFirst({ where: { userId: techMember.id, customerId: A.id } })), 'the member who is a technician elsewhere: still a member of A');
  r = await req('PATCH', `/users/${plainA.id}/suspend`, { s: S.ownerUp });
  check(r.status === 200, 'the owner still suspends an ordinary member of their own customer', msg(r));
  r = await req('PATCH', `/users/${plainA.id}/activate`, { s: S.ownerUp });
  check(r.status === 200, '…and activates them again', msg(r));

  section('C1: on a plain member it works, after a confirmation');
  r = await req('POST', `/users/${userA.id}/reset-password`, { s: S.ownerA, body: { password: 'owner-chosen-pass-123' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'reset-password without a fresh confirmation: STEP_UP_REQUIRED', msg(r));
  r = await req('PATCH', `/users/${userA.id}`, { s: S.ownerA, body: { email: `au-user-a2-${sfx}@test.invalid` } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'changing another person\'s email without a confirmation: STEP_UP_REQUIRED', msg(r));
  r = await req('PATCH', `/users/${userA.id}`, { s: S.ownerA, body: { jobTitle: 'Front desk' } });
  check(ok(r), 'changing another person\'s job title asks nothing', msg(r));
  r = await req('POST', `/users/${userA.id}/reset-password`, { s: S.ownerUp, body: { password: PW } });
  check(ok(r), 'reset-password on a plain member with a confirmation: works', msg(r));
  // A reset ends the person's sessions: they sign in again.
  S.userA = await login(userA.email);

  // ── M1 ─────────────────────────────────────────────────────────────────────
  section('M1: offboarding never suspends an account that is not only this customer\'s');
  r = await req('GET', `/offboarding/preview?userId=${techMember.id}&businessId=${A.id}`, { s: S.ownerUp });
  check(r.status === 200 && r.data?.canSuspendAccount === false, 'preview for a member who is also a technician elsewhere: canSuspendAccount false', msg(r));
  r = await req('GET', `/offboarding/preview?userId=${revokedMember.id}&businessId=${A.id}`, { s: S.ownerUp });
  check(r.status === 200 && r.data?.canSuspendAccount === false, 'preview for a member with only a revoked assignment elsewhere: canSuspendAccount false', msg(r));
  r = await req('POST', '/offboarding', { s: S.ownerUp, body: { userId: techMember.id, businessId: A.id, suspendAccount: true } });
  check(r.status >= 400 && r.status < 500 && (await prisma.user.findUnique({ where: { id: techMember.id } })).status === 'ACTIVE', `offboarding with suspension: refused (${r.status}), the account still active`, msg(r));
  check(await prisma.technicianAssignment.count({ where: { userId: techMember.id, customerId: B.id, revokedAt: null } }) === 1, 'the technician keeps their other customer\'s assignment (0.151.1)');
  r = await req('GET', `/offboarding/preview?userId=${userNoView.id}&businessId=${A.id}`, { s: S.ownerUp });
  check(r.status === 200 && r.data?.canSuspendAccount === true, 'preview for a plain member: canSuspendAccount true', msg(r));
  r = await req('GET', `/offboarding/preview?userId=${techPending.id}&businessId=${A.id}`, { s: S.ownerUp });
  check(r.status === 404, 'a technician with only a pending assignment into the customer: 404, not this customer\'s to offboard', msg(r));
  r = await req('GET', `/offboarding/preview?userId=${techS.id}&businessId=${A.id}`, { s: S.ownerUp });
  check(r.status === 200 && r.data?.canSuspendAccount === false, 'a technician with an active assignment: previewable, never suspendable by the owner', msg(r));

  // ── M2, L3 ─────────────────────────────────────────────────────────────────
  section('M2 / L3: a customer\'s and a site\'s computers are the visible ones');
  const names = (list) => (list ?? []).map((e) => e.hostname);
  r = await req('GET', `/businesses/${A.id}`, { s: S.userA });
  check(r.status === 200 && names(r.data?.endpoints).includes(W.hostname) && !names(r.data?.endpoints).includes(X.hostname) && !names(r.data?.endpoints).includes(Y.hostname),
    'a Business User without grants sees the company-wide computer only', J(names(r.data?.endpoints)));
  check(!J(r.data?.endpoints ?? []).includes('passwordHash') && !('rustdeskPassword' in (r.data?.endpoints?.[0] ?? {})), 'the rows carry only the listed fields');
  r = await req('GET', `/businesses/${A.id}`, { s: S.ownerA });
  check(r.status === 200 && [W, X, Y].every((e) => names(r.data?.endpoints).includes(e.hostname)), 'the owner sees all three', J(names(r.data?.endpoints)));
  r = await req('GET', `/sites/${site.id}`, { s: S.userA });
  const siteEps = (r.data?.endpoints ?? []).map((e) => e.name);
  check(r.status === 200 && siteEps.includes(W.hostname) && !siteEps.includes(X.hostname), 'the site: the same rule', J(siteEps));
  r = await req('GET', `/sites/${site.id}`, { s: S.ownerA });
  check(r.status === 200 && (r.data?.endpoints ?? []).length === 3, 'the site for the owner: all three', J(names(r.data?.endpoints)));

  // ── M3, L1 ─────────────────────────────────────────────────────────────────
  section('M3 / L1: notes through the grant, and internal notes stay internal');
  const nInternal = await prisma.note.create({ data: { tenantId: tenant.id, authorId: techS.id, endpointId: W.id, customerId: A.id, content: `internal ${sfx}`, visibility: 'INTERNAL' } });
  const nShared = await prisma.note.create({ data: { tenantId: tenant.id, authorId: techS.id, endpointId: W.id, customerId: A.id, content: `shared ${sfx}`, visibility: 'CUSTOMER_VISIBLE' } });
  const nOwner = await prisma.note.create({ data: { tenantId: tenant.id, authorId: ownerA.id, endpointId: W.id, customerId: A.id, content: `owner ${sfx}`, visibility: 'INTERNAL' } });
  const nY = await prisma.note.create({ data: { tenantId: tenant.id, authorId: ownerA.id, endpointId: Y.id, customerId: A.id, content: `on Y ${sfx}`, visibility: 'INTERNAL' } });
  const ids = (x) => (x?.body?.data ?? []).map((n) => n.id);
  r = await req('GET', `/notes?endpointId=${W.id}`, { s: S.userA });
  check(r.status === 200 && ids(r).includes(nShared.id) && ids(r).includes(nOwner.id) && !ids(r).includes(nInternal.id), 'a Business User: the shared note and a colleague\'s, never the MSP\'s internal note', J(ids(r)));
  r = await req('GET', `/notes?businessId=${A.id}`, { s: S.userA });
  check(r.status === 200 && !ids(r).includes(nInternal.id) && !ids(r).includes(nY.id), 'by customer: no internal MSP note, nothing on a computer they cannot see', J(ids(r)));
  r = await req('GET', `/notes?endpointId=${W.id}`, { s: S.ownerA });
  check(r.status === 200 && !ids(r).includes(nInternal.id) && ids(r).includes(nShared.id), 'the owner: the same rule for MSP-internal notes', J(ids(r)));
  r = await req('GET', `/notes?businessId=${A.id}`, { s: S.techS, business: A.id });
  check(r.status === 200 && ids(r).includes(nY.id) && ids(r).includes(nInternal.id) === false, 'the technician by customer: notes on computers a grant shows (Y, not the company-wide one outside every grant)', J(ids(r)));
  r = await req('POST', '/notes', { s: S.techS, business: A.id, body: { endpointId: Y.id, content: `tech on Y ${sfx}` } });
  check(r.status === 404, 'L1: the technician writes on Y (edit comes from the grant on X only): 404', msg(r));
  r = await req('POST', '/notes', { s: S.techS, business: A.id, body: { endpointId: X.id, content: `tech on X ${sfx}` } });
  check(ok(r), 'L1: on X, where the same grant carries Edit: works', msg(r));

  // ── M4 ─────────────────────────────────────────────────────────────────────
  section('M4: session history through the grant');
  const sesX = await prisma.supportSession.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: X.id, technicianId: ownerA.id, status: 'SESSION_COMPLETED' } });
  const sesY = await prisma.supportSession.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: Y.id, technicianId: ownerA.id, status: 'SESSION_COMPLETED' } });
  r = await req('GET', '/sessions?limit=100', { s: S.techS, business: A.id });
  const sids = (r.data?.sessions ?? r.data?.data ?? r.data?.items ?? []).map((x) => x.id);
  check(r.status === 200 && sids.includes(sesX.id) && !sids.includes(sesY.id), 'the technician sees a colleague\'s session at X (history on X) and not at Y', msg(r));
  r = await req('GET', `/sessions/${sesY.id}`, { s: S.techS, business: A.id });
  check(r.status === 404 || r.status === 403, `the session at Y by id: refused (${r.status})`, msg(r));

  // ── M5 ─────────────────────────────────────────────────────────────────────
  section('M5: automation schedules');
  const polId = hex32();
  const doc = { businessId: A.id, businessName: A.name, task: { kind: 'script', params: { parameters: {}, timeoutMinutes: 5 }, script: { name: 'Fixture', version: 1, contentSha256: 'a'.repeat(64) } },
    // A group schedule: its runs' computers are the members at each run, so a
    // run can name computers this reader cannot see.
    targets: { kind: 'group', groupId: `c${hex32().slice(0, 24)}`, groupName: 'Fixture group', maxTargets: 10 },
    recurrence: { kind: 'hourly', everyHours: 1, minute: 0, windowMinutes: 30, timezone: 'UTC' }, offline: { mode: 'run_when_online' }, maxRunsPerOccurrence: 1, expiry: 'never',
    createdBy: { userId: ownerA.id, name: 'Owner' }, reason: 'fixture schedule' };
  await prisma.automationPolicy.create({ data: { id: polId, tenantId: tenant.id, customerId: A.id, name: `AU schedule ${sfx}`, taskKind: 'script', document: doc, digest: hex32() + hex32(), approvalUrl: 'https://approver.example.com/x', createdById: ownerA.id, status: 'ACTIVE',
    lastProposal: { at: new Date().toISOString(), ok: false, code: 'no_targets', message: `No computer can run it now: ${Y.hostname} — offline`, occurrence: 'x' } } });
  const jobId = hex32();
  await prisma.actionJob.create({ data: {
    id: jobId, tenantId: tenant.id, customerId: A.id, endpointId: W.id, actionId: 'windows.script.run', actionVersion: 1, params: {}, reason: `fixture ${sfx}`,
    origin: 'technician', via: 'portal', requestedById: ownerA.id, status: 'SUCCEEDED', risk: 'high', approvalsRequired: 1, customerSignoff: false,
    notBefore: new Date(Date.now() - 3600e3), notAfter: new Date(Date.now() + 3600e3), plan: {}, digest: hex32(), approvalUrl: 'https://approve.example.com/x',
    targets: { create: [{ endpointId: W.id, status: 'SUCCEEDED' }, { endpointId: Y.id, status: 'FAILED' }] },
  } });
  await prisma.automationOccurrence.create({ data: { policyId: polId, customerId: A.id, occurrenceKey: new Date().toISOString(), attempt: 1, jobId, ok: true, code: 'proposed', message: 'Signed for 2 device(s).', targets: 2,
    skipped: [{ endpointId: Y.id, computer: Y.hostname, why: 'offline' }] } });
  r = await req('GET', `/automation/schedules/${polId}`, { s: S.userNoView });
  check(r.status === 404, 'a member without View devices: the schedule is 404', msg(r));
  r = await req('GET', '/automation/schedules', { s: S.userNoView });
  check(r.status === 403 || r.status === 404, `…and the list is refused (${r.status})`, msg(r));
  r = await req('GET', `/automation/schedules/${polId}`, { s: S.userA });
  check(r.status === 200 && !r.text.includes(Y.hostname) && !r.text.includes(Y.id), 'a Business User with View devices: the detail never names the computer they cannot see', r.text.slice(0, 400));
  const plan = r.data?.occurrences?.[0]?.plans?.[0];
  check(plan?.computers?.length === 1 && plan.computers[0].endpointId === W.id && plan.hidden === 1 && (plan.skipped ?? []).length === 0, 'one visible result, one counted as hidden; the left-out computer not named', J({ plan, targetsHidden: r.data?.targetsHidden }));
  check(r.data?.occurrences?.[0]?.succeeded === 1 && r.data?.occurrences?.[0]?.failed === 1, 'the occurrence totals still count every computer', J(r.data?.occurrences?.[0]));
  r = await req('GET', `/automation/schedules/${polId}`, { s: S.ownerA });
  check(r.status === 200 && r.text.includes(Y.hostname) && r.data?.occurrences?.[0]?.plans?.[0]?.hidden === 0, 'the owner sees every computer', msg(r));
  const named = hex32();
  await prisma.automationPolicy.create({ data: { id: named, tenantId: tenant.id, customerId: A.id, name: `AU named ${sfx}`, taskKind: 'script', document: { ...doc, targets: { kind: 'computers', computers: [{ endpointId: W.id, hostname: W.hostname }, { endpointId: Y.id, hostname: Y.hostname }] } }, digest: hex32() + hex32(), approvalUrl: 'https://approver.example.com/x', createdById: ownerA.id, status: 'ACTIVE' } });
  r = await req('GET', `/automation/schedules/${named}`, { s: S.userA });
  check(r.status === 404, 'a schedule naming a computer the reader cannot see: 404 (the rule before 0.183)', msg(r));
  r = await req('GET', `/automation/schedules/${named}`, { s: S.ownerA });
  check(r.status === 200 && r.data?.targetsHidden === 0 && r.data?.document?.targets?.computers?.length === 2, 'the owner: both named computers, none hidden', msg(r));

  // ── L2 ─────────────────────────────────────────────────────────────────────
  section('L2: a maintenance exception names only visible devices');
  const exp = new Date(Date.now() + 86400e3).toISOString();
  r = await req('POST', '/security-controls/maintenance-exceptions', { s: S.ownerUp, body: { identity: `user:${ownerA.id}`, endpointIds: [Z.id], kinds: ['LAUNCH'], reason: 'fixture exception', expiresAt: exp } });
  check(r.status === 400 && /Unknown device/.test(r.text), 'the owner of A names Birch\'s computer: 400 "Unknown device", as for one that does not exist', msg(r));
  r = await req('POST', '/security-controls/maintenance-exceptions', { s: S.ownerUp, body: { identity: `user:${ownerA.id}`, endpointIds: [`c${hex32().slice(0, 24)}`], kinds: ['LAUNCH'], reason: 'fixture exception', expiresAt: exp } });
  check(r.status === 400 && /Unknown device/.test(r.text), 'a made-up id: the same answer', msg(r));
  r = await req('POST', '/security-controls/maintenance-exceptions', { s: S.ownerUp, body: { identity: `user:${ownerA.id}`, endpointIds: [X.id], kinds: ['LAUNCH'], reason: 'fixture exception', expiresAt: exp } });
  check(ok(r), 'its own computer: accepted', msg(r));

  // ── L4 ─────────────────────────────────────────────────────────────────────
  section('L4: the support-request queue through the grant');
  const sha = (b) => createHash('sha256').update(b).digest('hex');
  const mkSr = (endpointId) => prisma.supportRequest.create({ data: { tenantId: tenant.id, customerId: A.id, origin: 'PORTAL', endpointId, description: `help ${sfx}`, statusTokenHash: sha(randomBytes(16)), statusExpiresAt: new Date(Date.now() + 86400e3) } });
  const srX = await mkSr(X.id), srY = await mkSr(Y.id), srNone = await mkSr(null);
  r = await req('GET', '/support-requests', { s: S.techS, business: A.id });
  const rids = J(r.data ?? []);
  check(r.status === 200 && rids.includes(srX.id) && rids.includes(srNone.id) && !rids.includes(srY.id), 'the technician sees X\'s and the unattached request, not Y\'s', msg(r));
  r = await req('GET', '/support-requests', { s: S.ownerA });
  check(r.status === 200 && [srX, srY, srNone].every((x) => J(r.data ?? []).includes(x.id)), 'the owner sees all three', msg(r));

  // ── L5 ─────────────────────────────────────────────────────────────────────
  section('L5: the authenticator lockout is in the database and survives a restart');
  const partial = async () => {
    const r0 = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email: mfaUser.email, password: PW }) });
    const m = (r0.headers.get('set-cookie') ?? '').match(/partial_token=([^;]+)/);
    return m?.[1];
  };
  const verify = async (pt, c) => {
    const r0 = await fetch(`${BASE}/auth/mfa/verify`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), cookie: `partial_token=${pt}` }, body: J({ code: c }) });
    return r0.status;
  };
  const wrong = String((Number(authenticator.generate(totp)) + 500000) % 1000000).padStart(6, '0');
  for (let i = 0; i < 5; i++) await verify(await partial(), wrong);
  const row = await prisma.mfaLockout.findUnique({ where: { userId_kind: { userId: mfaUser.id, kind: 'totp' } } });
  check(row && row.count >= 5 && row.until > new Date(), 'five wrong codes: a MfaLockout row, locked', J(row));
  await stopApi(); await startApi();
  const st = await verify(await partial(), authenticator.generate(totp));
  check(st !== 200, `after a restart the right code is still refused (${st})`);
  await prisma.mfaLockout.deleteMany({ where: { userId: mfaUser.id } });
  const pt2 = await partial();
  const st2 = await verify(pt2, await freshTotp(authenticator, totp));
  check(st2 === 200, `with the lock gone the right code signs in (${st2})`);
}

try { await all(); }
catch (e) { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); }
finally {
  await stopApi();
  try {
    if (created.endpoints.length) {
      const where = { endpointId: { in: created.endpoints } };
      await prisma.note.deleteMany({ where: { OR: [where, { authorId: { in: created.users } }] } });
      await prisma.supportRequest.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.supportSession.deleteMany({ where });
      await prisma.automationPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.maintenanceException.deleteMany({ where: { requestedById: { in: created.users } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    }
    if (created.users.length) {
      await prisma.technicianAssignment.deleteMany({ where: { userId: { in: created.users } } });
      await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
      await prisma.invitation.deleteMany({ where: { OR: [{ invitedById: { in: created.users } }, { email: { endsWith: `${sfx}@test.invalid` } }] } }).catch(() => undefined);
      await prisma.userMfaMethod.deleteMany({ where: { userId: { in: created.users } } });
      await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('cleanup users (audit references kept):', e.message.split('\n').pop()));
    }
    if (created.businesses.length) await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('cleanup customers:', e.message.split('\n').pop()));
  } catch (e) { console.error('cleanup:', e.message.split('\n').pop()); }
  await prisma.$disconnect();
}
console.log(`\nsecurity review 0.183: ${pass} passed, ${fail} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(fail ? 1 : 0);
