#!/usr/bin/env node
/**
 * End-to-end proof of 0.151.1 (§144): a customer's Business Owner cannot take
 * over an account that holds authority outside that customer.
 *
 *   - adding a person by email refuses an existing account for anyone but a
 *     Platform Admin (409 ACCOUNT_EXISTS), so an MSP technician (no
 *     membership, assignments only) or a Platform Admin can no longer be
 *     attached to a customer and then reset;
 *   - a member of the owner's customer who also holds a technician
 *     assignment, a technician group or a platform permission cannot have
 *     their password, MFA, email, status or access reset by the owner
 *     (403 USER_HAS_OUTSIDE_ACCESS), and nothing about them changes;
 *   - the owner cannot suspend a technician's whole account through
 *     offboarding;
 *   - the owner still manages their own customer's ordinary members, and
 *     still adds a new person by email.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-account-takeover.mjs
 *
 * Port 4601 (4602–4603 reserved). INTEGRATION: the real API and database.
 * It removes everything it created when it finishes.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.ACCOUNT_TAKEOVER_API_PORT ?? 4601);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x);
const PW = 'takeover-e2e-password-123';
const NEW_PW = 'attacker-chosen-password-456';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(1)[0] % 200;
const freshIp = () => `203.0.113.${((blk + ipN++) % 250) + 1}`;

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', SECURITY_POLICY_SWEEP: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'),
};
delete env.APPROVAL_SIGNER_INTERNAL_URL;
let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function ui(method, p, s, body) {
  await sleep(60);
  const h = { 'x-forwarded-for': s.ip, cookie: s.cookie };
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code;
async function login(email) {
  const s = { ip: freshIp() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}

const created = { businesses: [], users: [], emails: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): customers A and B, A\'s owner, an MSP technician, a Platform Admin, and members of A with and without outside access');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ATO Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ATO Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => {
    const u = await prisma.user.create({ data: { email: `ato-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'ATO', lastName: tag, status: 'ACTIVE', ...extra } });
    created.users.push(u.id);
    return u;
  };
  const member = (u, b, role, capabilities = []) => prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
  const ownerA = await mkUser('owner-a'); await member(ownerA, A, roleOwner);
  const tech = await mkUser('tech');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: B.id, userId: tech.id, capabilities: ['computers:view', 'computers:connect'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view'] } });
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const dual = await mkUser('dual'); await member(dual, A, roleUser, ['computers:view']);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: B.id, userId: dual.id, capabilities: ['computers:view'], revokedAt: new Date() } });
  const perm = await mkUser('perm', { platformPermissions: ['technicians:manage'] }); await member(perm, A, roleUser, ['computers:view']);
  const plain = await mkUser('plain'); await member(plain, A, roleUser, ['computers:view']);
  const memberB = await mkUser('member-b'); await member(memberB, B, roleUser, ['computers:view']);
  check(true, 'fixtures created');

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const o = await login(ownerA.email);

  section('Adding a person by email refuses an existing account (C1, step 1)');
  for (const [label, u] of [['an MSP technician', tech], ['a Platform Admin', admin], ['a member of another customer', memberB]]) {
    const r = await ui('POST', `/businesses/${A.id}/users`, o, { email: u.email, level: 'BUSINESS_USER' });
    check(r.status === 409 && code(r) === 'ACCOUNT_EXISTS', `${label}: 409 ACCOUNT_EXISTS`, msg(r));
  }
  check(await prisma.membership.count({ where: { userId: { in: [tech.id, admin.id] } } }) === 0, 'neither the technician nor the Platform Admin became a member');
  {
    const email = `ato-new-${sfx}@test.invalid`;
    const r = await ui('POST', `/businesses/${A.id}/users`, o, { email, level: 'BUSINESS_USER' });
    check(r.status === 201 || r.status === 200, 'a new person is still added by email', msg(r));
    const u = await prisma.user.findUnique({ where: { email } });
    if (u) created.users.push(u.id);
    created.emails.push(email);
  }

  section('A member with outside access cannot be reset by the owner (C1, step 2)');
  for (const [label, u] of [['a member with a technician assignment (even revoked)', dual], ['a member with a platform permission', perm]]) {
    const before = await prisma.user.findUnique({ where: { id: u.id } });
    const attempts = [
      ['reset password', await ui('POST', `/users/${u.id}/reset-password`, o, { password: NEW_PW })],
      ['reset MFA', await ui('POST', `/users/${u.id}/mfa/reset`, o)],
      ['change email', await ui('PATCH', `/users/${u.id}`, o, { email: `attacker-${sfx}@test.invalid` })],
      ['reset access', await ui('POST', `/businesses/${A.id}/users/${u.id}/reset-access`, o)],
      ['suspend', await ui('PATCH', `/users/${u.id}/suspend`, o)],
      ['remove', await ui('DELETE', `/users/${u.id}`, o)],
    ];
    for (const [what, r] of attempts) check(r.status === 403 && code(r) === 'USER_HAS_OUTSIDE_ACCESS', `${label}: ${what} is 403 USER_HAS_OUTSIDE_ACCESS`, msg(r));
    const after = await prisma.user.findUnique({ where: { id: u.id } });
    check(after.passwordHash === before.passwordHash && after.email === before.email && after.status === before.status, `${label}: password, email and status unchanged`);
    check(await prisma.membership.count({ where: { userId: u.id, customerId: A.id } }) === 1, `${label}: still a member`);
  }

  section('Offboarding cannot suspend a technician\'s whole account (M1)');
  {
    const p = await ui('GET', `/offboarding/preview?userId=${tech.id}&businessId=${A.id}`, o);
    check(p.status === 200 && p.body?.data?.canSuspendAccount === false, 'the preview says the owner cannot suspend the technician', msg(p));
    const r = await ui('POST', '/offboarding', o, { userId: tech.id, businessId: A.id, suspendAccount: true });
    check(r.status >= 400 && r.status < 500, 'suspending the technician\'s account is refused', msg(r));
    const t = await prisma.user.findUnique({ where: { id: tech.id } });
    check(t.status === 'ACTIVE', 'the technician is still active');
    check(await prisma.technicianAssignment.count({ where: { userId: tech.id, customerId: B.id, revokedAt: null } }) === 1, 'the technician keeps their other customer\'s assignment');
  }

  section('The owner still manages an ordinary member of their own customer');
  {
    let r = await ui('POST', `/users/${plain.id}/reset-password`, o, { password: NEW_PW });
    check(r.status === 200 || r.status === 201, 'reset an ordinary member\'s password', msg(r));
    r = await ui('PATCH', `/users/${plain.id}/suspend`, o);
    check(r.status === 200, 'suspend an ordinary member', msg(r));
    r = await ui('PATCH', `/users/${plain.id}/activate`, o);
    check(r.status === 200, 'activate them again', msg(r));
  }
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.users;
    await prisma.invitation.deleteMany({ where: { email: { in: created.emails } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (ids.length) await prisma.user.deleteMany({ where: { id: { in: ids } } });
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
