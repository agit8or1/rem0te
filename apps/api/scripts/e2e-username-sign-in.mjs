#!/usr/bin/env node
/**
 * Behavioural proof of 0.323's username sign-in (§342–§343,
 * `sec.username-sign-in`), the owner's request of 2026-12-30, against the
 * real API and a scratch database:
 *
 *   - a fresh install's first administrator is `admin` (the seed) and signs
 *     in with it; every account made without a name gets one from its email
 *     (migration 0410's trigger), collisions numbered;
 *   - sign-in by username, by email in the same field, by the old `email`
 *     field, in any case; an unknown username or email and a wrong password
 *     get the same answer and comparable time; the lockout is the account's,
 *     whichever name was typed; TOTP follows a username sign-in as before;
 *   - changing your own username takes your current password; a Platform
 *     Admin changes anyone's after a fresh confirmation (permissions.change),
 *     nobody else can; a taken name (any case), another account's email, a
 *     name outside the rule are refused; each change is audited
 *     USER_USERNAME_CHANGED; the old name stops working, the email keeps
 *     working;
 *   - the server-side `set-username` command: a dry run changes nothing, --yes
 *     changes and audits, a taken name is refused.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-username-sign-in.mjs
 *
 * Port 4998 (the API). INTEGRATION: the real API and database. It removes the
 * people, business and tenant it created (their audit rows stay, unlinked).
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { authenticator } from './lib/test-authenticator.mjs';
import { freshTotp } from './lib/totp-fresh.mjs';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { spawn, spawnSync } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.USERNAME_API_PORT ?? 4998);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const PW = 'Username-e2e-pw-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomInt(200);
const freshIp = () => `198.51.100.${((blk + ipN++) % 250) + 1}`;

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://scratch.example.com:3100',
};
delete env.APPROVAL_SIGNER_INTERNAL_URL;
let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, { cookie, body, ip } = {}) {
  const h = { 'x-forwarded-for': ip ?? freshIp() };
  if (cookie) h.cookie = cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code;
const said = (r) => String(r.body?.message ?? '');
/** The password step; `as` names the field (username, or the old `email`). */
async function login(id, password = PW, ip, as = 'username') {
  const r = await call('POST', '/auth/login', { body: { [as]: id, password }, ip });
  const at = r.setCookie.match(/access_token=([^;]+)/)?.[1];
  const pt = r.setCookie.match(/partial_token=([^;]+)/)?.[1];
  return { r, session: at ? `access_token=${at}` : null, enrol: pt ? `partial_token=${pt}` : null, raw: pt };
}
/** The session with a step-up proof (0.183: an owner's reset of another
 * person's password asks `permissions.change`, and this suite makes every
 * confirmation ask, so the resets below carry one). */
async function stepUp(cookie) {
  const r = await call('POST', '/auth/step-up', { cookie, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (!m) throw new Error(`step-up: ${msg(r)}`);
  return `${cookie}; step_up=${m[1]}`;
}
const sessionOf = (r) => { const at = r.setCookie.match(/access_token=([^;]+)/)?.[1]; return at ? `access_token=${at}` : null; };
/** A code for the current step, generated where it will survive the round trip (lib/totp-fresh.mjs, 0.190). */
const nextCode = (secret) => freshTotp(authenticator, secret);

const created = { users: [], businesses: [], tenants: [] };
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };
const audits = (resourceId, action) => prisma.activityLog.findMany({ where: { resourceId, action }, orderBy: { createdAt: 'asc' } });
const cli = (args) => spawnSync(process.execPath, [join(dist, 'cli', 'set-username.js'), ...args], { env: { ...process.env, DATABASE_URL: DB }, encoding: 'utf8' });

async function all() {
  section('A fresh install: the seed\'s first administrator is "admin"');
  const seedEmail = (process.env.SEED_ADMIN_EMAIL ?? '').toLowerCase();
  const admin = await prisma.user.findUnique({ where: { username: 'admin' }, select: { id: true, email: true, isPlatformAdmin: true } });
  check(!!admin && admin.isPlatformAdmin && (!seedEmail || admin.email === seedEmail), 'the account named admin is the seeded Platform Admin', J(admin));

  section('Fixtures (synthetic): a tenant, a business, its people and a Platform Admin');
  const T = await prisma.tenant.create({ data: { name: `UN ${sfx}`, slug: `username-${sfx}`, isActive: true } });
  created.tenants.push(T.id);
  await prisma.tenantSettings.create({ data: { tenantId: T.id, requireMfa: false } });
  const roleU = await prisma.role.create({ data: { tenantId: T.id, name: `Business User ${sfx}`, type: 'BUSINESS_USER' } });
  const M = await prisma.customer.create({ data: { tenantId: T.id, name: `Username Biz ${sfx}` } });
  created.businesses.push(M.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mk = async (email, member, extra = {}) => {
    const u = await prisma.user.create({ data: { email, passwordHash: hash, firstName: 'UN', lastName: email.split('@')[0], status: 'ACTIVE', ...extra } });
    created.users.push(u.id);
    if (member) await prisma.membership.create({ data: { userId: u.id, tenantId: T.id, customerId: M.id, roleId: roleU.id, capabilities: ['computers:view'] } });
    return u;
  };
  const A = await mk(`Alice.${sfx}@Example.com`.toLowerCase(), true);
  const Mal = await mk(`mallory-${sfx}@example.com`, true);
  const Bob = await mk(`bob-${sfx}@example.com`, true);
  const D1 = await mk(`dup${sfx}@a.example`, false);
  const D2 = await mk(`dup${sfx}@b.example`, false);
  const Odd = await mk(`o'n!${sfx}#x@odd.example`, false);
  const PA = await mk(`pat-${sfx}@example.com`, false, { isPlatformAdmin: true, username: `pat-${sfx}` });
  check(A.username === `alice.${sfx}` && Mal.username === `mallory-${sfx}`, 'an account made without a username gets its email\'s local part', `${A.username} ${Mal.username}`);
  check(D1.username === `dup${sfx}` && D2.username === `dup${sfx}2`, 'a collision takes the next number', `${D1.username} ${D2.username}`);
  check(Odd.username === `on${sfx}x`, 'characters outside the rule are dropped', Odd.username);
  check(PA.username === `pat-${sfx}`, 'a username given at creation is kept', PA.username);
  const bad = await prisma.user.create({ data: { email: `bad-${sfx}@example.com`, passwordHash: hash, firstName: 'x', lastName: 'x', username: 'Has Space' } }).then((u) => { created.users.push(u.id); return null; }, (e) => e);
  check(!!bad, 'the database refuses a stored username outside the rule (CHECK)', String(bad?.message ?? 'accepted').slice(0, 200));

  await confirmEverythingAsks(prisma);
  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();

  if (process.env.SEED_ADMIN_PASSWORD) {
    const s = await login('admin', process.env.SEED_ADMIN_PASSWORD);
    check(s.r.status === 200 && (!!s.session || s.r.data?.requiresMfa === true), 'the seeded administrator signs in as admin', msg(s.r));
  } else {
    console.log('  (SEED_ADMIN_PASSWORD not set: the seeded administrator\'s own sign-in is not tried)');
  }

  section('Sign in: by username, by email in the same field, by the old field, in any case');
  for (const [id, as, what] of [
    [A.username, 'username', 'the username'],
    [A.username.toUpperCase(), 'username', 'the username in capitals'],
    [A.email, 'username', 'the email, in the username field'],
    [A.email.toUpperCase(), 'username', 'the email in capitals'],
    [A.email, 'email', 'the email, in the old email field (scripts)'],
  ]) {
    const s = await login(id, PW, undefined, as);
    check(s.r.status === 200 && !!s.session && s.r.data?.user?.id === A.id && s.r.data?.user?.username === A.username, `${what}: a session for that account`, msg(s.r));
  }
  const none = await call('POST', '/auth/login', { body: { password: PW } });
  check(none.status === 400, 'neither field: 400, nothing looked up', msg(none));

  section('No enumeration: an unknown name, an unknown email and a wrong password answer alike');
  const wrong = await login(A.username, 'not-the-password-1');
  const unknownName = await login(`nobody-${sfx}`, 'not-the-password-1');
  const unknownEmail = await login(`nobody-${sfx}@example.com`, 'not-the-password-1');
  check([wrong, unknownName, unknownEmail].every((x) => x.r.status === 401 && said(x.r) === 'Invalid credentials'),
    'all three: 401 "Invalid credentials"', [wrong, unknownName, unknownEmail].map((x) => msg(x.r)).join(' | '));
  const same = (x) => J({ ...x.r.body, timestamp: undefined });
  check(same(unknownName) === same(wrong) && same(unknownEmail) === same(wrong), 'the same body, byte for byte (but its timestamp)', `${same(wrong)} vs ${same(unknownName)}`);
  await prisma.loginLockout.deleteMany({ where: { userId: A.id } });
  const time = async (id) => { const t0 = performance.now(); await login(id, 'not-the-password-1'); return performance.now() - t0; };
  const tw = [], tu = [];
  for (let i = 0; i < 4; i++) { tw.push(await time(Bob.username)); tu.push(await time(`ghost-${sfx}-${i}`)); await prisma.loginLockout.deleteMany({ where: { userId: Bob.id } }); }
  const ratio = median(tu) / median(tw);
  check(ratio > 0.5 && ratio < 2, `an unknown name costs about what a wrong password does (the argon2 work; median ${median(tu).toFixed(0)} ms vs ${median(tw).toFixed(0)} ms)`, `ratio ${ratio.toFixed(2)}`);
  const nf = await prisma.activityLog.findFirst({ where: { action: 'LOGIN_FAILURE', actorId: null, createdAt: { gte: new Date(Date.now() - 120_000) } }, orderBy: { createdAt: 'desc' } });
  check(nf?.metadata?.reason === 'user_not_found' && typeof nf?.metadata?.username === 'string' && !J(nf.metadata).includes('not-the-password'), 'the unknown attempt is audited with the name typed, never the password', J(nf?.metadata));

  section('The lockout is the account\'s, whichever name was typed');
  const cfg = await prisma.platformSecurityConfig.findFirst({ select: { maxLoginAttempts: true } });
  const max = cfg?.maxLoginAttempts ?? 5;
  if (max > 0) {
    for (let i = 0; i < max; i++) await login(i % 2 ? Mal.email : Mal.username.toUpperCase(), 'not-the-password-2');
    const locked = await login(Mal.email, PW);
    check(locked.r.status === 401 && /Too many failed sign-in attempts/.test(said(locked.r)) && !locked.session, `${max} failures by name and email lock the account; the right password by email is refused`, msg(locked.r));
    const locked2 = await login(Mal.username, PW);
    check(locked2.r.status === 401 && !locked2.session, '…and by username', msg(locked2.r));
    await prisma.loginLockout.deleteMany({ where: { userId: Mal.id } });
  } else check(false, 'the lockout is switched off in this database (maxLoginAttempts 0)', 'not proven');

  section('Two-factor follows a username sign-in as before');
  const b0 = await login(Bob.username);
  const setup = await call('POST', '/mfa/totp/setup', { cookie: b0.session });
  const secret = setup.data?.secret;
  const conf = await call('POST', '/mfa/totp/confirm', { cookie: b0.session, body: { code: await nextCode(secret) } });
  check(!!secret && conf.status < 300, 'Bob enrols an authenticator', msg(conf));
  // The enrolment code's step is spent; the sign-in's code is the next step's.
  const step = Math.floor(Date.now() / 30_000);
  while (Math.floor(Date.now() / 30_000) === step) await sleep(500);
  const b1 = await login(Bob.username.toUpperCase());
  check(b1.r.status === 200 && b1.r.data?.requiresMfa === true && !b1.session && !!b1.enrol, 'by username: the code step, a pre-MFA cookie, no session', msg(b1.r));
  const v = await call('POST', '/auth/mfa/verify', { cookie: b1.enrol, body: { code: await nextCode(secret) } });
  check(v.status === 200 && !!sessionOf(v), 'the code: a session', msg(v));
  const asSession = await call('GET', '/auth/me', { cookie: `access_token=${b1.raw}` });
  check(asSession.status === 401, 'the pre-MFA token is still no session', msg(asSession));

  section('Changing your own username takes your current password');
  const sa = (await login(A.username)).session;
  const me = await call('GET', '/auth/me', { cookie: sa });
  const prof = await call('GET', '/auth/profile', { cookie: sa });
  check(me.data?.username === A.username && prof.data?.username === A.username, '/auth/me and the profile show the username', `${me.data?.username} ${prof.data?.username}`);
  const newName = `Alice.New+${sfx}`;
  let r = await call('PATCH', '/auth/profile', { cookie: sa, body: { username: newName } });
  check(r.status === 400 && /current password/.test(said(r)), 'without the password: refused', msg(r));
  r = await call('PATCH', '/auth/profile', { cookie: sa, body: { username: newName, currentPassword: 'wrong-wrong-1' } });
  check(r.status === 400 && /current password/.test(said(r)), 'with a wrong password: refused', msg(r));
  for (const [name, what, code] of [
    [Mal.username, 'another account\'s username', 409], [Mal.username.toUpperCase(), 'the same in capitals (case-insensitive)', 409],
    [Mal.email, 'another account\'s email', 409], ['has space', 'a space', 400], ['ab', 'two characters', 400], ['x'.repeat(151), '151 characters', 400],
  ]) {
    r = await call('PATCH', '/auth/profile', { cookie: sa, body: { username: name, currentPassword: PW } });
    check(r.status === code && (code !== 409 || code === 409 && (r.body?.code === 'USERNAME_TAKEN' || r.body?.message?.code === 'USERNAME_TAKEN')), `${what}: ${code}`, msg(r));
  }
  check((await prisma.user.findUnique({ where: { id: A.id } })).username === A.username, 'nothing refused was written');
  r = await call('PATCH', '/auth/profile', { cookie: sa, body: { username: newName, currentPassword: PW } });
  const aNow = await prisma.user.findUnique({ where: { id: A.id } });
  check(r.status === 200 && aNow.username === newName.toLowerCase() && r.data?.username === newName.toLowerCase(), 'with the password: changed, stored lowercased', `${msg(r)} stored ${aNow.username}`);
  let au = await audits(A.id, 'USER_USERNAME_CHANGED');
  check(au.length === 1 && au[0].actorId === A.id && au[0].metadata?.self === true && au[0].metadata?.from === A.username && au[0].metadata?.to === aNow.username, 'audited USER_USERNAME_CHANGED (self, from, to)', J(au.map((x) => x.metadata)));
  check((await login(A.username)).r.status === 401, 'the old name no longer signs in');
  check(!!(await login(newName)).session && !!(await login(A.email)).session, 'the new name (as typed, any case) and the email do');
  r = await call('PATCH', '/auth/profile', { cookie: sa, body: { username: newName.toUpperCase(), firstName: 'UN' } });
  check(r.status === 200 && (await audits(A.id, 'USER_USERNAME_CHANGED')).length === 1, 'the same name in other capitals is no change: no password asked, nothing audited', msg(r));

  section('A Platform Admin sets anyone\'s username after a fresh confirmation; nobody else can');
  const sp = (await login(PA.username)).session;
  r = await call('PATCH', `/users/${Mal.id}/username`, { cookie: sp, body: { username: `mal-${sfx}` } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && (r.body?.action ?? r.body?.message?.action) === 'permissions.change', 'without a fresh confirmation: STEP_UP_REQUIRED (permissions.change)', msg(r));
  check((await prisma.user.findUnique({ where: { id: Mal.id } })).username === Mal.username, 'nothing written');
  const spu = await stepUp(sp);
  r = await call('PATCH', `/users/${Mal.id}/username`, { cookie: spu, body: { username: aNow.username.toUpperCase() } });
  check(r.status === 409 && code(r) === 'USERNAME_TAKEN', 'a taken name (other capitals): 409 USERNAME_TAKEN', msg(r));
  r = await call('PATCH', `/users/${Mal.id}/username`, { cookie: spu, body: { username: 'bad/name' } });
  check(r.status === 400, 'a name outside the rule: 400', msg(r));
  r = await call('PATCH', `/users/${Mal.id}/username`, { cookie: spu, body: { username: `Mal-${sfx}` } });
  const mNow = await prisma.user.findUnique({ where: { id: Mal.id } });
  check(r.status === 200 && mNow.username === `mal-${sfx}`, 'after it: changed, lowercased', msg(r));
  au = await audits(Mal.id, 'USER_USERNAME_CHANGED');
  check(au.length === 1 && au[0].actorId === PA.id && au[0].metadata?.byAdmin === true && au[0].metadata?.from === Mal.username && au[0].metadata?.to === `mal-${sfx}`, 'audited USER_USERNAME_CHANGED (by the admin, from, to)', J(au.map((x) => x.metadata)));
  check(!!(await login(`mal-${sfx}`)).session, 'Mallory signs in with the new name');
  const sm = await stepUp((await login(Mal.email)).session);
  r = await call('PATCH', `/users/${A.id}/username`, { cookie: sm, body: { username: `hijack-${sfx}` } });
  check(r.status === 403 && (await prisma.user.findUnique({ where: { id: A.id } })).username === aNow.username, 'a Business User, even confirmed, is refused and nothing changes', msg(r));
  const list = await call('GET', '/users', { cookie: spu });
  const row = (list.data ?? []).find((x) => x.user?.id === Mal.id);
  check(row?.user?.username === `mal-${sfx}`, 'the user list shows the username', J(row?.user));
  const admins = await call('GET', '/users/platform-admins', { cookie: spu });
  check((admins.data ?? []).some((x) => x.id === PA.id && x.username === PA.username), 'the Platform Admin list shows the username');

  section('On the server: set-username');
  const target = `cli-${sfx}`;
  let c = cli(['--email', Odd.email, '--username', target]);
  check(c.status === 0 && /Would change/.test(c.stdout) && (await prisma.user.findUnique({ where: { id: Odd.id } })).username === Odd.username, 'a dry run says what it would do and changes nothing', c.stdout + c.stderr);
  c = cli(['--email', Odd.email, '--username', aNow.username, '--yes']);
  check(c.status === 1 && /already taken/.test(c.stderr), 'a taken name is refused (exit 1)', c.stdout + c.stderr);
  c = cli(['--email', Odd.email, '--username', 'no way', '--yes']);
  check(c.status === 2, 'a name outside the rule is refused (exit 2)', c.stdout + c.stderr);
  c = cli(['--email', `nobody-${sfx}@example.com`, '--username', target, '--yes']);
  check(c.status === 1 && /No account/.test(c.stderr), 'an unknown email is refused (exit 1)', c.stdout + c.stderr);
  c = cli(['--email', Odd.email.toUpperCase(), '--username', target.toUpperCase(), '--yes']);
  const oNow = await prisma.user.findUnique({ where: { id: Odd.id } });
  au = await audits(Odd.id, 'USER_USERNAME_CHANGED');
  check(c.status === 0 && oNow.username === target && au.length === 1 && au[0].actorAgent === 'set-username' && au[0].metadata?.cli === true && au[0].metadata?.to === target,
    'with --yes: changed and audited (actorAgent set-username)', c.stdout + c.stderr + J(au.map((x) => x.metadata)));
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.users;
    await prisma.userMfaMethod.deleteMany({ where: { userId: { in: ids } } }).catch(() => undefined);
    await prisma.loginLockout.deleteMany({ where: { userId: { in: ids } } }).catch(() => undefined);
    await prisma.membership.deleteMany({ where: { userId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: ids } }, data: { actorId: null } }).catch(() => undefined);
    await prisma.activityLog.updateMany({ where: { tenantId: { in: created.tenants } }, data: { tenantId: null } }).catch(() => undefined);
    await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } }).catch(() => undefined);
    if (ids.length) await prisma.user.deleteMany({ where: { id: { in: ids } } });
    await prisma.role.deleteMany({ where: { tenantId: { in: created.tenants } } });
    await prisma.tenantSettings.deleteMany({ where: { tenantId: { in: created.tenants } } });
    await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } });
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
