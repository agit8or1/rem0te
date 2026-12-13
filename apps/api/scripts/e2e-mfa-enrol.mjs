#!/usr/bin/env node
/**
 * Behavioural proof of 0.178 (§168): enrolling an authenticator at sign-in
 * (`sec.mfa-enrol-at-sign-in`) and the tenant's password rule on every
 * password path (`sec.tenant-password-policy`), against the real API and a
 * scratch database.
 *
 *   - a password sign-in in a tenant that requires multi-factor, for an
 *     account with no authenticator, gets an HttpOnly enrolment cookie and
 *     nothing else: no session cookie, no token in the body;
 *   - that token is not a session (every authenticated route refuses it),
 *     not a pre-MFA token (/auth/mfa/verify refuses it), and opens only the
 *     three /auth/mfa/enrol routes, each rate-limited;
 *   - a wrong first code counts towards the account's lockout; only a
 *     verified first code turns the authenticator on (once, even when two
 *     race) and issues a session; the token cannot be used again;
 *   - the token is bound to its own account: suspending it, or signing out
 *     everywhere, refuses it;
 *   - the next sign-in is the ordinary code step;
 *   - the tenant's minimum, mixed case and special character are refused on
 *     change-password and an owner's reset, with the rules broken, and a
 *     password meeting them is set; a Platform Admin sets the two classes on
 *     the tenant's settings.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-mfa-enrol.mjs
 *
 * Port 4531 (the API); 4532–4539 reserved. INTEGRATION: the real API and
 * database. It removes everything it created.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { authenticator } from './lib/test-authenticator.mjs';
import { freshTotp } from './lib/totp-fresh.mjs';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.MFA_ENROL_API_PORT ?? 4531);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const PW = 'Mfa-enrol-e2e-pw-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(1)[0] % 200;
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
async function login(email, password = PW, ip) {
  const r = await call('POST', '/auth/login', { body: { email, password }, ip });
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

async function all() {
  section('Fixtures (synthetic): a tenant that requires multi-factor, one that does not, their people');
  const T = await prisma.tenant.create({ data: { name: `MFA ${sfx}`, slug: `mfa-enrol-${sfx}`, isActive: true } });
  const T2 = await prisma.tenant.create({ data: { name: `PWR ${sfx}`, slug: `pw-rule-${sfx}`, isActive: true } });
  created.tenants.push(T.id, T2.id);
  await prisma.tenantSettings.create({ data: { tenantId: T.id, requireMfa: true, passwordMinLength: 14, passwordRequireMixed: true, passwordRequireSpecial: true } });
  await prisma.tenantSettings.create({ data: { tenantId: T2.id, requireMfa: false, passwordMinLength: 16, passwordRequireMixed: false, passwordRequireSpecial: false } });
  const roleU = await prisma.role.create({ data: { tenantId: T.id, name: `Business User ${sfx}`, type: 'BUSINESS_USER' } });
  const roleO2 = await prisma.role.create({ data: { tenantId: T2.id, name: `Business Owner ${sfx}`, type: 'BUSINESS_OWNER' } });
  const roleU2 = await prisma.role.create({ data: { tenantId: T2.id, name: `Business User ${sfx}`, type: 'BUSINESS_USER' } });
  const M = await prisma.customer.create({ data: { tenantId: T.id, name: `MFA Biz ${sfx}` } });
  const M2 = await prisma.customer.create({ data: { tenantId: T2.id, name: `PWR Biz ${sfx}` } });
  created.businesses.push(M.id, M2.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mk = async (tag, tenantId, customerId, roleId, extra = {}) => {
    const u = await prisma.user.create({ data: { email: `mfa-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'MFA', lastName: tag, status: 'ACTIVE', ...extra } });
    created.users.push(u.id);
    if (tenantId) await prisma.membership.create({ data: { userId: u.id, tenantId, customerId, roleId, capabilities: ['computers:view'] } });
    return u;
  };
  const U = await mk('u', T.id, M.id, roleU.id);
  const W = await mk('w', T.id, M.id, roleU.id);
  const X = await mk('x', T.id, M.id, roleU.id);
  const O2 = await mk('owner2', T2.id, M2.id, roleO2.id);
  const B2 = await mk('user2', T2.id, M2.id, roleU2.id);
  const PA = await mk('admin', null, null, null, { isPlatformAdmin: true });

  // Every confirmation asks before the API reads the policy, as the other
  // self-starting suites do: whether the owner's resets below ask must not
  // depend on which suite ran before this one in the shared database.
  await confirmEverythingAsks(prisma);
  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();

  section('Sign-in with no authenticator in a tenant that requires one: an enrolment step, no session');
  const s = await login(U.email);
  check(s.r.status === 200 && s.r.data?.requiresMfa === true && s.r.data?.mfaEnrolment === true && s.r.data?.mfaEnrolled === false, '200: requiresMfa, mfaEnrolment', msg(s.r));
  check(!s.session && !!s.enrol, 'no session cookie; an enrolment cookie', s.r.setCookie);
  check(/partial_token=[^;]+;.*HttpOnly/i.test(s.r.setCookie) && /SameSite=Strict/i.test(s.r.setCookie), 'the cookie is HttpOnly and SameSite=Strict', s.r.setCookie);
  check(!('partialToken' in (s.r.data ?? {})) && !s.r.text.includes(s.raw), 'the token is not in the body', s.r.text);
  check((await prisma.loginLockout.findUnique({ where: { userId: U.id } })) === null, 'the password was right: no failure counted');

  section('The enrolment token is not a session and not a pre-MFA token');
  for (const [m, p] of [['GET', '/auth/me'], ['GET', '/endpoints'], ['POST', '/mfa/totp/setup'], ['GET', '/auth/password-policy']]) {
    const asCookie = await call(m, p, { cookie: `access_token=${s.raw}` });
    check(asCookie.status === 401, `${m} ${p} with it as the session cookie: 401`, msg(asCookie));
  }
  const both = await call('GET', '/auth/me', { cookie: s.enrol });
  check(both.status === 401, 'the enrolment cookie alone is no session', msg(both));
  const asBearer = await fetch(`${API}/auth/me`, { headers: { authorization: `Bearer ${s.raw}`, 'x-forwarded-for': freshIp() } });
  check(asBearer.status === 401, 'nor as a bearer token', `HTTP ${asBearer.status}`);
  const ver = await call('POST', '/auth/mfa/verify', { cookie: s.enrol, body: { code: '123456' } });
  check(ver.status === 401 && !sessionOf(ver), '/auth/mfa/verify refuses it', msg(ver));

  section('The three enrolment routes');
  const st0 = await call('GET', '/auth/mfa/enrol');
  check(st0.status === 200 && st0.data?.pending === false, 'with no cookie: nothing pending', msg(st0));
  const st1 = await call('GET', '/auth/mfa/enrol', { cookie: s.enrol });
  check(st1.status === 200 && st1.data?.pending === true, 'with it: pending', msg(st1));
  const none = await call('POST', '/auth/mfa/enrol/setup');
  check(none.status === 401 && code(none) === 'MFA_ENROLMENT_EXPIRED', 'setup with no cookie: 401', msg(none));
  const setup = await call('POST', '/auth/mfa/enrol/setup', { cookie: s.enrol });
  check(setup.status === 200 && typeof setup.data?.secret === 'string' && /^data:image\/png/.test(setup.data?.qrCodeUrl ?? ''), 'setup: a secret and a QR code', msg(setup));
  const method = await prisma.userMfaMethod.findFirst({ where: { userId: U.id, type: 'TOTP' } });
  check(!!method && method.isActive === false, 'the authenticator is stored, off');
  check((await prisma.userMfaMethod.count({ where: { userId: { in: [W.id, X.id] } } })) === 0, 'for the token\'s own account and no other');

  const bad = await call('POST', '/auth/mfa/enrol/confirm', { cookie: s.enrol, body: { code: '000000' } });
  check(bad.status === 401 && code(bad) === 'MFA_ENROLMENT_CODE' && !sessionOf(bad), 'a wrong first code: 401, no session', msg(bad));
  check((await prisma.loginLockout.findUnique({ where: { userId: U.id } }))?.count === 1, '…counted towards the account\'s lockout');
  check((await prisma.userMfaMethod.findFirst({ where: { userId: U.id, type: 'TOTP' } }))?.isActive === false, '…and nothing turned on');
  const malformed = await call('POST', '/auth/mfa/enrol/confirm', { cookie: s.enrol, body: { code: '12345' } });
  check(malformed.status === 400, 'a code that is not six characters: 400', msg(malformed));

  section('Two confirmations race the right code: one session');
  const c = await nextCode(setup.data.secret);
  const race = await Promise.all([0, 1, 2].map(() => call('POST', '/auth/mfa/enrol/confirm', { cookie: s.enrol, body: { code: c } })));
  const won = race.filter((r) => r.status === 200);
  check(won.length === 1 && race.filter((r) => sessionOf(r)).length === 1, 'exactly one 200 with a session', race.map((r) => r.status).join(','));
  const ok = won[0];
  check(Array.isArray(ok?.data?.recoveryCodes) && ok.data.recoveryCodes.length > 0 && ok.data.signedIn === true, 'recovery codes, signed in', ok ? msg(ok) : 'none');
  check(/partial_token=;/.test(ok?.setCookie ?? ''), 'the enrolment cookie is cleared', ok?.setCookie);
  const sess = sessionOf(ok);
  const me = await call('GET', '/auth/me', { cookie: sess });
  check(me.status === 200 && me.data?.email === U.email, 'the session works', msg(me));
  check((await prisma.userMfaMethod.findFirst({ where: { userId: U.id, type: 'TOTP' } }))?.isActive === true, 'the authenticator is on');
  const enrolled = await prisma.activityLog.findMany({ where: { action: 'MFA_ENROLLED', actorId: U.id } });
  check(enrolled.length === 1 && enrolled[0].metadata?.via === 'sign-in', 'MFA_ENROLLED once, via sign-in', J(enrolled.map((a) => a.metadata)));
  const succ = await prisma.activityLog.findMany({ where: { action: 'LOGIN_SUCCESS', actorId: U.id } });
  check(succ.length === 1 && succ[0].metadata?.mfaEnrolledAtSignIn === true && succ[0].metadata?.method === 'password', 'one LOGIN_SUCCESS, after the code', J(succ.map((a) => a.metadata)));
  check(!J(enrolled).includes(setup.data.secret) && !J(succ).includes(setup.data.secret), 'no secret in the audit');

  section('The token cannot be used again');
  const again = await call('POST', '/auth/mfa/enrol/setup', { cookie: s.enrol });
  check(again.status === 400, 'setup again: refused', msg(again));
  const again2 = await call('POST', '/auth/mfa/enrol/confirm', { cookie: s.enrol, body: { code: await nextCode(setup.data.secret) } });
  check(again2.status === 400 && !sessionOf(again2), 'confirm again: refused, no second session', msg(again2));
  check((await prisma.userMfaMethod.findFirst({ where: { userId: U.id, type: 'TOTP' } }))?.isActive === true, 'still on');

  section('The next sign-in is the ordinary code step');
  const s2 = await login(U.email);
  check(s2.r.status === 200 && s2.r.data?.requiresMfa === true && s2.r.data?.mfaEnrolled === true && !s2.r.data?.mfaEnrolment && !s2.session, 'requiresMfa with an authenticator: the code step', msg(s2.r));
  const st2 = await call('GET', '/auth/mfa/enrol', { cookie: s2.enrol });
  check(st2.data?.pending === false, 'a pre-MFA token is not an enrolment token', msg(st2));
  const set2 = await call('POST', '/auth/mfa/enrol/setup', { cookie: s2.enrol });
  check(set2.status === 401, '…and cannot start one', msg(set2));

  section('Bound to its own account: suspension and signing out everywhere refuse it');
  const sw = await login(W.email);
  check(!!sw.enrol && !sw.session, 'W gets an enrolment step');
  await prisma.user.update({ where: { id: W.id }, data: { status: 'SUSPENDED' } });
  const sws = await call('POST', '/auth/mfa/enrol/setup', { cookie: sw.enrol });
  check(sws.status === 401 && code(sws) === 'MFA_ENROLMENT_EXPIRED', 'suspended since: 401', msg(sws));
  await prisma.user.update({ where: { id: W.id }, data: { status: 'ACTIVE' } });
  const sx = await login(X.email);
  const sxs = await call('POST', '/auth/mfa/enrol/setup', { cookie: sx.enrol });
  check(sxs.status === 200, 'X starts a setup', msg(sxs));
  await sleep(1100);
  await prisma.user.update({ where: { id: X.id }, data: { sessionsValidAfter: new Date() } });
  const sxc = await call('POST', '/auth/mfa/enrol/confirm', { cookie: sx.enrol, body: { code: await nextCode(sxs.data.secret) } });
  check(sxc.status === 401 && !sessionOf(sxc) && (await prisma.userMfaMethod.findFirst({ where: { userId: X.id } }))?.isActive === false, 'signed out everywhere since: 401, nothing on', msg(sxc));

  section('Locked out: the enrolment routes refuse');
  const sl = await login(W.email);
  await prisma.loginLockout.upsert({ where: { userId: W.id }, create: { userId: W.id, count: 9, lockedUntil: new Date(Date.now() + 600_000) }, update: { count: 9, lockedUntil: new Date(Date.now() + 600_000) } });
  const sll = await call('POST', '/auth/mfa/enrol/setup', { cookie: sl.enrol });
  check(sll.status === 401 && /Too many failed/.test(J(sll.body)), 'a locked-out account: 401', msg(sll));
  await prisma.loginLockout.deleteMany({ where: { userId: W.id } });

  section('Rate limited per address');
  {
    const ip = freshIp();
    const rs = [];
    for (let k = 0; k < 12; k++) rs.push((await call('POST', '/auth/mfa/enrol/confirm', { ip, cookie: sl.enrol, body: { code: '000000' } })).status);
    check(rs.includes(429), 'twelve confirmations from one address: 429 before the twelfth', rs.join(','));
    await prisma.loginLockout.deleteMany({ where: { userId: W.id } });
  }

  section('The password rule: change-password');
  const pol = await call('GET', '/auth/password-policy', { cookie: sess });
  check(pol.status === 200 && pol.data?.minLength === 14 && pol.data?.requireMixed === true && pol.data?.requireSpecial === true && pol.data?.maxLength === 256 && /14 to 256 characters/.test(pol.data?.description ?? ''),
    'GET /auth/password-policy: the tenant\'s rule and its sentence', msg(pol));
  const weak = await call('POST', '/auth/change-password', { cookie: sess, body: { currentPassword: PW, newPassword: 'abcdefghijklmnop' } });
  check(weak.status === 400 && code(weak) === 'PASSWORD_POLICY' && /Use 14 to 256 characters, with upper- and lower-case letters and a character that is not a letter or a digit\./.test(said(weak)) && !said(weak).includes('abcdefghijklmnop'), 'no capital and no symbol: 400 PASSWORD_POLICY, naming the whole rule and not the password', msg(weak));
  const short = await call('POST', '/auth/change-password', { cookie: sess, body: { currentPassword: PW, newPassword: 'Abcdefghij-1' } });
  check(short.status === 400 && code(short) === 'PASSWORD_POLICY', 'twelve characters under a 14 minimum: 400 PASSWORD_POLICY', msg(short));
  check(await argon2.verify((await prisma.user.findUnique({ where: { id: U.id } })).passwordHash, PW), '…and the password is unchanged');
  const good = await call('POST', '/auth/change-password', { cookie: sess, body: { currentPassword: PW, newPassword: 'Abcdefghijk-12' } });
  check(good.status === 200, 'a password meeting the rule: 200', msg(good));

  section('The password rule: an owner\'s reset, under the person\'s own tenant');
  const o2 = await login(O2.email);
  check(!!o2.session, 'the owner of the second business signs in (no requirement there)', msg(o2.r));
  o2.session = await stepUp(o2.session);
  const r1 = await call('POST', `/users/${B2.id}/reset-password`, { cookie: o2.session, body: { password: 'fifteen-chars-x' } });
  check(r1.status === 400 && code(r1) === 'PASSWORD_POLICY' && /Use 16 to 256 characters\.$/.test(said(r1)), 'under the tenant\'s 16 (the person\'s own tenant, not the owner\'s session): 400, the rule in words', msg(r1));
  const r2 = await call('POST', `/users/${B2.id}/reset-password`, { cookie: o2.session, body: { password: 'sixteen-chars-xy' } });
  check(r2.status < 300, 'sixteen lower-case characters: accepted where the tenant asks no classes', msg(r2));

  section('A Platform Admin turns the classes on; the next reset obeys them');
  const pa = await login(PA.email);
  check(!!pa.session, 'the Platform Admin signs in', msg(pa.r));
  const ps = await call('PATCH', `/tenants/${T2.id}/settings`, { cookie: pa.session, body: { passwordRequireMixed: true, passwordRequireSpecial: true } });
  check(ps.status < 300, 'settings saved', msg(ps));
  const row = await prisma.tenantSettings.findUnique({ where: { tenantId: T2.id } });
  check(row?.passwordRequireMixed === true && row?.passwordRequireSpecial === true && row?.passwordMinLength === 16, 'stored, the minimum unchanged', J(row));
  const ownerTry = await call('PATCH', `/tenants/${T2.id}/settings`, { cookie: o2.session, body: { passwordRequireMixed: false } });
  check(ownerTry.status === 403, 'a Business Owner cannot change them', msg(ownerTry));
  const r3 = await call('POST', `/users/${B2.id}/reset-password`, { cookie: o2.session, body: { password: 'sixteen-chars-xy' } });
  check(r3.status === 400 && code(r3) === 'PASSWORD_POLICY' && /with upper- and lower-case letters and a character that is not a letter or a digit\./.test(said(r3)), 'the same password now: 400, naming the classes', msg(r3));
  const r4 = await call('POST', `/users/${B2.id}/reset-password`, { cookie: o2.session, body: { password: 'Sixteen-chars-xy' } });
  check(r4.status < 300 && await argon2.verify((await prisma.user.findUnique({ where: { id: B2.id } })).passwordHash, 'Sixteen-chars-xy'), 'meeting the rule: set', msg(r4));
  const b2 = await login(B2.email, 'Sixteen-chars-xy');
  check(!!b2.session, 'the person signs in with it', msg(b2.r));
  const existing = await login(O2.email);
  check(!!existing.session, 'an existing password that predates the rule keeps working');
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
