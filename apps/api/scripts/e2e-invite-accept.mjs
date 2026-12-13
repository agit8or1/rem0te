#!/usr/bin/env node
/**
 * End-to-end proof of 0.166 (in.invite-accept-flow, §157): an invitation is
 * accepted at /accept-invite through POST /auth/invite/accept.
 *
 *   - the token is stored only as its SHA-256 (no clear column), and a row
 *     hashed by Postgres the way migration 0149 hashed pending invitations is
 *     accepted (the formula agrees with the API's);
 *   - a password outside the policy is refused before the invitation is used,
 *     and one under the tenant's own minimum puts it back;
 *   - accepting sets the first password, signs nothing in, and the person
 *     signs in with it; the audit row carries ids and closed values only;
 *   - a replay, an expired invitation and a malformed token are one answer,
 *     410 INVITE_NOT_VALID;
 *   - a removed membership, a disabled membership and an archived business
 *     are refused, and the invitation stays used;
 *   - eight racing accepts of one invitation: exactly one succeeds, and one
 *     audit row;
 *   - an existing account invited by the console keeps its password;
 *   - a tenant that requires MFA sends the person to enrolment with an
 *     HttpOnly ticket scoped to /api/v1/auth/invite; the first code signs
 *     them in; the ticket cannot start a second enrolment;
 *   - a failed audit record puts the invitation back, unused, and sets no
 *     password;
 *   - 0.161's API-key invitation end to end: the email through the SMTP
 *     sink, its link accepted, the person signed in.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-invite-accept.mjs
 *
 * Port 4671 (the API) and 4672 (the SMTP sink); 4673 reserved. INTEGRATION:
 * the real API and database. It removes everything it created and puts the
 * outbound mail settings back as it found them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { authenticator } from './lib/test-authenticator.mjs';
import { freshTotp } from './lib/totp-fresh.mjs';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.INVITE_ACCEPT_API_PORT ?? 4671);
const SINK_PORT = Number(process.env.INVITE_ACCEPT_SMTP_PORT ?? 4672);
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'invite-accept-e2e-pw-123';
const NEW_PW = 'A-brand-new-password-456'; // 0.178: mixed case and a symbol, as the tenant's default rule asks
const FN = `e2e_invite_audit_off_${sfx}`;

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
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'), SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://scratch.example.com:3100',
};
delete env.APPROVAL_SIGNER_INTERNAL_URL;
let api = null;
const { sink, server } = createSmtpSink();
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, { key, cookie, body, ip } = {}) {
  const h = { 'x-forwarded-for': ip ?? freshIp() };
  if (key) h.authorization = `Bearer ${key}`;
  if (cookie) h.cookie = cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
const accept = (token, password = NEW_PW, cookie) => call('POST', '/auth/invite/accept', { body: { token, password }, cookie });
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code;
async function login(email, password = PW) {
  const r = await call('POST', '/auth/login', { body: { email, password } });
  const mm = r.setCookie.match(/access_token=([^;]+)/);
  return { r, cookie: mm ? `access_token=${mm[1]}` : null };
}

const created = { businesses: [], users: [], emails: [], tenants: [] };
let savedSmtp;
let triggerOn = false;

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });
  savedSmtp = await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } });
  await prisma.smtpSettings.deleteMany({});

  section('Fixtures (synthetic): a business, its owner, an existing account and an API key');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `INV Acme ${sfx}` } });
  const Z = await prisma.customer.create({ data: { tenantId: tenant.id, name: `INV Archived ${sfx}` } });
  created.businesses.push(A.id, Z.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role) => {
    const u = await prisma.user.create({ data: { email: `inv-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'INV', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerZ = await mkUser('owner-z', Z, roleOwner);
  const existing = await mkUser('existing', null, null);
  // 0.183 (C1): only a Platform Admin attaches an account that already exists.
  const admin = await prisma.user.create({ data: { email: `inv-admin-${sfx}@test.invalid`, passwordHash: hash, firstName: 'INV', lastName: 'admin', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  const keyRaw = `rk_${randomBytes(24).toString('hex')}`;
  await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: A.id, createdById: ownerA.id, name: `inv key ${sfx}`, keyHash: sha(keyRaw), keyPrefix: keyRaw.slice(0, 12), scopes: ['users:write'] } });

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const owner = await login(ownerA.email);
  check(owner.r.status === 200 && !!owner.cookie, 'the owner signs in', msg(owner.r));
  const ownerZs = await login(ownerZ.email);
  const invite = async (email, s = owner.cookie, biz = A.id) => {
    created.emails.push(email);
    const r = await call('POST', `/businesses/${biz}/users`, { cookie: s, body: { email, level: 'BUSINESS_USER' } });
    return { r, token: r.data?.inviteToken, user: await prisma.user.findUnique({ where: { email } }) };
  };
  const audits = (where) => prisma.activityLog.findMany({ where: { action: 'USER_INVITE_ACCEPTED', ...where }, orderBy: { createdAt: 'asc' } });

  section('At rest: only the SHA-256 of the token');
  const p1 = `p1-${sfx}@test.invalid`;
  const i1 = await invite(p1);
  check(i1.r.status === 201 && /^[0-9a-f]{64}$/.test(i1.token ?? ''), 'the console invite returns a 64-hex token to the owner, as before', msg(i1.r));
  const cols = await prisma.$queryRaw`SELECT column_name FROM information_schema.columns WHERE table_name = 'Invitation' ORDER BY column_name`;
  const names = cols.map((c) => c.column_name);
  check(names.includes('tokenHash') && !names.includes('token'), 'the Invitation table has tokenHash and no token column', names.join(', '));
  const row1 = await prisma.invitation.findFirst({ where: { email: p1 } });
  check(row1?.tokenHash === sha(i1.token) && !J(row1).includes(i1.token), 'the row holds sha256(token) and not the token', J(row1));

  section('The password policy is checked before the invitation is used');
  {
    const r = await accept(i1.token, 'short');
    check(r.status === 400 && code(r) === 'PASSWORD_POLICY', 'an 11-character password: 400 PASSWORD_POLICY', msg(r));
    const r2 = await accept(i1.token, 'x'.repeat(257));
    check(r2.status === 400 && code(r2) === 'PASSWORD_POLICY', 'a 257-character password: 400 PASSWORD_POLICY', msg(r2));
    check((await prisma.invitation.findFirst({ where: { email: p1 } }))?.acceptedAt === null, '…and the invitation is still unused');
    const r3 = await accept('not-a-token');
    check(r3.status === 410 && code(r3) === 'INVITE_NOT_VALID', 'a malformed token: 410 INVITE_NOT_VALID', msg(r3));
    const r4 = await accept(randomBytes(32).toString('hex'));
    check(r4.status === 410 && code(r4) === 'INVITE_NOT_VALID', 'an unknown token: the same 410', msg(r4));
  }

  section('Accepting: the first password, then sign-in');
  {
    const before = await login(p1, NEW_PW);
    check(before.r.status === 401, 'before accepting, the person cannot sign in', msg(before.r));
    const r = await accept(i1.token);
    check(r.status === 200 && r.data?.outcome === 'password_set' && r.data?.mfaEnrolment === false, '200: password_set, no enrolment', msg(r));
    check(!/access_token=|invite_enrol=/.test(r.setCookie), 'accepting signs nobody in and sets no ticket when MFA is not required', r.setCookie);
    const u = await prisma.user.findUnique({ where: { email: p1 } });
    check(u?.status === 'ACTIVE' && (await argon2.verify(u.passwordHash, NEW_PW)), 'the account is ACTIVE with an argon2 hash of the new password');
    check((await prisma.invitation.findFirst({ where: { email: p1 } }))?.acceptedAt instanceof Date, 'the invitation is marked accepted');
    const s = await login(p1, NEW_PW);
    check(s.r.status === 200 && !!s.cookie, 'the person signs in with the password they chose', msg(s.r));
    const a = await audits({ actorId: u.id });
    const meta = a[0]?.metadata ?? {};
    check(a.length === 1 && meta.outcome === 'password_set' && meta.invitationId === row1.id && meta.userId === u.id && meta.mfaEnrolment === false && a[0].resource === 'membership',
      'USER_INVITE_ACCEPTED: one row, the person as actor, ids and closed values', J(a));
    check(!J(a).includes(i1.token) && !J(a).includes(row1.tokenHash) && !J(a).includes(p1) && !J(a).includes(NEW_PW), '…and no token, hash, email or password in it');
    const replay = await accept(i1.token, 'Another-password-789');
    check(replay.status === 410 && code(replay) === 'INVITE_NOT_VALID', 'a replay: 410 INVITE_NOT_VALID', msg(replay));
    check((await login(p1, NEW_PW)).r.status === 200, '…and the password is unchanged');
  }

  section('Expired, removed, disabled, archived');
  {
    const p2 = `p2-${sfx}@test.invalid`;
    const i2 = await invite(p2);
    await prisma.invitation.updateMany({ where: { email: p2 }, data: { expiresAt: new Date(Date.now() - 1000) } });
    const r = await accept(i2.token);
    check(r.status === 410 && code(r) === 'INVITE_NOT_VALID', 'expired: 410 INVITE_NOT_VALID', msg(r));
    check((await prisma.user.findUnique({ where: { email: p2 } }))?.status === 'INVITED' && (await prisma.invitation.findFirst({ where: { email: p2 } }))?.acceptedAt === null, '…the person stays INVITED and nothing was consumed');

    const p3 = `p3-${sfx}@test.invalid`;
    const i3 = await invite(p3);
    const del = await call('DELETE', `/businesses/${A.id}/users/${i3.user.id}`, { cookie: owner.cookie });
    check(del.status === 200, 'the owner removes the person', msg(del));
    const r3 = await accept(i3.token);
    check(r3.status === 403 && code(r3) === 'INVITE_MEMBERSHIP_INACTIVE', 'a removed membership: 403 INVITE_MEMBERSHIP_INACTIVE', msg(r3));
    const u3 = await prisma.user.findUnique({ where: { email: p3 } });
    check(u3?.status !== 'ACTIVE' && !(await argon2.verify(u3.passwordHash, NEW_PW).catch(() => false)), '…no password was set and the account is not active', u3?.status);
    check((await prisma.invitation.findFirst({ where: { email: p3 } }))?.acceptedAt instanceof Date, '…and the invitation is used up');
    check((await accept(i3.token)).status === 410, '…so a second try is the 410');
    const ra = await audits({ resourceId: (await prisma.invitation.findFirst({ where: { email: p3 } })).id });
    check(ra.length === 1 && ra[0].metadata?.outcome === 'refused' && ra[0].metadata?.code === 'INVITE_MEMBERSHIP_INACTIVE', 'the refusal is recorded by id and code', J(ra));

    const p4 = `p4-${sfx}@test.invalid`;
    const i4 = await invite(p4);
    const off = await call('PATCH', `/businesses/${A.id}/users/${i4.user.id}/active`, { cookie: owner.cookie, body: { active: false } });
    check(off.status === 200, 'the owner turns the person\'s access off', msg(off));
    const r4 = await accept(i4.token);
    check(r4.status === 403 && ['INVITE_ACCOUNT_INACTIVE', 'INVITE_MEMBERSHIP_INACTIVE'].includes(code(r4)), 'a disabled membership (suspended account): 403', msg(r4));
    check((await prisma.user.findUnique({ where: { email: p4 } }))?.status === 'SUSPENDED', '…and the account stays suspended');

    const p5 = `p5-${sfx}@test.invalid`;
    const i5 = await invite(p5, ownerZs.cookie, Z.id);
    check(i5.r.status === 201, 'an invitation in a second business', msg(i5.r));
    await prisma.customer.update({ where: { id: Z.id }, data: { isArchived: true } });
    const r5 = await accept(i5.token);
    check(r5.status === 403 && code(r5) === 'INVITE_BUSINESS_INACTIVE', 'an archived business: 403 INVITE_BUSINESS_INACTIVE', msg(r5));
  }

  section('Racing: eight accepts of one invitation');
  {
    const p6 = `p6-${sfx}@test.invalid`;
    const i6 = await invite(p6);
    const pws = Array.from({ length: 8 }, (_, k) => `Racing-password-${k}-${sfx}`);
    const rs = await Promise.all(pws.map((pw) => accept(i6.token, pw)));
    const ok = rs.map((r, k) => [r, k]).filter(([r]) => r.status === 200);
    check(ok.length === 1 && rs.filter((r) => r.status === 410).length === 7, 'exactly one 200 and seven 410', rs.map((r) => r.status).join(','));
    const u6 = await prisma.user.findUnique({ where: { email: p6 } });
    check(ok.length === 1 && (await argon2.verify(u6.passwordHash, pws[ok[0][1]])), 'the password is the winner\'s');
    check((await audits({ actorId: u6.id })).length === 1, 'one USER_INVITE_ACCEPTED row');
  }

  section('An existing account keeps its password');
  {
    // 0.183 (C1): a Business Owner may no longer attach an account that
    // already exists (409 ACCOUNT_EXISTS, nothing written); a Platform Admin
    // still may, and the accept below is what this section proves.
    const byOwner = await invite(existing.email);
    check(byOwner.r.status === 409 && code(byOwner.r) === 'ACCOUNT_EXISTS' && !byOwner.token, 'an owner cannot attach an existing account: 409 ACCOUNT_EXISTS, no token', msg(byOwner.r));
    check(await prisma.membership.count({ where: { userId: existing.id } }) === 0 && await prisma.invitation.count({ where: { email: existing.email } }) === 0, '…and nothing is written');
    const pa = await login(admin.email);
    check(pa.r.status === 200 && !!pa.cookie, 'the Platform Admin signs in', msg(pa.r));
    const i7 = await invite(existing.email, pa.cookie);
    check(i7.r.status === 201 && !!i7.token, 'a Platform Admin attaches an existing account with no membership, as before', msg(i7.r));
    const r = await accept(i7.token, 'an-attempt-to-replace-it');
    check(r.status === 200 && r.data?.outcome === 'existing_account', '200: existing_account', msg(r));
    check((await login(existing.email, PW)).r.status === 200 && (await login(existing.email, 'an-attempt-to-replace-it')).r.status === 401,
      'the account\'s own password still works, and the one sent with the link does not');
    check((await audits({ actorId: existing.id }))[0]?.metadata?.outcome === 'existing_account', 'recorded as existing_account');
  }

  section('A failed audit record puts the invitation back');
  {
    const p8 = `p8-${sfx}@test.invalid`;
    const i8 = await invite(p8);
    await prisma.$executeRawUnsafe(`CREATE OR REPLACE FUNCTION ${FN}() RETURNS trigger AS $$ BEGIN IF NEW."action"::text = 'USER_INVITE_ACCEPTED' AND NEW."actorId" = '${i8.user.id}' THEN RAISE EXCEPTION 'e2e: audit unavailable'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`);
    await prisma.$executeRawUnsafe(`CREATE TRIGGER ${FN} BEFORE INSERT ON "ActivityLog" FOR EACH ROW EXECUTE FUNCTION ${FN}()`);
    triggerOn = true;
    const r = await accept(i8.token);
    check(r.status === 503 && code(r) === 'AUDIT_UNAVAILABLE', 'audit unavailable: 503 AUDIT_UNAVAILABLE', msg(r));
    const u8 = await prisma.user.findUnique({ where: { email: p8 } });
    check(u8?.status === 'INVITED' && (await prisma.invitation.findFirst({ where: { email: p8 } }))?.acceptedAt === null, '…no password set, and the invitation is unused again');
    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${FN} ON "ActivityLog"`); await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS ${FN}()`);
    triggerOn = false;
    const r2 = await accept(i8.token);
    check(r2.status === 200 && r2.data?.outcome === 'password_set', 'with the audit back, the same link works', msg(r2));
  }

  section('A row hashed by Postgres the way 0149 migrated pending invitations');
  {
    const p9 = `p9-${sfx}@test.invalid`;
    const i9 = await invite(p9);
    const old = randomBytes(32).toString('hex');
    await prisma.$executeRaw`UPDATE "Invitation" SET "tokenHash" = encode(sha256(convert_to(${old}, 'UTF8')), 'hex') WHERE "email" = ${p9}`;
    check((await accept(i9.token)).status === 410, 'the replaced token no longer works');
    const r = await accept(old);
    check(r.status === 200 && r.data?.outcome === 'password_set', 'the token behind the migrated hash is accepted', msg(r));
  }

  section('A tenant that requires MFA: enrolment, then a session');
  {
    const T = await prisma.tenant.create({ data: { name: `INV MFA ${sfx}`, slug: `inv-mfa-${sfx}`, isActive: true } });
    created.tenants.push(T.id);
    await prisma.tenantSettings.create({ data: { tenantId: T.id, requireMfa: true, passwordMinLength: 20 } });
    const role = await prisma.role.create({ data: { tenantId: T.id, name: `Business User ${sfx}`, type: 'BUSINESS_USER' } });
    const M = await prisma.customer.create({ data: { tenantId: T.id, name: `INV MFA Biz ${sfx}` } });
    created.businesses.push(M.id);
    const pm = `pm-${sfx}@test.invalid`; created.emails.push(pm);
    const u = await prisma.user.create({ data: { email: pm, passwordHash: hash, firstName: 'INV', lastName: 'mfa', status: 'INVITED' } });
    await prisma.membership.create({ data: { userId: u.id, tenantId: T.id, customerId: M.id, roleId: role.id, capabilities: ['computers:view'] } });
    const tok = randomBytes(32).toString('hex');
    await prisma.invitation.create({ data: { tenantId: T.id, invitedById: ownerA.id, email: pm, roleId: role.id, tokenHash: sha(tok), expiresAt: new Date(Date.now() + 86_400_000) } });

    const short = await accept(tok, 'fifteen-chars-x');
    check(short.status === 400 && code(short) === 'PASSWORD_POLICY' && /20 to 256 characters/.test(short.body?.message ?? ''), 'the tenant\'s own minimum (20): 400 PASSWORD_POLICY', msg(short));
    check((await prisma.invitation.findFirst({ where: { email: pm } }))?.acceptedAt === null && (await prisma.user.findUnique({ where: { email: pm } }))?.status === 'INVITED', '…and the invitation is put back, unused');
    const r = await accept(tok);
    check(r.status === 200 && r.data?.outcome === 'password_set' && r.data?.mfaEnrolment === true, '200: password_set, sent to enrolment', msg(r));
    const ck = r.setCookie;
    const ticket = ck.match(/invite_enrol=([^;]+)/)?.[1];
    check(!!ticket && /HttpOnly/i.test(ck) && /Path=\/api\/v1\/auth\/invite/i.test(ck) && /SameSite=Strict/i.test(ck) && !/access_token=/.test(ck),
      'an HttpOnly, SameSite=Strict ticket for /api/v1/auth/invite only, and no session', ck);
    const pl = await login(pm, NEW_PW);
    check(pl.r.status === 200 && pl.r.data?.requiresMfa === true && !pl.cookie, 'the password alone gives no session (the tenant requires MFA)', msg(pl.r));
    const none = await call('POST', '/auth/invite/mfa/setup');
    check(none.status === 401 && code(none) === 'ENROL_TICKET_MISSING', 'enrolment without the ticket: 401', msg(none));
    const forged = await call('POST', '/auth/invite/mfa/setup', { cookie: `invite_enrol=${pl.r.data?.partialToken ?? 'x.y.z'}` });
    check(forged.status === 401, 'a sign-in partial token is not a ticket', msg(forged));
    const cookie = `invite_enrol=${ticket}`;
    const setup = await call('POST', '/auth/invite/mfa/setup', { cookie });
    check(setup.status === 200 && typeof setup.data?.secret === 'string' && /^data:image\/png/.test(setup.data?.qrCodeUrl ?? ''), 'setup: a secret and a QR code', msg(setup));
    const bad = await call('POST', '/auth/invite/mfa/confirm', { cookie, body: { code: '000000' } });
    check(bad.status === 400, 'a wrong code: 400, nothing enabled', msg(bad));
    const ok = await call('POST', '/auth/invite/mfa/confirm', { cookie, body: { code: await freshTotp(authenticator, setup.data.secret) } });
    check(ok.status === 200 && Array.isArray(ok.data?.recoveryCodes) && ok.data.recoveryCodes.length > 0 && ok.data.signedIn === true, 'the first code: recovery codes, signed in', msg(ok));
    const at = ok.setCookie.match(/access_token=([^;]+)/)?.[1];
    check(!!at && /invite_enrol=;/.test(ok.setCookie), 'a session cookie is set and the ticket cleared', ok.setCookie);
    const me = await call('GET', '/auth/me', { cookie: `access_token=${at}` });
    check(me.status === 200 && me.data?.email === pm, 'the session works', msg(me));
    const again = await call('POST', '/auth/invite/mfa/setup', { cookie });
    check(again.status !== 200, 'the same ticket cannot start a second enrolment', msg(again));
    const meta = (await audits({ actorId: u.id }))[0]?.metadata ?? {};
    check(meta.mfaEnrolment === true && meta.outcome === 'password_set', 'recorded with mfaEnrolment: true', J(meta));
    check((await prisma.activityLog.count({ where: { action: 'MFA_ENROLLED', actorId: u.id } })) === 1, 'MFA_ENROLLED recorded once');
  }

  section('0.161\'s API-key invitation, end to end through the SMTP sink');
  {
    await prisma.smtpSettings.create({ data: { id: 'singleton', enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `rem0te-${sfx}@example.test`, fromName: 'rem0te', updatedById: ownerA.id } });
    const pk = `pk-${sfx}@test.invalid`; created.emails.push(pk);
    const sent0 = sink.messages.length;
    const r = await call('POST', '/pub/v1/users/invite', { key: keyRaw, body: { email: pk, firstName: 'Kay', lastName: 'Invite', level: 'BUSINESS_USER' } });
    check(r.status === 201 && r.data?.invitation?.sent === true && !/inviteToken/.test(r.text), '201: emailed, no token in the response', msg(r));
    for (let i = 0; i < 50 && sink.messages.length === sent0; i++) await sleep(100);
    const mail = sink.messages.slice(sent0).find((x) => x.to.includes(pk));
    const link = mail?.text.match(/(https?:\/\/\S+\/accept-invite\?token=([0-9a-f]{64}))/);
    check(!!link && link[1].startsWith('http://scratch.example.com:3100/accept-invite?token='), 'the email carries the /accept-invite link on the public address', mail ? mail.text.slice(0, 400) : 'no mail');
    const row = await prisma.invitation.findFirst({ where: { email: pk } });
    check(!!link && row?.tokenHash === sha(link[2]), 'the link\'s token is the stored hash\'s', J(row));
    const a = await accept(link?.[2] ?? 'none');
    check(a.status === 200 && a.data?.outcome === 'password_set', 'the link is accepted', msg(a));
    const s = await login(pk, NEW_PW);
    check(s.r.status === 200 && !!s.cookie, 'the invited person signs in', msg(s.r));
  }

  section('Rate limited per address');
  {
    const ip = freshIp();
    const rs = [];
    for (let k = 0; k < 12; k++) rs.push((await call('POST', '/auth/invite/accept', { ip, body: { token: 'x', password: 'y' } })).status);
    check(rs.includes(429), 'twelve tries from one address: 429 before the twelfth', rs.join(','));
  }
}

async function cleanup() {
  await stopApi();
  server.close();
  try {
    if (triggerOn) { await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${FN} ON "ActivityLog"`); await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS ${FN}()`); }
    const ids = created.businesses;
    const people = await prisma.user.findMany({ where: { email: { in: created.emails } }, select: { id: true } });
    const all = [...created.users, ...people.map((p) => p.id)];
    await prisma.invitation.deleteMany({ where: { OR: [{ email: { in: created.emails } }, { invitedById: { in: all } }] } });
    await prisma.apiKey.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { userId: { in: all } } }).catch(() => undefined);
    await prisma.userMfaMethod.deleteMany({ where: { userId: { in: all } } }).catch(() => undefined);
    await prisma.membership.deleteMany({ where: { OR: [{ customerId: { in: ids } }, { userId: { in: all } }] } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: all } }, data: { actorId: null } }).catch(() => undefined);
    if (all.length) await prisma.user.deleteMany({ where: { id: { in: all } } });
    if (created.tenants.length) {
      await prisma.activityLog.updateMany({ where: { tenantId: { in: created.tenants } }, data: { tenantId: null } }).catch(() => undefined);
      await prisma.role.deleteMany({ where: { tenantId: { in: created.tenants } } });
      await prisma.tenantSettings.deleteMany({ where: { tenantId: { in: created.tenants } } });
      await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } });
    }
    await prisma.smtpSettings.deleteMany({});
    if (savedSmtp) await prisma.smtpSettings.create({ data: savedSmtp });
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
