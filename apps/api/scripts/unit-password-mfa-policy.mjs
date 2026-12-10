#!/usr/bin/env node
/**
 * Unit proof of 0.178 (sec.tenant-password-policy, sec.mfa-enrol-at-sign-in,
 * §168). Against the compiled code with an in-memory Prisma stand-in; no
 * database, no network.
 *
 *   - password-policy.ts: pure, byte-identical to the web copy; the floor
 *     (12) and ceiling (256) whatever a tenant says; mixed case and a special
 *     character only when the tenant asks, in any alphabet; refused, never
 *     trimmed; the strictest of several tenants; the sentence and the broken
 *     rules in a refusal;
 *   - password-policy-read.ts: a member's tenants (the strictest), anyone
 *     else the platform's first active tenant, the floor with no row;
 *   - mfa-enrolment.ts: pure; enrolment only when the tenant requires a
 *     second factor, the account has none and the sign-in passed none, and
 *     never for a break-glass account;
 *   - AuthService: the enrolment token is signed under its own key, so it is
 *     not a session, not a pre-MFA token and a pre-MFA token is not one; it
 *     names the user; every enrolment call re-reads the account (suspended,
 *     revoked, locked out, break-glass refused); only a verified first code
 *     issues a session, after MFA_ENROLLED; a wrong code counts towards the
 *     account's lockout; change-password and register refuse a password the
 *     rule refuses before anything is written;
 *   - MfaService.confirmTotpEnrollment: one conditional write on the secret
 *     the code was checked against.
 *
 *   cd apps/api && npx nest build && node scripts/unit-password-mfa-policy.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const root = join(here, '..', '..', '..');
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const { JwtService } = require('@nestjs/jwt');
const P = require(join(dist, 'auth/password-policy.js'));
const R = require(join(dist, 'auth/password-policy-read.js'));
const E = require(join(dist, 'auth/mfa-enrolment.js'));
const { AuthService } = require(join(dist, 'auth/auth.service.js'));
const { MfaService } = require(join(dist, 'mfa/mfa.service.js'));

let pass = 0; const failures = [];
const check = (c, n, d = '') => { if (c) pass++; else failures.push(`${n}${d ? ` — ${d}` : ''}`); };
const J = JSON.stringify;
const strip = (s) => s.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');

// ── Pure modules ────────────────────────────────────────────────────────────
const apiSrc = readFileSync(join(here, '..', 'src/auth/password-policy.ts'), 'utf8');
const webSrc = readFileSync(join(root, 'apps/web/lib/password-policy.ts'), 'utf8');
check(apiSrc === webSrc, 'the web copy of password-policy.ts is byte-identical');
for (const f of ['password-policy.ts', 'mfa-enrolment.ts']) {
  const s = readFileSync(join(here, '..', 'src/auth', f), 'utf8');
  check(!/^import\b/m.test(s), `${f} imports nothing`);
  check(!/Date\.now|new Date\(|process\.|prisma/i.test(strip(s)), `${f} reads no clock, environment or database`);
}

check(P.PASSWORD_FLOOR === 12 && P.PASSWORD_MAX === 256, 'the floor is 12 and the ceiling 256');
const inv = require(join(dist, 'auth/invite-accept.js'));
check(inv.PASSWORD_MIN === P.PASSWORD_FLOOR && inv.PASSWORD_MAX === P.PASSWORD_MAX, 'the invitation floor is the same two numbers');
check(J(P.PASSWORD_RULES) === J(['length', 'mixed', 'special']), 'three rules, in order');
for (const [v, want] of [[undefined, 12], [null, 12], [8, 12], [12, 12], [20, 20], [256, 256], [999, 256], [12.5, 12], ['20', 12], [NaN, 12], [-1, 12]]) {
  check(P.clampMinLength(v) === want, `clampMinLength(${J(v)}) is ${want}`, String(P.clampMinLength(v)));
}
check(J(P.policyFrom(null)) === J(P.FLOOR_POLICY) && J(P.policyFrom(undefined)) === J(P.FLOOR_POLICY), 'no settings row: the floor alone');
check(Object.isFrozen(P.FLOOR_POLICY), 'the floor policy is frozen');
check(J(P.policyFrom({ passwordMinLength: 8, passwordRequireMixed: 'yes', passwordRequireSpecial: 1 })) === J({ minLength: 12, requireMixed: false, requireSpecial: false }),
  'only `true` asks for a class, and a minimum below 12 is 12');
check(J(P.policyFrom({ passwordMinLength: 16, passwordRequireMixed: true, passwordRequireSpecial: true })) === J({ minLength: 16, requireMixed: true, requireSpecial: true }), 'a full row is read as it says');

const full = { minLength: 14, requireMixed: true, requireSpecial: true };
const table = [
  ['Abcdefghijk-1', P.FLOOR_POLICY, []],
  ['abcdefghijk', P.FLOOR_POLICY, ['length']],
  ['abcdefghijkl', P.FLOOR_POLICY, []],
  ['x'.repeat(256), P.FLOOR_POLICY, []],
  ['x'.repeat(257), P.FLOOR_POLICY, ['length']],
  ['abcdefghijklmn', full, ['mixed', 'special']],
  ['Abcdefghijklmn', full, ['special']],
  ['abcdefghijklm-', full, ['mixed']],
  ['Abcdefghijkl-', full, ['length']],
  ['Abcdefghijkl m', full, []],
  ['ÄbcdéfghijklmN!', full, []],
  ['Пароль-Длинный1', full, []],
  ['ABCDEFGHIJKLMN!', full, ['mixed']],
  ['12345678901234', full, ['mixed', 'special']],
  ['', P.FLOOR_POLICY, ['length']],
  [undefined, full, ['length']],
  [42, full, ['length']],
  [{ length: 20 }, full, ['length']],
];
for (const [pw, pol, want] of table) {
  const got = P.passwordBreaks(pw, pol);
  check(J(got) === J(want), `passwordBreaks(${J(pw)?.slice(0, 24)}, min ${pol.minLength}${pol.requireMixed ? ' mixed' : ''}${pol.requireSpecial ? ' special' : ''}) is ${J(want)}`, J(got));
  check((P.passwordPolicyProblem(pw, pol) === null) === (want.length === 0), `passwordPolicyProblem agrees for ${J(pw)?.slice(0, 24)}`);
}
check(J(P.passwordBreaks(' Abcdefghijk1 ', full)) === '[]' && J(P.passwordBreaks('Abcdefghijk1', { ...full, minLength: 12, requireSpecial: true })) === J(['special']),
  'a space counts as special and nothing is trimmed');
check(J(P.passwordBreaks('abcdefghijkl', { minLength: 8 })) === '[]' && J(P.passwordBreaks('abcdefghijk', { minLength: 8 })) === J(['length']), 'a policy claiming 8 is still 12');

check(J(P.strictestPolicy([])) === J(P.FLOOR_POLICY), 'no policies: the floor');
check(J(P.strictestPolicy([{ minLength: 20, requireMixed: false, requireSpecial: true }, { minLength: 14, requireMixed: true, requireSpecial: false }]))
  === J({ minLength: 20, requireMixed: true, requireSpecial: true }), 'several tenants: the longest minimum and every class any asks for');

check(P.describePolicy(P.FLOOR_POLICY) === 'Use 12 to 256 characters.', 'the floor in words', P.describePolicy(P.FLOOR_POLICY));
check(P.describePolicy(full) === 'Use 14 to 256 characters, with upper- and lower-case letters and a character that is not a letter or a digit.', 'the full rule in words', P.describePolicy(full));
const ref = P.policyRefusal('abcdefghijklmn', full);
check(ref?.code === 'PASSWORD_POLICY' && J(ref.broken) === J(['mixed', 'special']) && ref.message.includes(P.describePolicy(full)) && !ref.message.includes('abcdefghijklmn'),
  'a refusal: the code, the broken rules and the sentence, never the password', J(ref));
check(P.policyRefusal('Abcdefghijkl-m', full) === null, 'no refusal for a password that meets the rule');

// ── Which tenant ─────────────────────────────────────────────────────────────
function readWorld({ memberships = [], settings = {}, firstTenant = 'plat' } = {}) {
  const calls = [];
  const prisma = {
    membership: { findMany: async (a) => { calls.push(['membership.findMany', a]); return memberships.map((tenantId) => ({ tenantId })); } },
    tenantSettings: {
      findMany: async (a) => { calls.push(['tenantSettings.findMany', a]); return a.where.tenantId.in.filter((t) => settings[t]).map((t) => settings[t]); },
      findUnique: async (a) => { calls.push(['tenantSettings.findUnique', a]); return settings[a.where.tenantId] ?? null; },
    },
    tenant: { findFirst: async (a) => { calls.push(['tenant.findFirst', a]); return firstTenant ? { id: firstTenant } : null; } },
  };
  return { prisma, calls };
}
{
  const w = readWorld({ memberships: ['t1', 't2', 't1'], settings: { t1: { passwordMinLength: 16, passwordRequireMixed: false, passwordRequireSpecial: true }, t2: { passwordMinLength: 13, passwordRequireMixed: true, passwordRequireSpecial: false } } });
  const p = await R.passwordPolicyForUser(w.prisma, 'u1');
  check(J(p) === J({ minLength: 16, requireMixed: true, requireSpecial: true }), 'a member: the strictest of their tenants', J(p));
  check(w.calls[0][1].where.userId === 'u1' && w.calls[0][1].where.isActive === true && J(w.calls[1][1].where.tenantId.in) === J(['t1', 't2']), 'active memberships only, each tenant once');
  check(!w.calls.some((c) => c[0] === 'tenant.findFirst'), 'a member never falls back to the platform tenant');
}
{
  const w = readWorld({ memberships: [], settings: { plat: { passwordMinLength: 18, passwordRequireMixed: true, passwordRequireSpecial: false } } });
  check(J(await R.passwordPolicyForUser(w.prisma, 'admin')) === J({ minLength: 18, requireMixed: true, requireSpecial: false }), 'no membership: the platform\'s first active tenant');
  const f = w.calls.find((c) => c[0] === 'tenant.findFirst')[1];
  check(f.where.isActive === true && f.orderBy.createdAt === 'asc', '…the first active one, as a sign-in reads requireMfa for them');
  const w2 = readWorld({ settings: { plat: { passwordMinLength: 12, passwordRequireMixed: false, passwordRequireSpecial: true } } });
  check(J(await R.passwordPolicyForUser(w2.prisma, null)) === J({ minLength: 12, requireMixed: false, requireSpecial: true }), 'a registration: the platform tenant');
  const w3 = readWorld({ firstTenant: null });
  check(J(await R.passwordPolicyForUser(w3.prisma, 'x')) === J(P.FLOOR_POLICY), 'no tenant at all: the floor');
  const w4 = readWorld({ memberships: ['t9'] });
  check(J(await R.passwordPolicyForUser(w4.prisma, 'u')) === J(P.FLOOR_POLICY), 'a tenant with no settings row: the floor');
  check(J(await R.passwordPolicyForTenant(w4.prisma, null)) === J(P.FLOOR_POLICY), 'no tenant id: the floor');
}

// ── Enrolment decision ───────────────────────────────────────────────────────
check(E.ENROL_PURPOSE === 'mfa-enrol' && E.ENROL_COOKIE === 'partial_token', 'the purpose and the cookie');
for (const mfaSatisfied of [false, true]) for (const hasTotp of [false, true]) for (const requireMfa of [false, true]) for (const breakGlass of [false, true]) {
  const want = (mfaSatisfied || hasTotp || !requireMfa) ? 'none' : breakGlass ? 'refused' : 'enrol';
  check(E.enrolmentAtSignIn({ mfaSatisfied, hasTotp, requireMfa, breakGlass }) === want, `enrolmentAtSignIn(${J({ mfaSatisfied, hasTotp, requireMfa, breakGlass })}) is ${want}`);
}

// ── AuthService ─────────────────────────────────────────────────────────────
const SECRET = 'unit-test-secret-'.padEnd(48, 'x');
const jwt = new JwtService({ secret: SECRET });
const config = { get: (k, d) => (k === 'JWT_SECRET' ? SECRET : d) };
function authWorld({ user, requireMfa = true, totp = [], lockedUntil = null, settingsRow, ssoRequired = false, mfa } = {}) {
  const calls = [];
  const audits = [];
  const u = user ?? { id: 'u1', email: 'u1@test.invalid', firstName: 'U', lastName: 'One', isPlatformAdmin: false, status: 'ACTIVE', breakGlass: false, sessionsValidAfter: null, passwordHash: '!', memberships: [{ tenantId: 't1', customerId: 'c1', capabilities: ['computers:view'], role: { type: 'BUSINESS_USER' } }], mfaMethods: totp };
  const prisma = {
    user: {
      findUnique: async (a) => { calls.push(['user.findUnique', a]); return a.where.id === u.id || a.where.email === u.email ? u : null; },
      create: async (a) => { calls.push(['user.create', a]); return { id: 'new' }; },
      update: async (a) => { calls.push(['user.update', a]); return u; },
    },
    tenantSettings: {
      findUnique: async (a) => { calls.push(['tenantSettings.findUnique', a]); return { requireMfa, ...(settingsRow ?? {}) }; },
      findMany: async (a) => { calls.push(['tenantSettings.findMany', a]); return settingsRow ? [settingsRow] : []; },
    },
    membership: { findMany: async (a) => { calls.push(['membership.findMany', a]); return a.where.customerId ? (ssoRequired ? [{ customerId: 'c1', customer: { ssoMode: 'required' } }] : []) : u.memberships.map((m) => ({ tenantId: m.tenantId })); } },
    tenant: { findFirst: async () => ({ id: 't1' }) },
    loginLockout: {
      findUnique: async () => (lockedUntil ? { lockedUntil } : null),
      deleteMany: async () => ({ count: 0 }),
      updateMany: async (a) => { calls.push(['loginLockout.updateMany', a]); return { count: 1 }; },
    },
    $queryRaw: async () => { calls.push(['loginLockout.upsert']); return [{ count: 1 }]; },
    platformSettings: { findUnique: async () => ({ staffSsoMode: 'off' }) },
    platformSecurityConfig: { findFirst: async () => ({ maxLoginAttempts: 5, lockoutMinutes: 15 }) },
    externalIdentity: { count: async () => (ssoRequired ? 1 : 0) },
    ssoSession: { updateMany: async () => ({ count: 1 }) },
  };
  const audit = { log: async (e) => { audits.push(e); }, logOrFail: async (e) => { audits.push(e); } };
  const m = mfa ?? {
    generateTotpSetup: async (id) => { calls.push(['mfa.setup', id]); return { secret: 'S', qrCodeUrl: 'data:image/png;base64,x', otpauthUrl: 'otpauth://x' }; },
    confirmTotpEnrollment: async (id, code, via) => { calls.push(['mfa.confirm', id, code, via]); if (code !== '123456') { const { BadRequestException } = require('@nestjs/common'); throw new BadRequestException('Invalid TOTP code'); } return { recoveryCodes: ['r1', 'r2'] }; },
  };
  const svc = new AuthService(prisma, jwt, config, m, audit);
  return { svc, calls, audits, user: u };
}
const status = async (p) => { try { await p; return [200]; } catch (e) { const r = e.getResponse?.(); return [e.getStatus?.() ?? 500, r?.code ?? r?.message ?? e.message]; } };

{
  // startSession through signInVerifiedUser('sso', not satisfied): the decision and the token.
  const w = authWorld();
  const r = await w.svc.signInVerifiedUser('u1', 'ip', 'ua', 'sso', false, { ssoSessionId: 'sso1' });
  check(r.requiresMfa === true && r.mfaEnrolment === true && r.mfaEnrolled === false && typeof r.partialToken === 'string' && !('accessToken' in r),
    'required, none enrolled: an enrolment token and no session', J({ ...r, partialToken: '…' }));
  let asSession = null; try { asSession = jwt.verify(r.partialToken); } catch { /* refused */ }
  check(asSession === null, 'the enrolment token does not verify under the session key');
  const partialKey = (await import('node:crypto')).createHmac('sha256', SECRET).update('rem0te:mfa-partial:v1').digest('hex');
  let asPartial = null; try { asPartial = jwt.verify(r.partialToken, { secret: partialKey }); } catch { /* refused */ }
  check(asPartial === null, 'the enrolment token does not verify under the pre-MFA key');
  const enrolKey = (await import('node:crypto')).createHmac('sha256', SECRET).update('rem0te:mfa-enrol:v1').digest('hex');
  const p = jwt.verify(r.partialToken, { secret: enrolKey });
  check(p.sub === 'u1' && p.purpose === 'mfa-enrol' && p.partial === true && p.mfaVerified === false && p.sso === 'sso1' && p.method === 'sso' && p.exp - p.iat <= 600,
    'it names the user, the purpose, partial, the SSO session and the method, for at most ten minutes', J(p));
  check(!('isPlatformAdmin' in p) && !('roleType' in p) && !('capabilities' in p), 'it carries no role, capability or admin flag');
  check(!w.audits.some((a) => a.action === 'LOGIN_SUCCESS'), 'no LOGIN_SUCCESS for an enrolment token');

  const st = await w.svc.enrolmentPending(r.partialToken);
  check(st === true, 'the page is told a step is pending');
  check(await w.svc.enrolmentPending(undefined) === false && await w.svc.enrolmentPending('x.y.z') === false, '…and not for nothing or junk');
  const partialTok = jwt.sign({ sub: 'u1', partial: true, mfaVerified: false }, { secret: partialKey, expiresIn: '10m' });
  check(await w.svc.enrolmentPending(partialTok) === false, 'a pre-MFA token is not an enrolment token');
  const wrongPurpose = jwt.sign({ sub: 'u1', partial: true, purpose: 'other' }, { secret: enrolKey, expiresIn: '10m' });
  check(J(await status(w.svc.enrolSetup(wrongPurpose))) === J([401, 'MFA_ENROLMENT_EXPIRED']), 'another purpose under the enrolment key: refused');
  const sessionTok = jwt.sign({ sub: 'u1', mfaVerified: true });
  check(J(await status(w.svc.enrolSetup(sessionTok))) === J([401, 'MFA_ENROLMENT_EXPIRED']), 'a session token: refused');
  const expired = jwt.sign({ sub: 'u1', partial: true, purpose: 'mfa-enrol' }, { secret: enrolKey, expiresIn: -10 });
  check(J(await status(w.svc.enrolSetup(expired))) === J([401, 'MFA_ENROLMENT_EXPIRED']), 'an expired token: refused');
  let verifyRefused = false;
  try { await w.svc.verifyMfaAndLogin(r.partialToken, '123456', 'ip'); } catch { verifyRefused = true; }
  check(verifyRefused, '/auth/mfa/verify refuses the enrolment token');

  const s = await w.svc.enrolSetup(r.partialToken);
  check(s.secret === 'S' && J(w.calls.filter((c) => c[0] === 'mfa.setup')) === J([['mfa.setup', 'u1']]), 'setup: for the token\'s own user only');

  const before = w.calls.length;
  { const ws = await status(w.svc.enrolConfirm(r.partialToken, '000000', 'ip', 'ua')); check(J(ws) === J([401, 'MFA_ENROLMENT_CODE']), 'a wrong first code: 401', J(ws)); }
  const after = w.calls.slice(before).map((c) => c[0]);
  check(after.includes('loginLockout.upsert') && w.audits.some((a) => a.action === 'LOGIN_FAILURE' && a.meta?.reason === 'mfa_enrolment_code'),
    '…counted towards the account\'s lockout and recorded', J(after));
  const ok = await w.svc.enrolConfirm(r.partialToken, '123456', 'ip', 'ua');
  const conf = w.calls.filter((c) => c[0] === 'mfa.confirm').at(-1);
  check(conf[1] === 'u1' && conf[3] === 'sign-in', 'the confirmation is for the token\'s user, marked via sign-in');
  const full = jwt.verify(ok.accessToken);
  check(J(ok.recoveryCodes) === J(['r1', 'r2']) && full.sub === 'u1' && full.mfaVerified === true && !full.partial && full.tenantId === 't1' && full.businessId === 'c1',
    'the first verified code: recovery codes and a full session, marked as having passed a second factor', J(full));
  const succ = w.audits.filter((a) => a.action === 'LOGIN_SUCCESS');
  check(succ.length === 1 && succ[0].meta?.mfaEnrolledAtSignIn === true && succ[0].meta?.method === 'sso', 'one LOGIN_SUCCESS, after the code, with the method', J(succ));
}
{
  // The account re-read on every call.
  const mk = async (patch, opts = {}) => {
    const w0 = authWorld();
    const tok = (await w0.svc.signInVerifiedUser('u1', 'ip', 'ua', 'sso', false, { ssoSessionId: 's' })).partialToken;
    const w = authWorld({ user: { ...w0.user, ...patch }, ...opts });
    return { w, tok };
  };
  { const { w, tok } = await mk({ status: 'SUSPENDED' }); check(J(await status(w.svc.enrolSetup(tok))) === J([401, 'MFA_ENROLMENT_EXPIRED']), 'a suspended account: refused'); }
  { const { w, tok } = await mk({ sessionsValidAfter: new Date(Date.now() + 5_000) }); check(J(await status(w.svc.enrolConfirm(tok, '123456', 'ip', 'ua'))) === J([401, 'MFA_ENROLMENT_EXPIRED']), 'signed out everywhere since the token: refused'); }
  { const { w, tok } = await mk({ breakGlass: true }); check(J(await status(w.svc.enrolSetup(tok))) === J([403, 'MFA_ENROLMENT_REFUSED']), 'a break-glass account: refused'); }
  { const { w, tok } = await mk({}, { lockedUntil: new Date(Date.now() + 600_000) });
    const s = await status(w.svc.enrolConfirm(tok, '123456', 'ip', 'ua'));
    check(s[0] === 401 && !w.calls.some((c) => c[0] === 'mfa.confirm'), 'a locked-out account: refused before the code is checked', J(s)); }
  { const { w, tok } = await mk({ id: 'other' }); check(J(await status(w.svc.enrolSetup(tok))) === J([401, 'MFA_ENROLMENT_EXPIRED']), 'a token for an account that is not there: refused'); }
}
{
  // A password sign-in: the method, and the SSO-required rule again at confirm.
  const w0 = authWorld();
  const tok = (await w0.svc.signInVerifiedUser('u1', 'ip', 'ua', 'invite', false)).partialToken;
  const enrolKey = (await import('node:crypto')).createHmac('sha256', SECRET).update('rem0te:mfa-enrol:v1').digest('hex');
  check(jwt.verify(tok, { secret: enrolKey }).method === 'invite', 'the token records how the first factor was proved');
  const w = authWorld({ ssoRequired: true });
  const s = await status(w.svc.enrolConfirm(tok, '123456', 'ip', 'ua'));
  check(s[0] === 403 && s[1] === 'SSO_REQUIRED' && !w.calls.some((c) => c[0] === 'mfa.confirm'), 'single sign-on required since: refused at confirm, before the code', J(s));
}
{
  // No requirement, a satisfied method, an enrolled account, break-glass.
  check((await authWorld({ requireMfa: false }).svc.signInVerifiedUser('u1', 'ip', 'ua', 'sso', false, { ssoSessionId: 's' })).requiresMfa === false, 'not required: a session as before');
  check((await authWorld().svc.signInVerifiedUser('u1', 'ip', 'ua', 'passkey', true)).requiresMfa === false, 'a user-verified passkey: a session as before');
  const en = await authWorld({ totp: [{ id: 'm' }] }).svc.signInVerifiedUser('u1', 'ip', 'ua', 'sso', false, { ssoSessionId: 's' });
  check(en.requiresMfa === true && en.mfaEnrolled === true && !en.mfaEnrolment, 'an enrolled account: the ordinary pre-MFA code step');
  const w = authWorld({ user: { ...authWorld().user, breakGlass: true } });
  const s = await status(w.svc.signInVerifiedUser('u1', 'ip', 'ua', 'sso', false, { ssoSessionId: 's' }));
  check(s[0] === 403 && s[1] === 'MFA_ENROLMENT_REFUSED' && w.audits.some((a) => a.action === 'LOGIN_FAILURE' && a.meta?.reason === 'mfa_enrolment_refused'), 'a break-glass account with none: refused and recorded', J(s));
}
{
  // change-password and register: the rule first, nothing written.
  const strict = { passwordMinLength: 16, passwordRequireMixed: true, passwordRequireSpecial: true };
  const w = authWorld({ settingsRow: strict });
  const s = await status(w.svc.changePassword('u1', 'current', 'abcdefghijklmnop'));
  check(s[0] === 400 && s[1] === 'PASSWORD_POLICY' && !w.calls.some((c) => c[0] === 'user.findUnique' || c[0] === 'user.update'), 'change-password: the tenant rule refuses before the account is read', J(s));
  const w2 = authWorld({ settingsRow: strict });
  const s2 = await status(w2.svc.register({ email: 'new@test.invalid', password: 'short', firstName: 'N', lastName: 'N' }));
  check(s2[0] === 400 && s2[1] === 'PASSWORD_POLICY' && !w2.calls.some((c) => c[0] === 'user.create'), 'register: refused, nothing created', J(s2));
  const pol = await authWorld({ settingsRow: strict }).svc.passwordPolicyOf('u1');
  check(pol.minLength === 16 && pol.requireMixed && pol.requireSpecial && pol.maxLength === 256 && pol.description === P.describePolicy(pol), 'GET /auth/password-policy: the rule and its sentence', J(pol));
}

// ── MfaService.confirmTotpEnrollment ─────────────────────────────────────────
{
  const run = async ({ claim, on, auditFails = false }) => {
    const steps = [];
    const prisma = {
      userMfaMethod: {
        findFirst: async () => ({ id: 'm1', totpSecret: 'SEALED', isActive: false }),
        updateMany: async (a) => { steps.push(['updateMany', a]); return { count: 'isActive' in a.data ? on : claim }; },
      },
    };
    const audit = { logOrFail: async (e) => { steps.push(['audit', e]); if (auditFails) throw new Error('audit down'); }, log: async () => {} };
    const svc = Object.create(MfaService.prototype);
    Object.assign(svc, { prisma, audit, decrypt: () => 'SECRET', matchingStep: () => 7, generateAndStoreRecoveryCodes: async () => { steps.push(['codes']); return ['x']; } });
    let out = null; let err = null;
    try { out = await svc.confirmTotpEnrollment('u1', '123456', 'sign-in'); } catch (e) { err = e; }
    return { steps, out, err };
  };
  const lost = await run({ claim: 0, on: 1 });
  check(!!lost.err && lost.steps.length === 1, 'a confirmation that lost the step: refused before the record, the switch-on or any recovery code', J(lost.steps.map((x) => x[0])));
  check(J(lost.steps[0][1].where) === J({ id: 'm1', isActive: false, totpSecret: 'SEALED', OR: [{ lastTotpStep: null }, { lastTotpStep: { lt: 7 } }] }) && J(lost.steps[0][1].data) === J({ lastTotpStep: 7 }),
    'the claim is conditional on off, the secret checked and an unused step', J(lost.steps[0][1]));
  const won = await run({ claim: 1, on: 1 });
  check(J(won.steps.map((x) => x[0])) === J(['updateMany', 'audit', 'updateMany', 'codes']) && J(won.out?.recoveryCodes) === J(['x']), 'claim, then MFA_ENROLLED, then on, then codes', J(won.steps.map((x) => x[0])));
  check(won.steps[1][1].action === 'MFA_ENROLLED' && won.steps[1][1].meta?.via === 'sign-in', 'the record says via sign-in');
  check(J(won.steps[2][1].where) === J({ id: 'm1', isActive: false, totpSecret: 'SEALED', lastTotpStep: 7 }) && J(won.steps[2][1].data) === J({ isActive: true, lastTotpStep: 7 }), 'on only for the step this call claimed', J(won.steps[2][1]));
  const noAudit = await run({ claim: 1, on: 1, auditFails: true });
  check(!!noAudit.err && J(noAudit.steps.map((x) => x[0])) === J(['updateMany', 'audit']), 'a failed record: nothing turned on, no codes');
  const raced = await run({ claim: 1, on: 0 });
  check(!!raced.err && !raced.steps.some((x) => x[0] === 'codes'), 'a switch-on that found it changed: refused, no codes');
}

// ── Sources ──────────────────────────────────────────────────────────────────
const ctl = readFileSync(join(here, '..', 'src/auth/auth.controller.ts'), 'utf8');
for (const r of ["@Get('mfa/enrol')", "@Post('mfa/enrol/setup')", "@Post('mfa/enrol/confirm')"]) {
  const at = ctl.indexOf(r);
  const block = ctl.slice(Math.max(0, at - 120), at + 60);
  check(at > 0 && /@RateLimit\(10\)/.test(ctl.slice(at, at + 120)) && /@Public\(\)/.test(block), `${r} is public and rate-limited`);
}
check(/mfaEnrolment: true \} \};/.test(ctl), 'the login answer for an enrolment carries no token');

console.log(`unit-password-mfa-policy: ${pass} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
