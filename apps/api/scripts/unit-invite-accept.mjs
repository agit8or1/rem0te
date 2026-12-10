#!/usr/bin/env node
/**
 * Unit proof of 0.166 (in.invite-accept-flow, §157): accepting an invitation.
 * Against the compiled code with an in-memory Prisma stand-in; no database,
 * no network.
 *
 *   - invite-accept.ts: the token's shape, its SHA-256 (the same as 0149's
 *     Postgres formula, checked as text), the password floor and ceiling, the
 *     tenant minimum clamped, every decision of the account and membership
 *     table, and enrolment only when required and not yet enrolled;
 *   - InviteAcceptService.accept, in order: a refused token or password
 *     touches nothing; the first database call is the one conditional
 *     UPDATE … RETURNING (nothing read first); no row is 410 and nothing else
 *     happens; a tenant minimum refused, or a failed audit record, puts the
 *     invitation back conditionally on the time it set; a refused account
 *     sets no password; an existing account writes nothing about itself; a
 *     new person's password is one conditional write from INVITED or DELETED;
 *     the audit meta is ids and closed values; the ticket is minted only for
 *     an MFA-required, unenrolled person, under its own secret;
 *   - the ticket: missing, forged with the session secret, for another
 *     purpose, or older than the account's revocation point is refused.
 *
 *   cd apps/api && npx nest build && node scripts/unit-invite-accept.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const { JwtService } = require('@nestjs/jwt');
const P = require(join(dist, 'auth/invite-accept.js'));
const { InviteAcceptService, ENROL_COOKIE } = require(join(dist, 'auth/invite-accept.service.js'));

let pass = 0; const failures = [];
const check = (c, n, d = '') => { if (c) pass++; else failures.push(`${n}${d ? ` — ${d}` : ''}`); };
const J = JSON.stringify;
const sha = (s) => createHash('sha256').update(s, 'utf8').digest('hex');
const tok = 'a'.repeat(64);
const PW = 'a-good-password-123';

// ── Pure ────────────────────────────────────────────────────────────────────
const src = readFileSync(join(here, '..', 'src/auth/invite-accept.ts'), 'utf8');
check([...src.matchAll(/^import\b[^;]*from '([^']+)';/gm)].map((m) => m[1]).join() === 'node:crypto', 'invite-accept.ts imports only node:crypto');
check(!/Date\.now|new Date\(|process\./.test(src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '')), 'invite-accept.ts reads no clock or environment');
check(P.inviteTokenHash(tok) === sha(tok) && /^[0-9a-f]{64}$/.test(P.inviteTokenHash('x')), 'the stored form is the hex SHA-256 of the token');
const mig = readFileSync(join(here, '..', 'prisma/migrations/0149_invitation_token_hash/migration.sql'), 'utf8');
check(/UPDATE "Invitation" SET "tokenHash" = encode\(sha256\(convert_to\("token", 'UTF8'\)\), 'hex'\);/.test(mig) && /DROP COLUMN "token";/.test(mig)
  && /CHECK \("tokenHash" ~ '\^\[0-9a-f\]\{64\}\$'\)/.test(mig) && /CREATE UNIQUE INDEX "Invitation_tokenHash_key"/.test(mig),
  '0149 hashes every pending invitation the same way, drops the clear column, CHECKs the hash and keeps it unique');
for (const [t, ok] of [[tok, true], ['A'.repeat(64), false], ['a'.repeat(63), false], ['a'.repeat(65), false], [null, false], [42, false], ['', false]]) {
  check((P.tokenProblem(t) === null) === ok, `tokenProblem(${J(t)?.slice(0, 12)}) ${ok ? 'accepts' : 'refuses'}`);
}
for (const [p, ok] of [['x'.repeat(11), false], ['x'.repeat(12), true], ['x'.repeat(256), true], ['x'.repeat(257), false], [undefined, false]]) {
  check((P.passwordProblem(p) === null) === ok, `passwordProblem(length ${p?.length}) ${ok ? 'accepts' : 'refuses'}`);
}
// 0.178 (§168): the tenant's rule moved to password-policy.ts (unit-password-policy.mjs).
check(P.tenantMinLength === undefined && P.tenantPasswordProblem === undefined, 'the 0.166 tenant-minimum helpers are gone: one rule, password-policy.ts');
const D = (user, membership) => J(P.inviteDecision({ user, membership }));
const mm = (isActive = true, businessActive = true) => ({ isActive, businessActive });
const table = [
  [null, mm(), { kind: 'refused', code: 'INVITE_ACCOUNT_GONE' }],
  [{ status: 'SUSPENDED' }, mm(), { kind: 'refused', code: 'INVITE_ACCOUNT_INACTIVE' }],
  [{ status: 'INVITED' }, null, { kind: 'refused', code: 'INVITE_MEMBERSHIP_INACTIVE' }],
  [{ status: 'INVITED' }, mm(false), { kind: 'refused', code: 'INVITE_MEMBERSHIP_INACTIVE' }],
  [{ status: 'INVITED' }, mm(true, false), { kind: 'refused', code: 'INVITE_BUSINESS_INACTIVE' }],
  [{ status: 'ACTIVE' }, mm(), { kind: 'existing_account' }],
  [{ status: 'ACTIVE' }, mm(true, null), { kind: 'existing_account' }],
  [{ status: 'INVITED' }, mm(), { kind: 'set_password' }],
  [{ status: 'DELETED' }, mm(), { kind: 'set_password' }],
  [{ status: 'DELETED' }, null, { kind: 'refused', code: 'INVITE_MEMBERSHIP_INACTIVE' }],
  [{ status: 'SOMETHING_NEW' }, mm(), { kind: 'refused', code: 'INVITE_ACCOUNT_INACTIVE' }],
];
for (const [u, m, want] of table) check(D(u, m) === J(want), `inviteDecision(${J(u)}, ${J(m)}) is ${J(want)}`, D(u, m));
check(P.needsEnrolment(true, false) && !P.needsEnrolment(true, true) && !P.needsEnrolment(false, false), 'enrolment only when required and not yet enrolled');
for (const c of ['INVITE_NOT_VALID', 'PASSWORD_POLICY', 'INVITE_ACCOUNT_GONE', 'INVITE_ACCOUNT_INACTIVE', 'INVITE_MEMBERSHIP_INACTIVE', 'INVITE_BUSINESS_INACTIVE']) {
  check(typeof P.INVITE_MESSAGES[c] === 'string' && P.INVITE_MESSAGES[c].length > 20, `${c} has words`);
}

// ── The service, with an in-memory Prisma ───────────────────────────────────
const SECRET = 'unit-jwt-secret-'.padEnd(64, 'x');
const jwt = new JwtService({});
const config = { get: (k) => (k === 'JWT_SECRET' ? SECRET : undefined) };
function world(o = {}) {
  const calls = [];
  const acceptedAt = new Date('2026-12-09T10:00:00.000Z');
  const user = o.user === undefined
    ? { id: 'u1', status: 'INVITED', memberships: [{ id: 'm1', customerId: 'b1', isActive: true, customer: { isActive: true, isArchived: false } }], mfaMethods: [] }
    : o.user;
  const prisma = {
    $queryRaw: async (strings, ...values) => { calls.push(['$queryRaw', strings.join('?'), values]); return o.consumed === false ? [] : [{ id: 'inv1', tenantId: 't1', email: 'p@test.invalid', acceptedAt }]; },
    invitation: { updateMany: async (a) => { calls.push(['invitation.updateMany', a]); return { count: 1 }; } },
    tenantSettings: { findUnique: async (a) => { calls.push(['tenantSettings.findUnique', a]); return o.settings ?? { requireMfa: false, passwordMinLength: 12 }; } },
    user: {
      findUnique: async (a) => { calls.push(['user.findUnique', a]); return a.select?.sessionsValidAfter ? (o.ticketUser ?? { id: 'u1', status: 'ACTIVE', sessionsValidAfter: null }) : user; },
      updateMany: async (a) => { calls.push(['user.updateMany', a]); return { count: o.setCount ?? 1 }; },
    },
  };
  const audit = {
    log: async (a) => { calls.push(['audit.log', a]); },
    logOrFail: async (a) => { calls.push(['audit.logOrFail', a]); if (o.auditFails) { const e = new Error('AUDIT_UNAVAILABLE'); e.status = 503; throw e; } },
  };
  const mfa = { generateTotpSetup: async (id) => { calls.push(['mfa.setup', id]); return { secret: 'S' }; }, confirmTotpEnrollment: async (id) => { calls.push(['mfa.confirm', id]); return { recoveryCodes: ['c1'] }; } };
  const auth = { signInVerifiedUser: async (...a) => { calls.push(['auth.signIn', a]); return { accessToken: 'AT' }; } };
  const svc = new InviteAcceptService(prisma, audit, mfa, auth, jwt, config);
  return { svc, calls, acceptedAt };
}
const names = (calls) => calls.map((c) => c[0]);
const status = async (p) => { try { await p; return 200; } catch (e) { return [e.getStatus?.() ?? e.status ?? 0, e.getResponse?.()?.code ?? e.message]; } };

{
  const w = world();
  check(J(await status(w.svc.accept('bad', PW, 'ip', 'ua'))) === J([410, 'INVITE_NOT_VALID']) && w.calls.length === 0, 'a malformed token: 410 and no database call');
  check(J(await status(w.svc.accept(tok, 'short', 'ip', 'ua'))) === J([400, 'PASSWORD_POLICY']) && w.calls.length === 0, 'a short password: 400 and no database call');
}
{
  const w = world();
  const r = await w.svc.accept(tok, PW, 'ip', 'ua');
  const n = names(w.calls);
  check(n[0] === '$queryRaw', 'the first database call is the consume: nothing is read first', n.join(' → '));
  const [, sql, vals] = w.calls[0];
  check(/UPDATE "Invitation" SET "acceptedAt" = now\(\)\s+WHERE "tokenHash" = \? AND "acceptedAt" IS NULL AND "expiresAt" > now\(\)\s+RETURNING/.test(sql) && J(vals) === J([sha(tok)]),
    'one conditional UPDATE … RETURNING on the hash, unaccepted and unexpired; the token itself never reaches SQL', sql);
  check(J(n) === J(['$queryRaw', 'tenantSettings.findUnique', 'user.findUnique', 'audit.logOrFail', 'user.updateMany']), 'then the tenant, the account, the record, the password', n.join(' → '));
  const up = w.calls.find((c) => c[0] === 'user.updateMany')[1];
  check(J(up.where) === J({ id: 'u1', status: { in: ['INVITED', 'DELETED'] } }) && up.data.status === 'ACTIVE' && /^\$argon2id\$/.test(up.data.passwordHash) && up.data.sessionsValidAfter instanceof Date,
    'the password is one conditional write from INVITED or DELETED, argon2id, with a revocation point', J(up.where));
  const a = w.calls.find((c) => c[0] === 'audit.logOrFail')[1];
  check(a.action === 'USER_INVITE_ACCEPTED' && a.resource === 'membership' && a.resourceId === 'm1' && a.actorId === 'u1'
    && J(Object.keys(a.meta).sort()) === J(['invitationId', 'mfaEnrolment', 'outcome', 'userId']) && a.meta.outcome === 'password_set' && !J(a).includes(tok) && !J(a).includes(PW) && !J(a).includes('p@test.invalid'),
    'USER_INVITE_ACCEPTED: ids and closed values, no token, password or email', J(a));
  check(r.outcome === 'password_set' && r.mfaEnrolment === false && r.ticket === null, 'no ticket when MFA is not required');
}
{
  const w = world({ consumed: false });
  check(J(await status(w.svc.accept(tok, PW, 'ip', 'ua'))) === J([410, 'INVITE_NOT_VALID']) && J(names(w.calls)) === J(['$queryRaw']), 'nothing consumed: 410, and nothing else is read or written');
}
{
  const w = world({ settings: { requireMfa: false, passwordMinLength: 30 } });
  const s = await status(w.svc.accept(tok, PW, 'ip', 'ua'));
  const put = w.calls.find((c) => c[0] === 'invitation.updateMany')?.[1];
  check(s[0] === 400 && s[1] === 'PASSWORD_POLICY' && J(put?.where) === J({ id: 'inv1', acceptedAt: w.acceptedAt }) && put?.data.acceptedAt === null && !names(w.calls).includes('user.updateMany'),
    'under the tenant minimum: 400, the invitation put back conditionally on the time it set, no password', J(s));
}
{
  // 0.178 (§168): mixed case and a special character, when the tenant asks.
  const w = world({ settings: { requireMfa: false, passwordMinLength: 12, passwordRequireMixed: true, passwordRequireSpecial: true } });
  const s = await status(w.svc.accept(tok, PW, 'ip', 'ua'));
  const sel = w.calls.find((c) => c[0] === 'tenantSettings.findUnique')?.[1]?.select ?? {};
  check(s[0] === 400 && s[1] === 'PASSWORD_POLICY' && !names(w.calls).includes('user.updateMany') && names(w.calls).includes('invitation.updateMany')
    && sel.passwordRequireMixed === true && sel.passwordRequireSpecial === true && sel.requireMfa === true,
    'no upper-case letter under a mixed-case rule: 400, the invitation put back, no password; one settings read for the rule and requireMfa', J(s));
  const w2 = world({ settings: { requireMfa: false, passwordMinLength: 12, passwordRequireMixed: true, passwordRequireSpecial: true } });
  check((await w2.svc.accept(tok, 'A-good-password-123', 'ip', 'ua')).outcome === 'password_set', 'a password meeting the whole rule is set');
}
{
  const w = world({ auditFails: true });
  await status(w.svc.accept(tok, PW, 'ip', 'ua'));
  const n = names(w.calls);
  check(n.indexOf('invitation.updateMany') > n.indexOf('audit.logOrFail') && !n.includes('user.updateMany'), 'a failed record puts the invitation back and sets no password', n.join(' → '));
}
for (const [label, user, code] of [
  ['a removed membership', { id: 'u1', status: 'DELETED', memberships: [], mfaMethods: [] }, 'INVITE_MEMBERSHIP_INACTIVE'],
  ['a suspended account', { id: 'u1', status: 'SUSPENDED', memberships: [{ id: 'm1', customerId: 'b1', isActive: false, customer: { isActive: true, isArchived: false } }], mfaMethods: [] }, 'INVITE_ACCOUNT_INACTIVE'],
  ['an archived business', { id: 'u1', status: 'INVITED', memberships: [{ id: 'm1', customerId: 'b1', isActive: true, customer: { isActive: true, isArchived: true } }], mfaMethods: [] }, 'INVITE_BUSINESS_INACTIVE'],
  ['no account', null, 'INVITE_ACCOUNT_GONE'],
]) {
  const w = world({ user });
  const s = await status(w.svc.accept(tok, PW, 'ip', 'ua'));
  const n = names(w.calls);
  check(s[0] === 403 && s[1] === code && !n.includes('user.updateMany') && !n.includes('invitation.updateMany') && !n.includes('audit.logOrFail') && n.includes('audit.log'),
    `${label}: 403 ${code}, no password, the invitation stays used, the refusal recorded`, `${J(s)} ${n.join(' → ')}`);
}
{
  const w = world({ user: { id: 'u1', status: 'ACTIVE', memberships: [{ id: 'm1', customerId: 'b1', isActive: true, customer: { isActive: true, isArchived: false } }], mfaMethods: [] }, settings: { requireMfa: true } });
  const r = await w.svc.accept(tok, PW, 'ip', 'ua');
  check(r.outcome === 'existing_account' && r.ticket === null && !names(w.calls).includes('user.updateMany'), 'an existing account: nothing about it is written, no ticket even where MFA is required');
}
{
  const w = world({ settings: { requireMfa: true } });
  const r = await w.svc.accept(tok, PW, 'ip', 'ua');
  check(r.mfaEnrolment === true && typeof r.ticket === 'string', 'MFA required and not enrolled: a ticket');
  const p = jwt.decode(r.ticket);
  check(p.purpose === 'invite-enrol' && p.sub === 'u1' && p.inv === 'inv1' && p.exp - p.iat <= 15 * 60, 'the ticket names the person and invitation, for 15 minutes', J(p));
  let wrong = false; try { jwt.verify(r.ticket, { secret: SECRET }); wrong = true; } catch { /* expected */ }
  check(!wrong, 'the ticket is not signed with the session secret');
  const w2 = world();
  const setup = await w2.svc.enrolSetup(r.ticket);
  check(setup.secret === 'S', 'the ticket opens enrolment setup');
  const forged = jwt.sign({ sub: 'u1', purpose: 'invite-enrol' }, { secret: SECRET });
  check((await status(w2.svc.enrolSetup(forged)))[0] === 401, 'a ticket signed with the session secret is refused');
  check((await status(w2.svc.enrolSetup(undefined)))[0] === 401, 'no ticket is refused');
  const w3 = world({ ticketUser: { id: 'u1', status: 'ACTIVE', sessionsValidAfter: new Date(Date.now() + 60_000) } });
  check((await status(w3.svc.enrolSetup(r.ticket)))[0] === 401, 'a ticket older than the account\'s revocation point is refused');
  const w4 = world({ ticketUser: { id: 'u1', status: 'SUSPENDED', sessionsValidAfter: null } });
  check((await status(w4.svc.enrolSetup(r.ticket)))[0] === 401, 'a suspended account\'s ticket is refused');
  const w5 = world();
  const c = await w5.svc.enrolConfirm(r.ticket, '123456', 'ip', 'ua');
  const n5 = names(w5.calls);
  check(c.accessToken === 'AT' && J(c.recoveryCodes) === J(['c1']) && n5.indexOf('mfa.confirm') < n5.indexOf('auth.signIn'), 'confirm enrols first, then signs in');
  const sig = w5.calls.find((x) => x[0] === 'auth.signIn')[1];
  check(sig[3] === 'invite' && sig[4] === true, 'the session is method invite, with MFA satisfied by the code', J(sig));
  check(ENROL_COOKIE === 'invite_enrol', 'the ticket cookie is invite_enrol');
}

// ── Sources ─────────────────────────────────────────────────────────────────
const ctl = readFileSync(join(here, '..', 'src/auth/invite-accept.controller.ts'), 'utf8');
check((ctl.match(/@Public\(\)\s*\n\s*@Post\('[^']+'\)\s*\n\s*@HttpCode\(HttpStatus\.OK\)\s*\n\s*@RateLimit\(10\)/g) ?? []).length === 3, 'three public POSTs, each rate-limited');
check((ctl.match(/path: '\/api\/v1\/auth\/invite'/g) ?? []).length === 2 && /httpOnly: true, secure: secure\(\), sameSite: 'strict',\s*\n\s*maxAge: ENROL_TICKET_MINUTES/.test(ctl), 'the ticket cookie is HttpOnly, Strict, Secure in production and scoped to /api/v1/auth/invite');

console.log(`${failures.length ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${failures.length} failed\x1b[0m`);
if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
