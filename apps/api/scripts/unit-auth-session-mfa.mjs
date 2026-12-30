#!/usr/bin/env node
/**
 * 0.314 (quality.coverage-security-95): regression tests for two of the least
 * covered security-sensitive API files, against dist/ (run `npx nest build`
 * first), with in-memory stand-ins for Prisma and the audit log (no database):
 *
 *   - auth/strategies/jwt.strategy.ts — JwtStrategy.validate, which turns a
 *     verified session token into the request's identity: it must refuse a
 *     pre-MFA token, a token carrying a machine or a foreign claim, a
 *     deleted, suspended or revoked account, a disabled platform container
 *     or customer, and a member who lost their membership with no other
 *     access; it must take role, business and capabilities from the
 *     database, never the token, drop per-request fields smuggled into a
 *     token, honour the active-business header only through the resolver,
 *     and replace the user's own role with a technician assignment's.
 *   - mfa/mfa.service.ts — MfaService: the encryption key check, TOTP setup
 *     (never over an active authenticator), enrolment (single use, the audit
 *     record before the switch-on, recovery codes), verification (single
 *     use, per-account lockout after five failures, cleared on success),
 *     recovery codes (single use, case-insensitive, lockout), disable (needs
 *     a current code, revokes sessions), reset and status.
 *   - apikeys/apikeys.service.ts — ApiKeysService: a key is minted only in
 *     the actor's business, with a valid scope and a fresh confirmation; the
 *     raw key leaves once and only its SHA-256 is stored; a failed audit
 *     record withholds it and removes the row; revoke is scoped and
 *     idempotent; resolveBearer refuses a malformed, unknown, revoked,
 *     expired, unscoped, disabled-business or disabled-container key and one whose creator is
 *     no longer an active owner; the list warns about a credential scope in
 *     a business mapped to ClientSt0r.
 *
 *   node apps/api/scripts/unit-auth-session-mfa.mjs
 */
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { setImmediate } from 'node:timers';
import { fileURLToPath } from 'node:url';
import { randomBytes, randomUUID } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const otplib = require('otplib');
const { JwtStrategy } = require(join(dist, 'auth/strategies/jwt.strategy.js'));
const { MfaService } = require(join(dist, 'mfa/mfa.service.js'));
const { ApiKeysService, API_SCOPES } = require(join(dist, 'apikeys/apikeys.service.js'));
const { apiKeyHash } = require(join(dist, 'apikeys/bearer.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  ✓ ${n}`); } else { fail++; console.log(`  ✗ ${n}${d ? `\n      ${d}` : ''}`); } };
const section = (t) => console.log(`\n${t}`);
const rejects = async (p, re) => { try { await p; return false; } catch (e) { return re ? re.test(String(e?.message ?? e)) : true; } };

// ── JwtStrategy.validate ────────────────────────────────────────────────────
section('JwtStrategy.validate: a verified token becomes the request identity only through the database (0.314)');
{
  const SECRET = randomBytes(32).toString('hex');
  const db = { users: new Map(), tenants: new Map(), memberships: [] };
  const prisma = {
    user: { findUnique: async ({ where }) => db.users.get(where.id) ?? null },
    tenant: { findUnique: async ({ where }) => db.tenants.get(where.id) ?? null },
    membership: {
      findFirst: async ({ where }) => db.memberships.find((m) => m.userId === where.userId && m.isActive === where.isActive) ?? null,
      findUnique: async ({ where }) => db.memberships.find((m) => m.userId === where.userId_tenantId.userId && m.tenantId === where.userId_tenantId.tenantId) ?? null,
    },
  };
  let extras = { technician: null, assignedBusinessIds: [], platformPermissions: [] };
  const asked = [];
  const actors = { resolveExtras: async (sub, own, requested) => { asked.push({ sub, own, requested }); return extras; } };
  const strat = new JwtStrategy({ get: (k) => (k === 'JWT_SECRET' ? SECRET : undefined) }, prisma, actors);
  const req = (h = {}, cookies = {}) => ({ headers: h, cookies });
  const T = randomUUID(), U = randomUUID(), B1 = randomUUID(), B2 = randomUUID();
  const now = Math.floor(Date.now() / 1000);
  db.users.set(U, { id: U, status: 'ACTIVE', isPlatformAdmin: false, sessionsValidAfter: null });
  db.tenants.set(T, { id: T, isActive: true });
  const member = { userId: U, tenantId: T, isActive: true, customerId: B1, capabilities: ['computers:view'], role: { type: 'BUSINESS_USER' }, customer: { id: B1, isActive: true, isArchived: false } };
  db.memberships.push(member);
  const tok = (o = {}) => ({ sub: U, email: 'u@test.invalid', tenantId: T, businessId: B1, roleType: 'BUSINESS_OWNER', isPlatformAdmin: true, mfaVerified: true, capabilities: ['*'], iat: now, sid: 's1', ...o });

  let r = await strat.validate(req(), tok());
  check(r.roleType === 'BUSINESS_USER' && r.businessId === B1 && r.customerId === B1 && JSON.stringify(r.capabilities) === '["computers:view"]' && r.isPlatformAdmin === false,
    'role, business and capabilities come from the membership, and platform admin from the user row, never from the token\'s claims', JSON.stringify({ role: r.roleType, caps: r.capabilities, pa: r.isPlatformAdmin }));
  check(r.validAfterMs === null && r.ownBusinessId === B1 && Array.isArray(r.assignedBusinessIds), 'the revocation point and the own business are resolved per request');
  r = await strat.validate(req(), tok({ technician: { businessId: B2, capabilities: ['*'] }, assignedBusinessIds: [B2], platformPermissions: ['platform.all'], ownBusinessId: B2, validAfterMs: 0 }));
  check(r.technician === null && r.assignedBusinessIds.length === 0 && r.platformPermissions.length === 0 && r.ownBusinessId === B1 && r.validAfterMs === null,
    'per-request fields smuggled into a token are dropped before anything reads them');
  check(await rejects(strat.validate(req(), tok({ machine: { keyId: 'k' } })), /Not a Rem0te session/), 'a token carrying a machine principal is refused (only the API key guard sets one)');
  check(await rejects(strat.validate(req(), tok({ partial: true })), /Multi-factor/), 'a pre-MFA (partial) token is not a session');
  for (const claim of ['iss', 'aud', 'jti', 'scope']) {
    check(await rejects(strat.validate(req(), tok({ [claim]: 'x' })), /Not a Rem0te session/), `a token with a foreign claim (${claim}) is refused`);
  }
  check(await rejects(strat.validate(req(), tok({ sub: randomUUID() })), /Account not found/), 'an unknown account is refused');
  db.users.set(U, { ...db.users.get(U), status: 'DELETED' });
  check(await rejects(strat.validate(req(), tok()), /Account not found/), 'a deleted account is refused');
  db.users.set(U, { ...db.users.get(U), status: 'SUSPENDED' });
  check(await rejects(strat.validate(req(), tok()), /suspended/), 'a suspended account is refused');
  db.users.set(U, { ...db.users.get(U), status: 'ACTIVE', sessionsValidAfter: new Date((now + 5) * 1000) });
  check(await rejects(strat.validate(req(), tok()), /session has ended/), 'a token issued before the account\'s revocation point (sign-out, password or MFA change) is refused');
  r = await strat.validate(req(), tok({ iat: now + 5 }));
  check(r.validAfterMs === (now + 5) * 1000, 'one issued at or after it is accepted and carries the revocation point for the step-up check');
  db.users.set(U, { ...db.users.get(U), sessionsValidAfter: null });

  db.tenants.set(T, { id: T, isActive: false });
  check(await rejects(strat.validate(req(), tok()), /disabled/), 'a disabled platform container is refused');
  db.tenants.delete(T);
  check(await rejects(strat.validate(req(), tok()), /no longer exists/), 'a removed platform container is refused');
  db.tenants.set(T, { id: T, isActive: true });
  member.customer.isActive = false;
  check(await rejects(strat.validate(req(), tok()), /customer is disabled/), 'a disabled customer locks out its own users at once');
  member.customer.isActive = true; member.customer.isArchived = true;
  check(await rejects(strat.validate(req(), tok()), /customer is disabled/), 'so does an archived one');
  member.customer.isArchived = false;
  db.users.set(U, { ...db.users.get(U), isPlatformAdmin: true });
  member.customer.isActive = false;
  r = await strat.validate(req(), tok());
  check(r.isPlatformAdmin === true && r.businessId === B1, 'a platform administrator is not locked out by a disabled customer');
  member.customer.isActive = true;
  db.users.set(U, { ...db.users.get(U), isPlatformAdmin: false });

  member.isActive = false;
  check(await rejects(strat.validate(req(), tok()), /no longer active/), 'an inactive membership with no assignment and no platform permission is refused');
  extras = { technician: null, assignedBusinessIds: [B2], platformPermissions: [] };
  r = await strat.validate(req(), tok());
  check(r.roleType === null && r.businessId === null && r.capabilities.length === 0 && r.assignedBusinessIds[0] === B2, 'one with a technician assignment is admitted with no role, business or capability of its own');
  member.isActive = true;

  extras = { technician: { businessId: B2, capabilities: ['computers:view', 'remote:connect'] }, assignedBusinessIds: [B2], platformPermissions: [] };
  asked.length = 0;
  r = await strat.validate(req({ 'x-rem0te-business': B2 }), tok());
  check(r.roleType === null && r.businessId === B2 && r.customerId === B2 && r.capabilities.join() === 'computers:view,remote:connect' && r.ownBusinessId === B1,
    'acting through an assignment: the assignment\'s business and capabilities, and none of the user\'s own role (an owner at home is not an owner there)');
  check(asked[0]?.requested === B2 && asked[0]?.own === B1, 'the active-business header is handed to the resolver with the own business, never applied directly');
  asked.length = 0;
  await strat.validate(req({ 'x-rem0te-business': [B2, B1] }), tok());
  await strat.validate(req({}, { rem0te_business: B2 }), tok());
  check(asked[0]?.requested === B2 && asked[1]?.requested === B2, 'a repeated header takes its first value; the web app\'s cookie is the fallback');
  extras = { technician: null, assignedBusinessIds: [], platformPermissions: [] };

  // A token with no platform container resolves from the database as well (it used to keep its claims).
  r = await strat.validate(req(), tok({ tenantId: null }));
  check(r.roleType === 'BUSINESS_USER' && r.businessId === B1 && r.capabilities.join() === 'computers:view', 'a token with no platform container takes its role and business from the active membership too');
  member.customer.isArchived = true;
  check(await rejects(strat.validate(req(), tok({ tenantId: null })), /customer is disabled/), 'and is locked out by an archived customer');
  member.customer.isArchived = false;
  member.isActive = false;
  r = await strat.validate(req(), tok({ tenantId: null, roleType: 'BUSINESS_OWNER', capabilities: ['*'] }));
  check(r.roleType === null && r.businessId === null && r.capabilities.length === 0, 'with no active membership it keeps nothing the token claimed');
  db.users.set(U, { ...db.users.get(U), isPlatformAdmin: true });
  r = await strat.validate(req(), tok({ tenantId: null, roleType: 'PLATFORM_ADMIN', businessId: null }));
  check(r.isPlatformAdmin === true && r.roleType === 'PLATFORM_ADMIN', 'a platform administrator with no membership keeps working');
  member.isActive = true;
}

// ── MfaService ──────────────────────────────────────────────────────────────
section('MfaService: setup, enrolment, verification, lockout, recovery codes, disable and reset (0.314)');
{
  const KEY = randomBytes(32).toString('hex');
  const cfg = (k) => ({ get: (n, d) => (n === 'ENCRYPTION_KEY' ? k : d) });
  for (const [bad, why] of [[undefined, 'missing'], ['abc', 'short'], ['0'.repeat(64), 'all zero'], ['g'.repeat(64), 'not hex']]) {
    let threw = false; try { new MfaService({}, cfg(bad), {}); } catch { threw = true; }
    check(threw, `refuses to start with an ENCRYPTION_KEY that is ${why}`);
  }
  const db = { users: new Map(), methods: [], lockouts: new Map() };
  const audit = { rows: [], failNext: false };
  const auditSvc = {
    log: async (r) => { audit.rows.push(r); },
    logOrFail: async (r) => { if (audit.failNext) { audit.failNext = false; throw new Error('audit unavailable'); } audit.rows.push(r); },
  };
  const match = (m, w) => Object.entries(w).every(([k, v]) => {
    if (k === 'OR') return v.some((o) => match(m, o));
    if (v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Date)) {
      if ('lt' in v) return m[k] !== null && m[k] !== undefined && m[k] < v.lt;
      return false;
    }
    return m[k] === v;
  });
  const prisma = {
    user: {
      findUnique: async ({ where }) => db.users.get(where.id) ?? null,
      update: async ({ where, data }) => { const u = { ...db.users.get(where.id), ...data }; db.users.set(where.id, u); return u; },
    },
    userMfaMethod: {
      findFirst: async ({ where }) => db.methods.find((m) => match(m, where)) ?? null,
      findMany: async ({ where }) => db.methods.filter((m) => match(m, where)),
      count: async ({ where }) => db.methods.filter((m) => match(m, where)).length,
      create: async ({ data }) => { const m = { id: randomUUID(), lastTotpStep: null, usedAt: null, codeHash: null, totpSecret: null, ...data }; db.methods.push(m); return m; },
      update: async ({ where, data }) => { const m = db.methods.find((x) => x.id === where.id); Object.assign(m, data); return m; },
      updateMany: async ({ where, data }) => { const ms = db.methods.filter((m) => match(m, where)); for (const m of ms) Object.assign(m, data); return { count: ms.length }; },
      deleteMany: async ({ where }) => { const before = db.methods.length; db.methods = db.methods.filter((m) => !match(m, where)); return { count: before - db.methods.length }; },
    },
    mfaLockout: {
      findUnique: async ({ where }) => db.lockouts.get(`${where.userId_kind.userId}:${where.userId_kind.kind}`) ?? null,
      deleteMany: async ({ where }) => { db.lockouts.delete(`${where.userId}:${where.kind}`); return { count: 1 }; },
    },
    // The atomic upsert in fail(): count within the window, lock on the fifth.
    $queryRaw: async (sql) => {
      const [userId, kind, fresh, now] = sql.values;
      const k = `${userId}:${kind}`; const row = db.lockouts.get(k);
      let next;
      if (!row || row.until <= now) next = { count: 1, until: fresh };
      else next = { count: row.count + 1, until: row.count + 1 >= 5 ? fresh : row.until };
      db.lockouts.set(k, next);
      return [{ count: next.count }];
    },
  };
  const mfa = new MfaService(prisma, cfg(KEY), auditSvc);
  const U = randomUUID();
  db.users.set(U, { id: U, email: 'mfa@test.invalid', sessionsValidAfter: null });
  const code = (secret, ms = Date.now()) => otplib.generateSync({ secret, epoch: Math.floor(ms / 1000), period: 30, digits: 6, algorithm: 'sha1' });
  const wrong = (c) => String((Number(c) + 1) % 1_000_000).padStart(6, '0');

  check(await rejects(mfa.generateTotpSetup(randomUUID()), /User not found/), 'setup for an unknown user is refused');
  const setup = await mfa.generateTotpSetup(U);
  const stored = db.methods.find((m) => m.type === 'TOTP');
  check(/^[A-Z2-7]{32}$/.test(setup.secret) && setup.otpauthUrl.startsWith('otpauth://totp/') && setup.qrCodeUrl.startsWith('data:image/png;base64,'), 'setup returns a base32 secret, its otpauth URI and a QR code');
  check(stored && stored.isActive === false && !stored.totpSecret.includes(setup.secret) && /^[0-9a-f]{24}:[0-9a-f]{32}:[0-9a-f]+$/.test(stored.totpSecret),
    'the secret is stored sealed (AES-256-GCM, 12-byte IV, 16-byte tag), never in clear, and the method stays off until confirmed');
  const setup2 = await mfa.generateTotpSetup(U);
  check(db.methods.filter((m) => m.type === 'TOTP').length === 1 && setup2.secret !== setup.secret, 'a second setup before confirming replaces the pending secret, not a second method');
  const S = setup2.secret;
  check(await rejects(mfa.confirmTotpEnrollment(randomUUID(), '000000'), /not initiated/), 'confirming with no setup is refused');
  check(await rejects(mfa.confirmTotpEnrollment(U, wrong(code(S))), /Invalid TOTP code/), 'a wrong code does not enrol');
  audit.failNext = true;
  check(await rejects(mfa.confirmTotpEnrollment(U, code(S)), /audit unavailable/) && db.methods.find((m) => m.type === 'TOTP').isActive === false && db.methods.filter((m) => m.type === 'RECOVERY_CODE').length === 0,
    'when the audit record cannot be written the enrolment is refused: the factor stays off and no recovery code exists');
  db.methods.find((m) => m.type === 'TOTP').lastTotpStep = null;
  const enrolCode = code(S); // reused below: the replay checks must present the very same code
  const { recoveryCodes } = await mfa.confirmTotpEnrollment(U, enrolCode);
  check(recoveryCodes.length === 10 && recoveryCodes.every((c) => /^[0-9A-F]{10}$/.test(c)) && new Set(recoveryCodes).size === 10, 'enrolment gives ten distinct recovery codes');
  const rc = db.methods.filter((m) => m.type === 'RECOVERY_CODE');
  check(rc.length === 10 && rc.every((m) => m.codeHash?.startsWith('$argon2id$') && !recoveryCodes.some((c) => m.codeHash.includes(c))), 'recovery codes are stored as argon2id hashes only');
  check(audit.rows.some((a) => a.action === 'MFA_ENROLLED' && a.resourceId === U), 'the enrolment is audited (MFA_ENROLLED)');
  check(await rejects(mfa.confirmTotpEnrollment(U, enrolCode), /already on/), 'confirming again is refused');
  check(await rejects(mfa.generateTotpSetup(U), /already on/), 'a new setup over an active authenticator is refused (no downgrade without a code)');
  check(JSON.stringify(await mfa.getTotpStatus(U)) === JSON.stringify({ enrolled: true, recoveryCodesRemaining: 10 }), 'status: enrolled, ten recovery codes');

  check(await mfa.verifyTotp(U, enrolCode) === false, 'the code used to enrol cannot be used again (single use per step)');
  const totp = db.methods.find((m) => m.type === 'TOTP');
  totp.lastTotpStep = Math.floor(Date.now() / 30_000) - 2;
  const s0 = Math.floor(Date.now() / 30_000); const c2 = code(S);
  check(await mfa.verifyTotp(U, c2) === true && totp.lastTotpStep >= s0 && totp.lastTotpStep <= s0 + 1, 'a current code verifies once and records its step');
  check(await mfa.verifyTotp(U, c2) === false, 'and is refused the second time (replay)');
  check(await mfa.verifyTotp(randomUUID(), code(S)) === false, 'an account with no active authenticator never verifies');

  // Lockout: five failures lock, a correct code is then refused, and success clears.
  db.lockouts.clear();
  totp.lastTotpStep = null;
  for (let i = 0; i < 4; i++) await mfa.verifyTotp(U, wrong(code(S)));
  check(db.lockouts.get(`${U}:totp`)?.count === 4 && !audit.rows.some((a) => a.meta?.reason === 'totp_lockout'), 'four failures are counted without a lockout');
  check(await mfa.verifyTotp(U, code(S)) === true && !db.lockouts.has(`${U}:totp`), 'a correct code before the fifth failure verifies and clears the count');
  totp.lastTotpStep = null;
  for (let i = 0; i < 5; i++) await mfa.verifyTotp(U, wrong(code(S)));
  check(audit.rows.some((a) => a.action === 'LOGIN_FAILURE' && a.meta?.reason === 'totp_lockout' && a.meta?.attempts === 5), 'the fifth failure locks the account\'s TOTP path and is audited');
  check(await mfa.verifyTotp(U, code(S)) === false && audit.rows.some((a) => a.meta?.reason === 'totp_locked'), 'while locked even a correct code is refused, and that is audited');
  db.lockouts.set(`${U}:totp`, { count: 5, until: new Date(Date.now() - 1) });
  check(await mfa.verifyTotp(U, code(S)) === true, 'after the lockout window a correct code works again');

  // Recovery codes.
  check(await mfa.verifyRecoveryCode(U, recoveryCodes[0].toLowerCase()) === true, 'a recovery code verifies (case-insensitive)');
  const used = db.methods.find((m) => m.type === 'RECOVERY_CODE' && m.usedAt);
  check(used && used.isActive === false && audit.rows.some((a) => a.action === 'RECOVERY_CODE_USED'), 'and is spent at once (used, inactive, audited)');
  check(await mfa.verifyRecoveryCode(U, recoveryCodes[0]) === false, 'a spent recovery code is refused');
  check((await mfa.getTotpStatus(U)).recoveryCodesRemaining === 9 && db.lockouts.get(`${U}:recovery`)?.count === 1, 'status counts nine left; the spent code counted as one failure');
  db.lockouts.delete(`${U}:recovery`);
  for (let i = 0; i < 4; i++) await mfa.verifyRecoveryCode(U, 'FFFFFFFFFF');
  check(!audit.rows.some((a) => a.action === 'RECOVERY_CODE_LOCKOUT'), 'four wrong recovery codes: counted, not locked');
  await mfa.verifyRecoveryCode(U, 'FFFFFFFFFF');
  check(audit.rows.some((a) => a.action === 'RECOVERY_CODE_LOCKOUT'), 'the fifth locks the recovery path (audited)');
  check(await mfa.verifyRecoveryCode(U, recoveryCodes[1]) === false && audit.rows.some((a) => a.action === 'RECOVERY_CODE_BLOCKED'), 'while locked a valid code is refused and the attempt audited');
  db.lockouts.delete(`${U}:recovery`);
  check(await mfa.verifyRecoveryCode(U, recoveryCodes[1]) === true && !db.lockouts.has(`${U}:recovery`), 'after the lockout a valid code works and clears the count');

  // Disable needs a current code and revokes sessions; reset is an administrator's.
  db.lockouts.clear();
  totp.lastTotpStep = null;
  check(await rejects(mfa.disableTotp(U, wrong(code(S))), /Invalid TOTP code/) && totp.isActive === true, 'disabling with a wrong code is refused and leaves it on');
  totp.lastTotpStep = null;
  const before = Date.now();
  const d = await mfa.disableTotp(U, code(S));
  check(d.success === true && totp.isActive === false && db.users.get(U).sessionsValidAfter >= new Date(Math.floor(before / 1000) * 1000)
    && audit.rows.some((a) => a.action === 'MFA_RESET' && a.meta?.self === true), 'disabling with a current code turns it off, ends every session and is audited');
  check(await rejects(mfa.disableTotp(U, code(S)), /not enabled/), 'disabling again is refused');
  const A = randomUUID();
  await mfa.resetTotp(U, A);
  check(db.methods.filter((m) => m.userId === U).length === 0 && audit.rows.some((a) => a.action === 'MFA_RESET' && a.actorId === A), 'an administrator\'s reset removes every method, ends the sessions and is audited with who');
  check(JSON.stringify(await mfa.getTotpStatus(U)) === JSON.stringify({ enrolled: false, recoveryCodesRemaining: 0 }), 'status after the reset: not enrolled');
  check(!JSON.stringify(audit.rows).includes(S) && !recoveryCodes.some((c) => JSON.stringify(audit.rows).includes(c)), 'no secret or recovery code ever reaches the audit records');
}

// ── ApiKeysService ──────────────────────────────────────────────────────────
section('ApiKeysService: minting, revocation and bearer resolution (0.314)');
{
  const B = randomUUID(), B2 = randomUUID(), T = randomUUID(), OWNER = randomUUID();
  const db = { keys: [], customers: new Map([[B, { id: B, tenantId: T, isActive: true, isArchived: false }], [B2, { id: B2, tenantId: T, isActive: true, isArchived: false }]]), users: new Map(), orgs: [], tenants: new Map([[T, { isActive: true }]]) };
  db.users.set(OWNER, { status: 'ACTIVE', isPlatformAdmin: false, memberships: [{ customerId: B, role: { type: 'BUSINESS_OWNER' } }] });
  const audit = { rows: [], failNext: false };
  const auditSvc = {
    log: async (r) => { audit.rows.push(r); },
    logOrFail: async (r) => { if (audit.failNext) { audit.failNext = false; throw new Error('audit unavailable'); } audit.rows.push(r); },
  };
  const sel = (row, select) => (select ? Object.fromEntries(Object.keys(select).map((k) => [k, row[k]])) : row);
  const prisma = {
    customer: { findUnique: async ({ where, select }) => { const c = db.customers.get(where.id); return c ? sel(c, select) : null; } },
    apiKey: {
      create: async ({ data, select }) => { const k = { id: randomUUID(), createdAt: new Date(), lastUsedAt: null, revokedAt: null, ...data }; db.keys.push(k); return sel(k, select); },
      deleteMany: async ({ where }) => { db.keys = db.keys.filter((k) => k.id !== where.id); return { count: 1 }; },
      findMany: async ({ where }) => db.keys.filter((k) => !where.customerId || k.customerId === where.customerId).map((k) => ({ ...k })),
      findFirst: async ({ where }) => db.keys.find((k) => k.id === where.id && (!where.customerId || k.customerId === where.customerId)) ?? null,
      findUnique: async ({ where }) => { const k = db.keys.find((x) => x.keyHash === where.keyHash); return k ? { ...k, customer: db.customers.get(k.customerId) ?? null, tenant: db.tenants.get(k.tenantId) ?? null } : null; },
      update: async ({ where, data }) => { const k = db.keys.find((x) => x.id === where.id); Object.assign(k, data); return k; },
    },
    user: { findUnique: async ({ where }) => { const u = db.users.get(where.id); return u ? { ...u, memberships: u.memberships.filter((m) => m.customerId === B) } : null; } },
    integrationOrgMapping: { findMany: async ({ where }) => db.orgs.filter((o) => where.customerId.in.includes(o.customerId)) },
    connectTenantGrant: { findMany: async () => [] },
    connectCustomerLink: { findMany: async () => [] },
  };
  // The actor's scope: this business only; another is a 403 (as AccessControlService.requireScope).
  const acl = {
    requireScope: (_a, id) => { if (id && id !== B) { const e = new Error('Forbidden'); e.status = 403; throw e; } return B; },
    resolveScope: () => B,
  };
  const svc = new ApiKeysService(prisma, auditSvc, acl);
  const actor = { userId: OWNER, ip: '192.0.2.10' };

  check(await rejects(svc.create(actor, { name: 'k', scopes: ['computers:read'], businessId: B2 }, 'password'), /Forbidden/) && db.keys.length === 0, 'a key in another business is refused before anything is written');
  check(await rejects(svc.create(actor, { name: '', scopes: ['computers:read'] }, 'password'), /name required/), 'a key needs a name');
  check(await rejects(svc.create(actor, { name: 'k', scopes: ['admin:everything', 'computers:delete'] }, 'password'), /valid scope/), 'unknown scopes are dropped, and none left is refused');
  let r = await rejects(svc.create(actor, { name: 'k', scopes: ['computers:read'] }, null));
  check(r && db.keys.length === 0, 'without a fresh confirmation no key is minted (a key outlives the session that made it)');
  const made = await svc.create(actor, { name: '  PSA key ', scopes: ['computers:read', 'nope', 'enrollment:write'], expiresInDays: 30 }, 'totp');
  const row = db.keys[0];
  check(/^rk_[0-9a-f]{48}$/.test(made.key) && made.keyPrefix === made.key.slice(0, 12) && made.name === 'PSA key', 'the key is rk_ and 48 hex digits; its first 12 characters are its display prefix; the name is trimmed');
  check(row.keyHash === apiKeyHash(made.key) && !JSON.stringify(row).includes(made.key) && row.customerId === B && row.tenantId === T && row.createdById === OWNER,
    'only its SHA-256 is stored, in exactly one business, with who made it');
  check(JSON.stringify(row.scopes) === '["computers:read","enrollment:write"]' && Math.abs(row.expiresAt - Date.now() - 30 * 86400_000) < 5000, 'only known scopes are kept; an expiry in days becomes a date');
  const a = audit.rows.find((x) => x.action === 'API_KEY_CREATED');
  check(a && a.meta.stepUpMethod === 'totp' && !JSON.stringify(audit.rows).includes(made.key), 'its creation is audited with the confirmation method, never the key');
  audit.failNext = true;
  check(await rejects(svc.create(actor, { name: 'k2', scopes: ['computers:read'] }, 'password'), /audit unavailable/) && db.keys.length === 1, 'a failed audit record withholds the key and removes its row');
  const never = await svc.create(actor, { name: 'k3', scopes: ['users:read'], expiresInDays: 0 }, 'password');
  check(never.expiresAt === null && API_SCOPES.includes('security:read'), 'no expiry in days means no expiry');

  r = await svc.resolveBearer(made.key);
  check(r && r.businessId === B && r.tenantId === T && r.createdById === OWNER && r.scopes.includes('enrollment:write'), 'a valid key resolves to its business, scopes and creator');
  await new Promise((res) => setImmediate(res));
  check(row.lastUsedAt instanceof Date, 'its use is recorded (best effort)');
  check(await svc.resolveBearer(null) === null && await svc.resolveBearer('Bearer x') === null && await svc.resolveBearer(`rk_${'0'.repeat(48)}`) === null, 'not a key, or an unknown one: nothing');
  row.expiresAt = new Date(Date.now() - 1000);
  check(await svc.resolveBearer(made.key) === null, 'an expired key: nothing');
  row.expiresAt = null;
  db.customers.get(B).isArchived = true;
  check(await svc.resolveBearer(made.key) === null, 'a key of an archived business: nothing');
  db.customers.get(B).isArchived = false; db.customers.get(B).isActive = false;
  check(await svc.resolveBearer(made.key) === null, 'a key of a disabled business: nothing');
  db.customers.get(B).isActive = true;
  // 0.325.2 (§349): a disabled platform container refuses its keys, as it refuses its people.
  db.tenants.get(T).isActive = false;
  check(await svc.resolveBearer(made.key) === null, 'a key in a disabled platform container: nothing');
  db.tenants.get(T).isActive = true;
  const orphan = { ...row, id: randomUUID(), customerId: null, keyHash: apiKeyHash('rk_' + 'a'.repeat(48)) };
  db.keys.push(orphan);
  check(await svc.resolveBearer('rk_' + 'a'.repeat(48)) === null, 'a key with no business (pre-scoping) is never resolved to everything');
  db.keys = db.keys.filter((k) => k !== orphan);
  db.users.get(OWNER).status = 'SUSPENDED';
  check(await svc.resolveBearer(made.key) === null, 'a key whose creator is suspended: nothing');
  db.users.get(OWNER).status = 'ACTIVE';
  db.users.get(OWNER).memberships = [{ customerId: B, role: { type: 'BUSINESS_USER' } }];
  check(await svc.resolveBearer(made.key) === null, 'a key whose creator is no longer an owner there: nothing');
  db.users.get(OWNER).isPlatformAdmin = true;
  check(!!(await svc.resolveBearer(made.key)), 'a platform administrator\'s key keeps working');
  db.users.get(OWNER).isPlatformAdmin = false; db.users.get(OWNER).memberships = [{ customerId: B, role: { type: 'BUSINESS_OWNER' } }];
  db.users.delete(OWNER);
  check(await svc.resolveBearer(made.key) === null, 'a key whose creator is gone: nothing');
  db.users.set(OWNER, { status: 'ACTIVE', isPlatformAdmin: false, memberships: [{ customerId: B, role: { type: 'BUSINESS_OWNER' } }] });

  let list = await svc.list(actor);
  check(list.length === 2 && list.every((k) => k.integrationScopeWarning === null && !('customerId' in k)), 'the list: no warning in a business not mapped to ClientSt0r');
  db.orgs.push({ customerId: B });
  list = await svc.list(actor);
  check(list.find((k) => k.id === row.id)?.integrationScopeWarning && list.find((k) => k.id === never.id)?.integrationScopeWarning === null,
    'mapped to ClientSt0r: the key that can answer a credential (enrollment:write) carries a warning, a read-only one does not');

  r = await svc.revoke(actor, row.id);
  check(r.success === true && row.revokedAt instanceof Date && audit.rows.some((x) => x.action === 'API_KEY_REVOKED' && x.resourceId === row.id), 'revoking stamps the key and is audited');
  check((await svc.revoke(actor, row.id)).alreadyRevoked === true, 'revoking again is a no-op');
  check(await svc.resolveBearer(made.key) === null, 'a revoked key: nothing');
  check(await rejects(svc.revoke(actor, randomUUID()), /not found/), 'revoking an unknown key: not found');
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
