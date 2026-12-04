#!/usr/bin/env node
// Tests for security finding exceptions (0.124, sec.exceptions, §117), run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-exceptions.mjs
//
// Pure: exceptions.ts takes `now` and every time as epoch milliseconds.
// Covered: NEVER_EXCEPTABLE is every critical control of the catalog (and
// each says why); an exception holds only open, unexpired, for its control,
// in scope (computer, group, customer; never another business), on a
// failing finding with the fingerprint it was granted against; precedence
// when several hold; what the sweep ends (expired, evidence_changed for a
// one-computer exception only); reasons and expiries; the score treats an
// excepted control as neither pass nor fail and never raises the pass
// count; the roll-up counts it apart; the module is pure; and migration
// 0115's lists agree with the module. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const X = dist('security-center', 'exceptions.js');
const K = dist('security-center', 'controls.js');
const S = dist('security-center', 'scores.js');
const R = dist('security-center', 'rollups.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const DAY = 86_400_000;
const NOW = Date.parse('2026-12-04T12:00:00.000Z');
const FP = 'a'.repeat(64), FP2 = 'b'.repeat(64);
const ex = (o = {}) => ({ id: 'e1', customerId: 'c1', controlId: 'win.smb1.client_disabled', scopeKind: 'endpoint', endpointId: 'pc1', groupId: null, fingerprint: FP, expiresAt: NOW + 30 * DAY, createdAt: NOW - DAY, endedAt: null, ...o });
const fd = (o = {}) => ({ endpointId: 'pc1', customerId: 'c1', controlId: 'win.smb1.client_disabled', status: 'fail', fingerprint: FP, groupIds: [], ...o });

// ── Purity ──────────────────────────────────────────────────────────────────
{
  const src = readFileSync(join(here, '..', 'src', 'security-center', 'exceptions.ts'), 'utf8');
  const code = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  const imports = [...src.matchAll(/^import\b[^;]*;/gm)].map((m) => m[0]);
  check('exceptions.ts imports only types, from ./controls', imports.length === 1 && /^import type \{[^}]*\} from '\.\/controls';$/.test(imports[0]), j(imports));
  check('exceptions.ts reads no clock, environment or module at run time', !/Date\.now\(|new Date\b|Date\.parse\(|performance\.now|process\.|require\(|import\(/.test(code));
}

// ── NEVER_EXCEPTABLE ────────────────────────────────────────────────────────
{
  const never = X.NEVER_EXCEPTABLE.map((n) => n.id);
  const critical = K.CONTROLS.filter((c) => c.critical || c.severity === 'critical').map((c) => c.id);
  check('every critical control is never exceptable', critical.length >= 4 && critical.every((id) => never.includes(id)), j({ critical, never }));
  check('every never-exceptable id is a control of the catalog', never.every((id) => K.controlById(id)), j(never));
  check('each never-exceptable control says why, in words', X.NEVER_EXCEPTABLE.every((n) => typeof n.why === 'string' && n.why.length > 40));
  check('notExceptableWhy answers for BitLocker and not for the SMB 1.0 client', !!X.notExceptableWhy('win.bitlocker.os_volume') && X.notExceptableWhy('win.smb1.client_disabled') === null);
  check('an exceptable control of each other kind exists (the list is not everything)', K.CONTROLS.filter((c) => !never.includes(c.id)).length > 20);
}

// ── Holds ───────────────────────────────────────────────────────────────────
{
  check('an open, unexpired, in-scope exception on the same failing evidence holds', X.exceptionHolds(ex(), fd(), NOW));
  const cases = [
    ['ended', ex({ endedAt: NOW - 1 }), fd()],
    ['expired', ex({ expiresAt: NOW }), fd()],
    ['expired', ex({ expiresAt: NaN }), fd()],
    ['other_control', ex(), fd({ controlId: 'win.guest.disabled' })],
    ['out_of_scope', ex(), fd({ endpointId: 'pc2' })],
    ['out_of_scope', ex({ customerId: 'c2' }), fd()],
    ['not_failing', ex(), fd({ status: 'unknown' })],
    ['not_failing', ex(), fd({ status: 'pass' })],
    ['evidence_changed', ex(), fd({ fingerprint: FP2 })],
  ];
  for (const [want, e, f] of cases) check(`standing: ${want}`, X.exceptionStanding(e, f, NOW) === want && !X.exceptionHolds(e, f, NOW), X.exceptionStanding(e, f, NOW));
  // Scope kinds.
  const grp = ex({ scopeKind: 'group', endpointId: null, groupId: 'g1' });
  check('a group exception holds on a member with the same evidence', X.exceptionHolds(grp, fd({ endpointId: 'pc9', groupIds: ['g0', 'g1'] }), NOW));
  check('a group exception does not hold on a computer outside the group', !X.exceptionHolds(grp, fd({ endpointId: 'pc9', groupIds: ['g0'] }), NOW));
  check('a group exception does not hold on a member whose evidence differs', X.exceptionStanding(grp, fd({ groupIds: ['g1'], fingerprint: FP2 }), NOW) === 'evidence_changed');
  const cust = ex({ scopeKind: 'customer', endpointId: null });
  check('a customer exception holds on every computer of the business with the same evidence', X.exceptionHolds(cust, fd({ endpointId: 'pc7' }), NOW) && X.exceptionHolds(cust, fd({ endpointId: 'pc8' }), NOW));
  check('a customer exception never crosses a business', !X.exceptionHolds(cust, fd({ customerId: 'c2' }), NOW));
  check('a customer exception carrying a target is out of scope (malformed)', !X.exceptionHolds(ex({ scopeKind: 'customer', endpointId: 'pc1' }), fd(), NOW));
  check('an unknown scope kind never holds', !X.exceptionHolds(ex({ scopeKind: 'site' }), fd(), NOW));
  check('an endpoint exception with no target never holds', !X.exceptionHolds(ex({ endpointId: null }), fd(), NOW));
}

// ── Precedence ──────────────────────────────────────────────────────────────
{
  const e1 = ex({ id: 'cust', scopeKind: 'customer', endpointId: null, expiresAt: NOW + 300 * DAY });
  const e2 = ex({ id: 'grp', scopeKind: 'group', endpointId: null, groupId: 'g1', expiresAt: NOW + 200 * DAY });
  const e3 = ex({ id: 'ep', expiresAt: NOW + 10 * DAY });
  const f = fd({ groupIds: ['g1'] });
  check('the narrowest scope is shown: one computer before a group before the customer', X.pickException([e1, e2, e3], f, NOW)?.id === 'ep' && X.pickException([e1, e2], f, NOW)?.id === 'grp');
  const a = ex({ id: 'a', scopeKind: 'customer', endpointId: null, expiresAt: NOW + 5 * DAY }), b = ex({ id: 'b', scopeKind: 'customer', endpointId: null, expiresAt: NOW + 50 * DAY });
  check('within a scope, the latest expiry is shown', X.pickException([a, b], f, NOW)?.id === 'b');
  check('one that does not hold is never picked', X.pickException([ex({ id: 'x', endedAt: NOW - 1 }), ex({ id: 'y', fingerprint: FP2 })], f, NOW) === null);
  check('nothing holds: null', X.pickException([], f, NOW) === null);
}

// ── What the sweep ends ─────────────────────────────────────────────────────
{
  check('an expired open exception ends as expired, whatever its scope', X.endingFor(ex({ expiresAt: NOW - 1 }), null, NOW) === 'expired' && X.endingFor(ex({ scopeKind: 'customer', endpointId: null, expiresAt: NOW }), null, NOW) === 'expired');
  check('a one-computer exception whose finding moved ends as evidence_changed', X.endingFor(ex(), fd({ fingerprint: FP2 }), NOW) === 'evidence_changed');
  check('a one-computer exception whose finding is unchanged ends nothing', X.endingFor(ex(), fd(), NOW) === null);
  check('a missing finding ends nothing (not checked again yet, or the computer moved)', X.endingFor(ex(), null, NOW) === null);
  check('a finding of another computer, business or control ends nothing', [fd({ endpointId: 'pc2', fingerprint: FP2 }), fd({ customerId: 'c2', fingerprint: FP2 }), fd({ controlId: 'win.guest.disabled', fingerprint: FP2 })].every((f) => X.endingFor(ex(), f, NOW) === null));
  check('a group or customer exception is never ended by one computer\'s evidence', X.endingFor(ex({ scopeKind: 'group', endpointId: null, groupId: 'g1' }), fd({ fingerprint: FP2 }), NOW) === null
    && X.endingFor(ex({ scopeKind: 'customer', endpointId: null }), fd({ fingerprint: FP2 }), NOW) === null);
  check('an ended exception is never ended again', X.endingFor(ex({ endedAt: NOW - 1, expiresAt: NOW - 1 }), fd({ fingerprint: FP2 }), NOW) === null);
  check('state: active, expired (past its expiry, not yet ended), ended', X.exceptionState(ex(), NOW) === 'active' && X.exceptionState(ex({ expiresAt: NOW }), NOW) === 'expired' && X.exceptionState(ex({ endedAt: NOW - 1 }), NOW) === 'ended');
}

// ── Reason and expiry ───────────────────────────────────────────────────────
{
  check('a reason is trimmed and 3–500 characters', X.cleanReason('  legacy scanner needs it  ') === 'legacy scanner needs it' && X.cleanReason('ab') === null && X.cleanReason('x'.repeat(501)) === null && X.cleanReason('x'.repeat(500)) !== null);
  check('a reason with control characters, or not a string, is refused', X.cleanReason('ok\u0000then') === null && X.cleanReason(42) === null && X.cleanReason(null) === null);
  check('the expiry is 1–365 whole days, required', X.expiryFor(90, NOW) === NOW + 90 * DAY && X.expiryFor(365, NOW) === NOW + 365 * DAY
    && [0, 366, 1.5, -1, '90', null, undefined, NaN, Infinity].every((d) => X.expiryFor(d, NOW) === null));
  check('the default expiry is 90 days and the maximum 365', X.DEFAULT_EXPIRY_DAYS === 90 && X.MAX_EXPIRY_DAYS === 365);
  check('only a failing finding is exceptable', j(X.EXCEPTABLE_STATUSES) === j(['fail']));
}

// ── The score: excepted is never passing ────────────────────────────────────
{
  const inputs = K.CONTROLS.map((c, i) => ({ controlId: c.id, category: c.category, severity: c.severity, critical: c.critical, status: i % 5 === 0 ? 'fail' : 'pass', checkedAt: NOW - 3_600_000, freshnessMs: c.freshnessMs }));
  const before = S.postureScore(inputs, NOW);
  const target = inputs.findIndex((c) => c.status === 'fail' && !X.notExceptableWhy(c.controlId));
  const after = S.postureScore(inputs.map((c, i) => (i === target ? { ...c, excepted: true } : c)), NOW);
  check('an excepted failure leaves the pass count unchanged and raises the excepted count', after.counts.pass === before.counts.pass && after.counts.excepted === before.counts.excepted + 1 && after.counts.fail === before.counts.fail - 1, j({ before: before.counts, after: after.counts }));
  check('an excepted failure is neither decided nor passing: decided falls by one, coverage falls', after.decided === before.decided - 1 && after.applicable === before.applicable && after.coverage < before.coverage);
  const passExcepted = S.postureScore(inputs.map((c) => ({ ...c, excepted: true })), NOW);
  check('every control excepted: no pass at all, and no score (not enough evidence)', passExcepted.counts.pass === 0 && passExcepted.score === null);
  const stale = S.postureScore(inputs.map((c, i) => (i === target ? { ...c, excepted: true, checkedAt: NOW - 30 * DAY } : c)), NOW);
  check('a stale excepted finding is stale, not excepted', stale.counts.excepted === 0 && stale.counts.stale === 1);
}

// ── The roll-up counts it apart ─────────────────────────────────────────────
{
  const TODAY = Date.parse('2026-12-04T00:00:00.000Z');
  const row = (score, excepted) => ({ applicable: true, latest: { day: TODAY, score, coverage: 0.9, confidence: 'high', computedAt: TODAY + 1, ...(excepted === undefined ? {} : { excepted }) } });
  const r = R.rollup([row(80, 2), row(60, 0), row(70), { applicable: true, latest: null }], TODAY);
  check('the roll-up sums excepted controls apart and the mean is unchanged by them', r.excepted === 2 && r.score === 70, j(r));
}

// ── Migration 0115 agrees ───────────────────────────────────────────────────
{
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0115_security_exceptions', 'migration.sql'), 'utf8');
  const list = (re) => [...(re.exec(sql)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
  check('0115: scope kinds agree with SCOPE_KINDS, in order', j(list(/"SecurityException_scope_kind_check" CHECK \("scopeKind" IN \(([^)]*)\)\)/)) === j(X.SCOPE_KINDS));
  check('0115: end reasons agree with END_REASONS, in order', j(list(/"endReason" IN \(([^)]*)\)/)) === j(X.END_REASONS));
  check('0115: the expiry is required and at most 365 days from creation', /"expiresAt" TIMESTAMP\(3\) NOT NULL/.test(sql) && /"expiresAt" > "createdAt" AND "expiresAt" <= "createdAt" \+ INTERVAL '365 days'/.test(sql));
  check('0115: the reason is 3–500 characters', /char_length\(btrim\("reason"\)\) BETWEEN 3 AND 500/.test(sql) && X.REASON_MIN === 3 && X.REASON_MAX === 500);
  check('0115: ending is all-or-nothing, and only a revocation names who', /\("endedAt" IS NULL AND "endedById" IS NULL AND "endReason" IS NULL\)/.test(sql) && /\(\("endReason" = 'revoked'\) = \("endedById" IS NOT NULL\)\)/.test(sql));
  check('0115: exactly one target for the scope kind', /\("scopeKind" = 'endpoint' AND "endpointId" IS NOT NULL AND "groupId" IS NULL\)/.test(sql) && /\("scopeKind" = 'customer' AND "endpointId" IS NULL AND "groupId" IS NULL\)/.test(sql));
  check('0115: a same-business trigger and an end-only trigger', /CREATE TRIGGER security_exception_same_business BEFORE INSERT ON "SecurityException"/.test(sql) && /CREATE TRIGGER security_exception_end_only BEFORE UPDATE ON "SecurityException"/.test(sql));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-exceptions: ${passed} passed`);
