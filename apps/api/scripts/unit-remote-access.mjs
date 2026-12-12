#!/usr/bin/env node
// Unit proof (0.162, §153) for the remote access policy's pure modules:
//
//   node apps/api/scripts/unit-remote-access.mjs        (after `npx nest build`)
//
// - remote-access/fallback.ts: the most specific policy wins (site > business
//   > global), no policy is off, an unknown scope or value never allows, a
//   site's policy never reaches another customer's computer, and only
//   allowing (or removing a not-allowed row) asks to confirm it is you;
// - remote-access/session-modes.ts: the per-mode table (Legacy blocks new
//   sessions only, never ends one; MSA ends a live one only when the agent
//   polls), connectModeFor's choice, and its byte-identical web copy;
// - remote-access/rotation-evidence.ts: delivered is never done, offline
//   stays pending, overdue after 24 hours, disclosure since the last
//   acknowledgement;
// - migration 0147's CHECKs name the same lists, in order, and allow the
//   fallback for every customer that existed.
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const dist = (f) => require(join(here, '..', 'dist', 'remote-access', f));
const F = dist('fallback.js');
const M = dist('session-modes.js');
const R = dist('rotation-evidence.js');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;

// ── Pure ─────────────────────────────────────────────────────────────────────
{
  const src = (f) => read('apps', 'api', 'src', 'remote-access', f);
  const imports = (s) => [...s.matchAll(/^import\s.*?from\s+'([^']+)'/gm)].map((m) => m[1]);
  check('fallback.ts imports only the shared precedence', J(imports(src('fallback.ts'))) === J(['../group-policy/precedence']), J(imports(src('fallback.ts'))));
  check('session-modes.ts imports nothing', imports(src('session-modes.ts')).length === 0);
  check('rotation-evidence.ts imports nothing', imports(src('rotation-evidence.ts')).length === 0);
  for (const f of ['fallback.ts', 'session-modes.ts', 'rotation-evidence.ts']) {
    check(`${f} reads no clock or environment`, !/Date\.now\(|new Date\(\)|process\.env/.test(src(f)));
  }
  check('the web copy of session-modes.ts is byte-identical', src('session-modes.ts') === read('apps', 'web', 'lib', 'session-modes.ts'));
}

// ── The fallback policy ──────────────────────────────────────────────────────
{
  const ep = { id: 'e1', customerId: 'A', siteId: 'S1' };
  const g = (v) => ({ id: 'g', scope: 'global', customerId: null, siteId: null, passwordFallback: v });
  const b = (v, c = 'A') => ({ id: `b${c}`, scope: 'business', customerId: c, siteId: null, passwordFallback: v });
  const s = (v, site = 'S1', c = 'A') => ({ id: `s${site}`, scope: 'site', customerId: c, siteId: site, passwordFallback: v });
  const eff = (rows, e = ep) => F.effectiveFallback(rows, e);
  check('the lists', J(F.FALLBACK_SCOPES) === J(['global', 'business', 'site']) && J(F.FALLBACK_VALUES) === J(['allowed', 'off']) && F.DEFAULT_FALLBACK === 'off');
  check('no policy: off, from the default', J([eff([]).value, eff([]).source, eff([]).policyId]) === J(['off', 'default', null]));
  check('server-wide allowed', eff([g('allowed')]).value === 'allowed' && eff([g('allowed')]).source === 'global');
  check("the customer's beats the server's", eff([g('allowed'), b('off')]).value === 'off' && eff([g('off'), b('allowed')]).value === 'allowed');
  check("the site's beats the customer's", eff([b('allowed'), s('off')]).value === 'off' && eff([b('off'), s('allowed')]).source === 'site');
  check('the order of the rows never matters', J(eff([s('off'), b('allowed'), g('allowed')])) === J(eff([g('allowed'), b('allowed'), s('off')])));
  check("another customer's policy never applies", eff([b('allowed', 'B')]).value === 'off' && eff([s('allowed', 'S9', 'B')]).value === 'off');
  check("another site's policy never applies", eff([s('allowed', 'S2')]).value === 'off');
  check('a computer with no site follows its customer', eff([b('allowed'), s('off')], { id: 'e2', customerId: 'A', siteId: null }).value === 'allowed');
  check('an unknown value counts as off', eff([g('yes')]).value === 'off' && eff([b('ALLOWED')]).value === 'off');
  check('an unknown scope applies nowhere', eff([{ ...g('allowed'), scope: 'group' }]).source === 'default');
  check('only allowing asks to confirm it is you', F.setAsks('allowed') === true && F.setAsks('off') === false);
  check('removing an allowed row never asks; removing anything else may loosen, so it asks', F.removeAsks('allowed') === false && F.removeAsks('off') === true);
  check('a row that leaves the fallback to the next level up (0.194) is skipped, and removing it never asks on the fallback', eff([b('allowed'), { ...s('off'), passwordFallback: null }]).value === 'allowed' && F.removeAsks(null) === false);
  check('every decision says so in words', [eff([]), eff([g('allowed')]), eff([b('off')]), eff([s('allowed')])].every((d) => typeof d.text === 'string' && d.text.length > 20));
}

// ── What each way of connecting enforces ────────────────────────────────────
{
  const T = M.SESSION_MODE_TABLE;
  check('the modes, columns and answers', J(M.SESSION_MODES) === J(['legacy_password', 'legacy_no_password', 'msa_one_time'])
    && J(M.ENFORCEMENT_COLUMNS) === J(['consent', 'viewOnly', 'endCurrent', 'blockNew']) && J(M.ENFORCEMENT_ANSWERS) === J(['yes', 'when_online', 'partial', 'no']));
  check('every cell has a listed answer and words', M.SESSION_MODES.every((m) => M.ENFORCEMENT_COLUMNS.every((c) => M.ENFORCEMENT_ANSWERS.includes(T[m].cells[c].answer) && T[m].cells[c].text.length > 10)));
  for (const m of ['legacy_password', 'legacy_no_password']) {
    // 0.194: Unlock remote desktop (0.192) ends every session on the device, never one.
    check(`${m}: ends a current session only all at once, through Unlock remote desktop, never one`, T[m].cells.endCurrent.answer === 'partial'
      && /Unlock remote desktop/.test(T[m].cells.endCurrent.text) && /every session/.test(T[m].cells.endCurrent.text) && /cannot end one session/.test(T[m].cells.endCurrent.text) && /offline/.test(T[m].cells.endCurrent.text));
    check(`${m}: says revoking or rotating ends no open session`, /does not end a session that is already open/.test(T[m].cells.endCurrent.text));
    check(`${m}: blocks new sessions only partly`, T[m].cells.blockNew.answer === 'partial');
    check(`${m}: enforces neither consent nor view-only`, T[m].cells.consent.answer === 'no' && T[m].cells.viewOnly.answer === 'no');
  }
  check('MSA ends a live session only once the agent polls', T.msa_one_time.cells.endCurrent.answer === 'when_online' && /poll/i.test(T.msa_one_time.cells.endCurrent.text));
  check('MSA enforces consent and view-only and blocks new sessions', ['consent', 'viewOnly', 'blockNew'].every((c) => T.msa_one_time.cells[c].answer === 'yes'));
  check('no cell claims the Legacy path ends a session', !/\bends? (the|a|an open|a live) session\b/i.test(J([T.legacy_password, T.legacy_no_password])) || /not end|does not end|cannot end/i.test(J(T.legacy_password)));
  const c = M.connectModeFor;
  check('verified and MSA on: one-time', c({ msaOn: true, verified: true, fallback: 'allowed' }).mode === 'msa_one_time');
  check('verified and MSA off: none, never the password', c({ msaOn: false, verified: true, fallback: 'allowed' }).mode === 'none');
  check('not verified, allowed: Legacy with the password', c({ msaOn: true, verified: false, fallback: 'allowed' }).mode === 'legacy_password' && c({ msaOn: false, verified: false, fallback: 'allowed' }).mode === 'legacy_password');
  check('not verified, off: Legacy without it', c({ msaOn: false, verified: false, fallback: 'off' }).mode === 'legacy_no_password');
  check('a preset technician: never the password', c({ msaOn: false, verified: false, fallback: 'allowed', presetTechnician: true }).mode === 'legacy_no_password');
  check('MSA off is said in words', /MSA_GRANTS/.test(c({ msaOn: false, verified: false, fallback: 'off' }).text));
}

// ── Rotation evidence ────────────────────────────────────────────────────────
{
  const now = Date.parse('2026-12-09T12:00:00Z');
  const h = (n) => new Date(now - n * 3_600_000);
  const ev = (f) => R.rotationEvidence(f, now);
  check('the states and the overdue bound', J(R.ROTATION_STATES) === J(['none', 'staged', 'delivered', 'acknowledged']) && R.ROTATION_OVERDUE_HOURS === 24 && R.BULK_ROTATE_MAX === 50);
  check('nothing recorded: none', ev({ pendingPasswordAt: null }).state === 'none' && ev({ pendingPasswordAt: null }).pending === false);
  const staged = ev({ pendingPasswordAt: h(1), rotationRequestedAt: h(1) });
  check('staged: pending, not delivered, not overdue', staged.state === 'staged' && staged.pending && !staged.overdue && staged.deliveredAt === null);
  const delivered = ev({ pendingPasswordAt: h(2), rotationDeliveredAt: h(1) });
  check('delivered is still pending, never done', delivered.state === 'delivered' && delivered.pending === true && /not done|not yet acknowledged/i.test(delivered.text));
  check('a delivery older than this staging is not a delivery of it', ev({ pendingPasswordAt: h(1), rotationDeliveredAt: h(5) }).state === 'staged');
  check('offline 25 hours: pending and overdue', ev({ pendingPasswordAt: h(25) }).overdue === true && !!ev({ pendingPasswordAt: h(25) }).overdueSince);
  check('23 hours: not overdue', ev({ pendingPasswordAt: h(23) }).overdue === false);
  check('done only when acknowledged', ev({ pendingPasswordAt: null, rotationAckAt: h(1) }).state === 'acknowledged');
  check('disclosed after the last acknowledgement: needs rotating', R.needsRotation({ pendingPasswordAt: null, rotationAckAt: h(5), passwordDisclosedAt: h(1) }) === true);
  check('disclosed before it: does not', R.needsRotation({ pendingPasswordAt: null, rotationAckAt: h(1), passwordDisclosedAt: h(5) }) === false);
  check('disclosed and never rotated: needs rotating', R.needsRotation({ pendingPasswordAt: null, passwordDisclosedAt: h(5) }) === true);
  check('one already pending is not offered again', R.needsRotation({ pendingPasswordAt: h(1), passwordDisclosedAt: h(5) }) === false);
  check('never disclosed: nothing to rotate', R.needsRotation({ pendingPasswordAt: null }) === false);
}

// ── Migration 0147 ───────────────────────────────────────────────────────────
{
  const sql = read('apps', 'api', 'prisma', 'migrations', '0147_remote_access_policy', 'migration.sql');
  const list = (name) => [...((sql.match(new RegExp(`"${name}"[^;]*?IN \\(([^)]*)\\)`)) ?? ['', ''])[1]).matchAll(/'([^']+)'/g)].map((m) => m[1]);
  check("0147's scope CHECK is FALLBACK_SCOPES", J(list('scope')) === J(F.FALLBACK_SCOPES), J(list('scope')));
  check("0147's value CHECK is FALLBACK_VALUES", J(list('passwordFallback')) === J(F.FALLBACK_VALUES), J(list('passwordFallback')));
  check('0147 allows the fallback for every customer that existed', /INSERT INTO "RemoteAccessPolicy"[\s\S]*'business'[\s\S]*'allowed'[\s\S]*FROM "Customer"/.test(sql));
  check('0147 holds one server-wide and one per customer', /RemoteAccessPolicy_one_global/.test(sql) && /RemoteAccessPolicy_one_business/.test(sql));
  check("0147 keeps a site's policy in its own customer (trigger)", /remote_access_policy_site_business/.test(sql));
  for (const c of ['passwordDisclosedAt', 'rotationRequestedAt', 'rotationDeliveredAt', 'rotationAckAt']) check(`0147 adds RustdeskNode.${c}`, sql.includes(`"${c}"`));
}

console.log(`remote access: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
