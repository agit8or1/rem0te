#!/usr/bin/env node
// Unit proof (0.194, §182) for rotate after use:
//
//   node apps/api/scripts/unit-rotate-after-use.mjs     (after `npx nest build`)
//
// - remote-access/rotate-after-use.ts is pure (only the shared precedence; no
//   clock or environment): the closed range (0 off, 1–72), the default (24),
//   site > business > server with null inheriting, another customer's or
//   site's row never applying, an out-of-range stored value read as the
//   default (never off);
// - rotationLoosens: off, or a longer hold, loosens (asks); turning it on or a
//   shorter hold tightens (never asks);
// - rotationDue: only after the hold since the LAST release, never with a
//   rotation staged, never when an acknowledgement came after the release, and
//   it agrees with rotation-evidence.ts's needsRotation once the hold passed;
// - migration 0165's CHECKs name the same range, at least one setting is set,
//   and every existing server-wide and customer policy is set to off;
// - fallback.ts skips a row that leaves the fallback to the next level up;
// - the sweep switch is exact and named where every other one is.
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const ROOT = join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const dist = (f) => require(join(here, '..', 'dist', 'remote-access', f));
const A = dist('rotate-after-use.js');
const F = dist('fallback.js');
const R = dist('rotation-evidence.js');
const read = (...p) => readFileSync(join(ROOT, ...p), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;

// ── Pure ─────────────────────────────────────────────────────────────────────
{
  const s = read('apps', 'api', 'src', 'remote-access', 'rotate-after-use.ts');
  const imports = [...s.matchAll(/^import\s[\s\S]*?from\s+'([^']+)'/gm)].map((m) => m[1]);
  check('rotate-after-use.ts imports only the shared precedence', J(imports) === J(['../group-policy/precedence']), J(imports));
  check('it reads no clock or environment', !/Date\.now\(|new Date\(|process\.env/.test(s));
}

// ── The setting ──────────────────────────────────────────────────────────────
{
  const ep = { id: 'e1', customerId: 'A', siteId: 'S1' };
  const row = (scope, v, extra = {}) => ({ id: `${scope}${extra.customerId ?? ''}${extra.siteId ?? ''}`, scope, customerId: null, siteId: null, passwordFallback: null, rotateAfterUseHours: v, ...extra });
  const g = (v) => row('global', v);
  const b = (v, c = 'A') => row('business', v, { customerId: c });
  const st = (v, site = 'S1', c = 'A') => row('site', v, { customerId: c, siteId: site });
  const eff = (rows, e = ep) => A.effectiveRotation(rows, e);
  check('the range and the default', A.ROTATE_AFTER_USE_MAX_HOURS === 72 && A.DEFAULT_ROTATE_AFTER_USE_HOURS === 24);
  check('valid values: 0 and whole hours 1–72 only', [0, 1, 24, 72].every(A.isRotateHours) && ![-1, 73, 1.5, '24', null, undefined, NaN].some(A.isRotateHours));
  check('no policy: the default, 24 hours', J([eff([]).hours, eff([]).source, eff([]).policyId]) === J([24, 'default', null]));
  check('a server-wide 0 turns it off everywhere below', eff([g(0)]).hours === 0 && eff([g(0)]).source === 'global');
  check("the customer's beats the server's", eff([g(0), b(8)]).hours === 8 && eff([g(8), b(0)]).hours === 0);
  check("the site's beats the customer's", eff([b(8), st(2)]).hours === 2 && eff([b(8), st(2)]).source === 'site');
  check('a row that leaves it null inherits from the next level up', eff([b(6), st(null)]).hours === 6 && eff([g(4), b(null)]).hours === 4);
  check('the order of the rows never matters', J(eff([st(2), b(8), g(0)])) === J(eff([g(0), b(8), st(2)])));
  check("another customer's or another site's row never applies", eff([b(1, 'B')]).source === 'default' && eff([st(1, 'S2')]).source === 'default' && eff([st(1, 'S1', 'B')]).source === 'default');
  check('a computer with no site follows its customer', eff([b(3), st(1)], { id: 'e2', customerId: 'A', siteId: null }).hours === 3);
  check('an unknown scope applies nowhere', eff([{ ...g(1), scope: 'group' }]).source === 'default');
  check('a stored value outside the range is read as the default, never as off', eff([b(500)]).hours === 24 && eff([b(-3)]).hours === 24);
  check('every decision says so in words, and off says it keeps working', [eff([]), eff([g(0)]), eff([b(1)])].every((d) => d.text.length > 40) && /keeps working/.test(eff([g(0)]).text) && /not ended/.test(eff([b(1)]).text));
  check('the fallback ignores a row that sets only rotation', F.effectiveFallback([{ ...b(4), passwordFallback: 'allowed' }, st(2)], ep).value === 'allowed');
}

// ── Loosening asks, tightening never does ────────────────────────────────────
{
  const L = A.rotationLoosens;
  check('turning it off loosens', L(24, 0) === true && L(1, 0) === true);
  check('a longer hold loosens', L(8, 24) === true && L(1, 72) === true);
  check('turning it on tightens', L(0, 72) === false && L(0, 1) === false);
  check('a shorter hold tightens', L(24, 8) === false && L(72, 1) === false);
  check('the same value is no change', L(24, 24) === false && L(0, 0) === false);
}

// ── When a rotation is due ───────────────────────────────────────────────────
{
  const now = Date.parse('2026-12-12T12:00:00Z');
  const h = (n) => now - n * 3_600_000;
  const due = (f, hours = 24) => A.rotationDue({ disclosedAt: null, ackAt: null, pendingAt: null, ...f }, hours, now);
  check('never handed out: nothing due', due({}) === false);
  check('handed out 25 hours ago, hold 24: due', due({ disclosedAt: h(25) }) === true);
  check('handed out 23 hours ago, hold 24: not yet', due({ disclosedAt: h(23) }) === false);
  check('exactly at the hold: due', due({ disclosedAt: h(24) }) === true);
  check('off (0) is never due', due({ disclosedAt: h(500) }, 0) === false);
  check('an invalid hold is never due', due({ disclosedAt: h(500) }, 100) === false && due({ disclosedAt: h(500) }, -1) === false);
  check('a rotation already staged: not due again', due({ disclosedAt: h(30), pendingAt: h(1) }) === false);
  check('acknowledged after the release: the released password is dead, not due', due({ disclosedAt: h(30), ackAt: h(2) }) === false);
  check('released again after the last acknowledgement: due once the hold passes', due({ disclosedAt: h(30), ackAt: h(40) }) === true && due({ disclosedAt: h(3), ackAt: h(40) }) === false);
  check('the hold counts from the LAST release', due({ disclosedAt: h(2) }, 1) === true && due({ disclosedAt: h(0.5) }, 1) === false);
  // Agrees with the offboarding page's "needs rotating" once the hold has passed.
  const cases = [{ disclosedAt: h(30) }, { disclosedAt: h(30), ackAt: h(2) }, { disclosedAt: h(30), ackAt: h(40) }, { disclosedAt: h(30), pendingAt: h(1) }, {}];
  check('agrees with rotation-evidence needsRotation once the hold has passed', cases.every((c) => {
    const ev = R.needsRotation({ pendingPasswordAt: c.pendingAt ? new Date(c.pendingAt) : null, rotationAckAt: c.ackAt ? new Date(c.ackAt) : null, passwordDisclosedAt: c.disclosedAt ? new Date(c.disclosedAt) : null });
    return ev === due(c, 1);
  }));
}

// ── Migration 0165 ───────────────────────────────────────────────────────────
{
  const sql = read('apps', 'api', 'prisma', 'migrations', '0165_rotate_after_use', 'migration.sql');
  check('0165 makes the fallback nullable and adds the hours', /ALTER COLUMN "passwordFallback" DROP NOT NULL/.test(sql) && /ADD COLUMN "rotateAfterUseHours" INTEGER/.test(sql));
  check('0165 CHECKs the same range', new RegExp(`"rotateAfterUseHours" BETWEEN 0 AND ${A.ROTATE_AFTER_USE_MAX_HOURS}`).test(sql));
  check('0165 requires at least one setting', /CHECK \("passwordFallback" IS NOT NULL OR "rotateAfterUseHours" IS NOT NULL\)/.test(sql));
  check('0165 sets every existing server-wide and customer policy to off, so an upgrade changes nothing', /UPDATE "RemoteAccessPolicy" SET "rotateAfterUseHours" = 0 WHERE "scope" IN \('global', 'business'\);/.test(sql));
  const v0147 = read('apps', 'api', 'prisma', 'migrations', '0147_remote_access_policy', 'migration.sql');
  check("0147's fallback CHECK still names the closed list (NULL passes it)", /CHECK \("passwordFallback" IN \('allowed', 'off'\)\)/.test(v0147));
}

// ── The sweep switch ─────────────────────────────────────────────────────────
{
  const svc = read('apps', 'api', 'src', 'endpoints', 'rotate-after-use.service.ts');
  check('ROTATE_AFTER_USE_SWEEP is exact', /env\.ROTATE_AFTER_USE_SWEEP !== 'off'/.test(svc) && /process\.env\.ROTATE_AFTER_USE_SWEEP === 'off'/.test(svc));
  check('run-e2e.sh exports it off', /export ROTATE_AFTER_USE_SWEEP=off/.test(read('scripts', 'run-e2e.sh')));
  check('e2e-ui.mjs sets it off', /ROTATE_AFTER_USE_SWEEP: 'off'/.test(read('apps', 'web', 'scripts', 'e2e-ui.mjs')));
  check("§84's OFF_SWITCHES names it", /name: 'ROTATE_AFTER_USE_SWEEP'/.test(read('apps', 'api', 'src', 'admin', 'host-security', 'posture.ts')));
}

console.log(`rotate after use: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
