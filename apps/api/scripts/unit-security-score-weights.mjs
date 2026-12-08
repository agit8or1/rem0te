#!/usr/bin/env node
// Tests for customer score weights, the KEV exposure factor and the
// reader-gated health inputs (0.141, §133), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-score-weights.mjs
//
// Pure: score-weights.ts, score-factors.ts and scores.ts take every time as
// epoch milliseconds. Covered: the closed weights list and its refusals, the
// defaults unchanged (the same score as 0.122 to the point), the critical cap
// configurable downwards only, the digest, the KEV factor's states (feed off
// is no factor at all; unknown lowers coverage, never the score), backups and
// alerts only when handed in, and migration 0130 agreeing with the lists. No
// database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const S = dist('security-center', 'scores.js');
const W = dist('security-center', 'score-weights.js');
const F = dist('security-center', 'score-factors.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const NOW = Date.parse('2026-12-08T12:00:00.000Z');
const HOUR = 3_600_000, DAY = 24 * HOUR;
let n = 0;
const ctl = (category, severity, status, { critical = false, age = HOUR } = {}) =>
  ({ controlId: `t.${category}.${n++}`, category, severity, critical, status, checkedAt: age === null ? null : NOW - age, freshnessMs: 4 * DAY, excepted: false });
const defaults = () => ({ ...S.CATEGORY_WEIGHTS });

// ── The closed list ─────────────────────────────────────────────────────────
{
  check('the categories are scores.ts\'s nine, in order', j(W.WEIGHT_CATEGORIES) === j(Object.keys(S.CATEGORY_WEIGHTS)) && W.WEIGHT_CATEGORIES.length === 9);
  check('bounds: 0–50 each, summing to 100, the cap 0–49', W.WEIGHT_MIN === 0 && W.WEIGHT_MAX === 50 && W.WEIGHT_SUM === 100 && W.CAP_MIN === 0 && S.CRITICAL_CAP === 49);
  check('the defaults are exactly 0.122\'s weights and cap', j(W.DEFAULT_SCORE_WEIGHTS.categories) === j(S.CATEGORY_WEIGHTS) && W.DEFAULT_SCORE_WEIGHTS.criticalCap === 49);
  const ok = W.parseWeights({ categories: defaults(), criticalCap: 49 });
  check('the defaults parse', ok.ok === true && W.isDefaultWeights(ok.weights));
  const refuse = (name, body, code) => { const p = W.parseWeights(body); check(`refused: ${name} (${code})`, p.ok === false && p.code === code, j(p)); };
  refuse('no body', null, 'BAD_WEIGHTS');
  refuse('an array', [], 'BAD_WEIGHTS');
  refuse('categories missing', { criticalCap: 49 }, 'BAD_WEIGHTS');
  { const c = defaults(); delete c.patching; refuse('a missing category', { categories: c, criticalCap: 49 }, 'BAD_WEIGHTS'); }
  refuse('an unknown category', { categories: { ...defaults(), backups: 0 }, criticalCap: 49 }, 'BAD_WEIGHTS');
  refuse('an extra top-level key', { categories: defaults(), criticalCap: 49, health: {} }, 'BAD_WEIGHTS');
  { const c = defaults(); c.patching += 0.5; c.identity -= 0.5; refuse('a fraction', { categories: c, criticalCap: 49 }, 'BAD_WEIGHTS'); }
  { const c = defaults(); c.patching = '20'; refuse('a string', { categories: c, criticalCap: 49 }, 'BAD_WEIGHTS'); }
  { const c = defaults(); c.patching = -1; c.identity += 1; refuse('a negative weight', { categories: c, criticalCap: 49 }, 'BAD_WEIGHTS'); }
  { const c = Object.fromEntries(W.WEIGHT_CATEGORIES.map((k) => [k, 0])); c.patching = 60; c.identity = 40; refuse('one category above 50', { categories: c, criticalCap: 49 }, 'BAD_WEIGHTS'); }
  { const c = defaults(); c.patching += 1; refuse('a sum of 101', { categories: c, criticalCap: 49 }, 'WEIGHTS_SUM'); }
  { const c = defaults(); c.patching -= 1; refuse('a sum of 99', { categories: c, criticalCap: 49 }, 'WEIGHTS_SUM'); }
  refuse('a cap above 49 (only lowered)', { categories: defaults(), criticalCap: 50 }, 'BAD_CAP');
  refuse('a cap of 100', { categories: defaults(), criticalCap: 100 }, 'BAD_CAP');
  refuse('a negative cap', { categories: defaults(), criticalCap: -1 }, 'BAD_CAP');
  refuse('a fractional cap', { categories: defaults(), criticalCap: 30.5 }, 'BAD_CAP');
  refuse('no cap', { categories: defaults() }, 'BAD_CAP');
  { const c = Object.fromEntries(W.WEIGHT_CATEGORIES.map((k) => [k, 0])); c.patching = 50; c.identity = 50;
    const p = W.parseWeights({ categories: c, criticalCap: 0 });
    check('two categories at 50 and the rest 0, the cap at 0, is allowed', p.ok === true, j(p)); }
}

// ── The digest ──────────────────────────────────────────────────────────────
{
  const d = W.weightsDigest(W.DEFAULT_SCORE_WEIGHTS);
  check('the digest is SHA-256 over the canonical JSON under its prefix',
    d === createHash('sha256').update('rem0te-score-weights-v1\n' + W.canonicalWeights(W.DEFAULT_SCORE_WEIGHTS)).digest('hex') && W.DIGEST_RE.test(d) && d === W.DEFAULT_WEIGHTS_DIGEST);
  const shuffled = Object.fromEntries(Object.entries(defaults()).reverse());
  check('key order does not move the digest', W.weightsDigest({ categories: shuffled, criticalCap: 49 }) === d);
  const c = defaults(); c.patching += 1; c.identity -= 1;
  check('one point moved is another digest', W.weightsDigest({ categories: c, criticalCap: 49 }) !== d);
  check('a lower cap is another digest', W.weightsDigest({ categories: defaults(), criticalCap: 40 }) !== d);
  check('storedWeights refuses a bad row, never defaults it', W.storedWeights({ categories: { patching: 100 }, criticalCap: 49 }) === null && W.storedWeights({ categories: defaults(), criticalCap: 80 }) === null);
}

// ── The weights in the posture score ────────────────────────────────────────
{
  const inputs = [ctl('identity', 'high', 'pass'), ctl('patching', 'high', 'fail'), ctl('encryption', 'high', 'pass'), ctl('network', 'high', 'pass')];
  const a = S.postureScore(inputs, NOW);
  const b = S.postureScore(inputs, NOW, W.DEFAULT_SCORE_WEIGHTS.categories, W.DEFAULT_SCORE_WEIGHTS.criticalCap);
  check('defaults: the same score as with no weights handed in', j(a) === j(b), j([a.score, b.score]));
  const heavy = Object.fromEntries(W.WEIGHT_CATEGORIES.map((k) => [k, 0])); heavy.patching = 50; heavy.identity = 50;
  const c = S.postureScore(inputs, NOW, heavy, 49);
  check('weights move the score: patching at 50 lowers it', c.score === 50 && a.score > 50, j([a.score, c.score]));
  const zero = Object.fromEntries(W.WEIGHT_CATEGORIES.map((k) => [k, 0])); zero.identity = 50; zero.encryption = 50;
  const z = S.postureScore(inputs, NOW, zero, 49);
  check('a category weighed 0 neither scores nor lowers it', z.score === 100, j(z.score));

  const crit = [ctl('identity', 'high', 'pass'), ctl('identity', 'high', 'pass'), ctl('encryption', 'critical', 'fail', { critical: true }), ...Array.from({ length: 6 }, () => ctl('network', 'high', 'pass'))];
  const d = S.postureScore(crit, NOW);
  check('the 49 cap still applies by default', d.capped && d.score === 49 && d.criticalCap === 49, j([d.score, d.capped]));
  const e = S.postureScore(crit, NOW, S.CATEGORY_WEIGHTS, 30);
  check('a lower cap caps lower', e.capped && e.score === 30 && e.criticalCap === 30, j([e.score, e.capped]));
  const f = S.postureScore(crit, NOW, S.CATEGORY_WEIGHTS, 80);
  check('a cap above 49 handed in is never applied: 49 holds', f.score === 49 && f.criticalCap === 49, j([f.score, f.criticalCap]));
  const g = S.postureScore(crit.filter((x) => !x.critical), NOW, S.CATEGORY_WEIGHTS, 10);
  check('no failed critical control: the cap does nothing', !g.capped && g.score === 100, j(g.score));
}

// ── The KEV exposure factor ─────────────────────────────────────────────────
{
  const fresh = { state: 'exposed', scannedAt: NOW - HOUR };
  const off = F.vulnFactor({ feed: 'off', exposure: fresh, kevCves: 3 });
  check('feed off: not a factor, no input at all', off.state === 'not_a_factor' && off.input === null && off.kevCves === 0);
  for (const feed of ['empty', 'stale']) {
    const x = F.vulnFactor({ feed, exposure: fresh, kevCves: 3 });
    check(`feed ${feed}: unknown, never a failure`, x.state === 'unknown' && x.input.status === 'unknown' && x.kevCves === 0);
  }
  for (const st of ['unknown']) {
    const x = F.vulnFactor({ feed: 'fresh', exposure: { state: st, scannedAt: NOW - 3 * DAY }, kevCves: 2 });
    check('exposure unknown (stale scan, old agent, none): unknown, never counts its CVEs', x.state === 'unknown' && x.input.status === 'unknown' && x.kevCves === 0);
  }
  const na = F.vulnFactor({ feed: 'fresh', exposure: { state: 'not_applicable', scannedAt: null }, kevCves: 0 });
  check('not Windows: unsupported', na.state === 'unsupported' && na.input.status === 'unsupported');
  const fail = F.vulnFactor({ feed: 'fresh', exposure: fresh, kevCves: 2 });
  check('a fresh scan naming a KEV CVE fails, in patching, weighed critical, never a named critical control',
    fail.state === 'fail' && fail.input.status === 'fail' && fail.input.category === 'patching' && fail.input.severity === 'critical' && fail.input.critical === false && fail.kevCves === 2 && fail.input.controlId === F.VULN_FACTOR_ID);
  const pass = F.vulnFactor({ feed: 'fresh', exposure: fresh, kevCves: 0 });
  check('a fresh scan naming CVEs none of which KEV lists passes', pass.state === 'pass' && pass.input.status === 'pass');
  const none = F.vulnFactor({ feed: 'fresh', exposure: { state: 'none_reported', scannedAt: NOW - HOUR }, kevCves: 0 });
  check('none reported on a fresh scan passes', none.state === 'pass');
  check('the input\'s freshness is the scan\'s 36 hours', fail.input.freshnessMs === 36 * HOUR);

  const base = Array.from({ length: 4 }, () => ctl('identity', 'high', 'pass'));
  const without = S.postureScore(base, NOW);
  const withUnknown = S.postureScore([...base, F.vulnFactor({ feed: 'empty', exposure: fresh, kevCves: 0 }).input], NOW);
  check('unknown lowers coverage, never the score', withUnknown.score === without.score && withUnknown.coverage < without.coverage, j([without.score, withUnknown.score, without.coverage, withUnknown.coverage]));
  const withFail = S.postureScore([...base, fail.input], NOW);
  check('a KEV failure lowers the score and never caps it', withFail.score < without.score && !withFail.capped && withFail.criticalFailures.length === 0, j([withFail.score, withFail.capped]));
  const withPass = S.postureScore([...base, pass.input], NOW);
  check('a pass keeps a perfect score', withPass.score === 100);
  const staleFail = S.postureScore([...base, { ...fail.input, checkedAt: NOW - 40 * HOUR }], NOW);
  check('a KEV failure past 36 hours is stale: no penalty', staleFail.score === without.score, j(staleFail.score));
}

// ── Reader-gated health inputs ──────────────────────────────────────────────
{
  const facts = (extra = {}) => ({
    windows: true, lastSeenAt: NOW - 60_000, reportingMs: 30 * 60_000,
    disk: { freePercent: 50, at: NOW - HOUR }, metrics: { samples: 10, cpuAvg: 10, memoryAvg: 20, at: NOW - HOUR },
    agentVersion: '0.141.0', servedVersion: '0.141.0', services: { watched: 2, running: 2, at: NOW - HOUR },
    restart: { required: false, at: NOW - HOUR }, shutdowns: { state: 'healthy', at: NOW - HOUR }, ...extra,
  });
  const stored = S.healthScore(facts(), NOW);
  check('the lists: backups and alerts, 10 each, needing View backups / View alerts',
    j(S.HEALTH_READER_INPUTS) === j(['backups', 'alerts']) && S.HEALTH_READER_WEIGHTS.backups === 10 && S.HEALTH_READER_WEIGHTS.alerts === 10 && S.HEALTH_READER_NEEDS.backups === 'View backups');
  check('the 0.122 health inputs and weights are unchanged', S.HEALTH_INPUTS.reduce((a, i) => a + S.HEALTH_WEIGHTS[i], 0) === 100);
  check('not handed in (a stored row): no reader input at all, listed as not included, inputs exactly 0.122\'s',
    stored.readerInputs.length === 0 && j(stored.notIncluded) === j(['backups', 'alerts']) && stored.inputs.length === S.HEALTH_INPUTS.length && stored.inputs.every((x) => !x.reader) && stored.score === 100 && stored.coverage === 1);
  const okB = S.healthScore(facts({ backups: [{ backup: 'ok', drill: 'verified', syncedAt: NOW - HOUR }], alerts: { critical: 0, warning: 0, info: 0, at: NOW - 60_000 } }), NOW);
  check('handed in and healthy: both count, the score stays 100', okB.score === 100 && j(okB.readerInputs) === j(['backups', 'alerts']));
  const bad = S.healthScore(facts({ backups: [{ backup: 'failing', drill: 'never_tested', syncedAt: NOW - HOUR }], alerts: { critical: 1, warning: 0, info: 0, at: NOW - 60_000 } }), NOW);
  check('a failing backup and a critical alert lower it', bad.score < 100 && bad.inputs.find((x) => x.input === 'backups').score === 0 && bad.inputs.find((x) => x.input === 'alerts').score === 20, j(bad.score));
  const drill = S.healthScore(facts({ backups: [{ backup: 'ok', drill: 'failed', syncedAt: NOW - HOUR }] }), NOW);
  check('a failed restore drill caps the backup input at 60', drill.inputs.find((x) => x.input === 'backups').score === 60);
  const noLink = S.healthScore(facts({ backups: [] }), NOW);
  check('no linked backup: does not apply (no penalty, no coverage)', noLink.inputs.find((x) => x.input === 'backups').applicable === false && noLink.coverage === 1);
  const never = S.healthScore(facts({ backups: [{ backup: 'never', drill: 'never_tested', syncedAt: NOW - HOUR }] }), NOW);
  check('no backup result yet: absent, lowers coverage, never the score', never.score === 100 && never.coverage < 1 && !never.inputs.find((x) => x.input === 'backups').present);
  const unsynced = S.healthScore(facts({ backups: [{ backup: 'ok', drill: 'never_tested', syncedAt: null }] }), NOW);
  check('a provider that never synced: absent, never "ok"', !unsynced.inputs.find((x) => x.input === 'backups').present && unsynced.score === 100);
  const staleB = S.healthScore(facts({ backups: [{ backup: 'failing', drill: 'never_tested', syncedAt: NOW - 3 * DAY }] }), NOW);
  check('a backup verdict synced over two days ago is stale: no penalty', staleB.inputs.find((x) => x.input === 'backups').stale && staleB.score === 100);
  const noRep = S.healthScore(facts({ alerts: null }), NOW);
  check('alerts on a device that never reported: absent', !noRep.inputs.find((x) => x.input === 'alerts').present && noRep.coverage < 1);
}

// ── Migration 0130 ──────────────────────────────────────────────────────────
{
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0130_security_score_weights', 'migration.sql'), 'utf8');
  const listed = [...(/ARRAY\[([^\]]*)\]::text\[\]/.exec(sql)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
  check('0130: the CHECK names the nine categories (sorted)', j(listed) === j([...W.WEIGHT_CATEGORIES].sort()), j(listed));
  check('0130: each 0–50, total 100, cap 0–49, a hex digest', /::int > 50/.test(sql) && /total = 100/.test(sql) && /"criticalCap" BETWEEN 0 AND 49/.test(sql) && /"digest" ~ '\^\[0-9a-f\]\{64\}\$'/.test(sql));
  check('0130: a revision is never edited or deleted (trigger), and the audit action exists',
    /a revision is never edited/.test(sql) && /a revision is never deleted/.test(sql) && /ADD VALUE IF NOT EXISTS 'SECURITY_SCORE_WEIGHTS_CHANGED'/.test(sql));
  check('0130: the daily row\'s weightsDigest is null or hex, never back-filled', /ADD COLUMN "weightsDigest" TEXT;/.test(sql) && !/UPDATE "EndpointScoreDaily"/.test(sql));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-score-weights: ${passed} passed`);
