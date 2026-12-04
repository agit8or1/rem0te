#!/usr/bin/env node
// Tests for the Security Posture and Endpoint Health scores (0.122, §115),
// run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-scores.mjs
//
// Pure: scores.ts takes `now` and every time as epoch milliseconds. Covered:
// the weights, unknown / stale / excepted / unsupported never passing (and
// never failing), the critical cap, no score under 50% coverage, the bands at
// their edges, re-normalisation over the categories that decided anything,
// confidence and its words, every health input present, absent and stale,
// the sweep's exact switch and bounds, and migration 0114 agreeing with the
// lists. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const S = dist('security-center', 'scores.js');
const K = dist('security-center', 'controls.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const NOW = Date.parse('2026-12-04T12:00:00.000Z');
const HOUR = 3_600_000, DAY = 24 * HOUR;
const FRESH = 4 * DAY;
let n = 0;
const ctl = (category, severity, status, { critical = false, age = HOUR, excepted = false, freshnessMs = FRESH } = {}) =>
  ({ controlId: `t.${category}.${n++}`, category, severity, critical, status, checkedAt: age === null ? null : NOW - age, freshnessMs, excepted });

// ── Weights and lists ───────────────────────────────────────────────────────
{
  const w = S.CATEGORY_WEIGHTS;
  check('nine category weights, the categories of controls.ts in order, summing to 100',
    j(Object.keys(w)) === j([...K.CATEGORIES]) && Object.values(w).reduce((a, b) => a + b, 0) === 100 && Object.values(w).every((x) => x > 0), j(w));
  check('health weights sum to 100, one per input', Object.keys(S.HEALTH_WEIGHTS).length === S.HEALTH_INPUTS.length && S.HEALTH_INPUTS.reduce((a, i) => a + S.HEALTH_WEIGHTS[i], 0) === 100);
  check('severity weights rise with severity', S.SEVERITY_WEIGHTS.low < S.SEVERITY_WEIGHTS.medium && S.SEVERITY_WEIGHTS.medium < S.SEVERITY_WEIGHTS.high && S.SEVERITY_WEIGHTS.high < S.SEVERITY_WEIGHTS.critical);
  check('the bands and confidences are the closed lists', j(S.BANDS) === j(['excellent', 'good', 'needs_attention', 'poor', 'critical']) && j(S.CONFIDENCES) === j(['high', 'medium', 'low']));
  check('MIN_COVERAGE is one half; CRITICAL_CAP is 49', S.MIN_COVERAGE === 0.5 && S.CRITICAL_CAP === 49);
  check('every control in the catalog has a weighted category', K.CONTROLS.every((c) => S.CATEGORY_WEIGHTS[c.category] > 0));
}

// ── Bands at their edges ────────────────────────────────────────────────────
{
  const cases = [[100, 'excellent'], [90, 'excellent'], [89, 'good'], [80, 'good'], [79, 'needs_attention'], [70, 'needs_attention'], [69, 'poor'], [50, 'poor'], [49, 'critical'], [0, 'critical']];
  for (const [s, b] of cases) check(`bandOf(${s}) is ${b}`, S.bandOf(s) === b, S.bandOf(s));
  check('band labels in words', S.BAND_LABEL.needs_attention === 'Needs Attention' && S.BAND_LABEL.excellent === 'Excellent');
}

// ── Unknown, stale, excepted, unsupported: never passing, never failing ─────
{
  const st = (c) => S.scoredStatus(c, NOW);
  check('a pass with fresh evidence is pass', st(ctl('identity', 'high', 'pass')) === 'pass');
  check('a pass older than its freshness limit is stale', st(ctl('identity', 'high', 'pass', { age: FRESH + 1 })) === 'stale');
  check('a pass exactly at its limit is still pass', st(ctl('identity', 'high', 'pass', { age: FRESH })) === 'pass');
  check('a pass with no time is stale', st(ctl('identity', 'high', 'pass', { age: null })) === 'stale');
  check('a fail older than its limit is stale (no penalty)', st(ctl('identity', 'high', 'fail', { age: FRESH + 1 })) === 'stale');
  check('an excepted pass is excepted, never pass', st(ctl('identity', 'high', 'pass', { excepted: true })) === 'excepted');
  check('an excepted fail is excepted, never fail', st(ctl('identity', 'high', 'fail', { excepted: true })) === 'excepted');
  check('never judged (null) is unknown', st(ctl('identity', 'high', null)) === 'unknown');
  check('an unrecognised status is unknown', st(ctl('identity', 'high', 'PASS')) === 'unknown' && st(ctl('identity', 'high', 'passed')) === 'unknown');
  check('unsupported is unsupported', st(ctl('identity', 'high', 'unsupported')) === 'unsupported');

  // Ten passes and ten undecided of each kind: the score is 100 every time, only coverage moves.
  for (const kind of ['unknown', 'stale', 'excepted']) {
    const und = Array.from({ length: 5 }, () => kind === 'unknown' ? ctl('identity', 'critical', 'unknown', { critical: true })
      : kind === 'stale' ? ctl('identity', 'critical', 'fail', { critical: true, age: FRESH + HOUR })
        : ctl('identity', 'critical', 'fail', { critical: true, excepted: true }));
    const p = S.postureScore([...Array.from({ length: 5 }, () => ctl('identity', 'high', 'pass')), ...und], NOW);
    check(`${kind}: counted neither as passing nor failing — the score stays 100, coverage halves, no critical cap`,
      p.score === 100 && p.coverage === 0.5 && p.decided === 5 && p.applicable === 10 && !p.capped && p.criticalFailures.length === 0, j({ s: p.score, c: p.coverage, cf: p.criticalFailures }));
    const q = S.postureScore([...Array.from({ length: 5 }, () => ctl('identity', 'high', 'fail')), ...und], NOW);
    check(`${kind}: and next to failures the score stays 0 — undecided never lifts it`, q.score === 0 && q.coverage === 0.5, j({ s: q.score }));
  }
  const na = S.postureScore([ctl('identity', 'high', 'pass'), ctl('identity', 'high', 'not_applicable'), ctl('identity', 'high', 'unsupported')], NOW);
  check('not applicable and unsupported are neither decided nor applicable', na.applicable === 1 && na.decided === 1 && na.coverage === 1 && na.score === 100, j(na.counts));
  const naStale = S.scoredStatus(ctl('identity', 'high', 'not_applicable', { age: FRESH + 1 }), NOW);
  check('a stale not applicable is stale (applicable, undecided), as controls.ts effectiveStatus reads it as unknown', naStale === 'stale');
}

// ── No score below 50% coverage ─────────────────────────────────────────────
{
  const mk = (pass, unk) => [...Array.from({ length: pass }, () => ctl('network', 'high', 'pass')), ...Array.from({ length: unk }, () => ctl('network', 'high', 'unknown'))];
  const below = S.postureScore(mk(4, 5), NOW);
  check('4 of 9 decided (44%): no score, "Not enough evidence", no band, low confidence',
    below.score === null && below.band === null && below.label === 'Not enough evidence' && below.confidence === 'low' && /50%/.test(below.reason), j(below));
  const at = S.postureScore(mk(5, 5), NOW);
  check('exactly 50%: a score', at.score === 100 && at.band === 'excellent', j({ s: at.score, c: at.coverage }));
  const none = S.postureScore([], NOW);
  check('nothing applies: no score, coverage null, low', none.score === null && none.coverage === null && none.confidence === 'low' && none.label === 'Not enough evidence');
  const mac = S.postureScore(K.CONTROLS.map((c) => ({ controlId: c.id, category: c.category, severity: c.severity, critical: c.critical, status: 'unsupported', checkedAt: null, freshnessMs: c.freshnessMs })), NOW);
  check('every control unsupported (a Mac): nothing applies, no score, never a failure', mac.score === null && mac.applicable === 0 && mac.counts.unsupported === K.CONTROLS.length && mac.criticalFailures.length === 0);
  const allUnknown = S.postureScore(K.CONTROLS.map((c) => ({ controlId: c.id, category: c.category, severity: c.severity, critical: c.critical, status: null, checkedAt: null, freshnessMs: c.freshnessMs })), NOW);
  check('a Windows computer never checked: every control applicable and unknown, no score', allUnknown.score === null && allUnknown.coverage === 0 && allUnknown.applicable === K.CONTROLS.length);
}

// ── Category score and re-normalisation ─────────────────────────────────────
{
  // identity: one high pass (6) and one low fail (1) → 6/7 = 85.7; network: one medium fail → 0.
  const p = S.postureScore([ctl('identity', 'high', 'pass'), ctl('identity', 'low', 'fail'), ctl('network', 'medium', 'fail')], NOW);
  const id = p.categories.find((c) => c.category === 'identity'), net = p.categories.find((c) => c.category === 'network');
  check('category score is passed severity weight ÷ decided severity weight', id.score === 85.7 && id.passedWeight === 6 && id.decidedWeight === 7 && net.score === 0, j([id, net]));
  const want = Math.round((15 * (600 / 7) + 12 * 0) / (15 + 12));
  check('the overall is the weighted mean over the two categories that decided anything, re-normalised to their weights (15 and 12)', p.score === want, `${p.score} vs ${want}`);
  check('the seven categories with nothing decided have no score and do not pull it down', p.categories.filter((c) => c.score === null).length === 7);
  const one = S.postureScore([ctl('logging', 'low', 'pass')], NOW);
  check('a single category alone counts as the whole: 100', one.score === 100);
  const unkCat = S.postureScore([ctl('identity', 'high', 'pass'), ctl('patching', 'critical', 'unknown')], NOW);
  check('a category with only unknown controls is not a zero: it is left out (coverage falls instead)', unkCat.score === 100 && unkCat.coverage === 0.5 && unkCat.categories.find((c) => c.category === 'patching').score === null);
  const custom = S.postureScore([ctl('identity', 'high', 'pass'), ctl('network', 'high', 'fail')], NOW, { ...S.CATEGORY_WEIGHTS, identity: 30, network: 10 });
  check('weights are a parameter (configurable weights later): 30 and 10 → 75', custom.score === 75, String(custom.score));
}

// ── The critical cap ────────────────────────────────────────────────────────
{
  const many = Array.from({ length: 20 }, () => ctl('hardening', 'critical', 'pass'));
  const cf = ctl('hardening', 'critical', 'fail', { critical: true });
  const p = S.postureScore([...many, cf], NOW);
  check('a failed critical control caps a high score at 49 (Critical), and says so', p.score === 49 && p.band === 'critical' && p.capped && p.criticalFailures.length === 1 && /Capped at 49/.test(p.reason), j({ s: p.score, r: p.reason }));
  const low = S.postureScore([ctl('hardening', 'high', 'fail'), ctl('hardening', 'high', 'fail'), cf], NOW);
  check('a score already under 49 is not raised to it, and is not marked capped', low.score === 0 && !low.capped && low.criticalFailures.length === 1);
  const sevOnly = S.postureScore([...many, ctl('hardening', 'critical', 'fail', { critical: false })], NOW);
  check('a failed critical-severity control not marked critical does not cap', !sevOnly.capped && sevOnly.score > 49);
  const staleCrit = S.postureScore([...many, ctl('encryption', 'critical', 'fail', { critical: true, age: FRESH + HOUR })], NOW);
  check('a stale critical failure does not cap (it is unknown)', !staleCrit.capped && staleCrit.score === 100);
  const exCrit = S.postureScore([...many, ctl('encryption', 'critical', 'fail', { critical: true, excepted: true })], NOW);
  check('an excepted critical failure does not cap (and does not pass)', !exCrit.capped && exCrit.score === 100 && exCrit.counts.excepted === 1);
  const passCrit = S.postureScore([...many, ctl('encryption', 'critical', 'pass', { critical: true })], NOW);
  check('a passing critical control does not cap', !passCrit.capped && passCrit.score === 100);
}

// ── Freshness and confidence ────────────────────────────────────────────────
{
  const p = S.postureScore([ctl('identity', 'high', 'pass', { age: 3 * HOUR }), ctl('identity', 'high', 'pass', { age: 30 * HOUR }), ctl('identity', 'high', 'unknown', { age: 90 * HOUR })], NOW);
  check('freshness is the oldest checkedAt that contributed (the unknown one does not)', p.oldestAt === NOW - 30 * HOUR, String(p.oldestAt));
  const c = (cov, ageMs) => S.confidenceOf(cov, NOW - ageMs, NOW);
  check('high: 80% and two days', c(0.8, 2 * DAY).confidence === 'high' && /^High: 80% of what applies was measured, and the oldest evidence that counted is 2 days old\.$/.test(c(0.8, 2 * DAY).reason), c(0.8, 2 * DAY).reason);
  check('medium: 80% but one minute over two days', c(0.8, 2 * DAY + 60_000).confidence === 'medium');
  check('medium: 79.9% and fresh', c(0.799, HOUR).confidence === 'medium' && /High needs at least 80%/.test(c(0.799, HOUR).reason));
  check('medium: 65% and four days', c(0.65, 4 * DAY).confidence === 'medium');
  check('low: 64.9%', c(0.649, HOUR).confidence === 'low' && /Medium needs at least 65%/.test(c(0.649, HOUR).reason));
  check('low: 100% but over four days old', c(1, 4 * DAY + 60_000).confidence === 'low');
  check('low with no score: under 50% says a score needs 50%', c(0.4, HOUR).confidence === 'low' && /a score needs at least 50%/.test(c(0.4, HOUR).reason));
  check('low when nothing applies', S.confidenceOf(null, null, NOW).confidence === 'low');
  check('every answer carries a reason in words', [c(1, HOUR), c(0.7, HOUR), c(0.55, HOUR), c(0.1, HOUR)].every((x) => typeof x.reason === 'string' && x.reason.length > 20));
  check('ageWords: minutes, hours, days', S.ageWords(5 * 60_000) === '5 minutes' && S.ageWords(HOUR) === '1 hour' && S.ageWords(3 * DAY) === '3 days');
}

// ── Endpoint Health ─────────────────────────────────────────────────────────
const HB = 30 * 60_000;
const facts = (over = {}) => ({
  windows: true, lastSeenAt: NOW - 60_000, reportingMs: HB, agentVersion: '0.122.0', servedVersion: '0.122.0',
  disk: { freePercent: 40, at: NOW - 60_000 }, metrics: { cpuAvg: 20, memoryAvg: 50, samples: 400, at: NOW - 60_000 },
  services: { watched: 3, running: 3, at: NOW - HOUR }, restart: { required: false, at: NOW - 2 * HOUR }, shutdowns: { state: 'healthy', at: NOW - DAY },
  ...over,
});
const inp = (h, i) => h.inputs.find((x) => x.input === i);
{
  const all = S.healthScore(facts(), NOW);
  check('every input present and at its best: 100, Excellent, full coverage, high confidence', all.score === 100 && all.band === 'excellent' && all.coverage === 1 && all.confidence === 'high', j({ s: all.score, c: all.coverage, conf: all.confidence }));
  check('the oldest input that counted is the shutdown check (a day old)', all.oldestAt === NOW - DAY);

  // Absent inputs lower coverage, never the score.
  const some = S.healthScore(facts({ services: null, shutdowns: null, restart: null }), NOW);
  check('three absent Windows inputs (25 of 100 weight): still 100, coverage 75%', some.score === 100 && some.coverage === 0.75 && some.inputs.filter((x) => !x.present).length === 3, j({ s: some.score, c: some.coverage }));
  const few = S.healthScore(facts({ services: null, shutdowns: null, restart: null, metrics: null, agentVersion: null }), NOW);
  check('connectivity and disk alone (45%): Not enough evidence', few.score === null && few.label === 'Not enough evidence' && few.coverage === 0.45 && few.confidence === 'low' && /Missing:/.test(few.reason), j(few));
  const none = S.healthScore(facts({ lastSeenAt: null, agentVersion: null, disk: null, metrics: null, services: null, restart: null, shutdowns: null }), NOW);
  check('never reported, nothing stored: no score, coverage 0', none.score === null && none.coverage === 0);

  // Non-Windows: restart, services and shutdowns do not apply.
  const mac = S.healthScore(facts({ windows: false, services: null, restart: null, shutdowns: null }), NOW);
  check('a Mac: restart, services and shutdowns do not apply, so full coverage from the other four', mac.coverage === 1 && mac.score === 100 && ['restart', 'services', 'shutdowns'].every((i) => !inp(mac, i).applicable));

  // Each input's scale.
  const sc = (over, i) => inp(S.healthScore(facts(over), NOW), i).score;
  check('connectivity: now 100, an hour 60, two days 25, eight days 0',
    sc({}, 'connectivity') === 100 && sc({ lastSeenAt: NOW - HOUR }, 'connectivity') === 60 && sc({ lastSeenAt: NOW - 2 * DAY }, 'connectivity') === 25 && sc({ lastSeenAt: NOW - 8 * DAY }, 'connectivity') === 0);
  check('connectivity: at the reporting window exactly it is reporting', sc({ lastSeenAt: NOW - HB }, 'connectivity') === 100 && sc({ lastSeenAt: NOW - HB - 1 }, 'connectivity') === 60);
  check('disk: 20% 100, 10% 75, 5% 30, 4.9% 0',
    sc({ disk: { freePercent: 20, at: NOW } }, 'disk') === 100 && sc({ disk: { freePercent: 10, at: NOW } }, 'disk') === 75 && sc({ disk: { freePercent: 5, at: NOW } }, 'disk') === 30 && sc({ disk: { freePercent: 4.9, at: NOW } }, 'disk') === 0);
  check('metrics: CPU mean 91% is 20, 80% is 60; memory 96% is 20; the worse wins',
    sc({ metrics: { cpuAvg: 91, memoryAvg: 10, samples: 5, at: NOW } }, 'metrics') === 20 && sc({ metrics: { cpuAvg: 80, memoryAvg: 10, samples: 5, at: NOW } }, 'metrics') === 60 && sc({ metrics: { cpuAvg: 10, memoryAvg: 96, samples: 5, at: NOW } }, 'metrics') === 20);
  check('metrics with no samples is absent', !inp(S.healthScore(facts({ metrics: { cpuAvg: null, memoryAvg: null, samples: 0, at: NOW } }), NOW), 'metrics').present);
  check('agent: current 100, same minor older patch 100, newer 100, 3 minors behind 75, 10 behind 40, 30 behind 10',
    sc({ agentVersion: '0.122.0' }, 'agent') === 100 && sc({ agentVersion: '0.122.0', servedVersion: '0.122.3' }, 'agent') === 100 && sc({ agentVersion: '0.123.0' }, 'agent') === 100
      && sc({ agentVersion: '0.119.3' }, 'agent') === 75 && sc({ agentVersion: '0.112.0' }, 'agent') === 40 && sc({ agentVersion: '0.92.0' }, 'agent') === 10);
  check('agent: a malformed or unknown version is absent, never current',
    !inp(S.healthScore(facts({ agentVersion: 'banana' }), NOW), 'agent').present && !inp(S.healthScore(facts({ servedVersion: null }), NOW), 'agent').present);
  check('services: 2 of 4 running is 50', sc({ services: { watched: 4, running: 2, at: NOW } }, 'services') === 50);
  check('restart: pending is 40, not pending 100', sc({ restart: { required: true, at: NOW } }, 'restart') === 40 && sc({}, 'restart') === 100);
  check('shutdowns: healthy 100, warning 50, critical 0', sc({}, 'shutdowns') === 100 && sc({ shutdowns: { state: 'warning', at: NOW } }, 'shutdowns') === 50 && sc({ shutdowns: { state: 'critical', at: NOW } }, 'shutdowns') === 0);

  // Stale inputs are absent.
  const stale = S.healthScore(facts({ disk: { freePercent: 1, at: NOW - DAY - 60_000 } }), NOW);
  const d = inp(stale, 'disk');
  check('a disk sample older than a day is stale: not counted (the 1% free does not drag the score), coverage falls', !d.present && d.stale && /Stale/.test(d.detail) && stale.score === 100 && stale.coverage === 0.8, j(d));
  const st2 = S.healthScore(facts({ restart: { required: true, at: NOW - 8 * DAY } }), NOW);
  check('a restart flag older than seven days is stale', inp(st2, 'restart').stale && st2.score === 100);
  check('a stale silent computer still has connectivity (the server\'s own knowledge)', inp(S.healthScore(facts({ lastSeenAt: NOW - 10 * DAY }), NOW), 'connectivity').present);

  // A weighted mean, with its reason.
  const mixed = S.healthScore(facts({ disk: { freePercent: 7, at: NOW }, restart: { required: true, at: NOW } }), NOW);
  const want = Math.round((25 * 100 + 20 * 30 + 15 * 100 + 15 * 100 + 10 * 100 + 10 * 40 + 5 * 100) / 100);
  check('the weighted mean over present inputs, and the weakest named in the reason', mixed.score === want && mixed.band === S.bandOf(want) && /system disk space/.test(mixed.reason), `${mixed.score} vs ${want}: ${mixed.reason}`);
  const missing = S.healthScore(facts({ disk: { freePercent: 7, at: NOW }, services: null, shutdowns: null }), NOW);
  const want2 = Math.round((25 * 100 + 20 * 30 + 15 * 100 + 15 * 100 + 10 * 100) / 85);
  check('re-normalised over the present weight (85)', missing.score === want2, `${missing.score} vs ${want2}`);
  check('the health score has no critical cap: a poor disk does not cap it', mixed.score > 49);
}

// ── The sweep's switch and bounds; the day ──────────────────────────────────
{
  check('SCORE_SWEEP: only the exact word "off" turns it off', !S.scoreSweepEnabled({ SCORE_SWEEP: 'off' }) && S.scoreSweepEnabled({}) && S.scoreSweepEnabled({ SCORE_SWEEP: 'OFF' }) && S.scoreSweepEnabled({ SCORE_SWEEP: 'false' }) && S.scoreSweepEnabled({ SCORE_SWEEP: ' off' }));
  const cfg = (env) => S.scoreSweepConfig(env).sweepSeconds;
  check('sweep interval: default 600, at least 60 (5 under NODE_ENV=test), at most 3600',
    cfg({}) === 600 && cfg({ SCORE_SWEEP_SECONDS: '1' }) === 60 && cfg({ SCORE_SWEEP_SECONDS: '1', NODE_ENV: 'test' }) === 5 && cfg({ SCORE_SWEEP_SECONDS: '99999' }) === 3600 && cfg({ SCORE_SWEEP_SECONDS: 'abc' }) === 600);
  check('batch 200, refresh after 6 hours', S.scoreSweepConfig({}).batch === 200 && S.scoreSweepConfig({}).refreshHours === 6);
  check('utcDay: midnight UTC of the day', S.utcDay(Date.parse('2026-12-04T23:59:59.999Z')) === Date.parse('2026-12-04T00:00:00.000Z') && S.utcDay(Date.parse('2026-12-05T00:00:00.000Z')) === Date.parse('2026-12-05T00:00:00.000Z'));
}

// ── Migration 0114 agrees ───────────────────────────────────────────────────
{
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0114_endpoint_score_daily', 'migration.sql'), 'utf8');
  const list = (re) => [...(re.exec(sql)?.[1] ?? '').matchAll(/'([a-z_]+)'/g)].map((m) => m[1]);
  check('0114: the bands, in order', j(list(/"postureBand" IN \(([^)]*)\)/)) === j([...S.BANDS]) && j(list(/"healthBand" IN \(([^)]*)\)/)) === j([...S.BANDS]));
  check('0114: the confidences, in order', j(list(/"postureConfidence" IN \(([^)]*)\)/)) === j([...S.CONFIDENCES]));
  const floors = [...sql.matchAll(/"postureScore" >= (\d+) THEN '([a-z_]+)'/g)].map((m) => [m[2], Number(m[1])]);
  check('0114: the band CHECK has the same floors as BAND_FLOOR', floors.length === 4 && floors.every(([b, f]) => S.BAND_FLOOR[b] === f), j(floors));
  check('0114: no number under 50% coverage, and only today\'s row may be written', /"postureScore" IS NULL OR "postureCoverage" >= 0\.5/.test(sql) && /endpoint_score_daily_today_only/.test(sql));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-scores: ${passed} passed`);
