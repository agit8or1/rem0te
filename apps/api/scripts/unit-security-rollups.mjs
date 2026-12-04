#!/usr/bin/env node
// Tests for the Security & Compliance Center roll-ups (0.123, §116), run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-rollups.mjs
//
// Pure: rollups.ts takes `today` (epoch ms at 00:00 UTC) and every time as
// epoch milliseconds. Covered: a device with no number never moves a mean
// (Not enough evidence, no recent snapshot, not applicable), coverage counts
// an unmeasured device as 0 and leaves out one the score does not apply to,
// no roll-up figure under 50% coverage, the band counts, the oldest
// snapshot, confidence and its words, and the trend's gaps. Also the module
// is pure (its imports, no clock) and the service's query parsing refuses
// what it does not know. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const R = dist('security-center', 'rollups.js');
const S = dist('security-center', 'scores.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const DAY = 86_400_000;
const TODAY = Date.parse('2026-12-04T00:00:00.000Z');
const row = (score, coverage = 0.9, { day = TODAY, confidence = 'high', computedAt = TODAY + 3_600_000 } = {}) => ({ day, score, coverage, confidence, computedAt });
const dev = (latest, applicable = true) => ({ applicable, latest });

// ── Purity ──────────────────────────────────────────────────────────────────
{
  const src = readFileSync(join(here, '..', 'src', 'security-center', 'rollups.ts'), 'utf8');
  const imports = [...src.matchAll(/^import\b[^;]*;/gm)].map((m) => m[0]);
  check('rollups.ts imports only ./scores', imports.length === 1 && /from '\.\/scores';$/.test(imports[0]), imports.join(' | '));
  check('rollups.ts reads no clock, environment or module at run time', !/Date\.now\(|new Date\b|Date\.parse\(|performance\.now|process\.|require\(|import\(/.test(src));
}

// ── A device with no number never moves a mean ──────────────────────────────
{
  const scored = [dev(row(90)), dev(row(70))];
  const base = R.rollup(scored, TODAY);
  check('two scored devices: the mean', base.score === 80 && base.scored === 2 && base.band === 'good' && base.label === S.BAND_LABEL.good, j(base));
  const withNee = R.rollup([...scored, dev(row(null, 0.6))], TODAY);
  check('a device with Not enough evidence is counted apart and leaves the mean as it was', withNee.score === 80 && withNee.notEnoughEvidence === 1 && withNee.scored === 2 && withNee.devices === 3, j(withNee));
  const withMac = R.rollup([...scored, dev(row(null, null), false), dev(null, false)], TODAY);
  check('devices the score does not apply to are neither in the mean nor in coverage', withMac.score === 80 && withMac.notApplicable === 2 && withMac.devices === 2 && withMac.coverage === 0.9, j(withMac));
  const nullCoverage = R.rollup([...scored, dev(row(null, null))], TODAY);
  check('a row whose coverage is null (nothing applies) is not applicable', nullCoverage.notApplicable === 1 && nullCoverage.score === 80, j(nullCoverage));
  const old = R.rollup([...scored, dev(row(10, 0.9, { day: TODAY - 2 * DAY }))], TODAY);
  check('a snapshot older than yesterday is "no recent snapshot", not its old number', old.score === 80 && old.noSnapshot === 1 && old.scored === 2, j(old));
  const yesterday = R.rollup([dev(row(60, 0.9, { day: TODAY - DAY }))], TODAY);
  check('yesterday\'s snapshot still counts', yesterday.score === 60 && yesterday.scored === 1, j(yesterday));
  const future = R.rollup([dev(row(60, 0.9, { day: TODAY + DAY }))], TODAY);
  check('a row dated after today is not recent', future.noSnapshot === 1 && future.score === null, j(future));
  check('deviceState names each case', R.deviceState(dev(row(50)), TODAY) === 'scored' && R.deviceState(dev(row(null, 0.4)), TODAY) === 'not_enough_evidence'
    && R.deviceState(dev(null), TODAY) === 'no_snapshot' && R.deviceState(dev(row(50), false), TODAY) === 'not_applicable');
  check('every device state has a label, and Not enough evidence is the scores\' words', R.DEVICE_STATES.every((s) => typeof R.DEVICE_STATE_LABEL[s] === 'string') && R.DEVICE_STATE_LABEL.not_enough_evidence === S.NOT_ENOUGH_EVIDENCE);
  const zeroes = R.rollup([dev(row(0)), dev(row(100))], TODAY);
  check('a real 0 is a number and counts', zeroes.score === 50 && zeroes.scored === 2, j(zeroes));
}

// ── Coverage, and no figure under 50% ───────────────────────────────────────
{
  const half = R.rollup([dev(row(90, 1)), dev(null)], TODAY);
  check('an unmeasured device counts as 0 coverage: 1 and 0 → 50%, a figure', half.coverage === 0.5 && half.score === 90, j(half));
  const under = R.rollup([dev(row(90, 1)), dev(null), dev(null)], TODAY);
  check('coverage under 50% at the roll-up: Not enough evidence, no number', under.coverage === 0.333 && under.score === null && under.band === null && under.label === S.NOT_ENOUGH_EVIDENCE && under.confidence === 'low', j(under));
  check('and it says why in words', /33%/.test(under.reason) && /never as 0/.test(under.reason), under.reason);
  const allNee = R.rollup([dev(row(null, 0.4)), dev(row(null, 0.45))], TODAY);
  check('no device with a number: no figure', allNee.score === null && allNee.notEnoughEvidence === 2 && /No device here has a score yet/.test(allNee.reason), j(allNee));
  const none = R.rollup([], TODAY);
  check('no device at all: no figure, coverage null', none.score === null && none.coverage === null && none.devices === 0, j(none));
  const onlyMacs = R.rollup([dev(row(null, null), false)], TODAY);
  check('only devices it does not apply to: no figure', onlyMacs.score === null && onlyMacs.coverage === null && /applies to no device/.test(onlyMacs.reason));
  const clamp = R.rollup([dev(row(80, 1.7))], TODAY);
  check('a coverage outside 0–1 is clamped, never inflating the mean', clamp.coverage === 1, j(clamp));
}

// ── Bands, oldest snapshot, confidence ──────────────────────────────────────
{
  const r = R.rollup([dev(row(95)), dev(row(85)), dev(row(75)), dev(row(55)), dev(row(20))], TODAY);
  check('band counts over the scored devices', j(r.bands) === j({ excellent: 1, good: 1, needs_attention: 1, poor: 1, critical: 1 }), j(r.bands));
  check('the level\'s band is the band of the mean', r.score === 66 && r.band === 'poor', `${r.score} ${r.band}`);
  const t = R.rollup([dev(row(90, 0.9, { computedAt: TODAY + 5000 })), dev(row(null, 0.6, { computedAt: TODAY + 1000 })), dev(row(80, 0.9, { day: TODAY - DAY, computedAt: TODAY - DAY + 2000 }))], TODAY);
  check('the oldest snapshot that counted, Not enough evidence included', t.oldestAt === TODAY - DAY + 2000, String(t.oldestAt));
  const hi = R.rollup([dev(row(90, 0.9)), dev(row(90, 0.9)), dev(row(90, 0.9)), dev(row(90, 0.9)), dev(row(90, 0.9, { confidence: 'medium' }))], TODAY);
  check('high: coverage ≥ 80% and 80% of scored devices high', hi.confidence === 'high' && /^High: /.test(hi.confidenceReason) && hi.confidenceCounts.high === 4, j(hi));
  const med = R.rollup([dev(row(90, 0.7)), dev(row(90, 0.7, { confidence: 'medium' }))], TODAY);
  check('medium: coverage ≥ 65% and 80% high or medium', med.confidence === 'medium' && /^Medium: /.test(med.confidenceReason), j(med));
  const lo = R.rollup([dev(row(90, 0.9, { confidence: 'low' })), dev(row(90, 0.9, { confidence: 'low' }))], TODAY);
  check('low otherwise, with the rule in words', lo.confidence === 'low' && /Medium needs/.test(lo.confidenceReason), lo.confidenceReason);
}

// ── Trend ───────────────────────────────────────────────────────────────────
{
  const days = [
    { day: TODAY, rows: 3, scored: 2, meanScore: 81.6, meanCoverage: 0.8 },
    { day: TODAY - DAY, rows: 2, scored: 0, meanScore: null, meanCoverage: 0.3 },
    { day: TODAY - 2 * DAY, rows: 2, scored: 1, meanScore: 70, meanCoverage: 0.4 },
    { day: TODAY - 5 * DAY, rows: 1, scored: 1, meanScore: 60, meanCoverage: 0.9 },
  ];
  const t = R.trend(days, TODAY);
  check('ninety points, oldest first, ending today', t.length === R.TREND_DAYS && R.TREND_DAYS === 90 && t[89].day === TODAY && t[0].day === TODAY - 89 * DAY);
  check('today: the rounded mean of the numbers', t[89].score === 82 && t[89].gap === null && t[89].scored === 2);
  check('a day where no device had a number is a gap (no_score)', t[88].score === null && t[88].gap === 'no_score');
  check('a day whose coverage is under 50% is a gap (low_coverage)', t[87].score === null && t[87].gap === 'low_coverage');
  check('days with no rows are gaps, never carried across', t[86].gap === 'no_rows' && t[85].gap === 'no_rows' && t[86].score === null);
  check('an older day with rows has its own figure', t[84].score === 60);
  check('a custom length', R.trend(days, TODAY, 7).length === 7);
}

// ── The service's query parsing ─────────────────────────────────────────────
{
  const C = dist('security-center', 'security-compliance.service.js');
  const throws = (f) => { try { f(); return false; } catch (e) { return e?.status === 400 || e?.getStatus?.() === 400; } };
  check('an empty query is no filter', j(C.parseCenterQuery({})) === j({ customerId: null, siteId: null }));
  check('a customer id that is not an id is a 400', throws(() => C.parseCenterQuery({ customerId: "x' OR 1=1" })));
  check('an unknown status is a 400', throws(() => C.parseFindingsQuery({ status: 'passing' })));
  check('an unknown control is a 400', throws(() => C.parseFindingsQuery({ controlId: 'win.nope' })));
  check('a page size over 100 is a 400, never widened', throws(() => C.parseFindingsQuery({ pageSize: '500' })));
  check('stale is a status filter of its own', C.FINDING_FILTERS.includes('stale') && C.parseFindingsQuery({ status: 'stale' }).status === 'stale');
  check('format is csv or json, csv by default', C.parseFormat(undefined) === 'csv' && C.parseFormat('json') === 'json' && throws(() => C.parseFormat('pdf')));
  check('the statement says "aligned with" and never claims compliance', /aligned with/.test(C.STATEMENT) && !/compliant with/i.test(C.STATEMENT));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-rollups: ${passed} passed`);
