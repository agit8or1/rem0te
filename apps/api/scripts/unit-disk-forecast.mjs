#!/usr/bin/env node
// Tests for 0.239 (§235, mon.disk-forecast): the disk capacity forecast and
// the DISK_FORECAST monitor kind. metrics/disk-forecast.ts and
// monitoring/forecast-alerts.ts (both pure) and engine.ts, run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-disk-forecast.mjs
//
// The forecast across the cases the roadmap item names: linear growth, noise,
// a clean-up step, flat, decreasing, too few points, a large disk and a
// nearly full one; and its other refusals (too short a span, a device that
// stopped reporting, growth indistinguishable from noise), outliers, and a
// bounded cost. The alert verdict: raise within the days, never on a
// low-confidence forecast or on missing evidence, clear past the margin or
// after a clean-up, hold between. The kind: opt-in (not in RECOMMENDED), its
// own set, its parameters, one alert per drive letter, and 0184's CHECK. No
// database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const F = dist('metrics', 'disk-forecast.js');
const A = dist('monitoring', 'forecast-alerts.js');
const E = dist('monitoring', 'engine.js');
const M = dist('metrics', 'metrics-math.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const HOUR = 3_600_000, DAY = 86_400_000;
const NOW = Date.parse('2026-12-20T00:00:00.000Z');
// One reading per inventory pass (six-hourly) over `days`, newest at NOW, rounded to 0.1 as the server stores it (metrics-math pct()).
const series = (fn, days = 14, stepH = 6, end = NOW) => {
  const out = [];
  for (let t = end - days * DAY; t <= end; t += stepH * HOUR) out.push({ t, used: Math.round(Math.min(100, Math.max(0, fn((t - NOW) / DAY))) * 10) / 10 });
  return out;
};
let seed = 7;
const rnd = () => { seed = (seed * 16807) % 2147483647; return seed / 2147483647; };
const fc = (ps, w = 14, now = NOW) => F.forecastDisk(ps, now, w);
const near = (a, b, tol) => Math.abs(a - b) <= tol;

// ── The forecast ────────────────────────────────────────────────────────────
{
  // Linear growth: 60% now, one point a day → 40 days to full.
  const f = fc(series((x) => 60 + x));
  check('linear: a forecast', f.status === 'forecast', j(f));
  check('linear: 40 days to full, rate 1 point a day', near(f.daysToFull, 40, 0.5) && near(f.ratePerDay, 1, 0.02), j(f));
  check('linear: high confidence, a narrow range around the estimate', f.confidence === 'high' && f.daysSoonest <= f.daysToFull && f.daysToFull <= f.daysLatest && f.daysLatest - f.daysSoonest < 2, j(f));
  check('linear: fullAt is now plus the days', near(f.fullAt, NOW + f.daysToFull * DAY, DAY / 10));
  check('linear: the basis is named — "At the last 14 days\' rate … full in about 40 days"', /^At the last 14 days' rate \(1 points a day\), full in about 40 days/.test(F.describeForecast(f)), F.describeForecast(f));
  check('linear: 7-day window says the same', near(fc(series((x) => 60 + x), 7).daysToFull, 40, 0.5));
}
{
  // Noise: ±1 point of jitter on the same line.
  const f = fc(series((x) => 60 + x + (rnd() - 0.5) * 2));
  check('noise: still a forecast near 40 days', f.status === 'forecast' && near(f.daysToFull, 40, 3), j(f));
  check('noise: the range contains the true 40 days', f.daysSoonest <= 40.5 && f.daysLatest >= 39.5, j(f));
}
{
  // Outliers: three wild readings (a temporary file, a glitch) do not move Theil–Sen.
  const ps = series((x) => 60 + x);
  ps[10] = { ...ps[10], used: 99 }; ps[30] = { ...ps[30], used: 98 }; ps[45] = { ...ps[45], used: 99.5 };
  const f = fc(ps);
  check('outliers: three high spikes leave the forecast at about 40 days', f.status === 'forecast' && near(f.daysToFull, 40, 2), j(f));
  const ls = series((x) => 60 + x);
  ls[40] = { ...ls[40], used: 20 };
  const g = fc(ls);
  check('outliers: one low reading between normal ones is not a clean-up', g.status === 'forecast' && g.cleanupAt === null && near(g.daysToFull, 40, 2), j(g));
}
{
  // A clean-up step: 30 points freed one day ago; only four readings since.
  const ps = series((x) => (x < -1 ? 90 + 0.8 * (x + 1) : 60 + 0.8 * (x + 1)));
  const f = fc(ps);
  check('cleanup: no forecast, reason cleanup, never a line across the drop', f.status === 'insufficient' && f.reason === 'cleanup' && f.cleanupAt !== null, j(f));
  check('cleanup: the window restarts at the drop', f.points <= 5 && f.cleanupAt >= NOW - 1 * DAY - 6 * HOUR, j(f));
  // Ten days later the history since the clean-up is enough again.
  const later = fc(series((x) => (x < -10 ? 90 : 60 + 0.8 * (x + 10))));
  check('cleanup: with enough history after it, a forecast from the readings after the drop only', later.status === 'forecast' && later.cleanupAt !== null && near(later.ratePerDay, 0.8, 0.05) && near(later.daysToFull, 40, 1.5), j(later));
  check('cleanup: the basis says so', /since space was freed/.test(F.describeForecast(later)), F.describeForecast(later));
  check('cleanupStart: a lasting drop of 5 points counts, 4.9 does not', F.cleanupStart([{ t: 1, used: 50 }, { t: 2, used: 50 }, { t: 3, used: 45 }, { t: 4, used: 45 }]) === 2
    && F.cleanupStart([{ t: 1, used: 50 }, { t: 2, used: 50 }, { t: 3, used: 45.1 }, { t: 4, used: 45.1 }]) === 0);
}
{
  const flat = fc(series(() => 60 + (rnd() - 0.5) * 0.4));
  check('flat: no forecast, reason flat', flat.status === 'insufficient' && flat.reason === 'flat', j(flat));
  const exact = fc(series(() => 60));
  check('flat: an unchanging disk is flat, never a date', exact.status === 'insufficient' && exact.reason === 'flat', j(exact));
  const dec = fc(series((x) => 60 - 0.5 * x));
  check('decreasing: no forecast, reason decreasing, the rate given', dec.status === 'insufficient' && dec.reason === 'decreasing' && dec.ratePerDay < 0, j(dec));
}
{
  const few = fc(series((x) => 60 + 5 * x, 1));
  check('too few points: 5 readings give no forecast, however steep', few.status === 'insufficient' && few.reason === 'too_few_points' && few.points === 5, j(few));
  const short = fc(series((x) => 60 + 5 * x, 2, 1));
  check('span too short: 49 hourly readings over two days give no forecast', short.status === 'insufficient' && short.reason === 'span_too_short' && short.points >= 8, j(short));
  check('no readings at all: too_few_points, no date', (() => { const n = fc([]); return n.status === 'insufficient' && n.reason === 'too_few_points' && n.lastAt === null; })());
  const stale = fc(series((x) => 60 + x, 14, 6, NOW - 3 * DAY));
  check('stale: a device silent for three days gets no forecast', stale.status === 'insufficient' && stale.reason === 'stale', j(stale));
  const tiny = fc(series((x) => 60 + 0.004 * x + (rnd() - 0.5) * 0.6));
  check('uncertain: growth far below the noise is not a forecast', tiny.status === 'insufficient' && ['uncertain', 'flat'].includes(tiny.reason), j(tiny));
  check('the reasons are the documented seven', j([...F.FORECAST_REASONS]) === j(['too_few_points', 'span_too_short', 'stale', 'cleanup', 'flat', 'decreasing', 'uncertain']));
  check('describeForecast says there is not enough history', /^No forecast: not enough history yet \(5 samples over 1 day/.test(F.describeForecast(few)), F.describeForecast(few));
}
{
  // A large disk: 4 TB, used percent from bytes as the inventory pass stores it (metrics-math diskSamples, 0.1 resolution).
  const TB = 4e12;
  const big = (gbPerDay, startPct) => {
    const out = [];
    for (let t = NOW - 14 * DAY; t <= NOW; t += 6 * HOUR) {
      const used = TB * startPct / 100 + gbPerDay * 1e9 * ((t - NOW) / DAY);
      const [s] = M.diskSamples([{ drive: 'D:', totalBytes: TB, freeBytes: TB - used }]);
      out.push({ t, used: s.used });
    }
    return out;
  };
  const f = fc(big(20, 60)); // 20 GB a day = 0.5 points a day → 80 days
  check('large disk: 20 GB a day on 4 TB at 60% is about 80 days', f.status === 'forecast' && near(f.daysToFull, 80, 3), j(f));
  const slow = fc(big(1, 50)); // 1 GB a day = 0.025 points a day, under the 0.1 resolution between most readings
  check('large disk: 1 GB a day on 4 TB is years away or no forecast, never soon', slow.status === 'insufficient' || slow.daysToFull > 365, j(slow));
  const far = [];
  for (let t = NOW - 14 * DAY; t <= NOW; t += 6 * HOUR) far.push({ t, used: 10 + 0.01 * ((t - NOW) / DAY) });
  const g = fc(far); // 0.01 points a day from 10%: 9,000 days
  check('large disk: a forecast past ten years is capped there, with no date', g.status === 'forecast' && g.daysToFull === F.FORECAST.maxDays && g.fullAt === null && /not full within ten years/.test(F.describeForecast(g)), j(g));
}
{
  const f = fc(series((x) => 97 + 0.5 * x));
  check('nearly full: 97% growing half a point a day is about 6 days', f.status === 'forecast' && near(f.daysToFull, 6, 0.5), j(f));
  const full = fc(series((x) => Math.min(100, 101 + x)));
  check('full: a volume already at 100% is 0 days, not a negative number', full.status !== 'forecast' || full.daysToFull === 0, j(full));
}
{
  // Input hygiene and cost.
  const ps = series((x) => 60 + x);
  const messy = [...ps].reverse().concat([{ t: NOW + DAY, used: 99 }, { t: NOW - 40 * DAY, used: 1 }, { t: NOW - DAY, used: NaN }, { t: NOW - 2 * DAY, used: 150 }, null]);
  const f = fc(messy);
  check('input: any order; future, out-of-window, non-finite and out-of-range readings ignored', f.status === 'forecast' && near(f.daysToFull, 40, 0.5), j(f));
  const dense = series((x) => 60 + x, 30, 0.25); // a reading every 15 minutes for 30 days: 2,881
  const t0 = Date.now(); const g = fc(dense, 30); const ms = Date.now() - t0;
  check('cost: 2,881 readings are thinned to at most maxPoints before the n² pairs', g.status === 'forecast' && g.points <= F.FORECAST.maxPoints && ms < 1000, `${g.points} points, ${ms} ms`);
  check('cost: thinning keeps the answer', near(g.daysToFull, 40, 1), j(g));
}

// ── The alert verdict ───────────────────────────────────────────────────────
{
  const v = (forecast, days = 14) => A.forecastAlertVerdict({ name: 'PC-1', drive: 'D:', days, forecast, freeMb: 1000, totalMb: 100000 });
  const soon = fc(series((x) => 97 + 0.5 * x));
  const b = v(soon);
  check('verdict: 6 days against a 14-day line is a breach', b.verdict === 'breach', j(b));
  check('verdict: the title names the drive and the days', b.title === 'PC-1: drive D: forecast full in about 6 days', b.title);
  check('verdict: the detail carries the basis, method, range and the free space', b.detail.method === 'theil-sen' && /At the last 14 days' rate/.test(b.detail.basis) && b.detail.daysSoonest <= b.detail.daysToFull && b.detail.freeMb === 1000 && b.detail.thresholdDays === 14, j(b.detail));
  check('verdict: 40 days against 14 clears an open alert (past the margin)', v(fc(series((x) => 60 + x))).verdict === 'ok');
  check('verdict: the margin: 16 days against 14 holds, 18 clears', A.forecastClearAfter(14) === 17.5 && A.forecastClearAfter(4) === 6
    && v({ ...soon, daysToFull: 16 }).verdict === 'hold' && v({ ...soon, daysToFull: 18 }).verdict === 'ok');
  check('verdict: a low-confidence forecast inside the line holds, never raises', v({ ...soon, confidence: 'low' }).verdict === 'hold');
  const cleaned = v(fc(series((x) => (x < -1 ? 90 + 0.8 * (x + 1) : 60 + 0.8 * (x + 1)))));
  check('verdict: a clean-up clears, and says so', cleaned.verdict === 'ok' && /space was freed/.test(cleaned.note), j(cleaned));
  check('verdict: flat and decreasing clear', v(fc(series(() => 60))).verdict === 'ok' && v(fc(series((x) => 60 - 0.5 * x))).verdict === 'ok');
  for (const reason of ['too_few_points', 'span_too_short', 'stale', 'uncertain']) {
    check(`verdict: no forecast for want of evidence (${reason}) holds: it neither raises nor clears`, v({ status: 'insufficient', reason, ratePerDay: null, windowDays: 14, points: 0, spanDays: 0, cleanupAt: null, lastAt: null, lastUsed: null }).verdict === 'hold');
  }
  check('verdict: FORECAST_ALERT_DAYS is 1–180, default 14', j(A.FORECAST_ALERT_DAYS) === j({ min: 1, max: 180, def: 14 }));
}

// ── The kind ────────────────────────────────────────────────────────────────
{
  check('kind: DISK_FORECAST is the last monitor kind, after CREDENTIAL_ROTATION', E.MONITOR_KINDS.at(-1) === 'DISK_FORECAST' && E.MONITOR_KINDS.at(-2) === 'CREDENTIAL_ROTATION' && E.MONITOR_KINDS.length === 20);
  check('kind: opt-in — no RECOMMENDED monitor has it', !E.RECOMMENDED.some((r) => r.kind === 'DISK_FORECAST'));
  check('kind: its own set, exactly it; the rotation set unchanged', j([...E.FORECAST_KINDS]) === j(['DISK_FORECAST']) && j([...E.ROTATION_KINDS]) === j(['CREDENTIAL_ROTATION']));
  const def = E.parseParams('DISK_FORECAST', {});
  check('params: defaults 14 days over a 14-day window, every drive', def.ok && j(def.params) === j({ days: 14, windowDays: 14, drives: [], exceptDrives: [] }), j(def));
  check('params: days 1–180, integers', E.parseParams('DISK_FORECAST', { days: 1 }).ok && E.parseParams('DISK_FORECAST', { days: 180 }).ok
    && !E.parseParams('DISK_FORECAST', { days: 0 }).ok && !E.parseParams('DISK_FORECAST', { days: 181 }).ok && !E.parseParams('DISK_FORECAST', { days: 7.5 }).ok);
  check('params: windowDays is 7, 14 or 30 only', [7, 14, 30].every((w) => E.parseParams('DISK_FORECAST', { windowDays: w }).ok) && [1, 10, 31, 90].every((w) => !E.parseParams('DISK_FORECAST', { windowDays: w }).ok));
  check('params: drives are letters; nothing else is accepted', j(E.parseParams('DISK_FORECAST', { drives: ['d', 'E:'] }).params?.drives) === j(['D:', 'E:']) && !E.parseParams('DISK_FORECAST', { drives: ['/home'] }).ok && !E.parseParams('DISK_FORECAST', { notify: 'x@example.com' }).ok);
  check('params: RuleInput accepts the kind', E.RuleInput.safeParse({ scope: 'global', key: 'disk-forecast', kind: 'DISK_FORECAST', name: 'Disk forecast', params: { days: 14 } }).success);
  const rule = (params) => ({ id: 'r', scopeKey: 'global', key: 'disk-forecast', kind: 'DISK_FORECAST', enabled: true, severity: 'WARNING', params, name: 'Disk forecast' });
  const ep = { id: 'ep1', name: 'PC-1' };
  const vols = [
    { drive: 'C:', points: series((x) => 97 + 0.5 * x) },
    { drive: 'd:', points: series((x) => 60 + x) },
    { drive: '/home', points: series((x) => 97 + 0.5 * x) },
    { drive: 'E:', points: [] },
  ];
  const r = E.evaluateForecast(rule({}), ep, vols, new Date(NOW));
  check('evaluate: one verdict per drive letter, a Linux mount left out (as DRIVE_FREE)', r.verdict === 'drives' && j(r.drives.map((d) => d.drive)) === j(['C:', 'D:', 'E:']), j(r));
  check('evaluate: one alert key per drive (driveKeyOf)', r.drives[0].dedupKey === 'disk-forecast:ep1:C' && r.drives[1].dedupKey === 'disk-forecast:ep1:D');
  check('evaluate: C: breaches, D: is clear, E: (no history) holds', r.drives[0].v.verdict === 'breach' && r.drives[1].v.verdict === 'ok' && r.drives[2].v.verdict === 'hold', j(r.drives.map((d) => d.v.verdict)));
  const ex = E.evaluateForecast(rule({ exceptDrives: ['C'] }), ep, vols, new Date(NOW));
  check('evaluate: exceptDrives leaves a drive out', ex.drives.every((d) => d.drive !== 'C:'));
  const only = E.evaluateForecast(rule({ drives: ['D'], days: 60 }), ep, vols, new Date(NOW));
  check('evaluate: drives narrows; days is the line (40 days against 60 breaches)', only.drives.length === 1 && only.drives[0].v.verdict === 'breach', j(only));
  check('evaluate: invalid params skip, never raise', E.evaluateForecast(rule({ days: 0 }), ep, vols, new Date(NOW)).verdict === 'skip');
  check('evaluate: another kind skips', E.evaluateForecast({ ...rule({}), kind: 'DRIVE_FREE' }, ep, vols, new Date(NOW)).verdict === 'skip');
}

// ── Where it is wired ───────────────────────────────────────────────────────
{
  const svc = readFileSync(join(here, '..', 'src', 'monitoring', 'monitoring.service.ts'), 'utf8');
  const body = svc.slice(svc.indexOf('private async evaluateForecastRules'), svc.indexOf('0.55: drive space, uptime'));
  check('service: forecast work is gathered per computer and evaluated on its own cadence', /FORECAST_KINDS\.has\(r\.kind\)/.test(svc) && /now\.getTime\(\) - this\.forecastAt >= forecastEveryMs\(\)/.test(svc));
  check('service: a forecast monitor\'s per-drive alerts stay valid while it applies', /FORECAST_KINDS\.has\(r\.kind\)\) validPrefixes\.add\(drivePrefixOf\(r\.key, ep\.id\)\)/.test(svc));
  check('service: it reads the volume history and writes nothing but alerts', /endpointDiskSample\.findMany/.test(body) && !/endpointDiskSample\.(create|update|upsert|delete)/.test(body) && !/endpointInventory\.(create|update|upsert|delete)/.test(body));
  check('service: a breach goes through raise (policies, maintenance, quality rules, tickets), a clear through resolveOpen', /this\.raise\(ep, r, d\.v\.title, d\.v\.detail, now, false, d\.dedupKey\)/.test(body) && /this\.resolveOpen\(d\.dedupKey, null, d\.v\.note, now\)/.test(body));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0184_disk_forecast', 'migration.sql'), 'utf8');
  check('0184: adds the enum value, creates no monitor and no column', /ALTER TYPE "MonitorKind" ADD VALUE IF NOT EXISTS 'DISK_FORECAST';/.test(sql) && !/INSERT INTO|ADD COLUMN|CREATE TABLE/i.test(sql.replace(/^--.*$/gm, '')));
  const kinds = /"MonitorTicketPolicy_kinds" CHECK \(\s*"kinds" IS NULL OR "kinds" <@ ARRAY\[([^\]]*)\]/.exec(sql)?.[1];
  check('0184: the automatic-ticket kinds CHECK is MONITOR_KINDS, in order', kinds && j(kinds.split(',').map((x) => x.trim().replace(/'/g, ''))) === j(E.MONITOR_KINDS), kinds);
}

if (failures.length) {
  console.error(`unit-disk-forecast: ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`unit-disk-forecast: ${passed} passed`);
