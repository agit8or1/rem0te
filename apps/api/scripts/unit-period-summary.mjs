#!/usr/bin/env node
/**
 * 0.284 (§291; rep.patch-compliance-history, rep.availability-history,
 * rep.period-summary): the pure rules behind the period histories and the
 * period summary, against dist (reports/period-history.js,
 * reports/period-summary.js). No database.
 *
 *   cd apps/api && npx nest build && node scripts/unit-period-summary.mjs
 *
 * The rules that matter: unknown is never compliant, an unobserved minute is
 * never online, a day nobody observed is unknown and never 100%, completeness
 * is never over 100, and a figure the reader may not see carries no number.
 */
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const h = require(join(here, '..', 'dist', 'reports', 'period-history.js'));
const s = require(join(here, '..', 'dist', 'reports', 'period-summary.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const H = 3_600_000, D = 24 * H;
const NOW = new Date(Date.UTC(2026, 11, 20, 12, 0, 0));
const ago = (ms) => new Date(NOW.getTime() - ms);
const winInv = (o = {}) => ({ patchPosture: null, patchScannedAt: null, pendingUpdates: [], rebootRequired: false, updatesCheckedAt: ago(2 * H), lastBootAt: null, ...o });
const win = (inv) => h.patchDayOf({ platform: 'Windows 11 Pro', isOnline: true, lastSeenAt: NOW, windows: inv, linux: null }, NOW);
const lin = (linux) => h.patchDayOf({ platform: 'Linux (Ubuntu 24.04)', isOnline: true, lastSeenAt: NOW, windows: null, linux }, NOW);
const facts = (o = {}) => ({ source: 'worker_signed', scannedAt: ago(H), securityCoverage: 'full', refreshAt: ago(H), refreshOk: true, rebootRequired: false, restartServices: [], scanOk: true, errors: [], ...o });

// ── Patch compliance: one word a day ───────────────────────────────────────
{
  const ok = win(winInv());
  check('Windows: a fresh scan with nothing pending is compliant, with no security updates pending', ok.state === 'compliant' && ok.detail === 'up_to_date' && ok.pendingSecurity === 0 && ok.pendingCount === 0 && ok.scanAt, JSON.stringify(ok));
  const pend = win(winInv({ pendingUpdates: [{ title: '2026-12 Cumulative Update', kb: 'KB5050001', severity: 'Critical' }, { title: 'Defender definitions', kb: null, severity: 'Moderate' }] }));
  check('Windows: anything pending is not compliant (the dashboard\'s definition); security updates counted from severity', pend.state === 'not_compliant' && pend.pendingCount === 2 && pend.pendingSecurity === 1, JSON.stringify(pend));
  const unsure = win(winInv({ pendingUpdates: [{ title: 'Some update', kb: 'KB1', severity: null }] }));
  check('Windows: a pending update with no severity leaves the security count unknown (null), never 0', unsure.state === 'not_compliant' && unsure.pendingSecurity === null, JSON.stringify(unsure));
  const stale = win(winInv({ updatesCheckedAt: ago(40 * H) }));
  check('Windows: a stale scan is unknown, never compliant', stale.state === 'unknown' && stale.detail === 'stale_scan' && stale.pendingSecurity === null, JSON.stringify(stale));
  const none = win(null);
  check('Windows: no scan at all is unknown, with no counts', none.state === 'unknown' && none.detail === 'no_scan' && none.pendingCount === null && none.scanAt === null, JSON.stringify(none));
  check('Windows: no inventory row and no scan time is unknown', win(winInv({ updatesCheckedAt: null })).state === 'unknown');
  const mac = h.patchDayOf({ platform: 'macOS 15', isOnline: true, lastSeenAt: NOW, windows: winInv(), linux: null }, NOW);
  check('macOS: no patch evidence is collected, so unknown (unsupported), never compliant', mac.state === 'unknown' && mac.detail === 'unsupported', JSON.stringify(mac));
  check('no platform: unknown', h.patchDayOf({ platform: null, isOnline: false, lastSeenAt: null, windows: null, linux: null }, NOW).state === 'unknown');

  const lok = lin({ facts: facts(), total: 3, security: 0, unknownSecurity: 0 });
  check('Linux: a full signed scan with no security updates pending is compliant', lok.state === 'compliant' && lok.pendingSecurity === 0 && lok.pendingCount === 3 && lok.source === 'linux_scan', JSON.stringify(lok));
  const lsec = lin({ facts: facts(), total: 3, security: 2, unknownSecurity: 0 });
  check('Linux: security updates pending is not compliant, counted', lsec.state === 'not_compliant' && lsec.detail === 'security_pending' && lsec.pendingSecurity === 2, JSON.stringify(lsec));
  const lunk = lin({ facts: facts(), total: 3, security: 0, unknownSecurity: 1 });
  check('Linux: an update of unknown security is unknown, never compliant, and the security count is null', lunk.state === 'unknown' && lunk.pendingSecurity === null, JSON.stringify(lunk));
  check('Linux: a read-only (unsigned) scan is unknown', lin({ facts: facts({ source: 'readonly' }), total: 0, security: 0, unknownSecurity: 0 }).state === 'unknown');
  check('Linux: a stale scan is unknown', lin({ facts: facts({ scannedAt: ago(30 * H) }), total: 0, security: 0, unknownSecurity: 0 }).state === 'unknown');
  check('Linux: no scan is unknown with no counts', (() => { const x = lin(null); return x.state === 'unknown' && x.pendingCount === null && x.source === 'none'; })());
  check('Linux: a restart needed is not compliant', lin({ facts: facts({ rebootRequired: true }), total: 0, security: 0, unknownSecurity: 0 }).state === 'not_compliant');
  // The invariant the 0231 CHECK holds: compliant only with a scan and no security updates pending.
  const all = [ok, pend, unsure, stale, none, mac, lok, lsec, lunk];
  check('every compliant day has a scan and zero security updates pending (0231 CHECK)', all.filter((x) => x.state === 'compliant').every((x) => x.scanAt && x.pendingSecurity === 0));
  check('states are only the three words', all.every((x) => h.PATCH_DAY_STATES.includes(x.state)));
}

// ── Patch compliance over a period ─────────────────────────────────────────
{
  const t = h.patchComplianceOf([{ state: 'compliant', n: 6 }, { state: 'not_compliant', n: 2 }, { state: 'unknown', n: 2 }], 20);
  check('device-days: missing days are counted apart as unobserved', t.compliant === 6 && t.notCompliant === 2 && t.unknown === 2 && t.missing === 10 && t.deviceDays === 20, JSON.stringify(t));
  check('compliance is a share of known days only (6 of 8 = 75%), never of all days', t.compliancePercentOfKnown === 75, JSON.stringify(t));
  check('completeness is known days over all days (8 of 20 = 40%)', t.completenessPercent === 40);
  const empty = h.patchComplianceOf([], 10);
  check('a period with no rows is 0% complete and has no compliance figure (null), never 100%', empty.compliancePercentOfKnown === null && empty.completenessPercent === 0 && empty.missing === 10, JSON.stringify(empty));
  const unk = h.patchComplianceOf([{ state: 'unknown', n: 5 }], 5);
  check('only unknown days: no compliance figure, 0% complete', unk.compliancePercentOfKnown === null && unk.completenessPercent === 0);
  check('ungrouped rows count one each', h.patchComplianceOf([{ state: 'compliant' }, { state: 'compliant' }], 2).compliant === 2);
}

// ── Availability over a period ─────────────────────────────────────────────
{
  const day = { onlineMinutes: 1000, agentSilentMinutes: 100, offlineMinutes: 340, coverageMinutes: 1440 };
  const a = h.availabilityOf([day], 2 * 1440);
  check('one observed day of two: the other day is unobserved, not online', a.observed === 1440 && a.unobserved === 1440 && a.online === 1000, JSON.stringify(a));
  check('the online percentage is of observed minutes only', a.onlinePercentOfObserved === Math.round((1000 / 1440) * 1000) / 10);
  check('completeness is observed over expected (50%)', a.completenessPercent === 50);
  const none = h.availabilityOf([], 7 * 1440);
  check('nothing observed: no percentage (null) and 0% complete, never 100% available', none.onlinePercentOfObserved === null && none.completenessPercent === 0 && none.unobserved === 7 * 1440, JSON.stringify(none));
  const over = h.availabilityOf([day, day], 1440);
  check('observed beyond expected (a device archived since) never makes completeness pass 100', over.completenessPercent === 100 && over.unobserved === 0, JSON.stringify(over));
  check('a day holds at most 1,440 minutes; repeat observations within 45 s are one minute', h.DAY_MINUTES === 1440 && h.AVAILABILITY_MIN_GAP_MS === 45_000 && h.AVAILABILITY_MIN_GAP_MS < 60_000);
}

// ── Periods ────────────────────────────────────────────────────────────────
{
  const now = NOW.getTime();
  const def = s.parsePeriod({}, now);
  check('no period asked: the last 30 whole days before today', def.days === 30 && def.to.toISOString() === '2026-12-20T00:00:00.000Z' && def.from.toISOString() === '2026-11-20T00:00:00.000Z', JSON.stringify(def));
  const p = s.parsePeriod({ from: '2026-12-01', to: '2026-12-07' }, now);
  check('from and to are whole UTC days, both included', p.days === 7 && p.from.toISOString() === '2026-12-01T00:00:00.000Z' && p.to.toISOString() === '2026-12-08T00:00:00.000Z', JSON.stringify(p));
  const cut = s.parsePeriod({ from: '2026-12-15', to: '2027-01-31' }, now);
  check('a period that ends after today is cut at today', cut.to.toISOString() === '2026-12-21T00:00:00.000Z' && cut.days === 6, JSON.stringify(cut));
  check('backwards is refused', 'error' in s.parsePeriod({ from: '2026-12-07', to: '2026-12-01' }, now));
  check('a future from is refused', 'error' in s.parsePeriod({ from: '2027-01-01', to: '2027-01-02' }, now));
  check('a malformed or impossible date is refused', 'error' in s.parsePeriod({ from: '2026-02-30', to: '2026-03-01' }, now) && 'error' in s.parsePeriod({ from: '1 Dec', to: '2026-12-02' }, now) && 'error' in s.parsePeriod({ from: '2026-12-01' }, now));
  check('more than 400 days is refused (the history is kept 400)', 'error' in s.parsePeriod({ from: '2025-01-01', to: '2026-12-01' }, now) && !('error' in s.parsePeriod({ from: '2025-11-16', to: '2026-12-20' }, now)));
  check('daysOf lists every day', JSON.stringify(s.daysOf(p)) === JSON.stringify(['2026-12-01', '2026-12-02', '2026-12-03', '2026-12-04', '2026-12-05', '2026-12-06', '2026-12-07']));
  const e1 = s.expectedFor(p, new Date('2025-01-01T00:00:00Z'), now);
  check('a computer enrolled before the period is expected for all of it', e1.minutes === 7 * 1440 && e1.days === 7, JSON.stringify(e1));
  const e2 = s.expectedFor(p, new Date('2026-12-06T12:00:00Z'), now);
  check('enrolled during the period: from its enrolment (1.5 days, 2 day rows)', e2.minutes === 2160 && e2.days === 2, JSON.stringify(e2));
  check('enrolled after the period: expected for none of it', s.expectedFor(p, new Date('2026-12-09T00:00:00Z'), now).minutes === 0);
  // 0.305 (rep.period-summary-retired): a retired computer is expected only up to its retirement.
  const r1 = s.expectedFor(p, new Date('2025-01-01T00:00:00Z'), now, new Date('2026-12-03T12:00:00Z'));
  check('retired during the period: expected up to its retirement (2.5 days, 3 day rows)', r1.minutes === 3600 && r1.days === 3, JSON.stringify(r1));
  check('retired before the period: expected for none of it', s.expectedFor(p, new Date('2025-01-01T00:00:00Z'), now, new Date('2026-11-30T00:00:00Z')).minutes === 0);
  const r2 = s.expectedFor(p, new Date('2025-01-01T00:00:00Z'), now, new Date('2026-12-15T00:00:00Z'));
  check('retired after the period: expected for all of it', r2.minutes === 7 * 1440 && r2.days === 7, JSON.stringify(r2));
  check('retired at exactly the period start: none of it', s.expectedFor(p, new Date('2025-01-01T00:00:00Z'), now, new Date('2026-12-01T00:00:00Z')).days === 0);
  check('no retirement (null) is the same as before', JSON.stringify(s.expectedFor(p, new Date('2025-01-01T00:00:00Z'), now, null)) === JSON.stringify(e1));
  const today = s.parsePeriod({ from: '2026-12-20', to: '2026-12-20' }, now);
  check('today is expected only up to now', s.expectedFor(today, new Date('2025-01-01T00:00:00Z'), now).minutes === 720);
}

// ── Figures ────────────────────────────────────────────────────────────────
{
  const f = s.figure('staleness_sweep', NOW, 150, 3.4, { online: 10, agent_silent: 0, gone: null, bad: NaN });
  check('a figure has P32\'s five fields', ['source', 'observed_at', 'completeness_percent', 'unknown', 'values'].every((k) => k in f) && f.observed_at === NOW.toISOString());
  check('completeness is clamped to 100 and floored', f.completeness_percent === 100 && s.figure('x', null, 99.9, 0, {}).completeness_percent === 99);
  check('a value that is not known is left out, never 0', !('gone' in f.values) && !('bad' in f.values) && f.values.agent_silent === 0);
  check('unknown is a whole count', f.unknown === 3);
  let threw = false; try { s.figure('Bad Source', null, 0, 0, {}); } catch { threw = true; }
  check('a source outside P32\'s shape is refused', threw);
  threw = false; try { s.figure('x', null, 0, 0, { 'Not A Key': 1 }); } catch { threw = true; }
  check('a value key outside P32\'s shape is refused', threw);
  const n = s.notIncluded('monitor_alerts', 'Needs the monitoring:alerts permission.');
  check('a figure the reader may not see has no number at all, and says why', n.included === false && Object.keys(n.values).length === 0 && n.note.includes('monitoring:alerts'));
  check('the twelve figures are P32\'s, by name', s.FIGURE_KEYS.length === 12 && s.FIGURE_KEYS.includes('availability_minutes') && s.FIGURE_KEYS.includes('patch_compliance') && s.FIGURE_KEYS.includes('monitoring_coverage'));
  check('pct: nothing expected is complete; never over 100', s.pct(0, 0) === 100 && s.pct(5, 4) === 100 && s.pct(1, 3) === 33);
  check('keyOf makes a closed key', s.keyOf('OFFLINE') === 'offline' && s.keyOf('Disk Free%') === 'disk_free_');
  check('the definition says unobserved is never online and unknown never compliant', /never online/.test(s.PERIOD_SUMMARY_DEFINITION) && /never compliant/.test(s.PERIOD_SUMMARY_DEFINITION));
}

console.log(`unit-period-summary: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const x of failures) console.log(`  ✗ ${x}`); process.exit(1); }
