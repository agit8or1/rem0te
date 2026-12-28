#!/usr/bin/env node
// Tests for Linux maintenance schedules (0.260, §262, pm.linux-schedule-*),
// run against dist:
//
//   node apps/api/scripts/unit-linux-maintenance.mjs
//
// The pure calculator in src/linux-maintenance/schedule.ts, with time travel
// (every "now" is passed in): America/New_York across both 2027 DST changes
// (a start in the skipped hour opens at the first valid instant after it, a
// repeated hour runs once, a window wholly inside the gap does not happen),
// Europe/London's, a window across midnight, the Nth, fifth and last weekday
// (months with only four of that weekday), excluded weekdays, a blackout
// over a window, a missed window never run late (a scan only, on return),
// reboot never on unknown, jitter inside the window from crypto.randomInt,
// bounded retries inside the window, concurrency limits, the zone order,
// assignment inheritance, override and exclusion, and the owner's template's
// next instants from a fixed "now". No database, no portal, no network.

import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const S = require(join(here, '..', 'dist', 'linux-maintenance', 'schedule.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const iso = (d) => (d ? d.toISOString() : null);
const Z = (s) => new Date(s);
const NY = 'America/New_York', LDN = 'Europe/London', CHI = 'America/Chicago';
const sched = (over = {}) => ({
  schema: 'rem0te-linux-maintenance/1', timezone: null, scan: null, download: null, install: null, reboot: null,
  excludedWeekdays: [], deadlineDays: null, retry: { maxAttempts: 2, backoffMinutes: 15 }, jitterMinutes: 0,
  maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: null, ...over,
});
const daily = (start, end) => ({ kind: 'daily', start, end });

// ── The schedule's shape ────────────────────────────────────────────────────
{
  const T = S.LINUX_SCHEDULE_TEMPLATES[0];
  check('the owner\'s template parses as a schedule', S.LinuxSchedule.safeParse(T.schedule).success);
  check('a schedule with an unknown kind is refused', !S.LinuxSchedule.safeParse(sched({ install: { kind: 'hourly', start: '01:00', end: '02:00' } })).success);
  check('an empty window (start = end) is refused', !S.LinuxSchedule.safeParse(sched({ install: daily('02:00', '02:00') })).success);
  check('a zone this runtime does not know is refused', !S.LinuxSchedule.safeParse(sched({ timezone: 'Not/AZone' })).success);
  check('every weekday excluded is refused', !S.LinuxSchedule.safeParse(sched({ excludedWeekdays: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'] })).success);
  check('an extra field is refused (strict)', !S.LinuxSchedule.safeParse({ ...sched(), catchUp: true }).success);
  check('a one-time window on a date that does not exist is refused', !S.LinuxSchedule.safeParse(sched({ install: { kind: 'once', date: '2027-02-29', start: '01:00', end: '02:00' } })).success);
  check('bandwidth is bounded 0..1000000', S.LinuxSchedule.safeParse(sched({ bandwidthKBps: 0 })).success && !S.LinuxSchedule.safeParse(sched({ bandwidthKBps: 1_000_001 })).success);
  check('an unreadable stored schedule reads as null (schedules nothing)', S.readSchedule({ schema: 'rem0te-linux-maintenance/1' }) === null);
}

// ── DST: America/New_York, 2027 ─────────────────────────────────────────────
{
  // Spring forward: Sunday 14 March 2027, 02:00 EST → 03:00 EDT.
  check('NY spring: 02:30 does not exist and opens at the first valid instant after it, 03:00 EDT (07:00Z)', iso(S.wallToInstant({ y: 2027, m: 3, d: 14 }, 2, 30, NY)) === '2027-03-14T07:00:00.000Z');
  const sp = S.occurrenceOn({ y: 2027, m: 3, d: 14 }, daily('02:30', '04:00'), NY);
  check('NY spring: a 02:30–04:00 window that night runs 03:00–04:00 EDT', iso(sp?.start) === '2027-03-14T07:00:00.000Z' && iso(sp?.end) === '2027-03-14T08:00:00.000Z', JSON.stringify(sp));
  const before = S.occurrenceOn({ y: 2027, m: 3, d: 13 }, daily('02:30', '04:00'), NY), after = S.occurrenceOn({ y: 2027, m: 3, d: 15 }, daily('02:30', '04:00'), NY);
  check('NY spring: the night before is EST (07:30Z), the night after EDT (06:30Z)', iso(before?.start) === '2027-03-13T07:30:00.000Z' && iso(after?.start) === '2027-03-15T06:30:00.000Z');
  const gone = S.occurrencesFrom(Z('2027-03-13T12:00:00Z'), daily('02:10', '02:40'), NY, 1);
  check('NY spring: a window wholly inside the skipped hour does not happen that night (next: 15 March, 02:10 EDT)', iso(gone[0]?.start) === '2027-03-15T06:10:00.000Z', JSON.stringify(gone));
  // Fall back: Sunday 7 November 2027, 02:00 EDT → 01:00 EST; 01:00–01:59 happens twice.
  const fb = S.occurrencesFrom(Z('2027-11-07T00:00:00Z'), daily('01:30', '02:30'), NY, 3).filter((o) => o.start < Z('2027-11-08T00:00:00Z'));
  check('NY fall: a 01:30 start in the repeated hour runs once, at the first 01:30 (EDT, 05:30Z)', fb.length === 1 && iso(fb[0].start) === '2027-11-07T05:30:00.000Z', JSON.stringify(fb));
  check('NY fall: its 02:30 end is EST (07:30Z): two real hours', iso(fb[0]?.end) === '2027-11-07T07:30:00.000Z');
  check('NY fall: 01:30 resolves to the earlier instant', iso(S.wallToInstant({ y: 2027, m: 11, d: 7 }, 1, 30, NY)) === '2027-11-07T05:30:00.000Z');
}

// ── DST: Europe/London, 2027 ────────────────────────────────────────────────
{
  // 28 March 2027: 01:00 GMT → 02:00 BST. 31 October 2027: 02:00 BST → 01:00 GMT.
  const s = S.occurrenceOn({ y: 2027, m: 3, d: 28 }, daily('01:30', '03:00'), LDN);
  check('London spring: 01:30 does not exist; opens 02:00 BST (01:00Z), ends 03:00 BST (02:00Z)', iso(s?.start) === '2027-03-28T01:00:00.000Z' && iso(s?.end) === '2027-03-28T02:00:00.000Z', JSON.stringify(s));
  const f = S.occurrenceOn({ y: 2027, m: 10, d: 31 }, daily('01:15', '01:45'), LDN);
  check('London autumn: 01:15–01:45 in the repeated hour runs once, on BST (00:15Z–00:45Z)', iso(f?.start) === '2027-10-31T00:15:00.000Z' && iso(f?.end) === '2027-10-31T00:45:00.000Z', JSON.stringify(f));
  const w = S.occurrenceOn({ y: 2027, m: 1, d: 5 }, daily('22:00', '23:00'), LDN);
  check('London winter: GMT is UTC', iso(w?.start) === '2027-01-05T22:00:00.000Z');
}

// ── Across midnight ─────────────────────────────────────────────────────────
{
  const sat = { kind: 'weekly', days: ['sat'], start: '22:00', end: '02:00' };
  const o = S.occurrenceOn({ y: 2027, m: 1, d: 9 }, sat, CHI);
  check('a Saturday 22:00–02:00 window ends on Sunday (Chicago, CST)', iso(o?.start) === '2027-01-10T04:00:00.000Z' && iso(o?.end) === '2027-01-10T08:00:00.000Z', JSON.stringify(o));
  const s = sched({ install: sat });
  const n = S.nextRun('install', s, CHI, [], Z('2027-01-10T06:00:00Z'));
  check('at Sunday 00:00 the Saturday window is still open (found from the day before)', n?.openNow === true && iso(n.occurrence.start) === '2027-01-10T04:00:00.000Z');
  check('a window across midnight is described as ending the next day', /ends the next day/.test(S.describeWindow(sat)));
}

// ── Nth, fifth and last weekday ─────────────────────────────────────────────
{
  check('second Tuesday of January 2027 is the 12th', S.nthWeekday(2027, 1, 'second', 'tue')?.d === 12);
  check('February 2027 has four Mondays: no fifth', S.nthWeekday(2027, 2, 'fifth', 'mon') === null);
  check('the last Monday of February 2027 is the fourth, the 22nd', S.nthWeekday(2027, 2, 'last', 'mon')?.d === 22 && S.nthWeekday(2027, 2, 'fourth', 'mon')?.d === 22);
  check('March 2027 has five Mondays: fifth and last are the 29th', S.nthWeekday(2027, 3, 'fifth', 'mon')?.d === 29 && S.nthWeekday(2027, 3, 'last', 'mon')?.d === 29);
  check('the last Friday of February 2027 is the 26th', S.nthWeekday(2027, 2, 'last', 'fri')?.d === 26);
  const fifth = S.occurrencesFrom(Z('2027-01-15T00:00:00Z'), { kind: 'monthly_weekday', week: 'fifth', weekday: 'mon', start: '22:00', end: '23:00' }, NY, 1);
  check('a fifth-Monday window skips January and February 2027 (four each) and opens on 29 March', iso(fifth[0]?.start) === '2027-03-30T02:00:00.000Z', JSON.stringify(fifth));
  const last = S.occurrencesFrom(Z('2027-02-01T00:00:00Z'), { kind: 'monthly_weekday', week: 'last', weekday: 'fri', start: '20:00', end: '22:00' }, NY, 2);
  check('a last-Friday window: 26 February then 26 March 2027', iso(last[0]?.start) === '2027-02-27T01:00:00.000Z' && iso(last[1]?.start) === '2027-03-27T00:00:00.000Z', JSON.stringify(last.map((x) => iso(x.start))));
  const md = S.occurrencesFrom(Z('2027-01-29T00:00:00Z'), { kind: 'monthly_day', day: 28, start: '01:00', end: '03:00' }, 'UTC', 2);
  check('a day-28 window opens every month, February included', iso(md[0]?.start) === '2027-02-28T01:00:00.000Z' && iso(md[1]?.start) === '2027-03-28T01:00:00.000Z');
  const once = S.occurrencesFrom(Z('2027-01-01T00:00:00Z'), { kind: 'once', date: '2027-06-05', start: '23:00', end: '01:00' }, NY, 3);
  check('a one-time window happens once, across midnight', once.length === 1 && iso(once[0].start) === '2027-06-06T03:00:00.000Z' && iso(once[0].end) === '2027-06-06T05:00:00.000Z');
  check('a one-time window in the past has no next run', S.nextRun('install', sched({ install: { kind: 'once', date: '2026-06-05', start: '23:00', end: '01:00' } }), NY, [], Z('2027-01-01T00:00:00Z')) === null);
}

// ── Excluded weekdays ───────────────────────────────────────────────────────
{
  const sun = { kind: 'weekly', days: ['sun'], start: '22:00', end: '02:00' };
  const s = sched({ install: sun, reboot: { kind: 'weekly', days: ['mon'], start: '01:00', end: '03:00' }, scan: { kind: 'weekly', days: ['mon'], start: '01:00', end: '03:00' }, excludedWeekdays: ['mon'] });
  const n = S.nextRun('install', s, NY, [], Z('2027-01-06T12:00:00Z'));
  check('Mondays excluded: a Sunday 22:00–02:00 install window stops at Monday 00:00', iso(n?.segment.start) === '2027-01-11T03:00:00.000Z' && iso(n?.segment.end) === '2027-01-11T05:00:00.000Z' && n.heldBy.some((h) => /Monday/.test(h)), JSON.stringify(n));
  check('Mondays excluded: a Monday-only reboot window never opens', S.nextRun('reboot', s, NY, [], Z('2027-01-06T12:00:00Z')) === null);
  check('Mondays excluded: a scan (not disruptive) still runs on Mondays', S.nextRun('scan', s, NY, [], Z('2027-01-06T12:00:00Z'))?.segment.start.toISOString() === '2027-01-11T06:00:00.000Z');
}

// ── Blackouts ───────────────────────────────────────────────────────────────
{
  const s = sched({ install: daily('22:00', '02:00'), scan: daily('22:00', '02:00') });
  const bo = [{ name: 'Year-end freeze', startsAt: Z('2027-01-10T23:00:00Z'), endsAt: Z('2027-01-11T01:00:00Z'), endedAt: null }];
  const a = S.nextRun('install', s, 'UTC', bo, Z('2027-01-10T12:00:00Z'));
  check('a blackout over the middle of a window: the first part runs, 22:00–23:00', iso(a?.segment.start) === '2027-01-10T22:00:00.000Z' && iso(a?.segment.end) === '2027-01-10T23:00:00.000Z' && a.heldBy.includes('blackout "Year-end freeze"'));
  const b = S.nextRun('install', s, 'UTC', bo, Z('2027-01-10T23:30:00Z'));
  check('inside the blackout: nothing is open; the next part is 01:00–02:00', b?.openNow === false && iso(b?.segment.start) === '2027-01-11T01:00:00.000Z');
  check('inside the blackout: openSegment is null (no install dispatched)', S.openSegment('install', s, 'UTC', bo, Z('2027-01-10T23:30:00Z')) === null);
  check('a blackout never holds a scan', S.openSegment('scan', s, 'UTC', bo, Z('2027-01-10T23:30:00Z')) !== null);
  const whole = [{ name: 'Freeze', startsAt: Z('2027-01-10T20:00:00Z'), endsAt: Z('2027-01-11T03:00:00Z'), endedAt: null }];
  const c = S.nextRun('install', s, 'UTC', whole, Z('2027-01-10T12:00:00Z'));
  check('a blackout over the whole window skips it: the next one is the night after', c?.skipped === 1 && iso(c?.segment.start) === '2027-01-11T22:00:00.000Z');
  const ended = [{ ...whole[0], endedAt: Z('2027-01-09T00:00:00Z') }];
  check('a blackout ended early holds nothing', iso(S.nextRun('install', s, 'UTC', ended, Z('2027-01-10T12:00:00Z'))?.segment.start) === '2027-01-10T22:00:00.000Z');
}

// ── Missed windows: never run late ──────────────────────────────────────────
{
  const s = sched({ install: daily('22:00', '23:00'), scan: daily('22:00', '23:00'), reboot: daily('23:00', '23:30') });
  const key = '2027-01-10T22:00:00.000Z';
  const waiting = { status: 'waiting', plannedAt: Z('2027-01-10T22:05:00Z'), nextAttemptAt: null, attempt: 0, windowKey: key };
  const inWin = Z('2027-01-10T22:30:00Z'), after = Z('2027-01-11T08:00:00Z');
  check('inside the window, offline: it waits', S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: inWin, online: false, current: waiting, previous: null }).kind === 'wait');
  check('inside the window, online, due: dispatched', S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: inWin, online: true, current: waiting, previous: null }).kind === 'dispatch');
  check('before its jittered start: it waits', S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: Z('2027-01-10T22:01:00Z'), online: true, current: waiting, previous: null }).kind === 'wait');
  const m = S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: after, online: true, current: null, previous: waiting });
  check('the window closed while it waited: recorded missed, not dispatched', m.kind === 'miss' && m.windowKey === key, JSON.stringify(m));
  const missed = { ...waiting, status: 'missed' };
  for (const ph of ['install', 'reboot']) {
    const st = S.step({ phase: ph, schedule: s, tz: 'UTC', blackouts: [], now: after, online: true, current: null, previous: missed, rebootRequired: true });
    check(`${ph}: back online after a missed window, outside a window: nothing runs`, st.kind === 'idle', JSON.stringify(st));
  }
  const sc = S.step({ phase: 'scan', schedule: s, tz: 'UTC', blackouts: [], now: after, online: true, current: null, previous: missed });
  check('scan: back online after a missed window: it scans now (changes nothing)', sc.kind === 'dispatch' && sc.catchUp === true);
  check('scan: still offline: it does not', S.step({ phase: 'scan', schedule: s, tz: 'UTC', blackouts: [], now: after, online: false, current: null, previous: missed }).kind === 'idle');
  const stale = S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: Z('2027-01-11T22:30:00Z'), online: true, current: { ...waiting, windowKey: '2027-01-11T22:00:00.000Z' }, previous: waiting });
  check('a run still waiting from last night while tonight\'s has its own: last night\'s is recorded missed first, never dispatched', stale.kind === 'miss' && stale.windowKey === key, JSON.stringify(stale));
  // Time travel across the next night: the next window is a new occurrence.
  const next = S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: Z('2027-01-11T22:10:00Z'), online: true, current: null, previous: missed });
  check('the next night\'s window: a new run is planned for it', next.kind === 'create' && next.windowKey === '2027-01-11T22:00:00.000Z');
  check('a run already dispatched in this window is not dispatched again', S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: inWin, online: true, current: { ...waiting, status: 'dispatched' }, previous: null }).kind === 'idle');
  // Reboot only when required, never on unknown.
  const rb = (rr) => S.step({ phase: 'reboot', schedule: s, tz: 'UTC', blackouts: [], now: Z('2027-01-10T23:10:00Z'), online: true, current: null, previous: null, rebootRequired: rr });
  check('reboot: unknown requirement: never', rb(null).kind === 'idle' && /not known/.test(rb(null).why));
  check('reboot: not required: never', rb(false).kind === 'idle');
  check('reboot: required, in its window: planned', rb(true).kind === 'create');
}

// ── Jitter ──────────────────────────────────────────────────────────────────
{
  const seg = { start: Z('2027-01-10T22:00:00Z'), end: Z('2027-01-11T00:00:00Z') };
  let inside = true, lo = Infinity, hi = -Infinity;
  for (let i = 0; i < 2000; i++) {
    const t = S.jitteredStart(seg, 240).getTime();
    lo = Math.min(lo, t); hi = Math.max(hi, t);
    if (t < seg.start.getTime() || t > seg.end.getTime() - S.MIN_RUN_MINUTES * 60_000) inside = false;
  }
  check('2000 random starts (crypto.randomInt) all fall inside the window, at least 15 minutes before its end', inside, `${new Date(lo).toISOString()}..${new Date(hi).toISOString()}`);
  check('they spread over the window', hi - lo > 60 * 60_000);
  check('the largest draw is exactly 15 minutes before the end', S.jitteredStart(seg, 240, (_a, b) => b - 1).toISOString() === '2027-01-10T23:45:00.000Z');
  check('jitter of 30 minutes stays within 30 minutes of the start', S.jitteredStart(seg, 30, (_a, b) => b - 1).toISOString() === '2027-01-10T22:30:00.000Z');
  check('a window shorter than 15 minutes starts at its start', S.jitteredStart({ start: seg.start, end: new Date(seg.start.getTime() + 10 * 60_000) }, 240).getTime() === seg.start.getTime());
  const s = sched({ install: daily('22:00', '00:00'), jitterMinutes: 60 });
  const c = S.step({ phase: 'install', schedule: s, tz: 'UTC', blackouts: [], now: Z('2027-01-10T22:00:30Z'), online: true, current: null, previous: null });
  check('a new run\'s planned start is inside the window', c.kind === 'create' && c.plannedAt >= seg.start && c.plannedAt < seg.end);
}

// ── Retry ───────────────────────────────────────────────────────────────────
{
  const seg = { start: Z('2027-01-10T22:00:00Z'), end: Z('2027-01-11T02:00:00Z') };
  const r = { maxAttempts: 2, backoffMinutes: 15 };
  const a1 = S.mayRetry(1, r, Z('2027-01-10T22:10:00Z'), seg), a2 = S.mayRetry(2, r, Z('2027-01-10T22:30:00Z'), seg), a3 = S.mayRetry(3, r, Z('2027-01-10T23:00:00Z'), seg);
  check('retry 1 after 15 minutes, retry 2 after 30 (backoff doubles)', a1.ok && iso(a1.at) === '2027-01-10T22:25:00.000Z' && a2.ok && iso(a2.at) === '2027-01-10T23:00:00.000Z');
  check('no third attempt beyond the policy\'s two retries', !a3.ok && /allows 2 retries/.test(a3.why));
  const late = S.mayRetry(1, r, Z('2027-01-11T01:40:00Z'), seg);
  check('a retry that would fall outside the window is not scheduled', !late.ok && /outside the window/.test(late.why));
  check('backoff is capped at a day', S.retryAt(Z('2027-01-01T00:00:00Z'), 5, 240).toISOString() === '2027-01-02T00:00:00.000Z');
}

// ── Concurrency ─────────────────────────────────────────────────────────────
{
  const at = (m) => new Date(Z('2027-01-10T22:00:00Z').getTime() + m * 60_000);
  const w = [
    { endpointId: 'e1', siteId: 'A', plannedAt: at(5) }, { endpointId: 'e2', siteId: 'A', plannedAt: at(1) }, { endpointId: 'e3', siteId: 'B', plannedAt: at(3) },
    { endpointId: 'e4', siteId: null, plannedAt: at(2) }, { endpointId: 'e5', siteId: 'A', plannedAt: at(4) },
  ];
  const a = S.admit(w, { maxConcurrent: 3, maxConcurrentPerSite: null }, { policy: 1, bySite: new Map() });
  check('policy limit 3 with 1 running: two start, oldest planned first', a.start.map((x) => x.endpointId).join() === 'e2,e4' && a.wait.length === 3);
  const b = S.admit(w, { maxConcurrent: null, maxConcurrentPerSite: 1 }, { policy: 0, bySite: new Map([['B', 1]]) });
  check('site limit 1: one per site, a site already running waits, a device with no site is not site-limited', b.start.map((x) => x.endpointId).sort().join() === 'e2,e4' && b.wait.some((x) => x.item.endpointId === 'e3' && /at this site/.test(x.why)));
  const c = S.admit(w, { maxConcurrent: null, maxConcurrentPerSite: null }, { policy: 9, bySite: new Map() });
  check('no limits: every waiting install starts', c.start.length === 5);
  // 0.301 (pm.linux-schedule-site-concurrency): two policies at one site are limited together.
  const p1 = [{ endpointId: 'x1', siteId: 'A', plannedAt: at(1) }, { endpointId: 'x2', siteId: 'B', plannedAt: at(6) }];
  const p2 = [{ endpointId: 'y1', siteId: 'A', plannedAt: at(2) }, { endpointId: 'y2', siteId: 'C', plannedAt: at(3) }];
  const lim1 = { maxConcurrent: null, maxConcurrentPerSite: 1 };
  const x = S.admitAcrossPolicies([{ policyId: 'p2', limits: lim1, waiting: p2, inFlight: 0 }, { policyId: 'p1', limits: lim1, waiting: p1, inFlight: 0 }], new Map());
  check('across policies: site A takes one install whichever policy asks (the oldest planned policy first), the other waits, saying every policy',
    x.start.map((i) => i.endpointId).sort().join() === 'x1,x2,y2' && x.wait.length === 1 && x.wait[0].item.endpointId === 'y1' && /at this site, under every policy/.test(x.wait[0].why), JSON.stringify(x));
  const y = S.admitAcrossPolicies([{ policyId: 'p1', limits: lim1, waiting: p1, inFlight: 0 }, { policyId: 'p2', limits: { maxConcurrent: null, maxConcurrentPerSite: 2 }, waiting: p2, inFlight: 0 }], new Map([['A', 1]]));
  check('an install another policy already runs at a site counts: limit 1 waits, limit 2 starts one more', y.wait.some((w) => w.item.endpointId === 'x1') && y.start.some((i) => i.endpointId === 'y1'), JSON.stringify(y));
  const z = S.admitAcrossPolicies([{ policyId: 'p1', limits: { maxConcurrent: 1, maxConcurrentPerSite: null }, waiting: p1, inFlight: 0 }], new Map());
  check('each policy\'s own limit still applies', z.start.length === 1 && z.start[0].endpointId === 'x1');
  const n = S.admitAcrossPolicies([{ policyId: 'p1', limits: { maxConcurrent: null, maxConcurrentPerSite: null }, waiting: p1, inFlight: 0 }, { policyId: 'p2', limits: lim1, waiting: p2, inFlight: 0 }], new Map());
  check('a policy with no site limit is not held, but its installs count against one that has a limit', n.start.some((i) => i.endpointId === 'x1') && n.wait.some((w) => w.item.endpointId === 'y1'), JSON.stringify(n));
}

// ── Zones ───────────────────────────────────────────────────────────────────
{
  check('the policy\'s zone overrides the site\'s and the customer\'s', S.zoneFor({ policy: 'Europe/London', site: CHI, customer: NY })?.source === 'policy');
  check('no policy zone: the site\'s', S.zoneFor({ policy: null, site: CHI, customer: NY })?.tz === CHI);
  const z = S.zoneFor({ policy: null, site: 'Mars/Olympus', customer: NY });
  check('a site zone this server does not know is ignored, said, and the customer\'s used', z?.tz === NY && z.ignored.length === 1);
  check('no zone anywhere: nothing is scheduled', S.zoneFor({ policy: null, site: null, customer: null }) === null);
}

// ── Assignment: inheritance, override, exclusion ────────────────────────────
{
  const A = (id, targetKind, targetId, mode, policyId, priority = null) => ({ id, targetKind, targetId, mode, policyId, priority });
  const dev = { id: 'ep1', customerId: 'c1', siteId: 's1', groupIds: new Set(['g1', 'g2']), tags: new Set(['db']) };
  const cust = A('a1', 'customer', 'c1', 'assign', 'P-customer');
  check('only the customer\'s: inherited', S.effectiveAssignment(dev, [cust]).policyId === 'P-customer');
  const site = A('a2', 'site', 's1', 'assign', 'P-site');
  const e2 = S.effectiveAssignment(dev, [cust, site]);
  check('the site\'s overrides the customer\'s, and says why', e2.policyId === 'P-site' && /more specific/.test(e2.ranked[1].why));
  const tag = A('a3', 'tag', 'db', 'assign', 'P-tag', 1);
  check('a tag overrides the site', S.effectiveAssignment(dev, [cust, site, tag]).policyId === 'P-tag');
  const g2 = A('a4', 'group', 'g2', 'assign', 'P-g2', 2), g1 = A('a5', 'group', 'g1', 'assign', 'P-g1', 1);
  const e4 = S.effectiveAssignment(dev, [cust, site, tag, g2, g1]);
  check('a group overrides a tag; between groups priority 1 wins', e4.policyId === 'P-g1' && /Priority 1 comes before priority 2/.test(e4.ranked[1].why));
  const ex = A('a6', 'group', 'g1', 'exclude', null, 1);
  const e5 = S.effectiveAssignment(dev, [cust, ex]);
  check('an excluded group: excluded, nothing scheduled', e5.excluded && e5.policyId === null);
  const own = A('a7', 'endpoint', 'ep1', 'assign', 'P-own');
  check('the device\'s own assignment overrides its group\'s exclusion', S.effectiveAssignment(dev, [cust, ex, own]).policyId === 'P-own');
  const ownEx = A('a8', 'endpoint', 'ep1', 'exclude', null);
  check('the device excluded on its own is never patched by its customer\'s policy', S.effectiveAssignment(dev, [cust, site, ownEx]).excluded);
  check('another site\'s, group\'s or customer\'s assignment never applies', S.effectiveAssignment(dev, [A('x1', 'site', 's2', 'assign', 'P'), A('x2', 'group', 'g9', 'assign', 'P', 3), A('x3', 'customer', 'c2', 'assign', 'P')]).policyId === null);
  check('a target kind this release does not know never applies', S.effectiveAssignment(dev, [A('x4', 'rack', 'c1', 'assign', 'P')]).policyId === null);
  // 0.306 (pm.linux-schedule-proxmox-targets): cluster, node and container take ranks 5 to 7.
  check('cluster, node and container rank 5 to 7, between group and endpoint', S.TARGET_RANK.group === 4 && S.TARGET_RANK.cluster === 5 && S.TARGET_RANK.node === 6 && S.TARGET_RANK.container === 7 && S.TARGET_RANK.endpoint === 8
    && S.TARGET_KINDS.join() === 'customer,site,tag,group,cluster,node,container,endpoint');
  check('a device that is no Proxmox VE guest: a cluster, node or container assignment never applies', S.effectiveAssignment(dev, [A('p1', 'cluster', 'k1', 'assign', 'P'), A('p2', 'node', 'n1', 'assign', 'P'), A('p3', 'container', 'g1', 'assign', 'P')]).policyId === null);
  const ct = { ...dev, pve: { clusterId: 'k1', nodeId: 'n1', containerId: 'g1' } };
  const kA = A('p1', 'cluster', 'k1', 'assign', 'P-cluster'), nA = A('p2', 'node', 'n1', 'assign', 'P-node'), cA = A('p3', 'container', 'g1', 'assign', 'P-ct');
  check('a container in the cluster: the cluster\'s overrides its group\'s', S.effectiveAssignment(ct, [cust, g1, kA]).policyId === 'P-cluster');
  const e6 = S.effectiveAssignment(ct, [cust, g1, kA, nA]);
  check('its node\'s overrides its cluster\'s, and says why', e6.policyId === 'P-node' && /A node assignment is more specific than a cluster one/.test(e6.ranked[1].why), JSON.stringify(e6.ranked));
  check('the container\'s own overrides its node\'s', S.effectiveAssignment(ct, [kA, nA, cA]).policyId === 'P-ct');
  check('the device\'s own overrides the container\'s', S.effectiveAssignment(ct, [cA, own]).policyId === 'P-own');
  check('a container excluded on its own is not scheduled by its cluster\'s policy', S.effectiveAssignment(ct, [kA, A('p4', 'container', 'g1', 'exclude', null)]).excluded);
  check('another cluster\'s, node\'s or container\'s assignment never applies', S.effectiveAssignment(ct, [A('q1', 'cluster', 'k2', 'assign', 'P'), A('q2', 'node', 'n2', 'assign', 'P'), A('q3', 'container', 'g2', 'assign', 'P')]).policyId === null);
  const vm = { ...dev, pve: { clusterId: 'k1', nodeId: null, containerId: null } };
  check('a VM (no container id) on a node the discovery has no row for: its cluster\'s only', S.effectiveAssignment(vm, [kA, nA, cA]).policyId === 'P-cluster');
}

// ── 0.306: which Proxmox VE guest each device is (pve-targets.ts) ─────────────
{
  const P = require(join(here, '..', 'dist', 'linux-maintenance', 'pve-targets.js'));
  const nodes = [{ id: 'n1', clusterId: 'k1', name: 'pve1', endpointId: 'epNode' }, { id: 'n2', clusterId: 'k1', name: 'pve2', endpointId: null }];
  const g = (id, extra) => ({ id, clusterId: 'k1', node: 'pve1', kind: 'lxc', linkedEndpointId: null, hwaddrs: [], retiredAt: null, ...extra });
  const devs = [
    { id: 'epLinked', macAddress: null, hasWorker: true }, { id: 'epMac', macAddress: 'AA:BB:CC:00:00:01', hasWorker: true },
    { id: 'epNoWorker', macAddress: 'aa:bb:cc:00:00:02', hasWorker: false }, { id: 'epTwice', macAddress: 'aa:bb:cc:00:00:03', hasWorker: true },
    { id: 'epNode', macAddress: 'aa:bb:cc:00:00:04', hasWorker: true }, { id: 'epVm', macAddress: null, hasWorker: true },
  ];
  const m = P.pveFactsByDevice(devs, [
    g('gLinked', { linkedEndpointId: 'epLinked' }), g('gMac', { hwaddrs: ['aa:bb:cc:00:00:01'], node: 'pve2' }), g('gNoWorker', { hwaddrs: ['aa:bb:cc:00:00:02'] }),
    g('gT1', { hwaddrs: ['aa:bb:cc:00:00:03'] }), g('gT2', { hwaddrs: ['aa:bb:cc:00:00:03'] }), g('gNode', { hwaddrs: ['aa:bb:cc:00:00:04'] }),
    g('gRetired', { linkedEndpointId: 'epVm', retiredAt: new Date() }), g('gVm', { kind: 'qemu', linkedEndpointId: 'epVm', node: 'gone' }),
  ], nodes);
  check('a linked container: its cluster, its node row and itself', JSON.stringify(m.get('epLinked')) === JSON.stringify({ clusterId: 'k1', nodeId: 'n1', containerId: 'gLinked' }));
  check('matched by its MAC address, any case: its node is where the discovery puts it', m.get('epMac')?.containerId === 'gMac' && m.get('epMac')?.nodeId === 'n2');
  check('a device without a worker is no guest', !m.has('epNoWorker'));
  check('a device two guests claim is none of them (never a guess)', !m.has('epTwice'));
  check('a node\'s own computer is never a guest (rolling maintenance only)', !m.has('epNode'));
  check('a VM: its cluster, no container id; a node the discovery has no row for is none; a retired identity never counts', JSON.stringify(m.get('epVm')) === JSON.stringify({ clusterId: 'k1', nodeId: null, containerId: null }));
}

// ── The owner's template from a fixed now ───────────────────────────────────
{
  const T = S.LINUX_SCHEDULE_TEMPLATES[0].schedule;
  check('the template is New York, Saturday 22:00–Sunday 02:00 installs, Sunday 02:00–03:00 reboots, Mondays excluded, scan and download unscheduled',
    T.timezone === NY && T.install.days.join() === 'sat' && T.install.start === '22:00' && T.install.end === '02:00' && T.reboot.days.join() === 'sun' && T.reboot.start === '02:00' && T.reboot.end === '03:00'
      && T.excludedWeekdays.join() === 'mon' && T.scan === null && T.download === null);
  // Wednesday 10 March 2027, 07:00 EST: the coming weekend is the spring-forward one.
  const n1 = S.nextRun('install', T, NY, [], Z('2027-03-10T12:00:00Z'));
  check('from 10 March 2027: install Sat 13 March 22:00 EST (03:00Z) to Sun 03:00 EDT (07:00Z): 02:00 is skipped', iso(n1?.segment.start) === '2027-03-14T03:00:00.000Z' && iso(n1?.segment.end) === '2027-03-14T07:00:00.000Z', JSON.stringify(n1));
  const r1 = S.nextRun('reboot', T, NY, [], Z('2027-03-10T12:00:00Z'));
  check('from 10 March 2027: the 02:00–03:00 reboot window does not exist on 14 March; the next is 21 March 02:00 EDT (06:00Z)', iso(r1?.segment.start) === '2027-03-21T06:00:00.000Z' && iso(r1?.segment.end) === '2027-03-21T07:00:00.000Z', JSON.stringify(r1));
  // Wednesday 3 November 2027: the coming weekend is the fall-back one.
  const n2 = S.nextRun('install', T, NY, [], Z('2027-11-03T12:00:00Z'));
  check('from 3 November 2027: install Sat 6 Nov 22:00 EDT (02:00Z) to Sun 02:00 EST (07:00Z): five real hours', iso(n2?.segment.start) === '2027-11-07T02:00:00.000Z' && iso(n2?.segment.end) === '2027-11-07T07:00:00.000Z');
  const r2 = S.nextRun('reboot', T, NY, [], Z('2027-11-03T12:00:00Z'));
  check('from 3 November 2027: reboot Sun 7 Nov 02:00–03:00 EST (07:00Z–08:00Z)', iso(r2?.segment.start) === '2027-11-07T07:00:00.000Z' && iso(r2?.segment.end) === '2027-11-07T08:00:00.000Z');
  // An ordinary winter week.
  const n3 = S.nextRun('install', T, NY, [], Z('2027-01-06T12:00:00Z'));
  check('from 6 January 2027: install Sat 9 Jan 22:00 EST (03:00Z Sun) to 02:00 (07:00Z)', iso(n3?.segment.start) === '2027-01-10T03:00:00.000Z' && iso(n3?.segment.end) === '2027-01-10T07:00:00.000Z');
  check('the template schedules no scan or download', S.nextRun('scan', T, NY, [], Z('2027-01-06T12:00:00Z')) === null && S.nextRun('download', T, NY, [], Z('2027-01-06T12:00:00Z')) === null);
  check('in words, in the device\'s zone', S.inZone(Z('2027-01-10T03:00:00Z'), NY) === 'Sat 2027-01-09 22:00 America/New_York');
}

// ── Bandwidth in words (the batch 11 contract) ──────────────────────────────
{
  check('APT applies the limit', /Dl-Limit/.test(S.bandwidthWords(512, 'apt')));
  check('DNF applies the limit', /throttle/.test(S.bandwidthWords(512, 'dnf5')));
  check('Zypper and APK say "not supported by this package manager", never silently ignored', /not supported by this package manager/.test(S.bandwidthWords(512, 'zypper')) && /not supported by this package manager/.test(S.bandwidthWords(512, 'apk')));
  check('an unscanned device: not known', /not known/.test(S.bandwidthWords(512, null)));
  check('every phase names its action id', S.ACTION_FOR.install === 'linux.packages.install@1' && S.ACTION_FOR.reboot === 'linux.reboot@1');
}

console.log(`unit-linux-maintenance: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
