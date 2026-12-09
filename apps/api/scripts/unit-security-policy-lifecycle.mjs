#!/usr/bin/env node
// Tests for 0.142 (Charter, §134), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-policy-lifecycle.mjs
//
// sec.policy-schedule — security-center/policy-schedule.ts (pure): the
// phases decided from dates alone (an expired assignment counts for nothing
// before the sweep ends it), the bounds (a start at most a year ahead, an
// end at least an hour and at most a year after the start, a start in the
// past refused, never moved), what the sweep does (start before expiry), and
// 0131's CHECKs and trigger agreeing; common/schedule.ts scheduleInstant.
//
// sec.policy-drift-grouping — monitoring/drift-alerts.ts (pure): grouping is
// off unless asked, the threshold and wait, raise on breaches only, clear
// only when too few are breaching or unknown, the group named by id and a
// count; engine.ts parameters keep a 0.133 monitor's object unchanged.
//
// sec.policy-authority — security-center/authority-signals.ts (pure): a
// fresh MDM or ConfigMgr signal makes `none` read as `unknown`, never as an
// authority; no, stale or future scans change nothing; and with
// policies.ts authorityCompliance, a pass under external_ignore on such a
// device is unknown, never compliant. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const S = dist('security-center', 'policy-schedule.js');
const A = dist('security-center', 'authority-signals.js');
const P = dist('security-center', 'policies.js');
const K = dist('security-center', 'controls.js');
const D = dist('monitoring', 'drift-alerts.js');
const E = dist('monitoring', 'engine.js');
const C = dist('common', 'schedule.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const H = 3_600_000, DAY = 86_400_000;
const now = Date.UTC(2026, 11, 8, 12, 0, 0);

// ── sec.policy-schedule ──────────────────────────────────────────────────────
{
  const f = (o) => ({ startsAt: null, endsAt: null, endedAt: null, endReason: null, ...o });
  check('phase: no dates is active', S.assignmentPhase(f({}), now) === 'active');
  check('phase: a future start is scheduled, the moment it comes active', S.assignmentPhase(f({ startsAt: now + 1 }), now) === 'scheduled' && S.assignmentPhase(f({ startsAt: now }), now) === 'active');
  check('phase: an end that has come is expired before the sweep ends it', S.assignmentPhase(f({ endsAt: now }), now) === 'expired' && S.assignmentPhase(f({ endsAt: now + 1 }), now) === 'active');
  check('phase: an ended row is what its reason says; an unknown reason reads as removed',
    S.assignmentPhase(f({ endedAt: now - H, endReason: 'expired' }), now) === 'expired' && S.assignmentPhase(f({ endedAt: now - H, endReason: 'removed' }), now) === 'removed'
      && S.assignmentPhase(f({ endedAt: now - H, endReason: 'x' }), now) === 'removed');
  check('inForce: only active counts; scheduled, expired, removed and NaN dates never do',
    S.inForce(f({}), now) && !S.inForce(f({ startsAt: now + H }), now) && !S.inForce(f({ endsAt: now - 1 }), now)
      && !S.inForce(f({ endedAt: now - 1, endReason: 'removed' }), now) && !S.inForce(f({ startsAt: NaN }), now) && !S.inForce(f({ endsAt: NaN }), now));
  check('assignmentsInForce keeps order and only those in force',
    j(S.assignmentsInForce([f({ id: 1 }), f({ id: 2, startsAt: now + H }), f({ id: 3, endsAt: now + H })], now).map((x) => x.id)) === '[1,3]');

  const ok = (r) => S.checkSchedule(r, now);
  check('checkSchedule: nothing is fine and stores nothing', j(ok({ startsAt: null, endsAt: null })) === j({ ok: true, startsAt: null, endsAt: null }));
  check('checkSchedule: a start within five minutes of now is "now" (stored as null)', ok({ startsAt: now + 4 * 60_000, endsAt: null }).startsAt === null && ok({ startsAt: now - 4 * 60_000, endsAt: null }).startsAt === null);
  check('checkSchedule: a start in the past is refused, never moved', ok({ startsAt: now - 6 * 60_000, endsAt: null }).problem === 'start_in_past');
  check('checkSchedule: a start at most a year ahead', ok({ startsAt: now + 365 * DAY, endsAt: null }).ok === true && ok({ startsAt: now + 365 * DAY + 1, endsAt: null }).problem === 'start_too_far');
  check('checkSchedule: an end at least an hour after the start', ok({ startsAt: now + DAY, endsAt: now + DAY + H }).ok === true && ok({ startsAt: now + DAY, endsAt: now + DAY + H - 1 }).problem === 'span_too_short'
    && ok({ startsAt: null, endsAt: now + H - 1 }).problem === 'span_too_short');
  check('checkSchedule: an end at most a year (less a minute) after the start', ok({ startsAt: null, endsAt: now + 364 * DAY }).ok === true && ok({ startsAt: null, endsAt: now + 365 * DAY }).problem === 'span_too_long'
    && ok({ startsAt: now + 200 * DAY, endsAt: now + 500 * DAY }).ok === true);
  check('checkSchedule: an end already passed', ok({ startsAt: null, endsAt: now }).problem === 'end_in_past');
  check('checkSchedule: not a number is not a date', ok({ startsAt: NaN, endsAt: null }).problem === 'not_a_date' && ok({ startsAt: null, endsAt: Infinity }).problem === 'not_a_date');
  check('every problem has words', Object.keys(S.SCHEDULE_PROBLEM_TEXT).length === 6 && Object.values(S.SCHEDULE_PROBLEM_TEXT).every((t) => typeof t === 'string' && t.length > 10));

  const due = (o) => S.scheduleDue({ ...f(o), startedAt: o.startedAt ?? null }, now);
  check('scheduleDue: a start that has come, not yet recorded', due({ startsAt: now - H }) === 'start' && due({ startsAt: now - H, startedAt: now - H }) === null && due({ startsAt: now + H }) === null);
  check('scheduleDue: the start is recorded before an expiry (history keeps both)', due({ startsAt: now - 2 * H, endsAt: now - H }) === 'start' && due({ startsAt: now - 2 * H, startedAt: now - 2 * H, endsAt: now - H }) === 'expire');
  check('scheduleDue: an ended assignment is done', due({ endsAt: now - H, endedAt: now - H, endReason: 'expired' }) === null && due({ endsAt: now + H }) === null && due({}) === null);
  check('END_REASONS and phases are closed', j(S.END_REASONS) === j(['removed', 'expired']) && j(S.ASSIGNMENT_PHASES) === j(['scheduled', 'active', 'expired', 'removed']));

  const src = readFileSync(join(here, '..', 'src', 'security-center', 'policy-schedule.ts'), 'utf8');
  check('policy-schedule.ts is pure: no import, no clock', !/^import\b/m.test(src) && !/Date\.now\(|new Date\(|process\.env/.test(src.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '')));

  const at = C.scheduleInstant({ local: '2027-01-04T09:30', timeZone: 'Europe/London' });
  check('scheduleInstant: wall-clock time in a zone', at.toISOString() === '2027-01-04T09:30:00.000Z');
  check('scheduleInstant: summer time', C.scheduleInstant({ local: '2027-07-04T09:30', timeZone: 'Europe/London' }).toISOString() === '2027-07-04T08:30:00.000Z');
  let threw = 0;
  for (const bad of [{ local: '2027-02-30T09:30', timeZone: 'UTC' }, { local: '2027-01-04T09:30', timeZone: 'Mars/Base' }]) { try { C.scheduleInstant(bad); } catch { threw++; } }
  check('scheduleInstant: a date that does not exist and an unknown zone are refused', threw === 2);
  let farRefused = false;
  try { C.scheduledStart({ local: '2026-12-30T09:30', timeZone: 'UTC' }, new Date(now)); } catch { farRefused = true; }
  check('scheduledStart keeps its own 14-day bound', farRefused);

  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0131_security_policy_lifecycle', 'migration.sql'), 'utf8');
  check('0131: endReason is removed or expired; an expired end is by nobody and at endsAt',
    /"endReason" = 'removed' AND "endedAt" IS NOT NULL AND "endedById" IS NOT NULL/.test(sql) && /"endReason" = 'expired' AND "endedAt" IS NOT NULL AND "endedById" IS NULL AND "endsAt" IS NOT NULL AND "endedAt" = "endsAt"/.test(sql));
  check('0131: a start at most 365 days ahead, an end 1 hour to 365 days after the start', /"startsAt" <= "createdAt" \+ interval '365 days'/.test(sql) && /COALESCE\("startsAt", "createdAt"\) \+ interval '1 hour'/.test(sql) && /"endsAt" <= COALESCE\("startsAt", "createdAt"\) \+ interval '365 days'/.test(sql));
  check('0131: the trigger allows only recording the start once, removal and expiry, each after its time; startsAt and endsAt never change',
    /CREATE OR REPLACE FUNCTION security_policy_assignment_end_only\(\)/.test(sql) && /NEW\."startsAt" IS DISTINCT FROM OLD\."startsAt"/.test(sql) && /NEW\."endsAt" IS DISTINCT FROM OLD\."endsAt"/.test(sql)
      && /OLD\."startsAt" > now\(\)/.test(sql) && /NEW\."endReason" = 'expired' AND OLD\."endsAt" > now\(\)/.test(sql) && /OLD\."startedAt" IS NOT NULL OR NEW\."startedAt" IS NULL/.test(sql));
  check('0131: history kept: no DELETE is allowed by the migration beyond 0118\'s customer cascade', !/DELETE FROM "SecurityPolicyAssignment"/.test(sql));
}

// ── sec.policy-drift-grouping ────────────────────────────────────────────────
{
  check('grouping is off unless group is 2–1000', !D.driftGrouping({}).on && !D.driftGrouping({ group: 0 }).on && !D.driftGrouping({ group: 1 }).on && !D.driftGrouping({ group: 1001 }).on && D.driftGrouping({ group: 2 }).on);
  check('grouping: the wait defaults to 60 minutes, bounded 0–1440', D.driftGrouping({ group: 5 }).holdMs === 60 * 60_000 && D.driftGrouping({ group: 5, groupMinutes: 0 }).holdMs === 0
    && D.driftGrouping({ group: 5, groupMinutes: 2000 }).holdMs === 60 * 60_000 && D.driftGrouping({ group: 5, groupMinutes: 15 }).threshold === 5);
  const dec = (b, h, t, o) => D.driftGroupDecision({ breaching: b, holding: h, threshold: t, open: o });
  check('decision: raised at the threshold, on breaches only (unknown never raises)', dec(5, 0, 5, false) === 'raise' && dec(4, 0, 5, false) === 'none' && dec(0, 10, 5, false) === 'none' && dec(4, 3, 5, false) === 'none');
  check('decision: an open group holds while half its threshold is breaching or unknown', dec(3, 0, 5, true) === 'hold' && dec(2, 0, 5, true) === 'clear' && dec(1, 2, 5, true) === 'hold' && dec(0, 0, 5, true) === 'clear');
  check('decision: never fewer than two', dec(1, 0, 2, true) === 'clear' && dec(2, 0, 2, true) === 'hold' && D.driftGroupClearBelow(2) === 2 && D.driftGroupClearBelow(9) === 5);
  check('decision: a monitor that stops grouping (or is gone) clears an open group', dec(50, 0, null, true) === 'clear' && dec(50, 0, null, false) === 'none');
  check('group key: one per monitor, customer and policy', D.driftGroupKeyOf('drift', 'cust1', 'pol1') === 'drift:policy-group:cust1:pol1' && D.DRIFT_GROUP_KIND === 'SECURITY_POLICY_DRIFT_GROUP');
  const g = D.driftGroupAlert({ policyId: 'pol1', breaching: 7, threshold: 5 });
  check('group alert: a count and the policy by id; no computer or policy name', /^7 computers/.test(g.title) && g.detail.policyId === 'pol1' && g.detail.computers === 7 && !('name' in g.detail) && /own alert/.test(g.detail.note));
  check('the group kind is not a monitor kind (no rule can name it)', !E.MONITOR_KINDS.includes('SECURITY_POLICY_DRIFT_GROUP'));
  const old = E.parseParams('SECURITY_POLICY_DRIFT', { hours: 24, conflicts: true });
  check('params: a 0.133 monitor parses to the same object (no grouping keys added)', old.ok && j(old.params) === j({ hours: 24, conflicts: true }));
  const grp = E.parseParams('SECURITY_POLICY_DRIFT', { hours: 1, group: 10, groupMinutes: 30 });
  check('params: group and groupMinutes accepted', grp.ok && grp.params.group === 10 && grp.params.groupMinutes === 30);
  check('params: group 1, 1001 and a non-integer refused; 0 is off and accepted',
    !E.parseParams('SECURITY_POLICY_DRIFT', { group: 1 }).ok && !E.parseParams('SECURITY_POLICY_DRIFT', { group: 1001 }).ok && !E.parseParams('SECURITY_POLICY_DRIFT', { group: 2.5 }).ok
      && E.parseParams('SECURITY_POLICY_DRIFT', { group: 0 }).ok && !E.parseParams('SECURITY_POLICY_DRIFT', { groupMinutes: 1441 }).ok);
  const rule = { kind: 'SECURITY_POLICY_DRIFT', params: { hours: 2, group: 3 } };
  check('driftGroupingOf reads a stored monitor; another kind never groups', E.driftGroupingOf(rule).on && E.driftGroupingOf(rule).threshold === 3 && !E.driftGroupingOf({ kind: 'OFFLINE', params: { group: 3 } }).on
    && !E.driftGroupingOf({ kind: 'SECURITY_POLICY_DRIFT', params: { group: 'x' } }).on);
  const dsrc = readFileSync(join(here, '..', 'src', 'monitoring', 'drift-alerts.ts'), 'utf8');
  check('drift-alerts.ts stays pure: no import, no clock', !/^import\b/m.test(dsrc) && !/Date\.now\(|new Date\(\)|process\.env/.test(dsrc.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '')));
}

// ── sec.policy-authority ─────────────────────────────────────────────────────
{
  const iso = (t) => new Date(t).toISOString();
  const fresh = A.signalsOf(['wsus', 'configmgr', 'mdm_policy'], iso(now - DAY), now);
  check('signals: configmgr and mdm_policy are signals, wsus is not; in order', fresh.known && j(fresh.signals) === j(['mdm_enrolled', 'configmgr_client']));
  check('signals: a stale scan (over four days), a future scan, no date or a bad list says nothing',
    !A.signalsOf(['configmgr'], iso(now - 5 * DAY), now).known && !A.signalsOf(['configmgr'], iso(now + 2 * 60_000), now).known
      && !A.signalsOf(['configmgr'], null, now).known && !A.signalsOf('configmgr', iso(now), now).known && !A.signalsOf([1], iso(now), now).known);
  check('signals: an unmanaged scan is known with no signals', (() => { const s = A.signalsOf([], iso(now), now); return s.known && s.signals.length === 0; })());
  check('withSignals: none on a signalled device is unknown', A.withSignals('none', fresh) === 'unknown');
  check('withSignals: a named authority stays named, unknown stays unknown', ['group_policy', 'mdm', 'configmgr', 'defender_portal', 'unknown'].every((a) => A.withSignals(a, fresh) === a));
  check('withSignals: no signal, or a stale scan, keeps none', A.withSignals('none', A.NO_SIGNALS) === 'none' && A.withSignals('none', A.signalsOf([], iso(now), now)) === 'none'
    && A.withSignals('none', A.signalsOf(['configmgr'], iso(now - 5 * DAY), now)) === 'none');
  check('withSignals: never produces an authority not in AUTHORITIES', K.AUTHORITIES.every((a) => K.AUTHORITIES.includes(A.withSignals(a, fresh))));
  check('signalNote names the signals; none without one', /Configuration Manager/.test(A.signalNote(fresh)) && A.signalNote(A.NO_SIGNALS) === null);
  check('the patch posture managers the signals read are in patching/posture.ts MANAGERS',
    (() => { const M = dist('patching', 'posture.js').MANAGERS; return Object.keys(A.SIGNAL_OF_MANAGER).every((m) => M.includes(m)); })());
  // Compliance: under external_ignore an unknown authority makes a pass unknown; under audit nothing changes.
  const st = (authority) => ({ state: 'set', value: 'required', authority });
  const ign = P.authorityCompliance('compliant', st('external_ignore'), A.withSignals('none', fresh));
  const aud = P.authorityCompliance('compliant', st('external_audit'), A.withSignals('none', fresh));
  const noSig = P.authorityCompliance('compliant', st('external_ignore'), A.withSignals('none', A.NO_SIGNALS));
  check('with a signal, a pass under external_ignore is unknown, never compliant; under audit it stays compliant; with no signal it is compliant',
    ign.compliance === 'unknown' && ign.authority === 'unknown' && aud.compliance === 'compliant' && noSig.compliance === 'compliant', j({ ign, aud, noSig }));
  const asrc = readFileSync(join(here, '..', 'src', 'security-center', 'authority-signals.ts'), 'utf8');
  check('authority-signals.ts is pure: one type-only import, no clock', j([...asrc.matchAll(/^import\b[^;]*;/gm)].map((m) => m[0])) === j(["import type { Authority } from './controls';"])
    && !/Date\.now\(|new Date\(|process\.env/.test(asrc.replace(/\/\*[\s\S]*?\*\/|\/\/[^\n]*/g, '')));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-policy-lifecycle: ${passed} passed`);
