#!/usr/bin/env node
// Tests for the two opt-in security notifications of 0.133 (Watchman, §125),
// run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-alerts.mjs
//
// sec.policy-drift-alerts — monitoring/drift-alerts.ts (pure) and the
// SECURITY_POLICY_DRIFT kind in engine.ts: opt-in (not in RECOMMENDED, its
// own SECURITY_KINDS set, 0.55's and 0.36's sets unchanged), its parameters,
// every drift state's verdict (breach after the grace period; clear on
// compliant, excepted, no requirement, not covered; hold on unknown, stale
// history and a conflict the monitor ignores, with an open alert's title
// saying what is known now), one key per computer and policy, the state list
// agreeing with policies.ts and 0119, and the policy named by id only.
//
// sec.exception-reminders — security-center/exception-reminders.ts (pure):
// thresholds 14, 3 and 1, the smallest one crossed only, never twice, never
// one the exception did not live past, none once ended or expired; the mail
// carries ids, the control and the expiry, never the reason; 0122's CHECK
// and triggers agree. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const D = dist('monitoring', 'drift-alerts.js');
const E = dist('monitoring', 'engine.js');
const P = dist('security-center', 'policies.js');
const R = dist('security-center', 'exception-reminders.js');
const K = dist('security-center', 'controls.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

const HOUR = 3_600_000, DAY = 24 * HOUR;
const NOW = Date.parse('2026-12-06T12:00:00.000Z');
const PID = 'f'.repeat(32);
const inp = (o = {}) => ({ name: 'PC-1', policyId: PID, state: 'not_compliant', since: NOW - 2 * DAY, revision: 3, visitedAt: NOW - HOUR, now: NOW, hours: 24, conflicts: true, ...o });
const v = (o) => D.driftAlertVerdict(inp(o));

// ── The kind ────────────────────────────────────────────────────────────────
{
  // 0.211: CREDENTIAL_ROTATION (§206) follows it; SECURITY_POLICY_DRIFT stays at index 17, right after the backup kinds.
  check('kind: SECURITY_POLICY_DRIFT comes right after the backup kinds, and only 0.211\'s CREDENTIAL_ROTATION after it', E.MONITOR_KINDS[17] === 'SECURITY_POLICY_DRIFT' && E.MONITOR_KINDS.length === 21 /* 0.239: DISK_FORECAST; 0.326: WINDOWS_SUPPORT last */ && E.MONITOR_KINDS[16] === 'RPO_EXCEEDED' && E.MONITOR_KINDS[18] === 'CREDENTIAL_ROTATION');
  check('kind: opt-in — no RECOMMENDED monitor has it, and no recommended key names it', !E.RECOMMENDED.some((r) => r.kind === 'SECURITY_POLICY_DRIFT') && !E.RECOMMENDED_KEYS.some((k) => /drift|security/.test(k)));
  check('kind: its own set, exactly it; the backup set is unchanged', j([...E.SECURITY_KINDS]) === j(['SECURITY_POLICY_DRIFT']) && j([...E.BACKUP_KINDS]) === j(['BACKUP_STALE', 'BACKUP_FAILED', 'DRILL_FAILED', 'RPO_EXCEEDED']));
  const svc = readFileSync(join(here, '..', 'src', 'monitoring', 'monitoring.service.ts'), 'utf8');
  check('kind: 0.55\'s INVENTORY_KINDS and the 0.36 SWEEP_KINDS are unchanged and do not name it',
    /const SWEEP_KINDS = new Set\(\['OFFLINE', 'REBOOT_PENDING', 'AGENT_SILENT'\]\);/.test(svc)
      && /const INVENTORY_KINDS: ReadonlySet<string> = new Set\(\['DRIVE_FREE', 'UPTIME_LONG', 'UPDATES_MISSING', 'UPDATE_FAILED'\]\);/.test(svc));
  const def = E.parseParams('SECURITY_POLICY_DRIFT', {});
  check('params: defaults are 24 hours and conflicts on', def.ok && j(def.params) === j({ hours: 24, conflicts: true }), j(def));
  check('params: 0 hours (at once) and 168 are allowed; 169, -1, a fraction and an unknown key are refused',
    E.parseParams('SECURITY_POLICY_DRIFT', { hours: 0 }).ok && E.parseParams('SECURITY_POLICY_DRIFT', { hours: 168 }).ok
      && !E.parseParams('SECURITY_POLICY_DRIFT', { hours: 169 }).ok && !E.parseParams('SECURITY_POLICY_DRIFT', { hours: -1 }).ok
      && !E.parseParams('SECURITY_POLICY_DRIFT', { hours: 1.5 }).ok && !E.parseParams('SECURITY_POLICY_DRIFT', { hours: 1, policyIds: [] }).ok
      && !E.parseParams('SECURITY_POLICY_DRIFT', { conflicts: 'yes' }).ok);
  check('params: RuleInput accepts the kind (it is configured like every other monitor)', E.RuleInput.safeParse({ scope: 'global', key: 'policy-drift', kind: 'SECURITY_POLICY_DRIFT', name: 'Policy drift' }).success);
  const rule = (params) => ({ id: 'r', scopeKey: 'global', key: 'policy-drift', kind: 'SECURITY_POLICY_DRIFT', enabled: true, severity: 'WARNING', params, name: 'x' });
  const ev = E.evaluatePolicyDrift(rule({ hours: 0 }), { name: 'PC-1', policyId: PID, state: 'not_compliant', since: new Date(NOW - HOUR), revision: 1, visitedAt: new Date(NOW - HOUR) }, new Date(NOW));
  check('engine: evaluatePolicyDrift parses the monitor and asks drift-alerts.ts', ev.verdict === 'breach', j(ev));
  check('engine: an invalid stored parameter is a skip, never a breach', E.evaluatePolicyDrift(rule({ hours: 999 }), { name: 'x', policyId: PID, state: 'not_compliant', since: new Date(0), revision: 1, visitedAt: new Date(NOW) }, new Date(NOW)).verdict === 'skip');
  check('engine: another kind is a skip', E.evaluatePolicyDrift({ ...rule({}), kind: 'OFFLINE' }, { name: 'x', policyId: PID, state: 'not_compliant', since: new Date(0), revision: 1, visitedAt: new Date(NOW) }, new Date(NOW)).verdict === 'skip');
}

// ── Verdicts ────────────────────────────────────────────────────────────────
{
  check('states: the same list as policies.ts DRIFT_STATES, in order', j(D.DRIFT_ALERT_STATES) === j(P.DRIFT_STATES));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0119_security_authority_drift', 'migration.sql'), 'utf8');
  const m = /"toState" IN \(([^)]*)\)/.exec(sql);
  check('states: and 0119\'s CHECK, in order', m && j(m[1].split(',').map((x) => x.trim().replace(/'/g, ''))) === j(D.DRIFT_ALERT_STATES), m?.[1]);

  let x = v();
  check('not_compliant past the grace period is a breach naming the computer, never the policy\'s name', x.verdict === 'breach' && x.title === 'PC-1: not compliant with a security policy' && x.detail.policyId === PID && x.detail.state === 'not_compliant' && x.detail.revision === 3, j(x));
  check('the breach detail carries when it started, when it was checked and the grace period', x.detail.since === new Date(NOW - 2 * DAY).toISOString() && x.detail.checkedAt === new Date(NOW - HOUR).toISOString() && x.detail.graceHours === 24);
  check('the breach says the policy is named by id only, behind security:view', x.detail.policy === D.POLICY_NAMED_BY && /security:view/.test(D.POLICY_NAMED_BY) && !('name' in x.detail));
  x = v({ since: NOW - 23 * HOUR });
  check('within the grace period: pending, with when it falls due', x.verdict === 'pending' && x.dueAt === NOW + HOUR, j(x));
  check('0 hours: a breach at once', v({ since: NOW, hours: 0 }).verdict === 'breach');
  x = v({ state: 'conflict' });
  check('conflict with conflicts on: a breach of its own wording', x.verdict === 'breach' && x.title === 'PC-1: security policy settings in conflict' && x.detail.state === 'conflict');
  x = v({ state: 'conflict', conflicts: false });
  check('conflict with conflicts off: hold — neither raised nor cleared', x.verdict === 'hold' && x.reason === 'conflict_off');
  for (const s of ['compliant', 'excepted', 'no_requirement', 'not_covered']) {
    x = v({ state: s });
    check(`${s}: clears, with its own note`, x.verdict === 'ok' && x.note === D.DRIFT_CLEAR_NOTE[s] && /^Cleared: /.test(x.note), j(x));
  }
  check('excepted clears, and the note says an exception is accepted risk, not a pass', /accepted risk, not a pass/.test(D.DRIFT_CLEAR_NOTE.excepted));
  x = v({ state: 'unknown' });
  check('unknown: hold — never compliant (no clear) and never a certain drift (no raise)', x.verdict === 'hold' && x.reason === 'unknown');
  check('unknown: an open alert is re-titled so it no longer claims non-compliance', x.openTitle === 'PC-1: security policy compliance unknown' && x.openDetail.state === 'unknown' && !/not compliant/.test(x.openTitle));
  x = v({ state: 'something_new' });
  check('a state the module does not know is unknown: hold', x.verdict === 'hold' && x.reason === 'unknown');
  x = v({ state: 'compliant', visitedAt: NOW - 37 * HOUR });
  check('stale history: hold, even when the last row says compliant (stale is never compliant)', x.verdict === 'hold' && x.reason === 'stale', j(x));
  x = v({ visitedAt: NOW - 37 * HOUR });
  check('stale history: hold, even when the last row says not compliant (never a fresh drift)', x.verdict === 'hold' && x.reason === 'stale' && /not re-checked/.test(x.openTitle) && x.openDetail.lastState === 'not_compliant');
  x = v({ visitedAt: null });
  check('never visited by the score sweep: hold, "last checked never"', x.verdict === 'hold' && x.reason === 'stale' && /last checked never/.test(x.openTitle));
  check('the freshness window is 36 hours (the sweep revisits every 6)', D.DRIFT_VISIT_FRESH_MS === 36 * HOUR && v({ visitedAt: NOW - 36 * HOUR }).verdict === 'breach');
  check('freshness is decided before the state: a stale conflict is stale', v({ state: 'conflict', visitedAt: NOW - 40 * HOUR }).reason === 'stale');
  check('one alert per computer and policy; the prefix is the drive/asset prefix', D.driftKeyOf('policy-drift', 'ep1', PID) === `policy-drift:ep1:${PID}` && D.driftKeyOf('policy-drift', 'ep1', PID).startsWith(E.drivePrefixOf('policy-drift', 'ep1')));
  check('policy ids reaching a key: id characters only', D.POLICY_ID.test(PID) && !D.POLICY_ID.test('a:b:c:d:e') && !D.POLICY_ID.test('short'));
  check('the grace bounds are 0–168, default 24', j(D.DRIFT_HOURS) === j({ min: 0, max: 168, def: 24 }));
  const src = readFileSync(join(here, '..', 'src', 'monitoring', 'drift-alerts.ts'), 'utf8');
  check('drift-alerts.ts is pure: no import, no clock, no environment', !/^import\b/m.test(src) && !/Date\.now\(|performance\.now|process\.|require\(/.test(src.replace(/\/\*[\s\S]*?\*\//g, '')));
}

// ── Exception reminders ─────────────────────────────────────────────────────
{
  const e = (o = {}) => ({ expiresAt: NOW + 10 * DAY, createdAt: NOW - 80 * DAY, endedAt: null, ...o });
  check('thresholds are 14, 3 and 1 days', j(R.REMINDER_DAYS) === j([14, 3, 1]) && R.REMIND_WITHIN_MS === 14 * DAY);
  check('more than 14 days left: none', R.dueReminder(e({ expiresAt: NOW + 15 * DAY }), [], NOW) === null);
  check('14 days left: the 14-day reminder', R.dueReminder(e({ expiresAt: NOW + 14 * DAY }), [], NOW) === 14);
  check('10 days left: the 14-day reminder, once', R.dueReminder(e(), [], NOW) === 14 && R.dueReminder(e(), [14], NOW) === null);
  check('3 days left, 14 sent: the 3-day reminder', R.dueReminder(e({ expiresAt: NOW + 3 * DAY }), [14], NOW) === 3);
  check('2 days left, nothing sent: only the 3-day reminder (the smallest crossed), not 14 and 3', R.dueReminder(e({ expiresAt: NOW + 2 * DAY }), [], NOW) === 3);
  check('within a day: the 1-day reminder, once', R.dueReminder(e({ expiresAt: NOW + 5 * HOUR }), [14, 3], NOW) === 1 && R.dueReminder(e({ expiresAt: NOW + 5 * HOUR }), [14, 3, 1], NOW) === null);
  check('never a larger threshold after a smaller one', R.dueReminder(e({ expiresAt: NOW + 2 * DAY }), [1], NOW) === null);
  check('a threshold the exception never lived past is skipped: two days granted, only the 1-day reminder',
    R.dueReminder(e({ createdAt: NOW, expiresAt: NOW + 2 * DAY }), [], NOW) === null && R.dueReminder(e({ createdAt: NOW - DAY, expiresAt: NOW + 20 * HOUR }), [], NOW) === 1);
  check('granted for exactly 14 days: no 14-day reminder at grant time', R.dueReminder(e({ createdAt: NOW, expiresAt: NOW + 14 * DAY }), [], NOW) === null);
  check('granted for one day: no reminder at all', R.dueReminder(e({ createdAt: NOW - HOUR, expiresAt: NOW + 23 * HOUR }), [], NOW) === null);
  check('ended or expired: none', R.dueReminder(e({ endedAt: NOW - HOUR, expiresAt: NOW + 2 * DAY }), [], NOW) === null && R.dueReminder(e({ expiresAt: NOW }), [], NOW) === null && R.dueReminder(e({ expiresAt: NOW - HOUR }), [], NOW) === null);
  check('days left round up', R.daysLeft(NOW + 1, NOW) === 1 && R.daysLeft(NOW + DAY, NOW) === 1 && R.daysLeft(NOW + DAY + 1, NOW) === 2);

  const REASON = 'Legacy label printer needs SMB 1.0 until March';
  const mail = R.reminderMail({ exceptionId: 'exc1234567', controlId: 'win.smb1.client_disabled', controlTitle: K.controlById('win.smb1.client_disabled').title, scopeKind: 'endpoint', endpointId: 'ep1234567', groupId: null, customerId: 'cust1234567', expiresAt: NOW + 2 * DAY, days: 3 });
  check('mail: subject and text name the threshold, the control, the expiry and the ids', /expires in 3 days or less/.test(mail.subject) && mail.text.includes('win.smb1.client_disabled') && mail.text.includes('exc1234567') && mail.text.includes('computer ep1234567') && mail.text.includes(new Date(NOW + 2 * DAY).toISOString().slice(0, 10)), mail.text);
  check('mail: never the reason (the input has no reason, and the text says it is left out)', !mail.text.includes(REASON) && /reason recorded for the exception is not included/.test(mail.text));
  check('mail: a group and a customer exception name their target by id', R.reminderMail({ exceptionId: 'e', controlId: 'c', controlTitle: 'C', scopeKind: 'group', endpointId: null, groupId: 'grp1234567', customerId: 'cu', expiresAt: NOW, days: 1 }).text.includes('device group grp1234567')
    && R.reminderMail({ exceptionId: 'e', controlId: 'c', controlTitle: 'C', scopeKind: 'customer', endpointId: null, groupId: null, customerId: 'cust7654321', expiresAt: NOW, days: 14 }).text.includes('customer cust7654321'));
  check('mail: the 1-day subject says within a day', /within a day/.test(R.reminderMail({ exceptionId: 'e', controlId: 'c', controlTitle: 'C', scopeKind: 'customer', endpointId: null, groupId: null, customerId: 'cu', expiresAt: NOW, days: 1 }).subject));
  const src = readFileSync(join(here, '..', 'src', 'security-center', 'exception-reminders.ts'), 'utf8');
  check('exception-reminders.ts is pure: no import, no clock, no environment, and no reason field', !/^import\b/m.test(src) && !/Date\.now\(|performance\.now|process\.|require\(/.test(src.replace(/\/\*[\s\S]*?\*\//g, '')) && !/\breason\s*[:?]/.test(src.replace(/\/\*[\s\S]*?\*\//g, '')));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0122_security_alerts', 'migration.sql'), 'utf8');
  const days = /"SecurityExceptionReminder_days" CHECK \("days" IN \(([^)]*)\)\)/.exec(sql)?.[1];
  check('0122: the threshold CHECK is REMINDER_DAYS, in order', days && j(days.split(',').map(Number)) === j(R.REMINDER_DAYS), days);
  check('0122: at most once per exception per threshold (unique), never edited, only for an open exception of its own business',
    /CREATE UNIQUE INDEX "SecurityExceptionReminder_exceptionId_days_key" ON "SecurityExceptionReminder"\("exceptionId", "days"\);/.test(sql)
      && /CREATE TRIGGER security_exception_reminder_no_update BEFORE UPDATE ON "SecurityExceptionReminder"/.test(sql)
      && /x\."endedAt" IS NULL AND x\."expiresAt" > NEW\."createdAt"/.test(sql));
  check('0122: SecurityException\'s end-only trigger is not touched, and no reminder column holds text', !/security_exception_end_only/.test(sql.replace(/^--.*$/gm, '')) && !/"reason"|"text"|"subject"/.test(sql));
  const kinds = /"MonitorTicketPolicy_kinds" CHECK \(\s*"kinds" IS NULL OR "kinds" <@ ARRAY\[([^\]]*)\]/.exec(sql)?.[1];
  // 0.211: 0122's CHECK is MONITOR_KINDS as it stood then (the first 18), in order; 0176 re-makes it with CREDENTIAL_ROTATION (unit-rotation-alerts.mjs).
  check('0122: the automatic-ticket kinds CHECK is MONITOR_KINDS up to SECURITY_POLICY_DRIFT, in order', kinds && j(kinds.split(',').map((x) => x.trim().replace(/'/g, ''))) === j(E.MONITOR_KINDS.slice(0, 18)), kinds);
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-alerts: ${passed} passed`);
