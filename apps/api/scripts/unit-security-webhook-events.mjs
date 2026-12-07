#!/usr/bin/env node
// Tests for 0.134 (Relay, §126): resending a final security webhook delivery
// (sec.webhooks-replay), the exception.expiring event
// (sec.webhook-exception-expiring) and score band changes with the
// score.band_changed event (sec.webhooks-score-events). Run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-webhook-events.mjs
//
// No database and no network. Covered: when an exception reaches a
// threshold (and that it agrees with the mail reminders' rule moment by
// moment); what the two new events carry (ids and closed values only; a
// wider source object adds nothing; "not enough evidence" is its own band
// whose direction is `unknown`); which band moves are recorded; when a
// delivery may be resent and why not; and that migration 0123 agrees with
// the lists and amends 0121's delivery rule by exactly one transition.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const src = (...p) => readFileSync(join(here, '..', 'src', ...p), 'utf8');
const W = dist('security-webhooks', 'webhooks.js');
const B = dist('security-center', 'band-changes.js');
const R = dist('security-center', 'exception-reminders.js');
const S = dist('security-center', 'scores.js');
const K = dist('security-center', 'controls.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const DAY = 86_400_000;
const T = Date.UTC(2026, 11, 6, 10, 0, 0);
const EP = 'cmendpoint00000001';
const CTRL = K.CONTROLS.find((c) => c.platform === 'windows' && !c.critical);
const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0123_security_webhook_events', 'migration.sql'), 'utf8');
const list = (re, s = sql) => [...(re.exec(s)?.[1] ?? '').matchAll(/'([^']+)'/g)].map((m) => m[1]);

// ── exception.expiring: when ────────────────────────────────────────────────
{
  const e = { expiresAt: T + 30 * DAY, createdAt: T, endedAt: null };
  check('expiring: the moment is expiresAt minus the threshold', W.expiringAt(e, 14, T + 30 * DAY) === T + 16 * DAY && W.expiringAt(e, 3, T + 30 * DAY) === T + 27 * DAY && W.expiringAt(e, 1, T + 30 * DAY) === T + 29 * DAY);
  check('expiring: not before the moment', W.expiringAt(e, 14, T + 16 * DAY - 1) === null && W.expiringAt(e, 14, T + 16 * DAY) === T + 16 * DAY);
  check('expiring: only the thresholds 14, 3 and 1', j(R.REMINDER_DAYS) === '[14,3,1]' && W.expiringAt(e, 7, T + 30 * DAY) === null && W.expiringAt(e, 0, T + 30 * DAY) === null);
  const short = { expiresAt: T + 2 * DAY, createdAt: T, endedAt: null };
  check('expiring: a threshold the exception never lived past is skipped (granted for two days: 1-day only)',
    W.expiringAt(short, 14, T + 2 * DAY) === null && W.expiringAt(short, 3, T + 2 * DAY) === null && W.expiringAt(short, 1, T + 2 * DAY) === T + DAY);
  check('expiring: granted exactly at a threshold is not "lived past" it', W.expiringAt({ expiresAt: T + 3 * DAY, createdAt: T, endedAt: null }, 3, T + 3 * DAY) === null);
  check('expiring: an ended exception has none', W.expiringAt({ ...e, endedAt: T + DAY }, 14, T + 30 * DAY) === null);
  // The same rule as the mail reminders, moment by moment: just after each moment, dueReminder with nothing claimed names that threshold.
  let agree = 0, cases = 0;
  for (let i = 0; i < 400; i++) {
    const created = T + Math.floor(Math.random() * 10 * DAY);
    const x = { expiresAt: created + Math.floor(Math.random() * 40 * DAY) + 1, createdAt: created, endedAt: null };
    for (const d of R.REMINDER_DAYS) {
      const at = W.expiringAt(x, d, x.expiresAt);
      const lived = (x.expiresAt - x.createdAt) / DAY > d;
      cases++;
      if (at === null ? !lived : (lived && R.dueReminder(x, [], at + 1) === d)) agree++;
    }
  }
  check('expiring: agrees with exception-reminders.ts dueReminder on 1,200 random exceptions', agree === cases, `${agree}/${cases}`);
}

// ── exception.expiring: what ────────────────────────────────────────────────
{
  const base = { exceptionId: 'exc0000000000001', controlId: CTRL.id, scopeKind: 'endpoint', endpointId: EP, groupId: null, expiresAt: T + 3 * DAY, days: 3,
    reason: 'the secret reason', createdById: 'user000000001', fingerprint: 'b'.repeat(64), name: 'ALICE-PC' };
  const x = W.eventData('exception.expiring', base);
  check('expiring: exactly ids, control, scope, expiry and threshold', j(Object.keys(x ?? {})) === j(['exception_id', 'control_id', 'scope', 'device_id', 'group_id', 'expires_at', 'threshold_days']), j(x));
  check('expiring: never the reason, who, the fingerprint or a name', !/secret reason|user0|bbbb|ALICE/.test(j(x)));
  check('expiring: the threshold is a number from the list', x?.threshold_days === 3 && W.eventData('exception.expiring', { ...base, days: 7 }) === null && W.eventData('exception.expiring', { ...base, days: '3' }) === null);
  check('expiring: an unlisted scope or an unknown control refuses the row', W.eventData('exception.expiring', { ...base, scopeKind: 'site' }) === null && W.eventData('exception.expiring', { ...base, controlId: 'win.nope.nope' }) === null);
  check('expiring: a group scope carries the group id and no device', j(W.eventData('exception.expiring', { ...base, scopeKind: 'group', endpointId: null, groupId: 'grp000000000001' })?.group_id) === '"grp000000000001"');
  check('expiring: an event, subscribable, from its own source', W.WEBHOOK_EVENTS.includes('exception.expiring') && W.SOURCE_EVENT.exception_expiring === 'exception.expiring');
}

// ── Score band changes ──────────────────────────────────────────────────────
{
  check('bands: the scores\' five, best first', j(S.BANDS) === j(['excellent', 'good', 'needs_attention', 'poor', 'critical']));
  check('band changes: a first observation is not a change', j(B.bandChanges(null, { postureBand: 'good', healthBand: null })) === '[]');
  check('band changes: a score moving inside its band records nothing', j(B.bandChanges({ postureBand: 'good', healthBand: 'poor' }, { postureBand: 'good', healthBand: 'poor' })) === '[]');
  const both = B.bandChanges({ postureBand: 'good', healthBand: 'excellent' }, { postureBand: 'critical', healthBand: null });
  check('band changes: one row per score that moved, posture first', j(both) === j([{ score: 'posture', fromBand: 'good', toBand: 'critical' }, { score: 'health', fromBand: 'excellent', toBand: null }]), j(both));
  check('band changes: into and out of not enough evidence are changes', B.bandChanges({ postureBand: null, healthBand: null }, { postureBand: 'poor', healthBand: null }).length === 1);
  check('direction: better and worse between two bands', B.bandDirection('poor', 'good') === 'better' && B.bandDirection('good', 'critical') === 'worse');
  check('direction: unknown whenever either side has no number (never a drop that pretends certainty, never a pass)',
    B.bandDirection('excellent', null) === 'unknown' && B.bandDirection(null, 'critical') === 'unknown' && B.bandDirection(null, 'excellent') === 'unknown');
  check('the word for no number is its own band', B.UNSCORED_BAND === 'not_enough_evidence' && !S.BANDS.includes(B.UNSCORED_BAND) && B.bandWord(null) === 'not_enough_evidence' && B.bandWord('poor') === 'poor');
  check('directions and score kinds are closed lists', j(B.BAND_DIRECTIONS) === j(['better', 'worse', 'unknown']) && j(B.SCORE_KINDS) === j(['posture', 'health']));

  const at = T;
  const ev = W.eventData('score.band_changed', { endpointId: EP, score: 'posture', fromBand: 'good', toBand: null, scoresVersion: 1, at, score_value: 83, hostname: 'ALICE-PC', coverage: 0.4 });
  check('score.band_changed: exactly ids and closed values', j(Object.keys(ev ?? {})) === j(['device_id', 'score', 'from_band', 'to_band', 'direction', 'scores_version', 'changed_at']), j(ev));
  check('score.band_changed: not enough evidence is named, and its direction is unknown', ev?.to_band === 'not_enough_evidence' && ev?.direction === 'unknown' && ev?.from_band === 'good');
  check('score.band_changed: a wider source object adds nothing (no score number, coverage or name)', !/83|0\.4|ALICE/.test(j(ev)));
  check('score.band_changed: the same band twice refuses the row', W.eventData('score.band_changed', { endpointId: EP, score: 'posture', fromBand: 'good', toBand: 'good', scoresVersion: 1, at }) === null);
  check('score.band_changed: an unlisted band or score refuses the row',
    W.eventData('score.band_changed', { endpointId: EP, score: 'posture', fromBand: 'great', toBand: 'good', scoresVersion: 1, at }) === null
      && W.eventData('score.band_changed', { endpointId: EP, score: 'overall', fromBand: 'poor', toBand: 'good', scoresVersion: 1, at }) === null
      && W.eventData('score.band_changed', { endpointId: EP, score: 'health', fromBand: 'poor', toBand: 'not_enough_evidence', scoresVersion: 1, at }) === null);
  check('score.band_changed: a bad device id or version refuses the row',
    W.eventData('score.band_changed', { endpointId: 'ALICE PC', score: 'health', fromBand: 'poor', toBand: 'good', scoresVersion: 1, at }) === null
      && W.eventData('score.band_changed', { endpointId: EP, score: 'health', fromBand: 'poor', toBand: 'good', scoresVersion: 0, at }) === null);
  check('score.band_changed: better with two bands', W.eventData('score.band_changed', { endpointId: EP, score: 'health', fromBand: 'poor', toBand: 'excellent', scoresVersion: 1, at })?.direction === 'better');
}

// ── Resend ──────────────────────────────────────────────────────────────────
{
  const d = (o = {}) => ({ state: 'failed', series: 0, type: 'policy.drift', createdAt: T - DAY, ...o });
  const subs = ['policy.drift'];
  check('resend: bounds', W.MAX_RESENDS === 3 && W.RESEND_WITHIN_MS === 30 * DAY && j(W.RESENDABLE_STATES) === j(['failed', 'expired']));
  check('resend: a failed or an expired delivery may be resent', W.resendRefusal(d(), subs, T) === null && W.resendRefusal(d({ state: 'expired' }), subs, T) === null);
  check('resend: never a cancelled one (switched off, deleted, the computer moved)', W.resendRefusal(d({ state: 'cancelled' }), subs, T) === 'DELIVERY_CANCELLED');
  check('resend: never a waiting or a delivered one', W.resendRefusal(d({ state: 'pending' }), subs, T) === 'DELIVERY_NOT_FINAL' && W.resendRefusal(d({ state: 'delivered' }), subs, T) === 'DELIVERY_NOT_FINAL');
  check('resend: at most three per delivery', W.resendRefusal(d({ series: 2 }), subs, T) === null && W.resendRefusal(d({ series: 3 }), subs, T) === 'RESEND_LIMIT' && W.resendRefusal(d({ series: -1 }), subs, T) === 'RESEND_LIMIT');
  check('resend: only within 30 days of when it was queued', W.resendRefusal(d({ createdAt: T - 30 * DAY }), subs, T) === null && W.resendRefusal(d({ createdAt: T - 30 * DAY - 1 }), subs, T) === 'DELIVERY_TOO_OLD');
  check('resend: not an event the webhook no longer subscribes to', W.resendRefusal(d(), ['finding.status_changed'], T) === 'EVENT_NOT_SUBSCRIBED');
  // The body is the stored bytes: deliveryBody is deterministic, so a resend sends what the first series sent, under a new signature.
  const body = W.deliveryBody({ id: 'evt-1', type: 'policy.drift', sequence: 7, occurredAt: T, businessId: 'biz00000001', data: { a: 1 } });
  check('resend: a new timestamp signs the same body differently, the body itself unchanged', W.signDelivery('k'.repeat(20), '100', body) !== W.signDelivery('k'.repeat(20), '200', body) && body.includes('"id":"evt-1"') && body.includes('"sequence":7'));
}

// ── 0123 ───────────────────────────────────────────────────────────────────
{
  // 0.136 (§128) appended kev.exposure_changed in 0125; 0123 named the first six.
  check('0123: the six events for subscriptions and deliveries, in WEBHOOK_EVENTS\' order',
    j(list(/"events" <@ ARRAY\[([^\]]*)\]/)) === j(W.WEBHOOK_EVENTS.slice(0, 6)) && j(list(/"SecurityWebhookDelivery_type" CHECK \(\s*"type" IN \(([^)]*)\)\s*\)/)) === j(W.WEBHOOK_EVENTS.slice(0, 6)));
  check('0123: never the test event', !/'webhook\.test'/.test(sql));
  check('0123: the series is 0–3, with its start only after the first', /"series" BETWEEN 0 AND 3 AND \(\("series" = 0\) = \("seriesStartedAt" IS NULL\)\)/.test(sql) && W.MAX_RESENDS === 3);
  check('0123: a resend record names a final state, the next series, and is insert-only and kept',
    /"previousState" IN \('failed', 'expired'\)/.test(sql) && /"series" BETWEEN 1 AND 3/.test(sql) && /d\."series" \+ 1 = NEW\."series"/.test(sql)
      && /BEFORE UPDATE ON "SecurityWebhookResend"/.test(sql) && /BEFORE DELETE ON "SecurityWebhookResend"\s+FOR EACH ROW EXECUTE FUNCTION security_webhook_keep\(\)/.test(sql)
      && /CREATE UNIQUE INDEX "SecurityWebhookResend_deliveryId_series_key"/.test(sql));
  const fn = (sql.match(/CREATE OR REPLACE FUNCTION security_webhook_delivery_same_business\(\)[\s\S]*?END \$\$;/) ?? [''])[0];
  check('0123: 0121\'s delivery rule keeps every refusal it had',
    fn.includes("'SecurityWebhookDelivery: what was queued is never changed'") && fn.includes("'SecurityWebhookDelivery: a finished delivery stays finished'")
      && /NEW\."body" IS DISTINCT FROM OLD\."body"/.test(fn) && /NEW\."sequence" IS DISTINCT FROM OLD\."sequence"/.test(fn) && /NEW\."sourceKey" IS DISTINCT FROM OLD\."sourceKey"/.test(fn));
  check('0123: the one way back is failed/expired → pending, the next series, a resend row first, tries reset, the webhook on, the computer still the business\'s',
    /OLD\."state" IN \('failed', 'expired'\) AND NEW\."state" = 'pending'/.test(fn) && /NEW\."series" = OLD\."series" \+ 1 AND NEW\."attempts" = 0/.test(fn)
      && /FROM "SecurityWebhookResend" r WHERE r\."deliveryId" = NEW\.id AND r\."series" = NEW\."series"/.test(fn)
      && /w\."enabled" AND w\."deletedAt" IS NULL/.test(fn) && /e\."customerId" = NEW\."customerId"/.test(fn)
      && /a series starts only with a resend/.test(fn) && /a delivery is queued as its first series/.test(fn));
  check('0123: band changes: the bands, the score kinds, a change only, history only',
    j(list(/"SecurityScoreBandChange_from" CHECK \("fromBand" IS NULL OR "fromBand" IN \(([^)]*)\)\)/)) === j(S.BANDS)
      && j(list(/"SecurityScoreBandChange_to" CHECK \("toBand" IS NULL OR "toBand" IN \(([^)]*)\)\)/)) === j(S.BANDS)
      && j(list(/"SecurityScoreBandChange_score" CHECK \("score" IN \(([^)]*)\)\)/)) === j(B.SCORE_KINDS)
      && /"fromBand" IS DISTINCT FROM "toBand"/.test(sql) && /BEFORE UPDATE ON "SecurityScoreBandChange"/.test(sql)
      && /BEFORE INSERT ON "SecurityScoreBandChange"\s+FOR EACH ROW EXECUTE FUNCTION security_finding_same_business\(\)/.test(sql)
      && /DELETE FROM "SecurityScoreBandChange" WHERE "endpointId" = NEW\.id/.test(sql));
  check('0123: leaves SecurityException, its trigger and the reminder claims alone', !/ALTER TABLE "SecurityException"|ON "SecurityException"\s|"SecurityExceptionReminder"/.test(sql.replace(/^--.*$/gm, '')));
  check('0123: the source keys name the six sources', (sql.match(/\^\(finding\|exception_granted\|exception_ended\|drift\|exception_expiring\|score_band\):/g) ?? []).length === 2);
}

// ── Purity, and where the expiry counts from ───────────────────────────────
{
  const imports = (f) => [...f.matchAll(/^import\b[^;]*from '([^']+)';/gm)].map((m) => m[1]);
  const bc = src('security-center', 'band-changes.ts');
  check('band-changes.ts: one type-only import of ./scores, no clock, no environment', j(imports(bc)) === j(['./scores']) && /^import type \{ Band \} from '\.\/scores';$/m.test(bc) && !/Date\.now\(|new Date\(|process\./.test(bc.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '')));
  const sw = src('security-webhooks', 'security-webhook-sweep.service.ts');
  check('the sweep expires a delivery 72 hours after its current series began', /OR: \[\{ seriesStartedAt: null, createdAt: \{ lt: stale \} \}, \{ seriesStartedAt: \{ lt: stale \} \}\]/.test(sw));
  check('the expiring moment comes from webhooks.ts expiringAt, not from the reminder claims', /expiringAt\(/.test(sw) && !/securityExceptionReminder/.test(sw));
}

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-security-webhook-events: ${passed} passed`);
