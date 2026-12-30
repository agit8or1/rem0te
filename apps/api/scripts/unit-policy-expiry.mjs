#!/usr/bin/env node
// Tests for signed policy expiry (0.188, R05, §178), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-policy-expiry.mjs
//
// The owner's decision of 2026-12-10, reversing part of §76 (0.63): a new
// signed policy expires after 90 days by default, inside the signer's 90-day
// cap; "never expires" is an explicit exception (never with an expiry, a
// step-up under policy.neverexpire, which asks by default, audited, reviewed
// every 90 days); reminders 14, 3 and 1 days before an expiry or a review;
// the upgrade keeps existing never-expiring policies and flags them. Pure
// module, the step-up key, the DTOs, the documents the signer would see, and
// migration 0160. No database.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const X = dist('policy-expiry', 'policy-expiry.js');
const C = dist('security-controls', 'confirm-catalog.js');
const R = dist('security-controls', 'review.js');
const PP = dist('actions', 'patch-policy.js');
const AP = dist('actions', 'automation-policy.js');
const A = dist('patching', 'assignment.js');
const POL = dist('patching', 'policies.service.js');
const AUT = dist('automation', 'automation.service.js');
const RW = dist('restart-windows', 'restart-windows.service.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const DAY = 86_400_000;
const NOW = Date.UTC(2026, 11, 10, 12, 0, 0);

// ── The default and the exception ──────────────────────────────────────────
check('the default is 90 days, the signer\'s cap (MAX_POLICY_DAYS)', X.DEFAULT_POLICY_DAYS === 90 && PP.MAX_POLICY_DAYS === 90 && AP.MAX_AUTOMATION_DAYS === 90);
check('nothing said: 90 days, marked as the default', j(X.expiryChoice({})) === j({ ok: true, never: false, days: 90, defaulted: true }));
check('an expiry asked for is kept (1..90)', j(X.expiryChoice({ expiresInDays: 30 })) === j({ ok: true, never: false, days: 30, defaulted: false }) && X.expiryChoice({ expiresInDays: 1 }).days === 1 && X.expiryChoice({ expiresInDays: 90 }).days === 90);
check('above the cap, below the floor, or not whole: refused, never clamped', ['BAD_EXPIRY', 'BAD_EXPIRY', 'BAD_EXPIRY', 'BAD_EXPIRY'].every((c, i) => X.expiryChoice({ expiresInDays: [91, 0, 1.5, -3][i] }).code === c));
check('a restart window\'s floor of 7 days holds (minDays)', X.expiryChoice({ expiresInDays: 6 }, 90, 7).ok === false && X.expiryChoice({}, 90, 7).days === 90);
check('the exception: neverExpires: true alone', j(X.expiryChoice({ neverExpires: true })) === j({ ok: true, never: true }));
check('both at once is refused (EXPIRY_CONFLICT), never resolved either way', X.expiryChoice({ neverExpires: true, expiresInDays: 30 }).code === 'EXPIRY_CONFLICT' && X.expiryChoice({ neverExpires: true, expiresInDays: 90 }).ok === false);
check('neverExpires: false or anything but true is refused', X.expiryChoice({ neverExpires: false }).code === 'BAD_EXPIRY' && X.expiryChoice({ neverExpires: 'yes' }).code === 'BAD_EXPIRY');
check('a caller cap below 90 bounds the default too', X.expiryChoice({}, 30).days === 30);

// The request schemas: absent means 90, never is a literal, never preselected.
const pol = { businessId: 'biz000001', name: 'P1 policy', rings: [['ep0000001']], allow: { classifications: ['0fa1201d-4330-4fa8-8ae9-b877473b6441'] }, window: { days: ['sat'], start: '02:00', end: '04:00', timezone: 'UTC' }, soakHours: 0, failureThreshold: 0, reason: 'because' };
check('CreatePolicyDto: no expiry fields parse (the default applies in the service), neverExpires only true', POL.CreatePolicyDto.safeParse(pol).success && POL.CreatePolicyDto.safeParse({ ...pol, neverExpires: true }).success && !POL.CreatePolicyDto.safeParse({ ...pol, neverExpires: false }).success && !POL.CreatePolicyDto.safeParse({ ...pol, expiresInDays: 91 }).success);
check('CreatePolicyDto has no default for neverExpires (never preselected)', POL.CreatePolicyDto.parse(pol).neverExpires === undefined && POL.CreatePolicyDto.parse(pol).expiresInDays === undefined);
check('CreateAutomationDto: neverExpires is a literal true, optional', AUT.CreateAutomationDto.shape.neverExpires.safeParse(true).success && !AUT.CreateAutomationDto.shape.neverExpires.safeParse(false).success && AUT.CreateAutomationDto.shape.neverExpires.safeParse(undefined).success);
const win = RW.SetWindowDto.options.find((o) => o.shape.mode.value === 'window');
check('SetWindowDto (restart windows): neverExpires literal true, expiresInDays 7..90', win.shape.neverExpires.safeParse(true).success && !win.shape.neverExpires.safeParse(false).success && !win.shape.expiresInDays.safeParse(6).success && win.shape.expiresInDays.safeParse(7).success);
check('CreateSeriesDto refuses expiresInDays and takes neverExpires: true only', !A.CreateSeriesDto.shape.expiresInDays && A.CreateSeriesDto.shape.neverExpires.safeParse(true).success && !A.CreateSeriesDto.shape.neverExpires.safeParse(false).success);

// Series revisions.
check('seriesExpiry: a new series\' revisions expire after 90 days', j(A.seriesExpiry({})) === j({ expiresInDays: 90 }));
check('seriesExpiry: an old series\' own days are kept', j(A.seriesExpiry({ expiresInDays: 30 })) === j({ expiresInDays: 30 }));
check('seriesExpiry: the exception never expires', j(A.seriesExpiry({ neverExpires: true })) === j({ neverExpires: true }));
check('SeriesSettings accepts what 0160 writes into an active series ({ neverExpires: true })', A.SeriesSettings.safeParse({ allow: pol.allow, window: pol.window, reason: 'kept', neverExpires: true }).success);
const rev = (expiresAt, ex) => A.revisionDecision({ now: new Date(NOW), desired: { fingerprint: 'f' }, current: { fingerprint: 'f', expiresAt, status: 'ACTIVE' }, pending: null, rejected: null, settle: { fingerprint: null, since: null }, lastClaimAt: null, midRing: false, expiresInDays: ex });
check('a 90-day revision is renewed (a new revision, approved as before) 7 days before it ends', rev(new Date(NOW + 6 * DAY), undefined).act === 'propose' && rev(new Date(NOW + 6 * DAY), undefined).trigger === 'renewal' && rev(new Date(NOW + 30 * DAY), undefined).act === 'none');
check('a never-expiring revision is never renewed', rev(null, undefined).act === 'none');

// What the signer is handed is unchanged: exactly one of the two fields, and the 90-day cap.
const created = new Date(NOW).toISOString();
const at90 = new Date(NOW + 90 * DAY).toISOString();
check('a 90-day document passes the shared expiry rule (the signer\'s own)', PP.expiryProblem({ createdAt: created, expiresAt: at90 }, new Date(NOW), 90, 'policy') === null);
check('a never document passes; a 91-day one is expiry_too_far; both is expiry_conflict', PP.expiryProblem({ createdAt: created, expiry: 'never' }, new Date(NOW), 90, 'policy') === null
  && PP.expiryProblem({ createdAt: created, expiresAt: new Date(NOW + 91 * DAY).toISOString() }, new Date(NOW), 90, 'policy')?.reason === 'expiry_too_far'
  && PP.expiryProblem({ createdAt: created, expiresAt: at90, expiry: 'never' }, new Date(NOW), 90, 'policy')?.reason === 'expiry_conflict');
check('expiryMsOf: a 90-day document stops at its date; never is Infinity', PP.expiryMsOf({ expiresAt: at90 }) === NOW + 90 * DAY && PP.expiryMsOf({ expiry: 'never' }) === Infinity);

// ── The step-up key ───────────────────────────────────────────────────────
const key = C.CONFIRM_CATALOG.find((f) => f.key === 'policy.neverexpire');
check('policy.neverexpire is in the catalog and asks by default (the owner\'s decision)', key && key.default === 'ask' && X.NEVER_EXPIRE_KEY === 'policy.neverexpire');
check('it is configurable (not always-ask), so confirm.relax can turn it off', !C.ALWAYS_ASK.some((f) => f.key === 'policy.neverexpire'));
// 0.270 (§273): network.allowlist is the third (the owner's decision, 2026-12-23).
// 0.271 (§274): connect.pair is the fourth (the Connect protocol's step-up at pairing; the owner's decision).
// 0.297 (§304): connect.killswitch.release is the fifth (releasing the Connect kill switch; the owner's decision, 2026-12-24).
// 0.322 (§340, the owner's decision of 2026-12-30): credential.reveal, monitoring.eventcollect, apikey.create and temporary.activate too, on a new installation.
check('exactly nine keys ask by default, policy.neverexpire among them', j(C.CONFIRM_CATALOG.filter((f) => f.default === 'ask').map((f) => f.key).sort()) === j(['apikey.create', 'connect.killswitch.release', 'connect.pair', 'credential.reveal', 'monitoring.eventcollect', 'network.allowlist', 'policy.neverexpire', 'temporary.activate', 'terminal.open']));
const refuses = (fn) => { try { fn(); return false; } catch (e) { return e?.response?.code === 'STEP_UP_REQUIRED'; } };
check('with no rows, the exception asks; a fresh method passes', R.confirmRequired('policy.neverexpire') && refuses(() => R.assertFresh(null, { action: 'policy.neverexpire' })) && !refuses(() => R.assertFresh('totp', { action: 'policy.neverexpire' })));

// ── Reviews ───────────────────────────────────────────────────────────────
check('a review is due 90 days after the exception or the last review', X.REVIEW_EVERY_DAYS === 90 && X.reviewDueFrom(NOW) === NOW + 90 * DAY);
check('the upgrade puts the first review 30 days out', X.UPGRADE_REVIEW_DAYS === 30);
const st = (o) => X.reviewState({ never: true, reviewDueAt: null, reviewedAt: null, legacy: false, ...o }, NOW);
check('review state: a policy that expires has none', X.reviewState({ never: false, reviewDueAt: NOW + DAY, reviewedAt: null, legacy: false }, NOW) === 'not_applicable');
check('review state: overdue needs review (and still stands: a review is never an expiry)', st({ reviewDueAt: NOW - 1 }) === 'needs_review');
check('review state: kept from before 0.188 and never reviewed needs review at once', st({ reviewDueAt: NOW + 30 * DAY, legacy: true }) === 'needs_review');
check('review state: within 14 days is due soon; beyond is reviewed', st({ reviewDueAt: NOW + 10 * DAY }) === 'review_due_soon' && st({ reviewDueAt: NOW + 60 * DAY, reviewedAt: NOW - DAY }) === 'reviewed');
const view = X.neverExpireView({ expiresAt: null, neverExpireById: 'u1', neverExpireAt: new Date(NOW), neverExpireLegacy: false, reviewDueAt: new Date(NOW + 90 * DAY), reviewedAt: null, reviewedById: null }, NOW);
check('the exception is shown on the policy: who, when, review due', view && view.grantedById === 'u1' && view.grantedAt.getTime() === NOW && view.review === 'reviewed');
check('a policy that expires shows no exception', X.neverExpireView({ expiresAt: new Date(NOW + DAY), neverExpireById: null, neverExpireAt: null, neverExpireLegacy: false, reviewDueAt: null, reviewedAt: null, reviewedById: null }, NOW) === null);

// ── Reminders ─────────────────────────────────────────────────────────────
check('thresholds are 14, 3 and 1', j(X.REMINDER_DAYS) === j([14, 3, 1]) && X.REMIND_WITHIN_MS === 14 * DAY);
const P90 = { dueAt: NOW + 90 * DAY, since: NOW };
check('90 days out: no reminder yet', X.dueReminder(P90, [], NOW) === null);
check('14 days before: the 14-day reminder', X.dueReminder(P90, [], NOW + 76 * DAY) === 14);
check('3 and 1 days before, each once', X.dueReminder(P90, [14], NOW + 87 * DAY) === 3 && X.dueReminder(P90, [14, 3], NOW + 89 * DAY + 1) === 1 && X.dueReminder(P90, [14, 3, 1], NOW + 89 * DAY + 2) === null);
check('only the smallest threshold crossed: first seen two days before gets the 3-day one', X.dueReminder(P90, [], NOW + 88 * DAY) === 3);
check('never a larger one after a smaller', X.dueReminder(P90, [1], NOW + 77 * DAY) === null);
check('none for a threshold the period never lived past (a 10-day policy gets no 14-day reminder)', X.dueReminder({ dueAt: NOW + 10 * DAY, since: NOW }, [], NOW) === null && X.dueReminder({ dueAt: NOW + 10 * DAY, since: NOW }, [], NOW + 7 * DAY) === 3);
check('none once it is due or past', X.dueReminder(P90, [], NOW + 90 * DAY) === null && X.dueReminder(P90, [], NOW + 91 * DAY) === null);
const m1 = X.reminderMail({ kind: 'patch_policy', policyId: 'a'.repeat(32), name: 'Weekly\ninjected', customerId: 'biz000001', reason: 'expiry', dueAt: NOW + 3 * DAY, days: 3 });
const m2 = X.reminderMail({ kind: 'automation_policy', policyId: 'b'.repeat(32), name: 'Nightly', customerId: 'biz000001', reason: 'review', dueAt: NOW + DAY, days: 1 });
check('the expiry mail names the policy, the id, the customer and the date, and how to renew (approved as before)', /expires in 3 days or less/.test(m1.subject) && m1.text.includes('a'.repeat(32)) && m1.text.includes('biz000001') && /approved as before/.test(m1.text) && !/\n.*injected\n/.test(m1.text.split('\n')[0]));
check('a name\'s control characters never reach the mail as a line break', !m1.text.split('\n')[0].includes('\n') && m1.text.split('\n')[0].includes('Weekly injected'));
check('the review mail says a review is a prompt, never an expiry', /due for review within a day/.test(m2.subject) && /not an expiry/.test(m2.text));

// ── Purity and migration 0160 ─────────────────────────────────────────────
const src = readFileSync(join(here, '..', 'src', 'policy-expiry', 'policy-expiry.ts'), 'utf8');
const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
check('policy-expiry.ts is pure: no import, no clock, no environment', !/^import\b/m.test(src) && !/Date\.now\(|new Date\(\)|performance\.now|process\.|require\(/.test(code));
const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0160_policy_expiry', 'migration.sql'), 'utf8');
const days = /"PolicyExpiryReminder_days_check" CHECK \("days" IN \(([^)]*)\)\)/.exec(sql)?.[1];
check('0160: the threshold CHECK is REMINDER_DAYS, in order', days && j(days.split(',').map((x) => Number(x.trim()))) === j(X.REMINDER_DAYS), days);
const kinds = /"PolicyExpiryReminder_kind_check" CHECK \("policyKind" IN \(([^)]*)\)\)/.exec(sql)?.[1];
check('0160: the kind CHECK is POLICY_KINDS, in order', kinds && j(kinds.split(',').map((x) => x.trim().replace(/'/g, ''))) === j(X.POLICY_KINDS), kinds);
const reasons = /"PolicyExpiryReminder_reason_check" CHECK \("reason" IN \(([^)]*)\)\)/.exec(sql)?.[1];
check('0160: the reason CHECK is REMINDER_REASONS, in order', reasons && j(reasons.split(',').map((x) => x.trim().replace(/'/g, ''))) === j(X.REMINDER_REASONS), reasons);
check('0160: one claim per policy, reason, due date and threshold; never updated', /CREATE UNIQUE INDEX "PolicyExpiryReminder_policyKind_policyId_reason_dueAt_days_key" ON "PolicyExpiryReminder"\("policyKind", "policyId", "reason", "dueAt", "days"\);/.test(sql) && /BEFORE UPDATE ON "PolicyExpiryReminder"/.test(sql));
const noComments = sql.replace(/^--.*$/gm, '');
check('0160 keeps existing never-expiring policies: it never sets expiresAt, never revokes, never deletes', !/SET[^;]*"expiresAt"\s*=/.test(noComments) && !/"status"\s*=\s*'(REVOKED|EXPIRED)'/.test(noComments.replace(/WHERE[^;]*/g, '')) && !/\bDELETE FROM\b/.test(noComments));
check('0160 flags them for review, due 30 days from the upgrade (UPGRADE_REVIEW_DAYS)', (noComments.match(/"neverExpireLegacy" = true/g) ?? []).length === 3 && (noComments.match(/CURRENT_TIMESTAMP \+ interval '30 days'/g) ?? []).length === 3);
check('0160 keeps every active series never expiring ({ neverExpires: true }) and drops its pre-0.63 days', /\("settings"::jsonb - 'expiresInDays'\) \|\| '\{"neverExpires": true\}'::jsonb/.test(noComments));
check('0160: the exception is all or nothing and only on a policy that never expires', /"PatchPolicy_never_expire_check" CHECK \(\("neverExpireById" IS NULL\) = \("neverExpireAt" IS NULL\) AND \("neverExpireAt" IS NULL OR "expiresAt" IS NULL\)\)/.test(sql)
  && /"AutomationPolicy_never_expire_check" CHECK \(\("neverExpireById" IS NULL\) = \("neverExpireAt" IS NULL\) AND \("neverExpireAt" IS NULL OR "expiresAt" IS NULL\)\)/.test(sql));
check('0160 adds the three audit actions', ['POLICY_NEVER_EXPIRE_GRANTED', 'POLICY_REVIEWED', 'POLICY_EXPIRY_REMINDED'].every((a) => sql.includes(`ADD VALUE IF NOT EXISTS '${a}'`)));

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ unit-policy-expiry: ${passed} passed`);
