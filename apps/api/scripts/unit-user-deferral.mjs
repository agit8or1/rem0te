#!/usr/bin/env node
// Tests for notices to the person at the device and deferral limits (0.253,
// §254, pm.user-deferral), run against dist:
//
//   node apps/api/scripts/unit-user-deferral.mjs
//
// The pure rules in src/patching/user-deferral.ts: the setting's bounds,
// "off" for anything unreadable, the sweep's decision for one device (wait,
// leave out, go ahead), and the API's decision on one deferral (count,
// length, deadline). No database, no portal, no network.

import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const U = require(join(here, '..', 'dist', 'patching', 'user-deferral.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

const T0 = new Date('2026-12-21T10:00:00Z');
const plus = (min) => new Date(T0.getTime() + min * 60_000);
const S = { install: true, restart: false, maxDeferrals: 2, deferralMinutes: 240, deadlineHours: 48, whenNotNotified: 'proceed' };
const notice = (over = {}) => ({
  issuedAt: T0, roundStartedAt: T0, deadlineAt: U.deadlineFor(S, T0), deferrals: 0, deferredUntil: null,
  shownAt: null, shownUser: null, continuedAt: null, cannotShow: null, notNotifiedAt: null, ...over,
});

// ── The setting ───────────────────────────────────────────────────────────────
check('a full setting parses', U.UserNoticeSettings.safeParse(S).success);
for (const [name, bad] of [
  ['too many deferrals', { ...S, maxDeferrals: 11 }],
  ['a deferral under 15 minutes', { ...S, deferralMinutes: 10 }],
  ['a deferral over 3 days', { ...S, deferralMinutes: 72 * 60 + 1 }],
  ['a deadline over 14 days', { ...S, deadlineHours: 14 * 24 + 1 }],
  ['a deadline under 1 hour', { ...S, deadlineHours: 0 }],
  ['an unknown not-notified choice', { ...S, whenNotNotified: 'skip' }],
  ['an unknown key', { ...S, userMayCancel: true }],
  ['a fractional count', { ...S, maxDeferrals: 1.5 }],
]) check(`refused: ${name}`, !U.UserNoticeSettings.safeParse(bad).success);
check('null (every policy before 0.253) is off', U.settingsOf(null) === null);
check('anything unreadable is off, never looser', U.settingsOf({ install: true }) === null && U.settingsOf('yes') === null && U.settingsOf({ ...S, maxDeferrals: 99 }) === null);
check('a setting notifying before nothing is off', U.settingsOf({ ...S, install: false, restart: false }) === null);
check('the request body takes a setting or null, nothing else', U.UserNoticeInput.safeParse({ userNotice: null }).success && U.UserNoticeInput.safeParse({ userNotice: S }).success && !U.UserNoticeInput.safeParse({}).success && !U.UserNoticeInput.safeParse({ userNotice: S, extra: 1 }).success);
check('the deadline is deadlineHours after the first notice', U.deadlineFor(S, T0).toISOString() === '2026-12-23T10:00:00.000Z');
check('settings in words', /^Notice before installs; up to 2 deferrals of 4 hours each; deadline 48 hours after the first notice; if no one could be notified it goes ahead\.$/.test(U.settingsInWords(S))
  && U.settingsInWords(null) === 'No notice to the person at the device; no deferral.'
  && /no deferral/.test(U.settingsInWords({ ...S, maxDeferrals: 0, restart: true })) && /installs and restarts/.test(U.settingsInWords({ ...S, restart: true })), U.settingsInWords(S));

// ── The sweep's decision (decideGate) ─────────────────────────────────────────
const g = (s, kind, n, now) => U.decideGate(s, kind, n, now);
check('notices off: go ahead with nothing to resolve (today\'s behaviour)', (() => { const x = g(null, 'install', null, T0); return x.go === 'proceed' && x.resolve === null; })());
check('notices off for this kind: go ahead', g(S, 'restart', null, T0).go === 'proceed');
check('notices turned off with one open: go ahead and close it', (() => { const x = g(null, 'install', notice(), T0); return x.go === 'proceed' && x.resolve === 'notices_off'; })());
check('notices on, none issued yet: wait (the caller issues it)', g(S, 'install', null, T0).go === 'wait');
check('inside the round, not shown: wait', g(S, 'install', notice(), plus(5)).go === 'wait');
check('inside the round, shown: wait for the answer', (() => { const x = g(S, 'install', notice({ shownAt: plus(1) }), plus(5)); return x.go === 'wait' && /answer/.test(x.why); })());
check('the person chose to go ahead: proceed at once, resolved continued', (() => { const x = g(S, 'install', notice({ shownAt: plus(1), continuedAt: plus(2) }), plus(3)); return x.go === 'proceed' && x.resolve === 'continued'; })());
check('shown and not answered by the end of the round: go ahead, resolved no_answer', (() => { const x = g(S, 'install', notice({ shownAt: plus(1) }), plus(15)); return x.go === 'proceed' && x.resolve === 'no_answer'; })());
check('deferred: left out until the deferral ends, with who-count in words', (() => { const x = g(S, 'install', notice({ deferrals: 1, deferredUntil: plus(240), roundStartedAt: plus(240) }), plus(100)); return x.go === 'exclude' && /Deferred by the person at the device until 2026-12-21T14:00:00Z \(1 of 2\)/.test(x.why); })());
check('a deferral that ended starts a new round: wait again', g(S, 'install', notice({ deferrals: 1, deferredUntil: plus(240), roundStartedAt: plus(240) }), plus(245)).go === 'wait');
check('the round is measured from the end of the deferral, not the first notice', g(S, 'install', notice({ deferrals: 1, deferredUntil: plus(240), roundStartedAt: plus(240) }), plus(254)).go === 'wait'
  && g(S, 'install', notice({ deferrals: 1, deferredUntil: plus(240), roundStartedAt: plus(240) }), plus(255)).go !== 'wait');
// Not notified: never recorded as shown.
{
  const x = g(S, 'install', notice(), plus(15));
  check('no tray showed it, policy goes ahead: proceed, resolved not_notified, with the reason', x.go === 'proceed' && x.resolve === 'not_notified' && /^Not notified: no tray in a signed-in session showed the notice within 15 minutes/.test(x.why), JSON.stringify(x));
  const held = g({ ...S, whenNotNotified: 'hold_until_deadline' }, 'install', notice(), plus(15));
  check('no tray showed it, policy holds: left out until the deadline, reason recorded', held.go === 'exclude' && /^Not notified/.test(held.notNotified) && /Held until the deadline, 2026-12-23T10:00:00Z/.test(held.why), JSON.stringify(held));
  const cs = g(S, 'install', notice({ cannotShow: 'the notice window could not be opened in this session' }), plus(15));
  check('a tray that could not show it: not notified, in the device\'s words', cs.resolve === 'not_notified' && /could not show the notice \(the notice window could not be opened in this session\)/.test(cs.why));
}
// The deadline overrides everything.
for (const [name, n] of [
  ['deferred past it (cannot happen, but)', notice({ deferrals: 1, deferredUntil: plus(48 * 60 + 60) })],
  ['waiting in a round', notice({ roundStartedAt: plus(48 * 60 - 5) })],
  ['held because not notified', notice({ notNotifiedAt: plus(15) })],
]) {
  const x = g({ ...S, whenNotNotified: 'hold_until_deadline' }, 'install', n, plus(48 * 60));
  check(`at the deadline (${name}): go ahead, resolved deadline`, x.go === 'proceed' && x.resolve === 'deadline', JSON.stringify(x));
}

// ── The API's decision on a deferral (decideDeferral) ─────────────────────────
const d = (s, n, now, kind = 'install') => U.decideDeferral(s, kind, n, now);
{
  const ok = d(S, notice({ shownAt: plus(1) }), plus(2));
  check('first deferral: accepted for deferralMinutes, number 1', ok.ok && ok.number === 1 && ok.until.toISOString() === plus(242).toISOString(), JSON.stringify(ok));
  check('second deferral: accepted, number 2', d(S, notice({ deferrals: 1, shownAt: plus(300) }), plus(301)).number === 2);
  const lim = d(S, notice({ deferrals: 2, shownAt: plus(600) }), plus(601));
  check('beyond the count: refused DEFERRAL_LIMIT', !lim.ok && lim.code === 'DEFERRAL_LIMIT', JSON.stringify(lim));
  const late = d(S, notice({ shownAt: plus(48 * 60) }), plus(48 * 60));
  check('at the deadline: refused DEFERRAL_DEADLINE', !late.ok && late.code === 'DEFERRAL_DEADLINE');
  const clamp = d(S, notice({ shownAt: plus(48 * 60 - 30) }), plus(48 * 60 - 30));
  check('near the deadline: clamped to it, never past it', clamp.ok && clamp.until.toISOString() === U.deadlineFor(S, T0).toISOString(), JSON.stringify(clamp));
  check('while already deferred: refused ALREADY_DEFERRED', d(S, notice({ deferrals: 1, deferredUntil: plus(240), shownAt: plus(1) }), plus(5)).code === 'ALREADY_DEFERRED');
  check('before it was shown this round: refused NOT_SHOWN', d(S, notice(), plus(2)).code === 'NOT_SHOWN');
  check('a policy with no deferrals: refused DEFERRAL_NOT_ALLOWED', d({ ...S, maxDeferrals: 0 }, notice({ shownAt: plus(1) }), plus(2)).code === 'DEFERRAL_NOT_ALLOWED');
  check('notices turned off since: refused NOTICES_OFF', d(null, notice({ shownAt: plus(1) }), plus(2)).code === 'NOTICES_OFF' && d(S, notice({ shownAt: plus(1) }), plus(2), 'restart').code === 'NOTICES_OFF');
  check('deferrals left: count, zero at the deadline, zero when off', U.deferralsLeft(S, notice({ deferrals: 1 }), plus(5)) === 1 && U.deferralsLeft(S, notice(), plus(48 * 60)) === 0 && U.deferralsLeft(null, notice(), plus(5)) === 0);
}

// ── What a device may say ─────────────────────────────────────────────────────
check('device text is made inert and bounded', U.cleanDeviceLine('a\u0007b<script>\n c'.padEnd(500, 'x'), 200).length === 200 && ![...U.cleanDeviceLine('a\u0007b<script>\n c')].some((ch) => ch === '<' || ch === '>' || ch.charCodeAt(0) < 32) && U.cleanDeviceLine('   ') === null && U.cleanDeviceLine(5) === null);
check('the four answers', JSON.stringify(U.NOTICE_ANSWERS) === JSON.stringify(['shown', 'defer', 'continue', 'cannot_show']));
check('the round waits at most 15 minutes', U.NOTICE_WAIT_MS === 15 * 60_000 && U.MAX_DEFERRALS === 10);

if (failures.length) {
  console.error(`✗ ${failures.length} failed, ${passed} passed`);
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
console.log(`✓ user deferral: ${passed} checks passed`);
