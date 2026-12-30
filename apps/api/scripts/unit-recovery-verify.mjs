#!/usr/bin/env node
// Recovery verification and the proposable rule (0.280, §287), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-recovery-verify.mjs
//
// monitoring/recovery-verify.ts is the one judgement automatic remediation
// (0.266, §269) and ClientSt0r proposals and fixes share: the monitor
// resolving the alert is the only "cleared"; a person closing it, the window
// passing or an alert never named is never success. Then
// actions/catalog.ts peerProposable: what capabilities advertises is exactly
// what a proposal is accepted for, and no action the Request path refuses as
// not direct is in it. No database.

import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const R = require(join(dist, 'monitoring', 'recovery-verify.js'));
const CAT = require(join(dist, 'actions', 'catalog.js'));

let pass = 0, fail = 0;
const t = (name, fn) => { try { fn(); pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } catch (e) { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${e.message}`); } };

const T0 = new Date('2026-12-24T10:00:00Z');
const min = (n) => new Date(T0.getTime() + n * 60_000);
const open = (lastSeenAt = min(-5)) => ({ state: 'OPEN', resolvedAt: null, resolvedById: null, lastSeenAt });

console.log('\njudgeRecovery: the shared judgement');
t('the monitor resolving the alert is cleared; a person resolving it is not', () => {
  assert.equal(R.judgeRecovery({ state: 'RESOLVED', resolvedAt: min(2), resolvedById: null }, { resultAt: T0, verifyBy: min(10), now: min(3) }), 'cleared');
  assert.equal(R.judgeRecovery({ state: 'RESOLVED', resolvedAt: min(2), resolvedById: 'u1' }, { resultAt: T0, verifyBy: min(10), now: min(3) }), 'resolved_by_person');
});
t('open past the window is still_open; acknowledged counts as open', () => {
  assert.equal(R.judgeRecovery(open(), { resultAt: T0, verifyBy: min(10), now: min(10) }), 'still_open');
  assert.equal(R.judgeRecovery({ ...open(), state: 'ACKNOWLEDGED' }, { resultAt: T0, verifyBy: min(10), now: min(11) }), 'still_open');
});
t('inside the window: observed_open only when the monitor saw the problem after the result, else waiting', () => {
  assert.equal(R.judgeRecovery(open(min(1)), { resultAt: T0, verifyBy: min(10), now: min(2) }), 'observed_open');
  assert.equal(R.judgeRecovery(open(min(-1)), { resultAt: T0, verifyBy: min(10), now: min(2) }), 'waiting');
  assert.equal(R.judgeRecovery(open(T0), { resultAt: T0, verifyBy: min(10), now: min(2) }), 'waiting', 'the same instant is not after');
  assert.equal(R.judgeRecovery({ state: 'OPEN', resolvedAt: null, resolvedById: null }, { resultAt: T0, verifyBy: null, now: min(2) }), 'waiting');
});

console.log('\nremediationOutcome: automatic remediation reads it exactly as 0.266 did');
t('cleared → cleared/monitor_cleared; a person → not_cleared/resolved_by_person; window → not_cleared/still_open; else nothing yet', () => {
  assert.deepEqual(R.remediationOutcome('cleared'), { state: 'cleared', code: 'monitor_cleared' });
  assert.deepEqual(R.remediationOutcome('resolved_by_person'), { state: 'not_cleared', code: 'resolved_by_person' });
  assert.deepEqual(R.remediationOutcome('still_open'), { state: 'not_cleared', code: 'still_open' });
  assert.equal(R.remediationOutcome('observed_open'), null, 'an attempt keeps waiting for its window, as before');
  assert.equal(R.remediationOutcome('waiting'), null);
});
t('auto-remediation calls the shared judgement and keeps no copy of it', () => {
  const src = readFileSync(join(here, '..', 'src', 'auto-remediation', 'auto-remediation.service.ts'), 'utf8');
  assert.match(src, /remediationOutcome\(judgeRecovery\(t\.alert, /);
  assert.doesNotMatch(src, /t\.alert\.state === 'RESOLVED'/);
});

console.log('\nintegrationVerdict: a ClientSt0r proposal or fix');
const job = (over = {}) => ({ status: 'SUCCEEDED', endpointId: 'ep1', resultAt: T0, updatedAt: T0, recoveryAlertId: 'al1', recoveryVerifyBy: null, ...over });
const alertOn = (a, endpointId = 'ep1') => ({ ...a, endpointId });
t('not finished yet: pending, not final, no window', () => {
  for (const status of ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED']) assert.deepEqual(R.integrationVerdict(job({ status }), alertOn(open()), min(1), 15), { verification: 'pending', reason: null, verifyBy: null, final: false });
});
t('did not succeed: no verdict at all (its failure is its status), final', () => {
  for (const status of ['FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'UNKNOWN', 'EXPIRED', 'CANCELED', 'REJECTED']) {
    const v = R.integrationVerdict(job({ status }), alertOn(open()), min(1), 15);
    assert.equal(v.verification, null); assert.equal(v.final, true); assert.equal(v.reason, `action_${status.toLowerCase()}`);
  }
});
t('succeeded with no alert named: unavailable, never verified', () => {
  const v = R.integrationVerdict(job({ recoveryAlertId: null }), null, min(1), 15);
  assert.equal(v.verification, 'unavailable'); assert.equal(v.reason, 'no_alert_named'); assert.equal(v.final, true);
  assert.equal(v.verifyBy.toISOString(), min(15).toISOString());
});
t('the alert gone, or on another computer: unavailable', () => {
  assert.equal(R.integrationVerdict(job(), null, min(1), 15).reason, 'alert_missing');
  assert.equal(R.integrationVerdict(job(), alertOn(open(), 'ep2'), min(1), 15).reason, 'alert_missing');
});
t('succeeded, the monitor not yet looking again: pending with its window', () => {
  const v = R.integrationVerdict(job(), alertOn(open(min(-1))), min(1), 15);
  assert.deepEqual([v.verification, v.final, v.verifyBy.toISOString()], ['pending', false, min(15).toISOString()]);
});
t('succeeded, the monitor still sees the problem: unresolved (not final inside the window), then verified when it clears', () => {
  let v = R.integrationVerdict(job(), alertOn(open(min(2))), min(3), 15);
  assert.deepEqual([v.verification, v.reason, v.final], ['unresolved', 'still_open', false]);
  v = R.integrationVerdict(job({ recoveryVerifyBy: v.verifyBy }), alertOn({ state: 'RESOLVED', resolvedAt: min(5), resolvedById: null, lastSeenAt: min(2) }), min(6), 15);
  assert.deepEqual([v.verification, v.reason, v.final], ['verified', 'monitor_cleared', true]);
});
t('the window closes with the alert open: unresolved if the monitor looked after the result, unavailable if it never did', () => {
  let v = R.integrationVerdict(job({ recoveryVerifyBy: min(15) }), alertOn(open(min(4))), min(16), 15);
  assert.deepEqual([v.verification, v.reason, v.final], ['unresolved', 'still_open', true]);
  v = R.integrationVerdict(job({ recoveryVerifyBy: min(15) }), alertOn(open(min(-4))), min(16), 15);
  assert.deepEqual([v.verification, v.reason, v.final], ['unavailable', 'not_evaluated', true]);
});
t('a person closing the alert is unavailable, never verified', () => {
  const v = R.integrationVerdict(job(), alertOn({ state: 'RESOLVED', resolvedAt: min(2), resolvedById: 'u1', lastSeenAt: min(-1) }), min(3), 15);
  assert.deepEqual([v.verification, v.reason], ['unavailable', 'resolved_by_person']);
});
t('the result time falls back to updatedAt; the window is kept once set', () => {
  const v = R.integrationVerdict(job({ resultAt: null, updatedAt: min(1), recoveryVerifyBy: min(7) }), alertOn(open(min(-1))), min(2), 15);
  assert.equal(v.verifyBy.toISOString(), min(7).toISOString());
});
t('recoveryWindowMinutes: 1–1440 whole minutes, 15 otherwise', () => {
  assert.equal(R.recoveryWindowMinutes(undefined), 15); assert.equal(R.recoveryWindowMinutes('1'), 1); assert.equal(R.recoveryWindowMinutes('1440'), 1440);
  for (const bad of ['0', '1441', '2.5', '-3', 'x', '']) assert.equal(R.recoveryWindowMinutes(bad), 15, bad);
});
t('the four words, and nothing else, are verdicts', () => assert.deepEqual([...R.RECOVERY_VERDICTS], ['pending', 'verified', 'unresolved', 'unavailable']));

console.log('\npeerProposable: what is advertised is what is accepted');
t('only integration-allowed AND direct actions; today exactly windows.service.start@1', () => {
  assert.deepEqual(CAT.peerProposableIds(), ['windows.service.start@1']);
  for (const a of CAT.CATALOG) assert.equal(CAT.peerProposable(a), a.integration && a.direct, `${a.id}@${a.version}`);
});
t('windows.update.install@1 is integration-allowed but not direct, so it is not proposable', () => {
  const u = CAT.catalogEntry('windows.update.install', 1);
  assert.ok(u && u.integration === true && u.direct === false);
  assert.equal(CAT.peerProposable(u), false);
  assert.ok(!CAT.peerProposableIds().includes('windows.update.install@1'));
});
t('an unknown action, null or undefined is not proposable', () => {
  assert.equal(CAT.peerProposable(null), false); assert.equal(CAT.peerProposable(undefined), false); assert.equal(CAT.peerProposable(CAT.catalogEntry('windows.shell.run', 1)), false);
});
t('the revision 3 example capabilities list the same actions', () => {
  const ex = JSON.parse(readFileSync(join(here, '..', '..', '..', 'docs/contracts/ticket-rmm-v1/examples/revision-3/capabilities.json'), 'utf8'));
  assert.deepEqual(ex.response.body.features.actions, CAT.peerProposableIds());
});

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
