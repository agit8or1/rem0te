import assert from 'node:assert/strict';
import test from 'node:test';
import { ageAppControlHistory, networkFixtureEnv, hasScheduleAudit, handoverComplete } from './lib/fixture-isolation.mjs';

test('monitoring keeps the network tick but never starts a WinGet refresh', () => {
  for (const value of [undefined, 'off', 'on']) {
    const parent = Object.freeze({ NETWORK_MONITOR_SWEEP: 'off', METRIC_SWEEP: 'off', MSA_GRANTS: 'fixture',
      INTEGRATION_PEERS_FILE: 'fixture', NETWORK_MONITOR_TICK_SECONDS: '1', ...(value ? { WINGET_INDEX_SWEEP: value } : {}) });
    assert.deepEqual(networkFixtureEnv(parent), {
      MONITOR_SWEEP: 'on', METRIC_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', NETWORK_MONITOR_TICK_SECONDS: '1',
    });
  }
});

const history = { baseline: 'read-z', firstJob: 'apply-b', firstRead: 'read-c', repeatJob: 'apply-a', repeatRead: 'read-a' };
const now = Date.UTC(2026, 11, 27);
function fixture(count = 1) {
  const rows = [];
  const table = { async updateMany(row) { rows.push(row); return { count }; } };
  return { rows, $transaction: (run) => run({ diagnosticRun: table, actionTarget: table }) };
}

test('the latest read is after both applies but before the audit period ends', async () => {
  const db = fixture();
  await ageAppControlHistory(db, 'test-device', history, now);
  assert.deepEqual(db.rows.map(({ where }) => where.id ?? where.jobId), Object.values(history));
  const times = db.rows.map(({ data }) => (data.completedAt ?? data.resultAt).getTime());
  assert.ok(times.every((t, i) => !i || t > times[i - 1]));
  const end = times[3] + 14 * 86_400_000;
  assert.ok(times[4] < end && end < now);
  for (const { where, data } of db.rows) {
    assert.equal(where.endpointId, 'test-device');
    if (where.jobId) {
      assert.equal(where.job.actionId, 'windows.applocker.apply');
      assert.equal(where.status, 'SUCCEEDED');
      assert.equal(+data.createdAt, +data.resultAt);
    } else {
      assert.equal(where.status, 'COMPLETED');
      assert.equal(where.key, 'app_control_audit');
    }
  }
});

test('an incomplete or ambiguous history fails instead of backdating unrelated rows', async () => {
  for (const count of [0, 2]) await assert.rejects(ageAppControlHistory(fixture(count), 'test-device', history, now), /exactly one/);
  for (const repeatRead of [undefined, history.baseline]) {
    const db = fixture();
    await assert.rejects(ageAppControlHistory(db, 'test-device', { ...history, repeatRead }, now), /Incomplete/);
    assert.deepEqual(db.rows, []);
  }
});

test('a finished delivery can precede its exact schedule audit event', async () => {
  const pauses = [];
  let reads = 0;
  const db = { activityLog: { async findFirst({ where }) {
    assert.deepEqual(where, {
      resource: 'report_schedule', resourceId: 'schedule-c', action: 'REPORT_SCHEDULE_FAILED',
      AND: [{ metadata: { path: ['period'], equals: 'week-1' } },
        { metadata: { path: ['reason'], equals: 'EXPORT_TOO_LARGE' } }],
    });
    return ++reads === 3 ? { id: 'entry' } : null;
  } } };
  assert.equal(await hasScheduleAudit(db, 'schedule-c', 'week-1', 'REPORT_SCHEDULE_FAILED',
    'reason', 'EXPORT_TOO_LARGE', async ms => pauses.push(ms)), true);
  assert.deepEqual(pauses, [100, 100]);
});

test('a missing sent audit event still fails after a bounded wait', async () => {
  let reads = 0;
  const db = { activityLog: { async findFirst({ where }) {
    reads++;
    assert.equal(where.action, 'REPORT_SCHEDULE_SENT');
    assert.deepEqual(where.AND[1], { metadata: { path: ['format'], equals: 'csv' } });
    return null;
  } } };
  assert.equal(await hasScheduleAudit(db, 'schedule-f', 'week-1', 'REPORT_SCHEDULE_SENT',
    'format', 'csv', async () => {}), false);
  assert.equal(reads, 51);
});

test('an absent schedule or period cannot broaden the query and database errors propagate', async () => {
  const db = { activityLog: { async findFirst() { throw new Error('read failed'); } } };
  const args = ['REPORT_SCHEDULE_SENT', 'format', 'csv', async () => {}];
  assert.equal(await hasScheduleAudit(db, undefined, 'week-1', ...args), false);
  assert.equal(await hasScheduleAudit(db, 'schedule-f', undefined, ...args), false);
  await assert.rejects(hasScheduleAudit(db, 'schedule-f', 'week-1', ...args), /read failed/);
});

test('handover requires the exact incoming policy and revocation of its predecessor', async () => {
  let current = 'other';
  const running = async (id) => { assert.equal(id, 'series'); return { id: current }; };
  const reads = [null, { status: 'ACTIVE' }, { status: 'REVOKED' }];
  const db = { patchPolicy: { findUnique: async ({ where }) => {
    assert.deepEqual(where, { id: 'old' });
    return reads.shift();
  } } };
  const complete = () => handoverComplete(db, running, 'series', 'new', 'old');
  assert.equal(await complete(), false);
  assert.equal(reads.length, 3);
  current = 'new';
  assert.equal(await complete(), false);
  assert.equal(await complete(), false);
  assert.equal(await complete(), true);
  assert.equal(await handoverComplete(db, running, 'series', 'new', 'new'), false);
  db.patchPolicy.findUnique = async () => { throw new Error('read failed'); };
  await assert.rejects(complete(), /read failed/);
});

test('security delivery waits for the audit for this report, schedule and period', async () => {
  let reads = 0;
  const db = { activityLog: { findFirst: async ({ where }) => {
    assert.deepEqual(where, { resource: 'report_schedule', resourceId: 'security-id',
      action: 'REPORT_SCHEDULE_SENT', AND: [
        { metadata: { path: ['period'], equals: 'week-2' } },
        { metadata: { path: ['report'], equals: 'security-summary' } },
      ] });
    return ++reads === 2 ? { id: 'audit' } : null;
  } } };
  assert.equal(await hasScheduleAudit(db, 'security-id', 'week-2', 'REPORT_SCHEDULE_SENT',
    'report', 'security-summary', async () => {}), true);
  assert.equal(reads, 2);
});
