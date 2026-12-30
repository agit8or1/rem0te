import assert from 'node:assert/strict';
import test from 'node:test';
import { ageAppControlHistory, committedNetworkAlert, networkFixtureEnv, hasScheduleAudit } from './lib/fixture-isolation.mjs';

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

function pendingAlert(rows, suppressed = true) {
  const poll = async (read) => {
    while (rows.length) {
      const alert = await read();
      if (alert) return alert;
    }
    return null;
  };
  return committedNetworkAlert(poll, async (id) => {
    assert.equal(id, 'tcp');
    return rows.shift();
  }, 'tcp', suppressed);
}

test('a monitor check can commit before its alert and suppression flag', async () => {
  const open = { id: 'first', suppressed: false };
  const held = { ...open, suppressed: true };
  assert.equal(await pendingAlert([null, open], false), open);
  assert.equal(await pendingAlert([null, open, held]), held);
  assert.equal(await pendingAlert([null, null]), null);
  assert.equal(await pendingAlert([open, open]), null);
});

test('a replacement alert cannot satisfy the suppression check', async () => {
  await assert.rejects(pendingAlert([{ id: 'first' }, { id: 'second', suppressed: true }]), /alert changed/);
});
