import assert from 'node:assert/strict';
import test from 'node:test';
import { ageAppControlHistory, networkFixtureEnv } from './lib/fixture-isolation.mjs';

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
