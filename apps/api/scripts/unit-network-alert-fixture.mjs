import assert from 'node:assert/strict';
import test from 'node:test';
import { settleNetworkAlert } from './lib/network-alert-fixture.mjs';

const down = { id: 'tcp', lastStatus: 'down', lastCheckedAt: new Date(100), consecutiveFailures: 2, failuresBeforeAlert: 2 };
const up = { ...down, lastStatus: 'up', consecutiveOk: 2 };
const current = { lastSeenAt: new Date(100) };
const previous = { lastSeenAt: new Date(99) };
async function poll(read, ms) {
  assert.equal(ms, 500);
  for (let i = 0; i < 3; i++) if (await read()) return true;
  return null;
}

test('wait for the matching probe even when a previous alert is visible', async () => {
  const rows = [null, previous, current];
  await settleNetworkAlert(down, async (id) => {
    assert.equal(id, 'tcp');
    return rows.shift();
  }, poll, 500);
  assert.equal(rows.length, 0);
});

test('an absent or stale alert cannot satisfy a failed probe', async () => {
  for (const row of [null, previous]) {
    await assert.rejects(settleNetworkAlert(down, async () => row, poll, 500), /No open network alert/);
  }
});

test('two successes require resolution, including when the write is delayed', async () => {
  const rows = [current, null];
  await settleNetworkAlert(up, async () => rows.shift(), poll, 500);
  assert.equal(rows.length, 0);
  await assert.rejects(settleNetworkAlert(up, async () => current, poll, 500), /still open/);
});

test('below threshold, one success and unknown require no alert transition', async () => {
  for (const row of [{ ...down, consecutiveFailures: 1 }, { ...up, consecutiveOk: 1 }, { ...down, lastStatus: 'unknown' }]) {
    await settleNetworkAlert(row, assert.fail, assert.fail);
  }
});

test('a database error is not retried as a pending alert', async () => {
  const failure = new Error('query failed');
  await assert.rejects(settleNetworkAlert(down, async () => { throw failure; }, poll, 500), failure);
});
