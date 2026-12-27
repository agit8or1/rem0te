import assert from 'node:assert/strict';
import test from 'node:test';
import { sampleRateWindow } from './lib/sync-rate-sample.mjs';

async function sample(count, start = 1000) {
  let elapsed = 0;
  const result = await sampleRateWindow(start, () => count(elapsed), async ms => { elapsed += ms; }, () => start + elapsed);
  return { ...result, elapsed };
}

test('a delayed fifth send still needs six seconds without a sixth', async () => {
  const slow = ms => ms < 8250 ? 3 : 5;
  assert.equal(slow(6000), 3);
  assert.deepEqual(await sample(slow), { ok: true, sent: 5, elapsed: 14250 });
});

test('a sixth delivery fails even near the end of the observation', async () => {
  assert.equal((await sample(ms => ms < 6000 ? 5 : 6)).reason, 'over budget');
});

test('an exhausted worker cannot pass by reaching the next minute', async () => {
  assert.equal((await sample(ms => ms < 4000 ? 3 : 5, 56000)).reason, 'window changed');
  assert.equal((await sample(() => 5, 55000)).ok, false);
});

test('too few deliveries stop the sample at its deadline', async () => {
  const result = await sample(() => 3);
  assert.equal(result.ok, false);
  assert.equal(result.elapsed, 30000);
});
