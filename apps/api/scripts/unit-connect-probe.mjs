import assert from 'node:assert/strict';
import test from 'node:test';
import { settledProbe } from './lib/connect-probe.mjs';

test('a probe in flight is sampled again without inventing its result', async () => {
  const open = { circuit: 'open', nextProbeAt: new Date() };
  const states = [{ circuit: 'half_open' }, open];
  const waits = [];
  assert.equal(await settledProbe(() => states.shift(), ms => waits.push(ms)), open);
  assert.deepEqual(waits, [100]);
});

test('a stuck probe never passes for an open circuit', async () => {
  let reads = 0;
  const state = await settledProbe(() => { reads++; return { circuit: 'half_open' }; }, () => {});
  assert.equal(state.circuit, 'half_open');
  assert.equal(reads, 6);
});

test('closed, missing and incomplete states and read errors are never retried', async () => {
  for (const state of [null, { circuit: 'closed' }, { circuit: 'open', nextProbeAt: null }]) {
    assert.equal(await settledProbe(() => state, () => assert.fail('unexpected retry')), state);
  }
  await assert.rejects(settledProbe(async () => { throw new Error('read failed'); }), /read failed/);
});
