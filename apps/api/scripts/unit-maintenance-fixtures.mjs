import assert from 'node:assert/strict';
import test from 'node:test';
import { installSettled, refusedDisk, supportsDiskFixture } from './lib/maintenance-fixtures.mjs';

test('released simulators without -disk must still receive the signed envelope', () => {
  for (const tag of ['v0.64.0', 'v0.67.0', 'v0.68.3', 'v0.292.99']) {
    assert.equal(supportsDiskFixture(tag), false);
  }
  for (const tag of ['', 'v0.293.0', 'v0.296.2', 'v1.0.0']) assert.equal(supportsDiskFixture(tag), true);
  assert.throws(() => supportsDiskFixture('invalid'));
});

test('only refusal for an unknown action is valid on an older simulator', () => {
  assert.equal(refusedDisk({ outcome: 'refused', reason: 'unknown_action' }), true);
  assert.equal(refusedDisk({ outcome: 'refused', reason: 'bad_signature' }), false);
  assert.equal(refusedDisk({ outcome: 'succeeded' }), false);
  assert.equal(refusedDisk(undefined), false);
});

test('the transient dispatch claim is not the install result', () => {
  const states = [undefined, { status: 'waiting' }, { status: 'dispatched', code: 'dispatching' },
    { status: 'succeeded', code: 'nothing_eligible' }];
  assert.equal(states.find(installSettled), states[3]);
  assert.equal(installSettled({ status: 'failed' }), true);
});
