import assert from 'node:assert/strict';
import test from 'node:test';
import { refusedDisk, supportsDiskFixture } from './lib/maintenance-fixtures.mjs';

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
