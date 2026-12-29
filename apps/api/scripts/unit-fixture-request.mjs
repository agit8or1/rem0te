import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { fixtureSecret, fixtureVersion } from './lib/fixture-request.mjs';

const digest = (value) => createHash('sha256').update(value).digest('hex');

test('only canonical numeric releases reach the scratch API', () => {
  for (const v of ['0.0.0', '0.238.5', '1.23.456']) assert.equal(fixtureVersion(v), v);
  for (const v of [undefined, null, {}, ['1.2.3'], 123, '1.2', '1.2.3.4', '1..3', '01.2.3',
    '1.2.3\n', '-1.2.3', '1.2e0.3', '1.2.3+local', '1.2.9007199254740992', '12345678901.12345678901.12345678901']) {
    assert.throws(() => fixtureVersion(v), { message: 'Invalid scratch API version' });
  }
});

test('only a canonical 32-byte secret for the selected node is returned', () => {
  const value = randomBytes(32).toString('base64url');
  assert.equal(fixtureSecret(value, digest(value)), value);
  for (const expected of [undefined, null, digest(randomBytes(32))]) {
    assert.throws(() => fixtureSecret(value, expected), { message: 'Invalid scratch device state' });
  }
});

test('a matching digest cannot authorize malformed state', () => {
  for (const value of ['A'.repeat(42) + 'B', 'A'.repeat(42) + '=', 'A'.repeat(42) + '\n',
    randomBytes(31).toString('base64url'), randomBytes(33).toString('base64url')]) {
    assert.throws(() => fixtureSecret(value, digest(value)), { message: 'Invalid scratch device state' });
  }
  for (const value of [null, 42, {}, []]) assert.throws(() => fixtureSecret(value, null), /Invalid scratch device state/);
});
