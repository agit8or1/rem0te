import assert from 'node:assert/strict';
import test from 'node:test';
import { checkedWithAlert, healthPair, settledConsole } from './lib/fixture-observations.mjs';

test('a checked monitor can precede its alert', async () => {
  const monitor = { lastCheckedAt: 1, lastStatus: 'down', lastReason: 'refused' };
  const alert = { endpointId: null };
  assert.equal(await checkedWithAlert(() => ({}), () => assert.fail()), null);
  assert.equal(await checkedWithAlert(() => monitor, () => null), null);
  assert.deepEqual(await checkedWithAlert(() => monitor, () => alert), { monitor, alert });
});

test('only an offline probe with three pending events can be retried', () => {
  const response = (circuit, pending = 3, status = 'Offline', code = 200) =>
    ({ status: code, data: { status, sync: { queue: { pending }, circuit } } });
  assert.equal(settledConsole(response('half_open')), null);
  for (const r of [response('open'), response('closed'), response('half_open', 4),
    response('half_open', 3, 'Connected'), response('half_open', 3, 'Offline', 429)]) {
    assert.equal(settledConsole(r), r);
  }
});

test('both devices must report health and the first tenant attribution is preserved', () => {
  const hz = { type: 'rem0te.device.health', data: { device_id: 'a' }, tenant: 'X' };
  const hy = { ...hz, data: { device_id: 'b' }, tenant: 'Y' };
  assert.equal(healthPair([hz, hz, { ...hy, type: 'ticket' }], 'a', 'b'), null);
  assert.equal(healthPair([hy], 'a', 'b'), null);
  for (const events of [[hy, hz], [hz, hy]]) {
    assert.deepEqual(healthPair([...events, { ...hy, tenant: 'X' }], 'a', 'b'), { hz, hy });
  }
});
