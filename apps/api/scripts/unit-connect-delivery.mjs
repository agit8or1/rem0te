import assert from 'node:assert/strict';
import test from 'node:test';
import { committedDelivery, offlineAfterProbe, recoveredDeliveries } from './lib/connect-delivery.mjs';

test('acceptance can precede the queue commit even after two counted failures', async () => {
  const pending = { status: 'pending', attempts: 2, reached: 2 };
  const delivered = { ...pending, status: 'delivered' };
  const results = [[], [pending], [delivered]];
  const db = {
    async $queryRaw(parts, ...args) {
      assert.match(parts.join('?'), /WHERE connection_id = \? AND event_id = \?/);
      assert.deepEqual(args, ['hub-b', 'retry']);
      return results.shift();
    },
  };
  assert.equal(await committedDelivery(db, 'hub-b', undefined), null);
  for (const expected of [null, null, delivered]) {
    assert.equal(await committedDelivery(db, 'hub-b', 'retry'), expected);
  }
});

test('terminal failures never count as delivery and incorrect counts stay visible', async () => {
  for (const status of ['cancelled', 'dead', 'delivered']) {
    const row = { status, attempts: 3, reached: 1 };
    const db = { async $queryRaw() { return [row]; } };
    assert.equal(await committedDelivery(db, 'hub-b', 'retry'), status === 'delivered' ? row : null);
  }
});

test('an offline check waits through the first retry and requires the next probe', () => {
  const first = { circuit: 'open', step: 1, nextProbeAt: new Date() };
  assert.equal(offlineAfterProbe(null), false);
  assert.equal(offlineAfterProbe(first), false);
  assert.equal(offlineAfterProbe({ ...first, circuit: 'half_open', step: 2 }), false);
  assert.equal(offlineAfterProbe({ ...first, step: 2, nextProbeAt: null }), false);
  assert.equal(offlineAfterProbe({ ...first, step: 2 }), true);
});

test('recovery requires every delivery commit and the connection update', async () => {
  const ids = ['a', 'b', 'c'];
  const pending = new Set(['b']);
  const state = { circuit: 'closed', lastDeliveryAt: new Date() };
  const db = {
    async $queryRaw(parts, connectionId, eventId) {
      assert.equal(connectionId, 'hub-b');
      assert.ok(ids.includes(eventId));
      return [{ status: pending.has(eventId) ? 'pending' : 'delivered' }];
    },
    connectSyncState: { async findUnique(args) {
      assert.deepEqual(args, { where: { connectionId: 'hub-b' } });
      return state;
    } },
  };
  assert.equal(await recoveredDeliveries(db, 'hub-b', ids), false);
  state.circuit = 'open';
  pending.clear();
  assert.equal(await recoveredDeliveries(db, 'hub-b', ids), false);
  state.circuit = 'closed';
  assert.equal(await recoveredDeliveries(db, 'hub-b', ['a', undefined, 'c']), false);
  assert.equal(await recoveredDeliveries(db, 'hub-b', ids), true);
});
