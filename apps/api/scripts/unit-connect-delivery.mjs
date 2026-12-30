import assert from 'node:assert/strict';
import test from 'node:test';
import { committedDelivery } from './lib/connect-delivery.mjs';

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
