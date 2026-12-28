import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { eventRequestDelay, customerServices, oneUntouchedPerHub, pendingForHubs, perKeyContract } from './lib/e2e-reference.mjs';

test('both inventory reads and per-key tracking are required on the real contract', () => {
  const spec = JSON.parse(readFileSync(new URL('../../../docs/contracts/public-api/openapi.json', import.meta.url), 'utf8'));
  const ops = Object.entries(spec.paths).flatMap(([p, methods]) => Object.entries(methods).map(([v, op]) => ({ p, v, op })));
  assert.equal(perKeyContract(ops), true);
  assert.equal(perKeyContract(ops.slice(2)), false);
  assert.equal(perKeyContract(ops.map(x => x.p.endsWith('/snapshots') ? { ...x, v: 'post' } : x)), false);
  assert.equal(perKeyContract(ops.map((x, i) => i ? x : { ...x, op: {} })), false);
});

test('unassigned devices perform no customer lookup, missing IDs fail closed', async () => {
  assert.deepEqual(await customerServices({}, null), [0, 0, 0, null, null, null, 0]);
  await assert.rejects(customerServices({}, undefined), /Missing customer/);
});

test('assigned devices retain all seven customer-scoped queries', async () => {
  const calls = [];
  const db = {};
  for (const key of ['monitorRule', 'mdmConnector', 'mobileDevice', 'sessionRecordingSetting',
    'localAdminPolicy', 'autoRemediationSetting', 'autoRemediationRule']) {
    const query = ({ where }) => { calls.push(where); return key; };
    db[key] = { count: query, findUnique: query };
  }
  assert.deepEqual(await customerServices(db, 'A'), Object.keys(db));
  assert.ok(calls.every(x => x.customerId === 'A'));
  assert.equal(calls[0].enabled, true);
  assert.equal(calls[1].enabled, true);
  assert.equal(calls[6].status, 'ACTIVE');
});

test('the kill-switch probe binds both hubs and rejects backlog, repeats and attempts', async () => {
  const rows = ['B', 'C'].map(connection_id => ({ connection_id, attempts: 0, reached: 0 }));
  const db = { $queryRaw(parts, ...ids) {
    assert.deepEqual(ids, ['B', 'C']);
    assert.match(parts.join('?'), /status = 'pending'/);
    return rows;
  } };
  assert.equal(oneUntouchedPerHub(await pendingForHubs(db, 'B', 'C'), 'B', 'C'), true);
  for (const invalid of [[rows[0], rows[0]], [...rows, rows[1]], [{ ...rows[0], attempts: 1 }, rows[1]],
    [rows[0], { ...rows[1], reached: 1 }]]) {
    assert.equal(oneUntouchedPerHub(invalid, 'B', 'C'), false);
  }
});

test('sequential event-log requests stay within the burst window even on an instant server', () => {
  for (const [ttl, limit] of [[1000, 20], [1000, 3], [250, 1]]) {
    const delay = eventRequestDelay({ ttl, limit });
    const times = Array.from({ length: 2 * limit + 1 }, (_, i) => i * delay);
    for (const start of times) {
      assert.ok(times.filter(t => t >= start && t <= start + ttl).length <= limit);
    }
  }
  assert.throws(() => eventRequestDelay({ ttl: 1000, limit: 0 }), RangeError);
});
