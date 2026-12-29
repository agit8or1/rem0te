import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';
import { matchesB1History, eventRequestDelay, customerServices, oneUntouchedPerHub, pendingForHubs, rotationSettled, perKeyContract } from './lib/e2e-reference.mjs';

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

test('previous customer minutes are excluded even when an ID or timestamp contains 777', () => {
  const dates = Array.from({ length: 9 }, (_, i) => new Date(Date.UTC(2026, 11, 1 + i)).toISOString().slice(0, 10));
  const summary = {
    business: { id: 'B777' }, generatedAt: '2026-12-12T10:00:00.777Z', devices: 1,
    figures: { availability_minutes: { values: { observed: 10080, online: 10080 } } },
    series: dates.map((day, i) => ({
      day, availability: { observed: i < 2 ? 0 : 1440, online: i < 2 ? 0 : 1440, agent_silent: 0, offline: 0 },
    })),
  };
  const matches = (data) => matchesB1History(data, 'B777', dates);
  assert.equal(matches(summary), true);
  for (const change of [
    (x) => { x.business.id = 'A'; },
    (x) => { x.devices++; },
    (x) => { x.unexpected = [{ minutes: 777 }]; },
    (x) => { x.unexpected = { minutes: '777' }; },
    (x) => { x.series[1].availability.observed = 1; },
    (x) => { x.series[1].availability.observed = 777; },
    (x) => { x.series[1].availability.online = 777; },
    (x) => { x.series[1].day = dates[0]; },
    (x) => { x.series.pop(); },
    (x) => { x.figures.availability_minutes.values.observed += 777; },
    (x) => { x.figures.availability_minutes.values.online += 777; },
  ]) {
    const altered = globalThis.structuredClone(summary);
    change(altered);
    assert.equal(matches(altered), false);
  }
});

test('a rotation receipt at one hub or a pending commit cannot start the pause drill', async () => {
  const hub = (count) => ({ got(id) {
    assert.equal(id, 'kr1');
    return Array(count);
  } });
  const empty = async () => [];
  for (const [b, c] of [[0, 1], [1, 0], [2, 1], [1, 2]]) {
    assert.equal(await rotationSettled(hub(b), hub(c), empty), false);
  }
  for (const connection_id of ['B', 'C']) {
    assert.equal(await rotationSettled(hub(1), hub(1), async () => [{ connection_id }]), false);
  }
  assert.equal(await rotationSettled(hub(1), hub(1), empty), true);
});
