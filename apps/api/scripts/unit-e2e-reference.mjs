import assert from 'node:assert/strict';
import test from 'node:test';
import { readFileSync } from 'node:fs';
import { eventRequestDelay, perKeyContract } from './lib/e2e-reference.mjs';

test('both inventory reads and per-key tracking are required on the real contract', () => {
  const spec = JSON.parse(readFileSync(new URL('../../../docs/contracts/public-api/openapi.json', import.meta.url), 'utf8'));
  const ops = Object.entries(spec.paths).flatMap(([p, methods]) => Object.entries(methods).map(([v, op]) => ({ p, v, op })));
  assert.equal(perKeyContract(ops), true);
  assert.equal(perKeyContract(ops.slice(2)), false);
  assert.equal(perKeyContract(ops.map(x => x.p.endsWith('/snapshots') ? { ...x, v: 'post' } : x)), false);
  assert.equal(perKeyContract(ops.map((x, i) => i ? x : { ...x, op: {} })), false);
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
