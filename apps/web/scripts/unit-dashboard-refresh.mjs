import assert from 'node:assert/strict';
import test from 'node:test';
import { keptDashboardPage } from './lib/dashboard-refresh.mjs';

const before = 'Showing 76–80 of 84';
const updated = 'Showing 76–80 of 85';
const overview = (count) => ({
  devices: {}, attention: [],
  queue: { items: Array.from({ length: count }, (_, i) => ({ key: 'issue-' + i })) },
});
const sample = { list: 'queue', before, after: updated, focus: 'paging-queue-prev', want: 'paging-queue-prev', rows: 5, total: 85, overview: overview(85) };

test('the observed live refresh keeps the same range and focus with a new verified total', () => {
  assert.equal(keptDashboardPage(sample), true);
  assert.equal(keptDashboardPage({ ...sample, overview: overview(84), after: before, total: 84 }), true);
});

test('a stale total, different range, missing row or lost focus still fails', () => {
  for (const change of [
    { after: before }, { after: 'Showing 71–75 of 85' }, { after: 'Showing 76–79 of 85' },
    { after: 'invalid' }, { before: 'invalid' }, { focus: null }, { focus: 'paging-queue-next' },
    { total: 84 }, { rows: 4 }, { overview: null }, { overview: overview(86) }, { overview: overview(79) },
  ]) assert.equal(keptDashboardPage({ ...sample, ...change }), false);
});

test('queue totals group issues and attention by device and respect visibility', () => {
  const data = overview(81);
  const device = { id: 'a' };
  data.queue.items.push({ device, key: 'one' }, { device, key: 'two' });
  data.attention = [
    { device, connectivity: 'offline' },
    { device: { id: 'b' }, connectivity: 'agent_silent' },
    { device: { id: 'c' }, isOnline: false },
    { device: { id: 'd' }, isOnline: true },
    { device: { id: 'e' }, connectivity: 'offline' },
  ];
  assert.equal(keptDashboardPage({ ...sample, overview: data }), true);
  data.devices = null;
  assert.equal(keptDashboardPage({ ...sample, overview: data }), false);
  assert.equal(keptDashboardPage({ ...sample, overview: data, after: 'Showing 76–80 of 82', total: 82 }), true);
});

test('other lists retain exact label equality', () => {
  const other = { ...sample, list: 'activity', focus: 'paging-activity-prev', want: 'paging-activity-prev' };
  assert.equal(keptDashboardPage(other), false);
  assert.equal(keptDashboardPage({ ...other, after: before, total: 84 }), true);
});
