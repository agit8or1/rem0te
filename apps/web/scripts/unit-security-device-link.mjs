import assert from 'node:assert/strict';
import test from 'node:test';
import { securityDeviceLinks } from './lib/security-device-link.mjs';

const target = '/endpoints/seed?tab=security';
const other = '/endpoints/other?tab=security';

function deviceList(rows, stalled = false) {
  let index = 0;
  let pending = false;
  const label = (i) => `Page ${i + 1} of ${rows.length} (51 devices)`;
  const pager = {
    count: async () => Number(rows.length > 1),
    locator: () => ({ innerText: async () => label(index) }),
    getByRole(role, options) {
      assert.equal(role, 'button');
      assert.deepEqual(options, { name: 'Next', exact: true });
      return { click: async () => {
        assert.ok(!pending && index + 1 < rows.length);
        pending = true;
      } };
    },
    getByText(text) {
      return { waitFor: async () => {
        assert.ok(pending && label(index + 1).startsWith(text));
        if (stalled) throw new Error('page did not advance');
        index++;
        pending = false;
      } };
    },
  };
  return {
    getByRole(role, options) {
      assert.equal(role, 'navigation');
      assert.deepEqual(options, { name: 'devices pages', exact: true });
      return pager;
    },
    locator(selector) {
      if (selector === '[data-testid="security-device-link"]') {
        return { first: () => ({ waitFor: async () => assert.ok(rows[0].length) }) };
      }
      assert.equal(selector, `[data-testid="security-device-link"][href="${target}"]`);
      return { count: async () => {
        assert.equal(pending, false);
        return rows[index].filter((href) => href === target).length;
      } };
    },
  };
}

test('finds the exact link on a single page and beyond the first fifty devices', async () => {
  assert.equal(await securityDeviceLinks(deviceList([[target]]), 'seed'), 1);
  assert.equal(await securityDeviceLinks(deviceList([Array(50).fill(other), [target]]), 'seed'), 1);
});

test('missing links, wrong tabs and duplicates cannot pass the unique-link check', async () => {
  assert.equal(await securityDeviceLinks(deviceList([[other], ['/endpoints/seed?tab=tools']]), 'seed'), 0);
  assert.equal(await securityDeviceLinks(deviceList([[target], [other], [target]]), 'seed'), 2);
});

test('a stalled pager fails even after a match', async () => {
  await assert.rejects(securityDeviceLinks(deviceList([[target], [other]], true), 'seed'), /did not advance/);
});
