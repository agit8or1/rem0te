import assert from 'node:assert/strict';
import test from 'node:test';
import { clearConnectFixtures } from './lib/connect-cleanup.mjs';

const owner = { tenantId: 'seed', createdById: 'api' };

test('only this API run’s four connections and invites leave the shared database', async () => {
  const keep = [{ ...owner, createdById: 'browser' }, { ...owner, tenantId: 'other' }];
  function table(n) {
    const matches = (where, row) => Object.entries(where).every(([key, value]) => row[key] === value);
    return {
      rows: [...Array(n).fill(owner), ...keep],
      async deleteMany({ where }) { this.rows = this.rows.filter(row => !matches(where, row)); },
      async count({ where }) { return this.rows.filter(row => matches(where, row)).length; },
    };
  }
  const db = { connectConnection: table(4), connectPairingInvite: table(3) };
  await clearConnectFixtures(db, owner);
  await clearConnectFixtures(db, owner);
  assert.deepEqual(db.connectConnection.rows, keep);
  assert.deepEqual(db.connectPairingInvite.rows, keep);
});

test('aborted setup cannot issue an unscoped delete', async () => {
  await clearConnectFixtures({}, null);
  await assert.rejects(clearConnectFixtures({}, { tenantId: 'seed' }), /Missing Connect fixture owner/);
  await assert.rejects(clearConnectFixtures({}, { createdById: 'api' }), /Missing Connect fixture owner/);
});

test('a leftover connection fails the suite', async () => {
  const table = { async deleteMany() {}, async count() { return 1; } };
  await assert.rejects(clearConnectFixtures({ connectConnection: table, connectPairingInvite: table }, owner), /survived cleanup/);
});
