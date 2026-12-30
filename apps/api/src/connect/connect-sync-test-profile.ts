import type { Prisma, PrismaClient } from '@prisma/client';
import { registerSyncProfile, testProfileEnabled, type SyncItem, type SyncProfile } from './connect-sync-registry';
import { runSql } from './connect-sync-pg';

/**
 * A synthetic, test-only sync profile (0.272, §275, K2), so the engine can be
 * proven end to end before K3 and K4 bring the real ones. It exists only in a
 * process with NODE_ENV=test and CONNECT_SYNC_TEST_PROFILE=on: register()
 * refuses otherwise, the trusted catalog is never changed (the profile and
 * its schema are an overlay in that process), and no connection negotiates
 * its extension (`rem0te-sync-test`) through pairing: a suite writes it into
 * a scratch database's connection. Its domain table, connect_sync_test_widget,
 * is created by the suite in the scratch database and exists nowhere else.
 *
 * Objects are "widgets" keyed by asset_id (prepareSync's subject member).
 * Sent: synthetic.widget.changed (inventory cadence). Received:
 * synthetic.widget.remote, applied to the widget table; a name of
 * FAIL-ROLLBACK makes the handler throw after its write, to prove the
 * receipt, the cursor and the write roll back together.
 */
export const TEST_PROFILE_ID = 'rem0te-sync-test/1';
export const TEST_EXTENSION = 'rem0te-sync-test';
export const TEST_OUT = 'synthetic.widget.changed';
export const TEST_IN = 'synthetic.widget.remote';

const DOC = {
  schema: 'agit8or-catalog/integration-profile/1', id: TEST_PROFILE_ID, extension: { name: TEST_EXTENSION, version: 1 },
  title: 'Synthetic sync test profile (rem0te tests only)', status: 'preview', applications: ['rem0te', 'clientst0r'], requires_scopes: ['events:publish'],
  events: [
    { type: TEST_OUT, sender: 'rem0te', receiver: 'clientst0r', data_schema: 'synthetic.widget-1', optional: false, status: 'preview' },
    { type: TEST_IN, sender: 'clientst0r', receiver: 'rem0te', data_schema: 'synthetic.widget-1', optional: false, status: 'preview' },
  ],
};
const SCHEMAS = {
  'synthetic.widget-1': {
    type: 'object', additionalProperties: false, required: ['schema', 'asset_id', 'revision', 'name'],
    properties: {
      schema: { const: 'synthetic.widget-1' },
      asset_id: { type: 'string', pattern: '^[A-Za-z0-9._:-]{1,64}$' },
      revision: { type: 'integer', minimum: 1 },
      name: { type: 'string', minLength: 1, maxLength: 120 },
      state: { enum: ['ok', 'warning', 'critical'] },
      note: { type: 'string', maxLength: 200 },
    },
  },
};

const TABLE = 'connect_sync_test_widget';

type Row = { object_id: string; name: string; state: string | null; note: string | null };
const item = (r: Row): SyncItem => ({
  type: TEST_OUT, objectId: r.object_id,
  data: { schema: 'synthetic.widget-1', asset_id: r.object_id, name: r.name, ...(r.state ? { state: r.state } : {}), ...(r.note ? { note: r.note } : {}) },
});

export const testProfile: SyncProfile = {
  id: TEST_PROFILE_ID,
  testOnly: true,
  outbound: { [TEST_OUT]: { cadence: 'inventory' } },
  inbound: {
    [TEST_IN]: async (tx, change, ctx) => {
      const d = change.data as { asset_id: string; name: string; state?: string; note?: string };
      await runSql(tx, `INSERT INTO ${TABLE} (customer_id, object_id, name, state, note, origin) VALUES ($1, $2, $3, $4, $5, 'remote')
        ON CONFLICT (customer_id, object_id) DO UPDATE SET name = excluded.name, state = excluded.state, note = excluded.note, origin = 'remote'`,
      [ctx.customerId, d.asset_id, d.name, d.state ?? null, d.note ?? null]);
      if (d.name === 'FAIL-ROLLBACK') throw new Error('synthetic handler failure after its write');
      // The change is also published to this customer's OTHER connections; never back to this one.
      await ctx.publish(item({ object_id: d.asset_id, name: d.name, state: d.state ?? null, note: d.note ?? null }));
    },
  },
  async snapshot(db: Prisma.TransactionClient | PrismaClient, scope, types) {
    if (!types.includes(TEST_OUT)) return [];
    const { rows } = await runSql(db, `SELECT object_id, name, state, note FROM ${TABLE} WHERE customer_id = $1 ORDER BY object_id`, [scope.customerId]);
    return (rows as Row[]).map(item);
  },
};

/** Called by the module at start: a no-op unless this is a test process with the test profile switched on. */
export function registerTestProfileIfEnabled(): boolean {
  if (!testProfileEnabled()) return false;
  registerSyncProfile(testProfile, { doc: DOC, schemas: SCHEMAS });
  return true;
}

export const testWidget = item;
