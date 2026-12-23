import type { Prisma, PrismaClient } from '@prisma/client';
import { randomUUID } from 'node:crypto';
import { canonicalJson } from './vendor/agit8or-connect/src/index.ts';
import { PostgresDatabase } from './vendor/agit8or-connect/src/postgres.ts';
import { PostgresEventQueue } from './vendor/agit8or-connect/src/pg-outbox.ts';
import { connectEnabled, masterKeys } from './connect-env';
import { syncCatalog, syncProfile, usableRoutes, type PublishResult, type SyncItem, type SyncScope } from './connect-sync-registry';
import { LEASE_SECONDS, MAX_AGE_SECONDS, MAX_REACHED_ATTEMPTS, dataHash, destinations, seal, sealAad, secretFindings, syncConfig } from './connect-sync-policy';
import { SavepointPgPool, runSql } from './connect-sync-pg';

/**
 * The transactional outbox (0.272, §275, K2): the one way a local change
 * becomes Agit8or Connect events. A domain calls
 *
 *   await outbox.publish(tx, { tenantId, customerId }, 'rem0te-clientst0r/1', { type, objectId, data })
 *
 * with the transaction that holds its own business write, so the write, the
 * object's next source revision and one sealed queue row per approved
 * destination commit together or not at all (HOST_SYNC.md, sending). The
 * SDK's PostgresEventQueue.enqueue writes the rows, inside a savepoint of
 * that transaction.
 *
 * It never blocks local work. Connect off, no profile, no grant, a paused
 * peer, a full queue, or a failure anywhere in here: the business write
 * still commits. Everything Connect does here runs inside its own savepoint
 * and is rolled back to it on error; publish then answers `unavailable` and
 * the customer's revision gap is closed later by catch-up or reconciliation
 * from the authoritative snapshot. The only failures that reach the caller
 * are its own transaction's.
 *
 * Revisions. One sequence per source object and schema across event names
 * (raised, updated, resolved share it). The same data again is `unchanged`:
 * no new revision, no new event. Each customer also has a revision that moves
 * with every object change; a grant's `syncedRevision` is how far that
 * destination has been given every change, so a destination skipped because
 * its queue was full is caught up later from the snapshot, never forgotten.
 *
 * Loop prevention. A change caused by an inbound event is published with
 * `inboundFrom`; it goes to every other destination and never back to the
 * connection it came from, and reconciliation does not re-send an object to
 * the connection that last gave it to us.
 */
export interface PublishOptions {
  inboundFrom?: string | null;
  causationId?: string;
  /** Reconciliation: this connection only, the current revision even when unchanged. */
  onlyConnection?: string;
}

interface DestRow {
  id: string; connectionId: string; localRef: string; outboundEvents: string[]; state: string;
  remoteAppType: string | null; negotiatedExtensions: unknown; outboundScopes: string[];
}

export class ConnectSyncOutbox {
  private installation: string | null = null;
  constructor(private readonly prisma: PrismaClient) {}

  private async installationId(db: Prisma.TransactionClient): Promise<string | null> {
    if (this.installation) return this.installation;
    const row = await db.connectInstallation.findUnique({ where: { id: 'this' } });
    this.installation = row?.installationId ?? null;
    return this.installation;
  }

  /** Pending rows of one connection, counted up to `cap` (a bounded scan, never a full count). */
  static async pendingUpTo(db: Prisma.TransactionClient | PrismaClient, connectionId: string, cap: number): Promise<number> {
    const { rows } = await runSql(db, `SELECT count(*) AS n FROM (SELECT 1 FROM connect_event_queue WHERE connection_id = $1 AND status = 'pending' LIMIT $2) AS q`, [connectionId, cap]);
    return Number(rows[0]?.n ?? 0);
  }

  async publish(tx: Prisma.TransactionClient, scope: SyncScope, profileId: string, item: SyncItem, opts: PublishOptions = {}): Promise<PublishResult> {
    if (!connectEnabled()) return { status: 'unavailable', reason: 'connect_off' };
    const profile = syncProfile(profileId);
    const catalog = syncCatalog();
    if (!profile || !profile.outbound[item.type] || !catalog) return { status: 'refused', reason: 'no_route' };
    const base = { ...item.data };
    delete base.revision;
    if (typeof base.schema !== 'string' || !item.objectId) return { status: 'refused', reason: 'no_subject' };
    const errs = catalog.validateEventData(profileId, item.type, { ...base, revision: 1 });
    if (errs.length) return { status: 'refused', reason: 'schema' };
    if (secretFindings(base).length) return { status: 'refused', reason: 'secret' };

    await tx.$executeRawUnsafe('SAVEPOINT a8c_publish');
    try {
      const r = await this.publishIn(tx, scope, profileId, item.type, item.objectId, base, opts);
      await tx.$executeRawUnsafe('RELEASE SAVEPOINT a8c_publish');
      return r;
    } catch (e) {
      await tx.$executeRawUnsafe('ROLLBACK TO SAVEPOINT a8c_publish');
      await tx.$executeRawUnsafe('RELEASE SAVEPOINT a8c_publish');
      return { status: 'unavailable', reason: ((e as { code?: string }).code ?? (e as Error).name ?? 'error').slice(0, 40) };
    }
  }

  private async publishIn(tx: Prisma.TransactionClient, scope: SyncScope, profileId: string, type: string, objectId: string, base: Record<string, unknown>, opts: PublishOptions): Promise<PublishResult> {
    const { tenantId, customerId } = scope;
    const schema = String(base.schema);
    const hash = dataHash(base);
    await runSql(tx, `INSERT INTO "ConnectSyncSource" ("id", "tenantId", "customerId", "profile", "schema", "objectId", "revision", "payloadHash", "lastType", "customerRev", "updatedAt")
      VALUES ($1, $2, $3, $4, $5, $6, 0, $7, '', 0, NOW()) ON CONFLICT ("tenantId", "profile", "schema", "objectId") DO NOTHING`,
    [randomUUID(), tenantId, customerId, profileId, schema, objectId, '0'.repeat(64)]);
    const [src] = (await runSql(tx, `SELECT "id", "customerId", "revision", "payloadHash", "lastType", "originConnectionId" FROM "ConnectSyncSource"
      WHERE "tenantId" = $1 AND "profile" = $2 AND "schema" = $3 AND "objectId" = $4 FOR UPDATE`, [tenantId, profileId, schema, objectId])).rows;
    if (!src || src.customerId !== customerId) return { status: 'refused', reason: 'customer_mismatch' };
    const changed = Number(src.revision) === 0 || src.payloadHash !== hash || src.lastType !== type;
    if (!changed && !opts.onlyConnection) return { status: 'unchanged', revision: Number(src.revision) };

    let revision = Number(src.revision);
    let customerRev = 0;
    if (changed) {
      const [cr] = (await runSql(tx, `INSERT INTO "ConnectSyncCustomerRevision" ("customerId", "tenantId", "revision", "updatedAt") VALUES ($1, $2, 1, NOW())
        ON CONFLICT ("customerId") DO UPDATE SET "revision" = "ConnectSyncCustomerRevision"."revision" + 1, "updatedAt" = NOW() RETURNING "revision"`, [customerId, tenantId])).rows;
      customerRev = Number(cr.revision);
      revision += 1;
      await runSql(tx, `UPDATE "ConnectSyncSource" SET "revision" = $2, "payloadHash" = $3, "lastType" = $4, "customerRev" = $5, "originConnectionId" = $6, "updatedAt" = NOW() WHERE "id" = $1`,
        [src.id, revision, hash, type, customerRev, opts.inboundFrom ?? null]);
    }

    const rows = (await runSql(tx, `SELECT g."id", g."connectionId", g."localRef", g."outboundEvents", c."state", c."remoteAppType", c."negotiatedExtensions", c."outboundScopes"
      FROM "ConnectTenantGrant" g JOIN "ConnectConnection" c ON c."id" = g."connectionId" AND c."tenantId" = g."tenantId"
      WHERE g."tenantId" = $1 AND g."customerId" = $2 AND g."status" = 'active' AND c."state" IN ('active', 'suspended')
        AND ($3::text IS NULL OR g."connectionId" = $3::text)`, [tenantId, customerId, opts.onlyConnection ?? null])).rows as DestRow[];
    const eligible = rows.filter((g) => g.outboundEvents.includes(type) && g.outboundScopes.includes('events:publish')
      && usableRoutes(g.remoteAppType, g.negotiatedExtensions).some((r) => r.direction === 'out' && r.profile === profileId && r.type === type));
    // Never echo: not back to the connection the change came from, nor (unchanged, reconciling) to the one that last gave it to us.
    const to = destinations(eligible, opts.inboundFrom).filter((g) => changed || src.originConnectionId !== g.connectionId);
    if (!to.length) {
      if (changed) await this.advance(tx, tenantId, customerId, customerRev, []);
      return { status: 'no_destination', revision };
    }

    const cfg = syncConfig();
    const data = { ...base, revision };
    const sender = await this.installationId(tx);
    if (!sender) return { status: 'unavailable', reason: 'no_installation' };
    const [keyId, key] = masterKeys().current();
    const queue = new PostgresEventQueue(new PostgresDatabase(new SavepointPgPool(tx)), { lease: LEASE_SECONDS, maxAge: MAX_AGE_SECONDS, maxReached: MAX_REACHED_ATTEMPTS });
    let queued = 0; const overflowed: string[] = [];
    for (const g of to) {
      if (await ConnectSyncOutbox.pendingUpTo(tx, g.connectionId, cfg.queueCap) >= cfg.queueCap) {
        // Backpressure: the queue stays at its cap and the local write still commits. The grant's syncedRevision
        // stays behind, so catch-up re-reads this customer's snapshot once the queue drains below its low-water mark.
        overflowed.push(g.id);
        await runSql(tx, `INSERT INTO "ConnectSyncState" ("connectionId", "tenantId", "overflowAt", "overflowCount", "updatedAt") VALUES ($1, $2, NOW(), 1, NOW())
          ON CONFLICT ("connectionId") DO UPDATE SET "overflowAt" = NOW(), "overflowCount" = "ConnectSyncState"."overflowCount" + 1, "updatedAt" = NOW()`, [g.connectionId, tenantId]);
        continue;
      }
      const id = randomUUID();
      const envelope = { id, type, version: 1, tenant: g.localRef, data, sender, origin: sender, correlation_id: id, causation_id: opts.causationId ?? '', hops: 0, idempotency_key: id, occurred_at: Math.floor(Date.now() / 1000) };
      const body = Buffer.from(canonicalJson(envelope), 'utf8');
      if (body.length > 1024 * 1024) return { status: 'refused', reason: 'too_large' };
      await queue.enqueue({ event_id: id, connection_id: g.connectionId, event_type: type, tenant: g.localRef, body: Buffer.from(seal({ id: keyId, key }, sealAad(id, g.connectionId), body), 'utf8') });
      queued++;
    }
    if (changed) await this.advance(tx, tenantId, customerId, customerRev, overflowed);
    return { status: queued ? 'queued' : 'unavailable', revision, queued, skipped: overflowed.length, ...(queued ? {} : { reason: 'queue_full' }) };
  }

  /** Every active grant of the customer that had no gap now holds this change (or did not need it). */
  private async advance(tx: Prisma.TransactionClient, tenantId: string, customerId: string, customerRev: number, except: string[]): Promise<void> {
    await runSql(tx, `UPDATE "ConnectTenantGrant" SET "syncedRevision" = $3 WHERE "tenantId" = $1 AND "customerId" = $2 AND "status" = 'active'
      AND "syncedRevision" = $3 - 1 AND NOT ("id" = ANY($4::text[]))`, [tenantId, customerId, customerRev, except]);
  }
}
