import { Prisma } from '@prisma/client';
import { RETENTION_DAYS } from './collect';

/**
 * The event log collection sweep (0.316, §327). Only ever deletes
 * "CollectedEvent" rows, and only ever updates the counters on
 * "EventCollectionPolicy": it names no other table, and never an audit row
 * (ActivityLog is sealed and kept for ever; retention-policy.ts NEVER_SWEPT).
 *
 *   1. retention: events older than RETENTION_DAYS (30, the owner's
 *      decision) are deleted, in bounded batches, and counted on the
 *      customer's policy as expired;
 *   2. the stored-bytes counter of every policy is recomputed from the rows,
 *      so a drift (two ingests racing) is corrected within an hour;
 *   3. a customer above its size cap loses its oldest events first
 *      (trimCustomer), each counted as dropped with its bytes.
 *
 * A plain function over a Prisma client so the e2e suite can run it against
 * a scratch database; EventCollectionService runs it hourly.
 */

type Db = Pick<Prisma.TransactionClient, '$queryRaw' | '$executeRaw'> & { $transaction: <T>(fn: (tx: Prisma.TransactionClient) => Promise<T>) => Promise<T> };

const BATCH = 5_000;
/** Passes a run may make, so one run is bounded however far behind it is. */
const MAX_PASSES = 200;

/** Trim one customer to its cap, oldest first. Returns what was dropped. Serialised per customer by an advisory lock. */
export async function trimCustomer(db: Db, customerId: string, capBytes: number, now = new Date()): Promise<{ events: number; bytes: number }> {
  const target = Math.floor(capBytes * 0.99);
  let events = 0, bytes = 0;
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    const r = await db.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtext(${'evcollect:' + customerId}))`;
      const [p] = await tx.$queryRaw<{ stored: bigint }[]>`SELECT "storedBytes" AS stored FROM "EventCollectionPolicy" WHERE "customerId" = ${customerId}`;
      const over = p ? Number(p.stored) - target : 0;
      if (!p || (pass === 0 && Number(p.stored) <= capBytes) || over <= 0) return null;
      const [d] = await tx.$queryRaw<{ n: bigint; b: bigint }[]>`
        WITH o AS (
          SELECT "id", "bytes", sum("bytes") OVER (ORDER BY "at", "id") AS run
          FROM "CollectedEvent" WHERE "customerId" = ${customerId} ORDER BY "at", "id" LIMIT ${BATCH}
        ), v AS (SELECT "id" FROM o WHERE run - "bytes" < ${over}),
        d AS (DELETE FROM "CollectedEvent" c USING v WHERE c."id" = v."id" RETURNING c."bytes")
        SELECT count(*)::bigint AS n, coalesce(sum("bytes"), 0)::bigint AS b FROM d`;
      const n = Number(d?.n ?? 0), b = Number(d?.b ?? 0);
      if (n === 0) {
        // Nothing left to drop: the counter was ahead of the rows. Set it from them.
        await tx.$executeRaw`UPDATE "EventCollectionPolicy" SET "storedBytes" = coalesce((SELECT sum("bytes") FROM "CollectedEvent" WHERE "customerId" = ${customerId}), 0) WHERE "customerId" = ${customerId}`;
        return null;
      }
      await tx.$executeRaw`UPDATE "EventCollectionPolicy" SET "storedBytes" = GREATEST(0, "storedBytes" - ${b}), "droppedEvents" = "droppedEvents" + ${n}, "droppedBytes" = "droppedBytes" + ${b}, "lastDropAt" = ${now} WHERE "customerId" = ${customerId}`;
      return { n, b, done: b >= over };
    });
    if (!r) break;
    events += r.n; bytes += r.b;
    if (r.done) break;
  }
  return { events, bytes };
}

/** One sweep: retention, the counters, then each customer over its cap. */
export async function sweepCollectedEvents(db: Db, capBytes: number, now = new Date()) {
  const cutoff = new Date(now.getTime() - RETENTION_DAYS * 86_400_000);
  const expired = new Map<string, { n: number; b: number }>();
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    const rows = await db.$queryRaw<{ customerId: string; n: bigint; b: bigint }[]>`
      WITH v AS (SELECT "id" FROM "CollectedEvent" WHERE "at" < ${cutoff} ORDER BY "at" LIMIT ${BATCH}),
      d AS (DELETE FROM "CollectedEvent" c USING v WHERE c."id" = v."id" RETURNING c."customerId", c."bytes")
      SELECT "customerId", count(*)::bigint AS n, coalesce(sum("bytes"), 0)::bigint AS b FROM d GROUP BY "customerId"`;
    if (!rows.length) break;
    for (const r of rows) {
      const e = expired.get(r.customerId) ?? { n: 0, b: 0 };
      e.n += Number(r.n); e.b += Number(r.b); expired.set(r.customerId, e);
    }
  }
  for (const [customerId, e] of expired) {
    await db.$executeRaw`UPDATE "EventCollectionPolicy" SET "expiredEvents" = "expiredEvents" + ${e.n} WHERE "customerId" = ${customerId}`;
  }
  await db.$executeRaw`UPDATE "EventCollectionPolicy" p SET "storedBytes" = coalesce((SELECT sum(c."bytes") FROM "CollectedEvent" c WHERE c."customerId" = p."customerId"), 0)`;
  const over = await db.$queryRaw<{ customerId: string }[]>`SELECT "customerId" FROM "EventCollectionPolicy" WHERE "storedBytes" > ${capBytes}`;
  const dropped: Record<string, { events: number; bytes: number }> = {};
  for (const o of over) dropped[o.customerId] = await trimCustomer(db, o.customerId, capBytes, now);
  return { expired: Object.fromEntries([...expired].map(([k, v]) => [k, v.n])), dropped };
}
