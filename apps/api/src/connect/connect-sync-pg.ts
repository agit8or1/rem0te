import { Prisma, type PrismaClient } from '@prisma/client';
import type { PgConnection, PgPool } from './vendor/agit8or-connect/src/postgres.ts';
import type { SyncQuery } from './vendor/agit8or-connect/src/sync.ts';

/**
 * PostgreSQL connections for the vendored SDK's adapters, over the API's own
 * Prisma client (0.272, §275, K2). Host code, outside the vendor tree.
 *
 * The SDK's PostgreSQL adapters (PostgresEventQueue, PostgresRateLimitStore)
 * take "a host-managed pg-compatible pool" and run each operation as
 * BEGIN … COMMIT on one connection; applySync takes an async query function
 * on ONE host transaction. Rem0te has no `pg` dependency: Prisma already
 * holds the database connections, and adding a second driver would add a
 * second pool, a second set of credentials in use and a dependency. So:
 *
 *   - `PrismaPgPool`: a pool whose connection opens a Prisma interactive
 *     transaction on BEGIN (READ COMMITTED, as the SDK asks) and ends it on
 *     COMMIT or ROLLBACK. Every statement between runs on that transaction's
 *     single connection. Used by the background worker (claim, deliver,
 *     fail, requeue, cancel, counts) and the rate limiter.
 *   - `SavepointPgPool`: a pool over a transaction the HOST already holds.
 *     The SDK's BEGIN/COMMIT/ROLLBACK become SAVEPOINT/RELEASE/ROLLBACK TO,
 *     so the SDK's own statements run unchanged inside the business
 *     transaction: the transactional outbox (HOST_SYNC.md, sending: "commit
 *     the business update, increasing source revision and durable outbox
 *     entries together"), and a failure inside the SDK rolls back only its
 *     own part, never the caller's.
 *   - `txQuery`: applySync's query function on the host transaction
 *     (HOST_SYNC.md, receiving: "perform the domain write on the same
 *     database connection").
 *
 * Statements returning rows go through $queryRawUnsafe and writes through
 * $executeRawUnsafe (for the row count the SDK reads); the SQL is the SDK's,
 * with positional parameters, never interpolated.
 */
/** A row as the SDK's PgConnection returns it (its own type, so the SDK's code reads the same shape). */
export type PgRow = Awaited<ReturnType<PgConnection['query']>>['rows'][number];

type Db = Pick<PrismaClient, '$queryRawUnsafe' | '$executeRawUnsafe'> | Prisma.TransactionClient;

const ROWS = /^\s*(SELECT|WITH)\b|\bRETURNING\b/i;

export async function runSql(db: Db, sql: string, params: unknown[] = []): Promise<{ rows: PgRow[]; rowCount: number }> {
  if (ROWS.test(sql)) {
    const rows = (await db.$queryRawUnsafe(sql, ...params)) as PgRow[];
    return { rows, rowCount: rows.length };
  }
  const n = await db.$executeRawUnsafe(sql, ...params);
  return { rows: [], rowCount: Number(n) };
}

/** applySync's query on the caller's transaction: rows for reads, [] for writes. */
export function txQuery(tx: Prisma.TransactionClient): SyncQuery {
  return async (sql, args) => (await runSql(tx, sql, args)).rows;
}

const ROLLBACK = Symbol('rollback');

class PrismaTxConnection implements PgConnection {
  private tx: Prisma.TransactionClient | null = null;
  private finish: ((commit: boolean) => void) | null = null;
  private done: Promise<unknown> | null = null;
  constructor(private readonly prisma: PrismaClient, private readonly timeoutMs: number) {}

  private begin(): Promise<void> {
    return new Promise<void>((ready, failed) => {
      this.done = this.prisma.$transaction(async (tx) => {
        this.tx = tx;
        ready();
        const commit = await new Promise<boolean>((r) => { this.finish = r; });
        if (!commit) throw ROLLBACK;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted, timeout: this.timeoutMs, maxWait: 10_000 });
      this.done.catch((e) => { if (e !== ROLLBACK) failed(e); });
    });
  }

  private async end(commit: boolean): Promise<void> {
    const done = this.done; const finish = this.finish;
    this.tx = null; this.finish = null; this.done = null;
    if (!done || !finish) return;
    finish(commit);
    try { await done; } catch (e) { if (e !== ROLLBACK && commit) throw e; }
  }

  async query(sql: string, params: unknown[] = []) {
    const s = sql.trim();
    if (/^BEGIN\b/i.test(s)) { await this.begin(); return { rows: [], rowCount: 0 }; }
    if (/^COMMIT$/i.test(s)) { await this.end(true); return { rows: [], rowCount: 0 }; }
    if (/^ROLLBACK$/i.test(s)) { await this.end(false); return { rows: [], rowCount: 0 }; }
    if (!this.tx) throw new Error('statement outside a transaction');
    return runSql(this.tx, sql, params);
  }

  release(): void { if (this.finish) void this.end(false); }
}

/** A pool for the SDK's PostgreSQL adapters: one Prisma interactive transaction per SDK transaction. */
export class PrismaPgPool implements PgPool {
  constructor(private readonly prisma: PrismaClient, private readonly timeoutMs = 30_000) {}
  async connect(): Promise<PgConnection> { return new PrismaTxConnection(this.prisma, this.timeoutMs); }
}

let savepoints = 0;

/** A pool over a transaction the caller holds: the SDK's transaction becomes a savepoint inside it. */
export class SavepointPgPool implements PgPool {
  constructor(private readonly tx: Prisma.TransactionClient) {}
  async connect(): Promise<PgConnection> {
    const tx = this.tx;
    const name = `a8c_sp_${++savepoints % 1_000_000}`;
    let open = false;
    return {
      async query(sql: string, params: unknown[] = []) {
        const s = sql.trim();
        if (/^BEGIN\b/i.test(s)) { await tx.$executeRawUnsafe(`SAVEPOINT ${name}`); open = true; return { rows: [], rowCount: 0 }; }
        if (/^COMMIT$/i.test(s)) { if (open) await tx.$executeRawUnsafe(`RELEASE SAVEPOINT ${name}`); open = false; return { rows: [], rowCount: 0 }; }
        if (/^ROLLBACK$/i.test(s)) { if (open) await tx.$executeRawUnsafe(`ROLLBACK TO SAVEPOINT ${name}`); open = false; return { rows: [], rowCount: 0 }; }
        return runSql(tx, sql, params);
      },
      release() { /* the caller's transaction ends the connection */ },
    };
  }
}
