import { ActivityAction, type PrismaClient } from '@prisma/client';
import type { KeyObject } from 'node:crypto';
import {
  auditExport, canonicalJson, entryHash, GENESIS, redactAudit, signCheckpoint, verifyChain, verifyCheckpoint, type AuditEntry,
} from './vendor/agit8or-connect/src/index.ts';

/**
 * The Connect audit trail in the protocol's own form (0.307,
 * connect.audit-checkpoints; the vendored kit's audit.ts and extensions.ts).
 *
 * Connect's audit rows are written to the sealed, hash-chained ActivityLog
 * like every other record. This projects each one, once it is SEALED there,
 * into `connect_audit`: the protocol's append-only chain (seq from 1,
 * entryHash(prev, record) from the genesis hash), the record redacted by the
 * kit's redactAudit. Only sealed rows: the ActivityLog sealer seals in seq
 * order and waits out a gap, so no Connect row can later appear below the
 * projected head, and a sealed row's fields never change. A database trigger
 * refuses any UPDATE or DELETE of either table (migration 0270).
 *
 * Checkpoints are `audit-checkpoint+jwt` (signCheckpoint: EdDSA, iss the
 * installation id, seq, hash, iat), signed with the audit checkpoint key
 * (AUDIT_CHECKPOINT_KEY_FILE, the one the ActivityLog's checkpoints use; its
 * public half is kept off the host). Without that key nothing is signed and
 * no export can be made: the format ends at a signed checkpoint.
 *
 * Exports are `agit8or-connect-audit-export/1`, made by the kit's auditExport,
 * which verifies the bundle (chain, checkpoint signature, every retained
 * checkpoint) before it is released. Made by the host CLI only
 * (rem0te-audit connect-export): the trail spans every tenant of the
 * installation, so no console route serves it.
 */
/** Every ActivityLog action of Agit8or Connect: the CONNECT_ values of the enum, so a new one is never missed. */
export const CONNECT_AUDIT_ACTIONS: ActivityAction[] = Object.values(ActivityAction).filter((a) => a.startsWith('CONNECT_'));
export const EXPORT_FORMAT = 'agit8or-connect-audit-export/1';
const LOCK_KEY = 728_011; // pg advisory lock: one projector at a time, across processes
const BATCH = 500;
/** AUDIT_CHECKPOINT_INTERVAL_SECONDS (as the ActivityLog's), default 900, at least 5. */
export const checkpointEverySeconds = (env: NodeJS.ProcessEnv = process.env) => Math.max(5, Number(env.AUDIT_CHECKPOINT_INTERVAL_SECONDS) || 900);

export interface SourceRow {
  seq: bigint; createdAt: Date; action: string; tenantId: string | null; actorId: string | null;
  resource: string | null; resourceId: string | null; metadata: unknown;
}

/** One sealed ActivityLog row as the protocol's record: ids, codes and counts, redacted by the kit. Pure. */
export function connectRecord(r: SourceRow): Record<string, unknown> {
  const base = {
    source_seq: Number(r.seq), action: r.action, at: Math.floor(r.createdAt.getTime() / 1000),
    tenant_id: r.tenantId, actor_id: r.actorId, resource: r.resource, resource_id: r.resourceId,
  };
  // A detail the kit cannot redact (a value of no JSON type) is left out and said so, rather than stopping the trail.
  try { return redactAudit({ ...base, detail: r.metadata && typeof r.metadata === 'object' ? r.metadata : null }); } catch { return redactAudit({ ...base, detail: null, detail_unreadable: true }); }
}

/** The next entries of the chain after `prev`, from sealed rows. Pure. */
export function chainEntries(prev: { seq: number; hash: string } | null, rows: SourceRow[]): (AuditEntry & { sourceSeq: bigint })[] {
  let seq = prev?.seq ?? 0, hash = prev?.hash ?? GENESIS;
  return rows.map((r) => {
    const record = connectRecord(r);
    const e = { seq: seq + 1, record, prev_hash: hash, hash: entryHash(hash, record), sourceSeq: r.seq };
    seq = e.seq; hash = e.hash;
    return e;
  });
}

type Db = Pick<PrismaClient, '$transaction' | 'connectAuditEntry' | 'connectAuditCheckpoint' | 'auditChainState' | 'activityLog' | 'connectInstallation'>;

export class ConnectAuditTrail {
  constructor(private readonly prisma: Db) {}

  async issuer(): Promise<string | null> {
    return (await this.prisma.connectInstallation.findUnique({ where: { id: 'this' } }))?.installationId ?? null;
  }

  /** Project newly sealed Connect rows; returns how many were appended. */
  async project(): Promise<number> {
    return this.prisma.$transaction(async (tx) => {
      const [{ locked }] = await tx.$queryRaw<{ locked: boolean }[]>`SELECT pg_try_advisory_xact_lock(${LOCK_KEY}) AS locked`;
      if (!locked) return 0;
      const head = (await tx.auditChainState.findUnique({ where: { id: 'chain' } }))?.headSeq ?? 0n;
      const last = await tx.connectAuditEntry.findFirst({ orderBy: { seq: 'desc' } });
      const rows = await tx.activityLog.findMany({
        where: { seq: { gt: last?.sourceSeq ?? 0n, lte: head }, action: { in: CONNECT_AUDIT_ACTIONS }, chainHash: { not: null } },
        orderBy: { seq: 'asc' }, take: BATCH,
        select: { seq: true, createdAt: true, action: true, tenantId: true, actorId: true, resource: true, resourceId: true, metadata: true },
      });
      if (!rows.length) return 0;
      const now = BigInt(Math.floor(Date.now() / 1000));
      const entries = chainEntries(last ? { seq: Number(last.seq), hash: last.hash } : null, rows as SourceRow[]);
      await tx.connectAuditEntry.createMany({
        data: entries.map((e) => ({ seq: BigInt(e.seq), record: canonicalJson(e.record), prevHash: e.prev_hash, hash: e.hash, createdAt: now, sourceSeq: e.sourceSeq })),
      });
      return entries.length;
    }, { timeout: 30_000 });
  }

  /** Sign a checkpoint at the head when the head has moved and the interval has passed (or `force`). */
  async checkpoint(key: KeyObject | null, o: { force?: boolean; now?: number } = {}): Promise<{ seq: number; hash: string; jws: string } | null> {
    if (!key) return null;
    const issuer = await this.issuer();
    if (!issuer) return null;
    const now = o.now ?? Math.floor(Date.now() / 1000);
    return this.prisma.$transaction(async (tx) => {
      const [{ locked }] = await tx.$queryRaw<{ locked: boolean }[]>`SELECT pg_try_advisory_xact_lock(${LOCK_KEY}) AS locked`;
      if (!locked) return null;
      const head = await tx.connectAuditEntry.findFirst({ orderBy: { seq: 'desc' } });
      if (!head) return null;
      const lastCp = await tx.connectAuditCheckpoint.findFirst({ orderBy: { seq: 'desc' } });
      if (lastCp && lastCp.seq >= head.seq) return null;
      if (!o.force && lastCp && now - Number(lastCp.createdAt) < checkpointEverySeconds()) return null;
      const jws = signCheckpoint(key, issuer, { seq: Number(head.seq), hash: head.hash }, now);
      await tx.connectAuditCheckpoint.create({ data: { seq: head.seq, hash: head.hash, jws, createdAt: BigInt(now) } });
      return { seq: Number(head.seq), hash: head.hash, jws };
    });
  }

  /** One pass for the Connect sweep. */
  async tick(key: KeyObject | null): Promise<{ appended: number; checkpoint: number | null }> {
    let appended = 0, n: number;
    do { n = await this.project(); appended += n; } while (n === BATCH);
    const cp = await this.checkpoint(key);
    return { appended, checkpoint: cp?.seq ?? null };
  }

  /**
   * agit8or-connect-audit-export/1 of the entries after `after`, through the newest signed checkpoint. `pub` is
   * the checkpoint key's public half: the kit verifies the bundle (and every retained checkpoint) before returning it.
   */
  async export(pub: KeyObject, after = 0): Promise<ReturnType<typeof auditExport>> {
    const issuer = await this.issuer();
    if (!issuer) throw new Error('Agit8or Connect has no installation id here: nothing to export');
    const cps = await this.prisma.connectAuditCheckpoint.findMany({ orderBy: { seq: 'asc' } });
    const cp = cps[cps.length - 1];
    if (!cp) throw new Error('no signed checkpoint yet (is AUDIT_CHECKPOINT_KEY_FILE set for the API?)');
    if (after >= Number(cp.seq)) throw new Error(`nothing after entry ${after} up to the newest checkpoint (${cp.seq})`);
    const rows = await this.prisma.connectAuditEntry.findMany({ where: { seq: { gt: BigInt(after), lte: cp.seq } }, orderBy: { seq: 'asc' }, take: 100_000 });
    if (!rows.length || Number(rows[rows.length - 1].seq) !== Number(cp.seq)) throw new Error('more than 100 000 entries: export in parts with --after');
    const entries: AuditEntry[] = rows.map((r) => ({ seq: Number(r.seq), record: JSON.parse(r.record), prev_hash: r.prevHash, hash: r.hash }));
    for (const c of cps) verifyCheckpoint(c.jws, pub, issuer);
    return auditExport(entries, cp.jws, pub, issuer, cps.map((c) => ({ seq: Number(c.seq), hash: c.hash })));
  }

  /** Recompute the whole chain in the database and check every stored checkpoint against it. */
  async verify(pub?: KeyObject): Promise<{ entries: number; checkpoints: number; problems: string[] }> {
    const problems: string[] = [];
    let prev = GENESIS, after = 0n, entries = 0;
    const hashes = new Map<string, string>();
    for (;;) {
      const rows = await this.prisma.connectAuditEntry.findMany({ where: { seq: { gt: after } }, orderBy: { seq: 'asc' }, take: 5000 });
      if (!rows.length) break;
      for (const r of rows) {
        if (r.seq !== BigInt(entries + 1)) problems.push(`seq ${r.seq}: out of sequence (expected ${entries + 1})`);
        if (verifyChain([{ record: JSON.parse(r.record), prev_hash: r.prevHash, hash: r.hash }], prev) !== null) problems.push(`seq ${r.seq}: chain broken`);
        prev = r.hash; entries++; hashes.set(r.seq.toString(), r.hash);
      }
      after = rows[rows.length - 1].seq;
    }
    const issuer = await this.issuer();
    const cps = await this.prisma.connectAuditCheckpoint.findMany({ orderBy: { seq: 'asc' } });
    for (const c of cps) {
      if (hashes.get(c.seq.toString()) !== c.hash) problems.push(`checkpoint ${c.seq}: does not match the entry`);
      if (pub && issuer) { try { verifyCheckpoint(c.jws, pub, issuer); } catch { problems.push(`checkpoint ${c.seq}: not signed by the given key`); } }
    }
    return { entries, checkpoints: cps.length, problems };
  }
}
