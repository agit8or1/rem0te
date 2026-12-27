import { Injectable } from '@nestjs/common';
import { Prisma, type ActivityAction } from '@prisma/client';
import { randomUUID, type KeyObject } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import {
  ConnectError, GuardedTransport, PrivateKeyCipher, addressInNet, generatePrivateKey, keyring, loadCheckedDestination,
  normalizeAddress, publicJwk, publicKeyFromJwk, redactAudit, rowAad, thumbprint,
  type ApprovedDestination, type DestinationPolicy, type KeyRing, type PublicJwk, type ReplayStore,
} from './vendor/agit8or-connect/src/index.ts';
import { masterKeys, sourceAllow, testDialer, testResolver } from './connect-env';

/**
 * Storage adapters for the vendored SDK (0.271, §274). Host code, outside the
 * vendor tree.
 *
 * Replay: the SDK verifiers take a synchronous ReplayStore. They are given a
 * CollectingReplay, which only notes what the request would spend; commit()
 * then inserts every note into ConnectReplay inside the same transaction as
 * the request's own state change, and the table's primary key is the check
 * (QUICK_CONNECT_IMPLEMENTATION.md §3.6: recorded last, unique constraint,
 * one transaction). A value already there refuses the request as `replayed`
 * and rolls the transaction back.
 *
 * Keys: each connection's Ed25519 private keys are sealed with
 * PrivateKeyCipher (AES-256-GCM) under CONNECT_MASTER_KEY, which lives in
 * api.env and never in this database, with associated data bound to the row
 * (`ConnectKey.privateKey#<id>`): a ciphertext copied to another row does not
 * decrypt. A retired, failed or revoked key's private half is set to null.
 */
export type Tx = Prisma.TransactionClient;

export class CollectingReplay implements ReplayStore {
  readonly items: { namespace: string; key: string; expiresAt: number }[] = [];
  private readonly seen = new Set<string>();
  add(namespace: string, key: string, expiresAt: number): boolean {
    const k = `${namespace}\n${key}`;
    if (this.seen.has(k)) return false;
    this.seen.add(k);
    this.items.push({ namespace, key: key.slice(0, 400), expiresAt });
    return true;
  }
}

export const RESOURCE = 'connect_connection';

@Injectable()
export class ConnectStore {
  private cipherCache: PrivateKeyCipher | null = null;
  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService) {}

  cipher(): PrivateKeyCipher {
    if (!this.cipherCache) this.cipherCache = new PrivateKeyCipher(masterKeys());
    return this.cipherCache;
  }

  // ── replay ────────────────────────────────────────────────────────────────

  /** Record every collected single-use value, or throw `replayed` (the caller's transaction then rolls back). */
  async commitReplay(tx: Tx, r: CollectingReplay): Promise<void> {
    for (const it of r.items) {
      const n = await tx.$executeRaw`INSERT INTO "ConnectReplay" ("namespace", "key", "expiresAt") VALUES (${it.namespace}, ${it.key}, ${new Date(it.expiresAt * 1000)}) ON CONFLICT DO NOTHING`;
      if (n !== 1) throw new ConnectError('replayed', 'already used', 401);
    }
  }

  /** Whether a single-use value is already spent (a read; the insert in commitReplay is the check). */
  async replaySeen(namespace: string, key: string): Promise<boolean> {
    return !!(await this.prisma.connectReplay.findUnique({ where: { namespace_key: { namespace, key } }, select: { key: true } }));
  }

  async pruneReplay(): Promise<number> {
    return (await this.prisma.connectReplay.deleteMany({ where: { expiresAt: { lt: new Date() } } })).count;
  }

  // ── keys ──────────────────────────────────────────────────────────────────

  /** A new key for the connection, sealed to its row. */
  async newKey(tx: Tx, connectionId: string, state: 'active' | 'staged'): Promise<KeyObject> {
    const key = generatePrivateKey();
    const id = randomUUID();
    const sealed = this.cipher().encryptPrivateKey(key, rowAad('ConnectKey', 'privateKey', id));
    await tx.connectKey.create({ data: {
      id, connectionId, kid: thumbprint(key), state, publicJwk: publicJwk(key) as unknown as Prisma.InputJsonValue, privateKey: sealed,
      activatedAt: state === 'active' ? new Date() : null,
    } });
    return key;
  }

  private unseal(row: { id: string; privateKey: string | null }): KeyObject {
    if (!row.privateKey) throw new ConnectError('key_unavailable', 'the key was wiped', 503);
    return this.cipher().decryptPrivateKey(row.privateKey, rowAad('ConnectKey', 'privateKey', row.id));
  }

  async keyByState(connectionId: string, state: 'active' | 'staged', db: Tx | PrismaService = this.prisma): Promise<KeyObject | null> {
    const row = await db.connectKey.findFirst({ where: { connectionId, state, privateKey: { not: null } }, orderBy: { createdAt: 'desc' } });
    return row ? this.unseal(row) : null;
  }

  async activeKey(connectionId: string, db: Tx | PrismaService = this.prisma): Promise<KeyObject> {
    const k = await this.keyByState(connectionId, 'active', db);
    if (!k) throw new ConnectError('key_unavailable', 'this connection has no active key', 503);
    return k;
  }

  /** Our public keys that may have signed tokens for this connection (active and retiring within their overlap). */
  async ourVerifyKeys(connectionId: string): Promise<KeyRing> {
    const rows = await this.prisma.connectKey.findMany({ where: { connectionId, OR: [{ state: 'active' }, { state: 'retiring', retiringUntil: { gt: new Date() } }] } });
    return keyring(rows.map((r) => r.publicJwk as unknown));
  }

  async publicKeys(connectionId: string, states: string[]): Promise<KeyObject[]> {
    const rows = await this.prisma.connectKey.findMany({ where: { connectionId, state: { in: states } }, orderBy: { createdAt: 'asc' } });
    return rows.map((r) => publicKeyFromJwk(r.publicJwk));
  }

  // ── master key rotation (0.302, connect.master-key-rewrap) ───────────────────

  /**
   * How many sealed secrets are not under the current master key: connections' private keys
   * (ConnectKey.privateKey, a8ck1) and Quick Connect PKCE verifiers (ConnectQcAttempt.pkceVerifier), each
   * either under CONNECT_MASTER_KEY_PREVIOUS (rewrappable) or under a key this server does not hold. Queued
   * event bodies (a8cq1) are counted too, for the operator: they are not rewrapped here (their body never
   * changes, §275), they drain as they are delivered or expire. Counted within the operator tenant only
   * (§274); null without one.
   */
  async masterKeyStatus(tenantId: string | null) {
    if (!tenantId) return null;
    const mk = masterKeys();
    const [cur] = mk.current();
    const ids = [...mk.keys.keys()];
    const prevIds = ids.filter((i) => i !== cur);
    const conns = (await this.prisma.connectConnection.findMany({ where: { tenantId }, select: { id: true } })).map((c) => c.id);
    const keyRows = await this.prisma.connectKey.findMany({ where: { connectionId: { in: conns }, privateKey: { not: null }, NOT: { privateKey: { startsWith: `a8ck1.${cur}.` } } }, select: { privateKey: true } });
    const qcRows = await this.prisma.connectQcAttempt.findMany({ where: { tenantId, NOT: { pkceVerifier: { startsWith: `a8ck1.${cur}.` } } }, select: { pkceVerifier: true } });
    const idOf = (blob: string | null) => (blob ?? '').split('.')[1] ?? '';
    const under = [...keyRows.map((r) => idOf(r.privateKey)), ...qcRows.map((r) => idOf(r.pkceVerifier))];
    const queued = await this.prisma.$queryRaw<{ n: bigint }[]>`SELECT count(*) AS n FROM connect_event_queue WHERE owner_tenant = ${tenantId} AND status = 'pending' AND body NOT LIKE ${`a8cq1.${cur}.%`}`;
    return {
      previousConfigured: prevIds.length > 0,
      sealedUnderPrevious: under.filter((i) => prevIds.includes(i)).length,
      sealedUnderUnknownKey: under.filter((i) => !ids.includes(i)).length,
      queuedBodiesUnderOtherKey: Number(queued[0]?.n ?? 0),
    };
  }

  /**
   * Rewrap every sealed private key and PKCE verifier still under CONNECT_MASTER_KEY_PREVIOUS under the
   * current key, so the previous key can be retired. Each row is replaced only if it still holds the
   * value read (compare-and-set): a key wiped or rotated meanwhile stays as the other writer left it, and
   * a wiped key is never brought back. The associated data is the row's, as when it was sealed. One audit
   * row when anything was rewrapped. Nothing is done without a previous key configured: a value under any
   * other key cannot be opened, and is counted (masterKeyStatus), never changed.
   */
  async rewrapSealed(): Promise<{ keys: number; verifiers: number; failed: number }> {
    const mk = masterKeys();
    const [cur] = mk.current();
    const prevIds = [...mk.keys.keys()].filter((i) => i !== cur);
    if (!prevIds.length) return { keys: 0, verifiers: 0, failed: 0 };
    const cipher = this.cipher();
    let keys = 0, verifiers = 0, failed = 0;
    const under = prevIds.map((i) => ({ privateKey: { startsWith: `a8ck1.${i}.` } }));
    for (const row of await this.prisma.connectKey.findMany({ where: { OR: under }, select: { id: true, privateKey: true }, take: 1000 })) {
      try {
        const next = cipher.rewrap(row.privateKey!, rowAad('ConnectKey', 'privateKey', row.id));
        keys += (await this.prisma.connectKey.updateMany({ where: { id: row.id, privateKey: row.privateKey }, data: { privateKey: next } })).count;
      } catch { failed++; }
    }
    const underQc = prevIds.map((i) => ({ pkceVerifier: { startsWith: `a8ck1.${i}.` } }));
    for (const row of await this.prisma.connectQcAttempt.findMany({ where: { OR: underQc }, select: { connectionId: true, pkceVerifier: true }, take: 1000 })) {
      try {
        const next = cipher.rewrap(row.pkceVerifier, rowAad('ConnectQcAttempt', 'pkceVerifier', row.connectionId));
        verifiers += (await this.prisma.connectQcAttempt.updateMany({ where: { connectionId: row.connectionId, pkceVerifier: row.pkceVerifier }, data: { pkceVerifier: next } })).count;
      } catch { failed++; }
    }
    if (keys || verifiers || failed) {
      await this.audit.log({
        action: 'CONNECT_MASTER_KEY_REWRAPPED', resource: 'connect_master_key', resourceId: cur,
        metadata: redactAudit({ to_key_id: cur, from_key_ids: prevIds, keys_rewrapped: keys, qc_attempts_rewrapped: verifiers, failed }),
      });
    }
    return { keys, verifiers, failed };
  }

  /** Wipe every private key of a connection (revocation, failed pairing). Public halves stay as history. */
  async wipeKeys(tx: Tx, connectionId: string): Promise<void> {
    await tx.connectKey.updateMany({ where: { connectionId }, data: { privateKey: null } });
    await tx.connectKey.updateMany({ where: { connectionId, state: { in: ['active', 'staged', 'retiring'] } }, data: { state: 'retired', retiredAt: new Date() } });
  }

  /** The peer's trusted keys as a ring (from pairing, then endorsed JWKS). */
  static peerRing(remoteKeys: unknown): KeyRing {
    const list = Array.isArray(remoteKeys) ? remoteKeys : [];
    try { return keyring(list); } catch { return new Map(); }
  }

  static jwkList(keys: PublicJwk[]): Prisma.InputJsonValue { return keys as unknown as Prisma.InputJsonValue; }

  // ── destinations and transport ──────────────────────────────────────────────

  policy(): DestinationPolicy {
    const prisma = this.prisma;
    return {
      async get(connectionId: string): Promise<ApprovedDestination> {
        const row = await prisma.connectDestination.findUnique({ where: { connectionId } });
        if (!row) throw new ConnectError('destination_policy_unavailable', 'no approved destination', 503);
        return loadCheckedDestination(row.record, row.digest, connectionId);
      },
    };
  }

  transport(connectionId: string): GuardedTransport {
    return new GuardedTransport(this.policy(), connectionId, {
      resolver: testResolver(), _dialer: testDialer(), totalTimeoutMs: 15000, connectTimeoutMs: 5000, maxResponseBytes: 2 * 1024 * 1024,
    });
  }

  // ── inbound source policy (IP_ALLOWLIST_AND_BOOTSTRAP.md §1) ───────────────

  /**
   * Both layers must admit `source`: the installation layer (CONNECT_SOURCE_ALLOW)
   * and the connection layer (`nets`, this connection's rules). Either empty is
   * a refusal. There is no open mode and no exception for any route.
   */
  static admits(source: string, nets: string[]): boolean {
    const a = normalizeAddress(source);
    if (!a) return false;
    const inst = sourceAllow();
    if (!inst.some((n) => addressInNet(a, n))) return false;
    return nets.some((n) => { try { return addressInNet(a, n); } catch { return false; } });
  }

  /** Live connection-layer nets of one connection (normal rules and unexpired pairing rules). */
  async connectionNets(connectionId: string, purposes: string[] = ['normal', 'pairing']): Promise<string[]> {
    const rows = await this.prisma.connectSourceRule.findMany({ where: { connectionId, purpose: { in: purposes }, OR: [{ expiresAt: null }, { expiresAt: { gt: new Date() } }] }, select: { net: true } });
    return rows.map((r) => r.net);
  }

  // ── audit ──────────────────────────────────────────────────────────────────

  /** Redacted (the SDK's redactAudit: no token, assertion, code, signature or key survives), on the tamper-evident ActivityLog. */
  async auditLog(action: ActivityAction, o: { tenantId: string; connectionId?: string; actorId?: string | null; op: string; meta?: Record<string, unknown> }): Promise<void> {
    let metadata: Record<string, unknown>;
    try { metadata = redactAudit({ op: o.op, ...(o.meta ?? {}) }); } catch { metadata = { op: o.op }; }
    await this.audit.log({ action, tenantId: o.tenantId, actorId: o.actorId ?? undefined, resource: RESOURCE, resourceId: o.connectionId, metadata });
  }
}
