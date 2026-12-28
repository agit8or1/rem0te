import { Injectable, Logger, type OnModuleDestroy } from '@nestjs/common';
import { Prisma, type ConnectConnection, type ConnectSyncState } from '@prisma/client';
import { hostname } from 'node:os';
import { randomUUID } from 'node:crypto';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { ConnectError, redactAudit } from './vendor/agit8or-connect/src/index.ts';
import { PostgresDatabase, PostgresRateLimitStore } from './vendor/agit8or-connect/src/postgres.ts';
import { PostgresEventQueue } from './vendor/agit8or-connect/src/pg-outbox.ts';
import { applySync, prepareSync, type SyncBinding } from './vendor/agit8or-connect/src/sync.ts';
import type { ClaimedEvent } from './vendor/agit8or-connect/src/outbox.ts';
import { ConnectService, SECURITY_CODES, type ConnectActor } from './connect.service';
import { ConnectStore, RESOURCE } from './connect-store.service';
import { connectEnabled, masterKeys } from './connect-env';
import { cerr } from './connect-errors';
import { ConnectSyncOutbox } from './connect-sync-outbox';
import { PrismaPgPool, SavepointPgPool, runSql, txQuery } from './connect-sync-pg';
import { syncCatalog, syncProfile, syncProfiles, usableRoutes, type Cadence, type PublishResult, type Route, type SyncItem, type SyncProfile } from './connect-sync-registry';
import { HEALTH_CONCURRENCY, healthAfter, healthCheckSeconds, healthVerdict, type HealthVerdict } from './connect-health';
import {
  LEASE_SECONDS, MAX_AGE_SECONDS, MAX_REACHED_ATTEMPTS, allowedFromReservation, ladderNext, open, retryDelaySeconds, sealAad,
  sweepEnabled, syncConfig, timeScale, windowStart, type SyncConfig,
} from './connect-sync-policy';

/**
 * The Agit8or Connect sync engine (0.272, §275, K2): inbound receipts,
 * outbound delivery, schedules and reconciliation, and the console's view.
 * The outbox (connect-sync-outbox.ts) is how changes are queued.
 *
 * Built on the vendored SDK, not beside it: prepareSync/applySync with the
 * 'postgres' dialect for every inbound tenant event, PostgresEventQueue for
 * the queue (leases with FOR UPDATE SKIP LOCKED, creation-order drain,
 * unreached attempts not counted, dead letters, requeue with the original
 * id, cancel without delete), PostgresRateLimitStore for the send and
 * receive budgets. Audit stays on rem0te's sealed ActivityLog through the
 * SDK's redactAudit (K1's decision); there is no action-approval store,
 * because no inbound event may ask for an action (directive §10).
 *
 * Multi-instance. Every API process runs the worker. The queue's claim is
 * FOR UPDATE SKIP LOCKED with a lease, so two processes never hold the same
 * event; every schedule (health, inventory, reconciliation, Sync Now) is a
 * compare-and-set on the connection's ConnectSyncState row, so one process
 * runs each due job. Everything is in the database: a restart resumes where
 * the rows say.
 *
 * Tenants. Every queue row carries its owner (set by the database from its
 * connection); every host query here names the connection's tenant; the
 * binding of an inbound event is built only from the connection and grant
 * rows locked in its own transaction.
 */
const unix = () => Math.floor(Date.now() / 1000);
type Live = { kind: 'send'; c: ConnectConnection } | { kind: 'stop'; code: string } | { kind: 'drop'; code: string };

export interface SyncSummary {
  routes: { direction: 'in' | 'out'; type: string; profile: string }[];
  grants: number;
  queue: { pending: number; delivered: number; dead: number; cancelled: number };
  failed: { eventId: string; type: string; attempts: number; lastError: string | null; createdAt: number }[];
  issues: { id: string; kind: string; type: string; revision: number | null; errorCode: string | null; createdAt: Date }[];
  lastSyncAt: Date | null; lastDeliveryAt: Date | null; lastReceiptAt: Date | null; lastReconcileAt: Date | null; nextReconcileAt: Date | null;
  circuit: string; nextProbeAt: Date | null; overflowAt: Date | null; overflowCount: number; queueCap: number;
  cadence: { healthSeconds: number; inventorySeconds: number; reconcileSeconds: number };
}

@Injectable()
export class ConnectSyncService implements OnModuleDestroy {
  private readonly logger = new Logger('ConnectSync');
  readonly outbox: ConnectSyncOutbox;
  private readonly queue: PostgresEventQueue;
  private readonly limiter: PostgresRateLimitStore;
  readonly worker = `${hostname().slice(0, 40)}:${process.pid}:${randomUUID().slice(0, 8)}`;
  private timer: NodeJS.Timeout | null = null;
  private healthTimer: NodeJS.Timeout | null = null;
  private running = false;
  private healthRunning = false;
  private readonly healthInFlight = new Set<string>();
  private stopped = true;
  private lastPrune = 0;

  constructor(private readonly prisma: PrismaService, private readonly connect: ConnectService, private readonly store: ConnectStore, private readonly audit: AuditService) {
    const db = new PostgresDatabase(new PrismaPgPool(prisma));
    this.queue = new PostgresEventQueue(db, { lease: LEASE_SECONDS, maxAge: MAX_AGE_SECONDS, maxReached: MAX_REACHED_ATTEMPTS });
    this.limiter = new PostgresRateLimitStore(db);
    this.outbox = new ConnectSyncOutbox(prisma);
  }

  // ── the worker ────────────────────────────────────────────────────────────

  /** CONNECT_SYNC_SWEEP=off (exact) stops every sync job here: test stacks only, never production (§84, §275). */
  start(): void {
    if (!sweepEnabled() || !connectEnabled()) return;
    this.stopped = false;
    const loop = () => {
      if (this.stopped) return;
      this.timer = setTimeout(() => { void this.tick().finally(loop); }, syncConfig().tickSeconds * 1000);
      this.timer.unref();
    };
    loop();
    // 0.314 (§322): the scheduled health check on its own timer, so a slow or silent peer never delays delivery.
    const healthLoop = () => {
      if (this.stopped) return;
      this.healthTimer = setTimeout(() => { void this.healthTick().finally(healthLoop); }, syncConfig().tickSeconds * 1000);
      this.healthTimer.unref();
    };
    healthLoop();
  }

  onModuleDestroy(): void { this.stopped = true; if (this.timer) clearTimeout(this.timer); if (this.healthTimer) clearTimeout(this.healthTimer); }

  // ── the scheduled health check (0.314, §322, CONNECTION_HEALTH.md §4) ─────

  /**
   * One pass: every active connection whose check is due and not already
   * being checked here, at most HEALTH_CONCURRENCY in flight in this process.
   * A pass starts the checks and does not wait for them, so a silent peer
   * (bounded by the transport) holds up only its own check, never another
   * connection's. Each check catches its own failure. Across processes the
   * compare-and-set on nextHealthCheckAt lets one process check each
   * connection per period.
   */
  async healthTick(): Promise<void> {
    if (this.healthRunning || !connectEnabled()) return;
    this.healthRunning = true;
    try {
      const room = HEALTH_CONCURRENCY - this.healthInFlight.size;
      if (room <= 0) return;
      const now = new Date();
      const due = await this.prisma.connectConnection.findMany({
        where: { state: 'active', id: { notIn: [...this.healthInFlight] }, OR: [{ syncState: null }, { syncState: { OR: [{ nextHealthCheckAt: null }, { nextHealthCheckAt: { lte: now } }] } }] },
        orderBy: { createdAt: 'asc' }, take: room,
      });
      for (const c of due) {
        this.healthInFlight.add(c.id);
        void this.healthCheck(c)
          .catch((e) => { this.logger.warn(`health ${c.id.slice(0, 8)}: ${(e as ConnectError).code ?? (e as Error).name}`); })
          .finally(() => { this.healthInFlight.delete(c.id); });
      }
    } finally { this.healthRunning = false; }
  }

  /**
   * Check one connection: claim, ask, record. Returns the verdict, or null
   * when nothing was checked (not due, claimed elsewhere, kill switch). Only
   * reachability is written: health on a still-active connection, the
   * check's own row, and an audit row when health changes. A security
   * failure blocks the connection through securityBlock, as a delivery
   * does. Nothing here activates, resumes, unblocks or grants anything.
   */
  async healthCheck(c: ConnectConnection, now = new Date()): Promise<HealthVerdict | null> {
    if (c.state !== 'active') return null;
    // The kill switch: no call, no claim, nothing written.
    if (await this.connect.kill.engaged(c.tenantId)) return null;
    await this.state(c);
    const claimed = await this.prisma.connectSyncState.updateMany({
      where: { connectionId: c.id, tenantId: c.tenantId, OR: [{ nextHealthCheckAt: null }, { nextHealthCheckAt: { lte: now } }] },
      data: { nextHealthCheckAt: new Date(now.getTime() + healthCheckSeconds() * 1000) },
    });
    if (claimed.count !== 1) return null;
    let probe: Awaited<ReturnType<ConnectService['healthProbe']>>;
    try { probe = await this.connect.healthProbe(c); } catch (e) {
      if ((e as ConnectError).code === 'kill_switch') return null; // engaged meanwhile: nothing written
      throw e;
    }
    const at = new Date();
    const v = healthVerdict(probe.res, probe.error, { installationId: c.remoteInstallationId, nowSeconds: Math.floor(at.getTime() / 1000) }, SECURITY_CODES);
    await this.prisma.connectSyncState.updateMany({
      where: { connectionId: c.id, tenantId: c.tenantId },
      data: { lastHealthCheckAt: at, healthCheckResult: v.result, healthCheckCode: v.code, healthCheckFailures: v.result === 'passed' ? 0 : { increment: 1 } },
    });
    if (v.result === 'blocked') {
      await this.connect.securityBlock(c, v.code!, probe.evidence ?? { code: v.code });
      return v;
    }
    // Re-read: a connection paused, blocked or revoked during the call keeps what it has.
    const fresh = await this.prisma.connectConnection.findFirst({ where: { id: c.id, tenantId: c.tenantId } });
    if (!fresh || fresh.state !== 'active') return v;
    const next = healthAfter(v, fresh);
    if (next) {
      const data: Prisma.ConnectConnectionUpdateManyMutationInput = next === 'connected'
        ? { health: 'connected', lastSuccessAt: at, lastErrorCode: null }
        : { health: next, lastErrorCode: v.code, lastErrorAt: at };
      const n = await this.prisma.connectConnection.updateMany({ where: { id: c.id, tenantId: c.tenantId, state: 'active', health: fresh.health }, data });
      if (n.count === 1) await this.store.auditLog('CONNECT_CONNECTION_CHANGED', { tenantId: c.tenantId, connectionId: c.id, op: 'health_changed', meta: { from: fresh.health ?? 'connected', to: next, code: v.code } });
    } else if (v.result === 'passed') {
      await this.prisma.connectConnection.updateMany({ where: { id: c.id, tenantId: c.tenantId, state: 'active' }, data: { lastSuccessAt: at } });
    }
    // Reachable again with the delivery circuit open: probe now instead of waiting out the ladder (one event, as the ladder would).
    if (v.result === 'passed') {
      await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId, circuit: 'open', nextProbeAt: { gt: at } }, data: { nextProbeAt: at } });
    }
    return v;
  }

  /** One pass: deliver, then due schedules, then (hourly) retention. Never twice at once in this process. */
  async tick(): Promise<void> {
    if (this.running || !connectEnabled()) return;
    this.running = true;
    try {
      const cfg = syncConfig();
      const conns = await this.prisma.connectConnection.findMany({ where: { state: { in: ['active', 'revoked'] } }, orderBy: { createdAt: 'asc' }, take: 500 });
      for (const c of conns) {
        try {
          if (c.state === 'revoked') { await this.cancelLeftovers(c); continue; }
          // 0.287 (§294): the kill switch. Nothing is claimed, sent, scheduled or rotated; nothing is spent or cancelled.
          if (await this.connect.kill.engaged(c.tenantId)) continue;
          const st = await this.state(c);
          await this.deliver(c, st, cfg);
          await this.schedule(c, cfg);
          // 0.287 (§294): the 90-day rotation reminder and the scheduled rotation, through the one rotation path.
          await this.connect.rotationDue(c);
        } catch (e) {
          this.logger.warn(`sync ${c.id.slice(0, 8)}: ${(e as ConnectError).code ?? (e as Error).name}`);
        }
      }
      if (Date.now() - this.lastPrune > 3600_000) { this.lastPrune = Date.now(); await this.prune(cfg); }
    } finally { this.running = false; }
  }

  private async state(c: ConnectConnection): Promise<ConnectSyncState> {
    return this.prisma.connectSyncState.upsert({ where: { connectionId: c.id }, create: { connectionId: c.id, tenantId: c.tenantId }, update: {} });
  }

  private async cancelLeftovers(c: ConnectConnection): Promise<void> {
    const n = await runSql(this.prisma, `SELECT 1 FROM connect_event_queue WHERE connection_id = $1 AND owner_tenant = $2 AND status = 'pending' LIMIT 1`, [c.id, c.tenantId]);
    if (n.rows.length) await this.queue.cancelConnection(c.id);
  }

  /** Live re-check before every send: the connection, the grant, the scope and the negotiated route, read now. */
  private async recheck(connectionId: string, tenantId: string, ev: ClaimedEvent): Promise<Live> {
    const c = await this.prisma.connectConnection.findFirst({ where: { id: connectionId, tenantId } });
    if (!c || c.state !== 'active') return { kind: 'stop', code: `connection_${c?.state ?? 'gone'}` };
    // 0.287 (§294): engaged between the claim and this send: give the rest back unspent.
    if (await this.connect.kill.engaged(tenantId)) return { kind: 'stop', code: 'kill_switch' };
    const g = await this.prisma.connectTenantGrant.findFirst({ where: { connectionId, tenantId, localRef: ev.tenant } });
    if (!g || g.status !== 'active' || !g.outboundEvents.includes(ev.event_type)) return { kind: 'drop', code: 'grant_revoked' };
    if (!c.outboundScopes.includes('events:publish')) return { kind: 'drop', code: 'scope_withdrawn' };
    if (!usableRoutes(c.remoteAppType, c.negotiatedExtensions).some((r) => r.direction === 'out' && r.type === ev.event_type)) return { kind: 'drop', code: 'route_not_negotiated' };
    return { kind: 'send', c };
  }

  /** Give leased events back without spending an attempt (the peer was not reached, or sending stopped). */
  private async release(evs: ClaimedEvent[], code: string, retryAt: number): Promise<void> {
    for (const ev of evs) await this.queue.recordFailure(ev.event_id, this.worker, { reached: false, error: code, retryAt });
  }

  private async deliver(c: ConnectConnection, st: ConnectSyncState, cfg: SyncConfig): Promise<void> {
    const k = timeScale();
    let limit = cfg.batch;
    if (st.circuit !== 'closed') {
      if (st.nextProbeAt && st.nextProbeAt.getTime() > Date.now()) return; // open: nothing to this peer, no attempt spent
      limit = 1; // half-open: one probe delivery
      await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId }, data: { circuit: 'half_open', updatedAt: new Date() } });
    }
    // Reserve only what is waiting: an empty tick never spends the connection's budget.
    limit = Math.min(limit, await ConnectSyncOutbox.pendingUpTo(this.prisma, c.id, limit));
    if (!limit) {
      if (st.circuit !== 'closed') await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId }, data: { circuit: 'closed', step: 0, nextProbeAt: null, updatedAt: new Date() } });
      return;
    }
    const t = unix();
    const used = await this.limiter.hit(`out:${c.id}`, windowStart(t), 60, limit);
    const allowed = allowedFromReservation(limit, used, cfg.ratePerMinute);
    if (!allowed) return;
    const claimed = await this.queue.claim(c.id, this.worker, allowed);
    if (!claimed.length) {
      if (st.circuit !== 'closed') await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId }, data: { circuit: 'closed', step: 0, nextProbeAt: null, updatedAt: new Date() } });
      return;
    }
    const deadline = t + LEASE_SECONDS - 30;
    const keys = masterKeys();
    let delivered = 0; let lastError: string | null = null;
    for (let i = 0; i < claimed.length; i++) {
      const ev = claimed[i];
      if (unix() > deadline) { await this.release(claimed.slice(i), 'lease_budget', unix() + 1); break; }
      const live = await this.recheck(c.id, c.tenantId, ev);
      if (live.kind === 'stop') { await this.release(claimed.slice(i), live.code, unix() + Math.ceil(60 * k)); return; }
      if (live.kind === 'drop') { await this.queue.recordFailure(ev.event_id, this.worker, { reached: true, httpStatus: 403, error: live.code }); continue; }
      let body: Buffer;
      try { body = open((id) => { try { return keys.get(id); } catch { return undefined; } }, sealAad(ev.event_id, c.id), ev.body.toString('utf8')); } catch {
        await this.queue.recordFailure(ev.event_id, this.worker, { reached: true, httpStatus: 422, error: 'sealed_body_unreadable' });
        continue;
      }
      let res: { status: number; code: string | null };
      try {
        res = await this.connect.deliverSyncEvent(live.c, ev.event_id, body);
      } catch (e) {
        const code = (e as ConnectError).code ?? 'transport_error';
        if (SECURITY_CODES.has(code)) {
          await this.connect.securityBlock(live.c, code, (e as { evidence?: Record<string, unknown> }).evidence ?? { code });
          await this.release(claimed.slice(i), code, unix() + Math.ceil(60 * k));
          return;
        }
        await this.openCircuit(c, st, code, claimed.slice(i));
        return;
      }
      if (res.status >= 200 && res.status < 300) { await this.queue.markDelivered(ev.event_id, this.worker); delivered++; continue; }
      lastError = res.code ?? `http_${res.status}`;
      const attempts = Number(ev.reached_attempts) + 1;
      await this.queue.recordFailure(ev.event_id, this.worker, { reached: true, httpStatus: res.status, error: lastError, retryAt: unix() + Math.ceil(retryDelaySeconds(attempts) * k) });
    }
    const now = new Date();
    await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId }, data: {
      circuit: 'closed', step: 0, nextProbeAt: null, consecutiveFailures: 0, lastSyncAt: now, ...(delivered ? { lastDeliveryAt: now } : {}), lastErrorCode: lastError, updatedAt: now,
    } });
    if (delivered) await this.prisma.connectConnection.updateMany({ where: { id: c.id, tenantId: c.tenantId, state: 'active' }, data: { lastSuccessAt: now, health: 'connected' } });
  }

  /** The peer was not reached: open the circuit on the connection's ladder and give every leased event back unspent. */
  private async openCircuit(c: ConnectConnection, st: ConnectSyncState, code: string, rest: ClaimedEvent[]): Promise<void> {
    const { step, delaySeconds } = ladderNext(st.circuit === 'closed' ? 0 : st.step);
    const at = new Date(Date.now() + Math.ceil(delaySeconds * timeScale() * 1000));
    await this.release(rest, code, Math.floor(at.getTime() / 1000));
    await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId }, data: {
      circuit: 'open', step, nextProbeAt: at, consecutiveFailures: { increment: 1 }, lastErrorCode: code, updatedAt: new Date(),
    } });
    await this.prisma.connectConnection.updateMany({ where: { id: c.id, tenantId: c.tenantId, state: 'active' }, data: { health: 'offline', lastErrorCode: code, lastErrorAt: new Date() } });
  }

  // ── schedules and reconciliation ───────────────────────────────────────────

  private outRoutes(c: ConnectConnection): Route[] {
    return usableRoutes(c.remoteAppType, c.negotiatedExtensions).filter((r) => r.direction === 'out');
  }

  /** Claim a due job: one process wins the compare-and-set; the others see it moved. */
  private async claimJob(c: ConnectConnection, field: 'nextHealthAt' | 'nextInventoryAt' | 'nextReconcileAt', seconds: number): Promise<boolean> {
    const now = new Date();
    const next = new Date(now.getTime() + seconds * 1000);
    const n = await this.prisma.connectSyncState.updateMany({
      where: { connectionId: c.id, tenantId: c.tenantId, OR: [{ [field]: null }, { [field]: { lte: now } }] },
      data: { [field]: next, updatedAt: now },
    });
    return n.count === 1;
  }

  private async schedule(c: ConnectConnection, cfg: SyncConfig): Promise<void> {
    const routes = this.outRoutes(c);
    if (!routes.length) return;
    const requested = await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId, syncRequestedAt: { not: null } }, data: { syncRequestedAt: null } });
    if (requested.count === 1 || await this.claimJob(c, 'nextReconcileAt', cfg.reconcileSeconds)) {
      await this.reconcile(c, 'full');
      return;
    }
    if (await this.claimJob(c, 'nextHealthAt', cfg.healthSeconds)) await this.reconcile(c, 'health');
    if (await this.claimJob(c, 'nextInventoryAt', cfg.inventorySeconds)) await this.reconcile(c, 'inventory');
    await this.reconcile(c, 'catchup');
  }

  /**
   * From the authoritative snapshot (HOST_SYNC.md: "reconcile after downtime
   * from authoritative snapshots; never infer recovery or deletion from
   * silence"):
   *   - health / inventory: the objects of that cadence, published only if
   *     they changed (to every destination);
   *   - full (every 24 h, and Sync Now): every object; a changed one gets its
   *     next revision for every destination, an unchanged one is re-sent at
   *     its current revision to this connection only (the peer answers
   *     `unchanged`); never to the connection that last gave it to us;
   *   - catchup: a grant whose syncedRevision fell behind its customer's
   *     revision (its queue was full), once the queue is below its low-water
   *     mark: the objects changed since, then the gap is closed.
   * An object the snapshot no longer has is counted, never deleted or
   * reported as deleted.
   */
  async reconcile(c: ConnectConnection, mode: 'full' | 'health' | 'inventory' | 'catchup'): Promise<{ sent: number; absent: number; stoppedAt?: string }> {
    const cfg = syncConfig();
    const routes = this.outRoutes(c);
    const grants = await this.prisma.connectTenantGrant.findMany({ where: { connectionId: c.id, tenantId: c.tenantId, status: 'active' }, orderBy: { createdAt: 'asc' } });
    let sent = 0; let absent = 0;
    for (const g of grants) {
      let behindTo: bigint | null = null;
      if (mode === 'catchup') {
        const cr = await this.prisma.connectSyncCustomerRevision.findFirst({ where: { customerId: g.customerId, tenantId: c.tenantId } });
        if (!cr || cr.revision <= g.syncedRevision) continue;
        if (await ConnectSyncOutbox.pendingUpTo(this.prisma, c.id, cfg.lowWater) >= cfg.lowWater) return { sent, absent, stoppedAt: 'backpressure' };
        behindTo = cr.revision;
      }
      let complete = true;
      for (const p of syncProfiles()) {
        const types = routes.filter((r) => r.profile === p.id && g.outboundEvents.includes(r.type) && (mode === 'full' || mode === 'catchup' || p.outbound[r.type]?.cadence === (mode as Cadence))).map((r) => r.type);
        if (!types.length || !p.snapshot) continue;
        const scope = { tenantId: c.tenantId, customerId: g.customerId };
        const items = await p.snapshot(this.prisma, scope, types);
        const sources = await this.prisma.connectSyncSource.findMany({ where: { tenantId: c.tenantId, customerId: g.customerId, profile: p.id }, select: { objectId: true, customerRev: true } });
        const seen = new Set(items.map((i) => i.objectId));
        absent += sources.filter((s) => !seen.has(s.objectId)).length;
        const since = new Map(sources.map((s) => [s.objectId, s.customerRev]));
        const todo = mode === 'catchup' ? items.filter((i) => (since.get(i.objectId) ?? BigInt(Number.MAX_SAFE_INTEGER)) > g.syncedRevision) : items;
        for (let at = 0; at < todo.length; at += 50) {
          if (await ConnectSyncOutbox.pendingUpTo(this.prisma, c.id, cfg.queueCap) >= cfg.queueCap) { complete = false; break; }
          const batch = todo.slice(at, at + 50);
          const results = await this.prisma.$transaction(async (tx) => {
            const out: PublishResult[] = [];
            for (const it of batch) out.push(await this.publishOne(tx, p, scope, it, c.id, mode === 'full' || mode === 'catchup'));
            return out;
          }, { timeout: 60_000 });
          sent += results.filter((r) => r.status === 'queued').length;
          if (results.some((r) => (r.skipped ?? 0) > 0 || r.status === 'unavailable')) { complete = false; break; }
        }
        if (!complete) break;
      }
      if (mode === 'catchup' && complete && behindTo !== null) {
        await this.prisma.connectTenantGrant.updateMany({ where: { id: g.id, tenantId: c.tenantId, syncedRevision: g.syncedRevision }, data: { syncedRevision: behindTo } });
      }
      if (!complete) {
        if (mode === 'full') await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId }, data: { nextReconcileAt: new Date(Date.now() + 300_000 * timeScale()) } });
        return { sent, absent, stoppedAt: 'backpressure' };
      }
    }
    const now = new Date();
    await this.prisma.connectSyncState.updateMany({ where: { connectionId: c.id, tenantId: c.tenantId }, data: { lastSyncAt: now, ...(mode === 'full' ? { lastReconcileAt: now } : {}), updatedAt: now } });
    return { sent, absent };
  }

  private async publishOne(tx: Prisma.TransactionClient, p: SyncProfile, scope: { tenantId: string; customerId: string }, it: SyncItem, connectionId: string, resend: boolean): Promise<PublishResult> {
    const r = await this.outbox.publish(tx, scope, p.id, it);
    if (r.status !== 'unchanged' || !resend) return r;
    return this.outbox.publish(tx, scope, p.id, it, { onlyConnection: connectionId });
  }

  /** Retention: receipts past the delivery and replay windows, delivered and cancelled events, spent rate-limit windows. Dead letters, cursors and the review list stay. */
  private async prune(cfg: SyncConfig): Promise<void> {
    const cutoff = unix() - cfg.retentionDays * 86400;
    await runSql(this.prisma, `DELETE FROM connect_sync_receipt WHERE event_key IN (SELECT event_key FROM connect_sync_receipt WHERE received_at < $1 AND outcome <> 'pending' LIMIT 10000)`, [cutoff]);
    await runSql(this.prisma, `DELETE FROM connect_event_queue WHERE event_id IN (SELECT event_id FROM connect_event_queue WHERE status IN ('delivered', 'cancelled') AND created_at < $1 LIMIT 10000)`, [cutoff]);
    await runSql(this.prisma, `DELETE FROM connect_ratelimit WHERE expires_at < $1`, [unix()]);
  }

  // ── inbound ────────────────────────────────────────────────────────────────

  inboundTypes(c: ConnectConnection): string[] {
    return usableRoutes(c.remoteAppType, c.negotiatedExtensions).filter((r) => r.direction === 'in').map((r) => r.type);
  }

  /** Whether a tenant event of this type has a route here at all (else K1 refuses it as before: event_type_not_allowed). */
  accepts(c: ConnectConnection, type: string): boolean {
    return c.state === 'active' && this.inboundTypes(c).includes(type);
  }

  /**
   * One inbound tenant event, after K1 authenticated the source, verified the
   * raw signed bytes, time window, sender, receiver, connection and id, and
   * validated the envelope (HOST_SYNC.md, receiving). In ONE transaction:
   * lock the connection and the grant, build the binding from those rows
   * only, prepareSync, then applySync with the profile's write on the same
   * connection; the receipt and cursor are given their owner; a conflict is
   * recorded for review and the domain left unchanged. Acknowledged only
   * after COMMIT. Duplicate, stale and unchanged are successful no-ops.
   * Directive §10: nothing here, and nothing a handler may call, authorizes
   * an action on a device.
   */
  async receive(c: ConnectConnection, env: Record<string, unknown>, eventId: string): Promise<{ status: string }> {
    const cfg = syncConfig();
    const used = await this.limiter.hit(`in:${c.id}`, windowStart(unix()), 60, 1);
    if (used > cfg.inboundPerMinute) throw cerr('rate_limited', 'too many events', 429);
    const catalog = syncCatalog();
    if (!catalog) throw cerr('sync_unavailable', '', 503);
    const type = String(env.type);
    let info: { profile: string; subject: string; revision: number; incoming: string; eventKey: string } | null = null;
    try {
      const outcome = await this.prisma.$transaction(async (tx) => {
        const [conn] = (await runSql(tx, `SELECT "id", "tenantId", "state", "inboundScopes", "negotiatedExtensions", "remoteAppType", "remoteInstallationId"
          FROM "ConnectConnection" WHERE "id" = $1 AND "tenantId" = $2 FOR SHARE`, [c.id, c.tenantId])).rows;
        if (!conn || conn.state !== 'active') throw cerr('invalid_client', 'connection is not active', 401);
        const [g] = (await runSql(tx, `SELECT "id", "customerId", "localRef", "remoteTenant", "inboundEvents" FROM "ConnectTenantGrant"
          WHERE "connectionId" = $1 AND "tenantId" = $2 AND "remoteTenant" = $3 AND "status" = 'active' FOR SHARE`, [c.id, c.tenantId, String(env.tenant ?? '')])).rows;
        if (!g) throw cerr('tenant_not_granted', '', 403);
        const binding: SyncBinding = {
          owner_id: conn.tenantId, connection_id: conn.id, peer_installation: conn.remoteInstallationId, local_tenant: g.localRef, remote_tenant: g.remoteTenant,
          local_app: 'rem0te', peer_app: conn.remoteAppType, negotiated: (conn.negotiatedExtensions ?? {}) as Record<string, number>,
          active: true, scopes: conn.inboundScopes, inbound_events: (g.inboundEvents as string[]).filter((t) => this.inboundTypes(c).includes(t)),
        };
        const change = prepareSync(catalog, binding, env);
        const p = syncProfile(change.profile);
        const handler = p?.inbound[change.type];
        if (!handler) throw cerr('event_type_not_allowed', '', 403);
        info = { profile: change.profile, subject: change.subject_key, revision: change.revision, incoming: change.payload_hash, eventKey: change.event_key };
        const ctx = {
          tenantId: conn.tenantId as string, customerId: g.customerId as string, connectionId: conn.id as string, grantId: g.id as string, eventId,
          publish: (item: SyncItem) => this.outbox.publish(tx, { tenantId: conn.tenantId, customerId: g.customerId }, change.profile, item, { inboundFrom: conn.id, causationId: eventId }),
        };
        const result = await applySync(txQuery(tx), 'postgres', change, (ch) => handler(tx, ch, ctx));
        await runSql(tx, `UPDATE connect_sync_receipt SET owner_tenant = $2, connection_id = $3 WHERE event_key = $1 AND owner_tenant IS NULL`, [change.event_key, conn.tenantId, conn.id]);
        await runSql(tx, `UPDATE connect_sync_cursor SET owner_tenant = $2, connection_id = $3 WHERE subject_key = $1 AND owner_tenant IS NULL`, [change.subject_key, conn.tenantId, conn.id]);
        if (result === 'conflict') {
          const [cur] = (await runSql(tx, `SELECT payload_hash FROM connect_sync_cursor WHERE subject_key = $1`, [change.subject_key])).rows;
          await tx.connectSyncIssue.create({ data: {
            id: randomUUID(), tenantId: conn.tenantId, connectionId: conn.id, kind: 'conflict', profile: change.profile, eventType: change.type,
            eventKey: change.event_key, subjectKey: change.subject_key, revision: BigInt(change.revision), localHash: cur?.payload_hash ?? null, incomingHash: change.payload_hash,
          } });
        }
        await tx.connectSyncState.upsert({ where: { connectionId: conn.id }, create: { connectionId: conn.id, tenantId: conn.tenantId, lastReceiptAt: new Date() }, update: { lastReceiptAt: new Date(), updatedAt: new Date() } });
        return result;
      }, { isolationLevel: Prisma.TransactionIsolationLevel.ReadCommitted, timeout: 30_000, maxWait: 10_000 });
      if (outcome === 'conflict') await this.store.auditLog('CONNECT_SYNC', { tenantId: c.tenantId, connectionId: c.id, op: 'conflict_recorded', meta: { type, revision: (info as { revision: number } | null)?.revision ?? null } });
      return { status: outcome };
    } catch (e) {
      const ce = e instanceof ConnectError ? e : null;
      // Refusals before any domain work (not granted, not allowed, invalid) are the protocol's answer and are not quarantined.
      if (ce && ['tenant_not_granted', 'event_type_not_allowed', 'invalid_request', 'invalid_client', 'rate_limited'].includes(ce.code)) throw ce;
      const code = ce?.code === 'conflict' ? 'event_id_reused' : 'apply_failed';
      // Quarantine after rollback (HOST_SYNC.md): digests only, outside the rolled-back transaction.
      await this.prisma.connectSyncIssue.create({ data: {
        id: randomUUID(), tenantId: c.tenantId, connectionId: c.id, kind: 'quarantined', profile: (info as { profile: string } | null)?.profile ?? null, eventType: type.slice(0, 120),
        eventKey: (info as { eventKey: string } | null)?.eventKey ?? null, subjectKey: (info as { subject: string } | null)?.subject ?? null,
        revision: info ? BigInt((info as { revision: number }).revision) : null, incomingHash: (info as { incoming: string } | null)?.incoming ?? null, errorCode: code,
      } }).catch(() => undefined);
      await this.store.auditLog('CONNECT_SYNC', { tenantId: c.tenantId, connectionId: c.id, op: 'quarantined', meta: { type: type.slice(0, 64), error_code: code } });
      if (ce?.code === 'conflict') throw cerr('conflict', 'event id reused for different content', 409);
      throw cerr('sync_unavailable', 'the change was not applied; retry later', 503);
    }
  }

  // ── the console ────────────────────────────────────────────────────────────

  /** What the connection page shows, or null when sync cannot work on this connection and has no history (nothing drawn). */
  async summary(c: ConnectConnection): Promise<SyncSummary | null> {
    const routes = usableRoutes(c.remoteAppType, c.negotiatedExtensions).map((r) => ({ direction: r.direction, type: r.type, profile: r.profile }));
    const counts = Object.fromEntries((await runSql(this.prisma, `SELECT status, count(*) AS n FROM connect_event_queue WHERE connection_id = $1 AND owner_tenant = $2 GROUP BY status`, [c.id, c.tenantId])).rows.map((r) => [r.status, Number(r.n)]));
    const openIssues = await this.prisma.connectSyncIssue.count({ where: { connectionId: c.id, tenantId: c.tenantId, status: 'open' } });
    const any = Object.values(counts).some((n) => Number(n) > 0) || openIssues > 0;
    if (!routes.length && !any) return null;
    const st = await this.prisma.connectSyncState.findFirst({ where: { connectionId: c.id, tenantId: c.tenantId } });
    const failed = (await runSql(this.prisma, `SELECT event_id, event_type, reached_attempts, last_error, created_at FROM connect_event_queue
      WHERE connection_id = $1 AND owner_tenant = $2 AND status = 'dead' ORDER BY seq DESC LIMIT 50`, [c.id, c.tenantId])).rows;
    const issues = await this.prisma.connectSyncIssue.findMany({ where: { connectionId: c.id, tenantId: c.tenantId, status: 'open' }, orderBy: { createdAt: 'desc' }, take: 50 });
    const cfg = syncConfig();
    return {
      routes,
      grants: await this.prisma.connectTenantGrant.count({ where: { connectionId: c.id, tenantId: c.tenantId, status: 'active' } }),
      queue: { pending: Number(counts.pending ?? 0), delivered: Number(counts.delivered ?? 0), dead: Number(counts.dead ?? 0), cancelled: Number(counts.cancelled ?? 0) },
      failed: failed.map((r) => ({ eventId: r.event_id, type: r.event_type, attempts: Number(r.reached_attempts), lastError: r.last_error ?? null, createdAt: Number(r.created_at) })),
      issues: issues.map((i) => ({ id: i.id, kind: i.kind, type: i.eventType, revision: i.revision === null ? null : Number(i.revision), errorCode: i.errorCode, createdAt: i.createdAt })),
      lastSyncAt: st?.lastSyncAt ?? null, lastDeliveryAt: st?.lastDeliveryAt ?? null, lastReceiptAt: st?.lastReceiptAt ?? null, lastReconcileAt: st?.lastReconcileAt ?? null,
      nextReconcileAt: st?.nextReconcileAt ?? null, circuit: st?.circuit ?? 'closed', nextProbeAt: st?.nextProbeAt ?? null, overflowAt: st?.overflowAt ?? null, overflowCount: st?.overflowCount ?? 0,
      queueCap: cfg.queueCap, cadence: { healthSeconds: cfg.healthSeconds, inventorySeconds: cfg.inventorySeconds, reconcileSeconds: cfg.reconcileSeconds },
    };
  }

  /**
   * 0.287 (§294, connection diagnostics): one compact view of what the connection page needs to judge a sync
   * problem without the database: the last send and receive, the inbound cursors, the queue depth, the last
   * error, and what the other installation offers (its version, protocol, negotiated extensions and the scopes
   * its discovery listed). Read here only; never contacts the other installation.
   */
  async diagnostics(c: ConnectConnection, s: SyncSummary | null) {
    const [cur] = (await runSql(this.prisma, `SELECT count(*)::int AS n, max(revision)::bigint AS rev FROM connect_sync_cursor WHERE connection_id = $1 AND owner_tenant = $2`, [c.id, c.tenantId])).rows;
    const st = await this.prisma.connectSyncState.findFirst({
      where: { connectionId: c.id, tenantId: c.tenantId },
      select: { lastErrorCode: true, updatedAt: true, lastHealthCheckAt: true, healthCheckResult: true, healthCheckCode: true, healthCheckFailures: true, nextHealthCheckAt: true },
    });
    const caps = Array.isArray(c.remoteCapabilities) ? (c.remoteCapabilities as { name: string; risk: string; available?: boolean }[]) : [];
    const later = (a: Date | null, b: Date | null) => (!a ? b : !b ? a : a > b ? a : b);
    return {
      lastSendAt: s?.lastDeliveryAt ?? null,
      lastReceiveAt: later(c.lastInboundAt, s?.lastReceiptAt ?? null),
      cursors: { count: Number(cur?.n ?? 0), highestRevision: cur?.rev === null || cur?.rev === undefined ? null : Number(cur.rev) },
      queue: { pending: s?.queue.pending ?? 0, dead: s?.queue.dead ?? 0, cap: s?.queueCap ?? syncConfig().queueCap },
      lastError: { connection: c.lastErrorCode, connectionAt: c.lastErrorAt, sync: st?.lastErrorCode ?? null },
      peer: {
        app: c.remoteAppType, version: c.remoteAppVersion, protocol: c.protocolVersion, revision: c.revision,
        extensions: (c.negotiatedExtensions ?? {}) as Record<string, number>,
        capabilities: caps.filter((x) => x.available !== false).map((x) => ({ name: x.name, risk: x.risk })).slice(0, 64),
      },
      killSwitch: await this.connect.kill.engaged(c.tenantId),
      // 0.314 (§322): the scheduled health check's own row: its result and code stay here, apart from the last error above.
      healthCheck: {
        lastAt: st?.lastHealthCheckAt ?? null, result: st?.healthCheckResult ?? null, code: st?.healthCheckCode ?? null,
        failures: st?.healthCheckFailures ?? 0, nextAt: st?.nextHealthCheckAt ?? null, everySeconds: healthCheckSeconds(), runs: c.state === 'active',
      },
    };
  }

  /** The sync controls that work now: Sync Now on an active connection with a route to send; Retry Failed when there is a dead letter to redrive. */
  actions(c: ConnectConnection, s: SyncSummary | null): string[] {
    if (!s) return [];
    const a: string[] = [];
    if (c.state === 'active' && s.routes.some((r) => r.direction === 'out') && s.grants > 0) a.push('sync_now');
    if (['active', 'suspended'].includes(c.state) && s.queue.dead > 0) a.push('retry_failed');
    return a;
  }

  async syncNow(actor: ConnectActor, id: string): Promise<SyncSummary | null> {
    const c = await this.connect.ownedConnection(actor, id);
    await this.connect.kill.assertReleased(c.tenantId); // 0.287 (§294)
    if (!this.actions(c, await this.summary(c)).includes('sync_now')) throw cerr('action_not_allowed', 'This connection cannot sync now in its current state.', 409);
    await this.prisma.connectSyncState.upsert({ where: { connectionId: c.id }, create: { connectionId: c.id, tenantId: c.tenantId, syncRequestedAt: new Date() }, update: { syncRequestedAt: new Date(), updatedAt: new Date() } });
    await this.store.auditLog('CONNECT_SYNC', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'sync_now', meta: {} });
    if (!this.stopped) setImmediate(() => { void this.tick(); });
    return this.summary(c);
  }

  /**
   * Retry Failed: requeue dead letters with their ORIGINAL ids (the peer still
   * deduplicates), through the SDK's requeue, and the audit row in the same
   * transaction: a redrive nobody can see afterwards does not happen.
   */
  async retryFailed(actor: ConnectActor, id: string, eventIds?: string[]): Promise<{ requeued: number; sync: SyncSummary | null }> {
    const c = await this.connect.ownedConnection(actor, id);
    if (!this.actions(c, await this.summary(c)).includes('retry_failed')) throw cerr('action_not_allowed', 'There is nothing to retry on this connection.', 409);
    const only = (eventIds ?? []).filter((x) => /^[0-9a-f-]{36}$/.test(x)).slice(0, 500);
    const requeued = await this.prisma.$transaction(async (tx) => {
      const rows = (await runSql(tx, `SELECT event_id FROM connect_event_queue WHERE connection_id = $1 AND owner_tenant = $2 AND status = 'dead'
        AND (cardinality($3::text[]) = 0 OR event_id = ANY($3::text[])) ORDER BY seq LIMIT 500 FOR UPDATE`, [c.id, c.tenantId, only])).rows;
      const q = new PostgresEventQueue(new PostgresDatabase(new SavepointPgPool(tx)), { lease: LEASE_SECONDS, maxAge: MAX_AGE_SECONDS, maxReached: MAX_REACHED_ATTEMPTS });
      let n = 0;
      for (const r of rows) if (await q.requeue(r.event_id)) n++;
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'CONNECT_SYNC', tenantId: c.tenantId, actorId: actor.userId, resource: RESOURCE, resourceId: c.id,
        metadata: redactAudit({ op: 'redrive', count: n, events: rows.slice(0, 20).map((r) => r.event_id) }),
      }) });
      return n;
    });
    if (!this.stopped) setImmediate(() => { void this.tick(); });
    return { requeued, sync: await this.summary(c) };
  }

  async reviewIssue(actor: ConnectActor, id: string, issueId: string): Promise<SyncSummary | null> {
    const c = await this.connect.ownedConnection(actor, id);
    if (!/^[0-9a-f-]{36}$/.test(issueId)) throw cerr('not_found', 'No such item', 404);
    const n = await this.prisma.connectSyncIssue.updateMany({ where: { id: issueId, connectionId: c.id, tenantId: c.tenantId, status: 'open' }, data: { status: 'reviewed', reviewedAt: new Date(), reviewedById: actor.userId } });
    if (n.count !== 1) throw cerr('not_found', 'No such item', 404);
    await this.store.auditLog('CONNECT_SYNC', { tenantId: c.tenantId, connectionId: c.id, actorId: actor.userId, op: 'issue_reviewed', meta: { issue: issueId } });
    return this.summary(c);
  }
}
