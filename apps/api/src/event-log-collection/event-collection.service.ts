import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { assertFresh } from '../security-controls/review';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { isWindowsPlatform } from '../common/platform';
import { refuseMachine } from '../common/machine-context';
import {
  RETENTION_DAYS, auditActionFor, customerMaxBytes, heartbeatInstruction, parsePolicy, policyView, sanitizeBatch,
} from './collect';
import { sweepCollectedEvents, trimCustomer } from './sweep';

/** How often the retention and size-cap sweep runs. */
const SWEEP_EVERY_MS = 3_600_000;
const SWEEP_FIRST_MS = 10 * 60_000;

/**
 * Event log collection (0.316, §327, mon.event-log-collection;
 * docs/event-log-search.md). The owner's decision of 2026-12-28: a
 * per-customer opt-in, off by default; a policy of logs and levels; the agent
 * batches under a bandwidth cap; 30-day retention and a size cap per
 * customer, oldest dropped first and counted; the Security log only when the
 * policy names it, redacted on the device and again here.
 *
 *   - getPolicy / setPolicy: the console's read and change. Reading needs
 *     `computers:event_logs` in the customer's scope; changing needs that AND
 *     the monitoring configuration reach (`monitoring:configure` for the
 *     whole customer, a Business Owner, or the MSP), a person (never an API
 *     key), from 0.321 a fresh confirmation (`monitoring.eventcollect`, §338), and writes the change and its audit row in one transaction:
 *     EVENT_COLLECTION_ENABLED, _DISABLED or _POLICY_CHANGED with the closed
 *     before and after.
 *   - forHeartbeat: what an authenticated Windows device is told to send,
 *     only while its customer's policy is on.
 *   - ingest: a batch the device posted with its secret (enrollment.service
 *     checks it), kept only within the policy (sanitizeBatch), stored once per
 *     record, the cursor moved, then trimmed to the cap.
 *   - the hourly sweep (sweep.ts): deletes only CollectedEvent rows.
 */
@Injectable()
export class EventCollectionService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('EventCollection');
  private readonly capBytes = customerMaxBytes();
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly monitoringAdmin: MonitoringAdminService,
  ) {}

  onModuleInit() {
    this.first = setTimeout(() => { void this.sweep(); }, SWEEP_FIRST_MS);
    this.timer = setInterval(() => { void this.sweep(); }, SWEEP_EVERY_MS);
    this.first.unref?.(); this.timer.unref?.();
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); }

  async sweep(now = new Date()) {
    if (this.busy) return null;
    this.busy = true;
    try {
      return await sweepCollectedEvents(this.prisma, this.capBytes, now);
    } catch (e) {
      this.logger.error(`event collection sweep: ${(e as Error).message}`);
      return null;
    } finally { this.busy = false; }
  }

  /** May this actor change the policy of this customer? The monitoring configuration reach, and Read event logs. */
  private assertMayConfigure(actor: ActorContext, customerId: string) {
    if (actor.machine) refuseMachine('turning event log collection on or off');
    this.acl.assertCapability(actor, CAP.COMPUTERS_EVENT_LOGS);
    this.monitoringAdmin.assertConfigure(actor, customerId);
  }

  private mayConfigure(actor: ActorContext, customerId: string): boolean {
    try { this.assertMayConfigure(actor, customerId); return true; } catch { return false; }
  }

  async getPolicy(actor: ActorContext, customerId: string | null) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_EVENT_LOGS);
    const cid = this.acl.requireScope(actor, customerId);
    const b = await this.acl.assertBusinessInScope(actor, cid);
    const [p, stored, reporting] = await Promise.all([
      this.prisma.eventCollectionPolicy.findUnique({ where: { customerId: b.id } }),
      this.prisma.collectedEvent.count({ where: { customerId: b.id } }),
      this.prisma.eventCollectionCursor.aggregate({ where: { endpoint: { customerId: b.id } }, _max: { lastBatchAt: true } }),
    ]);
    const devices = await this.prisma.eventCollectionCursor.findMany({ where: { endpoint: { customerId: b.id } }, distinct: ['endpointId'], select: { endpointId: true } });
    return {
      customer: { id: b.id, name: b.name },
      policy: policyView(p),
      canConfigure: this.mayConfigure(actor, b.id),
      retentionDays: RETENTION_DAYS,
      capBytes: this.capBytes,
      stats: {
        events: stored,
        bytes: Number(p?.storedBytes ?? 0),
        droppedEvents: Number(p?.droppedEvents ?? 0),
        droppedBytes: Number(p?.droppedBytes ?? 0),
        expiredEvents: Number(p?.expiredEvents ?? 0),
        refusedEvents: Number(p?.refusedEvents ?? 0),
        lastDropAt: p?.lastDropAt?.toISOString() ?? null,
        devicesReporting: devices.length,
        lastBatchAt: reporting._max.lastBatchAt?.toISOString() ?? null,
      },
    };
  }

  async setPolicy(actor: ActorContext, body: unknown, freshMethod: string | null = null) {
    const input = parsePolicy(body);
    const b = await this.acl.assertBusinessInScope(actor, input.customerId);
    this.assertMayConfigure(actor, b.id);
    // 0.321 (§338; the owner's decision of 2026-12-29): confirm it is you, after scope and reach, before anything is read or written.
    assertFresh(freshMethod, { action: 'monitoring.eventcollect', message: 'Confirm it is you to change which event logs this customer\'s devices send.' });
    const after = policyView(input);
    const changed = await this.prisma.$transaction(async (tx) => {
      const before = await tx.eventCollectionPolicy.findUnique({ where: { customerId: b.id } });
      const was = before ? policyView(before) : null;
      if (was && JSON.stringify(was) === JSON.stringify(after)) return null;
      await tx.eventCollectionPolicy.upsert({
        where: { customerId: b.id },
        create: { customerId: b.id, tenantId: b.tenantId, enabled: input.enabled, logs: input.logs, levels: input.levels, maxBatchKb: input.maxBatchKb, updatedById: actor.userId },
        update: { enabled: input.enabled, logs: input.logs, levels: input.levels, maxBatchKb: input.maxBatchKb, updatedById: actor.userId },
      });
      const action = auditActionFor(before, input);
      await tx.activityLog.create({ data: this.audit.entry({
        action, actorId: actor.userId, actorIp: actor.ip, tenantId: b.tenantId ?? undefined, customerId: b.id,
        resource: 'event_collection', resourceId: b.id,
        meta: { before: was, after, viaTechnicianAssignment: !!actor.technician },
      }) });
      return action;
    });
    return { ...(await this.getPolicy(actor, b.id)), changed };
  }

  /** The heartbeat's instruction for this device, or null: only an ACTIVE Windows device whose customer's policy is on. */
  async forHeartbeat(endpointId: string) {
    const ep = await this.prisma.endpoint.findFirst({
      where: { id: endpointId, status: 'ACTIVE' },
      select: { platform: true, customer: { select: { eventCollectionPolicy: { select: { enabled: true, logs: true, levels: true, maxBatchKb: true } } } } },
    });
    const p = ep?.customer?.eventCollectionPolicy;
    if (!ep || !isWindowsPlatform(ep.platform) || !p?.enabled || !p.logs.length || !p.levels.length) return null;
    const cursors = await this.prisma.eventCollectionCursor.findMany({ where: { endpointId }, select: { log: true, recordId: true, lastBatchAt: true } });
    return heartbeatInstruction(p, cursors);
  }

  /**
   * A batch from a device whose secret enrollment.service checked. Refused
   * whole (nothing written) when the device is not an ACTIVE Windows device
   * or its customer's collection is off: a device cannot turn it on.
   */
  async ingest(endpointId: string, events: unknown, now = new Date()) {
    const ep = await this.prisma.endpoint.findFirst({
      where: { id: endpointId, status: 'ACTIVE' },
      select: { id: true, tenantId: true, customerId: true, platform: true, customer: { select: { eventCollectionPolicy: { select: { enabled: true, logs: true, levels: true, maxBatchKb: true } } } } },
    });
    const p = ep?.customer?.eventCollectionPolicy;
    if (!ep?.customerId || !isWindowsPlatform(ep.platform) || !p?.enabled) return { accepted: 0, refused: Array.isArray(events) ? events.length : 0, off: true };
    const batch = sanitizeBatch(p, events, now.getTime());
    const customerId = ep.customerId;
    const inserted = await this.prisma.$transaction(async (tx) => {
      const rows = batch.rows.length ? await tx.collectedEvent.createManyAndReturn({
        data: batch.rows.map((r) => ({ ...r, tenantId: ep.tenantId, customerId, endpointId })),
        skipDuplicates: true,
        select: { bytes: true },
      }) : [];
      for (const c of batch.cursors) {
        await tx.$executeRaw`INSERT INTO "EventCollectionCursor" ("endpointId", "log", "recordId", "lastBatchAt") VALUES (${endpointId}, ${c.log}, ${c.recordId}, ${now})
          ON CONFLICT ("endpointId", "log") DO UPDATE SET "recordId" = GREATEST("EventCollectionCursor"."recordId", EXCLUDED."recordId"), "lastBatchAt" = EXCLUDED."lastBatchAt"`;
      }
      const bytes = rows.reduce((s, r) => s + r.bytes, 0);
      const upd = await tx.eventCollectionPolicy.update({
        where: { customerId },
        data: { storedBytes: { increment: bytes }, refusedEvents: { increment: batch.refused } },
        select: { storedBytes: true },
      });
      return { n: rows.length, stored: Number(upd.storedBytes) };
    });
    let dropped = 0;
    if (inserted.stored > this.capBytes) dropped = (await trimCustomer(this.prisma, customerId, this.capBytes, now)).events;
    return { accepted: inserted.n, duplicates: batch.rows.length - inserted.n, refused: batch.refused, deferred: batch.deferred, dropped };
  }
}

