import { Injectable } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { redactAudit } from './vendor/agit8or-connect/src/index.ts';
import { cerr } from './connect-errors';
import { killReason } from './connect-local-policy';

export interface KillSwitchState { engaged: boolean; reason: string | null; engagedAt: Date | null; engagedById: string | null; releasedAt: Date | null; releasedById: string | null }
const OFF: KillSwitchState = { engaged: false, reason: null, engagedAt: null, engagedById: null, releasedAt: null, releasedById: null };

/**
 * The Agit8or Connect kill switch (0.287, §294, connect.kill-switch;
 * PROTOCOL.md §12): one per operator tenant, because every connection belongs
 * to one and a Platform Admin of one tenant must not stop another's. Engaged,
 * every send of that tenant's connections stops (ConnectService.request, the
 * one outbound choke point, and the sync worker before it claims anything)
 * and every receive answers 503 `kill_switch` after the source gate (the
 * inbound service, on every route that names a connection). It deletes,
 * revokes and cancels nothing: queued changes wait, grants, links, cursors
 * and history stay, and releasing it lets them go. Engaging also moves each
 * connection's tokensNotBefore to now, so a token issued before the stop is
 * never accepted again (the peer simply asks for a new one after release).
 *
 * Read on every use from the database (one primary-key row), never cached in
 * a process: a second API process sees it at its next call.
 */
@Injectable()
export class ConnectKillSwitch {
  constructor(private readonly prisma: PrismaService, private readonly audit: AuditService) {}

  async state(tenantId: string | null): Promise<KillSwitchState> {
    if (!tenantId) return OFF;
    const r = await this.prisma.connectKillSwitch.findUnique({ where: { tenantId } });
    return r ? { engaged: r.engaged, reason: r.reason, engagedAt: r.engagedAt, engagedById: r.engagedById, releasedAt: r.releasedAt, releasedById: r.releasedById } : OFF;
  }

  async engaged(tenantId: string | null): Promise<boolean> {
    if (!tenantId) return false;
    const r = await this.prisma.connectKillSwitch.findUnique({ where: { tenantId }, select: { engaged: true } });
    return !!r?.engaged;
  }

  /** Throws 503 kill_switch while engaged (the protocol's code; ERROR_NEXT words it for the console). */
  async assertReleased(tenantId: string | null): Promise<void> {
    if (await this.engaged(tenantId)) throw cerr('kill_switch', 'Agit8or Connect is stopped by the kill switch', 503);
  }

  /** The tenant of a connection (the outbound choke point knows only its id). */
  async assertReleasedFor(connectionId: string): Promise<void> {
    const c = await this.prisma.connectConnection.findUnique({ where: { id: connectionId }, select: { tenantId: true } });
    if (c) await this.assertReleased(c.tenantId);
  }

  /**
   * Engage: the row, every connection's tokensNotBefore and the audit row in ONE
   * transaction (a stop nobody can see afterwards does not happen). Idempotent:
   * engaging an engaged switch changes nothing and records nothing.
   */
  async engage(actor: { userId: string; tenantId: string | null }, reasonIn: unknown): Promise<KillSwitchState> {
    const tenantId = this.tenantOf(actor);
    const reason = killReason(reasonIn);
    if (reason === undefined) throw cerr('invalid_request', 'A reason is plain text of at most 200 characters.');
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT 1 FROM "Tenant" WHERE "id" = ${tenantId} FOR UPDATE`;
      const cur = await tx.connectKillSwitch.findUnique({ where: { tenantId } });
      if (cur?.engaged) return;
      const now = new Date();
      await tx.connectKillSwitch.upsert({
        where: { tenantId },
        create: { tenantId, engaged: true, reason, engagedAt: now, engagedById: actor.userId, updatedAt: now },
        update: { engaged: true, reason, engagedAt: now, engagedById: actor.userId, updatedAt: now },
      });
      const n = await tx.connectConnection.updateMany({ where: { tenantId, state: { notIn: ['revoked', 'failed'] } }, data: { tokensNotBefore: now } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'CONNECT_KILL_SWITCH', tenantId, actorId: actor.userId, resource: 'connect_kill_switch', resourceId: tenantId,
        metadata: redactAudit({ op: 'engaged', connections: n.count, reason_given: !!reason }),
      }) });
    });
    return this.state(tenantId);
  }

  /** Release: traffic may flow again; the queue drains from where it stopped. Audited in the same transaction. */
  async release(actor: { userId: string; tenantId: string | null }): Promise<KillSwitchState> {
    const tenantId = this.tenantOf(actor);
    await this.prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT 1 FROM "Tenant" WHERE "id" = ${tenantId} FOR UPDATE`;
      const cur = await tx.connectKillSwitch.findUnique({ where: { tenantId } });
      if (!cur?.engaged) return;
      const now = new Date();
      await tx.connectKillSwitch.update({ where: { tenantId }, data: { engaged: false, releasedAt: now, releasedById: actor.userId, updatedAt: now } });
      await tx.activityLog.create({ data: this.audit.entry({
        action: 'CONNECT_KILL_SWITCH', tenantId, actorId: actor.userId, resource: 'connect_kill_switch', resourceId: tenantId,
        metadata: redactAudit({ op: 'released', engaged_for_seconds: cur.engagedAt ? Math.round((now.getTime() - cur.engagedAt.getTime()) / 1000) : null }),
      }) });
    });
    return this.state(tenantId);
  }

  private tenantOf(actor: { tenantId: string | null }): string {
    if (!actor.tenantId) throw cerr('no_operator_tenant', 'This account belongs to no operator tenant, so it owns no connections.', 403);
    return actor.tenantId;
  }
}
