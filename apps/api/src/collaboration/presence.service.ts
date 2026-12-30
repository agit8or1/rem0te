import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import {
  MAX_PRESENT_DEVICES, MIN_WRITE_MS, PRESENCE_KEEP_MS, PRESENCE_SWEEP_MS, PRESENCE_TTL_MS, SESSION_ON_DEVICE, SESSION_RECENT_MS,
  isMspSide, presenceView, type OtherWorkRow, type PresenceView,
} from './collab-policy';

/**
 * Who is on a device right now (0.278, §285). Three routes, each after
 * assertEndpointInScope with computers:view, the device page's own rule:
 *
 *   GET    endpoints/:id/presence   the others on it, and your own session
 *   POST   endpoints/:id/presence   your heartbeat, then the same answer
 *   DELETE endpoints/:id/presence   you left (the page closed)
 *
 * A heartbeat is one INSERT … ON CONFLICT that changes the row only when it
 * is older than MIN_WRITE_MS, so a burst of tabs writes once. A person may be
 * shown on at most MAX_PRESENT_DEVICES devices at once: past that a heartbeat
 * is not recorded and the answer says `limited` (never an error). Reads take
 * rows newer than PRESENCE_TTL_MS only; the sweep deletes rows older than
 * PRESENCE_KEEP_MS every PRESENCE_SWEEP_MS. There is deliberately no switch
 * that stops it: a stopped sweep would only let the table grow, and reads
 * never depend on it. PRESENCE_TEST_SWEEP_MS shortens the interval only under
 * NODE_ENV=test.
 */
@Injectable()
export class PresenceService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('Presence');
  private timer: NodeJS.Timeout | null = null;

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
  ) {}

  onModuleInit() {
    const test = process.env.NODE_ENV === 'test' ? Number(process.env.PRESENCE_TEST_SWEEP_MS) : NaN;
    const every = Number.isFinite(test) && test >= 500 ? test : PRESENCE_SWEEP_MS;
    this.timer = setInterval(() => { void this.sweep(); }, every);
    this.timer.unref?.();
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  /** Delete rows nobody has refreshed for PRESENCE_KEEP_MS. */
  async sweep(now = new Date()): Promise<number> {
    try {
      const r = await this.prisma.devicePresence.deleteMany({ where: { lastSeenAt: { lt: new Date(now.getTime() - PRESENCE_KEEP_MS) } } });
      return r.count;
    } catch (e) {
      this.log.warn(`presence sweep failed: ${(e as Error).message.split('\n')[0]}`);
      return 0;
    }
  }

  private device(actor: ActorContext, endpointId: string) {
    return this.acl.assertEndpointInScope(actor, endpointId, CAP.COMPUTERS_VIEW);
  }

  async heartbeat(actor: ActorContext, endpointId: string): Promise<PresenceView & { limited: boolean }> {
    const ep = await this.device(actor, endpointId);
    const now = new Date();
    const elsewhere = await this.prisma.devicePresence.count({
      where: { userId: actor.userId, endpointId: { not: ep.id }, lastSeenAt: { gte: new Date(now.getTime() - PRESENCE_TTL_MS) } },
    });
    // Over the limit the heartbeat is not recorded (the answer says so); it is never an error a
    // background request would surface. The others are still shown.
    if (elsewhere >= MAX_PRESENT_DEVICES) return { ...(await this.view(actor, ep, now)), limited: true };
    // One statement: a new row, or the old one moved on only when it is older than MIN_WRITE_MS.
    await this.prisma.$executeRaw(Prisma.sql`
      INSERT INTO "DevicePresence" ("userId", "endpointId", "tenantId", "customerId", "startedAt", "lastSeenAt")
      VALUES (${actor.userId}, ${ep.id}, ${ep.tenantId}, ${ep.customerId}, ${now}, ${now})
      ON CONFLICT ("userId", "endpointId") DO UPDATE
        SET "lastSeenAt" = EXCLUDED."lastSeenAt",
            "startedAt" = CASE WHEN "DevicePresence"."lastSeenAt" < ${new Date(now.getTime() - PRESENCE_TTL_MS)} THEN EXCLUDED."startedAt" ELSE "DevicePresence"."startedAt" END
        WHERE "DevicePresence"."lastSeenAt" < ${new Date(now.getTime() - MIN_WRITE_MS)}`);
    return { ...(await this.view(actor, ep, now)), limited: false };
  }

  async leave(actor: ActorContext, endpointId: string) {
    const ep = await this.device(actor, endpointId);
    const r = await this.prisma.devicePresence.deleteMany({ where: { userId: actor.userId, endpointId: ep.id } });
    return { left: r.count > 0 };
  }

  async read(actor: ActorContext, endpointId: string): Promise<PresenceView> {
    const ep = await this.device(actor, endpointId);
    return this.view(actor, ep, new Date());
  }

  private async view(actor: ActorContext, ep: { id: string; customerId: string | null }, now: Date): Promise<PresenceView> {
    const [rows, sessions, work] = await Promise.all([
      this.prisma.devicePresence.findMany({
        where: { endpointId: ep.id, lastSeenAt: { gte: new Date(now.getTime() - PRESENCE_TTL_MS) } },
        select: { userId: true, startedAt: true, lastSeenAt: true }, orderBy: { lastSeenAt: 'desc' }, take: 100,
      }),
      this.prisma.supportSession.findMany({
        where: {
          endpointId: ep.id, status: { in: [...SESSION_ON_DEVICE] }, endedAt: null,
          OR: [{ lastSignalAt: { gte: new Date(now.getTime() - SESSION_RECENT_MS) } }, { statusChangedAt: { gte: new Date(now.getTime() - SESSION_RECENT_MS) } }],
        },
        select: { technicianId: true, status: true, lastSignalAt: true, statusChangedAt: true, updatedAt: true },
        orderBy: { updatedAt: 'desc' }, take: 50,
      }),
      this.otherWork(ep.id, now),
    ]);
    const ids = [...new Set([...rows.map((r) => r.userId), ...sessions.map((s) => s.technicianId), ...work.map((w) => w.userId)])];
    const [people, members] = await Promise.all([
      ids.length ? this.prisma.user.findMany({ where: { id: { in: ids } }, select: { id: true, firstName: true, lastName: true, email: true } }) : [],
      // The side rule: outside the MSP, only members of the device's own business are shown.
      !isMspSide(actor) && ids.length && ep.customerId
        ? this.prisma.membership.findMany({ where: { userId: { in: ids }, customerId: ep.customerId, isActive: true }, select: { userId: true } })
        : [],
    ]);
    const memberIds = new Set(members.map((m) => m.userId));
    const msp = isMspSide(actor);
    return presenceView({
      me: actor.userId, now: now.getTime(), rows,
      sessions: sessions.map((s) => ({ technicianId: s.technicianId, status: s.status, at: [s.lastSignalAt, s.statusChangedAt].filter((d): d is Date => !!d).sort((a, b) => b.getTime() - a.getTime())[0] ?? s.updatedAt })),
      people: new Map(people.map((p) => [p.id, p])),
      mayShow: (u) => msp || memberIds.has(u),
      work,
    });
  }

  /**
   * 0.301 (ra.presence-other-sessions): background terminals, file transfers
   * and Managed Secure Access sessions in use on the device now. Each read is
   * bounded and selects only who, which kind, since when and until when.
   */
  private async otherWork(endpointId: string, now: Date): Promise<OtherWorkRow[]> {
    const [terms, files, grants] = await Promise.all([
      this.prisma.terminalSession.findMany({
        where: { endpointId, state: { in: ['pending', 'open'] }, endedAt: null, notAfter: { gt: now } },
        select: { technicianId: true, shell: true, state: true, createdAt: true, startedAt: true, notAfter: true }, orderBy: { createdAt: 'desc' }, take: 20,
      }),
      this.prisma.fileTransfer.findMany({
        where: { endpointId, state: { in: ['pending', 'transferring'] }, endedAt: null, notAfter: { gt: now } },
        select: { technicianId: true, direction: true, createdAt: true, notAfter: true }, orderBy: { createdAt: 'desc' }, take: 20,
      }),
      this.prisma.msaGrant.findMany({
        // A grant's notAfter is its delivery window (at most 5 minutes); an applied session lasts at most maxMinutes from when it was applied.
        where: { endpointId, state: 'applied', endedAt: null, revokedAt: null, appliedAt: { gt: new Date(now.getTime() - 480 * 60_000) } },
        select: { technicianId: true, appliedAt: true, connectedAt: true, createdAt: true, maxMinutes: true }, orderBy: { createdAt: 'desc' }, take: 20,
      }),
    ]);
    return [
      ...terms.map((t) => ({ userId: t.technicianId, kind: 'terminal' as const, label: `Background terminal (${t.shell === 'powershell' ? 'PowerShell' : 'cmd'})${t.state === 'pending' ? ', opening' : ''}`, since: t.startedAt ?? t.createdAt, until: t.notAfter })),
      ...files.map((f) => ({ userId: f.technicianId, kind: 'file_transfer' as const, label: f.direction === 'to_computer' ? 'File transfer to the device' : 'File transfer from the device', since: f.createdAt, until: f.notAfter })),
      ...grants.map((g) => ({ userId: g.technicianId, kind: 'msa_session' as const, label: g.connectedAt ? 'Managed Secure Access session: connected' : 'Managed Secure Access session: ready', since: g.connectedAt ?? g.appliedAt ?? g.createdAt, until: new Date((g.appliedAt ?? g.createdAt).getTime() + g.maxMinutes * 60_000) })),
    ];
  }
}
