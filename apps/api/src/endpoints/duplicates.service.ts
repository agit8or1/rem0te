import { BadRequestException, ConflictException, Injectable, Logger, NotFoundException, OnModuleInit } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { MonitoringService } from '../monitoring/monitoring.service';
import { EndpointsService } from './endpoints.service';
import {
  DUPLICATE_STATES, DUPLICATE_SWEEP_MINUTES, duplicateKeyOf, findDuplicatePairs, pairKey, type DuplicateState,
} from './duplicates';

/**
 * 0.283 (dm.duplicate-detection, dm.reenrol-lineage, §290): suggested
 * duplicate computers, for a person to review.
 *
 * The sweep is a step of the monitoring sweep (MonitoringService.addSweepStep;
 * no scheduler of its own), at most every DUPLICATE_SWEEP_MINUTES:
 * MONITOR_SWEEP=off stops it with the rest, and DEVICE_DUPLICATE_SWEEP=off
 * stops this step alone — a test switch, never set in production. It reads
 * the computers that are not retired and asks duplicates.ts which of them,
 * inside ONE customer, report the same cleaned serial, Entra device id or MDM
 * enrolment id (0.291, §297); for each pair it
 * writes or refreshes a suggestion. It never merges, never moves, never
 * retires and never deletes a computer. A dismissed or confirmed suggestion is
 * never touched again by the sweep (0230's trigger refuses changing its state;
 * from 0237 only restoring the older computer reopens a confirmed one,
 * EndpointsService.restore); an open one the sweep no longer sees becomes
 * `cleared`, and reopens if the match comes back.
 *
 * Reading: GET /device-duplicates (the review list) and
 * GET /endpoints/:id/duplicates (the device page) return only suggestions
 * whose BOTH computers the caller may see (endpointVisibilityWhere — the
 * device list's own rule), so a Business User never learns of a computer
 * granted only to others.
 *
 * Deciding (a person, never the sweep):
 *   confirm  computers:remove on the older computer and sight of the newer;
 *            re-checks that both are still in the suggestion's customer, not
 *            retired, and still report the matched serial; then, in one
 *            transaction (EndpointsService.retireAsReplaced): the older is
 *            retired as `replaced` and linked to the newer, the suggestion is
 *            confirmed (conditional: still open), other open suggestions
 *            naming the older are cleared, both computers' change history
 *            records it, and DEVICE_DUPLICATE_CONFIRMED is audited.
 *   dismiss  computers:edit on both; conditional (still open); audited
 *            DEVICE_DUPLICATE_DISMISSED in the same transaction. Final.
 */
@Injectable()
export class DeviceDuplicatesService implements OnModuleInit {
  private readonly logger = new Logger(DeviceDuplicatesService.name);
  private lastRun = 0;

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly endpoints: EndpointsService,
    private readonly monitoring: MonitoringService,
  ) {}

  /** One step of the monitoring sweep. DEVICE_DUPLICATE_SWEEP=off (test only) leaves it out. */
  onModuleInit() {
    if (process.env.DEVICE_DUPLICATE_SWEEP === 'off') return;
    this.monitoring.addSweepStep('device-duplicates', (now) => this.sweepStep(now));
  }

  private async sweepStep(now: Date) {
    if (now.getTime() - this.lastRun < DUPLICATE_SWEEP_MINUTES * 60_000) return;
    this.lastRun = now.getTime();
    await this.scan(now);
  }

  /**
   * One pass over the whole platform. Writes suggestion rows only: never a
   * computer, never an audit row (nobody decided anything).
   */
  async scan(now: Date = new Date()) {
    const rows = await this.prisma.endpoint.findMany({
      where: {
        status: { not: 'ARCHIVED' }, customerId: { not: null },
        OR: [{ serialNumber: { not: null } }, { inventory: { OR: [{ serialNumber: { not: null } }, { entraDeviceId: { not: null } }, { mdmEnrollmentId: { not: null } }] } }],
      },
      select: { id: true, tenantId: true, customerId: true, status: true, createdAt: true, serialNumber: true, inventory: { select: { serialNumber: true, entraDeviceId: true, mdmEnrollmentId: true } } },
    });
    const tenantOf = new Map(rows.map((r) => [r.id, r.tenantId]));
    const { pairs, skippedGroups } = findDuplicatePairs(rows.map((r) => ({
      id: r.id, customerId: r.customerId, status: r.status, createdAt: r.createdAt, serialNumber: r.serialNumber, inventorySerial: r.inventory?.serialNumber ?? null,
      entraDeviceId: r.inventory?.entraDeviceId ?? null, mdmEnrollmentId: r.inventory?.mdmEnrollmentId ?? null,
    })));
    const found = new Set(pairs.map(pairKey));

    // Undecided rows: no longer seen → cleared; seen again → open. Clearing
    // comes first, so a pair that stopped matching one way and now matches
    // another is written on the new basis in this same pass.
    const undecided = await this.prisma.deviceDuplicateSuggestion.findMany({
      where: { state: { in: ['open', 'cleared'] } }, select: { id: true, state: true, olderEndpointId: true, newerEndpointId: true, basis: true },
    });
    const seen = undecided.filter((u) => found.has(pairKey(u)));
    const reopen = seen.filter((u) => u.state === 'cleared').map((u) => u.id);
    const refresh = seen.filter((u) => u.state === 'open').map((u) => u.id);
    const clear = undecided.filter((u) => u.state === 'open' && !found.has(pairKey(u))).map((u) => u.id);
    if (clear.length) await this.prisma.deviceDuplicateSuggestion.updateMany({ where: { id: { in: clear }, state: 'open' }, data: { state: 'cleared', clearedAt: now } });
    // 0.291 (§297): one at a time, because 0237 keeps one open, dismissed or
    // confirmed row per pair: a cleared row whose pair already has one on
    // another basis (or a decision) stays cleared (a unique violation, P2002).
    let reopened = 0;
    for (const id of reopen) {
      try {
        reopened += (await this.prisma.deviceDuplicateSuggestion.updateMany({ where: { id, state: 'cleared' }, data: { state: 'open', clearedAt: null, lastSeenAt: now } })).count;
      } catch (e) {
        if ((e as { code?: string }).code !== 'P2002') throw e;
      }
    }
    if (refresh.length) await this.prisma.deviceDuplicateSuggestion.updateMany({ where: { id: { in: refresh }, state: 'open' }, data: { lastSeenAt: now } });

    // New pairs. The unique indexes keep an existing row (dismissed, confirmed,
    // open or cleared) as it is: (older, newer, basis), and from 0237 one open,
    // dismissed or confirmed row per pair whatever its basis, so the strongest
    // basis (pairs come strongest first) is the one written and a dismissed
    // pair is never suggested again another way. A computer that moved
    // customer between the read and the write is refused by 0230's trigger;
    // then each pair is tried alone, so one move does not hold back the rest.
    const data = pairs.map((p) => ({ ...p, tenantId: tenantOf.get(p.olderEndpointId) ?? null, firstSeenAt: now, lastSeenAt: now }));
    let created = 0;
    if (data.length) {
      try {
        created = (await this.prisma.deviceDuplicateSuggestion.createMany({ data, skipDuplicates: true })).count;
      } catch {
        for (const d of data) {
          try { created += (await this.prisma.deviceDuplicateSuggestion.createMany({ data: [d], skipDuplicates: true })).count; } catch (e) {
            this.logger.warn(`duplicate suggestion not written: ${(e as Error).message.split('\n').pop()}`);
          }
        }
      }
    }
    return { at: now, computers: rows.length, pairs: pairs.length, created, reopened, cleared: clear.length, skippedGroups };
  }

  /** POST /admin/device-duplicates/scan: a Platform Admin runs a pass now (the guard, and again here). */
  async scanNow(actor: ActorContext) {
    this.acl.assertPlatformAdmin(actor);
    return this.scan();
  }

  private static readonly EP_SELECT = {
    id: true, name: true, hostname: true, platform: true, status: true, createdAt: true, lastSeenAt: true, retiredAt: true, retiredReason: true,
  } as const;

  private shape(rows: (Prisma.DeviceDuplicateSuggestionGetPayload<{ include: { older: { select: typeof DeviceDuplicatesService.EP_SELECT }; newer: { select: typeof DeviceDuplicatesService.EP_SELECT }; customer: { select: { id: true; name: true } } } }>)[], people: Map<string, string>) {
    return rows.map((r) => ({
      id: r.id, basis: r.basis, matchKey: r.matchKey, state: r.state as DuplicateState,
      business: r.customer, older: r.older, newer: r.newer,
      firstSeenAt: r.firstSeenAt, lastSeenAt: r.lastSeenAt, clearedAt: r.clearedAt,
      decidedAt: r.decidedAt, decidedBy: r.decidedById ? people.get(r.decidedById) ?? null : null,
      reopenedAt: r.reopenedAt, reopenedBy: r.reopenedById ? people.get(r.reopenedById) ?? null : null,
    }));
  }

  private async peopleOf(ids: (string | null)[]) {
    const want = [...new Set(ids.filter((x): x is string => !!x))];
    if (!want.length) return new Map<string, string>();
    const us = await this.prisma.user.findMany({ where: { id: { in: want } }, select: { id: true, firstName: true, lastName: true, email: true } });
    return new Map(us.map((u) => [u.id, [u.firstName, u.lastName].filter(Boolean).join(' ') || u.email]));
  }

  /**
   * The review list: suggestions in `state` (default open; `all` for every
   * state) whose two computers this caller may see — the device list's rule.
   * A Platform Admin may narrow to one business; anyone else asking for
   * another business is refused by resolveScope.
   */
  async list(actor: ActorContext, q: { businessId?: string; state?: string }) {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const state = q.state ?? 'open';
    if (state !== 'all' && !(DUPLICATE_STATES as readonly string[]).includes(state)) {
      throw new BadRequestException({ code: 'BAD_DUPLICATE_STATE', message: `state must be all or one of: ${DUPLICATE_STATES.join(', ')}` });
    }
    const vis = this.acl.endpointVisibilityWhere(actor, q.businessId);
    const rows = await this.prisma.deviceDuplicateSuggestion.findMany({
      where: { ...(state === 'all' ? {} : { state }), older: vis, newer: vis },
      include: { older: { select: DeviceDuplicatesService.EP_SELECT }, newer: { select: DeviceDuplicatesService.EP_SELECT }, customer: { select: { id: true, name: true } } },
      orderBy: [{ lastSeenAt: 'desc' }, { id: 'asc' }], take: 500,
    });
    return {
      suggestions: this.shape(rows, await this.peopleOf(rows.flatMap((r) => [r.decidedById, r.reopenedById]))),
      truncated: rows.length === 500,
      sweepMinutes: DUPLICATE_SWEEP_MINUTES,
    };
  }

  /**
   * The device page: this computer's open suggestions (the other computer
   * visible to the caller too), the computer that replaced it, the computers
   * it replaced, and its decided suggestions (the record of a confirmation or
   * dismissal survives a later restore).
   */
  async forEndpoint(actor: ActorContext, id: string) {
    await this.acl.assertEndpointInScope(actor, id, CAP.COMPUTERS_VIEW);
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const vis = this.acl.endpointVisibilityWhere(actor);
    const include = { older: { select: DeviceDuplicatesService.EP_SELECT }, newer: { select: DeviceDuplicatesService.EP_SELECT }, customer: { select: { id: true, name: true } } } as const;
    const mine: Prisma.DeviceDuplicateSuggestionWhereInput = { OR: [{ olderEndpointId: id, newer: vis }, { newerEndpointId: id, older: vis }] };
    const [open, decided, self] = await Promise.all([
      this.prisma.deviceDuplicateSuggestion.findMany({ where: { AND: [mine, { state: 'open' }] }, include, orderBy: { firstSeenAt: 'asc' }, take: 20 }),
      this.prisma.deviceDuplicateSuggestion.findMany({ where: { AND: [mine, { state: { in: ['confirmed', 'dismissed'] } }] }, include, orderBy: { decidedAt: 'desc' }, take: 20 }),
      this.prisma.endpoint.findUnique({ where: { id }, select: { replacedById: true } }),
    ]);
    const [replacedBy, replaces] = await Promise.all([
      self?.replacedById ? this.prisma.endpoint.findFirst({ where: { AND: [{ id: self.replacedById }, vis] }, select: DeviceDuplicatesService.EP_SELECT }) : Promise.resolve(null),
      this.prisma.endpoint.findMany({ where: { AND: [{ replacedById: id }, vis] }, select: DeviceDuplicatesService.EP_SELECT, orderBy: { retiredAt: 'desc' }, take: 20 }),
    ]);
    const people = await this.peopleOf([...open, ...decided].flatMap((r) => [r.decidedById, r.reopenedById]));
    return {
      open: this.shape(open, people), decided: this.shape(decided, people),
      replacedBy, replaces,
      // A link whose other computer this caller may not see is reported as present, never named.
      replacedByHidden: !!self?.replacedById && !replacedBy,
    };
  }

  /** The suggestion, with both computers checked against the caller (NotFound for anything not theirs). */
  private async load(actor: ActorContext, id: string, olderCap: typeof CAP.COMPUTERS_REMOVE | typeof CAP.COMPUTERS_EDIT, newerCap: typeof CAP.COMPUTERS_VIEW | typeof CAP.COMPUTERS_EDIT) {
    const s = await this.prisma.deviceDuplicateSuggestion.findUnique({ where: { id } });
    if (!s) throw new NotFoundException('Suggestion not found');
    const older = await this.acl.assertEndpointInScope(actor, s.olderEndpointId, olderCap).catch(() => null);
    const newer = older ? await this.acl.assertEndpointInScope(actor, s.newerEndpointId, newerCap).catch(() => null) : null;
    if (!older || !newer) throw new NotFoundException('Suggestion not found');
    return { s, older, newer };
  }

  async confirm(actor: ActorContext, id: string) {
    const { s, older, newer } = await this.load(actor, id, CAP.COMPUTERS_REMOVE, CAP.COMPUTERS_VIEW);
    this.acl.assertCapability(actor, CAP.COMPUTERS_REMOVE);
    if (s.state !== 'open') throw new ConflictException({ code: 'SUGGESTION_NOT_OPEN', message: `This suggestion is ${s.state}; only an open one can be confirmed.` });
    // Never across customers, never a retired computer, and only while the match still holds.
    const both = await this.prisma.endpoint.findMany({
      where: { id: { in: [older.id, newer.id] } },
      select: { id: true, customerId: true, status: true, serialNumber: true, inventory: { select: { serialNumber: true, entraDeviceId: true, mdmEnrollmentId: true } } },
    });
    // 0.291 (§297): the match is re-checked on the suggestion's own basis.
    const ok = both.length === 2 && both.every((e) => e.customerId === s.customerId && e.status !== 'ARCHIVED'
      && duplicateKeyOf(s.basis, { inventorySerial: e.inventory?.serialNumber ?? null, serialNumber: e.serialNumber, entraDeviceId: e.inventory?.entraDeviceId ?? null, mdmEnrollmentId: e.inventory?.mdmEnrollmentId ?? null }) === s.matchKey);
    if (!ok) throw new ConflictException({ code: 'SUGGESTION_STALE', message: 'These two computers no longer match (one was retired, moved or reports another serial or identifier). Nothing was changed.' });

    const now = new Date();
    await this.endpoints.retireAsReplaced(actor, older.id, newer.id, async (tx) => {
      const n = await tx.deviceDuplicateSuggestion.updateMany({ where: { id: s.id, state: 'open' }, data: { state: 'confirmed', decidedAt: now, decidedById: actor.userId } });
      if (n.count !== 1) throw new ConflictException({ code: 'SUGGESTION_NOT_OPEN', message: 'This suggestion was decided by someone else first. Nothing was changed.' });
      await tx.deviceDuplicateSuggestion.updateMany({
        where: { id: { not: s.id }, state: 'open', OR: [{ olderEndpointId: older.id }, { newerEndpointId: older.id }] },
        data: { state: 'cleared', clearedAt: now },
      });
      await tx.endpointChange.createMany({ data: [
        { endpointId: older.id, customerId: s.customerId, category: 'agent', change: 'replaced', subject: `by ${newer.name}`.slice(0, 200), detectedAt: now },
        { endpointId: newer.id, customerId: s.customerId, category: 'agent', change: 'replaces', subject: older.name.slice(0, 200), detectedAt: now },
      ] });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'DEVICE_DUPLICATE_CONFIRMED', actorId: actor.userId, actorIp: actor.ip,
          tenantId: older.tenantId ?? undefined, customerId: s.customerId,
          resource: 'endpoint', resourceId: older.id,
          meta: { suggestionId: s.id, basis: s.basis, olderEndpointId: older.id, newerEndpointId: newer.id, retiredReason: 'replaced' },
        }),
      });
    });
    return { id: s.id, state: 'confirmed' as const, retiredEndpointId: older.id, replacedById: newer.id };
  }

  async dismiss(actor: ActorContext, id: string) {
    const { s, older } = await this.load(actor, id, CAP.COMPUTERS_EDIT, CAP.COMPUTERS_EDIT);
    this.acl.assertCapability(actor, CAP.COMPUTERS_EDIT);
    if (s.state !== 'open') throw new ConflictException({ code: 'SUGGESTION_NOT_OPEN', message: `This suggestion is ${s.state}; only an open one can be dismissed.` });
    const now = new Date();
    await this.prisma.$transaction(async (tx) => {
      const n = await tx.deviceDuplicateSuggestion.updateMany({ where: { id: s.id, state: 'open' }, data: { state: 'dismissed', decidedAt: now, decidedById: actor.userId } });
      if (n.count !== 1) throw new ConflictException({ code: 'SUGGESTION_NOT_OPEN', message: 'This suggestion was decided by someone else first. Nothing was changed.' });
      await tx.activityLog.create({
        data: this.audit.entry({
          action: 'DEVICE_DUPLICATE_DISMISSED', actorId: actor.userId, actorIp: actor.ip,
          tenantId: older.tenantId ?? undefined, customerId: s.customerId,
          resource: 'endpoint', resourceId: s.olderEndpointId,
          meta: { suggestionId: s.id, basis: s.basis, olderEndpointId: s.olderEndpointId, newerEndpointId: s.newerEndpointId },
        }),
      });
    });
    return { id: s.id, state: 'dismissed' as const };
  }
}
