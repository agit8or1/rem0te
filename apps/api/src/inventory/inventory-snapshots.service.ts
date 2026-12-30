import { BadRequestException, ForbiddenException, Injectable, Logger, NotFoundException, OnModuleInit } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { MonitoringService } from '../monitoring/monitoring.service';
import { readInventoryStale } from '../endpoints/inventory-settings';
import { csvCell } from '../endpoints/endpoint-list.service';
import { parseLimit, parseSince, SecurityQueryProblem, ID_RE } from '../public-api/security-query';
import {
  SNAPSHOT_RULE_VERSION, canonicalCounts, canonicalTotals, changesOf, countsOf, digestOf, memberFromRow, memberRow, membersOf, replay,
  totalsOf, utcDay, type Changes, type SnapshotTrigger,
} from './inventory-snapshot';
import { SNAPSHOT_LIST_PAGE, SNAPSHOT_MEMBER_PAGE } from './snapshot-pages';
import { peerFormOf } from './peer-form';

/**
 * 0.285 (dm.inventory-snapshots, dm.inventory-reconciliation-api, §292):
 * immutable inventory snapshots per customer, and the reads behind the
 * console's Inventory counts page and the public API's snapshot routes.
 *
 * Taking one (take): in one REPEATABLE READ transaction, read every computer
 * of the customer (retired ones included), the stale threshold and the
 * customer's previous snapshot; work out the members, counts, totals, digest
 * and changes (inventory-snapshot.ts, pure); insert the snapshot and its
 * members. Nothing is ever updated: 0232's triggers refuse it. A member's
 * computer must be in the snapshot's customer when it is written (0232).
 *
 * Daily: a step of the monitoring sweep (MonitoringService.addSweepStep; no
 * scheduler of its own). Each tick takes the snapshots still due today (UTC)
 * for customers that have a computer or an earlier snapshot, at most
 * SWEEP_BUDGET_MS of work per tick, so a large platform is covered over a few
 * ticks and the sweep's alerts are never held up. MONITOR_SWEEP=off stops it
 * with the rest; INVENTORY_SNAPSHOT_SWEEP=off stops this step alone — a test
 * switch, never set in production (no daily evidence would be taken). The
 * partial unique index (customer, day) keeps one daily snapshot per customer
 * per day, whichever API process takes it.
 *
 * On demand (takeNow): a person who reads the whole customer (below), never an
 * API key; audited INVENTORY_SNAPSHOT_TAKEN in the same transaction.
 *
 * Reading: a snapshot covers every computer of its customer, so only someone
 * who sees the whole customer reads it — a Platform Admin; the customer's
 * Business Owner; a technician whose assignment covers every computer of it
 * with computers:view; an API key of that customer with computers:read.
 * Another customer's snapshot is a 404; a Business User who sees only some of
 * the customer's computers is refused (403). Members contain no hostname,
 * address, user, secret or free text (inventory-snapshot.ts).
 */
const SWEEP_BUDGET_MS = 15_000;
const SWEEP_BATCH = 25;
/** A CSV export holds every member; refused above this, never truncated. */
export const SNAPSHOT_EXPORT_MAX = 50_000;
const INSERT_CHUNK = 1000;
const TX = { isolationLevel: Prisma.TransactionIsolationLevel.RepeatableRead, timeout: 120_000, maxWait: 10_000 } as const;

const MEMBER_SOURCE = {
  id: true, siteId: true, platform: true, status: true, isOnline: true, lastSeenAt: true, createdAt: true, deviceClass: true,
  updateChannel: true, agentVersion: true, retiredAt: true, retiredReason: true, replacedById: true, billingExclusion: true, serialNumber: true,
  inventory: { select: { osCaption: true, osBuild: true, serialNumber: true } },
  enrollment: { select: { status: true } },
} as const;

type Raw = Record<string, unknown>;
const bad = (code: string, message: string) => new BadRequestException({ code, message });
function parseTime(v: unknown, name: string): Date | null {
  try { const t = parseSince(v); return t === null ? null : new Date(t); } catch (e) {
    if (e instanceof SecurityQueryProblem) throw bad('BAD_PARAMETER', `${name} must be an ISO 8601 date-time with a zone, e.g. 2026-12-01T00:00:00Z.`);
    throw e;
  }
}
function limitOf(v: unknown, bounds: { defaultLimit: number; maxLimit: number }) {
  try { return parseLimit(v, bounds); } catch (e) { if (e instanceof SecurityQueryProblem) throw bad(e.code, e.message); throw e; }
}
function idOf(v: unknown, name: string): string | null {
  if (v === undefined || v === null || v === '') return null;
  if (typeof v !== 'string' || !ID_RE.test(v)) throw bad('BAD_CURSOR', `${name} is not an id this route gave.`);
  return v;
}
function known(q: Raw, allowed: readonly string[]) {
  const extra = Object.keys(q).filter((k) => !allowed.includes(k)).sort();
  if (extra.length) throw bad('UNKNOWN_PARAMETER', `Unknown parameter${extra.length > 1 ? 's' : ''}: ${extra.join(', ')}. This route takes: ${allowed.join(', ')}.`);
}
/** `changes` as stored (JSONB keeps its own key order), in the documented order. */
function canonicalChanges(c: unknown): Changes {
  const o = (c && typeof c === 'object' ? c : {}) as Partial<Changes>;
  return {
    previous_snapshot_id: o.previous_snapshot_id ?? null,
    added: Number(o.added ?? 0), removed: Number(o.removed ?? 0), retired: Number(o.retired ?? 0), moved: Number(o.moved ?? 0),
    added_ids: o.added_ids ?? [], removed_ids: o.removed_ids ?? [], retired_ids: o.retired_ids ?? [],
    moves: (o.moves ?? []).map((m) => ({ rem0te_endpoint_id: m.rem0te_endpoint_id, from: m.from, to: m.to })),
    truncated: !!o.truncated,
  };
}

type SnapshotRow = {
  id: string; customerId: string; takenAt: Date; day: Date | null; trigger: string; ruleVersion: number; staleAfterDays: number;
  memberCount: number; counts: unknown; totals: unknown; digest: string; previousId: string | null; changes: unknown;
};

/** A snapshot's header in P24's names (INTEGRATION_COORDINATION.md §12F). */
export function snapshotView(s: SnapshotRow) {
  return {
    snapshot_id: s.id, customer_id: s.customerId, taken_at: s.takenAt.toISOString(), day: s.day ? s.day.toISOString().slice(0, 10) : null,
    trigger: s.trigger as SnapshotTrigger, rule_version: s.ruleVersion, stale_after_days: s.staleAfterDays,
    member_count: s.memberCount, totals: canonicalTotals(s.totals), counts: canonicalCounts(s.counts), digest: s.digest,
    changes: canonicalChanges(s.changes),
  };
}

@Injectable()
export class InventorySnapshotsService implements OnModuleInit {
  private readonly logger = new Logger(InventorySnapshotsService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly monitoring: MonitoringService,
  ) {}

  /**
   * 0.289 (§296): told after a snapshot is committed (never inside its
   * transaction, never for one already taken). The ClientSt0r P24 event
   * (integration/inventory-peer.service.ts) listens; a listener's failure is
   * logged and never undoes or delays the snapshot.
   */
  private readonly takenListeners: ((snapshotId: string, customerId: string) => Promise<unknown>)[] = [];
  onTaken(listener: (snapshotId: string, customerId: string) => Promise<unknown>) { this.takenListeners.push(listener); }
  private async told(snapshotId: string, customerId: string) {
    for (const l of this.takenListeners) {
      try { await l(snapshotId, customerId); } catch (e) { this.logger.warn(`after inventory snapshot ${snapshotId}: ${(e as Error).message.split('\n').pop()}`); }
    }
  }

  /** One step of the monitoring sweep. INVENTORY_SNAPSHOT_SWEEP=off (test only) leaves it out. */
  onModuleInit() {
    if (process.env.INVENTORY_SNAPSHOT_SWEEP === 'off') return;
    this.monitoring.addSweepStep('inventory-snapshots', (now) => this.sweepStep(now));
  }

  /** The customers still due a daily snapshot for `now`'s UTC day: with a computer or an earlier snapshot. */
  async due(now: Date, take = SWEEP_BATCH): Promise<string[]> {
    const day = utcDay(now.getTime());
    const rows = await this.prisma.$queryRaw<{ id: string }[]>`
      SELECT c."id" FROM "Customer" c
      WHERE (EXISTS (SELECT 1 FROM "Endpoint" e WHERE e."customerId" = c."id")
             OR EXISTS (SELECT 1 FROM "InventorySnapshot" p WHERE p."customerId" = c."id"))
        AND NOT EXISTS (SELECT 1 FROM "InventorySnapshot" s WHERE s."customerId" = c."id" AND s."trigger" = 'daily' AND s."day" = ${day}::date)
      ORDER BY c."id" LIMIT ${take}`;
    return rows.map((r) => r.id);
  }

  /** Daily snapshots still due, within the tick's budget. Writes snapshot rows only. */
  async sweepStep(now: Date = new Date()) {
    const t0 = Date.now();
    let taken = 0;
    const failed = new Set<string>();
    while (Date.now() - t0 < SWEEP_BUDGET_MS) {
      const ids = (await this.due(now)).filter((id) => !failed.has(id));
      if (!ids.length) break;
      for (const id of ids) {
        if (Date.now() - t0 >= SWEEP_BUDGET_MS) break;
        try { await this.take(id, 'daily', null, now); taken++; } catch (e) {
          failed.add(id);
          this.logger.warn(`daily inventory snapshot for ${id} not taken: ${(e as Error).message.split('\n').pop()}`);
        }
      }
      if (ids.every((id) => failed.has(id))) break;
    }
    return { taken, failed: failed.size, ms: Date.now() - t0 };
  }

  /**
   * Take one snapshot of one customer. `now` is its takenAt (the sweep's tick
   * time for a daily one). A daily snapshot already taken for that day is
   * returned as it is (the unique index decides, under any race).
   * `within` runs in the same transaction after the insert (the on-demand audit row).
   */
  async take(customerId: string, trigger: SnapshotTrigger, takenById: string | null, now: Date = new Date(),
    within?: (tx: Prisma.TransactionClient, snapshotId: string) => Promise<unknown>) {
    const day = trigger === 'daily' ? new Date(`${utcDay(now.getTime())}T00:00:00.000Z`) : null;
    try {
      const r = await this.prisma.$transaction(async (tx) => {
        const customer = await tx.customer.findUnique({ where: { id: customerId }, select: { id: true, tenantId: true } });
        if (!customer) throw new NotFoundException('Business not found');
        if (day) {
          const done = await tx.inventorySnapshot.findFirst({ where: { customerId, trigger: 'daily', day }, select: { id: true } });
          if (done) return { id: done.id, created: false };
        }
        const stale = await readInventoryStale(tx as unknown as PrismaService);
        const rows = await tx.endpoint.findMany({ where: { customerId }, select: MEMBER_SOURCE });
        const members = membersOf(rows, stale.ms, now.getTime());
        const prev = await tx.inventorySnapshot.findFirst({ where: { customerId }, orderBy: [{ takenAt: 'desc' }, { id: 'desc' }], select: { id: true } });
        const prevMembers = prev
          ? (await tx.inventorySnapshotMember.findMany({ where: { snapshotId: prev.id }, select: { endpointId: true, inventoryState: true } }))
            .map((m) => ({ rem0te_endpoint_id: m.endpointId, inventory_state: m.inventoryState as never }))
          : [];
        // 0.289 (§296): P24's peer form, worked out from the same members and written once with them.
        const peer = peerFormOf(members);
        const snap = await tx.inventorySnapshot.create({
          data: {
            tenantId: customer.tenantId, customerId, takenAt: now, day, trigger, ruleVersion: SNAPSHOT_RULE_VERSION, staleAfterDays: stale.days,
            memberCount: members.length, counts: countsOf(members) as unknown as Prisma.InputJsonValue,
            totals: totalsOf(members) as unknown as Prisma.InputJsonValue, digest: digestOf(members),
            peerDigest: peer.digest, peerCounts: peer.counts as unknown as Prisma.InputJsonValue,
            previousId: prev?.id ?? null, changes: changesOf(prev ? { id: prev.id, members: prevMembers } : null, members) as unknown as Prisma.InputJsonValue,
            takenById,
          },
          select: { id: true },
        });
        for (let i = 0; i < members.length; i += INSERT_CHUNK) {
          await tx.inventorySnapshotMember.createMany({ data: members.slice(i, i + INSERT_CHUNK).map((m, j) => memberRow(snap.id, i + j, m)) });
        }
        if (within) await within(tx, snap.id);
        return { id: snap.id, created: true };
      }, TX);
      if (r.created) await this.told(r.id, customerId);
      return r;
    } catch (e) {
      // Another process took today's daily snapshot first: that one is the day's.
      if (day && e instanceof Prisma.PrismaClientKnownRequestError && e.code === 'P2002') {
        const done = await this.prisma.inventorySnapshot.findFirst({ where: { customerId, trigger: 'daily', day }, select: { id: true } });
        if (done) return { id: done.id, created: false };
      }
      throw e;
    }
  }

  // ── Who may read ─────────────────────────────────────────────────────────

  /** Whether this caller sees every computer of `customerId` with computers:view (§117's rule; an API key of the customer). */
  wholeCustomer(actor: ActorContext, customerId: string): boolean {
    if (actor.isPlatformAdmin) return true;
    if (!this.acl.can(actor, CAP.COMPUTERS_VIEW)) return false;
    if (actor.machine) return actor.businessId === customerId;
    if (actor.technician) {
      return actor.technician.businessId === customerId
        && actor.technician.sources.some((s) => s.endpointIds === null && (s.capabilities as string[]).includes(CAP.COMPUTERS_VIEW));
    }
    return actor.businessId === customerId && this.acl.isBusinessOwner(actor);
  }

  /** The customer to read: a Platform Admin names one; everyone else reads their own. Another one is a 404. */
  private customerFor(actor: ActorContext, businessId: unknown): string {
    const asked = typeof businessId === 'string' && businessId ? businessId : null;
    if (actor.isPlatformAdmin) {
      if (!asked) throw bad('BUSINESS_REQUIRED', 'Choose a business: a snapshot is of one business.');
      return asked;
    }
    const own = actor.technician?.businessId ?? actor.businessId;
    if (!own || (asked && asked !== own)) throw new NotFoundException('Business not found');
    return own;
  }

  private assertWhole(actor: ActorContext, customerId: string) {
    if (!this.wholeCustomer(actor, customerId)) {
      if (!actor.isPlatformAdmin && (actor.technician?.businessId ?? actor.businessId) !== customerId) throw new NotFoundException('Snapshot not found');
      throw new ForbiddenException({ code: 'WHOLE_CUSTOMER_REQUIRED', message: 'Inventory snapshots cover every device of the business, so they need the View devices permission over all of them (a Business Owner, the MSP, or a technician assigned to the whole business).' });
    }
  }

  /** One snapshot the caller may read, or 404 (another customer's is indistinguishable from none). */
  private async load(actor: ActorContext, id: string) {
    if (!ID_RE.test(id)) throw new NotFoundException('Snapshot not found');
    const s = await this.prisma.inventorySnapshot.findUnique({ where: { id } });
    if (!s) throw new NotFoundException('Snapshot not found');
    if (!actor.isPlatformAdmin && (actor.technician?.businessId ?? actor.businessId) !== s.customerId) throw new NotFoundException('Snapshot not found');
    this.assertWhole(actor, s.customerId);
    return s;
  }

  // ── Reads ────────────────────────────────────────────────────────────────

  /**
   * The customer's snapshots, newest first, `from` ≤ takenAt < `to`, paged by
   * an id cursor (the last snapshot of the previous page). Headers only.
   */
  async list(actor: ActorContext, raw: Raw, q: { businessId?: unknown; from?: unknown; to?: unknown; cursor?: unknown; limit?: unknown }, opts: { publicApi?: boolean } = {}) {
    known(raw, opts.publicApi ? ['from', 'to', 'cursor', 'limit'] : ['businessId', 'from', 'to', 'cursor', 'limit']);
    const customerId = this.customerFor(actor, q.businessId);
    this.assertWhole(actor, customerId);
    const from = parseTime(q.from, 'from'), to = parseTime(q.to, 'to');
    const limit = limitOf(q.limit, SNAPSHOT_LIST_PAGE);
    const cursorId = idOf(q.cursor, 'cursor');
    let after: { takenAt: Date; id: string } | null = null;
    if (cursorId) {
      after = await this.prisma.inventorySnapshot.findFirst({ where: { id: cursorId, customerId }, select: { takenAt: true, id: true } });
      if (!after) throw bad('BAD_CURSOR', 'cursor is not a snapshot of this business.');
    }
    const rows = await this.prisma.inventorySnapshot.findMany({
      where: {
        AND: [
          { customerId },
          from ? { takenAt: { gte: from } } : {},
          to ? { takenAt: { lt: to } } : {},
          after ? { OR: [{ takenAt: { lt: after.takenAt } }, { takenAt: after.takenAt, id: { lt: after.id } }] } : {},
        ],
      },
      orderBy: [{ takenAt: 'desc' }, { id: 'desc' }],
      take: limit + 1,
    });
    const more = rows.length > limit;
    const items = rows.slice(0, limit).map(snapshotView);
    return { items, nextCursor: more ? items[items.length - 1].snapshot_id : null, limit, ruleVersion: SNAPSHOT_RULE_VERSION };
  }

  /** One snapshot and a page of its members in canonical order; `cursor` is the last member id of the previous page. */
  async read(actor: ActorContext, id: string, raw: Raw, q: { cursor?: unknown; limit?: unknown }) {
    known(raw, ['cursor', 'limit']);
    const s = await this.load(actor, id);
    const limit = limitOf(q.limit, SNAPSHOT_MEMBER_PAGE);
    const cursorId = idOf(q.cursor, 'cursor');
    let afterOrd = -1;
    if (cursorId) {
      const at = await this.prisma.inventorySnapshotMember.findUnique({ where: { snapshotId_endpointId: { snapshotId: s.id, endpointId: cursorId } }, select: { ord: true } });
      if (!at) throw bad('BAD_CURSOR', 'cursor is not a member of this snapshot.');
      afterOrd = at.ord;
    }
    const rows = await this.prisma.inventorySnapshotMember.findMany({ where: { snapshotId: s.id, ord: { gt: afterOrd } }, orderBy: { ord: 'asc' }, take: limit + 1 });
    const more = rows.length > limit;
    const members = rows.slice(0, limit).map(memberFromRow);
    return { snapshot: snapshotView(s), members, nextCursor: more ? members[members.length - 1].rem0te_endpoint_id : null, limit };
  }

  /** Replay: every stored member re-hashed and re-counted, against what the snapshot recorded. Reads only. */
  async verify(actor: ActorContext, id: string) {
    const s = await this.load(actor, id);
    const rows = await this.prisma.inventorySnapshotMember.findMany({ where: { snapshotId: s.id }, orderBy: { ord: 'asc' } });
    const r = replay(s, rows.map(memberFromRow));
    return { snapshot_id: s.id, digest: s.digest, recomputed: r.digest, digestMatches: r.digestMatches, countsMatch: r.countsMatch, totalsMatch: r.totalsMatch, memberCountMatches: r.memberCountMatches, verifiedAt: new Date().toISOString() };
  }

  /** Every member as CSV (formula cells neutralised), audited REPORT_EXPORTED before it leaves. */
  async exportCsv(actor: ActorContext, id: string) {
    const s = await this.load(actor, id);
    if (s.memberCount > SNAPSHOT_EXPORT_MAX) throw bad('EXPORT_TOO_LARGE', `This snapshot has ${s.memberCount} members; an export holds at most ${SNAPSHOT_EXPORT_MAX}. Read it through the API in pages.`);
    const rows = await this.prisma.inventorySnapshotMember.findMany({ where: { snapshotId: s.id }, orderBy: { ord: 'asc' } });
    const head = ['rem0te_endpoint_id', 'site_id', 'platform', 'os_caption', 'os_build', 'device_class', 'agent_type', 'agent_version', 'enrolment', 'connectivity',
      'inventory_state', 'last_check_in_at', 'retired_at', 'retired_reason', 'replaced_by', 'replaces', 'exclusion', 'serial_present'];
    const lines = rows.map(memberFromRow).map((m) => [m.rem0te_endpoint_id, m.site_id, m.platform, m.os.caption, m.os.build, m.device_class, m.agent.type, m.agent.version,
      m.enrolment, m.connectivity, m.inventory_state, m.last_check_in_at, m.retired_at, m.retired_reason, m.replaced_by, m.replaces.join(' '), m.exclusion, m.serial_present ? 'yes' : 'no']);
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined, customerId: s.customerId,
      resource: 'report', resourceId: 'inventory-snapshot', meta: { report: 'inventory-snapshot', snapshotId: s.id, rows: lines.length, digest: s.digest },
    });
    const csv = [head, ...lines].map((l) => l.map(csvCell).join(',')).join('\r\n') + '\r\n';
    return { csv, rows: lines.length, filename: `inventory-snapshot-${s.takenAt.toISOString().slice(0, 10)}-${s.id}.csv` };
  }

  /** On demand: a person who reads the whole customer; audited in the same transaction. Never an API key. */
  async takeNow(actor: ActorContext, businessId: unknown) {
    if (actor.machine) throw new ForbiddenException({ code: 'MACHINE_CREDENTIAL_REFUSED', message: 'An API key reads snapshots; it does not take them.' });
    const customerId = this.customerFor(actor, businessId);
    this.assertWhole(actor, customerId);
    const now = new Date();
    const r = await this.take(customerId, 'on_demand', actor.userId, now, (tx, snapshotId) => tx.activityLog.create({
      data: this.audit.entry({
        action: 'INVENTORY_SNAPSHOT_TAKEN', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined, customerId,
        resource: 'inventory-snapshot', resourceId: snapshotId, meta: { trigger: 'on_demand', ruleVersion: SNAPSHOT_RULE_VERSION },
      }),
    }));
    const s = await this.prisma.inventorySnapshot.findUniqueOrThrow({ where: { id: r.id } });
    return snapshotView(s);
  }
}
