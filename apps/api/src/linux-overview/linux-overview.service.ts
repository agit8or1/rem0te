import { BadRequestException, Injectable, NotFoundException, PayloadTooLargeException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { linuxCompliance } from '../linux-updates/linux-updates';
import { factsOf } from '../linux-updates/linux-updates.service';
import { LinuxMaintenanceService } from '../linux-maintenance/linux-maintenance.service';
import { DISCOVERY_MAX_AGE_MINUTES, PVE_UNPROVEN, PveDiscovery } from '../proxmox/pve-model';
import { evidenceView, readBackupPolicy } from '../proxmox/pve-backup';
import { readPolicy as readRebootPolicy } from '../linux-updates/linux-reboot';
import {
  FAILED_TXN_STATUSES, OVERVIEW_MAX_DEVICES, REBOOT_OVERDUE_HOURS, REPORT_COLUMNS, overdueHoursOf, REPORT_STATEMENT, complianceWord, rebootOverdue, reportCells, type ReportRow,
} from './linux-overview';

const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const MAX_CUSTOMERS = 200;
const UNPROVEN = `Linux patching was tested in CI containers and against recorded or transcribed fixtures only. ${PVE_UNPROVEN}`;

interface Scope { business: string | null; where: Prisma.EndpointWhereInput; label: string }

/**
 * The Linux patching overview, its calendar, notices and report (0.277,
 * §283, pm.linux-dashboard, pm.linux-compliance-report). Every read is
 * scoped exactly as the device list is: computers:view, the business (a
 * Platform Admin may name any or none; anyone else only their own, another is
 * a 404), endpointVisibilityWhere and the technician's per-capability
 * restriction. A Proxmox VE cluster counts only when a node this person sees
 * belongs to it. Writes nothing but the report's audit row, which is written
 * (logOrFail) before the report leaves; a report the audit log cannot record
 * is not sent.
 */
@Injectable()
export class LinuxOverviewService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly maintenance: LinuxMaintenanceService,
  ) {}

  async scope(actor: ActorContext, raw: unknown): Promise<Scope> {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const q = typeof raw === 'string' && raw.length ? raw : null;
    if (q !== null && !ID_RE.test(q)) throw new NotFoundException('Customer not found');
    // Another business, named by anyone but a Platform Admin, is a 404: the id tells the caller nothing.
    if (!actor.isPlatformAdmin && q && q !== (actor.technician?.businessId ?? actor.businessId)) throw new NotFoundException('Customer not found');
    const business = actor.isPlatformAdmin ? q : this.acl.requireScope(actor, null);
    let label = 'Every customer';
    if (business) {
      const c = await this.prisma.customer.findUnique({ where: { id: business }, select: { name: true, isActive: true, isArchived: true } });
      if (!c || !c.isActive || c.isArchived) throw new NotFoundException('Customer not found');
      label = c.name;
    }
    const where: Prisma.EndpointWhereInput = {
      AND: [
        this.acl.endpointVisibilityWhere(actor, business),
        this.acl.endpointRestrictionWhere(actor, CAP.COMPUTERS_VIEW),
        { status: { not: 'ARCHIVED' }, customerId: { not: null }, platform: { startsWith: 'linux', mode: 'insensitive' } },
      ],
    };
    return { business, where, label };
  }

  /** The visible Linux devices with their inventory and update counts, bounded. */
  private async devices(s: Scope, take = OVERVIEW_MAX_DEVICES) {
    const eps = await this.prisma.endpoint.findMany({
      where: s.where, take: take + 1, orderBy: [{ customerId: 'asc' }, { name: 'asc' }],
      select: { id: true, name: true, hostname: true, customerId: true, customer: { select: { name: true } }, site: { select: { name: true } } },
    });
    const more = eps.length > take;
    const list = eps.slice(0, take);
    const ids = list.map((e) => e.id);
    const [invs, groups] = ids.length ? await Promise.all([
      this.prisma.linuxUpdateInventory.findMany({ where: { endpointId: { in: ids } } }),
      this.prisma.linuxPackageUpdate.groupBy({ by: ['endpointId', 'security'], where: { endpointId: { in: ids } }, _count: { _all: true } }),
    ]) : [[], []];
    const inv = new Map(invs.map((i) => [i.endpointId, i]));
    const counts = new Map<string, { total: number; security: number; unknown: number }>();
    for (const g of groups) {
      const c = counts.get(g.endpointId) ?? { total: 0, security: 0, unknown: 0 };
      c.total += g._count._all;
      if (g.security === true) c.security += g._count._all;
      if (g.security === null) c.unknown += g._count._all;
      counts.set(g.endpointId, c);
    }
    return { list, inv, counts, more };
  }

  private complianceOf(i: Parameters<typeof factsOf>[0], c: { security: number; unknown: number } | undefined, now: Date) {
    const ups: { security: boolean | null }[] = [];
    if (c?.security) ups.push({ security: true });
    if (c?.unknown) ups.push({ security: null });
    return linuxCompliance(factsOf(i), ups, now);
  }

  /** Clusters with a node this person sees, per customer. */
  private async clusters(s: Scope, visibleIds: Set<string>) {
    const rows = await this.prisma.pveCluster.findMany({ where: s.business ? { customerId: s.business } : {}, include: { nodes: { select: { endpointId: true } } }, take: 500 });
    return rows.filter((c) => c.nodes.some((n) => n.endpointId && visibleIds.has(n.endpointId)));
  }

  /** Each customer's overdue bound (hours), from its reboot policy; a customer with none is not in the map (72 h). */
  private async overdueBounds(customerIds: string[]): Promise<Map<string, number>> {
    if (!customerIds.length) return new Map();
    const rows = await this.prisma.linuxRebootPolicy.findMany({ where: { customerId: { in: customerIds } }, select: { customerId: true, policy: true } });
    return new Map(rows.map((r) => [r.customerId, overdueHoursOf(readRebootPolicy(r.policy))]));
  }

  /** The overview: one row per customer with a visible Linux device. */
  async summary(actor: ActorContext, businessId: unknown, now = new Date()) {
    const s = await this.scope(actor, businessId);
    const d = await this.devices(s);
    const ids = d.list.map((e) => e.id);
    const visible = new Set(ids);
    const since7 = new Date(now.getTime() - 7 * 86_400_000);
    const customers = new Map<string, ReturnType<typeof emptyRow>>();
    // 0.301 (pm.linux-overdue-threshold-setting): each customer's overdue bound, from its reboot policy.
    const bound = await this.overdueBounds([...new Set(d.list.map((e) => e.customerId!))]);
    for (const e of d.list) {
      if (!customers.has(e.customerId!)) {
        if (customers.size >= MAX_CUSTOMERS) continue;
        customers.set(e.customerId!, emptyRow(e.customerId!, e.customer?.name ?? ''));
      }
      const r = customers.get(e.customerId!)!;
      r.devices++;
      const i = d.inv.get(e.id) ?? null;
      const c = d.counts.get(e.id);
      const comp = this.complianceOf(i, c, now);
      if (comp.state === 'compliant') r.compliance.compliant++; else if (comp.state === 'not_compliant') r.compliance.notCompliant++; else r.compliance.unknown++;
      if (c?.security) r.securityPending++;
      if (i?.rebootRequired === true) r.reboots.required++;
      else if (i && i.rebootRequired === null) r.reboots.unknown++;
      r.reboots.overdueHours = bound.get(e.customerId!) ?? REBOOT_OVERDUE_HOURS;
      if (rebootOverdue(i, now, r.reboots.overdueHours)) r.reboots.overdue++;
    }
    const cids = [...customers.keys()];
    if (cids.length) {
      const [reb, deps, ros, txF, ctF, snF, notices] = await Promise.all([
        this.prisma.linuxReboot.findMany({ where: { endpointId: { in: ids }, OR: [{ state: 'escalated' }, { state: 'failed' }] }, select: { customerId: true, state: true }, take: 5000 }),
        this.prisma.patchDeployment.findMany({ where: { customerId: { in: cids }, platform: 'linux', status: { in: ['ACTIVE', 'PAUSED'] } }, select: { customerId: true, status: true, pausedReason: true, rings: true }, take: 2000 }),
        this.prisma.pveRollout.findMany({ where: { customerId: { in: cids }, state: { in: ['running', 'halted'] } }, select: { id: true, customerId: true, clusterId: true, state: true, haltCode: true, current: true, policy: true, cluster: { select: { name: true } } }, take: 500 }),
        this.prisma.linuxPackageTxn.groupBy({ by: ['customerId'], where: { endpointId: { in: ids }, kind: { in: ['install', 'download'] }, status: { in: [...FAILED_TXN_STATUSES] }, completedAt: { gte: since7 } }, _count: { _all: true } }),
        this.prisma.pveCtTxn.groupBy({ by: ['customerId'], where: { endpointId: { in: ids }, kind: { in: ['install', 'restart'] }, status: 'failed', completedAt: { gte: since7 } }, _count: { _all: true } }),
        this.prisma.pveSnapshot.groupBy({ by: ['customerId'], where: { endpointId: { in: ids }, status: 'failed', completedAt: { gte: since7 } }, _count: { _all: true } }),
        this.prisma.linuxPatchNotice.groupBy({ by: ['customerId'], where: { customerId: { in: cids }, resolvedAt: null }, _count: { _all: true } }),
      ]);
      const clusters = await this.clusters(s, visible);
      const seenClusters = new Set(clusters.map((c) => c.id));
      for (const x of reb) { const r = customers.get(x.customerId); if (!r) continue; if (x.state === 'escalated') r.reboots.escalated++; else r.reboots.failed++; }
      for (const x of deps) {
        const r = customers.get(x.customerId);
        // A deployment counts only when every computer it names is one this person sees.
        const names = (x.rings as unknown as { endpointIds: string[] }[]).flatMap((g) => g.endpointIds);
        if (!r || !names.every((n) => visible.has(n))) continue;
        if (x.status === 'ACTIVE') r.rings.active++; else { r.rings.paused++; if ((x.pausedReason ?? '').startsWith('Suspended automatically')) r.rings.pausedAutomatically++; }
      }
      for (const x of ros) {
        const r = customers.get(x.customerId);
        if (!r || !seenClusters.has(x.clusterId)) continue;
        if (x.state === 'running') r.rollouts.running++;
        else { r.rollouts.halted++; r.rollouts.halts.push({ id: x.id, cluster: x.cluster.name, node: ((x.policy as { order?: string[] }).order ?? [])[x.current] ?? null, code: x.haltCode }); }
      }
      for (const c of clusters) {
        const r = customers.get(c.customerId);
        const p = readBackupPolicy(c.backupPolicy);
        if (!r || (!p && c.backupPolicy === null)) continue;
        r.backups.clustersWithPolicy++;
        const dd = PveDiscovery.safeParse(c.discovery);
        const guests = dd.success ? (dd.data.guests ?? []).filter((g) => !g.template).map((g) => ({ kind: g.kind, vmid: g.vmid })) : [];
        if (!p || !dd.success || now.getTime() - c.discoveredAt.getTime() > DISCOVERY_MAX_AGE_MINUTES * 60_000) { r.backups.guestsNotFresh += guests.length || 1; r.backups.guestsUnknown += guests.length || 1; continue; }
        const v = evidenceView(dd.data, guests, p, now);
        r.backups.guestsNotFresh += v.guests.filter((g) => g.state !== 'fresh').length;
        r.backups.guestsUnknown += v.counts.unknown;
      }
      for (const x of txF) { const r = customers.get(x.customerId); if (r) r.failed7d.installs = x._count._all; }
      for (const x of ctF) { const r = customers.get(x.customerId); if (r) r.failed7d.containerChanges = x._count._all; }
      for (const x of snF) { const r = customers.get(x.customerId); if (r) r.failed7d.snapshots = x._count._all; }
      const rebootFails = await this.prisma.linuxReboot.groupBy({ by: ['customerId'], where: { endpointId: { in: ids }, state: 'failed', updatedAt: { gte: since7 } }, _count: { _all: true } });
      for (const x of rebootFails) { const r = customers.get(x.customerId); if (r) r.failed7d.reboots = x._count._all; }
      for (const x of notices) { const r = customers.get(x.customerId); if (r) r.notices = x._count._all; }
    }
    return {
      generatedAt: now.toISOString(), scope: s.label, customers: [...customers.values()].sort((a, b) => a.name.localeCompare(b.name)),
      more: d.more || customers.size >= MAX_CUSTOMERS, overdueRebootHours: REBOOT_OVERDUE_HOURS, unproven: UNPROVEN,
    };
  }

  /** Every customer's maintenance calendar in one list, each window with its customer; plus rolling maintenance in progress. */
  async calendar(actor: ActorContext, businessId: unknown, daysRaw: unknown, now = new Date()) {
    const s = await this.scope(actor, businessId);
    const days = Math.min(Math.max(Number(daysRaw) || 14, 1), 31);
    const custs = s.business ? [s.business] : [...new Set((await this.prisma.endpoint.findMany({ where: s.where, select: { customerId: true }, distinct: ['customerId'], take: MAX_CUSTOMERS })).map((e) => e.customerId!))];
    const names = new Map((await this.prisma.customer.findMany({ where: { id: { in: custs } }, select: { id: true, name: true } })).map((c) => [c.id, c.name]));
    const entries: Record<string, unknown>[] = [];
    let more = false;
    for (const cid of custs) {
      // The per-customer calendar applies the same scope (assertBusinessInScope, endpointVisibilityWhere) again.
      const cal = await this.maintenance.calendar(actor, cid, days, now).catch(() => null);
      if (!cal) continue;
      more = more || cal.more;
      for (const e of cal.entries as Record<string, unknown>[]) entries.push({ ...e, customerId: cid, customer: names.get(cid) ?? '' });
    }
    entries.sort((a, b) => ((a.start as string) < (b.start as string) ? -1 : 1));
    const d = await this.devices(s, OVERVIEW_MAX_DEVICES);
    const clusters = await this.clusters(s, new Set(d.list.map((e) => e.id)));
    const ros = clusters.length ? await this.prisma.pveRollout.findMany({ where: { clusterId: { in: clusters.map((c) => c.id) }, state: { in: ['running', 'halted'] } }, select: { id: true, customerId: true, state: true, step: true, current: true, policy: true, cluster: { select: { name: true } } } }) : [];
    return {
      from: now.toISOString(), until: new Date(now.getTime() + days * 86_400_000).toISOString(), days, entries: entries.slice(0, 1000), more: more || entries.length > 1000,
      rollouts: ros.map((r) => ({ id: r.id, customer: names.get(r.customerId) ?? '', cluster: r.cluster.name, state: r.state, step: r.step, node: ((r.policy as { order?: string[] }).order ?? [])[r.current] ?? null })),
    };
  }

  /** Open notices and those closed in the last 7 days, for the customers in scope. */
  async notices(actor: ActorContext, businessId: unknown, now = new Date()) {
    const s = await this.scope(actor, businessId);
    const custs = s.business ? [s.business] : [...new Set((await this.prisma.endpoint.findMany({ where: s.where, select: { customerId: true }, distinct: ['customerId'], take: MAX_CUSTOMERS })).map((e) => e.customerId!))];
    // A notice names a computer, a cluster or a record; a person who sees only some of a customer's computers sees those about them.
    const restricted = !actor.isPlatformAdmin && !this.acl.isBusinessOwner(actor);
    const visible = restricted ? new Set((await this.prisma.endpoint.findMany({ where: s.where, select: { id: true }, take: OVERVIEW_MAX_DEVICES })).map((e) => e.id)) : null;
    const rows = custs.length ? await this.prisma.linuxPatchNotice.findMany({
      where: { customerId: { in: custs }, OR: [{ resolvedAt: null }, { resolvedAt: { gte: new Date(now.getTime() - 7 * 86_400_000) } }] },
      orderBy: [{ resolvedAt: { sort: 'desc', nulls: 'first' } }, { openedAt: 'desc' }], take: 500, include: { customer: { select: { name: true } } },
    }) : [];
    const shown = visible ? rows.filter((n) => !n.subjectKey.startsWith('endpoint:') || visible.has(n.subjectKey.slice('endpoint:'.length))) : rows;
    return {
      notices: shown.map((n) => {
        const r = (n.notifyResult ?? null) as { status?: string; recipients?: number; sent?: number; failed?: number } | null;
        return { id: n.id, customerId: n.customerId, customer: n.customer.name, kind: n.kind, title: n.title, detail: n.detail, openedAt: n.openedAt.toISOString(), lastSeenAt: n.lastSeenAt.toISOString(),
          resolvedAt: n.resolvedAt?.toISOString() ?? null, notifiedAt: n.notifiedAt?.toISOString() ?? null, status: r?.status ?? null, recipients: r?.recipients ?? 0, sent: r?.sent ?? 0, failed: r?.failed ?? 0 };
      }),
    };
  }

  /**
   * The report: one row per visible Linux device, every row (refused above
   * EXPORT_MAX_ROWS, never cut), formula cells neutralised, audited as
   * REPORT_EXPORTED with logOrFail before it leaves: a CSV, a JSON file, or
   * the print view's read (format json, purpose print). The audit meta
   * carries ids, closed values and counts only.
   */
  async report(actor: ActorContext, q: Record<string, unknown>, now = new Date()) {
    const format = q.format === 'json' ? 'json' : q.format === 'csv' || q.format === undefined ? 'csv' : null;
    if (!format) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'format is csv or json.' });
    const purpose = q.purpose === 'print' ? 'print' : q.purpose === undefined || q.purpose === 'download' ? 'download' : null;
    if (!purpose || (purpose === 'print' && format !== 'json')) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'purpose is download, or print with format json.' });
    const s = await this.scope(actor, q.businessId);
    const n = await this.prisma.endpoint.count({ where: s.where });
    if (n > EXPORT_MAX_ROWS) throw new PayloadTooLargeException({ code: 'EXPORT_TOO_LARGE', message: `More than ${EXPORT_MAX_ROWS} Linux devices: choose one customer.` });
    const d = await this.devices(s, EXPORT_MAX_ROWS);
    const ids = d.list.map((e) => e.id);
    const nodes = ids.length ? await this.prisma.pveNode.findMany({ where: { endpointId: { in: ids } }, select: { endpointId: true, name: true, cluster: { select: { name: true, standalone: true } } } }) : [];
    const nodeOf = new Map(nodes.map((x) => [x.endpointId!, x.cluster.standalone ? `standalone host ${x.name}` : `node ${x.name} of ${x.cluster.name}`]));
    const rows: ReportRow[] = d.list.map((e) => {
      const i = d.inv.get(e.id) ?? null;
      const c = d.counts.get(e.id);
      const comp = this.complianceOf(i, c, now);
      const os = (i?.os ?? null) as { pretty?: string } | null;
      return {
        customer: e.customer?.name ?? '', site: e.site?.name ?? null, device: e.hostname ?? e.name, distribution: os?.pretty ?? null, packageManager: i?.pmKind ?? null,
        kernelRunning: i?.kernelRunning ?? null, kernelNewest: i?.kernelNewest ?? null, lastScan: i?.scannedAt.toISOString() ?? null, source: i?.source ?? null,
        compliance: complianceWord(comp.state), reasons: comp.reasons.map((r) => r.words).join('; '), updates: c?.total ?? 0, securityUpdates: c?.security ?? 0, securityUnknown: c?.unknown ?? 0,
        rebootRequired: i ? i.rebootRequired : null, rebootRequiredSince: i?.rebootRequiredSince?.toISOString() ?? null, proxmox: nodeOf.get(e.id) ?? null,
      };
    });
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip, tenantId: actor.tenantId ?? undefined, customerId: s.business ?? undefined,
      resource: 'report', resourceId: 'linux-patching',
      meta: { report: 'linux-patching', format: purpose === 'print' ? 'print' : format, rows: rows.length, filters: { customerId: s.business }, viaTechnicianAssignment: !!actor.technician },
    });
    const stamp = now.toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (format === 'json') {
      return { kind: 'json' as const, filename: `linux-patching-${stamp}.json`, rows: rows.length, data: { report: 'linux-patching', generatedAt: now.toISOString(), scope: s.label, statement: REPORT_STATEMENT, rows } };
    }
    const body = [[...REPORT_COLUMNS], ...rows.map(reportCells)].map((cells) => cells.map(csvCell).join(','));
    return { kind: 'csv' as const, filename: `linux-patching-${stamp}.csv`, rows: rows.length, body: '﻿' + body.join('\r\n') + '\r\n' };
  }
}

function emptyRow(id: string, name: string) {
  return {
    id, name, devices: 0, compliance: { compliant: 0, notCompliant: 0, unknown: 0 }, securityPending: 0,
    reboots: { required: 0, unknown: 0, overdue: 0, overdueHours: REBOOT_OVERDUE_HOURS, escalated: 0, failed: 0 },
    rings: { active: 0, paused: 0, pausedAutomatically: 0 },
    rollouts: { running: 0, halted: 0, halts: [] as { id: string; cluster: string; node: string | null; code: string | null }[] },
    backups: { clustersWithPolicy: 0, guestsNotFresh: 0, guestsUnknown: 0 },
    failed7d: { installs: 0, containerChanges: 0, reboots: 0, snapshots: 0 },
    notices: 0,
  };
}
