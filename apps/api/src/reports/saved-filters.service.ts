import { BadRequestException, ConflictException, ForbiddenException, Injectable, NotFoundException } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP, type Capability } from '../rbac/capabilities';
import { parseReportQuery } from './reports.service';
import { parseFindingsQuery } from '../security-center/security-compliance.service';
import {
  cleanName, compactFilters, filterShapeProblem, isSavedFilterReport, isSavedFilterScope,
  SAVED_FILTER_KEYS, SAVED_FILTERS_PER_BUSINESS, SAVED_FILTERS_PER_OWNER, type SavedFilterReport, type SavedFilterScope,
} from './saved-filters';

const ID = /^[A-Za-z0-9_-]{8,64}$/;

/** The capability each report needs, as its page and route do (reports.controller.ts, the Center). */
export const SAVED_FILTER_CAPABILITY: Record<SavedFilterReport, Capability> = {
  'patch-compliance': CAP.COMPUTERS_VIEW, 'agent-coverage': CAP.COMPUTERS_VIEW, 'endpoint-health': CAP.COMPUTERS_VIEW,
  'warranty': CAP.COMPUTERS_VIEW, 'software-compliance': CAP.COMPUTERS_VIEW,
  'alert-frequency': CAP.ALERTS_VIEW, 'offline-time': CAP.ALERTS_VIEW,
  'security-findings': CAP.SECURITY_VIEW,
};

const bad = (message: string, code = 'INVALID_REQUEST') => new BadRequestException({ code, message });

/**
 * Saved report filters (0.174, rep.saved-filters, §164; docs/reports.md).
 *
 * Who: anyone holding the report's own capability, for a customer they can
 * address (resolveScope: a Platform Admin any customer or every customer,
 * everyone else their own). A personal filter is its owner's alone. A shared
 * one is read by everyone who may read that report for that customer, and is
 * created or deleted only by a Platform Admin or that customer's own Business
 * Owner (never through a technician assignment), as a schedule is.
 *
 * What: only the report's own keys, every value through the report's own
 * parser (parseReportQuery, parseFindingsQuery), a site only of the filter's
 * own customer. A refused value is a 400; nothing is dropped or widened.
 *
 * A filter grants nothing: applying one fills a page's or a schedule's
 * filters, and the read, the export and the schedule keep their own checks.
 * So no fresh sign-in is asked. Creating and deleting are audited
 * (SAVED_REPORT_FILTER_CHANGED: ids, the report, the scope and the keys,
 * never a name). Only this service writes SavedReportFilter.
 */
@Injectable()
export class SavedFiltersService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
  ) {}

  /** May this person share a filter with this customer's readers? */
  private mayShare(a: ActorContext, customerId: string | null): boolean {
    if (!customerId) return false;
    return a.isPlatformAdmin || (this.acl.isBusinessOwner(a) && !a.technician && a.businessId === customerId);
  }

  private report(v: unknown): SavedFilterReport {
    if (!isSavedFilterReport(v)) throw bad('report is not one a filter can be saved for');
    return v;
  }

  private view(a: ActorContext, r: { id: string; name: string; report: string; scope: string; customerId: string | null; filters: Prisma.JsonValue; ownerId: string; createdAt: Date }) {
    const mine = r.ownerId === a.userId;
    return {
      id: r.id, name: r.name, report: r.report, scope: r.scope, businessId: r.customerId, filters: r.filters, createdAt: r.createdAt,
      mine, mayDelete: r.scope === 'user' ? mine : mine || this.mayShare(a, r.customerId),
    };
  }

  /** A report's filters for this caller: their own, and the shared ones of the customers they can address. */
  async list(a: ActorContext, reportRaw: unknown, businessRaw: unknown) {
    const report = this.report(reportRaw);
    this.acl.assertCapability(a, SAVED_FILTER_CAPABILITY[report]);
    const requested = typeof businessRaw === 'string' && businessRaw ? businessRaw : null;
    if (requested && !ID.test(requested)) throw bad('businessId is not an id');
    // A Platform Admin with no customer named sees every customer's; everyone else is pinned to their own.
    const scope = this.acl.resolveScope(a, requested);
    const inScope: Prisma.SavedReportFilterWhereInput = scope ? { customerId: scope } : {};
    const rows = await this.prisma.savedReportFilter.findMany({
      where: { report, OR: [{ scope: 'user', ownerId: a.userId, ...(scope ? { OR: [{ customerId: scope }, { customerId: null }] } : {}) }, { scope: 'business', ...inScope }] },
      orderBy: [{ scope: 'asc' }, { name: 'asc' }], take: 200,
    });
    // A personal filter for every customer is a Platform Admin's view; anyone else never sees one (they cannot make one).
    const visible = rows.filter((r) => r.customerId || a.isPlatformAdmin);
    return {
      filters: visible.map((r) => this.view(a, r)),
      keys: SAVED_FILTER_KEYS[report],
      may: { share: this.mayShare(a, scope) },
    };
  }

  /** The values, through the report's own parser; the customer's own site only. */
  private async validated(report: SavedFilterReport, customerId: string | null, raw: unknown): Promise<Record<string, string>> {
    if (raw !== undefined && raw !== null && (typeof raw !== 'object' || Array.isArray(raw))) throw bad('filters must be an object');
    const compact = compactFilters(report, (raw ?? {}) as Record<string, unknown>);
    const shape = filterShapeProblem(report, compact);
    if (shape) throw bad(shape);
    const f = compact as Record<string, string>;
    const out: Record<string, string> = {};
    if (report === 'security-findings') {
      // The Center's own parser: an unknown status, severity, category or control is a 400.
      const q = parseFindingsQuery({ siteId: f.siteId, status: f.status, severity: f.severity, category: f.category, controlId: f.controlId });
      for (const k of ['siteId', 'status', 'severity', 'category', 'controlId'] as const) if (q[k]) out[k] = String(q[k]);
    } else {
      const q = parseReportQuery({ siteId: f.siteId, days: f.days, silentDays: f.silentDays });
      if (q.siteId) out.siteId = q.siteId;
      if (f.days) out.days = String(q.days);
      if (f.silentDays) out.silentDays = String(q.silentDays);
    }
    if (out.siteId) {
      if (!customerId) throw bad('A site belongs to one customer: choose the customer too.');
      const site = await this.prisma.site.findUnique({ where: { id: out.siteId }, select: { customerId: true } });
      if (!site || site.customerId !== customerId) throw new NotFoundException('Site not found');
    }
    return out;
  }

  async create(a: ActorContext, body: unknown) {
    const b = (body && typeof body === 'object' && !Array.isArray(body) ? body : {}) as Record<string, unknown>;
    for (const k of Object.keys(b)) if (!['report', 'name', 'scope', 'businessId', 'filters'].includes(k)) throw bad(`${k} is not a saved filter field`);
    const report = this.report(b.report);
    this.acl.assertCapability(a, SAVED_FILTER_CAPABILITY[report]);
    const name = cleanName(b.name);
    if (!name) throw bad('name must be 1 to 80 characters, with no control characters');
    const scope: SavedFilterScope = b.scope === undefined ? 'user' : isSavedFilterScope(b.scope) ? b.scope : (() => { throw bad('scope must be user or business'); })();
    const requested = typeof b.businessId === 'string' && b.businessId ? b.businessId : null;
    if (b.businessId !== undefined && b.businessId !== null && (typeof b.businessId !== 'string' || (requested && !ID.test(requested)))) throw bad('businessId is not an id');
    const c = requested || !a.isPlatformAdmin ? await this.acl.assertBusinessInScope(a, requested ?? a.businessId ?? '') : null;
    const customerId: string | null = c ? c.id : null;
    const tenantId: string | null = c ? c.tenantId : a.tenantId ?? null;
    if (scope === 'business' && !this.mayShare(a, customerId)) {
      throw new ForbiddenException({ code: 'NOT_ALLOWED', message: customerId ? 'A shared filter is saved by a Platform Admin or this customer\'s Business Owner.' : 'A shared filter belongs to one customer: choose it first.' });
    }
    const filters = await this.validated(report, customerId, b.filters);
    const [mine, shared] = await Promise.all([
      this.prisma.savedReportFilter.count({ where: { scope: 'user', ownerId: a.userId } }),
      scope === 'business' ? this.prisma.savedReportFilter.count({ where: { scope: 'business', customerId } }) : Promise.resolve(0),
    ]);
    if (scope === 'user' && mine >= SAVED_FILTERS_PER_OWNER) throw bad(`At most ${SAVED_FILTERS_PER_OWNER} saved filters per person. Delete one first.`, 'TOO_MANY');
    if (scope === 'business' && shared >= SAVED_FILTERS_PER_BUSINESS) throw bad(`At most ${SAVED_FILTERS_PER_BUSINESS} shared filters per customer. Delete one first.`, 'TOO_MANY');
    // One name per person (or per customer, shared) per report, whatever its case; the unique indexes hold it under a race.
    const taken = await this.prisma.savedReportFilter.findFirst({
      where: { report, scope, name: { equals: name, mode: 'insensitive' }, ...(scope === 'user' ? { ownerId: a.userId } : { customerId }) }, select: { id: true },
    });
    if (taken) throw new ConflictException({ code: 'NAME_TAKEN', message: 'A saved filter with that name already exists for this report.' });
    let row;
    try {
      row = await this.prisma.savedReportFilter.create({ data: { tenantId, customerId, ownerId: a.userId, scope, report, name, filters } });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') throw new ConflictException({ code: 'NAME_TAKEN', message: 'A saved filter with that name already exists for this report.' });
      throw e;
    }
    await this.audit.log({
      action: 'SAVED_REPORT_FILTER_CHANGED', actorId: a.userId, actorIp: a.ip, tenantId: tenantId ?? undefined, customerId: customerId ?? undefined,
      resource: 'saved_report_filter', resourceId: row.id, meta: { op: 'create', report, scope, keys: Object.keys(filters) },
    });
    return this.view(a, row);
  }

  async remove(a: ActorContext, id: string) {
    if (!ID.test(id)) throw new NotFoundException('Saved filter not found');
    const r = await this.prisma.savedReportFilter.findUnique({ where: { id } });
    // Another person's personal filter, or another customer's shared one, is not found.
    const visible = r && (r.scope === 'user' ? r.ownerId === a.userId : (a.isPlatformAdmin || r.customerId === a.businessId));
    if (!r || !visible) throw new NotFoundException('Saved filter not found');
    if (!this.view(a, r).mayDelete) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'A shared filter is deleted by whoever saved it, a Platform Admin or this customer\'s Business Owner.' });
    const n = await this.prisma.savedReportFilter.deleteMany({ where: { id } });
    if (n.count) {
      await this.audit.log({
        action: 'SAVED_REPORT_FILTER_CHANGED', actorId: a.userId, actorIp: a.ip, tenantId: r.tenantId ?? undefined, customerId: r.customerId ?? undefined,
        resource: 'saved_report_filter', resourceId: id, meta: { op: 'delete', report: r.report, scope: r.scope },
      });
    }
    return { deleted: n.count === 1 };
  }
}
