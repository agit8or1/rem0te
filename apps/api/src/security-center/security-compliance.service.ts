import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { assessedPlatform } from './posix-facts';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { ANTIVIRUS_PROVIDERS, CATEGORIES, CONTROLS, SEVERITIES, controlById, effectiveAuthority, effectiveStatus, isStale, labelledTitle, partialNote } from './controls';
import { NO_SIGNALS, withSignals, type Signals } from './authority-signals';
import { readManagementSignals } from './management-signals';
import { SCORES_VERSION, utcDay, type Confidence } from './scores';
import { DEFAULT_WEIGHTS_DIGEST, storedWeights } from './score-weights';
import { notExceptableWhy } from './exceptions';
import { SecurityExceptionsService, type HeldException } from './security-exceptions.service';
import {
  DEVICE_STATE_LABEL, LATEST_WITHIN_DAYS, ROLLUPS_VERSION, TREND_DAYS, deviceState, rollup, trend,
  type DailyScore, type DayAggregate, type DeviceScoreFacts, type Rollup,
} from './rollups';

const DAY = 86_400_000;
const ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
/** Devices one roll-up reads. Above it the caller is asked to pick a customer, never given a partial figure. */
export const ROLLUP_MAX_DEVICES = 20_000;
/** Devices one PDF report lists, at most (0.131). Above it the report is refused, never cut. */
export const PDF_MAX_DEVICES = 2_000;
export const PAGE_SIZE = 50;
export const PAGE_SIZE_MAX = 100;
/**
 * The findings list's status filter: the four stored statuses read fresh,
 * stale (any status past its freshness limit), and excepted (0.124: a
 * current failure an exception holds on; it is still counted under fail,
 * its real status, and never under pass).
 */
export const FINDING_FILTERS = ['fail', 'pass', 'unknown', 'not_applicable', 'stale', 'excepted'] as const;
/** Current failures read to decide which are excepted, at most. */
export const EXCEPTED_SCAN_MAX = 50_000;
export type FindingFilter = (typeof FINDING_FILTERS)[number];
export const EXPORT_FORMATS = ['csv', 'json'] as const;
export type ExportFormat = (typeof EXPORT_FORMATS)[number];
export const SECURITY_REPORTS = ['security-findings', 'security-devices'] as const;
export type SecurityReport = (typeof SECURITY_REPORTS)[number];

/** Said on the page and in every export: what a finding is, and what it is not. */
export const STATEMENT =
  'Findings are Rem0te\'s judgement of the evidence each device reported, read only. Where a control is mapped to a framework it is aligned with that framework\'s guidance; this is not a certification or an audit opinion. Stale findings are marked stale and never counted as passing. An excepted finding keeps its real status and is never counted as passing.';

type Query = Record<string, unknown>;
type Ref = { id: string; name: string };

export interface CenterQuery {
  customerId: string | null;
  siteId: string | null;
  /**
   * 0.141 (sec.rollup-tenant-level): a Platform Admin's tenant. Anyone else
   * naming one is a 404. 0.146 (sec.rollup-tenant-views, §138): parsed only
   * by parseLevelQuery, for the summary, the customer list, the devices, the
   * findings, their exports and the PDF; the policies and vulnerability reads
   * parse with parseCenterQuery and never take one.
   */
  tenantId?: string | null;
}
export interface FindingsQuery extends CenterQuery {
  status: FindingFilter | null;
  severity: string | null;
  category: string | null;
  controlId: string | null;
  page: number;
  pageSize: number;
}

const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
function idOf(v: unknown, name: string): string | null {
  const s = str(v);
  if (s === null) return null;
  if (!ID_RE.test(s)) throw new BadRequestException({ code: 'BAD_ID', message: `${name} is not an id.` });
  return s;
}
function oneOf<T extends string>(v: unknown, list: readonly T[], name: string): T | null {
  const s = str(v);
  if (s === null) return null;
  if (!(list as readonly string[]).includes(s)) throw new BadRequestException({ code: 'BAD_FILTER', message: `${name} must be one of: ${list.join(', ')}.` });
  return s as T;
}
function intOf(v: unknown, min: number, max: number, fallback: number, name: string): number {
  const s = str(v);
  if (s === null) return fallback;
  const n = Number(s);
  if (!Number.isInteger(n) || n < min || n > max) throw new BadRequestException({ code: 'BAD_FILTER', message: `${name} must be a whole number from ${min} to ${max}.` });
  return n;
}

/** Parse and bound the Center's query string. An unknown value is a 400, never widened into a default. */
export function parseCenterQuery(q: Query): CenterQuery {
  return { customerId: idOf(q.customerId, 'customerId'), siteId: idOf(q.siteId, 'siteId') };
}
/**
 * A level's query: the Center's, plus a Platform Admin's tenant (0.141 for the
 * summary; 0.146, sec.rollup-tenant-views, for the devices, findings, exports
 * and the PDF). scope() refuses a tenant from anyone else (404).
 */
export function parseLevelQuery(q: Query): CenterQuery {
  return { ...parseCenterQuery(q), tenantId: idOf(q.tenantId, 'tenantId') };
}
export function parseFindingsQuery(q: Query): FindingsQuery {
  return {
    ...parseLevelQuery(q),
    status: oneOf(q.status, FINDING_FILTERS, 'status'),
    severity: oneOf(q.severity, SEVERITIES, 'severity'),
    category: oneOf(q.category, CATEGORIES, 'category'),
    controlId: oneOf(q.controlId, CONTROLS.map((c) => c.id), 'controlId'),
    page: intOf(q.page, 1, 10_000, 1, 'page'),
    pageSize: intOf(q.pageSize, 1, PAGE_SIZE_MAX, PAGE_SIZE, 'pageSize'),
  };
}
export function parseFormat(v: unknown): ExportFormat {
  return oneOf(v, EXPORT_FORMATS, 'format') ?? 'csv';
}

const iso = (ms: number | null | undefined) => (ms === null || ms === undefined ? null : new Date(ms).toISOString());
const deviceName = (e: { name: string; hostname: string | null }) => e.hostname || e.name;

interface ScopeOut {
  /** The computers this caller may see here, with security:view: visibility AND the grant AND the filters. */
  where: Prisma.EndpointWhereInput;
  level: 'organisation' | 'tenant' | 'customer' | 'site';
  /** 0.141: a Platform Admin's tenant, when one was named. */
  tenant: Ref | null;
  customer: Ref | null;
  site: Ref | null;
  /** The business recorded on an export's audit row. */
  auditCustomerId: string | null;
}

type ScoreRow = {
  endpointId: string; day: Date; postureScore: number | null; postureCoverage: number | null; postureConfidence: string; postureExcepted: number;
  healthScore: number | null; healthCoverage: number | null; healthConfidence: string; computedAt: Date;
  /** 0.141: the weights the posture score was computed with; null before 0.141 (the defaults). */
  weightsDigest: string | null;
};

/**
 * The Security & Compliance Center's reads (0.123, ux.security-center,
 * sec.score-rollups, §116). Read-only: it writes nothing but the audit row
 * of an export.
 *
 * Every read starts in scope(): `security:view` first, then the business
 * (a Platform Admin may name one or none; anyone else is pinned to their
 * own, and naming another business — or a site outside it — is a 404),
 * then the computers through `endpointVisibilityWhere` AND-ed with
 * `endpointRestrictionWhere(actor, 'security:view')`, so a technician's
 * computers come only from a grant that carries it. The roll-up maths is
 * rollups.ts's (pure); this service only reads the stored daily rows.
 */
@Injectable()
export class SecurityComplianceService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly exceptions: SecurityExceptionsService,
  ) {}

  // ── Who may read what ─────────────────────────────────────────────────────

  async scope(actor: ActorContext, q: CenterQuery): Promise<ScopeOut> {
    this.acl.assertCapability(actor, CAP.SECURITY_VIEW);
    // Another business, named by anyone but a Platform Admin, is a 404: the id tells the caller nothing.
    if (!actor.isPlatformAdmin && q.customerId && q.customerId !== (actor.technician?.businessId ?? actor.businessId)) {
      throw new NotFoundException('Customer not found');
    }
    // 0.141 (sec.rollup-tenant-level): a tenant is a Platform Admin's level only; for anyone else it is a 404.
    if (!actor.isPlatformAdmin && q.tenantId) throw new NotFoundException('Tenant not found');
    const business = actor.isPlatformAdmin ? q.customerId : this.acl.requireScope(actor, null);
    let tenant: Ref | null = null;
    if (actor.isPlatformAdmin && q.tenantId) {
      tenant = await this.prisma.tenant.findUnique({ where: { id: q.tenantId }, select: { id: true, name: true } });
      if (!tenant) throw new NotFoundException('Tenant not found');
    }
    let customer: Ref | null = null;
    if (business) {
      customer = await this.prisma.customer.findFirst({ where: { id: business, ...(tenant ? { tenantId: tenant.id } : {}) }, select: { id: true, name: true } });
      if (!customer) throw new NotFoundException('Customer not found');
    }
    let site: Ref | null = null;
    if (q.siteId) {
      // 0.146: a site outside the named tenant is a 404, as a customer is.
      site = await this.prisma.site.findFirst({ where: { id: q.siteId, ...(business ? { customerId: business } : {}), ...(tenant ? { customer: { tenantId: tenant.id } } : {}) }, select: { id: true, name: true } });
      if (!site) throw new NotFoundException('Site not found');
    }
    const where: Prisma.EndpointWhereInput = {
      AND: [
        this.acl.endpointVisibilityWhere(actor, business),
        this.acl.endpointRestrictionWhere(actor, CAP.SECURITY_VIEW),
        { status: 'ACTIVE', tenantId: { not: null }, customerId: { not: null } },
        ...(site ? [{ siteId: site.id }] : []),
        ...(tenant ? [{ tenantId: tenant.id }] : []),
      ],
    };
    const level = site ? 'site' : customer ? 'customer' : tenant ? 'tenant' : 'organisation';
    return { where, level, tenant, customer, site, auditCustomerId: business ?? null };
  }

  // ── Roll-ups ──────────────────────────────────────────────────────────────

  /** Each visible computer's newest daily row from today or yesterday (UTC), as the pure module's facts. */
  private async deviceFacts(where: Prisma.EndpointWhereInput, today: number) {
    const devices = await this.prisma.endpoint.findMany({
      where, select: { id: true, name: true, hostname: true, platform: true, tenantId: true, customerId: true, siteId: true },
      orderBy: { id: 'asc' }, take: ROLLUP_MAX_DEVICES + 1,
    });
    if (devices.length > ROLLUP_MAX_DEVICES) {
      throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    }
    const rows = await this.prisma.endpointScoreDaily.findMany({
      where: { endpoint: where, day: { gte: new Date(today - (LATEST_WITHIN_DAYS - 1) * DAY) } },
      orderBy: { day: 'desc' },
      select: { endpointId: true, day: true, postureScore: true, postureCoverage: true, postureConfidence: true, postureExcepted: true, healthScore: true, healthCoverage: true, healthConfidence: true, computedAt: true, weightsDigest: true },
    });
    const latest = new Map<string, ScoreRow>();
    for (const r of rows) if (!latest.has(r.endpointId)) latest.set(r.endpointId, r);
    return devices.map((d) => ({ ...d, ...this.factsOf(d.platform, latest.get(d.id) ?? null) }));
  }

  private factsOf(platform: string | null, r: ScoreRow | null): { posture: DeviceScoreFacts; health: DeviceScoreFacts; row: ScoreRow | null } {
    const at = (s: number | null, c: number | null, conf: string, excepted?: number): DailyScore | null => (r
      ? { day: r.day.getTime(), score: s, coverage: c, confidence: conf as Confidence, computedAt: r.computedAt.getTime(), ...(excepted === undefined ? {} : { excepted }) } : null);
    return {
      // 0.126: Windows, macOS and Linux have controls (sec.assessment-posix).
      posture: { applicable: assessedPlatform(platform) !== null, latest: at(r?.postureScore ?? null, r?.postureCoverage ?? null, r?.postureConfidence ?? 'low', r?.postureExcepted ?? 0) },
      health: { applicable: true, latest: at(r?.healthScore ?? null, r?.healthCoverage ?? null, r?.healthConfidence ?? 'low') },
      row: r,
    };
  }

  private rollupView(r: Rollup) {
    return { ...r, oldestAt: iso(r.oldestAt) };
  }

  /** The 90-day trend for a level: the database's per-day aggregate of stored rows, turned into points by rollups.trend. */
  private async trendOf(where: Prisma.EndpointWhereInput, today: number) {
    const from = today - (TREND_DAYS - 1) * DAY;
    const g = await this.prisma.endpointScoreDaily.groupBy({
      by: ['day'],
      where: { endpoint: where, day: { gte: new Date(from) } },
      _count: { _all: true, postureScore: true, healthScore: true },
      _avg: { postureScore: true, postureCoverage: true, healthScore: true, healthCoverage: true },
    });
    const pick = (k: 'posture' | 'health'): DayAggregate[] => g.map((x) => ({
      day: x.day.getTime(), rows: x._count._all,
      scored: k === 'posture' ? x._count.postureScore : x._count.healthScore,
      meanScore: k === 'posture' ? x._avg.postureScore : x._avg.healthScore,
      meanCoverage: k === 'posture' ? x._avg.postureCoverage : x._avg.healthCoverage,
    }));
    const view = (pts: ReturnType<typeof trend>) => pts.map((p) => ({ ...p, day: new Date(p.day).toISOString().slice(0, 10) }));
    return {
      days: TREND_DAYS,
      from: new Date(from).toISOString(),
      to: new Date(today + DAY).toISOString(),
      posture: view(trend(pick('posture'), today)),
      health: view(trend(pick('health'), today)),
    };
  }

  /**
   * One level's summary: the roll-up of both scores over the visible
   * computers, the 90-day trend, and one row per child (customers at the
   * organisation level, sites in a customer).
   */
  async summary(actor: ActorContext, q: CenterQuery) {
    const s = await this.scope(actor, q);
    const now = Date.now();
    const today = utcDay(now);
    const [devices, trendView] = await Promise.all([this.deviceFacts(s.where, today), this.trendOf(s.where, today)]);
    const children = s.level === 'site' ? [] : await this.childrenOf(devices, today, s.level === 'customer' ? 'site' : 'customer');
    // 0.141 (sec.rollup-tenant-level): one roll-up per tenant, for a Platform Admin whose view spans more than one.
    const tenants = s.level === 'organisation' && actor.isPlatformAdmin && new Set(devices.map((d) => d.tenantId)).size > 1
      ? await this.childrenOf(devices, today, 'tenant') : [];
    return {
      version: { scores: SCORES_VERSION, rollups: ROLLUPS_VERSION },
      computedAt: new Date(now).toISOString(),
      level: s.level,
      tenant: s.tenant,
      customer: s.customer,
      site: s.site,
      devices: devices.length,
      posture: this.rollupView(rollup(devices.map((d) => d.posture), today)),
      health: this.rollupView(rollup(devices.map((d) => d.health), today)),
      trend: trendView,
      children,
      tenants,
      weights: await this.weightsAt(s, devices),
      statement: STATEMENT,
    };
  }

  /**
   * 0.141 (sec.score-weights): which weights a level's figures were computed
   * with. A customer or site: the customer's weights in force, and how many
   * devices' latest snapshot was scored with other weights (before a change,
   * or before 0.141, which is the defaults). A wider level: how many of its
   * customers set their own. Read only; the roll-up itself is unchanged,
   * because each stored row keeps the score its own weights gave.
   */
  private async weightsAt(s: ScopeOut, devices: Awaited<ReturnType<SecurityComplianceService['deviceFacts']>>) {
    const customerIds = [...new Set(devices.map((d) => d.customerId).filter((x): x is string => !!x))];
    const own = customerIds.length ? await this.prisma.securityScoreWeights.findMany({
      where: { customerId: { in: s.customer ? [s.customer.id] : customerIds } },
      orderBy: [{ customerId: 'asc' }, { revision: 'desc' }], distinct: ['customerId'],
      select: { customerId: true, revision: true, digest: true, categories: true, criticalCap: true, createdAt: true },
    }) : [];
    const customised = own.filter((r) => r.digest !== DEFAULT_WEIGHTS_DIGEST).length;
    if (!s.customer) return { level: 'many' as const, customers: customerIds.length, customised, current: null, otherWeights: 0 };
    const r = own[0] ?? null;
    const w = r ? storedWeights(r) : null;
    const digest = r?.digest ?? DEFAULT_WEIGHTS_DIGEST;
    const otherWeights = devices.filter((d) => d.row && (d.row.weightsDigest ?? DEFAULT_WEIGHTS_DIGEST) !== digest).length;
    return {
      level: 'customer' as const, customers: 1, customised,
      current: {
        source: r ? 'customer' as const : 'default' as const, revision: r?.revision ?? null, digest, isDefault: digest === DEFAULT_WEIGHTS_DIGEST,
        categories: w?.categories ?? null, criticalCap: w?.criticalCap ?? null, setAt: r ? r.createdAt.toISOString() : null,
      },
      otherWeights,
    };
  }

  private async childrenOf<K extends 'tenant' | 'customer' | 'site'>(devices: Awaited<ReturnType<SecurityComplianceService['deviceFacts']>>, today: number, by: K) {
    const groups = new Map<string, typeof devices>();
    for (const d of devices) {
      const k = (by === 'tenant' ? d.tenantId : by === 'customer' ? d.customerId : d.siteId) ?? '';
      const list = groups.get(k);
      if (list) list.push(d); else groups.set(k, [d]);
    }
    const ids = [...groups.keys()].filter(Boolean);
    const names = new Map((by === 'tenant'
      ? await this.prisma.tenant.findMany({ where: { id: { in: ids } }, select: { id: true, name: true } })
      : by === 'customer'
        ? await this.prisma.customer.findMany({ where: { id: { in: ids } }, select: { id: true, name: true } })
        : await this.prisma.site.findMany({ where: { id: { in: ids } }, select: { id: true, name: true } })).map((x) => [x.id, x.name]));
    return [...groups.entries()]
      .map(([id, list]) => ({
        kind: by,
        ref: id ? { id, name: names.get(id) ?? '—' } : null,
        devices: list.length,
        posture: this.rollupView(rollup(list.map((d) => d.posture), today)),
        health: this.rollupView(rollup(list.map((d) => d.health), today)),
      }))
      .sort((a, b) => (a.ref?.name ?? '￿').localeCompare(b.ref?.name ?? '￿'));
  }

  /** One row per customer the caller can see here (for anyone but a Platform Admin, their own). */
  async customers(actor: ActorContext, q: CenterQuery) {
    const s = await this.scope(actor, { customerId: q.customerId, siteId: null, tenantId: q.tenantId ?? null });
    const now = Date.now();
    const today = utcDay(now);
    const devices = await this.deviceFacts(s.where, today);
    return { computedAt: new Date(now).toISOString(), customers: await this.childrenOf(devices, today, 'customer') };
  }

  // ── Devices ───────────────────────────────────────────────────────────────

  private deviceView(
    d: { id: string; name: string; hostname: string | null; platform: string | null; customer: Ref | null; site: Ref | null },
    f: ReturnType<SecurityComplianceService['factsOf']>, today: number,
  ) {
    const one = (x: DeviceScoreFacts) => {
      const state = deviceState(x, today);
      const l = state === 'no_snapshot' || state === 'not_applicable' ? null : x.latest;
      return { state, stateLabel: DEVICE_STATE_LABEL[state], score: state === 'scored' ? l!.score : null, coverage: l?.coverage ?? null, confidence: l?.confidence ?? null, excepted: l?.excepted ?? 0 };
    };
    return {
      device: { id: d.id, name: deviceName(d) }, customer: d.customer, site: d.site, platform: d.platform,
      posture: one(f.posture), health: one(f.health),
      snapshotDay: f.row ? f.row.day.toISOString().slice(0, 10) : null,
      computedAt: f.row ? f.row.computedAt.toISOString() : null,
    };
  }

  private async devicePage(s: ScopeOut, skip: number, take: number, today: number) {
    const devices = await this.prisma.endpoint.findMany({
      where: s.where, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], skip, take,
      select: { id: true, name: true, hostname: true, platform: true, customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } } },
    });
    const rows = await this.prisma.endpointScoreDaily.findMany({
      where: { endpointId: { in: devices.map((d) => d.id) }, day: { gte: new Date(today - (LATEST_WITHIN_DAYS - 1) * DAY) } },
      orderBy: { day: 'desc' },
      select: { endpointId: true, day: true, postureScore: true, postureCoverage: true, postureConfidence: true, postureExcepted: true, healthScore: true, healthCoverage: true, healthConfidence: true, computedAt: true, weightsDigest: true },
    });
    const latest = new Map<string, ScoreRow>();
    for (const r of rows) if (!latest.has(r.endpointId)) latest.set(r.endpointId, r);
    return devices.map((d) => this.deviceView(d, this.factsOf(d.platform, latest.get(d.id) ?? null), today));
  }

  /** One page of the visible computers with their latest daily scores, by name. */
  async devices(actor: ActorContext, q: Query) {
    const cq = parseLevelQuery(q);
    const page = intOf(q.page, 1, 10_000, 1, 'page');
    const pageSize = intOf(q.pageSize, 1, PAGE_SIZE_MAX, PAGE_SIZE, 'pageSize');
    const s = await this.scope(actor, cq);
    const today = utcDay(Date.now());
    const [total, rows] = await Promise.all([this.prisma.endpoint.count({ where: s.where }), this.devicePage(s, (page - 1) * pageSize, pageSize, today)]);
    return { level: s.level, tenant: s.tenant, customer: s.customer, site: s.site, page, pageSize, total, devices: rows };
  }

  // ── Findings ──────────────────────────────────────────────────────────────

  /** Rows read fresh: each control's own freshness limit. A row for a control no longer in the catalog is never fresh. */
  private freshWhere(now: number): Prisma.EndpointSecurityFindingWhereInput {
    const byLimit = new Map<number, string[]>();
    for (const c of CONTROLS) byLimit.set(c.freshnessMs, [...(byLimit.get(c.freshnessMs) ?? []), c.id]);
    return { OR: [...byLimit.entries()].map(([ms, ids]) => ({ controlId: { in: ids }, checkedAt: { gte: new Date(now - ms) } })) };
  }

  private statusWhere(status: FindingFilter | null, now: number, excepted: ReadonlyMap<string, HeldException>): Prisma.EndpointSecurityFindingWhereInput {
    if (status === null) return {};
    // Excepted: the current failures an exception holds on, as exceptions.ts decided them for this read.
    if (status === 'excepted') return { id: { in: [...excepted.keys()] } };
    // Stale is any stored status past its limit: it never reads as passing (or as anything it said).
    if (status === 'stale') return { NOT: this.freshWhere(now) };
    return { AND: [{ status }, this.freshWhere(now)] };
  }

  private findingsWhere(s: ScopeOut, q: FindingsQuery, now: number, excepted: ReadonlyMap<string, HeldException>, withStatus = true): Prisma.EndpointSecurityFindingWhereInput {
    return {
      AND: [
        { endpoint: s.where },
        ...(q.severity ? [{ severity: q.severity }] : []),
        ...(q.category ? [{ category: q.category }] : []),
        ...(q.controlId ? [{ controlId: q.controlId }] : []),
        ...(withStatus ? [this.statusWhere(q.status, now, excepted)] : []),
      ],
    };
  }

  /**
   * The current failures in this view that an exception holds on (0.124),
   * decided by exceptions.ts through SecurityExceptionsService.holdingFor:
   * first narrowed in the database to failures whose control and
   * fingerprint an open exception names, then decided one by one (scope,
   * group membership, expiry).
   */
  private async excepted(s: ScopeOut, q: FindingsQuery, now: number): Promise<Map<string, HeldException>> {
    const pairs = await this.exceptions.openPairs(s.auditCustomerId ? [s.auditCustomerId] : null, now);
    if (!pairs.length) return new Map();
    const rows = await this.prisma.endpointSecurityFinding.findMany({
      where: { AND: [this.findingsWhere(s, q, now, new Map(), false), { status: 'fail' }, this.freshWhere(now), { OR: pairs }] },
      select: { id: true, endpointId: true, customerId: true, controlId: true, status: true, fingerprint: true },
      take: EXCEPTED_SCAN_MAX,
    });
    return this.exceptions.holdingFor(rows, now);
  }

  private findingSelect = {
    id: true, controlId: true, category: true, severity: true, status: true, evidence: true, managedBy: true, checkedAt: true, statusSince: true, authority: true, authorityCheckedAt: true,
    // 0.180 (§170): read only to say whether an administrator count is partial (partialNote); never in a view or an export.
    basis: true,
    endpoint: { select: { id: true, name: true, hostname: true, platform: true, customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } } } },
  } satisfies Prisma.EndpointSecurityFindingSelect;

  private findingView(r: Prisma.EndpointSecurityFindingGetPayload<{ select: SecurityComplianceService['findingSelect'] }>, now: number, excepted: ReadonlyMap<string, HeldException>, configurable?: ReadonlySet<string>, widenable?: ReadonlySet<string>, signals?: ReadonlyMap<string, Signals>) {
    const c = controlById(r.controlId);
    const stale = c ? isStale(c, r.checkedAt, now) : true;
    return {
      id: r.id,
      controlId: r.controlId,
      title: c?.title ?? r.controlId,
      category: r.category,
      severity: r.severity,
      critical: c?.critical ?? false,
      // Stale reads as unknown, never as what it said (effectiveStatus, §114).
      status: c ? effectiveStatus(c, r.status, r.checkedAt, now) : 'unknown',
      stored: r.status,
      stale,
      evidence: r.evidence,
      managedBy: r.managedBy,
      // 0.170 (§160): when it stops counting, who manages the setting (stale or unread is unknown, never none, as on the device's tab), when that was read,
      // the antivirus product it reads and a partial count, each in words in the console.
      staleAt: c ? new Date(r.checkedAt.getTime() + c.freshnessMs).toISOString() : null,
      authority: c ? withSignals(effectiveAuthority(c, r.authority, r.authorityCheckedAt, now), signals?.get(r.endpoint.id) ?? NO_SIGNALS) : 'unknown',
      authorityCheckedAt: r.authorityCheckedAt ? r.authorityCheckedAt.toISOString() : null,
      provider: c?.provider ? ANTIVIRUS_PROVIDERS[c.provider] : null,
      partial: c ? partialNote(c, r.basis) : null,
      // 0.124: the exception that holds (its real status is kept above), whether one could be granted, and by this person.
      exception: excepted.get(r.id) ?? null,
      exceptable: notExceptableWhy(r.controlId) === null,
      canExcept: !!configurable?.has(r.endpoint.id) && notExceptableWhy(r.controlId) === null,
      canWiden: !!configurable?.has(r.endpoint.id) && !!r.endpoint.customer && !!widenable?.has(r.endpoint.customer.id),
      checkedAt: r.checkedAt.toISOString(),
      statusSince: r.statusSince.toISOString(),
      device: { id: r.endpoint.id, name: deviceName(r.endpoint) },
      customer: r.endpoint.customer,
      site: r.endpoint.site,
    };
  }

  /** One page of findings across the visible computers, with counts per status filter. */
  async findings(actor: ActorContext, q: FindingsQuery) {
    const s = await this.scope(actor, q);
    const now = Date.now();
    const excepted = await this.excepted(s, q, now);
    const where = this.findingsWhere(s, q, now, excepted);
    const base = this.findingsWhere(s, q, now, excepted, false);
    const [total, rows, ...counts] = await Promise.all([
      this.prisma.endpointSecurityFinding.count({ where }),
      this.prisma.endpointSecurityFinding.findMany({
        where, select: this.findingSelect, skip: (q.page - 1) * q.pageSize, take: q.pageSize,
        orderBy: [{ status: 'asc' }, { severity: 'asc' }, { controlId: 'asc' }, { endpointId: 'asc' }],
      }),
      ...FINDING_FILTERS.map((f) => this.prisma.endpointSecurityFinding.count({ where: { AND: [base, this.statusWhere(f, now, excepted)] } })),
    ]);
    const configurable = await this.exceptions.configurable(actor, rows.map((r) => r.endpoint.id));
    const widenable = new Set(rows.map((r) => r.endpoint.customer?.id).filter((c): c is string => !!c && this.exceptions.mayWiden(actor, c)));
    // 0.170 (§160): an MDM or ConfigMgr on a device makes an unlisted setting's authority unknown, never none (as on the device's tab).
    const signals = await readManagementSignals(this.prisma, [...new Set(rows.map((r) => r.endpoint.id))], now);
    return {
      level: s.level, tenant: s.tenant, customer: s.customer, site: s.site,
      page: q.page, pageSize: q.pageSize, total,
      counts: Object.fromEntries(FINDING_FILTERS.map((f, i) => [f, counts[i]])) as Record<FindingFilter, number>,
      canConfigure: configurable.size > 0,
      findings: rows.map((r) => this.findingView(r, now, excepted, configurable, widenable, signals)),
      facets: {
        controls: CONTROLS.map((c) => ({ id: c.id, title: c.title, category: c.category })),
        severities: SEVERITIES, categories: CATEGORIES, statuses: FINDING_FILTERS,
      },
      statement: STATEMENT,
    };
  }

  // ── Exports (JSON and CSV), audited ─────────────────────────────────────────

  /**
   * The findings list or the device score list, every row (refused above
   * EXPORT_MAX_ROWS, never truncated), formula cells neutralised, audited as
   * REPORT_EXPORTED with logOrFail before it leaves. The audit meta carries
   * ids, closed-list filter values and counts only: never a device name,
   * evidence or a score.
   *
   * 0.135 (sec.reports-scheduled-exports, §127): a report schedule attaches
   * this same export, evaluated as its owner rebuilt from the database; `via`
   * names the schedule and its recipient count in the audit meta. Above the
   * cap a scheduled export is refused exactly as a download is, before
   * anything is audited or sent.
   */
  async export(actor: ActorContext, report: SecurityReport, q: FindingsQuery, format: ExportFormat, via?: { scheduleId: string; recipients: number }): Promise<{ filename: string; body: string; contentType: string; rows: number }> {
    const s = await this.scope(actor, q);
    const now = Date.now();
    let header: string[];
    let lines: unknown[][];
    let records: unknown[];
    if (report === 'security-findings') {
      const excepted = await this.excepted(s, q, now);
      const where = this.findingsWhere(s, q, now, excepted);
      const n = await this.prisma.endpointSecurityFinding.count({ where });
      if (n > EXPORT_MAX_ROWS) throw this.tooLarge();
      const raw = await this.prisma.endpointSecurityFinding.findMany({
        where, select: this.findingSelect, orderBy: [{ status: 'asc' }, { severity: 'asc' }, { controlId: 'asc' }, { endpointId: 'asc' }],
      });
      const signals = await readManagementSignals(this.prisma, [...new Set(raw.map((r) => r.endpoint.id))], now);
      const rows = raw.map((r) => this.findingView(r, now, excepted, undefined, undefined, signals));
      records = rows;
      header = ['Customer', 'Site', 'Device', 'Control', 'Control id', 'Category', 'Severity', 'Critical control', 'Status', 'Stored status', 'Stale', 'Excepted until (UTC)', 'Evidence', 'Checked (UTC)', 'Status since (UTC)', 'Set by'];
      lines = rows.map((r) => [
        r.customer?.name ?? '', r.site?.name ?? '', r.device.name, r.title, r.controlId, r.category, r.severity, r.critical ? 'yes' : 'no',
        r.status, r.stored, r.stale ? 'yes' : 'no', r.exception?.expiresAt ?? '', r.evidence, r.checkedAt, r.statusSince, r.managedBy ?? '',
      ]);
    } else {
      const n = await this.prisma.endpoint.count({ where: s.where });
      if (n > EXPORT_MAX_ROWS) throw this.tooLarge();
      const rows = await this.devicePage(s, 0, n, utcDay(now));
      records = rows;
      header = ['Customer', 'Site', 'Device', 'Platform', 'Security posture', 'Posture state', 'Posture coverage', 'Posture confidence', 'Excepted controls', 'Device health', 'Health state', 'Health coverage', 'Health confidence', 'Snapshot day (UTC)', 'Computed (UTC)'];
      lines = rows.map((r) => [
        r.customer?.name ?? '', r.site?.name ?? '', r.device.name, r.platform ?? '',
        r.posture.score ?? '', r.posture.stateLabel, r.posture.coverage ?? '', r.posture.confidence ?? '', r.posture.excepted,
        r.health.score ?? '', r.health.stateLabel, r.health.coverage ?? '', r.health.confidence ?? '',
        r.snapshotDay ?? '', r.computedAt ?? '',
      ]);
    }
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: s.auditCustomerId ?? undefined,
      resource: 'report', resourceId: report,
      meta: {
        report, format, rows: lines.length,
        filters: {
          tenantId: q.tenantId ?? null, customerId: q.customerId, siteId: q.siteId,
          ...(report === 'security-findings' ? { status: q.status, severity: q.severity, category: q.category, controlId: q.controlId } : {}),
        },
        viaTechnicianAssignment: !!actor.technician,
        ...(via ? { via: 'schedule', scheduleId: via.scheduleId, recipients: via.recipients } : {}),
      },
    });
    const stamp = new Date(now).toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (format === 'json') {
      const body = JSON.stringify({
        report, generatedAt: new Date(now).toISOString(), statement: STATEMENT,
        scope: { level: s.level, tenant: s.tenant, customer: s.customer, site: s.site },
        filters: report === 'security-findings' ? { status: q.status, severity: q.severity, category: q.category, controlId: q.controlId } : {},
        rows: records,
      }, null, 2);
      return { filename: `${report}-${stamp}.json`, body, contentType: 'application/json; charset=utf-8', rows: lines.length };
    }
    const body = [header, ...lines].map((cells) => cells.map(csvCell).join(','));
    return { filename: `${report}-${stamp}.csv`, body: '﻿' + body.join('\r\n') + '\r\n', contentType: 'text/csv; charset=utf-8', rows: lines.length };
  }

  // ── The PDF report's figures (0.131, sec.reports) ─────────────────────────

  /**
   * Everything the PDF report prints for one level, read in scope() like
   * every other read here: the two roll-ups and their children, the
   * findings counted by status (stale and unknown on their own, never as
   * pass), the current failures per control (with how many an exception
   * holds on) and every device with its latest scores and its number of
   * current failures. Refused above PDF_MAX_DEVICES devices, never cut.
   * It writes nothing; SecurityReportsService renders and audits.
   */
  async reportData(actor: ActorContext, q: CenterQuery) {
    // 0.146 (sec.rollup-tenant-views): a report is per organisation, tenant, customer or site; a scheduled one names no tenant.
    const s = await this.scope(actor, q);
    const now = Date.now();
    const today = utcDay(now);
    const n = await this.prisma.endpoint.count({ where: s.where });
    if (n > PDF_MAX_DEVICES) {
      throw new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This report would list more than ${PDF_MAX_DEVICES} devices. Pick a customer or site and try again.` });
    }
    const fq: FindingsQuery = { ...q, status: null, severity: null, category: null, controlId: null, page: 1, pageSize: PAGE_SIZE };
    const [devices, rows, excepted] = await Promise.all([this.deviceFacts(s.where, today), this.devicePage(s, 0, n, today), this.excepted(s, fq, now)]);
    const children = s.level === 'site' ? [] : await this.childrenOf(devices, today, s.level === 'customer' ? 'site' : 'customer');
    const base = this.findingsWhere(s, fq, now, excepted, false);
    const counts = await Promise.all(FINDING_FILTERS.map((f) => this.prisma.endpointSecurityFinding.count({ where: { AND: [base, this.statusWhere(f, now, excepted)] } })));
    const fails = await this.prisma.endpointSecurityFinding.findMany({
      where: { AND: [base, this.statusWhere('fail', now, excepted)] },
      select: { id: true, controlId: true, endpointId: true },
    });
    const byControl = new Map<string, { devices: Set<string>; excepted: number }>();
    const byDevice = new Map<string, number>();
    for (const f of fails) {
      const x = byControl.get(f.controlId) ?? { devices: new Set<string>(), excepted: 0 };
      x.devices.add(f.endpointId);
      if (excepted.has(f.id)) x.excepted++;
      byControl.set(f.controlId, x);
      byDevice.set(f.endpointId, (byDevice.get(f.endpointId) ?? 0) + 1);
    }
    const sevRank = (sv: string) => SEVERITIES.indexOf(sv as (typeof SEVERITIES)[number]);
    const failingControls = [...byControl.entries()].map(([id, x]) => {
      const c = controlById(id);
      return { controlId: id, title: c ? labelledTitle(c) : id, severity: c?.severity ?? 'low', critical: c?.critical ?? false, devices: x.devices.size, excepted: x.excepted };
    }).sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || b.devices - a.devices || a.title.localeCompare(b.title));
    return {
      version: { scores: SCORES_VERSION, rollups: ROLLUPS_VERSION },
      generatedAt: now,
      level: s.level, tenant: s.tenant, customer: s.customer, site: s.site, auditCustomerId: s.auditCustomerId,
      posture: this.rollupView(rollup(devices.map((d) => d.posture), today)),
      health: this.rollupView(rollup(devices.map((d) => d.health), today)),
      children,
      counts: Object.fromEntries(FINDING_FILTERS.map((f, i) => [f, counts[i]])) as Record<FindingFilter, number>,
      failingControls,
      devices: rows.map((r) => ({ ...r, failing: byDevice.get(r.device.id) ?? 0 })),
      statement: STATEMENT,
    };
  }

  private tooLarge() {
    return new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This export has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or filter and export again.` });
  }
}
