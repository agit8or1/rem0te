import { BadRequestException, Injectable } from '@nestjs/common';
import { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
import { kindApplies, type RuleLike } from '../monitoring/engine';
import { GroupMembershipService } from '../group-policy/membership.service';
import { UpdateTrustService } from '../update-trust/update-trust.service';
import { STALE_AFTER_MS } from '../patching/summary';
import { tallyCounts, PATCH_COMPLIANCE_DEFINITION, type DeviceCompliance } from '../patching/compliance';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { reportCoverage, retentionConfig } from '../retention/retention-policy';
import { SOFTWARE_INSTALL, SOFTWARE_UNINSTALL } from '../actions/catalog';
import {
  daysLeft, supportInfo, warrantyGap, warrantyState, WARRANTY_GAP_LABEL, WARRANTY_GAPS, WARRANTY_SOURCE_LABEL, WARRANTY_STATE_LABEL, type WarrantyGapReason, type WarrantyState,
} from '../warranty/vendors';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { SERVICES_WITHHELD, seesWholeCustomer, visibleServicesRow } from './services-visibility';
import { inventoriesOf, withBusinessAndSite, withDevice } from '../common/related';
import {
  agentCoverageFigures, alertFrequencyFigures, type AlertFigures, servicesRollup, type AgentListKey, healthCounts, healthDrillIds, healthFacts, offlineAlertsByDevice, openAlertCounts, patchDevices, patchGroups, type OpenAlertScope,
  HEALTH_REASON_LEVEL, HEALTH_REASON_ORDER, type HealthFactRow, type PatchDeviceRow,
} from './fleet-sql';
import { endpointHealth, HEALTH_DEFINITION, HEALTH_STATES, LOW_DISK_PERCENT, type HealthState } from './endpoint-health';
import { DRILL_PERIOD_DAYS, drillDaysDefault, drillDaysFor, drillFamily, type Drill } from './drilldowns';
import { EVIDENCE_STALE_DAYS, complianceOf, evidenceFor, programsOf, tallyCompliance, type ComplianceState } from '../software/definition';

/**
 * Reports (0.32): patch compliance, agent coverage, alert frequency and
 * offline time — each computed only from what the database really stores.
 *
 * Scoping is the dashboard's and the device list's, called rather than
 * copied:
 *   devices  `acl.endpointVisibilityWhere` AND-ed with the filters (never
 *            spread beside another OR — that is how 0.31's first fix leaked),
 *            ACTIVE computers only, as the dashboard counts them;
 *   alerts   `MonitoringAdminService.alertWhere` (the alerts list's own rule,
 *            which throws without monitoring:alerts) AND-ed with the same
 *            endpoint visibility, so a technician's report never names a
 *            computer their computers:view grants do not.
 * A business the caller cannot address is a 403 (resolveScope), not an empty
 * report. Each report needs the capability of the data it summarises:
 * computers:view for patch compliance and agent coverage, monitoring:alerts
 * for alert frequency and offline time.
 *
 * Offline time is derived from OFFLINE monitor alerts: `Endpoint.isOnline` is
 * a flag the staleness sweep overwrites and keeps no history, so it cannot be
 * a time series. An OFFLINE alert records the last heartbeat before the
 * silence (`detail.lastSeenAt`), when the monitor noticed, and when it cleared
 * because the computer reconnected. That is a recorded episode, and only
 * computers with an enabled OFFLINE monitor have them. No availability
 * percentage is given: which computers were monitored, and when, is not
 * recorded (MonitorRule keeps no history), so the denominator is unknown.
 *
 * Software compliance (0.34) is computed per software catalog entry from
 * what is stored about each visible Windows computer: the inventory's
 * software list (for a display-name rule) and the detection each software
 * job's agent reported (for any rule, same package and same rule only). The
 * newest evidence decides; none, or none in 14 days, is "unknown".
 *
 * Exports are the device list's: the same row cap (refused, never truncated),
 * the same formula-cell neutralisation, and an audit row (REPORT_EXPORTED)
 * written with logOrFail before the file leaves.
 */

export const REPORT_KEYS = ['patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time', 'software-compliance', 'warranty', 'endpoint-health'] as const;
export type ReportKey = (typeof REPORT_KEYS)[number];

export const PERIOD_DAYS = [1, 7, 30, 90, 365] as const;
export const SILENT_DAYS = [1, 3, 7, 14, 30, 90] as const;
/** Rows a page shows in any one list; the export carries all of them. */
export const PAGE_LIST_MAX = 200;
/** Alerts read for one report. Beyond it the caller is asked for a shorter period, never given a partial count. */
export const ALERT_ROWS_MAX = 50_000;

export interface ReportQuery {
  businessId?: string;
  siteId?: string;
  days: number;
  silentDays: number;
}

const str = (v: unknown, max = 64): string | undefined => {
  if (typeof v !== 'string') return undefined;
  const t = v.trim();
  return t ? t.slice(0, max) : undefined;
};
function intOf(v: unknown, allowed: readonly number[], fallback: number, name: string): number {
  const s = str(v, 6);
  if (s === undefined) return fallback;
  const n = Number(s);
  if (!allowed.includes(n)) throw new BadRequestException(`${name} must be one of: ${allowed.join(', ')}`);
  return n;
}

/** Parse and bound the query string. Unknown values are a 400, never widened into a default. */
export function parseReportQuery(q: Record<string, unknown>): ReportQuery {
  const siteId = str(q.siteId);
  if (siteId !== undefined && !/^[A-Za-z0-9_-]{1,64}$/.test(siteId)) throw new BadRequestException('siteId is not an id');
  return {
    businessId: str(q.businessId),
    siteId,
    days: intOf(q.days, PERIOD_DAYS, 30, 'days'),
    silentDays: intOf(q.silentDays, SILENT_DAYS, 7, 'silentDays'),
  };
}

/** The one refusal of an export over EXPORT_MAX_ROWS, whether counted before the read (0.179) or after it. */
const exportTooLarge = () => new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This report has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or shorter period and export again.` });
const alertsTooLarge = () => new BadRequestException({ code: 'REPORT_TOO_LARGE', message: `More than ${ALERT_ROWS_MAX} alerts were raised in this period. Choose a shorter period or one customer.` });
const offlineTooLarge = () => new BadRequestException({ code: 'REPORT_TOO_LARGE', message: `More than ${ALERT_ROWS_MAX} offline alerts fall in this period. Choose a shorter period or one customer.` });
/** The exports with exactly one row per visible device (devicesWhere): their size is that count. */
const ONE_ROW_PER_DEVICE: ReadonlySet<ReportKey> = new Set<ReportKey>(['patch-compliance', 'agent-coverage', 'warranty', 'endpoint-health']);

type Ref = { id: string; name: string };
const iso = (d: Date | null | undefined) => (d ? d.toISOString() : null);
const label = (e: { name: string; hostname: string | null }) => e.hostname || e.name;
const minutes = (ms: number) => Math.round(ms / 6_000) / 10;
const median = (xs: number[]) => {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
};
const byName = <T extends { name: string }>(a: T | null, b: T | null) => (a?.name ?? '\uffff').localeCompare(b?.name ?? '\uffff');
const agentType = (e: { updateChannel: string | null; agentVersion: string | null }) =>
  e.updateChannel === 'signed' ? 'signed' : e.agentVersion ? 'standard' : 'none';
const isWindows = (p: string | null | undefined) => !!p && /windows/i.test(p);
const RANK: Record<DeviceCompliance['state'], number> = { needs_updates: 0, stale_scan: 1, no_scan: 2, up_to_date: 3 };

// ── 0.182 (rep.drilldowns-health, §172): the computers behind each figure ──

type AlertDrill = 'alerts.raised' | 'alerts.critical' | 'alerts.warning' | 'alerts.info' | 'alerts.open';
type OfflineDrill = 'offline.recorded' | 'offline.still_offline' | 'offline.monitored' | 'offline.not_monitored';
type SoftwareDrill = 'software.compliant' | 'software.outdated' | 'software.missing' | 'software.unknown';
const setOf = (ids: (string | null | undefined)[]) => new Set(ids.filter((x): x is string => !!x));

/** The computers the alert frequency report's alerts were raised on, by its own figures' rules (summarise). A site-wide alert names none. */
function alertSets(rows: { endpointId: string | null; severity: string; state: string }[]): Record<AlertDrill, Set<string>> {
  return {
    'alerts.raised': setOf(rows.map((r) => r.endpointId)),
    'alerts.critical': setOf(rows.filter((r) => r.severity === 'CRITICAL').map((r) => r.endpointId)),
    'alerts.warning': setOf(rows.filter((r) => r.severity === 'WARNING').map((r) => r.endpointId)),
    'alerts.info': setOf(rows.filter((r) => r.severity === 'INFO').map((r) => r.endpointId)),
    'alerts.open': setOf(rows.filter((r) => r.state !== 'RESOLVED').map((r) => r.endpointId)),
  };
}

/** The offline time report's computers: an episode in the period, still offline, and covered by an Offline monitor now or not. */
function offlineSets(computers: { device: { id: string }; stillOffline: boolean }[], cov: { ids: string[]; not: { device: { id: string } }[] }): Record<OfflineDrill, Set<string>> {
  const not = setOf(cov.not.map((c) => c.device.id));
  return {
    'offline.recorded': setOf(computers.map((c) => c.device.id)),
    'offline.still_offline': setOf(computers.filter((c) => c.stillOffline).map((c) => c.device.id)),
    'offline.monitored': setOf(cov.ids.filter((id) => !not.has(id))),
    'offline.not_monitored': not,
  };
}

/** The software compliance report's computers with an entry (one, or any) in each state. */
function softwareSets(rows: { entry: { id: string }; device: { id: string }; state: ComplianceState }[], entryId: string | null): Record<SoftwareDrill, Set<string>> {
  const of = (st: ComplianceState) => setOf(rows.filter((r) => r.state === st && (entryId === null || r.entry.id === entryId)).map((r) => r.device.id));
  return { 'software.compliant': of('compliant'), 'software.outdated': of('outdated'), 'software.missing': of('missing'), 'software.unknown': of('unknown') };
}

/** The alert frequency report's definitions, one copy for both of its readers. */
const ALERT_FREQUENCY_DEFINITIONS = Object.freeze({
  raised: 'An alert counts in the period it was first raised. A repeat of the same open problem is one alert (its occurrences are counted on the alert, not here). A site outage and each computer\'s offline alert grouped under it are each counted.',
  resolve: 'Time to resolve is from when the alert was first raised to when it was resolved — by the monitor reading normal again, or by a person. Alerts still open are not in it.',
});

const counted = <K extends string>(sets: Record<K, Set<string>>): Record<K, number> =>
  Object.fromEntries(Object.entries<Set<string>>(sets).map(([k, v]) => [k, v.size])) as Record<K, number>;

@Injectable()
export class ReportsService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly monitoring: MonitoringAdminService,
    private readonly groups: GroupMembershipService,
    private readonly updateTrust: UpdateTrustService,
  ) {}

  // ── Scope ─────────────────────────────────────────────────────────────────

  /** The caller's visible ACTIVE computers, narrowed by site. Every device report starts here. */
  private devicesWhere(actor: ActorContext, q: Pick<ReportQuery, 'businessId' | 'siteId'>): Prisma.EndpointWhereInput {
    this.acl.assertCapability(actor, CAP.COMPUTERS_VIEW);
    const and: Prisma.EndpointWhereInput[] = [this.acl.endpointVisibilityWhere(actor, q.businessId), { status: 'ACTIVE' }];
    if (q.siteId) and.push({ siteId: q.siteId });
    return { AND: and };
  }

  /** The caller's visible alerts, narrowed by site. Every alert report starts here. */
  private alertsWhere(actor: ActorContext, q: Pick<ReportQuery, 'businessId' | 'siteId'>): Prisma.MonitorAlertWhereInput {
    // alertWhere throws Forbidden without monitoring:alerts, and 403s a foreign business.
    const and: Prisma.MonitorAlertWhereInput[] = [
      this.monitoring.alertWhere(actor, q.businessId),
      // A site-wide alert (site outage) has no computer; every other one must be on a computer this caller can see.
      // `is`, not a bare relation filter: for a caller who sees every computer
      // the visibility filter is {}, and Prisma 5 reads `{ endpoint: {} }`
      // inside an OR as matching nothing — so a Platform Admin's alert and
      // offline reports silently held only site-wide alerts (found 0.34).
      { OR: [{ endpointId: null }, { endpoint: { is: this.acl.endpointVisibilityWhere(actor, q.businessId) } }] },
    ];
    if (q.siteId) and.push({ siteId: q.siteId });
    return { AND: and };
  }

  /**
   * 0.284 (§291, rep.period-summary): the alert reports' own scope and the
   * Offline monitor coverage, for one customer, read by PeriodSummaryService
   * through these two doors rather than a copy that could drift.
   * alertsWhere throws Forbidden without monitoring:alerts, as it does here.
   */
  periodAlertsWhere(actor: ActorContext, businessId: string): Prisma.MonitorAlertWhereInput {
    return this.alertsWhere(actor, { businessId });
  }
  periodOfflineCoverage(actor: ActorContext, businessId: string) {
    return this.offlineCoverage(actor, { businessId, days: 30, silentDays: 7 });
  }

  /** Businesses and sites the filter menus offer — from the same scoped source as the report. */
  private async facets(actor: ActorContext, source: 'devices' | 'alerts') {
    const pairs: { customerId: string | null; siteId: string | null }[] = source === 'devices'
      ? await this.prisma.endpoint.groupBy({ by: ['customerId', 'siteId'] as const, where: this.devicesWhere(actor, {}), _count: { _all: true } }).then((g) => g.map(({ customerId, siteId }) => ({ customerId, siteId })))
      : await this.prisma.monitorAlert.groupBy({ by: ['customerId', 'siteId'] as const, where: this.alertsWhere(actor, {}), _count: { _all: true } }).then((g) => g.map(({ customerId, siteId }) => ({ customerId, siteId })));
    const bIds = [...new Set(pairs.map((g) => g.customerId).filter((x): x is string => !!x))];
    const sIds = [...new Set(pairs.map((g) => g.siteId).filter((x): x is string => !!x))];
    const [bs, ss] = await Promise.all([
      bIds.length ? this.prisma.customer.findMany({ where: { id: { in: bIds } }, select: { id: true, name: true } }) : [],
      sIds.length ? this.prisma.site.findMany({ where: { id: { in: sIds } }, select: { id: true, name: true, customerId: true } }) : [],
    ]);
    return {
      businesses: (bs as Ref[]).sort((a, b) => a.name.localeCompare(b.name)),
      sites: (ss as (Ref & { customerId: string })[]).map((s) => ({ id: s.id, name: s.name, businessId: s.customerId })).sort((a, b) => a.name.localeCompare(b.name)),
    };
  }

  private readonly alertRetentionDays = retentionConfig(process.env).alertDays;

  private head(actor: ActorContext, q: ReportQuery, now: Date) {
    const scope = this.acl.resolveScope(actor, q.businessId);
    return { generatedAt: now.toISOString(), scope: scope ? 'business' : 'platform', businessId: scope, siteId: q.siteId ?? null };
  }

  // ── Patch compliance ──────────────────────────────────────────────────────

  /**
   * 0.108 (UX P1-16): business, site and the given inventory columns for a
   * device read, by id once the scoped `where` has chosen the rows
   * (common/related.ts). The shape is what a nested select returned.
   */
  private async related<R extends { id: string; customerId: string | null; siteId: string | null }, S extends Prisma.EndpointInventorySelect>(rows: R[], inventory: S) {
    const [named, inv] = await Promise.all([withBusinessAndSite(this.prisma, rows), inventoriesOf(this.prisma, rows.map((r) => r.id), inventory)]);
    return named.map((r) => ({ ...r, inventory: inv.get(r.id) ?? null }));
  }

  /**
   * 0.150 (ux.large-fleet-aggregates, §142): the ids the caller may see, through
   * the reports' own scoped where (devicesWhere: endpointVisibilityWhere AND
   * ACTIVE AND the site). Only ids leave this read; fleet-sql.ts classifies and
   * counts those computers in the database, one bound array, and never widens it.
   */
  private async visibleIds(actor: ActorContext, q: Pick<ReportQuery, 'businessId' | 'siteId'>): Promise<string[]> {
    return (await this.prisma.endpoint.findMany({ where: this.devicesWhere(actor, q), select: { id: true } })).map((e) => e.id);
  }

  /** A patch row as the report and the export show it: names by id, the classification from SQL (fleet-sql.ts). */
  private async patchRowsOf(list: PatchDeviceRow[]) {
    const named = await withBusinessAndSite(this.prisma, list);
    return named.map((e) => ({
      device: { id: e.id, name: label(e) }, business: e.customer as Ref | null, site: e.site as Ref | null,
      platform: e.platform, windows: isWindows(e.platform), isOnline: e.isOnline, lastSeenAt: e.lastSeenAt,
      c: { state: e.state, source: e.source, freshness: e.freshness, scanAt: e.scanAt, pendingCount: e.pendingCount, rebootRequired: e.rebootRequired } as DeviceCompliance,
    }));
  }

  /** Every visible computer's patch row (the export), classified in the database: none of the inventory JSON is read. */
  private async patchRows(actor: ActorContext, q: ReportQuery, now: Date) {
    const ids = await this.visibleIds(actor, q);
    return this.patchRowsOf(await patchDevices(this.prisma, ids, now, 'all'));
  }

  /**
   * 0.150: counted in the database (fleet-sql.ts patchGroups, per customer and
   * site), added up here by customer and in total; the list reads only the
   * computers that are not up to date, a few columns each. The figures are the
   * in-memory report's, field by field (e2e-fleet-aggregates.mjs).
   */
  async patchCompliance(actor: ActorContext, q: ReportQuery) {
    const now = new Date();
    const head = this.head(actor, q, now);
    const [ids, facets] = await Promise.all([this.visibleIds(actor, q), this.facets(actor, 'devices')]);
    const [groups, behind] = await Promise.all([patchGroups(this.prisma, ids, now), patchDevices(this.prisma, ids, now, 'not_up_to_date')]);
    const named = await withBusinessAndSite(this.prisma, groups);
    type G = (typeof named)[number];
    const summarise = (list: G[]) => {
      const t = { total: 0, fresh: 0, upToDate: 0, needsUpdates: 0, stale: 0, noScan: 0 };
      let noScanNotWindows = 0, restartPending = 0, pendingUpdates = 0;
      for (const g of list) {
        t.total += g.total; t.fresh += g.fresh; t.upToDate += g.upToDate; t.needsUpdates += g.needsUpdates; t.stale += g.stale; t.noScan += g.noScan;
        noScanNotWindows += g.noScanNotWindows; restartPending += g.restartPending; pendingUpdates += g.pendingUpdates;
      }
      return { ...tallyCounts(t), noScanNotWindows, restartPending, pendingUpdates };
    };
    const group = <M extends object>(key: (g: G) => string, make: (g: G) => M) => {
      const m = new Map<string, G[]>();
      for (const g of named) { const k = key(g); const l = m.get(k) ?? []; l.push(g); m.set(k, l); }
      return [...m.values()].map((l) => ({ ...make(l[0]), ...summarise(l) }));
    };
    const byBusiness = group((g) => g.customer?.id ?? '', (g) => ({ business: g.customer as Ref | null }))
      .sort((a, b) => byName(a.business, b.business));
    const bySite = group((g) => `${g.customer?.id ?? ''}|${g.site?.id ?? ''}`, (g) => ({ business: g.customer as Ref | null, site: g.site as Ref | null }))
      .sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site));
    const attention = behind
      .sort((a, b) => RANK[a.state] - RANK[b.state] || b.pendingCount - a.pendingCount || label(a).localeCompare(label(b)));
    const oldest = groups.reduce<number | null>((m, g) => (g.oldestScanMs === null ? m : m === null ? g.oldestScanMs : Math.min(m, g.oldestScanMs)), null);
    const newest = groups.reduce<number | null>((m, g) => (g.newestScanMs === null ? m : m === null ? g.newestScanMs : Math.max(m, g.newestScanMs)), null);
    return {
      ...head,
      definition: PATCH_COMPLIANCE_DEFINITION,
      staleAfterHours: STALE_AFTER_MS / 3_600_000,
      totals: summarise(named),
      oldestScanAt: oldest === null ? null : new Date(oldest).toISOString(), newestScanAt: newest === null ? null : new Date(newest).toISOString(),
      byBusiness, bySite,
      devices: (await this.patchRowsOf(attention.slice(0, PAGE_LIST_MAX))).map((r) => this.patchView(r)),
      devicesTotal: attention.length,
      facets,
    };
  }

  private patchView(r: Awaited<ReturnType<ReportsService['patchRows']>>[number]) {
    return {
      device: r.device, business: r.business, site: r.site, platform: r.platform, windows: r.windows,
      state: r.c.state, source: r.c.source, scanAt: iso(r.c.scanAt), pendingCount: r.c.freshness === 'none' ? null : r.c.pendingCount,
      rebootRequired: r.c.rebootRequired, isOnline: r.isOnline, lastSeenAt: iso(r.lastSeenAt),
    };
  }

  // ── Endpoint health (0.106, UX P1-15) ─────────────────────────────────────

  /**
   * One row per visible device, judged by `endpoint-health.ts` from what is
   * stored: the heartbeat, the agent, the patch state (the patch report's own
   * classification), the system disk, and open alerts. Alerts are read only
   * with monitoring:alerts, through the alert reports' own `alertsWhere`;
   * without it the alert fact is missing, never zero.
   *
   * 0.150: the export's rows. The facts come from fleet-sql.ts (none of the
   * inventory JSON is read); the judgement is endpointHealth's.
   */
  private async healthRows(actor: ActorContext, q: ReportQuery, now: Date) {
    const { ids, alerts } = await this.healthInputs(actor, q);
    const counts = alerts ? await openAlertCounts(this.prisma, ids, alerts) : null;
    return this.judgeHealth(await healthFacts(this.prisma, ids, now), counts, q, now);
  }

  /**
   * The visible ids (devicesWhere), and the open-alert rule the database counts
   * under (null without monitoring:alerts: alerts hidden, never zero).
   *
   * 0.152 (ux.health-report-alert-counts, §144): the alerts are no longer read
   * here. `alertsWhere` is still called first, so a person who may not see
   * alerts is refused exactly as before; the count is then fleet-sql's, over
   * these ids, under alertWhere's own rule on the alert's columns
   * (MonitoringAdminService.alertScope) and the report's site.
   */
  private async healthInputs(actor: ActorContext, q: ReportQuery) {
    const ids = (await this.prisma.endpoint.findMany({ where: this.devicesWhere(actor, q), select: { id: true } })).map((e) => e.id);
    const seeAlerts = this.acl.can(actor, CAP.ALERTS_VIEW);
    let alerts: OpenAlertScope | null = null;
    if (seeAlerts) {
      this.alertsWhere(actor, q);
      const sc = this.monitoring.alertScope(actor, q.businessId);
      alerts = { customerId: sc.customerId, endpointIds: sc.endpointIds, siteId: q.siteId || null };
    }
    return { ids, alerts };
  }

  /** endpointHealth over the given computers' facts: the one rule, whatever counted them. */
  private async judgeHealth(eps: HealthFactRow[], alertCounts: Map<string, { critical: number; warning: number; info: number }> | null, q: ReportQuery, now: Date) {
    const named = await withBusinessAndSite(this.prisma, eps);
    return named.map((e) => {
      const diskFreePercent = e.diskTotalMb && e.diskFreeMb !== null && e.diskFreeMb !== undefined
        ? Math.round((1000 * e.diskFreeMb) / e.diskTotalMb) / 10 : null;
      const facts = {
        sinceSeenMs: e.lastSeenAt ? Math.max(0, now.getTime() - e.lastSeenAt.getTime()) : null,
        agent: agentType(e) as 'signed' | 'standard' | 'none',
        windows: isWindows(e.platform),
        patch: e.state, pendingCount: e.freshness === 'none' ? 0 : e.pendingCount, rebootRequired: e.rebootRequired,
        diskFreePercent,
        alerts: alertCounts ? alertCounts.get(e.id) ?? { critical: 0, warning: 0, info: 0 } : null,
      };
      return {
        device: { id: e.id, name: label(e) }, business: e.customer as Ref | null, site: e.site as Ref | null,
        platform: e.platform, lastSeenAt: e.lastSeenAt, facts,
        health: endpointHealth(facts, { reportingMs: HEARTBEAT_STALE_MS, silentDays: q.silentDays }),
      };
    });
  }

  /**
   * 0.150: the states and reasons are counted in the database (fleet-sql.ts
   * healthCounts, endpointHealth's reasons as SQL); the list reads the facts
   * of only the computers it shows and judges them with endpointHealth itself.
   */
  async endpointHealth(actor: ActorContext, q: ReportQuery) {
    const now = new Date();
    const head = this.head(actor, q, now);
    const [{ ids, alerts }, facets] = await Promise.all([this.healthInputs(actor, q), this.facets(actor, 'devices')]);
    const seeAlerts = alerts !== null;
    const counts = await healthCounts(this.prisma, ids, now, q.silentDays, alerts);
    const candidates = counts.candidates;
    const named = await withBusinessAndSite(this.prisma, counts.groups);
    type G = (typeof named)[number];
    const RANK_H: Record<HealthState, number> = { unhealthy: 0, attention: 1, unknown: 2, healthy: 3 };
    const summarise = (l: G[]) => {
      const t = { total: 0, unhealthy: 0, attention: 0, unknown: 0, healthy: 0 };
      for (const g of l) { t.total += g.total; t.unhealthy += g.unhealthy; t.attention += g.attention; t.unknown += g.unknown; t.healthy += g.healthy; }
      return { total: t.total, ...Object.fromEntries(HEALTH_STATES.map((s) => [s, t[s]])) as Record<HealthState, number> };
    };
    const sites = new Map<string, G[]>();
    for (const g of named) { const k = `${g.customer?.id ?? ''}|${g.site?.id ?? ''}`; const l = sites.get(k) ?? []; l.push(g); sites.set(k, l); }
    // Equal counts in endpointHealth's own order (HEALTH_REASON_ORDER), not in the order rows happened to be read.
    const reasons = HEALTH_REASON_ORDER.filter((c) => counts.reasons[c] > 0).map((c) => ({ code: c, level: HEALTH_REASON_LEVEL[c], count: counts.reasons[c] }));
    const shown = candidates
      .sort((a, b) => a.rank - b.rank || b.reasons - a.reasons || label(a).localeCompare(label(b)))
      .slice(0, PAGE_LIST_MAX);
    const [facts, shownAlerts] = await Promise.all([
      healthFacts(this.prisma, shown.map((c) => c.id), now),
      alerts ? openAlertCounts(this.prisma, shown.map((c) => c.id), alerts) : null,
    ]);
    const byId = new Map((await this.judgeHealth(facts, shownAlerts, q, now)).map((r) => [r.device.id, r]));
    return {
      ...head,
      silentDays: q.silentDays,
      definition: HEALTH_DEFINITION,
      lowDiskPercent: LOW_DISK_PERCENT,
      alertsVisible: seeAlerts,
      totals: summarise(named),
      reasons: reasons.sort((a, b) => RANK_H[a.level as HealthState] - RANK_H[b.level as HealthState] || b.count - a.count),
      bySite: [...sites.values()].map((l) => ({ business: l[0].customer as Ref | null, site: l[0].site as Ref | null, ...summarise(l) }))
        .sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site)),
      devices: shown.map((c) => byId.get(c.id)).filter((r): r is NonNullable<typeof r> => !!r).map((r) => this.healthView(r)),
      devicesTotal: candidates.length,
      facets,
    };
  }

  private healthView(r: Awaited<ReturnType<ReportsService['healthRows']>>[number]) {
    return {
      device: r.device, business: r.business, site: r.site, platform: r.platform, lastSeenAt: iso(r.lastSeenAt),
      state: r.health.state, reasons: r.health.reasons.map((x) => ({ code: x.code, level: x.level, text: x.text })),
      agent: r.facts.agent, patch: r.facts.windows ? r.facts.patch : null, diskFreePercent: r.facts.diskFreePercent, alerts: r.facts.alerts,
    };
  }

  // ── Agent coverage ────────────────────────────────────────────────────────

  /** The agent rows of every visible computer (the export), or of the given ones (the report's lists), inside devicesWhere either way. */
  private async agentRows(actor: ActorContext, q: ReportQuery, only?: string[]) {
    if (only && !only.length) return [];
    const eps = await this.prisma.endpoint.findMany({
      where: only ? { AND: [this.devicesWhere(actor, q), { id: { in: only } }] } : this.devicesWhere(actor, q),
      select: {
        id: true, name: true, hostname: true, platform: true, isOnline: true, lastSeenAt: true, createdAt: true,
        agentVersion: true, updateChannel: true, agentSha256: true, signedSeenAt: true,
        customerId: true, siteId: true,
      },
    }).then(async (r) => {
      // Whether a secret is bound — never the hash itself, which stays in this function.
      const [rows, nodes] = await Promise.all([
        this.related(r, { collectedAt: true }),
        r.length ? this.prisma.rustdeskNode.findMany({ where: { endpointId: { in: r.map((e) => e.id) } }, select: { endpointId: true, agentSecretHash: true } }) : [],
      ]);
      const byId = new Map(nodes.map((n) => [n.endpointId, n]));
      return rows.map((e) => ({ ...e, rustdeskNode: byId.get(e.id) ?? null }));
    });
    const served = this.updateTrust.servedAgent();
    return eps.map((e) => ({
      device: { id: e.id, name: label(e) }, business: e.customer as Ref | null, site: e.site as Ref | null,
      platform: e.platform, windows: isWindows(e.platform), isOnline: e.isOnline, lastSeenAt: e.lastSeenAt,
      // `version` is the recorded label; `versionView` is what the console shows (0.70.1).
      agent: { type: agentType(e), version: e.agentVersion, versionView: this.updateTrust.agentVersionOf(e, served) },
      secret: !e.rustdeskNode ? 'no_rustdesk_record' as const : e.rustdeskNode.agentSecretHash ? 'bound' as const : 'none' as const,
      inventoryAt: e.inventory?.collectedAt ?? null,
    }));
  }

  /**
   * 0.150: the totals, the sites and the versions are counted in the database
   * (fleet-sql.ts agentCoverageFigures since 0.179, each version group judged
   * once by agentVersionView); the three lists read only their own computers.
   */
  async agentCoverage(actor: ActorContext, q: ReportQuery) {
    const now = new Date();
    const head = this.head(actor, q, now);
    const [ids, facets] = await Promise.all([this.visibleIds(actor, q), this.facets(actor, 'devices')]);
    const silentBefore = now.getTime() - q.silentDays * 86_400_000;
    // 0.179 (perf.reports-large): one statement for every figure and list.
    const { groups, versions: vgroups, lists: keyLists } = await agentCoverageFigures(this.prisma, ids, now, silentBefore);
    // 0.286 (§293, rep.services-rollup): what each customer's visible computers are covered by.
    const services = await this.servicesView(actor, ids, now);
    const named = await withBusinessAndSite(this.prisma, groups);
    type G = (typeof named)[number];
    const summarise = (l: G[]) => {
      const t = { total: 0, signed: 0, standard: 0, none: 0, noDeviceSecret: 0, silent: 0, nonWindowsNoInventory: 0 };
      for (const g of l) for (const k of Object.keys(t) as (keyof typeof t)[]) t[k] += g[k];
      return t;
    };
    // 0.70.1: grouped by the version the console shows, so a signed fleet on
    // the published build is one row however many release labels it last
    // recorded; `recorded` lists those labels. 0.150: each group of what
    // agentVersionView reads is judged once, the sticky signed time reduced to
    // what the rule decides (inside SIGNED_STICKY_MS or not).
    const served = this.updateTrust.servedAgent();
    const versions = new Map<string, { type: string; version: string | null; current: boolean | null; recorded: string[]; count: number }>();
    for (const g of vgroups) {
      const view = this.updateTrust.agentVersionOf({
        updateChannel: g.updateChannel, agentVersion: g.agentVersion, agentSha256: g.agentSha256,
        signedSeenAt: g.signedSeen === 'recent' ? new Date() : g.signedSeen === 'old' ? new Date(0) : null,
      }, served);
      const shown = view.label;
      const k = `${g.type}|${shown ?? ''}|${view.current}`;
      const v = versions.get(k) ?? { type: g.type, version: shown, current: view.current, recorded: [], count: 0 };
      if (g.agentVersion && !v.recorded.includes(g.agentVersion)) v.recorded.push(g.agentVersion);
      v.count += g.count; versions.set(k, v);
    }
    for (const v of versions.values()) v.recorded.sort((a, b) => b.localeCompare(a, undefined, { numeric: true }));
    const TYPE_ORDER: Record<string, number> = { signed: 0, standard: 1, none: 2 };
    const sites = new Map<string, G[]>();
    for (const g of named) { const k = `${g.customer?.id ?? ''}|${g.site?.id ?? ''}`; const l = sites.get(k) ?? []; l.push(g); sites.set(k, l); }
    // 0.179 (perf.reports-large): each list is ordered by what it sorts on
    // (the name shown and the last heartbeat), which the figures' statement
    // returns, with the same comparators as before; only the rows a list
    // shows are then read whole. Until 0.179 every listed computer was read
    // whole first: all of them, at 25,000, when none has a device secret.
    type Key = { id: string; name: string; lastSeenAt: Date | null };
    const keys = (l: AgentListKey[]): Key[] => l.map((k) => ({ id: k.id, name: label(k), lastSeenAt: k.lastSeenAt }));
    const byLastSeen = (a: Key, b: Key) => (a.lastSeenAt?.getTime() ?? 0) - (b.lastSeenAt?.getTime() ?? 0) || a.name.localeCompare(b.name);
    const byDevice = (a: Key, b: Key) => a.name.localeCompare(b.name);
    const ordered = (l: AgentListKey[], order: (a: Key, b: Key) => number) => {
      const all = keys(l).sort(order);
      return { total: all.length, ids: all.slice(0, PAGE_LIST_MAX).map((k) => k.id) };
    };
    const lists = {
      noDeviceSecret: ordered(keyLists.no_device_secret, byDevice),
      silent: ordered(keyLists.silent, byLastSeen),
      nonWindowsNoInventory: ordered(keyLists.non_windows_no_inventory, byDevice),
    };
    const listed = await this.agentRows(actor, q, [...new Set([...lists.noDeviceSecret.ids, ...lists.silent.ids, ...lists.nonWindowsNoInventory.ids])]);
    type Row = (typeof listed)[number];
    const byId = new Map(listed.map((r) => [r.device.id, r]));
    const view = (r: Row) => ({
      device: r.device, business: r.business, site: r.site, platform: r.platform,
      agent: r.agent, secret: r.secret, lastSeenAt: iso(r.lastSeenAt), isOnline: r.isOnline, inventoryAt: iso(r.inventoryAt),
    });
    const list = (l: { total: number; ids: string[] }) => ({ total: l.total, rows: l.ids.map((id) => byId.get(id)).filter((r): r is Row => !!r).map(view) });
    return {
      ...head,
      silentDays: q.silentDays,
      definitions: {
        agent: 'Signed: the agent reports the signed update channel. Standard: it reports an agent version on the standard channel. None: no agent has ever reported a version (RustDesk only, or never checked in). A signed agent running the published build is shown at the published release, whatever release label it last recorded: releases that do not change the agent publish the same binary.',
        deviceSecret: 'A device secret is bound when the agent\'s installer registered one and the server stored it. Without one, a heartbeat is accepted as "online" but nothing it reports is written.',
        silent: `Not heard from: no heartbeat in the last ${q.silentDays} day${q.silentDays === 1 ? '' : 's'}, or never.`,
        nonWindowsNoInventory: 'Not Windows (or no platform reported) and no inventory pass ever received. The read-only Linux (0.32) and macOS (0.33) agents send one; these are computers installed before their agent existed, or a Mac installed without sudo.',
      },
      totals: summarise(named),
      versions: [...versions.values()].sort((a, b) => TYPE_ORDER[a.type] - TYPE_ORDER[b.type] || (b.version ?? '').localeCompare(a.version ?? '', undefined, { numeric: true }) || b.count - a.count),
      bySite: [...sites.values()].map((l) => ({ business: l[0].customer as Ref | null, site: l[0].site as Ref | null, ...summarise(l) }))
        .sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site)),
      noDeviceSecret: list(lists.noDeviceSecret),
      silent: list(lists.silent),
      nonWindowsNoInventory: list(lists.nonWindowsNoInventory),
      services,
      facets,
    };
  }

  /**
   * 0.286 (§293, rep.services-rollup): the services roll-up per customer
   * (fleet-sql.ts servicesRollup), over the same visible ids as the rest of
   * the report, with the session recording mode a customer inherits resolved
   * from the MSP default. Counts and settings only: no price, no eligibility.
   * 0.297.1 (§305): a customer's customer-level flags only to a reader who
   * sees every computer of it (services-visibility.ts); anyone else gets the
   * counts of their own computers and `customerLevel: 'withheld'`.
   */
  private async servicesView(actor: ActorContext, ids: string[], now: Date) {
    const rows = await servicesRollup(this.prisma, ids, now);
    const custIds = rows.map((r) => r.customerId).filter((x): x is string => !!x);
    const [names, platform] = await Promise.all([
      custIds.length ? this.prisma.customer.findMany({ where: { id: { in: custIds } }, select: { id: true, name: true } }) : Promise.resolve([]),
      this.prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { sessionRecordingMode: true } }),
    ]);
    const byId = new Map(names.map((c) => [c.id, c]));
    const recDefault = platform?.sessionRecordingMode ?? 'off';
    const deps = { canViewComputers: this.acl.can(actor, CAP.COMPUTERS_VIEW), isBusinessOwner: this.acl.isBusinessOwner(actor) };
    const byCustomer = rows.map((r) => visibleServicesRow({
      business: r.customerId ? byId.get(r.customerId) ?? { id: r.customerId, name: r.customerId } : null,
      computers: r.computers, agent: r.agent, signedActions: r.signedActions, patch: r.patch, backupsLinked: r.backupsLinked, lapsEscrowed: r.lapsEscrowed,
      monitorRules: r.monitorRules, mdm: r.mdm,
      sessionRecording: { mode: r.sessionRecordingMode ?? recDefault, source: r.sessionRecordingMode ? 'customer' as const : 'default' as const },
      lapsPolicy: r.lapsPolicy === null ? 'not_configured' as const : r.lapsPolicy ? 'on' as const : 'off' as const,
      remediation: { state: r.remediation.enabled === null ? 'not_configured' as const : r.remediation.enabled ? 'on' as const : 'off' as const, activeRules: r.remediation.activeRules },
    }, seesWholeCustomer(actor, r.customerId, deps))).sort((a, b) => (a.business?.name ?? '\uffff').localeCompare(b.business?.name ?? '\uffff'));
    return {
      definitions: {
        signedActions: 'Computers whose signed agent (or Linux management worker) advertises at least one approved catalog action. An action still needs its approvals every time.',
        patch: 'Covered: named live by a patch policy now. Excluded: set to Exclude on the computer. The rest are neither.',
        backupsLinked: 'Computers with at least one backup asset a provider reported and that is linked to them. Not a restore: a backup is verified only by a restore drill.',
        lapsEscrowed: 'Computers with a confirmed local administrator password held by rem0te.',
        monitorRules: 'Enabled monitor rules set for this customer, and enabled global rules that reach every customer.',
        sessionRecording: 'The customer\'s own recording mode, or the MSP default it inherits.',
        unknown: 'A setting with no row is "not configured". Nothing here is a price, an eligibility decision or a figure for an invoice.',
        // Said only when a row is withheld: nothing is drawn that does not apply.
        ...(byCustomer.some((r) => r.customerLevel === 'withheld') ? { withheld: SERVICES_WITHHELD } : {}),
      },
      byCustomer,
    };
  }

  // ── Alert frequency ───────────────────────────────────────────────────────

  private period(q: ReportQuery, now: Date) {
    return { from: new Date(now.getTime() - q.days * 86_400_000), to: now };
  }

  /** The alert frequency report's period, beside alertsWhere in its rows' read and in the count before them (0.179). */
  private raisedIn(q: ReportQuery, now: Date): Prisma.MonitorAlertWhereInput {
    const { from } = this.period(q, now);
    return { firstSeenAt: { gte: from, lte: now } };
  }

  private async alertRows(actor: ActorContext, q: ReportQuery, now: Date) {
    // 0.179 (perf.refusal-cost): counted first, under the same where, so a
    // period over the cap is refused in one count instead of after reading
    // 50,001 rows. The check after the read stays: rows may arrive between.
    if ((await this.prisma.monitorAlert.count({ where: { AND: [this.alertsWhere(actor, q), this.raisedIn(q, now)] } })) > ALERT_ROWS_MAX) throw alertsTooLarge();
    const rows = await this.prisma.monitorAlert.findMany({
      where: { AND: [this.alertsWhere(actor, q), this.raisedIn(q, now)] },
      select: {
        id: true, kind: true, ruleKey: true, severity: true, state: true, title: true, suppressed: true, parentId: true,
        firstSeenAt: true, resolvedAt: true, resolvedById: true,
        customerId: true, siteId: true, endpointId: true,
      },
      orderBy: [{ firstSeenAt: 'asc' }, { id: 'asc' }],
      take: ALERT_ROWS_MAX + 1,
    });
    if (rows.length > ALERT_ROWS_MAX) throw alertsTooLarge();
    return withDevice(this.prisma, await withBusinessAndSite(this.prisma, rows));
  }

  /**
   * 0.299 (perf.alert-frequency-sql): the alerts alertRows would read, ids
   * only, under the same where, after the same count and with the same cap.
   * The order is the SQL's (row_number by first seen, then id), so none is
   * asked of Prisma here.
   */
  private async alertIds(actor: ActorContext, q: ReportQuery, now: Date) {
    if ((await this.prisma.monitorAlert.count({ where: { AND: [this.alertsWhere(actor, q), this.raisedIn(q, now)] } })) > ALERT_ROWS_MAX) throw alertsTooLarge();
    const ids = (await this.prisma.monitorAlert.findMany({
      where: { AND: [this.alertsWhere(actor, q), this.raisedIn(q, now)] }, select: { id: true },
      take: ALERT_ROWS_MAX + 1,
    })).map((r) => r.id);
    if (ids.length > ALERT_ROWS_MAX) throw alertsTooLarge();
    return ids;
  }

  /**
   * 0.299 (perf.alert-frequency-sql): the alert frequency report, counted in
   * the database (fleet-sql.ts alertFrequencyFigures) over the ids its own
   * where chose (alertIds). The answer is alertFrequencyInMemory's, byte for
   * byte once serialised: the same groups by the same key strings, each
   * named by its first alert, in first-alert order before the same stable
   * sorts; the same `minutes` over the same integers (the median from the two
   * middle values of the group's sorted times, the mean from the exact sum);
   * of the computer groups only the page's, and their number. Proved
   * on randomised seeds for several actors by e2e-alert-frequency-sql.mjs
   * (run-e2e.sh).
   *
   * One case is handed back to the in-memory report: a sum of times to
   * resolve whose absolute values pass 2^53 ms (about 285,000 years over the
   * 50,000-alert cap; only a corrupt resolvedAt reaches it), where
   * JavaScript's running sum could round and the exact one would not.
   */
  async alertFrequency(actor: ActorContext, q: ReportQuery, now: Date = new Date()) {
    const head = this.head(actor, q, now);
    const [ids, facets] = await Promise.all([this.alertIds(actor, q, now), this.facets(actor, 'alerts')]);
    const f = await alertFrequencyFigures(this.prisma, ids, PAGE_LIST_MAX);
    if (f.totals.ttrAbsSum !== null && BigInt(f.totals.ttrAbsSum) > BigInt(Number.MAX_SAFE_INTEGER)) return this.alertFrequencyInMemory(actor, q, now);
    const summarise = (g: AlertFigures) => {
      const n = g.resolved;
      return {
        raised: g.raised,
        critical: g.critical,
        warning: g.warning,
        info: g.info,
        inMaintenance: g.inMaintenance,
        open: g.open,
        resolved: n,
        resolvedByPerson: g.resolvedByPerson,
        resolvedByMonitor: g.resolvedByMonitor,
        // median(): s[n >> 1] when n is odd, else (s[(n >> 1) - 1] + s[n >> 1]) / 2.
        medianResolveMinutes: n ? minutes(n % 2 ? g.ttrHi! : (g.ttrLo! + g.ttrHi!) / 2) : null,
        meanResolveMinutes: n ? minutes(Number(g.ttrSum) / n) : null,
        longestResolveMinutes: n ? minutes(g.ttrMax!) : null,
      };
    };
    // Most raised first; ties keep the order their first alert was raised in (the groups come in that order).
    const sorted = <T extends { raised: number }>(l: T[]) => l.sort((a, b) => b.raised - a.raised);
    const dev = (d: { id: string; name: string; hostname: string | null } | null) => (d ? { id: d.id, name: label(d) } : null);
    const drills = this.acl.can(actor, CAP.COMPUTERS_VIEW)
      ? counted(await this.inReport(actor, q, {
        'alerts.raised': new Set(f.drills.raised), 'alerts.critical': new Set(f.drills.critical), 'alerts.warning': new Set(f.drills.warning),
        'alerts.info': new Set(f.drills.info), 'alerts.open': new Set(f.drills.open),
      } satisfies Record<AlertDrill, Set<string>>))
      : null;
    // Only the page's groups come back (the SQL keeps the first PAGE_LIST_MAX by raised, then first alert, which is
    // where this stable sort puts them), with byComputerTotal counted there; the slice below is then a no-op.
    const byComputer = sorted(f.byComputer.map((g) => ({ business: g.customer, site: g.site, device: dev(g.device), ...summarise(g) })));
    const { from, to } = this.period(q, now);
    return {
      ...head,
      days: q.days, from: from.toISOString(), to: to.toISOString(),
      retention: reportCoverage(this.alertRetentionDays, q.days),
      definitions: ALERT_FREQUENCY_DEFINITIONS,
      totals: summarise(f.totals),
      byBusiness: sorted(f.byBusiness.map((g) => ({ business: g.customer, ...summarise(g) }))),
      bySite: sorted(f.bySite.map((g) => ({ business: g.customer, site: g.site, ...summarise(g) }))),
      byComputer: byComputer.slice(0, PAGE_LIST_MAX),
      byComputerTotal: f.byComputerTotal,
      byMonitor: sorted(f.byMonitor.map((g) => ({ kind: g.kind, ...summarise(g) }))).sort((a, b) => b.raised - a.raised || a.kind.localeCompare(b.kind)),
      drills,
      facets,
    };
  }

  /**
   * The alert frequency report as it was counted until 0.299: every alert of
   * the period read through Prisma with its customer, site and computer, and
   * counted here. Kept as the reference e2e-alert-frequency-sql.mjs compares
   * alertFrequency with, and for the one case alertFrequency hands back.
   */
  async alertFrequencyInMemory(actor: ActorContext, q: ReportQuery, now: Date = new Date()) {
    const head = this.head(actor, q, now);
    const [rows, facets] = await Promise.all([this.alertRows(actor, q, now), this.facets(actor, 'alerts')]);
    type Row = (typeof rows)[number];
    const summarise = (l: Row[]) => {
      const done = l.filter((r) => r.state === 'RESOLVED' && r.resolvedAt);
      const ttr = done.map((r) => r.resolvedAt!.getTime() - r.firstSeenAt.getTime());
      return {
        raised: l.length,
        critical: l.filter((r) => r.severity === 'CRITICAL').length,
        warning: l.filter((r) => r.severity === 'WARNING').length,
        info: l.filter((r) => r.severity === 'INFO').length,
        inMaintenance: l.filter((r) => r.suppressed).length,
        open: l.filter((r) => r.state !== 'RESOLVED').length,
        resolved: done.length,
        resolvedByPerson: done.filter((r) => r.resolvedById).length,
        resolvedByMonitor: done.filter((r) => !r.resolvedById).length,
        medianResolveMinutes: ttr.length ? minutes(median(ttr)!) : null,
        meanResolveMinutes: ttr.length ? minutes(ttr.reduce((a, b) => a + b, 0) / ttr.length) : null,
        longestResolveMinutes: ttr.length ? minutes(Math.max(...ttr)) : null,
      };
    };
    // Most raised first; ties keep the order their first alert was raised in (rows are oldest first).
    const group = <G extends object>(key: (r: Row) => string, make: (r: Row) => G) => {
      const m = new Map<string, Row[]>();
      for (const r of rows) { const k = key(r); const l = m.get(k) ?? []; l.push(r); m.set(k, l); }
      return [...m.values()].map((l) => ({ ...make(l[0]), ...summarise(l) })).sort((a, b) => b.raised - a.raised);
    };
    const dev = (r: Row) => (r.endpoint ? { id: r.endpoint.id, name: label(r.endpoint) } : null);
    // 0.182 (rep.drilldowns-health): how many devices each figure's link lists, from the same sets the list resolves.
    const drills = this.acl.can(actor, CAP.COMPUTERS_VIEW) ? counted(await this.inReport(actor, q, alertSets(rows))) : null;
    const byComputer = group((r) => r.endpoint?.id ?? `site:${r.site?.id ?? ''}`, (r) => ({ business: r.customer, site: r.site, device: dev(r) }));
    const { from, to } = this.period(q, now);
    return {
      ...head,
      days: q.days, from: from.toISOString(), to: to.toISOString(),
      // Resolved alerts older than RETENTION_ALERT_DAYS are deleted (0.34), so
      // a period longer than that is not complete; the page says so.
      retention: reportCoverage(this.alertRetentionDays, q.days),
      definitions: ALERT_FREQUENCY_DEFINITIONS,
      totals: summarise(rows),
      byBusiness: group((r) => r.customer?.id ?? '', (r) => ({ business: r.customer })),
      bySite: group((r) => `${r.customer?.id ?? ''}|${r.site?.id ?? ''}`, (r) => ({ business: r.customer, site: r.site })),
      byComputer: byComputer.slice(0, PAGE_LIST_MAX),
      byComputerTotal: byComputer.length,
      byMonitor: group((r) => r.kind, (r) => ({ kind: r.kind })).sort((a, b) => b.raised - a.raised || a.kind.localeCompare(b.kind)),
      drills,
      facets,
    };
  }

  // ── Offline time ──────────────────────────────────────────────────────────

  private async offlineEpisodes(actor: ActorContext, q: ReportQuery, now: Date) {
    const { from } = this.period(q, now);
    const base = this.alertsWhere(actor, q);
    const offline: Prisma.MonitorAlertWhereInput[] = [{ kind: 'OFFLINE', endpointId: { not: null }, firstSeenAt: { lte: now } }, { OR: [{ resolvedAt: null }, { resolvedAt: { gte: from } }] }];
    // 0.179 (perf.refusal-cost): counted first, as the alert rows are.
    if ((await this.prisma.monitorAlert.count({ where: { AND: [base, ...offline] } })) > ALERT_ROWS_MAX) throw offlineTooLarge();
    // 0.199 (perf.reports-large): the alerts are chosen here, ids only, under
    // the same where and order; what the loop below reads of them comes back
    // per computer in one statement (fleet-sql.ts offlineAlertsByDevice), in
    // the order this loop met them. Before, one Prisma read of every column
    // (`detail` whole) and three more by id: about 1.4 s of this report at
    // 16,000 alerts, nearly all of it Prisma building objects.
    const ids = (await this.prisma.monitorAlert.findMany({
      where: { AND: [base, ...offline] }, select: { id: true },
      orderBy: [{ firstSeenAt: 'asc' }, { id: 'asc' }],
      take: ALERT_ROWS_MAX + 1,
    })).map((r) => r.id);
    if (ids.length > ALERT_ROWS_MAX) throw offlineTooLarge();
    const [devices, earliest] = await Promise.all([
      ids.length ? offlineAlertsByDevice(this.prisma, ids).then((d) => withBusinessAndSite(this.prisma, d)) : [],
      this.prisma.monitorAlert.aggregate({ where: { AND: [base, { kind: 'OFFLINE' }] }, _min: { firstSeenAt: true } }),
    ]);

    type Comp = {
      device: Ref; business: Ref | null; site: Ref | null;
      spans: [number, number][]; alerts: number; stillOffline: boolean; endedByPerson: number; closedWithoutReconnect: number; lastOfflineAt: number;
    };
    const comps: Comp[] = [];
    // localeCompare with no locale is this collator's compare (ECMA-402), made once instead of per comparison.
    const byName = new Intl.Collator().compare;
    const lo = from.getTime(), hi = now.getTime();
    for (const d of devices) {
      // The customer and site are the first alert's, as they always were.
      const c: Comp = { device: { id: d.endpointId, name: label(d) }, business: d.customer, site: d.site, spans: [], alerts: 0, stillOffline: false, endedByPerson: 0, closedWithoutReconnect: 0, lastOfflineAt: 0 };
      comps.push(c);
      for (const r of d.alerts) {
        // The last heartbeat before the silence, as the monitor recorded it; else when it noticed.
        const seen = typeof r.lastSeenAt === 'string' ? Date.parse(r.lastSeenAt) : NaN;
        const start = Number.isFinite(seen) && seen <= r.firstSeenMs ? seen : r.firstSeenMs;
        const end = r.resolvedMs !== null ? r.resolvedMs : hi;
        c.alerts++;
        if (r.open) c.stillOffline = true;
        else if (r.byPerson) c.endedByPerson++;
        else if (!r.cleared) c.closedWithoutReconnect++;
        c.lastOfflineAt = Math.max(c.lastOfflineAt, start);
        const s = Math.max(start, lo), t = Math.min(end, hi);
        if (t > s) c.spans.push([s, t]);
      }
    }
    const out = comps.map((c) => {
      // A person resolving an alert while the computer is still silent makes
      // the monitor raise a new one: the two overlap, so spans are merged.
      const merged: [number, number][] = [];
      for (const [s, t] of c.spans.sort((a, b) => a[0] - b[0])) {
        const last = merged[merged.length - 1];
        if (last && s <= last[1]) last[1] = Math.max(last[1], t); else merged.push([s, t]);
      }
      const total = merged.reduce((n, [s, t]) => n + (t - s), 0);
      return {
        device: c.device, business: c.business, site: c.site,
        offlineMinutes: minutes(total), episodes: merged.length, alerts: c.alerts,
        longestMinutes: merged.length ? minutes(Math.max(...merged.map(([s, t]) => t - s))) : 0,
        stillOffline: c.stillOffline, endedByPerson: c.endedByPerson, closedWithoutReconnect: c.closedWithoutReconnect,
        lastOfflineAt: new Date(c.lastOfflineAt).toISOString(),
      };
    }).sort((a, b) => b.offlineMinutes - a.offlineMinutes || byName(a.device.name, b.device.name));
    return { computers: out, recordsBeginAt: earliest._min.firstSeenAt };
  }

  async offlineTime(actor: ActorContext, q: ReportQuery) {
    const now = new Date();
    const head = this.head(actor, q, now);
    // 0.199 (perf.reports-large): the coverage does not depend on the
    // episodes, so it is started beside them; it is still awaited after them,
    // so a refusal there is still the one reported.
    const covRead = this.acl.can(actor, CAP.COMPUTERS_VIEW) ? this.offlineCoverage(actor, q) : null;
    void covRead?.catch(() => undefined);
    const [{ computers, recordsBeginAt }, facets] = await Promise.all([this.offlineEpisodes(actor, q, now), this.facets(actor, 'alerts')]);
    // Which visible computers have an enabled OFFLINE monitor right now. Only
    // "now": rules keep no history, so this is said as current coverage.
    let coverage: { computers: number; monitored: number; notMonitored: { total: number; rows: { device: Ref; business: Ref | null; site: Ref | null }[] } } | null = null;
    let drills: Record<string, number> | null = null;
    if (covRead) {
      const cov = await covRead;
      const { computers: n, not } = cov;
      coverage = { computers: n, monitored: n - not.length, notMonitored: { total: not.length, rows: not.slice(0, PAGE_LIST_MAX) } };
      // 0.182 (rep.drilldowns-health): the links' device counts, from the same sets the list resolves.
      drills = counted(await this.offlineInReport(actor, q, computers, cov));
    }
    const sum = (l: typeof computers) => ({
      computers: l.length,
      offlineMinutes: Math.round(l.reduce((n, c) => n + c.offlineMinutes, 0) * 10) / 10,
      episodes: l.reduce((n, c) => n + c.episodes, 0),
      stillOffline: l.filter((c) => c.stillOffline).length,
    });
    const bySiteMap = new Map<string, typeof computers>();
    for (const c of computers) { const k = `${c.business?.id ?? ''}|${c.site?.id ?? ''}`; const l = bySiteMap.get(k) ?? []; l.push(c); bySiteMap.set(k, l); }
    const { from, to } = this.period(q, now);
    return {
      ...head,
      days: q.days, from: from.toISOString(), to: to.toISOString(),
      // Resolved alerts older than RETENTION_ALERT_DAYS are deleted (0.34), so
      // a period longer than that is not complete; the page says so.
      retention: reportCoverage(this.alertRetentionDays, q.days),
      recordsBeginAt: iso(recordsBeginAt),
      definition: 'Offline time is measured from OFFLINE monitor alerts: from the last heartbeat before the silence to the moment the computer reconnected (or now, if it has not). Only computers with an enabled Offline monitor have records, and only silences longer than that monitor\'s threshold (15 minutes by default). There is no availability percentage: which computers were monitored, and when, is not recorded, so the time under monitoring is unknown.',
      totals: sum(computers),
      bySite: [...bySiteMap.values()].map((l) => ({ business: l[0].business, site: l[0].site, ...sum(l) })).sort((a, b) => b.offlineMinutes - a.offlineMinutes),
      computers: computers.slice(0, PAGE_LIST_MAX),
      computersTotal: computers.length,
      coverage,
      drills,
      facets,
    };
  }

  /**
   * Which visible computers have an enabled OFFLINE monitor right now. Only
   * "now": rules keep no history, so this is said as current coverage.
   * 0.182: the report's and the offline.not_monitored drill's one rule.
   */
  private async offlineCoverage(actor: ActorContext, q: ReportQuery) {
    // 0.199 (perf.reports-large): the computers without their customer and
    // site (Prisma read those two per row: about 2 s of 2.6 at 25,000), each
    // distinct case decided once (kindApplies), and only the computers listed
    // as not monitored named, by id. The rule and the answer are unchanged.
    const [eps, rules] = await Promise.all([
      this.prisma.endpoint.findMany({ where: this.devicesWhere(actor, q), select: { id: true, name: true, hostname: true, customerId: true, siteId: true } }),
      this.prisma.monitorRule.findMany({ select: { id: true, scopeKey: true, key: true, kind: true, enabled: true, severity: true, params: true, name: true, priority: true, groupId: true } }),
    ]);
    const rl = rules as unknown as RuleLike[];
    // 0.35: device-group monitors count, by the groups each computer is in now.
    const membership = await this.groups.snapshot(rules.filter((r) => r.groupId).map((r) => r.groupId!), eps.map((e) => e.id));
    const offline = kindApplies(rl, 'OFFLINE');
    // localeCompare with no locale is this collator's compare (ECMA-402), made once instead of per comparison.
    const byName = new Intl.Collator().compare;
    const not = (await withBusinessAndSite(this.prisma, eps.filter((e) => !offline(e, membership.groupsOf(e.id)))))
      .map((e) => ({ device: { id: e.id, name: label(e) }, business: e.customer as Ref | null, site: e.site as Ref | null }))
      .sort((a, b) => byName(a.device.name, b.device.name));
    return { computers: eps.length, ids: eps.map((e) => e.id), not };
  }

  /**
   * 0.199 (perf.reports-large): the offline drills' sets inside the report.
   * The episodes' computers come from alerts, so they are checked against
   * devicesWhere (inReport); the coverage's are devicesWhere's own ids
   * (offlineCoverage), which inReport would only read again: 25,000 ids, about
   * 0.5 s, to keep every one.
   */
  private async offlineInReport(actor: ActorContext, q: ReportQuery, computers: { device: { id: string }; stillOffline: boolean }[], cov: { ids: string[]; not: { device: { id: string } }[] }) {
    const sets = offlineSets(computers, cov);
    const episodes = await this.inReport(actor, q, { 'offline.recorded': sets['offline.recorded'], 'offline.still_offline': sets['offline.still_offline'] });
    return { ...sets, ...episodes };
  }

  // ── Software compliance (0.34) ────────────────────────────────────────────

  private async softwareRows(actor: ActorContext, q: ReportQuery, now: Date) {
    const scope = this.acl.resolveScope(actor, q.businessId);
    const eps = await this.prisma.endpoint.findMany({
      where: this.devicesWhere(actor, q),
      select: {
        id: true, name: true, hostname: true, platform: true,
        customerId: true, siteId: true,
      },
    }).then((r) => this.related(r, { software: true, collectedAt: true }));
    const windows = eps.filter((e) => isWindows(e.platform));
    const businesses = [...new Set(windows.map((e) => e.customerId).filter((x): x is string => !!x))];
    // Global entries, and the entries of businesses this caller can see computers in.
    const entries = await this.prisma.softwareCatalogEntry.findMany({
      where: { archivedAt: null, OR: [{ scope: 'GLOBAL' }, { customerId: { in: scope ? businesses.filter((b) => b === scope) : businesses } }] },
      select: { id: true, name: true, packageId: true, version: true, scope: true, customerId: true, detection: true, customer: { select: { id: true, name: true } } },
      orderBy: [{ name: 'asc' }, { id: 'asc' }],
    });
    // The agent's own detection, from software jobs on these computers only.
    const targets = windows.length && entries.length ? await this.prisma.actionTarget.findMany({
      where: { endpointId: { in: windows.map((e) => e.id) }, resultAt: { not: null }, job: { actionId: { in: [SOFTWARE_INSTALL.id, SOFTWARE_UNINSTALL.id] } } },
      select: { endpointId: true, resultAt: true, result: true, job: { select: { params: true } } },
    }) : [];
    const byEp = new Map<string, typeof targets>();
    for (const t of targets) { const l = byEp.get(t.endpointId) ?? []; l.push(t); byEp.set(t.endpointId, l); }
    const rows: { entry: (typeof entries)[number]; device: Ref; business: Ref | null; site: Ref | null; state: ComplianceState; stale: boolean; source: string | null; at: Date | null; version: string | null }[] = [];
    for (const en of entries) {
      for (const e of windows) {
        if (en.scope === 'BUSINESS' && en.customerId !== e.customerId) continue;
        const c = complianceOf(evidenceFor(en, e.inventory?.collectedAt ?? null, programsOf(e.inventory?.software), byEp.get(e.id) ?? []), now);
        rows.push({ entry: en, device: { id: e.id, name: label(e) }, business: e.customer as Ref | null, site: e.site as Ref | null, state: c.state, stale: c.stale, source: c.evidence?.source ?? null, at: c.evidence?.at ?? null, version: c.evidence?.version ?? null });
      }
    }
    return { rows, entries, notWindows: eps.length - windows.length };
  }

  async softwareCompliance(actor: ActorContext, q: ReportQuery) {
    const now = new Date();
    const head = this.head(actor, q, now);
    const [{ rows, entries, notWindows }, facets] = await Promise.all([this.softwareRows(actor, q, now), this.facets(actor, 'devices')]);
    const RANKS: Record<ComplianceState, number> = { outdated: 0, missing: 1, unknown: 2, compliant: 3 };
    const view = (r: (typeof rows)[number]) => ({
      entry: { id: r.entry.id, name: r.entry.name }, device: r.device, business: r.business, site: r.site,
      state: r.state, stale: r.stale, evidence: r.source, evidenceAt: iso(r.at), detectedVersion: r.version,
    });
    const attention = rows.filter((r) => r.state !== 'compliant')
      .sort((a, b) => RANKS[a.state] - RANKS[b.state] || a.entry.name.localeCompare(b.entry.name) || a.device.name.localeCompare(b.device.name));
    return {
      ...head,
      definition: `Per catalog entry, each Windows computer it applies to (a business's entries: that business's computers; global entries: every computer), from the newest evidence: the inventory's installed-software list (display-name rules only) or the detection the computer reported when a software plan ran there (any rule). Compliant: the detection rule holds. Outdated: found, at a version the rule does not accept. Missing: not found. Unknown: no evidence, or none newer than ${EVIDENCE_STALE_DAYS} days.`,
      staleAfterDays: EVIDENCE_STALE_DAYS,
      notWindows,
      totals: tallyCompliance(rows.map((r) => r.state)),
      entries: entries.map((en) => {
        const l = rows.filter((r) => r.entry.id === en.id);
        return {
          entry: { id: en.id, name: en.name, packageId: en.packageId, version: en.version, scope: en.scope.toLowerCase(), business: en.customer as Ref | null, rule: (en.detection as { kind?: string } | null)?.kind ?? null },
          ...tallyCompliance(l.map((r) => r.state)),
          unknownStale: l.filter((r) => r.state === 'unknown' && r.stale).length,
        };
      }),
      devices: attention.slice(0, PAGE_LIST_MAX).map(view),
      devicesTotal: attention.length,
      // 0.182 (rep.drilldowns-health): devices with any entry in each state (the per-entry figures are already devices).
      drills: counted(softwareSets(rows, null)),
      facets,
    };
  }

  // ── Warranty (0.56) ───────────────────────────────────────────────────────

  /**
   * Every visible ACTIVE computer with its stored warranty end date, worst
   * first: expired, then ending soonest, then none stored. The dates are
   * whatever was entered by hand or read from a vendor's warranty API; a
   * computer with neither is "unknown", never assumed covered.
   */
  private async warrantyRows(actor: ActorContext, q: ReportQuery, now: Date) {
    const eps = await this.prisma.endpoint.findMany({
      where: this.devicesWhere(actor, q),
      select: {
        id: true, name: true, hostname: true, serialNumber: true,
        warrantyStartsAt: true, warrantyEndsAt: true, warrantySource: true, warrantyCoverage: true, warrantyCheckedAt: true,
        warrantyLookupAt: true, warrantyLookupResult: true,
        customerId: true, siteId: true,
      },
    }).then((r) => this.related(r, { manufacturer: true, model: true, serialNumber: true }));
    // 0.61: which lookups are switched on — only the vendor names, to say why a computer has no date.
    const enabled = (await this.prisma.warrantyVendor.findMany({ where: { enabled: true, secretEnc: { not: null } }, select: { vendor: true } })).map((v) => v.vendor);
    const order: Record<WarrantyState, number> = { expired: 0, expiring_30: 1, expiring_60: 2, expiring_90: 3, active: 4, unknown: 5 };
    return eps.map((e) => {
      const support = supportInfo(e.inventory?.manufacturer, e.inventory?.model, e.inventory?.serialNumber ?? e.serialNumber);
      return {
        device: { id: e.id, name: label(e) }, business: e.customer as Ref | null, site: e.site as Ref | null,
        manufacturer: e.inventory?.manufacturer ?? null, model: e.inventory?.model ?? null, serial: support.serial,
        virtual: support.maker.kind === 'virtual',
        state: warrantyState(e.warrantyEndsAt, now), daysLeft: daysLeft(e.warrantyEndsAt, now),
        startsAt: e.warrantyStartsAt, endsAt: e.warrantyEndsAt, source: e.warrantySource, coverage: e.warrantyCoverage, checkedAt: e.warrantyCheckedAt,
        gap: e.warrantyEndsAt ? null : warrantyGap({
          hasInventory: !!e.inventory, manufacturer: e.inventory?.manufacturer, model: e.inventory?.model,
          serial: e.inventory?.serialNumber ?? e.serialNumber, enabled, lookupResult: e.warrantyLookupResult, lookupAt: e.warrantyLookupAt,
        }),
      };
    }).sort((a, b) => order[a.state] - order[b.state] || (a.endsAt?.getTime() ?? 0) - (b.endsAt?.getTime() ?? 0) || a.device.name.localeCompare(b.device.name));
  }

  async warranty(actor: ActorContext, q: ReportQuery) {
    const now = new Date();
    const head = this.head(actor, q, now);
    const [rows, facets] = await Promise.all([this.warrantyRows(actor, q, now), this.facets(actor, 'devices')]);
    type Row = (typeof rows)[number];
    const summarise = (l: Row[]) => ({
      total: l.length,
      expired: l.filter((r) => r.state === 'expired').length,
      within30: l.filter((r) => r.state === 'expiring_30').length,
      within60: l.filter((r) => r.state === 'expiring_30' || r.state === 'expiring_60').length,
      within90: l.filter((r) => r.state === 'expiring_30' || r.state === 'expiring_60' || r.state === 'expiring_90').length,
      active: l.filter((r) => r.state === 'active').length,
      unknown: l.filter((r) => r.state === 'unknown').length,
      unknownVirtual: l.filter((r) => r.state === 'unknown' && r.virtual).length,
      // 0.61: why the unknown ones have no date, counted by reason.
      unknownBy: Object.fromEntries(WARRANTY_GAPS.map((g) => [g, l.filter((r) => r.gap?.reason === g).length])) as Record<WarrantyGapReason, number>,
    });
    const byBiz = new Map<string, Row[]>();
    for (const r of rows) { const k = r.business?.id ?? ''; const l = byBiz.get(k) ?? []; l.push(r); byBiz.set(k, l); }
    const view = (r: Row) => ({
      device: r.device, business: r.business, site: r.site, manufacturer: r.manufacturer, model: r.model, virtual: r.virtual,
      state: r.state, daysLeft: r.daysLeft, startsAt: iso(r.startsAt), endsAt: iso(r.endsAt), source: r.source, coverage: r.coverage, checkedAt: iso(r.checkedAt),
      gap: r.gap,
    });
    const attention = rows.filter((r) => r.state !== 'active' && r.state !== 'unknown');
    // Unknown, and not a virtual machine: the ones a person can do something about, the fixable first.
    const gapOrder = (r: Row) => (r.gap?.settings ? 0 : r.gap?.reason === 'failed' ? 1 : 2);
    const missing = rows.filter((r) => r.state === 'unknown' && r.gap && r.gap.reason !== 'virtual')
      .sort((a, b) => gapOrder(a) - gapOrder(b) || a.device.name.localeCompare(b.device.name));
    return {
      ...head,
      definition: 'From the warranty end date stored for each computer — entered by hand on its device page, or read from the vendor (Dell, Lenovo, HP or Apple) when a Platform Admin has switched that lookup on in Administration → Warranty. Ends within 60 and 90 days include the shorter windows. Unknown means no date is stored, and each such computer says why; a virtual machine has no hardware warranty.',
      totals: summarise(rows),
      byBusiness: [...byBiz.values()].map((l) => ({ business: l[0].business, ...summarise(l) })).sort((a, b) => byName(a.business, b.business)),
      devices: attention.slice(0, PAGE_LIST_MAX).map(view),
      devicesTotal: attention.length,
      missing: missing.slice(0, PAGE_LIST_MAX).map(view),
      missingTotal: missing.length,
      facets,
    };
  }

  // ── Drill-downs (0.182, rep.drilldowns-health, §172) ─────────────────────

  /**
   * Keep, of each set, the computers inside the report's own devicesWhere
   * (visible, ACTIVE, the site): an alert's computer may since have been
   * retired, and the device list shows only active ones. One read of ids.
   */
  private async inReport<K extends string>(actor: ActorContext, q: ReportQuery, sets: Record<K, Set<string>>): Promise<Record<K, Set<string>>> {
    const all = [...new Set(Object.values<Set<string>>(sets).flatMap((x) => [...x]))];
    const keep = new Set(all.length ? (await this.prisma.endpoint.findMany({ where: { AND: [this.devicesWhere(actor, q), { id: { in: all } }] }, select: { id: true } })).map((e) => e.id) : []);
    return Object.fromEntries(Object.entries<Set<string>>(sets).map(([k, v]) => [k, new Set([...v].filter((id) => keep.has(id)))])) as Record<K, Set<string>>;
  }

  /**
   * The computers one health, alert, offline or software figure counts, for
   * the device list's link (EndpointListService.ids keeps its own candidates
   * that are in it). The report's own reads and rule, as the caller, with the
   * link's customer, site and window: a reader the report refuses is refused
   * here the same way (alertsWhere's 403 without monitoring:alerts), and the
   * set is always inside the report's devicesWhere. The 0.174 drills are
   * fleet-sql's drillIds and never come here.
   */
  async drillSet(actor: ActorContext, d: { drill: Drill; drillDays?: number; drillEntry?: string; businessId?: string; siteId?: string }): Promise<Set<string>> {
    const now = new Date();
    const win = drillDaysFor(d.drill);
    const days = d.drillDays ?? drillDaysDefault(d.drill);
    const q: ReportQuery = {
      businessId: d.businessId, siteId: d.siteId,
      days: win === DRILL_PERIOD_DAYS ? days : 30, silentDays: win && win !== DRILL_PERIOD_DAYS ? days : 7,
    };
    const family = drillFamily(d.drill);
    if (family === 'health') {
      const { ids, alerts } = await this.healthInputs(actor, q);
      return new Set(await healthDrillIds(this.prisma, ids, now, q.silentDays, alerts, d.drill));
    }
    if (family === 'alerts') {
      this.acl.assertCapability(actor, CAP.ALERTS_VIEW); // the report route's own capability
      const sets = await this.inReport(actor, q, alertSets(await this.alertRows(actor, q, now)));
      return sets[d.drill as AlertDrill] ?? new Set();
    }
    if (family === 'offline') {
      this.acl.assertCapability(actor, CAP.ALERTS_VIEW); // the report route's own capability
      this.alertsWhere(actor, q); // the offline report's own gate: monitoring:alerts, the customer
      const coverageDrill = d.drill === 'offline.monitored' || d.drill === 'offline.not_monitored';
      const cov = coverageDrill ? await this.offlineCoverage(actor, q) : { ids: [], not: [] };
      const computers = coverageDrill ? [] : (await this.offlineEpisodes(actor, q, now)).computers;
      const sets = await this.offlineInReport(actor, q, computers, cov);
      return sets[d.drill as OfflineDrill] ?? new Set();
    }
    if (family === 'software') {
      const { rows } = await this.softwareRows(actor, q, now);
      return softwareSets(rows, d.drillEntry ?? null)[d.drill as SoftwareDrill] ?? new Set();
    }
    return new Set();
  }

  // ── Export ────────────────────────────────────────────────────────────────

  /**
   * One report as CSV: every row, capped at EXPORT_MAX_ROWS (refused above
   * it), formula cells neutralised, audited with logOrFail before it leaves.
   */
  async exportCsv(actor: ActorContext, report: ReportKey, q: ReportQuery, via?: { scheduleId: string; recipients: number }): Promise<{ filename: string; csv: string; rows: number }> {
    const now = new Date();
    const yn = (b: boolean | null | undefined) => (b === null || b === undefined ? '' : b ? 'yes' : 'no');
    let header: string[];
    let lines: unknown[][];
    // 0.179 (perf.refusal-cost): an export with one row per visible device is
    // refused on its count, before a row is read. The same where as the read
    // (devicesWhere), so it refuses exactly what the read would have; the
    // check after the read stays, for devices added in between.
    if (ONE_ROW_PER_DEVICE.has(report) && (await this.prisma.endpoint.count({ where: this.devicesWhere(actor, q) })) > EXPORT_MAX_ROWS) throw exportTooLarge();
    if (report === 'patch-compliance') {
      const rows = (await this.patchRows(actor, q, now))
        .sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site) || a.device.name.localeCompare(b.device.name));
      header = ['Business', 'Site', 'Device', 'Platform', 'State', 'Scan source', 'Scan (UTC)', 'Pending updates', 'Restart pending', 'Online', 'Last seen (UTC)'];
      lines = rows.map((r) => this.patchView(r)).map((v) => [
        v.business?.name ?? '', v.site?.name ?? '', v.device.name, v.platform ?? '', v.state, v.source, v.scanAt ?? '', v.pendingCount ?? '', yn(v.rebootRequired), yn(v.isOnline), v.lastSeenAt ?? '',
      ]);
    } else if (report === 'agent-coverage') {
      const silentBefore = now.getTime() - q.silentDays * 86_400_000;
      const rows = (await this.agentRows(actor, q))
        .sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site) || a.device.name.localeCompare(b.device.name));
      header = ['Business', 'Site', 'Device', 'Platform', 'Agent', 'Agent version', 'Agent version recorded', 'Agent current', 'Device secret', `Not heard from in ${q.silentDays} days`, 'Last seen (UTC)', 'Inventory received (UTC)'];
      lines = rows.map((r) => [
        r.business?.name ?? '', r.site?.name ?? '', r.device.name, r.platform ?? '', r.agent.type, r.agent.versionView.label ?? '', r.agent.version ?? '', yn(r.agent.versionView.current),
        r.secret === 'bound' ? 'bound' : r.secret === 'none' ? 'none' : 'no RustDesk record',
        yn(!r.lastSeenAt || r.lastSeenAt.getTime() < silentBefore), iso(r.lastSeenAt) ?? '', iso(r.inventoryAt) ?? '',
      ]);
    } else if (report === 'alert-frequency') {
      // 0.179: one row per alert. Counted first: over the report's own cap it is
      // refused as the report is, over the export's as the export is.
      const n = await this.prisma.monitorAlert.count({ where: { AND: [this.alertsWhere(actor, q), this.raisedIn(q, now)] } });
      if (n > ALERT_ROWS_MAX) throw alertsTooLarge();
      if (n > EXPORT_MAX_ROWS) throw exportTooLarge();
      const rows = await this.alertRows(actor, q, now);
      header = ['Raised (UTC)', 'Business', 'Site', 'Computer', 'Monitor type', 'Monitor', 'Severity', 'Title', 'State', 'In maintenance', 'Resolved (UTC)', 'Resolved by', 'Minutes to resolve'];
      lines = rows.map((r) => [
        r.firstSeenAt.toISOString(), r.customer?.name ?? '', r.site?.name ?? '', r.endpoint ? label(r.endpoint) : '', r.kind, r.ruleKey, r.severity, r.title, r.state, yn(r.suppressed),
        r.state === 'RESOLVED' ? iso(r.resolvedAt) ?? '' : '', r.state === 'RESOLVED' ? (r.resolvedById ? 'person' : 'monitor') : '',
        r.state === 'RESOLVED' && r.resolvedAt ? minutes(r.resolvedAt.getTime() - r.firstSeenAt.getTime()) : '',
      ]);
    } else if (report === 'warranty') {
      const rows = await this.warrantyRows(actor, q, now);
      header = ['Business', 'Site', 'Device', 'Manufacturer', 'Model', 'Serial', 'Warranty', 'Days left', 'Starts (UTC)', 'Ends (UTC)', 'Source', 'Coverage', 'Checked (UTC)', 'Why no date'];
      lines = rows.map((r) => [
        r.business?.name ?? '', r.site?.name ?? '', r.device.name, r.manufacturer ?? '', r.model ?? '', r.serial ?? '',
        r.virtual && r.state === 'unknown' ? 'Virtual machine' : WARRANTY_STATE_LABEL[r.state], r.daysLeft ?? '', iso(r.startsAt) ?? '', iso(r.endsAt) ?? '',
        r.source ? WARRANTY_SOURCE_LABEL[r.source] ?? r.source : '', r.coverage ?? '', iso(r.checkedAt) ?? '',
        r.gap ? `${WARRANTY_GAP_LABEL[r.gap.reason]}: ${r.gap.text}` : '',
      ]);
    } else if (report === 'endpoint-health') {
      const rows = (await this.healthRows(actor, q, now))
        .sort((a, b) => byName(a.business, b.business) || byName(a.site, b.site) || a.device.name.localeCompare(b.device.name));
      header = ['Business', 'Site', 'Device', 'Platform', 'Health', 'Reasons', 'Agent', 'Windows Update', 'Pending updates', 'Restart pending', 'System disk free %', 'Open critical alerts', 'Open warning alerts', 'Last seen (UTC)'];
      lines = rows.map((r) => [
        r.business?.name ?? '', r.site?.name ?? '', r.device.name, r.platform ?? '', r.health.state, r.health.reasons.map((x) => x.text).join(' '),
        r.facts.agent, r.facts.windows ? r.facts.patch : 'not applicable', r.facts.windows && r.facts.patch !== 'no_scan' ? r.facts.pendingCount : '',
        r.facts.windows ? yn(r.facts.rebootRequired) : '', r.facts.diskFreePercent ?? '',
        r.facts.alerts ? r.facts.alerts.critical : 'not visible', r.facts.alerts ? r.facts.alerts.warning : 'not visible', iso(r.lastSeenAt) ?? '',
      ]);
    } else if (report === 'software-compliance') {
      const { rows } = await this.softwareRows(actor, q, now);
      rows.sort((a, b) => a.entry.name.localeCompare(b.entry.name) || byName(a.business, b.business) || byName(a.site, b.site) || a.device.name.localeCompare(b.device.name));
      header = ['Software', 'Package', 'Version', 'Business', 'Site', 'Device', 'State', 'Evidence', 'Evidence (UTC)', 'Detected version', 'Stale'];
      lines = rows.map((r) => [r.entry.name, r.entry.packageId, r.entry.version, r.business?.name ?? '', r.site?.name ?? '', r.device.name, r.state, r.source ?? '', iso(r.at) ?? '', r.version ?? '', yn(r.stale)]);
    } else {
      const { computers } = await this.offlineEpisodes(actor, q, now);
      header = ['Business', 'Site', 'Computer', 'Offline minutes', 'Episodes', 'Longest episode (minutes)', 'Still offline', 'Ended by a person', 'Closed without reconnecting', 'Last went offline (UTC)'];
      lines = computers.map((c) => [
        c.business?.name ?? '', c.site?.name ?? '', c.device.name, c.offlineMinutes, c.episodes, c.longestMinutes, yn(c.stillOffline), c.endedByPerson, c.closedWithoutReconnect, c.lastOfflineAt,
      ]);
    }
    if (lines.length > EXPORT_MAX_ROWS) {
      throw new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This report has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or shorter period and export again.` });
    }
    const scope = actor.isPlatformAdmin ? (q.businessId ?? null) : actor.businessId;
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: scope ?? undefined,
      resource: 'report', resourceId: report,
      meta: {
        report, rows: lines.length,
        filters: {
          businessId: q.businessId ?? null, siteId: q.siteId ?? null,
          ...(report === 'alert-frequency' || report === 'offline-time' ? { days: q.days } : {}),
          ...(report === 'agent-coverage' || report === 'endpoint-health' ? { silentDays: q.silentDays } : {}),
        },
        viaTechnicianAssignment: !!actor.technician,
        // 0.34: a scheduled report's CSV is this same export, evaluated as the schedule's owner.
        ...(via ? { via: 'schedule', scheduleId: via.scheduleId, recipients: via.recipients } : {}),
      },
    });
    const stamp = now.toISOString().slice(0, 16).replace(/[:T]/g, '-');
    const body = [header, ...lines].map((cells) => cells.map(csvCell).join(','));
    return { filename: `${report}-${stamp}.csv`, csv: '\uFEFF' + body.join('\r\n') + '\r\n', rows: lines.length };
  }
}

