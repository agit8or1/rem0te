import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { ROLLUP_MAX_DEVICES, SecurityComplianceService, parseCenterQuery, type CenterQuery, type ExportFormat } from './security-compliance.service';
import {
  CVE_RE, DEVICE_STATES, DEVICE_STATE_LABEL, STATEMENT, UNKNOWN_REASON_LABEL, VULNERABILITIES_VERSION,
  deviceExposure, rankCves, summarise, tallyCves,
  type DeviceExposure, type DeviceState, type EpssFacts, type KevFacts, type RankedCve,
} from './vulnerabilities';
import { VulnFeedService, type FeedView } from './feeds/vuln-feed.service';

const PAGE_SIZE = 50;
const PAGE_SIZE_MAX = 100;
/** Computers listed under one CVE's detail, at most (each list). */
export const CVE_DETAIL_MAX = 500;
export const VULN_REPORTS = ['security-vulnerabilities', 'security-vulnerable-devices'] as const;
export type VulnReport = (typeof VULN_REPORTS)[number];

type Query = Record<string, unknown>;
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
function intOf(v: unknown, min: number, max: number, fallback: number, name: string): number {
  const s = str(v);
  if (s === null) return fallback;
  const n = Number(s);
  if (!Number.isInteger(n) || n < min || n > max) throw new BadRequestException({ code: 'BAD_FILTER', message: `${name} must be a whole number from ${min} to ${max}.` });
  return n;
}

export interface VulnQuery extends CenterQuery {
  /** Only CVEs in the KEV catalogue (needs the KEV feed on). */
  kev: boolean;
  /** One device state, for the device list. */
  state: DeviceState | null;
  page: number;
  pageSize: number;
}

/** Parse and bound the query string. An unknown value is a 400, never widened into a default. */
export function parseVulnQuery(q: Query): VulnQuery {
  const kev = str(q.kev);
  if (kev !== null && kev !== 'only') throw new BadRequestException({ code: 'BAD_FILTER', message: 'kev must be "only".' });
  const state = str(q.state);
  if (state !== null && !(DEVICE_STATES as readonly string[]).includes(state)) throw new BadRequestException({ code: 'BAD_FILTER', message: `state must be one of: ${DEVICE_STATES.join(', ')}.` });
  return {
    ...parseCenterQuery(q), kev: kev === 'only', state: state as DeviceState | null,
    page: intOf(q.page, 1, 10_000, 1, 'page'), pageSize: intOf(q.pageSize, 1, PAGE_SIZE_MAX, PAGE_SIZE, 'pageSize'),
  };
}
/** A CVE id from a path: upper-cased, then CVE_RE, or a 400. */
export function parseCve(v: unknown): string {
  const s = typeof v === 'string' ? v.trim().toUpperCase() : '';
  if (s.length > 20 || !CVE_RE.test(s)) throw new BadRequestException({ code: 'BAD_CVE', message: 'Not a CVE id (CVE-2024-21351).' });
  return s;
}

const ref = (x: { id: string; name: string } | null) => x;
const deviceName = (e: { name: string; hostname: string | null }) => e.hostname || e.name;
const iso = (ms: number | null) => (ms === null ? null : new Date(ms).toISOString());

const DEVICE_SELECT = {
  id: true, name: true, hostname: true, platform: true, agentVersion: true,
  customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } },
  inventory: { select: { pendingUpdates: true, updatesCheckedAt: true } },
} satisfies Prisma.EndpointSelect;
type DeviceRow = Prisma.EndpointGetPayload<{ select: typeof DEVICE_SELECT }>;

function exposureOf(d: DeviceRow, now: number): DeviceExposure {
  return deviceExposure({
    platform: d.platform, agentVersion: d.agentVersion,
    scannedAt: d.inventory?.updatesCheckedAt?.getTime() ?? null,
    pendingUpdates: d.inventory?.pendingUpdates ?? null,
  }, now);
}

/**
 * Vulnerability exposure across devices (0.125, sec.vulnerabilities, §118;
 * docs/vulnerabilities.md). Read-only: it writes nothing but the audit row
 * of an export.
 *
 * Every Center read starts in SecurityComplianceService.scope(): security:view
 * first, then the business (another business's id is a 404), then
 * endpointVisibilityWhere AND a grant carrying security:view. The device
 * route (forDevice) keeps computers:view, scoped as the device's findings and
 * score. Exposure is computed on read from each computer's stored scan by
 * vulnerabilities.ts (pure); feed facts come only from a feed that is on.
 */
@Injectable()
export class SecurityVulnerabilitiesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly center: SecurityComplianceService,
    private readonly feeds: VulnFeedService,
  ) {}

  private async load(where: Prisma.EndpointWhereInput, now: number) {
    const devices = await this.prisma.endpoint.findMany({ where, select: DEVICE_SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: ROLLUP_MAX_DEVICES + 1 });
    if (devices.length > ROLLUP_MAX_DEVICES) {
      throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    }
    return devices.map((d) => ({ d, x: exposureOf(d, now) }));
  }

  private feedView(views: readonly FeedView[]) {
    return views.map((v) => ({ feed: v.feed, label: v.label, enabled: v.enabled, state: v.state, stateLabel: v.stateLabel, lastSuccessAt: v.lastSuccessAt, ageHours: v.ageHours }));
  }

  private async ranked(list: { x: DeviceExposure }[], views: readonly FeedView[]): Promise<RankedCve[]> {
    const tallies = tallyCves(list.map((l) => l.x));
    const facts = await this.feeds.factsFor(tallies.map((t) => t.cve), views);
    return rankCves(tallies.map((t) => ({ ...t, kev: facts.kev.get(t.cve) ?? null, epss: facts.epss.get(t.cve) ?? null, cvss: null })));
  }

  /** The CVEs the visible computers' pending updates name, ranked, with counts by device state. */
  async list(actor: ActorContext, q: VulnQuery) {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const [loaded, views] = await Promise.all([this.load(s.where, now), this.feeds.views(now)]);
    let rows = await this.ranked(loaded, views);
    if (q.kev) rows = rows.filter((r) => r.kev);
    const total = rows.length;
    return {
      version: VULNERABILITIES_VERSION, computedAt: new Date(now).toISOString(),
      level: s.level, customer: s.customer, site: s.site,
      summary: summarise(loaded.map((l) => l.x)),
      feeds: this.feedView(views),
      page: q.page, pageSize: q.pageSize, total,
      cves: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize),
      statement: STATEMENT,
    };
  }

  /** One CVE: the computers a fresh scan says are exposed, and those whose stale scan named it (unconfirmed). */
  async cve(actor: ActorContext, cveRaw: unknown, cq: CenterQuery) {
    const cve = parseCve(cveRaw);
    const s = await this.center.scope(actor, cq);
    const now = Date.now();
    const [loaded, views] = await Promise.all([this.load(s.where, now), this.feeds.views(now)]);
    const facts = await this.feeds.factsFor([cve], views);
    const hit = (l: { x: DeviceExposure }) => l.x.cves.find((c) => c.cve === cve);
    const one = (l: { d: DeviceRow; x: DeviceExposure }) => ({
      device: { id: l.d.id, name: deviceName(l.d) }, customer: ref(l.d.customer), site: ref(l.d.site),
      state: l.x.state, stateLabel: DEVICE_STATE_LABEL[l.x.state], reason: l.x.reason, reasonLabel: l.x.reason ? UNKNOWN_REASON_LABEL[l.x.reason] : null,
      scannedAt: iso(l.x.scannedAt), updates: hit(l)?.updates ?? [],
    });
    const exposed = loaded.filter((l) => l.x.state === 'exposed' && hit(l));
    const unconfirmed = loaded.filter((l) => l.x.state === 'unknown' && hit(l));
    return {
      cve, computedAt: new Date(now).toISOString(), level: s.level, customer: s.customer, site: s.site,
      kev: facts.kev.get(cve) ?? null, epss: facts.epss.get(cve) ?? null, cvss: null,
      feeds: this.feedView(views),
      exposed: exposed.slice(0, CVE_DETAIL_MAX).map(one), exposedTotal: exposed.length,
      unconfirmed: unconfirmed.slice(0, CVE_DETAIL_MAX).map(one), unconfirmedTotal: unconfirmed.length,
      // Unknown computers that named nothing are still unknown about this CVE: counted, never "not exposed".
      unknown: loaded.filter((l) => l.x.state === 'unknown').length,
      statement: STATEMENT,
    };
  }

  private deviceRows(loaded: { d: DeviceRow; x: DeviceExposure }[], facts: { kev: Map<string, KevFacts>; epss: Map<string, EpssFacts> }) {
    const order: Record<DeviceState, number> = { exposed: 0, unknown: 1, none_reported: 2, not_applicable: 3 };
    return loaded.map(({ d, x }) => {
      const counted = x.state === 'exposed' ? x.cves : [];
      const epss = counted.map((c) => facts.epss.get(c.cve)?.score).filter((n): n is number => typeof n === 'number');
      return {
        device: { id: d.id, name: deviceName(d) }, customer: ref(d.customer), site: ref(d.site), platform: d.platform,
        state: x.state, stateLabel: DEVICE_STATE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? UNKNOWN_REASON_LABEL[x.reason] : null,
        scannedAt: iso(x.scannedAt), pendingUpdates: x.pendingUpdates,
        // Only a decided (fresh) scan's CVEs are counted; an unknown device's last report is `unconfirmed`.
        cves: counted.length, unconfirmed: x.state === 'unknown' ? x.cves.length : 0,
        kev: counted.filter((c) => facts.kev.has(c.cve)).length,
        topEpss: epss.length ? Math.max(...epss) : null,
      };
    }).sort((a, b) => order[a.state] - order[b.state] || b.kev - a.kev || (b.topEpss ?? -1) - (a.topEpss ?? -1) || b.cves - a.cves || a.device.name.localeCompare(b.device.name));
  }

  /** One page of the visible computers with their exposure: exposed first, then unknown, then none reported. */
  async devices(actor: ActorContext, q: VulnQuery) {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const [loaded, views] = await Promise.all([this.load(s.where, now), this.feeds.views(now)]);
    const facts = await this.feeds.factsFor([...new Set(loaded.flatMap((l) => l.x.cves.map((c) => c.cve)))], views);
    let rows = this.deviceRows(loaded, facts);
    if (q.state) rows = rows.filter((r) => r.state === q.state);
    return {
      level: s.level, customer: s.customer, site: s.site,
      summary: summarise(loaded.map((l) => l.x)),
      page: q.page, pageSize: q.pageSize, total: rows.length,
      devices: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize),
      statement: STATEMENT,
    };
  }

  /**
   * One computer's exposure, for its Security tab. computers:view, scoped
   * exactly as its findings and score (assertEndpointInScope, then
   * endpointVisibilityWhere); no write twin.
   */
  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] }, select: DEVICE_SELECT });
    if (!ep) throw new NotFoundException('Computer not found');
    const now = Date.now();
    const x = exposureOf(ep, now);
    const views = await this.feeds.views(now);
    const ranked = await this.ranked([{ x }], views);
    const byCve = new Map(x.cves.map((c) => [c.cve, c.updates]));
    return {
      version: VULNERABILITIES_VERSION, computedAt: new Date(now).toISOString(),
      state: x.state, stateLabel: DEVICE_STATE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? UNKNOWN_REASON_LABEL[x.reason] : null,
      scannedAt: iso(x.scannedAt), pendingUpdates: x.pendingUpdates,
      // On an unknown device these are its last report, shown as unconfirmed; never counted as exposure.
      counted: x.state === 'exposed',
      cves: ranked.map((r) => ({ cve: r.cve, kev: r.kev, epss: r.epss, cvss: r.cvss, updates: byCve.get(r.cve) ?? [] })),
      feeds: this.feedView(views),
      statement: STATEMENT,
    };
  }

  // ── Exports, audited ──────────────────────────────────────────────────────

  /**
   * The ranked CVE list or the device list, every row (refused above
   * EXPORT_MAX_ROWS, never cut), audited as REPORT_EXPORTED with logOrFail
   * before it leaves: ids, closed-list filters and counts only.
   */
  async export(actor: ActorContext, report: VulnReport, q: VulnQuery, format: ExportFormat): Promise<{ filename: string; body: string; contentType: string; rows: number }> {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const [loaded, views] = await Promise.all([this.load(s.where, now), this.feeds.views(now)]);
    let header: string[];
    let lines: unknown[][];
    let records: unknown[];
    if (report === 'security-vulnerabilities') {
      let rows = await this.ranked(loaded, views);
      if (q.kev) rows = rows.filter((r) => r.kev);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows;
      header = ['CVE', 'Devices exposed', 'Unconfirmed (stale scan)', 'KBs', 'CISA KEV', 'KEV date added', 'KEV due date', 'Known ransomware use', 'EPSS score', 'EPSS percentile'];
      lines = rows.map((r) => [
        r.cve, r.exposed, r.unconfirmed, r.kbs.join(' '), r.kev ? 'yes' : '', r.kev?.dateAdded ?? '', r.kev?.dueDate ?? '', r.kev ? (r.kev.ransomware ? 'known' : 'unknown') : '',
        r.epss?.score ?? '', r.epss?.percentile ?? '',
      ]);
    } else {
      const facts = await this.feeds.factsFor([...new Set(loaded.flatMap((l) => l.x.cves.map((c) => c.cve)))], views);
      let rows = this.deviceRows(loaded, facts);
      if (q.state) rows = rows.filter((r) => r.state === q.state);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows;
      header = ['Customer', 'Site', 'Device', 'Platform', 'Exposure', 'Why unknown', 'CVEs (fresh scan)', 'Unconfirmed CVEs (stale scan)', 'KEV CVEs', 'Highest EPSS', 'Pending updates', 'Last scan (UTC)'];
      lines = rows.map((r) => [
        r.customer?.name ?? '', r.site?.name ?? '', r.device.name, r.platform ?? '', r.stateLabel, r.reasonLabel ?? '',
        r.cves, r.unconfirmed, r.kev, r.topEpss ?? '', r.pendingUpdates, r.scannedAt ?? '',
      ]);
    }
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: s.auditCustomerId ?? undefined,
      resource: 'report', resourceId: report,
      meta: {
        report, format, rows: lines.length,
        filters: {
          customerId: q.customerId, siteId: q.siteId, kev: q.kev, state: q.state,
        },
        viaTechnicianAssignment: !!actor.technician,
      },
    });
    const stamp = new Date(now).toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (format === 'json') {
      const body = JSON.stringify({
        report, generatedAt: new Date(now).toISOString(), statement: STATEMENT,
        scope: { level: s.level, customer: s.customer, site: s.site },
        feeds: this.feedView(views), filters: { kev: q.kev, state: q.state }, rows: records,
      }, null, 2);
      return { filename: `${report}-${stamp}.json`, body, contentType: 'application/json; charset=utf-8', rows: lines.length };
    }
    const body = [header, ...lines].map((cells) => cells.map(csvCell).join(','));
    return { filename: `${report}-${stamp}.csv`, body: '\uFEFF' + body.join('\r\n') + '\r\n', contentType: 'text/csv; charset=utf-8', rows: lines.length };
  }

  private tooLarge() {
    return new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This export has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or filter and export again.` });
  }
}
