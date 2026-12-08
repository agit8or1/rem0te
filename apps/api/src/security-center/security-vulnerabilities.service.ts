import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import type { Prisma } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { CAP } from '../rbac/capabilities';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { ROLLUP_MAX_DEVICES, SecurityComplianceService, parseCenterQuery, type CenterQuery, type ExportFormat } from './security-compliance.service';
import {
  CVE_RE, DEVICE_STATES, DEVICE_STATE_LABEL, STATEMENT, UNKNOWN_REASON_LABEL, VULNERABILITIES_VERSION,
  rankCves, summarise, tallyCves,
  type CvssFacts, type DeviceState, type EpssFacts, type KevFacts, type RankedCve,
} from './vulnerabilities';
import { BUILD_REASON_LABEL, BUILD_STATE_LABEL, summariseBuilds, type BuildExposure } from './vuln-msrc';
import { KEV_CAUSES } from './kev-exposure';
import { VulnFeedService, type FeedView } from './feeds/vuln-feed.service';
import { VulnAssessService, VULN_DEVICE_SELECT, exposuresOf, type Assessed, type VulnDeviceRow } from './vuln-assess.service';
import { VulnExceptionsService, heldKey, type HeldVulnException } from './vuln-exceptions.service';
import type { KevStatus, VulnSource } from './vuln-exceptions';

const PAGE_SIZE = 50;
const PAGE_SIZE_MAX = 100;
/** Computers listed under one CVE's detail, at most (each list). */
export const CVE_DETAIL_MAX = 500;
export const VULN_REPORTS = ['security-vulnerabilities', 'security-vulnerable-devices'] as const;
export type VulnReport = (typeof VULN_REPORTS)[number];
/** 0.143 (sec.kev-exposure-center-view): the windows the Center's KEV exposure changes may be read over, and the bound. */
export const KEV_CHANGE_DAYS = [7, 30, 90] as const;
export const KEV_CHANGES_MAX = 100;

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
/** The KEV exposure changes query: the Center's scope and a window of 7, 30 or 90 days. */
export function parseKevChangesQuery(q: Query): CenterQuery & { days: number } {
  const days = intOf(q.days, 1, 90, 30, 'days');
  if (!(KEV_CHANGE_DAYS as readonly number[]).includes(days)) throw new BadRequestException({ code: 'BAD_FILTER', message: `days must be one of: ${KEV_CHANGE_DAYS.join(', ')}.` });
  return { ...parseCenterQuery(q), days };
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
const buildView = (b: BuildExposure) => ({
  state: b.state, stateLabel: BUILD_STATE_LABEL[b.state], reason: b.reason, reasonLabel: b.reason ? BUILD_REASON_LABEL[b.reason] : null,
  build: b.build, revision: b.revision, family: b.family,
});

/**
 * Vulnerability exposure across devices (0.125, sec.vulnerabilities, §118;
 * 0.143, §135; docs/vulnerabilities.md). Read-only: it writes nothing but
 * the audit row of an export.
 *
 * Every Center read starts in SecurityComplianceService.scope(): security:view
 * first, then the business (another business's id is a 404), then
 * endpointVisibilityWhere AND a grant carrying security:view. The device
 * route (forDevice) keeps computers:view, scoped as the device's findings and
 * score. Exposure is computed on read from each computer's stored scan by
 * vulnerabilities.ts and, apart from it, its build match by vuln-msrc.ts
 * (VulnAssessService); feed facts come only from a feed that is on; an
 * accepted risk (VulnExceptionsService) is shown beside an exposure and
 * never removes it from a count.
 */
@Injectable()
export class SecurityVulnerabilitiesService {
  constructor(
    private readonly prisma: PrismaService,
    private readonly acl: AccessControlService,
    private readonly audit: AuditService,
    private readonly center: SecurityComplianceService,
    private readonly feeds: VulnFeedService,
    private readonly assessor: VulnAssessService,
    private readonly exceptions: VulnExceptionsService,
  ) {}

  private async load(where: Prisma.EndpointWhereInput, views: readonly FeedView[], now: number): Promise<Assessed[]> {
    const devices = await this.prisma.endpoint.findMany({ where, select: VULN_DEVICE_SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: ROLLUP_MAX_DEVICES + 1 });
    if (devices.length > ROLLUP_MAX_DEVICES) {
      throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    }
    return this.assessor.assess(devices, views, now);
  }

  private feedView(views: readonly FeedView[]) {
    return views.map((v) => ({ feed: v.feed, label: v.label, enabled: v.enabled, state: v.state, stateLabel: v.stateLabel, lastSuccessAt: v.lastSuccessAt, ageHours: v.ageHours }));
  }

  /** Every CVE any exposure here names, its KEV status, and the exceptions that hold on each exposure. */
  private async held(list: readonly Assessed[], views: readonly FeedView[], now: number): Promise<{ held: Map<string, HeldVulnException>; kev: Map<string, KevStatus> }> {
    const cves = [...new Set(list.flatMap((a) => exposuresOf(a).map((e) => e.cve)))];
    const kev = await this.assessor.kevStatus(cves, views);
    return { held: await this.exceptions.holdingFor(list, kev, now), kev };
  }

  private async ranked(list: readonly Assessed[], views: readonly FeedView[], held: ReadonlyMap<string, HeldVulnException>): Promise<(RankedCve & { excepted: number })[]> {
    const tallies = tallyCves(list.map((l) => l.x), list.map((l) => l.b));
    const facts = await this.feeds.factsFor(tallies.map((t) => t.cve), views);
    const excepted = new Map<string, number>();
    for (const a of list) {
      const seen = new Set<string>();
      for (const e of exposuresOf(a)) {
        if (seen.has(e.cve) || !held.has(heldKey(a.d.id, e.cve, e.source))) continue;
        seen.add(e.cve);
        excepted.set(e.cve, (excepted.get(e.cve) ?? 0) + 1);
      }
    }
    return rankCves(tallies.map((t) => ({ ...t, kev: facts.kev.get(t.cve) ?? null, epss: facts.epss.get(t.cve) ?? null, cvss: facts.cvss.get(t.cve) ?? null })))
      .map((r) => ({ ...r, excepted: excepted.get(r.cve) ?? 0 }));
  }

  /** The CVEs the visible computers' pending updates (and, apart, their builds) name, ranked, with counts by device state. */
  async list(actor: ActorContext, q: VulnQuery) {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const views = await this.feeds.views(now);
    const loaded = await this.load(s.where, views, now);
    const { held } = await this.held(loaded, views, now);
    let rows = await this.ranked(loaded, views, held);
    if (q.kev) rows = rows.filter((r) => r.kev);
    const total = rows.length;
    return {
      version: VULNERABILITIES_VERSION, computedAt: new Date(now).toISOString(),
      level: s.level, customer: s.customer, site: s.site,
      summary: summarise(loaded.map((l) => l.x)),
      builds: summariseBuilds(loaded.map((l) => l.b)),
      excepted: held.size,
      feeds: this.feedView(views),
      page: q.page, pageSize: q.pageSize, total,
      cves: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize),
      canConfigure: actor.isPlatformAdmin || (actor.capabilities as string[]).includes(CAP.SECURITY_CONFIGURE),
      statement: STATEMENT,
    };
  }

  /**
   * One CVE: the computers a fresh scan says are exposed, those whose stale
   * scan named it (unconfirmed), and (apart) those whose build is missing
   * its fix; each with the exception that holds on it, if any, and whether
   * the caller may accept its risk.
   */
  async cve(actor: ActorContext, cveRaw: unknown, cq: CenterQuery) {
    const cve = parseCve(cveRaw);
    const s = await this.center.scope(actor, cq);
    const now = Date.now();
    const views = await this.feeds.views(now);
    const loaded = await this.load(s.where, views, now);
    const facts = await this.feeds.factsFor([cve], views);
    const { held, kev } = await this.held(loaded, views, now);
    const hit = (l: Assessed) => l.x.cves.find((c) => c.cve === cve);
    const bhit = (l: Assessed) => (l.b.state === 'matched' ? l.b.cves.find((c) => c.cve === cve) : undefined);
    const exposed = loaded.filter((l) => l.x.state === 'exposed' && hit(l));
    const unconfirmed = loaded.filter((l) => l.x.state === 'unknown' && hit(l));
    const matched = loaded.filter((l) => bhit(l));
    const canEp = await this.exceptions.configurable(actor, [...exposed, ...matched].map((l) => l.d.id));
    const one = (l: Assessed, source: VulnSource | null) => {
      const h = source ? held.get(heldKey(l.d.id, cve, source)) ?? null : null;
      return {
        device: { id: l.d.id, name: deviceName(l.d) }, customer: ref(l.d.customer), site: ref(l.d.site),
        state: l.x.state, stateLabel: DEVICE_STATE_LABEL[l.x.state], reason: l.x.reason, reasonLabel: l.x.reason ? UNKNOWN_REASON_LABEL[l.x.reason] : null,
        scannedAt: iso(l.x.scannedAt), updates: hit(l)?.updates ?? [],
        build: buildView(l.b), fix: bhit(l) ?? null,
        source, exception: h,
        canExcept: !!source && !h && canEp.has(l.d.id),
        canWiden: !!source && !!l.d.customerId && this.exceptions.wholeCustomer(actor, l.d.customerId, CAP.SECURITY_CONFIGURE),
      };
    };
    return {
      cve, computedAt: new Date(now).toISOString(), level: s.level, customer: s.customer, site: s.site,
      kev: facts.kev.get(cve) ?? null, epss: facts.epss.get(cve) ?? null, cvss: facts.cvss.get(cve) ?? null,
      kevStatus: kev.get(cve) ?? (await this.assessor.kevStatus([cve], views)).get(cve) ?? 'unknown',
      feeds: this.feedView(views),
      exposed: exposed.slice(0, CVE_DETAIL_MAX).map((l) => one(l, 'windows_update')), exposedTotal: exposed.length,
      unconfirmed: unconfirmed.slice(0, CVE_DETAIL_MAX).map((l) => one(l, null)), unconfirmedTotal: unconfirmed.length,
      buildMatched: matched.slice(0, CVE_DETAIL_MAX).map((l) => one(l, 'build_match')), buildMatchedTotal: matched.length,
      // Unknown computers that named nothing are still unknown about this CVE: counted, never "not exposed".
      unknown: loaded.filter((l) => l.x.state === 'unknown').length,
      buildUnknown: loaded.filter((l) => l.b.state === 'unknown').length,
      statement: STATEMENT,
    };
  }

  private deviceRows(loaded: readonly Assessed[], facts: { kev: Map<string, KevFacts>; epss: Map<string, EpssFacts>; cvss: Map<string, CvssFacts> }, held: ReadonlyMap<string, HeldVulnException>) {
    const order: Record<DeviceState, number> = { exposed: 0, unknown: 1, none_reported: 2, not_applicable: 3 };
    return loaded.map((a) => {
      const { d, x, b } = a;
      const counted = x.state === 'exposed' ? x.cves : [];
      const epss = counted.map((c) => facts.epss.get(c.cve)?.score).filter((n): n is number => typeof n === 'number');
      const cvss = [...counted.map((c) => c.cve), ...b.cves.map((c) => c.cve)].map((c) => facts.cvss.get(c)?.score).filter((n): n is number => typeof n === 'number');
      return {
        device: { id: d.id, name: deviceName(d) }, customer: ref(d.customer), site: ref(d.site), platform: d.platform,
        state: x.state, stateLabel: DEVICE_STATE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? UNKNOWN_REASON_LABEL[x.reason] : null,
        scannedAt: iso(x.scannedAt), pendingUpdates: x.pendingUpdates,
        // Only a decided (fresh) scan's CVEs are counted; an unknown device's last report is `unconfirmed`.
        cves: counted.length, unconfirmed: x.state === 'unknown' ? x.cves.length : 0,
        kev: counted.filter((c) => facts.kev.has(c.cve)).length,
        topEpss: epss.length ? Math.max(...epss) : null,
        topCvss: cvss.length ? Math.max(...cvss) : null,
        // 0.143: the build match, apart; and how many of this device's exposures are an accepted risk (still counted above).
        build: buildView(b), buildCves: b.state === 'matched' ? b.cves.length : 0,
        excepted: exposuresOf(a).filter((e) => held.has(heldKey(d.id, e.cve, e.source))).length,
      };
    }).sort((a, b) => order[a.state] - order[b.state] || b.kev - a.kev || (b.topEpss ?? -1) - (a.topEpss ?? -1) || b.cves - a.cves || b.buildCves - a.buildCves || a.device.name.localeCompare(b.device.name));
  }

  /** One page of the visible computers with their exposure: exposed first, then unknown, then none reported. */
  async devices(actor: ActorContext, q: VulnQuery) {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const views = await this.feeds.views(now);
    const loaded = await this.load(s.where, views, now);
    const facts = await this.feeds.factsFor([...new Set(loaded.flatMap((l) => [...l.x.cves.map((c) => c.cve), ...l.b.cves.map((c) => c.cve)]))], views);
    const { held } = await this.held(loaded, views, now);
    let rows = this.deviceRows(loaded, facts, held);
    if (q.state) rows = rows.filter((r) => r.state === q.state);
    return {
      level: s.level, customer: s.customer, site: s.site,
      summary: summarise(loaded.map((l) => l.x)),
      builds: summariseBuilds(loaded.map((l) => l.b)),
      page: q.page, pageSize: q.pageSize, total: rows.length,
      devices: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize),
      statement: STATEMENT,
    };
  }

  /**
   * 0.143 (sec.kev-exposure-center-view, §135): the recorded KEV exposure
   * changes across the visible computers, newest first, over the last 7, 30
   * or 90 days, at most KEV_CHANGES_MAX with `more`. Read-only. What is held
   * is said beside it: the KEV feed off or not fresh records nothing, and an
   * unknown computer is never "no new exposure".
   */
  async kevChanges(actor: ActorContext, q: CenterQuery & { days: number }) {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const views = await this.feeds.views(now);
    const kevFeed = views.find((v) => v.feed === 'kev');
    const since = new Date(now - q.days * 86_400_000);
    const [rows, loaded] = await Promise.all([
      this.prisma.securityKevExposureChange.findMany({
        where: { at: { gte: since }, endpoint: s.where },
        orderBy: [{ at: 'desc' }, { id: 'desc' }],
        take: KEV_CHANGES_MAX + 1,
        select: {
          id: true, cveId: true, exposed: true, cause: true, at: true, scannedAt: true, kevDateAdded: true, kevDueDate: true, ransomware: true,
          endpoint: { select: { id: true, name: true, hostname: true, customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } } } },
        },
      }),
      this.load(s.where, views, now),
    ]);
    const ymd = (d: Date | null) => (d ? d.toISOString().slice(0, 10) : null);
    const exposureUnknown = loaded.filter((l) => l.x.state === 'unknown').length;
    return {
      level: s.level, customer: s.customer, site: s.site, days: q.days, computedAt: new Date(now).toISOString(),
      feed: kevFeed ? { enabled: kevFeed.enabled, state: kevFeed.state, stateLabel: kevFeed.stateLabel, ageHours: kevFeed.ageHours } : null,
      // Nothing is recorded while the KEV feed is off or not fresh (kev-exposure.ts kevHold): the list may be missing changes.
      held: !kevFeed?.enabled ? 'feed_off' : kevFeed.state !== 'fresh' ? 'feed_not_fresh' : null,
      devices: loaded.length,
      unknown: exposureUnknown,
      notAssessed: loaded.filter((l) => l.x.state === 'not_applicable').length,
      more: rows.length > KEV_CHANGES_MAX,
      changes: rows.slice(0, KEV_CHANGES_MAX).map((r) => ({
        id: r.id, cve: r.cveId, exposed: r.exposed, cause: (KEV_CAUSES as readonly string[]).includes(r.cause) ? r.cause : 'offered',
        at: r.at.toISOString(), scannedAt: r.scannedAt.toISOString(),
        kev: r.exposed ? { dateAdded: ymd(r.kevDateAdded), dueDate: ymd(r.kevDueDate), ransomware: r.ransomware === true } : null,
        device: { id: r.endpoint.id, name: deviceName(r.endpoint) }, customer: ref(r.endpoint.customer), site: ref(r.endpoint.site),
      })),
      statement: 'A change is recorded when a fresh Windows Update scan starts or stops naming a CVE in the CISA KEV catalogue, or the catalogue drops it. Nothing is recorded while the KEV feed is off or not current, or for a device whose exposure is unknown: an empty list is not "no new exposure".',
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
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] }, select: VULN_DEVICE_SELECT });
    if (!ep) throw new NotFoundException('Computer not found');
    const now = Date.now();
    const views = await this.feeds.views(now);
    const [a] = await this.assessor.assess([ep as VulnDeviceRow], views, now);
    const { x, b } = a;
    const { held } = await this.held([a], views, now);
    const ranked = await this.ranked([a], views, held);
    const byCve = new Map(x.cves.map((c) => [c.cve, c.updates]));
    const byBuild = new Map(b.cves.map((c) => [c.cve, c]));
    const canExcept = (await this.exceptions.configurable(actor, [ep.id])).has(ep.id);
    return {
      version: VULNERABILITIES_VERSION, computedAt: new Date(now).toISOString(),
      state: x.state, stateLabel: DEVICE_STATE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? UNKNOWN_REASON_LABEL[x.reason] : null,
      scannedAt: iso(x.scannedAt), pendingUpdates: x.pendingUpdates,
      // On an unknown device these are its last report, shown as unconfirmed; never counted as exposure.
      counted: x.state === 'exposed',
      build: buildView(b),
      cves: ranked.map((r) => ({
        cve: r.cve, kev: r.kev, epss: r.epss, cvss: r.cvss, updates: byCve.get(r.cve) ?? [],
        windowsUpdate: byCve.has(r.cve), buildMatch: byBuild.get(r.cve) ?? null,
        exception: (x.state === 'exposed' && byCve.has(r.cve) ? held.get(heldKey(ep.id, r.cve, 'windows_update')) : undefined)
          ?? (byBuild.has(r.cve) ? held.get(heldKey(ep.id, r.cve, 'build_match')) : undefined) ?? null,
      })),
      canExcept,
      canWiden: canExcept && !!ep.customerId && this.exceptions.wholeCustomer(actor, ep.customerId, CAP.SECURITY_CONFIGURE),
      feeds: this.feedView(views),
      statement: STATEMENT,
    };
  }

  // ── Exports, audited ──────────────────────────────────────────────────────

  /**
   * The ranked CVE list or the device list, every row (refused above
   * EXPORT_MAX_ROWS, never cut), audited as REPORT_EXPORTED with logOrFail
   * before it leaves: ids, closed-list filters and counts only.
   *
   * 0.146 (sec.reports-vulnerability-exports-schedule, §138): a report
   * schedule attaches this same export, evaluated as its owner rebuilt from
   * the database; `via` names the schedule and its recipient count in the
   * audit meta. Above the cap a scheduled export is refused exactly as a
   * download is, before anything is audited or sent.
   */
  async export(actor: ActorContext, report: VulnReport, q: VulnQuery, format: ExportFormat, via?: { scheduleId: string; recipients: number }): Promise<{ filename: string; body: string; contentType: string; rows: number }> {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const views = await this.feeds.views(now);
    const loaded = await this.load(s.where, views, now);
    const { held } = await this.held(loaded, views, now);
    let header: string[];
    let lines: unknown[][];
    let records: unknown[];
    if (report === 'security-vulnerabilities') {
      let rows = await this.ranked(loaded, views, held);
      if (q.kev) rows = rows.filter((r) => r.kev);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows;
      header = ['CVE', 'Devices exposed', 'Unconfirmed (stale scan)', 'Build matches', 'Accepted risk (still exposed)', 'KBs', 'CISA KEV', 'KEV date added', 'KEV due date', 'Known ransomware use', 'EPSS score', 'EPSS percentile', 'CVSS score', 'CVSS version', 'CVSS severity'];
      lines = rows.map((r) => [
        r.cve, r.exposed, r.unconfirmed, r.buildMatched, r.excepted, r.kbs.join(' '), r.kev ? 'yes' : '', r.kev?.dateAdded ?? '', r.kev?.dueDate ?? '', r.kev ? (r.kev.ransomware ? 'known' : 'unknown') : '',
        r.epss?.score ?? '', r.epss?.percentile ?? '', r.cvss?.score ?? '', r.cvss?.version ?? '', r.cvss?.severity ?? '',
      ]);
    } else {
      const facts = await this.feeds.factsFor([...new Set(loaded.flatMap((l) => [...l.x.cves.map((c) => c.cve), ...l.b.cves.map((c) => c.cve)]))], views);
      let rows = this.deviceRows(loaded, facts, held);
      if (q.state) rows = rows.filter((r) => r.state === q.state);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows;
      header = ['Customer', 'Site', 'Device', 'Platform', 'Exposure', 'Why unknown', 'CVEs (fresh scan)', 'Unconfirmed CVEs (stale scan)', 'KEV CVEs', 'Highest EPSS', 'Highest CVSS', 'Build match', 'Why the build is unknown', 'Build-matched CVEs', 'Accepted risks (still exposed)', 'Pending updates', 'Last scan (UTC)'];
      lines = rows.map((r) => [
        r.customer?.name ?? '', r.site?.name ?? '', r.device.name, r.platform ?? '', r.stateLabel, r.reasonLabel ?? '',
        r.cves, r.unconfirmed, r.kev, r.topEpss ?? '', r.topCvss ?? '', r.build.stateLabel, r.build.reasonLabel ?? '', r.buildCves, r.excepted, r.pendingUpdates, r.scannedAt ?? '',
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
        ...(via ? { via: 'schedule', scheduleId: via.scheduleId, recipients: via.recipients } : {}),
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
    return { filename: `${report}-${stamp}.csv`, body: '﻿' + body.join('\r\n') + '\r\n', contentType: 'text/csv; charset=utf-8', rows: lines.length };
  }

  private tooLarge() {
    return new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This export has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or filter and export again.` });
  }
}
