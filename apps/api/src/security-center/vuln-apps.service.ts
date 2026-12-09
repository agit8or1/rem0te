import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { PDF_MAX_DEVICES, ROLLUP_MAX_DEVICES, SecurityComplianceService, parseCenterQuery, type CenterQuery, type ExportFormat } from './security-compliance.service';
import {
  APPS_STATEMENT, APPS_VERSION, APP_REASONS, APP_REASON_LABEL, APP_STATES, APP_STATE_LABEL,
  appKeysOf, appPlatform, deviceAppExposure, summariseApps, tallyApps,
  type AppState,
} from './vuln-apps';
import { DISTRO_STATEMENT, DISTRO_STATE_LABEL, applyDistro, distroEcosystem, distroPackagesOf, tallyWithdrawn, type DistroExposure, type DistroMatch } from './vuln-distro';
import { VulnFeedService, type FeedView } from './feeds/vuln-feed.service';
import type { ReportThirdParty } from './security-report';

const PAGE_SIZE = 50;
const PAGE_SIZE_MAX = 100;
/** CVE ids shown per product row and per device match, at most; the count is always the whole. */
export const APP_CVES_SHOWN = 20;

type Query = Record<string, unknown>;
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
function intOf(v: unknown, min: number, max: number, fallback: number, name: string): number {
  const s = str(v);
  if (s === null) return fallback;
  const n = Number(s);
  if (!Number.isInteger(n) || n < min || n > max) throw new BadRequestException({ code: 'BAD_FILTER', message: `${name} must be a whole number from ${min} to ${max}.` });
  return n;
}

/**
 * 0.152 (sec.vuln-third-party-exports, §144): the third-party view's two
 * exports, by product and by device, the report keys a schedule names
 * (reports/schedule-formats.ts APP_EXPORT_REPORTS, in order).
 */
export const APP_EXPORTS = ['security-third-party', 'security-third-party-devices'] as const;
export type AppExport = (typeof APP_EXPORTS)[number];
/** Every exported match says what it is, in every row: a possible match, never a confirmed one. */
export const MATCH_LABEL = 'possible';
/**
 * 0.156 (sec.vuln-third-party-pdf): the most possible-match rows (product and
 * version) the Security & Compliance PDF prints. Above it the PDF is refused
 * (EXPORT_TOO_LARGE), never cut, as it is above PDF_MAX_DEVICES devices.
 */
export const PDF_MAX_THIRD_PARTY_PRODUCTS = 500;

export interface AppsQuery extends CenterQuery { view: 'products' | 'devices'; state: AppState | null; page: number; pageSize: number }

/** Parse and bound the query string. An unknown value is a 400, never widened into a default. */
export function parseAppsQuery(q: Query): AppsQuery {
  const view = str(q.view) ?? 'products';
  if (view !== 'products' && view !== 'devices') throw new BadRequestException({ code: 'BAD_FILTER', message: 'view must be "products" or "devices".' });
  const state = str(q.state);
  if (state !== null && !(APP_STATES as readonly string[]).includes(state)) throw new BadRequestException({ code: 'BAD_FILTER', message: `state must be one of: ${APP_STATES.join(', ')}.` });
  return {
    ...parseCenterQuery(q), view, state: state as AppState | null,
    page: intOf(q.page, 1, 10_000, 1, 'page'), pageSize: intOf(q.pageSize, 1, PAGE_SIZE_MAX, PAGE_SIZE, 'pageSize'),
  };
}

const SELECT = {
  id: true, name: true, hostname: true, platform: true,
  customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } },
  // 0.157 (§149): osCaption is the os-release name, read only to recognise a Linux release for the distribution's advisories.
  inventory: { select: { software: true, collectedAt: true, osCaption: true } },
} as const;

/**
 * Possible CVEs for third-party applications (0.148, sec.vuln-third-party,
 * §140; docs/vulnerabilities.md, "Third-party applications"). Reads only:
 * it writes nothing, and the stored NVD answers are VulnFeedService's.
 *
 * Two reads, each scoped as its neighbours are:
 *   - `list` (the Center's Vulnerabilities page, `security:view`) starts in
 *     the Center's scope() — the business, endpointVisibilityWhere and a
 *     grant carrying security:view — exactly as the Windows Update list does;
 *   - `forDevice` (the device's Security tab, `computers:view`) checks
 *     assertEndpointInScope, then endpointVisibilityWhere AND the id, as the
 *     device's vulnerabilities route does.
 *
 * A possible match is shown apart from Windows Update's exposure and build
 * matches, never counted as exposed, and never read by the scores, the KEV
 * exposure history or a webhook. Unknown is never "not vulnerable"
 * (vuln-apps.ts deviceAppExposure decides every Unknown first).
 */
@Injectable()
export class VulnAppsService {
  constructor(
    private readonly prisma: PrismaService, private readonly acl: AccessControlService,
    private readonly center: SecurityComplianceService, private readonly feeds: VulnFeedService,
    private readonly audit: AuditService,
  ) {}

  private feedOf(views: readonly FeedView[]) {
    const v = views.find((f) => f.feed === 'apps');
    return v
      ? { enabled: v.enabled, state: v.enabled ? v.state : 'off' as const, stateLabel: v.stateLabel, lastSuccessAt: v.lastSuccessAt, ageHours: v.ageHours, lastResult: v.lastResult }
      : { enabled: false, state: 'off' as const, stateLabel: 'Off', lastSuccessAt: null, ageHours: null, lastResult: null };
  }

  /** 0.157 (§149): the distribution advisory feed's state, as the page shows it. */
  private distroFeedOf(views: readonly FeedView[]) {
    const v = views.find((f) => f.feed === 'osv');
    return v
      ? { enabled: v.enabled, state: v.enabled ? v.state : 'off' as const, stateLabel: v.stateLabel, lastSuccessAt: v.lastSuccessAt, ageHours: v.ageHours, lastResult: v.lastResult }
      : { enabled: false, state: 'off' as const, stateLabel: 'Off', lastSuccessAt: null, ageHours: null, lastResult: null };
  }

  /**
   * Each device's possible matches (vuln-apps.ts deviceAppExposure, unchanged),
   * then, from 0.157 (§149), the distribution's word on its Linux packages
   * (vuln-distro.ts applyDistro): a CVE the distribution fixed in the
   * installed version is withdrawn, one it says affects it stays possible.
   * Windows and macOS devices pass through unchanged.
   */
  private async assess(devices: readonly { platform: string | null; inventory: { software: unknown; collectedAt: Date | null; osCaption: string | null } | null }[], views: readonly FeedView[], now: number): Promise<DistroExposure[]> {
    const feed = this.feedOf(views);
    const distroFeed = this.distroFeedOf(views);
    const keys = new Set<string>();
    const pkgKeys = new Set<string>();
    for (const d of devices) {
      const plat = appPlatform(d.platform);
      if (plat) for (const a of appKeysOf(d.inventory?.software ?? null, plat).apps) keys.add(a.key);
      if (plat === 'linux') for (const p of distroPackagesOf(d.inventory?.software ?? null, distroEcosystem(d.inventory?.osCaption)).values()) pkgKeys.add(p.key);
    }
    const [answers, distro] = await Promise.all([this.feeds.appAnswersFor([...keys], views), this.feeds.distroAnswersFor([...pkgKeys], views)]);
    return devices.map((d) => {
      const x = deviceAppExposure({ platform: d.platform, software: d.inventory?.software ?? null, inventoryAt: d.inventory?.collectedAt?.getTime() ?? null }, answers, feed.state, now);
      return applyDistro(x, { platform: d.platform, software: d.inventory?.software ?? null, osCaption: d.inventory?.osCaption ?? null }, distro, distroFeed.state);
    });
  }

  private matchOut(m: DistroMatch) {
    return {
      vendor: m.vendor, product: m.product, version: m.version, names: m.names, cveCount: m.cves.length, cves: m.cves.slice(0, APP_CVES_SHOWN), truncated: m.truncated,
      // 0.157 (§149): the distribution's word, each CVE with its advisory id. Affected stays possible; fixed is withdrawn from `cves`.
      package: m.package, distroAnswered: m.distroAnswered,
      distroAffected: m.distroAffected.slice(0, APP_CVES_SHOWN), distroFixed: m.distroFixed.slice(0, APP_CVES_SHOWN), distroFixedCount: m.distroFixed.length,
    };
  }

  private deviceOut(x: DistroExposure) {
    return {
      state: x.state, stateLabel: APP_STATE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? APP_REASON_LABEL[x.reason] : null,
      inventoryAt: x.inventoryAt === null ? null : new Date(x.inventoryAt).toISOString(),
      programs: x.programs, products: x.products, pending: x.pending, skipped: x.skipped,
      possible: x.state === 'possible' ? x.matches.length : 0,
      unconfirmed: x.reason === 'stale_inventory' ? x.matches.length : 0,
      // 0.157 (§149): CVEs and products the distribution says are fixed in the installed version, and whether its word was applied.
      fixedByDistribution: x.fixedByDistribution, withdrawnProducts: x.withdrawn.length,
      distro: { state: x.distro.state, label: DISTRO_STATE_LABEL[x.distro.state], ecosystem: x.distro.ecosystem },
    };
  }

  /** Possible matches across the visible devices: by product (most devices first), or by device, with counts by state. */
  async list(actor: ActorContext, q: AppsQuery) {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const views = await this.feeds.views(now);
    const devices = await this.prisma.endpoint.findMany({ where: s.where, select: SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: ROLLUP_MAX_DEVICES + 1 });
    if (devices.length > ROLLUP_MAX_DEVICES) throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    const xs = await this.assess(devices, views, now);
    const base = {
      version: APPS_VERSION, computedAt: new Date(now).toISOString(), level: s.level, customer: s.customer, site: s.site,
      feed: this.feedOf(views), summary: summariseApps(xs), statement: APPS_STATEMENT, view: q.view,
      page: q.page, pageSize: q.pageSize,
      // 0.157 (§149): the distribution advisory feed, and what it withdrew across the view.
      distro: {
        feed: this.distroFeedOf(views), statement: DISTRO_STATEMENT,
        devices: xs.filter((x) => x.fixedByDistribution > 0).length, cves: xs.reduce((n, x) => n + x.fixedByDistribution, 0),
      },
    };
    if (q.view === 'products') {
      const rows = tallyApps(xs);
      return {
        ...base, total: rows.length,
        products: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize).map((r) => ({
          vendor: r.vendor, product: r.product, version: r.version, names: r.names, devices: r.devices,
          cveCount: r.cves.length, cves: r.cves.slice(0, APP_CVES_SHOWN), truncated: r.truncated,
        })),
        // 0.157 (§149): products the distribution fixed on some device, never counted as possible there; the first 50.
        withdrawn: tallyWithdrawn(xs).slice(0, 50).map((r) => ({
          vendor: r.vendor, product: r.product, version: r.version, names: r.names, devices: r.devices,
          fixedCount: r.fixes.length, fixes: r.fixes.slice(0, APP_CVES_SHOWN),
        })),
      };
    }
    let rows = devices.map((d, i) => ({ d, x: xs[i] }));
    if (q.state) rows = rows.filter((r) => r.x.state === q.state);
    return {
      ...base, total: rows.length,
      devices: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize).map(({ d, x }) => ({
        device: { id: d.id, name: d.name ?? d.hostname ?? d.id }, customer: d.customer, site: d.site, ...this.deviceOut(x),
      })),
    };
  }

  /** One computer's possible third-party CVEs, for its Security tab. */
  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] }, select: SELECT });
    if (!ep) throw new NotFoundException('Computer not found');
    const now = Date.now();
    const views = await this.feeds.views(now);
    const [x] = await this.assess([ep], views, now);
    return {
      version: APPS_VERSION, computedAt: new Date(now).toISOString(), feed: this.feedOf(views), statement: APPS_STATEMENT,
      ...this.deviceOut(x), matches: x.matches.map((m) => this.matchOut(m)),
      // 0.157 (§149): products whose every possible CVE the distribution fixed in the installed version.
      withdrawn: x.withdrawn.map((m) => this.matchOut(m)), distroFeed: this.distroFeedOf(views), distroStatement: DISTRO_STATEMENT,
    };
  }
  // ── Exports, audited (0.152, sec.vuln-third-party-exports, §144) ─────────

  /**
   * The possible matches by product, or the devices with their third-party
   * state, every row: refused above EXPORT_MAX_ROWS (EXPORT_TOO_LARGE), never
   * cut. Read through the Center's scope() as list() is, so a person and a
   * schedule's owner export exactly what the view shows them. Every row and
   * the file's statement say "possible": a match is never written as
   * exposed or confirmed. Every CSV cell goes through csvCell. Audited as
   * REPORT_EXPORTED with logOrFail before it leaves (ids, closed filters and
   * counts; never a name, a program or a CVE); `via` names the schedule and
   * its recipient count, as the other vulnerability exports do.
   */
  async export(actor: ActorContext, report: AppExport, q: AppsQuery, format: ExportFormat, via?: { scheduleId: string; recipients: number }): Promise<{ filename: string; body: string; contentType: string; rows: number }> {
    if (!(APP_EXPORTS as readonly string[]).includes(report)) throw new BadRequestException({ code: 'BAD_FILTER', message: 'Unknown export.' });
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const views = await this.feeds.views(now);
    const devices = await this.prisma.endpoint.findMany({ where: s.where, select: SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: ROLLUP_MAX_DEVICES + 1 });
    if (devices.length > ROLLUP_MAX_DEVICES) throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    const xs = await this.assess(devices, views, now);
    let header: string[];
    let lines: unknown[][];
    let records: unknown[];
    if (report === 'security-third-party') {
      const rows = tallyApps(xs);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows.map((r) => ({
        match: MATCH_LABEL, vendor: r.vendor, product: r.product, version: r.version, names: r.names, devices: r.devices,
        cveCount: r.cves.length, cves: r.cves, truncated: r.truncated,
      }));
      header = ['Match', 'Program names', 'Vendor (guessed)', 'Product (guessed)', 'Version', 'Devices', 'Possible CVEs', 'Possible CVE ids', 'More CVEs than the feed returned'];
      lines = rows.map((r) => [MATCH_LABEL, r.names.join(' · '), r.vendor, r.product, r.version, r.devices, r.cves.length, r.cves.join(' '), r.truncated ? 'yes' : '']);
    } else {
      let rows = devices.map((d, i) => ({ d, x: xs[i] }));
      if (q.state) rows = rows.filter((r) => r.x.state === q.state);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows.map(({ d, x }) => ({
        match: MATCH_LABEL, device: { id: d.id, name: d.hostname || d.name }, customer: d.customer, site: d.site, platform: d.platform,
        ...this.deviceOut(x),
        possibleProducts: x.matches.map((m) => ({ match: MATCH_LABEL, vendor: m.vendor, product: m.product, version: m.version, cveCount: m.cves.length, cves: m.cves, truncated: m.truncated })),
      }));
      header = ['Match', 'Customer', 'Site', 'Device', 'Platform', 'Third-party state', 'Why unknown', 'Programs', 'Products looked up', 'Not yet answered', 'Possible matches', 'Unconfirmed (stale inventory)', 'Possible products', 'Inventory (UTC)'];
      lines = rows.map(({ d, x }) => {
        const o = this.deviceOut(x);
        return [
          MATCH_LABEL, d.customer?.name ?? '', d.site?.name ?? '', d.hostname || d.name, d.platform ?? '', o.stateLabel, o.reasonLabel ?? '',
          o.programs, o.products, o.pending, o.possible, o.unconfirmed,
          x.matches.map((m) => `${m.product} ${m.version} (${m.cves.length})`).join('; '), o.inventoryAt ?? '',
        ];
      });
    }
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: s.auditCustomerId ?? undefined,
      resource: 'report', resourceId: report,
      meta: {
        report, format, rows: lines.length, match: MATCH_LABEL,
        filters: { customerId: q.customerId, siteId: q.siteId, state: report === 'security-third-party-devices' ? q.state : null },
        viaTechnicianAssignment: !!actor.technician,
        ...(via ? { via: 'schedule', scheduleId: via.scheduleId, recipients: via.recipients } : {}),
      },
    });
    const stamp = new Date(now).toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (format === 'json') {
      const body = JSON.stringify({
        report, generatedAt: new Date(now).toISOString(), match: MATCH_LABEL, statement: APPS_STATEMENT,
        scope: { level: s.level, customer: s.customer, site: s.site },
        feed: this.feedOf(views), summary: summariseApps(xs),
        filters: { state: report === 'security-third-party-devices' ? q.state : null }, rows: records,
      }, null, 2);
      return { filename: `${report}-${stamp}.json`, body, contentType: 'application/json; charset=utf-8', rows: lines.length };
    }
    const body = [header, ...lines].map((cells) => cells.map(csvCell).join(','));
    return { filename: `${report}-${stamp}.csv`, body: '\ufeff' + body.join('\r\n') + '\r\n', contentType: 'text/csv; charset=utf-8', rows: lines.length };
  }

  // ── The PDF's section (0.156, sec.vuln-third-party-pdf, §148) ────────────

  /**
   * The third-party section of the Security & Compliance PDF, or null while
   * the third-party application feed is off (then the PDF has no section and
   * its bytes are what they were before 0.156). Read through the Center's
   * scope() exactly as the report's own figures are, so it covers the same
   * devices. Counts are devices by state (summariseApps), each Unknown reason
   * in words; the products are tallyApps' possible matches, all of them:
   * above PDF_MAX_THIRD_PARTY_PRODUCTS the report is refused, never cut.
   * Writes and audits nothing itself: the PDF's own REPORT_EXPORTED does.
   */
  async reportSection(actor: ActorContext, q: CenterQuery, now = Date.now()): Promise<ReportThirdParty | null> {
    const views = await this.feeds.views(now);
    const feed = this.feedOf(views);
    if (!feed.enabled) return null;
    const s = await this.center.scope(actor, q);
    const devices = await this.prisma.endpoint.findMany({ where: s.where, select: SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: PDF_MAX_DEVICES + 1 });
    if (devices.length > PDF_MAX_DEVICES) throw new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This report would list more than ${PDF_MAX_DEVICES} devices. Pick a customer or site and try again.` });
    const xs = await this.assess(devices, views, now);
    const rows = tallyApps(xs);
    if (rows.length > PDF_MAX_THIRD_PARTY_PRODUCTS) {
      throw new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This report's third-party section would list more than ${PDF_MAX_THIRD_PARTY_PRODUCTS} possible matches. Pick a customer or site, or export them (Vulnerabilities, Third-party), and try again.` });
    }
    const sum = summariseApps(xs);
    return {
      feed: feed.stateLabel, feedFetchedAt: feed.lastSuccessAt ? Date.parse(feed.lastSuccessAt) : null,
      devices: sum.devices, possible: sum.possible, noneFound: sum.noneFound, unknownTotal: sum.unknown, notAssessed: sum.notAssessed,
      unknown: APP_REASONS.filter((r) => sum.unknownBy[r] > 0).map((r) => ({ reason: APP_REASON_LABEL[r], devices: sum.unknownBy[r] })),
      products: rows.map((r) => ({ names: r.names.join(' · '), product: r.product, version: r.version, devices: r.devices, cves: r.cves.length, truncated: r.truncated })),
      statement: APPS_STATEMENT,
    };
  }

  private tooLarge() {
    return new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This export has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or filter and export again.` });
  }
}
