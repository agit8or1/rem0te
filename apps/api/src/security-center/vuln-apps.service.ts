import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ROLLUP_MAX_DEVICES, SecurityComplianceService, parseCenterQuery, type CenterQuery } from './security-compliance.service';
import {
  APPS_STATEMENT, APPS_VERSION, APP_REASON_LABEL, APP_STATES, APP_STATE_LABEL,
  appKeysOf, appPlatform, deviceAppExposure, summariseApps, tallyApps,
  type AppExposure, type AppState,
} from './vuln-apps';
import { VulnFeedService, type FeedView } from './feeds/vuln-feed.service';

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
  inventory: { select: { software: true, collectedAt: true } },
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
  ) {}

  private feedOf(views: readonly FeedView[]) {
    const v = views.find((f) => f.feed === 'apps');
    return v
      ? { enabled: v.enabled, state: v.enabled ? v.state : 'off' as const, stateLabel: v.stateLabel, lastSuccessAt: v.lastSuccessAt, ageHours: v.ageHours, lastResult: v.lastResult }
      : { enabled: false, state: 'off' as const, stateLabel: 'Off', lastSuccessAt: null, ageHours: null, lastResult: null };
  }

  private async assess(devices: readonly { platform: string | null; inventory: { software: unknown; collectedAt: Date | null } | null }[], views: readonly FeedView[], now: number): Promise<AppExposure[]> {
    const feed = this.feedOf(views);
    const keys = new Set<string>();
    for (const d of devices) {
      const plat = appPlatform(d.platform);
      if (plat) for (const a of appKeysOf(d.inventory?.software ?? null, plat).apps) keys.add(a.key);
    }
    const answers = await this.feeds.appAnswersFor([...keys], views);
    return devices.map((d) => deviceAppExposure({ platform: d.platform, software: d.inventory?.software ?? null, inventoryAt: d.inventory?.collectedAt?.getTime() ?? null }, answers, feed.state, now));
  }

  private matchOut(m: AppExposure['matches'][number]) {
    return { vendor: m.vendor, product: m.product, version: m.version, names: m.names, cveCount: m.cves.length, cves: m.cves.slice(0, APP_CVES_SHOWN), truncated: m.truncated };
  }

  private deviceOut(x: AppExposure) {
    return {
      state: x.state, stateLabel: APP_STATE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? APP_REASON_LABEL[x.reason] : null,
      inventoryAt: x.inventoryAt === null ? null : new Date(x.inventoryAt).toISOString(),
      programs: x.programs, products: x.products, pending: x.pending, skipped: x.skipped,
      possible: x.state === 'possible' ? x.matches.length : 0,
      unconfirmed: x.reason === 'stale_inventory' ? x.matches.length : 0,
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
    };
    if (q.view === 'products') {
      const rows = tallyApps(xs);
      return {
        ...base, total: rows.length,
        products: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize).map((r) => ({
          vendor: r.vendor, product: r.product, version: r.version, names: r.names, devices: r.devices,
          cveCount: r.cves.length, cves: r.cves.slice(0, APP_CVES_SHOWN), truncated: r.truncated,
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
    };
  }
}
