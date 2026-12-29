import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ROLLUP_MAX_DEVICES, SecurityComplianceService, parseLevelQuery, type CenterQuery } from './security-compliance.service';
import {
  DEVICE_LIFECYCLE_LABEL, DEVICE_LIFECYCLE_STATES, LIFECYCLE_CATALOG, LIFECYCLE_REASON_LABEL, LIFECYCLE_SOON_DAYS, LIFECYCLE_STATE_LABEL,
  LIFECYCLE_STATEMENT, LIFECYCLE_TABLE_REVIEWED, LIFECYCLE_VERSION, dateText, deviceLifecycle, summariseLifecycle, tallyLifecycle,
  type DeviceLifecycle, type DeviceLifecycleState, type LifecycleMatch,
} from './app-lifecycle';

const PAGE_SIZE = 50;
const PAGE_SIZE_MAX = 100;

type Query = Record<string, unknown>;
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
function intOf(v: unknown, min: number, max: number, fallback: number, name: string): number {
  const s = str(v);
  if (s === null) return fallback;
  const n = Number(s);
  if (!Number.isInteger(n) || n < min || n > max) throw new BadRequestException({ code: 'BAD_FILTER', message: `${name} must be a whole number from ${min} to ${max}.` });
  return n;
}

export interface LifecycleQuery extends CenterQuery { view: 'products' | 'devices'; state: DeviceLifecycleState | null; page: number; pageSize: number }

/**
 * Parse and bound the query string. An unknown value is a 400, never widened
 * into a default. A Platform Admin may name a tenant (parseLevelQuery); for
 * anyone else scope() answers 404, as the Center's other level views do.
 */
export function parseLifecycleQuery(q: Query): LifecycleQuery {
  const view = str(q.view) ?? 'products';
  if (view !== 'products' && view !== 'devices') throw new BadRequestException({ code: 'BAD_FILTER', message: 'view must be "products" or "devices".' });
  const state = str(q.state);
  if (state !== null && !(DEVICE_LIFECYCLE_STATES as readonly string[]).includes(state)) throw new BadRequestException({ code: 'BAD_FILTER', message: `state must be one of: ${DEVICE_LIFECYCLE_STATES.join(', ')}.` });
  return {
    ...parseLevelQuery(q), view, state: state as DeviceLifecycleState | null,
    page: intOf(q.page, 1, 10_000, 1, 'page'), pageSize: intOf(q.pageSize, 1, PAGE_SIZE_MAX, PAGE_SIZE, 'pageSize'),
  };
}

const SELECT = {
  id: true, name: true, hostname: true, platform: true,
  customer: { select: { id: true, name: true } }, site: { select: { id: true, name: true } },
  inventory: { select: { software: true, collectedAt: true } },
} as const;

/** The table itself, as the page shows it under "Sources": every product, its lines, dates and sources. */
export function catalogOut() {
  return LIFECYCLE_CATALOG.map((p) => ({
    id: p.id, vendor: p.vendor, product: p.product, source: p.source, checked: p.checked,
    lines: p.lines.map((l) => ({ line: l.line, label: l.label, endsOn: l.endsOn, endsOnText: dateText(l.endsOn), source: l.source ?? p.source })),
  }));
}

/**
 * Installed-application end of support (0.242, sec.app-lifecycle, §238;
 * docs/vulnerabilities.md, "Application end of support"). Reads only: it
 * writes nothing, stores nothing and asks no outside service; the table is
 * app-lifecycle.ts, bundled.
 *
 * Two reads, each scoped as the third-party CVE view beside it is:
 *   - `list` (the Vulnerabilities page, `security:view`) starts in the
 *     Center's scope(): the business, endpointVisibilityWhere and a grant
 *     carrying security:view;
 *   - `forDevice` (the device's Security tab, `computers:view`) checks
 *     assertEndpointInScope, then endpointVisibilityWhere AND the id.
 */
@Injectable()
export class AppLifecycleService {
  constructor(private readonly prisma: PrismaService, private readonly acl: AccessControlService, private readonly center: SecurityComplianceService) {}

  private assess(devices: readonly { platform: string | null; inventory: { software: unknown; collectedAt: Date | null } | null }[], now: number): DeviceLifecycle[] {
    return devices.map((d) => deviceLifecycle({ platform: d.platform, software: d.inventory?.software ?? null, inventoryAt: d.inventory?.collectedAt?.getTime() ?? null }, now));
  }

  private matchOut(m: LifecycleMatch) {
    return {
      productId: m.productId, vendor: m.vendor, product: m.product, name: m.name, version: m.version, line: m.line, label: m.label,
      state: m.state, stateLabel: LIFECYCLE_STATE_LABEL[m.state], endsOn: m.endsOn, endsOnText: m.endsOn ? dateText(m.endsOn) : null,
      precision: m.precision, daysLeft: m.daysLeft, source: m.source, checked: m.checked, detail: m.detail,
    };
  }

  private deviceOut(x: DeviceLifecycle) {
    return {
      state: x.state, stateLabel: DEVICE_LIFECYCLE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? LIFECYCLE_REASON_LABEL[x.reason] : null,
      inventoryAt: x.inventoryAt === null ? null : new Date(x.inventoryAt).toISOString(),
      programs: x.programs, recognised: x.matches.length, notInCatalog: x.notInCatalog,
      // A stale inventory's matches are shown but not counted: the device is Unknown.
      ended: x.state === 'unknown' ? 0 : x.ended, ending: x.state === 'unknown' ? 0 : x.ending,
    };
  }

  private base(now: number) {
    return { version: LIFECYCLE_VERSION, computedAt: new Date(now).toISOString(), tableReviewed: LIFECYCLE_TABLE_REVIEWED, soonDays: LIFECYCLE_SOON_DAYS, statement: LIFECYCLE_STATEMENT };
  }

  /** Product lines past or near end of support across the visible devices, or the devices by state. */
  async list(actor: ActorContext, q: LifecycleQuery) {
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const devices = await this.prisma.endpoint.findMany({ where: s.where, select: SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: ROLLUP_MAX_DEVICES + 1 });
    if (devices.length > ROLLUP_MAX_DEVICES) throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    const xs = this.assess(devices, now);
    const base = {
      ...this.base(now), level: s.level, customer: s.customer, site: s.site, summary: summariseLifecycle(xs), view: q.view, page: q.page, pageSize: q.pageSize,
      catalog: catalogOut(),
    };
    if (q.view === 'products') {
      const rows = tallyLifecycle(xs);
      return {
        ...base, total: rows.length,
        products: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize).map((r) => ({ ...r, stateLabel: LIFECYCLE_STATE_LABEL[r.state], endsOnText: dateText(r.endsOn) })),
      };
    }
    let rows = devices.map((d, i) => ({ d, x: xs[i] }));
    if (q.state) rows = rows.filter((r) => r.x.state === q.state);
    return {
      ...base, total: rows.length,
      devices: rows.slice((q.page - 1) * q.pageSize, q.page * q.pageSize).map(({ d, x }) => ({
        device: { id: d.id, name: d.name ?? d.hostname ?? d.id }, customer: d.customer, site: d.site, ...this.deviceOut(x),
        worst: x.matches.filter((m) => m.state === 'ended' || m.state === 'ending').slice(0, 3).map((m) => ({ label: m.label, state: m.state, endsOn: m.endsOn, endsOnText: m.endsOn ? dateText(m.endsOn) : null })),
      })),
    };
  }

  /** One computer's recognised applications with their end of support, for its Security tab. */
  async forDevice(actor: ActorContext, endpointId: string) {
    this.acl.assertCapability(actor, 'computers:view');
    await this.acl.assertEndpointInScope(actor, endpointId, 'computers:view');
    const ep = await this.prisma.endpoint.findFirst({ where: { AND: [this.acl.endpointVisibilityWhere(actor), { id: endpointId }] }, select: SELECT });
    if (!ep) throw new NotFoundException('Computer not found');
    const now = Date.now();
    const [x] = this.assess([ep], now);
    return { ...this.base(now), ...this.deviceOut(x), matches: x.matches.map((m) => this.matchOut(m)) };
  }
}
