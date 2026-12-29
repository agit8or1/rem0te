import { BadRequestException, Injectable, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { csvCell, EXPORT_MAX_ROWS } from '../endpoints/endpoint-list.service';
import { PDF_MAX_DEVICES, ROLLUP_MAX_DEVICES, SecurityComplianceService, parseLevelQuery, type CenterQuery, type ExportFormat } from './security-compliance.service';
import {
  DEVICE_LIFECYCLE_LABEL, DEVICE_LIFECYCLE_STATES, LIFECYCLE_CATALOG, LIFECYCLE_REASONS, LIFECYCLE_REASON_LABEL, LIFECYCLE_REPORTING_NOTE, LIFECYCLE_SOON_DAYS, LIFECYCLE_STATE_LABEL,
  LIFECYCLE_STATEMENT, LIFECYCLE_TABLE_REVIEWED, LIFECYCLE_VERSION, dateSpan, dateText, deviceLifecycle, summariseLifecycle, tallyLifecycle,
  type DeviceLifecycle, type DeviceLifecycleState, type LifecycleMatch,
} from './app-lifecycle';
import type { ReportAppLifecycle } from './security-report';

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

/**
 * 0.251 (sec.app-lifecycle-exports, §252): the End of support view's two
 * exports, by product line and by device, the report keys a schedule names
 * (reports/schedule-formats.ts LIFECYCLE_EXPORT_REPORTS, in order).
 */
export const LIFECYCLE_EXPORTS = ['security-app-lifecycle', 'security-app-lifecycle-devices'] as const;
export type LifecycleExport = (typeof LIFECYCLE_EXPORTS)[number];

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
  constructor(
    private readonly prisma: PrismaService, private readonly acl: AccessControlService,
    private readonly center: SecurityComplianceService, private readonly audit: AuditService,
  ) {}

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

  // ── Exports, audited (0.251, sec.app-lifecycle-exports, §252) ────────────

  /**
   * The product lines past or near end of support, or the devices with their
   * state, every row: refused above EXPORT_MAX_ROWS (EXPORT_TOO_LARGE), never
   * cut. Read through the Center's scope() exactly as list() is (the same
   * business, site, tenant and device-state filter), so a person and a
   * schedule's owner export what the view shows them. Every row carries its
   * state, its dates and the vendor's page. Unknown stays Unknown: a device
   * whose answer is not decided has no ended or ending count (blank in CSV,
   * null in JSON), and nothing unrecognised is ever written as supported.
   * Every CSV cell goes through csvCell. Audited as REPORT_EXPORTED with
   * logOrFail before it leaves (ids, closed filters and counts; never a
   * name, a program or a date); `via` names the schedule and its recipients.
   */
  async export(actor: ActorContext, report: LifecycleExport, q: LifecycleQuery, format: ExportFormat, via?: { scheduleId: string; recipients: number }): Promise<{ filename: string; body: string; contentType: string; rows: number }> {
    if (!(LIFECYCLE_EXPORTS as readonly string[]).includes(report)) throw new BadRequestException({ code: 'BAD_FILTER', message: 'Unknown export.' });
    const s = await this.center.scope(actor, q);
    const now = Date.now();
    const devices = await this.prisma.endpoint.findMany({ where: s.where, select: SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: ROLLUP_MAX_DEVICES + 1 });
    if (devices.length > ROLLUP_MAX_DEVICES) throw new BadRequestException({ code: 'TOO_MANY_DEVICES', message: `More than ${ROLLUP_MAX_DEVICES} devices in this view. Pick a customer.` });
    const xs = this.assess(devices, now);
    const vendorOf = new Map(LIFECYCLE_CATALOG.map((p) => [p.id, p.vendor]));
    const devicesReport = report === 'security-app-lifecycle-devices';
    let header: string[];
    let lines: unknown[][];
    let records: unknown[];
    if (!devicesReport) {
      const rows = tallyLifecycle(xs);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows.map((r) => ({
        state: r.state, stateLabel: LIFECYCLE_STATE_LABEL[r.state], productId: r.productId, vendor: vendorOf.get(r.productId) ?? null, product: r.product,
        line: r.line, label: r.label, endsOn: r.endsOn, endsOnText: dateText(r.endsOn), precision: dateSpan(r.endsOn)?.precision ?? null,
        devices: r.devices, names: r.names, source: r.source, checked: r.checked,
      }));
      header = ['State', 'Product line', 'Vendor', 'Product', 'End of support', 'End of support (date)', 'Date precision', 'Devices', 'As installed', 'Vendor source', 'Checked'];
      lines = rows.map((r) => [
        LIFECYCLE_STATE_LABEL[r.state], r.label, vendorOf.get(r.productId) ?? '', r.product, dateText(r.endsOn), r.endsOn, dateSpan(r.endsOn)?.precision ?? '',
        r.devices, r.names.join(' · '), r.source, r.checked,
      ]);
    } else {
      let rows = devices.map((d, i) => ({ d, x: xs[i] }));
      if (q.state) rows = rows.filter((r) => r.x.state === q.state);
      if (rows.length > EXPORT_MAX_ROWS) throw this.tooLarge();
      records = rows.map(({ d, x }) => ({
        device: { id: d.id, name: d.hostname || d.name }, customer: d.customer, site: d.site, platform: d.platform,
        ...this.exportCounts(x),
        applications: x.matches.map((m) => ({ ...this.matchOut(m), confirmed: x.reason !== 'stale_inventory' && x.reason !== 'table_stale' })),
      }));
      header = ['Customer', 'Site', 'Device', 'Platform', 'State', 'Why unknown', 'Inventory (UTC)', 'Programs', 'Recognised', 'Not in the table', 'Past end of support', 'Ending soon', 'Applications (state, end of support, vendor source)'];
      lines = rows.map(({ d, x }) => {
        const o = this.exportCounts(x);
        const blank = (n: number | null) => (n === null ? '' : n);
        const unconfirmed = x.reason === 'stale_inventory' || x.reason === 'table_stale';
        return [
          d.customer?.name ?? '', d.site?.name ?? '', d.hostname || d.name, d.platform ?? '', o.stateLabel, o.reasonLabel ?? '', o.inventoryAt ?? '',
          blank(o.programs), blank(o.recognised), blank(o.notInCatalog), blank(o.ended), blank(o.ending),
          x.matches.map((m) => `${m.label ?? m.name}: ${LIFECYCLE_STATE_LABEL[m.state]}${m.endsOn ? ` ${dateText(m.endsOn)}` : ''}${unconfirmed ? ' (unconfirmed)' : ''} <${m.source}>`).join('; '),
        ];
      });
    }
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: s.auditCustomerId ?? undefined,
      resource: 'report', resourceId: report,
      meta: {
        report, format, rows: lines.length,
        filters: { tenantId: q.tenantId ?? null, customerId: q.customerId, siteId: q.siteId, state: devicesReport ? q.state : null },
        viaTechnicianAssignment: !!actor.technician,
        ...(via ? { via: 'schedule', scheduleId: via.scheduleId, recipients: via.recipients } : {}),
      },
    });
    const stamp = new Date(now).toISOString().slice(0, 16).replace(/[:T]/g, '-');
    if (format === 'json') {
      const body = JSON.stringify({
        report, generatedAt: new Date(now).toISOString(), reporting: LIFECYCLE_REPORTING_NOTE, statement: LIFECYCLE_STATEMENT,
        tableReviewed: LIFECYCLE_TABLE_REVIEWED, soonDays: LIFECYCLE_SOON_DAYS, version: LIFECYCLE_VERSION,
        scope: { level: s.level, tenant: s.tenant, customer: s.customer, site: s.site },
        summary: summariseLifecycle(xs), filters: { state: devicesReport ? q.state : null }, rows: records,
      }, null, 2);
      return { filename: `${report}-${stamp}.json`, body, contentType: 'application/json; charset=utf-8', rows: lines.length };
    }
    const body = [header, ...lines].map((cells) => cells.map(csvCell).join(','));
    return { filename: `${report}-${stamp}.csv`, body: '\ufeff' + body.join('\r\n') + '\r\n', contentType: 'text/csv; charset=utf-8', rows: lines.length };
  }

  /**
   * A device's figures as an export writes them: a count that was not read
   * (no inventory, not Windows) is null, and an Unknown or Not assessed
   * device has no ended or ending count at all, so a blank is never read as
   * "none past end of support".
   */
  private exportCounts(x: DeviceLifecycle) {
    const decided = x.state !== 'unknown' && x.state !== 'not_assessed';
    const read = x.reason !== 'no_inventory' && x.reason !== 'not_windows';
    return {
      state: x.state, stateLabel: DEVICE_LIFECYCLE_LABEL[x.state], reason: x.reason, reasonLabel: x.reason ? LIFECYCLE_REASON_LABEL[x.reason] : null,
      inventoryAt: x.inventoryAt === null ? null : new Date(x.inventoryAt).toISOString(),
      programs: read ? x.programs : null, recognised: read ? x.matches.length : null, notInCatalog: read ? x.notInCatalog : null,
      ended: decided ? x.ended : null, ending: decided ? x.ending : null,
    };
  }

  // ── The PDF's section (0.251, §252) ──────────────────────────────────────

  /**
   * The Security & Compliance PDF's "Application end of support" section,
   * read through the Center's scope() exactly as the report's own figures
   * are, so it covers the same devices. The table is bundled, so there is no
   * switch: every report has the section. Above PDF_MAX_DEVICES it is
   * refused, never cut (the report's own read refuses first). The rows are
   * tallyLifecycle's, bounded by the table itself. Writes and audits nothing:
   * the PDF's own REPORT_EXPORTED does.
   */
  async reportSection(actor: ActorContext, q: CenterQuery, now = Date.now()): Promise<ReportAppLifecycle> {
    const s = await this.center.scope(actor, q);
    const devices = await this.prisma.endpoint.findMany({ where: s.where, select: SELECT, orderBy: [{ hostname: 'asc' }, { name: 'asc' }, { id: 'asc' }], take: PDF_MAX_DEVICES + 1 });
    if (devices.length > PDF_MAX_DEVICES) throw new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This report would list more than ${PDF_MAX_DEVICES} devices. Pick a customer or site and try again.` });
    const xs = this.assess(devices, now);
    const sum = summariseLifecycle(xs);
    return {
      tableReviewed: LIFECYCLE_TABLE_REVIEWED, soonDays: LIFECYCLE_SOON_DAYS,
      devices: sum.devices, ended: sum.ended, ending: sum.ending, noneFound: sum.noneFound, unknownTotal: sum.unknown, notAssessed: sum.notAssessed,
      unknown: LIFECYCLE_REASONS.filter((r) => sum.unknownBy[r] > 0).map((r) => ({ reason: LIFECYCLE_REASON_LABEL[r], devices: sum.unknownBy[r] })),
      rows: tallyLifecycle(xs).map((r) => ({ label: r.label, state: LIFECYCLE_STATE_LABEL[r.state], endsOn: dateText(r.endsOn), devices: r.devices, source: r.source })),
      reporting: LIFECYCLE_REPORTING_NOTE, statement: LIFECYCLE_STATEMENT,
    };
  }

  private tooLarge() {
    return new BadRequestException({ code: 'EXPORT_TOO_LARGE', message: `This export has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or filter and export again.` });
  }
}
