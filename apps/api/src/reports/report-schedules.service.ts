import { BadRequestException, ForbiddenException, HttpException, Injectable, Logger, NotFoundException, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma, type ReportSchedule } from '@prisma/client';
import { z } from 'zod';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { AccessControlService, type ActorContext } from '../rbac/access-control.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { CAP, type Capability } from '../rbac/capabilities';
import { PublicUrlService } from '../platform/public-url.service';
import { EmailService } from '../email/email.service';
import { reportFailedMail, reportMail } from '../email/mail-content';
import { activePause } from '../containment/pause';
import { mayManageNotifications } from '../monitoring/notify-who';
import { PERIOD_DAYS, ReportsService, SILENT_DAYS, type ReportKey, type ReportQuery } from './reports.service';
import { SecurityReportsService, SECURITY_SUMMARY_REPORT } from '../security-center/security-reports.service';
import { SecurityComplianceService, parseFindingsQuery, type FindingsQuery } from '../security-center/security-compliance.service';
import { SecurityVulnerabilitiesService, parseVulnQuery, type VulnQuery } from '../security-center/security-vulnerabilities.service';
import { VulnAppsService, parseAppsQuery, type AppsQuery } from '../security-center/vuln-apps.service';
import { AppLifecycleService, parseLifecycleQuery, type LifecycleQuery } from '../security-center/app-lifecycle.service';
import { APP_FILTER_KEYS, FINDINGS_FILTER_KEYS, LIFECYCLE_FILTER_KEYS, VULN_FILTER_KEYS, formatFor, isAppExport, isLifecycleExport, isSecurityExport, isTenantLevelReport, isVulnExport, type ScheduleFormat } from './schedule-formats';
import { TENANT_LEVEL_REPORTS } from './schedule-formats';
import { CATCH_UP_MS, describeSpec, nextOccurrence, parseScheduleSpec, periodDaysFor, previousOccurrence, type ReportScheduleSpec } from './schedule';
import { DIAGNOSTIC_RUNS, diagnose, nextPeriod, tallyCodes } from './delivery-diagnostics';
import { PeriodSummaryService } from './period-summary.service';

/**
 * Scheduled reports (0.34): a report emailed weekly or monthly.
 *
 * Who: whoever decides who is notified for that scope — a Business Owner of
 * the business in their own right, or a Platform Admin (a platform-wide
 * schedule is a Platform Admin's alone, as a platform-wide report is). The
 * person who saves a schedule becomes its owner.
 *
 * Evaluated as the owner, at send time. The owner's access is rebuilt from
 * the database (ActorResolverService.contextFor — as an approved action or a
 * patch policy is), and the schedule fails CLOSED when they are suspended,
 * no longer an owner of that business, or lack the report's capability:
 * nothing of the report is sent, the recipients are told it was not sent
 * (and nothing else), the schedule is switched off, and it is audited as
 * REPORT_SCHEDULE_FAILED. A Business Owner whose computers changed sees the
 * changed list: the report is computed from their visibility now, not then.
 *
 * Recipients are confirmed EmailRecipients of the schedule's own scope,
 * checked when it is saved and again when it is sent.
 *
 * The CSV, when attached, is ReportsService.exportCsv — the same export a
 * person downloads, with the same row cap (refused above it, never
 * truncated) and the same REPORT_EXPORTED audit row, which names the
 * schedule. Without a CSV the mail carries only a link.
 *
 * The security report (0.131, sec.reports, §123) is schedulable too. It
 * needs security:view, like the Center, and its file is a PDF, not a CSV:
 * SecurityReportsService.exportPdf, the same audited export a person
 * downloads from the Center (REPORT_EXPORTED naming the schedule), read
 * through the Center's own scope() as the owner rebuilt from the database.
 * `attachCsv` means "attach the file" for it.
 *
 * The Center's two exports (0.135, sec.reports-scheduled-exports, §127) are
 * schedulable too: `security-findings` and `security-devices`, under
 * security:view, attached as CSV or JSON (`format`, one of
 * SCHEDULE_FORMATS). The file is SecurityComplianceService.export, the
 * same audited export a person downloads from the Center (every row up to
 * EXPORT_MAX_ROWS, refused above it and never cut, formula cells
 * neutralised, REPORT_EXPORTED with logOrFail naming the schedule and its
 * recipient count), read through the Center's scope() as the owner rebuilt
 * from the database. A findings schedule may keep the Center's closed
 * filters (status, severity, category, control) in `params`. An export over
 * the cap is not sent: the period is recorded as failed (EXPORT_TOO_LARGE),
 * the recipients are told it did not come, and REPORT_SCHEDULE_FAILED is
 * audited. Every schedule stores its format (0124's CHECK pairs it with the
 * report).
 *
 * The Vulnerabilities page's two exports (0.146, sec.reports-vulnerability-
 * exports-schedule, §138) are schedulable the same way:
 * `security-vulnerabilities` (the ranked CVE list, which may keep `kev:
 * only`) and `security-vulnerable-devices` (the device list, which may keep
 * one exposure `state`), under security:view, CSV or JSON. The file is
 * SecurityVulnerabilitiesService.export run as the owner, the same audited
 * export a person downloads (refused above EXPORT_MAX_ROWS, never cut,
 * csvCell, REPORT_EXPORTED with logOrFail naming the schedule). Its filter
 * goes through the vulnerability service's own parser (parseVulnQuery), and
 * 0135 CHECKs it in `params`.
 *
 * The third-party (possible) view's two exports (0.152, sec.vuln-third-
 * party-exports, §144) are schedulable the same way: `security-third-party`
 * (possible matches by product, no filter) and `security-third-party-devices`
 * (the devices, which may keep one third-party `state`), under security:view,
 * CSV or JSON. The file is VulnAppsService.export run as the owner, the same
 * audited export a person downloads (every row labelled "possible", refused
 * above EXPORT_MAX_ROWS, never cut, csvCell, REPORT_EXPORTED with logOrFail
 * naming the schedule). Its filter goes through parseAppsQuery, and 0140
 * CHECKs it in `params`.
 *
 * The End of support view's two exports (0.251, sec.app-lifecycle-exports,
 * §252) are schedulable the same way: `security-app-lifecycle` (product
 * lines past or near end of support, no filter) and
 * `security-app-lifecycle-devices` (the devices, which may keep one
 * end-of-support `state`), under security:view, CSV or JSON, for a customer
 * or every customer, or (0.303) a tenant, as the Center's reports. The
 * file is AppLifecycleService.export run as the owner, the same audited
 * export a person downloads (refused above EXPORT_MAX_ROWS, never cut,
 * csvCell, Unknown kept Unknown, REPORT_EXPORTED with logOrFail naming the
 * schedule). Its filter goes through parseLifecycleQuery, and 0199 CHECKs it
 * in `params`.
 *
 * A tenant's level (0.150, sec.reports-schedule-tenant-level, §142): a
 * Platform Admin may schedule the Center's three reports that read a tenant
 * (the PDF, the findings and the device scores, TENANT_LEVEL_REPORTS) for one
 * tenant, `reportTenantId`, naming no customer and no site. It is a Platform
 * Admin's only, as a tenant's level of the Center is (§138): anyone else
 * naming a tenant is a 404, here and at delivery. Its recipients are the
 * platform-wide list's ('global'), its owner is rebuilt and checked by
 * ownerRefusal as any other, and its file is the same export run with the
 * tenant through the Center's scope(), whose audit filters carry tenantId.
 * Migration 0139 CHECKs the shape (no customer, no site, tenantId the same
 * tenant, one of the three reports).
 *
 * Exactly once per period: a ReportDelivery row unique on (schedule, period)
 * is created BEFORE anything is sent. A second sweeper, a restart, or a
 * retry finds it and sends nothing. A crash between the claim and the send
 * leaves the period "sending" — it is not retried: a missed report is
 * recoverable by a person, a duplicate CSV in someone's mailbox is not.
 *
 * Bounded: at most SWEEP_BATCH schedules a pass, each to at most 10
 * recipients. REPORT_SCHEDULE_SWEEP=off stops the sweep in a process.
 * A `notifications` containment pause blocks the period (recorded, not sent).
 */

const ID = /^[A-Za-z0-9_-]{8,64}$/;
export const SWEEP_BATCH = 20;
export const MAX_SCHEDULES_PER_SCOPE = 50;

/**
 * The reports a schedule may send: the four from 0.32. The software compliance
 * report (0.34, software catalog) is not schedulable yet: it takes no period,
 * site or silent-days query, and migration 0054's CHECK names these four, so
 * adding it is a change of its own (zod refuses it here before the database).
 */
export const SCHEDULABLE_REPORTS = ['patch-compliance', 'agent-coverage', 'alert-frequency', 'offline-time', 'period-summary', 'security-summary', 'security-findings', 'security-devices', 'security-vulnerabilities', 'security-vulnerable-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices', 'security-third-party', 'security-third-party-devices'] as const satisfies readonly (ReportKey | typeof SECURITY_SUMMARY_REPORT | 'security-findings' | 'security-devices' | 'security-vulnerabilities' | 'security-vulnerable-devices' | 'security-app-lifecycle' | 'security-app-lifecycle-devices' | 'security-third-party' | 'security-third-party-devices' | 'period-summary')[];
export type SchedulableReport = (typeof SCHEDULABLE_REPORTS)[number];

export const REPORT_CAPABILITY: Record<SchedulableReport, Capability> = {
  'patch-compliance': CAP.COMPUTERS_VIEW, 'agent-coverage': CAP.COMPUTERS_VIEW,
  'alert-frequency': CAP.ALERTS_VIEW, 'offline-time': CAP.ALERTS_VIEW,
  // 0.284 (rep.period-summary, §291): one customer's period summary, as the reports read devices.
  'period-summary': CAP.COMPUTERS_VIEW,
  // 0.131 (sec.reports): the Security & Compliance report, as the Center.
  'security-summary': CAP.SECURITY_VIEW,
  // 0.135 (sec.reports-scheduled-exports): the Center's two exports, as the Center.
  'security-findings': CAP.SECURITY_VIEW, 'security-devices': CAP.SECURITY_VIEW,
  // 0.146 (sec.reports-vulnerability-exports-schedule): the Vulnerabilities page's two exports, as that page.
  'security-vulnerabilities': CAP.SECURITY_VIEW, 'security-vulnerable-devices': CAP.SECURITY_VIEW,
  // 0.251 (sec.app-lifecycle-exports): the End of support view's two exports, as that view.
  'security-app-lifecycle': CAP.SECURITY_VIEW, 'security-app-lifecycle-devices': CAP.SECURITY_VIEW,
  // 0.152 (sec.vuln-third-party-exports): the third-party view's two exports, as that view.
  'security-third-party': CAP.SECURITY_VIEW, 'security-third-party-devices': CAP.SECURITY_VIEW,
};

/** The filter keys a report's schedule may keep: the Center's four for findings, one for each vulnerability export, none otherwise. */
export function filterKeysOf(report: string): readonly string[] {
  if (report === 'security-findings') return FINDINGS_FILTER_KEYS;
  if (isVulnExport(report)) return VULN_FILTER_KEYS[report];
  if (isAppExport(report)) return APP_FILTER_KEYS[report];
  if (isLifecycleExport(report)) return LIFECYCLE_FILTER_KEYS[report];
  return [];
}

const filterValue = z.string().max(64).nullable().optional();

const ScheduleInput = z.object({
  report: z.enum(SCHEDULABLE_REPORTS),
  businessId: z.string().regex(ID).nullable().optional(),
  /** 0.150: a tenant's level, a Platform Admin's only (TENANT_LEVEL_REPORTS). */
  tenantId: z.string().regex(ID).nullable().optional(),
  siteId: z.string().regex(ID).nullable().optional(),
  silentDays: z.number().int().refine((n) => (SILENT_DAYS as readonly number[]).includes(n)).optional(),
  frequency: z.enum(['weekly', 'monthly']),
  dayOfWeek: z.number().int().nullable().optional(),
  dayOfMonth: z.number().int().nullable().optional(),
  time: z.string(),
  timeZone: z.string(),
  attachCsv: z.boolean().default(false),
  format: z.enum(['csv', 'pdf', 'json']).nullable().optional(),
  filters: z.object({ status: filterValue, severity: filterValue, category: filterValue, controlId: filterValue, kev: filterValue, state: filterValue }).strict().nullable().optional(),
  recipientIds: z.array(z.string().regex(ID)).min(1).max(10),
  enabled: z.boolean().default(true),
}).strict();

const bad = (e: z.ZodError) => new BadRequestException({ code: 'INVALID_REQUEST', message: e.issues.map((i) => `${i.path.join('.') || 'body'}: ${i.message}`).join('; ') });

@Injectable()
export class ReportSchedulesService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('ReportSchedules');
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly acl: AccessControlService,
    private readonly actors: ActorResolverService,
    private readonly urls: PublicUrlService,
    private readonly email: EmailService,
    private readonly reports: ReportsService,
    private readonly securityReports: SecurityReportsService,
    private readonly center: SecurityComplianceService,
    private readonly vulns: SecurityVulnerabilitiesService,
    private readonly apps: VulnAppsService,
    private readonly lifecycle: AppLifecycleService,
    private readonly periods: PeriodSummaryService,
  ) {}

  onModuleInit() {
    if (process.env.REPORT_SCHEDULE_SWEEP === 'off') return;
    const every = Math.max(2, Number(process.env.REPORT_SCHEDULE_SWEEP_SECONDS) || 60) * 1000;
    this.timer = setInterval(() => { void this.sweep(); }, every);
    this.timer.unref?.();
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  // ── Who ───────────────────────────────────────────────────────────────────

  /** May this person own a schedule for this scope? Platform-wide: Platform Admin only. */
  private mayOwn(a: ActorContext, customerId: string | null) {
    if (!customerId) return a.isPlatformAdmin;
    // A technicians:manage holder who is not a Platform Admin cannot run a report outside a business they act in.
    return a.isPlatformAdmin || (mayManageNotifications(a, customerId, this.acl.isBusinessOwner(a)) && a.businessId === customerId);
  }

  private async scopeFor(a: ActorContext, businessId: string | null | undefined, tenantId?: string | null) {
    if (tenantId) {
      // 0.150 (§142): a tenant's level is a Platform Admin's only, as the Center's is (§138); anyone else is a 404.
      if (!a.isPlatformAdmin) throw new NotFoundException('Tenant not found');
      if (businessId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A tenant\'s schedule names no customer: it covers every customer of the tenant.' });
      const t = await this.prisma.tenant.findUnique({ where: { id: tenantId }, select: { id: true, name: true } });
      if (!t) throw new NotFoundException('Tenant not found');
      return { customerId: null as string | null, scopeKey: 'global', tenantId: t.id as string | null, name: t.name as string | null, reportTenantId: t.id as string | null };
    }
    const id = businessId ?? (a.isPlatformAdmin ? null : a.businessId);
    if (!id) {
      if (!a.isPlatformAdmin) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Scheduled reports are set up by a Business Owner, or by a Platform Admin.' });
      return { customerId: null as string | null, scopeKey: 'global', tenantId: a.tenantId, name: null as string | null, reportTenantId: null as string | null };
    }
    const c = await this.prisma.customer.findUnique({ where: { id }, select: { id: true, name: true, tenantId: true } });
    if (!c || (!a.isPlatformAdmin && a.businessId !== c.id)) throw new NotFoundException('Business not found');
    if (!this.mayOwn(a, c.id)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Scheduled reports are set up by a Business Owner of this customer, or by a Platform Admin.' });
    return { customerId: c.id as string | null, scopeKey: `b:${c.id}`, tenantId: c.tenantId as string | null, name: c.name as string | null, reportTenantId: null as string | null };
  }

  // ── Views ─────────────────────────────────────────────────────────────────

  private spec(s: Pick<ReportSchedule, 'frequency' | 'dayOfWeek' | 'dayOfMonth' | 'time' | 'timeZone'>): ReportScheduleSpec {
    return parseScheduleSpec({ frequency: s.frequency, dayOfWeek: s.dayOfWeek, dayOfMonth: s.dayOfMonth, time: s.time, timeZone: s.timeZone });
  }

  private query(s: Pick<ReportSchedule, 'customerId' | 'siteId' | 'params' | 'frequency'>): ReportQuery {
    const p = (s.params ?? {}) as { silentDays?: number };
    return { businessId: s.customerId ?? undefined, siteId: s.siteId ?? undefined, days: periodDaysFor(s.frequency as 'weekly'), silentDays: (SILENT_DAYS as readonly number[]).includes(p.silentDays ?? 7) ? p.silentDays ?? 7 : 7 };
  }

  private async view(s: ReportSchedule & { deliveries?: { periodKey: string; status: string; occurrenceAt: Date; createdAt?: Date; finishedAt: Date | null; rows: number | null; detail: Prisma.JsonValue }[] }) {
    const book = await this.email.addresses(s.recipientIds, s.customerId ? `b:${s.customerId}` : 'global');
    let describe: string | null = null;
    try { describe = describeSpec(this.spec(s)); } catch { /* stored before a rule tightened: shown as is */ }
    return {
      id: s.id, report: s.report, businessId: s.customerId, tenantId: s.reportTenantId, siteId: s.siteId, params: s.params,
      frequency: s.frequency, dayOfWeek: s.dayOfWeek, dayOfMonth: s.dayOfMonth, time: s.time, timeZone: s.timeZone, describe,
      periodDays: periodDaysFor(s.frequency as 'weekly'),
      attachCsv: s.attachCsv, format: s.format, filters: filterKeysOf(s.report).length ? this.filtersOf(s) : null, enabled: s.enabled, disabledReason: s.disabledReason, nextRunAt: s.enabled ? s.nextRunAt : null,
      ownerId: s.ownerId, createdAt: s.createdAt, updatedAt: s.updatedAt,
      recipients: s.recipientIds.map((id) => { const r = book.get(id); return { id, address: r?.address ?? null, label: r?.label ?? null, confirmed: !!r?.verifiedAt }; }),
      deliveries: (s.deliveries ?? []).map((d) => {
        // 0.174 (rep.delivery-diagnostics): each run read back as one closed code, for the owner who lists it.
        const dx = diagnose({ ...d, createdAt: d.createdAt ?? d.occurrenceAt }, Date.now(), true);
        return { period: d.periodKey, status: d.status, dueAt: d.occurrenceAt, finishedAt: d.finishedAt, rows: d.rows, detail: d.detail, code: dx.code, text: dx.text, exportCode: dx.exportCode };
      }),
    };
  }

  async list(a: ActorContext, businessId?: string | null, tenantId?: string | null) {
    let where: Prisma.ReportScheduleWhereInput;
    // 0.150: a tenant's schedules, a Platform Admin's only (scopeFor's 404 for anyone else).
    if (tenantId) where = { reportTenantId: (await this.scopeFor(a, null, tenantId)).reportTenantId };
    else if (a.isPlatformAdmin) where = businessId ? { customerId: businessId } : {};
    else {
      const s = await this.scopeFor(a, businessId ?? a.businessId);
      where = { customerId: s.customerId };
    }
    const rows = await this.prisma.reportSchedule.findMany({
      where, orderBy: [{ createdAt: 'asc' }], take: 200,
      include: { deliveries: { orderBy: { occurrenceAt: 'desc' }, take: 5, select: { periodKey: true, status: true, occurrenceAt: true, createdAt: true, finishedAt: true, rows: true, detail: true } } },
    });
    const scopeKey = businessId && !tenantId ? `b:${businessId}` : (a.isPlatformAdmin ? 'global' : `b:${a.businessId}`);
    let mayCreate = false;
    try { await this.scopeFor(a, tenantId ? null : businessId ?? null, tenantId); mayCreate = true; } catch { /* read-only */ }
    return {
      schedules: await Promise.all(rows.map((r) => this.view(r))),
      recipients: mayCreate ? (await this.email.confirmedIn(scopeKey)).map((r) => ({ id: r.id, address: r.address, label: r.label })) : [],
      email: await this.email.status(),
      may: { create: mayCreate },
      // 0.150: the tenants a Platform Admin may schedule for, and the reports a tenant's schedule may name.
      tenants: a.isPlatformAdmin ? await this.prisma.tenant.findMany({ select: { id: true, name: true }, orderBy: { name: 'asc' }, take: 200 }) : [],
      tenantReports: TENANT_LEVEL_REPORTS,
      periods: { weekly: periodDaysFor('weekly'), monthly: periodDaysFor('monthly') }, silentDays: SILENT_DAYS, periodDays: PERIOD_DAYS,
    };
  }

  /**
   * 0.174 (rep.delivery-diagnostics, §164): one schedule's last runs, each read
   * back as a closed code (delivery-diagnostics.ts), and whether the current
   * and next periods are claimed. Read-only: it writes nothing and sends
   * nothing.
   *
   * Who: a Platform Admin, or someone who may own schedules for that customer
   * (mayOwn), sees everything, the masked recipient addresses included. Anyone
   * else in that customer who holds the report's own capability may read the
   * runs too, with recipients as counts and positions only: they may see the
   * report, not who it is mailed to. A platform-wide or tenant schedule is a
   * Platform Admin's alone. Anything else is a 404, as a schedule they cannot
   * see.
   */
  async diagnostics(a: ActorContext, id: string, now = new Date()) {
    if (!ID.test(id)) throw new NotFoundException('Schedule not found');
    const s = await this.prisma.reportSchedule.findUnique({ where: { id } });
    if (!s) throw new NotFoundException('Schedule not found');
    const own = a.isPlatformAdmin || (!!s.customerId && s.customerId === a.businessId && this.mayOwn(a, s.customerId));
    const reader = !own && !!s.customerId && s.customerId === a.businessId && !a.technician && this.acl.can(a, REPORT_CAPABILITY[s.report as SchedulableReport]);
    if (!own && !reader) throw new NotFoundException('Schedule not found');
    let spec: ReportScheduleSpec | null = null;
    try { spec = this.spec(s); } catch { /* shown as not valid */ }
    const current = spec ? previousOccurrence(spec, now) : null;
    const next = spec && s.enabled ? nextOccurrence(spec, now) : null;
    const [rows, claimed] = await Promise.all([
      this.prisma.reportDelivery.findMany({ where: { scheduleId: s.id }, orderBy: { occurrenceAt: 'desc' }, take: DIAGNOSTIC_RUNS }),
      this.prisma.reportDelivery.findMany({ where: { scheduleId: s.id, periodKey: { in: [current?.periodKey, next?.periodKey].filter((k): k is string => !!k) } }, select: { periodKey: true, status: true } }),
    ]);
    const runs = rows.map((d) => diagnose(d, now.getTime(), own));
    const book = own ? await this.email.addresses(s.recipientIds, s.customerId ? `b:${s.customerId}` : 'global') : null;
    const confirmed = await this.prisma.emailRecipient.count({ where: { id: { in: s.recipientIds }, scopeKey: s.customerId ? `b:${s.customerId}` : 'global', verifiedAt: { not: null } } });
    const cur = current ? claimed.find((c) => c.periodKey === current.periodKey) : undefined;
    return {
      schedule: {
        id: s.id, report: s.report, businessId: s.customerId, siteId: s.siteId, format: s.format, attach: s.attachCsv,
        enabled: s.enabled, disabledReason: s.disabledReason, describe: spec ? describeSpec(spec) : null, valid: !!spec,
      },
      // Counts for everyone; the masked addresses only for those who may set the schedule up.
      recipients: {
        total: s.recipientIds.length, confirmed,
        ...(book ? { list: s.recipientIds.map((rid, i) => { const r = book.get(rid); return { n: i + 1, address: r?.address ?? null, label: r?.label ?? null, confirmed: !!r?.verifiedAt }; }) } : {}),
      },
      addresses: own,
      email: await this.email.status(),
      // The period that fell due most recently: claimed by a sweep (and how it went), or not (yet).
      current: current ? { period: current.periodKey, dueAt: current.at.toISOString(), claimed: !!cur, status: cur ? runs.find((r) => r.period === current.periodKey)?.code ?? cur.status : null, beforeCreated: current.at < s.createdAt } : null,
      next: nextPeriod(s.enabled, next, claimed.map((c) => c.periodKey)),
      runs,
      tally: tallyCodes(runs),
    };
  }

  private async scheduleFor(a: ActorContext, id: string) {
    if (!ID.test(id)) throw new NotFoundException('Schedule not found');
    const s = await this.prisma.reportSchedule.findUnique({ where: { id } });
    if (!s || (!a.isPlatformAdmin && s.customerId !== a.businessId)) throw new NotFoundException('Schedule not found');
    if (!this.mayOwn(a, s.customerId)) throw new ForbiddenException({ code: 'NOT_ALLOWED', message: 'Scheduled reports are changed by a Business Owner of this customer, or by a Platform Admin.' });
    return s;
  }

  // ── Changes (the controller checks fresh authentication) ──────────────────

  private async validate(a: ActorContext, raw: unknown, base?: ReportSchedule) {
    // A change of report on an edit does not carry the old report's format or filters over.
    const sameReport = !base || !raw || typeof raw !== 'object' || !('report' in raw) || (raw as { report?: unknown }).report === base.report;
    const merged = base
      ? {
        report: base.report, businessId: base.customerId, tenantId: base.reportTenantId, siteId: base.siteId, frequency: base.frequency, dayOfWeek: base.dayOfWeek, dayOfMonth: base.dayOfMonth, time: base.time, timeZone: base.timeZone, attachCsv: base.attachCsv, recipientIds: base.recipientIds, enabled: base.enabled,
        ...((base.params as { silentDays?: number }).silentDays ? { silentDays: (base.params as { silentDays: number }).silentDays } : {}),
        ...(sameReport ? { format: base.format, ...(filterKeysOf(base.report).length ? { filters: this.filtersOf(base) } : {}) } : {}),
        ...(raw as object ?? {}),
      }
      : raw;
    const d = ScheduleInput.safeParse(merged ?? {});
    if (!d.success) throw bad(d.error);
    // 0.150 (§142): a tenant's level is a Platform Admin's only (a 404 before anything else is said about it),
    // names no customer or site, holds one of the Center's three reports, and never moves.
    const tenantId = d.data.tenantId ?? null;
    if (tenantId && !a.isPlatformAdmin) throw new NotFoundException('Tenant not found');
    if (tenantId && (d.data.businessId || d.data.siteId)) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A tenant\'s schedule names no customer or site: it covers every customer of the tenant.' });
    if (tenantId && !isTenantLevelReport(d.data.report)) throw new BadRequestException({ code: 'REPORT_NOT_AT_TENANT', message: 'Only the Security & Compliance report, its findings, its device scores and the end-of-support exports can be scheduled for a tenant.' });
    if (base && tenantId !== base.reportTenantId) throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A schedule cannot move to another tenant or customer. Create a new one there.' });
    const fmt = formatFor(d.data.report, d.data.format);
    if (!fmt.ok) throw new BadRequestException({ code: 'FORMAT_NOT_AVAILABLE', message: fmt.message });
    // A filter the report does not take is refused, never kept or dropped quietly (0.146: kev and state for the vulnerability exports).
    const keys = filterKeysOf(d.data.report);
    if (d.data.filters && Object.entries(d.data.filters).some(([k, v]) => v && !keys.includes(k))) {
      throw new BadRequestException({ code: 'INVALID_REQUEST', message: keys.length ? `This report takes only these filters: ${keys.join(', ')}.` : 'This report takes no filters.' });
    }
    // The report's own parser: an unknown status, severity, category, control, kev or state is a 400, never widened.
    const filters = d.data.report === 'security-findings' ? this.cleanFilters(d.data.filters ?? null)
      : isVulnExport(d.data.report) ? this.cleanVulnFilters(d.data.filters ?? null)
        : isAppExport(d.data.report) ? this.cleanAppFilters(d.data.filters ?? null)
          : isLifecycleExport(d.data.report) ? this.cleanLifecycleFilters(d.data.filters ?? null) : null;
    // 0.284 (§291): a period summary is one customer's, whole: no site, no tenant (0231's ReportSchedule_period_summary CHECK says the same).
    if (d.data.report === 'period-summary' && (!d.data.businessId || d.data.siteId || tenantId)) {
      throw new BadRequestException({ code: 'CUSTOMER_REQUIRED', message: 'A period summary is scheduled for one customer, with no site.' });
    }
    if (base && (d.data.businessId ?? null) !== base.customerId) {
      throw new BadRequestException({ code: 'INVALID_REQUEST', message: 'A schedule cannot move to another customer. Create a new one there.' });
    }
    let spec: ReportScheduleSpec;
    try { spec = parseScheduleSpec(d.data); } catch (e) { throw new BadRequestException({ code: 'INVALID_SCHEDULE', message: (e as Error).message }); }
    const s = await this.scopeFor(a, d.data.businessId ?? null, tenantId);
    // The owner must be able to see the report now; a report they cannot run is refused here, not at 3 a.m.
    this.acl.assertCapability(a, REPORT_CAPABILITY[d.data.report]);
    if (d.data.siteId) {
      const site = await this.prisma.site.findUnique({ where: { id: d.data.siteId }, select: { customerId: true } });
      if (!site || !s.customerId || site.customerId !== s.customerId) throw new NotFoundException('Site not found');
    }
    const recipientIds = await this.email.assertConfirmed(d.data.recipientIds, s.scopeKey);
    if (base === undefined && (await this.prisma.reportSchedule.count({ where: s.reportTenantId ? { reportTenantId: s.reportTenantId } : { customerId: s.customerId, reportTenantId: null } })) >= MAX_SCHEDULES_PER_SCOPE) {
      throw new BadRequestException({ code: 'TOO_MANY', message: `At most ${MAX_SCHEDULES_PER_SCOPE} scheduled reports per customer.` });
    }
    return { d: d.data, spec, s, recipientIds, format: fmt.format, filters };
  }

  /** A findings schedule's filters: the Center's closed values, nulls dropped. */
  private cleanFilters(f: { status?: string | null; severity?: string | null; category?: string | null; controlId?: string | null } | null): Record<string, string> {
    const q = parseFindingsQuery({ status: f?.status ?? undefined, severity: f?.severity ?? undefined, category: f?.category ?? undefined, controlId: f?.controlId ?? undefined });
    const out: Record<string, string> = {};
    for (const k of FINDINGS_FILTER_KEYS) if (q[k]) out[k] = q[k] as string;
    return out;
  }

  /** A vulnerability schedule's filter (0.146): the vulnerability service's own parser, kev only "only", state one of DEVICE_STATES. */
  private cleanVulnFilters(f: { kev?: string | null; state?: string | null } | null): Record<string, string> {
    const q = parseVulnQuery({ kev: f?.kev ?? undefined, state: f?.state ?? undefined });
    const out: Record<string, string> = {};
    if (q.kev) out.kev = 'only';
    if (q.state) out.state = q.state;
    return out;
  }

  /** A third-party schedule's filter (0.152): the third-party service's own parser, state one of APP_STATES. */
  private cleanAppFilters(f: { state?: string | null } | null): Record<string, string> {
    const q = parseAppsQuery({ state: f?.state ?? undefined });
    return q.state ? { state: q.state } : {};
  }

  /** An end-of-support schedule's filter (0.251): the lifecycle service's own parser, state one of DEVICE_LIFECYCLE_STATES. */
  private cleanLifecycleFilters(f: { state?: string | null } | null): Record<string, string> {
    const q = parseLifecycleQuery({ state: f?.state ?? undefined });
    return q.state ? { state: q.state } : {};
  }

  private filtersOf(s: Pick<ReportSchedule, 'params' | 'report'>): Record<string, string> {
    const p = (s.params ?? {}) as Record<string, unknown>;
    const out: Record<string, string> = {};
    for (const k of filterKeysOf(s.report)) if (typeof p[k] === 'string') out[k] = p[k] as string;
    return out;
  }

  private paramsFor(d: { report: string; silentDays?: number }, filters: Record<string, string> | null): Prisma.InputJsonValue {
    if (d.report === 'agent-coverage' && d.silentDays) return { silentDays: d.silentDays };
    if ((d.report === 'security-findings' || isVulnExport(d.report) || isAppExport(d.report) || isLifecycleExport(d.report)) && filters) return filters;
    return {};
  }

  /** 0.284 (§291): a period summary schedule's period: the schedule's days (7 or 30), whole UTC days ending the day before it fell due. */
  private periodQuery(s: ReportSchedule, now: Date): Record<string, unknown> {
    const day = (t: number) => new Date(t).toISOString().slice(0, 10);
    const today = Date.parse(`${day(now.getTime())}T00:00:00Z`);
    const days = periodDaysFor(s.frequency as 'weekly');
    return { businessId: s.customerId ?? undefined, from: day(today - days * 86_400_000), to: day(today - 86_400_000) };
  }

  /** The vulnerability query for a vulnerability export schedule: its business, site and filter, through the vulnerability service's own parser. */
  private vulnQuery(s: ReportSchedule): VulnQuery {
    return parseVulnQuery({ customerId: s.customerId ?? undefined, siteId: s.siteId ?? undefined, ...this.filtersOf(s) });
  }

  /** The third-party query for a third-party export schedule (0.152): its business, site and filter, through parseAppsQuery. */
  private appsQuery(s: ReportSchedule): AppsQuery {
    return parseAppsQuery({ customerId: s.customerId ?? undefined, siteId: s.siteId ?? undefined, ...this.filtersOf(s) });
  }

  /** The end-of-support query for a lifecycle export schedule (0.251): its business, site, (0.303) tenant and filter, through parseLifecycleQuery. */
  private lifecycleQuery(s: ReportSchedule): LifecycleQuery {
    return parseLifecycleQuery({ tenantId: s.reportTenantId ?? undefined, customerId: s.customerId ?? undefined, siteId: s.siteId ?? undefined, ...this.filtersOf(s) });
  }

  /** The Center's query for a security export schedule: its business, site and (findings) filters, through the Center's own parser. */
  private centerQuery(s: ReportSchedule): FindingsQuery {
    const f = s.report === 'security-findings' ? this.filtersOf(s) : {};
    return parseFindingsQuery({ tenantId: s.reportTenantId ?? undefined, customerId: s.customerId ?? undefined, siteId: s.siteId ?? undefined, ...f });
  }

  async create(a: ActorContext, raw: unknown) {
    const { d, spec, s, recipientIds, format, filters } = await this.validate(a, raw);
    const now = new Date();
    const row = await this.prisma.reportSchedule.create({
      data: {
        tenantId: s.tenantId, customerId: s.customerId, reportTenantId: s.reportTenantId, siteId: d.siteId ?? null, report: d.report,
        params: this.paramsFor(d, filters),
        frequency: spec.frequency, dayOfWeek: spec.dayOfWeek, dayOfMonth: spec.dayOfMonth, time: spec.time, timeZone: spec.timeZone,
        attachCsv: d.attachCsv, format, recipientIds, ownerId: a.userId, enabled: d.enabled, nextRunAt: nextOccurrence(spec, now).at,
      },
    });
    await this.audit.log({ action: 'REPORT_SCHEDULE_CHANGED', actorId: a.userId, actorIp: a.ip, tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined, resource: 'report_schedule', resourceId: row.id, meta: { op: 'create', ...this.auditShape(row) } });
    return this.view(row);
  }

  async update(a: ActorContext, id: string, raw: unknown) {
    const base = await this.scheduleFor(a, id);
    const { d, spec, s, recipientIds, format, filters } = await this.validate(a, raw, base);
    const row = await this.prisma.reportSchedule.update({
      where: { id },
      data: {
        siteId: d.siteId ?? null, report: d.report, params: this.paramsFor(d, filters),
        frequency: spec.frequency, dayOfWeek: spec.dayOfWeek, dayOfMonth: spec.dayOfMonth, time: spec.time, timeZone: spec.timeZone,
        attachCsv: d.attachCsv, format, recipientIds, enabled: d.enabled, disabledReason: d.enabled ? null : base.disabledReason,
        // Whoever saves it now answers for what it sends.
        ownerId: a.userId, nextRunAt: nextOccurrence(spec, new Date()).at,
      },
    });
    await this.audit.log({ action: 'REPORT_SCHEDULE_CHANGED', actorId: a.userId, actorIp: a.ip, tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined, resource: 'report_schedule', resourceId: id, meta: { op: 'update', before: this.auditShape(base), after: this.auditShape(row) } });
    return this.view(row);
  }

  async remove(a: ActorContext, id: string) {
    const s = await this.scheduleFor(a, id);
    await this.prisma.reportSchedule.delete({ where: { id } });
    await this.audit.log({ action: 'REPORT_SCHEDULE_CHANGED', actorId: a.userId, actorIp: a.ip, tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined, resource: 'report_schedule', resourceId: id, meta: { op: 'delete', ...this.auditShape(s) } });
    return { deleted: true };
  }

  private auditShape(s: ReportSchedule) {
    return { report: s.report, businessId: s.customerId, ...(s.reportTenantId ? { reportTenantId: s.reportTenantId } : {}), siteId: s.siteId, frequency: s.frequency, dayOfWeek: s.dayOfWeek, dayOfMonth: s.dayOfMonth, time: s.time, timeZone: s.timeZone, attachCsv: s.attachCsv, format: s.format, ...(filterKeysOf(s.report).length ? { filters: this.filtersOf(s) } : {}), recipientIds: s.recipientIds, enabled: s.enabled, ownerId: s.ownerId };
  }

  // ── The sweep ─────────────────────────────────────────────────────────────

  async sweep(now = new Date()) {
    if (this.busy) return;
    this.busy = true;
    try {
      const due = await this.prisma.reportSchedule.findMany({ where: { enabled: true, nextRunAt: { lte: now } }, orderBy: { nextRunAt: 'asc' }, take: SWEEP_BATCH });
      for (const s of due) {
        try { await this.runOne(s, now); } catch (e) { this.log.warn(`schedule ${s.id}: ${(e as Error).message}`); }
      }
    } catch (e) {
      this.log.error(`report schedule sweep: ${(e as Error).message}`);
    } finally { this.busy = false; }
  }

  private async runOne(s: ReportSchedule, now: Date) {
    let spec: ReportScheduleSpec;
    try { spec = this.spec(s); } catch {
      await this.prisma.reportSchedule.update({ where: { id: s.id }, data: { enabled: false, disabledReason: 'The stored schedule is not valid.' } });
      return;
    }
    const occ = previousOccurrence(spec, now);
    // Move the schedule on first: a failure below must not make the sweep pick it up again every minute.
    await this.prisma.reportSchedule.update({ where: { id: s.id }, data: { nextRunAt: nextOccurrence(spec, now).at } });
    if (occ.at < s.createdAt) return; // fell due before the schedule existed
    const late = now.getTime() - occ.at.getTime() > CATCH_UP_MS;
    // The claim. Unique on (schedule, period): whoever creates it sends; nobody else does, ever.
    try {
      await this.prisma.reportDelivery.create({ data: { scheduleId: s.id, periodKey: occ.periodKey, occurrenceAt: occ.at, status: late ? 'missed' : 'sending', ...(late ? { finishedAt: now, detail: { reason: 'The server was not running a sweep within a day of when this was due.' } } : {}) } });
    } catch (e) {
      if ((e as { code?: string }).code === 'P2002') return;
      throw e;
    }
    if (late) return;
    await this.deliver(s, spec, occ.periodKey, now);
  }

  private async finish(scheduleId: string, periodKey: string, status: string, detail: Record<string, unknown>, rows: number | null = null) {
    await this.prisma.reportDelivery.update({ where: { scheduleId_periodKey: { scheduleId, periodKey } }, data: { status, detail: detail as Prisma.InputJsonValue, rows, finishedAt: new Date() } });
  }

  private async deliver(s: ReportSchedule, spec: ReportScheduleSpec, periodKey: string, now: Date) {
    const scopeKey = s.customerId ? `b:${s.customerId}` : 'global';
    const report = s.report as SchedulableReport;
    const [biz, site, tenant] = await Promise.all([
      s.customerId ? this.prisma.customer.findUnique({ where: { id: s.customerId }, select: { name: true } }) : null,
      s.siteId ? this.prisma.site.findUnique({ where: { id: s.siteId }, select: { name: true } }) : null,
      s.reportTenantId ? this.prisma.tenant.findUnique({ where: { id: s.reportTenantId }, select: { name: true } }) : null,
    ]);
    const label = { report, business: biz?.name ?? (tenant ? `Tenant ${tenant.name}` : null), schedule: describeSpec(spec) };
    const auditBase = { tenantId: s.tenantId ?? undefined, customerId: s.customerId ?? undefined, resource: 'report_schedule', resourceId: s.id };

    const pause = await activePause(this.prisma, 'notifications', s.customerId);
    if (pause) {
      await this.finish(s.id, periodKey, 'blocked', { reason: 'contained', pauseId: pause.id });
      await this.audit.log({ ...auditBase, action: 'REPORT_SCHEDULE_FAILED', actorId: s.ownerId, meta: { period: periodKey, reason: 'contained', pauseId: pause.id } });
      return;
    }

    // The owner, now — from the database, not from when they saved it.
    const actor = await this.actors.contextFor(s.ownerId, s.tenantId ?? '', s.customerId);
    const refusal = this.ownerRefusal(actor, s);
    if (refusal) {
      // Fail closed: nothing of the report; the recipients learn only that it did not come.
      const told = await this.email.sendToRecipients(s.recipientIds, scopeKey, reportFailedMail(label, 'The person who set up this schedule no longer has access to this report.'), { customerId: s.customerId });
      await this.prisma.reportSchedule.update({ where: { id: s.id }, data: { enabled: false, disabledReason: `Switched off: ${refusal}` } });
      await this.finish(s.id, periodKey, 'failed', { reason: 'owner_lost_access', why: refusal, told: told.map((t) => ({ to: t.to, status: t.status })) });
      await this.audit.log({ ...auditBase, action: 'REPORT_SCHEDULE_FAILED', actorId: s.ownerId, meta: { period: periodKey, reason: 'owner_lost_access', why: refusal, disabled: true } });
      return;
    }

    const confirmed = await this.prisma.emailRecipient.count({ where: { id: { in: s.recipientIds }, scopeKey, verifiedAt: { not: null } } });
    if (!confirmed) {
      await this.finish(s.id, periodKey, 'failed', { reason: 'no_confirmed_recipients' });
      await this.audit.log({ ...auditBase, action: 'REPORT_SCHEDULE_FAILED', actorId: s.ownerId, meta: { period: periodKey, reason: 'no_confirmed_recipients' } });
      return;
    }

    const q = this.query(s);
    let attachment: { filename: string; content: string | Buffer; contentType: string } | undefined;
    let rows: number | null = null;
    if (s.attachCsv) {
      try {
        if (report === SECURITY_SUMMARY_REPORT) {
          // The Center's PDF, read through its scope() as the owner (security:view checked again there).
          const out = await this.securityReports.exportPdf(actor!, { customerId: s.customerId, siteId: s.siteId, tenantId: s.reportTenantId }, { scheduleId: s.id, recipients: confirmed });
          attachment = { filename: out.filename, content: out.body, contentType: out.contentType };
          rows = out.rows;
        } else if (isSecurityExport(report)) {
          // 0.135: the Center's own export, read through its scope() as the owner; refused above EXPORT_MAX_ROWS, never cut.
          const out = await this.center.export(actor!, report, this.centerQuery(s), s.format as 'csv' | 'json', { scheduleId: s.id, recipients: confirmed });
          attachment = { filename: out.filename, content: out.body, contentType: out.contentType };
          rows = out.rows;
        } else if (isVulnExport(report)) {
          // 0.146: the vulnerability service's own export, read through the Center's scope() as the owner; refused above EXPORT_MAX_ROWS, never cut.
          const out = await this.vulns.export(actor!, report, this.vulnQuery(s), s.format as 'csv' | 'json', { scheduleId: s.id, recipients: confirmed });
          attachment = { filename: out.filename, content: out.body, contentType: out.contentType };
          rows = out.rows;
        } else if (isAppExport(report)) {
          // 0.152: the third-party service's own export, read through the Center's scope() as the owner; every row "possible", refused above EXPORT_MAX_ROWS, never cut.
          const out = await this.apps.export(actor!, report, this.appsQuery(s), s.format as 'csv' | 'json', { scheduleId: s.id, recipients: confirmed });
          attachment = { filename: out.filename, content: out.body, contentType: out.contentType };
          rows = out.rows;
        } else if (isLifecycleExport(report)) {
          // 0.251: the End of support view's own export, read through the Center's scope() as the owner; Unknown kept Unknown, refused above EXPORT_MAX_ROWS, never cut.
          const out = await this.lifecycle.export(actor!, report, this.lifecycleQuery(s), s.format as 'csv' | 'json', { scheduleId: s.id, recipients: confirmed });
          attachment = { filename: out.filename, content: out.body, contentType: out.contentType };
          rows = out.rows;
        } else if (report === 'period-summary') {
          // 0.284 (§291): the period the schedule covers, whole UTC days up to the day before it fell due, as the owner; audited as every export is.
          const out = await this.periods.exportJson(actor!, this.periodQuery(s, now), { scheduleId: s.id, recipients: confirmed });
          attachment = { filename: out.filename, content: out.body, contentType: out.contentType };
          rows = out.rows;
        } else {
          const out = await this.reports.exportCsv(actor!, report, q, { scheduleId: s.id, recipients: confirmed });
          attachment = { filename: out.filename, content: out.csv, contentType: 'text/csv; charset=utf-8' };
          rows = out.rows;
        }
      } catch (e) {
        const msg = e instanceof HttpException ? ((e.getResponse() as { message?: string }).message ?? e.message) : 'The report could not be produced.';
        const code = e instanceof HttpException ? ((e.getResponse() as { code?: string }).code ?? `HTTP_${e.getStatus()}`) : 'ERROR';
        const told = await this.email.sendToRecipients(s.recipientIds, scopeKey, reportFailedMail(label, String(msg)), { customerId: s.customerId });
        await this.finish(s.id, periodKey, 'failed', { reason: code, told: told.map((t) => ({ to: t.to, status: t.status })) });
        await this.audit.log({ ...auditBase, action: 'REPORT_SCHEDULE_FAILED', actorId: s.ownerId, meta: { period: periodKey, reason: code } });
        return;
      }
    }

    const params = new URLSearchParams({ ...(s.customerId ? { businessId: s.customerId } : {}), ...(s.siteId ? { siteId: s.siteId } : {}), ...(report === 'alert-frequency' || report === 'offline-time' ? { days: String(q.days) } : {}), ...(report === 'agent-coverage' ? { silentDays: String(q.silentDays) } : {}) });
    const qs = params.toString();
    const centerQs = new URLSearchParams({ ...(s.reportTenantId ? { tenantId: s.reportTenantId } : {}), ...(s.customerId ? { customerId: s.customerId } : {}), ...(s.siteId ? { siteId: s.siteId } : {}), ...this.filtersOf(s) }).toString();
    const link = report === SECURITY_SUMMARY_REPORT || report === 'security-devices'
      ? `${this.urls.web()}/security/compliance${centerQs ? `?${centerQs}` : ''}`
      : report === 'security-findings'
        ? `${this.urls.web()}/security/compliance/findings${centerQs ? `?${centerQs}` : ''}`
        : isVulnExport(report) || isAppExport(report) || isLifecycleExport(report)
          ? `${this.urls.web()}/security/compliance/vulnerabilities${centerQs ? `?${centerQs}` : ''}`
          : report === 'period-summary'
            ? `${this.urls.web()}/reports/schedules`
            : `${this.urls.web()}/reports/${report}${qs ? `?${qs}` : ''}`;
    const mail = reportMail({ ...label, site: site?.name ?? null, days: report === 'alert-frequency' || report === 'offline-time' ? q.days : null, generatedAt: now, rows, attached: !!attachment, format: s.format as ScheduleFormat }, link);
    const results = await this.email.sendToRecipients(s.recipientIds, scopeKey, mail, { customerId: s.customerId, attachments: attachment ? [attachment] : [] });
    const ok = results.filter((r) => r.ok).length;
    const status = ok === 0 ? 'failed' : ok === results.length ? 'sent' : 'partial';
    await this.finish(s.id, periodKey, status, { results: results.map((r) => ({ to: r.to, status: r.status })) }, rows);
    await this.audit.log({ ...auditBase, action: ok ? 'REPORT_SCHEDULE_SENT' : 'REPORT_SCHEDULE_FAILED', actorId: s.ownerId, meta: { period: periodKey, report, format: s.format, rows, attached: !!attachment, sent: ok, of: results.length, recipients: results.map((r) => r.recipientId) } });
  }

  /** Why the owner may no longer send this, or null. */
  private ownerRefusal(actor: ActorContext | null, s: ReportSchedule): string | null {
    if (!actor) return 'the owner\'s account is not active';
    // 0.150: a tenant's schedule (customerId null) is a Platform Admin's, as an every-customer one is.
    if (!this.mayOwn(actor, s.customerId)) return s.customerId ? 'the owner is no longer a Business Owner of this business' : 'the owner is no longer a Platform Admin';
    if (!actor.isPlatformAdmin && !actor.capabilities.includes(REPORT_CAPABILITY[s.report as SchedulableReport])) return `the owner no longer has ${REPORT_CAPABILITY[s.report as SchedulableReport]}`;
    try { this.acl.resolveScope(actor, s.customerId); } catch { return 'the owner can no longer reach this business'; }
    return null;
  }
}
