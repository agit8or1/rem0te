/**
 * Which file a scheduled report may attach (0.135, sec.reports-scheduled-exports,
 * §127; docs/security-reports.md). Pure: no import, no clock.
 *
 *   the four 0.32 reports   CSV (ReportsService.exportCsv)
 *   period-summary          JSON (0.284, PeriodSummaryService.exportJson)
 *   security-summary        PDF (0.131, SecurityReportsService.exportPdf)
 *   security-findings       CSV or JSON (0.123, SecurityComplianceService.export)
 *   security-devices        CSV or JSON (0.123, the same export)
 *   security-vulnerabilities     CSV or JSON (0.125, SecurityVulnerabilitiesService.export; 0.146)
 *   security-vulnerable-devices  CSV or JSON (0.125, the same export; 0.146)
 *   security-app-lifecycle         CSV or JSON (0.251, AppLifecycleService.export)
 *   security-app-lifecycle-devices CSV or JSON (0.251, the same export)
 *   security-third-party         CSV or JSON (0.152, VulnAppsService.export)
 *   security-third-party-devices CSV or JSON (0.152, the same export)
 *
 * 0.146 (sec.reports-vulnerability-exports-schedule, §138): the Vulnerabilities
 * page's two exports joined; migration 0135 re-makes 0124's CHECKs with them.
 * 0.152 (sec.vuln-third-party-exports, §144): the third-party (possible)
 * view's two exports joined; migration 0140 re-makes them again.
 * 0.251 (sec.app-lifecycle-exports, §252): the End of support view's two
 * exports joined, before the third-party pair (whose 0.152 checks name it
 * last); migration 0199 re-makes the CHECKs again.
 *
 * The list is migration 0124's ReportSchedule_format CHECK, report by report,
 * and its keys are SCHEDULABLE_REPORTS, in order (report-schedules.service.ts
 * and 0124's ReportSchedule_report CHECK). A format a report does not offer is
 * refused, never swapped for another.
 */

export const SCHEDULE_FORMATS = {
  'patch-compliance': ['csv'],
  'agent-coverage': ['csv'],
  'alert-frequency': ['csv'],
  'offline-time': ['csv'],
  // 0.284 (rep.period-summary, §291): one customer's period summary, data only, after the four 0.32 reports; migration 0231 re-makes the CHECKs with it.
  'period-summary': ['json'],
  'security-summary': ['pdf'],
  'security-findings': ['csv', 'json'],
  'security-devices': ['csv', 'json'],
  'security-vulnerabilities': ['csv', 'json'],
  'security-vulnerable-devices': ['csv', 'json'],
  'security-app-lifecycle': ['csv', 'json'],
  'security-app-lifecycle-devices': ['csv', 'json'],
  'security-third-party': ['csv', 'json'],
  'security-third-party-devices': ['csv', 'json'],
} as const;

export type ScheduleFormatReport = keyof typeof SCHEDULE_FORMATS;
export type ScheduleFormat = 'csv' | 'pdf' | 'json';

/** The Center's two exports, schedulable from 0.135. */
export const SECURITY_EXPORT_REPORTS = ['security-findings', 'security-devices'] as const;
export type SecurityExportReport = (typeof SECURITY_EXPORT_REPORTS)[number];
export const isSecurityExport = (r: string): r is SecurityExportReport => (SECURITY_EXPORT_REPORTS as readonly string[]).includes(r);

/** The filters a findings schedule may keep, as 0124's ReportSchedule_findings_params CHECK. */
export const FINDINGS_FILTER_KEYS = ['status', 'severity', 'category', 'controlId'] as const;

/**
 * 0.150 (sec.reports-schedule-tenant-level, §142): the reports a tenant's
 * schedule may name, the Center's three that read a tenant (parseLevelQuery):
 * the PDF, the findings and the device scores. The vulnerability reads take no
 * tenant (§138), so neither do their schedules. 0.303 (the owner's decision of
 * 2026-12-27): the two end-of-support exports too, whose view reads a tenant
 * (parseLifecycleQuery). Migration 0245's ReportSchedule_tenant_level CHECK
 * names the same five, in order.
 */
export const TENANT_LEVEL_REPORTS = ['security-summary', 'security-findings', 'security-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices'] as const;
export const isTenantLevelReport = (r: string): r is (typeof TENANT_LEVEL_REPORTS)[number] => (TENANT_LEVEL_REPORTS as readonly string[]).includes(r);

/** The Vulnerabilities page's two exports, schedulable from 0.146 (§138). */
export const VULN_EXPORT_REPORTS = ['security-vulnerabilities', 'security-vulnerable-devices'] as const;
export type VulnExportReport = (typeof VULN_EXPORT_REPORTS)[number];
export const isVulnExport = (r: string): r is VulnExportReport => (VULN_EXPORT_REPORTS as readonly string[]).includes(r);
/**
 * The one filter each vulnerability schedule may keep, as 0135's
 * ReportSchedule_vulnerability_params CHECK: the CVE list's `kev` (only
 * "only") and the device list's `state` (one of vulnerabilities.ts's
 * DEVICE_STATES). Each is checked by the vulnerability service's own parser.
 */
export const VULN_FILTER_KEYS = { 'security-vulnerabilities': ['kev'], 'security-vulnerable-devices': ['state'] } as const;
/**
 * The third-party (possible) view's two exports, schedulable from 0.152
 * (sec.vuln-third-party-exports, §144): the products (no filter) and the
 * devices, which may keep one `state` of vuln-apps.ts APP_STATES, checked by
 * the third-party service's own parser (parseAppsQuery). Migration 0140's
 * ReportSchedule_third_party_params CHECK holds the same rule.
 */
export const APP_EXPORT_REPORTS = ['security-third-party', 'security-third-party-devices'] as const;
export type AppExportReport = (typeof APP_EXPORT_REPORTS)[number];
export const isAppExport = (r: string): r is AppExportReport => (APP_EXPORT_REPORTS as readonly string[]).includes(r);
export const APP_FILTER_KEYS = { 'security-third-party': [], 'security-third-party-devices': ['state'] } as const;
/**
 * The End of support view's two exports, schedulable from 0.251
 * (sec.app-lifecycle-exports, §252): the product lines (no filter) and the
 * devices, which may keep one `state` of app-lifecycle.ts
 * DEVICE_LIFECYCLE_STATES, checked by the lifecycle service's own parser
 * (parseLifecycleQuery). Migration 0199's ReportSchedule_app_lifecycle_params
 * CHECK holds the same rule. Not a tenant-level report: a schedule names a
 * customer (or every customer), as the other vulnerability exports do.
 */
export const LIFECYCLE_EXPORT_REPORTS = ['security-app-lifecycle', 'security-app-lifecycle-devices'] as const;
export type LifecycleExportReport = (typeof LIFECYCLE_EXPORT_REPORTS)[number];
export const isLifecycleExport = (r: string): r is LifecycleExportReport => (LIFECYCLE_EXPORT_REPORTS as readonly string[]).includes(r);
export const LIFECYCLE_FILTER_KEYS = { 'security-app-lifecycle': [], 'security-app-lifecycle-devices': ['state'] } as const;
/** Every key a schedule's `filters` object may carry, findings' and vulnerabilities'. */
export const SCHEDULE_FILTER_KEYS = [...FINDINGS_FILTER_KEYS, 'kev', 'state'] as const;

/**
 * The format a schedule stores: the one asked for when the report offers it,
 * the report's first format when none was asked for, and otherwise a refusal.
 */
export function formatFor(report: ScheduleFormatReport, asked: string | null | undefined): { ok: true; format: ScheduleFormat } | { ok: false; message: string } {
  const offered = SCHEDULE_FORMATS[report] as readonly ScheduleFormat[] | undefined;
  if (!offered) return { ok: false, message: 'This report cannot be scheduled.' };
  if (asked === null || asked === undefined) return { ok: true, format: offered[0] };
  if ((offered as readonly string[]).includes(asked)) return { ok: true, format: asked as ScheduleFormat };
  return { ok: false, message: `This report is attached as ${offered.map((f) => f.toUpperCase()).join(' or ')}.` };
}

/** What the mail and the console call a file of this format. */
export const FORMAT_LABEL: Record<ScheduleFormat, string> = { csv: 'CSV', pdf: 'PDF', json: 'JSON' };
