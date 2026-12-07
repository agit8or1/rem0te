/**
 * Which file a scheduled report may attach (0.135, sec.reports-scheduled-exports,
 * §127; docs/security-reports.md). Pure: no import, no clock.
 *
 *   the four 0.32 reports   CSV (ReportsService.exportCsv)
 *   security-summary        PDF (0.131, SecurityReportsService.exportPdf)
 *   security-findings       CSV or JSON (0.123, SecurityComplianceService.export)
 *   security-devices        CSV or JSON (0.123, the same export)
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
  'security-summary': ['pdf'],
  'security-findings': ['csv', 'json'],
  'security-devices': ['csv', 'json'],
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
