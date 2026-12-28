/**
 * "Schedule this export" (0.138, sec.reports-export-schedule-link, §130;
 * docs/security-reports.md) and the schedule form's control filter
 * (sec.reports-schedule-control-filter).
 *
 * Pure: no import, no clock, no request. The Security & Compliance Center's
 * findings page and its device-score list link to Reports → Scheduled
 * reports with the view's filters and a format in the address bar; the
 * schedule page reads them back through readExportPrefill and only fills its
 * form. Nothing here saves, and nothing here is trusted: the server parses a
 * schedule with the Center's own parser (parseFindingsQuery) when it is
 * saved, as it parses any other.
 *
 * Every value is one of a closed list, the API's own, in its order:
 *   FINDING_STATUSES  security-compliance.service.ts FINDING_FILTERS
 *   SEVERITIES        security-center/controls.ts SEVERITIES
 *   CATEGORIES        security-center/controls.ts CATEGORIES
 *   SCHEDULE_FORMATS  reports/schedule-formats.ts, for these three reports
 * A control id is only a shape here (CONTROL_ID_RE); the picker offers only
 * the catalog the server sent (the findings read's facets.controls), and a
 * prefilled id the catalog does not list is dropped (keepCatalogControl).
 *
 * 0.146 (sec.reports-vulnerability-exports-schedule, §138): the
 * Vulnerabilities page's two exports link here too, each with its one closed
 * filter (VULN_FILTER_KEYS, the API's): the CVE list's `kev` (only "only")
 * and the device list's exposure `state` (VULN_DEVICE_STATES, vulnerabilities.ts
 * DEVICE_STATES, in order).
 *
 * 0.152 (sec.vuln-third-party-exports, §144): the third-party (possible)
 * view's two exports link here too: the products export with no filter, the
 * devices export with its one third-party `state` (APP_DEVICE_STATES,
 * vuln-apps.ts APP_STATES, in order; APP_FILTER_KEYS, the API's).
 *
 * 0.251 (sec.app-lifecycle-exports, §252): the End of support view's two
 * exports link here too, before the third-party pair: the product-line
 * export with no filter, the devices export with its one end-of-support
 * `state` (LIFECYCLE_DEVICE_STATES, app-lifecycle.ts DEVICE_LIFECYCLE_STATES,
 * in order; LIFECYCLE_FILTER_KEYS, the API's). From 0.303 both carry a tenant.
 *
 * 0.150 (sec.reports-schedule-tenant-level, §142): at a tenant's level (a
 * Platform Admin's), the link carries the tenant (`tenantId`) instead of a
 * business and site, and only for the reports that read one
 * (TENANT_LINK_REPORTS, the API's TENANT_LEVEL_REPORTS); a vulnerability
 * export at a tenant's level gets no tenant, and the link is not drawn there.
 * Whether to draw it at all is still the server's word (`may.create`, read
 * for that tenant).
 */

export const SCHEDULE_LINK_REPORTS = ['security-summary', 'security-findings', 'security-devices', 'security-vulnerabilities', 'security-vulnerable-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices', 'security-third-party', 'security-third-party-devices'] as const;
export type ScheduleLinkReport = (typeof SCHEDULE_LINK_REPORTS)[number];
/** 0.150: the reports a tenant's schedule may name (the API's TENANT_LEVEL_REPORTS, in order; 0.303 adds the end-of-support pair). */
export const TENANT_LINK_REPORTS = ['security-summary', 'security-findings', 'security-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices'] as const;
export const isTenantLinkReport = (r: string): boolean => (TENANT_LINK_REPORTS as readonly string[]).includes(r);

export const FINDING_STATUSES = ['fail', 'pass', 'unknown', 'not_applicable', 'stale', 'excepted'] as const;
export const SEVERITIES = ['low', 'medium', 'high', 'critical'] as const;
export const CATEGORIES = ['identity', 'endpoint_protection', 'patching', 'network', 'encryption', 'hardening', 'logging', 'application', 'configuration'] as const;
export const SCHEDULE_FORMATS: Readonly<Record<ScheduleLinkReport, readonly string[]>> = {
  'security-summary': ['pdf'],
  'security-findings': ['csv', 'json'],
  'security-devices': ['csv', 'json'],
  'security-vulnerabilities': ['csv', 'json'],
  'security-vulnerable-devices': ['csv', 'json'],
  'security-app-lifecycle': ['csv', 'json'],
  'security-app-lifecycle-devices': ['csv', 'json'],
  'security-third-party': ['csv', 'json'],
  'security-third-party-devices': ['csv', 'json'],
};
/** The exposure states the device list filters by (the API's vulnerabilities.ts DEVICE_STATES). */
export const VULN_DEVICE_STATES = ['exposed', 'none_reported', 'unknown', 'not_applicable'] as const;
/** The one filter each vulnerability export's schedule keeps (the API's VULN_FILTER_KEYS). */
export const VULN_FILTER_KEYS = { 'security-vulnerabilities': ['kev'], 'security-vulnerable-devices': ['state'] } as const;
export type VulnFilters = { kev?: 'only'; state?: string };
/** 0.152: the third-party states the devices export filters by (the API's vuln-apps.ts APP_STATES, in order). */
export const APP_DEVICE_STATES = ['possible', 'none_found', 'unknown', 'not_applicable'] as const;
/** 0.152: the filter each third-party export's schedule keeps (the API's APP_FILTER_KEYS). */
export const APP_FILTER_KEYS = { 'security-third-party': [], 'security-third-party-devices': ['state'] } as const;
/** 0.251: the end-of-support states the devices export filters by (the API's app-lifecycle.ts DEVICE_LIFECYCLE_STATES, in order). */
export const LIFECYCLE_DEVICE_STATES = ['ended', 'ending', 'none_found', 'unknown', 'not_assessed'] as const;
/** 0.251: the filter each end-of-support export's schedule keeps (the API's LIFECYCLE_FILTER_KEYS). */
export const LIFECYCLE_FILTER_KEYS = { 'security-app-lifecycle': [], 'security-app-lifecycle-devices': ['state'] } as const;
/** The four findings filters a schedule keeps (the API's FINDINGS_FILTER_KEYS). */
export const FINDINGS_FILTER_KEYS = ['status', 'severity', 'category', 'controlId'] as const;
export type FindingsFilterKey = (typeof FINDINGS_FILTER_KEYS)[number];
export type FindingsFilters = Partial<Record<FindingsFilterKey, string>>;

/** A record id, as the schedule page and the API accept one. */
export const ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
/** The shape of a catalog control id; whether it is one is the catalog's answer. */
export const CONTROL_ID_RE = /^[A-Za-z][A-Za-z0-9_.]{1,63}$/;

const has = (list: readonly string[], v: unknown): v is string => typeof v === 'string' && list.includes(v);

/** One findings filter, kept only when it is one of its closed values. */
export function cleanFilter(key: FindingsFilterKey, v: unknown): string | null {
  if (key === 'status') return has(FINDING_STATUSES, v) ? v : null;
  if (key === 'severity') return has(SEVERITIES, v) ? v : null;
  if (key === 'category') return has(CATEGORIES, v) ? v : null;
  return typeof v === 'string' && CONTROL_ID_RE.test(v) ? v : null;
}

export function cleanFilters(f: Partial<Record<string, unknown>> | null | undefined): FindingsFilters {
  const out: FindingsFilters = {};
  for (const k of FINDINGS_FILTER_KEYS) { const v = cleanFilter(k, f?.[k]); if (v) out[k] = v; }
  return out;
}

export interface CenterView {
  /** 0.150: a tenant's level (a Platform Admin's); ignored once a business is named. */
  tenantId?: string | null;
  customerId?: string | null; siteId?: string | null;
  status?: string | null; severity?: string | null; category?: string | null; controlId?: string | null;
  /** 0.146: the vulnerability exports' filters. */
  kev?: string | null; state?: string | null;
}

/** A vulnerability export's filter, kept only when it is the report's own key and one of its closed values. */
export function cleanVulnFilters(report: ScheduleLinkReport, f: Partial<Record<string, unknown>> | null | undefined): VulnFilters {
  if (report === 'security-vulnerabilities') return f?.kev === 'only' ? { kev: 'only' } : {};
  if (report === 'security-vulnerable-devices') return has(VULN_DEVICE_STATES, f?.state) ? { state: f!.state as string } : {};
  // 0.152: the third-party devices export keeps one third-party state; the products export none.
  if (report === 'security-third-party-devices') return has(APP_DEVICE_STATES, f?.state) ? { state: f!.state as string } : {};
  // 0.251: the end-of-support devices export keeps one end-of-support state; the product-line export none.
  if (report === 'security-app-lifecycle-devices') return has(LIFECYCLE_DEVICE_STATES, f?.state) ? { state: f!.state as string } : {};
  return {};
}

/**
 * Reports → Scheduled reports, prefilled with this view. Only the report, the
 * business and site (ids), the findings filters (findings only, closed
 * values), the format (one the report offers, else its first) and `from`.
 */
export function exportScheduleHref(report: ScheduleLinkReport, view: CenterView, format?: string | null): string {
  const q = new URLSearchParams({ report });
  if (view.customerId && ID_RE.test(view.customerId)) q.set('businessId', view.customerId);
  else if (view.tenantId && ID_RE.test(view.tenantId) && isTenantLinkReport(report)) q.set('tenantId', view.tenantId);
  if (view.siteId && ID_RE.test(view.siteId) && q.has('businessId')) q.set('siteId', view.siteId);
  if (report === 'security-findings') {
    const f = cleanFilters(view as Record<string, unknown>);
    for (const k of FINDINGS_FILTER_KEYS) if (f[k]) q.set(k, f[k]!);
  }
  const v = cleanVulnFilters(report, view as Record<string, unknown>);
  if (v.kev) q.set('kev', v.kev);
  if (v.state) q.set('state', v.state);
  const formats = SCHEDULE_FORMATS[report];
  q.set('format', has(formats, format) ? format : formats[0]);
  q.set('from', 'export');
  return `/reports/schedules?${q}`;
}

export interface ExportPrefill {
  report: ScheduleLinkReport;
  format: string;
  filters: FindingsFilters | VulnFilters | null;
  /** 0.150: a tenant's level, only for TENANT_LINK_REPORTS and only a well-formed id. */
  tenantId: string | null;
  /** Arrived from a Center export link: the file is meant to be attached. */
  attach: boolean;
}

/**
 * The export half of the schedule page's prefill, read from the address bar.
 * Null for any other report. Unknown values are dropped, never kept; the
 * business and site are read by the page's own prefill as before.
 */
export function readExportPrefill(search: string): ExportPrefill | null {
  let q: URLSearchParams;
  try { q = new URLSearchParams(search); } catch { return null; }
  const report = q.get('report');
  if (!has(SCHEDULE_LINK_REPORTS, report)) return null;
  const r = report as ScheduleLinkReport;
  const formats = SCHEDULE_FORMATS[r];
  const asked = q.get('format');
  const filters = r === 'security-findings'
    ? cleanFilters(Object.fromEntries(FINDINGS_FILTER_KEYS.map((k) => [k, q.get(k)])))
    : r === 'security-vulnerabilities' || r === 'security-vulnerable-devices' || r === 'security-third-party' || r === 'security-third-party-devices'
      || r === 'security-app-lifecycle' || r === 'security-app-lifecycle-devices'
      ? cleanVulnFilters(r, { kev: q.get('kev'), state: q.get('state') })
      : null;
  const tenant = q.get('tenantId');
  const tenantId = tenant && ID_RE.test(tenant) && isTenantLinkReport(r) && !q.get('businessId') ? tenant : null;
  return { report: r, format: has(formats, asked) ? asked : formats[0], filters, tenantId, attach: q.get('from') === 'export' };
}

export interface CatalogControl { id: string; title: string; category: string }

/** The control picker's options: the server's catalog, narrowed to a category when one is chosen. */
export function controlOptions(catalog: readonly CatalogControl[] | null | undefined, category: string | null | undefined): CatalogControl[] {
  return (catalog ?? []).filter((c) => CONTROL_ID_RE.test(c.id) && (!category || c.category === category));
}

/**
 * A control id kept only when the catalog lists it (and, with a category,
 * in that category). Null while the catalog is not loaded: unknown is never
 * taken as listed.
 */
export function keepCatalogControl(controlId: string | null | undefined, catalog: readonly CatalogControl[] | null | undefined, category?: string | null): string | null {
  if (!controlId || !catalog) return null;
  return controlOptions(catalog, category).some((c) => c.id === controlId) ? controlId : null;
}

/**
 * Whether to draw the link: only on the server's word. The view's own read
 * succeeded (security:view, scoped) and the schedules read for that business
 * said this person may create a schedule there. Anything else (loading, an
 * error, a refusal) is no link.
 */
export function mayScheduleExport(viewLoaded: boolean, schedules: { may?: { create?: unknown } } | null | undefined): boolean {
  return viewLoaded === true && schedules?.may?.create === true;
}
