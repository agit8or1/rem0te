/**
 * Saved report filters (0.174, rep.saved-filters, §164; docs/reports.md).
 * Pure: no import, no clock, no I/O.
 *
 * A saved filter is a name for a set of a report's own filter keys: a site, a
 * period, the Center's finding filters. It belongs to one person (`user`) or
 * is shared with everyone who can read that report for one customer
 * (`business`). The customer is the row's own column, never a filter key, so
 * a filter can never name another business than the one it is stored for.
 *
 * Only the keys a report's page or schedule reads may be stored
 * (SAVED_FILTER_KEYS, report by report; migration 0155's CHECK holds the
 * union), and every value is checked again by the report's own parser in
 * SavedFiltersService before anything is written: parseReportQuery for the
 * console reports, parseFindingsQuery for the Center's findings. A value the
 * parser refuses is a 400, never dropped or widened.
 *
 * Applying one only fills a page's filters or a schedule's form. The report
 * read, the export and the schedule keep their own scope, capability and
 * audit: a saved filter grants nothing.
 */

/** The reports a filter may be saved for, in the order the console lists them. Migration 0155's CHECK names the same list. */
export const SAVED_FILTER_REPORTS = [
  'patch-compliance', 'agent-coverage', 'endpoint-health', 'alert-frequency', 'offline-time', 'warranty', 'software-compliance', 'security-findings',
] as const;
export type SavedFilterReport = (typeof SAVED_FILTER_REPORTS)[number];

/** Mine alone, or shared with the customer's readers of that report. Migration 0155's CHECK. */
export const SAVED_FILTER_SCOPES = ['user', 'business'] as const;
export type SavedFilterScope = (typeof SAVED_FILTER_SCOPES)[number];

/**
 * The keys each report may keep: what its page's filter bar (report-kit's
 * KEYS) or the findings filters read, the customer aside. The union is
 * ALL_SAVED_FILTER_KEYS, which migration 0155's CHECK holds.
 */
export const SAVED_FILTER_KEYS: Record<SavedFilterReport, readonly string[]> = {
  'patch-compliance': ['siteId'],
  'agent-coverage': ['siteId', 'silentDays'],
  'endpoint-health': ['siteId', 'silentDays'],
  'alert-frequency': ['siteId', 'days'],
  'offline-time': ['siteId', 'days'],
  'warranty': ['siteId'],
  'software-compliance': ['siteId'],
  'security-findings': ['siteId', 'status', 'severity', 'category', 'controlId'],
};

export const ALL_SAVED_FILTER_KEYS = ['siteId', 'days', 'silentDays', 'status', 'severity', 'category', 'controlId'] as const;

/** A person's own filters, across every report. */
export const SAVED_FILTERS_PER_OWNER = 50;
/** One customer's shared filters, across every report. */
export const SAVED_FILTERS_PER_BUSINESS = 100;
export const SAVED_FILTER_NAME_MAX = 80;
/** The longest value any key holds (an id, a control id, a number). */
export const SAVED_FILTER_VALUE_MAX = 80;

export const isSavedFilterReport = (r: unknown): r is SavedFilterReport => typeof r === 'string' && (SAVED_FILTER_REPORTS as readonly string[]).includes(r);
export const isSavedFilterScope = (s: unknown): s is SavedFilterScope => typeof s === 'string' && (SAVED_FILTER_SCOPES as readonly string[]).includes(s);

// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200E\u200F\u202A-\u202E\u2066-\u2069]/;

/** A name, trimmed: 1–80 characters, no control or direction-override characters. Null when refused. */
export function cleanName(v: unknown): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  if (!t || t.length > SAVED_FILTER_NAME_MAX || CONTROL.test(t)) return null;
  return t;
}

/**
 * The shape before the report's parser: a plain object with only the
 * report's own keys, each a non-empty string of at most 80 characters. Returns
 * the problem in words, or null. Empty values are dropped by the caller first.
 */
export function filterShapeProblem(report: SavedFilterReport, filters: unknown): string | null {
  if (filters === null || typeof filters !== 'object' || Array.isArray(filters)) return 'filters must be an object';
  const allowed = SAVED_FILTER_KEYS[report];
  for (const [k, v] of Object.entries(filters as Record<string, unknown>)) {
    if (!allowed.includes(k)) return allowed.length ? `This report keeps only these filters: ${allowed.join(', ')}.` : 'This report keeps no filters.';
    if (typeof v !== 'string' || !v || v.length > SAVED_FILTER_VALUE_MAX || CONTROL.test(v)) return `${k} must be a short text value`;
  }
  return null;
}

/** Drop empty values ('' / null / undefined), keeping the report's key order. */
export function compactFilters(report: SavedFilterReport, filters: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const k of SAVED_FILTER_KEYS[report]) {
    const v = filters[k];
    if (v !== undefined && v !== null && v !== '') out[k] = v;
  }
  for (const k of Object.keys(filters)) if (!(k in out) && filters[k] !== undefined && filters[k] !== null && filters[k] !== '') out[k] = filters[k];
  return out;
}
