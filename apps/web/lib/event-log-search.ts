/**
 * Central event-log search (0.265, mon.event-log-search, §268): the console's
 * pure part. The filter choices mirror the API's closed lists
 * (apps/api/src/event-log-search/query.ts); the API refuses anything else.
 * No imports at run time: scripts/unit-event-log-search.mjs transpiles it.
 */

export const EVENT_LOGS = ['Application', 'System', 'Security', 'Setup', 'Windows PowerShell'] as const;
export const EVENT_LEVELS = [
  { value: 'critical', label: 'Critical' },
  { value: 'error', label: 'Error' },
  { value: 'warning', label: 'Warning' },
  { value: 'information', label: 'Information' },
  { value: 'verbose', label: 'Verbose' },
] as const;
export const EVENT_SOURCES = [
  { value: 'monitored', label: 'Monitor' },
  { value: 'fetched', label: 'Fetched page' },
] as const;
export const EVENT_RANGES = [
  { hours: 24, label: 'Last 24 hours' },
  { hours: 72, label: 'Last 3 days' },
  { hours: 168, label: 'Last 7 days' },
  { hours: 720, label: 'Last 30 days' },
  { hours: 2160, label: 'Last 90 days' },
] as const;

export interface EventFilters {
  text: string; eventId: string; provider: string; tag: string;
  endpointId: string; siteId: string; groupId: string;
  logs: string[]; levels: string[]; sources: string[];
  rangeHours: number;
}
export const emptyFilters = (): EventFilters => ({
  text: '', eventId: '', provider: '', tag: '', endpointId: '', siteId: '', groupId: '', logs: [], levels: [], sources: [], rangeHours: 168,
});

/**
 * The query string for one search: only the filters that are set, lists
 * comma-joined (axios would otherwise send `level[]=`), and the window as
 * absolute times from `now`, so paging and the export read the same window
 * the reader searched.
 */
export function searchParams(businessId: string, f: EventFilters, now: number): Record<string, string> {
  const p: Record<string, string> = {};
  if (businessId) p.customerId = businessId;
  const t = (s: string) => s.trim();
  if (t(f.text).length >= 2) p.text = t(f.text);
  if (/^\d{1,10}$/.test(t(f.eventId))) p.eventId = t(f.eventId);
  if (t(f.provider)) p.provider = t(f.provider);
  if (t(f.tag)) p.tag = t(f.tag);
  if (f.endpointId) p.endpointId = f.endpointId;
  if (f.siteId) p.siteId = f.siteId;
  if (f.groupId) p.groupId = f.groupId;
  if (f.logs.length) p.log = f.logs.join(',');
  if (f.levels.length) p.level = f.levels.join(',');
  if (f.sources.length) p.source = f.sources.join(',');
  const hours = EVENT_RANGES.some((r) => r.hours === f.rangeHours) ? f.rangeHours : 168;
  p.to = new Date(now).toISOString();
  p.from = new Date(now - hours * 3_600_000).toISOString();
  return p;
}

export interface EventRow {
  source: 'monitored' | 'fetched'; sourceLabel: string; key: string;
  device: { id: string; name: string }; customer: { id: string; name: string } | null; site: { id: string; name: string } | null;
  at: string | null; log: string | null; level: number | null; levelName: string; provider: string | null; eventId: number | null; message: string | null;
  seen: number | null; firstSeenAt: string | null; eventAt: string | null; class: string | null; monitorKey: string | null; commandId: string | null;
}
export interface EventSearchResult {
  statement: string;
  scope: { customer: { id: string; name: string } | null; devices: number };
  filters: { sources: string[]; logs: string[]; levels: string[]; from: string; to: string };
  total: number; page: number; pageSize: number; rows: EventRow[];
}
