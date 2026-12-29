import { BadRequestException } from '@nestjs/common';

/**
 * Central event-log search (0.265, mon.event-log-search, §268): the pure
 * part. No database, no clock but the one passed in, no Nest beyond the
 * exception: scripts/unit-event-log-search.mjs runs these directly.
 *
 * What is searched is only what the server stores. Three stores hold event
 * records:
 *
 *   - `collected` (0.316, §327, mon.event-log-collection): CollectedEvent.
 *     Whole logs forwarded by the devices of a customer that turned event log
 *     collection on, at the logs and levels its policy names, kept 30 days
 *     and under the customer's size cap; Security log text redacted on the
 *     device and again on the server.
 *   - `monitored`: MonitorEventFingerprint (0.66). One row per device, event
 *     monitor and distinct event, with the newest raw sample (message cut to
 *     300 characters by the agent), how often it was seen and when first and
 *     last. Only events an event-log monitor's filter matched reach it,
 *     including ones the classifier judged harmless and never raised.
 *   - `fetched`: the pages technicians fetched on a device's Event logs tab
 *     (EndpointCommand EVENT_LOG_QUERY results), kept for the agent-command
 *     retention window (90 days by default; the newest per device always).
 *
 * An event that was not collected, matched by a monitor or fetched is not on
 * the server, so it cannot be found here. The console and the docs say so in
 * these words (STORED_STATEMENT).
 */

export const STORED_STATEMENT =
  'This searches what the server stores: events collected from the devices of customers that turned event log collection on ' +
  '(kept 30 days, at the logs and levels their policy names, Security log text redacted), ' +
  'the events your event-log monitors received (each distinct event once per device and monitor, with its newest sample and how often it was seen, including events judged harmless) ' +
  'and the pages technicians fetched on a device\'s Event logs tab (kept for the agent-command retention window). ' +
  'An event that was not collected, matched by a monitor or fetched is not on the server and cannot be found here.';

export const SOURCES = ['collected', 'monitored', 'fetched'] as const;
export type Source = (typeof SOURCES)[number];
export const SOURCE_LABEL: Record<Source, string> = { collected: 'Collected', monitored: 'Monitor match', fetched: 'Fetch' };

/** Windows levels as a person names them. Information is 4 and 0 (LogAlways, most Security log entries). */
export const LEVELS = ['critical', 'error', 'warning', 'information', 'verbose'] as const;
export type Level = (typeof LEVELS)[number];
export const LEVEL_VALUES: Record<Level, number[]> = { critical: [1], error: [2], warning: [3], information: [4, 0], verbose: [5] };
const LEVEL_NAME: Record<number, string> = { 0: 'Information', 1: 'Critical', 2: 'Error', 3: 'Warning', 4: 'Information', 5: 'Verbose' };
export const levelName = (n: number | null | undefined): string => (n === null || n === undefined ? 'Unknown' : LEVEL_NAME[n] ?? 'Unknown');

/** The logs an event monitor may watch and a technician may fetch (monitoring/engine.ts, endpoint-inventory). */
export const LOGS = ['Application', 'System', 'Security', 'Setup', 'Windows PowerShell'] as const;

export const PAGE_SIZE = 50;
export const PAGE_SIZE_MAX = 200;
export const PAGE_MAX = 500;
/** The default window, and the widest one a query may ask for. */
export const DEFAULT_DAYS = 7;
export const MAX_RANGE_DAYS = 400;
/** The most devices one search covers. Above it the search is refused (pick a customer), never cut. */
export const SEARCH_MAX_DEVICES = 10_000;
export const TEXT_MIN = 2;
export const TEXT_MAX = 200;
const DAY = 86_400_000;

export interface EventSearchQuery {
  customerId: string | null;
  siteId: string | null;
  endpointId: string | null;
  groupId: string | null;
  tag: string | null;
  sources: Source[];
  logs: string[];
  levels: Level[];
  /** The numeric levels the chosen names stand for; empty is every level. */
  levelValues: number[];
  provider: string | null;
  eventId: number | null;
  text: string | null;
  from: Date;
  to: Date;
  page: number;
  pageSize: number;
}

type Q = Record<string, unknown>;
const bad = (message: string) => new BadRequestException({ code: 'BAD_FILTER', message });
const str = (v: unknown): string | null => (typeof v === 'string' && v.trim() ? v.trim() : null);
/** A query value that may be repeated (?level=a&level=b) or comma-separated. */
function list(v: unknown): string[] {
  const raw = Array.isArray(v) ? v : v === undefined || v === null ? [] : [v];
  const out: string[] = [];
  for (const x of raw) {
    if (typeof x !== 'string') throw bad('A filter value must be text.');
    for (const p of x.split(',')) if (p.trim()) out.push(p.trim());
  }
  if (out.length > 10) throw bad('Too many values for one filter.');
  return out;
}
const ID = /^[A-Za-z0-9_-]{8,64}$/;
function id(v: unknown, name: string): string | null {
  const s = str(v);
  if (s === null) return null;
  if (!ID.test(s)) throw bad(`${name} is not a valid id.`);
  return s;
}
function int(v: unknown, min: number, max: number, fallback: number, name: string): number {
  const s = str(v);
  if (s === null) return fallback;
  const n = Number(s);
  if (!Number.isInteger(n) || n < min || n > max) throw bad(`${name} must be a whole number from ${min} to ${max}.`);
  return n;
}
// Two flat patterns rather than one nested one (no nested quantifiers): a date, or a date and time with an optional zone.
const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
// eslint-disable-next-line security/detect-unsafe-regex -- anchored, fixed-width digit runs and three optional groups none of which repeats or nests
const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:\.\d{1,3})?(?:Z|[+-]\d{2}:\d{2})?$/;
function when(v: unknown, name: string): Date | null {
  const s = str(v);
  if (s === null) return null;
  if (!DATE_ONLY.test(s) && !DATE_TIME.test(s)) throw bad(`${name} must be a date and time (ISO 8601).`);
  const d = new Date(s);
  if (Number.isNaN(d.getTime())) throw bad(`${name} is not a real date.`);
  return d;
}

/** Parse and bound the query string. An unknown value is a 400, never widened into a default. */
export function parseEventSearchQuery(q: Q, now = Date.now()): EventSearchQuery {
  const sources = list(q.source);
  for (const s of sources) if (!(SOURCES as readonly string[]).includes(s)) throw bad(`source must be one of: ${SOURCES.join(', ')}.`);
  const logs = list(q.log);
  for (const l of logs) if (!(LOGS as readonly string[]).includes(l)) throw bad(`log must be one of: ${LOGS.join(', ')}.`);
  const levels = list(q.level);
  for (const l of levels) if (!(LEVELS as readonly string[]).includes(l)) throw bad(`level must be one of: ${LEVELS.join(', ')}.`);

  const provider = str(q.provider);
  if (provider !== null && provider.length > 128) throw bad('provider is at most 128 characters.');
  const text = str(q.text);
  if (text !== null && (text.length < TEXT_MIN || text.length > TEXT_MAX)) throw bad(`text must be ${TEXT_MIN} to ${TEXT_MAX} characters.`);
  const tag = str(q.tag);
  if (tag !== null && tag.length > 64) throw bad('tag is at most 64 characters.');
  const eventIdS = str(q.eventId);
  let eventId: number | null = null;
  if (eventIdS !== null) {
    if (!/^\d{1,10}$/.test(eventIdS) || Number(eventIdS) > 4_294_967_295) throw bad('eventId must be a whole number from 0 to 4294967295.');
    eventId = Number(eventIdS);
  }

  const to = when(q.to, 'to') ?? new Date(now);
  const from = when(q.from, 'from') ?? new Date(to.getTime() - DEFAULT_DAYS * DAY);
  if (from.getTime() > to.getTime()) throw bad('from must be before to.');
  if (to.getTime() - from.getTime() > MAX_RANGE_DAYS * DAY) throw bad(`The time range is at most ${MAX_RANGE_DAYS} days.`);

  const lv = [...new Set(levels)] as Level[];
  return {
    customerId: id(q.customerId ?? q.businessId, 'customerId'),
    siteId: id(q.siteId, 'siteId'),
    endpointId: id(q.endpointId, 'endpointId'),
    groupId: id(q.groupId, 'groupId'),
    tag,
    sources: (sources.length ? [...new Set(sources)] : [...SOURCES]) as Source[],
    logs: [...new Set(logs)],
    levels: lv,
    levelValues: [...new Set(lv.flatMap((l) => LEVEL_VALUES[l]))].sort((a, b) => a - b),
    provider, eventId, text, from, to,
    page: int(q.page, 1, PAGE_MAX, 1, 'page'),
    pageSize: int(q.pageSize, 1, PAGE_SIZE_MAX, PAGE_SIZE, 'pageSize'),
  };
}

/** The filters as recorded in an export's audit entry: ids and closed values only. Free text is recorded as present or not, never its words. */
export function auditFilters(q: EventSearchQuery) {
  return {
    customerId: q.customerId, siteId: q.siteId, endpointId: q.endpointId, groupId: q.groupId, tag: q.tag !== null,
    sources: q.sources, logs: q.logs, levels: q.levels, provider: q.provider !== null, eventId: q.eventId, text: q.text !== null,
    from: q.from.toISOString(), to: q.to.toISOString(),
  };
}

/** A stored row as the SQL returns it. */
export interface RawEventRow {
  source: Source;
  key: string;
  endpointId: string;
  at: Date | null;
  log: string | null;
  level: number | null;
  provider: string | null;
  eventId: bigint | number | null;
  message: string | null;
  seen: number | null;
  firstSeenAt: Date | null;
  eventAt: Date | null;
  class: string | null;
  monitorKey: string | null;
  commandId: string | null;
  /** collected only: Security log text, redacted on the device and on the server. */
  redacted: boolean | null;
}

export interface DeviceRef { id: string; name: string; customer: { id: string; name: string } | null; site: { id: string; name: string } | null }

/** One result row, in the console's and the JSON export's shape. Every text came from a device: rendered as text, never markup. */
export function rowOut(r: RawEventRow, d: DeviceRef | undefined) {
  const iso = (x: Date | null) => (x ? x.toISOString() : null);
  return {
    source: r.source,
    sourceLabel: SOURCE_LABEL[r.source],
    key: r.key,
    device: d ? { id: d.id, name: d.name } : { id: r.endpointId, name: '' },
    customer: d?.customer ?? null,
    site: d?.site ?? null,
    at: iso(r.at),
    log: r.log,
    level: r.level,
    levelName: levelName(r.level),
    provider: r.provider,
    eventId: r.eventId === null || r.eventId === undefined ? null : Number(r.eventId),
    message: r.message,
    // monitored only
    seen: r.source === 'monitored' ? r.seen : null,
    firstSeenAt: r.source === 'monitored' ? iso(r.firstSeenAt) : null,
    eventAt: iso(r.eventAt),
    class: r.source === 'monitored' ? r.class : null,
    monitorKey: r.source === 'monitored' ? r.monitorKey : null,
    // fetched only
    commandId: r.source === 'fetched' ? r.commandId : null,
    // collected only
    redacted: r.source === 'collected' ? !!r.redacted : null,
  };
}
export type EventRowOut = ReturnType<typeof rowOut>;

export const CSV_HEADER = ['Time (UTC)', 'Source', 'Customer', 'Site', 'Device', 'Log', 'Level', 'Provider', 'Event ID', 'Message', 'Times seen', 'First seen (UTC)', 'Event time (UTC)', 'Class'];
export function csvLine(r: EventRowOut): unknown[] {
  return [r.at ?? '', r.sourceLabel, r.customer?.name ?? '', r.site?.name ?? '', r.device.name, r.log ?? '', r.levelName, r.provider ?? '', r.eventId ?? '',
    r.message ?? '', r.seen ?? '', r.firstSeenAt ?? '', r.eventAt ?? '', r.class ?? ''];
}
