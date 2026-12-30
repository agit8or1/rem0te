/**
 * The period summary (0.284, §291, rep.period-summary): one customer's
 * figures over a period, each saying where it came from, when its newest
 * evidence was observed, how complete it is and how much of it is unknown.
 * Data only: no score, no verdict, no price, no layout. Pure: no Nest, no
 * Prisma. unit-period-summary.mjs tests it; ReportsService.periodSummary
 * reads the rows and calls it.
 *
 * Every figure has P32's shape (INTEGRATION_COORDINATION.md §12N,
 * `period-summary`): `source`, `observed_at`, `completeness_percent`,
 * `unknown` and `values` (numbers only, closed keys), so sending it to
 * ClientSt0r later is a mapping and not a rewrite. Two local fields sit beside
 * them: `included` (false when the reader may not see that data, with the
 * reason, and then no number at all) and `note`.
 *
 * Unknown is never folded into a pass: a day with no availability row is
 * unobserved minutes, a day with no patch row is unknown, a device with no
 * evidence of encryption is unknown, never encrypted.
 */

export const DAY_MS = 86_400_000;
const MIN_MS = 60_000;
/** The longest period one summary covers: the history is kept 400 days. */
export const PERIOD_MAX_DAYS = 400;
/** The period when none is asked for: the last 30 whole UTC days. */
export const PERIOD_DEFAULT_DAYS = 30;

export const FIGURE_KEYS = [
  'device_counts', 'availability_minutes', 'patch_compliance', 'security_score_bands', 'health_score_bands', 'encryption_coverage',
  'warranty', 'end_of_support', 'alerts_by_kind', 'remote_support', 'remediation_outcomes', 'monitoring_coverage',
] as const;
export type FigureKey = (typeof FIGURE_KEYS)[number];

export interface Figure {
  source: string;
  observed_at: string | null;
  completeness_percent: number;
  unknown: number;
  values: Record<string, number>;
  included: boolean;
  note: string | null;
}

const VALUE_KEY = /^[a-z0-9_.:-]{1,64}$/;
const SOURCE_RE = /^[a-z0-9_.-]{1,64}$/;

/** A figure, its values cleaned to P32's rules: numeric, finite, closed key shapes. Never more than 100% complete. */
export function figure(source: string, observedAt: Date | null, completeness: number, unknown: number, values: Record<string, number | null | undefined>, note: string | null = null): Figure {
  if (!SOURCE_RE.test(source)) throw new Error(`figure source ${source} is not a source`);
  const v: Record<string, number> = {};
  for (const [k, n] of Object.entries(values)) {
    if (!VALUE_KEY.test(k)) throw new Error(`figure value ${k} is not a key`);
    // A value that is not known is left out, never written as 0.
    if (typeof n === 'number' && Number.isFinite(n)) v[k] = n;
  }
  return {
    source, observed_at: observedAt ? observedAt.toISOString() : null,
    completeness_percent: Math.max(0, Math.min(100, Math.floor(completeness))),
    unknown: Math.max(0, Math.round(unknown)), values: v, included: true, note,
  };
}

/** A figure the reader may not see: no number at all, only why. */
export function notIncluded(source: string, why: string): Figure {
  return { source, observed_at: null, completeness_percent: 0, unknown: 0, values: {}, included: false, note: why };
}

export interface Period { from: Date; to: Date; days: number }

const DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
const parseDay = (v: unknown): number | null => {
  if (typeof v !== 'string' || !DAY_RE.test(v)) return null;
  const t = Date.parse(`${v}T00:00:00Z`);
  return Number.isFinite(t) && new Date(t).toISOString().slice(0, 10) === v ? t : null;
};
const floorDay = (t: number) => t - (((t % DAY_MS) + DAY_MS) % DAY_MS);

/**
 * The period from `from` and `to` (YYYY-MM-DD, UTC days, both included).
 * Neither: the last 30 whole days before today. A period that ends after
 * today is cut at today; one that is backwards, malformed, or longer than 400
 * days is refused with words fit for a 400.
 */
export function parsePeriod(q: { from?: unknown; to?: unknown }, now: number): Period | { error: string } {
  const today = floorDay(now);
  const hasFrom = q.from !== undefined && q.from !== '', hasTo = q.to !== undefined && q.to !== '';
  let from: number, toDay: number;
  if (!hasFrom && !hasTo) { toDay = today - DAY_MS; from = toDay - (PERIOD_DEFAULT_DAYS - 1) * DAY_MS; }
  else {
    const f = parseDay(q.from), t = parseDay(q.to);
    if (f === null || t === null) return { error: 'from and to must both be dates, YYYY-MM-DD (UTC)' };
    from = f; toDay = Math.min(t, today);
  }
  if (toDay < from) return { error: 'to must be on or after from, and from may not be in the future' };
  const days = Math.round((toDay - from) / DAY_MS) + 1;
  if (days > PERIOD_MAX_DAYS) return { error: `A period is at most ${PERIOD_MAX_DAYS} days: the history behind it is kept 400 days` };
  return { from: new Date(from), to: new Date(toDay + DAY_MS), days };
}

/** The UTC days of a period, as YYYY-MM-DD. */
export function daysOf(p: Period): string[] {
  const out: string[] = [];
  for (let t = p.from.getTime(); t < p.to.getTime(); t += DAY_MS) out.push(new Date(t).toISOString().slice(0, 10));
  return out;
}

/**
 * What full observation of one computer over the period would be: minutes
 * from the later of the period start and its enrolment, to the earlier of the
 * period end and now; and the UTC days that span touches (a patch row a day).
 * A computer enrolled after the period has none. A computer retired (archived)
 * is expected only up to its retirement (0.305, rep.period-summary-retired):
 * one retired before the period has none.
 */
export function expectedFor(p: Period, enrolledAt: Date, now: number, retiredAt: Date | null = null): { minutes: number; days: number } {
  const start = Math.max(p.from.getTime(), enrolledAt.getTime());
  const end = Math.min(p.to.getTime(), now, retiredAt ? retiredAt.getTime() : Infinity);
  if (end <= start) return { minutes: 0, days: 0 };
  return { minutes: Math.floor((end - start) / MIN_MS), days: Math.round((floorDay(end - 1) - floorDay(start)) / DAY_MS) + 1 };
}

/** The newest of some dates, or null. */
export function newest(ds: readonly (Date | null | undefined)[]): Date | null {
  let m: Date | null = null;
  for (const d of ds) if (d && (!m || d > m)) m = d;
  return m;
}

/** n of total as a completeness percentage: 100 with nothing expected, floored, never over 100. */
export const pct = (n: number, total: number) => (total > 0 ? Math.min(100, Math.floor((n / total) * 100)) : 100);

/** A closed key from a free word: lower case, anything else an underscore, at most 64. */
export const keyOf = (s: string) => s.toLowerCase().replace(/[^a-z0-9_.:-]/g, '_').slice(0, 64) || 'unknown';

/** The words the summary's definition is given in. */
export const PERIOD_SUMMARY_DEFINITION =
  'One customer\'s figures over a period of whole UTC days. Every figure names its source, when its newest evidence was observed, how complete it is, and how much of it is unknown. ' +
  'Availability counts the minutes the staleness sweep observed each device online, agent silent or offline; minutes nobody observed are unobserved, never online. ' +
  'Patch compliance counts each device on each day once, as that day\'s stored state; a day with no row, a stale scan or no scan is unknown, never compliant. ' +
  'Encryption, warranty, end of support and monitoring coverage are as they stand now, not over the period. Figures you may not see are left out with the reason, never shown as zero.';
