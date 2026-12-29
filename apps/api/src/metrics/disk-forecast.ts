/**
 * Disk capacity forecast (0.239, mon.disk-forecast, §235; docs/monitoring.md
 * "Disk forecast", docs/metric-history.md).
 *
 * Pure: it imports nothing, reads no clock (`now` is passed in, every time is
 * epoch milliseconds) and touches no database. The monitoring sweep and the
 * device's Performance tab both hand it one volume's stored samples
 * (EndpointDiskSample: used percent, one per inventory pass, about every six
 * hours) and it answers when the volume fills at the recent rate, or that it
 * cannot say. The unit test (scripts/unit-disk-forecast.mjs) runs exactly
 * what the API runs.
 *
 * **The method.** A Theil–Sen line over the window (the last `windowDays`,
 * default 14): the slope is the median of the slopes between every pair of
 * samples, so one wild reading (a temporary file, a reporting glitch) moves
 * it by at most one rank, where least squares would follow it. The level is
 * the median of what each sample says the line is at the newest sample. The
 * slope's 95% interval is Sen's rank interval (Kendall's variance), and the
 * days to full are (100 − level) ÷ slope, with the interval's ends giving the
 * soonest and latest of the range.
 *
 * **What it refuses.** It never invents a date from too little evidence. It
 * answers `insufficient`, with the reason, when:
 *
 *   too_few_points  fewer than FORECAST.minPoints samples in the window;
 *   span_too_short  the samples cover less than FORECAST.minSpanDays;
 *   stale           the newest sample is older than FORECAST.staleHours (the
 *                   device stopped reporting: the rate is history, not now);
 *   cleanup         the volume dropped by FORECAST.cleanupDropPct points or
 *                   more (a clean-up, a deleted backup) and what came after
 *                   is too little to forecast from. A drop resets the window
 *                   to the samples after it: a line drawn across a clean-up
 *                   says the disk is emptying, which it is not;
 *   flat            the line is level (slope at or below zero, and its
 *                   interval reaches above zero);
 *   decreasing      the whole interval is below zero: the disk is emptying;
 *   uncertain       the slope is positive but its interval reaches zero or
 *                   below: the growth is not distinguishable from noise.
 *
 * A drop counts as a clean-up only when it lasts: the next sample (if there
 * is one) is also down by at least half the drop. A single low reading
 * between normal ones is an outlier, and Theil–Sen ignores it.
 */

export const DAY_MS = 86_400_000;
export const HOUR_MS = 3_600_000;

export const FORECAST = {
  /** The windows a monitor may name, in days; 14 is the default. */
  windows: [7, 14, 30] as const,
  defaultWindowDays: 14,
  /** At least this many samples after any clean-up. Inventory passes are six-hourly, so 8 is two days of reports. */
  minPoints: 8,
  /** The samples must span at least this many days. */
  minSpanDays: 3,
  /** The newest sample may be at most this old (two missed days of six-hourly passes). */
  staleHours: 48,
  /** A drop of this many percentage points from the recent level is a clean-up. */
  cleanupDropPct: 5,
  /** Samples above this many are reduced to time-bucket medians first, so a pass stays bounded (n² pairs). */
  maxPoints: 120,
  /** Sen's interval at 95%. */
  z: 1.96,
  /** A forecast further out than this (ten years) is reported as that, not as a date. */
  maxDays: 3650,
} as const;

export type ForecastWindow = (typeof FORECAST.windows)[number];
export const FORECAST_REASONS = ['too_few_points', 'span_too_short', 'stale', 'cleanup', 'flat', 'decreasing', 'uncertain'] as const;
export type ForecastReason = (typeof FORECAST_REASONS)[number];
export type Confidence = 'high' | 'medium' | 'low';

export interface ForecastPoint { t: number; used: number }

interface Common {
  windowDays: number;
  /** Samples used (after any clean-up reset). */
  points: number;
  /** Days between the first and newest sample used. */
  spanDays: number;
  /** When a clean-up reset the window, or null. */
  cleanupAt: number | null;
  /** The newest sample's time and value, or null with no samples. */
  lastAt: number | null;
  lastUsed: number | null;
}
export interface ForecastOk extends Common {
  status: 'forecast';
  /** Percentage points a day: the median and its 95% interval (low > 0). */
  ratePerDay: number; rateLow: number; rateHigh: number;
  /** The line's level at the newest sample, percent used. */
  level: number;
  /** Days from `now` until 100%, and the range from the interval. Capped at FORECAST.maxDays. */
  daysToFull: number; daysSoonest: number; daysLatest: number;
  /** Epoch ms of the point estimate, or null past maxDays. */
  fullAt: number | null;
  confidence: Confidence;
}
export interface ForecastNone extends Common {
  status: 'insufficient';
  reason: ForecastReason;
  /** The median slope when one was computed (flat, decreasing, uncertain), else null. */
  ratePerDay: number | null;
}
export type DiskForecast = ForecastOk | ForecastNone;

const finite = (v: unknown): v is number => typeof v === 'number' && Number.isFinite(v);
const r2 = (v: number) => Math.round(v * 100) / 100;
const r1 = (v: number) => Math.round(v * 10) / 10;

function median(xs: number[]): number {
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}

/** A window's samples, newest last: finite, 0–100, inside [now − window, now], one per time. */
export function windowPoints(points: ForecastPoint[], now: number, windowDays: number): ForecastPoint[] {
  const from = now - windowDays * DAY_MS;
  const seen = new Set<number>();
  return points
    .filter((p) => p && finite(p.t) && finite(p.used) && p.used >= 0 && p.used <= 100 && p.t >= from && p.t <= now)
    .sort((a, b) => a.t - b.t)
    .filter((p) => (seen.has(p.t) ? false : (seen.add(p.t), true)));
}

/**
 * The index the window restarts from after the newest lasting clean-up, or 0.
 * A drop is measured from the median of up to three samples before it (so
 * one high outlier before it is not the reference), and it lasts when the
 * next sample, if any, is down by at least half as much.
 */
export function cleanupStart(ps: ForecastPoint[], dropPct = FORECAST.cleanupDropPct): number {
  let start = 0;
  for (let i = 1; i < ps.length; i++) {
    const ref = median(ps.slice(Math.max(start, i - 3), i).map((p) => p.used));
    if (ref - ps[i].used < dropPct) continue;
    const next = ps[i + 1];
    if (next && ref - next.used < dropPct / 2) continue; // a single low reading: an outlier, not a clean-up
    start = i;
  }
  return start;
}

/** Reduce to at most `max` points: medians of equal time buckets, so the pair count stays bounded. */
export function thin(ps: ForecastPoint[], max = FORECAST.maxPoints): ForecastPoint[] {
  if (ps.length <= max) return ps;
  const t0 = ps[0].t, span = ps[ps.length - 1].t - t0 || 1;
  const buckets = new Map<number, ForecastPoint[]>();
  for (const p of ps) {
    const b = Math.min(max - 1, Math.floor(((p.t - t0) / span) * max));
    const l = buckets.get(b) ?? [];
    l.push(p); buckets.set(b, l);
  }
  return [...buckets.keys()].sort((a, b) => a - b).map((b) => {
    const l = buckets.get(b)!;
    return { t: median(l.map((p) => p.t)), used: median(l.map((p) => p.used)) };
  });
}

/** Theil–Sen: the median pairwise slope (per day), Sen's 95% interval, and the level at the newest point. */
export function theilSen(ps: ForecastPoint[], z = FORECAST.z): { slope: number; low: number; high: number; level: number } {
  const tl = ps[ps.length - 1].t;
  const x = ps.map((p) => (p.t - tl) / DAY_MS), y = ps.map((p) => p.used);
  const slopes: number[] = [];
  for (let i = 0; i < ps.length; i++) for (let j = i + 1; j < ps.length; j++) {
    const dx = x[j] - x[i];
    if (dx > 0) slopes.push((y[j] - y[i]) / dx);
  }
  slopes.sort((a, b) => a - b);
  const n = ps.length, N = slopes.length;
  const slope = median(slopes);
  const c = z * Math.sqrt((n * (n - 1) * (2 * n + 5)) / 18);
  const lo = Math.max(0, Math.floor((N - c) / 2));
  const hi = Math.min(N - 1, Math.ceil((N + c) / 2));
  const level = median(y.map((v, i) => v - slope * x[i]));
  return { slope, low: slopes[lo], high: slopes[hi], level };
}

/**
 * The forecast for one volume. `points` may be in any order and may include
 * samples outside the window; only the window is read.
 */
export function forecastDisk(points: ForecastPoint[], now: number, windowDays: number = FORECAST.defaultWindowDays): DiskForecast {
  const all = windowPoints(points, now, windowDays);
  const start = cleanupStart(all);
  const used = thin(all.slice(start));
  const cleanupAt = start > 0 ? all[start].t : null;
  const last = all[all.length - 1] ?? null;
  const base = {
    windowDays, points: used.length, cleanupAt,
    spanDays: used.length ? r1((used[used.length - 1].t - used[0].t) / DAY_MS) : 0,
    lastAt: last?.t ?? null, lastUsed: last ? r1(last.used) : null,
  };
  const none = (reason: ForecastReason, ratePerDay: number | null = null): ForecastNone => ({ status: 'insufficient', reason, ratePerDay: ratePerDay === null ? null : r2(ratePerDay), ...base });
  if (last && now - last.t > FORECAST.staleHours * HOUR_MS) return none('stale');
  if (used.length < FORECAST.minPoints) return none(cleanupAt !== null ? 'cleanup' : 'too_few_points');
  if ((used[used.length - 1].t - used[0].t) / DAY_MS < FORECAST.minSpanDays) return none(cleanupAt !== null ? 'cleanup' : 'span_too_short');
  const f = theilSen(used);
  if (f.slope <= 0) return none(f.high < 0 ? 'decreasing' : 'flat', f.slope);
  if (f.low <= 0) return none('uncertain', f.slope);
  const level = Math.min(100, Math.max(0, f.level));
  const since = (now - used[used.length - 1].t) / DAY_MS;
  const days = (rate: number) => Math.min(FORECAST.maxDays, Math.max(0, (100 - level) / rate - since));
  const daysToFull = days(f.slope), daysSoonest = days(f.high), daysLatest = days(f.low);
  const ratio = daysSoonest > 0 ? daysLatest / daysSoonest : 1;
  const confidence: Confidence = ratio <= 1.5 && used.length >= 20 ? 'high' : ratio <= 3 ? 'medium' : 'low';
  return {
    status: 'forecast', ...base,
    ratePerDay: r2(f.slope), rateLow: r2(f.low), rateHigh: r2(f.high), level: r1(level),
    daysToFull: r1(daysToFull), daysSoonest: r1(daysSoonest), daysLatest: r1(daysLatest),
    fullAt: daysToFull < FORECAST.maxDays ? Math.round(now + daysToFull * DAY_MS) : null,
    confidence,
  };
}

const REASON_TEXT: Record<ForecastReason, string> = {
  too_few_points: 'not enough history yet',
  span_too_short: 'not enough history yet',
  stale: 'no recent reports from this device',
  cleanup: 'space was freed recently; the forecast restarts from there',
  flat: 'not growing',
  decreasing: 'shrinking',
  uncertain: 'growth too small to tell from noise',
};

const days = (d: number) => (d >= FORECAST.maxDays ? 'more than ten years' : d < 1 ? 'less than a day' : `about ${Math.round(d)} day${Math.round(d) === 1 ? '' : 's'}`);

/** One line saying what the forecast is and what it rests on: "At the last 14 days' rate, full in about 23 days." */
export function describeForecast(f: DiskForecast): string {
  if (f.status === 'insufficient') {
    const n = `${f.points} sample${f.points === 1 ? '' : 's'} over ${f.spanDays} day${f.spanDays === 1 ? '' : 's'}`;
    return `No forecast: ${REASON_TEXT[f.reason]} (${n}${f.ratePerDay !== null ? `, ${f.ratePerDay} points a day` : ''}).`;
  }
  const basis = f.cleanupAt !== null ? `At the rate since space was freed ${Math.round(f.spanDays)} days ago` : `At the last ${f.windowDays} days' rate`;
  if (f.daysToFull >= FORECAST.maxDays) return `${basis} (${f.ratePerDay} points a day), not full within ten years.`;
  const lo = days(f.daysSoonest).replace('about ', ''), hi = days(f.daysLatest).replace('about ', '');
  return `${basis} (${f.ratePerDay} points a day), full in ${days(f.daysToFull)} (${lo === hi ? '' : `${lo} to ${hi}; `}${f.confidence} confidence).`;
}
