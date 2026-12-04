import { BANDS, BAND_LABEL, HIGH_COVERAGE, MEDIUM_COVERAGE, MIN_COVERAGE, NOT_ENOUGH_EVIDENCE, bandOf, type Band, type Confidence } from './scores';

/**
 * Security & Compliance Center roll-ups (0.123, sec.score-rollups, §116).
 *
 * Pure: the one import is scores.ts (itself pure), and nothing here reads a
 * clock, the environment or a database. Every time is epoch milliseconds
 * passed in. The service reads the stored daily rows (EndpointScoreDaily,
 * written by SecurityScoresService) and hands them here; a roll-up is
 * computed from those rows, never by recomputing a device's history
 * (design §3.4: "so trends never recompute history").
 *
 * The rules, which unit-security-rollups.mjs proves:
 *
 *   - **A device with no number never moves a mean.** The level's score is
 *     the mean of the devices that have a number. A device whose latest row
 *     says *Not enough evidence*, a device with no recent snapshot and a
 *     device the score does not apply to are counted, each on its own line,
 *     and never averaged in as 0 (or as anything else).
 *   - **Coverage is honest about the unmeasured.** The level's coverage is
 *     the mean coverage of every device the score applies to; a device it
 *     applies to with no recent snapshot counts as 0 coverage, because
 *     nothing about it was measured. A device it does not apply to (a Mac
 *     for the posture score) is left out.
 *   - **No roll-up number below 50% coverage** (MIN_COVERAGE, the device
 *     rule): the level then shows *Not enough evidence* too.
 *   - **A trend point is one day's stored rows.** The mean of that day's
 *     numbers, or a gap: a day with no row, a day where no device had a
 *     number, or a day whose rows' mean coverage is under 50%.
 */

export const ROLLUPS_VERSION = 1;
const DAY = 86_400_000;
/** A device's latest daily row counts when its day is today or yesterday (UTC); older is "no recent snapshot". */
export const LATEST_WITHIN_DAYS = 2;
/** The trend's length, in UTC days ending today. */
export const TREND_DAYS = 90;
/** Of the devices with a number, the share that must be high (or high-or-medium) confidence for the level to be. */
export const CONFIDENT_SHARE = 0.8;

/** One stored daily row, for one of the two scores. */
export interface DailyScore {
  /** The row's UTC day, as epoch ms at 00:00. */
  day: number;
  score: number | null;
  /** null: nothing that applies (e.g. posture on a Mac). */
  coverage: number | null;
  confidence: Confidence;
  computedAt: number;
  /** Controls an exception held that day (0.124; posture only). Counted apart, never as passing. */
  excepted?: number;
}

export interface DeviceScoreFacts {
  /** Whether the score applies to this device at all (posture: Windows, macOS and Linux from 0.126; health: every device). */
  applicable: boolean;
  /** The device's newest daily row, or null. */
  latest: DailyScore | null;
}

export const DEVICE_STATES = ['scored', 'not_enough_evidence', 'no_snapshot', 'not_applicable'] as const;
export type DeviceState = (typeof DEVICE_STATES)[number];
export const DEVICE_STATE_LABEL: Readonly<Record<DeviceState, string>> = {
  scored: 'Scored', not_enough_evidence: NOT_ENOUGH_EVIDENCE, no_snapshot: 'No recent snapshot', not_applicable: 'Does not apply',
};

/** Whether `latest` is recent enough to stand for the device now: today or yesterday, by the row's own UTC day. */
export function isRecent(latest: DailyScore | null, today: number): boolean {
  return !!latest && Number.isFinite(latest.day) && latest.day >= today - (LATEST_WITHIN_DAYS - 1) * DAY && latest.day <= today;
}

/** One device's state for one score. */
export function deviceState(f: DeviceScoreFacts, today: number): DeviceState {
  if (!f.applicable) return 'not_applicable';
  if (!isRecent(f.latest, today)) return 'no_snapshot';
  const l = f.latest!;
  if (l.coverage === null) return 'not_applicable';
  if (l.score === null || !Number.isFinite(l.score)) return 'not_enough_evidence';
  return 'scored';
}

export interface Rollup {
  /** Devices the score applies to (scored + not enough evidence + no recent snapshot). */
  devices: number;
  scored: number;
  notEnoughEvidence: number;
  noSnapshot: number;
  /** Devices it does not apply to; never in a mean. */
  notApplicable: number;
  /**
   * Controls an exception held, summed over the devices with a recent
   * snapshot (0.124, sec.exceptions). Already left out of each device's
   * score as neither passed nor failed; shown so it is never hidden.
   */
  excepted: number;
  /** 0–100, the mean of the devices with a number, or null. */
  score: number | null;
  band: Band | null;
  label: string;
  /** Band counts over the devices with a number. */
  bands: Record<Band, number>;
  /** Mean coverage (0–1, three places) over the devices it applies to, a missing snapshot as 0; null when it applies to none. */
  coverage: number | null;
  /** The oldest snapshot that counted (epoch ms), or null. */
  oldestAt: number | null;
  confidence: Confidence;
  confidenceCounts: Record<Confidence, number>;
  confidenceReason: string;
  reason: string;
}

const round3 = (x: number) => Math.round(x * 1000) / 1000;
const pct = (r: number) => `${Math.round(r * 100)}%`;
const plural = (n: number, w: string) => `${n} device${n === 1 ? '' : 's'}${w}`;

/** The roll-up of one score over a set of devices. */
export function rollup(devices: readonly DeviceScoreFacts[], today: number): Rollup {
  const bands = Object.fromEntries(BANDS.map((b) => [b, 0])) as Record<Band, number>;
  const confidenceCounts: Record<Confidence, number> = { high: 0, medium: 0, low: 0 };
  let scored = 0, notEnoughEvidence = 0, noSnapshot = 0, notApplicable = 0, excepted = 0;
  let scoreSum = 0, coverageSum = 0, coverageN = 0;
  let oldestAt: number | null = null;
  for (const d of devices) {
    const s = deviceState(d, today);
    if (s === 'not_applicable') { notApplicable++; continue; }
    coverageN++;
    if (s === 'no_snapshot') { noSnapshot++; continue; } // coverage 0: nothing measured
    const l = d.latest!;
    coverageSum += Math.min(1, Math.max(0, l.coverage ?? 0));
    if (Number.isFinite(l.excepted)) excepted += Math.max(0, l.excepted!);
    if (Number.isFinite(l.computedAt)) oldestAt = oldestAt === null ? l.computedAt : Math.min(oldestAt, l.computedAt);
    if (s === 'not_enough_evidence') { notEnoughEvidence++; continue; }
    scored++;
    scoreSum += l.score!;
    bands[bandOf(l.score!)]++;
    confidenceCounts[l.confidence] = (confidenceCounts[l.confidence] ?? 0) + 1;
  }
  const coverage = coverageN ? round3(coverageSum / coverageN) : null;
  const base = { devices: coverageN, scored, notEnoughEvidence, noSnapshot, notApplicable, excepted, bands, coverage, oldestAt, confidenceCounts };
  const unscored = [
    notEnoughEvidence ? plural(notEnoughEvidence, ' without enough evidence') : '',
    noSnapshot ? plural(noSnapshot, ' with no recent snapshot') : '',
  ].filter(Boolean).join(' and ');
  if (coverage === null || coverageN === 0) {
    return { ...base, score: null, band: null, label: NOT_ENOUGH_EVIDENCE, confidence: 'low', confidenceReason: 'Low: this score applies to no device here.', reason: 'This score applies to no device here.' };
  }
  if (scored === 0 || coverage < MIN_COVERAGE) {
    return {
      ...base, score: null, band: null, label: NOT_ENOUGH_EVIDENCE, confidence: 'low',
      confidenceReason: `Low: only ${pct(coverage)} of what applies was measured across these devices; a figure needs at least ${pct(MIN_COVERAGE)}.`,
      reason: scored === 0
        ? `No device here has a score yet${unscored ? ` (${unscored})` : ''}.`
        : `Only ${pct(coverage)} of what applies was measured across ${plural(coverageN, '')}; a figure needs at least ${pct(MIN_COVERAGE)}. Devices without a number are counted separately, never as 0.`,
    };
  }
  const score = Math.round(scoreSum / scored);
  const band = bandOf(score);
  const high = confidenceCounts.high / scored, highOrMedium = (confidenceCounts.high + confidenceCounts.medium) / scored;
  const said = `${pct(coverage)} measured across ${plural(coverageN, '')}, and ${confidenceCounts.high} of the ${scored} with a score are high confidence`;
  let confidence: Confidence, confidenceReason: string;
  if (coverage >= HIGH_COVERAGE && high >= CONFIDENT_SHARE) { confidence = 'high'; confidenceReason = `High: ${said}.`; }
  else if (coverage >= MEDIUM_COVERAGE && highOrMedium >= CONFIDENT_SHARE) {
    confidence = 'medium';
    confidenceReason = `Medium: ${said}. High needs at least ${pct(HIGH_COVERAGE)} measured and ${pct(CONFIDENT_SHARE)} of scored devices at high confidence.`;
  } else {
    confidence = 'low';
    confidenceReason = `Low: ${said}. Medium needs at least ${pct(MEDIUM_COVERAGE)} measured and ${pct(CONFIDENT_SHARE)} of scored devices at high or medium confidence.`;
  }
  return {
    ...base, score, band, label: BAND_LABEL[band], confidence, confidenceReason,
    reason: `The mean of ${plural(scored, '')} with a score${unscored ? `; ${unscored} are counted apart, never as 0` : ''}.`,
  };
}

// ── Trend ───────────────────────────────────────────────────────────────────

/** One UTC day's stored rows for one score, as the database aggregated them. */
export interface DayAggregate {
  day: number;
  /** Rows stored that day (for devices in scope). */
  rows: number;
  /** Rows with a number. */
  scored: number;
  /** The mean of the numbers, or null. */
  meanScore: number | null;
  /** The mean coverage over rows whose coverage is not null, or null. */
  meanCoverage: number | null;
}

export interface TrendPoint {
  /** The UTC day, epoch ms at 00:00. */
  day: number;
  /** The day's figure, or null: a gap. */
  score: number | null;
  rows: number;
  scored: number;
  coverage: number | null;
  /** Why there is no figure, when there is none. */
  gap: 'no_rows' | 'no_score' | 'low_coverage' | null;
}

/** One point per UTC day for the TREND_DAYS ending `today`, from stored rows only. A missing day is a gap, never carried across. */
export function trend(days: readonly DayAggregate[], today: number, length = TREND_DAYS): TrendPoint[] {
  const by = new Map<number, DayAggregate>();
  for (const d of days) if (Number.isFinite(d.day)) by.set(d.day, d);
  const out: TrendPoint[] = [];
  for (let i = length - 1; i >= 0; i--) {
    const day = today - i * DAY;
    const a = by.get(day);
    if (!a || a.rows <= 0) { out.push({ day, score: null, rows: 0, scored: 0, coverage: null, gap: 'no_rows' }); continue; }
    const coverage = a.meanCoverage === null ? null : round3(a.meanCoverage);
    if (a.scored <= 0 || a.meanScore === null || !Number.isFinite(a.meanScore)) { out.push({ day, score: null, rows: a.rows, scored: 0, coverage, gap: 'no_score' }); continue; }
    if (coverage === null || coverage < MIN_COVERAGE) { out.push({ day, score: null, rows: a.rows, scored: a.scored, coverage, gap: 'low_coverage' }); continue; }
    out.push({ day, score: Math.round(a.meanScore), rows: a.rows, scored: a.scored, coverage, gap: null });
  }
  return out;
}
