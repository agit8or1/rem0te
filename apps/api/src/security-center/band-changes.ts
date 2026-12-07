/**
 * Score band changes (0.134, sec.webhooks-score-events, §126;
 * docs/security-scores.md).
 *
 * Pure: one type-only import of ./scores, no clock, no environment, no
 * database. SecurityScoresService asks it, at each daily upsert, whether a
 * computer's Security Posture or Endpoint Health band moved since the newest
 * row it already stored, and records each move as one SecurityScoreBandChange
 * row (migration 0123). Nothing else is decided here.
 *
 * The rules:
 *   - **"Not enough evidence" is its own band.** It is stored as null (as
 *     EndpointScoreDaily stores it) and named `not_enough_evidence` wherever
 *     the change is described. Moving into or out of it is a change, and its
 *     direction is `unknown`: it is never a pass, and losing evidence is never
 *     reported as a drop that pretends to know the score went down.
 *   - **A first observation is not a change.** With no earlier row there is
 *     nothing to compare: no row is written.
 *   - **Only a different band is a change.** A score moving inside a band
 *     writes nothing.
 */
import type { Band } from './scores';

/** The two scores a change is about, in this order (0123's CHECK). */
export const SCORE_KINDS = ['posture', 'health'] as const;
export type ScoreKind = (typeof SCORE_KINDS)[number];

/** The word for null: not enough evidence for a number (scores.ts MIN_COVERAGE). */
export const UNSCORED_BAND = 'not_enough_evidence';

/** The direction of a change. `unknown` whenever either side has no number. */
export const BAND_DIRECTIONS = ['better', 'worse', 'unknown'] as const;
export type BandDirection = (typeof BAND_DIRECTIONS)[number];

/** Best first: the same order as scores.ts BANDS. */
const RANK: Readonly<Record<Band, number>> = { excellent: 0, good: 1, needs_attention: 2, poor: 3, critical: 4 };

/** Whether `from → to` is a change worth recording: two bands that differ, null counting as its own band. */
export const bandChanged = (from: Band | null, to: Band | null) => from !== to;

/** Better, worse, or unknown when either side is "not enough evidence". */
export function bandDirection(from: Band | null, to: Band | null): BandDirection {
  if (from === null || to === null) return 'unknown';
  return RANK[to] < RANK[from] ? 'better' : 'worse';
}

/** A band in words for an event or a page: the band, or `not_enough_evidence` for null. */
export const bandWord = (b: Band | null): Band | typeof UNSCORED_BAND => b ?? UNSCORED_BAND;

/**
 * The changes to record for one computer at one upsert: one per score whose
 * band moved since the newest stored row. None without an earlier row.
 */
export function bandChanges(
  previous: { postureBand: Band | null; healthBand: Band | null } | null,
  next: { postureBand: Band | null; healthBand: Band | null },
): { score: ScoreKind; fromBand: Band | null; toBand: Band | null }[] {
  if (!previous) return [];
  const out: { score: ScoreKind; fromBand: Band | null; toBand: Band | null }[] = [];
  if (bandChanged(previous.postureBand, next.postureBand)) out.push({ score: 'posture', fromBand: previous.postureBand, toBand: next.postureBand });
  if (bandChanged(previous.healthBand, next.healthBand)) out.push({ score: 'health', fromBand: previous.healthBand, toBand: next.healthBand });
  return out;
}
