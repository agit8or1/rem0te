/**
 * Customer-configurable security score weights (0.141, sec.score-weights,
 * §133; docs/security-scores.md, design §3.4).
 *
 * Pure: it imports node:crypto and ./scores (itself pure, §115), and reads
 * no clock, environment or database. SecurityScoreWeightsService is the only
 * writer of a customer's weights; it hands what a person sent to
 * `parseWeights` and stores what comes back, never anything else.
 *
 * The rules, which unit-security-score-weights.mjs proves:
 *
 *   - **A closed list.** Exactly the nine posture categories of scores.ts
 *     (CATEGORY_WEIGHTS), in that order, each a whole number from
 *     WEIGHT_MIN (0) to WEIGHT_MAX (50), summing to exactly 100. A missing
 *     category, an unknown one, a fraction or a sum other than 100 is
 *     refused, never repaired. Because no category may carry more than 50,
 *     at least two categories always count.
 *   - **The cap only goes down.** A failed critical control caps the posture
 *     score at CRITICAL_CAP (49). A customer may lower it (to as little as
 *     0), never raise it: anything above 49 is refused.
 *   - **Defaults unchanged.** DEFAULT_SCORE_WEIGHTS is exactly 0.122's
 *     CATEGORY_WEIGHTS and CRITICAL_CAP, so a customer that never set any
 *     scores exactly as before.
 *   - **A digest names the weights.** `weightsDigest` is a SHA-256 over the
 *     canonical JSON under WEIGHTS_PREFIX. Every daily row stores the digest
 *     it was scored with, so a change of weights is visible in the history
 *     and never recomputes it.
 */
import { createHash } from 'node:crypto';
import { CATEGORY_WEIGHTS, CRITICAL_CAP } from './scores';

export const WEIGHTS_SCHEMA = 1;
export const WEIGHTS_PREFIX = 'rem0te-score-weights-v1\n';
export const WEIGHT_MIN = 0;
export const WEIGHT_MAX = 50;
export const WEIGHT_SUM = 100;
/** The lowest critical cap a customer may choose. The highest is CRITICAL_CAP (49): the cap is configurable downwards only. */
export const CAP_MIN = 0;

export type WeightCategory = keyof typeof CATEGORY_WEIGHTS;
/** The nine categories, in scores.ts's order. */
export const WEIGHT_CATEGORIES = Object.keys(CATEGORY_WEIGHTS) as WeightCategory[];

export interface ScoreWeights {
  categories: Record<WeightCategory, number>;
  criticalCap: number;
}

export const DEFAULT_SCORE_WEIGHTS: Readonly<ScoreWeights> = Object.freeze({
  categories: { ...CATEGORY_WEIGHTS },
  criticalCap: CRITICAL_CAP,
});

export type WeightsRefusal = 'BAD_WEIGHTS' | 'WEIGHTS_SUM' | 'BAD_CAP';
export type Parsed = { ok: true; weights: ScoreWeights } | { ok: false; code: WeightsRefusal; message: string };

const isWhole = (v: unknown): v is number => typeof v === 'number' && Number.isInteger(v);

/**
 * Parse a person's weights strictly: exactly the nine categories, whole
 * numbers from 0 to 50 summing to 100, and a whole critical cap from 0 to
 * 49. Anything else is refused with a code, never repaired.
 */
export function parseWeights(raw: unknown): Parsed {
  const body = raw && typeof raw === 'object' && !Array.isArray(raw) ? (raw as Record<string, unknown>) : null;
  const cats = body?.categories;
  if (!body || !cats || typeof cats !== 'object' || Array.isArray(cats)) {
    return { ok: false, code: 'BAD_WEIGHTS', message: `Give a weight for each of the nine categories: ${WEIGHT_CATEGORIES.join(', ')}.` };
  }
  const extra = Object.keys(body).filter((k) => k !== 'categories' && k !== 'criticalCap');
  const keys = Object.keys(cats as object);
  const unknown = keys.filter((k) => !(WEIGHT_CATEGORIES as string[]).includes(k));
  const missing = WEIGHT_CATEGORIES.filter((k) => !keys.includes(k));
  if (extra.length || unknown.length || missing.length) {
    return { ok: false, code: 'BAD_WEIGHTS', message: `Exactly the nine categories, nothing else: ${WEIGHT_CATEGORIES.join(', ')}.` };
  }
  const out = {} as Record<WeightCategory, number>;
  for (const k of WEIGHT_CATEGORIES) {
    const v = (cats as Record<string, unknown>)[k];
    if (!isWhole(v) || v < WEIGHT_MIN || v > WEIGHT_MAX) {
      return { ok: false, code: 'BAD_WEIGHTS', message: `Each category's weight is a whole number from ${WEIGHT_MIN} to ${WEIGHT_MAX}.` };
    }
    out[k] = v;
  }
  const sum = WEIGHT_CATEGORIES.reduce((a, k) => a + out[k], 0);
  if (sum !== WEIGHT_SUM) return { ok: false, code: 'WEIGHTS_SUM', message: `The weights must add up to ${WEIGHT_SUM}; these add up to ${sum}.` };
  const cap = body.criticalCap;
  if (!isWhole(cap) || cap < CAP_MIN || cap > CRITICAL_CAP) {
    return { ok: false, code: 'BAD_CAP', message: `The critical cap is a whole number from ${CAP_MIN} to ${CRITICAL_CAP}: it can only be lowered.` };
  }
  return { ok: true, weights: { categories: out, criticalCap: cap } };
}

/** The canonical document: schema, categories in scores.ts's order, the cap. */
export function canonicalWeights(w: ScoreWeights): string {
  const cats = WEIGHT_CATEGORIES.map((k) => `${JSON.stringify(k)}:${w.categories[k]}`).join(',');
  return `{"schema":${WEIGHTS_SCHEMA},"categories":{${cats}},"criticalCap":${w.criticalCap}}`;
}

/** SHA-256 (hex) of the canonical document under WEIGHTS_PREFIX. */
export function weightsDigest(w: ScoreWeights): string {
  return createHash('sha256').update(WEIGHTS_PREFIX + canonicalWeights(w)).digest('hex');
}

/** The digest of Rem0te's default weights: what every daily row before a customer set any was scored with. */
export const DEFAULT_WEIGHTS_DIGEST = weightsDigest(DEFAULT_SCORE_WEIGHTS);

export const DIGEST_RE = /^[0-9a-f]{64}$/;

/** Whether `w` is exactly the defaults. */
export function isDefaultWeights(w: ScoreWeights): boolean {
  return weightsDigest(w) === DEFAULT_WEIGHTS_DIGEST;
}

/** A stored row back into weights, through the same strict parse; null when the row is not valid (never repaired, never defaulted). */
export function storedWeights(row: { categories: unknown; criticalCap: unknown }): ScoreWeights | null {
  const p = parseWeights({ categories: row.categories, criticalCap: row.criticalCap });
  return p.ok ? p.weights : null;
}
