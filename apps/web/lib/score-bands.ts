/**
 * A device's score band changes, in words (0.136,
 * sec.score-band-history-view, §128). Pure: no import, no fetch, no clock.
 * The bands, scores and directions are the server's
 * (apps/api/src/security-center/band-changes.ts and scores.ts BANDS); this
 * file only names them. `not_enough_evidence` is a band of its own, and a
 * change to or from it has the direction `unknown`.
 */

export type BandWord = 'excellent' | 'good' | 'needs_attention' | 'poor' | 'critical' | 'not_enough_evidence';
export type BandDirection = 'better' | 'worse' | 'unknown';
export type ScoreKind = 'posture' | 'health';
export interface BandChangeRow { score: ScoreKind; from: BandWord; to: BandWord; direction: BandDirection; scoresVersion: number; at: string }
export interface BandHistoryView { days: number; max: number; from: string; more: boolean; changes: BandChangeRow[] }

export const BAND_WORD: Readonly<Record<BandWord, string>> = {
  excellent: 'Excellent', good: 'Good', needs_attention: 'Needs attention', poor: 'Poor', critical: 'Critical',
  not_enough_evidence: 'Not enough evidence',
};
/** 0.170 (§160): the scores' own names, the same as lib/score-names.ts (this file imports nothing). */
export const SCORE_WORD: Readonly<Record<ScoreKind, string>> = { posture: 'Security Posture', health: 'Endpoint Health' };
export const DIRECTION_WORD: Readonly<Record<BandDirection, string>> = { better: 'Better', worse: 'Worse', unknown: 'Direction unknown' };
export const DIRECTION_TONE: Readonly<Record<BandDirection, 'success' | 'warning' | 'unknown'>> = { better: 'success', worse: 'warning', unknown: 'unknown' };
