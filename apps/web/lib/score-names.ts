/**
 * The two security scores, by name (0.170, §160; docs/security-scores.md).
 *
 * Security Posture and Endpoint Health are two separate 0–100 figures with
 * their own coverage, and are never combined into one. Every Center, device
 * and report screen names them from here, so neither is ever labelled as the
 * other, and neither is confused with the Device health report (a state per
 * device from what Rem0te stores, /reports/endpoint-health), which is not a
 * score. The PDF writer carries the same words (security-report.ts
 * SCORE_NAMES). Pure: no import, no clock.
 */
export type ScoreId = 'posture' | 'health';

export const SCORE_NAMES: Readonly<Record<ScoreId, string>> = { posture: 'Security Posture', health: 'Endpoint Health' };

export const SCORE_ABOUT: Readonly<Record<ScoreId, string>> = {
  posture: 'How the device’s security controls judge, by category, weighted by severity. Unknown and stale controls count neither way.',
  health: 'Whether the device is running well: reporting, disk, load, agent version, watched services, restarts and crashes. Not a security judgement. A fact that is not stored lowers coverage, never the score.',
};

/** One line, wherever both scores are shown together. */
export const SCORES_APART = 'Security Posture and Endpoint Health are separate scores, each with its own coverage. They are never added together or averaged into one figure.';

/** On the Device health report: what it is, and that it is not the Endpoint Health score. */
export const HEALTH_REPORT_NOTE = 'This report gives one state per device. It is not the Endpoint Health score in Security & Compliance, which is a 0–100 figure with coverage and confidence.';
