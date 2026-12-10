/**
 * What a security snapshot sent to ClientSt0r carries (0.154, cs.security;
 * PROPOSED P17, INTEGRATION_COORDINATION.md §5D).
 *
 * One device's findings and its two stored daily scores, as the Security &
 * Compliance Center reads them now, turned into ids and closed values:
 *
 *   - a finding is its control id, the catalog's own title, category,
 *     severity, whether the control is critical, its status as read now
 *     (stale is unknown, never pass), stale, excepted, passing and when it
 *     was checked. Never the evidence, the basis, the fingerprint, who manages
 *     it, an exception's reason or who granted it;
 *   - a score is the stored day's number, band, coverage and confidence,
 *     and only when the Center would show a number (`deviceState` is
 *     `scored`); otherwise the state alone. History is never recomputed;
 *   - the device is its rem0te id and a platform word. Never its name,
 *     hostname, business, site, tags or anything a person typed.
 *
 * The one piece of text, a control's title, is the catalog's (rem0te's
 * words), and it still goes through redactForPeer like everything sent to
 * ClientSt0r.
 *
 * Pure: it imports the Center's pure modules, the redaction and nothing
 * else, and reads no clock (`now` is passed in).
 */
import { controlById, effectiveStatus, isStale } from '../security-center/controls';
import { LATEST_WITHIN_DAYS, deviceState, type DailyScore } from '../security-center/rollups';
import { bandOf, utcDay } from '../security-center/scores';
import { assessedPlatform } from '../security-center/posix-facts';
import { SNAPSHOT_MAX_FINDINGS, type SecuritySnapshotEvent } from './contract';
import { redactForPeer } from './timeline';

export interface ShareFinding { controlId: string; status: string; checkedAt: Date; held: boolean }
export interface ShareDaily {
  day: Date;
  postureScore: number | null; postureCoverage: number | null; postureConfidence: string;
  healthScore: number | null; healthCoverage: number | null; healthConfidence: string;
  computedAt: Date;
}

type Body = Pick<SecuritySnapshotEvent, 'device' | 'snapshot_day' | 'posture' | 'health' | 'findings' | 'counts' | 'truncated'>;
type Score = SecuritySnapshotEvent['posture'];

const CONFIDENCE = new Set(['high', 'medium', 'low']);

function scoreOf(applicable: boolean, latest: DailyScore | null, today: number): Score {
  const state = deviceState({ applicable, latest }, today);
  const l = state === 'no_snapshot' || state === 'not_applicable' ? null : latest;
  const scored = state === 'scored' && l !== null && l.score !== null;
  return {
    state,
    score: scored ? Math.round(l.score as number) : null,
    band: scored ? bandOf(l.score as number) : null,
    coverage_percent: l && l.coverage !== null ? Math.max(0, Math.min(100, Math.round(l.coverage * 100))) : null,
    confidence: l && CONFIDENCE.has(l.confidence) ? (l.confidence as Score['confidence']) : null,
  };
}

/** Build the body of one device's snapshot. Unknown controls (no longer in the catalog) are left out and counted as unknown. */
export function buildSecuritySnapshot(device: { id: string; platform: string | null }, findings: readonly ShareFinding[], daily: ShareDaily | null, now: number): Body {
  const today = utcDay(now);
  const assessed = assessedPlatform(device.platform);
  const counts = { pass: 0, fail: 0, unknown: 0, not_applicable: 0, stale: 0, excepted: 0, total: 0 };
  const rows: Body['findings'] = [];
  let cut = 0;
  for (const f of [...findings].sort((a, b) => (a.controlId < b.controlId ? -1 : a.controlId > b.controlId ? 1 : 0))) {
    counts.total++;
    const c = controlById(f.controlId);
    if (!c) { counts.unknown++; continue; }
    const stale = isStale(c, f.checkedAt, now);
    const status = effectiveStatus(c, f.status, f.checkedAt, now);
    // An exception holds only on a current failure (exceptions.ts); anything else it once covered is not excepted now.
    const excepted = f.held && status === 'fail';
    counts[status]++;
    if (stale) counts.stale++;
    if (excepted) counts.excepted++;
    if (rows.length >= SNAPSHOT_MAX_FINDINGS) { cut++; continue; }
    rows.push({
      control_id: c.id,
      title: redactForPeer(c.title).text.slice(0, 160) || c.id,
      category: c.category,
      severity: c.severity,
      critical: c.critical,
      status,
      stale,
      excepted,
      passing: status === 'pass' && !stale && !excepted,
      checked_at: f.checkedAt.toISOString(),
    });
  }
  const at = (score: number | null, coverage: number | null, confidence: string): DailyScore | null => (daily
    ? { day: daily.day.getTime(), score, coverage, confidence: confidence as DailyScore['confidence'], computedAt: daily.computedAt.getTime() }
    : null);
  const recent = daily && daily.day.getTime() >= today - (LATEST_WITHIN_DAYS - 1) * 86_400_000 ? daily : null;
  return {
    device: { rem0te_endpoint_id: device.id, platform: assessed ?? 'other' },
    snapshot_day: recent ? recent.day.toISOString().slice(0, 10) : null,
    posture: scoreOf(assessed !== null, recent ? at(recent.postureScore, recent.postureCoverage, recent.postureConfidence) : null, today),
    health: scoreOf(true, recent ? at(recent.healthScore, recent.healthCoverage, recent.healthConfidence) : null, today),
    findings: rows,
    counts,
    truncated: cut > 0,
  };
}

/** What leaves rem0te, for the console's preview. */
export const SECURITY_SHARE_FIELDS: { field: string; from: string }[] = [
  { field: 'device', from: "The device's rem0te id (opaque; not its name) and its platform" },
  { field: 'posture, health', from: 'The two stored daily scores: number, band, coverage and confidence, only where the Center shows a number' },
  { field: 'findings', from: `Up to ${SNAPSHOT_MAX_FINDINGS} findings: control id, the catalog's title, category, severity, status as read now, stale, excepted, passing and when checked` },
  { field: 'counts', from: 'How many findings pass, fail, are unknown, not applicable, stale or excepted' },
];

/** What is deliberately never sent. */
export const SECURITY_SHARE_NOT_SENT = [
  "The device's name and hostname", 'The customer, site and tags', "A finding's evidence, basis and fingerprint",
  'Who or what manages a setting', "An exception's reason, and who granted or ended it", 'Anything a person typed',
];
