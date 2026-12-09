/**
 * Vulnerability exposure in the Security Posture Score (0.141, sec.vuln-score,
 * §133; docs/security-scores.md, docs/vulnerabilities.md).
 *
 * Pure: two type-only imports (./scores, ./vulnerabilities), no clock, no
 * environment, no database. SecurityScoresService reads the KEV feed's
 * state, the computer's exposure (vulnerabilities.ts deviceExposure) and,
 * only when both are decided, how many of the CVEs its fresh scan names the
 * KEV catalogue lists; this module turns that into one more posture input.
 *
 * The factor is one input, "Known exploited vulnerabilities", in the
 * Patching category:
 *
 *   - **Feed off: not a factor.** With the KEV feed switched off (D2: every
 *     feed is off until a Platform Admin switches it on) there is no input at
 *     all: the score, its coverage and its confidence are exactly what they
 *     were without it.
 *   - **Only a decided, fresh exposure counts.** With the feed on but not
 *     fetched yet or stale (older than 72 hours), or the computer's exposure
 *     unknown (no scan, a stale scan, an agent before 0.118 or of unknown
 *     version), the input is `unknown`: it lowers coverage, never the score.
 *     A stale scan's CVEs are unconfirmed and never count.
 *   - **KEV-weighted.** A fresh scan naming any CVE the KEV catalogue lists
 *     fails it; a fresh scan naming none passes it. It weighs as a critical
 *     severity (SEVERITY_WEIGHTS.critical) within Patching, because a known
 *     exploited CVE is the one a customer is most likely to be hit by, but it
 *     is never one of the named critical controls: it does not cap the score
 *     and cannot be excepted. CVEs the catalogue does not list do not move it.
 *   - **Not Windows: unsupported**, which is neither a failure nor coverage.
 */
import type { PostureInput } from './scores';
import type { DeviceExposure, FeedState } from './vulnerabilities';

export const VULN_FACTOR_ID = 'vuln.kev_exposure';
export const VULN_FACTOR_LABEL = 'Known exploited vulnerabilities (CISA KEV)';
/** A fresh scan stands for 36 hours (vulnerabilities.ts SCAN_STALE_MS); the input's freshness is the same window. */
export const VULN_FACTOR_FRESHNESS_MS = 36 * 3_600_000;

export const VULN_FACTOR_STATES = ['not_a_factor', 'pass', 'fail', 'unknown', 'unsupported'] as const;
export type VulnFactorState = (typeof VULN_FACTOR_STATES)[number];

export interface VulnFactor {
  state: VulnFactorState;
  /** The posture input, or null when it is not a factor (the KEV feed off). */
  input: PostureInput | null;
  /** KEV CVEs the fresh scan names, when decided. */
  kevCves: number;
  detail: string;
}

/**
 * The factor for one computer. `kevCves` is how many of the CVEs its scan
 * names the KEV catalogue lists; the caller reads it only when the feed is
 * fresh and the exposure decided, and passes 0 otherwise (it is not read).
 */
export function vulnFactor(i: { feed: FeedState; exposure: Pick<DeviceExposure, 'state' | 'scannedAt'>; kevCves: number }): VulnFactor {
  const input = (status: PostureInput['status'], checkedAt: number | null): PostureInput => ({
    controlId: VULN_FACTOR_ID, category: 'patching', severity: 'critical', critical: false,
    status, checkedAt, freshnessMs: VULN_FACTOR_FRESHNESS_MS,
  });
  if (i.feed === 'off') return { state: 'not_a_factor', input: null, kevCves: 0, detail: 'The CISA KEV feed is off, so known exploited vulnerabilities are not part of the score.' };
  if (i.exposure.state === 'not_applicable') return { state: 'unsupported', input: input('unsupported', null), kevCves: 0, detail: 'Windows Update exposure is read on Windows only.' };
  if (i.feed !== 'fresh') return { state: 'unknown', input: input('unknown', null), kevCves: 0, detail: 'The KEV feed has not been fetched recently, so exposure is unknown: it lowers coverage, never the score.' };
  if ((i.exposure.state !== 'exposed' && i.exposure.state !== 'none_reported') || i.exposure.scannedAt === null) {
    return { state: 'unknown', input: input('unknown', null), kevCves: 0, detail: 'No fresh Windows Update scan, so exposure is unknown: it lowers coverage, never the score.' };
  }
  const n = Number.isInteger(i.kevCves) && i.kevCves > 0 ? i.kevCves : 0;
  return n > 0
    ? { state: 'fail', input: input('fail', i.exposure.scannedAt), kevCves: n, detail: `${n} CVE${n === 1 ? '' : 's'} in the CISA KEV catalogue named by updates Windows Update still offers.` }
    : { state: 'pass', input: input('pass', i.exposure.scannedAt), kevCves: 0, detail: 'No update Windows Update still offers names a CVE in the CISA KEV catalogue.' };
}
