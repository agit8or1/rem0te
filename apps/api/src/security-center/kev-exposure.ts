/**
 * KEV exposure changes (0.136, sec.webhooks-kev-events, §128;
 * docs/vulnerabilities.md, docs/security-webhooks.md).
 *
 * Pure: one import, ./vulnerabilities (itself pure), no clock, no
 * environment, no database. SecurityKevExposureService asks it, once per
 * computer per score-sweep visit, which of the computer's exposures to a
 * CISA known-exploited (KEV) CVE began or ended since its history last said,
 * and records each one as an insert-only SecurityKevExposureChange row
 * (migration 0125). The security webhook sweep reads those rows; nothing
 * else is decided here.
 *
 * "Exposed to a KEV CVE" is exactly vulnerabilities.ts's "exposed" (an update
 * Windows Update still offers names the CVE, in a fresh scan from an agent
 * of 0.118 or later) for a CVE the KEV catalogue lists. The rules:
 *
 *   - **Only a fresh KEV feed decides.** The feed off, switched on but not
 *     fetched yet, or stale (older than FEED_STALE_MS) holds: nothing opens
 *     and nothing ends. An off feed's rows are never read.
 *   - **Unknown is never "not exposed".** A computer whose exposure is
 *     `unknown` (no scan, a stale scan, an agent too old or of unknown
 *     version) or `not_applicable` (not Windows) holds: its open exposures
 *     stay open, and a stale scan's CVEs (unconfirmed) never open one.
 *   - **A decided scan opens and ends.** With the feed fresh and the scan
 *     decided (`exposed` or `none_reported`), an exposure opens for each KEV
 *     CVE the scan names that is not already open (cause `offered`), and
 *     ends for each open one the scan no longer names (`not_offered`: the
 *     update was installed, hidden or superseded; Rem0te cannot tell which)
 *     or that the catalogue no longer lists (`kev_removed`).
 *   - **Bounded.** At most MAX_KEV_CHANGES rows a computer a visit, ends
 *     first; the rest are found on the next visit, because the open set is
 *     always read back from the history.
 *
 * 0.137 (sec.kev-exposure-on-scan, §129): the same decision is also asked
 * right after a Windows Update scan is stored for a computer, and after a
 * successful KEV refresh for the computers kevRefreshIds' CVEs touch (at
 * most KEV_REFRESH_MAX_COMPUTERS a refresh; the rest are left to the score
 * sweep). Nothing here changed meaning: every hold still holds.
 */
import { CVE_RE, type DeviceExposure, type FeedState } from './vulnerabilities';

export { CVE_RE };

/** Why a change was recorded, in this order (0125's CHECK). `offered` opens; the other two end. */
export const KEV_CAUSES = ['offered', 'not_offered', 'kev_removed'] as const;
export type KevCause = (typeof KEV_CAUSES)[number];
/** The causes that end an exposure. */
export const KEV_END_CAUSES = ['not_offered', 'kev_removed'] as const;

/** Why nothing was decided for a computer on a visit. Each one changes nothing. */
export const KEV_HOLDS = ['feed_off', 'feed_not_fresh', 'not_assessed', 'unknown'] as const;
export type KevHold = (typeof KEV_HOLDS)[number];

/** Rows written for one computer at one visit, at most. */
export const MAX_KEV_CHANGES = 200;

/** Computers asked again after one KEV refresh, at most; the rest wait for the score sweep (0.137). */
export const KEV_REFRESH_MAX_COMPUTERS = 500;

export interface KevChange { cveId: string; exposed: boolean; cause: KevCause }

/**
 * Whether this visit may decide anything: the feed first, then the
 * computer's exposure. Null when it may.
 */
export function kevHold(feed: FeedState, exposure: Pick<DeviceExposure, 'state'>): KevHold | null {
  if (feed === 'off') return 'feed_off';
  if (feed !== 'fresh') return 'feed_not_fresh';
  if (exposure.state === 'not_applicable') return 'not_assessed';
  if (exposure.state !== 'exposed' && exposure.state !== 'none_reported') return 'unknown';
  return null;
}

/**
 * The changes to record for one computer: `open` is the CVEs its history says
 * are open now, `kev` the catalogue's ids among the CVEs its scan names.
 * Nothing when held.
 */
export function kevExposureChanges(i: { feed: FeedState; exposure: Pick<DeviceExposure, 'state' | 'cves'>; kev: ReadonlySet<string>; open: readonly string[] }): { hold: KevHold | null; changes: KevChange[] } {
  const hold = kevHold(i.feed, i.exposure);
  if (hold) return { hold, changes: [] };
  // Only a decided `exposed` scan names anything; `none_reported` names nothing, so every open exposure ends.
  const named = new Set(i.exposure.state === 'exposed' ? i.exposure.cves.map((c) => c.cve).filter((c) => CVE_RE.test(c)) : []);
  const current = new Set([...named].filter((c) => i.kev.has(c)));
  const open = new Set(i.open.filter((c) => CVE_RE.test(c)));
  const ends: KevChange[] = [...open].filter((c) => !current.has(c)).sort()
    .map((cveId) => ({ cveId, exposed: false, cause: named.has(cveId) ? 'kev_removed' : 'not_offered' }));
  const opens: KevChange[] = [...current].filter((c) => !open.has(c)).sort()
    .map((cveId) => ({ cveId, exposed: true, cause: 'offered' }));
  return { hold: null, changes: [...ends, ...opens].slice(0, MAX_KEV_CHANGES) };
}

/**
 * The CVEs a KEV refresh may have changed a decision for (0.137, §129): the
 * ids that entered or left the catalogue. When the feed was not fresh before
 * the refresh, every computer was held, so every id on either side counts.
 * Only ids that pass CVE_RE, sorted. Nothing when nothing moved.
 */
export function kevRefreshIds(i: { before: readonly string[]; after: readonly string[]; wasFresh: boolean }): string[] {
  const before = new Set(i.before.filter((c) => CVE_RE.test(c)));
  const after = new Set(i.after.filter((c) => CVE_RE.test(c)));
  const ids = i.wasFresh
    ? [...[...after].filter((c) => !before.has(c)), ...[...before].filter((c) => !after.has(c))]
    : [...new Set([...before, ...after])];
  return ids.sort();
}
