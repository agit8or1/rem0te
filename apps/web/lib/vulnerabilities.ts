/**
 * Vulnerabilities' words and shapes (0.125, sec.vulnerabilities, §118). Pure:
 * no import, no fetch, no clock. Every count and every state is the
 * server's (apps/api/src/security-center/vulnerabilities.ts); nothing here
 * decides whether a computer is exposed, and nothing turns Unknown into a
 * number.
 */

export type DeviceState = 'exposed' | 'none_reported' | 'unknown' | 'not_applicable';
export type FeedName = 'kev' | 'epss';
export type FeedState = 'off' | 'empty' | 'fresh' | 'stale';
export type Tone = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';
export interface Ref { id: string; name: string }

export interface KevFacts { dateAdded: string; dueDate: string | null; ransomware: boolean }
export interface EpssFacts { score: number; percentile: number; scoreDate: string | null }
export interface FeedSummary { feed: FeedName; label: string; enabled: boolean; state: FeedState; stateLabel: string; lastSuccessAt: string | null; ageHours: number | null }
export interface DeviceSummary {
  devices: number; exposed: number; noneReported: number; unknown: number; notApplicable: number;
  unknownBy: Record<'agent_version_unknown' | 'agent_too_old' | 'no_scan' | 'stale_scan', number>;
}
export interface CveRow { cve: string; exposed: number; unconfirmed: number; kbs: string[]; kev: KevFacts | null; epss: EpssFacts | null; cvss: number | null }
export interface VulnList {
  computedAt: string; level: string; customer: Ref | null; site: Ref | null;
  summary: DeviceSummary; feeds: FeedSummary[];
  page: number; pageSize: number; total: number; cves: CveRow[]; statement: string;
}
export interface ExposureUpdate { title: string; kb: string | null; severity: string | null }
export interface CveDevice { device: Ref; customer: Ref | null; site: Ref | null; state: DeviceState; stateLabel: string; reason: string | null; reasonLabel: string | null; scannedAt: string | null; updates: ExposureUpdate[] }
export interface CveDetail {
  cve: string; kev: KevFacts | null; epss: EpssFacts | null; cvss: number | null; feeds: FeedSummary[];
  exposed: CveDevice[]; exposedTotal: number; unconfirmed: CveDevice[]; unconfirmedTotal: number; unknown: number; statement: string;
}
export interface DeviceExposureRow {
  device: Ref; customer: Ref | null; site: Ref | null; platform: string | null;
  state: DeviceState; stateLabel: string; reason: string | null; reasonLabel: string | null; scannedAt: string | null;
  pendingUpdates: number; cves: number; unconfirmed: number; kev: number; topEpss: number | null;
}
export interface DevicesPage { summary: DeviceSummary; page: number; pageSize: number; total: number; devices: DeviceExposureRow[]; statement: string }
export interface DeviceView {
  state: DeviceState; stateLabel: string; reason: string | null; reasonLabel: string | null; scannedAt: string | null; pendingUpdates: number;
  counted: boolean; cves: { cve: string; kev: KevFacts | null; epss: EpssFacts | null; cvss: number | null; updates: ExposureUpdate[] }[];
  feeds: FeedSummary[]; statement: string;
}
export interface FeedSetting {
  feed: FeedName; label: string; host: string; sends: string; enabled: boolean; state: FeedState; stateLabel: string;
  lastAttemptAt: string | null; lastSuccessAt: string | null; lastResult: string | null; ageHours: number | null;
  rows: number; dropped: number; sourceVersion: string | null;
}

export const STATE_TONE: Readonly<Record<DeviceState, Tone>> = { exposed: 'critical', none_reported: 'success', unknown: 'unknown', not_applicable: 'neutral' };
export const STATE_LABEL: Readonly<Record<DeviceState, string>> = { exposed: 'Exposed', none_reported: 'None reported', unknown: 'Unknown', not_applicable: 'Not assessed' };
export const FEED_TONE: Readonly<Record<FeedState, Tone>> = { off: 'neutral', empty: 'pending', fresh: 'success', stale: 'warning' };

/** "0.91 (top 3%)": the score and, in words, how it ranks. */
export function epssText(e: EpssFacts | null): string {
  if (!e) return '—';
  const top = Math.max(1, Math.round((1 - e.percentile) * 100));
  return `${e.score.toFixed(e.score < 0.01 ? 4 : 2)} (top ${top}%)`;
}

/** A feed's age in words, or why there is none: stale data is never shown as current. */
export function feedAge(f: { state: FeedState; ageHours: number | null }): string {
  if (f.state === 'off') return 'off';
  if (f.ageHours === null) return 'not fetched yet';
  const age = f.ageHours < 48 ? `${f.ageHours} hour${f.ageHours === 1 ? '' : 's'} old` : `${Math.floor(f.ageHours / 24)} days old`;
  return f.state === 'stale' ? `stale, ${age}` : age;
}

/** The one line the page shows about the feeds: off, or each feed's state and age. */
export function feedsLine(feeds: readonly FeedSummary[]): string {
  if (feeds.every((f) => !f.enabled)) return 'The vulnerability feeds (CISA KEV and FIRST EPSS) are off, so CVEs are ranked by how many devices are exposed.';
  return feeds.map((f) => `${f.feed === 'kev' ? 'CISA KEV' : 'FIRST EPSS'}: ${feedAge(f)}`).join(' · ');
}

/** The result code the sweep recorded, in words. */
export function feedResultText(code: string | null): string {
  if (!code) return 'never fetched';
  if (code === 'OK') return 'fetched';
  if (code === 'PAUSED') return 'skipped: an integration containment pause is in effect';
  if (code === 'BAD_FEED') return 'refused: the answer was not in the expected format';
  if (code === 'BAD_JSON') return 'refused: the answer was not JSON';
  if (code === 'RESPONSE_TOO_LARGE') return 'refused: the answer was larger than the cap';
  if (code === 'TIMEOUT') return 'the feed did not answer in time';
  if (/^HTTP_/.test(code)) return `the feed answered ${code.slice(5)}`;
  return `failed (${code})`;
}
