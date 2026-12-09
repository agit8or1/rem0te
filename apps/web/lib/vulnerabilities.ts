/**
 * Vulnerabilities' words and shapes (0.125, sec.vulnerabilities, §118; 0.143,
 * §135: CVSS, build matches, accepted risks, KEV exposure changes). Pure:
 * no import, no fetch, no clock. Every count and every state is the
 * server's (apps/api/src/security-center/vulnerabilities.ts); nothing here
 * decides whether a computer is exposed, and nothing turns Unknown into a
 * number.
 */

export type DeviceState = 'exposed' | 'none_reported' | 'unknown' | 'not_applicable';
/** 0.148 (§140): `apps`, the NVD's third-party application matches (lib/vuln-third-party.ts). */
export type FeedName = 'kev' | 'epss' | 'nvd' | 'msrc' | 'apps' | 'osv';
export type FeedState = 'off' | 'empty' | 'fresh' | 'stale';
export type Tone = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';
export interface Ref { id: string; name: string }

export interface KevFacts { dateAdded: string; dueDate: string | null; ransomware: boolean }
export interface EpssFacts { score: number; percentile: number; scoreDate: string | null }
/** 0.143 (sec.vuln-cvss): the NVD's base score, only while the NVD feed is on. */
export interface CvssFacts { score: number; version: string; severity: string }
/** 0.143 (sec.vuln-msrc-builds): a device's build against the Security Update Guide, apart from Windows Update's exposure. */
export type BuildState = 'matched' | 'no_match' | 'unknown' | 'not_applicable';
export interface BuildView { state: BuildState; stateLabel: string; reason: string | null; reasonLabel: string | null; build: string | null; revision: number | null; family: string | null }
export interface BuildFix { cve: string; kb: string | null; fixedRevision: number }
export interface BuildSummary { devices: number; matched: number; noMatch: number; unknown: number; notApplicable: number; unknownBy: Record<string, number> }
/** 0.143 (sec.vuln-exceptions): the exception that holds on one exposure, as a reader is told it. */
export interface HeldException { id: string; scopeKind: 'endpoint' | 'group' | 'customer'; expiresAt: string }
export type VulnSource = 'windows_update' | 'build_match';
export interface FeedSummary { feed: FeedName; label: string; enabled: boolean; state: FeedState; stateLabel: string; lastSuccessAt: string | null; ageHours: number | null }
export interface DeviceSummary {
  devices: number; exposed: number; noneReported: number; unknown: number; notApplicable: number;
  unknownBy: Record<'agent_version_unknown' | 'agent_too_old' | 'no_scan' | 'stale_scan', number>;
}
export interface CveRow { cve: string; exposed: number; unconfirmed: number; buildMatched: number; excepted: number; kbs: string[]; kev: KevFacts | null; epss: EpssFacts | null; cvss: CvssFacts | null }
export interface VulnList {
  computedAt: string; level: string; customer: Ref | null; site: Ref | null;
  summary: DeviceSummary; builds: BuildSummary; excepted: number; feeds: FeedSummary[];
  page: number; pageSize: number; total: number; cves: CveRow[]; canConfigure: boolean; statement: string;
}
export interface ExposureUpdate { title: string; kb: string | null; severity: string | null }
export interface CveDevice {
  device: Ref; customer: Ref | null; site: Ref | null; state: DeviceState; stateLabel: string; reason: string | null; reasonLabel: string | null; scannedAt: string | null; updates: ExposureUpdate[];
  build: BuildView; fix: BuildFix | null; source: VulnSource | null; exception: HeldException | null; canExcept: boolean; canWiden: boolean;
}
export interface CveDetail {
  cve: string; kev: KevFacts | null; epss: EpssFacts | null; cvss: CvssFacts | null; kevStatus: 'listed' | 'not_listed' | 'unknown'; feeds: FeedSummary[];
  exposed: CveDevice[]; exposedTotal: number; unconfirmed: CveDevice[]; unconfirmedTotal: number; unknown: number;
  buildMatched: CveDevice[]; buildMatchedTotal: number; buildUnknown: number; statement: string;
}
export interface DeviceExposureRow {
  device: Ref; customer: Ref | null; site: Ref | null; platform: string | null;
  state: DeviceState; stateLabel: string; reason: string | null; reasonLabel: string | null; scannedAt: string | null;
  pendingUpdates: number; cves: number; unconfirmed: number; kev: number; topEpss: number | null;
  topCvss: number | null; build: BuildView; buildCves: number; excepted: number;
}
export interface DevicesPage { summary: DeviceSummary; builds: BuildSummary; page: number; pageSize: number; total: number; devices: DeviceExposureRow[]; statement: string }
export interface DeviceView {
  state: DeviceState; stateLabel: string; reason: string | null; reasonLabel: string | null; scannedAt: string | null; pendingUpdates: number;
  counted: boolean; build: BuildView;
  cves: { cve: string; kev: KevFacts | null; epss: EpssFacts | null; cvss: CvssFacts | null; updates: ExposureUpdate[]; windowsUpdate: boolean; buildMatch: BuildFix | null; exception: HeldException | null }[];
  canExcept: boolean; canWiden: boolean;
  feeds: FeedSummary[]; statement: string;
}
/** 0.143 (sec.kev-exposure-center-view): one recorded KEV exposure change. */
export interface KevChange {
  id: string; cve: string; exposed: boolean; cause: 'offered' | 'not_offered' | 'kev_removed'; at: string; scannedAt: string;
  kev: { dateAdded: string | null; dueDate: string | null; ransomware: boolean } | null;
  device: Ref; customer: Ref | null; site: Ref | null;
}
export interface KevChanges {
  days: number; held: 'feed_off' | 'feed_not_fresh' | null; devices: number; unknown: number; notAssessed: number;
  more: boolean; changes: KevChange[]; statement: string;
  feed: { enabled: boolean; state: FeedState; stateLabel: string; ageHours: number | null } | null;
}
export interface VulnExceptionRow {
  id: string; cveId: string; source: VulnSource; scopeKind: 'endpoint' | 'group' | 'customer';
  kevAtGrant: 'listed' | 'not_listed' | 'unknown'; kevAcknowledged: boolean; reason: string;
  expiresAt: string; createdAt: string; endedAt: string | null; endReason: 'revoked' | 'expired' | 'evidence_changed' | 'kev_listed' | null;
  state: 'active' | 'expired' | 'ended'; canRevoke: boolean;
  target: { kind: string; id: string | null; name: string }; customer: Ref; createdBy: string | null; endedBy: string | null;
}
export interface VulnExceptionList { state: string; page: number; pageSize: number; total: number; canConfigure: boolean; exceptions: VulnExceptionRow[] }
export interface FeedSetting {
  feed: FeedName; label: string; host: string; sends: string; enabled: boolean; state: FeedState; stateLabel: string;
  lastAttemptAt: string | null; lastSuccessAt: string | null; lastResult: string | null; ageHours: number | null;
  rows: number; dropped: number; sourceVersion: string | null;
}

export const STATE_TONE: Readonly<Record<DeviceState, Tone>> = { exposed: 'critical', none_reported: 'success', unknown: 'unknown', not_applicable: 'neutral' };
export const STATE_LABEL: Readonly<Record<DeviceState, string>> = { exposed: 'Exposed', none_reported: 'None reported', unknown: 'Unknown', not_applicable: 'Not assessed' };
export const FEED_TONE: Readonly<Record<FeedState, Tone>> = { off: 'neutral', empty: 'pending', fresh: 'success', stale: 'warning' };

export const FEED_SHORT: Readonly<Record<FeedName, string>> = { kev: 'CISA KEV', epss: 'FIRST EPSS', nvd: 'NVD (CVSS)', msrc: 'Security Update Guide', apps: 'NVD (third-party apps)', osv: 'OSV.dev (distribution advisories)' };
export const BUILD_TONE: Readonly<Record<BuildState, Tone>> = { matched: 'critical', no_match: 'success', unknown: 'unknown', not_applicable: 'neutral' };
export const SOURCE_LABEL: Readonly<Record<VulnSource, string>> = { windows_update: 'Windows Update', build_match: 'Build match' };
export const CAUSE_LABEL: Readonly<Record<KevChange['cause'], string>> = {
  offered: 'Now exposed (a fresh scan offers an update for it)',
  not_offered: 'No longer exposed (the update is no longer offered)',
  kev_removed: 'No longer counted (removed from the KEV catalogue)',
};
export const END_LABEL: Readonly<Record<NonNullable<VulnExceptionRow['endReason']>, string>> = {
  revoked: 'Ended early', expired: 'Expired', evidence_changed: 'Evidence changed', kev_listed: 'Entered the KEV catalogue unacknowledged',
};
export const HELD_TEXT: Readonly<Record<NonNullable<KevChanges['held']>, string>> = {
  feed_off: 'The CISA KEV feed is off, so no KEV exposure change is being recorded. Changes may be missing.',
  feed_not_fresh: 'The CISA KEV data is not current, so no KEV exposure change is being recorded until it is. Changes may be missing.',
};

/** "9.8 Critical (CVSS 3.1)", or a dash: never a number the NVD did not give. */
export function cvssText(c: CvssFacts | null): string {
  if (!c) return '—';
  return `${c.score.toFixed(1)} ${c.severity.charAt(0)}${c.severity.slice(1).toLowerCase()} (CVSS ${c.version})`;
}

/** "Expires 2027-01-07 (device)": an accepted risk, in words. Never "not exposed". */
export function heldText(h: HeldException): string {
  const scope = h.scopeKind === 'endpoint' ? 'this device' : h.scopeKind === 'group' ? 'a device group' : 'the customer';
  return `Accepted risk until ${h.expiresAt.slice(0, 10)} (${scope}); still exposed`;
}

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
  if (feeds.every((f) => !f.enabled)) return 'The vulnerability feeds (CISA KEV, FIRST EPSS, NVD, the Microsoft Security Update Guide, NVD third-party application matches and OSV.dev distribution advisories) are off, so CVEs are ranked by how many devices are exposed, builds are not matched and third-party applications are not looked up.';
  return feeds.map((f) => `${FEED_SHORT[f.feed] ?? f.feed}: ${feedAge(f)}`).join(' · ');
}

/** The result code the sweep recorded, in words. */
export function feedResultText(code: string | null): string {
  if (!code) return 'never fetched';
  if (code === 'OK') return 'fetched';
  if (code === 'PARTIAL') return 'fetched in part: more CVEs (or third-party products) are due, asked again in an hour under the NVD\'s rate limit';
  if (code === 'PAUSED') return 'skipped: an integration containment pause is in effect';
  if (code === 'BAD_FEED') return 'refused: the answer was not in the expected format';
  if (code === 'BAD_JSON') return 'refused: the answer was not JSON';
  if (code === 'RESPONSE_TOO_LARGE') return 'refused: the answer was larger than the cap';
  if (code === 'TIMEOUT') return 'the feed did not answer in time';
  // 0.147 (§139): the NVD API key.
  if (code === 'KEY_UNREADABLE') return 'stopped: the saved NVD API key cannot be read on this server (was ENCRYPTION_KEY changed?); save it again or clear it';
  if (code === 'BAD_KEY') return 'stopped: the saved NVD API key is not in the NVD\'s form';
  // 0.157 (§149): the distribution advisory feed asks only about packages behind a third-party possible match.
  if (code === 'NEEDS_APPS_FEED') return 'waiting: the third-party application feed is off, so there is no Linux package to ask about';
  if (/^HTTP_/.test(code)) return `the feed answered ${code.slice(5)}`;
  return `failed (${code})`;
}
