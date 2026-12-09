/**
 * Possible CVEs for third-party applications, in words and shapes (0.148,
 * sec.vuln-third-party, §140; docs/vulnerabilities.md). Pure: no import, no
 * fetch, no clock. Every state and count is the server's
 * (apps/api/src/security-center/vuln-apps.ts); nothing here decides a
 * match, and nothing turns Unknown into "not vulnerable".
 *
 * A possible match is a lead, never an exposure: it is labelled
 * "possible" everywhere, kept apart from Windows Update's exposure, and
 * never counted with it.
 *
 * 0.157 (sec.vuln-third-party-backports, §149): for Debian, Ubuntu,
 * AlmaLinux and Rocky Linux packages the distribution's own advisories are
 * asked too. A CVE the distribution fixed in the installed version is
 * withdrawn and shown as "Fixed by the distribution" with its advisory; one
 * it says affects that version stays possible. With no answer, the match is
 * unchanged, and that is said, never read as "not vulnerable".
 */

export type AppState = 'possible' | 'none_found' | 'unknown' | 'not_applicable';
export type AppReason = 'feed_off' | 'feed_not_fresh' | 'no_inventory' | 'stale_inventory' | 'nothing_recognised' | 'not_yet_asked';
type Tone = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export interface AppFeed { enabled: boolean; state: 'off' | 'empty' | 'fresh' | 'stale'; stateLabel: string; lastSuccessAt: string | null; ageHours: number | null; lastResult: string | null }
export interface AppSkipped { microsoft: number; no_version: number; unrecognised: number }
export interface DistroCve { cve: string; advisory: string }
export type DistroState = 'applied' | 'not_linux' | 'feed_off' | 'feed_not_fresh' | 'unrecognised_release';
export interface AppMatchView {
  vendor: string; product: string; version: string; names: string[]; cveCount: number; cves: string[]; truncated: boolean;
  /** 0.157 (§149): the distribution's word. Absent from a server before 0.157. */
  package?: { name: string; version: string } | null; distroAnswered?: boolean;
  distroAffected?: DistroCve[]; distroFixed?: DistroCve[]; distroFixedCount?: number;
}
export interface AppDeviceState {
  state: AppState; stateLabel: string; reason: AppReason | null; reasonLabel: string | null; inventoryAt: string | null;
  programs: number; products: number; pending: number; skipped: AppSkipped; possible: number; unconfirmed: number;
  fixedByDistribution?: number; withdrawnProducts?: number; distro?: { state: DistroState; label: string; ecosystem: string | null };
}
export interface DeviceThirdParty extends AppDeviceState {
  feed: AppFeed; statement: string; matches: AppMatchView[];
  withdrawn?: AppMatchView[]; distroFeed?: AppFeed; distroStatement?: string;
}
export interface AppSummary { devices: number; possible: number; noneFound: number; unknown: number; notAssessed: number; unknownBy: Record<AppReason, number> }
export interface ThirdPartyProduct { vendor: string; product: string; version: string; names: string[]; devices: number; cveCount: number; cves: string[]; truncated: boolean }
export interface ThirdPartyWithdrawn { vendor: string; product: string; version: string; names: string[]; devices: number; fixedCount: number; fixes: DistroCve[] }
export interface ThirdPartyDeviceRow extends AppDeviceState { device: { id: string; name: string }; customer: { id: string; name: string } | null; site: { id: string; name: string } | null }
export interface ThirdPartyList {
  feed: AppFeed; summary: AppSummary; statement: string; view: 'products' | 'devices';
  page: number; pageSize: number; total: number; products?: ThirdPartyProduct[]; devices?: ThirdPartyDeviceRow[];
  withdrawn?: ThirdPartyWithdrawn[];
  distro?: { feed: AppFeed; statement: string; devices: number; cves: number };
}

/** 0.157 (§149): "CVE-2026-1 (DSA-5600-1)", each CVE with the advisory that says so. */
export function distroCvesText(xs: readonly DistroCve[]): string {
  return xs.map((x) => `${x.cve} (${x.advisory})`).join(', ');
}

/** 0.157 (§149): the line about the distribution feed on the Center's view, never "not vulnerable". */
export function distroLine(d: { feed: AppFeed; devices: number; cves: number }): string {
  if (!d.feed.enabled) return 'The distribution advisory feed is off, so a fix a Linux distribution backported is not seen: every possible match stays as the NVD gave it.';
  if (d.feed.state !== 'fresh') return 'The distribution advisory feed has no current data, so its answers are not used: every possible match stays as the NVD gave it.';
  if (!d.cves) return 'Distribution advisories are on. No possible match here was fixed by a distribution; a package with no answer stays as the NVD gave it.';
  return `Distribution advisories withdrew ${d.cves} possible CVE${d.cves === 1 ? '' : 's'} on ${d.devices} device${d.devices === 1 ? '' : 's'}: the distribution says each is fixed in the installed version.`;
}

/** Possible is a lead to check (warning), never "critical" like an exposure; none found is information, never success. */
export const APP_STATE_TONE: Readonly<Record<AppState, Tone>> = { possible: 'warning', none_found: 'info', unknown: 'unknown', not_applicable: 'neutral' };
export const APP_STATE_ORDER: readonly AppState[] = ['possible', 'unknown', 'none_found', 'not_applicable'];
export const APP_STATE_WORD: Readonly<Record<AppState, string>> = {
  possible: 'Possible matches', none_found: 'No possible match found', unknown: 'Unknown', not_applicable: 'Not assessed',
};

/** "mozilla firefox 115.0.2", as the NVD was asked. */
export function productText(p: { vendor: string; product: string; version: string }): string {
  const name = p.vendor === p.product ? p.product : `${p.vendor} ${p.product}`;
  return `${name.replace(/_/g, ' ')} ${p.version}`;
}

/** "3 CVEs" or "at least 100 CVEs": never fewer than the NVD said it had. */
export function cveCountText(n: number, truncated: boolean): string {
  return `${truncated ? 'at least ' : ''}${n} CVE${n === 1 ? '' : 's'}`;
}

/** What was left out of the lookup on one device, in words, or null. */
export function skippedText(s: AppSkipped): string | null {
  const parts = [
    s.microsoft ? `${s.microsoft} published by Microsoft (left to Windows Update)` : null,
    s.no_version ? `${s.no_version} with no version number` : null,
    s.unrecognised ? `${s.unrecognised} that could not be named as a product` : null,
  ].filter((x): x is string => !!x);
  return parts.length ? `Not looked up: ${parts.join(', ')}.` : null;
}

/** The line under a device's state: what the state means, never "not vulnerable". */
export function deviceLine(d: AppDeviceState): string {
  if (d.state === 'possible') return `${d.possible} of ${d.products} product${d.products === 1 ? '' : 's'} have possible CVEs${d.pending ? `; ${d.pending} not looked up yet` : ''}. Check each against the vendor before acting.`;
  if (d.state === 'none_found') return `No possible match was found for the ${d.products} product${d.products === 1 ? '' : 's'} that could be named. This is not a statement that the device has no vulnerable software.`;
  if (d.state === 'not_applicable') return 'Third-party applications are looked up only on Windows, Linux and macOS devices.';
  return `${d.reasonLabel ?? 'Rem0te cannot say.'} This is not a statement that the device has no vulnerable software.`;
}
