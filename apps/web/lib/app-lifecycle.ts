/**
 * Installed-application end of support, in words and shapes (0.242,
 * sec.app-lifecycle, §238; docs/vulnerabilities.md, "Application end of
 * support"). Pure: no import, no fetch, no clock. Every state, date and
 * source is the server's (apps/api/src/security-center/app-lifecycle.ts);
 * nothing here decides a match, and nothing turns an unrecognised program
 * or an Unknown into "supported".
 */

export type LifecycleState = 'ended' | 'ending' | 'supported' | 'unknown';
export type DeviceLifecycleState = 'ended' | 'ending' | 'none_found' | 'unknown' | 'not_assessed';
type Tone = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export interface LifecycleMatchView {
  productId: string; vendor: string; product: string; name: string; version: string | null; line: string | null; label: string | null;
  state: LifecycleState; stateLabel: string; endsOn: string | null; endsOnText: string | null; precision: 'day' | 'month' | null;
  daysLeft: number | null; source: string; checked: string; detail: string;
}
interface DeviceCounts {
  state: DeviceLifecycleState; stateLabel: string; reason: string | null; reasonLabel: string | null; inventoryAt: string | null;
  programs: number; recognised: number; notInCatalog: number; ended: number; ending: number;
}
interface Base { version: number; computedAt: string; tableReviewed: string; soonDays: number; statement: string }
export interface DeviceLifecycle extends Base, DeviceCounts { matches: LifecycleMatchView[] }

export interface LifecycleCatalogLine { line: string; label: string; endsOn: string; endsOnText: string; source: string }
export interface LifecycleCatalogProduct { id: string; vendor: string; product: string; source: string; checked: string; lines: LifecycleCatalogLine[] }
export interface LifecycleSummary { devices: number; ended: number; ending: number; noneFound: number; unknown: number; notAssessed: number; unknownBy: Record<string, number> }
export interface LifecycleProductRow { productId: string; product: string; label: string; line: string; state: 'ended' | 'ending'; stateLabel: string; endsOn: string; endsOnText: string; source: string; checked: string; devices: number; names: string[] }
export interface LifecycleDeviceRow extends DeviceCounts {
  device: { id: string; name: string }; customer: { id: string; name: string } | null; site: { id: string; name: string } | null;
  worst: { label: string | null; state: LifecycleState; endsOn: string | null; endsOnText: string | null }[];
}
export interface LifecycleList extends Base {
  level: string; summary: LifecycleSummary; view: 'products' | 'devices'; page: number; pageSize: number; total: number;
  catalog: LifecycleCatalogProduct[]; products?: LifecycleProductRow[]; devices?: LifecycleDeviceRow[];
}

export const LIFECYCLE_TONE: Readonly<Record<LifecycleState, Tone>> = { ended: 'critical', ending: 'warning', supported: 'success', unknown: 'unknown' };
export const DEVICE_LIFECYCLE_TONE: Readonly<Record<DeviceLifecycleState, Tone>> = { ended: 'critical', ending: 'warning', none_found: 'info', unknown: 'unknown', not_assessed: 'neutral' };
export const DEVICE_LIFECYCLE_ORDER: readonly DeviceLifecycleState[] = ['ended', 'ending', 'none_found', 'unknown', 'not_assessed'];
export const DEVICE_LIFECYCLE_WORD: Readonly<Record<DeviceLifecycleState, string>> = {
  ended: 'Past end of support', ending: 'Ending soon', none_found: 'None found', unknown: 'Unknown', not_assessed: 'Not assessed',
};

/** When a match ends, in words: "ended 2025-10-14", "ends in 11 days (2026-12-31)", "until October 2027". */
export function endsText(m: { state: LifecycleState; endsOnText: string | null; daysLeft: number | null }): string {
  if (!m.endsOnText) return 'no date in the table';
  if (m.state === 'ended') return `ended ${m.endsOnText}`;
  if (m.state === 'ending') return m.daysLeft ? `ends in ${m.daysLeft} day${m.daysLeft === 1 ? '' : 's'} (${m.endsOnText})` : `ends ${m.endsOnText}`;
  return `until ${m.endsOnText}`;
}

/** The device's one line: what was recognised and what was not. */
export function lifecycleLine(d: Pick<DeviceCounts, 'state' | 'reasonLabel' | 'programs' | 'recognised' | 'notInCatalog'>): string {
  if (d.state === 'not_assessed' || (d.state === 'unknown' && d.programs === 0)) return d.reasonLabel ?? '';
  const of = `${d.recognised} of ${d.programs} installed program${d.programs === 1 ? '' : 's'} recognised by the lifecycle table; ${d.notInCatalog} not in it (not assessed, never counted as supported).`;
  return d.state === 'unknown' && d.reasonLabel ? `${d.reasonLabel} ${of}` : of;
}
