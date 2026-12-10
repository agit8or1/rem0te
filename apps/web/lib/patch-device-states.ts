/**
 * One computer's patch state in words (0.169, patch.device-states, §159): the
 * console's labels for the API's `device-state.ts`. Pure: no import, no clock.
 *
 * The list is the API's DEVICE_PATCH_STATES, in order (unit-kb-holds.mjs
 * checks they agree). "Verified" is the API's, given only from a scan after
 * the install that no longer offers the updates; the console never decides
 * it, and an install answer alone is "Installed, not verified".
 */

export const DEVICE_PATCH_STATES = [
  'verified', 'reboot_pending', 'failed', 'deferred', 'offline', 'managed_elsewhere',
  'awaiting_approval', 'in_progress', 'installed_unverified', 'nothing_applied', 'canceled', 'not_planned', 'unknown',
] as const;
export type DevicePatchState = (typeof DEVICE_PATCH_STATES)[number];
type Tone = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export const DEVICE_STATE: Record<DevicePatchState, { label: string; tone: Tone }> = {
  verified: { label: 'Verified', tone: 'success' },
  reboot_pending: { label: 'Reboot pending', tone: 'warning' },
  failed: { label: 'Failed', tone: 'critical' },
  deferred: { label: 'Deferred', tone: 'warning' },
  offline: { label: 'Offline', tone: 'unknown' },
  managed_elsewhere: { label: 'Managed elsewhere', tone: 'neutral' },
  awaiting_approval: { label: 'Awaiting approval', tone: 'pending' },
  in_progress: { label: 'In progress', tone: 'pending' },
  installed_unverified: { label: 'Installed, not verified', tone: 'info' },
  nothing_applied: { label: 'Nothing applied', tone: 'neutral' },
  canceled: { label: 'Canceled', tone: 'neutral' },
  not_planned: { label: 'Not planned', tone: 'neutral' },
  unknown: { label: 'Unknown', tone: 'unknown' },
};

/** A state the console does not know reads as Unknown, never as a pass. */
export function deviceStateLabel(state: string): { label: string; tone: Tone } {
  return (DEVICE_STATE as Record<string, { label: string; tone: Tone }>)[state] ?? DEVICE_STATE.unknown;
}

/** "3 verified · 1 reboot pending · 1 offline", from the API's tally. */
export function tallyText(tally: readonly { state: string; count: number }[]): string {
  return tally.map((t) => `${t.count} ${deviceStateLabel(t.state).label.toLowerCase()}`).join(' · ');
}

/** The KB hold scopes, in the API's order (kb-hold.ts HOLD_SCOPES), in words. */
export const HOLD_SCOPES = ['endpoint', 'group', 'site', 'customer'] as const;
export const HOLD_SCOPE_LABEL: Record<(typeof HOLD_SCOPES)[number], string> = {
  endpoint: 'One device', group: 'A device group', site: 'A site', customer: 'The whole customer',
};
/** references.ts KB_RE. */
export const KB_RE = /^KB[0-9]{4,10}$/;
