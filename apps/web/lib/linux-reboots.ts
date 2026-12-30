/**
 * Words and tones for Linux reboots, service restarts and Linux rings
 * (0.261, §263). Pure: no import at run time. (Named linux-maintenance.ts in
 * 0.261's own branch, renamed at integration because 0.260 owns that name; its
 * comment named a unit-linux-maintenance-web.mjs that was never written: the
 * browser suite's linuxRebootsUi is what checks these words.) Unknown is said
 * in words, never shown as "no" or as fine.
 */

export type ToneName = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export const REBOOT_STATE: Record<string, { tone: ToneName; label: string }> = {
  requested: { tone: 'pending', label: 'Awaiting approval or delivery' },
  scheduled: { tone: 'info', label: 'Scheduled, waiting for the check' },
  verified: { tone: 'success', label: 'Verified after reboot' },
  failed: { tone: 'critical', label: 'Failed reboot' },
  recovered: { tone: 'neutral', label: 'Recovered by a person' },
  deferred: { tone: 'pending', label: 'Deferred' },
  escalated: { tone: 'warning', label: 'Escalated: needs a person' },
  refused: { tone: 'neutral', label: 'Not scheduled' },
  canceled: { tone: 'neutral', label: 'Canceled' },
};
export function rebootState(s: string): { tone: ToneName; label: string } {
  return REBOOT_STATE[s] ?? { tone: 'unknown', label: 'Not known' };
}

export const GATE_LABEL: Record<string, { tone: ToneName; label: string }> = {
  passed: { tone: 'success', label: 'Passed' },
  soaking: { tone: 'info', label: 'Soaking' },
  in_progress: { tone: 'pending', label: 'In progress' },
  verification_unknown: { tone: 'unknown', label: 'Verification not known' },
  too_many_failures: { tone: 'critical', label: 'Too many failures' },
  not_requested: { tone: 'neutral', label: 'Not open' },
  ring_not_run: { tone: 'neutral', label: 'Not run' },
};
export function gateLabel(reason: string): { tone: ToneName; label: string } {
  return GATE_LABEL[reason] ?? { tone: 'unknown', label: 'Not known' };
}

export const DEVICE_STATE: Record<string, { tone: ToneName; label: string }> = {
  verified: { tone: 'success', label: 'Installed and verified' },
  failed: { tone: 'critical', label: 'Failed' },
  unknown: { tone: 'unknown', label: 'Verification not known' },
  in_maintenance: { tone: 'pending', label: 'In maintenance' },
  waiting: { tone: 'neutral', label: 'Waiting' },
};
export function deviceState(s: string): { tone: ToneName; label: string } {
  return DEVICE_STATE[s] ?? { tone: 'unknown', label: 'Not known' };
}

/** The time left in a soak, in words, or null when it is over. */
export function soakLeft(until: string | null, now: number): string | null {
  if (!until) return null;
  const ms = Date.parse(until) - now;
  if (!Number.isFinite(ms) || ms <= 0) return null;
  const h = Math.floor(ms / 3_600_000), m = Math.ceil((ms % 3_600_000) / 60_000);
  return h > 0 ? `${h} h ${m} min left` : `${m} min left`;
}

export const RING_KIND_WORDS: Record<string, string> = { canary: 'Canary', pilot: 'Pilot', production: 'Production', custom: 'Custom' };
