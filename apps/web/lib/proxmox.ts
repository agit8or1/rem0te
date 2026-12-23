/**
 * Words and tones for Proxmox VE clusters, rolling maintenance and
 * containers (0.275, §278–§280). Pure: no import at run time. Unknown is said
 * in words, never shown as fine.
 */

export type ToneName = 'info' | 'success' | 'warning' | 'critical' | 'pending' | 'unknown' | 'neutral';

export function quorumWord(q: boolean | null, standalone: boolean): { tone: ToneName; label: string } {
  if (standalone) return { tone: 'neutral', label: 'Standalone host' };
  if (q === null) return { tone: 'unknown', label: 'Quorum not known' };
  return q ? { tone: 'success', label: 'Quorate' } : { tone: 'critical', label: 'Not quorate' };
}

export function cephWord(c: { health: string | null } | null): { tone: ToneName; label: string } | null {
  if (!c) return null;
  if (c.health === null) return { tone: 'unknown', label: 'Ceph health not known' };
  if (c.health === 'HEALTH_OK') return { tone: 'success', label: 'Ceph healthy' };
  return c.health === 'HEALTH_WARN' ? { tone: 'warning', label: 'Ceph warning' } : { tone: 'critical', label: 'Ceph error' };
}

export const ROLLOUT_STATE: Record<string, { tone: ToneName; label: string }> = {
  running: { tone: 'pending', label: 'Running' },
  halted: { tone: 'critical', label: 'Halted: needs a person' },
  completed: { tone: 'success', label: 'Completed' },
  canceled: { tone: 'neutral', label: 'Canceled' },
};
export function rolloutState(s: string): { tone: ToneName; label: string } {
  return ROLLOUT_STATE[s] ?? { tone: 'unknown', label: 'Not known' };
}

export const TXN_STATE: Record<string, { tone: ToneName; label: string }> = {
  requested: { tone: 'pending', label: 'Awaiting approval or delivery' },
  succeeded: { tone: 'success', label: 'Succeeded' },
  failed: { tone: 'critical', label: 'Failed' },
  refused: { tone: 'warning', label: 'Refused on the node' },
  canceled: { tone: 'neutral', label: 'Canceled' },
};
export function txnState(s: string): { tone: ToneName; label: string } {
  return TXN_STATE[s] ?? { tone: 'unknown', label: 'Not known' };
}

export function onlineWord(o: boolean | null): { tone: ToneName; label: string } {
  return o === null ? { tone: 'unknown', label: 'Not known' } : o ? { tone: 'success', label: 'Online' } : { tone: 'critical', label: 'Offline' };
}

export function maintenanceWord(m: boolean | null): string {
  return m === null ? 'HA state not known' : m ? 'In maintenance mode' : 'In service';
}

export const METHOD_WORDS: Record<string, string> = {
  A: 'Method A: Rem0te\'s worker inside the container',
  B: 'Method B: from its node',
};

export const STEP_WORDS: Record<string, string> = {
  enter: 'Enter maintenance (evacuate)', install: 'Install approved updates', reboot: 'Reboot', exit: 'Verify and leave maintenance', soak: 'Soak',
};
