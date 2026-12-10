/**
 * Three facts about reaching a device, never one (0.171, §161): the agent's
 * check-in, this server's RustDesk relay, and whether hbbs has the device's
 * RustDesk registered. The API works them out (apps/api/src/remote-health/
 * facts.ts); this module only words what it sends, and a state it does not
 * know reads as Unknown, never as fine.
 *
 * The Connect failure reasons a technician may give ("It failed") are the
 * API's closed list (sessions/connect-timeline.ts TECHNICIAN_FAILURE_REASONS),
 * in the same order; §161 checks the two agree.
 *
 * Pure: no imports, no clock (every time is passed in).
 */

export type CheckInState = 'current' | 'stale' | 'never';
export type RelayState = 'reachable' | 'partial' | 'unreachable' | 'unknown';
export type TransportState = 'registered' | 'not_registered' | 'unknown';

export interface Fact<S extends string = string> {
  state: S;
  label: string;
  at: string | null;
  ageMs: number | null;
  detail: string;
  source: string;
}

export type Tone = 'good' | 'warn' | 'bad' | 'unknown';

const TONES: Record<string, Tone> = {
  current: 'good', stale: 'warn', never: 'bad',
  reachable: 'good', partial: 'warn', unreachable: 'bad',
  registered: 'good', not_registered: 'warn',
};
/** good / warn / bad for a known state; anything else is unknown, never good. */
export function toneOf(state: unknown): Tone {
  return typeof state === 'string' && Object.prototype.hasOwnProperty.call(TONES, state) ? TONES[state] : 'unknown';
}

/** The shared StatusBadge tone for each (components/common/status-badge.tsx). */
export const BADGE_TONE: Record<Tone, 'success' | 'warning' | 'critical' | 'unknown'> = {
  good: 'success', warn: 'warning', bad: 'critical', unknown: 'unknown',
};

/** "just now", "4 min ago", "3 h ago", "12 d ago"; "never" with no time. */
export function agoText(iso: string | null | undefined, now: number): string {
  if (!iso) return 'never';
  const t = new Date(iso).getTime();
  if (!Number.isFinite(t)) return 'never';
  const s = Math.max(0, Math.round((now - t) / 1000));
  if (s < 60) return 'just now';
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  return h < 48 ? `${h} h ago` : `${Math.floor(h / 24)} d ago`;
}

/** The device list's check-in cell: the state's words and the time. */
export function checkInWords(c: { state?: unknown; at?: string | null } | null | undefined, now: number): string {
  if (!c) return 'Check-in unknown';
  if (c.state === 'current') return `Checked in ${agoText(c.at, now)}`;
  if (c.state === 'stale') return `Not checking in · last ${agoText(c.at, now)}`;
  if (c.state === 'never') return 'Never checked in';
  return 'Check-in unknown';
}

/** The device list's RustDesk cell. An unknown state is Unknown, with the last time it was seen registered if any. */
export function transportWords(t: { state?: unknown; at?: string | null; lastRegisteredAt?: string | null } | null | undefined, now: number): string {
  if (!t) return 'RustDesk unknown';
  if (t.state === 'registered') return `RustDesk registered · ${agoText(t.at, now)}`;
  if (t.state === 'not_registered') return t.lastRegisteredAt ? `RustDesk not registered · last ${agoText(t.lastRegisteredAt, now)}` : 'RustDesk not registered';
  return t.lastRegisteredAt ? `RustDesk unknown · last registered ${agoText(t.lastRegisteredAt, now)}` : 'RustDesk unknown';
}

export const FACT_TITLE = {
  checkIn: 'Agent check-in',
  relay: 'Relay (this server)',
  transport: 'RustDesk transport',
} as const;

export const REPAIR_WHO_LABEL: Record<string, string> = {
  console: 'In this console',
  person_at_computer: 'The person at the device',
  admin_at_computer: 'An administrator on the device',
};

/** What a technician may say went wrong, in the API's order. */
export const TECHNICIAN_FAILURE_REASONS = ['peer_offline', 'wrong_password', 'consent_declined', 'key_mismatch', 'relay_failed', 'other'] as const;
export const TECHNICIAN_FAILURE_LABEL: Record<(typeof TECHNICIAN_FAILURE_REASONS)[number], string> = {
  peer_offline: 'RustDesk said the device is offline or does not exist',
  wrong_password: 'RustDesk refused the password',
  consent_declined: 'The person at the device declined or did not answer',
  key_mismatch: 'RustDesk reported a key mismatch',
  relay_failed: 'The connection through the relay failed or timed out',
  other: 'Something else',
};
