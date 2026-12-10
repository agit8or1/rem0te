/**
 * 0.172 (§162): types and words for Administration → Effective permissions.
 * Pure: no imports, no clock, no fetch. Every verdict is the server's (the
 * real access rules asked as the person); this file only names them.
 */

export type Level = 'platform_admin' | 'business_owner' | 'technician' | 'business_user' | 'none';
export interface Person { userId: string; email: string; name: string | null; level: Level }

export interface DeviceAnswer { allowed: boolean; addressable: boolean; reachableNow: boolean; path: string | null }
export interface Explained {
  person: { userId: string; email: string; name: string | null };
  site: { id: string; name: string } | null;
  endpoint: { id: string; name: string; accessMode: string } | null;
  level: Level; path: string;
  platformPermissions: string[];
  deviceGrant: { startsAt: string | null; expiresAt: string | null; hasSchedule: boolean } | null;
  notCounting: { assignmentId: string; via: string; group: string | null; preset: string | null; reason: string }[];
  capabilities: {
    capability: string; label: string;
    customer: { held: boolean; why: string; devices: number; of: number };
    site?: { allowed: number; of: number | null };
    device?: DeviceAnswer;
  }[];
  notes: string[];
}
export interface Matrix {
  site: { id: string; name: string } | null;
  endpoint: { id: string; name: string } | null;
  capabilities: { capability: string; label: string }[];
  people: { userId: string; email: string; name: string | null; level: Level; allowed: string[] }[];
  cut: boolean;
}

export const LEVEL_WORDS: Record<Level, string> = {
  platform_admin: 'Platform Admin',
  business_owner: 'Business Owner',
  technician: 'Technician (through an assignment)',
  business_user: 'Business User',
  none: 'No access',
};

/** How the person reaches the device, in words. */
export const PATH_WORDS: Record<string, string> = {
  whole_customer: 'Every device of the customer.',
  company_wide: 'Everyone in the customer may use this device.',
  device_grant: 'Their own access to this device.',
  assignment: 'A technician assignment that carries this permission and this device.',
  split_assignment: 'One assignment reaches the device and another carries the permission, never both in one.',
  assignment_no_view: 'A technician assignment carries this permission and this device, but none carries View devices on it, so the device page does not open for them.',
};

/**
 * A device verdict: yes (from one grant; from 0.175 noting when the device
 * page does not open because no grant carries View devices on it), "opens, not for this" (a plain
 * read reaches the device, but no one grant carries the permission and the
 * device, so a connection, credential or command is refused), or no.
 */
export function deviceVerdict(d: DeviceAnswer): { tone: 'success' | 'warning' | 'neutral'; label: string; note: string | null } {
  if (d.allowed) {
    // 0.175: allowed through its own grant, but the device page (and the
    // list) need View devices on it, which no grant of theirs carries.
    const noPage = d.addressable ? null : 'The device page does not open for them (no View devices on it), so the console does not show it; the permission itself is allowed.';
    const notNow = d.reachableNow ? null : 'Not right now: outside its weekly schedule or dates.';
    return { tone: 'success', label: 'Yes', note: [notNow, noPage].filter(Boolean).join(' ') || null };
  }
  if (d.addressable) return { tone: 'warning', label: 'Partly', note: 'They can open the device page, but anything that needs this permission on this device is refused.' };
  return { tone: 'neutral', label: 'No', note: null };
}
