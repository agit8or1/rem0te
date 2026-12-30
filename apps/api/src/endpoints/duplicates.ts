import { cleanSerial } from '../warranty/vendors';

/**
 * 0.283 (dm.duplicate-detection, §290): which computers look like the same
 * machine. Pure: no database, no clock. DeviceDuplicatesService reads the
 * candidates, asks this, and writes suggestions for a person to review.
 *
 * The rule:
 *   - only computers that are not retired (status ARCHIVED is never a
 *     candidate) and that belong to a customer;
 *   - grouped by customer FIRST, so two customers' computers are never
 *     compared: the same serial in another customer is never a suggestion;
 *   - by the serial number the warranty code would use (vendors.ts
 *     cleanSerial: inventory serial, else the computer's own; trimmed,
 *     upper-cased; firmware placeholders such as "To be filled by O.E.M.",
 *     "Default string", "0000000" and anything outside 4–40 letters, digits
 *     and hyphens ignored);
 *   - a serial shared by more than MAX_GROUP computers of one customer is not
 *     a re-imaged machine but a placeholder the list does not know (a white-box
 *     vendor's "123456789A", say): it is skipped and counted, never paired;
 *   - each pair is ordered older → newer by enrolment time (createdAt, then
 *     id), so the same two computers are always the same pair.
 *
 * What it does not use: the management ID and the RustDesk ID are unique per
 * computer in the database (RustdeskNode), so a second computer can never
 * carry either; a re-enrolment that brings one back is the SAME computer (the
 * claim keeps its id, EnrollmentService). The agent reports no other hardware
 * identifier yet (SMBIOS UUID, Entra or Intune device ids are R9), so the
 * serial is the one basis.
 */
export const DUPLICATE_BASES = ['serial'] as const;
export type DuplicateBasis = (typeof DUPLICATE_BASES)[number];
export const DUPLICATE_STATES = ['open', 'dismissed', 'confirmed', 'cleared'] as const;
export type DuplicateState = (typeof DUPLICATE_STATES)[number];
/** More computers than this sharing one serial inside a customer is a placeholder, not a duplicate. */
export const MAX_GROUP = 4;

export interface DuplicateCandidate {
  id: string;
  customerId: string | null;
  status: string;
  createdAt: Date | string;
  /** EndpointInventory.serialNumber (the agent's inventory). */
  inventorySerial?: string | null;
  /** Endpoint.serialNumber (older reports). */
  serialNumber?: string | null;
}

export interface DuplicatePair {
  customerId: string;
  olderEndpointId: string;
  newerEndpointId: string;
  basis: DuplicateBasis;
  matchKey: string;
}

/** The serial this computer would be matched by, or null (the warranty rule, unchanged). */
export function duplicateSerialOf(c: Pick<DuplicateCandidate, 'inventorySerial' | 'serialNumber'>): string | null {
  return cleanSerial(c.inventorySerial ?? c.serialNumber);
}

const enrolled = (c: DuplicateCandidate) => new Date(c.createdAt).getTime();
/** Older first: earlier enrolment, then the smaller id. Total and stable. */
export function olderFirst(a: DuplicateCandidate, b: DuplicateCandidate): number {
  const d = enrolled(a) - enrolled(b);
  if (d !== 0 && Number.isFinite(d)) return d;
  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

export function findDuplicatePairs(candidates: readonly DuplicateCandidate[]): { pairs: DuplicatePair[]; skippedGroups: number } {
  const groups = new Map<string, DuplicateCandidate[]>();
  for (const c of candidates) {
    if (c.status === 'ARCHIVED' || !c.customerId) continue;
    const serial = duplicateSerialOf(c);
    if (!serial) continue;
    // The customer is part of the key: nothing is ever compared across customers.
    const k = `${c.customerId}\u0000${serial}`;
    const g = groups.get(k);
    if (g) g.push(c); else groups.set(k, [c]);
  }
  const pairs: DuplicatePair[] = [];
  let skippedGroups = 0;
  for (const [k, g] of groups) {
    if (g.length < 2) continue;
    if (g.length > MAX_GROUP) { skippedGroups++; continue; }
    const [customerId, matchKey] = k.split('\u0000');
    const sorted = [...g].sort(olderFirst);
    for (let i = 0; i < sorted.length; i++) {
      for (let j = i + 1; j < sorted.length; j++) {
        pairs.push({ customerId, olderEndpointId: sorted[i].id, newerEndpointId: sorted[j].id, basis: 'serial', matchKey });
      }
    }
  }
  return { pairs, skippedGroups };
}

/** The pair's identity, as the unique index has it. */
export const pairKey = (p: { olderEndpointId: string; newerEndpointId: string; basis: string }) => `${p.olderEndpointId}|${p.newerEndpointId}|${p.basis}`;

/** Minutes between sweep passes (it runs inside the 60-second monitoring sweep, at most this often). */
export const DUPLICATE_SWEEP_MINUTES = 15;
