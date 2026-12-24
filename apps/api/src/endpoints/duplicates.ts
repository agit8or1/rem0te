import { cleanSerial } from '../warranty/vendors';
import { guid } from '../mdm-correlation/correlation';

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
 * 0.291 (§297, dm.duplicate-hardware-id): two more bases, the identifiers a
 * computer reads about ITSELF (0.282, EndpointInventory, from dsregcmd and the
 * enrolment registry; never from Graph or Intune):
 *   - entra_device_id    the Entra (Azure AD) device id;
 *   - mdm_enrollment_id  the MDM enrolment's GUID.
 * Each is a lower-cased GUID (correlation.ts guid); the all-zero GUID is a
 * placeholder and never matches. Grouping is the same: customer FIRST, then
 * the basis and its value, the same over-MAX_GROUP skip, the same older →
 * newer order. A pair that matches on several bases is returned once per
 * basis, strongest first (BASIS_PRIORITY: an identifier before the serial);
 * the database keeps ONE live or decided suggestion per pair (0237), so the
 * strongest is the one written and a dismissed pair is not suggested again on
 * another basis.
 *
 * What it does not use: the management ID and the RustDesk ID are unique per
 * computer in the database (RustdeskNode), so a second computer can never
 * carry either; a re-enrolment that brings one back is the SAME computer (the
 * claim keeps its id, EnrollmentService). Nor the MDM's own device id
 * (EntDMID, mdmDeviceId): R9 matches computers to MDM devices by it, and the
 * owner's decision of 2026-12-24 named the enrolment id.
 */
export const DUPLICATE_BASES = ['serial', 'entra_device_id', 'mdm_enrollment_id'] as const;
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
  /** 0.291: EndpointInventory.entraDeviceId, read on the device. */
  entraDeviceId?: string | null;
  /** 0.291: EndpointInventory.mdmEnrollmentId, read on the device. */
  mdmEnrollmentId?: string | null;
}

/** Strongest first: an identifier the device read about itself, then the serial. */
export const BASIS_PRIORITY: readonly DuplicateBasis[] = ['entra_device_id', 'mdm_enrollment_id', 'serial'];
const ZERO_GUID = '00000000-0000-0000-0000-000000000000';

/** A device-read identifier as it is matched: a lower-cased GUID, never the all-zero placeholder; else null. */
export function duplicateIdentifierOf(v: string | null | undefined): string | null {
  const g = guid(v);
  return g && g !== ZERO_GUID ? g : null;
}

/** What this computer would be matched by on one basis, or null. */
export function duplicateKeyOf(basis: string, c: Pick<DuplicateCandidate, 'inventorySerial' | 'serialNumber' | 'entraDeviceId' | 'mdmEnrollmentId'>): string | null {
  if (basis === 'serial') return duplicateSerialOf(c);
  if (basis === 'entra_device_id') return duplicateIdentifierOf(c.entraDeviceId);
  if (basis === 'mdm_enrollment_id') return duplicateIdentifierOf(c.mdmEnrollmentId);
  return null;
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
  const groups = new Map<string, { customerId: string; basis: DuplicateBasis; matchKey: string; members: DuplicateCandidate[] }>();
  const add = (k: string, customerId: string, basis: DuplicateBasis, matchKey: string, c: DuplicateCandidate) => {
    const g = groups.get(k);
    if (g) g.members.push(c); else groups.set(k, { customerId, basis, matchKey, members: [c] });
  };
  for (const c of candidates) {
    if (c.status === 'ARCHIVED' || !c.customerId) continue;
    const serial = duplicateSerialOf(c);
    if (serial) {
      // The customer is part of the key: nothing is ever compared across customers.
      const k = `${c.customerId}\u0000${serial}`;
      add(k, c.customerId, 'serial', serial, c);
    }
    // 0.291 (§297): the device-read identifiers, keyed by customer first in the same way.
    for (const basis of ['entra_device_id', 'mdm_enrollment_id'] as const) {
      const id = duplicateKeyOf(basis, c);
      if (id) add(`${c.customerId}\u0000${basis}\u0000${id}`, c.customerId, basis, id, c);
    }
  }
  const pairs: DuplicatePair[] = [];
  let skippedGroups = 0;
  for (const { customerId, basis, matchKey, members: g } of groups.values()) {
    if (g.length < 2) continue;
    if (g.length > MAX_GROUP) { skippedGroups++; continue; }
    const sorted = [...g].sort(olderFirst);
    for (let i = 0; i < sorted.length; i++) {
      for (let j = i + 1; j < sorted.length; j++) {
        pairs.push({ customerId, olderEndpointId: sorted[i].id, newerEndpointId: sorted[j].id, basis, matchKey });
      }
    }
  }
  // Strongest basis first, so where one pair matches several ways the strongest is written (0237 keeps one per pair).
  pairs.sort((a, b) => BASIS_PRIORITY.indexOf(a.basis) - BASIS_PRIORITY.indexOf(b.basis));
  return { pairs, skippedGroups };
}

/** The pair's identity, as the unique index has it. */
export const pairKey = (p: { olderEndpointId: string; newerEndpointId: string; basis: string }) => `${p.olderEndpointId}|${p.newerEndpointId}|${p.basis}`;

/** Minutes between sweep passes (it runs inside the 60-second monitoring sweep, at most this often). */
export const DUPLICATE_SWEEP_MINUTES = 15;
