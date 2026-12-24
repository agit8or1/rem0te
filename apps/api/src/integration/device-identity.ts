/**
 * 0.282 (§289): P29's `identity` group (INTEGRATION_COORDINATION.md §12K,
 * feature device_identity_v1), PROPOSED and NOT AGREED by ClientSt0r.
 *
 * Built from what rem0te already holds about the computer: the serial,
 * manufacturer and model from its inventory, and the Entra and MDM
 * identifiers its agent read on the device (security_baseline's identity
 * section, mdm-correlation). Nothing here asks Microsoft Graph or Intune.
 * The summary carries it only when deviceIdentityOffered says so: this
 * server's switch first (with it off the peer is not even asked), then the
 * peer's signed capabilities (P19). `hardware_hash` is always null: rem0te
 * does not collect the SMBIOS UUID. `lineage` (P29's second group) is not
 * built here; re-enrolment lineage is R2's (cs-r2) and is not on this base.
 */
import { cleanSerial } from '../warranty/vendors';
import { DEVICE_IDENTITY_FEATURE, DeviceIdentity } from './contract';
import type { Peer } from './peers';
import { proposedFeatureActive, proposedFeatureOn } from './proposed-features';
import { peerCapabilities } from './timeline.client';

export interface IdentityInput {
  serial: string | null;
  manufacturer: string | null;
  model: string | null;
  entraDeviceId: string | null;
  entraJoinType: string | null;
  mdmEnrollmentState: string | null;
  mdmEnrollmentId: string | null;
  identityReadAt: Date | null;
}

const JOINS = ['azure_ad', 'hybrid', 'workplace', 'none', 'unknown'] as const;
const ENROLMENTS = ['enrolled', 'not_enrolled', 'unknown'] as const;
// eslint-disable-next-line no-control-regex
const clip = (v: string | null) => (typeof v === 'string' && v.trim() ? v.replace(/[\x00-\x1f\x7f]/g, ' ').trim().slice(0, 128) : null);

/** The group, parsed against the proposed schema. Pure. */
export function deviceIdentityFor(i: IdentityInput): DeviceIdentity {
  const serial = cleanSerial(i.serial);
  const raw = typeof i.serial === 'string' && i.serial.trim() ? i.serial : null;
  return DeviceIdentity.parse({
    serial,
    serial_quality: serial ? 'ok' : raw ? 'placeholder' : 'missing',
    manufacturer: clip(i.manufacturer),
    model: clip(i.model),
    hardware_hash: null,
    entra_device_id: i.entraDeviceId,
    entra_join: (JOINS as readonly string[]).includes(i.entraJoinType ?? '') ? i.entraJoinType : 'unknown',
    mdm_enrolment: (ENROLMENTS as readonly string[]).includes(i.mdmEnrollmentState ?? '') ? i.mdmEnrollmentState : 'unknown',
    mdm_enrolment_id: i.mdmEnrollmentId,
    observed_at: i.identityReadAt ? i.identityReadAt.toISOString() : null,
  });
}

/** P19: this server's switch, then the peer's signed capabilities. False on any doubt. */
export async function deviceIdentityOffered(peer: Peer): Promise<boolean> {
  if (!proposedFeatureOn(DEVICE_IDENTITY_FEATURE) || !peer.capabilitiesUrl) return false;
  const caps = await peerCapabilities.get(peer);
  if (!caps.ok) return false;
  return proposedFeatureActive(DEVICE_IDENTITY_FEATURE, caps.doc);
}
