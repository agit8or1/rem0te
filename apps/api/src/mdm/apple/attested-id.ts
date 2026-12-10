import { derChildren, derContent, derRead, oidString, type DerNode } from '../setup/pki';

/**
 * The hardware identifier a device's certificate attests (0.185, §175).
 *
 * Production enrollment gets the device's identity certificate from the
 * device CA over ACME `device-attest-01` (deploy/mdm-ca, §93). step-ca puts
 * the attested identifier in the certificate as a PermanentIdentifier
 * (RFC 4043, an otherName in subjectAltName, OID 1.3.6.1.5.5.7.8.3). The
 * Authenticate message names the device's UDID and serial in its own body, so
 * before 0.185 a device holding one valid certificate could claim any UDID —
 * and enrolling "again" checked out the real device's enrollment, in any
 * business.
 *
 * Now, when the certificate carries a PermanentIdentifier, the message's UDID
 * or serial number must be one of them (`attestedIdMismatch`). A certificate
 * with none (the SCEP test identity, which production never issues) is not
 * refused here; what it may supersede is limited to its link's own business
 * (AppleMdmService.checkin).
 *
 * Pure: DER in, strings out. Unparseable is null, which the caller refuses.
 */
export const PERMANENT_IDENTIFIER_OID = '1.3.6.1.5.5.7.8.3';
const SAN_OID = '2.5.29.17';
const MAX_IDS = 8;

function decode(n: DerNode): string | null {
  // UTF8String; PrintableString and IA5String are tolerated (some CAs use them).
  if (n.tag !== 0x0c && n.tag !== 0x13 && n.tag !== 0x16) return null;
  const s = derContent(n).toString('utf8');
  return s.length > 0 && s.length <= 128 && ![...s].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f) ? s : null;
}

/** Every PermanentIdentifier value in a certificate's subjectAltName; [] when it has none; null when it cannot be read. */
export function permanentIdentifiers(certDer: Buffer): string[] | null {
  try {
    const cert = derRead(certDer);
    if (cert.tag !== 0x30) return null;
    const [tbs] = derChildren(cert);
    if (!tbs || tbs.tag !== 0x30) return null;
    const ext = derChildren(tbs).find((c) => c.tag === 0xa3);
    if (!ext) return [];
    const [list] = derChildren(ext);
    if (!list || list.tag !== 0x30) return null;
    const out: string[] = [];
    for (const e of derChildren(list)) {
      const parts = derChildren(e);
      if (!parts[0] || parts[0].tag !== 0x06 || oidString(derContent(parts[0])) !== SAN_OID) continue;
      const value = parts[parts.length - 1];
      if (!value || value.tag !== 0x04) return null;
      const names = derRead(derContent(value));
      if (names.tag !== 0x30) return null;
      for (const g of derChildren(names)) {
        if (g.tag !== 0xa0) continue; // otherName [0]
        const [typeId, explicit] = derChildren(g);
        if (!typeId || typeId.tag !== 0x06 || oidString(derContent(typeId)) !== PERMANENT_IDENTIFIER_OID) continue;
        if (!explicit || explicit.tag !== 0xa0) return null;
        const [pid] = derChildren(explicit);
        if (!pid || pid.tag !== 0x30) return null;
        const first = derChildren(pid)[0];
        if (!first || first.tag === 0x06) continue; // an assigner alone names nothing
        const v = decode(first);
        if (v === null) return null;
        out.push(v);
        if (out.length > MAX_IDS) return null;
      }
    }
    return out;
  } catch {
    return null;
  }
}

const norm = (s: string) => s.trim().toUpperCase();

/**
 * Whether the message's identity disagrees with what the certificate attests.
 * True for an unreadable certificate, and when it attests identifiers of
 * which neither the UDID nor the serial number is one.
 */
export function attestedIdMismatch(ids: string[] | null, udid: string, serial: string | null | undefined): boolean {
  if (ids === null) return true;
  if (!ids.length) return false;
  const have = new Set(ids.map(norm));
  return !(have.has(norm(udid)) || (!!serial && have.has(norm(serial))));
}
