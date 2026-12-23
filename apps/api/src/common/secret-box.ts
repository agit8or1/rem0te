/**
 * Field encryption for a secret a person typed (0.48: an AI provider key, a
 * PSA webhook signing secret). The same construction as the SMTP password
 * (email.service.ts): AES-256-GCM under ENCRYPTION_KEY, a fresh 12-byte IV
 * per value, and associated data naming what the value is — so a ciphertext
 * copied from one column to another does not decrypt there.
 *
 * Stored as `iv:tag:ciphertext`, hex. Decrypted only immediately before use.
 */
import { createCipheriv, createDecipheriv, randomBytes } from 'crypto';

export type SecretPurpose = 'rem0te-ai-key-v1' | 'rem0te-psa-webhook-secret-v1' | 'rem0te-warranty-key-v1'
  // 0.59: an OIDC provider's private_key_jwt key, and an SSO sign-in's tokens.
  | 'rem0te-oidc-client-key-v1' | 'rem0te-oidc-refresh-v1' | 'rem0te-oidc-id-token-v1'
  // 0.71: Managed Secure Access — the grant signing key, a grant's one-time
  // password, and its signed envelope (which carries that password). Used
  // only in msa/msa-grant.service.ts (§81).
  | 'rem0te-msa-grant-key-v1' | 'rem0te-msa-grant-pw-v1' | 'rem0te-msa-grant-envelope-v1'
  // 0.81: a pull backup provider's credential (backups/, §91). Sealed in
  // BackupsService, opened only by a driver in backups/drivers/.
  | 'rem0te-backup-credential-v1'
  // 0.83: the own MDM's setup (mdm/setup/, §92) — the APNs push key, the MDM
  // vendor signing key, the APNs push certificate, and the Google
  // service-account key. Used only in mdm/setup/mdm-setup.service.ts.
  | 'rem0te-apns-push-key-v1' | 'rem0te-mdm-vendor-key-v1' | 'rem0te-apns-push-cert-v1' | 'rem0te-amapi-sa-key-v1'
  // 0.84: the enrollment profile's signing key (§93). Sealed and opened only
  // in mdm/setup/mdm-setup.service.ts, like the four above.
  | 'rem0te-mdm-profile-sign-v1'
  // 0.132: a security webhook's signing secret (§124). Sealed and opened only in
  // security-center/security-webhooks.service.ts and security-webhook-sweep.service.ts.
  | 'rem0te-security-webhook-secret-v1'
  // 0.147: the NVD's optional API key (§139). Sealed and opened only in
  // security-center/feeds/nvd-key.service.ts.
  | 'rem0te-nvd-api-key-v1'
  // 0.268: the local administrator escrow key's private half, and each
  // escrowed password's ciphertext (§271). Sealed and opened only in
  // local-admin/local-admin.service.ts.
  | 'rem0te-laps-escrow-key-v1' | 'rem0te-laps-escrow-sealed-v1'
  // 0.270: a network monitor's SNMP community or v3 passphrases (§273). Sealed and
  // opened only in network-monitors/network-monitors.service.ts.
  | 'rem0te-network-monitor-secret-v1';

/**
 * ENCRYPTION_KEY as 32 bytes, or a throw. 0.186 (§176, R08): exported as the
 * one reader of the key's bytes, so no module builds a cipher key from
 * `ENCRYPTION_KEY ?? ''` again; a missing or malformed key never becomes an
 * empty one.
 */
export function encryptionKeyBytes(hex: string | undefined | null): Buffer {
  if (typeof hex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(hex)) throw new Error('ENCRYPTION_KEY must be 32 bytes of hex');
  return Buffer.from(hex, 'hex');
}
const key = encryptionKeyBytes;

export function sealSecret(encKeyHex: string | undefined, purpose: SecretPurpose, text: string): string {
  const iv = randomBytes(12);
  const c = createCipheriv('aes-256-gcm', key(encKeyHex), iv);
  c.setAAD(Buffer.from(purpose));
  const e = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${e.toString('hex')}`;
}

export function openSecret(encKeyHex: string | undefined, purpose: SecretPurpose, data: string): string {
  const [iv, tag, e] = data.split(':').map((h) => Buffer.from(h, 'hex'));
  const d = createDecipheriv('aes-256-gcm', key(encKeyHex), iv, { authTagLength: 16 });
  d.setAAD(Buffer.from(purpose));
  d.setAuthTag(tag);
  return d.update(e).toString('utf8') + d.final('utf8');
}
