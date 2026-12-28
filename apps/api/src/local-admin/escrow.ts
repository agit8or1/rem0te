import { createDecipheriv, createHash, createPrivateKey, createPublicKey, diffieHellman, generateKeyPairSync, hkdfSync, timingSafeEqual } from 'node:crypto';
import { z } from 'zod';

/**
 * Local administrator password escrow (0.268, §271, sec.local-admin-passwords).
 *
 * The device encrypts the password it set to this server's escrow public
 * key (tools/windows-installer/internal/action/localadmin.go, SealToEscrow):
 * a one-time X25519 key, HKDF-SHA256 over the shared secret (salt: the
 * one-time key then the escrow key; info ESCROW_INFO) for an AES-256-GCM key,
 * a random 12-byte nonce, and associated data binding the job, the device,
 * the account and the key id. Beside it, a salted SHA-256 commitment to the
 * password. Keep this file in step with localadmin.go.
 *
 * The escrow private key is sealed at rest (secret-box,
 * rem0te-laps-escrow-key-v1) and opened only in local-admin.service.ts,
 * immediately before a ciphertext is checked or revealed. Nothing here logs
 * anything, and the plaintext leaves only through openEscrow's return value.
 */

export const ESCROW_SCHEMA = 'rem0te-laps-escrow/1';
export const ESCROW_INFO = 'rem0te-laps-escrow-v1';
export const COMMIT_PREFIX = 'rem0te-laps-commit-v1\n';

/** The device's ciphertext envelope (localadmin.go Escrow). */
export const EscrowEnvelope = z.object({
  schema: z.literal(ESCROW_SCHEMA),
  kid: z.string().regex(/^[0-9a-f]{16}$/),
  epk: z.string().regex(/^[A-Za-z0-9_-]{43}$/),
  nonce: z.string().regex(/^[A-Za-z0-9_-]{16}$/),
  // A password of 16 to 32 bytes and a 16-byte tag: 32 to 48 bytes, 43 to 64 characters.
  ct: z.string().regex(/^[A-Za-z0-9_-]{43,64}$/),
  commitSalt: z.string().regex(/^[0-9a-f]{32}$/),
  commitment: z.string().regex(/^[0-9a-f]{64}$/),
}).strict();
export type EscrowEnvelope = z.infer<typeof EscrowEnvelope>;

/** 0.311 (§271): the signed target laps/escrow-keys.json's schema; tools/windows-installer/internal/action/escrowkeys.go reads it. */
export const LAPS_ESCROW_KEYS_SCHEMA = 'rem0te-laps-escrow-keys/1';
export const escrowKid = (rawPub: Buffer) => createHash('sha256').update(rawPub).digest('hex').slice(0, 16);

/** A new escrow key pair: the raw 32-byte public and private keys, base64url. */
export function newEscrowKey(): { kid: string; publicKey: string; privateKey: string } {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  const pub = publicKey.export({ format: 'jwk' }).x!;
  const priv = privateKey.export({ format: 'jwk' }).d!;
  return { kid: escrowKid(Buffer.from(pub, 'base64url')), publicKey: pub, privateKey: priv };
}

/** The associated data a ciphertext is bound to (localadmin.go EscrowAAD). */
export const escrowAad = (jobId: string, endpointId: string, account: string, kid: string) =>
  Buffer.from(`${ESCROW_INFO}\n${jobId}\n${endpointId}\n${account}\n${kid}`, 'utf8');

export const commitment = (salt: Buffer, password: Buffer) =>
  createHash('sha256').update(COMMIT_PREFIX).update(salt).update(password).digest('hex');

export const ciphertextSha256 = (e: EscrowEnvelope) => createHash('sha256').update(Buffer.from(e.ct, 'base64url')).digest('hex');

/**
 * Open a ciphertext with the escrow key pair and check its commitment.
 * Returns the password bytes (the caller wipes them), or null when anything
 * does not hold: another key, other associated data, a tampered ciphertext
 * or a commitment that does not match.
 */
export function openEscrow(e: EscrowEnvelope, key: { publicKey: string; privateKey: string }, aad: Buffer): Buffer | null {
  try {
    const sk = createPrivateKey({ key: { kty: 'OKP', crv: 'X25519', d: key.privateKey, x: key.publicKey }, format: 'jwk' });
    const epk = Buffer.from(e.epk, 'base64url');
    const pk = createPublicKey({ key: { kty: 'OKP', crv: 'X25519', x: e.epk }, format: 'jwk' });
    const shared = diffieHellman({ privateKey: sk, publicKey: pk });
    const k = Buffer.from(hkdfSync('sha256', shared, Buffer.concat([epk, Buffer.from(key.publicKey, 'base64url')]), ESCROW_INFO, 32));
    shared.fill(0);
    const ct = Buffer.from(e.ct, 'base64url');
    if (ct.length < 17) return null;
    const d = createDecipheriv('aes-256-gcm', k, Buffer.from(e.nonce, 'base64url'), { authTagLength: 16 });
    d.setAAD(aad);
    d.setAuthTag(ct.subarray(ct.length - 16));
    const pw = Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
    k.fill(0);
    const want = Buffer.from(e.commitment, 'hex');
    const got = Buffer.from(commitment(Buffer.from(e.commitSalt, 'hex'), pw), 'hex');
    if (want.length !== got.length || !timingSafeEqual(want, got)) { pw.fill(0); return null; }
    return pw;
  } catch {
    return null;
  }
}
