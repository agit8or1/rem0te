/**
 * 0.186 (§176, R08): one key per purpose, derived from the configured secrets.
 *
 * Before 0.186 the session JWT, the step-up proof and (with only a label in
 * between) several other HMACs were all keyed by JWT_SECRET itself, and the
 * step-up key fell back to an EMPTY secret when JWT_SECRET was unset
 * (`JWT_SECRET ?? ''`). Now every key is HMAC-SHA256(secret, label), each
 * label names exactly one use, and a missing or short secret throws here
 * instead of quietly signing with nothing. A session token, a step-up proof
 * and a launcher token are signed under three different keys, so a signature
 * made for one can never be presented as another.
 *
 * Pure: imports only node:crypto, reads no environment.
 */
import { createHmac } from 'node:crypto';

/** The derivation prefix. Changing it re-keys every purpose at once. */
export const PURPOSE_PREFIX = 'rem0te-purpose-key-v1\n';

/** Every purpose, and the configured secret it is derived from. Closed list. */
export const KEY_PURPOSES = {
  /** The session access token (HS256). */
  'session-jwt': 'JWT_SECRET',
  /** The step-up proof cookie (StepUpService). */
  'step-up': 'JWT_SECRET',
  /** The launcher token (LauncherService). */
  'launcher-token': 'LAUNCHER_TOKEN_SECRET',
} as const;
export type KeyPurpose = keyof typeof KEY_PURPOSES;
export type SecretName = (typeof KEY_PURPOSES)[KeyPurpose];

/** The shortest secret a key may be derived from (configuration refuses shorter at boot). */
export const MIN_SECRET_LENGTH = 32;

export class MissingSecretError extends Error {
  constructor(name: string) { super(`${name} is missing or shorter than ${MIN_SECRET_LENGTH} characters; refusing to derive a key from it`); }
}

/** HMAC-SHA256(secret, PURPOSE_PREFIX + purpose). Throws on a missing or short secret, never falls back. */
export function purposeKey(secret: string | undefined | null, purpose: KeyPurpose): Buffer {
  if (typeof secret !== 'string' || secret.length < MIN_SECRET_LENGTH) throw new MissingSecretError(KEY_PURPOSES[purpose]);
  return createHmac('sha256', secret).update(`${PURPOSE_PREFIX}${purpose}`).digest();
}

/** The same key as a hex string, for libraries (jsonwebtoken) that take a string secret. */
export function purposeKeyHex(secret: string | undefined | null, purpose: KeyPurpose): string {
  return purposeKey(secret, purpose).toString('hex');
}
