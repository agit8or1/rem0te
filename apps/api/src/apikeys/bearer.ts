import { createHash } from 'node:crypto';

/**
 * The API key's bearer form, its stored hash and the rate-limit tracker made
 * from it (0.121). Pure: node:crypto only, no clock, no I/O.
 *
 * One expression for the bearer, shared by the auth guard and the throttler,
 * so the two can never disagree about what is a key.
 */
export const API_KEY_BEARER_RE = /^Bearer\s+(rk_[a-f0-9]{40,64})$/i;

/** The raw key from an Authorization header, or null when it is not one. */
export function bearerFrom(header: unknown): string | null {
  if (typeof header !== 'string') return null;
  const m = header.match(API_KEY_BEARER_RE);
  return m ? m[1] : null;
}

/** The SHA-256 the key is stored under (`ApiKey.keyHash`). */
export function apiKeyHash(raw: string): string {
  return createHash('sha256').update(raw).digest('hex');
}

/**
 * What the throttler counts a request under. A request that bears a key the
 * database knows (not revoked, not expired) is counted under the key's
 * record id; everything else, a malformed, unknown, revoked or expired key
 * included, under the client address. Counting an unknown key by itself
 * would hand every made-up bearer a fresh budget.
 *
 * Never the secret: the tracker is the record id, which is not a credential.
 */
export const API_KEY_TRACKER_PREFIX = 'apikey:';

export function trackerFor(keyId: string | null, address: string): string {
  return keyId ? `${API_KEY_TRACKER_PREFIX}${keyId}` : address;
}

/** Whether a stored key still counts as a key: not revoked, not expired. */
export function keyCounts(
  row: { revokedAt: Date | null; expiresAt: Date | null } | null,
  now: Date,
): boolean {
  if (!row) return false;
  if (row.revokedAt) return false;
  if (row.expiresAt && row.expiresAt < now) return false;
  return true;
}
