import { generateSecret, generateURI, verifySync } from 'otplib';

/**
 * TOTP, on otplib 13 (0.196). The parameters are what otplib 12's
 * `authenticator` used, so every secret already enrolled keeps working:
 * SHA-1, six digits, 30-second steps, base32 secrets of 20 random bytes.
 *
 * Only the current step is accepted (12's `window: 0`; 13's
 * `epochTolerance: 0`). The step a code matched is what replay protection
 * stores in `lastTotpStep`, so it must stay the same number it was under 12:
 * floor(unix seconds / 30).
 */
export const TOTP_PERIOD = 30;

export function newTotpSecret(): string {
  return generateSecret({ length: 20 });
}

export function totpUri(label: string, issuer: string, secret: string): string {
  return generateURI({ issuer, label, secret, algorithm: 'sha1', digits: 6, period: TOTP_PERIOD });
}

/**
 * The step `code` is valid for at `nowMs`, or null. A malformed code or
 * secret is null, never an exception: 12 answered null for those, and the
 * caller counts a null as one failed attempt.
 */
export function matchingTotpStep(code: string, secret: string, nowMs = Date.now()): number | null {
  const epoch = Math.floor(nowMs / 1000);
  try {
    const r = verifySync({ secret, token: code, epoch, epochTolerance: 0, period: TOTP_PERIOD, digits: 6, algorithm: 'sha1' });
    return r.valid ? Math.floor(epoch / TOTP_PERIOD) + r.delta : null;
  } catch {
    return null;
  }
}
