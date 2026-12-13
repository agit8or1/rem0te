/**
 * Test-side TOTP for the e2e suites (0.196): otplib 12's `authenticator`
 * shape, on otplib 13, so the suites keep calling authenticator.generate()
 * and authenticator.generateSecret(). SHA-1, six digits, 30 s, 20-byte
 * secrets: what the server enrols and checks (src/mfa/totp.ts).
 */
import { generateSecret, generateSync } from 'otplib';

export const authenticator = {
  generate: (secret) => generateSync({ secret, algorithm: 'sha1', digits: 6, period: 30 }),
  generateSecret: () => generateSecret({ length: 20 }),
};
