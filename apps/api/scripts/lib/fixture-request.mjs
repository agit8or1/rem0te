import { Buffer } from 'node:buffer';
import { createHash } from 'node:crypto';

// Only numeric release components belong in the scratch API request. Rebuild
// the version from those numbers so no extra file content can travel with it.
export function fixtureVersion(value) {
  if (typeof value === 'string' && value.length <= 32) {
    const parts = value.split('.').map(Number);
    if (parts.length === 3 && parts.every((v) => Number.isSafeInteger(v) && v >= 0)) {
      const version = parts.join('.');
      if (version === value) return version;
    }
  }
  throw new Error('Invalid scratch API version');
}

// The harness normally collects assertion failures and continues. Stop before
// sending a file value unless this specific scratch node holds its digest.
export function fixtureSecret(value, expectedHash) {
  if (typeof value === 'string' && value.length === 43) {
    const bytes = Buffer.from(value, 'base64url');
    const canonical = bytes.toString('base64url');
    if (bytes.length === 32 && canonical === value
        && createHash('sha256').update(canonical).digest('hex') === expectedHash) {
      return canonical;
    }
  }
  throw new Error('Invalid scratch device state');
}
