#!/usr/bin/env node
/**
 * TOTP on otplib 13 (0.196, deps.otplib-13), checked against an independent
 * RFC 6238 implementation written here on node:crypto, so a library bug
 * cannot agree with itself. Reads dist (nest build first).
 *
 *   - the RFC 6238 SHA-1 test vectors (low six digits);
 *   - random 20-byte secrets in otplib 12's format: the current step's code
 *     matches and gives floor(t/30), the step replay protection stores;
 *     the previous and next steps' codes do not (12's window was 0);
 *   - malformed codes and secrets are null, not exceptions;
 *   - a new secret is 20 random bytes in base32, and the enrolment URI
 *     carries the issuer, label, secret and SHA-1 / 6 / 30.
 */
import { createHmac, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';
import { URL } from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const T = require(path.join(here, '..', 'dist', 'mfa', 'totp.js'));

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const b32encode = (buf) => { let bits = 0, v = 0, out = ''; for (const b of buf) { v = (v << 8) | b; bits += 8; while (bits >= 5) { out += B32[(v >>> (bits - 5)) & 31]; bits -= 5; } } if (bits > 0) out += B32[(v << (5 - bits)) & 31]; return out; };
const b32decode = (s) => { let bits = 0, v = 0; const out = []; for (const c of s.replace(/=+$/, '')) { const i = B32.indexOf(c); if (i < 0) throw new Error('bad base32'); v = (v << 5) | i; bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } } return Buffer.from(out); };
const hotp = (key, counter, digits = 6) => {
  const msg = Buffer.alloc(8); msg.writeBigUInt64BE(BigInt(counter));
  const h = createHmac('sha1', key).update(msg).digest();
  const o = h[h.length - 1] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 10 ** digits).padStart(digits, '0');
};

let n = 0, failed = 0;
const t = (name, fn) => { try { fn(); n++; console.log(`  ✓ ${name}`); } catch (e) { failed++; console.log(`  ✗ ${name}\n      ${e.message}`); } };

const RFC_KEY = Buffer.from('12345678901234567890');
const RFC = [[59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'], [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130']];
t('the oracle reproduces RFC 6238 appendix B (SHA-1)', () => { for (const [s, c] of RFC) assert.equal(hotp(RFC_KEY, Math.floor(s / 30), 8), c); });
t('otplib 13 accepts each RFC vector (low six digits) at its own time, at its own step', () => {
  const secret = b32encode(RFC_KEY);
  for (const [s, c] of RFC) assert.equal(T.matchingTotpStep(c.slice(2), secret, s * 1000), Math.floor(s / 30), `t=${s}`);
});
t('random secrets: the current step matches and gives floor(t/30); the steps either side do not', () => {
  for (let i = 0; i < 200; i++) {
    const key = randomBytes(20), secret = b32encode(key);
    const now = 1_700_000_000_000 + Math.floor(Math.random() * 400_000_000_000);
    const step = Math.floor(now / 1000 / 30);
    assert.equal(T.matchingTotpStep(hotp(key, step), secret, now), step);
    for (const other of [step - 1, step + 1]) {
      const c = hotp(key, other);
      if (c !== hotp(key, step)) assert.equal(T.matchingTotpStep(c, secret, now), null, `step ${other - step}`);
    }
  }
});
t('malformed codes and secrets are null, not exceptions', () => {
  const secret = b32encode(randomBytes(20));
  for (const c of ['', '12345', '1234567', 'abcdef', '12 456', '１２３４５６']) assert.equal(T.matchingTotpStep(c, secret), null, JSON.stringify(c));
  assert.equal(T.matchingTotpStep('123456', '!!!not base32!!!'), null);
});
t('a new secret is 20 random bytes in base32, and two are never alike', () => {
  const a = T.newTotpSecret(), b = T.newTotpSecret();
  assert.match(a, /^[A-Z2-7]{32}$/); assert.equal(b32decode(a).length, 20); assert.notEqual(a, b);
});
t('the enrolment URI carries issuer, label and secret, and SHA-1 / 6 digits / 30 s', () => {
  const s = T.newTotpSecret(); const u = new URL(T.totpUri('ann@example.com', 'Rem0te', s));
  assert.equal(u.protocol, 'otpauth:'); assert.equal(u.host, 'totp');
  assert.equal(decodeURIComponent(u.pathname), '/Rem0te:ann@example.com');
  assert.equal(u.searchParams.get('secret'), s); assert.equal(u.searchParams.get('issuer'), 'Rem0te');
  for (const [k, v] of [['algorithm', 'SHA1'], ['digits', '6'], ['period', '30']]) { const got = u.searchParams.get(k); assert.ok(got === null || got.toUpperCase() === v, `${k}=${got}`); }
});

console.log(`\n${n} passed, ${failed} failed`);
process.exit(failed ? 1 : 0);
