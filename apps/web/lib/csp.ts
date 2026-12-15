/**
 * The console's Content-Security-Policy (0.192.1, sec.csp-nonce). Pure: no
 * import, no clock, no environment.
 *
 * Until 0.192.1 the policy was a static header in next.config.js with
 * 'unsafe-inline' on script-src, because the App Router inlines its hydration
 * payload. Now proxy.ts makes a fresh nonce for every request and sends this
 * policy with it, on the request (Next reads it there and puts the nonce on
 * every script it renders) and on the response. No inline script runs without
 * that request's nonce, and 'strict-dynamic' lets only scripts those load run.
 *
 * Kept, with their reasons:
 * - style-src 'unsafe-inline': React's style attributes and the toaster's
 *   injected styles are inline styles. A style cannot run code.
 * - img-src is this server, data: (QR codes) and blob: (previews) only, from
 *   0.199 (sec.csp-image-origins, §193): the portal logo is an upload, never
 *   a link to another site, so no image origin beyond 'self' is needed.
 * - connect-src https://api.github.com: the one client-side release lookup on
 *   /download.
 */
export const NONCE_RE = /^[A-Za-z0-9+/]{22,}={0,2}$/;

export function consoleCsp(nonce: string): string {
  if (!NONCE_RE.test(nonce)) throw new Error('bad nonce');
  return [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    "connect-src 'self' https://api.github.com",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
  ].join('; ');
}

/** 16 random bytes, base64: a fresh nonce for one request. */
export function newNonce(): string {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  let s = '';
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}
