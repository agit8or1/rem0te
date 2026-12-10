import { timingSafeEqual } from 'node:crypto';

/**
 * The client certificate fingerprint a peer presented, as the mTLS site's
 * proxy forwarded it (0.185, §175; docs/integration-clientst0r.md, "Optional
 * mTLS").
 *
 * Until 0.185 the API took `X-Client-Cert-Sha256` from any request that came
 * through the local Caddy. Caddy passes request headers through unchanged, so
 * on the ordinary (non-mTLS) site a peer — or anyone holding its signing key —
 * could simply send the pinned fingerprint and skip the certificate.
 *
 * Now the header counts only when the request also carries the mTLS site's
 * marker: a secret that only that site's `header_up` adds
 * (`INTEGRATION_MTLS_MARKER`, at least 32 characters), compared in constant
 * time. The shipped Caddyfile strips both headers on every other site. With no
 * marker configured, no fingerprint is ever accepted, so a peer with pins
 * fails closed rather than trusting a header anyone could send.
 *
 * Pure: everything it reads is handed in.
 */
export const CLIENT_CERT_HEADER = 'x-client-cert-sha256';
export const MTLS_MARKER_HEADER = 'x-rem0te-mtls-site';
export const MIN_MARKER_LENGTH = 32;
const LOOPBACK = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1']);

function sameSecret(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && timingSafeEqual(x, y);
}

function one(v: string | string[] | undefined): string | null {
  return typeof v === 'string' ? v : null;
}

/** The 64-hex fingerprint, or null when it is absent, malformed or not from the mTLS site. */
export function forwardedClientCert(
  headers: Record<string, string | string[] | undefined>,
  remoteAddress: string | undefined,
  env: { INTEGRATION_MTLS_MARKER?: string; INTEGRATION_CLIENT_CERT_HEADER?: string },
): string | null {
  if (!LOOPBACK.has(remoteAddress ?? '')) return null;
  const marker = env.INTEGRATION_MTLS_MARKER ?? '';
  if (marker.length < MIN_MARKER_LENGTH) return null;
  const presented = one(headers[MTLS_MARKER_HEADER]);
  if (presented === null || !sameSecret(presented, marker)) return null;
  const name = (env.INTEGRATION_CLIENT_CERT_HEADER ?? CLIENT_CERT_HEADER).toLowerCase();
  const raw = one(headers[name]);
  if (raw === null) return null;
  const fp = raw.toLowerCase().replace(/:/g, '');
  return /^[0-9a-f]{64}$/.test(fp) ? fp : null;
}
