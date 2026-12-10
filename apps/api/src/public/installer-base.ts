/**
 * The API base a downloaded installer names (0.185, §175; PublicController
 * installerApiBase).
 *
 * Before 0.185 both checks were prefixes. The configured address passed when
 * it merely began `https://<host-ish characters>`, so anything after the host
 * (a quote, a space, a second URL) went into the installer; and a request's
 * Host header was judged only up to its first `:`, so `good.example:@evil`
 * passed as `good.example` and was used whole. Now each is matched whole:
 * a scheme, a host name, an optional port and (for the configured address
 * only) an optional plain path.
 *
 * Pure: everything is handed in.
 */
const HOST = '[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?';
const PORT = '(?::[0-9]{1,5})?';
export const CONFIGURED_BASE_RE = new RegExp(`^https://${HOST}${PORT}(?:/[A-Za-z0-9._~/-]*)?$`);
export const CONFIGURED_BASE_DEV_RE = new RegExp(`^https?://${HOST}${PORT}(?:/[A-Za-z0-9._~/-]*)?$`);
export const REQUEST_HOST_RE = new RegExp(`^${HOST}${PORT}$`);

function first(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

export function installerBase(
  configured: string | null | undefined,
  headers: { host?: string; 'x-forwarded-host'?: string | string[]; 'x-forwarded-proto'?: string | string[] },
  production: boolean,
): string | null {
  const re = production ? CONFIGURED_BASE_RE : CONFIGURED_BASE_DEV_RE;
  if (configured && re.test(configured)) return configured;
  const fwdProto = first(headers['x-forwarded-proto']);
  const proto = production ? 'https' : fwdProto === 'http' ? 'http' : 'https';
  const host = first(headers['x-forwarded-host']) ?? headers.host ?? 'localhost';
  if (typeof host !== 'string' || !REQUEST_HOST_RE.test(host)) return null;
  return `${proto}://${host}`;
}
