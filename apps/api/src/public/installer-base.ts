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
// 0.195: a small parser in place of three patterns that were assembled from
// HOST and PORT strings (which every scanner reads as a regex built from
// input; written out, the host part's nested quantifier is what
// detect-unsafe-regex refuses). It accepts exactly what they accepted:
//   host  [A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?
//   port  (?::[0-9]{1,5})?
//   path  (?:/[A-Za-z0-9._~/-]*)?   (configured address only)
// unit-text-match.mjs compares the two over intended and malformed input.
const HOST_CHARS = /^[A-Za-z0-9.-]+$/;
const ALNUM = /^[A-Za-z0-9]$/;
const PORT_DIGITS = /^[0-9]{1,5}$/;
const PATH_CHARS = /^[A-Za-z0-9._~/-]*$/;

/** A host name with an optional port: what a request's Host header may name. */
export function isHostPort(s: string): boolean {
  const colon = s.indexOf(':');
  const host = colon === -1 ? s : s.slice(0, colon);
  if (colon !== -1 && !PORT_DIGITS.test(s.slice(colon + 1))) return false;
  return host.length >= 1 && host.length <= 253 && HOST_CHARS.test(host) && ALNUM.test(host[0]) && ALNUM.test(host[host.length - 1]);
}

/** The configured API address: https (or, outside production, http), a host, an optional port and an optional plain path, whole. */
export function isConfiguredBase(s: string, production: boolean): boolean {
  const scheme = s.startsWith('https://') ? 'https://' : !production && s.startsWith('http://') ? 'http://' : null;
  if (!scheme) return false;
  const rest = s.slice(scheme.length);
  const slash = rest.indexOf('/');
  const authority = slash === -1 ? rest : rest.slice(0, slash);
  return isHostPort(authority) && (slash === -1 || PATH_CHARS.test(rest.slice(slash)));
}

function first(v: string | string[] | undefined): string | undefined {
  return Array.isArray(v) ? v[0] : v;
}

export function installerBase(
  configured: string | null | undefined,
  headers: { host?: string; 'x-forwarded-host'?: string | string[]; 'x-forwarded-proto'?: string | string[] },
  production: boolean,
): string | null {
  if (configured && isConfiguredBase(configured, production)) return configured;
  const fwdProto = first(headers['x-forwarded-proto']);
  const proto = production ? 'https' : fwdProto === 'http' ? 'http' : 'https';
  const host = first(headers['x-forwarded-host']) ?? headers.host ?? 'localhost';
  if (typeof host !== 'string' || !isHostPort(host)) return null;
  return `${proto}://${host}`;
}
