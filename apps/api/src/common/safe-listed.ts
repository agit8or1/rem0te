/**
 * Local AI endpoints (0.263, §266): the one way this server sends anything to
 * a private or loopback address a person typed, and only for a self-hosted
 * model (Ollama, vLLM, LM Studio) a Platform Admin put on the list under
 * Administration → AI.
 *
 * Everything else that a person types (a custom AI base URL, a PSA webhook,
 * a security webhook) still goes through safe-https.ts: https on a public DNS
 * name, every address public. This file does not loosen that; it is a second,
 * narrower door with its own rules:
 *
 *   on listing  the entry is an exact scheme (http or https), host and port.
 *               A host that is an IP address lists itself; a host that is a
 *               name lists the 1–8 addresses it may resolve to. Every address
 *               must be loopback (127/8, ::1) or private (RFC 1918, 100.64/10,
 *               fc00::/7). Never, listed or not: cloud metadata addresses
 *               (169.254.169.254, fd00:ec2::/32, 100.100.100.200, …) and
 *               names (metadata.google.internal, …), link-local, unspecified
 *               (0.0.0.0, ::), multicast, reserved and public addresses (a
 *               public model is reached by https through safe-https).
 *   on save     a base URL is accepted as local only when its scheme, host and
 *               port equal a listed entry's (matchListed). Not listed: the
 *               public rule applies, exactly as before 0.263.
 *   on send     the entry is read again from the database (removing it stops
 *               the next call), the URL must still match it, the name is
 *               resolved and EVERY address returned must be one the entry
 *               lists and still pass the rule above; the connection is then
 *               made to that checked address (the name kept for the Host
 *               header and, for https, SNI and certificate verification) —
 *               what is checked is what is connected to, so DNS rebinding
 *               gets nothing. Redirects refused, a bounded timeout, a size
 *               cap, no pooling.
 *
 * Pure checks first (unit-tested in scripts/unit-local-ai.mjs), the request
 * last. Only ai/ imports this file, and only ai/client.ts sends through
 * safeListedPost (§266).
 */
import { lookup } from 'dns/promises';
import * as http from 'http';
import * as https from 'https';
import { isIP } from 'net';
import { classifyAddress, isHostName, v6groups } from '../email/smtp-host';
import { OutboundError, type SafeResponse } from './safe-https';
import { CONTROLS_ALL } from './text';

/** A listed entry, as stored. `addresses` are canonical (canonicalIp). */
export interface ListedEndpoint { id?: string; scheme: 'http' | 'https'; host: string; port: number; addresses: string[]; label?: string }

export const MAX_LISTED_ADDRESSES = 8;

/**
 * Cloud instance-metadata services, refused whatever the list says. Most sit
 * in 169.254/16 (link-local, refused anyway); these are named so that the
 * ones that do not are refused too.
 */
export const METADATA_V4 = new Set([
  '169.254.169.254', // AWS, Azure, GCP, OpenStack, DigitalOcean, Oracle (v2)
  '169.254.169.253', // AWS DNS
  '169.254.169.123', // AWS time
  '169.254.170.2', // AWS ECS task metadata
  '100.100.100.200', // Alibaba Cloud (inside 100.64/10, which is otherwise private)
  '192.0.0.192', // Oracle Cloud (v1)
]);
/** AWS's IPv6 metadata prefix, fd00:ec2::/32 (inside fc00::/7, which is otherwise private). */
const isMetadataV6 = (g: number[]) => g[0] === 0xfd00 && g[1] === 0x0ec2;
export const METADATA_NAMES = /^(metadata|metadata\.google\.internal|metadata\.goog|metadata\.azure\.com|metadata\.packet\.net|metadata\.platformequinix\.com|instance-data|instance-data\.ec2\.internal|metadata\.tencentyun\.com|metadata\.oraclecloud\.com)$/;

/** The one spelling of an IP address used for comparison and storage, or null. */
export function canonicalIp(raw: string): string | null {
  const ip = String(raw ?? '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  const fam = isIP(ip);
  if (fam === 4) return ip.split('.').every((x) => /^(0|[1-9]\d{0,2})$/.test(x)) ? ip : null;
  if (fam !== 6 || ip.includes('%')) return null; // a zone id belongs only to link-local
  try { return new URL(`http://[${ip}]/`).hostname.replace(/^\[|\]$/g, ''); } catch { return null; }
}

/** Is this an instance-metadata address, in any spelling (IPv4-mapped included)? */
export function isMetadataAddress(raw: string): boolean {
  const ip = canonicalIp(raw);
  if (!ip) return false;
  if (isIP(ip) === 4) return METADATA_V4.has(ip);
  const g = v6groups(ip);
  if (!g) return false;
  if (isMetadataV6(g)) return true;
  // ::ffff:a.b.c.d, ::ffff:0:a.b.c.d and ::a.b.c.d carry an IPv4 address.
  const zero = (n: number) => g.slice(0, n).every((x) => x === 0);
  const mapped = zero(5) && g[5] === 0xffff, siit = zero(4) && g[4] === 0xffff && g[5] === 0, compat = zero(6);
  if (mapped || siit || compat) {
    return METADATA_V4.has(`${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`);
  }
  return false;
}

export type LocalAddressCheck = { ok: true; address: string; kind: 'loopback' | 'private' } | { ok: false; reason: string };

/** May this address be listed, and connected to? Loopback or private, and never metadata. */
export function checkLocalAddress(raw: string): LocalAddressCheck {
  const ip = canonicalIp(raw);
  if (!ip) return { ok: false, reason: `"${String(raw).slice(0, 64)}" is not an IP address.` };
  if (isMetadataAddress(ip)) return { ok: false, reason: `${ip} is a cloud metadata address and can never be an AI endpoint.` };
  const c = classifyAddress(ip);
  if (c === 'loopback' || c === 'private') return { ok: true, address: ip, kind: c };
  if (c === 'public') return { ok: false, reason: `${ip} is a public address. A model on the internet is reached by https on its DNS name, not by listing it here.` };
  return { ok: false, reason: `${ip} is link-local, unspecified, multicast or reserved and can never be an AI endpoint.` };
}

export type ParsedOrigin = { scheme: 'http' | 'https'; host: string; port: number; literal: boolean; url: URL };

/** Scheme, host and port of a URL, with the host normalised. No credentials, query or fragment. */
export function parseOrigin(raw: unknown, what = 'The address'): { ok: true; o: ParsedOrigin } | { ok: false; reason: string } {
  if (typeof raw !== 'string' || !raw.trim() || raw.length > 2048) return { ok: false, reason: `${what} is required.` };
  let u: URL;
  try { u = new URL(raw.trim()); } catch { return { ok: false, reason: `${what} is not a valid URL.` }; }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return { ok: false, reason: `${what} must start with http:// or https://.` };
  if (u.username || u.password) return { ok: false, reason: `${what} must not carry a user name or password.` };
  if (u.hash || u.search) return { ok: false, reason: `${what} must not have a query string or #fragment.` };
  const bare = u.hostname.replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  const ip = isIP(bare) ? canonicalIp(bare) : null;
  if (isIP(bare) && !ip) return { ok: false, reason: `${what} has an address this server does not accept.` };
  const host = ip ?? bare;
  if (!ip && !isHostName(host)) return { ok: false, reason: `${what} has an invalid host name.` };
  const scheme = u.protocol === 'https:' ? 'https' : 'http';
  const port = u.port ? Number(u.port) : scheme === 'https' ? 443 : 80;
  return { ok: true, o: { scheme, host, port, literal: !!ip, url: u } };
}

export type ListingCheck = { ok: true; entry: ListedEndpoint } | { ok: false; reason: string };

/**
 * Check what a Platform Admin asked to list. `url` is scheme://host:port
 * (nothing after the port but an optional "/"); `addresses` is required for a
 * name and must be absent or the address itself for an IP literal.
 */
export function checkListing(raw: { url?: unknown; addresses?: unknown; label?: unknown }): ListingCheck {
  const p = parseOrigin(raw.url, 'The endpoint');
  if (!p.ok) return p;
  const { scheme, host, port, literal, url } = p.o;
  if (url.pathname !== '/' && url.pathname !== '') return { ok: false, reason: 'List the endpoint as scheme://host:port only; the path belongs in the provider\'s base URL.' };
  const label = typeof raw.label === 'string' ? raw.label.replace(CONTROLS_ALL, '').trim() : '';
  if (!label || label.length > 80) return { ok: false, reason: 'Give the endpoint a name of 1 to 80 characters.' };
  const given = raw.addresses === undefined || raw.addresses === null ? [] : raw.addresses;
  if (!Array.isArray(given) || given.some((a) => typeof a !== 'string')) return { ok: false, reason: 'Addresses must be a list of IP addresses.' };
  let addresses: string[];
  if (literal) {
    const c = checkLocalAddress(host);
    if (!c.ok) return c;
    if (given.length && !(given.length === 1 && canonicalIp(given[0] as string) === host)) return { ok: false, reason: 'An endpoint given by IP address lists only that address.' };
    addresses = [host];
  } else {
    if (METADATA_NAMES.test(host)) return { ok: false, reason: `${host} is a cloud metadata name and can never be an AI endpoint.` };
    if (!given.length) return { ok: false, reason: `List the addresses ${host} may resolve to: it is checked against them on every call.` };
    if (given.length > MAX_LISTED_ADDRESSES) return { ok: false, reason: `At most ${MAX_LISTED_ADDRESSES} addresses.` };
    const out = new Set<string>();
    for (const a of given as string[]) {
      const c = checkLocalAddress(a);
      if (!c.ok) return c;
      out.add(c.address);
    }
    addresses = [...out];
  }
  return { ok: true, entry: { scheme, host, port, addresses, label } };
}

/** The listed entry a URL belongs to: same scheme, host and port. */
export function matchListed<T extends ListedEndpoint>(rawUrl: unknown, entries: T[]): T | null {
  const p = parseOrigin(rawUrl);
  if (!p.ok) return null;
  return entries.find((e) => e.scheme === p.o.scheme && e.host === p.o.host && e.port === p.o.port) ?? null;
}

/** The origin string of an entry, for display and audit. */
export function entryOrigin(e: { scheme: string; host: string; port: number }): string {
  return `${e.scheme}://${isIP(e.host) === 6 ? `[${e.host}]` : e.host}:${e.port}`;
}

/**
 * Judge what a listed name resolved to, at send time: every address must be
 * one the entry lists and still pass checkLocalAddress. The first is
 * connected to.
 */
export function checkListedResolved(resolved: string[], entry: Pick<ListedEndpoint, 'addresses'>): { ok: true; address: string } | { ok: false; reason: string } {
  if (!resolved.length) return { ok: false, reason: 'The endpoint did not resolve.' };
  const listed = new Set(entry.addresses.map((a) => canonicalIp(a)).filter((a): a is string => !!a));
  let first: string | null = null;
  for (const a of resolved) {
    const c = checkLocalAddress(a);
    if (!c.ok) return { ok: false, reason: c.reason };
    if (!listed.has(c.address)) return { ok: false, reason: `The endpoint resolved to ${c.address}, which is not one of its listed addresses.` };
    first ??= c.address;
  }
  return { ok: true, address: first! };
}

/**
 * POST to a listed endpoint under the rules above. Throws OutboundError with
 * a short code (never the server's text) for anything but an answer.
 */
export async function safeListedPost(rawUrl: string, headers: Record<string, string>, body: string, entry: ListedEndpoint, opts: { timeoutMs: number; maxBytes: number }): Promise<SafeResponse> {
  const p = parseOrigin(rawUrl);
  if (!p.ok || p.o.scheme !== entry.scheme || p.o.host !== entry.host || p.o.port !== entry.port) throw new OutboundError('URL_REFUSED', 'The address is not the listed endpoint.');
  const { url: u, host: name, literal, port } = p.o;
  let addrs: string[];
  if (literal) addrs = [name];
  else {
    try { addrs = (await lookup(name, { all: true, verbatim: true })).map((x) => x.address); }
    catch { throw new OutboundError('UNRESOLVED', 'The host did not resolve.'); }
  }
  const r = checkListedResolved(addrs, entry);
  if (!r.ok) throw new OutboundError('ADDRESS_REFUSED', r.reason);
  const address = r.address;
  const payload = Buffer.from(body, 'utf8');
  const common = {
    host: address, port, path: `${u.pathname}${u.search}`, method: 'POST',
    headers: { ...headers, host: u.host, 'content-length': payload.length } as Record<string, string | number>,
    agent: false as const, timeout: opts.timeoutMs,
  };
  return new Promise<SafeResponse>((resolve, reject) => {
    let settled = false;
    const done = (fn: () => void) => { if (!settled) { settled = true; clearTimeout(timer); fn(); } };
    const onRes = (res: http.IncomingMessage) => {
      const status = res.statusCode ?? 0;
      if (status >= 300 && status < 400) { res.destroy(); return done(() => reject(new OutboundError('REDIRECT_REFUSED', `The server answered ${status}; redirects are not followed.`))); }
      if (Number(res.headers['content-length'] ?? '0') > opts.maxBytes) { res.destroy(); return done(() => reject(new OutboundError('RESPONSE_TOO_LARGE', 'The response was too large.'))); }
      const chunks: Buffer[] = []; let total = 0;
      res.on('data', (c: Buffer) => {
        total += c.length;
        if (total > opts.maxBytes) { res.destroy(); done(() => reject(new OutboundError('RESPONSE_TOO_LARGE', 'The response was too large.'))); return; }
        chunks.push(c);
      });
      res.on('end', () => done(() => resolve({ status, body: Buffer.concat(chunks), contentType: String(res.headers['content-type'] ?? '') })));
      res.on('error', () => done(() => reject(new OutboundError('NETWORK', 'The connection failed.'))));
    };
    const req = entry.scheme === 'http'
      ? http.request(common, onRes)
      : https.request({ ...common, ...(literal ? {} : { servername: name }), rejectUnauthorized: true, minVersion: 'TLSv1.2' }, onRes);
    const timer = setTimeout(() => { req.destroy(); done(() => reject(new OutboundError('TIMEOUT', 'The server did not answer in time.'))); }, opts.timeoutMs);
    req.on('timeout', () => { req.destroy(); done(() => reject(new OutboundError('TIMEOUT', 'The server did not answer in time.'))); });
    req.on('error', (e: NodeJS.ErrnoException) => done(() => reject(new OutboundError(/CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY/i.test(e.code ?? '') ? 'TLS_FAILED' : 'NETWORK', 'The connection failed.'))));
    req.end(payload);
  });
}
