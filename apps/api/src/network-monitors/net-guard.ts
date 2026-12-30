/**
 * 0.270 (§273, mon.snmp-network): where a network monitor may point.
 *
 * Pure: no database, no clock, no network. The service resolves a name and
 * hands the addresses here; nothing is connected to until this says so.
 *
 * A server-side probe is the shape of an SSRF — the server connects where a
 * customer's administrator said — so the rule is the outbound rule of
 * common/safe-https.ts and email/smtp-host.ts, made stricter for loopback and
 * private ranges, and looser only where a Platform Admin said so:
 *
 *   always refused   link-local (169.254.0.0/16 — every cloud metadata
 *                    address — and fe80::/10), unspecified, multicast,
 *                    broadcast, reserved, documentation and benchmarking
 *                    ranges, NAT64, 6to4, Teredo, site-local and discard
 *                    (classifyAddress 'blocked'). No allowlist reaches them;
 *   public           allowed;
 *   loopback, private (RFC 1918, 100.64.0.0/10, fc00::/7, 127.0.0.0/8, ::1)
 *                    refused unless the address is inside a range on the
 *                    Platform Admin's allowlist (NetworkProbeSettings). The
 *                    allowlist itself takes only loopback and private ranges.
 *
 * Every address a name resolves to must pass, and the probe connects to the
 * address that was checked (never the name again), so DNS rebinding gets
 * nothing. An agent probe runs on the customer's own network, which is what
 * it is for: it is held only to the catalog's host rule (tcp_port) and to
 * the always-refused list for an IP literal; its names resolve on the device.
 */
import { isIP } from 'net';
import { classifyAddress, isHostName, type AddressClass } from '../email/smtp-host';

/** Most ranges on the server allowlist. */
export const ALLOW_MAX = 32;

/** Names that are a cloud's instance metadata service whatever they resolve to. */
const METADATA_NAMES = new Set(['metadata', 'metadata.google.internal', 'metadata.goog', 'instance-data', 'instance-data.ec2.internal', 'metadata.azure.internal']);

export type Target = { host: string; literal: AddressClass | null };
export type TargetCheck = { ok: true; target: Target } | { ok: false; reason: string };

/**
 * A monitor's host as typed: a DNS name or an IP literal, lower-cased, no
 * brackets, no trailing dot, no port, no scheme. A blocked literal (and a
 * metadata name) is refused here, at save, for both probe sources.
 */
export function checkTargetHost(raw: unknown): TargetCheck {
  if (typeof raw !== 'string') return { ok: false, reason: 'The host is required.' };
  const h = raw.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!h || h.length > 253) return { ok: false, reason: 'The host is required (at most 253 characters).' };
  if (/[\s/@?#]/.test(h)) return { ok: false, reason: 'Give the host alone: no scheme, path, port or user name.' };
  const fam = isIP(h);
  if (fam) {
    if (h.includes('%')) return { ok: false, reason: 'An IPv6 zone index is not allowed.' };
    const c = classifyAddress(h);
    if (c === 'blocked') return { ok: false, reason: blockedReason(h) };
    return { ok: true, target: { host: h, literal: c } };
  }
  if (!isHostName(h)) return { ok: false, reason: 'The host is not a valid host name or IP address.' };
  if (METADATA_NAMES.has(h)) return { ok: false, reason: 'A cloud instance metadata service is never a monitor target.' };
  return { ok: true, target: { host: h, literal: null } };
}

function blockedReason(ip: string): string {
  return /^169\.254\./.test(ip) || /^fe[89ab]/i.test(ip)
    ? 'Link-local addresses (including every cloud metadata address) are never a monitor target.'
    : 'That address can never be a monitor target (unspecified, multicast, broadcast, reserved, documentation or a tunnel range).';
}

// ── CIDR ranges ───────────────────────────────────────────────────────────────

export interface Cidr { text: string; family: 4 | 6; base: bigint; bits: number }

function toBig(ip: string): { family: 4 | 6; v: bigint } | null {
  const fam = isIP(ip);
  if (fam === 4) {
    const p = ip.split('.').map(Number);
    if (p.length !== 4 || p.some((x) => !Number.isInteger(x) || x < 0 || x > 255)) return null;
    return { family: 4, v: BigInt(((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3]) };
  }
  if (fam === 6) {
    let s = ip.toLowerCase();
    let tail: number[] = [];
    const last = s.lastIndexOf(':');
    if (s.slice(last + 1).includes('.')) {
      const q = toBig(s.slice(last + 1));
      if (!q) return null;
      const n = Number(q.v);
      tail = [(n >>> 16) & 0xffff, n & 0xffff];
      s = s.slice(0, last + 1);
      if (!s.endsWith('::')) s = s.slice(0, -1);
    }
    const halves = s.split('::');
    if (halves.length > 2) return null;
    const parse = (x: string) => (x ? x.split(':').map((g) => (/^[0-9a-f]{1,4}$/.test(g) ? parseInt(g, 16) : NaN)) : []);
    const head = parse(halves[0]);
    const rest = halves.length === 2 ? parse(halves[1]) : [];
    const want = 8 - tail.length;
    const groups = halves.length === 2 ? [...head, ...Array(Math.max(0, want - head.length - rest.length)).fill(0), ...rest, ...tail] : [...head, ...tail];
    if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g))) return null;
    return { family: 6, v: groups.reduce((a, g) => (a << 16n) | BigInt(g), 0n) };
  }
  return null;
}

/** Parse "a.b.c.d/n" or "x::/n" (a bare address is /32 or /128). The base is masked to its prefix. */
export function parseCidr(raw: unknown): Cidr | null {
  if (typeof raw !== 'string' || raw.length > 64) return null;
  const s = raw.trim().toLowerCase();
  const [addr, len, extra] = s.split('/');
  if (extra !== undefined || !addr) return null;
  const b = toBig(addr);
  if (!b) return null;
  const max = b.family === 4 ? 32 : 128;
  const bits = len === undefined ? max : /^\d{1,3}$/.test(len) ? Number(len) : NaN;
  if (!Number.isInteger(bits) || bits < 0 || bits > max) return null;
  const mask = bits === 0 ? 0n : ((1n << BigInt(bits)) - 1n) << BigInt(max - bits);
  const c: Cidr = { text: '', family: b.family, base: b.v & mask, bits };
  c.text = `${firstOf(c)}/${bits}`;
  return c;
}

export function cidrContains(c: Cidr, ip: string): boolean {
  const b = toBig(ip.replace(/^\[|\]$/g, ''));
  if (!b) return false;
  // An IPv4-mapped IPv6 address is judged as its IPv4 address.
  let fam = b.family, v = b.v;
  if (fam === 6 && v >> 32n === 0xffffn) { fam = 4; v &= 0xffffffffn; }
  if (fam !== c.family) return false;
  const max = c.family === 4 ? 32 : 128;
  const mask = c.bits === 0 ? 0n : ((1n << BigInt(c.bits)) - 1n) << BigInt(max - c.bits);
  return (v & mask) === c.base;
}

function lastOf(c: Cidr): string {
  const max = c.family === 4 ? 32 : 128;
  const last = c.base | ((1n << BigInt(max - c.bits)) - 1n);
  if (c.family === 4) return [24n, 16n, 8n, 0n].map((s) => String((last >> s) & 255n)).join('.');
  return Array.from({ length: 8 }, (_, i) => ((last >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(':');
}
function firstOf(c: Cidr): string {
  if (c.family === 4) return [24n, 16n, 8n, 0n].map((s) => String((c.base >> s) & 255n)).join('.');
  return Array.from({ length: 8 }, (_, i) => ((c.base >> BigInt(112 - 16 * i)) & 0xffffn).toString(16)).join(':');
}

export type AllowlistCheck = { ok: true; cidrs: string[] } | { ok: false; reason: string };

/**
 * The server allowlist as a Platform Admin typed it. Only loopback and
 * private ranges, each wholly inside one such range (its first and last
 * address both loopback or both private, and the range no wider than the
 * private block it sits in), at most ALLOW_MAX, normalised and de-duplicated.
 * A public range is refused (public addresses need no allowlist), and so is
 * anything touching a blocked range.
 */
export function checkAllowlist(raw: unknown): AllowlistCheck {
  if (!Array.isArray(raw)) return { ok: false, reason: 'The allowlist is a list of ranges.' };
  if (raw.length > ALLOW_MAX) return { ok: false, reason: `At most ${ALLOW_MAX} ranges.` };
  const out: string[] = [];
  for (const r of raw) {
    const c = parseCidr(r);
    if (!c) return { ok: false, reason: `Not a range: ${String(r).slice(0, 64)}. Write it as 10.20.0.0/16 or fd00::/8.` };
    const minBits = c.family === 4 ? 8 : 7;
    if (c.bits < minBits) return { ok: false, reason: `${c.text} is wider than any private range.` };
    const a = classifyAddress(firstOf(c)), z = classifyAddress(lastOf(c));
    if (a !== z || (a !== 'private' && a !== 'loopback')) {
      return { ok: false, reason: `${c.text} is not wholly a private or loopback range. Public addresses need no allowlist; link-local, metadata, multicast and reserved ranges can never be allowed.` };
    }
    // 100.64.0.0/10 and 172.16.0.0/12 are narrower than /8: their first and last must agree, which the check above already requires.
    if (!out.includes(c.text)) out.push(c.text);
  }
  return { ok: true, cidrs: out };
}

export type AddressVerdict = { ok: true; address: string; cls: AddressClass } | { ok: false; code: 'blocked' | 'not_allowlisted' | 'unresolved'; reason: string };

/**
 * Judge what a server-side probe's host resolved to. Every address must be
 * allowed; the first is the one connected to.
 */
export function judgeAddresses(addresses: readonly string[], allow: readonly string[]): AddressVerdict {
  if (!addresses.length) return { ok: false, code: 'unresolved', reason: 'The host did not resolve.' };
  const cidrs = allow.map(parseCidr).filter((c): c is Cidr => !!c);
  for (const a of addresses) {
    const c = classifyAddress(a);
    if (c === 'blocked') return { ok: false, code: 'blocked', reason: `The host resolved to an address that is never probed (${c}).` };
    if (c === 'public') continue;
    if (!cidrs.some((r) => cidrContains(r, a))) {
      return { ok: false, code: 'not_allowlisted', reason: `The host resolved to a ${c} address, which the server probes only inside a range a Platform Admin allowed. Probe it from an agent on that network instead.` };
    }
  }
  return { ok: true, address: addresses[0], cls: classifyAddress(addresses[0]) };
}
