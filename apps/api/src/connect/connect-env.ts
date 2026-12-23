/**
 * Agit8or Connect host settings (0.271, §274, K1). Read from the process
 * environment (api.env), never from the console: what this installation
 * exposes to the network is an operator's reviewed decision, not a setting a
 * signed-in session can change.
 *
 *   AGIT8OR_CONNECT=on           the whole Connect surface (off: every route 404, nothing drawn)
 *   CONNECT_MASTER_KEY           64 hex; seals every connection's private keys (config/secret-rules.ts)
 *   CONNECT_MASTER_KEY_PREVIOUS  64 hex, optional; the key a sealed record may still name (rewrap)
 *   CONNECT_PUBLIC_BASE          https base peers reach Connect at, e.g. https://rmm.example.com/api/v1/connect
 *   CONNECT_DISPLAY_NAME         shown to the peer's administrator (default "Rem0te")
 *   CONNECT_EGRESS               this server's outbound addresses as peers see them (CIDR list); signed into Quick Connect
 *   CONNECT_SOURCE_ALLOW         installation layer of the inbound source policy (CIDR list). Empty = every source refused.
 *
 * Test seams, read only under NODE_ENV=test (§274): CONNECT_TEST_RESOLVE
 * (JSON {host: [addresses]}) replaces DNS, and CONNECT_TEST_DIAL (JSON
 * {address: "127.0.0.1:port"}) says where the TCP connection for a validated
 * address is really opened, so the synthetic loopback peers of
 * e2e-connect.mjs can stand in for a public peer. Certificate and hostname
 * verification stay on: the test peers present a certificate from a test CA
 * that the connection's private CA names.
 */
import { createHash } from 'node:crypto';
import { checkBase, checkNet, normalizeNet, StaticMasterKeys, type Dialer, type Resolver } from './vendor/agit8or-connect/src/index.ts';

export const CONNECT_PATH_PREFIX = 'connect';

export function connectEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.AGIT8OR_CONNECT === 'on' && !!env.CONNECT_MASTER_KEY && !!env.CONNECT_PUBLIC_BASE;
}

/** The canonical public base (QUICK_CONNECT_SPECIFICATION.md §4.3), or null when unset or not canonical. */
export function publicBase(env: NodeJS.ProcessEnv = process.env): string | null {
  const b = env.CONNECT_PUBLIC_BASE ?? '';
  if (!b) return null;
  try {
    const c = checkBase(b, [443]);
    // The API serves Connect under /api/v1/connect; a base that does not end there would name routes nobody serves.
    return new URL(c).pathname.endsWith('/api/v1/connect') ? c : null;
  } catch { return null; }
}

/** Origin of the public base: the web console is served there, so the callback and review pages are too. */
export function publicOrigin(env: NodeJS.ProcessEnv = process.env): string | null {
  const b = publicBase(env);
  if (!b) return null;
  const u = new URL(b);
  return `${u.protocol}//${u.host}`;
}

export const displayName = (env: NodeJS.ProcessEnv = process.env) => (env.CONNECT_DISPLAY_NAME ?? 'Rem0te').slice(0, 200);

const keyId = (k: Buffer) => createHash('sha256').update(k).digest('hex').slice(0, 16);

/** The master keys (current, and the previous one when set). Throws key_unavailable when the current is missing. */
export function masterKeys(env: NodeJS.ProcessEnv = process.env): StaticMasterKeys {
  const cur = env.CONNECT_MASTER_KEY ?? '';
  const keys: Record<string, Buffer> = {};
  const add = (hex: string) => { const b = Buffer.from(hex, 'hex'); if (b.length === 32) keys[keyId(b)] = b; return b; };
  const current = /^[0-9a-f]{64}$/i.test(cur) ? add(cur) : Buffer.alloc(0);
  const prev = env.CONNECT_MASTER_KEY_PREVIOUS ?? '';
  if (/^[0-9a-f]{64}$/i.test(prev)) add(prev);
  return new StaticMasterKeys(keys, current.length === 32 ? keyId(current) : 'missing');
}

/** Pairing-code pepper: derived from the master key, so a database dump alone does not allow offline guessing. */
export function pairingPepper(env: NodeJS.ProcessEnv = process.env): Buffer {
  const [, key] = masterKeys(env).current();
  return createHash('sha256').update('rem0te agit8or-connect pairing-code pepper v1\n').update(key).digest();
}

function nets(value: string | undefined): string[] {
  const out: string[] = [];
  for (const raw of (value ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
    try { out.push(normalizeNet(raw)); } catch { /* an invalid entry admits nothing */ }
  }
  return [...new Set(out)];
}

/** Installation layer of the inbound source policy (IP_ALLOWLIST_AND_BOOTSTRAP.md §1.2). Empty: every source refused. */
export const sourceAllow = (env: NodeJS.ProcessEnv = process.env) => nets(env.CONNECT_SOURCE_ALLOW);

/** This installation's declared egress, in the canonical form verifiers require (§4.4). Never derived from a browser. */
export function ownEgress(env: NodeJS.ProcessEnv = process.env): string[] {
  const out: string[] = [];
  for (const raw of (env.CONNECT_EGRESS ?? '').split(',').map((s) => s.trim()).filter(Boolean)) {
    try { out.push(checkNet(normalizeNet(raw))); } catch { /* refused entries are not declared */ }
  }
  return [...new Set(out)].slice(0, 8);
}

function testJson(name: string, env: NodeJS.ProcessEnv): Record<string, unknown> | null {
  if (env.NODE_ENV !== 'test' || !env[name]) return null;
  try { const v = JSON.parse(env[name]!); return v && typeof v === 'object' && !Array.isArray(v) ? v : null; } catch { return null; }
}

/** Test seam (NODE_ENV=test only): a fixed resolver. */
export function testResolver(env: NodeJS.ProcessEnv = process.env): Resolver | undefined {
  const map = testJson('CONNECT_TEST_RESOLVE', env);
  if (!map) return undefined;
  return async (host: string) => {
    const v = map[host];
    if (!Array.isArray(v) || !v.length) throw new Error('not found');
    return v.map(String);
  };
}

/** Test seam (NODE_ENV=test only): where a validated address is really dialled. */
export function testDialer(env: NodeJS.ProcessEnv = process.env): Dialer | undefined {
  const map = testJson('CONNECT_TEST_DIAL', env);
  if (!map) return undefined;
  return (ip: string, port: number) => {
    const to = typeof map[ip] === 'string' ? String(map[ip]) : '';
    const m = /^(127\.0\.0\.1):(\d{2,5})$/.exec(to);
    if (!m) return { host: ip, port, expectRemote: ip };
    return { host: m[1], port: Number(m[2]), expectRemote: m[1] };
  };
}
