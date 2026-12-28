import { PROTOCOL_ID } from './vendor/agit8or-connect/src/index.ts';
import { timeScale } from './connect-sync-policy';

/**
 * 0.314 (§322, connect.scheduled-health-rotation): the scheduled connection
 * health check (CONNECTION_HEALTH.md §4), pure parts. Every active
 * connection's peer is asked GET {health} once a period (60 s by default)
 * through ConnectService.request, the one outbound choke point (the kill
 * switch, the pinned destination, no redirects, the transport's 5 s connect
 * and 15 s total bounds and its response cap).
 *
 * The verdict only ever describes reachability. It never activates, resumes,
 * releases, unblocks or re-grants anything: a passing check can move health
 * from offline back to connected and nothing else; a security failure blocks
 * the connection exactly as a delivery or the connection test does.
 */

/** api.env CONNECT_HEALTH_CHECK_SECONDS: 60 by default, bounded 30–3600 (out of range takes the default); test clocks ÷10. */
export function healthCheckSeconds(env: NodeJS.ProcessEnv = process.env): number {
  const n = Number(env.CONNECT_HEALTH_CHECK_SECONDS);
  const s = Number.isFinite(n) && n >= 30 && n <= 3600 ? Math.floor(n) : 60;
  return Math.max(1, s * timeScale(env));
}

/** The health answer is small: anything larger is not a health answer. */
export const HEALTH_MAX_BYTES = 4096;
/** Clock skew beyond this is reported (degraded), never acted on. */
export const HEALTH_MAX_SKEW_SECONDS = 300;
/** How many checks run at once in one process (the rest wait for the next pass). */
export const HEALTH_CONCURRENCY = 8;

export type HealthResult = 'passed' | 'degraded' | 'offline' | 'blocked';
export interface HealthVerdict { result: HealthResult; code: string | null }

/** Codes the check itself writes into the connection's lastErrorCode; only these does a later pass clear. */
export const HEALTH_CODES = new Set(['health_unreachable', 'health_http', 'health_malformed', 'health_not_ok', 'health_protocol', 'health_not_published', 'clock_skew']);

/**
 * The verdict on one answer. `res` is null when the peer was not reached
 * (`error` is the transport's code). A wrong installation id is
 * identity_changed, a security code: the caller blocks, as the discovery
 * re-read does.
 */
export function healthVerdict(
  res: { status: number; body: Buffer } | null,
  error: string | null,
  expected: { installationId: string | null; nowSeconds: number },
  securityCodes: ReadonlySet<string>,
): HealthVerdict {
  if (!res && error === 'health_not_published') return { result: 'degraded', code: error };
  if (!res) {
    const code = error && /^[a-z_]{1,64}$/.test(error) ? error : 'health_unreachable';
    if (securityCodes.has(code)) return { result: 'blocked', code };
    return { result: 'offline', code: code === 'transport_error' ? 'health_unreachable' : code };
  }
  if (res.status !== 200) return { result: 'degraded', code: 'health_http' };
  if (res.body.length > HEALTH_MAX_BYTES) return { result: 'degraded', code: 'health_malformed' };
  let b: unknown;
  try { b = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(res.body)); } catch { return { result: 'degraded', code: 'health_malformed' }; }
  if (!b || typeof b !== 'object' || Array.isArray(b)) return { result: 'degraded', code: 'health_malformed' };
  const o = b as Record<string, unknown>;
  if (typeof o.installation_id !== 'string' || typeof o.protocol !== 'string' || typeof o.status !== 'string' || typeof o.time !== 'number') return { result: 'degraded', code: 'health_malformed' };
  if (!expected.installationId || o.installation_id !== expected.installationId) return { result: 'blocked', code: 'identity_changed' };
  if (o.protocol !== PROTOCOL_ID && !/^agit8or-connect\/1\.\d{1,3}$/.test(o.protocol)) return { result: 'degraded', code: 'health_protocol' };
  if (o.status !== 'ok') return { result: 'degraded', code: 'health_not_ok' };
  if (Math.abs(o.time - expected.nowSeconds) > HEALTH_MAX_SKEW_SECONDS) return { result: 'degraded', code: 'clock_skew' };
  return { result: 'passed', code: null };
}

/**
 * The connection's health after a verdict, or null to leave it alone. Never
 * a state: the caller writes this only where the connection is still active.
 * A pass clears only what the check (or an unreached delivery) set: offline,
 * or degraded under one of the check's own codes. A degraded set by a failed
 * connection test stays until a test passes.
 */
export function healthAfter(v: HealthVerdict, current: { health: string | null; lastErrorCode: string | null }): 'connected' | 'degraded' | 'offline' | null {
  if (v.result === 'blocked') return null;
  if (v.result === 'offline') return current.health === 'offline' ? null : 'offline';
  // Degraded already: keep a failed test's own code (only a passing test clears it) and do not rewrite our own.
  if (v.result === 'degraded') return current.health === 'degraded' && (current.lastErrorCode === v.code || !HEALTH_CODES.has(current.lastErrorCode ?? '')) ? null : 'degraded';
  if (current.health === 'offline') return 'connected';
  if (current.health === 'degraded' && current.lastErrorCode && HEALTH_CODES.has(current.lastErrorCode)) return 'connected';
  return null;
}
