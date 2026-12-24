/**
 * 0.270 (§273, mon.snmp-network): basic network monitoring — the pure half.
 *
 * The owner's decision of 2026-12-22: "Network monitoring: basic —
 * ping/TCP/HTTP plus SNMP v2c/v3 probed from an agent or the server, feeding
 * the existing alerts; m0nitor stays the full product." So this is a short,
 * closed list of checks per customer, and its failures are ordinary
 * MonitorAlert rows (kind NETWORK_MONITOR, no computer): the same alert list,
 * maintenance windows, notification levels and escalation as every other
 * monitor. There is no parallel alerting here.
 *
 * Everything in this file is a function of its arguments, so
 * unit-network-monitors.mjs can test every decision.
 */
import { z } from 'zod';
import { checkTargetHost } from './net-guard';
import { isOid } from './snmp';
import { isHostName as isCatalogHostName } from '../diagnostics-catalog/catalog';
import type { ProbeResult, ProbeStatus, SnmpCheck } from './probes';

export const KINDS = ['PING', 'TCP', 'HTTP', 'SNMP'] as const;
export type Kind = (typeof KINDS)[number];
export const SOURCES = ['SERVER', 'AGENT'] as const;
export type Source = (typeof SOURCES)[number];

/** The alert kind every network monitor raises under: not a MonitorKind (no monitor rule names it), like SITE_OUTAGE. */
export const ALERT_KIND = 'NETWORK_MONITOR';
/** A monitor's alert key (MonitorAlert.dedupKey) and rule key (what a maintenance window may name). */
export const dedupKeyOf = (id: string) => `net:${id}`;
export const ruleKeyOf = (id: string) => `net.${id.toLowerCase()}`;

export const LIMITS = {
  /** Monitors per customer. */
  perCustomer: 50,
  /** Agent-probed monitors per customer, and per computer. */
  agentPerCustomer: 20,
  agentPerEndpoint: 5,
  /** Seconds between checks: the server may check every minute; an agent check rides the heartbeat, at most every five. */
  serverIntervalMin: 60,
  agentIntervalMin: 300,
  intervalMax: 3600,
  timeoutMin: 500,
  timeoutMax: 10_000,
  /** SNMP OIDs per monitor. */
  oids: 8,
  /** Server probes started per sweep tick, and at once. */
  perTick: 50,
  concurrency: 8,
  /** 0.286 (§293): computers that may depend on one monitor (mon.netmon-dependencies). */
  dependents: 200,
} as const;

/** Consecutive good checks that clear an open alert (the monitoring engine's CLEAR_AFTER_OK). */
export const RECOVER_AFTER = 2;

const ID = /^[A-Za-z0-9_-]{8,64}$/;
const PRINTABLE = /^[\x21-\x7e]+$/;
const PATH = /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]{0,500}$/;
const SNMP_USER = /^[A-Za-z0-9._@-]{1,32}$/;
const KEYWORD = /^[^\x00-\x1f\x7f]{1,100}$/; // eslint-disable-line no-control-regex

const HttpInput = z.object({
  scheme: z.enum(['http', 'https']).default('https'),
  path: z.string().regex(PATH, 'a path starting with /, no spaces or #').default('/'),
  statusMin: z.number().int().min(100).max(599).default(200),
  statusMax: z.number().int().min(100).max(599).default(399),
  keyword: z.string().regex(KEYWORD, 'at most 100 characters, no control characters').nullable().default(null),
  keywordMode: z.enum(['present', 'absent']).default('present'),
  certDays: z.number().int().min(1).max(365).nullable().default(null),
}).strict().refine((h) => h.statusMin <= h.statusMax, 'statusMin must not be above statusMax')
  .refine((h) => h.scheme === 'https' || h.certDays === null, 'certificate expiry needs https');

const SnmpCheckInput = z.object({
  oid: z.string().refine(isOid, 'a numeric OID such as 1.3.6.1.2.1.1.3.0'),
  label: z.string().trim().min(1).max(60),
  op: z.enum(['present', 'eq', 'ne', 'lt', 'le', 'gt', 'ge', 'contains']).default('present'),
  value: z.union([z.number().finite(), z.string().max(100)]).nullable().default(null),
}).strict().refine((c) => c.op === 'present' || c.value !== null, 'a comparison needs a value')
  .refine((c) => !['lt', 'le', 'gt', 'ge'].includes(c.op) || typeof c.value === 'number', 'lt, le, gt and ge compare numbers');

const SnmpInput = z.object({
  version: z.enum(['2c', '3']),
  checks: z.array(SnmpCheckInput).min(1).max(LIMITS.oids),
  /** v3 only. */
  user: z.string().regex(SNMP_USER).optional(),
  auth: z.enum(['sha1', 'sha256']).optional(),
  priv: z.enum(['aes128', 'none']).optional(),
}).strict().refine((s) => s.version === '2c' || (!!s.user && !!s.auth && !!s.priv), 'SNMP v3 needs user, auth (sha1 or sha256) and priv (aes128 or none)')
  .refine((s) => s.version === '3' || (!s.user && !s.auth && !s.priv), 'user, auth and priv are SNMP v3 settings');

/** Write-only. Never stored in params, never returned, never logged. */
const SecretsInput = z.object({
  community: z.string().regex(PRINTABLE, 'printable characters, no spaces').min(1).max(64).optional(),
  authKey: z.string().regex(PRINTABLE).min(8).max(64).optional(),
  privKey: z.string().regex(PRINTABLE).min(8).max(64).optional(),
}).strict();

const Common = {
  name: z.string().trim().min(1).max(100),
  host: z.string().min(1).max(260),
  port: z.number().int().min(1).max(65535).nullable().optional(),
  intervalSeconds: z.number().int().min(LIMITS.serverIntervalMin).max(LIMITS.intervalMax),
  timeoutMs: z.number().int().min(LIMITS.timeoutMin).max(LIMITS.timeoutMax),
  failuresBeforeAlert: z.number().int().min(1).max(10),
  severity: z.enum(['INFO', 'WARNING', 'CRITICAL']),
  enabled: z.boolean(),
  agentEndpointId: z.string().regex(ID).nullable().optional(),
  /** 0.286 (§293): the site the checked device sits at (one of the customer's), and the computers behind it. */
  siteId: z.string().regex(ID).nullable().optional(),
  dependentEndpointIds: z.array(z.string().regex(ID)).max(LIMITS.dependents).optional(),
  http: HttpInput.optional(),
  snmp: SnmpInput.optional(),
  secrets: SecretsInput.optional(),
};

export const CreateInput = z.object({
  businessId: z.string().regex(ID),
  kind: z.enum(KINDS),
  probe: z.enum(SOURCES).default('SERVER'),
  ...Common,
  intervalSeconds: Common.intervalSeconds.default(300),
  timeoutMs: Common.timeoutMs.default(5000),
  failuresBeforeAlert: Common.failuresBeforeAlert.default(3),
  severity: Common.severity.default('WARNING'),
  enabled: Common.enabled.default(true),
}).strict();
export type CreateInput = z.infer<typeof CreateInput>;

/** Kind and probe source are fixed once created: a different check is a different monitor. */
export const PatchInput = z.object({
  name: Common.name.optional(),
  host: Common.host.optional(),
  port: Common.port,
  intervalSeconds: Common.intervalSeconds.optional(),
  timeoutMs: Common.timeoutMs.optional(),
  failuresBeforeAlert: Common.failuresBeforeAlert.optional(),
  severity: Common.severity.optional(),
  enabled: Common.enabled.optional(),
  agentEndpointId: Common.agentEndpointId,
  siteId: Common.siteId,
  dependentEndpointIds: Common.dependentEndpointIds,
  http: Common.http,
  snmp: Common.snmp,
  secrets: Common.secrets,
}).strict();
export type PatchInput = z.infer<typeof PatchInput>;

export const AllowlistInput = z.object({ cidrs: z.array(z.string().max(64)).max(64) }).strict();

export type HttpParams = z.infer<typeof HttpInput>;
export type SnmpParams = { version: '2c' | '3'; checks: SnmpCheck[]; user?: string; auth?: 'sha1' | 'sha256'; priv?: 'aes128' | 'none' };
export type Secrets = { community?: string; authKey?: string; privKey?: string };

export interface Shape {
  kind: Kind; probe: Source; host: string; port: number | null; intervalSeconds: number; timeoutMs: number;
  agentEndpointId: string | null; params: Record<string, unknown>; secrets: Secrets | null;
}
export type ShapeResult = { ok: true; shape: Shape } | { ok: false; reason: string };

/**
 * The one decision of what a monitor is, for create and for a patch merged
 * over the stored monitor: the kind's settings and nothing else, defaults
 * filled in, the probe source's limits applied. `prevSecrets` are the stored
 * (opened) secrets a patch keeps when it sends none.
 */
export function shapeMonitor(i: {
  kind: Kind; probe: Source; host: string; port?: number | null; intervalSeconds: number; timeoutMs: number; agentEndpointId?: string | null;
  http?: unknown; snmp?: unknown; secrets?: Secrets | null;
}, prevSecrets: Secrets | null = null): ShapeResult {
  const t = checkTargetHost(i.host);
  if (!t.ok) return { ok: false, reason: t.reason };
  const host = t.target.host;
  if (i.probe === 'AGENT') {
    if (i.kind !== 'TCP') return { ok: false, reason: 'An agent probes TCP ports only (through its read-only TCP port test). Ping, HTTP and SNMP are probed by the server.' };
    if (!i.agentEndpointId) return { ok: false, reason: 'Choose the computer whose agent runs the check.' };
    if (i.intervalSeconds < LIMITS.agentIntervalMin) return { ok: false, reason: `An agent check runs at most every ${LIMITS.agentIntervalMin / 60} minutes.` };
    // The catalog's own host rule (tcp_port): a host name or an IPv4 address.
    if (!isCatalogHostName(host)) return { ok: false, reason: 'An agent check takes a host name or an IPv4 address.' };
  } else if (i.agentEndpointId) return { ok: false, reason: 'A server check has no agent computer.' };
  const has = (k: 'http' | 'snmp') => i[k] !== undefined && i[k] !== null;
  for (const k of ['http', 'snmp'] as const) if (has(k) && i.kind !== k.toUpperCase()) return { ok: false, reason: `${k} settings belong to a ${k.toUpperCase()} monitor.` };
  const secrets = i.secrets ?? null;
  if (secrets && i.kind !== 'SNMP') return { ok: false, reason: 'Only an SNMP monitor has secrets.' };
  let port: number | null = i.port ?? null;
  let params: Record<string, unknown> = {};
  let sealed: Secrets | null = null;
  switch (i.kind) {
    case 'PING':
      if (port !== null) return { ok: false, reason: 'A ping has no port.' };
      break;
    case 'TCP':
      if (port === null) return { ok: false, reason: 'A TCP check needs a port.' };
      break;
    case 'HTTP': {
      const h = HttpInput.safeParse(i.http ?? {});
      if (!h.success) return { ok: false, reason: h.error.issues.map((x) => `http.${x.path.join('.')}: ${x.message}`).join('; ') };
      port ??= h.data.scheme === 'https' ? 443 : 80;
      params = { ...h.data };
      break;
    }
    case 'SNMP': {
      const s = SnmpInput.safeParse(i.snmp ?? {});
      if (!s.success) return { ok: false, reason: s.error.issues.map((x) => `snmp.${x.path.join('.')}: ${x.message}`).join('; ') };
      port ??= 161;
      params = { ...s.data };
      const sameShape = (prev: Secrets | null) => prev && (s.data.version === '2c' ? !!prev.community : !!prev.authKey);
      // Secrets sent replace the stored ones; none sent keeps them, if they fit this version.
      const want = secrets ?? (sameShape(prevSecrets) ? prevSecrets : null);
      if (s.data.version === '2c') {
        if (!want?.community) return { ok: false, reason: 'SNMP v2c needs a community.' };
        if (want.authKey || want.privKey) return { ok: false, reason: 'SNMP v2c takes a community only.' };
        sealed = { community: want.community };
      } else {
        if (!want?.authKey) return { ok: false, reason: 'SNMP v3 needs an authentication passphrase (8–64 characters).' };
        if (want.community) return { ok: false, reason: 'SNMP v3 takes passphrases, not a community.' };
        if (s.data.priv === 'aes128' && !want.privKey) return { ok: false, reason: 'SNMP v3 with AES needs a privacy passphrase (8–64 characters).' };
        sealed = { authKey: want.authKey, ...(s.data.priv === 'aes128' ? { privKey: want.privKey } : {}) };
      }
      break;
    }
  }
  return { ok: true, shape: { kind: i.kind, probe: i.probe, host, port, intervalSeconds: i.intervalSeconds, timeoutMs: i.timeoutMs, agentEndpointId: i.agentEndpointId ?? null, params, secrets: sealed } };
}

/** tcp_port's closed list of timeouts (catalog.ts TCP_TIMEOUTS): the first that is not shorter than the monitor's. */
export function agentTimeoutSeconds(timeoutMs: number, allowed: readonly number[]): number {
  const s = Math.ceil(timeoutMs / 1000);
  return allowed.find((x) => x >= s) ?? allowed[allowed.length - 1];
}

/** What an agent's tcp_port result means for the monitor (catalog.ts TCP_OUTCOMES). */
export function fromAgentTcp(result: unknown): ProbeResult {
  const r = (result && typeof result === 'object' ? result : {}) as Record<string, unknown>;
  const latencyMs = typeof r.latencyMs === 'number' ? r.latencyMs : null;
  const detail = { via: 'agent', outcome: typeof r.outcome === 'string' ? r.outcome : null, ...(typeof r.remoteAddress === 'string' ? { address: r.remoteAddress } : {}) };
  switch (r.outcome) {
    case 'open': return { status: 'up', reason: 'ok', latencyMs, detail };
    case 'refused': return { status: 'down', reason: 'refused', latencyMs: null, detail };
    case 'timeout': return { status: 'down', reason: 'timeout', latencyMs: null, detail };
    case 'not_resolved': return { status: 'down', reason: 'unresolved', latencyMs: null, detail };
    case 'unreachable': return { status: 'down', reason: 'unreachable', latencyMs: null, detail };
    default: return { status: 'unknown', reason: 'agent_error', latencyMs: null, detail };
  }
}

export interface Counts { consecutiveFailures: number; consecutiveOk: number }
export type Step = { counts: Counts; action: 'raise' | 'clear' | 'none' };

/**
 * One check's effect. `down` counts toward the monitor's threshold and
 * raises (or repeats) its alert there; `up` clears an open alert after
 * RECOVER_AFTER in a row; `unknown` — the check could not be made — changes
 * nothing: it is never counted as up, and never as down.
 */
export function step(prev: Counts, status: ProbeStatus, failuresBeforeAlert: number, alertOpen: boolean): Step {
  if (status === 'unknown') return { counts: prev, action: 'none' };
  if (status === 'up') {
    const counts = { consecutiveFailures: 0, consecutiveOk: prev.consecutiveOk + 1 };
    return { counts, action: alertOpen && counts.consecutiveOk >= RECOVER_AFTER ? 'clear' : 'none' };
  }
  const counts = { consecutiveFailures: prev.consecutiveFailures + 1, consecutiveOk: 0 };
  return { counts, action: counts.consecutiveFailures >= failuresBeforeAlert ? 'raise' : 'none' };
}

const REASON_TEXT: Record<string, string> = {
  ok: 'answering', refused: 'connection refused', timeout: 'no answer within the timeout', no_reply: 'no ping reply', unreachable: 'network unreachable',
  unresolved: 'the name did not resolve', status_mismatch: 'unexpected HTTP status', keyword_missing: 'the expected text is missing',
  keyword_present: 'the unwanted text is present', cert_expiring: 'the certificate expires soon', tls_failed: 'the TLS certificate or handshake failed',
  oid_missing: 'an OID is missing', threshold: 'an SNMP value is outside its threshold', not_numeric: 'an SNMP value is not a number',
  snmp_auth: 'SNMP authentication or community refused', snmp_error: 'the SNMP agent answered with an error', snmp_malformed: 'the SNMP answer was malformed',
  icmp_unavailable: 'this server may not send ICMP', blocked: 'the address is never probed', not_allowlisted: 'the address is private and not on the allowlist',
  agent_error: 'the agent could not run the test', not_delivered: 'the agent was not asked (its requester is no longer allowed)', expired: 'the agent did not check in',
  agent_missing: 'the agent computer is gone or not eligible', error: 'the check failed', ping_error: 'ping failed to run', body_unread: 'the body could not be read', cert_unread: 'the certificate could not be read',
};
export const reasonText = (r: string) => REASON_TEXT[r] ?? r.replace(/_/g, ' ');

export function alertTitle(m: { name: string; kind: Kind; host: string; port: number | null }, r: { reason: string }): string {
  const where = m.kind === 'PING' ? m.host : `${m.host}:${m.port ?? ''}`;
  return `${m.name} (${m.kind === 'HTTP' ? 'HTTP' : m.kind === 'SNMP' ? 'SNMP' : m.kind === 'TCP' ? 'TCP' : 'ping'} ${where}): ${reasonText(r.reason)}`.slice(0, 300);
}
