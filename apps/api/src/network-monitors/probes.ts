/**
 * 0.270 (§273, mon.snmp-network): the server-side probes.
 *
 * Each runner takes an ADDRESS the caller has already judged (net-guard.ts
 * judgeAddresses) and connects to that address and nothing else: never the
 * name again, never a redirect, never a second host. Every runner is
 * bounded by its timeout and returns a ProbeResult; none throws.
 *
 *   ping   /usr/bin/ping, by execFile with a fixed argument vector (no
 *          shell): -n -c 1 -W <seconds> -4|-6 -- <address>. The only values
 *          in it are a checked IP literal and a whole number. Where the API
 *          may not send ICMP (no CAP_NET_RAW under NoNewPrivileges, and
 *          net.ipv4.ping_group_range not covering its group) the answer is
 *          `unknown` with reason icmp_unavailable, never `down`;
 *   tcp    connect and close; no byte is sent;
 *   http   one GET (or HEAD-free GET with a capped body), Host and SNI the
 *          name typed, certificates verified (TLS 1.2+), redirects reported
 *          as their status and never followed, the body read to at most
 *          HTTP_BODY_MAX for the keyword;
 *   snmp   snmp.ts, one GET of the named OIDs.
 */
import { execFile } from 'child_process';
import * as http from 'http';
import * as https from 'https';
import { connect as netConnect, isIP } from 'net';
import { SnmpError, snmpGet, type SnmpConfig, type SnmpValue } from './snmp';

export type ProbeStatus = 'up' | 'down' | 'unknown';
export interface ProbeResult {
  status: ProbeStatus;
  /** A short machine reason: ok, refused, timeout, no_reply, status_mismatch, keyword_missing, keyword_present, cert_expiring, tls_failed, oid_missing, threshold, snmp_auth, icmp_unavailable, blocked, not_allowlisted, unresolved, error … */
  reason: string;
  latencyMs: number | null;
  /** What the console shows. Never a secret, a body or a header. */
  detail: Record<string, unknown>;
}

const ms = (t0: bigint) => Number((process.hrtime.bigint() - t0) / 1_000_000n);

// ── ping ──────────────────────────────────────────────────────────────────────

export const PING_PATH = '/usr/bin/ping';

/** The argument vector, and nothing else, that ping is run with. */
export function pingArgs(address: string, timeoutMs: number): string[] {
  const fam = isIP(address);
  if (!fam) throw new Error('ping needs an IP literal');
  const secs = Math.min(10, Math.max(1, Math.ceil(timeoutMs / 1000)));
  return ['-n', '-c', '1', '-W', String(secs), fam === 6 ? '-6' : '-4', '--', address];
}

/** Read ping's own output: the round trip, or why there was none. */
export function readPing(code: number | null, stdout: string, stderr: string): { status: ProbeStatus; reason: string; rttMs: number | null } {
  const rtt = /time[=<]([0-9.]+) ?ms/.exec(stdout);
  if (code === 0 && rtt) return { status: 'up', reason: 'ok', rttMs: Math.round(Number(rtt[1])) };
  if (/Operation not permitted|permission denied|socktype|Lacking privilege|cap_net_raw/i.test(stderr)) return { status: 'unknown', reason: 'icmp_unavailable', rttMs: null };
  if (code === 1) return { status: 'down', reason: 'no_reply', rttMs: null };
  return { status: 'unknown', reason: 'ping_error', rttMs: null };
}

export function pingProbe(address: string, timeoutMs: number): Promise<ProbeResult> {
  return new Promise((resolve) => {
    let args: string[];
    try { args = pingArgs(address, timeoutMs); } catch { resolve({ status: 'unknown', reason: 'error', latencyMs: null, detail: {} }); return; }
    execFile(PING_PATH, args, { shell: false, timeout: timeoutMs + 2000, maxBuffer: 16_384, env: { LC_ALL: 'C' }, windowsHide: true }, (err, stdout, stderr) => {
      const e = err as (NodeJS.ErrnoException & { code?: number | string }) | null;
      if (e && typeof e.code === 'string') {
        // ENOENT (no ping on this server), EACCES: the probe could not run.
        resolve({ status: 'unknown', reason: 'icmp_unavailable', latencyMs: null, detail: { error: e.code } });
        return;
      }
      const code = e ? (typeof e.code === 'number' ? e.code : null) : 0;
      const r = readPing(code, String(stdout).slice(0, 4096), String(stderr).slice(0, 4096));
      resolve({ status: r.status, reason: r.reason, latencyMs: r.rttMs, detail: { address } });
    });
  });
}

// ── tcp ───────────────────────────────────────────────────────────────────────

export function tcpProbe(address: string, port: number, timeoutMs: number): Promise<ProbeResult> {
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint();
    let done = false;
    const sock = netConnect({ host: address, port, family: isIP(address) || undefined });
    const finish = (r: ProbeResult) => { if (done) return; done = true; clearTimeout(timer); sock.destroy(); resolve(r); };
    const timer = setTimeout(() => finish({ status: 'down', reason: 'timeout', latencyMs: null, detail: { address, port } }), timeoutMs);
    sock.once('connect', () => finish({ status: 'up', reason: 'ok', latencyMs: ms(t0), detail: { address, port } }));
    sock.once('error', (e: NodeJS.ErrnoException) => finish({
      status: 'down', reason: e.code === 'ECONNREFUSED' ? 'refused' : e.code === 'EHOSTUNREACH' || e.code === 'ENETUNREACH' ? 'unreachable' : 'error', latencyMs: null, detail: { address, port, error: e.code ?? 'error' },
    }));
  });
}

// ── http ──────────────────────────────────────────────────────────────────────

export const HTTP_BODY_MAX = 262_144;

export interface HttpCheck {
  scheme: 'http' | 'https'; host: string; port: number; path: string;
  statusMin: number; statusMax: number;
  keyword: string | null; keywordMode: 'present' | 'absent';
  certDays: number | null;
}

/** Judge an HTTP answer. Pure. */
export function judgeHttp(c: HttpCheck, status: number, body: string | null, certValidTo: Date | null, now: Date): { status: ProbeStatus; reason: string; detail: Record<string, unknown> } {
  const detail: Record<string, unknown> = { httpStatus: status };
  if (certValidTo) detail.certExpires = certValidTo.toISOString();
  if (status < c.statusMin || status > c.statusMax) return { status: 'down', reason: 'status_mismatch', detail: { ...detail, expected: `${c.statusMin}-${c.statusMax}` } };
  if (c.keyword !== null) {
    if (body === null) return { status: 'unknown', reason: 'body_unread', detail };
    const has = body.includes(c.keyword);
    if (c.keywordMode === 'present' && !has) return { status: 'down', reason: 'keyword_missing', detail };
    if (c.keywordMode === 'absent' && has) return { status: 'down', reason: 'keyword_present', detail };
  }
  if (c.scheme === 'https' && c.certDays !== null) {
    if (!certValidTo) return { status: 'unknown', reason: 'cert_unread', detail };
    const days = Math.floor((certValidTo.getTime() - now.getTime()) / 86_400_000);
    detail.certDaysLeft = days;
    if (days < c.certDays) return { status: 'down', reason: 'cert_expiring', detail };
  }
  return { status: 'up', reason: 'ok', detail };
}

export function httpProbe(address: string, c: HttpCheck, timeoutMs: number, now = () => new Date()): Promise<ProbeResult> {
  return new Promise((resolve) => {
    const t0 = process.hrtime.bigint();
    let settled = false;
    const done = (r: ProbeResult) => { if (settled) return; settled = true; clearTimeout(timer); resolve(r); };
    const hostHeader = `${isIP(c.host) === 6 ? `[${c.host}]` : c.host}${(c.scheme === 'https' && c.port === 443) || (c.scheme === 'http' && c.port === 80) ? '' : `:${c.port}`}`;
    const common = {
      host: address, port: c.port, path: c.path, method: 'GET',
      headers: { host: hostHeader, 'user-agent': 'Rem0te-NetworkMonitor/1', connection: 'close' },
      agent: false as const, timeout: timeoutMs,
    };
    const onRes = (res: http.IncomingMessage) => {
      const status = res.statusCode ?? 0;
      const latencyMs = ms(t0);
      let validTo: Date | null = null;
      if (c.scheme === 'https') {
        const cert = (res.socket as import('tls').TLSSocket).getPeerCertificate?.();
        const v = cert && cert.valid_to ? new Date(cert.valid_to) : null;
        validTo = v && !Number.isNaN(v.getTime()) ? v : null;
      }
      if (c.keyword === null) {
        res.destroy();
        const j = judgeHttp(c, status, null, validTo, now());
        return done({ status: j.status, reason: j.reason, latencyMs, detail: { address, ...j.detail } });
      }
      const chunks: Buffer[] = []; let total = 0;
      const finish = () => {
        const j = judgeHttp(c, status, Buffer.concat(chunks).toString('utf8'), validTo, now());
        done({ status: j.status, reason: j.reason, latencyMs, detail: { address, ...j.detail, ...(total >= HTTP_BODY_MAX ? { bodyTruncated: true } : {}) } });
      };
      res.on('data', (b: Buffer) => {
        if (total >= HTTP_BODY_MAX) return;
        const take = b.subarray(0, HTTP_BODY_MAX - total);
        chunks.push(take); total += take.length;
        if (total >= HTTP_BODY_MAX) { res.destroy(); finish(); }
      });
      res.on('end', finish);
      res.on('error', () => done({ status: 'down', reason: 'error', latencyMs: null, detail: { address } }));
    };
    const req = c.scheme === 'http'
      ? http.request(common, onRes)
      : https.request({ ...common, ...(isIP(c.host) ? {} : { servername: c.host }), rejectUnauthorized: true, minVersion: 'TLSv1.2' }, onRes);
    const timer = setTimeout(() => { req.destroy(); done({ status: 'down', reason: 'timeout', latencyMs: null, detail: { address } }); }, timeoutMs);
    req.on('timeout', () => { req.destroy(); done({ status: 'down', reason: 'timeout', latencyMs: null, detail: { address } }); });
    req.on('error', (e: NodeJS.ErrnoException) => done({
      status: 'down',
      // 0.302 (mon.network-https-e2e): a server that offers only TLS 1.1 or older ends the handshake with a
      // protocol_version alert, which Node reports as EPROTO; on an https check that is a TLS failure too.
      reason: /CERT|SSL|TLS|SELF_SIGNED|UNABLE_TO_VERIFY|ERR_TLS/i.test(e.code ?? '') || (c.scheme === 'https' && e.code === 'EPROTO') ? 'tls_failed' : e.code === 'ECONNREFUSED' ? 'refused' : 'error',
      latencyMs: null, detail: { address, error: (e.code ?? 'error').slice(0, 64) },
    }));
    req.end();
  });
}

// ── snmp ──────────────────────────────────────────────────────────────────────

export type SnmpOp = 'present' | 'eq' | 'ne' | 'lt' | 'le' | 'gt' | 'ge' | 'contains';
export interface SnmpCheck { oid: string; label: string; op: SnmpOp; value: string | number | null }

/** Judge one OID's value against its check. Pure. */
export function judgeSnmpValue(c: SnmpCheck, v: SnmpValue | undefined): { ok: boolean; reason: string } {
  if (!v || v.type === 'missing') return { ok: false, reason: 'oid_missing' };
  if (c.op === 'present') return { ok: true, reason: 'ok' };
  const num = typeof v.value === 'number' ? v.value : typeof v.value === 'string' && v.value.trim() !== '' && Number.isFinite(Number(v.value)) ? Number(v.value) : null;
  const want = c.value;
  switch (c.op) {
    case 'eq': return { ok: num !== null && typeof want === 'number' ? num === want : String(v.value) === String(want), reason: 'threshold' };
    case 'ne': return { ok: num !== null && typeof want === 'number' ? num !== want : String(v.value) !== String(want), reason: 'threshold' };
    case 'contains': return { ok: typeof v.value === 'string' && v.value.includes(String(want)), reason: 'threshold' };
    default: {
      if (num === null || typeof want !== 'number') return { ok: false, reason: 'not_numeric' };
      const ok = c.op === 'lt' ? num < want : c.op === 'le' ? num <= want : c.op === 'gt' ? num > want : num >= want;
      return { ok, reason: 'threshold' };
    }
  }
}

export async function snmpProbe(address: string, port: number, cfg: SnmpConfig, checks: readonly SnmpCheck[], timeoutMs: number): Promise<ProbeResult> {
  const t0 = process.hrtime.bigint();
  try {
    const a = await snmpGet(address, port, cfg, checks.map((c) => c.oid), timeoutMs);
    const latencyMs = ms(t0);
    if (a.errorStatus !== 0) return { status: 'down', reason: 'snmp_error', latencyMs, detail: { address, errorStatus: a.errorStatus, errorIndex: a.errorIndex } };
    const by = new Map(a.varbinds.map((v) => [v.oid, v.value]));
    const results = checks.map((c) => {
      const v = by.get(c.oid);
      const j = judgeSnmpValue(c, v);
      return { oid: c.oid, label: c.label, op: c.op, expected: c.value, value: v?.value ?? null, type: v?.type ?? 'missing', ok: j.ok, reason: j.ok ? 'ok' : j.reason };
    });
    const bad = results.find((r) => !r.ok);
    return { status: bad ? 'down' : 'up', reason: bad ? bad.reason : 'ok', latencyMs, detail: { address, values: results } };
  } catch (e) {
    const code = e instanceof SnmpError ? e.code : 'error';
    // A device that never answered is down; one that answered and refused us is down for its own stated reason.
    return { status: code === 'internal' || code === 'config' ? 'unknown' : 'down', reason: code === 'auth' ? 'snmp_auth' : code === 'timeout' ? 'timeout' : code === 'malformed' ? 'snmp_malformed' : 'error', latencyMs: null, detail: { address } };
  }
}
