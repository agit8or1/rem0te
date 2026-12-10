import { Injectable, Logger } from '@nestjs/common';
import { spawn } from 'node:child_process';
import * as fs from 'node:fs';
import * as http from 'node:http';
import * as https from 'node:https';
import * as net from 'node:net';
import * as os from 'node:os';
import * as path from 'node:path';
import * as tls from 'node:tls';
import { validAddress, validJail } from './parsers';

/**
 * Everything the API does to this host, in one closed list (0.74, §84; 0.185,
 * §175). Nothing else in the admin module spawns a process or opens the host
 * helper's socket, and nothing here builds a command from a string: each
 * command is a fixed argument array or a fixed helper request, and the few
 * that take a value (a jail, an address, a unit, a version, a digest) check it
 * against the same shape the root side does before it is sent.
 *
 * Unprivileged reads (`systemctl is-active`, `systemctl show`, `apt list`,
 * `ss`, `npm audit`) run here, as the API's own user, inside its sandbox.
 *
 * Everything that needs root goes to rem0te-hostd (deploy/sbin/rem0te-hostd)
 * over the unix socket HOSTD_SOCKET, never `sudo`. Until 0.185 these were
 * `sudo -n` from this process, which needs a process allowed to gain
 * privileges: the API's systemd sandbox (NoNewPrivileges, ProtectSystem=strict)
 * and these features could not both work, and production ran with the sandbox
 * switched off. The helper's closed list (HOSTD_OPS) is the same, in order,
 * as its own OPS, and every op is exactly a line the 0.184 sudoers granted.
 *
 * Tests: with NODE_ENV=test and SECURITY_HOST_FIXTURE naming a JSON file, every
 * command, helper request, file, certificate and header probe is answered from
 * the fixture and nothing touches the host (a helper request's fixture key is
 * `hostd <op> <args…>`). Under NODE_ENV=test with no fixture, the
 * host-changing commands refuse (`changes: false`), so a scratch API on a
 * developer's machine can never ban, upgrade or install anything. The socket
 * path can be moved only under NODE_ENV=test (REM0TE_HOSTD_SOCKET), for the
 * IPC unit test against a helper that runs nothing.
 */

export const F2B_WRAPPER = '/usr/local/sbin/rem0te-f2b';
/** The host helper's socket (deploy/systemd/rem0te-hostd.socket: root:reboot 0660). */
export const HOSTD_SOCKET = '/run/rem0te-hostd.sock';
const SYSTEMCTL = '/usr/bin/systemctl';

/** The helper's closed list, in its own order (deploy/sbin/rem0te-hostd OPS). */
export const HOSTD_OPS = [
  'f2b', 'fail2ban.install', 'fail2ban.enable', 'fail2ban.start', 'apt.update', 'apt.upgrade',
  'rustdesk-server.upgrade', 'rustdesk-server.restart',
] as const;
export type HostdOp = (typeof HOSTD_OPS)[number];
export interface HostdRequest { op: HostdOp; args: string[] }

/** Units whose state the page reads. */
export const UNITS = ['fail2ban', 'caddy', 'ufw', 'nftables', 'unattended-upgrades', 'ssh', 'rem0te-hostd.socket'] as const;
export type Unit = (typeof UNITS)[number];

/** The API's own unit, whose sandbox the page compares with the shipped one (0.185, §175). */
export const API_UNIT = 'reboot-remote-api.service';
/**
 * The sandbox deploy/systemd/reboot-remote-api.service ships, as
 * `systemctl show` reports each property. §175 checks this against the unit
 * file, line by line.
 */
export const API_UNIT_SANDBOX: ReadonlyArray<readonly [string, string]> = [
  ['NoNewPrivileges', 'yes'],
  ['PrivateTmp', 'yes'],
  ['ProtectSystem', 'strict'],
  ['ProtectHome', 'yes'],
  ['ReadWritePaths', '/opt/reboot-remote'],
  ['CapabilityBoundingSet', ''],
  ['AmbientCapabilities', ''],
];

/** Files the page reads (read-only). Paths are fixed; nothing a request names is opened. */
export const FILES = {
  sshd: '/etc/ssh/sshd_config',
  ufw: '/etc/ufw/ufw.conf',
  autoUpgrades: '/etc/apt/apt.conf.d/20auto-upgrades',
  rebootRequired: '/var/run/reboot-required',
  rebootPkgs: '/var/run/reboot-required.pkgs',
  aptUpdateStamp: '/var/lib/apt/periodic/update-success-stamp',
  caddyfile: '/etc/caddy/Caddyfile',
  portRange: '/proc/sys/net/ipv4/ip_local_port_range',
} as const;
export type FileId = keyof typeof FILES;

/** The only directory an sshd `Include` may expand into. */
const SSHD_INCLUDE_DIR = '/etc/ssh/sshd_config.d';

export type F2bArgs =
  | ['status'] | ['status', string]
  | ['get', string, 'ignoreip' | 'bantime' | 'findtime' | 'maxretry']
  | ['set', string, 'banip' | 'unbanip' | 'addignoreip' | 'delignoreip', string]
  | ['set', string, 'bantime' | 'findtime' | 'maxretry', string];

/** The read-only commands. */
export type ReadCommand =
  | { id: 'unit.active'; unit: Unit }
  | { id: 'unit.sandbox' }
  | { id: 'f2b'; args: F2bArgs }
  | { id: 'apt.upgradable' }
  | { id: 'ss.listening' }
  | { id: 'npm.audit' };

/** The host-changing commands. Each one is step-up gated and audited by its caller. */
export type ChangeCommand =
  | { id: 'f2b.change'; args: F2bArgs }
  | { id: 'f2b.install' } | { id: 'f2b.enable' } | { id: 'f2b.start' }
  | { id: 'apt.update' } | { id: 'apt.upgrade' }
  | { id: 'rustdesk.upgrade'; version: string; arch: string; hbbsSha256: string; hbbrSha256: string }
  | { id: 'rustdesk.restart' };

export interface RunResult { stdout: string; stderr: string; status: number; refused?: string }

const F2B_READ_GETS = new Set(['ignoreip', 'bantime', 'findtime', 'maxretry']);
const F2B_ADDR_SETS = new Set(['banip', 'unbanip', 'addignoreip', 'delignoreip']);
const F2B_NUM_SETS = new Set(['bantime', 'findtime', 'maxretry']);

/** The same shapes rem0te-f2b accepts, checked before the helper is asked. */
export function f2bArgsOk(a: readonly string[], change: boolean): boolean {
  if (!change) {
    if (a.length === 1) return a[0] === 'status';
    if (a.length === 2) return a[0] === 'status' && validJail(a[1]);
    if (a.length === 3) return a[0] === 'get' && validJail(a[1]) && F2B_READ_GETS.has(a[2]);
    return false;
  }
  if (a.length !== 4 || a[0] !== 'set' || !validJail(a[1])) return false;
  if (F2B_ADDR_SETS.has(a[2])) return validAddress(a[3]);
  if (F2B_NUM_SETS.has(a[2])) return /^[0-9]{1,9}$/.test(a[3]);
  return false;
}

/** The RustDesk server upgrade's arguments, as rem0te-rustdesk-server-upgrade checks them. */
export function rustdeskUpgradeArgsOk(version: string, arch: string, hbbs: string, hbbr: string): boolean {
  return /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}$/.test(version) && /^(amd64|arm64)$/.test(arch)
    && /^[0-9a-f]{64}$/.test(hbbs) && /^[0-9a-f]{64}$/.test(hbbr);
}

/** The local argv for an unprivileged command, or null (a helper request, or arguments outside the closed shapes). */
export function argvFor(c: ReadCommand | ChangeCommand, npmCache: string): string[] | null {
  switch (c.id) {
    case 'unit.active': return (UNITS as readonly string[]).includes(c.unit) ? [SYSTEMCTL, 'is-active', c.unit] : null;
    // `systemctl show` reads the running unit's properties as any user; it changes nothing.
    case 'unit.sandbox': return [SYSTEMCTL, 'show', API_UNIT, `--property=${API_UNIT_SANDBOX.map(([k]) => k).join(',')}`];
    case 'apt.upgradable': return ['apt', 'list', '--upgradable'];
    // -p names the owner only of this user's own sockets; it never needs root.
    case 'ss.listening': return ['ss', '-Htlnup'];
    case 'npm.audit': return ['npm', 'audit', '--omit=dev', '--json', '--cache', npmCache];
    default: return null;
  }
}

/** The helper request for a privileged command, or null (a local command, or arguments outside the closed shapes). */
export function hostdRequestFor(c: ReadCommand | ChangeCommand): HostdRequest | null {
  switch (c.id) {
    case 'f2b': return f2bArgsOk(c.args, false) ? { op: 'f2b', args: [...c.args] } : null;
    case 'f2b.change': return f2bArgsOk(c.args, true) ? { op: 'f2b', args: [...c.args] } : null;
    case 'f2b.install': return { op: 'fail2ban.install', args: [] };
    case 'f2b.enable': return { op: 'fail2ban.enable', args: [] };
    case 'f2b.start': return { op: 'fail2ban.start', args: [] };
    case 'apt.update': return { op: 'apt.update', args: [] };
    case 'apt.upgrade': return { op: 'apt.upgrade', args: [] };
    case 'rustdesk.upgrade': return rustdeskUpgradeArgsOk(c.version, c.arch, c.hbbsSha256, c.hbbrSha256)
      ? { op: 'rustdesk-server.upgrade', args: [c.version, c.arch, c.hbbsSha256, c.hbbrSha256] } : null;
    case 'rustdesk.restart': return { op: 'rustdesk-server.restart', args: [] };
    default: return null;
  }
}

export const CHANGE_IDS: ReadonlySet<string> = new Set(['f2b.change', 'f2b.install', 'f2b.enable', 'f2b.start', 'apt.update', 'apt.upgrade', 'rustdesk.upgrade', 'rustdesk.restart']);
/** Commands that go to the helper. Every other command is a local argv. */
const HOSTD_IDS: ReadonlySet<string> = new Set(['f2b', ...CHANGE_IDS]);

/**
 * `systemctl show` output → which shipped sandbox properties the running unit
 * does not have. null when the output names none of them (no answer).
 */
export function sandboxDrift(stdout: string): Array<{ property: string; expected: string; actual: string | null }> | null {
  const got = new Map<string, string>();
  for (const line of stdout.split('\n')) {
    const m = /^([A-Za-z]+)=(.*)$/.exec(line.trim());
    if (m) got.set(m[1], m[2].trim());
  }
  if (!API_UNIT_SANDBOX.some(([k]) => got.has(k))) return null;
  return API_UNIT_SANDBOX.filter(([k, v]) => got.get(k) !== v).map(([k, v]) => ({ property: k, expected: v, actual: got.get(k) ?? null }));
}

export interface PeerCert { validTo: string | null; issuer: string | null; authorized: boolean; nameMatches: boolean; error?: string }
export interface HeaderProbe { status: number; headers: Record<string, string>; location?: string | null; error?: string }

interface Fixture {
  commands?: Record<string, RunResult>;
  files?: Record<string, string | null>;
  mtimes?: Record<string, string>;
  dirs?: Record<string, string[]>;
  certs?: Record<string, PeerCert>;
  https?: HeaderProbe;
  http?: HeaderProbe;
  apiDir?: string | null;
}

const key = (argv: string[]) => argv.join(' ');

@Injectable()
export class HostRunner {
  private readonly logger = new Logger(HostRunner.name);
  private fixture: Fixture | null = null;
  /** In fixture mode, the host-changing commands that would have run (argv joined), in order. */
  readonly fixtureChanges: string[] = [];

  constructor() {
    const f = process.env.SECURITY_HOST_FIXTURE;
    if (process.env.NODE_ENV === 'test' && f) {
      try { this.fixture = JSON.parse(fs.readFileSync(f, 'utf8')) as Fixture; }
      catch (e) { this.logger.error(`SECURITY_HOST_FIXTURE unreadable: ${(e as Error).message}`); this.fixture = {}; }
    }
  }

  /** True in a test process: host changes go to the fixture, or nowhere. */
  get isTest(): boolean { return process.env.NODE_ENV === 'test'; }
  get fixtureMode(): boolean { return this.fixture !== null; }

  private npmCache(): string { return path.join(os.tmpdir(), 'rem0te-npm-audit-cache'); }

  /**
   * The directory of the running API's package.json and package-lock.json:
   * two levels up from dist/admin/host-security. In production that is
   * /opt/reboot-remote/api (the generated manifest, `pnpm deploy:manifest`);
   * in a pnpm checkout there is no package-lock.json and npm audit cannot run.
   */
  apiDir(): string | null {
    if (this.fixture) return this.fixture.apiDir ?? null;
    const d = path.resolve(__dirname, '..', '..', '..');
    return fs.existsSync(path.join(d, 'package-lock.json')) ? d : null;
  }

  run(c: ReadCommand, timeoutMs = 10_000): Promise<RunResult> { return this.exec(c, timeoutMs); }

  change(c: ChangeCommand, timeoutMs = 30_000, onLine?: (line: string) => void): Promise<RunResult> {
    if (this.isTest && !this.fixture) return Promise.resolve({ stdout: '', stderr: '', status: -1, refused: 'HOST_CHANGES_OFF_IN_TEST' });
    return this.exec(c, timeoutMs, onLine);
  }

  private exec(c: ReadCommand | ChangeCommand, timeoutMs: number, onLine?: (line: string) => void): Promise<RunResult> {
    const refusedArgs: RunResult = { stdout: '', stderr: 'refused: arguments outside the closed list', status: -1, refused: 'BAD_ARGUMENTS' };
    if (HOSTD_IDS.has(c.id)) {
      const hr = hostdRequestFor(c);
      if (!hr) return Promise.resolve(refusedArgs);
      if (this.fixture) return Promise.resolve(this.fromFixture(c.id, `hostd ${[hr.op, ...hr.args].join(' ')}`, onLine));
      return this.hostd(hr, timeoutMs, onLine);
    }
    const argv = argvFor(c, this.npmCache());
    if (!argv) return Promise.resolve(refusedArgs);
    if (this.fixture) return Promise.resolve(this.fromFixture(c.id, key(argv), onLine));
    const cwd = c.id === 'npm.audit' ? this.apiDir() ?? undefined : undefined;
    return new Promise((resolve) => {
      let proc: ReturnType<typeof spawn>;
      try {
        proc = spawn(argv[0], argv.slice(1), {
          cwd, stdio: ['ignore', 'pipe', 'pipe'], shell: false,
          env: { PATH: '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin', LANG: 'C.UTF-8', HOME: os.tmpdir(), DEBIAN_FRONTEND: 'noninteractive' },
        });
      } catch (e) { resolve({ stdout: '', stderr: (e as Error).message, status: -1 }); return; }
      let stdout = '', stderr = '', done = false, partial = '';
      const cap = (s: string, d: Buffer) => (s.length < 4_000_000 ? s + d.toString() : s);
      proc.stdout?.on('data', (d: Buffer) => {
        stdout = cap(stdout, d);
        if (onLine) { partial += d.toString(); const ls = partial.split('\n'); partial = ls.pop() ?? ''; ls.filter((l) => l.trim()).forEach(onLine); }
      });
      proc.stderr?.on('data', (d: Buffer) => { stderr = cap(stderr, d); if (onLine) d.toString().split('\n').filter((l) => l.trim()).forEach(onLine); });
      const finish = (status: number) => { if (done) return; done = true; clearTimeout(t); if (onLine && partial.trim()) onLine(partial); resolve({ stdout, stderr, status }); };
      const t = setTimeout(() => { proc.kill('SIGTERM'); finish(-1); }, timeoutMs);
      proc.on('close', (code) => finish(code ?? -1));
      proc.on('error', (e) => { stderr += e.message; finish(-1); });
    });
  }

  private fromFixture(id: string, k: string, onLine?: (line: string) => void): RunResult {
    if (CHANGE_IDS.has(id)) this.fixtureChanges.push(k);
    const r = this.fixture?.commands?.[k] ?? this.fixture?.commands?.[`${id}:*`];
    const out = r ?? { stdout: '', stderr: 'no fixture for this command', status: CHANGE_IDS.has(id) ? 0 : 127 };
    if (onLine) for (const l of `${out.stdout}\n${out.stderr}`.split('\n')) if (l.trim()) onLine(l);
    return out;
  }

  /** The socket: HOSTD_SOCKET, or (NODE_ENV=test only) REM0TE_HOSTD_SOCKET for the IPC unit test. */
  private hostdSocket(): string {
    const t = process.env.REM0TE_HOSTD_SOCKET;
    return process.env.NODE_ENV === 'test' && t ? t : HOSTD_SOCKET;
  }

  /**
   * One request to rem0te-hostd: one JSON line out, JSON lines back
   * ({out}/{err} while it runs, then {exit} or {refused}). A helper that is
   * not installed, refuses, or answers anything else is a failure, never a
   * success.
   */
  private hostd(r: HostdRequest, timeoutMs: number, onLine?: (line: string) => void): Promise<RunResult> {
    return new Promise((resolve) => {
      let stdout = '', stderr = '', buf = '', done = false;
      const cap = (s: string, l: string) => (s.length < 4_000_000 ? `${s}${l}\n` : s);
      const sock = net.createConnection(this.hostdSocket());
      const finish = (res: RunResult) => { if (done) return; done = true; clearTimeout(t); sock.destroy(); resolve(res); };
      const t = setTimeout(() => finish({ stdout, stderr: `${stderr}the host helper did not answer in time\n`, status: -1 }), timeoutMs);
      sock.setEncoding('utf8');
      sock.on('connect', () => sock.write(`${JSON.stringify({ op: r.op, args: r.args })}\n`));
      sock.on('data', (d: string) => {
        buf += d;
        if (buf.length > 8_000_000) { finish({ stdout, stderr: `${stderr}the host helper's answer was too long\n`, status: -1 }); return; }
        const ls = buf.split('\n'); buf = ls.pop() ?? '';
        for (const l of ls) {
          if (!l.trim()) continue;
          let m: { out?: unknown; err?: unknown; exit?: unknown; refused?: unknown };
          try { m = JSON.parse(l) as typeof m; } catch { finish({ stdout, stderr: `${stderr}the host helper answered something it should not\n`, status: -1 }); return; }
          if (typeof m.out === 'string') { stdout = cap(stdout, m.out); onLine?.(m.out); }
          else if (typeof m.err === 'string') { stderr = cap(stderr, m.err); onLine?.(m.err); }
          else if (typeof m.exit === 'number' && Number.isInteger(m.exit)) { finish({ stdout, stderr, status: m.exit }); return; }
          else if (typeof m.refused === 'string') { finish({ stdout, stderr: `${stderr}the host helper refused: ${m.refused.slice(0, 40)}\n`, status: -1, refused: 'HOSTD_REFUSED' }); return; }
          else { finish({ stdout, stderr: `${stderr}the host helper answered something it should not\n`, status: -1 }); return; }
        }
      });
      sock.on('error', (e) => finish({ stdout, stderr: `${stderr}the host helper is not reachable (${(e as NodeJS.ErrnoException).code ?? e.message}): install rem0te-hostd (deploy/scripts/install.sh)\n`, status: -1 }));
      sock.on('close', () => finish({ stdout, stderr: `${stderr}the host helper closed the connection without an answer\n`, status: -1 }));
    });
  }

  /** One of FILES, or null when it is missing or this user cannot read it. */
  readFile(id: FileId): string | null {
    const p = FILES[id];
    if (this.fixture) return this.fixture.files?.[p] ?? null;
    try { return fs.readFileSync(p, 'utf8').slice(0, 1_000_000); } catch { return null; }
  }
  exists(id: FileId): boolean {
    const p = FILES[id];
    if (this.fixture) return this.fixture.files ? p in this.fixture.files : false;
    return fs.existsSync(p);
  }
  mtime(id: FileId): Date | null {
    const p = FILES[id];
    if (this.fixture) { const v = this.fixture.mtimes?.[p]; return v ? new Date(v) : null; }
    try { return fs.statSync(p).mtime; } catch { return null; }
  }
  wrapperInstalled(): boolean {
    if (this.fixture) return !!this.fixture.files && F2B_WRAPPER in this.fixture.files;
    return fs.existsSync(F2B_WRAPPER);
  }

  /**
   * The files an sshd `Include` pattern names. Only patterns inside
   * /etc/ssh/sshd_config.d are expanded, and only a trailing `*.conf`-style
   * glob; anything else is reported as one unreadable entry so the parser
   * marks what follows as uncertain rather than guessing.
   */
  sshdInclude(pattern: string): Array<{ path: string; text: string | null }> {
    const abs = path.posix.isAbsolute(pattern) ? pattern : path.posix.join('/etc/ssh', pattern);
    const dir = path.posix.dirname(abs);
    const base = path.posix.basename(abs);
    if (dir !== SSHD_INCLUDE_DIR || !/^[A-Za-z0-9_.*-]+$/.test(base)) return [{ path: abs, text: null }];
    // nosemgrep: javascript.lang.security.audit.detect-non-literal-regexp.detect-non-literal-regexp, semgrep-rules.regex-dos -- the name passed a strict charset and is escaped; only * becomes .* (0.187)
    const re = new RegExp(`^${base.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')}$`);
    let names: string[];
    if (this.fixture) names = this.fixture.dirs?.[dir] ?? [];
    else { try { names = fs.readdirSync(dir); } catch { return [{ path: abs, text: null }]; } }
    return names.filter((n) => re.test(n)).sort().map((n) => {
      const p = path.posix.join(dir, n);
      if (this.fixture) return { path: p, text: this.fixture.files?.[p] ?? null };
      try { return { path: p, text: fs.readFileSync(p, 'utf8').slice(0, 200_000) }; } catch { return { path: p, text: null }; }
    });
  }

  /**
   * The certificate Caddy serves for `domain`, read over loopback with SNI:
   * the service user cannot read Caddy's certificate store, and loopback
   * avoids depending on hairpin NAT. Nothing is sent but the TLS handshake.
   */
  peerCert(domain: string): Promise<PeerCert> {
    if (this.fixture) return Promise.resolve(this.fixture.certs?.[domain] ?? { validTo: null, issuer: null, authorized: false, nameMatches: false, error: 'no fixture' });
    return new Promise((resolve) => {
      // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification, semgrep-rules.no-disable-tls-validation -- reads this host's own certificate over loopback to report it; nothing is sent but the handshake (0.187)
      const s = tls.connect({ host: '127.0.0.1', port: 443, servername: domain, rejectUnauthorized: false, timeout: 5000 }, () => {
        const c = s.getPeerCertificate();
        const nameMatches = !!c && Object.keys(c).length > 0 && tls.checkServerIdentity(domain, c) === undefined;
        const issuer = c?.issuer ? [c.issuer.O, c.issuer.CN].filter(Boolean).join(' ') || null : null;
        resolve({ validTo: c?.valid_to ?? null, issuer, authorized: s.authorized, nameMatches, ...(s.authorized ? {} : { error: String(s.authorizationError ?? '') }) });
        s.end();
      });
      s.on('timeout', () => { s.destroy(); resolve({ validTo: null, issuer: null, authorized: false, nameMatches: false, error: 'timed out' }); });
      s.on('error', (e) => resolve({ validTo: null, issuer: null, authorized: false, nameMatches: false, error: e.message }));
    });
  }

  /**
   * The console's response headers as browsers get them: a GET of /login
   * over loopback port 443 with the public host as SNI and Host, and a GET
   * of / on port 80 to see the redirect. Bodies are discarded.
   */
  probeHeaders(host: string, scheme: 'https' | 'http'): Promise<HeaderProbe> {
    if (this.fixture) return Promise.resolve((scheme === 'https' ? this.fixture.https : this.fixture.http) ?? { status: 0, headers: {}, error: 'no fixture' });
    return new Promise((resolve) => {
      const opts = { host: '127.0.0.1', port: scheme === 'https' ? 443 : 80, path: scheme === 'https' ? '/login' : '/', method: 'GET', headers: { host, 'user-agent': 'rem0te-security-check' }, timeout: 5000 };
      const done = (res: http.IncomingMessage) => {
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) if (v !== undefined) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : v;
        res.resume();
        resolve({ status: res.statusCode ?? 0, headers, location: headers.location ?? null });
      };
      const req = scheme === 'https'
        // nosemgrep: problem-based-packs.insecure-transport.js-node.bypass-tls-verification.bypass-tls-verification, semgrep-rules.no-disable-tls-validation -- probes this host's own headers to report them; no credential is sent (0.187)
        ? https.request({ ...opts, servername: host, rejectUnauthorized: false }, done)
        : http.request(opts, done);
      req.on('timeout', () => { req.destroy(); resolve({ status: 0, headers: {}, error: 'timed out' }); });
      req.on('error', (e) => resolve({ status: 0, headers: {}, error: e.message }));
      req.end();
    });
  }
}
