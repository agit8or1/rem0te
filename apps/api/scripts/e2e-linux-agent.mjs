#!/usr/bin/env node
/**
 * End-to-end proof of the standard Linux agent (0.32), with the real generated
 * script running against a real API and database:
 *
 *   - the Linux installer embeds the agent, a systemd timer (3 minutes), a
 *     0600 device secret and an --uninstall path that removes all of it;
 *   - the agent heartbeats with the secret bound at claim (the Windows claim
 *     flow, unchanged) and its inventory and pending updates land;
 *   - a wrong, missing or world-readable secret is refused, by the server or
 *     by the agent before it sends anything;
 *   - one business's agent cannot write into, or read, another's computer;
 *   - hostile device strings (os-release, hostname, who, df, DMI, package
 *     names) arrive reduced and clamped, and are never evaluated;
 *   - it is read-only: a staged rotation, reinstall, client update or event
 *     log query is not acted on, and the console refuses to stage them;
 *   - "unknown" when there is no apt, dnf or zypper, and no re-asking every
 *     heartbeat after that; dnf and zypper output parsed from stubs;
 *   - installed software (0.119): this host's dpkg database against
 *     `apt-mark showmanual`, then stubbed dpkg-query and rpm (automatic
 *     dependencies left out, hostile names reduced, the 500 cap and its
 *     count, no change history from a cut list, nothing sent without a
 *     package database);
 *   - security checks (0.126, §119): this host's real reads become the six
 *     Linux findings; then stubbed ufw, findmnt, lsblk, apt-config and a
 *     scratch SEC_ROOT (sshd_config with an Include, the kernel's LSM list)
 *     in four worlds: every tool missing, hardened (all pass), weak (all
 *     fail, events recorded, the critical one refused an exception) and
 *     unreadable (not sent, so unknown over the earlier fail); and a caller
 *     with the secret sending facts the server must drop.
 *   - 0.145 (§137): the sudo and wheel member count (getent, never a name),
 *     ClamAV's signature age (not installed is not applicable) and the
 *     configuration management traces the authority is read from: none with
 *     no trace, unknown with a Puppet agent, never an authority named.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-linux-agent.mjs
 *
 * Sandboxed: the agent runs as this user, from a temp directory, with its
 * config, secret, RustDesk config, os-release and DMI files there (the
 * REM0TE_* overrides) and TMPDIR pointing there. Nothing is installed and
 * nothing outside the temp directory is written. It does read this host's
 * /proc, df, who and `apt list --upgradable`, which is the point of the
 * first run: real Linux, not stubs. INTEGRATION + real Linux userland — not
 * an installed endpoint (no systemd unit, no root, no RustDesk).
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, execFileSync } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.LINUX_API_PORT ?? 3241);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ENC_KEY = process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex');
const VERSION = JSON.parse(fs.readFileSync(path.resolve(here, '..', '..', '..', 'version.json'), 'utf8')).version;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-agent-e2e-password-123';
const ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'rem0te-linux-e2e-'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));
// eslint-disable-next-line no-control-regex
const CONTROL = /[\x00-\x1f\x7f]/;

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: ENC_KEY, TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body, raw } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text: raw ? text : undefined };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  // Minting an enrolment token needs a fresh re-authentication (0.33); the
  // step-up rides along on every request of this session, as in the console.
  const u = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
  const su = (u.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (u.status !== 200 || !su) throw new Error(`step-up ${email}: ${u.status} ${await u.text()}`);
  s.cookie += `; step_up=${su[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const encryptPassword = (text) => {
  const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', Buffer.from(ENC_KEY, 'hex'), iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${enc.toString('hex')}`;
};

// ── The sandbox ─────────────────────────────────────────────────────────────
// Tools the agent uses. A "minimal" PATH holds links to these only, so the
// absence of a package manager is real rather than simulated by a flag.
const TOOLS = ['sh', 'curl', 'sed', 'grep', 'awk', 'tr', 'cut', 'head', 'cat', 'wc', 'stat', 'id', 'mktemp', 'rm', 'sleep', 'date', 'uname', 'df', 'readlink', 'nproc', 'hostname', 'sort', 'find'];
const which = (t) => { try { return execFileSync('sh', ['-c', `command -v ${t}`], { encoding: 'utf8' }).trim(); } catch { return ''; } };
const MARK_CMDS = ['rustdesk', 'systemctl', 'apt-get', 'reboot', 'shutdown', 'dpkg', 'yum', 'rpm-ostree', 'bash', 'python3', 'wget'];

function sandbox(name, { secret, rid: rustdeskId }) {
  const dir = path.join(ROOT, name);
  for (const d of ['', 'bin', 'min', 'tmp', 'dmi']) fs.mkdirSync(path.join(dir, d), { recursive: true });
  const markers = path.join(dir, 'markers.log');
  const write = (f, s, mode = 0o600) => { fs.writeFileSync(path.join(dir, f), s); fs.chmodSync(path.join(dir, f), mode); };
  write('agent.conf', `API_BASE=${API}\n`, 0o644);
  write('secret', secret);
  write('RustDesk.toml', `id = '${rustdeskId}'\nenc_id = ''\n`);
  // Marker stubs, first on PATH in every mode: if the agent ever runs one of
  // these, the run is caught writing to markers.log.
  for (const c of MARK_CMDS) {
    fs.writeFileSync(path.join(dir, 'bin', c), `#!/bin/sh\necho "${c} $*" >> '${markers}'\nexit 0\n`);
    fs.chmodSync(path.join(dir, 'bin', c), 0o755);
  }
  // `rpm -q rustdesk` is a legitimate read the agent makes when dpkg has no
  // answer. A host rpm (GitHub's Ubuntu runners ship one) expands its macros
  // through `bash -c`, which would trip the bash marker without the agent
  // running bash at all. So rpm is a stub here: "not installed", as on a host
  // without the package.
  fs.writeFileSync(path.join(dir, 'bin', 'rpm'), '#!/bin/sh\necho "package rustdesk is not installed"\nexit 1\n');
  fs.chmodSync(path.join(dir, 'bin', 'rpm'), 0o755);
  for (const t of TOOLS) { const p = which(t); if (p) fs.symlinkSync(p, path.join(dir, 'min', t)); }
  return { dir, markers, file: (f) => path.join(dir, f) };
}
function stub(sb, name, script, where = 'bin') {
  const p = path.join(sb.dir, where, name);
  // Unlink first: min/ holds symlinks to the real tools, and writing through
  // one would be writing to /usr/bin.
  fs.rmSync(p, { force: true });
  fs.writeFileSync(p, `#!/bin/sh\n${script}\n`, { mode: 0o755, flag: 'wx' });
}
function runAgent(agentPath, sb, { mode = 'real', env = {} } = {}) {
  const PATH = mode === 'real' ? `${sb.dir}/bin:${process.env.PATH}` : `${sb.dir}/bin:${sb.dir}/min`;
  return new Promise((resolve) => {
    const p = spawn(path.join(sb.dir, 'min', 'sh'), [agentPath], {
      cwd: sb.dir,
      env: {
        PATH, HOME: sb.dir, TMPDIR: path.join(sb.dir, 'tmp'), LANG: 'C',
        REM0TE_AGENT_CONF: sb.file('agent.conf'), REM0TE_AGENT_SECRET_FILE: sb.file('secret'),
        REM0TE_RUSTDESK_CONFIG: sb.file('RustDesk.toml'), ...env,
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let out = ''; p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { out += d; });
    p.on('exit', (c) => resolve({ code: c, out }));
  });
}
const markers = (sb) => (fs.existsSync(sb.markers) ? fs.readFileSync(sb.markers, 'utf8') : '');
const tmpEmpty = (sb) => fs.readdirSync(path.join(sb.dir, 'tmp')).length === 0;

const inv = (id) => prisma.endpointInventory.findUnique({ where: { endpointId: id } });
const ep = (id) => prisma.endpoint.findUnique({ where: { id }, include: { rustdeskNode: true } });
const cmds = (id) => prisma.endpointCommand.findMany({ where: { endpointId: id }, orderBy: { createdAt: 'asc' } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  // The installer embeds the relay host; a scratch database seeded without one gets a placeholder nothing dials.
  const ts = await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!ts) throw new Error('seed the scratch database first: no tenant settings');
  if (!ts.rustdeskRelayHost || !ts.rustdeskPublicKey) {
    await prisma.tenantSettings.update({
      where: { id: ts.id },
      data: { rustdeskRelayHost: ts.rustdeskRelayHost || 'relay.scratch.example.com', rustdeskPublicKey: ts.rustdeskPublicKey || randomBytes(32).toString('base64') },
    });
  }
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): businesses Acme and Birch, one owner each');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LX Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LX Birch ${sfx}` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => prisma.user.create({ data: { email: `lx-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LX', lastName: tag, status: 'ACTIVE' } });
  const owen = await mkUser('owen-acme'), bea = await mkUser('bea-birch');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });
  check(true, `temp directory ${ROOT}`);

  // Someone else's API on this port would answer for ours, against another database.
  const busy = await fetch(`${API}/health`).then(() => true, () => false);
  if (busy) throw new Error(`port ${PORT} is already in use; set LINUX_API_PORT to a free port`);
  startApi();
  await waitUp();
  const S = { owen: await login(owen.email), bea: await login(bea.email) };

  // ── Installer ────────────────────────────────────────────────────────────
  section('The installer embeds the agent, a 3-minute timer, a 0600 secret and an uninstall path');
  const mint = async (s, businessId) => {
    const r = await req('POST', '/enrollment/tokens', { s, body: { businessId } });
    if (r.status !== 201 && r.status !== 200) throw new Error(`token: ${msg(r)}`);
    return r.data.token;
  };
  const tokA = await mint(S.owen, acme.id);
  let r = await req('GET', `/public/install/linux/${tokA}`, { raw: true });
  const installer = r.text ?? '';
  check(r.status === 200 && installer.startsWith('#!/usr/bin/env bash'), 'GET /public/install/linux/<token> serves a bash installer', msg(r));
  const instPath = path.join(ROOT, 'install.sh'); fs.writeFileSync(instPath, installer);
  let syntax = ''; try { execFileSync('bash', ['-n', instPath], { stdio: 'pipe' }); } catch (e) { syntax = String(e.stderr); }
  check(!syntax, 'the installer parses (bash -n)', syntax);
  const m = installer.match(/<<'REM0TE_AGENT_EOF'\n([\s\S]*?\n)REM0TE_AGENT_EOF\n/);
  check(!!m, 'the agent is embedded in a quoted heredoc (nothing in it is expanded at install)');
  const agentText = m?.[1] ?? '';
  const agentPath = path.join(ROOT, 'rem0te-agent'); fs.writeFileSync(agentPath, agentText, { mode: 0o755 });
  for (const [sh, args] of [['sh', ['-n']], ['dash', ['-n']], ['bash', ['-n']], ['bash', ['--posix', '-n']], ['busybox', ['sh', '-n']]]) {
    if (!which(sh)) { check(true, `${sh} not installed here — skipped`); continue; }
    let err = ''; try { execFileSync(sh, [...args, agentPath], { stdio: 'pipe' }); } catch (e) { err = String(e.stderr || e.message); }
    check(!err, `the generated agent parses: ${sh} ${args.join(' ')}`, err);
  }
  check(agentText.includes(`AGENT_VERSION='${VERSION}'`), `the agent reports platform version ${VERSION}`);
  check(/OnUnitActiveSec=3min/.test(installer) && /systemctl enable --now rem0te-agent\.timer/.test(installer), 'rem0te-agent.timer runs every 3 minutes and is enabled');
  check(/ExecStart=\/bin\/sh \/usr\/local\/lib\/rem0te\/rem0te-agent/.test(installer) && /ProtectSystem=full/.test(installer) && /NoNewPrivileges=yes/.test(installer), 'the service runs the agent under ProtectSystem=full and NoNewPrivileges');
  check(/umask 077; printf '%s' "\$\{AGENT_SECRET\}" > "\$\{AGENT_STATE\}"/.test(installer) && /chmod 600 "\$\{AGENT_STATE\}"/.test(installer) && /chown root:root "\$\{AGENT_STATE\}"/.test(installer), 'the device secret is written under umask 077, then chown root and chmod 600');
  check(installer.indexOf('[ "$EUID" -eq 0 ]') < installer.indexOf('AGENT_STATE='), 'the installer checks for root before writing the secret');
  const un = installer.slice(installer.indexOf('--uninstall" ]; then'), installer.indexOf('exit 0\nfi'));
  check(/disable --now rem0te-agent\.timer/.test(un) && /rm -f \/etc\/systemd\/system\/rem0te-agent\.timer \/etc\/systemd\/system\/rem0te-agent\.service/.test(un)
    && /rm -f \/usr\/local\/lib\/rem0te\/rem0te-agent \/etc\/rem0te-agent\.conf \/etc\/rem0te-agent\.secret/.test(un), '--uninstall disables the timer and removes the units, the script, the config and the secret', un.slice(0, 300));
  check(/\$\{1:-\}" = "--uninstall"/.test(installer) && installer.indexOf('--uninstall" ]; then') < installer.indexOf('PERM_PW='), '--uninstall is handled before anything is installed or generated');

  // ── Claim and first heartbeat (real tools) ─────────────────────────────────
  section('Claim (the Windows claim flow) and a first run against this host\'s real /proc, df, who and apt');
  const A = { rid: rid(), secret: randomBytes(32).toString('base64url') };
  r = await req('POST', '/enrollment/claim', { body: { token: tokA, rustdeskId: A.rid, hostname: 'acme-web', platform: 'linux', password: 'Perm2Pass9', agentSecret: A.secret } });
  check(r.status === 200, 'the installer\'s claim body is accepted', msg(r));
  A.id = r.data?.endpoint?.id;
  const nodeA = await prisma.rustdeskNode.findUnique({ where: { rustdeskId: A.rid } });
  check(nodeA?.agentSecretHash === sha(A.secret) && nodeA.endpointId === A.id, 'the claim bound the device secret to the new computer');
  const sbA = sandbox('acme', A);

  let run = await runAgent(agentPath, sbA, { mode: 'real' });
  check(run.code === 0 && /heartbeat ok; 2 command\(s\) answered/.test(run.out), 'the agent heartbeats and answers the two automatic collections in the same run', run.out);
  let e = await ep(A.id), i = await inv(A.id);
  const osr = fs.readFileSync('/etc/os-release', 'utf8').match(/^PRETTY_NAME=(.*)$/m)?.[1]?.replace(/^"|"$/g, '') ?? '';
  const host = os.hostname().split('.')[0].replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64);
  check(e.platform === 'linux' && e.agentVersion === VERSION && e.updateChannel === 'legacy', 'platform linux, agent version reported, channel recorded as legacy (never signed)', JSON.stringify({ p: e.platform, v: e.agentVersion, c: e.updateChannel }));
  // 0.305.1 (§210, linux.worker-identity-across-rotation): it reports that it keeps its enrolment identity across a rotation.
  const idp = (await prisma.rustdeskNode.findFirst({ where: { endpointId: A.id }, select: { enrolmentIdentityProtocol: true, secretRotationProtocol: true } }));
  check(idp?.enrolmentIdentityProtocol === 1 && idp.secretRotationProtocol === 1, 'it reports device-secret rotation and the enrolment identity (agentEnrolmentIdentity 1)', JSON.stringify(idp));
  check(e.hostname === host && e.osVersion === osr.replace(/["\\]/g, '').slice(0, 64), `hostname and OS from this host (${host}, ${osr})`, `${e.hostname} / ${e.osVersion}`);
  check(i?.osCaption === e.osVersion && i?.osBuild === os.release() && i?.osArch === execFileSync('uname', ['-m'], { encoding: 'utf8' }).trim(), 'inventory: OS release, kernel (as build) and architecture', JSON.stringify({ c: i?.osCaption, b: i?.osBuild, a: i?.osArch }));
  check(i?.cpuThreads === os.cpus().length && !!i?.cpuModel && os.cpus()[0].model.replace(/\s+/g, ' ').includes(i.cpuModel.replace(/\s+/g, ' ').slice(0, 20)), `inventory: CPU model and ${os.cpus().length} threads`, JSON.stringify({ m: i?.cpuModel, t: i?.cpuThreads }));
  const memMb = Math.round(os.totalmem() / 1048576);
  check(Math.abs((i?.memoryTotalMb ?? 0) - memMb) <= Math.max(16, memMb * 0.01) && i.memoryFreeMb > 0 && i.memoryFreeMb <= i.memoryTotalMb, `memory: ${i?.memoryFreeMb} MB available of ${i?.memoryTotalMb} MB (node: ${memMb})`);
  check(typeof i?.cpuLoadPercent === 'number' && i.cpuLoadPercent >= 0 && i.cpuLoadPercent <= 100, `CPU load ${i?.cpuLoadPercent}% from /proc/stat`);
  check(Math.abs((i?.uptimeSeconds ?? -1e9) - os.uptime()) < 600 && i.lastBootAt && Math.abs(i.lastBootAt.getTime() - (Date.now() - os.uptime() * 1000)) < 600_000, `uptime ${i?.uptimeSeconds}s and last boot ${i?.lastBootAt?.toISOString()}`);
  const disks = Array.isArray(i?.disks) ? i.disks : [];
  check(disks.some((d) => d.drive === '/' && d.totalBytes > 0 && d.freeBytes >= 0) && i.systemDiskTotalMb > 0 && i.systemDiskFreeMb >= 0, `disks from df (${disks.map((d) => d.drive).join(', ')}), system disk ${i?.systemDiskFreeMb} MB free`);
  check(disks.every((d) => !/^(tmpfs|devtmpfs|squashfs|overlay)$/.test(d.fsType ?? '')), 'pseudo filesystems are left out');
  // Metric history (0.33): the real script's heartbeat and inventory pass land as history.
  const ms = await prisma.endpointMetricSample.findMany({ where: { endpointId: A.id } });
  const expMem = Math.round(((i.memoryTotalMb - i.memoryFreeMb) / i.memoryTotalMb) * 1000) / 10;
  check(ms.length === 1 && ms[0].cpu === i.cpuLoadPercent && Math.abs(ms[0].memory - expMem) < 0.06 && ms[0].disk > 0 && ms[0].disk <= 100,
    `metric history: one sample, cpu ${ms[0]?.cpu}%, memory ${ms[0]?.memory}% used, system disk ${ms[0]?.disk}% used`, JSON.stringify(ms));
  const vs = await prisma.endpointDiskSample.findMany({ where: { endpointId: A.id } });
  check(vs.length === disks.filter((d) => d.totalBytes > 0 && d.freeBytes !== null && d.freeBytes <= d.totalBytes).length && vs.some((v) => v.drive === '/'),
    `metric history: one volume sample per reported mount (${vs.map((v) => v.drive).join(', ')})`);
  const whoUsers = [...new Set(execFileSync('who', { encoding: 'utf8' }).split('\n').map((l) => l.split(/\s+/)[0]).filter(Boolean))].join(', ');
  check((i?.loggedOnUser ?? '') === whoUsers.slice(0, 128), `logged-on users from who: "${whoUsers}"`, `stored "${i?.loggedOnUser}"`);
  const aptN = (() => { try { return execFileSync('apt', ['list', '--upgradable'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).split('\n').filter((l) => l.includes('[upgradable from:')).length; } catch { return null; } })();
  let c = await cmds(A.id);
  check(c.length === 2 && c.every((x) => x.status === 'SUCCEEDED'), 'INVENTORY_REFRESH and UPDATE_SCAN both SUCCEEDED', JSON.stringify(c.map((x) => [x.type, x.status, x.error])));
  check(aptN !== null && i?.pendingUpdateCount === Math.min(aptN, 100) && i.updatesCheckedAt, `pending updates from apt list --upgradable: ${i?.pendingUpdateCount} (apt says ${aptN})`);
  // Installed software (0.119): this host's own dpkg database, against apt's own answer.
  const manualN = (() => { try { return execFileSync('apt-mark', ['showmanual'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).split('\n').filter(Boolean).length; } catch { return null; } })();
  const sw0 = Array.isArray(i?.software) ? i.software : [];
  check(manualN !== null && Math.abs((i?.softwareCount ?? -99) - manualN) <= 2 && sw0.length === Math.min(i.softwareCount, 500) && sw0.every((x) => x.name && !/["\\]/.test(x.name)),
    `installed software from dpkg, apt's automatic dependencies left out: ${i?.softwareCount} (apt-mark showmanual says ${manualN}), ${sw0.length} listed`);
  check(sw0.every((x, k) => k === 0 || sw0[k - 1].name.localeCompare(x.name) <= 0) && sw0.every((x) => !/</.test(x.publisher ?? '')), 'sorted by name, and no maintainer e-mail address kept', JSON.stringify(sw0.slice(0, 3)));
  check(!markers(sbA) && tmpEmpty(sbA), 'nothing on the marker list ran, and the agent cleaned its temp directory', markers(sbA));
  const sec = sbA.file('secret');
  check(!run.out.includes(A.secret) && !/agentSecret/.test(run.out), 'the secret never appears in the agent\'s output');
  check(fs.statSync(sec).mode % 0o1000 === 0o600, 'the secret file is still 0600');

  // ── Hostile strings, stubbed tools ─────────────────────────────────────────
  section('Hostile device strings are reduced before they leave, and never evaluated');
  const pwn = sbA.file('PWNED');
  fs.writeFileSync(sbA.file('os-release'), `NAME=x\nPRETTY_NAME="Evil\\" OS\x07 \x1b[31m$(touch ${pwn}) \`touch ${pwn}\` ${'A'.repeat(200)}"\n`);
  stub(sbA, 'hostname', `printf 'evil&calc"x\\\\y\\n.example.com'`);
  stub(sbA, 'who', `printf 'bob;rm\\tpts/0\\nalice    pts/1\\n"x\\\\    tty1\\nalice  pts/2\\n'`);
  stub(sbA, 'df', `case "$*" in *T*) printf 'Filesystem Type 1024-blocks Used Available Capacity Mounted on\\n/dev/sda1 ext4 1000 400 600 40%% /\\n/dev/sdb1 xfs 2000000 1 1999999 1%% /mnt/da"ta\\\\ with spaces and more\\ntmpfs tmpfs 10 0 10 0%% /run\\n';; *) printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\\n/dev/sda1 1000 400 600 40%% /\\n';; esac`, 'min');
  // dpkg-query: RustDesk's version when asked for it; the installed list when
  // asked with a format. An automatic dependency (apt's extended_states), a
  // removed package with its configuration left ("rc"), a held one ("hi"), a
  // Multi-Arch: same package and a hostile name.
  stub(sbA, 'dpkg-query', `case "$*" in *showformat*) printf 'ii \\tnginx\\t1.24.0-2ubuntu7\\tUbuntu Developers <ubuntu-devel@lists.ubuntu.com>\\nii \\tlibnginx-mod\\t1.24.0\\tUbuntu Developers <x@y>\\nrc \\toldpkg\\t1.0\\tSomeone\\nhi \\tpostgresql-16\\t16.4-1\\tDebian PostgreSQL Maintainers <a@b>\\nii \\tlibc6:amd64\\t2.39-0ubuntu8\\tUbuntu Developers <c@d>\\nii \\tlibssl3:amd64\\t3.0.13\\tUbuntu Developers <e@f>\\nii \\tev"il\\\\pkg$(touch ${pwn})\\t1.0\\tMal "Q" <m@m>\\n';; *) printf 'rustdesk\\t1.4.2\\n';; esac`, 'min');
  fs.writeFileSync(sbA.file('extended_states'), 'Package: libnginx-mod\nArchitecture: amd64\nAuto-Installed: 1\n\nPackage: libssl3\nArchitecture: amd64\nAuto-Installed: 1\n\nPackage: nginx\nArchitecture: amd64\nAuto-Installed: 0\n');
  stub(sbA, 'dpkg', 'exit 0', 'min');
  // 0.240 (dm.printer-inventory): lpstat with credentials in its device URIs,
  // a job in progress and a hostile queue name. Anything but -p -d -v (a job
  // list, -o or -W) is caught on the marker list.
  stub(sbA, 'lpstat', `case "$*" in "-p -d -v") ;; *) echo "lpstat $*" >> '${sbA.markers}'; exit 1;; esac
printf 'printer Office_HP is idle.  enabled since Mon 01 Jan 2026 09:00:00 AM UTC\\n\\tready to print\\nprinter Lab-Canon now printing Lab-Canon-42.  enabled since Mon 01 Jan 2026\\nprinter Ev"il\\\\q disabled since Tue 02 Jan 2026 -\\n\\tPaused by alice\\nsystem default destination: Office_HP\\ndevice for Office_HP: ipp://alice:hunter2@10.0.0.5/ipp/print\\ndevice for Lab-Canon: usb://Canon/LBP?serial=XYZ123\\ndevice for Ev"il\\\\q: smb://bob:pa55@fs01/printer\\n'`, 'min');
  stub(sbA, 'apt', `printf 'Listing...\\nopenssl/noble-updates,noble-security 3.0.13-0ubuntu3.5 amd64 [upgradable from: 3.0.13-0ubuntu3.4]\\ncurl/noble-updates 8.5.0-2ubuntu10.6 amd64 [upgradable from: 8.5.0-2ubuntu10.5]\\nev"il\\\\pkg$(touch ${pwn})/noble 1.0 all [upgradable from: 0.9]\\n'`, 'min');
  fs.writeFileSync(sbA.file('dmi/sys_vendor'), 'Acme "Quoted" \\ Vendor\x07\n');
  fs.writeFileSync(sbA.file('dmi/product_name'), 'Model\tX\n');
  fs.writeFileSync(sbA.file('dmi/chassis_type'), '9\n');
  fs.writeFileSync(sbA.file('dmi/bios_date'), '03/14/2024\n');
  // `dpkg` is a marker command in bin/, but here a stub in min/: bin/ comes
  // first, so drop the marker for this run.
  fs.rmSync(sbA.file('bin/dpkg'));
  r = await req('POST', `/endpoints/${A.id}/inventory/refresh`, { s: S.owen });
  check(r.status === 200 || r.status === 201, 'the owner asks for a refresh', msg(r));
  fs.writeFileSync(sbA.file('mounts'), '/dev/sda1 / ext4 rw,relatime 0 0\n/dev/sdb1 /mnt/da"ta\\134\\040with\\040spaces\\040and\\040more xfs ro,noatime 0 0\ntmpfs /run tmpfs rw,nosuid 0 0\n');
  run = await runAgent(agentPath, sbA, { mode: 'minimal', env: { REM0TE_OS_RELEASE: sbA.file('os-release'), REM0TE_DMI_DIR: sbA.file('dmi'), REM0TE_APT_STATES: sbA.file('extended_states'), REM0TE_PROC_MOUNTS: sbA.file('mounts') } });
  check(run.code === 0 && /2 command\(s\) answered/.test(run.out), 'the run is accepted (every field within the heartbeat limits)', run.out);
  e = await ep(A.id); i = await inv(A.id);
  check(!fs.existsSync(pwn), 'no $( ) or backtick in os-release or a package name was evaluated');
  check(e.hostname === 'evilcalcxy', `hostname reduced to the inert charset: "${e.hostname}"`);
  check(!CONTROL.test(e.osVersion) && !/["\\]/.test(e.osVersion) && e.osVersion.length <= 64 && e.osVersion.startsWith('Evil OS'), `OS name: no control characters, quotes or backslashes, ≤64: "${e.osVersion}"`);
  check(i.loggedOnUser === 'bobrm, alice, x', `users from who, reduced and de-duplicated: "${i.loggedOnUser}"`);
  const d2 = i.disks;
  check(d2.length === 2 && d2[1].drive === '/mnt/data with spaces and more' && d2[1].fsType === 'xfs' && d2[1].totalBytes === 2048000000 && !d2.some((d) => d.fsType === 'tmpfs'), `disks: mount points stripped, kept whole up to 64 characters (0.300), tmpfs dropped: ${JSON.stringify(d2.map((d) => d.drive))}`);
  // 0.300 (mon.posix-volume-readonly-flag): from the mount table's options; \040 is a space there.
  check(d2[0].readOnly === false && d2[1].readOnly === true, `disks: read-only from the mount table (/ rw, the data mount ro): ${JSON.stringify(d2.map((d) => [d.drive, d.readOnly]))}`);
  check(i.manufacturer === 'Acme Quoted  Vendor' && i.model === 'ModelX' && i.chassisType === 'Laptop' && i.biosDate?.toISOString().startsWith('2024-03-14'), `DMI fields reduced: ${JSON.stringify([i.manufacturer, i.model, i.chassisType, i.biosDate])}`);
  const pend = i.pendingUpdates;
  check(i.pendingUpdateCount === 3 && pend[0].title === 'openssl 3.0.13-0ubuntu3.5 (installed 3.0.13-0ubuntu3.4)' && pend[0].severity === 'Security' && !pend[1].severity, 'apt list parsed: title with both versions, Security from a -security pocket', JSON.stringify(pend));
  check(!/["\\]/.test(pend[2].title) && !CONTROL.test(pend[2].title), `a hostile package name arrives as inert text: "${pend[2]?.title}"`);
  check(e.rustdeskNode.version === '1.4.2', 'RustDesk version from the package database (dpkg-query)', e.rustdeskNode.version);
  const swA = (i.software ?? []).map((x) => `${x.name}|${x.version ?? ''}|${x.publisher ?? ''}`);
  check(i.softwareCount === 4 && swA.length === 4 && swA.includes('nginx|1.24.0-2ubuntu7|Ubuntu Developers') && swA.includes('postgresql-16|16.4-1|Debian PostgreSQL Maintainers') && swA.includes('libc6:amd64|2.39-0ubuntu8|Ubuntu Developers'),
    'dpkg: installed and held packages listed, the maintainer without the e-mail address', JSON.stringify(swA));
  check(!swA.some((x) => /^(libnginx-mod|libssl3|oldpkg)/.test(x)), 'apt\'s automatic dependencies (with and without an architecture) and a removed package are left out', JSON.stringify(swA));
  const evil = swA.find((x) => x.startsWith('ev'));
  check(!!evil && !/["\\]/.test(evil) && !CONTROL.test(evil), `a hostile package name arrives as inert text: "${evil}"`);
  const pr = Object.fromEntries((i.printers ?? []).map((p) => [p.name, p]));
  check(i.printers?.length === 3 && pr.Office_HP?.status === 'idle' && pr.Office_HP.isDefault === true && pr.Office_HP.port === 'ipp' && pr.Office_HP.network === true,
    'printers from lpstat: name, state, default and the device URI\'s scheme as the port', JSON.stringify(i.printers));
  check(pr['Lab-Canon']?.status === 'printing' && pr['Lab-Canon'].port === 'usb' && pr['Lab-Canon'].network === false && pr['Lab-Canon'].isDefault === false, 'a USB queue is local, and printing');
  check(pr.Evilq?.status === 'disabled' && pr.Evilq.port === 'smb' && pr.Evilq.network === true, 'a hostile queue name arrives inert', JSON.stringify(Object.keys(pr)));
  check(!/hunter2|alice|pa55|bob|XYZ123|Lab-Canon-42/.test(JSON.stringify(i.printers)), 'no credential, serial, job or reason from lpstat leaves the computer', JSON.stringify(i.printers));
  check(!markers(sbA), 'nothing on the marker list ran', markers(sbA));

  section('The server reduces device strings too, for a caller holding the secret but not using the agent');
  r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: A.rid, agentSecret: A.secret, hostname: 'srv\u0007side\nname', osVersion: 'Linux\u001b[2J\r\nOS', platform: 'linux', agentVersion: VERSION } });
  e = await ep(A.id);
  check(r.status === 200 && e.hostname === 'srv side name' && e.osVersion === 'Linux [2J OS' && e.rustdeskNode.hostname === 'srv side name', `stored as "${e.hostname}" / "${e.osVersion}"`, msg(r));

  // ── Read-only ──────────────────────────────────────────────────────────────
  section('Read-only: nothing the server stages is acted on, and the console refuses to stage it');
  r = await req('POST', `/endpoints/${A.id}/rotate-credential`, { s: S.owen });
  check(r.status === 400 && code(r) === 'LINUX_AGENT_READ_ONLY', 'rotating the password from the console is refused for Linux', msg(r));
  r = await req('POST', `/endpoints/${A.id}/reinstall-agent`, { s: S.owen });
  check(r.status === 400 && code(r) === 'LINUX_AGENT_READ_ONLY', 'reinstalling from the console is refused for Linux', msg(r));
  r = await req('POST', `/endpoints/${A.id}/event-log`, { s: S.owen, body: { logName: 'System' } });
  check(r.status === 400 && code(r) === 'LINUX_AGENT_READ_ONLY', 'an event-log query is refused for Linux', msg(r));
  r = await req('POST', `/endpoints/${A.id}/diagnostics/runs`, { s: S.owen, body: { key: 'disk_space' } });
  check(r.status === 400 && code(r) === 'DIAGNOSTIC_OS_UNSUPPORTED', 'a catalog diagnostic is refused for Linux (unchanged, Windows-only)', msg(r));
  // Staged anyway, straight in the database, as an older server or a bug would.
  await prisma.rustdeskNode.update({ where: { rustdeskId: A.rid }, data: { pendingPassword: encryptPassword('Rotated123'), pendingPasswordAt: new Date(), reinstallRequestedAt: new Date(), updateRequestedAt: new Date(), updateTargetVersion: '9.9.9' } });
  const evq = await prisma.endpointCommand.create({ data: { endpointId: A.id, tenantId: tenant.id, customerId: acme.id, type: 'EVENT_LOG_QUERY', params: { logName: 'System', levels: [], maxEvents: 5, sinceHours: 1, providerName: null }, requestedById: owen.id, expiresAt: new Date(Date.now() + 30 * 60_000) } });
  fs.writeFileSync(sbA.file('bin/dpkg'), `#!/bin/sh\necho "dpkg $*" >> '${sbA.markers}'\nexit 0\n`, { mode: 0o755, flag: 'wx' });
  stub(sbA, 'hostname', 'echo acme-web');
  const rotateResp = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: A.rid, agentSecret: A.secret, platform: 'linux' } });
  check(!!rotateResp.data?.rotate?.password, 'the heartbeat response does carry the staged rotation (the agent must ignore it)', JSON.stringify(rotateResp.data).slice(0, 300));
  run = await runAgent(agentPath, sbA, { mode: 'minimal' });
  const nodeAfter = await prisma.rustdeskNode.findUnique({ where: { rustdeskId: A.rid } });
  check(run.code === 0 && !markers(sbA), 'the agent ran nothing (rustdesk, systemctl, apt-get, dpkg, bash, python3, wget, reboot are all markers)', markers(sbA) || run.out);
  // (The reinstall flag clears by itself here: the server drops a dispatched
  // reinstall once the reported agent matches its version, as for Windows.)
  check(!!nodeAfter.pendingPassword && nodeAfter.updateTargetVersion === '9.9.9' && !!nodeAfter.updateRequestedAt, 'the rotation was never confirmed and the client update is still pending (nothing was applied)', JSON.stringify({ p: !!nodeAfter.pendingPassword, u: nodeAfter.updateTargetVersion }));
  const evAfter = await prisma.endpointCommand.findUnique({ where: { id: evq.id } });
  check(evAfter.status === 'FAILED' && /Windows-only/.test(evAfter.error ?? ''), 'the event-log query is answered as failed, Windows-only — not left to expire', JSON.stringify([evAfter.status, evAfter.error]));
  await prisma.rustdeskNode.update({ where: { rustdeskId: A.rid }, data: { pendingPassword: null, pendingPasswordAt: null, reinstallRequestedAt: null, updateRequestedAt: null, updateTargetVersion: null } });

  // ── Wrong or missing secret ───────────────────────────────────────────────
  section('A wrong, missing or exposed secret is refused');
  const rejBefore = await prisma.activityLog.count({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', resourceId: A.id } });
  fs.writeFileSync(sec, randomBytes(32).toString('base64url'));
  stub(sbA, 'hostname', 'echo attacker-host');
  run = await runAgent(agentPath, sbA, { mode: 'minimal' });
  e = await ep(A.id);
  check(run.code === 0 && /HTTP 401/.test(run.out), 'a wrong secret: the server answers 401 and the agent says why', run.out);
  check(e.hostname !== 'attacker-host', 'nothing it said was written (hostname unchanged)');
  check(await prisma.activityLog.count({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', resourceId: A.id } }) === rejBefore + 1, 'the refusal is audited (ENDPOINT_HEARTBEAT_REJECTED)');
  fs.rmSync(sec);
  run = await runAgent(agentPath, sbA, { mode: 'minimal' });
  check(run.code === 1 && /no device secret/.test(run.out), 'a missing secret: the agent refuses locally', run.out);
  fs.writeFileSync(sec, A.secret); fs.chmodSync(sec, 0o644);
  run = await runAgent(agentPath, sbA, { mode: 'minimal' });
  check(run.code === 1 && /mode 644/.test(run.out), 'a world-readable secret: the agent refuses to use it', run.out);
  fs.chmodSync(sec, 0o600);
  check(await prisma.activityLog.count({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', resourceId: A.id } }) === rejBefore + 1, 'neither local refusal sent a request');
  r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: A.rid, hostname: 'no-secret', platform: 'linux' } });
  check(r.status === 401 && (await ep(A.id)).hostname !== 'no-secret', 'a heartbeat with no secret for a bound computer: 401, nothing written', msg(r));
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: A.rid, agentSecret: randomBytes(24).toString('base64url'), commandId: 'x', ok: true, inventory: { osCaption: 'forged' } } });
  check(r.status === 401, 'a command result with a wrong secret: 401', msg(r));
  fs.writeFileSync(sbA.file('agent.conf'), 'API_BASE=http://example.com/api/v1\n');
  run = await runAgent(agentPath, sbA, { mode: 'minimal' });
  check(run.code === 1 && /not an https URL/.test(run.out), 'plain http to anything but this machine is refused', run.out);
  fs.writeFileSync(sbA.file('agent.conf'), `API_BASE=${API}\n`);
  // Recover: the right secret again clears the candidate recorded above.
  stub(sbA, 'hostname', 'echo acme-web');
  run = await runAgent(agentPath, sbA, { mode: 'minimal' });
  e = await ep(A.id);
  check(run.code === 0 && /heartbeat ok/.test(run.out) && e.hostname === 'acme-web' && !e.rustdeskNode.candidateSecretHash, 'with the bound secret back, it reports again and the candidate is cleared', run.out);

  // ── Offline metric buffer (0.298, agent.offline-metric-buffer-posix) ──────
  section('Offline metric buffer (0.298): readings kept while the server cannot be reached, sent with the next heartbeat, corrected and clamped by the server');
  {
    const stateDir = sbA.file('state');
    const bufFile = path.join(stateDir, 'metric-buffer');
    // Never follow a pre-existing link or truncate a file created by another writer.
    const seedBuffer = (data) => fs.writeFileSync(bufFile, data, { flag: 'wx', mode: 0o600 });
    const clock = sbA.file('clock');
    const realDate = which('date');
    // The device clock: an absolute epoch, or "+N" for this host's clock N seconds fast. Only the agent's two own
    // formats are faked; every other date call (the boot time) is the real one.
    stub(sbA, 'date', `T=$(cat '${clock}')\ncase "$T" in +*) T=$(( $('${realDate}' -u +%s) + $(printf '%s' "$T" | tr -d +) ));; esac\ncase "$*" in "-u +%s") echo "$T";; "-u +%Y-%m-%dT%H:%M:%SZ") exec '${realDate}' -u -d "@$T" +%Y-%m-%dT%H:%M:%SZ;; *) exec '${realDate}' "$@";; esac`);
    const env = { REM0TE_AGENT_ROT_DIR: stateDir };
    const conf = sbA.file('agent.conf');
    const dead = await new Promise((res) => { const srv = net.createServer(); srv.listen(0, '127.0.0.1', () => { const p = srv.address().port; srv.close(() => res(p)); }); });
    const lines = () => (fs.existsSync(bufFile) ? fs.readFileSync(bufFile, 'utf8').split('\n').filter(Boolean) : []);
    const samplesNear = async (sec, tol = 5) => prisma.endpointMetricSample.findMany({ where: { endpointId: A.id, at: { gte: new Date((sec - tol) * 1000), lte: new Date((sec + tol) * 1000) } } });
    const FAST = 600;
    const t0 = Math.floor(Date.now() / 1000) - 7200;
    fs.writeFileSync(conf, `API_BASE=http://127.0.0.1:${dead}/api/v1\n`);
    const before = await prisma.endpointMetricSample.count({ where: { endpointId: A.id } });
    for (let k = 0; k < 5; k++) {
      fs.writeFileSync(clock, String(t0 + FAST + k * 180));
      run = await runAgent(agentPath, sbA, { mode: 'real', env });
    }
    const st = fs.statSync(stateDir), bf = fs.existsSync(bufFile) ? fs.statSync(bufFile) : null;
    check(run.code === 0 && /heartbeat failed \(HTTP 000\)/.test(run.out) && lines().length === 6 && lines()[0] === 'v1 0'
      && lines().slice(1).every((l, k) => l.startsWith(`${t0 + FAST + k * 180} `) && /^\d+ \d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ( (\d+|-)){5}$/.test(l)),
    'five failed heartbeats: five readings kept, stamped with the device clock, in the buffer\'s own format', lines().join(' | ') + ' / ' + run.out.slice(0, 300));
    check((st.mode & 0o777) === 0o700 && bf && (bf.mode & 0o777) === 0o600 && bf.uid === process.getuid(), 'the buffer is this account\'s, mode 600, in a mode 700 directory', JSON.stringify({ dir: (st.mode & 0o777).toString(8), file: bf ? (bf.mode & 0o777).toString(8) : null }));
    fs.writeFileSync(clock, String(t0 + FAST + 4 * 180 + 30));
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    check(run.code === 0 && lines().length === 6, 'a reading 30 s after the last is not kept (one at most every 55 s)', String(lines().length));
    check((await prisma.endpointMetricSample.count({ where: { endpointId: A.id } })) === before, 'nothing reached the server while it could not be reached');
    // Back online, with this computer's clock ten minutes fast: the server moves each reading by sentAt's error.
    fs.writeFileSync(conf, `API_BASE=${API}\n`);
    fs.writeFileSync(clock, `+${FAST}`);
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    const placed = [];
    for (let k = 0; k < 5; k++) placed.push((await samplesNear(t0 + k * 180)).length);
    const wrong = [];
    for (let k = 0; k < 5; k++) wrong.push((await samplesNear(t0 + FAST + k * 180, 30)).length);
    check(run.code === 0 && /heartbeat ok/.test(run.out) && !fs.existsSync(bufFile), 'the next heartbeat that goes carries them, and the buffer is gone once the server took it', run.out.slice(0, 300));
    check(placed.every((n) => n === 1) && wrong.every((n) => n === 0), 'each reading lands where it was taken: the server corrected the device clock\'s ten minutes (sentAt), none at the device\'s own time', JSON.stringify({ placed, wrong }));
    // The server's bounds, through the real agent: older than 24 hours dropped (and still cleared), 120 a heartbeat.
    const now = Math.floor(Date.now() / 1000);
    const iso = (sec) => new Date(sec * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
    const old = [now - 30 * 3600, now - 29 * 3600];
    const recent = Array.from({ length: 128 }, (_, k) => now - 20 * 3600 + k * 120);
    seedBuffer(['v1 7', ...[...old, ...recent].map((sec, k) => `${sec} ${iso(sec)} ${k % 101} 8000 4000 100000 60000`)].join('\n') + '\n');
    fs.writeFileSync(clock, '+0');
    const before2 = await prisma.endpointMetricSample.count({ where: { endpointId: A.id } });
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    const left = lines();
    const mid = await prisma.endpointMetricSample.count({ where: { endpointId: A.id } });
    check(run.code === 0 && left.length === 11 && left[0] === 'v1 0' && left[1].startsWith(`${recent[118]} `), 'one heartbeat sends the oldest 120; the other 10 wait, and the dropped count (sent with them) is cleared', left.slice(0, 2).join(' | '));
    const oldRows = (await samplesNear(old[0], 60)).length + (await samplesNear(old[1], 60)).length;
    check(oldRows === 0 && mid - before2 >= 118 && mid - before2 <= 119, 'the server dropped the two older than 24 hours and wrote the other 118 (plus at most this beat\'s live sample)', JSON.stringify({ oldRows, added: mid - before2 }));
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    check(run.code === 0 && !fs.existsSync(bufFile) && (await samplesNear(recent[127], 3)).length === 1, 'the next heartbeat sends the last 10 and the buffer is gone', run.out.slice(0, 200));
    // A damaged or hostile buffer costs readings, never the heartbeat, and nothing outside its directory is touched.
    seedBuffer('v1 0\nnot a reading\n' + 'x'.repeat(70_000) + '\n');
    fs.writeFileSync(conf, `API_BASE=http://127.0.0.1:${dead}/api/v1\n`);
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    check(run.code === 0 && fs.existsSync(`${bufFile}.bad`) && lines().length === 2, 'a buffer over 64 KiB is set aside (.bad) and the buffer starts again with this reading', lines().join(' | '));
    fs.rmSync(bufFile); fs.rmSync(`${bufFile}.bad`);
    const victim = sbA.file('victim');
    fs.writeFileSync(victim, 'keep me\n', { mode: 0o600 });
    fs.symlinkSync(victim, bufFile);
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    check(run.code === 0 && fs.readFileSync(victim, 'utf8') === 'keep me\n' && fs.lstatSync(`${bufFile}.bad`).isSymbolicLink() && lines().length === 2 && !fs.lstatSync(bufFile).isSymbolicLink(),
      'a buffer that is a symbolic link is set aside unfollowed: its target is untouched', fs.readFileSync(victim, 'utf8'));
    fs.chmodSync(stateDir, 0o755);
    const n755 = lines().length;
    fs.writeFileSync(clock, '+600');
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    check(lines().length === n755 && /heartbeat failed/.test(run.out), 'a buffer directory another account could read (mode 755) is not used', String(lines().length));
    fs.chmodSync(stateDir, 0o700);
    fs.writeFileSync(conf, `API_BASE=${API}\n`);
    run = await runAgent(agentPath, sbA, { mode: 'real', env });
    check(run.code === 0 && /heartbeat ok/.test(run.out) && !fs.existsSync(bufFile), 'and with the server back the reading kept is sent and cleared', run.out.slice(0, 200));
    // An agent that cannot write its directory (the earlier runs: no REM0TE_AGENT_ROT_DIR, /var/lib not writable) still beats.
    fs.writeFileSync(conf, `API_BASE=http://127.0.0.1:${dead}/api/v1\n`);
    run = await runAgent(agentPath, sbA, { mode: 'real', env: { REM0TE_AGENT_ROT_DIR: path.join(sbA.dir, 'no', 'such', 'dir') } });
    check(run.code === 0 && /heartbeat failed/.test(run.out) && !fs.existsSync(path.join(sbA.dir, 'no')), 'without a usable directory nothing is kept and nothing is created outside it; the run still ends cleanly', run.out.slice(0, 200));
    fs.writeFileSync(conf, `API_BASE=${API}\n`);
    fs.rmSync(sbA.file('bin/date'));
    check(!markers(sbA) && tmpEmpty(sbA), 'the buffer ran nothing on the marker list and left the temp directory empty', markers(sbA));
  }

  // ── Business isolation ─────────────────────────────────────────────────────
  section('Business isolation');
  const tokB = await mint(S.bea, birch.id);
  const B = { rid: rid(), secret: randomBytes(32).toString('base64url') };
  r = await req('POST', '/enrollment/claim', { body: { token: tokB, rustdeskId: A.rid, hostname: 'steal', platform: 'linux', agentSecret: B.secret } });
  check(r.status === 400 && (await ep(A.id)).customerId === acme.id, 'Birch\'s token cannot claim Acme\'s RustDesk ID', msg(r));
  r = await req('POST', '/enrollment/claim', { body: { token: tokB, rustdeskId: B.rid, hostname: 'birch-db', platform: 'linux', agentSecret: B.secret } });
  B.id = r.data?.endpoint?.id;
  check(r.status === 200 && B.id, 'Birch claims its own computer', msg(r));
  const sbB = sandbox('birch', B);
  stub(sbB, 'hostname', 'echo birch-db');
  run = await runAgent(agentPath, sbB, { mode: 'real' });
  check(run.code === 0 && (await inv(B.id))?.collectedAt, 'Birch\'s agent reports its own inventory', run.out);
  r = await req('GET', `/endpoints/${A.id}/inventory`, { s: S.bea });
  check(r.status === 403 || r.status === 404, 'Birch\'s owner cannot read Acme\'s inventory', msg(r));
  r = await req('GET', `/endpoints/${B.id}/inventory`, { s: S.owen });
  check(r.status === 403 || r.status === 404, 'Acme\'s owner cannot read Birch\'s inventory', msg(r));
  r = await req('GET', `/endpoints/${A.id}/inventory`, { s: S.owen });
  check(r.status === 200 && r.data?.inventory?.osCaption, 'Acme\'s owner reads Acme\'s', msg(r));
  const listB = await req('GET', '/endpoints/list', { s: S.bea });
  const listA = await req('GET', '/endpoints/list', { s: S.owen });
  const idsB = (listB.data?.rows ?? []).map((x) => x.id), idsA = (listA.data?.rows ?? []).map((x) => x.id);
  check(idsB.includes(B.id) && !idsB.includes(A.id) && idsA.includes(A.id) && !idsA.includes(B.id), 'each device list shows only its own business\'s Linux computer', JSON.stringify({ idsA, idsB }));
  const rowA = (listA.data?.rows ?? []).find((x) => x.id === A.id);
  check(rowA?.platform === 'linux' && rowA.agent?.type === 'standard' && rowA.agent.version === VERSION && rowA.patches?.source === 'standard_agent_scan', 'the device list shows it as the standard agent on linux, with a standard scan', JSON.stringify(rowA?.agent));
  // Birch's agent pointed at Acme's RustDesk ID, with Birch's secret.
  fs.writeFileSync(sbB.file('RustDesk.toml'), `id = '${A.rid}'\n`);
  stub(sbB, 'hostname', 'echo hijack');
  run = await runAgent(agentPath, sbB, { mode: 'real' });
  check(/HTTP 401/.test(run.out) && (await ep(A.id)).hostname === 'acme-web', 'Birch\'s secret under Acme\'s RustDesk ID: 401, Acme unchanged', run.out);
  fs.writeFileSync(sbB.file('RustDesk.toml'), `id = '${B.rid}'\n`);
  await req('POST', `/endpoints/${A.id}/inventory/refresh`, { s: S.owen });
  const acmeCmd = await prisma.endpointCommand.findFirst({ where: { endpointId: A.id, status: 'PENDING' }, orderBy: { createdAt: 'desc' } });
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: B.rid, agentSecret: B.secret, commandId: acmeCmd.id, ok: true, inventory: { osCaption: 'forged by birch' } } });
  check(r.status === 200 && r.data?.accepted === false && r.data?.reason === 'unknown_command', 'Birch cannot close or fill a command staged for Acme', msg(r));
  check((await prisma.endpointCommand.findUnique({ where: { id: acmeCmd.id } })).status === 'PENDING' && (await inv(A.id)).osCaption !== 'forged by birch', 'Acme\'s command and inventory are untouched');

  // ── Headless (0.256, §258) ─────────────────────────────────────────────────
  section('Headless (0.256, §258): no RustDesk, the same agent names itself by its management ID, and still acts on nothing');
  {
    const tokH = await mint(S.owen, acme.id);
    const Hd = { rid: rid(), secret: randomBytes(32).toString('base64url'), mid: `rm-${randomBytes(16).toString('hex')}` };
    r = await req('POST', '/enrollment/claim', { body: { token: tokH, managementId: Hd.mid, hostname: 'acme-pve', platform: 'linux', agentSecret: Hd.secret } });
    Hd.id = r.data?.endpoint?.id;
    check(r.status === 200 && !!Hd.id, 'a headless claim: the management ID, no RustDesk ID', msg(r));
    const sbH = sandbox('acme-headless', Hd);
    fs.rmSync(sbH.file('RustDesk.toml'));
    stub(sbH, 'hostname', 'echo acme-pve');
    fs.writeFileSync(sbH.file('agent.conf'), `API_BASE=${API}\nMANAGEMENT_ID=rm-NOTHEX\n`);
    run = await runAgent(agentPath, sbH, { mode: 'minimal' });
    check(run.code === 0 && /config names no management ID; nothing to report as/.test(run.out), 'a management ID of another shape is not used: no RustDesk ID and no name, nothing sent', run.out);
    fs.writeFileSync(sbH.file('agent.conf'), `API_BASE=${API}\nMANAGEMENT_ID=${Hd.mid}\n`);
    // Everything the server could stage for a computer is staged; the agent must act on none of it.
    await prisma.rustdeskNode.update({ where: { managementId: Hd.mid }, data: { pendingPassword: encryptPassword('NewPass123'), pendingPasswordAt: new Date(), reinstallRequestedAt: new Date(), updateRequestedAt: new Date(), updateTargetVersion: '9.9.9' } });
    run = await runAgent(agentPath, sbH, { mode: 'minimal' });
    const eh = await ep(Hd.id), ih = await inv(Hd.id);
    check(run.code === 0 && /heartbeat ok; 2 command\(s\) answered/.test(run.out), 'the agent heartbeats by management ID and answers the two automatic collections', run.out);
    check(eh.hostname === 'acme-pve' && eh.rustdeskNode.rustdeskId === null && eh.rustdeskNode.managementId === Hd.mid && !!ih?.collectedAt, 'its inventory lands; the node still has no RustDesk ID', JSON.stringify({ h: eh.hostname, rid: eh.rustdeskNode.rustdeskId }));
    check(!markers(sbH) && tmpEmpty(sbH), 'it ran nothing on the marker list (rustdesk, systemctl, apt-get, dpkg, bash, python3, wget, reboot)', markers(sbH));
    const nh = await prisma.rustdeskNode.findUnique({ where: { managementId: Hd.mid } });
    check(!!nh.pendingPassword && nh.updateTargetVersion === '9.9.9', 'a staged rotation and client update were not applied (read-only, as with RustDesk)');
    check(!/rem0te-linux-worker|worker\/poll|envelope/.test(fs.readFileSync(agentPath, 'utf8')), 'the agent never names the Linux worker, its poll or an envelope');
    // Another business's agent under this management ID, with its own secret.
    const sbX = sandbox('birch-as-headless', B);
    fs.rmSync(sbX.file('RustDesk.toml'));
    fs.writeFileSync(sbX.file('agent.conf'), `API_BASE=${API}\nMANAGEMENT_ID=${Hd.mid}\n`);
    stub(sbX, 'hostname', 'echo hijack');
    run = await runAgent(agentPath, sbX, { mode: 'minimal' });
    check(/HTTP 401/.test(run.out) && (await ep(Hd.id)).hostname === 'acme-pve', 'Birch\'s secret under Acme\'s management ID: 401, Acme unchanged', run.out);
  }

  // ── Package managers ───────────────────────────────────────────────────────
  section('Pending updates: unknown without apt, dnf or zypper; dnf and zypper parsed');
  const tokC = await mint(S.owen, acme.id);
  const C = { rid: rid(), secret: randomBytes(32).toString('base64url') };
  r = await req('POST', '/enrollment/claim', { body: { token: tokC, rustdeskId: C.rid, hostname: 'acme-alpine', platform: 'linux', agentSecret: C.secret } });
  C.id = r.data?.endpoint?.id;
  const sbC = sandbox('acme-c', C);
  stub(sbC, 'hostname', 'echo acme-alpine');
  await runAgent(agentPath, sbC, { mode: 'minimal' });
  let cc = await cmds(C.id); i = await inv(C.id);
  const upd = cc.find((x) => x.type === 'UPDATE_SCAN');
  check(upd?.status === 'FAILED' && /unknown: none of apt, dnf or zypper/.test(upd.error ?? ''), 'no package manager: the scan is reported failed, with "unknown" as the reason', JSON.stringify([upd?.status, upd?.error]));
  check(i?.pendingUpdateCount == null && i?.updatesCheckedAt == null && i?.collectedAt, 'nothing claims "0 pending": the count stays unknown, and the rest of the inventory landed');
  check(i?.software == null && i?.softwareCount == null, 'no package database (rpm answers with an error): no software list, never "nothing installed"', JSON.stringify([i?.software, i?.softwareCount]));
  check(i?.printers == null, 'no lpstat: no printer list, never "no printers"', JSON.stringify(i?.printers));
  run = await runAgent(agentPath, sbC, { mode: 'minimal' });
  cc = await cmds(C.id);
  check(cc.filter((x) => x.type === 'UPDATE_SCAN').length === 1 && /0 command\(s\)/.test(run.out), 'the next heartbeat does not ask again (no failed row every three minutes)', JSON.stringify(cc.map((x) => [x.type, x.status])));
  r = await req('GET', `/endpoints/${C.id}/patches`, { s: S.owen });
  check(r.status === 200 && r.data?.summary?.evidence?.source === 'none', 'the Patches tab says no scan received, not "up to date"', msg(r));
  stub(sbC, 'dnf', `case "$*" in *check-update*) printf '\\nkernel.x86_64   6.10.3-200.fc40   updates\\nvery-long-package-name-that-wraps.noarch\\n    2.1-1.fc40   updates\\nObsoleting Packages\\nold.x86_64 1-1 updates\\n'; exit 100;; esac; exit 1`, 'min');
  await req('POST', `/endpoints/${C.id}/inventory/refresh`, { s: S.owen });
  await runAgent(agentPath, sbC, { mode: 'minimal' });
  i = await inv(C.id);
  check(i.pendingUpdateCount === 2 && i.pendingUpdates[0].title === 'kernel 6.10.3-200.fc40' && i.pendingUpdates[1].title === 'very-long-package-name-that-wraps 2.1-1.fc40', 'dnf -C check-update: two updates, a wrapped line joined, obsoletes ignored', JSON.stringify(i.pendingUpdates));
  fs.rmSync(sbC.file('min/dnf'));
  stub(sbC, 'dnf', 'exit 1', 'min');
  await req('POST', `/endpoints/${C.id}/inventory/refresh`, { s: S.owen });
  await runAgent(agentPath, sbC, { mode: 'minimal' });
  cc = (await cmds(C.id)).filter((x) => x.type === 'UPDATE_SCAN'); // the refresh's two rows can share a createdAt
  check(/dnf check-update \(from cache\) failed with status 1/.test(cc.at(-1)?.error ?? '') && (await inv(C.id)).pendingUpdateCount === 2, 'a dnf error is a failed scan, not "no updates"; the last good list stays', cc.at(-1)?.error);
  fs.rmSync(sbC.file('min/dnf'));
  stub(sbC, 'zypper', `case "$*" in *list-updates*) printf 'Loading repository data...\\nS | Repository | Name | Current Version | Available Version | Arch\\n--+------------+------+-----------------+-------------------+-------\\nv | repo-oss   | vim  | 9.0-1.1         | 9.1-1.1           | x86_64\\nv | repo-upd   | zlib | 1.2-3           | 1.3-1             | x86_64\\n';; *needs-rebooting*) exit 102;; esac`, 'min');
  await req('POST', `/endpoints/${C.id}/inventory/refresh`, { s: S.owen });
  await runAgent(agentPath, sbC, { mode: 'minimal' });
  i = await inv(C.id);
  check(i.pendingUpdateCount === 2 && i.pendingUpdates[0].title === 'vim 9.1-1.1 (installed 9.0-1.1)' && i.rebootRequired === true, 'zypper --no-refresh list-updates parsed, and zypper needs-rebooting (102) reads as restart pending', JSON.stringify([i.pendingUpdates, i.rebootRequired]));

  section('Installed software from rpm: the vendor, gpg-pubkey left out, the 500 cap counted, a cut list not diffed');
  // bin/rpm is the sandbox's "rustdesk is not installed" stub; this one also lists.
  const rpmList = (n, extra = '') => `${extra}gpg-pubkey\\t5a6340b3-6229229e\\t(none)\\n${Array.from({ length: n }, (_, k) => `pkg-${String(k).padStart(4, '0')}\\t1.${k}-1.el9\\tRed Hat, Inc.\\n`).join('')}`;
  const rpmStub = (list) => { fs.rmSync(sbC.file('bin/rpm')); fs.writeFileSync(sbC.file('bin/rpm'), `#!/bin/sh\ncase "$*" in *-qa*) printf '${list}';; *) echo "package rustdesk is not installed"; exit 1;; esac\n`, { mode: 0o755 }); };
  rpmStub(rpmList(3, 'zlib\\t1.2.13-1\\t(none)\\n'));
  await req('POST', `/endpoints/${C.id}/inventory/refresh`, { s: S.owen });
  await runAgent(agentPath, sbC, { mode: 'minimal' });
  i = await inv(C.id);
  check(i.softwareCount === 4 && i.software.length === 4 && i.software[0].name === 'pkg-0000' && i.software[0].publisher === 'Red Hat, Inc.' && i.software.at(-1).name === 'zlib' && i.software.at(-1).publisher == null && !i.software.some((x) => x.name === 'gpg-pubkey'),
    'rpm -qa: name, version-release and vendor; "(none)" is no vendor; gpg-pubkey left out', JSON.stringify(i.software));
  rpmStub(rpmList(600));
  await req('POST', `/endpoints/${C.id}/inventory/refresh`, { s: S.owen });
  await runAgent(agentPath, sbC, { mode: 'minimal' });
  i = await inv(C.id);
  check(i.softwareCount === 600 && i.software.length === 500 && i.software.at(-1).name === 'pkg-0499', `600 packages: the first 500 by name are listed and the count says 600 (${i.software.length}, ${i.softwareCount})`);
  const before = await prisma.endpointChange.count({ where: { endpointId: C.id, category: 'software' } });
  rpmStub(rpmList(600, 'aaa-new\\t1-1\\tRed Hat, Inc.\\n'));
  await req('POST', `/endpoints/${C.id}/inventory/refresh`, { s: S.owen });
  await runAgent(agentPath, sbC, { mode: 'minimal' });
  i = await inv(C.id);
  const after = await prisma.endpointChange.count({ where: { endpointId: C.id, category: 'software' } });
  check(i.softwareCount === 601 && i.software[0].name === 'aaa-new' && after === before, `a cut list is not compared: installing one package early in the alphabet records no change (${before} -> ${after}), and nothing reads as removed`);
  check(!markers(sbC) && !markers(sbB), 'no marker ran on the other two computers either');

  // ── Security facts (0.126, §119) ───────────────────────────────────────────
  section('Security checks (0.126): read-only facts with the inventory; pass, fail, unreadable and missing tools judged; omitted is unknown');
  // The first run used this host's real tools: whatever it could read as this
  // user (never through sudo) became findings for the six Linux controls only.
  const LIN_IDS = ['linux.disk.root_encrypted', 'linux.firewall.active', 'linux.updates.automatic', 'linux.ssh.root_login', 'linux.ssh.password_auth', 'linux.mac.enforcing', 'linux.admins.count', 'linux.antivirus.clamav'];
  const SETTABLE = LIN_IDS.slice(0, 6);
  const findingsOf = async (id) => (await prisma.endpointSecurityFinding.findMany({ where: { endpointId: id }, orderBy: { controlId: 'asc' } }));
  const statusOf = async (id) => Object.fromEntries((await findingsOf(id)).map((f) => [f.controlId, f.status]));
  // The facts a finding was judged on are its basis (the command's stored result keeps no inventory).
  const factsSeen = (fs_) => Object.assign({}, ...fs_.map((f) => Object.fromEntries(Object.entries(f.basis ?? {}).filter(([k, v]) => k !== 'v' && v !== null))));
  const fa = await findingsOf(A.id);
  const invCmdA = (await cmds(A.id)).filter((x) => x.type === 'INVENTORY_REFRESH' && x.status === 'SUCCEEDED').at(-1);
  check(fa.length === 8 && fa.every((f) => LIN_IDS.includes(f.controlId) && f.method === 'inventory_v1' && f.runId === invCmdA?.id && f.customerId === acme.id),
    `this host's runs: eight Linux findings, method inventory_v1, tied to the latest inventory command (${fa.map((f) => `${f.controlId}=${f.status}`).join(', ')})`, JSON.stringify(factsSeen(fa)));
  check(!markers(sbA), 'the real security reads ran nothing on the marker list (no systemctl, no sudo-able writes)', markers(sbA));

  const D = { rid: rid(), secret: randomBytes(32).toString('base64url') };
  r = await req('POST', '/enrollment/claim', { body: { token: await mint(S.owen, acme.id), rustdeskId: D.rid, hostname: 'acme-sec', platform: 'linux', agentSecret: D.secret } });
  D.id = r.data?.endpoint?.id;
  const sbD = sandbox('acme-d', D);
  stub(sbD, 'hostname', 'echo acme-sec');
  const secRoot = (name) => { const d = sbD.file(`root-${name}`); fs.mkdirSync(d, { recursive: true }); return d; };
  const put = (root, f, text, mode = 0o644) => { const p = path.join(root, f); fs.mkdirSync(path.dirname(p), { recursive: true }); fs.writeFileSync(p, text); fs.chmodSync(p, mode); };
  const minStub = (name, script) => stub(sbD, name, script, 'min');
  const unstub = (...names) => { for (const n of names) fs.rmSync(sbD.file(`min/${n}`), { force: true }); };
  const runD = async (root) => {
    await req('POST', `/endpoints/${D.id}/inventory/refresh`, { s: S.owen });
    return runAgent(agentPath, sbD, { mode: 'minimal', env: { REM0TE_SEC_ROOT: root } });
  };
  const lastSent = async () => factsSeen(await findingsOf(D.id));
  const authOf = async (id) => Object.fromEntries((await findingsOf(id)).map((f) => [f.controlId, f.authority]));

  // Missing: no firewall tool, no findmnt or lsblk, no apt or dnf, no sshd, no lsm file.
  const empty = secRoot('empty');
  await runD(empty);
  let sd = await statusOf(D.id);
  check(Object.keys(sd).length === 8 && sd['linux.ssh.root_login'] === 'not_applicable' && sd['linux.ssh.password_auth'] === 'not_applicable' && sd['linux.antivirus.clamav'] === 'not_applicable'
    && LIN_IDS.filter((x) => !x.startsWith('linux.ssh.') && x !== 'linux.antivirus.clamav').every((x) => sd[x] === 'unknown'),
    'every tool missing: SSH and ClamAV not applicable (neither installed), everything else unknown, nothing "off"', JSON.stringify(sd));
  check(JSON.stringify(await lastSent()) === JSON.stringify({ clamav: 'absent', sshd: 'absent' }), 'the findings were judged on only what it read: no sshd, no ClamAV', JSON.stringify(await lastSent()));
  let la = await authOf(D.id);
  check(SETTABLE.every((x) => la[x] === 'none') && la['linux.admins.count'] === 'unknown', '0.145: no configuration management trace: every setting\'s authority is none (observations read none: unknown)', JSON.stringify(la));

  // Pass: ufw active, a LUKS root, unattended-upgrades on, sshd hardened through an Include, AppArmor enforcing.
  const hard = secRoot('hard');
  put(hard, 'etc/ssh/sshd_config', 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\nPasswordAuthentication yes\n');
  put(hard, 'etc/ssh/sshd_config.d/50-local.conf', 'PermitRootLogin prohibit-password\nPasswordAuthentication no\n');
  put(hard, 'sys/kernel/security/lsm', 'lockdown,capability,landlock,yama,apparmor\n');
  put(hard, 'sys/kernel/security/apparmor/profiles', '/usr/sbin/cupsd (enforce)\n');
  // 0.145: two accounts besides root, and ClamAV's daily database from yesterday.
  put(hard, 'var/lib/clamav/daily.cld', 'x'); { const t = Date.now() / 1000 - 86400; fs.utimesSync(path.join(hard, 'var/lib/clamav/daily.cld'), t, t); }
  // A short username like "bob" can occur inside a generated CUID. Use valid
  // Unix names with underscores so the entire stored row can still be checked.
  const testAccounts = ['fixture_alice', 'fixture_bob', 'fixture_carol', 'fixture_backup'];
  const [firstAdmin, sharedAdmin, grantedAdmin, limitedUser] = testAccounts;
  const hasTestAccount = (rows) => {
    const json = JSON.stringify(rows);
    return testAccounts.some((name) => json.includes(name));
  };
  check(!hasTestAccount([{ id: 'cm123bob456' }]) && testAccounts.every((name) =>
    hasTestAccount([{ basis: { unexpected: 'user=' + name } }]) && hasTestAccount([{ evidence: name }])),
  'privacy check distinguishes generated identifiers from account names in any stored finding');
  // 0.180 (§170): and the account list (nobody's primary group is sudo or wheel), and one sudoers.d grant of ALL to the third account.
  minStub('getent', `case "$*" in 'group sudo wheel') printf 'sudo:x:27:${firstAdmin},root,${sharedAdmin}\\nwheel:x:10:${sharedAdmin}\\n'; exit 0;; passwd) printf 'root:x:0:0::/root:/bin/sh\\n${firstAdmin}:x:1000:1000::/home/${firstAdmin}:/bin/sh\\n'; exit 0;; esac; echo "getent $*" >> '${sbD.markers}'; exit 1`);
  put(hard, 'etc/sudoers', 'Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n');
  put(hard, 'etc/sudoers.d/10-grant', `${grantedAdmin} ALL=(ALL) NOPASSWD: ALL\n`);
  put(hard, 'etc/sudoers.d/20-backup', `${limitedUser} ALL = /usr/bin/rsync\n`);
  minStub('freshclam', `echo "freshclam $*" >> '${sbD.markers}'; exit 1`);
  minStub('ufw', `[ "$*" = status ] && { echo 'Status: active'; exit 0; }; echo "ufw $*" >> '${sbD.markers}'; exit 1`);
  minStub('findmnt', `[ "$*" = '-nvro SOURCE /' ] && { echo /dev/mapper/vg-root; exit 0; }; exit 1`);
  minStub('lsblk', `[ "$1 $2 $3" = '-nrso TYPE /dev/mapper/vg-root' ] && { printf 'lvm\\ncrypt\\npart\\ndisk\\n'; exit 0; }; exit 1`);
  minStub('apt-config', `[ "$*" = dump ] && { printf 'APT::Periodic::Unattended-Upgrade "1";\\n'; exit 0; }; exit 1`);
  minStub('unattended-upgrade', `echo "unattended-upgrade $*" >> '${sbD.markers}'`);
  const t0 = new Date();
  run = await runD(hard);
  sd = await statusOf(D.id);
  check(LIN_IDS.every((x) => sd[x] === 'pass'), 'hardened: all eight Linux controls pass', `${JSON.stringify(sd)} ${run.out.slice(-300)}`);
  const storedFindings = await findingsOf(D.id);
  const adminBasis = storedFindings.find((row) => row.controlId === 'linux.admins.count')?.basis;
  check(adminBasis?.adminCount === '3' && adminBasis?.adminSources === 'all',
    '0.145, 0.180: three accounts besides root, every source read, limited rsync permission excluded');
  check(!hasTestAccount(storedFindings), 'no Linux administrator or limited account name survives in stored findings');
  la = await authOf(D.id);
  check(SETTABLE.every((x) => la[x] === 'none'), '0.145: hardened, no configuration management trace: authority none', JSON.stringify(la));
  r = await req('GET', `/endpoints/${D.id}/security-findings`, { s: S.owen });
  const fv = r.data;
  check(r.status === 200 && fv?.supported === true && fv.platform === 'linux' && fv.source === 'inventory' && fv.findings.length === 8 && fv.findings.every((f) => f.controlId.startsWith('linux.') && f.status === 'pass'),
    'the device Security tab lists the eight Linux findings (no Windows control, no "not assessed")', msg(r));
  check(fv?.findings?.find((f) => f.controlId === 'linux.admins.count')?.partial === null, '0.180: a count from every source is not labelled partial', JSON.stringify(fv?.findings?.find((f) => f.controlId === 'linux.admins.count')));
  // 0.180 (§170): a sudoers file the agent may not read: the count is a floor, never a pass, and the console says why.
  if (process.getuid?.() !== 0) {
    put(hard, 'etc/sudoers.d/30-locked', 'dave ALL=(ALL) ALL\n', 0o000);
    await runD(hard);
    r = await req('GET', `/endpoints/${D.id}/security-findings`, { s: S.owen });
    const lk = r.data?.findings?.find((f) => f.controlId === 'linux.admins.count');
    check(lk?.status === 'unknown' && /^At least 3 accounts/.test(lk?.stored?.evidence ?? '') && /the sudoers files could not be read/.test(lk?.partial ?? ''),
      '0.180: an unreadable sudoers file: at least three, unknown rather than a pass, labelled partial with the reason', JSON.stringify(lk));
    r = await req('GET', '/security/compliance/findings?controlId=linux.admins.count', { s: S.owen });
    const ck = r.data?.items?.find((f) => f.device?.id === D.id) ?? r.data?.findings?.find((f) => f.device?.id === D.id);
    check(r.status === 200 && /the sudoers files could not be read/.test(ck?.partial ?? ''), '0.180: the Center\'s findings say the same', msg(r));
    fs.rmSync(path.join(hard, 'etc/sudoers.d/30-locked'), { force: true });
    // Readable again: every source is read and the count passes again, so the weak run below is a pass → fail change.
    await runD(hard);
    check((await statusOf(D.id))['linux.admins.count'] === 'pass', '0.180: with the sudoers file readable again, the complete count passes again');
  }
  r = await req('GET', `/endpoints/${D.id}/security-score`, { s: S.owen });
  check(r.status === 200 && r.data?.supported === true && r.data.posture.score === 100, `the posture score counts them: ${r.data?.posture?.score} (coverage ${r.data?.posture?.coverage})`, msg(r));
  r = await req('GET', `/endpoints/${D.id}/security-findings`, { s: S.bea });
  check(r.status === 404 || r.status === 403, 'another business cannot read them', msg(r));

  // Fail: the same tools, saying the opposite.
  const weak = secRoot('weak');
  put(weak, 'etc/ssh/sshd_config', 'PermitRootLogin yes\nMatch User backup\n  PasswordAuthentication no\n');
  put(weak, 'sys/kernel/security/lsm', 'capability,selinux\n');
  put(weak, 'sys/fs/selinux/enforce', '0');
  // 0.145: five accounts besides root, a 45-day-old ClamAV database, and a Puppet agent.
  put(weak, 'var/lib/clamav/daily.cvd', 'x'); { const t = Date.now() / 1000 - 45 * 86400; fs.utimesSync(path.join(weak, 'var/lib/clamav/daily.cvd'), t, t); }
  put(weak, 'etc/puppetlabs/puppet/puppet.conf', '[agent]\nserver = puppet.example.com\n');
  unstub('getent');
  minStub('getent', `case "$1" in group) printf 'sudo:x:27:a1,a2,a3\\nwheel:x:10:a4,a5,root\\n'; exit 2;; passwd) printf 'a1:x:1001:27::/h:/bin/sh\\n';; esac`);
  unstub('ufw', 'lsblk', 'apt-config', 'unattended-upgrade');
  minStub('ufw', `[ "$*" = status ] && { echo 'Status: inactive'; exit 0; }; echo "ufw $*" >> '${sbD.markers}'; exit 1`);
  minStub('lsblk', `printf 'part\\ndisk\\n'`);
  minStub('apt-config', `printf 'APT::Periodic::Update-Package-Lists "1";\\n'`);
  await runD(weak);
  sd = await statusOf(D.id);
  check(LIN_IDS.every((x) => sd[x] === 'fail'), 'weak: all eight fail (APT\'s and OpenSSH\'s documented defaults, a value under Match not global, five sudo or wheel members, old ClamAV signatures)', JSON.stringify(sd));
  la = await authOf(D.id);
  check(SETTABLE.every((x) => la[x] === 'unknown'), '0.145: a Puppet agent makes every setting\'s authority unknown, never none and never named', JSON.stringify(la));
  check(!JSON.stringify(await findingsOf(D.id)).includes('puppet.example'), '0.145: the Puppet configuration is never read, only its presence');
  const evs = await prisma.securityFindingEvent.findMany({ where: { endpointId: D.id, checkedAt: { gte: t0 } } });
  check(LIN_IDS.every((x) => evs.some((e) => e.controlId === x && e.fromStatus === 'pass' && e.toStatus === 'fail')), 'each change is recorded as a pass → fail event');
  const crypt = (await findingsOf(D.id)).find((f) => f.controlId === 'linux.disk.root_encrypted');
  r = await req('POST', '/security/exceptions', { s: S.owen, body: { findingId: crypt?.id, scope: 'endpoint', reason: 'try to accept an unencrypted root', expiresInDays: 30 } });
  check(r.status >= 400 && code(r) === 'CONTROL_NOT_EXCEPTABLE', 'an unencrypted root is critical and can never be excepted', msg(r));

  // Unreadable: tools that answer only to root, a root that is not a block device, an unreadable sshd file.
  const unread = secRoot('unread');
  put(unread, 'etc/ssh/sshd_config', 'Include /etc/ssh/sshd_config.d/*.conf\n');
  put(unread, 'etc/ssh/sshd_config.d/00-secret.conf', 'PasswordAuthentication no\n', process.getuid?.() === 0 ? 0o644 : 0o000);
  put(unread, 'sys/kernel/security/lsm', 'capability\n');
  unstub('ufw', 'findmnt', 'apt-config');
  minStub('ufw', `echo 'ERROR: You need to be root to run this script' >&2; exit 1`);
  minStub('nft', `echo 'netlink: Error: cache initialization failed: Operation not permitted' >&2; exit 1`);
  minStub('findmnt', `echo rpool/ROOT/ubuntu`);
  minStub('apt-config', `exit 100`);
  // 0.145: getent refuses, and ClamAV's folder has no daily database.
  unstub('getent'); minStub('getent', 'exit 2');
  put(unread, 'var/lib/clamav/main.cvd', 'x');
  await runD(unread);
  sd = await statusOf(D.id);
  const sent = await lastSent();
  const isRoot = process.getuid?.() === 0;
  check(!('ufw' in (sent ?? {})) && !('nftInputDrop' in (sent ?? {})) && !('rootCrypt' in (sent ?? {})) && !('aptUnattended' in (sent ?? {})) && (isRoot || !('sshPasswordAuth' in (sent ?? {})))
    && !('adminCount' in (sent ?? {})) && !('clamDb' in (sent ?? {})) && sent?.clamav === 'present' && sd['linux.admins.count'] === 'unknown' && sd['linux.antivirus.clamav'] === 'unknown',
    'unreadable facts are not judged on at all (never "inactive", "no" or "unset")', JSON.stringify(sent));
  check(sd['linux.firewall.active'] === 'unknown' && sd['linux.disk.root_encrypted'] === 'unknown' && sd['linux.updates.automatic'] === 'unknown' && (isRoot || sd['linux.ssh.password_auth'] === 'unknown') && sd['linux.mac.enforcing'] === 'fail',
    'unreadable: firewall, encryption, updates and SSH become unknown over the earlier fail; the readable LSM list still decides', JSON.stringify(sd));

  // A report with nothing readable writes nothing: the stored findings age into unknown instead.
  const before119 = (await findingsOf(D.id)).map((f) => f.checkedAt.getTime()).join();
  const nothing = secRoot('nothing');
  put(nothing, 'etc/ssh/sshd_config', 'PermitRootLogin no\n', isRoot ? 0o644 : 0o000);
  await runD(nothing);
  // 0.145: the configuration management traces and ClamAV's presence are always readable, so the findings are judged again: unknown, never "off".
  if (!isRoot) {
    const fn = await findingsOf(D.id);
    check(fn.map((f) => f.checkedAt.getTime()).join() !== before119 && fn.every((f) => f.status === 'unknown') && SETTABLE.every((x) => fn.find((f) => f.controlId === x)?.authority === 'none'),
      'nothing readable but the presence facts: every finding judged again as unknown (never "off"), the authority none (no trace)', JSON.stringify(fn.map((f) => [f.controlId, f.status, f.authority])));
  }
  check(!markers(sbD), 'no ufw, firewall or unattended-upgrade call other than the reads ran', markers(sbD));

  section('The server keeps only the reporting platform\'s listed facts, for a caller holding the secret but not using the agent');
  await req('POST', `/endpoints/${D.id}/inventory/refresh`, { s: S.owen });
  const open = (await cmds(D.id)).filter((x) => x.type === 'INVENTORY_REFRESH' && x.status !== 'SUCCEEDED' && x.status !== 'FAILED').at(-1);
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: D.rid, agentSecret: D.secret, commandId: open?.id, ok: true, inventory: {
    hostname: 'acme-sec', security: { fileVault: 'on', ufw: 'ACTIVE', firewalld: 'running', rootCrypt: true, sshd: 'present', sshRootLogin: 'no; rm -rf /', evil: 'x', selinux: 'enforcing', apparmor: 'off', adminCount: 'alice', clamav: 'present', clamDb: 'today', mpFirewall: 'yes', cmPuppet: 'Yes' },
  } } });
  sd = await statusOf(D.id);
  check(r.status === 200 || r.status === 201, 'the result is accepted', msg(r));
  check(sd['linux.firewall.active'] === 'pass' && sd['linux.mac.enforcing'] === 'pass' && sd['linux.disk.root_encrypted'] === 'unknown' && sd['linux.ssh.root_login'] === 'unknown' && !Object.keys(sd).some((x) => x.startsWith('mac.'))
    && sd['linux.admins.count'] === 'unknown' && sd['linux.antivirus.clamav'] === 'unknown',
    'a listed fact counts; a macOS key, the wrong case, a boolean, an unlisted value, a name for a count and an unknown key are dropped (unknown), and no macOS control is written', JSON.stringify(sd));
  la = await authOf(D.id);
  check(SETTABLE.every((x) => la[x] === 'unknown'), '0.145: no trace reported (a macOS managed preference and "Yes" dropped): every authority unknown, never none or mdm', JSON.stringify(la));
  r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: D.rid, agentSecret: 'wrong-' + D.secret, commandId: open?.id, ok: true, inventory: { security: { rootCrypt: 'yes' } } } });
  check(r.status === 401 && (await statusOf(D.id))['linux.disk.root_encrypted'] === 'unknown', 'a wrong secret writes no finding', msg(r));
}

let crashed = null;
try { await all(); } catch (e) { crashed = e; console.error(e); }
await stopApi();
await prisma.$disconnect();
try { fs.rmSync(ROOT, { recursive: true, force: true }); } catch { /* best-effort */ }
if (crashed) { console.error(`\nCRASHED after ${pass} passed, ${fail} failed`); if (api?.log) console.error(api.log.slice(-2000)); process.exit(1); }
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.map((f) => `  - ${f}`).join('\n')); process.exit(1); }
