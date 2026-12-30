#!/usr/bin/env node
/**
 * End-to-end proof of 0.261 (§263): Linux reboots, service restarts and
 * Linux deployment rings, through the Linux management worker's own code.
 *
 * Self-contained, like e2e-linux-worker.mjs: a signed update repository from
 * the offline release tool (approval keys and a stand-in worker build), the
 * approval signer as its own process with two approvers, the compiled API on
 * its own port (3791, signer 3792/3793) against a scratch database. The
 * worker is `rem0te-action-sim linux-worker` (internal/linuxworker and
 * internal/action, the worker's target binding), with REM0TE_SIM_LINUX_OPS
 * naming the simulated computer's facts (linuxreboot_linux.go): it runs
 * nothing, logs what it was asked to do, and "reboots" when this test
 * changes its boot id. Scans are posted signed with the worker's own key
 * (its state directory's result key), so the reboot check verifies under
 * the key the scan pinned.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/b/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/b/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/b/rem0te-release ACTION_SIM=/tmp/b/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_lr_scratch node scripts/e2e-linux-reboot.mjs
 *
 * What it proves is SIMULATED behaviour: no real Linux computer has
 * rebooted, restarted a service or run a ring through this.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as edSign } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.LR_API_PORT ?? 3791);
const SIGNER_PUBLIC = Number(process.env.LR_SIGNER_PUBLIC_PORT ?? 3792);
const SIGNER_INTERNAL = Number(process.env.LR_SIGNER_INTERNAL_PORT ?? 3793);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-reboot-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const mgmtId = () => `rm-${randomBytes(16).toString('hex')}`;
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-lr-'));
const BOOT_A = '0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6', BOOT_B = '7c1e2d3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f', BOOT_C = '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d';
const K_OLD = '6.1.0-18-amd64', K_NEW = '6.1.0-21-amd64';
const MESSAGE = (m) => `Rem0te: this computer restarts in ${m} minute(s) for approved maintenance. Save your work and log out.`;

// ── The release machine ─────────────────────────────────────────────────────
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const files = path.join(work, 'files'); mkdirSync(files);
const signerDir = path.join(work, 'signer'); mkdirSync(signerDir, { mode: 0o700 });
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
const signerCli = (args) => spawnSync(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: signerDir } });
for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-key', path.join(keys, 'r2.pem'), '-root-key', path.join(keys, 'r3.pem'),
  '-root-threshold', '2', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
const slot = Buffer.concat([Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
writeFileSync(path.join(files, 'agent.exe'), Buffer.concat([Buffer.from('MZ stand-in signed agent 0.261 '), randomBytes(64), slot]));
const workerBin = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker 0.261 '), randomBytes(64)]);
writeFileSync(path.join(files, 'worker-amd64'), workerBin);
const WORKER_SHA = sha(workerBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
writeFileSync(keysFile, kg.stdout, { flag: 'wx', mode: 0o600 });
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`,
  '-add', `linux/amd64/rem0te-linux-worker=${path.join(files, 'worker-amd64')}`);

// ── Processes ───────────────────────────────────────────────────────────────
const kids = {};
function start(name, script, env) {
  const p = spawn(process.execPath, [script, ...(name === 'signer' ? ['serve'] : [])], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  kids[name] = p; return p;
}
async function stop(name) { const p = kids[name]; if (!p || p.exitCode !== null) return; await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
const signerEnv = { ...process.env, APPROVAL_SIGNER_DIR: signerDir, APPROVAL_ORIGIN: ORIGIN, APPROVAL_RP_ID: '127.0.0.1', APPROVAL_PUBLIC_PORT: String(SIGNER_PUBLIC), APPROVAL_INTERNAL_PORT: String(SIGNER_INTERNAL) };
delete signerEnv.DATABASE_URL;
const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off', SNAPSHOT_SWEEP: 'off',
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${SIGNER_INTERNAL}`,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
async function waitUp(url, name) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`${name} did not come up:\n${kids[name]?.log.slice(-3000)}`);
}

// ── HTTP helpers ────────────────────────────────────────────────────────────
async function req(method, p, { s, body, business } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status}`);
  return { cookie: `access_token=${m[1]}` };
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
// Only the status and code are logged: the bodies came from an HTTP request.
const msg = (r) => `HTTP ${r.status} ${String(code(r) ?? '').replace(/[^A-Za-z_]/g, '')}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const signerPost = (id, p, body) => sj(`${ORIGIN}/approve/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approve(jobId, who) {
  const c = await signerPost(jobId, '/challenge', { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return signerPost(jobId, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}

// ── A simulated headless Linux computer ─────────────────────────────────────
const HEALTH = {
  bootId: BOOT_A, kernel: K_OLD, uptimeSec: 86400, root: { path: '/', freeBytes: 21474836480, inodesFree: 1200000, inodesTotal: 1310720 },
  var: { path: '/var', freeBytes: 21474836480, inodesFree: 1200000, inodesTotal: 1310720 }, pm: 'dpkg', pmLock: 'free', pmLocksHeld: [], pmDbOk: true,
  pmDbDetail: 'dpkg --audit: no problems reported', autoUpdaters: [], errors: [], checkedAt: '',
};
const OPS = (over = {}) => ({
  required: true, reason: 'packages: linux-image-6.1.0-21-amd64', bootId: BOOT_A, kernel: K_OLD, newestInstalled: K_NEW, init: 'systemd', container: false, virtKind: 'kvm',
  proxmoxNode: false, scheduled: false, candidates: ['ssh.service', 'cron.service'], units: { 'ssh.service': 'active', 'cron.service': 'active' }, sessions: 0, pmDbOk: true, scanErrors: [], ...over,
});
function computer(name) {
  const dir = path.join(work, `pc-${name}`);
  mkdirSync(path.join(dir, 'state'), { recursive: true });
  const managementId = mgmtId(), secret = randomBytes(32).toString('base64url');
  const conf = path.join(dir, 'rem0te-agent.conf');
  writeFileSync(conf, `API_BASE=${API}\nMANAGEMENT_ID=${managementId}\n`);
  const secretFile = path.join(dir, 'rem0te-agent.secret');
  writeFileSync(secretFile, secret); chmodSync(secretFile, 0o600);
  const health = path.join(dir, 'health.json');
  writeFileSync(health, JSON.stringify(HEALTH));
  // The worker's own device key, made the way devsig.Load makes it, so this test can sign its scans.
  const seed = randomBytes(32);
  writeFileSync(path.join(dir, 'state', 'result-key.json'), JSON.stringify({ schema: 'rem0te-device-result-key/1', seed: seed.toString('base64') }), { mode: 0o600 });
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  const ops = path.join(dir, 'ops.json'), log = path.join(dir, 'ops.log');
  const pc = { name, dir, conf, secretFile, health, state: path.join(dir, 'state'), managementId, secret, identity: sha(secret), priv, ops, log };
  setOps(pc, {});
  return pc;
}
function setOps(pc, over) { writeFileSync(pc.ops, JSON.stringify({ ...OPS(over), log: pc.log })); }
const opsLog = (pc) => (existsSync(pc.log) ? readFileSync(pc.log, 'utf8') : '');
function workerPoll(pc, env = {}) {
  const p = spawnSync(SIM, ['linux-worker', '-conf', pc.conf, '-secret-file', pc.secretFile, '-rot-dir', path.join(pc.dir, 'rot'), '-state', pc.state,
    '-keys', keysFile, '-self-sha', WORKER_SHA, '-arch', 'amd64', '-health', pc.health], { encoding: 'utf8', env: { ...process.env, REM0TE_SIM_LINUX_OPS: pc.ops, ...env } });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
}
let scanClock = Date.now() - 60_000;
function signedScan(pc, over = {}) {
  scanClock = Math.max(scanClock + 1, Date.now());
  const st = {
    schema: 'rem0te-linux-scan/1', endpointId: pc.id, identity: pc.identity, scannedAt: new Date(scanClock).toISOString(), bootId: BOOT_A, uptimeSec: 3600,
    os: { id: 'debian', idLike: [], versionId: '12', codename: 'bookworm', family: 'debian', pretty: 'Debian GNU/Linux 12 (bookworm)' },
    arch: 'amd64', kernel: { running: K_OLD, newestInstalled: K_NEW }, virt: { kind: 'kvm', container: false, privileged: null }, proxmox: null,
    pm: { kind: 'apt', version: '2.6.1', caps: { security: 'full', severity: false, cves: true, downloadOnly: true, versionSelect: true, simulate: true, holds: true } },
    refresh: { at: new Date(scanClock).toISOString(), ok: true, errors: [] },
    updates: [{ name: 'openssl', arch: 'amd64', installed: '3.0.14-1~deb12u2', candidate: '3.0.15-1~deb12u1', repo: 'bookworm-security', origin: 'Debian', sizeBytes: 1000, security: true, severity: null, cves: [], advisories: [], kernel: false, essential: false, held: false, protected: false }],
    holds: [], reboot: { required: true, reason: 'packages: linux-image-6.1.0-21-amd64', mechanism: '/run/reboot-required' },
    restartServices: ['ssh.service', 'cron.service'], autoUpdaters: [], health: { rootFreeBytes: 10_000_000_000, rootInodesFree: 500_000, varFreeBytes: 5_000_000_000, pmLock: 'free', pmDbOk: true }, errors: [], ...over,
  };
  const bytes = Buffer.from(JSON.stringify(st), 'utf8');
  const sig = edSign(null, Buffer.concat([Buffer.from('rem0te-device-linux-scan-v1\n', 'utf8'), bytes]), pc.priv);
  const pubRaw = createPublicKey(pc.priv).export({ format: 'der', type: 'spki' }).subarray(12);
  return { signed: { schema: 'rem0te-device-signed/1', key: pubRaw.toString('base64'), statement: bytes.toString('base64'), sig: sig.toString('base64') } };
}
const postScan = (pc, over = {}) => req('POST', '/linux-updates/scan', { body: { endpointId: pc.id, agentSecret: pc.secret, ...signedScan(pc, over) } });

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): Acme and Globex, an owner each, two approvers on the signer, three headless Linux computers');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LR Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LR Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `lr-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LR', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'LR olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'LR quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  const site1 = await prisma.site.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `LR site ${sfx}` } }).catch(() => null);
  const mk = async (name, business) => {
    const pc = computer(name);
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name, hostname: name, platform: 'linux', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'SERVER', ...(site1 && business.id === acme.id ? { siteId: site1.id } : {}) } });
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, managementId: pc.managementId, agentSecretHash: sha(pc.secret) } });
    pc.id = e.id;
    return pc;
  };
  const A = await mk('lr-acme-db1', acme), B = await mk('lr-acme-db2', acme), G = await mk('lr-globex-web', globex);
  check(true, `two customers, four people, three headless Linux computers; temp ${work}`);

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = { owen: await login(owen.email), bob: await login(bob.email), olivia: await login(olivia.email), quinn: await login(quinn.email) };
  for (const who of ['olivia', 'quinn']) {
    const list = await req('GET', '/auth/passkeys', { s: S[who] });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add ${who}: ${add.stderr}`);
  }
  {
    const metas = readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a));
    const targets = await (await fetch(`${API}/public/updates/metadata/${metas[0]}`)).json();
    const t = targets.signed.targets['approval/keys.json'];
    // Compare the served target to the original local fixture. Never install a downloaded key.
    const expectedKeys = Buffer.from(kg.stdout);
    const digest = sha(expectedKeys);
    if (t.hashes.sha256 !== digest) throw new Error('unexpected approval target digest');
    const response = await fetch(`${API}/public/updates/targets/approval/${digest}.keys.json`, { redirect: 'error' });
    if (!response.ok || !expectedKeys.equals(Buffer.from(await response.arrayBuffer()))) throw new Error('approval key target mismatch');
  }
  S.owenF = await stepUp(S.owen); S.bobF = await stepUp(S.bob);
  const view = async (pc, s = S.owen, business = acme.id) => (await req('GET', `/endpoints/${pc.id}/linux-reboot`, { s, business }));
  const askReboot = (pc, body, s = S.owenF, business = acme.id) => req('POST', `/endpoints/${pc.id}/linux-reboot`, { s, business, body: { reason: 'kernel update needs a reboot', ...body } });
  const row = (jobId) => prisma.linuxReboot.findFirst({ where: { jobId } });
  const both = async (jobId) => { await approve(jobId, pk.olivia); await approve(jobId, pk.quinn); };

  section('The worker reports both actions; the signed scan pins its key');
  for (const pc of [A, B, G]) {
    const out = workerPoll(pc);
    const ep = await prisma.endpoint.findUnique({ where: { id: pc.id }, select: { linuxWorkerActions: true } });
    check(out.endpointId === pc.id && JSON.stringify(ep.linuxWorkerActions) === '["linux.health.check@1","linux.packages.scan@1","linux.packages.refresh@1","linux.packages.download@1","linux.packages.install@1","linux.services.restart@1","linux.reboot@1","linux.pve.discover@1","linux.pve.node.maintenance@1","linux.pve.node.reboot@1","linux.pve.ct.packages.scan@1","linux.pve.ct.packages.install@1","linux.pve.ct.restart@1","linux.pve.snapshot@1","linux.rustdesk.rotate@1","linux.script.run@1"]', `${pc.name}: the worker polls and reports linux.services.restart@1 and linux.reboot@1 (after 0.259's four package actions, integration)`, JSON.stringify(ep?.linuxWorkerActions));
    const s = await postScan(pc);
    check(s.status === 200, `${pc.name}: its signed scan is accepted and pins the worker's key`, msg(s));
  }

  section('Unknown never reboots (the owner\'s rule), and a node or a container never through this action');
  {
    let s = await postScan(A, { reboot: { required: null, reason: 'no /run/reboot-required and needrestart is absent', mechanism: 'none' } });
    let v = await view(A);
    check(s.status === 200 && v.status === 200 && v.body.data.reboot.required === null && v.body.data.reboot.asRequired.possible === false && /never leads to a reboot/.test(v.body.data.reboot.asRequired.reason), 'the device view: required is unknown, and "Reboot (required)" says why it cannot', msg(v));
    let r = await askReboot(A, { basis: 'required' });
    check(r.status === 409 && code(r) === 'REBOOT_STATE_UNKNOWN', 'asking on the required basis with required:null is refused', msg(r));
    check((await prisma.actionJob.count({ where: { endpointId: A.id, actionId: 'linux.reboot' } })) === 0, 'and no plan exists');
    s = await postScan(A, { proxmox: { node: 'pve1', pveVersion: '8.3.2', cluster: 'lab' } });
    check(s.status === 200, 'a scan from a Proxmox VE node is stored', msg(s));
    r = await askReboot(A, { basis: 'authorized' });
    check(r.status === 409 && code(r) === 'PROXMOX_NODE' && /batch 12/.test(JSON.stringify(r.body)), 'a Proxmox VE node is refused, even authorized, naming the batch 12 flow', msg(r));
    s = await postScan(A, { virt: { kind: 'lxc', container: true, privileged: false } });
    check(s.status === 200, 'a scan from a container is stored', msg(s));
    r = await askReboot(A, { basis: 'authorized' });
    check(r.status === 409 && code(r) === 'LXC_CONTAINER' && /from its host/.test(JSON.stringify(r.body)), 'an LXC container is refused: "restart the container from its host"', msg(r));
    s = await postScan(A);
    check(s.status === 200, 'a scan from a VM that needs a reboot is stored', msg(s));
    v = await view(A);
    check(v.body?.data?.reboot?.asRequired?.possible === true && v.body.data.reboot.asRequired.expectedKernel === K_NEW, 'with required:true from a VM, "Reboot (required)" is possible and expects the newest kernel', JSON.stringify(v.body?.data?.reboot?.asRequired));
  }

  section('Cross-customer: Globex sees nothing of Acme\'s, and cannot ask');
  {
    const v = await view(A, S.bob, globex.id);
    check(v.status === 404 || v.status === 403, 'Globex\'s owner cannot read Acme\'s computer\'s reboot panel', msg(v));
    const r = await askReboot(A, { basis: 'required' }, S.bobF, globex.id);
    check(r.status === 404 || r.status === 403, 'nor ask for its reboot', msg(r));
    const p = await req('GET', `/linux-updates/reboot-policy?businessId=${acme.id}`, { s: S.bob, business: globex.id });
    check(p.status === 404 || p.status === 403, 'nor read its reboot policy', msg(p));
  }

  section('A user logged in defers the reboot; the worker refuses, the portal records it');
  let job1;
  {
    const r = await askReboot(A, { basis: 'required' });
    job1 = r.body?.data?.job?.id;
    const job = job1 ? await prisma.actionJob.findUnique({ where: { id: job1 } }) : null;
    check(r.status === 201 && job?.risk === 'high' && job.approvalsRequired === 2, 'requested: high risk, two approvers', msg(r));
    const sorted = (o) => JSON.stringify(Object.fromEntries(Object.entries(o ?? {}).sort(([a], [b]) => a.localeCompare(b))));
    check(sorted(job?.params) === sorted({ basis: 'required', graceMinutes: 15, ignoreSessions: false, expectedKernel: K_NEW, requiredUnits: [] }), 'the plan signs the basis, the warning, the session rule, the expected kernel and the units, nothing else', JSON.stringify(job?.params));
    const again = await askReboot(A, { basis: 'required' });
    check(again.status === 409 && code(again) === 'REBOOT_IN_FLIGHT', 'a second request while one is in flight is refused', msg(again));
    await both(job1);
    setOps(A, { sessions: 1 });
    const out = workerPoll(A);
    check(out.ran?.[0]?.outcome === 'not_executed' && out.ran[0].reason === 'users_logged_in', 'the worker defers it: someone is logged in', JSON.stringify(out.ran?.[0] ?? out).slice(0, 300));
    check(!opsLog(A).includes('shutdown'), 'nothing was scheduled');
    await view(A);
    check((await row(job1))?.state === 'deferred', 'the portal records the deferral', (await row(job1))?.state);
  }

  section('A reboot that happens: scheduled with the fixed message, checked after, verified');
  let job2;
  {
    const r = await askReboot(A, { basis: 'required' });
    job2 = r.body?.data?.job?.id;
    await both(job2);
    setOps(A, {});
    const out = workerPoll(A);
    const res = out.ran?.[0];
    check(res?.outcome === 'succeeded' && res.observed?.bootIdBefore === BOOT_A && res.observed?.scheduledFor, 'the worker schedules it and records the boot id before', JSON.stringify(res ?? out).slice(0, 300));
    check(opsLog(A).trim().split('\n').pop() === `shutdown -r +15 ${MESSAGE(15)}`, 'the only command: shutdown -r +15 and the fixed message', opsLog(A));
    await view(A);
    const rr = await row(job2);
    check(rr?.state === 'scheduled' && rr.bootIdBefore === BOOT_A && !!rr.returnDeadline, 'the portal: scheduled, with the boot id before and a return deadline', JSON.stringify({ s: rr?.state }));
    const again = workerPoll(A);
    check(again.rebootCheck === 'waiting', 'before the reboot, the worker waits (the boot id has not changed and it is not overdue)', String(again.rebootCheck));
    setOps(A, { bootId: BOOT_B, kernel: K_NEW });
    const after = workerPoll(A);
    check(after.rebootCheck === 'reported_verified', 'after it, the worker signs its check and the portal takes it', String(after.rebootCheck));
    const v = await row(job2);
    check(v?.state === 'verified' && JSON.stringify(v.failures) === '[]' && v.check?.bootIdNow === BOOT_B && v.check?.kernelRunning === K_NEW, 'verified: a new boot id, the expected kernel, a consistent package database', JSON.stringify({ s: v?.state, f: v?.failures }));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'LINUX_REBOOT_VERIFIED', resourceId: A.id } });
    check(!!audit, 'audited LINUX_REBOOT_VERIFIED');
  }

  section('Loops: the cooldown and the daily limit; a person overrides explicitly');
  await postScan(A, { bootId: BOOT_B, kernel: { running: K_NEW, newestInstalled: K_NEW } });
  {
    let r = await askReboot(A, { basis: 'authorized' });
    check(r.status === 409 && code(r) === 'COOLDOWN', 'a second reboot inside the cooldown is refused', msg(r));
    r = await askReboot(A, { basis: 'authorized', overrideLimits: true });
    const job3 = r.body?.data?.job?.id;
    check(r.status === 201 && !!job3, 'a person may override it explicitly (audited)', msg(r));
    const job = await prisma.actionJob.findUnique({ where: { id: job3 } });
    check(job?.params?.expectedKernel === null, 'no kernel is expected when the newest one is running');
    await both(job3);
    setOps(A, { bootId: BOOT_B, kernel: K_NEW, newestInstalled: K_NEW, required: false });
    workerPoll(A);
    await view(A);
    // The computer never reboots: the boot id is unchanged past the grace.
    const out = workerPoll(A, { REM0TE_SIM_CLOCK_AHEAD_MINUTES: '40' });
    check(out.rebootCheck === 'reported_failed', 'overdue with the same boot id: the worker reports it did not reboot', String(out.rebootCheck));
    const v = await row(job3);
    check(v?.state === 'failed' && JSON.stringify(v.failures) === '["boot_id_unchanged"]', 'a failed reboot: boot_id_unchanged; nothing else happens', JSON.stringify(v?.failures));
    r = await askReboot(A, { basis: 'authorized', overrideLimits: false });
    check(r.status === 409 && (code(r) === 'DAILY_LIMIT' || code(r) === 'COOLDOWN'), 'two reboots today: the daily limit (or the cooldown) refuses a third', msg(r));
    const res = await req('POST', `/linux-updates/reboots/${v.id}/resolve`, { s: S.owen, business: acme.id, body: { note: 'found shutdown cancelled by an admin; rebooted by hand' } });
    check(res.status === 200 && (await prisma.linuxReboot.findUnique({ where: { id: v.id } }))?.state === 'recovered', 'a person records the recovery (the docs\' procedure); nothing runs', msg(res));
  }

  section('The wrong kernel fails the check');
  {
    await postScan(B);
    const r = await askReboot(B, { basis: 'required' });
    const j = r.body?.data?.job?.id;
    await both(j);
    workerPoll(B);
    await view(B);
    setOps(B, { bootId: BOOT_C, kernel: K_OLD });
    const out = workerPoll(B);
    const v = await row(j);
    check(out.rebootCheck === 'reported_failed' && v?.state === 'failed' && JSON.stringify(v.failures) === '["kernel_mismatch"]', 'came back on the old kernel: failed, kernel_mismatch', JSON.stringify({ c: out.rebootCheck, f: v?.failures }));
  }

  section('The reboot check is verified, never trusted');
  {
    const body = { endpointId: A.id, agentSecret: A.secret, signed: { schema: 'rem0te-device-signed/1', key: 'A'.repeat(43) + '=', statement: Buffer.from('{}').toString('base64'), sig: 'A'.repeat(86) + '==' } };
    let r = await req('POST', '/linux-updates/reboot-check', { body: { ...body, agentSecret: randomBytes(32).toString('base64url') } });
    check(r.status === 401, 'a wrong device secret: 401', msg(r));
    r = await req('POST', '/linux-updates/reboot-check', { body });
    check(r.status === 409 && code(r) === 'check_key_changed', 'a check under a key that is not the pinned one is refused', msg(r));
  }

  section('Technicians connected defer; past the maximum it escalates, never forced');
  {
    await prisma.linuxRebootPolicy.deleteMany({ where: { customerId: acme.id } });
    const pol = await req('PUT', '/linux-updates/reboot-policy', { s: S.owen, business: acme.id, body: { businessId: acme.id, revision: null, policy: { schema: 'rem0te-linux-reboot-policy/1', mode: 'when_authorized', graceMinutes: 5, maxDeferrals: 1, forceAfterMaxDeferrals: false, cooldownHours: 0, maxPerDay: 10, returnTimeoutMinutes: 30, requiredUnits: ['ssh.service'], rebootWindow: null } } });
    check(pol.status === 200 && pol.body?.data?.set === true, 'the owner sets a reboot policy (audited)', msg(pol));
    const term = await prisma.terminalSession.create({ data: { id: randomBytes(16).toString('hex'), endpointId: G.id, businessId: globex.id, technicianId: bob.id, shell: 'cmd', reason: 'e2e', state: 'open', notAfter: new Date(Date.now() + 3_600_000) } });
    const polG = await req('PUT', '/linux-updates/reboot-policy', { s: S.bob, business: globex.id, body: { businessId: globex.id, revision: null, policy: { schema: 'rem0te-linux-reboot-policy/1', mode: 'when_authorized', graceMinutes: 5, maxDeferrals: 1, forceAfterMaxDeferrals: false, cooldownHours: 0, maxPerDay: 10, returnTimeoutMinutes: 30, requiredUnits: [], rebootWindow: null } } });
    const r = await askReboot(G, { basis: 'required' }, S.bobF, globex.id);
    check(polG.status === 200 && r.status === 409 && code(r) === 'TECHNICIAN_CONNECTED', 'a technician\'s open terminal session defers the reboot', msg(r));
    const rows = await prisma.linuxReboot.findMany({ where: { endpointId: G.id } });
    check(rows.length === 1 && rows[0].state === 'escalated', 'that reaches the policy\'s maximum (1): escalated, people are told, nothing is forced', JSON.stringify(rows.map((x) => x.state)));
    const forced = await askReboot(G, { basis: 'required', ignoreSessions: true }, S.bobF, globex.id);
    check(forced.status === 409 && code(forced) === 'IGNORE_SESSIONS_NOT_ALLOWED', 'rebooting over the session is refused: the policy does not allow it', msg(forced));
    await prisma.terminalSession.delete({ where: { id: term.id } });
  }

  section('Required services are checked after the reboot');
  {
    await postScan(A, { bootId: BOOT_B, kernel: { running: K_NEW, newestInstalled: K_NEW } });
    setOps(A, { bootId: BOOT_B, kernel: K_NEW, newestInstalled: K_NEW });
    const r = await askReboot(A, { basis: 'authorized' });
    const j = r.body?.data?.job?.id;
    check(r.status === 201 && JSON.stringify((await prisma.actionJob.findUnique({ where: { id: j } }))?.params?.requiredUnits) === '["ssh.service"]', 'the policy\'s required services go into the signed plan', msg(r));
    await both(j);
    workerPoll(A);
    await view(A);
    setOps(A, { bootId: BOOT_C, kernel: K_NEW, newestInstalled: K_NEW, units: { 'ssh.service': 'failed' } });
    workerPoll(A);
    const v = await row(j);
    check(v?.state === 'failed' && JSON.stringify(v.failures) === '["unit_not_active:ssh.service"]', 'ssh.service failed after the reboot: a failed reboot', JSON.stringify(v?.failures));
  }

  section('Restart services: only units the scan listed, try-restart, checked active');
  {
    let r = await req('POST', `/endpoints/${B.id}/linux-services/restart`, { s: S.owenF, business: acme.id, body: { units: ['nginx.service'], reason: 'after the openssl update' } });
    check(r.status === 409 && code(r) === 'UNIT_NOT_LISTED', 'a unit the scan did not list is refused', msg(r));
    r = await req('POST', `/endpoints/${B.id}/linux-services/restart`, { s: S.owenF, business: acme.id, body: { units: ['dbus.service'], reason: 'after the openssl update' } });
    check(r.status === 409 && code(r) === 'UNIT_NOT_RESTARTABLE', 'the message bus is never restarted this way', msg(r));
    r = await req('POST', `/endpoints/${B.id}/linux-services/restart`, { s: S.owenF, business: acme.id, body: { units: ['ssh.service'], reason: 'after the openssl update' } });
    const j = r.body?.data?.job?.id;
    check(r.status === 201 && JSON.stringify((await prisma.actionJob.findUnique({ where: { id: j } }))?.params) === '{"units":["ssh.service"]}', 'requested with exactly the unit', msg(r));
    await both(j);
    setOps(B, { bootId: BOOT_C, kernel: K_OLD, candidates: ['ssh.service'] });
    const out = workerPoll(B);
    const res = out.ran?.[0];
    check(res?.outcome === 'succeeded' && res.observed?.['unit:ssh.service'] === 'restarted:active' && opsLog(B).includes('systemctl try-restart ssh.service'), 'the worker ran systemctl try-restart ssh.service and found it active', JSON.stringify(res ?? out).slice(0, 300));
  }

  section('Linux rings: unknown verification blocks, failures suspend, redundancy groups hold');
  {
    let r = await req('POST', '/linux-updates/deployments', { s: S.owen, business: acme.id, body: {
      businessId: acme.id, name: 'Database tier', soakHours: 0, failureThreshold: 0, siteConcurrency: 1, requireHealthCheck: false,
      rings: [{ kind: 'canary', name: null, endpointIds: [A.id] }, { kind: 'production', name: null, endpointIds: [B.id] }],
      redundancyGroups: [{ name: 'postgres', endpointIds: [A.id, B.id] }],
    } });
    const dep = r.body?.data;
    check(r.status === 201 && dep?.rings?.length === 2 && dep.rings[0].openedAt && !dep.rings[1].openedAt && dep.rings[0].gate.reason === 'in_progress', 'created; the canary ring is open and in progress', msg(r));
    const g = await req('POST', '/linux-updates/deployments', { s: S.bob, business: globex.id, body: { businessId: globex.id, name: 'Steal', soakHours: 0, failureThreshold: 0, siteConcurrency: 1, requireHealthCheck: false, rings: [{ kind: 'canary', name: null, endpointIds: [A.id] }], redundancyGroups: [] } });
    check(g.status === 404 || g.status === 403 || g.status === 400, 'Globex cannot put Acme\'s computer in a deployment', msg(g));
    const w = await req('GET', `/patching/deployments/${dep.id}`, { s: S.owen, business: acme.id });
    check(w.status === 404, 'the Windows deployment routes never read a Linux one', msg(w));
    // An install whose result carries no verification (the install action is the package actions' release).
    const mkInstall = async (pc, result) => {
      const id = randomBytes(16).toString('hex');
      await prisma.actionJob.create({ data: { id, customerId: acme.id, endpointId: pc.id, actionId: 'linux.packages.install', actionVersion: 1, params: {}, reason: 'e2e', origin: 'technician', via: 'portal', requestedById: owen.id, status: 'SUCCEEDED', risk: 'high', approvalsRequired: 2, customerSignoff: false, notBefore: new Date(Date.now() - 3_600_000), notAfter: new Date(Date.now() + 3_600_000), plan: {}, digest: 'x', approvalUrl: 'x', targets: { create: [{ endpointId: pc.id, status: 'SUCCEEDED', outcome: result.outcome, result, resultAt: new Date() }] } } });
    };
    await mkInstall(A, { jobId: 'x', outcome: 'succeeded' });
    await postScan(A, { bootId: BOOT_C, kernel: { running: K_NEW, newestInstalled: K_NEW } });
    r = await req('GET', `/linux-updates/deployments/${dep.id}`, { s: S.owen, business: acme.id });
    check(r.body?.data?.status === 'PAUSED' && /Suspended automatically/.test(r.body.data.pausedReason ?? '') && r.body.data.rings[0].gate.reason === 'too_many_failures', 'an install with no verification counts against a threshold of 0: suspended automatically, with the reason', JSON.stringify({ s: r.body?.data?.status, g: r.body?.data?.rings?.[0]?.gate?.reason }));
    r = await req('POST', `/linux-updates/deployments/${dep.id}/advance`, { s: S.owen, business: acme.id });
    check(r.status === 409, 'the next ring cannot open', msg(r));
    r = await req('POST', `/linux-updates/deployments/${dep.id}/resume`, { s: S.owen, business: acme.id, body: { reason: 'looked at it' } });
    check(r.status === 200 && r.body?.data?.status === 'PAUSED', 'resuming does not promote past it: it suspends again on the next read', JSON.stringify(r.body?.data?.status));
    r = await req('POST', `/linux-updates/deployments/${dep.id}/cancel`, { s: S.owen, business: acme.id, body: { reason: 'replaced by tier 2' } });
    check(r.status === 200 && r.body?.data?.status === 'CANCELED', 'canceled by hand, with its reason', msg(r));
    // A second deployment with a threshold of 1: the unknown blocks, never passes.
    r = await req('POST', '/linux-updates/deployments', { s: S.owen, business: acme.id, body: {
      businessId: acme.id, name: 'Database tier 2', soakHours: 0, failureThreshold: 1, siteConcurrency: 1, requireHealthCheck: false,
      rings: [{ kind: 'canary', name: null, endpointIds: [A.id] }, { kind: 'production', name: null, endpointIds: [B.id] }], redundancyGroups: [{ name: 'postgres', endpointIds: [A.id, B.id] }],
    } });
    const dep2 = r.body?.data;
    await mkInstall(A, { jobId: 'x', outcome: 'succeeded', linuxPackages: { kind: 'install', verified: null, verifiedBy: 'package-db' } });
    await postScan(A, { bootId: BOOT_C, kernel: { running: K_NEW, newestInstalled: K_NEW } });
    r = await req('GET', `/linux-updates/deployments/${dep2.id}`, { s: S.owen, business: acme.id });
    check(r.body?.data?.rings?.[0]?.gate?.reason === 'verification_unknown' && r.body.data.next?.may === false, 'an unknown verification within the threshold blocks the next ring, never passes it', JSON.stringify(r.body?.data?.rings?.[0]?.gate));
    await mkInstall(A, { jobId: 'x', outcome: 'succeeded', linuxPackages: { kind: 'install', verified: true, verifiedBy: 'package-db' } });
    await sleep(1100);
    await postScan(A, { bootId: BOOT_C, kernel: { running: K_NEW, newestInstalled: K_NEW } });
    r = await req('GET', `/linux-updates/deployments/${dep2.id}`, { s: S.owen, business: acme.id });
    check(r.body?.data?.rings?.[0]?.gate?.ok === true, 'verified by the package database with a signed scan since: the ring passes', JSON.stringify(r.body?.data?.rings?.[0]?.gate));
    check((r.body?.data?.rings?.[0]?.manifests ?? []).some((m) => m.key === 'apt|debian|12|amd64'), 'its manifest view groups the computers by (package manager, OS, version, architecture)', JSON.stringify((r.body?.data?.rings?.[0]?.manifests ?? []).map((m) => m.key)));
    r = await req('POST', `/linux-updates/deployments/${dep2.id}/advance`, { s: S.owen, business: acme.id });
    check(r.status === 200 && !!r.body?.data?.rings?.[1]?.openedAt, 'the production ring opens', msg(r));
    // A in maintenance (a reboot in flight) holds B, its redundancy group peer.
    const a = await askReboot(A, { basis: 'authorized', overrideLimits: true });
    check(a.status === 201, 'a reboot of db1 is requested (in maintenance now)', msg(a));
    await postScan(B, { bootId: BOOT_C });
    const b = await askReboot(B, { basis: 'required', overrideLimits: true });
    check(b.status === 409 && code(b) === 'RING_HOLDS_REBOOT' && /postgres/.test(JSON.stringify(b.body)), 'db2 is held: never two members of the postgres group in maintenance at once', msg(b));
    const p = await req('POST', `/linux-updates/deployments/${dep2.id}/pause`, { s: S.owen, business: acme.id, body: { reason: 'change freeze' } });
    check(p.status === 200 && p.body?.data?.status === 'PAUSED' && p.body.data.pausedReason === 'change freeze', 'paused by hand, with its reason', msg(p));
  }

  section('Windows is unchanged');
  {
    const l = await req('GET', `/patching/deployments?businessId=${acme.id}`, { s: S.owen, business: acme.id });
    check(l.status === 200 && Array.isArray(l.body?.data) && l.body.data.length === 0, 'the Windows deployment list does not show Linux deployments', msg(l));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.linuxReboot.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.linuxRebootPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchDeployment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.linuxPackageUpdate.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.linuxUpdateInventory.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
      await prisma.site.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    }
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (kids.api) console.error(kids.api.log.slice(-2500)); if (kids.signer) console.error(kids.signer.log.slice(-1500)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  });
