#!/usr/bin/env node
/**
 * End-to-end proof of 0.256 (§258): headless Linux enrolment (no RustDesk),
 * the Linux management worker, and its first action, linux.health.check@1.
 *
 * Self-contained, like e2e-update-uninstall.mjs: a signed update repository
 * from the offline release tool (the Windows agent, the approval keys and a
 * stand-in Linux worker build as linux/amd64/rem0te-linux-worker), the
 * approval signer as its own process, the compiled API on its own port
 * (3761, signer 3762/3763) against a scratch database. The worker is
 * `rem0te-action-sim linux-worker`: the worker's own poll loop
 * (internal/linuxworker) and verifier (internal/action, with the worker's
 * target binding), polling the real API with the device secret; only the
 * approval keys (from the signed repository here, by file), "this build"'s
 * digest and the health it reads (a fixture) are supplied.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/b/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/b/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/b/rem0te-release ACTION_SIM=/tmp/b/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_lw_scratch node scripts/e2e-linux-worker.mjs
 *
 * It proves:
 *   - a headless claim names the computer by a management ID and no RustDesk
 *     ID (never a made-up one); the database refuses a node with neither,
 *     and a management ID of another shape;
 *   - every refusal of enrolment holds for a management ID: both names or
 *     neither, a token already used, another business's token or deployment
 *     key for a computer already enrolled (cross-customer adoption), a wrong
 *     secret, and an unknown management ID never lands in the pool;
 *   - the heartbeat authenticates by management ID and secret, and the
 *     console shows "No remote control installed" (the list and the device);
 *   - the worker's poll is not a heartbeat (it moves no liveness), refuses a
 *     wrong secret and a computer that is not Linux, and is handed Linux
 *     actions only, only for its own computer;
 *   - a health check requested by the owner, approved once on the signer,
 *     is delivered to the worker's poll, verified and run by the worker's
 *     own code, and its signed result recorded; the read-only agent's
 *     heartbeat is never handed the plan, signed channel or not;
 *   - cross-customer: another business's owner cannot request it, and
 *     another business's worker is never handed it.
 *
 * What it proves is SIMULATED behaviour: the worker runs as the simulator,
 * as this user, with a fixture for the health it reads; no real Linux server
 * has enrolled headless or run the worker.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.LW_API_PORT ?? 3761);
const SIGNER_PUBLIC = Number(process.env.LW_SIGNER_PUBLIC_PORT ?? 3762);
const SIGNER_INTERNAL = Number(process.env.LW_SIGNER_INTERNAL_PORT ?? 3763);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-worker-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const mgmtId = () => `rm-${randomBytes(16).toString('hex')}`;
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-lw-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.256 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
// A stand-in Linux worker build: what the signed targets name, and what the simulator says it is.
const workerBin = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker 0.256 '), randomBytes(64)]);
writeFileSync(path.join(files, 'worker-amd64'), workerBin);
const WORKER_SHA = sha(workerBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
writeFileSync(path.join(files, 'approval-keys.json'), kg.stdout);
// 0.315.1 (§325): a stand-in RustDesk .deb and the signed posix/rustdesk.txt naming its digest, as the release signer writes it (§207).
const DEB = Buffer.concat([Buffer.from('!<arch>\nstand-in rustdesk 1.4.9 '), randomBytes(64)]);
const DEB_SHA = sha(DEB);
writeFileSync(path.join(files, 'rustdesk.txt'), `schema=rem0te-posix-rustdesk/1\nversion=1.4.9\nlinux_x86_64=${DEB_SHA}\nlinux_aarch64=\nmacos_x86_64=\nmacos_aarch64=\n`);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`,
  '-add', `linux/amd64/rem0te-linux-worker=${path.join(files, 'worker-amd64')}`, '-add', `posix/rustdesk.txt=${path.join(files, 'rustdesk.txt')}`);
const ROOT1 = path.join(repo, 'metadata', '1.root.json');
// A loopback stand-in for RustDesk's release downloads (never github.com in a test): the package, or other bytes
// while the flag file exists. Its own process: the worker polls are spawnSync, which would block a server in this one.
writeFileSync(path.join(files, 'rustdesk.deb'), DEB);
const WRONG_FLAG = path.join(files, 'serve-wrong-deb');
const dl = spawn(process.execPath, ['-e', `
  const fs = require('node:fs');
  const srv = require('node:http').createServer((q, s) => {
    if (q.url !== '/1.4.9/rustdesk-1.4.9-x86_64.deb') { s.writeHead(404); s.end(); return; }
    s.writeHead(200); s.end(fs.existsSync(process.argv[2]) ? Buffer.from('not the signed package') : fs.readFileSync(process.argv[1]));
  });
  srv.listen(0, '127.0.0.1', () => console.log(srv.address().port));`, path.join(files, 'rustdesk.deb'), WRONG_FLAG], { stdio: ['ignore', 'pipe', 'inherit'] });
const DL_BASE = `http://127.0.0.1:${await new Promise((r) => dl.stdout.once('data', (d) => r(String(d).trim())))}/`;
const serveWrong = (on) => { if (on) writeFileSync(WRONG_FLAG, '1'); else rmSync(WRONG_FLAG, { force: true }); };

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
  // 0.315.2 (§326): the automation sweep asks for a Linux script schedule's plans.
  AUTOMATION_SWEEP: 'on', AUTOMATION_SWEEP_SECONDS: '2',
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
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${m[1]}` };
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${JSON.stringify(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
// Never log a device secret: the bodies below carry one, the answers never do.
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400).replace(/[A-Za-z0-9_-]{40,}/g, '…')}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const signerPost = (id, p, body) => sj(`${ORIGIN}/approve/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approve(jobId, who) {
  const c = await signerPost(jobId, '/challenge', { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return signerPost(jobId, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}

// ── A simulated headless Linux computer ─────────────────────────────────────
let keysFile;
const HEALTH = {
  bootId: '0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6', kernel: '6.8.0-90-generic', uptimeSec: 86400,
  root: { path: '/', freeBytes: 21474836480, inodesFree: 1200000, inodesTotal: 1310720 },
  var: { path: '/var', freeBytes: 21474836480, inodesFree: 1200000, inodesTotal: 1310720 },
  pm: 'dpkg', pmLock: 'free', pmLocksHeld: [], pmDbOk: true, pmDbDetail: 'dpkg --audit: no problems reported',
  autoUpdaters: [{ name: 'unattended-upgrades', enabled: true, active: true }], errors: [], checkedAt: '',
};
function computer(name, { managementId = mgmtId(), secret = randomBytes(32).toString('base64url') } = {}) {
  const dir = path.join(work, `pc-${name}`);
  mkdirSync(path.join(dir, 'state'), { recursive: true });
  const conf = path.join(dir, 'rem0te-agent.conf');
  writeFileSync(conf, `API_BASE=${API}\nMANAGEMENT_ID=${managementId}\n`);
  const secretFile = path.join(dir, 'rem0te-agent.secret');
  writeFileSync(secretFile, secret); chmodSync(secretFile, 0o600);
  const health = path.join(dir, 'health.json');
  writeFileSync(health, JSON.stringify(HEALTH));
  return { name, dir, conf, secretFile, health, state: path.join(dir, 'state'), managementId, secret };
}
/** One poll of the worker's own code (rem0te-action-sim linux-worker). */
function workerPoll(pc, extra = []) {
  const p = spawnSync(SIM, ['linux-worker', '-conf', pc.conf, '-secret-file', pc.secretFile, '-rot-dir', path.join(pc.dir, 'rot'), '-state', pc.state,
    '-keys', keysFile, '-self-sha', WORKER_SHA, '-arch', 'amd64', '-health', pc.health, ...extra], { encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
}
const claim = (body) => req('POST', '/enrollment/claim', { body });
const heartbeat = (pc, extra = {}) => req('POST', '/enrollment/heartbeat', { body: { managementId: pc.managementId, agentSecret: pc.secret, hostname: pc.name, platform: 'linux', agentVersion: '0.256.0', ...extra } });
const poll = (pc, extra = {}) => req('POST', '/enrollment/worker/poll', { body: { managementId: pc.managementId, agentSecret: pc.secret, workerVersion: '0.256.0', workerSha256: WORKER_SHA, arch: 'amd64', actions: ['linux.health.check@1'], actionResults: [], ...extra } });

const created = { businesses: [], users: [] };
// 0.311.5: the RustDesk rotation (0.309) makes the escrow key pair, sealed with this suite's own random
// ENCRYPTION_KEY. Left behind, the next suite on the same database (local-admin, in run-e2e.sh's order)
// finds it current, cannot open it and rejects its escrow as unknown_key. Only keys this run made are removed.
const escrowKeysBefore = new Set((await prisma.localAdminEscrowKey.findMany({ select: { keyId: true } })).map((k) => k.keyId));

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): Acme and Globex, one owner each, two approvers on the signer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LW Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LW Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `lw-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LW', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'LW olivia' }) };
  await prisma.userMfaMethod.create({ data: { userId: olivia.id, type: 'WEBAUTHN', isActive: true, credentialId: pk.olivia.credentialId, publicKey: Buffer.from(pk.olivia.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  // A Windows computer of Acme's, with RustDesk, for the regressions below.
  const winEp = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: 'LW-WIN', hostname: 'LW-WIN', platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date() } });
  const win = { id: winEp.id, rid: String(100000000 + ((Math.random() * 899999999) | 0)), secret: randomBytes(24).toString('hex') };
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: win.id, rustdeskId: win.rid, agentSecretHash: sha(win.secret) } });
  check(true, `two customers, three people, one Windows computer; temp ${work}`);

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = { owen: await login(owen.email), bob: await login(bob.email), olivia: await login(olivia.email) };
  {
    const list = await req('GET', '/auth/passkeys', { s: S.olivia });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add: ${add.stderr}`);
    const metas = readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a));
    const targets = await (await fetch(`${API}/public/updates/metadata/${metas[0]}`)).json();
    const t = targets.signed.targets['approval/keys.json'];
    keysFile = path.join(work, 'keys.json');
    writeFileSync(keysFile, Buffer.from(await (await fetch(`${API}/public/updates/targets/approval/${t.hashes.sha256}.keys.json`)).arrayBuffer()));
    const w = targets.signed.targets['linux/amd64/rem0te-linux-worker'];
    const served = Buffer.from(await (await fetch(`${API}/public/updates/targets/linux/amd64/${w.hashes.sha256}.rem0te-linux-worker`)).arrayBuffer());
    check(w?.hashes?.sha256 === WORKER_SHA && sha(served) === WORKER_SHA, 'the signed repository names linux/amd64/rem0te-linux-worker and the portal serves it by its digest (what the installer downloads and checks)');
  }
  S.owenF = await stepUp(S.owen); S.bobF = await stepUp(S.bob);
  const mint = async (s, businessId) => {
    const r = await req('POST', '/enrollment/tokens', { s, body: { businessId } });
    if (r.status !== 201 && r.status !== 200) throw new Error(`token: ${msg(r)}`);
    return r.body.data.token;
  };

  // ── Headless enrolment ────────────────────────────────────────────────────
  section('Headless enrolment: a management ID, no RustDesk ID, the same claim and refusals');
  const A = computer('lw-acme-pve01');
  {
    const tok = await mint(S.owenF, acme.id);
    let r = await claim({ token: tok, managementId: A.managementId, rustdeskId: '123456789', hostname: A.name, platform: 'linux', agentSecret: A.secret });
    check(r.status === 400, 'a claim naming both a RustDesk ID and a management ID is refused', msg(r));
    r = await claim({ token: tok, hostname: A.name, platform: 'linux', agentSecret: A.secret });
    check(r.status === 400, 'a claim naming neither is refused', msg(r));
    r = await claim({ token: tok, managementId: '1234567890', hostname: A.name, platform: 'linux', agentSecret: A.secret });
    check(r.status === 400, 'a management ID of another shape (a number, as a RustDesk ID would be) is refused by validation', msg(r));
    r = await claim({ token: tok, managementId: A.managementId, hostname: A.name, platform: 'linux', password: 'never-stored-1', agentSecret: A.secret });
    check(r.status === 200, 'the headless claim is accepted with the business\'s token', msg(r));
    A.id = r.body?.data?.endpoint?.id;
    const n = await prisma.rustdeskNode.findUnique({ where: { managementId: A.managementId } });
    const e = await prisma.endpoint.findUnique({ where: { id: A.id } });
    check(!!n && n.rustdeskId === null && n.managementId === A.managementId && n.agentSecretHash === sha(A.secret) && n.endpointId === A.id,
      'the node is named by its management ID, has NO RustDesk ID, and holds the secret\'s digest', JSON.stringify({ rid: n?.rustdeskId, mid: n?.managementId }));
    check(n?.permanentPassword === null, 'no RustDesk password is kept for a computer with no RustDesk');
    check(e?.customerId === acme.id && e.status === 'ACTIVE' && e.name === A.name, 'it lands ACTIVE in the token\'s business, named by its host name');
    const audit = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_CLAIMED', resourceId: A.id } });
    check(audit?.metadata?.managementId === A.managementId && !('rustdeskId' in (audit?.metadata ?? {})), 'the claim\'s audit row names the management ID', JSON.stringify(audit?.metadata));
    r = await claim({ token: tok, managementId: mgmtId(), hostname: 'again', platform: 'linux', agentSecret: randomBytes(32).toString('base64url') });
    check(r.status === 400, 'the token is single-use, for a headless claim too', msg(r));
  }
  section('The database holds the rule: one name at least, and a management ID of exactly one shape');
  {
    const ep = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: 'LW-NONAME', status: 'ACTIVE' } });
    let refused = false;
    try { await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: ep.id, agentSecretHash: sha('x') } }); } catch { refused = true; }
    check(refused, 'a node with neither a RustDesk ID nor a management ID is refused (CHECK RustdeskNode_identity_present)');
    refused = false;
    try { await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: ep.id, managementId: 'rm-NOT-HEX', agentSecretHash: sha('x') } }); } catch { refused = true; }
    check(refused, 'a management ID of another shape is refused (CHECK RustdeskNode_managementId_format)');
    await prisma.endpoint.delete({ where: { id: ep.id } });
  }
  section('Cross-customer: another business\'s token or deployment key cannot adopt the headless computer');
  {
    const tokG = await mint(S.bobF, globex.id);
    let r = await claim({ token: tokG, managementId: A.managementId, hostname: 'stolen', platform: 'linux', agentSecret: A.secret });
    check(r.status === 400 && /management ID/.test(JSON.stringify(r.body)), 'Globex\'s token with Acme\'s management ID and even the right secret: refused', msg(r));
    const keyRaw = randomBytes(24).toString('hex');
    await prisma.deploymentKey.create({ data: { tenantId: tenant.id, customerId: globex.id, name: `LW key ${sfx}`, keyHash: sha(keyRaw), keyHint: keyRaw.slice(-4), mode: 'active', maxUses: 5, expiresAt: new Date(Date.now() + 3600_000), createdById: bob.id } });
    r = await claim({ token: keyRaw, managementId: A.managementId, hostname: 'stolen', platform: 'linux', agentSecret: A.secret });
    check(r.status === 400, 'Globex\'s deployment key with Acme\'s management ID: refused', msg(r));
    const e = await prisma.endpoint.findUnique({ where: { id: A.id } });
    check(e?.customerId === acme.id && e.name === A.name, 'the computer is still Acme\'s, unchanged');
  }

  section('The read-only agent\'s heartbeat, by management ID');
  {
    let r = await heartbeat(A);
    check(r.status === 200 && r.body?.data?.authenticated === true && r.body.data.endpointId === A.id, 'authenticated by management ID and secret', msg(r));
    check(r.body?.data?.rustdeskRegistered === null, 'no hbbs answer is asked for a computer with no RustDesk');
    r = await heartbeat({ ...A, secret: randomBytes(32).toString('base64url') });
    check(r.status === 401, 'a wrong secret: 401', msg(r));
    const stranger = mgmtId();
    r = await heartbeat({ ...A, managementId: stranger });
    const pooled = await prisma.rustdeskNode.findUnique({ where: { managementId: stranger } });
    check(r.status === 401 && !pooled, 'an unknown management ID: 401, and no unassigned row is made for it', msg(r));
    r = await req('POST', '/enrollment/heartbeat', { body: { managementId: A.managementId, rustdeskId: '123456789', agentSecret: A.secret } });
    check(r.status === 400, 'a heartbeat naming both: refused', msg(r));
  }
  section('The console says "No remote control installed"; nothing pretends to connect');
  {
    const d = await req('GET', `/endpoints/${A.id}`, { s: S.owen, business: acme.id });
    const node = d.body?.data?.rustdeskNode ?? d.body?.rustdeskNode;
    check(d.status === 200 && node?.managementId === A.managementId && node.rustdeskId === null, 'the device page reads a management ID and no RustDesk ID', msg(d));
    const l = await req('GET', '/endpoints/list?pageSize=100', { s: S.owen, business: acme.id });
    const rows = l.body?.data?.rows ?? [];
    check(rows.find((x) => x.id === A.id)?.remoteControl === 'none' && rows.find((x) => x.id === win.id)?.remoteControl === 'rustdesk', 'the list marks it remoteControl "none", and the Windows computer "rustdesk"', JSON.stringify(rows.map((x) => [x.name, x.remoteControl])));
  }

  // ── The worker ────────────────────────────────────────────────────────────
  section('Before the worker: the health check is not offered');
  {
    const r = await req('POST', `/endpoints/${A.id}/actions`, { s: S.owenF, business: acme.id, body: { actionId: 'linux.health.check', version: 1, params: {}, reason: 'health before patching' } });
    check(r.status === 409 && code(r) === 'ENDPOINT_NOT_READY' && /management worker/.test(JSON.stringify(r.body)), 'refused: the Linux worker has not checked in', msg(r));
    const w = await req('POST', `/endpoints/${win.id}/actions`, { s: S.owenF, business: acme.id, body: { actionId: 'linux.health.check', version: 1, params: {}, reason: 'wrong platform' } });
    check(w.status === 409 && /Linux computers only/.test(JSON.stringify(w.body)), 'on a Windows computer: refused, Linux only', msg(w));
  }
  section('The worker\'s poll: device secret, Linux only, not a heartbeat');
  {
    const before = await prisma.endpoint.findUnique({ where: { id: A.id }, select: { lastSeenAt: true } });
    await sleep(1100);
    let r = await poll(A);
    const after = await prisma.endpoint.findUnique({ where: { id: A.id }, select: { lastSeenAt: true, linuxWorkerSha256: true, linuxWorkerArch: true, linuxWorkerActions: true, linuxWorkerSeenAt: true } });
    check(r.status === 200 && r.body?.data?.endpointId === A.id && r.body.data.actions.length === 0, 'authenticated; nothing due', msg(r));
    check(after.linuxWorkerSha256 === WORKER_SHA && after.linuxWorkerArch === 'amd64' && JSON.stringify(after.linuxWorkerActions) === '["linux.health.check@1"]' && !!after.linuxWorkerSeenAt,
      'it records only what the worker says about itself', JSON.stringify(after));
    check(after.lastSeenAt?.getTime() === before.lastSeenAt?.getTime(), 'it moves no liveness: a poll is not a heartbeat');
    await poll(A, { actions: ['linux.health.check@1', 'windows.service.start@1', 'linux.anything@9'] });
    const acts = (await prisma.endpoint.findUnique({ where: { id: A.id }, select: { linuxWorkerActions: true } })).linuxWorkerActions;
    check(!acts.includes('windows.service.start@1'), 'a Windows action the worker claims is not recorded as the worker\'s', JSON.stringify(acts));
    await poll(A);
    r = await poll({ ...A, secret: randomBytes(32).toString('base64url') });
    check(r.status === 401, 'a wrong secret: 401', msg(r));
    r = await req('POST', '/enrollment/worker/poll', { body: { rustdeskId: win.rid, agentSecret: win.secret, workerVersion: '0.256.0', workerSha256: WORKER_SHA, arch: 'amd64', actions: ['linux.health.check@1'], actionResults: [] } });
    check(r.status === 400 && /Linux computers only/.test(JSON.stringify(r.body)), 'a Windows computer\'s secret cannot make it a Linux worker', msg(r));
    const wfx = await prisma.endpoint.findUnique({ where: { id: win.id }, select: { linuxWorkerSeenAt: true } });
    check(wfx.linuxWorkerSeenAt === null, 'and nothing was recorded for it');
    // 0.305.1 (§210, §258, linux.worker-identity-across-rotation): a Linux heartbeat's enrolment identity counts
    // only when the worker that polled reports it too; else a rotation is neither carried nor let past the hold.
    const proto = async () => (await prisma.rustdeskNode.findFirst({ where: { endpointId: A.id }, select: { enrolmentIdentityProtocol: true } })).enrolmentIdentityProtocol;
    const live = { uptimeSeconds: 9, agentSecretRotation: 1, agentEnrolmentIdentity: 1 };
    r = await heartbeat(A, live);
    const p0 = await proto();
    check(r.status === 200 && p0 === null && (await prisma.endpoint.findUnique({ where: { id: A.id }, select: { linuxWorkerEnrolmentIdentity: true } })).linuxWorkerEnrolmentIdentity === null,
      'a worker that did not report the protocol: the sh agent\'s report is set aside (no carry, the hold stays)', `${msg(r)} ${p0}`);
    await poll(A, { agentEnrolmentIdentity: 1 });
    r = await heartbeat(A, live);
    check(r.status === 200 && (await proto()) === 1, 'the worker reports it: the sh agent\'s report is recorded', msg(r));
    r = await poll(A, { agentEnrolmentIdentity: 'one' });
    check(r.status === 400, 'a protocol that is not a number is refused', msg(r));
    await poll(A);
    check((await prisma.endpoint.findUnique({ where: { id: A.id }, select: { linuxWorkerEnrolmentIdentity: true } })).linuxWorkerEnrolmentIdentity === null, 'a later poll without it records none (an older worker put back)');
  }

  section('A health check: requested, approved once, run by the worker, its signed result recorded');
  let jobId;
  {
    const r = await req('POST', `/endpoints/${A.id}/actions`, { s: S.owenF, business: acme.id, body: { actionId: 'linux.health.check', version: 1, params: {}, reason: 'health before patching' } });
    jobId = r.body?.data?.id;
    check(r.status === 201 && !!jobId && r.body.data.status === 'AWAITING_APPROVAL', 'requested; awaiting approval on the signer', msg(r));
    const job = await prisma.actionJob.findUnique({ where: { id: jobId } });
    const t = job?.plan?.targets?.[0];
    check(job?.risk === 'low' && job.approvalsRequired === 1, 'low risk: one approver', JSON.stringify({ risk: job?.risk, need: job?.approvalsRequired }));
    check(job?.plan?.artifact?.target === 'linux/amd64/rem0te-linux-worker' && job.plan.artifact.sha256 === WORKER_SHA, 'the plan names the signed worker build, not the Windows agent', JSON.stringify(job?.plan?.artifact));
    check(t?.endpointId === A.id && t.rustdeskId === '' && t.managementId === A.managementId && t.deviceSecretSha256 === sha(A.secret),
      'its target binds the endpoint, the enrolment identity and the management ID, with no RustDesk ID', JSON.stringify(t));
    const g = await req('POST', `/endpoints/${A.id}/actions`, { s: S.bobF, business: globex.id, body: { actionId: 'linux.health.check', version: 1, params: {}, reason: 'cross-customer' } });
    check(g.status === 404 || g.status === 403, 'Globex\'s owner cannot request it on Acme\'s computer', msg(g));
    const p = await req('POST', `/endpoints/${A.id}/actions`, { s: S.owenF, business: acme.id, body: { actionId: 'linux.health.check', version: 1, params: { command: 'id' }, reason: 'open params' } });
    check(p.status === 400 && code(p) === 'PARAMS_NOT_ALLOWED', 'closed parameters: anything in params is refused', msg(p));
    const a = await approve(jobId, pk.olivia);
    check(a.status === 200, 'approved once on the signer', JSON.stringify(a.body).slice(0, 200));
  }
  {
    // The read-only agent's heartbeat is never handed it, even claiming the signed channel.
    const h1 = await heartbeat(A);
    const h2 = await heartbeat(A, { updateChannel: 'signed', agentActions: ['linux.health.check@1'], agentSha256: WORKER_SHA });
    check(!(h1.body?.data?.actions ?? []).length && !(h2.body?.data?.actions ?? []).some((x) => x.jobId === jobId), 'the heartbeat is never handed a Linux plan (standard or signed channel)', JSON.stringify([h1.body?.data?.actions, h2.body?.data?.actions]));
    // Put it back to the standard agent (the signed heartbeat above recorded a channel).
    await prisma.endpoint.update({ where: { id: A.id }, data: { updateChannel: 'legacy', signedSeenAt: null, agentActions: [], agentSha256: null } });
    // Another business's worker is never handed it.
    const tokG = await mint(S.bobF, globex.id);
    const G = computer('lw-globex-web');
    const c = await claim({ token: tokG, managementId: G.managementId, hostname: G.name, platform: 'linux', agentSecret: G.secret });
    G.id = c.body?.data?.endpoint?.id;
    const gp = workerPoll(G);
    check(c.status === 200 && gp.endpointId === G.id && gp.ran.length === 0, 'Globex\'s worker polls and is handed nothing of Acme\'s', JSON.stringify(gp).slice(0, 300));
  }
  {
    const out = workerPoll(A);
    const r = out.ran?.[0];
    check(out.endpointId === A.id && r?.jobId === jobId && r.outcome === 'succeeded', 'the worker took it, verified it (signature, catalog, target, window, artifact, approvals, revocations) and ran it', JSON.stringify(out).slice(0, 500));
    check(r?.linuxHealth?.pm === 'dpkg' && r.linuxHealth.pmLock === 'free' && r.linuxHealth.pmDbOk === true && !!r.signed, 'its result carries what it read, signed by the computer', JSON.stringify(r?.linuxHealth).slice(0, 200));
    check(out.reported === 1 && out.acked === 1, 'and reported it on the same run (a second poll), acknowledged', JSON.stringify({ reported: out.reported, acked: out.acked }));
    // 0.305.1 (§210, §258): the worker's own poll says it names itself by the carried enrolment identity.
    const wid = await prisma.endpoint.findUnique({ where: { id: A.id }, select: { linuxWorkerEnrolmentIdentity: true } });
    check(wid.linuxWorkerEnrolmentIdentity === 1, 'the worker\'s own poll reports the enrolment-identity protocol, and it is recorded', JSON.stringify(wid));
    const t = await prisma.actionTarget.findFirst({ where: { jobId } });
    const job = await prisma.actionJob.findUnique({ where: { id: jobId } });
    check(t?.status === 'SUCCEEDED' && t.result?.linuxHealth?.kernel === HEALTH.kernel && job?.status === 'SUCCEEDED', 'recorded SUCCEEDED, with the health facts', JSON.stringify({ t: t?.status, j: job?.status }));
    const again = workerPoll(A);
    check(again.ran.length === 0, 'it is not handed again once its result is in');
    const v = await req('GET', `/actions/${jobId}`, { s: S.owen, business: acme.id });
    check(v.status === 200 && JSON.stringify(v.body).includes('linuxHealth'), 'the job view carries the facts for the console');
  }
  section('A worker that is not the published build is not offered a plan');
  {
    await poll(A, { workerSha256: 'f'.repeat(64) });
    const r = await req('POST', `/endpoints/${A.id}/actions`, { s: S.owenF, business: acme.id, body: { actionId: 'linux.health.check', version: 1, params: {}, reason: 'stale build' } });
    check(r.status === 409 && /currently published/.test(JSON.stringify(r.body)), 'refused: it would refuse the plan itself', msg(r));
  }
  section('RustDesk rotation on Linux (0.309, §313): a signed plan, the password drawn by the worker and escrowed, stored only after it opens');
  {
    // A Linux computer with RustDesk (named by its RustDesk ID), and a second approver: the rotation is high risk.
    const priya = await mkUser('priya-approver', { platformPermissions: ['technicians:manage'] });
    pk.priya = syntheticPasskey({ userId: priya.id, name: 'LW priya' });
    await prisma.userMfaMethod.create({ data: { userId: priya.id, type: 'WEBAUTHN', isActive: true, credentialId: pk.priya.credentialId, publicKey: Buffer.from(pk.priya.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
    const pl = await req('GET', '/auth/passkeys', { s: await login(priya.email) });
    const mine = (pl.body?.data ?? pl.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    check(add.status === 0, 'a second approver on the signer', add.stderr);
    const R = computer('lw-acme-rd01');
    R.rid = String(100000000 + ((Math.random() * 899999999) | 0));
    writeFileSync(R.conf, `API_BASE=${API}\n`);
    R.rdConf = path.join(R.dir, 'RustDesk.toml'); writeFileSync(R.rdConf, `id = '${R.rid}'\n`);
    R.sim = path.join(R.dir, 'rustdesk-sim');
    const c = await claim({ token: await mint(S.owenF, acme.id), rustdeskId: R.rid, hostname: R.name, platform: 'linux', agentSecret: R.secret, password: 'OldRustdesk0000000001' });
    R.id = c.body?.data?.endpoint?.id;
    check(c.status === 200 && !!R.id, 'a Linux computer enrolled by its RustDesk ID', msg(c));
    await prisma.endpoint.update({ where: { id: R.id }, data: { status: 'ACTIVE', isOnline: true, lastSeenAt: new Date() } });
    const revealed = async () => (await req('GET', `/endpoints/${R.id}/password`, { s: S.owenF, business: acme.id })).body?.data?.password;
    const before = await revealed();
    let r = await req('POST', `/endpoints/${R.id}/rotate-credential`, { s: S.owenF, business: acme.id });
    check(r.status === 400 && code(r) === 'LINUX_AGENT_READ_ONLY', 'without a worker: the read-only refusal stands', msg(r));
    let d = await req('GET', `/endpoints/${R.id}/diagnostics`, { s: S.owen, business: acme.id });
    let cred = (d.body?.data?.checks ?? d.body?.checks ?? []).find((x) => x.key === 'credential_sync');
    check(!!cred && cred.actions.length === 0 && cred.nextSteps.some((x) => /management worker/.test(x)), 'diagnostics offers no rotation and says why', JSON.stringify(cred).slice(0, 300));
    const rdArgs = ['-rustdesk-config', R.rdConf, '-rustdesk-sim', R.sim];
    const first = workerPoll(R, rdArgs);
    check(first.endpointId === R.id, 'its worker polls by the RustDesk ID it reads from RustDesk\'s own configuration', JSON.stringify(first).slice(0, 300));
    const acts = (await prisma.endpoint.findUnique({ where: { id: R.id }, select: { linuxWorkerActions: true } })).linuxWorkerActions;
    check(acts.includes('linux.rustdesk.rotate@1'), 'the worker reports linux.rustdesk.rotate@1', JSON.stringify(acts));
    d = await req('GET', `/endpoints/${R.id}/diagnostics`, { s: S.owen, business: acme.id });
    cred = (d.body?.data?.checks ?? d.body?.checks ?? []).find((x) => x.key === 'credential_sync');
    check(cred?.actions?.some((x) => x.id === 'rotate_credential'), 'with the worker: diagnostics offers Rotate credential', JSON.stringify(cred).slice(0, 300));
    r = await req('POST', `/endpoints/${R.id}/rotate-credential`, { s: S.owenF, business: acme.id });
    const rj = r.body?.data?.jobId;
    check(r.status === 200 && r.body?.data?.status === 'PENDING_APPROVAL' && !!rj, 'Rotate credential becomes a plan waiting for its approvers', msg(r));
    const job = await prisma.actionJob.findUnique({ where: { id: rj } });
    const keyRow = await prisma.localAdminEscrowKey.findFirst({ where: { retiredAt: null } });
    check(job?.actionId === 'linux.rustdesk.rotate' && job.risk === 'high' && job.approvalsRequired === 2 && JSON.stringify(Object.keys(job.params).sort()) === '["escrowKey","escrowKid"]'
      && job.params.escrowKid === keyRow?.keyId && job.plan?.targets?.[0]?.rustdeskId === R.rid && !/password/i.test(JSON.stringify(job.params)),
      'high risk, two approvers; its only parameters are the escrow key the local administrator rotation uses (no password)', JSON.stringify({ a: job?.actionId, risk: job?.risk, params: job?.params && Object.keys(job.params) }));
    const g = await req('POST', `/endpoints/${R.id}/rotate-credential`, { s: S.bobF, business: globex.id });
    check(g.status === 404 || g.status === 403, 'Globex\'s owner cannot rotate Acme\'s computer', msg(g));
    check((await approve(rj, pk.olivia)).status === 200 && (await approve(rj, pk.priya)).status === 200, 'approved by two people on the signer');
    const hb = await heartbeat({ ...R, managementId: undefined }, { rustdeskId: R.rid, updateChannel: 'signed' });
    check(!(hb.body?.data?.actions ?? []).some((x) => x.jobId === rj) && !JSON.stringify(hb.body).includes('pendingPassword'), 'the sh agent\'s heartbeat is handed neither the plan nor a password', JSON.stringify(hb.body?.data ?? {}).slice(0, 200));
    await prisma.endpoint.update({ where: { id: R.id }, data: { updateChannel: 'legacy', signedSeenAt: null } });
    const out = workerPoll(R, rdArgs);
    const rr = out.ran?.find((x) => x.jobId === rj);
    const applied = readFileSync(R.sim, 'utf8').trim();
    check(rr?.outcome === 'succeeded' && rr.rustdesk?.set === true && rr.rustdesk.escrow?.schema === 'rem0te-laps-escrow/1' && !!rr.signed && /^[0-9a-f]{64}$/.test(applied), 'the worker drew a password, applied it with rustdesk --password and reported only its ciphertext, signed', JSON.stringify(rr).slice(0, 400));
    const after = await revealed();
    check(after && after !== before && sha(after) === applied, 'the server opened the escrow and stores exactly the password RustDesk was given; the old one is gone', `${!!after} ${after !== before}`);
    const t = await prisma.actionTarget.findFirst({ where: { jobId: rj } });
    check(t?.status === 'SUCCEEDED' && t.result?.rustdesk?.escrow?.stored === 'stored' && !t.result.rustdesk.escrow.ct && !JSON.stringify(t.result).includes(after), 'the stored result keeps the ciphertext\'s hash and commitment, never the ciphertext or the password', JSON.stringify(t?.result?.rustdesk));
    const audit = await prisma.activityLog.findMany({ where: { resourceId: R.id, action: { in: ['ENDPOINT_CREDENTIAL_ROTATED', 'ENDPOINT_CREDENTIAL_ROTATION_FAILED'] } } });
    check(audit.some((a) => a.action === 'ENDPOINT_CREDENTIAL_ROTATED' && a.metadata?.source === 'linux_worker' && a.metadata?.jobId === rj) && !audit.some((a) => JSON.stringify(a.metadata).includes(after)), 'audited ENDPOINT_CREDENTIAL_ROTATED (source linux_worker), naming no password');
    // RustDesk refuses: uncertain, and the stored password stays.
    writeFileSync(R.sim, 'fail');
    r = await req('POST', `/endpoints/${R.id}/rotate-credential`, { s: S.owenF, business: acme.id });
    const rj2 = r.body?.data?.jobId;
    await approve(rj2, pk.olivia); await approve(rj2, pk.priya);
    const out2 = workerPoll(R, rdArgs);
    const r2 = out2.ran?.find((x) => x.jobId === rj2);
    check(r2?.outcome === 'uncertain' && r2.reason === 'set_failed' && (await revealed()) === after, 'rustdesk refused: uncertain, and the stored password is unchanged', JSON.stringify(r2).slice(0, 300));
    const failed = await prisma.activityLog.findFirst({ where: { resourceId: R.id, action: 'ENDPOINT_CREDENTIAL_ROTATION_FAILED' } });
    check(failed?.metadata?.reason === 'set_failed' && failed.metadata.jobId === rj2, 'audited ENDPOINT_CREDENTIAL_ROTATION_FAILED (set_failed)', JSON.stringify(failed?.metadata));
    // 0.315.1 (ra.linux-reinstall; changed in 0.315.1 at the owner's decision of 2026-12-28).
    section('Reinstalling RustDesk on Linux (0.315.1, §325): the signed release\'s package by its digest, two approvers, the new password stored only once confirmed');
    writeFileSync(R.sim, '');
    R.inst = path.join(R.dir, 'rustdesk-install-sim');
    const installArgs = (marker) => [...rdArgs, '-update-root', ROOT1, '-rustdesk-base', DL_BASE, '-rustdesk-install-sim', marker];
    const reArgs = installArgs(R.inst);
    d = await req('GET', `/endpoints/${R.id}/diagnostics`, { s: S.owen, business: acme.id });
    cred = (d.body?.data?.checks ?? d.body?.checks ?? []).find((x) => x.key === 'credential_sync');
    check(cred?.actions?.some((x) => x.id === 'reinstall_rustdesk'), 'diagnostics offers Reinstall RustDesk for a Linux computer whose worker reports it', JSON.stringify(cred?.actions));
    r = await req('POST', `/endpoints/${R.id}/linux-rustdesk-reinstall`, { s: S.bobF, business: globex.id });
    check(r.status === 404 || r.status === 403, 'Globex\'s owner cannot reinstall Acme\'s computer', msg(r));
    r = await req('POST', `/endpoints/${win.id}/linux-rustdesk-reinstall`, { s: S.owenF, business: acme.id });
    check(r.status === 400 && code(r) === 'NOT_LINUX', 'a Windows computer is refused (it reinstalls with Reinstall agent)', msg(r));
    const ask = async () => { const x = await req('POST', `/endpoints/${R.id}/linux-rustdesk-reinstall`, { s: S.owenF, business: acme.id }); return { x, id: x.body?.data?.jobId }; };
    const a1 = await ask();
    const j1 = a1.id ? await prisma.actionJob.findUnique({ where: { id: a1.id } }) : null;
    check(a1.x.status === 200 && a1.x.body?.data?.status === 'PENDING_APPROVAL' && j1?.actionId === 'linux.rustdesk.reinstall' && j1.risk === 'high' && j1.approvalsRequired === 2
      && JSON.stringify(Object.keys(j1.params).sort()) === '["escrowKey","escrowKid","sha256","version"]' && j1.params.version === '1.4.9' && j1.params.sha256.x86_64 === DEB_SHA && j1.params.sha256.aarch64 === '' && !/https?:/.test(JSON.stringify(j1.params)),
      'a linux.rustdesk.reinstall plan: high risk, two approvers, the signed release\'s version and digest and the escrow key, no URL', JSON.stringify({ s: a1.x.status, p: j1?.params && Object.keys(j1.params) }));
    await approve(a1.id, pk.olivia); await approve(a1.id, pk.priya);
    const before1 = await revealed();
    serveWrong(true);
    let rout = workerPoll(R, reArgs);
    let rre = rout.ran?.find((x) => x.jobId === a1.id);
    check(rre?.outcome === 'failed' && rre.reason === 'download_failed' && /digest_mismatch/.test(rre.detail ?? '') && (await revealed()) === before1 && !readdirSync(R.dir).includes('rustdesk-install-sim'),
      'bytes that are not the signed package are refused before anything is installed; the stored password stays', JSON.stringify(rre).slice(0, 400));
    serveWrong(false);
    const a2 = await ask();
    await approve(a2.id, pk.olivia); await approve(a2.id, pk.priya);
    rout = workerPoll(R, reArgs);
    rre = rout.ran?.find((x) => x.jobId === a2.id);
    const appliedPw = readFileSync(R.sim, 'utf8').trim();
    const installed = readFileSync(R.inst, 'utf8').trim();
    check(rre?.outcome === 'succeeded' && rre.rustdesk?.installed === '1.4.9' && rre.rustdesk.set === true && rre.rustdesk.escrow?.schema === 'rem0te-laps-escrow/1' && installed === `${DEB_SHA} 1.4.9` && !!rre.signed,
      'the worker read the signed release through the signed chain, fetched the package by its digest, installed exactly it, then set and escrowed a new password', JSON.stringify(rre).slice(0, 500));
    const after1 = await revealed();
    check(after1 && after1 !== before1 && sha(after1) === appliedPw, 'the server stores exactly the password RustDesk was given, once the device confirmed it', `${!!after1}`);
    const t2 = await prisma.actionTarget.findFirst({ where: { jobId: a2.id } });
    check(t2?.status === 'SUCCEEDED' && t2.result?.rustdesk?.installed === '1.4.9' && !t2.result.rustdesk.escrow?.ct, 'recorded SUCCEEDED with the installed version, never the ciphertext', JSON.stringify(t2?.result?.rustdesk));
    const ra = await prisma.activityLog.findFirst({ where: { resourceId: R.id, action: 'ENDPOINT_CREDENTIAL_ROTATED', metadata: { path: ['jobId'], equals: a2.id } } });
    check(ra?.metadata?.reinstalled === '1.4.9' && ra.metadata.source === 'linux_worker', 'audited ENDPOINT_CREDENTIAL_ROTATED with the reinstalled version', JSON.stringify(ra?.metadata));
    // The package manager fails: uncertain, no password drawn, the stored one stays.
    const failureMarker = path.join(R.dir, 'rustdesk-install-failure');
    writeFileSync(failureMarker, 'fail', { flag: 'wx', mode: 0o600 });
    const a3 = await ask();
    await approve(a3.id, pk.olivia); await approve(a3.id, pk.priya);
    rout = workerPoll(R, installArgs(failureMarker));
    rre = rout.ran?.find((x) => x.jobId === a3.id);
    check(rre?.outcome === 'uncertain' && rre.reason === 'install_failed' && !rre.rustdesk?.escrow && (await revealed()) === after1, 'an install that fails is uncertain; no password was set and the stored one stays', JSON.stringify(rre).slice(0, 300));
    check(readFileSync(R.inst, 'utf8').trim() === installed, 'the failure fixture preserves the successful installation record');
    workerPoll(A); // its worker reports every Linux action again (the stale-build poll above reported one)
    const ah = await req('POST', `/endpoints/${A.id}/linux-rustdesk-reinstall`, { s: S.owenF, business: acme.id });
    check(ah.status === 400 && code(ah) === 'NO_RUSTDESK', 'a headless computer has no RustDesk to reinstall', msg(ah));
  }
  section('Script runs on Linux (0.309.1, §313a): an approved POSIX sh version, its bytes on /bin/sh -s, no arguments');
  {
    const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
    const abe = await mkUser('abe-author'), rae = await mkUser('rae-enabler');
    await prisma.membership.create({ data: { userId: abe.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'scripts:author'] } });
    await prisma.membership.create({ data: { userId: rae.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'scripts:review', 'scripts:enable'] } });
    const sAbe = await stepUp(await login(abe.email)), sRae = await stepUp(await login(rae.email));
    const L = computer('lw-acme-sh01');
    const c = await claim({ token: await mint(S.owenF, acme.id), managementId: L.managementId, hostname: L.name, platform: 'linux', agentSecret: L.secret });
    L.id = c.body?.data?.endpoint?.id;
    await prisma.endpoint.update({ where: { id: L.id }, data: { status: 'ACTIVE', isOnline: true, lastSeenAt: new Date() } });
    const shPoll = () => workerPoll(L, ['-shell']);
    const first = shPoll();
    const acts = (await prisma.endpoint.findUnique({ where: { id: L.id }, select: { linuxWorkerActions: true } })).linuxWorkerActions;
    check(first.endpointId === L.id && acts.includes('linux.script.run@1'), 'the worker reports linux.script.run@1', JSON.stringify(acts));
    const SH = '#!/bin/sh\necho "hello from $(uname -s)"\necho "password=hunter2"\nbasename "$PWD" | cut -c1-14\nexit 0\n';
    let r = await req('POST', '/scripts', { s: sAbe, body: { scope: 'business', name: `LW sh params ${sfx}`, description: 'A Linux script with a parameter.', risk: 'low', language: 'sh', targetOs: 'linux', parameters: [{ name: 'Name', type: 'string', required: true, charset: 'alphanumeric', maxLength: 10 }], content: SH } });
    check(r.status === 400, 'a Linux script that declares a parameter is refused: nothing from the portal reaches the shell', msg(r));
    r = await req('POST', '/scripts', { s: sAbe, body: { scope: 'business', name: `LW sh mix ${sfx}`, description: 'PowerShell for Linux.', risk: 'low', language: 'powershell', targetOs: 'linux', parameters: [], content: SH } });
    check(r.status === 400, 'PowerShell for Linux is refused (the pairs are PowerShell/Windows and sh/Linux)', msg(r));
    r = await req('POST', '/scripts', { s: sAbe, body: { scope: 'business', name: `LW hello ${sfx}`, description: 'Says hello from Linux.', risk: 'medium', language: 'sh', targetOs: 'linux', parameters: [], content: SH } });
    const scriptId = r.body?.data?.id;
    check(r.status === 201 && r.body.data.status === 'APPROVED', 'Abe writes a POSIX sh script for Linux, approved on save', msg(r));
    const v1 = await req('GET', `/scripts/${scriptId}/versions/1`, { s: sAbe });
    const versionId = v1.body?.data?.id ?? v1.body?.data?.version?.id;
    r = await req('POST', `/script-runs/versions/${versionId}/allowlist`, { s: sRae });
    const entry = r.body?.data;
    check((r.status === 201 || r.status === 200) && entry?.contentSha256 === sha(SH), 'Rae proposes it to the signer', msg(r));
    const sApprove = async (id, who) => {
      const ch = await sj(`${ORIGIN}/approve/script/${id}/challenge`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ decision: 'approve' }) });
      if (ch.status !== 200) return ch;
      return sj(`${ORIGIN}/approve/script/${id}/decide`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ challengeId: ch.body.challengeId, assertion: who.assert(ch.body.options, { origin: ORIGIN }) }) });
    };
    if (entry?.status !== 'ACTIVE') { await sApprove(entry.id, pk.olivia); await sApprove(entry.id, pk.priya); }
    const rd = await req('GET', `/script-runs/versions/${versionId}`, { s: S.owen, business: acme.id });
    check(rd.body?.data?.allowlist?.status === 'ACTIVE' && rd.body.data.maxTargets === 1 && rd.body.data.version.targetOs === 'linux' && rd.body.data.warnings.some((w) => /root/.test(w)), 'on the signer\'s allowlist; the run panel says Linux, one computer, as root', msg(rd));
    const body = (ids, extra = {}) => ({ scriptVersionId: versionId, endpointIds: ids, parameters: {}, timeoutMinutes: 1, reason: 'LW: hello on Linux', ...extra });
    r = await req('POST', '/script-runs', { s: S.owenF, business: acme.id, body: body([win.id]) });
    check(r.status >= 400 && /Linux/.test(JSON.stringify(r.body)), 'a Linux script on a Windows computer is refused', msg(r));
    r = await req('POST', '/script-runs', { s: S.owenF, business: acme.id, body: body([L.id], { parameters: { x: 'id' } }) });
    check(r.status === 400, 'an argument for a Linux run is refused', msg(r));
    r = await req('POST', '/script-runs', { s: S.owenF, business: acme.id, body: body([L.id]) });
    const jobId = r.body?.data?.id;
    const job = jobId ? await prisma.actionJob.findUnique({ where: { id: jobId } }) : null;
    check(r.status === 201 && job?.actionId === 'linux.script.run' && job.risk === 'high' && job.approvalsRequired === 2 && job.plan?.script?.language === 'sh' && job.plan.script.contentSha256 === sha(SH) && job.plan.artifact?.target === 'linux/amd64/rem0te-linux-worker',
      'the run is a linux.script.run plan naming the worker build and the content hash: high risk, two approvers', msg(r));
    const a0 = await approve(jobId, pk.olivia), a1 = await approve(jobId, pk.priya);
    check(a0.status === 200 && a1.status === 200, 'approved by two people who did not write it', JSON.stringify([a0.body, a1.body]).slice(0, 200));
    const out = shPoll();
    const res = out.ran?.find((x) => x.jobId === jobId);
    const so = Buffer.from(res?.script?.stdout ?? '', 'base64').toString('utf8');
    check(res?.outcome === 'succeeded' && res.script.exitCode === 0 && /hello from Linux/.test(so) && !/hunter2/.test(so) && /rem0te-script-/.test(so) && !!res.signed,
      'the worker ran the approved bytes with /bin/sh -s in its own folder: exit 0, the output redacted, the result signed', JSON.stringify({ so, exit: res?.script?.exitCode, signed: !!res?.signed }));
    const t = await prisma.actionTarget.findFirst({ where: { jobId } });
    const o = await prisma.scriptRunOutput.findFirst({ where: { jobId } });
    check(t?.status === 'SUCCEEDED' && /hello from Linux/.test(o?.stdout ?? '') && o.contentSha256 === sha(SH), 'recorded SUCCEEDED, the output kept apart like a Windows run', JSON.stringify({ t: t?.status, o: o?.stdout?.slice(0, 80) }));
    const hb = await heartbeat(L, { updateChannel: 'signed' });
    check(!(hb.body?.data?.actions ?? []).some((x) => x.jobId === jobId), 'the sh agent\'s heartbeat is never handed the plan or the script');
    await prisma.endpoint.update({ where: { id: L.id }, data: { updateChannel: 'legacy', signedSeenAt: null } });

    // 0.315.2 (sc.linux-automation; changed in 0.315.2 at the owner's decision of 2026-12-28).
    section('Scheduled script runs on Linux (0.315.2, §326): the approved sh version on a standing schedule, two approvers, each run a linux.script.run plan the worker verifies');
    const hh = (t) => `${String(new Date(t).getUTCHours()).padStart(2, '0')}:00`;
    const sched = (over = {}) => ({ businessId: acme.id, name: 'LW nightly hello', reason: 'run the hello script on a schedule', task: { kind: 'script', scriptVersionId: versionId, parameters: {}, timeoutMinutes: 1 },
      targets: { kind: 'computers', endpointIds: [L.id] }, recurrence: { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hh(Date.now() - 3_600_000), end: hh(Date.now() + 3 * 3_600_000), timezone: 'UTC' },
      offline: { mode: 'skip_if_offline' }, maxRunsPerOccurrence: 1, ...over });
    let sr = await req('POST', '/automation/schedules', { s: S.owenF, business: acme.id, body: sched({ targets: { kind: 'computers', endpointIds: [L.id, A.id] } }) });
    check(sr.status === 400, 'a Linux script schedule names exactly one computer', msg(sr));
    sr = await req('POST', '/automation/schedules', { s: S.owenF, business: acme.id, body: sched({ task: { kind: 'script', scriptVersionId: versionId, parameters: { x: 'id' }, timeoutMinutes: 1 } }) });
    check(sr.status === 400, 'an argument for a Linux script schedule is refused', msg(sr));
    sr = await req('POST', '/automation/schedules', { s: S.owenF, business: acme.id, body: sched({ targets: { kind: 'computers', endpointIds: [win.id] } }) });
    check(sr.status >= 400 && sr.status < 500, 'a Windows computer is not a Linux script schedule\'s target', msg(sr));
    sr = await req('POST', '/automation/schedules', { s: S.owenF, business: acme.id, body: sched() });
    const sid = sr.body?.data?.id;
    check(sr.status === 201 && sr.body?.data?.status === 'AWAITING_APPROVAL' && !!sid, 'proposed: it waits for two approvers on the signer', msg(sr));
    const saudit = await prisma.activityLog.findFirst({ where: { action: 'AUTOMATION_POLICY_CREATED', resourceId: sid } });
    check(saudit?.metadata?.action === 'linux.script.run@1' && saudit.metadata.linux === true && saudit.metadata.neverDirect === true, 'its creation is audited with linux.script.run@1', JSON.stringify(saudit?.metadata ?? null).slice(0, 300));
    const jobsBefore = await prisma.actionJob.count({ where: { actionId: 'linux.script.run', endpointId: L.id } });
    await sleep(4500);
    check(await prisma.actionJob.count({ where: { actionId: 'linux.script.run', endpointId: L.id } }) === jobsBefore, 'before approval the sweep asks for nothing');
    const approveSchedule = async (who) => {
      const c2 = await sj(`${ORIGIN}/approve/automation/${sid}/challenge`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ decision: 'approve', role: 'approver' }) });
      if (c2.status !== 200) return c2;
      return sj(`${ORIGIN}/approve/automation/${sid}/decide`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ challengeId: c2.body.challengeId, assertion: who.assert(c2.body.options, { origin: ORIGIN }) }) });
    };
    await approveSchedule(pk.olivia);
    const s2 = await approveSchedule(pk.priya);
    check(s2.status === 200 && s2.body?.status === 'ACTIVE', 'two approvers make it active', `${s2.status} ${JSON.stringify(s2.body).slice(0, 200)}`);
    let occ = null;
    for (let i = 0; i < 40 && !occ; i++) { await sleep(1000); occ = await prisma.automationOccurrence.findFirst({ where: { policyId: sid, jobId: { not: null } } }); }
    const sj2 = occ ? await prisma.actionJob.findUnique({ where: { id: occ.jobId } }) : null;
    check(!!sj2 && sj2.actionId === 'linux.script.run' && ['APPROVED', 'DISPATCHED'].includes(sj2.status) && sj2.plan?.script?.language === 'sh' && sj2.plan.artifact?.target === 'linux/amd64/rem0te-linux-worker' && Object.keys(sj2.plan.params.parameters).length === 0,
      'the sweep asked for a linux.script.run plan and the signer signed it under the schedule, no person for this run', JSON.stringify({ s: sj2?.status, a: sj2?.actionId }));
    const so2 = shPoll();
    const res2 = so2.ran?.find((x) => x.jobId === sj2?.id);
    check(res2?.outcome === 'succeeded' && res2.script?.exitCode === 0 && !!res2.signed, 'the worker verified the plan and ran the approved bytes, as for a run on request', JSON.stringify(res2).slice(0, 300));
    sr = await req('POST', `/automation/schedules/${sid}/revoke`, { s: S.owenF, business: acme.id, body: { reason: 'test over' } });
    check(sr.status === 200 || sr.status === 201, 'revoked by its author', msg(sr));
  }
  section('Windows is unchanged');
  {
    const cat = (await req('GET', `/actions/catalog?endpointId=${win.id}`, { s: S.owen, business: acme.id })).body?.data;
    const ids = (cat?.actions ?? []).map((x) => `${x.id}@${x.version}`);
    check(ids.length === 38 && ids[32] === 'linux.pve.snapshot@1' && ids[33] === 'linux.rustdesk.rotate@1' && ids[34] === 'linux.script.run@1' && ids[35] === 'linux.software.install@1' && ids[36] === 'linux.software.uninstall@1' && ids[37] === 'linux.rustdesk.reinstall@1' && ids[24] === 'linux.services.restart@1' && ids[25] === 'linux.reboot@1' && ids[26] === 'linux.pve.discover@1' && ids[31] === 'linux.pve.ct.restart@1' && ids[19] === 'linux.health.check@1' && cat.actions.slice(19).every((x) => x.platform === 'linux') && cat.actions.slice(0, 19).every((x) => x.platform === 'windows'), 'the catalog: the nineteen Windows actions (0.267 adds removable storage, 0.268 the local administrator rotation, 0.269 the two application-control actions, 0.293 disk cleanup), then the Linux health check and (0.259) the four Linux package actions, then (0.261) the Linux service restart and reboot and (0.275) the six Proxmox VE actions and (0.309) the Linux RustDesk rotation and the Linux script run and (0.315) installing and removing a Linux package and reinstalling RustDesk on Linux, each with its platform', JSON.stringify(ids));
    const h = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: win.rid, agentSecret: win.secret, platform: 'Windows' } });
    check(h.status === 200 && h.body?.data?.authenticated === true, 'a Windows heartbeat by RustDesk ID authenticates as before', msg(h));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  dl.kill();
  try {
    if (created.businesses.length) {
      // 0.315.2 (§326): the Linux script schedule and its occurrences.
      await prisma.automationPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.deploymentKey.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.endpointCommand.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    }
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    await prisma.localAdminEscrowKey.deleteMany({ where: { keyId: { notIn: [...escrowKeysBefore] } } });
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
