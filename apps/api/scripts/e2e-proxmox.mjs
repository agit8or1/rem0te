#!/usr/bin/env node
/**
 * End-to-end proof of 0.275 (§278, §279, §280): Proxmox VE discovery, the
 * rolling one-node-at-a-time maintenance orchestrator and LXC Method B,
 * through the Linux management worker's own code.
 *
 * Self-contained, like e2e-linux-reboot.mjs: a signed update repository from
 * the offline release tool, the approval signer as its own process with two
 * approvers, the compiled API on its own port (3831, signer 3832/3833)
 * against a scratch database; this test moves each rollout with POST
 * /proxmox/rollouts/:id/advance, as the minute sweep does. The nodes are `rem0te-action-sim linux-worker
 * -pve-fixture <scenario>`: the worker's real internal/pve, internal/action
 * and internal/linuxworker code against TRANSCRIBED pvesh, pvecm, ha-manager
 * and ceph output (tools/windows-installer/internal/pve/testdata), which runs
 * nothing and records every argv it was asked for.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/b/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/b/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/b/rem0te-release ACTION_SIM=/tmp/b/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_pve_scratch node scripts/e2e-proxmox.mjs
 *
 * What it proves is SIMULATED behaviour: no real Proxmox VE node, cluster or
 * container has been discovered, maintained or patched through this. Real
 * validation needs a real PVE lab (standalone + 3-node cluster, plus a
 * 2-node one to prove the refusal).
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
const PORT = Number(process.env.PVE_API_PORT ?? 3831);
const SIGNER_PUBLIC = Number(process.env.PVE_SIGNER_PUBLIC_PORT ?? 3832);
const SIGNER_INTERNAL = Number(process.env.PVE_SIGNER_INTERNAL_PORT ?? 3833);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'proxmox-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const j = JSON.stringify;
const mgmtId = () => `rm-${randomBytes(16).toString('hex')}`;
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-pve-'));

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
writeFileSync(path.join(files, 'agent.exe'), Buffer.concat([Buffer.from('MZ stand-in signed agent 0.275 '), randomBytes(64), slot]));
const workerBin = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker 0.275 '), randomBytes(64)]);
writeFileSync(path.join(files, 'worker-amd64'), workerBin);
const WORKER_SHA = sha(workerBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
const approvalKeys = Buffer.from(kg.stdout);
writeFileSync(keysFile, approvalKeys);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${keysFile}`,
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
  // 0.311 (§316): the automation sweep asks for a discovery schedule's plans.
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
// 0.311 (§316): a standing schedule's approval page on the signer.
async function approveSchedule(policyId, who) {
  const c = await sj(`${ORIGIN}/approve/automation/${policyId}/challenge`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ decision: 'approve', role: 'approver' }) });
  if (c.status !== 200) return c;
  return sj(`${ORIGIN}/approve/automation/${policyId}/decide`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify({ challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) }) });
}
async function approve(jobId, who) {
  const c = await signerPost(jobId, '/challenge', { decision: 'approve', role: 'approver' });
  const d = c.status !== 200 ? c : await signerPost(jobId, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
  // The signer's answer is the test's own: only the status and its error code are logged.
  if (d.status !== 200) console.log(`  (approval of ${String(jobId).slice(0, 8)} answered ${d.status} ${String(d.body?.error ?? '').replace(/[^a-z_]/g, '')})`);
  return d;
}

// ── Simulated Proxmox VE nodes ──────────────────────────────────────────────
const PVE_FX = path.resolve(here, '..', '..', '..', 'tools', 'windows-installer', 'internal', 'pve', 'testdata');
const K_NODE = '6.8.12-5-pve';
const BOOT_A = '0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6';
function computer(name) {
  const dir = path.join(work, `pc-${name}`);
  mkdirSync(path.join(dir, 'state'), { recursive: true });
  const managementId = mgmtId(), secret = randomBytes(32).toString('base64url');
  const conf = path.join(dir, 'rem0te-agent.conf');
  writeFileSync(conf, `API_BASE=${API}\nMANAGEMENT_ID=${managementId}\n`);
  const secretFile = path.join(dir, 'rem0te-agent.secret');
  writeFileSync(secretFile, secret); chmodSync(secretFile, 0o600);
  const health = path.join(dir, 'health.json');
  writeFileSync(health, JSON.stringify({ bootId: BOOT_A, kernel: K_NODE, uptimeSec: 86400, root: { path: '/', freeBytes: 21474836480, inodesFree: 1200000, inodesTotal: 1310720 }, var: { path: '/var', freeBytes: 21474836480, inodesFree: 1200000, inodesTotal: 1310720 }, pm: 'dpkg', pmLock: 'free', pmLocksHeld: [], pmDbOk: true, pmDbDetail: 'ok', autoUpdaters: [], errors: [], checkedAt: '' }));
  // The worker's own device key, made the way devsig.Load makes it, so this test can sign its Linux scans.
  const seed = randomBytes(32);
  writeFileSync(path.join(dir, 'state', 'result-key.json'), JSON.stringify({ schema: 'rem0te-device-result-key/1', seed: seed.toString('base64') }), { mode: 0o600 });
  const priv = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]), format: 'der', type: 'pkcs8' });
  return { name, dir, conf, secretFile, health, state: path.join(dir, 'state'), managementId, secret, identity: sha(secret), priv };
}
/** One poll of the worker's own code against a recorded Proxmox VE node (SIMULATED: it runs nothing). */
/** The worker's poll and the statements it posts are rate limited per address (30 a minute); every simulated node polls from 127.0.0.1, so the test keeps under it. */
const polls = [];
function pace() {
  for (;;) {
    const now = Date.now();
    while (polls.length && now - polls[0] > 61_000) polls.shift();
    if (polls.length < 12) { polls.push(now); return; }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1000);
  }
}
function workerPoll(pc, scenario) {
  pace();
  const args = ['linux-worker', '-conf', pc.conf, '-secret-file', pc.secretFile, '-rot-dir', path.join(pc.dir, 'rot'), '-state', pc.state,
    '-keys', keysFile, '-self-sha', WORKER_SHA, '-arch', 'amd64', '-health', pc.health];
  if (scenario) args.push('-pve-fixture', path.join(PVE_FX, scenario));
  const p = spawnSync(SIM, args, { encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
}
let scanClock = Date.now() - 60_000;
/** The node's signed Linux scan, which pins its key (the discovery verifies under it). */
function signedScan(pc, over = {}) {
  scanClock = Math.max(scanClock + 1, Date.now());
  const st = {
    schema: 'rem0te-linux-scan/1', endpointId: pc.id, identity: pc.identity, scannedAt: new Date(scanClock).toISOString(), bootId: BOOT_A, uptimeSec: 3600,
    os: { id: 'debian', idLike: [], versionId: '12', codename: 'bookworm', family: 'debian', pretty: 'Debian GNU/Linux 12 (bookworm)' },
    arch: 'amd64', kernel: { running: K_NODE, newestInstalled: K_NODE }, virt: { kind: 'none', container: false, privileged: null }, proxmox: { node: pc.node ?? pc.name, pveVersion: '8.3.2', cluster: 'lab' },
    pm: { kind: 'apt', version: '2.6.1', caps: { security: 'partial', severity: false, cves: false, downloadOnly: true, versionSelect: true, simulate: true, holds: true } },
    refresh: { at: new Date(scanClock).toISOString(), ok: true, errors: [] },
    updates: [{ name: 'curl', arch: 'amd64', installed: '7.88.1-10+deb12u7', candidate: '7.88.1-10+deb12u8', repo: 'bookworm-security', origin: 'Debian', sizeBytes: 1000, security: true, severity: null, cves: [], advisories: [], kernel: false, essential: false, held: false, protected: false }],
    holds: [], reboot: { required: false, reason: null, mechanism: 'needrestart' },
    restartServices: [], autoUpdaters: [], health: { rootFreeBytes: 10_000_000_000, rootInodesFree: 500_000, varFreeBytes: 5_000_000_000, pmLock: 'free', pmDbOk: true }, errors: [], ...over,
  };
  const bytes = Buffer.from(JSON.stringify(st), 'utf8');
  const sig = edSign(null, Buffer.concat([Buffer.from('rem0te-device-linux-scan-v1\n', 'utf8'), bytes]), pc.priv);
  const pubRaw = createPublicKey(pc.priv).export({ format: 'der', type: 'spki' }).subarray(12);
  return { signed: { schema: 'rem0te-device-signed/1', key: pubRaw.toString('base64'), statement: bytes.toString('base64'), sig: sig.toString('base64') } };
}
const postScan = (pc, over = {}) => req('POST', '/linux-updates/scan', { body: { endpointId: pc.id, agentSecret: pc.secret, ...signedScan(pc, over) } });
/** A discovery signed by the test (as a forger, or to replay one), under the discovery prefix. */
function signedDiscovery(pc, statement, priv = pc.priv) {
  const bytes = Buffer.from(JSON.stringify(statement), 'utf8');
  const sig = edSign(null, Buffer.concat([Buffer.from('rem0te-device-pve-discovery-v1\n', 'utf8'), bytes]), priv);
  const pubRaw = createPublicKey(pc.priv).export({ format: 'der', type: 'spki' }).subarray(12);
  return { endpointId: pc.id, agentSecret: pc.secret, signed: { schema: 'rem0te-device-signed/1', key: pubRaw.toString('base64'), statement: bytes.toString('base64'), sig: sig.toString('base64') } };
}

const created = { businesses: [], users: [] };

// The worker uses only the file generated by the local test signer.
function matchesApprovalKeys(expected, target, bytes) {
  return expected.length > 0 && target?.length === expected.length
    && target.hashes?.sha256 === sha(expected) && expected.equals(bytes);
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): Acme with a three-node cluster (pve1-3), Globex with a two-node one, two approvers on the signer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PVE Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PVE Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `pve-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'PVE', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'PVE olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'PVE quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  const mk = async (name, business, node = name) => {
    const pc = computer(`${name}-${business.id.slice(-4)}`);
    pc.node = node;
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name, hostname: name, platform: 'linux', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'SERVER' } });
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, managementId: pc.managementId, agentSecretHash: sha(pc.secret) } });
    pc.id = e.id;
    return pc;
  };
  const P1 = await mk('pve1', acme), P2 = await mk('pve2', acme), P3 = await mk('pve3', acme), G1 = await mk('pve1', globex);
  // A computer enrolled inside container 200 with its own worker (Method A), and one with the same MAC address.
  const INSIDE = await mk('dns-ct200', acme, 'dns');
  check(true, `two customers, four people, five headless Linux computers; temp ${work}`);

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
    const metadata = await fetch(`${API}/public/updates/metadata/${metas[0]}`, { redirect: 'error' });
    if (metadata.status !== 200) throw new Error('Approval metadata unavailable');
    const targets = await metadata.json();
    const t = targets.signed.targets['approval/keys.json'];
    const response = await fetch(`${API}/public/updates/targets/approval/${sha(approvalKeys)}.keys.json`, { redirect: 'error' });
    if (response.status !== 200 || !matchesApprovalKeys(approvalKeys, t, Buffer.from(await response.arrayBuffer()))) {
      throw new Error('Approval target differs from the local signer fixture');
    }
    const altered = Buffer.from(approvalKeys);
    altered[0] ^= 1;
    check(!matchesApprovalKeys(approvalKeys, t, altered)
      && !matchesApprovalKeys(approvalKeys, { ...t, length: t.length + 1 }, approvalKeys)
      && !matchesApprovalKeys(approvalKeys, { ...t, hashes: { sha256: sha(altered) } }, approvalKeys),
      'refuse altered approval bytes, incorrect target size and incorrect target digest');
  }
  S.owenF = await stepUp(S.owen); S.bobF = await stepUp(S.bob);
  const A = (p, o = {}) => req(o.method ?? 'GET', p, { s: o.s ?? S.owen, business: o.business ?? acme.id, body: o.body });
  const both = async (jobId) => { await approve(jobId, pk.olivia); await approve(jobId, pk.quinn); };
  const job = (id) => prisma.actionJob.findUnique({ where: { id } });
  const ranOf = (out) => out.ran?.[0] ?? {};
  const changes = (out) => (out.pveCommands ?? []).filter((a) => /crm-command|\smigrate\s|shutdown|pct reboot|apt-get -y/.test(a));
  const rollout = async (id) => (await A(`/proxmox/rollouts/${id}/advance`, { method: 'POST' })).body?.data;

  section('The worker reports the six Proxmox actions; each node pins its key with a signed scan');
  const PVE_ACTIONS = ['linux.pve.discover@1', 'linux.pve.node.maintenance@1', 'linux.pve.node.reboot@1', 'linux.pve.ct.packages.scan@1', 'linux.pve.ct.packages.install@1', 'linux.pve.ct.restart@1'];
  for (const pc of [P1, P2, P3, G1, INSIDE]) {
    const out = workerPoll(pc, null);
    const ep = await prisma.endpoint.findUnique({ where: { id: pc.id }, select: { linuxWorkerActions: true } });
    check(out.endpointId === pc.id && PVE_ACTIONS.every((a) => ep.linuxWorkerActions.includes(a)), `${pc.node}: the worker polls and reports the Proxmox actions`, JSON.stringify(ep?.linuxWorkerActions));
    const s = await postScan(pc, pc === INSIDE ? { proxmox: null, virt: { kind: 'lxc', container: true, privileged: false } } : {});
    check(s.status === 200, `${pc.node}: its signed scan is accepted`, msg(s));
  }
  await prisma.endpoint.update({ where: { id: INSIDE.id }, data: { macAddress: 'bc:24:11:aa:00:c8' } });

  section('Discovery: a plan its approver signs; the node posts a signed rem0te-pve-discovery/1 read with fixed argv');
  let clusterId;
  {
    const r = await A(`/endpoints/${P1.id}/proxmox/discover`, { method: 'POST', s: S.owenF, body: { reason: 'discover the lab cluster' } });
    const id = r.body?.data?.job?.id;
    const j = id ? await job(id) : null;
    check(r.status === 201 && j?.risk === 'low' && j.approvalsRequired === 1 && j.actionId === 'linux.pve.discover', 'requested: low risk, one approver', msg(r));
    await approve(id, pk.olivia);
    const out = workerPoll(P1, 'cluster3');
    check(ranOf(out).outcome === 'succeeded' && ranOf(out).pve?.posted === true && ranOf(out).pve?.cluster === 'lab', 'the node discovered its cluster and the portal accepted the signed statement', JSON.stringify(ranOf(out)).slice(0, 400));
    check((out.pveCommands ?? []).every((a) => /^\/usr\/bin\/pvesh get \/(cluster\/|nodes\/|storage )|^\/usr\/bin\/pvecm status$|^\/usr\/sbin\/ha-manager status$|^\/usr\/bin\/ceph status --format json$|^\/usr\/bin\/pveversion$/.test(a)) && (out.pveCommands ?? []).length > 5,
      'only fixed read-only argv ran: pvesh get, pvecm status, ha-manager status, ceph status', (out.pveCommands ?? []).join(' | ').slice(0, 600));
    const c = await prisma.pveCluster.findFirst({ where: { customerId: acme.id }, include: { nodes: true } });
    clusterId = c?.id;
    const guests = await prisma.pveGuest.findMany({ where: { clusterId, retiredAt: null } });
    check(c?.key === 'cluster:lab' && c.nodes.length === 3 && c.nodes.find((n) => n.name === 'pve1')?.endpointId === P1.id && guests.length === 6, 'the cluster, its three nodes (pve1 linked to its device) and six guests are stored', JSON.stringify({ key: c?.key, nodes: c?.nodes.map((n) => [n.name, !!n.endpointId]), guests: guests.length }));
    for (const [pc, sc] of [[P2, 'cluster3-pve2'], [P3, 'cluster3-pve3']]) {
      const q = await A(`/endpoints/${pc.id}/proxmox/discover`, { method: 'POST', s: S.owenF, body: { reason: 'discover the lab cluster' } });
      await approve(q.body?.data?.job?.id, pk.olivia);
      const o = workerPoll(pc, sc);
      check(ranOf(o).outcome === 'succeeded', `${pc.node} discovered itself`, JSON.stringify(ranOf(o)).slice(0, 300));
    }
    const nodes = await prisma.pveNode.findMany({ where: { clusterId } });
    check(nodes.every((n) => n.endpointId), 'every node is linked to the device whose worker discovered itself as it');
    const v = await A(`/proxmox/clusters?businessId=${acme.id}`);
    const cl = v.body?.data?.clusters?.[0];
    check(v.status === 200 && cl?.quorate === true && cl.ceph?.health === 'HEALTH_OK' && cl.vms === 3 && cl.containers === 3 && JSON.stringify(cl.safety?.pve1) === '[]', 'the clusters view: quorate, Ceph healthy, guests counted, and pve1 could enter maintenance now', JSON.stringify(cl).slice(0, 500));
  }

  section('A standing discovery schedule (0.311, §316): approved once by two people; the sweep asks for each run; nothing else may stand');
  {
    const hh = (d) => `${String(new Date(d).getUTCHours()).padStart(2, '0')}:00`;
    const body = (task, endpointIds = [P1.id]) => ({ businessId: acme.id, name: 'Discover pve1 regularly', reason: 'keep the cluster model current', task, targets: { kind: 'computers', endpointIds },
      recurrence: { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hh(Date.now() - 3_600_000), end: hh(Date.now() + 3 * 3_600_000), timezone: 'UTC' }, offline: { mode: 'skip_if_offline' }, maxRunsPerOccurrence: 1 });
    let r = await A('/automation/schedules', { method: 'POST', s: S.owenF, body: body({ kind: 'pve_discover' }, [P1.id, P2.id]) });
    check(r.status === 400, 'a discovery schedule names exactly one node', msg(r));
    r = await A('/automation/schedules', { method: 'POST', s: S.owenF, body: body({ kind: 'pve_discover' }) });
    const sid = r.body?.data?.id;
    check(r.status === 201 && r.body?.data?.status === 'AWAITING_APPROVAL' && !!sid, 'proposed: it waits for two approvers on the signer', msg(r));
    const before = await prisma.actionJob.count({ where: { actionId: 'linux.pve.discover' } });
    await sleep(4500);
    check(await prisma.actionJob.count({ where: { actionId: 'linux.pve.discover' } }) === before, 'before approval the sweep asks for nothing');
    await approveSchedule(sid, pk.olivia);
    const a2 = await approveSchedule(sid, pk.quinn);
    check(a2.status === 200 && a2.body?.status === 'ACTIVE', 'two approvers make it active', `${a2.status} ${a2.body?.status}`);
    let occ = null;
    for (let i = 0; i < 40 && !occ; i++) { await sleep(1000); await A(`/automation/schedules/${sid}`); occ = await prisma.automationOccurrence.findFirst({ where: { policyId: sid, jobId: { not: null } } }); }
    const sj2 = occ ? await job(occ.jobId) : null;
    check(!!sj2 && sj2.actionId === 'linux.pve.discover' && ['APPROVED', 'DISPATCHED'].includes(sj2.status), 'the sweep asked for a discovery plan and the signer signed it under the schedule, with no person for this run', JSON.stringify({ s: sj2?.status, a: sj2?.actionId }));
    const out = workerPoll(P1, 'cluster3');
    check(ranOf(out).outcome === 'succeeded' && ranOf(out).pve?.posted === true, 'the node ran the scheduled discovery and the portal accepted it', JSON.stringify(ranOf(out)).slice(0, 300));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'AUTOMATION_POLICY_CREATED', resourceId: sid } });
    check(!!audit && audit.metadata?.action === 'linux.pve.discover@1' && audit.metadata?.pveDiscover === true, 'its creation is audited with the action it signs', JSON.stringify(audit?.metadata ?? null).slice(0, 200));
    r = await A(`/automation/schedules/${sid}/revoke`, { method: 'POST', s: S.owenF, body: { reason: 'test over' } });
    check(r.status === 200 || r.status === 201, 'revoked by its owner', msg(r));
  }

  section('The signed statement: a forged, replayed or cross-device discovery is refused');
  {
    const d = (await prisma.pveCluster.findUnique({ where: { id: clusterId } })).discovery;
    const p1At = (await prisma.pveNode.findUnique({ where: { endpointId: P1.id } })).discoveredAt.toISOString();
    const forger = createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), randomBytes(32)]), format: 'der', type: 'pkcs8' });
    let r = await req('POST', '/proxmox/discovery', { body: signedDiscovery(P3, { ...d, endpointId: P3.id, identity: P3.identity, discoveredAt: new Date().toISOString() }, forger) });
    check(r.status === 400 && code(r) === 'pve_signature_invalid', 'a discovery signed by another key is refused', msg(r));
    r = await req('POST', '/proxmox/discovery', { body: signedDiscovery(P3, { ...d, endpointId: P2.id, identity: P2.identity }) });
    check(r.status === 400 && code(r) === 'wrong_device', 'a discovery naming another computer is refused', msg(r));
    r = await req('POST', '/proxmox/discovery', { body: signedDiscovery(P1, { ...d, endpointId: P1.id, identity: P1.identity, discoveredAt: p1At }) });
    check(r.status === 409 && code(r) === 'discovery_not_newer', 'a replayed discovery (not newer than the stored one) is refused', msg(r));
    r = await req('POST', '/proxmox/discovery', { body: { ...signedDiscovery(P1, d), agentSecret: randomBytes(32).toString('base64url') } });
    check(r.status === 401, 'without the device secret it is refused', msg(r));
  }

  section('Customers are kept apart');
  {
    const v = await A(`/proxmox/clusters/${clusterId}`, { s: S.bob, business: globex.id });
    check(v.status === 404 || v.status === 403, 'Globex\'s owner cannot read Acme\'s cluster', msg(v));
    const l = await A(`/proxmox/clusters?businessId=${acme.id}`, { s: S.bob, business: globex.id });
    check(l.status === 404 || l.status === 403, 'nor list Acme\'s clusters', msg(l));
    const g = await prisma.pveGuest.findFirst({ where: { clusterId, vmid: 200 } });
    const s = await A(`/proxmox/guests/${g.id}/scan`, { method: 'POST', s: S.bobF, business: globex.id, body: { reason: 'not mine' } });
    check(s.status === 404 || s.status === 403, 'nor ask for a scan of Acme\'s container', msg(s));
    const d = await A(`/endpoints/${P1.id}/proxmox/discover`, { method: 'POST', s: S.bobF, business: globex.id, body: { reason: 'not mine' } });
    check(d.status === 404 || d.status === 403, 'nor a discovery of Acme\'s node', msg(d));
  }

  section('A two-node cluster without a QDevice is refused, with that reason');
  {
    const r = await A(`/endpoints/${G1.id}/proxmox/discover`, { method: 'POST', s: S.bobF, business: globex.id, body: { reason: 'discover the two-node cluster' } });
    await approve(r.body?.data?.job?.id, pk.olivia);
    const o = workerPoll(G1, 'cluster2');
    const c = await prisma.pveCluster.findFirst({ where: { customerId: globex.id } });
    check(ranOf(o).outcome === 'succeeded' && c?.key === 'cluster:lab', 'Globex\'s two-node cluster is discovered', JSON.stringify(ranOf(o)).slice(0, 200));
    const before = await prisma.actionJob.count({ where: { customerId: globex.id } });
    const x = await A(`/proxmox/clusters/${c.id}/rollouts`, { method: 'POST', s: S.bob, business: globex.id, body: { reason: 'patch it', policy: { schema: 'rem0te-pve-rollout/1', order: ['pve1', 'pve2'], vmPolicy: 'migrate', ctPolicy: 'operator', downtime: true, reboot: 'never', graceMinutes: 5, soakMinutes: 0, install: false } } });
    check(x.status === 409 && code(x) === 'TWO_NODE_NO_QDEVICE' && /QDevice/.test(JSON.stringify(x.body)), 'refused: TWO_NODE_NO_QDEVICE, saying to add a QDevice', msg(x));
    check((await prisma.actionJob.count({ where: { customerId: globex.id } })) === before && (await prisma.pveRollout.count({ where: { customerId: globex.id } })) === 0, 'and nothing was asked for');
  }

  section('LXC Method B: container 200 scanned, previewed and restarted from its node, through pct exec only');
  let guest = await prisma.pveGuest.findFirst({ where: { clusterId, vmid: 200, retiredAt: null } });
  {
    let v = await A(`/proxmox/guests/${guest.id}`);
    check(v.status === 200 && v.body.data.method === 'A' && v.body.data.possible.ok === false && v.body.data.possible.code === 'MANAGED_IN_CONTAINER', 'a container whose MAC address belongs to a device with its own worker is Method A: Method B is refused', JSON.stringify(v.body?.data?.possible));
    await prisma.endpoint.update({ where: { id: INSIDE.id }, data: { macAddress: null } });
    v = await A(`/proxmox/guests/${guest.id}`);
    check(v.body?.data?.method === 'B' && v.body.data.possible.ok === true, 'without it, the container is Method B and can be scanned from its node', JSON.stringify(v.body?.data?.possible));
    let r = await A(`/proxmox/guests/${guest.id}/scan`, { method: 'POST', s: S.owenF, body: { reason: 'scan the dns container' } });
    const sj = r.body?.data?.jobId;
    check(r.status === 201 && (await job(sj))?.risk === 'low' && (await job(sj))?.actionId === 'linux.pve.ct.packages.scan', 'a container scan is a low-risk plan', msg(r));
    await approve(sj, pk.olivia);
    let o = workerPoll(P1, 'cluster3');
    check(ranOf(o).outcome === 'succeeded' && ranOf(o).pve?.posted === true && /^[0-9a-f]{64}$/.test(ranOf(o).pve?.fingerprint ?? ''), 'the node scanned the container and posted its signed scan, with the container\'s fingerprint', JSON.stringify(ranOf(o)).slice(0, 400));
    const inner = (o.pveCommands ?? []).filter((a) => a.startsWith('/usr/sbin/pct'));
    check(inner.length > 3 && inner.every((a) => /^\/usr\/sbin\/pct exec 200 -- \/usr\/(s?bin)\/[a-z-]+( |$)/.test(a)) && !(o.pveCommands ?? []).some((a) => /\bsh\b|-c /.test(a)), 'inside the container only `pct exec 200 -- <package tool>` ran, never a shell', inner.slice(0, 6).join(' | '));
    guest = await prisma.pveGuest.findUnique({ where: { id: guest.id } });
    check(guest.fingerprint === ranOf(o).pve.fingerprint && Array.isArray(guest.scan?.updates) && guest.scan.updates.some((u) => u.name === 'openssl'), 'the fingerprint and the container\'s update list are stored', JSON.stringify({ fp: guest.fingerprint?.slice(0, 8), updates: guest.scan?.updates?.map((u) => u.name) }));
    r = await A(`/proxmox/guests/${guest.id}/preview`, { method: 'POST', s: S.owenF, body: { reason: 'preview', names: ['linux-image-amd64'] } });
    check(r.status === 409 && (code(r) === 'KERNEL_IN_CONTAINER' || code(r) === 'NOTHING_TO_PREVIEW'), 'a kernel is never previewed for a container', msg(r));
    r = await A(`/proxmox/guests/${guest.id}/preview`, { method: 'POST', s: S.owenF, body: { reason: 'preview the container updates' } });
    const pj = r.body?.data?.jobId;
    check(r.status === 201 && JSON.stringify(r.body.data.packages.map((p) => p.name)) === '["libssl3","openssl"]', 'the preview names libssl3 and openssl, never nginx (held)', msg(r) + JSON.stringify(r.body?.data?.packages));
    await approve(pj, pk.olivia);
    o = workerPoll(P1, 'cluster3');
    check(ranOf(o).outcome === 'succeeded' && ranOf(o).pve?.packages?.manifestSha256, 'the node simulated it inside the container and returned the transaction', JSON.stringify(ranOf(o)).slice(0, 400));
    v = await A(`/proxmox/guests/${guest.id}`);
    const prev = v.body?.data?.txns?.find((t) => t.kind === 'preview');
    check(prev?.status === 'succeeded' && /^[0-9a-f]{64}$/.test(prev.manifestSha256 ?? ''), 'the preview is recorded with its manifest', JSON.stringify(prev));
    r = await A(`/proxmox/ct-txns/${prev.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install the container updates' } });
    const ij = r.body?.data?.jobId;
    check(r.status === 201 && (await job(ij))?.risk === 'high' && (await job(ij))?.approvalsRequired === 2, 'installing the preview is a high-risk plan with two approvers', msg(r));
    const again = await A(`/proxmox/guests/${guest.id}/restart`, { method: 'POST', s: S.owenF, body: { reason: 'restart too' } });
    check(again.status === 409 && code(again) === 'CT_CHANGE_IN_FLIGHT', 'one change of a container at a time: a restart while the install is in flight is refused', msg(again));
    await both(ij);
    o = workerPoll(P1, 'cluster3');
    const installArgv = (o.pveCommands ?? []).filter((a) => /apt-get -y/.test(a));
    check(installArgv.length === 1 && installArgv[0] === '/usr/sbin/pct exec 200 -- /usr/bin/apt-get -y -q --no-remove -o Dpkg::Options::=--force-confold install --only-upgrade libssl3:amd64=3.0.15-1~deb12u1 openssl:amd64=3.0.15-1~deb12u1',
      'exactly the approved versions were installed inside the container, by its package manager through pct exec', installArgv.join(' | '));
    check(ranOf(o).outcome === 'succeeded' && ranOf(o).pve?.packages?.verified === true && ranOf(o).pve.packages.verifiedBy === 'package-db', 'succeeded only because the container\'s package database (the recorded one) shows every approved version afterwards', JSON.stringify({ o: ranOf(o).outcome, r: ranOf(o).reason, v: ranOf(o).pve?.packages?.verified }));
    r = await A(`/proxmox/guests/${guest.id}/restart`, { method: 'POST', s: S.owenF, body: { reason: 'restart the dns container' } });
    const rj = r.body?.data?.jobId;
    check(r.status === 201 && (await job(rj))?.approvalsRequired === 2, 'a container restart: two approvers', msg(r));
    await both(rj);
    o = workerPoll(P1, 'cluster3');
    check(ranOf(o).outcome === 'succeeded' && JSON.stringify(changes(o)) === JSON.stringify(['/usr/sbin/pct reboot 200 --timeout 120']), 'only that container restarted (pct reboot 200), never its node', JSON.stringify(changes(o)));
  }

  section('A container\'s own rule and window (0.311, §317): scan and preview asked for in its window; never an install; a reused CTID never inherits it');
  {
    // The transcribed fixture's container config carries no creation time (LXC configs may not), so the test gives the row one: SYNTHETIC.
    await prisma.pveGuest.update({ where: { id: guest.id }, data: { ctime: '1734567890' } });
    const hh = (d) => `${String(new Date(d).getUTCHours()).padStart(2, '0')}:00`;
    const W = { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hh(Date.now() - 3_600_000), end: hh(Date.now() + 3 * 3_600_000), timezone: 'UTC' };
    let r = await A(`/proxmox/guests/${guest.id}/ct-policy`, { method: 'POST', s: S.owen, body: { reason: 'nightly', policy: { packageRule: 'only', packages: ['openssl'], window: W, scan: true, preview: true, install: true } } });
    check(r.status === 400 && code(r) === 'BAD_POLICY', 'a rule cannot ask for an install', msg(r));
    r = await A(`/proxmox/guests/${guest.id}/ct-policy`, { method: 'POST', s: S.bob, business: globex.id, body: { reason: 'not mine', policy: { packageRule: 'all', packages: [], window: W, scan: true, preview: false } } });
    check(r.status === 404 || r.status === 403, 'another customer cannot set one', msg(r));
    r = await A(`/proxmox/guests/${guest.id}/ct-policy`, { method: 'POST', s: S.owen, body: { reason: 'keep openssl current', policy: { packageRule: 'only', packages: ['openssl'], window: W, scan: true, preview: true } } });
    check(r.status === 200 && r.body?.data?.ctPolicy?.ctime === '1734567890' && r.body.data.ctPolicy.policy.packageRule === 'only', 'set on the container identity (cluster, CTID 200, creation time)', msg(r));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'PVE_CT_POLICY_SET', resourceId: guest.id } });
    check(audit?.metadata?.after?.packageRule === 'only' && audit.metadata.reason === 'keep openssl current', 'audited with before, after and reason', JSON.stringify(audit?.metadata ?? null).slice(0, 200));
    const waitTxn = async (kind, after) => { for (let i = 0; i < 80; i++) { const t = await prisma.pveCtTxn.findFirst({ where: { guestId: guest.id, kind, createdAt: { gt: after } }, orderBy: { createdAt: 'desc' } }); if (t) return t; await sleep(1000); } return null; };
    const t0 = new Date();
    const st = await waitTxn('scan', t0);
    const sjob = st ? await job(st.jobId) : null;
    check(!!st && sjob?.approvalsRequired === 1 && sjob.status === 'AWAITING_APPROVAL' && /Scheduled by this container's rule/.test(sjob.reason ?? ''), 'in its window the sweep asked for a scan, which waits for its approver like any', JSON.stringify({ k: st?.kind, s: sjob?.status, a: sjob?.approvalsRequired }));
    await approve(st?.jobId, pk.olivia);
    let o = workerPoll(P1, 'cluster3');
    check(ranOf(o).outcome === 'succeeded', 'the node ran the scheduled scan', JSON.stringify(ranOf(o)).slice(0, 200));
    const pt = await waitTxn('preview', t0);
    check(!!pt && JSON.stringify((pt.packages ?? []).map((p) => p.name)) === '["openssl"]' && (await job(pt.jobId))?.status === 'AWAITING_APPROVAL', 'then a preview of exactly the packages the rule names, waiting for its approver', JSON.stringify(pt?.packages ?? null));
    await approve(pt?.jobId, pk.olivia);
    o = workerPoll(P1, 'cluster3');
    check(ranOf(o).outcome === 'succeeded', 'the node ran the scheduled preview', JSON.stringify(ranOf(o)).slice(0, 200));
    await sleep(65_000);
    check(await prisma.pveCtTxn.count({ where: { guestId: guest.id, kind: 'install', createdAt: { gt: t0 } } }) === 0 && await prisma.pveCtTxn.count({ where: { guestId: guest.id, kind: { in: ['scan', 'preview'] }, createdAt: { gt: t0 } } }) === 2, 'a sweep later: nothing more in this window, and never an install (two people still approve the exact transaction)');
    await prisma.pveGuest.update({ where: { id: guest.id }, data: { ctime: '1799999999' } });
    const v = await A(`/proxmox/guests/${guest.id}`);
    check(v.status === 200 && v.body?.data?.ctPolicy === null, 'a new container under CTID 200 (another creation time) does not inherit the rule', JSON.stringify(v.body?.data?.ctPolicy ?? null));
    await prisma.pveGuest.update({ where: { id: guest.id }, data: { ctime: '1734567890' } });
    r = await A(`/proxmox/guests/${guest.id}/ct-policy`, { method: 'POST', s: S.owen, body: { reason: 'test over', policy: null } });
    check(r.status === 200 && r.body?.data?.ctPolicy === null, 'cleared', msg(r));
    await prisma.pveGuest.update({ where: { id: guest.id }, data: { ctime: null } });
  }

  section('Method B refusals on the node: Method A inside, a stopped container, a migrated one, CTID reuse');
  {
    let r = await A(`/proxmox/guests/${guest.id}/scan`, { method: 'POST', s: S.owenF, body: { reason: 'scan again' } });
    await approve(r.body?.data?.jobId, pk.olivia);
    let o = workerPoll(P1, 'ct-method-a');
    check(ranOf(o).outcome === 'refused' && ranOf(o).reason === 'managed_in_container', 'a container with the worker\'s unit inside is refused on the node: managed_in_container', JSON.stringify(ranOf(o)).slice(0, 300));
    r = await A(`/proxmox/guests/${guest.id}/scan`, { method: 'POST', s: S.owenF, body: { reason: 'scan again' } });
    await approve(r.body?.data?.jobId, pk.olivia);
    o = workerPoll(P1, 'ct-stopped');
    check(ranOf(o).outcome === 'refused' && ranOf(o).reason === 'ct_not_running' && !(o.pveCommands ?? []).some((a) => /pct start/.test(a)), 'a stopped container is refused and never started', JSON.stringify(ranOf(o)).slice(0, 300));
    r = await A(`/proxmox/guests/${guest.id}/scan`, { method: 'POST', s: S.owenF, body: { reason: 'scan again' } });
    await approve(r.body?.data?.jobId, pk.olivia);
    o = workerPoll(P1, 'ct-migrated');
    check(ranOf(o).outcome === 'refused' && ranOf(o).reason === 'ct_not_on_this_node', 'a plan for a container that has moved to another node is refused on the old node', JSON.stringify(ranOf(o)).slice(0, 300));
    r = await A(`/proxmox/guests/${guest.id}/scan`, { method: 'POST', s: S.owenF, body: { reason: 'scan again' } });
    await approve(r.body?.data?.jobId, pk.olivia);
    o = workerPoll(P1, 'ct-reused');
    check(ranOf(o).outcome === 'refused' && ranOf(o).reason === 'ct_identity_changed', 'a new container under CTID 200 is refused: its fingerprint is not the one the plan names', JSON.stringify(ranOf(o)).slice(0, 300));
    await A(`/proxmox/clusters/${clusterId}`);
    const old = await prisma.pveGuest.findUnique({ where: { id: guest.id } });
    const now = await prisma.pveGuest.findFirst({ where: { clusterId, kind: 'lxc', vmid: 200, retiredAt: null } });
    check(old.retiredAt && now && now.id !== old.id && now.generation === old.generation + 1 && now.fingerprint === null, 'the portal retires the old identity: CTID 200 is a new guest (generation 2) with no known identity until a signed scan', JSON.stringify({ retired: !!old.retiredAt, gen: now?.generation, fp: now?.fingerprint }));
    const oldPrev = await prisma.pveCtTxn.findFirst({ where: { guestId: old.id, kind: 'preview', status: 'succeeded' } });
    r = await A(`/proxmox/ct-txns/${oldPrev.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install the old preview' } });
    check(r.status === 409 && code(r) === 'GUEST_REPLACED', 'the old container\'s preview can no longer be installed', msg(r));
    guest = now;
  }

  section('A container that migrated: the discovery from its new node moves it, and its plans go there');
  {
    const r = await A(`/endpoints/${P2.id}/proxmox/discover`, { method: 'POST', s: S.owenF, body: { reason: 'rediscover' } });
    await approve(r.body?.data?.job?.id, pk.olivia);
    const o = workerPoll(P2, 'ct-on-pve2');
    const g = await prisma.pveGuest.findUnique({ where: { id: guest.id } });
    check(ranOf(o).outcome === 'succeeded' && g.node === 'pve2' && g.movedFrom === 'pve1', 'container 200 is on pve2 now, recorded as moved from pve1', JSON.stringify({ node: g.node, from: g.movedFrom }));
    check((await prisma.activityLog.count({ where: { action: 'PVE_GUEST_MIGRATED', resourceId: g.id } })) === 1, 'and the move is in the audit log');
    const s = await A(`/proxmox/guests/${g.id}/scan`, { method: 'POST', s: S.owenF, body: { reason: 'scan on its new node' } });
    check(s.status === 201 && (await job(s.body.data.jobId))?.endpointId === P2.id, 'a new scan of it is a plan for pve2\'s worker, not pve1\'s', msg(s));
    await approve(s.body.data.jobId, pk.olivia);
    const o2 = workerPoll(P2, 'ct-on-pve2');
    check(ranOf(o2).outcome === 'succeeded' && (await prisma.pveGuest.findUnique({ where: { id: g.id } })).fingerprint, 'pve2 scanned it and gave the new generation its identity', `${(await job(s.body.data.jobId))?.status} ${JSON.stringify(o2).slice(0, 600)}`);
  }

  section('A Proxmox VE node never installs on its own: only as its rolling maintenance\'s install step');
  let fakePreview;
  {
    fakePreview = await prisma.linuxPackageTxn.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: P1.id, jobId: `pve-e2e-${sfx}`, kind: 'preview', status: 'succeeded', requestedById: owen.id, requestReason: 'x', packages: [] } });
    const r = await A(`/linux-packages/transactions/${fakePreview.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install on the node by hand' } });
    check(r.status === 409 && code(r) === 'PVE_NODE_NEEDS_ROLLOUT', 'a person\'s install on a node is refused: PVE_NODE_NEEDS_ROLLOUT', msg(r));
    const d = await A(`/endpoints/${P1.id}/actions`, { method: 'POST', s: S.owenF, body: { actionId: 'linux.pve.node.maintenance', version: 1, params: { step: 'enter', cluster: 'lab', node: 'pve1', vmPolicy: 'migrate', ctPolicy: 'operator', downtime: false, expectedKernel: null, bootIdBefore: null, restore: [] }, reason: 'by hand' } });
    check(d.status >= 400 && d.status < 500 && (await prisma.actionJob.count({ where: { actionId: 'linux.pve.node.maintenance' } })) === 0, 'and a node step cannot be asked for by hand on the Actions tab', msg(d));
  }

  section('Rolling maintenance: pve1 through every step, two approvers each, then the next node');
  let rid;
  {
    // A fresh discovery to start from (pve2's, above, is recent; the cluster is healthy in it).
    const policy = { schema: 'rem0te-pve-rollout/1', order: ['pve1', 'pve2', 'pve3'], vmPolicy: 'migrate', ctPolicy: 'migrate_restart', downtime: true, reboot: 'always', graceMinutes: 5, soakMinutes: 0, install: true };
    const r = await A(`/proxmox/clusters/${clusterId}/rollouts`, { method: 'POST', body: { reason: 'December maintenance', policy } });
    rid = r.body?.data?.id;
    let ro = r.body?.data;
    check(r.status === 201 && ro?.state === 'running' && ro.node === 'pve1' && ro.step === 'enter' && ro.stepState === 'requested', 'started: pve1\'s enter step is asked for', msg(r) + JSON.stringify(ro ?? {}).slice(0, 300));
    const enterJob = await job(ro.stepJobId);
    check(enterJob?.risk === 'high' && enterJob.approvalsRequired === 2 && enterJob.endpointId === P1.id, 'the step is a high-risk plan for pve1 with two approvers', JSON.stringify({ risk: enterJob?.risk, n: enterJob?.approvalsRequired }));
    const dup = await A(`/proxmox/clusters/${clusterId}/rollouts`, { method: 'POST', body: { reason: 'a second', policy } });
    check(dup.status === 409 && code(dup) === 'ROLLOUT_ACTIVE', 'a second rolling maintenance of the same cluster is refused: one node at a time', msg(dup));
    await approve(ro.stepJobId, pk.olivia);
    check((await job(ro.stepJobId)).status === 'AWAITING_APPROVAL', 'one approval is not enough');
    await approve(ro.stepJobId, pk.quinn);
    let o = workerPoll(P1, 'cluster3');
    const diag = `${(await job(ro.stepJobId))?.status} ${JSON.stringify(o).slice(0, 600)}`;
    check(ranOf(o).outcome === 'succeeded' && JSON.stringify(changes(o)) === JSON.stringify(['/usr/sbin/ha-manager crm-command node-maintenance enable pve1', '/usr/sbin/qm migrate 101 pve3 --online 1', '/usr/sbin/pct migrate 200 pve2 --restart 1']),
      'enter: HA maintenance mode on, the plain VM moved online, the container moved with a restart (downtime authorized), in that order', diag);
    ro = await rollout(rid);
    check(ro.step === 'reboot' && ro.stepState === 'requested' && ro.events.some((e) => e.step === 'install' && /Nothing was sent/.test(e.detail)), 'enter done; install: no approved update, so nothing installed and said so; the reboot is asked for', JSON.stringify(ro).slice(0, 600));
    await both(ro.stepJobId);
    // 0.303 (pm.pve-blackout-delivery-hold; the owner's decision of 2026-12-27, §111): a step's plan is a held plan,
    // so one approved before a blackout began is not delivered while the blackout is in force.
    const rebootJob = await job(ro.stepJobId);
    check(rebootJob?.blackoutHeld === true && enterJob.blackoutHeld === true, '0.303: every rolling step\'s plan is a held plan (blackoutHeld)', JSON.stringify({ reboot: rebootJob?.blackoutHeld, enter: enterJob.blackoutHeld }));
    const bo = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `PVE freeze ${sfx}`, startsAt: new Date(Date.now() - 1000), endsAt: new Date(Date.now() + 3600_000), createdById: owen.id } });
    o = workerPoll(P1, 'cluster3-maint');
    check(!o.ran?.length && changes(o).length === 0 && (await job(ro.stepJobId)).status === 'APPROVED', '0.303: approved before the blackout began, the reboot is not delivered while it is in force', JSON.stringify({ ran: o.ran, st: (await job(ro.stepJobId)).status }));
    await prisma.patchBlackout.update({ where: { id: bo.id }, data: { endedAt: new Date(), endedById: owen.id } });
    o = workerPoll(P1, 'cluster3-maint');
    check(ranOf(o).outcome === 'succeeded' && changes(o).length === 1 && changes(o)[0].startsWith('/usr/sbin/shutdown -r +5 Rem0te:'), 'reboot (0.303: once the blackout ended): only while in maintenance with nothing running, a warned shutdown -r', JSON.stringify(changes(o)));
    ro = await rollout(rid);
    const exitJob = await job(ro.stepJobId);
    check(ro.step === 'exit' && exitJob?.params?.bootIdBefore === BOOT_A && exitJob.params.expectedKernel === K_NODE && exitJob.params.restore.length === 2, 'the exit step names the boot id before, the expected kernel and the two guests to move back', JSON.stringify(exitJob?.params));
    await both(ro.stepJobId);
    o = workerPoll(P1, 'cluster3-maint');
    check(ranOf(o).outcome === 'failed' && ranOf(o).reason === 'did_not_reboot' && changes(o).length === 0, 'a node that has not rebooted (same boot id) fails the exit and stays in maintenance', JSON.stringify(ranOf(o)).slice(0, 300));
    ro = await rollout(rid);
    check(ro.state === 'halted' && ro.haltCode === 'DID_NOT_REBOOT' && ro.node === 'pve1', 'the rollout halts at pve1 and goes no further', JSON.stringify({ s: ro.state, c: ro.haltCode, n: ro.node }));
    check((await prisma.actionJob.count({ where: { actionId: { startsWith: 'linux.pve.node' }, endpointId: { in: [P2.id, P3.id] } } })) === 0, 'nothing was asked of pve2 or pve3');
    check((await prisma.activityLog.count({ where: { action: 'PVE_ROLLOUT_HALTED', resourceId: rid } })) === 1, 'the halt is in the audit log');
    const g = await A(`/proxmox/rollouts/${rid}/resume`, { method: 'POST', s: S.bob, business: globex.id, body: { note: 'not mine' } });
    check(g.status === 404 || g.status === 403, 'Globex cannot resume it', msg(g));
    const res = await A(`/proxmox/rollouts/${rid}/resume`, { method: 'POST', body: { note: 'the node rebooted now' } });
    ro = res.body?.data;
    check(res.status === 200 && ro.state === 'running' && ro.node === 'pve1' && ro.step === 'exit' && ro.stepState === 'requested', 'resume asks for the same step of the same node again, never the next', JSON.stringify(ro ?? res.body).slice(0, 300));
    await both(ro.stepJobId);
    o = workerPoll(P1, 'cluster3-rebooted');
    check(ranOf(o).outcome === 'succeeded' && JSON.stringify(changes(o)) === JSON.stringify(['/usr/sbin/ha-manager crm-command node-maintenance disable pve1', '/usr/sbin/qm migrate 101 pve1 --online 1', '/usr/sbin/pct migrate 200 pve1 --restart 1']),
      'exit: back with a new boot id, the expected kernel and its services; maintenance mode off and both guests moved back', JSON.stringify(changes(o)));
    ro = await rollout(rid);
    check(ro.node === 'pve2' && ro.step === 'enter' && ro.stepState === 'requested' && ro.nodes[0].done, 'soak 0: pve1 done, pve2\'s enter step asked for', JSON.stringify({ n: ro.node, s: ro.step, st: ro.stepState }));
  }

  section('Every step is decided again: pve2 refuses on degraded Ceph; the portal then refuses before asking');
  {
    let ro = await rollout(rid);
    await both(ro.stepJobId);
    const o = workerPoll(P2, 'ceph-warn-pve2');
    check(ranOf(o).outcome === 'refused' && ranOf(o).reason === 'ceph_not_healthy' && changes(o).length === 0, 'pve2\'s own discovery shows Ceph degraded: the step is refused on the node and nothing changes', JSON.stringify(ranOf(o)).slice(0, 300));
    ro = await rollout(rid);
    check(ro.state === 'halted' && ro.node === 'pve2' && ro.haltCode === 'CEPH_NOT_HEALTHY', 'the rollout halts at pve2', JSON.stringify({ s: ro.state, c: ro.haltCode }));
    const jobsBefore = await prisma.actionJob.count({ where: { actionId: 'linux.pve.node.maintenance' } });
    const res = await A(`/proxmox/rollouts/${rid}/resume`, { method: 'POST', body: { note: 'try again' } });
    check(res.body?.data?.state === 'halted' && res.body.data.haltCode === 'CEPH_NOT_HEALTHY' && (await prisma.actionJob.count({ where: { actionId: 'linux.pve.node.maintenance' } })) === jobsBefore,
      'resumed while the latest signed discovery still shows Ceph degraded: halted again before any plan is asked for', JSON.stringify({ s: res.body?.data?.state, st: res.body?.data?.stepState, hold: res.body?.data?.holdReason, post: ranOf(o).pve?.posted, err: ranOf(o).pve?.postError }));
    const d = await A(`/endpoints/${P3.id}/proxmox/discover`, { method: 'POST', s: S.owenF, body: { reason: 'Ceph recovered' } });
    await approve(d.body?.data?.job?.id, pk.olivia);
    workerPoll(P3, 'cluster3-pve3');
    const res2 = await A(`/proxmox/rollouts/${rid}/resume`, { method: 'POST', body: { note: 'Ceph is healthy again' } });
    check(res2.body?.data?.state === 'running' && res2.body.data.node === 'pve2' && res2.body.data.step === 'enter' && res2.body.data.stepState === 'requested', 'after a healthy discovery, resume asks for pve2\'s enter step again', JSON.stringify(res2.body?.data ?? res2.body).slice(0, 300));
    const c = await A(`/proxmox/rollouts/${rid}/cancel`, { method: 'POST', body: { note: 'stop here for tonight' } });
    const cj = await job(res2.body.data.stepJobId);
    check(c.status === 200 && c.body.data.state === 'canceled' && ['CANCELED', 'REJECTED'].includes(cj.status), 'canceled: the waiting plan is withdrawn', JSON.stringify({ s: c.body?.data?.state, j: cj?.status }));
  }

  section('A container in a node\'s maintenance: its own worker waits (Method A), and the node\'s containers are not patched');
  {
    await prisma.endpoint.update({ where: { id: INSIDE.id }, data: { macAddress: null } });
    const g = await prisma.pveGuest.findFirst({ where: { clusterId, vmid: 200, retiredAt: null } });
    const l = await A(`/proxmox/guests/${g.id}/link`, { method: 'POST', body: { endpointId: INSIDE.id } });
    check(l.status === 200 && l.body?.data?.method === 'A' && l.body.data.possible.code === 'MANAGED_IN_CONTAINER', 'linked to the device inside it: Method A, and Method B refuses', JSON.stringify(l.body?.data?.possible ?? l.body));
    await prisma.pveGuest.update({ where: { id: g.id }, data: { node: 'pve1' } });
    const policy = { schema: 'rem0te-pve-rollout/1', order: ['pve1', 'pve2', 'pve3'], vmPolicy: 'migrate', ctPolicy: 'migrate_restart', downtime: true, reboot: 'never', graceMinutes: 5, soakMinutes: 0, install: false };
    await prisma.pveCluster.update({ where: { id: clusterId }, data: { discoveredAt: new Date() } });
    const r = await A(`/proxmox/clusters/${clusterId}/rollouts`, { method: 'POST', body: { reason: 'second maintenance', policy } });
    const inside = await prisma.linuxPackageTxn.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: INSIDE.id, jobId: `pve-e2e-in-${sfx}`, kind: 'preview', status: 'succeeded', requestedById: owen.id, requestReason: 'x', packages: [] } });
    const x = await A(`/linux-packages/transactions/${inside.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install inside' } });
    check(r.status === 201 && r.body?.data?.node === 'pve1', 'a second rolling maintenance of the cluster starts at pve1', msg(r));
    check(x.status === 409 && code(x) === 'HOST_IN_MAINTENANCE', 'the container\'s own worker is held while its node is maintained', msg(x));
    if (r.body?.data?.id) await A(`/proxmox/rollouts/${r.body.data.id}/cancel`, { method: 'POST', body: { note: 'done testing' } });
  }

  // ── 0.276 (§281, §282): backup prerequisites and the snapshot before patching ──
  // The fixtures' backups were taken on 2026-12-21: by the real clock they are old. Where a step needs fresh evidence the
  // test rewrites the STORED discovery's backup times (a fixture of the test's own, said so in each check); every other
  // check reads what the simulated node signed.
  const freshen = async () => {
    const c = await prisma.pveCluster.findUnique({ where: { id: clusterId } });
    const d = JSON.parse(JSON.stringify(c.discovery));
    const t = new Date(Date.now() - 3_600_000).toISOString();
    d.backups.complete = true;
    for (const g of d.backups.guests) { g.backups = Math.max(1, g.backups); g.lastBackupAt = t; g.lastBackupStorage = 'pbs'; }
    await prisma.pveCluster.update({ where: { id: clusterId }, data: { discovery: d, discoveredAt: new Date() } });
    return c.discovery;
  };
  const policy = (o = {}) => ({ schema: 'rem0te-pve-backup-policy/1', maxAgeHours: 24, requireVerified: false, rollouts: true, guestInstalls: true, snapshotHours: null, ...o });
  const ct200 = await prisma.pveGuest.findFirst({ where: { clusterId, kind: 'lxc', vmid: 200, retiredAt: null } });

  section('Backup evidence (0.276, §281): the signed discovery carries it; a policy is the approvers\' and audited');
  {
    const v = await A(`/proxmox/clusters/${clusterId}`);
    const b = v.body?.data?.backups;
    const g102 = b?.guests?.find((g) => g.kind === 'qemu' && g.vmid === 102);
    const g100 = b?.guests?.find((g) => g.kind === 'qemu' && g.vmid === 100);
    check(v.status === 200 && b?.readAt && b.complete === true && b.policySet === false && j(b.storages.map((x) => x.id)) === '["local","pbs"]' && j(b.notCovered) === '[102]',
      'the cluster view shows the node\'s backup storages, which guests no job covers, and that no policy is set', JSON.stringify(b ?? v.body).slice(0, 400));
    // 0.300 (pm.pve-backup-other-node-local): pve3's discovery does not read pve1's guests' snapshots, but pve1's own
    // recent discovery does, and the cluster's evidence is every recent node's merged: vm 100's one snapshot is known.
    check(g102?.state === 'missing' && g100?.state === 'stale' && g100.lastVerification === 'ok' && g100.backups === 1 && g100.snapshots === 1,
      'by the real clock the transcribed backups are old (stale); vm 102 has none (missing); vm 100\'s snapshot comes from pve1\'s own discovery, merged in (0.300), and the backup count is not added up', JSON.stringify({ g100, g102 }).slice(0, 400));
    const rows = await prisma.pveNode.findMany({ where: { clusterId }, select: { name: true, backups: true } });
    check(rows.filter((r) => r.backups !== null).length >= 2, '0.300: each node that discovered itself keeps its own backup evidence', JSON.stringify(rows.map((r) => [r.name, r.backups !== null])));
    let r = await A(`/proxmox/clusters/${clusterId}/backup-policy`, { method: 'POST', s: S.bob, business: globex.id, body: { policy: policy(), reason: 'not mine' } });
    check(r.status === 404 || r.status === 403, 'Globex cannot set Acme\'s backup policy', msg(r));
    r = await A(`/proxmox/clusters/${clusterId}/backup-policy`, { method: 'POST', body: { policy: { ...policy(), maxAgeHours: 0 }, reason: 'bad' } });
    check(r.status === 400 && code(r) === 'BAD_POLICY', 'a policy out of its bounds is refused', msg(r));
    r = await A(`/proxmox/clusters/${clusterId}/backup-policy`, { method: 'POST', body: { policy: { ...policy(), restore: true }, reason: 'bad' } });
    check(r.status === 400 && code(r) === 'BAD_POLICY', 'a policy with an unknown key (restore) is refused', msg(r));
    r = await A(`/proxmox/clusters/${clusterId}/backup-policy`, { method: 'POST', body: { policy: policy({ snapshotHours: 4 }), reason: 'backups before patching' } });
    check(r.status === 200 && r.body.data.backupPolicy.policy?.maxAgeHours === 24 && r.body.data.backups.policySet === true, 'Acme\'s owner sets it: a 24 h backup, and a snapshot within 4 h before a container install', msg(r));
    check((await prisma.activityLog.count({ where: { action: 'PVE_BACKUP_POLICY_SET', resourceId: clusterId } })) === 1, 'and it is in the audit log');
  }

  section('A container\'s own worker installs only past the backup policy: stale refuses, then a snapshot is required');
  let inside2;
  {
    inside2 = await prisma.linuxPackageTxn.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: INSIDE.id, jobId: `pve-e2e-bk-${sfx}`, kind: 'preview', status: 'succeeded', requestedById: owen.id, requestReason: 'x', packages: [] } });
    let x = await A(`/linux-packages/transactions/${inside2.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install inside' } });
    check(x.status === 409 && code(x) === 'BACKUP_STALE', 'container 200\'s newest backup is older than 24 h: its own worker\'s install is refused, BACKUP_STALE', msg(x));
    const original = await freshen();
    x = await A(`/linux-packages/transactions/${inside2.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install inside' } });
    check(x.status === 409 && code(x) === 'SNAPSHOT_REQUIRED', 'with the stored evidence made fresh by the test: refused until Rem0te has snapshotted it, SNAPSHOT_REQUIRED', msg(x));
    await prisma.pveCluster.update({ where: { id: clusterId }, data: { discovery: { ...original, backups: null } } });
    x = await A(`/linux-packages/transactions/${inside2.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install inside' } });
    check(x.status === 409 && code(x) === 'BACKUP_EVIDENCE_UNAVAILABLE', 'no evidence at all: unknown refuses, BACKUP_EVIDENCE_UNAVAILABLE', msg(x));
    await prisma.pveCluster.update({ where: { id: clusterId }, data: { discovery: original } });
  }

  section('A snapshot before patching (0.276, §282): a plan two approvers sign, one named snapshot, verified on the node');
  {
    const g = await A(`/proxmox/guests/${ct200.id}/snapshot`, { method: 'POST', s: S.bobF, business: globex.id, body: { reason: 'not mine' } });
    check(g.status === 404 || g.status === 403, 'Globex cannot ask for a snapshot of Acme\'s container', msg(g));
    // 0.305.2 (pm.pve-snapshot-space-check): the portal decides the space from the guest's own node's discovery.
    const discoverP1 = async (sc) => {
      const d = await A(`/endpoints/${P1.id}/proxmox/discover`, { method: 'POST', s: S.owenF, body: { reason: 'read pve1' } });
      await approve(d.body?.data?.job?.id, pk.olivia);
      return ranOf(workerPoll(P1, sc));
    };
    let sp = await A(`/proxmox/guests/${ct200.id}/snapshot`, { method: 'POST', s: S.owenF, body: { reason: 'space not known yet' } });
    check(sp.status === 409 && code(sp) === 'SNAPSHOT_SPACE_UNKNOWN', 'the latest discovery is pve3\'s, which does not read pve1\'s storage: not known refuses, SNAPSHOT_SPACE_UNKNOWN', msg(sp));
    const vm102 = await prisma.pveGuest.findFirst({ where: { clusterId, kind: 'qemu', vmid: 102, retiredAt: null } });
    check((await discoverP1('thin-full')).outcome === 'succeeded', 'pve1 discovers itself with its thin pool\'s metadata 90% used');
    sp = await A(`/proxmox/guests/${vm102.id}/snapshot`, { method: 'POST', s: S.owenF, body: { reason: 'thin pool nearly full' } });
    check(sp.status === 409 && code(sp) === 'SNAPSHOT_SPACE_LOW' && /metadata/.test(JSON.stringify(sp.body)), 'vm 102 on that thin pool: refused before anything is asked, SNAPSHOT_SPACE_LOW', msg(sp));
    check((await discoverP1('cluster3')).outcome === 'succeeded', 'pve1 discovers itself again, with room');
    const r = await A(`/proxmox/guests/${ct200.id}/snapshot`, { method: 'POST', s: S.owenF, body: { reason: 'before patching the dns container' } });
    const sj = r.body?.data?.jobId;
    const sjob = sj ? await job(sj) : null;
    check(r.status === 201 && sjob?.actionId === 'linux.pve.snapshot' && sjob.risk === 'high' && sjob.approvalsRequired === 2 && sjob.endpointId === P1.id
      && j(Object.entries(sjob.params).sort()) === j(Object.entries({ node: 'pve1', kind: 'lxc', vmid: '200', name: `rem0te-g${ct200.generation}-1` }).sort()),
      `a high-risk plan for the node hosting it, two approvers, named rem0te-g${ct200.generation}-1`, msg(r) + JSON.stringify(sjob?.params ?? {}));
    const again = await A(`/proxmox/guests/${ct200.id}/snapshot`, { method: 'POST', s: S.owenF, body: { reason: 'twice' } });
    check(again.status === 409 && code(again) === 'SNAPSHOT_IN_FLIGHT', 'one snapshot of a guest at a time', msg(again));
    await both(sj);
    const o = workerPoll(P1, 'cluster3-snap');
    const changed = (o.pveCommands ?? []).filter((a) => !a.startsWith('/usr/bin/pvesh get '));
    check(ranOf(o).outcome === 'succeeded' && ranOf(o).pve?.snapshot?.verified === true && j(changed) === j(['/usr/sbin/pct snapshot 200 rem0te-g2-1']),
      'the node ran exactly `pct snapshot 200 rem0te-g2-1` and found it in the container\'s snapshot list; nothing rolled back, deleted or restored', JSON.stringify({ o: ranOf(o).outcome, r: ranOf(o).reason, changed }).slice(0, 400));
    const v = await A(`/proxmox/guests/${ct200.id}`);
    const sn = v.body?.data?.snapshots?.[0];
    check(sn?.status === 'succeeded' && sn.verified === true && sn.takenAt && sn.name === 'rem0te-g2-1', 'the guest view records it as taken and listed on the node', JSON.stringify(sn));
    check((await prisma.activityLog.count({ where: { action: 'PVE_SNAPSHOT_REQUESTED', resourceId: ct200.id } })) === 1 && (await prisma.activityLog.count({ where: { action: 'PVE_SNAPSHOT_RECORDED', resourceId: ct200.id } })) === 1, 'requested and recorded, both audited');
    // The node decides again from what it reads when the plan runs: its thin pool filled after the portal asked.
    const r102 = await A(`/proxmox/guests/${vm102.id}/snapshot`, { method: 'POST', s: S.owenF, body: { reason: 'room when asked' } });
    check(r102.status === 201, 'vm 102 with room in the thin pool: asked for', msg(r102));
    await both(r102.body?.data?.jobId);
    const o102 = workerPoll(P1, 'thin-full');
    check(ranOf(o102).outcome === 'refused' && ranOf(o102).reason === 'snapshot_space_low' && !(o102.pveCommands ?? []).some((a) => / snapshot /.test(a) && !a.startsWith('/usr/bin/pvesh')),
      'the node refuses it from its own read (snapshot_space_low) and takes no snapshot', JSON.stringify({ o: ranOf(o102).outcome, r: ranOf(o102).reason }));
    const original = await freshen();
    const x = await A(`/linux-packages/transactions/${inside2.id}/install`, { method: 'POST', s: S.owenF, body: { reason: 'install inside' } });
    check(x.status !== 201 && !/^(BACKUP|SNAPSHOT)_/.test(String(code(x) ?? '')), 'with a fresh backup and that snapshot, the backup prerequisites pass (the test\'s empty preview is then refused for its own reasons)', msg(x));
    await prisma.pveCluster.update({ where: { id: clusterId }, data: { discovery: original } });
  }

  section('A rolling maintenance meets the backup policy: refused before anything is asked, and halted at a later step');
  {
    await prisma.endpoint.update({ where: { id: INSIDE.id }, data: { macAddress: null } });
    await prisma.pveCluster.update({ where: { id: clusterId }, data: { discoveredAt: new Date() } });
    const pol = { schema: 'rem0te-pve-rollout/1', order: ['pve1', 'pve2', 'pve3'], vmPolicy: 'migrate', ctPolicy: 'migrate_restart', downtime: true, reboot: 'never', graceMinutes: 5, soakMinutes: 0, install: true };
    const jobsBefore = await prisma.actionJob.count({ where: { customerId: acme.id } });
    let r = await A(`/proxmox/clusters/${clusterId}/rollouts`, { method: 'POST', body: { reason: 'backups first', policy: pol } });
    // The API's error body carries the code and the joined messages (the global filter drops other fields).
    const said = String(r.body?.message ?? '');
    const codes = [/no backup was found/.test(said) ? 'backup_missing' : '', /older than 24 h/.test(said) ? 'backup_stale' : ''].filter(Boolean);
    check(r.status === 409 && /^BACKUP_/.test(String(code(r))) && codes.includes('backup_missing') && codes.includes('backup_stale') && (await prisma.actionJob.count({ where: { customerId: acme.id } })) === jobsBefore,
      'refused at the start: vm 102 has no backup and the others are too old; nothing was asked for', `${msg(r)} ${JSON.stringify(codes)}`);
    await freshen();
    r = await A(`/proxmox/clusters/${clusterId}/rollouts`, { method: 'POST', body: { reason: 'backups first', policy: pol } });
    const rid2 = r.body?.data?.id;
    let ro = r.body?.data;
    check(r.status === 201 && ro?.node === 'pve1' && ro.step === 'enter' && ro.stepState === 'requested', 'with the stored evidence made fresh by the test it starts: pve1\'s enter step is asked for', msg(r));
    await both(ro.stepJobId);
    const o = workerPoll(P1, 'cluster3');
    check(ranOf(o).outcome === 'succeeded' && ranOf(o).pve?.posted === true, 'pve1 entered maintenance and posted its own signed discovery (with the transcribed, old backups)', JSON.stringify(ranOf(o)).slice(0, 300));
    ro = await rollout(rid2);
    check(ro?.state === 'halted' && /^BACKUP_/.test(ro.haltCode ?? '') && ro.step === 'install' && /backup policy/.test(ro.haltReason ?? ''),
      'before its install step the node\'s own evidence is decided again: halted, never installed past a missing or old backup', JSON.stringify({ s: ro?.state, c: ro?.haltCode, st: ro?.step, r: (ro?.haltReason ?? '').slice(0, 200) }));
    check((await prisma.linuxPackageTxn.count({ where: { endpointId: P1.id, kind: 'install' } })) === 0, 'and no install was asked of pve1');
    await A(`/proxmox/rollouts/${rid2}/cancel`, { method: 'POST', body: { note: 'done testing backups' } });
    await A(`/proxmox/clusters/${clusterId}/backup-policy`, { method: 'POST', body: { policy: null, reason: 'done testing' } });
    check((await prisma.pveCluster.findUnique({ where: { id: clusterId } })).backupPolicy === null && (await prisma.activityLog.count({ where: { action: 'PVE_BACKUP_POLICY_SET', resourceId: clusterId } })) === 2, 'the policy is removed, and that is audited too');
  }

  section('The browser\'s reads: the cluster, its guests and the rollout history');
  {
    const v = await A(`/proxmox/clusters/${clusterId}`);
    check(v.status === 200 && v.body.data.guests.length >= 6 && v.body.data.rollouts.length >= 1 && v.body.data.unproven && /real Proxmox VE/.test(v.body.data.unproven), 'the cluster view lists guests and rollouts and says what is not proven', msg(v));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.pveCluster.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.linuxPackageTxn.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.linuxPackageUpdate.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.linuxUpdateInventory.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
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
