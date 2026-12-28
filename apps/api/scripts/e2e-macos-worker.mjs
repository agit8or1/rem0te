#!/usr/bin/env node
/**
 * End-to-end proof of the macOS management worker (0.310,
 * macos.management-worker, the owner's decision of 2026-12-28): its poll and
 * its signed self-update, against the real API.
 *
 * Self-contained, like e2e-linux-worker-update.mjs: a signed repository from
 * the offline release tool (approval keys, a stand-in macOS worker build B as
 * macos/arm64/rem0te-macos-worker and a stand-in Linux worker), the compiled
 * API on its own port (MWU_API_PORT, 5403) against a scratch database, with
 * automatic agent updates on for this API only. The worker is
 * `rem0te-action-sim linux-worker -platform macos`: the shared loop in its
 * macOS mode (internal/linuxworker), the macOS agent's files laid out in a
 * temp directory, a RustDesk ID from a RustDesk.toml, and the real
 * signed-chain client (agent.FetchTarget) replacing a stand-in build A.
 *
 *   RELEASE_BIN=… ACTION_SIM=… DATABASE_URL=postgresql://…/x_scratch node scripts/e2e-macos-worker.mjs
 *
 * It proves: a Mac's worker poll is recorded in its own columns and handed
 * no plan; the Linux worker is refused on a Mac and the macOS worker on a
 * Linux computer; the computer page says out of date, then current; the
 * platform switch, the computer's Off and an updates pause hold the update;
 * asked, it installs exactly the signed macOS build (never the Linux one),
 * keeps A, restarts, commits on its next poll and the attempt closes; the
 * read-only macOS sh agent's heartbeat is never asked.
 *
 * SIMULATED: no real Mac, no launchd; the simulator runs as this user.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.MWU_API_PORT ?? 5403);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'macos-worker-e2e-password-1';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-mwu-'));

// ── The release machine ─────────────────────────────────────────────────────
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const files = path.join(work, 'files'); mkdirSync(files);
const signerDir = path.join(work, 'signer'); mkdirSync(signerDir, { mode: 0o700 });
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-key', path.join(keys, 'r2.pem'), '-root-key', path.join(keys, 'r3.pem'),
  '-root-threshold', '2', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
const ROOT1 = path.join(repo, 'metadata', '1.root.json');
const kg = spawnSync(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), 'keygen'], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: signerDir } });
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
writeFileSync(keysFile, kg.stdout);
const buildA = Buffer.concat([Buffer.from('\xcf\xfa\xed\xfe stand-in rem0te-macos-worker A '), randomBytes(48)]);
const buildB = Buffer.concat([Buffer.from('\xcf\xfa\xed\xfe stand-in rem0te-macos-worker B (signed) '), randomBytes(48)]);
const buildL = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker (signed) '), randomBytes(48)]);
const SHA_A = sha(buildA), SHA_B = sha(buildB);
writeFileSync(path.join(files, 'worker-arm64'), buildB);
writeFileSync(path.join(files, 'linux-amd64'), buildL);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `approval/keys.json=${keysFile}`, '-add', `macos/arm64/rem0te-macos-worker=${path.join(files, 'worker-arm64')}`, '-add', `linux/amd64/rem0te-linux-worker=${path.join(files, 'linux-amd64')}`);

// ── The API ─────────────────────────────────────────────────────────────────
let api;
const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', SNAPSHOT_SWEEP: 'off',
  // run-e2e.sh exports AGENT_AUTO_UPDATE=off for every other suite; this one turns it on for its own API.
  AGENT_AUTO_UPDATE: 'on',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
async function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }

async function req(method, p, { s, body, business } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, setCookie: r.headers.get('set-cookie') ?? '' };
}
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 300).replace(/[A-Za-z0-9_-]{40,}/g, '…')}`;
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

// ── A simulated Mac with the macOS agent's files and the worker installed ──
const rid = () => String(100000000 + ((Math.random() * 800000000) | 0));
function mac(name) {
  const dir = path.join(work, `mac-${name}`);
  mkdirSync(path.join(dir, 'worker'), { recursive: true });
  const rustdeskId = rid(), secret = randomBytes(32).toString('base64url');
  const conf = path.join(dir, 'agent.conf');
  writeFileSync(conf, `API_BASE=${API}\n`);
  const secretFile = path.join(dir, 'agent.secret');
  writeFileSync(secretFile, secret); chmodSync(secretFile, 0o600);
  const rd = path.join(dir, 'RustDesk.toml');
  writeFileSync(rd, `id = '${rustdeskId}'\n`);
  const install = path.join(dir, 'rem0te-macos-worker');
  writeFileSync(install, buildA); chmodSync(install, 0o755);
  return { name, dir, conf, secretFile, rd, install, state: path.join(dir, 'worker'), rustdeskId, secret };
}
function workerPoll(pc, self) {
  const p = spawnSync(SIM, ['linux-worker', '-platform', 'macos', '-conf', pc.conf, '-secret-file', pc.secretFile, '-rot-dir', path.join(pc.dir, 'rotation'),
    '-rustdesk-config', pc.rd, '-state', pc.state, '-keys', keysFile, '-self-sha', self, '-arch', 'arm64', '-update-root', ROOT1, '-install', pc.install], { encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
}
const rawPoll = (pc, self, extra = {}) => req('POST', '/enrollment/worker/poll', { body: { rustdeskId: pc.rustdeskId, agentSecret: pc.secret, workerVersion: '0.310.0', workerSha256: self, arch: 'arm64', actions: [], actionResults: [], workerOs: 'macos', ...extra } });
const installed = (pc) => readFileSync(pc.install);
const attempts = (pc) => prisma.agentAutoUpdateAttempt.findMany({ where: { endpointId: pc.id }, orderBy: { dispatchedAt: 'asc' } });
const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  section('Fixtures (synthetic): one business, one owner, a Mac and a headless Linux computer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `MWU Acme ${sfx}` } });
  created.businesses.push(acme.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const owen = await prisma.user.create({ data: { email: `mwu-owen-${sfx}@test.invalid`, passwordHash: hash, firstName: 'MWU', lastName: 'owen', status: 'ACTIVE' } });
  created.users.push(owen.id);
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, update: { agentAutoUpdateEnabled: true }, create: { id: 'singleton', agentAutoUpdateEnabled: true } });
  await startApi();
  const S = await stepUp(await login(owen.email));
  const mint = async () => { const r = await req('POST', '/enrollment/tokens', { s: S, body: { businessId: acme.id } }); if (r.status > 201) throw new Error(`token: ${msg(r)}`); return r.body.data.token; };
  const M = mac('mwu-mbp-01');
  let r = await req('POST', '/enrollment/claim', { body: { token: await mint(), rustdeskId: M.rustdeskId, hostname: M.name, platform: 'macos', agentSecret: M.secret } });
  if (r.status !== 200) throw new Error(`claim: ${msg(r)}`);
  M.id = r.body.data.endpoint.id;
  const L = { managementId: `rm-${randomBytes(16).toString('hex')}`, secret: randomBytes(32).toString('base64url') };
  r = await req('POST', '/enrollment/claim', { body: { token: await mint(), managementId: L.managementId, hostname: 'mwu-linux-01', platform: 'linux', agentSecret: L.secret } });
  if (r.status !== 200) throw new Error(`claim linux: ${msg(r)}`);
  L.id = r.body.data.endpoint.id;
  check(!!M.id && !!L.id, 'a Mac (RustDesk ID) and a headless Linux computer enrolled');

  section('The poll: a Mac only from the macOS worker, recorded in its own columns, no plan');
  {
    await prisma.endpoint.update({ where: { id: M.id }, data: { agentAutoUpdate: 'off' } });
    const out = workerPoll(M, SHA_A);
    check(out.endpointId === M.id && !out.error && out.ran.length === 0 && out.restart === false, 'the macOS worker polls as this Mac and runs nothing', JSON.stringify(out).slice(0, 300));
    const e = await prisma.endpoint.findUnique({ where: { id: M.id }, select: { macosWorkerSha256: true, macosWorkerArch: true, macosWorkerSeenAt: true, linuxWorkerSeenAt: true, linuxWorkerSha256: true } });
    check(e.macosWorkerSha256 === SHA_A && e.macosWorkerArch === 'arm64' && !!e.macosWorkerSeenAt && e.linuxWorkerSeenAt === null && e.linuxWorkerSha256 === null, 'recorded in the macOS columns, never the Linux ones', JSON.stringify(e));
    let x = await rawPoll(M, SHA_A, { workerOs: undefined });
    check(x.status === 400, 'the Linux worker (no workerOs) is refused on a Mac', msg(x));
    x = await req('POST', '/enrollment/worker/poll', { body: { managementId: L.managementId, agentSecret: L.secret, workerVersion: '0.310.0', workerSha256: SHA_A, arch: 'amd64', actions: [], actionResults: [], workerOs: 'macos' } });
    check(x.status === 400, 'the macOS worker is refused on a Linux computer', msg(x));
    x = await rawPoll(M, SHA_A, { agentSecret: randomBytes(32).toString('base64url') });
    check(x.status === 401, 'another secret: refused', msg(x));
    x = await rawPoll(M, SHA_A, { workerOs: 'windows' });
    check(x.status === 400, 'an unknown workerOs is refused', msg(x));
    x = await rawPoll(M, SHA_A);
    check(x.status === 200 && JSON.stringify(x.body?.data?.actions) === '[]' && x.body?.data?.updateWorker === undefined, 'handed no plan; Off: not asked', msg(x));
    const page = await req('GET', `/endpoints/${M.id}`, { s: S });
    const mw = page.body?.data?.macosWorker;
    check(page.status === 200 && mw?.state === 'outdated' && mw?.arch === 'arm64' && !JSON.stringify(page.body).includes(SHA_A), 'the computer page says out of date, and carries no digest', msg(page));
    const lp = await req('GET', `/endpoints/${L.id}`, { s: S });
    check(lp.status === 200 && lp.body?.data?.macosWorker === null, 'a Linux computer has no macOS worker view', msg(lp));
    await prisma.endpoint.update({ where: { id: M.id }, data: { agentAutoUpdate: null } });
  }

  section('Holds: the platform switch and an updates pause keep it where it is');
  {
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { agentAutoUpdateEnabled: false } });
    await sleep(31_000); // the settings cache (30 s)
    let x = await rawPoll(M, SHA_A);
    check(x.status === 200 && x.body?.data?.updateWorker === undefined, 'automatic updates off for the platform: not asked', msg(x));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { agentAutoUpdateEnabled: true } });
    await sleep(31_000);
    const pz = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: acme.id, kinds: ['updates'], reason: `MWU ${sfx}: hold`, setById: owen.id, setBy: 'msp' } });
    x = await rawPoll(M, SHA_A);
    check(x.status === 200 && x.body?.data?.updateWorker === undefined, 'an updates pause on the business: not asked', msg(x));
    await prisma.containmentPause.update({ where: { id: pz.id }, data: { clearedAt: new Date(), clearedById: owen.id, clearReason: 'e2e' } });
    check((await attempts(M)).length === 0, 'no attempt while held');
    const hb = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: M.rustdeskId, agentSecret: M.secret, hostname: M.name, platform: 'macos', agentVersion: '0.310.0' } });
    check(hb.status === 200 && !hb.body?.data?.reinstallAgent && !hb.body?.data?.updateWorker, 'the read-only macOS sh agent\'s heartbeat is never asked', msg(hb));
  }

  section('Asked: it installs the signed macOS build B, keeps A, restarts, then commits');
  {
    const out = workerPoll(M, SHA_A);
    check(out.restart === true && out.update === 'installed', 'asked, it installed a build', JSON.stringify(out).slice(0, 400));
    check(sha(installed(M)) === SHA_B && sha(installed(M)) !== sha(buildL), 'exactly the signed macOS build, never the Linux one', sha(installed(M)));
    check(existsSync(`${M.install}.prev`) && sha(readFileSync(`${M.install}.prev`)) === SHA_A, 'build A kept for a rollback');
    const at = await attempts(M);
    check(at.length === 1 && at[0].channel === 'signed' && at[0].targetVersion === SHA_B && at[0].fromVersion === SHA_A, 'one attempt row, A to the signed digest of B', JSON.stringify(at.map((x) => [x.fromVersion?.slice(0, 8), x.targetVersion?.slice(0, 8)])));
    const out2 = workerPoll(M, SHA_B);
    check(out2.restart === false && out2.update === '' && !existsSync(`${M.install}.prev`) && out2.updateReport.startsWith('committed '), 'B polls, commits, is not asked again', JSON.stringify(out2).slice(0, 300));
    workerPoll(M, SHA_B);
    const e = await prisma.endpoint.findUnique({ where: { id: M.id }, select: { macosWorkerSha256: true, macosWorkerUpdate: true } });
    const at2 = await attempts(M);
    check(e.macosWorkerSha256 === SHA_B && e.macosWorkerUpdate?.startsWith('committed ') && at2.length === 1 && at2[0].outcome === 'updated', 'recorded B, committed, the attempt closed as updated', JSON.stringify({ e, o: at2.map((x) => x.outcome) }));
    const page = await req('GET', `/endpoints/${M.id}`, { s: S });
    check(page.body?.data?.macosWorker?.state === 'current', 'the computer page says current', msg(page));
    const x = await rawPoll(M, SHA_B, { workerUpdate: 'installed $(id) x' });
    check(x.status === 400, 'a malformed update report is refused', msg(x));
  }
}

try { await all(); } catch (e) { fail++; failures.push(String(e?.stack ?? e)); console.error(e); }
finally {
  await stopApi();
  try {
    for (const b of created.businesses) {
      const eps = await prisma.endpoint.findMany({ where: { customerId: b }, select: { id: true } });
      await prisma.agentAutoUpdateAttempt.deleteMany({ where: { endpointId: { in: eps.map((x) => x.id) } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps.map((x) => x.id) } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((x) => x.id) } } }).catch(() => {});
    }
  } catch { /* scratch database: dropped after the run */ }
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
