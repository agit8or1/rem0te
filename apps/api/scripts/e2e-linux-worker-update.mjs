#!/usr/bin/env node
/**
 * End-to-end proof of 0.308 (§312, dm.agent-update on Linux): the signed
 * Linux management worker updates itself when the portal asks, from the
 * signed update chain only, atomically, and commits after its first poll.
 *
 * Self-contained, like e2e-linux-worker.mjs: a signed update repository from
 * the offline release tool (approval keys and a stand-in worker build B as
 * linux/amd64/rem0te-linux-worker), the compiled API on its own port
 * (LWU_API_PORT, 5401) against a scratch database, with automatic agent
 * updates on for this API only. The worker is `rem0te-action-sim
 * linux-worker` with -update-root and -install: the worker's own poll loop
 * and self-update (internal/linuxworker) and the real signed-chain client
 * (agent.FetchTarget), replacing a stand-in "installed" build A in a temp
 * directory.
 *
 *   RELEASE_BIN=/tmp/b/rem0te-release ACTION_SIM=/tmp/b/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_lwu_scratch node scripts/e2e-linux-worker-update.mjs
 *
 * It proves:
 *   - a worker on build A is asked (`updateWorker`), installs exactly the
 *     signed build B (the bytes the signed targets name), keeps A for a
 *     rollback, and leaves to be restarted; one attempt row is recorded;
 *   - build B's first poll commits it, the portal records the report and
 *     closes the attempt (updated) and asks nothing more;
 *   - the platform switch, the computer's Off and an updates pause each
 *     hold it (no ask); the read-only sh agent's heartbeat is never asked;
 *   - another business's worker is never touched by this computer's attempt.
 *
 * SIMULATED: the worker runs as the simulator, as this user, replacing a
 * file in a temp directory; no real Linux server has updated its worker.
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
const PORT = Number(process.env.LWU_API_PORT ?? 5401);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-worker-update-e2e-password-1';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const mgmtId = () => `rm-${randomBytes(16).toString('hex')}`;
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-lwu-'));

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
const buildA = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker A '), randomBytes(48)]);
const buildB = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker B (signed) '), randomBytes(48)]);
const SHA_A = sha(buildA), SHA_B = sha(buildB);
writeFileSync(path.join(files, 'worker-amd64'), buildB);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `approval/keys.json=${keysFile}`, '-add', `linux/amd64/rem0te-linux-worker=${path.join(files, 'worker-amd64')}`);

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

// ── A simulated headless Linux computer with its worker installed ─────────
function computer(name) {
  const dir = path.join(work, `pc-${name}`);
  mkdirSync(path.join(dir, 'state'), { recursive: true });
  mkdirSync(path.join(dir, 'lib'), { recursive: true });
  const managementId = mgmtId(), secret = randomBytes(32).toString('base64url');
  const conf = path.join(dir, 'rem0te-agent.conf');
  writeFileSync(conf, `API_BASE=${API}\nMANAGEMENT_ID=${managementId}\n`);
  const secretFile = path.join(dir, 'rem0te-agent.secret');
  writeFileSync(secretFile, secret); chmodSync(secretFile, 0o600);
  const install = path.join(dir, 'lib', 'rem0te-linux-worker');
  writeFileSync(install, buildA); chmodSync(install, 0o755);
  return { name, dir, conf, secretFile, install, state: path.join(dir, 'state'), managementId, secret };
}
/** One poll of the worker's own code, running as build `self`. */
function workerPoll(pc, self) {
  const p = spawnSync(SIM, ['linux-worker', '-conf', pc.conf, '-secret-file', pc.secretFile, '-rot-dir', path.join(pc.dir, 'rot'), '-state', pc.state,
    '-keys', keysFile, '-self-sha', self, '-arch', 'amd64', '-update-root', ROOT1, '-install', pc.install], { encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
}
const rawPoll = (pc, self, extra = {}) => req('POST', '/enrollment/worker/poll', { body: { managementId: pc.managementId, agentSecret: pc.secret, workerVersion: '0.308.0', workerSha256: self, arch: 'amd64', actions: ['linux.health.check@1'], actionResults: [], ...extra } });
const installed = (pc) => readFileSync(pc.install);
const attempts = (pc) => prisma.agentAutoUpdateAttempt.findMany({ where: { endpointId: pc.id }, orderBy: { dispatchedAt: 'asc' } });

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  section('Fixtures (synthetic): Acme and Globex, one owner each');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LWU Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LWU Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `lwu-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LWU', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen'), bob = await mkUser('bob');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, update: { agentAutoUpdateEnabled: true }, create: { id: 'singleton', agentAutoUpdateEnabled: true } });
  await startApi();
  const S = { owen: await stepUp(await login(owen.email)), bob: await stepUp(await login(bob.email)) };
  const mint = async (s, businessId) => { const r = await req('POST', '/enrollment/tokens', { s, body: { businessId } }); if (r.status > 201) throw new Error(`token: ${msg(r)}`); return r.body.data.token; };
  const enrol = async (s, biz, name) => {
    const pc = computer(name);
    const r = await req('POST', '/enrollment/claim', { body: { token: await mint(s, biz), managementId: pc.managementId, hostname: pc.name, platform: 'linux', agentSecret: pc.secret } });
    if (r.status !== 200) throw new Error(`claim: ${msg(r)}`);
    pc.id = r.body.data.endpoint.id;
    return pc;
  };
  const A = await enrol(S.owen, acme.id, 'lwu-acme-01');
  const G = await enrol(S.bob, globex.id, 'lwu-globex-01');
  check(!!A.id && !!G.id, 'two headless computers, each with a worker on build A');

  section('Holds: the platform switch, the computer\'s Off and an updates pause each keep the worker where it is');
  {
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { agentAutoUpdateEnabled: false } });
    await sleep(31_000); // the settings cache (30 s)
    let r = await rawPoll(A, SHA_A);
    check(r.status === 200 && r.body?.data?.updateWorker === undefined, 'automatic updates off for the platform: not asked', msg(r));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { agentAutoUpdateEnabled: true } });
    await sleep(31_000);
    await prisma.endpoint.update({ where: { id: A.id }, data: { agentAutoUpdate: 'off' } });
    r = await rawPoll(A, SHA_A);
    check(r.status === 200 && r.body?.data?.updateWorker === undefined, 'this computer set to Off: not asked', msg(r));
    await prisma.endpoint.update({ where: { id: A.id }, data: { agentAutoUpdate: null } });
    const pz = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: acme.id, kinds: ['updates'], reason: `LWU ${sfx}: hold`, setById: owen.id, setBy: 'msp' } });
    r = await rawPoll(A, SHA_A);
    check(r.status === 200 && r.body?.data?.updateWorker === undefined, 'an updates pause on the business: not asked', msg(r));
    await prisma.containmentPause.update({ where: { id: pz.id }, data: { clearedAt: new Date(), clearedById: owen.id, clearReason: 'e2e' } });
    check((await attempts(A)).length === 0, 'and no attempt was recorded while held');
    const hb = await req('POST', '/enrollment/heartbeat', { body: { managementId: A.managementId, agentSecret: A.secret, hostname: A.name, platform: 'linux', agentVersion: '0.256.0' } });
    check(hb.status === 200 && !hb.body?.data?.reinstallAgent && !hb.body?.data?.updateWorker, 'the read-only sh agent\'s heartbeat is never asked', msg(hb));
  }

  section('Asked: the worker installs the signed build B from the chain, keeps A, and restarts');
  {
    const out = workerPoll(A, SHA_A);
    check(out.restart === true && out.update === 'installed', 'the poll was answered updateWorker and the worker installed a build', JSON.stringify(out).slice(0, 400));
    check(sha(installed(A)) === SHA_B, 'the installed file is exactly the signed build B', sha(installed(A)));
    check(existsSync(`${A.install}.prev`) && sha(readFileSync(`${A.install}.prev`)) === SHA_A, 'build A is kept beside it for a rollback');
    check(out.updateReport === `installed ${SHA_A.slice(0, 12)} ${SHA_B.slice(0, 12)}`, 'its state says installed A → B', out.updateReport);
    const at = await attempts(A);
    check(at.length === 1 && at[0].channel === 'signed' && at[0].targetVersion === SHA_B && at[0].fromVersion === SHA_A && at[0].outcome === null, 'one attempt row, from A to the signed digest of B', JSON.stringify(at.map((x) => [x.fromVersion?.slice(0, 8), x.targetVersion?.slice(0, 8), x.outcome])));
    check(sha(installed(G)) === SHA_A && (await attempts(G)).length === 0, 'Globex\'s worker is untouched');
  }

  section('Build B\'s first poll commits it; the portal records it and closes the attempt');
  {
    const out = workerPoll(A, SHA_B);
    check(out.restart === false && out.update === '' && out.endpointId === A.id, 'B polls, is not asked again', JSON.stringify(out).slice(0, 300));
    check(!existsSync(`${A.install}.prev`) && out.updateReport.startsWith('committed '), 'committed: A is removed', out.updateReport);
    const e = await prisma.endpoint.findUnique({ where: { id: A.id }, select: { linuxWorkerSha256: true, linuxWorkerUpdate: true } });
    check(e.linuxWorkerSha256 === SHA_B && e.linuxWorkerUpdate === `installed ${SHA_A.slice(0, 12)} ${SHA_B.slice(0, 12)}`, 'the portal records B and the report B sent', JSON.stringify(e));
    workerPoll(A, SHA_B);
    const at = await attempts(A);
    const e2 = await prisma.endpoint.findUnique({ where: { id: A.id }, select: { linuxWorkerUpdate: true } });
    check(at.length === 1 && at[0].outcome === 'updated' && e2.linuxWorkerUpdate?.startsWith('committed '), 'the attempt is closed as updated, and the next report says committed', JSON.stringify({ at: at.map((x) => x.outcome), e2 }));
  }

  section('0.313 (dm.linux-worker-update-console): the computer page and the Agent card show the worker\'s build and its last self-update, never a digest');
  {
    const page = await req('GET', `/endpoints/${A.id}`, { s: S.owen });
    const lw = page.body?.data?.linuxWorker;
    check(page.status === 200 && lw?.state === 'current' && typeof lw?.version === 'string' && lw.version.length > 0 && lw?.arch === 'amd64' && lw?.lastUpdate?.phase === 'committed',
      'the computer page: current, its version and architecture, last self-update committed', JSON.stringify(lw));
    check(!JSON.stringify(lw).includes(SHA_A.slice(0, 12)) && !JSON.stringify(lw).includes(SHA_B.slice(0, 12)) && !JSON.stringify(page.body).includes(SHA_B),
      'no digest in the view, and the full digest nowhere in the answer', JSON.stringify(lw));
    const card = await req('GET', `/endpoints/${A.id}/agent`, { s: S.owen });
    const w = card.body?.data?.worker;
    check(card.status === 200 && w?.os === 'Linux' && w?.state === 'current' && w?.lastUpdate?.phase === 'committed' && /updates itself/.test(card.body?.data?.update?.reason ?? ''),
      'the Agent card: the Linux worker, current, committed, and the read-only agent\'s text says the worker updates itself', msg(card));
    check(!JSON.stringify(w).includes(SHA_B.slice(0, 12)), 'the card\'s worker block carries no digest', JSON.stringify(w));
    await prisma.endpoint.update({ where: { id: A.id }, data: { linuxWorkerUpdate: `rolled_back ${SHA_B.slice(0, 12)} ${SHA_A.slice(0, 12)}` } });
    const rb = await req('GET', `/endpoints/${A.id}/agent`, { s: S.owen });
    check(rb.body?.data?.worker?.lastUpdate?.phase === 'rolled_back' && /Rolled back/.test(rb.body?.data?.worker?.lastUpdate?.text ?? ''), 'a rollback is said in words', msg(rb));
    await prisma.endpoint.update({ where: { id: A.id }, data: { linuxWorkerUpdate: `committed ${SHA_A.slice(0, 12)} ${SHA_B.slice(0, 12)}` } });
    const other = await req('GET', `/endpoints/${A.id}/agent`, { s: S.bob });
    check(other.status === 404 || other.status === 403, 'another business cannot read the card', msg(other));
  }

  section('The report is validated');
  {
    const r = await rawPoll(A, SHA_B, { workerUpdate: 'installed $(id) x' });
    check(r.status === 400, 'a report that is not a phase and two short digests is refused', msg(r));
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
