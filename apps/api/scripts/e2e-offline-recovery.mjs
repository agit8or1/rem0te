#!/usr/bin/env node
/**
 * End-to-end proof of offline recovery (0.288, ClientSt0r feature 18;
 * agent.offline-metric-buffer, §295): what a computer that loses the portal
 * keeps, and what happens when it is back.
 *
 * 1. The agent's action-result resend loop, on the action simulator. The
 *    Linux management worker (`rem0te-action-sim linux-worker`: the worker's
 *    own poll loop, internal/linuxworker, and verifier, internal/action) polls
 *    the real API through a loopback relay this suite controls, so the
 *    network can go away at exactly the wrong moment:
 *      - two approved health checks are handed over, run and journaled, and
 *        the network goes before their results can be reported;
 *      - a poll while still offline runs nothing again (the journal) and
 *        loses nothing (the results wait on disk);
 *      - the network comes back for one poll and the answer is lost: the
 *        portal recorded both results, the worker never heard so;
 *      - the next poll reports both again: acknowledged, each recorded once,
 *        one ACTION_RESULT row each, no second job, nothing run again, and
 *        they went in the order the jobs finished;
 *      - after that nothing is reported.
 * 2. The offline metric buffer (`rem0te-action-sim metric-buffer`: the signed
 *    agent's own internal/metricbuf.Main, the code rem0te-agent.exe
 *    metric-buffer runs). A Windows computer whose clock is seven minutes
 *    fast keeps 130 readings, three minutes apart, while it cannot reach the
 *    portal; its heartbeats (as the signed heartbeat sends them) then deliver
 *    them in two batches, each acknowledged and cleared; they land where they
 *    were taken (the clock corrected), never in the future, never twice (a
 *    batch sent again after a lost answer writes nothing new), and the
 *    complete hours they fall in are rolled up. A sample from 30 hours ago is
 *    dropped; one stamped in the future is clamped; a heartbeat without the
 *    device secret writes nothing; an older agent's heartbeat is unchanged.
 *
 * Integration telemetry after a peer outage is proved elsewhere and not
 * repeated: Agit8or Connect's outbox drains in creation order
 * (e2e-connect-sync "An offline peer, then recovery"), ticket-rmm-v1's job
 * events resume in sequence order (e2e-integration "resync after a receiver
 * outage"), and alert events survive a peer outage with no loss and no loop
 * (R6's e2e-integration, cs.alert-events-durable-emit, on its own branch).
 *
 * Self-contained like e2e-linux-worker.mjs: a signed update repository from
 * the offline release tool, the approval signer as its own process, the
 * compiled API (4851, signer 4852/4853) against a scratch database.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/b/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/b/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/b/rem0te-release ACTION_SIM=/tmp/b/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_or_scratch node scripts/e2e-offline-recovery.mjs
 *
 * What it proves is SIMULATED behaviour: the worker and the buffer run as the
 * simulator, as this user; no real computer has gone offline and come back.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, request as httpRequest } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';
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
const PORT = Number(process.env.OR_API_PORT ?? 4851);
const SIGNER_PUBLIC = Number(process.env.OR_SIGNER_PUBLIC_PORT ?? 4852);
const SIGNER_INTERNAL = Number(process.env.OR_SIGNER_INTERNAL_PORT ?? 4853);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;

// ── The network between the computer and the portal ─────────────────────────
// A loopback relay to the API. `net` decides each request: 'up' forwards it;
// 'down' drops the connection; 'lose-answer' forwards it, lets the API finish,
// and then drops the connection before the answer reaches the computer.
// `netPlan` (an array, consumed one poll at a time) overrides `net` for the
// worker's polls only. Every poll body that reached the API is kept.
let net = 'up';
let netPlan = [];
const polls = [];
const relay = createServer((creq, cres) => {
  const chunks = [];
  creq.on('data', (d) => chunks.push(d));
  creq.on('end', () => {
    const body = Buffer.concat(chunks);
    const isPoll = creq.method === 'POST' && creq.url.endsWith('/enrollment/worker/poll');
    const mode = isPoll && netPlan.length ? netPlan.shift() : net;
    if (mode === 'down') { creq.socket.destroy(); return; }
    if (isPoll) { try { polls.push(JSON.parse(body.toString())); } catch { /* not JSON */ } }
    const u = new URL(creq.url, `http://127.0.0.1:${PORT}`);
    const preq = httpRequest({ host: '127.0.0.1', port: PORT, path: u.pathname + u.search, method: creq.method, headers: { ...creq.headers, host: `127.0.0.1:${PORT}` } }, (pres) => {
      const out = [];
      pres.on('data', (d) => out.push(d));
      pres.on('end', () => {
        if (mode === 'lose-answer') { creq.socket.destroy(); return; }
        cres.writeHead(pres.statusCode, pres.headers);
        cres.end(Buffer.concat(out));
      });
    });
    preq.on('error', () => creq.socket.destroy());
    preq.end(body);
  });
});
await new Promise((r) => relay.listen(0, '127.0.0.1', r));
const PROXY_API = `http://127.0.0.1:${relay.address().port}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'offline-recovery-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const mgmtId = () => `rm-${randomBytes(16).toString('hex')}`;
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-or-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.288 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
// A stand-in Linux worker build: what the signed targets name, and what the simulator says it is.
const workerBin = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker 0.288 '), randomBytes(64)]);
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
  writeFileSync(conf, `API_BASE=${PROXY_API}\nMANAGEMENT_ID=${managementId}\n`);
  const secretFile = path.join(dir, 'rem0te-agent.secret');
  writeFileSync(secretFile, secret); chmodSync(secretFile, 0o600);
  const health = path.join(dir, 'health.json');
  writeFileSync(health, JSON.stringify(HEALTH));
  return { name, dir, conf, secretFile, health, state: path.join(dir, 'state'), managementId, secret };
}
/** One poll of the worker's own code (rem0te-action-sim linux-worker). */
// Asynchronous on purpose: the relay runs in this process, so a blocking spawn would stall it.
function workerPoll(pc, extra = []) {
  return new Promise((resolve) => {
    const p = spawn(SIM, ['linux-worker', '-conf', pc.conf, '-secret-file', pc.secretFile, '-rot-dir', path.join(pc.dir, 'rot'), '-state', pc.state,
      '-keys', keysFile, '-self-sha', WORKER_SHA, '-arch', 'amd64', '-health', pc.health, ...extra], { stdio: ['ignore', 'pipe', 'pipe'] });
    let out = '', err = '';
    p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { err += d; });
    p.on('close', (code) => { try { resolve(JSON.parse(out.trim())); } catch { resolve({ crashed: code, err: err.slice(-600) }); } });
  });
}
const claim = (body) => req('POST', '/enrollment/claim', { body });
const heartbeat = (pc, extra = {}) => req('POST', '/enrollment/heartbeat', { body: { managementId: pc.managementId, agentSecret: pc.secret, hostname: pc.name, platform: 'linux', agentVersion: '0.256.0', ...extra } });
const poll = (pc, extra = {}) => req('POST', '/enrollment/worker/poll', { body: { managementId: pc.managementId, agentSecret: pc.secret, workerVersion: '0.256.0', workerSha256: WORKER_SHA, arch: 'amd64', actions: ['linux.health.check@1'], actionResults: [], ...extra } });

const created = { businesses: [], users: [] };
const triggers = [];
async function dropTriggers() {
  for (const t of triggers.splice(0)) {
    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS or_refuse_result_${t} ON "ActivityLog"`).catch(() => {});
    await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS or_refuse_result_${t}()`).catch(() => {});
  }
}
const results = (pc) => { try { return readdirSync(path.join(pc.state, 'actions', 'results')).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)); } catch { return []; } };
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
/** The signed agent's own metric-buffer command, on the simulator, with this computer's clock. */
function mbuf(dir, nowMs, args) {
  const p = spawnSync(SIM, ['metric-buffer', '-state', dir, '-now', iso(nowMs), ...args], { encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-400) }; }
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): one business, its owner, an approver on the signer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `OR Acme ${sfx}` } });
  created.businesses.push(acme.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `or-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'OR', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'OR olivia' }) };
  await prisma.userMfaMethod.create({ data: { userId: olivia.id, type: 'WEBAUTHN', isActive: true, credentialId: pk.olivia.credentialId, publicKey: Buffer.from(pk.olivia.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  check(true, `one customer, two people; temp ${work}`);

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = { owen: await login(owen.email), olivia: await login(olivia.email) };
  {
    const list = await req('GET', '/auth/passkeys', { s: S.olivia });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add: ${add.stderr}`);
    const metas = readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a));
    const targets = await (await fetch(`${API}/public/updates/metadata/${metas[0]}`)).json();
    const t = targets.signed.targets['approval/keys.json'];
    // The worker uses the original local fixture. Independently verify what a client downloads.
    const expected = Buffer.from(kg.stdout);
    const digest = sha(expected);
    if (t.hashes.sha256 !== digest) throw new Error('unexpected approval target digest');
    const response = await fetch(`${API}/public/updates/targets/approval/${digest}.keys.json`, { redirect: 'error' });
    if (!response.ok || !expected.equals(Buffer.from(await response.arrayBuffer()))) throw new Error('approval key target mismatch');
  }
  S.owenF = await stepUp(S.owen);
  const tok = (await req('POST', '/enrollment/tokens', { s: S.owenF, body: { businessId: acme.id } })).body?.data?.token;

  // ── 1. The result resend loop ─────────────────────────────────────────────
  section('1. Two approved jobs finish while the computer is offline');
  const A = computer('or-acme-web01');
  const c = await claim({ token: tok, managementId: A.managementId, hostname: A.name, platform: 'linux', agentSecret: A.secret });
  A.id = c.body?.data?.endpoint?.id;
  check(c.status === 200 && !!A.id, 'a headless Linux computer enrols', msg(c));
  const first = await workerPoll(A);
  check(first.endpointId === A.id && !first.error, 'its worker checks in through the relay', JSON.stringify(first).slice(0, 300));
  // Two different actions: a second request for the same action is refused
  // while the first is pending (ACTION_PENDING). The package scan has no
  // package fixture here, so the worker's own code answers it failed: a
  // final result like any other, which is all the resend loop needs.
  const jobs = [];
  for (const [what, p, body] of [['a health check', `/endpoints/${A.id}/actions`, { actionId: 'linux.health.check', version: 1, params: {}, reason: 'health before patching' }],
    ['a package scan', `/endpoints/${A.id}/linux-packages/scan`, { reason: 'weekly scan' }]]) {
    const r = await req('POST', p, { s: S.owenF, business: acme.id, body });
    const rid = r.body?.data?.id ?? r.body?.data?.txn?.id;
    // The package scan answers its transaction; its job is the transaction's.
    const id = rid ? ((await prisma.linuxPackageTxn.findUnique({ where: { id: rid } }).catch(() => null))?.jobId ?? rid) : undefined;
    const a = id ? await approve(id, pk.olivia) : null;
    check((r.status === 201 || r.status === 200) && a?.status === 200, `${what}: requested and approved once`, msg(r));
    jobs.push(id);
    await sleep(1100);
  }
  const jobs0 = await prisma.actionJob.count({ where: { customerId: acme.id } });
  // The first poll of the next run reaches the portal and is handed both; the
  // second, which carries their results, finds the network gone.
  netPlan = ['up', 'down'];
  const off1 = await workerPoll(A);
  const ranOrder = (off1.ran ?? []).map((x) => x.jobId);
  check(off1.ran?.length === 2 && jobs.every((j) => ranOrder.includes(j)) && !!off1.error && off1.reported === 0,
    'the worker was handed both, verified and ran them, and could not report them (the network went)', JSON.stringify({ ran: ranOrder, error: off1.error, reported: off1.reported }));
  check(results(A).length === 2, 'both results wait on disk, journaled', JSON.stringify(results(A)));
  let targets = await prisma.actionTarget.findMany({ where: { jobId: { in: jobs } } });
  let rows = await prisma.activityLog.count({ where: { action: 'ACTION_RESULT', resourceId: { in: jobs } } });
  check(targets.every((t) => t.status === 'DISPATCHED' && t.result === null) && rows === 0, 'the portal has no result and no ACTION_RESULT row yet: it was never told', JSON.stringify(targets.map((t) => t.status)));

  section('Still offline: nothing is lost, nothing runs again');
  net = 'down';
  const off2 = await workerPoll(A);
  check(!!off2.error && (off2.ran ?? []).length === 0 && results(A).length === 2, 'a poll with the portal unreachable fails, runs nothing and keeps both results', JSON.stringify(off2).slice(0, 300));

  section('Back for one poll, and its answer is lost');
  net = 'up';
  netPlan = ['lose-answer'];
  const lost = await workerPoll(A);
  const delivered = polls[polls.length - 1]?.actionResults ?? [];
  check(!!lost.error && results(A).length === 2 && delivered.length === 2, 'the portal got both results; the worker never heard back, so it keeps them', JSON.stringify({ error: lost.error, files: results(A).length, sent: delivered.length }));
  targets = await prisma.actionTarget.findMany({ where: { jobId: { in: jobs } } });
  rows = await prisma.activityLog.count({ where: { action: 'ACTION_RESULT', resourceId: { in: jobs } } });
  const at1 = targets.map((t) => t.resultAt?.getTime());
  check(targets.every((t) => t.result !== null && t.status !== 'DISPATCHED') && targets.find((t) => t.jobId === jobs[0])?.result?.linuxHealth && rows === 2, 'both recorded (the check SUCCEEDED with its facts, the scan with its final outcome), one ACTION_RESULT row each', JSON.stringify({ st: targets.map((t) => t.status), rows }));
  check(JSON.stringify(delivered.map((r) => r.jobId)) === JSON.stringify(ranOrder), 'they went in the order the jobs finished', JSON.stringify({ sent: delivered.map((r) => r.jobId), ran: ranOrder }));

  section('Reconnected: delivered exactly once, in order');
  const back = await workerPoll(A);
  check(!back.error && back.reported === 2 && back.acked === 2 && (back.ran ?? []).length === 0, 'the next poll reports both again, both acknowledged, nothing run again', JSON.stringify(back).slice(0, 300));
  const resentPoll = polls.filter((p) => (p.actionResults ?? []).length === 2).pop();
  check(JSON.stringify((resentPoll?.actionResults ?? []).map((r) => r.jobId)) === JSON.stringify(ranOrder), 'in the same order', JSON.stringify((resentPoll?.actionResults ?? []).map((r) => r.jobId)));
  check(results(A).length === 0, 'and the worker clears them once acknowledged');
  targets = await prisma.actionTarget.findMany({ where: { jobId: { in: jobs } } });
  rows = await prisma.activityLog.count({ where: { action: 'ACTION_RESULT', resourceId: { in: jobs } } });
  check(rows === 2 && JSON.stringify(targets.map((t) => t.resultAt?.getTime())) === JSON.stringify(at1), 'still one ACTION_RESULT row each; the recorded result is untouched', JSON.stringify({ rows }));
  check((await prisma.actionJob.count({ where: { customerId: acme.id } })) === jobs0 && (await prisma.actionTarget.count({ where: { endpointId: A.id } })) === 2, 'no second job and no second target were made');
  const jobsDone = await prisma.actionJob.findMany({ where: { id: { in: jobs } } });
  check(jobsDone.every((j) => !['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED', 'RUNNING'].includes(j.status)), 'both jobs are finished', JSON.stringify(jobsDone.map((j) => j.status)));
  const after = await workerPoll(A);
  check(!after.error && after.reported === 0 && (after.ran ?? []).length === 0, 'after that, nothing is reported and nothing handed out', JSON.stringify(after).slice(0, 200));

  section('A result whose audit row cannot be written is not recorded, and is delivered later, once');
  {
    // The database refuses this job's ACTION_RESULT row (a trigger, as §226's
    // test does): the result must not be recorded without it, nor acknowledged.
    const r = await req('POST', `/endpoints/${A.id}/actions`, { s: S.owenF, business: acme.id, body: { actionId: 'linux.health.check', version: 1, params: {}, reason: 'health before patching (3)' } });
    const j3 = r.body?.data?.id;
    const a = j3 ? await approve(j3, pk.olivia) : null;
    check(r.status === 201 && a?.status === 200, 'a third check, requested and approved', msg(r));
    await prisma.$executeRawUnsafe(`CREATE OR REPLACE FUNCTION or_refuse_result_${sfx}() RETURNS trigger AS $$ BEGIN IF NEW.action = 'ACTION_RESULT' AND NEW."resourceId" = '${j3}' THEN RAISE EXCEPTION 'audit refused (test)'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`);
    await prisma.$executeRawUnsafe(`CREATE TRIGGER or_refuse_result_${sfx} BEFORE INSERT ON "ActivityLog" FOR EACH ROW EXECUTE FUNCTION or_refuse_result_${sfx}()`);
    triggers.push(sfx);
    const refused = await workerPoll(A);
    const t3 = await prisma.actionTarget.findFirst({ where: { jobId: j3 } });
    check(refused.ran?.[0]?.jobId === j3 && refused.acked === 0 && results(A).length === 1, 'the worker ran it and reported it; nothing was acknowledged; the result waits on disk', JSON.stringify({ ran: refused.ran?.length, reported: refused.reported, acked: refused.acked }));
    check(t3?.status === 'DISPATCHED' && t3.result === null && (await prisma.activityLog.count({ where: { action: 'ACTION_RESULT', resourceId: j3 } })) === 0, 'the portal recorded neither the result nor a row: never a result without its audit row', JSON.stringify({ st: t3?.status }));
    await dropTriggers();
    const ok = await workerPoll(A);
    const t3b = await prisma.actionTarget.findFirst({ where: { jobId: j3 } });
    check(!ok.error && ok.reported === 1 && ok.acked === 1 && (ok.ran ?? []).length === 0 && results(A).length === 0, 'with the audit log back, the next poll delivers it: acknowledged, not run again', JSON.stringify(ok).slice(0, 200));
    check(t3b?.status === 'SUCCEEDED' && (await prisma.activityLog.count({ where: { action: 'ACTION_RESULT', resourceId: j3 } })) === 1, 'recorded SUCCEEDED with exactly one ACTION_RESULT row');
  }

  // ── 2. The offline metric buffer ──────────────────────────────────────────
  section('2. A Windows computer keeps its readings while offline (its clock 7 minutes fast)');
  const winEp = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: 'OR-WIN', hostname: 'OR-WIN', platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date() } });
  const W = { id: winEp.id, rid: String(100000000 + ((Math.random() * 899999999) | 0)), secret: randomBytes(24).toString('hex'), dir: path.join(work, 'win-state') };
  mkdirSync(W.dir, { recursive: true });
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: W.id, rustdeskId: W.rid, agentSecretHash: sha(W.secret) } });
  const SKEW = 7 * 60_000;
  const t0 = Date.now();
  const N = 130;
  // Readings every three minutes from 6.5 hours ago to now, by the device's (fast) clock.
  const deviceAt = (i) => t0 - (N - i) * 180_000 + SKEW;
  let pushed = 0, held = 0;
  for (let i = 0; i < N; i++) {
    const r = mbuf(W.dir, deviceAt(i), ['push', '-cpu', String(10 + (i % 50)), '-mem-total', '16384', '-mem-free', '4096', '-disk-total', '512000', '-disk-free', '128000']);
    if (r.kept) pushed++;
    held = r.held ?? held;
  }
  check(pushed === N && held === N, `${N} heartbeats failed; the agent kept each reading (bounded at 480, oldest dropped: internal/metricbuf's Go tests)`, JSON.stringify({ pushed, held }));
  const tooClose = mbuf(W.dir, deviceAt(N - 1) + 20_000, ['push', '-cpu', '99']);
  check(tooClose.kept === false && tooClose.held === N, 'a second reading inside a minute is not kept');
  const hb = (extra = {}) => req('POST', '/enrollment/heartbeat', { body: { rustdeskId: W.rid, agentSecret: W.secret, platform: 'Windows', hostname: 'OR-WIN', cpuLoadPercent: 5, memoryTotalMb: 16384, memoryFreeMb: 8192, ...extra } });

  section('Unauthenticated and older agents');
  {
    const batch = mbuf(W.dir, Date.now() + SKEW, ['pending']);
    const bad = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: W.rid, agentSecret: randomBytes(24).toString('hex'), platform: 'Windows', bufferedMetrics: batch } });
    check(bad.status === 401 && (await prisma.endpointMetricSample.count({ where: { endpointId: W.id } })) === 0, 'a heartbeat without the device secret writes no history, buffered or live', msg(bad));
    const old = await hb();
    check(old.status === 200 && old.body?.data?.authenticated === true && !('metricsAck' in (old.body?.data ?? {})), 'an older agent\'s heartbeat (no bufferedMetrics) is answered as before, with no metricsAck', msg(old));
    const strict = await hb({ bufferedMetrics: { ...batch, extra: true } });
    check(strict.status === 200 && !('metricsAck' in (strict.body?.data ?? {})) && (await prisma.endpointMetricSample.count({ where: { endpointId: W.id } })) === 1,
      'a body the server does not understand is not acknowledged and writes nothing (the agent keeps it); the heartbeat itself is unharmed', msg(strict));
  }

  section('Reconnected: the readings go in batches, each acknowledged and cleared');
  const sentBatches = [];
  for (let round = 0; round < 5; round++) {
    const batch = mbuf(W.dir, Date.now() + SKEW, ['pending']);
    if (!batch.samples?.length) break;
    const r = await hb({ bufferedMetrics: batch });
    sentBatches.push({ n: batch.samples.length, ack: r.body?.data?.metricsAck, newest: batch.samples[batch.samples.length - 1].at, batch });
    if (r.status !== 200 || !r.body?.data?.metricsAck) break;
    if (round === 0) {
      // The answer is lost: the same batch again writes nothing new.
      const before = await prisma.endpointMetricSample.count({ where: { endpointId: W.id } });
      const again = await hb({ bufferedMetrics: batch });
      const after2 = await prisma.endpointMetricSample.count({ where: { endpointId: W.id } });
      check(again.status === 200 && again.body?.data?.metricsAck === r.body.data.metricsAck && after2 === before, 'a batch sent again (its answer lost) is acknowledged again and writes nothing new', JSON.stringify({ before, after2 }));
    }
    const a = mbuf(W.dir, t0 + SKEW, ['ack', '-through', r.body.data.metricsAck]);
    sentBatches[sentBatches.length - 1].removed = a.removed;
  }
  check(sentBatches.length === 2 && sentBatches[0].n === 120 && sentBatches[1].n === 10, 'two heartbeats: 120, then 10 (MAX_BATCH)', JSON.stringify(sentBatches.map((b) => b.n)));
  check(sentBatches.every((b) => b.ack === b.newest && b.removed === b.n), 'each acknowledged through its newest reading, and cleared on the computer', JSON.stringify(sentBatches.map((b) => [b.ack === b.newest, b.removed])));
  check(mbuf(W.dir, t0 + SKEW, ['pending']).samples?.length === 0, 'nothing is left to send');
  const samples = await prisma.endpointMetricSample.findMany({ where: { endpointId: W.id }, orderBy: { at: 'asc' } });
  const now = Date.now();
  const buffered = samples.filter((x) => x.at.getTime() < t0 - 60_000);
  check(samples.every((x) => x.at.getTime() <= now) && samples.every((x) => x.at.getTime() >= now - 24 * 3_600_000), 'every sample is between 24 hours ago and now: none in the future', JSON.stringify([samples[0]?.at, samples.at(-1)?.at]));
  const firstExpected = t0 - N * 180_000;
  const drift = Math.abs(buffered[0]?.at.getTime() - firstExpected);
  check(buffered.length >= N - 1 && drift < 15_000, `they land where they were taken: the device's 7-minute error corrected (first off by ${Math.round(drift / 1000)} s)`, JSON.stringify({ n: buffered.length, first: buffered[0]?.at, expected: new Date(firstExpected) }));
  check(buffered.every((x, i) => i === 0 || x.at.getTime() - buffered[i - 1].at.getTime() >= 60_000), 'in order, at least a minute apart, none twice');
  const hours = await prisma.endpointMetricHourly.findMany({ where: { endpointId: W.id }, orderBy: { hour: 'asc' } });
  const currentHour = Math.floor(now / 3_600_000) * 3_600_000;
  const expectHours = new Set(buffered.map((x) => Math.floor(x.at.getTime() / 3_600_000) * 3_600_000).filter((h) => h < currentHour));
  const rolled = hours.filter((h) => expectHours.has(h.hour.getTime()));
  const perHour = (h) => buffered.filter((x) => Math.floor(x.at.getTime() / 3_600_000) * 3_600_000 === h.hour.getTime()).length;
  check(rolled.length === expectHours.size && rolled.every((h) => h.samples === perHour(h)), `the ${expectHours.size} complete hours they fall in are rolled up from them (the sweep is off in this API)`, JSON.stringify(hours.map((h) => [h.hour, h.samples])));

  section('Clamped: from the future, and from too long ago');
  {
    const before = await prisma.endpointMetricSample.count({ where: { endpointId: W.id } });
    const n0 = Date.now();
    const sentAt = iso(n0);
    const r = await hb({ bufferedMetrics: { sentAt, samples: [{ at: iso(n0 - 30 * 3_600_000), cpuLoadPercent: 1 }, { at: iso(n0 + 3_600_000), cpuLoadPercent: 2 }] } });
    const rows2 = await prisma.endpointMetricSample.findMany({ where: { endpointId: W.id }, orderBy: { at: 'desc' }, take: 5 });
    const added = (await prisma.endpointMetricSample.count({ where: { endpointId: W.id } })) - before;
    check(r.status === 200 && r.body?.data?.metricsAck === iso(Date.parse(sentAt) + 3_600_000), 'acknowledged through the newest it was sent', msg(r));
    check(added <= 1 && !rows2.some((x) => x.at.getTime() > Date.now()) && !rows2.some((x) => x.at.getTime() < Date.now() - 24 * 3_600_000) && !rows2.some((x) => x.cpu === 1),
      'the 30-hour-old reading is dropped; the one from the future is placed no later than now (and only if a minute from the live one)', JSON.stringify({ added, rows: rows2.map((x) => [x.at, x.cpu]) }));
  }
}

async function cleanup() {
  await dropTriggers();
  await stop('api'); await stop('signer');
  relay.close();
  try {
    if (created.businesses.length) {
      const eps0 = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      await prisma.linuxPackageTxn.deleteMany({ where: { endpointId: { in: eps0.map((e) => e.id) } } }).catch(() => {});
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.endpointMetricHourly.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.endpointMetricSample.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.endpointCommand.deleteMany({ where: { endpointId: { in: ids } } });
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
