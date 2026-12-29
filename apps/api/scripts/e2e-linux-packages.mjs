#!/usr/bin/env node
/**
 * End-to-end proof of 0.259 (§261): the Linux management worker's package
 * actions, over the real API, the real approval signer and the real
 * database, with the worker's own code as `rem0te-action-sim linux-worker
 * -pkg-fixture`: its poll loop, its verifier (internal/action), its package
 * bridge (internal/linuxworker) and the package library's transaction steps
 * (internal/linuxpkg), run against transcribed fixtures
 * (internal/linuxpkg/testdata/debian12/worker*) through
 * internal/linuxfixture, which runs no program.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/b/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/b/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/b/rem0te-release ACTION_SIM=/tmp/b/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_lp_scratch node scripts/e2e-linux-packages.mjs
 *
 * It proves:
 *   - controls: nothing is offered before the worker reports, and a preview
 *     not before a signed inventory exists, each with its reason in words;
 *   - Scan now: a signed plan, approved once, run by the worker, which signs
 *     and posts the rem0te-linux-scan/1 statement the inventory then shows;
 *   - Preview: all eligible means approved versions only (a held package is
 *     left out); the worker simulates and returns the exact manifest; the
 *     server checks its hash, device and identity and stores it, with its
 *     operations, repositories, size and kernel flag;
 *   - Install: from the preview, high risk (two approvers, never the
 *     requester), the plan carrying the manifest and its hash; a duplicate
 *     request refused; the worker installs through the library's argv with
 *     the bandwidth limit and the package database verifies it; the history
 *     per package;
 *   - Verify installation: a scan that reads the package database;
 *   - transaction_changed: the same kind of install on a computer whose
 *     transaction moved runs nothing, is refused, and offers Retry safely,
 *     which is a new preview;
 *   - an install from a preview whose package is no longer approved is
 *     refused (NOT_APPROVED);
 *   - cross-customer: another customer's owner cannot read, request or
 *     install on this device.
 *
 * What it proves is SIMULATED behaviour: the worker is the simulator, as
 * this user, over transcribed package-manager output; no Linux machine and
 * no package manager ran here.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const FIXTURES = path.resolve(here, '..', '..', '..', 'tools', 'windows-installer', 'internal', 'linuxpkg', 'testdata');
const FX = (s) => path.join(FIXTURES, s);

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.LP_API_PORT ?? 5081);
const SIGNER_PUBLIC = Number(process.env.LP_SIGNER_PUBLIC_PORT ?? 5082);
const SIGNER_INTERNAL = Number(process.env.LP_SIGNER_INTERNAL_PORT ?? 5083);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-packages-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const mgmtId = () => `rm-${randomBytes(16).toString('hex')}`;
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-lp-'));
const V = '3.0.15-1~deb12u1';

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
writeFileSync(path.join(files, 'agent.exe'), Buffer.concat([Buffer.from('MZ stand-in signed agent 0.259 '), randomBytes(64), slot]));
const workerBin = Buffer.concat([Buffer.from('\x7fELF stand-in rem0te-linux-worker 0.259 '), randomBytes(64)]);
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
  // 0.304: the patch policy sweep runs Linux maintenance windows (the last section); nothing else here has a policy.
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'on', PATCH_POLICY_SWEEP_SECONDS: '2', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off', SNAPSHOT_SWEEP: 'off',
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
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 500).replace(/[A-Za-z0-9_-]{40,}/g, '…')}`;
async function until(f, ms = 40_000) { const t0 = Date.now(); for (;;) { const v = await f(); if (v) return v; if (Date.now() - t0 > ms) return null; await sleep(500); } }
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const signerPost = (id, p, body) => sj(`${ORIGIN}/approve/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approve(jobId, who) {
  const c = await signerPost(jobId, '/challenge', { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return signerPost(jobId, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}

// ── A simulated headless Linux computer ─────────────────────────────────────
function computer(name, { managementId = mgmtId(), secret = randomBytes(32).toString('base64url') } = {}) {
  const dir = path.join(work, `pc-${name}`);
  mkdirSync(path.join(dir, 'state'), { recursive: true });
  const conf = path.join(dir, 'rem0te-agent.conf');
  writeFileSync(conf, `API_BASE=${API}\nMANAGEMENT_ID=${managementId}\n`);
  const secretFile = path.join(dir, 'rem0te-agent.secret');
  writeFileSync(secretFile, secret); chmodSync(secretFile, 0o600);
  return { name, dir, conf, secretFile, state: path.join(dir, 'state'), managementId, secret };
}
/** One poll of the worker's own code, its packages on a fixture machine. Polls are a second apart: a scan is dated to the second. */
async function workerPoll(pc, scenario) {
  await sleep(1100);
  const p = spawnSync(SIM, ['linux-worker', '-conf', pc.conf, '-secret-file', pc.secretFile, '-rot-dir', path.join(pc.dir, 'rot'), '-state', pc.state,
    '-keys', keysFile, '-self-sha', WORKER_SHA, '-arch', 'amd64', '-pkg-fixture', FX(scenario)], { encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-800), ran: [] }; }
}
const claim = (body) => req('POST', '/enrollment/claim', { body });
const ACTIONS = ['linux.health.check@1', 'linux.packages.scan@1', 'linux.packages.refresh@1', 'linux.packages.download@1', 'linux.packages.install@1'];
const poll = (pc) => req('POST', '/enrollment/worker/poll', { body: { managementId: pc.managementId, agentSecret: pc.secret, workerVersion: '0.259.0', workerSha256: WORKER_SHA, arch: 'amd64', actions: ACTIONS, actionResults: [] } });
const changedPackages = (out) => (out.pkgCommands ?? []).filter((c) => c.changesPackages).map((c) => c.argv.join(' '));

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): Acme and Globex, one owner each, two approvers on the signer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LP Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LP Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `lp-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LP', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), ola = await mkUser('ola-acme-owner'), bob = await mkUser('bob-globex-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] });
  const percy = await mkUser('percy-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  // A second Acme owner decides the package approvals (0.258: never the requester's own).
  await prisma.membership.create({ data: { userId: ola.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'LP olivia' }), percy: syntheticPasskey({ userId: percy.id, name: 'LP percy' }) };
  for (const [u, k] of [[olivia, pk.olivia], [percy, pk.percy]]) {
    await prisma.userMfaMethod.create({ data: { userId: u.id, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  }
  check(true, `two customers, four people; temp ${work}`);

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = { owen: await login(owen.email), bob: await login(bob.email), ola: await login(ola.email), olivia: await login(olivia.email), percy: await login(percy.email) };
  for (const who of ['olivia', 'percy']) {
    const list = await req('GET', '/auth/passkeys', { s: S[who] });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add: ${add.stderr}`);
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
  const mint = async (s, businessId) => {
    const r = await req('POST', '/enrollment/tokens', { s, body: { businessId } });
    if (r.status !== 201 && r.status !== 200) throw new Error(`token: ${msg(r)}`);
    return r.body.data.token;
  };
  const A = computer('lp-acme-db01');
  {
    const r = await claim({ token: await mint(S.owenF, acme.id), managementId: A.managementId, hostname: A.name, platform: 'linux', agentSecret: A.secret });
    A.id = r.body?.data?.endpoint?.id;
    check(r.status === 200 && !!A.id, 'Acme\'s headless Linux computer enrolled', msg(r));
  }
  const view = (s = S.owen, business = acme.id) => req('GET', `/endpoints/${A.id}/linux-packages`, { s, business });
  const txn = async (id) => (await req('GET', `/linux-packages/transactions/${id}`, { s: S.owen, business: acme.id })).body?.data;
  const asked = (r) => r.body?.data?.id ?? r.body?.data?.txn?.id;
  const jobRow = async (id) => (id ? prisma.actionJob.findUnique({ where: { id } }) : null);
  const jobOf = async (txnId) => (txnId ? (await prisma.linuxPackageTxn.findUnique({ where: { id: txnId } }))?.jobId : undefined);

  section('Controls: drawn only when they work, with the reason in words otherwise');
  {
    const v = await view();
    const c = v.body?.data?.controls;
    check(v.status === 200 && c?.scan?.available === false && /worker/i.test(c.scan.why ?? '') && c.install?.available === false,
      'before the worker reports: Scan now is not available, and says the worker has not checked in', msg(v));
    await poll(A);
    const v2 = await view();
    const c2 = v2.body?.data?.controls;
    check(c2?.scan?.available === true && c2.refresh?.available === true && c2.preview?.available === false && !!c2.preview.why,
      'after the worker reports: Scan now and Refresh are available; Preview is not until a signed inventory exists, and says why', JSON.stringify(c2));
    const g = await req('GET', `/endpoints/${A.id}/linux-packages`, { s: S.bob, business: globex.id });
    check(g.status === 404 || g.status === 403, 'another customer\'s owner cannot read it', msg(g));
    // 0.309.2 (pm.software-install, Linux): the Software tab's Install says where Linux software is installed, not that the agent is read-only.
    const sw = await req('GET', `/endpoints/${A.id}/software/catalog`, { s: S.owen, business: acme.id });
    const inst = sw.body?.data?.availability?.install ?? sw.body?.data?.install;
    check(sw.status === 200 && inst?.possible === false && /no winget/.test(inst.reason ?? '') && /linux\.packages\.install/.test(inst.reason ?? '') && /Patches tab/.test(inst.fix ?? ''),
      'with the worker, software install on Linux points to the package install through the worker (no winget)', JSON.stringify(inst ?? sw.body).slice(0, 300));
  }

  section('Scan now: a signed plan; the worker signs and posts its scan; the inventory shows it');
  {
    const r = await req('POST', `/endpoints/${A.id}/linux-packages/scan`, { s: S.owenF, business: acme.id, body: { reason: 'weekly scan' } });
    const id = asked(r);
    check((r.status === 201 || r.status === 200) && !!id, 'requested', msg(r));
    const job = await jobRow(await jobOf(id));
    check(job?.actionId === 'linux.packages.scan' && job.risk === 'low' && job.approvalsRequired === 1 && JSON.stringify(job.params) === '{"mode":"scan"}' && job.status === 'AWAITING_APPROVAL',
      'a low-risk linux.packages.scan@1 plan, mode scan, awaiting one approval', JSON.stringify({ a: job?.actionId, r: job?.risk, p: job?.params, s: job?.status }));
    const t0 = await txn(id);
    check(/awaiting|approval/i.test(t0?.status ?? ''), 'its progress is the server\'s word for it: awaiting approval', JSON.stringify(t0?.status));
    const g = await req('POST', `/endpoints/${A.id}/linux-packages/scan`, { s: S.bobF, business: globex.id, body: { reason: 'cross-customer' } });
    check(g.status === 404 || g.status === 403, 'another customer\'s owner cannot request it', msg(g));
    const a = await approve(job.id, pk.olivia);
    check(a.status === 200, 'approved once on the signer', JSON.stringify(a.body).slice(0, 200));
    const out = await workerPoll(A, 'debian12/worker');
    const ran = out.ran?.[0];
    check(ran?.outcome === 'succeeded' && ran.linuxPackages?.kind === 'scan' && ran.linuxPackages.scan?.posted === true && changedPackages(out).length === 0,
      'the worker verified and ran it, posted the signed statement, and changed no package', JSON.stringify(out).slice(0, 600));
    const inv = await prisma.linuxUpdateInventory.findUnique({ where: { endpointId: A.id } });
    const rows = await prisma.linuxPackageUpdate.findMany({ where: { endpointId: A.id } });
    const o = rows.find((x) => x.name === 'openssl');
    check(inv?.source === 'worker_signed' && inv.pmKind === 'apt' && o?.candidate === V && o.security === true && rows.find((x) => x.name === 'nginx')?.held === true,
      'the inventory is the worker\'s signed scan: openssl and libssl3 to 3.0.15 (security), nginx held', JSON.stringify(rows.map((x) => [x.name, x.candidate, x.held])));
    const t1 = await txn(id);
    check(t1?.status === 'succeeded', 'the transaction reads succeeded', JSON.stringify(t1?.status));
  }

  section('Approvals for openssl and libssl3 (0.258): requested by the owner, approved by someone else');
  {
    const items = ['libssl3', 'openssl'].map((name) => ({ endpointId: A.id, name, arch: 'amd64', version: V }));
    const r1 = await req('POST', '/linux-updates/decisions', { s: S.owen, business: acme.id, body: { action: 'request', items, reason: 'monthly patching' } });
    const r2 = await req('POST', '/linux-updates/decisions', { s: S.ola, business: acme.id, body: { action: 'approve', items, reason: 'reviewed' } });
    check(r1.status === 200 && r2.status === 200 && r2.body?.data?.results?.every((x) => x.ok), 'requested and approved at exactly 3.0.15-1~deb12u1', `${msg(r1)} / ${msg(r2)}`);
  }

  let P;
  section('Preview updates (all eligible): the exact transaction, simulated by the worker');
  {
    const v = await view();
    const el = v.body?.data?.eligible;
    check(el?.count === 2 && el.packages.map((x) => x.name).sort().join(',') === 'libssl3,openssl', 'eligible: the two approved updates, not held nginx', JSON.stringify(el));
    const r = await req('POST', `/endpoints/${A.id}/linux-packages/preview`, { s: S.owenF, business: acme.id, body: { reason: 'preview the security updates', downloadOnly: false, select: 'all_eligible' } });
    P = asked(r);
    check(!!P, 'requested', msg(r));
    const job = await jobRow(await jobOf(P));
    check(job?.actionId === 'linux.packages.scan' && job.params?.mode === 'preview' && job.params.downloadOnly === false && job.risk === 'low'
      && job.params.packages.map((x) => `${x.name}=${x.version}`).sort().join(',') === `libssl3=${V},openssl=${V}`, 'a low-risk scan plan in preview mode naming exactly the approved versions', JSON.stringify(job?.params));
    const bad = await req('POST', `/endpoints/${A.id}/linux-packages/preview`, { s: S.owenF, business: acme.id, body: { reason: 'preview a held one', downloadOnly: false, select: { packages: [{ name: 'nginx', arch: 'amd64', version: '1.22.1-9+deb12u1' }] } } });
    check(bad.status === 409 || bad.status === 400, 'a package that is not eligible (held on the device) is refused', msg(bad));
    await approve(job.id, pk.olivia);
    const out = await workerPoll(A, 'debian12/worker');
    const ran = out.ran?.[0];
    check(ran?.outcome === 'succeeded' && ran.linuxPackages?.kind === 'preview' && /^[0-9a-f]{64}$/.test(ran.linuxPackages.manifestSha256 ?? '') && changedPackages(out).length === 0,
      'the worker simulated it and returned a manifest; nothing changed', JSON.stringify(out).slice(0, 600));
    const t = await txn(P);
    const row = await prisma.linuxPackageTxn.findUnique({ where: { id: P } });
    check(t?.status === 'succeeded' && row?.manifestSha256 === ran.linuxPackages.manifestSha256 && row.manifest?.ops?.length === 2 && row.manifest.removals.length === 0,
      'the server checked and stored the exact manifest', JSON.stringify({ s: t?.status, h: row?.manifestSha256 }));
    check(t?.preview?.ops?.length === 2 && t.preview.ops.every((o) => o.approved === true) && t.preview.dependencies === 0 && t.preview.kernel === false && t.preview.downloadBytes === 2027412 + 1186980 && t.preview.repos?.length >= 1,
      'the console reads its operations, approvals, dependencies, repositories, size and kernel flag', JSON.stringify(t?.preview).slice(0, 500));
  }

  let I;
  section('Install: from the preview, two approvers, the manifest, the package database');
  {
    const g = await req('POST', `/linux-packages/transactions/${P}/install`, { s: S.bobF, business: globex.id, body: { reason: 'cross-customer', bandwidthKBps: null } });
    check(g.status === 404 || g.status === 403, 'another customer\'s owner cannot install this device\'s preview', msg(g));
    // Integration (0.261 on 0.259, pm.linux-install-ring-wiring): a paused Linux deployment naming this
    // computer holds its install, in the request and in the control; cancelled, it holds nothing.
    {
      const d = await req('POST', '/linux-updates/deployments', { s: S.owen, business: acme.id, body: {
        businessId: acme.id, name: 'Ring hold check', soakHours: 0, failureThreshold: 0, siteConcurrency: 1, requireHealthCheck: false,
        rings: [{ kind: 'canary', name: null, endpointIds: [A.id] }], redundancyGroups: [],
      } });
      check(d.status === 201 && !!d.body?.data?.id, 'a Linux deployment naming this computer is created', msg(d));
      const dep = d.body?.data?.id;
      const pz = await req('POST', `/linux-updates/deployments/${dep}/pause`, { s: S.owen, business: acme.id, body: { reason: 'ring hold check' } });
      check(pz.status === 200, 'and paused', msg(pz));
      const held = await req('POST', `/linux-packages/transactions/${P}/install`, { s: S.owenF, business: acme.id, body: { reason: 'install while paused', bandwidthKBps: null } });
      check(held.status === 409 && code(held) === 'RING_HOLDS_INSTALL' && /paused/.test(JSON.stringify(held.body)), 'the install is refused while its deployment is paused (RING_HOLDS_INSTALL), and no plan is made', msg(held));
      const v = await view();
      check(v.body?.data?.controls?.install?.available === false && /paused/.test(v.body.data.controls.install.why ?? ''), 'the Install control says why in words: the deployment is paused', JSON.stringify(v.body?.data?.controls?.install));
      const cx = await req('POST', `/linux-updates/deployments/${dep}/cancel`, { s: S.owen, business: acme.id, body: { reason: 'ring hold check done' } });
      check(cx.status === 200 && cx.body?.data?.status === 'CANCELED', 'cancelled, the deployment holds nothing', msg(cx));
    }
    const r = await req('POST', `/linux-packages/transactions/${P}/install`, { s: S.owenF, business: acme.id, body: { reason: 'install the security updates', bandwidthKBps: 500 } });
    I = asked(r);
    check(!!I, 'requested', msg(r));
    const job = await jobRow(await jobOf(I));
    const preview = await prisma.linuxPackageTxn.findUnique({ where: { id: P } });
    check(job?.actionId === 'linux.packages.install' && job.risk === 'high' && job.approvalsRequired === 2 && job.params?.bandwidthKBps === 500
      && job.params.manifest?.manifestSha256 === preview.manifestSha256 && JSON.stringify(job.params.manifest) === JSON.stringify(preview.manifest),
      'a high-risk install plan (two approvers) carrying the previewed manifest and its hash, exactly', JSON.stringify({ r: job?.risk, n: job?.approvalsRequired, bw: job?.params?.bandwidthKBps }));
    const dup = await req('POST', `/linux-packages/transactions/${P}/install`, { s: S.owenF, business: acme.id, body: { reason: 'again', bandwidthKBps: null } });
    check(dup.status === 409 && ['DUPLICATE_TRANSACTION', 'ACTION_PENDING'].includes(code(dup)), 'a second install of the same manifest while the first is pending: refused', msg(dup));
    const one = await approve(job.id, pk.olivia);
    const mid = await prisma.actionJob.findUnique({ where: { id: job.id } });
    check(one.status === 200 && mid.status === 'AWAITING_APPROVAL', 'one approval is not enough', JSON.stringify(mid?.status));
    await approve(job.id, pk.percy);
    const out = await workerPoll(A, 'debian12/worker');
    const ran = out.ran?.[0];
    const lp = ran?.linuxPackages;
    check(ran?.outcome === 'succeeded' && lp?.kind === 'install' && lp.verified === true && lp.verifiedBy === 'package-db' && lp.manifestSha256 === preview.manifestSha256,
      'installed and verified from the package database, naming the approved hash', JSON.stringify(out).slice(0, 700));
    const ch = changedPackages(out);
    check(ch.length === 1 && ch[0].startsWith('/usr/bin/apt-get -o Acquire::http::Dl-Limit=500 -o Acquire::https::Dl-Limit=500 -y -q --no-remove -o Dpkg::Options::=--force-confold install --only-upgrade libssl3:amd64=3.0.15-1~deb12u1 openssl:amd64=3.0.15-1~deb12u1'),
      'exactly one package-changing command: the library\'s argv, pinned, with the bandwidth limit', JSON.stringify(ch));
    check(lp?.before?.find((x) => x.name === 'openssl')?.version === '3.0.14-1~deb12u2' && lp.after.find((x) => x.name === 'openssl')?.version === V && lp.scan?.posted === true,
      'before and after from the package database, and a fresh signed scan posted', JSON.stringify({ b: lp?.before, a: lp?.after }));
    // 0.300 (pm.linux-txn-result-signature): the worker's signed statement carries the digest of exactly this
    // linuxPackages, and the portal verified it under the pinned key (the real worker code, the real portal).
    const audit = await prisma.activityLog.findFirst({ where: { action: 'LINUX_PACKAGES_RESULT', metadata: { path: ['jobId'], equals: job.id } }, orderBy: { createdAt: 'desc' } });
    check(audit?.metadata?.packagesSignature === 'verified' && audit.metadata.status === 'succeeded', '0.300: the package-level result is verified under the device\'s signature', JSON.stringify(audit?.metadata ?? null));
    const t = await txn(I);
    check(t?.status === 'succeeded' && t.result?.verified === true, 'the transaction reads succeeded, verified', JSON.stringify(t?.status));
    const h = await req('GET', `/endpoints/${A.id}/linux-packages/history?name=openssl&arch=amd64`, { s: S.owen, business: acme.id });
    const items = h.body?.data?.items ?? h.body?.data ?? [];
    check(h.status === 200 && Array.isArray(items) && items.some((x) => x.outcome === 'installed' && x.to === V && x.installedAfter === V), 'the history per package records it installed', msg(h));
  }

  section('Verify installation: a scan that reads the package database');
  {
    const r = await req('POST', `/linux-packages/transactions/${I}/verify`, { s: S.owenF, business: acme.id, body: { reason: 'verify the install' } });
    const id = asked(r);
    const job = await jobRow(await jobOf(id));
    check(job?.params?.mode === 'verify' && job.params.packages.length === 2 && job.risk === 'low', 'a low-risk scan plan in verify mode for the install\'s versions', JSON.stringify(job?.params));
    await approve(job.id, pk.olivia);
    const out = await workerPoll(A, 'debian12/worker/installed');
    const ran = out.ran?.[0];
    check(ran?.outcome === 'succeeded' && ran.linuxPackages?.verified === true && ran.linuxPackages.packages.every((x) => x.ok === true) && changedPackages(out).length === 0, 'verified: both packages at 3.0.15-1~deb12u1', JSON.stringify(ran?.linuxPackages?.packages));
    const t = await txn(id);
    check(t?.status === 'succeeded', 'the verification reads succeeded', JSON.stringify(t?.status));
  }

  let I2;
  section('transaction_changed: the transaction moved after approval; nothing runs; Retry safely is a new preview');
  {
    const r = await req('POST', `/endpoints/${A.id}/linux-packages/preview`, { s: S.owenF, business: acme.id, body: { reason: 'preview again', downloadOnly: false, select: 'all_eligible' } });
    const P2 = asked(r);
    await approve(await jobOf(P2), pk.olivia);
    await workerPoll(A, 'debian12/worker');
    const ri = await req('POST', `/linux-packages/transactions/${P2}/install`, { s: S.owenF, business: acme.id, body: { reason: 'install again', bandwidthKBps: null } });
    I2 = asked(ri);
    const jid = await jobOf(I2);
    await approve(jid, pk.olivia); await approve(jid, pk.percy);
    const out = await workerPoll(A, 'debian12/worker/changed');
    const ran = out.ran?.[0];
    check(ran?.outcome === 'refused' && ran.reason === 'transaction_changed' && ran.linuxPackages?.changes?.some((c) => /libssl3/.test(c)), 'refused transaction_changed, saying what moved', JSON.stringify(ran).slice(0, 600));
    check(changedPackages(out).length === 0, 'and no package-changing command ran', JSON.stringify(changedPackages(out)));
    const t = await txn(I2);
    check(t?.status === 'refused' && t.offers?.retry?.ok === true && t.offers?.install?.ok !== true && (t.result?.changes ?? []).length > 0, 'the console reads refused, with the changes, and offers Retry safely', JSON.stringify({ s: t?.status, o: t?.offers }));
    const rr = await req('POST', `/linux-packages/transactions/${I2}/retry`, { s: S.owenF, business: acme.id, body: { reason: 'retry after the change' } });
    const R = asked(rr);
    const rjob = R ? await jobRow(await jobOf(R)) : null;
    const rrow = R ? await prisma.linuxPackageTxn.findUnique({ where: { id: R } }) : null;
    check(!!R && rrow?.kind === 'preview' && rrow.previewOfId === I2 && rjob?.params?.mode === 'preview', 'Retry safely makes a new preview of the same packages (a new approval follows)', msg(rr));
    const rr2 = await req('POST', `/linux-packages/transactions/${I}/retry`, { s: S.owenF, business: acme.id, body: { reason: 'retry a success' } });
    check(rr2.status === 409 || rr2.status === 400, 'Retry safely is refused after a success', msg(rr2));

    section('An approval revoked after the preview: the install is refused (NOT_APPROVED)');
    await approve(rjob.id, pk.olivia);
    await workerPoll(A, 'debian12/worker');
    const ap = await prisma.linuxPackageApproval.findFirst({ where: { endpointId: A.id, name: 'openssl', status: 'approved' } });
    const rv = await req('POST', '/linux-updates/revoke', { s: S.ola, business: acme.id, body: { ids: [ap.id], reason: 'not this month' } });
    const ni = await req('POST', `/linux-packages/transactions/${R}/install`, { s: S.owenF, business: acme.id, body: { reason: 'install without approval', bandwidthKBps: null } });
    check(rv.status === 200 && ni.status === 409 && code(ni) === 'NOT_APPROVED' && /openssl/.test(JSON.stringify(ni.body)), 'refused, naming openssl', msg(ni));
  }

  // 0.315 (pm.linux-new-package-install; changed in 0.315.0 at the owner's decision of 2026-12-28).
  section('Install or remove a chosen package (0.315, §324): one package at its exact edition, two approvers, never direct, the simulation exactly the plan');
  {
    const v0 = await view();
    check(v0.body?.data?.controls?.software?.available === true, 'the card offers Install or remove a package', JSON.stringify(v0.body?.data?.controls?.software));
    const sw = (body, s = S.owenF, business = acme.id) => req('POST', `/endpoints/${A.id}/linux-packages/software`, { s, business, body: { reason: 'LW software', ...body } });
    let r = await sw({ operation: 'install', name: 'htop;id', edition: '3.2.2-2' });
    check(r.status === 400, 'a name outside the token rules is refused before any plan', msg(r));
    r = await sw({ operation: 'install', name: 'htop', edition: '-y' });
    check(r.status === 400, 'an edition outside the token rules is refused', msg(r));
    for (const name of ['linux-image-amd64', 'rustdesk', 'rem0te-linux-worker', 'dpkg', 'systemd']) {
      r = await sw({ operation: 'uninstall', name, edition: '1.0' });
      check(r.status === 400, `${name}: protected, refused on the portal`, msg(r));
    }
    r = await sw({ operation: 'install', name: 'htop', edition: '3.2.2-2', extra: 'x' });
    check(r.status === 400, 'an extra field is refused', msg(r));
    r = await sw({ operation: 'install', name: 'htop', edition: '3.2.2-2' }, S.bobF, globex.id);
    check(r.status === 404 || r.status === 403, 'another customer\'s owner cannot ask for it', msg(r));
    r = await sw({ operation: 'install', name: 'htop', edition: '3.2.2-2' });
    const jid = r.body?.data?.jobId;
    const job = await jobRow(jid);
    check(r.status === 201 && job?.actionId === 'linux.software.install' && job.risk === 'high' && job.approvalsRequired === 2 && JSON.stringify(job.params) === JSON.stringify({ name: 'htop', edition: '3.2.2-2' }) && job.plan?.artifact?.target === 'linux/amd64/rem0te-linux-worker',
      'a linux.software.install plan: high risk, two approvers, exactly the name and edition, naming the worker build', msg(r));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'LINUX_SOFTWARE_REQUESTED', resourceId: jid } });
    check(audit?.metadata?.name === 'htop' && audit.metadata.edition === '3.2.2-2' && audit.metadata.operation === 'install', 'audited LINUX_SOFTWARE_REQUESTED with the package and edition', JSON.stringify(audit?.metadata ?? null));
    await approve(jid, pk.olivia);
    check((await prisma.actionJob.findUnique({ where: { id: jid } })).status === 'AWAITING_APPROVAL', 'one approval is not enough');
    await approve(jid, pk.percy);
    let out = await workerPoll(A, 'debian12/worker/software');
    let ran = out.ran?.find((x) => x.jobId === jid);
    check(ran?.outcome === 'succeeded' && ran.linuxPackages?.kind === 'software_install' && ran.linuxPackages.verified === true && ran.linuxPackages.after?.[0]?.version === '3.2.2-2' && ran.linuxPackages.changes?.includes('install libnl-3-200 3.7.0-0.2+b1') && !!ran.signed,
      'the worker installed htop 3.2.2-2 and its new dependency, verified from the package database, signed', JSON.stringify(ran).slice(0, 600));
    check(JSON.stringify(changedPackages(out)) === JSON.stringify(['/usr/bin/apt-get -y -q --no-remove install htop=3.2.2-2']), 'exactly one package-changing command, the library\'s fixed argv pinned to the edition', JSON.stringify(changedPackages(out)));
    const t = await prisma.actionTarget.findFirst({ where: { jobId: jid } });
    check(t?.status === 'SUCCEEDED' && t.result?.linuxPackages?.kind === 'software_install', 'recorded SUCCEEDED on the job, with its package facts', JSON.stringify(t?.status));
    // Refusals the worker makes from its own simulation: nothing runs.
    r = await sw({ operation: 'install', name: 'curl', edition: '7.88.1-10+deb12u8' });
    const j2 = r.body?.data?.jobId;
    await approve(j2, pk.olivia); await approve(j2, pk.percy);
    out = await workerPoll(A, 'debian12/worker/software');
    ran = out.ran?.find((x) => x.jobId === j2);
    check(ran?.outcome === 'refused' && ran.reason === 'simulation_unexpected_op' && changedPackages(out).length === 0, 'an install that would upgrade an installed package (libssl3) is refused and nothing runs', JSON.stringify(ran).slice(0, 400));
    r = await sw({ operation: 'uninstall', name: 'libssl3', edition: '3.0.14-1~deb12u2' });
    const j3 = r.body?.data?.jobId;
    await approve(j3, pk.olivia); await approve(j3, pk.percy);
    out = await workerPoll(A, 'debian12/worker/software');
    ran = out.ran?.find((x) => x.jobId === j3);
    check(ran?.outcome === 'refused' && ran.reason === 'change_too_wide' && /openssl/.test(ran.detail) && changedPackages(out).length === 0, 'removing a package another depends on is refused, naming it; nothing runs', JSON.stringify(ran).slice(0, 400));
    r = await sw({ operation: 'uninstall', name: 'tzdata', edition: '2024a-0+deb12u1' });
    const j4 = r.body?.data?.jobId;
    await approve(j4, pk.olivia); await approve(j4, pk.percy);
    out = await workerPoll(A, 'debian12/worker/software');
    ran = out.ran?.find((x) => x.jobId === j4);
    check(ran?.outcome === 'refused' && ran.reason === 'package_needed_by_system' && changedPackages(out).length === 0, 'removing a package dpkg calls required is refused; nothing runs', JSON.stringify(ran).slice(0, 400));
    r = await sw({ operation: 'uninstall', name: 'docker-ce-cli', edition: '5:26.1.3-1~debian.12~bookworm' });
    const j5 = r.body?.data?.jobId;
    check((await jobRow(j5))?.actionId === 'linux.software.uninstall', 'a removal is a linux.software.uninstall plan', msg(r));
    await approve(j5, pk.olivia); await approve(j5, pk.percy);
    out = await workerPoll(A, 'debian12/worker/software/remove');
    ran = out.ran?.find((x) => x.jobId === j5);
    check(ran?.outcome === 'succeeded' && ran.linuxPackages?.kind === 'software_uninstall' && ran.linuxPackages.verified === true && ran.linuxPackages.after?.[0]?.version === null
      && JSON.stringify(changedPackages(out)) === JSON.stringify(['/usr/bin/apt-get -y -q remove docker-ce-cli']), 'the worker removed exactly docker-ce-cli and the package database shows it gone', JSON.stringify(ran).slice(0, 500));
  }

  // 0.304 (pm.linux-schedule-signer-window): the schedule signed into a document the approval signer holds.
  section('A signed maintenance schedule (0.304): approved on the signer by two people; a scheduled plan is admitted only inside its window');
  {
    const h = new Date().getUTCHours();
    const hh = (x) => `${String(((x % 24) + 24) % 24).padStart(2, '0')}:00`;
    const openNow = { kind: 'daily', start: hh(h - 1), end: hh(h + 3) };
    const sched = (over = {}) => ({ schema: 'rem0te-linux-maintenance/1', timezone: 'UTC', scan: openNow, download: null, install: null, reboot: null, excludedWeekdays: [], deadlineDays: null, retry: { maxAttempts: 0, backoffMinutes: 5 }, jitterMinutes: 0, maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: null, ...over });
    const lsPost = (id, p, body) => sj(`${ORIGIN}/approve/linux-schedule/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
    const lsApprove = async (id, who) => { const c = await lsPost(id, '/challenge', { decision: 'approve', role: 'approver' }); return c.status !== 200 ? c : lsPost(id, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) }); };
    const signerRec = (id) => sj(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/linux-schedules/${id}`);
    const pol = async (business, id, s = S.owen) => (await req('GET', `/linux-maintenance/policies?businessId=${business}`, { s, business })).body?.data?.policies?.find((x) => x.id === id);
    let r = await req('POST', '/linux-maintenance/policies', { s: S.owen, business: acme.id, body: { businessId: acme.id, name: 'Scan nightly', schedule: sched() } });
    const pid = r.body?.data?.id;
    check(!!pid && (await pol(acme.id, pid))?.signer?.state === 'unsigned', 'a new schedule is not signed: the portal\'s hold only, and the list says so', msg(r));
    r = await req('POST', `/linux-maintenance/policies/${pid}/sign`, { s: S.bob, business: globex.id });
    check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot send it', msg(r));
    r = await req('POST', `/linux-maintenance/policies/${pid}/sign`, { s: S.owen, business: acme.id });
    const sid = r.body?.data?.scheduleId;
    check(r.status === 200 && r.body.data.status === 'AWAITING_APPROVAL' && /\/approve\/linux-schedule\//.test(r.body.data.approvalUrl ?? ''), 'sent: it awaits two approvers on the approval signer', msg(r));
    check((await pol(acme.id, pid))?.signer?.state === 'awaiting', 'the list says it awaits approval, with the signer\'s link');
    const a1 = await lsApprove(sid, pk.olivia), a2 = await lsApprove(sid, pk.percy);
    check(a1.body?.status === 'AWAITING_APPROVAL' && a2.body?.status === 'ACTIVE', 'two approvals on the signer\'s own page make it active', JSON.stringify([a1.body?.status, a2.body?.status, a2.body?.error]));
    check((await pol(acme.id, pid))?.signer?.state === 'signed', 'the list says the window is signed');
    const W = computer('lp-acme-web02');
    r = await claim({ token: await mint(S.owenF, acme.id), managementId: W.managementId, hostname: W.name, platform: 'linux', agentSecret: W.secret });
    W.id = r.body?.data?.endpoint?.id;
    await poll(W);
    r = await req('POST', '/linux-maintenance/assignments', { s: S.owen, business: acme.id, body: { businessId: acme.id, targetKind: 'endpoint', targetId: W.id, mode: 'assign', policyId: pid, priority: null } });
    check(r.status === 200 || r.status === 201, 'the schedule is assigned to a second Acme computer', msg(r));
    const run = await until(async () => prisma.linuxMaintenanceRun.findFirst({ where: { endpointId: W.id, phase: 'scan', jobId: { not: null } } }), 40_000);
    const job = run ? await prisma.actionJob.findUnique({ where: { id: run.jobId } }) : null;
    const rec = await signerRec(sid);
    check(!!job && job.actionId === 'linux.packages.scan' && /inside its signed window/.test(job.reason) && job.status === 'AWAITING_APPROVAL' && rec.body?.plans >= 1,
      'the sweep\'s scan plan is asked for under the signed schedule: the signer admitted it inside the window, and it still awaits its approver', JSON.stringify({ run: run && { s: run.status, c: run.code, m: run.message }, reason: job?.reason, status: job?.status, plans: rec.body?.plans }));
    const page = await (await fetch(`${ORIGIN}/approve/${job?.id}`)).text();
    check(/Inside the signed Linux maintenance schedule/.test(page), 'the plan\'s approval page, served by the signer, names the signed window');
    const cur = await pol(acme.id, pid);
    r = await req('PUT', `/linux-maintenance/policies/${pid}`, { s: S.owen, business: acme.id, body: { name: 'Scan nightly', schedule: sched({ excludedWeekdays: ['sun'] }), revision: cur.revision } });
    const sid2 = r.body?.data?.signer?.scheduleId;
    check(r.status === 200 && r.body.data.signer?.status === 'AWAITING_APPROVAL' && sid2 && sid2 !== sid, 'a change proposes the new revision for approval', msg(r));
    check((await signerRec(sid)).body?.status === 'REVOKED', 'and revokes the signed one: nothing edited is covered by an older approval');
    check((await pol(acme.id, pid))?.signer?.state === 'awaiting', 'until it is approved, the list says it awaits approval');

    // Globex: a schedule never sent is the portal's hold, and its plans say so.
    const G = computer('lp-globex-web01');
    r = await claim({ token: await mint(S.bobF, globex.id), managementId: G.managementId, hostname: G.name, platform: 'linux', agentSecret: G.secret });
    G.id = r.body?.data?.endpoint?.id;
    await poll(G);
    r = await req('POST', '/linux-maintenance/policies', { s: S.bob, business: globex.id, body: { businessId: globex.id, name: 'Globex scan', schedule: sched() } });
    const gp = r.body?.data?.id;
    await req('POST', '/linux-maintenance/assignments', { s: S.bob, business: globex.id, body: { businessId: globex.id, targetKind: 'endpoint', targetId: G.id, mode: 'assign', policyId: gp, priority: null } });
    const grun = await until(async () => prisma.linuxMaintenanceRun.findFirst({ where: { endpointId: G.id, phase: 'scan', jobId: { not: null } } }), 40_000);
    const gjob = grun ? await prisma.actionJob.findUnique({ where: { id: grun.jobId } }) : null;
    check(!!gjob && /window held by the portal only, not signed/.test(gjob.reason) && /held by the portal only/.test(grun.message ?? ''), 'an unsigned schedule\'s plan is labelled: the window is the portal\'s hold only', JSON.stringify({ reason: gjob?.reason, m: grun?.message }));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: created.businesses } } });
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
