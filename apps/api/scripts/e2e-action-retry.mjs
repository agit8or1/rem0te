#!/usr/bin/env node
/**
 * End-to-end proof of bounded retry (0.116, roadmap 2.2, §110): a request
 * that allows retries, approved once with passkeys, is retried by the
 * portal's sweep after a passing failure and signed by the approval signer
 * with the original approvals — at most twice per computer, and never after
 * a failure that is not passing.
 *
 * Self-contained, like e2e-maintenance-actions.mjs: a signed update
 * repository from the offline release tool, the approval signer as its own
 * process, the compiled API on its own port (4111) with ACTION_RETRY_SWEEP on
 * every 2 seconds, a scratch database, synthetic passkeys through the
 * signer's real WebAuthn verification, and rem0te-action-sim — the agent's
 * real verifier and executor against a simulated Windows.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-action-retry.mjs
 *
 * FIXTURE-TESTED: the RustDesk session count and the service manager are
 * simulated; no retry has run on a real Windows computer.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';
import { seedBuiltInPresets } from './lib/presets.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'integration/crypto.js'));
const { canonicalJson } = C;

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.RETRY_API_PORT ?? 4111);
const SIGNER_PUBLIC = Number(process.env.RETRY_SIGNER_PUBLIC_PORT ?? 4112);
const SIGNER_INTERNAL = Number(process.env.RETRY_SIGNER_INTERNAL_PORT ?? 4113);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ROOT = `http://127.0.0.1:${PORT}`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'retry-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');

// ── The release machine ─────────────────────────────────────────────────────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-retry-'));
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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.116 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
writeFileSync(path.join(files, 'approval-keys.json'), kg.stdout);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`);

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
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo, MONITOR_SWEEP: 'off',
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${SIGNER_INTERNAL}`,
  // The retry sweep, on and fast, for this API only (run-e2e.sh exports it off).
  ACTION_RETRY_SWEEP: 'on', ACTION_RETRY_SWEEP_SECONDS: '2', ACTION_RETRY_DELAY_SECONDS: '1',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
async function waitUp(url, name) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`${name} did not come up:\n${kids[name]?.log.slice(-3000)}`);
}

// ── HTTP helpers ────────────────────────────────────────────────────────────
async function req(method, p, { s, body, business } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 300)}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const signerPost = (id, p, body) => sj(`${ORIGIN}/approve/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approve(jobId, who, { decision = 'approve', role = 'approver' } = {}) {
  const c = await signerPost(jobId, '/challenge', { decision, role });
  if (c.status !== 200) return c;
  return signerPost(jobId, '/decide', { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
const heartbeat = (ep, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', updateChannel: 'signed', agentActions: ep.actions, agentSha256: AGENT_SHA, ...extra },
});
function resultsOf(ep) {
  const d = path.join(ep.state, 'actions', 'results');
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).map((f) => JSON.parse(readFileSync(path.join(d, f), 'utf8')));
}
function clearAcked(ep, acks) { for (const a of acks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true }); }
let keysFile;
function runAgent(ep, jobId, envelope, { service, sessions, eventsDir, rustdeskLogs, pause, stopFails } = {}) {
  const envFile = path.join(work, `env-${jobId}-${randomBytes(3).toString('hex')}.json`);
  writeFileSync(envFile, JSON.stringify(envelope));
  const args = ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', String(ep.productType), '-self-sha', AGENT_SHA];
  if (service) args.push('-service', service);
  if (sessions !== undefined) args.push(`-sessions=${sessions}`);
  if (stopFails) args.push('-stop-fails');
  if (eventsDir) args.push('-events-dir', eventsDir);
  if (rustdeskLogs) args.push('-rustdesk-logs', rustdeskLogs);
  if (pause) args.push('-pause', pause);
  // 0.36: the agent fetches the signer's revocation statement from the portal's relay before each job.
  args.push('-portal', `127.0.0.1:${PORT}`);
  return JSON.parse(execFileSync(SIM, args, { encoding: 'utf8' }).trim());
}
const simService = (ep, v) => writeFileSync(path.join(ep.state, 'sim-service'), v);
const simServiceNow = (ep) => readFileSync(path.join(ep.state, 'sim-service'), 'utf8');
const simRestart = (ep) => (existsSync(path.join(ep.state, 'sim-restart')) ? readFileSync(path.join(ep.state, 'sim-restart'), 'utf8') : null);


const created = { businesses: [], users: [] };
const ALL6 = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1'];

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');

  section('Fixtures (synthetic): Acme with FRONTDESK and RECEPTION, an L3 technician and two approvers');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RT Acme ${sfx}` } });
  created.businesses.push(acme.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rt-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RT', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const sam = await mkUser('sam-l3');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await seedBuiltInPresets(prisma); // §248: the API seeds the built-in presets at start-up; run alone, none has yet
  const l3 = await prisma.technicianPreset.findUnique({ where: { key: 'l3-senior' } });
  if (!l3) throw new Error('built-in presets missing: boot the API once against this database (run-e2e.sh does)');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: sam.id, presetId: l3.id, capabilities: [] } });
  const mkEp = async (hostname) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: hostname, hostname, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const state = path.join(work, `agent-${hostname}`); mkdirSync(state);
    return { id: e.id, rid, secret, state, productType: 1, hostname, actions: ALL6, channel: 'signed' };
  };
  const fd = await mkEp('FRONTDESK');
  const rc = await mkEp('RECEPTION');
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'RT olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'RT quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [k, u] of Object.entries({ sam, olivia, quinn })) S[k] = await login(u.email);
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
    const buf = Buffer.from(await (await fetch(`${API}/public/updates/targets/approval/${t.hashes.sha256}.keys.json`)).arrayBuffer());
    keysFile = path.join(work, 'keys.json'); writeFileSync(keysFile, buf);
  }
  for (const ep of [fd, rc]) await heartbeat(ep);
  check(true, 'one customer, two devices, three people; approvers on the signer\'s roster');

  const restart = (service, over = {}) => ({ actionId: 'windows.service.restart', version: 1, params: { service }, reason: 'Ticket 21: remote support tool stuck', ...over });
  const ask = (ep, body) => req('POST', `/endpoints/${ep.id}/actions`, { s: { ...S.sam, ip: ip() }, business: acme.id, body });
  async function approved(ep, body) {
    const r = await ask(ep, body);
    if (r.status !== 201) return { r, job: null };
    const job = r.body.data;
    await approve(job.id, pk.olivia); await approve(job.id, pk.quinn);
    const after = await req('GET', `/actions/${job.id}`, { s: S.sam, business: acme.id });
    return { r, job, view: after.body?.data };
  }
  const deliver = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId)?.envelope;
  const report = async (ep) => { const h = await heartbeat(ep, { actionResults: resultsOf(ep) }); clearAcked(ep, h.body?.data?.actionAcks); return h; };
  const target = (jobId) => prisma.actionTarget.findFirst({ where: { jobId } });
  async function until(f, ms = 30_000) { const end = Date.now() + ms; for (;;) { const v = await f(); if (v || Date.now() > end) return v; await sleep(500); } }
  // The sweep wants the device reporting: keep its heartbeat fresh while we wait.
  const waitRetry = (ep, jobId) => until(async () => { await heartbeat(ep); const t = await target(jobId); return t?.retryState && t.retryState !== 'claimed' ? t : null; });

  section('The offer: only for an action safe to repeat, only with a signer that can hold it');
  {
    const cat = await req('GET', `/actions/catalog?endpointId=${fd.id}`, { s: S.sam, business: acme.id });
    check(cat.body?.data?.retries === true, 'the catalog says the signer answering supports retries', JSON.stringify(cat.body?.data?.retries));
    let r = await ask(fd, { actionId: 'windows.reboot.schedule', version: 1, params: { delayMinutes: 30 }, reason: 'Ticket 22: updates', windowHours: 1, retry: true });
    check(r.status === 400 && code(r) === 'RETRY_NOT_SAFE', 'a scheduled restart with retries → 400 RETRY_NOT_SAFE (not safe to repeat)', msg(r));
    r = await ask(fd, restart('Spooler', { retry: 'yes' }));
    check(r.status === 400, 'retry must be a boolean', msg(r));
    check((await prisma.actionJob.count({ where: { customerId: acme.id } })) === 0, 'nothing was requested by either refusal');
  }

  section('A RustDesk restart waits for an open session; the retry is signed with the same approvals');
  let root;
  {
    const x = await approved(fd, restart('RustDesk', { retry: true }));
    root = x.job;
    check(x.r.status === 201 && JSON.stringify(x.job.retry) === '{"max":2,"withinHours":24}', 'the request allows two retries within 24 hours', msg(x.r));
    const page = await (await fetch(x.job.approvalUrl)).text();
    check(/data-retry="2"/.test(page) && /without asking you again/.test(page), 'the approval page told the approvers what they allowed');
    check(x.view?.status === 'APPROVED' && x.view.approvers?.length === 2, 'two passkey approvals sign it', JSON.stringify(x.view?.status));
    const env = await deliver(fd, x.job.id);
    simService(fd, 'running');
    const res = runAgent(fd, x.job.id, env, { sessions: 1 });
    check(res.outcome === 'not_executed' && res.reason === 'remote_session_open', 'a technician is connected: not executed', JSON.stringify(res));
    await report(fd);
    const t = await waitRetry(fd, x.job.id);
    check(t?.retryState === 'requested' && !!t.retryJobId && /attempt 1 of 2 after remote_session_open/.test(t.retryNote ?? ''), 'the sweep asks for retry 1 after the wait', JSON.stringify(t));
    const r1 = t?.retryJobId ? await prisma.actionJob.findUnique({ where: { id: t.retryJobId } }) : null;
    check(r1?.retryOfId === x.job.id && r1.retryAttempt === 1 && r1.retryMax === null && ['APPROVED', 'DISPATCHED'].includes(r1.status) && !!r1.envelope, 'retry 1 is a new job, pointing at the original, already approved — nobody was asked again', JSON.stringify(r1 && { s: r1.status, of: r1.retryOfId, a: r1.retryAttempt }));
    const plan1 = r1?.envelope ? JSON.parse(Buffer.from(r1.envelope.plan, 'base64').toString('utf8')) : null;
    check(plan1?.params?.service === 'RustDesk' && plan1.reason === x.job.reason && plan1.approvers?.length === 2 && plan1.requestedBy.userId === sam.id, 'it is the same action, parameters, reason and requester, carrying both original approvers');
    const v1 = (await req('GET', `/actions/${r1.id}`, { s: S.sam, business: acme.id })).body?.data;
    check(JSON.stringify(v1?.retryOf) === JSON.stringify({ jobId: x.job.id, attempt: 1 }), 'the job view says which request it retries');
    const audit = await prisma.activityLog.findMany({ where: { resourceId: x.job.id, action: 'ACTION_RETRY_REQUESTED' } });
    check(audit.length === 1 && audit[0].metadata?.retryJobId === r1.id && audit[0].metadata.attempt === 1, 'ACTION_RETRY_REQUESTED is audited on the original job');

    // Retry 1 meets an open session too; retry 2 runs.
    const res1 = runAgent(fd, r1.id, await deliver(fd, r1.id), { sessions: 1 });
    check(res1.outcome === 'not_executed' && res1.reason === 'remote_session_open', 'retry 1: still connected, not executed', JSON.stringify(res1));
    await report(fd);
    const t1 = await waitRetry(fd, r1.id);
    const r2 = t1?.retryJobId ? await prisma.actionJob.findUnique({ where: { id: t1.retryJobId } }) : null;
    check(t1?.retryState === 'requested' && r2?.retryOfId === x.job.id && r2.retryAttempt === 2 && ['APPROVED', 'DISPATCHED'].includes(r2.status), 'retry 2 points at the original (never at retry 1)', JSON.stringify(t1));
    const res2 = runAgent(fd, r2.id, await deliver(fd, r2.id), { sessions: 0 });
    check(res2.outcome === 'succeeded', 'retry 2: nobody connected, RustDesk restarted', JSON.stringify(res2));
    await report(fd);
    const done = await prisma.actionJob.findUnique({ where: { id: r2.id } });
    check(done.status === 'SUCCEEDED', 'recorded SUCCEEDED', done.status);
    await sleep(5000);
    check((await target(r2.id))?.retryState === null && (await prisma.actionJob.count({ where: { retryOfId: x.job.id } })) === 2, 'a success is never retried');
  }

  section('The signer holds a retry to what was approved');
  {
    const rootRow = await prisma.actionJob.findUnique({ where: { id: root.id } });
    const base = rootRow.plan;
    const now = Date.now();
    const forged = (over) => ({ ...base, jobId: randomBytes(16).toString('hex'), approvers: [], signedAt: null, createdAt: new Date(now).toISOString(), window: { notBefore: new Date(now).toISOString(), notAfter: new Date(now + 3_600_000).toISOString() }, ...over });
    const post = (id, plan) => sj(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/plans/${id}/retries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan }) });
    let r = await post(root.id, forged({}));
    check(r.status === 409 && r.body?.error === 'retry_limit', 'a third retry of FRONTDESK, even straight to the signer → retry_limit', JSON.stringify(r.body));
    r = await post(root.id, forged({ params: { service: 'Spooler' } }));
    check(r.status === 409 && r.body?.error === 'retry_mismatch', 'other parameters → retry_mismatch', JSON.stringify(r.body));
    const rcT = { ...base.targets[0], endpointId: rc.id, hostname: 'RECEPTION', rustdeskId: rc.rid, deviceSecretSha256: sha(rc.secret) };
    r = await post(root.id, forged({ targets: [rcT] }));
    check(r.status === 409 && r.body?.error === 'retry_target_not_in_plan', 'a device the approvers did not approve → retry_target_not_in_plan', JSON.stringify(r.body));
  }

  section('Out of retries: the device row says so, once');
  {
    const x = await approved(rc, restart('RustDesk', { retry: true }));
    let jobId = x.job.id;
    for (let i = 0; i < 3; i++) {
      const res = runAgent(rc, jobId, await deliver(rc, jobId), { sessions: 1 });
      check(res.reason === 'remote_session_open', `${i === 0 ? 'the request' : `retry ${i}`}: connected, not executed`, JSON.stringify(res));
      await report(rc);
      const t = await waitRetry(rc, jobId);
      if (i < 2) { check(t?.retryState === 'requested', `retry ${i + 1} requested`, JSON.stringify(t)); jobId = t?.retryJobId; }
      else check(t?.retryState === 'exhausted' && /the most allowed/.test(t.retryNote ?? '') && t.retryJobId === null, 'after two retries: exhausted, and nothing more is asked', JSON.stringify(t));
    }
    const ex = await prisma.activityLog.count({ where: { resourceId: x.job.id, action: 'ACTION_RETRY_EXHAUSTED' } });
    check(ex === 1 && (await prisma.actionJob.count({ where: { retryOfId: x.job.id } })) === 2, 'ACTION_RETRY_EXHAUSTED once on the original; exactly two retries');
    const v = (await req('GET', `/actions/${jobId}`, { s: S.sam, business: acme.id })).body?.data;
    check(v?.targets?.[0]?.retry?.state === 'exhausted', 'the job view carries the device\'s retry state');
  }

  section('Never retried: a failure that is not passing, or a request without the option');
  {
    const x = await approved(fd, restart('Spooler', { retry: true }));
    simService(fd, 'running');
    const res = runAgent(fd, x.job.id, await deliver(fd, x.job.id), { stopFails: true });
    check(res.outcome === 'failed' && res.reason !== 'download_failed', 'the service would not stop: failed for a reason that is not passing', JSON.stringify(res));
    await report(fd);
    const y = await approved(rc, restart('RustDesk'));
    check(y.job && y.job.retry === null, 'a request without the option allows none', JSON.stringify(y.job?.retry));
    runAgent(rc, y.job.id, await deliver(rc, y.job.id), { sessions: 1 });
    await report(rc);
    for (let i = 0; i < 8; i++) { await heartbeat(fd); await heartbeat(rc); await sleep(500); }
    const tx = await target(x.job.id), ty = await target(y.job.id);
    check(tx.retryState === null && ty.retryState === null && (await prisma.actionJob.count({ where: { retryOfId: { in: [x.job.id, y.job.id] } } })) === 0, 'after several sweeps, neither was retried', JSON.stringify({ x: tx.retryState, y: ty.retryState }));
    const rr = await sj(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/plans/${y.job.id}/retries`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan: { ...(await prisma.actionJob.findUnique({ where: { id: y.job.id } })).plan, jobId: randomBytes(16).toString('hex'), approvers: [], signedAt: null } }) });
    check(rr.status === 409 && rr.body?.error === 'retry_not_allowed', 'the signer refuses to retry a job approved without the option', JSON.stringify(rr.body));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses }, retryOfId: { not: null } } });
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps.map((e) => e.id) } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((e) => e.id) } } });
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
