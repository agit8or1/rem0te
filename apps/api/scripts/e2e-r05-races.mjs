#!/usr/bin/env node
/**
 * The R05 races the earlier suites ran only one after the other
 * (0.192.2, roadmap sec.r05-race-retry-revoke; docs/SECURITY-AUDIT.md, R05):
 *
 *   1. A bounded retry (§110) racing a revocation on the approval signer. A
 *      retry carries the original approvals, so the signer re-checks every
 *      approver against its roster (signRetry → approver_removed). The race is
 *      the retry sweep's createPlan against `roster disable` of one of the two
 *      approvers. Software and script plans, the only ones the signed
 *      revocation statement covers, can never carry retries
 *      (RETRY_NOT_ALLOWED / RETRY_NOT_SAFE, proved here too), so the roster
 *      is the revocation a retry can meet.
 *   2. A patch policy revoked in the portal while PATCH_POLICY_SWEEP is
 *      proposing its ring plans. Nothing signed under it may be handed to a
 *      computer after the revocation, the policy ends REVOKED on both sides,
 *      and the sweep proposes nothing more.
 *
 * Each race runs many times with the revocation at spread offsets, and every
 * iteration says which ordering it hit. A deterministic section reproduces
 * the one interleaving the race only sometimes hits (a ring plan signed after
 * revoke had already cancelled what it could see) and proves it is never
 * handed over and its deployment is closed.
 *
 * Self-contained, like e2e-action-retry.mjs: a signed update repository from
 * the offline release tool, the approval signer as its own process, the
 * compiled API on its own port (4811) with ACTION_RETRY_SWEEP and
 * PATCH_POLICY_SWEEP on every 2 seconds, a scratch database, synthetic
 * passkeys through the signer's real WebAuthn verification, and
 * rem0te-action-sim, the agent's real verifier and executor against a
 * simulated Windows.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-r05-races.mjs
 *
 * FIXTURE-TESTED: the RustDesk session count, Windows Update and the service
 * manager are simulated; none of it has run on a real Windows computer.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, renameSync, rmSync, writeFileSync, existsSync } from 'node:fs';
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
const PORT = Number(process.env.R05_API_PORT ?? 4811);
const SIGNER_PUBLIC = Number(process.env.R05_SIGNER_PUBLIC_PORT ?? 4812);
const SIGNER_INTERNAL = Number(process.env.R05_SIGNER_INTERNAL_PORT ?? 4813);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const INTERNAL = `http://127.0.0.1:${SIGNER_INTERNAL}`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'r05-races-password-123';
const RETRY_ITERATIONS = Number(process.env.R05_RETRY_ITERATIONS ?? 10);
const REVOKE_ITERATIONS = Number(process.env.R05_REVOKE_ITERATIONS ?? 10);

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const note = (t) => console.log(`    · ${t}`);
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');
const J = (x) => JSON.stringify(x).slice(0, 500);

// ── Updates as Windows Update describes them ────────────────────────────────
const SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
const CU = { updateId: '5a1b2c3d-0000-4000-8000-0000000005a1', revision: 201, kb: 'KB5046001', title: '2026-11 Cumulative Update for Windows 11 (KB5046001)', classification: SEC, className: 'Security Updates', severity: 'Critical', downloaded: false, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 600 << 20 };

// ── The release machine ─────────────────────────────────────────────────────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-r05-'));
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const files = path.join(work, 'files'); mkdirSync(files);
const signerDir = path.join(work, 'signer'); mkdirSync(signerDir, { mode: 0o700 });
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
const signerArgs = (args) => [path.join(dist, 'approval-signer', 'main.js'), ...args];
const signerEnvCli = { ...process.env, APPROVAL_SIGNER_DIR: signerDir };
const signerCli = (args) => spawnSync(process.execPath, signerArgs(args), { encoding: 'utf8', env: signerEnvCli });
/** The operator's CLI as its own process, without blocking this one: the race needs both running. */
const signerCliAsync = (args) => new Promise((resolve) => {
  const p = spawn(process.execPath, signerArgs(args), { env: signerEnvCli, stdio: ['ignore', 'pipe', 'pipe'] });
  let out = ''; p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { out += d; });
  p.on('exit', (status) => resolve({ status, out, doneAt: Date.now() }));
});
for (const k of ['r1', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-threshold', '1', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.192 '), randomBytes(64), Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
writeFileSync(keysFile, kg.stdout);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${keysFile}`);

/**
 * Between iterations only: put a disabled approver back. The signer's CLI has
 * no "enable" (removing a person is meant to stick), so the suite rewrites its
 * own scratch signer's roster file the way the store does (temp, then rename).
 * The race itself always uses the real `roster disable`.
 */
function rosterEnable(userId) {
  const f = path.join(signerDir, 'roster.json');
  const r = JSON.parse(readFileSync(f, 'utf8'));
  for (const m of r.members) if (m.userId === userId) delete m.disabled;
  const tmp = `${f}.${hex(4)}.tmp`; writeFileSync(tmp, JSON.stringify(r, null, 2), { mode: 0o600 }); renameSync(tmp, f);
}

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
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: INTERNAL,
  // The two sweeps this suite races, on and fast, for this API only (run-e2e.sh exports both off).
  ACTION_RETRY_SWEEP: 'on', ACTION_RETRY_SWEEP_SECONDS: '2', ACTION_RETRY_DELAY_SECONDS: '1',
  PATCH_POLICY_SWEEP: 'on', PATCH_POLICY_SWEEP_SECONDS: '2',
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
  const s = { cookie: `access_token=${m[1]}` };
  // A fresh confirmation, so the suite works whatever the confirm policy says (run-e2e.sh writes ask rows).
  const u = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const st = u.setCookie.match(/step_up=([^;]+)/);
  if (u.status !== 200 || !st) throw new Error(`step-up ${email}: ${u.status} ${J(u.body)}`);
  return { ...s, stepUp: st[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${J(r.body)}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const spost = (url, body) => sj(url, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approveJob(jobId, who) {
  const c = await spost(`${ORIGIN}/approve/${jobId}/challenge`, { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return spost(`${ORIGIN}/approve/${jobId}/decide`, { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
async function approvePolicy(pid, who) {
  const c = await spost(`${ORIGIN}/approve/policy/${pid}/challenge`, { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return spost(`${ORIGIN}/approve/policy/${pid}/decide`, { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
async function until(f, ms = 30_000) { const end = Date.now() + ms; for (;;) { const v = await f(); if (v || Date.now() > end) return v; await sleep(400); } }

// ── Simulated computers ─────────────────────────────────────────────────────
const RETRY_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1'];
const simArgs = (pc) => (pc.wua ? ['-wua', pc.wua, '-registry', pc.reg] : []);
const scan = (pc) => JSON.parse(execFileSync(SIM, [...simArgs(pc), '-portal', `127.0.0.1:${PORT}`, '-scan', '-state', pc.state, '-rustdesk-id', pc.rid, '-secret', pc.secret], { encoding: 'utf8' }).trim());
const heartbeat = (pc, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: pc.rid, agentSecret: pc.secret, hostname: pc.hostname, platform: 'Windows', updateChannel: 'signed', agentActions: RETRY_ACTIONS, agentSha256: AGENT_SHA, ...extra },
});
function resultsOf(pc) {
  const d = path.join(pc.state, 'actions', 'results');
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).map((f) => JSON.parse(readFileSync(path.join(d, f), 'utf8')));
}
function clearAcked(pc, acks) { for (const a of acks ?? []) rmSync(path.join(pc.state, 'actions', 'results', `${a}.json`), { force: true }); }
function runAgent(pc, jobId, envelope, { sessions } = {}) {
  const envFile = path.join(work, `env-${jobId}-${hex(3)}.json`);
  writeFileSync(envFile, JSON.stringify(envelope));
  const args = [...simArgs(pc), '-state', pc.state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', pc.rid, '-secret', pc.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-portal', `127.0.0.1:${PORT}`];
  if (sessions !== undefined) args.push(`-sessions=${sessions}`);
  return JSON.parse(execFileSync(SIM, args, { encoding: 'utf8' }).trim());
}
const simService = (pc, v) => writeFileSync(path.join(pc.state, 'sim-service'), v);
const report = async (pc) => { const h = await heartbeat(pc, { actionResults: resultsOf(pc) }); clearAcked(pc, h.body?.data?.actionAcks); return h; };

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const leftovers = await prisma.patchPolicy.count({ where: { status: { in: ['ACTIVE', 'AWAITING_APPROVAL'] } } });
  if (leftovers) throw new Error(`refusing: this database already has ${leftovers} live patch polic(y/ies), and this suite runs the policy sweep, which acts on all of them`);

  // Booted first: the API creates the built-in technician presets at start.
  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`${INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  section('Fixtures (synthetic): one customer, three devices, an L3 technician, an owner and two approvers');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `R05 Acme ${sfx}` } });
  created.businesses.push(acme.id);
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `r05-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'R05', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const sam = await mkUser('sam-l3'), owen = await mkUser('owen-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  const l3 = await prisma.technicianPreset.findUnique({ where: { key: 'l3-senior' } });
  if (!l3) throw new Error('built-in presets missing: boot the API once against this database (run-e2e.sh does)');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: sam.id, presetId: l3.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  const mkPc = async (hostname, offered) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: hostname, hostname, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = hex(24);
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const state = path.join(work, `pc-${hostname}`); mkdirSync(state);
    const pc = { id: e.id, rid, secret, state, hostname };
    if (offered) {
      pc.wua = path.join(state, 'wua.json'); pc.reg = path.join(state, 'registry.json');
      writeFileSync(pc.wua, JSON.stringify({ offered, installed: [], superseded: [], history: [] }));
      writeFileSync(pc.reg, JSON.stringify({}));
    }
    return pc;
  };
  const fd = await mkPc('R05-FRONTDESK');
  const p1 = await mkPc('R05-PATCH-1', [CU]), p2 = await mkPc('R05-PATCH-2', [CU]);
  const pk = { owen: syntheticPasskey({ userId: owen.id, name: 'R05 owen' }), olivia: syntheticPasskey({ userId: olivia.id, name: 'R05 olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'R05 quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });

  const S = { sam: await login(sam.email), owen: await login(owen.email) };
  for (const [who, email] of [['olivia', olivia.email], ['quinn', quinn.email]]) {
    const s = await login(email);
    const list = await req('GET', '/auth/passkeys', { s });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add ${who}: ${add.stderr}`);
  }
  await heartbeat(fd);
  for (const pc of [p1, p2]) await heartbeat(pc, { patchPosture: scan(pc) });
  check(true, 'one customer, three devices, four people; both approvers on the signer\'s roster');

  // ── 1. Retry against a revocation on the signer ───────────────────────────
  section('Which revocations a retry can meet: software and scripts never carry retries');
  {
    const r1 = await req('POST', `/endpoints/${fd.id}/actions`, { s: S.sam, business: acme.id, body: { actionId: 'windows.software.install', version: 1, params: {}, reason: 'R05 probe', retry: true } });
    check(r1.status === 400 && code(r1) === 'ACTION_NOT_DIRECT', 'a software install is never a plain request, so it can never allow retries (ACTION_NOT_DIRECT, before any retry rule)', msg(r1));
    const r2 = await req('POST', `/endpoints/${fd.id}/actions`, { s: S.sam, business: acme.id, body: { actionId: 'windows.script.run', version: 1, params: {}, reason: 'R05 probe', retry: true } });
    check(r2.status === 400 && ['ACTION_NOT_DIRECT', 'RETRY_NOT_SAFE'].includes(code(r2)), 'nor a script run', msg(r2));
    note('so the revocation a retry can race is the approver roster: signRetry refuses approver_removed');
  }

  section(`Race: the retry sweep against "roster disable" of an approver, ${RETRY_ITERATIONS} times`);
  {
    const restart = { actionId: 'windows.service.restart', version: 1, params: { service: 'RustDesk' }, reason: 'R05: remote support tool stuck', retry: true };
    const tally = { signed_first: 0, refused_after_removal: 0 };
    let consistent = 0;
    for (let i = 0; i < RETRY_ITERATIONS; i++) {
      rosterEnable(olivia.id);
      const ask = await req('POST', `/endpoints/${fd.id}/actions`, { s: S.sam, business: acme.id, body: restart });
      const root = ask.body?.data;
      if (ask.status !== 201 || !root) { check(false, `iteration ${i}: request`, msg(ask)); break; }
      await approveJob(root.id, pk.olivia); await approveJob(root.id, pk.quinn);
      const env = ((await heartbeat(fd)).body?.data?.actions ?? []).find((d) => d.jobId === root.id)?.envelope;
      simService(fd, 'running');
      const res = runAgent(fd, root.id, env, { sessions: 1 });
      if (res.reason !== 'remote_session_open') { check(false, `iteration ${i}: the original meets an open session`, J(res)); break; }
      await report(fd);
      const offset = Math.round((i / Math.max(1, RETRY_ITERATIONS - 1)) * 3500);
      // The sweep fires 1 s after the result at the earliest, then every 2 s; the disable lands `offset` ms after the report.
      const disable = (async () => { await sleep(offset); return signerCliAsync(['roster', 'disable', '--user', olivia.id]); })();
      const settled = await until(async () => { await heartbeat(fd); const t = await prisma.actionTarget.findFirst({ where: { jobId: root.id } }); return t?.retryState && t.retryState !== 'claimed' ? t : null; }, 20_000);
      const dis = await disable;
      const retries = await prisma.actionJob.findMany({ where: { retryOfId: root.id } });
      // 0.197.1 (ops.e2e-flaky-r05-races): the retry sweep writes the target's
      // state, then the audit, in two statements; reading straight after the
      // state can land between them ("refused" with no audit yet, 1 in 5
      // locally). Wait for the audit that state calls for, as the check needs.
      const want = settled?.retryState === 'requested' ? 'ACTION_RETRY_REQUESTED' : settled?.retryState === 'refused' ? 'ACTION_RETRY_REFUSED' : null;
      if (want) await until(() => prisma.activityLog.findFirst({ where: { resourceId: root.id, action: want } }), 5_000);
      const audits = await prisma.activityLog.findMany({ where: { resourceId: root.id, action: { in: ['ACTION_RETRY_REQUESTED', 'ACTION_RETRY_REFUSED'] } } });
      let ok = false, kind = 'neither';
      if (settled?.retryState === 'requested') {
        kind = 'signed_first';
        const r = retries[0];
        const signedAt = r?.envelope ? Date.parse(JSON.parse(Buffer.from(r.envelope.plan, 'base64').toString('utf8')).signedAt ?? r.createdAt) : NaN;
        // Signed before the roster said no: a signature never goes back on itself, and the retry runs as approved.
        ok = retries.length === 1 && settled.retryJobId === r.id && !!r.envelope && signedAt <= dis.doneAt
          && audits.filter((a) => a.action === 'ACTION_RETRY_REQUESTED').length === 1 && !audits.some((a) => a.action === 'ACTION_RETRY_REFUSED');
        if (ok) {
          const renv = ((await heartbeat(fd)).body?.data?.actions ?? []).find((d) => d.jobId === r.id)?.envelope ?? r.envelope;
          const rr = runAgent(fd, r.id, renv, { sessions: 0 });
          await report(fd);
          ok = rr.outcome === 'succeeded';
        }
      } else if (settled?.retryState === 'refused') {
        kind = 'refused_after_removal';
        const a = audits.filter((x) => x.action === 'ACTION_RETRY_REFUSED');
        ok = retries.length === 0 && /^approver_removed:/.test(settled.retryNote ?? '') && settled.retryJobId === null
          && a.length === 1 && a[0].metadata?.code === 'approver_removed' && !audits.some((x) => x.action === 'ACTION_RETRY_REQUESTED');
      }
      tally[kind] = (tally[kind] ?? 0) + 1;
      if (ok) consistent++;
      else check(false, `iteration ${i} (disable at +${offset} ms) ended consistently`, J({ state: settled?.retryState, note: settled?.retryNote, retries: retries.map((x) => [x.status, !!x.envelope]), audits: audits.map((x) => [x.action, x.metadata?.code]), disable: dis.status }));
      // A refused retry is final: later sweeps never ask again.
      await sleep(2500);
      const later = await prisma.actionJob.count({ where: { retryOfId: root.id } });
      if (later !== retries.length) check(false, `iteration ${i}: nothing more was asked after the race`, `${retries.length} → ${later}`);
    }
    note(`orderings: retry signed before the removal ${tally.signed_first}, refused after it ${tally.refused_after_removal}${tally.neither ? `, neither ${tally.neither}` : ''}`);
    check(consistent === RETRY_ITERATIONS, `every iteration ended one of the two consistent ways (${consistent}/${RETRY_ITERATIONS}): a retry signed before the approver was removed (and it runs), or refused approver_removed with no retry job, audited once`);
    check(tally.signed_first > 0 && tally.refused_after_removal > 0, 'both orderings happened', J(tally));
    rosterEnable(olivia.id);
  }

  // ── 2. A patch policy revoked while the sweep proposes ────────────────────
  const now0 = new Date();
  const hhmm = (t) => `${String(t.getUTCHours()).padStart(2, '0')}:${String(t.getUTCMinutes()).padStart(2, '0')}`;
  const window = { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hhmm(new Date(now0.getTime() - 3600_000)), end: hhmm(new Date(now0.getTime() + 3 * 3600_000)), timezone: 'UTC' };
  const policyBody = (n) => ({ businessId: acme.id, name: `R05 race ${n}`, rings: [[p1.id], [p2.id]], staging: 'none', allow: { classifications: [SEC], severities: ['Critical', 'Important'] }, soakHours: 0, failureThreshold: 25, window, reason: 'R05 race: security updates' });
  const policyJobs = (pid) => prisma.actionJob.findMany({ where: { deployment: { policyId: pid } }, include: { targets: true } });
  async function activePolicy(n) {
    const r = await req('POST', '/patching/policies', { s: S.owen, business: acme.id, body: policyBody(n) });
    if (r.status !== 201) throw new Error(`policy ${n}: ${msg(r)}`);
    await approvePolicy(r.body.data.id, pk.olivia);
    return r.body.data;
  }
  /** After a revocation: heartbeat the computers a while and collect anything handed to them. */
  async function deliveriesAfter(pid, rounds = 5) {
    const ids = new Set((await policyJobs(pid)).map((j) => j.id));
    const got = [];
    for (let k = 0; k < rounds; k++) {
      for (const pc of [p1, p2]) for (const d of (await heartbeat(pc)).body?.data?.actions ?? []) { if (ids.has(d.jobId) || (await prisma.actionJob.findFirst({ where: { id: d.jobId, deployment: { policyId: pid } } }))) got.push(d.jobId); }
      await sleep(600);
    }
    return got;
  }

  section('Deterministic: a ring plan signed after revoke cancelled what it could see is never handed over');
  {
    // The interleaving the race below hits only sometimes: revoke's first write
    // (REVOKED here) and its stopDeployments have run, and the sweep's
    // createPlan, already in flight, gets the plan signed before the signer
    // hears of the revocation. Reproduced by letting the sweep sign the ring
    // plans, then writing what revoke's first statement writes, so the plans
    // were never seen by its cancel. The signer still holds the policy as
    // active, exactly as in that window.
    const pol = await activePolicy('fixture');
    await approvePolicy(pol.id, pk.quinn);
    const jobs = await until(async () => { const j = await policyJobs(pol.id); return j.length === 2 && j.every((x) => x.status === 'APPROVED' && x.envelope) ? j : null; });
    check(!!jobs, 'the sweep signs both rings under the active policy (not handed to anyone yet)', J((await prisma.patchPolicy.findUnique({ where: { id: pol.id } }))?.lastProposal));
    // 0.197.1 (ops.e2e-flaky-r05-races): the sweep runs every 2 s, and two of
    // its paths cancel a revoked policy's plans as "plan canceled": the revoked
    // policy itself (while signerRevokedAt is null) and stopOrphans (any ACTIVE
    // or PAUSED deployment under a revoked policy). When either ticked between
    // this write and the heartbeats below, nothing was left to refuse at
    // delivery and the check counted "0 of 0" (CI, 0.196.0 and 0.196.2; 1 in 5
    // locally). Delivery refuses on the policy's status alone
    // (ActionsService.policyNotInForce), so for this window the revocation is
    // written with signerRevokedAt set and the deployment marked COMPLETED,
    // which neither path takes up. Both are then put back, and the sweep closes
    // the deployment and tells the signer as it would have.
    const deps = await prisma.patchDeployment.findMany({ where: { policyId: pol.id }, select: { id: true, status: true } });
    await prisma.$transaction([
      prisma.patchPolicy.update({ where: { id: pol.id }, data: { status: 'REVOKED', revokedAt: new Date(), revokedById: owen.id, revokeReason: 'R05 fixture: revoked while the sweep proposed', signerRevokedAt: new Date() } }),
      prisma.patchDeployment.updateMany({ where: { policyId: pol.id }, data: { status: 'COMPLETED' } }),
    ]);
    // With the sweep held off nothing else cancels the plans, so the computers
    // poll until one is offered and refused (a heartbeat may carry no actions:
    // a fixed number of polls was the second way this check counted 0 of 0).
    const got = [], seen = [];
    const ids = new Set((await policyJobs(pol.id)).map((j) => j.id));
    const refusedAt = async () => (await policyJobs(pol.id)).flatMap((j) => j.targets).filter((t) => t.status === 'CANCELED' && t.statusReason === 'policy_revoked').length;
    await until(async () => {
      for (const pc of [p1, p2]) {
        const hb = await heartbeat(pc);
        seen.push(hb.status);
        for (const d of hb.body?.data?.actions ?? []) if (ids.has(d.jobId)) got.push(d.jobId);
      }
      return (await refusedAt()) >= 1;
    }, 30_000);
    check(got.length === 0, 'neither ring plan is handed to its computer', J({ got }));
    const held = await policyJobs(pol.id);
    const atDelivery = held.flatMap((j) => j.targets).filter((t) => t.status === 'CANCELED' && t.statusReason === 'policy_revoked').length;
    const blocked = (await prisma.activityLog.findMany({ where: { action: 'ACTION_DISPATCH_BLOCKED', resourceId: { in: held.map((j) => j.id) } } })).filter((a) => a.metadata?.reason === 'policy_revoked').length;
    check(atDelivery >= 1 && blocked === atDelivery, `the ring offered to its computer is refused at delivery and audited (ACTION_DISPATCH_BLOCKED, policy_revoked: ${blocked} of ${atDelivery})`, J({ atDelivery, blocked, heartbeats: [...new Set(seen)], polls: seen.length, t: held.map((j) => j.targets.map((t) => [t.status, t.statusReason])) }));
    await prisma.$transaction([
      ...deps.map((d) => prisma.patchDeployment.update({ where: { id: d.id }, data: { status: d.status } })),
      prisma.patchPolicy.update({ where: { id: pol.id }, data: { signerRevokedAt: null } }),
    ]);
    const closed = await until(async () => { const d = await prisma.patchDeployment.findMany({ where: { policyId: pol.id } }); return d.length && d.every((x) => x.status === 'CANCELED') ? d : null; }, 10_000);
    check(!!closed, 'the next sweep closes the deployment left open under the revoked policy', J(await prisma.patchDeployment.findMany({ where: { policyId: pol.id }, select: { status: true } })));
    const after = await policyJobs(pol.id);
    check(after.every((j) => j.targets.every((t) => t.status === 'CANCELED' && ['policy_revoked', 'plan canceled'].includes(t.statusReason ?? ''))) && (await deliveriesAfter(pol.id, 2)).length === 0,
      'and no target was ever dispatched: each is cancelled at delivery (policy_revoked) or with its plan (plan canceled)', J(after.map((j) => j.targets.map((t) => [t.status, t.statusReason]))));
    const confirmed = await until(async () => (await prisma.patchPolicy.findUnique({ where: { id: pol.id } }))?.signerRevokedAt, 10_000);
    check(!!confirmed, 'and the sweep tells the signer, which confirms the revocation');
    const p = await sj(`${INTERNAL}/internal/v1/policies/${pol.id}/plans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan: { ...jobs[0].plan, jobId: hex(16) }, policyDigest: pol.digest, evidence: null }) });
    check(p.status === 409 && p.body?.error === 'policy_revoked', 'from then on the signer refuses any plan under it (policy_revoked)', J(p.body));
  }

  section(`Race: a patch policy revoked while the sweep proposes its rings, ${REVOKE_ITERATIONS} times`);
  {
    const tally = {};
    let consistent = 0;
    for (let i = 0; i < REVOKE_ITERATIONS; i++) {
      const pol = await activePolicy(i);
      const offset = Math.round((i / Math.max(1, REVOKE_ITERATIONS - 1)) * 3000);
      // The second approval makes it ACTIVE on the signer; the sweep mirrors that and proposes within one pass (2 s).
      const a2 = await approvePolicy(pol.id, pk.quinn);
      await sleep(offset);
      const rv = await req('POST', `/patching/policies/${pol.id}/revoke`, { s: S.owen, business: acme.id, body: { reason: `R05 race ${i}` } });
      const row = await prisma.patchPolicy.findUnique({ where: { id: pol.id } });
      const got = await deliveriesAfter(pol.id);
      await sleep(2500); // at least one more sweep after the deliveries
      const jobs = await policyJobs(pol.id);
      const deps = await prisma.patchDeployment.findMany({ where: { policyId: pol.id } });
      const final = await prisma.patchPolicy.findUnique({ where: { id: pol.id } });
      const dispatched = jobs.flatMap((j) => j.targets).filter((t) => t.dispatchedAt);
      const settledJob = (j) => j.status === 'CANCELED' || j.targets.every((t) => t.status === 'CANCELED');
      let kind;
      if (!jobs.length) kind = /policy_revoked|POLICY_REFUSED/.test(J(final.lastProposal)) ? 'signer_refused_after_revoke' : 'revoked_before_any_plan';
      else if (jobs.every((j) => j.status === 'CANCELED' && /^policy revoked by/.test(j.statusReason ?? ''))) kind = 'plans_cancelled_by_revoke';
      else kind = 'plan_signed_after_revoke_looked';
      tally[kind] = (tally[kind] ?? 0) + 1;
      const ok = a2.body?.status === 'ACTIVE' && rv.status === 200 && final.status === 'REVOKED' && !!final.signerRevokedAt
        && got.length === 0 && dispatched.length === 0 && jobs.every(settledJob) && deps.every((d) => d.status === 'CANCELED');
      if (ok) consistent++;
      else check(false, `iteration ${i} (revoke at +${offset} ms) ended consistently`, J({ approve: a2.body?.status, revoke: msg(rv), status: final.status, signer: !!final.signerRevokedAt, got, dispatched: dispatched.length, jobs: jobs.map((j) => [j.status, j.statusReason, j.targets.map((t) => [t.status, t.statusReason])]), deps: deps.map((d) => d.status), at: row?.revokedAt }));
      // Nothing more is proposed under it, sweep after sweep.
      const n = jobs.length;
      await sleep(2500);
      if ((await prisma.actionJob.count({ where: { deployment: { policyId: pol.id } } })) !== n) check(false, `iteration ${i}: the sweep proposed nothing more after the revocation`);
    }
    note(`orderings: ${Object.entries(tally).map(([k, v]) => `${k} ${v}`).join(', ')}`);
    check(consistent === REVOKE_ITERATIONS, `every iteration ended REVOKED on both sides with nothing handed to a computer after the revocation, every plan under it cancelled and every deployment closed (${consistent}/${REVOKE_ITERATIONS})`);
    check(Object.keys(tally).length >= 2, 'more than one ordering happened', J(tally));
    const proposed = await prisma.activityLog.count({ where: { action: 'PATCH_POLICY_REVOKED', customerId: acme.id } });
    check(proposed >= REVOKE_ITERATIONS, 'each revocation is audited (PATCH_POLICY_REVOKED)', String(proposed));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses }, retryOfId: { not: null } } });
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchDeployment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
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
