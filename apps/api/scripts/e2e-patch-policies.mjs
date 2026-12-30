#!/usr/bin/env node
/**
 * End-to-end proof of automatic patch policies and of installing from one
 * computer's Patches tab (v0.32).
 *
 *   - "Install updates" on one computer becomes a one-computer deployment
 *     that still needs two approvals, and runs to effective;
 *   - a computer that cannot be patched gets no button, and says why;
 *   - a bounded patch policy is approved once, by two people, on the
 *     approval signer;
 *   - the portal's sweep proposes the canary inside the open window, the
 *     signer signs it under the policy, the agent installs only what the
 *     policy allows;
 *   - after the canary is confirmed effective, the next ring is signed
 *     automatically — and no earlier;
 *   - plans a compromised portal might send are refused by the signer: a
 *     widened ring, a disallowed class, outside the window, the canary
 *     skipped or not yet effective, an altered policy digest, an expired
 *     policy, a revoked policy, a containment pause;
 *   - a restart of the API proposes nothing twice;
 *   - 0.34: each computer signs its results and scans with its own key; the
 *     policy binds those keys and the signer pins them on approval; a
 *     canary success the portal forges (its own key, an edited statement,
 *     another computer's genuine result, or no signature at all) is refused,
 *     and the genuine one opens ring 1. A computer whose results would open
 *     a ring but cannot sign them is refused at policy creation.
 *   - 0.255.1 (pm.user-deferral-sweep-e2e): the sweep with notices to the
 *     person at the device on (0.253, §254), through the signer and the
 *     simulated agent: a ring waits (awaiting_person); a deferred canary
 *     holds it (canary_deferred); a deferred device is left out of the signed
 *     plan; a device no tray showed the notice to is held under "hold until
 *     the deadline" and goes ahead under "go ahead"; at the deadline both
 *     held devices are in the next plan, audited PATCH_FORCED_AFTER_DEADLINE;
 *     the restart window waits for the person, and a deferred restart is not
 *     proposed. Time moves by shifting a notice's own timestamps back.
 *
 * Self-contained, like e2e-staged-patching.mjs: its own signed repository,
 * signer (ports 3262/3263) and API from dist (port 3261, sweep every 2 s),
 * against a scratch database, with fixtures removed afterwards.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-patch-policies.mjs
 *
 * FIXTURE-TESTED: no Windows, no real Windows Update, no real authenticator.
 */
import { Prisma, PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';
import { deviceKey, signStatement } from './lib/device-sign.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const pp = require(path.join(dist, 'actions', 'patch-policy.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.POLICY_API_PORT ?? 3261);
const SIGNER_PUBLIC = Number(process.env.POLICY_SIGNER_PUBLIC_PORT ?? 3262);
const SIGNER_INTERNAL = Number(process.env.POLICY_SIGNER_INTERNAL_PORT ?? 3263);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const INTERNAL = `http://127.0.0.1:${SIGNER_INTERNAL}`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'policy-e2e-password-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');

// ── Updates as Windows Update describes them ────────────────────────────────
const SEC = '0fa1201d-4330-4fa8-8ae9-b877473b6441', UPD = 'cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83';
const u = (updateId, revision, kb, title, classification, className, extra = {}) => ({ updateId, revision, kb, title, classification, className, severity: classification === SEC ? 'Critical' : '', downloaded: false, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 600 << 20, ...extra });
const CU = u('5a1b2c3d-0000-4000-8000-000000000011', 201, 'KB5046001', '2026-11 Cumulative Update for Windows 11 (KB5046001)', SEC, 'Security Updates');
const NET = u('5a1b2c3d-0000-4000-8000-000000000012', 3, 'KB5046002', '2026-11 .NET Framework update (KB5046002)', UPD, 'Updates', { rebootBehavior: 0 });
/** A plan in any of these never reached a signature (or was stopped before delivery). */
const SIGNED_NOT = ['AWAITING_APPROVAL', 'REJECTED', 'CANCELED', 'EXPIRED'];
const id = (x) => ({ updateId: x.updateId, revision: x.revision });
const key = (x) => `${x.updateId}@${x.revision}`;

// ── The release machine ─────────────────────────────────────────────────────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-policy-'));
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const files = path.join(work, 'files'); mkdirSync(files);
const signerDir = path.join(work, 'signer'); mkdirSync(signerDir, { mode: 0o700 });
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
const signerCli = (args) => spawnSync(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: signerDir } });
for (const k of ['r1', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-threshold', '1', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.32 '), randomBytes(64), Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
writeFileSync(keysFile, kg.stdout);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${keysFile}`);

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
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: INTERNAL,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  // This suite tests the sweep: on, and fast. Monitoring stays off.
  PATCH_POLICY_SWEEP: 'on', PATCH_POLICY_SWEEP_SECONDS: '2', MONITOR_SWEEP: 'off',
};
async function waitUp(url, name) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`${name} did not come up:\n${kids[name]?.log.slice(-3000)}`);
}

// ── HTTP (paced under the 20 req/s burst throttler) ─────────────────────────
async function req(method, p, { s, body, business } = {}) {
  await sleep(60);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${JSON.stringify(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const post = (url, body) => sj(url, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approveJob(jobId, who) {
  const c = await post(`${ORIGIN}/approve/${jobId}/challenge`, { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return post(`${ORIGIN}/approve/${jobId}/decide`, { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
async function approvePolicy(pid, who) {
  const c = await post(`${ORIGIN}/approve/policy/${pid}/challenge`, { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return post(`${ORIGIN}/approve/policy/${pid}/decide`, { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
/** What a compromised portal can do: post any plan it likes to the signer's internal policy route. */
const underPolicy = (pid, body) => sj(`${INTERNAL}/internal/v1/policies/${pid}/plans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
async function until(what, f, ms = 30_000) {
  const t0 = Date.now();
  for (;;) { const v = await f(); if (v) return v; if (Date.now() - t0 > ms) return null; await sleep(500); }
}

// ── A simulated computer ────────────────────────────────────────────────────
const ACTIONS = ['windows.service.start@1', 'windows.update.install@1'];
// 0.36: '-portal': the agent fetches the signer's revocation statement from the portal's relay before each job.
function sim(pc, args) { return execFileSync(SIM, ['-wua', pc.wua, '-registry', pc.reg, '-portal', `127.0.0.1:${PORT}`, ...args], { encoding: 'utf8' }); }
// 0.34: the sim signs the scan with the computer's own key, kept in its state directory, as patch-scan does.
const scan = (pc) => JSON.parse(sim(pc, ['-scan', '-state', pc.state, '-rustdesk-id', pc.rid, '-secret', pc.secret]).trim());
const unsignedScan = (pc) => { const p = scan(pc); delete p.signed; return p; };
const resultKeyOf = (pc) => JSON.parse(execFileSync(SIM, ['-result-key', '-state', pc.state], { encoding: 'utf8' }).trim());
const restart = (pc) => sim(pc, ['-restart']);
const wuaNow = (pc) => JSON.parse(readFileSync(pc.wua, 'utf8'));
const heartbeat = (pc, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: pc.rid, agentSecret: pc.secret, hostname: pc.hostname, platform: 'Windows', updateChannel: pc.channel ?? 'signed', agentActions: ACTIONS, agentSha256: AGENT_SHA, ...extra },
});
function resultsOf(pc) {
  const d = path.join(pc.state, 'actions', 'results');
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).map((f) => JSON.parse(readFileSync(path.join(d, f), 'utf8')));
}
function clearAcked(pc, acks) { for (const a of acks ?? []) rmSync(path.join(pc.state, 'actions', 'results', `${a}.json`), { force: true }); }
function runAgent(pc, jobId, envelope) {
  const envFile = path.join(work, `env-${jobId}-${hex(3)}.json`);
  writeFileSync(envFile, JSON.stringify(envelope));
  const out = sim(pc, ['-state', pc.state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', pc.rid, '-secret', pc.secret, '-product-type', '1', '-self-sha', AGENT_SHA]);
  return JSON.parse(out.trim());
}
async function cycle(pc) {
  const hb = await heartbeat(pc, { patchPosture: scan(pc) });
  const got = hb.body?.data?.actions ?? [];
  const outs = got.map((d) => runAgent(pc, d.jobId, d.envelope));
  const hb2 = await heartbeat(pc, { actionResults: resultsOf(pc), patchPosture: scan(pc) });
  clearAcked(pc, hb2.body?.data?.actionAcks);
  return { delivered: got, outs };
}
/** A later scan, strictly after the result, so the gate can call it effective. */
async function rescan(pc) { await sleep(1100); return heartbeat(pc, { patchPosture: scan(pc) }); }

const created = { businesses: [], users: [] };

/** A plan as the portal would build it, from a stored one: a new job id, a new window, anything else overridden. */
function craft(base, over = {}) {
  const now = Date.now();
  return {
    ...base, jobId: hex(16), createdAt: new Date(now).toISOString(),
    window: { notBefore: new Date(now).toISOString(), notAfter: new Date(now + 3600_000).toISOString() },
    ...over,
  };
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const leftovers = await prisma.patchPolicy.count({ where: { status: { in: ['ACTIVE', 'AWAITING_APPROVAL'] } } });
  if (leftovers) throw new Error(`refusing: this database already has ${leftovers} live patch polic(y/ies), and this suite runs the sweep, which acts on all of them`);

  section('Fixtures (synthetic): Acme with a canary, a ring of two, one outsider, one manual, one standard-agent PC');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PP Acme ${sfx}` } });
  created.businesses.push(acme.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const x = await prisma.user.create({ data: { email: `pp-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'PP', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(x.id); return x; };
  const owen = await mkUser('owen-owner'), adam = await mkUser('adam-admin', { isPlatformAdmin: true });
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });

  const mkPc = async (hostname, offered, wuaExtra = {}, channel = 'signed', extra = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: hostname, hostname, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', ...extra } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = hex(24);
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const state = path.join(work, `pc-${e.id}`); mkdirSync(state);
    const pc = { id: e.id, rid, secret, state, hostname, channel, wua: path.join(state, 'wua.json'), reg: path.join(state, 'registry.json') };
    writeFileSync(pc.wua, JSON.stringify({ offered, installed: [], superseded: [], history: [], ...wuaExtra }));
    writeFileSync(pc.reg, JSON.stringify({}));
    return pc;
  };
  const restartCU = { results: { [key(CU)]: { resultCode: 2, rebootRequired: true, hresult: '0x00000000' } } };
  const canary = await mkPc('PP-CANARY', [CU, NET], restartCU);
  const r1a = await mkPc('PP-R1-A', [CU, NET]);
  const r1b = await mkPc('PP-R1-B', [CU]);
  const outsider = await mkPc('PP-OUTSIDER', [CU, NET]);
  const manual = await mkPc('PP-MANUAL', [NET]);
  // A standard-agent Windows computer, as one in the field reports itself (0.34: the
  // Patches tab's remedy is the Agent card's upgrade, which needs Windows).
  const std = await mkPc('PP-STANDARD', [CU], {}, 'standard', { platform: 'Windows 11 Pro' });
  check(true, 'six synthetic computers; the canary will need a restart after the CU');

  const pk = { owen: syntheticPasskey({ userId: owen.id, name: 'PP owen' }), olivia: syntheticPasskey({ userId: olivia.id, name: 'PP olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'PP quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`${INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = { owen: await login(owen.email), adam: await login(adam.email) };

  section('Pre-flight, before any approver is enrolled');
  {
    const r = await req('GET', '/patching/preflight', { s: S.adam });
    const c = Object.fromEntries((r.body?.data?.checks ?? []).map((x) => [x.id, x]));
    check(r.status === 200 && c.signed_release?.ok && c.signer_configured?.ok && c.signer_reachable?.ok && c.signer_policies?.ok && c.signer_key_published?.ok,
      'pre-flight: a signed release is served, the signer answers, supports policies, and agents trust its key (read from approval/keys.json)', msg(r));
    check(c.approvers?.ok === false && /0 approver/.test(c.approvers.detail) && r.body.data.ready === false, 'pre-flight: no approvers enrolled yet — reported missing, from the signer\'s own roster count', JSON.stringify(c.approvers));
    check(c.sweep?.ok === true && /Every 2 s/.test(c.sweep.detail), 'pre-flight: the sweep is on (every 2 s here)', JSON.stringify(c.sweep));
    const no = await req('GET', '/patching/preflight', { s: S.owen, business: acme.id });
    check(no.status === 403, 'pre-flight is for Platform Admins', msg(no));
  }
  for (const [who, roles] of [['owen', ['--approve', '*']], ['olivia', ['--approve', '*']], ['quinn', ['--approve', acme.id]]]) {
    const s = who === 'owen' ? S.owen : await login(who === 'olivia' ? olivia.email : quinn.email);
    const list = await req('GET', '/auth/passkeys', { s });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, ...roles, '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add ${who}: ${add.stderr}`);
  }
  {
    const r = await req('GET', '/patching/preflight', { s: S.adam });
    const c = Object.fromEntries((r.body?.data?.checks ?? []).map((x) => [x.id, x]));
    check(c.approvers?.ok === true && /3 approver/.test(c.approvers.detail), 'pre-flight: three approvers once enrolled', JSON.stringify(c.approvers));
  }
  for (const pc of [canary, r1a, r1b, outsider, manual]) await heartbeat(pc, { patchPosture: scan(pc) });
  await heartbeat(std);
  {
    const r = await req('GET', '/patching/preflight', { s: S.adam });
    const c = Object.fromEntries((r.body?.data?.checks ?? []).map((x) => [x.id, x]));
    check(c.computers_signed?.ok && /5 run the published build/.test(c.computers_signed.detail) && c.computers_scanned?.ok, 'pre-flight counts computers on the signed channel, on the published build, with a scan', JSON.stringify(c.computers_signed));
  }

  section('Install updates from one computer\'s Patches tab');
  {
    const v = await req('GET', `/endpoints/${std.id}/patches`, { s: S.owen, business: acme.id });
    const i = v.body?.data?.install;
    check(v.status === 200 && i?.possible === false && /standard agent/.test(i.reason) && ((i.fixAction === 'agent-card' && /Upgrade to full agent/.test(i.fix)) || (/^This portal is in Signed only/.test(i.fix) && /rem0te-agent\.exe migrate/.test(i.fix) && i.fixAction === undefined)), 'a standard-agent computer: no Install button — it says why (standard agent) and what to do (Upgrade to full agent, on the Agent card; or, 0.202, in Signed only without portal migration, migrate it locally)', `HTTP ${v.status} ${JSON.stringify(i)}`);
    const r0 = await req('POST', `/endpoints/${std.id}/patches/install`, { s: S.owen, business: acme.id, body: { updates: [id(CU)], reboot: 'never', reason: 'try anyway' } });
    check(r0.status === 409 && code(r0) === 'INSTALL_NOT_POSSIBLE', 'and asking anyway is refused with the same reason', msg(r0));
    const m = await req('GET', `/endpoints/${manual.id}/patches`, { s: S.owen, business: acme.id });
    check(m.body?.data?.install?.possible === true && m.body.data.install.installable === 1, 'a signed, scanned, online computer: Install is offered, with one installable update', msg(m));
    const direct = await req('POST', `/endpoints/${manual.id}/actions`, { s: S.owen, business: acme.id, body: { actionId: 'windows.update.install', version: 1, params: { updates: [id(NET)], reboot: 'never' }, reason: 'direct' } });
    check(direct.status === 400 && code(direct) === 'ACTION_NOT_DIRECT', 'ACTION_NOT_DIRECT still holds on the Actions tab', msg(direct));
    const rb = await req('POST', `/endpoints/${manual.id}/patches/install`, { s: S.owen, business: acme.id, body: { updates: [id(NET)], reboot: 'if_required', reason: 'with a restart' } });
    check(rb.status === 400, 'a restart rule outside the closed pair ("never" | "if_required_in_window") is refused', msg(rb));
    const r = await req('POST', `/endpoints/${manual.id}/patches/install`, { s: S.owen, business: acme.id, body: { updates: [id(NET)], reboot: 'never', reason: 'user reports .NET app crash' } });
    const job = r.body?.data?.job, dep = r.body?.data?.deployment;
    check(r.status === 201 && job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.targets.length === 1, 'Install becomes one plan for one computer, awaiting TWO approvals', msg(r));
    check(dep?.origin === 'MANUAL' && dep.rings.length === 1 && dep.rings[0].canary, 'it is a one-computer deployment: a single canary ring, origin MANUAL', JSON.stringify({ o: dep?.origin, r: dep?.rings?.length }));
    const again = await req('GET', `/endpoints/${manual.id}/patches`, { s: S.owen, business: acme.id });
    check(again.body?.data?.install?.possible === false && /already been requested/.test(again.body.data.install.reason), 'while it awaits approval, no second Install button — it says why', JSON.stringify(again.body?.data?.install));
    const self = await approveJob(job.id, pk.owen);
    check(self.status >= 400 && /requester/.test(JSON.stringify(self.body)), 'the requester cannot approve it', JSON.stringify(self.body));
    await approveJob(job.id, pk.olivia);
    check(!((await heartbeat(manual)).body?.data?.actions ?? []).length, 'one approval delivers nothing');
    await approveJob(job.id, pk.quinn);
    const c = await cycle(manual);
    check(c.outs[0]?.outcome === 'success' || c.outs[0]?.updates?.[0]?.state === 'installed', 'after two approvals the agent installs it', JSON.stringify(c.outs[0]));
    await rescan(manual);
    const d = (await req('GET', `/patching/deployments/${dep.id}`, { s: S.owen, business: acme.id })).body?.data;
    check(d?.status === 'COMPLETED' && d.rings[0].computers[0].updates[0].state === 'effective', 'a later scan confirms it effective; the one-computer deployment completes', JSON.stringify({ s: d?.status, u: d?.rings?.[0]?.computers?.[0]?.updates }));
  }

  section('A patch policy: proposed here, approved once on the signer');
  const now = new Date();
  const hhmm = (t) => `${String(t.getUTCHours()).padStart(2, '0')}:${String(t.getUTCMinutes()).padStart(2, '0')}`;
  const window = { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hhmm(new Date(now.getTime() - 3600_000)), end: hhmm(new Date(now.getTime() + 3 * 3600_000)), timezone: 'UTC' };
  const body = { businessId: acme.id, name: 'Acme security, nightly', rings: [[canary.id], [r1a.id, r1b.id]], allow: { classifications: [SEC], severities: ['Critical', 'Important'] }, soakHours: 0, failureThreshold: 0, window, reason: 'Security updates without a ticket per night' };
  // 0.63: a document as an API caller with an expiry (or a pre-0.63 policy) would carry one: the date, and no "never".
  const expiring = (d) => { const { expiry, ...rest } = d; return rest; };
  let pol;
  {
    let r = await req('POST', '/patching/policies', { s: S.owen, business: acme.id, body });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'creating a policy needs a fresh sign-in', msg(r));
    S.owenF = await stepUp(S.owen);
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, rings: [[canary.id, r1a.id]] } });
    check(r.status === 400 && code(r) === 'BAD_RINGS', 'ring 0 is the canary: exactly one computer', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, expiresInDays: 91 } });
    check(r.status === 400, 'an expiry beyond 90 days is refused', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, reboot: 'always' } });
    check(r.status === 400, 'a policy restart rule outside the closed pair is refused', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, allow: { classifications: ['3689bdc8-b205-4af4-8d4a-a63924c5e9d5'] } } });
    check(r.status === 400, 'feature upgrades are not a class a policy can allow', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, allow: { classifications: ['b4832bd8-e735-4761-8daf-37f882276dab'] } } });
    check(r.status === 400, 'nor are tools', msg(r));
    // 0.34, fail closed: a canary whose agent cannot sign its results (its latest scan is unsigned, as from a 0.33 agent).
    await sleep(1100); await heartbeat(outsider, { patchPosture: unsignedScan(outsider) });
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, rings: [[outsider.id], [r1a.id, r1b.id]] } });
    check(r.status === 409 && code(r) === 'RESULT_KEY_MISSING' && /0\.34/.test(JSON.stringify(r.body)), 'a canary that cannot sign its results is refused: RESULT_KEY_MISSING (fail closed)', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, rings: [[canary.id], [outsider.id], [r1a.id, r1b.id]] } });
    check(r.status === 409 && code(r) === 'RESULT_KEY_MISSING' && /PP-OUTSIDER/.test(JSON.stringify(r.body)), '…and so is one in a middle ring, whose results open the next ring', msg(r));
    await sleep(1100); await heartbeat(outsider, { patchPosture: scan(outsider) });
    // 0.188 (§178): this suite's policy never expires as the explicit exception (a fresh sign-in, policy.neverexpire);
    // the 90-day default is e2e-policy-expiry.mjs's.
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, neverExpires: true } });
    pol = r.body?.data;
    check(r.status === 201 && pol?.status === 'AWAITING_APPROVAL' && /\/approve\/policy\/[0-9a-f]{32}$/.test(pol.approvalUrl), 'the policy is proposed and awaits approval on the signer', msg(r));
    const page = await (await fetch(pol.approvalUrl)).text();
    check(page.includes('PP-CANARY') && page.includes('PP-R1-B') && page.includes('Security Updates') && page.includes('UTC'), 'the signer\'s approval page shows its computers, classes and window', page.slice(0, 200));
    // 0.63 (§76), 0.188 (§178): "never" only as the exception, so the document signs "never", the portal's mirror is null and the exception is recorded.
    const row = await prisma.patchPolicy.findUnique({ where: { id: pol.id } });
    check(pol.document.expiry === 'never' && !('expiresAt' in pol.document) && row?.expiresAt === null && pol.expiresAt === null && !!row?.neverExpireById && !!row?.reviewDueAt && row?.neverExpireLegacy === false, '0.188: a policy proposed with neverExpires signs expiry "never"; the portal\'s expiresAt is null and the exception (who, when, review due) is recorded', JSON.stringify({ expiry: pol.document.expiry, expiresAt: row?.expiresAt }));
    check(/<strong>Never<\/strong>/.test(page) && !/then approved again/.test(page), '…and its approval page says it never expires', page.match(/Expires.{0,200}/s)?.[0] ?? '');
    let x = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: { ...pol.document, policyId: hex(16), expiry: 'forever' } }) });
    check(x.status === 409 && x.body?.error === 'invalid_policy', '0.63: the signer refuses expiry "forever" (invalid_policy)', JSON.stringify(x.body));
    x = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: { ...pol.document, policyId: hex(16), expiresAt: new Date(Date.now() + 86_400_000).toISOString() } }) });
    check(x.status === 409 && x.body?.error === 'expiry_conflict', '0.63: …and a date beside "never" (expiry_conflict)', JSON.stringify(x.body));
    x = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: { ...expiring(pol.document), policyId: hex(16) } }) });
    check(x.status === 409 && x.body?.error === 'expiry_missing', '0.63: …and a document that says neither (expiry_missing)', JSON.stringify(x.body));
    // 0.34: the key the policy binds is the one the computer itself reports (rem0te-agent.exe status).
    const own = resultKeyOf(canary);
    check(pol.document.rings[0][0].resultKey === own.publicKey && pol.document.rings[1].every((c) => !!c.resultKey), 'the policy binds each computer to the result key its own signed scans name', JSON.stringify(pol.document.rings[0][0]));
    check(page.includes(own.fingerprint) && /first time this signer sees it/.test(page), 'the approval page shows the canary\'s key fingerprint — the same one the computer\'s own status shows — as first seen', own.fingerprint);
    check(pol.resultKeys?.[canary.id] === own.fingerprint, 'the portal\'s policy page shows the same fingerprint', JSON.stringify(pol.resultKeys));
    await sleep(2500);
    check((await prisma.patchDeployment.count({ where: { policyId: pol.id } })) === 0, 'an unapproved policy proposes nothing, though its window is open');
    const self = await approvePolicy(pol.id, pk.owen);
    check(self.status >= 400, 'its author cannot approve it', JSON.stringify(self.body));
    const a1 = await approvePolicy(pol.id, pk.olivia);
    check(a1.status === 200 && a1.body.status === 'AWAITING_APPROVAL', 'one approval is not enough', JSON.stringify(a1.body).slice(0, 200));
    const a2 = await approvePolicy(pol.id, pk.quinn);
    check(a2.status === 200 && a2.body.status === 'ACTIVE', 'two approvals: the signer signs the policy and it is ACTIVE', JSON.stringify(a2.body).slice(0, 200));
    const list = signerCli(['patch-policy', 'list']);
    check(list.status === 0 && list.stdout.includes(pol.id) && /ACTIVE/.test(list.stdout) && /signature ok|verified/i.test(list.stdout), 'the signer operator\'s CLI lists it ACTIVE with a verified signature', list.stdout.slice(0, 300) + list.stderr);
    const pins = signerCli(['device-key', 'list']);
    check(pins.status === 0 && [canary, r1a, r1b].every((pc) => pins.stdout.includes(pc.id)) && pins.stdout.includes(resultKeyOf(canary).fingerprint), 'approving it pinned each computer\'s result key on the signer (device-key list)', pins.stdout + pins.stderr);
  }

  section('The sweep proposes the canary inside the window; the signer signs it under the policy');
  let dep, canaryJob;
  {
    canaryJob = await until('canary', async () => (await prisma.actionJob.findFirst({ where: { deployment: { policyId: pol.id }, ring: 0, status: { notIn: SIGNED_NOT } } })));
    check(!!canaryJob, 'within a few sweeps the canary plan is signed — with no person approving it', canaryJob ? '' : JSON.stringify((await prisma.patchPolicy.findUnique({ where: { id: pol.id } }))?.lastProposal));
    if (!canaryJob) throw new Error('no canary plan; stopping');
    dep = await prisma.patchDeployment.findUnique({ where: { id: canaryJob.deploymentId } });
    const plan = canaryJob.plan;
    check(dep.origin === 'POLICY' && dep.policyId === pol.id && /^\d{4}-\d\d-\d\dT/.test(dep.windowKey), 'its deployment is origin POLICY, keyed to this window', JSON.stringify({ o: dep.origin, k: dep.windowKey }));
    check(plan.display?.policy?.id === pol.id && plan.display.policy.digest === pol.digest, 'the plan names the policy and its digest', JSON.stringify(plan.display?.policy));
    check(JSON.stringify(plan.params.allow?.classifications) === JSON.stringify([SEC]) && JSON.stringify(plan.params.allow?.severities) === JSON.stringify(['Critical', 'Important']) && !plan.params.allow?.excludeKbs && plan.params.reboot === 'never', 'the plan carries the policy\'s filter for the agent to apply, and never restarts', JSON.stringify(plan.params));
    check(plan.params.updates.length === 1 && plan.params.updates[0].updateId === CU.updateId, 'only the CU (Security, Critical): the .NET update (class Updates) is not in it', JSON.stringify(plan.params.updates));
    check(plan.targets.length === 1 && plan.targets[0].endpointId === canary.id, 'it names the canary alone', JSON.stringify(plan.targets.map((t) => t.hostname)));
    const occ = pp.occurrenceAt(new Date(), window);
    check(Date.parse(plan.window.notAfter) <= occ.end.getTime() && Date.parse(plan.window.notBefore) >= occ.start.getTime(), 'its window lies inside the maintenance window', JSON.stringify(plan.window));
    const env = await until('envelope', async () => (await prisma.actionJob.findUnique({ where: { id: canaryJob.id } }))?.envelope);
    const signed = JSON.parse(Buffer.from(env.plan, 'base64').toString('utf8'));
    check(signed.approvers.length === 2 && signed.approvers.every((a) => [olivia.id, quinn.id].includes(a.userId)), 'the signed plan carries the policy\'s two approvers', JSON.stringify(signed.approvers));
    // record() writes the audit row after createPlan returns, so the envelope can be visible first.
    const audit = await until('proposal audit', () => prisma.activityLog.findFirst({ where: { action: 'PATCH_POLICY_PROPOSED', resourceId: pol.id } }), 10_000);
    check(!!audit, 'the auto-proposal is audited (PATCH_POLICY_PROPOSED)');
  }

  section('Signer refusals: what a compromised portal might send');
  {
    const base = canaryJob.plan;
    const cDigest = pol.digest;
    const target = (pc, hostname) => ({ ...base.targets[0], endpointId: pc.id, hostname, rustdeskId: pc.rid, deviceSecretSha256: sha(pc.secret) });
    let r = await underPolicy(pol.id, { plan: craft(base, { display: { ...base.display, deployment: { ...base.display.deployment, ring: 1 } }, targets: [target(r1a, 'PP-R1-A'), target(outsider, 'PP-OUTSIDER')] }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'computer_not_in_policy', 'a ring widened with a computer the policy does not name → computer_not_in_policy', JSON.stringify(r.body));
    r = await underPolicy(pol.id, { plan: craft(base, { targets: [target(outsider, 'PP-OUTSIDER')] }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'computer_not_in_policy', 'the canary swapped for another computer → computer_not_in_policy', JSON.stringify(r.body));
    const netShown = { updateId: NET.updateId, revision: NET.revision, kb: NET.kb, title: NET.title, className: 'Updates', severity: null };
    r = await underPolicy(pol.id, { plan: craft(base, { params: { ...base.params, updates: [...base.params.updates, id(NET)] }, display: { ...base.display, updates: [...base.display.updates, netShown] } }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'class_not_allowed', 'a class the policy does not allow (.NET, "Updates") → class_not_allowed', JSON.stringify(r.body));
    r = await underPolicy(pol.id, { plan: craft(base, { params: { ...base.params, allow: { classifications: [SEC, UPD] } } }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'filter_mismatch', 'a plan carrying a wider filter for the agent → filter_mismatch', JSON.stringify(r.body));
    const late = Date.now() + 5 * 3600_000;
    r = await underPolicy(pol.id, { plan: craft(base, { window: { notBefore: new Date(late).toISOString(), notAfter: new Date(late + 3600_000).toISOString() } }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'outside_window', 'a plan outside the maintenance window → outside_window', JSON.stringify(r.body));
    r = await underPolicy(pol.id, { plan: craft(base), policyDigest: 'f'.repeat(64), evidence: null });
    check(r.status === 409 && r.body?.error === 'policy_digest_mismatch', 'an altered policy digest → policy_digest_mismatch', JSON.stringify(r.body));
    r = await underPolicy(pol.id, { plan: craft(base, { display: { ...base.display, deployment: { ...base.display.deployment, id: `skip${hex(6)}`, ring: 1 } }, targets: [target(r1a, 'PP-R1-A')] }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'ring_out_of_order', 'ring 1 of a deployment whose canary was never signed → ring_out_of_order (the canary cannot be skipped)', JSON.stringify(r.body));
    r = await underPolicy(pol.id, { plan: craft(base), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'ring_already_signed', 'the canary again while its window is open → ring_already_signed', JSON.stringify(r.body));
    r = await underPolicy(pol.id, { plan: craft(base, { requestedBy: { ...base.requestedBy, userId: olivia.id } }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'requester_mismatch', 'a plan requested as someone other than the policy\'s author → requester_mismatch', JSON.stringify(r.body));
    // 0.34: the policy says never; a plan may not ask for a restart under it.
    r = await underPolicy(pol.id, { plan: craft(base, { params: { ...base.params, reboot: 'if_required_in_window' } }), policyDigest: cDigest, evidence: null });
    check(r.status === 409 && r.body?.error === 'reboot_not_allowed', 'the policy forbids restarts; a plan asking to restart in its window → reboot_not_allowed', JSON.stringify(r.body));
    r = await underPolicy(pol.id, { plan: craft(base, { params: { ...base.params, reboot: 'always' } }), policyDigest: cDigest, evidence: null });
    check(r.status >= 400 && r.status < 500 && r.body?.error !== undefined && !r.body?.jobId, 'a restart rule outside the closed pair is refused outright', JSON.stringify(r.body));
    const st = await sj(`${INTERNAL}/internal/v1/policies/${pol.id}`);
    check(st.body?.refusals?.length >= 5, 'the signer keeps each refusal with the policy (for its operator and the portal)', JSON.stringify(st.body?.refusals?.length));
  }

  section('Canary: installs only what the policy allows; ring 1 waits for it to be effective');
  {
    const c = await cycle(canary);
    const st = Object.fromEntries((c.outs[0]?.updates ?? []).map((x) => [x.kb ?? x.updateId, x.state]));
    check(c.delivered.length === 1 && st.KB5046001 === 'restart_required' && !st.KB5046002, 'the canary installs the CU (restart required) and not .NET', JSON.stringify(c.outs[0]));
    check(!wuaNow(canary).installed.some((x) => x.updateId === NET.updateId) && wuaNow(canary).rebootRequired === true, 'Windows Update shows .NET untouched, and no restart was made');
    await sleep(4500);
    check(!(await prisma.actionJob.findFirst({ where: { deploymentId: dep.id, ring: 1 } })), 'with the CU not yet effective, the sweep does not request ring 1');
    // A compromised portal sends ring 1 anyway, with honest evidence: refused.
    const row = await prisma.actionJob.findUnique({ where: { id: canaryJob.id }, include: { targets: true } });
    const inv = await prisma.endpointInventory.findUnique({ where: { endpointId: canary.id } });
    const t = row.targets[0];
    const ev = { previousJobId: row.id, jobStatus: row.status, targets: [pp.toEvidenceTarget({ endpointId: t.endpointId, status: t.status, statusReason: t.statusReason, reconciled: !!t.reconciledAt, reconcileNote: t.reconcileNote, resultAt: t.resultAt, result: t.result, scan: inv.patchPosture }, row.plan.params.updates)] };
    const ring1 = craft(row.plan, { display: { ...row.plan.display, deployment: { ...row.plan.display.deployment, ring: 1 } }, targets: [
      { ...row.plan.targets[0], endpointId: r1a.id, hostname: 'PP-R1-A', rustdeskId: r1a.rid, deviceSecretSha256: sha(r1a.secret) },
    ] });
    const r = await underPolicy(pol.id, { plan: ring1, policyDigest: pol.digest, evidence: ev });
    check(r.status === 409 && r.body?.error === 'canary_not_effective', 'ring 1 sent before the canary is confirmed → canary_not_effective (the signer re-runs the gate)', JSON.stringify(r.body));

    // 0.34: the portal stores and relays what the computer signed, unmodified
    // (Postgres orders a jsonb object's keys its own way; every value is the agent's).
    const same = (a, b) => !!a && !!b && ['schema', 'key', 'statement', 'sig'].every((f) => a[f] === b[f]) && Object.keys(a).length === 4 && Object.keys(b).length === 4;
    check(same(t.result.signed, c.outs[0]?.signed), 'the canary\'s result carries its own signature, stored by the portal exactly as the agent wrote it', JSON.stringify(t.result?.signed ?? null).slice(0, 120));
    check(same(ev.targets[0].signedResult, c.outs[0]?.signed) && same(ev.targets[0].signedScan, inv.patchPosture.signed), 'and the evidence relays the signed result and signed scan untouched');

    // A compromised portal forges the canary's success: every way it can, refused by the signer.
    const st0 = JSON.parse(Buffer.from(c.outs[0].signed.statement, 'base64').toString('utf8'));
    const scanSt = JSON.parse(Buffer.from(inv.patchPosture.signed.statement, 'base64').toString('utf8'));
    const effScan = { ...scanSt, scannedAt: new Date(Date.parse(st0.completedAt) + 60_000).toISOString(), rebootPending: false, offered: [], installed: [key(CU)] };
    const portalKey = deviceKey();
    const forgedEv = (signedResult, signedScan, over = {}) => ({ ...ev, targets: [{ ...ev.targets[0], status: 'SUCCEEDED', result: { outcome: 'succeeded', updates: [{ ...id(CU), state: 'installed' }] }, scan: { scannedAt: effScan.scannedAt, error: false, rebootPending: false, offered: [], installed: [key(CU)] }, signedResult, signedScan, ...over }] });
    const attempt = async (label, evidence, want) => {
      const x = await underPolicy(pol.id, { plan: craft(row.plan, { display: ring1.display, targets: ring1.targets }), policyDigest: pol.digest, evidence });
      check(x.status === 409 && x.body?.error === want, `FORGED canary success: ${label} → ${want}`, JSON.stringify(x.body));
    };
    await attempt('the portal\'s own copy says effective, no signatures', forgedEv(null, null), 'result_signature_missing');
    await attempt('the genuine signed result, plus an "effective" scan the portal signed with a key of its own', forgedEv(c.outs[0].signed, signStatement(portalKey, 'scan', effScan)), 'result_wrong_device');
    await attempt('…the same, but the envelope claims the canary\'s key', forgedEv(c.outs[0].signed, signStatement(portalKey, 'scan', effScan, { claimKey: inv.patchPosture.signed.key })), 'result_signature_invalid');
    await attempt('the canary\'s genuine scan statement, edited to "effective"', forgedEv(c.outs[0].signed, { ...inv.patchPosture.signed, statement: Buffer.from(JSON.stringify(effScan)).toString('base64') }), 'result_signature_invalid');
    const manualRow = await prisma.actionTarget.findFirst({ where: { endpointId: manual.id, result: { not: Prisma.DbNull } }, orderBy: { resultAt: 'desc' } });
    await attempt('another computer\'s genuine, valid signed success (PP-MANUAL\'s) relayed as the canary\'s', forgedEv(manualRow?.result?.signed ?? null, inv.patchPosture.signed), 'result_wrong_device');
    const signerPolicy = await sj(`${INTERNAL}/internal/v1/policies/${pol.id}`);
    check(['result_signature_missing', 'result_wrong_device', 'result_signature_invalid'].every((x) => signerPolicy.body?.refusals?.some((f) => f.code === x)), 'the signer keeps each forged-evidence refusal with the policy', JSON.stringify(signerPolicy.body?.refusals?.map((f) => f.code)));
  }

  section('Restart the API: nothing is proposed twice');
  {
    await stop('api');
    start('api', path.join(dist, 'main.js'), apiEnv);
    await waitUp(`${API}/health`, 'api');
    await sleep(5000);
    const deps = await prisma.patchDeployment.count({ where: { policyId: pol.id } });
    const jobs = await prisma.actionJob.count({ where: { deployment: { policyId: pol.id } } });
    check(deps === 1 && jobs === 1, 'after a restart and several sweeps: still one deployment for this window and one canary plan', JSON.stringify({ deps, jobs }));
  }

  section('The canary restarts and is confirmed effective: ring 1 is signed automatically');
  let ring1Job;
  {
    restart(canary);
    await rescan(canary);
    ring1Job = await until('ring 1', async () => prisma.actionJob.findFirst({ where: { deploymentId: dep.id, ring: 1, status: { notIn: SIGNED_NOT } }, include: { targets: true } }));
    check(!!ring1Job && ring1Job.targets.length === 2, 'ring 1 (two computers) is signed under the policy once the canary is effective', ring1Job ? '' : JSON.stringify((await prisma.patchPolicy.findUnique({ where: { id: pol.id } }))?.lastProposal));
    if (ring1Job) {
      check(JSON.stringify(ring1Job.plan.params.updates) === JSON.stringify(canaryJob.plan.params.updates), 'with exactly the canary\'s updates');
      const a = await cycle(r1a), b = await cycle(r1b);
      check(a.outs[0]?.updates?.find((x) => x.kb === 'KB5046001')?.state === 'installed' && !wuaNow(r1a).installed.some((x) => x.updateId === NET.updateId), 'R1-A installs the CU, and not the .NET update it is also offered', JSON.stringify(a.outs[0]));
      check(b.outs[0]?.updates?.find((x) => x.kb === 'KB5046001')?.state === 'installed', 'R1-B installs the CU', JSON.stringify(b.outs[0]));
      await rescan(r1a); await rescan(r1b);
      const d = await until('completed', async () => (await prisma.patchDeployment.findUnique({ where: { id: dep.id } }))?.status === 'COMPLETED' || (await req('GET', `/patching/deployments/${dep.id}`, { s: S.owen, business: acme.id })).body?.data?.status === 'COMPLETED', 10_000);
      check(!!d, 'the policy\'s deployment completes');
      await sleep(4500);
      check((await prisma.patchDeployment.count({ where: { policyId: pol.id } })) === 1, 'and no second deployment is proposed in the same window');
    }
  }

  section('A policy that allows a restart inside its window (0.34)');
  {
    // Through the portal: accepted, signed into the document, shown to the approvers. Left unapproved, so the sweep never acts on it.
    // 0.50: a computer is in one policy at a time, so a second policy over the active one's computers is refused.
    const dup = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, name: 'Acme security, with restarts', reboot: 'if_required_in_window' } });
    check(dup.status === 409 && code(dup) === 'COMPUTER_IN_POLICY', '0.50: a second policy naming the active policy\'s computers is refused (COMPUTER_IN_POLICY)', msg(dup));
    const r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, rings: [[outsider.id]], name: 'Acme security, with restarts', reboot: 'if_required_in_window' } });
    check(r.status === 201 && r.body?.data?.document?.reboot === 'if_required_in_window', 'the portal proposes a policy whose rule is "restart if required, inside the window"', msg(r));
    const page = r.status === 201 ? await (await fetch(r.body.data.approvalUrl)).text() : '';
    check(page.includes('if required, in the install window') && page.includes('15-minute warning') && page.includes('not yet run on a real Windows computer'), 'its approval page says it restarts, with the fixed warning, and that this has not run on real Windows', page.slice(0, 200));
    const dflt = await prisma.patchPolicy.findUnique({ where: { id: pol.id } });
    check(dflt.document.reboot === 'never', 'a policy proposed without a rule says never (the default)', JSON.stringify(dflt.document.reboot));
    // Straight to the signer (the portal never sees it), approved, then plans under it.
    const t0 = new Date();
    const doc = { ...expiring(pol.document), policyId: hex(16), name: 'Restarts allowed', reboot: 'if_required_in_window', createdAt: t0.toISOString(), expiresAt: new Date(t0.getTime() + 86_400_000).toISOString() };
    const sub = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: doc }) });
    check(sub.status === 201, 'the signer accepts it', JSON.stringify(sub.body));
    await approvePolicy(doc.policyId, pk.olivia); const a = await approvePolicy(doc.policyId, pk.quinn);
    check(a.body?.status === 'ACTIVE', 'approved by two', JSON.stringify(a.body).slice(0, 200));
    const under = (rule) => craft(canaryJob.plan, {
      params: { ...canaryJob.plan.params, reboot: rule },
      display: { ...canaryJob.plan.display, policy: { id: doc.policyId, name: doc.name, digest: sub.body.digest }, deployment: { ...canaryJob.plan.display.deployment, id: `rb${hex(8)}` } },
    });
    const ok = await underPolicy(doc.policyId, { plan: under('if_required_in_window'), policyDigest: sub.body.digest, evidence: null });
    check(ok.status === 201 && /^[0-9a-f]{32}$/.test(ok.body?.jobId ?? ''), 'a canary plan asking to restart in the window is signed under it', JSON.stringify(ok.body));
    const less = await underPolicy(doc.policyId, { plan: under('never'), policyDigest: sub.body.digest, evidence: null });
    check(less.status === 201, 'and so is one asking for less (never)', JSON.stringify(less.body));
  }

  section('A monthly window (0.53): previewed by the portal, admitted and signed inside by the signer, refused outside');
  {
    // The window opens an hour ago today (UTC), as "N days after the nth weekday" counted from two days earlier.
    const open = new Date(Date.now() - 3600_000);
    const base = new Date(open.getTime() - 2 * 86_400_000);
    const WD = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
    const nth = Math.floor((base.getUTCDate() - 1) / 7);
    const monthly = { kind: 'monthly', week: ['first', 'second', 'third', 'fourth', 'last'][nth], weekday: WD[base.getUTCDay()], offsetDays: 2, start: hhmm(open), end: hhmm(new Date(open.getTime() + 4 * 3600_000)), timezone: 'UTC' };
    // Days 29–31 hold a fifth weekday, which is always the month's last.
    let r = await req('POST', '/patching/window-preview', { s: S.owen, body: { window: monthly, expiresInDays: 30 } });
    const occ = r.body?.data?.occurrences ?? [];
    const mine = pp.nextOccurrences(new Date(), monthly, 3, new Date(Date.now() + 30 * 86_400_000));
    check(r.status === 200 && r.body.data.valid === true && r.body.data.kind === 'monthly' && occ.length === mine.length && occ.every((o, i) => o.start === mine[i].start.toISOString()),
      'the portal previews a monthly window\'s next openings, the same instants the signer\'s function gives', msg(r));
    check(occ.length > 0 && Date.parse(occ[0].start) === Math.floor(open.getTime() / 60_000) * 60_000, 'the first opening is the one open now', JSON.stringify(occ[0]));
    r = await req('POST', '/patching/window-preview', { s: S.owen, body: { window: { ...monthly, kind: 'quarterly' } } });
    check(r.status === 200 && r.body.data.valid === false && r.body.data.occurrences.length === 0, 'an unknown window kind previews as invalid, with no openings', msg(r));
    r = await req('POST', '/patching/window-preview', { body: { window: monthly } });
    check(r.status === 401, 'the preview needs a signed-in person', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, rings: [[outsider.id]], name: 'Acme quarterly', window: { ...monthly, kind: 'quarterly' } } });
    check(r.status === 400, 'the portal refuses a policy with an unknown window kind', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, rings: [[outsider.id]], name: 'Acme on the 31st', window: { kind: 'monthly', day: 31, start: '02:00', end: '04:00', timezone: 'UTC' } } });
    check(r.status === 400, 'and a day of the month past 28', msg(r));

    // Straight to the signer, as the portal would send it.
    const t0 = new Date();
    const doc = { ...expiring(pol.document), policyId: hex(16), name: 'Monthly, two days after', window: monthly, createdAt: t0.toISOString(), expiresAt: new Date(t0.getTime() + 30 * 86_400_000).toISOString() };
    let sub = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: { ...doc, policyId: hex(16), window: { ...monthly, kind: 'quarterly' } } }) });
    check(sub.status >= 400 && sub.status < 500 && sub.body?.error === 'invalid_policy', 'the signer refuses an unknown window kind (invalid_policy)', JSON.stringify(sub.body));
    // A window whose first opening is ten days out, on a policy that expires in two.
    const later = new Date(Date.now() + 10 * 86_400_000);
    const never = { kind: 'monthly', week: ['first', 'second', 'third', 'fourth', 'last'][Math.floor((later.getUTCDate() - 1) / 7)], weekday: WD[later.getUTCDay()], offsetDays: 0, start: '01:00', end: '03:00', timezone: 'UTC' };
    sub = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: { ...doc, policyId: hex(16), window: never, expiresAt: new Date(t0.getTime() + 2 * 86_400_000).toISOString() } }) });
    check(sub.status >= 400 && sub.status < 500 && sub.body?.error === 'window_never_opens', 'the signer refuses a monthly policy whose window never opens before it expires (window_never_opens)', JSON.stringify(sub.body));
    sub = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: doc }) });
    check(sub.status === 201, 'the signer admits a monthly policy', JSON.stringify(sub.body));
    const page = await (await fetch(`${ORIGIN}/approve/policy/${doc.policyId}`)).text();
    check(page.includes('<strong>monthly</strong>') && page.includes('2 days after the') && page.includes('Next openings before it expires'), 'its approval page says monthly, in words, with the next openings', page.match(/<th>Window<\/th><td>.*?<\/td>/s)?.[0] ?? page.slice(0, 200));
    await approvePolicy(doc.policyId, pk.olivia); const a = await approvePolicy(doc.policyId, pk.quinn);
    check(a.body?.status === 'ACTIVE', 'approved by two', JSON.stringify(a.body).slice(0, 200));
    const under = (over = {}) => craft(canaryJob.plan, {
      display: { ...canaryJob.plan.display, policy: { id: doc.policyId, name: doc.name, digest: sub.body.digest }, deployment: { ...canaryJob.plan.display.deployment, id: `mo${hex(8)}` } },
      ...over,
    });
    const at = (t, h = 1) => ({ window: { notBefore: new Date(t).toISOString(), notAfter: new Date(t + h * 3600_000).toISOString() } });
    let p = await underPolicy(doc.policyId, { plan: under(at(Date.now() + 7 * 86_400_000)), policyDigest: sub.body.digest, evidence: null });
    check(p.status === 409 && p.body?.error === 'outside_window', 'a ring plan on the same weekday and hour next week (a weekly window would allow it) → outside_window', JSON.stringify(p.body));
    p = await underPolicy(doc.policyId, { plan: under(at(Date.now(), 4)), policyDigest: sub.body.digest, evidence: null });
    check(p.status === 409 && p.body?.error === 'outside_window', 'a ring plan running past the window\'s end → outside_window', JSON.stringify(p.body));
    p = await underPolicy(doc.policyId, { plan: under(at(Date.now(), 1)), policyDigest: sub.body.digest, evidence: null });
    check(p.status === 201 && /^[0-9a-f]{32}$/.test(p.body?.jobId ?? ''), 'a ring plan inside the monthly window is signed under it, with no person approving it', JSON.stringify(p.body));
  }

  section('0.62: all at once — no canary, every ring signed in the same window, nothing waits');
  {
    check(!('staging' in pol.document), 'a policy proposed without staging is a canary policy, and its document carries no staging field (0.61\'s bytes)', JSON.stringify(Object.keys(pol.document)));
    const a1 = await mkPc('PP-AAO-1', [CU, NET]), a2 = await mkPc('PP-AAO-2', [CU]), a3 = await mkPc('PP-AAO-3', [CU]);
    for (const pc of [a1, a2]) { await sleep(1100); await heartbeat(pc, { patchPosture: scan(pc) }); }
    await sleep(1100); await heartbeat(a3, { patchPosture: unsignedScan(a3) }); // an agent that cannot sign its results
    const aao = { ...body, name: 'Acme all at once', rings: [[a1.id, a2.id], [a3.id]], soakHours: 0, failureThreshold: 25, staging: 'none' };
    let r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...aao, staging: undefined } });
    check(r.status === 400 && code(r) === 'BAD_RINGS', 'an API caller that leaves staging out gets a canary policy: two computers in ring 0 → BAD_RINGS', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...aao, staging: 'later' } });
    check(r.status === 400, 'an unknown staging is refused by the portal', msg(r));
    const raw = { ...pol.document, policyId: hex(16), staging: 'sometimes', createdAt: new Date().toISOString() };
    const refused = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: raw }) });
    check(refused.status >= 400 && refused.status < 500 && refused.body?.error === 'invalid_policy', 'an unknown staging sent straight to the signer is refused (invalid_policy)', JSON.stringify(refused.body));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: aao });
    const ap = r.body?.data;
    check(r.status === 201 && ap?.status === 'AWAITING_APPROVAL' && ap.document.staging === 'none' && ap.staging === 'none',
      'an all-at-once policy: two computers in ring 0, and a computer that cannot sign its results is no reason to refuse it', msg(r));
    if (!ap) throw new Error('no all-at-once policy; stopping');
    check(!ap.document.rings[1][0].resultKey, 'the keyless computer is admitted without a result key (no result opens anything)', JSON.stringify(ap.document.rings[1][0]));
    const page = await (await fetch(ap.approvalUrl)).text();
    check(page.includes('All at once') && !page.includes('Ring 0 — canary'), 'the signer\'s approval page says All at once, and names no canary', page.slice(0, 200));
    await approvePolicy(ap.id, pk.olivia);
    const ok = await approvePolicy(ap.id, pk.quinn);
    check(ok.body?.status === 'ACTIVE', 'approved by two', JSON.stringify(ok.body).slice(0, 200));
    const both = await until('both rings', async () => {
      const jobs = await prisma.actionJob.findMany({ where: { deployment: { policyId: ap.id }, status: { notIn: SIGNED_NOT } }, include: { targets: true } });
      return jobs.some((j) => j.ring === 0) && jobs.some((j) => j.ring === 1) ? jobs : null;
    });
    check(!!both && resultsOf(a1).length === 0 && resultsOf(a3).length === 0, 'the sweep has BOTH rings signed under the policy before any computer has installed anything — ring 1 waits for nothing',
      both ? '' : JSON.stringify((await prisma.patchPolicy.findUnique({ where: { id: ap.id } }))?.lastProposal));
    if (!both) throw new Error('all at once: rings not signed; stopping');
    const j0 = both.find((j) => j.ring === 0), j1 = both.find((j) => j.ring === 1);
    check(j0.targets.length === 2 && j1.targets.length === 1 && j1.targets[0].endpointId === a3.id, 'ring 0 names both its computers, ring 1 the third', JSON.stringify(both.map((j) => [j.ring, j.targets.length])));
    const dd = await prisma.patchDeployment.findUnique({ where: { id: j0.deploymentId } });
    check(dd.staging === 'none', 'its deployment is stored as all at once (0083)', dd.staging);
    // A compromised portal: evidence offered for an all-at-once plan, or a second plan for a ring still open.
    const ev = await underPolicy(ap.id, { plan: craft(j1.plan, {}), policyDigest: ap.digest, evidence: { deploymentId: dd.id, ring: 0, targets: [] } });
    check(ev.status === 409 && ev.body?.error === 'bad_evidence', 'the signer refuses any gate evidence for an all-at-once plan (bad_evidence)', JSON.stringify(ev.body));
    const again = await underPolicy(ap.id, { plan: craft(j0.plan, {}), policyDigest: ap.digest, evidence: null });
    check(again.status === 409 && again.body?.error === 'ring_already_signed', 'and a second plan for a ring still open (ring_already_signed)', JSON.stringify(again.body));
    const stranger = await underPolicy(ap.id, { plan: craft(j1.plan, { targets: [{ ...j1.plan.targets[0], endpointId: outsider.id, hostname: 'PP-OUTSIDER', rustdeskId: outsider.rid, deviceSecretSha256: sha(outsider.secret) }] }), policyDigest: ap.digest, evidence: null });
    check(stranger.status === 409 && stranger.body?.error !== 'bad_evidence' && /computer|ring_already/.test(stranger.body?.error ?? ''), 'a computer the policy does not name is still refused', JSON.stringify(stranger.body));
    for (const pc of [a1, a2, a3]) {
      const c = await cycle(pc);
      check(c.outs[0]?.updates?.find((x) => x.kb === 'KB5046001')?.state === 'installed', `${pc.hostname} installs the CU`, JSON.stringify(c.outs[0]));
    }
    for (const pc of [a1, a2, a3]) await rescan(pc);
    const done = await until('completed', async () => (await req('GET', `/patching/deployments/${dd.id}`, { s: S.owen, business: acme.id })).body?.data?.status === 'COMPLETED', 15_000);
    check(!!done, 'the all-at-once deployment completes once every computer has reported');
  }

  section('0.62: a one-off deployment all at once — every ring requestable now, in any order');
  {
    const d1 = await mkPc('PP-DEP-1', [CU]), d2 = await mkPc('PP-DEP-2', [CU]), d3 = await mkPc('PP-DEP-3', [CU]);
    for (const pc of [d1, d2, d3]) { await sleep(1100); await heartbeat(pc, { patchPosture: scan(pc) }); }
    const dep0 = { businessId: acme.id, name: 'Acme all at once by hand', updates: [id(CU)], rings: [[d1.id, d2.id], [d3.id]], soakHours: 0, failureThreshold: 25, windowHours: 8 };
    let r = await req('POST', '/patching/deployments', { s: S.owen, business: acme.id, body: dep0 });
    check(r.status === 400 && code(r) === 'BAD_RINGS', 'left out, staging is canary: two computers in ring 0 → BAD_RINGS', msg(r));
    r = await req('POST', '/patching/deployments', { s: S.owen, business: acme.id, body: { ...dep0, staging: 'none' } });
    const d = r.body?.data;
    check(r.status === 201 && d?.staging === 'none' && JSON.stringify(d.next.requestable) === '[0,1]', 'created all at once: both rings requestable at once', msg(r));
    if (!d) throw new Error('no all-at-once deployment; stopping');
    const q1 = await req('POST', `/patching/deployments/${d.id}/rings/1/request`, { s: S.owen, business: acme.id, body: { reason: 'Patch Tuesday' } });
    check(q1.status === 201 && q1.body?.data?.job?.status === 'AWAITING_APPROVAL', 'ring 1 can be requested first — it waits for no canary', msg(q1));
    const q0 = await req('POST', `/patching/deployments/${d.id}/rings/0/request`, { s: S.owen, business: acme.id, body: { reason: 'Patch Tuesday' } });
    check(q0.status === 201, 'and ring 0 alongside it', msg(q0));
    const q1b = await req('POST', `/patching/deployments/${d.id}/rings/1/request`, { s: S.owen, business: acme.id, body: { reason: 'twice' } });
    check(q1b.status === 409 && code(q1b) === 'RING_GATE', 'but not a ring that is already running', msg(q1b));
    for (const j of [q0.body?.data?.job, q1.body?.data?.job]) { await approveJob(j.id, pk.olivia); await approveJob(j.id, pk.quinn); }
    for (const pc of [d1, d2, d3]) {
      const c = await cycle(pc);
      check(c.outs[0]?.updates?.find((x) => x.kb === 'KB5046001')?.state === 'installed', `${pc.hostname} installs the CU`, JSON.stringify(c.outs[0]));
    }
    for (const pc of [d1, d2, d3]) await rescan(pc);
    const done = await until('completed', async () => (await req('GET', `/patching/deployments/${d.id}`, { s: S.owen, business: acme.id })).body?.data?.status === 'COMPLETED', 15_000);
    check(!!done, 'the deployment completes with no canary confirmed effective');
  }

  section('0.237 (§233): nothing to install because Windows no longer receives security updates — the policy and the device say so');
  {
    // Out of servicing, Windows Update offers no security update; what it still
    // offers (Defender definitions here) is not a class this policy installs.
    const DEFS = 'e0789628-ce08-4437-be74-2495b842f43b';
    const DEF = u('5a1b2c3d-0000-4000-8000-000000000021', 1, 'KB2267602', 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602', DEFS, 'Definition Updates');
    const old = await mkPc('PP-EOS-21H2', [DEF]), cur = await mkPc('PP-EOS-25H2', [DEF]);
    for (const pc of [old, cur]) { await sleep(1100); await heartbeat(pc, { patchPosture: scan(pc) }); }
    const inv = async (pc, osCaption, osBuild) => prisma.endpointInventory.upsert({ where: { endpointId: pc.id }, create: { endpointId: pc.id, osCaption, osBuild, collectedAt: new Date() }, update: { osCaption, osBuild, collectedAt: new Date() } });
    await inv(old, 'Microsoft Windows 11 Pro', '22000');
    await inv(cur, 'Microsoft Windows 11 Pro', '26200');
    let r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, name: 'Acme EOS check', rings: [[old.id, cur.id]], staging: 'none', soakHours: 0, failureThreshold: 25 } });
    const eos = r.body?.data;
    check(r.status === 201 && !!eos, 'an all-at-once policy over a 21H2 computer and a 25H2 computer', msg(r));
    if (!eos) throw new Error('no EOS policy; stopping');
    await approvePolicy(eos.id, pk.olivia);
    const ok = await approvePolicy(eos.id, pk.quinn);
    check(ok.body?.status === 'ACTIVE', 'approved by two', JSON.stringify(ok.body).slice(0, 200));
    const lp = await until('nothing_to_install', async () => {
      const p = await prisma.patchPolicy.findUnique({ where: { id: eos.id } });
      return p?.lastProposal?.code === 'nothing_to_install' ? p.lastProposal : null;
    });
    check(!!lp && /^Windows Update offers the 2 ready computer\(s\) nothing this policy installs\. 1 of them run Windows that no longer receives security updates/.test(lp.message),
      'the window finds nothing to install, and says one of the two runs Windows out of servicing', JSON.stringify(lp));
    check(!!lp && lp.message.includes('PP-EOS-21H2') && lp.message.includes('2023-10-10') && !lp.message.includes('PP-EOS-25H2'),
      'it names the 21H2 computer and the date its updates ended, and not the supported one', lp?.message ?? '');
    check(lp?.outOfServicing?.length === 1 && lp.outOfServicing[0].endpointId === old.id && lp.outOfServicing[0].endsOn === '2023-10-10',
      'lastProposal.outOfServicing lists it, for the console', JSON.stringify(lp?.outOfServicing));
    check(lp?.ok === true && !(await prisma.patchDeployment.findFirst({ where: { policyId: eos.id } })), 'still an ok outcome with no deployment: nothing was wrongly proposed', JSON.stringify(lp));
    const dev = async (pc) => (await req('GET', `/endpoints/${pc.id}/patches`, { s: S.owen, business: acme.id })).body?.data?.osSupport;
    const a = await dev(old), b = await dev(cur);
    check(a?.state === 'critical' && a.endsOn === '2023-10-10' && /stopped receiving security updates/.test(a.detail), "the 21H2 computer's Patching view: Windows support ended", JSON.stringify(a));
    check(b?.state === 'healthy', "the 25H2 computer's: supported", JSON.stringify(b));
    await req('POST', `/patching/policies/${eos.id}/revoke`, { s: S.owenF, business: acme.id, body: { reason: 'e2e: EOS check done' } });
  }

  section('0.245 (§242): a feature upgrade policy — separate, explicit, approved like any policy, judged on reported facts, never run');
  {
    const UPGC = '3689bdc8-b205-4af4-8d4a-a63924c5e9d5';
    const W11 = u('5a1b2c3d-0000-4000-8000-000000000031', 1, undefined, 'Feature update to Windows 11, version 24H2', UPGC, 'Upgrades', { rebootBehavior: 1, sizeBytes: 4000 << 20 });
    delete W11.kb;
    const ready = await mkPc('PP-W10-READY', [CU, W11]), second = await mkPc('PP-W10-SECOND', [W11]), bare = await mkPc('PP-W10-NOFACTS', [W11]);
    for (const pc of [ready, second, bare]) { await sleep(1100); await heartbeat(pc, { patchPosture: scan(pc) }); }
    const facts = async (pc) => {
      const live = { osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', osArch: '64-bit', cpuCores: 4, cpuMhz: 2800, collectedAt: new Date(), memoryTotalMb: 16000, systemDiskTotalMb: 476000, systemDiskFreeMb: 120000, liveSampledAt: new Date() };
      await prisma.endpointInventory.upsert({ where: { endpointId: pc.id }, create: { endpointId: pc.id, ...live }, update: live });
      await prisma.diagnosticRun.create({ data: { endpointId: pc.id, tenantId: tenant.id, customerId: acme.id, key: 'secure_boot_tpm', status: 'COMPLETED', completedAt: new Date(), expiresAt: new Date(Date.now() + 3600_000), result: { secureBoot: 'on', secureBootError: null, tpm: { read: true, present: true, ready: true, enabled: true, activated: true, manufacturer: 'IFX', specVersion: '2.0, 0, 1.59', error: null } } } });
    };
    await facts(ready); await facts(second);
    // The no-facts computer has its inventory but no Secure Boot and TPM check: unknown, so not eligible.
    await prisma.endpointInventory.upsert({ where: { endpointId: bare.id }, create: { endpointId: bare.id, osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', collectedAt: new Date() }, update: { osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', collectedAt: new Date() } });

    // A second business, for tenant scoping.
    const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PP Birch ${sfx}` } });
    created.businesses.push(birch.id);
    const bob = await mkUser('bob-birch-owner');
    await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id, capabilities: [] } });
    const bobS = await stepUp(await login(bob.email));

    // Ordinary policies never pick up a feature update, even one Windows Update offers.
    let r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, name: 'Acme with Upgrades', rings: [[ready.id]], staging: 'none', allow: { classifications: [SEC, UPGC] } } });
    check(r.status === 400, 'an ordinary policy naming the Upgrades class beside Security Updates is refused', msg(r));
    r = await req('POST', '/patching/policies', { s: S.owenF, business: acme.id, body: { ...body, name: 'Acme ordinary, upgrade offered', rings: [[ready.id]], staging: 'none', soakHours: 0, failureThreshold: 25, allow: { classifications: [SEC, UPD] } } });
    const ord = r.body?.data;
    check(r.status === 201 && ord?.kind === 'patch' && !ord.featureUpgrade, 'an ordinary policy over a computer Windows Update offers the Windows 11 upgrade to', msg(r));
    if (!ord) throw new Error('no ordinary policy; stopping');
    await approvePolicy(ord.id, pk.olivia); await approvePolicy(ord.id, pk.quinn);
    const od = await until('ordinary deployment', async () => prisma.patchDeployment.findFirst({ where: { policyId: ord.id } }));
    const ups = (od?.updates ?? []).map((x) => x.updateId);
    check(!!od && ups.includes(CU.updateId) && !ups.includes(W11.updateId), 'its window\'s deployment carries the cumulative update and never the feature update', JSON.stringify(od?.updates ?? (await prisma.patchPolicy.findUnique({ where: { id: ord.id } }))?.lastProposal));
    await req('POST', `/patching/policies/${ord.id}/revoke`, { s: S.owenF, business: acme.id, body: { reason: 'e2e: ordinary check done' } });

    const fu = { businessId: acme.id, name: 'Acme to Windows 11', release: '24H2', computers: [ready.id, second.id], window, reboot: 'if_required_in_window', expiresInDays: 30, reason: 'Windows 10 is out of servicing' };
    r = await req('POST', '/patching/feature-upgrades', { s: S.owen, business: acme.id, body: fu });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'creating a feature upgrade policy needs a fresh sign-in, as any policy', msg(r));
    r = await req('POST', '/patching/feature-upgrades', { s: S.owenF, business: acme.id, body: { ...fu, neverExpires: true } });
    check(r.status === 400, '"never expires" is not offered for a feature upgrade policy', msg(r));
    r = await req('POST', '/patching/feature-upgrades', { s: S.owenF, business: acme.id, body: { ...fu, allow: { classifications: [SEC] } } });
    check(r.status === 400, 'nor is an update filter: its document names the Upgrades class alone', msg(r));
    r = await req('POST', '/patching/feature-upgrades', { s: S.owenF, business: acme.id, body: { ...fu, release: '23H2' } });
    check(r.status === 400, 'a release outside the supported targets is refused', msg(r));
    r = await req('POST', '/patching/feature-upgrades', { s: S.owenF, business: acme.id, body: { ...fu, computers: [ready.id, bare.id] } });
    const inel = JSON.stringify(r.body);
    check(r.status === 409 && code(r) === 'FEATURE_UPGRADE_INELIGIBLE' && inel.includes('PP-W10-NOFACTS: ') && !inel.includes('PP-W10-READY: ') && /TPM 2\.0: unknown/.test(inel),
      'a computer whose TPM and Secure Boot were never read is refused, with the reason: unknown is not eligible', msg(r));
    check(!(await prisma.patchPolicy.findFirst({ where: { customerId: acme.id, kind: 'feature_upgrade' } })), 'and nothing was proposed for the others either');
    r = await req('POST', '/patching/feature-upgrades', { s: bobS, business: birch.id, body: { ...fu, businessId: birch.id } });
    check(r.status === 404 || r.status === 403, 'another business\'s owner cannot name Acme\'s computers (tenant scoping)', msg(r));
    r = await req('POST', '/patching/feature-upgrades', { s: bobS, business: acme.id, body: fu });
    check(r.status === 404 || r.status === 403, '…nor propose one for Acme at all', msg(r));

    r = await req('POST', '/patching/feature-upgrades', { s: S.owenF, business: acme.id, body: fu });
    const fpol = r.body?.data;
    check(r.status === 201 && fpol?.status === 'AWAITING_APPROVAL' && fpol.kind === 'feature_upgrade' && fpol.featureUpgrade?.release === '24H2' && JSON.stringify(fpol.document.allow) === JSON.stringify({ classifications: [UPGC] }) && fpol.document.staging === 'none',
      'two eligible computers: the feature upgrade policy is proposed and awaits two approvals on the signer', msg(r));
    if (!fpol) throw new Error('no feature upgrade policy; stopping');
    check((await prisma.patchPolicyComputer.count({ where: { policyId: fpol.id } })) === 0, 'it holds no computer\'s patching (no member rows): the ordinary policy that patches them is untouched');
    const fpage = await (await fetch(fpol.approvalUrl)).text();
    check(/Feature upgrade policy: Acme to Windows 11/.test(fpage) && fpage.includes('Windows 11, version 24H2') && fpage.includes('not yet been validated on a real computer'), 'the signer\'s approval page says feature upgrade, the target, and that nothing runs under it', fpage.slice(0, 300));
    r = await req('POST', '/patching/feature-upgrades', { s: S.owenF, business: acme.id, body: { ...fu, name: 'Acme to Windows 11 again', computers: [ready.id] } });
    check(r.status === 409 && code(r) === 'COMPUTER_IN_POLICY', 'one feature upgrade policy per computer', msg(r));
    const pl = await req('GET', `/patching/policies?businessId=${acme.id}`, { s: S.owen, business: acme.id });
    const fl = await req('GET', `/patching/feature-upgrades?businessId=${acme.id}`, { s: S.owen, business: acme.id });
    check(!(pl.body?.data ?? []).some((x) => x.id === fpol.id) && (fl.body?.data ?? []).some((x) => x.id === fpol.id && /not yet been validated/.test(x.unvalidated)), 'it is listed with feature upgrades, not with patch policies', msg(fl));
    const peek = await req('GET', `/patching/policies/${fpol.id}`, { s: bobS, business: birch.id });
    check(peek.status === 404, 'another business cannot read it (tenant scoping)', msg(peek));
    const el = await req('GET', `/patching/feature-upgrades/eligibility?businessId=${acme.id}&release=24H2`, { s: S.owen, business: acme.id });
    const byId = Object.fromEntries((el.body?.data?.computers ?? []).map((c) => [c.endpointId, c]));
    check(el.status === 200 && byId[ready.id]?.eligible === true && byId[ready.id].outOfServicing?.endsOn === '2025-10-14' && byId[bare.id]?.eligible === false && byId[bare.id].checks.find((c) => c.id === 'tpm')?.state === 'unknown',
      'the eligibility read: the ready computer eligible and highlighted out of servicing, the other unknown and so not eligible', msg(el));
    const elB = await req('GET', `/patching/feature-upgrades/eligibility?businessId=${acme.id}&release=24H2`, { s: bobS, business: birch.id });
    check(elB.status >= 400 || (elB.body?.data?.computers ?? []).length === 0, 'another business reads nothing of Acme\'s computers (tenant scoping)', msg(elB));

    // Between proposal and approval the second computer's TPM reading is gone: at the window it is refused, with the reason.
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: second.id, key: 'secure_boot_tpm' } });
    await approvePolicy(fpol.id, pk.olivia);
    const fa = await approvePolicy(fpol.id, pk.quinn);
    check(fa.body?.status === 'ACTIVE', 'approved by two on the signer', JSON.stringify(fa.body).slice(0, 200));
    const flp = await until('judged', async () => { const p = await prisma.patchPolicy.findUnique({ where: { id: fpol.id } }); return p?.lastProposal?.code === 'feature_upgrade_unvalidated' ? p.lastProposal : null; });
    const fc = Object.fromEntries((flp?.featureUpgrade?.computers ?? []).map((c) => [c.endpointId, c]));
    check(!!flp && flp.ok === false && fc[ready.id]?.eligible === true && fc[ready.id].outOfServicing?.endsOn === '2025-10-14' && fc[second.id]?.eligible === false && fc[second.id].reasons.some((x) => /TPM 2\.0: unknown/.test(x)),
      'in its window: the ready computer judged eligible, the other refused with its reason, and the outcome is "not yet validated on a real computer"', JSON.stringify(flp));
    check(!!flp && /Nothing is proposed: Installing a feature update has not yet been validated on a real computer/.test(flp.message), 'the recorded message says so in words', flp?.message ?? '');
    await sleep(4500);
    check(!(await prisma.patchDeployment.findFirst({ where: { policyId: fpol.id } })) && (await prisma.actionJob.count({ where: { deployment: { policyId: fpol.id } } })) === 0 && (await prisma.patchPolicyRestart.count({ where: { policyId: fpol.id } })) === 0,
      'no deployment, no plan and no restart under it, sweep after sweep');
    const forged = await underPolicy(fpol.id, { plan: craft(canaryJob.plan, { display: { ...canaryJob.plan.display, policy: { id: fpol.id, name: fpol.name, digest: fpol.digest } } }), policyDigest: fpol.digest, evidence: null });
    check(forged.status === 409 && forged.body?.error === 'feature_upgrade_unvalidated', 'a plan a compromised portal posts under it is refused by the signer → feature_upgrade_unvalidated', JSON.stringify(forged.body));
    const audits = await prisma.activityLog.findMany({ where: { resourceId: fpol.id }, select: { action: true, metadata: true } });
    check(audits.some((a) => a.action === 'PATCH_POLICY_CREATED' && a.metadata?.kind === 'feature_upgrade' && a.metadata?.featureUpgrade?.release === '24H2')
      && audits.some((a) => a.action === 'PATCH_POLICY_REFUSED' && a.metadata?.code === 'feature_upgrade_unvalidated'), 'audit: created as a feature upgrade, and its window refused as unvalidated', JSON.stringify(audits.map((a) => a.action)));
    r = await req('POST', `/patching/policies/${fpol.id}/revoke`, { s: S.owenF, business: acme.id, body: { reason: 'e2e: feature upgrade check done' } });
    check(r.status === 200 && r.body.data.status === 'REVOKED' && r.body.data.signerConfirmedRevocation === true, 'it is revoked like any policy, and the signer confirms', msg(r));
  }

  section('0.255.1 (pm.user-deferral-sweep-e2e): the sweep with notices on — waits for the person, leaves a deferred device out, holds the ring on a deferred canary, waits in the restart window, forces at the deadline');
  {
    // Seven synthetic computers of their own, in two new policies approved like
    // any other: N notifies before installs (two deferrals of 4 hours, a 48-hour
    // deadline, hold until the deadline when no one could be notified); R
    // notifies before restarts in a restart window open now (go ahead when no
    // one could be notified) and has nothing to install. The tray is the signed
    // tray host's side of POST /tray/status and /tray/notice, with the device
    // secret and the session's account. Time moves by shifting a notice's own
    // timestamps back (as e2e-user-deferral.mjs does), never the clock.
    const USER = 'ACME\\alice';
    const NOTICE_ACTIONS = ['windows.update.install@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1'];
    const hbN = (pc, extra = {}) => heartbeat(pc, { agentActions: NOTICE_ACTIONS, agentVersion: '0.253.0', ...extra });
    const cycleN = async (pc) => {
      const hb = await hbN(pc, { patchPosture: scan(pc) });
      const got = hb.body?.data?.actions ?? [];
      const outs = got.map((d) => runAgent(pc, d.jobId, d.envelope));
      const hb2 = await hbN(pc, { actionResults: resultsOf(pc), patchPosture: scan(pc) });
      clearAcked(pc, hb2.body?.data?.actionAcks);
      return { delivered: got, outs };
    };
    const rescanN = async (pc) => { await sleep(1100); return hbN(pc, { patchPosture: scan(pc) }); };
    const tray = {
      status: (pc, user = USER) => req('POST', '/tray/status', { body: { rustdeskId: pc.rid, agentSecret: pc.secret, ...(user ? { localUser: user } : {}) } }),
      answer: (pc, noticeId, round, answer) => req('POST', '/tray/notice', { body: { rustdeskId: pc.rid, agentSecret: pc.secret, localUser: USER, noticeId, round, answer } }),
    };
    /** The open notice of one computer and kind. */
    const openNotice = (pc, kind = 'install') => prisma.patchUserNotice.findFirst({ where: { endpointId: pc.id, kind, resolvedAt: null } });
    /** The person, through the tray: shown, then their answer. */
    const person = async (pc, answer, kind = 'install') => {
      const st = await tray.status(pc);
      const n = st.body?.data?.notice;
      if (!n || n.kind !== kind) return { offered: n ?? null, status: st.status };
      const shown = await tray.answer(pc, n.id, n.round, 'shown');
      const a = await tray.answer(pc, n.id, n.round, answer);
      return { offered: n, shown: shown.body?.data, answer: a.body?.data, status: a.status, code: code(a) };
    };
    /** Move a notice (and its deferrals) back in time by `min` minutes: one update, so a sweep never sees half of it. */
    const ageNotice = async (id, min) => {
      const ms = min * 60_000;
      const n = await prisma.patchUserNotice.findUnique({ where: { id } });
      const back = (d) => (d ? new Date(d.getTime() - ms) : d);
      await prisma.patchUserNotice.update({ where: { id }, data: {
        issuedAt: back(n.issuedAt), roundStartedAt: back(n.roundStartedAt), deadlineAt: back(n.deadlineAt), deferredUntil: back(n.deferredUntil),
        shownAt: back(n.shownAt), continuedAt: back(n.continuedAt), notNotifiedAt: back(n.notNotifiedAt),
      } });
      for (const d of await prisma.patchUserDeferral.findMany({ where: { noticeId: id } })) await prisma.patchUserDeferral.update({ where: { id: d.id }, data: { at: back(d.at), until: back(d.until) } });
    };
    // Postgres keeps a jsonb object's keys in its own order.
    const canon = (o) => JSON.stringify(o && typeof o === 'object' ? Object.fromEntries(Object.entries(o).sort(([x], [y]) => x.localeCompare(y))) : o);
    const last = async (pid) => (await prisma.patchPolicy.findUnique({ where: { id: pid } }))?.lastProposal ?? null;
    const lastIs = (pid, codeWanted, ring) => until(`lastProposal ${codeWanted}`, async () => { const l = await last(pid); return l?.code === codeWanted && (ring === undefined || l.ring === ring) ? l : null; });
    const audits = (action, endpointId) => prisma.activityLog.findMany({ where: { action, resourceId: endpointId }, orderBy: { createdAt: 'asc' } });
    const jobOf = (depId, ring) => prisma.actionJob.findFirst({ where: { deploymentId: depId, ring, status: { notIn: SIGNED_NOT } }, include: { targets: true } });

    const nc = await mkPc('UN-CANARY', [CU], {}, 'signed', { updateChannel: 'signed' });
    const na = await mkPc('UN-R1-A', [CU], {}, 'signed', { updateChannel: 'signed' });
    const nb = await mkPc('UN-R1-B', [CU], {}, 'signed', { updateChannel: 'signed' });
    const nd = await mkPc('UN-R2-D', [CU], {}, 'signed', { updateChannel: 'signed' });
    const ne = await mkPc('UN-R2-E', [CU], {}, 'signed', { updateChannel: 'signed' });
    const nr1 = await mkPc('UN-RESTART-1', [NET], {}, 'signed', { updateChannel: 'signed' });
    const nr2 = await mkPc('UN-RESTART-2', [NET], {}, 'signed', { updateChannel: 'signed' });
    const mine = [nc, na, nb, nd, ne, nr1, nr2];
    for (const pc of mine) await hbN(pc, { patchPosture: scan(pc) });
    const fresh = async () => { for (const pc of mine) await hbN(pc); };

    const t = new Date();
    const open = { days: ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'], start: hhmm(new Date(t.getTime() - 3600_000)), end: hhmm(new Date(t.getTime() + 3 * 3600_000)), timezone: 'UTC' };
    const NOTICE_N = { install: true, restart: false, maxDeferrals: 2, deferralMinutes: 240, deadlineHours: 48, whenNotNotified: 'hold_until_deadline' };
    const NOTICE_R = { install: false, restart: true, maxDeferrals: 2, deferralMinutes: 240, deadlineHours: 48, whenNotNotified: 'proceed' };
    // A sign-in of its own (its own address): the sections before have used up S.owen's per-minute budget on POST /patching/policies.
    S.owenN = await stepUp(await login(owen.email));
    let r = await req('POST', '/patching/policies', { s: S.owenN, business: acme.id, body: {
      businessId: acme.id, name: 'Acme, the person is asked first', rings: [[nc.id], [na.id, nb.id], [nd.id, ne.id]], allow: { classifications: [SEC] },
      soakHours: 0, failureThreshold: 0, window: open, reason: 'Notices before installs, with deferral', neverExpires: true, userNotice: NOTICE_N,
    } });
    const polN = r.body?.data;
    check(r.status === 201 && polN?.status === 'AWAITING_APPROVAL', 'policy N (notices before installs, hold until the deadline when no one could be notified) is proposed', msg(r));
    const rowN = await prisma.patchPolicy.findUnique({ where: { id: polN?.id ?? '' } });
    check(canon(rowN?.userNotice) === canon(NOTICE_N) && !('userNotice' in (polN?.document ?? {})), 'its setting is kept on the policy row, not in the document the signer signs', JSON.stringify({ row: rowN?.userNotice, doc: Object.keys(polN?.document ?? {}) }));
    r = await req('POST', '/patching/policies', { s: S.owenN, business: acme.id, body: {
      businessId: acme.id, name: 'Acme restarts, the person is asked first', rings: [[nr1.id], [nr2.id]], allow: { classifications: [SEC] },
      soakHours: 0, failureThreshold: 0, window: open, restart: { rule: 'always', window: open }, reason: 'Notices before restarts', neverExpires: true, userNotice: NOTICE_R,
    } });
    const polR = r.body?.data;
    check(r.status === 201 && polR?.document?.restart?.rule === 'always', 'policy R (a maintenance restart in a window open now, notices before restarts, go ahead when no one could be notified) is proposed', msg(r));
    if (!polN?.id || !polR?.id) throw new Error('the notice policies were not proposed; stopping');
    for (const p of [polN, polR]) { await approvePolicy(p.id, pk.olivia); const a = await approvePolicy(p.id, pk.quinn); check(a.body?.status === 'ACTIVE', `"${p.name}" is approved by two and ACTIVE`, JSON.stringify(a.body).slice(0, 200)); }

    // ── A ring waits for the person; a deferred canary holds it ──────────────
    let l = await lastIs(polN.id, 'awaiting_person', 0);
    const depN = l ? await prisma.patchDeployment.findUnique({ where: { id: l.deploymentId } }) : null;
    check(!!l && /Ring 0 waits for the person at 1 device\(s\)/.test(l.message) && /UN-CANARY/.test(l.message), 'the sweep starts the deployment and ring 0 waits: awaiting_person, naming the canary', JSON.stringify(l ?? await last(polN.id)));
    if (!depN) throw new Error('no deployment under policy N; stopping');
    let nN = await openNotice(nc);
    check(!!nN && nN.policyId === polN.id && nN.deferrals === 0 && !nN.shownAt && Math.abs(nN.deadlineAt - nN.issuedAt - 48 * 3600_000) < 1000, 'one notice is open for the canary, under policy N, deadline 48 hours after it was issued', JSON.stringify(nN));
    await sleep(4500);
    check(!(await prisma.actionJob.findFirst({ where: { deploymentId: depN.id } })) && (await prisma.patchUserNotice.count({ where: { endpointId: nc.id } })) === 1, 'while it waits, several sweeps sign nothing and issue no second notice');
    const anon = await tray.status(nc, null);
    check(anon.status === 200 && anon.body?.data?.notice === null, 'a tray that names no Windows account is offered no notice');
    let p = await person(nc, 'defer');
    check(p.offered?.id === nN?.id && p.offered.kind === 'install' && p.offered.round === 0 && p.offered.deferralsLeft === 2 && p.answer?.recorded === 'defer', 'the person at the canary is shown the notice (2 deferrals left) and puts it off', JSON.stringify(p));
    l = await lastIs(polN.id, 'canary_deferred', 0);
    check(!!l && l.ok === false && /The canary, UN-CANARY: Deferred by the person at the device until/.test(l.message) && /\(1 of 2\)/.test(l.message), 'a deferred canary holds the ring: canary_deferred, with the deferral and its count', JSON.stringify(l ?? await last(polN.id)));
    check(!(await prisma.actionJob.findFirst({ where: { deploymentId: depN.id } })), '…and nothing is signed: the canary is never left out');
    // record() saves lastProposal before writing the refusal audit.
    const heldRing = await until('canary deferral audit', async () =>
      (await audits('PATCH_POLICY_REFUSED', polN.id)).some(({ metadata }) =>
        metadata?.code === 'canary_deferred' && metadata.deploymentId === depN.id && metadata.ring === 0), 10_000);
    check(!!heldRing && (await audits('PATCH_USER_DEFERRED', nc.id)).length === 1, 'the deferral is audited, and so is the held ring (PATCH_POLICY_REFUSED canary_deferred)');

    // The four hours pass: a new round starts, and the person goes ahead.
    await ageNotice(nN.id, 241);
    await fresh();
    l = await lastIs(polN.id, 'awaiting_person', 0);
    check(!!l, 'when the deferral ends a new round starts: the ring waits for the person again', JSON.stringify(await last(polN.id)));
    p = await person(nc, 'continue');
    check(p.offered?.round === 1 && p.offered.deferralsLeft === 1 && p.answer?.recorded === 'continue', 'round 1 is offered (1 deferral left) and the person chooses to go ahead', JSON.stringify(p));
    const j0 = await until('ring 0', () => jobOf(depN.id, 0));
    check(!!j0 && j0.targets.length === 1 && j0.targets[0].endpointId === nc.id, 'the canary\'s plan is signed under the policy at once', JSON.stringify(await last(polN.id)));
    nN = await prisma.patchUserNotice.findUnique({ where: { id: nN.id } });
    check(nN?.resolution === 'continued' && !!nN.resolvedAt, 'its notice is closed: the person chose to go ahead', JSON.stringify(nN));
    if (!j0) throw new Error('no canary plan under policy N; stopping');
    const c0 = await cycleN(nc);
    check(c0.outs[0]?.updates?.find((x) => x.kb === 'KB5046001')?.state === 'installed', 'the canary installs the CU', JSON.stringify(c0.outs[0]));
    await rescanN(nc);

    // ── A deferred device is left out of the signed plan ────────────────────
    await fresh();
    l = await lastIs(polN.id, 'awaiting_person', 1);
    check(!!l && /Ring 1 waits for the person at 2 device\(s\)/.test(l.message), 'the canary effective, ring 1 waits for the person at both its devices', JSON.stringify(await last(polN.id)));
    const pa = await person(na, 'defer');
    const pb = await person(nb, 'continue');
    check(pa.answer?.recorded === 'defer' && pb.answer?.recorded === 'continue', 'UN-R1-A\'s person defers; UN-R1-B\'s goes ahead', JSON.stringify({ pa, pb }));
    const j1 = await until('ring 1', () => jobOf(depN.id, 1));
    check(!!j1 && j1.targets.length === 1 && j1.targets[0].endpointId === nb.id && !j1.plan.targets.some((x) => x.endpointId === na.id), 'ring 1\'s signed plan names UN-R1-B alone: the deferred device is not in it', JSON.stringify({ targets: j1?.plan?.targets?.map((x) => x.hostname), last: await last(polN.id) }));
    // The signed job becomes visible before the policy records its result.
    l = await lastIs(polN.id, 'signed', 1);
    check(l?.code === 'signed' && /leaving out 1 computer\(s\) not ready/.test(l.message), 'the policy page says ring 1 was signed, leaving one device out', JSON.stringify(l));
    const req1 = (await prisma.activityLog.findMany({ where: { action: 'PATCH_RING_REQUESTED', resourceId: depN.id } })).find((a) => a.metadata?.ring === 1);
    check(/^Deferred by the person at the device until /.test(req1?.metadata?.excluded?.[na.id] ?? ''), 'the ring request\'s audit row records UN-R1-A left out, and why', JSON.stringify(req1?.metadata));
    check(!!(await openNotice(na)) && (await openNotice(na)).deferrals === 1, 'UN-R1-A\'s notice stays open, deferred once: it is offered the next deployment');
    if (j1) { const c1 = await cycleN(nb); check(c1.outs[0]?.updates?.find((x) => x.kb === 'KB5046001')?.state === 'installed', 'UN-R1-B installs the CU', JSON.stringify(c1.outs[0])); await rescanN(nb); }

    // ── Not notified, under "hold until the deadline"; then the deadline ─────
    await fresh();
    l = await lastIs(polN.id, 'awaiting_person', 2);
    check(!!l && /Ring 2 waits for the person at 2 device\(s\)/.test(l.message), 'ring 2 waits for the person at both its devices', JSON.stringify(await last(polN.id)));
    const pd = await person(nd, 'defer');
    check(pd.answer?.recorded === 'defer', 'UN-R2-D\'s person defers', JSON.stringify(pd));
    const nE = await openNotice(ne);
    check(!!nE && !nE.shownAt, 'no one is signed in at UN-R2-E: its notice is never shown', JSON.stringify(nE));
    await ageNotice(nE.id, 16); // its 15-minute round ends with no tray having shown it
    await fresh();
    l = await lastIs(polN.id, 'ring_deferred', 2);
    check(!!l && /No device in ring 2 can be planned now/.test(l.message), 'both left out (one deferred, one held as not notified): ring_deferred, and nothing signed', JSON.stringify(await last(polN.id)));
    check(!(await jobOf(depN.id, 2)), '…no ring 2 plan exists');
    let rowE = await prisma.patchUserNotice.findUnique({ where: { id: nE.id } });
    check(!!rowE?.notNotifiedAt && !rowE.resolvedAt && /no tray in a signed-in session showed the notice within 15 minutes/.test(rowE.notNotifiedReason ?? ''), 'UN-R2-E is recorded "not notified", with the reason, and held (the notice stays open), never "notified"', JSON.stringify(rowE));
    await sleep(4500);
    const nn = await audits('PATCH_USER_NOT_NOTIFIED', ne.id);
    check(nn.length === 1 && nn[0].metadata?.then === 'hold_until_deadline', 'audited once, however many sweeps see it, with the policy\'s choice: hold until the deadline', JSON.stringify(nn.map((a) => a.metadata)));
    // Forty-eight hours pass.
    const nD = await openNotice(nd);
    await ageNotice(nD.id, 49 * 60); await ageNotice(nE.id, 49 * 60);
    await fresh();
    const j2 = await until('ring 2', () => jobOf(depN.id, 2));
    check(!!j2 && j2.targets.length === 2 && [nd.id, ne.id].every((x) => j2.targets.some((tt) => tt.endpointId === x)), 'at the deadline both are in the next plan: ring 2 is signed with UN-R2-D and UN-R2-E', JSON.stringify({ targets: j2?.targets?.map((x) => x.endpointId), last: await last(polN.id) }));
    const fd = await audits('PATCH_FORCED_AFTER_DEADLINE', nd.id), fe = await audits('PATCH_FORCED_AFTER_DEADLINE', ne.id);
    check(fd.length === 1 && fd[0].metadata?.deferrals === 1 && fd[0].metadata?.everNotified === true && fd[0].metadata?.policyId === polN.id, 'UN-R2-D is audited as forced after the deadline: deferred once, notified', JSON.stringify(fd.map((a) => a.metadata)));
    check(fe.length === 1 && fe[0].metadata?.everNotified === false && fe[0].metadata?.notifiedThisRound === false, 'UN-R2-E is audited as forced after the deadline, never notified', JSON.stringify(fe.map((a) => a.metadata)));
    rowE = await prisma.patchUserNotice.findUnique({ where: { id: nE.id } });
    check(rowE?.resolution === 'deadline' && (await prisma.patchUserNotice.findUnique({ where: { id: nD.id } }))?.resolution === 'deadline', 'both notices are closed "deadline"');
    const late = await tray.answer(nd, nD.id, 1, 'defer');
    check(late.status === 409 && code(late) === 'NOTICE_CLOSED', 'a deferral asked for after the deadline is refused (NOTICE_CLOSED)', msg(late));
    const pr = (await audits('PATCH_USER_DEFERRED', na.id)).concat(await audits('PATCH_USER_DEFERRED', nd.id), await audits('PATCH_USER_DEFERRED', nc.id));
    check(pr.length === 3 && !JSON.stringify(pr.map((a) => a.metadata)).includes('alice'), 'three deferrals audited, none naming the Windows account', JSON.stringify(pr.map((a) => a.metadata)).slice(0, 300));

    // ── The restart window waits; not notified under "go ahead" ─────────────
    const restartRows = (pc) => prisma.patchPolicyRestart.findMany({ where: { policyId: polR.id, endpointId: pc.id } });
    const r1 = await until('restart notice', () => openNotice(nr1, 'restart'));
    const r2 = await until('restart notice', () => openNotice(nr2, 'restart'));
    check(!!r1 && !!r2 && r1.policyId === polR.id, 'inside the restart window the sweep issues a restart notice to each device of policy R', JSON.stringify({ r1, r2 }));
    check(!(await openNotice(nr1, 'install')) && (await last(polR.id))?.code === 'nothing_to_install', 'and no install notice (R notifies before restarts only; it has nothing to install)', JSON.stringify(await last(polR.id)));
    await sleep(4500);
    check((await restartRows(nr1)).length === 0 && (await restartRows(nr2)).length === 0, 'the restart window waits: no restart plan is proposed while the notices are open');
    const p2 = await person(nr2, 'defer', 'restart');
    check(p2.offered?.kind === 'restart' && p2.answer?.recorded === 'defer', 'UN-RESTART-2\'s person puts the restart off', JSON.stringify(p2));
    await ageNotice(r1.id, 16); // no one signed in at UN-RESTART-1: its round ends
    await fresh();
    const rs1 = await until('restart 1 signed', async () => (await restartRows(nr1)).find((x) => x.code === 'signed'));
    check(!!rs1, 'UN-RESTART-1, not notified under "go ahead": its restart plan is signed under the policy', JSON.stringify(await restartRows(nr1)));
    const rowR1 = await prisma.patchUserNotice.findUnique({ where: { id: r1.id } });
    check(rowR1?.resolution === 'not_notified' && !!rowR1.notNotifiedAt && !rowR1.shownAt, 'its notice is closed "not notified", never "shown"', JSON.stringify(rowR1));
    const nnR = await audits('PATCH_USER_NOT_NOTIFIED', nr1.id);
    check(nnR.length === 1 && nnR[0].metadata?.then === 'proceed' && nnR[0].metadata?.kind === 'restart', 'audited once, with the policy\'s choice: go ahead', JSON.stringify(nnR.map((a) => a.metadata)));
    if (rs1) {
      const job = await prisma.actionJob.findUnique({ where: { id: rs1.jobId } });
      check(job?.plan?.action?.id === 'windows.reboot.schedule' && job.plan.targets.length === 1 && job.plan.targets[0].endpointId === nr1.id, 'the plan is windows.reboot.schedule for UN-RESTART-1 alone', JSON.stringify(job?.plan?.targets));
    }
    await sleep(4500);
    check((await restartRows(nr2)).length === 0 && (await openNotice(nr2, 'restart'))?.deferrals === 1, 'UN-RESTART-2, deferred, is still not restarted', JSON.stringify(await restartRows(nr2)));

    // Revoked, so the sweep leaves these two policies alone from here on.
    for (const pl of [polN, polR]) {
      const rv = await req('POST', `/patching/policies/${pl.id}/revoke`, { s: S.owenN, business: acme.id, body: { reason: 'e2e: notices section done' } });
      check(rv.status === 201 || rv.status === 200, `"${pl.name}" is revoked`, msg(rv));
    }
  }

  section('Revoke: one-way, and it reaches the signer');
  {
    let r = await req('POST', `/patching/policies/${pol.id}/revoke`, { s: S.owen, business: acme.id, body: { reason: 'pausing for the holidays' } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'revoking needs a fresh sign-in', msg(r));
    r = await req('POST', `/patching/policies/${pol.id}/revoke`, { s: S.owenF, business: acme.id, body: { reason: 'pausing for the holidays' } });
    check(r.status === 200 && r.body.data.status === 'REVOKED' && r.body.data.signerConfirmedRevocation === true, 'revoked here, and the signer confirmed it', msg(r));
    const p = await underPolicy(pol.id, { plan: craft(canaryJob.plan), policyDigest: pol.digest, evidence: null });
    check(p.status === 409 && p.body?.error === 'policy_revoked', 'the signer refuses any plan under a revoked policy → policy_revoked', JSON.stringify(p.body));
    const list = signerCli(['patch-policy', 'list']);
    check(/REVOKED/.test(list.stdout), 'the signer CLI shows it REVOKED', list.stdout.slice(0, 300));
    check(existsSync(path.join(signerDir, 'revocations', `${pol.id}.json`)), 'the revocation is its own write-once file on the signer');
    const jobs0 = await prisma.actionJob.count({ where: { deployment: { policyId: pol.id } } });
    await sleep(4500);
    check((await prisma.actionJob.count({ where: { deployment: { policyId: pol.id } } })) === jobs0, 'the sweep proposes nothing more under it');
    const audits = await prisma.activityLog.findMany({ where: { resourceId: pol.id }, select: { action: true } });
    const acts = new Set(audits.map((a) => a.action));
    check(['PATCH_POLICY_CREATED', 'PATCH_POLICY_UPDATED', 'PATCH_POLICY_PROPOSED', 'PATCH_POLICY_REVOKED'].every((a) => acts.has(a)), 'audit: created, updated (approved), proposed, revoked', [...acts].join(','));
    check(!!(await prisma.activityLog.findFirst({ where: { action: 'PATCH_INSTALL_REQUESTED', resourceId: manual.id } })), 'audit: the manual install request');
  }

  section('An expired policy (proposed straight to the signer, approved, then left to expire)');
  {
    const t0 = new Date();
    const doc = {
      ...expiring(pol.document), policyId: hex(16), name: 'Short-lived', createdAt: t0.toISOString(), expiresAt: new Date(t0.getTime() + 15_000).toISOString(),
    };
    const s = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: doc }) });
    check(s.status === 201, 'the signer accepts a policy that expires in 15 s', JSON.stringify(s.body));
    await approvePolicy(doc.policyId, pk.olivia); const a = await approvePolicy(doc.policyId, pk.quinn);
    check(a.body?.status === 'ACTIVE', 'approved', JSON.stringify(a.body).slice(0, 200));
    await sleep(Math.max(0, Date.parse(doc.expiresAt) - Date.now()) + 500);
    const p = await underPolicy(doc.policyId, { plan: craft(canaryJob.plan, { display: { ...canaryJob.plan.display, policy: { id: doc.policyId, name: doc.name, digest: s.body.digest } } }), policyDigest: s.body.digest, evidence: null });
    check(p.status === 409 && p.body?.error === 'policy_expired', 'after its expiry → policy_expired', JSON.stringify(p.body));
  }

  section('Containment still stops everything');
  {
    const r = await req('POST', '/containment/pauses', { s: S.owen, business: acme.id, body: { scope: 'business', businessId: acme.id, reason: 'suspected phish' } });
    check(r.status === 201, 'Acme\'s owner pauses Acme', msg(r));
    const t0 = new Date();
    const doc = { ...expiring(pol.document), policyId: hex(16), name: 'During a pause', createdAt: t0.toISOString(), expiresAt: new Date(t0.getTime() + 86_400_000).toISOString() };
    const s = await sj(`${INTERNAL}/internal/v1/policies`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: doc }) });
    check(s.status === 409 && s.body?.error === 'paused', 'the signer accepts no new policy for a paused business', JSON.stringify(s.body));
    const p = await underPolicy(pol.id, { plan: craft(canaryJob.plan), policyDigest: pol.digest, evidence: null });
    check(p.status === 409 && p.body?.error === 'paused', 'and signs nothing under any policy of it', JSON.stringify(p.body));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchDeployment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.containmentPause.updateMany({ where: { clearedAt: null, customerId: { in: created.businesses } }, data: { clearedAt: new Date(), clearReason: 'e2e cleanup' } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps.map((e) => e.id) } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((e) => e.id) } } });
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
