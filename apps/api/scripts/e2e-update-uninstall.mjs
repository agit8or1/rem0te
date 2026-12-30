#!/usr/bin/env node
/**
 * End-to-end proof of 0.252 (§253, pm.update-rollback): uninstalling an
 * installed Windows update, by KB, as the approved action
 * windows.update.uninstall@1, from the device's Patches tab.
 *
 * Self-contained, like e2e-agent-removal-console.mjs: a signed update
 * repository from the offline release tool, the approval signer as its own
 * process (Acme in direct mode, set with the signer's CLI; Globex signed,
 * two approvers), the compiled API on its own port (3731, signer 3732/3733)
 * against a scratch database. rem0te-action-sim is the agent's real
 * verifier, decision code and executor (internal/action updateuninstall.go)
 * with a simulated servicing stack (`-servicing STATE.json`): DISM's package
 * table and the package manifests as text, and what a removal does.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-update-uninstall.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour. DISM, the servicing folder
 * and a real removal are simulated, and the action runs as the simulator,
 * not as SYSTEM from a real heartbeat; none of it has removed an update on
 * a real Windows computer.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const C = require(path.join(dist, 'integration/crypto.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.UU_API_PORT ?? 3731);
const SIGNER_PUBLIC = Number(process.env.UU_SIGNER_PUBLIC_PORT ?? 3732);
const SIGNER_INTERNAL = Number(process.env.UU_SIGNER_INTERNAL_PORT ?? 3733);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ROOT = `http://127.0.0.1:${PORT}`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'update-uninstall-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1', 'windows.storage.removable@1', 'windows.localadmin.rotate@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-uu-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.252 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
writeFileSync(path.join(files, 'approval-keys.json'), kg.stdout);
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`);

// ClientSt0r, only to show the action is not offered to it.
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const selfKey = pair(), peerReq = pair(), peerDel = pair();
writeFileSync(path.join(work, 'self.pem'), selfKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const AUD = 'rem0te:uu-lab', PEER = `clientst0r-uu-${sfx}`;
const peersFile = path.join(work, 'peers.json');
writeFileSync(peersFile, JSON.stringify({
  self: { keyId: 'rem0te-rm-1', privateKeyFile: path.join(work, 'self.pem') },
  peers: [{ id: PEER, audience: AUD, peerAudience: 'clientst0r:uu-lab', requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }], delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }], inferenceUrl: 'http://127.0.0.1:9/api/integration/v1/inference', eventsUrl: 'http://127.0.0.1:9/api/integration/v1/events', modelProfiles: ['triage-fast'] }],
}));
function token({ sub, org, scope, req_sha256 }) {
  const now = Math.floor(Date.now() / 1000);
  return C.signJws(peerDel.privateKey, 'del-1', { iss: PEER, aud: AUD, sub, org, scope, iat: now, exp: now + 120, jti: randomBytes(16).toString('hex'), ...(req_sha256 ? { req_sha256 } : {}) });
}
async function call(method, p, { body, delegation } = {}) {
  const text = body ? JSON.stringify(body) : '';
  const t = String(Math.floor(Date.now() / 1000)), n = randomBytes(18).toString('base64url');
  const sig = C.signEd25519(peerReq.privateKey, C.requestSigningString({ audience: AUD, method, pathWithQuery: p, timestamp: t, nonce: n, bodySha256: C.sha256Hex(Buffer.from(text)) }));
  const headers = { 'content-type': 'application/json', 'rem0te-key-id': `${PEER}/req-1`, 'rem0te-timestamp': t, 'rem0te-nonce': n, 'rem0te-signature': sig, ...(delegation ? { 'rem0te-delegation': delegation } : {}) };
  const r = await fetch(`${ROOT}${p}`, { method, headers, body: text || undefined });
  const out = await r.text(); let j; try { j = JSON.parse(out); } catch { j = out; }
  return { status: r.status, body: j };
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
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off', SNAPSHOT_SWEEP: 'off',
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${SIGNER_INTERNAL}`, INTEGRATION_PEERS_FILE: peersFile,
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
  await sleep(60);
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
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const signerPost = (id, p, body) => sj(`${ORIGIN}/approve/${id}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
async function approve(jobId, who) {
  const c = await signerPost(jobId, '/challenge', { decision: 'approve', role: 'approver' });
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
let keysFile;
function simArgs(ep, jobId, envelope, extra = []) {
  const envFile = path.join(work, `env-${jobId}-${randomBytes(3).toString('hex')}.json`);
  writeFileSync(envFile, JSON.stringify(envelope));
  return ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-portal', `127.0.0.1:${PORT}`, '-servicing', ep.servicing, ...extra];
}
const deliver = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId)?.envelope;
const report = async (ep) => {
  const h = await heartbeat(ep, { actionResults: resultsOf(ep) });
  for (const a of h.body?.data?.actionAcks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true });
  return h;
};

const created = { businesses: [], users: [] };
const target = (jobId) => prisma.actionTarget.findFirst({ where: { jobId } });
const svcState = (ep) => JSON.parse(readFileSync(ep.servicing, 'utf8'));
const runAgent = async (ep, jobId, envelope) => {
  const p = spawnSync(SIM, simArgs(ep, jobId, envelope), { encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
};

// The device's servicing stack once a combined servicing stack + cumulative
// update is installed: the cumulative update (removable), its servicing stack
// (permanent), a .NET rollup, and Windows' own packages.
const LCU = { kb: 'KB5050009', id: 'Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2894.1.10' };
const SSU = { kb: 'KB5050412', id: 'Package_for_ServicingStack_2890~31bf3856ad364e35~amd64~~26100.2890.1.1' };
const NET = { kb: 'KB5050187', id: 'Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9294.1' };
const servicing = (extra = {}) => ({
  packages: [
    { identity: 'Microsoft-Windows-Foundation-Package~31bf3856ad364e35~amd64~~10.0.26100.1', state: 'Installed', releaseType: 'Foundation', permanent: true },
    { identity: SSU.id, state: 'Installed', releaseType: 'Update', kb: SSU.kb, permanent: true },
    { identity: LCU.id, state: 'Installed', releaseType: 'Security Update', kb: LCU.kb },
    { identity: 'Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.2605.1.7', state: 'Superseded', releaseType: 'Security Update', kb: 'KB5048667' },
    { identity: NET.id, state: 'Installed', releaseType: 'Update', kb: NET.kb },
  ],
  calls: [], ...extra,
});
const G = (n) => `0000000${n}-1111-4222-8333-444455556666`.slice(-36);
// What Windows Update's own history says (the patch scan), newest first.
const history = [
  { updateId: G(1), revision: 200, kb: LCU.kb, title: '2026-01 Cumulative Update for Windows 11 Version 24H2 for x64-based Systems (KB5050009)', result: 'succeeded', operation: 'install', date: '2026-01-14T10:00:00Z' },
  { updateId: G(2), revision: 1, kb: SSU.kb, title: 'Servicing Stack Update for Windows 11 Version 24H2 for x64-based Systems (KB5050412)', result: 'succeeded', operation: 'install', date: '2026-01-14T09:58:00Z' },
  { updateId: G(3), revision: 1, kb: NET.kb, title: '2026-01 Cumulative Update for .NET Framework 3.5 and 4.8.1 (KB5050187)', result: 'succeeded', operation: 'install', date: '2026-01-14T09:50:00Z' },
  { updateId: G(4), revision: 1, kb: 'KB2267602', title: 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.421.1)', result: 'succeeded', operation: 'install', date: '2026-01-13T08:00:00Z' },
  { updateId: G(5), revision: 1, kb: 'KB5049999', title: 'An update removed again', result: 'succeeded', operation: 'uninstall', date: '2026-01-12T08:00:00Z' },
  { updateId: G(5), revision: 1, kb: 'KB5049999', title: 'An update removed again', result: 'succeeded', operation: 'install', date: '2026-01-10T08:00:00Z' },
  { updateId: G(6), revision: 1, kb: 'KB5049998', title: 'An update that failed to install', result: 'failed', operation: 'install', date: '2026-01-09T08:00:00Z' },
];
const posture = () => ({ schema: 'rem0te-patch-posture/1', scannedAt: new Date().toISOString(), updates: [], history, reboot: { pending: false, sources: [] }, managers: [], autoUpdate: 'enabled' });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (direct mode) and Globex (signed, two approvers)');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `UU Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `UU Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `uu-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'UU', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner'), dana = await mkUser('dana-globex-user');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: dana.id, tenantId: tenant.id, customerId: globex.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  const mkEp = async (hostname, business, { actions = ALL_ACTIONS, platform = 'Windows', svc = {} } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    await prisma.endpointInventory.create({ data: { endpointId: e.id, patchPosture: posture(), patchScannedAt: new Date(), osCaption: 'Microsoft Windows 11 Pro' } });
    const root = path.join(work, `pc-${hostname}`);
    const state = path.join(root, 'ProgramData', 'Rem0te');
    mkdirSync(state, { recursive: true });
    const ep = { id: e.id, rid, secret, hostname, actions, state, servicing: path.join(root, 'servicing.json') };
    writeFileSync(ep.servicing, JSON.stringify(servicing(svc)));
    return ep;
  };
  const gpc = await mkEp('UU-GLOBEX-1', globex);
  const g3010 = await mkEp('UU-GLOBEX-3010', globex, { svc: { exitCode: 3010 } });
  const gblind = await mkEp('UU-GLOBEX-BLIND', globex, { svc: { listFailsAfterRemove: true } });
  const gold = await mkEp('UU-GLOBEX-OLD', globex, { actions: ALL_ACTIONS.slice(0, 13) });
  const glinux = await mkEp('UU-GLOBEX-LNX', globex, { platform: 'Linux' });
  const apc = await mkEp('UU-ACME', acme);
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'UU olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'UU quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  check(true, 'two customers, six devices, five people');

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [k, u] of Object.entries({ owen, bob, dana, olivia, quinn })) S[k] = await login(u.email);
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
    keysFile = path.join(work, 'keys.json');
    writeFileSync(keysFile, Buffer.from(await (await fetch(`${API}/public/updates/targets/approval/${t.hashes.sha256}.keys.json`)).arrayBuffer()));
  }
  const set = signerCli(['policy', 'set', '--business', acme.id, '--approval', 'direct']);
  check(set.status === 0, 'the signer\'s operator puts Acme in direct mode (its CLI); Globex stays signed', set.stderr);
  for (const ep of [gpc, g3010, gblind, gold, glinux, apc]) await heartbeat(ep, ep === glinux ? { platform: 'Linux', updateChannel: undefined, agentActions: undefined, agentSha256: undefined } : {});
  S.bobF = await stepUp(S.bob); S.owenF = await stepUp(S.owen); S.danaF = await stepUp(S.dana);
  const ov = async (ep, s = S.bob, business = globex.id) => (await req('GET', `/endpoints/${ep.id}/update-uninstall`, { s, business }));
  const ask = (ep, body, s = S.bobF, business = globex.id) => req('POST', `/endpoints/${ep.id}/update-uninstall`, { s, business, body });
  const approveBoth = async (jobId) => { await approve(jobId, pk.olivia); await approve(jobId, pk.quinn); return (await req('GET', `/actions/${jobId}`, { s: S.bob, business: globex.id })).body?.data; };
  /** Request, approve twice, deliver, run the simulated agent, report. */
  const through = async (ep, kb, reason = 'the January update broke the scanner driver') => {
    const r = await ask(ep, { kb, reason });
    const job = r.body?.data?.job;
    if (r.status !== 201 || !job) throw new Error(`request ${kb}: ${msg(r)}`);
    await approveBoth(job.id);
    const env = await deliver(ep, job.id);
    const res = await runAgent(ep, job.id, env);
    await report(ep);
    return { job, res, t: await target(job.id) };
  };

  section('The catalog: fourteen actions, the update uninstall last');
  {
    const cat = (await req('GET', `/actions/catalog?endpointId=${gpc.id}`, { s: S.bob, business: globex.id })).body?.data;
    const a = (cat?.actions ?? []).find((x) => x.id === 'windows.update.uninstall');
    check(cat?.actions?.map((x) => `${x.id}@${x.version}`).join(',') === [...ALL_ACTIONS, 'windows.disk.cleanup@1', 'linux.health.check@1', 'linux.packages.scan@1', 'linux.packages.refresh@1', 'linux.packages.download@1', 'linux.packages.install@1', 'linux.services.restart@1', 'linux.reboot@1', 'linux.pve.discover@1', 'linux.pve.node.maintenance@1', 'linux.pve.node.reboot@1', 'linux.pve.ct.packages.scan@1', 'linux.pve.ct.packages.install@1', 'linux.pve.ct.restart@1', 'linux.pve.snapshot@1', 'linux.rustdesk.rotate@1', 'linux.script.run@1', 'linux.software.install@1', 'linux.software.uninstall@1', 'linux.rustdesk.reinstall@1'].join(','), 'GET /actions/catalog lists the fourteen (and 0.256\'s Linux health check and 0.259\'s four Linux package actions and 0.261\'s Linux service restart and reboot and 0.275\'s six Proxmox VE actions after them), windows.update.uninstall last', JSON.stringify(cat?.actions?.map((x) => x.id)));
    check(a?.direct === false && a.maxTargets === 1 && a.workstationRisk === 'high' && a.repeat?.safe === true && a.rollback?.kind === 'none' && a.warnings.some((w) => /not yet removed an update on a real Windows computer/.test(w)),
      'high impact on a workstation, one device, not from the Actions tab, and it says it has not run on real Windows', JSON.stringify(a).slice(0, 300));
    const inst = (cat?.actions ?? []).find((x) => x.id === 'windows.update.install');
    check(inst?.rollback?.kind === 'inverse' && inst.rollback.via === 'windows.update.uninstall', 'an update install is now undone by it, where Windows allows', JSON.stringify(inst?.rollback));
    const caps = await call('GET', '/api/integration/v1/capabilities');
    check(caps.status === 200 && !(caps.body?.features?.actions ?? []).some((x) => /update\.uninstall/.test(x)), 'ClientSt0r is not offered it');
  }

  section('The Patches tab: the installed updates from Windows Update history, drawn only where it can work');
  {
    let r = await ov(gpc);
    const d = r.body?.data;
    const kbs = (d?.updates ?? []).map((u) => u.kb);
    check(r.status === 200 && d?.offered === true && d.possible === true && d.approval === 'signed' && d.action?.warnings?.length >= 5, 'the owner, a signed Windows device: offered and possible, with the warnings', JSON.stringify(r.body).slice(0, 300));
    check(JSON.stringify(kbs) === JSON.stringify([LCU.kb, SSU.kb, NET.kb, 'KB2267602']), 'installed updates: newest first; one uninstalled since and one that failed to install are not listed', JSON.stringify(kbs));
    const def = d?.updates?.find((u) => u.kb === 'KB2267602');
    check(def?.removable === false && /Defender/.test(def.why ?? '') && d.updates.filter((u) => u.removable).length === 3, 'a Defender definition update: listed with why it is not uninstalled here, no button', JSON.stringify(def));
    r = await ov(gpc, S.dana);
    check(r.status === 200 && r.body?.data?.offered === false && (r.body.data.updates ?? []).length === 0, 'a business user without higher-risk requests: not offered, nothing drawn', JSON.stringify(r.body));
    r = await ov(glinux);
    check(r.body?.data?.offered === false, 'a Linux device: not offered', JSON.stringify(r.body));
    r = await ov(gold);
    check(r.body?.data?.offered === true && r.body.data.possible === false && /does not report support/.test(r.body.data.reason) && /0\.252/.test(r.body.data.fix ?? ''), 'an agent without the action: offered with the reason and what to do', JSON.stringify(r.body?.data).slice(0, 300));
    r = await ov(apc, S.owen, acme.id);
    check(r.body?.data?.offered === true && r.body.data.possible === false && /direct mode/.test(r.body.data.reason), 'a direct-mode customer: offered, not possible, says why', JSON.stringify(r.body?.data).slice(0, 300));
    r = await ov(gpc, S.owen, acme.id);
    check(r.status === 403 || r.status === 404, 'another customer\'s device: refused', msg(r));
  }

  section('Refused before any plan exists');
  {
    const before = await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } });
    let r = await req('POST', `/endpoints/${gpc.id}/actions`, { s: S.bobF, business: globex.id, body: { actionId: 'windows.update.uninstall', version: 1, params: { kb: LCU.kb }, reason: 'straight from the Actions tab' } });
    check(r.status === 400 && code(r) === 'ACTION_NOT_DIRECT', 'from the Actions tab → 400 ACTION_NOT_DIRECT', msg(r));
    r = await ask(gpc, { kb: LCU.kb, reason: 'no fresh confirmation' }, S.bob);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && /update\.uninstall/.test(JSON.stringify(r.body)), 'without a fresh confirmation when the policy asks → 403 STEP_UP_REQUIRED (update.uninstall)', msg(r));
    r = await ask(gpc, { kb: LCU.kb, reason: 'a business user' }, S.danaF);
    check(r.status === 403 && code(r) === 'ACTION_NOT_GRANTED', 'a business user, even freshly signed in → 403 ACTION_NOT_GRANTED', msg(r));
    for (const [what, body] of [['a KB of three digits', { kb: 'KB505', reason: 'xxx' }], ['a KB with a switch after it', { kb: 'KB5050009 /quiet', reason: 'xxx' }], ['a lower-case kb', { kb: 'kb5050009', reason: 'xxx' }],
      ['a package name', { kb: LCU.id, reason: 'xxx' }], ['an extra key', { kb: LCU.kb, reason: 'xxx', package: LCU.id }], ['no reason', { kb: LCU.kb }]]) {
      r = await ask(gpc, body);
      check(r.status === 400 && code(r) === 'INVALID_REQUEST', `${what} → 400 INVALID_REQUEST`, msg(r));
    }
    r = await ask(gpc, { kb: 'KB5049999', reason: 'already uninstalled' });
    check(r.status === 409 && code(r) === 'UPDATE_NOT_INSTALLED', 'a KB the history shows uninstalled → 409 UPDATE_NOT_INSTALLED', msg(r));
    r = await ask(gpc, { kb: 'KB2267602', reason: 'definitions' });
    check(r.status === 409 && code(r) === 'UPDATE_NOT_REMOVABLE', 'a Defender definition update → 409 UPDATE_NOT_REMOVABLE', msg(r));
    r = await ask(apc, { kb: LCU.kb, reason: 'direct mode try' }, S.owenF, acme.id);
    check(r.status === 409 && code(r) === 'UPDATE_UNINSTALL_NOT_POSSIBLE' && /direct mode/.test(r.body?.message ?? ''), 'a direct-mode customer → 409, never signed at once', msg(r));
    r = await ask(gold, { kb: LCU.kb, reason: 'old agent' });
    check(r.status === 409 && code(r) === 'UPDATE_UNINSTALL_NOT_POSSIBLE', 'an agent without the action → 409', msg(r));
    check(await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } }) === before, 'none of those made a job');
  }

  section('Two approvers, then the device removes the cumulative update and verifies it is gone');
  {
    const r = await ask(gpc, { kb: LCU.kb, reason: 'the January update broke the scanner driver' });
    const job = r.body?.data?.job;
    check(r.status === 201 && job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.risk === 'high' && !job.direct, 'requested with a fresh confirmation: AWAITING_APPROVAL, two approvers, high', msg(r));
    const page = await (await fetch(job.approvalUrl)).text();
    check(page.includes('windows.update.uninstall') && page.includes(LCU.kb) && page.includes('removes its fixes, security fixes included'), 'the approval page names the action, the KB and the warning');
    check((await ov(gpc)).body?.data?.updates?.find((u) => u.kb === LCU.kb)?.latest?.jobStatus === 'AWAITING_APPROVAL', 'the Patches tab shows it awaiting approval');
    const second = await ask(gpc, { kb: NET.kb, reason: 'and the .NET one' });
    check(second.status === 409, 'while it is open, a second uninstall on the device is not possible', msg(second));
    await approve(job.id, pk.olivia);
    check(!(await deliver(gpc, job.id)), 'nothing is delivered after one approver');
    await approve(job.id, pk.quinn);
    const plan = (await prisma.actionJob.findUnique({ where: { id: job.id } })).plan;
    check(JSON.stringify(plan.params) === JSON.stringify({ kb: LCU.kb }) && plan.policy.approvalsRequired === 2 && plan.policy.approval === undefined, 'the plan signs exactly the KB, two approvers, not direct', JSON.stringify(plan.params));
    const env = await deliver(gpc, job.id);
    check(!!env, 'delivered at the next heartbeat');
    const res = await runAgent(gpc, job.id, env);
    check(res.outcome === 'succeeded' && res.observed?.package === LCU.id && res.observed?.stateBefore === 'Installed' && res.observed?.stateAfter === 'absent' && res.observed?.effective === 'true',
      'the device found the one package, removed it, and DISM\'s fresh list no longer shows it', JSON.stringify(res).slice(0, 400));
    check(JSON.stringify(svcState(gpc).calls) === JSON.stringify([`remove ${LCU.id}`]), 'exactly one DISM removal, of the cumulative update\'s package (never the servicing stack)', JSON.stringify(svcState(gpc).calls));
    await report(gpc);
    const t = await target(job.id);
    check(t.status === 'SUCCEEDED' && t.outcome === 'succeeded', 'recorded SUCCEEDED', JSON.stringify({ s: t.status, o: t.outcome }));
    const rows = await prisma.activityLog.findMany({ where: { resourceId: job.id } });
    check(rows.some((x) => x.action === 'ACTION_REQUESTED' && x.metadata?.params?.kb === LCU.kb) && rows.some((x) => x.action === 'ACTION_RESULT' && x.metadata?.outcome === 'succeeded'), 'audited: the request with its KB, and the result', rows.map((x) => x.action).join(', '));
    const o = (await ov(gpc)).body?.data;
    check(o?.updates?.find((u) => u.kb === LCU.kb)?.latest?.outcome === 'succeeded', 'the Patches tab shows it uninstalled', JSON.stringify(o?.updates?.[0]).slice(0, 300));
  }

  section('The servicing stack update: refused on the device as permanent, nothing run');
  {
    const { res, t } = await through(gpc, SSU.kb, 'try the servicing stack');
    check(res.outcome === 'refused' && res.reason === 'permanent' && svcState(gpc).calls.length === 1, 'refused permanent; DISM was not asked again', JSON.stringify(res).slice(0, 300));
    check(t.status === 'REFUSED_BY_ENDPOINT', 'recorded REFUSED_BY_ENDPOINT', t.status);
    const u = (await ov(gpc)).body?.data?.updates?.find((x) => x.kb === SSU.kb);
    check(u?.latest?.status === 'REFUSED_BY_ENDPOINT' && /servicing stack/.test(u.latest.explanation ?? '') && /permanent/.test(u.latest.detail ?? ''), 'the Patches tab says why, in words', JSON.stringify(u?.latest));
  }

  section('Windows finishes it at the next restart: restart pending, never uninstalled');
  {
    const { res, t } = await through(g3010, NET.kb, 'the .NET rollup broke the line-of-business app');
    check(res.outcome === 'restart_required' && res.reason === 'restart_pending' && res.observed?.restartRequired === 'true' && res.observed?.effective === undefined && /restart pending/.test(res.detail ?? ''),
      'DISM asked for a restart: restart_required, "restart pending", not claimed effective', JSON.stringify(res).slice(0, 300));
    check(t.outcome === 'restart_required', 'recorded with the outcome restart_required', JSON.stringify({ s: t.status, o: t.outcome }));
    const again = await through(g3010, NET.kb, 'asked again before the restart');
    check(again.res.outcome === 'restart_required' && again.res.reason === 'uninstall_pending' && svcState(g3010).calls.length === 1, 'asked again before the restart: still restart pending, DISM not run again', JSON.stringify(again.res).slice(0, 300));
  }

  section('The list cannot be read afterwards: outcome unknown, never uninstalled');
  {
    const { job, res, t } = await through(gblind, LCU.kb, 'remove it, then the list fails');
    check(res.outcome === 'uncertain' && res.reason === 'unverified' && svcState(gblind).calls.length === 1, 'DISM ran but the list afterwards failed: uncertain (unverified)', JSON.stringify(res).slice(0, 300));
    check(t.status === 'UNKNOWN', 'recorded UNKNOWN', t.status);
    const r = await ask(gblind, { kb: NET.kb, reason: 'another one' });
    check(r.status === 409 && /uncertain outcome/.test(r.body?.message ?? ''), 'no new uninstall on the device until someone reconciles it', msg(r));
    const rec = await req('POST', `/actions/${job.id}/reconcile`, { s: S.bob, business: globex.id, body: { found: 'not_installed', note: 'checked Installed updates on the device: gone' } });
    check(rec.status === 200 || rec.status === 201, 'reconciled by a person', msg(rec));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.containmentPause.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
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
