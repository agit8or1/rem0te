#!/usr/bin/env node
/**
 * End-to-end proof of 0.250 (§251, dm.windows-agent-removal-console):
 * removing the signed Windows agent from the console, as the approved
 * action windows.agent.remove@1, from the device page's Agent card.
 *
 * Self-contained, like e2e-service-process.mjs: a signed update repository
 * from the offline release tool, the approval signer as its own process
 * (Acme in direct mode, set with the signer's CLI; Globex signed, two
 * approvers), the compiled API on its own port (3721, signer 3722/3723)
 * against a scratch database. rem0te-action-sim is the agent's real
 * verifier and executor (internal/action) and its real removal
 * (internal/agent RemoveForApprovedAction over real directories) with a
 * simulated task scheduler, Run key, registry, process table and RustDesk
 * uninstaller (`-removal STATE.json`); the agent's last report is a real
 * HTTP POST to the API.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-agent-removal-console.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour. Task Scheduler, the registry,
 * TerminateProcess, MoveFileEx and RustDesk's uninstaller are simulated, and
 * the action runs as the simulator, not as SYSTEM from a real heartbeat;
 * none of it has run on a real Windows computer.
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
const { ActionProposalRequest } = require(path.join(dist, 'integration/contract.js'));
const { canonicalJson } = C;

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
const PORT = Number(process.env.RM_API_PORT ?? 3721);
const SIGNER_PUBLIC = Number(process.env.RM_SIGNER_PUBLIC_PORT ?? 3722);
const SIGNER_INTERNAL = Number(process.env.RM_SIGNER_INTERNAL_PORT ?? 3723);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ROOT = `http://127.0.0.1:${PORT}`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'agent-removal-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1', 'windows.storage.removable@1', 'windows.localadmin.rotate@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-rm-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.250 '), randomBytes(64), slot]);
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
const AUD = 'rem0te:rm-lab', PEER = `clientst0r-rm-${sfx}`;
const peersFile = path.join(work, 'peers.json');
writeFileSync(peersFile, JSON.stringify({
  self: { keyId: 'rem0te-rm-1', privateKeyFile: path.join(work, 'self.pem') },
  peers: [{ id: PEER, audience: AUD, peerAudience: 'clientst0r:rm-lab', requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }], delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }], inferenceUrl: 'http://127.0.0.1:9/api/integration/v1/inference', eventsUrl: 'http://127.0.0.1:9/api/integration/v1/events', modelProfiles: ['triage-fast'] }],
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
const hashProposal = (b) => { const r = ActionProposalRequest.safeParse(b); return C.sha256Hex(canonicalJson(r.success ? r.data : b)); };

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
  return ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-portal', `127.0.0.1:${PORT}`, '-removal', ep.removal, ...extra];
}
/** Run the simulated agent in the background, as the heartbeat starts it detached; resolves with its Result. */
function startAgent(ep, jobId, envelope, extra = []) {
  const p = spawn(SIM, simArgs(ep, jobId, envelope, extra), { stdio: ['ignore', 'pipe', 'pipe'] });
  let out = '', err = '';
  p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { err += d; });
  return new Promise((resolve) => p.on('exit', (c) => { try { resolve(JSON.parse(out.trim())); } catch { resolve({ crashed: c, err: err.slice(-600), out: out.slice(-300) }); } }));
}
const deliver = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId)?.envelope;
const report = async (ep) => {
  const h = await heartbeat(ep, { actionResults: resultsOf(ep) });
  for (const a of h.body?.data?.actionAcks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true });
  return h;
};

const created = { businesses: [], users: [] };
const exists = (p) => existsSync(p);
const removalState = (ep) => JSON.parse(readFileSync(ep.removal, 'utf8'));
const target = (jobId) => prisma.actionTarget.findFirst({ where: { jobId } });
async function waitFor(fn, what, ms = 20_000) {
  const end = Date.now() + ms;
  for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) throw new Error(`timed out waiting for ${what}`); await sleep(100); }
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (direct mode) and Globex (signed, two approvers)');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RM Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RM Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rm-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RM', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner'), dana = await mkUser('dana-globex-user');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: dana.id, tenantId: tenant.id, customerId: globex.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  const mkEp = async (hostname, business, { actions = ALL_ACTIONS, platform = 'Windows', removal = {} } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    // The stand-in C:\ProgramData\Rem0te (the action's own state) and C:\Program Files\Rem0te.
    const root = path.join(work, `pc-${hostname}`);
    const state = path.join(root, 'ProgramData', 'Rem0te'), install = path.join(root, 'Program Files', 'Rem0te');
    for (const d of [path.join(state, 'Logs'), path.join(state, 'tuf'), path.join(install, 'tray')]) mkdirSync(d, { recursive: true });
    writeFileSync(path.join(state, 'agent-pin.json'), JSON.stringify({ host: 'relay.example.com', key: 'k', portalHost: 'portal.example.com' }));
    writeFileSync(path.join(state, 'Logs', 'agent.log'), 'log');
    writeFileSync(path.join(install, 'rem0te-agent.exe'), 'MZagent');
    writeFileSync(path.join(install, 'tray', 'rem0te-tray.exe'), 'MZtray');
    mkdirSync(path.join(root, 'ProgramData', 'RustDesk'), { recursive: true });
    const ep = { id: e.id, rid, secret, hostname, actions, state, install, root, removal: path.join(root, 'removal.json') };
    writeFileSync(ep.removal, JSON.stringify({
      installDir: install, tasks: { Rem0teHeartbeat: true, Rem0teEnrollment: true, Other: true }, run: { Rem0teTray: true }, registry: { 64: true, 32: false },
      rustdesk: true, reportBase: API, calls: [], ...removal,
    }));
    return ep;
  };
  const gpc = await mkEp('RM-GLOBEX-1', globex);
  const gpc2 = await mkEp('RM-GLOBEX-2', globex);
  const gpc3 = await mkEp('RM-GLOBEX-3', globex, { removal: { reportBase: 'http://127.0.0.1:9/api/v1' } });
  const gpc4 = await mkEp('RM-GLOBEX-4', globex);
  const gold = await mkEp('RM-GLOBEX-OLD', globex, { actions: ALL_ACTIONS.slice(0, 12) });
  const glinux = await mkEp('RM-GLOBEX-LNX', globex, { platform: 'Linux' });
  const apc = await mkEp('RM-ACME', acme);
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'RM olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'RM quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  check(true, 'two customers, seven devices, five people');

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
  for (const ep of [gpc, gpc2, gpc3, gpc4, gold, glinux, apc]) await heartbeat(ep, ep === glinux ? { platform: 'Linux', updateChannel: undefined, agentActions: undefined, agentSha256: undefined } : {});
  S.bobF = await stepUp(S.bob); S.owenF = await stepUp(S.owen); S.danaF = await stepUp(S.dana);
  const ov = async (ep, s = S.bob, business = globex.id) => (await req('GET', `/endpoints/${ep.id}/agent-removal`, { s, business }));
  const ask = (ep, body, s = S.bobF, business = globex.id) => req('POST', `/endpoints/${ep.id}/agent-removal`, { s, business, body });
  const approveBoth = async (jobId) => { await approve(jobId, pk.olivia); await approve(jobId, pk.quinn); return (await req('GET', `/actions/${jobId}`, { s: S.bob, business: globex.id })).body?.data; };

  section('The catalog: fourteen actions, the removal thirteenth, never direct');
  {
    const cat = (await req('GET', `/actions/catalog?endpointId=${gpc.id}`, { s: S.bob, business: globex.id })).body?.data;
    const a = (cat?.actions ?? []).find((x) => x.id === 'windows.agent.remove');
    check(cat?.actions?.map((x) => `${x.id}@${x.version}`).join(',') === [...ALL_ACTIONS, 'windows.disk.cleanup@1', 'linux.health.check@1', 'linux.packages.scan@1', 'linux.packages.refresh@1', 'linux.packages.download@1', 'linux.packages.install@1', 'linux.services.restart@1', 'linux.reboot@1', 'linux.pve.discover@1', 'linux.pve.node.maintenance@1', 'linux.pve.node.reboot@1', 'linux.pve.ct.packages.scan@1', 'linux.pve.ct.packages.install@1', 'linux.pve.ct.restart@1', 'linux.pve.snapshot@1', 'linux.rustdesk.rotate@1', 'linux.script.run@1', 'linux.software.install@1', 'linux.software.uninstall@1', 'linux.rustdesk.reinstall@1'].join(','), 'GET /actions/catalog lists the fourteen (and 0.256\'s Linux health check and 0.259\'s four Linux package actions and 0.261\'s Linux service restart and reboot and 0.275\'s six Proxmox VE actions after them), windows.agent.remove before 0.252\'s windows.update.uninstall', JSON.stringify(cat?.actions?.map((x) => x.id)));
    check(a?.direct === false && a.maxTargets === 1 && a.workstationRisk === 'high' && a.repeat?.safe === false && a.rollback?.kind === 'none' && a.warnings.some((w) => /not yet run on a real Windows computer/.test(w)),
      'high impact on a workstation, one device, not from the Actions tab, never retried, nothing undoes it, and it says it has not run on real Windows', JSON.stringify(a).slice(0, 300));
    const caps = await call('GET', '/api/integration/v1/capabilities');
    check(caps.status === 200 && !(caps.body?.features?.actions ?? []).some((x) => /agent\.remove/.test(x)), 'ClientSt0r is not offered it');
  }

  section('The Agent card: drawn only where it can work, and for whom');
  {
    let r = await ov(gpc);
    check(r.status === 200 && r.body?.data?.offered === true && r.body.data.possible === true && r.body.data.approval === 'signed' && r.body.data.action?.warnings?.length >= 5, 'the owner, a signed Windows device: offered and possible, signed mode, with the warnings', JSON.stringify(r.body).slice(0, 300));
    r = await ov(gpc, S.dana);
    check(r.status === 200 && r.body?.data?.offered === false && !r.body.data.action && r.body.data.latest === null, 'a business user without Remove/revoke devices: not offered, nothing drawn', JSON.stringify(r.body));
    r = await ov(glinux);
    check(r.body?.data?.offered === false, 'a Linux device: not offered (no signed agent there)', JSON.stringify(r.body));
    r = await ov(gold);
    check(r.body?.data?.offered === true && r.body.data.possible === false && /does not report support/.test(r.body.data.reason) && /0\.250/.test(r.body.data.fix ?? ''), 'an agent without the action: offered with the reason and what to do', JSON.stringify(r.body?.data));
    r = await ov(apc, S.owen, acme.id);
    check(r.body?.data?.offered === true && r.body.data.possible === false && /direct mode/.test(r.body.data.reason), 'a direct-mode customer: offered, not possible, says why', JSON.stringify(r.body?.data));
    r = await ov(gpc, S.owen, acme.id);
    check(r.status === 403 || r.status === 404, 'another customer\'s device: refused', msg(r));
  }

  section('Refused before any plan exists');
  {
    const before = await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } });
    let r = await req('POST', `/endpoints/${gpc.id}/actions`, { s: S.bobF, business: globex.id, body: { actionId: 'windows.agent.remove', version: 1, params: { rustdesk: 'keep' }, reason: 'straight from the Actions tab' } });
    check(r.status === 400 && code(r) === 'ACTION_NOT_DIRECT', 'from the Actions tab → 400 ACTION_NOT_DIRECT', msg(r));
    r = await ask(gpc, { rustdesk: 'keep', reason: 'handing the laptop back' }, S.danaF);
    check(r.status === 403 && code(r) === 'ACTION_NOT_GRANTED', 'a business user, even freshly signed in → 403 ACTION_NOT_GRANTED', msg(r));
    r = await ask(gpc, { rustdesk: 'keep', reason: 'handing the laptop back' }, S.bob);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && /agent\.remove/.test(JSON.stringify(r.body)), 'the owner without a fresh confirmation → 403 STEP_UP_REQUIRED (agent.remove)', msg(r));
    for (const [what, body] of [['a third RustDesk choice', { rustdesk: 'ask', reason: 'xxx' }], ['an extra key', { rustdesk: 'keep', reason: 'xxx', path: 'C:\\Windows' }], ['no reason', { rustdesk: 'keep' }]]) {
      r = await ask(gpc, body);
      check(r.status === 400 && code(r) === 'INVALID_REQUEST', `${what} → 400 INVALID_REQUEST`, msg(r));
    }
    r = await ask(apc, { rustdesk: 'keep', reason: 'direct mode try' }, S.owenF, acme.id);
    check(r.status === 409 && code(r) === 'AGENT_REMOVAL_NOT_POSSIBLE' && /direct mode/.test(r.body?.message ?? ''), 'a direct-mode customer → 409, never signed at once', msg(r));
    r = await ask(gold, { rustdesk: 'keep', reason: 'old agent' });
    check(r.status === 409 && code(r) === 'AGENT_REMOVAL_NOT_POSSIBLE', 'an agent without the action → 409', msg(r));
    check(await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } }) === before, 'none of those made a job');
  }

  section('Two approvers, then the device reports it is starting, removes itself and its last report records the outcome');
  {
    const r = await ask(gpc, { rustdesk: 'keep', reason: 'the laptop goes back to its owner' });
    const job = r.body?.data?.job;
    check(r.status === 201 && job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.risk === 'high' && !job.direct, 'requested with a fresh confirmation: AWAITING_APPROVAL, two approvers, high', msg(r));
    const page = await (await fetch(job.approvalUrl)).text();
    check(page.includes('data-destructive="1"') && page.includes('Destructive: This removes the Rem0te agent') && page.includes('windows.agent.remove') && page.includes('Kept as it is'), 'the approval page leads with the destructive warning and says RustDesk is kept');
    check((await ov(gpc)).body?.data?.possible === false, 'while it is open, a second removal is not possible');
    await approve(job.id, pk.olivia);
    check((await req('GET', `/actions/${job.id}`, { s: S.bob, business: globex.id })).body?.data?.status === 'AWAITING_APPROVAL', 'one approver is not enough');
    check(!(await deliver(gpc, job.id)), 'nothing is delivered before the second approval');
    await approve(job.id, pk.quinn);
    check((await req('GET', `/actions/${job.id}`, { s: S.bob, business: globex.id })).body?.data?.status === 'APPROVED', 'the second approver signs it');
    const plan = (await prisma.actionJob.findUnique({ where: { id: job.id } })).plan;
    check(JSON.stringify(plan.params) === '{"rustdesk":"keep"}' && plan.policy.approvalsRequired === 2 && plan.policy.approval === undefined, 'the plan signs exactly the one choice, two approvers, not direct', JSON.stringify(plan.policy));
    const env = await deliver(gpc, job.id);
    check(!!env, 'delivered at the next heartbeat');
    const run = startAgent(gpc, job.id, env);
    const startFile = path.join(gpc.state, 'actions', 'results', `${job.id}.json`);
    await waitFor(() => exists(startFile), 'the starting report');
    const start = JSON.parse(readFileSync(startFile, 'utf8'));
    check(start.outcome === 'removal_started' && start.observed?.rustdesk === 'keep' && start.observed?.tasks === 'Rem0teHeartbeat,Rem0teEnrollment' && start.observed?.finalReport === 'portal', 'the device writes a removal_started report with what it will remove', JSON.stringify(start));
    check(exists(gpc.install) && removalState(gpc).calls.length === 0, 'and has removed nothing yet');
    await sleep(800);
    check(exists(gpc.install) && removalState(gpc).calls.length === 0, 'still nothing, while the portal has not acknowledged it');
    const h = await report(gpc);
    check((h.body?.data?.actionAcks ?? []).includes(job.id), 'the heartbeat carries it and the portal acknowledges it');
    let t = await target(job.id);
    check(t.status === 'DISPATCHED' && t.result === null && !!t.removalStartedAt && t.removalPlan?.rustdesk === 'keep', 'recorded as started, with the plan; not a result', JSON.stringify({ status: t.status, startedAt: t.removalStartedAt, plan: t.removalPlan }));
    const res = await run;
    check(res.outcome === 'succeeded' && res.observed?.reported === 'true' && res.observed?.rustdesk === 'kept', 'the device removes itself and sends its last report', JSON.stringify(res).slice(0, 400));
    check(!exists(gpc.state) && !exists(gpc.install) && exists(path.join(gpc.root, 'ProgramData', 'RustDesk')), 'its state (journal and results with it) and program folders are gone; RustDesk\'s folder is not', '');
    const calls = removalState(gpc).calls;
    check(calls.includes('delete task Rem0teHeartbeat') && calls.includes('delete task Rem0teEnrollment') && !calls.includes('delete task Other') && calls.includes('delete run Rem0teTray') && calls.includes('delete registry 64') && !calls.includes('remove rustdesk') && calls.at(-1) === `report ${job.id}`,
      'tasks, Run value and registry by exact name, RustDesk kept, the report last and naming the job', calls.join(', '));
    t = await target(job.id);
    const j = (await req('GET', `/actions/${job.id}`, { s: S.bob, business: globex.id })).body?.data;
    check(t.status === 'SUCCEEDED' && t.outcome === 'succeeded' && t.result?.observed?.via === 'last_report' && j?.status === 'SUCCEEDED', 'the job is SUCCEEDED from the last report', JSON.stringify({ t: t.status, j: j?.status, result: t.result }));
    const rows = await prisma.activityLog.findMany({ where: { OR: [{ resourceId: job.id }, { resourceId: gpc.id, action: 'AGENT_REMOVED_AT_DEVICE' }] }, orderBy: { createdAt: 'asc' } });
    const started = rows.find((x) => x.action === 'ACTION_RESULT' && x.metadata?.outcome === 'removal_started');
    const removed = rows.find((x) => x.action === 'AGENT_REMOVED_AT_DEVICE');
    check(!!started && removed?.metadata?.jobId === job.id && removed.metadata.jobMatched === true && removed.metadata.operator === 'approved action' && rows.some((x) => x.action === 'ACTION_RESULT' && x.metadata?.final === true),
      'audited: the start, the device\'s removal report naming the job, and the final result', rows.map((x) => `${x.action}:${x.metadata?.outcome ?? x.metadata?.jobId ?? ''}`).join(', '));
    const o = (await ov(gpc)).body?.data;
    check(o?.latest?.status === 'SUCCEEDED' && o.latest.startedAt && o.latest.rustdesk === 'keep', 'the Agent card follows it to the end', JSON.stringify(o?.latest).slice(0, 300));
    const d = (await req('GET', `/endpoints/${gpc.id}`, { s: S.bob, business: globex.id })).body?.data;
    check(d?.agentRemoval?.jobId === job.id, 'the device page\'s "agent removed" notice names the approved action', JSON.stringify(d?.agentRemoval));
    // 0.303 (§236, the owner's decision of 2026-12-27): the last report retired the device secret it came with.
    const node = await prisma.rustdeskNode.findUnique({ where: { endpointId: gpc.id } });
    const sha = createHash('sha256').update(gpc.secret).digest('hex');
    check(node?.agentSecretHash === null && node.retiredSecretHash === sha, '0.303: the last report retired the device secret (as a rotation retires one)', JSON.stringify({ bound: !!node?.agentSecretHash }));
    const hb = await heartbeat(gpc);
    const rej = await prisma.activityLog.findMany({ where: { resourceId: gpc.id, action: 'ENDPOINT_HEARTBEAT_REJECTED' } });
    check(hb.status === 401 && rej.some((x) => x.metadata?.reason === 'secret_retired'), '0.303: a copy of it no longer authenticates a heartbeat (refused as secret_retired)', msg(hb));
  }

  section('Not acknowledged: nothing is removed');
  {
    const r = await ask(gpc2, { rustdesk: 'remove', reason: 'decommissioning this one' });
    const job = r.body?.data?.job;
    await approveBoth(job.id);
    const env = await deliver(gpc2, job.id);
    const res = await startAgent(gpc2, job.id, env, ['-ack-wait', '1500ms', '-ack-poll', '100ms']);
    check(res.outcome === 'not_executed' && res.reason === 'start_not_acknowledged' && exists(gpc2.install) && exists(gpc2.state) && removalState(gpc2).calls.length === 0, 'no heartbeat acknowledged the start: not_executed, nothing removed, RustDesk untouched', JSON.stringify(res));
    await report(gpc2);
    const t = await target(job.id);
    check(t.status === 'NOT_EXECUTED' && t.removalStartedAt === null && t.result?.reason === 'start_not_acknowledged', 'the ordinary result records it NOT_EXECUTED', JSON.stringify({ s: t.status, r: t.result?.reason }));
    // A forged or stray last report naming a job that never started changes no job.
    let f = await req('POST', '/enrollment/agent-removed', { body: { rustdeskId: gpc2.rid, agentSecret: gpc2.secret, operator: 'approved action', rustdesk: 'kept', leftovers: 0, failed: 0, jobId: job.id } });
    check(f.status === 200 && f.body?.data?.jobMatched === false && (await target(job.id)).status === 'NOT_EXECUTED', 'a last report naming a job that never started: recorded as a report, the job unchanged', msg(f));
    f = await req('POST', '/enrollment/agent-removed', { body: { rustdeskId: gpc2.rid, agentSecret: 'x'.repeat(40), operator: 'approved action', rustdesk: 'kept', leftovers: 0, failed: 0, jobId: job.id } });
    check(f.status === 401, 'a wrong device secret → 401', msg(f));
    f = await req('POST', '/enrollment/agent-removed', { body: { rustdeskId: gpc2.rid, agentSecret: gpc2.secret, operator: 'approved action', rustdesk: 'kept', leftovers: 0, failed: 0, jobId: 'not-a-job' } });
    check(f.status === 400, 'a malformed job id → 400', msg(f));
  }

  section('Silent after starting: outcome unknown, never removed');
  {
    const r = await ask(gpc3, { rustdesk: 'remove', reason: 'reinstalling from scratch' });
    const job = r.body?.data?.job;
    await approveBoth(job.id);
    const env = await deliver(gpc3, job.id);
    const run = startAgent(gpc3, job.id, env);
    const startFile = path.join(gpc3.state, 'actions', 'results', `${job.id}.json`);
    await waitFor(() => exists(startFile), 'the starting report');
    await report(gpc3);
    const res = await run;
    check(res.outcome === 'succeeded' && res.observed?.reported === 'false' && res.observed?.rustdesk === 'removed' && removalState(gpc3).calls.includes('remove rustdesk'), 'the device removed itself and RustDesk, but its last report did not get through', JSON.stringify(res));
    let t = await target(job.id);
    check(t.status === 'DISPATCHED' && !!t.removalStartedAt, 'the portal knows only that it started');
    check(!(await deliver(gpc3, job.id)), 'once it said it was starting, its plan is never handed over again (its journal is gone)');
    let o = (await ov(gpc3)).body?.data;
    check(o?.latest?.status === 'DISPATCHED' && o.latest.startedAt, 'within the silence window it says it is waiting for the last report', JSON.stringify(o?.latest).slice(0, 200));
    await prisma.actionTarget.update({ where: { id: t.id }, data: { removalStartedAt: new Date(Date.now() - 31 * 60_000) } });
    o = (await ov(gpc3)).body?.data;
    t = await target(job.id);
    const j = await prisma.actionJob.findUnique({ where: { id: job.id } });
    check(t.status === 'UNKNOWN' && t.statusReason === 'outcome unknown — the agent went silent after starting removal' && t.result === null && j.status === 'UNKNOWN' && o?.latest?.status === 'UNKNOWN',
      'thirty minutes on: UNKNOWN, "the agent went silent after starting removal", never SUCCEEDED', JSON.stringify({ t: t.status, reason: t.statusReason, j: j.status }));
    const again = await ask(gpc3, { rustdesk: 'keep', reason: 'try again' });
    check(again.status === 409 && /uncertain outcome/.test(again.body?.message ?? ''), 'no new removal until someone reconciles it', msg(again));
    // The last report arriving late is still recorded.
    const late = await req('POST', '/enrollment/agent-removed', { body: { rustdeskId: gpc3.rid, agentSecret: gpc3.secret, operator: 'approved action', rustdesk: 'removed', leftovers: 1, failed: 0, jobId: job.id } });
    t = await target(job.id);
    check(late.status === 200 && late.body?.data?.jobMatched === true && t.status === 'SUCCEEDED' && t.result?.observed?.leftovers === '1', 'a late last report still records the outcome', JSON.stringify({ late: late.body, s: t.status }));
  }

  section('Managed Secure Access changed RustDesk: keeping it is refused on the device');
  {
    mkdirSync(path.join(gpc4.state, 'msa', 'enforce'), { recursive: true });
    const r = await ask(gpc4, { rustdesk: 'keep', reason: 'keep rustdesk please' });
    const job = r.body?.data?.job;
    await approveBoth(job.id);
    const env = await deliver(gpc4, job.id);
    const res = await startAgent(gpc4, job.id, env);
    check(res.outcome === 'refused' && res.reason === 'removal_refused' && /Managed Secure Access/.test(res.detail ?? '') && exists(gpc4.install) && removalState(gpc4).calls.length === 0, 'refused before it starts; nothing removed', JSON.stringify(res));
    await report(gpc4);
    check((await target(job.id)).status === 'REFUSED_BY_ENDPOINT', 'recorded REFUSED_BY_ENDPOINT');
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
