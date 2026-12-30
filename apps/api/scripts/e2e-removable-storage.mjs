#!/usr/bin/env node
/**
 * End-to-end proof of 0.267 (§270, sec.removable-storage): removable storage
 * set, verified and restored through the approved action
 * windows.storage.removable@1, from the device's Security tab, and a security
 * policy that requires one mode, judged from what the device reported.
 *
 * Self-contained, like e2e-update-uninstall.mjs: a signed update repository
 * from the offline release tool, the approval signer as its own process (Acme
 * in direct mode, set with the signer's CLI; Globex signed, two approvers),
 * the compiled API on its own port (3864, signer 3865/3866) against a scratch
 * database. rem0te-action-sim is the agent's real verifier, decision code and
 * executor (internal/action removablestorage.go) over a simulated Removable
 * Storage Access registry (`-removable STATE.json`): the policy values, the
 * local GPO's Registry.pol entries, and what a write does. The security
 * baseline is stored as rows, as the agent would report it.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-removable-storage.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour. The registry, the local GPO and
 * the baseline are simulated, and the action runs as the simulator, not as
 * SYSTEM from a real heartbeat; none of it has blocked a real USB drive.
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
const PORT = Number(process.env.RS_API_PORT ?? 3864);
const SIGNER_PUBLIC = Number(process.env.RS_SIGNER_PUBLIC_PORT ?? 3865);
const SIGNER_INTERNAL = Number(process.env.RS_SIGNER_INTERNAL_PORT ?? 3866);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ROOT = `http://127.0.0.1:${PORT}`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'removable-storage-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1', 'windows.storage.removable@1', 'windows.localadmin.rotate@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-rs-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.267 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
writeFileSync(keysFile, kg.stdout, { flag: 'wx', mode: 0o600 });
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`);

// ClientSt0r, only to show the action is not offered to it.
const pair = () => generateKeyPairSync('ed25519');
const pem = (k) => k.export({ type: 'spki', format: 'pem' }).toString();
const selfKey = pair(), peerReq = pair(), peerDel = pair();
writeFileSync(path.join(work, 'self.pem'), selfKey.privateKey.export({ type: 'pkcs8', format: 'pem' }));
const AUD = 'rem0te:rs-lab', PEER = `clientst0r-rs-${sfx}`;
const peersFile = path.join(work, 'peers.json');
writeFileSync(peersFile, JSON.stringify({
  self: { keyId: 'rem0te-rm-1', privateKeyFile: path.join(work, 'self.pem') },
  peers: [{ id: PEER, audience: AUD, peerAudience: 'clientst0r:rs-lab', requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }], delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }], inferenceUrl: 'http://127.0.0.1:9/api/integration/v1/inference', eventsUrl: 'http://127.0.0.1:9/api/integration/v1/events', modelProfiles: ['triage-fast'] }],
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
function simArgs(ep, jobId, extra = []) {
  return ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', '-', '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-portal', `127.0.0.1:${PORT}`, '-removable', ep.removable, ...extra];
}
const deliver = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId)?.envelope;
const report = async (ep) => {
  const h = await heartbeat(ep, { actionResults: resultsOf(ep) });
  for (const a of h.body?.data?.actionAcks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true });
  return h;
};

const created = { businesses: [], users: [] };
const target = (jobId) => prisma.actionTarget.findFirst({ where: { jobId } });
const regState = (ep) => JSON.parse(readFileSync(ep.removable, 'utf8'));
const runAgent = async (ep, jobId, envelope) => {
  const p = spawnSync(SIM, simArgs(ep, jobId), { input: JSON.stringify({ envelope }), encoding: 'utf8' });
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
};

// The Removable Storage Access policy as the agent's registry holds it, and as
// the security baseline reports it (0.243's deviceControl section).
const DISKS = '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', CDROM = '{53f56308-b6bf-11d0-94f2-00a0c91efb8b}';
const CLASS_IDS = { [DISKS]: 'removableDisks', [CDROM]: 'cdDvd', '{6AC27878-A6FA-4155-BA85-F98F491D4F33}': 'wpd', '{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}': 'tape' };
const set = (value) => ({ state: 'set', value });
const NOKEY = { state: 'nokey' };
const VALUE_IDS = ['denyAll', 'removableDisksRead', 'removableDisksWrite', 'removableDisksExecute', 'cdDvdRead', 'cdDvdWrite', 'cdDvdExecute', 'wpdRead', 'wpdWrite', 'tapeRead', 'tapeWrite', 'tapeExecute', 'floppyRead', 'floppyWrite', 'floppyExecute', 'mdmRemovableDiskDenyWrite', 'usbstorStart'];
/** What the baseline would read from the simulated registry now, plus any override. */
const readOf = (ep, over = {}) => {
  const rs = { ...Object.fromEntries(VALUE_IDS.map((id) => [id, NOKEY])), usbstorStart: set(3) };
  for (const [k, v] of Object.entries(regState(ep).values ?? {})) {
    const [sub, name] = k.split('|');
    if (sub === '' && name === 'Deny_All') rs.denyAll = set(v);
    else if (CLASS_IDS[sub]) rs[`${CLASS_IDS[sub]}${name === 'Deny_Read' ? 'Read' : 'Write'}`] = set(v);
  }
  return { ...rs, ...over };
};
let tenantId;
const baseline = async (ep, rs, at = new Date()) => prisma.diagnosticRun.create({ data: {
  endpointId: ep.id, tenantId, customerId: ep.customerId, key: 'security_baseline', status: 'COMPLETED', requestedById: null, expiresAt: at, completedAt: at,
  result: { deviceControl: { reported: true, removableStorage: rs, appLocker: { read: false, collections: [], error: null }, appIdService: { read: false, status: null, startType: null, error: null }, codeIntegrity: { read: false, kernel: null, usermode: null, error: null } } },
} });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  tenantId = tenant.id;
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (direct mode) and Globex (signed, two approvers)');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RS Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RS Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rs-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RS', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner'), dana = await mkUser('dana-globex-user');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: ['security:view'] } });
  await prisma.membership.create({ data: { userId: dana.id, tenantId: tenant.id, customerId: globex.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  const mkEp = async (hostname, business, { actions = ALL_ACTIONS, platform = 'Windows', reg = {} } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const root = path.join(work, `pc-${hostname}`);
    const state = path.join(root, 'ProgramData', 'Rem0te');
    mkdirSync(state, { recursive: true });
    const ep = { id: e.id, customerId: business.id, rid, secret, hostname, actions, state, removable: path.join(root, 'removable.json') };
    writeFileSync(ep.removable, JSON.stringify({ values: {}, calls: [], ...reg }));
    return ep;
  };
  const gpc = await mkEp('RS-GLOBEX-1', globex);
  const ggpo = await mkEp('RS-GLOBEX-GPO', globex, { reg: { localGpo: [{ Key: `Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\${DISKS}`, Value: 'Deny_Write' }] } });
  const gset = await mkEp('RS-GLOBEX-SET', globex, { reg: { values: { [`${DISKS}|Deny_Write`]: 1 } } });
  const gblind = await mkEp('RS-GLOBEX-BLIND', globex, { reg: { readBackFails: true } });
  const gmdm = await mkEp('RS-GLOBEX-MDM', globex);
  const gold = await mkEp('RS-GLOBEX-OLD', globex, { actions: ALL_ACTIONS.slice(0, 14) });
  const glinux = await mkEp('rs-globex-lnx', globex, { platform: 'Linux' });
  const apc = await mkEp('RS-ACME', acme);
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'RS olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'RS quinn' }) };
  for (const x of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: x.userId, type: 'WEBAUTHN', isActive: true, credentialId: x.credentialId, publicKey: Buffer.from(x.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  await baseline(gpc, readOf(gpc), new Date(Date.now() - 60_000));
  await baseline(gset, readOf(gset));
  await baseline(gmdm, readOf(gmdm, { mdmRemovableDiskDenyWrite: set(1) }));
  check(true, 'two customers, eight devices, five people; baselines for three');

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [kk, u] of Object.entries({ owen, bob, dana, olivia, quinn })) S[kk] = await login(u.email);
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
    // Compare the served target to the original local fixture. Never install a downloaded key.
    const expectedKeys = Buffer.from(kg.stdout);
    const digest = sha(expectedKeys);
    if (t.hashes.sha256 !== digest) throw new Error('unexpected approval target digest');
    const response = await fetch(`${API}/public/updates/targets/approval/${digest}.keys.json`, { redirect: 'error' });
    if (!response.ok || !expectedKeys.equals(Buffer.from(await response.arrayBuffer()))) throw new Error('approval key target mismatch');
  }
  const pset = signerCli(['policy', 'set', '--business', acme.id, '--approval', 'direct']);
  check(pset.status === 0, 'the signer\'s operator puts Acme in direct mode (its CLI); Globex stays signed', pset.stderr);
  for (const ep of [gpc, ggpo, gset, gblind, gmdm, gold, glinux, apc]) await heartbeat(ep, ep === glinux ? { platform: 'Linux', updateChannel: undefined, agentActions: undefined, agentSha256: undefined } : {});
  S.bobF = await stepUp(S.bob); S.owenF = await stepUp(S.owen); S.danaF = await stepUp(S.dana);
  const ov = async (ep, s = S.bob, business = globex.id) => (await req('GET', `/endpoints/${ep.id}/removable-storage`, { s, business }));
  const ask = (ep, body, s = S.bobF, business = globex.id) => req('POST', `/endpoints/${ep.id}/removable-storage`, { s, business, body });
  const askRestore = (ep, body, s = S.bobF, business = globex.id) => req('POST', `/endpoints/${ep.id}/removable-storage/restore`, { s, business, body });
  const approveBoth = async (jobId) => { await approve(jobId, pk.olivia); await approve(jobId, pk.quinn); };
  /** Request (or restore), approve twice, deliver, run the simulated agent, report. */
  const through = async (ep, body, restore = false) => {
    const r = restore ? await askRestore(ep, body) : await ask(ep, body);
    const job = r.body?.data?.job;
    if (r.status !== 201 || !job) throw new Error(`request ${JSON.stringify(body)}: ${msg(r)}`);
    await approveBoth(job.id);
    const env = await deliver(ep, job.id);
    const res = await runAgent(ep, job.id, env);
    await report(ep);
    return { job, res, t: await target(job.id) };
  };
  const BLOCK = { mode: 'block', classes: ['removable_disks'], reason: 'the customer forbids USB drives on reception PCs' };

  section('The catalog: windows.storage.removable after the update uninstall, before the Linux actions');
  {
    const cat = (await req('GET', `/actions/catalog?endpointId=${gpc.id}`, { s: S.bob, business: globex.id })).body?.data;
    const a = (cat?.actions ?? []).find((x) => x.id === 'windows.storage.removable');
    check(cat?.actions?.map((x) => `${x.id}@${x.version}`).join(',') === [...ALL_ACTIONS, 'windows.disk.cleanup@1', 'linux.health.check@1', 'linux.packages.scan@1', 'linux.packages.refresh@1', 'linux.packages.download@1', 'linux.packages.install@1', 'linux.services.restart@1', 'linux.reboot@1', 'linux.pve.discover@1', 'linux.pve.node.maintenance@1', 'linux.pve.node.reboot@1', 'linux.pve.ct.packages.scan@1', 'linux.pve.ct.packages.install@1', 'linux.pve.ct.restart@1', 'linux.pve.snapshot@1', 'linux.rustdesk.rotate@1', 'linux.script.run@1', 'linux.software.install@1', 'linux.software.uninstall@1', 'linux.rustdesk.reinstall@1'].join(','), 'GET /actions/catalog lists twenty-five, the removable-storage action fifteenth (0.268: the local administrator rotation after it, 0.269: the two application-control actions)', JSON.stringify(cat?.actions?.map((x) => x.id)));
    check(a?.direct === false && a.maxTargets === 1 && a.workstationRisk === 'high' && a.repeat?.safe === true && a.rollback?.kind === 'inverse' && a.rollback.via === 'windows.storage.removable' && a.warnings.some((w) => /not yet blocked a real USB drive/.test(w)),
      'high impact on a workstation, one device, not from the Actions tab, undone by itself, and it says it has not run on real Windows', JSON.stringify(a).slice(0, 300));
    const caps = await call('GET', '/api/integration/v1/capabilities');
    check(caps.status === 200 && !(caps.body?.features?.actions ?? []).some((x) => /storage\.removable/.test(x)), 'ClientSt0r is not offered it');
  }

  section('The Security tab: drawn only where it can work, with what was read');
  {
    let r = await ov(gpc);
    const d = r.body?.data;
    check(r.status === 200 && d?.offered === true && d.possible === true && d.approval === 'signed' && d.action?.warnings?.length >= 5 && d.classes?.length === 4, 'the owner, a signed Windows device: offered and possible, with the warnings and the four classes', JSON.stringify(r.body).slice(0, 300));
    check(d?.report?.mode === 'allow' && d.report.managedBy === 'none' && d.report.classes.every((c) => c.read === 'not_set' && c.write === 'not_set') && d.restore === null && d.policy === null, 'the report: allowed, nothing set, nothing to restore, no policy', JSON.stringify(d?.report));
    r = await ov(gpc, S.dana);
    check(r.status === 200 && r.body?.data?.offered === false && r.body.data.report === null && (r.body.data.jobs ?? []).length === 0, 'a business user without higher-risk requests: not offered, nothing drawn', JSON.stringify(r.body));
    r = await ov(glinux);
    check(r.body?.data?.offered === false && r.body.data.report === null, 'a Linux device: not offered', JSON.stringify(r.body));
    r = await ov(gold);
    check(r.body?.data?.offered === true && r.body.data.possible === false && /does not report support/.test(r.body.data.reason) && /0\.267/.test(r.body.data.fix ?? ''), 'an agent without the action: offered with the reason and what to do', JSON.stringify(r.body?.data).slice(0, 300));
    r = await ov(gblind);
    check(r.body?.data?.offered === true && r.body.data.report === null, 'a device no security check has read: offered, the state not read (never assumed allowed)', JSON.stringify(r.body?.data?.report));
    r = await ov(gset);
    check(r.body?.data?.report?.mode === 'read_only' && r.body.data.report.managedBy === 'other', 'a value Rem0te did not set: read-only, set by something other than Rem0te', JSON.stringify(r.body?.data?.report));
    r = await ov(gmdm);
    check(r.body?.data?.report?.mdmSets === true && r.body.data.report.managedBy === 'other' && /MDM/.test(r.body.data.report.managedWords), 'an MDM deny-write: the conflict is reported', JSON.stringify(r.body?.data?.report));
    r = await ov(apc, S.owen, acme.id);
    check(r.body?.data?.offered === true && r.body.data.possible === false && /direct mode/.test(r.body.data.reason), 'a direct-mode customer: offered, not possible, says why', JSON.stringify(r.body?.data).slice(0, 300));
    r = await ov(gpc, S.owen, acme.id);
    check(r.status === 403 || r.status === 404, 'another customer\'s device: refused', msg(r));
  }

  section('Refused before any plan exists');
  {
    const before = await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } });
    let r = await req('POST', `/endpoints/${gpc.id}/actions`, { s: S.bobF, business: globex.id, body: { actionId: 'windows.storage.removable', version: 1, params: { mode: 'block', classes: ['removable_disks'] }, reason: 'straight from the Actions tab' } });
    check(r.status === 400 && code(r) === 'ACTION_NOT_DIRECT', 'from the Actions tab → 400 ACTION_NOT_DIRECT', msg(r));
    r = await ask(gpc, BLOCK, S.bob);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && /storage\.removable/.test(JSON.stringify(r.body)), 'without a fresh confirmation when the policy asks → 403 STEP_UP_REQUIRED (storage.removable)', msg(r));
    r = await ask(gpc, BLOCK, S.danaF);
    check(r.status === 403 && code(r) === 'ACTION_NOT_GRANTED', 'a business user, even freshly signed in → 403 ACTION_NOT_GRANTED', msg(r));
    for (const [what, body] of [['mode restore asked directly', { ...BLOCK, mode: 'restore' }], ['an unknown class', { ...BLOCK, classes: ['floppy'] }], ['a GUID for a class', { ...BLOCK, classes: [DISKS] }],
      ['an extra key', { ...BLOCK, denyAll: 1 }], ['no reason', { mode: 'block', classes: ['removable_disks'] }], ['Block in capitals', { ...BLOCK, mode: 'Block' }], ['no class', { ...BLOCK, classes: [] }]]) {
      r = await ask(gpc, body);
      check(r.status === 400 && code(r) === 'INVALID_REQUEST', `${what} → 400 INVALID_REQUEST`, msg(r));
    }
    r = await ask(gpc, { ...BLOCK, classes: ['removable_disks', 'removable_disks'] });
    check(r.status === 400, 'a class twice → 400', msg(r));
    r = await ask(gmdm, BLOCK);
    check(r.status === 409 && code(r) === 'STORAGE_MANAGED_ELSEWHERE' && /MDM/.test(r.body?.message ?? ''), 'the report shows an MDM setting it → 409 STORAGE_MANAGED_ELSEWHERE, never fought', msg(r));
    r = await ask(apc, BLOCK, S.owenF, acme.id);
    check(r.status === 409 && code(r) === 'REMOVABLE_STORAGE_NOT_POSSIBLE' && /direct mode/.test(r.body?.message ?? ''), 'a direct-mode customer → 409, never signed at once', msg(r));
    r = await ask(gold, BLOCK);
    check(r.status === 409 && code(r) === 'REMOVABLE_STORAGE_NOT_POSSIBLE', 'an agent without the action → 409', msg(r));
    r = await askRestore(gpc, { jobId: 'a'.repeat(32), reason: 'nothing to restore' });
    check(r.status === 409 && code(r) === 'NOTHING_TO_RESTORE', 'a restore with no recorded change → 409 NOTHING_TO_RESTORE', msg(r));
    r = await askRestore(gpc, { jobId: 'a'.repeat(32), reason: 'x', previous: { removable_disks: { read: 'absent', write: 'absent' } } });
    check(r.status === 400, 'a restore that names its own values → 400 (the values come only from the recorded run)', msg(r));
    const pz = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: globex.id, kinds: ['actions'], reason: `RS ${sfx}: suspected compromise`, setById: bob.id, setBy: 'msp' } });
    r = await ask(gpc, BLOCK);
    const o = (await ov(gpc)).body?.data;
    check(r.status === 409 && code(r) === 'REMOVABLE_STORAGE_NOT_POSSIBLE' && o?.possible === false && /suspended/i.test(o.reason ?? ''), 'the customer\'s approved actions are paused (containment) → 409, and the tab says why', `${msg(r)} ${o?.reason}`);
    await prisma.containmentPause.update({ where: { id: pz.id }, data: { clearedAt: new Date(), clearedById: bob.id, clearReason: 'e2e' } });
    check(await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } }) === before, 'none of those made a job');
  }

  section('Block: two approvers, then the device writes, reads back and records what it found');
  let blockJob;
  {
    const r = await ask(gpc, BLOCK);
    const job = r.body?.data?.job;
    blockJob = job;
    check(r.status === 201 && job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.risk === 'high' && !job.direct, 'requested with a fresh confirmation: AWAITING_APPROVAL, two approvers, high', msg(r));
    const page = await (await fetch(job.approvalUrl)).text();
    check(page.includes('windows.storage.removable') && page.includes('removable_disks') && page.includes('stops everyone on the device'), 'the approval page names the action, the class and the warning');
    const second = await ask(gpc, { ...BLOCK, mode: 'allow' });
    check(second.status === 409, 'while it is open, a second change on the device is not possible', msg(second));
    await approve(job.id, pk.olivia);
    check(!(await deliver(gpc, job.id)), 'nothing is delivered after one approver');
    await approve(job.id, pk.quinn);
    const plan = (await prisma.actionJob.findUnique({ where: { id: job.id } })).plan;
    check(JSON.stringify(plan.params) === JSON.stringify({ mode: 'block', classes: ['removable_disks'] }) && plan.policy.approvalsRequired === 2 && plan.policy.approval === undefined, 'the plan signs exactly the mode and the class, two approvers, not direct', JSON.stringify(plan.params));
    const env = await deliver(gpc, job.id);
    check(!!env, 'delivered at the next heartbeat');
    const res = await runAgent(gpc, job.id, env);
    check(res.outcome === 'succeeded' && res.observed?.['before.removable_disks.read'] === 'absent' && res.observed?.['after.removable_disks.read'] === '1' && res.observed?.['after.removable_disks.write'] === '1' && res.observed?.effective === 'true',
      'the device wrote both values and read them back as written', JSON.stringify(res).slice(0, 400));
    check(JSON.stringify(regState(gpc).calls) === JSON.stringify([`set=1 ${DISKS}|Deny_Read`, `set=1 ${DISKS}|Deny_Write`]), 'exactly two writes, Deny_Read and Deny_Write of removable disks, nothing else', JSON.stringify(regState(gpc).calls));
    await report(gpc);
    const t = await target(job.id);
    check(t.status === 'SUCCEEDED' && t.outcome === 'succeeded', 'recorded SUCCEEDED', JSON.stringify({ s: t.status, o: t.outcome }));
    const rows = await prisma.activityLog.findMany({ where: { resourceId: job.id } });
    check(rows.some((x) => x.action === 'ACTION_REQUESTED' && x.metadata?.params?.mode === 'block') && rows.some((x) => x.action === 'ACTION_RESULT' && x.metadata?.outcome === 'succeeded'), 'audited: the request with its mode, and the result', rows.map((x) => x.action).join(', '));
    let o = (await ov(gpc)).body?.data;
    check(o?.jobs?.[0]?.outcome === 'succeeded' && o.restore?.jobId === job.id && o.report?.managedBy === 'not_read_since', 'the tab shows it applied, offers its restore, and says the state has not been read since', JSON.stringify({ j: o?.jobs?.[0], r: o?.restore, m: o?.report?.managedBy }));
    await baseline(gpc, readOf(gpc));
    o = (await ov(gpc)).body?.data;
    check(o?.report?.mode === 'block' && o.report.managedBy === 'rem0te', 'after the next security check: blocked, set by Rem0te', JSON.stringify(o?.report));
  }

  section('Read-only over Rem0te\'s own values, then restore what the newest change found');
  {
    const { res, t, job } = await through(gpc, { ...BLOCK, mode: 'read_only', reason: 'reception may open files from drives again' });
    check(res.outcome === 'succeeded' && res.observed?.changed === '1' && t.status === 'SUCCEEDED', 'Rem0te may change its own values: one value removed, read back', JSON.stringify(res).slice(0, 300));
    let o = (await ov(gpc)).body?.data;
    check(o?.restore?.jobId === job.id, 'the restore offered is now the newest change\'s', JSON.stringify(o?.restore));
    let r = await askRestore(gpc, { jobId: blockJob.id, reason: 'restore the older one' });
    check(r.status === 409 && code(r) === 'NOTHING_TO_RESTORE', 'an older change cannot be restored past the newest', msg(r));
    const rr = await through(gpc, { jobId: job.id, reason: 'put back what the read-only change found' }, true);
    const plan = (await prisma.actionJob.findUnique({ where: { id: rr.job.id } })).plan;
    check(JSON.stringify(plan.params) === JSON.stringify({ mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: '1', write: '1' } } }), 'the restore plan names exactly the values the device read before', JSON.stringify(plan.params));
    check(rr.res.outcome === 'succeeded' && regState(gpc).values[`${DISKS}|Deny_Read`] === 1, 'restored and read back: blocked again', JSON.stringify(rr.res).slice(0, 300));
    const again = await through(gpc, { ...BLOCK, reason: 'block again: already in place' });
    check(again.res.outcome === 'succeeded' && again.res.observed?.changed === '0' && /already in place/.test(again.res.detail ?? ''), 'asked again for what is in place: succeeded, nothing written', JSON.stringify(again.res).slice(0, 300));
    o = (await ov(gpc)).body?.data;
    check(o?.restore?.jobId === rr.job.id, 'a change that wrote nothing offers no restore of its own', JSON.stringify(o?.restore));
    r = await askRestore(gpc, { jobId: again.job.id, reason: 'restore a no-op' });
    check(r.status === 409, 'and cannot be restored', msg(r));
  }

  section('On the device: Group Policy and values Rem0te did not set are refused, nothing written');
  {
    let { res, t } = await through(ggpo, BLOCK);
    check(res.outcome === 'refused' && res.reason === 'gpo_managed' && regState(ggpo).calls.length === 0 && t.status === 'REFUSED_BY_ENDPOINT', 'the local GPO sets it: refused gpo_managed, nothing written', JSON.stringify(res).slice(0, 300));
    ({ res } = await through(gset, { ...BLOCK, mode: 'allow', reason: 'allow drives here' }));
    check(res.outcome === 'refused' && res.reason === 'set_elsewhere' && regState(gset).calls.length === 0, 'a value Rem0te did not set: refused set_elsewhere, nothing written', JSON.stringify(res).slice(0, 300));
    const j = (await ov(gset)).body?.data?.jobs?.[0];
    check(j?.status === 'REFUSED_BY_ENDPOINT' && /Rem0te did not set it/.test(j.explanation ?? ''), 'the tab says why, in words', JSON.stringify(j));
  }

  section('The values cannot be read back: outcome unknown, never applied');
  {
    const { job, res, t } = await through(gblind, BLOCK);
    check(res.outcome === 'uncertain' && res.reason === 'unverified' && regState(gblind).calls.length === 2, 'written but not read back: uncertain (unverified)', JSON.stringify(res).slice(0, 300));
    check(t.status === 'UNKNOWN', 'recorded UNKNOWN', t.status);
    const r = await ask(gblind, BLOCK);
    check(r.status === 409 && /uncertain outcome/.test(r.body?.message ?? ''), 'no new change on the device until someone reconciles it', msg(r));
    const o = (await ov(gblind)).body?.data;
    check(o?.restore === null, 'an unverified change offers no restore', JSON.stringify(o?.restore));
    const rec = await req('POST', `/actions/${job.id}/reconcile`, { s: S.bob, business: globex.id, body: { found: 'other', note: 'checked the policy on the device: both values set' } });
    check(rec.status === 200 || rec.status === 201, 'reconciled by a person', msg(rec));
    const after = (await ov(gblind)).body?.data;
    check(after?.possible === true, 'once reconciled, a change may be asked for again', JSON.stringify({ possible: after?.possible, reason: after?.reason }));
  }

  section('A security policy requires one mode: compliance from what was read, applied only by a person\'s request');
  {
    const P = require(path.join(dist, 'security-center', 'policies.js'));
    const doc = P.parseRevision({ schema: 1, settings: [{ control: 'win.removable_storage.blocked', value: 'required' }] });
    const pol = await prisma.securityPolicy.create({ data: { id: randomBytes(12).toString('hex'), tenantId: tenant.id, customerId: globex.id, name: `RS block ${sfx}`, createdById: bob.id } });
    await prisma.securityPolicyRevision.create({ data: { id: randomBytes(12).toString('hex'), policyId: pol.id, number: 1, document: doc.doc, digest: P.digestOf(doc.doc), reason: 'reception PCs: no USB drives', createdById: bob.id } });
    await prisma.securityPolicyAssignment.create({ data: { id: randomBytes(12).toString('hex'), policyId: pol.id, tenantId: tenant.id, customerId: globex.id, scopeKind: 'customer', startedAt: new Date(), createdById: bob.id } });
    let o = (await ov(gpc)).body?.data;
    check(o?.policy?.state === 'set' && o.policy.mode === 'block' && o.policy.compliance === 'compliant' && o.policy.policy?.name === `RS block ${sfx}`, 'the policy requires Block; the newest security check read the device blocked: compliant', JSON.stringify(o?.policy));
    await baseline(gpc, readOf(gpc, { removableDisksRead: set(0) }));
    o = (await ov(gpc)).body?.data;
    check(o?.policy?.compliance === 'not_compliant' && o.report?.mode === 'read_only' && o.report.managedBy === 'changed', 'a newer check reads Deny_Read set to 0: not compliant, and changed since Rem0te set it', JSON.stringify({ p: o?.policy, m: o?.report?.mode, by: o?.report?.managedBy }));
    o = (await ov(gset)).body?.data;
    check(o?.policy?.compliance === 'not_compliant', 'a read-only device under a block policy: not compliant', JSON.stringify(o?.policy));
    o = (await ov(gblind)).body?.data;
    check(o?.policy?.compliance === 'unknown', 'a device never read: unknown, never compliant', JSON.stringify(o?.policy));
    o = (await ov(gpc, S.dana)).body?.data;
    check(o?.policy === null, 'someone without security:view does not see the policy', JSON.stringify(o?.policy));
    const jobs = await prisma.actionJob.count({ where: { customerId: globex.id, actionId: 'windows.storage.removable' } });
    await sleep(1500);
    check(await prisma.actionJob.count({ where: { customerId: globex.id, actionId: 'windows.storage.removable' } }) === jobs, 'nothing is applied on its own: no plan appears for the non-compliant device');
    const eff = await req('GET', `/security/policies/devices/${gset.id}/effective`, { s: S.bob, business: globex.id });
    const setting = (eff.body?.data?.settings ?? []).find((x) => x.controlId === 'win.removable_storage.blocked');
    check(eff.status === 200 && setting?.compliance === 'not_compliant', 'the Center\'s effective policy agrees (judged from the baseline, never a stored finding)', `${eff.status} ${JSON.stringify(setting)}`);
    const f = await req('GET', `/endpoints/${gpc.id}/security-findings`, { s: S.bob, business: globex.id });
    check(f.status === 200 && !JSON.stringify(f.body).includes('win.removable_storage.'.concat('blocked')) && !JSON.stringify(f.body).includes('win.removable_storage.allowed'), 'the policy-only controls are never listed as findings', `${f.status}`);
    const two = await prisma.securityPolicy.create({ data: { id: randomBytes(12).toString('hex'), tenantId: tenant.id, customerId: globex.id, name: `RS allow ${sfx}`, createdById: bob.id } });
    const doc2 = P.parseRevision({ schema: 1, settings: [{ control: 'win.removable_storage.allowed', value: 'required' }] });
    await prisma.securityPolicyRevision.create({ data: { id: randomBytes(12).toString('hex'), policyId: two.id, number: 1, document: doc2.doc, digest: P.digestOf(doc2.doc), reason: 'drives allowed', createdById: bob.id } });
    await prisma.securityPolicyAssignment.create({ data: { id: randomBytes(12).toString('hex'), policyId: two.id, tenantId: tenant.id, customerId: globex.id, scopeKind: 'customer', startedAt: new Date(), createdById: bob.id } });
    o = (await ov(gpc)).body?.data;
    check(o?.policy?.state === 'conflict' && o.policy.compliance === 'conflict' && /one mode/.test(o.policy.reason), 'two policies requiring different modes at the same level: a conflict, never a winner', JSON.stringify(o?.policy));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      // The customers take their security policies, revisions and assignments with them (0118's triggers allow only that).
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.containmentPause.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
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
