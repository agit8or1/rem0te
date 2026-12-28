#!/usr/bin/env node
/**
 * End-to-end proof of 0.268 (§271, sec.local-admin-passwords): a customer's
 * local administrator password policy, rotation through the approved action
 * windows.localadmin.rotate@1 with the password escrowed encrypted to the
 * portal's key, the audited reveal, and the rotation the schedule asks for
 * after a reveal.
 *
 * Self-contained, like e2e-update-uninstall.mjs: a signed update repository
 * from the offline release tool, the approval signer as its own process (Acme
 * in direct mode, set with the signer's CLI; Globex signed, two approvers),
 * the compiled API on its own port (3874, signer 3875/3876) against a scratch
 * database, with its local administrator sweep every 1.5 s (a test-only
 * interval). rem0te-action-sim is the agent's real verifier, decision code,
 * password generator, encryption and executor (internal/action localadmin.go)
 * over a simulated computer (`-localadmin STATE.json`): the Windows LAPS
 * policy roots, the local accounts (each password only as its SHA-256) and
 * what a logon check answers. Security checks are stored as rows.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-local-admin.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour. The accounts, the LAPS policy
 * and the logon check are simulated, and the action runs as the simulator,
 * not as SYSTEM from a real heartbeat; none of it has set a password on a
 * real Windows computer.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, pbkdf2Sync, randomBytes, timingSafeEqual } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { isDeepStrictEqual } from 'node:util';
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
const PORT = Number(process.env.LA_API_PORT ?? 3874);
const SIGNER_PUBLIC = Number(process.env.LA_SIGNER_PUBLIC_PORT ?? 3875);
const SIGNER_INTERNAL = Number(process.env.LA_SIGNER_INTERNAL_PORT ?? 3876);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ROOT = `http://127.0.0.1:${PORT}`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'local-admin-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1', 'windows.storage.removable@1', 'windows.localadmin.rotate@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-la-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.268 '), randomBytes(64), slot]);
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
const AUD = 'rem0te:la-lab', PEER = `clientst0r-la-${sfx}`;
const peersFile = path.join(work, 'peers.json');
writeFileSync(peersFile, JSON.stringify({
  self: { keyId: 'rem0te-rm-1', privateKeyFile: path.join(work, 'self.pem') },
  peers: [{ id: PEER, audience: AUD, peerAudience: 'clientst0r:la-lab', requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }], delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }], inferenceUrl: 'http://127.0.0.1:9/api/integration/v1/inference', eventsUrl: 'http://127.0.0.1:9/api/integration/v1/events', modelProfiles: ['triage-fast'] }],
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
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', LOCAL_ADMIN_SWEEP_MS: '1500',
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
const msg = (r) => `HTTP ${r.status}`;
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
const keysFile = path.join(files, 'approval-keys.json');
// 0.311 (§271): the escrow key list the release owner published, when a test sets one (null: none published).
let escrowKeysFile = null;
function simulate(ep, jobId, envelope, content) {
  const args = ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', '-', '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-portal', `127.0.0.1:${PORT}`, '-localadmin', ep.la];
  if (escrowKeysFile) args.push('-escrow-keys', escrowKeysFile);
  return spawnSync(SIM, args, { input: JSON.stringify({ envelope, content }), encoding: 'utf8' });
}
const deliver = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId)?.envelope;
const report = async (ep) => {
  const h = await heartbeat(ep, { actionResults: resultsOf(ep) });
  for (const a of h.body?.data?.actionAcks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true });
  return h;
};

const created = { businesses: [], users: [] };
const target = (jobId) => prisma.actionTarget.findFirst({ where: { jobId } });
const simState = (ep) => JSON.parse(readFileSync(ep.la, 'utf8'));
const runAgent = async (ep, jobId, envelope) => {
  const p = simulate(ep, jobId, envelope);
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
};

function initialVerifier(password) {
  const salt = randomBytes(16);
  return Buffer.concat([salt, pbkdf2Sync(password, salt, 600_000, 32, 'sha256')]).toString('hex');
}
function matchesVerifier(password, stored) {
  if (typeof password !== 'string' || typeof stored !== 'string' || !/^[0-9a-f]{96}$/.test(stored)) return false;
  const bytes = Buffer.from(stored, 'hex');
  return timingSafeEqual(pbkdf2Sync(password, bytes.subarray(0, 16), 600_000, 32, 'sha256'), bytes.subarray(16));
}
const none = () => ({ exists: false, values: 0 });
/** A simulated computer: the managed account (an administrator), no LAPS, logon checks pass. */
const simComputer = (over = {}) => ({ laps: { csp: none(), gpo: none(), local: none() }, accounts: { 'rem0te-admin': { admin: true, verifier: initialVerifier('Original#Password1') } }, calls: [], ...over });
let tenantId;
/** A security check as the agent would report it, with its 0.268 LAPS section. */
const baseline = async (ep, lapsValues, at = new Date()) => prisma.diagnosticRun.create({ data: {
  endpointId: ep.id, tenantId, customerId: ep.customerId, key: 'security_baseline', status: 'COMPLETED', requestedById: null, expiresAt: at, completedAt: at,
  result: { laps: { reported: true, values: { cspBackupDirectory: { state: 'nokey', value: null }, gpoBackupDirectory: { state: 'nokey', value: null }, localBackupDirectory: { state: 'nokey', value: null }, legacyAdmPwdEnabled: { state: 'nokey', value: null }, ...lapsValues } } },
} });
const POLICY = { enabled: true, accountName: 'rem0te-admin', createIfMissing: false, passwordLength: 20, charset: 'alnum_symbols', rotationDays: 30, rotateAfterReveal: true, revealRotationHours: 24 };
const waitFor = async (fn, ms = 15_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v || Date.now() > end) return v; await sleep(400); } };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  tenantId = tenant.id;
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (direct mode) and Globex (signed, two approvers)');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LA Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `LA Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `la-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LA', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner'), dana = await mkUser('dana-globex-user'), rita = await mkUser('rita-globex-revealer');
  const pat = await mkUser('pat-platform-admin', { isPlatformAdmin: true });
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: dana.id, tenantId: tenant.id, customerId: globex.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  await prisma.membership.create({ data: { userId: rita.id, tenantId: tenant.id, customerId: globex.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:local_admin_reveal'] } });
  const mkEp = async (hostname, business, { actions = ALL_ACTIONS, platform = 'Windows', sim = {} } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const root = path.join(work, `pc-${hostname}`);
    const state = path.join(root, 'ProgramData', 'Rem0te');
    mkdirSync(state, { recursive: true });
    const ep = { id: e.id, customerId: business.id, rid, secret, hostname, actions, state, la: path.join(root, 'localadmin.json') };
    writeFileSync(ep.la, JSON.stringify(simComputer(sim)));
    return ep;
  };
  const gpc = await mkEp('LA-GLOBEX-1', globex);
  const glaps = await mkEp('LA-GLOBEX-LAPS', globex, { sim: { laps: { csp: none(), gpo: { exists: true, values: 3, backupDirectory: 2, accountName: 'LapsAdmin' }, local: none() } } });
  const gbase = await mkEp('LA-GLOBEX-BASE', globex);
  const gnew = await mkEp('LA-GLOBEX-NEW', globex, { sim: { accounts: {} } });
  const gunv = await mkEp('LA-GLOBEX-UNV', globex, { sim: { logon: 'error' } });
  const gold = await mkEp('LA-GLOBEX-OLD', globex, { actions: ALL_ACTIONS.slice(0, 14) });
  const glinux = await mkEp('la-globex-lnx', globex, { platform: 'Linux' });
  const apc = await mkEp('LA-ACME', acme);
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'LA olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'LA quinn' }) };
  for (const x of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: x.userId, type: 'WEBAUTHN', isActive: true, credentialId: x.credentialId, publicKey: Buffer.from(x.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  await baseline(gbase, { gpoBackupDirectory: { state: 'set', value: 1 } });
  await baseline(gpc, {});
  check(true, 'two customers, eight devices, six people; a security check for two');

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [kk, u] of Object.entries({ owen, bob, dana, rita, olivia, quinn, pat })) S[kk] = await login(u.email);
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
    const expected = readFileSync(keysFile);
    const digest = sha(expected);
    if (t.hashes.sha256 !== digest) throw new Error('approval key metadata mismatch');
    const response = await fetch(`${API}/public/updates/targets/approval/${digest}.keys.json`, { redirect: 'error' });
    if (!response.ok || !expected.equals(Buffer.from(await response.arrayBuffer()))) throw new Error('approval key fixture mismatch');
  }
  const pset = signerCli(['policy', 'set', '--business', acme.id, '--approval', 'direct']);
  check(pset.status === 0, 'the signer\'s operator puts Acme in direct mode (its CLI); Globex stays signed', pset.stderr);
  for (const ep of [gpc, glaps, gbase, gnew, gunv, gold, glinux, apc]) await heartbeat(ep, ep === glinux ? { platform: 'Linux', updateChannel: undefined, agentActions: undefined, agentSha256: undefined } : {});
  S.bobF = await stepUp(S.bob); S.owenF = await stepUp(S.owen); S.danaF = await stepUp(S.dana); S.ritaF = await stepUp(S.rita);
  const ov = async (ep, s = S.bob, business = globex.id) => req('GET', `/endpoints/${ep.id}/local-admin`, { s, business });
  const ask = (ep, body = { reason: 'first rotation of the managed account' }, s = S.bobF, business = globex.id) => req('POST', `/endpoints/${ep.id}/local-admin/rotate`, { s, business, body });
  const reveal = (ep, body = { reason: 'on site: the device lost its domain trust' }, s = S.ritaF, business = globex.id) => req('POST', `/endpoints/${ep.id}/local-admin/reveal`, { s, business, body });
  const approveBoth = async (jobId) => { await approve(jobId, pk.olivia); await approve(jobId, pk.quinn); };
  const runJob = async (ep, jobId) => { await approveBoth(jobId); const env = await deliver(ep, jobId); const res = await runAgent(ep, jobId, env); await report(ep); return { res, t: await target(jobId) }; };
  const through = async (ep, body) => { const r = await ask(ep, body); const job = r.body?.data?.job; if (r.status !== 201 || !job) throw new Error(`request: ${msg(r)}`); return { job, ...(await runJob(ep, job.id)) }; };

  section('The customer\'s policy: off by default, changed only by its owner, with a fresh confirmation');
  {
    let r = await req('GET', `/businesses/${globex.id}/local-admin-policy`, { s: S.bob, business: globex.id });
    check(r.status === 200 && r.body?.data?.policy?.enabled === false && r.body.data.set === false && r.body.data.may.edit === true, 'unset: off; the owner may change it', msg(r));
    let o = (await ov(gpc)).body?.data;
    check(o?.offered === false && o.laps === null && o.jobs.length === 0, 'with the policy off and nothing escrowed, the Security tab draws nothing', JSON.stringify(o).slice(0, 300));
    r = await req('PUT', `/businesses/${globex.id}/local-admin-policy`, { s: S.danaF, business: globex.id, body: POLICY });
    check(r.status === 403, 'a Business User cannot change it → 403', msg(r));
    r = await req('PUT', `/businesses/${globex.id}/local-admin-policy`, { s: S.bob, business: globex.id, body: POLICY });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh confirmation when the policy asks → 403 STEP_UP_REQUIRED (localadmin.manage)', msg(r));
    for (const [what, body] of [['a domain account', { ...POLICY, accountName: 'CORP\\admin' }], ['21 days', { ...POLICY, rotationDays: 21 }], ['length 18', { ...POLICY, passwordLength: 18 }], ['an extra key', { ...POLICY, password: 'Secret#1' }]]) {
      r = await req('PUT', `/businesses/${globex.id}/local-admin-policy`, { s: S.bobF, business: globex.id, body });
      check(r.status === 400 && code(r) === 'INVALID_REQUEST', `${what} → 400`, msg(r));
    }
    r = await req('PUT', `/businesses/${globex.id}/local-admin-policy`, { s: S.bobF, business: globex.id, body: POLICY });
    check(r.status === 200 && r.body?.data?.policy?.enabled === true && r.body.data.revision === 1, 'the owner turns it on', msg(r));
    r = await req('PUT', `/businesses/${globex.id}/local-admin-policy`, { s: S.owenF, business: acme.id, body: POLICY });
    check(r.status === 404 || r.status === 403, 'another customer\'s owner cannot touch it', msg(r));
    r = await req('PUT', `/businesses/${acme.id}/local-admin-policy`, { s: S.owenF, business: acme.id, body: POLICY });
    check(r.status === 200, 'Acme\'s owner turns on Acme\'s', msg(r));
    const a = await prisma.activityLog.findFirst({ where: { action: 'LOCAL_ADMIN_POLICY_CHANGED', customerId: globex.id } });
    check(a?.metadata?.after?.accountName === 'rem0te-admin' && a.actorId === bob.id, 'audited, before and after', JSON.stringify(a?.metadata));
  }

  section('The catalog: windows.localadmin.rotate after the update uninstall, before the Linux actions');
  {
    const cat = (await req('GET', `/actions/catalog?endpointId=${gpc.id}`, { s: S.bob, business: globex.id })).body?.data;
    const a = (cat?.actions ?? []).find((x) => x.id === 'windows.localadmin.rotate');
    check(cat?.actions?.map((x) => `${x.id}@${x.version}`).join(',') === [...ALL_ACTIONS, 'windows.disk.cleanup@1', 'linux.health.check@1', 'linux.packages.scan@1', 'linux.packages.refresh@1', 'linux.packages.download@1', 'linux.packages.install@1', 'linux.services.restart@1', 'linux.reboot@1', 'linux.pve.discover@1', 'linux.pve.node.maintenance@1', 'linux.pve.node.reboot@1', 'linux.pve.ct.packages.scan@1', 'linux.pve.ct.packages.install@1', 'linux.pve.ct.restart@1', 'linux.pve.snapshot@1', 'linux.rustdesk.rotate@1', 'linux.script.run@1'].join(','), 'GET /actions/catalog lists twenty-five, the rotation sixteenth', JSON.stringify(cat?.actions?.map((x) => x.id)));
    check(a?.direct === false && a.maxTargets === 1 && a.workstationRisk === 'high' && a.repeat?.safe === true && a.rollback?.kind === 'none' && a.warnings.some((w) => /never fights Windows LAPS/.test(w)), 'high impact on a workstation, one device, not from the Actions tab, and it says it never fights Windows LAPS', JSON.stringify(a).slice(0, 300));
    const caps = await call('GET', '/api/integration/v1/capabilities');
    const hits = (JSON.stringify(caps.body).match(/.{0,80}local_?admin(?!s").{0,80}/gi) ?? []);
    check(caps.status === 200 && !(caps.body?.features?.actions ?? []).some((x) => /localadmin/.test(x)) && hits.length === 0, 'ClientSt0r is offered nothing of it', `${caps.status} ${hits.join(' | ').slice(0, 400)}`);
  }

  section('The Security tab: drawn only where it can work, with the LAPS state read');
  {
    let o = (await ov(gpc)).body?.data;
    check(o?.offered === true && o.possible === true && o.managed === true && o.approval === 'signed' && o.escrow === null && o.canReveal === false && o.laps?.state === 'not_configured', 'a signed Windows device, policy on: offered, possible, nothing escrowed yet, no Windows LAPS read', JSON.stringify(o).slice(0, 400));
    o = (await ov(gbase)).body?.data;
    check(o?.offered === true && o.possible === false && o.laps?.state === 'windows_laps' && /Windows LAPS manages/.test(o.reason ?? ''), 'a security check read Windows LAPS (Entra ID): offered, not possible, says why', JSON.stringify({ p: o?.possible, r: o?.reason, l: o?.laps }));
    o = (await ov(gpc, S.dana)).body?.data;
    check(o?.offered === false, 'a business user without higher-risk requests: no rotation offered', JSON.stringify(o).slice(0, 200));
    o = (await ov(glinux)).body?.data;
    check(o?.offered === false && o.laps === null, 'a Linux device: nothing drawn', JSON.stringify(o).slice(0, 200));
    o = (await ov(gold)).body?.data;
    check(o?.offered === true && o.possible === false && /does not report support/.test(o.reason) && /0\.268/.test(o.fix ?? ''), 'an agent without the action: offered with the reason and what to do', JSON.stringify(o).slice(0, 300));
    o = (await ov(apc, S.owen, acme.id)).body?.data;
    check(o?.offered === true && o.possible === false && /direct mode/.test(o.reason ?? ''), 'a direct-mode customer: offered, not possible, says why', JSON.stringify(o).slice(0, 300));
    const r = await ov(gpc, S.owen, acme.id);
    check(r.status === 403 || r.status === 404, 'another customer\'s device: refused', msg(r));
  }

  section('Refused before any plan exists');
  {
    const before = await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } });
    let r = await req('POST', `/endpoints/${gpc.id}/actions`, { s: S.bobF, business: globex.id, body: { actionId: 'windows.localadmin.rotate', version: 1, params: {}, reason: 'straight from the Actions tab' } });
    check(r.status === 400 && code(r) === 'ACTION_NOT_DIRECT', 'from the Actions tab → 400 ACTION_NOT_DIRECT', msg(r));
    r = await ask(gpc, undefined, S.bob);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh confirmation when the policy asks → 403 STEP_UP_REQUIRED', msg(r));
    r = await ask(gpc, undefined, S.danaF);
    check(r.status === 403 && code(r) === 'ACTION_NOT_GRANTED', 'a business user, even freshly signed in → 403 ACTION_NOT_GRANTED', msg(r));
    r = await ask(gpc, { reason: 'x' });
    check(r.status === 400, 'no real reason → 400', msg(r));
    r = await ask(gpc, { reason: 'with a password', password: 'Mine#1234567890' });
    check(r.status === 400, 'a password in the request → 400 (the server never sends one)', msg(r));
    r = await ask(gbase);
    check(r.status === 409 && code(r) === 'LOCAL_ADMIN_NOT_POSSIBLE' && /Windows LAPS/.test(r.body?.message ?? ''), 'the security check shows Windows LAPS → 409, never fought', msg(r));
    r = await ask(apc, undefined, S.owenF, acme.id);
    check(r.status === 409 && code(r) === 'LOCAL_ADMIN_NOT_POSSIBLE' && /direct mode/.test(r.body?.message ?? ''), 'a direct-mode customer → 409, never signed at once', msg(r));
    r = await ask(gold);
    check(r.status === 409, 'an agent without the action → 409', msg(r));
    const pz = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: globex.id, kinds: ['actions'], reason: `LA ${sfx}: suspected compromise`, setById: bob.id, setBy: 'msp' } });
    r = await ask(gpc);
    const o = (await ov(gpc)).body?.data;
    check(r.status === 409 && o?.possible === false && /suspended/i.test(o.reason ?? ''), 'the customer\'s approved actions are paused (containment) → 409, and the tab says why', `${msg(r)} ${o?.reason}`);
    await prisma.containmentPause.update({ where: { id: pz.id }, data: { clearedAt: new Date(), clearedById: bob.id, clearReason: 'e2e' } });
    check(await prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } }) === before, 'none of those made a job');
  }

  let firstPw;
  section('Rotate: two approvers, then the device draws, escrows, sets and checks the password');
  {
    const r = await ask(gpc);
    const job = r.body?.data?.job;
    check(r.status === 201 && job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.risk === 'high' && !job.direct, 'requested with a fresh confirmation: AWAITING_APPROVAL, two approvers, high', msg(r));
    const plan = (await prisma.actionJob.findUnique({ where: { id: job.id } })).plan;
    const key = await prisma.localAdminEscrowKey.findFirst({ where: { retiredAt: null }, select: { keyId: true, publicKey: true } });
    check(plan.params.account === 'rem0te-admin' && plan.params.create === false && plan.params.length === 20 && plan.params.charset === 'alnum_symbols' && plan.params.escrowKey === key?.publicKey && plan.params.escrowKid === key?.keyId && Object.keys(plan.params).length === 6, 'the plan signs the policy\'s closed values and the escrow key, nothing else', JSON.stringify(plan.params));
    check(!JSON.stringify(plan).match(/password/i), 'no password anywhere in the plan');
    const page = await (await fetch(job.approvalUrl)).text();
    check(page.includes('windows.localadmin.rotate') && page.includes('rem0te-admin') && /never fights Windows LAPS/.test(page), 'the approval page names the action, the account and the warning');
    const second = await ask(gpc, { reason: 'a second one' });
    check(second.status === 409, 'while it is open, a second rotation on the device is not possible', msg(second));
    await approve(job.id, pk.olivia);
    check(!(await deliver(gpc, job.id)), 'nothing is delivered after one approver');
    await approve(job.id, pk.quinn);
    const env = await deliver(gpc, job.id);
    check(!!env, 'delivered at the next heartbeat');
    const res = await runAgent(gpc, job.id, env);
    check(res.outcome === 'succeeded' && res.localAdmin?.check === 'verified' && res.localAdmin.set === true && !!res.localAdmin.escrow?.ct, 'the device set it and its logon check accepted it; the result carries a ciphertext', JSON.stringify(res).slice(0, 300));
    const sim = simState(gpc);
    check(JSON.stringify(sim.calls) === JSON.stringify(['set rem0te-admin']) && !matchesVerifier('Original#Password1', sim.accounts['rem0te-admin'].verifier), 'exactly one change: the managed account\'s password', JSON.stringify(sim.calls));
    await report(gpc);
    const t = await target(job.id);
    check(t.status === 'SUCCEEDED' && t.result?.localAdmin?.escrow?.stored === 'escrowed' && !t.result.localAdmin.escrow.ct && /^[0-9a-f]{64}$/.test(t.result.localAdmin.escrow.ciphertextSha256), 'recorded SUCCEEDED; the stored result keeps the ciphertext\'s hash, not the ciphertext', JSON.stringify(t.result?.localAdmin));
    const rows = await prisma.localAdminEscrow.findMany({ where: { endpointId: gpc.id } });
    check(rows.length === 1 && rows[0].state === 'current' && rows[0].confirmedAt && rows[0].sealed && !rows[0].sealed.includes(res.localAdmin.escrow.ct) && rows[0].jobId === job.id, 'escrowed: current, confirmed, sealed again at rest (the device\'s ciphertext does not appear in the column)', JSON.stringify(rows.map((x) => ({ s: x.state, c: !!x.confirmedAt }))));
    const audit = await prisma.activityLog.findMany({ where: { OR: [{ resourceId: job.id }, { resourceId: gpc.id }] } });
    check(audit.some((x) => x.action === 'LOCAL_ADMIN_ESCROWED') && audit.some((x) => x.action === 'ACTION_RESULT') && !JSON.stringify(audit.map((x) => x.metadata)).includes(res.localAdmin.escrow.ct), 'audited (escrowed, result), and no audit row carries the ciphertext', audit.map((x) => x.action).join(','));
    const o = (await ov(gpc)).body?.data;
    check(o?.escrow?.current && o.escrow.account === 'rem0te-admin' && o.canReveal === true && o.schedule?.nextRotationAt && o.jobs[0]?.outcome === 'succeeded', 'the tab: escrowed, next rotation in 30 days; the owner may reveal', JSON.stringify({ e: o?.escrow, c: o?.canReveal, s: o?.schedule }));
    firstPw = sim.accounts['rem0te-admin'].verifier;
  }

  section('Reveal: the capability, a reason, a fresh confirmation, audited, never cached');
  {
    let o = (await ov(gpc, S.dana)).body?.data;
    check(o?.canReveal === false, 'someone without the capability is not offered it', JSON.stringify({ c: o?.canReveal }));
    let r = await reveal(gpc, undefined, S.danaF);
    check(r.status === 403 && (code(r) === 'LOCAL_ADMIN_REVEAL_NOT_GRANTED' || /local_admin_reveal/.test(JSON.stringify(r.body))), 'without computers:local_admin_reveal → 403', msg(r));
    r = await reveal(gpc, undefined, S.rita);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh confirmation when the policy asks → 403 STEP_UP_REQUIRED (localadmin.reveal)', msg(r));
    r = await reveal(gpc, { reason: '' });
    check(r.status === 400, 'no reason → 400', msg(r));
    r = await reveal(gpc, undefined, S.owenF, acme.id);
    check(r.status === 404 || r.status === 403, 'another customer\'s owner → refused, nothing revealed', msg(r));
    const raw = await fetch(`${API}/endpoints/${gpc.id}/local-admin/reveal`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), cookie: `${S.ritaF.cookie}; step_up=${S.ritaF.stepUp}`, 'x-rem0te-business': globex.id }, body: JSON.stringify({ reason: 'on site: the device lost its domain trust' }) });
    const body = await raw.json();
    const pw = body?.data?.current?.password;
    check(raw.status === 200 && typeof pw === 'string' && pw.length === 20 && matchesVerifier(pw, firstPw), 'revealed: exactly the password the device set (its salted verifier matches the simulated account)', String(raw.status));
    check(/no-store/.test(raw.headers.get('cache-control') ?? ''), 'Cache-Control: no-store', raw.headers.get('cache-control'));
    check(body.data.hideAfterSeconds === 60 && body.data.unconfirmed === null && body.data.rotationDueAt, 'shown once with a time to hide it, and a rotation is due 24 hours on', JSON.stringify({ h: body.data.hideAfterSeconds, d: body.data.rotationDueAt }));
    const a = await prisma.activityLog.findFirst({ where: { action: 'LOCAL_ADMIN_PASSWORD_REVEALED', resourceId: gpc.id }, orderBy: { createdAt: 'desc' } });
    check(a?.actorId === rita.id && a.metadata?.reason === 'on site: the device lost its domain trust' && a.metadata?.account === 'rem0te-admin', 'audited: who, the reason, the account', JSON.stringify(a?.metadata));
    const all = await prisma.activityLog.findMany({ where: { customerId: globex.id } });
    check(!JSON.stringify(all.map((x) => x.metadata)).includes(pw), 'no audit row anywhere carries the password');
    check(await prisma.activityLog.count({ where: { action: 'LOCAL_ADMIN_PASSWORD_REVEALED', actorId: { in: [dana.id, owen.id] } } }) === 0, 'the refused people revealed nothing');
    const esc = await prisma.localAdminEscrow.findFirst({ where: { endpointId: gpc.id, state: 'current' } });
    const dev = await prisma.localAdminDevice.findUnique({ where: { endpointId: gpc.id } });
    check(esc?.revealCount === 1 && dev?.revealRotationDueAt && Math.abs(dev.revealRotationDueAt.getTime() - Date.now() - 24 * 3600_000) < 120_000, 'the reveal is counted, and a rotation is due in 24 hours', JSON.stringify({ n: esc?.revealCount, due: dev?.revealRotationDueAt }));
    o = (await ov(gpc)).body?.data;
    check(o?.schedule?.revealRotationDueAt && o.escrow.current.revealCount === 1, 'the tab shows the reveal and the rotation it scheduled', JSON.stringify(o?.schedule));
  }

  section('After the reveal: the schedule asks for a rotation, two approvers sign it, the old password is erased');
  {
    const before = await prisma.actionJob.count({ where: { endpointId: gpc.id, actionId: 'windows.localadmin.rotate' } });
    await sleep(3500);
    check(await prisma.actionJob.count({ where: { endpointId: gpc.id, actionId: 'windows.localadmin.rotate' } }) === before, 'not before it is due');
    await prisma.localAdminDevice.update({ where: { endpointId: gpc.id }, data: { revealRotationDueAt: new Date(Date.now() - 1000), lastAttemptAt: null } });
    const job = await waitFor(() => prisma.actionJob.findFirst({ where: { endpointId: gpc.id, actionId: 'windows.localadmin.rotate', reason: { contains: 'revealed' } } }));
    check(job?.status === 'AWAITING_APPROVAL' && job.requestedById === bob.id && job.approvalsRequired === 2, 'the sweep asked for it in the name of the policy\'s author: two approvers, never signed on its own', JSON.stringify({ s: job?.status, by: job?.requestedById === bob.id }));
    await sleep(3500);
    check(await prisma.actionJob.count({ where: { endpointId: gpc.id, actionId: 'windows.localadmin.rotate' } }) === before + 1, 'once asked, not asked again while it is open');
    const { res, t } = await runJob(gpc, job.id);
    check(res.outcome === 'succeeded' && t.status === 'SUCCEEDED', 'approved, delivered, rotated', JSON.stringify(res).slice(0, 200));
    const rows = await prisma.localAdminEscrow.findMany({ where: { endpointId: gpc.id }, orderBy: { createdAt: 'asc' } });
    check(rows.length === 2 && rows[0].state === 'superseded' && rows[0].sealed === null && rows[0].erasedAt && rows[1].state === 'current', 'the previous password is erased once the new one is confirmed; one current', JSON.stringify(rows.map((x) => [x.state, !!x.sealed])));
    const dev = await prisma.localAdminDevice.findUnique({ where: { endpointId: gpc.id } });
    check(dev?.revealRotationDueAt === null, 'the reveal\'s rotation is done', JSON.stringify(dev));
    const r = await reveal(gpc, { reason: 'check the rotation took' });
    check(r.status === 200 && matchesVerifier(r.body?.data?.current?.password, simState(gpc).accounts['rem0te-admin'].verifier) && !matchesVerifier(r.body?.data?.current?.password, firstPw), 'a new reveal gives the new password, not the old', msg(r));
  }

  section('The interval: a password older than the policy\'s 30 days is asked to rotate');
  {
    await prisma.localAdminEscrow.updateMany({ where: { endpointId: gpc.id, state: 'current' }, data: { confirmedAt: new Date(Date.now() - 31 * 86400_000) } });
    await prisma.localAdminDevice.update({ where: { endpointId: gpc.id }, data: { revealRotationDueAt: null, lastAttemptAt: null } });
    const job = await waitFor(() => prisma.actionJob.findFirst({ where: { endpointId: gpc.id, actionId: 'windows.localadmin.rotate', reason: { contains: 'older than 30 days' } } }));
    check(job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2, 'requested, waiting for two approvers', JSON.stringify(job?.status));
    const c = await req('POST', `/actions/${job.id}/cancel`, { s: S.bob, business: globex.id });
    check(c.status === 200 || c.status === 201, 'canceled by a person: nothing ran', msg(c));
  }

  section('On the device: Windows LAPS, a missing account and an unconfirmed password');
  {
    let { res, t } = await through(glaps);
    check(res.outcome === 'refused' && res.reason === 'windows_laps_configured' && simState(glaps).calls.length === 0 && t.status === 'REFUSED_BY_ENDPOINT' && !res.localAdmin?.escrow, 'Windows LAPS (Group Policy, Active Directory) configured: refused, nothing changed, nothing escrowed', JSON.stringify(res).slice(0, 300));
    let o = (await ov(glaps)).body?.data;
    check(o?.laps?.state === 'windows_laps' && o.possible === false && /Active Directory/.test(o.laps.words) && /Windows LAPS manages/.test(o.jobs?.[0]?.explanation ?? ''), 'the device\'s own reading is recorded: the tab says Windows LAPS manages it, and why the job was refused', JSON.stringify({ l: o?.laps, j: o?.jobs?.[0]?.explanation }));
    check(await prisma.localAdminEscrow.count({ where: { endpointId: glaps.id } }) === 0, 'and nothing is escrowed for it');
    ({ res } = await through(gnew));
    check(res.outcome === 'refused' && res.reason === 'account_missing' && simState(gnew).calls.length === 0, 'the account is missing and the policy does not create it: refused, nothing created', JSON.stringify(res).slice(0, 300));
    ({ res, t } = await through(gunv));
    check(res.outcome === 'uncertain' && res.reason === 'unverified' && t.status === 'UNKNOWN', 'set, but the logon check could not tell: uncertain, recorded UNKNOWN', JSON.stringify(res).slice(0, 300));
    const rows = await prisma.localAdminEscrow.findMany({ where: { endpointId: gunv.id } });
    check(rows.length === 1 && rows[0].state === 'pending' && rows[0].sealed && !rows[0].confirmedAt, 'escrowed as unconfirmed (the device may have it), never lost', JSON.stringify(rows.map((x) => x.state)));
    const r = await reveal(gunv, { reason: 'the rotation was uncertain' });
    check(r.status === 200 && r.body?.data?.current === null && matchesVerifier(r.body?.data?.unconfirmed?.password, simState(gunv).accounts['rem0te-admin'].verifier), 'its reveal gives the unconfirmed password, labelled so', msg(r));
    o = (await ov(gunv)).body?.data;
    check(o?.escrow?.unconfirmed && o.possible === false && /uncertain/.test(o.reason ?? ''), 'no new rotation until someone reconciles it', JSON.stringify({ e: o?.escrow, r: o?.reason }));
  }

  section('Never exported, never offered elsewhere');
  {
    const ex = await req('GET', `/endpoints/${gpc.id}`, { s: S.bob, business: globex.id });
    check(ex.status === 200 && !/escrow|sealed|commitment/i.test(JSON.stringify(ex.body)), 'the device record carries nothing of it', JSON.stringify(ex.body).slice(0, 120));
    const jobs = await req('GET', `/endpoints/${gpc.id}/actions`, { s: S.bob, business: globex.id });
    check(jobs.status === 200 && !JSON.stringify(jobs.body).includes('"ct"') && !JSON.stringify(jobs.body).includes('commitSalt'), 'the device\'s job list carries no ciphertext', `${jobs.status}`);
  }

  section('Offboarding someone who was shown a password makes its rotation due (sec.local-admin-offboarding-rotation)');
  {
    // Rita's last reveal of LA-GLOBEX-1 came after its current password was confirmed (the interval section aged it), so it is still the one she saw.
    const seen = await prisma.activityLog.findFirst({ where: { action: 'LOCAL_ADMIN_PASSWORD_REVEALED', actorId: rita.id, resourceId: gpc.id }, orderBy: { createdAt: 'desc' } });
    const cur = await prisma.localAdminEscrow.findFirst({ where: { endpointId: gpc.id, state: 'current' } });
    let dev = await prisma.localAdminDevice.findUnique({ where: { endpointId: gpc.id } });
    check(!!seen && cur?.confirmedAt < seen.createdAt && !(dev?.revealRotationDueAt && dev.revealRotationDueAt <= new Date()), 'before: Rita saw the current password, and no rotation is due yet', JSON.stringify({ due: dev?.revealRotationDueAt }));
    // Every device Rita revealed whose password has not been confirmed since (the sections above revealed more than one).
    const revealed = await prisma.activityLog.findMany({ where: { action: 'LOCAL_ADMIN_PASSWORD_REVEALED', actorId: rita.id }, select: { resourceId: true, createdAt: true } });
    const lastSeen = new Map(); for (const x of revealed) if (!lastSeen.has(x.resourceId) || x.createdAt > lastSeen.get(x.resourceId)) lastSeen.set(x.resourceId, x.createdAt);
    const expected = [];
    for (const [id, at] of lastSeen) { const c = await prisma.localAdminEscrow.findFirst({ where: { endpointId: id, state: 'current' } }); if (!(c?.confirmedAt && c.confirmedAt > at)) expected.push(id); }
    const t0 = new Date();
    const r = await req('POST', '/offboarding', { s: S.bobF, business: globex.id, body: { userId: rita.id, businessId: globex.id, notes: 'left the company' } });
    check(r.status === 200 || r.status === 201, 'the owner offboards Rita from Globex', msg(r));
    const step = (r.body?.data?.steps ?? []).find((x) => x.key === 'local_admin_rotation');
    check(step?.state === 'pending' && step.count === expected.length && expected.includes(gpc.id), 'the case has a local administrator step: every device she was shown and not rotated since, pending (two approvers, then the device)', JSON.stringify({ step, expected: expected.length }));
    dev = await prisma.localAdminDevice.findUnique({ where: { endpointId: gpc.id } });
    check(dev?.revealRotationDueAt && dev.revealRotationDueAt <= new Date(), 'the rotation is due now, not in a day', JSON.stringify({ due: dev?.revealRotationDueAt }));
    const a = await prisma.activityLog.findMany({ where: { action: 'LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION', createdAt: { gte: t0 } } });
    check(a.length === expected.length && JSON.stringify(a.map((x) => x.resourceId).sort()) === JSON.stringify([...expected].sort()) && a.every((x) => x.actorId === bob.id && x.customerId === globex.id && x.metadata?.subjectUserId === rita.id && x.metadata?.trigger === 'offboarding' && x.metadata?.policyEnabled === true && !/password"?:/i.test(JSON.stringify(x.metadata))),
      'audited once per device (LOCAL_ADMIN_ROTATION_DUE_AFTER_REVOCATION): who offboarded whom, why; only the devices she was shown', JSON.stringify(a.map((x) => [x.resourceId === gpc.id, x.metadata])));
    // The schedule asks for it as after any reveal. Its six-hour back-off after the request the interval section cancelled is skipped here, as above.
    await prisma.localAdminDevice.update({ where: { endpointId: gpc.id }, data: { lastAttemptAt: null } });
    const job = await waitFor(() => prisma.actionJob.findFirst({ where: { endpointId: gpc.id, actionId: 'windows.localadmin.rotate', reason: { contains: 'revealed' }, createdAt: { gte: t0 } } }));
    check(job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.requestedById === bob.id, 'the schedule asks for the rotation in the policy author\'s name; two approvers, never signed on its own', JSON.stringify({ s: job?.status, n: job?.approvalsRequired }));
    const again = await req('POST', '/offboarding', { s: S.bobF, business: globex.id, body: { userId: dana.id, businessId: globex.id, notes: 'moved on' } });
    check((again.status === 200 || again.status === 201) && (again.body?.data?.steps ?? []).find((x) => x.key === 'local_admin_rotation')?.state === 'skipped', 'someone who was never shown a password: the step is skipped, nothing made due', msg(again));
  }

  section('The escrow key list (0.311, §271): shown to a Platform Admin; once published, the device refuses any other key');
  {
    const key = await prisma.localAdminEscrowKey.findFirst({ where: { retiredAt: null }, select: { keyId: true, publicKey: true } });
    let r = await req('GET', `/businesses/${globex.id}/local-admin-policy`, { s: S.bob, business: globex.id });
    check(r.status === 200 && r.body?.data?.escrowKeyList === null, 'a Business Owner is not shown the list', msg(r));
    r = await req('GET', `/businesses/${globex.id}/local-admin-policy`, { s: S.pat, business: globex.id });
    const list = r.body?.data?.escrowKeyList;
    if (!key?.keyId || !key.publicKey) throw new Error('Missing local public escrow fixture');
    const expected = { schema: 'rem0te-laps-escrow-keys/1', keys: [{ kid: key.keyId, x25519: key.publicKey }] };
    const matchesPublicList = (candidate) => isDeepStrictEqual(candidate, expected)
      && !/privateKey|"d"/.test(JSON.stringify(candidate));
    if (r.status !== 200 || !matchesPublicList(list)) throw new Error('Public escrow list differs from the local fixture');
    check(!matchesPublicList({ ...list, extra: true })
      && !matchesPublicList({ ...list, keys: [...list.keys, list.keys[0]] })
      && !matchesPublicList({ ...list, keys: [{ ...list.keys[0], d: 'unexpected' }] })
      && !matchesPublicList({ ...list, keys: [] }),
      'only the exact public escrow list is accepted, without extra fields or keys');
    // Published without the portal's key: refused before anything is read.
    const other = generateKeyPairSync('x25519').publicKey.export({ format: 'jwk' }).x;
    const otherKid = createHash('sha256').update(Buffer.from(other, 'base64url')).digest('hex').slice(0, 16);
    escrowKeysFile = path.join(files, 'escrow-keys-other.json');
    writeFileSync(escrowKeysFile, JSON.stringify({ schema: 'rem0te-laps-escrow-keys/1', keys: [{ kid: otherKid, x25519: other }] }));
    // LA-GLOBEX-NEW (account missing, create not signed): a rotation that gets past the pin is refused later, as account_missing.
    const before = simState(gnew).calls.length;
    let { res, t } = await through(gnew);
    check(res.outcome === 'refused' && res.reason === 'escrow_key_not_published' && simState(gnew).calls.length === before && t.status === 'REFUSED_BY_ENDPOINT' && !res.localAdmin?.escrow, 'a published list without the plan\'s key: refused before anything is read or changed', JSON.stringify(res).slice(0, 300));
    // Published and unreadable: fail closed.
    writeFileSync(escrowKeysFile, '{"schema":"rem0te-laps-escrow-keys/1","keys":[]}');
    ({ res } = await through(gnew));
    check(res.outcome === 'refused' && res.reason === 'escrow_keys_unreadable', 'a published list that does not parse refuses every rotation', JSON.stringify(res).slice(0, 300));
    // Published with it (the document the portal showed): rotates.
    writeFileSync(escrowKeysFile, JSON.stringify(expected));
    ({ res } = await through(gnew));
    check(res.outcome === 'refused' && res.reason === 'account_missing', 'the list the portal showed, published: the rotation goes past the pin (and meets this device\'s own refusal, the missing account)', JSON.stringify(res).slice(0, 300));
    escrowKeysFile = null;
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
