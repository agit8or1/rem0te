#!/usr/bin/env node
/**
 * End-to-end proof of 0.269 (§272, sec.application-control): application
 * control on Windows, AppLocker in audit mode by default, through the approved
 * actions windows.applocker.apply@1 and windows.applocker.enforce@1, from
 * Security → Application control and the device's Security tab.
 *
 * Self-contained, like e2e-removable-storage.mjs: a signed update repository
 * from the offline release tool, the approval signer as its own process (Acme
 * in direct mode, set with the signer's CLI; Globex signed, two approvers),
 * the compiled API on its own port (3874, signer 3875/3876) against a scratch
 * database. rem0te-action-sim is the agent's real verifier, decision code and
 * executor (internal/action applocker.go) over a simulated AppLocker policy
 * store (`-applocker STATE.json`) and service manager (`-scm`, AppIDSvc); the
 * policy XML the portal hands over beside the envelope is given to it with
 * `-script`, as the heartbeat does. The audit reads are posted through the
 * agent's own diagnostic-result route, as heartbeat.ps1 posts them.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o /tmp/rem0te-release ./cmd/rem0te-release \
 *      && go build -o /tmp/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-app-control.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour. The policy store, the service
 * manager and the audit reads are simulated, and the action runs as the
 * simulator, not as SYSTEM from a real heartbeat; nothing here has applied an
 * AppLocker policy on a real Windows computer. The audit period is passed by
 * moving the recorded apply's time back, not by waiting.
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
const PORT = Number(process.env.AC_API_PORT ?? 3874);
const SIGNER_PUBLIC = Number(process.env.AC_SIGNER_PUBLIC_PORT ?? 3875);
const SIGNER_INTERNAL = Number(process.env.AC_SIGNER_INTERNAL_PORT ?? 3876);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ROOT = `http://127.0.0.1:${PORT}`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'app-control-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1', 'windows.storage.removable@1', 'windows.localadmin.rotate@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-ac-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.269 '), randomBytes(64), slot]);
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
const AUD = 'rem0te:ac-lab', PEER = `clientst0r-ac-${sfx}`;
const peersFile = path.join(work, 'peers.json');
writeFileSync(peersFile, JSON.stringify({
  self: { keyId: 'rem0te-rm-1', privateKeyFile: path.join(work, 'self.pem') },
  peers: [{ id: PEER, audience: AUD, peerAudience: 'clientst0r:ac-lab', requestKeys: [{ kid: 'req-1', publicKeyPem: pem(peerReq.publicKey) }], delegationKeys: [{ kid: 'del-1', publicKeyPem: pem(peerDel.publicKey) }], inferenceUrl: 'http://127.0.0.1:9/api/integration/v1/inference', eventsUrl: 'http://127.0.0.1:9/api/integration/v1/events', modelProfiles: ['triage-fast'] }],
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
const keysFile = path.join(files, 'approval-keys.json');
function simulate(ep, jobId, envelope, content) {
  const args = ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', '-', '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-portal', `127.0.0.1:${PORT}`, '-applocker', ep.applocker, '-scm', ep.scm];
  return spawnSync(SIM, args, { input: JSON.stringify({ envelope, content }), encoding: 'utf8' });
}
const delivery = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId);
const deliver = async (ep, jobId) => (await delivery(ep, jobId))?.envelope;
const report = async (ep) => {
  const h = await heartbeat(ep, { actionResults: resultsOf(ep) });
  for (const a of h.body?.data?.actionAcks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true });
  return h;
};

const created = { businesses: [], users: [] };
const target = (jobId) => prisma.actionTarget.findFirst({ where: { jobId } });
const alState = (ep) => JSON.parse(readFileSync(ep.applocker, 'utf8'));
const scmState = (ep) => JSON.parse(readFileSync(ep.scm, 'utf8'));
const runAgent = async (ep, jobId, envelope, content) => {
  const p = simulate(ep, jobId, envelope, content);
  try { return JSON.parse(p.stdout.trim()); } catch { return { crashed: p.status, err: (p.stderr ?? '').slice(-600) }; }
};


const AL = require(path.join(dist, 'actions/applocker-policy.js'));
const appIdSvc = (state = 'stopped', startType = 'manual') => ({ services: [{ name: 'AppIDSvc', displayName: 'Application Identity', state, startType }], processes: [], calls: [] });
const EMPTY_POLICY = '<AppLockerPolicy Version="1" />';
const FOREIGN_POLICY = '<?xml version="1.0"?><AppLockerPolicy Version="1"><RuleCollection Type="Exe" EnforcementMode="Enabled"><FilePathRule Id="11111111-2222-3333-4444-555555555555" Name="Someone else" Description="" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="C:\\Tools\\*" /></Conditions></FilePathRule></RuleCollection></AppLockerPolicy>';
const TOOL = { eventId: 8003, collection: 'EXE', filePath: '%OSDRIVE%\\USERS\\ALICE\\DOWNLOADS\\TOOL.EXE', fqbn: 'O=CONTOSO LTD, L=CITY, S=STATE, C=US\\CONTOSO TOOL\\TOOL.EXE\\2.1.0.0', fileHash: 'CD'.repeat(32), count: 7, firstAt: new Date(Date.now() - 5 * 86_400_000).toISOString(), lastAt: new Date().toISOString() };
const UNSIGNED = { eventId: 8003, collection: 'EXE', filePath: '%OSDRIVE%\\USERS\\BOB\\APPDATA\\LOCAL\\X\\HELPER.EXE', fqbn: '-', fileHash: 'EF'.repeat(32), count: 2, firstAt: TOOL.firstAt, lastAt: TOOL.lastAt };
/** What the audit read would report for a policy store holding `params`' policy (or nothing). */
const readFor = (params, { enforce = [], mdm = 0, domain = 0, events = [TOOL, UNSIGNED], localOverride = null } = {}) => {
  const cols = params ? params.collections.map((c) => {
    const one = AL.composePolicy([c], params.rules.filter((r) => r.collection === c));
    return { type: c, mode: enforce.includes(c) ? 'Enabled' : 'AuditOnly', rules: one.ruleCount, rem0teRules: one.ruleCount };
  }) : [];
  const local = localOverride ?? cols;
  return {
    appLockerAvailable: true,
    local: { read: true, collections: local, error: null },
    effective: { read: true, collections: local, error: null },
    appIdService: { read: true, status: params ? 'Running' : 'Stopped', startType: params ? 'Automatic' : 'Manual', error: null },
    mdm: { read: true, groupings: mdm, error: null }, domainGpo: { read: true, domain, error: null },
    events: { read: true, error: null, sinceDays: 30, scanned: events.reduce((n, e) => n + e.count, 0), capped: false, groups: events },
  };
};

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (direct mode) and Globex (signed, two approvers)');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AC Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AC Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `ac-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'AC', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner'), dana = await mkUser('dana-globex-user'), vic = await mkUser('vic-globex-viewer');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  const SEC = ['security:view', 'security:configure', 'computers:event_logs'];
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: SEC } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: SEC } });
  await prisma.membership.create({ data: { userId: dana.id, tenantId: tenant.id, customerId: globex.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: globex.id, roleId: roleUser.id, capabilities: ['computers:view', 'security:view'] } });
  const mkEp = async (hostname, business, { actions = ALL_ACTIONS, platform = 'Windows', al = {}, agentVersion = '0.269.0' } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const root = path.join(work, `pc-${hostname}`);
    const state = path.join(root, 'ProgramData', 'Rem0te');
    mkdirSync(state, { recursive: true });
    const ep = { id: e.id, customerId: business.id, rid, secret, hostname, actions, state, applocker: path.join(root, 'applocker.json'), scm: path.join(root, 'scm.json') };
    writeFileSync(ep.applocker, JSON.stringify({ local: EMPTY_POLICY, calls: [], ...al }));
    writeFileSync(ep.scm, JSON.stringify(appIdSvc()));
    return ep;
  };
  const gpc = await mkEp('AC-GLOBEX-1', globex);
  const ggpo = await mkEp('AC-GLOBEX-GPO', globex, { al: { domainGpos: ['Corp AppLocker'] } });
  const glocal = await mkEp('AC-GLOBEX-LOCAL', globex, { al: { local: FOREIGN_POLICY } });
  const gdrift = await mkEp('AC-GLOBEX-DRIFT', globex, { al: { drift: true } });
  const gmdm = await mkEp('AC-GLOBEX-MDM', globex);
  const gold = await mkEp('AC-GLOBEX-OLD', globex, { actions: ALL_ACTIONS.slice(0, 14) });
  const glinux = await mkEp('ac-globex-lnx', globex, { platform: 'Linux' });
  const apc = await mkEp('AC-ACME', acme);
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'AC olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'AC quinn' }) };
  for (const x of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: x.userId, type: 'WEBAUTHN', isActive: true, credentialId: x.credentialId, publicKey: Buffer.from(x.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  check(true, 'two customers, eight devices, six people');

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [kk, u] of Object.entries({ owen, bob, dana, vic, olivia, quinn })) S[kk] = await login(u.email);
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
  for (const ep of [gpc, ggpo, glocal, gdrift, gmdm, gold, glinux, apc]) await heartbeat(ep, ep === glinux ? { platform: 'Linux', updateChannel: undefined, agentActions: undefined, agentSha256: undefined } : {});
  S.bobF = await stepUp(S.bob); S.owenF = await stepUp(S.owen); S.danaF = await stepUp(S.dana);
  const G = globex.id;
  const ov = (s = S.bob, business = G, q = '') => req('GET', `/security/application-control${q}`, { s, business });
  const dev = async (ep, s = S.bob, business = G) => req('GET', `/endpoints/${ep.id}/application-control`, { s, business });
  const post = (ep, what, body, s = S.bobF, business = G) => req('POST', `/endpoints/${ep.id}/application-control/${what}`, { s, business, body });
  const approveBoth = async (jobId) => { await approve(jobId, pk.olivia); await approve(jobId, pk.quinn); };
  /** An audit read as heartbeat.ps1 reports it: requested by a person, handed out, posted back. */
  const auditRead = async (ep, result, s = S.bob, business = G) => {
    const r = await req('POST', `/endpoints/${ep.id}/diagnostics/runs`, { s, business, body: { key: 'app_control_audit' } });
    if (r.status !== 201) throw new Error(`audit request: ${msg(r)}`);
    const runId = r.body?.data?.run?.id;
    const hb = await heartbeat(ep);
    if (!(hb.body?.data?.diagnostics ?? []).some((d) => d.id === runId && d.key === 'app_control_audit' && d.params === undefined)) throw new Error(`audit not handed out: ${JSON.stringify(hb.body?.data?.diagnostics)}`);
    const postR = (body) => req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId, key: 'app_control_audit', ...body } });
    await postR({ state: 'running' });
    const done = await postR({ state: 'completed', result });
    if (done.body?.data?.accepted !== true) throw new Error(`audit result: ${msg(done)}`);
    return runId;
  };
  /** Request, approve twice, deliver (envelope and policy), run the simulated agent, report. */
  const through = async (ep, what, body) => {
    const r = await post(ep, what, body);
    const job = r.body?.data?.job;
    if (r.status !== 201 || !job) throw new Error(`${what}: ${msg(r)}`);
    await approveBoth(job.id);
    const d = await delivery(ep, job.id);
    const res = await runAgent(ep, job.id, d?.envelope, d?.script?.content);
    await report(ep);
    return { job, res, d, t: await target(job.id) };
  };
  const plans = () => prisma.actionJob.count({ where: { customerId: { in: [acme.id, globex.id] } } });

  section('The catalog: windows.applocker.apply and .enforce after the update uninstall, before the Linux actions');
  {
    const cat = (await req('GET', `/actions/catalog?endpointId=${gpc.id}`, { s: S.bob, business: G })).body?.data;
    check(cat?.actions?.map((x) => `${x.id}@${x.version}`).join(',') === [...ALL_ACTIONS, 'windows.disk.cleanup@1', 'linux.health.check@1', 'linux.packages.scan@1', 'linux.packages.refresh@1', 'linux.packages.download@1', 'linux.packages.install@1', 'linux.services.restart@1', 'linux.reboot@1', 'linux.pve.discover@1', 'linux.pve.node.maintenance@1', 'linux.pve.node.reboot@1', 'linux.pve.ct.packages.scan@1', 'linux.pve.ct.packages.install@1', 'linux.pve.ct.restart@1', 'linux.pve.snapshot@1', 'linux.rustdesk.rotate@1', 'linux.script.run@1', 'linux.software.install@1', 'linux.software.uninstall@1', 'linux.rustdesk.reinstall@1'].join(','), 'GET /actions/catalog lists twenty-five, the two application-control actions seventeenth and eighteenth', JSON.stringify(cat?.actions?.map((x) => x.id)));
    const a = (cat?.actions ?? []).find((x) => x.id === 'windows.applocker.enforce');
    check(a?.direct === false && a.maxTargets === 1 && a.workstationRisk === 'high' && a.rollback?.via === 'windows.applocker.apply' && a.warnings.some((w) => /blocks every program/.test(w)), 'enforce: high, one device, not from the Actions tab, rolled back through apply, and it warns', JSON.stringify(a).slice(0, 300));
    const caps = await call('GET', '/api/integration/v1/capabilities');
    check(caps.status === 200 && !(caps.body?.features?.actions ?? []).some((x) => /applocker/.test(x)), 'ClientSt0r is not offered either');
  }

  section('The rule set: closed rule kinds only, changed by security:configure for the whole customer');
  {
    let r = await ov();
    check(r.status === 200 && r.body?.data?.ruleSet?.set === null && r.body.data.canConfigure === true && r.body.data.devices.length === 6 && r.body.data.events !== null, 'no rule set yet; the owner may configure; Globex\'s six Windows devices (the Linux one is not listed)', msg(r));
    r = await ov(S.dana);
    check(r.status === 403, 'someone without security:view → 403', msg(r));
    r = await ov(S.vic);
    check(r.status === 200 && r.body?.data?.canConfigure === false && r.body.data.events === null, 'security:view without security:configure or event logs: reads the rule set, no events, cannot change it', msg(r));
    r = await req('PUT', '/security/application-control/rule-set', { s: S.bob, business: G, body: { collections: ['Exe', 'Msi'], auditDays: 14 } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && /appcontrol\.rules/.test(JSON.stringify(r.body)), 'without a fresh confirmation when the policy asks → 403 STEP_UP_REQUIRED (appcontrol.rules)', msg(r));
    for (const [what, body] of [['an unknown collection', { collections: ['Driver'], auditDays: 14 }], ['an audit period not in the list', { collections: ['Exe'], auditDays: 3 }], ['XML', { collections: ['Exe'], auditDays: 14, xml: '<AppLockerPolicy/>' }]]) {
      r = await req('PUT', '/security/application-control/rule-set', { s: S.bobF, business: G, body });
      check(r.status === 400, `${what} → 400`, msg(r));
    }
    r = await req('PUT', '/security/application-control/rule-set', { s: S.bobF, business: G, body: { collections: ['Exe', 'Msi'], auditDays: 14 } });
    check(r.status === 200 && JSON.stringify(r.body?.data?.set?.collections) === '["Exe","Msi"]' && r.body.data.composed?.ruleCount === 6 && /^[0-9a-f]{64}$/.test(r.body.data.composed.sha256), 'created with a fresh confirmation: Exe and Msi, the six default rules composed', msg(r));
    const addRule = (row, s = S.bobF, business = G) => req('POST', '/security/application-control/rules', { s, business, body: { row } });
    r = await addRule({ kind: 'publisher', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Line-of-business app', publisher: 'O=GLOBEX CORP, L=SPRINGFIELD, S=OREGON, C=US', product: 'GLOBEX LOB', binary: '*', versionLow: '1.0.0.0', versionHigh: '*' });
    check(r.status === 201 && r.body?.data?.ruleSet?.rows?.length === 1 && r.body.data.ruleSet.composed.ruleCount === 7, 'a publisher rule is added: seven rules in the policy', msg(r));
    for (const [what, row] of [
      ['a user-writable path', { kind: 'path', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Downloads', path: '%OSDRIVE%\\Users\\*' }],
      ['a deny by path', { kind: 'path', collection: 'Exe', action: 'Deny', principal: 'everyone', name: 'No Windows', path: '%WINDIR%\\*' }],
      ['an XML fragment as a signer', { kind: 'publisher', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Inject', publisher: 'O=X" /><FilePathRule Path="*', product: '*', binary: '*', versionLow: '0.0.0.0', versionHigh: '*' }],
      ['a SID outside the list', { kind: 'hash', collection: 'Exe', action: 'Allow', principal: 'S-1-5-18', name: 'System', hash: `0x${'AA'.repeat(32)}`, fileName: 'a.exe', fileLength: 1 }],
      ['a free-form rule kind', { kind: 'xml', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'raw', xml: '<FilePathRule/>' }],
    ]) {
      r = await addRule(row);
      check(r.status === 400 && code(r) === 'RULE_NOT_ALLOWED', `${what} → 400 RULE_NOT_ALLOWED`, msg(r));
    }
    r = await addRule({ kind: 'hash', collection: 'Script', action: 'Allow', principal: 'everyone', name: 'A script', hash: `0x${'AA'.repeat(32)}`, fileName: 'a.ps1', fileLength: 1 });
    check(r.status === 400 && code(r) === 'COLLECTION_NOT_COVERED', 'a rule for a collection the set does not cover → 400 COLLECTION_NOT_COVERED', msg(r));
    r = await addRule({ kind: 'publisher', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Same again', publisher: 'O=GLOBEX CORP, L=SPRINGFIELD, S=OREGON, C=US', product: 'GLOBEX LOB', binary: '*', versionLow: '1.0.0.0', versionHigh: '*' });
    check(r.status === 409 && code(r) === 'RULE_EXISTS', 'the same rule again (another name) → 409 RULE_EXISTS', msg(r));
    r = await addRule({ kind: 'path', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'Windows again', path: '%WINDIR%\\*' });
    check(r.status === 400 && code(r) === 'RULE_NOT_ALLOWED', 'a rule that repeats a default rule → 400', msg(r));
    r = await req('POST', '/security/application-control/rules', { s: S.owenF, business: acme.id, body: { customerId: G, row: { kind: 'path', collection: 'Exe', action: 'Allow', principal: 'everyone', name: 'x', path: '%PROGRAMFILES%\\X\\*' } } });
    check(r.status === 404, 'another customer\'s owner naming Globex → 404', msg(r));
    const rows = await prisma.activityLog.findMany({ where: { customerId: G, action: 'APP_CONTROL_RULES_CHANGED' } });
    check(rows.length === 2 && rows.some((x) => x.metadata?.change === 'created') && rows.some((x) => x.metadata?.change === 'rule_added' && x.metadata?.kind === 'publisher'), 'audited: the set created, the rule added', rows.map((x) => x.metadata?.change).join(', '));
  }

  section('The Security tab card: drawn only where it can work');
  {
    let r = await dev(gpc);
    const d = r.body?.data;
    check(r.status === 200 && d?.offered === true && d.apply?.possible === true && d.enforce?.offered === true && d.state?.managedBy === 'unknown' && d.readiness?.state === 'not_applied', 'the owner, a signed Windows device never read: offered; who sets AppLocker is unknown; not applied', JSON.stringify(d).slice(0, 400));
    check(d?.events?.length === 0 && d.ruleSet?.present === true && d.canConfigure === true, 'no events before a read; the rule set is present', JSON.stringify(d?.events));
    r = await dev(gpc, S.dana);
    check(r.status === 200 && r.body?.data?.offered === false, 'someone without security:view: not drawn', JSON.stringify(r.body));
    r = await dev(gpc, S.vic);
    check(r.body?.data?.offered === true && r.body.data.apply.offered === false && r.body.data.events === null, 'security:view only: the state, no request, no events', JSON.stringify(r.body?.data).slice(0, 300));
    r = await dev(glinux);
    check(r.body?.data?.offered === false, 'a Linux device: not drawn', JSON.stringify(r.body));
    r = await dev(gold);
    check(r.body?.data?.apply?.possible === false && /does not report support/.test(r.body.data.apply.reason) && /0\.269/.test(r.body.data.apply.fix ?? ''), 'an agent without the action: the reason and what to do', JSON.stringify(r.body?.data?.apply));
    r = await dev(apc, S.owen, acme.id);
    check(r.body?.data?.apply?.possible === false && /direct mode/.test(r.body.data.apply.reason), 'a direct-mode customer: not possible, says why', JSON.stringify(r.body?.data?.apply));
    r = await dev(gpc, S.owen, acme.id);
    check(r.status === 403 || r.status === 404, 'another customer\'s device: refused', msg(r));
  }

  section('The audit read: requested by a person, handed out by the heartbeat, stored sanitised');
  {
    let r = await req('POST', `/endpoints/${gpc.id}/diagnostics/runs`, { s: S.vic, business: G, body: { key: 'app_control_audit' } });
    check(r.status === 403, 'without computers:event_logs → 403 (it returns event-log content)', msg(r));
    await auditRead(gpc, { ...readFor(null), secret: 'SECRET-TOP' });
    const run = await prisma.diagnosticRun.findFirst({ where: { endpointId: gpc.id, key: 'app_control_audit', status: 'COMPLETED' } });
    const g = run?.result?.events?.groups ?? [];
    check(run?.requestedById === bob.id && g.length === 2 && g[0].filePath === '%OSDRIVE%\\USERS\\%USERNAME%\\DOWNLOADS\\TOOL.EXE' && !JSON.stringify(run.result).includes('SECRET') && !/ALICE|BOB\\/i.test(JSON.stringify(run.result)), 'stored with its requester; a user\'s folder name replaced; nothing unlisted kept', JSON.stringify(g[0]));
    const d = (await dev(gpc)).body?.data;
    check(d?.state?.managedBy === 'none' && d.wouldBlock?.events === 9 && d.events?.length === 2 && d.events[0].canBecome.join() === 'publisher,hash' && d.events[1].canBecome.join() === 'hash', 'read: nothing set; nine would-have-been-blocked runs of two files; the signed one can become a publisher or hash rule, the unsigned a hash rule', JSON.stringify({ m: d?.state?.managedBy, w: d?.wouldBlock, c: d?.events?.map((e) => e.canBecome) }));
    await auditRead(gmdm, readFor(null, { mdm: 1 }));
    check((await dev(gmdm)).body?.data?.state?.managedBy === 'mdm', 'an MDM grouping read: set by an MDM');
  }

  section('Refused before any plan exists');
  {
    const before = await plans();
    let r = await req('POST', `/endpoints/${gpc.id}/actions`, { s: S.bobF, business: G, body: { actionId: 'windows.applocker.apply', version: 1, params: {}, reason: 'straight from the Actions tab' } });
    check(r.status === 400 && code(r) === 'ACTION_NOT_DIRECT', 'from the Actions tab → 400 ACTION_NOT_DIRECT', msg(r));
    r = await post(gpc, 'apply', { reason: 'audit the reception PCs' }, S.bob);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && /appcontrol\.apply/.test(JSON.stringify(r.body)), 'without a fresh confirmation → 403 STEP_UP_REQUIRED (appcontrol.apply)', msg(r));
    r = await post(gpc, 'apply', { reason: 'audit the reception PCs' }, S.danaF);
    check(r.status === 403 && code(r) === 'ACTION_NOT_GRANTED', 'a business user → 403 ACTION_NOT_GRANTED', msg(r));
    for (const [what, body] of [['a policy in the body', { reason: 'xml please', policyXml: '<AppLockerPolicy/>' }], ['rules in the body', { reason: 'rules', rules: [] }], ['no reason', {}], ['a window over eight hours', { reason: 'long', windowHours: 9 }]]) {
      r = await post(gpc, 'apply', body);
      check(r.status === 400 && code(r) === 'INVALID_REQUEST', `${what} → 400 INVALID_REQUEST`, msg(r));
    }
    r = await post(gmdm, 'apply', { reason: 'audit' });
    check(r.status === 409 && code(r) === 'APPLOCKER_MANAGED_ELSEWHERE' && /MDM/.test(r.body?.message ?? ''), 'the newest read shows an MDM → 409 APPLOCKER_MANAGED_ELSEWHERE, never fought', msg(r));
    r = await post(apc, 'apply', { reason: 'audit' }, S.owenF, acme.id);
    check(r.status === 409 && code(r) === 'APP_CONTROL_NOT_POSSIBLE' && /direct mode/.test(r.body?.message ?? ''), 'a direct-mode customer → 409, never signed at once', msg(r));
    r = await post(gold, 'apply', { reason: 'audit' });
    check(r.status === 409 && code(r) === 'APP_CONTROL_NOT_POSSIBLE', 'an agent without the action → 409', msg(r));
    r = await post(gpc, 'enforce', { collections: ['Exe'], reason: 'enforce now', acknowledge: true });
    check(r.status === 409 && code(r) === 'ENFORCEMENT_NOT_READY' && /not been applied in audit mode/.test(r.body?.message ?? ''), 'enforcement before anything was applied or reviewed → 409 ENFORCEMENT_NOT_READY', msg(r));
    r = await post(gpc, 'review', { note: 'looks fine', auditedSha256: 'a'.repeat(64) });
    check(r.status === 409 && code(r) === 'RULE_SET_CHANGED', 'a review naming another policy → 409', msg(r));
    r = await post(gpc, 'audit-mode', { reason: 'back to audit' });
    check(r.status === 409 && code(r) === 'NOT_ENFORCED', 'return to audit mode with nothing enforced → 409 NOT_ENFORCED', msg(r));
    const bo = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: G, name: `AC freeze ${sfx}`, startsAt: new Date(Date.now() - 60_000), endsAt: new Date(Date.now() + 3600_000), createdById: bob.id } });
    r = await post(gpc, 'apply', { reason: 'audit' });
    check(r.status === 409 && code(r) === 'BLACKOUT_ACTIVE', 'a blackout in force → 409 BLACKOUT_ACTIVE', msg(r));
    r = await post(gpc, 'apply', { reason: 'audit later', startsInMinutes: 24 * 60 });
    check(r.status === 201, 'a plan whose window starts after the blackout is accepted (a maintenance window ahead)', msg(r));
    if (r.body?.data?.job?.id) await req('POST', `/actions/${r.body.data.job.id}/cancel`, { s: S.bob, business: G });
    await prisma.patchBlackout.update({ where: { id: bo.id }, data: { endedAt: new Date(), endedById: bob.id } });
    const pz = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: G, kinds: ['actions'], reason: `AC ${sfx}: suspected compromise`, setById: bob.id, setBy: 'msp' } });
    r = await post(gpc, 'apply', { reason: 'audit' });
    const o = (await dev(gpc)).body?.data;
    check(r.status === 409 && code(r) === 'APP_CONTROL_NOT_POSSIBLE' && o?.apply?.possible === false && /suspended/i.test(o.apply.reason ?? ''), 'the customer\'s approved actions are paused (containment) → 409, and the card says why', `${msg(r)} ${o?.apply?.reason}`);
    await prisma.containmentPause.update({ where: { id: pz.id }, data: { clearedAt: new Date(), clearedById: bob.id, clearReason: 'e2e' } });
    check(await plans() === before + 1, 'none of those made a job (the one plan is the accepted, later-window one, canceled)');
  }

  section('Apply in audit mode: two approvers; the device checks the hash and its allowlist, applies, reads back');
  let applyJob, applyParams;
  {
    const rs = (await ov()).body.data.ruleSet;
    const r = await post(gpc, 'apply', { reason: 'audit the reception PCs for two weeks' });
    const job = r.body?.data?.job;
    applyJob = job;
    check(r.status === 201 && job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.risk === 'high' && !job.direct, 'requested: AWAITING_APPROVAL, two approvers, high', msg(r));
    const plan = (await prisma.actionJob.findUnique({ where: { id: job.id } })).plan;
    applyParams = plan.params;
    check(JSON.stringify(Object.keys(plan.params).sort()) === JSON.stringify(['collections', 'policyBytes', 'policySha256', 'rules']) && plan.params.policySha256 === rs.composed.sha256 && plan.params.rules.length === 1 && plan.policy.approvalsRequired === 2 && plan.policy.approval === undefined,
      'the plan signs the collections, the rule rows and the composed policy\'s hash and length, and nothing else; two approvers, not direct', JSON.stringify(plan.params).slice(0, 300));
    const page = await (await fetch(job.approvalUrl)).text();
    check(page.includes('windows.applocker.apply') && page.includes('GLOBEX LOB') && page.includes('audit mode') && !page.includes('data-destructive'), 'the approval page names the action and the rule, and carries no destructive banner');
    check((await post(gpc, 'apply', { reason: 'again' })).status === 409, 'while it is open, a second change on the device is not possible');
    await approve(job.id, pk.olivia);
    check(!(await deliver(gpc, job.id)), 'nothing is delivered after one approver');
    await approve(job.id, pk.quinn);
    const d = await delivery(gpc, job.id);
    const xml = d?.script?.content ? Buffer.from(d.script.content, 'base64').toString('utf8') : '';
    check(!!d?.envelope && sha(Buffer.from(xml, 'utf8')) === plan.params.policySha256 && /^<AppLockerPolicy Version="1">/.test(xml) && !/Enabled/.test(xml), 'delivered with the policy beside it: exactly the signed hash, every collection AuditOnly', `${xml.length} bytes`);
    // A courier that changed one byte: the device refuses and applies nothing.
    const tampered = Buffer.from(xml.replace('GLOBEX LOB', 'GLOBEX LOC'), 'utf8').toString('base64');
    const probe = simulate({ ...gpc, state: path.join(work, 'probe-state') }, job.id, d.envelope, tampered);
    let pres; try { pres = JSON.parse(probe.stdout.trim()); } catch { pres = { crashed: probe.status, err: probe.stderr?.slice(-300) }; }
    check(pres.outcome === 'refused' && pres.reason === 'policy_mismatch' && alState(gpc).calls.length === 0, 'a policy that is not the signed one (a changed byte, on a copy of the device) → refused policy_mismatch, nothing applied', JSON.stringify(pres).slice(0, 300));
    const res = await runAgent(gpc, job.id, d.envelope, d.script.content);
    check(res.outcome === 'succeeded' && res.observed?.effective === 'true' && res.observed?.readback === 'match' && res.observed?.['before.localRules'] === '0' && /Exe=AuditOnly/.test(res.observed?.modes ?? '') && !/Enabled/.test(res.observed?.modes ?? ''),
      'the device applied it in audit mode and read it back as applied', JSON.stringify(res).slice(0, 500));
    const st = alState(gpc), sc = scmState(gpc);
    check(st.calls.length === 1 && /AuditOnly/.test(st.local) && !/Enabled/.test(st.local) && /GLOBEX LOB/.test(st.local), 'one Set-AppLockerPolicy; the local policy is the audit-only rule set', JSON.stringify(st.calls));
    check(sc.services[0].state === 'running' && sc.services[0].startType === 'automatic', 'the Application Identity service is automatic and running', JSON.stringify(sc.services[0]));
    await report(gpc);
    const t = await target(job.id);
    check(t.status === 'SUCCEEDED' && t.outcome === 'succeeded', 'recorded SUCCEEDED', JSON.stringify({ s: t.status, o: t.outcome }));
    const rows = await prisma.activityLog.findMany({ where: { resourceId: job.id } });
    check(rows.some((x) => x.action === 'ACTION_REQUESTED') && rows.some((x) => x.action === 'ACTION_RESULT' && x.metadata?.outcome === 'succeeded'), 'audited: the request and the result', rows.map((x) => x.action).join(', '));
    let o = (await dev(gpc)).body?.data;
    check(o?.jobs?.[0]?.outcome === 'succeeded' && o.applied?.current === true && o.state?.managedBy === 'not_read_since', 'the card shows it applied, the current rule set, and that it has not been read since', JSON.stringify({ j: o?.jobs?.[0]?.outcome, a: o?.applied, m: o?.state?.managedBy }));
    await auditRead(gpc, readFor(applyParams));
    o = (await dev(gpc)).body?.data;
    check(o?.state?.managedBy === 'rem0te' && o.state.summary === 'audit' && o.readiness?.state === 'auditing' && o.readiness.auditEndsAt, 'after the next audit read: set by Rem0te, audit only, auditing until the period ends', JSON.stringify({ m: o?.state?.managedBy, s: o?.state?.summary, r: o?.readiness }));
    const again = await through(gpc, 'apply', { reason: 'apply again: already in place' });
    check(again.res.outcome === 'succeeded' && again.res.observed?.changed === 'false' && alState(gpc).calls.length === 1, 'asked again for what is in place: succeeded, nothing set', JSON.stringify(again.res).slice(0, 300));
  }

  section('Enforcement: only after the audit period, a fresh read and a recorded review');
  {
    let r = await post(gpc, 'enforce', { collections: ['Exe'], reason: 'enforce programs', acknowledge: true });
    check(r.status === 409 && code(r) === 'ENFORCEMENT_NOT_READY' && /Not read since/.test(r.body?.message ?? ''), 'not read since the last (no-op) apply: unknown, never ready → 409', msg(r));
    await auditRead(gpc, readFor(applyParams));
    r = await post(gpc, 'enforce', { collections: ['Exe'], reason: 'enforce programs', acknowledge: true });
    check(r.status === 409 && code(r) === 'ENFORCEMENT_NOT_READY' && /In audit mode until/.test(r.body?.message ?? ''), 'during the audit period → 409 ENFORCEMENT_NOT_READY (auditing)', msg(r));
    r = await post(gpc, 'review', { note: 'reviewed early', auditedSha256: applyParams.policySha256 });
    check(r.status === 409 && code(r) === 'REVIEW_NOT_DUE', 'a review during the audit period → 409 REVIEW_NOT_DUE', msg(r));
    // The audit period passes: the recorded applies move fifteen days back (a fixture, not a wait).
    const back = new Date(Date.now() - 15 * 86_400_000);
    await prisma.actionTarget.updateMany({ where: { endpointId: gpc.id, job: { actionId: 'windows.applocker.apply' }, status: 'SUCCEEDED' }, data: { resultAt: back, createdAt: back } });
    await prisma.diagnosticRun.updateMany({ where: { endpointId: gpc.id, key: 'app_control_audit' }, data: { completedAt: new Date(back.getTime() + 60_000) } });
    let o = (await dev(gpc)).body?.data;
    check(o?.readiness?.state === 'needs_events', 'the period has passed but the newest read is older than its end: collect the events again', JSON.stringify(o?.readiness));
    await auditRead(gpc, readFor(applyParams));
    o = (await dev(gpc)).body?.data;
    check(o?.readiness?.state === 'needs_review', 'a fresh read: a review is needed', JSON.stringify(o?.readiness));
    r = await post(gpc, 'enforce', { collections: ['Exe'], reason: 'enforce programs', acknowledge: true });
    check(r.status === 409 && code(r) === 'ENFORCEMENT_NOT_READY' && /record the review/.test(r.body?.message ?? ''), 'enforcement without the review → 409 (needs_review)', msg(r));
    r = await post(gpc, 'review', { note: 'reviewed: TOOL.EXE is a known tool, HELPER.EXE is not needed', auditedSha256: applyParams.policySha256 }, S.bob);
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && /appcontrol\.enforce/.test(JSON.stringify(r.body)), 'recording the review asks to confirm it is you (appcontrol.enforce)', msg(r));
    r = await post(gpc, 'review', { note: 'reviewed: TOOL.EXE is a known tool, HELPER.EXE is not needed', auditedSha256: applyParams.policySha256 });
    check(r.status === 201 && r.body?.data?.readiness?.state === 'ready' && r.body.data.reviews?.length === 1, 'the review is recorded: ready to enforce', msg(r));
    const rv = await prisma.appControlReview.findFirst({ where: { endpointId: gpc.id } });
    check(rv?.wouldBlock === 9 && rv.wouldBlockGroups === 2 && rv.auditedSha256 === applyParams.policySha256 && rv.reviewedById === bob.id && (await prisma.activityLog.count({ where: { action: 'APP_CONTROL_REVIEW_RECORDED', resourceId: gpc.id } })) === 1, 'recorded with the counts, the policy, the reviewer, and audited', JSON.stringify(rv));
    let threw = false;
    try { await prisma.appControlReview.update({ where: { id: rv.id }, data: { note: 'rewritten' } }); } catch { threw = true; }
    check(threw, 'a recorded review cannot be rewritten (the 0216 trigger)');
    for (const [what, body] of [['no acknowledgement', { collections: ['Exe'], reason: 'enforce' }], ['an unknown collection', { collections: ['Driver'], reason: 'enforce', acknowledge: true }]]) {
      r = await post(gpc, 'enforce', body);
      check(r.status === 400, `${what} → 400`, msg(r));
    }
    r = await post(gpc, 'enforce', { collections: ['Script'], reason: 'enforce scripts', acknowledge: true });
    check(r.status === 400 && /covers/.test(r.body?.message ?? ''), 'a collection the rule set does not cover → 400', msg(r));
    const e = await through(gpc, 'enforce', { collections: ['Exe'], reason: 'enforce programs after the review', acknowledge: true });
    const plan = (await prisma.actionJob.findUnique({ where: { id: e.job.id } })).plan;
    check(JSON.stringify(plan.params.enforce) === '["Exe"]' && plan.params.auditedSha256 === applyParams.policySha256 && plan.params.policySha256 !== applyParams.policySha256 && JSON.stringify(plan.params.rules) === JSON.stringify(applyParams.rules), 'the enforce plan names the audited policy\'s hash and its rules unchanged, Exe to enforce', JSON.stringify(plan.params).slice(0, 300));
    const page = await (await fetch(e.job.approvalUrl)).text();
    check(page.includes('data-destructive') && page.indexOf('data-destructive') < page.indexOf('Before you approve'), 'the approval page leads with the destructive warning');
    check(e.res.outcome === 'succeeded' && /Exe=Enabled/.test(e.res.observed?.modes ?? '') && /Msi=AuditOnly/.test(e.res.observed?.modes ?? '') && e.t.status === 'SUCCEEDED', 'the device enforced Exe only, read it back, and kept Msi in audit mode', JSON.stringify(e.res).slice(0, 400));
    await auditRead(gpc, readFor(applyParams, { enforce: ['Exe'], events: [{ ...TOOL, eventId: 8004, count: 1 }] }));
    o = (await dev(gpc)).body?.data;
    check(o?.state?.summary === 'partly_enforced' && o.readiness?.state === 'enforced' && o.rollback?.enforce?.join() === 'Exe' && o.events?.[0]?.kind === 'blocked', 'enforced: partly (Exe), the blocked run listed, Return to audit mode offered', JSON.stringify({ s: o?.state?.summary, r: o?.readiness?.state, b: o?.rollback, e: o?.events?.[0]?.kind }));
    const back2 = await through(gpc, 'audit-mode', { reason: 'a needed tool is blocked: back to audit mode' });
    const plan2 = (await prisma.actionJob.findUnique({ where: { id: back2.job.id } })).plan;
    check(plan2.action.id === 'windows.applocker.apply' && plan2.params.policySha256 === applyParams.policySha256 && back2.res.outcome === 'succeeded' && !/Enabled/.test(alState(gpc).local), 'return to audit mode: windows.applocker.apply with the audited policy, applied, nothing enforced', JSON.stringify(back2.res).slice(0, 300));
  }

  section('An event becomes an allow rule; it reaches a device only with the next apply');
  {
    await auditRead(gpc, readFor(applyParams));
    const o = (await dev(gpc)).body?.data;
    const tool = o?.events?.find((e) => e.binary === 'TOOL.EXE'), helper = o?.events?.find((e) => e.fileName === 'HELPER.EXE');
    let r = await req('POST', '/security/application-control/rules/from-event', { s: S.bobF, business: G, body: { endpointId: gpc.id, key: helper.key, kind: 'publisher' } });
    check(r.status === 400 && code(r) === 'EVENT_CANNOT_BECOME_RULE', 'an unsigned file cannot become a publisher rule → 400', msg(r));
    r = await req('POST', '/security/application-control/rules/from-event', { s: S.bobF, business: G, body: { endpointId: gpc.id, key: 'f'.repeat(24), kind: 'hash' } });
    check(r.status === 404, 'an event that is not in the device\'s newest read → 404 (never taken from the request)', msg(r));
    r = await req('POST', '/security/application-control/rules/from-event', { s: S.vic, business: G, body: { endpointId: gpc.id, key: tool.key, kind: 'publisher' } });
    check(r.status === 403, 'without security:configure → 403', msg(r));
    r = await req('POST', '/security/application-control/rules/from-event', { s: S.bobF, business: G, body: { endpointId: gpc.id, key: tool.key, kind: 'publisher' } });
    const row = r.body?.data?.row;
    check(r.status === 201 && row?.kind === 'publisher' && row.publisher === 'O=CONTOSO LTD, L=CITY, S=STATE, C=US' && row.binary === 'TOOL.EXE' && row.versionLow === '2.1.0.0' && row.versionHigh === '*' && row.action === 'Allow', 'the signed tool becomes an allow rule for its signer, product and program from this version up', msg(r));
    const src = await prisma.appControlRule.findFirst({ where: { customerId: G, source: 'event' } });
    check(!!src, 'stored as from an event');
    const after = (await dev(gpc)).body?.data;
    check(after?.events?.find((e) => e.key === tool.key)?.coveredBy && after.readiness?.state === 'outdated' && after.applied?.current === false, 'the event says a rule covers it; the device now holds an earlier rule set (apply again; its audit restarts)', JSON.stringify({ c: after?.events?.[0]?.coveredBy, r: after?.readiness?.state }));
    const c = (await ov()).body?.data;
    check(c?.events?.some((e) => e.binary === 'TOOL.EXE' && e.coveredBy) && c.devices.find((x) => x.id === gpc.id)?.readiness?.state === 'outdated', 'the customer page agrees: covered, and the device outdated', JSON.stringify(c?.events?.[0]).slice(0, 200));
    const rm = await req('DELETE', `/security/application-control/rules/${src.id}`, { s: S.bobF, business: G });
    check(rm.status === 200 && rm.body?.data?.rows?.length === 1, 'a rule is removed (devices keep it until the next apply)', msg(rm));
  }

  section('On the device: another manager, someone else\'s rules and a policy that does not hold are refused or failed');
  {
    let { res, t } = await through(ggpo, 'apply', { reason: 'audit' });
    check(res.outcome === 'refused' && res.reason === 'gpo_managed' && alState(ggpo).calls.length === 0 && t.status === 'REFUSED_BY_ENDPOINT', 'a domain GPO carries AppLocker: refused gpo_managed, nothing applied', JSON.stringify(res).slice(0, 300));
    ({ res } = await through(glocal, 'apply', { reason: 'audit' }));
    check(res.outcome === 'refused' && res.reason === 'set_elsewhere' && alState(glocal).calls.length === 0 && alState(glocal).local === FOREIGN_POLICY, 'a local policy Rem0te did not write: refused set_elsewhere, left exactly as it was', JSON.stringify(res).slice(0, 300));
    const j = (await dev(glocal)).body?.data?.jobs?.[0];
    check(j?.status === 'REFUSED_BY_ENDPOINT' && /Rem0te did not write/.test(j.explanation ?? ''), 'the card says why, in words', JSON.stringify(j));
    ({ res, t } = await through(gdrift, 'apply', { reason: 'audit' }));
    check(res.outcome === 'failed' && res.reason === 'not_effective' && t.status === 'FAILED', 'the policy read back is not the one applied: failed not_effective, never applied', JSON.stringify(res).slice(0, 300));
  }

  section('The signer itself refuses a direct plan for either action');
  {
    // Acme is in direct mode at the signer: a plan the portal never made, posted straight to the signer.
    const c = AL.composePolicy(['Exe'], []);
    const plan = { schema: 'rem0te-action-plan/1', jobId: randomBytes(16).toString('hex'), action: { id: 'windows.applocker.apply', version: 1 }, artifact: { target: 'windows/rem0te-agent.exe', sha256: AGENT_SHA },
      params: { collections: ['Exe'], rules: [], policySha256: c.sha256, policyBytes: c.bytes },
      targets: [{ endpointId: apc.id, businessId: acme.id, businessName: 'AC Acme', hostname: apc.hostname, deviceClass: 'WORKSTATION', rustdeskId: apc.rid, deviceSecretSha256: sha(apc.secret) }],
      requestedBy: { userId: owen.id, name: 'Owen', via: 'portal' }, origin: { kind: 'technician', ticketRef: null }, reason: 'direct, please',
      policy: { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' },
      window: { notBefore: new Date().toISOString(), notAfter: new Date(Date.now() + 3600_000).toISOString() }, createdAt: new Date().toISOString(), approvers: [], signedAt: null };
    const x = await sj(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/plans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan }) });
    check(x.status === 409 && x.body?.error === 'direct_not_allowed', 'a direct plan at admission → 409 direct_not_allowed', JSON.stringify(x));
    const bad = { ...plan, jobId: randomBytes(16).toString('hex'), params: { ...plan.params, policySha256: 'f'.repeat(64) }, policy: { risk: 'high', approvalsRequired: 2, customerSignoff: false } };
    const y = await sj(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/plans`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ plan: bad }) });
    check(y.status === 409 && y.body?.error === 'params_not_allowed', 'a hash that is not the composition\'s → 409 params_not_allowed at the signer', JSON.stringify(y));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.containmentPause.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchBlackout.deleteMany({ where: { customerId: { in: created.businesses } } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      const ids = eps.map((e) => e.id);
      await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
      await prisma.appControlReview.deleteMany({ where: { endpointId: { in: ids } } });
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
