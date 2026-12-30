#!/usr/bin/env node
/**
 * End-to-end proof of automatic remediation (0.266, §269, au.remediation):
 * a failing monitor, driven by the monitoring sweep, fires a remediation
 * rule; the rule's plan is signed by the approval signer under the rule
 * (approved once, by two people with passkeys); the agent's real verifier
 * and executor restart the service; the monitor clears; the attempt is
 * recorded as cleared only then.
 *
 * Self-contained, like e2e-service-process.mjs: a signed update repository
 * from the offline release tool, the approval signer as its own process, the
 * compiled API on its own port (5231, signer 5232/5233) with the monitoring
 * sweep on every 2 seconds, a scratch database, synthetic passkeys checked
 * by the signer's real WebAuthn verification, and rem0te-action-sim with a
 * simulated service manager (`-scm STATE.json`).
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/tmp/rem0te-release ACTION_SIM=/tmp/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/rem0te_remediation_scratch node scripts/e2e-auto-remediation.mjs
 *
 * What it proves, in order: off by default per customer (nothing, not even a
 * dry run); the dry run records what would run and asks nothing; live needs
 * the rule approved; monitor → rule → plan → signer → agent → monitor clears
 * → cleared; the cooldown (the portal's record and the signer's own ledger);
 * out of scope (another site, another customer: nothing, and the signer
 * refuses); escalation after the attempts, the alert left open with them
 * listed; a maintenance window, the actions pause (containment), a blackout
 * and a computer being offboarded each stop it; a revoked rule stops it and
 * the signer refuses it; the alert's attempts are read with the alert's own
 * visibility; and every step is in the audit log.
 *
 * What it does NOT prove: anything on a real Windows computer (the service
 * manager is simulated), or a remediation over real hours.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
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
const PORT = Number(process.env.REMEDIATION_API_PORT ?? 5231);
const SIGNER_PUBLIC = Number(process.env.REMEDIATION_SIGNER_PUBLIC_PORT ?? 5232);
const SIGNER_INTERNAL = Number(process.env.REMEDIATION_SIGNER_INTERNAL_PORT ?? 5233);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const INTERNAL = `http://127.0.0.1:${SIGNER_INTERNAL}`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves the step-ups, so it asks for them all.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'remediation-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-remediation-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.266 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
writeFileSync(keysFile, kg.stdout, { flag: 'wx', mode: 0o600 });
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
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo,
  // The monitoring sweep drives this suite (the remediation pass is one of its steps).
  MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2',
  PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off', SNAPSHOT_SWEEP: 'off',
  AUTOMATION_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SCRIPT_AUTO_PROPOSE: 'off',
  // The fixtures' online flag must last: no hbbs keeps it here.
  STALE_SWEEP: 'off',
  GEOIP_DB_PATH: path.join(work, 'no-geoip.mmdb'),
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: INTERNAL,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
delete apiEnv.INTEGRATION_PEERS_FILE;
async function waitUp(url, name) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`${name} did not come up:\n${kids[name]?.log.slice(-3000)}`);
}
async function waitFor(fn, ms = 30_000) {
  const end = Date.now() + ms;
  while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(500); }
  return null;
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
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const sj = async (url, init = {}) => { const r = await fetch(url, init); let b = null; try { b = await r.json(); } catch { /* html */ } return { status: r.status, body: b }; };
const pubPost = (p, body) => sj(`${ORIGIN}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) });
const internalPost = (p, body) => sj(`${INTERNAL}${p}`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
async function approveRule(ruleId, who) {
  const c = await pubPost(`/approve/remediation/${ruleId}/challenge`, { decision: 'approve', role: 'approver' });
  if (c.status !== 200) return c;
  return pubPost(`/approve/remediation/${ruleId}/decide`, { challengeId: c.body.challengeId, assertion: who.assert(c.body.options, { origin: ORIGIN }) });
}
const heartbeat = (ep, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', updateChannel: 'signed', agentActions: ALL_ACTIONS, agentSha256: AGENT_SHA, ...extra },
});
const monitorReport = (ep, status) => req('POST', '/enrollment/monitor-report', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, services: [{ name: 'Spooler', status, startType: 'Automatic' }], events: [] } });
function resultsOf(ep) {
  const d = path.join(ep.state, 'actions', 'results');
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).map((f) => JSON.parse(readFileSync(path.join(d, f), 'utf8')));
}
const scmFile = (ep) => path.join(ep.state, 'scm.json');
const setScm = (ep, st) => writeFileSync(scmFile(ep), JSON.stringify({ calls: [], ...st }));
const scmNow = (ep) => JSON.parse(readFileSync(scmFile(ep), 'utf8'));
const svcOf = (ep, name) => scmNow(ep).services.find((s) => s.name === name);
const SERVICES = () => [
  { name: 'Spooler', displayName: 'Print Spooler', state: 'stopped', startType: 'automatic' },
  { name: 'W32Time', displayName: 'Windows Time', state: 'running', startType: 'manual' },
];
function runAgent(ep, jobId, envelope) {
  const args = ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', '-', '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-scm', scmFile(ep), '-portal', `127.0.0.1:${PORT}`];
  return JSON.parse(execFileSync(SIM, args, { input: JSON.stringify({ envelope }), encoding: 'utf8', timeout: 180_000 }).trim());
}
const deliver = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId)?.envelope;
const report = async (ep) => {
  const h = await heartbeat(ep, { actionResults: resultsOf(ep) });
  for (const a of h.body?.data?.actionAcks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true });
  return h;
};
const openAlert = (ep) => prisma.monitorAlert.findFirst({ where: { endpointId: ep.id, state: { not: 'RESOLVED' } }, orderBy: { firstSeenAt: 'desc' } });
const attemptsOf = (where) => prisma.autoRemediationAttempt.findMany({ where, orderBy: { createdAt: 'asc' } });
const auditCount = (action, where = {}) => prisma.activityLog.count({ where: { action, ...where } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): Acme (signed, two approvers) with three sites, and Globex');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `REM Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `REM Globex ${sfx}` } });
  const site1 = await prisma.site.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `Front office ${sfx}` } });
  const site2 = await prisma.site.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `Warehouse ${sfx}` } });
  const site3 = await prisma.site.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `Lab ${sfx}` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => prisma.user.create({ data: { email: `rem-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'REM', lastName: tag, status: 'ACTIVE', ...extra } });
  const owen = await mkUser('owen-owner'), bob = await mkUser('bob-globex-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] }), quinn = await mkUser('quinn-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  const mkEp = async (hostname, business, site) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, siteId: site?.id ?? null, name: hostname, hostname, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    const ep = { id: e.id, rid, secret, hostname, state: path.join(work, `agent-${hostname}`) };
    mkdirSync(ep.state);
    setScm(ep, { services: SERVICES(), processes: [] });
    return ep;
  };
  const pc1 = await mkEp('REM-FRONT-1', acme, site1);
  const pcWare = await mkEp('REM-WARE-1', acme, site2);
  const pcLab = await mkEp('REM-LAB-1', acme, site3);
  const pc4 = await mkEp('REM-FRONT-4', acme, site1);
  const pc5 = await mkEp('REM-FRONT-5', acme, site1);
  const gpc = await mkEp('REM-GLOBEX-1', globex, null);
  // The monitor: the Print Spooler stopped, for every Acme and Globex computer.
  for (const b of [acme, globex]) {
    await prisma.monitorRule.create({ data: { scopeKey: `b:${b.id}`, customerId: b.id, key: 'svc-spooler', kind: 'SERVICE_STOPPED', name: 'Print Spooler stopped', severity: 'WARNING', params: { service: 'Spooler', alertIfMissing: false, ignoreDisabled: true }, createdById: owen.id } });
  }
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'REM olivia' }), quinn: syntheticPasskey({ userId: quinn.id, name: 'REM quinn' }) };
  for (const k of Object.values(pk)) await prisma.userMfaMethod.create({ data: { userId: k.userId, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  check(true, 'two customers, three sites, six computers, four people, one service monitor');

  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`${INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [k, u] of Object.entries({ owen, bob, olivia, quinn })) S[k] = await login(u.email);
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
  for (const ep of [pc1, pcWare, pcLab, pc4, pc5, gpc]) await heartbeat(ep);

  section('A rule: Business Owner only, a closed action, a fresh sign-in, approved on the signer');
  const ruleBody = (over = {}) => ({
    businessId: acme.id, name: 'Restart the spooler (front office)', reason: 'The spooler stops after driver updates',
    trigger: { monitorKey: 'svc-spooler', kinds: [], minSeverity: 'WARNING' }, scope: { kind: 'site', siteId: site1.id }, workstationsOnly: false,
    task: { kind: 'service', service: 'Spooler', displayName: 'Print Spooler', op: 'restart' },
    limits: { cooldownMinutes: 30, maxAttemptsPerAlert: 2, maxPerHour: 5, maxPerDevicePerDay: 4 }, verifyMinutes: 2, expiresInDays: 30, ...over,
  });
  let r = await req('POST', '/automation/remediation-rules', { s: S.owen, business: acme.id, body: ruleBody() });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'making a rule asks for a fresh sign-in', msg(r));
  S.owenF = await stepUp(S.owen);
  r = await req('POST', '/automation/remediation-rules', { s: S.owenF, business: acme.id, body: ruleBody({ task: { kind: 'command', line: 'net start spooler' } }) });
  check(r.status === 400, 'a free-form command is refused (only closed catalog actions)', msg(r));
  r = await req('POST', '/automation/remediation-rules', { s: S.owenF, business: acme.id, body: ruleBody({ task: { kind: 'service', service: 'WinDefend', displayName: 'Microsoft Defender Antivirus Service', op: 'restart' } }) });
  check(r.status === 400 && code(r) === 'SERVICE_PROTECTED', 'a protected service is refused', msg(r));
  r = await req('POST', '/automation/remediation-rules', { s: await stepUp(S.bob), business: globex.id, body: ruleBody() });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot make a rule for Acme', msg(r));
  r = await req('POST', '/automation/remediation-rules', { s: S.owenF, business: acme.id, body: ruleBody() });
  const rule = r.body?.data;
  check(r.status === 201 && rule?.status === 'AWAITING_APPROVAL' && rule?.mode === 'dry_run' && rule?.risk === 'high', 'the rule is proposed: awaiting two approvals, a dry run, high risk', msg(r));
  check(/approve\/remediation\//.test(rule?.approvalUrl ?? ''), 'it carries the signer\'s approval page');

  section('Off by default per customer: an open alert does nothing, not even a dry run');
  await monitorReport(pc1, 'Stopped');
  const a1 = await waitFor(() => openAlert(pc1), 10_000);
  check(!!a1 && a1.ruleKey === 'svc-spooler', 'the monitor raises the alert from the agent\'s report', JSON.stringify(a1));
  await sleep(5_000);
  check((await attemptsOf({ ruleId: rule.id })).length === 0, 'with the customer off, no attempt of any kind is recorded');

  section('Dry run: records what would run, asks nothing');
  r = await req('POST', '/automation/remediation-settings', { s: S.owen, business: acme.id, body: { businessId: acme.id, enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'turning a customer on asks for a fresh sign-in', msg(r));
  r = await req('POST', '/automation/remediation-settings', { s: S.owenF, business: acme.id, body: { businessId: acme.id, enabled: true } });
  check(r.status === 200 && r.body?.data?.enabled === true, 'the Business Owner turns automatic remediation on for Acme', msg(r));
  const dry = await waitFor(async () => (await attemptsOf({ ruleId: rule.id, alertId: a1.id, state: 'dry_run' }))[0], 15_000);
  check(!!dry && dry.attempt === 0 && /Dry run: would restart the Windows service Spooler/.test(dry.message), 'a dry-run attempt says what would have run', JSON.stringify(dry));
  check((await prisma.actionJob.count({ where: { endpointId: pc1.id } })) === 0, 'and no plan was asked for');
  r = await req('POST', `/automation/remediation-rules/${rule.id}/mode`, { s: S.owenF, business: acme.id, body: { mode: 'live' } });
  check(r.status === 409 && code(r) === 'RULE_NOT_ACTIVE', 'it cannot go live before it is approved', msg(r));

  section('Approval: two approvers with passkeys on the signer\'s own page');
  r = await approveRule(rule.id, pk.olivia);
  check(r.status === 200 && r.body?.status === 'AWAITING_APPROVAL', 'one approval is not enough (high risk)', msg(r));
  r = await approveRule(rule.id, pk.quinn);
  check(r.status === 200 && r.body?.status === 'ACTIVE', 'two make it active on the signer', msg(r));
  const active = await waitFor(async () => { const d = (await req('GET', `/automation/remediation-rules/${rule.id}`, { s: S.owen, business: acme.id })).body?.data; return d?.status === 'ACTIVE' ? d : null; }, 15_000);
  check(!!active && active.approvals.length === 2, 'the portal mirrors it, with both approvers', JSON.stringify(active?.approvals));
  r = await req('POST', `/automation/remediation-rules/${rule.id}/mode`, { s: S.owen, business: acme.id, body: { mode: 'live' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'going live asks for a fresh sign-in', msg(r));
  r = await req('POST', `/automation/remediation-rules/${rule.id}/mode`, { s: S.owenF, business: acme.id, body: { mode: 'live' } });
  check(r.status === 200 && r.body?.data?.mode === 'live', 'the rule goes live', msg(r));

  section('Monitor → rule → plan → signer → agent → monitor clears');
  const run1 = await waitFor(async () => (await attemptsOf({ ruleId: rule.id, alertId: a1.id, attempt: { gt: 0 } }))[0], 20_000);
  check(!!run1 && run1.state === 'running' && run1.attempt === 1 && !!run1.jobId, 'the sweep asks for attempt 1 and the signer signs it under the rule', JSON.stringify(run1));
  const job = run1 ? await prisma.actionJob.findUnique({ where: { id: run1.jobId } }) : null;
  check(job?.status === 'APPROVED' && job.actionId === 'windows.service.control' && job.params?.service === 'Spooler' && job.params?.displayName === 'Print Spooler' && job.params?.op === 'restart' && Object.keys(job.params).length === 3, 'an ordinary signed plan: exactly the rule\'s action and parameters', JSON.stringify(job && { status: job.status, actionId: job.actionId, params: job.params }));
  check(Array.isArray(job?.approvers) && job.approvers.length === 2 && job.requestedById === owen.id, 'signed with the rule\'s two approvers, on behalf of its author', JSON.stringify(job?.approvers));
  check(job ? (job.plan.display?.policy?.id === rule.id && job.plan.targets.length === 1) : false, 'the plan names the rule and one computer');
  const env = await deliver(pc1, run1.jobId);
  check(!!env, 'the computer\'s next heartbeat delivers the envelope');
  const res = env ? runAgent(pc1, run1.jobId, env) : null;
  check(res?.outcome === 'succeeded' && svcOf(pc1, 'Spooler').state === 'running', 'the agent\'s real verifier and executor restart the service', JSON.stringify(res));
  await report(pc1);
  const verifying = await waitFor(async () => { const t = await prisma.autoRemediationAttempt.findUnique({ where: { id: run1.id } }); return t?.state === 'verifying' ? t : null; }, 15_000);
  check(!!verifying && !!verifying.verifyBy, 'the action succeeded: the attempt now waits for the monitor, not counted yet', JSON.stringify(verifying));
  check((await prisma.monitorAlert.findUnique({ where: { id: a1.id } })).state === 'OPEN', 'the alert is still open (exit 0 is not success)');
  await monitorReport(pc1, 'Running');
  const cleared = await waitFor(async () => { const t = await prisma.autoRemediationAttempt.findUnique({ where: { id: run1.id } }); return t?.state === 'cleared' ? t : null; }, 15_000);
  check(!!cleared && cleared.code === 'monitor_cleared', 'the monitor cleared the alert: the attempt is cleared', JSON.stringify(cleared));
  const a1Now = await prisma.monitorAlert.findUnique({ where: { id: a1.id } });
  check(a1Now.state === 'RESOLVED' && a1Now.resolvedById === null, 'resolved by the monitor itself, never by the rule');
  const ev1 = (await prisma.monitorAlertEvent.findMany({ where: { alertId: a1.id } })).map((e) => e.type);
  check(ev1.includes('remediation_attempt') && ev1.includes('remediation_outcome'), 'the alert\'s history shows the attempt and its outcome', ev1.join(','));

  section('The alert\'s attempts, by the alert\'s own visibility');
  r = await req('GET', `/automation/remediation-attempts/alert/${a1.id}`, { s: S.owen, business: acme.id });
  const listed = r.body?.data?.attempts ?? [];
  check(r.status === 200 && listed.some((x) => x.state === 'cleared') && listed.some((x) => x.state === 'dry_run') && listed.every((x) => x.ruleName === 'Restart the spooler (front office)'), 'the alert detail lists the dry run and the cleared attempt', msg(r));
  r = await req('GET', `/automation/remediation-attempts/alert/${a1.id}`, { s: S.bob, business: globex.id });
  check(r.status === 404, 'another customer\'s owner cannot read them', msg(r));

  section('Cooldown: the same computer again inside 30 minutes');
  setScm(pc1, { services: SERVICES(), processes: [] });
  await monitorReport(pc1, 'Stopped');
  const a2 = await waitFor(() => openAlert(pc1), 10_000);
  const cool = await waitFor(async () => (await attemptsOf({ ruleId: rule.id, alertId: a2.id, code: 'cooldown' }))[0], 15_000);
  check(!!cool && cool.state === 'skipped', 'the portal skips it: cooldown', JSON.stringify(cool));
  check((await attemptsOf({ ruleId: rule.id, alertId: a2.id, attempt: { gt: 0 } })).length === 0, 'and asks the signer for nothing');
  // As a compromised portal would: ask the signer directly for the same computer.
  const again = { ...job.plan, jobId: randomBytes(16).toString('hex'), createdAt: new Date().toISOString(), approvers: [], signedAt: null, window: { notBefore: new Date().toISOString(), notAfter: new Date(Date.now() + 30 * 60_000).toISOString() } };
  r = await internalPost(`/internal/v1/remediations/${rule.id}/plans`, { plan: again, ruleDigest: active.digest, alert: { alertId: a2.id, monitorKey: 'svc-spooler', kind: 'SERVICE_STOPPED', severity: 'WARNING' } });
  check(r.status === 409 && ['previous_run_open', 'cooldown'].includes(r.body?.error), 'the signer refuses it from its own ledger whatever the portal says', JSON.stringify(r.body));

  section('Out of scope: another site, another customer');
  await monitorReport(pcWare, 'Stopped');
  await monitorReport(gpc, 'Stopped');
  const aw = await waitFor(() => openAlert(pcWare), 10_000);
  const ag = await waitFor(() => openAlert(gpc), 10_000);
  await sleep(5_000);
  check(!!aw && !!ag && (await attemptsOf({ alertId: { in: [aw.id, ag.id] } })).length === 0, 'an alert outside the rule\'s site, or of another customer, records nothing');
  const gnode = await prisma.rustdeskNode.findFirst({ where: { endpointId: gpc.id } });
  const foreign = { ...again, jobId: randomBytes(16).toString('hex'), targets: [{ ...again.targets[0], endpointId: gpc.id, businessId: globex.id, businessName: globex.name, hostname: gpc.hostname, rustdeskId: gnode.rustdeskId, deviceSecretSha256: gnode.agentSecretHash }] };
  r = await internalPost(`/internal/v1/remediations/${rule.id}/plans`, { plan: foreign, ruleDigest: active.digest, alert: { alertId: ag.id, monitorKey: 'svc-spooler', kind: 'SERVICE_STOPPED', severity: 'WARNING' } });
  check(r.status === 409 && r.body?.error === 'computer_not_in_rule', 'the signer refuses another customer\'s computer under the rule', JSON.stringify(r.body));

  section('A maintenance window, the actions pause, a blackout, offboarding: each stops it');
  await monitorReport(pc4, 'Stopped');
  const a4 = await waitFor(() => openAlert(pc4), 10_000);
  // Hold the sweep off pc4 while the window is set: a maintenance window first.
  const sup = await prisma.monitorSuppression.create({ data: { scopeKey: `e:${pc4.id}`, customerId: acme.id, endpointId: pc4.id, ruleKeys: [], reason: 'e2e maintenance', startsAt: new Date(Date.now() - 60_000), endsAt: new Date(Date.now() + 3_600_000), createdById: owen.id } });
  const mw = await waitFor(async () => (await attemptsOf({ alertId: a4.id, code: 'maintenance' }))[0], 15_000);
  check(!!mw && mw.state === 'skipped', 'a maintenance window: skipped, nothing asked', JSON.stringify(mw));
  await prisma.monitorSuppression.update({ where: { id: sup.id }, data: { revokedAt: new Date(), revokedById: owen.id } });
  const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: acme.id, kinds: ['actions'], reason: 'e2e containment', setById: owen.id, setBy: 'msp' } });
  const ct = await waitFor(async () => (await attemptsOf({ alertId: a4.id, code: 'contained' }))[0], 15_000);
  check(!!ct && ct.state === 'skipped', 'the actions pause (containment): skipped', JSON.stringify(ct));
  await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearedById: owen.id, clearReason: 'e2e' } });
  const bo = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `e2e freeze ${sfx}`, startsAt: new Date(Date.now() - 60_000), endsAt: new Date(Date.now() + 3_600_000), createdById: owen.id } });
  const bt = await waitFor(async () => (await attemptsOf({ alertId: a4.id, code: 'blackout' }))[0], 15_000);
  check(!!bt && bt.state === 'skipped', 'a blackout: skipped', JSON.stringify(bt));
  // Offboarding: an agent removal waits for approval on pc4.
  const removal = await prisma.actionJob.create({ data: {
    id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: acme.id, endpointId: pc4.id, actionId: 'windows.agent.remove', actionVersion: 1, params: { rustdesk: 'keep' }, reason: 'leaving',
    origin: 'technician', via: 'portal', requestedById: owen.id, status: 'AWAITING_APPROVAL', risk: 'high', approvalsRequired: 2, customerSignoff: false,
    notBefore: new Date(), notAfter: new Date(Date.now() + 3_600_000), plan: {}, digest: 'e'.repeat(64), approvalUrl: 'http://127.0.0.1/none', targets: { create: [{ endpointId: pc4.id }] },
  } });
  await prisma.patchBlackout.update({ where: { id: bo.id }, data: { endedAt: new Date(), endedById: owen.id } });
  const ob = await waitFor(async () => (await attemptsOf({ alertId: a4.id, code: 'offboarding' }))[0], 15_000);
  check(!!ob && ob.state === 'skipped', 'a computer being offboarded: skipped', JSON.stringify(ob));
  check((await attemptsOf({ alertId: a4.id, attempt: { gt: 0 } })).length === 0 && (await prisma.actionJob.count({ where: { endpointId: pc4.id, actionId: 'windows.service.control' } })) === 0, 'none of them asked for a plan');
  await prisma.actionJob.update({ where: { id: removal.id }, data: { status: 'CANCELED' } });
  const freed = await waitFor(async () => (await attemptsOf({ alertId: a4.id, attempt: 1 }))[0], 20_000);
  check(!!freed?.jobId, 'with every hold lifted, the same alert gets its attempt: the holds were all that stopped it', JSON.stringify(freed));
  const seenBefore = (await attemptsOf({ alertId: a4.id, code: 'offboarding' }))[0]?.seen ?? 0;
  await sleep(4_000);
  const notes = await attemptsOf({ alertId: a4.id, attempt: 0 });
  check(notes.length === new Set(notes.map((n) => n.code)).size && (notes.find((n) => n.code === 'offboarding')?.seen ?? 0) >= seenBefore, 'each reason is one row, counted when it repeats');

  section('Escalation: attempts that do not clear the alert leave it for a person');
  r = await req('POST', '/automation/remediation-rules', { s: S.owenF, business: acme.id, body: ruleBody({ name: 'Restart the spooler (lab)', scope: { kind: 'computers', endpointIds: [pcLab.id] }, limits: { cooldownMinutes: 5, maxAttemptsPerAlert: 1, maxPerHour: 5, maxPerDevicePerDay: 4 } }) });
  const lab = r.body?.data;
  check(r.status === 201, 'a second rule, for one named computer, one attempt per alert', msg(r));
  await approveRule(lab.id, pk.olivia); await approveRule(lab.id, pk.quinn);
  await waitFor(async () => (await req('GET', `/automation/remediation-rules/${lab.id}`, { s: S.owen, business: acme.id })).body?.data?.status === 'ACTIVE', 15_000);
  r = await req('POST', `/automation/remediation-rules/${lab.id}/mode`, { s: S.owenF, business: acme.id, body: { mode: 'live' } });
  check(r.body?.data?.mode === 'live', 'approved and live', msg(r));
  await monitorReport(pcLab, 'Stopped');
  const aL = await waitFor(() => openAlert(pcLab), 10_000);
  const runL = await waitFor(async () => (await attemptsOf({ ruleId: lab.id, alertId: aL.id, attempt: 1 }))[0], 20_000);
  check(!!runL?.jobId, 'attempt 1 is signed', JSON.stringify(runL));
  const envL = runL ? await deliver(pcLab, runL.jobId) : null;
  const resL = envL ? runAgent(pcLab, runL.jobId, envL) : null;
  await report(pcLab);
  check(resL?.outcome === 'succeeded', 'the action itself succeeds', JSON.stringify(resL));
  await waitFor(async () => (await prisma.autoRemediationAttempt.findUnique({ where: { id: runL.id } }))?.state === 'verifying', 15_000);
  // The monitor still says stopped (the service fell over again), and the window ends.
  await monitorReport(pcLab, 'Stopped');
  await prisma.autoRemediationAttempt.update({ where: { id: runL.id }, data: { verifyBy: new Date(Date.now() - 1000) } });
  const nc = await waitFor(async () => { const t = await prisma.autoRemediationAttempt.findUnique({ where: { id: runL.id } }); return t?.state === 'not_cleared' ? t : null; }, 15_000);
  check(!!nc && /Remediation did not clear the alert/.test(nc.message), '"remediation did not clear the alert"', JSON.stringify(nc));
  const esc = await waitFor(async () => (await attemptsOf({ ruleId: lab.id, alertId: aL.id, state: 'escalated' }))[0], 15_000);
  check(!!esc, 'after the rule\'s one attempt it escalates', JSON.stringify(esc));
  const aLNow = await prisma.monitorAlert.findUnique({ where: { id: aL.id } });
  const escEv = await prisma.monitorAlertEvent.findFirst({ where: { alertId: aL.id, type: 'remediation_escalated' } });
  check(aLNow.state === 'OPEN' && Array.isArray(escEv?.detail?.attempts) && escEv.detail.attempts[0].state === 'not_cleared', 'the alert stays open, with the attempts listed on it', JSON.stringify(escEv?.detail));
  await sleep(4_000);
  check((await attemptsOf({ ruleId: lab.id, alertId: aL.id, attempt: { gt: 1 } })).length === 0, 'and nothing more is tried on it');

  section('A revoked rule: nothing more, and the signer refuses it');
  r = await req('POST', `/automation/remediation-rules/${rule.id}/revoke`, { s: S.owen, business: acme.id, body: { reason: 'replaced by a better rule' } });
  check(r.status === 200 && r.body?.data?.status === 'REVOKED', 'the author revokes the rule (narrowing: no fresh sign-in)', msg(r));
  const sr = await sj(`${INTERNAL}/internal/v1/remediations/${rule.id}`);
  check(sr.body?.status === 'REVOKED', 'the signer holds it revoked', JSON.stringify(sr.body).slice(0, 200));
  await monitorReport(pc5, 'Stopped');
  const a5 = await waitFor(() => openAlert(pc5), 10_000);
  await sleep(5_000);
  check((await attemptsOf({ alertId: a5.id })).length === 0, 'a new alert in its scope records nothing');
  const p5node = await prisma.rustdeskNode.findFirst({ where: { endpointId: pc5.id } });
  const under = { ...again, jobId: randomBytes(16).toString('hex'), targets: [{ ...again.targets[0], endpointId: pc5.id, hostname: pc5.hostname, rustdeskId: p5node.rustdeskId, deviceSecretSha256: p5node.agentSecretHash }] };
  r = await internalPost(`/internal/v1/remediations/${rule.id}/plans`, { plan: under, ruleDigest: active.digest, alert: { alertId: a5.id, monitorKey: 'svc-spooler', kind: 'SERVICE_STOPPED', severity: 'WARNING' } });
  check(r.status === 409 && r.body?.error === 'rule_revoked', 'asked directly, the signer refuses: rule_revoked', JSON.stringify(r.body));

  section('Turning the customer off stops every rule');
  r = await req('POST', '/automation/remediation-settings', { s: S.owen, business: acme.id, body: { businessId: acme.id, enabled: false } });
  check(r.status === 200 && r.body?.data?.enabled === false, 'turning it off needs no fresh sign-in (it only narrows)', msg(r));

  section('The audit log');
  const counts = Object.fromEntries(await Promise.all(['AUTO_REMEDIATION_SETTING_CHANGED', 'AUTO_REMEDIATION_RULE_CREATED', 'AUTO_REMEDIATION_RULE_UPDATED', 'AUTO_REMEDIATION_RULE_REVOKED', 'AUTO_REMEDIATION_TRIGGERED', 'AUTO_REMEDIATION_SKIPPED', 'AUTO_REMEDIATION_OUTCOME', 'AUTO_REMEDIATION_ESCALATED']
    .map(async (a) => [a, await auditCount(a, { customerId: acme.id })])));
  check(counts.AUTO_REMEDIATION_SETTING_CHANGED === 2 && counts.AUTO_REMEDIATION_RULE_CREATED === 2 && counts.AUTO_REMEDIATION_RULE_REVOKED >= 1 && counts.AUTO_REMEDIATION_RULE_UPDATED >= 2,
    'the switch, each rule and each change of mode is audited', JSON.stringify(counts));
  check(counts.AUTO_REMEDIATION_TRIGGERED >= 3 && counts.AUTO_REMEDIATION_OUTCOME >= 2 && counts.AUTO_REMEDIATION_ESCALATED === 1 && counts.AUTO_REMEDIATION_SKIPPED >= 5,
    'each run (dry and live), each outcome, each skip and the escalation are audited', JSON.stringify(counts));
  const trig = (await prisma.activityLog.findMany({ where: { action: 'AUTO_REMEDIATION_TRIGGERED', resourceId: rule.id, customerId: acme.id } })).find((x) => x.metadata?.jobId === run1.jobId);
  check(trig?.metadata?.jobId === run1.jobId && trig?.metadata?.action === 'windows.service.control@1', 'the live run names its plan and action', JSON.stringify(trig?.metadata));
}

try {
  await all();
} catch (e) {
  fail++; failures.push(`threw: ${e.stack ?? e}`);
  console.log(`\x1b[31m✗ threw\x1b[0m ${e.stack ?? e}`);
  console.log(`--- api log (tail) ---\n${kids.api?.log.slice(-4000) ?? ''}\n--- signer log (tail) ---\n${kids.signer?.log.slice(-2000) ?? ''}`);
} finally {
  await stop('api'); await stop('signer');
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} FAILED`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
console.log('ALL PASSED');
