#!/usr/bin/env node
/**
 * End-to-end proof of Windows security checks and stored findings (v0.120, §114):
 *   - the daily, randomised, requester-less security checks (owner decision D1,
 *     §50 widened): an eligible Windows computer's heartbeat stages exactly the
 *     six security keys, with no requester and no audit entry; an agent older
 *     than 0.120 is not asked for security_baseline; a macOS computer, a
 *     computer in the unassigned pool and an API with SECURITY_SWEEP=off are
 *     asked for nothing; the database refuses a requester-less run of any
 *     other key (0113's CHECK);
 *   - the runs are delivered (not expired as "not automatic") and their
 *     results judged into stored findings, one row per control, with a first
 *     status-change event each and nothing in the audit log;
 *   - a later result moves a finding and records the change; an older one
 *     never overwrites a newer one;
 *   - a finding past its freshness limit reads as unknown;
 *   - GET /endpoints/:id/security-findings is scoped: another business's
 *     computer, a computer the user was not given and no session are refused;
 *   - a computer moved to another business leaves its findings behind.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-findings.mjs
 *
 * Ports 4141 (the API) and 4142 (an API with SECURITY_SWEEP=off).
 *
 * INTEGRATION, not Windows: the real API and database, with heartbeats and
 * results posted the way heartbeat.ps1 posts them. The PowerShell runs against
 * stubs in unit-security-findings.mjs. Nothing here has run on Windows.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECF_API_PORT ?? 4141);
const PORT_OFF = Number(process.env.SECF_API_PORT_OFF ?? 4142);
for (const p of [PORT, PORT_OFF]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secfind-e2e-password-123';
const MAC_CONTROLS = createRequire(import.meta.url)(path.join(dist, 'security-center', 'controls.js')).CONTROLS.filter((c) => c.platform === 'macos').length;
const SIX = ['defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline'];

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = JSON.stringify;

const baseEnv = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  // Snapshots off, so the only requester-less runs are the security checks;
  // the quiet window off, so moving run times in the database is seen at once.
  SNAPSHOT_SWEEP: 'off', SNAPSHOT_QUIET: 'off', AGENT_AUTO_UPDATE: 'off',
};
const apis = [];
function startApi(port, extra = {}) {
  const env = { ...baseEnv, PORT: String(port), ...extra };
  // run-e2e.sh exports SECURITY_SWEEP=off for every other suite; this one turns it on for its main API.
  if (!('SECURITY_SWEEP' in extra)) delete env.SECURITY_SWEEP;
  const a = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  a.log = ''; a.stdout.on('data', (d) => { a.log += d; }); a.stderr.on('data', (d) => { a.log += d; });
  a.base = `http://127.0.0.1:${port}/api/v1`;
  apis.push(a);
  return a;
}
async function stopAll() { for (const a of apis) { if (a.exitCode !== null) continue; await new Promise((r) => { a.once('exit', r); a.kill('SIGTERM'); }); } }
async function waitUp(a) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${a.base}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${a.log.slice(-3000)}`);
}
let API;
const pace = () => new Promise((res) => setTimeout(res, 60));
async function req(method, p, { s, body, base = API.base } = {}) {
  await pace();
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${base}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API.base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const heartbeat = (ep, base) => req('POST', '/enrollment/heartbeat', { base, body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: ep.platform ?? 'Windows' } });
const post = (ep, body) => req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, ...body } });
const runsOf = (ep, where = {}) => prisma.diagnosticRun.findMany({ where: { endpointId: ep.id, ...where }, orderBy: { requestedAt: 'asc' } });

const created = { businesses: [], users: [], endpoints: [] };

// A weak security_baseline result: UAC off, SMB1 on, the guest enabled, two exclusions.
const REG = (over = {}) => {
  const ids = ['uacEnableLua', 'uacConsentPromptBehaviorAdmin', 'uacPromptOnSecureDesktop', 'smb1ClientStart', 'lmCompatibilityLevel', 'restrictSendingNtlm', 'rdpDenyConnections', 'rdpUserAuthentication', 'lsaRunAsPpl', 'psScriptBlockLogging', 'psModuleLogging', 'noDriveTypeAutoRun', 'restrictAnonymous', 'restrictAnonymousSam'];
  return Object.fromEntries(ids.map((id) => [id, { state: 'absent', policyState: 'nokey', mdmState: 'nokey', ...(over[id] ?? {}) }]));
};
const baseline = (uac) => ({
  registry: REG({ uacEnableLua: { state: 'set', value: uac }, lsaRunAsPpl: { state: 'set', value: 2 } }),
  smb1Server: { read: true, enabled: true }, deviceGuard: { read: true, vbsStatus: 2, servicesRunning: [1, 2], servicesConfigured: [1, 2] },
  guest: { read: true, found: true, enabled: true, sid: 'S-1-5-21-1-2-3-501' },
  defender: { read: true, supported: true, asrRules: [], puaProtection: 1, mapsReporting: 2, networkProtection: 1, controlledFolderAccess: 0, exclusionCounts: { path: 2, extension: 0, process: 0 }, exclusionPaths: ['C:\\secret-exclusion'], hints: {} },
  listeners: { read: true, count: 1, ports: [{ address: '0.0.0.0', port: 445, process: 'System', commandLine: 'SECRET-CMDLINE' }] },
  // 0.243 (§239): every device-control value read (nothing set, the USB driver enabled), AppLocker not configured and code integrity off, so both device-control controls are decided.
  deviceControl: {
    removableStorage: { ...Object.fromEntries(['denyAll', 'removableDisksRead', 'removableDisksWrite', 'removableDisksExecute', 'cdDvdRead', 'cdDvdWrite', 'cdDvdExecute', 'wpdRead', 'wpdWrite', 'tapeRead', 'tapeWrite', 'tapeExecute', 'floppyRead', 'floppyWrite', 'floppyExecute', 'mdmRemovableDiskDenyWrite'].map((id) => [id, { state: 'nokey' }])), usbstorStart: { state: 'set', value: 3 } },
    appLocker: { read: true, collections: [{ type: 'Exe', mode: 'NotConfigured', rules: 0 }] }, appIdService: { read: true, status: 'Stopped', startType: 'Manual' }, codeIntegrity: { read: true, kernel: 0, usermode: 0 },
  },
  // 0.140 (§132): one current machine certificate from a trusted root, so the three certificate controls are decided.
  certificates: { read: true, anchorsRead: true, count: 1, anchors: { root: 40, authRoot: 3, ca: 6 }, items: [{ thumbprint: 'AB'.repeat(20), notAfter: new Date(Date.now() + 400 * 86_400_000).toISOString(), issuer: 'CN=Acme Issuing CA', hasPrivateKey: true, chain: 'root', renewed: false, subject: 'CN=SECRET-SUBJECT' }] },
});
const RESULTS = {
  defender_status: () => ({ supported: true, amServiceEnabled: true, antivirusEnabled: true, realTimeProtectionEnabled: true, isTamperProtected: true, runningMode: 'Normal', signatureLastUpdated: new Date().toISOString(), signatureAgeDays: 0, quickScanEndAt: new Date().toISOString() }),
  firewall_status: () => ({ profiles: [{ name: 'Domain', enabled: true }, { name: 'Private', enabled: true }, { name: 'Public', enabled: false }], service: { status: 'Running', startType: 'Automatic' } }),
  bitlocker_status: () => ({ supported: true, volumes: [{ mountPoint: 'C:', volumeType: 'OperatingSystem', protectionStatus: 'On', volumeStatus: 'FullyEncrypted', encryptionPercentage: 100, protectorTypes: ['Tpm'] }] }),
  secure_boot_tpm: () => ({ secureBoot: 'on', tpm: { read: true, present: true, ready: true, enabled: true, activated: true, specVersion: '2.0' } }),
  local_admins: () => ({ method: 'localaccounts', members: [{ name: 'PC\\Administrator', kind: 'User', source: 'Local', builtinAdministrator: true }] }),
  security_baseline: () => baseline(0),
};

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  // Every other suite's Windows fixtures heartbeat too; this suite only looks at its own computers.

  section('Fixtures (synthetic): two businesses, an owner each, a view-only user; Windows computers at 0.120 and 0.119, a Mac, a pooled computer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SF Acme ${sfx}` } });
  const other = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SF Other ${sfx}` } });
  created.businesses.push(acme.id, other.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `sf-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SF', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-owner'), olga = await mkUser('olga-other'), uma = await mkUser('uma-viewer');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: other.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (hostname, agentVersion, { platform = 'Windows', customerId = acme.id, tenantId = tenant.id } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId, customerId, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenantId ?? tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { id: e.id, rid, secret, hostname, platform };
  };
  const pc = await mkEp(`SF-NEW-${sfx}`, '0.120.0');
  const old = await mkEp(`SF-OLD-${sfx}`, '0.119.3');
  const mac = await mkEp(`SF-MAC-${sfx}`, '0.120.0', { platform: 'macOS' });
  const pooled = await mkEp(`SF-POOL-${sfx}`, '0.120.0', { customerId: null });
  const fresh = await mkEp(`SF-FRESH-${sfx}`, '0.120.0');
  const otherPc = await mkEp(`SF-OTHER-${sfx}`, '0.120.0', { customerId: other.id });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc.id, userId: uma.id } });

  API = startApi(PORT);
  const OFF = startApi(PORT_OFF, { SECURITY_SWEEP: 'off' });
  await Promise.all([waitUp(API), waitUp(OFF)]);
  const S = { owen: await login(owen.email), olga: await login(olga.email), uma: await login(uma.email) };

  section('SECURITY_SWEEP=off: an API with the switch off asks for nothing');
  let r = await heartbeat(fresh, OFF.base);
  check(r.status === 201 || r.status === 200, 'the heartbeat is answered', msg(r));
  check((await runsOf(fresh)).length === 0 && (r.data?.diagnostics ?? []).length === 0, 'and no run is staged or handed out', JSON.stringify(await runsOf(fresh)));

  section('The daily security checks: staged by the heartbeat, with no requester, for exactly the six keys');
  r = await heartbeat(pc);
  const staged = await runsOf(pc);
  check(staged.length === 6 && JSON.stringify(staged.map((x) => x.key).sort()) === JSON.stringify([...SIX].sort()) && staged.every((x) => x.requestedById === null), 'six runs, the six security keys, no requester', JSON.stringify(staged.map((x) => [x.key, x.requestedById, x.status])));
  check(staged.every((x) => x.customerId === acme.id && x.tenantId === tenant.id), 'each in the computer\'s own business');
  const handed1 = r.data?.diagnostics ?? [];
  check(handed1.length === 3 && handed1.every((d) => SIX.includes(d.key) && Object.keys(d).sort().join() === 'id,key'), 'the same heartbeat hands three out (id and key only), as it does a person\'s runs', JSON.stringify(handed1));
  r = await heartbeat(pc);
  check((r.data?.diagnostics ?? []).length === 3 && (await runsOf(pc)).length === 6, 'the next heartbeat hands the other three and stages nothing more', JSON.stringify(r.data?.diagnostics));
  const delivered = await runsOf(pc);
  check(delivered.every((x) => x.status === 'DELIVERED'), 'all six are delivered — none expired as "not automatic"', JSON.stringify(delivered.map((x) => [x.key, x.status, x.error])));
  const aud = await prisma.activityLog.count({ where: { resourceId: pc.id, action: { in: ['ENDPOINT_DIAGNOSTIC_REQUESTED', 'ENDPOINT_DIAGNOSTIC_COMPLETED'] } } });
  check(aud === 0, 'no audit entry for a scheduled check', String(aud));

  await heartbeat(old);
  const oldRuns = await runsOf(old);
  check(oldRuns.length === 5 && !oldRuns.some((x) => x.key === 'security_baseline'), 'a 0.119 agent is asked for the five older keys, never security_baseline', JSON.stringify(oldRuns.map((x) => x.key)));
  await heartbeat(mac);
  check((await runsOf(mac)).length === 0, 'a macOS computer is asked for nothing');
  r = await heartbeat(pooled);
  check((await runsOf(pooled)).length === 0, 'a computer in the unassigned pool is asked for nothing', msg(r));

  section('The database refuses a requester-less run of any other key (0113)');
  const rawInsert = async (key) => {
    try { await prisma.diagnosticRun.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: fresh.id, key, status: 'REQUESTED', requestedById: null, expiresAt: new Date(Date.now() + 3600_000) } }); return 'inserted'; } catch (e) { return /DiagnosticRun_automatic_keys_only|check constraint/i.test(String(e.message)) ? 'refused' : `error: ${String(e.message).slice(0, 200)}`; }
  };
  for (const key of ['recent_system_errors', 'refresh_inventory', 'scheduled_tasks', 'signed_in_sessions']) check(await rawInsert(key) === 'refused', `a requester-less ${key} is refused`);
  check(await rawInsert('security_baseline') === 'inserted' && await rawInsert('process_list') === 'inserted', 'a requester-less security_baseline or process_list is allowed');
  check(await rawInsert('app_control_audit') === 'inserted', '0.303: and (0244) a requester-less app_control_audit');
  await prisma.diagnosticRun.deleteMany({ where: { endpointId: fresh.id } });

  // 0.303 (sec.application-control-scheduled-audit; the owner's decision of 2026-12-27, §50 widened again).
  section('0.303: app_control_audit is asked for daily with no requester, only under an application-control policy; its result only under computers:event_logs');
  {
    const ac = await mkEp(`SF-AC-${sfx}`, '0.269.0');
    const plain = await mkEp(`SF-NOAC-${sfx}`, '0.269.0');
    const ancient = await mkEp(`SF-ACOLD-${sfx}`, '0.268.9');
    await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: ac.id, userId: uma.id } });
    const hex = () => randomBytes(16).toString('hex');
    const applied = async (ep, actionId, tstatus) => prisma.actionJob.create({ data: {
      id: hex(), tenantId: tenant.id, customerId: acme.id, endpointId: ep.id, actionId, actionVersion: 1, params: {}, reason: `fixture ${sfx}`,
      origin: 'technician', via: 'portal', requestedById: owen.id, status: tstatus, risk: 'high', approvalsRequired: 2, customerSignoff: false,
      notBefore: new Date(Date.now() - 7200_000), notAfter: new Date(Date.now() + 3600_000), plan: {}, digest: hex(), approvalUrl: 'https://approve.example.com/x',
      targets: { create: [{ endpointId: ep.id, status: tstatus, resultAt: new Date() }] },
    } });
    await applied(ac, 'windows.applocker.apply', 'SUCCEEDED');
    await applied(plain, 'windows.applocker.apply', 'FAILED');
    await applied(plain, 'windows.service.start', 'SUCCEEDED');
    await applied(ancient, 'windows.applocker.enforce', 'SUCCEEDED');
    await heartbeat(ac);
    const acRuns = await runsOf(ac);
    check(acRuns.length === 7 && acRuns.filter((x) => x.key === 'app_control_audit').length === 1 && acRuns.every((x) => x.requestedById === null),
      'a computer an applocker apply succeeded on: the six and app_control_audit, no requester', J(acRuns.map((x) => x.key)));
    await heartbeat(plain);
    check(!(await runsOf(plain)).some((x) => x.key === 'app_control_audit') && (await runsOf(plain)).length === 6, 'one whose apply failed (and another action succeeded): the six only', J((await runsOf(plain)).map((x) => x.key)));
    await heartbeat(ancient);
    check(!(await runsOf(ancient)).some((x) => x.key === 'app_control_audit'), 'an agent older than 0.269 is not asked for it, even under a policy');
    await heartbeat(ac); await heartbeat(ac); await heartbeat(ac);
    const run = (await runsOf(ac, { key: 'app_control_audit' }))[0];
    check(run?.status === 'DELIVERED', 'it is handed out like the others (not expired as "not automatic")', J([run?.status, run?.error]));
    const result = {
      appLockerAvailable: true, local: { read: true, collections: [{ type: 'Exe', mode: 'AuditOnly', rules: 3, rem0teRules: 3 }], error: null }, effective: { read: true, collections: [{ type: 'Exe', mode: 'AuditOnly', rules: 3 }] },
      appIdService: { read: true, status: 'Running', startType: 'Automatic' }, mdm: { read: true, groupings: 0 }, domainGpo: { read: true, domain: 0 },
      events: { read: true, scanned: 2, capped: false, groups: [{ eventId: 8003, collection: 'exe', filePath: '%OSDRIVE%\\TOOLS\\SF-TOOL.EXE', fileHash: 'cd'.repeat(32), count: 2, firstAt: new Date(Date.now() - 3600_000).toISOString(), lastAt: new Date().toISOString() }] },
    };
    await post(ac, { runId: run.id, key: 'app_control_audit', state: 'running' });
    r = await post(ac, { runId: run.id, key: 'app_control_audit', state: 'completed', result });
    check(r.data?.accepted === true && (await prisma.diagnosticRun.findUnique({ where: { id: run.id } })).status === 'COMPLETED', 'its result is stored', msg(r));
    check(await prisma.activityLog.count({ where: { resourceId: ac.id, action: { in: ['ENDPOINT_DIAGNOSTIC_REQUESTED', 'ENDPOINT_DIAGNOSTIC_COMPLETED'] } } }) === 0, 'not audited one by one, as every scheduled read');
    r = await req('GET', `/endpoints/${ac.id}/diagnostics/runs/${run.id}`, { s: S.uma });
    check(r.status === 200 && r.data?.automatic === true && r.data.result === null && r.data.resultWithheld === true, 'a computers:view user given the computer sees that it ran, not what it read (computers:event_logs)', msg(r));
    r = await req('GET', `/endpoints/${ac.id}/diagnostics/runs/${run.id}`, { s: S.owen });
    check(r.status === 200 && J(r.data?.result ?? '').includes('SF-TOOL.EXE'), 'the owner (computers:event_logs) reads it', msg(r));
    r = await req('GET', `/endpoints/${ac.id}/application-control`, { s: S.uma });
    check(r.status !== 200 || r.data?.events == null, 'the application-control view gives no events without computers:event_logs', msg(r));
    await heartbeat(ac);
    check((await runsOf(ac, { key: 'app_control_audit', requestedById: null })).length === 1, 'once a day: nothing more until the computer\'s next slot');
  }

  section('Results are judged into stored findings, one row per control, with no audit entry');
  const complete = async (run, result) => { await post(pc, { runId: run.id, key: run.key, state: 'running' }); return post(pc, { runId: run.id, key: run.key, state: 'completed', result }); };
  for (const run of delivered) {
    r = await complete(run, RESULTS[run.key]());
    if (r.data?.accepted !== true) console.log(`      ${run.key}: ${msg(r)}`);
  }
  const rows = await prisma.endpointSecurityFinding.findMany({ where: { endpointId: pc.id } });
  const byId = Object.fromEntries(rows.map((x) => [x.controlId, x]));
  check(rows.length >= 30 && rows.every((x) => /^[0-9a-f]{64}$/.test(x.fingerprint) && x.customerId === acme.id && x.tenantId === tenant.id), `${rows.length} findings stored, each with a fingerprint, in the computer's business`);
  check(byId['win.uac.enabled']?.status === 'fail' && byId['win.uac.enabled'].severity === 'critical' && byId['win.smb1.server_disabled']?.status === 'fail' && byId['win.guest.disabled']?.status === 'fail' && byId['win.defender.exclusions']?.status === 'fail',
    'UAC off, SMB 1.0 on, the guest enabled and two exclusions are failures', JSON.stringify(rows.map((x) => [x.controlId, x.status])));
  check(byId['win.firewall.profile.public']?.status === 'fail' && byId['win.firewall.profile.private']?.status === 'pass' && byId['win.bitlocker.os_volume']?.status === 'pass' && byId['win.defender.realtime']?.status === 'pass',
    'the five older keys are judged too: Public firewall off fails, BitLocker on passes');
  check(byId['win.lsa.protection']?.status === 'pass' && byId['win.rdp.nla']?.status === 'not_applicable', 'RunAsPPL 2 passes; Remote Desktop off is not applicable');
  const stored = JSON.stringify(rows) + JSON.stringify(await prisma.diagnosticRun.findMany({ where: { endpointId: pc.id, key: 'security_baseline' } }));
  check(!/secret-exclusion|SECRET-CMDLINE|S-1-5-21|SECRET-SUBJECT/.test(stored), 'no exclusion path, command line, SID or certificate subject (0.140) is stored, in the run or a finding');
  const ev1 = await prisma.securityFindingEvent.findMany({ where: { endpointId: pc.id } });
  check(ev1.length === rows.length && ev1.every((e) => e.fromStatus === null), 'one first-seen event per finding', `${ev1.length} events for ${rows.length} findings`);
  check(await prisma.activityLog.count({ where: { resourceId: pc.id, action: { in: ['ENDPOINT_DIAGNOSTIC_REQUESTED', 'ENDPOINT_DIAGNOSTIC_COMPLETED'] } } }) === 0, 'and nothing in the audit log');

  section('GET /endpoints/:id/security-findings: coverage and freshness, scoped');
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.owen });
  const fv = r.data;
  // The one undecided control is the SMB 1.0 client: its service key exists without a Start value, which Windows does not define.
  const undecided = (fv?.findings ?? []).filter((f) => f.status === 'unknown').map((f) => f.controlId);
  check(r.status === 200 && fv?.supported === true && fv.findings.length === rows.length && fv.coverage.failed >= 5 && JSON.stringify(undecided) === '["win.smb1.client_disabled"]' && fv.coverage.decided === fv.coverage.applicable - 1,
    'the owner reads every control, fresh; the one value Windows does not define is unknown, not a pass', JSON.stringify({ coverage: fv?.coverage, undecided }));
  check(fv.findings.every((f) => f.title && f.why && f.fix && f.stored && f.stale === false), 'each with its title, why, fix and stored evidence');
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.uma });
  check(r.status === 200 && r.data?.findings?.length === rows.length, 'a view-only user given the computer reads them', msg(r));
  r = await req('GET', `/endpoints/${old.id}/security-findings`, { s: S.uma });
  check(r.status === 404, 'a view-only user not given a computer gets a 404', msg(r));
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.olga });
  check(r.status === 404, 'another business\'s owner gets a 404', msg(r));
  r = await req('GET', `/endpoints/${pc.id}/security-findings`);
  check(r.status === 401, 'no session is a 401', msg(r));
  r = await req('GET', `/endpoints/${mac.id}/security-findings`, { s: S.owen });
  // 0.126 (sec.assessment-posix): a Mac is judged on its macOS controls, from its agent's inventory; none reported yet is unknown.
  // 0.153: counted from the catalog (five in 0.126, seven since mac.admins.count and mac.xprotect.current), not a literal.
  check(r.status === 200 && r.data?.supported === true && r.data.platform === 'macos' && r.data.source === 'inventory' && r.data.findings.length === MAC_CONTROLS
    && r.data.findings.every((f) => f.controlId.startsWith('mac.') && f.status === 'unknown' && f.reason === 'not_checked'),
    `a Mac: its ${MAC_CONTROLS} macOS controls, all unknown until its agent reports (no Windows control)`, msg(r));
  r = await req('GET', `/endpoints/${otherPc.id}/security-findings`, { s: S.owen });
  check(r.status === 404, 'and the owner cannot read the other business\'s computer', msg(r));

  section('A stale finding is unknown');
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc.id, controlId: 'win.bitlocker.os_volume' } }, data: { checkedAt: new Date(Date.now() - 5 * 86_400_000) } });
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.owen });
  const bl = r.data?.findings?.find((f) => f.controlId === 'win.bitlocker.os_volume');
  check(bl?.status === 'unknown' && bl.stale === true && bl.reason === 'stale' && bl.stored.status === 'pass', 'a five-day-old pass reads as unknown, stale, with what it said kept', JSON.stringify(bl));
  check(r.data.coverage.ratio < 1 && r.data.coverage.unknown >= 1, 'and coverage falls', JSON.stringify(r.data.coverage));

  section('A later result moves a finding and records the change; an older one never overwrites it');
  r = await req('POST', `/endpoints/${pc.id}/diagnostics/runs`, { s: S.owen, body: { key: 'security_baseline' } });
  check(r.status === 201, 'the owner asks for security_baseline (Run, the person\'s path)', msg(r));
  const mine = r.data?.run;
  await heartbeat(pc);
  await complete({ id: mine.id, key: 'security_baseline' }, baseline(1));
  const uac = await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: pc.id, controlId: 'win.uac.enabled' } } });
  const uacEv = await prisma.securityFindingEvent.findMany({ where: { endpointId: pc.id, controlId: 'win.uac.enabled' }, orderBy: { at: 'asc' } });
  check(uac.status === 'pass' && uac.runId === mine.id && uacEv.length === 2 && uacEv[1].fromStatus === 'fail' && uacEv[1].toStatus === 'pass', 'UAC on: the finding passes, and fail → pass is recorded', JSON.stringify(uacEv.map((e) => [e.fromStatus, e.toStatus])));
  const smb = await prisma.securityFindingEvent.count({ where: { endpointId: pc.id, controlId: 'win.smb1.server_disabled' } });
  check(smb === 1, 'an unchanged finding records no new event', String(smb));
  check(await prisma.activityLog.count({ where: { resourceId: pc.id, action: 'ENDPOINT_DIAGNOSTIC_REQUESTED' } }) === 1, 'the person\'s run is audited as before; the findings are not');
  // The stored UAC finding is now made to look newer than any result; the next result must not overwrite it.
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc.id, controlId: 'win.uac.enabled' } }, data: { checkedAt: new Date(Date.now() + 3_600_000) } });
  r = await req('POST', `/endpoints/${pc.id}/diagnostics/runs`, { s: S.owen, body: { key: 'security_baseline' } });
  await heartbeat(pc);
  await complete({ id: r.data.run.id, key: 'security_baseline' }, baseline(0));
  const uac2 = await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: pc.id, controlId: 'win.uac.enabled' } } });
  check(uac2.status === 'pass' && uac2.runId === mine.id, 'a result older than the stored evidence changes nothing', JSON.stringify([uac2.status, uac2.runId]));

  section('Once a day: nothing more until the computer\'s next slot');
  await heartbeat(pc);
  const open = await runsOf(pc, { requestedById: null, status: { in: ['REQUESTED', 'DELIVERED', 'RUNNING'] } });
  check(open.length === 0, 'every key completed since its slot: nothing is staged', JSON.stringify(open.map((x) => x.key)));
  // Two days pass.
  await prisma.diagnosticRun.updateMany({ where: { endpointId: pc.id }, data: { requestedAt: new Date(Date.now() - 2 * 86_400_000), completedAt: new Date(Date.now() - 2 * 86_400_000) } });
  await heartbeat(pc);
  const again = await runsOf(pc, { requestedById: null, status: { in: ['REQUESTED', 'DELIVERED'] } });
  check(again.length === 6 && again.every((x) => SIX.includes(x.key)), 'two days later the six are staged again', JSON.stringify(again.map((x) => x.key)));
  const autoDone = await runsOf(pc, { requestedById: null, status: 'COMPLETED' });
  check(autoDone.length <= 6, 'older automatic runs are pruned to the newest of each key', String(autoDone.length));

  section('A computer moved to another business leaves its findings behind');
  await prisma.endpoint.update({ where: { id: pc.id }, data: { customerId: other.id } });
  check(await prisma.endpointSecurityFinding.count({ where: { endpointId: pc.id } }) === 0 && await prisma.securityFindingEvent.count({ where: { endpointId: pc.id } }) === 0, 'its findings and their history are gone');
  let refused = 'inserted';
  try { await prisma.endpointSecurityFinding.create({ data: { endpointId: pc.id, tenantId: tenant.id, customerId: acme.id, controlId: 'win.uac.enabled', category: 'hardening', severity: 'critical', status: 'pass', evidence: 'x', basis: {}, fingerprint: 'a'.repeat(64), method: 'baseline_v1', checkedAt: new Date(), statusSince: new Date() } }); }
  catch (e) { refused = /is not a computer of business|check_violation|check constraint/i.test(String(e.message)) ? 'refused' : String(e.message).slice(0, 200); }
  check(refused === 'refused', 'and a finding naming its old business is refused (0113 trigger)', refused);
}

async function cleanup() {
  await stopAll();
  try {
    const ids = created.endpoints;
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); for (const a of apis) console.error(a.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (API?.log) console.log(`\n── API output (last 6000 characters)\n${API.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
