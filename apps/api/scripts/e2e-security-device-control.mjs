#!/usr/bin/env node
/**
 * End-to-end proof of device-control reporting (v0.243, §239,
 * sec.device-control), through the real API and database:
 *
 *   - a security_baseline result with a deviceControl section is stored
 *     (sanitised) on its run and judged into two findings
 *     (win.removable_storage.write_denied, win.app_control.enforced), in
 *     the computer's business and tenant;
 *   - what the agent may not send never reaches the database: an AppLocker
 *     rule's path, publisher, hash or user, a service's binary path, an
 *     unlisted registry value;
 *   - GET /endpoints/:id/security-findings carries the device-control report
 *     in Rem0te's words, with when it was read;
 *   - an agent before 0.243 sends none: both findings unknown, never pass or
 *     fail, and the report says the agent is too old;
 *   - a reading that cannot be read turns a failure into unknown (one event),
 *     never into a pass;
 *   - a Linux computer's view says "not collected", with no report;
 *   - the route keeps computers:view and its scope: a view-only user given
 *     the computer reads it; another business's owner and a user not given
 *     the computer get a 404.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-device-control.mjs
 *
 * Port 4925 (the API, SECURITY_SWEEP off: the runs are a person's).
 *
 * INTEGRATION, not Windows: results are posted the way heartbeat.ps1 posts
 * them. The agent's own PowerShell runs against stubs in
 * unit-security-device-control.mjs. Nothing here has run on Windows
 * (sec.device-control-windows-validation).
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_DEVCTL_API_PORT ?? 4925);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secdevctl-e2e-password-123';
const DAY = 86_400_000;
const IDS = ['win.removable_storage.write_denied', 'win.app_control.enforced'];

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = (x) => JSON.stringify(x);

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SNAPSHOT_QUIET: 'off', AGENT_AUTO_UPDATE: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off',
};
let API;
async function req(method, p, { s, body } = {}) {
  await sleep(60);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${API.base}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 400)}`;
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API.base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}

const created = { businesses: [], users: [], endpoints: [] };
const set = (value) => ({ state: 'set', value });
const NOKEY = { state: 'nokey' };
const VALUE_IDS = ['denyAll', 'removableDisksRead', 'removableDisksWrite', 'removableDisksExecute', 'cdDvdRead', 'cdDvdWrite', 'cdDvdExecute', 'wpdRead', 'wpdWrite',
  'tapeRead', 'tapeWrite', 'tapeExecute', 'floppyRead', 'floppyWrite', 'floppyExecute', 'mdmRemovableDiskDenyWrite', 'usbstorStart'];
const rs = (over = {}) => ({ ...Object.fromEntries(VALUE_IDS.map((id) => [id, NOKEY])), usbstorStart: set(3), ...over });
// The baseline's other sections are left out: their controls are unknown here, which this suite does not look at.
const withDc = (deviceControl) => ({ listeners: { read: true, count: 0, ports: [] }, deviceControl });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, an owner each, a view-only user; Windows computers at 0.243 and 0.242; a Linux computer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DC Acme ${sfx}` } });
  const other = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DC Other ${sfx}` } });
  created.businesses.push(acme.id, other.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `dc-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'DC', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-owner'), olga = await mkUser('olga-other'), uma = await mkUser('uma-viewer');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: other.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (hostname, agentVersion, platform = 'Windows') => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: acme.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { id: e.id, rid, secret, hostname };
  };
  const pc = await mkEp(`DC-NEW-${sfx}`, '0.243.0');
  const old = await mkEp(`DC-OLD-${sfx}`, '0.242.0');
  const lnx = await mkEp(`dc-linux-${sfx}`, '0.243.0', 'Linux');
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc.id, userId: uma.id } });

  API = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  API.log = ''; API.stdout.on('data', (d) => { API.log += d; }); API.stderr.on('data', (d) => { API.log += d; });
  API.base = `http://127.0.0.1:${PORT}/api/v1`;
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API.base}/health`); if (r.status < 500) break; } catch { /* not yet */ } await sleep(300); }
  const S = { owen: await login(owen.email), olga: await login(olga.email), uma: await login(uma.email) };

  // A person's run: requested, handed out by the heartbeat, then posted as heartbeat.ps1 posts it.
  const runBaseline = async (ep, result) => {
    const r = await req('POST', `/endpoints/${ep.id}/diagnostics/runs`, { s: S.owen, body: { key: 'security_baseline' } });
    if (r.status !== 201) throw new Error(`request: ${msg(r)}`);
    await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows' } });
    const post = (body) => req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId: r.data.run.id, key: 'security_baseline', ...body } });
    await post({ state: 'running' });
    const done = await post({ state: 'completed', result });
    if (done.data?.accepted !== true) throw new Error(`result: ${msg(done)}`);
    return r.data.run.id;
  };
  const findings = async (ep) => Object.fromEntries((await prisma.endpointSecurityFinding.findMany({ where: { endpointId: ep.id, controlId: { in: IDS } } })).map((x) => [x.controlId, x]));

  section('A 0.243 result is stored, sanitised, and judged into the two device-control findings');
  const run1 = await runBaseline(pc, withDc({
    removableStorage: { ...rs({ removableDisksWrite: set(1), wpdRead: set(1) }), 'HKLM:\\SECRET-VALUE': set(1) },
    appLocker: { read: true, error: null, collections: [
      { type: 'Exe', mode: 'AuditOnly', rules: 4, path: 'C:\\SECRET-PATH\\*', publisher: 'O=SECRET-PUBLISHER', hash: 'SECRET-HASH', user: 'S-1-5-21-SECRET' },
      { type: 'Script', mode: 'NotConfigured', rules: 0 },
    ] },
    appIdService: { read: true, status: 'Stopped', startType: 'Manual', binaryPath: 'C:\\SECRET-PATH\\svchost.exe' },
    codeIntegrity: { read: true, kernel: 2, usermode: 0 },
    policies: ['SECRET-POLICY'],
  }));
  let f = await findings(pc);
  check(IDS.every((id) => f[id]?.customerId === acme.id && f[id].tenantId === tenant.id && f[id].runId === run1 && f[id].method === 'baseline_v1'), 'two findings, in the computer\'s business and tenant, from this run', J(Object.values(f).map((x) => [x.controlId, x.customerId === acme.id])));
  check(f['win.removable_storage.write_denied']?.status === 'pass' && /writing to removable disks is denied/i.test(f['win.removable_storage.write_denied'].evidence), 'Removable Disks Deny_Write 1: the removable-storage finding passes, saying why', f['win.removable_storage.write_denied']?.evidence);
  check(f['win.app_control.enforced']?.status === 'fail' && /AppLocker only audits \(Exe\); App Control user-mode code integrity is off/.test(f['win.app_control.enforced'].evidence), 'AppLocker audit only, user-mode CI off: the application-control finding fails, in words', f['win.app_control.enforced']?.evidence);
  const run = await prisma.diagnosticRun.findUnique({ where: { id: run1 } });
  // jsonb does not keep key order: compare sets of keys and each collection's fields by name.
  const cols = (run.result.deviceControl?.appLocker?.collections ?? []).map((x) => J([x.type, x.mode, x.rules, Object.keys(x).sort()]));
  check(run.result.deviceControl?.reported === true && J(Object.keys(run.result.deviceControl.removableStorage).sort()) === J([...VALUE_IDS].sort())
    && J(cols) === J([J(['Exe', 'AuditOnly', 4, ['mode', 'rules', 'type']]), J(['Script', 'NotConfigured', 0, ['mode', 'rules', 'type']])]), 'the stored run keeps exactly the seventeen readings and type, mode and count per collection', J(run.result.deviceControl));
  const stored = J(await prisma.diagnosticRun.findMany({ where: { endpointId: pc.id } })) + J(await prisma.endpointSecurityFinding.findMany({ where: { endpointId: pc.id } }));
  check(!/SECRET/.test(stored), 'no rule path, publisher, hash, user, service binary, policy name or unlisted value in the run or any finding', stored.match(/.{30}SECRET.{10}/)?.[0]);

  section('GET /endpoints/:id/security-findings: the device-control report, computers:view, scoped');
  let r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.uma });
  const v = r.data?.deviceControl;
  const disks = v?.report?.removableStorage?.classes?.find((x) => x.id === 'removableDisks');
  const wpd = v?.report?.removableStorage?.classes?.find((x) => x.id === 'wpd');
  check(r.status === 200 && v?.collected === true && v.reason === null && v.stale === false && typeof v.checkedAt === 'string', 'a view-only user given the computer reads the report, collected, with its time', msg(r));
  check(disks?.access?.write === 'denied' && disks.access.read === 'not_set' && wpd?.access?.read === 'denied' && !('execute' in (wpd?.access ?? {})) && v.report.removableStorage.denyAll === 'not_set' && v.report.removableStorage.usbStorageDriver === 'enabled',
    'removable storage per class and right: denied, not set; WPD has no execute right; Deny_All not set; USB driver enabled', J(v?.report?.removableStorage));
  check(J(v?.report?.applicationControl?.appLocker?.collections) === J([{ type: 'Exe', state: 'audit', rules: 4 }, { type: 'Script', state: 'not_configured', rules: 0 }]) && v.report.applicationControl.appIdService.running === false
    && v.report.applicationControl.codeIntegrity.kernel === 'enforced' && v.report.applicationControl.codeIntegrity.usermode === 'off', 'application control in words: audit, not configured, service not running, CI kernel enforced and user mode off', J(v?.report?.applicationControl));
  const got = Object.fromEntries((r.data?.findings ?? []).filter((x) => IDS.includes(x.controlId)).map((x) => [x.controlId, x]));
  check(IDS.every((id) => got[id]?.title && /does not change it/.test(got[id].fix)) && got['win.app_control.enforced'].status === 'fail', 'both findings on the device, each fix saying Rem0te does not change the setting', J(Object.keys(got)));
  r = await req('GET', `/endpoints/${old.id}/security-findings`, { s: S.uma });
  check(r.status === 404, 'a view-only user not given a computer gets a 404', msg(r));
  r = await req('GET', `/endpoints/${pc.id}/security-findings`, { s: S.olga });
  check(r.status === 404 && !/deviceControl/.test(J(r.body)), 'another business\'s owner gets a 404 and no report', msg(r));

  section('An agent before 0.243 sends no device control: unknown, never pass or fail');
  await runBaseline(old, { listeners: { read: true, count: 0, ports: [] } });
  const fo = await findings(old);
  check(IDS.every((id) => fo[id]?.status === 'unknown' && /older than 0\.243/.test(fo[id].evidence)), 'both unknown, saying the agent is older than 0.243', J(Object.values(fo).map((x) => [x.controlId, x.status, x.evidence])));
  r = await req('GET', `/endpoints/${old.id}/security-findings`, { s: S.owen });
  check(r.status === 200 && r.data?.deviceControl?.collected === false && r.data.deviceControl.reason === 'agent_too_old' && r.data.deviceControl.report.removableStorage.denyAll === 'unknown', 'the report says the agent is too old, every state unknown', J(r.data?.deviceControl));

  section('A value that cannot be read turns the failure into unknown, never a pass');
  await runBaseline(pc, withDc({
    removableStorage: rs({ removableDisksWrite: { state: 'unreadable' } }),
    appLocker: { read: false, collections: [], error: 'The AppLocker policy could not be read.' },
    appIdService: { read: false, error: 'x' }, codeIntegrity: { read: true, kernel: 0, usermode: 0 },
  }));
  f = await findings(pc);
  const ev = await prisma.securityFindingEvent.findMany({ where: { endpointId: pc.id, controlId: { in: IDS } }, orderBy: { at: 'asc' } });
  check(f['win.removable_storage.write_denied']?.status === 'unknown' && f['win.app_control.enforced']?.status === 'unknown', 'both unknown: an unread Deny_Write and an unread AppLocker policy decide nothing', J(Object.values(f).map((x) => [x.controlId, x.status, x.evidence])));
  check(ev.filter((e) => e.fromStatus !== null).map((e) => `${e.controlId}:${e.fromStatus}>${e.toStatus}`).sort().join(',') === 'win.app_control.enforced:fail>unknown,win.removable_storage.write_denied:pass>unknown', 'one event each, to unknown', J(ev.map((e) => [e.controlId, e.fromStatus, e.toStatus])));

  section('macOS and Linux: not collected, said plainly');
  r = await req('GET', `/endpoints/${lnx.id}/security-findings`, { s: S.owen });
  check(r.status === 200 && r.data?.deviceControl?.collected === false && r.data.deviceControl.reason === 'not_collected' && r.data.deviceControl.report === null && !(r.data.findings ?? []).some((x) => IDS.includes(x.controlId)),
    'a Linux computer: not collected, no report, and neither Windows control listed', J(r.data?.deviceControl));
}

async function cleanup() {
  if (API && API.exitCode === null) await new Promise((r) => { API.once('exit', r); API.kill('SIGTERM'); });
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

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (API?.log) console.error(API.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const x of failures) console.log(`  - ${x}`); if (API?.log) console.log(`\n── API output (last 6000 characters)\n${API.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
