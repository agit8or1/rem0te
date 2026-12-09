#!/usr/bin/env node
/**
 * End-to-end proof of 0.142 (Charter, §134): security policy lifecycle.
 *
 * sec.policy-schedule — scheduled start and expiry of assignments:
 *   - bounded: a start in the past, a start over a year ahead, an end under
 *     an hour after the start and an unknown time zone are refused (400);
 *   - a scheduled assignment is listed as Scheduled, judges no device until
 *     it starts, and the device's effective view lists it as upcoming; its
 *     audit row carries the dates, never a reason or a name;
 *   - with the schedule sweep OFF, an assignment whose end has passed already
 *     counts for nothing on every read and cannot be removed (409): whether
 *     an assignment is in force never waits for the sweep;
 *   - with the sweep ON, the start is recorded once (at startsAt) and the
 *     expiry ends the row (endReason expired, at endsAt, by nobody), each
 *     audited, and the row is kept as history;
 *   - the database refuses editing the dates, expiring before the end,
 *     recording a start before it comes, and deleting an assignment.
 *
 * sec.policy-drift-grouping — one notification for a mass drift:
 *   - a monitor with group 3 and four computers drifting from one policy
 *     raises one group alert (a count, the policy by id) and is the one mail;
 *     each computer keeps its own alert (raised, grouped under it, shown to
 *     whoever can see that computer);
 *   - a monitor without group (another business) raises per-computer alerts
 *     notified at once and no group: opt-in;
 *   - when too few still drift, the group clears and the remaining computer's
 *     alert is released and mailed on its own.
 *
 * sec.policy-authority — management signals:
 *   - a device whose Windows Update scan names the Configuration Manager
 *     client reads a setting stored as "none" as "unknown" (findings and
 *     effective view), and a pass under external_ignore is unknown, never
 *     compliant; a device with a stale scan or none keeps "none".
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-policy-lifecycle.mjs
 *
 * Ports 4421 (the API) and 4422 (the SMTP sink); 4423–4429 are reserved for
 * this release. MONITOR_SWEEP (every 2 s, inventory cadence 1 s) and
 * SCORE_SWEEP (every 4 s) are on; the suite refuses a database with global
 * monitors or a global notification policy.
 *
 * INTEGRATION, not Windows: findings and scans are written to the database
 * the way the services write them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.POLICY_LIFECYCLE_API_PORT ?? 4421);
const SINK_PORT = Number(process.env.POLICY_LIFECYCLE_SMTP_PORT ?? 4422);
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'charter-e2e-password-123';
const MIN = 60_000, HOUR = 3_600_000, DAY = 24 * HOUR;
const POLICY_NAME = `Charter baseline ${sfx}`;
const UAC = 'win.uac.enabled', NLA = 'win.rdp.nla';
const started = Date.now();

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);
/** A UTC wall-clock time in the API's schedule shape. */
const utc = (t) => ({ local: new Date(t).toISOString().slice(0, 16), timeZone: 'UTC' });

const baseEnv = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off', SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', MONITOR_INVENTORY_SECONDS: '1',
  SCORE_SWEEP: 'on', SCORE_SWEEP_SECONDS: '4', SECURITY_POLICY_SWEEP_SECONDS: '1',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', AUTOMATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', MDM_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
const { server, mailTo, waitMail } = createSmtpSink();
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function startApi(extra) {
  await stopApi();
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: { ...baseEnv, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  const u = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = u.setCookie.match(/step_up=([^;]+)/);
  if (u.status !== 200 || !m) throw new Error(`step-up: ${u.status} ${J(u.body)}`);
  return { ...s, stepUp: m[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const refused = async (fn, re) => { try { await fn(); return 'accepted'; } catch (e) { return re.test(String(e.message)) ? true : `other: ${String(e.message).slice(0, 300)}`; } };
const waitFor = async (fn, ms = 60_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(400); } };
const created = { businesses: [], users: [], endpoints: [] };
const fpOf = (controlId, status) => K.fingerprintOf(controlId, status, { fixture: 'charter' });

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.monitorRule.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has global monitors, and the monitoring sweep would act on them');
  if (await prisma.monitorNotifyPolicy.count({ where: { scopeKey: 'global' } }).catch(() => 0)) throw new Error('refusing: this database has a global notification policy');
  if (await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } })) await prisma.smtpSettings.delete({ where: { id: 'singleton' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a Platform Admin, a Business User, Windows devices');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `CH Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `CH Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `ch-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'CH', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, { capabilities: ['computers:view', 'monitoring:alerts'] });
  const version = JSON.parse(readFileSync(baseEnv.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, customer = A) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pcs = [];
  for (let i = 1; i <= 4; i++) pcs.push(await mkEp(`CH-PC${i}-${sfx}`));
  const pcOk = await mkEp(`CH-OK-${sfx}`);
  const pcCm = await mkEp(`CH-CM-${sfx}`);
  const pcOld = await mkEp(`CH-OLD-${sfx}`);
  const bPcs = [];
  for (let i = 1; i <= 3; i++) bPcs.push(await mkEp(`CH-B${i}-${sfx}`, B));
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pcs[0].id, userId: userA.id } });
  const setFindings = async (ep, fails) => {
    const at = new Date(Date.now() - HOUR);
    await prisma.endpointSecurityFinding.createMany({
      data: K.CONTROLS.filter((c) => c.platform === 'windows').map((c) => {
        const failing = fails.includes(c.id);
        return {
          endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity,
          status: failing ? 'fail' : 'pass', evidence: `fixture ${c.id}`, basis: { fixture: failing ? 'fail' : 'pass' },
          fingerprint: fpOf(c.id, failing ? 'fail' : 'pass'), method: c.method, checkedAt: at, statusSince: at,
          authority: 'none', authorityCheckedAt: at,
        };
      }),
    });
  };
  for (const p of pcs) await setFindings(p, [UAC]);
  for (const p of [pcOk, pcCm, pcOld]) await setFindings(p, []);
  for (const p of bPcs) await setFindings(p, [UAC]);
  // Management signals: pcCm's fresh scan names the ConfigMgr client; pcOld's names it but is ten days old.
  await prisma.endpointInventory.create({ data: { endpointId: pcCm.id, patchPosture: { managers: ['configmgr', 'wsus'], scannedAt: new Date(Date.now() - HOUR).toISOString(), updates: [] } } });
  await prisma.endpointInventory.create({ data: { endpointId: pcOld.id, patchPosture: { managers: ['configmgr'], scannedAt: new Date(Date.now() - 10 * DAY).toISOString(), updates: [] } } });

  // ── Part 1: the schedule sweep OFF — reads decide from dates ─────────────
  await startApi({ SECURITY_POLICY_SWEEP: 'off' });
  const t0 = new Date(Date.now() - 1000);
  let s = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), userA: await login(userA.email) };

  section('sec.policy-schedule: a policy, and bounded dates');
  let r = await req('POST', '/security/policies', { s: s.ownerA, body: { name: POLICY_NAME, document: { schema: 1, settings: [{ control: UAC, value: 'required' }] }, reason: 'Every workstation keeps UAC on' } });
  const pol = r.data;
  check(r.status === 201 && pol?.id, 'owner A creates a policy requiring UAC', msg(r));
  const assign = (body) => req('POST', `/security/policies/${pol.id}/assignments`, { s: s.ownerA, body });
  const now = Date.now();
  const bad = [
    ['a start in the past', { scope: 'endpoint', customerId: A.id, endpointId: pcOk.id, startsAt: utc(now - 2 * HOUR) }],
    ['a start over a year ahead', { scope: 'endpoint', customerId: A.id, endpointId: pcOk.id, startsAt: utc(now + 400 * DAY) }],
    ['an end under an hour after the start', { scope: 'endpoint', customerId: A.id, endpointId: pcOk.id, startsAt: utc(now + DAY), endsAt: utc(now + DAY + 30 * MIN) }],
    ['an end over a year after the start', { scope: 'endpoint', customerId: A.id, endpointId: pcOk.id, endsAt: utc(now + 400 * DAY) }],
    ['an unknown time zone', { scope: 'endpoint', customerId: A.id, endpointId: pcOk.id, startsAt: { local: '2027-01-04T09:00', timeZone: 'Mars/Base' } }],
    ['a malformed date', { scope: 'endpoint', customerId: A.id, endpointId: pcOk.id, startsAt: '2027-01-04' }],
  ];
  for (const [what, body] of bad) { r = await assign(body); check(r.status === 400, `${what} is refused (400)`, msg(r)); }
  check(!(await prisma.securityPolicyAssignment.count({ where: { policyId: pol.id } })), 'nothing was written for any of them');

  section('A scheduled assignment judges nothing until it starts');
  const later = now + 2 * DAY;
  r = await assign({ scope: 'endpoint', customerId: A.id, endpointId: pcOk.id, startsAt: utc(later), endsAt: utc(later + 30 * DAY) });
  check(r.status === 201 || r.status === 200, 'pcOk assigned from two days ahead, for thirty days', msg(r));
  const sched = await prisma.securityPolicyAssignment.findFirst({ where: { policyId: pol.id, endpointId: pcOk.id } });
  check(sched?.startsAt && sched.startedAt === null && sched.endsAt && sched.endsAt - sched.startsAt === 30 * DAY, 'stored with its start and end, not yet started', J(sched));
  const aud = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_POLICY_ASSIGNED', createdAt: { gte: t0 }, resourceId: pol.id } });
  check(aud?.metadata?.startsAt === sched?.startsAt.toISOString() && aud?.metadata?.endsAt === sched?.endsAt.toISOString() && !J(aud.metadata).includes(POLICY_NAME) && !('reason' in aud.metadata),
    'audited (SECURITY_POLICY_ASSIGNED) with the dates; never a reason or a name', J(aud?.metadata));
  r = await req('GET', `/security/policies/devices/${pcOk.id}/effective`, { s: s.ownerA });
  check(r.status === 200 && r.data.policies.length === 0 && r.data.upcoming?.length === 1 && r.data.upcoming[0].startsAt === sched.startsAt.toISOString(),
    'pcOk\'s effective view: no policy in force, one upcoming', msg(r));
  r = await req('GET', `/security/policies/${pol.id}`, { s: s.ownerA });
  const row = r.data?.assignments?.find((a) => a.id === sched.id);
  check(row?.phase === 'scheduled' && row.startsAt && row.endsAt && row.startedAt === null, 'listed as Scheduled with its dates', J(row));
  r = await req('GET', '/security/policies', { s: s.ownerA });
  const listed = r.data?.policies?.find((p) => p.id === pol.id);
  check(listed?.assignments === 0 && listed?.scheduled === 1, 'the list counts it as scheduled, not as an assignment', J(listed));

  section('An assignment whose end has passed counts for nothing before the sweep ends it');
  const expId = randomBytes(12).toString('hex');
  await prisma.securityPolicyAssignment.create({ data: {
    id: expId, policyId: pol.id, tenantId: tenant.id, customerId: A.id, scopeKind: 'endpoint', endpointId: pcCm.id, exclude: false, createdById: ownerA.id,
    createdAt: new Date(now - 3 * HOUR), startsAt: new Date(now - 2 * HOUR), endsAt: new Date(now - HOUR),
  } });
  r = await req('GET', `/security/policies/devices/${pcCm.id}/effective`, { s: s.ownerA });
  check(r.status === 200 && r.data.policies.length === 0 && r.data.settings.length === 0, 'pcCm\'s effective view: nothing in force (sweep off)', msg(r));
  r = await req('GET', `/security/policies/${pol.id}`, { s: s.ownerA });
  const exp = r.data?.assignments?.find((a) => a.id === expId);
  check(exp?.phase === 'expired' && exp.endedAt === null && exp.canRemove === false, 'listed as Expired, not yet ended, not removable', J(exp));
  r = await req('POST', `/security/policies/assignments/${expId}/remove`, { s: s.ownerA });
  check(r.status === 409 && r.body?.code === 'ASSIGNMENT_ENDED', 'removing it is refused (409 ASSIGNMENT_ENDED)', msg(r));
  await sleep(2500);
  const still = await prisma.securityPolicyAssignment.findUnique({ where: { id: expId } });
  check(still?.endedAt === null && still.startedAt === null, 'with the sweep off, nothing records it', J(still));

  // ── Part 2: the schedule sweep ON ─────────────────────────────────────────
  await startApi({ SECURITY_POLICY_SWEEP: 'on' });
  s = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), userA: await login(userA.email) };

  section('The sweep records the start, then the expiry; the row is kept');
  const done = await waitFor(async () => { const x = await prisma.securityPolicyAssignment.findUnique({ where: { id: expId } }); return x?.endedAt ? x : null; }, 20_000);
  check(done?.startedAt?.getTime() === now - 2 * HOUR && done.endedAt.getTime() === now - HOUR && done.endReason === 'expired' && done.endedById === null,
    'started at its start, ended at its end, expired, by nobody', J(done));
  const life = await prisma.activityLog.findMany({ where: { resourceId: pol.id, action: { in: ['SECURITY_POLICY_ASSIGNMENT_STARTED', 'SECURITY_POLICY_ASSIGNMENT_EXPIRED'] } }, orderBy: { createdAt: 'asc' } });
  check(J(life.map((x) => x.action)) === J(['SECURITY_POLICY_ASSIGNMENT_STARTED', 'SECURITY_POLICY_ASSIGNMENT_EXPIRED']) && life.every((x) => x.actorId === null && x.metadata?.assignmentId === expId && !('reason' in x.metadata)),
    'each audited once, start first, with ids and the time only', J(life.map((x) => [x.action, x.metadata])));
  check(!!(await prisma.securityPolicyAssignment.findUnique({ where: { id: sched.id } }))?.startedAt === false, 'the two-days-ahead one is left alone');
  const soonId = randomBytes(12).toString('hex');
  await prisma.securityPolicyAssignment.create({ data: {
    id: soonId, policyId: pol.id, tenantId: tenant.id, customerId: A.id, scopeKind: 'endpoint', endpointId: pcOld.id, exclude: true, createdById: ownerA.id,
    createdAt: new Date(Date.now() - MIN), startsAt: new Date(Date.now() + 3000), endsAt: new Date(Date.now() + 2 * HOUR),
  } });
  const soon = await waitFor(async () => { const x = await prisma.securityPolicyAssignment.findUnique({ where: { id: soonId } }); return x?.startedAt ? x : null; }, 20_000);
  check(soon && soon.startedAt.getTime() === soon.startsAt.getTime() && soon.endedAt === null, 'a start three seconds ahead is recorded when it comes, at its start', J(soon));
  r = await req('GET', `/security/policies/${pol.id}`, { s: s.ownerA });
  check(r.data?.assignments?.find((a) => a.id === expId)?.endReason === 'expired', 'the expired assignment is still listed, as history', J(r.data?.assignments?.map((a) => [a.id, a.phase, a.endReason])));

  section('The database keeps the schedule honest');
  let x = await refused(() => prisma.securityPolicyAssignment.update({ where: { id: sched.id }, data: { endsAt: new Date(later + 60 * DAY) } }), /never edited/);
  check(x === true, 'an assignment\'s dates cannot be edited', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.update({ where: { id: sched.id }, data: { endedAt: sched.endsAt, endReason: 'expired' } }), /expires only once its end has come/);
  check(x === true, 'it cannot be expired before its end', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.update({ where: { id: sched.id }, data: { startedAt: new Date() } }), /whose start has come/);
  check(x === true, 'its start cannot be recorded before it comes', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.update({ where: { id: expId }, data: { endReason: 'removed', endedById: ownerA.id } }), /ended assignment does not change/);
  check(x === true, 'an expired assignment does not change', String(x));
  x = await refused(() => prisma.securityPolicyAssignment.delete({ where: { id: expId } }), /never deleted/);
  check(x === true, 'and is never deleted', String(x));
  x = await refused(() => prisma.$executeRawUnsafe(`INSERT INTO "SecurityPolicyAssignment" ("id","policyId","tenantId","customerId","scopeKind","endpointId","exclude","createdById","createdAt","startedAt","endsAt") VALUES ('${randomBytes(12).toString('hex')}','${pol.id}','${tenant.id}','${A.id}','endpoint','${pcOld.id}',false,'${ownerA.id}',now(),now(),now() + interval '10 minutes')`), /SecurityPolicyAssignment_ends_check|check constraint/i);
  check(x === true, '0131: an end under an hour is refused by the database too', String(x));

  section('sec.policy-authority: an MDM or ConfigMgr signal makes "none" read as not known');
  r = await req('GET', `/endpoints/${pcCm.id}/security-findings`, { s: s.ownerA });
  const fCm = r.data?.findings?.find((f) => f.controlId === NLA);
  check(r.status === 200 && fCm?.authority === 'unknown' && J(r.data.managementSignals?.signals) === J(['configmgr_client']) && /Configuration Manager/.test(r.data.managementSignals?.note ?? ''),
    'pcCm (fresh ConfigMgr scan): stored none reads as unknown, with the signal named', J([fCm?.authority, r.data?.managementSignals]));
  r = await req('GET', `/endpoints/${pcOld.id}/security-findings`, { s: s.ownerA });
  check(r.status === 200 && r.data.findings.find((f) => f.controlId === NLA)?.authority === 'none' && r.data.managementSignals?.known === false, 'pcOld (ten-day-old scan): none stays none, no signal', J(r.data?.managementSignals));
  r = await req('GET', `/endpoints/${pcOk.id}/security-findings`, { s: s.ownerA });
  check(r.status === 200 && r.data.findings.find((f) => f.controlId === NLA)?.authority === 'none' && r.data.managementSignals?.note === null, 'pcOk (no scan): none stays none');
  r = await req('POST', '/security/policies', { s: s.ownerA, body: { name: `Charter NLA ${sfx}`, document: { schema: 1, settings: [{ control: NLA, value: 'required', authority: 'external_ignore' }] }, reason: 'RDP needs NLA unless managed elsewhere' } });
  const nla = r.data;
  check(r.status === 201, 'a policy requiring NLA, left out where another authority manages it', msg(r));
  for (const ep of [pcCm, pcOld]) await req('POST', `/security/policies/${nla.id}/assignments`, { s: s.ownerA, body: { scope: 'endpoint', customerId: A.id, endpointId: ep.id } });
  r = await req('GET', `/security/policies/devices/${pcCm.id}/effective`, { s: s.ownerA });
  const sCm = r.data?.settings?.find((x) => x.controlId === NLA);
  check(sCm?.compliance === 'unknown' && sCm.authority === 'unknown' && r.data.managementSignals?.signals?.[0] === 'configmgr_client', 'pcCm: a pass under external_ignore is unknown, never compliant', J(sCm));
  r = await req('GET', `/security/policies/devices/${pcOld.id}/effective`, { s: s.ownerA });
  check(r.data?.settings?.find((x) => x.controlId === NLA)?.compliance === 'compliant', 'pcOld (stale scan, no signal): the pass is compliant, as in 0.128');

  // ── Part 3: drift grouping ────────────────────────────────────────────────
  section('sec.policy-drift-grouping: four computers drift together');
  r = await req('PUT', '/email/settings', { s: s.admin, body: { enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `alerts-${sfx}@example.test`, fromName: 'rem0te' } });
  check(r.status === 200, 'outbound mail goes to this test\'s loopback sink', msg(r));
  const noc = `noc-${sfx}@acme.example`;
  const recNoc = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: noc, verifiedAt: new Date(), addedById: ownerA.id } });
  r = await req('PUT', '/monitoring/notify-policy', { s: s.ownerA, body: { scope: 'business', businessId: A.id, levels: [{ afterMinutes: 0, minSeverity: 'INFO', destinations: [{ label: 'NOC', recipientId: recNoc.id }] }] } });
  check(r.status === 200, 'business A notifies its NOC address', msg(r));
  const ruleBody = { scope: 'business', businessId: A.id, key: 'drift-grouped', kind: 'SECURITY_POLICY_DRIFT', name: 'Policy drift (grouped)', severity: 'WARNING', params: { hours: 0, group: 3, groupMinutes: 60 } };
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: { ...ruleBody, params: { hours: 0, group: 1 } } });
  check(r.status === 400, 'a group of one is refused (400)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: ruleBody });
  const rule = r.data;
  check(r.status === 201 && rule.params?.hours === 0 && rule.params.conflicts === true && rule.params.group === 3 && rule.params.groupMinutes === 60 && Object.keys(rule.params).length === 4, 'owner A adds a drift monitor grouping from three computers', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerB, body: { ...ruleBody, businessId: B.id, key: 'drift-plain', name: 'Policy drift', params: { hours: 0 } } });
  check(r.status === 201 && J(Object.keys(r.data.params).sort()) === J(['conflicts', 'hours']), 'owner B adds one without grouping (0.133\'s object)', msg(r));
  r = await req('POST', '/security/policies', { s: s.ownerB, body: { name: `Charter B ${sfx}`, document: { schema: 1, settings: [{ control: UAC, value: 'required' }] }, reason: 'UAC on' } });
  const polB = r.data;
  await req('POST', `/security/policies/${polB.id}/assignments`, { s: s.ownerB, body: { scope: 'customer', customerId: B.id } });
  r = await assign({ scope: 'customer', customerId: A.id });
  check(r.status === 201 || r.status === 200, 'A\'s policy is assigned to the whole customer: pc1–pc4 fail UAC', msg(r));
  // The score sweep revisits a device only when its daily row is old; drop them so it records the drift now.
  await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: [...pcs, ...bPcs].map((p) => p.id) } } });

  const alertsOf = (where) => prisma.monitorAlert.findMany({ where, orderBy: { firstSeenAt: 'asc' } });
  const group = await waitFor(async () => (await alertsOf({ kind: 'SECURITY_POLICY_DRIFT_GROUP', customerId: A.id }))[0] ?? null, 60_000);
  const kids = await waitFor(async () => { const k = await alertsOf({ kind: 'SECURITY_POLICY_DRIFT', customerId: A.id, ruleKey: 'drift-grouped', parentId: group?.id ?? 'none' }); return k.length === 4 ? k : null; }, 20_000);
  check(group?.dedupKey === `drift-grouped:policy-group:${A.id}:${pol.id}` && group.endpointId === null && group.state === 'OPEN', 'one group alert per monitor, customer and policy, with no computer', J(group));
  check(/^4 computers not compliant with one security policy$/.test(group?.title ?? '') && group.detail?.policyId === pol.id && group.detail?.computers === 4 && !J(group.detail).includes(POLICY_NAME),
    'it carries a count and the policy by id, never its name', J([group?.title, group?.detail]));
  check(kids?.length === 4 && J(kids.map((k) => k.endpointId).sort()) === J(pcs.map((p) => p.id).sort()) && kids.every((k) => k.state === 'OPEN' && k.notifyFrom - k.firstSeenAt >= 59 * MIN),
    'each computer keeps its own open alert, grouped under it, waiting the group window', J(kids?.map((k) => [k.title, k.notifyFrom, k.firstSeenAt])));
  const grouped = await prisma.monitorAlertEvent.count({ where: { alertId: { in: (kids ?? []).map((k) => k.id) }, type: 'grouped' } });
  check(grouped === 4, 'each records that it was grouped (its own history)', String(grouped));
  const gm = await waitMail((m) => m.to.includes(noc) && m.subject.includes('4 computers not compliant'), 20_000);
  check(!!gm && /grouped/.test(gm.text) && !gm.text.includes(POLICY_NAME), 'the NOC gets one mail, for the group', gm?.text?.slice(0, 400));
  await sleep(4000);
  check(!pcs.some((p) => mailTo(noc).some((m) => m.subject.includes(p.name))), 'and none for any of the four computers');
  r = await req('GET', `/monitoring/alerts/${group.id}`, { s: s.ownerA });
  check(r.status === 200 && r.data.children?.length === 4 && r.data.questions?.find((q) => q.key === 'who')?.text.includes('4 devices'), 'its detail lists the four computers', msg(r));
  r = await req('GET', '/monitoring/alerts?kind=SECURITY_POLICY_DRIFT', { s: s.userA });
  check(r.status === 200 && r.data.alerts.length === 1 && r.data.alerts[0].computer?.id === pcs[0].id, 'a Business User who can see pc1 still sees pc1\'s own alert', msg(r));
  r = await req('GET', '/monitoring/alerts?kind=SECURITY_POLICY_DRIFT_GROUP', { s: s.userA });
  check(r.status === 200 && r.data.alerts.length === 0, 'but not the group, which names no computer they can see', msg(r));

  const bAlerts = await waitFor(async () => { const a = await alertsOf({ kind: 'SECURITY_POLICY_DRIFT', customerId: B.id }); return a.length === 3 ? a : null; }, 30_000);
  check(bAlerts?.every((a) => a.parentId === null && a.notifyFrom - a.firstSeenAt < 5000), 'opt-in: business B\'s monitor (no group) raises three alerts, each told at once, none grouped', J(bAlerts?.map((a) => [a.parentId, a.notifyFrom, a.firstSeenAt])));
  check(!(await prisma.monitorAlert.count({ where: { kind: 'SECURITY_POLICY_DRIFT_GROUP', customerId: B.id } })), 'and no group alert for B');

  section('Too few still drifting: the group clears and releases the rest');
  for (const p of pcs.slice(0, 3)) {
    await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: p.id, controlId: UAC } }, data: { status: 'pass', fingerprint: fpOf(UAC, 'pass'), checkedAt: new Date(), statusSince: new Date() } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: p.id } });
  }
  const cleared = await waitFor(async () => { const g = await prisma.monitorAlert.findUnique({ where: { id: group.id } }); return g?.state === 'RESOLVED' ? g : null; }, 60_000);
  check(/^Cleared: 1 computers still not compliant/.test(cleared?.resolveNote ?? ''), 'the group clears with one left', J(cleared?.resolveNote));
  const left = await prisma.monitorAlert.findFirst({ where: { endpointId: pcs[3].id, kind: 'SECURITY_POLICY_DRIFT' } });
  check(left?.state === 'OPEN' && left.notifyFrom - Date.now() < 5000, 'pc4\'s own alert is still open and released', J(left));
  const m4 = await waitMail((m) => m.to.includes(noc) && m.subject.includes(pcs[3].name), 20_000);
  check(!!m4, 'and pc4 is now told about on its own', m4?.subject);
  const resolved3 = await prisma.monitorAlert.count({ where: { endpointId: { in: pcs.slice(0, 3).map((p) => p.id) }, kind: 'SECURITY_POLICY_DRIFT', state: 'RESOLVED' } });
  check(resolved3 === 3, 'the three that are compliant again resolved on their own records', String(resolved3));
  console.log(`\n  suite time ${Math.round((Date.now() - started) / 1000)} s`);
}

async function cleanup() {
  await stopApi();
  server.close();
  try {
    const ids = created.businesses;
    const eps = created.endpoints;
    const alerts = (await prisma.monitorAlert.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((a) => a.id);
    await prisma.monitorAlertEvent.deleteMany({ where: { alertId: { in: alerts } } });
    await prisma.monitorAlert.updateMany({ where: { id: { in: alerts } }, data: { parentId: null } });
    await prisma.monitorAlert.deleteMany({ where: { id: { in: alerts } } });
    await prisma.monitorNotifyPolicy.deleteMany({ where: { scopeKey: { in: ids.map((i) => `b:${i}`) } } }).catch(() => undefined);
    await prisma.monitorRule.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.securityPolicyDrift.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.emailRecipient.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.smtpSettings.deleteMany({});
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } }).catch((e) => console.error('endpoints:', e.message.slice(0, 300)));
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('businesses:', e.message.slice(0, 300)));
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', e.message.slice(0, 300)));
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    const logs = api?.log ?? '';
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); console.log(`\n── API output (last 6000 characters)\n${logs.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
