#!/usr/bin/env node
/**
 * End-to-end proof of Linux maintenance schedules (0.260, §262,
 * pm.linux-schedule-policy, pm.linux-schedule-assignment,
 * pm.linux-schedule-effective, pm.linux-schedule-sweep), over the real
 * routes, the real database and the real patch policy sweep:
 *
 *   - policy CRUD: a schedule outside the contract is refused; only the
 *     Linux approvers may write; a stale revision is refused; every write is
 *     audited with before and after; delete takes its assignments with it;
 *   - the customer's time zone: validated, audited;
 *   - assignment inheritance and override: customer, site, tag, group,
 *     (0.306) Proxmox VE cluster, node and container, and device, an exclusion overridden by the device's own assignment, group
 *     priorities, a Windows device refused, another customer's device refused;
 *   - a device's effective policy and next runs, in its zone (the policy's,
 *     then the site's, then the customer's), and "nothing scheduled" said
 *     plainly when no zone is set;
 *   - the calendar, with a blackout cutting a window;
 *   - the sweep (PATCH_POLICY_SWEEP_SECONDS=2): a window open now plans a run
 *     with its random start inside the window and, with no approved,
 *     previewed update (the dispatchers are registered at batch 11's
 *     integration), records that nothing was sent; an offline
 *     device waits; a run left waiting from a closed window is recorded
 *     missed and never dispatched; the database refuses a caught-up install;
 *   - cross-customer refusal on every route.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-linux-maintenance.mjs
 *
 * Self-starting: its own API from dist/ on LINUX_MAINT_API_PORT (5071; 5061 is a port fetch refuses).
 * INTEGRATION, not Linux: no Linux machine and no package manager ran here.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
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
const PORT = Number(process.env.LINUX_MAINT_API_PORT ?? 5071);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'linux-maint-e2e-password-123456';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const hex = (n) => randomBytes(n).toString('hex');
const sha = (b) => createHash('sha256').update(b).digest('hex');

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
  // The patch policy sweep is what runs Linux maintenance windows (no timer of their own).
  PATCH_POLICY_SWEEP: 'on', PATCH_POLICY_SWEEP_SECONDS: '2', METRIC_SWEEP: 'off',
  // 0.301 (pm.linux-ring-suspension-sweep): the Linux notices sweep, so the ring_halted notice is seen opening once.
  LINUX_NOTICE_SWEEP_MS: '2000',
  CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', STALE_SWEEP: 'off',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  let last = '';
  for (let i = 0; i < 600; i++) {
    if (api.exitCode !== null) break;
    try { const r = await fetch(`${API}/health`, { signal: globalThis.AbortSignal.timeout(5000) }); if (r.status < 500) return; last = `HTTP ${r.status}`; } catch (e) { last = String(e?.cause?.code ?? e?.name ?? 'error'); }
    await sleep(300);
  }
  throw new Error(`api did not come up (last: ${last}, exit ${api.exitCode}):\n${api.log.slice(-3000)}`);
}
const pace = () => new Promise((res) => setTimeout(res, 60));
async function req(method, p, { s, body } = {}) {
  await pace();
  const h = { 'x-forwarded-for': s?.ip ?? ip() };
  if (body !== undefined) h['content-type'] = 'application/json';
  if (s?.cookie) h.cookie = s.cookie;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code;
// Only the status and code of a response are logged: its text came from an HTTP request.
const msg = (r) => `HTTP ${r.status} ${String(code(r) ?? '').replace(/[^A-Za-z_]/g, '')}`;

const SCHEMA = 'rem0te-linux-maintenance/1';
const sched = (over = {}) => ({
  schema: SCHEMA, timezone: null, scan: null, download: null, install: null, reboot: null,
  excludedWeekdays: [], deadlineDays: null, retry: { maxAttempts: 2, backoffMinutes: 15 }, jitterMinutes: 0,
  maxConcurrent: null, maxConcurrentPerSite: null, bandwidthKBps: null, ...over,
});
const hhmm = (d) => `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;

const created = { businesses: [], users: [], deployments: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const startedAt = new Date();

  section('Fixtures (synthetic): Acme and Birch, an Acme owner, a viewer, Linux and Windows devices, a site, a group, a tag');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Acme Maint ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Birch Maint ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `lmaint-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: tag, lastName: 'Maint', status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen'), vic = await mkUser('vic'), bea = await mkUser('bea');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `London ${sfx}`, timezone: 'Europe/London' } });
  const group = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `Databases ${sfx}` } });
  const group2 = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `Web ${sfx}` } });
  const mkEp = async (biz, hostname, over = {}) => prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: biz.id, name: hostname, hostname, platform: 'Linux', status: 'ACTIVE', isOnline: true, isManaged: true,
    accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'SERVER', ...over,
  } });
  const l1 = await mkEp(acme, `acme-db1-${sfx}`, { siteId: site.id });
  const l2 = await mkEp(acme, `acme-web1-${sfx}`);
  const l3 = await mkEp(acme, `acme-db2-${sfx}`, { isOnline: false });
  const w1 = await mkEp(acme, `ACME-WIN-${sfx}`, { platform: 'Windows' });
  const b1 = await mkEp(birch, `birch-srv-${sfx}`);
  await prisma.endpointGroupMember.create({ data: { endpointGroupId: group.id, endpointId: l1.id } });
  await prisma.endpointTag.create({ data: { endpointId: l1.id, tag: 'db' } });
  await prisma.endpointTag.create({ data: { endpointId: l3.id, tag: 'db' } });
  await prisma.linuxUpdateInventory.create({ data: {
    endpointId: l1.id, tenantId: tenant.id, customerId: acme.id, source: 'worker_signed', scannedAt: new Date(), statementSha256: 'a'.repeat(64),
    resultKey: Buffer.alloc(32, 3).toString('base64'), keyIdentity: sha('x'), pmKind: 'zypper', rebootRequired: true, scanOk: true,
  } });

  startApi();
  await waitUp();
  const S = { owen: await login(owen.email), vic: await login(vic.email), bea: await login(bea.email) };
  let r;

  section('Templates and an empty customer: nothing is a default');
  r = await req('GET', '/linux-maintenance/templates', { s: S.vic });
  const tpl = r.data?.[0];
  check(r.status === 200 && tpl?.id === 'weekend-nights-new-york' && tpl.schedule.timezone === 'America/New_York' && tpl.schedule.install.start === '22:00' && tpl.schedule.excludedWeekdays.join() === 'mon',
    'the owner\'s template is offered (Saturday 22:00–Sunday 02:00, New York, no Mondays)', msg(r));
  r = await req('GET', `/linux-maintenance/policies?businessId=${acme.id}`, { s: S.owen });
  check(r.status === 200 && r.data.policies.length === 0 && r.data.assignments.length === 0 && r.data.timezone === null && r.data.mayEdit === true, 'no policy and no assignment until someone makes one', msg(r));
  check(r.data.targets.devices.length === 3 && r.data.targets.devices.every((d) => d.id !== w1.id) && r.data.targets.tags.join() === 'db', 'assignable devices are the Linux ones; tags come from them', JSON.stringify(r.data.targets.devices.map((d) => d.name)));
  check(Object.values(r.data.dispatchable).every((v) => v === true), 'every phase is dispatched (batch 11 integration): scan, download and install by 0.259\'s actions, the reboot by 0.261\'s');
  r = await req('GET', `/endpoints/${l1.id}/linux-maintenance`, { s: S.owen });
  check(r.status === 200 && r.data.linux === true && r.data.policy === null && r.data.phases.every((p) => p.next === null) && /nothing is scheduled/.test(r.data.why), 'a device with no policy: nothing scheduled, said plainly', msg(r));

  section('Policy CRUD: validated, approvers only, revisions, audited');
  r = await req('POST', '/linux-maintenance/policies', { s: S.owen, body: { businessId: acme.id, name: 'Bad', schedule: sched({ install: { kind: 'hourly', start: '01:00', end: '02:00' } }) } });
  check(r.status === 400 && code(r) === 'BAD_SCHEDULE', 'a window kind outside the contract: refused', msg(r));
  r = await req('POST', '/linux-maintenance/policies', { s: S.owen, body: { businessId: acme.id, name: 'Bad', schedule: sched({ timezone: 'Mars/Olympus' }) } });
  check(r.status === 400, 'a time zone this server does not know: refused', msg(r));
  r = await req('POST', '/linux-maintenance/policies', { s: S.vic, body: { businessId: acme.id, name: 'Viewer', schedule: sched() } });
  check(r.status === 403, 'a viewer (computers:view) cannot create one', msg(r));
  r = await req('POST', '/linux-maintenance/policies', { s: S.bea, body: { businessId: acme.id, name: 'Other', schedule: sched() } });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot create one in Acme', msg(r));
  r = await req('POST', '/linux-maintenance/policies', { s: S.owen, body: { businessId: acme.id, name: 'Weekend nights', schedule: tpl.schedule } });
  const p1 = r.data?.id;
  check(r.status === 201 || r.status === 200, 'the owner creates a policy from the template', msg(r));
  const now = new Date();
  const openNow = { kind: 'daily', start: hhmm(new Date(now.getTime() - 10 * 60_000)), end: hhmm(new Date(now.getTime() + 50 * 60_000)) };
  r = await req('POST', '/linux-maintenance/policies', { s: S.owen, body: { businessId: acme.id, name: 'Open now', schedule: sched({ timezone: 'UTC', scan: openNow, install: openNow, reboot: openNow, jitterMinutes: 5, bandwidthKBps: 512 }) } });
  const p2 = r.data?.id;
  check(!!p2, 'and a policy whose windows are open now (UTC)', msg(r));
  r = await req('POST', '/linux-maintenance/policies', { s: S.owen, body: { businessId: acme.id, name: 'No zone', schedule: sched({ install: { kind: 'weekly', days: ['wed'], start: '01:00', end: '03:00' } }) } });
  const p3 = r.data?.id;
  r = await req('POST', '/linux-maintenance/policies', { s: S.owen, body: { businessId: acme.id, name: 'Weekend nights', schedule: sched() } });
  check(r.status === 409 && code(r) === 'NAME_TAKEN', 'a second policy of the same name: refused', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'LINUX_MAINTENANCE_POLICY_CREATED', resourceId: p1, createdAt: { gte: startedAt } } })), 'creating is audited (LINUX_MAINTENANCE_POLICY_CREATED)');
  r = await req('PUT', `/linux-maintenance/policies/${p1}`, { s: S.owen, body: { name: 'Weekend nights', schedule: { ...tpl.schedule, jitterMinutes: 45 }, revision: 7 } });
  check(r.status === 409 && code(r) === 'POLICY_CHANGED', 'a stale revision: refused', msg(r));
  r = await req('PUT', `/linux-maintenance/policies/${p1}`, { s: S.owen, body: { name: 'Weekend nights', schedule: { ...tpl.schedule, jitterMinutes: 45 }, revision: 1 } });
  check(r.status === 200 && r.data.revision === 2, 'the current revision: saved as revision 2', msg(r));
  const chg = await prisma.activityLog.findFirst({ where: { action: 'LINUX_MAINTENANCE_POLICY_CHANGED', resourceId: p1 } });
  check(chg?.metadata?.before?.jitterMinutes === 30 && chg?.metadata?.after?.jitterMinutes === 45, 'changing is audited with before and after');
  r = await req('PUT', `/linux-maintenance/policies/${p1}`, { s: S.bea, body: { name: 'x', schedule: tpl.schedule, revision: 2 } });
  check(r.status === 404, 'another customer\'s owner: 404 on Acme\'s policy', msg(r));

  section('Time zones: the policy\'s, then the site\'s, then the customer\'s; none is said plainly');
  r = await req('POST', '/linux-maintenance/assignments', { s: S.owen, body: { businessId: acme.id, targetKind: 'customer', targetId: acme.id, mode: 'assign', policyId: p3, priority: null } });
  const aCust = r.data?.id;
  check(r.status === 200, 'Acme as a whole uses "No zone"', msg(r));
  r = await req('GET', `/endpoints/${l2.id}/linux-maintenance`, { s: S.owen });
  check(r.data.policy?.id === p3 && r.data.zone === null && /No time zone/.test(r.data.zoneWhy) && r.data.phases.find((p) => p.phase === 'install').next === null && /No time zone/.test(r.data.phases.find((p) => p.phase === 'install').none),
    'a policy with no zone, a device with no site and a customer with none: nothing scheduled, and why', JSON.stringify({ zone: r.data.zone, why: r.data.zoneWhy }));
  r = await req('GET', `/endpoints/${l1.id}/linux-maintenance`, { s: S.owen });
  check(r.data.zone?.tz === 'Europe/London' && r.data.zone.source === 'site' && /Europe\/London/.test(r.data.phases.find((p) => p.phase === 'install').next?.startLocal ?? ''), 'the device in the London site reads it in Europe/London', JSON.stringify(r.data.zone));
  r = await req('PUT', '/linux-maintenance/timezone', { s: S.owen, body: { businessId: acme.id, timezone: 'Not/AZone' } });
  check(r.status === 400 && code(r) === 'BAD_TIMEZONE', 'a customer zone this server does not know: refused', msg(r));
  r = await req('PUT', '/linux-maintenance/timezone', { s: S.bea, body: { businessId: acme.id, timezone: 'UTC' } });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot set Acme\'s zone', msg(r));
  r = await req('PUT', '/linux-maintenance/timezone', { s: S.owen, body: { businessId: acme.id, timezone: 'America/Chicago' } });
  check(r.status === 200 && (await prisma.customer.findUnique({ where: { id: acme.id } })).timezone === 'America/Chicago', 'the owner sets America/Chicago', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'LINUX_MAINTENANCE_TIMEZONE_CHANGED', resourceId: acme.id } })), 'audited (LINUX_MAINTENANCE_TIMEZONE_CHANGED)');
  r = await req('GET', `/endpoints/${l2.id}/linux-maintenance`, { s: S.owen });
  const inst = r.data.phases.find((p) => p.phase === 'install');
  check(r.data.zone?.tz === 'America/Chicago' && r.data.zone.source === 'customer' && /^Wed .* 01:00 America\/Chicago$/.test(inst.next?.startLocal ?? ''), 'now the device reads it in the customer\'s zone: next install Wednesday 01:00 Chicago', JSON.stringify(inst.next));
  check(r.data.phases.find((p) => p.phase === 'scan').next === null && /does not schedule/.test(r.data.phases.find((p) => p.phase === 'scan').none), 'an unscheduled phase says so');

  section('Assignments: inheritance, override, exclusion, priority');
  const assign = (s, b) => req('POST', '/linux-maintenance/assignments', { s, body: { businessId: acme.id, priority: null, policyId: null, ...b } });
  r = await assign(S.owen, { targetKind: 'site', targetId: site.id, mode: 'assign', policyId: p1 });
  check(r.status === 200, 'the London site uses "Weekend nights"', msg(r));
  r = await req('GET', `/endpoints/${l1.id}/linux-maintenance`, { s: S.owen });
  check(r.data.policy?.id === p1 && r.data.candidates.length === 2 && r.data.candidates[0].targetKind === 'site' && r.data.candidates[0].won && /more specific/.test(r.data.candidates[1].why),
    'the site\'s assignment overrides the customer\'s, and the page says why', JSON.stringify(r.data.candidates));
  check(r.data.zone?.tz === 'America/New_York' && r.data.zone.source === 'policy', 'the policy\'s own zone overrides the site\'s');
  check(r.data.phases.find((p) => p.phase === 'reboot').next?.onlyIfRequired === true && r.data.excludedWeekdays.join() === 'mon', 'reboots only when required; Mondays excluded');
  r = await assign(S.owen, { targetKind: 'group', targetId: group.id, mode: 'exclude', priority: 1 });
  check(r.status === 200, 'the Databases group is excluded (priority 1)', msg(r));
  r = await req('GET', `/endpoints/${l1.id}/linux-maintenance`, { s: S.owen });
  check(r.data.excluded === true && r.data.policy === null && r.data.phases.every((p) => p.next === null), 'a device in an excluded group: excluded, nothing scheduled', JSON.stringify(r.data.why));
  r = await assign(S.owen, { targetKind: 'group', targetId: group2.id, mode: 'assign', policyId: p1, priority: 1 });
  check(r.status === 409 && code(r) === 'PRIORITY_TAKEN', 'two group assignments with one priority: refused', msg(r));
  r = await assign(S.owen, { targetKind: 'endpoint', targetId: l1.id, mode: 'assign', policyId: p2 });
  check(r.status === 200, 'the device gets its own assignment', msg(r));
  r = await req('GET', `/endpoints/${l1.id}/linux-maintenance`, { s: S.owen });
  check(r.data.policy?.id === p2 && r.data.excluded === false && r.data.candidates[0].targetKind === 'endpoint', 'the device\'s own assignment overrides its group\'s exclusion', JSON.stringify(r.data.candidates.map((c) => c.targetKind)));
  check(/not supported by this package manager/.test(r.data.bandwidth.words), 'the bandwidth limit on a Zypper device: "not supported by this package manager"', r.data.bandwidth.words);
  r = await assign(S.owen, { targetKind: 'tag', targetId: 'db', mode: 'assign', policyId: p1, priority: 1 });
  check(r.status === 200, 'the tag "db" uses "Weekend nights"', msg(r));
  r = await req('GET', `/endpoints/${l3.id}/linux-maintenance`, { s: S.owen });
  check(r.data.policy?.id === p1 && r.data.candidates[0].targetKind === 'tag', 'a tagged device follows its tag over its customer', JSON.stringify(r.data.candidates.map((c) => c.targetKind)));
  r = await assign(S.owen, { targetKind: 'endpoint', targetId: w1.id, mode: 'assign', policyId: p1 });
  check(r.status === 400 && code(r) === 'NOT_LINUX', 'a Windows device: refused', msg(r));
  r = await assign(S.owen, { targetKind: 'endpoint', targetId: b1.id, mode: 'assign', policyId: p1 });
  check(r.status === 404, 'another customer\'s device: not found', msg(r));
  r = await assign(S.owen, { targetKind: 'endpoint', targetId: l2.id, mode: 'assign', policyId: null });
  check(r.status === 400, 'an assignment with no policy: refused', msg(r));
  r = await assign(S.owen, { targetKind: 'cluster', targetId: 'c1', mode: 'assign', policyId: p1 });
  check(r.status === 404, 'a cluster this customer does not have: not found', msg(r));
  r = await assign(S.owen, { targetKind: 'rack', targetId: 'c1', mode: 'assign', policyId: p1 });
  check(r.status === 400, 'a target kind that does not exist: refused', msg(r));
  r = await assign(S.vic, { targetKind: 'endpoint', targetId: l2.id, mode: 'exclude' });
  check(r.status === 403, 'a viewer cannot assign', msg(r));
  r = await req('POST', '/linux-maintenance/assignments', { s: S.bea, body: { businessId: birch.id, targetKind: 'endpoint', targetId: l2.id, mode: 'exclude', policyId: null, priority: null } });
  check(r.status === 404, 'Birch\'s owner naming an Acme device in Birch: not found', msg(r));
  check((await prisma.activityLog.count({ where: { action: 'LINUX_MAINTENANCE_ASSIGNED', customerId: acme.id } })) >= 5, 'every assignment is audited (LINUX_MAINTENANCE_ASSIGNED)');

  // 0.306 (pm.linux-schedule-proxmox-targets): cluster, node and container assignments (ranks 5 to 7).
  section('Proxmox VE: a cluster, a node and a container, between group and device (0.306)');
  {
    const at = new Date();
    const kl = await prisma.pveCluster.create({ data: { tenantId: tenant.id, customerId: acme.id, key: `lab-${sfx}`, name: `lab-${sfx}`, standalone: false, discovery: {}, discoveredAt: at, sourceEndpointId: l1.id } });
    const kb = await prisma.pveCluster.create({ data: { tenantId: tenant.id, customerId: birch.id, key: `birch-${sfx}`, name: `birch-${sfx}`, standalone: true, discovery: {}, discoveredAt: at, sourceEndpointId: b1.id } });
    const n1 = await prisma.pveNode.create({ data: { tenantId: tenant.id, customerId: acme.id, clusterId: kl.id, name: 'pve1' } });
    const n2 = await prisma.pveNode.create({ data: { tenantId: tenant.id, customerId: acme.id, clusterId: kl.id, name: 'pve2' } });
    // l2 is container 201 on pve1, linked to it and running its own worker (Method A); a VM on pve2 runs none.
    await prisma.endpoint.update({ where: { id: l2.id }, data: { linuxWorkerSha256: 'a'.repeat(64) } });
    const ct = await prisma.pveGuest.create({ data: { tenantId: tenant.id, customerId: acme.id, clusterId: kl.id, kind: 'lxc', vmid: 201, node: 'pve1', name: 'web1', status: 'running', lastSeenAt: at, linkedEndpointId: l2.id } });
    const vm = await prisma.pveGuest.create({ data: { tenantId: tenant.id, customerId: acme.id, clusterId: kl.id, kind: 'qemu', vmid: 301, node: 'pve2', name: 'db1', status: 'running', lastSeenAt: at } });
    r = await req('GET', `/linux-maintenance/policies?businessId=${acme.id}`, { s: S.owen });
    const t = r.data?.targets ?? {};
    check(r.status === 200 && t.clusters?.length === 1 && t.nodes?.length === 2 && t.containers?.length === 1 && t.containers[0].id === ct.id && /CT 201 web1/.test(t.containers[0].name),
      'the policies page offers the customer\'s cluster, its nodes and its container (never the VM as a container)', JSON.stringify(t.clusters ?? null) + JSON.stringify(t.containers ?? null));
    const ofL2 = async () => (await req('GET', `/endpoints/${l2.id}/linux-maintenance`, { s: S.owen })).data;
    const before = (await ofL2()).policy?.id;
    r = await assign(S.owen, { targetKind: 'cluster', targetId: kl.id, mode: 'assign', policyId: p1 });
    let d = await ofL2();
    check(r.status === 200 && d.policy?.id === p1 && d.candidates[0].targetKind === 'cluster' && d.candidates[0].target === kl.name && d.policy?.id !== before,
      'the cluster\'s assignment governs its container\'s own device, over its customer\'s', JSON.stringify(d.candidates));
    r = await assign(S.owen, { targetKind: 'node', targetId: n1.id, mode: 'assign', policyId: p2 });
    d = await ofL2();
    check(r.status === 200 && d.policy?.id === p2 && d.candidates[0].targetKind === 'node' && /A node assignment is more specific than a cluster one/.test(d.candidates[1].why), 'its node\'s overrides its cluster\'s, and says why', JSON.stringify(d.candidates));
    r = await assign(S.owen, { targetKind: 'node', targetId: n2.id, mode: 'exclude' });
    check(r.status === 200 && (await ofL2()).policy?.id === p2, 'another node\'s exclusion does not touch it');
    r = await assign(S.owen, { targetKind: 'container', targetId: ct.id, mode: 'exclude' });
    d = await ofL2();
    check(r.status === 200 && d.excluded === true && d.candidates[0].targetKind === 'container', 'the container excluded on its own: nothing scheduled, over its node', JSON.stringify(d.candidates));
    r = await assign(S.owen, { targetKind: 'container', targetId: vm.id, mode: 'assign', policyId: p1 });
    check(r.status === 400 && code(r) === 'NOT_A_CONTAINER', 'a VM named as a container: refused', msg(r));
    r = await assign(S.owen, { targetKind: 'cluster', targetId: kb.id, mode: 'assign', policyId: p1 });
    check(r.status === 404, 'another customer\'s cluster: not found', msg(r));
    r = await assign(S.owen, { targetKind: 'node', targetId: n1.id, mode: 'assign', policyId: p1, priority: 2 });
    check(r.status === 400, 'a node assignment carries no priority', msg(r));
    r = await assign(S.vic, { targetKind: 'cluster', targetId: kl.id, mode: 'exclude' });
    check(r.status === 403, 'a viewer cannot assign a cluster', msg(r));
    const audited = await prisma.activityLog.findMany({ where: { action: 'LINUX_MAINTENANCE_ASSIGNED', customerId: acme.id } });
    check(['cluster', 'node', 'container'].every((k) => audited.some((a) => a.metadata?.targetKind === k)), 'each is audited (LINUX_MAINTENANCE_ASSIGNED) with its kind');
    // The database holds the kinds: a cluster is accepted, anything else is not.
    let dbRefused = false;
    try { await prisma.linuxMaintenanceAssignment.create({ data: { customerId: acme.id, targetKind: 'rack', targetId: 'x', mode: 'exclude', createdById: owen.id } }); } catch { dbRefused = true; }
    check(dbRefused, 'the database refuses a kind outside its CHECK (migration 0260)');
    // The device keeps them; the sweep below uses its own assignment. Cleared so the rest reads as before.
    await prisma.linuxMaintenanceAssignment.deleteMany({ where: { customerId: acme.id, targetKind: { in: ['cluster', 'node', 'container'] } } });
    await prisma.endpoint.update({ where: { id: l2.id }, data: { linuxWorkerSha256: null } });
    check((await ofL2()).policy?.id === before, 'with them removed, the device follows its customer\'s again');
  }

  section('Reading: viewers read, other customers do not');
  r = await req('GET', `/linux-maintenance/policies?businessId=${acme.id}`, { s: S.vic });
  check(r.status === 200 && r.data.mayEdit === false && r.data.policies.length === 3, 'a viewer reads the policies, may not edit', msg(r));
  r = await req('GET', `/linux-maintenance/policies?businessId=${acme.id}`, { s: S.bea });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot list Acme\'s policies', msg(r));
  r = await req('GET', `/endpoints/${l1.id}/linux-maintenance`, { s: S.bea });
  check(r.status === 404 || r.status === 403, 'another customer\'s owner cannot read an Acme device\'s schedule', msg(r));
  r = await req('GET', `/endpoints/${w1.id}/linux-maintenance`, { s: S.owen });
  check(r.status === 200 && r.data.linux === false, 'a Windows device: not Linux, nothing drawn');
  r = await req('GET', `/linux-maintenance/calendar?businessId=${acme.id}`, { s: S.bea });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot read Acme\'s calendar', msg(r));

  section('The calendar, with a blackout cutting a window');
  const bo = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `Freeze ${sfx}`, startsAt: new Date(now.getTime() + 20 * 60_000), endsAt: new Date(now.getTime() + 30 * 60_000), createdById: owen.id } });
  r = await req('GET', `/linux-maintenance/calendar?businessId=${acme.id}&days=7`, { s: S.owen });
  const ents = r.data?.entries ?? [];
  check(r.status === 200 && ents.some((e) => e.policyId === p1 && e.phase === 'install') && ents.some((e) => e.policyId === p2 && e.phase === 'reboot'), 'upcoming installs and reboots per policy', msg(r));
  const cut = ents.find((e) => e.policyId === p2 && e.phase === 'install');
  check(cut && cut.segments.length === 2 && cut.heldBy.some((h) => h.includes(`Freeze ${sfx}`)), 'the blackout cuts today\'s install window in two', JSON.stringify(cut));
  const scanE = ents.find((e) => e.policyId === p2 && e.phase === 'scan');
  check(scanE && scanE.segments.length === 1, 'a blackout never cuts a scan');
  const rb = ents.find((e) => e.policyId === p2 && e.phase === 'reboot');
  check(rb?.rebootRequired === 1, 'a reboot entry counts the devices that reported a restart is required', JSON.stringify(rb));
  check(r.data.unscheduled.excluded === 0 && r.data.devices === 3, 'the calendar counts the customer\'s Linux devices', JSON.stringify(r.data.unscheduled));
  await prisma.patchBlackout.update({ where: { id: bo.id }, data: { endedAt: new Date(), endedById: owen.id } });

  section('The sweep: plans inside the window, sends nothing it does not have, never runs a missed window late');
  // l2 (online) and l3 (offline) onto the open-now policy; a stale waiting run for l3 from a closed window.
  await assign(S.owen, { targetKind: 'endpoint', targetId: l2.id, mode: 'assign', policyId: p2 });
  await prisma.linuxMaintenanceAssignment.deleteMany({ where: { customerId: acme.id, targetKind: 'tag' } });
  await assign(S.owen, { targetKind: 'endpoint', targetId: l3.id, mode: 'assign', policyId: p2 });
  const pastStart = new Date(now.getTime() - 26 * 3_600_000), pastEnd = new Date(now.getTime() - 25 * 3_600_000);
  // Insert both atomically. A sweep reading only the latest predecessor
  // must not leave the older install waiting forever.
  const staleKeys = [pastStart, new Date(pastStart.getTime() - 86_400_000)].map((t) => t.toISOString());
  await prisma.linuxMaintenanceRun.createMany({ data: staleKeys.map((windowKey) => ({
    tenantId: tenant.id, customerId: acme.id, endpointId: l3.id, policyId: p2, phase: 'install', windowKey,
    windowStart: new Date(windowKey), windowEnd: new Date(Date.parse(windowKey) + 3_600_000), plannedAt: new Date(windowKey), status: 'waiting',
  })) });
  let runs = [];
  for (let i = 0; i < 40; i++) {
    runs = await prisma.linuxMaintenanceRun.findMany({ where: { customerId: acme.id } });
    const l2i = runs.find((x) => x.endpointId === l2.id && x.policyId === p2 && x.phase === 'install');
    const retired = staleKeys.every((key) => runs.some((x) => x.endpointId === l3.id && x.windowKey === key && x.status === 'missed'));
    const l3c = runs.find((x) => x.endpointId === l3.id && x.phase === 'install' && x.policyId === p2 && !staleKeys.includes(x.windowKey));
    // 0.314.1: not while the sweep holds the run mid-claim (dispatched/dispatching), which a read can catch.
    if (l2i && l2i.status !== 'waiting' && l2i.code !== 'dispatching' && retired && l3c && (l3c.plannedAt > new Date() || /offline/.test(l3c.message ?? ''))) break;
    await sleep(500);
  }
  const l2i = runs.find((x) => x.endpointId === l2.id && x.policyId === p2 && x.phase === 'install');
  check(!!l2i && l2i.plannedAt >= l2i.windowStart && l2i.plannedAt < l2i.windowEnd, 'the sweep planned the install with its random start inside the window', JSON.stringify(l2i && { p: l2i.plannedAt, s: l2i.windowStart, e: l2i.windowEnd }));
  // Integration (batch 11): the install phase's dispatcher runs as the policy's last editor; a device with no
  // signed scan has nothing approved and previewed, so nothing is sent and the run says so (never a guess).
  check(l2i?.status === 'succeeded' && l2i.code === 'nothing_eligible' && /^Nothing was sent: /.test(l2i.message ?? '') && l2i.jobId === null && l2i.attempt === 1 || l2i?.status === 'waiting',
    'the install dispatcher ran: with no approved, previewed update nothing is sent and the run says why (or it waits for its random start)', JSON.stringify(l2i && { st: l2i.status, c: l2i.code, m: l2i.message, a: l2i.attempt }));
  const l2s = runs.find((x) => x.endpointId === l2.id && x.phase === 'scan');
  check(!!l2s, 'the scan is planned in its own window');
  check(!runs.some((x) => x.endpointId === l2.id && x.phase === 'reboot'), 'no reboot is planned for a device whose restart state is not known');
  const old = runs.find((x) => x.endpointId === l3.id && x.windowKey === pastStart.toISOString());
  check(old?.status === 'missed' && old.attempt === 0 && old.jobId === null && /never run late/.test(old.message ?? ''), 'a run left waiting from a closed window: missed, never dispatched', JSON.stringify(old && { st: old.status, a: old.attempt, m: old.message }));
  const older = runs.find((x) => x.endpointId === l3.id && x.windowKey === staleKeys[1]);
  check(older?.status === 'missed' && older.code === 'window_missed' && older.attempt === 0 && older.jobId === null && !older.catchUp,
    'an intervening window cannot hide an older expired install or dispatch it late');
  const l3now = runs.find((x) => x.endpointId === l3.id && x.phase === 'install' && x.policyId === p2 && !staleKeys.includes(x.windowKey));
  if (l3now && l3now.plannedAt <= new Date()) check(l3now.status === 'waiting' && /offline/.test(l3now.message ?? ''), 'an offline device in its window: waits, offline said', JSON.stringify({ st: l3now.status, m: l3now.message }));
  else check(!!l3now && l3now.status === 'waiting', 'an offline device in its window: planned, waiting', JSON.stringify(l3now));
  check(runs.every((x) => x.catchUp === false), 'nothing was caught up');
  let refused = false;
  try { await prisma.linuxMaintenanceRun.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: l3.id, policyId: p2, phase: 'install', windowKey: 'x', windowStart: pastStart, windowEnd: pastEnd, plannedAt: new Date(), status: 'dispatched', catchUp: true } }); } catch { refused = true; }
  check(refused, 'the database refuses a caught-up install (only a scan may run on return)');
  refused = false;
  try { await prisma.linuxMaintenanceRun.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: l3.id, policyId: p2, phase: 'install', windowKey: 'y', windowStart: pastStart, windowEnd: pastEnd, plannedAt: new Date(), status: 'waiting' } }); } catch { refused = true; }
  check(refused, 'the database refuses a planned start outside its window');
  r = await req('GET', `/endpoints/${l2.id}/linux-maintenance`, { s: S.owen });
  check(r.data.recent.some((x) => x.phase === 'install') && r.data.phases.find((p) => p.phase === 'install').next?.openNow === true && r.data.phases.find((p) => p.phase === 'install').dispatchable === true,
    'the device page shows the open window, its run and that the install phase is dispatched (integration)', msg(r));

  section('Removing: assignments and policies');
  r = await req('DELETE', `/linux-maintenance/assignments/${aCust}`, { s: S.bea });
  check(r.status === 404, 'another customer\'s owner cannot remove an Acme assignment', msg(r));
  r = await req('DELETE', `/linux-maintenance/assignments/${aCust}`, { s: S.owen });
  check(r.status === 200 && !!(await prisma.activityLog.findFirst({ where: { action: 'LINUX_MAINTENANCE_UNASSIGNED', resourceId: aCust } })), 'the owner removes the customer assignment, audited', msg(r));
  r = await req('POST', `/linux-maintenance/policies/${p2}/delete`, { s: S.owen, body: { revision: 9 } });
  check(r.status === 409, 'deleting with a stale revision: refused', msg(r));
  r = await req('POST', `/linux-maintenance/policies/${p2}/delete`, { s: S.owen, body: { revision: 1 } });
  const del = await prisma.activityLog.findFirst({ where: { action: 'LINUX_MAINTENANCE_POLICY_DELETED', resourceId: p2 } });
  check(r.status === 200 && (await prisma.linuxMaintenanceAssignment.count({ where: { policyId: p2 } })) === 0 && Array.isArray(del?.metadata?.assignmentsRemoved) && del.metadata.assignmentsRemoved.length === 3,
    'deleting takes its three assignments with it, each named in the audit row', msg(r));
  r = await req('GET', `/endpoints/${l1.id}/linux-maintenance`, { s: S.owen });
  check(r.data.excluded === true, 'the device falls back to its group\'s exclusion', JSON.stringify(r.data.candidates?.map((c) => c.targetKind)));

  section('A Linux deployment past its failure threshold is suspended by the sweep, unread (0.301, pm.linux-ring-suspension-sweep)');
  {
    const l4 = await mkEp(acme, `acme-ring-${sfx}`);
    const opened = new Date(Date.now() - 3_600_000);
    const dep = await prisma.patchDeployment.create({ data: {
      tenantId: tenant.id, customerId: acme.id, platform: 'linux', name: `Sweep ring ${sfx}`, status: 'ACTIVE', updates: [], rings: [{ endpointIds: [l4.id] }], soakHours: 0, failureThreshold: 0, createdById: owen.id,
      linux: { schema: 'rem0te-linux-rings/1', kinds: [{ kind: 'canary', name: null }], siteConcurrency: 1, redundancyGroups: [], requireHealthCheck: false, ringsOpenedAt: [opened.toISOString()] },
    } });
    created.deployments.push(dep.id);
    // An install with no verification in its result: a failure against a threshold of 0 (fixture, never run).
    await prisma.actionJob.create({ data: { id: randomBytes(16).toString('hex'), customerId: acme.id, endpointId: l4.id, actionId: 'linux.packages.install', actionVersion: 1, params: {}, reason: 'e2e', origin: 'technician', via: 'portal', requestedById: owen.id, status: 'SUCCEEDED', risk: 'high', approvalsRequired: 2, customerSignoff: false, notBefore: new Date(Date.now() - 3_600_000), notAfter: new Date(Date.now() + 3_600_000), plan: {}, digest: 'x', approvalUrl: 'x',
      targets: { create: [{ endpointId: l4.id, status: 'SUCCEEDED', outcome: 'succeeded', result: { jobId: 'x', outcome: 'succeeded' }, resultAt: new Date() }] } } });
    let row = null;
    for (let i = 0; i < 30; i++) { row = await prisma.patchDeployment.findUnique({ where: { id: dep.id } }); if (row?.status !== 'ACTIVE') break; await sleep(500); }
    check(row?.status === 'PAUSED' && /^Suspended automatically/.test(row.pausedReason ?? ''), 'nobody opened it: the patch policy sweep suspended it, with the reason', JSON.stringify({ status: row?.status, reason: row?.pausedReason }));
    let notices = [];
    for (let i = 0; i < 30; i++) { notices = await prisma.linuxPatchNotice.findMany({ where: { customerId: acme.id, kind: 'ring_halted', subjectKey: `linux_deployment:${dep.id}` } }); if (notices.length) break; await sleep(500); }
    check(notices.length === 1 && notices[0].resolvedAt === null, 'its ring_halted notice opens', JSON.stringify(notices));
    await sleep(5000);
    const audits = await prisma.activityLog.findMany({ where: { action: 'PATCH_DEPLOYMENT_UPDATED', resourceId: dep.id } });
    check(audits.length === 1 && audits[0].metadata?.automatic === true && audits[0].metadata?.status === 'PAUSED' && audits[0].actorId === null, 'more sweeps later: one automatic suspension, audited once', JSON.stringify(audits.map((a) => a.metadata)));
    check((await prisma.linuxPatchNotice.count({ where: { customerId: acme.id, kind: 'ring_halted', subjectKey: `linux_deployment:${dep.id}` } })) === 1
      && (await prisma.activityLog.count({ where: { action: 'LINUX_NOTICE_OPENED', customerId: acme.id, resourceId: notices[0]?.id } })) === 1, 'and one notice, opened once (audited once)');
    r = await req('GET', `/linux-updates/deployments/${dep.id}`, { s: S.owen });
    check(r.status === 200 && r.data?.status === 'PAUSED' && (await prisma.activityLog.count({ where: { action: 'PATCH_DEPLOYMENT_UPDATED', resourceId: dep.id } })) === 1, 'reading it afterwards changes nothing and audits nothing more', msg(r));
  }
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e).slice(0, 2000));
  console.error(e);
} finally {
  await stopApi();
  try {
    await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses }, actionId: 'linux.packages.install', reason: 'e2e' } }).catch(() => {});
    await prisma.patchDeployment.deleteMany({ where: { id: { in: created.deployments } } }).catch(() => {});
    await prisma.linuxPatchNotice.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
    for (const id of created.businesses) {
      await prisma.patchBlackout.deleteMany({ where: { customerId: id } });
      const eps = await prisma.endpoint.findMany({ where: { customerId: id }, select: { id: true } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((e) => e.id) } } });
      await prisma.membership.deleteMany({ where: { customerId: id } });
      await prisma.customer.delete({ where: { id } }).catch(() => {});
    }
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
  } catch (e) { console.error('cleanup:', String(e)); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
