#!/usr/bin/env node
/**
 * End-to-end proof of 0.172's automation and technician permissions (§162):
 *
 *   - effective permissions: for a matrix of people (Platform Admin, a
 *     Business Owner, Business Users with a device grant, with a legacy
 *     role, without access, technicians with a whole-customer grant and with
 *     split named grants), the view's answer on a device equals what the
 *     real routes do as that person (GET /endpoints/:id: 200 or 404), and
 *     its customer-level answer for monitoring:alerts equals GET
 *     /monitoring/alerts (200 or 403); a Business Owner reads only their own
 *     customer's people; a Business User and a technician are refused; it
 *     writes nothing;
 *   - template preview: the per-computer verdict is the one a real request
 *     then gets (the same code and words); a computer the reader cannot see
 *     is counted, never named; a group is expanded; a preview creates no
 *     ActionJob and no audit row;
 *   - install detection: off by default (migration 0153), a device's read
 *     says so and lists nothing; switching it on is a Platform Admin's and
 *     asks to confirm it is them (ai.installdetect); it is audited
 *     (INSTALL_DETECT_CHANGED); the observations come from the stored
 *     process snapshot and inventory only; switching off never asks; the row
 *     cannot be deleted.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-automation-permissions.mjs
 *
 * Port 4711 (the API; 4712–4719 are reserved for this suite). No approval
 * signer is configured, so "who may approve" reads "not configured"; the
 * signer's approver counts are proved by unit-template-preview.mjs.
 *
 * INTEGRATION, not Windows: the process snapshot and inventory are written
 * to the database the way the agent's reports are stored.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.AUTOMATION_PERMS_API_PORT ?? 4711);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'autoperms-e2e-password-123';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
  AUTOMATION_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off',
};
delete env.APPROVAL_SIGNER_URL;
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, business, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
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
  return s;
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const created = { businesses: [], users: [], endpoints: [], groups: [] };
let savedPolicy = null;
let savedInstallDetect = null;

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const roleReadOnly = await prisma.role.findFirst({ where: { type: 'READ_ONLY' } });

  section('Fixtures (synthetic): two customers, an owner each, Business Users, technicians, four computers and a device group');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AP Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AP Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `ap-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'AP', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userGrant = await mkUser('user-grant', A, roleUser, { capabilities: ['computers:view', 'computers:connect', 'monitoring:alerts'] });
  const userNone = await mkUser('user-none', A, roleUser, { capabilities: ['computers:view'] });
  const userLegacy = roleReadOnly ? await mkUser('user-legacy', A, roleReadOnly, { capabilities: [] }) : null;
  const techWhole = await mkUser('tech-whole', null, null);
  const techSplit = await mkUser('tech-split', null, null);
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, { customer = A, accessMode = 'ASSIGNED_USERS' } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode, lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pcWide = await mkEp(`AP-WIDE-${sfx}`, { accessMode: 'COMPANY_WIDE' });
  const pcGrant = await mkEp(`AP-GRANT-${sfx}`);
  const pcOther = await mkEp(`AP-OTHER-${sfx}`);
  const pcB = await mkEp(`AP-BETA-${sfx}`, { customer: B });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pcGrant.id, userId: userGrant.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techWhole.id, capabilities: ['computers:view', 'computers:connect'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['computers:view', 'monitoring:alerts'], endpointIds: [pcGrant.id] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['computers:connect'], endpointIds: [pcOther.id] } });
  const group = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: A.id, name: `AP group ${sfx}` } });
  created.groups.push(group.id);
  for (const e of [pcGrant, pcOther]) await prisma.endpointGroupMember.create({ data: { endpointGroupId: group.id, endpointId: e.id } });

  savedPolicy = await prisma.confirmPolicy.findMany();
  await confirmEverythingAsks(prisma);
  savedInstallDetect = await prisma.installDetectSetting.findUnique({ where: { id: 'global' } });

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email),
    userGrant: await login(userGrant.email), userNone: await login(userNone.email), userLegacy: userLegacy ? await login(userLegacy.email) : null,
    techWhole: await login(techWhole.email), techSplit: await login(techSplit.email),
  };
  const bizOf = (u) => ([techWhole.id, techSplit.id].includes(u.id) ? A.id : undefined);

  section('Effective permissions: the view\'s answers are the real routes\' answers');
  const auditBefore = await prisma.activityLog.count();
  const people = [['admin', admin], ['ownerA', ownerA], ['userGrant', userGrant], ['userNone', userNone], ...(userLegacy ? [['userLegacy', userLegacy]] : []), ['techWhole', techWhole], ['techSplit', techSplit]];
  for (const [tag, u] of people) {
    for (const ep of [pcWide, pcGrant, pcOther]) {
      const v = await req('GET', `/admin/effective-permissions?userId=${u.id}&businessId=${A.id}&endpointId=${ep.id}`, { s: s.admin });
      const view = v.data?.capabilities?.find((c) => c.capability === 'computers:view');
      const real = await req('GET', `/endpoints/${ep.id}`, { s: s[tag], business: bizOf(u) });
      check(v.status === 200 && view && view.device.addressable === (real.status === 200), `${tag} on ${ep.hostname}: addressable is ${view?.device.addressable}, the device route answers ${real.status}`, `${msg(v)} | ${real.status}`);
      const list = await req('GET', `/endpoints?search=${encodeURIComponent(ep.hostname)}&limit=50`, { s: s[tag], business: bizOf(u) });
      const listed = (list.data?.endpoints ?? []).some((e) => e.id === ep.id);
      check(view && view.device.allowed === listed, `${tag} on ${ep.hostname}: allowed is ${view?.device.allowed}, the device list ${listed ? 'shows' : 'hides'} it`, msg(list));
    }
    const v = await req('GET', `/admin/effective-permissions?userId=${u.id}&businessId=${A.id}`, { s: s.admin });
    const alerts = v.data?.capabilities?.find((c) => c.capability === 'monitoring:alerts');
    const real = await req('GET', `/monitoring/alerts?customerId=${A.id}`, { s: s[tag], business: bizOf(u) });
    check(alerts && alerts.customer.held === (real.status === 200), `${tag}: monitoring:alerts held is ${alerts?.customer.held}, the alerts route answers ${real.status}`, `${real.status} ${real.text.slice(0, 200)}`);
  }
  let r = await req('GET', `/admin/effective-permissions?userId=${techSplit.id}&businessId=${A.id}&endpointId=${pcOther.id}`, { s: s.admin });
  const split = r.data?.capabilities ?? [];
  const sv = split.find((c) => c.capability === 'computers:view')?.device;
  const sc = split.find((c) => c.capability === 'computers:connect')?.device;
  // 0.175 (rbac.split-grant-device-read): the device page asks for view
  // through the grant on the computer, as the list does, so it no longer
  // opens by id here, and the view says why.
  // Connect itself reaches a technician's computer through a View devices
  // grant (authorizeConnect), so a connect-only grant is "No" there too.
  check(sc?.allowed === false && sc?.addressable === false && sc?.path === null && sv?.allowed === false && sv?.addressable === false && sv?.path === null,
    'split grants: connect is granted only on a computer no view grant reaches, so neither the list, the device page nor Connect reaches it, and the view says No for both', msg(r));
  check(split.find((c) => c.capability === 'computers:view')?.customer.sources?.length === 1, 'the why names the one assignment that carries computers:view', J(split.find((c) => c.capability === 'computers:view')?.customer));
  r = await req('GET', `/admin/effective-permissions/people?businessId=${A.id}`, { s: s.ownerA });
  check(r.status === 200 && r.data.people.every((p) => ['business_owner', 'business_user'].includes(p.level)) && r.data.people.some((p) => p.userId === userGrant.id), 'a Business Owner lists their own customer\'s people, no technician or Platform Admin', msg(r));
  r = await req('GET', `/admin/effective-permissions/people?businessId=${A.id}`, { s: s.admin });
  check(r.status === 200 && r.data.people.some((p) => p.userId === techSplit.id && p.level === 'technician'), 'a Platform Admin\'s list adds the technicians', msg(r));
  r = await req('GET', `/admin/effective-permissions?userId=${techSplit.id}&businessId=${A.id}`, { s: s.ownerA });
  check(r.status === 404, 'a Business Owner asking about a technician: 404', msg(r));
  r = await req('GET', `/admin/effective-permissions/people?businessId=${A.id}`, { s: s.ownerB });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner: refused', msg(r));
  r = await req('GET', `/admin/effective-permissions?userId=${userGrant.id}&businessId=${B.id}`, { s: s.ownerB });
  check(r.status === 404, 'another customer\'s person, asked through one\'s own customer: 404', msg(r));
  for (const tag of ['userGrant', 'techWhole']) {
    r = await req('GET', `/admin/effective-permissions/people?businessId=${A.id}`, { s: s[tag], business: tag.startsWith('tech') ? A.id : undefined });
    check(r.status === 403, `${tag}: 403`, msg(r));
  }
  r = await req('GET', `/admin/effective-permissions/matrix?businessId=${A.id}&endpointId=${pcGrant.id}`, { s: s.admin });
  check(r.status === 200 && r.data.people.find((p) => p.userId === userGrant.id)?.allowed.includes('computers:connect') && !r.data.people.find((p) => p.userId === userNone.id)?.allowed.includes('computers:view'),
    'the matrix on one device', msg(r));
  r = await req('GET', `/admin/effective-permissions?userId=${userGrant.id}&businessId=${A.id}&endpointId=${pcB.id}`, { s: s.admin });
  check(r.status === 404, 'a device of another customer: 404', msg(r));
  check(await prisma.activityLog.count() === auditBefore, 'the view wrote no audit row');

  section('Template preview: the same verdicts a request gets, and nothing written');
  const jobsBefore = await prisma.actionJob.count();
  const audit2 = await prisma.activityLog.count();
  r = await req('POST', '/templates/preview', { s: s.userGrant, body: { actionId: 'windows.reboot.cancel', version: 1, endpointIds: [pcWide.id, pcGrant.id, pcOther.id, pcB.id] } });
  check(r.status === 200 && r.data.counts.named === 2 && r.data.counts.hidden === 2 && !J(r.data.targets).includes(pcOther.id) && !J(r.data.targets).includes(pcB.id),
    'a Business User: the two computers they can see are named, the other two only counted', msg(r));
  check(r.data?.risk && r.data.expected?.rollback && r.data.expected?.repeat && r.data.writes === 'nothing', 'risk, expected result, rollback and repeat are served', msg(r));
  check(r.data?.approval?.signer === 'not_configured', 'with no signer, "who may approve" says not configured', J(r.data?.approval));
  const row = r.data?.targets?.find((t) => t.endpointId === pcGrant.id);
  r = await req('POST', '/templates/preview', { s: s.admin, body: { actionId: 'windows.reboot.cancel', version: 1, groupId: group.id, businessId: A.id } });
  check(r.status === 200 && r.data.group?.id === group.id && r.data.counts.named === 2 && [pcGrant.id, pcOther.id].every((id) => J(r.data.targets).includes(id)), 'a device group is expanded to its members', msg(r));
  r = await req('POST', '/templates/preview', { s: s.ownerA, body: { actionId: 'windows.reboot.cancel', version: 1, groupId: group.id, businessId: B.id } });
  check(r.status === 403 || r.status === 404, 'another customer\'s group: refused', msg(r));
  r = await req('POST', '/templates/preview', { s: s.admin, body: { actionId: 'cmd.exe', version: 1, endpointIds: [pcGrant.id] } });
  check(r.status === 400 && code(r) === 'ACTION_NOT_IN_CATALOG', 'anything outside the catalog: 400', msg(r));
  r = await req('POST', '/templates/preview', { s: s.admin, body: { actionId: 'windows.reboot.cancel', version: 1, endpointIds: [pcGrant.id], approve: true } });
  check(r.status === 400, 'an unknown field: 400', msg(r));
  check(await prisma.actionJob.count() === jobsBefore, 'no ActionJob was created by any preview');
  check(await prisma.activityLog.count() === audit2, 'the previews wrote no audit row');
  const real = await req('POST', `/endpoints/${pcGrant.id}/actions`, { s: s.userGrant, body: { actionId: 'windows.reboot.cancel', version: 1, params: {}, reason: 'e2e preview comparison' } });
  check(row && row.eligible === false && real.status >= 400 && (code(real) === row.code || real.status === 409 && row.code === 'ENDPOINT_NOT_READY'),
    `the preview's verdict (${row?.code}) is the request's (${code(real)})`, `${J(row)} | ${msg(real)}`);

  section('Install detection: off by default, a Platform Admin\'s switch, confirmed and audited');
  await prisma.installDetectSetting.updateMany({ where: { id: 'global' }, data: { enabled: false } });
  await prisma.diagnosticRun.create({ data: { endpointId: pcGrant.id, tenantId: tenant.id, customerId: A.id, key: 'process_list', status: 'COMPLETED', completedAt: new Date(Date.now() - 3_600_000), expiresAt: new Date(Date.now() + 3_600_000), result: { processCount: 3, userNamesRead: false, processes: [{ name: 'explorer.exe' }, { name: 'msiexec.exe' }, { name: 'AnyDesk.exe' }] } } });
  await prisma.endpointInventory.upsert({ where: { endpointId: pcGrant.id }, update: { software: [{ name: 'TeamViewer 15', version: '15.1' }], collectedAt: new Date() }, create: { endpointId: pcGrant.id, software: [{ name: 'TeamViewer 15', version: '15.1' }], collectedAt: new Date() } });
  r = await req('GET', '/install-detection/settings', { s: s.admin });
  check(r.status === 200 && r.data.enabled === false && r.data.method === 'signatures' && r.data.ai === false, 'off, by signatures, no AI', msg(r));
  r = await req('GET', `/endpoints/${pcGrant.id}/install-observations`, { s: s.userGrant });
  check(r.status === 200 && r.data.enabled === false && r.data.observations.length === 0, 'off: a device\'s read lists nothing', msg(r));
  r = await req('PUT', '/install-detection/settings', { s: s.ownerA, body: { enabled: true } });
  check(r.status === 403, 'a Business Owner cannot switch it on', msg(r));
  r = await req('PUT', '/install-detection/settings', { s: s.admin, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'switching on asks to confirm it is you', msg(r));
  const fresh = await stepUp(s.admin);
  r = await req('PUT', '/install-detection/settings', { s: fresh, body: { enabled: true } });
  check(r.status === 200 && r.data.enabled === true, 'confirmed: on', msg(r));
  const a1 = await prisma.activityLog.findFirst({ where: { action: 'INSTALL_DETECT_CHANGED', actorId: admin.id }, orderBy: { createdAt: 'desc' } });
  check(a1?.metadata?.before === false && a1.metadata.after === true, 'audited as INSTALL_DETECT_CHANGED with before and after', J(a1?.metadata));
  r = await req('GET', `/endpoints/${pcGrant.id}/install-observations`, { s: s.userGrant });
  const ids = (r.data?.observations ?? []).map((o) => o.signatureId);
  check(r.status === 200 && ids.includes('win.msiexec') && ids.includes('ra.anydesk') && ids.includes('ra.teamviewer'), 'on: observations from the stored snapshot and inventory', msg(r));
  check(!r.text.includes('AnyDesk.exe') && !r.text.includes('TeamViewer 15'), 'the device\'s own text is not returned', r.text.slice(0, 300));
  r = await req('GET', `/endpoints/${pcOther.id}/install-observations`, { s: s.userGrant });
  check(r.status === 404, 'a computer the person cannot see: 404', msg(r));
  r = await req('PUT', '/install-detection/settings', { s: s.admin, body: { enabled: false } });
  check(r.status === 200 && r.data.enabled === false, 'switching off never asks', msg(r));
  const del = await prisma.$executeRawUnsafe('DELETE FROM "InstallDetectSetting"').then(() => 'deleted', (e) => String(e.message));
  check(/never deleted/.test(del), 'the row cannot be deleted', del.slice(0, 200));
  check(await prisma.diagnosticRun.count({ where: { endpointId: pcGrant.id } }) === 1, 'nothing was asked of the device (no new run)');
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    if (savedInstallDetect) await prisma.installDetectSetting.updateMany({ where: { id: 'global' }, data: { enabled: savedInstallDetect.enabled } });
    if (savedPolicy) {
      await prisma.confirmPolicy.deleteMany({});
      for (const p of savedPolicy) await prisma.confirmPolicy.create({ data: { key: p.key, value: p.value, updatedById: p.updatedById } });
    }
    await prisma.endpointGroupMember.deleteMany({ where: { endpointGroupId: { in: created.groups } } });
    await prisma.endpointGroup.deleteMany({ where: { id: { in: created.groups } } });
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
