#!/usr/bin/env node
/**
 * End-to-end proof of 0.175's device read rule (§165, roadmap
 * rbac.split-grant-device-read):
 *
 *   - a technician whose only grant on device A carries computers:connect
 *     (with computers:view on another grant, on device B) gets 404 from
 *     GET /endpoints/A and from every display read of one device by id,
 *     exactly as the device list hides A; device B opens everywhere;
 *   - for every role (Platform Admin, a Business Owner, a Business User with
 *     a device grant, one without, a technician with a whole-customer grant
 *     and the split technician) and every device, the device page answers
 *     200 exactly when the device list (GET /endpoints/list) and the legacy
 *     list (GET /endpoints) show the computer;
 *   - write routes keep their own capability: the same technician's grant on
 *     A also carries computers:edit, and PATCH /endpoints/A still succeeds;
 *   - Connect is decided by its own check, which has always reached a
 *     technician's computer through a View devices grant (authorizeConnect:
 *     canReachEndpoint with computers:view, then the launch policy). So the
 *     connect-only grant on A never connected, before 0.175 or after; the
 *     whole-customer technician's Connect on A passes authorization (and
 *     stops only because the row has no enrolled RustDesk node);
 *   - Administration → Effective permissions says so: edit on A is allowed
 *     with the device page not opening (assignment_no_view); connect and
 *     view on A are neither allowed nor addressable; on B, connect is
 *     "Partly" (the page opens, connect is refused).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-device-read.mjs
 *
 * Port 4751 (the API; 4752–4753 are reserved for this suite). INTEGRATION,
 * not Windows: no agent reports; the computers are rows.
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
const PORT = Number(process.env.DEVICE_READ_API_PORT ?? 4751);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const { allowPasswordFallback } = await import(path.join(here, 'lib', 'password-fallback.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'device-read-e2e-password-123';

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
  await sleep(25);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
const created = { businesses: [], users: [], endpoints: [] };
let savedFallback;

// Every display read of one device by id the device page and its tabs make
// (GET, the device in the path or the query). 0.175 changed the first twelve;
// the rest already asked for computers:view and are here so a regression of
// either kind is caught.
const DISPLAY_READS = (id) => [
  `/endpoints/${id}`,
  `/endpoints/${id}/patches`,
  `/endpoints/${id}/patch-policy`,
  `/endpoints/${id}/software/catalog`,
  `/endpoints/${id}/actions`,
  `/actions/catalog?endpointId=${id}`,
  `/endpoints/${id}/install-observations`,
  `/endpoints/${id}/access-review`,
  `/endpoints/${id}/diagnostics`,
  `/endpoints/${id}/device-control`,
  `/restart-windows/computers/${id}`,
  `/notes?endpointId=${id}`,
  `/endpoints/${id}/inventory`,
  `/endpoints/${id}/metrics`,
  `/endpoints/${id}/agent`,
  `/endpoints/${id}/tasks`,
  `/endpoints/${id}/warranty`,
  `/endpoints/${id}/remote-health`,
  `/endpoints/${id}/ticket-links`,
  `/endpoints/${id}/tickets`,
  `/endpoints/${id}/security-findings`,
  `/endpoints/${id}/security-score`,
  `/endpoints/${id}/security-score/band-changes`,
  `/endpoints/${id}/security-vulnerabilities`,
  `/endpoints/${id}/security-vulnerabilities/kev-history`,
  `/endpoints/${id}/security-vulnerabilities/third-party`,
  `/monitoring/endpoints/${id}`,
  `/client-updates/computers/${id}/policy`,
  `/msa/readiness/${id}`,
];

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two customers, an owner, Business Users, technicians and four computers');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DR Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DR Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `dr-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'DR', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const userGrant = await mkUser('user-grant', A, roleUser, { capabilities: ['computers:view', 'computers:connect'] });
  const userNone = await mkUser('user-none', A, roleUser, { capabilities: ['computers:view'] });
  const techWhole = await mkUser('tech-whole', null, null);
  const techConn = await mkUser('tech-conn', null, null);
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, { customer = A, accessMode = 'ASSIGNED_USERS' } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode, lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pcConn = await mkEp(`DR-CONN-${sfx}`);   // device A: connect-only for techConn
  const pcView = await mkEp(`DR-VIEW-${sfx}`);   // device B: view-only for techConn
  const pcWide = await mkEp(`DR-WIDE-${sfx}`, { accessMode: 'COMPANY_WIDE' });
  const pcBeta = await mkEp(`DR-BETA-${sfx}`, { customer: B });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pcConn.id, userId: userGrant.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techWhole.id, capabilities: ['computers:view', 'computers:connect'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techConn.id, capabilities: ['computers:connect', 'computers:edit'], endpointIds: [pcConn.id] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techConn.id, capabilities: ['computers:view'], endpointIds: [pcView.id] } });
  savedFallback = await prisma.remoteAccessPolicy.findFirst({ where: { scope: 'global' } });
  await allowPasswordFallback(prisma);
  check(true, 'fixtures written');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), userGrant: await login(userGrant.email),
    userNone: await login(userNone.email), techWhole: await login(techWhole.email), techConn: await login(techConn.email),
  };
  const bizOf = (tag) => (['techWhole', 'techConn'].includes(tag) ? A.id : undefined);

  section('The connect-only device: every display read is 404, as the list hides it; the view device opens');
  for (const p of DISPLAY_READS(pcConn.id)) {
    const r = await req('GET', p, { s: s.techConn, business: A.id });
    check(r.status === 404, `tech-conn GET ${p.replace(pcConn.id, 'A')}: 404`, msg(r));
  }
  for (const p of DISPLAY_READS(pcView.id)) {
    const r = await req('GET', p, { s: s.techConn, business: A.id });
    check(r.status !== 404 && r.status < 500, `tech-conn GET ${p.replace(pcView.id, 'B')}: not refused (${r.status})`, msg(r));
  }
  for (const p of DISPLAY_READS(pcConn.id)) {
    const r = await req('GET', p, { s: s.techWhole, business: A.id });
    check(r.status !== 404 && r.status < 500, `tech-whole GET ${p.replace(pcConn.id, 'A')}: the same read opens for a view grant (${r.status})`, msg(r));
  }

  section('Every role, every device: the device page opens exactly when the lists show the computer');
  for (const tag of ['admin', 'ownerA', 'userGrant', 'userNone', 'techWhole', 'techConn']) {
    for (const ep of [pcConn, pcView, pcWide, pcBeta]) {
      const detail = await req('GET', `/endpoints/${ep.id}`, { s: s[tag], business: bizOf(tag) });
      const list = await req('GET', `/endpoints/list?search=${encodeURIComponent(ep.hostname)}&pageSize=50`, { s: s[tag], business: bizOf(tag) });
      const rows = list.data?.rows ?? list.data?.endpoints ?? list.data?.items ?? [];
      const listed = rows.some((e) => e.id === ep.id);
      const legacy = await req('GET', `/endpoints?search=${encodeURIComponent(ep.hostname)}&limit=50`, { s: s[tag], business: bizOf(tag) });
      const legacyListed = (legacy.data?.endpoints ?? []).some((e) => e.id === ep.id);
      check(list.status === 200 && (detail.status === 200) === listed && listed === legacyListed,
        `${tag} on ${ep.hostname.replace(`-${sfx}`, '')}: detail ${detail.status}, list ${listed ? 'shows' : 'hides'}, legacy list ${legacyListed ? 'shows' : 'hides'}`,
        `${msg(detail)} | ${msg(list)}`);
    }
  }

  section('Write routes keep their own capability');
  let w = await req('PATCH', `/endpoints/${pcConn.id}`, { s: s.techConn, business: A.id, body: { description: `edited ${sfx}` } });
  check(w.status === 200, 'tech-conn PATCH /endpoints/A (computers:edit through the same grant): 200, unchanged by 0.175', msg(w));
  w = await req('PATCH', `/endpoints/${pcView.id}`, { s: s.techConn, business: A.id, body: { description: `edited ${sfx}` } });
  check(w.status === 404, 'tech-conn PATCH /endpoints/B (no grant carries edit on it): 404', msg(w));

  section('Connect is decided by its own check, not by the device page');
  const whole = await req('POST', `/endpoints/${pcConn.id}/connect`, { s: s.techWhole, business: A.id });
  check(/not yet enrolled/i.test(whole.text), 'tech-whole POST /endpoints/A/connect passes authorization (stops at "not yet enrolled": the row has no RustDesk node)', msg(whole));
  const conn = await req('POST', `/endpoints/${pcConn.id}/connect`, { s: s.techConn, business: A.id });
  check([403, 404].includes(conn.status) && !/not yet enrolled/i.test(conn.text),
    'tech-conn POST /endpoints/A/connect: refused before the device is looked at, because Connect reaches a technician\'s computer through a View devices grant (the rule before 0.175 too)', msg(conn));
  const noConn = await req('POST', `/endpoints/${pcView.id}/connect`, { s: s.techConn, business: A.id });
  check([403, 404].includes(noConn.status) && !/not yet enrolled/i.test(noConn.text), `tech-conn POST /endpoints/B/connect: refused, no grant carries connect on it (${noConn.status})`, msg(noConn));

  section('Effective permissions says why');
  let r = await req('GET', `/admin/effective-permissions?userId=${techConn.id}&businessId=${A.id}&endpointId=${pcConn.id}`, { s: s.admin });
  const cA = r.data?.capabilities?.find((c) => c.capability === 'computers:connect')?.device;
  const eA = r.data?.capabilities?.find((c) => c.capability === 'computers:edit')?.device;
  const vA = r.data?.capabilities?.find((c) => c.capability === 'computers:view')?.device;
  check(r.status === 200 && eA?.allowed === true && eA?.addressable === false && eA?.path === 'assignment_no_view',
    'edit on A: allowed through its own grant, the device page does not open (assignment_no_view)', msg(r));
  check(cA?.allowed === false && cA?.addressable === false && cA?.path === null, 'connect on A: not allowed, as Connect answers — no "Yes" for a Connect the route refuses', J(cA));
  check(vA?.allowed === false && vA?.addressable === false && vA?.path === null, 'view on A: neither allowed nor addressable — no "Partly"', J(vA));
  r = await req('GET', `/admin/effective-permissions?userId=${techConn.id}&businessId=${A.id}&endpointId=${pcView.id}`, { s: s.admin });
  const cB = r.data?.capabilities?.find((c) => c.capability === 'computers:connect')?.device;
  const vB = r.data?.capabilities?.find((c) => c.capability === 'computers:view')?.device;
  check(vB?.allowed === true && vB?.addressable === true && cB?.allowed === false && cB?.addressable === true && cB?.path === 'split_assignment',
    'on B: view opens the page, connect is refused there (split_assignment, "Partly")', `${J(vB)} ${J(cB)}`);
  r = await req('GET', `/admin/effective-permissions?userId=${techConn.id}&businessId=${A.id}`, { s: s.admin });
  const cCust = r.data?.capabilities?.find((c) => c.capability === 'computers:connect')?.customer;
  const eCust = r.data?.capabilities?.find((c) => c.capability === 'computers:edit')?.customer;
  const vCust = r.data?.capabilities?.find((c) => c.capability === 'computers:view')?.customer;
  check(cCust?.devices === 0 && eCust?.devices === 1 && vCust?.devices === 1, 'the customer counts agree with the per-device answers: connect 0, edit 1 (A), view 1 (B)', `${J(cCust)} ${J(eCust)} ${J(vCust)}`);
}

try { await all(); }
catch (e) { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); }
finally {
  await stopApi();
  try {
    if (savedFallback === null) await prisma.remoteAccessPolicy.deleteMany({ where: { scope: 'global' } });
    else if (savedFallback) await prisma.remoteAccessPolicy.update({ where: { id: savedFallback.id }, data: { passwordFallback: savedFallback.passwordFallback } });
    if (created.endpoints.length) {
      for (const t of ['session', 'connectionGrant', 'launcherGrant', 'rustdeskNode', 'diagnosticRun', 'endpointInventory']) {
        if (prisma[t]?.deleteMany) await prisma[t].deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch((e) => console.error(`cleanup ${t}:`, e.message.split('\n').pop()));
      }
      await prisma.computerAccess.deleteMany({ where: { endpointId: { in: created.endpoints } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    }
    if (created.users.length) {
      await prisma.technicianAssignment.deleteMany({ where: { userId: { in: created.users } } });
      await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
      await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    }
    if (created.businesses.length) await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}
console.log(`\ndevice read rule: ${pass} passed, ${fail} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(fail ? 1 : 0);
