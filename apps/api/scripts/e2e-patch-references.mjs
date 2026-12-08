#!/usr/bin/env node
/**
 * End-to-end proof of 0.118 (§112, pm.lifecycle): KB and CVE references.
 *
 *   - a standard agent's update scan keeps well-formed CVE ids and drops the
 *     rest, and a KB that is not one;
 *   - a signed agent's posture carries its CVEs into the pending list, and a
 *     posture without them (an agent before 0.118) still lands;
 *   - GET /patching/references finds which visible computers are still
 *     offered a KB or CVE, and (for a KB) which recorded installing it,
 *     counts Windows computers that never reported, and shows nobody another
 *     customer's computers;
 *   - it needs computers:view, refuses a malformed query, and writes nothing.
 *
 * Self-contained: the compiled API on its own port (4131) against a scratch
 * database. No approval signer, no agent: inventory is written the way the
 * heartbeat writes it, through the inventory service's own route where one
 * exists (the update scan) and straight into the table for the signed
 * posture, whose parsing unit-patch-references.mjs covers.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-patch-references.mjs
 *
 * It uses a KB number and CVE ids no real update has, and removes its own
 * businesses, computers and users when it finishes.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes, randomInt } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.PREF_API_PORT ?? 4131);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'patch-references-e2e-password-123';
// Numbers no real update carries, so another suite's inventory never matches.
const KB = `KB9${String(randomInt(0, 1e8)).padStart(8, '0')}`;
const KB_OTHER = `KB8${String(randomInt(0, 1e8)).padStart(8, '0')}`;
const CVE = `CVE-2099-${String(randomInt(0, 1e6)).padStart(6, '0')}`;
const CVE2 = `CVE-2098-${String(randomInt(0, 1e6)).padStart(6, '0')}`;

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: path.join(here, '.no-geoip.mmdb'),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
delete apiEnv.APPROVAL_SIGNER_INTERNAL_URL;
let api;
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${API}${p}`, { method, headers: h });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${m[1]}` };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 500)}`;
const find = (s, q, businessId) => req('GET', `/patching/references?q=${encodeURIComponent(q)}${businessId ? `&businessId=${businessId}` : ''}`, { s });
const ids = (list) => list.map((x) => x.id).sort().join(',');

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section(`Fixtures (synthetic): Acme and Globex, and ${KB} / ${CVE}`);
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PREF Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PREF Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `pref-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'PREF', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owen = await mkUser('owen-acme-owner'), bob = await mkUser('bob-globex-owner'), uma = await mkUser('uma-acme-user'), nat = await mkUser('nat-acme-noview');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: nat.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: [] } });

  const ep = (customerId, name, extra = {}) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId, name: `${name}-${sfx}`, hostname: `${name}-${sfx}`, platform: 'windows', status: 'ACTIVE', ...extra } });
  // a1: standard agent, offered KB with CVE (seen by Uma: company-wide).
  // a2: signed agent, offered KB_OTHER carrying CVE and CVE2, and installed KB.
  // a3: Windows, never reported.  a4: Linux, never reported (not counted).
  // a5: archived, offered KB (never listed).  g1: Globex, offered KB.
  const a1 = await ep(acme.id, 'pref-a1', { accessMode: 'COMPANY_WIDE' });
  const a2 = await ep(acme.id, 'pref-a2');
  const a3 = await ep(acme.id, 'pref-a3');
  await ep(acme.id, 'pref-a4', { platform: 'linux' });
  const a5 = await ep(acme.id, 'pref-a5', { status: 'ARCHIVED' });
  const g1 = await ep(globex.id, 'pref-g1');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();

  // The inventory service, compiled, is what the heartbeat calls.
  const { EndpointInventoryService } = await import(path.join(dist, 'endpoint-inventory', 'endpoint-inventory.service.js'));
  // 0.137 (§129): the seventh is the KEV exposure history the service asks after a stored scan (it holds with the feed off).
  const { SecurityKevExposureService } = await import(path.join(dist, 'security-center', 'security-kev-exposure.service.js'));
  const inv = new EndpointInventoryService(prisma, {}, {}, {}, {}, {}, new SecurityKevExposureService(prisma));
  void a3;

  section('What a computer reports is kept only as far as it is well formed');
  {
    await inv.recordUpdateScan(a1.id, { rebootRequired: false, pending: [
      { title: `Fixture security update (${KB})`, kb: KB, severity: 'Critical', sizeBytes: 10, cves: [CVE, 'CVE-2099-1', `${CVE}; calc`, CVE, 'cve-2099-000001'] },
      { title: 'Fixture with a bad KB', kb: 'KB12; x', severity: '', sizeBytes: 1 },
    ] });
    const row = await prisma.endpointInventory.findUnique({ where: { endpointId: a1.id } });
    const [u0, u1] = row.pendingUpdates;
    check(JSON.stringify(u0.cves) === JSON.stringify([CVE]) && u0.kb === KB, 'a standard scan keeps one well-formed CVE once and drops the rest', JSON.stringify(u0));
    check(u1.kb === null && Array.isArray(u1.cves) && u1.cves.length === 0, 'a KB that is not one is none; no CVEs is an empty list', JSON.stringify(u1));

    const posture = (updates, history) => ({ schema: 'rem0te-patch-posture/1', scannedAt: new Date().toISOString(), updates, history, reboot: { pending: false, sources: [] }, managers: [], autoUpdate: 'enabled' });
    const u = (id, kb, cves) => ({ updateId: id, revision: 1, kb, title: `Fixture ${kb}`, classification: '0fa1201d-4330-4fa8-8ae9-b877473b6441', className: 'Security Updates', severity: 'Important', downloaded: false, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 5, ...(cves ? { cves } : {}) });
    const ok = await inv.recordPatchPosture(a2.id, posture([u('11111111-2222-3333-4444-555555555555', KB_OTHER, [CVE, CVE2])], [
      { updateId: '22222222-2222-3333-4444-555555555555', revision: 1, kb: KB, title: `Fixture ${KB}`, result: 'succeeded', operation: 'install', date: new Date().toISOString() },
    ]));
    const row2 = await prisma.endpointInventory.findUnique({ where: { endpointId: a2.id } });
    check(!!ok && JSON.stringify(row2.pendingUpdates[0].cves) === JSON.stringify([CVE, CVE2]), 'a signed posture carries its CVEs into the pending list', JSON.stringify(row2.pendingUpdates));
    const old = await inv.recordPatchPosture(g1.id, posture([u('33333333-2222-3333-4444-555555555555', KB)], []));
    check(!!old, 'a posture with no cves (an agent before 0.118) still lands');
    const bad = await inv.recordPatchPosture(a5.id, posture([u('44444444-2222-3333-4444-555555555555', KB, ['not-a-cve'])], []));
    check(bad === null, 'a posture with a malformed CVE is refused whole (the agent cleans first)');
    await inv.recordUpdateScan(a5.id, { rebootRequired: false, pending: [{ title: 'archived', kb: KB, severity: '', sizeBytes: 1 }] });
  }

  const A = await login(admin.email), O = await login(owen.email), B = await login(bob.email), U = await login(uma.email), N = await login(nat.email);

  section('A KB: who is still offered it, who installed it, who never said');
  {
    const r = await find(O, KB.toLowerCase());
    check(r.status === 200 && r.data.query.kind === 'kb' && r.data.query.value === KB, 'kb in lower case is the KB', msg(r));
    check(ids(r.data.missing) === a1.id, 'Acme\'s owner: only a1 is still offered it (not Globex\'s g1, not the archived a5)', JSON.stringify(r.data.missing));
    check(r.data.missing[0]?.updates?.[0]?.title?.includes(KB) && r.data.missing[0].business === acme.name && !!r.data.missing[0].checkedAt, 'each row names the update, the customer and when it reported', JSON.stringify(r.data.missing[0]));
    check(ids(r.data.installed) === a2.id, 'a2 recorded installing it in Windows Update\'s history', JSON.stringify(r.data.installed));
    check(r.data.notReported === 1, 'one Windows computer never reported (a3); the Linux one is not counted', String(r.data.notReported));
    const n = await find(O, KB.slice(2));
    check(n.status === 200 && n.data.query.value === KB, 'a bare number is a KB');
    const g = await find(B, KB);
    check(g.status === 200 && ids(g.data.missing) === g1.id && g.data.installed.length === 0 && g.data.notReported === 0, 'Globex\'s owner sees only g1', msg(g));
    const ad = await find(A, KB);
    check(ad.status === 200 && ids(ad.data.missing) === [a1.id, g1.id].sort().join(','), 'a Platform Admin sees both customers', JSON.stringify(ad.data.missing.map((x) => x.name)));
    const adA = await find(A, KB, acme.id);
    check(adA.status === 200 && ids(adA.data.missing) === a1.id && adA.data.notReported === 1, 'and can narrow to one customer', msg(adA));
    const cross = await find(O, KB, globex.id);
    check(cross.status === 403 || (cross.status === 200 && cross.data.missing.length === 0), 'Acme\'s owner naming Globex sees nothing of it', msg(cross));
  }

  section('A CVE: found on both agents, whatever KB carries it');
  {
    const r = await find(O, CVE.toLowerCase());
    check(r.status === 200 && r.data.query.kind === 'cve' && ids(r.data.missing) === [a1.id, a2.id].sort().join(','), 'a1 (standard) and a2 (signed) are both offered an update carrying it', msg(r));
    check(r.data.installed.length === 0, 'installation history has no CVEs, so a CVE search lists no installs');
    const two = await find(O, CVE2);
    check(ids(two.data.missing) === a2.id && two.data.missing[0].updates[0].kb === KB_OTHER, 'the second CVE finds a2 through its KB', msg(two));
    const u = await find(U, CVE);
    check(u.status === 200 && ids(u.data.missing) === a1.id, 'a Business User sees only the computers they can see (a1, company-wide)', msg(u));
  }

  section('Refusals');
  {
    const n = await find(N, KB);
    check(n.status === 403, 'without computers:view: 403', msg(n));
    for (const bad of ['', 'KB12', "KB1234' OR 1=1", 'CVE-2024', 'x'.repeat(50)]) {
      const r = await find(O, bad);
      check(r.status === 400 && code(r) === 'BAD_REFERENCE', `${JSON.stringify(bad).slice(0, 20)} → 400 BAD_REFERENCE`, msg(r));
    }
    const badBiz = await find(A, KB, 'not an id!');
    check(badBiz.status === 400, 'a businessId that is not an id → 400', msg(badBiz));
    const noAuth = await req('GET', `/patching/references?q=${KB}`);
    check(noAuth.status === 401, 'signed out: 401', msg(noAuth));
  }

  section('It writes nothing');
  {
    const before = await prisma.activityLog.count();
    await find(O, KB); await find(A, CVE);
    check(await prisma.activityLog.count() === before, 'no audit row for a search');
  }
}

async function cleanup() {
  try {
    if (created.businesses.length) {
      await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    }
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
}

all()
  .catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    await stopApi();
    await prisma.$disconnect();
    console.log(`\n${pass} passed, ${fail} failed`);
    if (failures.length) { console.log('\nFailures:'); for (const f of failures) console.log(`  - ${f}`); }
    process.exit(fail ? 1 : 0);
  });
