#!/usr/bin/env node
/**
 * End-to-end proof of 0.174's report workflows (§164; docs/reports.md):
 *
 *   Matching drill-downs (rep.drilldowns)
 *   - for every drill, as a Platform Admin, a Business Owner and a Business
 *     User who sees only part of the fleet, at every customer, one customer
 *     and one site: the device list's total for the figure's link equals the
 *     report's figure, read by the same person;
 *   - another filter only narrows a drill; an unknown drill, a bad window or
 *     a window on another drill is a 400; a saved view cannot hold a drill;
 *     the CSV export of a drilled list records the drill in its audit row.
 *
 *   Saved filters (rep.saved-filters)
 *   - a personal filter is its owner's alone; a shared one is read by the
 *     customer's readers of that report and saved or deleted only by a
 *     Platform Admin or that customer's Business Owner;
 *   - only the report's own keys, each value through the report's own
 *     parser, a site only of the filter's customer; the report's capability
 *     first; another customer's filter is a 404; a name once per report;
 *   - audited with ids, the report, the scope and the keys, never the name;
 *     0155's CHECKs refuse what the API refuses when written past it.
 *
 *   Delivery diagnostics (rep.delivery-diagnostics)
 *   - every stored outcome read back as its closed code (sent, partial, a
 *     notifications pause, EXPORT_TOO_LARGE, no confirmed recipients, email
 *     off, an SMTP failure, interrupted, missed), and whether the current
 *     and next periods are claimed;
 *   - masked addresses only for someone who may set the schedule up; a
 *     reader of the report sees outcomes by position and no address; anyone
 *     else, and another customer, a 404; nothing is written.
 *
 * Self-starting: its own API from dist/ on REPORT_WORKFLOWS_API_PORT (4731;
 * 4732–4739 reserved) against DATABASE_URL, which must name a scratch/test
 * database, with every sweep off. Fixtures are namespaced and removed.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=…/rem0te_scratch_test node scripts/e2e-report-workflows.mjs
 *
 * INTEGRATION, not a real fleet: rows are written the way the inventory and
 * heartbeat services write them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URLSearchParams, fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.REPORT_WORKFLOWS_API_PORT ?? 4731);
if ([3000, 3001, 3201, 3202, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'report-workflows-e2e-password-1';
const TAG = `RW${sfx}`;
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const { STALE_AFTER_MS } = createRequire(import.meta.url)(path.join(dist, 'patching', 'summary.js'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

// ── A deterministic fleet ───────────────────────────────────────────────────
let seed = 0x5eed174;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const pick = (xs) => xs[Math.floor(rnd() * xs.length) % xs.length];
const GUID = () => `${randomBytes(4).toString('hex')}-${randomBytes(2).toString('hex')}-${randomBytes(2).toString('hex')}-${randomBytes(2).toString('hex')}-${randomBytes(6).toString('hex')}`;
const SECURITY = '0fa1201d-4330-4fa8-8ae9-b877473b6441';
const postureUpdate = (i) => ({ updateId: GUID(), revision: 1, kb: `KB50${String(10000 + i)}`, title: `Fixture update ${i}`, classification: SECURITY, downloaded: rnd() < 0.5, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 1000 + i });
const posture = (scannedAt, n, reboot) => ({
  schema: 'rem0te-patch-posture/1', scannedAt: scannedAt.toISOString(), updates: Array.from({ length: n }, (_, i) => postureUpdate(i)), history: [],
  reboot: { pending: reboot, sources: reboot ? ['windows_update'] : [] }, managers: [], autoUpdate: 'enabled',
});

/** One computer's columns and inventory, chosen by the PRNG. `now` is the seeding time. */
function fleetDevice(now, i, tag) {
  const seen = pick(['recent', 'recent', 'recent', 'silent', 'old', 'never']);
  const lastSeenAt = seen === 'recent' ? new Date(now - (1 + i % 25) * MIN - i) : seen === 'silent' ? new Date(now - 40 * MIN - i * 1000) : seen === 'old' ? new Date(now - (2 + i % 20) * DAY - i) : null;
  const isOnline = seen === 'never' ? rnd() < 0.2 : rnd() < 0.75;
  const platform = pick(['Windows 11 Pro', 'Windows 10 Pro', 'Windows Server 2022', 'Ubuntu 24.04', 'macOS 15.1', null]);
  const ch = pick(['signed', 'signed', 'standard', 'standard', 'none']);
  const agent = ch === 'signed' ? { updateChannel: 'signed', agentVersion: pick(['0.149.0', '0.148.0', '0.150.0']), agentSha256: pick([null, 'a'.repeat(64), 'b'.repeat(64)]), signedSeenAt: pick([new Date(now - DAY), new Date(now - 9 * DAY)]) }
    : ch === 'standard' ? { updateChannel: pick([null, 'legacy']), agentVersion: pick(['0.140.0', '0.149.0', '']), agentSha256: null, signedSeenAt: pick([null, null, new Date(now - 2 * DAY), new Date(now - 30 * DAY)]) }
      : { updateChannel: null, agentVersion: null, agentSha256: null, signedSeenAt: null };
  const wEnd = pick([null, null, -5, 10, 45, 80, 200]);
  const maker = pick([['Dell Inc.', 'Latitude 7440'], ['LENOVO', '21HD'], ['HP', 'EliteBook 840 G10'], ['Apple Inc.', 'MacBookPro18,1'], ['Microsoft Corporation', 'Surface Laptop 5'], ['VMware, Inc.', 'VMware Virtual Platform'], ['Acme Systems', 'Box 1'], [null, null]]);
  const serial = pick(['5CG1234XYZ', '  ABCD-1234  ', 'To Be Filled By O.E.M.', 'Default string', '0000000000', 'AB', null, 'Serial Number 1', `SN${i}${tag}`, ' PF3XYZ12　']);
  const inv = pick(['none', 'basic_fresh', 'basic_stale', 'basic_never', 'posture_fresh', 'posture_stale', 'posture_fresh']);
  const pendingN = pick([0, 0, 1, 3]);
  const inventory = inv === 'none' ? null : {
    manufacturer: maker[0], model: maker[1], serialNumber: serial,
    systemDiskTotalMb: pick([null, 250_000, 500_000, 1_000_000, 0]), systemDiskFreeMb: pick([null, 2_000, 30_000, 60_000, 400_000]),
    collectedAt: pick([null, new Date(now - HOUR)]),
    ...(inv.startsWith('basic') ? {
      updatesCheckedAt: inv === 'basic_fresh' ? new Date(now - (2 + i % 30) * HOUR) : inv === 'basic_stale' ? new Date(now - STALE_AFTER_MS - (1 + i % 50) * HOUR) : null,
      pendingUpdates: pick([Array.from({ length: pendingN }, (_, k) => ({ title: `Update ${k}`, kb: `KB${5000000 + k}`, severity: 'Important' })), null, { not: 'an array' }]),
      rebootRequired: pick([true, false, null]),
    } : {}),
    ...(inv.startsWith('posture') ? (() => {
      const at = inv === 'posture_fresh' ? new Date(now - (1 + i % 20) * HOUR) : new Date(now - STALE_AFTER_MS - (2 + i % 40) * HOUR);
      return {
        patchPosture: posture(at, pendingN, rnd() < 0.3), patchScannedAt: at,
        // A signed computer also carries the standard columns; the posture wins.
        updatesCheckedAt: pick([null, new Date(now - 100 * DAY)]), rebootRequired: pick([null, true]), pendingUpdates: pick([null, [{ title: 'old', kb: null, severity: null }]]),
      };
    })() : {}),
  };
  const node = pick(['bound', 'bound', 'empty', 'none']);
  return {
    hostname: `FA-${tag}-${String(i).padStart(5, '0')}`, lastSeenAt, isOnline, platform, ...agent,
    warrantyEndsAt: wEnd === null ? null : new Date(now + wEnd * DAY + i * 1000), serialNumber: pick([null, 'EPSERIAL01', '1234567']),
    warrantyLookupAt: pick([null, new Date(now - DAY)]), warrantyLookupResult: pick([null, 'NOT_FOUND', 'VENDOR_AUTH_FAILED', 'OK', 'TIMEOUT']),
    inventory, node,
  };
}

async function seedFleet(tenant, customer, sites, n, tag, now) {
  const rows = Array.from({ length: n }, (_, i) => fleetDevice(now, i, tag));
  const eps = [];
  for (let k = 0; k < rows.length; k += 500) {
    const part = rows.slice(k, k + 500);
    const made = await prisma.endpoint.createManyAndReturn({
      data: part.map((r, j) => ({
        tenantId: tenant.id, customerId: customer.id, siteId: pick([...sites.map((s) => s.id), null]), name: `fa-${tag}-${k + j}`, hostname: r.hostname,
        platform: r.platform, status: (k + j) % 97 === 13 ? 'ARCHIVED' : 'ACTIVE', isOnline: r.isOnline, lastSeenAt: r.lastSeenAt, isManaged: true, accessMode: 'ASSIGNED_USERS',
        agentVersion: r.agentVersion, updateChannel: r.updateChannel, agentSha256: r.agentSha256, signedSeenAt: r.signedSeenAt,
        warrantyEndsAt: r.warrantyEndsAt, warrantySource: r.warrantyEndsAt ? 'manual' : null, serialNumber: r.serialNumber, warrantyLookupAt: r.warrantyLookupAt, warrantyLookupResult: r.warrantyLookupResult,
      })),
      select: { id: true, hostname: true },
    });
    const byHost = new Map(made.map((m) => [m.hostname, m.id]));
    const inv = part.filter((r) => r.inventory).map((r) => ({ endpointId: byHost.get(r.hostname), ...r.inventory }));
    if (inv.length) await prisma.endpointInventory.createMany({ data: inv });
    const nodes = part.filter((r) => r.node !== 'none').map((r) => ({ endpointId: byHost.get(r.hostname), rustdeskId: String(100_000_000 + Math.floor(rnd() * 899_999_999)) + randomBytes(2).toString('hex').replace(/\D/g, ''), agentSecretHash: r.node === 'bound' ? randomBytes(32).toString('hex') : null }));
    if (nodes.length) await prisma.rustdeskNode.createMany({ data: nodes, skipDuplicates: true });
    eps.push(...made);
  }
  return eps;
}

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off',
  AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', STALE_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  REPORT_SCHEDULE_SWEEP: 'off', RETENTION_SWEEP: 'off', SCORE_SWEEP: 'off', WARRANTY_SWEEP: 'off', SECURITY_SWEEP: 'off',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(s, method, p, body) {
  const h = { 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 400)}`;
const qs = (o) => { const p = new URLSearchParams(); for (const [k, v] of Object.entries(o)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v)); const s = p.toString(); return s ? `?${s}` : ''; };

// Each drill, the report it comes from and the figure it must equal.
const FIGURE = {
  'patch.up_to_date': ['patch-compliance', (t) => t.upToDate], 'patch.needs_updates': ['patch-compliance', (t) => t.needsUpdates],
  'patch.coverage_gap': ['patch-compliance', (t) => t.stale + t.noScan], 'patch.stale_scan': ['patch-compliance', (t) => t.stale],
  'patch.no_scan': ['patch-compliance', (t) => t.noScan], 'patch.restart_pending': ['patch-compliance', (t) => t.restartPending],
  'agent.signed': ['agent-coverage', (t) => t.signed], 'agent.standard': ['agent-coverage', (t) => t.standard], 'agent.none': ['agent-coverage', (t) => t.none],
  'agent.no_device_secret': ['agent-coverage', (t) => t.noDeviceSecret], 'agent.silent': ['agent-coverage', (t) => t.silent],
  'agent.non_windows_no_inventory': ['agent-coverage', (t) => t.nonWindowsNoInventory],
  'warranty.expired': ['warranty', (t) => t.expired], 'warranty.within_30': ['warranty', (t) => t.within30], 'warranty.within_60': ['warranty', (t) => t.within60],
  'warranty.within_90': ['warranty', (t) => t.within90], 'warranty.active': ['warranty', (t) => t.active], 'warranty.unknown': ['warranty', (t) => t.unknown],
};

const created = { businesses: [], users: [], schedules: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): customers A and B, a varied fleet');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const sitesA = [await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} HQ` } }), await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} Depot` } })];
  const sitesB = [await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `${TAG} B office` } })];
  const now = Date.now();
  const epsA = await seedFleet(tenant, A, sitesA, 140, `${TAG}a`, now);
  const epsB = await seedFleet(tenant, B, sitesB, 40, `${TAG}b`, now);
  check(epsA.length === 140 && epsB.length === 40, `${epsA.length + epsB.length} computers seeded`);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rw-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RW', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const member = (u, biz, role, capabilities) => prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: biz.id, roleId: role.id, ...(capabilities ? { capabilities } : {}) } });
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), userA = await mkUser('user-a'), alertsA = await mkUser('alerts-a');
  await member(ownerA, A, roleOwner); await member(ownerB, B, roleOwner);
  await member(userA, A, roleUser, ['computers:view']);
  await member(alertsA, A, roleUser, ['monitoring:alerts']);
  // The Business User sees only a share of A's computers: those assigned to them (the device list's own rule).
  const mine = epsA.filter((_, i) => i % 3 === 0).map((e) => e.id);
  await prisma.computerAccess.createMany({ data: mine.map((endpointId) => ({ tenantId: tenant.id, endpointId, userId: userA.id })), skipDuplicates: true });

  startApi();
  await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ admin, ownerA, ownerB, userA, alertsA })) S[k] = await login(u.email);

  // ── Drill-downs ──────────────────────────────────────────────────────────
  section('Drill-downs: every figure\'s link lists exactly the computers it counts');
  const scopes = [
    ['admin', {}], ['admin', { businessId: A.id }], ['admin', { businessId: A.id, siteId: sitesA[0].id }],
    ['ownerA', {}], ['ownerA', { siteId: sitesA[1].id }], ['userA', {}], ['userA', { siteId: sitesA[0].id }],
  ];
  for (const [who, scope] of scopes) {
    const reports = {};
    for (const rep of ['patch-compliance', 'agent-coverage', 'warranty']) {
      const r = await call(S[who], 'GET', `/reports/${rep}${qs({ ...scope, ...(rep === 'agent-coverage' ? { silentDays: 14 } : {}) })}`);
      reports[rep] = r.data?.totals;
      if (r.status !== 200) check(false, `${who} reads ${rep}`, msg(r));
    }
    const bad = [];
    let nonzero = 0;
    for (const [drill, [rep, fig]] of Object.entries(FIGURE)) {
      const r = await call(S[who], 'GET', `/endpoints/list${qs({ ...scope, drill, ...(drill === 'agent.silent' ? { drillDays: 14 } : {}), pageSize: 25 })}`);
      const want = reports[rep] ? fig(reports[rep]) : NaN;
      if (r.status !== 200 || r.data?.total !== want) bad.push(`${drill}: list ${r.status === 200 ? r.data?.total : msg(r)} vs figure ${want}`);
      if (want > 0) nonzero++;
    }
    check(bad.length === 0, `${who} ${J(scope)}: all ${Object.keys(FIGURE).length} drills equal their figures (${nonzero} non-zero)`, bad.join('; '));
  }
  let r = await call(S.userA, 'GET', `/reports/patch-compliance`);
  const rAll = await call(S.ownerA, 'GET', `/reports/patch-compliance`);
  check(r.data?.totals?.total < rAll.data?.totals?.total, 'the Business User\'s figures are their own share, and the drill followed it (above)', `${r.data?.totals?.total} vs ${rAll.data?.totals?.total}`);
  check(rAll.data?.totals?.total === epsA.length - epsA.filter((_, i) => i % 97 === 13).length, 'an archived computer is in neither the figure nor the list', `${rAll.data?.totals?.total}`);

  r = await call(S.ownerA, 'GET', `/endpoints/list${qs({ drill: 'patch.coverage_gap' })}`);
  const gap = r.data?.total;
  const narrowed = await call(S.ownerA, 'GET', `/endpoints/list${qs({ drill: 'patch.coverage_gap', platform: 'linux' })}`);
  const linux = await call(S.ownerA, 'GET', `/endpoints/list${qs({ platform: 'linux' })}`);
  check(narrowed.status === 200 && narrowed.data.total <= gap && narrowed.data.total <= linux.data.total, 'another filter only narrows a drill', `${narrowed.data?.total} ≤ ${gap}, ${linux.data?.total}`);
  r = await call(S.ownerA, 'GET', `/endpoints/list${qs({ drill: 'patch.no_scan', search: 'zz-nothing-matches' })}`);
  check(r.status === 200 && r.data.total === 0, 'a drill and a search that matches nothing: nothing');
  for (const [q, why] of [[{ drill: 'health.critical' }, 'an unknown drill'], [{ drill: 'agent.silent', drillDays: 5 }, 'a window that is not the report\'s'], [{ drill: 'patch.no_scan', drillDays: 7 }, 'a window on another drill'], [{ drillDays: 7 }, 'a window with no drill']]) {
    r = await call(S.ownerA, 'GET', `/endpoints/list${qs(q)}`);
    check(r.status === 400, `${why} is a 400`, msg(r));
  }
  r = await call(S.ownerA, 'GET', `/endpoints/list${qs({ businessId: B.id, drill: 'patch.no_scan' })}`);
  check(r.status === 403, 'a drill at another customer is refused as the list refuses it', msg(r));
  r = await call(S.ownerA, 'POST', '/device-views', { name: `${TAG} drilled`, filters: { drill: 'patch.no_scan' } });
  check(r.status === 400, 'a saved view cannot hold a drill (the list\'s filters do not know it)', msg(r));
  const before = await prisma.activityLog.count({ where: { action: 'ENDPOINT_LIST_EXPORTED', actorId: ownerA.id } });
  const ex = await fetch(`${API}/endpoints/list/export.csv${qs({ drill: 'agent.silent', drillDays: 14 })}`, { headers: { cookie: S.ownerA.cookie, 'x-forwarded-for': ip() } });
  const csvRows = Number(ex.headers.get('x-rows'));
  await ex.text();
  const covA = await call(S.ownerA, 'GET', `/reports/agent-coverage${qs({ silentDays: 14 })}`);
  const exLog = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_LIST_EXPORTED', actorId: ownerA.id }, orderBy: { createdAt: 'desc' } });
  check(ex.status === 200 && csvRows === covA.data?.totals?.silent && (await prisma.activityLog.count({ where: { action: 'ENDPOINT_LIST_EXPORTED', actorId: ownerA.id } })) === before + 1
    && exLog?.metadata?.filters?.drill === 'agent.silent' && exLog?.metadata?.filters?.drillDays === 14, 'the export of a drilled list has the figure\'s rows and records the drill', `${ex.status} ${csvRows} ${J(exLog?.metadata?.filters)}`);

  // ── Saved filters ────────────────────────────────────────────────────────
  section('Saved filters: a person\'s own, or shared with the customer\'s readers');
  const sf = (s, body) => call(s, 'POST', '/reports/saved-filters', body);
  const list = (s, report, businessId) => call(s, 'GET', `/reports/saved-filters${qs({ report, businessId })}`);
  r = await call(null, 'GET', '/reports/saved-filters?report=warranty');
  check(r.status === 401, 'unauthenticated is a 401', msg(r));
  r = await sf(S.ownerA, { report: 'patch-compliance', name: '  HQ only  ', filters: { siteId: sitesA[0].id } });
  check(r.status === 201 || r.status === 200, 'the owner saves a personal filter', msg(r));
  const own = r.data;
  check(own?.name === 'HQ only' && own?.scope === 'user' && own?.businessId === A.id && J(own?.filters) === J({ siteId: sitesA[0].id }) && own?.mine === true && own?.mayDelete === true, 'stored trimmed, personal, in the owner\'s customer, with the site', J(own));
  r = await list(S.userA, 'patch-compliance');
  check(r.status === 200 && !(r.data?.filters ?? []).some((f) => f.id === own.id) && r.data?.may?.share === false, 'another person in the customer does not see a personal filter, and may not share', msg(r));
  r = await sf(S.ownerA, { report: 'agent-coverage', name: 'Silent a fortnight', scope: 'business', filters: { silentDays: '14' } });
  check(r.status === 201 || r.status === 200, 'the owner shares a filter with the customer', msg(r));
  const shared = r.data;
  r = await list(S.userA, 'agent-coverage');
  const seen = (r.data?.filters ?? []).find((f) => f.id === shared.id);
  check(!!seen && seen.mine === false && seen.mayDelete === false && seen.scope === 'business', 'a reader of the report in that customer sees it, and may not delete it', J(seen));
  r = await call(S.userA, 'DELETE', `/reports/saved-filters/${shared.id}`);
  check(r.status === 403, 'a Business User cannot delete a shared filter', msg(r));
  r = await list(S.ownerB, 'agent-coverage');
  check(r.status === 200 && !(r.data?.filters ?? []).some((f) => f.id === shared.id), 'another customer never sees it', msg(r));
  r = await call(S.ownerB, 'DELETE', `/reports/saved-filters/${shared.id}`);
  check(r.status === 404, 'another customer\'s owner deleting it: not found', msg(r));
  r = await list(S.ownerB, 'agent-coverage', A.id);
  check(r.status === 403, 'naming another customer is refused', msg(r));
  r = await list(S.alertsA, 'agent-coverage');
  check(r.status === 403, 'without the report\'s capability (computers:view) the list is refused', msg(r));
  r = await sf(S.userA, { report: 'agent-coverage', name: 'Mine', scope: 'business', filters: {} });
  check(r.status === 403 && r.body?.code === 'NOT_ALLOWED', 'a Business User may not share a filter', msg(r));
  r = await sf(S.userA, { report: 'alert-frequency', name: 'Alerts', filters: { days: '7' } });
  check(r.status === 403, 'a filter for a report the person cannot read is refused (monitoring:alerts)', msg(r));
  r = await sf(S.alertsA, { report: 'alert-frequency', name: 'Last week', filters: { days: '7' } });
  check(r.status === 201 || r.status === 200, 'someone who reads alerts saves an alert report filter', msg(r));

  section('Saved filters: only the report\'s own keys and values');
  const refusals = [
    [{ report: 'patch-compliance', name: 'x', filters: { days: '7' } }, 'a key the report does not have'],
    [{ report: 'agent-coverage', name: 'x', filters: { silentDays: '5' } }, 'a window the report does not offer'],
    [{ report: 'agent-coverage', name: 'x', filters: { silentDays: 14 } }, 'a number where text is stored'],
    [{ report: 'patch-compliance', name: 'x', filters: { siteId: { not: null } } }, 'an object as a value'],
    [{ report: 'patch-compliance', name: 'x', filters: ['siteId'] }, 'filters as an array'],
    [{ report: 'security-summary', name: 'x', filters: {} }, 'a report no filter is saved for'],
    [{ report: 'patch-compliance', name: '', filters: {} }, 'an empty name'],
    [{ report: 'patch-compliance', name: 'x'.repeat(81), filters: {} }, 'a name over 80 characters'],
    [{ report: 'patch-compliance', name: 'a‮b', filters: {} }, 'a name with a direction override'],
    [{ report: 'patch-compliance', name: 'x', filters: {}, ownerId: admin.id }, 'a field that is not a saved filter\'s'],
    [{ report: 'security-findings', name: 'x', filters: { status: 'bogus' } }, 'a findings status the Center does not list'],
    [{ report: 'security-findings', name: 'x', filters: { controlId: 'win.does_not_exist' } }, 'a control the catalog does not list'],
    [{ report: 'patch-compliance', name: 'x', scope: 'global', filters: {} }, 'a scope that is not user or business'],
  ];
  for (const [body, why] of refusals) {
    r = await sf(S.ownerA, body);
    check(r.status === 400, `${why} is a 400`, msg(r));
  }
  r = await sf(S.ownerA, { report: 'patch-compliance', name: 'B site', filters: { siteId: sitesB[0].id } });
  check(r.status === 404, 'a site of another customer is not found', msg(r));
  r = await sf(S.ownerA, { report: 'patch-compliance', name: 'other', businessId: B.id, filters: {} });
  check(r.status === 403, 'a filter for another customer is refused', msg(r));
  r = await sf(S.ownerA, { report: 'patch-compliance', name: 'hq ONLY', filters: {} });
  check(r.status === 409 && r.body?.code === 'NAME_TAKEN', 'the same name again for the same report is a conflict, whatever its case', msg(r));
  r = await sf(S.ownerA, { report: 'security-findings', name: 'Failing critical', filters: { status: 'fail', severity: 'critical' } });
  check((r.status === 201 || r.status === 200) && J(r.data?.filters) === J({ status: 'fail', severity: 'critical' }), 'a findings filter through the Center\'s own parser', msg(r));
  r = await sf(S.admin, { report: 'warranty', name: 'Everyone', filters: {} });
  check((r.status === 201 || r.status === 200) && r.data?.businessId === null, 'a Platform Admin keeps a personal filter for every customer', msg(r));
  r = await sf(S.admin, { report: 'warranty', name: 'Site, no customer', filters: { siteId: sitesA[0].id } });
  check(r.status === 400, 'a site with no customer is refused', msg(r));
  r = await sf(S.admin, { report: 'warranty', name: 'Shared, no customer', scope: 'business', filters: {} });
  check(r.status === 403, 'a shared filter needs a customer', msg(r));
  r = await sf(S.admin, { report: 'warranty', name: 'For Birch', scope: 'business', businessId: B.id, filters: { siteId: sitesB[0].id } });
  check((r.status === 201 || r.status === 200), 'a Platform Admin shares one with any customer', msg(r));
  r = await list(S.ownerB, 'warranty');
  check((r.data?.filters ?? []).some((f) => f.name === 'For Birch' && f.mayDelete === true), 'B\'s owner sees it and may delete it', msg(r));

  const audits = await prisma.activityLog.findMany({ where: { action: 'SAVED_REPORT_FILTER_CHANGED', actorId: { in: [ownerA.id, admin.id, alertsA.id] } } });
  check(audits.length === 6 && audits.every((a) => a.metadata?.op === 'create' && !J(a.metadata).includes('HQ only') && !J(a.metadata).includes('Birch') && Array.isArray(a.metadata?.keys)), 'each save audited once, with the report, scope and keys and never the name', J(audits.map((a) => a.metadata)));
  r = await call(S.ownerA, 'DELETE', `/reports/saved-filters/${own.id}`);
  check(r.status === 200 && r.data?.deleted === true, 'the owner deletes their own', msg(r));
  r = await call(S.ownerA, 'DELETE', `/reports/saved-filters/${own.id}`);
  check(r.status === 404, 'a deleted filter is gone', msg(r));
  check((await prisma.activityLog.count({ where: { action: 'SAVED_REPORT_FILTER_CHANGED', resourceId: own.id } })) === 2, 'the delete is audited');

  section('0155 CHECKs');
  const bad = async (data) => { try { await prisma.savedReportFilter.create({ data: { ownerId: admin.id, name: 'x', scope: 'user', report: 'warranty', filters: {}, ...data } }); return false; } catch { return true; } };
  check(await bad({ report: 'patch-compliance', filters: { days: '7' } }), 'a key the report does not have');
  check(await bad({ report: 'nonsense' }), 'an unknown report');
  check(await bad({ scope: 'business' }), 'a shared filter with no customer');
  check(await bad({ name: ' padded ' }), 'an untrimmed name');
  check(await bad({ filters: ['siteId'] }), 'filters that are not an object');
  check(await bad({ customerId: A.id, tenantId: null }), 'a customer\'s filter without its tenant');
  await prisma.savedReportFilter.deleteMany({ where: { name: 'x', ownerId: admin.id } });

  // ── Delivery diagnostics ─────────────────────────────────────────────────
  section('Delivery diagnostics: every outcome in its own words; addresses only for those who may set it up');
  const rcp = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: `ops-${sfx}@example.com`, verifiedAt: new Date(), addedById: ownerA.id } });
  const rcp2 = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: `audit-${sfx}@example.com`, addedById: ownerA.id } });
  const mk = (report, extra = {}) => prisma.reportSchedule.create({ data: { tenantId: tenant.id, customerId: A.id, report, frequency: 'weekly', dayOfWeek: 1, time: '08:00', timeZone: 'UTC', format: 'csv', recipientIds: [rcp.id, rcp2.id], ownerId: ownerA.id, ...extra } });
  const sch = await mk('patch-compliance');
  const schAlerts = await mk('alert-frequency');
  created.schedules.push(sch.id, schAlerts.id);
  const wk = (n) => { const d = new Date(Date.UTC(2026, 8, 7 + 7 * n, 8)); return { periodKey: `W:${d.toISOString().slice(0, 10)}`, occurrenceAt: d, createdAt: new Date(d.getTime() + MIN) }; };
  const told = [{ to: 'o…@example.com', status: 'sent' }];
  const res = (...st) => ({ results: st.map((s, i) => ({ to: i ? 'a…@example.com' : 'o…@example.com', status: s })) });
  const runs = [
    ['sent', 'sent', res('sent', 'sent')], ['partial', 'partial', res('sent', 'relay_refused')], ['blocked', 'contained', { reason: 'contained' }],
    ['failed', 'export_too_large', { reason: 'EXPORT_TOO_LARGE', why: 'too many rows', told }], ['failed', 'no_confirmed_recipients', { reason: 'no_confirmed_recipients' }],
    ['failed', 'email_off', res('email_off', 'email_off')], ['failed', 'smtp_failed', res('EAUTH', 'ECONNECTION')], ['failed', 'owner_lost_access', { reason: 'owner_lost_access', told }],
    ['sending', 'interrupted', null], ['missed', 'missed', null],
  ];
  for (const [i, [status, , detail]] of runs.entries()) {
    const w = wk(i);
    await prisma.reportDelivery.create({ data: { scheduleId: sch.id, ...w, status, rows: status === 'sent' ? 42 : null, detail: detail ?? undefined, finishedAt: status === 'sending' ? null : new Date(w.createdAt.getTime() + 5000) } });
  }
  const deliveriesBefore = await prisma.reportDelivery.count({ where: { scheduleId: sch.id } });
  r = await call(S.ownerA, 'GET', `/reports/schedules/${sch.id}/deliveries`);
  const byPeriod = Object.fromEntries((r.data?.runs ?? []).map((x) => [x.period, x]));
  check(r.status === 200 && r.data?.addresses === true, 'the owner reads the diagnostics, with addresses', msg(r));
  const codes = runs.map((_, i) => byPeriod[wk(i).periodKey]?.code);
  check(J(codes) === J(runs.map((x) => x[1])), 'every stored outcome is its closed code', J(codes));
  check(byPeriod[wk(3).periodKey]?.exportCode === 'EXPORT_TOO_LARGE' && byPeriod[wk(3).periodKey]?.recipients?.notice === true && byPeriod[wk(3).periodKey]?.recipients?.sent === 0, 'EXPORT_TOO_LARGE: who was told is a notice, not a delivery', J(byPeriod[wk(3).periodKey]));
  check(byPeriod[wk(0).periodKey]?.recipients?.outcomes?.[0]?.to === 'o…@example.com' && r.data?.recipients?.list?.length === 2 && r.data.recipients.list[0].address === rcp.address && r.data.recipients.confirmed === 1, 'the owner sees the masked outcomes and the recipient list', J(r.data?.recipients));
  check(r.data?.next?.period?.startsWith('W:') && r.data?.next?.claimed === false && r.data?.current?.claimed === false, 'the current and next periods are not claimed yet', J([r.data?.current, r.data?.next]));
  await prisma.reportDelivery.create({ data: { scheduleId: sch.id, periodKey: r.data.next.period, occurrenceAt: new Date(r.data.next.dueAt), status: 'sending' } });
  r = await call(S.ownerA, 'GET', `/reports/schedules/${sch.id}/deliveries`);
  check(r.data?.next?.claimed === true, 'a claimed next period says so', J(r.data?.next));
  await prisma.reportDelivery.deleteMany({ where: { scheduleId: sch.id, periodKey: r.data.next.period } });

  r = await call(S.userA, 'GET', `/reports/schedules/${sch.id}/deliveries`);
  check(r.status === 200 && r.data?.addresses === false && !r.data?.recipients?.list && !r.text.includes('@'), 'a reader of the report sees the runs with no address anywhere', msg(r));
  check((r.data?.runs ?? []).every((x) => x.recipients.outcomes.every((o) => !('to' in o) && o.n >= 1)) && r.data?.recipients?.total === 2 && r.data?.recipients?.confirmed === 1, 'outcomes by position, recipients as counts', J(r.data?.runs?.[0]?.recipients));
  r = await call(S.userA, 'GET', `/reports/schedules/${schAlerts.id}/deliveries`);
  check(r.status === 404, 'a schedule of a report the person cannot read is not found', msg(r));
  r = await call(S.alertsA, 'GET', `/reports/schedules/${schAlerts.id}/deliveries`);
  check(r.status === 200 && r.data?.addresses === false, 'someone who reads alerts reads that one, without addresses', msg(r));
  r = await call(S.ownerB, 'GET', `/reports/schedules/${sch.id}/deliveries`);
  check(r.status === 404, 'another customer\'s owner: not found', msg(r));
  r = await call(S.admin, 'GET', `/reports/schedules/${sch.id}/deliveries`);
  check(r.status === 200 && r.data?.addresses === true, 'a Platform Admin sees addresses', msg(r));
  r = await call(S.admin, 'GET', '/reports/schedules/cl0000000000000000000000x/deliveries');
  check(r.status === 404, 'a made-up schedule is not found', msg(r));
  check((await prisma.reportDelivery.count({ where: { scheduleId: sch.id } })) === deliveriesBefore, 'reading diagnostics writes nothing');
  r = await call(S.ownerA, 'GET', `/reports/schedules?businessId=${A.id}`);
  const listed = (r.data?.schedules ?? []).find((x) => x.id === sch.id);
  check(listed?.deliveries?.length === 5 && listed.deliveries.every((d) => typeof d.code === 'string' && typeof d.text === 'string'), 'the schedules list carries each recent run\'s code and words too', J(listed?.deliveries?.[0]));
}

let exitCode = 0;
try { await all(); } catch (e) { exitCode = 1; console.error(e); if (api) console.error(api.log.slice(-2000)); }
finally {
  await stopApi();
  try {
    await prisma.reportSchedule.deleteMany({ where: { id: { in: created.schedules } } });
    await prisma.emailRecipient.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.savedReportFilter.deleteMany({ where: { ownerId: { in: created.users } } });
    await prisma.computerAccess.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.endpointInventory.deleteMany({ where: { endpoint: { customerId: { in: created.businesses } } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpoint: { customerId: { in: created.businesses } } } });
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.site.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', String(e.message).slice(0, 300)); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log('\nFailed:'); for (const f of failures) console.log(`  ✗ ${f}`); }
process.exit(fail || exitCode ? 1 : 0);
