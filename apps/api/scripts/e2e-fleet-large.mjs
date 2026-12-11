#!/usr/bin/env node
/**
 * End-to-end proof for the large-fleet reads of v0.179 (perf.fleet-list-large,
 * perf.dashboard-large, perf.reports-large, perf.refusal-cost; §169,
 * docs/server-sizing.md):
 *
 *   1. The device list chooses its page in two steps (the page's ids and the
 *      total, then those rows). For a Platform Admin, a Business Owner and a
 *      technician whose grant names some computers (and alerts on fewer), over
 *      every sort key both ways, the filters phase two derives, several pages,
 *      past the last page and the CSV export, the API's rows, order and total
 *      equal the 0.178 single statement, written out below as the reference
 *      and run over the same computers.
 *   2. An oversized report or export is refused before it is read, with the
 *      same code and message as before, and nothing is exported (no
 *      REPORT_EXPORTED row): a business of 10,001 computers and 50,001 alerts
 *      (the four one-row-per-device exports, the device list export, alert
 *      frequency and offline time, the alert frequency export over each cap),
 *      while a site under the caps still answers, the same rows as its count.
 *
 * The overview's and the reports' figures (one statement each since 0.179)
 * are proved equal to the 0.149 reference by e2e-fleet-aggregates.mjs, which
 * this release runs unchanged.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-fleet-large.mjs
 *
 * Port 4541 (the API); 4542–4549 are reserved for this suite. Every sweep is
 * off, so the seeded rows stay as written. It removes its businesses, users
 * and alerts at the end (audit rows excepted: sealed).
 *
 * INTEGRATION, not a real fleet: the rows are written the way the inventory
 * and heartbeat services write them.
 */
import { PrismaClient, Prisma } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URLSearchParams, fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { createRequire } from 'node:module';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.FLEET_LARGE_API_PORT ?? 4541);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }

const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'fleet-large-e2e-password-123';
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const EXPORT_MAX_ROWS = 10_000, ALERT_ROWS_MAX = 50_000;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

let seed = 0x179179;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const pick = (xs) => xs[Math.floor(rnd() * xs.length) % xs.length];

// ── The API ─────────────────────────────────────────────────────────────────
const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test', UPDATE_REPO_DIR: '/nonexistent-r179',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', ENDPOINT_STALE_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', RETENTION_SWEEP: 'off',
  WARRANTY_SWEEP: 'off', TRAY_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off',
  WINGET_INDEX_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', TERMINAL_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = '';
  const keep = (d) => { api.log = (api.log + d).slice(-20_000); };
  api.stdout.on('data', keep); api.stderr.on('data', keep);
}
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(p, s) {
  for (;;) {
    const r = await fetch(`${BASE}${p}`, { headers: { 'x-forwarded-for': s.ip, cookie: s.cookie } });
    const text = await r.text();
    if (r.status === 429) { await sleep(Math.max(1, Number(r.headers.get('retry-after')) || 20) * 1000 + 300); continue; }
    let j; try { j = JSON.parse(text); } catch { j = text; }
    return { status: r.status, body: j, data: j?.data, text };
  }
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const message = (r) => r.body?.message?.message ?? r.body?.message ?? r.body?.error?.message;
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;

// ── The 0.178 reference: phase two as one statement ─────────────────────────
// 0.178's derive was one statement: the whole row, COUNT(*) OVER () and the
// ORDER BY and LIMIT, over the derived joins and conditions. Here it is
// again, built from the service's own derivedJoins, derivedConds and orderSql
// (so the sort and filter expressions are the ones the API runs), selecting
// the id, the groups and the total. It reads only the ids it is given.
const require = createRequire(import.meta.url);
const { EndpointListService } = require(path.join(dist, 'endpoints', 'endpoint-list.service.js'));
const { parseListFilters } = require(path.join(dist, 'endpoints', 'list-query.js'));
const L = Object.create(EndpointListService.prototype);
Object.assign(L, { prisma, updateTrust: { agentTarget: () => null, servedAgent: () => null } });
async function reference(ids, f, alertIds, sort, dir, limit, offset) {
  if (!ids.length) return [];
  const alerts = { visible: true, endpointIds: alertIds };
  const conds = [Prisma.sql`e.id = ANY(${ids}::text[])`, ...L.derivedConds(parseListFilters(f))];
  return prisma.$queryRaw`
      SELECT e.id, gm.groups, COUNT(*) OVER () AS total
        FROM "Endpoint" e
        LEFT JOIN "Customer" c ON c.id = e."customerId"
        LEFT JOIN "Site" s ON s.id = e."siteId"
        LEFT JOIN LATERAL (
          SELECT json_agg(json_build_object('id', g.id, 'name', g.name) ORDER BY lower(g.name), g.id) AS groups
            FROM "EndpointGroupMember" m JOIN "EndpointGroup" g ON g.id = m."endpointGroupId"
           WHERE m."endpointId" = e.id
        ) gm ON TRUE
        ${L.derivedJoins(alerts)}
       WHERE ${Prisma.join(conds, ' AND ')}
       ORDER BY ${L.orderSql(sort, dir)}
       LIMIT ${limit} OFFSET ${offset}`;
}

// ── Fixtures ────────────────────────────────────────────────────────────────
const created = { businesses: [], users: [], groups: [] };
let tenant;

async function seedFleet(biz, sites, n, tag, now) {
  const rows = Array.from({ length: n }, (_, i) => {
    const seen = pick(['recent', 'recent', 'silent', 'old', 'never']);
    const name = pick([`${tag}-PC${String(i).padStart(4, '0')}`, `${tag}-pc${String(i).padStart(4, '0')}`, `${tag}-shared`]);
    return {
      id: `${tag.toLowerCase()}e${String(i).padStart(5, '0')}`, tenantId: tenant.id, customerId: biz.id, siteId: sites[i % sites.length].id,
      name, hostname: pick([null, `${tag}-h${i}`.toLowerCase()]), platform: pick(['Windows 11 Pro', 'Windows Server 2022', 'Ubuntu 24.04', 'macOS 15.1', null]),
      osVersion: pick([null, '10.0.22631']), status: pick(['ACTIVE', 'ACTIVE', 'ACTIVE', 'ARCHIVED']), isOnline: seen === 'never' ? false : rnd() < 0.75, isManaged: true,
      accessMode: 'COMPANY_WIDE',
      lastSeenAt: seen === 'recent' ? new Date(now - (1 + (i % 20)) * MIN) : seen === 'silent' ? new Date(now - 2 * HOUR - i * 1000) : seen === 'old' ? new Date(now - (2 + (i % 9)) * DAY) : null,
      ipAddress: pick([null, '', '10.1.2.3', '192.0.2.10']),
      agentVersion: pick([null, '0.150.0', '0.178.0']), updateChannel: pick([null, 'signed']),
      warrantyEndsAt: pick([null, new Date(now + 40 * DAY), new Date(now - 5 * DAY)]),
    };
  });
  for (const r of rows) r.warrantySource = r.warrantyEndsAt ? 'manual' : null;
  await prisma.endpoint.createMany({ data: rows });
  const inv = rows.filter(() => rnd() < 0.8).map((r) => {
    const posture = rnd() < 0.4;
    const k = pick([0, 0, 2, 5]);
    return {
      endpointId: r.id, loggedOnUser: pick([null, 'alice', 'Bob', 'carol']), osCaption: pick([null, 'Microsoft Windows 11 Pro', 'Ubuntu']),
      cpuLoadPercent: pick([null, 3, 50, 97]), memoryTotalMb: pick([null, 8192, 16384]), memoryFreeMb: pick([null, 1024, 9000]),
      systemDiskTotalMb: pick([null, 0, 256_000]), systemDiskFreeMb: pick([null, 5_000, 120_000]),
      ...(posture
        ? { patchPosture: { schema: 'rem0te-patch-posture/1', scannedAt: new Date(now - HOUR).toISOString(), updates: Array.from({ length: k }, (_, j) => ({ kb: `KB${j}` })), history: [], reboot: { pending: rnd() < 0.3, sources: [] } }, patchScannedAt: new Date(now - HOUR) }
        : pick([{}, { updatesCheckedAt: new Date(now - 3 * HOUR), pendingUpdates: Array.from({ length: k }, (_, j) => ({ kb: `KB${j}` })), pendingUpdateCount: k, rebootRequired: pick([true, false, null]) }])),
    };
  });
  await prisma.endpointInventory.createMany({ data: inv });
  await prisma.rustdeskNode.createMany({ data: rows.filter(() => rnd() < 0.7).map((r, k) => ({ tenantId: tenant.id, endpointId: r.id, rustdeskId: String(970000000 + Math.floor(rnd() * 9_000_000) + k), version: pick(['1.3.9', '1.4.0', '1.4.5', 'nightly']) })) });
  const alerts = [];
  for (const r of rows) {
    const k = pick([0, 0, 0, 1, 2]);
    for (let j = 0; j < k; j++) alerts.push({ tenantId: tenant.id, customerId: biz.id, endpointId: r.id, siteId: r.siteId, ruleKey: `fl-${sfx}`, kind: 'DISK_FREE', dedupKey: `fl:${sfx}:${r.id}:${j}`, severity: pick(['CRITICAL', 'WARNING', 'INFO']), state: pick(['OPEN', 'ACKNOWLEDGED', 'RESOLVED']), title: 'Disk', detail: {}, firstSeenAt: new Date(now - DAY), lastSeenAt: new Date(now - HOUR) });
  }
  if (alerts.length) await prisma.monitorAlert.createMany({ data: alerts });
  for (const [gi, gname] of ['Alpha', 'beta', 'Gamma'].entries()) {
    const g = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: biz.id, name: `${gname} ${tag}`, kind: 'STATIC' } });
    created.groups.push(g.id);
    const members = rows.filter((_, i) => (i + gi) % 3 !== 0).map((r) => ({ endpointGroupId: g.id, endpointId: r.id }));
    await prisma.endpointGroupMember.createMany({ data: members });
  }
  return rows;
}

async function user(email, data = {}) {
  const u = await prisma.user.create({ data: { email, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: 'FL', lastName: 'e2e', status: 'ACTIVE', ...data } });
  created.users.push(u.id);
  return u;
}

// ── 1. The device list ──────────────────────────────────────────────────────
const SORTS = ['online', 'name', 'business', 'site', 'os', 'lastSeen', 'agent', 'user', 'cpu', 'memory', 'disk', 'patches', 'alerts', 'health', 'warranty'];

async function listSection() {
  section('1. The device list: the page chosen first, then its rows — the same page as one statement');
  const now = Date.now();
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `FL A ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `FL B ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const sitesA = await Promise.all(['North', 'south', 'East'].map((n) => prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${n} ${sfx}` } })));
  const sitesB = [await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `Only ${sfx}` } })];
  const rowsA = await seedFleet(A, sitesA, 420, `FA${sfx}`, now);
  await seedFleet(B, sitesB, 90, `FB${sfx}`, now);
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const admin = await user(`fl-admin-${sfx}@test.invalid`, { isPlatformAdmin: true });
  const owner = await user(`fl-owner-${sfx}@test.invalid`);
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  const tech = await user(`fl-tech-${sfx}@test.invalid`);
  const granted = rowsA.filter((_, i) => i % 3 !== 1).map((r) => r.id);
  const alertGranted = granted.filter((_, i) => i % 2 === 0);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view'], endpointIds: granted } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['monitoring:alerts'], endpointIds: alertGranted } });
  startApi();
  await waitUp();
  const s = { admin: await login(admin.email), owner: await login(owner.email), tech: await login(tech.email) };

  // Phase one, as each person's visibility gives it (the same customer, not archived; the technician's grant).
  const visibleA = (await prisma.endpoint.findMany({ where: { customerId: A.id, status: { not: 'ARCHIVED' } }, select: { id: true } })).map((r) => r.id);
  const grantSet = new Set(granted);
  const actors = [
    { who: 'a Platform Admin (one customer)', s: s.admin, base: { businessId: A.id }, ids: visibleA, alertIds: null },
    { who: 'the Business Owner', s: s.owner, base: {}, ids: visibleA, alertIds: null },
    { who: 'a technician whose grant names two thirds of the computers, alerts on half of those', s: s.tech, base: {}, ids: visibleA.filter((id) => grantSet.has(id)), alertIds: alertGranted },
  ];
  const FILTERS = [{}, { alerts: 'any' }, { alerts: 'critical' }, { patches: 'pending' }, { patches: 'current' }, { patches: 'unknown' }, { restartPending: 'true' }, { rustdeskMin: '1.4.0' }];
  for (const a of actors) {
    let compared = 0, bad = null;
    const cases = [];
    for (const sort of SORTS) for (const dir of ['asc', 'desc']) cases.push({ sort, dir, f: {}, page: 1, pageSize: 50 });
    for (const f of FILTERS) cases.push({ sort: 'online', dir: 'asc', f, page: 1, pageSize: 25 }, { sort: 'name', dir: 'desc', f, page: 2, pageSize: 25 });
    for (const page of [2, 3, 5]) cases.push({ sort: 'online', dir: 'asc', f: {}, page, pageSize: 50 }, { sort: 'patches', dir: 'desc', f: {}, page, pageSize: 100 });
    cases.push({ sort: 'name', dir: 'asc', f: {}, page: 1, pageSize: 200 }, { sort: 'name', dir: 'asc', f: {}, page: 99, pageSize: 50 });
    for (const c of cases) {
      const r = await req(`/endpoints/list?${new URLSearchParams({ ...a.base, sort: c.sort, dir: c.dir, page: String(c.page), pageSize: String(c.pageSize), ...c.f })}`, a.s);
      if (r.status !== 200) { bad = `${J(c)}: ${msg(r)}`; break; }
      const ids = a.ids;
      const total = (await reference(ids, c.f, a.alertIds, c.sort, c.dir, 1, 0))[0]?.total ?? 0n;
      const pages = Math.max(1, Math.ceil(Number(total) / c.pageSize));
      const page = Math.min(c.page, pages);
      const want = await reference(ids, c.f, a.alertIds, c.sort, c.dir, c.pageSize, (page - 1) * c.pageSize);
      const got = r.data.rows;
      const same = r.data.total === Number(total) && r.data.page === page && got.length === want.length
        && got.every((x, i) => x.id === want[i].id && J((x.groups ?? []).map((g) => g.id)) === J((want[i].groups ?? []).map((g) => g.id)));
      if (!same) { bad = `${J(c)}: got ${r.data.total}/${r.data.page} ${J(got.slice(0, 5).map((x) => x.id))} want ${Number(total)}/${page} ${J(want.slice(0, 5).map((x) => x.id))}`; break; }
      compared++;
    }
    check(!bad && compared === cases.length, `${a.who}: ${compared} pages (every sort both ways, ${FILTERS.length - 1} filters, later pages, past the last) are the 0.178 statement's rows, order and total`, bad ?? '');
    // The export is every row of the view, in the list's order.
    const r = await req(`/endpoints/list/export.csv?${new URLSearchParams({ ...a.base, sort: 'name', dir: 'desc' })}`, a.s);
    const want = await reference(a.ids, {}, a.alertIds, 'name', 'desc', EXPORT_MAX_ROWS + 1, 0);
    const lines = typeof r.body === 'string' ? r.body.replace(/^\uFEFF/, '').split('\r\n').filter(Boolean) : [];
    check(r.status === 200 && lines.length - 1 === want.length, `${a.who}: the CSV export has the view's ${want.length} rows`, `${r.status} ${lines.length - 1}`);
  }
  // The map counts every visible computer and reads only those with an address (0.179). This test API loads no
  // GeoIP database, so nothing is located: every computer, with an address or without, is counted as unlocatable.
  for (const a of actors) {
    const r = await req(`/dashboard/map?${new URLSearchParams(a.base)}`, a.s);
    const active = (await prisma.endpoint.count({ where: { id: { in: a.ids }, status: 'ACTIVE' } }));
    check(r.status === 200 && r.data?.total === active && r.data?.unlocatable === active && r.data?.located === 0 && (r.data?.points ?? []).length === 0,
      `${a.who}: the map counts the ${active} visible computers, addresses or not`, msg(r));
  }
  // A technician never sees a computer the grant leaves out, on any page.
  const all = [];
  for (let p = 1; p <= 3; p++) { const r = await req(`/endpoints/list?sort=name&dir=asc&page=${p}&pageSize=200`, s.tech); all.push(...(r.data?.rows ?? []).map((x) => x.id)); }
  check(all.length > 0 && all.every((id) => grantSet.has(id)), `the technician's ${all.length} rows are all granted computers`);
  // Alerts stay their own permission: a person who may not see them cannot sort by health.
  const u = await user(`fl-user-${sfx}@test.invalid`);
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const su = await login(u.email);
  const h = await req('/endpoints/list?sort=health&dir=desc', su);
  check(h.status === 403 && code(h) === 'NOT_ALLOWED', 'sorting by health without monitoring:alerts is still refused', msg(h));
  await stopApi();
}

// ── 2. Refused before the read ──────────────────────────────────────────────
async function refusalSection() {
  section('2. An oversized report or export is refused before it is read');
  const now = Date.now();
  const R = await prisma.customer.create({ data: { tenantId: tenant.id, name: `FL R ${sfx}` } });
  created.businesses.push(R.id);
  const big = await prisma.site.create({ data: { tenantId: tenant.id, customerId: R.id, name: `Big ${sfx}` } });
  const small = await prisma.site.create({ data: { tenantId: tenant.id, customerId: R.id, name: `Small ${sfx}` } });
  const N = EXPORT_MAX_ROWS + 1;
  const t0 = performance.now();
  const eps = Array.from({ length: N }, (_, i) => ({
    id: `fr${sfx}e${String(i).padStart(6, '0')}`, tenantId: tenant.id, customerId: R.id, siteId: i < 300 ? small.id : big.id,
    name: `FR${sfx}-${i}`, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: i % 2 === 0, isManaged: true, accessMode: 'COMPANY_WIDE',
    lastSeenAt: new Date(now - (i % 50) * MIN),
  }));
  for (let i = 0; i < N; i += 2000) await prisma.endpoint.createMany({ data: eps.slice(i, i + 2000) });
  // 50,001 offline alerts in the last 30 days (both alert reports over their cap); 20,000 of them in the last day
  // (alert frequency for one day under its cap, its export over the export's); none on the small site.
  const A_N = ALERT_ROWS_MAX + 1;
  const alerts = Array.from({ length: A_N }, (_, i) => {
    const e = eps[300 + (i % (N - 300))];
    const recent = i < 20_000;
    const at = new Date(now - (recent ? (1 + (i % 600)) * MIN : (2 + (i % 25)) * DAY));
    return { tenantId: tenant.id, customerId: R.id, endpointId: e.id, siteId: e.siteId, ruleKey: `fl-${sfx}`, kind: 'OFFLINE', dedupKey: `fr:${sfx}:${i}`, severity: 'WARNING', state: 'RESOLVED', title: 'Offline', detail: {}, firstSeenAt: at, lastSeenAt: at, resolvedAt: new Date(at.getTime() + 10 * MIN), resolveNote: 'Cleared: back online.' };
  });
  for (let i = 0; i < A_N; i += 5000) await prisma.monitorAlert.createMany({ data: alerts.slice(i, i + 5000) });
  console.log(`  seeded ${N} computers and ${A_N} alerts in ${((performance.now() - t0) / 1000).toFixed(1)} s`);
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const owner = await user(`fl-rowner-${sfx}@test.invalid`);
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: R.id, roleId: roleOwner.id } });
  startApi();
  await waitUp();
  const s = await login(owner.email);
  const exported = () => prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', customerId: R.id } });
  const before = await exported();
  const EXPORT_MSG = `This report has more than ${EXPORT_MAX_ROWS} rows. Narrow it with a customer, site or shorter period and export again.`;
  const timed = async (p) => { const t = performance.now(); const r = await req(p, s); return { r, ms: performance.now() - t }; };
  for (const report of ['patch-compliance', 'agent-coverage', 'warranty', 'endpoint-health']) {
    const { r, ms } = await timed(`/reports/${report}/export.csv`);
    check(r.status === 400 && code(r) === 'EXPORT_TOO_LARGE' && message(r) === EXPORT_MSG, `${report} export of ${N} devices: 400 EXPORT_TOO_LARGE, the same message (${ms.toFixed(0)} ms)`, msg(r));
  }
  {
    const { r, ms } = await timed('/endpoints/list/export.csv');
    check(r.status === 400 && code(r) === 'EXPORT_TOO_LARGE' && /more than 10000 devices/.test(message(r) ?? ''), `device list export of ${N} devices: 400 EXPORT_TOO_LARGE (${ms.toFixed(0)} ms)`, msg(r));
  }
  {
    const { r, ms } = await timed('/reports/alert-frequency?days=30');
    check(r.status === 400 && code(r) === 'REPORT_TOO_LARGE' && message(r) === `More than ${ALERT_ROWS_MAX} alerts were raised in this period. Choose a shorter period or one customer.`, `alert frequency over ${A_N} alerts: 400 REPORT_TOO_LARGE, the same message (${ms.toFixed(0)} ms)`, msg(r));
    const x = await timed('/reports/alert-frequency/export.csv?days=30');
    check(x.r.status === 400 && code(x.r) === 'REPORT_TOO_LARGE', `its export: the report's own refusal first (${x.ms.toFixed(0)} ms)`, msg(x.r));
    const o = await timed('/reports/offline-time?days=30');
    check(o.r.status === 400 && code(o.r) === 'REPORT_TOO_LARGE' && message(o.r) === `More than ${ALERT_ROWS_MAX} offline alerts fall in this period. Choose a shorter period or one customer.`, `offline time over ${A_N} offline alerts: 400 REPORT_TOO_LARGE, the same message (${o.ms.toFixed(0)} ms)`, msg(o.r));
    const d = await timed('/reports/alert-frequency/export.csv?days=1');
    check(d.r.status === 400 && code(d.r) === 'EXPORT_TOO_LARGE' && message(d.r) === EXPORT_MSG, `alert frequency export of one day (20,000 alerts): under the report's cap, over the export's: 400 EXPORT_TOO_LARGE (${d.ms.toFixed(0)} ms)`, msg(d.r));
    const ok = await timed('/reports/alert-frequency?days=1');
    check(ok.r.status === 200 && ok.r.data?.totals?.raised === 20_000, `the same day as a report is under its cap and answers: ${ok.r.data?.totals?.raised} alerts (${ok.ms.toFixed(0)} ms)`, msg(ok.r));
  }
  check((await exported()) === before, 'nothing was exported: no REPORT_EXPORTED row for any refusal');
  // Under the caps the count refuses nothing: a site of 300 computers exports every one, and is audited.
  for (const report of ['patch-compliance', 'endpoint-health']) {
    const r = await req(`/reports/${report}/export.csv?siteId=${small.id}`, s);
    const lines = typeof r.body === 'string' ? r.body.replace(/^\uFEFF/, '').split('\r\n').filter(Boolean) : [];
    check(r.status === 200 && lines.length - 1 === 300, `${report} export of one site: its 300 computers`, `${r.status} ${lines.length - 1}`);
  }
  const e = await req(`/reports/alert-frequency/export.csv?days=30&siteId=${small.id}`, s);
  check(e.status === 200, 'alert frequency export of a site with no alerts answers (an empty file)', msg(e));
  check((await exported()) === before + 3, 'and those three are audited, as before');
  await stopApi();
  // 0162 (perf.alert-delete-cost): deleting an alert sets its children's parentId null; with "parentId" indexed that is
  // one index probe per row. Before it, each deleted row scanned the table (over ten minutes for these on a scratch database).
  const td = performance.now();
  const gone = await prisma.monitorAlert.deleteMany({ where: { ruleKey: `fl-${sfx}`, customerId: R.id } });
  const dms = performance.now() - td;
  check(gone.count === A_N && dms < 120_000, `the ${A_N} alerts deleted in ${(dms / 1000).toFixed(1)} s (0162's index on parentId)`, `${gone.count} in ${dms.toFixed(0)} ms`);
}

try {
  tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  await listSection();
  await refusalSection();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e)); console.error(e);
  if (api?.log) console.error(api.log.slice(-2000));
} finally {
  await stopApi();
  try {
    await prisma.monitorAlert.deleteMany({ where: { ruleKey: `fl-${sfx}` } });
    await prisma.endpointGroupMember.deleteMany({ where: { endpointGroupId: { in: created.groups } } });
    await prisma.endpointGroup.deleteMany({ where: { id: { in: created.groups } } });
    for (const b of created.businesses) {
      await prisma.technicianAssignment.deleteMany({ where: { customerId: b } });
      await prisma.membership.deleteMany({ where: { customerId: b } });
      await prisma.endpoint.deleteMany({ where: { customerId: b } });
      await prisma.site.deleteMany({ where: { customerId: b } });
      await prisma.customer.delete({ where: { id: b } }).catch(() => {});
    }
    for (const u of created.users) {
      await prisma.userNavItem.deleteMany({ where: { userId: u } }).catch(() => {});
      await prisma.userNavPreference.deleteMany({ where: { userId: u } }).catch(() => {});
    }
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e?.message ?? e); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
