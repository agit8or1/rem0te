#!/usr/bin/env node
/**
 * The console at fleet size, measured (0.108, UX P1-16; directive §25): the
 * figures in docs/server-sizing.md, "The console at 1,200 and 5,000 devices".
 *
 * It starts the API from dist/ over HTTP (every sweep off) against
 * DATABASE_URL, which must name a scratch or test database, and:
 *
 *   1. creates BENCH_DEVICES synthetic devices (default 1200) over one
 *      customer per 30 devices with two sites each: inventory with Windows
 *      Update facts, disk space and an 80-entry software list (a real
 *      inventory carries one, so a list route that selects it shows up),
 *      RustDesk nodes, tags, and open alerts on about one device in twelve
 *      plus resolved history;
 *   2. signs in as a synthetic Platform Admin, who sees everything (the
 *      worst case for every list);
 *   3. times, BENCH_ROUNDS times after one warm-up, the reads each main page
 *      makes: what the shell asks on every page, then the dashboard, the
 *      device list (default sort, search, a filter, sorting by health), the
 *      alerts page, three reports, the search palette and the customers
 *      list. Median, worst and response size, measured at the client, as
 *      the browser waits for them.
 *
 * It removes every fixture at the end (audit rows excepted: sealed).
 *
 * What it does not measure: rendering in a browser. The console draws at
 * most 200 rows of any list, so its cost does not grow with the fleet; the
 * reads do.
 *
 * Run (port 4141 by default):
 *   DATABASE_URL=…/rem0te_<x>_test BENCH_DEVICES=5000 node scripts/bench-console.mjs
 * BENCH_OUT=<file> also writes the results as JSON. BENCH_KEEP=1 leaves the
 * fixtures for profiling and prints their tag; BENCH_CLEANUP=<tag> removes
 * them and does nothing else.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, URLSearchParams } from 'node:url';
import { performance } from 'node:perf_hooks';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.BENCH_API_PORT ?? 4141);
if ([3000, 3001, 3201, 3202, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const N = Math.max(100, Math.min(20_000, Number(process.env.BENCH_DEVICES ?? 1200)));
const ROUNDS = Math.max(3, Math.min(30, Number(process.env.BENCH_ROUNDS ?? 7)));
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const TAG = process.env.BENCH_CLEANUP && /^CB[0-9a-f]{6}$/.test(process.env.BENCH_CLEANUP) ? process.env.BENCH_CLEANUP : `CB${sfx}`;
const PW = 'bench-console-password-1';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off',
  AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', STALE_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', METRIC_SWEEP: 'off',
  TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', WARRANTY_SWEEP: 'off', SSO_SESSION_SWEEP: 'off',
  TERMINAL_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off',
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

const created = { customers: [], users: [] };
const SOFTWARE = Array.from({ length: 80 }, (_, i) => ({ name: `Synthetic Application ${i}`, version: `${1 + (i % 9)}.${i % 7}.${i}`, publisher: `Publisher ${i % 13}`, installedOn: '2026-01-15' }));
const UPDATES = [{ title: '2026-11 Cumulative Update for Windows 11', kb: 'KB5099001', severity: 'Important' }, { title: 'Security Intelligence Update', kb: 'KB2267602', severity: null }];

async function fixtures() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const C = Math.max(2, Math.round(N / 30));
  const customers = [];
  for (let c = 0; c < C; c++) customers.push(await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Customer ${String(c).padStart(3, '0')}` } }));
  created.customers.push(...customers.map((c) => c.id));
  const sites = [];
  for (const c of customers) for (const s of ['HQ', 'Branch']) sites.push(await prisma.site.create({ data: { tenantId: tenant.id, customerId: c.id, name: `${s} ${c.name.slice(-3)}` } }));
  const now = Date.now();
  const rows = Array.from({ length: N }, (_, i) => {
    const site = sites[i % sites.length];
    const silent = i % 17 === 0, stale = i % 11 === 0;
    return {
      id: `${TAG.toLowerCase()}ep${String(i).padStart(6, '0')}`, tenantId: tenant.id, customerId: site.customerId, siteId: site.id,
      name: `${TAG}-PC${String(i).padStart(5, '0')}`, hostname: `${TAG}-pc${i}`.toLowerCase(), platform: ['Windows', 'Windows', 'Windows', 'Windows', 'Linux', 'macOS'][i % 6],
      osVersion: i % 3 ? 'Windows 11 Pro' : 'Windows 10 Pro', status: 'ACTIVE', isOnline: !silent && !stale, isManaged: true, accessMode: 'COMPANY_WIDE',
      lastSeenAt: new Date(now - (silent ? (8 + (i % 20)) * 86_400_000 : stale ? 3 * 3600_000 : 60_000)),
      agentVersion: i % 23 === 0 ? null : '0.106.0', updateChannel: i % 23 === 0 ? null : 'signed',
    };
  });
  for (let i = 0; i < N; i += 500) {
    const part = rows.slice(i, i + 500);
    await prisma.endpoint.createMany({ data: part });
    await prisma.endpointInventory.createMany({ data: part.map((r, k) => {
      const n = i + k, win = r.platform === 'Windows';
      return {
        endpointId: r.id, loggedOnUser: `user${n % 300}`, osCaption: win ? `Microsoft ${r.osVersion}` : r.platform, cpuModel: 'Synthetic CPU', cpuCores: 4, memoryTotalMb: 16384, memoryFreeMb: 6000,
        systemDiskTotalMb: 256_000, systemDiskFreeMb: n % 29 === 0 ? 9_000 : n % 13 === 0 ? 20_000 : 120_000, lastBootAt: new Date(now - (n % 40) * 86_400_000),
        software: SOFTWARE, softwareCount: SOFTWARE.length,
        ...(win && n % 31 !== 0 ? { updatesCheckedAt: new Date(now - (n % 19 === 0 ? 20 : 1) * 86_400_000), pendingUpdates: n % 4 === 0 ? UPDATES : [], pendingUpdateCount: n % 4 === 0 ? UPDATES.length : 0, rebootRequired: n % 9 === 0 } : {}),
      };
    }) });
    await prisma.rustdeskNode.createMany({ data: part.map((r, k) => ({ tenantId: tenant.id, endpointId: r.id, rustdeskId: String(800000000 + i + k), version: ['1.3.9', '1.4.0', '1.4.5'][(i + k) % 3] })) });
    await prisma.endpointTag.createMany({ data: part.map((r, k) => ({ endpointId: r.id, tag: `t${(i + k) % 25}` })) });
  }
  const alerts = [];
  let a = 0;
  for (const r of rows) {
    const n = a++;
    const base = { tenantId: tenant.id, customerId: r.customerId, endpointId: r.id, siteId: r.siteId, detail: {} };
    if (n % 12 === 0) alerts.push({ ...base, ruleKey: 'disk-free', kind: 'DISK_FREE', dedupKey: `cb:${sfx}:o${n}`, severity: n % 36 === 0 ? 'CRITICAL' : 'WARNING', title: `Disk on ${r.name}`, firstSeenAt: new Date(now - (n % 72) * 3600_000), lastSeenAt: new Date(now - 60_000) });
    for (let h = 0; h < 2; h++) alerts.push({ ...base, ruleKey: 'cpu-high', kind: 'CPU_HIGH', dedupKey: `cb:${sfx}:r${n}:${h}`, severity: 'WARNING', title: `CPU on ${r.name}`, firstSeenAt: new Date(now - (2 + h * 5 + (n % 20)) * 86_400_000), lastSeenAt: new Date(now - (2 + h * 5 + (n % 20)) * 86_400_000), state: 'RESOLVED', resolvedAt: new Date(now - (2 + h * 5 + (n % 20)) * 86_400_000 + 1_800_000), resolveNote: 'Cleared: the monitor reads normal again.' });
  }
  for (let i = 0; i < alerts.length; i += 1000) await prisma.monitorAlert.createMany({ data: alerts.slice(i, i + 1000) });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin = await prisma.user.create({ data: { email: `cb-admin-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Bench', lastName: 'Admin', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  return { customers, sites, rows, admin, open: alerts.filter((x) => !x.state).length, resolved: alerts.filter((x) => x.state).length };
}

async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login: ${r.status} ${await r.text()}`);
  return `access_token=${m[1]}`;
}

const stats = (xs) => { const s = [...xs].sort((x, y) => x - y); return { median: s[Math.floor(s.length / 2)], worst: s[s.length - 1] }; };
async function measure(cookie, p) {
  const one = async () => {
    const t = performance.now();
    const r = await fetch(`${API}${p}`, { headers: { cookie } });
    const body = await r.arrayBuffer();
    return { ms: performance.now() - t, status: r.status, bytes: body.byteLength };
  };
  const warm = await one();
  if (warm.status !== 200) throw new Error(`GET ${p}: HTTP ${warm.status}`);
  const xs = [];
  for (let i = 0; i < ROUNDS; i++) xs.push((await one()).ms);
  return { ...stats(xs), bytes: warm.bytes };
}

async function cleanup() {
  if (process.env.BENCH_KEEP === '1' && !process.env.BENCH_CLEANUP) { console.log(`\nfixtures kept: BENCH_CLEANUP=${TAG} removes them`); return; }
  if (process.env.BENCH_CLEANUP) {
    created.customers.push(...(await prisma.customer.findMany({ where: { name: { startsWith: `${TAG} Customer ` } }, select: { id: true } })).map((c) => c.id));
    created.users.push(...(await prisma.user.findMany({ where: { email: `cb-admin-${TAG.slice(2)}@test.invalid` }, select: { id: true } })).map((u) => u.id));
  }
  const ids = created.customers;
  if (ids.length) {
    await prisma.monitorAlert.deleteMany({ where: { customerId: { in: ids } } });
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    for (let i = 0; i < eps.length; i += 1000) {
      const part = eps.slice(i, i + 1000);
      await prisma.endpointTag.deleteMany({ where: { endpointId: { in: part } } });
      await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: part } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: part } } });
      await prisma.endpointMonitorState.deleteMany({ where: { endpointId: { in: part } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: part } } });
    }
    await prisma.site.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
  }
  for (const u of created.users) {
    await prisma.userNavItem.deleteMany({ where: { userId: u } }).catch(() => {});
    await prisma.userNavPreference.deleteMany({ where: { userId: u } }).catch(() => {});
    await prisma.user.delete({ where: { id: u } }).catch(() => {});
  }
}

async function main() {
  const t0 = performance.now();
  const f = await fixtures();
  console.log(`fixtures: ${N} devices, ${f.customers.length} customers, ${f.sites.length} sites, ${f.open} open and ${f.resolved} resolved alerts (${((performance.now() - t0) / 1000).toFixed(0)} s)`);
  startApi();
  await waitUp();
  const cookie = await login(f.admin.email);
  const dev = (q) => `/endpoints/list?${new URLSearchParams({ sort: 'online', dir: 'asc', page: '1', pageSize: '50', ...q })}`;
  const PAGES = [
    ['Every page (the shell)', [
      ['Signed-in user', '/auth/me'], ['Tasks (task watcher)', '/tasks/mine'], ['Chat inbox', '/chat/inbox'],
      ['Alerts bell', '/monitoring/alerts?state=active&severity=critical&limit=10'], ['Menu preferences', '/me/navigation'],
    ]],
    ['Dashboard', [['Overview', '/dashboard/overview'], ['Map', '/dashboard/map']]],
    ['Devices', [
      ['First page, default sort (50 rows)', dev({})], ['Search by name', dev({ search: `${TAG}-PC0012` })],
      ['Filter: offline', dev({ online: 'offline' })], ['Sort by health', dev({ sort: 'health', dir: 'desc' })],
      ['200 rows', dev({ pageSize: '200' })], ['Saved views', '/device-views'], ['Groups', '/device-groups'],
    ]],
    ['Alerts', [['Summary', '/monitoring/summary'], ['Active alerts (100)', '/monitoring/alerts?state=active&limit=100']]],
    ['Reports', [
      ['Device health', '/reports/endpoint-health'], ['Patch compliance', '/reports/patch-compliance'],
      ['Agent coverage', '/reports/agent-coverage'], ['Alert frequency, 30 days', '/reports/alert-frequency?days=30'],
    ]],
    ['Elsewhere', [['Search palette', `/search?q=${encodeURIComponent(`${TAG}-PC001`)}`], ['Customers', '/businesses'], ['Onboarding', '/onboarding']]],
  ];
  const results = [];
  for (const [page, reads] of PAGES) {
    console.log(`\n${page}`);
    for (const [label, p] of reads) {
      const m = await measure(cookie, p);
      results.push({ page, label, path: p.replace(TAG, '<tag>'), ...m });
      console.log(`  ${label.padEnd(36)} median ${m.median.toFixed(0).padStart(5)} ms  worst ${m.worst.toFixed(0).padStart(5)} ms  ${(m.bytes / 1024).toFixed(1).padStart(8)} KB`);
    }
  }
  if (process.env.BENCH_OUT) writeFileSync(process.env.BENCH_OUT, JSON.stringify({ devices: N, customers: f.customers.length, rounds: ROUNDS, openAlerts: f.open, resolvedAlerts: f.resolved, results }, null, 2) + '\n');
}

let code = 0;
try { if (!process.env.BENCH_CLEANUP) await main(); } catch (e) { console.error(e); code = 1; } finally {
  await stopApi();
  await cleanup().catch((e) => { console.error('cleanup:', e); code = 1; });
  await prisma.$disconnect();
}
process.exit(code);
