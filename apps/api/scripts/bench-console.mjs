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
 * BENCH_OUT=<file> also writes the results as JSON.
 *
 * 0.248 (ops.capacity-matrix, scripts/capacity-matrix.mjs): BENCH_CUSTOMERS
 * sets the number of customers (default one per 30 devices), BENCH_EXACT=1
 * makes each BENCH_ONLY entry name one read exactly ("page: label") instead
 * of a fragment, and the JSON carries the database's size before and after
 * the fixtures and the API's CPU time over the timed reads. SIGTERM (the
 * harness's low-memory abort) stops the API and removes the fixtures. BENCH_KEEP=1 leaves the
 * fixtures for profiling and prints their tag; BENCH_CLEANUP=<tag> removes
 * them and does nothing else.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createWriteStream, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, URLSearchParams } from 'node:url';
import { performance } from 'node:perf_hooks';

const here = path.dirname(fileURLToPath(import.meta.url));
// 0.179 (perf.*-large): BENCH_DIST names another build, so a baseline and a
// change are timed against the same fixtures.
const dist = process.env.BENCH_DIST ? path.resolve(process.env.BENCH_DIST) : path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.BENCH_API_PORT ?? 4141);
if ([3000, 3001, 3201, 3202, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
// 0.174 (perf.scale-10k): up to 25,000 devices, and p50 / p95 over BENCH_ROUNDS (default 20).
const N = Math.max(100, Math.min(25_000, Number(process.env.BENCH_DEVICES ?? 1200)));
const ROUNDS = Math.max(3, Math.min(40, Number(process.env.BENCH_ROUNDS ?? 20)));
/** Export routes allow 10 a minute (RateLimit(10)): one warm-up and this many timed. */
const EXPORT_ROUNDS = Math.max(3, Math.min(9, Number(process.env.BENCH_EXPORT_ROUNDS ?? 8)));
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const TAG_ARG = process.env.BENCH_CLEANUP ?? process.env.BENCH_REUSE;
const TAG = TAG_ARG && /^CB[0-9a-f]{6}$/.test(TAG_ARG) ? TAG_ARG : `CB${sfx}`;
/** 0.179: BENCH_REUSE=<tag> times the fixtures a BENCH_KEEP=1 run left, and keeps them. */
const REUSE = !!process.env.BENCH_REUSE && TAG === process.env.BENCH_REUSE;
if (process.env.BENCH_REUSE && !REUSE) { console.error('BENCH_REUSE must be a tag a BENCH_KEEP=1 run printed (CB + six hex digits).'); process.exit(2); }
/** 0.179: BENCH_SNAPSHOT=<dir> writes every read's answer there, generatedAt left out, so two builds' answers can be compared. */
const SNAPSHOT = process.env.BENCH_SNAPSHOT ? path.resolve(process.env.BENCH_SNAPSHOT) : null;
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
  // 0.179: BENCH_API_LOG=<file> keeps the API's output (a profiling build's query timings) instead of the last few KB.
  if (process.env.BENCH_API_LOG) {
    const out = createWriteStream(process.env.BENCH_API_LOG);
    api.stdout.pipe(out); api.stderr.pipe(out);
    const trim = () => { if (api.log.length > 65_536) api.log = api.log.slice(-32_768); };
    api.stdout.on('data', trim); api.stderr.on('data', trim);
  }
}
/** The API's peak resident memory (VmHWM), read from /proc while it still runs. */
function apiPeakRssMb() {
  try { const m = readFileSync(`/proc/${api.pid}/status`, 'utf8').match(/VmHWM:\s+(\d+) kB/); return m ? Math.round(Number(m[1]) / 1024) : null; } catch { return null; }
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}

const created = { customers: [], users: [] };
/** The first six Windows controls of the compiled catalog: real ids, categories and severities, as the CHECKs require. */
const FINDING_CONTROLS = createRequire(import.meta.url)(path.join(dist, 'security-center', 'controls.js')).CONTROLS
  .filter((c) => c.platform === 'windows').slice(0, 6).map((c) => ({ id: c.id, category: c.category, severity: c.severity }));
const SOFTWARE = Array.from({ length: 80 }, (_, i) => ({ name: `Synthetic Application ${i}`, version: `${1 + (i % 9)}.${i % 7}.${i}`, publisher: `Publisher ${i % 13}`, installedOn: '2026-01-15' }));
const UPDATES = [{ title: '2026-11 Cumulative Update for Windows 11', kb: 'KB5099001', severity: 'Important' }, { title: 'Security Intelligence Update', kb: 'KB2267602', severity: null }];

async function fixtures() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  // 0.248: BENCH_CUSTOMERS (the capacity matrix's 1,200 across 60), else one per 30 devices.
  const C = process.env.BENCH_CUSTOMERS ? Math.max(1, Math.min(N, Number(process.env.BENCH_CUSTOMERS) || 1)) : Math.max(2, Math.round(N / 30));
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
    // 0.174: six security findings per Windows device, so the Center's reads and the PDF have rows to judge.
    await prisma.endpointSecurityFinding.createMany({ data: part.filter((r) => r.platform === 'Windows').flatMap((r, k) => FINDING_CONTROLS.map((c, j) => ({
      endpointId: r.id, tenantId: tenant.id, customerId: r.customerId, controlId: c.id, category: c.category, severity: c.severity,
      status: (i + k + j) % 7 === 0 ? 'fail' : (i + k + j) % 11 === 0 ? 'unknown' : 'pass', evidence: 'Synthetic evidence.', basis: {}, fingerprint: createHash('sha256').update(`${r.id}:${c.id}`).digest('hex'),
      method: 'baseline_v1', checkedAt: new Date(now - ((i + k) % 3) * 86_400_000), statusSince: new Date(now - 7 * 86_400_000),
    }))) });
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

/**
 * 0.179: the fixtures a BENCH_KEEP=1 run left, as fixtures() returned them.
 * Heartbeats that were fresh when they were written are made fresh again
 * (60 s old), so a later run sees the same online, silent and offline
 * devices; nothing else is touched.
 */
async function reused() {
  const customers = await prisma.customer.findMany({ where: { name: { startsWith: `${TAG} Customer ` } }, orderBy: { name: 'asc' } });
  const admin = await prisma.user.findFirst({ where: { email: `cb-admin-${TAG.slice(2)}@test.invalid` } });
  const n = await prisma.endpoint.count({ where: { id: { startsWith: `${TAG.toLowerCase()}ep` } } });
  if (!customers.length || !admin || n !== N) throw new Error(`BENCH_REUSE=${TAG}: ${customers.length} customers, ${n} devices (BENCH_DEVICES says ${N}), admin ${admin ? 'found' : 'missing'}`);
  await prisma.$executeRaw`UPDATE "Endpoint" SET "lastSeenAt" = now() - interval '60 seconds' WHERE id LIKE ${`${TAG.toLowerCase()}ep%`} AND "isOnline" AND "lastSeenAt" > now() - interval '2 hours'`;
  const alerts = await prisma.monitorAlert.groupBy({ by: ['state'], where: { customerId: { in: customers.map((c) => c.id) } }, _count: { _all: true } });
  const resolved = alerts.filter((x) => x.state === 'RESOLVED').reduce((k, x) => k + x._count._all, 0);
  const all = alerts.reduce((k, x) => k + x._count._all, 0);
  return { customers, sites: await prisma.site.findMany({ where: { customerId: { in: customers.map((c) => c.id) } } }), admin, open: all - resolved, resolved };
}

/**
 * 0.199 (perf.reports-large): BENCH_OFFLINE_EPISODES=1 adds OFFLINE monitor
 * alerts, so the offline time report has episodes to read (the generator above
 * writes none, and until 0.199 that report was timed over an empty period).
 * Written the way MonitoringService raises and clears them: detail.lastSeenAt
 * the heartbeat before the silence, a reconnect resolves with "Cleared…".
 * One device in four has two episodes in the last 30 days (one ended by a
 * reconnect, one by a person, overlapping a third for one device in twelve);
 * every agent-silent device (one in 17) has one still open; one in eight has
 * one that ended before the period. Idempotent: a tag that already has OFFLINE
 * alerts gets none. Off by default, so the figures of earlier runs still compare.
 */
async function offlineEpisodes(customers, personId) {
  if (process.env.BENCH_OFFLINE_EPISODES !== '1') return 0;
  const ids = customers.map((c) => c.id);
  if (await prisma.monitorAlert.count({ where: { customerId: { in: ids }, kind: 'OFFLINE' } })) return 0;
  const eps = await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true, tenantId: true, customerId: true, siteId: true, name: true }, orderBy: { id: 'asc' } });
  const now = Date.now(), H = 3_600_000, D = 24 * H;
  const rows = [];
  eps.forEach((e, n) => {
    const base = { tenantId: e.tenantId, customerId: e.customerId, endpointId: e.id, siteId: e.siteId, ruleKey: 'offline', kind: 'OFFLINE', severity: 'CRITICAL', title: `${e.name} is offline` };
    const ep = (k, start, end, how) => ({
      ...base, dedupKey: `cb:off:${e.id}:${k}`, detail: { lastSeenAt: new Date(start - 15 * 60_000).toISOString() },
      firstSeenAt: new Date(start), lastSeenAt: new Date(end ?? now - 60_000),
      ...(end ? { state: 'RESOLVED', resolvedAt: new Date(end), ...(how === 'person' ? { resolvedById: personId, resolveNote: 'Resolved by a technician.' } : { resolveNote: 'Cleared: the computer is reporting again.' }) } : {}),
    });
    if (n % 4 === 0) {
      const a = now - (1 + (n % 27)) * D - (n % 13) * H;
      rows.push(ep('a', a, a + (1 + (n % 9)) * H, 'reconnect'));
      const b = now - (2 + (n % 23)) * D;
      rows.push(ep('b', b, b + (2 + (n % 5)) * H, 'person'));
      if (n % 12 === 0) rows.push(ep('c', b + H, b + 9 * H, 'reconnect'));
    }
    if (n % 17 === 0) rows.push(ep('open', now - (8 + (n % 20)) * D, null));
    if (n % 8 === 0) { const o = now - (35 + (n % 20)) * D; rows.push(ep('old', o, o + 4 * H, 'reconnect')); }
  });
  for (let i = 0; i < rows.length; i += 1000) await prisma.monitorAlert.createMany({ data: rows.slice(i, i + 1000) });
  // The monitors those alerts came from, so the report's coverage has something
  // to decide: an Offline monitor for three customers in four, switched off at
  // every fifth customer's Branch site, and on a device of its own for one
  // device in fifty (one in a hundred and fifty a CPU monitor that takes the
  // same key, which replaces it). All scoped to the fixtures' customers, so the
  // clean-up's customer delete removes them.
  const sites = await prisma.site.findMany({ where: { customerId: { in: ids } }, select: { id: true, customerId: true, name: true }, orderBy: { id: 'asc' } });
  const rule = (scopeKey, scope, kind, enabled) => ({
    scopeKey, ...scope, key: 'offline', kind, name: kind === 'OFFLINE' ? 'Computer offline' : 'CPU in place of offline', enabled, severity: 'WARNING',
    params: kind === 'OFFLINE' ? { minutes: 15 } : { percent: 95, samples: 5 }, createdById: personId,
  });
  const rules = [];
  customers.forEach((c, k) => { if (k % 4 !== 3) rules.push(rule(`b:${c.id}`, { customerId: c.id }, 'OFFLINE', true)); });
  const fifth = new Set(customers.filter((_, k) => k % 5 === 0).map((c) => c.id));
  for (const s of sites) if (fifth.has(s.customerId) && s.name.startsWith('Branch')) rules.push(rule(`s:${s.id}`, { customerId: s.customerId, siteId: s.id }, 'OFFLINE', false));
  eps.forEach((e, n) => { if (n % 50 === 0) rules.push(rule(`e:${e.id}`, { customerId: e.customerId, endpointId: e.id }, n % 150 === 0 ? 'CPU_HIGH' : 'OFFLINE', true)); });
  for (let i = 0; i < rules.length; i += 1000) await prisma.monitorRule.createMany({ data: rules.slice(i, i + 1000) });
  return rows.length;
}

/** A read's answer as compared: JSON with every generatedAt left out, or the text as sent. */
function snapshotText(buf, type) {
  const text = Buffer.from(buf).toString('utf8');
  if (!/json/.test(type ?? '')) return text;
  return JSON.stringify(JSON.parse(text, (k, v) => (k === 'generatedAt' ? undefined : v)), null, 1);
}

async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login: ${r.status} ${await r.text()}`);
  return `access_token=${m[1]}`;
}

/** Nearest-rank percentile of a sorted list. */
const pct = (s, p) => s[Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))];
const stats = (xs) => { const s = [...xs].sort((x, y) => x - y); return { median: pct(s, 50), p95: pct(s, 95), worst: s[s.length - 1], samples: s.length }; };
/**
 * One read, timed at the client. A 429 (the route's own rate limit, or the
 * global 300 a minute) is waited out and asked again, and never timed.
 * `expect` names the status the read should answer (an export over the row cap
 * is a 400 EXPORT_TOO_LARGE, and that refusal is what is measured).
 */
let snapshotName = 'read';
// 0.195: a `|`-separated list of label fragments, matched case-insensitively as
// plain text: not a regular expression built from the environment (Semgrep regex-dos).
const ONLY = process.env.BENCH_ONLY ? process.env.BENCH_ONLY.toLowerCase().split('|').map((s) => s.trim()).filter(Boolean) : null;
const EXACT = process.env.BENCH_EXACT === '1';
async function measure(cookie, p, { rounds = ROUNDS, expect = 200 } = {}) {
  const ok = (st) => (Array.isArray(expect) ? expect.includes(st) : st === expect);
  const one = async () => {
    for (;;) {
      const t = performance.now();
      const r = await fetch(`${API}${p}`, { headers: { cookie } });
      const body = await r.arrayBuffer();
      const ms = performance.now() - t;
      if (r.status === 429) { await sleep(Math.max(1, Number(r.headers.get('retry-after')) || 30) * 1000 + 500); continue; }
      return { ms, status: r.status, bytes: body.byteLength, text: ok(r.status) ? '' : Buffer.from(body).toString('utf8').slice(0, 300), body, type: r.headers.get('content-type') };
    }
  };
  const warm = await one();
  if (!ok(warm.status)) throw new Error(`GET ${p}: HTTP ${warm.status} (expected ${expect}) ${warm.text}`);
  if (SNAPSHOT) writeFileSync(path.join(SNAPSHOT, `${snapshotName}.txt`), `GET ${p.replaceAll(TAG, '<tag>')} → ${warm.status}\n${snapshotText(warm.body, warm.type)}\n`);
  const xs = [];
  for (let i = 0; i < rounds; i++) xs.push((await one()).ms);
  return { ...stats(xs), bytes: warm.bytes, status: warm.status };
}

// Once only: SIGTERM and the normal end may both ask for it.
let cleaning = null;
function cleanup() { cleaning ??= cleanupOnce(); return cleaning; }
async function cleanupOnce() {
  if (REUSE) return;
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

async function dbBytes() {
  const [r] = await prisma.$queryRaw`SELECT pg_database_size(current_database())::bigint AS b`;
  return Number(r.b);
}
/** utime+stime of a process, ms (0.248: the API's CPU over the timed reads). */
function cpuMs(pid) {
  try {
    const f = readFileSync(`/proc/${pid}/stat`, 'utf8');
    const rest = f.slice(f.lastIndexOf(')') + 2).split(' ');
    return ((Number(rest[11]) + Number(rest[12])) * 1000) / CLK_TCK;
  } catch { return null; }
}
const CLK_TCK = Number(execFileSync('getconf', ['CLK_TCK']).toString().trim()) || 100;

async function main() {
  const t0 = performance.now();
  const dbBefore = await dbBytes();
  const f = REUSE ? await reused() : await fixtures();
  const dbAfterFixtures = await dbBytes();
  if (SNAPSHOT) mkdirSync(SNAPSHOT, { recursive: true });
  f.seconds = Math.round((performance.now() - t0) / 1000);
  console.log(`fixtures: ${N} devices, ${f.customers.length} customers, ${f.sites.length} sites, ${f.open} open and ${f.resolved} resolved alerts (${((performance.now() - t0) / 1000).toFixed(0)} s)`);
  const offline = await offlineEpisodes(f.customers, f.admin.id);
  if (offline) console.log(`offline episodes: ${offline} OFFLINE alerts added (BENCH_OFFLINE_EPISODES)`);
  startApi();
  await waitUp();
  const cookie = await login(f.admin.email);
  const dev = (q) => `/endpoints/list?${new URLSearchParams({ sort: 'online', dir: 'asc', page: '1', pageSize: '50', ...q })}`;
  const one = f.customers[Math.floor(f.customers.length / 2)].id;
  const ex = { rounds: EXPORT_ROUNDS };
  // An export over EXPORT_MAX_ROWS (10,000) is refused, never cut: above it the refusal is what is timed.
  const fleetExport = { rounds: EXPORT_ROUNDS, expect: [200, 400] };
  // The alert frequency report refuses a period with more than 50,000 alerts
  // (REPORT_TOO_LARGE, never cut); the 25,000-device fixtures cross it, and
  // the refusal is timed as what a person waits for.
  const capped = { expect: [200, 400] };
  const PAGES = [
    ['Every page (the shell)', [
      ['Signed-in user', '/auth/me'], ['Tasks (task watcher)', '/tasks/mine'], ['Chat inbox', '/chat/inbox'],
      ['Alerts bell', '/monitoring/alerts?state=active&severity=critical&limit=10'], ['Menu preferences', '/me/navigation'],
    ]],
    ['Dashboard (with the work queue)', [['Overview', '/dashboard/overview'], ['Overview, one customer', `/dashboard/overview?businessId=${one}`], ['Map', '/dashboard/map']]],
    ['Fleet list', [
      ['First page, default sort (50 rows)', dev({})], ['Search by name', dev({ search: `${TAG}-PC0012` })],
      ['Filter: offline', dev({ online: 'offline' })], ['Sort by health', dev({ sort: 'health', dir: 'desc' })],
      // 0.174 (rep.drilldowns): a report figure's link, classified by the report's own SQL.
      ['Drill: patch coverage gaps', dev({ drill: 'patch.coverage_gap' })], ['Drill, one customer', dev({ drill: 'patch.coverage_gap', businessId: one })],
      ['200 rows', dev({ pageSize: '200' })], ['One customer', dev({ businessId: one })], ['Last page', dev({ page: String(Math.ceil(N / 50)) })],
      ['Saved views', '/device-views'], ['Groups', '/device-groups'],
      ['Export, one customer (CSV)', `/endpoints/list/export.csv?businessId=${one}`, ex],
    ]],
    ['Alerts', [['Summary', '/monitoring/summary'], ['Active alerts (100)', '/monitoring/alerts?state=active&limit=100']]],
    ['Search', [
      ['Palette: device name prefix', `/search?q=${encodeURIComponent(`${TAG}-PC001`)}`],
      ['Palette: one exact name', `/search?q=${encodeURIComponent(`${TAG}-PC${String(N - 1).padStart(5, '0')}`)}`],
      ['Palette: no match', '/search?q=zz-no-such-thing'],
      ['Palette: customer name', `/search?q=${encodeURIComponent(`${TAG} Customer 00`)}`],
    ]],
    ['Reports', [
      ['Device health', '/reports/endpoint-health'], ['Patch compliance', '/reports/patch-compliance'],
      ['Agent coverage', '/reports/agent-coverage'], ['Alert frequency, 30 days', '/reports/alert-frequency?days=30', capped],
      ['Offline time, 30 days', '/reports/offline-time?days=30'],
      ['Patch compliance, one customer', `/reports/patch-compliance?businessId=${one}`],
      ['Patch compliance CSV, every device', '/reports/patch-compliance/export.csv', fleetExport],
      ['Patch compliance CSV, one customer', `/reports/patch-compliance/export.csv?businessId=${one}`, ex],
      ['Device health CSV, one customer', `/reports/endpoint-health/export.csv?businessId=${one}`, ex],
    ]],
    ['Security reports', [
      // The Center refuses a view over 20,000 devices (TOO_MANY_DEVICES, never cut): above it the refusal is timed.
      ['Center summary', '/security/compliance/summary', capped], ['Findings (first page)', '/security/compliance/findings', capped],
      ['Findings, failing only', '/security/compliance/findings?status=fail', capped],
      ['Findings CSV, one customer', `/security/compliance/findings/export?format=csv&customerId=${one}`, ex],
      ['Security PDF, one customer', `/security/compliance/report/pdf?customerId=${one}`, ex],
    ]],
    ['Elsewhere', [['Customers', '/businesses'], ['Onboarding', '/onboarding'], ['Report schedules', '/reports/schedules']]],
  ];
  const results = [];
  const cpu0 = cpuMs(api.pid);
  const tReads = performance.now();
  for (const [page, reads] of PAGES) {
    console.log(`\n${page}`);
    for (const [label, p, opts] of reads) {
      // 0.179: BENCH_ONLY times only the reads whose label matches (0.195: plain fragments, `A|B`).
      if (ONLY && !ONLY.some((f) => (EXACT ? `${page}: ${label}`.toLowerCase() === f : `${page}: ${label}`.toLowerCase().includes(f)))) continue;
      snapshotName = `${page} ${label}`.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
      // An unexpected answer is recorded and the run goes on, so one refusal never loses every later figure.
      let m;
      try { m = await measure(cookie, p, opts); } catch (e) {
        console.log(`  ${label.padEnd(38)} not measured: ${String(e.message).slice(0, 160)}`);
        results.push({ page, label, path: p.replace(TAG, '<tag>').replace(one, '<customer>'), error: String(e.message).slice(0, 300) });
        continue;
      }
      results.push({ page, label, path: p.replace(TAG, '<tag>').replace(one, '<customer>'), ...m });
      console.log(`  ${label.padEnd(38)} p50 ${m.median.toFixed(0).padStart(5)} ms  p95 ${m.p95.toFixed(0).padStart(5)} ms  n=${m.samples}  ${m.status}  ${(m.bytes / 1024).toFixed(1).padStart(8)} KB`);
    }
  }
  const cpu1 = cpuMs(api.pid);
  const readsSeconds = (performance.now() - tReads) / 1000;
  const apiCpuMs = cpu0 != null && cpu1 != null ? cpu1 - cpu0 : null;
  const peakRssMb = apiPeakRssMb();
  console.log(`\nAPI peak resident memory: ${peakRssMb ?? '?'} MB`);
  const host = { cpus: os.cpus().length, cpuModel: os.cpus()[0]?.model ?? null, memGb: Math.round(os.totalmem() / 2 ** 30), load: os.loadavg().map((x) => Number(x.toFixed(2))), node: process.version };
  if (process.env.BENCH_OUT) writeFileSync(process.env.BENCH_OUT, JSON.stringify({ date: new Date().toISOString(), devices: N, customers: f.customers.length, rounds: ROUNDS, exportRounds: EXPORT_ROUNDS, openAlerts: f.open, resolvedAlerts: f.resolved, fixtureSeconds: f.seconds, peakRssMb, apiCpuMs, readsSeconds, dbBytes: { before: dbBefore, afterFixtures: dbAfterFixtures }, host, results }, null, 2) + '\n');
}

// 0.248: the capacity harness's low-memory abort sends SIGTERM to the whole process group.
let stopping = false;
process.on('SIGTERM', () => {
  if (stopping) return; stopping = true;
  console.error('SIGTERM: stopping the API and removing the fixtures');
  stopApi().then(() => cleanup()).catch(() => {}).finally(() => prisma.$disconnect().finally(() => process.exit(143)));
});

let code = 0;
try { if (!process.env.BENCH_CLEANUP) await main(); } catch (e) { console.error(e); code = 1; } finally {
  await stopApi();
  await cleanup().catch((e) => { console.error('cleanup:', e); code = 1; });
  await prisma.$disconnect();
}
process.exit(code);
