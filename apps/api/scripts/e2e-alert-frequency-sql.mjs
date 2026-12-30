#!/usr/bin/env node
/**
 * End-to-end proof that the alert frequency report counted in the database
 * (0.299, perf.alert-frequency-sql; fleet-sql.ts alertFrequencyFigures) gives
 * exactly the answer the in-memory report gave (ReportsService
 * alertFrequencyInMemory, the code that served the route until 0.299, kept
 * callable as the reference, as e2e-fleet-aggregates keeps 0.149's).
 *
 * Both are called in this process, on the API's own ReportsService from dist,
 * with the same actor (rebuilt by ActorResolverService.contextFor from the
 * database, as a request's is), the same query and the same `now`, and their
 * answers compared as JSON text: byte for byte, keys, order, numbers, nulls
 * and -0 (which JSON writes as 0, in both). A refusal must be the same
 * refusal (status and body) on both sides.
 *
 * Each seed rewrites this suite's alerts at random (deterministic PRNG, the
 * seed printed): three customers, five sites, 250 computers (hostname set,
 * empty or null; some archived), site-wide alerts with and without a site
 * or a customer, alerts whose customer or site is not their computer's,
 * open, acknowledged and resolved (resolved with no resolvedAt, open with
 * one, by a person, by an empty resolvedById, by the monitor), suppressed
 * (maintenance window) or not, many alerts per monitor kind, raised at the
 * period's boundaries (exactly `from`, a millisecond before it, exactly
 * `now`, a millisecond after it) and on shared timestamps (ties broken by
 * id), times to resolve from a small set (median ties, the 0.5 rounding
 * edges, negative ones) and at random. Seed 0 is empty; seed 1 is large
 * (more than PAGE_LIST_MAX computer rows, so the page's cut is compared).
 *
 * Actors: a Platform Admin (the platform, each customer, a site, an unknown
 * customer), a Business Owner (own, a site, another customer: 403), a
 * technician with both capabilities on a third of the computers, one with
 * computers:view on a third and monitoring:alerts on a different half, one
 * with monitoring:alerts only (no drills), a Business User with assigned
 * computers, and a technician without monitoring:alerts (refused). Every
 * PERIOD_DAYS value, and sites of the actor's own and another customer.
 *
 * Time zones: the whole comparison runs once per database session time zone
 * (UTC, Pacific/Chatham +13:45/+12:45, America/St_Johns -3:30/-2:30), set
 * per connection through DATABASE_URL's `options`, and the suite checks that
 * the session really used it. The node process's own TZ is also changed.
 *
 * The exactness guard: a seed with resolvedAt far in the future (sums of
 * absolute times past 2^53 ms) must hand the report back to the in-memory
 * code, and the answer is still compared.
 *
 * Queries: every Prisma call ReportsService makes is counted (model methods
 * and $queryRaw), for both paths, and printed.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-alert-frequency-sql.mjs
 *
 * ALERT_FREQ_SEEDS (default 8) sets how many seeds per time zone.
 * ALERT_FREQ_BENCH=<devices> (100–20000) instead seeds that many computers in
 * a customer of their own with two alerts each over 30 days and times both
 * paths for a Platform Admin, alternately, ALERT_FREQ_ROUNDS (default 10)
 * rounds: wall time and this process's CPU. Simulated, never a real fleet.
 *
 * No port is opened: the API's services run in this process with every
 * sweep off. It writes only its own customers, users and alerts and removes
 * them afterwards.
 */
import { PrismaClient } from '@prisma/client';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB0 = process.env.DATABASE_URL ?? '';
const dbName = DB0.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const SEEDS = Number(process.env.ALERT_FREQ_SEEDS ?? 8);
if (!(SEEDS >= 2 && SEEDS <= 500)) { console.error('ALERT_FREQ_SEEDS is 2–500'); process.exit(2); }
const BENCH = Number(process.env.ALERT_FREQ_BENCH ?? 0);
if (BENCH && !(BENCH >= 100 && BENCH <= 20_000)) { console.error('ALERT_FREQ_BENCH is 100–20000'); process.exit(2); }
const ROUNDS = Math.min(30, Math.max(2, Number(process.env.ALERT_FREQ_ROUNDS ?? 10)));

// Every sweep off: the services run in this process and nothing may change the rows between the two reads.
Object.assign(process.env, {
  NODE_ENV: 'test', LEGACY_AGENT_CODE_TEST: 'on', HBBS_PRESENCE_HOST: '127.0.0.2', TRUSTED_PROXIES: 'loopback',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'),
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test', UPDATE_REPO_DIR: '/nonexistent-afq',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', ENDPOINT_STALE_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', RETENTION_SWEEP: 'off',
  WARRANTY_SWEEP: 'off', TRAY_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off',
  WINGET_INDEX_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', TERMINAL_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off',
  THIRD_PARTY_SWEEP: 'off', SESSION_RECORDING_SWEEP: 'off', ROTATE_AFTER_USE_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off',
});

const require = createRequire(import.meta.url);
const { NestFactory } = require(path.join(here, '..', 'node_modules', '@nestjs', 'core'));

const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const TAG = `afq-${sfx}`;
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;
const PERIOD_DAYS = [1, 7, 30, 90, 365];

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${String(d).slice(0, 2000)}`); } };
const quiet = (c, n, d = '') => { if (c) pass++; else check(false, n, d); };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);

let seed = 1;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const pick = (xs) => xs[Math.floor(rnd() * xs.length) % xs.length];
const chance = (p) => rnd() < p;

const created = { businesses: [], users: [] };
/** Every call's wall time and this process's CPU time, ms, by path. */
const timing = { sql: [], mem: [] };
const median = (xs) => { const s = [...xs].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };

/** Every Prisma call ReportsService makes, by delegate and method. */
function counting(target, counts) {
  const bump = (k) => { counts.total++; counts.by[k] = (counts.by[k] ?? 0) + 1; };
  const wrapDelegate = (name, d) => new Proxy(d, {
    get(t, m) {
      const f = Reflect.get(t, m, t);
      return typeof f === 'function' ? (...a) => { bump(`${name}.${String(m)}`); return f.apply(t, a); } : f;
    },
  });
  return new Proxy(target, {
    get(t, k) {
      const v = Reflect.get(t, k, t);
      if (typeof k === 'string' && k.startsWith('$queryRaw') && typeof v === 'function') return (...a) => { bump(k); return v.apply(t, a); };
      if (typeof k === 'string' && !k.startsWith('$') && v && typeof v === 'object' && typeof v.findMany === 'function') return wrapDelegate(k, v);
      return typeof v === 'function' ? v.bind(t) : v;
    },
  });
}

/** One call's answer as text, or its refusal as text. */
async function outcome(fn) {
  try { return { ok: true, text: JSON.stringify(await fn()) }; } catch (e) {
    const status = typeof e?.getStatus === 'function' ? e.getStatus() : null;
    if (status === null) throw e;
    return { ok: false, text: JSON.stringify({ status, response: e.getResponse?.() }) };
  }
}

// ── Fixtures ────────────────────────────────────────────────────────────────
let tenant, A, B, C, sitesA, sitesB, eps, epsA;
const KINDS = ['OFFLINE', 'SERVICE_STOPPED', 'DISK_SPACE', 'CPU_HIGH', 'SITE_OUTAGE', 'EVENT_LOG', 'custom_kind', 'Service_stopped'];
const TTRS = [0, 1, 2_999, 3_000, 3_001, 6_000, 9_000, 59_999, 60_000, 90_000, 3_600_000, DAY + 7, -1, -3_000, -3_001];

async function fixtures() {
  tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AFQ Acme ${sfx}` } });
  B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AFQ Bravo ${sfx}` } });
  C = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AFQ Charlie ${sfx}` } });
  created.businesses.push(A.id, B.id, C.id);
  sitesA = [];
  for (const n of ['North', 'South', 'West']) sitesA.push(await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${n} ${sfx}` } }));
  sitesB = [];
  for (const n of ['East', 'Harbour']) sitesB.push(await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `${n} ${sfx}` } }));
  seed = 0xa1f;
  const mk = (cust, sites, n, tag) => Array.from({ length: n }, (_, i) => ({
    id: `afq${sfx}${tag}${String(i).padStart(4, '0')}`, tenantId: tenant.id, customerId: cust.id, siteId: chance(0.15) ? null : (sites.length ? pick(sites).id : null),
    name: `afq-${tag}-${i}`, hostname: pick([`AFQ-${tag.toUpperCase()}-${i}`, `afq-${tag}-${i}.example.test`, '', null]),
    status: chance(0.07) ? 'ARCHIVED' : 'ACTIVE', isManaged: true, accessMode: pick(['COMPANY_WIDE', 'ASSIGNED_USERS']),
  }));
  const rows = [...mk(A, sitesA, 150, 'a'), ...mk(B, sitesB, 80, 'b'), ...mk(C, [], 20, 'c')];
  await prisma.endpoint.createMany({ data: rows });
  eps = rows;
  epsA = rows.filter((r) => r.customerId === A.id);
  check(rows.length === 250, `${rows.length} computers in three customers and five sites (synthetic; ${rows.filter((r) => r.status !== 'ACTIVE').length} archived, ${rows.filter((r) => !r.hostname).length} with an empty or no hostname)`);
}

/** This seed's alerts, written fresh. Returns how many. */
async function seedAlerts(s, now) {
  seed = 0x5eed + s * 7919;
  await prisma.monitorAlert.deleteMany({ where: { ruleKey: TAG } });
  if (s === 0) return 0;
  const n = s === 1 ? 3_000 : 50 + Math.floor(rnd() * 1_200);
  const allSites = [...sitesA, ...sitesB];
  const shared = Array.from({ length: 6 }, () => now - Math.floor(rnd() * 20) * DAY - Math.floor(rnd() * 3) * HOUR);
  const boundaries = PERIOD_DAYS.flatMap((d) => [now - d * DAY, now - d * DAY - 1, now - d * DAY + 1]).concat([now, now + 1, now - 1]);
  const rows = [];
  for (let i = 0; i < n; i++) {
    const siteWide = chance(0.08);
    const e = siteWide ? null : pick(eps);
    // Mostly the computer's own customer and site; sometimes another (drift), none, or a site-wide alert's own.
    const customerId = e ? (chance(0.06) ? pick([A.id, B.id, C.id, null]) : e.customerId) : pick([A.id, B.id, C.id, null]);
    const siteId = e ? (chance(0.06) ? pick([...allSites.map((x) => x.id), null]) : e.siteId) : pick([...allSites.map((x) => x.id), null]);
    const r = rnd();
    const first = r < 0.12 ? pick(boundaries) : r < 0.3 ? pick(shared) : now - Math.floor(rnd() * 400 * DAY);
    const state = pick(['OPEN', 'ACKNOWLEDGED', 'RESOLVED', 'RESOLVED', 'RESOLVED']);
    const ttr = chance(0.6) ? pick(TTRS) : Math.floor(rnd() * 3 * DAY) - (chance(0.05) ? DAY : 0);
    const resolvedAt = state === 'RESOLVED' ? (chance(0.05) ? null : new Date(first + ttr)) : (chance(0.05) ? new Date(first + ttr) : null);
    rows.push({
      id: `${pick(['a', 'B', 'c', 'Z', '0', '_'])}${sfx}${s}x${String(i).padStart(5, '0')}${pick(['', 'a', 'A', '-'])}`,
      tenantId: tenant.id, customerId, siteId, endpointId: e?.id ?? null, ruleKey: TAG,
      kind: siteWide && chance(0.7) ? 'SITE_OUTAGE' : pick(KINDS), dedupKey: `${TAG}-${s}-${i}`,
      severity: pick(['CRITICAL', 'WARNING', 'INFO', 'INFO']), state, title: 'Fixture', detail: {},
      firstSeenAt: new Date(first), lastSeenAt: new Date(first), resolvedAt,
      resolvedById: state === 'RESOLVED' ? pick([null, null, 'person-1', '']) : null,
      suppressed: chance(0.15),
    });
  }
  for (let k = 0; k < rows.length; k += 1000) await prisma.monitorAlert.createMany({ data: rows.slice(k, k + 1000) });
  return rows.length;
}

async function users() {
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const mkUser = async (tag, admin = false) => {
    const u = await prisma.user.create({ data: { email: `afq-${tag}-${sfx}@test.invalid`, passwordHash: 'x', firstName: 'AFQ', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    return u;
  };
  const admin = await mkUser('admin', true);
  const owner = await mkUser('owner-a');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  const third = epsA.filter((_, i) => i % 3 === 0).map((e) => e.id);
  const half = epsA.filter((_, i) => i % 2 === 0).map((e) => e.id);
  const tech = await mkUser('tech');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view', 'monitoring:alerts', 'reports:view'], endpointIds: third } });
  const techSplit = await mkUser('tech-split');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['computers:view'], endpointIds: third } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['monitoring:alerts'], endpointIds: half } });
  const techAlerts = await mkUser('tech-alerts-only');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techAlerts.id, capabilities: ['monitoring:alerts'], endpointIds: [] } });
  const techNone = await mkUser('tech-no-alerts');
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techNone.id, capabilities: ['computers:view'], endpointIds: [] } });
  const user = await mkUser('user');
  await prisma.membership.create({ data: { userId: user.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'monitoring:alerts'] } });
  await prisma.computerAccess.createMany({ data: epsA.filter((_, i) => i % 4 === 1).map((e) => ({ tenantId: tenant.id, endpointId: e.id, userId: user.id })) });
  return { admin, owner, tech, techSplit, techAlerts, techNone, user };
}

/** Each actor's queries: [label, ReportQuery]. */
function queriesFor(who) {
  const q = (o) => ({ businessId: undefined, siteId: undefined, days: 30, silentDays: 7, ...o });
  const days = PERIOD_DAYS.map((d) => [`${d} days`, q({ days: d })]);
  if (who === 'admin') {
    return [
      ...days,
      ['customer A', q({ businessId: A.id })], ['customer B, 365 days', q({ businessId: B.id, days: 365 })], ['customer C (no sites), 90 days', q({ businessId: C.id, days: 90 })],
      ['customer A, site North', q({ businessId: A.id, siteId: sitesA[0].id })], ['customer A, B\'s site', q({ businessId: A.id, siteId: sitesB[0].id })],
      ['no customer, site Harbour, 7 days', q({ siteId: sitesB[1].id, days: 7 })], ['unknown site', q({ siteId: 'no-such-site' })],
      ['unknown customer', q({ businessId: 'no-such-customer' })],
    ];
  }
  if (who === 'techNone') return [['30 days', q({})], ['customer A', q({ businessId: A.id })]];
  return [
    ...days,
    ['own customer named', q({ businessId: A.id, days: 90 })], ['site South', q({ siteId: sitesA[1].id })], ['site West, 365 days', q({ siteId: sitesA[2].id, days: 365 })],
    ['another customer\'s site', q({ siteId: sitesB[0].id })], ['another customer', q({ businessId: B.id })],
  ];
}

async function main() {
  await fixtures();
  const u = await users();
  const tzs = BENCH ? ['UTC'] : ['UTC', 'Pacific/Chatham', 'America/St_Johns'];
  const counts = { sql: { calls: 0, total: 0, by: {} }, mem: { calls: 0, total: 0, by: {} } };
  for (const tz of tzs) {
    // A fresh application per zone: every connection of its pool opens with this session time zone.
    const url = new URL(DB0);
    url.searchParams.set('options', `-c TimeZone=${tz}`);
    process.env.DATABASE_URL = url.toString();
    process.env.TZ = tz === 'UTC' ? 'UTC' : tz === 'Pacific/Chatham' ? 'America/St_Johns' : 'Pacific/Chatham';
    const { AppModule } = require(path.join(dist, 'app.module.js'));
    const app = await NestFactory.createApplicationContext(AppModule, { logger: ['error'] });
    try {
      const { ReportsService } = require(path.join(dist, 'reports', 'reports.service.js'));
      const { ActorResolverService } = require(path.join(dist, 'rbac', 'actor-resolver.service.js'));
      const { PrismaService } = require(path.join(dist, 'prisma', 'prisma.service.js'));
      const reports = app.get(ReportsService);
      const resolver = app.get(ActorResolverService);
      const ps = app.get(PrismaService);
      const [{ tz: sessionTz }] = await ps.$queryRawUnsafe('SELECT current_setting(\'TimeZone\') AS tz');
      section(`Session time zone ${tz} (the API's connections report "${sessionTz}"; node TZ ${process.env.TZ})`);
      check(sessionTz === tz, `the API's database session runs in ${tz}`, sessionTz);
      const actors = {
        admin: await resolver.contextFor(u.admin.id, tenant.id, null),
        owner: await resolver.contextFor(u.owner.id, tenant.id, null),
        tech: await resolver.contextFor(u.tech.id, tenant.id, A.id),
        techSplit: await resolver.contextFor(u.techSplit.id, tenant.id, A.id),
        techAlerts: await resolver.contextFor(u.techAlerts.id, tenant.id, A.id),
        techNone: await resolver.contextFor(u.techNone.id, tenant.id, A.id),
        user: await resolver.contextFor(u.user.id, tenant.id, null),
      };
      check(Object.values(actors).every(Boolean) && actors.tech.technician?.endpointIds?.length > 0 && !actors.techAlerts.capabilities.includes('computers:view'),
        'seven actors rebuilt from the database (a Platform Admin, an owner, four technicians, a Business User)');

      const real = reports.prisma;
      const run = async (which, actor, q, now) => {
        const c = { total: 0, by: {} };
        reports.prisma = counting(real, c);
        const cpu0 = process.cpuUsage(); const t0 = performance.now();
        try {
          return await outcome(() => (which === 'sql' ? reports.alertFrequency(actor, q, now) : reports.alertFrequencyInMemory(actor, q, now)));
        } finally {
          const ms = performance.now() - t0; const cpu = process.cpuUsage(cpu0);
          reports.prisma = real;
          timing[which].push({ ms, cpu: (cpu.user + cpu.system) / 1000 });
          counts[which].calls++; counts[which].total += c.total;
          for (const [k, v] of Object.entries(c.by)) counts[which].by[k] = (counts[which].by[k] ?? 0) + v;
          run.last = c;
        }
      };

      if (BENCH) { await bench(reports, actors.admin, run); return; }

      for (let s = 0; s < SEEDS; s++) {
        const now = Date.UTC(2026, 11, 20, 12, 0, 0, 0) + s * 37_013 + (s % 3) * DAY;
        const n = await seedAlerts(s, now);
        let compared = 0, refused = 0, nonEmpty = 0, cut = 0, sqlRaw = 0, ownerEmpty = null;
        const failBefore = fail;
        for (const [who, actor] of Object.entries(actors)) {
          for (const [label, q] of queriesFor(who)) {
            const sql = await run('sql', actor, q, new Date(now));
            const sqlCalls = run.last;
            const mem = await run('mem', actor, q, new Date(now));
            quiet(sql.ok === mem.ok && sql.text === mem.text, `seed ${s} ${tz}: ${who}, ${label}: identical`, `sql ${sql.text.slice(0, 600)}\nmem ${mem.text.slice(0, 600)}`);
            compared++;
            if (!sql.ok) { refused++; continue; }
            if (sqlCalls.by.$queryRaw === 1) sqlRaw++;
            const body = JSON.parse(sql.text);
            if (body.totals.raised > 0) nonEmpty++;
            if (who === 'owner' && label === '30 days') ownerEmpty = body.totals.raised === 0 && body.byComputerTotal === 0 && body.byMonitor.length === 0;
            if (body.byComputerTotal > body.byComputer.length) cut++;
          }
        }
        check(fail === failBefore, `seed ${s} (${n} alerts): ${compared} comparisons identical as JSON text (${nonEmpty} with alerts, ${refused} refused alike, ${cut} past the ${200}-row page)`);
        quiet(sqlRaw === compared - refused, `seed ${s}: the SQL path counted in one statement every time`, `${sqlRaw} of ${compared - refused}`);
        if (s === 0) check(ownerEmpty === true, 'seed 0: the owner\'s report is empty, and the same on both paths');
        if (s === 1) check(cut > 0, 'seed 1: more computers than one page, and the same page and total on both paths');
      }

      if (tz === 'UTC') {
        section('The exactness guard: absolute times to resolve summing past 2^53 ms');
        const now = Date.UTC(2026, 11, 20, 12, 0, 0, 0);
        await seedAlerts(2, now);
        const far = Array.from({ length: 60 }, (_, i) => ({
          id: `far${sfx}${i}`, tenantId: tenant.id, customerId: A.id, siteId: sitesA[0].id, endpointId: epsA[i].id, ruleKey: TAG, kind: 'OFFLINE', dedupKey: `${TAG}-far-${i}`,
          severity: 'WARNING', state: 'RESOLVED', title: 'Fixture', detail: {}, firstSeenAt: new Date(now - (i + 1) * HOUR), lastSeenAt: new Date(now - HOUR),
          resolvedAt: new Date(Date.UTC(9000, 0, 1) + i), resolvedById: null, suppressed: false,
        }));
        await prisma.monitorAlert.createMany({ data: far });
        const q = { businessId: A.id, siteId: undefined, days: 30, silentDays: 7 };
        const sql = await run('sql', actors.admin, q, new Date(now));
        const guard = run.last;
        const mem = await run('mem', actors.admin, q, new Date(now));
        check(sql.ok && sql.text === mem.text, 'with 60 alerts resolved in the year 9000, the answer is still identical');
        check(guard.by.$queryRaw === 1 && (guard.by['monitorAlert.findMany'] ?? 0) === 2,
          'and it was handed back: one SQL statement, then the in-memory read (ids, then the rows)', JSON.stringify(guard.by));
        await prisma.monitorAlert.deleteMany({ where: { ruleKey: TAG } });
      }
    } finally {
      await app.close();
    }
  }

  section('Queries per report call (Prisma calls from ReportsService, every comparison above)');
  for (const k of ['mem', 'sql']) {
    const c = counts[k];
    const per = Object.entries(c.by).map(([m, v]) => `${m} ${(v / c.calls).toFixed(2)}`).join(', ');
    console.log(`  ${k === 'mem' ? 'in memory (until 0.299)' : 'in SQL (0.299)'}: ${(c.total / c.calls).toFixed(2)} a call over ${c.calls} calls — ${per}`);
  }
  check(counts.sql.calls > 0 && counts.sql.total / counts.sql.calls <= counts.mem.total / counts.mem.calls, 'the SQL path makes no more queries a call than the in-memory one');
}

async function bench(reports, admin, run) {
  section(`Benchmark (simulated): ${BENCH} computers, two alerts each over 30 days, a Platform Admin, ${ROUNDS} rounds alternately`);
  const Z = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AFQ Bench ${sfx}` } });
  created.businesses.push(Z.id);
  const sites = [];
  for (let k = 0; k < 10; k++) sites.push(await prisma.site.create({ data: { tenantId: tenant.id, customerId: Z.id, name: `Bench ${k} ${sfx}` } }));
  seed = 0xbe4c;
  const now = Date.now();
  const rows = Array.from({ length: BENCH }, (_, i) => ({ id: `afqb${sfx}${i}`, tenantId: tenant.id, customerId: Z.id, siteId: sites[i % 10].id, name: `afqb-${i}`, hostname: `AFQB-${i}`, status: 'ACTIVE', isManaged: true, accessMode: 'COMPANY_WIDE' }));
  for (let k = 0; k < rows.length; k += 1000) await prisma.endpoint.createMany({ data: rows.slice(k, k + 1000) });
  const alerts = [];
  for (const [i, e] of rows.entries()) {
    for (let j = 0; j < 2; j++) {
      const first = now - Math.floor(rnd() * 29 * DAY);
      const open = rnd() < 0.04;
      alerts.push({ tenantId: tenant.id, customerId: Z.id, siteId: e.siteId, endpointId: e.id, ruleKey: TAG, kind: pick(KINDS), dedupKey: `${TAG}-b-${i}-${j}`, severity: pick(['CRITICAL', 'WARNING', 'INFO']), state: open ? 'OPEN' : 'RESOLVED', title: 'Bench', detail: {}, firstSeenAt: new Date(first), lastSeenAt: new Date(first), resolvedAt: open ? null : new Date(first + Math.floor(rnd() * 6 * HOUR)), resolvedById: open ? null : pick([null, 'person-1']), suppressed: rnd() < 0.1 });
    }
  }
  for (let k = 0; k < alerts.length; k += 2000) await prisma.monitorAlert.createMany({ data: alerts.slice(k, k + 2000) });
  const q = { businessId: undefined, siteId: undefined, days: 30, silentDays: 7 };
  const at = new Date(now);
  let same = true;
  // One untimed call each first (the application's first statements prepare and warm the pool).
  await run('sql', admin, q, at); await run('mem', admin, q, at);
  timing.sql.length = 0; timing.mem.length = 0;
  const per = {};
  for (let r = 0; r < ROUNDS; r++) {
    const order = r % 2 ? ['mem', 'sql'] : ['sql', 'mem'];
    const got = {};
    for (const w of order) { got[w] = await run(w, admin, q, at); per[w] = run.last; }
    same = same && got.sql.ok && got.sql.text === got.mem.text;
  }
  check(same, `every round's two answers identical (${alerts.length} alerts)`);
  for (const w of ['mem', 'sql']) {
    const t = timing[w];
    console.log(`  ${w === 'mem' ? 'in memory (until 0.299)' : 'in SQL (0.299)'}: wall p50 ${median(t.map((x) => x.ms)).toFixed(0)} ms (max ${Math.max(...t.map((x) => x.ms)).toFixed(0)}), API process CPU p50 ${median(t.map((x) => x.cpu)).toFixed(0)} ms, ${per[w].total} queries (${JSON.stringify(per[w].by)})`);
  }
}

let exitCode = 0;
try {
  await main();
} catch (e) {
  console.error(e);
  fail++; failures.push(String(e?.stack ?? e));
} finally {
  try {
    await prisma.monitorAlert.deleteMany({ where: { ruleKey: TAG } });
    for (const b of created.businesses) {
      await prisma.technicianAssignment.deleteMany({ where: { customerId: b } });
      await prisma.membership.deleteMany({ where: { customerId: b } });
      await prisma.computerAccess.deleteMany({ where: { endpoint: { customerId: b } } });
      await prisma.endpoint.deleteMany({ where: { customerId: b } });
      await prisma.site.deleteMany({ where: { customerId: b } });
      await prisma.customer.delete({ where: { id: b } }).catch((e) => console.error('customer cleanup:', e?.message));
    }
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e?.message); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.slice(0, 20).join('\n')); exitCode = 1; }
process.exit(exitCode);
