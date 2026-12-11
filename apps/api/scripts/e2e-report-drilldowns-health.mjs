#!/usr/bin/env node
/**
 * End-to-end proof of 0.182's drill-downs for the other four device reports
 * (§172; roadmap rep.drilldowns-health, rep.drilldowns; docs/reports.md):
 * endpoint health, alert frequency, offline time and software compliance.
 *
 *   - Every figure's link lists exactly what it counts, read by the same
 *     person: for a Platform Admin (every customer, one customer, one site),
 *     a Business Owner (all, one site), a Business User who sees a third of
 *     the computers, a technician assigned to a few, and someone with View
 *     devices but no alerts. Health states and every reason equal the
 *     report's; alert, offline and software links equal the report's own
 *     device counts (`drills`), and the per-entry software figures (already
 *     devices) equal their links with `drillEntry`.
 *   - The sets are the right computers, computed here from the fixtures
 *     independently of the API: devices with a critical alert in the period,
 *     still offline, without an Offline monitor, outdated for one entry. A
 *     retired computer behind an alert is in neither the figure nor the list.
 *   - Alerts under the reader's own grants: a person without monitoring:alerts
 *     gets the health report's alerts_hidden and a 403 for the alert and
 *     offline drills, as the reports refuse them.
 *   - Only a narrowing: another filter only narrows; another customer is
 *     refused as the list refuses it; an unknown drill, a window the report
 *     does not offer, a window on a drill without one and drillEntry on a
 *     non-software drill or in a bad shape are 400; a saved view cannot hold
 *     drillEntry; the export audit records drillEntry.
 *   - The 0.174 figures left unlinked: patch.fresh equals the coverage
 *     figure's numerator and agent.all the device total.
 *
 * Self-starting: its own API from dist/ on DRILL_HEALTH_API_PORT (4571;
 * 4572–4574 reserved) against DATABASE_URL, which must name a scratch/test
 * database, with every sweep off. Fixtures are namespaced and removed.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=…/rem0te_scratch_test node scripts/e2e-report-drilldowns-health.mjs
 *
 * INTEGRATION, not a real fleet: rows are written the way the inventory,
 * heartbeat and monitoring services write them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URLSearchParams, fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.DRILL_HEALTH_API_PORT ?? 4571);
if ([3000, 3001, 3201, 3202, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'drill-health-e2e-password-1';
const TAG = `DH${sfx}`;
const MIN = 60_000, HOUR = 60 * MIN, DAY = 24 * HOUR;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const hex = () => randomBytes(16).toString('hex');
const J = (x) => JSON.stringify(x);
const sorted = (xs) => [...xs].sort();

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

const HEALTH_STATES = ['healthy', 'attention', 'unhealthy', 'unknown'];
const HEALTH_REASONS = ['never_reported', 'silent', 'not_reporting', 'no_agent', 'no_scan', 'scan_stale', 'updates_missing', 'restart_pending', 'disk_unknown', 'disk_critical', 'disk_low', 'alerts_hidden', 'critical_alert', 'warning_alert'];
const ALERT_DRILLS = ['alerts.raised', 'alerts.critical', 'alerts.warning', 'alerts.info', 'alerts.open'];
const OFFLINE_DRILLS = ['offline.recorded', 'offline.still_offline', 'offline.monitored', 'offline.not_monitored'];
const SOFTWARE_DRILLS = ['software.compliant', 'software.outdated', 'software.missing', 'software.unknown'];

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): customers A and B, alerts, Offline monitors and a software catalog');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const hq = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} HQ` } });
  const depot = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} Depot` } });
  const bOffice = await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `${TAG} B office` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `dh-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'DH', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const member = (u, biz, role, capabilities) => prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: biz.id, roleId: role.id, ...(capabilities ? { capabilities } : {}) } });
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), userA = await mkUser('user-a'), viewA = await mkUser('view-a'), alertsOnly = await mkUser('alerts-a'), tech = await mkUser('tech-a');
  await member(ownerA, A, roleOwner); await member(ownerB, B, roleOwner);
  await member(userA, A, roleUser, ['computers:view', 'monitoring:alerts']);
  await member(viewA, A, roleUser, ['computers:view']);
  await member(alertsOnly, A, roleUser, ['monitoring:alerts']);

  const now = Date.now();
  const at = (ms) => new Date(now - ms);
  const N = 48;
  /** One A computer's facts, chosen by its index so the expectations below can be computed here. */
  const facts = (i) => ({
    site: i % 3 === 0 ? hq : i % 3 === 1 ? depot : null,
    lastSeen: i % 6 === 5 ? null : i % 6 === 4 ? 20 * DAY : i % 6 === 3 ? 2 * DAY : 5 * MIN,
    windows: i % 8 !== 7,
    agent: i % 10 !== 9,
    inv: i % 5 !== 0,
    scanStale: i % 5 === 1,
    pending: i % 3,
    reboot: i % 4 === 0,
    diskFree: [3, 8, 50, null][i % 4],
    sw7: i % 3 === 0 ? '24.09' : i % 3 === 1 ? '23.01' : null,
    swStale: i % 10 === 1,
  });
  const mk = async (biz, i, f, status = 'ACTIVE') => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, siteId: f.site?.id ?? null, name: `dh-${TAG}-${biz === A ? 'a' : 'b'}${i}`, hostname: `DH-${TAG}-${biz === A ? 'A' : 'B'}${String(i).padStart(3, '0')}`,
      platform: f.windows ? 'Windows 11 Pro' : 'Ubuntu 24.04', status, isOnline: f.lastSeen !== null && f.lastSeen < HOUR, lastSeenAt: f.lastSeen === null ? null : at(f.lastSeen),
      isManaged: true, accessMode: 'ASSIGNED_USERS', agentVersion: f.agent ? '0.181.0' : null, updateChannel: f.agent ? 'signed' : null, signedSeenAt: f.agent ? at(DAY) : null,
    } });
    if (f.inv) {
      const sw = [...(f.sw7 ? [{ name: '7-Zip 24 (x64)', version: f.sw7 }] : []), ...(i % 2 === 0 ? [{ name: 'Notepad++ (64-bit x64)', version: '8.7' }] : [])];
      await prisma.endpointInventory.create({ data: {
        endpointId: e.id, collectedAt: f.swStale ? at(30 * DAY) : at(2 * HOUR), software: sw,
        updatesCheckedAt: f.scanStale ? at(5 * DAY) : at(3 * HOUR), pendingUpdates: Array.from({ length: f.pending }, (_, k) => ({ title: `Update ${k}`, kb: `KB${5100000 + k}`, severity: 'Important' })),
        pendingUpdateCount: f.pending, rebootRequired: f.reboot,
        systemDiskTotalMb: f.diskFree === null ? null : 100_000, systemDiskFreeMb: f.diskFree === null ? null : f.diskFree * 1000,
      } });
    }
    return e;
  };
  const epsA = [];
  for (let i = 0; i < N; i++) epsA.push(await mk(A, i, facts(i)));
  const epsB = [];
  for (let i = 0; i < 10; i++) epsB.push(await mk(B, i, { ...facts(i), site: i % 2 ? bOffice : null }));
  const retired = await mk(A, 900, { ...facts(0), site: hq }, 'ARCHIVED');
  const F = epsA.map((e, i) => ({ e, i, ...facts(i) }));
  check(epsA.length === N && epsB.length === 10, `${N + 10} computers and one retired one seeded`);

  // The Business User sees a third of A's computers (the list's own rule); the technician four of them.
  const mine = epsA.filter((_, i) => i % 3 === 0).map((e) => e.id);
  await prisma.computerAccess.createMany({ data: mine.map((endpointId) => ({ tenantId: tenant.id, endpointId, userId: userA.id })), skipDuplicates: true });
  // The reader without alerts sees every other computer of A (half of them).
  const viewMine = epsA.filter((_, i) => i % 2 === 0).map((e) => e.id);
  await prisma.computerAccess.createMany({ data: viewMine.map((endpointId) => ({ tenantId: tenant.id, endpointId, userId: viewA.id })), skipDuplicates: true });
  const techIds = [epsA[0].id, epsA[1].id, epsA[4].id, epsA[9].id];
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view', 'monitoring:alerts'], endpointIds: techIds } });

  // Offline monitors: on for A, switched off on every eleventh computer; on for B.
  await prisma.monitorRule.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, key: 'offline', kind: 'OFFLINE', name: 'Computer offline', severity: 'WARNING', params: { minutes: 15 }, createdById: ownerA.id } });
  await prisma.monitorRule.create({ data: { scopeKey: `b:${B.id}`, customerId: B.id, key: 'offline', kind: 'OFFLINE', name: 'Computer offline', severity: 'WARNING', params: { minutes: 15 }, createdById: ownerB.id } });
  const offRule = F.filter((x) => x.i % 11 === 0);
  for (const x of offRule) await prisma.monitorRule.create({ data: { scopeKey: `e:${x.e.id}`, endpointId: x.e.id, key: 'offline', kind: 'OFFLINE', name: 'Computer offline', enabled: false, severity: 'WARNING', params: { minutes: 15 }, createdById: ownerA.id } });

  // Alerts, as the monitoring service raises them.
  const al = (biz, e, kind, severity, { raised, resolvedAfter = null, site }) => prisma.monitorAlert.create({ data: {
    tenantId: tenant.id, customerId: biz.id, endpointId: e?.id ?? null, siteId: site === undefined ? e?.siteId ?? null : site?.id ?? null,
    ruleKey: kind === 'SITE_OUTAGE' ? 'site-outage' : kind.toLowerCase(), kind, dedupKey: `dh:${sfx}:${hex()}`, severity, title: `${kind} ${sfx}`,
    detail: kind === 'OFFLINE' ? { lastSeenAt: at(raised + 15 * MIN).toISOString(), minutes: 15 } : {},
    firstSeenAt: at(raised), lastSeenAt: at(raised),
    ...(resolvedAfter !== null ? { state: 'RESOLVED', resolvedAt: at(raised - resolvedAfter), resolveNote: 'Cleared: the monitor reads normal again.' } : {}),
  } });
  for (const x of F) {
    if (x.i % 4 === 0) await al(A, x.e, 'DISK_FREE', 'CRITICAL', { raised: 2 * DAY });
    if (x.i % 4 === 1) await al(A, x.e, 'CPU_HIGH', 'WARNING', { raised: 5 * DAY, resolvedAfter: 30 * MIN });
    if (x.i % 7 === 2) await al(A, x.e, 'REBOOT_PENDING', 'INFO', { raised: 40 * DAY, resolvedAfter: 10 * MIN });
    if (x.i % 9 === 3) await al(A, x.e, 'OFFLINE', 'WARNING', { raised: 3 * DAY });
    if (x.i % 9 === 4) await al(A, x.e, 'OFFLINE', 'WARNING', { raised: 10 * DAY, resolvedAfter: 2 * HOUR });
  }
  await al(A, null, 'SITE_OUTAGE', 'CRITICAL', { raised: DAY, resolvedAfter: HOUR, site: hq });
  await al(A, retired, 'DISK_FREE', 'CRITICAL', { raised: DAY });
  await al(A, retired, 'OFFLINE', 'WARNING', { raised: DAY });
  for (const e of epsB.slice(0, 4)) await al(B, e, 'CPU_HIGH', 'CRITICAL', { raised: DAY });

  // Two catalog entries for A, one for B.
  const entry = (biz, name, pkg, rule) => prisma.softwareCatalogEntry.create({ data: {
    scope: 'BUSINESS', tenantId: tenant.id, customerId: biz.id, packageId: pkg, name, version: rule.version, installerSha256: 'a'.repeat(64), hashSource: 'ADMIN_PASTED',
    architecture: 'x64', detection: { kind: 'display_name', match: 'prefix', compare: 'gte', ...rule }, createdById: ownerA.id, updatedById: ownerA.id,
  } });
  const e7 = await entry(A, '7-Zip', '7zip.7zip', { name: '7-Zip', version: '24.08' });
  const enpp = await entry(A, 'Notepad++', 'Notepad++.Notepad++', { name: 'Notepad++', version: '8.6' });
  await entry(B, '7-Zip', '7zip.7zip', { name: '7-Zip', version: '24.08' });

  startApi();
  await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ admin, ownerA, ownerB, userA, viewA, alertsOnly, tech })) S[k] = await login(u.email);
  const report = async (s, rep, q) => { const r = await call(s, 'GET', `/reports/${rep}${qs(q)}`); return r; };
  const list = async (s, q, size = 25) => call(s, 'GET', `/endpoints/list${qs({ ...q, pageSize: size })}`);
  const listIds = async (s, q) => { const r = await list(s, q, 200); return r.status === 200 ? sorted(r.data.rows.map((x) => x.id)) : r; };

  // ── Every figure equals its link, for every reader ──────────────────────
  section('Every figure\'s link lists exactly what it counts, read by the same person');
  const scopes = [
    ['admin', {}], ['admin', { businessId: A.id }], ['admin', { businessId: A.id, siteId: hq.id }],
    ['ownerA', {}], ['ownerA', { siteId: depot.id }], ['userA', {}], ['userA', { siteId: hq.id }], ['tech', { businessId: A.id }], ['viewA', {}],
  ];
  for (const [who, scope] of scopes) {
    const bad = [];
    let nonzero = 0;
    const eqTotal = async (drill, extra, want) => {
      const r = await list(S[who], { ...scope, drill, ...extra });
      if (r.status !== 200 || r.data?.total !== want) bad.push(`${drill}${extra.drillEntry ? `[${extra.drillEntry === e7.id ? '7zip' : 'npp'}]` : ''}: list ${r.status === 200 ? r.data?.total : msg(r)} vs figure ${want}`);
      if (want > 0) nonzero++;
    };
    const h = await report(S[who], 'endpoint-health', { ...scope, silentDays: 14 });
    if (h.status !== 200) bad.push(`endpoint-health: ${msg(h)}`);
    else {
      for (const st of HEALTH_STATES) await eqTotal(`health.${st}`, { drillDays: 14 }, h.data.totals[st]);
      for (const rs of HEALTH_REASONS) await eqTotal(`health.${rs}`, { drillDays: 14 }, h.data.reasons.find((x) => x.code === rs)?.count ?? 0);
    }
    const seesAlerts = who !== 'viewA';
    if (seesAlerts) {
      const a = await report(S[who], 'alert-frequency', { ...scope, days: 90 });
      if (a.status !== 200 || !a.data.drills) bad.push(`alert-frequency: ${msg(a)}`);
      else for (const d of ALERT_DRILLS) await eqTotal(d, { drillDays: 90 }, a.data.drills[d]);
      const o = await report(S[who], 'offline-time', { ...scope, days: 30 });
      if (o.status !== 200 || !o.data.drills) bad.push(`offline-time: ${msg(o)}`);
      else {
        for (const d of OFFLINE_DRILLS) await eqTotal(d, d.endsWith('monitored') ? {} : { drillDays: 30 }, o.data.drills[d]);
        if (o.data.drills['offline.not_monitored'] !== o.data.coverage.notMonitored.total || o.data.drills['offline.monitored'] !== o.data.coverage.monitored) bad.push(`offline coverage figures ${J(o.data.coverage)} vs drills ${J(o.data.drills)}`);
      }
    }
    const sw = await report(S[who], 'software-compliance', scope);
    if (sw.status !== 200) bad.push(`software-compliance: ${msg(sw)}`);
    else {
      for (const d of SOFTWARE_DRILLS) await eqTotal(d, {}, sw.data.drills[d]);
      for (const en of sw.data.entries) for (const st of ['compliant', 'outdated', 'missing', 'unknown']) await eqTotal(`software.${st}`, { drillEntry: en.entry.id }, en[st]);
    }
    const pc = await report(S[who], 'patch-compliance', scope);
    const ac = await report(S[who], 'agent-coverage', scope);
    if (pc.status === 200) await eqTotal('patch.fresh', {}, pc.data.totals.fresh); else bad.push(`patch-compliance: ${msg(pc)}`);
    if (ac.status === 200) await eqTotal('agent.all', {}, ac.data.totals.total); else bad.push(`agent-coverage: ${msg(ac)}`);
    check(bad.length === 0, `${who} ${J(scope)}: every health, alert, offline, software, coverage and device-total drill equals its figure (${nonzero} non-zero)`, bad.join('; '));
  }

  // ── The right computers, computed here ──────────────────────────────────
  section('The sets are the right computers, computed from the fixtures');
  const ids = (xs) => sorted(xs.map((x) => x.e.id));
  let got = await listIds(S.ownerA, { drill: 'alerts.critical', drillDays: 30 });
  check(J(got) === J(ids(F.filter((x) => x.i % 4 === 0))), 'critical alerts in 30 days: every fourth computer; the site-wide alert names none, the retired computer is not there', J(got).slice(0, 200));
  got = await listIds(S.ownerA, { drill: 'alerts.info', drillDays: 30 });
  const info90 = await listIds(S.ownerA, { drill: 'alerts.info', drillDays: 90 });
  check(Array.isArray(got) && got.length === 0 && J(info90) === J(ids(F.filter((x) => x.i % 7 === 2))), 'an information alert 40 days old: outside 30 days, inside 90 (the window is the report\'s)', `${J(got)} ${J(info90).slice(0, 120)}`);
  got = await listIds(S.ownerA, { drill: 'alerts.open', drillDays: 30 });
  check(J(got) === J(ids(F.filter((x) => x.i % 4 === 0 || x.i % 9 === 3))), 'still open: the open critical and the open offline alerts', J(got).slice(0, 200));
  got = await listIds(S.ownerA, { drill: 'offline.still_offline', drillDays: 30 });
  check(J(got) === J(ids(F.filter((x) => x.i % 9 === 3))), 'still offline: the open Offline episodes, never the retired computer', J(got).slice(0, 200));
  got = await listIds(S.ownerA, { drill: 'offline.recorded', drillDays: 30 });
  check(J(got) === J(ids(F.filter((x) => x.i % 9 === 3 || x.i % 9 === 4))), 'recorded offline time: both kinds of episode', J(got).slice(0, 200));
  got = await listIds(S.ownerA, { drill: 'offline.not_monitored' });
  const o = await report(S.ownerA, 'offline-time', { days: 30 });
  check(J(got) === J(ids(offRule)) && J(got) === J(sorted(o.data.coverage.notMonitored.rows.map((r) => r.device.id))), 'not monitored: exactly the computers whose Offline monitor is switched off, and the report\'s own rows', J(got));
  const sw = await report(S.ownerA, 'software-compliance', {});
  const outdated7 = await listIds(S.ownerA, { drill: 'software.outdated', drillEntry: e7.id });
  const want7 = ids(F.filter((x) => x.windows && x.inv && !x.swStale && x.sw7 === '23.01'));
  check(J(outdated7) === J(want7) && J(outdated7) === J(sorted(sw.data.devices.filter((d) => d.entry.id === e7.id && d.state === 'outdated').map((d) => d.device.id))), '7-Zip outdated: the Windows computers with 23.01 and fresh evidence, as the report lists them', `${J(outdated7).slice(0, 120)} vs ${J(want7).slice(0, 120)}`);
  const any = await listIds(S.ownerA, { drill: 'software.outdated' });
  check(J(any) === J(sorted([...new Set(sw.data.devices.filter((d) => d.state === 'outdated').map((d) => d.device.id))])), 'any entry outdated: the union of every entry\'s outdated computers');
  got = await listIds(S.ownerA, { drill: 'health.critical_alert', drillDays: 14 });
  check(J(got) === J(ids(F.filter((x) => x.i % 4 === 0))), 'health: an open critical alert, exactly the computers that have one', J(got).slice(0, 200));
  got = await listIds(S.ownerA, { drill: 'health.never_reported', drillDays: 14 });
  check(J(got) === J(ids(F.filter((x) => x.lastSeen === null))), 'health: never reported, exactly the computers with no heartbeat', J(got).slice(0, 200));
  const s1 = await listIds(S.ownerA, { drill: 'health.silent', drillDays: 1 });
  const s30 = await listIds(S.ownerA, { drill: 'health.silent', drillDays: 30 });
  check(Array.isArray(s1) && Array.isArray(s30) && s30.length < s1.length, 'health: the silent window is the report\'s (more are silent after 1 day than after 30)', `${s1.length} vs ${s30.length}`);
  const pcA = await report(S.ownerA, 'patch-compliance', {});
  const fresh = await list(S.ownerA, { drill: 'patch.fresh' });
  check(fresh.data?.total === pcA.data?.totals?.fresh && pcA.data.totals.fresh > 0, 'the coverage figure\'s fresh scans (0.174 left it unlinked)', `${fresh.data?.total} vs ${pcA.data?.totals?.fresh}`);

  // ── Alerts under the reader's own grants ─────────────────────────────────
  section('Alerts under the reader\'s own grants');
  let r = await report(S.viewA, 'endpoint-health', { silentDays: 14 });
  const hidden = await list(S.viewA, { drill: 'health.alerts_hidden', drillDays: 14 });
  check(r.data?.alertsVisible === false && hidden.data?.total === r.data.reasons.find((x) => x.code === 'alerts_hidden')?.count && hidden.data.total > 0
    && r.data.totals.healthy === 0, 'without monitoring:alerts: alerts_hidden, the same on the figure and the list, and no device is Healthy', `${hidden.data?.total} ${J(r.data?.totals)} ${J(r.data?.reasons)}`);
  r = await list(S.viewA, { drill: 'health.critical_alert', drillDays: 14 });
  check(r.status === 200 && r.data.total === 0, 'and no device is listed by an alert the reader cannot see', msg(r));
  for (const d of ['alerts.raised', 'offline.recorded', 'offline.not_monitored']) {
    r = await list(S.viewA, { drill: d });
    check(r.status === 403, `${d} without monitoring:alerts is refused, as the report is`, msg(r));
  }
  r = await list(S.alertsOnly, { drill: 'alerts.raised' });
  check(r.status === 403, 'monitoring:alerts without View devices: the list itself is refused', msg(r));
  r = await report(S.alertsOnly, 'alert-frequency', {});
  check(r.status === 200 && r.data.drills === null, 'and the alert report offers that reader no device links (drills null)', msg(r));
  const tlist = await listIds(S.tech, { businessId: A.id, drill: 'alerts.critical', drillDays: 30 });
  check(Array.isArray(tlist) && tlist.every((id) => techIds.includes(id)) && J(tlist) === J(sorted(techIds.filter((id) => F.find((x) => x.e.id === id).i % 4 === 0))), 'a technician: only the assigned computers with a critical alert', J(tlist));

  // ── Only ever a narrowing ────────────────────────────────────────────────
  section('Only ever a narrowing; refusals');
  const base = await list(S.ownerA, { drill: 'alerts.raised', drillDays: 30 });
  const narrowed = await list(S.ownerA, { drill: 'alerts.raised', drillDays: 30, platform: 'linux' });
  check(narrowed.status === 200 && narrowed.data.total <= base.data.total, 'another filter only narrows a report drill', `${narrowed.data?.total} ≤ ${base.data?.total}`);
  r = await list(S.ownerA, { businessId: B.id, drill: 'alerts.raised' });
  check(r.status === 403, 'a drill at another customer is refused as the list refuses it', msg(r));
  r = await listIds(S.ownerB, { drill: 'alerts.critical', drillDays: 30 });
  check(Array.isArray(r) && J(r) === J(sorted(epsB.slice(0, 4).map((e) => e.id))), 'B\'s owner: B\'s own four computers, nothing of A', J(r));
  const refusals = [
    [{ drill: 'alerts.everything' }, 'an unknown drill'],
    [{ drill: 'alerts.raised', drillDays: 14 }, 'a period the alert report does not offer'],
    [{ drill: 'health.silent', drillDays: 365 }, 'a silent window the health report does not offer'],
    [{ drill: 'offline.not_monitored', drillDays: 30 }, 'a window on a drill that is now'],
    [{ drill: 'software.outdated', drillDays: 7 }, 'a window on a software drill'],
    [{ drill: 'alerts.raised', drillEntry: e7.id }, 'drillEntry on a drill that is not software'],
    [{ drill: 'software.outdated', drillEntry: '../x' }, 'drillEntry in a bad shape'],
    [{ drillEntry: e7.id }, 'drillEntry with no drill'],
  ];
  for (const [q, why] of refusals) {
    r = await list(S.ownerA, q);
    check(r.status === 400, `${why} is a 400`, msg(r));
  }
  r = await list(S.ownerA, { drill: 'software.missing', drillEntry: 'nosuchentry0000' });
  check(r.status === 200 && r.data.total === 0, 'an entry the reader\'s report does not have lists nothing', msg(r));
  r = await call(S.ownerA, 'POST', '/device-views', { name: `${TAG} drilled`, filters: { drill: 'software.outdated', drillEntry: e7.id } });
  check(r.status === 400, 'a saved view cannot hold a report drill or its entry', msg(r));
  const ex = await fetch(`${API}/endpoints/list/export.csv${qs({ drill: 'software.outdated', drillEntry: e7.id })}`, { headers: { cookie: S.ownerA.cookie, 'x-forwarded-for': ip() } });
  const rows = Number(ex.headers.get('x-rows'));
  await ex.text();
  const log = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_LIST_EXPORTED', actorId: ownerA.id }, orderBy: { createdAt: 'desc' } });
  check(ex.status === 200 && rows === want7.length && log?.metadata?.filters?.drill === 'software.outdated' && log?.metadata?.filters?.drillEntry === e7.id, 'the export of a drilled list has the figure\'s rows and records the drill and the entry', `${ex.status} ${rows} ${J(log?.metadata?.filters)}`);
  void enpp;
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    await prisma.monitorAlert.deleteMany({ where: { customerId: { in: ids } } }).catch(() => undefined);
    await prisma.monitorRule.deleteMany({ where: { OR: [{ customerId: { in: ids } }, { endpointId: { in: eps } }] } });
    await prisma.softwareCatalogEntry.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.site.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
