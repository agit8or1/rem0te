#!/usr/bin/env node
/**
 * End-to-end proof of the period histories and the period summary (0.284,
 * §291; rep.patch-compliance-history, rep.availability-history,
 * rep.period-summary, dm.change-history-complete):
 *
 *   - the real sweeps write today's rows: the staleness sweep one
 *     availability minute per computer per tick (online, offline), the score
 *     sweep one patch-compliance row (compliant with a fresh empty scan,
 *     unknown with none), and a pooled computer gets neither;
 *   - GET /reports/period-summary over seeded past days: a day nobody
 *     observed counts as unobserved (unknown), never online; a day with no
 *     patch row is unknown, never compliant; every figure reports its source,
 *     newest evidence, completeness and unknowns, exactly as the fixtures say;
 *   - the customer boundary: A's owner cannot name B (403), B's rows are never
 *     in A's summary and the reverse (checked on the raw text), a history row
 *     written while a computer belonged to A is not in B's summary, and a
 *     Business User sees only the computers granted to them;
 *   - figures the reader may not see are left out with the reason, never 0;
 *   - the JSON export is audited (REPORT_EXPORTED) before it leaves;
 *   - the database refuses a compliant day without a scan and minutes that do
 *     not add up (0231's CHECKs), and a period-summary schedule without a
 *     customer or in another format is refused;
 *   - a rename in the console writes an identity change.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/rem0te_period_scratch node scripts/e2e-period-summary.mjs
 *
 * FIXTURE-TESTED: rows are written directly; the API under test is the real
 * built one, started by this script on port 3741 (PERIOD_API_PORT), with its
 * staleness and score sweeps ON (the first tick is about a minute in).
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath, URLSearchParams } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.PERIOD_API_PORT ?? 3741);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'period-summary-e2e-password-123';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const eq = (got, want, n) => check(JSON.stringify(got) === JSON.stringify(want), n, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const hex32 = () => randomBytes(16).toString('hex');
const M = 60_000, H = 60 * M, D = 24 * H;
const T0 = Date.now();
const utcDay = (ms) => new Date(Math.floor(ms / D) * D);
const TODAY = utcDay(T0).getTime();
const dayAt = (n) => new Date(TODAY - n * D); // n days before today, 00:00 UTC
const ymd = (d) => d.toISOString().slice(0, 10);

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  // The staleness and score sweeps stay ON: they are what writes today's rows. Said explicitly, because
  // run-e2e.sh exports SCORE_SWEEP=off and STALE_SWEEP may be inherited (found at integration of stack-1237).
  STALE_SWEEP: 'on', SCORE_SWEEP: 'on',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', REPORT_SCHEDULE_SWEEP: 'off',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(20);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, headers: r.headers };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
// run-e2e.sh sets every "confirm it is you" function to ask (lib/confirm-asks.mjs), so creating a schedule needs a step-up.
async function stepUp(s) {
  const r = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { ...s, stepUp: mm[1] };
}
const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined).map(([k, v]) => [k, String(v)])).toString();
const msg = (r) => `HTTP ${r.status} ${typeof r.body === 'string' ? r.body.slice(0, 300) : JSON.stringify(r.body).slice(0, 400)}`;

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Alder (A) and Birch (B)');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PS Alder ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PS Birch ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `ps-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'PS', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), viewA = await mkUser('view-a'), grantA = await mkUser('grant-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: viewA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: grantA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'monitoring:alerts'] } });

  const mkEp = async (biz, name, { platform = 'Windows 11 Pro', online = true, lastSeen = 0, enrolledDaysAgo = 60, inv = null } = {}) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz?.id ?? null, name: `${name}-${sfx}`, hostname: `${name}-${sfx}`, platform, status: 'ACTIVE', isOnline: online, isManaged: true,
      lastSeenAt: new Date(T0 - lastSeen), createdAt: new Date(T0 - enrolledDaysAgo * D),
    } });
    if (inv) await prisma.endpointInventory.create({ data: { endpointId: e.id, ...inv } });
    return e;
  };
  // a1: online, a fresh Windows Update scan with nothing pending. a2: offline an hour, no inventory at all.
  const a1 = await mkEp(A, 'PS-A1', { inv: { updatesCheckedAt: new Date(T0 - H), pendingUpdates: [], pendingUpdateCount: 0, rebootRequired: false, collectedAt: new Date(T0 - H) } });
  const a2 = await mkEp(A, 'PS-A2', { online: false, lastSeen: H });
  // a3: enrolled yesterday, after the period: expected for none of it.
  const a3 = await mkEp(A, 'PS-A3', { enrolledDaysAgo: 1 });
  const b1 = await mkEp(B, 'PS-B1');
  // A pooled computer (no customer): the sweeps record nothing for it.
  const pooled = await mkEp(null, 'PS-POOL');
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: a1.id, userId: grantA.id } });

  // The period: 7 whole days, from 10 days ago to 4 days ago.
  const from = dayAt(10), to = dayAt(4);
  const period = { from: ymd(from), to: ymd(to) };
  const pDays = [10, 9, 8, 7, 6, 5, 4];
  // a1 observed on five of the seven days (not 8 days ago, not 5): 1,200 online, 40 agent silent, 200 offline.
  const observed = [10, 9, 7, 6, 4];
  for (const n of observed) {
    await prisma.endpointAvailabilityDaily.create({ data: { endpointId: a1.id, tenantId: tenant.id, customerId: A.id, day: dayAt(n), onlineMinutes: 1200, agentSilentMinutes: 40, offlineMinutes: 200, coverageMinutes: 1440, firstObservedAt: dayAt(n), lastObservedAt: new Date(dayAt(n).getTime() + 1439 * M) } });
  }
  // a1's patch days: compliant on three, not compliant on one, unknown on one, none on the other two.
  const pstate = { 10: 'compliant', 9: 'compliant', 8: 'not_compliant', 7: 'unknown', 6: 'compliant' };
  for (const [n, st] of Object.entries(pstate)) {
    await prisma.endpointPatchDaily.create({ data: {
      endpointId: a1.id, tenantId: tenant.id, customerId: A.id, day: dayAt(Number(n)), state: st, detail: st === 'unknown' ? 'stale_scan' : st === 'compliant' ? 'up_to_date' : 'needs_updates', source: 'standard_agent_scan',
      pendingCount: st === 'unknown' ? null : st === 'compliant' ? 0 : 2, pendingSecurity: st === 'unknown' ? null : st === 'compliant' ? 0 : 1, scanAt: st === 'unknown' ? null : dayAt(Number(n)), scanAgeHours: 2, computedAt: new Date(dayAt(Number(n)).getTime() + 20 * H),
    } });
  }
  // b1 under B, observed every day of the period, and a row it carries from a time it belonged to A (customerId A).
  for (const n of pDays) await prisma.endpointAvailabilityDaily.create({ data: { endpointId: b1.id, tenantId: tenant.id, customerId: B.id, day: dayAt(n), onlineMinutes: 1440, agentSilentMinutes: 0, offlineMinutes: 0, coverageMinutes: 1440, firstObservedAt: dayAt(n), lastObservedAt: dayAt(n) } });
  await prisma.endpointAvailabilityDaily.create({ data: { endpointId: b1.id, tenantId: tenant.id, customerId: A.id, day: dayAt(11), onlineMinutes: 777, agentSilentMinutes: 0, offlineMinutes: 0, coverageMinutes: 777, firstObservedAt: dayAt(11), lastObservedAt: dayAt(11) } });
  for (const n of pDays) await prisma.endpointPatchDaily.create({ data: { endpointId: b1.id, tenantId: tenant.id, customerId: B.id, day: dayAt(n), state: 'compliant', detail: 'up_to_date', source: 'standard_agent_scan', pendingCount: 0, pendingSecurity: 0, scanAt: dayAt(n), scanAgeHours: 1, computedAt: dayAt(n) } });
  // Alerts in the period: a1 CPU twice (recurring), a2 OFFLINE once; one CPU on b1.
  const al = (biz, e, kind, daysAgo) => prisma.monitorAlert.create({ data: {
    tenantId: tenant.id, customerId: biz.id, endpointId: e.id, ruleKey: kind.toLowerCase(), kind, dedupKey: `ps:${sfx}:${hex32()}`, severity: 'WARNING', title: `${kind} ${sfx}`, detail: {},
    firstSeenAt: dayAt(daysAgo), lastSeenAt: dayAt(daysAgo), state: 'RESOLVED', resolvedAt: new Date(dayAt(daysAgo).getTime() + 10 * M),
  } });
  await al(A, a1, 'CPU_HIGH', 9); await al(A, a1, 'CPU_HIGH', 6); await al(A, a2, 'OFFLINE', 5); await al(A, a1, 'CPU_HIGH', 20); // the last outside the period
  const yB = await al(B, b1, 'CPU_HIGH', 7);
  // Remote support on a1: one measured (10 minutes), one completed with no measured end, one failed.
  const ss = (status, duration, daysAgo) => prisma.supportSession.create({ data: { tenantId: tenant.id, customerId: A.id, technicianId: ownerA.id, endpointId: a1.id, status, duration, createdAt: dayAt(daysAgo) } });
  await ss('SESSION_COMPLETED', 600, 9); await ss('SESSION_COMPLETED', null, 8); await ss('FAILED', null, 7);
  // Warranty: a1 expired, a2 none, a3 two years left.
  await prisma.endpoint.update({ where: { id: a1.id }, data: { warrantyEndsAt: new Date(T0 - 30 * D), warrantySource: 'manual', warrantyCheckedAt: new Date(T0 - D) } });
  await prisma.endpoint.update({ where: { id: a3.id }, data: { warrantyEndsAt: new Date(T0 + 700 * D), warrantySource: 'manual', warrantyCheckedAt: new Date(T0 - D) } });

  startApi();
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewA: await login(viewA.email), grantA: await login(grantA.email) };
  const get = (s, params) => req('GET', `/reports/period-summary?${qs(params)}`, { s });

  // ── The summary over seeded days ─────────────────────────────────────────
  section('Period summary — A\'s owner, 7 seeded days');
  let r = await get(S.ownerA, { businessId: A.id, ...period });
  check(r.status === 200, 'A\'s owner reads A\'s period summary', msg(r));
  const d = r.data;
  eq([d.from, d.to, d.days, d.devices], [period.from, period.to, 7, 3], 'the period is the asked whole days, over A\'s three active computers');
  const f = d.figures;
  const FIG = ['device_counts', 'availability_minutes', 'patch_compliance', 'security_score_bands', 'health_score_bands', 'encryption_coverage', 'warranty', 'end_of_support', 'alerts_by_kind', 'remote_support', 'remediation_outcomes', 'monitoring_coverage'];
  eq(Object.keys(f).sort(), [...FIG].sort(), 'all twelve figures, by P32\'s names');
  check(FIG.every((k) => typeof f[k].source === 'string' && 'observed_at' in f[k] && Number.isInteger(f[k].completeness_percent) && f[k].completeness_percent >= 0 && f[k].completeness_percent <= 100 && Number.isInteger(f[k].unknown) && f[k].unknown >= 0 && f[k].values && typeof f[k].values === 'object'),
    'completeness is reported: every figure has its source, observed_at, a 0–100 completeness and an unknown count', JSON.stringify(f).slice(0, 400));
  check(FIG.every((k) => Object.values(f[k].values).every((v) => typeof v === 'number')), 'every value is a number (P32\'s shape)');

  // Availability: a1 7 days and a2 7 days expected (a3 enrolled after), a1 observed on 5.
  const av = f.availability_minutes;
  const expected = 2 * 7 * 1440, obs = 5 * 1440;
  eq([av.values.online, av.values.agent_silent, av.values.offline, av.values.observed, av.values.expected, av.values.unobserved],
    [5 * 1200, 5 * 40, 5 * 200, obs, expected, expected - obs], 'availability: observed minutes by state; everything else unobserved');
  eq(av.unknown, expected - obs, 'availability: the unobserved minutes are the unknown count');
  eq(av.completeness_percent, Math.floor((obs / expected) * 100), 'availability: completeness is observed over expected (35%), never 100');
  eq(av.values.online_percent_of_observed, Math.round((1200 / 1440) * 1000) / 10, 'availability: the online share is of observed minutes only (83.3%)');
  eq(av.source, 'staleness_sweep', 'availability names its source');
  const skipped = d.series.find((x) => x.day === ymd(dayAt(8)));
  check(skipped && skipped.availability.observed === 0 && skipped.availability.online === 0 && skipped.availability.expected === 2 * 1440,
    'a day with no observation counts as unknown: 0 observed and 0 online of 2,880 expected minutes, never 100%', JSON.stringify(skipped));
  const seen = d.series.find((x) => x.day === ymd(dayAt(9)));
  check(seen && seen.availability.observed === 1440 && seen.availability.online === 1200, 'an observed day carries its minutes', JSON.stringify(seen));
  eq(d.series.length, 7, 'one series entry per day');

  // Patch compliance: 14 device-days expected, 5 stored for a1, none for a2.
  const pc = f.patch_compliance;
  eq([pc.values.compliant, pc.values.not_compliant, pc.values.unknown, pc.values.unobserved, pc.values.device_days], [3, 1, 1, 9, 14], 'patch compliance: device-days by stored state; days with no row are unobserved');
  eq(pc.values.compliance_percent_of_known, 75, 'patch compliance is a share of known days only (3 of 4), never counting unknown as compliant');
  eq([pc.unknown, pc.completeness_percent], [10, Math.floor((4 / 14) * 100)], 'patch compliance: unknown and unobserved days are the unknown count; completeness 28%');
  const pskip = d.series.find((x) => x.day === ymd(dayAt(5)));
  check(pskip && pskip.patch.compliant === 0 && pskip.patch.unobserved === 2, 'a day with no patch row is unobserved for both computers, never compliant', JSON.stringify(pskip));

  // Alerts, support, warranty, devices.
  eq([f.alerts_by_kind.values.cpu_high, f.alerts_by_kind.values.offline, f.alerts_by_kind.values.total, f.alerts_by_kind.values['recurring_devices:cpu_high']], [2, 1, 3, 1], 'alerts by kind in the period, with the computer that had CPU twice as recurring');
  eq([f.remote_support.values.sessions, f.remote_support.values.completed, f.remote_support.values.failed, f.remote_support.values.measured_minutes, f.remote_support.values.unmeasured_sessions, f.remote_support.unknown],
    [3, 2, 1, 10, 1, 1], 'remote support: sessions, measured minutes only, and the completed session with no measured end as unknown');
  eq([f.warranty.values.expired, f.warranty.values.active, f.warranty.values.unknown, f.warranty.unknown], [1, 1, 1, 1], 'warranty: expired, running and no date (unknown)');
  eq([f.device_counts.values.active, f.device_counts.values.windows], [3, 3], 'device counts now');
  eq(f.remediation_outcomes.values.total, 0, 'no remediation attempts: a total of 0, nothing invented');
  check(f.security_score_bands.included === true && f.encryption_coverage.included === true, 'a Business Owner sees the security figures');
  eq(f.encryption_coverage.values.unknown, 3, 'no encryption evidence is unknown, never encrypted');
  eq([f.health_score_bands.unknown, f.health_score_bands.completeness_percent], [3, 0], 'no score rows in the period: every computer unknown, 0% complete');

  // ── The customer boundary ────────────────────────────────────────────────
  section('Customer boundary');
  const bMarkers = [B.id, B.name, b1.id, b1.name, yB.id];
  check(!bMarkers.some((m) => r.text.includes(m)), 'nothing of B anywhere in A\'s summary (raw text)', bMarkers.filter((m) => r.text.includes(m)).join(', '));
  r = await get(S.ownerA, { businessId: B.id, ...period });
  check(r.status === 403 || r.status === 404, 'A\'s owner naming B is refused', msg(r));
  r = await get(S.ownerB, { businessId: B.id, ...period });
  check(r.status === 200 && r.data.devices === 1 && r.data.figures.availability_minutes.values.observed === 7 * 1440 && r.data.figures.patch_compliance.values.compliant === 7, 'B\'s owner reads B\'s own rows', msg(r));
  const wide = await get(S.ownerB, { businessId: B.id, from: ymd(dayAt(12)), to: ymd(dayAt(4)) });
  check(wide.status === 200 && wide.data.figures.availability_minutes.values.observed === 7 * 1440 && !wide.text.includes('777'), 'a row b1 carries from when it was A\'s is not in B\'s summary', msg(wide));
  const aMarkers = [A.id, A.name, a1.id, a2.id, a1.name];
  check(!aMarkers.some((m) => r.text.includes(m)), 'nothing of A anywhere in B\'s summary (raw text)');
  r = await get(S.ownerB, { ...period });
  check(r.status === 200 && r.data.business.id === B.id, 'B\'s owner with no customer named gets B', msg(r));
  r = await get(S.admin, { ...period });
  check(r.status === 400 && r.body?.code === 'CUSTOMER_REQUIRED', 'a Platform Admin must name a customer: a summary is one customer\'s', msg(r));
  r = await get(S.admin, { businessId: A.id, ...period });
  check(r.status === 200 && r.data.devices === 3, 'a Platform Admin naming A reads A', msg(r));
  r = await get(S.grantA, { ...period });
  check(r.status === 200 && r.data.devices === 1 && r.data.figures.availability_minutes.values.expected === 7 * 1440 && !r.text.includes(a2.id), 'a Business User sees only the computer granted to them', msg(r));
  r = await get(S.viewA, { ...period });
  check(r.status === 200, 'computers:view is enough to read it', msg(r));
  const fv = r.data?.figures ?? {};
  check(fv.alerts_by_kind?.included === false && Object.keys(fv.alerts_by_kind.values).length === 0 && /monitoring:alerts/.test(fv.alerts_by_kind.note), 'without monitoring:alerts the alert figure is left out with the reason, never 0', JSON.stringify(fv.alerts_by_kind));
  check(fv.remote_support?.included === false && fv.security_score_bands?.included === false && fv.encryption_coverage?.included === false, 'session history and security figures are left out for a reader without them');
  r = await get(S.ownerA, { from: '2026-02-30', to: '2026-03-01' });
  check(r.status === 400 && r.body?.code === 'INVALID_PERIOD', 'an impossible date is a 400', msg(r));

  // ── Archived computers (0.305, rep.period-summary-retired) ───────────────
  section('Archived computers count up to their retirement');
  const C = await prisma.customer.create({ data: { tenantId: tenant.id, name: `PS Cedar ${sfx}` } });
  created.businesses.push(C.id);
  const c1 = await mkEp(C, 'PS-C1');
  // c2 archived at noon 7 days ago: expected 10, 9, 8 and half of 7 (3.5 days, 4 day rows).
  const c2 = await mkEp(C, 'PS-C2');
  await prisma.endpoint.update({ where: { id: c2.id }, data: { status: 'ARCHIVED', retiredAt: new Date(dayAt(7).getTime() + 12 * H), retiredReason: 'decommissioned' } });
  // c3 archived before the period: not in it at all. c4 archived after it (yesterday): all of it.
  const c3 = await mkEp(C, 'PS-C3');
  await prisma.endpoint.update({ where: { id: c3.id }, data: { status: 'ARCHIVED', retiredAt: dayAt(15), retiredReason: 'archived' } });
  const c4 = await mkEp(C, 'PS-C4');
  await prisma.endpoint.update({ where: { id: c4.id }, data: { status: 'ARCHIVED', retiredAt: dayAt(1), retiredReason: 'replaced' } });
  for (const n of [10, 9, 8]) {
    await prisma.endpointAvailabilityDaily.create({ data: { endpointId: c2.id, tenantId: tenant.id, customerId: C.id, day: dayAt(n), onlineMinutes: 1440, agentSilentMinutes: 0, offlineMinutes: 0, coverageMinutes: 1440, firstObservedAt: dayAt(n), lastObservedAt: dayAt(n) } });
    await prisma.endpointPatchDaily.create({ data: { endpointId: c2.id, tenantId: tenant.id, customerId: C.id, day: dayAt(n), state: 'compliant', detail: 'up_to_date', source: 'standard_agent_scan', pendingCount: 0, pendingSecurity: 0, scanAt: dayAt(n), scanAgeHours: 1, computedAt: dayAt(n) } });
  }
  await prisma.endpointAvailabilityDaily.create({ data: { endpointId: c3.id, tenantId: tenant.id, customerId: C.id, day: dayAt(16), onlineMinutes: 1440, agentSilentMinutes: 0, offlineMinutes: 0, coverageMinutes: 1440, firstObservedAt: dayAt(16), lastObservedAt: dayAt(16) } });
  r = await get(S.admin, { businessId: C.id, ...period });
  check(r.status === 200, 'a Platform Admin reads Cedar\'s summary', msg(r));
  const fc = r.data?.figures ?? {};
  eq([r.data?.devices, r.data?.retiredDevices, fc.device_counts?.values.active, fc.device_counts?.values.retired_in_period, fc.device_counts?.values.retired_since_period], [1, 2, 1, 1, 1],
    'one active computer now; one archived in the period and one since are counted, one archived before it is not');
  const cExp = 7 * 1440 /* c1 */ + 3.5 * 1440 /* c2 to its retirement */ + 7 * 1440 /* c4 */;
  eq([fc.availability_minutes?.values.observed, fc.availability_minutes?.values.expected], [3 * 1440, cExp], 'availability: the archived computer\'s observed days count, and it is expected only up to its retirement');
  eq([fc.patch_compliance?.values.compliant, fc.patch_compliance?.values.device_days], [3, 7 + 4 + 7], 'patch compliance: its compliant days count, over 4 expected day rows (to its retirement), not 7');
  const after = r.data?.series?.find((x) => x.day === ymd(dayAt(5)));
  check(after && after.availability.expected === 2 * 1440 && after.patch.unobserved === 2, 'a day after its retirement expects nothing of it (2 computers, not 3)', JSON.stringify(after));
  eq(fc.warranty?.values.unknown, 1, 'figures as they stand now count only the active computer');
  check(!r.text.includes(c3.id), 'the computer archived before the period is not in the summary (raw text)');
  // §291 as changed in 0.305.0: the archived computers read are the same customer's AND the reader's visible ones.
  const grantC = await mkUser('grant-c');
  await prisma.membership.create({ data: { userId: grantC.id, tenantId: tenant.id, customerId: C.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: c1.id, userId: grantC.id } });
  const sC = await login(grantC.email);
  r = await get(sC, { ...period });
  check(r.status === 200 && r.data.devices === 1 && r.data.retiredDevices === 0 && r.data.figures.availability_minutes.values.observed === 0 && !r.text.includes(c2.id) && !r.text.includes(c4.id),
    'a Business User granted only the active computer counts none of the archived ones', msg(r));
  r = await get(S.ownerA, { ...period });
  check(r.status === 200 && r.data.business.id === A.id && r.data.retiredDevices === 0 && !r.text.includes(C.id) && !r.text.includes(c2.id), 'another customer\'s archived computers are never in A\'s summary', msg(r));
  r = await get(S.ownerA, { businessId: C.id, ...period });
  check(r.status === 403 || r.status === 404, 'A\'s owner naming Cedar is refused', msg(r));

  // ── Export ───────────────────────────────────────────────────────────────
  section('JSON export');
  r = await req('GET', `/reports/period-summary/export.json?${qs({ businessId: A.id, ...period })}`, { s: S.ownerA });
  check(r.status === 200 && /application\/json/.test(r.headers.get('content-type') ?? '') && /attachment; filename="period-summary-/.test(r.headers.get('content-disposition') ?? '') && r.body?.figures?.patch_compliance, 'the export is a JSON file of the same summary', msg(r));
  const audit = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'period-summary', actorId: ownerA.id }, orderBy: { createdAt: 'desc' } });
  check(audit && audit.metadata?.rows === 3 && audit.metadata?.filters?.from === period.from && audit.customerId === A.id, 'the export is audited with its customer, period and computers', JSON.stringify(audit?.metadata));

  // ── Schedules ────────────────────────────────────────────────────────────
  section('Schedules');
  const upAdmin = await stepUp(S.admin);
  const body = (o = {}) => ({ report: 'period-summary', frequency: 'weekly', dayOfWeek: 1, time: '07:00', timeZone: 'UTC', recipientIds: ['x0000000000000000000000x'], ...o });
  r = await req('POST', '/reports/schedules', { s: upAdmin, body: body() });
  check(r.status === 400 && r.body?.code === 'CUSTOMER_REQUIRED', 'a period-summary schedule for every customer is refused', msg(r));
  r = await req('POST', '/reports/schedules', { s: upAdmin, body: body({ businessId: A.id, format: 'csv' }) });
  check(r.status === 400 && r.body?.code === 'FORMAT_NOT_AVAILABLE', 'a period-summary schedule is JSON only', msg(r));

  // ── The database's word ──────────────────────────────────────────────────
  section('0231 CHECKs');
  const refused = async (fn) => { try { await fn(); return false; } catch { return true; } };
  check(await refused(() => prisma.endpointPatchDaily.create({ data: { endpointId: a2.id, tenantId: tenant.id, customerId: A.id, day: dayAt(30), state: 'compliant', detail: 'x', source: 'none', pendingCount: 0, pendingSecurity: 0, scanAt: null, computedAt: new Date() } })),
    'a compliant day with no scan is refused by the database');
  check(await refused(() => prisma.endpointPatchDaily.create({ data: { endpointId: a2.id, tenantId: tenant.id, customerId: A.id, day: dayAt(31), state: 'passing', detail: 'x', source: 'none', computedAt: new Date() } })),
    'a state outside the three words is refused');
  check(await refused(() => prisma.endpointAvailabilityDaily.create({ data: { endpointId: a2.id, tenantId: tenant.id, customerId: A.id, day: dayAt(30), onlineMinutes: 100, agentSilentMinutes: 0, offlineMinutes: 0, coverageMinutes: 50, firstObservedAt: new Date(), lastObservedAt: new Date() } })),
    'minutes that do not add up to the coverage are refused');
  check(await refused(() => prisma.endpointAvailabilityDaily.create({ data: { endpointId: a2.id, tenantId: tenant.id, customerId: A.id, day: dayAt(32), onlineMinutes: 1500, agentSilentMinutes: 0, offlineMinutes: 0, coverageMinutes: 1500, firstObservedAt: new Date(), lastObservedAt: new Date() } })),
    'more than 1,440 minutes in a day is refused');

  // ── Change history: a console rename ─────────────────────────────────────
  section('Change history');
  r = await req('PATCH', `/endpoints/${a3.id}`, { s: S.ownerA, body: { name: `PS-A3-renamed-${sfx}` } });
  if (r.status === 404 || r.status === 405) r = await req('PUT', `/endpoints/${a3.id}`, { s: S.ownerA, body: { name: `PS-A3-renamed-${sfx}` } });
  check(r.status === 200, 'A\'s owner renames a computer', msg(r));
  const ren = await prisma.endpointChange.findFirst({ where: { endpointId: a3.id, category: 'identity' } });
  check(ren && ren.subject === 'Name' && ren.before === a3.name && ren.after === `PS-A3-renamed-${sfx}` && ren.customerId === A.id, 'the rename is in the computer\'s change history, under its customer', JSON.stringify(ren));

  // ── The real sweeps write today's rows ───────────────────────────────────
  section('The sweeps write today\'s rows (about a minute)');
  const midnight = Date.parse('2027-01-01T00:00:00.000Z');
  eq(ymd(utcDay(midnight - 1)), '2026-12-31', 'the last millisecond before UTC midnight belongs to the previous day');
  eq(ymd(utcDay(midnight)), '2027-01-01', 'a poll at UTC midnight reads the next day');
  let avRows = [], pRows = [];
  for (let i = 0; i < 60; i++) {
    // Historical fixtures stay anchored to T0. The live sweeps can first run
    // after midnight, so use a fresh date shared by both queries per poll.
    const today = utcDay(Date.now());
    avRows = await prisma.endpointAvailabilityDaily.findMany({ where: { day: today, endpointId: { in: [a1.id, a2.id, pooled.id] } } });
    pRows = await prisma.endpointPatchDaily.findMany({ where: { day: today, endpointId: { in: [a1.id, a2.id, pooled.id] } } });
    if (avRows.length >= 2 && pRows.length >= 2) break;
    await sleep(2000);
  }
  const avOf = (e) => avRows.find((x) => x.endpointId === e.id);
  check(avOf(a1) && avOf(a1).onlineMinutes >= 1 && avOf(a1).offlineMinutes === 0 && avOf(a1).coverageMinutes === avOf(a1).onlineMinutes, 'the staleness sweep credits the online computer\'s minute as online', JSON.stringify(avOf(a1)));
  check(avOf(a2) && avOf(a2).offlineMinutes >= 1 && avOf(a2).onlineMinutes === 0, 'and the offline computer\'s as offline', JSON.stringify(avOf(a2)));
  check(!avOf(pooled), 'a pooled computer (no customer) gets no availability row');
  check(avRows.every((x) => x.customerId === A.id), 'each row carries the computer\'s customer');
  const pOf = (e) => pRows.find((x) => x.endpointId === e.id);
  check(pOf(a1)?.state === 'compliant' && pOf(a1).pendingSecurity === 0 && pOf(a1).scanAt, 'the score sweep writes today\'s patch row: a fresh empty scan is compliant', JSON.stringify(pOf(a1)));
  check(pOf(a2)?.state === 'unknown' && pOf(a2).detail === 'no_scan', 'no scan is stored as unknown, never compliant', JSON.stringify(pOf(a2)));
  check(!pOf(pooled), 'a pooled computer gets no patch row');
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { OR: [{ customerId: { in: ids } }, { name: { endsWith: sfx } }] }, select: { id: true } })).map((e) => e.id);
    await prisma.monitorAlert.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.supportSession.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.reportSchedule.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => undefined);
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const x of failures) console.log(`  - ${x}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
