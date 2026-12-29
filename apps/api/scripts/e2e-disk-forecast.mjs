#!/usr/bin/env node
/**
 * End-to-end proof of 0.239 (§235, mon.disk-forecast): an opt-in monitor,
 * DISK_FORECAST, raised by the monitoring sweep when a fixed drive's stored
 * volume history (EndpointDiskSample) says it will be full within N days, and
 * the same forecast on the device's Performance tab (GET /endpoints/:id/metrics).
 *
 *   - opt-in: with filling drives on record and no monitor, nothing is raised;
 *     the monitor is not recommended; a Business User without
 *     monitoring:configure cannot add it; a window other than 7, 14 or 30
 *     days and a zero-day line are refused; adding it is audited;
 *   - raise: FILL (C: at 90%, a point a day: about 10 days) raises one alert
 *     keyed by monitor, computer and drive, titled with the days, its detail
 *     carrying the method, the basis, the range and the free space from the
 *     inventory; SLOW (D: at 50%, a fifth of a point a day) and NEW (four
 *     readings) raise nothing, nor does BRAVO in a business with no monitor;
 *   - 0.246 (§243), Linux and macOS volumes: LINUX ("/" filling fast) raises
 *     one alert keyed by the mount (`disk-forecast:<id>:/`), titled "volume
 *     /"; its tmpfs `/run`, filling as fast, raises nothing, nor does MAC's
 *     APFS system volume; LHELD ("/" filling, in a maintenance window) is
 *     raised but held; a clean-up on "/" resolves LINUX's alert; FILL's
 *     Windows key and title are exactly 0.239's. Then Drive space
 *     (DRIVE_FREE): WIN's D: at 5% under `drive-free:<id>:D` as before,
 *     LINUX's /home at 3% under `drive-free:<id>:/home`, never LINUX's "/"
 *     (left to the system-disk monitor by default) or its tmpfs; LHELD's
 *     /data held by the window; more room on /home resolves it;
 *   - notification: the global policy's loopback webhook receives FILL's
 *     alert; HELD, filling as fast inside a maintenance window, is raised
 *     but held (suppressed) and nothing is posted about it;
 *   - the tab: FILL's forecast is "At the last 14 days' rate … full in about
 *     10 days"; NEW's says there is not enough history; no date is invented;
 *   - recovery: a reading 30 points lower on FILL (a clean-up) resolves its
 *     alert on the next forecast pass with the clean-up note, and the webhook
 *     is told it resolved; the tab then says space was freed;
 *   - removing the monitor closes HELD's alert as no longer applying.
 *
 * The 0.246 checks fail against the code before 0.246: there LINUX raised nothing (a
 * mount was not a drive) and `mounts` was an unknown parameter.
 *
 * Rows are synthetic: the volume readings are written to EndpointDiskSample
 * the way MetricsService.recordDisks writes them (used percent, rounded to
 * 0.1, one row per drive per pass). **No real computer, agent or webhook
 * receiver beyond a loopback one is involved.**
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-disk-forecast.mjs
 *
 * Port 4951 (the API); the webhook receiver listens on a loopback port the
 * system picks. MONITOR_SWEEP is on (every 2 s, forecast cadence 1 s)
 * because the sweep raises these alerts; the sweep acts on every alert in the
 * database, so the suite refuses a database with global monitors or a global
 * notification policy, and removes the global policy it sets.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database: name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.DISK_FORECAST_API_PORT ?? 4951);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'diskfc-e2e-password-123';
const HOUR = 3_600_000, DAY = 86_400_000;

let pass = 0, fail = 0;
const failures = [];
// Report outcomes only. Even malformed deliveries must never reach a log or a parse error.
function isForecastDelivery(hook) {
  if (!hook) return false;
  try { return JSON.parse(hook.body)?.alert?.kind === 'DISK_FORECAST'; }
  catch { return false; }
}

const clean = (value) => String(value).slice(0, 1500)
  .replace(/[\r\n]/g, ' ').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}#]|::/gu, '?');
const check = (c, n, d = '') => {
  const label = clean(n);
  if (c) {
    pass++;
    console.log(`  \x1b[32m✓\x1b[0m ${label}`);
  } else {
    fail++;
    const detail = clean(d);
    failures.push(`${label} — ${detail}`);
    console.log(`  \x1b[31m✗\x1b[0m ${label} — ${detail}`);
  }
};
const section = (t) => console.log(`\n\x1b[1m${clean(t)}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off',
  MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', MONITOR_INVENTORY_SECONDS: '1', MONITOR_FORECAST_SECONDS: '1',
  ROTATE_AFTER_USE_SWEEP: 'off', SCORE_SWEEP: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', AUTOMATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', MDM_SWEEP: 'off',
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS;
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
const hooks = [];
const hookServer = http.createServer((q, s) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { hooks.push({ path: q.url, body: b }); s.writeHead(200); s.end('ok'); }); });
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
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
const waitFor = async (fn, ms = 30_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(500); } };
const created = { businesses: [], users: [], endpoints: [] };
let setGlobalPolicy = false;

async function all() {
  check(isForecastDelivery({ body: '{"alert":{"kind":"DISK_FORECAST"}}' })
    && !isForecastDelivery(null) && !isForecastDelivery({ body: '{' })
    && !isForecastDelivery({ body: '{"alert":{"kind":"OTHER"}}' }),
    'only a well-formed forecast delivery matches');
  check(clean('a\r\nb\u001b\u0085\u2028\u2029\u202e#::') === 'a  b???????'
    && clean('x'.repeat(1501)).length === 1500, 'test diagnostics stay bounded and on one line');

  await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
  const HOOK = `http://127.0.0.1:${hookServer.address().port}/forecast-${sfx}`;
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.monitorRule.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has global monitors, and the monitoring sweep would act on them');
  if (await prisma.monitorNotifyPolicy.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has a global notification policy');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, six computers with 14 days of volume history');
  const mkBiz = async (tag) => { const c = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DF ${tag} ${sfx}` } }); created.businesses.push(c.id); return c; };
  const A = await mkBiz('Acme'), B = await mkBiz('Bravo');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `df-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'DF', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, { capabilities: ['computers:view', 'monitoring:alerts'] });
  const now0 = Date.now();
  // One reading every six hours for `days`, newest now: used% = f(days before now, ≤ 0).
  const history = async (ep, drive, f, days = 14) => {
    const data = [];
    for (let t = now0 - days * DAY; t <= now0; t += 6 * HOUR) data.push({ endpointId: ep.id, at: new Date(t), drive, used: Math.round(f((t - now0) / DAY) * 10) / 10 });
    await prisma.endpointDiskSample.createMany({ data });
    return data.length;
  };
  const mkPc = async (tag, biz, { platform = 'Windows 11 Pro', disks = null } = {}) => {
    const ep = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name: `DF-${tag}-${sfx}`, hostname: `DF-${tag}`, platform, status: 'ACTIVE',
      isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
      ...(disks ? { inventory: { create: { disks, collectedAt: new Date() } } } : {}),
    } });
    created.endpoints.push(ep.id);
    return ep;
  };
  const GB = 1024 ** 3;
  const fill = await mkPc('FILL', A, { disks: [{ drive: 'C:', totalBytes: 500 * GB, freeBytes: 50 * GB }] });
  await history(fill, 'C:', (x) => 90 + x); // a point a day from 90%: ≈ 10 days
  const slow = await mkPc('SLOW', A);
  await history(slow, 'D:', (x) => 50 + 0.2 * x); // ≈ 250 days
  const fresh = await mkPc('NEW', A);
  await history(fresh, 'C:', (x) => 90 + 3 * x, 0.8); // four readings
  const held = await mkPc('HELD', A);
  await history(held, 'C:', (x) => 92 + x); // ≈ 8 days, in a maintenance window
  // 0.246 (§243): volume lists as the Linux and macOS agents write them (disks_json): mount point, device, fsType, bytes.
  const linux = await mkPc('LINUX', A, { platform: 'Linux (Ubuntu 24.04)', disks: [
    { drive: '/', label: '/dev/sda2', fsType: 'ext4', totalBytes: 200 * GB, freeBytes: 10 * GB },
    { drive: '/run', label: 'tmpfs', fsType: 'tmpfs', totalBytes: GB, freeBytes: 10 * 1024 * 1024 },
    { drive: '/home', label: '/dev/sdb1', fsType: 'xfs', totalBytes: 100 * GB, freeBytes: 3 * GB },
  ] });
  await history(linux, '/', (x) => 95 + x); // ≈ 5 days
  await history(linux, '/run', (x) => 95 + x); // tmpfs: never a volume
  await history(linux, '/home', (x) => 50 + 0.1 * x); // ≈ 500 days
  const lheld = await mkPc('LHELD', A, { platform: 'Linux (Debian 12)', disks: [
    { drive: '/', label: '/dev/vda1', fsType: 'ext4', totalBytes: 50 * GB, freeBytes: 20 * GB },
    { drive: '/data', label: '/dev/vdb1', fsType: 'ext4', totalBytes: 100 * GB, freeBytes: 2 * GB },
  ] });
  await history(lheld, '/', (x) => 92 + x); // ≈ 8 days, in a maintenance window
  const mac = await mkPc('MAC', A, { platform: 'macOS 15.2', disks: [
    { drive: '/', label: '/dev/disk3s1s1', fsType: 'apfs', totalBytes: 500 * GB, freeBytes: 300 * GB },
    { drive: '/System/Volumes/', label: '/dev/disk3s6', fsType: 'apfs', totalBytes: 500 * GB, freeBytes: 10 * 1024 * 1024 },
  ] });
  await history(mac, '/System/Volumes/', (x) => 95 + x); // an APFS system volume: never a volume
  const win = await mkPc('WIN', A, { disks: [{ drive: 'C:', totalBytes: 100 * GB, freeBytes: 50 * GB }, { drive: 'D:', totalBytes: 100 * GB, freeBytes: 5 * GB }] });
  const bravo = await mkPc('BRAVO', B);
  await history(bravo, 'C:', (x) => 95 + x); // no monitor in B
  check(true, 'A: FILL (C: 90% +1/day), SLOW (D: 50% +0.2/day), NEW (4 readings), HELD (C: 92% +1/day, maintenance), LINUX ("/" filling, tmpfs /run filling, /home 3% free), LHELD ("/" filling, /data 2% free, maintenance), MAC (system volume filling), WIN (D: 5% free); B: BRAVO (filling, no monitor)');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { admin: await login(admin.email), ownerA: await login(ownerA.email), userA: await login(userA.email) };
  const up = { admin: await stepUp(s.admin) };
  const fcAlerts = () => prisma.monitorAlert.findMany({ where: { kind: 'DISK_FORECAST', customerId: { in: created.businesses } }, orderBy: { firstSeenAt: 'asc' } });

  section('Opt-in: filling drives on record, no monitor, no alert');
  await sleep(6000); // three monitoring sweeps
  check((await fcAlerts()).length === 0, 'no DISK_FORECAST alert exists until someone adds the monitor');
  let r = await req('GET', `/monitoring/rules?businessId=${A.id}`, { s: s.ownerA });
  check(r.status === 200 && !r.data.recommended.some((x) => x.kind === 'DISK_FORECAST'), 'it is not among the recommended monitors', msg(r));

  section('The Performance tab says the same, with its basis');
  r = await req('GET', `/endpoints/${fill.id}/metrics?range=7d`, { s: s.ownerA });
  const fFill = r.data?.diskForecast?.volumes?.find((v) => v.drive === 'C:');
  check(r.status === 200 && r.data.diskForecast?.windowDays === 14 && r.data.diskForecast?.method === 'theil-sen', 'the metrics read carries a 14-day Theil–Sen forecast', msg(r));
  check(fFill?.status === 'forecast' && Math.abs(fFill.daysToFull - 10) <= 1 && /^At the last 14 days' rate \(1 points a day\), full in about 10 days/.test(fFill.text), 'FILL: "At the last 14 days\' rate … full in about 10 days"', J(fFill));
  r = await req('GET', `/endpoints/${fresh.id}/metrics?range=24h`, { s: s.ownerA });
  const fNew = r.data?.diskForecast?.volumes?.[0];
  check(fNew?.status === 'insufficient' && fNew.reason === 'too_few_points' && !('daysToFull' in fNew) && /^No forecast: not enough history yet/.test(fNew.text), 'NEW: "not enough history", and no date', J(fNew));
  r = await req('GET', `/endpoints/${bravo.id}/metrics?range=24h`, { s: s.ownerA });
  check(r.status === 404, 'another business\'s computer is a 404, forecast included', msg(r));

  section('Notification: the global policy posts to a loopback webhook; a maintenance window on HELD');
  r = await req('PUT', '/monitoring/notify-policy', { s: up.admin, body: { scope: 'global', levels: [{ afterMinutes: 0, minSeverity: 'INFO', destinations: [{ label: 'Relay', url: HOOK }] }] } });
  setGlobalPolicy = r.status === 200;
  check(r.status === 200, 'the global policy posts to a loopback webhook (A has no policy of its own)', msg(r));
  r = await req('POST', '/monitoring/suppressions', { s: s.ownerA, body: { scope: 'endpoint', endpointId: held.id, reason: `Disk swap ${sfx}`, endsAt: new Date(Date.now() + 2 * HOUR).toISOString() } });
  check(r.status === 201 || r.status === 200, 'a maintenance window on HELD', msg(r));
  r = await req('POST', '/monitoring/suppressions', { s: s.ownerA, body: { scope: 'endpoint', endpointId: lheld.id, reason: `Volume resize ${sfx}`, endsAt: new Date(Date.now() + 2 * HOUR).toISOString() } });
  check(r.status === 201 || r.status === 200, 'a maintenance window on LHELD (Linux)', msg(r));

  section('Configuring the monitor: monitoring:configure, its bounds, audited');
  const body = (b, params = {}) => ({ scope: 'business', businessId: b.id, key: 'disk-forecast', kind: 'DISK_FORECAST', name: 'Disk forecast to fill', severity: 'WARNING', params });
  r = await req('POST', '/monitoring/rules', { s: s.userA, body: body(A) });
  check(r.status === 403, 'a Business User without monitoring:configure cannot add it (403)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: body(A, { windowDays: 10 }) });
  check(r.status === 400, 'a 10-day window is refused (7, 14 or 30 only) (400)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: body(A, { days: 0 }) });
  check(r.status === 400, 'a zero-day line is refused (400)', msg(r));
  const t0 = new Date(Date.now() - 1000);
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: body(A, { mounts: ['home'] }) });
  check(r.status === 400, '0.246: a mount point that is not absolute is refused (400)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: body(A) });
  check(r.status === 201 && r.data?.params?.days === 14 && r.data.params.windowDays === 14 && J(r.data.params.drives) === '[]' && J(r.data.params.exceptDrives) === '[]'
    && J(r.data.params.mounts) === '[]' && J(r.data.params.exceptMounts) === '[]', 'owner A adds the monitor (14 days over 14 days of history, every drive and every mount)', msg(r));
  const ruleA = r.data;
  const audit = await prisma.activityLog.findMany({ where: { action: 'MONITOR_RULE_CHANGED', createdAt: { gte: t0 }, customerId: A.id } });
  check(audit.length === 1 && audit[0].metadata?.kind === 'DISK_FORECAST', 'it is audited (MONITOR_RULE_CHANGED)', J(audit.map((x) => x.metadata)));

  section('Raise: one alert per drive forecast to fill within the line');
  await waitFor(async () => ((await fcAlerts()).length >= 4 ? true : null));
  await sleep(4000);
  const alerts = await fcAlerts();
  const by = (pc) => alerts.find((a) => a.endpointId === pc.id);
  const aFill = by(fill), aHeld = by(held), aLinux = by(linux), aLheld = by(lheld);
  check(alerts.length === 4 && aFill && aHeld && aLinux && aLheld, 'four alerts: FILL, HELD, LINUX and LHELD; none for SLOW (≈ 250 days), NEW (4 readings), MAC (its system volume) or BRAVO (no monitor)', J(alerts.map((a) => [a.endpointId, a.dedupKey, a.title])));
  check(aFill?.dedupKey === `disk-forecast:${fill.id}:C` && aFill.state === 'OPEN' && aFill.title === `${fill.name}: drive C: forecast full in about 10 days`, 'FILL: keyed by monitor, computer and drive; titled with the days', J(aFill && { dk: aFill.dedupKey, title: aFill.title }));
  const d = aFill?.detail ?? {};
  check(d.method === 'theil-sen' && d.windowDays === 14 && d.thresholdDays === 14 && d.daysSoonest <= d.daysToFull && d.daysToFull <= d.daysLatest && /At the last 14 days' rate/.test(d.basis) && d.freeMb === 50 * 1024 && d.totalMb === 500 * 1024, 'its detail: method, window, line, range, basis, and the free space from the inventory', J(d));
  check(aHeld?.suppressed === true, 'HELD\'s alert is raised but held by its maintenance window', J(aHeld && { suppressed: aHeld.suppressed }));

  section('0.246 (§243): a Linux mount point is a volume, with one alert keyed by the mount');
  check(alerts.filter((a) => a.endpointId === linux.id).length === 1 && aLinux?.dedupKey === `disk-forecast:${linux.id}:/` && aLinux.state === 'OPEN' && aLinux.suppressed === false,
    'LINUX: one alert, keyed by monitor, computer and mount ("/"); its tmpfs /run (filling as fast) and its slow /home raise nothing', J(alerts.filter((a) => a.endpointId === linux.id).map((a) => a.dedupKey)));
  check(aLinux?.title === `${linux.name}: volume / forecast full in about 5 days` && aLinux.detail?.drive === '/' && aLinux.detail?.freeMb === 10 * 1024 && aLinux.detail?.totalMb === 200 * 1024,
    'LINUX: titled "volume /", with the free space from the inventory', J(aLinux && { title: aLinux.title, d: aLinux.detail?.drive, f: aLinux.detail?.freeMb }));
  check(aLheld?.dedupKey === `disk-forecast:${lheld.id}:/` && aLheld.suppressed === true, 'LHELD: raised under its mount key and held by its maintenance window', J(aLheld && { dk: aLheld.dedupKey, suppressed: aLheld.suppressed }));
  check(!alerts.some((a) => a.endpointId === mac.id), 'MAC: the APFS system volume is never a volume');
  check(aFill?.dedupKey === `disk-forecast:${fill.id}:C` && aHeld?.dedupKey === `disk-forecast:${held.id}:C` && /: drive C: forecast full in about/.test(aHeld?.title ?? ''), 'Windows unchanged: FILL and HELD keep the 0.239 key (letter) and wording ("drive C:")');
  r = await req('GET', `/monitoring/alerts/${aLinux.id}`, { s: s.ownerA });
  check(r.status === 200 && /A volume \(\/\) is forecast/.test(J(r.data)), 'LINUX\'s alert opens through the API and its explanation names the volume', msg(r));
  const hook = await waitFor(async () => hooks.find((h) => h.body.includes(fill.id)) ?? null, 20_000);
  check(isForecastDelivery(hook), 'FILL\'s alert reaches the webhook', hook ? 'unexpected delivery' : 'no matching delivery');
  await sleep(4000);
  check(!hooks.some((h) => h.body.includes(held.id)), 'nothing about HELD: the maintenance window held it');
  const lhook = await waitFor(async () => hooks.find((h) => h.body.includes(linux.id)) ?? null, 20_000);
  check(!!lhook && !hooks.some((h) => h.body.includes(lheld.id)), 'LINUX\'s alert reaches the webhook; nothing about LHELD (held)');
  r = await req('GET', `/monitoring/alerts/${aFill.id}`, { s: s.ownerA });
  check(r.status === 200 && /forecast/i.test(J(r.data)), 'the alert opens through the API, with its explanation', msg(r));

  section('Recovery: a clean-up on FILL resolves its alert on the next forecast pass');
  const hooksBefore = hooks.length;
  await prisma.endpointDiskSample.create({ data: { endpointId: fill.id, at: new Date(), drive: 'C:', used: 60 } });
  const resolved = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aFill.id } }); return a?.state === 'RESOLVED' ? a : null; }, 20_000);
  check(!!resolved && /space was freed on drive C:/.test(resolved.resolveNote ?? '') && resolved.resolvedById === null, 'FILL\'s alert is resolved by the monitor, with the clean-up note', J(resolved && { note: resolved.resolveNote }));
  const told = await waitFor(async () => hooks.slice(hooksBefore).find((h) => h.body.includes(fill.id) && /resolved/.test(h.body)) ?? null, 20_000);
  check(!!told, 'the webhook is told it resolved', 'no matching resolution delivery');
  await sleep(4000);
  check((await prisma.monitorAlert.count({ where: { endpointId: fill.id, kind: 'DISK_FORECAST', state: { not: 'RESOLVED' } } })) === 0, 'and no new alert is raised after the clean-up');
  r = await req('GET', `/endpoints/${fill.id}/metrics?range=24h`, { s: s.ownerA });
  const after = r.data?.diskForecast?.volumes?.find((v) => v.drive === 'C:');
  check(after?.status === 'insufficient' && after.reason === 'cleanup' && /space was freed recently/.test(after.text), 'the tab says space was freed and the forecast restarts', J(after));

  section('0.246 (§243): recovery on a Linux mount resolves its alert, and only it');
  await prisma.endpointDiskSample.create({ data: { endpointId: linux.id, at: new Date(), drive: '/', used: 60 } });
  const lres = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aLinux.id } }); return a?.state === 'RESOLVED' ? a : null; }, 20_000);
  check(!!lres && lres.resolveNote === 'Cleared: space was freed on volume /; the forecast restarts from there.' && lres.resolvedById === null, 'LINUX\'s alert is resolved by the monitor, with the clean-up note naming the volume', J(lres && { note: lres.resolveNote }));
  await sleep(4000);
  check((await prisma.monitorAlert.count({ where: { endpointId: linux.id, kind: 'DISK_FORECAST', state: { not: 'RESOLVED' } } })) === 0, 'and no new alert is raised for LINUX after the clean-up');
  check((await prisma.monitorAlert.findUnique({ where: { id: aLheld.id } }))?.state === 'OPEN', 'LHELD\'s alert is untouched (still open, still held)');

  section('0.246 (§243): Drive space — Windows letters as before, Linux mounts by mount, / left to the system-disk monitor');
  const dfAlerts = () => prisma.monitorAlert.findMany({ where: { kind: 'DRIVE_FREE', customerId: { in: created.businesses } }, orderBy: { firstSeenAt: 'asc' } });
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: { scope: 'business', businessId: A.id, key: 'drive-free', kind: 'DRIVE_FREE', name: 'Drive space', severity: 'WARNING', params: { minFreePercent: 10 } } });
  check(r.status === 201 && J(r.data?.params?.exceptMounts) === J(['/']) && J(r.data.params.mounts) === '[]', 'owner A adds Drive space at 10%: every drive and mount, except / by default', msg(r));
  const ruleDf = r.data;
  await waitFor(async () => ((await dfAlerts()).length >= 3 ? true : null));
  await sleep(4000);
  const dfs = await dfAlerts();
  const dk = (pc, v) => dfs.find((a) => a.dedupKey === `drive-free:${pc.id}:${v}`);
  check(dfs.length === 3 && dk(win, 'D') && dk(linux, '/home') && dk(lheld, '/data'), 'three alerts: WIN D:, LINUX /home, LHELD /data; none for LINUX / (5% free, left to the system-disk monitor), its tmpfs /run, MAC\'s system volume or WIN C:', J(dfs.map((a) => a.dedupKey)));
  check(dk(win, 'D')?.title === `${win.name}: drive D: 5.0% free` && dk(win, 'D').suppressed === false, 'Windows unchanged: WIN D: keyed by the letter, titled "drive D:"', J(dk(win, 'D') && { title: dk(win, 'D').title }));
  check(dk(linux, '/home')?.title === `${linux.name}: volume /home 3.0% free` && dk(linux, '/home').suppressed === false, 'LINUX /home: keyed by the mount, titled "volume /home"', J(dk(linux, '/home') && { title: dk(linux, '/home').title }));
  check(dk(lheld, '/data')?.suppressed === true, 'LHELD /data: raised but held by the maintenance window', J(dk(lheld, '/data') && { suppressed: dk(lheld, '/data').suppressed }));
  const homeId = dk(linux, '/home')?.id;
  await prisma.endpointInventory.update({ where: { endpointId: linux.id }, data: { disks: [
    { drive: '/', label: '/dev/sda2', fsType: 'ext4', totalBytes: 200 * GB, freeBytes: 10 * GB },
    { drive: '/run', label: 'tmpfs', fsType: 'tmpfs', totalBytes: GB, freeBytes: 10 * 1024 * 1024 },
    { drive: '/home', label: '/dev/sdb1', fsType: 'xfs', totalBytes: 100 * GB, freeBytes: 50 * GB },
  ], collectedAt: new Date() } });
  const hres = homeId ? await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: homeId } }); return a?.state === 'RESOLVED' ? a : null; }, 20_000) : null;
  check(!!hres && hres.resolveNote === 'Cleared: volume /home has room again.', 'more room on /home resolves its alert, with a note naming the volume', J(hres && { note: hres.resolveNote }));
  check((await prisma.monitorAlert.findFirst({ where: { dedupKey: `drive-free:${win.id}:D` } }))?.state === 'OPEN', 'WIN D: is untouched');
  r = await req('DELETE', `/monitoring/rules/${ruleDf.id}`, { s: s.ownerA });
  check(r.status === 200 || r.status === 204, 'owner A removes Drive space', msg(r));

  section('Removing the monitor closes what it raised');
  r = await req('DELETE', `/monitoring/rules/${ruleA.id}`, { s: s.ownerA });
  check(r.status === 200 || r.status === 204, 'owner A removes the monitor', msg(r));
  const closed = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aHeld.id } }); return a?.state === 'RESOLVED' ? a : null; }, 20_000);
  check(!!closed && /no longer applies/.test(closed.resolveNote ?? ''), 'HELD\'s alert is closed as no longer applying', J(closed && { note: closed.resolveNote }));
}

async function cleanup() {
  await stopApi();
  hookServer.close();
  try {
    const ids = created.businesses;
    const eps = created.endpoints;
    const alerts = (await prisma.monitorAlert.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((a) => a.id);
    await prisma.monitorAlertEvent.deleteMany({ where: { alertId: { in: alerts } } });
    await prisma.monitorAlert.deleteMany({ where: { id: { in: alerts } } });
    await prisma.endpointMonitorState.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => undefined);
    await prisma.monitorRule.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.monitorSuppression.deleteMany({ where: { customerId: { in: ids } } }).catch(() => undefined);
    if (setGlobalPolicy) await prisma.monitorNotifyPolicy.deleteMany({ where: { scopeKey: 'global' } });
    await prisma.endpointDiskSample.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } }).catch((e) => console.error('endpoints:', clean(e.message).slice(0, 300)));
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('businesses:', clean(e.message).slice(0, 300)));
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', clean(e.message).slice(0, 300)));
  } catch (e) { check(false, 'cleanup', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { check(false, 'crashed', e?.stack ?? e); })
  .finally(async () => {
    const logs = api?.log ?? '';
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) {
      for (const f of failures) console.log(`  - ${f}`);
      console.log('API output (tail)', clean(logs.slice(-1500)));
      process.exit(1);
    }
    process.exit(0);
  });
