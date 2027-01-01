#!/usr/bin/env node
/**
 * End-to-end proof of 0.326 (§352; pm.os-support-fleet-warning,
 * pm.quality-update-staleness): out-of-support Windows across the fleet and a
 * monitor that says so once.
 *
 *   - the device list: every row carries the server's Windows support state;
 *     `osSupport=ended|ending` lists exactly the computers osSupport() puts in
 *     that state (the SQL twin agrees with the function, channel by channel:
 *     Home/Pro, Enterprise, IoT Enterprise, LTSC, Server); unknown (a build
 *     the table does not know, no inventory) and Linux never match; another
 *     value is a 400; a customer's owner never sees another customer's
 *     computers and naming that customer is a 403; the CSV says it too; a
 *     saved view may store the filter and a rule group may not;
 *   - the dashboard: the count of ended computers is the list's, and links
 *     to the filtered list;
 *   - the Patches read: the Windows support chip's state, and the Monthly
 *     updates row: unknown while the Security Update Guide feed is off;
 *     behind when a stored month lists a fix released 60 days ago above the
 *     reported revision; current when the revision has it;
 *   - the WINDOWS_SUPPORT monitor: opt-in (nothing raised until it is added;
 *     not recommended); monitoring:configure and its bounds; one alert per
 *     computer with the engine's own cause (ended, behind, ending), titled
 *     with dates and carrying the fix and the words about Extended Security
 *     Updates; the loopback webhook told once per alert however many sweeps
 *     run; a supported build resolves the alert; a cause that changes (ending
 *     to ended) resolves and re-raises, told once more; removing the monitor
 *     closes the rest.
 *
 * Expectations are computed from dist's own functions (fleetOsSupport,
 * evaluateWindowsSupport) at the time of the run, so the suite proves the
 * list, the dashboard, the Patches read and the sweep agree with the rule as
 * it stands; unit-os-support-fleet.mjs proves the rule on fixed dates. Where
 * a fixed production shape is checked (Windows 10 22H2 ended 2025-10-14) it
 * is only while the end-of-servicing table is trusted.
 *
 * Rows are synthetic. **No real computer, agent, feed or webhook receiver
 * beyond a loopback one is involved**; VULN_FEED_SWEEP is off, so turning the
 * msrc feed's setting on never fetches anything.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-os-support.mjs
 *
 * Port 4963 (OS_SUPPORT_API_PORT). MONITOR_SWEEP is on (every 2 s, inventory
 * cadence 1 s) because the sweep raises these alerts; the sweep acts on every
 * alert in the database, so the suite refuses a database with global monitors
 * or a global notification policy, and removes the global policy it sets.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const F = require(path.join(dist, 'patching/os-support-fleet.js'));
const ENG = require(path.join(dist, 'monitoring/engine.js'));
const I = require(path.join(dist, 'diagnostics-catalog/interpret.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error('Refusing to run against database: name must contain "scratch" or "test".'); process.exit(2); }
const PORT = Number(process.env.OS_SUPPORT_API_PORT ?? 4963);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'ossupport-e2e-password-123';
const DAY = 86_400_000;

let pass = 0, fail = 0;
const failures = [];
const clean = (value) => String(value).slice(0, 1500).replace(/[\r\n]/g, ' ').replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}#]|::/gu, '?');
const check = (c, n, d = '') => {
  const label = clean(n);
  if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${label}`); } else { fail++; const detail = clean(d); failures.push(`${label} — ${detail}`); console.log(`  \x1b[31m✗\x1b[0m ${label} — ${detail}`); }
};
const section = (t) => console.log(`\n\x1b[1m${clean(t)}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);
const sameSet = (a, b) => J([...a].sort()) === J([...b].sort());

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off',
  MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', MONITOR_INVENTORY_SECONDS: '1', MONITOR_FORECAST_SECONDS: '3600',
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
const created = { businesses: [], users: [], endpoints: [], views: [], docs: [] };
let setGlobalPolicy = false;
let feedBefore;

/** A (build, channel) of the table whose support ends 3–300 days from now, for an `ending` computer whatever the date of the run. */
function endingFixture(now) {
  for (const [build, row] of Object.entries(I.OS_SUPPORT)) {
    for (const ch of F.CHANNELS) {
      const d = row[ch];
      if (!d) continue;
      const left = (new Date(`${d}T00:00:00Z`).getTime() - now) / DAY;
      if (left > 3 && left < 300) return { build, caption: F.CHANNEL_CAPTION[ch], endsOn: d };
    }
  }
  return null;
}

async function all() {
  await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
  const HOOK = `http://127.0.0.1:${hookServer.address().port}/os-support-${sfx}`;
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.monitorRule.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has global monitors, and the monitoring sweep would act on them');
  if (await prisma.monitorNotifyPolicy.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has a global notification policy');
  feedBefore = await prisma.vulnFeedSetting.findUnique({ where: { feed: 'msrc' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const NOW0 = Date.now();
  const tableTrusted = NOW0 - new Date(I.OS_TABLE_REVIEWED).getTime() <= 365 * DAY;
  const ending = endingFixture(NOW0);

  section('Fixtures (synthetic): two customers, Windows builds across the channels, Linux, no inventory');
  const mkBiz = async (tag) => { const c = await prisma.customer.create({ data: { tenantId: tenant.id, name: `OS ${tag} ${sfx}` } }); created.businesses.push(c.id); return c; };
  const A = await mkBiz('Acme'), B = await mkBiz('Bravo');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `os-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'OS', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, { capabilities: ['computers:view', 'monitoring:alerts'] });
  const fx = new Map();
  const mkPc = async (tag, biz, { platform = 'windows', caption = null, build = null, revision = null } = {}) => {
    const ep = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name: `OS-${tag}-${sfx}`, hostname: `OS-${tag}`, platform, status: 'ACTIVE', agentVersion: '0.325.0',
      isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
      ...(caption || build ? { inventory: { create: { osCaption: caption, osBuild: build, osRevision: revision, collectedAt: new Date() } } } : {}),
    } });
    created.endpoints.push(ep.id);
    fx.set(tag, { ep, facts: { platform, agentVersion: '0.325.0', osCaption: caption, osBuild: build, osRevision: revision, inventoryAt: caption || build ? Date.now() : null } });
    return ep;
  };
  await mkPc('W10', A, { caption: 'Microsoft Windows 10 Pro', build: '19045', revision: 6456 });
  await mkPc('W1121', A, { caption: 'Microsoft Windows 11 Pro', build: '22000', revision: 3260 });
  await mkPc('W1123E', A, { caption: 'Microsoft Windows 11 Enterprise', build: '22631', revision: 6000 });
  await mkPc('IOT', A, { caption: 'Microsoft Windows 10 IoT Enterprise', build: '19045', revision: 6456 });
  await mkPc('LTSC', A, { caption: 'Microsoft Windows 10 Enterprise LTSC 2021', build: '19044', revision: 6000 });
  await mkPc('SRV', A, { caption: 'Microsoft Windows Server 2022 Standard', build: '20348', revision: 4000 });
  await mkPc('W1125', A, { caption: 'Microsoft Windows 11 Pro', build: '26200', revision: 6000 });
  await mkPc('W1125OK', A, { caption: 'Microsoft Windows 11 Pro', build: '26200', revision: 8000 });
  await mkPc('ODD', A, { caption: 'Microsoft Windows 11 Pro', build: '99999', revision: 1 });
  await mkPc('NOINV', A);
  await mkPc('LNX', A, { platform: 'linux', caption: 'Ubuntu 24.04 LTS', build: '19045' });
  if (ending) await mkPc('ENDING', A, { caption: ending.caption, build: ending.build, revision: 1000 });
  await mkPc('BW10', B, { caption: 'Microsoft Windows 10 Pro', build: '19045', revision: 6456 });
  check(true, `A: ${[...fx.keys()].filter((k) => k !== 'BW10').join(', ')}; B: BW10${ending ? ` (ENDING: build ${ending.build}, ends ${ending.endsOn})` : ' (no table date 3–300 days away: no ENDING computer this run)'}`);
  const stateOf = (tag, now = Date.now()) => { const f = fx.get(tag).facts; return F.fleetOsSupport({ platform: f.platform, osCaption: f.osCaption, osBuild: f.osBuild, inventoryAt: f.inventoryAt ? new Date(f.inventoryAt) : null }, now).state; };
  const aTags = [...fx.keys()].filter((k) => k !== 'BW10');
  const tagsIn = (state, tags = aTags) => tags.filter((t) => stateOf(t) === state);
  const idsOf = (tags) => tags.map((t) => fx.get(t).ep.id);
  if (tableTrusted) {
    check(stateOf('W10') === 'ended' && stateOf('W1121') === 'ended' && stateOf('IOT') === 'ended' && stateOf('ODD') === 'unknown' && stateOf('NOINV') === 'unknown' && stateOf('LNX') === 'not_assessed',
      'the rule as it stands: Windows 10 22H2 and 11 21H2 ended, IoT Enterprise 22H2 ended, an unknown build and no inventory unknown, Linux not assessed');
  }

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { admin: await login(admin.email), ownerA: await login(ownerA.email), userA: await login(userA.email) };
  const up = { admin: await stepUp(s.admin) };

  section('The device list: the server decides each row\'s Windows support');
  let r = await req('GET', '/endpoints/list?pageSize=200', { s: s.ownerA });
  const rows = r.data?.rows ?? [];
  const mine = rows.filter((x) => idsOf(aTags).includes(x.id));
  check(r.status === 200 && mine.length === aTags.length && !rows.some((x) => x.id === fx.get('BW10').ep.id), 'owner A sees A\'s computers, never B\'s', msg(r));
  const wrong = aTags.filter((t) => rows.find((x) => x.id === fx.get(t).ep.id)?.osSupport?.state !== stateOf(t));
  check(wrong.length === 0, 'every row\'s osSupport.state is fleetOsSupport\'s (ended, ending, supported, unknown, not assessed)', J(wrong.map((t) => [t, rows.find((x) => x.id === fx.get(t).ep.id)?.osSupport, stateOf(t)])));
  const w10row = rows.find((x) => x.id === fx.get('W10').ep.id);
  if (tableTrusted) check(w10row?.osSupport?.endsOn === '2025-10-14' && /Extended Security Updates, which cannot be seen from here/.test(w10row.osSupport.detail ?? ''), 'Windows 10 22H2: ended 2025-10-14, and the detail says ESU cannot be seen', J(w10row?.osSupport));

  section('The filter: exactly osSupport()\'s computers, by the SQL twin');
  for (const st of ['ended', 'ending']) {
    r = await req('GET', `/endpoints/list?pageSize=200&osSupport=${st}`, { s: s.ownerA });
    const got = (r.data?.rows ?? []).map((x) => x.id);
    check(r.status === 200 && sameSet(got, idsOf(tagsIn(st))), `osSupport=${st}: exactly ${tagsIn(st).join(', ') || 'none'}`, J({ got: got.map((id) => [...fx].find(([, v]) => v.ep.id === id)?.[0]), want: tagsIn(st) }));
  }
  r = await req('GET', '/endpoints/list?pageSize=200&osSupport=ended', { s: s.ownerA });
  const endedIds = (r.data?.rows ?? []).map((x) => x.id);
  check(!endedIds.includes(fx.get('ODD').ep.id) && !endedIds.includes(fx.get('NOINV').ep.id) && !endedIds.includes(fx.get('LNX').ep.id), 'Unknown is never ended: the unknown build, no inventory and Linux (with a Windows-looking build) never match');
  if (tableTrusted) check(endedIds.includes(fx.get('IOT').ep.id) && endedIds.includes(fx.get('W1123E').ep.id) === (stateOf('W1123E') === 'ended'), 'the channel in SQL: IoT Enterprise on the Enterprise date, Enterprise on its own');
  r = await req('GET', `/endpoints/list?pageSize=200&osSupport=ended&businessId=${A.id}`, { s: s.admin });
  check(r.status === 200 && sameSet((r.data?.rows ?? []).map((x) => x.id), idsOf(tagsIn('ended'))), 'a Platform Admin with customer A: the same set', msg(r));
  r = await req('GET', '/endpoints/list?pageSize=200&osSupport=ended', { s: s.admin });
  check(r.status === 200 && (r.data?.rows ?? []).some((x) => x.id === fx.get('BW10').ep.id) === (stateOf('BW10', Date.now()) === 'ended'), 'a Platform Admin with no customer chosen: B\'s ended computer too', msg(r));
  r = await req('GET', `/endpoints/list?osSupport=ended&businessId=${B.id}`, { s: s.ownerA });
  check(r.status === 403, 'owner A naming customer B is a 403, not an empty page', msg(r));
  r = await req('GET', '/endpoints/list?osSupport=unknown', { s: s.ownerA });
  check(r.status === 400, 'osSupport=unknown is a 400 (closed values: ended, ending)', msg(r));
  r = await req('GET', '/endpoints/list?osSupport=ended%27%20OR%201%3D1', { s: s.ownerA });
  check(r.status === 400, 'an injected value is a 400', msg(r));
  r = await req('GET', '/endpoints/list/export.csv?osSupport=ended', { s: s.ownerA });
  const csvHead = r.text.split('\r\n')[0] ?? '';
  check(r.status === 200 && /"Windows support","Windows support ends"/.test(csvHead) && r.text.split('\r\n').filter((l) => l.includes('"ended"')).length === tagsIn('ended').length, 'the CSV carries the Windows support state and end date, the filtered rows only', csvHead.slice(0, 200));
  r = await req('POST', '/device-views', { s: s.ownerA, body: { name: `Out of support ${sfx}`, filters: { osSupport: 'ended' }, columns: ['name', 'os'], sort: 'name', dir: 'asc', density: 'comfortable', shared: false } });
  if (r.data?.id) created.views.push(r.data.id);
  check((r.status === 201 || r.status === 200) && r.data?.filters?.osSupport === 'ended', 'a saved view may store osSupport=ended', msg(r));
  r = await req('POST', '/device-groups', { s: s.ownerA, body: { name: `OOS ${sfx}`, kind: 'rule', rule: { osSupport: 'ended' } } });
  check(r.status === 400 && /osSupport/.test(r.text), 'a rule group may not select by it (400, named)', msg(r));

  section('The dashboard: the count is the list\'s, and links to it');
  r = await req('GET', '/dashboard/overview', { s: s.ownerA });
  check(r.status === 200 && r.data?.osSupport?.ended === tagsIn('ended').length && r.data.osSupport.ending === tagsIn('ending').length, `owner A: ${tagsIn('ended').length} ended and ${tagsIn('ending').length} ending, as the list`, J(r.data?.osSupport));
  check(r.data?.links?.osSupport === `/endpoints?osSupport=ended&businessId=${A.id}`, 'it links to the filtered device list, in the owner\'s own customer', J(r.data?.links?.osSupport));
  r = await req('GET', `/dashboard/overview?businessId=${B.id}`, { s: s.admin });
  check(r.status === 200 && r.data?.osSupport?.ended === (stateOf('BW10') === 'ended' ? 1 : 0) && r.data?.links?.osSupport === `/endpoints?osSupport=ended&businessId=${B.id}`, 'a Platform Admin on customer B: B\'s count, and the link keeps the customer', J({ os: r.data?.osSupport, link: r.data?.links?.osSupport }));

  section('The Patches read: the Windows support chip and Monthly updates');
  r = await req('GET', `/endpoints/${fx.get('W10').ep.id}/patches`, { s: s.ownerA });
  check(r.status === 200 && r.data?.windowsSupport?.state === stateOf('W10') && r.data.qualityUpdates?.state === 'unknown' && r.data.qualityUpdates.reason === 'feed_off', 'W10: the chip\'s state is the list\'s; with the feed off, monthly updates are unknown (feed_off), never current', J({ ws: r.data?.windowsSupport?.state, q: r.data?.qualityUpdates }));
  r = await req('GET', `/endpoints/${fx.get('LNX').ep.id}/patches`, { s: s.ownerA });
  check(r.status === 200 && r.data?.windowsSupport?.state === 'not_assessed' && r.data.qualityUpdates?.state === 'not_applicable', 'Linux: not assessed, not applicable', J({ ws: r.data?.windowsSupport, q: r.data?.qualityUpdates?.state }));
  r = await req('GET', `/endpoints/${fx.get('BW10').ep.id}/patches`, { s: s.ownerA });
  check(r.status === 404 || r.status === 403, 'another customer\'s computer is refused', msg(r));
  // The stored Security Update Guide months, as the msrc feed writes them (one document 60 days old, one 10 days old).
  // Month ids the guide can never have stored here (the feed keeps the newest six), refused if present.
  const DOC_ID = { old: '2019-Jan', new: '2019-Feb' };
  if (await prisma.vulnMsrcDoc.count({ where: { docId: { in: Object.values(DOC_ID) } } })) throw new Error('refusing: this database already has guide months 2019-Jan or 2019-Feb');
  const doc = async (tag, daysAgo, fixes) => {
    const id = DOC_ID[tag];
    await prisma.vulnMsrcDoc.create({ data: { docId: id, releasedAt: new Date(Date.now() - daysAgo * DAY), fetchedAt: new Date(), rows: fixes.length } });
    created.docs.push(id);
    await prisma.vulnMsrcFix.createMany({ data: fixes.map((f, i) => ({ docId: id, cveId: `CVE-2099-${String(1000 + i)}${tag.length}`, build: f.build, family: f.family ?? 'client', fixedRevision: f.rev, kb: f.kb ?? null })) });
  };
  await doc('old', 60, [{ build: '26200', rev: 7000, kb: 'KB5099001' }, { build: '26200', rev: 6900, kb: 'KB5099001' }, { build: '20348', rev: 5000, family: 'server', kb: 'KB5099002' }]);
  await doc('new', 10, [{ build: '26200', rev: 9000, kb: 'KB5099003' }]);
  await prisma.vulnFeedSetting.upsert({ where: { feed: 'msrc' }, create: { feed: 'msrc', enabled: true, lastSuccessAt: new Date(), lastResult: 'OK' }, update: { enabled: true, lastSuccessAt: new Date(), lastResult: 'OK' } });
  r = await req('GET', `/endpoints/${fx.get('W1125').ep.id}/patches`, { s: s.ownerA });
  const q1 = r.data?.qualityUpdates;
  check(r.status === 200 && q1?.state === 'behind' && q1.missing?.fixedRevision === 7000 && q1.missing.kb === 'KB5099001' && q1.days === 60, 'W1125 at revision 6000: behind, missing the month released 60 days ago (KB5099001, 26200.7000); the 10-day-old month is not counted yet', J(q1));
  check(/is missing the monthly update Microsoft released on \d{4}-\d{2}-\d{2} \(KB5099001, revision 26200\.7000\), 60 days ago\./.test(q1?.detail ?? ''), 'its words name the date, the KB and the revision', q1?.detail);
  r = await req('GET', `/endpoints/${fx.get('W1125OK').ep.id}/patches`, { s: s.ownerA });
  check(r.status === 200 && r.data?.qualityUpdates?.state === 'current', 'W1125OK at revision 8000: current (the 9000 fix is 10 days old)', J(r.data?.qualityUpdates));
  r = await req('GET', `/endpoints/${fx.get('SRV').ep.id}/patches`, { s: s.ownerA });
  check(r.status === 200 && r.data?.qualityUpdates?.state === 'behind' && r.data.qualityUpdates.missing?.kb === 'KB5099002', 'SRV (Server 2022 at 4000): behind, by the server-family row', J(r.data?.qualityUpdates));
  r = await req('GET', `/endpoints/${fx.get('ODD').ep.id}/patches`, { s: s.ownerA });
  check(r.status === 200 && r.data?.qualityUpdates?.reason === 'build_not_in_guide', 'ODD: no stored month for its build, unknown', J(r.data?.qualityUpdates));
  // Every stored month, as the API reads them (quality-fixes.ts qualityFixesFor).
  const fixesFor = async (build) => (await prisma.$queryRaw`SELECT DISTINCT ON (f."docId", f.build, f.family) f.build, f.family, f."fixedRevision", f.kb, d."releasedAt"
      FROM "VulnMsrcFix" f JOIN "VulnMsrcDoc" d ON d."docId" = f."docId" WHERE f.build = ${build} ORDER BY f."docId", f.build, f.family, f."fixedRevision" DESC`)
    .map((x) => ({ build: x.build, family: x.family, fixedRevision: x.fixedRevision, kb: x.kb, releasedAt: new Date(x.releasedAt).getTime() }));

  section('Opt-in: out-of-support computers on record, no monitor, no alert');
  const wsAlerts = () => prisma.monitorAlert.findMany({ where: { kind: 'WINDOWS_SUPPORT', customerId: { in: created.businesses } }, orderBy: { firstSeenAt: 'asc' } });
  await sleep(5000);
  check((await wsAlerts()).length === 0, 'no WINDOWS_SUPPORT alert exists until someone adds the monitor');
  r = await req('GET', `/monitoring/rules?businessId=${A.id}`, { s: s.ownerA });
  check(r.status === 200 && !r.data.recommended.some((x) => x.kind === 'WINDOWS_SUPPORT'), 'it is not among the recommended monitors', msg(r));

  section('Notification: the global policy posts to a loopback webhook');
  r = await req('PUT', '/monitoring/notify-policy', { s: up.admin, body: { scope: 'global', levels: [{ afterMinutes: 0, minSeverity: 'INFO', destinations: [{ label: 'Relay', url: HOOK }] }] } });
  setGlobalPolicy = r.status === 200;
  check(r.status === 200, 'the global policy posts to a loopback webhook', msg(r));

  section('Configuring the monitor: monitoring:configure and its bounds');
  const body = (params = {}) => ({ scope: 'business', businessId: A.id, key: 'windows-support', kind: 'WINDOWS_SUPPORT', name: 'Windows support', severity: 'WARNING', params });
  r = await req('POST', '/monitoring/rules', { s: s.userA, body: body() });
  check(r.status === 403, 'a Business User without monitoring:configure cannot add it (403)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: body({ behindDays: 10 }) });
  check(r.status === 400, 'a 10-day monthly-update window is refused (0 or 30–180) (400)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: body({ daysBefore: 300 }) });
  check(r.status === 201 && r.data?.params?.daysBefore === 300 && r.data.params.behindDays === 45, 'owner A adds it (300 days before the end, monthly updates after 45 days)', msg(r));
  const ruleA = r.data;

  section('Raise: one alert per computer, with the engine\'s own cause');
  const P = { daysBefore: 300, behindDays: 45 };
  const rule = { id: 'x', scopeKey: 'b', key: 'windows-support', kind: 'WINDOWS_SUPPORT', enabled: true, severity: 'WARNING', params: P, name: 'Windows support' };
  const expectOf = async (tag) => {
    const f = fx.get(tag).facts;
    const v = ENG.evaluateWindowsSupport(rule, f, fx.get(tag).ep.name, f.osBuild ? await fixesFor(f.osBuild) : [], 'fresh', ENG.EMPTY_STATE, new Date());
    return v.verdict === 'breach' ? { cause: v.detail.cause, title: v.title } : null;
  };
  const expected = new Map();
  for (const t of aTags) expected.set(t, await expectOf(t));
  const raising = aTags.filter((t) => expected.get(t));
  await waitFor(async () => ((await wsAlerts()).length >= raising.length ? true : null));
  await sleep(3000);
  let alerts = await wsAlerts();
  const byTag = (t, as = alerts) => as.filter((a) => a.endpointId === fx.get(t).ep.id);
  check(alerts.length === raising.length && raising.every((t) => byTag(t).length === 1), `one alert each for ${raising.join(', ')}; none for the rest or for B`, J(alerts.map((a) => [a.dedupKey, a.title])));
  const mismatched = raising.filter((t) => byTag(t)[0]?.detail?.cause !== expected.get(t).cause || byTag(t)[0]?.title !== expected.get(t).title);
  check(mismatched.length === 0, 'each alert\'s cause and title are the engine\'s for that computer', J(mismatched.map((t) => [t, byTag(t)[0]?.detail?.cause, byTag(t)[0]?.title, expected.get(t)])));
  check(!['ODD', 'NOINV', 'LNX'].some((t) => byTag(t).length), 'Unknown is never ended: nothing for the unknown build, no inventory or Linux');
  check(!alerts.some((a) => a.endpointId === fx.get('BW10').ep.id), 'nothing for B (no monitor there)');
  const aW10 = byTag('W10')[0];
  if (tableTrusted) {
    check(aW10?.dedupKey === `windows-support:${fx.get('W10').ep.id}` && aW10.title === `${fx.get('W10').ep.name}: Windows no longer receives security updates (ended 2025-10-14)` && aW10.detail?.cause === 'ended',
      'W10: keyed by monitor and computer, titled with the end date', J(aW10 && { dk: aW10.dedupKey, title: aW10.title }));
    check(/unless this device has Extended Security Updates, which cannot be seen from here/.test(aW10?.detail?.supportDetail ?? '') && /Upgrade it to a supported Windows release, or enrol it in Extended Security Updates where Microsoft offers them/.test(aW10?.detail?.fix ?? ''),
      'its detail says ESU cannot be seen from here and gives the fix', J(aW10?.detail));
    check(aW10?.detail?.evidence?.metric === 'windows.servicing_days' && aW10.detail.evidence.source === 'inventory' && aW10.detail.evidence.value < 0, 'its evidence: days left from the inventory, negative', J(aW10?.detail?.evidence));
    check(byTag('W1125')[0]?.detail?.cause === expected.get('W1125')?.cause, `W1125: ${expected.get('W1125')?.cause ?? 'none'} (behind while 25H2 is supported)`, J(byTag('W1125')[0]?.detail));
  }
  r = await req('GET', `/monitoring/alerts/${aW10?.id}`, { s: s.ownerA });
  check(r.status === 200 && /Patches tab/.test(J(r.data)) && /Extended Security Updates/.test(J(r.data)), 'the alert page explains it and points at the Patches tab', msg(r));

  section('Notified once, however many sweeps run');
  await waitFor(async () => (raising.every((t) => hooks.some((h) => h.body.includes(fx.get(t).ep.id))) ? true : null), 30_000);
  const firstCounts = Object.fromEntries(raising.map((t) => [t, hooks.filter((h) => h.body.includes(fx.get(t).ep.id)).length]));
  check(raising.every((t) => firstCounts[t] >= 1), 'the webhook was told about each computer\'s alert', J(firstCounts));
  await sleep(8000); // four more sweeps, eight more inventory passes
  const againCounts = Object.fromEntries(raising.map((t) => [t, hooks.filter((h) => h.body.includes(fx.get(t).ep.id)).length]));
  alerts = await wsAlerts();
  check(J(firstCounts) === J(againCounts), 'eight seconds of sweeps later the webhook was told nothing more', J({ firstCounts, againCounts }));
  check(alerts.length === raising.length && alerts.every((a) => a.state === 'OPEN' && a.occurrences === 1), 'still one open alert each, never counted again', J(alerts.map((a) => [a.title, a.state, a.occurrences])));

  section('A supported build resolves it');
  const hooksBefore = hooks.length;
  await prisma.endpointInventory.update({ where: { endpointId: fx.get('W10').ep.id }, data: { osCaption: 'Microsoft Windows 11 Enterprise', osBuild: '26200', osRevision: 9500, collectedAt: new Date() } });
  const resolved = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aW10.id } }); return a?.state === 'RESOLVED' ? a : null; }, 20_000);
  check(!!resolved && /supported and no stored monthly update is missing/.test(resolved.resolveNote ?? ''), 'W10 upgraded to 25H2 Enterprise (supported past the 300-day line) at a current revision: the alert resolves, saying why', J(resolved && { state: resolved.state, note: resolved.resolveNote }));
  const told = await waitFor(async () => hooks.slice(hooksBefore).find((h) => h.body.includes(fx.get('W10').ep.id) && /resolved/.test(h.body)) ?? null, 20_000);
  check(!!told, 'and the webhook is told it resolved');
  await sleep(3000);
  check((await prisma.monitorAlert.count({ where: { endpointId: fx.get('W10').ep.id, kind: 'WINDOWS_SUPPORT', state: { not: 'RESOLVED' } } })) === 0, 'and nothing new is raised for it');

  section('A changed cause is told once more: ending → ended');
  if (ending && expected.get('ENDING')?.cause === 'ending') {
    const before = byTag('ENDING')[0];
    const hb = hooks.filter((h) => h.body.includes(fx.get('ENDING').ep.id)).length;
    await prisma.endpointInventory.update({ where: { endpointId: fx.get('ENDING').ep.id }, data: { osCaption: 'Microsoft Windows 10 Pro', osBuild: '19045', collectedAt: new Date() } });
    const now2 = await waitFor(async () => { const as = await prisma.monitorAlert.findMany({ where: { endpointId: fx.get('ENDING').ep.id, kind: 'WINDOWS_SUPPORT' }, orderBy: { firstSeenAt: 'asc' } }); return as.length === 2 ? as : null; }, 20_000);
    check(!!now2 && now2[0].id === before.id && now2[0].state === 'RESOLVED' && /the cause changed \(ending → ended\)/.test(now2[0].resolveNote ?? '') && now2[1].state === 'OPEN' && now2[1].detail?.cause === 'ended',
      'the ending alert resolves ("the cause changed (ending → ended)") and an ended one is raised', J(now2?.map((a) => [a.state, a.detail?.cause, a.resolveNote])));
    await waitFor(async () => (hooks.filter((h) => h.body.includes(fx.get('ENDING').ep.id)).length >= hb + 2 ? true : null), 20_000);
    await sleep(5000);
    const ha = hooks.filter((h) => h.body.includes(fx.get('ENDING').ep.id)).length;
    check(ha === hb + 2, 'the webhook is told twice: the old one resolved, the new one raised; then nothing more', J({ before: hb, after: ha }));
  } else {
    check(true, 'NOT RUN this date: no table date 3–300 days away to make an ending computer (the unit test covers ending → ended on fixed dates)');
  }

  section('Removing the monitor closes what it raised');
  r = await req('DELETE', `/monitoring/rules/${ruleA.id}`, { s: s.ownerA });
  check(r.status === 200 || r.status === 204, 'owner A removes it', msg(r));
  const closed = await waitFor(async () => ((await prisma.monitorAlert.count({ where: { kind: 'WINDOWS_SUPPORT', customerId: A.id, state: { not: 'RESOLVED' } } })) === 0 ? true : null), 20_000);
  check(!!closed, 'every open Windows support alert of A is closed as no longer applying');
}

async function cleanup() {
  await stopApi();
  hookServer.close();
  try {
    const ids = created.businesses;
    const eps = created.endpoints;
    const alerts = (await prisma.monitorAlert.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((a) => a.id);
    await prisma.alertEventIntent.deleteMany({ where: { alertId: { in: alerts } } }).catch(() => undefined);
    await prisma.monitorAlertEvent.deleteMany({ where: { alertId: { in: alerts } } });
    await prisma.monitorAlert.deleteMany({ where: { id: { in: alerts } } });
    await prisma.endpointMonitorState.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => undefined);
    await prisma.monitorRule.deleteMany({ where: { customerId: { in: ids } } });
    if (setGlobalPolicy) await prisma.monitorNotifyPolicy.deleteMany({ where: { scopeKey: 'global' } });
    if (created.docs.length) await prisma.vulnMsrcDoc.deleteMany({ where: { docId: { in: created.docs } } });
    if (feedBefore) await prisma.vulnFeedSetting.update({ where: { feed: 'msrc' }, data: { enabled: feedBefore.enabled, lastSuccessAt: feedBefore.lastSuccessAt, lastResult: feedBefore.lastResult } });
    else await prisma.vulnFeedSetting.deleteMany({ where: { feed: 'msrc' } });
    if (created.views.length) await prisma.savedView.deleteMany({ where: { id: { in: created.views } } }).catch((e) => console.error('views:', clean(e.message).slice(0, 300)));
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
