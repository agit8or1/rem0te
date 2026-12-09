#!/usr/bin/env node
/**
 * End-to-end proof of vulnerability exposure and the KEV / EPSS feeds
 * (v0.125, sec.vulnerabilities, §118):
 *   - exposure comes only from a fresh scan of a current agent; a stale
 *     scan, an agent older than 0.118 and no scan are Unknown, counted
 *     apart and never as "none reported"; a stale scan's CVEs are only
 *     unconfirmed; Linux is not assessed;
 *   - with both feeds off (D2) nothing is fetched, whatever the sweep does,
 *     and the page says the feeds are off;
 *   - the feed settings are a Platform Admin's; switching a feed on asks to
 *     confirm it is you when its `ask` row exists, and writes nothing until
 *     confirmed; switching one off never asks; both are audited;
 *   - a global integration pause skips the fetch (PAUSED, no request);
 *   - the fetch is bounded (an over-size KEV answer is RESPONSE_TOO_LARGE and
 *     the stored catalogue is kept), malformed rows are dropped and counted,
 *     EPSS is asked only CVE ids in batches, and an off feed's rows are never
 *     used;
 *   - ranking puts KEV first, then EPSS;
 *   - a business without security:view gets 403, another business's id 404,
 *     and a CVE's detail lists only computers the caller may see;
 *   - the device route keeps computers:view and its scope;
 *   - exports are audited (REPORT_EXPORTED, ids and counts).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-vulnerabilities.mjs
 *
 * Ports 4191 (the API) and 4192 (the loopback KEV / EPSS stand-in); 4193–4194
 * are reserved for this suite. Both are checked free first. VULN_FEED_SWEEP
 * is on, every 2 seconds (NODE_ENV=test), against the stand-in only. The
 * suite refuses a database where a feed is already on, and puts the feed
 * rows and the confirmation policy back afterwards.
 *
 * INTEGRATION, not Windows and not the real feeds: scans are written to the
 * database the way the inventory service writes them, and no real feed is
 * ever called.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.VULN_API_PORT ?? 4191);
const STUB_PORT = Number(process.env.VULN_STUB_PORT ?? 4192);
for (const p of [PORT, STUB_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'vuln-e2e-password-123';
const HOUR = 3_600_000;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const free = (port) => new Promise((resolve) => {
  const s = net.createServer().once('error', () => resolve(false)).once('listening', () => s.close(() => resolve(true))).listen(port, '127.0.0.1');
});
for (const p of [PORT, STUB_PORT]) if (!(await free(p))) { console.error(`port ${p} is busy`); process.exit(2); }

// ── The loopback stand-in for CISA KEV and FIRST EPSS ─────────────────────────
// CVE-2026-50001 is in KEV (ransomware known); CVE-2026-50002 has the higher EPSS.
const C1 = 'CVE-2026-50001', C2 = 'CVE-2026-50002', C3 = 'CVE-2026-50003', C4 = 'CVE-2026-50004', C5 = 'CVE-2026-50005';
const stub = { kev: 0, epss: 0, epssAsked: [], kevMode: 'ok' };
const kevDoc = () => ({
  title: 'CISA Catalog of Known Exploited Vulnerabilities', catalogVersion: '2026.12.04', dateReleased: '2026-12-04T12:00:00.000Z', count: 6,
  vulnerabilities: [
    { cveID: C1, vendorProject: 'Microsoft', product: 'Windows', vulnerabilityName: 'x', dateAdded: '2026-11-10', shortDescription: 'x', requiredAction: 'x', dueDate: '2026-12-01', knownRansomwareCampaignUse: 'Known', notes: '' },
    { cveID: 'CVE-2025-00001', dateAdded: '2025-01-02', dueDate: '2025-01-23', knownRansomwareCampaignUse: 'Unknown' },
    { cveID: 'not-a-cve', dateAdded: '2025-01-02', dueDate: '2025-01-23', knownRansomwareCampaignUse: 'Unknown' },
    { cveID: 'CVE-2025-00002', dateAdded: '2025-02-30', dueDate: '2025-03-23', knownRansomwareCampaignUse: 'Unknown' },
    { cveID: 'CVE-2025-00003', dateAdded: '2025-01-02', dueDate: '2025-01-23', knownRansomwareCampaignUse: 'maybe' },
    { cveID: C1, dateAdded: '2026-11-10', dueDate: '2026-12-01', knownRansomwareCampaignUse: 'Unknown' },
  ],
});
const EPSS = { [C2]: '0.912340000', [C3]: '0.004500000', [C4]: '0.300000000', [C1]: '0.010000000' };
const server = http.createServer((req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${STUB_PORT}`);
  if (req.method === 'GET' && u.pathname === '/kev.json') {
    stub.kev++;
    if (stub.kevMode === 'huge') { res.writeHead(200, { 'content-type': 'application/json' }); res.end(`{"vulnerabilities":[],"pad":"${'x'.repeat(9 * 1024 * 1024)}"}`); return; }
    res.writeHead(200, { 'content-type': 'application/json' }); res.end(J(kevDoc())); return;
  }
  if (req.method === 'GET' && u.pathname === '/epss') {
    stub.epss++;
    const ids = (u.searchParams.get('cve') ?? '').split(',').filter(Boolean);
    stub.epssAsked.push(ids);
    const data = ids.filter((c) => EPSS[c]).map((c) => ({ cve: c, epss: EPSS[c], percentile: '0.500000000', date: '2026-12-03' }));
    data.push({ cve: 'CVE-2099-99999', epss: '0.9', percentile: '0.9', date: '2026-12-03' }); // not asked: dropped
    if (ids.includes(C3)) data.push({ cve: C3, epss: '7', percentile: '0.5', date: '2026-12-03' }); // out of range duplicate: dropped
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(J({ status: 'OK', 'status-code': 200, version: '1.0', access: 'public', total: data.length, offset: 0, limit: 100, data }));
    return;
  }
  res.writeHead(404); res.end();
});
await new Promise((r) => server.listen(STUB_PORT, '127.0.0.1', r));

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
  VULN_FEED_SWEEP: 'on', VULN_FEED_SWEEP_SECONDS: '2', VULN_FEED_TEST_BASE_URL: `http://127.0.0.1:${STUB_PORT}`,
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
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
  return { status: r.status, body: j, data: j?.data, text, headers: r.headers };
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
  const r = await fetch(`${BASE}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: J({ password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { ...s, stepUp: m[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const created = { businesses: [], users: [], endpoints: [], pauses: [] };
let savedPolicy = null, savedFeeds = null;
async function until(fn, ms = 30_000) {
  const t = Date.now();
  while (Date.now() - t < ms) { const v = await fn(); if (v) return v; await sleep(500); }
  return null;
}
const feedRow = (feed) => prisma.vulnFeedSetting.findUnique({ where: { feed } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  savedFeeds = await prisma.vulnFeedSetting.findMany();
  // 0.143 (0132) added the NVD and the Security Update Guide: four rows, every one off. This suite uses KEV and EPSS; e2e-vuln-sentry.mjs the other two.
  if (savedFeeds.length !== 6) throw new Error('migrations 0116, 0132, 0137 and 0144 have not been applied (six VulnFeedSetting rows expected)');
  if (savedFeeds.some((f) => f.enabled)) throw new Error('a vulnerability feed is already on in this database; this suite needs both off');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a Business User without security:view, a Platform Admin');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `VX Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `VX Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `vx-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'VX', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const plain = await mkUser('plain', A, roleUser, { capabilities: ['computers:view'] });
  const admin = await mkUser('admin', null, null, { admin: true });
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const upd = (cves, kb = 'KB5050001') => ({ title: `Cumulative update ${kb}`, kb, severity: 'Critical', sizeBytes: 1000, cves });
  const mkEp = async (hostname, { customer = A, platform = 'Windows 11 Pro', agentVersion = version, scan } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion } });
    created.endpoints.push(e.id);
    if (scan) await prisma.endpointInventory.create({ data: { endpointId: e.id, pendingUpdates: scan.updates, pendingUpdateCount: scan.updates.length, updatesCheckedAt: scan.at } });
    return e;
  };
  const fresh = new Date(Date.now() - HOUR), stale = new Date(Date.now() - 40 * HOUR);
  const pc1 = await mkEp(`VX-PC1-${sfx}`, { scan: { at: fresh, updates: [upd([C1, C2]), upd([C3, 'cve-bad-1'], 'KB5050002'), upd([], 'KB5050003')] } });
  const pc2 = await mkEp(`VX-PC2-${sfx}`, { scan: { at: fresh, updates: [upd([C3], 'KB5050002')] } });
  const pc3 = await mkEp(`VX-PC3-${sfx}`, { scan: { at: stale, updates: [upd([C4], 'KB5050004')] } });
  const pc4 = await mkEp(`VX-PC4-${sfx}`, { agentVersion: '0.117.0', scan: { at: fresh, updates: [upd([], 'KB5050001')] } });
  const pc5 = await mkEp(`VX-PC5-${sfx}`);
  await mkEp(`VX-LNX-${sfx}`, { platform: 'linux' });
  const pc7 = await mkEp(`VX-PC7-${sfx}`, { scan: { at: fresh, updates: [upd([], 'KB5050009')] } });
  const pcB = await mkEp(`VX-PCB-${sfx}`, { customer: B, scan: { at: fresh, updates: [upd([C1, C5])] } });

  savedPolicy = await prisma.confirmPolicy.findMany();
  const asks = await confirmEverythingAsks(prisma);
  check(asks > 30, `every confirmation set to ask for this run (${asks} functions)`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), plain: await login(plain.email), admin: await login(admin.email) };
  const t0 = new Date(Date.now() - 1000);
  const feedAudits = () => prisma.activityLog.findMany({ where: { action: 'VULN_FEED_CHANGED', createdAt: { gte: t0 } }, orderBy: { createdAt: 'asc' } });

  section('Exposure from Windows Update alone, both feeds off (D2)');
  let r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  const sum = r.data?.summary;
  check(r.status === 200 && sum?.devices === 7 && sum.exposed === 2 && sum.noneReported === 1 && sum.unknown === 3 && sum.notApplicable === 1,
    'seven computers: two exposed, one none reported, three unknown, one not assessed', msg(r));
  check(sum?.unknownBy?.stale_scan === 1 && sum.unknownBy.agent_too_old === 1 && sum.unknownBy.no_scan === 1, 'unknown by reason: a stale scan, an agent before 0.118, no scan', J(sum?.unknownBy));
  check(r.data?.feeds?.every((f) => f.enabled === false && f.state === 'off'), 'both feeds are off', J(r.data?.feeds));
  const cves = (d) => (d?.cves ?? []).map((c) => c.cve);
  check(J(cves(r.data)) === J([C3, C2, C1, C4]), 'with no feed data, ranked by computers exposed (CVE-…50003 on two), then unconfirmed last', J(cves(r.data)));
  const c4 = r.data?.cves?.find((c) => c.cve === C4);
  check(c4?.exposed === 0 && c4.unconfirmed === 1, 'a CVE only a stale scan names: 0 exposed, 1 unconfirmed', J(c4));
  check(!cves(r.data).includes(C5) && !cves(r.data).some((c) => /bad/i.test(c)), 'nothing from another business, and no malformed id', J(cves(r.data)));
  check(r.data?.cves?.every((c) => c.kev === null && c.epss === null), 'no KEV or EPSS on any row while the feeds are off');
  r = await req('GET', '/security/compliance/vulnerabilities/devices?state=unknown', { s: s.ownerA });
  check(r.status === 200 && r.data?.total === 3 && r.data.devices.every((d) => d.state === 'unknown' && d.cves === 0 && d.reasonLabel),
    'the device list: three unknown, each with its reason and no CVE counted', msg(r));
  check(r.data?.devices?.find((d) => d.device.id === pc3.id)?.unconfirmed === 1, 'the stale one keeps its last report as unconfirmed');
  r = await req('GET', '/security/compliance/vulnerabilities/devices?state=none_reported', { s: s.ownerA });
  check(r.status === 200 && r.data?.total === 1 && r.data.devices[0].device.id === pc7.id, 'none reported is only the computer with a fresh scan from a current agent', msg(r));
  await sleep(5000);
  check(stub.kev === 0 && stub.epss === 0, 'nothing is fetched while the feeds are off (the sweep ran every 2 s for 5 s)', J(stub));

  section('Who may read');
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.plain });
  check(r.status === 403, 'a Business User without security:view: 403', msg(r));
  r = await req('GET', `/security/compliance/vulnerabilities?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'another business by id: 404', msg(r));
  r = await req('GET', `/security/compliance/vulnerabilities/cve/${C1}?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'another business\'s CVE detail by id: 404', msg(r));
  r = await req('GET', `/security/compliance/vulnerabilities/cve/${C1.toLowerCase()}`, { s: s.ownerA });
  check(r.status === 200 && r.data?.exposedTotal === 1 && r.data.exposed[0].device.id === pc1.id && r.data.unknown === 3, 'a CVE\'s detail lists only the caller\'s computers, with the unknown ones counted', msg(r));
  r = await req('GET', `/security/compliance/vulnerabilities/cve/${C1}`, { s: s.ownerB });
  check(r.status === 200 && r.data?.exposedTotal === 1 && r.data.exposed[0].device.id === pcB.id, 'the other owner sees only their own computer for the same CVE', msg(r));
  r = await req('GET', '/security/compliance/vulnerabilities/cve/CVE-26-1', { s: s.ownerA });
  check(r.status === 400 && code(r) === 'BAD_CVE', 'a malformed CVE id: 400 BAD_CVE', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-vulnerabilities`, { s: s.plain });
  check(r.status === 404 || r.status === 403, 'the device route keeps its scope: a computer not assigned to the user is refused', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-vulnerabilities`, { s: s.ownerA });
  check(r.status === 200 && r.data?.state === 'exposed' && r.data.counted === true && J(r.data.cves.map((c) => c.cve).sort()) === J([C1, C2, C3]), 'the device route: pc1 exposed to three CVEs', msg(r));
  r = await req('GET', `/endpoints/${pc4.id}/security-vulnerabilities`, { s: s.ownerA });
  check(r.status === 200 && r.data?.state === 'unknown' && r.data.reason === 'agent_too_old' && r.data.cves.length === 0, 'an agent before 0.118 is Unknown on its own tab, never "none"', msg(r));
  r = await req('GET', `/endpoints/${pcB.id}/security-vulnerabilities`, { s: s.ownerA });
  check(r.status === 404 || r.status === 403, 'another business\'s computer: refused', msg(r));
  void pc5; void pc2;

  section('Feed settings: Platform Admin; on asks to confirm, off never does');
  r = await req('GET', '/security/vulnerability-feeds', { s: s.ownerA });
  check(r.status === 403, 'a Business Owner cannot read the feed settings (403)', msg(r));
  r = await req('PUT', '/security/vulnerability-feeds/kev', { s: s.ownerA, body: { enabled: true } });
  check(r.status === 403, 'nor switch one on (403)', msg(r));
  r = await req('GET', '/security/vulnerability-feeds', { s: s.admin });
  check(r.status === 200 && r.data?.feeds?.length === 6 && r.data.feeds.every((f) => !f.enabled && f.rows === 0), 'a Platform Admin sees every feed off', msg(r));
  r = await req('PUT', '/security/vulnerability-feeds/kev', { s: s.admin, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'switching KEV on without a fresh sign-in: 403 STEP_UP_REQUIRED', msg(r));
  check((await feedRow('kev')).enabled === false && (await feedAudits()).length === 0, 'and nothing was written or audited');
  r = await req('PUT', '/security/vulnerability-feeds/nessus', { s: s.admin, body: { enabled: true } });
  check(r.status === 400 && code(r) === 'UNKNOWN_FEED', 'an unknown feed: 400', msg(r));
  r = await req('PUT', '/security/vulnerability-feeds/kev', { s: s.admin, body: { enabled: 'yes' } });
  check(r.status === 400, 'a non-boolean: 400', msg(r));

  section('An integration pause skips the fetch');
  const pause = await prisma.containmentPause.create({ data: { scope: 'GLOBAL', kinds: ['integration'], reason: 'e2e vulnerability feeds stop', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(pause.id);
  const adm = await stepUp(s.admin);
  r = await req('PUT', '/security/vulnerability-feeds/kev', { s: adm, body: { enabled: true } });
  check(r.status === 200 && r.data?.enabled === true && r.data.state === 'empty', 'with a fresh sign-in, KEV is switched on (not fetched yet)', msg(r));
  let audits = await feedAudits();
  check(audits.length === 1 && audits[0].resourceId === 'kev' && audits[0].metadata?.before === false && audits[0].metadata?.after === true && audits[0].actorId === admin.id, 'audited: VULN_FEED_CHANGED, before and after', J(audits.map((a) => a.metadata)));
  const paused = await until(async () => (await feedRow('kev')).lastResult === 'PAUSED');
  await sleep(2500);
  check(!!paused && stub.kev === 0, 'under the global integration pause the sweep records PAUSED and asks nothing', J(stub));
  await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date() } });

  section('The fetch: bounded, strict, KEV ranked first');
  const kevOk = await until(async () => (await feedRow('kev')).lastResult === 'OK');
  const kr = await feedRow('kev');
  check(!!kevOk && stub.kev === 1, 'once the pause is lifted, KEV is fetched once', J({ stub, kr }));
  check(kr.rows === 2 && kr.dropped === 4 && kr.sourceVersion === '2026.12.04' && kr.lastSuccessAt, 'two valid rows kept; a bad id, an impossible date, an unknown ransomware value and a duplicate dropped and counted', J(kr));
  const kevRows = await prisma.vulnKev.findMany({ orderBy: { cveId: 'asc' } });
  check(J(kevRows.map((k) => k.cveId)) === J(['CVE-2025-00001', C1]) && kevRows.find((k) => k.cveId === C1).ransomware === true, 'the stored rows: four fields each, ransomware only for "Known"', J(kevRows));
  await sleep(3000);
  check(stub.kev === 1, 'a successful fetch is not repeated within the day', J(stub));
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(r.status === 200 && cves(r.data)[0] === C1 && r.data.cves[0].kev?.ransomware === true && r.data.cves[0].kev.dueDate === '2026-12-01', 'the KEV entry ranks first, with its dates and the ransomware flag', J(r.data?.cves?.slice(0, 2)));
  check(r.data?.feeds?.find((f) => f.feed === 'kev')?.state === 'fresh', 'and the KEV feed reads Current', J(r.data?.feeds));
  r = await req('GET', '/security/compliance/vulnerabilities?kev=only', { s: s.ownerA });
  check(r.status === 200 && J(cves(r.data)) === J([C1]), 'the KEV-only filter', msg(r));

  r = await req('PUT', '/security/vulnerability-feeds/epss', { s: adm, body: { enabled: true } });
  check(r.status === 200 && r.data?.enabled === true, 'EPSS switched on (with the fresh sign-in)', msg(r));
  const epssOk = await until(async () => (await feedRow('epss')).lastResult === 'OK');
  const er = await feedRow('epss');
  const asked = stub.epssAsked.flat();
  check(!!epssOk && stub.epss >= 1 && stub.epssAsked.every((b) => b.length <= 35 && b.every((c) => /^CVE-[0-9]{4}-[0-9]{4,7}$/.test(c))), 'EPSS is asked only well-formed CVE ids, at most 35 to a request', J(stub.epssAsked));
  check([C1, C2, C3, C4, C5].every((c) => asked.includes(c)) && !asked.some((c) => /bad/i.test(c)), 'it is asked the CVEs the stored scans name (every business, ids only)', J(asked));
  const epssRows = await prisma.vulnEpss.findMany({ where: { cveId: { in: [C1, C2, C3, C4, C5, 'CVE-2099-99999'] } } });
  check(epssRows.length === 4 && !epssRows.some((e) => e.cveId === 'CVE-2099-99999') && epssRows.find((e) => e.cveId === C3).score === 0.0045, 'rows not asked for and out of range are dropped; the rest stored', J(epssRows));
  check(er.dropped >= 2, 'and the dropped rows are counted', J(er));
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(J(cves(r.data)) === J([C1, C2, C4, C3]), 'ranked: KEV first, then EPSS (0.91, 0.30, 0.0045)', J(cves(r.data)));

  section('Bounded: an over-size answer is refused and the stored catalogue kept');
  r = await req('PUT', '/security/vulnerability-feeds/kev', { s: s.admin, body: { enabled: false } });
  check(r.status === 200 && r.data?.enabled === false, 'switching KEV off needs no fresh sign-in, with every confirmation set to ask', msg(r));
  audits = await feedAudits();
  check(audits.length === 3 && audits[2].metadata?.after === false, 'and is audited', J(audits.map((a) => a.metadata)));
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(r.status === 200 && r.data.cves.every((c) => c.kev === null) && r.data.feeds.find((f) => f.feed === 'kev').state === 'off', 'an off feed\'s stored rows are never used', J(r.data?.cves?.slice(0, 2)));
  stub.kevMode = 'huge';
  r = await req('PUT', '/security/vulnerability-feeds/kev', { s: adm, body: { enabled: true } });
  check(r.status === 200, 'KEV switched on again', msg(r));
  const big = await until(async () => { const x = await feedRow('kev'); return x.lastResult && x.lastResult !== 'OK' && x.lastResult !== 'PAUSED' ? x : null; });
  check(big?.lastResult === 'RESPONSE_TOO_LARGE' && stub.kev === 2, 'a 9 MB answer is cut off at the cap: RESPONSE_TOO_LARGE', J(big));
  check((await prisma.vulnKev.count()) === 2 && big?.rows === 2, 'and the catalogue fetched before is kept', String(await prisma.vulnKev.count()));

  section('Exports are audited (ids and counts)');
  const t1 = new Date();
  r = await req('GET', '/security/compliance/vulnerabilities/export?format=csv', { s: s.ownerA });
  check(r.status === 200 && r.text.includes(C1) && r.headers.get('x-rows') === '4', 'the CVE list as CSV, every row', `${r.status} rows=${r.headers.get('x-rows')}`);
  r = await req('GET', '/security/compliance/vulnerabilities/devices/export?format=json&state=unknown', { s: s.ownerA });
  check(r.status === 200 && r.body?.rows?.length === 3 && r.body.statement, 'the device list as JSON, filtered, with the statement', msg(r));
  r = await req('GET', '/security/compliance/vulnerabilities/export?format=csv', { s: s.plain });
  check(r.status === 403, 'no export without security:view', msg(r));
  const ex = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', createdAt: { gte: t1 }, actorId: ownerA.id }, orderBy: { createdAt: 'asc' } });
  check(ex.length === 2 && ex[0].resourceId === 'security-vulnerabilities' && ex[1].resourceId === 'security-vulnerable-devices'
    && ex[0].metadata?.rows === 4 && ex[1].metadata?.filters?.state === 'unknown' && ex[0].customerId === A.id,
  'both exports audited as REPORT_EXPORTED with the report, rows and filters', J(ex.map((a) => a.metadata)));
  const meta = J(ex.map((a) => a.metadata));
  check(!meta.includes('VX-PC') && !meta.includes('CVE-'), 'the audit rows carry no device name and no CVE', meta);
}

async function cleanup() {
  await stopApi();
  server.close();
  try {
    if (savedPolicy) {
      await prisma.confirmPolicy.deleteMany({});
      for (const p of savedPolicy) await prisma.confirmPolicy.create({ data: { key: p.key, value: p.value, updatedById: p.updatedById } });
    }
    if (savedFeeds) {
      for (const f of savedFeeds) {
        await prisma.vulnFeedSetting.update({ where: { feed: f.feed }, data: { enabled: f.enabled, updatedById: f.updatedById, updatedAt: f.updatedAt, lastAttemptAt: f.lastAttemptAt, lastSuccessAt: f.lastSuccessAt, lastResult: f.lastResult, rows: f.rows, dropped: f.dropped, sourceVersion: f.sourceVersion } });
      }
      // Every feed row here came from the stand-in.
      await prisma.vulnKev.deleteMany({});
      await prisma.vulnEpss.deleteMany({});
    }
    await prisma.containmentPause.deleteMany({ where: { id: { in: created.pauses } } });
    const ids = created.endpoints;
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
