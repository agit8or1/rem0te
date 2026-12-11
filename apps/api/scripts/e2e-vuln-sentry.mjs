#!/usr/bin/env node
/**
 * End-to-end proof of 0.143 (Sentry, §135): CVSS from the NVD
 * (sec.vuln-cvss), Windows builds matched against the Microsoft Security
 * Update Guide (sec.vuln-msrc-builds), vulnerability exceptions
 * (sec.vuln-exceptions) and the Center's KEV exposure changes
 * (sec.kev-exposure-center-view):
 *   - all four feeds start off (D2); with the NVD and the guide off nothing
 *     is fetched, no CVSS is shown and every build is Unknown (feed off),
 *     never "no match"; switching either on asks to confirm it is you;
 *   - the NVD is asked one well-formed CVE id per request, only the ids the
 *     scans and the stored guide rows name; its answers are parsed strictly
 *     and fill the CVSS slot of the ranking;
 *   - the guide's list and its newest months are fetched; a build below a
 *     fix is a build match, counted apart and never as exposed; an agent
 *     before 0.143 and a build the guide does not list are Unknown;
 *   - an exception needs security:configure, a current exposure from its
 *     source, a reason and a 1–365 day expiry, a KEV acknowledgement for a
 *     listed CVE, and a fresh sign-in when its `ask` row exists; it is
 *     audited without the reason; the exposure stays counted as exposed;
 *     another business's exception is a 404; revoking never asks;
 *   - an exception ends when it expires, when its evidence changes, and when
 *     its CVE enters the KEV catalogue unacknowledged;
 *   - the Center's KEV exposure changes are scoped, bounded and say when
 *     recording is held;
 *   - 0.147 (sec.vuln-nvd-api-key, §139): the optional NVD API key is a
 *     Platform Admin's, saved only with a fresh sign-in, checked, sealed and
 *     audited without itself; the settings show only its last four; the NVD
 *     pass sends it only in the apiKey header; clearing never asks and
 *     deletes it, and the next pass sends none; a key the server cannot open
 *     stops the pass (KEY_UNREADABLE); it is in no response, row or log line.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-vuln-sentry.mjs
 *
 * Ports 4431 (the API) and 4432 (the loopback NVD, Security Update Guide and
 * KEV stand-in); 4433–4439 are reserved for this release. VULN_FEED_SWEEP is
 * on, every 2 seconds (NODE_ENV=test), against the stand-in only. The suite
 * refuses a database where a feed is already on, and puts the feed rows and
 * the confirmation policy back afterwards.
 *
 * INTEGRATION, not Windows and not the real feeds: inventories are written
 * to the database the way the inventory service writes them, and no real
 * feed is ever called.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SENTRY_API_PORT ?? 4431);
const STUB_PORT = Number(process.env.SENTRY_STUB_PORT ?? 4432);
for (const p of [PORT, STUB_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'sentry-e2e-password-123';
const HOUR = 3_600_000;
const DAY = 24 * HOUR;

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

// ── The loopback stand-in: NVD CVE API 2.0, MSRC CVRF v3.0, CISA KEV ─────────
// C1 is in KEV and in the guide; C2 only in a scan; C5 only in the guide (a
// build match); C6 is fixed at pc1's own revision; C3 the NVD does not know.
const C1 = 'CVE-2026-61001', C2 = 'CVE-2026-61002', C3 = 'CVE-2026-61003', C4 = 'CVE-2026-61004', C5 = 'CVE-2026-61005', C6 = 'CVE-2026-61006';
const stub = { nvd: [], nvdKeys: [], msrc: [], kev: 0 };
const vec31 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const NVD = {
  [C1]: { cvssMetricV31: [{ source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '3.1', baseScore: 9.8, baseSeverity: 'CRITICAL', vectorString: vec31 } }] },
  [C2]: { cvssMetricV31: [{ source: 'secure@microsoft.com', type: 'Secondary', cvssData: { version: '3.1', baseScore: 5.3, baseSeverity: 'MEDIUM', vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N' } }] },
  [C5]: { cvssMetricV40: [{ source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '4.0', baseScore: 8.7, baseSeverity: 'HIGH', vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N' } }] },
  // Out of its band: dropped, so no score is kept.
  [C6]: { cvssMetricV31: [{ source: 'nvd@nist.gov', type: 'Primary', cvssData: { version: '3.1', baseScore: 9.8, baseSeverity: 'LOW', vectorString: vec31 } }] },
};
const products = [
  { ProductID: '12001', Value: 'Windows 11 Version 23H2 for x64-based Systems' },
  { ProductID: '12002', Value: 'Windows Server 2022' },
  { ProductID: '9001', Value: 'Microsoft Office LTSC 2024' },
];
const MSRC = {
  '2026-Dec': { ProductTree: { FullProductName: products }, Vulnerability: [
    { CVE: C5, Remediations: [{ Type: 2, FixedBuild: '10.0.22631.4602', ProductID: ['12001'], Description: { Value: '5048685' } }, { Type: 2, FixedBuild: '10.0.20348.2966', ProductID: ['12002'], Description: { Value: '5048654' } }] },
    { CVE: C1, Remediations: [{ Type: 2, FixedBuild: '10.0.22631.4460', ProductID: ['12001'], Description: { Value: '5046633' } }, { Type: 2, FixedBuild: '16.0.1', ProductID: ['9001'] }] },
    { CVE: 'CVE-2026-61099', Remediations: [{ Type: 2, FixedBuild: 'not a build', ProductID: ['12001'] }] },
  ] },
  '2026-Nov': { ProductTree: { FullProductName: products }, Vulnerability: [
    { CVE: C6, Remediations: [{ Type: 2, FixedBuild: '10.0.22631.4317', ProductID: ['12001'], Description: { Value: '5044285' } }] },
  ] },
};
const kevDoc = () => ({
  title: 'CISA Catalog of Known Exploited Vulnerabilities', catalogVersion: '2026.12.08', dateReleased: '2026-12-08T12:00:00.000Z', count: 1,
  vulnerabilities: [{ cveID: C1, vendorProject: 'Microsoft', product: 'Windows', dateAdded: '2026-12-01', dueDate: '2026-12-22', knownRansomwareCampaignUse: 'Unknown' }],
});
const server = http.createServer((req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${STUB_PORT}`);
  const json = (x) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(J(x)); };
  if (req.method === 'GET' && u.pathname === '/kev.json') { stub.kev++; return json(kevDoc()); }
  if (req.method === 'GET' && u.pathname === '/nvd') {
    const id = u.searchParams.get('cveId') ?? '';
    stub.nvd.push(u.search);
    stub.nvdKeys.push(req.headers.apikey ?? null);
    if (!NVD[id]) return json({ resultsPerPage: 0, startIndex: 0, totalResults: 0, format: 'NVD_CVE', version: '2.0', vulnerabilities: [] });
    return json({ resultsPerPage: 1, startIndex: 0, totalResults: 1, format: 'NVD_CVE', version: '2.0', vulnerabilities: [{ cve: { id, metrics: NVD[id] } }] });
  }
  if (req.method === 'GET' && u.pathname === '/msrc/updates') {
    stub.msrc.push('updates');
    return json({ value: [
      { ID: '2026-Dec', CurrentReleaseDate: '2026-12-08T08:00:00Z' }, { ID: '2026-Nov', CurrentReleaseDate: '2026-11-11T08:00:00Z' },
      { ID: '../../etc/passwd', CurrentReleaseDate: '2026-12-08T08:00:00Z' },
    ] });
  }
  const m = /^\/msrc\/cvrf\/(.+)$/.exec(u.pathname);
  if (req.method === 'GET' && m) { stub.msrc.push(m[1]); if (MSRC[m[1]]) return json(MSRC[m[1]]); }
  res.writeHead(404); res.end();
});
await new Promise((r) => server.listen(STUB_PORT, '127.0.0.1', r));

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', VULN_FEED_SWEEP: 'on', VULN_FEED_SWEEP_SECONDS: '2', VULN_FEED_TEST_BASE_URL: `http://127.0.0.1:${STUB_PORT}`,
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
const created = { businesses: [], users: [], endpoints: [], groups: [] };
let savedPolicy = null, savedFeeds = null;
async function until(fn, ms = 30_000) {
  const t = Date.now();
  while (Date.now() - t < ms) { const v = await fn(); if (v) return v; await sleep(400); }
  return null;
}
const feedRow = (feed) => prisma.vulnFeedSetting.findUnique({ where: { feed } });

async function all() {
  const t0 = Date.now();
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  savedFeeds = await prisma.vulnFeedSetting.findMany();
  // 0.148 (§140): migration 0137 adds a fifth, apps.
  if (savedFeeds.length !== 6) throw new Error('migrations 0132, 0137 and 0144 have not been applied (six VulnFeedSetting rows expected)');
  if (savedFeeds.some((f) => f.enabled)) throw new Error('a vulnerability feed is already on in this database; this suite needs every feed off');
  if (await prisma.vulnFeedKey.count()) throw new Error('an NVD API key is saved in this database; this suite needs none');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a Business User with security:view only, a Platform Admin');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SN Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SN Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `sn-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SN', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const viewer = await mkUser('viewer', A, roleUser, { capabilities: ['computers:view', 'security:view'] });
  const admin = await mkUser('admin', null, null, { admin: true });
  const upd = (cves, kb = 'KB5050001') => ({ title: `Cumulative update ${kb}`, kb, severity: 'Critical', sizeBytes: 1000, cves });
  const now = new Date();
  const mkEp = async (hostname, { customer = A, agentVersion = '0.143.0', build = '22631', revision = 4317, caption = 'Microsoft Windows 11 Pro', updates = [] } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: now, deviceClass: 'WORKSTATION', agentVersion } });
    created.endpoints.push(e.id);
    await prisma.endpointInventory.create({ data: { endpointId: e.id, osCaption: caption, osBuild: build, osRevision: revision, collectedAt: new Date(Date.now() - HOUR), pendingUpdates: updates, pendingUpdateCount: updates.length, updatesCheckedAt: new Date(Date.now() - HOUR) } });
    return e;
  };
  const pc1 = await mkEp(`SN-PC1-${sfx}`, { updates: [upd([C1, C2], 'KB5046633'), upd([C3], 'KB5050002')] });
  const pc2 = await mkEp(`SN-PC2-${sfx}`, { agentVersion: '0.142.0', updates: [upd([C2])] });
  const pc3 = await mkEp(`SN-PC3-${sfx}`, { build: '26100', revision: 2605, updates: [upd([C4], 'KB5050004')] });
  const pcB = await mkEp(`SN-PCB-${sfx}`, { customer: B, updates: [upd([C1])] });
  const group = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: A.id, name: `SN Group ${sfx}` } });
  created.groups.push(group.id);
  await prisma.endpointGroupMember.create({ data: { endpointGroupId: group.id, endpointId: pc1.id } });

  savedPolicy = await prisma.confirmPolicy.findMany();
  const asks = await confirmEverythingAsks(prisma);
  check(asks > 30 && (await prisma.confirmPolicy.findUnique({ where: { key: 'vulnerability.exception' } }))?.value === 'ask', `every confirmation set to ask for this run (${asks} functions, vulnerability.exception among them)`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewer: await login(viewer.email), admin: await login(admin.email) };
  const since = new Date(Date.now() - 1000);

  section('Every feed off (D2): nothing fetched, no CVSS, builds Unknown and never "no match"');
  let r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(r.status === 200 && r.data?.feeds?.length === 6 && r.data.feeds.every((f) => !f.enabled && f.state === 'off'), 'six feeds (0.148: apps, 0.157: osv), all off', J(r.data?.feeds));
  check(r.data?.cves?.every((c) => c.cvss === null && c.buildMatched === 0), 'no CVSS and no build match while the feeds are off', J(r.data?.cves?.slice(0, 2)));
  check(r.data?.builds?.unknown === 3 && r.data.builds.unknownBy.feed_off === 3 && r.data.builds.noMatch === 0, 'every build is Unknown because the guide is off', J(r.data?.builds));
  await sleep(4500);
  check(stub.nvd.length === 0 && stub.msrc.length === 0 && stub.kev === 0, 'nothing asked of any feed (the sweep ran every 2 s)', J(stub));

  section('Switching the NVD and the guide on: a Platform Admin, with a fresh sign-in');
  r = await req('PUT', '/security/vulnerability-feeds/nvd', { s: s.ownerA, body: { enabled: true } });
  check(r.status === 403, 'a Business Owner cannot (403)', msg(r));
  r = await req('PUT', '/security/vulnerability-feeds/msrc', { s: s.admin, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && !(await feedRow('msrc')).enabled, 'without a fresh sign-in: STEP_UP_REQUIRED and nothing written', msg(r));
  r = await req('GET', '/security/vulnerability-feeds', { s: s.admin });
  check(r.status === 200 && J(r.data?.feeds?.map((f) => f.feed)) === J(['kev', 'epss', 'nvd', 'msrc', 'apps', 'osv']) && r.data.feeds.every((f) => f.sends), 'the settings list all six, each saying what it sends', msg(r));
  const adm = await stepUp(s.admin);
  for (const f of ['kev', 'msrc', 'nvd']) {
    r = await req('PUT', `/security/vulnerability-feeds/${f}`, { s: adm, body: { enabled: true } });
    check(r.status === 200 && r.data?.enabled === true, `${f} switched on with the fresh sign-in`, msg(r));
  }
  const feedAudit = await prisma.activityLog.findMany({ where: { action: 'VULN_FEED_CHANGED', createdAt: { gte: since } } });
  check(feedAudit.length === 3 && feedAudit.every((a) => a.metadata?.after === true), 'each audited as VULN_FEED_CHANGED', J(feedAudit.map((a) => a.metadata)));

  const ok = await until(async () => { const rows = await prisma.vulnFeedSetting.findMany({ where: { feed: { in: ['kev', 'msrc', 'nvd'] } } }); return rows.every((x) => x.lastResult === 'OK') ? rows : null; }, 40_000);
  check(!!ok, 'KEV, the guide and the NVD all fetched OK from the stand-in', J(await prisma.vulnFeedSetting.findMany()));

  section('The guide: its list, the newest months, strict rows');
  check(stub.msrc[0] === 'updates' && stub.msrc.includes('2026-Dec') && stub.msrc.includes('2026-Nov') && !stub.msrc.some((x) => /etc|\.\./.test(x)), 'the list, then each month by its id; a bad id in the list is never requested', J(stub.msrc));
  const fixes = await prisma.vulnMsrcFix.findMany({ orderBy: [{ cveId: 'asc' }, { build: 'asc' }] });
  check(fixes.length === 4 && fixes.every((f) => /^CVE-/.test(f.cveId)) && !fixes.some((f) => f.cveId === 'CVE-2026-61099'), 'four Windows rows kept; Office and a bad build dropped', J(fixes));
  const mr = await feedRow('msrc');
  check(mr.rows === 4 && mr.dropped >= 2 && mr.sourceVersion === '2026-Dec', 'the feed row counts what was kept and dropped, and names the newest month', J(mr));

  section('The NVD: one well-formed id per request, strict, filling the CVSS slot');
  check(stub.nvd.length >= 5 && stub.nvd.every((q) => /^\?cveId=CVE-[0-9]{4}-[0-9]{4,7}$/.test(q)), 'every request is ?cveId= with one id', J(stub.nvd));
  const askedIds = stub.nvd.map((q) => q.slice(7));
  check([C1, C2, C3, C5, C6].every((c) => askedIds.includes(c)) && new Set(askedIds).size === askedIds.length, 'it is asked the scans\' CVEs and the guide\'s CVEs for reported builds, once each', J(askedIds));
  const cvss = await prisma.vulnCvss.findMany({ orderBy: { cveId: 'asc' } });
  const byId = Object.fromEntries(cvss.map((c) => [c.cveId, c]));
  check(byId[C1]?.score === 9.8 && byId[C1].severity === 'CRITICAL' && byId[C2]?.source === 'secondary' && byId[C5]?.version === '4.0', 'scores kept with version, band and source', J(cvss));
  check(byId[C3]?.found === false && byId[C3].score === null && byId[C6]?.found === true && byId[C6].score === null, 'an unknown id is not found; a score off its band is dropped, never kept', J([byId[C3], byId[C6]]));

  section('The Center: CVSS ranked, build matches counted apart, Unknown never "no match"');
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  const row = (c) => r.data?.cves?.find((x) => x.cve === c);
  check(r.status === 200 && r.data.cves[0].cve === C1 && row(C1).cvss?.score === 9.8 && row(C1).kev, 'the KEV CVE first, with its CVSS', J(r.data?.cves?.slice(0, 3)));
  check(row(C5)?.exposed === 0 && row(C5).buildMatched === 1 && row(C5).cvss?.score === 8.7, 'a CVE only the build names: 0 exposed, 1 build match, scored', J(row(C5)));
  check(r.data.cves.findIndex((c) => c.cve === C5) < r.data.cves.findIndex((c) => c.cve === C2), 'CVSS ranks 8.7 above 5.3', J(r.data.cves.map((c) => c.cve)));
  check(r.data.summary.exposed === 3 && r.data.summary.unknown === 0, 'Windows Update\'s counts are unchanged by build matches (three exposed)', J(r.data.summary));
  check(r.data.builds.matched === 1 && r.data.builds.unknownBy.agent_too_old === 1 && r.data.builds.unknownBy.build_not_in_guide === 1 && r.data.builds.noMatch === 0,
    'builds: one match; an agent before 0.143 and a build the guide does not list are Unknown', J(r.data.builds));
  r = await req('GET', `/endpoints/${pc1.id}/security-vulnerabilities`, { s: s.ownerA });
  check(r.status === 200 && r.data?.build?.state === 'matched' && r.data.build.revision === 4317 && r.data.cves.some((c) => c.cve === C5 && c.buildMatch?.kb === 'KB5048685' && !c.windowsUpdate), 'the device route shows the build match with its KB, labelled as one', msg(r));
  check(!r.data?.cves?.some((c) => c.cve === C6), 'a fix at the device\'s own revision is not a match');
  r = await req('GET', `/security/compliance/vulnerabilities/cve/${C5}`, { s: s.ownerA });
  check(r.status === 200 && r.data?.exposedTotal === 0 && r.data.buildMatchedTotal === 1 && r.data.buildMatched[0].device.id === pc1.id && r.data.buildMatched[0].canExcept === true, 'the CVE detail lists the build match apart, and the owner may accept it', msg(r));

  section('Exceptions: who, validation, the KEV acknowledgement, confirmation, audit');
  const body = (o = {}) => ({ endpointId: pc1.id, cve: C2, source: 'windows_update', scope: 'endpoint', reason: 'Vendor update breaks the line-of-business app', expiresInDays: 30, ...o });
  r = await req('POST', '/security/vulnerability-exceptions', { s: s.viewer, body: body() });
  check(r.status === 403, 'security:view alone cannot grant (403)', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: s.ownerB, body: body() });
  check(r.status === 404, 'another business\'s computer: 404', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: s.ownerA, body: body() });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && (await prisma.vulnException.count({ where: { customerId: A.id } })) === 0, 'without a fresh sign-in: STEP_UP_REQUIRED, nothing written', msg(r));
  const oa = await stepUp(s.ownerA);
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ reason: 'x' }) });
  check(r.status === 400 && code(r) === 'BAD_REASON', 'a reason under 3 characters: 400', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ expiresInDays: 366 }) });
  check(r.status === 400 && code(r) === 'BAD_EXPIRY', 'an expiry over 365 days: 400', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ cve: C4 }) });
  check(r.status === 409 && code(r) === 'NOT_EXPOSED_NOW', 'a CVE this computer is not exposed to: 409', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ endpointId: pc2.id, cve: C5, source: 'build_match' }) });
  check(r.status === 409 && code(r) === 'NOT_EXPOSED_NOW', 'a build match on a computer whose build is Unknown: 409', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ cve: C1 }) });
  check(r.status === 409 && code(r) === 'KEV_ACK_REQUIRED' && /being exploited/.test(J(r.body)), 'a KEV CVE without the acknowledgement: 409 KEV_ACK_REQUIRED', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ cve: C1, acknowledgeKev: true }) });
  const exC1 = r.data;
  check(r.status === 201 || r.status === 200, 'with the acknowledgement it is granted', msg(r));
  check(exC1?.kevAtGrant === 'listed' && exC1.kevAcknowledged === true && exC1.state === 'active', 'recorded as listed and acknowledged', J(exC1));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ cve: C1, acknowledgeKev: true }) });
  check(r.status === 409 && code(r) === 'EXCEPTION_EXISTS', 'a second open exception for the same CVE and target: 409', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body() });
  const exC2 = r.data;
  check((r.status === 201 || r.status === 200) && exC2?.kevAtGrant === 'not_listed' && exC2.kevAcknowledged === false, 'a CVE not in KEV needs no acknowledgement', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ scope: 'customer', reason: 'Accepted across the customer for now' }) });
  const exC2c = r.data;
  check((r.status === 201 || r.status === 200) && exC2c?.scopeKind === 'customer', 'a whole-customer exception by the owner', msg(r));
  r = await req('POST', '/security/vulnerability-exceptions', { s: oa, body: body({ cve: C5, source: 'build_match', scope: 'group', groupId: group.id, reason: 'Fix is staged for the next window' }) });
  const exC5 = r.data;
  check((r.status === 201 || r.status === 200) && exC5?.source === 'build_match' && exC5.scopeKind === 'group', 'a group exception for a build match', msg(r));
  const grants = await prisma.activityLog.findMany({ where: { action: 'VULN_EXCEPTION_GRANTED', createdAt: { gte: since } } });
  const gm = J(grants.map((g) => g.metadata));
  check(grants.length === 4 && grants.every((g) => g.metadata?.hasReason === true && g.customerId === A.id) && !/Vendor update|Accepted across|staged/.test(gm), 'four grants audited, with hasReason and never the reason', gm);

  section('An accepted risk is still exposed');
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(r.data?.summary?.exposed === 3 && row(C1)?.exposed === 1 && row(C1).excepted === 1 && row(C5).excepted === 1, 'counted as exposed, and as accepted beside it', J([row(C1), row(C5), r.data?.summary]));
  check(r.data?.excepted >= 3, 'the list says how many exposures are an accepted risk', J(r.data?.excepted));
  r = await req('GET', `/endpoints/${pc1.id}/security-vulnerabilities`, { s: s.ownerA });
  const dC2 = r.data?.cves?.find((c) => c.cve === C2);
  check(r.data?.state === 'exposed' && dC2?.exception?.scopeKind === 'endpoint', 'the device tab shows the narrowest exception that holds (the computer\'s, over the customer\'s)', J(dC2));
  r = await req('GET', '/security/vulnerability-exceptions', { s: s.viewer });
  check(r.status === 200 && r.data.canConfigure === false && r.data.exceptions.every((e) => !e.canRevoke) && r.data.exceptions.every((e) => e.scopeKind === 'endpoint'), 'security:view without whole-customer reach lists only what it can see, and may end none', msg(r));
  r = await req('GET', '/security/vulnerability-exceptions', { s: s.ownerA });
  check(r.status === 200 && r.data?.total === 4 && r.data.canConfigure === true && r.data.exceptions.every((e) => e.canRevoke && e.reason), 'the owner lists all four, with their reasons, and may end each', msg(r));
  r = await req('GET', '/security/vulnerability-exceptions', { s: s.ownerB });
  check(r.status === 200 && r.data?.total === 0, 'another business sees none of them', msg(r));
  r = await req('GET', `/security/vulnerability-exceptions?customerId=${A.id}`, { s: s.ownerB });
  check(r.status === 404, 'and naming the business by id is a 404', msg(r));

  section('Ending: revoke never asks; expiry, changed evidence and a newly listed KEV CVE end one');
  r = await req('POST', `/security/vulnerability-exceptions/${exC5.id}/revoke`, { s: s.ownerB });
  check(r.status === 404, 'another business cannot revoke (404)', msg(r));
  r = await req('POST', `/security/vulnerability-exceptions/${exC5.id}/revoke`, { s: s.ownerA });
  check(r.status === 200 && r.data?.endReason === 'revoked', 'the owner revokes without a fresh sign-in, every confirmation set to ask', msg(r));
  r = await req('POST', `/security/vulnerability-exceptions/${exC5.id}/revoke`, { s: s.ownerA });
  check(r.status === 409 && code(r) === 'EXCEPTION_ENDED', 'a second revoke: 409', msg(r));
  const fp = (await prisma.vulnException.findUnique({ where: { id: exC2.id } })).fingerprint;
  const old = await prisma.vulnException.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, cveId: C3, source: 'windows_update', scopeKind: 'endpoint', endpointId: pc1.id, fingerprint: fp, kevAtGrant: 'not_listed', kevAcknowledged: false, reason: 'Granted long ago', createdAt: new Date(Date.now() - 3 * DAY), expiresAt: new Date(Date.now() - DAY), createdById: ownerA.id } });
  // pc1's next scan no longer offers C1 (the KB was installed), and the KEV catalogue now lists C2.
  await prisma.endpointInventory.update({ where: { endpointId: pc1.id }, data: { pendingUpdates: [upd([C2], 'KB5046633'), upd([C3], 'KB5050002')], updatesCheckedAt: new Date() } });
  await prisma.vulnKev.create({ data: { cveId: C2, dateAdded: new Date('2026-12-08'), dueDate: new Date('2026-12-29'), ransomware: false, fetchedAt: new Date() } });
  const ended = await until(async () => {
    const rows = await prisma.vulnException.findMany({ where: { id: { in: [old.id, exC1.id, exC2.id, exC2c.id] }, endedAt: { not: null } } });
    return rows.length === 4 ? rows : null;
  }, 20_000);
  const reason = (id) => ended?.find((e) => e.id === id)?.endReason;
  check(reason(old.id) === 'expired', 'an expired exception is ended as expired', J(ended));
  check(reason(exC1.id) === 'evidence_changed', 'the C1 exception ends when the fresh scan no longer names C1', J(ended));
  check(reason(exC2.id) === 'kev_listed' && reason(exC2c.id) === 'kev_listed', 'exceptions granted without an acknowledgement end once C2 is in the KEV catalogue', J(ended));
  const ends = await prisma.activityLog.findMany({ where: { action: 'VULN_EXCEPTION_ENDED', createdAt: { gte: since } } });
  check(ends.length === 5 && ends.filter((e) => e.actorId === null).length === 4 && ends.some((e) => e.metadata?.cause === 'revoked' && e.actorId === ownerA.id), 'every end audited with its cause; only the revoke names a person', J(ends.map((e) => [e.metadata?.cause, e.actorId])));
  r = await req('GET', '/security/vulnerability-exceptions?state=ended', { s: s.ownerA });
  check(r.status === 200 && r.data?.total === 5, 'the ended list keeps them all', msg(r));
  await prisma.$executeRawUnsafe(`UPDATE "VulnException" SET "reason" = 'edited' WHERE id = '${old.id}'`).then(() => check(false, 'an ended exception cannot be edited'), () => check(true, 'the database refuses editing an ended exception'));

  section('KEV exposure changes across devices (read-only, scoped, bounded)');
  r = await req('GET', '/security/compliance/vulnerabilities/kev-changes?days=5', { s: s.ownerA });
  check(r.status === 400 && code(r) === 'BAD_FILTER', 'only 7, 30 or 90 days', msg(r));
  r = await req('GET', '/security/compliance/vulnerabilities/kev-changes', { s: s.ownerB });
  const bIds = (r.data?.changes ?? []).map((c) => c.device.id);
  check(r.status === 200 && bIds.every((id) => id === pcB.id), 'another business sees only its own computers', msg(r));
  if (!(await prisma.securityKevExposureChange.count({ where: { endpointId: pc1.id } }))) {
    await prisma.securityKevExposureChange.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pc1.id, tenantId: tenant.id, customerId: A.id, cveId: C1, exposed: true, cause: 'offered', scannedAt: new Date(), kevDateAdded: new Date('2026-12-01'), kevDueDate: new Date('2026-12-22'), ransomware: false } });
  }
  r = await req('GET', '/security/compliance/vulnerabilities/kev-changes', { s: s.ownerA });
  check(r.status === 200 && r.data?.days === 30 && r.data.held === null && r.data.changes.length >= 1 && r.data.changes.every((c) => [pc1.id, pc2.id, pc3.id].includes(c.device.id)), 'the owner reads the business\'s changes, with nothing held while KEV is current', msg(r));
  check(r.data?.changes?.some((c) => c.cve === C1 && c.exposed && c.kev?.dueDate === '2026-12-22'), 'each change carries the CVE, the direction and the catalogue\'s dates', J(r.data?.changes));
  check(typeof r.data?.more === 'boolean' && /not "no new exposure"/.test(r.data?.statement ?? ''), 'bounded with `more`, and the statement says an empty list is not "no new exposure"', J(r.data?.statement));
  await req('PUT', '/security/vulnerability-feeds/kev', { s: s.admin, body: { enabled: false } });
  r = await req('GET', '/security/compliance/vulnerabilities/kev-changes', { s: s.ownerA });
  check(r.status === 200 && r.data?.held === 'feed_off', 'with the KEV feed off it says recording is held', msg(r));
  r = await req('GET', '/security/compliance/vulnerabilities/kev-changes');
  check(r.status === 401 || r.status === 403, 'no session: refused', msg(r));

  section('0.147: the NVD API key — a Platform Admin\'s, fresh, sealed, sent only as a header, never shown');
  const NKEY = `${randomBytes(4).toString('hex')}-0147-4000-8000-${randomBytes(6).toString('hex')}`;
  check(stub.nvdKeys.length > 0 && stub.nvdKeys.every((k) => k === null), 'with no key saved, no apiKey header was ever sent', J(stub.nvdKeys));
  r = await req('PUT', '/security/vulnerability-feeds/nvd/key', { s: s.ownerA, body: { apiKey: NKEY } });
  check(r.status === 403 && !(await prisma.vulnFeedKey.count()), 'a Business Owner cannot (403)', msg(r));
  r = await req('PUT', '/security/vulnerability-feeds/nvd/key', { s: s.admin, body: { apiKey: NKEY } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && !(await prisma.vulnFeedKey.count()), 'without a fresh sign-in: STEP_UP_REQUIRED and nothing written', msg(r));
  const adm2 = await stepUp(s.admin);
  for (const bad of ['short', `${NKEY}\r\nX-Evil: 1`, `${NKEY};x`, 'x'.repeat(80)]) {
    r = await req('PUT', '/security/vulnerability-feeds/nvd/key', { s: adm2, body: { apiKey: bad } });
    check(r.status === 400 && code(r) === 'BAD_NVD_KEY', `a malformed key is refused (${J(bad.slice(0, 12))}…)`, msg(r));
  }
  r = await req('PUT', '/security/vulnerability-feeds/nvd/key', { s: adm2, body: { apiKey: NKEY, extra: 1 } });
  check(r.status === 400 && !(await prisma.vulnFeedKey.count()), 'an unknown field is refused, nothing written', msg(r));
  const keySince = new Date();
  r = await req('PUT', '/security/vulnerability-feeds/nvd/key', { s: adm2, body: { apiKey: NKEY } });
  check(r.status === 200 && r.data?.set === true && r.data.last4 === NKEY.slice(-4) && !J(r.body).includes(NKEY.slice(0, 20)), 'saved with the fresh sign-in; the answer carries only the last four', msg(r));
  let krow = await prisma.vulnFeedKey.findUnique({ where: { feed: 'nvd' } });
  check(!!krow && krow.last4 === NKEY.slice(-4) && !krow.sealed.includes(NKEY) && !krow.sealed.includes(NKEY.slice(0, 8)) && krow.setById === admin.id, 'the row holds the sealed key and its last four only', J({ ...krow, sealed: `${krow?.sealed?.length} chars` }));
  r = await req('GET', '/security/vulnerability-feeds', { s: s.admin });
  check(r.status === 200 && r.data?.nvdKey?.set === true && r.data.nvdKey.last4 === NKEY.slice(-4) && !J(r.body).includes(NKEY.slice(0, 20)) && !J(r.body).includes(krow.sealed.slice(0, 30)), 'the settings show that a key is saved and its last four, never the key or the sealed value', J(r.data?.nvdKey));
  // Due again: the next pass asks every CVE afresh, with the key.
  const nvdDueAgain = async () => {
    await prisma.vulnCvss.deleteMany({});
    await prisma.vulnFeedSetting.update({ where: { feed: 'nvd' }, data: { lastAttemptAt: null, lastResult: null } });
  };
  let before = stub.nvd.length;
  await nvdDueAgain();
  let res = await until(async () => { const x = await feedRow('nvd'); return x.lastResult ? x : null; }, 30_000);
  let sent = stub.nvdKeys.slice(before);
  check(res?.lastResult === 'OK' && sent.length >= 5 && sent.every((k) => k === NKEY) && stub.nvd.slice(before).every((q) => /^\?cveId=CVE-[0-9]{4}-[0-9]{4,7}$/.test(q)),
    'the next pass sends the key in the apiKey header of every request, and never in the URL', J({ result: res?.lastResult, sent: sent.length }));
  r = await req('PUT', '/security/vulnerability-feeds/nvd/key', { s: adm2, body: { apiKey: `${NKEY.slice(0, -4)}beef` } });
  check(r.status === 200 && r.data?.last4 === 'beef', 'replaced (with the fresh sign-in)', msg(r));
  r = await req('DELETE', '/security/vulnerability-feeds/nvd/key', { s: s.ownerA });
  check(r.status === 403 && (await prisma.vulnFeedKey.count()) === 1, 'a Business Owner cannot clear it (403)', msg(r));
  r = await req('DELETE', '/security/vulnerability-feeds/nvd/key', { s: s.admin });
  check(r.status === 200 && r.data?.set === false && r.data.last4 === null && (await prisma.vulnFeedKey.count()) === 0, 'cleared without a fresh sign-in: the row is gone', msg(r));
  const keyAudit = await prisma.activityLog.findMany({ where: { action: 'VULN_FEED_KEY_CHANGED', createdAt: { gte: keySince } }, orderBy: { createdAt: 'asc' }, select: { metadata: true, resource: true, resourceId: true } });
  check(J(keyAudit.map((a) => a.metadata?.op)) === J(['set', 'replaced', 'cleared']) && !J(keyAudit).includes(NKEY.slice(0, 20)) && !J(keyAudit).includes('beef'),
    'audited as VULN_FEED_KEY_CHANGED (set, replaced, cleared), never with the key or its last four', J(keyAudit.map((a) => a.metadata)));
  before = stub.nvd.length;
  await nvdDueAgain();
  res = await until(async () => { const x = await feedRow('nvd'); return x.lastResult ? x : null; }, 30_000);
  sent = stub.nvdKeys.slice(before);
  check(res?.lastResult === 'OK' && sent.length >= 5 && sent.every((k) => k === null), 'with the key cleared, the next pass sends no apiKey header', J({ result: res?.lastResult, sent }));
  // A key this server cannot open (sealed under another ENCRYPTION_KEY): the pass stops, asking nothing.
  await prisma.vulnFeedKey.create({ data: { feed: 'nvd', sealed: `${'a'.repeat(24)}:${'b'.repeat(32)}:${'c'.repeat(40)}`, last4: 'dead' } });
  before = stub.nvd.length;
  await nvdDueAgain();
  res = await until(async () => { const x = await feedRow('nvd'); return x.lastResult ? x : null; }, 30_000);
  check(res?.lastResult === 'KEY_UNREADABLE' && stub.nvd.length === before, 'a saved key that does not open stops the pass (KEY_UNREADABLE), and nothing is asked at the public rate instead', J({ result: res?.lastResult, asked: stub.nvd.length - before }));
  await prisma.vulnFeedKey.deleteMany({});
  let refusedRow = 'accepted';
  try { await prisma.vulnFeedKey.create({ data: { feed: 'kev', sealed: `${'a'.repeat(24)}:${'b'.repeat(32)}:${'c'.repeat(40)}`, last4: 'dead' } }); } catch (e) { refusedRow = /VulnFeedKey_feed_check|check constraint/i.test(String(e.message)) ? true : String(e.message).slice(0, 200); }
  check(refusedRow === true, '0136: a key for any feed but the NVD is refused', String(refusedRow));
  refusedRow = 'accepted';
  try { await prisma.vulnFeedKey.create({ data: { feed: 'nvd', sealed: NKEY, last4: 'dead' } }); } catch (e) { refusedRow = /VulnFeedKey_sealed_check|check constraint/i.test(String(e.message)) ? true : String(e.message).slice(0, 200); }
  check(refusedRow === true, '0136: an unsealed key is refused', String(refusedRow));
  await prisma.vulnFeedKey.deleteMany({});
  check(!api.log.includes(NKEY.slice(0, 20)) && !api.log.includes(NKEY.slice(-12)), 'the key is in no API log line');
  // Put the CVSS rows back for what follows.
  await nvdDueAgain();
  await until(async () => { const x = await feedRow('nvd'); return x.lastResult === 'OK' ? x : null; }, 30_000);

  section('Off again: the NVD and the guide never ask, and their rows are never read');
  r = await req('PUT', '/security/vulnerability-feeds/nvd', { s: s.admin, body: { enabled: false } });
  const r2 = await req('PUT', '/security/vulnerability-feeds/msrc', { s: s.admin, body: { enabled: false } });
  check(r.status === 200 && r2.status === 200, 'switching off needs no fresh sign-in', `${msg(r)} ${msg(r2)}`);
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(r.data?.cves?.every((c) => c.cvss === null && c.buildMatched === 0) && r.data.builds.unknownBy.feed_off === 3, 'no CVSS and every build Unknown (feed off) again, the stored rows unused', J(r.data?.builds));
  console.log(`\n  (suite body ${((Date.now() - t0) / 1000).toFixed(1)} s)`);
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
      await prisma.vulnCvss.deleteMany({});
      await prisma.vulnMsrcDoc.deleteMany({});
      // 0.147: the suite refuses a database with a key saved, so any key here is its own.
      await prisma.vulnFeedKey.deleteMany({});
    }
    const ids = created.endpoints;
    await prisma.endpointGroup.deleteMany({ where: { id: { in: created.groups } } });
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
