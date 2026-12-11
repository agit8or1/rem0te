#!/usr/bin/env node
/**
 * End-to-end proof of 0.148 (Inkling, §140): possible CVEs for third-party
 * applications (sec.vuln-third-party):
 *   - the `apps` feed starts off (D2): nothing is asked of the NVD, and every
 *     device is Unknown (the feed is off), never "no possible match found";
 *   - switching it on is a Platform Admin's, with its own confirmation
 *     (security.appfeed), audited; switching it off never asks;
 *   - the sweep asks the NVD (a loopback stand-in) one guessed product per
 *     request: a CPE vendor and product and the version as both bounds,
 *     nothing else. No request carries a computer, customer, hostname or a
 *     program's own name; Microsoft's programs are never asked about;
 *   - every CVE the NVD returns is checked again against the version; a
 *     malformed answer is stored as refused and the pass goes on; a 429
 *     stops the pass and keeps what was stored;
 *   - a device is `possible` only from a fresh inventory and a fresh feed;
 *     a stale inventory is Unknown with its matches only unconfirmed; a
 *     product not answered yet keeps a device Unknown unless something was
 *     found; a possible match is never counted as exposed by the Windows
 *     Update list;
 *   - the Center's list starts in scope() (another business's products are
 *     never counted, a person without security:view is refused) and the
 *     device route keeps computers:view and its scope (another business's
 *     device is a 404);
 *   - a global integration pause asks nothing (PAUSED);
 *   - what is stored is about products only, and a refused answer keeps no
 *     match (0137's trigger).
 *
 * 0.152 (Gleaner, §144, sec.vuln-third-party-exports): the view's two exports,
 * by product and by device, as CSV and JSON: every row says "possible", every
 * cell is neutralised, an unknown state or format is refused, another
 * business is a 404, and each export is REPORT_EXPORTED (counts and closed
 * filters only, never a CVE or a name) before it leaves.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-vuln-apps.mjs
 *
 * Ports 4481 (the API) and 4482 (the loopback NVD stand-in); 4483 is
 * reserved for this release. VULN_FEED_SWEEP is on, every 2 seconds
 * (NODE_ENV=test), against the stand-in only. The suite refuses a database
 * where a feed is already on, and puts the feed rows and the confirmation
 * policy back afterwards.
 *
 * INTEGRATION, not Windows and not the real NVD: inventories are written to
 * the database the way the inventory service writes them, and no real feed
 * is ever called.
 *   - 0.156 (sec.vuln-third-party-pdf, §148): with the feed on, the Security &
 *     Compliance PDF carries a third-party section (every row "possible",
 *     Unknown in words, the same scope), audited with `thirdParty` and
 *     `thirdPartyRows`; with it off, no section and `thirdParty: false`.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import http from 'node:http';
import net from 'node:net';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { URL, fileURLToPath } from 'node:url';
import { TextDecoder } from 'node:util';
import { readPdf } from './lib/pdf-read.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.VULN_APPS_API_PORT ?? 4481);
const STUB_PORT = Number(process.env.VULN_APPS_STUB_PORT ?? 4482);
for (const p of [PORT, STUB_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'inkling-e2e-password-123';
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

// ── The loopback stand-in: the NVD CVE API 2.0, asked by virtualMatchString ──
const F1 = 'CVE-2026-71001', F2 = 'CVE-2026-71002', F3 = 'CVE-2026-71003', O1 = 'CVE-2026-71101';
const stub = { asked: [], headers: [], other: 0, rateLimit: false };
const cm = (criteria, o = {}) => ({ vulnerable: true, criteria, matchCriteriaId: 'X', ...o });
const item = (id, matches) => ({ cve: { id, sourceIdentifier: 'cve@mitre.org', configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: matches }] }] } });
const ANSWERS = {
  // In range; out of range (the NVD's word alone is not kept); another product; and the NVD says it had more.
  'cpe:2.3:a:mozilla:firefox': { total: 150, items: [
    item(F1, [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionEndExcluding: '116.0' })]),
    item(F2, [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionEndExcluding: '115.0' })]),
    item(F3, [cm('cpe:2.3:a:mozilla:thunderbird:*:*:*:*:*:*:*:*')]),
  ] },
  'cpe:2.3:a:openssl:openssl': { total: 1, items: [item(O1, [cm('cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', { versionStartIncluding: '3.0.0', versionEndExcluding: '3.0.14' })])] },
  'cpe:2.3:a:google:chrome': { total: 0, items: [] },
};
const server = http.createServer((req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${STUB_PORT}`);
  const json = (x, status = 200) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(J(x)); };
  if (req.method === 'GET' && u.pathname === '/nvd' && u.searchParams.has('virtualMatchString')) {
    stub.asked.push(req.url);
    stub.headers.push(J(req.headers));
    if (stub.rateLimit) return json({ message: 'rate limited' }, 429);
    const cpe = u.searchParams.get('virtualMatchString');
    // curl's answer is malformed: refused, stored as such, and the pass goes on.
    if (cpe === 'cpe:2.3:a:curl:curl') return json({ totalResults: 'many', vulnerabilities: {} });
    const a = ANSWERS[cpe] ?? { total: 0, items: [] };
    return json({ resultsPerPage: a.items.length, startIndex: 0, totalResults: a.total, format: 'NVD_CVE', version: '2.0', timestamp: '2026-12-08T12:00:00.000', vulnerabilities: a.items });
  }
  stub.other++;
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
  return { status: r.status, body: j, data: j?.data, text };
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
let savedPolicy = null, savedFeeds = null, savedQueries = null;
async function until(fn, ms = 30_000) {
  const t = Date.now();
  while (Date.now() - t < ms) { const v = await fn(); if (v) return v; await sleep(400); }
  return null;
}
const feedRow = (feed) => prisma.vulnFeedSetting.findUnique({ where: { feed } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  savedFeeds = await prisma.vulnFeedSetting.findMany();
  if (savedFeeds.length !== 6 || !savedFeeds.some((f) => f.feed === 'apps')) throw new Error('migrations 0137 and 0144 have not been applied (six VulnFeedSetting rows, apps among them, expected)');
  if (savedFeeds.some((f) => f.enabled)) throw new Error('a vulnerability feed is already on in this database; this suite needs every feed off');
  if (await prisma.vulnFeedKey.count()) throw new Error('an NVD API key is saved in this database; this suite needs none');
  savedQueries = await prisma.vulnAppQuery.count();
  if (savedQueries) throw new Error('third-party product answers are already stored in this database; this suite needs none');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a Business User with security:view, one without, a Platform Admin');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `IK Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `IK Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `ik-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'IK', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const viewer = await mkUser('viewer', A, roleUser, { capabilities: ['computers:view', 'security:view'] });
  const plain = await mkUser('plain', A, roleUser, { capabilities: ['computers:view'] });
  const admin = await mkUser('admin', null, null, { admin: true });
  const now = new Date();
  const mkEp = async (hostname, platform, software, { customer = A, inventoryAt = new Date(Date.now() - HOUR) } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: now, deviceClass: 'WORKSTATION', agentVersion: '0.148.0' } });
    created.endpoints.push(e.id);
    await prisma.endpointInventory.create({ data: { endpointId: e.id, osCaption: platform, collectedAt: inventoryAt, software, softwareCount: Array.isArray(software) ? software.length : null } });
    return e;
  };
  const SECRET = `IK Secret Ledger ${sfx}`;
  const win = await mkEp(`IK-WIN-${sfx}`, 'Windows 11 Pro', [
    { name: 'Mozilla Firefox (x64 en-US)', version: '115.0.2', publisher: 'Mozilla', installedOn: null },
    { name: 'Google Chrome', version: '120.0.6099.130', publisher: 'Google LLC', installedOn: null },
    { name: 'Microsoft Edge', version: '120.0.2210.91', publisher: 'Microsoft Corporation', installedOn: null },
    { name: 'Tool Without Version', version: null, publisher: 'Nobody', installedOn: null },
  ]);
  const lin = await mkEp(`IK-LIN-${sfx}`, 'linux', [
    { name: 'openssl', version: '3.0.2-0ubuntu1.15', publisher: 'Ubuntu Developers', installedOn: null },
    { name: 'curl', version: '7.81.0-1ubuntu1.16', publisher: 'Ubuntu Developers', installedOn: null },
  ]);
  const mac = await mkEp(`IK-MAC-${sfx}`, 'macos', [{ name: 'Firefox', version: '115.0.2', publisher: null, installedOn: null }], { inventoryAt: new Date(Date.now() - 40 * HOUR) });
  const none = await mkEp(`IK-NONE-${sfx}`, 'Windows 11 Pro', null);
  const winB = await mkEp(`IK-WINB-${sfx}`, 'Windows Server 2022', [
    { name: 'Mozilla Firefox (x64 en-US)', version: '115.0.2', publisher: 'Mozilla', installedOn: null },
    { name: SECRET, version: '9.9', publisher: 'Bcorp Ltd', installedOn: null },
  ], { customer: B });

  savedPolicy = await prisma.confirmPolicy.findMany();
  const asks = await confirmEverythingAsks(prisma);
  check(asks > 30 && (await prisma.confirmPolicy.findUnique({ where: { key: 'security.appfeed' } }))?.value === 'ask', `every confirmation set to ask for this run (${asks} functions, security.appfeed among them)`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewer: await login(viewer.email), plain: await login(plain.email), admin: await login(admin.email) };

  section('The feed off (D2): nothing asked, every device Unknown and never "no possible match found"');
  let r = await req('GET', '/security/compliance/third-party-vulnerabilities', { s: s.ownerA });
  check(r.status === 200 && r.data?.feed?.enabled === false && r.data.feed.state === 'off', 'the feed is off', msg(r));
  check(r.data?.summary?.devices === 4 && r.data.summary.unknown === 4 && r.data.summary.unknownBy.feed_off === 4 && r.data.summary.noneFound === 0 && r.data.summary.possible === 0, 'four devices in business A, all Unknown because the feed is off', J(r.data?.summary));
  check(r.data?.total === 0 && /never "not vulnerable"/.test(r.data?.statement ?? ''), 'no product listed, and the statement says Unknown is never "not vulnerable"', J(r.data?.statement));
  r = await req('GET', `/endpoints/${win.id}/security-vulnerabilities/third-party`, { s: s.ownerA });
  check(r.status === 200 && r.data?.state === 'unknown' && r.data.reason === 'feed_off' && r.data.matches.length === 0, 'the device: Unknown (the feed is off)', msg(r));
  await sleep(4500);
  check(stub.asked.length === 0 && stub.other === 0, 'nothing asked of the stand-in (the sweep ran every 2 s)', J(stub));

  section('Switching it on: a Platform Admin, with its own confirmation (security.appfeed)');
  r = await req('PUT', '/security/vulnerability-feeds/apps', { s: s.ownerA, body: { enabled: true } });
  check(r.status === 403, 'a Business Owner cannot (403)', msg(r));
  r = await req('PUT', '/security/vulnerability-feeds/apps', { s: s.admin, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && (r.body?.action ?? r.body?.message?.action) === 'security.appfeed' && !(await feedRow('apps')).enabled, 'without a fresh sign-in: STEP_UP_REQUIRED naming security.appfeed, nothing written', msg(r));
  r = await req('GET', '/security/vulnerability-feeds', { s: s.admin });
  const appsView = r.data?.feeds?.find((f) => f.feed === 'apps');
  check(r.status === 200 && J(r.data.feeds.map((f) => f.feed)) === J(['kev', 'epss', 'nvd', 'msrc', 'apps', 'osv']) && appsView?.host === 'services.nvd.nist.gov' && /never a computer, customer, hostname or count/.test(appsView?.sends ?? ''), 'the settings list six feeds (0.157: osv); this one says it goes to the NVD and what it sends', J(appsView));
  const since = new Date(Date.now() - 1000);
  s.admin = await stepUp(s.admin);
  r = await req('PUT', '/security/vulnerability-feeds/apps', { s: s.admin, body: { enabled: true } });
  check(r.status === 200 && r.data?.enabled === true && (await feedRow('apps')).enabled, 'with a fresh sign-in: switched on', msg(r));
  const audits = await prisma.activityLog.findMany({ where: { action: 'VULN_FEED_CHANGED', createdAt: { gte: since } } });
  check(audits.length === 1 && audits[0].metadata?.feed === 'apps' && audits[0].metadata.after === true && audits[0].metadata.before === false, 'audited once: VULN_FEED_CHANGED, the feed, before and after', J(audits.map((a) => a.metadata)));

  section('The sweep asks one guessed product per request, and nothing else');
  const done = await until(async () => { const x = await feedRow('apps'); return x.lastResult ? x : null; }, 40_000);
  check(done?.lastResult === 'OK' && !!done.lastSuccessAt, 'the pass finished OK', J(done));
  const asked = stub.asked.map((x) => new URL(x, 'http://h').searchParams);
  const cpes = asked.map((q) => q.get('virtualMatchString')).sort();
  check(J(cpes) === J(['cpe:2.3:a:bcorp:ik_secret_ledger', 'cpe:2.3:a:curl:curl', 'cpe:2.3:a:firefox:firefox', 'cpe:2.3:a:google:chrome', 'cpe:2.3:a:mozilla:firefox', 'cpe:2.3:a:openssl:openssl'].map((c) => c.replace('ik_secret_ledger', /^[0-9]+$/.test(sfx) ? 'ik_secret_ledger' : `ik_secret_ledger_${sfx}`)).sort()), 'one request per distinct product across the fleet (Firefox 115.0.2 once for two businesses), Microsoft\'s never', J(cpes));
  check(asked.every((q) => J([...q.keys()].sort()) === J(['resultsPerPage', 'versionEnd', 'versionEndType', 'versionStart', 'versionStartType', 'virtualMatchString']) && q.get('versionStart') === q.get('versionEnd') && /^[0-9]+(\.[0-9]+)*$/.test(q.get('versionStart')) && q.get('resultsPerPage') === '100'),
    'every request is the CPE, the version as both bounds and a page of 100; nothing else', J(stub.asked.slice(0, 2)));
  const leaks = [win, lin, mac, winB].flatMap((e) => [e.hostname, e.id]).concat([A.id, B.id, A.name, B.name, SECRET, 'Mozilla Firefox (x64 en-US)', tenant.id]);
  check(!stub.asked.concat(stub.headers).some((x) => leaks.some((l) => x.includes(l) || x.includes(encodeURIComponent(l)))), 'no request names a computer, a customer, a tenant, a hostname or a program\'s own name', J(stub.asked));
  check(stub.headers.every((h) => !/apikey/i.test(h)), 'no API key is sent when none is saved');
  check(asked.some((q) => q.get('virtualMatchString') === 'cpe:2.3:a:openssl:openssl' && q.get('versionStart') === '3.0.2'), 'a Linux package is asked at its upstream version (the distribution revision left out)', J(stub.asked));

  section('What is stored: products only, each CVE checked again');
  const qs = await prisma.vulnAppQuery.findMany({ include: { matches: true }, orderBy: { key: 'asc' } });
  const ff = qs.find((q) => q.key === 'mozilla:firefox:115.0.2');
  check(ff?.ok === true && ff.total === 150 && ff.truncated === true && J(ff.matches.map((m) => m.cveId)) === J([F1]), 'Firefox: only the CVE whose range covers 115.0.2 is kept (not the out-of-range one, not Thunderbird\'s); the NVD had more', J(ff));
  const curl = qs.find((q) => q.key === 'curl:curl:7.81.0');
  check(curl?.ok === false && curl.matches.length === 0 && done.dropped >= 1, 'curl\'s malformed answer is stored as refused, with no match, counted as dropped; the pass went on', J({ curl, dropped: done.dropped }));
  check(qs.length === 6 && J(Object.keys(qs[0]).sort()) === J(['fetchedAt', 'key', 'matches', 'ok', 'product', 'total', 'truncated', 'vendor', 'version']), 'six products stored, with no field naming a computer', J(qs.map((q) => q.key)));
  let refused;
  try { await prisma.vulnAppMatch.create({ data: { key: 'curl:curl:7.81.0', cveId: 'CVE-2026-71999' } }); refused = 'inserted'; } catch (e) { refused = /kept answer|check_violation|23514/i.test(String(e.message)) ? true : String(e.message).slice(0, 200); }
  check(refused === true, '0137 refuses a match for a refused answer', String(refused));
  try { await prisma.vulnAppQuery.create({ data: { key: 'a:b:1;rm', vendor: 'a', product: 'b', version: '1;rm', ok: true, total: 0, truncated: false, fetchedAt: new Date() } }); refused = 'inserted'; } catch (e) { refused = /check/i.test(String(e.message)) ? true : String(e.message).slice(0, 200); }
  check(refused === true, '0137 refuses a version outside the pattern', String(refused));

  section('Devices: possible only from a fresh inventory and a fresh feed; Unknown is never "not vulnerable"');
  r = await req('GET', `/endpoints/${win.id}/security-vulnerabilities/third-party`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'possible' && r.data.matches.length === 1 && r.data.matches[0].product === 'firefox' && J(r.data.matches[0].cves) === J([F1]) && r.data.matches[0].truncated === true,
    'Windows: Firefox is a possible match (one CVE, the NVD had more)', msg(r));
  check(r.data.skipped.microsoft === 1 && r.data.skipped.no_version === 1 && r.data.products === 2 && r.data.pending === 0, 'Microsoft Edge left to Windows Update and a program with no version counted, never asked', J(r.data));
  r = await req('GET', `/endpoints/${lin.id}/security-vulnerabilities/third-party`, { s: s.viewer });
  check(r.status === 200 && r.data.state === 'possible' && r.data.matches[0]?.product === 'openssl' && r.data.pending === 1, 'Linux: openssl possible; curl (refused) still pending', msg(r));
  r = await req('GET', `/endpoints/${mac.id}/security-vulnerabilities/third-party`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'unknown' && r.data.reason === 'stale_inventory' && r.data.unconfirmed === 0 && r.data.possible === 0, 'macOS with a 40-hour-old inventory: Unknown (stale), never possible', msg(r));
  r = await req('GET', `/endpoints/${none.id}/security-vulnerabilities/third-party`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'unknown' && r.data.reason === 'no_inventory', 'no software reported: Unknown', msg(r));
  r = await req('GET', `/endpoints/${win.id}/security-vulnerabilities/third-party`, { s: s.ownerB });
  check(r.status === 404 || r.status === 403, 'another business\'s device is refused', msg(r));
  r = await req('GET', `/endpoints/${win.id}/security-vulnerabilities/third-party`, { s: s.plain });
  check(r.status === 200, 'the device route keeps computers:view (no security:view needed)', msg(r));

  section('The Center: scope(), and never counted as exposed');
  r = await req('GET', '/security/compliance/third-party-vulnerabilities', { s: s.ownerA });
  const rowsA = r.data?.products ?? [];
  check(r.status === 200 && r.data.summary.possible === 2 && r.data.summary.unknown === 2 && r.data.summary.unknownBy.stale_inventory === 1 && r.data.summary.unknownBy.no_inventory === 1, 'business A: two possible, two Unknown with their reasons', J(r.data?.summary));
  check(rowsA.length === 2 && rowsA.every((p) => p.devices === 1) && !rowsA.some((p) => /secret/.test(p.product)), 'by product: Firefox and openssl on one device each; business B\'s program never appears', J(rowsA));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities', { s: s.admin });
  check(r.status === 200 && r.data.products.find((p) => p.product === 'firefox' && p.vendor === 'mozilla')?.devices === 2, 'a Platform Admin sees Firefox on both businesses\' devices', J(r.data?.products));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities?view=devices&state=possible', { s: s.viewer });
  check(r.status === 200 && r.data.total === 2 && r.data.devices.every((d) => d.state === 'possible' && d.possible >= 1), 'by device, filtered to possible, for a Business User with security:view', msg(r));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities', { s: s.plain });
  check(r.status === 403, 'without security:view: refused', msg(r));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities?state=bogus', { s: s.ownerA });
  check(r.status === 400 && code(r) === 'BAD_FILTER', 'an unknown state is a 400, never widened', msg(r));
  r = await req('GET', `/security/compliance/third-party-vulnerabilities?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'another business named by id is a 404', msg(r));
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(r.status === 200 && r.data.summary.exposed === 0 && r.data.cves.length === 0 && !J(r.data).includes(F1), 'the Windows Update list is unchanged: nothing exposed, no third-party CVE', J(r.data?.summary));
  r = await req('GET', `/endpoints/${win.id}/security-vulnerabilities`, { s: s.ownerA });
  check(r.status === 200 && !J(r.data).includes(F1), 'nor on the device\'s Windows Update card', msg(r));

  section('Exports (0.152, sec.vuln-third-party-exports): every row possible, audited, scoped');
  // A device whose name is a formula, to see every CSV cell neutralised.
  await prisma.endpoint.update({ where: { id: none.id }, data: { hostname: `=HYPERLINK("x") ${sfx}`, name: `=HYPERLINK("x") ${sfx}` } });
  const tE = new Date();
  const raw = async (p, sess) => { await sleep(40); const ex = await fetch(`${BASE}${p}`, { headers: { cookie: sess.cookie, 'x-forwarded-for': sess.ip } }); return { status: ex.status, text: new TextDecoder('utf-8', { ignoreBOM: true }).decode(await ex.arrayBuffer()), type: ex.headers.get('content-type') ?? '', disp: ex.headers.get('content-disposition') ?? '', rows: ex.headers.get('x-rows') }; };
  const csvRows = (t) => t.replace(/^\uFEFF/, '').trim().split('\r\n');
  let ex = await raw('/security/compliance/third-party-vulnerabilities/export?format=csv', s.ownerA);
  let lines = csvRows(ex.text);
  check(ex.status === 200 && /text\/csv/.test(ex.type) && /attachment; filename="security-third-party-/.test(ex.disp) && ex.text.startsWith('﻿'), 'by product as CSV: an attachment', `${ex.status} ${ex.type} ${ex.disp}`);
  check(lines[0].startsWith('"Match","Program names","Vendor (guessed)"') && lines.length === 3 && lines.slice(1).every((l) => l.startsWith('"possible",')), 'a header and two products, every row labelled "possible"', lines.join(' | '));
  check(ex.rows === '2' && ex.text.includes(F1) && !ex.text.includes(SECRET) && !/secret/i.test(ex.text), 'Firefox\'s CVE in full; business B\'s program never appears', ex.text.slice(0, 400));
  ex = await raw('/security/compliance/third-party-vulnerabilities/export?format=json', s.ownerA);
  let jx = JSON.parse(ex.text);
  check(ex.status === 200 && jx.report === 'security-third-party' && jx.match === 'possible' && /possible match/i.test(jx.statement) && jx.rows.length === 2 && jx.rows.every((r0) => r0.match === 'possible'),
    'by product as JSON: the file and every record say possible, with the statement', ex.text.slice(0, 300));
  ex = await raw('/security/compliance/third-party-vulnerabilities/devices/export?format=csv', s.ownerA);
  lines = csvRows(ex.text);
  check(ex.status === 200 && lines.length === 5 && lines.slice(1).every((l) => l.startsWith('"possible",')) && /"Possible matches"/.test(ex.text) && /"Unknown"/.test(ex.text), 'by device as CSV: four devices, each row labelled "possible", states in words', lines.join(' | '));
  check(ex.text.includes(`"'=HYPERLINK(""x"") ${sfx}"`) && !ex.text.includes(`,"=HYPERLINK`), 'a cell that starts like a formula is neutralised (csvCell)', lines.find((l) => /HYPERLINK/.test(l)));
  ex = await raw('/security/compliance/third-party-vulnerabilities/devices/export?format=json&state=possible', s.viewer);
  jx = JSON.parse(ex.text);
  check(ex.status === 200 && jx.rows.length === 2 && jx.rows.every((r0) => r0.state === 'possible' && r0.match === 'possible' && r0.possibleProducts.every((m) => m.match === 'possible')) && jx.filters.state === 'possible',
    'by device as JSON, filtered to possible, for a Business User with security:view', ex.text.slice(0, 300));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities/export?format=csv', { s: s.plain });
  check(r.status === 403, 'without security:view: refused', msg(r));
  r = await req('GET', `/security/compliance/third-party-vulnerabilities/export?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'another business named by id is a 404', msg(r));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities/devices/export?state=exposed', { s: s.ownerA });
  check(r.status === 400 && code(r) === 'BAD_FILTER', 'a Windows Update state is not a third-party state: 400', msg(r));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities/export?format=pdf', { s: s.ownerA });
  check(r.status === 400, 'a format it does not offer is refused', msg(r));
  ex = await raw('/security/compliance/third-party-vulnerabilities/export?format=csv', s.admin);
  check(ex.status === 200 && csvRows(ex.text).length >= 3 && ex.text.includes(SECRET.toLowerCase().split(' ')[0]) === false, 'a Platform Admin exports across businesses', String(ex.status));
  const EX = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', createdAt: { gte: tE }, resourceId: { in: ['security-third-party', 'security-third-party-devices'] } }, orderBy: { createdAt: 'asc' } });
  check(EX.length === 5 && EX.every((e) => e.metadata?.match === 'possible' && typeof e.metadata?.rows === 'number'), 'each of the five exports is REPORT_EXPORTED (refusals are not), marked possible', J(EX.map((e) => [e.resourceId, e.metadata?.rows])));
  const exMeta = J(EX.map((e) => e.metadata));
  check(![F1, 'firefox', 'openssl', 'HYPERLINK', win.id].some((v) => exMeta.includes(v)), 'its meta carries ids, filters and counts: never a CVE, product, device name or device', exMeta.slice(0, 300));
  check(EX.find((e) => e.resourceId === 'security-third-party-devices' && e.metadata?.filters?.state === 'possible')?.metadata?.viaTechnicianAssignment === false, 'the filter is recorded as its closed value');
  await prisma.endpoint.update({ where: { id: none.id }, data: { hostname: `IK-NONE-${sfx}`, name: `IK-NONE-${sfx}` } });

  // 0.156 (sec.vuln-third-party-pdf, §148): the Security & Compliance PDF carries the possible matches while the feed is on.
  section('The PDF (0.156): a third-party section, every row possible, the same scope and audit');
  const pdfOf = async (sess, qs = '') => { await sleep(40); const x = await fetch(`${BASE}/security/compliance/report/pdf${qs}`, { headers: { cookie: sess.cookie, 'x-forwarded-for': sess.ip } }); const buf = Buffer.from(await x.arrayBuffer()); return { status: x.status, buf, text: x.status === 200 ? readPdf(buf).text.join('\n') : buf.toString('utf8') }; };
  const tP = new Date();
  let pd = await pdfOf(s.ownerA);
  const pdFlat = pd.text.replace(/\n/g, ' ');
  check(pd.status === 200 && pd.text.includes('Third-party applications: possible matches') && /Possible matches\n2\n/.test(pd.text) && /Unknown\n2\n/.test(pd.text), 'business A\'s PDF: the section, two devices with possible matches, two Unknown', pd.text.slice(pd.text.indexOf('Third-party'), pd.text.indexOf('Third-party') + 400));
  check(/possible\n[^\n]*\nfirefox\n115\.0\.2\n/.test(pd.text) && !pd.text.includes(SECRET), 'Firefox\'s row says "possible" first; business B\'s program never appears', pd.text.slice(pd.text.indexOf('Match'), pd.text.indexOf('Match') + 300));
  check(pdFlat.includes('Unknown, 1 device:') && pd.text.includes('Unknown is never "not vulnerable".'), 'each Unknown reason in words; Unknown is never "not vulnerable"');
  pd = await pdfOf(s.ownerA, `?customerId=${B.id}`);
  check(pd.status === 404, 'another business named by id: 404, no PDF', String(pd.status));
  pd = await pdfOf(s.plain);
  check(pd.status === 403, 'without security:view: refused', String(pd.status));
  const PX = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-summary', createdAt: { gte: tP } }, orderBy: { createdAt: 'asc' } });
  check(PX.length === 1 && PX[0].metadata?.thirdParty === true && PX[0].metadata?.thirdPartyRows === 2 && PX[0].metadata?.format === 'pdf', 'one REPORT_EXPORTED: the flag and the row count added', J(PX.map((e) => e.metadata)));
  check(![F1, 'firefox', 'openssl', win.id].some((v) => J(PX[0]?.metadata ?? {}).includes(v)), 'its meta never names a CVE, product or device', J(PX[0]?.metadata));

  section('A 429 stops the pass and keeps what was stored; a pause asks nothing');
  await prisma.vulnAppQuery.updateMany({ where: { key: 'google:chrome:120.0.6099.130' }, data: { fetchedAt: new Date(Date.now() - 8 * 24 * HOUR) } });
  stub.rateLimit = true;
  let n0 = stub.asked.length;
  await prisma.vulnFeedSetting.update({ where: { feed: 'apps' }, data: { lastAttemptAt: null, lastResult: null } });
  let x = await until(async () => { const y = await feedRow('apps'); return y.lastResult ? y : null; }, 30_000);
  check(x?.lastResult === 'HTTP_429' && stub.asked.length - n0 === 1, 'the NVD refusing (429) stops the pass after one request', J({ result: x?.lastResult, asked: stub.asked.length - n0 }));
  check((await prisma.vulnAppMatch.count({ where: { key: 'mozilla:firefox:115.0.2' } })) === 1, 'what was stored is kept');
  stub.rateLimit = false;
  const pause = await prisma.containmentPause.create({ data: { scope: 'GLOBAL', kinds: ['integration'], reason: 'e2e third-party feed stop', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(pause.id);
  n0 = stub.asked.length;
  await prisma.vulnFeedSetting.update({ where: { feed: 'apps' }, data: { lastAttemptAt: null, lastResult: null } });
  x = await until(async () => { const y = await feedRow('apps'); return y.lastResult === 'PAUSED' ? y : null; }, 30_000);
  check(!!x && stub.asked.length === n0, 'under a global integration pause: PAUSED, nothing asked', J({ result: x?.lastResult }));
  await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date() } });

  section('Switching it off never asks; the devices are Unknown again');
  const plainAdmin = { ...s.admin, stepUp: null };
  r = await req('PUT', '/security/vulnerability-feeds/apps', { s: plainAdmin, body: { enabled: false } });
  check(r.status === 200 && r.data?.enabled === false, 'switched off without a fresh sign-in', msg(r));
  r = await req('GET', `/endpoints/${win.id}/security-vulnerabilities/third-party`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'unknown' && r.data.reason === 'feed_off' && r.data.matches.length === 0, 'the device is Unknown (the feed is off): its stored answers are not read', msg(r));
  const tQ = new Date();
  const off = await pdfOf(s.ownerA);
  check(off.status === 200 && !/Third-party|possible match/i.test(off.text), 'the feed off: the PDF has no third-party section at all (the 0.155 report)');
  const QX = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-summary', createdAt: { gte: tQ } } });
  check(QX.length === 1 && QX[0].metadata?.thirdParty === false && QX[0].metadata?.thirdPartyRows === 0, 'and its audit says so: thirdParty false, no rows', J(QX.map((e) => e.metadata)));
  check(!/71001|IK-WIN|ik_secret/i.test(api.log), 'the API logged no CVE, hostname or product name', api.log.slice(-500));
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
      // The suite refuses a database with stored product answers, so every one here is its own.
      if (savedQueries === 0) await prisma.vulnAppQuery.deleteMany({});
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
