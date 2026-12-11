#!/usr/bin/env node
/**
 * End-to-end proof of 0.157 (§149): distribution advisories for Linux
 * packages (sec.vuln-third-party-backports):
 *   - the `osv` feed starts off (D2): nothing is asked of OSV.dev, and every
 *     possible match stays as the NVD gave it;
 *   - switching it on is a Platform Admin's, with its own confirmation
 *     (security.osvfeed), audited; switching it off never asks; with the
 *     third-party feed off its pass records NEEDS_APPS_FEED and asks nothing;
 *   - the sweep asks OSV (a loopback stand-in) about each Linux package
 *     behind a possible match, twice: with the full installed version and
 *     without. Every body is exactly the ecosystem, the package name and (once)
 *     the version; nothing names a computer, customer or hostname; a package
 *     several computers run is asked once; Windows, macOS and an unrecognised
 *     Linux release are never asked about;
 *   - the distribution says fixed in this version: the CVE is withdrawn and
 *     shown as fixed by the distribution with its advisory id; a product left
 *     with none is withdrawn whole, and a device left with none is "no
 *     possible match found" only when nothing is pending; the distribution
 *     says affected: it stays possible, never exposed; a version answer that
 *     is not whole never gives "fixed"; a malformed answer is stored as
 *     refused and changes nothing;
 *   - Windows matches and the Windows Update list are untouched;
 *   - a 500 stops the pass and keeps what was stored; a global integration
 *     pause asks nothing (PAUSED); off again, the stored verdicts are not
 *     read;
 *   - 0144: a verdict needs a kept answer, "fixed" needs a whole one, and the
 *     ecosystem is a closed form.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-vuln-distro.mjs
 *
 * Ports 4611 (the API) and 4612 (the loopback NVD and OSV stand-in); 4613 is
 * reserved for this release. VULN_FEED_SWEEP is on, every 2 seconds
 * (NODE_ENV=test), against the stand-in only. The suite refuses a database
 * where a feed is already on or product answers are stored, and puts the feed
 * rows and the confirmation policy back afterwards.
 *
 * INTEGRATION, not Linux and not the real OSV or NVD: inventories are written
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
const PORT = Number(process.env.VULN_DISTRO_API_PORT ?? 4611);
const STUB_PORT = Number(process.env.VULN_DISTRO_STUB_PORT ?? 4612);
for (const p of [PORT, STUB_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'distro-e2e-password-123';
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

// ── The loopback stand-in: the NVD's product query and OSV's /v1/query ──────
const O1 = 'CVE-2026-81001', O2 = 'CVE-2026-81002', C1 = 'CVE-2026-81101', X1 = 'CVE-2026-81201', F1 = 'CVE-2026-81301';
const stub = { nvd: [], osv: [], other: 0, fail: false };
const cm = (criteria, o = {}) => ({ vulnerable: true, criteria, matchCriteriaId: 'X', ...o });
const item = (id, matches) => ({ cve: { id, sourceIdentifier: 'cve@mitre.org', configurations: [{ nodes: [{ operator: 'OR', negate: false, cpeMatch: matches }] }] } });
const NVD = {
  'cpe:2.3:a:openssl:openssl': [item(O1, [cm('cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', { versionStartIncluding: '3.0.0', versionEndExcluding: '3.0.14' })]), item(O2, [cm('cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*', { versionStartIncluding: '3.0.0', versionEndExcluding: '3.0.15' })])],
  'cpe:2.3:a:curl:curl': [item(C1, [cm('cpe:2.3:a:curl:curl:*:*:*:*:*:*:*:*', { versionEndExcluding: '8.0.0' })])],
  'cpe:2.3:a:libxml2:libxml2': [item(X1, [cm('cpe:2.3:a:libxml2:libxml2:*:*:*:*:*:*:*:*', { versionEndExcluding: '2.10.0' })])],
  'cpe:2.3:a:mozilla:firefox': [item(F1, [cm('cpe:2.3:a:mozilla:firefox:*:*:*:*:*:*:*:*', { versionEndExcluding: '116.0' })])],
};
const fixedIn = (eco, name, fixed) => [{ package: { ecosystem: eco, name }, ranges: [{ type: 'ECOSYSTEM', events: [{ introduced: '0' }, { fixed }] }] }];
// What each distribution says, by ecosystem and package: with the version (affecting) and without (every advisory).
const OSV = {
  'Debian:12|openssl': {
    affecting: { vulns: [{ id: `DEBIAN-${O2}`, upstream: [O2], affected: fixedIn('Debian:12', 'openssl', '3.0.15-1~deb12u1') }] },
    all: { vulns: [
      { id: `DEBIAN-${O1}`, upstream: [O1], affected: fixedIn('Debian:12', 'openssl', '3.0.11-1~deb12u1') },
      { id: `DEBIAN-${O2}`, upstream: [O2], affected: fixedIn('Debian:12', 'openssl', '3.0.15-1~deb12u1') },
    ] },
  },
  'Debian:12|curl': { affecting: {}, all: { vulns: [{ id: 'DSA-5600-1', aliases: [C1], affected: fixedIn('Debian:12', 'curl', '7.88.1-10+deb12u4') }] } },
  // Ubuntu's version answer comes back cut (another page): nothing may be read as fixed from it.
  'Ubuntu:22.04:LTS|openssl': { affecting: { vulns: [], next_page_token: 'more' }, all: { vulns: [{ id: `UBUNTU-${O1}`, upstream: [O1], affected: fixedIn('Ubuntu:22.04:LTS', 'openssl', '3.0.2-0ubuntu1.14') }] } },
  // libxml2's answer is malformed: stored as refused, the match unchanged.
  'Debian:12|libxml2': { affecting: { vulns: 'nope' }, all: { vulns: 'nope' } },
};
const server = http.createServer((req, res) => {
  const u = new URL(req.url, `http://127.0.0.1:${STUB_PORT}`);
  const json = (x, status = 200) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(J(x)); };
  if (req.method === 'GET' && u.pathname === '/nvd' && u.searchParams.has('virtualMatchString')) {
    stub.nvd.push(req.url);
    const items = NVD[u.searchParams.get('virtualMatchString')] ?? [];
    return json({ resultsPerPage: items.length, startIndex: 0, totalResults: items.length, format: 'NVD_CVE', version: '2.0', timestamp: '2026-12-09T12:00:00.000', vulnerabilities: items });
  }
  if (req.method === 'POST' && u.pathname === '/osv/v1/query') {
    let b = '';
    req.on('data', (c) => { b += c; });
    req.on('end', () => {
      stub.osv.push({ body: b, type: req.headers['content-type'], headers: J(req.headers) });
      if (stub.fail) return json({ error: 'down' }, 500);
      let q; try { q = JSON.parse(b); } catch { return json({ code: 3 }, 400); }
      const a = OSV[`${q?.package?.ecosystem}|${q?.package?.name}`];
      if (!a) return json({});
      return json('version' in q ? a.affecting : a.all);
    });
    return;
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
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 500)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const created = { businesses: [], users: [], endpoints: [], pauses: [] };
let savedPolicy = null, savedFeeds = null, mine = false;
async function until(fn, ms = 30_000) {
  const t = Date.now();
  while (Date.now() - t < ms) { const v = await fn(); if (v) return v; await sleep(400); }
  return null;
}
const feedRow = (feed) => prisma.vulnFeedSetting.findUnique({ where: { feed } });
const rerun = (feed) => prisma.vulnFeedSetting.update({ where: { feed }, data: { lastAttemptAt: null, lastResult: null } });
const third = (s, id) => req('GET', `/endpoints/${id}/security-vulnerabilities/third-party`, { s });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  savedFeeds = await prisma.vulnFeedSetting.findMany();
  if (savedFeeds.length !== 6 || !savedFeeds.some((f) => f.feed === 'osv')) throw new Error('migration 0144 has not been applied (six VulnFeedSetting rows, osv among them, expected)');
  if (savedFeeds.some((f) => f.enabled)) throw new Error('a vulnerability feed is already on in this database; this suite needs every feed off');
  if (await prisma.vulnFeedKey.count()) throw new Error('an NVD API key is saved in this database; this suite needs none');
  if (await prisma.vulnAppQuery.count() || await prisma.vulnDistroQuery.count()) throw new Error('third-party or distribution answers are already stored in this database; this suite needs none');
  mine = true;
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): two businesses with Debian, Ubuntu, Fedora and Windows computers, owners, a Platform Admin');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DS Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `DS Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `ds-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'DS', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities: [] } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const admin = await mkUser('admin', null, null, { admin: true });
  const now = new Date();
  const mkEp = async (hostname, platform, osCaption, software, { customer = A } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: now, deviceClass: 'SERVER', agentVersion: '0.157.0' } });
    created.endpoints.push(e.id);
    await prisma.endpointInventory.create({ data: { endpointId: e.id, osCaption, collectedAt: new Date(Date.now() - HOUR), software, softwareCount: software.length } });
    return e;
  };
  const deb = await mkEp(`DS-DEB-${sfx}`, 'linux', 'Debian GNU/Linux 12 (bookworm)', [
    { name: 'openssl', version: '3.0.11-1~deb12u2', publisher: 'Debian OpenSSL Team', installedOn: null },
    { name: 'curl', version: '7.88.1-10+deb12u5', publisher: 'Alessandro Ghedini', installedOn: null },
  ]);
  const debCurl = await mkEp(`DS-DEBCURL-${sfx}`, 'linux', 'Debian GNU/Linux 12 (bookworm)', [{ name: 'curl:amd64', version: '7.88.1-10+deb12u5', publisher: 'Alessandro Ghedini', installedOn: null }]);
  const ubu = await mkEp(`DS-UBU-${sfx}`, 'linux', 'Ubuntu 22.04.4 LTS', [{ name: 'openssl', version: '3.0.2-0ubuntu1.15', publisher: 'Ubuntu Developers', installedOn: null }]);
  const fed = await mkEp(`DS-FED-${sfx}`, 'linux', 'Fedora Linux 39 (Server Edition)', [{ name: 'openssl', version: '3.0.11-1.fc39', publisher: 'Fedora Project', installedOn: null }]);
  const win = await mkEp(`DS-WIN-${sfx}`, 'Windows 11 Pro', 'Microsoft Windows 11 Pro', [{ name: 'Mozilla Firefox (x64 en-US)', version: '115.0.2', publisher: 'Mozilla', installedOn: null }]);
  const debB = await mkEp(`DS-DEBB-${sfx}`, 'linux', 'Debian GNU/Linux 12 (bookworm)', [
    { name: 'openssl', version: '3.0.11-1~deb12u2', publisher: 'Debian OpenSSL Team', installedOn: null },
    { name: 'libxml2', version: '2.9.14+dfsg-1.3~deb12u1', publisher: 'Debian XML/SGML Group', installedOn: null },
  ], { customer: B });

  savedPolicy = await prisma.confirmPolicy.findMany();
  const asks = await confirmEverythingAsks(prisma);
  check(asks > 30 && (await prisma.confirmPolicy.findUnique({ where: { key: 'security.osvfeed' } }))?.value === 'ask', `every confirmation set to ask for this run (${asks} functions, security.osvfeed among them)`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), admin: await login(admin.email) };

  section('The feed off (D2): six feeds listed, osv off, nothing asked');
  let r = await req('GET', '/security/vulnerability-feeds', { s: s.admin });
  const osvView = r.data?.feeds?.find((f) => f.feed === 'osv');
  check(r.status === 200 && J(r.data.feeds.map((f) => f.feed)) === J(['kev', 'epss', 'nvd', 'msrc', 'apps', 'osv']) && r.data.feeds.every((f) => !f.enabled), 'the settings list six feeds, all off', J(r.data?.feeds?.map((f) => [f.feed, f.enabled])));
  check(osvView?.host === 'api.osv.dev' && /never a computer, customer, hostname or count/.test(osvView?.sends ?? '') && /Needs the third-party application feed on/.test(osvView.sends), 'osv says it goes to api.osv.dev, what it sends, and that it needs the third-party feed', J(osvView));

  section('Switching it on: a Platform Admin, with its own confirmation (security.osvfeed)');
  r = await req('PUT', '/security/vulnerability-feeds/osv', { s: s.ownerA, body: { enabled: true } });
  check(r.status === 403, 'a Business Owner cannot (403)', msg(r));
  r = await req('PUT', '/security/vulnerability-feeds/osv', { s: s.admin, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && (r.body?.action ?? r.body?.message?.action) === 'security.osvfeed' && !(await feedRow('osv')).enabled, 'without a fresh sign-in: STEP_UP_REQUIRED naming security.osvfeed, nothing written', msg(r));
  const since = new Date(Date.now() - 1000);
  s.admin = await stepUp(s.admin);
  r = await req('PUT', '/security/vulnerability-feeds/osv', { s: s.admin, body: { enabled: true } });
  check(r.status === 200 && r.data?.enabled === true && (await feedRow('osv')).enabled, 'with a fresh sign-in: switched on', msg(r));
  const audits = await prisma.activityLog.findMany({ where: { action: 'VULN_FEED_CHANGED', createdAt: { gte: since } } });
  check(audits.length === 1 && audits[0].metadata?.feed === 'osv' && audits[0].metadata.before === false && audits[0].metadata.after === true, 'audited once: VULN_FEED_CHANGED, the feed, before and after', J(audits.map((a) => a.metadata)));
  let x = await until(async () => { const y = await feedRow('osv'); return y.lastResult ? y : null; }, 30_000);
  check(x?.lastResult === 'NEEDS_APPS_FEED' && stub.osv.length === 0 && stub.nvd.length === 0, 'with the third-party feed off: NEEDS_APPS_FEED, nothing asked', J({ result: x?.lastResult, osv: stub.osv.length }));

  section('The third-party feed on: the NVD answers, then OSV is asked about each Linux package behind a possible match');
  r = await req('PUT', '/security/vulnerability-feeds/apps', { s: s.admin, body: { enabled: true } });
  check(r.status === 200 && r.data?.enabled === true, 'the third-party application feed switched on', msg(r));
  x = await until(async () => { const y = await feedRow('apps'); return y.lastResult === 'OK' ? y : null; }, 40_000);
  check(!!x, 'the NVD pass finished OK', J(await feedRow('apps')));
  await rerun('osv');
  x = await until(async () => { const y = await feedRow('osv'); return y.lastResult && y.lastResult !== 'NEEDS_APPS_FEED' ? y : null; }, 40_000);
  check(x?.lastResult === 'OK' && !!x.lastSuccessAt, 'the distribution advisory pass finished OK', J(x));
  const bodies = stub.osv.map((o) => JSON.parse(o.body));
  const asked = bodies.map((b) => `${b.package.ecosystem}|${b.package.name}|${b.version ?? '-'}`).sort();
  check(J(asked) === J([
    'Debian:12|curl|-', 'Debian:12|curl|7.88.1-10+deb12u5', 'Debian:12|libxml2|-', 'Debian:12|libxml2|2.9.14+dfsg-1.3~deb12u1',
    'Debian:12|openssl|-', 'Debian:12|openssl|3.0.11-1~deb12u2', 'Ubuntu:22.04:LTS|openssl|-', 'Ubuntu:22.04:LTS|openssl|3.0.2-0ubuntu1.15',
  ]), 'each package asked twice (with the full version, and without), once across the fleet (openssl on two Debian computers, curl and curl:amd64), never Fedora or Windows', J(asked));
  check(bodies.every((b) => J(Object.keys(b).sort()) === J(b.version === undefined ? ['package'] : ['package', 'version']) && J(Object.keys(b.package).sort()) === J(['ecosystem', 'name'])) && stub.osv.every((o) => o.type === 'application/json'),
    'every body is exactly the package (ecosystem, name) and, once, the version; JSON', J(bodies.slice(0, 2)));
  const leaks = [deb, debCurl, ubu, fed, win, debB].flatMap((e) => [e.hostname, e.id]).concat([A.id, B.id, A.name, B.name, tenant.id, 'Debian OpenSSL Team']);
  check(!stub.osv.some((o) => leaks.some((l) => o.body.includes(l) || o.headers.includes(l))), 'no request names a computer, a customer, a tenant, a hostname or a publisher', J(stub.osv.map((o) => o.body)));
  check(stub.other === 0, 'nothing else was asked of the stand-in', String(stub.other));

  section('What is stored: packages only, and the distribution\'s word on each possible CVE');
  const qs = await prisma.vulnDistroQuery.findMany({ include: { verdicts: { orderBy: { cveId: 'asc' } } }, orderBy: { key: 'asc' } });
  const q = (k) => qs.find((y) => y.key === k);
  const dOs = q('Debian:12|openssl|3.0.11-1~deb12u2');
  check(dOs?.ok && dOs.complete && J(dOs.verdicts.map((v) => [v.cveId, v.state, v.advisory])) === J([[O1, 'fixed', `DEBIAN-${O1}`], [O2, 'affected', `DEBIAN-${O2}`]]), 'Debian openssl: one CVE fixed in this version, one affecting it, each with its advisory', J(dOs));
  check(J(q('Debian:12|curl|7.88.1-10+deb12u5')?.verdicts.map((v) => [v.cveId, v.state, v.advisory])) === J([[C1, 'fixed', 'DSA-5600-1']]), 'Debian curl: fixed by DSA-5600-1', J(q('Debian:12|curl|7.88.1-10+deb12u5')));
  const uOs = q('Ubuntu:22.04:LTS|openssl|3.0.2-0ubuntu1.15');
  check(uOs?.ok === true && uOs.complete === false && uOs.verdicts.length === 0, 'Ubuntu openssl: the version answer was cut, so nothing is read as fixed', J(uOs));
  const lx = q('Debian:12|libxml2|2.9.14+dfsg-1.3~deb12u1');
  check(lx?.ok === false && lx.verdicts.length === 0 && x.dropped >= 1, 'libxml2\'s malformed answer is stored as refused, with no verdict, counted as dropped', J({ lx, dropped: x.dropped }));
  check(qs.length === 4 && J(Object.keys(qs[0]).sort()) === J(['complete', 'ecosystem', 'fetchedAt', 'key', 'name', 'ok', 'verdicts', 'version']), 'four packages stored, with no field naming a computer', J(qs.map((y) => y.key)));
  let refused;
  try { await prisma.vulnDistroVerdict.create({ data: { key: uOs.key, cveId: O1, state: 'fixed', advisory: `UBUNTU-${O1}` } }); refused = 'inserted'; } catch (e) { refused = /complete answer|check_violation|23514/i.test(String(e.message)) ? true : String(e.message).slice(0, 200); }
  check(refused === true, '0144 refuses "fixed" from an answer that was not whole', String(refused));
  try { await prisma.vulnDistroVerdict.create({ data: { key: lx.key, cveId: X1, state: 'affected', advisory: 'DSA-1-1' } }); refused = 'inserted'; } catch (e) { refused = /kept answer|check_violation|23514/i.test(String(e.message)) ? true : String(e.message).slice(0, 200); }
  check(refused === true, '0144 refuses a verdict for a refused answer', String(refused));
  try { await prisma.vulnDistroQuery.create({ data: { key: 'PyPI|x|1', ecosystem: 'PyPI', name: 'x', version: '1', ok: true, complete: true, fetchedAt: new Date() } }); refused = 'inserted'; } catch (e) { refused = /check/i.test(String(e.message)) ? true : String(e.message).slice(0, 200); }
  check(refused === true, '0144 refuses an ecosystem outside the closed forms', String(refused));

  section('Devices: fixed by the distribution is withdrawn, affected stays possible, no answer is unchanged');
  r = await third(s.ownerA, deb.id);
  const m = r.data?.matches?.find((y) => y.product === 'openssl');
  check(r.status === 200 && r.data.state === 'possible' && r.data.distro?.state === 'applied' && r.data.distro.ecosystem === 'Debian:12', 'Debian: still possible, the distribution\'s word applied (Debian:12)', msg(r));
  check(J(m?.cves) === J([O2]) && J(m?.distroAffected) === J([{ cve: O2, advisory: `DEBIAN-${O2}` }]) && J(m?.distroFixed) === J([{ cve: O1, advisory: `DEBIAN-${O1}` }]) && m.package?.version === '3.0.11-1~deb12u2',
    'openssl: the fixed CVE withdrawn with its advisory, the affecting one still possible with its advisory', J(m));
  check(r.data.withdrawn?.length === 1 && r.data.withdrawn[0].product === 'curl' && J(r.data.withdrawn[0].distroFixed) === J([{ cve: C1, advisory: 'DSA-5600-1' }]) && r.data.withdrawn[0].cveCount === 0 && r.data.fixedByDistribution === 2 && r.data.possible === 1,
    'curl: every CVE fixed, so withdrawn whole (shown apart, never possible); two CVEs withdrawn on the device', J(r.data.withdrawn));
  check(!J(r.data).includes('"exposed"'), 'nothing is called exposed');
  r = await third(s.ownerA, debCurl.id);
  check(r.status === 200 && r.data.state === 'none_found' && r.data.reason === null && r.data.matches.length === 0 && r.data.withdrawn.length === 1 && r.data.pending === 0, 'a computer whose only match the distribution fixed, nothing pending: no possible match found, the fix shown', msg(r));
  r = await third(s.ownerA, ubu.id);
  check(r.status === 200 && r.data.state === 'possible' && r.data.matches[0]?.cveCount === 2 && r.data.matches[0].distroFixed.length === 0 && r.data.fixedByDistribution === 0, 'Ubuntu: unchanged (the cut answer withdrew nothing)', msg(r));
  r = await third(s.ownerA, fed.id);
  check(r.status === 200 && r.data.state === 'possible' && r.data.distro.state === 'unrecognised_release' && r.data.matches[0]?.cveCount === 2, 'Fedora: a release not asked about, unchanged and said so', msg(r));
  r = await third(s.ownerA, win.id);
  check(r.status === 200 && r.data.state === 'possible' && r.data.distro.state === 'not_linux' && J(r.data.matches[0]?.cves) === J([F1]), 'Windows: untouched (not Linux)', msg(r));
  r = await third(s.ownerB, debB.id);
  const lxm = r.data?.matches?.find((y) => y.product === 'libxml2');
  check(r.status === 200 && lxm?.distroAnswered === false && J(lxm.cves) === J([X1]) && r.data.matches.find((y) => y.product === 'openssl')?.distroFixed.length === 1, 'business B: libxml2\'s refused answer changes nothing; openssl shares the Debian answer', msg(r));
  r = await third(s.ownerB, deb.id);
  check(r.status === 404 || r.status === 403, 'another business\'s device is refused', msg(r));

  section('The Center: possible rows reduced, fixes shown apart, nothing exposed');
  r = await req('GET', '/security/compliance/third-party-vulnerabilities', { s: s.ownerA });
  check(r.status === 200 && r.data.summary.possible === 4 && r.data.summary.noneFound === 1 && r.data.distro?.devices === 2 && r.data.distro.cves === 3 && r.data.distro.feed.enabled === true, 'business A: four possible (Windows among them), one none found; two devices with three CVEs fixed by the distribution', J({ s: r.data?.summary, d: r.data?.distro }));
  const p311 = r.data.products.find((y) => y.product === 'openssl' && y.version === '3.0.11');
  check(p311?.devices === 2 && J(p311.cves) === J([O2, O1]), 'openssl 3.0.11 on Debian and Fedora: two devices, the union of their CVEs (Fedora keeps the one Debian fixed)', J(p311));
  check(!r.data.products.some((y) => y.product === 'curl'), 'curl is no possible product in business A', J(r.data.products.map((y) => y.product)));
  const wc = r.data.withdrawn?.find((y) => y.product === 'curl');
  check(wc?.devices === 2 && J(wc.fixes) === J([{ cve: C1, advisory: 'DSA-5600-1' }]) && r.data.withdrawn.some((y) => y.product === 'openssl' && y.fixedCount === 1), 'fixed by the distribution: curl on two devices and openssl on one, each with its advisory', J(r.data.withdrawn));
  r = await req('GET', '/security/compliance/third-party-vulnerabilities?view=devices', { s: s.ownerA });
  const dRow = r.data?.devices?.find((y) => y.device.id === deb.id);
  check(r.status === 200 && dRow?.fixedByDistribution === 2 && dRow.withdrawnProducts === 1 && dRow.distro?.state === 'applied', 'by device: the counts and the distribution state', J(dRow));
  r = await req('GET', '/security/compliance/vulnerabilities', { s: s.ownerA });
  check(r.status === 200 && r.data.summary.exposed === 0 && ![O1, O2, C1].some((c) => J(r.data).includes(c)), 'the Windows Update list is unchanged', J(r.data?.summary));
  const ex = await fetch(`${BASE}/security/compliance/third-party-vulnerabilities/export?format=csv`, { headers: { cookie: s.ownerA.cookie, 'x-forwarded-for': s.ownerA.ip } });
  const csv = await ex.text();
  check(ex.status === 200 && csv.split('\r\n').slice(1).filter(Boolean).every((l) => l.startsWith('"possible",')) && !/"curl"/.test(csv), 'the export still labels every row possible, and the withdrawn product is not in it', csv.slice(0, 300));

  section('A 500 stops the pass and keeps what was stored; a pause asks nothing');
  await prisma.vulnDistroQuery.updateMany({ data: { fetchedAt: new Date(Date.now() - 8 * 24 * HOUR) } });
  stub.fail = true;
  let n0 = stub.osv.length;
  await rerun('osv');
  x = await until(async () => { const y = await feedRow('osv'); return y.lastResult ? y : null; }, 30_000);
  check(x?.lastResult === 'HTTP_500' && stub.osv.length - n0 === 1, 'OSV failing (500) stops the pass after one request', J({ result: x?.lastResult, asked: stub.osv.length - n0 }));
  check((await prisma.vulnDistroVerdict.count({ where: { key: dOs.key } })) === 2, 'what was stored is kept');
  stub.fail = false;
  const pause = await prisma.containmentPause.create({ data: { scope: 'GLOBAL', kinds: ['integration'], reason: 'e2e distribution feed stop', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(pause.id);
  n0 = stub.osv.length;
  await rerun('osv');
  x = await until(async () => { const y = await feedRow('osv'); return y.lastResult === 'PAUSED' ? y : null; }, 30_000);
  check(!!x && stub.osv.length === n0, 'under a global integration pause: PAUSED, nothing asked', J({ result: x?.lastResult }));
  await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date() } });

  section('Switching it off never asks; the stored verdicts are not read');
  r = await req('PUT', '/security/vulnerability-feeds/osv', { s: { ...s.admin, stepUp: null }, body: { enabled: false } });
  check(r.status === 200 && r.data?.enabled === false, 'switched off without a fresh sign-in', msg(r));
  r = await third(s.ownerA, deb.id);
  check(r.status === 200 && r.data.distro.state === 'feed_off' && r.data.withdrawn.length === 0 && r.data.matches.find((y) => y.product === 'openssl')?.cveCount === 2 && r.data.matches.some((y) => y.product === 'curl'), 'Debian: every possible match as the NVD gave it again (feed off)', msg(r));
  r = await third(s.ownerA, debCurl.id);
  check(r.status === 200 && r.data.state === 'possible', 'the curl-only computer is possible again: off is never "not vulnerable"', msg(r));
  check(!/81001|81101|DS-DEB|DS-UBU|DSA-5600/i.test(api.log), 'the API logged no CVE, advisory or hostname', api.log.slice(-500));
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
    }
    // The suite refuses a database with stored answers, so every one here is its own.
    if (mine) { await prisma.vulnDistroQuery.deleteMany({}); await prisma.vulnAppQuery.deleteMany({}); }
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
