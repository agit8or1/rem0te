#!/usr/bin/env node
/**
 * End-to-end proof of 0.242 (§238, sec.app-lifecycle): installed-application
 * end of support, from the bundled table, over the stored software inventory.
 *
 *   - the fleet view (GET /security/compliance/application-lifecycle,
 *     security:view, the Center's scope()): product lines past or near end
 *     of support with the number of devices, each with its https source and
 *     checked date; the devices by state; Unknown with its reason (no
 *     inventory, stale inventory); Linux not assessed;
 *   - the device view (GET /endpoints/:id/application-lifecycle,
 *     computers:view): every recognised program with its state, date and
 *     source; an unrecognised program never listed with a state; a
 *     recognised product on a line the table does not list is unknown;
 *   - scoping: a business sees only its own devices; another business by id
 *     is a 404; a tenant is a Platform Admin's level only; a Platform Admin
 *     at a second tenant sees only that tenant's; another business's device
 *     is refused; without security:view the fleet view is 403 while the
 *     device view keeps computers:view; an unknown filter is a 400.
 *
 * 0.251 (§252, sec.app-lifecycle-exports): the view's two exports
 *   (GET …/application-lifecycle/export and …/devices/export), CSV and
 *   JSON: the same rows and scope as the view (a business only its own, a
 *   Platform Admin's tenant only that tenant's, another business 404, a
 *   tenant from anyone else 404, without security:view 403); every row with
 *   its state, dates and https vendor page; Unknown kept Unknown (blank in
 *   CSV, null in JSON, never 0); a device name shaped like a formula written
 *   with a leading '; each export REPORT_EXPORTED with ids and counts only.
 *   And the Security & Compliance PDF's "Application end of support"
 *   section, through the same scope.
 *
 * Rows are synthetic: the software lists are written to EndpointInventory
 * the way the inventory ingest stores them ({ name, version, publisher }).
 * **No real computer or agent is involved, and nothing is fetched**: the
 * table is bundled.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-app-lifecycle.mjs
 *
 * Port 4981 (the API; 4982 reserved). Every sweep is off: nothing here needs one.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readPdf } from './lib/pdf-read.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.APP_LIFECYCLE_API_PORT ?? 4981);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'applife-e2e-password-123';
const HOUR = 3_600_000;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off',
  MONITOR_SWEEP: 'off', ROTATE_AFTER_USE_SWEEP: 'off', SCORE_SWEEP: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', AUTOMATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', MDM_SWEEP: 'off',
  SECURITY_POLICY_SWEEP: 'off',
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS;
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
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8'); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, buf, headers: r.headers };
}
function parseCsv(text) {
  const rows = []; let row = []; let cell = ''; let q = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (q) { if (ch === '"' && text[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') q = false; else cell += ch; continue; }
    if (ch === '"') q = true; else if (ch === ',') { row.push(cell); cell = ''; } else if (ch === '\r') { /* CRLF */ } else if (ch === '\n') { row.push(cell); rows.push(row); row = []; cell = ''; } else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}
const L = createRequire(import.meta.url)(path.join(dist, 'security-center', 'app-lifecycle.js'));
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 600)}`;
const code = (r) => r.body?.code ?? r.body?.error?.code ?? r.body?.message?.code;
const created = { tenants: [], businesses: [], users: [], endpoints: [] };

const P = (name, version, publisher = '') => ({ name, version, publisher, installedOn: '2024-01-01' });
const OFFICE16 = P('Microsoft Office Professional Plus 2016', '16.0.4266.1001', 'Microsoft Corporation');
const PY39 = P('Python 3.9.13 (64-bit)', '3.9.13150.0', 'Python Software Foundation');
const CHROME = P('Google Chrome', '131.0.6778.140', 'Google LLC');
const NODE24 = P('Node.js', '24.1.0', 'Node.js Foundation');
const PHP82 = P('PHP 8.2.10', '8.2.10');
const PY316 = P('Python 3.16.0 (64-bit)', '3.16.150.0', 'Python Software Foundation');
const SQL14 = P('Microsoft SQL Server 2014 (64-bit)', '12.0.6024.0', 'Microsoft Corporation');
const SQL12 = P('Microsoft SQL Server 2012 (64-bit)', '11.0.7001.0', 'Microsoft Corporation');

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses in one tenant, one in a second tenant, Windows and Linux computers with stored software');
  const T2 = await prisma.tenant.create({ data: { name: `AL tenant two ${sfx}`, slug: `al-two-${sfx}` } });
  created.tenants.push(T2.id);
  const mkBiz = async (tag, t = tenant) => { const c = await prisma.customer.create({ data: { tenantId: t.id, name: `AL ${tag} ${sfx}` } }); created.businesses.push(c.id); return c; };
  const A = await mkBiz('Acme'), B = await mkBiz('Bravo'), C = await mkBiz('Charlie', T2);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `al-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'AL', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const viewer = await mkUser('viewer', A, roleUser, { capabilities: ['computers:view', 'security:view'] });
  const plain = await mkUser('plain', A, roleUser, { capabilities: ['computers:view'] });
  const mkPc = async (tag, biz, { platform = 'Windows 11 Pro', software, at = new Date(), t = tenant } = {}) => {
    const ep = await prisma.endpoint.create({ data: {
      tenantId: t.id, customerId: biz.id, name: `AL-${tag}-${sfx}`, hostname: `AL-${tag}`, platform, status: 'ACTIVE',
      isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
      ...(software ? { inventory: { create: { software, softwareCount: software.length, collectedAt: at } } } : {}),
    } });
    created.endpoints.push(ep.id);
    return ep;
  };
  const OLD = await mkPc('OLD', A, { software: [OFFICE16, PY39, CHROME, NODE24] });
  const NEAR = await mkPc('NEAR', A, { software: [PHP82, CHROME] });
  const CLEAN = await mkPc('CLEAN', A, { software: [NODE24, CHROME] });
  const NEWER = await mkPc('NEWER', A, { software: [PY316, CHROME] });
  const STALE = await mkPc('STALE', A, { software: [OFFICE16], at: new Date(Date.now() - 72 * HOUR) });
  const NOINV = await mkPc('NOINV', A);
  const LINUX = await mkPc('LINUX', A, { platform: 'Linux (Ubuntu 22.04)', software: [P('python3', '3.10.12-1~22.04'), P('nodejs', '12.22.9~dfsg-1ubuntu3')] });
  const BRAVO = await mkPc('BRAVO', B, { software: [SQL14] });
  const CHARLIE = await mkPc('CHARLIE', C, { software: [SQL12], t: T2 });
  check(true, 'A: OLD (Office 2016, Python 3.9, Chrome, Node 24), NEAR (PHP 8.2), CLEAN (Node 24, Chrome), NEWER (Python 3.16), STALE (Office 2016, 72 h old), NOINV, LINUX; B: BRAVO (SQL 2014); tenant two C: CHARLIE (SQL 2012)');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewer: await login(viewer.email), plain: await login(plain.email) };

  section('The device view: each recognised program with its date and source; nothing else');
  let r = await req('GET', `/endpoints/${OLD.id}/application-lifecycle`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'ended' && r.data.ended === 2 && r.data.ending === 0 && r.data.recognised === 3 && r.data.notInCatalog === 1 && r.data.programs === 4, 'OLD: ended, two past end of support, three recognised, Chrome not in the catalog', msg(r));
  const off = r.data?.matches?.find((m) => m.productId === 'microsoft-office');
  check(off?.state === 'ended' && off.endsOn === '2025-10-14' && off.line === '2016' && off.source === 'https://learn.microsoft.com/en-us/lifecycle/products/microsoft-office-2016' && /^20\d\d-\d\d-\d\d$/.test(off.checked), 'Office 2016: ended 2025-10-14, with Microsoft\'s lifecycle page and the checked date', J(off));
  const py = r.data?.matches?.find((m) => m.productId === 'python');
  check(py?.state === 'ended' && py.endsOn === '2025-10-31' && py.source === 'https://devguide.python.org/versions/', 'Python 3.9: ended 2025-10-31, from the Python devguide', J(py));
  const node = r.data?.matches?.find((m) => m.productId === 'nodejs');
  check(node?.state === 'supported' && node.endsOn === '2028-04-30', 'Node.js 24: supported until its published 2028-04-30', J(node));
  check(!r.data?.matches?.some((m) => /Chrome/.test(m.name)), 'Chrome (no vendor date in the table) is never listed with a state');
  check(r.data?.matches?.every((m) => m.source.startsWith('https://')) && typeof r.data?.statement === 'string' && /not a substitute for a vulnerability-management or EDR product/.test(r.data.statement), 'every match has an https source; the statement says what this is not', msg(r));
  r = await req('GET', `/endpoints/${NEWER.id}/application-lifecycle`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'none_found' && r.data.matches.length === 1 && r.data.matches[0].state === 'unknown' && r.data.matches[0].endsOn === null,
    'NEWER: Python 3.16 is recognised but its line is not in the table: unknown, never supported; the device is none_found', msg(r));
  r = await req('GET', `/endpoints/${NEAR.id}/application-lifecycle`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'ending' && r.data.matches[0].label === 'PHP 8.2' && r.data.matches[0].endsOn === '2026-12-31', 'NEAR: PHP 8.2 ends 2026-12-31: ending', msg(r));
  r = await req('GET', `/endpoints/${STALE.id}/application-lifecycle`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'unknown' && r.data.reason === 'stale_inventory' && r.data.ended === 0 && r.data.matches.length === 1, 'STALE: unknown (stale inventory), its match shown but not counted', msg(r));
  r = await req('GET', `/endpoints/${NOINV.id}/application-lifecycle`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'unknown' && r.data.reason === 'no_inventory' && r.data.matches.length === 0, 'NOINV: unknown, no inventory', msg(r));
  r = await req('GET', `/endpoints/${LINUX.id}/application-lifecycle`, { s: s.ownerA });
  check(r.status === 200 && r.data.state === 'not_assessed' && r.data.reason === 'not_windows' && r.data.matches.length === 0, 'LINUX: not assessed (python3 3.10 and nodejs 12 are the distribution\'s, not upstream\'s)', msg(r));

  section('The device view: scoping');
  r = await req('GET', `/endpoints/${OLD.id}/application-lifecycle`, { s: s.ownerB });
  check(r.status === 404 || r.status === 403, 'another business\'s device is refused', msg(r));
  r = await req('GET', `/endpoints/${CHARLIE.id}/application-lifecycle`, { s: s.ownerA });
  check(r.status === 404 || r.status === 403, 'a device in another tenant is refused', msg(r));
  r = await req('GET', `/endpoints/${OLD.id}/application-lifecycle`, { s: s.plain });
  check(r.status === 200, 'the device route keeps computers:view (no security:view needed)', msg(r));
  r = await req('GET', `/endpoints/${OLD.id}/application-lifecycle`);
  check(r.status === 401, 'signed out: 401', msg(r));

  section('The fleet view: by product, by device, scoped by business and tenant');
  r = await req('GET', '/security/compliance/application-lifecycle', { s: s.viewer });
  const prods = r.data?.products ?? [];
  const lbl = prods.map((p) => `${p.label}:${p.state}:${p.devices}`).sort();
  check(r.status === 200 && r.data.level === 'customer' && J(lbl) === J(['Office 2016:ended:1', 'PHP 8.2:ending:1', 'Python 3.9:ended:1']),
    'Acme by product: Office 2016 (1 device: the stale one not counted), Python 3.9 (1), PHP 8.2 ending (1); nothing of Bravo or tenant two', J(lbl) + ' ' + msg(r).slice(0, 300));
  check(prods.length && prods[prods.length - 1].state === 'ending' && prods.every((p) => p.source.startsWith('https://') && p.checked), 'ended first, ending after; each with an https source and checked date', J(prods));
  const sum = r.data?.summary;
  check(sum?.devices === 7 && sum.ended === 1 && sum.ending === 1 && sum.noneFound === 2 && sum.unknown === 2 && sum.notAssessed === 1 && sum.unknownBy.stale_inventory === 1 && sum.unknownBy.no_inventory === 1,
    'Acme summary: 7 devices, 1 ended, 1 ending, 2 none found, 2 unknown (stale, no inventory), 1 not assessed', J(sum));
  check(Array.isArray(r.data?.catalog) && r.data.catalog.length >= 6 && r.data.catalog.every((p) => p.source.startsWith('https://') && p.lines.every((l) => l.source.startsWith('https://'))), 'the table itself comes with the view, every line sourced');
  r = await req('GET', '/security/compliance/application-lifecycle?view=devices', { s: s.viewer });
  const ids = (r.data?.devices ?? []).map((d) => d.device.id).sort();
  check(r.status === 200 && J(ids) === J([OLD.id, NEAR.id, CLEAN.id, NEWER.id, STALE.id, NOINV.id, LINUX.id].sort()), 'Acme by device: exactly its seven computers', msg(r).slice(0, 400));
  const st = Object.fromEntries((r.data?.devices ?? []).map((d) => [d.device.id, d.state]));
  check(st[OLD.id] === 'ended' && st[NEAR.id] === 'ending' && st[CLEAN.id] === 'none_found' && st[NEWER.id] === 'none_found' && st[STALE.id] === 'unknown' && st[NOINV.id] === 'unknown' && st[LINUX.id] === 'not_assessed', 'each device\'s state', J(st));
  r = await req('GET', '/security/compliance/application-lifecycle?view=devices&state=ended', { s: s.viewer });
  check(r.status === 200 && r.data.total === 1 && r.data.devices[0].device.id === OLD.id && r.data.devices[0].worst.length === 2, 'filtered to ended: OLD alone, with its worst two', msg(r).slice(0, 400));
  r = await req('GET', `/security/compliance/application-lifecycle?customerId=${B.id}`, { s: s.viewer });
  check(r.status === 404, 'another business named by id is a 404', msg(r));
  r = await req('GET', `/security/compliance/application-lifecycle?tenantId=${T2.id}`, { s: s.viewer });
  check(r.status === 404, 'a tenant is a Platform Admin\'s level only: 404', msg(r));
  r = await req('GET', '/security/compliance/application-lifecycle', { s: s.ownerB });
  check(r.status === 200 && r.data.products.length === 1 && r.data.products[0].label === 'SQL Server 2014' && r.data.summary.devices === 1, 'Bravo sees only SQL Server 2014 on its one computer', msg(r).slice(0, 400));
  r = await req('GET', '/security/compliance/application-lifecycle', { s: s.plain });
  check(r.status === 403, 'without security:view: refused', msg(r));
  r = await req('GET', '/security/compliance/application-lifecycle?state=bogus', { s: s.viewer });
  check(r.status === 400 && code(r) === 'BAD_FILTER', 'an unknown state is a 400, never widened', msg(r));
  r = await req('GET', '/security/compliance/application-lifecycle?view=nope', { s: s.viewer });
  check(r.status === 400, 'an unknown view is a 400', msg(r));

  r = await req('GET', `/security/compliance/application-lifecycle?tenantId=${T2.id}`, { s: s.admin });
  check(r.status === 200 && r.data.level === 'tenant' && r.data.products.length === 1 && r.data.products[0].label === 'SQL Server 2012' && r.data.summary.devices === 1,
    'a Platform Admin at tenant two sees only SQL Server 2012 on CHARLIE', msg(r).slice(0, 400));
  r = await req('GET', `/security/compliance/application-lifecycle?customerId=${A.id}&view=devices`, { s: s.admin });
  check(r.status === 200 && r.data.total === 7 && r.data.devices.every((d) => d.customer?.id === A.id), 'a Platform Admin at Acme sees its seven', msg(r).slice(0, 300));
  r = await req('GET', '/security/compliance/application-lifecycle', { s: s.admin });
  const adminLabels = (r.data?.products ?? []).map((p) => p.label);
  check(r.status === 200 && ['Office 2016', 'Python 3.9', 'PHP 8.2', 'SQL Server 2014', 'SQL Server 2012'].every((l) => adminLabels.includes(l)), 'a Platform Admin across the organisation sees every business\'s lines', J(adminLabels));

  // ── 0.251 (§252): the exports and the PDF section ──────────────────────────
  section('Exports (0.251): by product line, CSV, the view\'s rows with state, dates and vendor pages');
  const since = new Date(Date.now() - 1000);
  const PHP = L.matchProgram({ name: 'PHP 8.2.10', version: '8.2.10' }, Date.now());
  r = await req('GET', '/security/compliance/application-lifecycle/export?format=csv&page=2&pageSize=1', { s: s.viewer });
  let rows = parseCsv(r.text.replace(/^\uFEFF/, ''));
  check(r.status === 200 && /^text\/csv/.test(r.headers.get('content-type') ?? '') && /attachment; filename="security-app-lifecycle-\d{4}-.*\.csv"/.test(r.headers.get('content-disposition') ?? '')
    && r.headers.get('cache-control') === 'no-store' && r.headers.get('x-rows') === '3', 'a CSV attachment, no-store, three rows (the page ignored)', `${msg(r).slice(0, 200)} ${r.headers.get('x-rows')}`);
  const plines = rows.slice(1).map((x) => `${x[1]}|${x[0]}|${x[7]}`).sort();
  check(J(plines) === J(['Office 2016|End of support|1', `PHP 8.2|${L.LIFECYCLE_STATE_LABEL[PHP.state]}|1`, 'Python 3.9|End of support|1']), 'Acme\'s three lines, as the view lists them; nothing of Bravo or tenant two', J(plines));
  check(rows.slice(1).every((x) => /^https:\/\//.test(x[9]) && x[10] === L.LIFECYCLE_TABLE_REVIEWED && /^20\d\d-\d\d(-\d\d)?$/.test(x[5])), 'each row with its date and the vendor\'s https page and checked day', J(rows.slice(1).map((x) => x.slice(5, 11))));
  r = await req('GET', '/security/compliance/application-lifecycle/export?format=json', { s: s.ownerB });
  check(r.status === 200 && r.body?.rows?.length === 1 && r.body.rows[0].label === 'SQL Server 2014' && r.body.scope?.customer?.id === B.id && /^This is lifecycle reporting, not vulnerability management/.test(r.body.reporting ?? '')
    && r.body.tableReviewed === L.LIFECYCLE_TABLE_REVIEWED, 'Bravo\'s JSON: only SQL Server 2014, its scope, the reporting sentence and the checked date', msg(r).slice(0, 400));

  section('Exports (0.251): by device, the formula-named device, Unknown kept Unknown');
  const EVIL = await mkPc('EVIL', A, { software: [OFFICE16] });
  await prisma.endpoint.update({ where: { id: EVIL.id }, data: { hostname: `=HYPERLINK("http://x.example")-${sfx}`, name: `=HYPERLINK("http://x.example")-${sfx}` } });
  r = await req('GET', '/security/compliance/application-lifecycle/devices/export?format=csv', { s: s.viewer });
  rows = parseCsv(r.text.replace(/^\uFEFF/, ''));
  check(r.status === 200 && rows.length === 9 && r.headers.get('x-rows') === '8', 'Acme\'s eight computers, one row each', `${rows.length} ${msg(r).slice(0, 200)}`);
  check(r.text.includes(`"'=HYPERLINK(""http://x.example"")-${sfx}"`) && rows.slice(1).every((x) => x.every((c) => !/^[=+@]/.test(c))), 'a device name shaped like a formula is written with a leading \' (no cell starts with a formula character)', r.text.slice(0, 300));
  const byHost = Object.fromEntries(rows.slice(1).map((x) => [x[2], x]));
  const stale = byHost['AL-STALE'], noinv = byHost['AL-NOINV'], lin = byHost['AL-LINUX'];
  check(stale?.[4] === 'Unknown' && stale[5] === L.LIFECYCLE_REASON_LABEL.stale_inventory && stale[10] === '' && stale[11] === '' && /\(unconfirmed\)/.test(stale[12]), 'STALE: Unknown, its reason, no ended or ending count (blank, never 0), its application unconfirmed', J(stale));
  check(noinv?.[4] === 'Unknown' && [7, 8, 9, 10, 11].every((i) => noinv[i] === ''), 'NOINV: Unknown, every count blank', J(noinv));
  check(lin?.[4] === 'Not assessed' && [7, 8, 9, 10, 11].every((i) => lin[i] === ''), 'LINUX: Not assessed, every count blank', J(lin));
  check(/Office 2016: End of support 2025-10-14 <https:\/\/learn\.microsoft\.com\//.test(byHost['AL-OLD']?.[12] ?? ''), 'OLD: each application with its state, date and vendor page', byHost['AL-OLD']?.[12]);
  r = await req('GET', '/security/compliance/application-lifecycle/devices/export?format=json&state=unknown', { s: s.viewer });
  const urows = r.body?.rows ?? [];
  check(r.status === 200 && J(urows.map((x) => x.device.id).sort()) === J([STALE.id, NOINV.id].sort()) && urows.every((x) => x.ended === null && x.ending === null) && r.body.filters?.state === 'unknown',
    'JSON filtered to Unknown: STALE and NOINV, ended and ending null (never 0)', msg(r).slice(0, 400));
  r = await req('GET', `/security/compliance/application-lifecycle/devices/export?format=json&tenantId=${T2.id}`, { s: s.admin });
  check(r.status === 200 && r.body.rows.length === 1 && r.body.rows[0].device.id === CHARLIE.id && r.body.scope?.level === 'tenant', 'a Platform Admin at tenant two exports only CHARLIE', msg(r).slice(0, 300));

  section('Exports (0.251): refusals');
  for (const [p, sess, want, why] of [
    ['/security/compliance/application-lifecycle/export', s.plain, 403, 'without security:view'],
    ['/security/compliance/application-lifecycle/devices/export', s.plain, 403, 'the devices export without security:view'],
    [`/security/compliance/application-lifecycle/export?customerId=${B.id}`, s.viewer, 404, 'another business by id'],
    [`/security/compliance/application-lifecycle/devices/export?tenantId=${T2.id}`, s.viewer, 404, 'a tenant, from anyone but a Platform Admin'],
    ['/security/compliance/application-lifecycle/devices/export?state=supported', s.viewer, 400, '"supported" as a device state'],
    ['/security/compliance/application-lifecycle/export?format=xlsx', s.viewer, 400, 'an unknown format'],
    ['/security/compliance/application-lifecycle/export', null, 401, 'signed out'],
  ]) {
    r = await req('GET', p, { s: sess ?? undefined });
    check(r.status === want, `refused: ${why} (${want})`, msg(r));
  }
  const auds = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', createdAt: { gte: since }, resourceId: { in: ['security-app-lifecycle', 'security-app-lifecycle-devices'] } } });
  check(auds.length === 5 && auds.every((a) => a.metadata?.rows >= 0 && a.metadata.filters && ['csv', 'json'].includes(a.metadata.format)), 'five exports, five REPORT_EXPORTED rows (refusals write none)', J(auds.map((a) => [a.resourceId, a.metadata?.format, a.metadata?.rows])));
  check(auds.every((a) => !/HYPERLINK|AL-|Office|Python|PHP|SQL|https?:/.test(J(a.metadata))), 'the audit meta carries no device name, program or URL', J(auds.map((a) => a.metadata)));
  const tenantAud = auds.find((a) => a.metadata?.filters?.tenantId === T2.id);
  check(!!tenantAud && auds.find((a) => a.metadata?.filters?.state === 'unknown'), 'the tenant and the state are among the audited filters');

  section('The PDF (0.251): an "Application end of support" section, through the same scope');
  r = await req('GET', '/security/compliance/report/pdf', { s: s.viewer });
  let pdf = readPdf(r.buf);
  let all = pdf.text.join('\n'), flat = all.replace(/\n/g, ' ');
  check(r.status === 200 && pdf.ok && all.includes('Application end of support') && flat.includes('This is lifecycle reporting, not vulnerability management') && flat.includes(`Lifecycle table checked ${L.LIFECYCLE_TABLE_REVIEWED}.`),
    'Acme\'s PDF has the section, the reporting sentence and the checked date', `${r.status} ${J(pdf.why)}`);
  check(/Office 2016\nEnd of support\n2025-10-14\n2\n/.test(all) && flat.includes('https://learn.microsoft.com/en-us/lifecycle/products/microsoft-office-2016') && !/SQL Server 201[24]/.test(all),
    'Acme\'s lines (Office 2016 on two devices now) with the vendor page; nothing of Bravo or tenant two', all.slice(all.indexOf('Product line'), all.indexOf('Product line') + 160));
  check(flat.includes(`Unknown, 1 device: ${L.LIFECYCLE_REASON_LABEL.no_inventory}`) && flat.includes(`Unknown, 1 device: ${L.LIFECYCLE_REASON_LABEL.stale_inventory}`), 'each Unknown reason in words');
  r = await req('GET', `/security/compliance/report/pdf?tenantId=${T2.id}`, { s: s.admin });
  all = readPdf(r.buf).text.join('\n');
  check(r.status === 200 && /SQL Server 2012\nEnd of support/.test(all) && !/Office 2016\nEnd of support/.test(all), 'a Platform Admin\'s tenant-two PDF: SQL Server 2012 only', `${r.status}`);

}

async function cleanup() {
  await stopApi();
  try {
    const eps = created.endpoints;
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } }).catch((e) => console.error('endpoints:', e.message.slice(0, 300)));
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('businesses:', e.message.slice(0, 300)));
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', e.message.slice(0, 300)));
    await prisma.activityLog.updateMany({ where: { tenantId: { in: created.tenants } }, data: { tenantId: null } }).catch(() => undefined);
    await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } }).catch((e) => console.error('tenants:', e.message.slice(0, 300)));
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    const logs = api?.log ?? '';
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); console.log(`\n── API output (last 6000 characters)\n${logs.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
