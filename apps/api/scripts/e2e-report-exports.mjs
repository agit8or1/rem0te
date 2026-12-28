#!/usr/bin/env node
/**
 * End-to-end proof of scheduled security exports and per-customer report
 * branding (v0.135, sec.reports-scheduled-exports and
 * sec.reports-customer-branding, §127):
 *
 *   Scheduled exports
 *   - a schedule may attach the Center's findings or device-score export as
 *     CSV or JSON; a format the report does not offer is refused
 *     (FORMAT_NOT_AVAILABLE), as are filters on anything but findings and an
 *     unknown filter value; creating one needs fresh authentication and
 *     security:view (a Business User is refused);
 *   - the sweep mails the export as the owner, to a confirmed recipient of
 *     the business: only that business's devices, the findings filter
 *     honoured, formula cells neutralised, the JSON parseable with every row;
 *     each is REPORT_EXPORTED (logOrFail) naming the report, the format, the
 *     row count, the filters, the schedule and its recipient count, and no
 *     name or evidence;
 *   - above EXPORT_MAX_ROWS a scheduled export is refused, never cut: the
 *     period is recorded as failed (EXPORT_TOO_LARGE), the recipients are told
 *     it did not come with no file, REPORT_SCHEDULE_FAILED is audited and no
 *     export is;
 *   - a `notifications` pause blocks an export period (recorded, nothing
 *     sent); an owner who lost ownership sends nothing and the schedule
 *     switches off (§42 unchanged);
 *
 *   The control filter and "Schedule this export" (0.138, §130)
 *   - a findings schedule keeps a catalog control, round-trips it through
 *     the list and an edit, and clears it; a control the catalog does not
 *     list, markup, another case or an over-long id is refused by the
 *     Center's own parser (BAD_FILTER), never repaired; a control on the
 *     device-score export is refused;
 *   - GET /reports/schedules says `may.create` only to an owner of that
 *     business or a Platform Admin (the console draws the link on it), and
 *     reading it writes nothing;
 *
 *   The vulnerability exports (0.146, §138)
 *   - the Vulnerabilities page's CVE and device exports are schedulable as
 *     CSV or JSON, each with its one closed filter (kev "only"; one exposure
 *     state): a PDF, a findings filter, the other export's filter and an
 *     unknown value are refused, and 0135 refuses them written past the API;
 *   - the sweep mails the vulnerability service's own export as the owner:
 *     only that business's devices, the state honoured, audited as
 *     REPORT_EXPORTED naming the schedule, the link opening the same view;
 *
 *   The end-of-support exports (0.251, §252)
 *   - the End of support view's product-line and device exports are
 *     schedulable as CSV or JSON, the devices export with one end-of-support
 *     state: a PDF, a filter on the product export, kev, a third-party state,
 *     and "supported" are refused, and 0199 refuses invalid filters;
 *   - since 0245, a Platform Admin can schedule either export for a tenant
 *     with a confirmed global recipient, never a customer-only recipient;
 *   - the sweep mails the lifecycle service's own export as the owner: only
 *     that business's devices, the state honoured, Unknown kept Unknown
 *     (blank counts), a formula-shaped name neutralised, each row's vendor
 *     page, audited as REPORT_EXPORTED naming the schedule;
 *
 *   Customer branding
 *   - a customer's branding is its Business Owner's or a Platform Admin's: a
 *     technician (even one with security:configure), a Business User and
 *     another customer's owner are refused, and a technician's oversized
 *     upload is refused 403, not 413 (the guard runs before multer reads the
 *     body);
 *   - a logo is a PNG or JPEG by its bytes (SVG, GIF, HTML declared as PNG
 *     and a file over 256 KB refused; a PNG declared as SVG accepted); no
 *     route serves it; every change is CUSTOMER_REPORT_BRANDING_CHANGED by
 *     type, size and SHA-256, never the bytes;
 *   - on a report about that customer (or its site), downloaded or
 *     scheduled, the customer's name and logo take the header ("Prepared
 *     for"), the MSP's name the footer ("Prepared by"), and the MSP's logo is
 *     not drawn; another customer's report and the all-customers report keep
 *     the MSP's; removing the customer's name and logo falls back to the MSP;
 *   - 0124 refuses an SVG type, moving a row to another customer, and
 *     deleting a row while its customer exists, and deletes it with the
 *     customer.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-report-exports.mjs
 *
 * Port 4291 (the API) and 4292 (the SMTP sink); 4293 is reserved for this
 * suite. SCORE_SWEEP is off so the seeded rows stay as written; the
 * scheduled-report sweep is on, every two seconds.
 *
 * INTEGRATION, not Windows: daily rows and findings are written the way the
 * score and findings services write them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes, createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { readPdf } from './lib/pdf-read.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.REPORT_EXPORTS_API_PORT ?? 4291);
const SINK_PORT = PORT + 1;
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 4000, 4001, 443, 25, 465, 587].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const S = require(path.join(dist, 'security-center', 'scores.js'));
const K = require(path.join(dist, 'security-center', 'controls.js'));
const { EXPORT_MAX_ROWS } = require(path.join(dist, 'endpoints', 'endpoint-list.service.js'));
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'repexports-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const { sink, server, waitMail } = createSmtpSink();
const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test',
  SMTP_ALLOW_LOCAL_RELAY: 'loopback', REPORT_SCHEDULE_SWEEP: 'on', REPORT_SCHEDULE_SWEEP_SECONDS: '2',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', ENDPOINT_STALE_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, business, body, form } = {}) {
  await sleep(60);
  const h = { 'x-forwarded-for': s?.ip ?? ip() };
  if (!form) h['content-type'] = 'application/json';
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: form ?? (body ? J(body) : undefined) });
  const buf = Buffer.from(await r.arrayBuffer());
  const text = buf.toString('utf8'); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, buf, headers: r.headers, setCookie: r.headers.get('set-cookie') ?? '' };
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
  const mm = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: mm[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { businesses: [], users: [], endpoints: [], sites: [], pauses: [] };
const pdfText = (buf) => { const r = readPdf(buf); return { ...r, all: r.text.join('\n') }; };

// ── Images made here ────────────────────────────────────────────────────────
function crc(b) { let c = ~0; for (const x of b) { c ^= x; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; } return (~c) >>> 0; }
function chunk(t, d) { const l = Buffer.alloc(4); l.writeUInt32BE(d.length); const td = Buffer.concat([Buffer.from(t, 'latin1'), d]); const c = Buffer.alloc(4); c.writeUInt32BE(crc(td)); return Buffer.concat([l, td, c]); }
function png(w, h) {
  const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = 8; ih[9] = 6;
  const raw = Buffer.concat(Array.from({ length: h }, (_, y) => Buffer.concat([Buffer.from([0]), Buffer.from(Array.from({ length: w }, (_, x) => [x * 9, y * 20, 160, x < 3 ? 0 : 255]).flat())])));
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ih), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
const GIF = Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64');
const upload = (bytes, type, name) => { const f = new FormData(); f.append('logo', new Blob([bytes], { type }), name); return f; };

const today = S.utcDay(Date.now());
const bandOf = (s) => (s === null ? null : S.bandOf(s));
const daily = (ep, p, h) => ({
  endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, day: new Date(today), scoresVersion: S.SCORES_VERSION,
  postureScore: p.score, postureBand: bandOf(p.score), postureCoverage: p.coverage, postureConfidence: p.score === null ? 'low' : 'high',
  healthScore: h.score, healthBand: bandOf(h.score), healthCoverage: h.coverage, healthConfidence: h.score === null ? 'low' : 'high',
  computedAt: new Date(today + HOUR),
});
async function setFindings(ep, statusOf) {
  await prisma.endpointSecurityFinding.createMany({
    data: K.CONTROLS.map((c) => {
      const st = statusOf(c);
      const t = new Date(Date.now() - HOUR);
      return {
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: st,
        evidence: `fixture-evidence ${c.id}`, basis: { fixture: true }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: t, statusSince: t,
      };
    }),
  });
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

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } })) await prisma.smtpSettings.delete({ where: { id: 'singleton' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): three businesses, a site, owners, a Business User and a technician');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RX Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RX Bravo ${sfx}` } });
  const C = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RX Crowd ${sfx}` } });
  created.businesses.push(A.id, B.id, C.id);
  const siteN = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `North ${sfx}` } });
  created.sites.push(siteN.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `rx-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RX', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    const m = b ? await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } }) : null;
    return { ...u, membershipId: m?.id };
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerA2 = await mkUser('owner-a2', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, { capabilities: ['computers:view', 'computers:edit', 'security:view', 'security:configure'] });
  const techA = await mkUser('tech-a', null, null);

  const mkEp = async (hostname, { customer = A, site = siteN } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, siteId: site?.id ?? null, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc1 = await mkEp(`RX-PC1-${sfx}`);
  const pcEvil = await mkEp(`=HYPERLINK("http://x.example")-${sfx}`);
  const pcB = await mkEp(`RX-PCB-${sfx}`, { customer: B, site: null });
  await prisma.endpointScoreDaily.createMany({ data: [daily(pc1, { score: 90, coverage: 0.9 }, { score: 95, coverage: 0.9 }), daily(pcEvil, { score: 60, coverage: 0.8 }, { score: 70, coverage: 0.8 }), daily(pcB, { score: 40, coverage: 0.9 }, { score: 90, coverage: 0.9 })] });
  const [c0, c1] = K.CONTROLS;
  await setFindings(pc1, (c) => (c.id === c0.id ? 'fail' : 'pass'));
  await setFindings(pcEvil, (c) => (c.id === c0.id || c.id === c1.id ? 'fail' : 'pass'));
  await setFindings(pcB, () => 'fail');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techA.id, capabilities: ['computers:view', 'computers:edit', 'security:view', 'security:configure'] } });
  const s = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), ownerA2: await login(ownerA2.email), ownerB: await login(ownerB.email),
    userA: await login(userA.email), techA: await login(techA.email),
  };
  const up = { admin: await stepUp(s.admin), ownerA: await stepUp(s.ownerA) };

  section('Scheduled exports: the format, the filters, fresh authentication and security:view');
  let r = await req('PUT', '/email/settings', { s: up.admin, body: { enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', username: `relay-${sfx}`, password: `Relay-${randomBytes(6).toString('hex')}`, fromAddress: `reports-${sfx}@example.test`, fromName: 'rem0te reports' } });
  check(r.status === 200, 'the relay is this test\'s loopback sink', msg(r));
  const noc = `noc-${sfx}@acme.example`;
  const recA = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: noc, verifiedAt: new Date(), addedById: ownerA.id } });
  const nocC = `noc-${sfx}@crowd.example`;
  const recC = await prisma.emailRecipient.create({ data: { scopeKey: `b:${C.id}`, customerId: C.id, address: nocC, verifiedAt: new Date(), addedById: admin.id } });
  const body = (o = {}) => ({ report: 'security-findings', frequency: 'weekly', dayOfWeek: 1, time: '08:00', timeZone: 'UTC', attachCsv: true, recipientIds: [recA.id], ...o });
  r = await req('POST', '/reports/schedules', { s: s.ownerA, body: body() });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'creating an export schedule needs fresh authentication', msg(r));
  r = await req('POST', '/reports/schedules', { s: await stepUp(s.userA), body: body() });
  check(r.status === 403, 'a Business User with security:view is not a schedule owner: refused', msg(r));
  for (const [o, why] of [[{ format: 'pdf' }, 'findings as PDF'], [{ report: 'security-devices', format: 'pdf' }, 'device scores as PDF'], [{ report: 'security-summary', format: 'csv' }, 'the PDF report as CSV'], [{ report: 'patch-compliance', format: 'json' }, 'a 0.32 report as JSON']]) {
    r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body(o) });
    check(r.status === 400 && code(r) === 'FORMAT_NOT_AVAILABLE', `a format the report does not offer is refused: ${why}`, msg(r));
  }
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ format: 'xlsx' }) });
  check(r.status === 400, 'an unknown format is refused', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ report: 'security-devices', filters: { status: 'fail' } }) });
  check(r.status === 400, 'filters on the device-score export are refused', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ filters: { status: 'everything' } }) });
  check(r.status === 400 && code(r) === 'BAD_FILTER', 'an unknown filter value is refused by the Center\'s own parser', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ filters: { status: 'fail', evil: 'x' } }) });
  check(r.status === 400, 'an unknown filter key is refused', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ format: 'csv', filters: { status: 'fail', severity: null } }) });
  const schF = r.data;
  check(r.status === 201 && schF?.report === 'security-findings' && schF.format === 'csv' && J(schF.filters) === J({ status: 'fail' }), 'owner A schedules the failing findings as CSV (nulls dropped)', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ report: 'security-devices', format: 'json', dayOfWeek: 2 }) });
  const schD = r.data;
  check(r.status === 201 && schD?.format === 'json' && schD.filters === null, 'and the device scores as JSON', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ report: 'security-summary', dayOfWeek: 3 }) });
  const schP = r.data;
  check(r.status === 201 && schP?.format === 'pdf', 'the PDF report defaults to PDF', msg(r));
  r = await req('PATCH', `/reports/schedules/${schD.id}`, { s: up.ownerA, body: { format: 'csv' } });
  check(r.status === 200 && r.data?.format === 'csv', 'an edit changes the format within what the report offers', msg(r));
  r = await req('PATCH', `/reports/schedules/${schD.id}`, { s: up.ownerA, body: { format: 'json' } });
  check(r.status === 200 && r.data?.format === 'json', 'and back to JSON', msg(r));
  r = await req('PATCH', `/reports/schedules/${schD.id}`, { s: up.ownerA, body: { report: 'patch-compliance' } });
  check(r.status === 200 && r.data?.format === 'csv', 'changing the report on an edit does not carry the old format over', msg(r));
  r = await req('PATCH', `/reports/schedules/${schD.id}`, { s: up.ownerA, body: { report: 'security-devices', format: 'json' } });
  check(r.status === 200 && r.data?.format === 'json', 'and back to device scores as JSON', msg(r));
  const dbRow = await prisma.reportSchedule.findUnique({ where: { id: schF.id } });
  check(dbRow?.format === 'csv' && J(dbRow.params) === J({ status: 'fail' }), 'stored: the format, and the filters as params', J({ format: dbRow?.format, params: dbRow?.params }));
  let refused = false;
  try { await prisma.reportSchedule.update({ where: { id: schF.id }, data: { format: 'pdf' } }); } catch { refused = true; }
  check(refused, '0124 refuses a format the report does not offer (written past the API)');
  refused = false;
  try { await prisma.reportSchedule.update({ where: { id: schF.id }, data: { params: { status: 'fail', note: 'x' } } }); } catch { refused = true; }
  check(refused, '0124 refuses a findings schedule\'s params beyond the four filters');

  // 0.138 (§130, sec.reports-schedule-control-filter, sec.reports-export-schedule-link).
  section('The control filter round-trips, closed to the catalog; the schedules read says who may create one, and writes nothing');
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ dayOfWeek: 4, filters: { category: c0.category, controlId: c0.id } }) });
  const schK = r.data;
  check(r.status === 201 && J(schK?.filters) === J({ category: c0.category, controlId: c0.id }), 'a findings schedule keeps a catalog control (and its category)', msg(r));
  r = await req('GET', `/reports/schedules?businessId=${A.id}`, { s: s.ownerA });
  check(r.status === 200 && J(r.data?.schedules?.find((x) => x.id === schK?.id)?.filters) === J({ category: c0.category, controlId: c0.id }), 'the list returns it as saved', msg(r));
  r = await req('PATCH', `/reports/schedules/${schK.id}`, { s: up.ownerA, body: { filters: { category: null, controlId: c1.id } } });
  check(r.status === 200 && J(r.data?.filters) === J({ controlId: c1.id }), 'an edit moves it to another control and clears the category', msg(r));
  check(J((await prisma.reportSchedule.findUnique({ where: { id: schK.id } }))?.params) === J({ controlId: c1.id }), 'stored as params: the control alone');
  r = await req('PATCH', `/reports/schedules/${schK.id}`, { s: up.ownerA, body: { recipientIds: [recA.id] } });
  check(r.status === 200 && J(r.data?.filters) === J({ controlId: c1.id }), 'an edit that does not name the filters keeps the control', msg(r));
  r = await req('PATCH', `/reports/schedules/${schK.id}`, { s: up.ownerA, body: { filters: { controlId: null } } });
  check(r.status === 200 && J(r.data?.filters) === J({}), 'clearing it leaves every control', msg(r));
  for (const [v, why] of [['win.made.up', 'a control the catalog does not list'], ['<img src=x>', 'markup'], [c0.id.replace('.', ' '), 'a space inside'], [c0.id.toUpperCase(), 'another case']]) {
    r = await req('PATCH', `/reports/schedules/${schK.id}`, { s: up.ownerA, body: { filters: { controlId: v } } });
    check(r.status === 400 && code(r) === 'BAD_FILTER', `${why} is refused by the Center's own parser, never repaired`, msg(r));
  }
  r = await req('PATCH', `/reports/schedules/${schK.id}`, { s: up.ownerA, body: { filters: { controlId: 'x'.repeat(65) } } });
  check(r.status === 400, 'an over-long control id is refused', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ report: 'security-devices', filters: { controlId: c0.id } }) });
  check(r.status === 400, 'a control filter on the device-score export is refused', msg(r));
  check(J((await prisma.reportSchedule.findUnique({ where: { id: schK.id } }))?.params) === J({}), 'nothing refused was stored');
  await prisma.reportSchedule.delete({ where: { id: schK.id } });
  const before = { audit: await prisma.activityLog.count(), schedules: await prisma.reportSchedule.count() };
  const may = async (sess, biz) => { const x = await req('GET', `/reports/schedules${biz ? `?businessId=${biz}` : ''}`, { s: sess }); return x.status === 200 ? x.data?.may?.create : x.status; };
  check(await may(s.ownerA, A.id) === true && await may(s.ownerA, null) === true, 'owner A may create one for A (named, or their own by default): the link is drawn');
  check(await may(s.admin, A.id) === true && await may(s.admin, null) === true, 'a Platform Admin may, for A and for every customer');
  const refusedMay = { userA: await may(s.userA, A.id), techA: await may(s.techA, A.id), ownerBonA: await may(s.ownerB, A.id) };
  check(refusedMay.userA === 403 && refusedMay.techA !== true && refusedMay.ownerBonA !== true, 'a Business User, a technician and another customer\'s owner are not told they may: no link', J(refusedMay));
  check(await prisma.activityLog.count() === before.audit && await prisma.reportSchedule.count() === before.schedules, 'asking writes nothing: no schedule and no audit row', J(before));

  const makeDue = (id) => prisma.reportSchedule.update({ where: { id }, data: { createdAt: new Date(Date.now() - 3 * DAY), nextRunAt: new Date(Date.now() - 30_000), dayOfWeek: new Date(Date.now() - 60_000).getUTCDay(), time: new Date(Date.now() - 60_000).toISOString().slice(11, 16) } });
  const waitDelivery = async (id, ms = 30_000) => { const t = Date.now(); while (Date.now() - t < ms) { const d = (await prisma.reportDelivery.findMany({ where: { scheduleId: id } })).find((x) => x.status !== 'sending'); if (d) return d; await sleep(300); } return null; };

  section('The sweep mails the Center\'s own export, as the owner');
  await makeDue(schF.id);
  let d = await waitDelivery(schF.id);
  let m = await waitMail((x) => x.to.includes(noc) && /Security findings report/.test(x.subject));
  check(d?.status === 'sent' && !!m && d.rows === 3, 'the findings schedule is sent once, to A\'s confirmed address (three failing findings)', J(d));
  let att = m?.attachments?.[0];
  const csvText = att?.bytes?.toString('utf8') ?? '';
  const rows = parseCsv(csvText.replace(/^\uFEFF/, ''));
  check(!!att && /^security-findings-.*\.csv$/.test(att.filename ?? '') && /text\/csv/.test(att.type ?? '') && csvText.startsWith('\uFEFF'), 'a CSV attachment (with its byte-order mark)', J({ f: att?.filename, t: att?.type }));
  check(rows[0]?.[0] === 'Customer' && rows[0]?.includes('Status') && rows.length === 4, 'a header and three rows', J(rows.map((x) => x.slice(0, 3))));
  check(rows.slice(1).every((x) => x[8] === 'fail') && !csvText.includes(pcB.hostname) && !csvText.includes(B.name), 'only failing findings, and nothing of business B', J(rows.slice(1).map((x) => x[8])));
  check(csvText.includes(`"'=HYPERLINK(""http://x.example"")-${sfx}"`) && !csvText.includes(`,"=HYPERLINK`), 'a formula-looking device name is neutralised, as in a download', (csvText.match(/[^\n]*HYPERLINK[^\n]*/) ?? [''])[0].slice(0, 120));
  check(/attached as CSV \(3 rows\)/.test(m?.text ?? '') && /\/security\/compliance\/findings\?/.test(m.text) && m.text.includes('status=fail') && !m.text.includes(pc1.hostname), 'the mail says a CSV is attached, links to the Center\'s findings with the filter, and names no device', m?.text?.slice(0, 500));
  let aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-findings', metadata: { path: ['scheduleId'], equals: schF.id } } });
  const allowed = new Set(['report', 'format', 'rows', 'filters', 'viaTechnicianAssignment', 'via', 'scheduleId', 'recipients']);
  check(aud?.actorId === ownerA.id && aud.customerId === A.id && aud.metadata?.report === 'security-findings' && aud.metadata.format === 'csv' && aud.metadata.rows === 3
    && aud.metadata.via === 'schedule' && aud.metadata.recipients === 1 && aud.metadata.filters?.status === 'fail' && aud.metadata.filters?.customerId === A.id,
  'REPORT_EXPORTED as the owner: report, format, rows, filters, the schedule and its recipient count', J(aud?.metadata));
  check(Object.keys(aud?.metadata ?? {}).every((k) => allowed.has(k)) && !/RX-|HYPERLINK|fixture|Acme/.test(J(aud?.metadata)), 'no name, device or evidence in the audit meta', J(aud?.metadata));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'REPORT_SCHEDULE_SENT', resourceId: schF.id, metadata: { path: ['format'], equals: 'csv' } } })), 'the delivery is REPORT_SCHEDULE_SENT, with its format');
  const exportAuditAt = aud?.createdAt?.getTime() ?? 0;
  const mailAt = sink.messages.find((x) => x.to.includes(noc) && /Security findings report/.test(x.subject))?.at ?? Date.now();
  check(exportAuditAt > 0 && exportAuditAt <= mailAt + 1000, 'the export was audited before it was sent', `${exportAuditAt} ${mailAt}`);

  await makeDue(schD.id);
  d = await waitDelivery(schD.id);
  m = await waitMail((x) => x.to.includes(noc) && /Security device scores report/.test(x.subject));
  att = m?.attachments?.[0];
  let doc = null; try { doc = JSON.parse(att?.bytes?.toString('utf8') ?? ''); } catch { /* checked below */ }
  check(d?.status === 'sent' && d.rows === 2 && /^security-devices-.*\.json$/.test(att?.filename ?? '') && /application\/json/.test(att?.type ?? ''), 'the device-score schedule attaches JSON (two devices)', J({ d, f: att?.filename, t: att?.type }));
  check(doc?.report === 'security-devices' && doc.rows?.length === 2 && doc.scope?.customer?.id === A.id && doc.statement?.includes('aligned with') && !J(doc).includes(pcB.hostname), 'the JSON is the Center\'s document: every row, A\'s scope, the statement, nothing of B', J(doc)?.slice(0, 300));
  check(/attached as JSON \(2 rows\)/.test(m?.text ?? ''), 'the mail says a JSON file is attached', m?.text?.slice(0, 300));
  aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-devices', metadata: { path: ['scheduleId'], equals: schD.id } } });
  check(aud?.metadata?.format === 'json' && aud.metadata.rows === 2 && aud.metadata.recipients === 1 && J(Object.keys(aud.metadata.filters ?? {}).sort()) === J(['customerId', 'siteId', 'tenantId']) && aud.metadata.filters.tenantId === null, 'audited as REPORT_EXPORTED (json, two rows, the schedule)', J(aud?.metadata));

  // 0.146 (§138, sec.reports-vulnerability-exports-schedule).
  section('The vulnerability exports: closed filters, the vulnerability service\'s own export, as the owner');
  const vbody = (o = {}) => body({ report: 'security-vulnerable-devices', dayOfWeek: 6, ...o });
  // A session of its own (its own address): the schedules route is rate-limited per address.
  const upV = await stepUp(await login(ownerA.email));
  for (const [o, why, want] of [
    [{ format: 'pdf' }, 'the device list as PDF', 'FORMAT_NOT_AVAILABLE'], [{ report: 'security-vulnerabilities', format: 'pdf' }, 'the CVE list as PDF', 'FORMAT_NOT_AVAILABLE'],
    [{ filters: { status: 'fail' } }, 'a findings filter on the device list', 'INVALID_REQUEST'], [{ filters: { kev: 'only' } }, 'the CVE list\'s filter on the device list', 'INVALID_REQUEST'],
    [{ report: 'security-vulnerabilities', filters: { state: 'exposed' } }, 'the device list\'s filter on the CVE list', 'INVALID_REQUEST'],
    [{ filters: { state: 'safe' } }, 'an unknown state', 'BAD_FILTER'], [{ filters: { state: 'Exposed' } }, 'a state in another case', 'BAD_FILTER'],
    [{ report: 'security-vulnerabilities', filters: { kev: 'all' } }, 'kev other than "only"', 'BAD_FILTER'],
  ]) {
    r = await req('POST', '/reports/schedules', { s: upV, body: vbody(o) });
    check(r.status === 400 && code(r) === want, `refused: ${why} (${want})`, msg(r));
  }
  r = await req('POST', '/reports/schedules', { s: await stepUp(s.userA), body: vbody() });
  check(r.status === 403, 'a Business User with security:view is not a schedule owner: refused', msg(r));
  r = await req('POST', '/reports/schedules', { s: upV, body: vbody({ format: 'csv', filters: { state: 'unknown' } }) });
  const schV = r.data;
  check(r.status === 201 && schV?.report === 'security-vulnerable-devices' && schV.format === 'csv' && J(schV.filters) === J({ state: 'unknown' }), 'owner A schedules the devices of unknown exposure as CSV', msg(r));
  r = await req('POST', '/reports/schedules', { s: upV, body: vbody({ report: 'security-vulnerabilities', format: 'json', dayOfWeek: 0, filters: { kev: 'only' } }) });
  const schCve = r.data;
  check(r.status === 201 && schCve?.format === 'json' && J(schCve.filters) === J({ kev: 'only' }), 'and the known exploited CVEs as JSON', msg(r));
  check(J((await prisma.reportSchedule.findUnique({ where: { id: schV.id } }))?.params) === J({ state: 'unknown' }) && J((await prisma.reportSchedule.findUnique({ where: { id: schCve.id } }))?.params) === J({ kev: 'only' }),
    'stored: each filter as params');
  r = await req('PATCH', `/reports/schedules/${schV.id}`, { s: upV, body: { recipientIds: [recA.id] } });
  check(r.status === 200 && J(r.data?.filters) === J({ state: 'unknown' }), 'an edit that does not name the filter keeps it', msg(r));
  for (const [id, params, why] of [[schV.id, { state: 'safe' }, 'an unknown state'], [schV.id, { state: 'unknown', kev: 'only' }, 'a second key'], [schCve.id, { kev: 'all' }, 'kev other than "only"'], [schCve.id, { kev: 'only', status: 'fail' }, 'a findings filter']]) {
    refused = false;
    try { await prisma.reportSchedule.update({ where: { id }, data: { params } }); } catch { refused = true; }
    check(refused, `0135 refuses ${why} written past the API`);
  }
  refused = false;
  try { await prisma.reportSchedule.update({ where: { id: schCve.id }, data: { format: 'pdf' } }); } catch { refused = true; }
  check(refused, '0135 refuses a PDF vulnerability export written past the API');

  await makeDue(schV.id);
  d = await waitDelivery(schV.id);
  m = await waitMail((x) => x.to.includes(noc) && /Vulnerabilities by device report/.test(x.subject));
  att = m?.attachments?.[0];
  const vcsv = att?.bytes?.toString('utf8') ?? '';
  const vrows = parseCsv(vcsv.replace(/^\uFEFF/, ''));
  check(d?.status === 'sent' && d.rows === 2 && /^security-vulnerable-devices-.*\.csv$/.test(att?.filename ?? '') && /text\/csv/.test(att?.type ?? ''), 'the device-list schedule is sent with a CSV (A\'s two devices, both unknown: no scan)', J({ d, f: att?.filename }));
  check(vrows[0]?.[4] === 'Exposure' && vrows.slice(1).every((x) => x[4] === 'Unknown') && !vcsv.includes(pcB.hostname) && vcsv.includes(`"'=HYPERLINK(""http://x.example"")-${sfx}"`),
    'only A\'s devices, every one Unknown (never "none reported"), a formula name neutralised', J(vrows.map((x) => x.slice(2, 6))));
  check(/\/security\/compliance\/vulnerabilities\?/.test(m?.text ?? '') && m.text.includes('state=unknown') && /attached as CSV \(2 rows\)/.test(m.text), 'the mail links to the same view on the Vulnerabilities page and says the file is attached', m?.text?.slice(0, 400));
  aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-vulnerable-devices', metadata: { path: ['scheduleId'], equals: schV.id } } });
  check(aud?.actorId === ownerA.id && aud.customerId === A.id && aud.metadata?.format === 'csv' && aud.metadata.rows === 2 && aud.metadata.via === 'schedule' && aud.metadata.recipients === 1
    && aud.metadata.filters?.state === 'unknown' && aud.metadata.filters?.customerId === A.id && Object.keys(aud.metadata).every((k) => allowed.has(k)) && !/RX-|HYPERLINK|Acme/.test(J(aud.metadata)),
  'REPORT_EXPORTED as the owner: the report, format, rows, the state, the schedule; no name', J(aud?.metadata));
  await makeDue(schCve.id);
  d = await waitDelivery(schCve.id);
  m = await waitMail((x) => x.to.includes(noc) && /Vulnerabilities by CVE report/.test(x.subject));
  att = m?.attachments?.[0];
  doc = null; try { doc = JSON.parse(att?.bytes?.toString('utf8') ?? ''); } catch { /* checked below */ }
  check(d?.status === 'sent' && doc?.report === 'security-vulnerabilities' && doc.filters?.kev === true && Array.isArray(doc.rows) && doc.scope?.customer?.id === A.id && Array.isArray(doc.feeds),
    'the CVE-list schedule attaches the vulnerability service\'s JSON: KEV only, A\'s scope, the feeds\' state', J({ d, doc: J(doc)?.slice(0, 300) }));
  aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-vulnerabilities', metadata: { path: ['scheduleId'], equals: schCve.id } } });
  check(aud?.metadata?.format === 'json' && aud.metadata.filters?.kev === true && aud.metadata.via === 'schedule', 'audited as REPORT_EXPORTED (json, KEV only, the schedule)', J(aud?.metadata));
  await prisma.reportSchedule.deleteMany({ where: { id: { in: [schV.id, schCve.id] } } });

  section('The third-party exports (0.152, §144): one closed state, the view\'s own export, every row possible');
  const tbody = (o = {}) => body({ report: 'security-third-party-devices', dayOfWeek: 5, ...o });
  const upT = await stepUp(await login(ownerA.email));
  for (const [o, why, want] of [
    [{ format: 'pdf' }, 'the devices export as PDF', 'FORMAT_NOT_AVAILABLE'], [{ report: 'security-third-party', format: 'pdf' }, 'the products export as PDF', 'FORMAT_NOT_AVAILABLE'],
    [{ filters: { kev: 'only' } }, 'kev on the devices export', 'INVALID_REQUEST'], [{ report: 'security-third-party', filters: { state: 'possible' } }, 'a state on the products export', 'INVALID_REQUEST'],
    [{ filters: { state: 'exposed' } }, 'a Windows Update state', 'BAD_FILTER'], [{ filters: { state: 'Possible' } }, 'a state in another case', 'BAD_FILTER'],
  ]) {
    r = await req('POST', '/reports/schedules', { s: upT, body: tbody(o) });
    check(r.status === 400 && code(r) === want, `refused: ${why} (${want})`, msg(r));
  }
  r = await req('POST', '/reports/schedules', { s: upT, body: tbody({ format: 'csv', filters: { state: 'unknown' } }) });
  const schT = r.data;
  check(r.status === 201 && schT?.report === 'security-third-party-devices' && schT.format === 'csv' && J(schT.filters) === J({ state: 'unknown' }), 'owner A schedules the third-party Unknown devices as CSV', msg(r));
  r = await req('POST', '/reports/schedules', { s: upT, body: tbody({ report: 'security-third-party', format: 'json', dayOfWeek: 4 }) });
  const schTP = r.data;
  check(r.status === 201 && schTP?.format === 'json' && (schTP.filters === null || J(schTP.filters) === '{}'), 'and the possible matches by product as JSON, with no filter', msg(r));
  check(J((await prisma.reportSchedule.findUnique({ where: { id: schT.id } }))?.params) === J({ state: 'unknown' }) && J((await prisma.reportSchedule.findUnique({ where: { id: schTP.id } }))?.params) === '{}', 'stored: the state as params, nothing for products');
  for (const [id, params, why] of [[schT.id, { state: 'exposed' }, 'a Windows Update state'], [schT.id, { state: 'unknown', kev: 'only' }, 'a second key'], [schTP.id, { state: 'possible' }, 'any filter on the products export']]) {
    refused = false;
    try { await prisma.reportSchedule.update({ where: { id }, data: { params } }); } catch { refused = true; }
    check(refused, `0140 refuses ${why} written past the API`);
  }
  refused = false;
  try { await prisma.reportSchedule.update({ where: { id: schT.id }, data: { format: 'pdf' } }); } catch { refused = true; }
  check(refused, '0140 refuses a PDF third-party export written past the API');
  await makeDue(schT.id);
  d = await waitDelivery(schT.id);
  m = await waitMail((x) => x.to.includes(noc) && /possible CVEs by device report/.test(x.subject));
  att = m?.attachments?.[0];
  const tcsv = att?.bytes?.toString('utf8') ?? '';
  const trows = parseCsv(tcsv.replace(/^\uFEFF/, ''));
  check(d?.status === 'sent' && d.rows === 2 && /^security-third-party-devices-.*\.csv$/.test(att?.filename ?? ''), 'the devices schedule is sent with a CSV (A\'s two devices)', J({ d, f: att?.filename }));
  check(trows[0]?.[0] === 'Match' && trows.slice(1).every((x) => x[0] === 'possible' && x[5] === 'Unknown') && !tcsv.includes(pcB.hostname) && tcsv.includes(`"'=HYPERLINK(""http://x.example"")-${sfx}"`),
    'every row labelled possible, every device Unknown (the feed is off: never "no possible match found"), only A\'s, a formula name neutralised', J(trows.map((x) => x.slice(0, 7))));
  check(/\/security\/compliance\/vulnerabilities\?/.test(m?.text ?? '') && m.text.includes('state=unknown'), 'the mail links to the Vulnerabilities page', m?.text?.slice(0, 300));
  aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-third-party-devices', metadata: { path: ['scheduleId'], equals: schT.id } } });
  check(aud?.actorId === ownerA.id && aud.customerId === A.id && aud.metadata?.match === 'possible' && aud.metadata.rows === 2 && aud.metadata.via === 'schedule' && aud.metadata.filters?.state === 'unknown'
    && Object.keys(aud.metadata).every((k) => allowed.has(k) || k === 'match') && !/RX-|HYPERLINK|Acme/.test(J(aud.metadata)), 'REPORT_EXPORTED as the owner, marked possible, the state and the schedule; no name', J(aud?.metadata));
  await makeDue(schTP.id);
  d = await waitDelivery(schTP.id);
  m = await waitMail((x) => x.to.includes(noc) && /possible CVEs by product report/.test(x.subject));
  att = m?.attachments?.[0];
  doc = null; try { doc = JSON.parse(att?.bytes?.toString('utf8') ?? ''); } catch { /* checked below */ }
  check(d?.status === 'sent' && doc?.report === 'security-third-party' && doc.match === 'possible' && Array.isArray(doc.rows) && doc.scope?.customer?.id === A.id && doc.feed?.enabled === false && /possible match/i.test(doc.statement ?? ''),
    'the products schedule attaches the view\'s JSON: possible, A\'s scope, the feed\'s state and the statement', J({ d, doc: J(doc)?.slice(0, 300) }));
  await prisma.reportSchedule.deleteMany({ where: { id: { in: [schT.id, schTP.id] } } });

  section('The end-of-support exports (0.251, §252): one closed state, the view\'s own export, Unknown kept Unknown');
  // pc1 gets a fresh Windows inventory with Office 2016 (past its end); pcEvil has none, so it is Unknown.
  await prisma.endpointInventory.create({ data: { endpointId: pc1.id, software: [{ name: 'Microsoft Office Professional Plus 2016', version: '16.0.4266.1001', publisher: 'Microsoft Corporation' }], softwareCount: 1, collectedAt: new Date() } });
  const lbody = (o = {}) => body({ report: 'security-app-lifecycle-devices', dayOfWeek: 3, ...o });
  const upL = await stepUp(await login(ownerA.email));
  for (const [o, why, want] of [
    [{ format: 'pdf' }, 'the devices export as PDF', 'FORMAT_NOT_AVAILABLE'], [{ report: 'security-app-lifecycle', format: 'pdf' }, 'the product export as PDF', 'FORMAT_NOT_AVAILABLE'],
    [{ filters: { kev: 'only' } }, 'kev on the devices export', 'INVALID_REQUEST'], [{ report: 'security-app-lifecycle', filters: { state: 'ended' } }, 'a state on the product export', 'INVALID_REQUEST'],
    [{ filters: { state: 'supported' } }, '"supported" (not a device state)', 'BAD_FILTER'], [{ filters: { state: 'possible' } }, 'a third-party state', 'BAD_FILTER'], [{ filters: { state: 'Unknown' } }, 'a state in another case', 'BAD_FILTER'],
  ]) {
    r = await req('POST', '/reports/schedules', { s: upL, body: lbody(o) });
    check(r.status === 400 && code(r) === want, `refused: ${why} (${want})`, msg(r));
  }
  // Migration 0245 adds just the two lifecycle reports to the tenant list.
  const tenantBody = (report, recipient) => lbody({ report, tenantId: tenant.id, recipientIds: [recipient], format: 'csv' });
  r = await req('POST', '/reports/schedules', { s: up.admin, body: tenantBody('security-app-lifecycle-devices', recA.id) });
  check(r.status === 400 && code(r) === 'RECIPIENT_NOT_CONFIRMED', 'a customer recipient cannot receive a tenant export', msg(r));
  r = await req('POST', '/reports/schedules', { s: upL, body: tenantBody('security-app-lifecycle', recA.id) });
  check(r.status === 404, 'a business owner cannot schedule for the tenant', msg(r));
  const globalRecipient = await prisma.emailRecipient.create({ data: {
    scopeKey: 'global', address: `tenant-${sfx}@example.test`, verifiedAt: new Date(), addedById: admin.id,
  } });
  try {
    for (const report of ['security-third-party', 'security-third-party-devices']) {
      r = await req('POST', '/reports/schedules', { s: up.admin, body: tenantBody(report, globalRecipient.id) });
      check(r.status === 400 && code(r) === 'REPORT_NOT_AT_TENANT', `tenant refuses ${report}`, msg(r));
    }
    for (const report of ['security-app-lifecycle', 'security-app-lifecycle-devices']) {
      r = await req('POST', '/reports/schedules', { s: up.admin, body: tenantBody(report, globalRecipient.id) });
      const row = r.data;
      check(r.status === 201 && row?.report === report && row.tenantId === tenant.id && row.businessId === null
        && row.siteId === null && row.format === 'csv' && row.recipients?.length === 1 && row.recipients[0].id === globalRecipient.id,
      `a Platform Admin schedules ${report} only for the selected tenant`, msg(r));
    }
  } finally {
    await prisma.reportSchedule.deleteMany({ where: { ownerId: admin.id, recipientIds: { has: globalRecipient.id } } });
    await prisma.emailRecipient.delete({ where: { id: globalRecipient.id } });
  }
  r = await req('POST', '/reports/schedules', { s: s.userA, body: lbody() });
  check(r.status === 403 || r.status === 401, 'refused: a Business User (cannot own a schedule)', msg(r));
  r = await req('POST', '/reports/schedules', { s: upL, body: lbody({ format: 'csv', filters: { state: 'unknown' } }) });
  const schL = r.data;
  check(r.status === 201 && schL?.report === 'security-app-lifecycle-devices' && schL.format === 'csv' && J(schL.filters) === J({ state: 'unknown' }), 'owner A schedules the Unknown devices as CSV', msg(r));
  r = await req('POST', '/reports/schedules', { s: upL, body: lbody({ report: 'security-app-lifecycle', format: 'json', dayOfWeek: 2 }) });
  const schLP = r.data;
  check(r.status === 201 && schLP?.format === 'json' && (schLP.filters === null || J(schLP.filters) === '{}'), 'and the product lines as JSON, with no filter', msg(r));
  for (const [id, data, why] of [[schL.id, { params: { state: 'supported' } }, '"supported"'], [schL.id, { params: { state: 'unknown', kev: 'only' } }, 'a second key'], [schLP.id, { params: { state: 'ended' } }, 'any filter on the product export'], [schL.id, { format: 'pdf' }, 'a PDF']]) {
    refused = false;
    try { await prisma.reportSchedule.update({ where: { id }, data }); } catch { refused = true; }
    check(refused, `0199 refuses ${why} written past the API`);
  }
  await makeDue(schL.id);
  d = await waitDelivery(schL.id);
  m = await waitMail((x) => x.to.includes(noc) && /Application end of support by device report/.test(x.subject));
  att = m?.attachments?.[0];
  const lcsv = att?.bytes?.toString('utf8') ?? '';
  const lrows = parseCsv(lcsv.replace(/^\uFEFF/, ''));
  check(d?.status === 'sent' && d.rows === 1 && /^security-app-lifecycle-devices-.*\.csv$/.test(att?.filename ?? ''), 'the devices schedule is sent with a CSV (A\'s one Unknown device)', J({ d, f: att?.filename }));
  check(lrows[0]?.[0] === 'Customer' && lrows.length === 2 && lrows[1][4] === 'Unknown' && lrows[1][10] === '' && lrows[1][11] === '' && !lcsv.includes(pcB.hostname) && lcsv.includes(`"'=HYPERLINK(""http://x.example"")-${sfx}"`),
    'the Unknown device only, no ended or ending count (blank, never 0), only A\'s, a formula name neutralised', J(lrows));
  check(/\/security\/compliance\/vulnerabilities\?/.test(m?.text ?? '') && m.text.includes('state=unknown'), 'the mail links to the Vulnerabilities page', m?.text?.slice(0, 300));
  aud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-app-lifecycle-devices', metadata: { path: ['scheduleId'], equals: schL.id } } });
  check(aud?.actorId === ownerA.id && aud.customerId === A.id && aud.metadata?.rows === 1 && aud.metadata.via === 'schedule' && aud.metadata.filters?.state === 'unknown' && aud.metadata.recipients === 1
    && Object.keys(aud.metadata).every((k) => allowed.has(k)) && !/RX-|HYPERLINK|Acme|Office/.test(J(aud.metadata)), 'REPORT_EXPORTED as the owner: the state and the schedule; no name', J(aud?.metadata));
  await makeDue(schLP.id);
  d = await waitDelivery(schLP.id);
  m = await waitMail((x) => x.to.includes(noc) && /Application end of support by product line report/.test(x.subject));
  att = m?.attachments?.[0];
  doc = null; try { doc = JSON.parse(att?.bytes?.toString('utf8') ?? ''); } catch { /* checked below */ }
  const office = doc?.rows?.find((x) => x.label === 'Office 2016');
  check(d?.status === 'sent' && doc?.report === 'security-app-lifecycle' && doc.scope?.customer?.id === A.id && /^This is lifecycle reporting, not vulnerability management/.test(doc.reporting ?? '')
    && office?.state === 'ended' && office.devices === 1 && office.endsOn === '2025-10-14' && /^https:\/\/learn\.microsoft\.com\//.test(office.source) && doc.summary?.unknown === 1,
  'the product schedule attaches the view\'s JSON: Office 2016 ended on one device with its vendor page, the reporting sentence, one Unknown counted', J({ d, doc: J(doc)?.slice(0, 400) }));
  await prisma.reportSchedule.deleteMany({ where: { id: { in: [schL.id, schLP.id] } } });

  section('Above the cap a scheduled export is refused and recorded, never cut');
  // Business C: one more device than an export may hold (removed again after this section, so the all-customers PDF below stays within its own cap).
  const crowd = Array.from({ length: EXPORT_MAX_ROWS + 1 }, (_, i) => ({ id: `rxcrowd${sfx}${String(i).padStart(6, '0')}`, tenantId: tenant.id, customerId: C.id, name: `RX-C-${i}`, hostname: `RX-C-${i}`, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: false, isManaged: true, accessMode: 'ASSIGNED_USERS', deviceClass: 'WORKSTATION' }));
  for (let i = 0; i < crowd.length; i += 2500) await prisma.endpoint.createMany({ data: crowd.slice(i, i + 2500) });
  check((await prisma.endpoint.count({ where: { customerId: C.id } })) === EXPORT_MAX_ROWS + 1, `business C has ${EXPORT_MAX_ROWS + 1} devices (one over the export cap)`);
  r = await req('POST', '/reports/schedules', { s: up.admin, body: { ...body({ report: 'security-devices', format: 'csv', recipientIds: [recC.id] }), businessId: C.id } });
  const schC = r.data;
  check(r.status === 201, 'a Platform Admin schedules business C\'s device scores', msg(r));
  const beforeC = sink.messages.length;
  await makeDue(schC.id);
  d = await waitDelivery(schC.id, 60_000);
  const notice = await waitMail((x) => x.to.includes(nocC) && /could not be sent/.test(x.subject), 30_000);
  check(d?.status === 'failed' && d.detail?.reason === 'EXPORT_TOO_LARGE' && d.rows === null, 'the period is recorded as failed: EXPORT_TOO_LARGE, no rows', J(d));
  check(!!notice && notice.attachments.length === 0 && /more than 10000 rows/.test(notice.text) && sink.messages.slice(beforeC).filter((x) => x.to.includes(nocC)).length === 1, 'the recipient is told it did not come, why, and gets no file', notice?.text?.slice(0, 300));
  check((await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', metadata: { path: ['scheduleId'], equals: schC.id } } })) === 0, 'no export was made (nothing cut short, nothing audited as exported)');
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'REPORT_SCHEDULE_FAILED', resourceId: schC.id, metadata: { path: ['reason'], equals: 'EXPORT_TOO_LARGE' } } })), 'REPORT_SCHEDULE_FAILED names EXPORT_TOO_LARGE');
  check((await prisma.reportSchedule.findUnique({ where: { id: schC.id } }))?.enabled === true, 'the schedule stays on (the next period is tried again)');
  for (let i = 0; i < crowd.length; i += 5000) await prisma.endpoint.deleteMany({ where: { id: { in: crowd.slice(i, i + 5000).map((x) => x.id) } } });

  section('§42 unchanged: a notifications pause blocks a period; an owner who lost ownership sends nothing');
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ format: 'json', dayOfWeek: 4 }) });
  const schP2 = r.data;
  const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['notifications'], reason: 'e2e report exports pause', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(pause.id);
  const beforeP = sink.messages.length;
  await makeDue(schP2.id);
  d = await waitDelivery(schP2.id);
  check(d?.status === 'blocked' && d.detail?.reason === 'contained' && sink.messages.length === beforeP, 'blocked by the pause: recorded, nothing sent', J(d));
  check((await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', metadata: { path: ['scheduleId'], equals: schP2.id } } })) === 0, 'and nothing exported');
  await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'e2e' } });
  const up2 = await stepUp(s.ownerA2);
  r = await req('POST', '/reports/schedules', { s: up2, body: body({ dayOfWeek: 5 }) });
  const schO = r.data;
  check(r.status === 201, 'a second owner of A schedules a findings export', msg(r));
  await prisma.membership.update({ where: { id: ownerA2.membershipId }, data: { roleId: roleUser.id, capabilities: ['computers:view', 'security:view'] } });
  await makeDue(schO.id);
  d = await waitDelivery(schO.id);
  const rowO = await prisma.reportSchedule.findUnique({ where: { id: schO.id } });
  check(d?.status === 'failed' && d.detail?.reason === 'owner_lost_access' && rowO?.enabled === false, 'the demoted owner fails closed: not sent, switched off', J({ d, enabled: rowO?.enabled }));
  check((await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', actorId: ownerA2.id } })) === 0, 'no export was made as them');

  section('Customer branding: its Business Owner\'s or a Platform Admin\'s, never a technician\'s');
  const CB = (id = A.id) => `/report-branding/customers/${id}`;
  const custLogo = png(30, 10);
  r = await req('GET', CB(), { s: s.techA, business: A.id });
  check(r.status === 403, 'a technician on A (with security:configure) cannot read it', msg(r));
  r = await req('PUT', `${CB()}/logo`, { s: s.techA, business: A.id, form: upload(Buffer.concat([custLogo, Buffer.alloc(300_000)]), 'image/png', 'big.png') });
  check(r.status === 403, 'a technician\'s oversized upload is a 403, not a 413: refused before multer reads the body', msg(r));
  r = await req('PUT', `${CB()}/name`, { s: s.techA, business: A.id, body: { name: 'Tech Co' } });
  check(r.status === 403, 'nor set the name', msg(r));
  r = await req('PUT', `${CB()}/name`, { s: s.userA, body: { name: 'User Co' } });
  check(r.status === 403, 'a Business User (with security:configure) cannot set it', msg(r));
  r = await req('PUT', `${CB()}/name`, { s: s.ownerB, body: { name: 'Bravo pretending' } });
  check(r.status === 403, 'another customer\'s owner cannot set it', msg(r));
  r = await req('GET', CB("x'--"), { s: s.admin });
  check(r.status === 404, 'a customer id that is not an id: 404', msg(r));
  r = await req('GET', CB('cnonexistent00000000'), { s: s.admin });
  check(r.status === 404, 'an unknown customer: 404', msg(r));
  check(!(await prisma.customerReportBranding.findUnique({ where: { customerId: A.id } })), 'nothing refused was stored');
  r = await req('GET', CB(), { s: s.ownerA });
  check(r.status === 200 && r.data?.name === null && r.data.logo === null, 'owner A reads A\'s branding (nothing set)', msg(r));

  section('A logo is a PNG or JPEG by its bytes, never served');
  r = await req('PUT', `${CB()}/logo`, { s: s.ownerA, form: upload(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'), 'image/svg+xml', 'logo.svg') });
  check(r.status === 400 && code(r) === 'LOGO_NOT_AN_IMAGE', 'an SVG is refused', msg(r));
  r = await req('PUT', `${CB()}/logo`, { s: s.ownerA, form: upload(Buffer.from('<html><script>alert(1)</script></html>'), 'image/png', 'logo.png') });
  check(r.status === 400 && code(r) === 'LOGO_NOT_AN_IMAGE', 'HTML declared as image/png is refused (the bytes decide)', msg(r));
  r = await req('PUT', `${CB()}/logo`, { s: s.ownerA, form: upload(GIF, 'image/png', 'logo.png') });
  check(r.status === 400, 'a GIF is refused', msg(r));
  r = await req('PUT', `${CB()}/logo`, { s: s.ownerA, form: upload(Buffer.concat([custLogo, Buffer.alloc(262_144)]), 'image/png', 'big.png') });
  check(r.status === 413 || (r.status === 400 && /TOO_LARGE/.test(code(r) ?? '')), 'a file over 256 KB is refused', msg(r));
  r = await req('PUT', `${CB()}/name`, { s: s.ownerA, body: { name: 'Line one\nLine two' } });
  check(r.status === 400 && code(r) === 'BAD_BRANDING_NAME', 'a name with a line break is refused', msg(r));
  check(!(await prisma.customerReportBranding.findUnique({ where: { customerId: A.id } })), 'still nothing stored');
  const CUST = `Acme Branded ${sfx}`;
  r = await req('PUT', `${CB()}/name`, { s: s.ownerA, body: { name: `  ${CUST}  ` } });
  check(r.status === 200 && r.data?.name === CUST, 'owner A sets A\'s name (trimmed)', msg(r));
  r = await req('PUT', `${CB()}/logo`, { s: s.ownerA, form: upload(custLogo, 'image/svg+xml', 'logo.svg') });
  check(r.status === 200 && r.data?.logo?.type === 'image/png' && r.data.logo.width === 30 && r.data.logo.height === 10 && r.data.logo.bytes === custLogo.length && r.data.logo.sha256 === createHash('sha256').update(custLogo).digest('hex'),
    'a PNG declared as SVG is accepted as a PNG, with its size and SHA-256', msg(r));
  check(!J(r.body).includes(custLogo.toString('base64').slice(0, 24)), 'the reply carries no logo bytes');
  r = await req('GET', `${CB()}/logo`, { s: s.ownerA });
  check(r.status === 404, 'there is no route that serves the logo', msg(r));
  const bAud = await prisma.activityLog.findMany({ where: { action: 'CUSTOMER_REPORT_BRANDING_CHANGED', customerId: A.id }, orderBy: { createdAt: 'asc' } });
  check(bAud.length === 2 && bAud.every((x) => x.actorId === ownerA.id && x.resource === 'customer_report_branding' && x.resourceId === A.id) && bAud[0].metadata?.op === 'name' && bAud[0].metadata.after === CUST
    && bAud[1].metadata?.op === 'logo' && /^[0-9a-f]{64}$/.test(bAud[1].metadata?.sha256 ?? '') && bAud[1].metadata.bytes === custLogo.length && !J(bAud[1].metadata).includes(custLogo.toString('base64').slice(0, 24)),
    'both changes audited (CUSTOMER_REPORT_BRANDING_CHANGED) on A; the logo by type, size and SHA-256, never its bytes', J(bAud.map((x) => x.metadata)));
  check((await prisma.activityLog.count({ where: { action: 'CUSTOMER_REPORT_BRANDING_CHANGED', actorId: { in: [techA.id, userA.id, ownerB.id] } } })) === 0, 'a refused change writes no audit row');
  r = await req('GET', CB(B.id), { s: s.admin });
  check(r.status === 200 && r.data?.name === null, 'a Platform Admin reads any customer\'s branding', msg(r));

  section('Precedence on the PDF: the customer\'s own, else the MSP\'s, else none');
  const MSP = `Example MSP ${sfx}`;
  r = await req('PUT', '/report-branding/name', { s: s.admin, body: { name: MSP } });
  check(r.status === 200, 'the MSP\'s report name is set', msg(r));
  r = await req('PUT', '/report-branding/logo', { s: s.admin, form: upload(png(24, 12), 'image/png', 'msp.png') });
  check(r.status === 200, 'the MSP\'s name and a 24 × 12 logo are set', msg(r));
  const PDF = '/security/compliance/report/pdf';
  r = await req('GET', PDF, { s: s.ownerA });
  let p = pdfText(r.buf);
  check(r.status === 200 && p.ok && p.all.includes(CUST) && p.all.includes('Prepared for'), 'owner A\'s report prints A\'s own name, "Prepared for"', p.all.slice(0, 300));
  check(p.images.some((i) => /\/Width 30 \/Height 10/.test(i.dict)) && !p.images.some((i) => /\/Width 24 \/Height 12/.test(i.dict)), 'A\'s logo is drawn and the MSP\'s is not', J(p.images.map((i) => i.dict)));
  check(p.text.every((t) => t.includes(`Prepared by ${MSP} · Rem0te`)) && (p.all.match(/Prepared by/g) ?? []).length === p.pages, 'every footer says "Prepared by" the MSP, and only the footer', p.text.map((t) => t.split('\n').slice(-2).join(' | ')).join(' || '));
  const lastA = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-summary', actorId: ownerA.id }, orderBy: { createdAt: 'desc' } });
  check(lastA?.metadata?.branded === true && !J(lastA.metadata).includes(CUST), 'audited as branded, without the name', J(lastA?.metadata));
  r = await req('GET', `${PDF}?siteId=${siteN.id}`, { s: s.ownerA });
  p = pdfText(r.buf);
  check(r.status === 200 && p.all.includes(CUST) && p.all.includes(`Site: ${siteN.name}`), 'a site of A carries A\'s branding', `${r.status}`);
  r = await req('GET', `${PDF}?customerId=${A.id}`, { s: s.admin });
  p = pdfText(r.buf);
  check(r.status === 200 && p.all.includes(CUST) && p.all.includes(`Prepared by ${MSP}`), 'a Platform Admin\'s report on A carries A\'s branding too', `${r.status}`);
  r = await req('GET', PDF, { s: s.ownerB });
  p = pdfText(r.buf);
  check(r.status === 200 && p.all.includes(MSP) && !p.all.includes(CUST) && !p.all.includes('Prepared for') && p.images.some((i) => /\/Width 24 \/Height 12/.test(i.dict)), 'business B (no branding of its own) keeps the MSP\'s name and logo', p.all.slice(0, 200));
  r = await req('GET', `${PDF}?customerId=${B.id}`, { s: s.admin });
  p = pdfText(r.buf);
  check(r.status === 200 && !p.all.includes(CUST), 'another customer never gets A\'s branding');
  r = await req('GET', PDF, { s: s.admin });
  p = pdfText(r.buf);
  check(r.status === 200 && p.all.includes('All customers') && p.all.includes(`${MSP}\nPrepared by`) && !p.all.includes('Prepared for'), 'the all-customers report is the MSP\'s', `${r.status} ${p.all.slice(0, 200)}`);

  section('A scheduled PDF on A carries A\'s branding');
  await makeDue(schP.id);
  d = await waitDelivery(schP.id);
  m = await waitMail((x) => x.to.includes(noc) && /Security & Compliance report/.test(x.subject));
  const sp = m?.attachments?.[0]?.bytes ? pdfText(m.attachments[0].bytes) : { ok: false, all: '', images: [] };
  check(d?.status === 'sent' && sp.ok && sp.all.includes(CUST) && sp.all.includes(`Prepared by ${MSP}`) && sp.images.some((i) => /\/Width 30 \/Height 10/.test(i.dict)), 'the scheduled PDF is A-branded, the MSP in the footer', J(d));

  section('Removing it falls back to the MSP\'s');
  r = await req('DELETE', `${CB()}/logo`, { s: s.techA, business: A.id });
  check(r.status === 403, 'a technician cannot remove the logo', msg(r));
  r = await req('DELETE', `${CB()}/logo`, { s: s.ownerA });
  check(r.status === 200 && r.data?.logo === null && r.data.name === CUST, 'owner A removes the logo; the name stays', msg(r));
  r = await req('GET', PDF, { s: s.ownerA });
  p = pdfText(r.buf);
  check(p.all.includes(CUST) && p.images.length === 0, 'A\'s name alone: no logo, and not the MSP\'s logo either', J(p.images.map((i) => i.dict)));
  r = await req('PUT', `${CB()}/name`, { s: s.ownerA, body: { name: '' } });
  check(r.status === 200 && r.data?.name === null, 'owner A clears the name', msg(r));
  r = await req('GET', PDF, { s: s.ownerA });
  p = pdfText(r.buf);
  check(!p.all.includes(CUST) && p.all.includes(`${MSP}\nPrepared by`) && p.images.some((i) => /\/Width 24 \/Height 12/.test(i.dict)), 'nothing of A\'s set: the MSP\'s branding again', p.all.slice(0, 200));
  check((await prisma.activityLog.count({ where: { action: 'CUSTOMER_REPORT_BRANDING_CHANGED', customerId: A.id } })) === 4, 'four changes, four audit rows');

  section('0124 holds the row: the logo rule, its customer, deleted only with it');
  refused = false;
  try { await prisma.customerReportBranding.update({ where: { customerId: A.id }, data: { logo: Buffer.from('<svg/>'), logoType: 'image/svg+xml', logoSha256: 'a'.repeat(64), logoWidth: 1, logoHeight: 1 } }); } catch { refused = true; }
  check(refused, 'an SVG type is refused by the CHECK');
  refused = false;
  try { await prisma.customerReportBranding.update({ where: { customerId: A.id }, data: { name: 'Two\nlines' } }); } catch { refused = true; }
  check(refused, 'a name with a control character is refused by the CHECK');
  refused = false;
  try { await prisma.customerReportBranding.update({ where: { customerId: A.id }, data: { customerId: B.id } }); } catch { refused = true; }
  check(refused && !(await prisma.customerReportBranding.findUnique({ where: { customerId: B.id } })), 'a row never moves to another customer');
  refused = false;
  try { await prisma.customerReportBranding.delete({ where: { customerId: A.id } }); } catch { refused = true; }
  check(refused && !!(await prisma.customerReportBranding.findUnique({ where: { customerId: A.id } })), 'a row is not deleted while its customer exists');
  const D = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RX Doomed ${sfx}` } });
  await prisma.customerReportBranding.create({ data: { customerId: D.id, name: 'Doomed Ltd' } });
  await prisma.customer.delete({ where: { id: D.id } });
  check(!(await prisma.customerReportBranding.findUnique({ where: { customerId: D.id } })), 'deleting the customer deletes its branding');
}

async function cleanup() {
  await stopApi();
  try { server.close(); } catch { /* closed */ }
  try {
    const ids = created.endpoints;
    await prisma.reportBranding.update({ where: { id: 'global' }, data: { name: null, logo: null, logoType: null, logoSha256: null, logoWidth: null, logoHeight: null } });
    await prisma.reportSchedule.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.emailRecipient.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.smtpSettings.deleteMany({});
    if (created.pauses.length) await prisma.containmentPause.updateMany({ where: { id: { in: created.pauses }, clearedAt: null }, data: { clearedAt: new Date(), clearReason: 'e2e cleanup' } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.site.deleteMany({ where: { id: { in: created.sites } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.containmentPause.deleteMany({ where: { id: { in: created.pauses } } }).catch(() => undefined);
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
