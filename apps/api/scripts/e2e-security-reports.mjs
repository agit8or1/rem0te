#!/usr/bin/env node
/**
 * End-to-end proof of the Security & Compliance report as a PDF (v0.131,
 * sec.reports, §123):
 *   - GET /security/compliance/report/pdf needs security:view: a Business
 *     User with every computer capability but not it, and a technician whose
 *     grant does not carry it, are refused (403) and no audit row is written;
 *   - another business's customer or site is a 404;
 *   - the PDF is a valid file (read back with scripts/lib/pdf-read.mjs) that
 *     shows exactly what the Center shows the caller: their business's
 *     devices and nothing of another's, a technician only the computers a
 *     grant carrying security:view gives them, Not enough evidence in words,
 *     stale and unknown counted apart from pass, "aligned with" and never
 *     "compliant with";
 *   - every PDF is audited as REPORT_EXPORTED (resource security-summary,
 *     format pdf) with ids, counts and a branded flag only: no device or
 *     business name, no score, no evidence;
 *   - report branding is a Platform Admin's: anyone else is refused before
 *     the upload is read; a logo is a PNG or JPEG by its bytes (SVG, HTML
 *     declared as image/png, a file over 256 KB refused, a PNG declared as
 *     SVG accepted); there is no route that serves the logo; changes are
 *     audited without the bytes; a branded PDF prints the MSP name and the
 *     logo;
 *   - a scheduled security report: creating one needs fresh authentication
 *     and security:view; the sweep mails the PDF, as the owner, to a
 *     confirmed recipient of the business, audited as REPORT_EXPORTED with
 *     the schedule's id and REPORT_SCHEDULE_SENT; a `notifications` pause
 *     blocks a period (nothing sent); an owner who lost ownership gets no PDF
 *     sent, the recipients are told, and the schedule switches off;
 *   - 0.151 (sec.reports-unicode): a site renamed to Cyrillic, Greek and
 *     CJK prints through the API (dist, with the fonts nest-cli copies) in
 *     an embedded DejaVu Sans subset; the Cyrillic and Greek read back
 *     through the ToUnicode map, the CJK the font lacks as U+FFFD, nothing
 *     as "?"; named in Latin again, the PDF embeds no font.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-reports.mjs
 *
 * Port 4251 (the API) and 4252 (the SMTP sink); 4253 is reserved for this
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
import { randomBytes } from 'node:crypto';
import { deflateSync } from 'node:zlib';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { hasScheduleAudit } from './lib/fixture-isolation.mjs';
import { readPdf } from './lib/pdf-read.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_REPORTS_API_PORT ?? 4251);
const SINK_PORT = PORT + 1;
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 4000, 4001, 443, 25, 465, 587].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const S = require(path.join(dist, 'security-center', 'scores.js'));
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'secreports-e2e-password-123';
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
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', ENDPOINT_STALE_SWEEP: 'off',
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
function png(w = 24, h = 12) {
  const ih = Buffer.alloc(13); ih.writeUInt32BE(w, 0); ih.writeUInt32BE(h, 4); ih[8] = 8; ih[9] = 6;
  const raw = Buffer.concat(Array.from({ length: h }, (_, y) => Buffer.concat([Buffer.from([0]), Buffer.from(Array.from({ length: w }, (_, x) => [x * 9, y * 20, 160, x < 3 ? 0 : 255]).flat())])));
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk('IHDR', ih), chunk('IDAT', deflateSync(raw)), chunk('IEND', Buffer.alloc(0))]);
}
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
      const t = new Date(Date.now() - (Array.isArray(st) ? st[1] : HOUR));
      return {
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: Array.isArray(st) ? st[0] : st,
        evidence: `fixture-evidence ${c.id}`, basis: { fixture: true }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: t, statusSince: t,
      };
    }),
  });
}

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } })) await prisma.smtpSettings.delete({ where: { id: 'singleton' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, sites, owners, a Business User and technicians');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SR Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SR Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const siteN = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `North ${sfx}` } });
  const siteB = await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `Bravo HQ ${sfx}` } });
  created.sites.push(siteN.id, siteB.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `sr-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SR', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    const m = b ? await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } }) : null;
    return { ...u, membershipId: m?.id };
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerA2 = await mkUser('owner-a2', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userNo = await mkUser('user-no', A, roleUser, { capabilities: ['computers:view', 'computers:connect', 'computers:edit', 'monitoring:alerts', 'backups:view'] });
  const techNo = await mkUser('tech-no', null, null);
  const techSplit = await mkUser('tech-split', null, null);

  const mkEp = async (hostname, { customer = A, site = siteN, platform = 'Windows 11 Pro' } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, siteId: site?.id ?? null, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc1 = await mkEp(`SR-PC1-${sfx}`);
  const pc2 = await mkEp(`SR-PC2-${sfx}`);
  const pc3 = await mkEp(`SR-PC3-${sfx}`, { site: null });
  const pcB = await mkEp(`SR-PCB-${sfx}`, { customer: B, site: siteB });
  await prisma.endpointScoreDaily.createMany({
    data: [
      daily(pc1, { score: 90, coverage: 0.9 }, { score: 100, coverage: 0.85 }),
      daily(pc2, { score: 70, coverage: 0.8 }, { score: 60, coverage: 0.7 }),
      daily(pc3, { score: null, coverage: 0.3 }, { score: null, coverage: 0.4 }),
      daily(pcB, { score: 40, coverage: 0.9 }, { score: 90, coverage: 0.9 }),
    ],
  });
  const [c0, c1, c2, c3] = K.CONTROLS;
  await setFindings(pc1, (c) => (c.id === c0.id ? 'fail' : 'pass'));
  // pc2: one fresh fail, one stale fail (five days), one stale pass, one unknown.
  await setFindings(pc2, (c) => (c.id === c0.id ? 'fail' : c.id === c1.id ? ['fail', 5 * DAY] : c.id === c2.id ? ['pass', 5 * DAY] : c.id === c3.id ? 'unknown' : 'pass'));
  await setFindings(pcB, () => 'fail');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techNo.id, capabilities: ['computers:view', 'monitoring:alerts'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['computers:view'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['security:view'], endpointIds: [pc2.id] } });
  const s = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), ownerA2: await login(ownerA2.email), ownerB: await login(ownerB.email),
    userNo: await login(userNo.email), techNo: await login(techNo.email), techSplit: await login(techSplit.email),
  };
  const PDF = '/security/compliance/report/pdf';

  section('security:view is required');
  let r = await req('GET', PDF, { s: s.userNo });
  check(r.status === 403, 'a Business User with every computer capability but not security:view: 403', msg(r));
  r = await req('GET', PDF, { s: s.techNo, business: A.id });
  check(r.status === 403, 'a technician whose grant does not carry it: 403', msg(r));
  r = await req('GET', PDF);
  check(r.status === 401, 'no session: 401', msg(r));
  check(await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', actorId: { in: [userNo.id, techNo.id] } } }) === 0, 'a refused report writes no audit row');

  section('Another business is a 404');
  r = await req('GET', `${PDF}?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'owner A naming business B: 404', msg(r));
  r = await req('GET', `${PDF}?siteId=${siteB.id}`, { s: s.ownerA });
  check(r.status === 404, 'owner A naming business B\'s site: 404', msg(r));
  r = await req('GET', `${PDF}?customerId=x'--`, { s: s.admin });
  check(r.status === 400, 'a customer id that is not an id: 400', msg(r));

  section('The PDF shows what the Center shows the caller');
  const t0 = new Date(Date.now() - 1000);
  r = await req('GET', PDF, { s: s.ownerA });
  let p = pdfText(r.buf);
  check(r.status === 200 && /^application\/pdf/.test(r.headers.get('content-type') ?? '') && r.headers.get('x-content-type-options') === 'nosniff'
    && /attachment; filename="security-summary-[0-9-]+\.pdf"/.test(r.headers.get('content-disposition') ?? '') && r.headers.get('cache-control') === 'no-store',
    'owner A: a PDF, as an attachment, nosniff, no-store', `${r.status} ${r.headers.get('content-type')} ${r.headers.get('content-disposition')}`);
  check(p.ok && p.pages >= 1, 'a valid PDF (cross-reference, streams, trailer)', J(p.why));
  check(r.headers.get('x-rows') === '3' && p.all.includes(pc1.hostname) && p.all.includes(pc2.hostname) && p.all.includes(pc3.hostname) && !p.all.includes(pcB.hostname) && !p.all.includes(B.name),
    'business A\'s three devices and nothing of business B', `${r.headers.get('x-rows')}`);
  check(p.all.includes(`Customer: ${A.name}`) && p.all.includes('80 (Good)'), 'the customer level, posture 80 (the mean of 90 and 70; pc3 counted apart)', p.all.slice(0, 600));
  check(p.all.includes('Not enough evidence') && /SR-PC3-[0-9a-f]+\nNo site\nWindows 11 Pro\nNot enough evidence\nNot enough evidence\n/.test(p.all), 'pc3 has no number: "Not enough evidence" in words for both scores', (p.all.match(/SR-PC3[\s\S]{0,120}/) ?? [''])[0]);
  check(/Pass\n\d+\n/.test(p.all) && /Stale\n2\n/.test(p.all) && /Unknown\n1\n/.test(p.all) && /\nFail\n2\n/.test(p.all), 'counts: two fresh fails, two stale and one unknown counted apart from pass', (p.all.match(/Findings by status[\s\S]{0,400}/) ?? [''])[0]);
  check(p.all.includes('aligned with') && !/compliant\s+with/i.test(p.all), 'the statement says "aligned with", never "compliant with"');
  check(!p.all.includes('fixture-evidence') && !p.all.includes('Prepared by'), 'no evidence text, and no branding until one is set');
  r = await req('GET', `${PDF}?siteId=${siteN.id}`, { s: s.ownerA });
  p = pdfText(r.buf);
  check(r.status === 200 && r.headers.get('x-rows') === '2' && p.all.includes(`Site: ${siteN.name}`) && !p.all.includes(pc3.hostname), 'a site: its two devices, named as the site', `${r.status} ${r.headers.get('x-rows')}`);
  r = await req('GET', PDF, { s: s.techSplit, business: A.id });
  p = pdfText(r.buf);
  check(r.status === 200 && r.headers.get('x-rows') === '1' && p.all.includes(pc2.hostname) && !p.all.includes(pc1.hostname), 'a technician with security:view only on pc2: pc2 only', `${r.status} ${r.headers.get('x-rows')}`);
  r = await req('GET', PDF, { s: s.admin });
  p = pdfText(r.buf);
  check(r.status === 200 && p.all.includes('All customers') && p.all.includes(A.name) && p.all.includes(B.name) && p.all.includes(pcB.hostname), 'a Platform Admin naming no customer: every business, by customer', `${r.status}`);

  section('Every PDF is audited, with ids and counts only');
  const audits = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-summary', createdAt: { gte: t0 } }, orderBy: { createdAt: 'asc' } });
  check(audits.length === 4, 'four PDFs, four REPORT_EXPORTED rows', String(audits.length));
  const a0 = audits[0];
  check(a0?.resource === 'report' && a0.customerId === A.id && a0.actorId === ownerA.id && a0.metadata?.format === 'pdf' && a0.metadata.rows === 3 && a0.metadata.branded === false
    && a0.metadata.filters?.customerId === null, 'the first: report, format pdf, three devices, not branded, the filters', J(a0?.metadata));
  check(audits[1]?.metadata?.filters?.siteId === siteN.id && audits[2]?.metadata?.viaTechnicianAssignment === true, 'the site filter is an id; the technician\'s is marked as through an assignment', J(audits.map((x) => x.metadata)));
  // 0.156 (§148): a flag and a count for the third-party section, which this suite's feed-off database never prints.
  const allowed = new Set(['report', 'format', 'rows', 'filters', 'branded', 'thirdParty', 'thirdPartyRows', 'viaTechnicianAssignment']);
  const metaText = J(audits.map((x) => x.metadata));
  check(audits.every((x) => Object.keys(x.metadata ?? {}).every((k) => allowed.has(k))) && !metaText.includes('SR-') && !metaText.includes('fixture') && !/"score"|Acme|Bravo/.test(metaText),
    'no device or business name, no score, no evidence in the audit meta', metaText.slice(0, 300));
  check(audits.every((x) => x.metadata?.thirdParty === false && x.metadata?.thirdPartyRows === 0), 'the third-party feed off: no section, thirdParty false and no rows (0.156)', metaText.slice(0, 300));

  section('Report branding: a Platform Admin\'s, a PNG or JPEG by its bytes, never served');
  const logo = png();
  r = await req('GET', '/report-branding', { s: s.ownerA });
  check(r.status === 403, 'a Business Owner cannot read the branding', msg(r));
  r = await req('PUT', '/report-branding/logo', { s: s.ownerA, form: upload(logo, 'image/png', 'logo.png') });
  check(r.status === 403, 'nor upload a logo (refused before the upload is read)', msg(r));
  r = await req('PUT', '/report-branding/name', { s: s.ownerA, body: { name: 'Evil Corp' } });
  check(r.status === 403, 'nor set the name', msg(r));
  r = await req('PUT', '/report-branding/logo', { s: s.admin, form: upload(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>'), 'image/svg+xml', 'logo.svg') });
  check(r.status === 400 && code(r) === 'LOGO_NOT_AN_IMAGE', 'an SVG is refused', msg(r));
  r = await req('PUT', '/report-branding/logo', { s: s.admin, form: upload(Buffer.from('<html><script>alert(1)</script></html>'), 'image/png', 'logo.png') });
  check(r.status === 400 && code(r) === 'LOGO_NOT_AN_IMAGE', 'HTML declared as image/png and named logo.png is refused (the bytes decide)', msg(r));
  r = await req('PUT', '/report-branding/logo', { s: s.admin, form: upload(Buffer.concat([logo, Buffer.alloc(262_144)]), 'image/png', 'big.png') });
  check(r.status === 413 || (r.status === 400 && /TOO_LARGE/.test(code(r) ?? '')), 'a file over 256 KB is refused', msg(r));
  check(!(await prisma.reportBranding.findUnique({ where: { id: 'global' } }))?.logo, 'nothing refused was stored');
  r = await req('PUT', '/report-branding/name', { s: s.admin, body: { name: 'Line one\nLine two' } });
  check(r.status === 400 && code(r) === 'BAD_BRANDING_NAME', 'a name with a line break is refused', msg(r));
  const MSP = `Example MSP ${sfx}`;
  r = await req('PUT', '/report-branding/name', { s: s.admin, body: { name: `  ${MSP}  ` } });
  check(r.status === 200 && r.data?.name === MSP, 'a Platform Admin sets the name (trimmed)', msg(r));
  r = await req('PUT', '/report-branding/logo', { s: s.admin, form: upload(logo, 'image/svg+xml', 'logo.svg') });
  check(r.status === 200 && r.data?.logo?.type === 'image/png' && r.data.logo.width === 24 && r.data.logo.height === 12 && r.data.logo.bytes === logo.length,
    'a PNG declared as SVG is accepted as a PNG (the bytes decide), with its size', msg(r));
  r = await req('GET', '/report-branding/logo', { s: s.admin });
  check(r.status === 404, 'there is no route that serves the logo', msg(r));
  const bAud = await prisma.activityLog.findMany({ where: { action: 'REPORT_BRANDING_CHANGED', actorId: admin.id }, orderBy: { createdAt: 'asc' } });
  check(bAud.length === 2 && bAud[0].metadata?.op === 'name' && bAud[1].metadata?.op === 'logo' && /^[0-9a-f]{64}$/.test(bAud[1].metadata?.sha256 ?? '') && !J(bAud[1].metadata).includes(logo.toString('base64').slice(0, 24)),
    'both changes audited (REPORT_BRANDING_CHANGED); the logo by its type, size and SHA-256, never its bytes', J(bAud.map((x) => x.metadata)));
  r = await req('GET', PDF, { s: s.ownerA });
  p = pdfText(r.buf);
  check(r.status === 200 && p.all.includes(MSP) && p.all.includes('Prepared by') && p.images.some((i) => /\/Width 24 \/Height 12/.test(i.dict)) && p.images.some((i) => /\/SMask/.test(i.dict)),
    'the PDF now prints the MSP name and its logo (with transparency)', J(p.images.map((i) => i.dict)));
  const lastAudit = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-summary', actorId: ownerA.id }, orderBy: { createdAt: 'desc' } });
  check(lastAudit?.metadata?.branded === true, 'and its audit row says it was branded', J(lastAudit?.metadata));
  r = await req('DELETE', '/report-branding/logo', { s: s.ownerA });
  check(r.status === 403, 'a Business Owner cannot remove the logo', msg(r));

  section('0.151: a non-Latin name prints as itself in the embedded font (sec.reports-unicode)');
  const latinSite = siteN.name;
  const uniSite = `Северный Ωμέγα 東京 ${sfx}`;
  await prisma.site.update({ where: { id: siteN.id }, data: { name: uniSite } });
  r = await req('GET', `${PDF}?siteId=${siteN.id}`, { s: s.admin });
  p = pdfText(r.buf);
  check(r.status === 200 && p.ok && p.fonts.length >= 1 && p.fonts.every((f) => /^[A-Z]{6}\+DejaVuSans(-Bold)?$/.test(f.baseFont)),
    'the API (dist, with its copied fonts) embeds a DejaVu Sans subset', `${r.status} ${J(p.why)} ${J(p.fonts.map((f) => f.baseFont))}`);
  check(p.all.includes(`Site: Северный Ωμέγα �� ${sfx}`),
    'Cyrillic and Greek read back through the ToUnicode map; the CJK the font lacks reads back as U+FFFD, one per character', (p.all.match(/Site: [^\n]*/) ?? [''])[0]);
  check(!p.all.includes('Site: ???'), 'nothing is printed as "?"');
  await prisma.site.update({ where: { id: siteN.id }, data: { name: latinSite } });
  r = await req('GET', `${PDF}?siteId=${siteN.id}`, { s: s.admin });
  p = pdfText(r.buf);
  check(r.status === 200 && p.ok && p.fonts.length === 0 && p.all.includes(`Site: ${latinSite}`), 'a Latin name again: Helvetica only, no font embedded', `${r.status} ${J(p.why)} ${J(p.fonts.map((f) => f.baseFont))} ${(p.all.match(/Site: [^\n]*/) ?? [''])[0]}`);

  section('Scheduled delivery: fresh authentication, the owner\'s view, a confirmed recipient');
  const up = { admin: await stepUp(s.admin), ownerA: await stepUp(s.ownerA) };
  r = await req('PUT', '/email/settings', { s: up.admin, body: { enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', username: `relay-${sfx}`, password: `Relay-${randomBytes(6).toString('hex')}`, fromAddress: `reports-${sfx}@example.test`, fromName: 'rem0te reports' } });
  check(r.status === 200, 'the relay is this test\'s loopback sink', msg(r));
  const noc = `noc-${sfx}@acme.example`;
  const recA = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: noc, verifiedAt: new Date(), addedById: ownerA.id } });
  const recB = await prisma.emailRecipient.create({ data: { scopeKey: `b:${B.id}`, customerId: B.id, address: `noc-${sfx}@bravo.example`, verifiedAt: new Date(), addedById: ownerB.id } });
  const body = (o = {}) => ({ report: 'security-summary', frequency: 'weekly', dayOfWeek: 1, time: '08:00', timeZone: 'UTC', attachCsv: true, recipientIds: [recA.id], ...o });
  r = await req('POST', '/reports/schedules', { s: s.ownerA, body: body() });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'creating a schedule needs fresh authentication', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ recipientIds: [recB.id] }) });
  check(r.status === 400 && code(r) === 'RECIPIENT_NOT_CONFIRMED', 'owner A cannot send it to business B\'s address', msg(r));
  r = await req('POST', '/reports/schedules', { s: await stepUp(s.userNo), body: body() });
  check(r.status === 403, 'a Business User cannot schedule it', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body() });
  const sch = r.data;
  check(r.status === 201 && sch?.report === 'security-summary' && sch.attachCsv === true, 'owner A schedules the security report, PDF attached', msg(r));
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ report: 'security-everything' }) });
  check(r.status === 400, 'an unknown report is refused', msg(r));

  const makeDue = (id) => prisma.reportSchedule.update({ where: { id }, data: { createdAt: new Date(Date.now() - 3 * DAY), nextRunAt: new Date(Date.now() - 30_000), dayOfWeek: new Date(Date.now() - 60_000).getUTCDay(), time: new Date(Date.now() - 60_000).toISOString().slice(11, 16) } });
  const waitDelivery = async (id, ms = 25_000) => { const t = Date.now(); while (Date.now() - t < ms) { const d = (await prisma.reportDelivery.findMany({ where: { scheduleId: id } })).find((x) => x.status !== 'sending'); if (d) return d; await sleep(300); } return null; };
  await makeDue(sch.id);
  let d = await waitDelivery(sch.id);
  const m = await waitMail((x) => x.to.includes(noc) && /Security & Compliance report/.test(x.subject));
  check(d?.status === 'sent' && !!m && d.rows === 3, 'the sweep mails it once, to A\'s confirmed address (three devices)', J(d));
  const att = m?.attachments?.[0];
  const ap = att?.bytes ? pdfText(att.bytes) : { ok: false, all: '' };
  check(!!att && /^security-summary-.*\.pdf$/.test(att.filename ?? '') && /application\/pdf/.test(att.type ?? '') && ap.ok, 'with the PDF attached, a valid file', J({ f: att?.filename, t: att?.type, why: ap.why }));
  check(ap.all.includes(pc1.hostname) && !ap.all.includes(pcB.hostname) && !ap.all.includes(B.name) && ap.all.includes(MSP), 'A\'s devices, nothing of B, the MSP branding', '');
  check(/attached as PDF \(3 devices\)/.test(m?.text ?? '') && m.text.includes('/security/compliance') && !m.text.includes(pc1.hostname), 'the mail says a PDF is attached and links to the Center; the body names no device', m?.text?.slice(0, 400));
  const sAud = await prisma.activityLog.findFirst({ where: { action: 'REPORT_EXPORTED', resourceId: 'security-summary', actorId: ownerA.id, metadata: { path: ['scheduleId'], equals: sch.id } } });
  check(sAud?.metadata?.via === 'schedule' && sAud.metadata.recipients === 1 && sAud.metadata.format === 'pdf', 'the PDF is the audited export, naming the schedule', J(sAud?.metadata));
  check(await hasScheduleAudit(prisma, sch.id, d?.periodKey, 'REPORT_SCHEDULE_SENT', 'report', 'security-summary', sleep), 'and the delivery is audited as REPORT_SCHEDULE_SENT');
  await sleep(2500);
  check((await prisma.reportDelivery.count({ where: { scheduleId: sch.id } })) === 1 && sink.messages.filter((x) => x.to.includes(noc)).length === 1, 'once per period: the next sweep sends nothing more');

  section('A notifications pause blocks a period; an owner who lost ownership sends nothing');
  r = await req('POST', '/reports/schedules', { s: up.ownerA, body: body({ dayOfWeek: 2 }) });
  const sch2 = r.data;
  const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['notifications'], reason: 'e2e security report pause', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(pause.id);
  const before = sink.messages.length;
  await makeDue(sch2.id);
  d = await waitDelivery(sch2.id);
  check(d?.status === 'blocked' && d.detail?.reason === 'contained' && sink.messages.length === before, 'blocked by the pause: recorded, nothing sent', J(d));
  await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'e2e' } });

  const up2 = await stepUp(s.ownerA2);
  r = await req('POST', '/reports/schedules', { s: up2, body: body({ dayOfWeek: 3 }) });
  const sch3 = r.data;
  check(r.status === 201, 'a second owner of A schedules it too', msg(r));
  await prisma.membership.update({ where: { id: ownerA2.membershipId }, data: { roleId: roleUser.id, capabilities: ['computers:view'] } });
  const exportsBefore = await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', actorId: ownerA2.id } });
  await makeDue(sch3.id);
  d = await waitDelivery(sch3.id);
  const notice = await waitMail((x) => x.to.includes(noc) && /could not be sent/.test(x.subject));
  const row3 = await prisma.reportSchedule.findUnique({ where: { id: sch3.id } });
  check(d?.status === 'failed' && d.detail?.reason === 'owner_lost_access' && row3?.enabled === false, 'the owner, demoted, fails closed: not sent, switched off', J({ d, enabled: row3?.enabled }));
  check(!!notice && notice.attachments.length === 0 && !notice.text.includes(pc1.hostname), 'the recipient is told it did not come, with no PDF and no device', notice?.text?.slice(0, 300));
  check((await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', actorId: ownerA2.id } })) === exportsBefore, 'and no export was made as them');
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
