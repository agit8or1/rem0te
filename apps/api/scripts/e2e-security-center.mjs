#!/usr/bin/env node
/**
 * End-to-end proof of the Security & Compliance Center (v0.123, §116):
 *   - every route under /security/compliance needs security:view: a Business
 *     User with every computer capability but not it, and a technician
 *     without it, are refused (403) on all of them, exports included;
 *   - another business's customer or site id is a 404; a Platform Admin
 *     naming no customer sees every business;
 *   - the roll-ups are rollups.ts's maths over the stored daily rows: a
 *     device with Not enough evidence, no recent snapshot or a score that
 *     does not apply is counted apart and never moves a mean; a site under
 *     50% coverage shows Not enough evidence; the 90-day trend is the
 *     stored rows per day, with gaps;
 *   - visibility: a Business User sees only the computers they were given;
 *     a technician's computers come only from a grant carrying
 *     security:view;
 *   - the findings list filters by status, severity, category, control and
 *     customer, and a stale finding is stale (read as unknown), never pass
 *     or fail;
 *   - each export (findings and devices, CSV and JSON) is audited as
 *     REPORT_EXPORTED with ids, closed-list filters and counts only, and a
 *     refused export writes no audit row;
 *   - the device routes keep computers:view (no new restriction);
 *   - 0.146 (sec.rollup-tenant-views, §138): a Platform Admin's tenant
 *     narrows the devices, the findings, the customer list, both exports and
 *     the PDF to that tenant; a customer or site outside it is a 404, anyone
 *     else naming a tenant is a 404 on every one of them, and the export and
 *     PDF audit rows carry the tenant id among their filters.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-center.mjs
 *
 * Port 4171 (the API; 4172–4173 are reserved for this suite). SCORE_SWEEP
 * is off so the seeded rows stay as written.
 *
 * INTEGRATION, not Windows: daily rows and findings are written to the
 * database the way SecurityScoresService and SecurityFindingsService write
 * them. Past days' rows are seeded with 0114's today-only trigger disabled
 * for the insert (a scratch database only); its CHECKs still apply.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readPdf } from './lib/pdf-read.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_CENTER_API_PORT ?? 4171);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const R = require(path.join(dist, 'security-center', 'rollups.js'));
const S = require(path.join(dist, 'security-center', 'scores.js'));
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'seccenter-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);
const createHashHex = (raw) => createHash('sha256').update(raw).digest('hex');

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, business } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${BASE}${p}`, { method, headers: h });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, headers: r.headers };
}
async function login(email) {
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { businesses: [], users: [], endpoints: [], sites: [], tenants: [] };

const today = S.utcDay(Date.now());
const bandOf = (s) => (s === null ? null : S.bandOf(s));
/** One daily row's data, as SecurityScoresService writes it (0114's CHECKs apply). */
const daily = (ep, day, p, h) => ({
  endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, day: new Date(day), scoresVersion: S.SCORES_VERSION,
  postureScore: p.score, postureBand: bandOf(p.score), postureCoverage: p.coverage, postureConfidence: p.confidence ?? (p.score === null ? 'low' : 'high'),
  healthScore: h.score, healthBand: bandOf(h.score), healthCoverage: h.coverage, healthConfidence: h.confidence ?? (h.score === null ? 'low' : 'high'),
  computedAt: new Date(day + HOUR),
});
/** Past days, with 0114's today-only trigger disabled for this one transaction (scratch database only). */
async function seedPast(rows) {
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" DISABLE TRIGGER endpoint_score_daily_today_only');
    for (const r of rows) await tx.endpointScoreDaily.create({ data: r });
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" ENABLE TRIGGER endpoint_score_daily_today_only');
  });
}
async function setFindings(ep, statusOf, ageMs = HOUR) {
  const at = new Date(Date.now() - ageMs);
  await prisma.endpointSecurityFinding.createMany({
    data: K.CONTROLS.map((c) => {
      const st = statusOf(c);
      const t = Array.isArray(st) ? new Date(Date.now() - st[1]) : at;
      return {
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: Array.isArray(st) ? st[0] : st,
        evidence: `fixture ${c.id}`, basis: { fixture: true }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: t, statusSince: t,
      };
    }),
  });
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, two sites, an owner each, Business Users and technicians with and without security:view');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SC Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SC Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const siteN = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `North ${sfx}` } });
  const siteS = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `South ${sfx}` } });
  const siteB = await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `Bravo ${sfx}` } });
  created.sites.push(siteN.id, siteS.id, siteB.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `sc-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SC', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userNo = await mkUser('user-no', A, roleUser, { capabilities: ['computers:view', 'computers:connect', 'computers:edit', 'monitoring:alerts', 'backups:view', 'mobile:view'] });
  const userSec = await mkUser('user-sec', A, roleUser, { capabilities: ['computers:view', 'security:view'] });
  const techNo = await mkUser('tech-no', null, null);
  const techOne = await mkUser('tech-one', null, null);
  const techSplit = await mkUser('tech-split', null, null);

  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, { platform = 'Windows 11 Pro', customer = A, site = siteN } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, siteId: site?.id ?? null, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc1 = await mkEp(`SC-PC1-${sfx}`);
  const pc2 = await mkEp(`SC-PC2-${sfx}`);
  const pc3 = await mkEp(`SC-PC3-${sfx}`, { site: siteS });
  const pc4 = await mkEp(`SC-PC4-${sfx}`, { site: siteS });
  const mac = await mkEp(`SC-MAC-${sfx}`, { platform: 'macOS 15', site: siteS });
  const pcB = await mkEp(`SC-PCB-${sfx}`, { customer: B, site: siteB });
  // 0.146: a second tenant with one customer, one site and one computer (scored 60, every finding passing but one).
  const T2 = await prisma.tenant.create({ data: { name: `SC tenant two ${sfx}`, slug: `sc-two-${sfx}` } });
  created.tenants.push(T2.id);
  const C = await prisma.customer.create({ data: { tenantId: T2.id, name: `SC Second tenant ${sfx}` } });
  created.businesses.push(C.id);
  const siteC = await prisma.site.create({ data: { tenantId: T2.id, customerId: C.id, name: `Charlie ${sfx}` } });
  created.sites.push(siteC.id);
  const pcC = await prisma.endpoint.create({ data: { tenantId: T2.id, customerId: C.id, siteId: siteC.id, name: `SC-PCC-${sfx}`, hostname: `SC-PCC-${sfx}`, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
  created.endpoints.push(pcC.id);
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc1.id, userId: userSec.id } });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc1.id, userId: userNo.id } });

  // Today: pc1 90/100, pc2 70/60, pc3 Not enough evidence for both, pc4 no row, the Mac health only, pcB 40/90.
  await prisma.endpointScoreDaily.createMany({
    data: [
      daily(pc1, today, { score: 90, coverage: 0.9 }, { score: 100, coverage: 0.85 }),
      daily(pc2, today, { score: 70, coverage: 0.8, confidence: 'medium' }, { score: 60, coverage: 0.7, confidence: 'medium' }),
      daily(pc3, today, { score: null, coverage: 0.3 }, { score: null, coverage: 0.4 }),
      daily(mac, today, { score: null, coverage: null }, { score: 80, coverage: 0.85 }),
      daily(pcB, today, { score: 40, coverage: 0.9 }, { score: 90, coverage: 0.9 }),
      daily(pcC, today, { score: 60, coverage: 0.9 }, { score: 70, coverage: 0.9 }),
    ],
  });
  // History: yesterday pc1 80 and pc2 60; two days ago nothing; five days ago only pc3, with no number; ten days ago pc1 at 51% coverage.
  await seedPast([
    daily(pc1, today - DAY, { score: 80, coverage: 0.9 }, { score: 90, coverage: 0.9 }),
    daily(pc2, today - DAY, { score: 60, coverage: 0.8 }, { score: 70, coverage: 0.8 }),
    daily(pc3, today - 5 * DAY, { score: null, coverage: 0.2 }, { score: null, coverage: 0.2 }),
    daily(pc1, today - 10 * DAY, { score: 55, coverage: 0.51 }, { score: 77, coverage: 0.6 }),
    daily(pc4, today - 3 * DAY, { score: 20, coverage: 0.9 }, { score: 20, coverage: 0.9 }),
  ]);
  // Findings: pc1 all pass but one fail; pc2 two fails, one of them stale (five days old), and a stale pass; pcB fails everywhere.
  const [c0, c1, c2, c3] = K.CONTROLS;
  await setFindings(pc1, (c) => (c.id === c0.id ? 'fail' : 'pass'));
  await setFindings(pc2, (c) => (c.id === c0.id ? 'fail' : c.id === c1.id ? ['fail', 5 * DAY] : c.id === c2.id ? ['pass', 5 * DAY] : c.id === c3.id ? 'unknown' : 'pass'));
  await setFindings(pcB, () => 'fail');
  await setFindings(pcC, (c) => (c.id === c1.id ? 'fail' : 'pass'));

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techNo.id, capabilities: ['computers:view', 'monitoring:alerts'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techOne.id, capabilities: ['computers:view', 'security:view'], endpointIds: [pc1.id] } });
  // Two grants: computers:view on every computer, security:view only on pc2. Only pc2 is in the Center.
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['computers:view'] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['security:view'], endpointIds: [pc2.id] } });
  const s = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email),
    userNo: await login(userNo.email), userSec: await login(userSec.email),
    techNo: await login(techNo.email), techOne: await login(techOne.email), techSplit: await login(techSplit.email),
  };

  const ROUTES = ['/security/compliance/summary', '/security/compliance/customers', '/security/compliance/devices', '/security/compliance/findings',
    '/security/compliance/findings/export?format=csv', '/security/compliance/devices/export?format=json'];

  section('security:view is required on every route');
  for (const [who, sess, business] of [['a Business User with every computer capability but not security:view', s.userNo], ['a technician whose grant does not carry it', s.techNo, A.id]]) {
    const rs = [];
    for (const p of ROUTES) rs.push(await req('GET', p, { s: sess, business }));
    check(rs.every((x) => x.status === 403), `${who}: 403 on all six routes`, rs.map(msg).join(' | '));
  }
  check(await prisma.activityLog.count({ where: { action: 'REPORT_EXPORTED', actorId: { in: [userNo.id, techNo.id] } } }) === 0, 'a refused export writes no audit row');
  let r = await req('GET', '/security/compliance/summary');
  check(r.status === 401, 'no session: 401', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.userNo });
  check(r.status === 200 && r.data?.supported === true, 'the device routes keep computers:view: the same user still reads the device\'s score', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-findings`, { s: s.userNo });
  check(r.status === 200, 'and its findings', msg(r));

  section('Another business is a 404');
  r = await req('GET', `/security/compliance/summary?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'owner A naming business B: 404', msg(r));
  r = await req('GET', `/security/compliance/summary?siteId=${siteB.id}`, { s: s.ownerA });
  check(r.status === 404, 'owner A naming business B\'s site: 404', msg(r));
  r = await req('GET', `/security/compliance/findings?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'the findings list naming business B: 404', msg(r));
  r = await req('GET', `/security/compliance/findings/export?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'an export naming business B: 404', msg(r));
  r = await req('GET', `/security/compliance/summary?customerId=${A.id}`, { s: s.techOne, business: A.id });
  check(r.status === 200, 'a technician naming their own business: 200', msg(r));
  r = await req('GET', `/security/compliance/summary?customerId=${B.id}`, { s: s.techOne, business: A.id });
  check(r.status === 404, 'the same technician naming business B: 404', msg(r));
  r = await req('GET', '/security/compliance/summary?customerId=does-not-exist', { s: s.admin });
  check(r.status === 404, 'a Platform Admin naming no such customer: 404', msg(r));
  r = await req('GET', "/security/compliance/summary?customerId=x'--", { s: s.admin });
  check(r.status === 400, 'a customer id that is not an id: 400', msg(r));

  section('Roll-ups: the customer level, as rollups.ts computes them from the stored rows');
  r = await req('GET', '/security/compliance/summary', { s: s.ownerA });
  let d = r.data;
  check(r.status === 200 && d.level === 'customer' && d.customer?.id === A.id && d.devices === 5, 'owner A: the customer level, five devices', msg(r));
  const P = d.posture, H = d.health;
  check(P.score === 80 && P.band === 'good' && P.scored === 2 && P.notEnoughEvidence === 1 && P.noSnapshot === 1 && P.notApplicable === 1 && P.devices === 4,
    'posture: the mean of pc1 (90) and pc2 (70) is 80; pc3 (Not enough evidence), pc4 (no snapshot) and the Mac (does not apply) counted apart', J(P));
  check(P.coverage === 0.5, 'posture coverage: (0.9 + 0.8 + 0.3 + 0 for pc4) ÷ 4 = 50%, the Mac left out', String(P.coverage));
  check(H.score === 80 && H.scored === 3 && H.notEnoughEvidence === 1 && H.noSnapshot === 1 && H.coverage === 0.56,
    'health: the mean of 100, 60 and 80 is 80, coverage 56%; the two without a number never pulled it to 48', J(H));
  check(P.bands.excellent === 1 && P.bands.needs_attention === 1 && P.confidenceCounts.high === 1 && P.confidenceCounts.medium === 1 && /measured/.test(P.confidenceReason),
    'band and confidence counts, and confidence in words', J({ b: P.bands, c: P.confidenceCounts, r: P.confidenceReason }));
  check(typeof P.oldestAt === 'string' && Date.parse(P.oldestAt) === today + HOUR, 'the oldest snapshot that counted', P.oldestAt);
  const want = R.rollup([
    { applicable: true, latest: { day: today, score: 90, coverage: 0.9, confidence: 'high', computedAt: today + HOUR } },
    { applicable: true, latest: { day: today, score: 70, coverage: 0.8, confidence: 'medium', computedAt: today + HOUR } },
    { applicable: true, latest: { day: today, score: null, coverage: 0.3, confidence: 'low', computedAt: today + HOUR } },
    { applicable: true, latest: null },
    { applicable: false, latest: { day: today, score: null, coverage: null, confidence: 'low', computedAt: today + HOUR } },
  ], today);
  check(J({ ...want, oldestAt: new Date(want.oldestAt).toISOString() }) === J(P), 'exactly the pure module\'s answer over the same rows', J(want));
  check(d.children.length === 2 && d.children.every((c) => c.kind === 'site'), 'its children are the two sites', J(d.children.map((c) => c.ref)));
  const south = d.children.find((c) => c.ref?.id === siteS.id), north = d.children.find((c) => c.ref?.id === siteN.id);
  check(north.posture.score === 80 && north.posture.coverage === 0.85 && north.devices === 2, 'site North: 80 at 85% coverage', J(north.posture));
  check(south.posture.score === null && south.posture.label === S.NOT_ENOUGH_EVIDENCE && south.posture.coverage === 0.15 && south.health.score === null,
    'site South: under 50% coverage, so Not enough evidence for both — no number, not a low one', J({ p: south.posture, h: south.health }));
  check(typeof d.statement === 'string' && /aligned with/.test(d.statement) && !/compliant with/i.test(d.statement), 'the statement says "aligned with", never "compliant with"', d.statement);

  section('The 90-day trend: stored rows per day, gaps as gaps');
  const tp = d.trend.posture, th = d.trend.health;
  const at = (k) => tp[tp.length - 1 - k];
  check(tp.length === 90 && at(0).day === new Date(today).toISOString().slice(0, 10), 'ninety daily points ending today', `${tp.length} ${at(0)?.day}`);
  check(at(0).score === 80 && at(0).scored === 2 && at(0).rows === 4, 'today: 80 over two numbers (four rows)', J(at(0)));
  check(at(1).score === 70, 'yesterday: (80 + 60) ÷ 2 = 70', J(at(1)));
  check(at(2).score === null && at(2).gap === 'no_rows', 'two days ago: no rows, a gap', J(at(2)));
  check(at(3).score === 20, 'three days ago: pc4\'s row, stored then, still counts that day (history is never recomputed)', J(at(3)));
  check(at(5).score === null && at(5).gap === 'no_score', 'five days ago: a row without a number, a gap', J(at(5)));
  check(at(10).score === 55 && th[th.length - 11].score === 77, 'ten days ago: 51% coverage is enough for a point', J(at(10)));

  section('The site level, the organisation level and the customer list');
  r = await req('GET', `/security/compliance/summary?siteId=${siteS.id}`, { s: s.ownerA });
  check(r.status === 200 && r.data.level === 'site' && r.data.site.id === siteS.id && r.data.devices === 3 && r.data.posture.score === null && r.data.children.length === 0,
    'site South on its own: three devices, Not enough evidence', msg(r));
  r = await req('GET', '/security/compliance/summary', { s: s.admin });
  const mine = (r.data?.children ?? []).filter((c) => [A.id, B.id].includes(c.ref?.id));
  check(r.status === 200 && r.data.level === 'organisation' && mine.length === 2, 'a Platform Admin naming no customer: the organisation level, with both businesses as children', msg(r));
  check(mine.find((c) => c.ref.id === B.id)?.posture.score === 40, 'business B\'s row: 40', J(mine));
  r = await req('GET', `/security/compliance/summary?customerId=${B.id}`, { s: s.admin });
  check(r.status === 200 && r.data.level === 'customer' && r.data.posture.score === 40 && r.data.devices === 1, 'a Platform Admin naming business B: its level', msg(r));
  r = await req('GET', '/security/compliance/customers', { s: s.ownerA });
  check(r.status === 200 && r.data.customers.length === 1 && r.data.customers[0].ref.id === A.id && r.data.customers[0].posture.score === 80, 'owner A\'s customer list: only A', msg(r));
  r = await req('GET', '/security/compliance/summary', { s: s.ownerB });
  check(r.status === 200 && r.data.customer.id === B.id && r.data.devices === 1, 'owner B sees only B', msg(r));

  section('Visibility: a Business User\'s computers; a technician\'s from a grant carrying security:view');
  r = await req('GET', '/security/compliance/summary', { s: s.userSec });
  check(r.status === 200 && r.data.devices === 1 && r.data.posture.score === 90, 'a Business User with security:view and one computer given: that computer only', msg(r));
  r = await req('GET', '/security/compliance/summary', { s: s.techOne, business: A.id });
  check(r.status === 200 && r.data.devices === 1 && r.data.posture.score === 90, 'a technician with security:view on pc1: pc1 only', msg(r));
  r = await req('GET', '/security/compliance/summary', { s: s.techSplit, business: A.id });
  check(r.status === 200 && r.data.devices === 1 && r.data.posture.score === 70, 'a technician seeing every computer but holding security:view only for pc2: pc2 only', msg(r));
  r = await req('GET', '/security/compliance/findings', { s: s.techSplit, business: A.id });
  check(r.status === 200 && r.data.findings.every((f) => f.device.id === pc2.id) && r.data.total === K.CONTROLS.length, 'and only pc2\'s findings', msg(r));

  section('Devices list');
  r = await req('GET', '/security/compliance/devices?pageSize=2', { s: s.ownerA });
  check(r.status === 200 && r.data.total === 5 && r.data.devices.length === 2 && r.data.page === 1, 'paged: five devices, two a page', msg(r));
  r = await req('GET', '/security/compliance/devices?pageSize=100', { s: s.ownerA });
  const byId = Object.fromEntries((r.data?.devices ?? []).map((x) => [x.device.id, x]));
  check(byId[pc3.id]?.posture.state === 'not_enough_evidence' && byId[pc3.id].posture.score === null && byId[pc3.id].posture.stateLabel === S.NOT_ENOUGH_EVIDENCE,
    'pc3: Not enough evidence, no number', J(byId[pc3.id]));
  check(byId[pc4.id]?.posture.state === 'no_snapshot' && byId[pc4.id].posture.score === null, 'pc4: no recent snapshot (its three-day-old 20 is not today\'s)', J(byId[pc4.id]));
  check(byId[mac.id]?.posture.state === 'not_applicable' && byId[mac.id].health.score === 80, 'the Mac: posture does not apply, health 80', J(byId[mac.id]));
  check(byId[pc1.id]?.posture.score === 90 && byId[pc1.id].site?.id === siteN.id && !byId[pcB.id], 'pc1: 90 in North; business B\'s computer absent', J(byId[pc1.id]));
  r = await req('GET', `/security/compliance/devices?siteId=${siteN.id}`, { s: s.ownerA });
  check(r.status === 200 && r.data.total === 2, 'filtered to a site', msg(r));
  r = await req('GET', '/security/compliance/devices?pageSize=101', { s: s.ownerA });
  check(r.status === 400, 'a page size over 100: 400', msg(r));

  section('Findings list: filters, and stale is never pass or fail');
  r = await req('GET', '/security/compliance/findings?pageSize=100', { s: s.ownerA });
  const n = K.CONTROLS.length;
  check(r.status === 200 && r.data.total === 2 * n && r.data.findings.every((f) => [pc1.id, pc2.id].includes(f.device.id)), `owner A: ${2 * n} findings, pc1's and pc2's only`, msg(r));
  check(r.data.counts.fail === 2 && r.data.counts.stale === 2 && r.data.counts.unknown === 1, 'counts: two fresh fails, two stale, one unknown', J(r.data.counts));
  check(r.data.counts.pass === 2 * n - 5, 'and the rest pass', J(r.data.counts));
  r = await req('GET', '/security/compliance/findings?status=fail', { s: s.ownerA });
  check(r.status === 200 && r.data.total === 2 && r.data.findings.every((f) => f.controlId === c0.id && f.status === 'fail' && !f.stale), 'status=fail: the two fresh failures; the stale failure is not among them', msg(r));
  r = await req('GET', '/security/compliance/findings?status=stale', { s: s.ownerA });
  const stale = r.data?.findings ?? [];
  check(r.status === 200 && stale.length === 2 && stale.every((f) => f.stale && f.status === 'unknown' && f.device.id === pc2.id), 'status=stale: both stale findings, read as unknown', J(stale.map((f) => [f.controlId, f.status, f.stored])));
  check(stale.some((f) => f.stored === 'pass') && stale.some((f) => f.stored === 'fail'), 'what they said is kept as "stored", never shown as the status', J(stale.map((f) => f.stored)));
  r = await req('GET', '/security/compliance/findings?status=pass&pageSize=100', { s: s.ownerA });
  check(r.status === 200 && r.data.findings.every((f) => f.status === 'pass' && !f.stale) && !r.data.findings.some((f) => f.device.id === pc2.id && f.controlId === c2.id), 'status=pass excludes the stale pass', `${r.data?.total}`);
  r = await req('GET', `/security/compliance/findings?controlId=${encodeURIComponent(c0.id)}`, { s: s.ownerA });
  check(r.status === 200 && r.data.total === 2, 'by control', msg(r));
  r = await req('GET', `/security/compliance/findings?severity=${c0.severity}&category=${c0.category}`, { s: s.ownerA });
  check(r.status === 200 && r.data.findings.every((f) => f.severity === c0.severity && f.category === c0.category) && r.data.total > 0, 'by severity and category', msg(r));
  r = await req('GET', `/security/compliance/findings?customerId=${B.id}&status=fail`, { s: s.admin });
  check(r.status === 200 && r.data.total === n && r.data.findings.every((f) => f.customer.id === B.id), 'a Platform Admin filtering by customer', msg(r));
  r = await req('GET', '/security/compliance/findings?status=passing', { s: s.ownerA });
  check(r.status === 400, 'an unknown status: 400', msg(r));

  section('Exports: CSV and JSON, audited with ids and counts only');
  const t0 = new Date(Date.now() - 1000);
  r = await req('GET', `/security/compliance/findings/export?format=csv&status=fail&siteId=${siteN.id}`, { s: s.ownerA });
  const csv = r.text ?? '';
  check(r.status === 200 && /text\/csv/.test(r.headers.get('content-type')) && r.headers.get('x-rows') === '2' && csv.split('\r\n').filter(Boolean).length === 3, 'findings CSV: a header and two rows', `${r.status} ${csv.slice(0, 300)}`);
  check(/attachment; filename="security-findings-/.test(r.headers.get('content-disposition') ?? ''), 'served as an attachment');
  r = await req('GET', '/security/compliance/findings/export?format=json', { s: s.ownerA });
  check(r.status === 200 && r.body?.report === 'security-findings' && r.body.rows.length === 2 * n && /aligned with/.test(r.body.statement) && r.body.rows.some((x) => x.stale && x.status === 'unknown'),
    'findings JSON: every row, the statement, stale rows as unknown', msg(r));
  r = await req('GET', '/security/compliance/devices/export?format=csv', { s: s.ownerA });
  check(r.status === 200 && r.headers.get('x-rows') === '5' && r.text.includes(S.NOT_ENOUGH_EVIDENCE), 'devices CSV: five rows, Not enough evidence in words', `${r.status} ${r.text?.slice(0, 300)}`);
  r = await req('GET', '/security/compliance/devices/export?format=json', { s: s.techOne, business: A.id });
  check(r.status === 200 && r.body.rows.length === 1 && r.body.rows[0].device.id === pc1.id, 'devices JSON for a technician: their one computer', msg(r));
  r = await req('GET', '/security/compliance/devices/export?format=pdf', { s: s.ownerA });
  check(r.status === 400, 'PDF is not offered (400)', msg(r));
  const audits = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', actorId: { in: [ownerA.id, techOne.id] }, createdAt: { gte: t0 } }, orderBy: { createdAt: 'asc' } });
  check(audits.length === 4, 'four exports, four REPORT_EXPORTED rows (the refused PDF none)', String(audits.length));
  const a0 = audits[0];
  check(a0?.resource === 'report' && a0.resourceId === 'security-findings' && a0.customerId === A.id && a0.metadata?.rows === 2 && a0.metadata.format === 'csv'
    && a0.metadata.filters?.status === 'fail' && a0.metadata.filters.siteId === siteN.id, 'the first: the report, format, filters (ids and closed values) and the row count', J(a0?.metadata));
  const allowed = new Set(['report', 'format', 'rows', 'filters', 'viaTechnicianAssignment']);
  const metaText = J(audits.map((x) => x.metadata));
  check(audits.every((x) => Object.keys(x.metadata ?? {}).every((k) => allowed.has(k))) && !metaText.includes('SC-PC') && !metaText.includes('fixture') && !/"score"/.test(metaText),
    'audit meta carries no device name, evidence or score', metaText.slice(0, 400));
  check(audits[3]?.metadata?.viaTechnicianAssignment === true && audits[3].resourceId === 'security-devices', 'the technician\'s export is marked as through an assignment', J(audits[3]?.metadata));
  check(audits.every((x) => x.metadata?.filters?.tenantId === null), 'an export naming no tenant records tenantId null among its filters', J(audits.map((x) => x.metadata?.filters)));

  section('sec.rollup-tenant-views (0.146): devices, findings, exports and the PDF at a tenant\'s level');
  const tq = `tenantId=${T2.id}`;
  r = await req('GET', `/security/compliance/devices?${tq}&pageSize=100`, { s: s.admin });
  check(r.status === 200 && r.data.level === 'tenant' && r.data.tenant?.id === T2.id && r.data.total === 1 && r.data.devices[0].device.id === pcC.id && r.data.devices[0].posture.score === 60,
    'the devices at the second tenant: its one computer, scored 60, nothing of the first tenant', msg(r));
  r = await req('GET', `/security/compliance/devices?tenantId=${tenant.id}&pageSize=100`, { s: s.admin });
  const firstIds = (r.data?.devices ?? []).map((x) => x.device.id);
  check(r.status === 200 && r.data.level === 'tenant' && [pc1.id, pc2.id, pcB.id].every((x) => firstIds.includes(x)) && !firstIds.includes(pcC.id), 'the first tenant\'s devices: A\'s and B\'s, never the second tenant\'s', msg(r));
  r = await req('GET', `/security/compliance/findings?${tq}&pageSize=100`, { s: s.admin });
  check(r.status === 200 && r.data.level === 'tenant' && r.data.tenant?.id === T2.id && r.data.total === n && r.data.findings.every((f) => f.device.id === pcC.id) && r.data.counts.fail === 1,
    'the findings at the second tenant: its computer\'s only, one failing', msg(r));
  r = await req('GET', `/security/compliance/findings?${tq}&status=fail`, { s: s.admin });
  check(r.status === 200 && r.data.total === 1 && r.data.findings[0].controlId === c1.id, 'and the status filter still applies inside it', msg(r));
  r = await req('GET', `/security/compliance/customers?${tq}`, { s: s.admin });
  check(r.status === 200 && r.data.customers.length === 1 && r.data.customers[0].ref.id === C.id, 'the customer picker inside the tenant: its own customer only', msg(r));
  r = await req('GET', `/security/compliance/devices?${tq}&customerId=${A.id}`, { s: s.admin });
  check(r.status === 404, 'a customer outside the named tenant: 404 on the devices', msg(r));
  r = await req('GET', `/security/compliance/findings?${tq}&siteId=${siteN.id}`, { s: s.admin });
  check(r.status === 404, 'a site outside the named tenant: 404 on the findings', msg(r));
  r = await req('GET', `/security/compliance/findings/export?format=csv&${tq}&customerId=${A.id}`, { s: s.admin });
  check(r.status === 404, 'and on an export', msg(r));
  r = await req('GET', `/security/compliance/devices?${tq}&customerId=${C.id}`, { s: s.admin });
  check(r.status === 200 && r.data.level === 'customer' && r.data.total === 1, 'its own customer inside it: the customer level', msg(r));
  r = await req('GET', '/security/compliance/devices?tenantId=nosuchtenant123', { s: s.admin });
  check(r.status === 404, 'an unknown tenant: 404', msg(r));
  r = await req('GET', '/security/compliance/devices?tenantId=x%27--', { s: s.admin });
  check(r.status === 400, 'a tenant id that is not an id: 400', msg(r));
  const rs2 = [];
  for (const p of ['/security/compliance/devices', '/security/compliance/findings', '/security/compliance/customers', '/security/compliance/findings/export?format=csv', '/security/compliance/devices/export?format=json', '/security/compliance/report/pdf']) {
    rs2.push(await req('GET', `${p}${p.includes('?') ? '&' : '?'}tenantId=${tenant.id}`, { s: s.ownerA }));
  }
  check(rs2.every((x) => x.status === 404), 'an owner naming a tenant, even their own: 404 on the devices, findings, customers, both exports and the PDF', rs2.map(msg).join(' | '));
  rs2.length = 0;
  for (const p of ['/security/compliance/devices', '/security/compliance/findings/export?format=csv']) rs2.push(await req('GET', `${p}${p.includes('?') ? '&' : '?'}tenantId=${tenant.id}`, { s: s.techOne, business: A.id }));
  check(rs2.every((x) => x.status === 404), 'and a technician too', rs2.map(msg).join(' | '));

  const t1 = new Date(Date.now() - 1000);
  r = await req('GET', `/security/compliance/findings/export?format=json&${tq}`, { s: s.admin });
  check(r.status === 200 && r.body?.scope?.level === 'tenant' && r.body.scope.tenant?.id === T2.id && r.body.rows.length === n && r.body.rows.every((x) => x.device.id === pcC.id),
    'the findings export at the tenant: its rows only, the tenant in its scope', msg(r));
  r = await req('GET', `/security/compliance/devices/export?format=csv&${tq}`, { s: s.admin });
  check(r.status === 200 && r.headers.get('x-rows') === '1' && r.text.includes(`SC-PCC-${sfx}`) && !r.text.includes(`SC-PC1-${sfx}`), 'the devices CSV at the tenant: one row, its computer', `${r.status} ${r.text?.slice(0, 200)}`);
  const pdf = await fetch(`${BASE}/security/compliance/report/pdf?${tq}`, { headers: { cookie: s.admin.cookie, 'x-forwarded-for': ip() } });
  const pdfBytes = Buffer.from(await pdf.arrayBuffer());
  const rp = readPdf(pdfBytes);
  const ptext = rp.text?.join('\n') ?? '';
  check(pdf.status === 200 && pdf.headers.get('content-type') === 'application/pdf' && pdf.headers.get('x-rows') === '1' && rp.ok && ptext.includes(`Tenant: SC tenant two ${sfx}`) && ptext.includes(`SC-PCC-${sfx}`) && !ptext.includes(`SC-PC1-${sfx}`),
    'the PDF at the tenant: one device, "Tenant: …" on it, nothing of the first tenant', `${pdf.status} ${ptext.slice(0, 300)}`);
  const ta = await prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', actorId: admin.id, createdAt: { gte: t1 } }, orderBy: { createdAt: 'asc' } });
  check(ta.length === 3 && ta.every((x) => x.metadata?.filters?.tenantId === T2.id && x.customerId === null) && ta.map((x) => x.resourceId).join() === 'security-findings,security-devices,security-summary',
    'three exports, three REPORT_EXPORTED rows, each with the tenant id among its filters', J(ta.map((x) => [x.resourceId, x.metadata?.filters])));
  const tmeta = J(ta.map((x) => x.metadata));
  check(!tmeta.includes('SC tenant two') && !tmeta.includes('SC-PCC'), 'and no tenant or device name in the audit meta', tmeta.slice(0, 300));

  await installationHealth({ tenant, A, B, C, siteN, admin, ownerA, ownerB, userNo, userSec, techOne, s });
}

// ── 0.319 (§331, sec.installation-health): installation health ─────────────
const IH = '/security/compliance/installation-health';
async function call(method, p, { s, business, body, bearer } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.stepUp ? `${s.cookie}; step_up=${s.stepUp}` : s.cookie;
  if (business) h['x-rem0te-business'] = business;
  if (bearer) h.authorization = `Bearer ${bearer}`;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body === undefined ? undefined : J(body) });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, headers: r.headers };
}
const byCheck = (v) => Object.fromEntries((v?.checks ?? []).map((c) => [c.id, c]));

async function installationHealth({ tenant, A, B, C, siteN, admin, ownerA, ownerB, userNo, userSec, techOne, s }) {
  section('Installation health (0.319, §331): every identity, two businesses, temporary, expired and revoked grants, an API key');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mk = async (tag) => {
    const u = await prisma.user.create({ data: { email: `sc-ih-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'IH', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    return u;
  };
  const techTemp = await mk('tech-temp');
  const techExpired = await mk('tech-expired');
  const techRevoked = await mk('tech-revoked');
  const HOUR_AHEAD = new Date(Date.now() + 4 * HOUR);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techTemp.id, capabilities: ['computers:view', 'security:view', 'security:configure'], expiresAt: HOUR_AHEAD, reason: 'IH temporary grant' } });
  const expiring = await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techExpired.id, capabilities: ['computers:view', 'security:view'], expiresAt: HOUR_AHEAD } });
  const revoking = await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techRevoked.id, capabilities: ['computers:view', 'security:view'] } });
  // ownerB is also a technician in A, with security:view and security:configure on every device: an owner elsewhere is not an owner here.
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: ownerB.id, capabilities: ['computers:view', 'security:view', 'security:configure'] } });
  const t = { temp: await login(techTemp.email), expired: await login(techExpired.email), revoked: await login(techRevoked.email) };
  // Business B: one API key that never expires (fails B's hygiene). Business A: one key with an expiry, used through the public API shape below.
  const rawA = `rk_${randomBytes(24).toString('hex')}`;
  const keyA = await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: A.id, createdById: ownerA.id, name: `IH key A ${sfx}`, keyHash: createHashHex(rawA), keyPrefix: rawA.slice(0, 12), scopes: ['security:read', 'devices:read'], expiresAt: new Date(Date.now() + 30 * DAY) } });
  const keyB = await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: B.id, createdById: ownerB.id, name: `IH key B ${sfx}`, keyHash: createHashHex(`rk_${randomBytes(24).toString('hex')}`), keyPrefix: 'rk_00000000', scopes: ['devices:read'] } });
  created.apiKeys = [keyA.id, keyB.id];
  // Confirm it is you, before ownerA has an authenticator (the scratch stack sets every confirmation to ask).
  const fresh = async (sess) => {
    const r = await fetch(`${BASE}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), cookie: sess.cookie }, body: J({ password: PW }) });
    const m = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
    if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${await r.text()}`);
    return { ...sess, stepUp: m[1] };
  };
  const up = { ownerA: await fresh(s.ownerA), admin: await fresh(s.admin) };
  // ownerA gets an authenticator now (after signing in): A's accounts are ownerA, userNo, userSec, so 1 of 3 have MFA.
  await prisma.userMfaMethod.create({ data: { userId: ownerA.id, type: 'TOTP', isActive: true, totpSecret: 'fixture-not-a-secret' } });
  const auditFrom = new Date(Date.now() - 1000);
  const outbound0 = { webhook: await prisma.securityWebhookDelivery.count(), integration: await prisma.integrationEvent.count() };

  section('Installation health: who may read it');
  let r = await call('GET', IH, { s: s.admin });
  const inst = r.data;
  check(r.status === 200 && inst?.scope?.kind === 'installation' && inst.scope.customer === null && Array.isArray(inst.host?.checks) && inst.checks.length === 13,
    'a Platform Admin with no customer reads the whole installation: 13 checks and the host details', msg(r));
  const ib = byCheck(inst);
  check(ib['keys.rotation_record']?.status === 'unknown' && ib['backup.database']?.status === 'unknown' && ib['keys.session_recording']?.status === 'not_applicable',
    'unmeasured is unknown (secret change dates, the database backup), inapplicable is not applicable (recording not configured): never merged', J([ib['keys.rotation_record']?.status, ib['backup.database']?.status, ib['keys.session_recording']?.status]));
  check(ib['config.unsafe_switches']?.status === 'fail' && /NODE_ENV=test/.test(ib['config.unsafe_switches'].observed) && /STALE_SWEEP=off/.test(ib['config.unsafe_switches'].observed),
    'this test stack\'s NODE_ENV=test and off switches fail the unsafe-switch check, by name', ib['config.unsafe_switches']?.observed);
  check(ib['keys.encryption_at_rest']?.status === 'pass' && !inst.checks.some((c) => c.observed.includes(env.ENCRYPTION_KEY) || c.observed.includes(env.JWT_SECRET)),
    'the secrets check passes and no secret value appears anywhere', ib['keys.encryption_at_rest']?.observed);
  check(['why', 'steps', 'verification', 'rollback', 'recheck', 'observed', 'checkedAt', 'severity'].every((k) => inst.checks.every((c) => typeof c[k] === 'string' && c[k].length > 0)),
    'every check carries severity, observed state, time, reason, steps, verification, rollback and recheck');
  check(/not a certification/.test(inst.statement) && inst.limitations.length >= 5 && typeof inst.appVersion === 'string' && inst.schemaVersion === 1, 'the statement, limitations, version and schema version are on it', J([inst.statement, inst.appVersion]));
  check(!/@test\.invalid/.test(r.text), 'no fixture e-mail address appears unmasked in the installation view', (r.text.match(/[\w.-]+@test\.invalid/) ?? [''])[0]);

  r = await call('GET', `${IH}?customerId=${A.id}`, { s: s.admin });
  check(r.status === 200 && r.data.scope.kind === 'business' && r.data.scope.customer.id === A.id && r.data.host === null && r.data.checks.length === 6,
    'a Platform Admin naming customer A reads A: six checks, no host details', msg(r));
  const adminA = r.data;
  r = await call('GET', IH, { s: s.ownerA });
  const viewA = r.data;
  check(r.status === 200 && viewA.scope.kind === 'business' && viewA.scope.customer.id === A.id && viewA.host === null && viewA.checks.length === 6,
    'Business Owner A reads A only: no host details, no installation checks', msg(r));
  const vA = byCheck(viewA);
  check(vA['identity.mfa_coverage']?.status === 'fail' && /^1 of 3 active accounts/.test(vA['identity.mfa_coverage'].observed),
    'A\'s MFA coverage counts A\'s three accounts only (1 of 3)', vA['identity.mfa_coverage']?.observed);
  check(vA['apikeys.hygiene']?.status === 'pass' && /1 active key/.test(vA['apikeys.hygiene'].observed), 'A\'s API keys: its one key, with an expiry', vA['apikeys.hygiene']?.observed);
  check(vA['access.standing_technician_grants']?.status === 'fail', 'A has standing technician access (grants without an end date)', vA['access.standing_technician_grants']?.observed);
  check(J(adminA.checks.map((c) => [c.id, c.status])) === J(viewA.checks.map((c) => [c.id, c.status])), 'the Platform Admin\'s view of A and the owner\'s agree');
  check(!r.text.includes(B.name) && !r.text.includes(ownerB.email) && !r.text.includes(C.name) && !/@test\.invalid/.test(r.text), 'nothing of B or the second tenant, and no unmasked address, in A\'s view');
  r = await call('GET', IH, { s: s.ownerB });
  const vB = byCheck(r.data);
  check(r.status === 200 && r.data.scope.customer.id === B.id && vB['apikeys.hygiene']?.status === 'fail' && /never expire/.test(vB['apikeys.hygiene'].observed) && !r.text.includes(A.name),
    'Business Owner B reads B only: its never-expiring key fails, nothing of A', msg(r));

  const ALL = [IH, `${IH}/report`, `${IH}/export`];
  const denied = async (who, sess, business, code) => {
    const rs = [];
    for (const p of ALL) rs.push(await call('GET', p, { s: sess, business }));
    rs.push(await call('POST', `${IH}/exceptions`, { s: sess, business, body: { checkId: 'identity.mfa_coverage', reason: 'x refused', ownerId: ownerA.id, expiresInDays: 5 } }));
    check(rs.every((x) => x.status === code), `${who}: ${code} on the view, the report, the export and granting`, rs.map(msg).join(' | '));
  };
  await denied('a Business User holding security:view', s.userSec, undefined, 403);
  await denied('a Business User without security:view', s.userNo, undefined, 403);
  await denied('a technician whose grant carries security:view', s.techOne, A.id, 403);
  await denied('a technician on a temporary grant carrying security:view and security:configure', t.temp, A.id, 403);
  await denied('Business Owner B acting in A through a technician grant', s.ownerB, A.id, 403);
  r = await call('GET', '/security/compliance/devices', { s: t.temp, business: A.id });
  check(r.status === 200, 'the same temporary grant still reads the device roll-ups (the refusal is installation health\'s own rule)', msg(r));
  await prisma.technicianAssignment.update({ where: { id: expiring.id }, data: { expiresAt: new Date(Date.now() - 60_000) } });
  await prisma.technicianAssignment.delete({ where: { id: revoking.id } });
  const rx = [await call('GET', IH, { s: t.expired, business: A.id }), await call('GET', `${IH}/export`, { s: t.expired, business: A.id }), await call('GET', IH, { s: t.revoked, business: A.id }), await call('GET', `${IH}/report`, { s: t.revoked, business: A.id })];
  // With no membership and no grant left, the session itself is refused (401, jwt.strategy); either way nothing is read.
  check(rx.every((x) => x.status === 401 || x.status === 403), 'an expired grant and a revoked one: refused (401 or 403) on the view, the export and the report', rx.map(msg).join(' | '));
  rx.length = 0;
  for (const p of ALL) rx.push(await call('GET', p, { bearer: rawA }));
  rx.push(await call('POST', `${IH}/exceptions`, { bearer: rawA, body: {} }));
  check(rx.every((x) => x.status === 401 && x.body?.code === 'API_KEY_NOT_ACCEPTED'), 'an API key carrying security:read: 401 API_KEY_NOT_ACCEPTED on every route', rx.map(msg).join(' | '));
  r = await call('GET', '/pub/v1/security/installation-health', { bearer: rawA });
  check(r.status === 404, 'the public API has no installation health route', msg(r));
  rx.length = 0;
  for (const p of ALL) rx.push(await call('GET', p));
  check(rx.every((x) => x.status === 401), 'no session: 401 everywhere', rx.map(msg).join(' | '));

  section('Installation health: direct URLs, report downloads and exports carry only what the caller may read');
  rx.length = 0;
  for (const p of ALL) for (const c of [B.id, C.id, 'no-such-customer']) rx.push(await call('GET', `${p}?customerId=${c}`, { s: s.ownerA }));
  check(rx.every((x) => x.status === 404), 'Business Owner A naming B, a customer of the other tenant or an unknown one: 404 on the view, the report and the export', rx.map(msg).join(' | '));
  r = await call('GET', `${IH}?customerId=x%27--`, { s: s.admin });
  check(r.status === 400, 'a customer id that is not an id: 400', msg(r));
  const expA = await call('GET', `${IH}/export`, { s: s.ownerA });
  const e = expA.body;
  check(expA.status === 200 && /attachment; filename="rem0te-installation-health-business-\d{4}-\d{2}-\d{2}\.json"/.test(expA.headers.get('content-disposition') ?? '') && expA.headers.get('cache-control') === 'no-store'
    && e.redacted === true && e.schemaVersion === 1 && e.appVersion && e.generatedAt && e.exportedAt && e.scope.customer.id === A.id && Array.isArray(e.exceptions) && e.limitations.length >= 5 && e.ownerCandidates === undefined,
    'A\'s JSON export: an attachment, no-store, redacted, with version, scope, exceptions, limitations and timestamps, and no owner list', `${expA.status} ${expA.text.slice(0, 300)}`);
  check(!expA.text.includes(B.name) && !expA.text.includes(C.name) && !/@test\.invalid/.test(expA.text) && !expA.text.includes(rawA) && !expA.text.includes('rk_') && !expA.text.includes(keyA.id),
    'A\'s export holds nothing of B or the other tenant, no unmasked address, no key, prefix or key id');
  const repA = await call('GET', `${IH}/report`, { s: s.ownerA });
  check(repA.status === 200 && repA.data.purpose === 'report' && repA.data.scope.customer.id === A.id && repA.headers.get('cache-control') === 'no-store' && !repA.text.includes(B.name) && !/@test\.invalid/.test(repA.text),
    'A\'s printable report data: A only, redacted, not cached', msg(repA));
  const expI = await call('GET', `${IH}/export`, { s: s.admin });
  check(expI.status === 200 && expI.body.scope.kind === 'installation' && Array.isArray(expI.body.host?.checks) && !/@test\.invalid/.test(expI.text) && !expI.text.includes(env.ENCRYPTION_KEY),
    'the Platform Admin\'s installation export carries the host details, masked, and no secret', `${expI.status} ${expI.text.slice(0, 200)}`);

  section('Installation health: exceptions carry a reason, an owner and an expiry, and keep the real status');
  const G = (sess, body, business) => call('POST', `${IH}/exceptions`, { s: sess, business, body });
  const okBody = { checkId: 'identity.mfa_coverage', reason: 'Two kiosk accounts sign in on a locked-down network', ownerId: ownerA.id, expiresInDays: 30 };
  const bad = [
    ['no expiry', { ...okBody, expiresInDays: undefined }, 400, 'BAD_EXPIRY'],
    ['an expiry over 365 days', { ...okBody, expiresInDays: 366 }, 400, 'BAD_EXPIRY'],
    ['a reason of two characters', { ...okBody, reason: 'no' }, 400, 'BAD_REASON'],
    ['an owner who is a Business User', { ...okBody, ownerId: userSec.id }, 400, 'BAD_OWNER'],
    ['an owner of another business', { ...okBody, ownerId: ownerB.id }, 400, 'BAD_OWNER'],
    ['the privileged-MFA check (never excepted)', { ...okBody, checkId: 'identity.privileged_mfa' }, 403, 'NOT_EXCEPTABLE'],
    ['an installation-only check at a business', { ...okBody, checkId: 'backup.database' }, 403, 'NOT_EXCEPTABLE'],
    ['a passing check', { ...okBody, checkId: 'apikeys.hygiene' }, 403, 'NOT_EXCEPTABLE'],
  ];
  for (const [what, b, code, err] of bad) { r = await G(s.ownerA, b); check(r.status === code && r.body?.code === err, `refused: ${what} (${code} ${err})`, msg(r)); }
  r = await G(s.ownerA, okBody);
  check(r.status === 403 && r.body?.code === 'STEP_UP_REQUIRED' && !(await prisma.installationHealthException.count({ where: { customerId: A.id } })),
    'with confirmation set to ask, granting without a fresh confirmation is refused (STEP_UP_REQUIRED) and writes nothing', msg(r));
  r = await G(up.ownerA, okBody);
  const exA = r.data?.id;
  check(r.status === 201 || r.status === 200, 'Business Owner A excepts A\'s MFA coverage for 30 days, naming themselves the owner', msg(r));
  r = await G(up.ownerA, okBody);
  check(r.status === 409 && r.body?.code === 'EXCEPTION_EXISTS', 'a second open one on the same check: 409', msg(r));
  r = await call('GET', IH, { s: s.ownerA });
  let c = byCheck(r.data)['identity.mfa_coverage'];
  check(c?.status === 'fail' && c.exception?.id === exA && /IH|SC/.test(c.exception.owner) && /\*\*\*/.test(c.exception.owner) && r.data.summary.excepted === 1 && r.data.summary.fail === viewA.summary.fail - 1 && r.data.summary.pass === viewA.summary.pass,
    'the check stays Fail with the exception beside it (owner named, address masked); counted as excepted, never as pass', J([c, r.data.summary]));
  r = await call('GET', IH, { s: s.ownerB });
  check(!byCheck(r.data)['identity.mfa_coverage']?.exception && !r.data.exceptions.some((x) => x.id === exA), 'B sees nothing of A\'s exception');
  r = await call('POST', `${IH}/exceptions/${exA}/revoke`, { s: s.ownerB });
  check(r.status === 404, 'Business Owner B ending A\'s exception: 404', msg(r));
  r = await call('POST', `${IH}/exceptions/${exA}/revoke`, { s: t.temp, business: A.id });
  check(r.status === 403, 'a technician with security:configure ending it: 403', msg(r));
  r = await call('POST', `${IH}/exceptions/${exA}/revoke`, { s: s.userSec });
  check(r.status === 403, 'a Business User ending it: 403', msg(r));
  r = await G(s.admin, { checkId: 'backup.database', reason: 'Nightly pg_dump to the NAS, restore tested 2026-12-01', ownerId: ownerA.id, expiresInDays: 90 });
  check(r.status === 400 && r.body?.code === 'BAD_OWNER', 'an installation exception owned by a Business Owner: 400 BAD_OWNER', msg(r));
  r = await G(up.admin, { checkId: 'backup.database', reason: 'Nightly pg_dump to the NAS, restore tested 2026-12-01', ownerId: admin.id, expiresInDays: 90 });
  const exI = r.data?.id;
  check(r.status === 201 || r.status === 200, 'a Platform Admin excepts the unknown database backup for the installation, owning it', msg(r));
  r = await G(s.admin, { checkId: 'config.unsafe_switches', reason: 'test stack', ownerId: admin.id, expiresInDays: 1 });
  check(r.status === 403 && r.body?.code === 'NOT_EXCEPTABLE', 'the unsafe-switch check is never excepted, even by a Platform Admin', msg(r));
  r = await call('GET', IH, { s: s.admin });
  c = byCheck(r.data)['backup.database'];
  check(c?.status === 'unknown' && c.exception?.id === exI, 'the excepted backup check stays Unknown, with its exception', J(c));
  r = await call('GET', IH, { s: s.ownerA });
  check(!r.data.exceptions.some((x) => x.id === exI), 'Business Owner A does not see the installation\'s exception');
  r = await call('POST', `${IH}/exceptions/${exI}/revoke`, { s: s.ownerA });
  check(r.status === 404, 'and ending it is a 404 for them', msg(r));
  // An expired exception on B, written as it would be 31 days on: ended on the next read, audited, and the check is plain Fail again.
  const old = await prisma.installationHealthException.create({ data: { id: randomBytes(16).toString('hex'), customerId: B.id, checkId: 'apikeys.hygiene', reason: 'fixture, expired', ownerId: ownerB.id, createdById: ownerB.id, createdAt: new Date(Date.now() - 31 * DAY), expiresAt: new Date(Date.now() - DAY) } });
  r = await call('GET', IH, { s: s.ownerB });
  const ended = await prisma.installationHealthException.findUnique({ where: { id: old.id } });
  check(byCheck(r.data)['apikeys.hygiene']?.status === 'fail' && !byCheck(r.data)['apikeys.hygiene'].exception && ended?.endCause === 'expired' && ended.endedAt,
    'an exception past its expiry is ended (expired) on the next read, and the check reads Fail again', J([ended, byCheck(r.data)['apikeys.hygiene']]));
  let threw = '';
  try { await prisma.installationHealthException.update({ where: { id: exA }, data: { reason: 'quietly changed' } }); } catch (x) { threw = String(x.message); }
  check(/never edited/.test(threw), 'the database refuses an edit to an exception (0380 trigger)', threw.slice(0, 200));
  threw = '';
  try { await prisma.installationHealthException.create({ data: { id: randomBytes(16).toString('hex'), customerId: A.id, checkId: 'keys.rotation_record', reason: 'x by sql', ownerId: ownerA.id, createdById: ownerA.id, expiresAt: new Date(Date.now() + DAY) } }); } catch (x) { threw = String(x.message); }
  check(/scope_check/.test(threw), 'the database refuses an installation-only check on a business (0380 CHECK)', threw.slice(0, 200));
  threw = '';
  try { await prisma.installationHealthException.create({ data: { id: randomBytes(16).toString('hex'), customerId: B.id, checkId: 'identity.mfa_coverage', reason: 'x by sql', ownerId: ownerB.id, createdById: ownerB.id, expiresAt: new Date(Date.now() + 400 * DAY) } }); } catch (x) { threw = String(x.message); }
  check(/expiry_check/.test(threw), 'and an expiry past 365 days (0380 CHECK)', threw.slice(0, 200));
  r = await call('POST', `${IH}/exceptions/${exA}/revoke`, { s: s.ownerA });
  check(r.status === 200, 'Business Owner A ends their exception early', msg(r));
  r = await call('POST', `${IH}/exceptions/${exA}/revoke`, { s: s.ownerA });
  check(r.status === 409, 'ending it again: 409', msg(r));
  r = await call('GET', IH, { s: s.ownerA });
  const h = r.data.exceptions.find((x) => x.id === exA);
  check(h?.endCause === 'revoked' && h.endedAt && h.reason === okBody.reason && !byCheck(r.data)['identity.mfa_coverage'].exception, 'it stays in the history as revoked, and the check has no exception', J(h));

  section('Installation health: the cache keeps the scope it was authorized for');
  r = await call('GET', `${IH}?refresh=1`, { s: s.ownerA });
  check(/^1 of 3/.test(byCheck(r.data)['identity.mfa_coverage'].observed) && !r.data.ownerCandidates.some((o) => o.id === admin.id), 'a fresh reading of A (1 of 3); its owner list names A\'s owners and no Platform Admin', J(r.data.ownerCandidates));
  await prisma.userMfaMethod.create({ data: { userId: userSec.id, type: 'TOTP', isActive: true, totpSecret: 'fixture-not-a-secret' } });
  r = await call('GET', IH, { s: s.ownerA });
  check(/^1 of 3/.test(byCheck(r.data)['identity.mfa_coverage'].observed), 'within 60 seconds A\'s reading is the cached one (1 of 3)', byCheck(r.data)['identity.mfa_coverage'].observed);
  r = await call('GET', `${IH}?refresh=1`, { s: s.ownerA });
  check(/^2 of 3/.test(byCheck(r.data)['identity.mfa_coverage'].observed), 'Recheck (refresh=1) reads again (2 of 3)', byCheck(r.data)['identity.mfa_coverage'].observed);
  r = await call('GET', IH, { s: s.ownerB });
  check(/^0 of 1/.test(byCheck(r.data)['identity.mfa_coverage'].observed) && !r.text.includes(A.name), 'B\'s reading is B\'s own, with A\'s cached beside it (0 of 1)', byCheck(r.data)['identity.mfa_coverage'].observed);
  r = await call('GET', IH, { s: s.admin });
  check(!byCheck(r.data)['identity.mfa_coverage'].observed.startsWith('2 of 3') && r.data.scope.kind === 'installation', 'the installation reading is its own key, not A\'s', byCheck(r.data)['identity.mfa_coverage'].observed);
  r = await call('GET', IH, { s: s.userSec });
  check(r.status === 403, 'a warm cache for A changes nothing for a Business User of A: still 403', msg(r));

  section('Installation health: audited, and never transmitted');
  const rows = await prisma.activityLog.findMany({ where: { createdAt: { gte: auditFrom }, action: { in: ['INSTALLATION_HEALTH_VIEWED', 'INSTALLATION_HEALTH_EXCEPTION_GRANTED', 'INSTALLATION_HEALTH_EXCEPTION_ENDED', 'REPORT_EXPORTED'] } }, orderBy: { createdAt: 'asc' } });
  const of = (a, who) => rows.filter((x) => x.action === a && (!who || x.actorId === who));
  check(of('INSTALLATION_HEALTH_VIEWED', ownerA.id).length >= 5 && of('INSTALLATION_HEALTH_VIEWED', ownerA.id).every((x) => x.customerId === A.id) && of('INSTALLATION_HEALTH_VIEWED', admin.id).some((x) => x.customerId === null && x.metadata?.host === true),
    'every view is audited with its scope (the owner\'s under A, the installation\'s with host details)', J(of('INSTALLATION_HEALTH_VIEWED').map((x) => [x.actorId === admin.id, x.customerId, x.metadata])));
  const isHealthExport = (x) => x.action === 'REPORT_EXPORTED' && x.resourceId?.startsWith('installation-health');
  const isHealthAudit = (x) => x.action.startsWith('INSTALLATION_HEALTH_') || isHealthExport(x);
  check(isHealthAudit({ action: 'INSTALLATION_HEALTH_VIEWED' })
    && isHealthAudit({ action: 'REPORT_EXPORTED', resourceId: 'installation-health-report' })
    && !isHealthAudit({ action: 'OTHER_REPORT_EXPORTED', resourceId: 'installation-health' })
    && !isHealthAudit({ action: 'REPORT_EXPORTED', resourceId: 'other' }),
    'health audit matching excludes unrelated actions and reports');
  const ex = rows.filter(isHealthExport);
  check(ex.some((x) => x.resourceId === 'installation-health' && x.actorId === ownerA.id && x.customerId === A.id) && ex.some((x) => x.resourceId === 'installation-health-report' && x.actorId === ownerA.id) && ex.some((x) => x.resourceId === 'installation-health' && x.actorId === admin.id && x.customerId === null),
    'each export and report download is audited as REPORT_EXPORTED with its scope', J(ex.map((x) => [x.resourceId, x.customerId])));
  const metas = J(ex.map((x) => x.metadata));
  check(!metas.includes(A.name) && !/@/.test(metas) && ex.every((x) => J(Object.keys(x.metadata ?? {}).sort()) === J(['exceptions', 'format', 'hostRows', 'report', 'rows', 'scope'])),
    'the export audit meta is the scope and counts only', metas.slice(0, 300));
  const refusedActors = [userSec.id, userNo.id, techOne.id, techTemp.id, techExpired.id, techRevoked.id];
  check(!rows.some((x) => refusedActors.includes(x.actorId) && isHealthAudit(x)),
    'a refused read or export writes no audit row');
  check(of('INSTALLATION_HEALTH_EXCEPTION_GRANTED').length === 2 && of('INSTALLATION_HEALTH_EXCEPTION_ENDED').length === 2
    && of('INSTALLATION_HEALTH_EXCEPTION_ENDED').some((x) => x.metadata?.cause === 'expired') && of('INSTALLATION_HEALTH_EXCEPTION_ENDED').some((x) => x.metadata?.cause === 'revoked'),
    'two grants, one revoked and one expired ending, each audited', J(rows.filter((x) => /EXCEPTION/.test(x.action)).map((x) => [x.action, x.metadata])));
  const outbound1 = { webhook: await prisma.securityWebhookDelivery.count(), integration: await prisma.integrationEvent.count() };
  check(J(outbound0) === J(outbound1), 'no security webhook delivery and no integration event was queued by any of it (nothing is transmitted)', J([outbound0, outbound1]));
  void siteN;
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.installationHealthException.deleteMany({ where: { OR: [{ customerId: { in: created.businesses } }, { createdById: { in: created.users } }] } });
    if (created.apiKeys?.length) await prisma.apiKey.deleteMany({ where: { id: { in: created.apiKeys } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.site.deleteMany({ where: { id: { in: created.sites } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    if (created.tenants.length) await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } });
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
