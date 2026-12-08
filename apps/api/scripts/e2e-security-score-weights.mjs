#!/usr/bin/env node
/**
 * End-to-end proof of 0.141's security scores and roll-ups (§133):
 *   - sec.score-weights: a customer's weights are read under security:view
 *     and changed only with security:configure over every device of the
 *     customer, after a fresh confirmation (security.weights), audited
 *     before the write with closed values only. Bad weights, a cap above 49,
 *     a stale revision and the same weights again are refused before
 *     anything is written. The live score uses them; the daily row stores
 *     their digest; a row from before keeps null (the defaults), shown so;
 *     the database refuses editing or deleting a revision;
 *   - sec.score-health-permissions: open alerts are a health input only for
 *     a reader who may see alerts; the stored row never carries them;
 *   - sec.vuln-score: the KEV feed off is no factor; on and fresh, a scan
 *     naming a KEV CVE fails the factor; a stale feed is unknown and never
 *     lowers the score;
 *   - sec.rollup-tenant-level: a Platform Admin's summary has one row per
 *     tenant and a tenant level; anyone else naming a tenant gets a 404;
 *   - sec.security-device-routes: a reader with computers:view alone reads
 *     the device's findings and score (owner decision, 2026-12-08), and not
 *     the Center.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-score-weights.mjs
 *
 * Port 4411 (the API, sweeping every 5 s); 4412–4413 reserved.
 *
 * INTEGRATION, not Windows: findings, inventory, alerts and the KEV
 * catalogue are written to the database the way their writers write them.
 * No weights have been used on a real fleet.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SCORE_WEIGHTS_API_PORT ?? 4411);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const S = require(path.join(dist, 'security-center', 'scores.js'));
const W = require(path.join(dist, 'security-center', 'score-weights.js'));
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'scorew-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;
const CVE = `CVE-2099-${String(10000 + (parseInt(sfx, 16) % 89999))}`;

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
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', VULN_FEED_SWEEP: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'on', SCORE_SWEEP_SECONDS: '5', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off',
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
  return { status: r.status, body: j, data: j?.data, setCookie: r.headers.get('set-cookie') ?? '' };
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
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const created = { tenants: [], businesses: [], users: [], endpoints: [] };
let savedPolicy = null, savedKev = null;
async function until(fn, ms = 60_000) {
  const t = Date.now();
  while (Date.now() - t < ms) { const v = await fn(); if (v) return v; await sleep(1000); }
  return null;
}
const throws = async (fn) => { try { await fn(); return false; } catch { return true; } };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two tenants, three businesses, owners, Business Users, a Platform Admin');
  const T2 = await prisma.tenant.create({ data: { name: `SW tenant two ${sfx}`, slug: `sw-two-${sfx}` } });
  created.tenants.push(T2.id);
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SW Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SW Other ${sfx}` } });
  const C = await prisma.customer.create({ data: { tenantId: T2.id, name: `SW Second tenant ${sfx}` } });
  created.businesses.push(A.id, B.id, C.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false, t = tenant } = {}) => {
    const u = await prisma.user.create({ data: { email: `sw-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SW', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: t.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const viewer = await mkUser('viewer', A, roleUser, { capabilities: ['computers:view', 'security:view'] });
  const userCfg = await mkUser('user-cfg', A, roleUser, { capabilities: ['computers:view', 'security:view', 'security:configure'] });
  const vonly = await mkUser('view-only', A, roleUser, { capabilities: ['computers:view'] });
  const admin = await mkUser('admin', null, null, { admin: true });

  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, customer = A, t = tenant) => {
    const e = await prisma.endpoint.create({ data: { tenantId: t.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc1 = await mkEp(`SW-PC1-${sfx}`);
  const pc2 = await mkEp(`SW-PC2-${sfx}`);
  const pcC = await mkEp(`SW-PCC-${sfx}`, C, T2);
  for (const u of [viewer, userCfg, vonly]) await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc1.id, userId: u.id } });
  // Findings: every Windows control passes, except one high failure on pc1 and a failed critical control (BitLocker) on pc2.
  const setFindings = async (ep, fails) => {
    const at = new Date(Date.now() - HOUR);
    await prisma.endpointSecurityFinding.createMany({
      data: K.CONTROLS.map((c) => ({
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity,
        status: fails.includes(c.id) ? 'fail' : 'pass', evidence: `fixture ${c.id}`, basis: { fixture: c.id },
        fingerprint: K.fingerprintOf(c.id, fails.includes(c.id) ? 'fail' : 'pass', { fixture: c.id }), method: c.method, checkedAt: at, statusSince: at,
      })),
    });
  };
  await setFindings(pc1, ['win.smb1.client_disabled']);
  await setFindings(pc2, ['win.bitlocker.os_volume']);
  await setFindings(pcC, []);
  // pc1's last Windows Update scan, an hour ago, offers an update naming one CVE.
  await prisma.endpointInventory.create({ data: { endpointId: pc1.id, pendingUpdates: [{ title: 'Fixture cumulative update', kb: 'KB5099999', severity: 'Critical', cves: [CVE] }], pendingUpdateCount: 1, updatesCheckedAt: new Date(Date.now() - HOUR), systemDiskFreeMb: 400_000, systemDiskTotalMb: 1_000_000, liveSampledAt: new Date(Date.now() - HOUR) } });
  // A critical open alert on pc1.
  await prisma.monitorAlert.create({ data: { tenantId: tenant.id, customerId: A.id, endpointId: pc1.id, ruleKey: `sw-${sfx}`, kind: 'SERVICE_STOPPED', dedupKey: `sw-${sfx}`, severity: 'CRITICAL', title: 'Fixture alert', detail: {} } });

  savedPolicy = await prisma.confirmPolicy.findMany();
  const asks = await confirmEverythingAsks(prisma);
  check(asks > 30 && (await prisma.confirmPolicy.findUnique({ where: { key: 'security.weights' } }))?.value === 'ask', `every confirmation, security.weights among them, set to ask for this run (${asks} functions)`);
  savedKev = await prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' } });
  await prisma.vulnFeedSetting.upsert({ where: { feed: 'kev' }, update: { enabled: false }, create: { feed: 'kev', enabled: false } });

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewer: await login(viewer.email), userCfg: await login(userCfg.email), vonly: await login(vonly.email), admin: await login(admin.email) };
  const t0 = new Date(Date.now() - 1000);
  const rows = () => prisma.securityScoreWeights.findMany({ where: { customerId: { in: created.businesses } }, orderBy: { revision: 'asc' } });
  const audits = () => prisma.activityLog.findMany({ where: { action: 'SECURITY_SCORE_WEIGHTS_CHANGED', createdAt: { gte: t0 } }, orderBy: { createdAt: 'asc' } });
  const put = (sess, body) => req('PUT', '/security/score-weights', { s: sess, body });
  const heavy = Object.fromEntries(W.WEIGHT_CATEGORIES.map((k) => [k, 0]));
  heavy.encryption = 50; heavy.hardening = 30; heavy.patching = 20;

  section('sec.score-weights: reading');
  let r = await req('GET', '/security/score-weights', { s: s.ownerA });
  check(r.status === 200 && r.data?.current?.source === 'default' && r.data.current.revision === null && r.data.current.digest === W.DEFAULT_WEIGHTS_DIGEST && r.data.current.criticalCap === 49 && r.data.canConfigure === true,
    'an owner reads the defaults (no revision, the default digest, cap 49), and may change them', msg(r));
  check(J(r.data?.rules?.categories) === J(W.WEIGHT_CATEGORIES) && r.data.rules.max === 50 && r.data.rules.capMax === 49, 'the rules a form needs: nine categories, 0–50, cap at most 49');
  r = await req('GET', '/security/score-weights', { s: s.viewer });
  check(r.status === 200 && r.data?.canConfigure === false, 'a reader with security:view reads them, and cannot change them', msg(r));
  r = await req('GET', `/security/score-weights?customerId=${A.id}`, { s: s.ownerB });
  check(r.status === 404, 'another business\'s weights: 404', msg(r));
  r = await req('GET', '/security/score-weights', { s: s.vonly });
  check(r.status === 403, 'computers:view alone: 403', msg(r));
  r = await req('GET', '/security/score-weights', { s: s.admin });
  check(r.status === 400 && code(r) === 'CUSTOMER_REQUIRED', 'a Platform Admin must name a customer (400 CUSTOMER_REQUIRED)', msg(r));

  section('sec.score-weights: changing them');
  r = await put(s.viewer, { categories: heavy, criticalCap: 30, expectedRevision: 0 });
  check(r.status === 403, 'without security:configure: 403', msg(r));
  r = await put(await stepUp(s.userCfg), { categories: heavy, criticalCap: 30, expectedRevision: 0 });
  check(r.status === 403 && code(r) === 'SCOPE_TOO_WIDE', 'security:configure on one computer only: 403 SCOPE_TOO_WIDE', msg(r));
  r = await put(s.ownerA, { categories: { ...heavy, patching: 21 }, criticalCap: 30, expectedRevision: 0 });
  check(r.status === 400 && code(r) === 'WEIGHTS_SUM', 'a sum of 101: 400 WEIGHTS_SUM, before any confirmation', msg(r));
  r = await put(s.ownerA, { categories: heavy, criticalCap: 50, expectedRevision: 0 });
  check(r.status === 400 && code(r) === 'BAD_CAP', 'a cap of 50 (only lowered): 400 BAD_CAP', msg(r));
  r = await put(s.ownerA, { categories: { ...heavy, backups: 0 }, criticalCap: 30, expectedRevision: 0 });
  check(r.status === 400 && code(r) === 'BAD_WEIGHTS', 'an unknown category: 400 BAD_WEIGHTS', msg(r));
  r = await put(s.ownerA, { default: true, expectedRevision: 0 });
  check(r.status === 409 && code(r) === 'WEIGHTS_UNCHANGED', 'the defaults while the defaults are in force: 409 WEIGHTS_UNCHANGED', msg(r));
  r = await put(s.ownerA, { categories: heavy, criticalCap: 30, expectedRevision: 0 });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'valid, but not freshly signed in: 403 STEP_UP_REQUIRED', msg(r));
  check((await rows()).length === 0 && (await audits()).length === 0, 'nothing was written or audited by any refusal');
  const ownerFresh = await stepUp(s.ownerA);
  r = await put(ownerFresh, { categories: heavy, criticalCap: 30, expectedRevision: 1 });
  check(r.status === 409 && code(r) === 'WEIGHTS_CHANGED', 'a revision that is not the one in force: 409 WEIGHTS_CHANGED', msg(r));
  r = await put(await stepUp(s.ownerB), { customerId: A.id, categories: heavy, criticalCap: 30, expectedRevision: 0 });
  check(r.status === 404, 'owner B naming A: 404', msg(r));
  r = await put(ownerFresh, { categories: heavy, criticalCap: 30, expectedRevision: 0 });
  const rev1 = W.weightsDigest({ categories: heavy, criticalCap: 30 });
  check(r.status === 200 && r.data?.revision === 1 && r.data.source === 'customer' && r.data.digest === rev1 && r.data.criticalCap === 30, 'freshly signed in: saved as revision 1', msg(r));
  const a1 = await audits();
  check(a1.length === 1 && a1[0].customerId === A.id && a1[0].metadata?.revision === 1 && a1[0].metadata.beforeDigest === W.DEFAULT_WEIGHTS_DIGEST && a1[0].metadata.afterDigest === rev1 && a1[0].metadata.criticalCap === 30 && a1[0].metadata.categories?.encryption === 50,
    'audited: SECURITY_SCORE_WEIGHTS_CHANGED with ids, the revision, both digests and the numbers', J(a1.map((x) => x.metadata)));
  check(!J(a1[0]?.metadata ?? {}).includes(sfx), 'the audit row names no customer, person or device');
  r = await put(ownerFresh, { categories: heavy, criticalCap: 30, expectedRevision: 1 });
  check(r.status === 409 && code(r) === 'WEIGHTS_UNCHANGED', 'the same weights again: 409 WEIGHTS_UNCHANGED', msg(r));

  section('The live score uses the customer\'s weights');
  r = await req('GET', `/endpoints/${pc2.id}/security-score`, { s: s.ownerA });
  check(r.status === 200 && r.data?.weights?.revision === 1 && r.data.weights.digest === rev1 && r.data.posture.criticalCap === 30 && r.data.posture.capped && r.data.posture.score <= 30,
    'pc2 (BitLocker off): capped at the customer\'s 30, and says which weights were used', msg(r));
  check(r.data?.posture?.categories?.find((c) => c.category === 'encryption')?.weight === 50, 'the encryption category weighs 50', J(r.data?.posture?.categories));
  r = await req('GET', `/endpoints/${pcC.id}/security-score`, { s: s.admin });
  check(r.status === 200 && r.data?.weights?.source === 'default' && r.data.weights.digest === W.DEFAULT_WEIGHTS_DIGEST, 'another customer is untouched: the defaults', msg(r));

  section('History keeps the digest; a row from before 0.141 is the defaults');
  const today = S.utcDay(Date.now());
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" DISABLE TRIGGER endpoint_score_daily_today_only');
    await tx.endpointScoreDaily.create({ data: {
      endpointId: pc2.id, tenantId: tenant.id, customerId: A.id, day: new Date(today - 3 * DAY), scoresVersion: 1,
      postureScore: 49, postureBand: 'critical', postureCoverage: 1, postureConfidence: 'high', healthScore: 100, healthBand: 'excellent', healthCoverage: 1, healthConfidence: 'high', computedAt: new Date(today - 3 * DAY + HOUR),
    } });
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" ENABLE TRIGGER endpoint_score_daily_today_only');
  });
  const todayRow = await until(() => prisma.endpointScoreDaily.findFirst({ where: { endpointId: pc2.id, day: new Date(today) } }), 30_000);
  check(todayRow?.weightsDigest === rev1 && todayRow.postureScore <= 30, 'the sweep stored today\'s row with the weights\' digest and their score', J(todayRow));
  r = await req('GET', `/endpoints/${pc2.id}/security-score`, { s: s.ownerA });
  const hist = r.data?.history?.rows ?? [];
  const old = hist.find((h) => h.day === new Date(today - 3 * DAY).toISOString().slice(0, 10)), now = hist.find((h) => h.day === new Date(today).toISOString().slice(0, 10));
  check(old?.weightsDigest === null && old.weights?.isDefault === true && old.postureScore === 49, 'the earlier row keeps its own score, scored with the defaults (never recomputed)', J(old));
  check(now?.weights?.revision === 1 && now.weights.isDefault === false, 'today\'s row: revision 1', J(now));
  r = await req('GET', `/security/compliance/summary?customerId=${A.id}`, { s: s.admin });
  check(r.status === 200 && r.data?.weights?.current?.revision === 1 && r.data.weights.current.criticalCap === 30, 'the customer roll-up says which weights it was computed with', msg(r));
  check(await throws(() => prisma.$executeRawUnsafe(`UPDATE "SecurityScoreWeights" SET "criticalCap" = 10 WHERE "customerId" = '${A.id}'`)), 'the database refuses editing a revision');
  check(await throws(() => prisma.$executeRawUnsafe(`DELETE FROM "SecurityScoreWeights" WHERE "customerId" = '${A.id}'`)), 'and deleting one while its customer exists');
  check(await throws(() => prisma.securityScoreWeights.create({ data: { id: `x${sfx}`, tenantId: tenant.id, customerId: A.id, revision: 9, categories: { ...heavy, patching: 30 }, criticalCap: 30, digest: rev1, createdById: 'x' } })), 'and weights not summing to 100');
  check(await throws(() => prisma.securityScoreWeights.create({ data: { id: `y${sfx}`, tenantId: T2.id, customerId: A.id, revision: 9, categories: heavy, criticalCap: 30, digest: rev1, createdById: 'x' } })), 'and a revision in another tenant');
  check(await throws(() => prisma.$executeRawUnsafe(`UPDATE "EndpointScoreDaily" SET "weightsDigest" = 'not-a-digest' WHERE "endpointId" = '${pc2.id}' AND day = CURRENT_DATE`)), 'and a daily row naming no digest shape');
  r = await put(ownerFresh, { default: true, expectedRevision: 1 });
  check(r.status === 200 && r.data?.revision === 2 && r.data.isDefault === true && r.data.digest === W.DEFAULT_WEIGHTS_DIGEST, 'putting the defaults back is revision 2', msg(r));

  section('sec.score-health-permissions: alerts count only for a reader who may see them; never stored');
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.ownerA });
  const al = r.data?.health?.inputs?.find((x) => x.input === 'alerts');
  check(r.status === 200 && al?.present && al.score === 20 && r.data.health.readerInputs.includes('alerts') && r.data.health.score < r.data.storedHealth.score,
    'the owner (who may see alerts): a critical open alert lowers the live health score', J({ al, h: r.data?.health?.score, st: r.data?.storedHealth?.score }));
  const ownerStored = r.data?.storedHealth;
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.viewer });
  check(r.status === 200 && J(r.data?.health?.notIncluded) === J(['backups', 'alerts']) && !r.data.health.inputs.some((x) => x.reader) && r.data.health.score === ownerStored?.score,
    'a reader without View backups or View alerts: both not included, and the score is the stored one', J(r.data?.health));
  check(!J(r.data ?? {}).includes('Fixture alert'), 'nothing about the alert reaches them');
  const pc1Row = await until(() => prisma.endpointScoreDaily.findFirst({ where: { endpointId: pc1.id, day: new Date(today) } }), 30_000);
  check(pc1Row?.healthScore === ownerStored?.score, 'the stored daily row is the score without reader inputs', J({ row: pc1Row?.healthScore, stored: ownerStored?.score }));

  section('sec.vuln-score: the KEV factor');
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.ownerA });
  check(r.data?.vulnerability?.state === 'not_a_factor' && !r.data.posture.categories.find((c) => c.category === 'patching')?.controls?.some?.((x) => x.controlId === 'vuln.kev_exposure'),
    'the KEV feed off: not a factor', J(r.data?.vulnerability));
  const offScore = r.data?.posture?.score, offCov = r.data?.posture?.coverage;
  await prisma.vulnKev.create({ data: { cveId: CVE, dateAdded: new Date('2099-01-01'), dueDate: new Date('2099-02-01'), ransomware: false, fetchedAt: new Date() } });
  await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { enabled: true, lastSuccessAt: new Date(Date.now() - HOUR) } });
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.ownerA });
  check(r.data?.vulnerability?.state === 'fail' && r.data.vulnerability.kevCves === 1 && r.data.posture.score < offScore && !r.data.posture.capped,
    'on and fresh, a scan naming a KEV CVE: the factor fails and lowers the score, without the critical cap', J({ v: r.data?.vulnerability, s: r.data?.posture?.score, off: offScore }));
  await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { lastSuccessAt: new Date(Date.now() - 4 * DAY) } });
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.ownerA });
  check(r.data?.vulnerability?.state === 'unknown' && r.data.posture.score === offScore && r.data.posture.coverage < offCov,
    'a stale feed: unknown, which lowers coverage and never the score', J({ v: r.data?.vulnerability, s: r.data?.posture?.score, c: r.data?.posture?.coverage }));
  await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { enabled: false } });

  section('sec.rollup-tenant-level: roll-ups per tenant for a Platform Admin');
  r = await req('GET', '/security/compliance/summary', { s: s.admin });
  const tRows = r.data?.tenants ?? [];
  check(r.status === 200 && r.data.level === 'organisation' && tRows.length >= 2 && tRows.some((t) => t.ref?.id === T2.id && t.kind === 'tenant') && tRows.some((t) => t.ref?.id === tenant.id),
    'the organisation summary lists one roll-up per tenant', J(tRows.map((t) => t.ref)));
  r = await req('GET', `/security/compliance/summary?tenantId=${T2.id}`, { s: s.admin });
  check(r.status === 200 && r.data.level === 'tenant' && r.data.tenant?.id === T2.id && r.data.children.length >= 1 && r.data.children.every((c) => c.kind === 'customer') && r.data.children.some((c) => c.ref?.id === C.id) && !r.data.children.some((c) => c.ref?.id === A.id),
    'a tenant level: its own customers only', J(r.data?.children?.map((c) => c.ref)));
  r = await req('GET', `/security/compliance/summary?tenantId=${T2.id}&customerId=${A.id}`, { s: s.admin });
  check(r.status === 404, 'a customer outside the named tenant: 404', msg(r));
  r = await req('GET', '/security/compliance/summary?tenantId=nosuchtenant123', { s: s.admin });
  check(r.status === 404, 'an unknown tenant: 404', msg(r));
  r = await req('GET', `/security/compliance/summary?tenantId=${tenant.id}`, { s: s.ownerA });
  check(r.status === 404, 'an owner naming a tenant, even their own: 404', msg(r));
  r = await req('GET', '/security/compliance/summary', { s: s.ownerA });
  check(r.status === 200 && (r.data?.tenants ?? []).length === 0 && r.data.level === 'customer', 'an owner\'s summary has no tenant rows', msg(r));

  section('sec.security-device-routes: computers:view reads the device\'s Security tab, not the Center');
  r = await req('GET', `/endpoints/${pc1.id}/security-findings`, { s: s.vonly });
  check(r.status === 200 && Array.isArray(r.data?.findings), 'findings for a computer they were given: 200', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.vonly });
  check(r.status === 200 && typeof r.data?.posture === 'object', 'its scores: 200', msg(r));
  r = await req('GET', `/endpoints/${pc2.id}/security-score`, { s: s.vonly });
  check(r.status === 404 || r.status === 403, 'a computer they were not given: refused', msg(r));
  r = await req('GET', '/security/compliance/summary', { s: s.vonly });
  check(r.status === 403, 'the Center needs security:view: 403', msg(r));
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    if (savedPolicy) {
      await prisma.confirmPolicy.deleteMany({});
      for (const p of savedPolicy) await prisma.confirmPolicy.create({ data: { key: p.key, value: p.value, updatedById: p.updatedById } });
    }
    if (savedKev) await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { enabled: savedKev.enabled, lastSuccessAt: savedKev.lastSuccessAt } });
    else await prisma.vulnFeedSetting.updateMany({ where: { feed: 'kev' }, data: { enabled: false } });
    await prisma.vulnKev.deleteMany({ where: { cveId: CVE } });
    await prisma.monitorAlert.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityScoreBandChange?.deleteMany?.({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    // Deleting a customer takes its weight revisions with it (the only delete 0130 allows).
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    const left = await prisma.securityScoreWeights.count({ where: { customerId: { in: created.businesses } } });
    if (left) console.error(`cleanup: ${left} weight revisions left`);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    if (created.tenants.length) await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

const started = Date.now();
all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m (${Math.round((Date.now() - started) / 1000)} s)`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
