#!/usr/bin/env node
/**
 * End-to-end proof of 0.139 (Archive, §131): 400-day retention for the
 * security history, run by the 0.34 retention sweep against a scratch API.
 *
 *   - finding history (sec.finding-history-retention): status changes 401
 *     and 500 days old go, 399 days and yesterday stay; the current finding
 *     of the control (EndpointSecurityFinding), 600 days old, stays;
 *   - daily scores (sec.score-history-retention): days 401 and 500 go, 399
 *     and yesterday stay; a computer whose only rows are 450 and 600 days old
 *     keeps its newest (450) at any age;
 *   - the webhook delivery log (sec.webhooks-delivery-retention): final
 *     deliveries (delivered, failed, expired, cancelled) whose last activity
 *     is older than 400 days go, a failed one with its resend record; one
 *     finished 399 days ago, one whose last attempt was 399 days ago, a
 *     resent one that finished 399 days ago (and its resend record) and a
 *     pending one queued 500 days ago stay;
 *   - the database: without the prune's own flag, a qualifying delivery is
 *     refused (0121's message); with it, a pending one, a young one, one with
 *     a resend record left, a young resend record and a webhook are still
 *     refused, and only the exact shape is allowed;
 *   - the webhook sweep, turned on afterwards with no seen-marks at all,
 *     queues a fresh finding but never the event of a pruned delivery nor a
 *     399-day-old event: it reads history only inside its scan window;
 *   - one RETENTION_PRUNED audit entry per pass that removed anything, with
 *     counts per table and never a row's contents; GET /admin/retention lists
 *     the four tables at a fixed 400 days, Platform Admin only.
 *
 * Ports 4341 (the API) and 4342 (the webhook receiver); 4343 reserved.
 * Scratch or test database only: the retention sweep is platform-wide.
 *
 * Run:  DATABASE_URL=…/rem0te_…_scratch node scripts/e2e-security-retention.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { randomBytes, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_RETENTION_API_PORT ?? 4341);
const RX_PORT = PORT + 1;
for (const p of [PORT, RX_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'archive-e2e-password-123';
const DAY = 86_400_000;
const ago = (d) => new Date(Date.now() - d * DAY);
const utcDay = (ms) => Math.floor(ms / DAY) * DAY;
const dayAgo = (d) => new Date(utcDay(Date.now()) - d * DAY);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const received = [];
const rx = createServer((q, s) => {
  let b = '';
  q.on('data', (c) => { b += c; });
  q.on('end', () => { received.push({ path: q.url, body: b }); s.writeHead(200, { 'content-type': 'application/json' }); s.end('{"ok":true}'); });
});
const RX = (p) => `http://127.0.0.1:${RX_PORT}${p}`;

const baseEnv = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  RETENTION_SWEEP_SECONDS: '2', SECURITY_WEBHOOK_SWEEP_SECONDS: '1', SECURITY_WEBHOOK_BACKOFF_SCALE: '0.0001',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
function startApi(extra) {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: { ...baseEnv, ...extra }, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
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
  const mm = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: mm[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { businesses: [], users: [] };
/** Run `fn` in a transaction, optionally with the prune's own flag; resolve to true when the database refused it with `re`. */
const refused = async (fn, re, { flag = false } = {}) => {
  try {
    await prisma.$transaction(async (tx) => { if (flag) await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`; await fn(tx); });
    return 'no error';
  } catch (e) { return re.test(String(e.message)) ? true : String(e.message).slice(0, 300); }
};
const KEEP = /kept as history; a webhook is deleted by marking it deleted/;

async function all() {
  await new Promise((r, j) => { rx.once('error', j); rx.listen(RX_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): a business, its owner, a Platform Admin and two computers');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AR Acme ${sfx}` } });
  created.businesses.push(A.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, admin = false) => { const u = await prisma.user.create({ data: { email: `ar-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Archive', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', true);
  const ownerA = await mkUser('ownera');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  const mkEp = (hostname) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: A.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', createdAt: ago(900) } });
  const a1 = await mkEp(`AR-PC1-${sfx}`), a2 = await mkEp(`AR-PC2-${sfx}`);
  const CTRL = K.CONTROLS.find((c) => c.platform === 'windows' && !c.critical);
  const FP = randomBytes(32).toString('hex');

  // ── Phase 1: the webhook, through the API, with every sweep off ─────────
  startApi({ RETENTION_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off' });
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email) };
  let r = await req('POST', '/security/webhooks', { s: await stepUp(S.ownerA), body: { url: RX('/hook'), secret: `whsec-${randomBytes(12).toString('hex')}`, events: ['finding.status_changed'] } });
  const hook = r.data;
  check(r.status === 201 && hook?.enabled === true, 'owner A creates a webhook for finding.status_changed', msg(r));

  section('GET /admin/retention: the four security tables at a fixed 400 days');
  r = await req('GET', '/admin/retention?fresh=1', { s: S.admin });
  const T = Object.fromEntries((r.data?.tables ?? []).map((t) => [t.key, t]));
  const SEC = { securityFindingEvents: 'SecurityFindingEvent', securityScores: 'EndpointScoreDaily', securityWebhookDeliveries: 'SecurityWebhookDelivery', securityWebhookResends: 'SecurityWebhookResend' };
  check(r.status === 200 && Object.entries(SEC).every(([k, t]) => T[k]?.table === t && T[k].windowDays === 400 && T[k].sweep === 'retention' && T[k].class === 'history' && T[k].fixedDays === 400),
    'each is listed as history, swept by retention, window 400 days, fixed', J(Object.fromEntries(Object.keys(SEC).map((k) => [k, T[k] && { w: T[k].windowDays, f: T[k].fixedDays, s: T[k].sweep }]))));
  check(Object.keys(SEC).every((k) => /not configurable/.test(T[k]?.rule ?? '')), 'every rule says the window is not configurable');
  check(!T.securityFindings && !Object.values(T).some((t) => t.table === 'EndpointSecurityFinding' || t.table === 'SecurityWebhookScan'), 'the current findings and the seen-marks are not listed as pruned');
  check(T.patchHistory?.table === 'EndpointPatchDaily' && T.availabilityHistory?.table === 'EndpointAvailabilityDaily' && [T.patchHistory, T.availabilityHistory].every((t) => t.windowDays === 400 && t.fixedDays === 400 && t.sweep === 'retention' && /never (compliant|available)/.test(t.rule)),
    '0.284 (§291): the two period histories are listed at a fixed 400 days, and say a missing day is unknown', J([T.patchHistory, T.availabilityHistory]));
  r = await req('GET', '/admin/retention', { s: S.ownerA });
  check(r.status === 403, 'a Business Owner is refused (403)', msg(r));
  await stopApi();

  section('Aged and current rows (fixtures written directly, as the Center writes them)');
  // Finding history.
  const gone = { findingEvents: [], scores: [], deliveries: [], resends: [], patch: [], avail: [] }, kept = { findingEvents: [], scores: [], deliveries: [], resends: [], patch: [], avail: [] };
  const fev = async (ep, days, bag) => {
    const e = await prisma.securityFindingEvent.create({ data: { endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: CTRL.id, fromStatus: 'pass', toStatus: 'fail', fingerprint: FP, checkedAt: ago(days), at: ago(days) } });
    bag.findingEvents.push(e.id); return e;
  };
  await fev(a1, 500, gone); await fev(a1, 401, gone);
  const ev399 = await fev(a1, 399, kept); await fev(a1, 1, kept);
  const current = await prisma.endpointSecurityFinding.create({ data: {
    endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, controlId: CTRL.id, category: CTRL.category, severity: CTRL.severity, status: 'fail',
    evidence: 'fixture', basis: { fixture: true }, fingerprint: FP, method: CTRL.method, checkedAt: ago(600), statusSince: ago(600),
  } });
  // Daily scores, past days written with 0114's today-only trigger off for this one transaction.
  const scoreRow = (ep, d) => ({ id: randomUUID(), endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, day: dayAgo(d), scoresVersion: 1, postureScore: null, postureBand: null, postureCoverage: 0.2, postureConfidence: 'low', healthScore: null, healthBand: null, healthCoverage: 0.2, healthConfidence: 'low', computedAt: new Date(dayAgo(d).getTime() + 3_600_000) });
  const scores = [[a1, 500, gone], [a1, 401, gone], [a1, 399, kept], [a1, 1, kept], [a2, 600, gone], [a2, 450, kept]];
  await prisma.$transaction(async (tx) => {
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" DISABLE TRIGGER endpoint_score_daily_today_only');
    for (const [ep, d, bag] of scores) { const row = scoreRow(ep, d); await tx.endpointScoreDaily.create({ data: row }); bag.scores.push(row.id); }
    await tx.$executeRawUnsafe('ALTER TABLE "EndpointScoreDaily" ENABLE TRIGGER endpoint_score_daily_today_only');
  });
  const newestA2 = kept.scores[kept.scores.length - 1];
  // 0.284 (§291): the two period histories, the same 400 days by day, no newest row kept.
  for (const [d, bag] of [[500, gone], [401, gone], [399, kept], [1, kept]]) {
    const pr = await prisma.endpointPatchDaily.create({ data: { endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, day: dayAgo(d), state: 'unknown', detail: 'no_scan', source: 'none', computedAt: dayAgo(d) } });
    const av = await prisma.endpointAvailabilityDaily.create({ data: { endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, day: dayAgo(d), onlineMinutes: 10, agentSilentMinutes: 0, offlineMinutes: 0, coverageMinutes: 10, firstObservedAt: dayAgo(d), lastObservedAt: dayAgo(d) } });
    bag.patch.push(pr.id); bag.avail.push(av.id);
  }
  // Webhook deliveries.
  let seq = 1000;
  const src = () => `finding:${randomBytes(8).toString('hex')}`;
  const delivery = async ({ state, created: c, finished = null, last = null }) => {
    const id = randomUUID();
    await prisma.securityWebhookDelivery.create({ data: {
      id, webhookId: hook.id, tenantId: tenant.id, customerId: A.id, type: 'finding.status_changed', sequence: seq++, sourceKey: src(), endpointId: a1.id, body: '{}',
      state, attempts: state === 'pending' ? 0 : 1, createdAt: ago(c), nextAttemptAt: state === 'pending' ? new Date(Date.now() + 30 * DAY) : ago(c),
      finishedAt: finished === null ? null : ago(finished), deliveredAt: state === 'delivered' ? ago(finished) : null, lastAttemptAt: last === null ? null : ago(last),
    } });
    return id;
  };
  /** A failed delivery that was resent once (series 1) and failed again `finished` days ago. */
  const resent = async ({ created: c, resentAt, finished }) => {
    const id = await delivery({ state: 'failed', created: c, finished: resentAt + 1, last: resentAt + 1 });
    const rid = randomUUID();
    await prisma.securityWebhookResend.create({ data: { id: rid, deliveryId: id, webhookId: hook.id, tenantId: tenant.id, customerId: A.id, series: 1, requestedById: ownerA.id, requestedAt: ago(resentAt), previousState: 'failed', previousAttempts: 1, previousFinishedAt: ago(resentAt + 1) } });
    await prisma.securityWebhookDelivery.update({ where: { id }, data: { state: 'pending', series: 1, attempts: 0, seriesStartedAt: ago(resentAt), finishedAt: null } });
    await prisma.securityWebhookDelivery.update({ where: { id }, data: { state: 'failed', attempts: 6, finishedAt: ago(finished), lastAttemptAt: ago(finished) } });
    return { id, rid };
  };
  gone.deliveries.push(await delivery({ state: 'delivered', created: 402, finished: 401, last: 401 }));
  gone.deliveries.push(await delivery({ state: 'cancelled', created: 500, finished: 500 }));
  gone.deliveries.push(await delivery({ state: 'expired', created: 420, finished: 417, last: 418 }));
  const oldResent = await resent({ created: 430, resentAt: 420, finished: 410 });
  gone.deliveries.push(oldResent.id); gone.resends.push(oldResent.rid);
  const lastAttempt399 = await delivery({ state: 'expired', created: 403, finished: 401, last: 399 });
  const finished399 = await delivery({ state: 'delivered', created: 402, finished: 399, last: 399 });
  const pendingOld = await delivery({ state: 'pending', created: 500 });
  const recent = await delivery({ state: 'failed', created: 10, finished: 9, last: 9 });
  const youngResent = await resent({ created: 430, resentAt: 420, finished: 399 });
  kept.deliveries.push(lastAttempt399, finished399, pendingOld, recent, youngResent.id); kept.resends.push(youngResent.rid);
  check(true, `seeded: ${Object.entries(gone).map(([k, v]) => `${k} ${v.length} due`).join(', ')}; ${Object.entries(kept).map(([k, v]) => `${k} ${v.length} kept`).join(', ')}`);

  section('Before the sweep, the database refuses the delete without the prune\'s flag');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${gone.deliveries[0]}`, KEEP) === true,
    'a delivered delivery 401 days old, deleted directly without the flag: refused with 0121\'s message');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookResend" WHERE "id" = ${oldResent.rid}`, KEEP) === true,
    'its old resend record, without the flag: refused');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${oldResent.id}`, KEEP, { flag: true }) === true,
    'with the flag, a delivery that still has its resend record: refused (the record goes first)');

  // ── Phase 2: the retention sweep on ───────────────────────────────────────
  section('RETENTION_SWEEP on (every 2 s, webhook sweep off): the security history ages out at 400 days');
  const t0 = new Date();
  startApi({ RETENTION_SWEEP: 'on', SECURITY_WEBHOOK_SWEEP: 'off' });
  await waitUp();
  const present = async () => ({
    findingEvents: await prisma.securityFindingEvent.count({ where: { id: { in: gone.findingEvents } } }),
    scores: await prisma.endpointScoreDaily.count({ where: { id: { in: gone.scores } } }),
    deliveries: await prisma.securityWebhookDelivery.count({ where: { id: { in: gone.deliveries } } }),
    resends: await prisma.securityWebhookResend.count({ where: { id: { in: gone.resends } } }),
    patch: await prisma.endpointPatchDaily.count({ where: { id: { in: gone.patch } } }),
    avail: await prisma.endpointAvailabilityDaily.count({ where: { id: { in: gone.avail } } }),
  });
  let left = null;
  for (let i = 0; i < 40; i++) { left = await present(); if (Object.values(left).every((n) => n === 0)) break; await sleep(1000); }
  check(Object.values(left).every((n) => n === 0), 'every row past 400 days is gone', J(left));
  check(await prisma.securityFindingEvent.count({ where: { id: { in: kept.findingEvents } } }) === kept.findingEvents.length, 'finding history 399 days and a day old stays');
  check(!!(await prisma.endpointSecurityFinding.findUnique({ where: { id: current.id } })), 'the current finding, 600 days old, stays: only history is pruned');
  check(await prisma.endpointPatchDaily.count({ where: { id: { in: kept.patch } } }) === 2 && await prisma.endpointAvailabilityDaily.count({ where: { id: { in: kept.avail } } }) === 2,
    '0.284 (§291): daily patch and availability rows 399 days and a day old stay; 401 and 500 are gone (above)');
  check(await prisma.endpointScoreDaily.count({ where: { id: { in: kept.scores } } }) === kept.scores.length, 'score rows 399 days and a day old stay');
  check(!!(await prisma.endpointScoreDaily.findUnique({ where: { id: newestA2 } })) && await prisma.endpointScoreDaily.count({ where: { endpointId: a2.id } }) === 1,
    'a computer whose rows are all old keeps its newest (450 days) and loses only the older one');
  check(await prisma.securityWebhookDelivery.count({ where: { id: { in: kept.deliveries } } }) === kept.deliveries.length, 'kept: finished 399 days ago, last attempt 399 days ago, pending since 500 days, recent, resent and finished 399 days ago');
  check((await prisma.securityWebhookDelivery.findUnique({ where: { id: pendingOld } }))?.state === 'pending', 'the 500-day-old pending delivery is untouched and still pending');
  check(await prisma.securityWebhookResend.count({ where: { id: { in: kept.resends } } }) === 1, 'the young delivery\'s resend record stays');
  check(!!(await prisma.securityWebhook.findUnique({ where: { id: hook.id } })), 'the webhook itself stays');
  await sleep(3000);
  const E = await prisma.activityLog.findMany({ where: { action: 'RETENTION_PRUNED', createdAt: { gte: t0 } }, orderBy: { createdAt: 'asc' } });
  const sum = (k) => E.reduce((n, e) => n + (e.metadata?.counts?.[k] ?? 0), 0);
  check(E.length >= 1 && sum('securityFindingEvents') >= 2 && sum('securityScores') >= 3 && sum('securityWebhookDeliveries') >= 4 && sum('securityWebhookResends') >= 1,
    'RETENTION_PRUNED counts each table', J(E.map((e) => e.metadata?.counts)));
  check(E.every((e) => e.metadata?.windowsDays?.securityHistory === 400), 'and names the 400-day window');
  const metaText = J(E.map((e) => e.metadata));
  check(![FP, CTRL.id, a1.id, hook.id, ...gone.deliveries].some((x) => metaText.includes(x)), 'the audit entry carries counts, never a fingerprint, control, computer, webhook or delivery id');
  const n1 = E.length;
  await sleep(5000);
  check((await prisma.activityLog.count({ where: { action: 'RETENTION_PRUNED', createdAt: { gte: t0 } } })) === n1, 'once nothing is due, passes log nothing more');
  r = await req('GET', '/admin/retention?fresh=1', { s: await login(admin.email) });
  check(r.status === 200 && r.data.sweep.lastPass?.counts && 'securityWebhookDeliveries' in r.data.sweep.lastPass.counts, 'the status shows the last pass with the new counts', msg(r));
  await stopApi();

  section('The database keeps every other refusal, with the flag set');
  const mature = await delivery({ state: 'delivered', created: 460, finished: 450, last: 450 });
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${pendingOld}`, KEEP, { flag: true }) === true, 'a pending delivery 500 days old: refused');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${finished399}`, KEEP, { flag: true }) === true, 'a delivery finished 399 days ago: refused');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${lastAttempt399}`, KEEP, { flag: true }) === true, 'one whose last attempt was 399 days ago: refused');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookResend" WHERE "id" = ${youngResent.rid}`, KEEP, { flag: true }) === true, 'a resend record of a delivery finished 399 days ago: refused');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhook" WHERE "id" = ${hook.id}`, KEEP, { flag: true }) === true, 'the webhook itself: refused (0121 unchanged)');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${mature}`, KEEP) === true, 'a delivered delivery 450 days old without the flag: refused');
  check(await refused((tx) => tx.$executeRaw`SET LOCAL rem0te.security_prune = 'yes'`.then(() => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${mature}`), KEEP) === true, 'with the flag set to anything but on: refused');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${mature}`, /^$/, { flag: true }) === 'no error'
    && !(await prisma.securityWebhookDelivery.findUnique({ where: { id: mature } })), 'only the exact shape (the flag, final, older than 400 days, no resend record) is allowed');
  check(await refused((tx) => tx.$executeRaw`DELETE FROM "SecurityWebhookDelivery" WHERE "id" = ${finished399}`, KEEP) === true, 'the flag is local: a later transaction without it is refused again');

  // ── Phase 3: the webhook sweep never re-sends a pruned event ──────────────
  section('Webhook sweep on, every seen-mark gone: a pruned delivery\'s event is never queued again');
  await prisma.securityWebhook.update({ where: { id: hook.id }, data: { activeSince: ago(800) } });
  await prisma.securityWebhookScan.deleteMany({});
  const fresh = await fev(a1, 0, kept);
  const keysBefore = new Set((await prisma.securityWebhookDelivery.findMany({ where: { webhookId: hook.id }, select: { sourceKey: true } })).map((d) => d.sourceKey));
  startApi({ RETENTION_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'on' });
  await waitUp();
  let queued = null;
  for (let i = 0; i < 30 && !queued; i++) { queued = await prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hook.id, sourceKey: `finding:${fresh.id}` } }); if (!queued) await sleep(500); }
  check(!!queued, 'a fresh finding event is queued (the sweep is working)', api.log.slice(-500));
  for (let i = 0; i < 20 && !received.length; i++) await sleep(500);
  check(received.length >= 1, 'and delivered to the receiver');
  await sleep(4000);
  const after = await prisma.securityWebhookDelivery.findMany({ where: { webhookId: hook.id }, select: { sourceKey: true } });
  const added = after.map((d) => d.sourceKey).filter((k) => !keysBefore.has(k));
  check(added.length === 1 && added[0] === `finding:${fresh.id}`, 'nothing else was queued: not the 399-day-old event, not any event whose delivery was pruned', J(added));
  check(!(await prisma.securityWebhookDelivery.findFirst({ where: { sourceKey: `finding:${ev399.id}` } })), 'the 399-day-old finding event, unmarked, is outside the two-hour scan window');
  await stopApi();
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    await prisma.endpoint.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }); // webhooks, deliveries and resends go with their business (0121)
    for (const u of created.users) await prisma.user.delete({ where: { id: u } }).catch(() => {});
  } catch (e) { console.error('cleanup:', e.message); }
  rx.close();
  await prisma.$disconnect();
}

all()
  .catch((e) => { fail++; failures.push(`fatal: ${e.stack ?? e.message}`); console.error(e); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
