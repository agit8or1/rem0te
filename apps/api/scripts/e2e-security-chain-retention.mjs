#!/usr/bin/env node
/**
 * End-to-end proof of 0.144 (Compost, §136): 400-day retention for the three
 * chained security histories, run by the 0.34 retention sweep against a
 * scratch API.
 *
 *   - KEV exposure history (sec.kev-exposure-retention): per computer and
 *     CVE, rows past 400 days go only when a newer row of the chain follows;
 *     an exposure opened 450 days ago (the chain's newest) and a lone open
 *     900 days old stay, so the device's "open as last recorded" is unchanged;
 *   - score band changes and policy drift (sec.band-drift-history-retention):
 *     the same rule per computer and score, and per computer and policy;
 *   - the database: 0133's guards refuse, under the prune's flag, a chain's
 *     newest row and a row 399 days old; without the flag a delete is what it
 *     was before (moves and cascades), shown in a rolled-back transaction;
 *   - the chains still continue: after the prune a new KEV row and a new
 *     drift row follow the kept newest rows (0125/0126's and 0119's
 *     triggers accept them), and a second "first" row is still refused;
 *   - the webhook sweep, turned on afterwards with no seen-marks at all,
 *     queues exactly the three fresh rows' events and nothing pruned or old;
 *   - one RETENTION_PRUNED entry counts the three tables, never a row's
 *     contents; GET /admin/retention lists them at a fixed 400 days.
 *
 * Ports 4351 (the API) and 4352 (the webhook receiver); 4353 reserved.
 * Scratch or test database only: the retention sweep is platform-wide.
 *
 * Run:  DATABASE_URL=…/rem0te_…_scratch node scripts/e2e-security-chain-retention.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_CHAIN_RETENTION_API_PORT ?? 4351);
const RX_PORT = PORT + 1;
for (const p of [PORT, RX_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'compost-e2e-password-123';
const DAY = 86_400_000;
const ago = (d) => new Date(Date.now() - d * DAY);
const hex = () => randomBytes(16).toString('hex');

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
const ROLLBACK = new Error('rollback');
/**
 * Run `fn` in a transaction (optionally with the prune's own flag) and always
 * roll it back. Resolves to true when the database refused it with `re`,
 * 'allowed' when it went through, or the unexpected message.
 */
const attempt = async (fn, re, { flag = false } = {}) => {
  try {
    await prisma.$transaction(async (tx) => { if (flag) await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`; await fn(tx); throw ROLLBACK; });
    return 'no error';
  } catch (e) {
    if (e === ROLLBACK) return 'allowed';
    return re.test(String(e.message)) ? true : String(e.message).slice(0, 300);
  }
};
const GUARD = /the retention prune deletes only rows older than 400 days that a newer row of the same chain follows/;

async function all() {
  await new Promise((r, j) => { rx.once('error', j); rx.listen(RX_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): a business, its owner, a Platform Admin, two computers and a policy');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `CR Acme ${sfx}` } });
  created.businesses.push(A.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, admin = false) => { const u = await prisma.user.create({ data: { email: `cr-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Compost', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', true);
  const ownerA = await mkUser('ownera');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  const mkEp = (hostname) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: A.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', createdAt: ago(1000) } });
  const a1 = await mkEp(`CR-PC1-${sfx}`), a2 = await mkEp(`CR-PC2-${sfx}`);
  const policy = await prisma.securityPolicy.create({ data: { id: hex(), tenantId: tenant.id, customerId: A.id, name: `CR baseline ${sfx}`, mode: 'audit', createdById: admin.id } });

  // ── Phase 1: the webhook, through the API, with every sweep off ─────────
  startApi({ RETENTION_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off' });
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email) };
  let r = await req('POST', '/security/webhooks', { s: await stepUp(S.ownerA), body: { url: RX('/hook'), secret: `whsec-${randomBytes(12).toString('hex')}`, events: ['kev.exposure_changed', 'policy.drift', 'score.band_changed'] } });
  const hook = r.data;
  check(r.status === 201 && hook?.enabled === true, 'owner A creates a webhook for the three chained events', msg(r));

  section('GET /admin/retention: the three chained tables at a fixed 400 days');
  r = await req('GET', '/admin/retention?fresh=1', { s: S.admin });
  const T = Object.fromEntries((r.data?.tables ?? []).map((t) => [t.key, t]));
  const SEC = { securityKevExposure: 'SecurityKevExposureChange', securityBandChanges: 'SecurityScoreBandChange', securityPolicyDrift: 'SecurityPolicyDrift' };
  check(r.status === 200 && Object.entries(SEC).every(([k, t]) => T[k]?.table === t && T[k].windowDays === 400 && T[k].sweep === 'retention' && T[k].class === 'history' && T[k].fixedDays === 400),
    'each is listed as history, swept by retention, window 400 days, fixed', J(Object.fromEntries(Object.keys(SEC).map((k) => [k, T[k] && { w: T[k].windowDays, f: T[k].fixedDays, s: T[k].sweep }]))));
  check(Object.keys(SEC).every((k) => /newest/.test(T[k]?.rule ?? '') && /not configurable/.test(T[k]?.rule ?? '')), 'every rule says the newest row stays and the window is not configurable');
  await stopApi();

  section('Aged chains (fixtures written directly, oldest first, as the writers write them)');
  const gone = { kev: [], bands: [], drift: [] }, kept = { kev: [], bands: [], drift: [] };
  const kevChain = async (ep, cve, steps) => {
    let prev = null;
    for (const [days, bag] of steps) {
      const exposed = prev === null || !prev.exposed;
      const row = await prisma.securityKevExposureChange.create({ data: {
        id: hex(), endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, cveId: cve, exposed,
        cause: exposed ? 'offered' : 'not_offered', previousId: prev?.id ?? null, scannedAt: ago(days),
        kevDateAdded: exposed ? ago(days + 30) : null, kevDueDate: exposed ? ago(days - 21) : null, ransomware: exposed ? false : null, at: ago(days),
      } });
      bag.kev.push(row.id); prev = row;
    }
    return prev;
  };
  const C1 = 'CVE-2001-0144', C2 = 'CVE-2002-0144', C3 = 'CVE-2003-0144';
  const k1 = await kevChain(a1, C1, [[600, gone], [500, gone], [450, kept]]); // open, end, open again: still open
  const k2 = await kevChain(a1, C2, [[700, gone], [410, gone], [399, kept]]);
  const k3 = await kevChain(a1, C3, [[900, kept]]); // a lone open 900 days old
  const band = async (ep, score, days, from, to, bag) => { const row = await prisma.securityScoreBandChange.create({ data: { id: hex(), endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, score, fromBand: from, toBand: to, scoresVersion: 1, at: ago(days) } }); bag.bands.push(row.id); return row; };
  await band(a1, 'posture', 500, null, 'good', gone); await band(a1, 'posture', 401, 'good', 'poor', gone); await band(a1, 'posture', 10, 'poor', 'good', kept);
  await band(a1, 'health', 600, 'good', 'excellent', kept); // lone: the newest move of a1's health
  await band(a2, 'posture', 450, 'good', 'poor', gone); const b2 = await band(a2, 'posture', 420, 'poor', 'good', kept);
  const driftChain = async (ep, steps) => {
    let prev = null;
    for (const [days, to, bag] of steps) {
      const row = await prisma.securityPolicyDrift.create({ data: { id: hex(), endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, policyId: policy.id, revision: 1, fromState: prev?.toState ?? null, toState: to, previousId: prev?.id ?? null, at: ago(days) } });
      bag.drift.push(row.id); prev = row;
    }
    return prev;
  };
  const d1 = await driftChain(a1, [[600, 'compliant', gone], [500, 'not_compliant', gone], [399, 'compliant', kept]]);
  const d2 = await driftChain(a2, [[700, 'not_compliant', gone], [450, 'compliant', kept]]);
  check(true, `seeded: ${Object.entries(gone).map(([k, v]) => `${k} ${v.length} due`).join(', ')}; ${Object.entries(kept).map(([k, v]) => `${k} ${v.length} kept`).join(', ')}`);

  section('0133\'s guards: with the prune\'s flag, a chain\'s newest row and a young row are refused');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityKevExposureChange" WHERE "id" = ${k3.id}`, GUARD, { flag: true }) === true, 'KEV: a lone open 900 days old (its chain\'s newest): refused');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityKevExposureChange" WHERE "id" = ${k1.id}`, GUARD, { flag: true }) === true, 'KEV: the newest of a chain whose rows are all past 400 days: refused');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityKevExposureChange" WHERE "endpointId" = ${a1.id} AND "cveId" = ${C2}`, GUARD, { flag: true }) === true, 'KEV: a whole chain at once: refused (the 399-day newest row)');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityScoreBandChange" WHERE "id" = ${b2.id}`, GUARD, { flag: true }) === true, 'band changes: a chain\'s newest row, 420 days old: refused');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityPolicyDrift" WHERE "id" = ${d2.id}`, GUARD, { flag: true }) === true, 'drift: a chain\'s newest row, 450 days old: refused');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityPolicyDrift" WHERE "id" = ${d1.id}`, GUARD, { flag: true }) === true, 'drift: a row 399 days old: refused');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityKevExposureChange" WHERE "id" = ${gone.kev[0]}`, GUARD, { flag: true }) === 'allowed', 'with the flag, an old row a newer row follows is allowed (rolled back)');
  check(await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityPolicyDrift" WHERE "endpointId" = ${a2.id}`, GUARD) === 'allowed'
    && await attempt((tx) => tx.$executeRaw`DELETE FROM "SecurityKevExposureChange" WHERE "endpointId" = ${a1.id}`, GUARD) === 'allowed',
  'without the flag a delete is what it was before 0133 (a move or a cascade takes whole chains; rolled back)');
  check(await attempt((tx) => tx.$executeRaw`SET LOCAL rem0te.security_prune = 'yes'`.then(() => tx.$executeRaw`DELETE FROM "SecurityKevExposureChange" WHERE "id" = ${k3.id}`), GUARD) === 'allowed',
    'only the exact word on arms the guard (anything else is the pre-0133 behaviour; rolled back)');
  check(await attempt((tx) => tx.$executeRaw`UPDATE "SecurityKevExposureChange" SET "cause" = 'not_offered' WHERE "id" = ${gone.kev[0]}`, /never edited/, { flag: true }) === true
    && await attempt((tx) => tx.$executeRaw`UPDATE "SecurityPolicyDrift" SET "revision" = 2 WHERE "id" = ${gone.drift[0]}`, /never edited/, { flag: true }) === true
    && await attempt((tx) => tx.$executeRaw`UPDATE "SecurityScoreBandChange" SET "scoresVersion" = 2 WHERE "id" = ${gone.bands[0]}`, /never edited/, { flag: true }) === true,
  'UPDATE stays refused on all three, with the flag or without');

  // ── Phase 2: the retention sweep on ───────────────────────────────────────
  section('RETENTION_SWEEP on (every 2 s, webhook sweep off): the chained history ages out at 400 days, each chain keeping its newest row');
  const t0 = new Date();
  startApi({ RETENTION_SWEEP: 'on', SECURITY_WEBHOOK_SWEEP: 'off' });
  await waitUp();
  const present = async () => ({
    kev: await prisma.securityKevExposureChange.count({ where: { id: { in: gone.kev } } }),
    bands: await prisma.securityScoreBandChange.count({ where: { id: { in: gone.bands } } }),
    drift: await prisma.securityPolicyDrift.count({ where: { id: { in: gone.drift } } }),
  });
  let left = null;
  for (let i = 0; i < 40; i++) { left = await present(); if (Object.values(left).every((n) => n === 0)) break; await sleep(1000); }
  check(Object.values(left).every((n) => n === 0), 'every row past 400 days that a newer row of its chain follows is gone', J(left));
  check(await prisma.securityKevExposureChange.count({ where: { id: { in: kept.kev } } }) === kept.kev.length, 'KEV: each chain\'s newest stays (450, 399 and a lone 900 days old)');
  check(await prisma.securityScoreBandChange.count({ where: { id: { in: kept.bands } } }) === kept.bands.length, 'band changes: 10 days old, a lone 600 and a chain\'s newest at 420 stay');
  check(await prisma.securityPolicyDrift.count({ where: { id: { in: kept.drift } } }) === kept.drift.length, 'drift: 399 days old and a chain\'s newest at 450 stay');
  check(await prisma.securityKevExposureChange.count({ where: { endpointId: a1.id } }) === 3 && await prisma.securityPolicyDrift.count({ where: { policyId: policy.id } }) === 2,
    'exactly one row is left per chain');
  await sleep(3000);
  const E = await prisma.activityLog.findMany({ where: { action: 'RETENTION_PRUNED', createdAt: { gte: t0 } }, orderBy: { createdAt: 'asc' } });
  const sum = (k) => E.reduce((n, e) => n + (e.metadata?.counts?.[k] ?? 0), 0);
  check(E.length >= 1 && sum('securityKevExposure') >= 4 && sum('securityBandChanges') >= 3 && sum('securityPolicyDrift') >= 3,
    'RETENTION_PRUNED counts each table', J(E.map((e) => e.metadata?.counts)));
  const metaText = J(E.map((e) => e.metadata));
  check(![C1, C2, C3, a1.id, a2.id, policy.id, ...gone.kev, ...gone.drift].some((x) => metaText.includes(x)), 'the audit entry carries counts, never a CVE, computer, policy or row id');
  const n1 = E.length;
  await sleep(5000);
  check((await prisma.activityLog.count({ where: { action: 'RETENTION_PRUNED', createdAt: { gte: t0 } } })) === n1, 'once nothing is due, passes log nothing more');

  section('Readers: the device\'s KEV history still says what is open, from the kept newest rows');
  r = await req('GET', `/endpoints/${a1.id}/security-vulnerabilities/kev-history`, { s: await login(admin.email) });
  const open = (r.data?.open?.cves ?? []).map((c) => c.cveId).sort();
  check(r.status === 200 && J(open) === J([C1, C2, C3].sort()), 'open as last recorded: all three CVEs (450, 399 and 900 days), none lost to the prune', msg(r));
  const since1 = (r.data?.open?.cves ?? []).find((c) => c.cveId === C1)?.since;
  check(!!since1 && Math.abs(Date.parse(since1) - k1.at.getTime()) < 1000, 'and the open exposure keeps its own start (450 days ago)', since1);
  await stopApi();

  section('The chains still continue after the prune');
  const k3end = await prisma.securityKevExposureChange.create({ data: { id: hex(), endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, cveId: C3, exposed: false, cause: 'not_offered', previousId: k3.id, scannedAt: new Date(), at: new Date() } });
  check(!!k3end, 'KEV: an end following the kept 900-day-old open is accepted by the chain trigger');
  check(await attempt((tx) => tx.securityKevExposureChange.create({ data: { id: hex(), endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, cveId: C1, exposed: true, cause: 'offered', previousId: null, scannedAt: new Date(), kevDateAdded: ago(10), kevDueDate: ago(-10), ransomware: false, at: new Date() } }), /first row opens|follows the newest row/) === true,
    'KEV: a second "first" row for a pruned chain is still refused');
  check(await attempt((tx) => tx.securityKevExposureChange.create({ data: { id: hex(), endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, cveId: C2, exposed: false, cause: 'not_offered', previousId: gone.kev[3], scannedAt: new Date(), at: new Date() } }), /follows the newest row/) === true,
    'KEV: a row naming a pruned row as previous is refused');
  const d1next = await prisma.securityPolicyDrift.create({ data: { id: hex(), endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, policyId: policy.id, revision: 1, fromState: 'compliant', toState: 'not_compliant', previousId: d1.id, at: new Date() } });
  check(!!d1next, 'drift: a change following the kept newest row is accepted by 0119\'s trigger');
  check(await attempt((tx) => tx.securityPolicyDrift.create({ data: { id: hex(), endpointId: a2.id, tenantId: a2.tenantId, customerId: a2.customerId, policyId: policy.id, revision: 1, fromState: 'not_compliant', toState: 'compliant', previousId: gone.drift[2], at: new Date() } }), /follows the last state/) === true,
    'drift: a row following a pruned row is refused');
  const bnext = await prisma.securityScoreBandChange.create({ data: { id: hex(), endpointId: a1.id, tenantId: a1.tenantId, customerId: a1.customerId, score: 'posture', fromBand: 'good', toBand: 'poor', scoresVersion: 1, at: new Date() } });

  // ── Phase 3: the webhook sweep reads only its window ──────────────────────
  section('Webhook sweep on, every seen-mark gone: only the three fresh rows are queued');
  await prisma.securityWebhook.update({ where: { id: hook.id }, data: { activeSince: ago(1000) } });
  await prisma.securityWebhookScan.deleteMany({});
  startApi({ RETENTION_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'on' });
  await waitUp();
  const want = [`kev_exposure:${k3end.id}`, `drift:${d1next.id}`, `score_band:${bnext.id}`].sort();
  const queuedKeys = async () => (await prisma.securityWebhookDelivery.findMany({ where: { webhookId: hook.id }, select: { sourceKey: true } })).map((d) => d.sourceKey).sort();
  for (let i = 0; i < 30 && (await queuedKeys()).length < 3; i++) await sleep(500);
  for (let i = 0; i < 20 && received.length < 3; i++) await sleep(500);
  await sleep(4000);
  const keys = (await prisma.securityWebhookDelivery.findMany({ where: { webhookId: hook.id }, select: { sourceKey: true } })).map((d) => d.sourceKey).sort();
  check(J(keys) === J(want), 'exactly the fresh KEV end, drift change and band move are queued: nothing pruned, nothing 399 days old', J(keys));
  check(received.length >= 3, 'and delivered to the receiver', String(received.length));
  await stopApi();
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    await prisma.endpoint.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }); // policies, webhooks and deliveries go with their business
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
