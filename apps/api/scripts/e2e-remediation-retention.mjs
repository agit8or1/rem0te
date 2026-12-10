#!/usr/bin/env node
/**
 * End-to-end proof of 0.152's sec.remediation-request-retention (§144):
 * dismissed security remediation requests (0.149) are pruned by the 0.34
 * retention sweep after the owner's 400 days, run against a scratch API.
 *
 *   - a request dismissed 500 days ago goes; one dismissed 399 or 10 days
 *     ago stays; an open request asked for 900 days ago stays, however old;
 *   - a request asked for 900 days ago but dismissed 10 days ago stays: the
 *     window counts from the dismissal, never from the request;
 *   - the database: 0140's guard refuses, under the prune's flag, an open
 *     request and one dismissed 399 days ago; without the flag a delete is
 *     what it was before (cascades and moves), shown in a rolled-back
 *     transaction;
 *   - one RETENTION_PRUNED entry counts the table, never a row, computer or
 *     control; GET /admin/retention lists it at a fixed 400 days;
 *   - the open request is still the open one: a second open request for the
 *     same computer and control is still refused (0138's one-open index).
 *
 * Port 4511 (the API); 4512–4513 reserved. Scratch or test database only:
 * the retention sweep is platform-wide.
 *
 * Run:  DATABASE_URL=…/rem0te_…_test node scripts/e2e-remediation-retention.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.REMEDIATION_RETENTION_API_PORT ?? 4511);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'ledger-e2e-password-123';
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

const baseEnv = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  RETENTION_SWEEP_SECONDS: '2', SECURITY_WEBHOOK_SWEEP: 'off',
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
async function req(method, p, { s } = {}) {
  await sleep(40);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${BASE}${p}`, { method, headers: h });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { businesses: [], users: [] };
const ROLLBACK = new Error('rollback');
/** Run `fn` in a transaction (optionally under the prune's flag), always rolled back: true when refused with `re`, 'allowed', or the message. */
const attempt = async (fn, re, { flag = false } = {}) => {
  try {
    await prisma.$transaction(async (tx) => { if (flag) await tx.$queryRaw`SELECT set_config('rem0te.security_prune', 'on', true)`; await fn(tx); throw ROLLBACK; });
    return 'no error';
  } catch (e) {
    if (e === ROLLBACK) return 'allowed';
    return re.test(String(e.message)) ? true : String(e.message).slice(0, 300);
  }
};
const GUARD = /the retention prune deletes only requests dismissed more than 400 days ago, never an open one/;

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');

  section('Fixtures (synthetic): a business, a Platform Admin, a computer and six requests');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RR Acme ${sfx}` } });
  created.businesses.push(A.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin = await prisma.user.create({ data: { email: `rr-admin-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Ledger', lastName: 'Admin', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  const ep = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: A.id, name: `RR-PC1-${sfx}`, hostname: `RR-PC1-${sfx}`, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', createdAt: ago(1000) } });
  const mk = (control, requested, dismissed) => prisma.securityRemediationRequest.create({ data: {
    id: hex(), tenantId: tenant.id, customerId: A.id, endpointId: ep.id, findingId: `f${hex().slice(0, 20)}`, controlId: control, apiKeyId: `k${sfx}`,
    state: dismissed === null ? 'open' : 'dismissed', requestedAt: ago(requested),
    ...(dismissed === null ? {} : { dismissedAt: ago(dismissed), dismissedById: admin.id }),
  } });
  const R = {
    d500: await mk('win.defender.realtime', 520, 500),
    d401: await mk('win.defender.realtime', 450, 401),
    d399: await mk('win.firewall.domain', 420, 399),
    d10: await mk('win.firewall.domain', 30, 10),
    late: await mk('win.bitlocker.os', 900, 10),
    open: await mk('win.bitlocker.os', 900, null),
  };
  check(Object.values(R).every(Boolean), 'six requests: dismissed 500, 401, 399 and 10 days ago, asked 900 days ago and dismissed 10 days ago, and an open one asked 900 days ago');

  section('The database: 0140\'s guard acts only under the prune\'s flag');
  check(await attempt((tx) => tx.securityRemediationRequest.delete({ where: { id: R.open.id } }), GUARD, { flag: true }) === true, 'under the flag, an open request 900 days old is refused');
  check(await attempt((tx) => tx.securityRemediationRequest.delete({ where: { id: R.d399.id } }), GUARD, { flag: true }) === true, 'under the flag, a request dismissed 399 days ago is refused');
  check(await attempt((tx) => tx.securityRemediationRequest.delete({ where: { id: R.late.id } }), GUARD, { flag: true }) === true, 'under the flag, one asked 900 days ago but dismissed 10 days ago is refused (the dismissal counts)');
  check(await attempt((tx) => tx.securityRemediationRequest.delete({ where: { id: R.d500.id } }), GUARD, { flag: true }) === 'allowed', 'under the flag, one dismissed 500 days ago may go');
  check(await attempt((tx) => tx.securityRemediationRequest.delete({ where: { id: R.open.id } }), GUARD) === 'allowed', 'without the flag a delete is what it was before (cascades, a computer\'s move), rolled back here');
  check(await attempt((tx) => tx.securityRemediationRequest.update({ where: { id: R.d500.id }, data: { dismissedAt: ago(1) } }), /only (dismissed|closed \(dismissed or resolved\)), once, never edited/) === true, 'a dismissal still never changes (0138, 0141), so nothing can move a row into or out of the window');

  section('GET /admin/retention: listed at a fixed 400 days');
  startApi({ RETENTION_SWEEP: 'off' });
  await waitUp();
  let r = await req('GET', '/admin/retention?fresh=1', { s: await login(admin.email) });
  const T = (r.data?.tables ?? []).find((t) => t.key === 'securityRemediationRequests');
  check(r.status === 200 && T?.table === 'SecurityRemediationRequest' && T.windowDays === 400 && T.fixedDays === 400 && T.sweep === 'retention' && T.class === 'history',
    'listed as history, swept by retention, a fixed 400 days', msg(r));
  check(/open request is never touched/.test(T?.rule ?? '') && /not configurable/.test(T?.rule ?? ''), 'its rule says an open request is never touched and the window is not configurable');
  await stopApi();

  section('The sweep: only requests dismissed more than 400 days ago go');
  const t0 = new Date();
  startApi({ RETENTION_SWEEP: 'on' });
  await waitUp();
  const gone = [R.d500.id, R.d401.id];
  const kept = [R.d399.id, R.d10.id, R.late.id, R.open.id];
  let left = -1;
  for (let i = 0; i < 40; i++) { left = await prisma.securityRemediationRequest.count({ where: { id: { in: gone } } }); if (left === 0) break; await sleep(1000); }
  check(left === 0, 'dismissed 500 and 401 days ago: deleted', String(left));
  check(await prisma.securityRemediationRequest.count({ where: { id: { in: kept } } }) === kept.length, 'dismissed 399 and 10 days ago, dismissed 10 days ago after 900, and the open one: all kept');
  const openNow = await prisma.securityRemediationRequest.findUnique({ where: { id: R.open.id } });
  check(openNow?.state === 'open' && openNow.dismissedAt === null, 'the open request is still open');
  await sleep(3000);
  const E = await prisma.activityLog.findMany({ where: { action: 'RETENTION_PRUNED', createdAt: { gte: t0 } }, orderBy: { createdAt: 'asc' } });
  const sum = E.reduce((n, e) => n + (e.metadata?.counts?.securityRemediationRequests ?? 0), 0);
  check(E.length >= 1 && sum >= 2, 'RETENTION_PRUNED counts the table', J(E.map((e) => e.metadata?.counts)));
  const metaText = J(E.map((e) => e.metadata));
  check(![ep.id, A.id, ...gone, 'win.defender.realtime'].some((x) => metaText.includes(x)), 'the audit entry carries counts, never a request, computer, business or control');
  const n1 = E.length;
  await sleep(5000);
  check((await prisma.activityLog.count({ where: { action: 'RETENTION_PRUNED', createdAt: { gte: t0 } } })) === n1, 'once nothing is due, passes log nothing more');
  await stopApi();

  section('The open request is still the open one');
  check(await attempt((tx) => tx.securityRemediationRequest.create({ data: { id: hex(), tenantId: tenant.id, customerId: A.id, endpointId: ep.id, findingId: 'fdup', controlId: 'win.bitlocker.os', apiKeyId: `k${sfx}`, state: 'open' } }), /Unique constraint|one_open/) === true,
    'a second open request for the same computer and control is still refused');
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    await prisma.endpoint.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    for (const u of created.users) await prisma.user.delete({ where: { id: u } }).catch(() => {});
  } catch (e) { console.error('cleanup:', e.message); }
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
