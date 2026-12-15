#!/usr/bin/env node
/**
 * End-to-end proof (0.205, §199, sec.rotation-queue-fairness) for the
 * rotate-after-use queue, against a real database, with 3,000 computers:
 *
 *   - Until 0.205 the sweep read the 200 oldest releases and only then
 *     dropped the ones it would not rotate. Here 2,050 computers that must
 *     never be staged (Linux, macOS, acknowledged since the release, no
 *     device secret, archived, Managed Secure Access, a 72-hour hold not yet
 *     passed, the policy off, a remote containment pause) all have OLDER
 *     releases and LOWER ids than the 1,105 due ones. The 0.194 selection,
 *     run here against the same rows, finds none of the due ones.
 *   - Every due computer (1,000 online and 100 offline) is staged, exactly
 *     once, within passesToVisit(every node) passes of the shared cursor,
 *     and the cursor wraps.
 *   - Two API instances sweep the same database at once (ports 4894 and
 *     4895): no computer is staged twice (one audit row each), and while
 *     another owner holds the sweep's lease neither instance stages
 *     anything; once that lease runs out, one takes it over.
 *   - Five due computers whose staging fails (a scratch-only trigger refuses
 *     their audit row, so stageRotationAfterUse takes the staging back and
 *     throws) are retried with back-off doubling from one second (the test
 *     base), stop at five attempts, are recorded as failed, and are never
 *     tried again for that release; they do not hold back the others.
 *   - Reporting tells the truth: the remote access overview counts pending,
 *     overdue, failed and held (not just staged), and the dashboard's work
 *     queue lists the overdue staged rotation (behind 1,100 pending ones that
 *     sort ahead of it by name, which hid it before 0.205) and each failed
 *     one.
 *
 * No device is simulated here beyond the database rows: acknowledgement is
 * e2e-rotate-after-use's. **No real Windows computer or RustDesk client is
 * involved.**
 *
 * Self-contained: starts dist/main.js twice, on ports 4894 and 4895, with
 * ROTATE_AFTER_USE_SWEEP on every second, against a scratch or test
 * database. It writes its own customers, policies, people and computers and
 * removes them; it puts the sweep's lease back free.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/reboot_remote_test node scripts/e2e-rotation-queue.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.resolve(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const Q = require(path.join(dist, 'remote-access', 'rotation-queue.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORTS = [Number(process.env.ROTATION_QUEUE_API_PORT ?? 4894), Number(process.env.ROTATION_QUEUE_API_PORT2 ?? 4895)];
for (const p of PORTS) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const API = (p) => `http://127.0.0.1:${p}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'rotation-queue-e2e-password-123';
const FN = `e2e_rq_${sfx}`;

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const hoursAgo = (h) => new Date(Date.now() - h * 3_600_000);
const sha = (t) => createHash('sha256').update(t).digest('hex');

const KEY = randomBytes(32);
const enc = (text) => {
  const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', KEY, iv);
  const e = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${e.toString('hex')}`;
};
const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: KEY.toString('hex'), TRUSTED_PROXIES: 'loopback', MONITOR_SWEEP: 'off',
  ROTATE_AFTER_USE_SWEEP: 'on', ROTATE_AFTER_USE_SWEEP_SECONDS: '1', ROTATE_AFTER_USE_RETRY_BASE_SECONDS: '1',
  VERSION_FILE: path.join(ROOT, 'version.json'),
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS;
const apis = [];
async function waitUp(port, api) {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API(port)}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`API on ${port} did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, business, port = PORTS[0] } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API(port)}${p}`, { method, headers: h });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API(PORTS[0])}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
async function waitFor(fn, ms, every = 250) {
  const until = Date.now() + ms;
  for (;;) { const v = await fn(); if (v || Date.now() > until) return v; await sleep(every); }
}
const sweepRow = () => prisma.rotateAfterUseSweep.findUnique({ where: { id: 'rotate_after_use' } });
const stagedAudit = (ids) => prisma.activityLog.groupBy({ by: ['resourceId'], where: { action: 'ENDPOINT_CREDENTIAL_ROTATION_STAGED', resourceId: { in: ids } }, _count: { _all: true } });

const created = { businesses: [], users: [], endpoints: [] };

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the database first (prisma db seed)');

  section('Fixtures: 3,000 computers, the ones that must never be staged sorting first (synthetic)');
  const mkCustomer = async (tag, hours) => {
    const c = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RQ ${tag} ${sfx}` } });
    created.businesses.push(c.id);
    await prisma.remoteAccessPolicy.create({ data: { scope: 'business', tenantId: tenant.id, customerId: c.id, rotateAfterUseHours: hours } });
    return c;
  };
  const A = await mkCustomer('Due', 1);      // a one-hour hold
  const L = await mkCustomer('Long', 72);    // a 72-hour hold, not yet passed
  const O = await mkCustomer('Off', 0);      // rotation off
  const P = await mkCustomer('Paused', 1);   // a one-hour hold, under a remote pause
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const admin = await prisma.user.create({ data: { email: `rq-admin-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RQ', lastName: 'Admin', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: P.id, kinds: ['remote'], reason: 'e2e: rotation queue hold', setById: admin.id, setBy: 'msp' } });

  // Categories in id order (a…m), the never-staged first and with the oldest releases.
  const plan = [
    ['a', 'linux', 250, { customer: A, platform: 'Linux', disclosed: 200 }],
    ['b', 'macos', 100, { customer: A, platform: 'macOS', disclosed: 199 }],
    ['c', 'acked', 250, { customer: A, disclosed: 198, ack: 197 }],
    ['d', 'nosecret', 50, { customer: A, disclosed: 196, noSecret: true }],
    ['e', 'archived', 50, { customer: A, disclosed: 195, archived: true }],
    ['f', 'msa', 50, { customer: A, disclosed: 194, msa: true }],
    ['g', 'notdue', 445, { customer: L, disclosed: 30 }],
    ['h', 'off', 400, { customer: O, disclosed: 150 }],
    ['i', 'paused', 300, { customer: P, disclosed: 150 }],
    ['j', 'offline', 100, { customer: A, disclosed: 3, offline: true }],
    ['k', 'due', 1000, { customer: A, disclosed: 2 }],
    ['l', 'failing', 5, { customer: A, disclosed: 2.5 }],
  ];
  const all = {};
  let rid = 700000000 + (parseInt(sfx, 16) % 1000000) * 100;
  for (const [letter, kind, n, o] of plan) {
    const eps = [], nodes = [];
    for (let i = 0; i < n; i++) {
      const id = `rq${sfx}${letter}${String(i).padStart(5, '0')}`;
      eps.push({
        id: `ep${id}`, tenantId: tenant.id, customerId: o.customer.id, name: `RQ-${letter}-${String(i).padStart(5, '0')}`, hostname: `RQ-${letter}-${i}`,
        platform: o.platform ?? 'Windows', updateChannel: 'signed', status: o.archived ? 'ARCHIVED' : 'ACTIVE', isOnline: !o.offline, isManaged: true,
        accessMode: 'ASSIGNED_USERS', lastSeenAt: o.offline ? hoursAgo(48) : new Date(), deviceClass: 'WORKSTATION',
      });
      nodes.push({
        id, tenantId: tenant.id, endpointId: `ep${id}`, rustdeskId: String(rid++), permanentPassword: enc(`rq-${id}`),
        agentSecretHash: o.noSecret ? null : sha(`secret-${id}`), passwordDisclosedAt: hoursAgo(o.disclosed + i / 100000),
        rotationAckAt: o.ack ? hoursAgo(o.ack) : null,
      });
    }
    await prisma.endpoint.createMany({ data: eps });
    await prisma.rustdeskNode.createMany({ data: nodes });
    if (o.msa) await prisma.msaManagedComputer.createMany({ data: eps.map((e) => ({ endpointId: e.id, state: 'verified', requestedById: admin.id, verifiedAt: new Date(), verifiedById: admin.id })) });
    all[kind] = eps.map((e) => e.id);
    created.endpoints.push(...eps.map((e) => e.id));
  }
  // One rotation staged 25 hours ago and never acknowledged, named to sort AFTER the 1,100 that will be pending.
  const overdueId = `eprq${sfx}zoverdue`;
  await prisma.endpoint.create({ data: { id: overdueId, tenantId: tenant.id, customerId: A.id, name: 'RQ-z-overdue', hostname: 'RQ-z-overdue', platform: 'Windows', updateChannel: 'signed', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
  await prisma.rustdeskNode.create({ data: { id: `rq${sfx}zoverdue`, tenantId: tenant.id, endpointId: overdueId, rustdeskId: String(rid), permanentPassword: enc('rq-overdue'), agentSecretHash: sha('secret-overdue'), passwordDisclosedAt: hoursAgo(30), pendingPassword: enc('rq-overdue-next'), pendingPasswordAt: hoursAgo(25), rotationRequestedAt: hoursAgo(25) } });
  created.endpoints.push(overdueId);
  const total = created.endpoints.length;
  const dueIds = [...all.offline, ...all.due];
  const never = [...all.linux, ...all.macos, ...all.acked, ...all.nosecret, ...all.archived, ...all.msa, ...all.notdue, ...all.off, ...all.paused];
  check(total === 3001 && dueIds.length === 1100 && never.length === 1895, `${total} computers: ${dueIds.length} due (100 offline), 5 that fail, ${never.length} never to be staged, 1 overdue`);

  // The 0.194 selection, against the same rows: the 200 oldest releases with its where, then its filters.
  const old = await prisma.rustdeskNode.findMany({
    where: { passwordDisclosedAt: { not: null, lte: hoursAgo(1) }, pendingPassword: null, agentSecretHash: { not: null },
      endpoint: { status: { not: 'ARCHIVED' }, tenantId: { not: null }, customerId: { not: null }, msaManaged: null, id: { in: created.endpoints } } },
    select: { endpointId: true }, orderBy: { passwordDisclosedAt: 'asc' }, take: 200,
  });
  const dueSet = new Set([...dueIds, ...all.failing]);
  check(old.length === 200 && old.filter((n) => dueSet.has(n.endpointId)).length === 0,
    "0.194's selection (200 oldest, then filtered) would read only computers it never stages: every due one starved", `${old.filter((n) => dueSet.has(n.endpointId)).length} due among ${old.length}`);

  // Refuse the failing five's audit rows, so their staging is taken back and throws.
  const failIds = all.failing.map((x) => `'${x}'`).join(',');
  await prisma.$executeRawUnsafe(`CREATE OR REPLACE FUNCTION ${FN}() RETURNS trigger AS $$ BEGIN IF NEW."action"::text = 'ENDPOINT_CREDENTIAL_ROTATION_STAGED' AND NEW."resourceId" IN (${failIds}) THEN RAISE EXCEPTION 'e2e: audit unavailable'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`);
  await prisma.$executeRawUnsafe(`CREATE TRIGGER ${FN} BEFORE INSERT ON "ActivityLog" FOR EACH ROW EXECUTE FUNCTION ${FN}()`);

  await prisma.rotateAfterUseSweep.updateMany({ where: { id: 'rotate_after_use' }, data: { leaseOwner: null, leaseUntil: null } });
  const s0 = await sweepRow();
  const nodesInDb = await prisma.rustdeskNode.count();
  const bound = Q.passesToVisit(nodesInDb);

  section('Two API instances sweep the same database');
  for (const port of PORTS) {
    const api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: { ...env, PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
    api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
    apis.push(api);
  }
  // Watch one failing computer's job from the start: every attempt, its state and its back-off.
  const target = all.failing[0];
  const seen = new Map();
  let watching = true;
  const watcher = (async () => {
    while (watching) {
      const j = await prisma.rotateAfterUseJob.findUnique({ where: { endpointId: target } }).catch(() => null);
      if (j?.lastAttemptAt && !seen.has(j.attempts)) seen.set(j.attempts, { next: j.nextAttemptAt ? j.nextAttemptAt.getTime() - j.lastAttemptAt.getTime() : null, state: j.state });
      await sleep(100);
    }
  })();
  await Promise.all(PORTS.map((p, i) => waitUp(p, apis[i])));
  check(true, `both up (${PORTS.join(', ')}), the sweep every second; passesToVisit(${nodesInDb} nodes) = ${bound}`);

  section('Fair: every due computer is staged, within the bound, exactly once');
  const pendingDue = () => prisma.rustdeskNode.count({ where: { endpointId: { in: dueIds }, pendingPassword: { not: null } } });
  const t0 = Date.now();
  await waitFor(async () => (await pendingDue()) === dueIds.length, 300_000, 500);
  const s1 = await sweepRow();
  const n1 = await pendingDue();
  check(n1 === dueIds.length, `all ${dueIds.length} due computers (1,000 online, 100 offline) staged, in ${Math.round((Date.now() - t0) / 1000)} s`, `${n1} staged`);
  check(s1.passes - s0.passes <= bound, `within ${bound} passes of the shared cursor (took ${s1.passes - s0.passes})`, `${s1.passes - s0.passes} passes`);
  check((await prisma.rustdeskNode.count({ where: { endpointId: { in: never }, pendingPassword: { not: null } } })) === 0, 'none of the 1,895 that must never be staged was (Linux, macOS, acknowledged, no secret, archived, MSA, not due, off, paused)');
  const audits = await stagedAudit(dueIds);
  check(audits.length === dueIds.length && audits.every((a) => a._count._all === 1), 'two instances, one audit row per computer: none staged twice', `${audits.length} computers, counts ${[...new Set(audits.map((a) => a._count._all))]}`);
  const jobs = await prisma.rotateAfterUseJob.groupBy({ by: ['state'], where: { endpointId: { in: dueIds } }, _count: { _all: true } });
  check(jobs.length === 1 && jobs[0].state === 'staged' && jobs[0]._count._all === dueIds.length, 'each has a job row: staged, with the time and the attempt', JSON.stringify(jobs));
  const ranBoth = apis.filter((a) => /rotate after use: \d+ rotation\(s\) staged/.test(a.log)).length;
  console.log(`      (instances that staged: ${ranBoth} of 2; passes ${s1.passes - s0.passes})`);
  const wrapped = await waitFor(async () => { const s = await sweepRow(); return s.wraps > s0.wraps ? s : null; }, 30_000);
  check(!!wrapped && !!wrapped.lastWrapAt && wrapped.cursor.length >= 0, 'the cursor reaches the end and wraps to the start', JSON.stringify(wrapped && { wraps: wrapped.wraps, cursor: wrapped.cursor }));
  const held = await prisma.rotateAfterUseJob.count({ where: { endpointId: { in: all.paused }, state: 'held' } });
  check(held === all.paused.length, 'the 300 under a remote pause are recorded as held, not staged', `${held}`);

  section('Retries back off, stop at the bound, and are reported as failed');
  const doneFailing = await waitFor(async () => {
    const js = await prisma.rotateAfterUseJob.findMany({ where: { endpointId: { in: all.failing } } });
    return js.length === 5 && js.every((x) => x.state === 'failed');
  }, 90_000, 200);
  await sleep(300);
  watching = false;
  await watcher;
  const series = [...seen.entries()].sort((a, b) => a[0] - b[0]);
  check(doneFailing, 'all five given up (failed) after their attempts', JSON.stringify(series));
  check(JSON.stringify(series.map(([n, v]) => [n, v.state, v.next])) === JSON.stringify([[1, 'retrying', 1000], [2, 'retrying', 2000], [3, 'retrying', 4000], [4, 'retrying', 8000], [5, 'failed', null]]),
    'the back-off doubles (1, 2, 4, 8 s with the test base) and the fifth failure is the last', JSON.stringify(series));
  const fj = await prisma.rotateAfterUseJob.findMany({ where: { endpointId: { in: all.failing } } });
  check(fj.every((j) => j.attempts === 5 && j.nextAttemptAt === null && /audit log could not be written/.test(j.lastError ?? '') && (j.lastError ?? '').length <= 200),
    'each: 5 attempts, no next attempt, the last error recorded (bounded): the audit log could not be written', JSON.stringify(fj.map((j) => [j.attempts, j.lastError])));
  const stamp = fj.map((j) => j.lastAttemptAt.getTime()).join();
  await sleep(10_000);
  const fj2 = await prisma.rotateAfterUseJob.findMany({ where: { endpointId: { in: all.failing } } });
  check(fj2.map((j) => j.lastAttemptAt.getTime()).join() === stamp && fj2.every((j) => j.attempts === 5), 'ten seconds later: not tried again');
  check((await prisma.rustdeskNode.count({ where: { endpointId: { in: all.failing }, pendingPassword: { not: null } } })) === 0, '…and nothing is left staged for them (each staging was taken back)');

  section('Reporting: counts, not just staged; the work queue');
  const S = { admin: await login(admin.email) };
  let r = await req('GET', `/remote-access/policy?businessId=${A.id}`, { s: S.admin });
  const qa = r.data?.rotationQueue;
  check(r.status === 200 && qa?.pending === dueIds.length + 1 && qa.overdue === 1 && qa.failed === 5 && qa.retrying === 0 && qa.held === 0 && qa.enabled === true && !!qa.lastRunAt,
    `customer Due: ${dueIds.length + 1} pending (one overdue), 5 failed, none retrying or held`, msg(r));
  check(!!qa?.lastPass && qa.lastPass.passes >= s1.passes && qa.lastPass.wraps >= 1, "a Platform Admin also sees the last pass's server-wide counts", JSON.stringify(qa?.lastPass));
  r = await req('GET', `/remote-access/policy?businessId=${P.id}`, { s: S.admin });
  check(r.status === 200 && r.data?.rotationQueue?.held === 300 && r.data.rotationQueue.pending === 0, 'customer Paused: 300 held, none pending', msg(r));
  r = await req('GET', '/dashboard/overview', { s: S.admin, business: A.id });
  const items = r.data?.queue?.items ?? [];
  const rot = items.find((i) => i.key === `rotation:${overdueId}`);
  check(r.status === 200 && !!rot && rot.kind === 'rotation_overdue',
    'the work queue lists the overdue rotation, behind 1,100 pending ones that sort ahead of it by name (before 0.205 it was cut off at 1,000)', msg(r).slice(0, 300));
  const failedItems = items.filter((i) => i.key.startsWith('rotation-failed:'));
  check(failedItems.length === 5 && failedItems.every((i) => i.kind === 'rotation_overdue' && /automatic password rotation failed/.test(i.title) && /5 times/.test(i.reason) && /still works/.test(i.reason)),
    'and each failed rotation after use, as an overdue rotation that says it stopped trying', JSON.stringify(failedItems.slice(0, 1)));
  check(!items.some((i) => i.kind === 'rotation_overdue' && all.due.includes(i.device?.id)), 'a pending rotation that is not overdue is not on the queue');

  section('One instance at a time: the lease');
  const rearm = all.due.slice(0, 50);
  await prisma.rotateAfterUseSweep.updateMany({ where: { id: 'rotate_after_use' }, data: { leaseOwner: 'e2e-other-instance', leaseUntil: new Date(Date.now() + 600_000) } });
  await sleep(1500); // let a pass already running finish
  await prisma.rotateAfterUseSweep.updateMany({ where: { id: 'rotate_after_use' }, data: { leaseOwner: 'e2e-other-instance', leaseUntil: new Date(Date.now() + 600_000) } });
  // Acknowledged three hours ago, released again two hours ago: due again.
  await prisma.rustdeskNode.updateMany({ where: { endpointId: { in: rearm } }, data: { pendingPassword: null, pendingPasswordAt: null, rotationAckAt: hoursAgo(3), passwordDisclosedAt: hoursAgo(2) } });
  const passesHeld = (await sweepRow()).passes;
  await sleep(5000);
  check((await prisma.rustdeskNode.count({ where: { endpointId: { in: rearm }, pendingPassword: { not: null } } })) === 0 && (await sweepRow()).passes === passesHeld,
    'another owner holds the lease: for five seconds neither instance sweeps or stages anything');
  await prisma.rotateAfterUseSweep.updateMany({ where: { id: 'rotate_after_use' }, data: { leaseUntil: new Date(Date.now() - 1000) } });
  const rearmed = await waitFor(async () => (await prisma.rustdeskNode.count({ where: { endpointId: { in: rearm }, pendingPassword: { not: null } } })) === rearm.length, 30_000);
  check(rearmed, 'its lease runs out: an instance takes it over and stages the 50 released again');
  const a2 = await stagedAudit(rearm);
  check(a2.every((a) => a._count._all === 2), '…each once more (two audit rows each: the first release, then this one)', JSON.stringify([...new Set(a2.map((a) => a._count._all))]));
  const s2 = await sweepRow();
  check(s2.leaseOwner === null || s2.leaseOwner !== 'e2e-other-instance', 'the lease is an instance\'s own, or free between passes', s2.leaseOwner ?? 'free');
  check(!apis.some((a) => a.log.includes('rq-k') || /rq-rq/.test(a.log)), 'no password appears in either API log');
}

let crashed = null;
try { await main(); }
catch (e) { crashed = e; console.error('\n\x1b[31mcrashed:\x1b[0m', e?.stack ?? e); for (const a of apis) console.error(a.log.slice(-2000)); }
finally {
  try {
    for (const a of apis) a.kill('SIGTERM');
    await sleep(800);
    await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${FN} ON "ActivityLog"`).catch(() => {});
    await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS ${FN}()`).catch(() => {});
    await prisma.rotateAfterUseSweep.updateMany({ where: { id: 'rotate_after_use' }, data: { leaseOwner: null, leaseUntil: null, cursor: '' } });
    const ids = created.endpoints;
    await prisma.containmentPause.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
    await prisma.msaManagedComputer.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.rotateAfterUseJob.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('cleanup endpoints:', e.message));
    await prisma.remoteAccessPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => {});
    await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } }).catch(() => {});
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('cleanup users:', e.message));
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('cleanup businesses:', e.message));
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}
console.log(`\n${fail ? '\x1b[31m✗' : '\x1b[32m✓'} ${pass} passed, ${fail} failed\x1b[0m`);
if (failures.length) for (const f of failures) console.log('  - ' + f);
process.exit(fail || crashed ? 1 : 0);
