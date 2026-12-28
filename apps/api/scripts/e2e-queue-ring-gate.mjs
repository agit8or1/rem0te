#!/usr/bin/env node
/**
 * End-to-end proof of a gate-blocked pilot ring in Work on next (0.182,
 * roadmap ux.queue-ring-gate-e2e; §156 / §172; docs/technician-guide.md).
 *
 * 0.165's e2e-work-queue.mjs seeds a paused deployment only. This drives the
 * other case through the real API: an ACTIVE canary deployment whose pilot
 * ring ran, and whose gate (evaluateRingGate, shared with the approval
 * signer) refuses the next ring. Each fixture is a ring-0 plan with its
 * targets, their results and the computers' scans, written as the actions
 * service and the inventory write them:
 *
 *   - too_many_failures, canary_not_effective, canary_proved_nothing and
 *     unreconciled are each one queue row naming the pilot, its reason in the
 *     gate's own words, the deployment's devices, its creator and the scan's
 *     age as evidence;
 *   - a pilot still soaking, a pilot that passed, a deployment whose next ring
 *     was already requested, an all-at-once deployment and one still in
 *     progress are not rows (waiting opens them, or nothing is held);
 *   - the deployment page reads the same gate (same reason and words), and
 *     asking for ring 1 is refused with RING_GATE;
 *   - who: the creator's own customer's Business Owner and a Platform Admin
 *     see the row; another customer's owner, a Business User and a technician
 *     of that customer do not;
 *   - reading the queue writes nothing: no deployment is paused or completed
 *     by it and no audit row is written. Only the deployment page's own lazy
 *     rule pauses the failed one, and the queue then shows it as paused;
 *   - 0.306 (pm.windows-ring-suspension-sweep): with the patch policy sweep
 *     on, every failed deployment nobody opened is suspended, audited once
 *     (a read racing the sweep too), and the holding gates stay ACTIVE.
 *
 * Self-starting: its own API from dist/ on QUEUE_RING_API_PORT (4575;
 * 4576 reserved) against DATABASE_URL, which must name a scratch/test
 * database, with every sweep off (the patch policy sweep on for the last section). Fixtures are namespaced and removed.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=…/rem0te_scratch_test node scripts/e2e-queue-ring-gate.mjs
 *
 * FIXTURE-TESTED, not a real fleet: no agent ran these plans.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.QUEUE_RING_API_PORT ?? 4575);
if ([3000, 3001, 3201, 3202, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'queue-ring-gate-e2e-password-1';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const eq = (got, want, n) => check(JSON.stringify(got) === JSON.stringify(want), n, `got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const hex = () => randomBytes(16).toString('hex');
const ago = (ms) => new Date(Date.now() - ms);
const MIN = 60_000, H = 60 * MIN;

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  // Nothing may move the fixtures while the queue is read.
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', ENDPOINT_STALE_SWEEP: 'off', STALE_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', AUTO_MIGRATION_SWEEP: 'off', AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
  REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, business, body } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${typeof r.body === 'string' ? r.body.slice(0, 300) : JSON.stringify(r.body).slice(0, 300)}`;

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Hazel (A) and Rowan (B), nine canary deployments');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RG Hazel ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RG Rowan ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `rg-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RG', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), userA = await mkUser('user-a'), tech = await mkUser('tech-a');
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: ownerB.id, tenantId: tenant.id, customerId: B.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: userA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: ['computers:view', 'monitoring:alerts'] } });

  const mkEp = (biz, name) => prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: biz.id, name: `${name}-${sfx}`, hostname: `${name}-${sfx}`, platform: 'Windows 11 Pro', agentVersion: '0.181.0',
    status: 'ACTIVE', isOnline: true, isManaged: true, lastSeenAt: new Date(),
  } });
  const upd = { updateId: randomUUID(), revision: 1, kb: 'KB5099001', title: `Fixture cumulative update ${sfx}`, className: 'Security Updates', severity: 'Critical' };
  const key = { updateId: upd.updateId, revision: upd.revision };
  const posture = (scannedAt, { offered = false, installed = false, reboot = false } = {}) => ({
    schema: 'rem0te-patch-posture/1', scannedAt: scannedAt.toISOString(),
    updates: offered ? [{ ...key, kb: upd.kb, title: upd.title, classification: '0fa1201d-4330-4fa8-8ae9-b877473b6441', downloaded: false, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 1000 }] : [],
    history: installed ? [{ ...key, kb: upd.kb, title: upd.title, result: 'succeeded', operation: 'install', date: scannedAt.toISOString() }] : [],
    reboot: { pending: reboot, sources: reboot ? ['windows_update'] : [] }, managers: [], autoUpdate: 'enabled',
  });

  /**
   * One canary deployment: a pilot computer and two later ones, the pilot's
   * ring-0 plan with one target in `target`, its result and the pilot's scan.
   */
  const mkDep = async (biz, owner, tag, { target, result, resultAt, scan, staging = 'canary', soakHours = 1, ring1 = false, jobStatus = 'SUCCEEDED' }) => {
    const pilot = await mkEp(biz, `RG-${tag}-P`), r1 = await mkEp(biz, `RG-${tag}-1`), r2 = await mkEp(biz, `RG-${tag}-2`);
    if (scan) await prisma.endpointInventory.create({ data: { endpointId: pilot.id, patchPosture: scan, patchScannedAt: new Date(scan.scannedAt) } });
    const d = await prisma.patchDeployment.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name: `RG ${tag} ${sfx}`, updates: [upd], rings: [{ endpointIds: [pilot.id] }, { endpointIds: [r1.id, r2.id] }],
      staging, soakHours, failureThreshold: 0, status: 'ACTIVE', createdById: owner.id, createdAt: ago(6 * H),
    } });
    const job = async (ring, eps, status, t) => {
      const id = hex();
      await prisma.actionJob.create({ data: {
        id, tenantId: tenant.id, customerId: biz.id, endpointId: eps[0].id, actionId: 'windows.update.install', actionVersion: 1,
        params: { updates: [key], reboot: 'never' }, reason: `${d.name} — ring ${ring}: fixture`, origin: 'technician', via: 'portal', requestedById: owner.id,
        status, risk: 'high', approvalsRequired: 1, customerSignoff: false, notBefore: ago(5 * H), notAfter: new Date(Date.now() + 3 * H),
        plan: {}, digest: hex(), approvalUrl: 'https://approve.example.com/x', deploymentId: d.id, ring, createdAt: ago(5 * H - ring * MIN),
        targets: { create: eps.map((e) => ({ endpointId: e.id, ...t })) },
      } });
      return id;
    };
    await job(0, [pilot], jobStatus, { status: target, result, resultAt });
    if (ring1) await job(1, [r1, r2], 'AWAITING_APPROVAL', { status: 'PENDING' });
    return { d, pilot };
  };
  const ok = (state) => ({ outcome: 'succeeded', updates: [{ ...key, state }] });
  const D = {
    failed: await mkDep(A, ownerA, 'FAIL', { target: 'FAILED', result: { outcome: 'failed', updates: [{ ...key, state: 'failed', hresult: '0x80240022' }] }, resultAt: ago(3 * H), scan: posture(ago(2 * H), { offered: true }) }),
    restart: await mkDep(A, ownerA, 'RST', { target: 'SUCCEEDED', result: ok('restart_required'), resultAt: ago(3 * H), scan: posture(ago(4 * H), { offered: true }) }),
    nothing: await mkDep(A, ownerA, 'NOP', { target: 'SUCCEEDED', result: ok('not_offered'), resultAt: ago(3 * H), scan: posture(ago(2 * H)) }),
    unknown: await mkDep(A, ownerA, 'UNK', { target: 'UNKNOWN', result: null, resultAt: null, scan: null }),
    soaking: await mkDep(A, ownerA, 'SOAK', { target: 'SUCCEEDED', result: ok('installed'), resultAt: ago(30 * MIN), scan: posture(ago(10 * MIN), { installed: true }), soakHours: 24 }),
    passed: await mkDep(A, ownerA, 'PASS', { target: 'SUCCEEDED', result: ok('installed'), resultAt: ago(3 * H), scan: posture(ago(2 * H), { installed: true }), soakHours: 1 }),
    next: await mkDep(A, ownerA, 'NEXT', { target: 'FAILED', result: { outcome: 'failed', updates: [{ ...key, state: 'failed' }] }, resultAt: ago(3 * H), scan: posture(ago(2 * H), { offered: true }), ring1: true }),
    allAtOnce: await mkDep(A, ownerA, 'NONE', { target: 'FAILED', result: { outcome: 'failed', updates: [{ ...key, state: 'failed' }] }, resultAt: ago(3 * H), scan: posture(ago(2 * H), { offered: true }), staging: 'none' }),
    running: await mkDep(A, ownerA, 'RUN', { target: 'DISPATCHED', result: null, resultAt: null, scan: null, jobStatus: 'DISPATCHED' }),
    otherB: await mkDep(B, ownerB, 'BFAIL', { target: 'FAILED', result: { outcome: 'failed', updates: [{ ...key, state: 'failed' }] }, resultAt: ago(3 * H), scan: posture(ago(2 * H), { offered: true }) }),
  };
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view', 'monitoring:alerts'], endpointIds: [D.failed.pilot.id] } });
  check(true, `${Object.keys(D).length} deployments, ${Object.keys(D).length * 3} computers, five people`);

  startApi();
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), userA: await login(userA.email), tech: await login(tech.email) };
  const auditBefore = await prisma.activityLog.count();
  const queue = async (s, business) => {
    const r = await req('GET', '/dashboard/overview', { s, business });
    return { r, rings: (r.data?.queue?.items ?? []).filter((i) => i.kind === 'ring_blocked') };
  };
  const rowOf = (rings, x) => rings.find((i) => i.key === `ring:${x.d.id}`);

  section('A gate-blocked pilot ring is one row, in the gate\'s own words');
  let { r, rings } = await queue(S.ownerA);
  check(r.status === 200, 'the owner reads the queue', msg(r));
  const want = { failed: 'failed; the threshold is 0', restart: 'has not confirmed 1 update(s) took effect', nothing: 'proves nothing', unknown: 'uncertain outcome' };
  for (const [k, words] of Object.entries(want)) {
    const row = rowOf(rings, D[k]);
    check(!!row && row.title === `Patch deployment "${D[k].d.name}": pilot not passing` && row.reason.includes(words) && row.reason.includes('The later rings (3 devices in all) wait'),
      `${k}: "pilot not passing", the gate's reason ("${words}") and the waiting rings`, JSON.stringify(row));
    check(row?.affected === 3 && row.severity === 'warning' && row.next?.label === 'Open the deployment' && row.next?.href === `/patching/${D[k].d.id}` && /owner-a/.test(row.owner?.name ?? ''),
      `${k}: its three devices, a warning, "Open the deployment", its creator as owner`, JSON.stringify(row));
  }
  check(['fresh', 'stale'].includes(rowOf(rings, D.failed)?.evidence?.state) && rowOf(rings, D.unknown)?.evidence && rowOf(rings, D.unknown).evidence.state !== 'fresh',
    'the evidence is the pilot\'s scan: a scan two hours old for the failure, and none (never "fresh") for the unreconciled one', JSON.stringify([rowOf(rings, D.failed)?.evidence, rowOf(rings, D.unknown)?.evidence]));
  for (const k of ['soaking', 'passed', 'next', 'allAtOnce', 'running', 'otherB']) check(!rowOf(rings, D[k]), `${k}: not a row`, JSON.stringify(rowOf(rings, D[k])));
  eq(rings.map((i) => i.key).sort(), ['failed', 'restart', 'nothing', 'unknown'].map((k) => `ring:${D[k].d.id}`).sort(), 'exactly the four blocked pilots');

  section('The deployment page reads the same gate');
  r = await req('GET', `/patching/deployments/${D.restart.d.id}`, { s: S.ownerA });
  const g0 = r.data?.rings?.[0]?.gate;
  check(r.status === 200 && g0?.reason === 'canary_not_effective' && rowOf(rings, D.restart)?.reason.startsWith(g0.detail), 'canary_not_effective: the page\'s gate reason and words are the row\'s', `${msg(r)} ${JSON.stringify(g0)}`);
  r = await req('GET', `/patching/deployments/${D.nothing.d.id}`, { s: S.ownerA });
  check(r.data?.rings?.[0]?.gate?.reason === 'canary_proved_nothing', 'canary_proved_nothing on the page', JSON.stringify(r.data?.rings?.[0]?.gate));
  r = await req('GET', `/patching/deployments/${D.unknown.d.id}`, { s: S.ownerA });
  check(r.data?.rings?.[0]?.gate?.reason === 'unreconciled', 'unreconciled on the page', JSON.stringify(r.data?.rings?.[0]?.gate));
  r = await req('GET', `/patching/deployments/${D.soaking.d.id}`, { s: S.ownerA });
  check(r.data?.rings?.[0]?.gate?.reason === 'soaking', 'the soaking pilot is soaking on the page (waiting opens it, so it is no row)', JSON.stringify(r.data?.rings?.[0]?.gate));
  r = await req('POST', `/patching/deployments/${D.restart.d.id}/rings/1/request`, { s: S.ownerA, body: { reason: 'try the next ring anyway' } });
  check(r.status === 409 && r.body?.code === 'RING_GATE', 'asking for ring 1 behind the blocked pilot is refused (RING_GATE)', msg(r));

  section('Who sees it');
  ({ rings } = await queue(S.admin));
  check(rowOf(rings, D.failed) && rowOf(rings, D.otherB), 'a Platform Admin sees both customers\' blocked pilots', JSON.stringify(rings.map((i) => i.key)));
  ({ r, rings } = await queue(S.ownerB));
  check(r.status === 200 && rowOf(rings, D.otherB) && !rings.some((i) => i.business?.id === A.id) && !r.text.includes(D.failed.d.name), 'another customer\'s owner sees only their own', JSON.stringify(rings.map((i) => i.key)));
  ({ r, rings } = await queue(S.userA));
  check(r.status === 200 && rings.length === 0, 'a Business User of A sees no ring row (only who may manage a deployment does)', JSON.stringify(rings.map((i) => i.key)));
  ({ r, rings } = await queue(S.tech, A.id));
  check(r.status === 200 && rings.length === 0, 'a technician assigned to the failed pilot sees no ring row', `${msg(r)} ${JSON.stringify(rings.map((i) => i.key))}`);

  section('Reading the queue writes nothing; the page\'s own rule pauses a failure');
  const statuses = await prisma.patchDeployment.findMany({ where: { id: { in: [D.failed.d.id, D.next.d.id, D.otherB.d.id, D.passed.d.id] } }, select: { id: true, status: true } });
  check(statuses.every((x) => x.status === 'ACTIVE'), 'every deployment the queue read is still ACTIVE: the queue never applies the page\'s lazy pause or completion', JSON.stringify(statuses));
  // The deployment pages read above wrote nothing either (none of them tripped or completed); the requestRing refusal wrote nothing.
  eq(await prisma.activityLog.count({ where: { createdAt: { gte: ago(10 * MIN) }, action: 'PATCH_DEPLOYMENT_UPDATED', resourceId: { in: Object.values(D).map((x) => x.d.id) } } }), 0, 'no deployment change was audited by reading');
  check((await prisma.activityLog.count()) >= auditBefore, 'the audit log only grows');
  r = await req('GET', `/patching/deployments/${D.failed.d.id}`, { s: S.ownerA });
  check(r.status === 200 && r.data?.status === 'PAUSED' && /failed; the threshold is 0/.test(r.data?.pausedReason ?? ''), 'opening the failed deployment pauses it, as the page always has', msg(r));
  ({ rings } = await queue(S.ownerA));
  const paused = rowOf(rings, D.failed);
  check(paused?.title === `Patch deployment "${D.failed.d.name}" paused` && paused.next?.label === 'Review and resume' && paused.reason.includes('failed; the threshold is 0'),
    'the queue then shows it as paused, "Review and resume", with the pause\'s reason', JSON.stringify(paused));

  // 0.306 (pm.windows-ring-suspension-sweep): the patch policy sweep applies the same rule to deployments nobody opens.
  section('The patch policy sweep suspends a failed deployment nobody opened, once (0.306)');
  const race = await mkDep(A, ownerA, 'RACE', { target: 'FAILED', result: { outcome: 'failed', updates: [{ ...key, state: 'failed' }] }, resultAt: ago(3 * H), scan: posture(ago(2 * H), { offered: true }) });
  await stopApi();
  apiEnv.PATCH_POLICY_SWEEP = 'on'; apiEnv.PATCH_POLICY_SWEEP_SECONDS = '2';
  startApi();
  await waitUp();
  // A read of the RACE deployment lands while the sweep may be applying it: one change, one audit row.
  await Promise.all([1, 2, 3].map(() => req('GET', `/patching/deployments/${race.d.id}`, { s: S.ownerA })));
  const unread = [D.otherB, D.next, D.allAtOnce];
  let st = [];
  for (let i = 0; i < 40; i++) {
    st = await prisma.patchDeployment.findMany({ where: { id: { in: unread.map((x) => x.d.id) } }, select: { id: true, status: true, pausedReason: true } });
    if (st.every((x) => x.status === 'PAUSED')) break;
    await sleep(500);
  }
  check(st.length === 3 && st.every((x) => x.status === 'PAUSED' && /threshold is 0/.test(x.pausedReason ?? '')), 'past the threshold and never opened (another customer\'s, one with ring 1 requested, an all-at-once one): each is suspended by the sweep, with the gate\'s reason', JSON.stringify(st));
  await sleep(4500); // two more passes: nothing is applied twice
  const audits = await prisma.activityLog.findMany({ where: { action: 'PATCH_DEPLOYMENT_UPDATED', resourceId: { in: [...unread, race, D.failed].map((x) => x.d.id) } }, select: { resourceId: true, metadata: true } });
  const per = (x) => audits.filter((a) => a.resourceId === x.d.id);
  check(unread.every((x) => per(x).length === 1 && per(x)[0].metadata?.status === 'PAUSED' && per(x)[0].metadata?.automatic === true), 'each suspension is audited once, marked automatic, over several sweeps', JSON.stringify(audits));
  check(per(race).length === 1 && (await prisma.patchDeployment.findUnique({ where: { id: race.d.id } }))?.status === 'PAUSED', 'reads racing the sweep: suspended and audited once', JSON.stringify(per(race)));
  check(per(D.failed).length === 1, 'the deployment the page paused before is not audited again by the sweep', JSON.stringify(per(D.failed)));
  const still = await prisma.patchDeployment.findMany({ where: { id: { in: ['restart', 'nothing', 'unknown', 'soaking', 'passed', 'running'].map((k) => D[k].d.id) } }, select: { status: true } });
  check(still.every((x) => x.status === 'ACTIVE'), 'a gate that holds without failing (not effective, proved nothing, unreconciled, soaking, passed with rings left, in progress) is left ACTIVE', JSON.stringify(still));
  ({ rings } = await queue(S.admin));
  check(rowOf(rings, D.otherB)?.title === `Patch deployment "${D.otherB.d.name}" paused` && rowOf(rings, D.otherB)?.next?.label === 'Review and resume', 'the work queue shows the swept deployment paused, unread', JSON.stringify(rowOf(rings, D.otherB)));
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    await prisma.actionJob.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.patchDeployment.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
