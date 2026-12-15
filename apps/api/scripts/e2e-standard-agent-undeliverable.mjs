#!/usr/bin/env node
/**
 * End-to-end proof of §205 (0.210, sec.standard-agent-undeliverable-staging):
 * work that can never reach a read-only standard agent is not staged for it,
 * and what is already staged on one is said to be "not delivered", never
 * pending. Against a scratch API this suite starts itself, WITHOUT the test
 * switch (LEGACY_AGENT_CODE_TEST), in Signed only with no portal migration
 * and no repository, so the standard-agent gate withholds:
 *
 *   - a staged rollout skips a standard computer at creation with the reason
 *     `standard_agent_read_only`, and still dispatches to a signed one (its
 *     heartbeat is handed the rollout's nonce);
 *   - a rollout job already open on a standard computer is labelled not
 *     delivered in the rollout view before anything happens, and is skipped
 *     (with a `not_delivered` event and one STAGED_WORK_NOT_DELIVERABLE audit
 *     row) by its heartbeat, by Start, and by the minute sweep for a computer
 *     that is offline; the heartbeat hands it nothing;
 *   - the bulk RustDesk update (Updates page and the device list's bulk
 *     action) stages nothing for a standard computer and names it, per
 *     computer, as not delivered; the signed one is staged;
 *   - work staged before 0.210 on a standard computer (a RustDesk update, a
 *     reinstall, a rotation) is labelled not delivered on the device page,
 *     the Updates page and the pending-rotations list; its heartbeat records
 *     no reinstall as dispatched and hands out no rotation;
 *   - bulk rotation of disclosed passwords stages the signed computer, names
 *     the standard one as not delivered, and leaves its password unrotated
 *     and still listed as exposed (never "rotated");
 *   - offboarding lists the standard computer as not rotatable, records it
 *     as not staged (not an error), keeps the rotation step pending, and a
 *     case whose rotation was staged on a standard computer reads "not
 *     delivered", never "pending" or "confirmed".
 *
 * Nothing runs on a real Windows computer: the heartbeats are synthetic.
 *
 * Port 4904 (the API); 4905 reserved. Scratch or test database only.
 *
 * Run:  DATABASE_URL=…/rem0te_…_scratch node scripts/e2e-standard-agent-undeliverable.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.STANDARD_UNDELIVERABLE_API_PORT ?? 4904);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const VERSION_FILE = path.resolve(here, '..', '..', '..', 'version.json');
const SERVER_VERSION = JSON.parse(readFileSync(VERSION_FILE, 'utf8')).version;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'standard-undeliverable-e2e-123';
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const NOT_DELIVERED = /Not delivered: standard agent, migrate to the signed agent/;

// ── The API: no LEGACY_AGENT_CODE_TEST and no repository, whatever the caller exported ──
const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  PUBLIC_API_URL: 'https://portal.scratch.example.com',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE,
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
  RETENTION_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', ROTATE_AFTER_USE_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', TRAY_SWEEP: 'off',
};
delete env.LEGACY_AGENT_CODE_TEST;
delete env.UPDATE_REPO_DIR;
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function waitUp() {
  for (let i = 0; i < 180; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(30);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body === undefined ? undefined : J(body) });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await req('POST', '/auth/login', { s, body: { email, password: PW } });
  const m = r.setCookie.match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${r.text.slice(0, 200)}`);
  s.cookie = `access_token=${m[1]}`;
  const u = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const st = u.setCookie.match(/step_up=([^;]+)/);
  if (u.status !== 200 || !st) throw new Error(`step-up ${email}: ${u.status}`);
  s.stepUp = st[1];
  return s;
}
const data = (r) => r.body?.data ?? r.body;
const msg = (r) => `${r.status} ${r.text.slice(0, 240)}`;

const created = { users: [], endpoints: [], business: null, rollouts: [], cases: [] };
let saved = null;

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const T = tenant.id;
  saved = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { updateTrustMode: true, legacyPortalMigration: true, legacyRetiredAt: true, rustdeskPinnedVersion: true } });
  // Signed only, no portal migration, no repository: the standard-agent gate withholds.
  // A pinned RustDesk version, so nothing asks GitHub for the latest.
  await prisma.platformSettings.upsert({
    where: { id: 'singleton' },
    update: { updateTrustMode: 'signed_only', legacyPortalMigration: false, legacyRetiredAt: null, rustdeskPinnedVersion: '1.4.6' },
    create: { id: 'singleton', updateTrustMode: 'signed_only', legacyPortalMigration: false, rustdeskPinnedVersion: '1.4.6' },
  });

  section('Fixtures (synthetic): a Platform Admin, a leaver, three standard computers and a signed one');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `sud-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SUD', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const leaver = await mkUser('leaver');
  const biz = await prisma.customer.create({ data: { tenantId: T, name: `SUD Lab ${sfx}` } });
  created.business = biz.id;
  const roleUser = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } });
  await prisma.membership.create({ data: { userId: leaver.id, tenantId: T, customerId: biz.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
  const mkEp = async (tag, { signed = false, online = true } = {}) => {
    const name = `SUD-${tag}-${sfx}`;
    const e = await prisma.endpoint.create({ data: {
      tenantId: T, customerId: biz.id, name, hostname: name, platform: 'Windows', status: 'ACTIVE', isOnline: online, isManaged: true,
      lastSeenAt: new Date(), accessMode: 'ASSIGNED_USERS',
      agentVersion: signed ? '0.199.0' : '0.198.1', updateChannel: signed ? 'signed' : 'legacy', ...(signed ? { signedSeenAt: new Date() } : {}),
    } });
    created.endpoints.push(e.id);
    const secret = randomBytes(16).toString('hex');
    const node = await prisma.rustdeskNode.create({ data: { tenantId: T, endpointId: e.id, rustdeskId: String(100000000 + ((Math.random() * 899999999) | 0)), agentSecretHash: sha(secret), version: '1.4.5' } });
    return { id: e.id, name, nodeId: node.id, rid: node.rustdeskId, secret };
  };
  const STD = await mkEp('STD');                       // standard, online
  const STD2 = await mkEp('STD2', { online: false });  // standard, offline (the minute sweep)
  const STD3 = await mkEp('STD3');                     // standard, with work staged before 0.210
  const SGN = await mkEp('SGN', { signed: true });     // signed
  check(true, `standard computers (0.198.1, legacy) and a signed one (0.199.0); the server is ${SERVER_VERSION}`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const A = await login(admin.email);

  const beat = (d, extra = {}) => req('POST', '/enrollment/heartbeat', { body: {
    rustdeskId: d.rid, agentSecret: d.secret, platform: 'Windows', hostname: d.name, rustdeskVersion: '1.4.5', rustdeskSessions: 0,
    cpuLoadPercent: 10, memoryTotalMb: 16384, memoryFreeMb: 8000, uptimeSeconds: 3600, loggedOnUser: '', ...extra,
  } });
  const stdBeat = (d) => beat(d, { agentVersion: '0.198.1' });
  const sgnBeat = () => beat(SGN, { updateChannel: 'signed', agentVersion: '0.199.0' });

  section('Staged rollout: a standard computer is skipped at creation, the signed one is dispatched');
  {
    const r = await req('POST', '/admin/rollouts', { s: A, body: {
      name: `SUD agent ${sfx}`, component: 'AGENT', targetVersion: SERVER_VERSION, endpointIds: [STD.id, SGN.id], deferOnUnknownSession: false, batchSize: 10,
    } });
    check(r.status < 300, 'the rollout is created', msg(r));
    const ro = data(r);
    created.rollouts.push(ro?.id);
    const jobs = await prisma.updateJob.findMany({ where: { rolloutId: ro?.id } });
    const stdJob = jobs.find((j) => j.endpointId === STD.id);
    const sgnJob = jobs.find((j) => j.endpointId === SGN.id);
    check(stdJob?.status === 'SKIPPED' && stdJob.failureReason === 'standard_agent_read_only', 'the standard computer: SKIPPED, standard_agent_read_only', J(stdJob));
    check(sgnJob?.status === 'REQUESTED', 'the signed computer: REQUESTED', J(sgnJob?.status));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'UPDATE_ROLLOUT_CREATED', resourceId: ro?.id } });
    check(audit?.metadata?.notDelivered === 1, 'UPDATE_ROLLOUT_CREATED counts it as not delivered', J(audit?.metadata));
    const det = data(await req('GET', `/admin/rollouts/${ro?.id}`, { s: A }));
    const dj = det?.jobs?.find((j) => j.endpointId === STD.id);
    check(dj?.notDelivered === true && NOT_DELIVERED.test(dj?.notDeliveredText ?? '') && det?.notDelivered === 1, 'the rollout view says "not delivered: standard agent, migrate to the signed agent"', J({ n: det?.notDelivered, t: dj?.notDeliveredText }));
    const st = await req('POST', `/admin/rollouts/${ro?.id}/start`, { s: A });
    check(st.status < 300, 'the rollout starts', msg(st));
    const hb = await sgnBeat();
    const d = data(hb);
    const after = await prisma.updateJob.findUnique({ where: { id: sgnJob?.id } });
    check(!!d?.reinstallAgent?.nonce && after?.status === 'DISPATCHED' && after.dispatchNonce === d.reinstallAgent.nonce,
      'the signed agent is still handed its rollout, unattended (DISPATCHED, by nonce)', J({ r: d?.reinstallAgent, s: after?.status, hb: hb.status }));
  }

  section('Rollout jobs already open on a standard computer');
  {
    // As a server before 0.210 left them: dispatched to a standard agent (then
    // dropped by the trust gate), and requested for an offline one.
    const mk = async (status, rows) => {
      const ro = await prisma.updateRollout.create({ data: {
        name: `SUD pre-0.210 ${status} ${sfx}`, component: 'AGENT', targetVersion: SERVER_VERSION, status, currentBatch: 1, batchSize: 10, startedAt: status === 'DRAFT' ? null : new Date(),
        deferOnUnknownSession: false, createdById: admin.id,
        jobs: { createMany: { data: rows.map((x) => ({ endpointId: x.ep.id, customerId: biz.id, batch: 1, status: x.status, ...(x.status === 'DISPATCHED' ? { dispatchNonce: randomBytes(9).toString('hex'), dispatchedAt: new Date(), attempts: 1 } : {}) })) } },
      } });
      created.rollouts.push(ro.id);
      return ro;
    };
    const R2 = await mk('RUNNING', [{ ep: STD, status: 'DISPATCHED' }]);
    const det = data(await req('GET', `/admin/rollouts/${R2.id}`, { s: A }));
    const dj = det?.jobs?.[0];
    check(dj?.status === 'DISPATCHED' && dj?.notDelivered === true, 'before anything runs, the view labels the dispatched job not delivered, not in flight', J({ s: dj?.status, n: dj?.notDelivered }));
    const hb = await stdBeat(STD);
    const d = data(hb);
    check((hb.status === 200 || hb.status === 201) && d?.reinstallAgent === null && d?.updateRustdesk === null, 'the standard heartbeat is accepted and handed nothing', msg(hb));
    const j2 = await prisma.updateJob.findFirst({ where: { rolloutId: R2.id } });
    check(j2?.status === 'SKIPPED' && j2.failureReason === 'standard_agent_read_only' && j2.dispatchNonce === null, 'its heartbeat moves the job to SKIPPED, standard_agent_read_only', J(j2));
    const ev = await prisma.updateJobEvent.findFirst({ where: { jobId: j2?.id, event: 'not_delivered' } });
    check(ev?.detail?.was === 'DISPATCHED', 'with a not_delivered event in its history', J(ev));
    const a2 = await prisma.activityLog.findFirst({ where: { action: 'STAGED_WORK_NOT_DELIVERABLE', resourceId: R2.id } });
    check(a2?.metadata?.reason === 'standard_agent_read_only' && (a2.metadata?.endpointIds ?? []).includes(STD.id), 'and one STAGED_WORK_NOT_DELIVERABLE audit row naming the computer', J(a2?.metadata));

    const R3 = await mk('DRAFT', [{ ep: STD3, status: 'REQUESTED' }, { ep: SGN, status: 'REQUESTED' }]);
    const st = await req('POST', `/admin/rollouts/${R3.id}/start`, { s: A });
    const j3 = await prisma.updateJob.findMany({ where: { rolloutId: R3.id } });
    check(st.status < 300 && j3.find((j) => j.endpointId === STD3.id)?.status === 'SKIPPED' && j3.find((j) => j.endpointId === SGN.id)?.status === 'REQUESTED',
      'Start skips the standard computer\'s job and keeps the signed one', J(j3.map((j) => [j.endpointId === SGN.id ? 'sgn' : 'std', j.status])));
    const a3 = await prisma.activityLog.findFirst({ where: { action: 'STAGED_WORK_NOT_DELIVERABLE', resourceId: R3.id } });
    check(a3?.actorId === admin.id, 'audited with the person who started it', J(a3));
    await prisma.updateJob.updateMany({ where: { rolloutId: R3.id, status: { notIn: ['SKIPPED'] } }, data: { status: 'CANCELED' } });

    const R4 = await mk('RUNNING', [{ ep: STD2, status: 'REQUESTED' }]);
    let j4 = null;
    for (let i = 0; i < 80; i++) { j4 = await prisma.updateJob.findFirst({ where: { rolloutId: R4.id } }); if (j4?.status === 'SKIPPED') break; await sleep(1000); }
    check(j4?.status === 'SKIPPED' && j4.failureReason === 'standard_agent_read_only', 'an offline standard computer\'s job is skipped by the minute sweep, without a heartbeat', J(j4));
    const a4 = await prisma.activityLog.findFirst({ where: { action: 'STAGED_WORK_NOT_DELIVERABLE', resourceId: R4.id } });
    check(!!a4 && a4.actorId === null, 'audited, by the system', J(a4));
  }

  section('Bulk RustDesk update: nothing staged for a standard computer, each one named');
  {
    const r = await req('POST', '/admin/update/rustdesk', { s: A, body: { endpointIds: [STD.id, SGN.id] } });
    const d = data(r);
    check(r.status === 200 && d?.requested === 1, 'one computer queued (the signed one)', msg(r));
    const nd = (d?.notDelivered ?? []).find((x) => x.endpointId === STD.id);
    check(nd?.reason === 'standard_agent_read_only' && NOT_DELIVERED.test(nd?.text ?? ''), 'the standard one is named, not delivered, with the reason', J(d?.notDelivered));
    check((await prisma.rustdeskNode.findUnique({ where: { id: STD.nodeId } })).updateRequestedAt === null, 'and nothing is staged on it');
    check(!!(await prisma.rustdeskNode.findUnique({ where: { id: SGN.nodeId } })).updateRequestedAt, 'the signed one is staged');
    check(!(await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_UPDATED', resourceId: STD.id, actorId: admin.id } })), 'no ENDPOINT_UPDATED for the standard one');
    const b = await req('POST', '/endpoints/bulk', { s: A, body: { action: 'client.update', endpointIds: [STD.id] } });
    const br = data(b)?.results?.[0];
    check(b.status === 200 && br?.ok === false && br.code === 'STANDARD_AGENT_READ_ONLY' && NOT_DELIVERED.test(br.reason ?? ''), 'the device list\'s bulk client update refuses it per computer, saying why', msg(b));
    check((await prisma.rustdeskNode.findUnique({ where: { id: STD.nodeId } })).updateRequestedAt === null, 'still nothing staged');
  }

  section('Work staged before 0.210 on a standard computer is labelled, never pending');
  {
    const sgnNode = await prisma.rustdeskNode.findUnique({ where: { id: SGN.nodeId } });
    await prisma.rustdeskNode.update({ where: { id: STD3.nodeId }, data: {
      pendingPassword: 'not-a-real-sealed-password', pendingPasswordAt: new Date(), rotationRequestedAt: new Date(), rotationDeliveredAt: null,
      reinstallRequestedAt: new Date(), reinstallDispatchedAt: null, updateRequestedAt: new Date(), updateTargetVersion: '1.4.6', updateRequestSource: 'MANUAL',
    } });
    void sgnNode;
    const inv = data(await req('GET', `/endpoints/${STD3.id}/inventory`, { s: A }));
    const nd = inv?.standardAgent?.notDelivered ?? [];
    check(inv?.standardAgent?.readOnly === true && ['rustdesk_update', 'reinstall', 'rotation'].every((k) => nd.includes(k)) && NOT_DELIVERED.test(inv?.standardAgent?.text ?? ''),
      'the device page names the staged update, reinstall and rotation as not delivered', J(inv?.standardAgent));
    check(inv?.rustdesk?.stagedNotDelivered === true && inv?.agent?.reinstallNotDelivered === true && inv?.agent?.reinstallDispatched === false,
      'the staged upgrade and the reinstall each say not delivered', J({ r: inv?.rustdesk, a: inv?.agent }));
    const ups = data(await req('GET', '/admin/update/rustdesk', { s: A }));
    const row = ups?.endpoints?.find((e) => e.endpointId === STD3.id);
    check(row?.updateNotDelivered === true && row?.updatePending === false && row?.standardAgent === true, 'the Updates page shows it queued but not delivered, not pending', J(row));
    const sgnRow = ups?.endpoints?.find((e) => e.endpointId === SGN.id);
    check(sgnRow?.updatePending === true && !sgnRow?.standardAgent, 'the signed one is still pending there', J(sgnRow));
    const pr = data(await req('GET', `/offboarding/pending-rotations?businessId=${biz.id}`, { s: A }));
    const p = (pr ?? []).find((x) => x.endpointId === STD3.id);
    check(p?.notDelivered === true && NOT_DELIVERED.test(p?.text ?? '') && /old password keeps working/.test(p?.text ?? ''), 'the pending-rotations list labels it not delivered, and says the old password still works', J(p));
    const dg = data(await req('GET', `/endpoints/${STD3.id}/diagnostics`, { s: A }));
    const cred = (dg?.checks ?? []).find((c) => c.key === 'credential_sync');
    check(!!cred && /not delivered: standard agent/.test(cred.summary) && !(cred.actions ?? []).some((a) => a.id === 'rotate_credential'), 'diagnostics say not delivered and offer no rotation', J(cred));
    const hb = await stdBeat(STD3);
    const d = data(hb);
    const n3 = await prisma.rustdeskNode.findUnique({ where: { id: STD3.nodeId } });
    check(d?.rotate === null && d?.reinstallAgent === null && d?.updateRustdesk === null, 'its heartbeat is handed none of it', J({ r: !!d?.rotate, i: d?.reinstallAgent, u: d?.updateRustdesk }));
    check(n3.reinstallDispatchedAt === null && n3.rotationDeliveredAt === null && !!n3.pendingPassword, 'no reinstall recorded as dispatched, no rotation recorded as delivered, the staging kept (not claimed done)', J({ rd: n3.reinstallDispatchedAt, dl: n3.rotationDeliveredAt }));
    await prisma.rustdeskNode.update({ where: { id: STD3.nodeId }, data: { reinstallRequestedAt: null, updateRequestedAt: null, updateTargetVersion: null } });
  }

  section('Bulk rotation of disclosed passwords');
  {
    const disclosed = new Date(Date.now() - 10 * 60_000);
    for (const d of [STD, SGN]) await prisma.rustdeskNode.update({ where: { id: d.nodeId }, data: { passwordDisclosedAt: disclosed, rotationAckAt: null, pendingPassword: null, pendingPasswordAt: null } });
    const ls = data(await req('GET', `/offboarding/disclosed-credentials?businessId=${biz.id}`, { s: A }));
    const li = ls?.items?.find((x) => x.endpointId === STD.id);
    check(li?.standardAgent === true && li?.canRotate === false && li?.needsRotation === true && NOT_DELIVERED.test(li?.notDeliveredText ?? ''), 'listed as exposed, standard agent, not rotatable from here', J(li));
    check((ls?.notDeliverable ?? 0) >= 1, 'counted separately from the ones to rotate', J({ n: ls?.needsRotation, nd: ls?.notDeliverable }));
    const r = await req('POST', '/offboarding/rotate-disclosed', { s: A, body: { businessId: biz.id, endpointIds: [STD.id, SGN.id] } });
    const d = data(r);
    check(r.status === 200 && d?.staged === 1 && d?.requested === 1 && d?.notDelivered === 1, 'one staged (signed), one not delivered (standard)', msg(r));
    const res = (d?.results ?? []).find((x) => x.endpointId === STD.id);
    check(res?.staged === false && res?.notDelivered === true && res?.reason === 'standard_agent_read_only', 'the standard one is reported per computer as not delivered, not staged', J(res));
    const sn = await prisma.rustdeskNode.findUnique({ where: { id: STD.nodeId } });
    check(sn.pendingPassword === null && sn.rotationAckAt === null, 'nothing staged on it, and no rotation claimed');
    check(!(await prisma.activityLog.findFirst({ where: { action: { in: ['ENDPOINT_CREDENTIAL_ROTATION_STAGED', 'ENDPOINT_CREDENTIAL_ROTATED'] }, resourceId: STD.id } })), 'no rotation staged or rotated is audited for it');
    const again = data(await req('GET', `/offboarding/disclosed-credentials?businessId=${biz.id}`, { s: A }));
    check(again?.items?.some((x) => x.endpointId === STD.id && x.needsRotation), 'it stays listed as exposed afterwards');
    check(!!(await prisma.rustdeskNode.findUnique({ where: { id: SGN.nodeId } })).pendingPassword, 'the signed one is staged');
    const hb = await sgnBeat();
    check(!!data(hb)?.rotate?.password, 'and its heartbeat is handed the rotation, unattended', msg(hb));
  }

  section('Offboarding: the standard computer is reported, never rotated');
  {
    await prisma.activityLog.create({ data: { tenantId: T, customerId: biz.id, actorId: leaver.id, action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: STD.id, createdAt: new Date(Date.now() - 5 * 60_000) } });
    const pv = await req('GET', `/offboarding/preview?userId=${leaver.id}&businessId=${biz.id}`, { s: A });
    const c = (data(pv)?.credentialsObtained ?? []).find((x) => x.endpointId === STD.id);
    check(pv.status === 200 && c?.standardAgent === true && c?.canRotate === false && c?.rotatesAutomatically === false && NOT_DELIVERED.test(c?.notDeliveredText ?? ''),
      'the preview lists it, standard agent, not rotatable, not "rotates automatically"', J(c));
    const ex = await req('POST', '/offboarding', { s: A, body: { userId: leaver.id, businessId: biz.id, rotateEndpointIds: [STD.id] } });
    check(ex.status === 200, 'the leaver is offboarded (the standard computer ticked anyway)', msg(ex));
    const k = data(ex) ?? {};
    if (k.id) created.cases.push(k.id);
    const row = (k.rotations ?? []).find((x) => x.endpointId === STD.id);
    check(row?.state === 'not_staged' && /standard agent/.test(row?.status ?? '') && !row?.error, 'the case records it as not staged with the reason, not as an error', J(row));
    const step = (k.steps ?? []).find((s) => s.key === 'rotation');
    check(step?.state === 'pending', 'the rotation step stays pending: the password the leaver saw still works there', J(step));
    check(!(await prisma.rustdeskNode.findUnique({ where: { id: STD.nodeId } })).pendingPassword, 'nothing is staged on it');

    // A case whose rotation was staged on the standard computer before 0.210.
    const ca = await prisma.offboardingCase.create({ data: {
      tenantId: T, subjectUserId: leaver.id, customerId: biz.id, startedById: admin.id, startedAt: new Date(Date.now() - 60_000),
      steps: { steps: [{ key: 'rotation', label: 'Credential rotation', state: 'pending', count: 1 }], rotations: [{ endpointId: STD3.id, name: STD3.name, stagedAt: new Date(Date.now() - 30_000).toISOString() }] },
    } });
    created.cases.push(ca.id);
    const g = data(await req('GET', `/offboarding/${ca.id}`, { s: A }));
    const gr = (g?.rotations ?? []).find((x) => x.endpointId === STD3.id);
    check(gr?.state === 'not_delivered' && NOT_DELIVERED.test(gr?.status ?? '') && /still works/.test(gr?.status ?? ''), 'a rotation staged there before reads "not delivered", and that the password still works', J(gr));
    check(g?.rotationSummary?.notDelivered === 1 && g?.rotationSummary?.pending === 0 && g?.rotationSummary?.confirmed === 0, 'counted as not delivered: not pending, not confirmed', J(g?.rotationSummary));
    check((g?.steps ?? []).find((s) => s.key === 'rotation')?.state === 'pending' && !g?.completedAt, 'the case stays open', J(g?.steps));
  }
}

let crashed = null;
try { await main(); } catch (e) { crashed = e; console.error(e); }
finally {
  if (api && api.exitCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); });
  try {
    await prisma.offboardingCase.deleteMany({ where: { id: { in: created.cases } } });
    await prisma.offboardingCase.deleteMany({ where: { subjectUserId: { in: created.users } } });
    await prisma.updateJobEvent.deleteMany({ where: { job: { rolloutId: { in: created.rollouts.filter(Boolean) } } } }).catch(() => undefined);
    await prisma.updateJob.deleteMany({ where: { rolloutId: { in: created.rollouts.filter(Boolean) } } });
    await prisma.updateRollout.deleteMany({ where: { id: { in: created.rollouts.filter(Boolean) } } });
    await prisma.inventoryCommand?.deleteMany?.({ where: { endpointId: { in: created.endpoints } } }).catch(() => undefined);
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.activityLog.updateMany({ where: { customerId: created.business ?? '' }, data: { customerId: null } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }).catch(async () => {
      await prisma.endpoint.updateMany({ where: { id: { in: created.endpoints } }, data: { status: 'ARCHIVED' } });
    });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    if (created.business) await prisma.customer.delete({ where: { id: created.business } }).catch(() => undefined);
    if (saved) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: saved });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => undefined);
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}
if (crashed) { console.log(`\n${pass} passed, ${fail + 1} FAILED (crashed)`); if (api?.log) console.log(api.log.slice(-2000)); process.exit(1); }
if (fail) { console.log(`\n${pass} passed, ${fail} FAILED`); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
console.log(`\n${pass} passed, 0 failed`);
