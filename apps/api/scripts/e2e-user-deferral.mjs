#!/usr/bin/env node
/**
 * End-to-end proof of notices to the person at the device and deferral
 * limits (0.253, §254, pm.user-deferral), over the real routes and the real
 * database:
 *
 *   - the setting: off for an existing policy (today's behaviour), changed
 *     only by the people who may revoke the policy, with a fresh sign-in,
 *     bounded, audited with before and after; another customer cannot see it;
 *   - the sweep's gate (UserNoticeService.gate from dist, the function the
 *     sweep calls before a device goes into an install ring plan or a
 *     restart plan) issues a notice and waits; the tray is offered it only
 *     for a named Windows account; the API decides every deferral: the
 *     count, the length, the deadline, one deferral per round, never before
 *     the notice was shown;
 *   - a deferred device is left out; the person going ahead lets it go at
 *     once; at the deadline it goes ahead, audited as forced;
 *   - nobody notified: never recorded as shown; the reason (no tray, or the
 *     device's own words) is recorded and audited once; the policy's choice
 *     applies (go ahead, or hold until the deadline);
 *   - another customer's device cannot answer the notice; the device page
 *     and the policy page show who deferred, when and how many remain;
 *   - no Windows account in the audit log.
 *
 * Time moves by shifting the notice's own timestamps back (ageNotice), so a
 * 48-hour deadline is crossed in a second.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-user-deferral.mjs
 *
 * Self-starting: its own API from dist/ on USER_DEFERRAL_API_PORT (4911),
 * PATCH_POLICY_SWEEP off. INTEGRATION, not Windows: the tray has not run
 * here (its code is tested by `go test ./internal/tray`), and the sweep's
 * ring and restart proposals are not driven end to end with notices on (they
 * need the approval signer); the gate they call is.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const { UserNoticeService } = require(path.join(dist, 'patching', 'user-notice.service.js'));
const { AuditService } = require(path.join(dist, 'audit', 'audit.service.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.USER_DEFERRAL_API_PORT ?? 4911);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'deferral-e2e-password-123456';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const hex = (n) => randomBytes(n).toString('hex');

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: hex(32), LAUNCHER_TOKEN_SECRET: hex(32),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? hex(32), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const pace = () => new Promise((res) => setTimeout(res, 60));
async function req(method, p, { s, body } = {}) {
  await pace();
  const h = { 'x-forwarded-for': s?.ip ?? ip() };
  if (body !== undefined) h['content-type'] = 'application/json';
  const c = [s?.cookie, s?.stepUp ? `step_up=${s.stepUp}` : null].filter(Boolean).join('; ');
  if (c) h.cookie = c;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
async function stepUp(s) {
  await pace();
  const r = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status}`);
  s.stepUp = mm[1];
}
const code = (r) => r.body?.code ?? r.body?.message?.code;
// Only the status and code of a response are logged: its text came from an HTTP request.
const msg = (r) => `HTTP ${r.status} ${String(code(r) ?? '').replace(/[^A-Z_]/g, '')}`;

// The signed tray host: the device secret, and the session's Windows account.
const tray = {
  status: (ep, user) => req('POST', '/tray/status', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, ...(user ? { localUser: user } : {}) } }),
  answer: (ep, user, noticeId, round, answer, reason) => req('POST', '/tray/notice', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, localUser: user, noticeId, round, answer, ...(reason ? { reason } : {}) } }),
};

const created = { businesses: [], users: [], policies: [] };
const ALICE = 'ACME\\alice', BOB = 'ACME\\bob';

/** Move a notice (and its deferrals) back in time by `min` minutes. */
async function ageNotice(id, min) {
  const ms = min * 60_000;
  const n = await prisma.patchUserNotice.findUnique({ where: { id } });
  const back = (d) => (d ? new Date(d.getTime() - ms) : d);
  await prisma.patchUserNotice.update({ where: { id }, data: {
    issuedAt: back(n.issuedAt), roundStartedAt: back(n.roundStartedAt), deadlineAt: back(n.deadlineAt), deferredUntil: back(n.deferredUntil),
    shownAt: back(n.shownAt), continuedAt: back(n.continuedAt), notNotifiedAt: back(n.notNotifiedAt),
  } });
  for (const d of await prisma.patchUserDeferral.findMany({ where: { noticeId: id } })) await prisma.patchUserDeferral.update({ where: { id: d.id }, data: { at: back(d.at), until: back(d.until) } });
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const startedAt = new Date();

  section('Fixtures (synthetic): Acme and Birch, their owners, a technician-level user, signed devices and a patch policy');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Acme Dental ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Birch Law ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `defer-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: tag, lastName: 'Defer', status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen'), bea = await mkUser('bea'), tara = await mkUser('tara');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: bea.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: tara.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const mkEp = async (biz, hostname) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name: hostname, hostname, platform: 'Windows 11', status: 'ACTIVE', isOnline: true, isManaged: true,
      accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: 'signed', signedSeenAt: new Date(), chatProtocol: 2, trayProtocol: 1, agentVersion: '0.253.0',
    } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = hex(24);
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { id: e.id, rid, secret, hostname };
  };
  const pc1 = await mkEp(acme, 'FRONTDESK'), pc2 = await mkEp(acme, 'XRAY-ROOM'), pc3 = await mkEp(acme, 'BACKOFFICE'), pc4 = await mkEp(acme, 'LAB-PC');
  const bpc = await mkEp(birch, 'BIRCH-PC');
  for (const ep of [pc1, pc2, pc3, pc4]) await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: ep.id, userId: tara.id } });
  const ring = (eps) => eps.map((e) => ({ endpointId: e.id, hostname: e.hostname, rustdeskId: e.rid, deviceSecretSha256: hex(32) }));
  const policyId = hex(16);
  const now0 = new Date();
  const doc = {
    schema: 'rem0te-patch-policy/1', policyId, name: `Acme weekly ${sfx}`, businessId: acme.id, businessName: acme.name, rings: [ring([pc1]), ring([pc2, pc3, pc4])],
    allow: { classifications: ['0fa1201d-4330-4fa8-8ae9-b877473b6441'] }, soakHours: 24, failureThreshold: 0,
    window: { kind: 'monthly', day: 1, start: '02:00', end: '04:00', timezone: 'UTC' }, reboot: 'never',
    createdAt: now0.toISOString(), expiresAt: new Date(now0.getTime() + 30 * 86_400_000).toISOString(), createdBy: { userId: owen.id, name: 'owen Defer' }, reason: 'e2e fixture',
  };
  const policy = await prisma.patchPolicy.create({ data: { id: policyId, tenantId: tenant.id, customerId: acme.id, name: doc.name, document: doc, digest: hex(32), status: 'ACTIVE', approvalUrl: 'https://signer.example.com/x', expiresAt: new Date(now0.getTime() + 30 * 86_400_000), createdById: owen.id } });
  created.policies.push(policy.id);
  check(policy.userNotice === null, 'a policy made without the setting has none: no notice, no deferral (today\'s behaviour)');

  startApi();
  await waitUp();
  const S = { owen: await login(owen.email), bea: await login(bea.email), tara: await login(tara.email) };
  const notices = new UserNoticeService(prisma, new AuditService(prisma), null);
  const fresh = async () => prisma.patchPolicy.findUnique({ where: { id: policy.id } });
  let r;

  section('Off by default: the gate lets every device through and issues nothing');
  {
    const g = await notices.gate(await fresh(), pc1.id, 'install');
    const rows = await prisma.patchUserNotice.count({ where: { endpointId: pc1.id } });
    check(g.go === 'proceed' && rows === 0, 'notices off: proceed, no notice row', JSON.stringify(g));
    r = await tray.status(pc1, ALICE);
    check(r.status === 200 && r.data.notice === null && r.data.pollSeconds === 600, 'the tray is offered nothing and keeps its slow poll', msg(r));
  }

  section('The setting: who may change it, with a fresh sign-in, bounded and audited');
  const SET = { install: true, restart: true, maxDeferrals: 2, deferralMinutes: 240, deadlineHours: 48, whenNotNotified: 'proceed' };
  r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.tara, body: { userNotice: SET } });
  check(r.status === 403 || r.status === 404, 'a Business User who did not make it: refused', msg(r));
  r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.bea, body: { userNotice: SET } });
  check(r.status === 404 || r.status === 403, 'another customer\'s owner: refused, the policy is not theirs to see', msg(r));
  r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.owen, body: { userNotice: SET } });
  check(r.status === 403 || r.status === 401, 'the owner without a fresh sign-in: refused (step-up)', msg(r));
  await stepUp(S.owen);
  for (const [name, bad] of [['eleven deferrals', { ...SET, maxDeferrals: 11 }], ['a five-minute deferral', { ...SET, deferralMinutes: 5 }], ['a 15-day deadline', { ...SET, deadlineHours: 360 }], ['an unknown key', { ...SET, silent: true }]]) {
    r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.owen, body: { userNotice: bad } });
    check(r.status === 400, `refused: ${name}`, msg(r));
  }
  r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.owen, body: { userNotice: SET } });
  check(r.status === 200 && r.data.userNotice?.maxDeferrals === 2 && /^Notice before installs and restarts; up to 2 deferrals of 4 hours each/.test(r.data.userNoticeWords), 'the owner with a fresh sign-in: set, and said in words', msg(r));
  {
    const a = await prisma.activityLog.findFirst({ where: { action: 'PATCH_USER_NOTICE_SETTINGS_CHANGED', resourceId: policy.id, createdAt: { gte: startedAt } }, orderBy: { seq: 'desc' } });
    check(!!a && a.actorId === owen.id && a.metadata.before === null && a.metadata.after?.maxDeferrals === 2, 'audited with who, before (off) and after', JSON.stringify(a?.metadata));
  }
  r = await req('GET', `/patching/policies/${policy.id}`, { s: S.owen });
  check(r.status === 200 && r.data.userNotice?.deadlineHours === 48 && r.data.mayChangeUserNotice === true && r.data.userNoticeFrom === 'policy' && Array.isArray(r.data.userNotices), 'the policy page shows the setting and who may change it', msg(r));

  section('A notice: issued by the gate, offered only to a named account, the API deciding every deferral');
  let g = await notices.gate(await fresh(), pc1.id, 'install');
  let n = await prisma.patchUserNotice.findFirst({ where: { endpointId: pc1.id, kind: 'install', resolvedAt: null } });
  check(g.go === 'wait' && !!n && n.deferrals === 0 && n.shownAt === null, 'the gate issues a notice and waits', JSON.stringify(g));
  check(Math.abs(n.deadlineAt.getTime() - n.issuedAt.getTime() - 48 * 3_600_000) < 1000, 'the deadline is 48 hours after the first notice');
  check(n.issuedMaxDeferrals === 2 && n.issuedDeadlineHours === 48 && n.issuedWhenNotNotified === 'proceed', 'the notice keeps the rule it was issued under (0.301, pm.user-deferral-closed-notice-limit)', JSON.stringify({ m: n.issuedMaxDeferrals, d: n.issuedDeadlineHours, w: n.issuedWhenNotNotified }));
  g = await notices.gate(await fresh(), pc1.id, 'install');
  check(g.go === 'wait' && await prisma.patchUserNotice.count({ where: { endpointId: pc1.id } }) === 1, 'the next pass waits on the same notice; no second one');
  r = await tray.status(pc1, null);
  check(r.status === 200 && r.data.notice === null, 'a tray that names no Windows account is offered no notice (a deferral records who)', msg(r));
  r = await tray.status(pc1, ALICE);
  const tn = r.data?.notice;
  check(r.status === 200 && tn?.id === n.id && tn.kind === 'install' && tn.round === 0 && tn.deferralsLeft === 2 && tn.deferralMinutes === 240 && tn.policy === doc.name && r.data.pollSeconds === 60, 'the signed tray host with the session\'s account: the notice, and a one-minute poll', msg(r));
  r = await tray.status(bpc, 'BIRCH\\bill');
  check(r.status === 200 && r.data.notice === null, 'another device is offered nothing', msg(r));
  r = await tray.answer(bpc, 'BIRCH\\bill', n.id, 0, 'defer');
  check(r.status === 404 && code(r) === 'NOTICE_NOT_FOUND', 'another customer\'s device cannot answer it', msg(r));
  r = await tray.answer(pc1, ALICE, n.id, 0, 'defer');
  check(r.status === 409 && code(r) === 'NOT_SHOWN', 'a deferral before the notice was shown: refused', msg(r));
  r = await tray.answer(pc1, ALICE, n.id, 0, 'shown');
  n = await prisma.patchUserNotice.findUnique({ where: { id: n.id } });
  check(r.status === 200 && n.shownAt && n.shownUser === ALICE, 'shown: recorded with the account the host named', msg(r));
  r = await tray.answer(pc1, ALICE, n.id, 0, 'defer');
  n = await prisma.patchUserNotice.findUnique({ where: { id: n.id } });
  const until1 = n.deferredUntil;
  check(r.status === 200 && r.data.deferralsLeft === 1 && n.deferrals === 1 && until1 && Math.abs(until1.getTime() - Date.now() - 240 * 60_000) < 60_000 && n.shownAt === null, 'deferred for 4 hours; the round is reset for the next showing', msg(r));
  const d1 = await prisma.patchUserDeferral.findMany({ where: { noticeId: n.id } });
  check(d1.length === 1 && d1[0].number === 1 && d1[0].localUser === ALICE, 'the deferral row names who deferred', JSON.stringify(d1));
  r = await tray.answer(pc1, ALICE, n.id, 0, 'defer');
  check(r.status === 409 && code(r) === 'NOTICE_STALE', 'the same round again (a second session, a retry): refused', msg(r));
  r = await tray.status(pc1, ALICE);
  check(r.data?.notice === null, 'while deferred the tray is offered nothing');
  g = await notices.gate(await fresh(), pc1.id, 'install');
  check(g.go === 'exclude' && /Deferred by the person at the device until .*\(1 of 2\)/.test(g.why), 'while deferred the gate leaves the device out, with why', JSON.stringify(g));

  section('The count and the deadline are the API\'s');
  await ageNotice(n.id, 245);
  r = await tray.status(pc1, BOB);
  check(r.data?.notice?.round === 1 && r.data.notice.deferralsLeft === 1, 'after the deferral: round 1, one left', msg(r));
  g = await notices.gate(await fresh(), pc1.id, 'install');
  check(g.go === 'wait', 'the gate waits for the new round');
  await tray.answer(pc1, BOB, n.id, 1, 'shown');
  r = await tray.answer(pc1, BOB, n.id, 1, 'defer');
  check(r.status === 200 && r.data.deferralsLeft === 0, 'a second deferral, by another account: accepted, none left', msg(r));
  await ageNotice(n.id, 245);
  await tray.answer(pc1, BOB, n.id, 2, 'shown');
  r = await tray.answer(pc1, BOB, n.id, 2, 'defer');
  check(r.status === 409 && code(r) === 'DEFERRAL_LIMIT', 'a third: refused, the count is the policy\'s', msg(r));
  {
    const ref = await prisma.activityLog.findFirst({ where: { action: 'PATCH_USER_DEFERRAL_REFUSED', resourceId: pc1.id, createdAt: { gte: startedAt } }, orderBy: { seq: 'desc' } });
    check(ref?.metadata?.code === 'DEFERRAL_LIMIT', 'the refusal is audited', JSON.stringify(ref?.metadata));
    const def = await prisma.activityLog.findMany({ where: { action: 'PATCH_USER_DEFERRED', resourceId: pc1.id, createdAt: { gte: startedAt } }, orderBy: { seq: 'asc' } });
    check(def.length === 2 && def[0].metadata.number === 1 && def[1].metadata.number === 2 && def.every((a) => a.metadata.max === 2 && a.metadata.until), 'each accepted deferral is audited, with its number and until', JSON.stringify(def.map((a) => a.metadata)));
  }
  r = await tray.answer(pc1, BOB, n.id, 2, 'continue');
  check(r.status === 200, 'the person chooses to go ahead', msg(r));
  g = await notices.gate(await fresh(), pc1.id, 'install');
  n = await prisma.patchUserNotice.findUnique({ where: { id: n.id } });
  check(g.go === 'proceed' && n.resolution === 'continued' && n.resolvedAt && n.continuedUser === BOB, 'the gate lets it go at once; resolved "continued"', JSON.stringify(g));
  g = await notices.gate(await fresh(), pc1.id, 'install');
  check(g.go === 'proceed' && await prisma.patchUserNotice.count({ where: { endpointId: pc1.id, kind: 'install' } }) === 1, 'a plan proposed again (the signer refused it) is not a new notice to the person');
  r = await tray.answer(pc1, BOB, n.id, 2, 'defer');
  check(r.status === 409 && code(r) === 'NOTICE_CLOSED', 'a closed notice cannot be deferred', msg(r));

  section('The deadline: no deferral after it, and the forced go-ahead audited');
  g = await notices.gate(await fresh(), pc1.id, 'restart');
  let rn = await prisma.patchUserNotice.findFirst({ where: { endpointId: pc1.id, kind: 'restart', resolvedAt: null } });
  check(g.go === 'wait' && !!rn, 'a restart notice is its own (one open per device and kind)');
  await tray.answer(pc1, ALICE, rn.id, 0, 'shown');
  await ageNotice(rn.id, 48 * 60 + 1);
  r = await tray.answer(pc1, ALICE, rn.id, 0, 'defer');
  check(r.status === 409 && code(r) === 'DEFERRAL_DEADLINE', 'after the deadline a deferral is refused', msg(r));
  r = await tray.status(pc1, ALICE);
  check(r.data?.notice === null, 'and the tray is offered nothing to defer');
  g = await notices.gate(await fresh(), pc1.id, 'restart');
  rn = await prisma.patchUserNotice.findUnique({ where: { id: rn.id } });
  check(g.go === 'proceed' && rn.resolution === 'deadline', 'the gate lets it go ahead at the deadline', JSON.stringify(g));
  {
    const f = await prisma.activityLog.findMany({ where: { action: 'PATCH_FORCED_AFTER_DEADLINE', resourceId: pc1.id, createdAt: { gte: startedAt } } });
    check(f.length === 1 && f[0].metadata.kind === 'restart' && f[0].metadata.noticeId === rn.id, 'the forced go-ahead is audited once', JSON.stringify(f.map((a) => a.metadata)));
  }
  {
    // A deferral that would run past the deadline is cut to it.
    await notices.gate(await fresh(), pc2.id, 'install');
    const n2 = await prisma.patchUserNotice.findFirst({ where: { endpointId: pc2.id, kind: 'install', resolvedAt: null } });
    await ageNotice(n2.id, 48 * 60 - 60);
    await tray.answer(pc2, ALICE, n2.id, 0, 'shown');
    r = await tray.answer(pc2, ALICE, n2.id, 0, 'defer');
    const after = await prisma.patchUserNotice.findUnique({ where: { id: n2.id } });
    check(r.status === 200 && after.deferredUntil.getTime() === after.deadlineAt.getTime(), 'a deferral near the deadline ends at the deadline, never past it', msg(r));
    let refused = false;
    try { await prisma.patchUserNotice.update({ where: { id: n2.id }, data: { deferredUntil: new Date(after.deadlineAt.getTime() + 60_000) } }); } catch { refused = true; }
    check(refused, 'the database refuses a deferral past the deadline (PatchUserNotice_deferral_deadline)');
    await prisma.patchUserNotice.update({ where: { id: n2.id }, data: { resolvedAt: new Date(), resolution: 'continued' } });
  }

  section('Nobody notified: never recorded as shown, the reason kept, the policy\'s choice applied');
  {
    await notices.gate(await fresh(), pc3.id, 'install');
    let n3 = await prisma.patchUserNotice.findFirst({ where: { endpointId: pc3.id, kind: 'install', resolvedAt: null } });
    await ageNotice(n3.id, 16);
    g = await notices.gate(await fresh(), pc3.id, 'install');
    n3 = await prisma.patchUserNotice.findUnique({ where: { id: n3.id } });
    check(g.go === 'proceed' && n3.resolution === 'not_notified' && n3.shownAt === null && /^Not notified: no tray in a signed-in session showed the notice within 15 minutes/.test(n3.notNotifiedReason), 'no tray answered in the round: "not notified", never shown, and it goes ahead (the policy\'s choice)', JSON.stringify(g));
    const a = await prisma.activityLog.findMany({ where: { action: 'PATCH_USER_NOT_NOTIFIED', resourceId: pc3.id, createdAt: { gte: startedAt } } });
    check(a.length === 1 && a[0].metadata.then === 'proceed' && /^Not notified/.test(a[0].metadata.reason), 'audited, with the reason and what followed', JSON.stringify(a.map((x) => x.metadata)));
  }
  await stepUp(S.owen);
  r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.owen, body: { userNotice: { ...SET, whenNotNotified: 'hold_until_deadline' } } });
  check(r.status === 200 && /waits for the deadline/.test(r.data.userNoticeWords), 'the policy changed to hold until the deadline', msg(r));
  {
    await notices.gate(await fresh(), pc3.id, 'restart');
    let n4 = await prisma.patchUserNotice.findFirst({ where: { endpointId: pc3.id, kind: 'restart', resolvedAt: null } });
    await tray.answer(pc3, ALICE, n4.id, 0, 'shown');
    r = await tray.answer(pc3, ALICE, n4.id, 0, 'cannot_show', 'the notice window could not be opened <b>here</b>');
    n4 = await prisma.patchUserNotice.findUnique({ where: { id: n4.id } });
    check(r.status === 200 && n4.shownAt === null && n4.cannotShow === 'the notice window could not be opened b here /b', 'a tray that could not show it takes its "shown" back; its words kept, made inert', msg(r));
    r = await tray.answer(pc3, ALICE, n4.id, 0, 'defer');
    check(r.status === 409 && code(r) === 'NOT_SHOWN', 'and nothing not shown can be deferred', msg(r));
    await ageNotice(n4.id, 16);
    g = await notices.gate(await fresh(), pc3.id, 'restart');
    n4 = await prisma.patchUserNotice.findUnique({ where: { id: n4.id } });
    check(g.go === 'exclude' && /could not show the notice \(the notice window could not be opened b here \/b\)/.test(n4.notNotifiedReason) && /Held until the deadline/.test(g.why) && n4.resolvedAt === null, 'held until the deadline, with the device\'s own reason', JSON.stringify(g));
    await notices.gate(await fresh(), pc3.id, 'restart');
    const a = await prisma.activityLog.findMany({ where: { action: 'PATCH_USER_NOT_NOTIFIED', resourceId: pc3.id, metadata: { path: ['then'], equals: 'hold_until_deadline' }, createdAt: { gte: startedAt } } });
    check(a.length === 1, 'audited once, not on every pass', String(a.length));
    // Someone who signs in while the device is held is still told, and a new round starts for them.
    r = await tray.status(pc3, BOB);
    check(r.data?.notice?.id === n4.id, 'while held, a person who signs in later is offered the notice', msg(r));
    await tray.answer(pc3, BOB, n4.id, 0, 'shown');
    g = await notices.gate(await fresh(), pc3.id, 'restart');
    n4 = await prisma.patchUserNotice.findUnique({ where: { id: n4.id } });
    check(g.go === 'wait' && n4.shownUser === BOB && n4.notNotifiedAt === null, 'shown late: a new round, the gate waits for their answer', JSON.stringify(g));
    await ageNotice(n4.id, 16);
    g = await notices.gate(await fresh(), pc3.id, 'restart');
    n4 = await prisma.patchUserNotice.findUnique({ where: { id: n4.id } });
    check(g.go === 'proceed' && n4.resolution === 'no_answer', 'not answered in that round: it goes ahead (shown, so notified)', JSON.stringify(g));
    // A held device no one is told about goes ahead at the deadline.
    await notices.gate(await fresh(), pc4.id, 'install');
    let n6 = await prisma.patchUserNotice.findFirst({ where: { endpointId: pc4.id, kind: 'install', resolvedAt: null } });
    await ageNotice(n6.id, 16);
    g = await notices.gate(await fresh(), pc4.id, 'install');
    check(g.go === 'exclude', 'another device, no one signed in: held', JSON.stringify(g));
    await ageNotice(n6.id, 48 * 60);
    g = await notices.gate(await fresh(), pc4.id, 'install');
    n6 = await prisma.patchUserNotice.findUnique({ where: { id: n6.id } });
    check(g.go === 'proceed' && n6.resolution === 'deadline', 'at the deadline it goes ahead', JSON.stringify(g));
  }

  section('The console: who deferred, when, how many remain');
  r = await req('GET', `/endpoints/${pc1.id}/patch-notices`, { s: S.tara });
  {
    const inst = r.data?.find((x) => x.kind === 'install');
    check(r.status === 200 && inst && inst.deferrals === 2 && inst.maxDeferrals === 2 && inst.deferralsLeft === 0 && inst.resolution === 'continued'
      && JSON.stringify(inst.history.map((h) => [h.number, h.by])) === JSON.stringify([[1, ALICE], [2, BOB]]), 'the device page: each deferral with who and when, and what came of it', msg(r));
  }
  // 0.301 (pm.user-deferral-closed-notice-limit): the setting moves to 3 deferrals; the closed notice keeps its 2.
  {
    const cur = (await prisma.patchPolicy.findUnique({ where: { id: policy.id } })).userNotice;
    r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.owen, body: { userNotice: { ...cur, maxDeferrals: 3 } } });
    check(r.status === 200 && r.data.userNotice?.maxDeferrals === 3, 'the setting moves to 3 deferrals', msg(r));
    r = await req('GET', `/endpoints/${pc1.id}/patch-notices`, { s: S.tara });
    const inst = r.data?.find((x) => x.kind === 'install');
    check(inst && inst.resolvedAt && inst.maxDeferrals === 2 && inst.limitFrom === 'issued' && inst.issuedRule?.maxDeferrals === 2 && inst.issuedRule.deadlineHours === 48,
      'a closed notice reads the limit it was issued under (2 of 2), not the setting as it is now', JSON.stringify(inst));
    const open = (r.data ?? []).filter((x) => !x.resolvedAt);
    check(open.every((x) => x.maxDeferrals === 3 && x.limitFrom === 'current_setting'), 'an open notice reads the setting as it is now (0.253)', JSON.stringify(open.map((x) => [x.maxDeferrals, x.limitFrom])));
    // A closed notice from before 0.301 (no stored rule) says its limit is the current one.
    const old = await prisma.patchUserNotice.create({ data: { endpointId: pc1.id, customerId: acme.id, tenantId: policy.tenantId, policyId: policy.id, kind: 'install', issuedAt: new Date(Date.now() - 86_400_000), roundStartedAt: new Date(Date.now() - 86_400_000), deadlineAt: new Date(Date.now() - 3_600_000), deferrals: 1, resolvedAt: new Date(Date.now() - 3_000_000), resolution: 'continued' } });
    r = await req('GET', `/endpoints/${pc1.id}/patch-notices`, { s: S.tara });
    const o = r.data?.find((x) => x.id === old.id);
    check(o && o.maxDeferrals === 3 && o.limitFrom === 'current_setting' && o.issuedRule === null, 'a closed notice from before 0.301 says its limit is the setting now', JSON.stringify(o));
    let refused = false;
    try { await prisma.patchUserNotice.update({ where: { id: old.id }, data: { issuedMaxDeferrals: 2 } }); } catch { refused = true; }
    check(refused, 'the database refuses a stored limit without its deadline rule (0242\'s CHECK)');
    await prisma.patchUserNotice.delete({ where: { id: old.id } });
    r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.owen, body: { userNotice: cur } });
    check(r.status === 200, 'the setting is put back', msg(r));
  }
  r = await req('GET', `/endpoints/${pc1.id}/patch-notices`, { s: S.bea });
  check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot read it', msg(r));
  r = await req('GET', `/patching/policies/${policy.id}`, { s: S.owen });
  check(r.status === 200 && r.data.userNotices.length >= 4 && r.data.userNotices.some((x) => x.state === 'resolved' && x.resolution === 'not_notified'), 'the policy page lists its notices', msg(r));

  section('Turning notices off closes an open one and lets the device go');
  {
    await notices.gate(await fresh(), pc2.id, 'restart');
    const n5 = await prisma.patchUserNotice.findFirst({ where: { endpointId: pc2.id, kind: 'restart', resolvedAt: null } });
    await stepUp(S.owen);
    r = await req('PUT', `/patching/policies/${policy.id}/user-notice`, { s: S.owen, body: { userNotice: null } });
    check(r.status === 200 && r.data.userNotice === null, 'off', msg(r));
    g = await notices.gate(await fresh(), pc2.id, 'restart');
    const after = await prisma.patchUserNotice.findUnique({ where: { id: n5.id } });
    check(g.go === 'proceed' && after.resolution === 'notices_off', 'the open notice is closed "notices_off" and the device goes ahead', JSON.stringify(g));
    r = await tray.status(pc2, ALICE);
    check(r.data?.notice === null && r.data.pollSeconds === 600, 'and the tray is offered nothing');
  }

  section('No Windows account in the audit log');
  {
    const logs = await prisma.activityLog.findMany({ where: { createdAt: { gte: startedAt }, action: { in: ['PATCH_USER_DEFERRED', 'PATCH_USER_DEFERRAL_REFUSED', 'PATCH_USER_NOT_NOTIFIED', 'PATCH_FORCED_AFTER_DEADLINE', 'PATCH_USER_NOTICE_SETTINGS_CHANGED'] } } });
    check(logs.length >= 7 && !logs.some((a) => /alice|bob|ACME\\\\/i.test(JSON.stringify(a.metadata))), 'none of the notice audit rows carries a Windows account', String(logs.length));
  }
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    if (created.policies.length) await prisma.patchPolicy.deleteMany({ where: { id: { in: created.policies } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
