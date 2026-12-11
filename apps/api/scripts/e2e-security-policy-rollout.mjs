#!/usr/bin/env node
/**
 * End-to-end proof of 0.170 (§160): security policy rollouts in audit mode.
 *
 * sec.policy-rollout:
 *   - a preview of an assignment counts which devices would become not
 *     compliant, compliant or unknown, names them, says whether a second
 *     person must approve, and writes nothing (no rollout, no assignment, no
 *     audit row);
 *   - who: a Business User without security:configure is refused (403),
 *     another business's owner gets a 404, and a reason is required;
 *   - a proposal wider than one device waits: nothing is assigned until a
 *     second person approves; the proposer is refused (APPROVE_SAME_PERSON);
 *     approving applies it, and both moves are audited with ids and counts,
 *     never the reason;
 *   - verification: right after the change every device is "not assessed
 *     since the change"; a device that reports again as predicted is "as
 *     predicted", one that reports something else "differs", and the rollout
 *     is never "verified" while any device is waiting;
 *   - rolling back an assignment rollout ends its assignment (and never asks);
 *   - a staged rollout judges only its pilot group, then is widened: the
 *     pilot ends and the full assignment starts; a pilot is refused for an
 *     exclusion (NOT_STAGEABLE);
 *   - one device: applied at once with nobody deciding it;
 *   - a revision of a policy assigned to a customer waits for approval, is
 *     applied as the next revision with the proposal's reason, and is rolled
 *     back by a new revision with the earlier settings;
 *   - a proposal against a revision that has since moved is refused
 *     (APPROVE_STALE_REVISION); decline is a rejection, withdraw a
 *     cancellation;
 *   - 0151 refuses changing what was proposed, a row inserted already
 *     applied, a move out of a final state and any delete;
 *   - nothing reaches a device: no command, diagnostic run or action job is
 *     created by any of it.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-policy-rollout.mjs
 *
 * Port 4691 (the API); 4692–4699 are reserved for this release. Every sweep
 * is off: verification is computed on read.
 *
 * INTEGRATION, not Windows: findings are written to the database the way the
 * services write them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_POLICY_ROLLOUT_API_PORT ?? 4691);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'rollout-e2e-password-123';
const HOUR = 3_600_000;
const UAC = 'win.uac.enabled', NLA = 'win.rdp.nla';
const REASON = `A secret-ish reason ${sfx}`;
const started = Date.now();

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
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off',
  MONITOR_SWEEP: 'off', SCORE_SWEEP: 'off', SECURITY_POLICY_SWEEP: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', AUTOMATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', MDM_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(30);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
/** The session with a step-up proof: creating, proposing, approving and
 * widening name `security.policy`, and this suite makes every confirmation
 * ask (0.190). Rolling back never asks, so it is sent without one. */
async function stepUp(s) {
  const r = await fetch(`${BASE}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: J({ password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { ...s, stepUp: mm[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 500)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const dbRefused = async (fn, re) => { try { await fn(); return 'accepted'; } catch (e) { const t = `${e.message} ${e.meta ? JSON.stringify(e.meta) : ''}`; return re.test(t) ? true : `other: ${e.constructor?.name} ${e.code ?? ''} ${t.slice(0, 300)} ${String(e).slice(0, 300)}`; } };
const created = { businesses: [], users: [], endpoints: [], groups: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, two owners of A, a Business User, Windows devices');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RO Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RO Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, capabilities = []) => {
    const u = await prisma.user.create({ data: { email: `ro-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RO', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const owner1 = await mkUser('owner1', A, roleOwner);
  const owner2 = await mkUser('owner2', A, roleOwner);
  const ownerB = await mkUser('ownerb', B, roleOwner);
  const userA = await mkUser('user', A, roleUser, ['computers:view', 'security:view']);
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: A.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pcs = [];
  for (let i = 1; i <= 4; i++) pcs.push(await mkEp(`RO-PC${i}-${sfx}`));
  const checkedAt = new Date(Date.now() - HOUR);
  const fp = (c, st) => K.fingerprintOf(c, st, { fixture: 'rollout' });
  const setFinding = async (ep, controlId, status, at = checkedAt) => {
    const c = K.controlById(controlId);
    await prisma.endpointSecurityFinding.upsert({
      where: { endpointId_controlId: { endpointId: ep.id, controlId } },
      create: { endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId, category: c.category, severity: c.severity, status, evidence: `fixture ${controlId}`, basis: { fixture: status }, fingerprint: fp(controlId, status), method: c.method, checkedAt: at, statusSince: at, authority: 'none', authorityCheckedAt: at },
      update: { status, fingerprint: fp(controlId, status), basis: { fixture: status }, checkedAt: at, statusSince: at },
    });
  };
  // UAC fails on pc1–pc3 and passes on pc4; NLA passes everywhere.
  for (const [i, p] of pcs.entries()) { await setFinding(p, UAC, i < 3 ? 'fail' : 'pass'); await setFinding(p, NLA, 'pass'); }
  const pilot = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: A.id, name: `RO pilot ${sfx}`, kind: 'STATIC' } });
  created.groups.push(pilot.id);
  await prisma.endpointGroupMember.create({ data: { endpointGroupId: pilot.id, endpointId: pcs[0].id } });
  // The Business User may see pc1 only.
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pcs[0].id, userId: userA.id } });
  const deviceWrites = async () => ({
    commands: await prisma.endpointCommand.count({ where: { endpointId: { in: created.endpoints } } }).catch(() => 0),
    runs: await prisma.diagnosticRun.count({ where: { endpointId: { in: created.endpoints } } }).catch(() => 0),
    jobs: await prisma.actionJob.count({ where: { endpointId: { in: created.endpoints } } }).catch(() => 0),
  });
  const before = await deviceWrites();

  // Every confirmation asks, written before the API reads the policy, so
  // the step-ups below are proved whatever ran before this suite (0.190).
  await confirmEverythingAsks(prisma);
  await startApi();
  const s = { o1: await login(owner1.email), o2: await login(owner2.email), ob: await login(ownerB.email), user: await login(userA.email) };
  // Without a proof, creating a policy is refused by name (§62).
  let r = await req('POST', '/security/policies', { s: s.o1, body: { name: `RO unconfirmed ${sfx}`, document: { schema: 1, settings: [{ control: UAC, value: 'required' }] }, reason: 'Every workstation keeps UAC on' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && r.body?.action === 'security.policy', 'without a fresh confirmation: 403 STEP_UP_REQUIRED naming security.policy', msg(r));
  // Rollback never asks: it goes with the plain session.
  s.o1plain = s.o1;
  for (const k of ['o1', 'o2', 'ob', 'user']) s[k] = await stepUp(s[k]);

  r = await req('POST', '/security/policies', { s: s.o1, body: { name: `RO baseline ${sfx}`, document: { schema: 1, settings: [{ control: UAC, value: 'required' }] }, reason: 'Every workstation keeps UAC on' } });
  const pol = r.data;
  check(r.status === 201 && pol?.id, 'owner 1 creates a policy requiring UAC (not assigned yet)', msg(r));
  const toCustomer = { kind: 'assignment', scope: 'customer', customerId: A.id };

  section('Preview: the effect in words, and nothing written');
  r = await req('POST', '/security/policy-rollouts/preview', { s: s.o1, body: { policyId: pol.id, change: toCustomer } });
  const pv = r.data;
  check(r.status === 200 && pv.mode === 'audit' && pv.full.devices === 4 && pv.full.counts.to_not_compliant === 3 && pv.full.counts.to_compliant === 1,
    'assigning to the customer: three would become not compliant, one compliant', msg(r));
  check(pv?.full.changed.length === 4 && pv.full.changed[0].change === 'to_not_compliant' && pv.full.changed.every((x) => /^RO-PC/.test(x.name) && x.beforeWords === 'Not covered'),
    'the changed devices are named, worst first, from "Not covered"', J(pv?.full.changed));
  check(pv?.approval.needed === true && pv.approval.why === 'assignment_wider', 'and a second person must approve', J(pv?.approval));
  check(!(await prisma.securityPolicyRollout.count({ where: { policyId: pol.id } })) && !(await prisma.securityPolicyAssignment.count({ where: { policyId: pol.id } }))
    && !(await prisma.activityLog.count({ where: { resourceId: pol.id, action: { in: ['SECURITY_POLICY_ROLLOUT_PROPOSED', 'SECURITY_POLICY_ASSIGNED'] } } })), 'the preview wrote nothing');

  section('Who may preview and propose');
  r = await req('POST', '/security/policy-rollouts/preview', { s: s.user, body: { policyId: pol.id, change: toCustomer } });
  check(r.status === 403, 'a Business User without security:configure is refused', msg(r));
  r = await req('POST', '/security/policy-rollouts/preview', { s: s.ob, body: { policyId: pol.id, change: toCustomer } });
  check(r.status === 404, 'another business\'s owner gets a 404', msg(r));
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: toCustomer, reason: 'x' } });
  check(r.status === 400 && code(r) === 'BAD_REASON', 'a reason is required', msg(r));
  r = await req('POST', '/security/policy-rollouts/preview', { s: s.o1, body: { policyId: pol.id, change: { ...toCustomer, exclude: true, pilotGroupId: pilot.id } } });
  check(r.status === 400 && code(r) === 'NOT_STAGEABLE', 'an exclusion cannot go through a pilot', msg(r));

  section('Propose, then a second person approves');
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: toCustomer, reason: REASON } });
  const ro1 = r.data;
  check(r.status === 201 && ro1.state === 'pending_approval' && ro1.needsApproval && ro1.proposedByMe && !ro1.canApprove && ro1.canDecline, 'proposed: waiting, and the proposer may withdraw but not approve', msg(r));
  check(!(await prisma.securityPolicyAssignment.count({ where: { policyId: pol.id } })), 'nothing is assigned while it waits');
  check(ro1?.enforcement?.startsWith('Enforcement is not available.'), 'the answer says enforcement is not available', ro1?.enforcement);
  r = await req('POST', `/security/policy-rollouts/${ro1.id}/approve`, { s: s.o1 });
  check(r.status === 403 && code(r) === 'APPROVE_SAME_PERSON', 'the proposer cannot approve it', msg(r));
  r = await req('POST', `/security/policy-rollouts/${ro1.id}/approve`, { s: s.ob });
  check(r.status === 404, 'nor can another business\'s owner (404)', msg(r));
  r = await req('POST', `/security/policy-rollouts/${ro1.id}/approve`, { s: s.o2 });
  check(r.status === 200 && r.data.state === 'applied' && r.data.decidedBy && r.data.assignmentId, 'owner 2 approves: applied', msg(r));
  const asg = await prisma.securityPolicyAssignment.findMany({ where: { policyId: pol.id, endedAt: null } });
  check(asg.length === 1 && asg[0].scopeKind === 'customer' && asg[0].createdById === owner1.id, 'one customer assignment, made by the proposer', J(asg));
  const logs = await prisma.activityLog.findMany({ where: { resourceId: pol.id, action: { in: ['SECURITY_POLICY_ROLLOUT_PROPOSED', 'SECURITY_POLICY_ROLLOUT_APPROVED', 'SECURITY_POLICY_ASSIGNED'] } }, orderBy: { createdAt: 'asc' } });
  check(J(logs.map((l) => l.action)) === J(['SECURITY_POLICY_ROLLOUT_PROPOSED', 'SECURITY_POLICY_ROLLOUT_APPROVED', 'SECURITY_POLICY_ASSIGNED']) && logs[1].actorId === owner2.id,
    'audited: proposed, approved (by owner 2), assigned', J(logs.map((l) => [l.action, l.actorId])));
  check(logs.every((l) => !J(l.metadata).includes(REASON) && !J(l.metadata).includes('RO-PC')) && logs[0].metadata.predicted?.to_not_compliant === 3,
    'the audit carries ids and counts, never the reason or a device name', J(logs.map((l) => l.metadata)));

  section('Verification: predicted against observed');
  r = await req('GET', `/security/policy-rollouts/${ro1.id}`, { s: s.user });
  const v0 = r.data?.verification;
  check(r.status === 200 && v0 && !v0.summary.verified && v0.summary.awaiting_assessment === 1 && v0.devices.length === 1 && v0.devices[0].id === pcs[0].id
      && r.data.prediction.hidden === 3 && !r.data.canApprove && !r.data.canRollback,
    'a reader who can see one device sees only that one, "not assessed since the change"; the other three are counted, never listed; no buttons', J({ v0, hidden: r.data?.prediction?.hidden }));
  r = await req('GET', `/security/policy-rollouts/${ro1.id}`, { s: s.o2 });
  check(r.data?.verification?.summary.awaiting_assessment === 4 && !r.data.verification.summary.verified, 'the owner sees all four waiting; nothing verified', J(r.data?.verification?.summary));
  await sleep(50);
  await setFinding(pcs[0], UAC, 'fail', new Date());
  await setFinding(pcs[1], UAC, 'pass', new Date());
  r = await req('GET', `/security/policy-rollouts/${ro1.id}`, { s: s.o2 });
  const v1 = r.data?.verification;
  const verdict = (id) => v1?.devices.find((d) => d.id === id)?.verdict;
  check(verdict(pcs[0].id) === 'as_predicted' && verdict(pcs[1].id) === 'differs' && verdict(pcs[2].id) === 'awaiting_assessment' && !v1.summary.verified,
    'pc1 reported again as predicted, pc2 differs (now passes), pc3 still waits; not verified', J(v1?.devices.map((d) => [d.name, d.verdict])));
  await setFinding(pcs[1], UAC, 'fail', new Date());
  for (const p of pcs.slice(2)) await setFinding(p, UAC, p === pcs[3] ? 'pass' : 'fail', new Date());
  r = await req('GET', `/security/policy-rollouts/${ro1.id}`, { s: s.o2 });
  check(r.data?.verification?.summary.verified === true, 'once every device reported again as predicted, it is verified', J(r.data?.verification?.summary));

  section('Roll back an assignment rollout');
  r = await req('POST', `/security/policy-rollouts/${ro1.id}/rollback`, { s: s.o1plain });
  check(r.status === 200 && r.data.state === 'rolled_back' && r.data.rolledBackBy, 'rolled back', msg(r));
  const ended = await prisma.securityPolicyAssignment.findUnique({ where: { id: asg[0].id } });
  check(ended.endedAt && ended.endReason === 'removed' && ended.endedById === owner1.id, 'its assignment ended as removed, by the person who rolled it back', J(ended));
  r = await req('POST', `/security/policy-rollouts/${ro1.id}/rollback`, { s: s.o1plain });
  check(r.status === 409, 'and it cannot be rolled back twice', msg(r));

  section('A staged rollout: the pilot first, then everyone');
  r = await req('POST', '/security/policy-rollouts/preview', { s: s.o1, body: { policyId: pol.id, change: { ...toCustomer, pilotGroupId: pilot.id } } });
  check(r.status === 200 && r.data.pilot?.devices === 4 && r.data.pilot.counts.unchanged === 3 && r.data.pilot.changed.length === 1 && r.data.pilot.changed[0].id === pcs[0].id && r.data.approval.why === 'pilot',
    'the pilot preview changes only the pilot group\'s device', msg(r));
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: { ...toCustomer, pilotGroupId: pilot.id }, reason: 'Pilot first, then all' } });
  const ro2 = r.data;
  r = await req('POST', `/security/policy-rollouts/${ro2.id}/approve`, { s: s.o2 });
  check(r.status === 200 && r.data.stage === 'pilot' && r.data.pilotAssignmentId && !r.data.assignmentId && r.data.canWiden, 'approved: at its pilot', msg(r));
  let open = await prisma.securityPolicyAssignment.findMany({ where: { policyId: pol.id, endedAt: null } });
  check(open.length === 1 && open[0].scopeKind === 'group' && open[0].groupId === pilot.id, 'only the pilot group is assigned', J(open));
  r = await req('POST', `/security/policy-rollouts/${ro2.id}/widen`, { s: s.o1, body: {} });
  check(r.status === 200 && r.data.stage === 'full' && r.data.assignmentId && r.data.widenedBy && !r.data.canWiden, 'widened to everyone', msg(r));
  open = await prisma.securityPolicyAssignment.findMany({ where: { policyId: pol.id, endedAt: null } });
  check(open.length === 1 && open[0].scopeKind === 'customer', 'the pilot ended and the customer assignment is the one in force', J(open.map((a) => a.scopeKind)));
  check(await prisma.activityLog.count({ where: { resourceId: pol.id, action: 'SECURITY_POLICY_ROLLOUT_WIDENED' } }) === 1, 'the widening is audited');

  section('One device: applied at once, decided by nobody');
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: { kind: 'assignment', scope: 'endpoint', customerId: A.id, endpointId: pcs[3].id, exclude: true }, reason: 'pc4 is a kiosk' } });
  check(r.status === 201 && r.data.state === 'applied' && !r.data.needsApproval && !r.data.decidedBy && r.data.assignmentId, 'an exclusion for one device is applied when proposed', msg(r));

  section('A revision: approved, applied with its reason, then rolled back by a new revision');
  const doc2 = { schema: 1, settings: [{ control: UAC, value: 'required' }, { control: NLA, value: 'required' }] };
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: { kind: 'revision', document: doc2 }, reason: 'Add NLA' } });
  const ro3 = r.data;
  check(r.status === 201 && ro3.state === 'pending_approval' && ro3.baseRevision === 1, 'a revision of a customer-wide policy waits for approval', msg(r));
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: { kind: 'revision', document: doc2 }, reason: 'Add NLA again' } });
  const roStale = r.data;
  r = await req('POST', `/security/policy-rollouts/${ro3.id}/approve`, { s: s.o2 });
  check(r.status === 200 && r.data.revisionNumber === 2, 'approved: revision 2', msg(r));
  const rev2 = await prisma.securityPolicyRevision.findUnique({ where: { policyId_number: { policyId: pol.id, number: 2 } } });
  check(rev2?.reason === 'Add NLA' && rev2.createdById === owner1.id && rev2.document.settings.length === 2, 'revision 2 keeps the proposal\'s reason and proposer', J(rev2));
  r = await req('POST', `/security/policy-rollouts/${roStale.id}/approve`, { s: s.o2 });
  check(r.status === 409 && code(r) === 'APPROVE_STALE_REVISION', 'a proposal made against revision 1 can no longer be approved', msg(r));
  r = await req('POST', `/security/policy-rollouts/${ro3.id}/rollback`, { s: s.o1plain });
  check(r.status === 409 && code(r) === 'ROLLBACK_IS_A_REVISION', 'a revision is not rolled back in place', msg(r));
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: { kind: 'revision', rollbackOf: ro3.id }, reason: 'NLA broke the kiosks' } });
  const ro4 = r.data;
  check(r.status === 201 && ro4.state === 'pending_approval' && ro4.rollbackOfId === ro3.id, 'rolling back is a new proposal', msg(r));
  r = await req('POST', `/security/policy-rollouts/${ro4.id}/approve`, { s: s.o2 });
  const rev3 = await prisma.securityPolicyRevision.findUnique({ where: { policyId_number: { policyId: pol.id, number: 3 } } });
  const rev1 = await prisma.securityPolicyRevision.findUnique({ where: { policyId_number: { policyId: pol.id, number: 1 } } });
  check(r.status === 200 && rev3?.digest === rev1.digest, 'approved: revision 3 has revision 1\'s settings', msg(r));
  r = await req('GET', `/security/policy-rollouts/${ro3.id}`, { s: s.o1 });
  check(r.data?.state === 'rolled_back', 'and the rolled-back rollout says so', r.data?.state);

  section('Decline and withdraw');
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: { kind: 'revision', document: doc2 }, reason: 'Try NLA again' } });
  const ro5 = r.data;
  r = await req('POST', `/security/policy-rollouts/${ro5.id}/decline`, { s: s.o2 });
  check(r.status === 200 && r.data.state === 'rejected', 'another person declines: rejected', msg(r));
  r = await req('POST', `/security/policy-rollouts/${roStale.id}/decline`, { s: s.o1 });
  check(r.status === 200 && r.data.state === 'cancelled', 'the proposer withdraws: cancelled', msg(r));
  r = await req('POST', `/security/policy-rollouts/${ro5.id}/approve`, { s: s.o2 });
  check(r.status === 409, 'a declined rollout cannot be approved', msg(r));
  r = await req('GET', `/security/policy-rollouts?policyId=${pol.id}`, { s: s.user });
  check(r.status === 200 && r.data.rollouts.length === 7 && r.data.mode === 'audit', 'the list shows every rollout, to a reader too', J(r.data?.rollouts?.map((x) => x.state)));

  section('0151 keeps the history');
  check(await dbRefused(() => prisma.securityPolicyRollout.update({ where: { id: ro1.id }, data: { reason: 'rewritten' } }), /what was proposed never changes/) === true, 'the reason cannot be rewritten');
  check(await dbRefused(() => prisma.securityPolicyRollout.update({ where: { id: ro5.id }, data: { state: 'pending_approval', decidedById: null, decidedAt: null } }), /does not change/) === true, 'a declined rollout cannot be re-opened');
  check(await dbRefused(() => prisma.securityPolicyRollout.delete({ where: { id: ro1.id } }), /never deleted/) === true, 'a rollout cannot be deleted');
  r = await req('POST', '/security/policy-rollouts', { s: s.o1, body: { policyId: pol.id, change: { kind: 'revision', document: doc2 }, reason: 'One more try' } });
  const sp = await dbRefused(() => prisma.$executeRawUnsafe(`UPDATE "SecurityPolicyRollout" SET state = 'applied', "appliedAt" = now(), "revisionNumber" = 9, "decidedAt" = now(), "decidedById" = "proposedById" WHERE id = $1`, r.data.id), /decision_check/);
  check(sp === true, 'the proposer cannot be written in as the approver', String(sp));
  const now = new Date();
  check(await dbRefused(() => prisma.securityPolicyRollout.create({ data: { id: `ro${sfx}x0000001`, policyId: pol.id, tenantId: tenant.id, customerId: A.id, kind: 'revision', change: {}, reason: 'sneaky', baseRevision: 3, prediction: {}, needsApproval: false, state: 'applied', proposedById: owner1.id, proposedAt: now, expiresAt: new Date(now.getTime() + 7 * 24 * HOUR), appliedAt: now, revisionNumber: 4 } }), /starts pending/) === true,
    'a rollout cannot be inserted already applied');

  section('Nothing reached a device');
  check(J(await deviceWrites()) === J(before), 'no command, diagnostic run or action job was created', J(await deviceWrites()));
  console.log(`\n  suite time ${Math.round((Date.now() - started) / 1000)} s`);
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses, eps = created.endpoints;
    await prisma.securityPolicyDrift.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => undefined);
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpointGroupMember.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: eps } } });
    // Rollouts, policies and assignments go with their customer (cascade); the group with them.
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } }).catch((e) => console.error('endpoints:', e.message.slice(0, 300)));
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('businesses:', e.message.slice(0, 300)));
    await prisma.endpointGroup.deleteMany({ where: { id: { in: created.groups } } }).catch(() => undefined);
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', e.message.slice(0, 300)));
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    const logs = api?.log ?? '';
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); console.log(`\n── API output (last 6000 characters)\n${logs.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
