#!/usr/bin/env node
/**
 * End-to-end proof of security finding exceptions (v0.124, sec.exceptions, §117):
 *   - no security:configure is a 403, on granting and on ending;
 *   - a NEVER_EXCEPTABLE control (BitLocker) is refused (CONTROL_NOT_EXCEPTABLE)
 *     before anything else is asked or written;
 *   - with the policy set to ask, granting asks to confirm it is you
 *     (security.exception) and writes nothing until it is confirmed; ending
 *     never asks;
 *   - the audit rows carry ids, the control, the scope, the expiry and
 *     hasReason, never the reason's text;
 *   - the live score keeps its pass count and its excepted count goes up; the
 *     daily row and the Center's roll-up count excepted controls apart; the
 *     Center's findings list counts and filters them, and the finding keeps
 *     its real status (fail);
 *   - a customer-wide exception holds only on computers whose evidence is the
 *     one it was granted against; a group exception only on members;
 *   - a changed fingerprint ends a one-computer exception (evidence_changed),
 *     and expiry ends one (expired), both audited, from the score sweep;
 *   - another business's ids are a 404; a Business User with
 *     security:configure may except only a computer they can see, and never
 *     a group or the whole customer;
 *   - the database refuses an edit of an exception.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-exceptions.mjs
 *
 * Port 4181 (the API; 4182–4183 are reserved for this suite). SCORE_SWEEP is
 * on, every 5 seconds (NODE_ENV=test), because it is the sweep that ends
 * exceptions; it writes today's score row for the scratch database's active
 * computers, as it would in production. The suite sets every confirmation
 * to ask for its run and puts the rows it found back afterwards.
 *
 * INTEGRATION, not Windows: findings are written to the database the way
 * SecurityFindingsService writes them.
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
const PORT = Number(process.env.SECURITY_EXCEPTIONS_API_PORT ?? 4181);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const { confirmEverythingAsks } = await import(path.join(here, 'lib', 'confirm-asks.mjs'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secexc-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;
const REASON = `Legacy label printer ${sfx} needs SMB 1.0 until it is replaced`;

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
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'on', SCORE_SWEEP_SECONDS: '5', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, business, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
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
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const created = { businesses: [], users: [], endpoints: [], groups: [] };
let savedPolicy = null;
const fp = (controlId, tag) => K.fingerprintOf(controlId, 'fail', { fixture: tag });

async function until(fn, ms = 60_000) {
  const t = Date.now();
  while (Date.now() - t < ms) { const v = await fn(); if (v) return v; await sleep(1000); }
  return null;
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, an owner each, Business Users with and without security:configure');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SX Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SX Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `sx-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SX', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const viewer = await mkUser('viewer', A, roleUser, { capabilities: ['computers:view', 'computers:edit', 'security:view'] });
  const userCfg = await mkUser('user-cfg', A, roleUser, { capabilities: ['computers:view', 'security:view', 'security:configure'] });

  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, customer = A) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc1 = await mkEp(`SX-PC1-${sfx}`);
  const pc2 = await mkEp(`SX-PC2-${sfx}`);
  const pc3 = await mkEp(`SX-PC3-${sfx}`);
  const pcB = await mkEp(`SX-PCB-${sfx}`, B);
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc1.id, userId: userCfg.id } });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc1.id, userId: viewer.id } });
  const group = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: A.id, name: `SX printers ${sfx}`, kind: 'STATIC' } });
  created.groups.push(group.id);
  await prisma.endpointGroupMember.create({ data: { endpointGroupId: group.id, endpointId: pc3.id } });

  // Findings: every control passes, except SMB 1.0 client (the same evidence on pc1, pc2 and pcB, another on pc3), BitLocker and Guest on pc1.
  const SMB = 'win.smb1.client_disabled', BL = 'win.bitlocker.os_volume', GUEST = 'win.guest.disabled', TAMPER = 'win.defender.tamper';
  const FP_X = fp(SMB, 'x'), FP_Y = fp(SMB, 'y');
  const setFindings = async (ep, fails) => {
    const at = new Date(Date.now() - HOUR);
    await prisma.endpointSecurityFinding.createMany({
      data: K.CONTROLS.map((c) => {
        const f = fails[c.id];
        return {
          endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity,
          status: f ? 'fail' : 'pass', evidence: `fixture ${c.id}`, basis: { fixture: f ? 'fail' : 'pass' },
          fingerprint: f ?? K.fingerprintOf(c.id, 'pass', { fixture: 'pass' }), method: c.method, checkedAt: at, statusSince: at,
        };
      }),
    });
  };
  await setFindings(pc1, { [SMB]: FP_X, [BL]: fp(BL, 'x'), [GUEST]: fp(GUEST, 'x') });
  await setFindings(pc2, { [SMB]: FP_X, [GUEST]: fp(GUEST, 'x') });
  await setFindings(pc3, { [SMB]: FP_Y });
  await setFindings(pcB, { [SMB]: FP_X });
  const fid = async (ep, controlId) => (await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: ep.id, controlId } } })).id;

  savedPolicy = await prisma.confirmPolicy.findMany();
  const asks = await confirmEverythingAsks(prisma);
  check(asks > 30, `every confirmation set to ask for this run (${asks} functions)`);

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewer: await login(viewer.email), userCfg: await login(userCfg.email) };
  const t0 = new Date(Date.now() - 1000);
  const grant = (sess, body) => req('POST', '/security/exceptions', { s: sess, body });
  const excRows = () => prisma.securityException.findMany({ where: { customerId: { in: [A.id, B.id] } }, orderBy: { createdAt: 'asc' } });
  const audits = (action) => prisma.activityLog.findMany({ where: { action, createdAt: { gte: t0 }, customerId: { in: [A.id, B.id] } }, orderBy: { createdAt: 'asc' } });

  let r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.ownerA });
  const before = r.data?.posture?.counts;
  check(r.status === 200 && before?.excepted === 0 && before.fail === 3, 'before: pc1 scores three failures and nothing excepted', msg(r));

  section('security:configure is required');
  r = await grant(s.viewer, { findingId: await fid(pc1, SMB), reason: REASON });
  check(r.status === 403, 'a Business User with security:view but not security:configure cannot grant one (403)', msg(r));
  r = await req('POST', '/security/exceptions/0123456789abcdef/revoke', { s: s.viewer });
  check(r.status === 403, 'nor end one (403)', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-findings`, { s: s.viewer });
  check(r.status === 200 && r.data?.canConfigure === false, 'the device tab tells them they cannot (canConfigure false)', msg(r));

  section('Critical controls are never excepted');
  const ownerFresh = await stepUp(s.ownerA);
  r = await grant(ownerFresh, { findingId: await fid(pc1, BL), reason: REASON });
  check(r.status === 403 && code(r) === 'CONTROL_NOT_EXCEPTABLE', 'BitLocker on the Windows volume: 403 CONTROL_NOT_EXCEPTABLE, even freshly signed in', msg(r));
  r = await grant(s.ownerA, { findingId: await fid(pc1, BL), reason: REASON });
  check(r.status === 403 && code(r) === 'CONTROL_NOT_EXCEPTABLE', 'the refusal comes before the step-up (not STEP_UP_REQUIRED)', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-findings`, { s: s.ownerA });
  const blRow = r.data?.findings?.find((f) => f.controlId === BL);
  check(blRow?.exceptable === false && /stolen|lost/.test(blRow?.notExceptableWhy ?? '') && r.data?.canConfigure === true, 'the device tab marks it not exceptable, with why; the owner may configure', J(blRow));
  check((await excRows()).length === 0 && (await audits('SECURITY_EXCEPTION_GRANTED')).length === 0, 'nothing was written or audited');

  section('Granting asks to confirm it is you (security.exception), then writes the audit row and the exception');
  r = await grant(s.ownerA, { findingId: await fid(pc1, SMB), reason: REASON, expiresInDays: 30 });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh sign-in → 403 STEP_UP_REQUIRED', msg(r));
  check((await excRows()).length === 0 && (await audits('SECURITY_EXCEPTION_GRANTED')).length === 0, 'and nothing was written or audited');
  r = await grant(ownerFresh, { findingId: await fid(pc1, SMB), reason: 'ab' });
  check(r.status === 400 && code(r) === 'BAD_REASON', 'a reason under 3 characters: 400 BAD_REASON', msg(r));
  r = await grant(ownerFresh, { findingId: await fid(pc1, SMB), reason: REASON, expiresInDays: 366 });
  check(r.status === 400 && code(r) === 'BAD_EXPIRY', 'an expiry over 365 days: 400 BAD_EXPIRY', msg(r));
  r = await grant(ownerFresh, { findingId: await fid(pc1, TAMPER), reason: REASON });
  check(r.status === 409 && code(r) === 'FINDING_NOT_FAILING', 'a passing finding: 409 FINDING_NOT_FAILING', msg(r));
  r = await grant(ownerFresh, { findingId: await fid(pc1, SMB), reason: REASON, expiresInDays: 30 });
  const e1 = r.data;
  check(r.status === 201 && e1?.scopeKind === 'endpoint' && e1.endpointId === pc1.id && e1.state === 'active' && Math.abs(Date.parse(e1.expiresAt) - Date.now() - 30 * DAY) < 60_000, 'freshly signed in: granted for pc1, 30 days', msg(r));
  r = await grant(ownerFresh, { findingId: await fid(pc1, SMB), reason: REASON });
  check(r.status === 409 && code(r) === 'EXCEPTION_EXISTS', 'a second one for the same control and computer: 409 EXCEPTION_EXISTS', msg(r));
  const g1 = await audits('SECURITY_EXCEPTION_GRANTED');
  check(g1.length === 1 && g1[0].resourceId === e1.id && g1[0].metadata?.hasReason === true && g1[0].metadata.controlId === SMB && g1[0].metadata.scope === 'endpoint' && g1[0].metadata.expiresAt === e1.expiresAt,
    'audited: SECURITY_EXCEPTION_GRANTED with ids, the control, the scope, the expiry and hasReason', J(g1.map((a) => a.metadata)));
  check(!J(g1.map((a) => a.metadata)).includes('printer') && !J(g1.map((a) => a.metadata)).includes(sfx), 'the audit row holds no reason text', J(g1[0]?.metadata));

  section('The effect: the finding keeps its real status; the score counts it apart, never as passing');
  r = await req('GET', `/endpoints/${pc1.id}/security-findings`, { s: s.ownerA });
  const smb1 = r.data?.findings?.find((f) => f.controlId === SMB);
  check(smb1?.status === 'fail' && smb1.exception?.id === e1.id && smb1.exception.scopeKind === 'endpoint' && smb1.exception.expiresAt === e1.expiresAt && !('reason' in smb1.exception), 'pc1: SMB 1.0 client is still fail, with the exception named (no reason)', J(smb1));
  check(r.data?.excepted === 1, 'the device findings count one excepted', msg(r));
  r = await req('GET', `/endpoints/${pc1.id}/security-score`, { s: s.ownerA });
  const after = r.data?.posture?.counts;
  check(after?.pass === before.pass && after.excepted === before.excepted + 1 && after.fail === before.fail - 1, 'the live score: the pass count is unchanged, excepted goes up by one, fail down by one', J({ before, after }));
  r = await req('GET', `/endpoints/${pc1.id}/security-findings`, { s: s.viewer });
  check(r.data?.findings?.find((f) => f.controlId === SMB)?.exception?.id === e1.id, 'a reader with computers:view sees that it is excepted, and until when');

  section('Another business is a 404');
  r = await grant(await stepUp(s.ownerB), { findingId: await fid(pc1, GUEST), reason: REASON });
  check(r.status === 404, 'owner B naming A\'s finding: 404', msg(r));
  r = await req('POST', `/security/exceptions/${e1.id}/revoke`, { s: s.ownerB });
  check(r.status === 404, 'owner B ending A\'s exception: 404', msg(r));
  r = await req('GET', `/security/exceptions?customerId=${A.id}`, { s: s.ownerB });
  check(r.status === 404, 'owner B listing A\'s exceptions: 404', msg(r));
  r = await req('GET', '/security/exceptions', { s: s.ownerB });
  check(r.status === 200 && r.data?.total === 0, 'owner B\'s own list is empty', msg(r));

  section('Scope: a Business User may except only a computer they can see, and never a group or the customer');
  const userFresh = await stepUp(s.userCfg);
  r = await grant(userFresh, { findingId: await fid(pc2, GUEST), reason: REASON });
  check(r.status === 404, 'a computer they cannot see: 404', msg(r));
  r = await grant(userFresh, { findingId: await fid(pc1, GUEST), reason: REASON, scope: 'customer' });
  check(r.status === 403 && code(r) === 'SCOPE_TOO_WIDE', 'the whole customer: 403 SCOPE_TOO_WIDE', msg(r));
  r = await grant(userFresh, { findingId: await fid(pc1, GUEST), reason: REASON, scope: 'galaxy' });
  check(r.status === 400 && code(r) === 'BAD_SCOPE', 'an unknown scope: 400 BAD_SCOPE', msg(r));

  section('A customer-wide exception holds where the evidence is the same; a group exception on its members');
  r = await grant(ownerFresh, { findingId: await fid(pc2, SMB), reason: REASON, scope: 'customer' });
  const eCust = r.data;
  check(r.status === 201 && eCust?.scopeKind === 'customer' && eCust.endpointId === null && Math.abs(Date.parse(eCust.expiresAt) - Date.now() - 90 * DAY) < 60_000, 'customer-wide, from pc2\'s finding; 90 days by default', msg(r));
  const held = async (ep, c = SMB) => (await req('GET', `/endpoints/${ep.id}/security-findings`, { s: s.ownerA })).data?.findings?.find((f) => f.controlId === c)?.exception ?? null;
  check((await held(pc2))?.scopeKind === 'customer', 'it holds on pc2 (the same evidence)');
  check((await held(pc1))?.id === e1.id, 'on pc1 the one-computer exception is shown first (precedence)');
  check((await held(pc3)) === null, 'not on pc3, whose evidence is different');
  check((await (async () => (await req('GET', `/endpoints/${pcB.id}/security-findings`, { s: s.ownerB })).data?.findings?.find((f) => f.controlId === SMB)?.exception ?? null)()) === null, 'never on business B\'s computer with the same evidence');
  r = await grant(ownerFresh, { findingId: await fid(pc1, SMB), reason: REASON, scope: 'group', groupId: group.id });
  check(r.status === 400 && code(r) === 'NOT_IN_GROUP', 'a group the finding\'s computer is not in: 400 NOT_IN_GROUP', msg(r));
  r = await grant(ownerFresh, { findingId: await fid(pc3, SMB), reason: REASON, scope: 'group', groupId: group.id, expiresInDays: 365 });
  const eGrp = r.data;
  check(r.status === 201 && eGrp?.scopeKind === 'group' && eGrp.groupId === group.id, 'a group exception, from pc3 (a member), 365 days', msg(r));
  check((await held(pc3))?.id === eGrp.id, 'it holds on pc3');

  section('The Center: excepted counted apart, the real status kept; the roll-up and the daily row');
  r = await req('GET', '/security/compliance/findings?status=excepted&pageSize=100', { s: s.ownerA });
  check(r.status === 200 && r.data?.total === 3 && r.data.counts.excepted === 3 && r.data.findings.every((f) => f.status === 'fail' && f.exception) && r.data.counts.fail === 6,
    'the findings list: 3 excepted, each still fail; fail counts all 6 failures', msg(r));
  check(r.data?.canConfigure === true && r.data.findings.every((f) => f.canExcept === true), 'the owner is told they may grant exceptions here');
  r = await req('GET', `/security/compliance/findings?controlId=${BL}`, { s: s.ownerA });
  check(r.data?.findings?.[0]?.exceptable === false && r.data.findings[0].canExcept === false, 'BitLocker is not exceptable in the list either', msg(r));
  r = await req('GET', '/security/compliance/findings?status=excepted', { s: s.viewer });
  check(r.status === 200 && r.data?.total === 1 && r.data.canConfigure === false, 'a Business User sees the excepted finding of the computer they can see, and may not configure', msg(r));
  await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: [pc1.id, pc2.id, pc3.id] } } });
  const daily = await until(async () => {
    const rows = await prisma.endpointScoreDaily.findMany({ where: { endpointId: { in: [pc1.id, pc2.id, pc3.id] } } });
    return rows.length === 3 ? rows : null;
  }, 90_000);
  check(daily && daily.every((d) => d.postureExcepted === 1), 'the sweep\'s daily rows count one excepted control on each of pc1, pc2 and pc3', J(daily?.map((d) => d.postureExcepted)));
  r = await req('GET', '/security/compliance/summary', { s: s.ownerA });
  check(r.status === 200 && r.data?.posture?.excepted === 3, 'the Center\'s roll-up counts 3 excepted controls', msg(r));

  section('The list');
  r = await req('GET', '/security/exceptions', { s: s.ownerA });
  check(r.status === 200 && r.data?.total === 3 && r.data.exceptions.every((e) => e.reason === REASON && e.canRevoke) && r.data.canConfigure === true, 'the owner lists all three, with the reason, and may end each', msg(r));
  check(r.data?.exceptions?.find((e) => e.id === eGrp.id)?.target?.name === group.name, 'a group exception names its group');
  r = await req('GET', '/security/exceptions', { s: s.viewer });
  check(r.status === 200 && r.data?.total === 1 && r.data.exceptions[0].id === e1.id && r.data.exceptions[0].canRevoke === false, 'a Business User lists only the exception on the computer they see, and may not end it', msg(r));
  r = await req('GET', '/security/exceptions?state=forever', { s: s.ownerA });
  check(r.status === 400, 'an unknown state: 400', msg(r));

  section('A changed fingerprint ends a one-computer exception (evidence_changed)');
  const FP_Z = fp(SMB, 'z');
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc1.id, controlId: SMB } }, data: { fingerprint: FP_Z } });
  check((await held(pc1)) === null, 'at once, it no longer holds on pc1 (and the customer one does not either: other evidence)');
  const ended1 = await until(async () => { const e = await prisma.securityException.findUnique({ where: { id: e1.id } }); return e?.endedAt ? e : null; }, 30_000);
  check(ended1?.endReason === 'evidence_changed' && ended1.endedById === null, 'the sweep ended it: evidence_changed, by the server', J(ended1));
  const endAudit = async (id) => (await audits('SECURITY_EXCEPTION_ENDED')).filter((a) => a.resourceId === id);
  let ea = await endAudit(e1.id);
  check(ea.length === 1 && ea[0].metadata?.cause === 'evidence_changed' && !J(ea[0].metadata).includes('printer'), 'audited: SECURITY_EXCEPTION_ENDED, cause evidence_changed, no reason text', J(ea.map((a) => a.metadata)));
  check((await prisma.securityException.findUnique({ where: { id: eCust.id } })).endedAt === null, 'the customer-wide exception is not ended by one computer\'s change');

  section('Expiry ends one (expired)');
  const old = await prisma.securityException.create({
    data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, controlId: GUEST, scopeKind: 'endpoint', endpointId: pc2.id, fingerprint: fp(GUEST, 'x'), reason: REASON, createdById: ownerA.id, createdAt: new Date(Date.now() - 2 * DAY), expiresAt: new Date(Date.now() - 1000) },
  });
  check((await held(pc2, GUEST)) === null, 'past its expiry it holds nowhere, before the sweep has ended it');
  const ended2 = await until(async () => { const e = await prisma.securityException.findUnique({ where: { id: old.id } }); return e?.endedAt ? e : null; }, 30_000);
  check(ended2?.endReason === 'expired' && ended2.endedById === null, 'the sweep ended it: expired', J(ended2));
  ea = await endAudit(old.id);
  check(ea.length === 1 && ea[0].metadata?.cause === 'expired', 'audited: SECURITY_EXCEPTION_ENDED, cause expired', J(ea.map((a) => a.metadata)));

  section('Ending early never asks; the database refuses edits');
  r = await req('POST', `/security/exceptions/${eCust.id}/revoke`, { s: s.ownerA });
  check(r.status === 200 && r.data?.state === 'ended' && r.data.endReason === 'revoked', 'the owner ends the customer-wide one without a fresh sign-in, with every confirmation set to ask', msg(r));
  r = await req('POST', `/security/exceptions/${eCust.id}/revoke`, { s: s.ownerA });
  check(r.status === 409 && code(r) === 'EXCEPTION_ENDED', 'ending it again: 409 EXCEPTION_ENDED', msg(r));
  ea = await endAudit(eCust.id);
  check(ea.length === 1 && ea[0].metadata?.cause === 'revoked' && ea[0].actorId === ownerA.id, 'audited with who ended it', J(ea.map((a) => a.metadata)));
  check((await held(pc2)) === null, 'and it no longer holds on pc2');
  let refused = null;
  try { await prisma.securityException.update({ where: { id: eGrp.id }, data: { reason: 'changed my mind' } }); } catch (e) { refused = e; }
  check(!!refused && /only ended, never edited/.test(String(refused)), 'editing an open exception\'s reason is refused by the database', String(refused).slice(0, 200));
  refused = null;
  try { await prisma.securityException.update({ where: { id: eCust.id }, data: { endReason: 'expired' } }); } catch (e) { refused = e; }
  check(!!refused && /does not change/.test(String(refused)), 'an ended exception never changes again', String(refused).slice(0, 200));
  refused = null;
  try { await prisma.securityException.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, controlId: SMB, scopeKind: 'endpoint', endpointId: pcB.id, fingerprint: FP_X, reason: REASON, createdById: ownerA.id, expiresAt: new Date(Date.now() + DAY) } }); } catch (e) { refused = e; }
  check(!!refused && /not a computer of business/.test(String(refused)), 'another business\'s computer is refused by the database', String(refused).slice(0, 200));
  refused = null;
  try { await prisma.securityException.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, controlId: SMB, scopeKind: 'customer', fingerprint: FP_X, reason: REASON, createdById: ownerA.id, expiresAt: new Date(Date.now() + 366 * DAY) } }); } catch (e) { refused = e; }
  check(!!refused && /SecurityException_expiry_check/.test(String(refused)), 'an expiry over 365 days is refused by the database', String(refused).slice(0, 200));
  r = await req('GET', '/security/exceptions?state=ended', { s: s.ownerA });
  check(r.status === 200 && r.data?.total === 3 && r.data.exceptions.every((e) => e.state === 'ended' && !e.canRevoke), 'the ended list: three, none can be ended again', msg(r));
  const allMeta = J([...(await audits('SECURITY_EXCEPTION_GRANTED')), ...(await audits('SECURITY_EXCEPTION_ENDED'))].map((a) => a.metadata));
  check(!allMeta.includes(REASON) && !allMeta.includes('printer'), 'no audit row of this run holds the reason text', allMeta.slice(0, 300));
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    if (savedPolicy) {
      await prisma.confirmPolicy.deleteMany({});
      for (const p of savedPolicy) await prisma.confirmPolicy.create({ data: { key: p.key, value: p.value, updatedById: p.updatedById } });
    }
    await prisma.securityException.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointGroupMember.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointGroup.deleteMany({ where: { id: { in: created.groups } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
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
