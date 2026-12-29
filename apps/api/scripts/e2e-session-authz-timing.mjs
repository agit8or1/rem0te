#!/usr/bin/env node
/**
 * 0.320 (§334, sec.session-authz-timing): what happens to a session that is
 * already signed in when its authorization changes, and how fast.
 *
 * A synthetic console session (a real sign-in cookie for a test person) keeps
 * asking for something it may see, back to back, while a second person takes
 * that access away through the console's own route. For each change the suite
 * records when the change was asked for and answered, every probe's start,
 * end and status, and checks the documented effect (docs/remote-access-trust.md,
 * "When authorization changes mid-session"):
 *
 *   - every request is authorized from the database when it arrives (the JWT
 *     names the person, not their rights), so no probe that STARTED after the
 *     change was answered is allowed;
 *   - the change is in the audit log, naming who made it;
 *   - suspension also ends the session itself (401, not only 403/404).
 *
 * Changes driven, each through its route:
 *   assignment_revoked     POST  /technicians/assignments/:id/revoke
 *   capabilities_narrowed  PATCH /businesses/:id/users/:userId/capabilities
 *   platform_admin_removed PATCH /users/:userId/platform-admin (with step-up)
 *   user_suspended         PATCH /users/:userId/suspend
 *
 * Timing is written to SESSION_AUTHZ_TIMING_OUT (JSON) when that is set, and
 * printed. It is a loopback measurement on one test machine, never a
 * guarantee: the claim tested is the ordering (no allowed probe starts after
 * the change is answered), not a number of milliseconds.
 *
 * What this does NOT show: a RustDesk, terminal or file-transfer session on a
 * device. Live Managed Secure Access sessions are e2e-msa-policy-narrowing's
 * and e2e-msa-revocation's; queued signed actions are e2e-approved-action's
 * (requester_no_longer_authorized); terminals are e2e-terminal's.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-session-authz-timing.mjs
 *
 * Self-starting: its API runs from dist/ on SESSION_AUTHZ_API_PORT (4994,
 * 4995 reserved). It removes everything it creates, and fails if any table
 * but ActivityLog holds a row more or fewer than before.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SESSION_AUTHZ_API_PORT ?? 4994);
if ([3000, 3001, 3201, 3202, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'session-authz-e2e-password-320';
const VERSION_FILE = path.resolve(here, '..', '..', '..', 'version.json');

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? v.toString() : v));
const now = () => performance.now();

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE, MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off',
  AUTO_MIGRATION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', STALE_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  ROTATE_AFTER_USE_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', GEOIP_DB_PATH: path.join(here, 'no-such-geoip.mmdb'),
};
delete env.PUBLIC_API_URL;
delete env.MSA_GRANTS;
delete env.INTEGRATION_PEERS_FILE;
let api;
async function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function stopApi() { if (!api || api.exitCode !== null || api.signalCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }

async function req(method, p, { s, body, business } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${m[1]}` };
}
async function stepUp(s) {
  const r = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { cookie: `${s.cookie}; step_up=${m[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const ok = (r) => r.status === 200 || r.status === 201 || r.status === 204;

/**
 * Probe `probe()` back to back while `change()` runs, then a little longer.
 * A probe is allowed (2xx), refused (401/403/404) or other (e.g. 429).
 */
async function race(name, probe, change, { settleMs = 400 } = {}) {
  const probes = [];
  let stop = false;
  const loop = (async () => {
    while (!stop) {
      const start = now();
      let status = 0;
      try { status = (await probe()).status; } catch { status = -1; }
      probes.push({ start, end: now(), status });
      await sleep(5);
    }
  })();
  await sleep(120); // a few allowed probes first
  const changeStart = now();
  const res = await change();
  const changeEnd = now();
  await sleep(settleMs);
  stop = true;
  await loop;
  const allowed = (p) => p.status >= 200 && p.status < 300;
  const refused = (p) => [401, 403, 404].includes(p.status);
  const before = probes.filter((p) => p.end < changeStart);
  const startedAfter = probes.filter((p) => p.start > changeEnd);
  const firstRefused = startedAfter.find(refused) ?? null;
  const lastAllowed = [...probes].reverse().find(allowed) ?? null;
  const t = {
    change: name, changeStatus: res.status, changeMs: Math.round(changeEnd - changeStart),
    probes: probes.length, allowedBeforeChange: before.filter(allowed).length,
    allowedStartedAfterAnswer: startedAfter.filter(allowed).length,
    refusedStatus: firstRefused?.status ?? null,
    firstRefusalAfterAnswerMs: firstRefused ? Math.round(firstRefused.end - changeEnd) : null,
    lastAllowedEndRelativeToAnswerMs: lastAllowed ? Math.round(lastAllowed.end - changeEnd) : null,
    otherStatuses: [...new Set(probes.filter((p) => !allowed(p) && !refused(p)).map((p) => p.status))],
  };
  timings.push(t);
  console.log(`    timing ${J(t)}`);
  return { res, t };
}
const timings = [];

const created = { businesses: [], users: [], endpoints: [], countsBefore: null };
async function tableCounts() {
  const tables = await prisma.$queryRawUnsafe(`SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' AND table_name NOT IN ('ActivityLog', '_prisma_migrations') ORDER BY table_name`);
  const out = {};
  for (const { table_name: t } of tables) out[t] = Number((await prisma.$queryRawUnsafe(`SELECT count(*)::bigint AS n FROM "${t}"`))[0].n);
  return out;
}
const auditOf = (action, resourceId, actorId) => prisma.activityLog.findFirst({ where: { action, resourceId, actorId }, orderBy: { createdAt: 'desc' } });

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const T = tenant.id;
  const roleUser = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } }) ?? await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  await confirmEverythingAsks(prisma);
  await startApi();
  const l2 = await prisma.technicianPreset.findUnique({ where: { key: 'l2-technician' } });
  if (!l2) throw new Error('the l2-technician preset is missing');
  const starters = createRequire(import.meta.url)(path.join(dist, 'script-library', 'starter-catalog.js')).STARTER_SCRIPTS;
  for (let i = 0; i < 120; i++) {
    if (await prisma.script.count({ where: { scope: 'GLOBAL', name: { in: starters.map((x) => x.name) } } }) >= starters.length) break;
    await sleep(500);
  }
  created.countsBefore = await tableCounts();

  section('Fixtures (synthetic): one business, two Platform Admins, a technician, two members, one device');
  const biz = await prisma.customer.create({ data: { tenantId: T, name: `AuthzTiming ${sfx}` } });
  created.businesses.push(biz.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, { member = false, admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `authz-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Authz', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (member) await prisma.membership.create({ data: { userId: u.id, tenantId: T, customerId: biz.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:connect'] } });
    return u;
  };
  const admin = await mkUser('admin', { admin: true });
  const admin2 = await mkUser('admin2', { admin: true });
  const tech = await mkUser('tech');
  const m1 = await mkUser('m1', { member: true });
  const m2 = await mkUser('m2', { member: true });
  const asg = await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: biz.id, userId: tech.id, presetId: l2.id, capabilities: [], reason: 'e2e session authz timing' } });
  const ep = await prisma.endpoint.create({ data: {
    tenantId: T, customerId: biz.id, name: `AUTHZ-${sfx}`, hostname: `AUTHZ-${sfx}`, platform: 'Windows', status: 'ACTIVE',
    isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), agentVersion: '0.73.0', deviceClass: 'WORKSTATION' } });
  created.endpoints.push(ep.id);
  check(true, 'fixtures written');

  const sAdmin = await stepUp(await login(admin.email));
  const sTech = await login(tech.email);
  const sM1 = await login(m1.email);
  const sM2 = await login(m2.email);
  const sAdmin2 = await login(admin2.email);

  // Before anything changes, each session may see what it is probed for.
  const probeTech = () => req('GET', `/endpoints/${ep.id}`, { s: sTech, business: biz.id });
  const probeM1 = () => req('GET', `/endpoints/${ep.id}`, { s: sM1 });
  const probeM2 = () => req('GET', `/endpoints/${ep.id}`, { s: sM2 });
  const probeAdmin2 = () => req('GET', '/users/platform-admins', { s: sAdmin2 });
  section('Before: every synthetic session is allowed');
  for (const [n, p] of [['technician (L2 preset assignment)', probeTech], ['member m1', probeM1], ['member m2', probeM2], ['Platform Admin 2', probeAdmin2]]) {
    const r = await p();
    check(ok(r), `${n}: allowed`, msg(r));
  }

  const ordering = (t, label) => {
    check(t.allowedBeforeChange > 0, `${label}: the session was in use when the change was made (${t.allowedBeforeChange} allowed probes before it)`, J(t));
    check(t.allowedStartedAfterAnswer === 0, `${label}: no probe that started after the change was answered was allowed`, J(t));
    check(t.firstRefusalAfterAnswerMs !== null, `${label}: a later probe was refused (${t.refusedStatus})`, J(t));
  };

  section('A technician whose assignment is revoked mid-session (assignment_revoked)');
  {
    const { res, t } = await race('assignment_revoked', probeTech, () => req('POST', `/technicians/assignments/${asg.id}/revoke`, { s: sAdmin, body: { reason: 'e2e mid-session' } }));
    check(ok(res), 'the revocation succeeded', msg(res));
    ordering(t, 'assignment revoked');
    // Observed 2026-12-29: 401, because a technician whose only path in is gone resolves to no actor at all (not an ended session).
    check([401, 403, 404].includes(t.refusedStatus), `refused (${t.refusedStatus}): nothing is left for the session to act as`, J(t));
    const row = await auditOf('TECHNICIAN_ASSIGNMENT_REVOKED', asg.id, admin.id);
    check(!!row, 'TECHNICIAN_ASSIGNMENT_REVOKED is in the audit log, naming the Platform Admin who revoked it', J(row));
  }

  section('A member whose capabilities are narrowed mid-session (capabilities_narrowed)');
  {
    const { res, t } = await race('capabilities_narrowed', probeM1, () => req('PATCH', `/businesses/${biz.id}/users/${m1.id}/capabilities`, { s: sAdmin, body: { capabilities: [] } }));
    check(ok(res), 'the narrowing succeeded', msg(res));
    ordering(t, 'capabilities narrowed');
    const mem = await prisma.membership.findFirst({ where: { userId: m1.id }, select: { id: true } });
    const row = await auditOf('USER_CAPABILITIES_UPDATED', mem?.id, admin.id);
    check(!!row, 'USER_CAPABILITIES_UPDATED is in the audit log, naming who made the change', J(row));
  }

  section('A Platform Admin removed mid-session (platform_admin_removed)');
  {
    const { res, t } = await race('platform_admin_removed', probeAdmin2, () => req('PATCH', `/users/${admin2.id}/platform-admin`, { s: sAdmin, body: { enabled: false } }));
    check(ok(res), 'the removal succeeded (with step-up)', msg(res));
    ordering(t, 'Platform Admin removed');
    const row = await prisma.activityLog.findFirst({ where: { actorId: admin.id, resourceId: admin2.id, action: 'USER_UPDATED' }, orderBy: { createdAt: 'desc' } });
    check(!!row, 'USER_UPDATED is in the audit log, naming who removed it', J(row));
  }

  section('A member suspended mid-session (user_suspended)');
  {
    const { res, t } = await race('user_suspended', probeM2, () => req('PATCH', `/users/${m2.id}/suspend`, { s: sAdmin }));
    check(ok(res), 'the suspension succeeded', msg(res));
    ordering(t, 'suspended');
    check(t.refusedStatus === 401, 'refused as signed out (401): suspension ends the session itself', J(t));
    const after = await req('GET', '/auth/me', { s: sM2 });
    check(after.status === 401, 'the old cookie no longer signs in anywhere', msg(after));
    const row = await auditOf('USER_SUSPENDED', m2.id, admin.id);
    check(!!row, 'USER_SUSPENDED is in the audit log, naming who suspended', J(row));
  }

  section('Control: a session nobody changed is still allowed');
  {
    const r = await req('GET', `/endpoints/${ep.id}`, { s: sAdmin });
    check(ok(r), 'the Platform Admin who made the changes is unaffected', msg(r));
  }

  if (process.env.SESSION_AUTHZ_TIMING_OUT) {
    writeFileSync(process.env.SESSION_AUTHZ_TIMING_OUT, `${J({ schema: 'rem0te-session-authz-timing/1', measuredAt: new Date().toISOString(), host: 'loopback test API', timings }, null, 2)}\n`);
  }
}

async function cleanup() {
  const ids = created.endpoints;
  const identities = created.users.map((id) => `user:${id}`);
  await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
  await prisma.privilegedActivity.deleteMany({ where: { OR: [{ identity: { in: identities } }, { endpointId: { in: ids } }, { customerId: { in: created.businesses } }] } });
  await prisma.identityPause.deleteMany({ where: { identity: { in: identities } } });
  await prisma.securityAlert.deleteMany({ where: { identity: { in: identities } } });
  await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } });
  await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
  await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
  await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
  await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } });
  await prisma.user.deleteMany({ where: { id: { in: created.users } } });
}

try {
  await all();
} catch (err) {
  fail++; failures.push(String(err?.stack ?? err));
  console.error(err);
  if (api?.log) console.error(api.log.slice(-2000));
} finally {
  await stopApi().catch(() => {});
  try {
    await cleanup();
    if (created.countsBefore) {
      section('Clean-up: every table but the sealed audit log holds exactly the rows it held before the suite began');
      const after = await tableCounts();
      const diff = Object.keys({ ...created.countsBefore, ...after }).filter((t) => (created.countsBefore[t] ?? 0) !== (after[t] ?? 0))
        .map((t) => `${t}: ${created.countsBefore[t] ?? 0} → ${after[t] ?? 0}`);
      check(diff.length === 0, 'nothing left behind', diff.join('; '));
    }
  } catch (e) {
    fail++; failures.push(`cleanup: ${e?.stack ?? e}`); console.error('cleanup:', e);
  }
  await prisma.$disconnect();
}
console.log(`\nsession authz timing: ${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
