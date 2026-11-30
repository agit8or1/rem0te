#!/usr/bin/env node
/**
 * End-to-end proof of the 0.104 customer onboarding checklist (UX P1-11, §103):
 * GET /onboarding, GET /onboarding/:id, PUT …/steps/:step/skipped,
 * PUT …/dismissed, POST …/reset.
 *
 *   - every step is judged from a fact: a site, a group, a deployment key
 *     (any state, or devices that joined without one), a device, an
 *     inventory; a device without an inventory is "waiting", never done;
 *   - device facts follow the reader's own visibility rule: a Business User
 *     counts only the devices they can see, and without computers:view the
 *     device steps are "unknown", never done or to do;
 *   - another customer's facts never count; another customer is a 404, as is
 *     a made-up id, and the list holds only listable customers;
 *   - only optional steps skip (STEP_NOT_OPTIONAL), only a Platform Admin or
 *     the customer's Business Owner changes the checklist (403), skipped
 *     steps are stored canonical, a skipped step that is done shows done;
 *   - put away, show, reset; each change audited once as ONBOARDING_CHANGED
 *     with ids and the op only; a no-op is not audited;
 *   - 0109's CHECK refuses a required step written directly.
 *
 * Self-starting: its own API from dist/ on ONBOARDING_API_PORT (4121) against
 * DATABASE_URL, which must name a scratch/test database. Fixtures are
 * namespaced and removed at the end.
 *
 * Run:  DATABASE_URL=…/rem0te_scratch_test node scripts/e2e-onboarding.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.ONBOARDING_API_PORT ?? 4121);
if ([3000, 3001, 3201, 3202, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'onboarding-e2e-password-1';
const TAG = `OB${sfx}`;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  HBBS_PRESENCE_HOST: '127.0.0.2', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off',
  AUTOMATION_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', STALE_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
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
async function call(s, method, p, body) {
  const h = { 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const text = await r.text();
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const get = (s, id) => call(s, 'GET', `/onboarding/${id}`);
const skip = (s, id, step, value) => call(s, 'PUT', `/onboarding/${id}/steps/${step}/skipped`, { value });
const dismiss = (s, id, value) => call(s, 'PUT', `/onboarding/${id}/dismissed`, { value });
const reset = (s, id) => call(s, 'POST', `/onboarding/${id}/reset`);
const states = (r) => Object.fromEntries((r.data?.steps ?? []).map((x) => [x.id, x.state]));
const audits = (bizId) => prisma.activityLog.findMany({ where: { action: 'ONBOARDING_CHANGED', resourceId: bizId }, orderBy: { createdAt: 'asc' } });

const created = { businesses: [], users: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): customers A and B');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Acme` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `${TAG} Birch` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `ob-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'OB', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const member = (u, biz, role, capabilities) => prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: biz.id, roleId: role.id, ...(capabilities ? { capabilities } : {}) } });
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), ownerB = await mkUser('owner-b'), userA = await mkUser('user-a'), noView = await mkUser('noview-a');
  await member(ownerA, A, roleOwner); await member(ownerB, B, roleOwner);
  await member(userA, A, roleUser, ['computers:view']);
  await member(noView, A, roleUser, ['computers:connect']);

  startApi();
  await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ admin, ownerA, ownerB, userA, noView })) S[k] = await login(u.email);

  section('A new customer: only "customer" is done');
  let r = await call(null, 'GET', `/onboarding/${A.id}`);
  check(r.status === 401, 'unauthenticated is a 401', msg(r));
  r = await get(S.ownerA, A.id);
  check(r.status === 200, 'the Business Owner reads it', msg(r));
  check(JSON.stringify((r.data?.steps ?? []).map((x) => x.id)) === JSON.stringify(['customer', 'site', 'groups', 'way_in', 'first_device', 'first_inventory']), 'six steps in order', JSON.stringify(states(r)));
  check(JSON.stringify(states(r)) === JSON.stringify({ customer: 'done', site: 'todo', groups: 'todo', way_in: 'todo', first_device: 'todo', first_inventory: 'todo' }), 'nothing else is done before it happens', JSON.stringify(states(r)));
  check(r.data?.summary?.done === 1 && r.data?.summary?.total === 6 && r.data?.summary?.complete === false && r.data?.summary?.next === 'site', 'summary: 1 of 6, next is the site', JSON.stringify(r.data?.summary));
  check(r.data?.may?.change === true && r.data?.may?.deploymentKeys === false && r.data?.dismissed === false, 'the owner may change it; deployment keys are a Platform Admin\'s', JSON.stringify(r.data?.may));
  check(r.data?.steps?.find((x) => x.id === 'way_in')?.adminOnly === true, 'the deployment key step says its page is a Platform Admin\'s');

  section('Scope');
  r = await get(S.ownerA, B.id);
  check(r.status === 403 && !r.data, 'another customer is refused, as GET /businesses/:id refuses it (403), and nothing is read', msg(r));
  r = await get(S.admin, 'cl0000000000000000000000x');
  check(r.status === 404, 'a made-up id is a 404', msg(r));
  r = await call(S.ownerA, 'GET', '/onboarding');
  check(r.status === 200 && Object.keys(r.data ?? {}).includes(A.id) && !Object.keys(r.data ?? {}).includes(B.id), 'the list holds only the owner\'s customer', msg(r));
  r = await call(S.admin, 'GET', '/onboarding');
  check(r.status === 200 && r.data?.[A.id] && r.data?.[B.id] && r.data[A.id].done === 1, 'a Platform Admin\'s list holds both', msg(r));
  r = await get(S.noView, A.id);
  check(r.status === 200 && JSON.stringify(states(r)) === JSON.stringify({ customer: 'done', site: 'todo', groups: 'todo', way_in: 'unknown', first_device: 'unknown', first_inventory: 'unknown' }), 'without computers:view the device steps are unknown, never done or to do', JSON.stringify(states(r)));
  check(r.data?.may?.change === false, 'a Business User may not change it');

  section('Who may change it, and what may be skipped');
  r = await skip(S.userA, A.id, 'site', true);
  check(r.status === 403 && r.body?.code === 'ONBOARDING_OWNER_ONLY', 'a Business User is refused (403)', msg(r));
  r = await skip(S.ownerB, A.id, 'site', true);
  check(r.status === 403, 'another customer\'s owner is refused (403)', msg(r));
  for (const step of ['way_in', 'customer', 'first_device', 'bogus']) {
    r = await skip(S.ownerA, A.id, step, true);
    check(r.status === 400 && r.body?.code === 'STEP_NOT_OPTIONAL', `"${step}" cannot be skipped (400 STEP_NOT_OPTIONAL)`, msg(r));
  }
  for (const value of ['yes', 'false', 1, null]) {
    r = await call(S.ownerA, 'PUT', `/onboarding/${A.id}/steps/site/skipped`, { value });
    check(r.status === 400, `a value of ${JSON.stringify(value)} is refused (only JSON true or false)`, msg(r));
  }
  check((await audits(A.id)).length === 0 && (await prisma.customer.findUnique({ where: { id: A.id } })).onboardingSkipped.length === 0, 'nothing was stored or audited by the refusals');

  section('Skip, resume, canonical order, audit');
  r = await skip(S.ownerA, A.id, 'groups', true);
  check(r.status === 200 && states(r).groups === 'skipped' && r.data.summary.total === 5, 'groups skipped; it leaves the total', msg(r));
  await skip(S.ownerA, A.id, 'site', true);
  check(JSON.stringify((await prisma.customer.findUnique({ where: { id: A.id } })).onboardingSkipped) === JSON.stringify(['site', 'groups']), 'stored in catalog order whatever the order of skipping');
  await skip(S.ownerA, A.id, 'site', true);
  let log = await audits(A.id);
  check(log.length === 2, 'skipping twice is audited once', `${log.length}`);
  check(log.every((l) => l.actorId === ownerA.id && l.customerId === A.id) && JSON.stringify(log[0].metadata) === JSON.stringify({ op: 'skip', step: 'groups' }), 'the audit carries ids and the op, nothing else', JSON.stringify(log[0]?.metadata));
  r = await skip(S.admin, A.id, 'site', false);
  check(r.status === 200 && states(r).site === 'todo', 'a Platform Admin can bring a step back', msg(r));

  section('Facts make steps done; other customers\' facts never count');
  await prisma.site.create({ data: { tenantId: tenant.id, customerId: B.id, name: `${TAG} B office` } });
  await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: B.id, name: `${TAG} B group` } });
  const epB = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: B.id, name: `${TAG}-B1`, hostname: 'b1.corp.example.com', platform: 'Windows', status: 'ACTIVE', isManaged: true, accessMode: 'COMPANY_WIDE' } });
  await prisma.endpointInventory.create({ data: { endpointId: epB.id, collectedAt: new Date() } });
  r = await get(S.ownerA, A.id);
  check(states(r).site === 'todo' && states(r).first_device === 'todo' && states(r).way_in === 'todo', 'B\'s site, group and inventoried device do nothing for A', JSON.stringify(states(r)));
  await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} HQ` } });
  r = await get(S.ownerA, A.id);
  check(states(r).site === 'done' && /1 site/.test(r.data.steps[1].detail), 'a site makes the site step done', JSON.stringify(r.data?.steps?.[1]));
  check(states(r).groups === 'skipped', 'groups is still skipped (no group yet)');
  await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} Laptops` } });
  r = await get(S.ownerA, A.id);
  check(states(r).groups === 'done', 'a skipped step that is in fact done shows done', JSON.stringify(states(r)));
  await prisma.deploymentKey.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} old key`, keyHash: randomBytes(32).toString('hex'), keyHint: 'abcd', maxUses: 5, createdAt: new Date(Date.now() - 2 * 86_400_000), expiresAt: new Date(Date.now() - 60_000), createdById: admin.id } });
  r = await get(S.ownerA, A.id);
  check(states(r).way_in === 'done' && /none usable now/.test(r.data.steps[3].detail), 'an expired key still did its job: done, and it says none is usable now', JSON.stringify(r.data?.steps?.[3]));
  await prisma.deploymentKey.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG} live key`, keyHash: randomBytes(32).toString('hex'), keyHint: 'ef01', maxUses: 5, expiresAt: new Date(Date.now() + 86_400_000), createdById: admin.id } });
  r = await get(S.ownerA, A.id);
  check(/2 deployment keys, 1 still usable/.test(r.data.steps[3].detail), 'a live key is counted as usable', r.data?.steps?.[3]?.detail);

  const epA = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG}-A1`, hostname: 'a1.corp.example.com', platform: 'Windows', status: 'ACTIVE', isManaged: true, accessMode: 'COMPANY_WIDE' } });
  const epHidden = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: A.id, name: `${TAG}-A2`, hostname: 'a2.corp.example.com', platform: 'Windows', status: 'ACTIVE', isManaged: true, accessMode: 'ASSIGNED_USERS' } });
  r = await get(S.ownerA, A.id);
  check(states(r).first_device === 'done' && /2 devices/.test(r.data.steps[4].detail) && states(r).first_inventory === 'waiting', 'devices without an inventory: joined, and the inventory is waiting, never done', JSON.stringify(r.data?.steps?.slice(4)));
  r = await get(S.userA, A.id);
  check(/1 device\./.test(r.data?.steps?.[4]?.detail ?? ''), 'a Business User counts only the devices they can see (the device list\'s rule)', r.data?.steps?.[4]?.detail);
  await prisma.endpointInventory.create({ data: { endpointId: epHidden.id } });
  r = await get(S.ownerA, A.id);
  check(states(r).first_inventory === 'waiting', 'an inventory row with no completed pass is still waiting');
  await prisma.endpointInventory.create({ data: { endpointId: epA.id, collectedAt: new Date() } });
  r = await get(S.ownerA, A.id);
  check(states(r).first_inventory === 'done' && /1 of 2 devices reported/.test(r.data.steps[5].detail), 'a completed inventory pass makes it done', JSON.stringify(r.data?.steps?.[5]));
  check(r.data.summary.complete === true && r.data.summary.next === null && r.data.summary.done === 6, 'every step done: complete', JSON.stringify(r.data?.summary));
  r = await call(S.admin, 'GET', '/onboarding');
  check(r.data?.[A.id]?.complete === true && r.data?.[B.id]?.complete === true && r.data?.[B.id]?.done === 6, 'the list agrees; B is complete from its own facts (its device joined without a key)', JSON.stringify([r.data?.[A.id], r.data?.[B.id]]));

  section('Put away, show, reset');
  const before = (await audits(A.id)).length;
  r = await dismiss(S.ownerA, A.id, true);
  check(r.status === 200 && r.data?.dismissed === true, 'put away', msg(r));
  await dismiss(S.ownerA, A.id, true);
  check((await audits(A.id)).length === before + 1, 'putting it away twice is audited once');
  r = await call(S.ownerA, 'GET', '/onboarding');
  check(r.data?.[A.id]?.dismissed === true, 'the list says it is put away');
  r = await dismiss(S.userA, A.id, false);
  check(r.status === 403, 'a Business User cannot show it again', msg(r));
  r = await dismiss(S.ownerA, A.id, false);
  check(r.data?.dismissed === false, 'shown again', msg(r));
  await skip(S.ownerA, A.id, 'site', true);
  await dismiss(S.ownerA, A.id, true);
  r = await reset(S.ownerA, A.id);
  const row = await prisma.customer.findUnique({ where: { id: A.id } });
  check(r.status === 200 && r.data?.dismissed === false && row.onboardingSkipped.length === 0 && row.onboardingDismissedAt === null, 'reset clears skipped steps and shows it', msg(r));
  check(states(r).site === 'done' && states(r).first_inventory === 'done', 'reset changes no fact: done steps stay done', JSON.stringify(states(r)));
  log = await audits(A.id);
  check(JSON.stringify(log.map((l) => l.metadata.op)) === JSON.stringify(['skip', 'skip', 'resume', 'dismiss', 'show', 'skip', 'dismiss', 'reset']), 'every change audited once, in order', JSON.stringify(log.map((l) => l.metadata.op)));
  await reset(S.ownerA, A.id);
  check((await audits(A.id)).length === log.length, 'a reset with nothing to reset is not audited');
  r = await reset(S.ownerB, A.id);
  check(r.status === 403, 'another customer\'s owner cannot reset it (403)', msg(r));

  section('0109 CHECK');
  let refused = false;
  try { await prisma.customer.update({ where: { id: A.id }, data: { onboardingSkipped: ['way_in'] } }); } catch { refused = true; }
  check(refused, 'a required step written directly is refused by the database');
  refused = false;
  try { await prisma.customer.update({ where: { id: A.id }, data: { onboardingSkipped: ['site', 'groups', 'site'] } }); } catch { refused = true; }
  check(refused, 'more than two entries is refused by the database');
}

let exitCode = 0;
try { await all(); } catch (e) { exitCode = 1; console.error(e); if (api) console.error(api.log.slice(-2000)); }
finally {
  await stopApi();
  try {
    await prisma.deploymentKey.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpointGroup.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.site.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', String(e.message).slice(0, 300)); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log('\nFailed:'); for (const f of failures) console.log(`  ✗ ${f}`); }
process.exit(fail || exitCode ? 1 : 0);
