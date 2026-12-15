#!/usr/bin/env node
/**
 * End-to-end proof (0.176, §166, sec.permissions-guard-deny-default) that
 * console routes are denied by default and that nothing legitimate lost
 * access:
 *
 *   - the real API starts, and its route access inventory finds every route
 *     declared;
 *   - one route of each form answers as it did before 0.176, for a Platform
 *     Admin, a Business Owner, a Business User and nobody: `@Public`, a
 *     permission, a capability, PlatformAdminGuard, and the reviewed
 *     in-handler kinds (own-account, signed-in, service, platform-admin);
 *   - every GET route (but those that may call out of the host) answers a
 *     Platform Admin, a Business Owner and a Business User without
 *     ROUTE_ACCESS_UNDECLARED, and nobody with 401 unless it is public;
 *   - a build in which one route lost its declaration, whose marker names
 *     another kind than the reviewed one, or which made a session controller
 *     @Public without review, refuses to start and never listens.
 *     Those builds are patched copies of dist in a temporary directory; dist
 *     itself is never written;
 *   - 0.203 (§196): the start-up control inventory finds every route's
 *     step-up, signed approval and object scope declared and logs the counts,
 *     and a build with one declaration removed refuses to start.
 *
 * The e2e suites and the browser suite exercise the routes themselves.
 *
 * Self-contained: starts dist/main.js on a scratch port (4771; 4772 for the
 * patched copies, 4773–4779 reserved) against a database whose name contains
 * "scratch" or "test".
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/rem0te_x_test node scripts/e2e-route-access.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const apiDir = path.join(here, '..');
const dist = path.join(apiDir, 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.ROUTE_ACCESS_API_PORT ?? 4771);
const PATCH_PORT = Number(process.env.ROUTE_ACCESS_PATCH_PORT ?? 4772);
for (const p of [PORT, PATCH_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'route-access-e2e-pw-176';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  PUBLIC_API_URL: `http://scratch.example.com:${PORT}`,
  VERSION_FILE: path.resolve(apiDir, '..', '..', 'version.json'),
};
for (const k of Object.keys(env)) if (/(_SWEEP|_SEALER)$/.test(k)) delete env[k];
// Every sweep this API reads, off: this suite only answers requests.
for (const k of ['MONITOR_SWEEP', 'RETENTION_SWEEP', 'SCORE_SWEEP', 'SECURITY_SWEEP', 'SNAPSHOT_SWEEP', 'STALE_SWEEP', 'TRAY_SWEEP', 'CHAT_RETENTION_SWEEP', 'WARRANTY_SWEEP', 'MDM_SWEEP', 'BACKUP_SYNC_SWEEP', 'VULN_FEED_SWEEP', 'SECURITY_WEBHOOK_SWEEP', 'SECURITY_POLICY_SWEEP', 'REPORT_SCHEDULE_SWEEP', 'AUTOMATION_SWEEP', 'RESTART_WINDOW_SWEEP', 'ACTION_RETRY_SWEEP', 'TERMINAL_SWEEP', 'PATCH_POLICY_SWEEP', 'AUTO_MIGRATION_SWEEP', 'WINGET_INDEX_SWEEP', 'SSO_SESSION_SWEEP', 'SCRIPT_OUTPUT_SWEEP']) env[k] = 'off';
env.AGENT_AUTO_UPDATE = 'off';
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR;

function start(mainJs, port) {
  const p = spawn(process.execPath, [mainJs], { env: { ...env, PORT: String(port) }, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.exited = null;
  p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  p.on('exit', (code) => { p.exited = code ?? -1; });
  return p;
}
async function up(port) { try { const r = await fetch(`http://127.0.0.1:${port}/api/v1/healthz`); return r.status < 500; } catch { return false; } }
async function waitUp(p, port) {
  for (let i = 0; i < 150; i++) { if (await up(port)) return; if (p.exited !== null) break; await sleep(300); }
  throw new Error(`API did not come up:\n${p.log.slice(-3000)}`);
}
async function req(method, p, s) {
  const h = { 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${API}${p}`, { method, headers: h });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}

/** Starts a patched copy of dist and returns how it ended. */
async function patchedBoot(label, file, from, to) {
  const dir = mkdtempSync(path.join(apiDir, '.route-access-e2e-'));
  try {
    cpSync(dist, dir, { recursive: true });
    const f = path.join(dir, file);
    const before = readFileSync(f, 'utf8');
    if (!before.includes(from)) throw new Error(`${label}: the compiled ${file} no longer contains ${from}`);
    writeFileSync(f, before.replace(from, to));
    const p = start(path.join(dir, 'main.js'), PATCH_PORT);
    for (let i = 0; i < 150 && p.exited === null; i++) await sleep(300);
    const listened = await up(PATCH_PORT);
    if (p.exited === null) p.kill('SIGTERM');
    return { code: p.exited, log: p.log, listened };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const created = { users: [], businesses: [] };
let api;
try {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic)');
  const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RouteAccess ${sfx}`, isActive: true } });
  created.businesses.push(biz.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `racc-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RAcc', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owner = await mkUser('owner');
  const member = await mkUser('member');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: biz.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: member.id, tenantId: tenant.id, customerId: biz.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  check(true, 'a business with an owner, a member who may view computers, and a Platform Admin');

  section('The real API starts, and every route declares its access');
  api = start(path.join(dist, 'main.js'), PORT);
  await waitUp(api, PORT);
  const m = api.log.match(/Route access inventory: (\d+) routes, every one declared \((\d+) permissions, (\d+) public, (\d+) capability, (\d+) Platform Admin guard, (\d+) reviewed in-handler\)/);
  check(!!m && Number(m[1]) > 800, 'the start-up inventory found every route declared', m ? m[0] : api.log.slice(-500));
  if (m) check(Number(m[2]) + Number(m[3]) + Number(m[4]) + Number(m[5]) + Number(m[6]) === Number(m[1]), '…and the forms add up to the routes');
  // 0.203 (§196): every route also declares its step-up, signed approval and object scope.
  const rc = api.log.match(/Route controls: (\d+) routes, every one declared \(step-up on (\d+) routes over (\d+) keys, signed approval on (\d+); object scope: (\d+) endpoint, (\d+) customer, (\d+) user, (\d+) filtered, (\d+) owner, (\d+) peer, (\d+) platform, (\d+) own account, (\d+) credential, (\d+) none\)/);
  check(!!rc && m && rc[1] === m[1] && Number(rc[2]) > 100 && Number(rc[4]) > 10, 'the start-up control inventory (§196) found every route declared, with counts per control', rc ? rc[0] : api.log.slice(-500));

  const S = { admin: await login(admin.email), owner: await login(owner.email), member: await login(member.email) };
  const anon = undefined;
  const st = async (method, p, s) => (await req(method, p, s)).status;
  const ok = (c) => c >= 200 && c < 300;

  section('One route of each form answers as before');
  // @Public
  check(ok(await st('GET', '/healthz', anon)), '@Public: GET /healthz answers nobody');
  // permissions (OWNER_ONLY)
  check(ok(await st('GET', `/apikeys?businessId=${biz.id}`, S.owner)), 'permissions: GET /apikeys answers the Business Owner');
  check(await st('GET', `/apikeys?businessId=${biz.id}`, S.member) === 403, '…and refuses a Business User (403)');
  check(await st('GET', `/apikeys?businessId=${biz.id}`, anon) === 401, '…and nobody (401)');
  // capability
  check(ok(await st('GET', '/endpoints', S.member)), 'capability: GET /endpoints answers a member with computers:view');
  check(await st('GET', '/endpoints', anon) === 401, '…and refuses nobody (401)');
  // PlatformAdminGuard
  check(ok(await st('GET', '/email/settings', S.admin)), 'PlatformAdminGuard: GET /email/settings answers a Platform Admin');
  check(await st('GET', '/email/settings', S.owner) === 403, '…and refuses a Business Owner (403)');
  // in-handler: own-account
  const me = await req('GET', '/auth/me', S.member);
  check(ok(me.status) && JSON.stringify(me.body).includes(member.email), 'in-handler own-account: GET /auth/me answers the member about themselves');
  check(ok(await st('GET', '/me/navigation', S.member)), '…and GET /me/navigation');
  check(await st('GET', '/auth/me', anon) === 401, '…and refuses nobody (401)');
  // in-handler: signed-in
  check(ok(await st('GET', '/admin/update/app-version', S.member)), 'in-handler signed-in: GET /admin/update/app-version answers a member');
  check(await st('GET', '/admin/update/app-version', anon) === 401, '…and refuses nobody (401)');
  // in-handler: service
  check(ok(await st('GET', '/dashboard/overview', S.member)), 'in-handler service: GET /dashboard/overview answers a member');
  check(ok(await st('GET', '/tasks', S.member)), '…and GET /tasks');
  // in-handler: platform-admin
  check(ok(await st('GET', '/admin/status', S.admin)), 'in-handler platform-admin: GET /admin/status answers a Platform Admin');
  check(await st('GET', '/admin/status', S.owner) === 403, '…and the handler refuses a Business Owner (403)');
  check(ok(await st('GET', '/admin/update/version', S.admin)), '…GET /admin/update/version answers a Platform Admin');
  check(await st('GET', '/admin/update/version', S.member) === 403, '…and refuses a member (403)');

  section('Every GET route, swept (docs/route-inventory.json)');
  // Nothing is refused for want of a declaration, for anyone, and nobody
  // reaches a session route. Routes whose handler may call out of this host
  // (release downloads, update checks, host commands, the winget index) are
  // left out here and named; the start-up inventory and the unit test cover
  // them. Path parameters get a well-formed id nothing has.
  const inv = JSON.parse(readFileSync(path.join(apiDir, '..', '..', 'docs', 'route-inventory.json'), 'utf8')).inventory;
  const OUTBOUND = /^\/api\/v1\/(downloads|admin\/update|admin\/security|software\/winget|admin\/rustdesk|rustdesk)/;
  const fill = (p) => p.replace(/:[A-Za-z_]+\*?/g, '00000000-0000-4000-8000-000000000000').replace(/\*$/, 'x');
  const gets = inv.filter((r) => r.method === 'GET').flatMap((r) => r.paths.map((p) => ({ ...r, path: p })))
    .filter((r) => r.path.startsWith('/api/v1/'));
  const skipped = gets.filter((r) => OUTBOUND.test(r.path));
  const sweep = gets.filter((r) => !OUTBOUND.test(r.path));
  const at = async (method, p, s) => {
    // A fresh address per request, so the per-address budget never answers 429 here.
    const h = { 'x-forwarded-for': ip() };
    if (s) h.cookie = s.cookie;
    const r = await fetch(`http://127.0.0.1:${PORT}${p}`, { method, headers: h, redirect: 'manual' });
    const text = await r.text();
    return { status: r.status, undeclared: text.includes('ROUTE_ACCESS_UNDECLARED'), msaOff: r.status === 404 && text.includes('MSA_NOT_ENABLED') };
  };
  const undeclared = [];
  const leaked = [];
  for (const r of sweep) {
    if (r.principal === 'session') {
      const a = await at('GET', fill(r.path), undefined);
      // Managed Secure Access answers 404 MSA_NOT_ENABLED before anything else while its switch is off (§81).
      if (a.status !== 401 && !(a.msaOff && r.path.startsWith('/api/v1/msa/'))) leaked.push(`${r.path} ${a.status}`);
      for (const who of ['admin', 'owner', 'member']) {
        const b = await at('GET', fill(r.path), S[who]);
        if (b.undeclared) undeclared.push(`${who} ${r.path}`);
      }
    } else {
      const a = await at('GET', fill(r.path), undefined);
      if (a.undeclared) undeclared.push(`nobody ${r.path}`);
    }
  }
  check(sweep.length > 300, `${sweep.length} GET routes swept (${skipped.length} that may call out left to the inventory: ${[...new Set(skipped.map((r) => r.path.split('/').slice(3, 5).join('/')))].join(', ')})`);
  check(undeclared.length === 0, 'no GET route answers ROUTE_ACCESS_UNDECLARED to a Platform Admin, a Business Owner, a Business User or (public) nobody', undeclared.slice(0, 10).join('; '));
  check(leaked.length === 0, 'every session GET route answers nobody 401 (Managed Secure Access: 404 while switched off)', leaked.slice(0, 10).join('; '));

  api.kill('SIGTERM'); api = null;

  section('A build with an undeclared route refuses to start');
  const MARK = "(0, authorized_in_handler_decorator_1.AuthorizedInHandler)('own-account'),";
  const a = await patchedBoot('unmarked', path.join('navigation', 'navigation.controller.js'), MARK, '');
  check(a.code !== null && a.code !== 0 && !a.listened, 'NavigationController without its marker: the API exits before listening', `exit ${a.code}, listened ${a.listened}`);
  check(/Route access inventory \(§166\) refused/.test(a.log) && /NavigationController\.view declares no access/.test(a.log), '…and names the route', a.log.slice(-600));
  const b = await patchedBoot('wrong kind', path.join('navigation', 'navigation.controller.js'), MARK, MARK.replace('own-account', 'signed-in'));
  check(b.code !== null && b.code !== 0 && !b.listened, "the marker naming 'signed-in' for routes reviewed as 'own-account': the API exits before listening", `exit ${b.code}, listened ${b.listened}`);
  check(/reviewed as 'own-account'/.test(b.log), '…and says what it was reviewed as', b.log.slice(-600));
  const c = await patchedBoot('unreviewed @Public', path.join('auth', 'auth.controller.js'),
    "(0, authorized_in_handler_decorator_1.AuthorizedInHandler)('own-account'),", '(0, public_decorator_1.Public)(),');
  check(c.code !== null && c.code !== 0 && !c.listened, 'AuthController made @Public without review: the API exits before listening', `exit ${c.code}, listened ${c.listened}`);
  check(/AuthController\.me is @Public but neither guarded/.test(c.log), '…and names the unreviewed public route', c.log.slice(-600));

  section('A build with a route control undeclared refuses to start (§196)');
  const NOSTEP = '(0, route_controls_decorator_1.NoStepUp)(),';
  const d = await patchedBoot('no step-up declared', path.join('navigation', 'navigation.controller.js'), NOSTEP, '');
  check(d.code !== null && d.code !== 0 && !d.listened, 'NavigationController without @NoStepUp(): the API exits before listening', `exit ${d.code}, listened ${d.listened}`);
  check(/Route control declarations \(§196\) refused/.test(d.log) && /NavigationController\.view declares no step-up/.test(d.log), '…and names the route', d.log.slice(-600));
} catch (e) {
  fail++; failures.push(`suite crashed — ${e?.stack ?? e}`);
  console.log(`  \x1b[31m✗\x1b[0m suite crashed\n      ${e?.stack ?? e}`);
} finally {
  if (api) api.kill('SIGTERM');
  try {
    await prisma.membership.deleteMany({ where: { userId: { in: created.users } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('cleanup users:', e.message));
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('cleanup businesses:', e.message));
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}
console.log(`\n\x1b[1mResult: ${pass} passed, ${fail} failed\x1b[0m`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
