#!/usr/bin/env node
/**
 * The authorization regression library (0.325.6, the owner's defensive-coding
 * directive of 2026-12-30, its §27): one table, every identity against the
 * same resources, and for every refusal proof that nothing privileged
 * happened (the database row unchanged, no job queued).
 *
 * Identities: anonymous, end user (a Business User with no capabilities),
 * technician (a Business User with device capabilities and an assignment),
 * business admin (Business Owner of A), platform admin, API key (business A,
 * computers:read), and a temporary grant (an assignment with an access
 * window), each against device A (theirs) and device B (another business).
 *
 * Then the changes that must take effect at once: an API key whose creator
 * is demoted, whose platform container is disabled (fixed in 0.325.2), which
 * is revoked or expires; a technician whose capabilities are removed; a
 * session revoked by sign-out; a temporary grant whose window closes. And the
 * safe-error cases: malformed list parameters are a 400 naming the
 * parameter, never a 500 (0.325.3), and an error body never echoes a query
 * string (0.325.4). Cancelling another business's queued action is refused
 * and the job is untouched.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-authz-matrix.mjs
 *
 * Port 4976 (the API). INTEGRATION: the real API and a seeded scratch
 * database. Synthetic fixtures only; it removes everything it created.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes, randomInt } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.AUTHZ_MATRIX_API_PORT ?? 4976);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'authz-matrix-e2e-pw-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomInt(200);
const freshIp = () => `198.51.100.${((blk + ipN++) % 250) + 1}`;

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://scratch.example.com:3100',
};
delete env.APPROVAL_SIGNER_INTERNAL_URL;
let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
/** One request as an identity: { cookie } for a session, { key } for an API key, null for anonymous. */
async function call(method, p, who, body) {
  await sleep(30);
  const h = { 'x-forwarded-for': freshIp() };
  if (who?.key) h.authorization = `Bearer ${who.key}`;
  if (who?.cookie) h.cookie = who.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
const ok = (r) => r.status >= 200 && r.status < 300;
const refused = (r) => [401, 403, 404].includes(r.status);
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': freshIp() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}

const created = { tenants: [], businesses: [], users: [], endpoints: [], jobs: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } }) ?? await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } }) ?? await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): businesses A and B, a device each, seven identities');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AZM Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AZM Birch ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => {
    const u = await prisma.user.create({ data: { email: `azm-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'AZM', lastName: tag, status: 'ACTIVE', ...extra } });
    created.users.push(u.id);
    return u;
  };
  const member = (u, b, role, capabilities = [], tenantId = tenant.id) => prisma.membership.create({ data: { userId: u.id, tenantId, customerId: b.id, roleId: role.id, capabilities } });
  const mkEp = async (name, b) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: b.id, name, hostname: name, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    created.endpoints.push(e.id);
    return e;
  };
  const epA = await mkEp(`AZM-A-${sfx}`, A);
  const epB = await mkEp(`AZM-B-${sfx}`, B);

  const ownerA = await mkUser('owner-a'); await member(ownerA, A, roleOwner);
  const ownerB = await mkUser('owner-b'); await member(ownerB, B, roleOwner);
  const endUser = await mkUser('end-user'); await member(endUser, A, roleUser, []);
  const tech = await mkUser('tech'); const techM = await member(tech, A, roleUser, ['computers:view', 'computers:edit']);
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: epA.id, userId: tech.id } });
  const temp = await mkUser('temp'); await member(temp, A, roleUser, ['computers:view']);
  const tempGrant = await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: epA.id, userId: temp.id, startsAt: new Date(Date.now() - 60_000), expiresAt: new Date(Date.now() + 3_600_000) } });
  const padmin = await mkUser('padmin', { isPlatformAdmin: true });

  const mkKey = async (b, owner, name, scopes, tenantId = tenant.id, extra = {}) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const row = await prisma.apiKey.create({ data: { tenantId, customerId: b.id, createdById: owner.id, name: `azm ${name} ${sfx}`, keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes, ...extra } });
    return { key: raw, id: row.id };
  };
  const KEY = await mkKey(A, ownerA, 'computers', ['companies:read', 'computers:read']);
  const ownerA2 = await mkUser('owner-a2'); const ownerA2M = await member(ownerA2, A, roleOwner);
  const KEY_DEMOTE = await mkKey(A, ownerA2, 'creator-demoted', ['companies:read', 'computers:read']);
  const KEY_REVOKE = await mkKey(A, ownerA, 'to-revoke', ['companies:read', 'computers:read']);
  const KEY_EXPIRE = await mkKey(A, ownerA, 'to-expire', ['companies:read', 'computers:read'], tenant.id, { expiresAt: new Date(Date.now() + 3_600_000) });
  // A second platform container with its own business and key, to disable without touching the seeded one.
  const T2 = await prisma.tenant.create({ data: { slug: `azm-t2-${sfx}`, name: `AZM T2 ${sfx}` } });
  created.tenants.push(T2.id);
  const D = await prisma.customer.create({ data: { tenantId: T2.id, name: `AZM Dorm ${sfx}` } });
  created.businesses.push(D.id);
  const ownerD = await mkUser('owner-d'); await member(ownerD, D, roleOwner, [], T2.id);
  const KEY_T2 = await mkKey(D, ownerD, 'container', ['companies:read', 'computers:read'], T2.id);

  // A queued action on device B, to prove another business cannot cancel it.
  const jobId = randomBytes(16).toString('hex');
  const now = Date.now();
  await prisma.actionJob.create({ data: {
    id: jobId, tenantId: tenant.id, customerId: B.id, endpointId: epB.id, actionId: 'windows.service.restart_spooler', actionVersion: 1, params: {}, reason: `azm ${sfx}`,
    origin: 'technician', via: 'portal', requestedById: ownerB.id, status: 'APPROVED', risk: 'low', approvalsRequired: 1, customerSignoff: false,
    notBefore: new Date(now - 60_000), notAfter: new Date(now + 3_600_000), plan: { fixture: sfx }, digest: sha(jobId), approvalUrl: 'http://scratch.example.com/approve',
    targets: { create: [{ endpointId: epB.id }] },
  } });
  created.jobs.push(jobId);

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();

  const S = {
    anonymous: null,
    endUser: await login(endUser.email),
    technician: await login(tech.email),
    businessAdmin: await login(ownerA.email),
    platformAdmin: await login(padmin.email),
    apiKey: { key: KEY.key },
    temporaryGrant: await login(temp.email),
  };

  // ── The matrix ────────────────────────────────────────────────────────────
  // [identity, method, path, expected] — 'allow' a 2xx, 'deny' a 401/403/404.
  const session = (p) => p; const pub = (p) => `/pub/v1${p}`;
  const M = [
    ['anonymous', 'GET', session(`/endpoints/${epA.id}`), 'deny'],
    ['anonymous', 'GET', pub(`/computers/${epA.id}`), 'deny'],
    ['endUser', 'GET', session(`/endpoints/${epA.id}`), 'deny'],
    ['endUser', 'GET', session(`/endpoints/${epB.id}`), 'deny'],
    ['technician', 'GET', session(`/endpoints/${epA.id}`), 'allow'],
    ['technician', 'GET', session(`/endpoints/${epB.id}`), 'deny'],
    ['temporaryGrant', 'GET', session(`/endpoints/${epA.id}`), 'allow'],
    ['temporaryGrant', 'GET', session(`/endpoints/${epB.id}`), 'deny'],
    ['businessAdmin', 'GET', session(`/endpoints/${epA.id}`), 'allow'],
    ['businessAdmin', 'GET', session(`/endpoints/${epB.id}`), 'deny'],
    ['businessAdmin', 'GET', session(`/actions/${jobId}`), 'deny'],
    ['platformAdmin', 'GET', session(`/endpoints/${epA.id}`), 'allow'],
    ['platformAdmin', 'GET', session(`/endpoints/${epB.id}`), 'allow'],
    ['apiKey', 'GET', pub(`/computers/${epA.id}`), 'allow'],
    ['apiKey', 'GET', pub(`/computers/${epB.id}`), 'deny'],
    ['apiKey', 'GET', session(`/endpoints/${epA.id}`), 'deny'], // a key is never a session
    ['apiKey', 'GET', pub('/users'), 'deny'], // a scope it was not given
    ['technician', 'GET', session('/admin/status'), 'deny'],
    ['businessAdmin', 'GET', session('/admin/status'), 'deny'],
    ['platformAdmin', 'GET', session('/admin/status'), 'allow'],
  ];
  section('The matrix: each identity, its own and another business\'s resources');
  for (const [who, m, p, want] of M) {
    const r = await call(m, p, S[who]);
    check(want === 'allow' ? ok(r) : refused(r), `${who.padEnd(14)} ${m} ${p.replace(sfx, '…').replace(/[a-z0-9]{20,}/g, ':id')} → ${want}`, msg(r));
  }

  // ── Refusals change nothing ───────────────────────────────────────────────
  section('A refused write leaves the database as it was and queues nothing');
  const snap = async () => J(await prisma.endpoint.findUnique({ where: { id: epB.id }, select: { accessMode: true, name: true, updatedAt: true } }));
  const jobsB = () => prisma.actionJob.count({ where: { customerId: B.id } });
  const tagsB = () => prisma.endpointTag.count({ where: { endpointId: epB.id } }).catch(() => 0);
  const before = { ep: await snap(), jobs: await jobsB(), tags: await tagsB() };
  for (const who of ['anonymous', 'endUser', 'technician', 'temporaryGrant', 'businessAdmin']) {
    const w1 = await call('PATCH', `/endpoints/${epB.id}/access-mode`, S[who], { accessMode: 'COMPANY_WIDE' });
    const w2 = await call('POST', `/endpoints/${epB.id}/tags`, S[who], { tag: `azm-${sfx}` });
    const w3 = await call('POST', `/endpoints/${epB.id}/actions`, S[who], { actionId: 'windows.service.restart_spooler', version: 1, params: {}, reason: 'azm matrix' });
    const w4 = await call('POST', `/actions/${jobId}/cancel`, S[who]);
    check([w1, w2, w3, w4].every(refused), `${who}: access mode, tag, action request and cancel on business B are refused`, [w1, w2, w3, w4].map(msg).join(' | '));
  }
  const after = { ep: await snap(), jobs: await jobsB(), tags: await tagsB() };
  check(after.ep === before.ep, 'device B is unchanged (access mode, name, updatedAt)', `${before.ep} → ${after.ep}`);
  check(after.jobs === before.jobs, 'no action job was queued for business B', `${before.jobs} → ${after.jobs}`);
  check(after.tags === before.tags, 'no tag was written on device B', `${before.tags} → ${after.tags}`);
  const job = await prisma.actionJob.findUnique({ where: { id: jobId }, select: { status: true } });
  check(job?.status === 'APPROVED', 'the other business\'s queued action is still APPROVED (cancel refused)', J(job));

  // ── API keys: the creator's current standing, every request ─────────────
  section('API keys: rights end the moment the creator, the container or the key does');
  let r = await call('GET', pub(`/computers/${epA.id}`), { key: KEY_DEMOTE.key });
  check(ok(r), 'a key works while its creator is an owner', msg(r));
  await prisma.membership.update({ where: { id: ownerA2M.id }, data: { roleId: roleUser.id } });
  r = await call('GET', pub(`/computers/${epA.id}`), { key: KEY_DEMOTE.key });
  check(r.status === 401, 'its creator demoted to Business User: the next request is 401', msg(r));
  r = await call('GET', pub(`/computers/${epA.id}`), { key: KEY_REVOKE.key });
  check(ok(r), 'a key works before it is revoked', msg(r));
  await prisma.apiKey.update({ where: { id: KEY_REVOKE.id }, data: { revokedAt: new Date() } });
  r = await call('GET', pub(`/computers/${epA.id}`), { key: KEY_REVOKE.key });
  check(r.status === 401, 'revoked: the next request is 401', msg(r));
  await prisma.apiKey.update({ where: { id: KEY_EXPIRE.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
  r = await call('GET', pub(`/computers/${epA.id}`), { key: KEY_EXPIRE.key });
  check(r.status === 401, 'expired: the next request is 401', msg(r));
  r = await call('GET', pub('/whoami'), { key: KEY_T2.key });
  check(ok(r), 'a key in a second platform container works while it is active', msg(r));
  await prisma.tenant.update({ where: { id: T2.id }, data: { isActive: false } });
  r = await call('GET', pub('/whoami'), { key: KEY_T2.key });
  check(r.status === 401, 'its platform container disabled: the next request is 401 (0.325.2; it used to keep working)', msg(r));

  // ── Sessions and roles: a change applies on the next request ───────────
  section('Sessions: a role change, a sign-out and a closed window apply at once');
  r = await call('GET', `/endpoints/${epA.id}`, S.technician);
  check(ok(r), 'the technician reads device A', msg(r));
  await prisma.membership.update({ where: { id: techM.id }, data: { capabilities: [] } });
  r = await call('GET', `/endpoints/${epA.id}`, S.technician);
  check(refused(r), 'capabilities removed: the same session is refused on its next request', msg(r));
  await prisma.membership.update({ where: { id: techM.id }, data: { capabilities: ['computers:view', 'computers:edit'] } });
  const s2 = await login(tech.email);
  r = await call('POST', '/auth/logout', s2);
  r = await call('GET', `/endpoints/${epA.id}`, s2);
  check(r.status === 401, 'signed out: the old cookie is refused', msg(r));
  await prisma.computerAccess.update({ where: { id: tempGrant.id }, data: { expiresAt: new Date(Date.now() - 1000) } });
  r = await call('GET', `/endpoints/${epA.id}`, S.temporaryGrant);
  check(refused(r), 'the temporary grant\'s window closed: device A is refused on the next request', msg(r));

  // ── Safe errors ───────────────────────────────────────────────────────────
  section('Safe errors: malformed input is a 400 that names it; nothing echoes a query string');
  const admin = S.platformAdmin;
  for (const [p, param] of [['/endpoints?limit=abc', 'limit'], ['/endpoints?page=0', 'page'], ['/endpoints?page=-1', 'page'], ['/endpoints?status=NOPE', 'status'],
    ['/notes?businessId=' + A.id + '&limit=x', 'limit'], ['/sessions?status=NOPE', 'status'], ['/sessions/stats?days=99999', 'days'], ['/audit?from=yesterday', 'from'], ['/audit?limit=-5', 'limit']]) {
    r = await call('GET', p, admin);
    check(r.status === 400 && r.body?.code === 'BAD_QUERY' && String(r.body?.message ?? '').startsWith(param),
      `GET ${p} → 400 naming ${param} (it was a 500, or quietly something else)`, msg(r));
    check(!/at \w+ \(|prisma|Invalid `|stack/i.test(r.text), `GET ${p}: no stack or database text in the answer`, r.text.slice(0, 200));
  }
  r = await call('GET', `/endpoints/${epA.id}/password-of-nothing?token=AZM-SECRET-${sfx}`, admin);
  check(r.status === 404 && !r.text.includes('AZM-SECRET') && r.body?.path === `/api/v1/endpoints/${epA.id}/password-of-nothing`, 'an error body, the router\'s own 404 message included, names the path without its query string (0.325.4, 0.325.6)', msg(r));
  r = await call('PATCH', `/endpoints/${epA.id}/access-mode`, S.businessAdmin, { accessMode: 'EVERYONE' });
  check(r.status === 400, 'an access mode outside the two values is a 400 (it reached the database)', msg(r));
  r = await call('PATCH', `/endpoints/${epA.id}/password`, S.businessAdmin, { password: { nested: true } });
  check(r.status === 400, 'a password that is not text is a 400 (it reached the cipher)', msg(r));
  r = await call('POST', '/endpoints/trmm/link', S.businessAdmin, { endpointId: ['x'], agentId: 'y' });
  check(r.status === 400, 'a TRMM link with a non-text id is a 400', msg(r));
  check(!/AZM-SECRET/.test(api.log), 'the API log never held the query-string secret', 'found in the log');
}

async function cleanup() {
  await stopApi();
  for (const id of created.jobs) await prisma.actionJob.deleteMany({ where: { id } }).catch(() => undefined);
  await prisma.apiKey.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => undefined);
  await prisma.computerAccess.deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch(() => undefined);
  await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }).catch(() => undefined);
  await prisma.membership.deleteMany({ where: { userId: { in: created.users } } }).catch(() => undefined);
  await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => undefined);
  await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch(() => undefined);
  await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } }).catch(() => undefined);
  await prisma.$disconnect();
}

try { await all(); } catch (e) { fail++; failures.push(`threw: ${e.stack ?? e}`); console.error(e); if (api) console.error(api.log.slice(-2000)); }
finally { await cleanup(); }
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
