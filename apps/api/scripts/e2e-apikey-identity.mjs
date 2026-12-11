#!/usr/bin/env node
/**
 * End-to-end proof of 0.161 (in.apikey-machine-identity,
 * in.apikey-route-inventory, in.apikey-invite-email, §152): an API key is
 * its own machine principal, never its creator as a Business Owner.
 *
 *   - the API started: its route inventory walked Nest's controller table
 *     and found every route a key can reach declared;
 *   - whoami says `kind: apikey`, the key's business and scopes, nothing else;
 *   - a missing scope is the documented 401 on every route family;
 *   - another business is refused on every route family (companies, users,
 *     computers, enrolment, security reads and requests): a 404 for a named
 *     record, a 403 for a named business, and nothing of it in a list;
 *   - an expired key, a revoked key, a key whose creator is suspended and a
 *     key of an archived business are 401 on every route family;
 *   - interactive checks refuse a key by name: creating a business (Platform
 *     Admin), a Business Owner invite (owner-only), and every session-only
 *     route (`API_KEY_NOT_ACCEPTED`), including the step-up, API key and
 *     approval routes;
 *   - users:write adds a Business User only, with at most the defaults; the
 *     invitation goes by email to the person; the response carries no invite
 *     token; no Business Owner is created; email off is refused before
 *     anything is written; an existing account is never attached;
 *   - every write made with a key is audited as the key (no person in
 *     actorId; `principal` the key and business; `apiKeyCreatedById` apart):
 *     the invite and the enrolment token;
 *   - a business record read with only companies:read omits its computers.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-apikey-identity.mjs
 *
 * Port 4631 (the API) and 4632 (the SMTP sink); 4633 reserved. INTEGRATION:
 * the real API and database. It removes everything it created and puts the
 * outbound mail settings back as it found them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.APIKEY_IDENTITY_API_PORT ?? 4631);
const SINK_PORT = Number(process.env.APIKEY_IDENTITY_SMTP_PORT ?? 4632);
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'apikey-identity-e2e-pw-123';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(1)[0] % 200;
const freshIp = () => `198.51.100.${((blk + ipN++) % 250) + 1}`;

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'), SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://scratch.example.com:3100',
};
delete env.APPROVAL_SIGNER_INTERNAL_URL;
let api = null;
const { sink, server } = createSmtpSink();
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, { key, s, body, raw = false } = {}) {
  await sleep(40);
  const h = { 'x-forwarded-for': s?.ip ?? freshIp() };
  if (key) h.authorization = `Bearer ${key}`;
  if (s) h.cookie = s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${raw ? '' : '/pub/v1'}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
const get = (p, key) => call('GET', p, { key });
const post = (p, key, body = {}) => call('POST', p, { key, body });
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code;
async function login(email) {
  const s = { ip: freshIp() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}

const created = { businesses: [], users: [], endpoints: [], emails: [] };
let savedSmtp;

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });
  savedSmtp = await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } });
  await prisma.smtpSettings.deleteMany({});

  section('Fixtures (synthetic): three businesses, their owners, devices and API keys');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AKI Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AKI Other ${sfx}` } });
  const C = await prisma.customer.create({ data: { tenantId: tenant.id, name: `AKI Archived ${sfx}` } });
  created.businesses.push(A.id, B.id, C.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, capabilities = []) => {
    const u = await prisma.user.create({ data: { email: `aki-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'AKI', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner), ownerB = await mkUser('owner-b', B, roleOwner), ownerC = await mkUser('owner-c', C, roleOwner);
  const ownerA2 = await mkUser('owner-a2', A, roleOwner);
  const stranger = await mkUser('stranger', null, null);
  const ALL = ['companies:read', 'companies:write', 'users:read', 'users:write', 'computers:read', 'enrollment:write', 'security:read', 'security:reassess', 'security:remediation:request'];
  const mkKey = async (b, owner, name, scopes, extra = {}) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const row = await prisma.apiKey.create({ data: {
      tenantId: tenant.id, customerId: b.id, createdById: owner.id, name: `aki ${name} ${sfx}`,
      keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes, ...extra,
    } });
    return { raw, id: row.id };
  };
  const FULL = await mkKey(A, ownerA, 'full', ALL);
  const NARROW = await mkKey(A, ownerA, 'narrow', ['companies:read']);
  const COMP = await mkKey(A, ownerA, 'computers', ['companies:read', 'computers:read']);
  const EXPIRED = await mkKey(A, ownerA, 'expired', ALL, { expiresAt: new Date(Date.now() - 60_000) });
  const REVOKED = await mkKey(A, ownerA, 'revoked', ALL, { revokedAt: new Date(Date.now() - 60_000) });
  const SUSPENDED = await mkKey(A, ownerA2, 'creator-suspended', ALL);
  const ARCHIVED = await mkKey(C, ownerC, 'archived', ALL);
  const KEYB = await mkKey(B, ownerB, 'b', ALL);
  await prisma.user.update({ where: { id: ownerA2.id }, data: { status: 'SUSPENDED' } });
  await prisma.customer.update({ where: { id: C.id }, data: { isArchived: true } });

  const mkEp = async (hostname, customer) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
    created.endpoints.push(e.id);
    return e;
  };
  const epA = await mkEp(`AKI-A-${sfx}`, A);
  const epB = await mkEp(`AKI-B-${sfx}`, B);
  const site = await prisma.site.create({ data: { customerId: B.id, tenantId: tenant.id, name: `AKI site B ${sfx}` } }).catch(() => null);
  const tokB = await prisma.deviceClaimToken.create({ data: { tenantId: tenant.id, token: sha(randomBytes(16).toString('hex')), expiresAt: new Date(Date.now() + 3_600_000), customerName: B.name, customerId: B.id, accessMode: 'ASSIGNED_USERS', assignedUserIds: [], createdById: ownerB.id } });
  const findingB = await prisma.endpointSecurityFinding.create({ data: {
    endpointId: epB.id, tenantId: tenant.id, customerId: B.id, controlId: 'win.smb1.client_disabled', category: 'configuration', severity: 'medium', status: 'fail',
    evidence: 'fixture', basis: { fixture: sfx }, fingerprint: randomBytes(32).toString('hex'), method: 'diagnostic_v1', checkedAt: new Date(), statusSince: new Date(),
  } }).catch((e) => { console.error('finding fixture:', e.message.slice(0, 300)); return null; });

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const t0 = new Date(Date.now() - 1000);
  const audits = (action, ids = [A.id, B.id, C.id]) => prisma.activityLog.findMany({ where: { action, createdAt: { gte: t0 }, customerId: { in: ids } }, orderBy: { createdAt: 'asc' } });

  section('The route inventory ran when the API started (Nest\'s own controller table)');
  check(/API-key route inventory: \d+ routes, every one declared/.test(api.log), 'the API logged the inventory: every route a key can reach is declared', api.log.match(/API-key route inventory[^\n]*/)?.[0] ?? 'no line');

  section('whoami: the key, its business and its scopes; nothing about a person');
  {
    const r = await get('/whoami', FULL.raw);
    check(r.status === 200 && r.body.kind === 'apikey' && r.body.businessId === A.id && r.body.apiKeyId === FULL.id && J(r.body.scopes) === J(ALL), 'kind apikey, the key\'s business, id and scopes', msg(r));
    check(!/mfa|roleType|BUSINESS_OWNER|createdById|email/i.test(J(r.body)), 'no role, no MFA claim, no creator and no email', msg(r));
  }

  section('A missing scope is the documented 401, on every route family');
  for (const [m, p, body] of [['GET', '/users'], ['POST', '/users/invite', { email: `x-${sfx}@test.invalid`, level: 'BUSINESS_USER' }], ['GET', '/computers'], [`GET`, `/computers/${epA.id}`],
    ['POST', '/enrollment/tokens', {}], ['GET', '/enrollment/tokens'], ['GET', '/security/findings'], ['POST', `/security/devices/${epA.id}/reassess`], ['POST', '/businesses', { name: 'x' }]]) {
    const r = await call(m, p, { key: NARROW.raw, body });
    check(r.status === 401 && /Missing required scopes/.test(J(r.body)), `${m} ${p} without its scope: 401`, msg(r));
  }

  section('Another business, on every route family');
  {
    let r = await get('/businesses', FULL.raw);
    check(r.status === 200 && r.data.length === 1 && r.data[0].id === A.id, 'companies: the list is only the key\'s business', msg(r));
    r = await get(`/businesses/${B.id}`, FULL.raw);
    check(r.status === 404 || r.status === 403, 'companies: another business by id is refused', msg(r));
    r = await get(`/companies/${B.id}`, FULL.raw);
    check(r.status === 404 || r.status === 403, 'companies (alias): another business by id is refused', msg(r));
    r = await get('/users', FULL.raw);
    check(r.status === 200 && r.data.every((m) => m.customerId === A.id) && !J(r.data).includes(ownerB.email), 'users: only the key\'s business\'s people', msg(r));
    r = await get('/computers', FULL.raw);
    const items = r.data?.items ?? r.data?.data ?? r.data;
    check(r.status === 200 && J(items).includes(epA.id) && !J(items).includes(epB.id), 'computers: the list has A\'s device and not B\'s', msg(r));
    r = await get(`/computers/${epB.id}`, FULL.raw);
    check(r.status === 404, 'computers: B\'s device by id is a 404', msg(r));
    r = await post('/enrollment/tokens', FULL.raw, { businessId: B.id });
    check(r.status === 403, 'enrolment: minting into B is a 403', msg(r));
    if (site) {
      r = await post('/enrollment/tokens', FULL.raw, { siteId: site.id });
      check(r.status === 400 || r.status === 403 || r.status === 404, 'enrolment: B\'s site is refused', msg(r));
    }
    r = await get('/enrollment/tokens', FULL.raw);
    check(r.status === 200 && !J(r.data).includes(tokB.id), 'enrolment: B\'s tokens are not listed', msg(r));
    r = await get(`/security/devices/${epB.id}/findings`, FULL.raw);
    check(r.status === 404, 'security reads: B\'s device is a 404', msg(r));
    r = await get('/security/findings', FULL.raw);
    check(r.status === 200 && !J(r.data).includes(epB.id), 'security reads: nothing of B in a list', msg(r));
    r = await post(`/security/devices/${epB.id}/reassess`, FULL.raw);
    check(r.status === 404, 'security requests: re-checking B\'s device is a 404', msg(r));
    if (findingB) {
      r = await post(`/security/findings/${findingB.id}/remediation-requests`, FULL.raw, {});
      check(r.status === 404, 'security requests: a fix for B\'s finding is a 404', msg(r));
    }
    r = await get('/whoami', KEYB.raw);
    check(r.status === 200 && r.body.businessId === B.id, 'B\'s own key is B\'s (the boundary is the key, not the route)', msg(r));
  }

  section('Expired, revoked, creator suspended, business archived: 401 everywhere');
  for (const [name, k] of [['expired', EXPIRED], ['revoked', REVOKED], ['creator suspended', SUSPENDED], ['business archived', ARCHIVED]]) {
    const rs = await Promise.all([
      get('/whoami', k.raw), get('/businesses', k.raw), get('/users', k.raw), get('/computers', k.raw), get('/enrollment/tokens', k.raw),
      post('/enrollment/tokens', k.raw, {}), post('/users/invite', k.raw, { email: `n-${sfx}@test.invalid`, level: 'BUSINESS_USER' }), get('/security/findings', k.raw),
    ]);
    check(rs.every((r) => r.status === 401), `${name}: every route family is 401`, rs.map((r) => r.status).join(','));
  }

  section('Interactive and privileged checks refuse a key by name');
  {
    let r = await post('/businesses', FULL.raw, { name: `nope ${sfx}` });
    check(r.status === 403 && code(r) === 'MACHINE_CREDENTIAL_REFUSED', 'creating a business (Platform Admin): 403 MACHINE_CREDENTIAL_REFUSED', msg(r));
    for (const [m, p] of [['GET', '/endpoints'], ['GET', '/auth/me'], ['POST', '/auth/step-up'], ['POST', '/apikeys'], ['GET', '/apikeys'], ['GET', '/admin/retention'],
      ['GET', '/actions/catalog'], ['GET', `/endpoints/${epA.id}/password`], ['POST', '/security/exceptions'], ['GET', '/security/confirm-policy']]) {
      const x = await call(m, p, { key: FULL.raw, body: m === 'POST' ? {} : undefined, raw: true });
      check(x.status === 401 && code(x) === 'API_KEY_NOT_ACCEPTED', `session-only ${m} ${p}: 401 API_KEY_NOT_ACCEPTED`, msg(x));
    }
  }

  section('users:write: a Business User only, by email, no token to the key');
  {
    const before = { users: await prisma.user.count(), owners: await prisma.membership.count({ where: { customerId: A.id, role: { type: 'BUSINESS_OWNER' } } }) };
    const p1 = `p1-${sfx}@test.invalid`;
    created.emails.push(p1);
    let r = await post('/users/invite', FULL.raw, { email: p1, level: 'BUSINESS_USER' });
    check(r.status === 409 && code(r) === 'EMAIL_NOT_CONFIGURED', 'with outbound mail off: 409 EMAIL_NOT_CONFIGURED', msg(r));
    check((await prisma.user.count()) === before.users && !(await prisma.user.findUnique({ where: { email: p1 } })), 'and nothing was created');
    await prisma.smtpSettings.create({ data: { id: 'singleton', enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `rem0te-${sfx}@example.test`, fromName: 'rem0te', updatedById: ownerA.id } });

    r = await post('/users/invite', FULL.raw, { email: `own-${sfx}@test.invalid`, level: 'BUSINESS_OWNER' });
    check(r.status === 400 && code(r) === 'API_KEY_OWNER_REFUSED', 'a Business Owner: 400 API_KEY_OWNER_REFUSED', msg(r));
    r = await post('/users/invite', FULL.raw, { email: `cap-${sfx}@test.invalid`, level: 'BUSINESS_USER', capabilities: ['computers:view', 'users:manage'] });
    check(r.status === 400 && code(r) === 'API_KEY_CAPABILITIES_REFUSED', 'capabilities beyond the Business User defaults: 400, refused not trimmed', msg(r));
    r = await post('/users/invite', FULL.raw, { email: `cap2-${sfx}@test.invalid`, level: 'BUSINESS_USER', capabilities: ['security:view'] });
    check(r.status === 400 && code(r) === 'API_KEY_CAPABILITIES_REFUSED', 'even one capability outside the defaults: 400', msg(r));
    r = await post('/users/invite', FULL.raw, { email: stranger.email, level: 'BUSINESS_USER' });
    check(r.status === 409 && code(r) === 'ACCOUNT_EXISTS', 'an existing account (with no membership) is never attached by a key: 409', msg(r));
    check((await prisma.user.count()) === before.users && (await prisma.membership.count({ where: { userId: stranger.id } })) === 0, 'none of those created a person or a membership');

    const sent0 = sink.messages.length;
    r = await post('/users/invite', FULL.raw, { email: p1, firstName: 'Pat', lastName: 'One', level: 'BUSINESS_USER' });
    check(r.status === 201 && r.data?.invitation?.delivery === 'email' && r.data.invitation.sent === true, '201: invited by email, sent', msg(r));
    const inv = await prisma.invitation.findFirst({ where: { email: p1 } });
    check(!!inv && !r.text.includes(inv.tokenHash) && !('inviteToken' in (r.data ?? {})) && !/inviteToken|"token"/.test(r.text), 'no invite token anywhere in the response', r.text.slice(0, 300));
    for (let i = 0; i < 50 && sink.messages.length === sent0; i++) await sleep(100);
    const mail = sink.messages.slice(sent0).find((x) => x.to.includes(p1));
    // 0.166 (§157): only the token's SHA-256 is stored; the link carries the token.
    const linkToken = mail?.text.match(/accept-invite\?token=([0-9a-f]{64})/)?.[1];
    check(!!mail && !!linkToken && sha(linkToken) === inv?.tokenHash && mail.text.includes(A.name), 'the invitation went by email to the person, with the link', mail ? mail.text.slice(0, 300) : 'no mail');
    const mem = await prisma.membership.findFirst({ where: { user: { email: p1 } }, include: { role: true } });
    check(mem?.customerId === A.id && mem.role.type === 'BUSINESS_USER' && J([...mem.capabilities].sort()) === J(['computers:connect', 'computers:view']), 'a Business User of the key\'s business, with the defaults', J(mem));
    check(inv?.invitedById === ownerA.id, 'the invitation names the key\'s creator as who invited (a user), the key is on the audit row', inv?.invitedById);
    check((await prisma.membership.count({ where: { customerId: A.id, role: { type: 'BUSINESS_OWNER' } } })) === before.owners, 'no Business Owner was created');
    const p2 = `p2-${sfx}@test.invalid`;
    created.emails.push(p2);
    r = await post('/users/invite', FULL.raw, { email: p2, level: 'BUSINESS_USER', capabilities: ['computers:view'] });
    const mem2 = await prisma.membership.findFirst({ where: { user: { email: p2 } } });
    check(r.status === 201 && J(mem2?.capabilities) === J(['computers:view']), 'fewer than the defaults is allowed', msg(r));
    const a = (await audits('USER_INVITED', [A.id])).filter((x) => x.metadata?.email === p1);
    const meta = a[0]?.metadata ?? {};
    check(a.length === 1 && a[0].actorId === null && meta.via === 'api-key' && meta.apiKeyId === FULL.id
      && J(meta.principal) === J({ kind: 'apikey', apiKeyId: FULL.id, businessId: A.id }) && meta.apiKeyCreatedById === ownerA.id && !J(a[0]).includes(linkToken ?? '§none§'),
      'USER_INVITED is the key\'s: no person as actor, the key and business as principal, the creator apart, no token', J(a));
  }

  section('Enrolment with a key is audited as the key');
  {
    const r = await post('/enrollment/tokens', FULL.raw, { accessMode: 'COMPANY_WIDE', platform: 'windows' });
    check(r.status === 201 && typeof r.data?.token === 'string', '201: a token (the enrolment command needs it, as before)', msg(r));
    const row = await prisma.deviceClaimToken.findUnique({ where: { id: r.data.id } });
    check(row?.customerId === A.id && row.createdById === ownerA.id, 'in the key\'s business; createdById is the key\'s creator (a user id)', J(row));
    const a = (await audits('CLAIM_TOKEN_CREATED', [A.id])).filter((x) => x.resourceId === r.data.id);
    const meta = a[0]?.metadata ?? {};
    check(a.length === 1 && a[0].actorId === null && meta.mintedVia === 'api-key' && meta.apiKeyId === FULL.id && meta.principal?.apiKeyId === FULL.id && meta.apiKeyCreatedById === ownerA.id,
      'CLAIM_TOKEN_CREATED: the key as actor, the creator apart', J(a));
  }

  section('Capabilities come from scopes: a business read with only companies:read omits its computers');
  {
    let r = await get(`/businesses/${A.id}`, NARROW.raw);
    check(r.status === 200 && r.data.id === A.id && !('endpoints' in r.data), 'companies:read alone: no computer list', msg(r));
    r = await get(`/businesses/${A.id}`, COMP.raw);
    check(r.status === 200 && Array.isArray(r.data.endpoints) && r.data.endpoints.some((e) => e.id === epA.id), 'with computers:read: the computers are listed', msg(r));
  }

  section('A signed-in owner is unaffected');
  {
    const sA = await login(ownerA.email);
    const r = await call('GET', '/businesses', { s: sA, raw: true });
    check(r.status === 200, 'an owner\'s session still works', msg(r));
  }
}

async function cleanup() {
  await stopApi();
  server.close();
  try {
    const ids = created.businesses;
    const people = await prisma.user.findMany({ where: { email: { in: created.emails } }, select: { id: true } });
    await prisma.invitation.deleteMany({ where: { OR: [{ email: { in: created.emails } }, { invitedById: { in: created.users } }] } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.apiKey.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.site.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    const all = [...created.users, ...people.map((p) => p.id)];
    await prisma.activityLog.updateMany({ where: { actorId: { in: all } }, data: { actorId: null } }).catch(() => undefined);
    if (all.length) await prisma.user.deleteMany({ where: { id: { in: all } } });
    await prisma.smtpSettings.deleteMany({});
    if (savedSmtp) await prisma.smtpSettings.create({ data: savedSmtp });
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
