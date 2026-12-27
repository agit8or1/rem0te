#!/usr/bin/env node
/**
 * End-to-end proof of 0.241 (ra.support-invitations, §237): single-use,
 * expiring support invitations, through the real API and a real Postgres.
 *
 *   - making one needs the Quick Connect permission and, with the policy
 *     asking, a fresh confirmation (support.invitation); the token is
 *     returned once, in the link's fragment, and the row holds only its
 *     SHA-256; created is audited;
 *   - a technician scoped to one customer cannot make one for another
 *     customer, nor see, revoke or connect with one there;
 *   - the public page by token names the technician and the organization,
 *     carries the relay's host and public key and nothing secret, and is
 *     audited as opened once;
 *   - sending the ID uses the link: a second use is 410 and changes nothing;
 *     eight racing uses give one winner;
 *   - an expired link and a revoked link are refused (410), and each step
 *     (expired, revoked, refused) is audited; an unknown token writes
 *     nothing; Quick Connect switched off at the platform refuses a live link;
 *   - only the technician who made it connects, through the normal Quick
 *     Connect session record, with the ID the person sent;
 *   - the database refuses an expiry past 120 minutes, and the API one
 *     outside 5..120;
 *   - both public routes are rate-limited per address (429);
 *   - 0.244.1 (§241): offboarding revokes a departing technician's waiting
 *     invitations (account left active), audited with the reason; moving a
 *     technician to another customer revokes theirs through the access-loss
 *     listener; a maker who lost Quick Connect by a path that emitted nothing
 *     leaves a link that is refused when used; nothing else is touched;
 *   - 0.246.1 (§245): the list says why each one was revoked (by hand,
 *     offboarding, a loss of access and its path, an expiry the system
 *     noticed), who did it (a name only where the viewer already sees that
 *     person, else "an administrator" or "the system") and when; a row from
 *     before has no reason; the database refuses a reason on a live row.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-support-invitations.mjs
 *
 * Port 4961 (the API); 4962–4964 reserved. INTEGRATION: the real API and
 * database. It removes everything it created and puts the platform's Quick
 * Connect switch, the relay key and the confirm policy back as it found them.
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
const PORT = Number(process.env.SUPPORT_INVITATIONS_API_PORT ?? 4961);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'support-invitations-e2e-pw-123';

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
async function call(method, p, { cookie, body, ip } = {}) {
  const h = { 'x-forwarded-for': ip ?? freshIp() };
  if (cookie) h.cookie = cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code;
async function signIn(email) {
  const r = await call('POST', '/auth/login', { body: { email, password: PW } });
  const mm = r.setCookie.match(/access_token=([^;]+)/);
  if (!mm) throw new Error(`login ${email}: ${msg(r)}`);
  let cookie = `access_token=${mm[1]}`;
  const s = await call('POST', '/auth/step-up', { cookie, body: { password: PW } });
  const st = s.setCookie.match(/step_up=([^;]+)/);
  return { cookie, fresh: st ? `${cookie}; step_up=${st[1]}` : null };
}

const created = { businesses: [], users: [] };
const saved = { platform: undefined, confirm: undefined, tenantKey: undefined, tenantSettingsId: null };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two customers, technicians in each, Quick Connect on');
  saved.platform = await prisma.platformSettings.findUnique({ where: { id: 'singleton' } });
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, create: { id: 'singleton', quickConnectEnabled: true, quickConnectWindows: true }, update: { quickConnectEnabled: true, quickConnectWindows: true } });
  saved.confirm = await prisma.confirmPolicy.findUnique({ where: { key: 'support.invitation' } });
  await prisma.confirmPolicy.upsert({ where: { key: 'support.invitation' }, create: { key: 'support.invitation', value: 'ask' }, update: { value: 'ask' } });
  const ts = await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } });
  saved.tenantSettingsId = ts?.id ?? null; saved.tenantKey = ts?.rustdeskPublicKey ?? null;
  const KEY = randomBytes(32).toString('base64');
  if (ts) await prisma.tenantSettings.update({ where: { id: ts.id }, data: { rustdeskPublicKey: KEY, ...(ts.rustdeskRelayHost ? {} : { rustdeskRelayHost: 'relay.scratch.example.com' }) } });
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `INVT Acme ${sfx}`, quickConnectEnabled: true } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `INVT Bolt ${sfx}`, quickConnectEnabled: true } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mk = async (tag, biz, role, caps = []) => {
    const u = await prisma.user.create({ data: { email: `invt-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Tess', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    if (biz) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: biz.id, roleId: role.id, capabilities: caps, isActive: true } });
    return u;
  };
  const tA = await mk('techa', A, roleUser, ['support:quick_connect']);
  const tA2 = await mk('techa2', A, roleUser, ['support:quick_connect']);
  const plainA = await mk('plaina', A, roleUser, ['computers:view']);
  const ownerA = await mk('ownera', A, roleOwner);
  const tB = await mk('techb', B, roleUser, ['support:quick_connect']);
  // 0.244.1 (§241): technicians who leave, and a Platform Admin to move one.
  const tLeave = await mk('techleave', A, roleUser, ['support:quick_connect']);
  const tMove = await mk('techmove', A, roleUser, ['support:quick_connect']);
  const tNarrow = await mk('technarrow', A, roleUser, ['support:quick_connect']);
  const admin = await prisma.user.create({ data: { email: `invt-admin-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Tess', lastName: 'admin', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const sA = await signIn(tA.email); const sA2 = await signIn(tA2.email); const sPlain = await signIn(plainA.email);
  const sOwner = await signIn(ownerA.email); const sB = await signIn(tB.email);
  const sLeave = await signIn(tLeave.email); const sMove = await signIn(tMove.email); const sNarrow = await signIn(tNarrow.email); const sAdmin = await signIn(admin.email);
  check(!!sA.fresh && !!sB.fresh, 'the technicians sign in and confirm it is them');
  const audits = (id, action) => prisma.activityLog.findMany({ where: { resource: 'support_invitation', resourceId: id, ...(action ? { action } : {}) }, orderBy: { createdAt: 'asc' } });
  const make = (s = sA, body = { expiresInMinutes: 30, contactName: 'Pat Person' }) => call('POST', '/support-invitations', { cookie: s.fresh, body });
  const tokens = [];
  const tokenOf = (r) => { const t = (r.data?.path ?? '').split('#')[1]; if (t) tokens.push(t); return t; };
  const open = (token, ip) => call('POST', '/public/support-invitations/open', { body: { token }, ip });
  const accept = (token, rustdeskId = '123 456 789', ip) => call('POST', '/public/support-invitations/accept', { body: { token, rustdeskId, acknowledged: true }, ip });

  section('Create');
  let inv1, tok1;
  {
    const stale = await call('POST', '/support-invitations', { cookie: sA.cookie, body: { expiresInMinutes: 30 } });
    check(stale.status === 403 && code(stale) === 'STEP_UP_REQUIRED' && stale.body?.action === 'support.invitation', 'with the policy asking, no fresh confirmation: 403 STEP_UP_REQUIRED (support.invitation)', msg(stale));
    const none = await call('POST', '/support-invitations', { cookie: sPlain.fresh, body: {} });
    check(none.status === 403, 'without the Quick Connect permission: 403', msg(none));
    check(await prisma.supportInvitation.count({ where: { customerId: A.id } }) === 0, '…and nothing was made');
    const r = await make();
    inv1 = r.data?.id; tok1 = tokenOf(r);
    check(r.status === 201 && /^[A-Za-z0-9_-]{43}$/.test(tok1 ?? '') && r.data.path === `/support/invite#${tok1}` && r.data.expiresInMinutes === 30, '201: a 43-character token, once, in the link\'s fragment', msg(r));
    const cols = (await prisma.$queryRaw`SELECT column_name FROM information_schema.columns WHERE table_name = 'SupportInvitation'`).map((c) => c.column_name);
    const row = await prisma.supportInvitation.findUnique({ where: { id: inv1 } });
    check(cols.includes('tokenHash') && !cols.includes('token') && row.tokenHash === sha(tok1) && !J(row).includes(tok1), 'the row holds sha256(token), and no column holds the token');
    check(row.customerId === A.id && row.createdById === tA.id && row.status === 'CREATED' && row.expiresAt - row.createdAt === 30 * 60_000, 'bound to its technician and customer, 30 minutes');
    const a = await audits(inv1, 'SUPPORT_INVITATION_CREATED');
    check(a.length === 1 && a[0].actorId === tA.id && a[0].customerId === A.id && a[0].metadata?.stepUp === 'password' && !J(a).includes(tok1) && !J(a).includes(row.tokenHash), 'created is audited: the technician, the customer, the step-up, never the token');
    for (const m of [4, 121, 600]) {
      const bad = await make(sA, { expiresInMinutes: m });
      check(bad.status === 400, `an expiry of ${m} minutes is refused (400)`, msg(bad));
    }
    let dbRefused = false;
    try {
      const now = new Date();
      await prisma.supportInvitation.create({ data: { tenantId: tenant.id, customerId: A.id, createdById: tA.id, tokenHash: sha('db-check'), createdAt: now, expiresAt: new Date(now.getTime() + 121 * 60_000) } });
    } catch { dbRefused = true; }
    check(dbRefused, 'the database refuses an expiry past 120 minutes (0184 CHECK)');
    let digestRefused = false;
    try { await prisma.supportInvitation.create({ data: { tenantId: tenant.id, customerId: A.id, createdById: tA.id, tokenHash: tok1, expiresAt: new Date(Date.now() + 60_000) } }); } catch { digestRefused = true; }
    check(digestRefused, 'the database refuses a token stored where its digest belongs (0184 CHECK)');
  }

  section('Cross-customer refused');
  {
    const r = await make(sA, { expiresInMinutes: 30, businessId: B.id });
    check(r.status === 403 && await prisma.supportInvitation.count({ where: { customerId: B.id } }) === 0, 'a technician in A naming customer B: 403, nothing made in B', msg(r));
    const listB = await call('GET', '/support-invitations', { cookie: sB.cookie });
    check(listB.status === 200 && !J(listB.data).includes(inv1), 'B\'s technician does not see A\'s invitation', msg(listB));
    const rev = await call('POST', `/support-invitations/${inv1}/revoke`, { cookie: sB.cookie });
    check(rev.status === 404, 'nor revoke it (404)', msg(rev));
    const listA2 = await call('GET', '/support-invitations', { cookie: sA2.cookie });
    check(listA2.status === 200 && !J(listA2.data).includes(inv1), 'another technician in A sees only their own', msg(listA2));
    const listOwner = await call('GET', '/support-invitations', { cookie: sOwner.cookie });
    check(listOwner.status === 200 && listOwner.data.some((x) => x.id === inv1 && x.status === 'CREATED' && x.createdBy.name === 'Tess techa'), 'A\'s Business Owner sees it, with its status', msg(listOwner));
  }

  section('The public page by token');
  {
    const r = await open(tok1);
    check(r.status === 200 && r.data.technician === 'Tess techa' && r.data.customerName === A.name && typeof r.data.organization === 'string' && r.data.organization.length > 0, 'it names the technician, the organization and the customer', msg(r));
    check(r.data.relay?.key === KEY && r.data.downloads.some((d) => d.path === '/api/v1/public/quick-connect/download/windows'), 'it carries the relay host and public key and the preconfigured download', msg(r));
    check(!J(r.data).includes('@test.invalid') && !/password|secret|tokenHash/i.test(J(r.data)), 'and no email, password or secret');
    await open(tok1);
    check((await audits(inv1, 'SUPPORT_INVITATION_OPENED')).length === 1 && (await prisma.supportInvitation.findUnique({ where: { id: inv1 } })).status === 'OPENED', 'opened twice: OPENED, audited once');
    const before = await prisma.activityLog.count();
    for (const t of [randomBytes(32).toString('base64url'), 'short', '']) {
      const u = await open(t);
      check(u.status === 410 || u.status === 400, `an unknown or malformed token: refused (${u.status})`, msg(u));
    }
    check(await prisma.activityLog.count() === before, 'an unknown token writes no audit row');
  }

  section('Second use refused');
  {
    const bad = await call('POST', '/public/support-invitations/accept', { body: { token: tok1, rustdeskId: '123456789', acknowledged: false } });
    check(bad.status === 400 && (await prisma.supportInvitation.findUnique({ where: { id: inv1 } })).status === 'OPENED', 'not acknowledged: 400, the link not used', msg(bad));
    for (const acknowledged of ['false', 'true', '0', 1, ['true']]) {
      const invalid = await call('POST', '/public/support-invitations/accept', {
        body: { token: tok1, rustdeskId: '123456789', acknowledged },
      });
      const current = await prisma.supportInvitation.findUnique({ where: { id: inv1 } });
      check(invalid.status === 400 && current.status === 'OPENED' && current.usedAt === null,
        'a non-boolean acknowledgement cannot consume the invitation', msg(invalid));
    }
    const r = await accept(tok1);
    check(r.status === 200 && r.data.accepted === true, 'the person sends their ID: 200', msg(r));
    const row = await prisma.supportInvitation.findUnique({ where: { id: inv1 } });
    check(row.status === 'USED' && row.rustdeskId === '123456789' && row.usedAt instanceof Date, 'the invitation is USED with the ID');
    const again = await accept(tok1, '987654321');
    check(again.status === 410 && code(again) === 'INVITATION_NOT_VALID', 'a second use: 410 INVITATION_NOT_VALID', msg(again));
    check((await prisma.supportInvitation.findUnique({ where: { id: inv1 } })).rustdeskId === '123456789', '…and the ID is unchanged');
    check((await open(tok1)).status === 410, 'the used link no longer opens');
    check((await audits(inv1, 'SUPPORT_INVITATION_USED')).length === 1 && (await audits(inv1, 'SUPPORT_INVITATION_REFUSED')).length >= 2, 'USED audited once; each refusal audited');

    const race = tokenOf(await make());
    const rs = await Promise.all(Array.from({ length: 8 }, (_, i) => accept(race, `55566677${i}`)));
    check(rs.filter((x) => x.status === 200).length === 1 && rs.filter((x) => x.status === 410).length === 7, 'eight racing uses: one 200, seven 410', rs.map((x) => x.status).join(','));
    const rr = await prisma.supportInvitation.findFirst({ where: { tokenHash: sha(race) } });
    check((await audits(rr.id, 'SUPPORT_INVITATION_USED')).length === 1, '…and one USED audit row');
  }

  section('Connect: the maker only, through Quick Connect');
  {
    const other = await call('POST', `/support-invitations/${inv1}/connect`, { cookie: sA2.cookie, body: {} });
    check(other.status === 403, 'another technician in the same customer: 403', msg(other));
    const owner = await call('POST', `/support-invitations/${inv1}/connect`, { cookie: sOwner.cookie, body: {} });
    check(owner.status === 403, 'the Business Owner: 403 (bound to the technician who made it)', msg(owner));
    const r = await call('POST', `/support-invitations/${inv1}/connect`, { cookie: sA.cookie, body: {} });
    check(r.status === 200 && r.data.rustdeskId === '123456789' && r.data.launchUri === 'rustdesk://connection/new/123456789' && r.data.password === null, 'the maker connects: the ID the person sent, no password', msg(r));
    const s = await prisma.supportSession.findUnique({ where: { id: r.data?.sessionId ?? '' } });
    check(s?.isAdHoc && s.customerId === A.id && s.technicianId === tA.id && s.adHocRustdeskId === '123456789' && s.status === 'LAUNCH_REQUESTED', 'a Quick Connect session record in A, launch requested (nothing confirms a connection)');
    const qa = await prisma.activityLog.findFirst({ where: { action: 'QUICK_CONNECT_INITIATED', resourceId: s?.id } });
    check(qa?.metadata?.invitationId === inv1 && qa.metadata.passwordGiven === false, 'QUICK_CONNECT_INITIATED names the invitation');
    const notUsed = tokenOf(await make());
    const nu = await prisma.supportInvitation.findFirst({ where: { tokenHash: sha(notUsed) } });
    const early = await call('POST', `/support-invitations/${nu.id}/connect`, { cookie: sA.cookie, body: {} });
    check(early.status === 409, 'before the person sent an ID: 409', msg(early));
    await prisma.supportInvitation.update({ where: { id: inv1 }, data: { usedAt: new Date(Date.now() - 61 * 60_000) } });
    const late = await call('POST', `/support-invitations/${inv1}/connect`, { cookie: sA.cookie, body: {} });
    check(late.status === 409, 'more than an hour after: 409', msg(late));
  }

  section('Expired refused');
  {
    const t = tokenOf(await make(sA, { expiresInMinutes: 5 }));
    const row = await prisma.supportInvitation.findFirst({ where: { tokenHash: sha(t) } });
    const past = new Date(Date.now() - 10 * 60_000);
    await prisma.supportInvitation.update({ where: { id: row.id }, data: { createdAt: past, expiresAt: new Date(past.getTime() + 5 * 60_000) } });
    const o = await open(t);
    check(o.status === 410 && code(o) === 'INVITATION_NOT_VALID', 'an expired link: 410', msg(o));
    const a = await accept(t);
    check(a.status === 410 && (await prisma.supportInvitation.findUnique({ where: { id: row.id } })).rustdeskId === null, 'it cannot be used', msg(a));
    const r2 = await prisma.supportInvitation.findUnique({ where: { id: row.id } });
    check(r2.status === 'EXPIRED' && r2.expiredAt instanceof Date, 'it is marked EXPIRED');
    const ex = await audits(row.id, 'SUPPORT_INVITATION_EXPIRED');
    const rf = await audits(row.id, 'SUPPORT_INVITATION_REFUSED');
    check(ex.length === 1 && rf.length === 2 && rf.every((x) => x.metadata?.reason === 'expired'), 'expired audited once; both refusals audited with the reason', J([ex.length, rf.map((x) => x.metadata)]));
  }

  section('Revoked refused');
  {
    const t = tokenOf(await make());
    const row = await prisma.supportInvitation.findFirst({ where: { tokenHash: sha(t) } });
    const other = await call('POST', `/support-invitations/${row.id}/revoke`, { cookie: sA2.cookie });
    check(other.status === 403, 'another technician cannot revoke it', msg(other));
    const r = await call('POST', `/support-invitations/${row.id}/revoke`, { cookie: sA.cookie });
    check(r.status === 200 && r.data.status === 'REVOKED', 'its maker revokes it, with no fresh confirmation', msg(r));
    check((await open(t)).status === 410 && (await accept(t)).status === 410, 'a revoked link neither opens nor is used (410)');
    const rv = await audits(row.id, 'SUPPORT_INVITATION_REVOKED');
    check(rv.length === 1 && rv[0].actorId === tA.id && rv[0].metadata?.from === 'CREATED', 'revoked is audited, by whom and from what');
    check((await call('POST', `/support-invitations/${row.id}/revoke`, { cookie: sA.cookie })).status === 409, 'revoking twice: 409');
    const t2 = tokenOf(await make());
    const row2 = await prisma.supportInvitation.findFirst({ where: { tokenHash: sha(t2) } });
    check((await call('POST', `/support-invitations/${row2.id}/revoke`, { cookie: sOwner.cookie })).status === 200, 'A\'s Business Owner may revoke a technician\'s invitation');
  }

  section('Fail closed: Quick Connect switched off');
  {
    const t = tokenOf(await make());
    const row = await prisma.supportInvitation.findFirst({ where: { tokenHash: sha(t) } });
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { quickConnectEnabled: false } });
    const o = await open(t);
    check(o.status === 410, 'with Quick Connect off at the platform, a live link answers 410', msg(o));
    const rf = await audits(row.id, 'SUPPORT_INVITATION_REFUSED');
    check(rf.length === 1 && rf[0].metadata?.reason === 'unavailable', 'audited as refused: unavailable');
    const mk2 = await make();
    check(mk2.status === 403, 'and no invitation can be made', msg(mk2));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { quickConnectEnabled: true } });
  }

  section('Audit rows present');
  {
    const acts = new Set((await prisma.activityLog.findMany({ where: { resource: 'support_invitation', customerId: A.id }, select: { action: true } })).map((x) => x.action));
    for (const a of ['SUPPORT_INVITATION_CREATED', 'SUPPORT_INVITATION_OPENED', 'SUPPORT_INVITATION_USED', 'SUPPORT_INVITATION_REVOKED', 'SUPPORT_INVITATION_EXPIRED', 'SUPPORT_INVITATION_REFUSED']) check(acts.has(a), `${a} recorded`);
    const meta = J(await prisma.activityLog.findMany({ where: { resource: 'support_invitation', customerId: A.id } }));
    check(tokens.length >= 7 && tokens.every((t) => !meta.includes(t) && !meta.includes(sha(t))), `no audit row carries any of the ${tokens.length} tokens or their digests`);
  }

  section('0.244.1 (§241): a departing technician\'s waiting invitations are revoked, with the reason');
  {
    const row = async (t) => prisma.supportInvitation.findFirst({ where: { tokenHash: sha(t) } });
    // Offboarding from the customer, the account left active.
    const tw = tokenOf(await make(sLeave));
    const to = tokenOf(await make(sLeave));
    check((await open(to)).status === 200, 'the leaving technician has one waiting link and one opened');
    const tu = tokenOf(await make(sLeave));
    check((await accept(tu, '555 666 777')).status === 200, '…and one the person has used (inside its connect window)');
    const keep = tokenOf(await make(sA));
    const pv = await call('GET', `/offboarding/preview?userId=${tLeave.id}&businessId=${A.id}`, { cookie: sOwner.fresh });
    check(pv.status === 200 && pv.data?.willRevoke?.supportInvitations === 3, 'the offboarding preview counts the three invitations it will revoke', msg(pv));
    const off = await call('POST', '/offboarding', { cookie: sOwner.fresh, body: { userId: tLeave.id, businessId: A.id, suspendAccount: false } });
    const step = (off.data?.steps ?? []).find((x) => x.key === 'support_invitations');
    check(off.status === 200 && step?.state === 'done' && step.count === 3, 'offboarding revokes them as its own step, and says how many', msg(off));
    check((await prisma.user.findUnique({ where: { id: tLeave.id } })).status === 'ACTIVE' && !(await prisma.membership.findFirst({ where: { userId: tLeave.id, customerId: A.id, isActive: true } })),
      'the account stays active; only the membership went');
    const rows = await Promise.all([tw, to, tu].map(row));
    check(rows.every((r) => r.status === 'REVOKED' && r.revokedById === ownerA.id && r.revokedAt), 'each is REVOKED, by the owner who offboarded', J(rows.map((r) => [r.status, r.revokedById])));
    const rv = (await Promise.all(rows.map((r) => audits(r.id, 'SUPPORT_INVITATION_REVOKED')))).map((x) => x[0]);
    check(rv.every((a) => a && a.actorId === ownerA.id && a.customerId === A.id && a.metadata?.reason === 'offboarding' && a.metadata?.technicianId === tLeave.id)
      && J(rv.map((a) => a.metadata.from)) === J(['CREATED', 'OPENED', 'USED']), 'each revocation is audited with the reason offboarding, the technician, and what it was', J(rv.map((a) => a?.metadata)));
    check((await open(tw)).status === 410 && (await accept(tw)).status === 410 && (await open(to)).status === 410, 'the links neither open nor take an ID (410)');
    check((await call('POST', `/support-invitations/${rows[2].id}/connect`, { cookie: sLeave.cookie, body: {} })).status >= 400, 'and the departed technician cannot connect with the used one');
    check((await row(keep)).status === 'CREATED' && (await open(keep)).status === 200, 'another technician\'s invitation in the same customer is untouched');

    // Moved to another customer (user_moved), the account active: the access-loss listener revokes.
    const tm = tokenOf(await make(sMove));
    const mv = await call('PATCH', `/users/${tMove.id}/business`, { cookie: sAdmin.fresh, body: { businessId: B.id } });
    check(mv.status === 200 && (await prisma.user.findUnique({ where: { id: tMove.id } })).status === 'ACTIVE', 'a Platform Admin moves a technician to another customer; the account stays active', msg(mv));
    const rm = await row(tm);
    const am = (await audits(rm.id, 'SUPPORT_INVITATION_REVOKED'))[0];
    check(rm.status === 'REVOKED' && am?.metadata?.reason === 'access_lost' && am.metadata.trigger === 'user_moved' && am.actorId === admin.id, 'their waiting invitation is revoked as access lost (user_moved), by the admin who moved them', J(am?.metadata));
    check((await open(tm)).status === 410, 'and refused (410)');

    // A path that says nothing (the permission taken away in the database): the link fails closed when used.
    const tn = tokenOf(await make(sNarrow));
    await prisma.membership.updateMany({ where: { userId: tNarrow.id, customerId: A.id }, data: { capabilities: ['computers:view'] } });
    const on = await open(tn);
    const rn = await row(tn);
    const fn = (await audits(rn.id, 'SUPPORT_INVITATION_REFUSED')).at(-1);
    check(on.status === 410 && (await accept(tn)).status === 410 && rn.status === 'CREATED' && fn?.metadata?.reason === 'unavailable',
      'a maker without Quick Connect leaves a link that neither opens nor takes an ID (410, refused as unavailable)', msg(on));
    await prisma.membership.updateMany({ where: { userId: tNarrow.id, customerId: A.id }, data: { capabilities: ['support:quick_connect'] } });
    check((await open(tn)).status === 200, 'given back, the same link works again: a refusal at use, not a revocation');
    // An unrelated loss for a technician who keeps their access revokes nothing.
    const tk = tokenOf(await make(sNarrow));
    const cap = await call('PATCH', `/businesses/${A.id}/users/${tNarrow.id}/capabilities`, { cookie: sOwner.fresh, body: { capabilities: ['support:quick_connect'] } });
    check(cap.status === 200 && (await row(tk)).status === 'CREATED', 'a permissions change that keeps Quick Connect revokes nothing', msg(cap));
  }

  section('0.246.1 (§245): the list says why, who and when');
  {
    const listOf = async (s, q = '') => { const r = await call('GET', `/support-invitations${q}`, { cookie: s.cookie }); return r.status === 200 ? r.data : []; };
    const entry = (list, id) => list.find((x) => x.id === id);
    const rowById = (id) => prisma.supportInvitation.findUnique({ where: { id } });
    const idOf = async (t) => (await prisma.supportInvitation.findFirst({ where: { tokenHash: sha(t) } })).id;

    // By hand: the maker, then the owner.
    const m1 = await idOf(tokenOf(await make(sA)));
    const m2 = await idOf(tokenOf(await make(sA)));
    check((await call('POST', `/support-invitations/${m1}/revoke`, { cookie: sA.cookie })).status === 200 && (await call('POST', `/support-invitations/${m2}/revoke`, { cookie: sOwner.cookie })).status === 200, 'the maker revokes one, the Business Owner another');
    const r1 = await rowById(m1);
    const a1 = (await audits(m1, 'SUPPORT_INVITATION_REVOKED'))[0];
    check(r1.revokeReason === 'manual' && r1.revokeTrigger === null && r1.revokedById === tA.id && a1?.metadata?.reason === 'manual', 'the row says manual, as its audit row does', J([r1.revokeReason, a1?.metadata]));
    const la = await listOf(sA);
    const e1 = entry(la, m1); const e2 = entry(la, m2);
    check(e1?.status === 'REVOKED' && e1.revocation?.reason === 'manual' && e1.revocation.reasonText === 'Revoked from the invitations list.' && e1.revocation.by?.kind === 'you' && !!e1.revocation.at,
      'the maker\'s own list: revoked from the list, by you, with when', J(e1?.revocation));
    check(e2?.revocation?.reason === 'manual' && e2.revocation.by?.kind === 'administrator' && e2.revocation.by.text === 'an administrator' && e2.revocation.by.name === null && !J(e2).includes('ownera'),
      'a technician without users:view sees the owner who revoked theirs as "an administrator", never a name', J(e2?.revocation));
    const lo = await listOf(sOwner);
    check(entry(lo, m2)?.revocation?.by?.kind === 'you' && entry(lo, m1)?.revocation?.by?.kind === 'maker' && entry(lo, m1).revocation.by.text === 'Tess techa',
      'the owner\'s list: theirs by you, the technician\'s by the technician, named as on the row', J([entry(lo, m2)?.revocation?.by, entry(lo, m1)?.revocation?.by]));

    // Offboarding (§241's rows): the owner who ran it, and a Platform Admin.
    const offIds = (await prisma.supportInvitation.findMany({ where: { createdById: tLeave.id, status: 'REVOKED' }, select: { id: true } })).map((x) => x.id);
    const offRows = await Promise.all(offIds.map(rowById));
    check(offIds.length === 3 && offRows.every((r) => r.revokeReason === 'offboarding' && r.revokeTrigger === 'offboarding'), 'offboarding wrote its reason on each of the three rows', J(offRows.map((r) => [r.revokeReason, r.revokeTrigger])));
    const oe = offIds.map((id) => entry(lo, id));
    check(oe.every((e) => e?.revocation?.reason === 'offboarding' && e.revocation.reasonText === 'Revoked when the technician who made it was offboarded.' && e.revocation.by?.kind === 'you'),
      'the owner who offboarded sees each: offboarded, by you', J(oe.map((e) => e?.revocation)));
    const ladm = await listOf(sAdmin, `?businessId=${A.id}`);
    const ae = offIds.map((id) => entry(ladm, id));
    check(ae.every((e) => e?.revocation?.by?.kind === 'person' && e.revocation.by.name === 'Tess ownera'), 'a Platform Admin sees the owner\'s name', J(ae.map((e) => e?.revocation?.by)));

    // A loss of access (user_moved, §241's row), by a Platform Admin who is no member of A.
    const mvId = (await prisma.supportInvitation.findFirst({ where: { createdById: tMove.id, status: 'REVOKED' } }))?.id;
    const mvRow = await rowById(mvId);
    check(mvRow?.revokeReason === 'access_lost' && mvRow.revokeTrigger === 'user_moved', 'the access-loss listener wrote access_lost and user_moved on the row', J([mvRow?.revokeReason, mvRow?.revokeTrigger]));
    const mve = entry(lo, mvId);
    check(mve?.revocation?.reason === 'access_lost' && mve.revocation.trigger === 'user_moved' && mve.revocation.reasonText === 'Revoked when the technician who made it lost access: they were moved to another business.',
      'the list says access lost, and how, in words', J(mve?.revocation));
    check(mve?.revocation?.by?.kind === 'administrator' && !J(mve).includes('Tess admin'), 'the owner, who cannot list the Platform Admin, sees "an administrator"', J(mve?.revocation?.by));
    check(entry(ladm, mvId)?.revocation?.by?.kind === 'you', 'and the Platform Admin who moved them sees "you"');

    // users:view: a technician who may list A's people sees the owner's name, and still not the Platform Admin's.
    const tView = await mk('techview', A, roleUser, ['support:quick_connect', 'users:view']);
    const sView = await signIn(tView.email);
    const v1 = await idOf(tokenOf(await make(sView)));
    const v2 = await idOf(tokenOf(await make(sView)));
    check((await call('POST', `/support-invitations/${v1}/revoke`, { cookie: sOwner.cookie })).status === 200 && (await call('POST', `/support-invitations/${v2}/revoke`, { cookie: sAdmin.cookie, body: {} })).status === 200, 'the owner revokes one of theirs, the Platform Admin the other');
    const lv = await listOf(sView);
    check(entry(lv, v1)?.revocation?.by?.kind === 'person' && entry(lv, v1).revocation.by.name === 'Tess ownera', 'with users:view, the owner (a member of A) is named', J(entry(lv, v1)?.revocation?.by));
    check(entry(lv, v2)?.revocation?.by?.kind === 'administrator' && !J(entry(lv, v2)).includes('Tess admin'), '…and the Platform Admin, who is no member of A, is "an administrator"', J(entry(lv, v2)?.revocation?.by));

    // Rows from before 0.246.1: revoked, no reason recorded. Nothing is invented.
    const base = { tenantId: tenant.id, customerId: A.id, createdById: tA.id, status: 'REVOKED', createdAt: new Date(), expiresAt: new Date(Date.now() + 30 * 60_000), revokedAt: new Date() };
    const old1 = await prisma.supportInvitation.create({ data: { ...base, tokenHash: sha(`old1-${sfx}`), revokedById: ownerA.id } });
    const old2 = await prisma.supportInvitation.create({ data: { ...base, tokenHash: sha(`old2-${sfx}`), revokedById: null } });
    const lo2 = await listOf(sOwner);
    const o1 = entry(lo2, old1.id); const o2 = entry(lo2, old2.id);
    check(o1?.status === 'REVOKED' && o1.revocation?.reason === null && o1.revocation.reasonText === null && o1.revocation.trigger === null && o1.revocation.by?.kind === 'you',
      'a row revoked before 0.246.1 reads Revoked with no reason (who is on the row, so it is said)', J(o1?.revocation));
    check(o2?.revocation?.reason === null && o2.revocation.reasonText === null && o2.revocation.by === null, '…and with nobody recorded either, it names no one, not even "the system"', J(o2?.revocation));
    const live = await idOf(tokenOf(await make(sA)));
    check(entry(await listOf(sOwner), live)?.revocation === null, 'an invitation that is not revoked carries no revocation');

    // The database holds the vocabulary.
    const refused = async (fn) => { try { await fn(); return false; } catch { return true; } };
    check(await refused(() => prisma.supportInvitation.update({ where: { id: live }, data: { revokeReason: 'manual' } })), 'the database refuses a reason on a row that is not revoked (0193 CHECK)');
    check(await refused(() => prisma.supportInvitation.update({ where: { id: old1.id }, data: { revokeReason: 'bogus' } })), '…a reason outside the three');
    check(await refused(() => prisma.supportInvitation.update({ where: { id: m1 }, data: { revokeTrigger: 'user_moved' } })), '…and a trigger on a revocation by hand');

    // Tenant scoping: B sees none of it.
    const lb = await listOf(sB);
    check(![m1, m2, mvId, v1, v2, old1.id, ...offIds].some((id) => J(lb).includes(id)) && !J(lb).includes('ownera'), 'B\'s technician sees none of A\'s revocations, nor who made them');

    // The system: an assignment that expires, noticed by the sweep, with nobody acting.
    const tSys = await mk('techsys', null, null);
    await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tSys.id, capabilities: ['support:quick_connect'], expiresAt: new Date(Date.now() + 2_000) } });
    const sysInv = await prisma.supportInvitation.create({ data: { tenantId: tenant.id, customerId: A.id, createdById: tSys.id, tokenHash: sha(`sys-${sfx}`), createdAt: new Date(), expiresAt: new Date(Date.now() + 100 * 60_000) } });
    let sysRow = null;
    for (let i = 0; i < 90; i++) { sysRow = await rowById(sysInv.id); if (sysRow.status === 'REVOKED') break; await sleep(1_000); }
    check(sysRow?.status === 'REVOKED' && sysRow.revokeReason === 'access_lost' && sysRow.revokeTrigger === 'assignment_expired' && sysRow.revokedById === null,
      'an expired assignment, noticed by the sweep: revoked as access lost (assignment_expired), by no one', J([sysRow?.status, sysRow?.revokeReason, sysRow?.revokeTrigger]));
    const se = entry(await listOf(sOwner), sysInv.id);
    check(se?.revocation?.by?.kind === 'system' && se.revocation.by.text === 'the system' && se.revocation.reasonText === 'Revoked when the technician who made it lost access: their technician assignment expired.',
      'the list says the system revoked it, and why', J(se?.revocation));
  }

  section('Rate limit');
  {
    const ip = freshIp();
    const os = [];
    for (let k = 0; k < 24; k++) os.push((await open(randomBytes(32).toString('base64url'), ip)).status);
    check(os.includes(429) && os.indexOf(429) <= 20, 'opening from one address: 429 by the twenty-first', os.join(','));
    const ip2 = freshIp();
    const as = [];
    for (let k = 0; k < 7; k++) as.push((await accept(randomBytes(32).toString('base64url'), '123456789', ip2)).status);
    check(as.includes(429) && as.indexOf(429) <= 5, 'sending an ID from one address: 429 by the sixth', as.join(','));
  }
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.businesses;
    const inv = (await prisma.supportInvitation.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((x) => x.id);
    await prisma.supportInvitation.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.supportSession.deleteMany({ where: { customerId: { in: ids } } }).catch(() => undefined);
    await prisma.activityLog.updateMany({ where: { OR: [{ customerId: { in: ids } }, { resourceId: { in: inv } }] }, data: { customerId: null, actorId: null } }).catch(() => undefined);
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    await prisma.membership.deleteMany({ where: { OR: [{ customerId: { in: ids } }, { userId: { in: created.users } }] } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    if (saved.platform === null) await prisma.platformSettings.deleteMany({ where: { id: 'singleton' } });
    else if (saved.platform) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { quickConnectEnabled: saved.platform.quickConnectEnabled, quickConnectWindows: saved.platform.quickConnectWindows } });
    if (saved.confirm === null) await prisma.confirmPolicy.deleteMany({ where: { key: 'support.invitation' } });
    else if (saved.confirm) await prisma.confirmPolicy.update({ where: { key: 'support.invitation' }, data: { value: saved.confirm.value } });
    if (saved.tenantSettingsId) await prisma.tenantSettings.update({ where: { id: saved.tenantSettingsId }, data: { rustdeskPublicKey: saved.tenantKey } });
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
