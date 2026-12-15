#!/usr/bin/env node
/**
 * End-to-end proof (0.164, §155) that every Legacy path handing out a
 * credential withholds it when its audit entry cannot be written, and the
 * recovery-code lockout of the first security review.
 *
 * The RustDesk password's own three paths (GET /endpoints/:id/password, the
 * Connect script and a launcher redeeming its grant) are proven by
 * e2e-credentials.mjs and are not repeated here. This suite covers the rest:
 *
 *   - minting a launcher grant (POST /endpoints/:id/connect);
 *   - a launcher token (POST /launcher/token);
 *   - an invitation token (POST /businesses/:id/users) and Reset access;
 *   - recovery codes (POST /mfa/totp/confirm);
 *   - an enrolment token (POST /enrollment/tokens);
 *   - a deployment key (POST /adoption/deployment-keys);
 *   - (0.176) an API key (POST /apikeys).
 *
 * For each: with a scratch-only trigger refusing that action's audit insert
 * for this suite's own people, the route answers 503 AUDIT_UNAVAILABLE, the
 * body carries no credential, and nothing redeemable is left behind. With the
 * audit log writable again the same request succeeds and is recorded.
 *
 * The Managed Secure Access password paths are 0.162's (e2e-msa-*.mjs);
 * docs/SECURITY-AUDIT.md lists them.
 *
 * Self-contained: starts dist/main.js on a scratch port (4711; 4712–4713
 * reserved) against a database whose name contains "scratch" or "test".
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/rem0te_x_test node scripts/e2e-credential-release.mjs
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { authenticator } from './lib/test-authenticator.mjs';
import { spawn } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const PORT = Number(process.env.CREDENTIAL_RELEASE_API_PORT ?? 4711);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. The routes below name their
// step-ups, so this suite asks for them all, as the other suites do.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'credential-release-e2e-pw-164';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

const ENC = randomBytes(32);
const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: ENC.toString('hex'), TRUSTED_PROXIES: 'loopback', MONITOR_SWEEP: 'off',
  PUBLIC_API_URL: `http://scratch.example.com:${PORT}`,
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
for (const k of Object.keys(env)) if (/(_SWEEP|_SEALER)$/.test(k)) delete env[k];
// Every sweep this API reads, off (0.208.1, §203): this suite only answers
// requests. Before 0.208.1 the line above removed run-e2e.sh's
// WINGET_INDEX_SWEEP=off and only four came back, so 30 s after this API
// started it downloaded the real winget index from the internet and, when the
// suite ran long enough for the read to finish, left it in CI's scratch
// database for e2e-software-catalog to refuse (run 49358252721).
for (const k of ['MONITOR_SWEEP', 'RETENTION_SWEEP', 'SCORE_SWEEP', 'SECURITY_SWEEP', 'SNAPSHOT_SWEEP', 'STALE_SWEEP', 'TRAY_SWEEP', 'CHAT_RETENTION_SWEEP', 'WARRANTY_SWEEP', 'MDM_SWEEP', 'BACKUP_SYNC_SWEEP', 'VULN_FEED_SWEEP', 'SECURITY_WEBHOOK_SWEEP', 'SECURITY_POLICY_SWEEP', 'REPORT_SCHEDULE_SWEEP', 'AUTOMATION_SWEEP', 'RESTART_WINDOW_SWEEP', 'ACTION_RETRY_SWEEP', 'TERMINAL_SWEEP', 'PATCH_POLICY_SWEEP', 'AUTO_MIGRATION_SWEEP', 'WINGET_INDEX_SWEEP', 'SSO_SESSION_SWEEP', 'SCRIPT_OUTPUT_SWEEP', 'METRIC_SWEEP', 'CLIENT_UPDATE_SWEEP', 'ROTATE_AFTER_USE_SWEEP', 'INTEGRATION_REQUEST_SWEEP']) env[k] = 'off';
env.AGENT_AUTO_UPDATE = 'off';
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR;
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`API did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status}`);
  s.cookie = `access_token=${m[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (!m) throw new Error(`step-up: ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 240)}`;
const refused = (r) => r.status === 503 && code(r) === 'AUDIT_UNAVAILABLE';
const encrypt = (text) => {
  const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', ENC, iv);
  const enc = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${enc.toString('hex')}`;
};
// Any value that looks like a bearer credential this suite's routes hand out:
// 64-hex tokens, 96-hex deployment keys, JWT-shaped launcher tokens and
// 10-hex recovery codes.
const carriesSecret = (r) => /\b[0-9a-f]{64,}\b/i.test(r.text) || /eyJ[\w-]+\.[\w-]+\.[\w-]+/.test(r.text) || /"[0-9A-F]{10}"/.test(r.text)
  || /(grantToken|inviteToken|recoveryCodes|deepLink|"key"|"token")/.test(r.text);
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));

const created = { businesses: [], users: [], rustdeskIds: [], emails: [] };
const FN = `e2e_credrel_refuse_${sfx}`;
let actorIds = [];
async function refuseAudit(actions) {
  const acts = actions.map((a) => `'${a}'`).join(', ');
  const ids = actorIds.map((a) => `'${a}'`).join(', ');
  await prisma.$executeRawUnsafe(`CREATE OR REPLACE FUNCTION ${FN}() RETURNS trigger AS $$ BEGIN IF NEW."action"::text IN (${acts}) AND NEW."actorId" IN (${ids}) THEN RAISE EXCEPTION 'e2e: audit unavailable'; END IF; RETURN NEW; END $$ LANGUAGE plpgsql`);
  await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${FN} ON "ActivityLog"`);
  await prisma.$executeRawUnsafe(`CREATE TRIGGER ${FN} BEFORE INSERT ON "ActivityLog" FOR EACH ROW EXECUTE FUNCTION ${FN}()`);
}
async function allowAudit() {
  await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS ${FN} ON "ActivityLog"`);
  await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS ${FN}()`);
}
const ALL = ['CONNECTION_GRANT_CREATED', 'LAUNCHER_TOKEN_ISSUED', 'USER_INVITED', 'MFA_RESET', 'MFA_ENROLLED', 'CLAIM_TOKEN_CREATED', 'DEPLOYMENT_KEY_CREATED', 'API_KEY_CREATED'];

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  await prisma.tenantSettings.upsert({
    where: { tenantId: tenant.id },
    update: { rustdeskRelayHost: 'rd.credrel.example.com', rustdeskPublicKey: 'A'.repeat(43) + '=' },
    create: { tenantId: tenant.id, rustdeskRelayHost: 'rd.credrel.example.com', rustdeskPublicKey: 'A'.repeat(43) + '=' },
  });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_USER' } });
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: tenant.id, type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic)');
  const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `CRel ${sfx}`, isActive: true } });
  created.businesses.push(biz.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `crel-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'CRel', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owner = await mkUser('owner');
  const mfaUser = await mkUser('mfa');
  const member = await mkUser('member');
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: biz.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: mfaUser.id, tenantId: tenant.id, customerId: biz.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  await prisma.membership.create({ data: { userId: member.id, tenantId: tenant.id, customerId: biz.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  actorIds = [admin.id, owner.id, mfaUser.id, member.id];
  const pc = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, name: `CREL-${sfx}`, hostname: `CREL-${sfx}`, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
  const pcRid = rid(); created.rustdeskIds.push(pcRid);
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: pc.id, rustdeskId: pcRid, permanentPassword: encrypt('credrel-permanent-pw'), agentSecretHash: createHash('sha256').update(randomBytes(16)).digest('hex') } });
  check(true, 'a business with one computer, an owner, two members and a Platform Admin');

  startApi(); await waitUp();
  const S = { admin: await login(admin.email), owner: await login(owner.email), mfa: await login(mfaUser.email) };
  const ownerUp = await stepUp(S.owner);
  const adminUp = await stepUp(S.admin);

  section('With the audit log refusing: every credential is withheld');
  await refuseAudit(ALL);
  try {
    {
      const before = await prisma.connectionGrant.count({ where: { userId: owner.id } });
      const r = await req('POST', `/endpoints/${pc.id}/connect`, { s: ownerUp });
      check(refused(r) && !carriesSecret(r) && !r.text.includes('credrel-permanent-pw'), 'launcher grant (POST /endpoints/:id/connect) → 503 AUDIT_UNAVAILABLE, no grant token', msg(r));
      const after = await prisma.connectionGrant.count({ where: { userId: owner.id } });
      check(after - before <= 1, '…and at most the hashed grant row, which nobody holds the token for', `${before}→${after}`);
    }
    {
      const before = await prisma.launcherToken.count({ where: { userId: owner.id } });
      const r = await req('POST', '/launcher/token', { s: ownerUp, body: { endpointId: pc.id } });
      check(refused(r) && !carriesSecret(r), 'launcher token (POST /launcher/token) → 503 AUDIT_UNAVAILABLE, no token or deep link', msg(r));
      check(await prisma.launcherToken.count({ where: { userId: owner.id } }) === before, '…and its row is gone');
    }
    {
      const email = `crel-invitee-${sfx}@test.invalid`; created.emails.push(email);
      const r = await req('POST', `/businesses/${biz.id}/users`, { s: S.owner, body: { email, level: 'BUSINESS_USER' } });
      check(refused(r) && !carriesSecret(r), 'invitation (POST /businesses/:id/users) → 503 AUDIT_UNAVAILABLE, no invitation token', msg(r));
      check(await prisma.invitation.count({ where: { email } }) === 0, '…and no invitation is left to redeem');
    }
    {
      created.emails.push(member.email);
      const r = await req('POST', `/businesses/${biz.id}/users/${member.id}/reset-access`, { s: ownerUp });
      check(refused(r) && !carriesSecret(r), 'Reset access → 503 AUDIT_UNAVAILABLE, no invitation token', msg(r));
      check(await prisma.invitation.count({ where: { email: member.email } }) === 0, '…and no new invitation is left to redeem');
    }
    {
      const setup = await req('POST', '/mfa/totp/setup', { s: S.mfa });
      const secret = setup.body?.data?.secret;
      const left = 30 - (Math.floor(Date.now() / 1000) % 30);
      if (left < 4) await sleep((left + 1) * 1000);
      const r = await req('POST', '/mfa/totp/confirm', { s: S.mfa, body: { code: authenticator.generate(secret) } });
      check(refused(r) && !carriesSecret(r), 'recovery codes (POST /mfa/totp/confirm) → 503 AUDIT_UNAVAILABLE, no recovery code', msg(r));
      const active = await prisma.userMfaMethod.count({ where: { userId: mfaUser.id, type: 'TOTP', isActive: true } });
      const codes = await prisma.userMfaMethod.count({ where: { userId: mfaUser.id, type: 'RECOVERY_CODE' } });
      check(active === 0 && codes === 0, '…and the second factor stays off with no recovery code made', `active ${active}, codes ${codes}`);
      S.mfaSecret = secret;
    }
    {
      const before = await prisma.deviceClaimToken.count({ where: { customerId: biz.id } });
      const r = await req('POST', '/enrollment/tokens', { s: ownerUp, body: { businessId: biz.id } });
      check(refused(r) && !carriesSecret(r), 'enrolment token (POST /enrollment/tokens) → 503 AUDIT_UNAVAILABLE, no token', msg(r));
      check(await prisma.deviceClaimToken.count({ where: { customerId: biz.id } }) === before, '…and its row is gone');
    }
    {
      const before = await prisma.deploymentKey.count({ where: { customerId: biz.id } });
      const r = await req('POST', '/adoption/deployment-keys', { s: adminUp, body: { businessId: biz.id, name: `crel ${sfx}`, maxUses: 5, expiresInDays: 1 } });
      check(refused(r) && !carriesSecret(r), 'deployment key (POST /adoption/deployment-keys) → 503 AUDIT_UNAVAILABLE, no key', msg(r));
      check(await prisma.deploymentKey.count({ where: { customerId: biz.id } }) === before, '…and its row is gone');
    }
    {
      // 0.176 (sec.audit-release-apikey): the API key is withheld too, and its row removed.
      const before = await prisma.apiKey.count({ where: { customerId: biz.id } });
      const r = await req('POST', '/apikeys', { s: ownerUp, body: { businessId: biz.id, name: `crel ${sfx}`, scopes: ['computers:read'] } });
      check(refused(r) && !carriesSecret(r) && !/rk_/.test(r.text), 'API key (POST /apikeys) → 503 AUDIT_UNAVAILABLE, no key', msg(r));
      check(await prisma.apiKey.count({ where: { customerId: biz.id } }) === before, '…and its row is gone, so nothing would accept the key');
    }
  } finally {
    await allowAudit();
  }

  section('With the audit log writable again: the same requests succeed and are recorded');
  {
    const since = new Date(Date.now() - 1000);
    const g = await req('POST', `/endpoints/${pc.id}/connect`, { s: ownerUp });
    check(g.status === 200 && /^[0-9a-f]{64}$/.test(g.body?.data?.grantToken ?? ''), 'launcher grant minted', msg(g));
    const lt = await req('POST', '/launcher/token', { s: ownerUp, body: { endpointId: pc.id } });
    check([200, 201].includes(lt.status) && !!lt.body?.data?.token, 'launcher token issued', msg(lt));
    const email = `crel-invitee2-${sfx}@test.invalid`; created.emails.push(email);
    const inv = await req('POST', `/businesses/${biz.id}/users`, { s: S.owner, body: { email, level: 'BUSINESS_USER' } });
    check([200, 201].includes(inv.status) && /^[0-9a-f]{64}$/.test(inv.body?.data?.inviteToken ?? ''), 'invitation issued', msg(inv));
    if (inv.body?.data?.membership?.user?.id) created.users.push(inv.body.data.membership.user.id);
    await sleep((30 - (Math.floor(Date.now() / 1000) % 30) + 1) * 1000);
    const conf = await req('POST', '/mfa/totp/confirm', { s: S.mfa, body: { code: authenticator.generate(S.mfaSecret) } });
    const codes = conf.body?.data?.recoveryCodes ?? [];
    check(conf.status === 200 && codes.length === 10, 'recovery codes issued', msg(conf));
    S.recoveryCodes = codes;
    const ct = await req('POST', '/enrollment/tokens', { s: ownerUp, body: { businessId: biz.id } });
    check([200, 201].includes(ct.status) && /^[0-9a-f]{64}$/.test(ct.body?.data?.token ?? ''), 'enrolment token issued', msg(ct));
    const dk = await req('POST', '/adoption/deployment-keys', { s: adminUp, body: { businessId: biz.id, name: `crel ok ${sfx}`, maxUses: 5, expiresInDays: 1 } });
    check([200, 201].includes(dk.status) && /^[0-9a-f]{96}$/.test(dk.body?.data?.key ?? ''), 'deployment key issued', msg(dk));
    const ak = await req('POST', '/apikeys', { s: ownerUp, body: { businessId: biz.id, name: `crel ok ${sfx}`, scopes: ['computers:read'] } });
    check([200, 201].includes(ak.status) && /^rk_/.test(ak.body?.data?.key ?? ''), 'API key issued', msg(ak));
    if (ak.body?.data?.key) {
      const who = await fetch(`${API}/pub/v1/whoami`, { headers: { authorization: `Bearer ${ak.body.data.key}`, 'x-forwarded-for': ip() } });
      check(who.status === 200, '…and the key it returned works', `HTTP ${who.status}`);
    }
    const rows = await prisma.activityLog.findMany({ where: { actorId: { in: actorIds }, action: { in: ALL }, createdAt: { gte: since } }, select: { action: true } });
    const seen = new Set(rows.map((r) => r.action));
    const want = ['CONNECTION_GRANT_CREATED', 'LAUNCHER_TOKEN_ISSUED', 'USER_INVITED', 'MFA_ENROLLED', 'CLAIM_TOKEN_CREATED', 'DEPLOYMENT_KEY_CREATED', 'API_KEY_CREATED'];
    check(want.every((a) => seen.has(a)), 'each one wrote its audit entry', `missing: ${want.filter((a) => !seen.has(a)).join(', ')}`);
  }

  section('Recovery codes: five wrong guesses lock the account\'s recovery path (first review, MEDIUM)');
  {
    const good = S.recoveryCodes?.[0];
    // Every attempt from a different address: the per-route throttle counts
    // per address, so what refuses the last one is the per-account lockout.
    const fresh = () => ({ ...S.mfa, ip: ip() });
    // One mistyped code does not lock anything (0.164: it did).
    await req('POST', '/mfa/recovery/verify', { s: fresh(), body: { code: 'ZZZZZZZZZZ' } });
    const one = await req('POST', '/mfa/recovery/verify', { s: fresh(), body: { code: S.recoveryCodes?.[1] ?? 'missing' } });
    check(one.status === 200 && one.body?.success === true, 'after one wrong guess a correct code still works', msg(one));
    for (let i = 0; i < 5; i++) await req('POST', '/mfa/recovery/verify', { s: fresh(), body: { code: 'ZZZZZZZZZZ' } });
    const r = await req('POST', '/mfa/recovery/verify', { s: fresh(), body: { code: good ?? 'missing' } });
    check(!!good && r.status === 200 && r.body?.success === false, 'a correct code is refused once the account is locked', msg(r));
    const unused = await prisma.userMfaMethod.count({ where: { userId: mfaUser.id, type: 'RECOVERY_CODE', isActive: true, usedAt: null } });
    check(unused === 9, '…and it is still unused (nine left: one was used above)', `unused ${unused}`);
    const lock = await prisma.activityLog.count({ where: { actorId: mfaUser.id, action: 'RECOVERY_CODE_LOCKOUT' } });
    check(lock >= 1, 'the lockout is recorded (RECOVERY_CODE_LOCKOUT)');
  }
}

try {
  await main();
} catch (e) {
  fail++; failures.push(`suite crashed — ${e?.stack ?? e}`);
  console.log(`  \x1b[31m✗\x1b[0m suite crashed\n      ${e?.stack ?? e}`);
} finally {
  await allowAudit().catch(() => {});
  try {
    const nodes = await prisma.rustdeskNode.findMany({ where: { rustdeskId: { in: created.rustdeskIds } }, select: { endpointId: true } });
    const ids = nodes.map((n) => n.endpointId);
    await prisma.connectionGrant.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.launcherToken.deleteMany({ where: { userId: { in: created.users } } }).catch(() => {});
    await prisma.supportSession.deleteMany({ where: { endpointId: { in: ids } } }).catch(() => {});
    await prisma.deviceClaimToken.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
    await prisma.deploymentKey.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
    await prisma.apiKey.deleteMany({ where: { customerId: { in: created.businesses } } }).catch(() => {});
    await prisma.invitation.deleteMany({ where: { email: { in: created.emails } } }).catch(() => {});
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('cleanup endpoints:', e.message));
    const invited = await prisma.user.findMany({ where: { email: { in: created.emails } }, select: { id: true } });
    const users = [...new Set([...created.users, ...invited.map((u) => u.id)])];
    await prisma.userMfaMethod.deleteMany({ where: { userId: { in: users } } });
    await prisma.membership.deleteMany({ where: { userId: { in: users } } });
    await prisma.user.deleteMany({ where: { id: { in: users } } }).catch((e) => console.error('cleanup users:', e.message));
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('cleanup businesses:', e.message));
  } catch (e) { console.error('cleanup:', e.message); }
  if (api) api.kill('SIGTERM');
  await prisma.$disconnect();
}
console.log(`\n\x1b[1mResult: ${pass} passed, ${fail} failed\x1b[0m`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
