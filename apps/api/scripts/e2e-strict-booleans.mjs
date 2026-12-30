#!/usr/bin/env node
/**
 * End-to-end proof that the security settings' boolean fields accept only a
 * JSON boolean (0.233.7, §309), over HTTP against a running API and a real
 * Postgres.
 *
 * Until 0.233.7 the global ValidationPipe's implicit conversion turned any
 * non-empty string into `true` for a field typed boolean, so a request
 * carrying the string "false" for one of these settings set it to true.
 * `@StrictBoolean()` refuses anything but true or false with 400.
 *
 * For every setting below it sends the strings "false" and "0" and expects 400
 * naming the field, with the stored value read back from the database
 * unchanged; then it sends JSON true and false and expects each to be applied
 * (or, where the route itself stops it for another reason, to get past field
 * validation). Fixtures start each setting at the value the old conversion
 * would have flipped, so a regression shows as a changed row, not only a
 * status code.
 *
 * It writes fixtures and changes platform settings (restored at the end), so
 * point it at a scratch stack — never production:
 *
 *   API_BASE=http://127.0.0.1:3101/api/v1 DATABASE_URL=… node scripts/e2e-strict-booleans.mjs
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { fixtureVersion } from './lib/fixture-request.mjs';
import { randomBytes } from 'crypto';
import { testApiBase } from './lib/test-api-base.mjs';

const API = testApiBase();
if (/:3001\b|:443\b|^https:/.test(API) && process.env.I_KNOW_THIS_IS_NOT_PRODUCTION !== '1') {
  console.error(`Refusing to run against ${API}: this suite writes fixtures. Use a scratch stack.`);
  process.exit(2);
}
const dbName = (process.env.DATABASE_URL ?? '').split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing database "${dbName}": its name must contain "scratch" or "test".`);
  process.exit(2);
}
const here = path.dirname(fileURLToPath(import.meta.url));
const SERVER_VERSION = fixtureVersion(JSON.parse(readFileSync(process.env.VERSION_FILE ?? path.join(here, '..', '..', '..', 'version.json'), 'utf8')).version);

const prisma = new PrismaClient();
// Every step-up asks, so the requests below are the stepped-up ones a real
// administrator would send, and a 400 can only be the field's.
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'test-password-123456';

let pass = 0, fail = 0;
const failures = [];
function check(cond, name, detail = '') {
  if (cond) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); }
  else { fail++; failures.push(`${name} — ${detail}`); console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${detail}`); }
}
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const pace = () => new Promise((r) => setTimeout(r, 60));
const j = (x) => JSON.stringify(x)?.slice(0, 300);

async function req(method, p, { body, cookie } = {}) {
  await pace();
  const r = await fetch(`${API}${p}`, {
    method,
    headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let parsed; try { parsed = JSON.parse(text); } catch { parsed = text; }
  return { status: r.status, body: parsed, setCookie: r.headers.get('set-cookie') || '' };
}
async function login(email) {
  await pace();
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') || '').match(/access_token=([^;]+)/);
  if (!m) throw new Error(`login ${email} failed: ${r.status} ${await r.text()}`);
  return `access_token=${m[1]}`;
}
async function stepUp(cookie) {
  const r = await req('POST', '/auth/step-up', { cookie, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up failed: ${r.status} ${j(r.body)}`);
  return `${cookie}; step_up=${m[1]}`;
}
const messages = (r) => (Array.isArray(r.body?.message) ? r.body.message : [String(r.body?.message ?? '')]);
const namesField = (r, field) => r.status === 400 && messages(r).some((m) => m.startsWith(`${field} must be a boolean value`));
const fieldError = (r, field) => r.status === 400 && messages(r).some((m) => m.startsWith(`${field} `));
const ok2xx = (r) => r.status >= 200 && r.status < 300;

/**
 * The strings "false" and "0" are refused naming the field, and the stored
 * value is what it was. `send(v)` makes the request with the field set to v;
 * `read()` returns the stored value.
 */
async function refusesStrings(label, field, send, read) {
  const before = await read();
  for (const v of ['false', '0']) {
    const r = await send(v);
    check(namesField(r, field), `${label}: ${field} = "${v}" is refused with 400 naming the field`, `${r.status} ${j(r.body)}`);
    const after = await read();
    check(JSON.stringify(after) === JSON.stringify(before), `${label}: …and ${field} is unchanged (${j(before)})`, `now ${j(after)}`);
  }
}
/** JSON true and false are applied: each request succeeds and the row says so. */
async function appliesBooleans(label, field, send, read, order = [true, false]) {
  for (const v of order) {
    const r = await send(v);
    const now = await read();
    check(ok2xx(r) && now === v, `${label}: ${field} = ${v} (JSON) is applied`, `${r.status} ${j(r.body)}; stored ${j(now)}`);
  }
}

const created = { users: [], businesses: [], endpoints: [], tenants: [], providers: [], rollouts: [], devices: [] };
async function makeUser(email, extra = {}) {
  const u = await prisma.user.create({
    data: { email, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: email.split('-')[1], lastName: 'Test', status: 'ACTIVE', ...extra },
  });
  created.users.push(u.id);
  return u;
}

let originals = null;
try {
  originals = await prisma.platformSettings.findUnique({ where: { id: 'singleton' } });
  if (!originals) originals = await prisma.platformSettings.create({ data: { id: 'singleton' } });
  const tenant = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  const T = tenant.id;
  const admin = await makeUser(`sb-adam-${sfx}@test.invalid`, { isPlatformAdmin: true });
  const target = await makeUser(`sb-tina-${sfx}@test.invalid`);
  const member = await makeUser(`sb-mona-${sfx}@test.invalid`, { status: 'SUSPENDED' });
  const biz = await prisma.customer.create({
    data: { tenantId: T, name: `Strict ${sfx}`, isActive: false, quickConnectEnabled: false, supportIntakeEnabled: false, technicianApprovalRequired: false, chatRecording: null },
  });
  created.businesses.push(biz.id);
  const userRole = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } });
  await prisma.membership.create({ data: { userId: member.id, tenantId: T, customerId: biz.id, roleId: userRole.id, isActive: false } });
  // A RustDesk node, so a rollout can name it (it is skipped there: no device secret).
  const ep = await prisma.endpoint.create({
    data: {
      tenantId: T, customerId: biz.id, name: `sb-pc-${sfx}`, hostname: `sb-pc-${sfx}`, status: 'ACTIVE', platform: 'windows',
      rustdeskNode: { create: { tenantId: T, rustdeskId: String(100000000 + Math.floor(Math.random() * 800000000)) } },
    },
  });
  created.endpoints.push(ep.id);

  const sAdmin = await stepUp(await login(admin.email));

  // ─────────────────────────────────────────────────────────────────────
  section('Platform Admin rights (PATCH /users/:id/platform-admin)');
  {
    const send = (v) => req('PATCH', `/users/${target.id}/platform-admin`, { cookie: sAdmin, body: { enabled: v } });
    const read = async () => (await prisma.user.findUnique({ where: { id: target.id } })).isPlatformAdmin;
    await refusesStrings('platform admin', 'enabled', send, read);
    await appliesBooleans('platform admin', 'enabled', send, read);
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Single sign-on provider (PATCH /sso/providers/:id)');
  {
    const p = await prisma.oidcProvider.create({
      data: {
        name: `SB ${sfx}`, issuer: `https://idp-${sfx}.example.com/realms/sb`, clientId: `sb-${sfx}`, redirectUri: 'http://scratch.example.com:3100/api/v1/auth/sso/callback',
        enabled: false, allowProvisioning: false, acrPassword: 'pw', acrMfa: 'mfa', acrPasskey: 'passkey', trustIdpMfa: false, trustIdpPasskey: false, allowPlatformAdmin: false,
      },
    });
    created.providers.push(p.id);
    for (const field of ['enabled', 'allowProvisioning', 'trustIdpMfa', 'trustIdpPasskey', 'allowPlatformAdmin']) {
      const send = (v) => req('PATCH', `/sso/providers/${p.id}`, { cookie: sAdmin, body: { [field]: v } });
      const read = async () => (await prisma.oidcProvider.findUnique({ where: { id: p.id } }))[field];
      await refusesStrings('SSO provider', field, send, read);
      await appliesBooleans('SSO provider', field, send, read);
    }
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Customer (PATCH /businesses/:id) and membership (PATCH /businesses/:id/users/:userId/active)');
  for (const field of ['isActive', 'quickConnectEnabled']) {
    const send = (v) => req('PATCH', `/businesses/${biz.id}`, { cookie: sAdmin, body: { [field]: v } });
    const read = async () => (await prisma.customer.findUnique({ where: { id: biz.id } }))[field];
    await refusesStrings('customer', field, send, read);
    await appliesBooleans('customer', field, send, read);
  }
  await prisma.customer.update({ where: { id: biz.id }, data: { isActive: true } });
  {
    const send = (v) => req('PATCH', `/businesses/${biz.id}/users/${member.id}/active`, { cookie: sAdmin, body: { active: v } });
    const read = async () => {
      const m = await prisma.membership.findFirst({ where: { userId: member.id, customerId: biz.id } });
      const u = await prisma.user.findUnique({ where: { id: member.id } });
      return m.isActive && u.status === 'ACTIVE' ? true : !m.isActive && u.status === 'SUSPENDED' ? false : `${m.isActive}/${u.status}`;
    };
    await refusesStrings('membership', 'active', send, read);
    await appliesBooleans('membership', 'active', send, read);
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Support request intake (PATCH /support-requests/intake)');
  {
    const send = (v) => req('PATCH', `/support-requests/intake?businessId=${biz.id}`, { cookie: sAdmin, body: { enabled: v } });
    const read = async () => (await prisma.customer.findUnique({ where: { id: biz.id } })).supportIntakeEnabled;
    await refusesStrings('support intake', 'enabled', send, read);
    await appliesBooleans('support intake', 'enabled', send, read);
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Technician approval (PATCH /technicians/businesses/:id/approval-required)');
  {
    const send = (v) => req('PATCH', `/technicians/businesses/${biz.id}/approval-required`, { cookie: sAdmin, body: { required: v } });
    const read = async () => (await prisma.customer.findUnique({ where: { id: biz.id } })).technicianApprovalRequired;
    await refusesStrings('technician approval', 'required', send, read);
    await appliesBooleans('technician approval', 'required', send, read);
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Chat recording (PUT /chat-recording/platform, PUT /chat-recording)');
  {
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { chatRecordingDefault: false } });
    const send = (v) => req('PUT', '/chat-recording/platform', { cookie: sAdmin, body: { recording: v } });
    const read = async () => (await prisma.platformSettings.findUnique({ where: { id: 'singleton' } })).chatRecordingDefault;
    await refusesStrings('platform chat recording', 'recording', send, read);
    await appliesBooleans('platform chat recording', 'recording', send, read);
  }
  {
    const send = (v) => req('PUT', '/chat-recording', { cookie: sAdmin, body: { businessId: biz.id, recording: v } });
    const read = async () => (await prisma.customer.findUnique({ where: { id: biz.id } })).chatRecording;
    await refusesStrings('customer chat recording', 'recording', send, read);
    await appliesBooleans('customer chat recording', 'recording', send, read);
    const r = await send(null);
    check(ok2xx(r) && (await read()) === null, 'customer chat recording: null still clears the customer\'s choice', `${r.status} ${j(r.body)}`);
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Quick Connect (PATCH /admin/platform-settings)');
  await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { quickConnectEnabled: false, quickConnectWindows: false, quickConnectMacos: false, quickConnectLinux: false } });
  for (const field of ['quickConnectEnabled', 'quickConnectWindows', 'quickConnectMacos', 'quickConnectLinux']) {
    const send = (v) => req('PATCH', '/admin/platform-settings', { cookie: sAdmin, body: { [field]: v } });
    const read = async () => (await prisma.platformSettings.findUnique({ where: { id: 'singleton' } }))[field];
    await refusesStrings('platform settings', field, send, read);
    await appliesBooleans('platform settings', field, send, read);
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Tenant settings (PATCH /platform/:id/settings)');
  {
    const t2 = await prisma.tenant.create({
      data: {
        name: `SB tenant ${sfx}`, slug: `sb-${sfx}`,
        settings: { create: { requireMfa: false, allowPasswordReset: false, passwordRequireMixed: false, passwordRequireSpecial: false, showDownloadPage: false, allowCustomerPortal: false } },
      },
    });
    created.tenants.push(t2.id);
    for (const field of ['requireMfa', 'allowPasswordReset', 'passwordRequireMixed', 'passwordRequireSpecial', 'showDownloadPage', 'allowCustomerPortal']) {
      const send = (v) => req('PATCH', `/platform/${t2.id}/settings`, { cookie: sAdmin, body: { [field]: v } });
      const read = async () => (await prisma.tenantSettings.findUnique({ where: { tenantId: t2.id } }))[field];
      await refusesStrings('tenant settings', field, send, read);
      await appliesBooleans('tenant settings', field, send, read);
    }
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Managed admin workstation (PATCH /security-controls/technician-devices/:id/managed)');
  {
    const d = await prisma.technicianDevice.create({ data: { userId: admin.id, name: `sb-ws-${sfx}`, platform: 'windows', fingerprint: `sb-${sfx}-${randomBytes(8).toString('hex')}`, isManagedAdminWorkstation: true } });
    created.devices.push(d.id);
    const send = (v) => req('PATCH', `/security-controls/technician-devices/${d.id}/managed`, { cookie: sAdmin, body: { managed: v } });
    const read = async () => (await prisma.technicianDevice.findUnique({ where: { id: d.id } })).isManagedAdminWorkstation;
    await refusesStrings('managed workstation', 'managed', send, read);
    let r = await send(false);
    check(ok2xx(r) && (await read()) === false, 'managed workstation: managed = false (JSON) is applied directly', `${r.status} ${j(r.body)}`);
    r = await send(true);
    const pending = await prisma.trustChangeRequest.findFirst({ where: { kind: 'managed_workstation', target: d.id, status: 'PENDING' } });
    check(ok2xx(r) && r.body?.data?.pendingReview === true && !!pending && (await read()) === false,
      'managed workstation: managed = true (JSON) is accepted and goes to independent review, as before', `${r.status} ${j(r.body)}`);
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Public address (PUT /admin/public-address)');
  {
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { publicUrl: null } });
    const URL_ = 'http://127.0.0.1:9';
    const send = (v) => req('PUT', '/admin/public-address', { cookie: sAdmin, body: { url: URL_, saveUnverified: v } });
    const read = async () => (await prisma.platformSettings.findUnique({ where: { id: 'singleton' } })).publicUrl;
    await refusesStrings('public address', 'saveUnverified', send, read);
    let r = await send(false);
    check(r.status === 409 && r.body?.code === 'ADDRESS_UNVERIFIED' && (await read()) === null,
      'public address: saveUnverified = false (JSON) leaves an unverified address unsaved (409)', `${r.status} ${j(r.body)}`);
    r = await send(true);
    check(ok2xx(r) && (await read()) === URL_, 'public address: saveUnverified = true (JSON) saves it', `${r.status} ${j(r.body)}`);
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { publicUrl: originals.publicUrl ?? null } });
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Update trust (PUT /admin/update-trust/mode)');
  {
    const read = async () => {
      const s = await prisma.platformSettings.findUnique({ where: { id: 'singleton' } });
      const reqs = await prisma.trustChangeRequest.count({ where: { kind: 'update_trust', requestedById: admin.id } });
      return { mode: s.updateTrustMode, migration: s.legacyPortalMigration, requests: reqs };
    };
    const send = (v) => req('PUT', '/admin/update-trust/mode', { cookie: sAdmin, body: { mode: 'signed_only', legacyPortalMigration: v } });
    await refusesStrings('update trust', 'legacyPortalMigration', send, read);
    // The scratch API has no signed repository, so Signed only is refused for
    // that reason; what matters here is that the field itself validates.
    for (const v of [false, true]) {
      const r = await send(v);
      check(!fieldError(r, 'legacyPortalMigration') && (ok2xx(r) || r.body?.code === 'UPDATE_REPO_NOT_CONFIGURED'),
        `update trust: legacyPortalMigration = ${v} (JSON) passes validation and reaches the route`, `${r.status} ${j(r.body)}`);
    }
  }

  // ─────────────────────────────────────────────────────────────────────
  section('Update rollouts (POST /admin/rollouts)');
  {
    const read = async () => prisma.updateRollout.count({ where: { name: { startsWith: `sb-${sfx}` } } });
    for (const field of ['allowSignatureOnly', 'deferOnUnknownSession']) {
      const send = (v) => req('POST', '/admin/rollouts', { cookie: sAdmin, body: { name: `sb-${sfx}-${field}`, component: 'AGENT', targetVersion: SERVER_VERSION, endpointIds: [ep.id], [field]: v } });
      await refusesStrings('rollout', field, send, read);
      for (const v of [false, true]) {
        const r = await send(v);
        if (r.body?.data?.id) created.rollouts.push(r.body.data.id);
        const row = r.body?.data?.id ? await prisma.updateRollout.findUnique({ where: { id: r.body.data.id } }) : null;
        const stored = field === 'deferOnUnknownSession' ? row?.deferOnUnknownSession === v : !!row;
        check(r.status === 201 && stored, `rollout: ${field} = ${v} (JSON) creates the rollout${field === 'deferOnUnknownSession' ? ' with it stored' : ''}`, `${r.status} ${j(r.body)}`);
        if (r.body?.data?.id) await req('POST', `/admin/rollouts/${r.body.data.id}/cancel`, { cookie: sAdmin });
      }
    }
  }
} catch (e) {
  fail++; failures.push(`threw: ${e.stack ?? e}`); console.error(e);
} finally {
  if (originals) {
    const { quickConnectEnabled, quickConnectWindows, quickConnectMacos, quickConnectLinux, chatRecordingDefault, publicUrl, updateTrustMode, legacyPortalMigration } = originals;
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { quickConnectEnabled, quickConnectWindows, quickConnectMacos, quickConnectLinux, chatRecordingDefault, publicUrl, updateTrustMode, legacyPortalMigration } }).catch((e) => console.error('settings restore:', e.message));
  }
  await prisma.trustChangeRequest.deleteMany({ where: { requestedById: { in: created.users } } }).catch(() => {});
  await prisma.updateJobEvent.deleteMany({ where: { job: { rolloutId: { in: created.rollouts } } } }).catch(() => {});
  await prisma.updateJob.deleteMany({ where: { rolloutId: { in: created.rollouts } } }).catch(() => {});
  await prisma.updateRollout.deleteMany({ where: { id: { in: created.rollouts } } }).catch((e) => console.error('rollout cleanup:', e.message));
  await prisma.technicianDevice.deleteMany({ where: { id: { in: created.devices } } }).catch(() => {});
  await prisma.oidcProvider.deleteMany({ where: { id: { in: created.providers } } }).catch((e) => console.error('provider cleanup:', e.message));
  await prisma.activityLog.updateMany({ where: { customerId: { in: created.businesses } }, data: { customerId: null } }).catch(() => {});
  await prisma.activityLog.updateMany({ where: { tenantId: { in: created.tenants } }, data: { tenantId: null } }).catch(() => {});
  // Sealed audit rows allow only these references to be nulled (0.28).
  await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => {});
  await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch(() => {});
  await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }).catch((e) => console.error('endpoint cleanup:', e.message));
  await prisma.membership.deleteMany({ where: { userId: { in: created.users } } }).catch(() => {});
  await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } }).catch((e) => console.error('biz cleanup:', e.message));
  await prisma.tenant.deleteMany({ where: { id: { in: created.tenants } } }).catch((e) => console.error('tenant cleanup:', e.message));
  await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('user cleanup:', e.message));
  await prisma.$disconnect();
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
