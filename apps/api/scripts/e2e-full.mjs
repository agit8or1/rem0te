#!/usr/bin/env node
// End-to-end proof of the primary Rem0te product story:
//
//   1. Platform admin logs in.
//   2. Creates a Company (ACME).
//   3. Invites an employee (john@acme) and activates them.
//   4. Creates a managed-enrollment token bound to ACME + John.
//   5. Simulates the Windows installer:
//        POST /enrollment/claim { token, rustdeskId, password, hostname, platform }
//      The endpoint the installer sends CANNOT influence which company or
//      which user gets access — those are stamped from the token.
//   6. Verifies the created Endpoint belongs to ACME, has ComputerAccess
//      for John, and has an encrypted permanentPassword.
//   7. Logs in as John.
//   8. GET /endpoints/mine returns the new computer.
//   9. POST /endpoints/:id/connect needs a step-up, returns { rustdeskId, grantToken }
//      and never the password; the launcher grant redeems to the decrypted password.
//  10. Cleans up.
//
// If any step fails, exits non-zero.

import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import { allowPasswordFallback } from './lib/password-fallback.mjs';
import argon2 from 'argon2';
import { randomBytes } from 'crypto';
import { testApiBase } from './lib/test-api-base.mjs';

const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
// 0.162 (§153): the permanent password is a fallback a remote access policy
// must allow, and no policy is off. Step 9 below expects Connect to need a
// step-up and the grant to redeem to the decrypted password, so it needs the
// fallback allowed; with no policy Connect goes ahead without the password and
// asks for nothing. run-e2e.sh allows it server-wide before any suite; this
// suite sets it itself, so it passes the same way when run on its own
// (0.236.2, ops.e2e-standalone-fallback-precondition).
await allowPasswordFallback(prisma);
const API = testApiBase();
// Every suite writes fixtures into DATABASE_URL and then talks to API: if the
// two point at different stacks it silently mixes a scratch database with a
// live API. Refuse the production address unless told otherwise.
if (/:3001\b|:443\b|^https:/.test(API) && process.env.I_KNOW_THIS_IS_NOT_PRODUCTION !== '1') {
  console.error(`Refusing to run against ${API}: this suite writes fixtures. Set API_BASE to a scratch stack.`);
  process.exit(2);
}
const suffix = randomBytes(3).toString('hex');

function jbody(v) { try { return typeof v === 'string' ? v.slice(0, 180) : JSON.stringify(v).slice(0, 180); } catch { return String(v).slice(0, 180); } }
async function req(method, path, body, cookie) {
  const r = await fetch(`${API}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...(cookie ? { cookie } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  const setCookie = r.headers.get('set-cookie') || '';
  const text = await r.text();
  let parsed; try { parsed = JSON.parse(text); } catch { parsed = text; }
  return { status: r.status, body: parsed, setCookie };
}
function assert(cond, msg) { if (!cond) throw new Error('FAIL: ' + msg); }
function log(step, r, ok) {
  const mark = ok ? '✓' : '·';
  console.log(`  ${mark} ${step}: HTTP ${r.status} ${jbody(r.body)}`);
}

// ── Setup: seed a platform admin and a would-be-employee ────────────────────
const adminPw = 'admin-password-1234';
const johnPw  = 'john-password-1234';
const admin = await prisma.user.create({
  data: {
    email: `e2e-admin-${suffix}@test.invalid`,
    passwordHash: await argon2.hash(adminPw, { type: argon2.argon2id }),
    firstName: 'E2E', lastName: 'Admin',
    isPlatformAdmin: true, status: 'ACTIVE',
  },
});
// Note: we deliberately do NOT pre-seed a Membership. Login uses the
// platform-admin fallback to pick the default tenant.

const created = [];

try {
  // 1. Admin login
  const login = await req('POST', '/auth/login', { email: admin.email, password: adminPw });
  log('admin login', login, login.status === 200);
  assert(login.status === 200, 'login failed');
  const adminCookie = login.setCookie.split(';')[0];
  const tenantId = login.body?.data?.tenants?.[0]?.id || null;
  const meRes = await req('GET', '/auth/me', null, adminCookie);
  const adminTenantId = meRes.body?.data?.tenantId;
  assert(adminTenantId, 'admin got no tenantId in JWT');

  // 2. Create Company
  const cust = await req('POST', '/customers',
    { name: `ACME ${suffix}`, email: `admin@acme-${suffix}.test`, phone: '+15555550100', city: 'Boston', country: 'US' },
    adminCookie);
  log('create company', cust, cust.status === 201);
  assert(cust.status === 201, 'create customer failed');
  const customerId = cust.body?.data?.id;
  created.push({ type: 'customer', id: customerId });

  // 3. Add a Business User to the business. The membership lands with the
  //    default capabilities (view + connect). We then flip the user to ACTIVE
  //    with a known password directly in the DB — the real UX is the
  //    invite-accept flow, which is not what this test is proving.
  const invite = await req('POST', `/businesses/${customerId}/users`,
    { email: `john-${suffix}@acme.test`, firstName: 'John', lastName: `Smith-${suffix}`, level: 'BUSINESS_USER' },
    adminCookie);
  log('add business user', invite, invite.status === 201);
  assert(invite.status === 201, 'adding the business user failed');
  const johnUserId = invite.body?.data?.membership?.user?.id;
  assert(johnUserId, 'no userId returned');
  created.push({ type: 'user', id: johnUserId });

  await prisma.user.update({
    where: { id: johnUserId },
    data: {
      status: 'ACTIVE',
      passwordHash: await argon2.hash(johnPw, { type: argon2.argon2id }),
    },
  });

  // The membership is already bound to this business by the route above —
  // assert it rather than setting it, since that binding is the thing under test.
  const johnMembership = await prisma.membership.findFirst({ where: { userId: johnUserId } });
  assert(johnMembership?.customerId === customerId, 'new user was not bound to the business');
  assert(
    johnMembership.capabilities.includes('computers:view') &&
    johnMembership.capabilities.includes('computers:connect'),
    `default capabilities wrong: ${JSON.stringify(johnMembership.capabilities)}`,
  );

  // 4. Create a managed-enrollment token bound to Business + John. Minting
  // needs a fresh re-authentication (0.33): refused without, then made with one.
  const tokenBody = { businessId: customerId, accessMode: 'ASSIGNED_USERS', assignedUserIds: [johnUserId], description: `e2e ${suffix}` };
  const staleMint = await req('POST', '/enrollment/tokens', tokenBody, adminCookie);
  assert(staleMint.status === 403 && staleMint.body?.code === 'STEP_UP_REQUIRED', `token without step-up should be 403 STEP_UP_REQUIRED, got ${staleMint.status}`);
  const adminUp = await req('POST', '/auth/step-up', { password: adminPw }, adminCookie);
  const adminStep = (adminUp.setCookie.match(/step_up=[^;]+/) ?? [])[0];
  assert(adminUp.status === 200 && adminStep, 'admin step-up failed');
  const tokenRes = await req('POST', '/enrollment/tokens', tokenBody, `${adminCookie}; ${adminStep}`);
  log('create enrollment token', tokenRes, tokenRes.status === 201);
  assert(tokenRes.status === 201, 'token creation failed');
  const rawToken = tokenRes.body?.data?.token;
  assert(rawToken, 'no token returned');

  // 5. Simulate the installer redeeming the token
  const rustdeskId = String(900000000 + Math.floor(Math.random() * 99999999));
  const claim = await req('POST', '/enrollment/claim',
    { token: rawToken, rustdeskId, password: 'endpoint-generated-pw-abc123', hostname: `DESKTOP-${suffix.toUpperCase()}`, platform: 'Windows' });
  log('installer claim', claim, claim.status === 200);
  assert(claim.status === 200, 'claim failed');
  const endpointId = claim.body?.data?.endpoint?.id;
  assert(endpointId, 'no endpoint returned');
  created.push({ type: 'endpoint', id: endpointId });

  // 6. Verify the created Endpoint has the correct customer + access rows
  const dbEndpoint = await prisma.endpoint.findUnique({
    where: { id: endpointId },
    include: {
      rustdeskNode: { select: { rustdeskId: true, permanentPassword: true } },
      computerAccess: true,
    },
  });
  assert(dbEndpoint?.customerId === customerId, `endpoint.customerId != expected (got ${dbEndpoint?.customerId})`);
  assert(dbEndpoint?.rustdeskNode?.permanentPassword, 'permanentPassword not stored');
  assert(dbEndpoint?.computerAccess.some((c) => c.userId === johnUserId), 'John was not granted ComputerAccess');
  console.log('  ✓ endpoint bound to ACME + John, password encrypted at rest');

  // 7. Log in as John
  const johnLogin = await req('POST', '/auth/login', { email: `john-${suffix}@acme.test`, password: johnPw });
  log('john login', johnLogin, johnLogin.status === 200);
  assert(johnLogin.status === 200, 'john login failed');
  const johnCookie = johnLogin.setCookie.split(';')[0];

  // 8. John sees "his" computer
  const mine = await req('GET', '/endpoints/mine', null, johnCookie);
  log('john /endpoints/mine', mine, Array.isArray(mine.body?.data) && mine.body.data.some((e) => e.id === endpointId));
  assert(Array.isArray(mine.body?.data) && mine.body.data.some((e) => e.id === endpointId), 'John does not see the assigned computer');

  // 9. Connect — a launch that carries the password needs a fresh step-up,
  // and returns a single-use launcher grant, never the password itself.
  const bare = await req('POST', `/endpoints/${endpointId}/connect`, {}, johnCookie);
  assert(bare.status === 403 && bare.body?.code === 'STEP_UP_REQUIRED', `connect without step-up should be 403 STEP_UP_REQUIRED, got ${bare.status}`);
  const up = await req('POST', '/auth/step-up', { password: johnPw }, johnCookie);
  const stepCookie = (up.setCookie.match(/step_up=[^;]+/) ?? [])[0];
  assert(up.status === 200 && stepCookie, 'step-up failed');
  const connect = await req('POST', `/endpoints/${endpointId}/connect`, {}, `${johnCookie}; ${stepCookie}`);
  log('john connect', connect, connect.status === 200);
  assert(connect.status === 200, 'connect failed');
  assert(connect.body?.data?.rustdeskId === rustdeskId, 'connect returned wrong rustdeskId');
  assert(!('password' in (connect.body?.data ?? {})), 'connect returned a password field');
  const redeemed = await req('POST', '/endpoints/grants/redeem', { token: connect.body?.data?.grantToken });
  assert(redeemed.status === 200 && redeemed.body?.data?.password === 'endpoint-generated-pw-abc123', 'grant did not redeem to the decrypted password');
  console.log('  ✓ Connect returned the rustdeskId and a grant (no password); the grant redeemed to the decrypted password');

  console.log('\n✓ FULL END-TO-END PROOF PASSED');
} catch (err) {
  console.error('\n✗', err.message);
  process.exitCode = 1;
} finally {
  // Cleanup. Order matters, and every FK that can pin a User has to be cleared
  // first — a failed delete here used to leave a throwaway PLATFORM ADMIN
  // behind on every run, which is not a residue anyone should tolerate.
  const userIds = [admin.id, ...created.filter((c) => c.type === 'user').map((c) => c.id)];

  for (const c of created.reverse()) {
    try {
      if (c.type === 'endpoint') {
        await prisma.rustdeskNode.deleteMany({ where: { endpointId: c.id } });
        await prisma.computerAccess.deleteMany({ where: { endpointId: c.id } });
        await prisma.endpoint.delete({ where: { id: c.id } });
      } else if (c.type === 'customer') {
        await prisma.deviceClaimToken.deleteMany({ where: { customerId: c.id } });
        await prisma.apiKey.deleteMany({ where: { customerId: c.id } });
        await prisma.activityLog.updateMany({ where: { customerId: c.id }, data: { customerId: null } });
        await prisma.customer.delete({ where: { id: c.id } });
      }
    } catch { /* best-effort */ }
  }

  try {
    await prisma.computerAccess.deleteMany({ where: { userId: { in: userIds } } });
    await prisma.connectionGrant.deleteMany({ where: { userId: { in: userIds } } });
    await prisma.launcherToken.deleteMany({ where: { userId: { in: userIds } } });
    await prisma.supportSession.deleteMany({ where: { technicianId: { in: userIds } } });
    await prisma.invitation.deleteMany({ where: { invitedById: { in: userIds } } });
    await prisma.membership.deleteMany({ where: { userId: { in: userIds } } });
    // Keep the audit history, drop the actor link — the record of what happened
    // outlives the throwaway account that did it.
    await prisma.activityLog.updateMany({ where: { actorId: { in: userIds } }, data: { actorId: null } });
    await prisma.user.deleteMany({ where: { id: { in: userIds } } });
  } catch (e) {
    console.error('Cleanup left residue — inspect manually:', e.message);
  }

  const stragglers = await prisma.user.count({ where: { id: { in: userIds } } }).catch(() => 0);
  if (stragglers > 0) console.error(`WARNING: ${stragglers} test user(s) not cleaned up`);

  await prisma.$disconnect();
}
