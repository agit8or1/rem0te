#!/usr/bin/env node
// End-to-end proof of the /api/v1/pub/v1 API-key-authenticated public surface.
// Mints a key via the admin console, uses it via Bearer auth, cleans up.

import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { randomBytes } from 'crypto';
import { testApiBase } from './lib/test-api-base.mjs';
import { findSentinels, seedVaultSentinels } from './lib/vault-sentinels.mjs';

const prisma = new PrismaClient();
// 0.64: every confirmation defaults to off. This suite proves step-ups, so it
// asks for them all before its API reads the policy.
await confirmEverythingAsks(prisma);
const API = testApiBase();
// Every suite writes fixtures into DATABASE_URL and then talks to API: if the
// two point at different stacks it silently mixes a scratch database with a
// live API. Refuse the production address unless told otherwise.
if (/:3001\b|:443\b|^https:/.test(API) && process.env.I_KNOW_THIS_IS_NOT_PRODUCTION !== '1') {
  console.error(`Refusing to run against ${API}: this suite writes fixtures. Set API_BASE to a scratch stack.`);
  process.exit(2);
}
const suffix = randomBytes(3).toString('hex');
const adminPw = 'apikey-e2e-pw-1234';

async function req(method, path, body, headers = {}) {
  const r = await fetch(`${API}${path}`, {
    method,
    headers: { 'content-type': 'application/json', ...headers },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await r.text();
  let parsed; try { parsed = JSON.parse(text); } catch { parsed = text; }
  return { status: r.status, body: parsed, setCookie: r.headers.get('set-cookie') || '' };
}
function log(step, r, ok) { console.log(`  ${ok ? '✓' : '·'} ${step}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 140)}`); }
function assert(cond, msg) { if (!cond) throw new Error('FAIL: ' + msg); }

const admin = await prisma.user.create({
  data: {
    email: `e2e-apikey-${suffix}@test.invalid`,
    passwordHash: await argon2.hash(adminPw, { type: argon2.argon2id }),
    firstName: 'E2E', lastName: 'ApiKey',
    isPlatformAdmin: true, status: 'ACTIVE',
  },
});
const created = [];

try {
  // 1. admin login (uses platform-admin default-tenant fallback)
  const login = await req('POST', '/auth/login', { email: admin.email, password: adminPw });
  const cookie = login.setCookie.split(';')[0];
  assert(login.status === 200, 'login failed');

  // 2. An API key belongs to exactly one business, so create one first.
  //    A key with no business would have platform-wide reach, which is
  //    precisely the hole the business boundary exists to close.
  const bizRes = await req('POST', '/businesses', { name: `ApiKey Biz ${suffix}` }, { cookie });
  log('create business', bizRes, bizRes.status === 201);
  assert(bizRes.status === 201, 'create business failed');
  const businessId = bizRes.body?.data?.id;
  created.push({ type: 'customer', id: businessId });

  // 3. mint an API key bound to that business. Creating any key needs a
  //    fresh re-authentication (0.34; 0.33 for enrollment:write): refused
  //    without, made with one.
  const keyBody = {
    name: `e2e ${suffix}`,
    businessId,
    scopes: ['companies:read', 'companies:write', 'computers:read', 'enrollment:write'],
  };
  const staleKey = await req('POST', '/apikeys', keyBody, { cookie });
  log('key without step-up refused', staleKey, staleKey.status === 403 && staleKey.body?.code === 'STEP_UP_REQUIRED');
  assert(staleKey.status === 403 && staleKey.body?.code === 'STEP_UP_REQUIRED', 'a key without a step-up must be refused');
  const up = await req('POST', '/auth/step-up', { password: adminPw }, { cookie });
  const stepCookie = (up.setCookie.match(/step_up=[^;]+/) ?? [])[0];
  assert(up.status === 200 && stepCookie, 'step-up failed');
  const mint = await req('POST', '/apikeys', keyBody, { cookie: `${cookie}; ${stepCookie}` });
  log('mint api key', mint, mint.status === 201);
  assert(mint.status === 201, 'mint failed');
  const rawKey = mint.body?.data?.key;
  const keyId = mint.body?.data?.id;
  assert(rawKey?.startsWith('rk_'), 'key format wrong');
  created.push({ type: 'apikey', id: keyId });

  // 4. whoami reports the key's business, not a tenant
  const authH = { authorization: `Bearer ${rawKey}` };
  const whoami = await req('GET', '/pub/v1/whoami', null, authH);
  log('whoami', whoami, whoami.status === 200);
  assert(whoami.status === 200, 'whoami failed');
  assert(whoami.body?.businessId === businessId, 'whoami is not bound to the key\'s business');

  // 5. the key sees ONLY its own business
  const listCo = await req('GET', '/pub/v1/businesses', null, authH);
  log('list businesses', listCo, listCo.status === 200);
  assert(listCo.status === 200, 'list businesses failed');
  const listed = listCo.body?.data ?? [];
  assert(listed.length === 1 && listed[0].id === businessId,
    `key should see exactly its own business, saw ${listed.length}`);

  // 6. creating a business is a platform-operator action — an API key is
  //    never a Platform Admin, so this must be refused.
  const createCo = await req('POST', '/pub/v1/businesses', { name: `ApiKey Co ${suffix}` }, authH);
  log('create business denied', createCo, createCo.status === 403);
  assert(createCo.status === 403, 'an API key must not be able to create a business');

  // 7. mint an enrollment token — lands in the key's own business
  const mintEnroll = await req('POST', '/pub/v1/enrollment/tokens',
    { accessMode: 'COMPANY_WIDE', platform: 'windows' }, authH);
  log('mint enrollment', mintEnroll, mintEnroll.status === 201);
  assert(mintEnroll.status === 201, 'mint enrollment failed');
  assert(mintEnroll.body?.data?.install?.command?.startsWith('irm '), 'install command missing');

  // 7b. 0.288 (§295, vault separation): every credential column of a computer
  //     in the key's business holds a sentinel. No answer this key can get
  //     carries any of them: not the RustDesk password (plain or sealed), not a
  //     device secret's digest, not the tray key or its digest, not a local
  //     administrator escrow. Until 0.288 the computer answers carried
  //     trayKeyId and trayKeyHash.
  const biz = await prisma.customer.findUnique({ where: { id: businessId } });
  const ep = await prisma.endpoint.create({ data: { tenantId: biz.tenantId, customerId: businessId, name: `VAULT-${suffix}`, hostname: `vault-${suffix}`, status: 'ACTIVE', isManaged: true, accessMode: 'COMPANY_WIDE', platform: 'Windows' } });
  created.push({ type: 'endpoint', id: ep.id });
  const vault = await seedVaultSentinels(prisma, { tenantId: biz.tenantId, customerId: businessId, endpointId: ep.id });
  const answers = [];
  for (const p of ['/pub/v1/computers', `/pub/v1/computers/${ep.id}`, '/pub/v1/enrollment/tokens', '/pub/v1/businesses', `/pub/v1/businesses/${businessId}`, '/pub/v1/whoami']) {
    const r = await req('GET', p, null, authH);
    assert(r.status === 200, `GET ${p}: HTTP ${r.status}`);
    answers.push([p, r.body]);
  }
  const detail = answers[1][1]?.data ?? {};
  const leaked = answers.map(([p, b]) => [p, findSentinels(b, vault.values)]).filter(([, h]) => h.length);
  log('no credential in any answer to the key', { status: leaked.length ? 500 : 200, body: leaked }, leaked.length === 0);
  assert(leaked.length === 0, `a credential sentinel reached the API key: ${JSON.stringify(leaked)}`);
  assert(!('trayKeyHash' in detail) && !('trayKeyId' in detail) && detail.rustdeskNode?.hasPassword === true && !('permanentPassword' in (detail.rustdeskNode ?? {})),
    `the computer answer still names a credential field: ${Object.keys(detail).filter((k) => /tray|secret|password/i.test(k)).join(',')}`);
  console.log('  ✓ computers, computer, tokens, businesses: no RustDesk password, device-secret digest, tray key or escrow');
  await vault.cleanup();

  // 7c. 0.288 (sec.integration-key-scopes): the API keys page's warning. A
  //     key holding enrollment:write, in a business mapped to ClientSt0r, is
  //     marked; before the mapping it is not, and a key without the scope never is.
  const plainKey = await req('POST', '/apikeys', { name: `e2e plain ${suffix}`, businessId, scopes: ['computers:read'] }, { cookie: `${cookie}; ${stepCookie}` });
  assert(plainKey.status === 201, 'second key failed');
  created.push({ type: 'apikey', id: plainKey.body.data.id });
  const warnOf = async () => {
    const l = await req('GET', `/apikeys?businessId=${businessId}`, null, { cookie });
    assert(l.status === 200, `list keys: HTTP ${l.status}`);
    const byId = Object.fromEntries((l.body?.data ?? []).map((k) => [k.id, k.integrationScopeWarning]));
    return { risky: byId[keyId], plain: byId[plainKey.body.data.id] };
  };
  let w = await warnOf();
  assert(w.risky === null && w.plain === null, `no mapping, no warning: ${JSON.stringify(w)}`);
  const org = await prisma.integrationOrgMapping.create({ data: { peerId: `vault-peer-${suffix}`, externalOrgId: `org-${suffix}`, customerId: businessId, tenantId: biz.tenantId, createdById: admin.id } });
  w = await warnOf();
  assert(JSON.stringify(w.risky) === JSON.stringify({ scopes: ['enrollment:write'], channels: ['ticket-rmm-v1'] }) && w.plain === null,
    `mapped to ClientSt0r: the enrollment:write key is marked, the other is not: ${JSON.stringify(w)}`);
  await prisma.integrationOrgMapping.update({ where: { id: org.id }, data: { revokedAt: new Date() } });
  w = await warnOf();
  assert(w.risky === null, `a revoked mapping warns no more: ${JSON.stringify(w)}`);
  await prisma.integrationOrgMapping.delete({ where: { id: org.id } });
  console.log('  ✓ the API keys list marks an enrollment:write key in a business mapped to ClientSt0r, and only that');

  // 7d. 0.297.2 (§306, the owner's decision of 2026-12-24 on R15): the warning stays on for ANY Agit8or Connect
  //     peer, not only ClientSt0r. A connection to another application (its app type is not ClientSt0r's) with a
  //     customer link and an active grant for the key's business marks the key on the `connect` channel; removing
  //     the grant and the link removes the mark. Nothing reads the peer's application type to decide it.
  for (const appType of ['mspzero', 'acme-psa']) {
    const cid = `e2e-anypeer-${appType}-${suffix}`;
    await prisma.connectConnection.create({ data: { id: cid, tenantId: biz.tenantId, name: `Any peer ${appType} ${suffix}`, role: 'initiator', flow: 'code', state: 'active', remoteAppType: appType, remoteDisplayName: `Other application ${appType}`, remoteInstallationId: `inst-${appType}-${suffix}` } });
    try {
      await prisma.connectCustomerLink.create({ data: { id: `${cid}-l`, tenantId: biz.tenantId, connectionId: cid, customerId: businessId, peerInstallation: `inst-${appType}-${suffix}`, remoteId: `org-${appType}`, linkKey: randomBytes(32).toString('hex'), lastLabel: 'Linked business', createdById: admin.id } });
      await prisma.connectTenantGrant.create({ data: { id: `${cid}-g`, tenantId: biz.tenantId, connectionId: cid, customerId: businessId, localRef: businessId, remoteTenant: `org-${appType}`, createdById: admin.id } });
      w = await warnOf();
      assert(JSON.stringify(w.risky) === JSON.stringify({ scopes: ['enrollment:write'], channels: ['connect'] }) && w.plain === null,
        `a Connect peer that is not ClientSt0r (${appType}): the enrollment:write key is still marked on the connect channel: ${JSON.stringify(w)}`);
      await prisma.connectTenantGrant.delete({ where: { id: `${cid}-g` } });
      w = await warnOf();
      assert(JSON.stringify(w.risky?.channels) === JSON.stringify(['connect']), `the customer link alone still marks it (${appType}): ${JSON.stringify(w)}`);
      await prisma.connectCustomerLink.delete({ where: { id: `${cid}-l` } });
      w = await warnOf();
      assert(w.risky === null, `no grant and no link: no mark (${appType}): ${JSON.stringify(w)}`);
    } finally {
      await prisma.connectConnection.delete({ where: { id: cid } }).catch(() => {});
    }
  }
  console.log('  ✓ the mark stays on for any Agit8or Connect peer (mspzero, acme-psa), not only ClientSt0r (§306)');

  {
    // 7e. 0.233.6 (§308, sec.computer-answer-credential-fields): a computer
    //     answer carries no credential column. A computer in the key's business
    //     holds a tray key id and digest and a support session with a telemetry
    //     token digest, each a sentinel value. Neither the public API's list and
    //     detail nor the console's computer answers (list, detail, mine,
    //     connected, update, archive, restore, unassigned) carry the field names
    //     or the values. Until 0.233.6 they carried trayKeyId and trayKeyHash,
    //     and the detail answer's support sessions their telemetryTokenHash.
    const biz = await prisma.customer.findUnique({ where: { id: businessId } });
    const sentinel = (tag) => `${tag}${randomBytes(16).toString('hex')}`;
    const vals = { linuxWorkerSha256: randomBytes(32).toString('hex'), trayKeyId: sentinel('tkid'), trayKeyHash: sentinel('tkh'), telemetryTokenHash: sentinel('tth'), looseTrayKeyId: sentinel('tkid'), looseTrayKeyHash: sentinel('tkh') };
    const ep = await prisma.endpoint.create({ data: {
      tenantId: biz.tenantId, customerId: businessId, name: `CRED-${suffix}`, hostname: `cred-${suffix}`, status: 'ACTIVE', isManaged: true,
      isOnline: true, lastSeenAt: new Date(), accessMode: 'COMPANY_WIDE', platform: 'Windows',
      trayKeyId: vals.trayKeyId, trayKeyHash: vals.trayKeyHash, linuxWorkerSha256: vals.linuxWorkerSha256, trayPairedAt: new Date(),
    } });
    created.push({ type: 'endpoint', id: ep.id });
    await prisma.supportSession.create({ data: { tenantId: biz.tenantId, customerId: businessId, technicianId: admin.id, endpointId: ep.id, telemetryTokenHash: vals.telemetryTokenHash } });
    // An unassigned computer that kept its tray key (Devices → Unassigned).
    const loose = await prisma.endpoint.create({ data: {
      name: `CRED-LOOSE-${suffix}`, hostname: `cred-loose-${suffix}`, status: 'PENDING_ENROLLMENT', platform: 'Windows',
      trayKeyId: vals.looseTrayKeyId, trayKeyHash: vals.looseTrayKeyHash,
    } });
    created.push({ type: 'endpoint', id: loose.id });
    const CRED_FIELDS = ['trayKeyId', 'trayKeyHash', 'telemetryTokenHash', 'linuxWorkerSha256'];
    const credentialIn = (body) => {
      const text = JSON.stringify(body);
      const hits = Object.entries(vals).filter(([, v]) => text.includes(v)).map(([k]) => `value:${k}`);
      const walk = (x) => {
        if (Array.isArray(x)) { x.forEach(walk); return; }
        if (x && typeof x === 'object') for (const [k, v] of Object.entries(x)) { if (CRED_FIELDS.includes(k)) hits.push(`field:${k}`); walk(v); }
      };
      walk(body);
      return [...new Set(hits)];
    };
    const answersOf = [];
    const consoleH = { cookie: `${cookie}; ${stepCookie}` };
    for (const [label, method, p, body, h] of [
      ['pub list', 'GET', '/pub/v1/computers', null, authH],
      ['pub detail', 'GET', `/pub/v1/computers/${ep.id}`, null, authH],
      ['console list', 'GET', `/endpoints?businessId=${businessId}`, null, consoleH],
      ['console detail', 'GET', `/endpoints/${ep.id}`, null, consoleH],
      ['console mine', 'GET', '/endpoints/mine', null, consoleH],
      ['console connected', 'GET', '/endpoints/connected', null, consoleH],
      ['console update', 'PATCH', `/endpoints/${ep.id}`, { description: `cred ${suffix}` }, consoleH],
      ['console archive', 'PATCH', `/endpoints/${ep.id}/archive`, null, consoleH],
      ['console restore', 'PATCH', `/endpoints/${ep.id}/restore`, null, consoleH],
      ['console unassigned', 'GET', '/admin/unassigned-devices', null, consoleH],
    ]) {
      const r = await req(method, p, body, h);
      assert(r.status === 200, `${label} ${method} ${p}: HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 200)}`);
      answersOf.push([label, r.body]);
    }
    // Each fixture is really in the answers it should be in, so an empty answer cannot pass.
    const ids = (b) => JSON.stringify(b);
    assert(ids(answersOf[0][1]).includes(ep.id) && answersOf[1][1]?.data?.id === ep.id && ids(answersOf[2][1]).includes(ep.id)
      && (answersOf[3][1]?.data?.supportSessions ?? []).length === 1 && ids(answersOf[5][1]).includes(ep.id) && ids(answersOf[9][1]).includes(loose.id),
      'the credential fixtures are not in the answers they should be in');
    const leaks = answersOf.map(([label, b]) => [label, credentialIn(b)]).filter(([, hits]) => hits.length);
    log('no credential column in any computer answer', { status: leaks.length ? 500 : 200, body: leaks }, leaks.length === 0);
    assert(leaks.length === 0, `a computer answer carries a credential column: ${JSON.stringify(leaks)}`);
    console.log(`  ✓ ${answersOf.length} computer answers (public list and detail, console list, detail, mine, connected, update, archive, restore, unassigned): no tray key id or digest, no telemetry token digest`);
  }

  // 8. scope enforcement — reading users should be denied without users:read
  const usersDenied = await req('GET', '/pub/v1/users', null, authH);
  log('users denied (no scope)', usersDenied, usersDenied.status === 401);
  assert(usersDenied.status === 401, 'scope enforcement not working');

  // 9. revoke the key, verify it's rejected
  const revoke = await req('DELETE', `/apikeys/${keyId}`, null, { cookie });
  log('revoke key', revoke, revoke.status === 200);
  const afterRevoke = await req('GET', '/pub/v1/whoami', null, authH);
  log('whoami after revoke', afterRevoke, afterRevoke.status === 401);
  assert(afterRevoke.status === 401, 'revoked key still works');

  console.log('\n✓ PUBLIC API END-TO-END PROOF PASSED');
} catch (err) {
  console.error('\n✗', err.message);
  process.exitCode = 1;
} finally {
  for (const c of created.reverse()) {
    try {
      if (c.type === 'endpoint') { await prisma.supportSession.deleteMany({ where: { endpointId: c.id } }); await prisma.deviceClaimToken.deleteMany({ where: { endpointId: c.id } }); await prisma.rustdeskNode.deleteMany({ where: { endpointId: c.id } }); await prisma.endpoint.delete({ where: { id: c.id } }); }
      if (c.type === 'customer') { await prisma.deviceClaimToken.deleteMany({ where: { customerId: c.id } }); await prisma.customer.delete({ where: { id: c.id } }); }
      if (c.type === 'apikey') await prisma.apiKey.delete({ where: { id: c.id } });
    } catch { /* best-effort cleanup */ }
  }
  await prisma.user.delete({ where: { id: admin.id } }).catch(()=>{});
  await prisma.$disconnect();
}
