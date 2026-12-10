#!/usr/bin/env node
/**
 * Unit proof of 0.161 (in.apikey-machine-identity, in.apikey-route-inventory,
 * in.apikey-invite-email, §152): an API key is a machine principal. Against
 * the compiled code with in-memory stand-ins; no database, no network.
 *
 *   - machine-principal.ts: every scope has a capability entry, none gives
 *     an owner, user-management, audit, connect or platform capability, an
 *     unknown scope gives nothing;
 *   - ApiKeyAuthGuard: an undeclared route is refused before the key is
 *     looked up; the identity-only marker counts only on the reviewed list;
 *     the request user is the key (no role, not MFA-verified, no session
 *     time), its creator apart; a missing scope is 401;
 *   - buildActorContext and AccessControlService: no owner, Platform Admin,
 *     manage or platform-permission check passes for a key, it never
 *     reaches a computer for a connection, and it sees only its business;
 *   - assertFresh inside the machine context refuses whatever the confirm
 *     policy says and whatever method is passed; StepUpService,
 *     PlatformAdminGuard, approvals and createPlan refuse a key by name;
 *     JwtAuthGuard refuses an API key on every session-only route;
 *   - AuditService: a row written in the machine context has no person as
 *     actor, the key and business as principal and the creator apart;
 *   - users:write: only the Business User defaults, refused not trimmed;
 *     addUser refuses a key;
 *   - the route inventory, both halves: the real controller passes; a
 *     fixture with an undeclared route, an unreviewed identity-only route,
 *     an unknown scope, a controller off the list or without the machine
 *     context fails, at runtime (Nest metadata, and ApiKeyRouteInventory
 *     refusing to start) and statically (the source text).
 *
 *   cd apps/api && npx nest build && node scripts/unit-apikey-identity.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { staticRouteProblems, routeHandlers } from '../../../scripts/lib/apikey-route-inventory.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const { Controller, Get, Post, UseGuards, UseInterceptors } = require('@nestjs/common');
const { Reflector } = require('@nestjs/core');
const MP = require(join(dist, 'apikeys/machine-principal.js'));
const MC = require(join(dist, 'common/machine-context.js'));
const RP = require(join(dist, 'apikeys/route-policy.js'));
const RI = require(join(dist, 'apikeys/route-inventory.js'));
const { API_SCOPES } = require(join(dist, 'apikeys/apikeys.service.js'));
const { ApiKeyAuthGuard } = require(join(dist, 'apikeys/apikey-auth.guard.js'));
const { RequireScopes } = require(join(dist, 'apikeys/require-scopes.decorator.js'));
const { IdentityOnly } = require(join(dist, 'apikeys/identity-only.decorator.js'));
const { MachineContextInterceptor } = require(join(dist, 'apikeys/machine-context.interceptor.js'));
const { Public } = require(join(dist, 'common/decorators/public.decorator.js'));
const { PublicApiController } = require(join(dist, 'public-api/public-api.controller.js'));
const { buildActorContext, AccessControlService } = require(join(dist, 'rbac/access-control.service.js'));
const { assertFresh, assertIndependentReviewer, setConfirmPolicy } = require(join(dist, 'security-controls/review.js'));
const { CONFIRM_KEYS } = require(join(dist, 'security-controls/confirm-catalog.js'));
const { StepUpService } = require(join(dist, 'auth/step-up.service.js'));
const { PlatformAdminGuard } = require(join(dist, 'common/guards/platform-admin.guard.js'));
const { JwtAuthGuard } = require(join(dist, 'common/guards/jwt-auth.guard.js'));
const { ActionsService } = require(join(dist, 'actions/actions.service.js'));
const { AuditService } = require(join(dist, 'audit/audit.service.js'));
const { BusinessesService } = require(join(dist, 'businesses/businesses.service.js'));
const { apiKeyInviteCapabilities } = require(join(dist, 'businesses/apikey-invite.js'));
const { DEFAULT_BUSINESS_USER_CAPABILITIES, PLATFORM_ONLY_CAPABILITIES } = require(join(dist, 'rbac/capabilities.js'));

let pass = 0, fail = 0;
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);
const codeOf = (e) => e?.response?.code ?? e?.getResponse?.()?.code;
const statusOf = (e) => e?.status ?? e?.getStatus?.();
async function thrown(fn) { try { await fn(); return null; } catch (e) { return e; } }

const M = { kind: 'apikey', keyId: 'key-1', businessId: 'biz-a', tenantId: 't-1', scopes: ['companies:read', 'computers:read', 'security:read'], createdById: 'user-owner' };
const payload = { sub: 'apikey:key-1', email: 'api-key', tenantId: 't-1', businessId: 'biz-a', customerId: 'biz-a', roleType: null, capabilities: [], isPlatformAdmin: false, mfaVerified: false, machine: M };

section('machine-principal.ts: scopes give only what they name');
{
  check(J(Object.keys(MP.SCOPE_CAPABILITIES).sort()) === J([...API_SCOPES].sort()), 'every scope in API_SCOPES has an entry, and nothing else', J(Object.keys(MP.SCOPE_CAPABILITIES)));
  const given = Object.values(MP.SCOPE_CAPABILITIES).flat();
  const never = ['users:manage', 'audit:view', 'computers:connect', 'computers:edit', 'computers:remove', 'actions:request', 'scripts:enable', 'security:configure', 'mobile:act', ...PLATFORM_ONLY_CAPABILITIES];
  check(!given.some((c) => never.includes(c)), 'no scope gives user management, audit, connect, edit, actions, configure or a platform-only capability', J(given));
  check(J(MP.capabilitiesForScopes(['security:read', 'nope', 'computers:read', 7])) === J(['computers:view', 'security:view']), 'the union, sorted; an unknown scope or a non-string gives nothing');
  check(J(MP.capabilitiesForScopes(['computers:write', 'sessions:read', 'audit:read'])) === J([]), 'the reserved scopes give nothing');
  check(MP.isMachine({ machine: M }) && !MP.isMachine({ machine: { kind: 'user' } }) && !MP.isMachine(null) && !MP.isMachine({}), 'isMachine is the kind, nothing else');
  check(MP.machineUserId('k') === 'apikey:k', 'the actor id of a key is not a user id');
}

function ctxFor(handler, cls, req) {
  return { getHandler: () => handler, getClass: () => cls, switchToHttp: () => ({ getRequest: () => req }) };
}

section('ApiKeyAuthGuard: deny by default, then the key as a machine principal');
{
  let looked = 0;
  const svc = { resolveBearer: async (raw) => { looked++; return raw === 'rk_' + 'a'.repeat(48) ? { id: 'key-1', tenantId: 't-1', businessId: 'biz-a', scopes: ['companies:read'], createdById: 'user-owner' } : null; } };
  const guard = new ApiKeyAuthGuard(svc, new Reflector());
  const goodReq = () => ({ headers: { authorization: 'Bearer rk_' + 'a'.repeat(48) } });
  class Fx { open() {} who() {} sc() {} wide() {} }
  RequireScopes('companies:read')(Fx.prototype, 'sc', Object.getOwnPropertyDescriptor(Fx.prototype, 'sc'));
  RequireScopes('users:write')(Fx.prototype, 'wide', Object.getOwnPropertyDescriptor(Fx.prototype, 'wide'));
  IdentityOnly('Answers only the key\'s own id, a fixture.')(Fx.prototype, 'who', Object.getOwnPropertyDescriptor(Fx.prototype, 'who'));
  let e = await thrown(() => guard.canActivate(ctxFor(Fx.prototype.open, Fx, goodReq())));
  check(statusOf(e) === 403 && codeOf(e) === 'ROUTE_NOT_DECLARED' && looked === 0, 'a route with neither scopes nor identity-only: 403 ROUTE_NOT_DECLARED, before the key is looked up', `${statusOf(e)} ${codeOf(e)} looked=${looked}`);
  e = await thrown(() => guard.canActivate(ctxFor(Fx.prototype.who, Fx, goodReq())));
  check(codeOf(e) === 'ROUTE_NOT_DECLARED', 'identity-only on a handler that is not on the reviewed list: refused', `${codeOf(e)}`);
  const req = goodReq();
  const ok = await guard.canActivate(ctxFor(PublicApiController.prototype.whoami, PublicApiController, req));
  check(ok === true && req.user?.machine?.kind === 'apikey', 'whoami (the reviewed identity-only route) admits a valid key');
  const u = req.user;
  check(u.sub === 'apikey:key-1' && u.roleType === null && u.isPlatformAdmin === false && u.mfaVerified === false && u.iat === undefined && !('apiKey' in u),
    'the request user is the key: not its creator, no role, not a Platform Admin, not MFA-verified, no session time', J(u));
  check(u.machine.keyId === 'key-1' && u.machine.businessId === 'biz-a' && u.machine.tenantId === 't-1' && u.machine.createdById === 'user-owner' && u.businessId === 'biz-a',
    'the key id, business and tenant from the key row; the creator kept apart', J(u.machine));
  check(!/BUSINESS_OWNER/.test(readFileSync(join(here, '..', 'src/apikeys/apikey-auth.guard.ts'), 'utf8')), 'the guard names no owner role');
  const r2 = goodReq();
  check(await guard.canActivate(ctxFor(Fx.prototype.sc, Fx, r2)) === true, 'a route naming a scope the key holds: admitted');
  e = await thrown(() => guard.canActivate(ctxFor(Fx.prototype.wide, Fx, goodReq())));
  check(statusOf(e) === 401 && /Missing required scopes: users:write/.test(String(e.message)), 'a scope the key lacks: 401 Missing required scopes', `${statusOf(e)} ${e?.message}`);
  e = await thrown(() => guard.canActivate(ctxFor(Fx.prototype.sc, Fx, { headers: { authorization: 'Bearer rk_' + 'b'.repeat(48) } })));
  check(statusOf(e) === 401, 'an unknown, revoked or expired key (resolveBearer null): 401', `${statusOf(e)}`);
}

section('buildActorContext and AccessControlService: a key is never an owner, an admin or a person');
{
  const a = buildActorContext(payload, '203.0.113.9', 'ua');
  check(a.userId === 'apikey:key-1' && a.roleType === null && a.isPlatformAdmin === false && a.technician === null && a.businessId === 'biz-a' && a.machine?.keyId === 'key-1',
    'the actor is the key, pinned to its business', J(a));
  check(J(a.capabilities) === J(['computers:view', 'security:view']), 'its capabilities are its scopes\', and only those', J(a.capabilities));
  const acl = new AccessControlService({ endpoint: { findUnique: async () => ({ id: 'ep-1', customerId: 'biz-a', tenantId: 't-1', status: 'ACTIVE', accessMode: 'ASSIGNED_USERS', name: 'x' }), count: async () => 0 }, computerAccess: { findFirst: async () => ({ startsAt: null, expiresAt: null, schedule: null }) } });
  const ref = (fn) => { try { fn(); return null; } catch (e) { return codeOf(e); } };
  check(acl.isBusinessOwner(a) === false, 'isBusinessOwner: false');
  check(ref(() => acl.assertBusinessOwner(a)) === 'MACHINE_CREDENTIAL_REFUSED', 'assertBusinessOwner: refused by name');
  check(ref(() => acl.assertPlatformAdmin(a)) === 'MACHINE_CREDENTIAL_REFUSED', 'assertPlatformAdmin: refused by name');
  // 0.183 (§173) made assertMayManage async (it reads outside authority) over the synchronous
  // assertMayManageLevel: both refuse a machine credential by name, the first as a rejection.
  check(codeOf(await thrown(() => acl.assertMayManage(a, { roleType: 'BUSINESS_USER', isPlatformAdmin: false, userId: 'u2' }))) === 'MACHINE_CREDENTIAL_REFUSED', 'assertMayManage: refused by name');
  check(ref(() => acl.assertMayManageLevel(a, { roleType: 'BUSINESS_USER', isPlatformAdmin: false, userId: 'u2' })) === 'MACHINE_CREDENTIAL_REFUSED', 'assertMayManageLevel: refused by name');
  check(ref(() => acl.assertPlatformPermission(a, 'technicians:manage')) === 'MACHINE_CREDENTIAL_REFUSED' && acl.hasPlatformPermission(a, 'technicians:manage') === false, 'platform permissions: none, refused by name');
  check(await acl.canReachEndpoint(a, { id: 'ep-1', customerId: 'biz-a', accessMode: 'COMPANY_WIDE' }) === false, 'canReachEndpoint: never, even a COMPANY_WIDE computer of its own business');
  check(J(acl.endpointVisibilityWhere(a)) === J({ customerId: 'biz-a' }), 'visibility: its business, as before');
  const other = await thrown(() => acl.resolveScope(a, 'biz-b'));
  check(statusOf(other) === 403, 'naming another business: 403', `${statusOf(other)}`);
  const ep = await acl.assertEndpointInScope(a, 'ep-1');
  check(ep.id === 'ep-1', 'a computer of its business is in scope (an ASSIGNED_USERS one too, as before)');
  const accB = new AccessControlService({ endpoint: { findUnique: async () => ({ id: 'ep-2', customerId: 'biz-b', accessMode: 'COMPANY_WIDE' }) } });
  const e = await thrown(() => accB.assertEndpointInScope(a, 'ep-2'));
  check(statusOf(e) === 404, 'another business\'s computer: 404', `${statusOf(e)}`);
}

section('Fresh authentication, step-up, approvals, Platform Admin and session-only routes refuse a key');
{
  setConfirmPolicy(CONFIRM_KEYS.map((key) => ({ key, value: 'off' })));
  let e = await thrown(() => assertFresh(null, { action: 'enrollment.create' }));
  check(e === null, 'control: a person with every key off passes assertFresh without a method');
  e = await thrown(() => MC.runAsMachine(M, () => assertFresh(null, { action: 'enrollment.create' })));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED' && statusOf(e) === 403, 'a key with every key off: refused by name', `${codeOf(e)}`);
  e = await thrown(() => MC.runAsMachine(M, () => assertFresh('passkey', { action: 'apikey.create', phishingResistant: true })));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'a key presenting a passkey method: still refused', `${codeOf(e)}`);
  setConfirmPolicy(CONFIRM_KEYS.map((key) => ({ key, value: 'ask' })));
  e = await thrown(() => MC.runAsMachine(M, () => assertFresh('totp', { action: 'enrollment.create' })));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'a key with every key asking and a method: refused', `${codeOf(e)}`);
  check(MC.currentMachine() === null, 'outside a key\'s request there is no machine context');
  const inside = await MC.runAsMachine(M, async () => { await new Promise((r) => setTimeout(r, 5)); return MC.currentMachine(); });
  check(inside?.keyId === 'key-1' && Object.isFrozen(inside), 'the context survives an await, and is frozen');

  const actor = buildActorContext(payload);
  e = await thrown(() => assertIndependentReviewer(actor, 'someone-else', 'script'));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'an approval: refused by name', `${codeOf(e)}`);

  const su = new StepUpService({ get: () => 'x'.repeat(64) }, {});
  e = await thrown(() => su.assert({ user: payload, cookies: {}, headers: {} }, 'apikey.create'));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'StepUpService.assert: refused by name', `${codeOf(e)}`);
  setConfirmPolicy(CONFIRM_KEYS.map((key) => ({ key, value: 'off' })));
  e = await thrown(() => su.assert({ user: payload, cookies: {}, headers: {} }, 'apikey.create'));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'StepUpService.assert with the key off: still refused', `${codeOf(e)}`);
  check(su.read({ user: payload, cookies: { step_up: 'a.b' }, headers: {} }, payload.sub, undefined) === null, 'StepUpService.read: never a step-up for a key');

  e = await thrown(() => new PlatformAdminGuard().canActivate(ctxFor(null, null, { user: { ...payload, isPlatformAdmin: true } })));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'PlatformAdminGuard: a key is refused by name even if a payload claimed admin', `${codeOf(e)}`);

  const jwt = new JwtAuthGuard(new Reflector());
  class Session { route() {} }
  e = await thrown(() => jwt.canActivate(ctxFor(Session.prototype.route, Session, { headers: { authorization: 'Bearer rk_' + 'c'.repeat(48) } })));
  check(statusOf(e) === 401 && codeOf(e) === 'API_KEY_NOT_ACCEPTED', 'JwtAuthGuard: an API key on a session-only route is 401 API_KEY_NOT_ACCEPTED', `${statusOf(e)} ${codeOf(e)}`);
  class Pub { route() {} }
  Public()(Pub);
  check(jwt.canActivate(ctxFor(Pub.prototype.route, Pub, { headers: { authorization: 'Bearer rk_' + 'c'.repeat(48) } })) === true, 'a @Public route is left to its own guard');

  e = await thrown(() => ActionsService.prototype.createPlan.call({}, actor, { action: { maxTargets: 1 }, endpointIds: ['ep-1'] }));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'ActionsService.createPlan (the approval signer\'s requester): refused by name, first', `${codeOf(e)} ${e?.message}`);
}

section('AuditService: a row written for a key is the key\'s');
{
  const rows = [];
  const audit = new AuditService({ activityLog: { create: async ({ data }) => { rows.push(data); } } });
  await MC.runAsMachine(M, () => audit.log({ action: 'USER_INVITED', actorId: 'apikey:key-1', meta: { email: 'x@y', apiKeyCreatedById: 'forged', principal: { kind: 'user' } } }));
  const r = rows[0];
  check(r.actorId === null && r.customerId === 'biz-a' && r.tenantId === 't-1', 'no person as actor; the business and tenant filled from the key', J(r));
  check(J(r.metadata.principal) === J({ kind: 'apikey', apiKeyId: 'key-1', businessId: 'biz-a' }) && r.metadata.apiKeyCreatedById === 'user-owner' && r.metadata.email === 'x@y',
    'the key and business as the principal, the creator apart (a forged value is overwritten), the rest kept', J(r.metadata));
  await MC.runAsMachine(M, () => audit.log({ action: 'X', customerId: 'biz-a', tenantId: 't-1' }));
  check(rows[1].metadata?.principal?.apiKeyId === 'key-1', 'a row with no metadata still names the key');
  const ent = MC.runAsMachine(M, () => audit.entry({ action: 'Y', actorId: 'apikey:key-1', customerId: 'biz-a' }));
  check(ent.actorId === null && ent.metadata.principal.kind === 'apikey', 'entry() (rows written inside a caller\'s transaction) too');
  await audit.log({ action: 'Z', actorId: 'user-1', meta: { a: 1 } });
  check(rows[2].actorId === 'user-1' && J(rows[2].metadata) === J({ a: 1 }), 'a person\'s row is unchanged');
}

section('users:write: the Business User defaults or fewer; addUser refuses a key');
{
  const d = DEFAULT_BUSINESS_USER_CAPABILITIES;
  check(J(apiKeyInviteCapabilities(undefined, d)) === J({ ok: true, capabilities: [...d] }), 'omitted: the defaults');
  check(J(apiKeyInviteCapabilities(['computers:view'], d)) === J({ ok: true, capabilities: ['computers:view'] }), 'fewer: allowed');
  check(J(apiKeyInviteCapabilities([], d)) === J({ ok: true, capabilities: [] }), 'none: allowed');
  const x = apiKeyInviteCapabilities(['computers:view', 'users:manage', 'bogus'], d);
  check(x.ok === false && J(x.refused) === J(['users:manage', 'bogus']), 'anything more: refused, naming it, never trimmed', J(x));
  check(apiKeyInviteCapabilities('computers:view', d).ok === false, 'not a list: refused');
  const biz = new BusinessesService({}, {}, {}, {}, {});
  const e = await thrown(() => biz.addUser(buildActorContext(payload), 'biz-a', { email: 'a@b', level: 'BUSINESS_USER' }));
  check(codeOf(e) === 'MACHINE_CREDENTIAL_REFUSED', 'addUser (the owner\'s path, which returns the token): refused for a key, first', `${codeOf(e)}`);
  const e2 = await thrown(() => biz.inviteForApiKey(buildActorContext(payload), { email: 'a@b', level: 'BUSINESS_USER' }));
  check(statusOf(e2) === 403, 'inviteForApiKey without users:write: refused', `${statusOf(e2)}`);
  const src = readFileSync(join(here, '..', 'src/businesses/businesses.service.ts'), 'utf8');
  const fn = src.slice(src.indexOf('async inviteForApiKey('), src.indexOf('private async createMember('));
  check(fn.length > 0 && !/inviteToken[,\s]*\}/.test(fn.slice(fn.indexOf('return {'))) && /invitation: \{ delivery: 'email'/.test(fn), 'its answer carries the delivery, never the token');
}

section('The route inventory, at runtime (Nest metadata) and statically (the source)');
{
  check(J(RI.apiKeyInventoryProblems([PublicApiController])) === J([]), 'the real PublicApiController: every route declared', J(RI.apiKeyInventoryProblems([PublicApiController])));
  const facts = RI.collectRouteFacts(PublicApiController);
  const ident = facts.filter((f) => RP.routeAccess(f, API_SCOPES).kind === 'identity').map((f) => f.handler);
  check(J(ident) === J(['whoami']) && J(Object.keys(RP.IDENTITY_ONLY_ROUTES)) === J(['PublicApiController.whoami']), 'exactly one identity-only route, whoami, and it is the reviewed one', J(ident));
  check(facts.length >= 20 && facts.every((f) => RP.routeAccess(f, API_SCOPES).kind !== 'undeclared'), `all ${facts.length} routes declared`);

  // The fixture: an API-key controller with one undeclared route, among others.
  class FixtureApiController { ok() {} undeclared() {} identity() {} bad() {} }
  const dec = (d, k) => d(FixtureApiController.prototype, k, Object.getOwnPropertyDescriptor(FixtureApiController.prototype, k));
  dec(Get('ok'), 'ok'); dec(RequireScopes('companies:read'), 'ok');
  dec(Get('undeclared'), 'undeclared');
  dec(Get('identity'), 'identity'); dec(IdentityOnly('Not reviewed, a fixture only.'), 'identity');
  dec(Post('bad'), 'bad'); dec(RequireScopes('admin:everything'), 'bad');
  Controller('fx')(FixtureApiController); Public()(FixtureApiController); UseGuards(ApiKeyAuthGuard)(FixtureApiController); UseInterceptors(MachineContextInterceptor)(FixtureApiController);
  const p = RI.apiKeyInventoryProblems([PublicApiController, FixtureApiController]);
  check(p.some((x) => /FixtureApiController\.undeclared declares no scope/.test(x)), 'the fixture\'s undeclared route is caught', J(p));
  check(p.some((x) => /FixtureApiController\.identity is not on the reviewed identity-only list/.test(x)), 'an identity-only route off the reviewed list is caught', J(p));
  check(p.some((x) => /FixtureApiController\.bad names unknown scopes: admin:everything/.test(x)), 'an unknown scope is caught', J(p));
  check(p.some((x) => /FixtureApiController is guarded by ApiKeyAuthGuard but is not on API_KEY_CONTROLLERS/.test(x)), 'a controller off the allowlist is caught', J(p));
  check(!p.some((x) => /FixtureApiController\.ok\b/.test(x)) && !p.some((x) => /^PublicApiController/.test(x)), 'and nothing else');

  class BareController { r() {} }
  Get('r')(BareController.prototype, 'r', Object.getOwnPropertyDescriptor(BareController.prototype, 'r'));
  UseGuards(ApiKeyAuthGuard)(BareController.prototype, 'r', Object.getOwnPropertyDescriptor(BareController.prototype, 'r'));
  Controller('bare')(BareController);
  const pb = RI.apiKeyInventoryProblems([BareController]);
  check(RI.usesApiKeyGuard(BareController) && pb.some((x) => /not @Public/.test(x)) && pb.some((x) => /whole class/.test(x)) && pb.some((x) => /MachineContextInterceptor/.test(x)) && pb.some((x) => /BareController\.r declares no scope/.test(x)),
    'a handler-level ApiKeyAuthGuard on a non-public controller without the machine context: every gap caught', J(pb));
  class Unrelated { r() {} }
  Get('r')(Unrelated.prototype, 'r', Object.getOwnPropertyDescriptor(Unrelated.prototype, 'r'));
  Controller('u')(Unrelated);
  check(J(RI.apiKeyInventoryProblems([Unrelated])) === J([]), 'a controller with no ApiKeyAuthGuard is not an API-key controller');

  const inv = new RI.ApiKeyRouteInventory({ getControllers: () => [{ metatype: PublicApiController }, { metatype: FixtureApiController }, { metatype: null }] });
  const e = await thrown(() => inv.onApplicationBootstrap());
  check(e && /API-key route inventory \(§152\) refused/.test(e.message) && /FixtureApiController\.undeclared/.test(e.message), 'ApiKeyRouteInventory refuses to start the API with the fixture', String(e?.message).slice(0, 300));
  const ok = new RI.ApiKeyRouteInventory({ getControllers: () => [{ metatype: PublicApiController }] });
  check((await thrown(() => ok.onApplicationBootstrap())) === null, 'and starts with the real controller');

  const src = readFileSync(join(here, '..', 'src/public-api/public-api.controller.ts'), 'utf8');
  const sp = staticRouteProblems(src, 'PublicApiController', ['whoami']);
  check(J(sp) === J([]) && routeHandlers(src).length === facts.length, `static: the real source, ${routeHandlers(src).length} handlers, the same count as the metadata, every one declared`, J(sp));
  const fixtureSrc = [
    'export class FixtureApiController {',
    '  @Get(\'ok\')', '  @RequireScopes(\'companies:read\')', '  async ok() {}', '',
    '  // a route someone forgot to declare', '  @Get(\'undeclared\')', '  @HttpCode(200)', '  async undeclared() {}', '',
    '  @Get(\'whoami\')', '  async whoami() {}', '',
    '  @Post(\'x\')', '  @IdentityOnly(\'A long enough reason here.\')', '  async x() {}', '',
    '  @Post(\'both\')', '  @RequireScopes(\'users:read\')', '  @IdentityOnly(\'A long enough reason here.\')', '  async both() {}', '',
    '  @Get(\'empty\')', '  @RequireScopes()', '  async empty() {}',
    '  private helper() {}', '}',
  ].join('\n');
  const fp = staticRouteProblems(fixtureSrc, 'FixtureApiController', ['whoami']);
  check(fp.some((x) => /undeclared declares no scope/.test(x)), 'static: the fixture\'s undeclared route is caught', J(fp));
  check(fp.some((x) => /whoami declares no scope/.test(x)), 'static: whoami without its marker is caught', J(fp));
  check(fp.some((x) => /\.x is @IdentityOnly but not on the reviewed list/.test(x)) && fp.some((x) => /both declares both/.test(x)) && fp.some((x) => /empty: @RequireScopes must name at least one scope/.test(x)), 'static: unreviewed identity-only, both, and an empty @RequireScopes are caught', J(fp));
  check(!fp.some((x) => /\.ok\b|helper/.test(x)), 'static: a declared route and a private helper are not flagged', J(fp));
}

console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
process.exit(fail ? 1 : 0);
