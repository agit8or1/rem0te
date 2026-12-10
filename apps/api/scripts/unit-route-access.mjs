#!/usr/bin/env node
// Deny by default for console routes (0.176, §166,
// sec.permissions-guard-deny-default). Run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-route-access.mjs
//
// No database, no network. It proves:
//   - the pure rule (common/route-access.ts): each of the five forms, a
//     public route only under ApiKeyAuthGuard or IntegrationAuthGuard (by
//     identity) or on the reviewed public list, and
//     every way a declaration is not one (an empty permission or capability
//     list, an unknown kind, a marker not on the reviewed list or under
//     another kind, a reviewed entry nothing relies on);
//   - PermissionsGuard refuses an undeclared route (403
//     ROUTE_ACCESS_UNDECLARED) and an unreviewed @AuthorizedInHandler, and
//     still evaluates @RequirePermissions as before;
//   - RouteAccessInventory refuses to start with an undeclared route;
//   - every controller in dist declares its access, and every reviewed entry
//     is relied on, so the API this build makes would start.

import { join, dirname, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readdirSync, statSync, readFileSync } from 'node:fs';

const here = dirname(fileURLToPath(import.meta.url));
const distDir = join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(distDir, ...p));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

const common = require('@nestjs/common');
const { Reflector } = require('@nestjs/core');
const { Controller, Get, UseGuards, SetMetadata } = common;
const RA = dist('common', 'route-access.js');
const { routeAccessFacts } = dist('common', 'route-access-facts.js');
const { collectRouteAccess, RouteAccessInventory } = dist('common', 'route-access-inventory.js');
const { PermissionsGuard } = dist('common', 'guards', 'permissions.guard.js');
const { AuthorizedInHandler } = dist('common', 'decorators', 'authorized-in-handler.decorator.js');
const { RequirePermissions } = dist('common', 'decorators', 'require-permissions.decorator.js');
const { Public } = dist('common', 'decorators', 'public.decorator.js');
const { RequireCapability } = dist('common', 'decorators', 'require-capability.decorator.js');
const { PlatformAdminGuard } = dist('common', 'guards', 'platform-admin.guard.js');

const { ApiKeyAuthGuard } = dist('apikeys', 'apikey-auth.guard.js');
const { IntegrationAuthGuard } = dist('integration', 'integration-auth.guard.js');
/** A guard class merely named like the real one: identity, not name, counts. */
const LookalikeGuard = { ApiKeyAuthGuard: class { canActivate() { return true; } } }.ApiKeyAuthGuard;

const decorate = (decorators, target, key) => {
  if (key === undefined) { for (const d of [...decorators].reverse()) d(target); return; }
  const desc = Object.getOwnPropertyDescriptor(target.prototype, key);
  for (const d of [...decorators].reverse()) d(target.prototype, key, desc);
};
/** A controller class named `name` with one GET route per handler, each with its own decorators. */
function ctrl(name, classDecorators, handlers) {
  const C = { [name]: class {} }[name];
  for (const [h, decs] of Object.entries(handlers)) {
    C.prototype[h] = { [h]() { return h; } }[h];
    decorate([Get(h), ...decs], C, h);
  }
  decorate([Controller(name.toLowerCase()), ...classDecorators], C);
  return C;
}

// ── The pure rule ────────────────────────────────────────────────────────────
{
  const base = { controller: 'X', handler: 'y', permissions: undefined, isPublic: undefined, capabilities: undefined, platformAdminGuard: false, inHandler: undefined };
  const form = (over) => RA.routeAccess({ ...base, ...over }).form;
  check('nothing declared is undeclared', form({}) === 'undeclared');
  check('@RequirePermissions with a permission is permissions', form({ permissions: ['api_keys:read'] }) === 'permissions');
  check('@RequirePermissions() with none is undeclared (it used to pass)', form({ permissions: [] }) === 'undeclared');
  check('@RequirePermissions with an empty string is undeclared', form({ permissions: [''] }) === 'undeclared');
  check('@Public alone, unreviewed and unguarded, is undeclared (0.176)', form({ isPublic: true }) === 'undeclared');
  check('@Public under ApiKeyAuthGuard is public (api-key)', RA.routeAccess({ ...base, isPublic: true, authGuard: 'api-key' }).auth === 'api-key');
  check('@Public under IntegrationAuthGuard is public (peer-signature)', RA.routeAccess({ ...base, isPublic: true, authGuard: 'peer-signature' }).auth === 'peer-signature');
  check('an unknown authenticating guard kind is undeclared', form({ isPublic: true, authGuard: 'device' }) === 'undeclared');
  const pubCtrl = Object.keys(RA.PUBLIC_ROUTES)[0];
  const pubHandler = Object.keys(RA.PUBLIC_ROUTES[pubCtrl].routes)[0];
  const pubKind = RA.PUBLIC_ROUTES[pubCtrl].routes[pubHandler];
  check('a reviewed public route is public under its reviewed kind', RA.routeAccess({ ...base, controller: pubCtrl, handler: pubHandler, isPublic: true }).auth === pubKind);
  check('…and the same handler name on another controller is undeclared', form({ controller: 'OtherController', handler: pubHandler, isPublic: true }) === 'undeclared');
  check('a reviewed public entry with no @Public is not public', form({ controller: pubCtrl, handler: pubHandler }) === 'undeclared');
  check('the reviewed public list is frozen, names no guarded kind, and every entry has its reason',
    Object.isFrozen(RA.PUBLIC_ROUTES) && Object.values(RA.PUBLIC_ROUTES).every((e) => typeof e.why === 'string' && e.why.length >= 20
      && Object.values(e.routes).every((k) => RA.PUBLIC_AUTH_KINDS.includes(k) && !RA.GUARDED_PUBLIC_KINDS.includes(k))));
  check('a prototype name is not a reviewed public controller', form({ controller: '__proto__', handler: 'toString', isPublic: true }) === 'undeclared');
  check('a public flag that is not exactly true is not public', form({ isPublic: 'true' }) === 'undeclared');
  check('a capability is capability', form({ capabilities: ['computers:view'] }) === 'capability');
  check('an empty capability list is undeclared', form({ capabilities: [] }) === 'undeclared');
  check('PlatformAdminGuard is platform-admin-guard', form({ platformAdminGuard: true }) === 'platform-admin-guard');
  check('permissions win over every other form (evaluated, never skipped)', form({ permissions: ['api_keys:read'], isPublic: true, inHandler: 'service' }) === 'permissions');

  const listedCtrl = Object.keys(RA.IN_HANDLER_ROUTES)[0];
  const listedHandler = Object.keys(RA.IN_HANDLER_ROUTES[listedCtrl].routes)[0];
  const listedKind = RA.IN_HANDLER_ROUTES[listedCtrl].routes[listedHandler];
  const other = RA.IN_HANDLER_KINDS.find((k) => k !== listedKind);
  check('a reviewed route under its reviewed kind is in-handler', form({ controller: listedCtrl, handler: listedHandler, inHandler: listedKind }) === 'in-handler');
  check('a reviewed route under another kind is undeclared', form({ controller: listedCtrl, handler: listedHandler, inHandler: other }) === 'undeclared');
  check('the marker on a route not on the list is undeclared', form({ controller: listedCtrl, handler: 'notARoute', inHandler: listedKind }) === 'undeclared');
  check('the marker on an unlisted controller is undeclared', form({ controller: 'NewController', handler: listedHandler, inHandler: listedKind }) === 'undeclared');
  check('an unknown kind is undeclared', form({ controller: listedCtrl, handler: listedHandler, inHandler: 'anyone' }) === 'undeclared');
  check('a prototype name is not a reviewed controller', form({ controller: 'constructor', handler: 'toString', inHandler: 'service' }) === 'undeclared'
    && form({ controller: '__proto__', handler: 'toString', inHandler: 'service' }) === 'undeclared');
  check('the reviewed list is frozen', Object.isFrozen(RA.IN_HANDLER_ROUTES));
  check('every reviewed kind is a listed kind and every entry has its reason',
    Object.values(RA.IN_HANDLER_ROUTES).every((e) => typeof e.why === 'string' && e.why.length >= 20 && Object.values(e.routes).every((k) => RA.IN_HANDLER_KINDS.includes(k))));

  const facts = { ...base, controller: listedCtrl, handler: listedHandler, inHandler: listedKind };
  const problems = RA.routeAccessProblems([facts, { ...base, controller: 'Z', handler: 'w' }]);
  check('the inventory reports an undeclared route', problems.some((p) => p.startsWith('Z.w')));
  check('…and every reviewed entry no route relies on', problems.some((p) => p.includes('no route relies on it')));
  check('…and every reviewed public entry no public route relies on', problems.some((p) => p.includes('no public route relies on it')));
  const t = RA.routeAccessTally([facts, { ...base, isPublic: true, authGuard: 'api-key' }, { ...base }]);
  check('the tally counts by form', t['in-handler'] === 1 && t.public === 1 && t.undeclared === 1);
}

// ── Metadata read as Nest reads it ───────────────────────────────────────────
const Probe = ctrl('ProbeController', [AuthorizedInHandler('service')], {
  bare: [],
  perm: [RequirePermissions('api_keys:read')],
  emptyPerm: [RequirePermissions()],
  pub: [Public()],
  cap: [RequireCapability('computers:view')],
  adminGuard: [UseGuards(PlatformAdminGuard)],
  forged: [SetMetadata(RA.AUTHORIZED_IN_HANDLER_KEY, 'signed-in')],
  keyed: [Public(), UseGuards(ApiKeyAuthGuard)],
  peer: [Public(), UseGuards(IntegrationAuthGuard)],
  lookalike: [Public(), UseGuards(LookalikeGuard)],
});
const Plain = ctrl('PlainController', [], { nothing: [], marked: [AuthorizedInHandler('signed-in')] });
const AdminCls = ctrl('AdminClsController', [UseGuards(PlatformAdminGuard)], { any: [] });
{
  const byName = Object.fromEntries(collectRouteAccess(Probe).map((f) => [f.handler, RA.routeAccess(f)]));
  check('collectRouteAccess finds every route of a class', Object.keys(byName).length === 10);
  check('@Public under the real ApiKeyAuthGuard is public (api-key)', byName.keyed.form === 'public' && byName.keyed.auth === 'api-key');
  check('@Public under the real IntegrationAuthGuard is public (peer-signature)', byName.peer.form === 'public' && byName.peer.auth === 'peer-signature');
  check('@Public under a guard merely named ApiKeyAuthGuard is undeclared', byName.lookalike.form === 'undeclared');
  check('a class marker on a route not on the list leaves it undeclared', byName.bare.form === 'undeclared');
  check('handler permissions over the class marker', byName.perm.form === 'permissions');
  check('handler @RequirePermissions() over the class marker is still undeclared', byName.emptyPerm.form === 'undeclared');
  check('handler @Public on an unreviewed route is undeclared', byName.pub.form === 'undeclared');
  check('handler capability', byName.cap.form === 'capability');
  check('handler PlatformAdminGuard', byName.adminGuard.form === 'platform-admin-guard');
  check('raw SetMetadata of the marker key gains nothing off the list', byName.forged.form === 'undeclared');
  const plain = Object.fromEntries(collectRouteAccess(Plain).map((f) => [f.handler, RA.routeAccess(f).form]));
  check('an unmarked route on an unmarked class is undeclared', plain.nothing === 'undeclared');
  check('the marker alone, unreviewed, is undeclared', plain.marked === 'undeclared');
  check('PlatformAdminGuard on the class covers its routes', RA.routeAccess(collectRouteAccess(AdminCls)[0]).form === 'platform-admin-guard');
}

// ── PermissionsGuard ─────────────────────────────────────────────────────────
{
  const guard = new PermissionsGuard(new Reflector());
  const ctx = (cls, handler, user) => ({
    getClass: () => cls,
    getHandler: () => cls.prototype[handler],
    switchToHttp: () => ({ getRequest: () => ({ user }) }),
  });
  const outcome = (cls, handler, user) => {
    try { return guard.canActivate(ctx(cls, handler, user)) === true ? 'allow' : 'deny'; } catch (e) {
      return e?.getStatus?.() === 403 ? (e.getResponse()?.code ?? 'forbidden') : `threw ${e?.message}`;
    }
  };
  const admin = { sub: 'u1', isPlatformAdmin: true };
  check('an undeclared route is refused, even for a Platform Admin', outcome(Plain, 'nothing', admin) === 'ROUTE_ACCESS_UNDECLARED');
  check('an unreviewed marker is refused', outcome(Plain, 'marked', admin) === 'ROUTE_ACCESS_UNDECLARED');
  check('a forged marker is refused', outcome(Probe, 'forged', admin) === 'ROUTE_ACCESS_UNDECLARED');
  check('@RequirePermissions() naming nothing is refused', outcome(Probe, 'emptyPerm', admin) === 'ROUTE_ACCESS_UNDECLARED');
  check('an unreviewed @Public route is refused (0.176)', outcome(Probe, 'pub', undefined) === 'ROUTE_ACCESS_UNDECLARED');
  check('a public route under ApiKeyAuthGuard passes this guard (that guard decides)', outcome(Probe, 'keyed', undefined) === 'allow');
  check('a public route under a lookalike guard is refused', outcome(Probe, 'lookalike', undefined) === 'ROUTE_ACCESS_UNDECLARED');
  check('a capability route passes this guard (CapabilitiesGuard decides)', outcome(Probe, 'cap', admin) === 'allow');
  check('a PlatformAdminGuard route passes this guard (that guard decides)', outcome(Probe, 'adminGuard', admin) === 'allow');
  const permOutcome = outcome(Probe, 'perm', undefined);
  check('a permission route with no user is still refused', permOutcome !== 'allow', permOutcome);

  // The real controllers, through the same guard.
  const { NavigationController } = dist('navigation', 'navigation.controller.js');
  const { AdminController } = dist('admin', 'admin.controller.js');
  check('a reviewed own-account route passes (NavigationController.view)', outcome(NavigationController, 'view', { sub: 'u2' }) === 'allow');
  check('a reviewed platform-admin route passes this guard (AdminController.getStatus; the handler asserts)', outcome(AdminController, 'getStatus', { sub: 'u2' }) === 'allow');
  const { HealthController } = dist('health', 'health.controller.js');
  const { EnrollmentController } = dist('enrollment', 'enrollment.controller.js');
  const { PublicApiController } = dist('public-api', 'public-api.controller.js');
  check('a reviewed public route passes with no user (HealthController.health)', outcome(HealthController, 'health', undefined) === 'allow');
  check('…and a device route (EnrollmentController.heartbeat)', outcome(EnrollmentController, 'heartbeat', undefined) === 'allow');
  check('…and an API-key route, by its guard (PublicApiController.whoami)', outcome(PublicApiController, 'whoami', undefined) === 'allow');
}

// ── RouteAccessInventory refuses to start ────────────────────────────────────
{
  const inv = (classes) => new RouteAccessInventory({ getControllers: () => classes.map((c) => ({ metatype: c })) });
  let threw = '';
  try { inv([Plain]).onApplicationBootstrap(); } catch (e) { threw = e.message; }
  check('the inventory refuses to start with an undeclared route', /§166/.test(threw) && /PlainController\.nothing/.test(threw), threw.slice(0, 200));
  let ok = true;
  try { inv([AdminCls]).onApplicationBootstrap(); } catch (e) { ok = /no route relies on it/.test(e.message) && !/AdminClsController/.test(e.message); }
  check('…and names only the stale reviewed entries when every route is declared', ok);
}

// ── Every controller this build makes ────────────────────────────────────────
{
  const files = [];
  const walk = (d) => { for (const n of readdirSync(d)) { const p = join(d, n); if (statSync(p).isDirectory()) walk(p); else if (n.endsWith('.controller.js')) files.push(p); } };
  walk(distDir);
  const { PATH_METADATA } = require('@nestjs/common/constants');
  const classes = new Map();
  for (const f of files) {
    const mod = require(f);
    for (const v of Object.values(mod)) {
      if (typeof v === 'function' && Reflect.getMetadata(PATH_METADATA, v) !== undefined) classes.set(v, relative(distDir, f));
    }
  }
  const names = [...classes.keys()].map((c) => c.name);
  check('controller class names are unique (the reviewed list is keyed by name)', new Set(names).size === names.length,
    names.filter((n, i) => names.indexOf(n) !== i).join(', '));
  const routes = [...classes.keys()].flatMap(collectRouteAccess);
  const problems = RA.routeAccessProblems(routes);
  check(`every one of ${routes.length} routes in ${classes.size} controllers declares its access, and every reviewed entry is used`,
    problems.length === 0, problems.slice(0, 10).join('; '));
  const t = RA.routeAccessTally(routes);
  check('the tally covers every route', Object.values(t).reduce((a, b) => a + b, 0) === routes.length && t.undeclared === 0);
  check('more than 800 routes were found (the walk did not miss the tree)', routes.length > 800, String(routes.length));
  // Each fact the guard reads per request is the one collected here.
  const sample = [...classes.keys()].find((c) => c.name === 'ApiKeysController');
  check('the per-request facts equal the inventory facts (ApiKeysController)', !!sample
    && JSON.stringify(collectRouteAccess(sample)[0]) === JSON.stringify(routeAccessFacts(sample, sample.prototype[collectRouteAccess(sample)[0].handler])));
  // The decorator is the only writer of the key outside the rule itself.
  const src = readFileSync(join(here, '..', 'src', 'common', 'decorators', 'authorized-in-handler.decorator.ts'), 'utf8');
  check('@AuthorizedInHandler only sets the marker key', /SetMetadata\(AUTHORIZED_IN_HANDLER_KEY, kind\)/.test(src));
}

console.log(`unit-route-access: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
if (failures.length) process.exit(1);
