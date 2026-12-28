#!/usr/bin/env node
// Every route declares its step-up, signed approval and object scope, and the
// declarations agree with the code (0.203, §196,
// sec.route-inventory-declared-controls). Run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-route-controls.mjs
//
// No database, no network. It proves:
//   - the pure rule (common/route-controls.ts): each declaration required,
//     handler over class, unknown keys and kinds refused, 'none' alone,
//     'none' on a parameterised route only when reviewed, the structural
//     kinds exactly where the route's access gives them, and every reviewed
//     entry naming a real route;
//   - RouteControlsInventory refuses to start with an undeclared route and
//     logs its counts otherwise;
//   - over every controller of this build: every route declared, and every
//     declaration equal to what the compiled handler reaches
//     (scripts/lib/route-controls-analysis.mjs), apart from STATIC_REVIEWED;
//   - every confirm catalog key is declared by at least one route;
//   - mutations of the real build are caught: a step-up declaration removed,
//     a fake one added, a signed approval or a scope check dropped, a
//     declaration deleted outright (the bootstrap half).

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const distDir = join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(distDir, ...p));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

require('reflect-metadata');
const { Controller, Get, UseGuards } = require('@nestjs/common');
const { PATH_METADATA, METHOD_METADATA } = require('@nestjs/common/constants');
const RC = dist('common', 'route-controls.js');
const { routeControlFacts, collectRouteControls, RouteControlsInventory } = dist('common', 'route-controls-inventory.js');
const D = dist('common', 'decorators', 'route-controls.decorator.js');
const { RequirePermissions } = dist('common', 'decorators', 'require-permissions.decorator.js');
const { AuthorizedInHandler } = dist('common', 'decorators', 'authorized-in-handler.decorator.js');
const { PlatformAdminGuard } = dist('common', 'guards', 'platform-admin.guard.js');
const AN = await import(pathToFileURL(join(here, '..', '..', '..', 'scripts', 'lib', 'route-controls-analysis.mjs')).href);

const decorate = (decorators, target, key) => {
  if (key === undefined) { for (const d of [...decorators].reverse()) d(target); return; }
  const desc = Object.getOwnPropertyDescriptor(target.prototype, key);
  for (const d of [...decorators].reverse()) d(target.prototype, key, desc);
};
/** A controller class named `name`, one route per handler: [path, decorators]. */
function ctrl(name, classDecorators, handlers) {
  const C = { [name]: class {} }[name];
  for (const [h, [p, decs]] of Object.entries(handlers)) {
    C.prototype[h] = { [h]() { return h; } }[h];
    decorate([Get(p), ...decs], C, h);
  }
  decorate([Controller(name.toLowerCase()), ...classDecorators], C);
  return C;
}
const ALL_NONE = [D.NoStepUp(), D.NoSignedApproval(), D.ObjectScope('none')];
const perm = RequirePermissions('api_keys:read');
/** The problems of one synthetic controller (the real build's reviewed entries are stale here, and not its business). */
const problemsOf = (C) => RC.routeControlsProblems(collectRouteControls(C)).filter((x) => x.startsWith(`${C.name}.`));

// ── The pure rule ────────────────────────────────────────────────────────────
{
  const C = ctrl('PlainController', [perm], { a: ['a', []] });
  const p = problemsOf(C);
  check('a route that declares nothing is refused for each of the three', p.length === 3 && /no step-up/.test(p[0]) && /no signed approval/.test(p[1]) && /no object scope/.test(p[2]), p.join(' | '));
  check('the three "none" declarations on a route with no parameter pass', problemsOf(ctrl('NoneController', [perm, ...ALL_NONE], { a: ['a', []] })).length === 0);
  const H = ctrl('OverController', [perm, ...ALL_NONE], { a: ['a', [D.StepUp('email.relay')]], b: ['b', []] });
  const [fa, fb] = collectRouteControls(H);
  check('a handler declaration replaces the class default (handler over class)', RC.routeControls(fa).controls?.stepUp.join() === 'email.relay' && RC.routeControls(fb).controls?.stepUp.length === 0);
  check('a step-up key outside the confirm catalog is refused', problemsOf(ctrl('KeyController', [perm, ...ALL_NONE], { a: ['a', [D.StepUp('no.such.key')]] })).some((x) => /not a confirm catalog key/.test(x)));
  check('an unknown signed approval kind is refused', problemsOf(ctrl('SignController', [perm, ...ALL_NONE], { a: ['a', [D.SignedApproval('wire')]] })).some((x) => /unknown kind/.test(x)));
  check('an unknown object scope kind is refused', problemsOf(ctrl('KindController', [perm, ...ALL_NONE], { a: ['a', [D.ObjectScope('tenant')]] })).some((x) => /unknown one/.test(x)));
  check("'none' combined with another kind is refused", problemsOf(ctrl('MixController', [perm, ...ALL_NONE], { a: ['a', [D.ObjectScope('none', 'endpoint')]] })).some((x) => /cannot be combined/.test(x)));
  check("'none' on a route with :id that is not reviewed is refused", problemsOf(ctrl('IdController', [perm, ...ALL_NONE], { a: [':id', []] })).some((x) => /takes :id but declares @ObjectScope\('none'\)/.test(x)));
  check("a checked kind on a route with :id passes the bootstrap half", problemsOf(ctrl('IdOkController', [perm, ...ALL_NONE], { a: [':id', [D.ObjectScope('endpoint')]] })).length === 0);
  check("'credential' on a session route is refused", problemsOf(ctrl('CredController', [perm, ...ALL_NONE], { a: ['a', [D.ObjectScope('credential')]] })).some((x) => /does not give it/.test(x)));
  check("'own-account' on a route not reviewed as own-account is refused", problemsOf(ctrl('OwnController', [perm, ...ALL_NONE], { a: ['a', [D.ObjectScope('own-account')]] })).some((x) => /does not give it/.test(x)));
  check('a PlatformAdminGuard route must declare platform', problemsOf(ctrl('PaController', [UseGuards(PlatformAdminGuard), ...ALL_NONE], { a: ['a', []] })).some((x) => /gives object scope 'platform'/.test(x)));
  check('a PlatformAdminGuard route declaring platform passes', problemsOf(ctrl('Pa2Controller', [UseGuards(PlatformAdminGuard), D.NoStepUp(), D.NoSignedApproval(), D.ObjectScope('platform')], { a: ['a', []] })).length === 0);
  check('structural kinds follow the access form', RC.structuralKindsFor({ form: 'public', auth: 'device' }).join() === 'credential'
    && RC.structuralKindsFor({ form: 'public', auth: 'anonymous' }).length === 0
    && RC.structuralKindsFor({ form: 'in-handler', kind: 'own-account' }).join() === 'own-account'
    && RC.structuralKindsFor({ form: 'in-handler', kind: 'platform-admin' }).join() === 'platform'
    && RC.structuralKindsFor({ form: 'capability' }).length === 0);
  const reviewedNames = Object.keys(RC.OBJECT_SCOPE_NONE_ROUTES).length + Object.keys(RC.STATIC_REVIEWED).length;
  check('with no real routes, every reviewed entry is stale', RC.routeControlsProblems([]).filter((x) => /no such route exists/.test(x)).length >= reviewedNames, `${reviewedNames} entries`);
  check('every reviewed entry carries its reason', Object.values(RC.OBJECT_SCOPE_NONE_ROUTES).every((e) => e.why.length >= 20) && Object.values(RC.STATIC_REVIEWED).every((e) => e.why.length >= 20));
  const ah = ctrl('AhController', [AuthorizedInHandler('service'), ...ALL_NONE], { a: ['a', []] });
  check('route facts read the access form from §166', routeControlFacts(ah, ah.prototype.a).access.form === 'undeclared');
}

// ── The bootstrap half ───────────────────────────────────────────────────────
const discovery = (ctrls) => ({ getControllers: () => ctrls.map((metatype) => ({ metatype })) });
{
  const bad = ctrl('BadController', [perm], { a: ['a', []] });
  let threw = '';
  try { new RouteControlsInventory(discovery([bad])).onApplicationBootstrap(); } catch (e) { threw = String(e.message); }
  check('RouteControlsInventory refuses to start with an undeclared route', /Route control declarations \(§196\) refused/.test(threw) && /BadController\.a declares no step-up/.test(threw), threw.slice(0, 200));
}

// ── This build: every controller ─────────────────────────────────────────────
const idx = AN.indexDist(distDir, require);
const wrappers = AN.stepUpWrappers(idx);
const controllers = [...idx.classFile.entries()]
  .filter(([c, f]) => Reflect.getMetadata(PATH_METADATA, c) !== undefined && idx.files.get(f).text.includes('common_1.Controller)('))
  .map(([c]) => c);
const handlersOf = (C) => Object.getOwnPropertyNames(C.prototype).filter((k) => k !== 'constructor' && typeof C.prototype[k] === 'function' && Reflect.getMetadata(METHOD_METADATA, C.prototype[k]) !== undefined);
const staticProblems = () => controllers.flatMap((C) => handlersOf(C).flatMap((h) => AN.checkRouteControls(idx, wrappers, RC, C, C.prototype[h], routeControlFacts(C, C.prototype[h])).problems));
const bootProblems = () => RC.routeControlsProblems(controllers.flatMap(collectRouteControls));
const allRoutes = controllers.flatMap(collectRouteControls);
check(`this build has its controllers (${controllers.length}) and routes (${allRoutes.length})`, controllers.length >= 140 && allRoutes.length >= 800);
{
  const p = bootProblems();
  check('every route of this build declares its three controls (bootstrap half)', p.length === 0, p.slice(0, 5).join(' | '));
  const s = staticProblems();
  check('every declaration of this build equals what its handler reaches (static half)', s.length === 0, s.slice(0, 5).join(' | '));
  let log = '';
  const inv = new RouteControlsInventory(discovery(controllers));
  inv.log = { log: (m) => { log = m; } };
  inv.onApplicationBootstrap();
  if (process.env.SHOW_LOG) console.log(log);
  check('RouteControlsInventory starts on this build and logs counts per control', /^Route controls: \d+ routes, every one declared \(step-up on \d+ routes over \d+ keys, signed approval on \d+; object scope: \d+ endpoint/.test(log), log);
  const declaredKeys = new Set(allRoutes.flatMap((r) => RC.routeControls(r).controls?.stepUp ?? []));
  const missing = [...RC.STEP_UP_CATALOG].filter((k) => !declaredKeys.has(k));
  check('every confirm catalog key is declared by at least one route', missing.length === 0, missing.join(', '));
}

// ── Mutations of the real build ──────────────────────────────────────────────
const byName = (n) => controllers.find((C) => C.name === n);
// A rule group's membership is filtered by the series author's visibility.
// Keep the original checks too, even if a refactor drops both a check and its declaration.
for (const [name, handler, expected] of [
  ['EffectivePatchPolicyController', 'get', ['endpoint', 'filtered']],
  ['PatchingController', 'endpointPolicy', ['endpoint', 'filtered']],
  ['PatchingController', 'setEndpointPolicy', ['endpoint', 'filtered']],
  ['PatchingController', 'createSeries', ['endpoint', 'filtered', 'owner']],
]) {
  const route = collectRouteControls(byName(name)).find((r) => r.handler === handler);
  const scopes = route ? RC.routeControls(route).controls?.objectScope ?? [] : [];
  check(`${name}.${handler} declares patch policy checks including rule group visibility`, AN.sameSet(scopes, expected), scopes.join(', '));
}

// Worker updates now consult the visibility-filtered rule groups for this device.
// A simultaneous loss of the check and its declaration must still fail.
{
  const route = collectRouteControls(byName('EnrollmentController')).find((r) => r.handler === 'workerPoll');
  const scopes = route ? RC.routeControls(route).controls?.objectScope ?? [] : [];
  const inventory = JSON.parse(readFileSync(join(here, '../../../docs/route-inventory.json'), 'utf8')).inventory;
  const rows = inventory.filter((r) => r.controller === 'EnrollmentController' && r.handler === 'workerPoll');
  const row = rows[0];
  check('worker polling retains device, endpoint, group visibility and owner checks',
    AN.sameSet(scopes, ['credential', 'endpoint', 'filtered', 'owner']), scopes.join(', '));
  check('worker polling is a single device-authenticated POST in the inventory', rows.length === 1
    && row.method === 'POST' && row.paths.length === 1 && row.paths[0] === '/api/v1/enrollment/worker/poll'
    && row.principal === 'device' && row.publicAuth === 'device' && AN.sameSet(row.objectScope, scopes));
}

// Sending a policy for review is a session route scoped to the customer and owner.
// Pin the published inventory too, so dropping both the handler and its row fails.
{
  const route = collectRouteControls(byName('LinuxMaintenanceController')).find((r) => r.handler === 'sign');
  const scopes = route ? RC.routeControls(route).controls?.objectScope ?? [] : [];
  const inventory = JSON.parse(readFileSync(join(here, '../../../docs/route-inventory.json'), 'utf8')).inventory;
  const rows = inventory.filter((r) => r.controller === 'LinuxMaintenanceController' && r.handler === 'sign');
  const row = rows[0];
  check('Linux maintenance signer retains customer and owner checks', AN.sameSet(scopes, ['customer', 'owner']));
  check('Linux maintenance signer appears once as an authenticated policy submission', rows.length === 1
    && row.method === 'POST' && row.paths.length === 1 && row.paths[0] === '/api/v1/linux-maintenance/policies/:id/sign'
    && row.principal === 'session' && row.guards.includes('JwtAuthGuard') && row.inHandler === 'service'
    && AN.sameSet(row.objectScope, scopes));
}

/** Run `fn` with metadata `key` on a handler set to `value` (undefined: deleted), then restore it. */
function withMeta(target, key, value, fn) {
  const had = Reflect.hasOwnMetadata(key, target);
  const before = Reflect.getOwnMetadata(key, target);
  if (value === undefined) Reflect.deleteMetadata(key, target); else Reflect.defineMetadata(key, value, target);
  try { return fn(); } finally { if (had) Reflect.defineMetadata(key, before, target); else Reflect.deleteMetadata(key, target); }
}
{
  const E = byName('EmailRecipientsController');
  const out = withMeta(E.prototype.add, RC.STEP_UP_KEY, [], staticProblems);
  check('mutation: a step-up declaration removed (EmailRecipientsController.add) fails the static half', out.some((x) => /EmailRecipientsController\.add: declared step-up \[\].*undeclared: email\.recipients/.test(x)), out.join(' | '));
  const fake = withMeta(E.prototype.status, RC.STEP_UP_KEY, ['email.relay'], staticProblems);
  check('mutation: a fake step-up declared (EmailRecipientsController.status) fails the static half', fake.some((x) => /EmailRecipientsController\.status: .*declared but not found: email\.relay/.test(x)), fake.join(' | '));
  const A = byName('ActionsController');
  const signed = withMeta(A.prototype.request, RC.SIGNED_APPROVAL_KEY, [], staticProblems);
  check('mutation: a signed approval dropped (ActionsController.request) fails the static half', signed.some((x) => /ActionsController\.request: declared signed approval \[\].*undeclared: plan/.test(x)), signed.join(' | '));
  const fakeSigned = withMeta(A.prototype.catalog, RC.SIGNED_APPROVAL_KEY, ['plan'], staticProblems);
  check('mutation: a fake signed approval (ActionsController.catalog) fails the static half', fakeSigned.some((x) => /ActionsController\.catalog: .*declared but not found: plan/.test(x)), fakeSigned.join(' | '));
  const r = collectRouteControls(A).find((x) => x.handler === 'get');
  const kinds = RC.routeControls(r).controls.objectScope;
  // Replaced by another checked kind (an unreviewed 'none' on :id would stop at the bootstrap half instead).
  const dropped = withMeta(A.prototype.get, RC.OBJECT_SCOPE_KEY, kinds.filter((k) => k !== 'endpoint').length ? kinds.filter((k) => k !== 'endpoint') : ['owner'], staticProblems);
  check(`mutation: the endpoint scope check undeclared (ActionsController.get, declared ${kinds.join('+')}) fails the static half`, kinds.includes('endpoint') && dropped.some((x) => /ActionsController\.get: declared object scope .*undeclared: endpoint/.test(x)), dropped.join(' | '));
  // The bootstrap half: a declaration deleted from the handler and its class.
  const cls = E;
  const gone = withMeta(cls, RC.STEP_UP_KEY, undefined, () => withMeta(cls.prototype.status, RC.STEP_UP_KEY, undefined, bootProblems));
  check('mutation: a declaration deleted outright fails the bootstrap half', gone.some((x) => /EmailRecipientsController\.status declares no step-up/.test(x)), gone.join(' | '));
  let threw = '';
  withMeta(cls, RC.STEP_UP_KEY, undefined, () => withMeta(cls.prototype.status, RC.STEP_UP_KEY, undefined, () => {
    try { new RouteControlsInventory(discovery(controllers)).onApplicationBootstrap(); } catch (e) { threw = String(e.message); }
  }));
  check('mutation: RouteControlsInventory refuses to start the real controller set with one declaration deleted', /EmailRecipientsController\.status declares no step-up/.test(threw));
  check('after the mutations the build is clean again', staticProblems().length === 0 && bootProblems().length === 0);
}
// A reviewed difference must stay true: declaring a step-up the review says cannot happen is refused.
{
  const I = byName('IntegrationActionsController');
  const out = withMeta(I.prototype.propose, RC.STEP_UP_KEY, ['actions.direct'], bootProblems);
  check('a STATIC_REVIEWED unreachable key declared anyway is refused', out.some((x) => /IntegrationActionsController\.propose: STATIC_REVIEWED says stepUp 'actions\.direct' cannot happen/.test(x)), out.join(' | '));
}

{
  // 0.233.1: wrapper call sites are found with a literal pattern, not a regex
  // built from the wrapper names. A wrapper nested in another call's
  // arguments, a method call, and a name that only starts like a wrapper.
  const cat = new Set(['a.key', 'b.key', 'c.key']);
  const w = new Set(['fresh']);
  check('a wrapper called inside another call is found', AN.stepUpKeys("outer(this.fresh(user, 'a.key'));", w, cat).join() === 'a.key');
  check('a wrapper called as obj.method is found', AN.stepUpKeys("svc.fresh(u, 'b.key');", w, cat).join() === 'b.key');
  check('a longer name that starts like a wrapper is not one', AN.stepUpKeys("freshen(u, 'c.key');", w, cat).length === 0);
  check('a key outside the catalog is ignored', AN.stepUpKeys("fresh(u, 'z.key');", w, cat).length === 0);
}

console.log(`unit-route-controls: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  FAIL ${f}`); process.exit(1); }
