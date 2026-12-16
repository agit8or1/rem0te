#!/usr/bin/env node
/**
 * Generate docs/route-inventory.json, the authorization inventory of every
 * route the API serves (0.176, §166, sec.route-inventory), from the compiled
 * code.
 *
 *   node scripts/gen-route-inventory.mjs           # write
 *   node scripts/gen-route-inventory.mjs --check   # fail on drift (CI)
 *
 * Needs `nest build` first. One line per route: its method and path, the
 * controller and handler, the guards on it, the principal it admits
 * (`session`, `machine`, `peer`, `device`, `token`, `signature`, `sign-in`,
 * `anonymous`), how access is declared (common/route-access.ts's form, and
 * the permissions, capabilities, Platform Admin guard, reviewed in-handler
 * kind or public kind), the API-key scopes (§152), the tenant boundary
 * (derived from that declaration), and (0.203, §196) the route's declared
 * step-up keys, signed approval and object scope (common/route-controls.ts).
 *
 * All of it is read from Nest's own decorator metadata, exactly what
 * PermissionsGuard, CapabilitiesGuard, ApiKeyAuthGuard and the two
 * bootstrap inventories read. 0.203: the three control declarations are
 * then checked against the compiled code. scripts/lib/route-controls-
 * analysis.mjs follows each handler's calls through its class, its
 * injected services and the API's own functions, and what it finds must
 * equal what the route declares, apart from the reviewed differences in
 * STATIC_REVIEWED. §196 names what that reading cannot see.
 *
 * It refuses (exit 1) when any route declares no access, when the reviewed
 * lists name a route nothing relies on, when an API-key route declares no
 * scope, when a route reviewed as `platform-admin` shows no Platform Admin
 * check within two calls, when a route's control declarations are missing,
 * malformed or differ from what its code reaches, or when the controllers
 * it found are not the ones the source declares. --check also fails when
 * the committed file differs.
 */
import { createRequire } from 'node:module';
import { existsSync, readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(path.join(root, 'apps/api/package.json'));
const dist = path.join(root, 'apps/api/dist');
const src = path.join(root, 'apps/api/src');
const OUT = path.join(root, 'docs/route-inventory.json');
const GLOBAL_PREFIX = 'api/v1';
const check = process.argv.includes('--check');

if (!existsSync(path.join(dist, 'common/route-access.js'))) {
  console.error('apps/api/dist is missing or older than 0.176: run `cd apps/api && npx nest build` first.');
  process.exit(2);
}
require('reflect-metadata');
const { PATH_METADATA, METHOD_METADATA, GUARDS_METADATA } = require('@nestjs/common/constants');
const { RequestMethod } = require('@nestjs/common');
const RA = require(path.join(dist, 'common/route-access.js'));
const { routeAccessFacts } = require(path.join(dist, 'common/route-access-facts.js'));
const { PERMISSIONS_KEY } = require(path.join(dist, 'common/decorators/require-permissions.decorator.js'));
const { CAPABILITIES_KEY } = require(path.join(dist, 'common/decorators/require-capability.decorator.js'));
const { API_SCOPES_KEY } = require(path.join(dist, 'apikeys/apikey-auth.guard.js'));
const { apiKeyInventoryProblems } = require(path.join(dist, 'apikeys/route-inventory.js'));
const RP = require(path.join(dist, 'apikeys/route-policy.js'));
const RC = require(path.join(dist, 'common/route-controls.js'));
const { routeControlFacts } = require(path.join(dist, 'common/route-controls-inventory.js'));
const AN = await import('./lib/route-controls-analysis.mjs');

const walk = (dir, test) => readdirSync(dir).flatMap((e) => {
  const f = path.join(dir, e);
  return statSync(f).isDirectory() ? walk(f, test) : test(f) ? [f] : [];
});

// Every controller class in dist: an exported class carrying Nest's path metadata.
const controllers = [];
for (const f of walk(dist, (f) => f.endsWith('.js'))) {
  const text = readFileSync(f, 'utf8');
  if (!text.includes('common_1.Controller)(')) continue;
  const mod = require(f);
  for (const v of Object.values(mod)) {
    if (typeof v === 'function' && Reflect.getMetadata(PATH_METADATA, v) !== undefined && !controllers.includes(v)) controllers.push(v);
  }
}
// The source's own count: one per `@Controller(` decorator line.
const declared = walk(src, (f) => f.endsWith('.ts')).flatMap((f) => [...readFileSync(f, 'utf8').matchAll(/^@Controller\(/gm)].map(() => f));
const problems = [];
if (controllers.length !== declared.length) {
  problems.push(`found ${controllers.length} controller classes in dist but the source declares ${declared.length}: rebuild, or a controller is not exported`);
}

const meta = (key, target) => Reflect.getMetadata(key, target);
const guardsOf = (t) => (meta(GUARDS_METADATA, t) ?? []).map((g) => (typeof g === 'function' ? g.name : String(g?.constructor?.name ?? g)));
const asList = (v) => (v === undefined ? [] : Array.isArray(v) ? v : [v]);
const joinPath = (...parts) => '/' + parts.map((p) => String(p ?? '').replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/');

/** `this.<prop>` → the injected class, from the compiled constructor and its param types. */
function injected(cls) {
  const out = new Map();
  const types = meta('design:paramtypes', cls) ?? [];
  const ctor = String(cls.prototype.constructor);
  const params = (ctor.match(/constructor\s*\(([^)]*)\)/)?.[1] ?? '').split(',').map((s) => s.trim()).filter(Boolean);
  for (const m of ctor.matchAll(/this\.(\w+)\s*=\s*(\w+);/g)) {
    const i = params.indexOf(m[2]);
    if (i >= 0 && typeof types[i] === 'function') out.set(m[1], types[i]);
  }
  return out;
}
const methodOf = (cls, name) => {
  for (let p = cls?.prototype; p && p !== Object.prototype; p = Object.getPrototypeOf(p)) {
    const d = Object.getOwnPropertyDescriptor(p, name);
    if (d && typeof d.value === 'function') return d.value;
  }
  return undefined;
};
/** The text of a method and of what it calls, `depth` calls deep, through its own class and its injected services. */
function reach(cls, fn, depth, seen = new Set()) {
  const key = `${cls?.name}.${fn?.name}`;
  if (!fn || seen.has(key)) return '';
  seen.add(key);
  const text = String(fn);
  if (depth === 0) return text;
  const deps = injected(cls);
  let out = text;
  for (const m of text.matchAll(/this\.(\w+)\.(\w+)\(/g)) {
    const svc = deps.get(m[1]);
    if (svc) out += '\n' + reach(svc, methodOf(svc, m[2]), depth - 1, seen);
  }
  for (const m of text.matchAll(/this\.(\w+)\(/g)) out += '\n' + reach(cls, methodOf(cls, m[1]), depth - 1, seen);
  return out;
}

// 0.203 (§196): what each handler reaches, for the control declarations.
const idx = AN.indexDist(dist, require);
const wrappers = AN.stepUpWrappers(idx);
/** Declared vs found for one route (scripts/lib/route-controls-analysis.mjs). */
const controlProblems = (cls, fn, rc) => AN.checkRouteControls(idx, wrappers, RC, cls, fn, rc);

const BOUNDARY = {
  permissions: 'the caller\'s business (resolveScope in the handler)',
  capability: 'the caller\'s grants (scope and visibility in the service)',
  'platform-admin-guard': 'platform (Platform Admin only)',
};
const IN_HANDLER_BOUNDARY = {
  service: 'the caller\'s scope, decided in the service',
  'platform-admin': 'platform (Platform Admin only, asserted in the handler)',
  'own-account': 'the caller\'s own account',
  'signed-in': 'none: it reads nothing scoped to a customer',
};
const PUBLIC_BOUNDARY = {
  'api-key': 'the key\'s business (the key row, §152)',
  'peer-signature': 'the peer\'s mapped customers (§5)',
  device: 'the authenticated computer',
  token: 'what the token names',
  signature: 'what the signed message names',
  'sign-in': 'the account signing in',
  anonymous: 'none: it serves only what is public by design',
};
const PRINCIPAL = { 'api-key': 'machine', 'peer-signature': 'peer', device: 'device', token: 'token', signature: 'signature', 'sign-in': 'sign-in', anonymous: 'anonymous' };

const routes = [];
const facts = [];
const controlFacts = [];
for (const cls of controllers) {
  const prefixes = asList(meta(PATH_METADATA, cls));
  const proto = cls.prototype;
  for (const name of Object.getOwnPropertyNames(proto)) {
    const fn = proto[name];
    if (name === 'constructor' || typeof fn !== 'function' || meta(METHOD_METADATA, fn) === undefined) continue;
    const f = routeAccessFacts(cls, fn);
    facts.push(f);
    const a = RA.routeAccess(f);
    const method = RequestMethod[meta(METHOD_METADATA, fn)];
    const paths = prefixes.flatMap((pre) => asList(meta(PATH_METADATA, fn)).map((p) => {
      const outside = String(pre ?? '').replace(/^\/+/, '').startsWith('api/');
      return joinPath(outside ? '' : GLOBAL_PREFIX, pre, p);
    }));
    const r = {
      method, paths, controller: cls.name, handler: name,
      guards: [...new Set([...guardsOf(cls), ...guardsOf(fn)])].sort(),
      principal: a.form === 'public' ? PRINCIPAL[a.auth] : 'session',
      access: a.form,
    };
    if (a.form === 'undeclared') r.problem = a.why;
    if (a.form === 'permissions') r.permissions = asList(meta(PERMISSIONS_KEY, fn) ?? meta(PERMISSIONS_KEY, cls));
    if (a.form === 'capability') r.capabilities = asList(meta(CAPABILITIES_KEY, fn) ?? meta(CAPABILITIES_KEY, cls));
    if (a.form === 'in-handler') r.inHandler = a.kind;
    if (a.form === 'public') r.publicAuth = a.auth;
    if (a.form === 'public' && a.auth === 'api-key') {
      const scopes = meta(API_SCOPES_KEY, fn) ?? meta(API_SCOPES_KEY, cls);
      r.apiScopes = scopes ? asList(scopes) : [];
      if (RP.IDENTITY_ONLY_ROUTES[`${cls.name}.${name}`] !== undefined) r.identityOnly = true;
    }
    r.tenantBoundary = a.form === 'in-handler' ? IN_HANDLER_BOUNDARY[a.kind] : a.form === 'public' ? PUBLIC_BOUNDARY[a.auth] : BOUNDARY[a.form] ?? 'undeclared';
    const text = reach(cls, fn, 2);
    // A route reviewed as Platform Admin only must show that check within two calls.
    if (a.form === 'in-handler' && a.kind === 'platform-admin' && !/assertPlatformAdmin\(|isPlatformAdmin\b/.test(text)) {
      problems.push(`${cls.name}.${name} is reviewed as platform-admin but no Platform Admin check was found within two calls`);
    }
    // 0.203 (§196): the declared controls, checked against what the code reaches.
    const rc = routeControlFacts(cls, fn);
    controlFacts.push(rc);
    const c = RC.routeControls(rc);
    problems.push(...controlProblems(cls, fn, rc).problems);
    r.stepUp = c.ok ? c.controls.stepUp : null;
    r.signedApproval = c.ok ? c.controls.signedApproval : null;
    r.objectScope = c.ok ? c.controls.objectScope : null;
    routes.push(r);
  }
}
problems.push(...RA.routeAccessProblems(facts));
problems.push(...apiKeyInventoryProblems(controllers));
problems.push(...RC.routeControlsProblems(controlFacts));
routes.sort((x, y) => (x.paths[0] ?? '').localeCompare(y.paths[0] ?? '') || x.method.localeCompare(y.method) || x.controller.localeCompare(y.controller) || x.handler.localeCompare(y.handler));

if (problems.length) {
  console.error(`Route inventory refused (§166):\n  - ${[...new Set(problems)].join('\n  - ')}`);
  process.exit(1);
}

const count = (k) => Object.fromEntries([...new Set(routes.map((r) => r[k] ?? '-'))].sort().map((v) => [v, routes.filter((r) => (r[k] ?? '-') === v).length]));
const doc = {
  $comment: 'Generated by scripts/gen-route-inventory.mjs from apps/api/dist (0.176, §166). Do not edit. stepUp, signedApproval and objectScope are each route\'s declarations (0.203, §196), checked against what its compiled code reaches; docs/security-invariants.md §196 names what that check cannot see.',
  routes: routes.length,
  byAccess: count('access'),
  byPrincipal: count('principal'),
  stepUpRoutes: routes.filter((r) => r.stepUp.length).length,
  signedApprovalRoutes: routes.filter((r) => r.signedApproval.length).length,
  byObjectScope: Object.fromEntries(RC.OBJECT_SCOPE_KINDS.map((k) => [k, routes.filter((r) => r.objectScope.includes(k)).length])),
};
const head = JSON.stringify(doc, null, 2).replace(/\n}$/, '');
const text = `${head},\n  "inventory": [\n${routes.map((r) => `    ${JSON.stringify(r)}`).join(',\n')}\n  ]\n}\n`;

if (check) {
  const have = existsSync(OUT) ? readFileSync(OUT, 'utf8') : '';
  if (have !== text) {
    const was = new Set((have.match(/^ {4}\{.*\}/gm) ?? []).map((l) => l.trim()));
    const now = new Set(text.match(/^ {4}\{.*\}/gm).map((l) => l.trim()));
    const lacks = [...now].filter((l) => !was.has(l)).slice(0, 10);
    const extra = [...was].filter((l) => !now.has(l)).slice(0, 10);
    console.error('docs/route-inventory.json is out of date: run `node scripts/gen-route-inventory.mjs`.');
    for (const l of lacks) console.error(`  + ${l.slice(0, 200)}`);
    for (const l of extra) console.error(`  - ${l.slice(0, 200)}`);
    process.exit(1);
  }
  console.log(`docs/route-inventory.json is current: ${routes.length} routes, every one declared.`);
} else {
  writeFileSync(OUT, text);
  console.log(`Wrote docs/route-inventory.json: ${routes.length} routes (${Object.entries(doc.byAccess).map(([k, v]) => `${v} ${k}`).join(', ')}).`);
}
