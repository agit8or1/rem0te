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
 * kind or public kind), the API-key scopes (§152), the tenant boundary and
 * where object-level authorization happens, both derived from that
 * declaration, and the step-up keys and signed approval found in the
 * handler.
 *
 * Everything but the last two is read from Nest's own decorator metadata,
 * exactly what PermissionsGuard, CapabilitiesGuard and ApiKeyAuthGuard read.
 * The step-up keys (`assertFresh(… { action: '…' })`, `stepUp.assert(req,
 * '…')`) and the signed approval (`createPlan(`) are found by reading the
 * compiled handler and the methods it calls, two calls deep through its own
 * class and its injected services. They are marked `"found": "static"`:
 * what they list is there, and a step-up deeper than that is not listed, so
 * an empty list is not evidence that a route asks for none (§62's SITE_KEYS
 * is the exact list per file).
 *
 * It refuses (exit 1) when any route declares no access, when the reviewed
 * lists name a route nothing relies on, when an API-key route declares no
 * scope, when a route reviewed as `platform-admin` shows no Platform Admin
 * check within two calls, or when the controllers it found are not the ones
 * the source declares. --check also fails when the committed file differs.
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
const STEP_UP = [/assertFresh\)?\([\s\S]{0,400}?action:\s*['"]([a-z][\w.-]*)['"]/g, /stepUp\.assert\(\s*\w+\s*,\s*['"]([a-z][\w.-]*)['"]/g];
const stepUpKeys = (text) => [...new Set(STEP_UP.flatMap((re) => [...text.matchAll(re)].map((m) => m[1])))].sort();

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
    r.objectAuthz = ['own-account', 'signed-in'].includes(r.inHandler) || r.publicAuth === 'anonymous' ? 'none needed' : a.form === 'platform-admin-guard' || r.inHandler === 'platform-admin' ? 'platform-wide' : 'in the handler or service';
    const text = reach(cls, fn, 2);
    // A route reviewed as Platform Admin only must show that check within two calls.
    if (a.form === 'in-handler' && a.kind === 'platform-admin' && !/assertPlatformAdmin\(|isPlatformAdmin\b/.test(text)) {
      problems.push(`${cls.name}.${name} is reviewed as platform-admin but no Platform Admin check was found within two calls`);
    }
    r.stepUp = { keys: stepUpKeys(text), found: 'static' };
    r.signedApproval = { required: /\bcreatePlan\(/.test(text), found: 'static' };
    routes.push(r);
  }
}
problems.push(...RA.routeAccessProblems(facts));
problems.push(...apiKeyInventoryProblems(controllers));
routes.sort((x, y) => (x.paths[0] ?? '').localeCompare(y.paths[0] ?? '') || x.method.localeCompare(y.method) || x.controller.localeCompare(y.controller) || x.handler.localeCompare(y.handler));

if (problems.length) {
  console.error(`Route inventory refused (§166):\n  - ${[...new Set(problems)].join('\n  - ')}`);
  process.exit(1);
}

const count = (k) => Object.fromEntries([...new Set(routes.map((r) => r[k] ?? '-'))].sort().map((v) => [v, routes.filter((r) => (r[k] ?? '-') === v).length]));
const doc = {
  $comment: 'Generated by scripts/gen-route-inventory.mjs from apps/api/dist (0.176, §166). Do not edit. stepUp and signedApproval are found statically, two calls deep: a listed key is there; an empty list is not evidence of none.',
  routes: routes.length,
  byAccess: count('access'),
  byPrincipal: count('principal'),
  stepUpRoutes: routes.filter((r) => r.stepUp.keys.length).length,
  signedApprovalRoutes: routes.filter((r) => r.signedApproval.required).length,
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
