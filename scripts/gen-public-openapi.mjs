#!/usr/bin/env node
/**
 * Generate docs/contracts/public-api/openapi.json, the OpenAPI 3.1 document of
 * the API-key public API (`/api/v1/pub/v1`), from the compiled code (0.121).
 *
 *   node scripts/gen-public-openapi.mjs           # write
 *   node scripts/gen-public-openapi.mjs --check   # fail on drift (CI)
 *
 * Needs `nest build` first, as gen-integration-contracts.mjs does. Nothing
 * here is a copy of the code:
 *
 *   - routes, methods, success codes, scopes, path and named query
 *     parameters come from the controller's own decorator metadata
 *     (Reflect: path, method, __httpCode__, api:scopes, __routeArguments__);
 *   - request bodies are the DTO classes' class-validator metadata, under
 *     the global ValidationPipe's whitelist + forbidNonWhitelisted;
 *   - the rate limits are common/throttling.ts's budgets and the
 *     controller's own @RateLimit, and the tracker is its @ThrottleByApiKey;
 *   - summaries, bare-@Query parameters, response shapes and the errors a
 *     service raises come from public-api/openapi-meta.ts (zod).
 *
 * It refuses a handler without an OPERATIONS entry and an entry without a
 * handler, cross-checks the metadata against the controller's source text
 * (a decorator the metadata read missed is a failure, not an omission), and
 * --check also names every route the committed document lacks or has extra.
 */
import { createRequire } from 'node:module';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const require = createRequire(path.join(root, 'apps/api/package.json'));
const dist = path.join(root, 'apps/api/dist');
const OUT = path.join(root, 'docs/contracts/public-api/openapi.json');
const CONTROLLER_SRC = path.join(root, 'apps/api/src/public-api/public-api.controller.ts');
const GLOBAL_PREFIX = '/api/v1';
const check = process.argv.includes('--check');

if (!existsSync(path.join(dist, 'public-api/public-api.controller.js'))) {
  console.error('apps/api/dist is missing: run `cd apps/api && npx nest build` first.');
  process.exit(2);
}

const { z } = require('zod');
const { getMetadataStorage } = require('class-validator');
const { PATH_METADATA, METHOD_METADATA, HTTP_CODE_METADATA, ROUTE_ARGS_METADATA, GUARDS_METADATA } = require('@nestjs/common/constants');
const { RequestMethod } = require('@nestjs/common');
const { RouteParamtypes } = require('@nestjs/common/enums/route-paramtypes.enum');
const { PublicApiController } = require(path.join(dist, 'public-api/public-api.controller.js'));
const { OPERATIONS } = require(path.join(dist, 'public-api/openapi-meta.js'));
const { API_SCOPES } = require(path.join(dist, 'apikeys/apikeys.service.js'));
const { API_SCOPES_KEY } = require(path.join(dist, 'apikeys/apikey-auth.guard.js'));
const { ApiKeyAuthGuard } = require(path.join(dist, 'apikeys/apikey-auth.guard.js'));
const T = require(path.join(dist, 'common/throttling.js'));
// 0.161 (§152): every route declares scopes or the reviewed identity-only marker.
const RP = require(path.join(dist, 'apikeys/route-policy.js'));

const problems = [];
const meta = (key, target, prop) => (prop === undefined ? Reflect.getMetadata(key, target) : Reflect.getMetadata(key, target, prop));
const toSchema = (s) => { const j = z.toJSONSchema(s, { io: 'input', unrepresentable: 'any' }); delete j.$schema; return j; };

// ── The controller ─────────────────────────────────────────────────────────
const ctrl = PublicApiController;
const proto = ctrl.prototype;
const prefix = String(meta(PATH_METADATA, ctrl));
const guards = meta(GUARDS_METADATA, ctrl) ?? [];
if (!guards.includes(ApiKeyAuthGuard)) problems.push('PublicApiController is not guarded by ApiKeyAuthGuard');
const byKey = meta(T.THROTTLE_BY_API_KEY, ctrl) === true;
if (!byKey) problems.push('PublicApiController is not marked @ThrottleByApiKey()');

const limitOf = (name, fallback, handler) => ({
  limit: meta(`THROTTLER:LIMIT${name}`, handler) ?? meta(`THROTTLER:LIMIT${name}`, ctrl) ?? fallback.limit,
  ttl: meta(`THROTTLER:TTL${name}`, handler) ?? meta(`THROTTLER:TTL${name}`, ctrl) ?? fallback.ttl,
});

const verbOf = (m) => ({ [RequestMethod.GET]: 'get', [RequestMethod.POST]: 'post', [RequestMethod.PUT]: 'put', [RequestMethod.PATCH]: 'patch', [RequestMethod.DELETE]: 'delete' })[m];
const oaPath = (p) => '/' + [GLOBAL_PREFIX, prefix, p].map((x) => String(x).replace(/^\/+|\/+$/g, '')).filter(Boolean).join('/')
  .replace(/:([A-Za-z_]\w*)/g, '{$1}');

const handlers = Object.getOwnPropertyNames(proto)
  .filter((k) => k !== 'constructor' && typeof proto[k] === 'function' && meta(METHOD_METADATA, proto[k]) !== undefined)
  .sort();

// ── DTO → JSON Schema, from class-validator's own metadata ─────────────────
function dtoSchema(cls) {
  const props = {}; const required = [];
  const ms = getMetadataStorage().getTargetValidationMetadatas(cls, '', true, false);
  const byProp = new Map();
  for (const m of ms) { if (!byProp.has(m.propertyName)) byProp.set(m.propertyName, []); byProp.get(m.propertyName).push(m); }
  for (const [prop, list] of [...byProp].sort(([a], [b]) => a.localeCompare(b))) {
    const names = new Set(list.map((m) => m.name));
    let item = {};
    const each = (m) => m.each === true;
    const one = list.filter((m) => !each(m)); const inner = list.filter(each);
    const apply = (target, ms2) => {
      for (const m of ms2) {
        switch (m.name) {
          case 'isString': target.type = 'string'; break;
          case 'isEmail': target.type = 'string'; target.format = 'email'; break;
          case 'isInt': target.type = 'integer'; break;
          case 'isIn': target.enum = [...m.constraints[0]]; if (target.enum.every((v) => typeof v === 'string')) target.type = 'string'; break;
          case 'isLength': target.minLength = m.constraints[0]; if (m.constraints[1] !== undefined) target.maxLength = m.constraints[1]; break;
          case 'min': target.minimum = m.constraints[0]; break;
          case 'max': target.maximum = m.constraints[0]; break;
          case 'isArray': case 'isOptional': break;
          default: problems.push(`${cls.name}.${prop}: no OpenAPI mapping for @${m.name} — add one to gen-public-openapi.mjs`);
        }
      }
    };
    if (names.has('isArray')) {
      const items = {}; apply(items, inner); item = { type: 'array', items };
      apply(item, one.filter((m) => m.name !== 'isArray'));
    } else apply(item, one);
    props[prop] = item;
    if (!names.has('isOptional')) required.push(prop);
  }
  return { type: 'object', properties: props, ...(required.length ? { required } : {}), additionalProperties: false };
}

// ── Static cross-check against the controller's source text ────────────────
const src = readFileSync(CONTROLLER_SRC, 'utf8');
const srcRoutes = [...src.matchAll(/@(Get|Post|Put|Patch|Delete)\(([^)]*)\)\s*\n(?:\s*@[^\n]*\n)*\s*async (\w+)\(/g)]
  .map((m) => ({ verb: m[1].toLowerCase(), paths: [...m[2].matchAll(/'([^']*)'/g)].map((x) => x[1]), handler: m[3] }));
const srcVerbCount = (src.match(/^\s*@(Get|Post|Put|Patch|Delete)\(/gm) ?? []).length;
if (srcRoutes.length !== srcVerbCount) problems.push(`source: ${srcVerbCount} verb decorators but ${srcRoutes.length} parsed handlers`);
if (JSON.stringify(srcRoutes.map((r) => r.handler).sort()) !== JSON.stringify(handlers)) {
  problems.push(`source handlers [${srcRoutes.map((r) => r.handler).sort()}] ≠ metadata handlers [${handlers}]`);
}

// ── Build ───────────────────────────────────────────────────────────────────
const burst = (h) => limitOf(T.THROTTLER_BURST, T.BURST_DEFAULT, h);
const main = (h) => limitOf(T.THROTTLER_MAIN, T.MAIN_DEFAULT, h);
const HEADER_NAMES = [T.THROTTLER_BURST, T.THROTTLER_MAIN].flatMap((name) => [
  [`X-RateLimit-Limit-${name}`, `Requests allowed in the ${name} window (the operation's x-rate-limit)`],
  [`X-RateLimit-Remaining-${name}`, `Requests left in the ${name} window`],
  [`X-RateLimit-Reset-${name}`, `Seconds until the ${name} window resets`],
]);
const rateHeaders = () => Object.fromEntries(HEADER_NAMES.map(([n]) => [n, { $ref: `#/components/headers/${n}` }]));
const err = (description) => ({ description, content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } });

const paths = {};
const seenMeta = new Set();
const srcByHandler = new Map(srcRoutes.map((r) => [r.handler, r]));
for (const h of handlers) {
  const fn = proto[h];
  const op = OPERATIONS[h];
  if (!op) { problems.push(`handler ${h} has no OPERATIONS entry in public-api/openapi-meta.ts`); continue; }
  seenMeta.add(h);
  const verb = verbOf(meta(METHOD_METADATA, fn));
  const routePaths = [meta(PATH_METADATA, fn)].flat().map(String);
  const s = srcByHandler.get(h);
  if (s && (s.verb !== verb || JSON.stringify(s.paths.length ? s.paths : ['/']) !== JSON.stringify(routePaths))) {
    problems.push(`${h}: source says ${s.verb} [${s.paths}], metadata ${verb} [${routePaths}]`);
  }
  const success = String(meta(HTTP_CODE_METADATA, fn) ?? (verb === 'post' ? 201 : 200));
  const scopes = meta(API_SCOPES_KEY, fn) ?? meta(API_SCOPES_KEY, ctrl) ?? [];
  for (const sc of scopes) if (!API_SCOPES.includes(sc)) problems.push(`${h}: scope ${sc} is not in API_SCOPES`);
  const access = RP.routeAccess({ controller: ctrl.name, handler: h, scopes: meta(API_SCOPES_KEY, fn) ?? meta(API_SCOPES_KEY, ctrl), identityOnly: meta(RP.API_IDENTITY_ONLY_KEY, fn) }, API_SCOPES);
  if (access.kind === 'undeclared') problems.push(`${h}: ${access.why} (§152: deny by default)`);
  const identityOnly = access.kind === 'identity';
  const argTypes = Object.entries(meta(ROUTE_ARGS_METADATA, ctrl, h) ?? {}).map(([k, v]) => ({ type: Number(k.split(':')[0]), ...v }));
  const paramTypes = meta('design:paramtypes', proto, h) ?? [];

  const parameters = [];
  for (const a of argTypes.sort((x, y) => x.index - y.index)) {
    if (a.type === RouteParamtypes.PARAM && a.data) {
      parameters.push({ name: a.data, in: 'path', required: true, schema: { type: 'string' }, description: 'Record id' });
    } else if (a.type === RouteParamtypes.QUERY && a.data) {
      parameters.push({ name: a.data, in: 'query', required: false, schema: { type: 'string' } });
    } else if (a.type === RouteParamtypes.QUERY && !a.data) {
      if (!op.query) problems.push(`${h} takes a bare @Query() but its OPERATIONS entry lists no query parameters`);
      for (const [name, q] of Object.entries(op.query ?? {})) {
        parameters.push({ name, in: 'query', required: false, description: q.description, schema: toSchema(q.schema) });
      }
      // Every key the controller reads off the bare query must be documented, and nothing else.
      const body = src.slice(src.indexOf(`async ${h}(`), src.indexOf('\n  }\n', src.indexOf(`async ${h}(`)));
      const read = [...new Set([...body.matchAll(/\bq\.(\w+)/g)].map((m) => m[1]))].sort();
      const documented = Object.keys(op.query ?? {}).sort();
      if (JSON.stringify(read) !== JSON.stringify(documented)) problems.push(`${h}: the controller reads q.[${read}] but OPERATIONS documents [${documented}]`);
    }
  }
  let requestBody;
  const bodyArg = argTypes.find((a) => a.type === RouteParamtypes.BODY);
  if (bodyArg) {
    const cls = paramTypes[bodyArg.index];
    if (!cls || cls === Object) problems.push(`${h}: @Body() has no DTO class`);
    else requestBody = { required: true, content: { 'application/json': { schema: { $ref: `#/components/schemas/${cls.name}` } } } };
  }

  const b = burst(fn), m = main(fn);
  const responses = {
    [success]: { description: 'Success', headers: rateHeaders(fn), content: { 'application/json': { schema: toSchema(op.response) } } },
  };
  if (requestBody || op.errors?.['400']) responses['400'] = err(op.errors?.['400'] ?? 'Validation: a field is missing, malformed, or not in the schema');
  responses['401'] = err('No key, a malformed, unknown, revoked or expired key, or the key lacks the route\'s scope (`Missing required scopes: …`)');
  if (op.errors?.['403']) responses['403'] = err(op.errors['403']);
  if (parameters.some((p) => p.in === 'path') || op.errors?.['404']) responses['404'] = err(op.errors?.['404'] ?? 'Not found, or not the key\'s business');
  if (op.errors?.['409']) responses['409'] = err(op.errors['409']);
  responses['429'] = {
    ...err(`Over ${b.limit} requests a second or ${m.limit} a minute on this route, counted per key`),
    headers: {
      [`Retry-After-${T.THROTTLER_BURST}`]: { description: 'Seconds until the burst window lets requests through', schema: { type: 'integer' } },
      [`Retry-After-${T.THROTTLER_MAIN}`]: { description: 'Seconds until the per-minute window lets requests through', schema: { type: 'integer' } },
    },
  };

  for (const rp of routePaths) {
    const p = oaPath(rp);
    paths[p] ??= {};
    if (paths[p][verb]) problems.push(`${verb.toUpperCase()} ${p} is declared twice`);
    const alias = routePaths.length > 1 && rp !== routePaths[0];
    paths[p][verb] = {
      operationId: alias ? `${h}_${rp.split('/')[0]}` : h,
      summary: op.summary,
      ...(op.description || alias ? { description: [op.description, alias ? `Alias of \`${oaPath(routePaths[0])}\`, kept for integrations built against 0.6/0.7.` : null].filter(Boolean).join('\n\n') } : {}),
      ...(alias ? { deprecated: true } : {}),
      tags: [rp.split('/')[0] === 'companies' ? 'businesses' : rp.split('/')[0]],
      security: [{ apiKey: [...scopes] }],
      'x-required-scopes': [...scopes],
      ...(identityOnly ? { 'x-identity-only': RP.IDENTITY_ONLY_ROUTES[`${ctrl.name}.${h}`] } : {}),
      'x-rate-limit': { tracker: byKey ? 'api-key' : 'address', burst: b, main: m },
      ...(parameters.length ? { parameters } : {}),
      ...(requestBody ? { requestBody } : {}),
      responses,
    };
  }
}
for (const k of Object.keys(OPERATIONS)) if (!seenMeta.has(k)) problems.push(`OPERATIONS.${k} names no handler on PublicApiController`);

const schemas = {
  Error: {
    type: 'object',
    required: ['success', 'statusCode', 'code', 'message', 'path', 'timestamp'],
    properties: {
      success: { const: false }, statusCode: { type: 'integer' },
      code: { type: 'string', description: 'UNAUTHORIZED, FORBIDDEN, NOT_FOUND, TOO_MANY_REQUESTS, BAD_REQUEST, CONFLICT, or a route-specific code' },
      message: { type: 'string' }, path: { type: 'string' }, timestamp: { type: 'string', format: 'date-time' },
    },
  },
};
for (const h of handlers) {
  const bodyArg = Object.entries(meta(ROUTE_ARGS_METADATA, ctrl, h) ?? {}).find(([k]) => Number(k.split(':')[0]) === RouteParamtypes.BODY);
  if (!bodyArg) continue;
  const cls = (meta('design:paramtypes', proto, h) ?? [])[bodyArg[1].index];
  if (cls && cls !== Object) schemas[cls.name] = dtoSchema(cls);
}

const used = new Set(handlers.flatMap((h) => meta(API_SCOPES_KEY, proto[h]) ?? []));
const reserved = API_SCOPES.filter((s) => !used.has(s));
const doc = {
  openapi: '3.1.0',
  info: {
    title: 'Rem0te public API',
    version: 'v1',
    description: [
      'The API-key surface for RMM and PSA integrations. Generated from the compiled controller, DTOs and',
      '`public-api/openapi-meta.ts` by `scripts/gen-public-openapi.mjs`; do not edit by hand. The guide is',
      '`docs/PUBLIC-API.md`.',
      '',
      `Rate limits are counted per API key, not per client address: ${T.BURST_DEFAULT.limit} requests a second and`,
      `${T.MAIN_DEFAULT.limit} a minute on each route. A request with no key, or one the server does not know, is counted by address.`,
      '',
      `Scopes that no route requires yet, reserved: ${reserved.map((s) => `\`${s}\``).join(', ')}. A key may hold them; they grant nothing today.`,
    ].join('\n'),
  },
  servers: [{ url: 'https://{host}', variables: { host: { default: 'rem0te.example.com' } } }],
  security: [{ apiKey: [] }],
  tags: [...new Set(Object.values(paths).flatMap((v) => Object.values(v).flatMap((o) => o.tags)))].sort().map((name) => ({ name })),
  paths: Object.fromEntries(Object.entries(paths).sort(([a], [b]) => a.localeCompare(b))),
  components: {
    securitySchemes: {
      apiKey: {
        type: 'http', scheme: 'bearer', bearerFormat: 'rk_<48 hex>',
        description: 'An API key from Settings → API keys, bound to one customer. Each operation lists the scopes it needs in its security requirement and in `x-required-scopes`; a missing scope is 401.',
      },
    },
    headers: Object.fromEntries(HEADER_NAMES.map(([n, description]) => [n, { description, schema: { type: 'integer' } }])),
    schemas,
  },
  'x-api-scopes': { all: [...API_SCOPES], reserved },
};
const text = JSON.stringify(doc, null, 2) + '\n';

if (problems.length) {
  console.error(`✗ ${problems.length} problem(s):\n  ${problems.join('\n  ')}`);
  process.exit(1);
}
const routes = (d) => Object.entries(d.paths ?? {}).flatMap(([p, ops]) => Object.keys(ops).map((v) => `${v.toUpperCase()} ${p}`)).sort();
if (check) {
  if (!existsSync(OUT)) { console.error(`✗ ${path.relative(root, OUT)} is missing: run node scripts/gen-public-openapi.mjs`); process.exit(1); }
  const committed = JSON.parse(readFileSync(OUT, 'utf8'));
  const want = routes(doc), have = routes(committed);
  const missing = want.filter((r) => !have.includes(r)), extra = have.filter((r) => !want.includes(r));
  if (missing.length) console.error(`✗ routes the controller has and the document lacks:\n  ${missing.join('\n  ')}`);
  if (extra.length) console.error(`✗ routes in the document the controller does not have:\n  ${extra.join('\n  ')}`);
  if (readFileSync(OUT, 'utf8') !== text) {
    console.error(`✗ drift: ${path.relative(root, OUT)} differs from the code. Run node scripts/gen-public-openapi.mjs`);
    process.exit(1);
  }
  console.log(`✓ ${path.relative(root, OUT)}: ${want.length} operations, in step with the controller`);
} else {
  mkdirSync(path.dirname(OUT), { recursive: true });
  writeFileSync(OUT, text);
  console.log(`wrote ${path.relative(root, OUT)}: ${routes(doc).length} operations`);
}
