#!/usr/bin/env node
// Strict boolean body fields (0.233.7, §309), against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-strict-boolean.mjs
//
// The global ValidationPipe (main.ts) runs with transform and implicit
// conversion, which turns every non-empty string into `true` for a property
// typed `boolean` before `@IsBoolean()` sees it. `@StrictBoolean()`
// (common/strict-boolean.ts) reads the field back from the untouched source.
//
// This proves, with the real ValidationPipe built with main.ts's options:
//   - the control: a plain `@IsBoolean()` field typed boolean still turns the
//     string "false" into true here, so the pipe really converts;
//   - `@StrictBoolean()` refuses every non-boolean (strings "true" and "false"
//     included) and passes JSON true and false through unchanged, whichever
//     order the decorators are written in, with `@IsOptional()` and
//     `@ValidateIf()` keeping their meaning;
//   - every `@StrictBoolean()` field in the compiled API (51 in 0.299.2) is
//     typed boolean and behaves that way: "false", "0", 0 and "true" refused,
//     false and true accepted as booleans.
// No database, no network.

import { join, dirname, relative } from 'node:path';
import { readFileSync, readdirSync, statSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const API = join(here, '..');
const DIST = join(API, 'dist');
// Resolve the libraries from dist, so the test sees the same class-validator
// and class-transformer instances (and metadata storage) as the compiled DTOs.
const require = createRequire(join(DIST, 'main.js'));
require('reflect-metadata');
const { ValidationPipe, BadRequestException } = require('@nestjs/common');
const cv = require('class-validator');
const { StrictBoolean } = require(join(DIST, 'common', 'strict-boolean.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const section = (t) => console.log(`\n${t}`);

// main.ts's options, read from main.ts so the two cannot drift apart unseen.
const mainSrc = readFileSync(join(API, 'src', 'main.ts'), 'utf8');
const pipeBlock = mainSrc.match(/new ValidationPipe\(\{([\s\S]*?)\}\),\s*\);/)?.[1] ?? '';
check('main.ts builds the global pipe with whitelist, forbidNonWhitelisted, transform and implicit conversion',
  /whitelist: true,/.test(pipeBlock) && /forbidNonWhitelisted: true,/.test(pipeBlock) && /transform: true,/.test(pipeBlock)
    && /transformOptions: \{ enableImplicitConversion: true \}/.test(pipeBlock), pipeBlock.trim().slice(0, 200));
const pipe = new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true, transformOptions: { enableImplicitConversion: true } });

/** Run a body through the pipe: { ok, value } or { ok: false, messages }. */
async function run(metatype, body) {
  try { return { ok: true, value: await pipe.transform(body, { type: 'body', metatype, data: '' }) }; }
  catch (e) {
    if (!(e instanceof BadRequestException)) throw e;
    const m = e.getResponse()?.message;
    return { ok: false, messages: Array.isArray(m) ? m : [String(m)] };
  }
}
const fieldRefused = (r, field) => !r.ok && r.messages.some((m) => m.startsWith(`${field} must be a boolean value`));
const fieldClean = (r, field) => r.ok || !r.messages.some((m) => m.startsWith(`${field} `));

/** A DTO class built at runtime, as tsc would emit it (design:type Boolean). */
const runtime = new Set();
function dto(decorators, { type = Boolean } = {}) {
  class D {}
  runtime.add(D);
  Reflect.decorate([...decorators, Reflect.metadata('design:type', type)], D.prototype, 'flag', undefined);
  return D;
}

const NOT_BOOLEANS = [
  ['the string "false"', 'false'], ['the string "true"', 'true'], ['the string "0"', '0'], ['the string "1"', '1'],
  ['an empty string', ''], ['the number 0', 0], ['the number 1', 1], ['an object', {}], ['an array', []], ['the string "no"', 'no'],
];

section('The control: implicit conversion is on in this pipe');
{
  const Plain = dto([cv.IsBoolean()]);
  const r = await run(Plain, { flag: 'false' });
  check('a plain @IsBoolean() field typed boolean turns the string "false" into true (what 0.233.6 did)', r.ok && r.value.flag === true, JSON.stringify(r));
  const z = await run(Plain, { flag: '0' });
  check('…and the string "0" into true', z.ok && z.value.flag === true, JSON.stringify(z));
}

section('@StrictBoolean() wins over implicit conversion, in either order');
for (const [label, decorators] of [
  ['@StrictBoolean() alone', [StrictBoolean()]],
  ['@IsOptional() @StrictBoolean()', [cv.IsOptional(), StrictBoolean()]],
  ['@StrictBoolean() @IsOptional()', [StrictBoolean(), cv.IsOptional()]],
]) {
  const D = dto(decorators);
  for (const [what, v] of NOT_BOOLEANS) {
    const r = await run(D, { flag: v });
    check(`${label}: ${what} is refused with 400`, fieldRefused(r, 'flag'), JSON.stringify(r));
  }
  for (const v of [true, false]) {
    const r = await run(D, { flag: v });
    check(`${label}: JSON ${v} passes through as the boolean ${v}`, r.ok && r.value.flag === v && typeof r.value.flag === 'boolean', JSON.stringify(r));
  }
}
{
  const Req = dto([StrictBoolean()]);
  check('required: an absent field is refused', fieldRefused(await run(Req, {}), 'flag'));
  check('required: null is refused', fieldRefused(await run(Req, { flag: null }), 'flag'));
  const Opt = dto([cv.IsOptional(), StrictBoolean()]);
  const a = await run(Opt, {});
  check('optional: an absent field passes and stays absent', a.ok && a.value.flag === undefined, JSON.stringify(a));
  const n = await run(Opt, { flag: null });
  check('optional: null passes as null, as @IsOptional() always allowed', n.ok && n.value.flag === null, JSON.stringify(n));
  const VI = dto([cv.ValidateIf((_o, v) => v !== null), StrictBoolean()], { type: Object });
  const vn = await run(VI, { flag: null });
  check('@ValidateIf(v !== null): null still means "clear"', vn.ok && vn.value.flag === null, JSON.stringify(vn));
  check('@ValidateIf(v !== null): the string "false" is refused', fieldRefused(await run(VI, { flag: 'false' }), 'flag'));
  const VB = dto([cv.ValidateIf((_o, v) => v !== null), StrictBoolean()]);
  check('@ValidateIf with design:type Boolean: the string "false" is refused', fieldRefused(await run(VB, { flag: 'false' }), 'flag'));
  check('whitelisting is unchanged: an unknown field is still refused', !(await run(Opt, { flag: true, extra: 1 })).ok);
}

section('Every @StrictBoolean() field in the compiled API');
// The source files that use it, and their compiled modules.
const SRC = join(API, 'src');
const walk = (d) => readdirSync(d).flatMap((n) => { const p = join(d, n); return statSync(p).isDirectory() ? walk(p) : [p]; });
const users = walk(SRC).filter((f) => f.endsWith('.ts') && !f.endsWith('strict-boolean.ts') && readFileSync(f, 'utf8').includes('@StrictBoolean('));
const sourceCount = users.reduce((n, f) => n + (readFileSync(f, 'utf8').match(/@StrictBoolean\(/g) ?? []).length, 0);
for (const f of users) require(join(DIST, relative(SRC, f).replace(/\.ts$/, '.js')));
// class-validator's own record of every isBoolean constraint, from those modules.
const storage = cv.getMetadataStorage();
const all = [...storage.validationMetadatas.values()].flat();
const fields = all.filter((m) => m.name === 'isBoolean' && typeof m.target === 'function' && !runtime.has(m.target));
const seen = new Map();
for (const m of fields) seen.set(`${m.target.name}.${m.propertyName}`, m);
check(`the compiled API has ${sourceCount} @StrictBoolean() fields, and class-validator sees each one`, seen.size === sourceCount && sourceCount === 51, `${seen.size} seen, ${sourceCount} in source`);
for (const name of ['AddDto.allowPrivate', 'IdentityDto.allowPrivate', 'DecideDto.approve', 'ApproveDto.sasConfirmed', 'AutoRotateDto.autoRotate']) {
  check(`Connect field ${name} is covered by the compiled validation tests`, seen.has(name));
}
for (const [name, m] of seen) {
  const T = m.target, p = m.propertyName;
  const type = Reflect.getMetadata('design:type', T.prototype, p);
  const bad = [];
  if (type !== Boolean && type !== Object) bad.push(`design:type ${type?.name}`);
  for (const v of ['false', '0', 0, 'true']) { const r = await run(T, { [p]: v }); if (!fieldRefused(r, p)) bad.push(`${JSON.stringify(v)} not refused: ${JSON.stringify(r).slice(0, 160)}`); }
  for (const v of [false, true]) {
    const r = await run(T, { [p]: v });
    if (!fieldClean(r, p)) bad.push(`${v} refused: ${JSON.stringify(r).slice(0, 160)}`);
    else if (r.ok && r.value[p] !== v) bad.push(`${v} arrived as ${JSON.stringify(r.value[p])}`);
  }
  check(`${name}: "false", "0", 0 and "true" refused; false and true accepted`, bad.length === 0, bad.join('; '));
}

console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
