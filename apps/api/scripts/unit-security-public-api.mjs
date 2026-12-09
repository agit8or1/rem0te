#!/usr/bin/env node
/**
 * Unit proof of 0.130 (in.security-api, §122): the security read API's query
 * rules (public-api/security-query.ts) — the opaque cursor, the capped
 * limit, strict updatedSince, closed filters, unknown parameters — and that
 * the controller and the OpenAPI document agree with them. Against the
 * compiled code; no database, no network.
 *
 *   cd apps/api && npx nest build && node scripts/unit-security-public-api.mjs
 */
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(join(here, '..', 'package.json'));
const dist = join(here, '..', 'dist');
require('reflect-metadata');
const Q = require(join(dist, 'public-api/security-query.js'));
const { API_SCOPES } = require(join(dist, 'apikeys/apikeys.service.js'));
const { API_SCOPES_KEY } = require(join(dist, 'apikeys/apikey-auth.guard.js'));
const { PublicApiController } = require(join(dist, 'public-api/public-api.controller.js'));
const { METHOD_METADATA, PATH_METADATA } = require('@nestjs/common/constants');
const { RequestMethod } = require('@nestjs/common');
const spec = JSON.parse(readFileSync(join(here, '..', '..', '..', 'docs/contracts/public-api/openapi.json'), 'utf8'));
const src = readFileSync(join(here, '..', 'src/public-api/security-query.ts'), 'utf8');

let pass = 0, fail = 0;
const check = (ok, name, detail = '') => { if (ok) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { fail++; console.log(`  \x1b[31m✗\x1b[0m ${name}${detail ? `\n      ${detail}` : ''}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
/** The problem code a call throws, or null. */
const code = (fn) => { try { fn(); return null; } catch (e) { return e instanceof Q.SecurityQueryProblem ? e.code : `not a problem: ${e}`; } };

section('The module is pure');
{
  const imports = [...src.matchAll(/^import\b[^;]*;/gm)].map((m) => m[0]);
  const body = src.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, '');
  check(imports.length === 1 && /from 'node:crypto';$/.test(imports[0]), 'one import, node:crypto', imports.join(' | '));
  check(!/Date\.now\(|new Date\(\)|performance\.now|process\.|require\(|import\(|fetch\(/.test(body), 'no clock, environment or I/O (a Date is built only from the parsed fields)');
}

section('Cursors: opaque, round-trip, bound to the route and the filters');
{
  const d = Q.filterDigest('findings', { status: 'fail', severity: null });
  const c = Q.encodeCursor('findings', d, 'ckabc123');
  check(typeof c === 'string' && /^[A-Za-z0-9_-]+$/.test(c) && !c.includes('ckabc123'), 'base64url, and the key is not readable in it', c);
  check(Q.decodeCursor(c, 'findings', d, Q.ID_RE) === 'ckabc123', 'decodes to the last key');
  check(Q.decodeCursor(undefined, 'findings', d, Q.ID_RE) === null && Q.decodeCursor('', 'findings', d, Q.ID_RE) === null, 'absent or empty is the first page');
  check(code(() => Q.decodeCursor(c, 'scores', d, Q.ID_RE)) === 'BAD_CURSOR', 'refused on another route');
  check(code(() => Q.decodeCursor(c, 'findings', Q.filterDigest('findings', { status: 'pass' }), Q.ID_RE)) === 'BAD_CURSOR', 'refused with other filters');
  check(Q.filterDigest('findings', { status: 'fail', severity: null }) === Q.filterDigest('findings', { severity: undefined, status: 'fail' }), 'absent and null are the same filter; key order does not matter');
  check(Q.filterDigest('findings', { a: 1 }) !== Q.filterDigest('scores', { a: 1 }) && /^[0-9a-f]{16}$/.test(d), 'the digest names the route; 16 hex');
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const forged = [
    ['not base64url', 'a+b/c='],
    ['too long', 'a'.repeat(Q.CURSOR_MAX + 1)],
    ['not JSON', Buffer.from('nope').toString('base64url')],
    ['an array', b64([1, 2])],
    ['another version', b64({ v: 2, r: 'findings', f: d, k: 'x' })],
    ['an extra field', b64({ v: 1, r: 'findings', f: d, k: 'x', z: 1 })],
    ['a missing field', b64({ v: 1, r: 'findings', f: d })],
    ['a key that is not an id', b64({ v: 1, r: 'findings', f: d, k: "x' OR 1=1" })],
    ['a key over 64 characters', b64({ v: 1, r: 'findings', f: d, k: 'a'.repeat(65) })],
    ['a number for a key', b64({ v: 1, r: 'findings', f: d, k: 5 })],
    ['given twice (an array)', [c, c]],
  ];
  const got = forged.map(([n, v]) => [n, code(() => Q.decodeCursor(v, 'findings', d, Q.ID_RE))]);
  check(got.every(([n, g]) => g === (n.startsWith('given twice') ? 'BAD_PARAMETER' : 'BAD_CURSOR')), 'every forged or malformed cursor is refused', JSON.stringify(got));
  const day = Q.encodeCursor('score-history', 'f', '2026-12-01');
  check(Q.decodeCursor(day, 'score-history', 'f', Q.DAY_RE) === '2026-12-01' && code(() => Q.decodeCursor(Q.encodeCursor('score-history', 'f', 'ckx'), 'score-history', 'f', Q.DAY_RE)) === 'BAD_CURSOR',
    'a score history cursor carries a day, and only a day');
  const cve = Q.encodeCursor('vulnerabilities', 'f', 'CVE-2024-21351');
  check(Q.decodeCursor(cve, 'vulnerabilities', 'f', Q.CVE_KEY_RE) === 'CVE-2024-21351' && code(() => Q.decodeCursor(Q.encodeCursor('vulnerabilities', 'f', 'cve-1'), 'vulnerabilities', 'f', Q.CVE_KEY_RE)) === 'BAD_CURSOR',
    'a CVE cursor carries a CVE id, and only one');
  check(Q.CVE_KEY_RE.source === /^CVE-[0-9]{4}-[0-9]{4,7}$/.source && readFileSync(join(here, '..', 'src/security-center/vulnerabilities.ts'), 'utf8').includes(`export const CVE_RE = ${Q.CVE_KEY_RE.toString()};`),
    'the CVE key rule is vulnerabilities.ts\'s CVE_RE');
}

section('Paging an in-memory list reaches every item exactly once');
{
  const list = Array.from({ length: 23 }, (_, i) => `k${String(i).padStart(3, '0')}`).sort(Q.byKey);
  for (const limit of [1, 5, 7, 23, 50]) {
    const seen = []; let after = null; let pages = 0;
    for (;;) {
      const p = Q.pageAfter(list, (x) => x, after, limit);
      seen.push(...p.items); pages++;
      if (!p.more) break;
      after = p.items[p.items.length - 1];
      if (pages > 100) break;
    }
    check(seen.length === list.length && new Set(seen).size === list.length && seen.join() === list.join(), `limit ${limit}: ${pages} page(s), every item once, in order`);
  }
  check(Q.pageAfter([], (x) => x, null, 5).more === false && Q.pageAfter(['a'], (x) => x, 'a', 5).items.length === 0, 'an empty list and a cursor past the end give an empty last page');
}

section('limit: capped, never refused for being large; malformed is refused');
{
  const B = Q.SECURITY_PAGE;
  check(B.maxLimit === 200 && Q.COMPLIANCE_PAGE.maxLimit === 50, 'the caps: 200, and 50 for compliance');
  check(Q.parseLimit(undefined, B) === B.defaultLimit && Q.parseLimit('', B) === B.defaultLimit, 'absent is the default');
  check(Q.parseLimit('1', B) === 1 && Q.parseLimit('200', B) === 200 && Q.parseLimit('201', B) === 200 && Q.parseLimit('999999', B) === 200, 'above the cap is the cap');
  check(Q.parseLimit('999', Q.COMPLIANCE_PAGE) === 50, 'compliance is capped at 50');
  const bad = ['0', '-1', '1.5', '1e3', ' 5', 'ten', '0x10', '1234567', ['5', '6']].map((v) => code(() => Q.parseLimit(v, B)));
  check(bad.every((c, i) => c === (i === 8 ? 'BAD_PARAMETER' : 'BAD_LIMIT')), 'zero, negative, fractional, exponent, padded, words, hex, over six digits and repeated are refused', JSON.stringify(bad));
}

section('updatedSince: strict ISO 8601 with a zone');
{
  const ok = [
    ['2026-12-01T00:00:00Z', Date.UTC(2026, 11, 1)],
    ['2026-12-01T10:20:30.5Z', Date.UTC(2026, 11, 1, 10, 20, 30, 500)],
    ['2026-12-01T10:20:30.123Z', Date.UTC(2026, 11, 1, 10, 20, 30, 123)],
    ['2026-12-01T02:00:00+02:00', Date.UTC(2026, 11, 1)],
    ['2026-11-30T19:00:00-05:00', Date.UTC(2026, 11, 1)],
    ['2024-02-29T00:00:00Z', Date.UTC(2024, 1, 29)],
  ];
  check(ok.every(([v, want]) => Q.parseSince(v) === want), 'UTC, milliseconds and offsets parse to the same instant', JSON.stringify(ok.map(([v]) => Q.parseSince(v))));
  check(Q.parseSince(undefined) === null && Q.parseSince('') === null, 'absent is no filter');
  const bad = ['2026-12-01', '2026-12-01T00:00:00', '2026-12-01 00:00:00Z', '2026-02-30T00:00:00Z', '2025-02-29T00:00:00Z', '2026-13-01T00:00:00Z',
    '2026-12-01T24:00:00Z', '2026-12-01T00:60:00Z', '2026-12-01T00:00:60Z', '2026-12-01T00:00:00+24:00', '2026-12-01T00:00:00+02:60', '1969-12-31T23:59:59Z',
    '2026-12-01T00:00:00.1234Z', 'yesterday', '1733011200000', '2026-12-01T00:00:00z'];
  const got = bad.map((v) => [v, code(() => Q.parseSince(v))]);
  check(got.every(([, c]) => c === 'BAD_UPDATED_SINCE'), 'no date-only, no missing zone, no day or time that does not exist, no epoch number, no words', JSON.stringify(got.filter(([, c]) => c !== 'BAD_UPDATED_SINCE')));
  check(code(() => Q.parseSince(['2026-12-01T00:00:00Z', '2026-12-02T00:00:00Z'])) === 'BAD_PARAMETER', 'given twice is refused, never its first value');
}

section('Filters and ids are closed; unknown parameters are refused');
{
  check(Q.parseOneOf('fail', ['fail', 'pass'], 'status') === 'fail' && Q.parseOneOf(undefined, ['fail'], 'status') === null, 'a listed value, or none');
  check(code(() => Q.parseOneOf('FAIL', ['fail'], 'status')) === 'BAD_FILTER' && code(() => Q.parseOneOf('fail,pass', ['fail', 'pass'], 'status')) === 'BAD_FILTER', 'case and lists are not widened');
  check(Q.parseId('ckx9a8b7c6', 'deviceId') === 'ckx9a8b7c6' && code(() => Q.parseId("x'--", 'deviceId')) === 'BAD_ID' && code(() => Q.parseId('a'.repeat(65), 'deviceId')) === 'BAD_ID', 'ids: [A-Za-z0-9_-]{1,64}');
  check(code(() => Q.assertKnown({ cursor: 'x', limit: '5' }, ['cursor', 'limit'])) === null, 'known parameters pass');
  check(code(() => Q.assertKnown({ customerId: 'x' }, ['cursor', 'limit'])) === 'UNKNOWN_PARAMETER', 'customerId is not a parameter: a key cannot name another business');
  check(code(() => Q.assertKnown({ page: '2' }, ['cursor'])) === 'UNKNOWN_PARAMETER', 'page numbers are not a parameter (cursor only)');
}

section('The controller: ten reads under security:read (and, from 0.149, §141\'s two requests), and the document agrees');
{
  const proto = PublicApiController.prototype;
  const handlers = Object.getOwnPropertyNames(proto).filter((k) => k !== 'constructor' && Reflect.getMetadata(METHOD_METADATA, proto[k]) !== undefined);
  const all = handlers.filter((h) => [Reflect.getMetadata(PATH_METADATA, proto[h])].flat().some((p) => String(p).startsWith('security')));
  const gets = all.filter((h) => Reflect.getMetadata(METHOD_METADATA, proto[h]) === RequestMethod.GET);
  // 0.153 (§145): one more GET, a fix request read back, under the request's own scope (unit-remediation-act.mjs holds it).
  const sec = gets.filter((h) => h !== 'securityRemediationRequestRead');
  check(gets.length === 11 && JSON.stringify(Reflect.getMetadata(API_SCOPES_KEY, proto.securityRemediationRequestRead)) === '["security:remediation:request"]',
    'one more GET from 0.153, reading a fix request back, under security:remediation:request');
  const writes = all.filter((h) => !gets.includes(h)).sort();
  check(sec.length === 10, `ten security reads (${sec.join(', ')})`);
  check(JSON.stringify(writes) === JSON.stringify(['securityReassess', 'securityRemediationRequest']), 'the only other security routes are 0.149\'s two requests (unit-security-requests.mjs holds them)', JSON.stringify(writes));
  check(sec.every((h) => JSON.stringify(Reflect.getMetadata(API_SCOPES_KEY, proto[h])) === '["security:read"]'), 'every read requires exactly security:read');
  check(API_SCOPES.includes('security:read') && !['security:write', 'security:configure', 'security:remediate'].some((s) => API_SCOPES.includes(s)), 'security:read is grantable; no security write or configure scope exists');
  const ops = Object.entries(spec.paths).filter(([p]) => p.includes('/pub/v1/security/') && !p.includes('/remediation-requests/')).flatMap(([p, o]) => Object.entries(o).filter(([v]) => v === 'get').map(([v, op]) => ({ p, v, op })));
  check(ops.length === 10 && ops.every(({ v, op }) => v === 'get' && JSON.stringify(op['x-required-scopes']) === '["security:read"]' && op['x-rate-limit']?.tracker === 'api-key'),
    'the OpenAPI document: ten GETs, each under security:read and counted per key');
  const limits = ops.map(({ op }) => op.parameters.find((x) => x.name === 'limit')?.schema?.maximum);
  check(limits.every((m) => m === 200 || m === 50) && limits.filter((m) => m === 50).length === 1, 'each documents its capped limit (200; compliance 50)', JSON.stringify(limits));
  check(ops.every(({ op }) => op.parameters.some((x) => x.name === 'cursor') && !op.parameters.some((x) => x.name === 'page')), 'each pages by cursor, never by page number');
  const text = JSON.stringify(ops.map(({ op }) => op.responses['200']));
  const of = (path) => JSON.stringify(ops.find((o) => o.p.endsWith(path))?.op.responses['200'] ?? null);
  check(!/"(fingerprint|basis|createdById|endedById|createdBy|endedBy|updatedById)"/.test(text), 'no response documents a fingerprint, basis, or who did anything');
  check(!/"reason"/.test(of('/security/exceptions')) && !/"reason"/.test(of('/security/policies')) && of('/security/exceptions') !== 'null',
    'an exception\'s or a policy revision\'s reason is never in a response (only hasReason)');
  check(/"hasReason"/.test(text) && /"passing"/.test(text) && /"stale"/.test(text) && /"unknown"/.test(text) && /"excepted"/.test(text), 'and they document hasReason, passing, stale, unknown and excepted as fields');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
