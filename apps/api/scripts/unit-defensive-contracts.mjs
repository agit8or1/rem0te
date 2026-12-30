#!/usr/bin/env node
// The defensive coding contracts (0.325, §348–§351), against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-defensive-contracts.mjs
//
// Each section is the behavioural proof of one contract the static checks in
// scripts/check-security-invariants.mjs hold in place. No database, no
// network; the only processes started are the allowlisted read-only tools
// (sqlite3 on an in-memory database, df), and a section whose tool is not
// installed says so and fails rather than passing silently.

import { dirname, join } from 'node:path';
import { existsSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const DIST = join(here, '..', 'dist');
const require = createRequire(import.meta.url);

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x);

// ── §348: the execution contract ───────────────────────────────────────────
{
  section('§348 runFixed: allowlisted absolute programs, argument arrays, bounded');
  const { runFixed, FIXED_BINARIES, FIXED_EXEC_ENV, validFixedArgs } = require(join(DIST, 'common/fixed-exec.js'));
  check('every allowed program is an absolute path', FIXED_BINARIES.every((b) => b.startsWith('/')), J(FIXED_BINARIES));
  check('the child environment is the minimal one, and frozen', J(Object.keys(FIXED_EXEC_ENV).sort()) === J(['LANG', 'LC_ALL', 'PATH']) && Object.isFrozen(FIXED_EXEC_ENV), J(FIXED_EXEC_ENV));

  // Refused before any process starts: a program by name (PATH lookup), one not listed, a shell.
  for (const bin of ['sqlite3', '/bin/sh', '/usr/bin/env', 'df', '../usr/bin/df', '/usr/bin/df ']) {
    const r = await runFixed(bin, [], { timeoutMs: 1000, maxBytes: 1024 });
    check(`refused: ${J(bin)}`, r.error === 'refused' && r.status === null && r.stdout === '', J(r));
  }
  // Arguments: strings only, no NUL, bounded in number and length.
  check('arguments: a NUL, a non-string, too many and too long are refused',
    !validFixedArgs(['a\0b']) && !validFixedArgs([1]) && !validFixedArgs(new Array(33).fill('x')) && !validFixedArgs(['x'.repeat(8193)]) && validFixedArgs(['-B1', '/']));
  const nul = await runFixed('/usr/bin/df', ['/\0'], { timeoutMs: 1000, maxBytes: 1024 });
  check('a NUL argument never reaches a process', nul.error === 'refused', J(nul));

  if (!existsSync('/usr/bin/sqlite3')) {
    check('sqlite3 is installed for the behavioural cases', false, '/usr/bin/sqlite3 not found: NOT RUN, which is a failure here, not a pass');
  } else {
    // An argument is an argument: shell syntax in it is data, never interpreted.
    const meta = await runFixed('/usr/bin/sqlite3', [':memory:', "SELECT '$(id);`id`|id' AS x;"], { timeoutMs: 5000, maxBytes: 4096 });
    check('shell metacharacters in an argument reach the program as literal text', meta.error === null && meta.status === 0 && meta.stdout.trim() === '$(id);`id`|id', J(meta));
    // Exit status is reported, not thrown: bad SQL exits non-zero.
    const bad = await runFixed('/usr/bin/sqlite3', [':memory:', 'SELECT FROM;'], { timeoutMs: 5000, maxBytes: 4096 });
    check('a non-zero exit is reported as its status, not an exception', bad.error === null && typeof bad.status === 'number' && bad.status !== 0, J(bad));
    // The output cap stops a program that prints too much.
    const big = await runFixed('/usr/bin/sqlite3', [':memory:', 'WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c LIMIT 200000) SELECT x FROM c;'], { timeoutMs: 20_000, maxBytes: 4096 });
    check('output over the cap is refused, not buffered', big.error === 'output_cap' && big.stdout === '', J({ ...big, stdout: big.stdout.slice(0, 40) }));
    // The timeout kills a program that does not finish.
    const t0 = Date.now();
    const slow = await runFixed('/usr/bin/sqlite3', [':memory:', 'WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c) SELECT count(*) FROM c;'], { timeoutMs: 400, maxBytes: 4096 });
    check('a program that does not finish is killed at the timeout', slow.error === 'timeout' && Date.now() - t0 < 5000, J({ ...slow, ms: Date.now() - t0 }));
  }
  if (existsSync('/usr/bin/df')) {
    const df = await runFixed('/usr/bin/df', ['-B1', '/'], { timeoutMs: 5000, maxBytes: 64 * 1024 });
    check('an allowed program with an argument array runs and is read', df.error === null && df.status === 0 && /\d/.test(df.stdout), J(df));
  }
  const missing = FIXED_BINARIES.find((b) => !existsSync(b));
  if (missing) {
    const r = await runFixed(missing, ['--version'], { timeoutMs: 2000, maxBytes: 1024 });
    check(`a listed program that is not installed (${missing}) is not_found, not a crash`, r.error === 'not_found' && r.stdout === '', J(r));
  }
}

// ── §349: API keys refuse at once, from the database, on every request ─────
{
  section('§349 resolveBearer: revoked, expired, inactive business, disabled container, creator no longer an owner');
  const { ApiKeysService } = require(join(DIST, 'apikeys/apikeys.service.js'));
  const { apiKeyHash } = require(join(DIST, 'apikeys/bearer.js'));
  const raw = 'rk_' + 'a'.repeat(48);
  const base = () => ({
    id: 'k1', keyHash: apiKeyHash(raw), revokedAt: null, expiresAt: null, tenantId: 't1', customerId: 'c1', createdById: 'u1', scopes: ['computers:read'],
    customer: { id: 'c1', isActive: true, isArchived: false }, tenant: { isActive: true },
  });
  const owner = () => ({ status: 'ACTIVE', isPlatformAdmin: false, memberships: [{ role: { type: 'BUSINESS_OWNER' } }] });
  const svcWith = (row, creator) => new ApiKeysService({
    apiKey: { findUnique: async () => row, update: async () => row },
    user: { findUnique: async () => creator },
  }, {}, {});
  const cases = [
    ['a current key of an active owner', base(), owner(), true],
    ['revoked', { ...base(), revokedAt: new Date(Date.now() - 1) }, owner(), false],
    ['expired', { ...base(), expiresAt: new Date(Date.now() - 1) }, owner(), false],
    ['its business inactive', { ...base(), customer: { id: 'c1', isActive: false, isArchived: false } }, owner(), false],
    ['its business archived', { ...base(), customer: { id: 'c1', isActive: true, isArchived: true } }, owner(), false],
    ['its platform container disabled (0.325.2)', { ...base(), tenant: { isActive: false } }, owner(), false],
    ['its creator suspended', base(), { ...owner(), status: 'SUSPENDED' }, false],
    ['its creator no longer an owner', base(), { ...owner(), memberships: [{ role: { type: 'BUSINESS_USER' } }] }, false],
    ['its creator gone', base(), null, false],
  ];
  for (const [name, row, creator, want] of cases) {
    const got = await svcWith(row, creator).resolveBearer(raw);
    check(want ? got?.id === 'k1' && J(got.scopes) === J(['computers:read']) : got === null, `${want ? 'accepted' : 'refused'}: ${name}`, J(got));
  }
}

// ── §350: strict query values and bounded bodies ───────────────────────────
{
  section('§350 query values: exactly the documented shape, or a 400 naming the parameter');
  const q = require(join(DIST, 'common/query-params.js'));
  const throws400 = (f, param) => { try { f(); return false; } catch (e) { const r = e.getResponse?.(); return e.getStatus?.() === 400 && r?.code === 'BAD_QUERY' && r?.param === param; } };
  check(q.queryPage(undefined) === 1 && q.queryPage('') === 1 && q.queryPage('7') === 7, 'page: absent is 1, a whole number is itself');
  for (const v of ['0', '-1', 'abc', '1.5', '1e3', ' 2', '2 ', ['1', '2'], '99999999999']) check(throws400(() => q.queryPage(v), 'page'), `page ${J(v)} refused`);
  check(q.queryLimit(undefined, 50, 200) === 50 && q.queryLimit('10', 50, 200) === 10 && q.queryLimit('5000', 50, 200) === 200, 'limit: absent is the default, a larger one is brought down to the documented cap');
  for (const v of ['0', '-5', 'x', 'NaN', ['3']]) check(throws400(() => q.queryLimit(v, 50, 200), 'limit'), `limit ${J(v)} refused`);
  check(q.queryInt('30', 30, 1, 3650, 'days') === 30 && throws400(() => q.queryInt('99999', 30, 1, 3650, 'days'), 'days') && throws400(() => q.queryInt('0', 30, 1, 3650, 'days'), 'days'), 'days: inside its range or refused');
  check(q.queryDate('2026-12-30', 'from') instanceof Date && q.queryDate('2026-12-30T10:00:00Z', 'from') instanceof Date && q.queryDate(undefined, 'from') === undefined, 'dates: ISO dates and date-times');
  for (const v of ['yesterday', '2026-13-45', '12/30/2026', 'x'.repeat(50), ['2026-01-01']]) check(throws400(() => q.queryDate(v, 'from'), 'from'), `date ${J(v).slice(0, 30)} refused`);
  check(q.queryEnum('ACTIVE', ['ACTIVE', 'ARCHIVED'], 'status') === 'ACTIVE' && throws400(() => q.queryEnum('active', ['ACTIVE', 'ARCHIVED'], 'status'), 'status'), 'enums: a member, or refused (it reached the database as a 500)');
  check(q.queryText('host-1', 255, 'host') === 'host-1' && throws400(() => q.queryText(['a', 'b'], 255, 'host'), 'host') && throws400(() => q.queryText('x'.repeat(256), 255, 'host'), 'host'), 'text: one value, bounded; a repeated key is refused');

  section('§350 bodies: the routes that took an inline type now take a validated DTO');
  const { ValidationPipe } = require(require.resolve('@nestjs/common', { paths: [DIST] }));
  const dto = require(join(DIST, 'endpoints/dto/create-endpoint.dto.js'));
  const pipe = new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true, transform: true, transformOptions: { enableImplicitConversion: true } });
  const valid = async (cls, body) => { try { await pipe.transform(body, { type: 'body', metatype: cls }); return true; } catch { return false; } };
  check(await valid(dto.SetAccessModeDto, { accessMode: 'COMPANY_WIDE' }) && !(await valid(dto.SetAccessModeDto, { accessMode: 'EVERYONE' })) && !(await valid(dto.SetAccessModeDto, {})), 'access mode: one of the two values, required');
  check(await valid(dto.SetPasswordDto, { password: 'abc' }) && await valid(dto.SetPasswordDto, { password: null }) && await valid(dto.SetPasswordDto, {})
    && !(await valid(dto.SetPasswordDto, { password: { a: 1 } })) && !(await valid(dto.SetPasswordDto, { password: 'x'.repeat(129) })), 'password: text up to 128, or null/absent to clear; an object is refused');
  check(await valid(dto.TrmmLinkDto, { endpointId: 'e1', agentId: 'a1' }) && !(await valid(dto.TrmmLinkDto, { endpointId: ['e1'], agentId: 'a1' })) && !(await valid(dto.TrmmLinkDto, { endpointId: 'e1' })), 'TRMM link: two bounded ids, both required');
  check(!(await valid(dto.AddTagDto, { tag: 'x'.repeat(65) })) && !(await valid(dto.AddTagDto, { tag: '' })) && await valid(dto.AddTagDto, { tag: 'vip' }), 'tag: 1 to 64 characters');
  check(!(await valid(dto.CreateEndpointDto, { name: 'x'.repeat(101) })) && !(await valid(dto.CreateEndpointDto, { name: 'pc', hostname: 'h'.repeat(256) })) && await valid(dto.CreateEndpointDto, { name: 'pc', hostname: 'pc-1' }), 'create device: every text field bounded');
}

// ── §351: errors, logs and files ───────────────────────────────────────────
{
  section('§351 errors and logs: no query string, one line per entry');
  const { loggablePath } = require(join(DIST, 'common/filters/global-exception.filter.js'));
  const { oneLine, SafeConsoleLogger } = require(join(DIST, 'common/safe-logger.js'));
  check(loggablePath('/api/v1/public/install/windows.msi?token=SECRET') === '/api/v1/public/install/windows.msi', 'the query string is dropped', loggablePath('/x?token=SECRET'));
  check(!/[\r\n]/.test(loggablePath('/a\r\nFAKE 200 OK')) && loggablePath('/a\nb') === '/a\\x0ab', 'control characters in a path are escaped', loggablePath('/a\nb'));
  check(loggablePath('/' + 'x'.repeat(2000)).length === 512, 'a path is bounded');
  check(oneLine('device said:\r\n[Nest] 1 - LOG forged') === 'device said:\\x0d\\x0a[Nest] 1 - LOG forged' && oneLine('tab\tok') === 'tab\tok' && oneLine('a b') === 'a\\x2028b'.replace('x2028', 'x2028'), 'a message is one line; a tab is kept', oneLine('a\r\nb'));
  // The logger itself: capture what it writes.
  const lines = [];
  const orig = process.stdout.write.bind(process.stdout);
  process.stdout.write = (c, ...r) => { lines.push(String(c)); return true; };
  try { new SafeConsoleLogger({ logLevels: ['log'], colors: false }).log('first\nsecond', 'Ctx'); } finally { process.stdout.write = orig; }
  const out = lines.join('');
  check(out.split('\n').filter(Boolean).length === 1 && out.includes('first\\x0asecond'), 'SafeConsoleLogger writes one line for a message carrying a newline', J(out));

}

{
  section('§351 files: the client download follows redirects only to GitHub over https');
  const { clientDownloadNext, CLIENT_DOWNLOAD_MAX_BYTES, CLIENT_DOWNLOAD_DEADLINE_MS } = require(join(DIST, 'common/rustdesk.service.js'));
  const from = 'https://github.com/rustdesk/rustdesk/releases/download/1.4.1/rustdesk-1.4.1-x86_64.exe';
  check(clientDownloadNext('https://objects.githubusercontent.com/x?sig=1', from)?.startsWith('https://objects.githubusercontent.com/') && clientDownloadNext('https://release-assets.githubusercontent.com/a', from) !== null, 'GitHub\'s download hosts are followed');
  check(clientDownloadNext('/rustdesk/other', from) === 'https://github.com/rustdesk/other', 'a relative Location resolves on GitHub');
  for (const bad of ['http://objects.githubusercontent.com/x', 'https://example.com/x', 'https://github.com.example.com/x', 'https://user:pw@github.com/x', 'https://github.com:8443/x', 'file:///etc/passwd', 'javascript:alert(1)', '//127.0.0.1/x']) {
    check(clientDownloadNext(bad, from) === null, `not followed: ${bad}`);
  }
  check(CLIENT_DOWNLOAD_MAX_BYTES === 256 * 1024 * 1024 && CLIENT_DOWNLOAD_DEADLINE_MS === 600_000, 'the download is bounded in size and time');

  section('§351 files: an uploaded logo is judged by its bytes');
  const { sniff } = require(join(DIST, 'chat/chat-attachment.js'));
  const png = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]), Buffer.from('IHDR'), Buffer.alloc(16)]);
  check(sniff(png).kind === 'image' && sniff(png).ext === 'png', 'PNG bytes are a PNG');
  check(sniff(Buffer.from('<html><script>x</script></html>')).kind === 'file' && sniff(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>')).kind === 'file', 'HTML or SVG claimed as image/png is not an image');
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
