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

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
