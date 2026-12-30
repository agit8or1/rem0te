#!/usr/bin/env node
/**
 * Sign-in usernames (0.323, §342–§343, `sec.username-sign-in`), against the
 * compiled code: the rule, the backfill derivation and its collisions, the
 * sign-in identifier (username or, for continuity, email), the enumeration
 * guard, and migration 0410's SQL agreeing with username.ts. The SQL itself
 * runs on a real database in e2e-username-upgrade.mjs.
 *
 *   node apps/api/scripts/unit-username.mjs   (after `npx nest build`)
 */
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = join(here, '..', 'dist');
const U = require(join(dist, 'auth', 'username.js'));
const S = require(join(dist, 'auth', 'username-store.js'));
const src = (f) => readFileSync(join(here, '..', f), 'utf8');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

// ── the rule ────────────────────────────────────────────────────────────────
for (const ok of ['admin', 'Admin', 'jane.doe', 'a+b@c.d', 'x_y-z', 'abc', 'a'.repeat(150)]) {
  check(`accepted: ${ok.slice(0, 20)}`, U.usernameRefusal(ok) === null);
}
for (const bad of ['', 'ab', 'a'.repeat(151), 'has space', 'semi;colon', 'ünï', 'slash/no', 'quote"', null, 42, undefined]) {
  check(`refused: ${JSON.stringify(bad)?.slice(0, 20)}`, typeof U.usernameRefusal(bad) === 'string');
}
check('normalize lowercases and trims', U.normalizeUsername('  AdMin ') === 'admin');
check('normalize throws on a refused name', (() => { try { U.normalizeUsername('a b'); return false; } catch { return true; } })());
check('the stored form matches the CHECK pattern', U.USERNAME_STORED_RE.test(U.normalizeUsername('Jane.Doe+x@Corp')));
check('limits are Django\'s 150 and a minimum of 3', U.USERNAME_MAX === 150 && U.USERNAME_MIN === 3);

// ── the derivation ──────────────────────────────────────────────────────────
const base = U.usernameBase;
check('local part, lowercased', base('Jane.Doe@Example.com') === 'jane.doe');
check('disallowed characters removed', base("o'brien!#$%&*=?^`{|}~@x.com") === 'obrien');
check('non-ASCII removed (not folded)', base('jösé@x.com') === 'js@x.com', base('jösé@x.com'));
check('a short local part falls back to the whole address', base('a@b.co') === 'a@b.co');
check('nothing usable falls back to user', base('!@!') === 'user' && base('') === 'user');
check('at most 150', base(`${'x'.repeat(200)}@y.z`).length === 150);
check('plus addressing kept', base('ops+alerts@x.com') === 'ops+alerts');
check('candidates: base, base2, base3', U.usernameCandidate('bob', 1) === 'bob' && U.usernameCandidate('bob', 2) === 'bob2' && U.usernameCandidate('bob', 3) === 'bob3');
const long = 'x'.repeat(150);
check('a suffix keeps the whole within 150', U.usernameCandidate(long, 2).length === 150 && U.usernameCandidate(long, 12).endsWith('12') && U.usernameCandidate(long, 12).length === 150);

// ── the backfill ────────────────────────────────────────────────────────────
const t = (s) => new Date(`2026-01-01T00:00:${String(s).padStart(2, '0')}Z`);
const users = [
  { id: 'c', email: 'bob@b.com', createdAt: t(3) },
  { id: 'a', email: 'bob@a.com', createdAt: t(1) },
  { id: 'b', email: 'BOB@c.com', createdAt: t(2) },
  { id: 'd', email: 'bob2@d.com', createdAt: t(4) },
  { id: 'e', email: 'b@e.io', createdAt: t(5) },
  { id: 'f', email: 'b@e.io.x', createdAt: t(5) },
];
const m = U.assignUsernames(users);
check('collisions take numeric suffixes in creation order', m.get('a') === 'bob' && m.get('b') === 'bob2' && m.get('c') === 'bob3', J(m));
check('a natural name taken by a suffix moves on (bob2 → bob22)', m.get('d') === 'bob22', J(m));
check('short local parts use the address', m.get('e') === 'b@e.io' && m.get('f') === 'b@e.io.x', J(m));
check('every name is unique and stored-valid', new Set(m.values()).size === users.length && [...m.values()].every((v) => U.USERNAME_STORED_RE.test(v)));
const again = U.assignUsernames([...users].reverse());
check('deterministic: input order does not matter', [...m].every(([k, v]) => again.get(k) === v));
const sameTime = U.assignUsernames([{ id: 'z', email: 'sam@y.com', createdAt: t(1) }, { id: 'y', email: 'sam@z.com', createdAt: t(1) }]);
check('a tie in time is broken by id', sameTime.get('y') === 'sam' && sameTime.get('z') === 'sam2', J(sameTime));
check('taken names are skipped', U.assignUsernames([{ id: 'q', email: 'admin@x.com', createdAt: t(1) }], ['admin']).get('q') === 'admin2');

// ── the sign-in identifier ──────────────────────────────────────────────────
check('username wins, trimmed and lowercased', U.signInIdentifier({ username: '  Admin ', email: 'x@y.z' }) === 'admin');
check('the old field name still works', U.signInIdentifier({ email: 'Jane@Example.com' }) === 'jane@example.com');
check('an email typed into the username field is used as typed (lowercased)', U.signInIdentifier({ username: 'Jane@Example.com' }) === 'jane@example.com');
check('nothing typed is empty', U.signInIdentifier({}) === '' && U.signInIdentifier({ username: '   ' }) === '' && U.signInIdentifier({ username: 5 }) === '');

// ── the enumeration guard ───────────────────────────────────────────────────
check('the unknown-account hash is argon2id with the API\'s parameters', /^\$argon2id\$v=19\$m=65536,t=3,p=4\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+$/.test(U.UNKNOWN_ACCOUNT_HASH));
const auth = src('src/auth/auth.service.ts');
const login = auth.slice(auth.indexOf('  async login('), auth.indexOf('\n  }\n', auth.indexOf('  async login(')));
check('login: unknown account verifies against the dummy hash, then the same error as a wrong password',
  /if \(!user\) \{[\s\S]{0,300}await argon2\.verify\(UNKNOWN_ACCOUNT_HASH, dto\.password\)[\s\S]{0,300}throw new UnauthorizedException\('Invalid credentials'\);/.test(login)
    && /reason: 'invalid_password' \} \}\);\s*await this\.recordLoginFailure\(user\.id, ip\);\s*throw new UnauthorizedException\('Invalid credentials'\);/.test(login));
check('login: username first, then email', /findUnique\(\{ where: \{ username: identifier \}, include \}\)\)\s*\?\? this\.prisma\.user\.findUnique\(\{ where: \{ email: identifier \}, include \}\)/.test(auth));

// ── the store helpers ───────────────────────────────────────────────────────
{
  let asked = null;
  const db = { user: { findFirst: async (a) => { asked = a; return null; } } };
  await S.assertUsernameFree(db, 'jane', 'u1');
  check('free: asks for the name as a username or an email, not this account', J(asked.where) === J({ OR: [{ username: 'jane' }, { email: 'jane' }], NOT: { id: 'u1' } }), J(asked));
  const taken = { user: { findFirst: async () => ({ id: 'u2' }) } };
  const e = await S.assertUsernameFree(taken, 'jane', 'u1').then(() => null, (x) => x);
  check('taken: 409 USERNAME_TAKEN', e?.getStatus?.() === 409 && e.getResponse().code === 'USERNAME_TAKEN');
  const { Prisma } = require('@prisma/client');
  const p2002 = new Prisma.PrismaClientKnownRequestError('x', { code: 'P2002', clientVersion: 'x', meta: { target: ['username'] } });
  check('a unique-index refusal on username becomes USERNAME_TAKEN', S.usernameTaken(p2002)?.getResponse?.().code === 'USERNAME_TAKEN');
  const other = new Prisma.PrismaClientKnownRequestError('x', { code: 'P2002', clientVersion: 'x', meta: { target: ['email'] } });
  check('any other refusal is passed through', S.usernameTaken(other) === other);
}

// ── migration 0410 says the same as username.ts ─────────────────────────────
const sql = src('prisma/migrations/0410_user_username/migration.sql');
check('0410: the same charset, lowercase, local part, fallbacks and 150',
  sql.includes("lower(regexp_replace(split_part(coalesce(email, ''), '@', 1), '[^A-Za-z0-9@.+_-]', '', 'g'))")
    && sql.includes("IF length(b) < 3 THEN b := lower(regexp_replace(coalesce(email, ''), '[^A-Za-z0-9@.+_-]', '', 'g')); END IF;")
    && sql.includes("IF length(b) < 3 THEN b := 'user'; END IF;") && sql.includes('RETURN left(b, 150);'));
check('0410: the same suffix rule and creation order',
  sql.includes("cand := left(base, 150 - length(n::TEXT)) || n::TEXT;") && sql.includes('ORDER BY "createdAt", "id"'));
check('0410: unique, NOT NULL after the backfill, the CHECK, the insert trigger, the audit action',
  sql.indexOf('DO $$') < sql.indexOf('SET NOT NULL') && /CREATE UNIQUE INDEX "User_username_key" ON "User"\("username"\);/.test(sql)
    && sql.includes(`CHECK ("username" ~ '^[a-z0-9@.+_-]{3,150}$')`) && /BEFORE INSERT ON "User"/.test(sql)
    && /ALTER TYPE "ActivityAction" ADD VALUE 'USER_USERNAME_CHANGED';/.test(sql));
check('the JS sanitizer is the SQL one', /s\.replace\(\/\[\^A-Za-z0-9@\.\+_-\]\/g, ''\)\.toLowerCase\(\)/.test(src('src/auth/username.ts')));

function J(x) { return JSON.stringify(x instanceof Map ? [...x] : x); }

console.log(`unit-username: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
