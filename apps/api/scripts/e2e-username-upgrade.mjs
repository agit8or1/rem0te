#!/usr/bin/env node
/**
 * The upgrade path of 0.323's usernames (§342, `sec.username-sign-in`):
 * migration 0410 on a database that already holds accounts.
 *
 *   1. A database of its own, <name>_u410_test, migrated with every migration
 *      before 0410 only (a copy of the directory, nothing else changed).
 *   2. Accounts written the way a 0.321 server holds them: colliding local
 *      parts across domains and case, characters outside the rule, a local
 *      part too short, nothing usable, a 200-character local part, a natural
 *      name that a suffix would also produce, two accounts created at the
 *      same instant.
 *   3. 0410 applied. Every account has a username; each equals what
 *      username.ts's assignUsernames computes from the same rows (the SQL
 *      and the TypeScript agree on real data); they are unique, lowercased,
 *      within the rule; nothing else in a row changed; the column is NOT
 *      NULL with its CHECK; a later insert with no name gets the next free
 *      one; and the audit action exists.
 *   4. The same backfill on a second copy of the same rows gives the same
 *      names (deterministic, never random).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-username-upgrade.mjs
 *
 * No API, no port. It creates and drops its own databases (<name>_u410_test,
 * <name>_u410b_test); the database it is pointed at is only used to create them.
 */
import { PrismaClient } from '@prisma/client';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { copyFileSync, cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const API_DIR = path.resolve(here, '..');
const require = createRequire(import.meta.url);
const U = require(path.join(API_DIR, 'dist', 'auth', 'username.js'));
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const base = dbName.replace(/[^a-z0-9_]/g, '_').slice(0, 40);
const DBS = [`${base}_u410_test`, `${base}_u410b_test`];
const urlFor = (name) => DB.replace(/\/[^/?]+(\?|$)/, `/${name}$1`);
const TARGET = '0410_user_username';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const J = (x) => JSON.stringify(x instanceof Map ? [...x] : x);

const admin = new PrismaClient({ datasourceUrl: DB });
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-u410-'));
const srcMig = path.join(API_DIR, 'prisma', 'migrations');
const all = readdirSync(srcMig).filter((d) => /^\d{4}_/.test(d)).sort();
const before = all.filter((d) => d < TARGET);

function stage(dirs) {
  const dst = path.join(work, 'prisma');
  rmSync(dst, { recursive: true, force: true });
  mkdirSync(path.join(dst, 'migrations'), { recursive: true });
  copyFileSync(path.join(API_DIR, 'prisma', 'schema.prisma'), path.join(dst, 'schema.prisma'));
  if (existsSync(path.join(srcMig, 'migration_lock.toml'))) copyFileSync(path.join(srcMig, 'migration_lock.toml'), path.join(dst, 'migrations', 'migration_lock.toml'));
  for (const d of dirs) cpSync(path.join(srcMig, d), path.join(dst, 'migrations', d), { recursive: true });
  return path.join(dst, 'schema.prisma');
}
const deploy = (schema, url) => spawnSync(process.execPath, [path.join(API_DIR, 'node_modules', 'prisma', 'build', 'index.js'), 'migrate', 'deploy', '--schema', schema], {
  cwd: API_DIR, encoding: 'utf8', env: { ...process.env, DATABASE_URL: url, PRISMA_HIDE_UPDATE_MESSAGE: '1' }, timeout: 900_000,
});
let canCreate = null;
const mayCreate = async () => canCreate ??= !!(await admin.$queryRawUnsafe('SELECT rolcreatedb OR rolsuper AS ok FROM pg_roles WHERE rolname = current_user'))[0]?.ok;
async function recreate(name) {
  if (!/^[a-z0-9_]+_test$/.test(name)) throw new Error(`refusing database name ${name}`);
  if (await mayCreate()) {
    await admin.$executeRawUnsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
    await admin.$executeRawUnsafe(`CREATE DATABASE "${name}"`);
    return;
  }
  // A role without CREATEDB (a local scratch role; CI's has it): the database
  // must have been made for this run; it is emptied to a bare schema.
  const db = new PrismaClient({ datasourceUrl: urlFor(name) });
  try { await db.$executeRawUnsafe('DROP SCHEMA public CASCADE'); await db.$executeRawUnsafe('CREATE SCHEMA public'); }
  finally { await db.$disconnect(); }
  console.log(`  (no CREATEDB: reusing ${name}, emptied; drop it afterwards)`);
}
async function drop(name) {
  if (!/^[a-z0-9_]+_test$/.test(name) || !(await mayCreate().catch(() => false))) return;
  await admin.$executeRawUnsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`).catch(() => {});
}

// Synthetic accounts as a 0.321 server holds them (fixed ids and instants, so both copies are identical).
const T0 = Date.parse('2026-01-01T00:00:00Z');
const rows = [
  ['u01', 'bob@a.example', 1], ['u02', 'Bob@B.example', 2], ['u03', 'BOB@c.example', 3], ['u04', 'bob2@d.example', 4],
  ['u05', "o'neil!#x@e.example", 5], ['u06', 'a@f.example', 6], ['u07', '!!@g.example', 7], ['u08', `${'L'.repeat(200)}@h.example`, 8],
  ['u09', `${'l'.repeat(200)}@i.example`, 9], ['u10', 'admin@j.example', 10], ['u11', 'admin@k.example', 10], ['u12', 'jöhn.dœ+ops@l.example', 11],
  ['u13', 'sam@m.example', 12], ['u14', 'sam@n.example', 12], ['u15', 'ops+alerts@o.example', 13], ['u16', 'x.y@p.example', 14],
].map(([id, email, s]) => ({ id: `${id}${'0'.repeat(20)}`, email: email.toLowerCase(), createdAt: new Date(T0 + s * 1000) }));

async function seedOld(url) {
  const db = new PrismaClient({ datasourceUrl: url });
  try {
    for (const r of rows) {
      await db.$executeRawUnsafe(`INSERT INTO "User" ("id","email","passwordHash","firstName","lastName","createdAt","updatedAt") VALUES ($1,$2,'!none','Up','Grade',$3,$3)`, r.id, r.email, r.createdAt);
    }
    return await db.$queryRawUnsafe(`SELECT "id","email","passwordHash","firstName","lastName","status"::text AS status,"createdAt","updatedAt" FROM "User" ORDER BY "id"`);
  } finally { await db.$disconnect(); }
}

async function main() {
  section(`1. Two databases at the release before 0410 (${before.length} migrations, last ${before.at(-1)})`);
  check(all.includes(TARGET) && before.length === all.indexOf(TARGET), `${TARGET} is present and the copy stops just before it`);
  const schemaOld = stage(before);
  for (const name of DBS) {
    await recreate(name);
    const r = deploy(schemaOld, urlFor(name));
    check(r.status === 0, `${name}: migrate deploy up to ${before.at(-1)} exits 0`, `${r.stdout}\n${r.stderr}`.slice(-2000));
  }

  section('2. Accounts as an older server holds them');
  const old = await seedOld(urlFor(DBS[0]));
  await seedOld(urlFor(DBS[1]));
  check(old.length === rows.length, `${rows.length} accounts, no username column yet`, String(old.length));

  section(`3. ${TARGET} applied`);
  const schemaNew = stage(all.filter((d) => d <= TARGET));
  const r = deploy(schemaNew, urlFor(DBS[0]));
  check(r.status === 0, 'migrate deploy exits 0', `${r.stdout}\n${r.stderr}`.slice(-2000));
  const db = new PrismaClient({ datasourceUrl: urlFor(DBS[0]) });
  try {
    const got = await db.$queryRawUnsafe(`SELECT "id","email","passwordHash","firstName","lastName","status"::text AS status,"createdAt","updatedAt","username" FROM "User" ORDER BY "id"`);
    const want = U.assignUsernames(rows);
    const mismatch = got.filter((g) => g.username !== want.get(g.id)).map((g) => `${g.email}: sql ${g.username} ts ${want.get(g.id)}`);
    check(mismatch.length === 0, 'every account\'s username is what username.ts assigns from the same rows', mismatch.join('; '));
    const by = Object.fromEntries(got.map((g) => [g.email, g.username]));
    check(by['bob@a.example'] === 'bob' && by['bob@b.example'] === 'bob2' && by['bob@c.example'] === 'bob3' && by['bob2@d.example'] === 'bob22',
      'collisions in creation order; a natural name a suffix took moves on', J(by));
    check(by["o'neil!#x@e.example"] === 'oneilx' && by['a@f.example'] === 'a@f.example' && by['!!@g.example'] === '@g.example' && by['jöhn.dœ+ops@l.example'] === 'jhn.d+ops',
      'characters outside the rule dropped; a short local part falls back to the address', J(by));
    check(by[`${'l'.repeat(200)}@h.example`] === 'l'.repeat(150) && by[`${'l'.repeat(200)}@i.example`] === `${'l'.repeat(149)}2`, '150 at most, the suffix inside it', `${by[`${'l'.repeat(200)}@i.example`]?.length}`);
    check(by['admin@j.example'] === 'admin' && by['admin@k.example'] === 'admin2' && by['sam@m.example'] === 'sam' && by['sam@n.example'] === 'sam2', 'the same instant: the id decides', J(by));
    check(new Set(got.map((g) => g.username)).size === got.length && got.every((g) => U.USERNAME_STORED_RE.test(g.username)), 'unique, lowercased, within the rule');
    const strip = (x) => J(x.map(({ username, ...rest }) => rest));
    check(strip(got) === J(old), 'nothing else in any row changed', `${strip(got).slice(0, 300)} vs ${J(old).slice(0, 300)}`);
    const col = await db.$queryRawUnsafe(`SELECT is_nullable, column_default FROM information_schema.columns WHERE table_name = 'User' AND column_name = 'username'`);
    check(col[0]?.is_nullable === 'NO', 'the column is NOT NULL', J(col));
    const refused = await db.$executeRawUnsafe(`UPDATE "User" SET "username" = 'Has Space' WHERE "id" = $1`, rows[0].id).then(() => null, (e) => e);
    const upper = await db.$executeRawUnsafe(`UPDATE "User" SET "username" = 'BOB' WHERE "id" = $1`, rows[0].id).then(() => null, (e) => e);
    const dupe = await db.$executeRawUnsafe(`UPDATE "User" SET "username" = 'bob2' WHERE "id" = $1`, rows[0].id).then(() => null, (e) => e);
    check(!!refused && !!upper && !!dupe, 'the database refuses a name outside the rule, an uppercase one, and a duplicate');
    await db.$executeRawUnsafe(`INSERT INTO "User" ("id","email","passwordHash","firstName","lastName","updatedAt") VALUES ($1,'BOB@z.example','!none','N','N',now())`, `new${randomBytes(6).toString('hex')}`);
    const fresh = await db.$queryRawUnsafe(`SELECT "username" FROM "User" WHERE "email" = 'BOB@z.example'`);
    check(fresh[0]?.username === 'bob4', 'a later insert with no username gets the next free one', J(fresh));
    const act = await db.$queryRawUnsafe(`SELECT 1 FROM pg_enum e JOIN pg_type t ON t.oid = e.enumtypid WHERE t.typname = 'ActivityAction' AND e.enumlabel = 'USER_USERNAME_CHANGED'`);
    check(act.length === 1, 'the audit action USER_USERNAME_CHANGED exists');
  } finally { await db.$disconnect(); }

  section('4. Deterministic: the same rows in a second database get the same names');
  const r2 = deploy(schemaNew, urlFor(DBS[1]));
  check(r2.status === 0, 'migrate deploy exits 0', `${r2.stdout}\n${r2.stderr}`.slice(-2000));
  const d1 = new PrismaClient({ datasourceUrl: urlFor(DBS[0])}), d2 = new PrismaClient({ datasourceUrl: urlFor(DBS[1]) });
  try {
    const q = `SELECT "id","username" FROM "User" WHERE "id" LIKE 'u%' ORDER BY "id"`;
    check(J(await d1.$queryRawUnsafe(q)) === J(await d2.$queryRawUnsafe(q)), 'identical usernames, account by account');
  } finally { await d1.$disconnect(); await d2.$disconnect(); }
}

main().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); })
  .finally(async () => {
    for (const n of DBS) await drop(n);
    await admin.$disconnect();
    rmSync(work, { recursive: true, force: true });
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
    process.exit(0);
  });
