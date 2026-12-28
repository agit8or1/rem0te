#!/usr/bin/env node
/**
 * A database migration that has shipped is never edited, deleted or left out
 * of the record (0.234, §228, roadmap `quality.migration-integrity`).
 *
 *   node scripts/check-migration-integrity.mjs                check the tree
 *   node scripts/check-migration-integrity.mjs --base <ref>   also: no hash recorded at <ref> changed or went (CI)
 *   node scripts/check-migration-integrity.mjs --record       add NEW migrations to the record
 *
 * Migrations are forward-only: Prisma records each one it has applied by
 * name, and never applies it again. So an edit to a migration that has
 * already shipped applies on every fresh install and on no upgraded one,
 * and the two kinds of server quietly stop having the same schema. Until
 * 0.234 that was a convention; release-evidence.mjs classified each new
 * migration but nothing compared a released one with what it was.
 *
 * apps/api/prisma/migration-hashes.json records the SHA-256 of each
 * migration.sql's exact bytes (.gitattributes keeps them out of any
 * line-ending conversion). The check fails when
 *   - a recorded migration's migration.sql has changed, or is gone;
 *   - a migration directory exists that is not recorded;
 *   - a directory under migrations/ is not named NNNN_name (Prisma would
 *     apply it; release-evidence.mjs would not classify it);
 *   - with --base: a hash recorded at that commit is missing from the record
 *     or different in it, so changing a migration and its hash together is
 *     refused as well.
 *
 * --record adds only migrations the record does not have. It never rewrites
 * or removes an existing hash, and writes nothing while any recorded
 * migration differs from its hash: a changed migration is a new migration.
 */
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MIGRATIONS_DIR, MIGRATION_HASHES, isMigrationDir, migrationSha256 } from './lib/migrations.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
export const SCHEMA = 'rem0te-migration-hashes-v1';
const NOTE = 'SHA-256 of each released migration.sql, exact bytes. Written by `node scripts/check-migration-integrity.mjs --record`, which adds new migrations and never rewrites an existing hash. A changed migration is a new migration (§228).';

/** The migration directories on disk: { name, sha256 | null } and the names that are not migrations. */
export function scanMigrations(dir) {
  const found = []; const strays = [];
  for (const name of readdirSync(dir).sort()) {
    const abs = join(dir, name);
    if (!statSync(abs).isDirectory()) continue; // migration_lock.toml and the like
    if (!isMigrationDir(name)) { strays.push(name); continue; }
    const sql = join(abs, 'migration.sql');
    found.push({ name, sha256: existsSync(sql) ? migrationSha256(readFileSync(sql)) : null });
  }
  return { found, strays };
}

/**
 * The record on disk is a list of { name, sha256 }, one object per line pair,
 * rather than a name → hash map: a map line such as
 * "0012_agent_device_secret": "<64 hex>" is a Gitleaks generic-api-key (and
 * "…_sentry" a sentry-access-token) false positive, and a list keeps the
 * name and the hash on different lines. In memory it is a name → hash map.
 */
export function parseRecord(text, where) {
  const r = JSON.parse(text);
  if (r?.schema !== SCHEMA || !Array.isArray(r.migrations)) throw new Error(`${where}: not a ${SCHEMA} record`);
  const migrations = {};
  for (const m of r.migrations) {
    if (typeof m?.name !== 'string' || typeof m?.sha256 !== 'string') throw new Error(`${where}: an entry without a name and a sha256`);
    if (m.name in migrations) throw new Error(`${where}: ${m.name} is recorded twice`);
    migrations[m.name] = m.sha256;
  }
  return { schema: r.schema, note: r.note, migrations };
}

export function serializeRecord(record) {
  const migrations = Object.keys(record.migrations).sort().map((name) => ({ name, sha256: record.migrations[name] }));
  return `${JSON.stringify({ schema: SCHEMA, note: record.note ?? NOTE, migrations }, null, 2)}\n`;
}

export function readRecord(file) {
  if (!existsSync(file)) return null;
  return parseRecord(readFileSync(file, 'utf8'), file);
}

/** Compare the tree with the record (and, when given, with the record at a base commit): [{ kind, message }]. */
export function verify({ found, strays }, record, baseRecord = null) {
  const problems = [];
  const add = (kind, message) => problems.push({ kind, message });
  const rec = record?.migrations ?? {};
  const onDisk = new Map(found.map((m) => [m.name, m.sha256]));
  for (const s of strays) add('stray', `${MIGRATIONS_DIR}/${s}: not named NNNN_name. Prisma would apply it and release-evidence.mjs would not classify it; rename it.`);
  for (const [name, hash] of Object.entries(rec)) {
    if (!/^[0-9a-f]{64}$/.test(hash)) add('bad-hash', `${name}: the record's hash is not a SHA-256`);
    if (!onDisk.has(name)) add('deleted', `${name}: recorded, and its directory is gone. A released migration is never deleted; upgraded servers have applied it.`);
    else if (onDisk.get(name) === null) add('sql-gone', `${name}: recorded, and its migration.sql is gone.`);
    else if (onDisk.get(name) !== hash) add('changed', `${name}: migration.sql changed since it was recorded (now ${onDisk.get(name).slice(0, 12)}…, recorded ${String(hash).slice(0, 12)}…). An upgraded server never re-applies it; restore it and put the change in a new migration.`);
  }
  for (const m of found) {
    if (rec[m.name] !== undefined) continue;
    if (m.sha256 === null) add('no-sql', `${m.name}: a migration directory with no migration.sql`);
    else add('unrecorded', `${m.name}: not in ${MIGRATION_HASHES}. Add it in the same commit: node scripts/check-migration-integrity.mjs --record`);
  }
  if (baseRecord) {
    for (const [name, hash] of Object.entries(baseRecord.migrations)) {
      if (!(name in rec)) add('base-removed', `${name}: recorded at the base commit and removed from the record since`);
      else if (rec[name] !== hash) add('base-changed', `${name}: its recorded hash changed since the base commit. A recorded hash is never rewritten.`);
    }
  }
  return problems;
}

/** The record with every new migration added; existing hashes untouched. Throws while any recorded one differs. */
export function recordNew(scan, record) {
  const prior = record ?? { schema: SCHEMA, note: NOTE, migrations: {} };
  const blocking = verify(scan, prior).filter((p) => p.kind !== 'unrecorded');
  if (blocking.length) throw new Error(`refusing to record anything while the migrations disagree with the record:\n  ${blocking.map((p) => p.message).join('\n  ')}`);
  const migrations = { ...prior.migrations };
  const added = [];
  for (const m of scan.found) if (migrations[m.name] === undefined) { migrations[m.name] = m.sha256; added.push(m.name); }
  const sorted = Object.fromEntries(Object.keys(migrations).sort().map((k) => [k, migrations[k]]));
  return { record: { schema: SCHEMA, note: prior.note ?? NOTE, migrations: sorted }, added };
}

function baseRecordAt(ref, root) {
  if (!ref || /^0+$/.test(ref)) return { skipped: 'no base commit given' };
  try { execFileSync('git', ['cat-file', '-e', `${ref}^{commit}`], { cwd: root, stdio: 'ignore' }); } catch { return { skipped: `base ${ref} is not a commit here` }; }
  let text;
  try { text = execFileSync('git', ['show', `${ref}:${MIGRATION_HASHES}`], { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }); } catch { return { skipped: `no ${MIGRATION_HASHES} at ${ref.slice(0, 12)} (the record starts with 0.234)` }; }
  return { record: parseRecord(text, `${MIGRATION_HASHES} at ${ref}`) };
}

export function main(argv, root = ROOT) {
  const dir = join(root, MIGRATIONS_DIR);
  const file = join(root, MIGRATION_HASHES);
  const scan = scanMigrations(dir);
  const record = readRecord(file);
  if (argv.includes('--record')) {
    try {
      const { record: next, added } = recordNew(scan, record);
      if (added.length) writeFileSync(file, serializeRecord(next));
      console.log(added.length ? `  recorded ${added.length}: ${added.join(', ')}` : '  nothing new to record');
      return 0;
    } catch (e) { console.error(`✗ ${e.message}`); return 1; }
  }
  if (!record) { console.error(`✗ ${MIGRATION_HASHES} is missing. Create it: node scripts/check-migration-integrity.mjs --record`); return 1; }
  const i = argv.indexOf('--base');
  const base = i >= 0 ? baseRecordAt(argv[i + 1], root) : { skipped: 'no --base' };
  const problems = verify(scan, record, base.record ?? null);
  console.log(`  ${scan.found.length} migrations, ${Object.keys(record.migrations).length} recorded; base comparison: ${base.record ? `against ${argv[i + 1].slice(0, 12)}` : `not run (${base.skipped})`}`);
  for (const p of problems) console.error(`  ✗ ${p.message}`);
  if (problems.length) { console.error(`\n✗ ${problems.length} migration integrity problem(s)`); return 1; }
  console.log('✓ Every migration is recorded and unchanged');
  return 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) process.exitCode = main(process.argv.slice(2));
