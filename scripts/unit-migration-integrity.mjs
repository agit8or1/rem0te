#!/usr/bin/env node
/**
 * Unit tests for 0.234 (§228): scripts/check-migration-integrity.mjs on
 * temporary migration trees (and a temporary git repository for --base).
 * Never touches the repository's own migrations or record.
 *
 *   node scripts/unit-migration-integrity.mjs
 */
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SCHEMA, main, parseRecord, readRecord, recordNew, scanMigrations, serializeRecord, verify } from './check-migration-integrity.mjs';
import { MIGRATIONS_DIR, MIGRATION_HASHES, isMigrationDir, migrationSha256 } from './lib/migrations.mjs';

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');
let pass = 0, fail = 0;
const t = (name, fn) => {
  try { fn(); pass++; console.log(`  ✓ ${name}`); } catch (e) { fail++; console.log(`  ✗ ${name}\n      ${String(e.message).split('\n').join('\n      ')}`); }
};
const temps = [];
/** A temporary root holding the given migrations ({ name: sql }). */
const tree = (migs) => {
  const root = mkdtempSync(join(tmpdir(), 'rem0te-mig-'));
  temps.push(root);
  mkdirSync(join(root, MIGRATIONS_DIR), { recursive: true });
  for (const [name, sql] of Object.entries(migs)) put(root, name, sql);
  return root;
};
const put = (root, name, sql) => { mkdirSync(join(root, MIGRATIONS_DIR, name), { recursive: true }); if (sql !== null) writeFileSync(join(root, MIGRATIONS_DIR, name, 'migration.sql'), sql); };
const recordOf = (root) => readRecord(join(root, MIGRATION_HASHES));
const quiet = (fn) => { const [l, e] = [console.log, console.error]; const out = []; console.log = console.error = (...a) => out.push(a.join(' ')); try { return { rc: fn(), out: out.join('\n') }; } finally { [console.log, console.error] = [l, e]; } };
const check = (root, ...argv) => quiet(() => main(argv, root));
const kinds = (root, base) => verify(scanMigrations(join(root, MIGRATIONS_DIR)), recordOf(root), base).map((p) => p.kind).sort();
const git = (root, ...args) => execFileSync('git', args, { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });

console.log('the record');
t('--record creates the record from every migration, hashing exact bytes', () => {
  const root = tree({ '0000_base': 'CREATE TABLE a ();\n', '0001_crlf': 'CREATE TABLE b ();\r\n' });
  assert.equal(check(root).rc, 1, 'no record yet is a failure');
  assert.equal(check(root, '--record').rc, 0);
  const r = recordOf(root);
  assert.equal(r.schema, SCHEMA);
  assert.deepEqual(Object.keys(r.migrations), ['0000_base', '0001_crlf']);
  assert.equal(r.migrations['0001_crlf'], migrationSha256(Buffer.from('CREATE TABLE b ();\r\n')));
  assert.notEqual(r.migrations['0001_crlf'], migrationSha256(Buffer.from('CREATE TABLE b ();\n')), 'a CR is part of the bytes');
  assert.equal(check(root).rc, 0);
});
t('migrationSha256 refuses a string, so no caller hashes decoded or normalised text', () => {
  assert.throws(() => migrationSha256('x'), TypeError);
});

t('the record on disk keeps each name and its hash on separate lines (no Gitleaks key = value line), and parses back exactly', () => {
  const rec = { schema: SCHEMA, note: 'n', migrations: { '0012_agent_device_secret': 'a'.repeat(64), '0132_vulnerability_sentry': 'b'.repeat(64) } };
  const text = serializeRecord(rec);
  for (const line of text.split('\n')) assert.ok(!(/secret|sentry/.test(line) && /[0-9a-f]{64}/.test(line)), line);
  assert.deepEqual(parseRecord(text, 't').migrations, rec.migrations);
  assert.throws(() => parseRecord(JSON.stringify({ schema: SCHEMA, migrations: { a: 'b' } }), 't'), /not a/);
  assert.throws(() => parseRecord(JSON.stringify({ schema: SCHEMA, migrations: [{ name: 'a', sha256: 'x' }, { name: 'a', sha256: 'y' }] }), 't'), /recorded twice/);
});

console.log('failures');
t('a recorded migration whose file changed fails, and says to put the change in a new migration', () => {
  const root = tree({ '0000_base': 'CREATE TABLE a ();\n' });
  check(root, '--record');
  put(root, '0000_base', 'CREATE TABLE a (id int);\n');
  const r = check(root);
  assert.equal(r.rc, 1);
  assert.match(r.out, /0000_base: migration\.sql changed since it was recorded/);
  assert.match(r.out, /put the change in a new migration/);
  put(root, '0000_base', 'CREATE TABLE a ();\r\n');
  assert.deepEqual(kinds(root), ['changed'], 'a line-ending change is a change');
});
t('a recorded migration that was deleted fails; so does one whose migration.sql went', () => {
  const root = tree({ '0000_base': 'A;\n', '0001_next': 'B;\n' });
  check(root, '--record');
  rmSync(join(root, MIGRATIONS_DIR, '0001_next'), { recursive: true });
  rmSync(join(root, MIGRATIONS_DIR, '0000_base', 'migration.sql'));
  assert.deepEqual(kinds(root), ['deleted', 'sql-gone']);
  assert.equal(check(root).rc, 1);
});
t('a migration directory that is not recorded fails, and the error names --record', () => {
  const root = tree({ '0000_base': 'A;\n' });
  check(root, '--record');
  put(root, '0001_new', 'B;\n');
  const r = check(root);
  assert.equal(r.rc, 1);
  assert.match(r.out, /0001_new: not in apps\/api\/prisma\/migration-hashes\.json\. Add it in the same commit: node scripts\/check-migration-integrity\.mjs --record/);
});
t('a directory not named NNNN_name fails, as release-evidence.mjs would not classify it; a loose file is ignored', () => {
  const root = tree({ '0000_base': 'A;\n' });
  check(root, '--record');
  put(root, 'hotfix', 'B;\n');
  writeFileSync(join(root, MIGRATIONS_DIR, 'migration_lock.toml'), 'provider = "postgresql"\n');
  assert.deepEqual(kinds(root), ['stray']);
  for (const [n, ok] of [['0000_baseline', true], ['0183_password_change_attested', true], ['hotfix', false], ['183_x', false], ['0001_', false], ['0001_a-b', false]]) assert.equal(isMigrationDir(n), ok, n);
});

console.log('--record never rewrites');
t('--record adds only new migrations: an existing hash is kept byte for byte', () => {
  const root = tree({ '0000_base': 'A;\n' });
  check(root, '--record');
  const before = recordOf(root).migrations['0000_base'];
  put(root, '0001_new', 'B;\n');
  assert.equal(check(root, '--record').rc, 0);
  const after = recordOf(root).migrations;
  assert.equal(after['0000_base'], before);
  assert.equal(after['0001_new'], migrationSha256(Buffer.from('B;\n')));
});
t('--record writes nothing while a recorded migration differs: the edit cannot be recorded over', () => {
  const root = tree({ '0000_base': 'A;\n' });
  check(root, '--record');
  const file = join(root, MIGRATION_HASHES);
  const bytes = readFileSync(file, 'utf8');
  put(root, '0000_base', 'A; DROP TABLE b;\n');
  put(root, '0001_new', 'B;\n');
  const r = check(root, '--record');
  assert.equal(r.rc, 1);
  assert.match(r.out, /refusing to record anything/);
  assert.equal(readFileSync(file, 'utf8'), bytes, 'the record is unchanged');
  rmSync(join(root, MIGRATIONS_DIR, '0000_base'), { recursive: true });
  assert.equal(check(root, '--record').rc, 1, 'nor over a deleted one');
  assert.equal(readFileSync(file, 'utf8'), bytes);
});
t('recordNew, called directly, keeps every prior hash even when it is handed a scan with new entries', () => {
  const prior = { schema: SCHEMA, note: 'n', migrations: { '0000_a': 'a'.repeat(64) } };
  const scan = { found: [{ name: '0000_a', sha256: 'a'.repeat(64) }, { name: '0001_b', sha256: 'b'.repeat(64) }], strays: [] };
  const { record, added } = recordNew(scan, prior);
  assert.deepEqual(added, ['0001_b']);
  assert.equal(record.migrations['0000_a'], 'a'.repeat(64));
  assert.equal(prior.migrations['0001_b'], undefined, 'the prior record object is not mutated');
  assert.throws(() => recordNew({ found: [{ name: '0000_a', sha256: 'c'.repeat(64) }], strays: [] }, prior), /refusing/);
});

console.log('--base');
t('a hash recorded at the base commit that changed or went from the record fails, even with the migration changed to match', () => {
  const root = tree({ '0000_base': 'A;\n', '0001_next': 'B;\n' });
  check(root, '--record');
  git(root, 'init', '-q'); git(root, 'add', '.');
  git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'base');
  const base = git(root, 'rev-parse', 'HEAD').trim();
  assert.equal(check(root, '--base', base).rc, 0);
  // Edit the migration and rewrite its hash by hand: the tree agrees with the record, the base does not.
  put(root, '0000_base', 'A; ALTER TABLE x;\n');
  const r = recordOf(root);
  r.migrations['0000_base'] = migrationSha256(Buffer.from('A; ALTER TABLE x;\n'));
  delete r.migrations['0001_next'];
  rmSync(join(root, MIGRATIONS_DIR, '0001_next'), { recursive: true });
  writeFileSync(join(root, MIGRATION_HASHES), serializeRecord(r));
  assert.deepEqual(kinds(root), [], 'without the base the hand edit would pass');
  const out = check(root, '--base', base);
  assert.equal(out.rc, 1);
  assert.match(out.out, /0000_base: its recorded hash changed since the base commit/);
  assert.match(out.out, /0001_next: recorded at the base commit and removed from the record since/);
});
t('a base with no record, an all-zero base or an unknown one is said to be not compared, never passed silently', () => {
  const root = tree({ '0000_base': 'A;\n' });
  git(root, 'init', '-q'); writeFileSync(join(root, 'x'), 'x'); git(root, 'add', 'x');
  git(root, '-c', 'user.name=t', '-c', 'user.email=t@example.com', 'commit', '-qm', 'before the record');
  const base = git(root, 'rev-parse', 'HEAD').trim();
  check(root, '--record');
  for (const ref of [base, '0000000000000000000000000000000000000000', 'deadbeef']) {
    const r = check(root, '--base', ref);
    assert.equal(r.rc, 0);
    assert.match(r.out, /base comparison: not run \(/);
  }
});

console.log('the repository');
t('the committed record covers every migration directory here, and every hash is the file\'s bytes', () => {
  const scan = scanMigrations(join(ROOT, MIGRATIONS_DIR));
  const rec = readRecord(join(ROOT, MIGRATION_HASHES));
  assert.deepEqual(verify(scan, rec), []);
  assert.deepEqual(Object.keys(rec.migrations).sort(), scan.found.map((m) => m.name).sort());
});

for (const d of temps) rmSync(d, { recursive: true, force: true });
console.log(`\nunit-migration-integrity: ${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
