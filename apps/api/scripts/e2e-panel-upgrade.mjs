#!/usr/bin/env node
/**
 * Upgrade from v0.103.0, and back up and restore, on disposable databases
 * (0.163, §154; docs/updates.md "The supported upgrade").
 *
 * v0.103.0 is GitHub's latest published release while main moved on. This is
 * the database half of upgrading a server from it, without root:
 *
 *   1. v0.103.0's own migrations (`git archive v0.103.0`) on a new scratch
 *      database: the schema a v0.103.0 server has;
 *   2. data written the way v0.103.0 stored it: a customer, a role, an owner
 *      with a password, a computer with its RustDesk node, an audit entry;
 *   3. `prisma migrate deploy` with this release's migrations, as the
 *      documented upgrade runs it;
 *   4. this release's API (dist) started against it on a loopback port: health,
 *      the owner signs in, and the version, the computer, the customer and the
 *      audit entry read back;
 *   5. `pg_dump --format=custom --no-owner --no-privileges` (rem0te-backup's
 *      flags) and `pg_restore --clean --if-exists --no-owner --no-privileges`
 *      (rem0te-restore's) into a second new scratch database, then the API
 *      started against the restored copy and read again, and no migration
 *      pending.
 *
 * Both databases are created and dropped here; their names contain "test".
 * It never touches /opt/reboot-remote, systemd, sudoers, the installer, or
 * ports 3000, 3001, 443, 4000 or 4001, and asks nothing outside loopback.
 * It does not prove install.sh, Caddy, systemd units or a second host: that is
 * roadmap ops.upgrade-vm-from-0103, which needs a disposable VM.
 *
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-panel-upgrade.mjs
 *
 * Needs the tag v0.103.0 in the checkout (CI fetches it), pg_dump and
 * pg_restore of the server's major version, and a built dist. The database
 * user must be allowed to create databases.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const API_DIR = path.resolve(here, '..');
const ROOT = path.resolve(API_DIR, '..', '..');
const FROM = 'v0.103.0';
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.UPGRADE_API_PORT ?? 4651);
const PORT2 = PORT + 1;
for (const p of [PORT, PORT2]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}: that is a production port.`); process.exit(2); }

const base = dbName.replace(/[^a-z0-9_]/g, '_').slice(0, 40);
const UPG = `${base}_u103_test`;
const RST = `${base}_u103r_test`;
const urlFor = (name) => DB.replace(/\/[^/?]+(\?|$)/, `/${name}$1`);
// pg_dump and pg_restore refuse Prisma's ?schema= parameter.
const pgUrl = (name) => urlFor(name).replace(/\?.*$/, '');

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const id = (p) => `${p}${randomBytes(10).toString('hex')}`;
const PW = 'upgrade-0103-e2e-password';

// 0.190: pg_dump and pg_restore of the server's own major version. A newer
// client writes settings the older server does not know: CI's ubuntu-latest
// image put a pg_dump 17 or later first on PATH against the postgres:16
// service, and its dump's `SET transaction_timeout = 0` failed the restore.
// rem0te-backup and rem0te-restore run the host's own client, which is the
// server's version, so that is what this suite must run too. The versioned
// directory comes first (pg_wrapper's /usr/bin/pg_dump picks the newest
// client for a remote server), then PATH; a client of another major is never
// used, and the check below names what is missing.
const majorOf = (out) => Number(/\b(\d+)(?:\.\d+)+/.exec(out ?? '')?.[1] ?? NaN);
function pgTool(tool, major) {
  for (const cand of [`/usr/lib/postgresql/${major}/bin/${tool}`, tool]) {
    const v = spawnSync(cand, ['--version'], { encoding: 'utf8' });
    if (v.status === 0 && majorOf(v.stdout) === major) return cand;
  }
  return null;
}
const HEALTH_TOKEN = randomBytes(24).toString('hex');

const admin = new PrismaClient({ datasourceUrl: DB });
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-upgrade-0103-'));
const apis = [];

async function recreate(name) {
  if (!/^[a-z0-9_]+_test$/.test(name)) throw new Error(`refusing database name ${name}`);
  await admin.$executeRawUnsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`);
  await admin.$executeRawUnsafe(`CREATE DATABASE "${name}"`);
}
async function drop(name) {
  if (!/^[a-z0-9_]+_test$/.test(name)) return;
  await admin.$executeRawUnsafe(`DROP DATABASE IF EXISTS "${name}" WITH (FORCE)`).catch(() => {});
}
const prismaCli = (args, url) => spawnSync(process.execPath, [path.join(API_DIR, 'node_modules', 'prisma', 'build', 'index.js'), ...args], {
  cwd: API_DIR, encoding: 'utf8', env: { ...process.env, DATABASE_URL: url, PRISMA_HIDE_UPDATE_MESSAGE: '1' }, timeout: 600_000,
});

async function startApi(url, port) {
  const env = {
    ...process.env, NODE_ENV: 'test', DATABASE_URL: url, PORT: String(port),
    JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
    ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
    VERSION_FILE: path.join(ROOT, 'version.json'), HEALTH_TOKEN, AUDIT_SEALER: 'off', AGENT_AUTO_UPDATE: 'off', SNAPSHOT_QUIET: 'off',
  };
  // Every sweep off, found from the API's source: a fresh API must change nothing on its own.
  const src = (d) => readdirSync(d).flatMap((n) => { const p = path.join(d, n); return statSync(p).isDirectory() ? src(p) : p.endsWith('.ts') ? [readFileSync(p, 'utf8')] : []; });
  for (const s of src(path.join(API_DIR, 'src'))) for (const m of s.matchAll(/process\.env\.([A-Z_]+_(?:SWEEP|SEALER))\b/g)) env[m[1]] = 'off';
  delete env.UPDATE_REPO_DIR;
  const p = spawn(process.execPath, [path.join(API_DIR, 'dist', 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  apis.push(p);
  const baseUrl = `http://127.0.0.1:${port}/api/v1`;
  for (let i = 0; i < 200; i++) {
    if (p.exitCode !== null) break;
    try { const r = await fetch(`${baseUrl}/healthz`); if (r.status < 500) return { p, base: baseUrl }; } catch { /* not yet */ }
    await sleep(300);
  }
  throw new Error(`API on ${port} did not start:\n${p.log.slice(-3000)}`);
}
async function stopApi(a) { a.p.kill('SIGTERM'); for (let i = 0; i < 50 && a.p.exitCode === null; i++) await sleep(100); }

async function login(a, email) {
  const r = await fetch(`${a.base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': '10.9.8.7' }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  return { status: r.status, cookie: m ? `access_token=${m[1]}` : null, body: await r.text() };
}
async function get(a, cookie, p) {
  const r = await fetch(`${a.base}${p}`, { headers: { cookie, 'x-forwarded-for': '10.9.8.7' } });
  const t = await r.text(); let j; try { j = JSON.parse(t); } catch { j = t; }
  return { status: r.status, body: j, data: j?.data };
}

async function readBack(a, label, f) {
  const h = await fetch(`${a.base}/healthz`, { headers: { 'x-rem0te-health-token': HEALTH_TOKEN } });
  const hb = await h.json().catch(() => ({}));
  const head = JSON.parse(readFileSync(path.join(ROOT, 'version.json'), 'utf8')).version;
  check(h.status === 200 && hb.database === 'up' && hb.version === head, `${label}: /healthz answers 200, database up, version ${head}`, `HTTP ${h.status} ${JSON.stringify(hb).slice(0, 300)}`);
  const s = await login(a, f.email);
  check(s.status === 200 && !!s.cookie, `${label}: the owner written at v0.103.0 signs in with the same password`, `HTTP ${s.status} ${s.body.slice(0, 300)}`);
  if (!s.cookie) return;
  const v = await get(a, s.cookie, '/admin/update/app-version');
  check(v.status === 200 && v.data?.version === head, `${label}: the running version is this release's (v${head})`, JSON.stringify(v.body).slice(0, 200));
  const ep = await get(a, s.cookie, `/endpoints/${f.endpointId}`);
  check(ep.status === 200 && (ep.data?.hostname ?? ep.data?.endpoint?.hostname) === f.hostname, `${label}: the computer reads back`, `HTTP ${ep.status} ${JSON.stringify(ep.body).slice(0, 300)}`);
  const list = await get(a, s.cookie, '/endpoints?limit=50');
  const rows = list.data?.items ?? list.data?.endpoints ?? list.data ?? [];
  check(list.status === 200 && JSON.stringify(rows).includes(f.hostname), `${label}: and is in the device list`, `HTTP ${list.status} ${JSON.stringify(list.body).slice(0, 300)}`);
  const biz = await get(a, s.cookie, '/businesses');
  check(biz.status === 200 && JSON.stringify(biz.body).includes(f.customerName), `${label}: the customer reads back`, `HTTP ${biz.status} ${JSON.stringify(biz.body).slice(0, 300)}`);
}

async function main() {
  section(`Prerequisites: ${FROM} in this checkout, pg_dump and pg_restore`);
  const tag = spawnSync('git', ['rev-parse', '--verify', '--quiet', `refs/tags/${FROM}^{commit}`], { cwd: ROOT, encoding: 'utf8' });
  check(tag.status === 0, `the tag ${FROM} is present`, `fetch it: git fetch --no-tags --depth=1 origin +refs/tags/${FROM}:refs/tags/${FROM}`);
  if (tag.status !== 0) return;
  for (const t of ['pg_dump', 'pg_restore']) check(spawnSync(t, ['--version']).status === 0, `${t} is on PATH`);
  const fromDir = path.join(work, 'from');
  const tar = execFileSync('git', ['archive', '--format=tar', FROM, 'apps/api/prisma'], { cwd: ROOT, maxBuffer: 64 * 1024 * 1024 });
  execFileSync('mkdir', ['-p', fromDir]);
  spawnSync('tar', ['-x', '-C', fromDir], { input: tar });
  const fromMigrations = readdirSync(path.join(fromDir, 'apps/api/prisma/migrations')).filter((d) => /^\d{4}_/.test(d)).sort();
  const headMigrations = readdirSync(path.join(API_DIR, 'prisma/migrations')).filter((d) => /^\d{4}_/.test(d)).sort();
  check(fromMigrations.at(-1) === '0108_dashboard_panels' && fromMigrations.every((m, i) => headMigrations[i] === m),
    `${FROM}'s ${fromMigrations.length} migrations are a prefix of this release's ${headMigrations.length}: none rewritten`, `${fromMigrations.at(-1)} / ${fromMigrations.find((m, i) => headMigrations[i] !== m) ?? ''}`);

  section(`1. ${FROM}'s schema on a new scratch database (${UPG})`);
  await recreate(UPG);
  let r = prismaCli(['migrate', 'deploy', '--schema', path.join(fromDir, 'apps/api/prisma/schema.prisma')], urlFor(UPG));
  check(r.status === 0, `${FROM}'s migrations apply`, `${r.stdout}\n${r.stderr}`.slice(-2000));
  const db = new PrismaClient({ datasourceUrl: urlFor(UPG) });
  try {
    const applied = await db.$queryRawUnsafe('SELECT migration_name FROM "_prisma_migrations" WHERE finished_at IS NOT NULL ORDER BY migration_name');
    check(applied.length === fromMigrations.length && applied.at(-1)?.migration_name === '0108_dashboard_panels', 'the database stops at 0108, as a v0.103.0 server', String(applied.length));

    section('2. Data written the way v0.103.0 stored it');
    const f = { tenantId: id('t'), roleId: id('r'), customerId: id('c'), userId: id('u'), endpointId: id('e'), nodeId: id('n'), auditId: id('a') };
    f.email = `owner-${f.userId}@upgrade.test.invalid`;
    f.hostname = `UPG-0103-${randomBytes(3).toString('hex').toUpperCase()}`;
    f.customerName = `Upgrade Customer ${randomBytes(3).toString('hex')}`;
    const hash = await argon2.hash(PW, { type: argon2.argon2id });
    const q = (sql, ...args) => db.$executeRawUnsafe(sql, ...args);
    await q(`INSERT INTO "Tenant" ("id","name","slug","updatedAt") VALUES ($1,'Upgrade MSP',$2,now())`, f.tenantId, `upgrade-${f.tenantId}`);
    await q(`INSERT INTO "Role" ("id","tenantId","name","type","isSystem","updatedAt") VALUES ($1,$2,'Business Owner','BUSINESS_OWNER',true,now())`, f.roleId, f.tenantId);
    await q(`INSERT INTO "Customer" ("id","tenantId","name","updatedAt") VALUES ($1,$2,$3,now())`, f.customerId, f.tenantId, f.customerName);
    await q(`INSERT INTO "User" ("id","email","passwordHash","firstName","lastName","updatedAt") VALUES ($1,$2,$3,'Upgrade','Owner',now())`, f.userId, f.email, hash);
    await q(`INSERT INTO "Membership" ("id","userId","tenantId","customerId","roleId","updatedAt") VALUES ($1,$2,$3,$4,$5,now())`, id('m'), f.userId, f.tenantId, f.customerId, f.roleId);
    await q(`INSERT INTO "Endpoint" ("id","tenantId","customerId","name","hostname","platform","status","isManaged","isOnline","lastSeenAt","agentVersion","updatedAt") VALUES ($1,$2,$3,$4,$4,'Windows','ACTIVE',true,true,now(),'0.103.0',now())`, f.endpointId, f.tenantId, f.customerId, f.hostname);
    await q(`INSERT INTO "RustdeskNode" ("id","tenantId","endpointId","rustdeskId","updatedAt") VALUES ($1,$2,$3,$4,now())`, f.nodeId, f.tenantId, f.endpointId, String(100000000 + Math.floor(Math.random() * 899999999)));
    await q(`INSERT INTO "ActivityLog" ("id","tenantId","actorId","action","resource","resourceId") VALUES ($1,$2,$3,'SETTINGS_UPDATED','upgrade-test',$4)`, f.auditId, f.tenantId, f.userId, f.endpointId);
    const counts = async (c) => Object.fromEntries(await Promise.all(['Tenant', 'Customer', 'User', 'Membership', 'Endpoint', 'RustdeskNode', 'ActivityLog'].map(async (t) => [t, Number((await c.$queryRawUnsafe(`SELECT count(*)::int AS n FROM "${t}"`))[0].n)])));
    const before = await counts(db);
    check(before.Endpoint >= 1 && before.ActivityLog >= 1, 'a customer, a role, an owner, a computer with its node and an audit entry are stored', JSON.stringify(before));

    section('3. prisma migrate deploy: this release\'s migrations');
    r = prismaCli(['migrate', 'deploy'], urlFor(UPG));
    check(r.status === 0, `migrate deploy from 0108 to ${headMigrations.at(-1)} exits 0`, `${r.stdout}\n${r.stderr}`.slice(-3000));
    const after = await db.$queryRawUnsafe('SELECT count(*)::int AS n, count(*) FILTER (WHERE finished_at IS NULL OR rolled_back_at IS NOT NULL)::int AS bad FROM "_prisma_migrations"');
    check(after[0].n === headMigrations.length && after[0].bad === 0, `all ${headMigrations.length} migrations recorded as finished, none failed or rolled back`, JSON.stringify(after));
    const kept = await counts(db);
    check(JSON.stringify(kept) === JSON.stringify(before), 'every row written at v0.103.0 is still there', `${JSON.stringify(before)} → ${JSON.stringify(kept)}`);
    r = prismaCli(['migrate', 'status'], urlFor(UPG));
    check(r.status === 0 && /up to date/i.test(r.stdout), 'migrate status: the schema is up to date', r.stdout.slice(-500));

    section(`4. This release's API against the upgraded database (port ${PORT})`);
    const a1 = await startApi(urlFor(UPG), PORT);
    await readBack(a1, 'upgraded', f);
    await stopApi(a1);

    section(`5. Back up and restore into a second scratch database (${RST})`);
    const serverMajor = Math.floor(Number((await db.$queryRawUnsafe('SHOW server_version_num'))[0].server_version_num) / 10000);
    const PG_DUMP = pgTool('pg_dump', serverMajor), PG_RESTORE = pgTool('pg_restore', serverMajor);
    check(!!PG_DUMP && !!PG_RESTORE, `pg_dump and pg_restore of the server's major version (${serverMajor}) are installed`, `install postgresql-client-${serverMajor}; found ${PG_DUMP ?? 'no pg_dump'}, ${PG_RESTORE ?? 'no pg_restore'}`);
    if (!PG_DUMP || !PG_RESTORE) return;
    const dump = path.join(work, 'postgres.dump');
    const atDump = await counts(db); // the API signed in and wrote audit entries since
    r = spawnSync(PG_DUMP, [pgUrl(UPG), '--format=custom', '--no-owner', '--no-privileges', '--file', dump], { encoding: 'utf8', env: { ...process.env, PGPASSFILE: '/dev/null' } });
    check(r.status === 0 && statSync(dump).size > 10_000, 'pg_dump --format=custom (rem0te-backup\'s flags)', r.stderr.slice(-800));
    await recreate(RST);
    r = spawnSync(PG_RESTORE, ['--clean', '--if-exists', '--no-owner', '--no-privileges', '--dbname', pgUrl(RST), dump], { encoding: 'utf8', env: { ...process.env, PGPASSFILE: '/dev/null' } });
    check(r.status === 0, 'pg_restore --clean --if-exists (rem0te-restore\'s flags) into an empty database', r.stderr.slice(-1500));
    const rdb = new PrismaClient({ datasourceUrl: urlFor(RST) });
    try {
      const restored = await counts(rdb);
      check(JSON.stringify(restored) === JSON.stringify(atDump) && restored.ActivityLog > kept.ActivityLog, 'the restored copy has the same rows as the dump, the API\'s own audit entries included', `${JSON.stringify(atDump)} → ${JSON.stringify(restored)}`);
      const trg = await rdb.$queryRawUnsafe(`SELECT count(*)::int AS n FROM pg_trigger WHERE NOT tgisinternal`);
      const trgSrc = await db.$queryRawUnsafe(`SELECT count(*)::int AS n FROM pg_trigger WHERE NOT tgisinternal`);
      check(trg[0].n === trgSrc[0].n && trg[0].n > 0, `and the same ${trgSrc[0].n} triggers (the audit seal and the integrity triggers come back with it)`, `${trgSrc[0].n} → ${trg[0].n}`);
    } finally { await rdb.$disconnect(); }
    r = prismaCli(['migrate', 'status'], urlFor(RST));
    check(r.status === 0 && /up to date/i.test(r.stdout), 'migrate status on the restored copy: nothing pending', r.stdout.slice(-500));
    const a2 = await startApi(urlFor(RST), PORT2);
    await readBack(a2, 'restored', f);
    await stopApi(a2);
  } finally {
    await db.$disconnect();
  }
}

try {
  await main();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e)); console.error(e);
} finally {
  for (const a of apis) if (a.exitCode === null) a.kill('SIGTERM');
  await sleep(300);
  await drop(UPG); await drop(RST);
  await admin.$disconnect();
  rmSync(work, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { console.log(failures.map((x) => `  - ${x}`).join('\n')); process.exit(1); }
console.log('ALL PASSED');
