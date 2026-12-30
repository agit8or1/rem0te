#!/usr/bin/env node
/**
 * End-to-end proof of the Connect audit trail's signed checkpoints and export
 * (0.307, connect.audit-checkpoints), on a scratch database, with the compiled
 * code (dist/) and the vendored kit's own verifier:
 *
 *   - sealed Connect rows (and only Connect rows, only once sealed) become the
 *     protocol's chain: seq from 1, entryHash from the genesis hash, the kit's
 *     redaction (no token or key survives);
 *   - the tables refuse UPDATE and DELETE;
 *   - audit-checkpoint+jwt signed with the audit checkpoint key, none without it;
 *   - `rem0te-audit connect-export` writes agit8or-connect-audit-export/1 that
 *     the kit's verifyAuditExport accepts; `connect-verify-export` accepts it
 *     and refuses an altered record, a removed entry, another issuer, another
 *     key and a history that disagrees with a kept checkpoint;
 *   - `connect-verify` recomputes the trail in the database.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-connect-audit.mjs
 */
import { ActivityAction, PrismaClient } from '@prisma/client';
import { spawnSync } from 'node:child_process';
import { createPublicKey, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }

const { AuditChainService } = require(path.join(dist, 'audit', 'audit-chain.service.js'));
const { ConnectAuditTrail, CONNECT_AUDIT_ACTIONS } = require(path.join(dist, 'connect', 'connect-audit-trail.js'));
const kit = require(path.join(dist, 'connect', 'vendor', 'agit8or-connect', 'src', 'index.js'));
const prisma = new PrismaClient();
const tmp = mkdtempSync(path.join(tmpdir(), 'connect-audit-e2e-'));
const cli = (args) => spawnSync(process.execPath, [path.join(dist, 'cli', 'rem0te-audit.js'), ...args], { encoding: 'utf8', env: { ...process.env, DATABASE_URL: DB } });

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const sealer = new AuditChainService(prisma, { log: async () => {} });
async function sealAll() { for (let i = 0; i < 40; i++) { if ((await sealer.seal(new Date(Date.now() + 60_000))) === 0) return; } }
const trail = new ConnectAuditTrail(prisma);
const { privateKey: key, publicKey: pub } = generateKeyPairSync('ed25519');
const { publicKey: otherPub } = generateKeyPairSync('ed25519');
const pubFile = path.join(tmp, 'checkpoint.pub');
writeFileSync(pubFile, pub.export({ type: 'spki', format: 'pem' }));
const otherFile = path.join(tmp, 'other.pub');
writeFileSync(otherFile, otherPub.export({ type: 'spki', format: 'pem' }));
const TOKEN = `eyJ${'a'.repeat(14)}.${'b'.repeat(14)}.${'c'.repeat(14)}`;

async function all() {
  const inst = await prisma.connectInstallation.findUnique({ where: { id: 'this' } })
    ?? await prisma.connectInstallation.create({ data: { id: 'this', installationId: `inst-${randomBytes(6).toString('hex')}` } });
  const ISSUER = inst.installationId;
  const tenant = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');

  section('Projection: sealed Connect rows only, in the protocol\'s chain');
  await sealAll();
  await trail.tick(null);
  const before = await prisma.connectAuditEntry.count();
  const conn = randomUUID();
  const mine = [];
  for (const [action, op] of [['CONNECT_PAIRING', 'pair_code_sent'], ['CONNECT_CREDENTIAL', 'token_issued'], ['CONNECT_SYNC', 'sync_now']]) {
    mine.push(await prisma.activityLog.create({ data: { action, tenantId: tenant.id, resource: 'connect_connection', resourceId: conn, metadata: { op, scopes: ['events:publish'], token: TOKEN, error_code: 'none' } } }));
  }
  const other = await prisma.activityLog.create({ data: { action: 'LOGIN_SUCCESS', tenantId: tenant.id, metadata: { op: 'not connect' } } });
  let r = await trail.project();
  check(r === 0 || (await prisma.connectAuditEntry.count({ where: { sourceSeq: { in: mine.map((m) => m.seq) } } })) === 0, 'an unsealed row is not projected');
  await sealAll();
  await trail.tick(null);
  const rows = await prisma.connectAuditEntry.findMany({ where: { sourceSeq: { in: [...mine.map((m) => m.seq), other.seq] } }, orderBy: { seq: 'asc' } });
  check(rows.length === 3 && rows.every((x, i) => x.sourceSeq === mine[i].seq), 'once sealed, each Connect row is one entry, in ActivityLog order; a non-Connect row is not', JSON.stringify(rows.map((x) => String(x.sourceSeq))));
  const all = await prisma.connectAuditEntry.findMany({ orderBy: { seq: 'asc' } });
  check(all.length >= before + 3 && all.every((x, i) => x.seq === BigInt(i + 1)) && kit.verifyChain(all.map((x) => ({ record: JSON.parse(x.record), prev_hash: x.prevHash, hash: x.hash }))) === null,
    'the trail is contiguous from seq 1 and chains from the genesis hash by the kit\'s entryHash');
  const rec = JSON.parse(rows[1].record);
  check(rec.action === 'CONNECT_CREDENTIAL' && rec.resource_id === conn && rec.detail.op === 'token_issued' && rec.detail.error_code === 'none'
    && /^redacted:[0-9a-f]{12}$/.test(rec.detail.token) && !rows.some((x) => x.record.includes(TOKEN)), 'the record is the kit\'s redaction: ids, codes and counts kept, the token replaced by a marker', rows[1].record.slice(0, 300));
  check(JSON.stringify([...CONNECT_AUDIT_ACTIONS].sort()) === JSON.stringify(Object.values(ActivityAction).filter((a) => a.startsWith('CONNECT_')).sort()) && CONNECT_AUDIT_ACTIONS.includes('CONNECT_PAIRING') && !CONNECT_AUDIT_ACTIONS.includes('LOGIN_SUCCESS'), 'every CONNECT_ action of the enum is a Connect audit action, and nothing else', CONNECT_AUDIT_ACTIONS.join());
  const again = await trail.tick(null);
  check(again.appended === 0 && again.checkpoint === null, 'a second pass appends nothing; with no key, no checkpoint is signed');
  const upd = await prisma.$executeRawUnsafe(`UPDATE connect_audit SET record = '{}' WHERE seq = $1`, rows[0].seq).then(() => 'updated', (e) => String(e.message));
  const del = await prisma.$executeRawUnsafe('DELETE FROM connect_audit WHERE seq = $1', rows[0].seq).then(() => 'deleted', (e) => String(e.message));
  check(/append-only/.test(upd) && /append-only/.test(del), 'the database refuses to edit or delete an entry', `${upd.slice(0, 120)} | ${del.slice(0, 120)}`);

  section('Signed checkpoints');
  const cp = await trail.checkpoint(key, { force: true });
  check(cp && cp.seq === Number(all[all.length - 1].seq) && cp.hash === all[all.length - 1].hash, 'a checkpoint is signed at the head', JSON.stringify(cp));
  const claims = kit.verifyCheckpoint(cp.jws, pub, ISSUER);
  const header = JSON.parse(Buffer.from(cp.jws.split('.')[0], 'base64url').toString());
  check(header.typ === 'audit-checkpoint+jwt' && header.alg === 'EdDSA' && header.kid === kit.thumbprint(pub) && claims.iss === ISSUER && claims.seq === cp.seq,
    'it is an audit-checkpoint+jwt, EdDSA, the key\'s thumbprint as kid, the installation as issuer', JSON.stringify(header));
  check(await trail.checkpoint(key, { force: true }) === null, 'no second checkpoint while the head has not moved');
  const cpDel = await prisma.$executeRawUnsafe('DELETE FROM connect_audit_checkpoint WHERE seq = $1', BigInt(cp.seq)).then(() => 'deleted', (e) => String(e.message));
  check(/append-only/.test(cpDel), 'a checkpoint cannot be deleted', cpDel.slice(0, 120));
  const early = { seq: cp.seq, hash: cp.hash };
  await prisma.activityLog.create({ data: { action: 'CONNECT_CONNECTION_CHANGED', tenantId: tenant.id, resource: 'connect_connection', resourceId: conn, metadata: { op: 'paused' } } });
  await sealAll();
  await trail.project();
  check(await trail.checkpoint(key, { now: Math.floor(Date.now() / 1000) + 1 }) === null, 'a moved head waits for the checkpoint interval');
  const cp2 = await trail.checkpoint(key, { now: Math.floor(Date.now() / 1000) + 901 });
  check(cp2 && cp2.seq === cp.seq + 1, 'after the interval the moved head is checkpointed', JSON.stringify(cp2));

  section('Export: agit8or-connect-audit-export/1');
  const out = path.join(tmp, 'export.json');
  let x = cli(['connect-export', '--pub', pubFile, '--out', out]);
  check(x.status === 0 && /verified/.test(x.stdout), 'rem0te-audit connect-export writes the bundle, verified', x.stdout + x.stderr);
  const bundle = JSON.parse(readFileSync(out, 'utf8'));
  check(bundle.format === 'agit8or-connect-audit-export/1' && bundle.issuer === ISSUER && bundle.start_seq === 1 && bundle.start_prev === kit.GENESIS && bundle.checkpoint === cp2.jws
    && bundle.entries.length === cp2.seq, 'the bundle: the format, the issuer, from seq 1 at the genesis hash, every entry, ending at the newest checkpoint');
  const v = kit.verifyAuditExport(bundle, pub, ISSUER, [early]);
  check(v.seq === cp2.seq && v.count === cp2.seq, 'the kit\'s own verifier accepts it, with the earlier checkpoint kept');
  x = cli(['connect-export', '--pub', pubFile, '--out', out]);
  check(x.status === 2 && /exists/.test(x.stderr), 'an existing file is never overwritten', x.stderr);
  x = cli(['connect-export', '--pub', otherFile, '--out', path.join(tmp, 'other.json')]);
  check(x.status === 1, 'with another public key, nothing is written (the checkpoint does not verify)', x.stdout + x.stderr);
  const part = path.join(tmp, 'part.json');
  x = cli(['connect-export', '--pub', pubFile, '--out', part, '--after', String(cp.seq)]);
  const pb = JSON.parse(readFileSync(part, 'utf8'));
  check(x.status === 0 && pb.start_seq === cp.seq + 1 && pb.start_prev === cp.hash && pb.entries.length === 1, 'an export after a kept checkpoint continues from its hash');

  const verifyX = (file, extra = []) => cli(['connect-verify-export', file, '--pub', pubFile, '--issuer', ISSUER, ...extra]);
  const kept = path.join(tmp, 'kept.json');
  writeFileSync(kept, JSON.stringify([early]));
  x = verifyX(out, ['--checkpoints', kept]);
  check(x.status === 0 && /intact/.test(x.stdout), 'connect-verify-export accepts it, against the kept checkpoint', x.stdout);
  const tamper = (name, f) => { const b = JSON.parse(JSON.stringify(bundle)); f(b); const p = path.join(tmp, `${name}.json`); writeFileSync(p, JSON.stringify(b)); return p; };
  x = verifyX(tamper('altered', (b) => { b.entries[0].record.action = 'CONNECT_DENIED'; }));
  check(x.status === 1 && /chain broken/.test(x.stdout), 'an altered record is refused', x.stdout);
  x = verifyX(tamper('removed', (b) => { b.entries.splice(1, 1); }));
  check(x.status === 1 && /out of sequence|chain broken/.test(x.stdout), 'a removed entry is refused', x.stdout);
  x = verifyX(tamper('truncated', (b) => { b.entries.pop(); }));
  check(x.status === 1 && /signed checkpoint/.test(x.stdout), 'an export that stops short of its checkpoint is refused', x.stdout);
  x = cli(['connect-verify-export', out, '--pub', pubFile, '--issuer', 'inst-someone-else']);
  check(x.status === 1 && /another installation/.test(x.stdout), 'another issuer is refused', x.stdout);
  x = cli(['connect-verify-export', out, '--pub', otherFile, '--issuer', ISSUER]);
  check(x.status === 1 && /checkpoint does not verify/.test(x.stdout), 'another key is refused', x.stdout);
  const wrongKept = path.join(tmp, 'wrong-kept.json');
  writeFileSync(wrongKept, JSON.stringify([{ seq: early.seq, hash: 'f'.repeat(64) }]));
  x = verifyX(out, ['--checkpoints', wrongKept]);
  check(x.status === 1 && /differs from the published checkpoint/.test(x.stdout), 'a history that disagrees with a kept checkpoint is refused', x.stdout);

  section('The trail in the database');
  x = cli(['connect-verify', '--pub', pubFile]);
  check(x.status === 0 && /intact/.test(x.stdout), 'connect-verify recomputes the chain and every checkpoint', x.stdout);
  x = cli(['connect-verify', '--pub', otherFile]);
  check(x.status === 1 && /not signed by the given key/.test(x.stdout), 'and names a checkpoint another key did not sign', x.stdout);
}

try {
  await all();
} catch (e) {
  fail++; failures.push(String(e?.stack ?? e).slice(0, 2000));
  console.error(e);
} finally {
  rmSync(tmp, { recursive: true, force: true });
  await prisma.$disconnect();
  await sleep(10);
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
