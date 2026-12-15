#!/usr/bin/env node
/**
 * End-to-end proof of §194 (0.202, sec.standard-agent-portal-trust): Legacy
 * allowed is retired, and the standard (legacy) agent is read-only until it
 * is migrated to the signed agent. The owner's decision of 2026-12-14.
 * Against a scratch API this suite starts itself, WITHOUT the test switch
 * (LEGACY_AGENT_CODE_TEST), with a repository of its own:
 *
 *   - a stored legacy_allowed (with portal migration on) is retired at
 *     start-up to signed_only, portal migration off, legacyRetiredAt set;
 *     one PLATFORM_SETTINGS_UPDATED with reason legacy_allowed_retired, and
 *     no second one after racing reads or a restart; an open review asking
 *     for legacy_allowed is superseded and audited;
 *   - setting legacy_allowed is refused (400 LEGACY_ALLOWED_RETIRED, no
 *     review requested), and approving an old review for it is refused (409);
 *   - a standard agent's heartbeat is still accepted: liveness, its live
 *     sample, the read-only collections, monitoring;
 *   - every code-carrying path is refused for it: the heartbeat hands no
 *     RustDesk update, reinstall or rotation (a staged one stays staged and
 *     undelivered), no action, no terminal or MSA poll; windows.ps1 serves
 *     the refusal; the console refuses a rotation, a reinstall, Update agent,
 *     a terminal and a file transfer;
 *   - a signed agent on the same server still gets its rotation;
 *   - the migration to the signed agent is still offered: the Agent card
 *     says read-only and offers it, the fleet notice counts the computer,
 *     a migration request is handed out by its nonce, and windows.ps1 serves
 *     the migration script for that nonce.
 *
 * The repository is a stand-in: unsigned JSON in the shape the portal reads
 * (it parses served metadata without verifying; agents verify). Nothing runs
 * on a real Windows computer.
 *
 * Port 4891 (the API); 4892–4893 reserved. Scratch or test database only:
 * it writes the platform's trust setting, and puts it back as it found it.
 *
 * Run:  DATABASE_URL=…/rem0te_…_scratch node scripts/e2e-standard-agent-read-only.mjs
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.STANDARD_READ_ONLY_API_PORT ?? 4891);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'standard-ro-e2e-password-123';
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = (x) => JSON.stringify(x);

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

// ── A stand-in repository, in the shape UpdateTrustService reads ────────────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-standard-ro-'));
const repo = path.join(work, 'repo');
mkdirSync(path.join(repo, 'metadata'), { recursive: true });
mkdirSync(path.join(repo, 'targets', 'windows'), { recursive: true });
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent '), randomBytes(64)]);
const agentSha = sha(agentBin);
writeFileSync(path.join(repo, 'targets', 'windows', `${agentSha}.rem0te-agent.exe`), agentBin);
const exp = new Date(Date.now() + 30 * 86_400_000).toISOString();
const meta = (f, signed) => writeFileSync(path.join(repo, 'metadata', f), J({ signed, signatures: [] }));
meta('root.json', { _type: 'root', version: 1, expires: exp, roles: { root: { keyids: ['a', 'b'], threshold: 2 } } });
meta('1.root.json', { _type: 'root', version: 1, expires: exp, roles: { root: { keyids: ['a', 'b'], threshold: 2 } } });
meta('timestamp.json', { _type: 'timestamp', version: 1, expires: exp, meta: { 'snapshot.json': { version: 1 } } });
meta('1.snapshot.json', { _type: 'snapshot', version: 1, expires: exp, meta: { 'targets.json': { version: 1 } } });
meta('1.targets.json', { _type: 'targets', version: 1, expires: exp, targets: { 'windows/rem0te-agent.exe': { length: agentBin.length, hashes: { sha256: agentSha }, custom: { version: '0.199.0' } } } });

// ── The API: no LEGACY_AGENT_CODE_TEST, whatever the caller exported ─────────
const baseEnv = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT), UPDATE_REPO_DIR: repo,
  PUBLIC_API_URL: 'https://portal.scratch.example.com',
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SCORE_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
  RETENTION_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', ROTATE_AFTER_USE_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', TRAY_SWEEP: 'off',
};
delete baseEnv.LEGACY_AGENT_CODE_TEST;
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: baseEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 180; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(30);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body === undefined ? undefined : J(body) });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await req('POST', '/auth/login', { s, body: { email, password: PW } });
  const m = r.setCookie.match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login ${email}: ${r.status} ${r.text.slice(0, 200)}`);
  s.cookie = `access_token=${m[1]}`;
  const u = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const st = u.setCookie.match(/step_up=([^;]+)/);
  if (u.status !== 200 || !st) throw new Error(`step-up ${email}: ${u.status}`);
  s.stepUp = st[1];
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code;
const data = (r) => r.body?.data ?? r.body;
const retiredRows = (since) => prisma.activityLog.findMany({ where: { resource: 'update_trust', createdAt: { gte: since } }, select: { metadata: true, actorId: true } })
  .then((rows) => rows.filter((r) => r.metadata?.reason === 'legacy_allowed_retired'));

const created = { users: [], endpoints: [], business: null };
let saved = null;

async function main() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  saved = await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { updateTrustMode: true, legacyPortalMigration: true, legacyRetiredAt: true } });

  section('Fixtures (synthetic): two Platform Admins, a standard and a signed computer, a stored Legacy allowed');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `sro-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SRO', lastName: tag, status: 'ACTIVE', isPlatformAdmin: true } }); created.users.push(u.id); return u; };
  const admin1 = await mkUser('admin1');
  const admin2 = await mkUser('admin2');
  const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SRO Lab ${sfx}` } });
  created.business = biz.id;
  const mkEp = async (name, signed) => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name, hostname: name, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, lastSeenAt: new Date(),
      agentVersion: signed ? '0.199.0' : '0.198.1', updateChannel: signed ? 'signed' : 'legacy', ...(signed ? { signedSeenAt: new Date(), agentSha256: agentSha } : {}),
    } });
    created.endpoints.push(e.id);
    const secret = randomBytes(16).toString('hex');
    const node = await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: String(100000000 + ((Math.random() * 899999999) | 0)), agentSecretHash: sha(secret) } });
    return { id: e.id, nodeId: node.id, rid: node.rustdeskId, secret };
  };
  const std = await mkEp(`SRO-STD-${sfx}`, false);
  const sgn = await mkEp(`SRO-SGN-${sfx}`, true);
  // An open review asking for legacy_allowed, from before the upgrade.
  const oldReq = await prisma.trustChangeRequest.create({ data: {
    kind: 'update_trust', target: 'singleton', requestedById: admin2.id, before: { mode: 'signed_only' }, after: { mode: 'legacy_allowed', legacyPortalMigration: false },
    payload: { value: { mode: 'legacy_allowed', legacyPortalMigration: false }, widening: ['legacy agents may run portal-served installers again'] },
  } });
  // The stored mode as a 0.198 server that chose Legacy allowed (and had portal migration on) left it.
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, update: { updateTrustMode: 'legacy_allowed', legacyPortalMigration: true, legacyRetiredAt: null }, create: { id: 'singleton', updateTrustMode: 'legacy_allowed', legacyPortalMigration: true } });
  const t0 = new Date(Date.now() - 1000);
  check(true, 'a standard Windows computer (0.198.1, legacy), a signed one, a pending legacy_allowed review, and legacy_allowed stored with portal migration on');

  section('Upgrade: the stored legacy_allowed is retired at start-up, audited once');
  startApi();
  await waitUp();
  await sleep(500);
  let row = await prisma.platformSettings.findUnique({ where: { id: 'singleton' } });
  check(row.updateTrustMode === 'signed_only' && row.legacyPortalMigration === false && row.legacyRetiredAt instanceof Date,
    'before any request: signed_only, portal migration off, legacyRetiredAt stamped', J({ m: row.updateTrustMode, p: row.legacyPortalMigration, r: row.legacyRetiredAt }));
  let rows = await retiredRows(t0);
  check(rows.length === 1 && rows[0].actorId === null && rows[0].metadata?.before?.mode === 'legacy_allowed' && rows[0].metadata?.before?.legacyPortalMigration === true
    && rows[0].metadata?.after?.mode === 'signed_only' && rows[0].metadata?.after?.legacyPortalMigration === false,
    'one PLATFORM_SETTINGS_UPDATED, no actor, reason legacy_allowed_retired, with before and after', J(rows));
  const oldNow = await prisma.trustChangeRequest.findUnique({ where: { id: oldReq.id } });
  const sup = await prisma.activityLog.findMany({ where: { action: 'TRUST_CHANGE_DECIDED', createdAt: { gte: t0 } }, select: { metadata: true } });
  check(oldNow.status === 'SUPERSEDED' && sup.some((a) => a.metadata?.reason === 'legacy_allowed_retired' && (a.metadata?.requests ?? []).includes(oldReq.id)),
    'the open legacy_allowed review is superseded, and that is audited', J({ s: oldNow.status, n: sup.length }));

  const A1 = await login(admin1.email);
  const A2 = await login(admin2.email);
  const reads = await Promise.all([1, 2, 3].map(() => req('GET', '/admin/update-trust', { s: A1 })));
  check(reads.every((r) => r.status === 200 && data(r).mode === 'signed_only' && data(r).legacyRetired === true), 'GET /admin/update-trust: signed only, legacyRetired', J(reads.map((r) => [r.status, data(r)?.mode, data(r)?.legacyRetired])));
  await stopApi();
  startApi();
  await waitUp();
  await sleep(500);
  rows = await retiredRows(t0);
  check(rows.length === 1, 'three racing reads and a restart later: still exactly one audit entry', String(rows.length));

  section('Legacy allowed cannot be set');
  {
    const before = await prisma.trustChangeRequest.count({ where: { kind: 'update_trust' } });
    const r = await req('PUT', '/admin/update-trust/mode', { s: A1, body: { mode: 'legacy_allowed', legacyPortalMigration: false } });
    check(r.status === 400 && code(r) === 'LEGACY_ALLOWED_RETIRED', 'PUT legacy_allowed: 400 LEGACY_ALLOWED_RETIRED', `${r.status} ${code(r)}`);
    check(await prisma.trustChangeRequest.count({ where: { kind: 'update_trust' } }) === before, 'no review is requested for it either');
    const late = await prisma.trustChangeRequest.create({ data: {
      kind: 'update_trust', target: 'singleton', requestedById: admin2.id, before: {}, after: { mode: 'legacy_allowed' },
      payload: { value: { mode: 'legacy_allowed', legacyPortalMigration: false }, widening: ['x'] },
    } });
    const ap = await req('POST', `/security-controls/trust-changes/${late.id}/decision`, { s: A1, body: { decision: 'APPROVE' } });
    const lateNow = await prisma.trustChangeRequest.findUnique({ where: { id: late.id } });
    row = await prisma.platformSettings.findUnique({ where: { id: 'singleton' } });
    check(ap.status === 409 && code(ap) === 'LEGACY_ALLOWED_RETIRED' && lateNow.status === 'PENDING' && row.updateTrustMode === 'signed_only',
      'approving a review for legacy_allowed: 409, nothing claimed, nothing applied', `${ap.status} ${code(ap)} ${lateNow.status} ${row.updateTrustMode}`);
    await prisma.trustChangeRequest.delete({ where: { id: late.id } });
    const t = await req('PUT', '/admin/update-trust/mode', { s: A1, body: { mode: 'signed_only', legacyPortalMigration: false } });
    check(t.status === 200 && data(t).mode === 'signed_only', 'signed_only (tightening) still applies at once', `${t.status} ${t.text.slice(0, 160)}`);
  }

  // Code-carrying work staged for both computers the way the database would hold it.
  const sgnRot = await req('POST', `/endpoints/${sgn.id}/rotate-credential`, { s: A1 });
  check(sgnRot.status < 300, 'a rotation for the signed computer is staged through the console', `${sgnRot.status} ${sgnRot.text.slice(0, 160)}`);
  const sgnNode = await prisma.rustdeskNode.findUnique({ where: { id: sgn.nodeId } });
  await prisma.rustdeskNode.update({ where: { id: std.nodeId }, data: {
    pendingPassword: sgnNode.pendingPassword, pendingPasswordAt: new Date(), rotationRequestedAt: new Date(), rotationDeliveredAt: null,
    reinstallRequestedAt: new Date(), updateRequestedAt: new Date(), updateTargetVersion: '9.9.9',
  } });

  const stdBeat = (extra = {}) => req('POST', '/enrollment/heartbeat', { body: {
    rustdeskId: std.rid, agentSecret: std.secret, agentVersion: '0.198.1', platform: 'Windows', hostname: `SRO-STD-${sfx}`, rustdeskVersion: '1.4.5',
    cpuLoadPercent: 12, memoryTotalMb: 16384, memoryFreeMb: 8000, systemDiskTotalMb: 500000, systemDiskFreeMb: 250000, uptimeSeconds: 3600, ...extra,
  } });

  section('A standard agent still reports (read-only)');
  {
    const inv = await req('POST', `/endpoints/${std.id}/inventory/refresh`, { s: A1 });
    check(inv.status < 300, 'an inventory refresh (a read-only collection) can still be asked for', `${inv.status} ${inv.text.slice(0, 160)}`);
    const seenBefore = (await prisma.endpoint.findUnique({ where: { id: std.id } })).lastSeenAt;
    await sleep(20);
    const hb = await stdBeat();
    const d = data(hb);
    check((hb.status === 200 || hb.status === 201) && d?.authenticated === true && d?.found === true, 'the heartbeat is accepted and authenticated', `${hb.status} ${hb.text.slice(0, 200)}`);
    const ep = await prisma.endpoint.findUnique({ where: { id: std.id } });
    check(ep.lastSeenAt > seenBefore && ep.isOnline && ep.updateChannel === 'legacy' && ep.agentVersion === '0.198.1', 'liveness, channel and version recorded', J({ c: ep.updateChannel, v: ep.agentVersion }));
    check(Array.isArray(d?.commands) && d.commands.some((c) => c.type === 'INVENTORY_REFRESH'), 'it is handed the read-only collection', J(d?.commands));
    check('monitor' in (d ?? {}) && Array.isArray(d?.diagnostics), 'the monitoring and diagnostics blocks are still answered', J(Object.keys(d ?? {})));

    section('Every code-carrying path is closed to it');
    check(d?.updateRustdesk === null, 'no RustDesk update, though one is staged (updateRequestedAt, 9.9.9)', J(d?.updateRustdesk));
    check(d?.reinstallAgent === null, 'no reinstall, though one is requested', J(d?.reinstallAgent));
    check(d?.rotate === null, 'no password rotation, though one is staged', d?.rotate ? 'a password went out' : '');
    const node = await prisma.rustdeskNode.findUnique({ where: { id: std.nodeId } });
    check(!!node.pendingPassword && node.rotationDeliveredAt === null, 'the staged rotation stays staged and is not recorded as delivered');
    check((d?.actions ?? []).length === 0 && !d?.remotePoll && !d?.msaPoll && !d?.patchScan, 'no approved action, terminal or MSA poll, or patch scan', J({ a: d?.actions, r: d?.remotePoll, m: d?.msaPoll }));
    const hb2 = await stdBeat({ updateChannel: 'legacy' });
    const d2 = data(hb2);
    check(d2?.updateRustdesk === null && d2?.reinstallAgent === null && d2?.rotate === null, 'the same when it says legacy explicitly');
    const ps = await req('GET', '/public/install/windows.ps1');
    check(/Refused: signed-only update policy/.test(ps.text) && !/\birm\b|\biex\b|Invoke-WebRequest/i.test(ps.text), 'windows.ps1 (what a reinstall would fetch) serves the refusal', ps.text.slice(0, 120));

    const rot = await req('POST', `/endpoints/${std.id}/rotate-credential`, { s: A1 });
    check(rot.status === 409 && code(rot) === 'STANDARD_AGENT_READ_ONLY', 'console: Rotate password refused, STANDARD_AGENT_READ_ONLY', `${rot.status} ${code(rot)}`);
    const re = await req('POST', `/endpoints/${std.id}/reinstall-agent`, { s: A1 });
    check(re.status === 409 && code(re) === 'STANDARD_AGENT_READ_ONLY', 'console: Reinstall agent refused', `${re.status} ${code(re)}`);
    const up = await req('POST', `/endpoints/${std.id}/agent/update`, { s: A1 });
    check(up.status === 409 && code(up) === 'STANDARD_AGENT_READ_ONLY', 'console: Update agent refused', `${up.status} ${code(up)}`);
    const term = await req('POST', `/endpoints/${std.id}/terminal`, { s: A1, body: { shell: 'powershell', reason: 'e2e standard agent check' } });
    check(term.status >= 400 && term.status < 500, 'console: a terminal is refused (signed agent only)', `${term.status} ${code(term)}`);
    const file = await req('POST', `/endpoints/${std.id}/files/uploads`, { s: A1, body: { path: 'C:\\Temp\\x.txt', size: 3, sha256: sha('abc'), overwrite: false, reason: 'e2e standard agent check' } });
    check(file.status >= 400 && file.status < 500, 'console: a file transfer is refused (signed agent only)', `${file.status} ${code(file)}`);
  }

  section('A signed agent on the same server is unaffected');
  {
    const hb = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: sgn.rid, agentSecret: sgn.secret, updateChannel: 'signed', agentVersion: '0.199.0', agentSha256: agentSha, platform: 'Windows', trustRootVersion: 1, targetsVersion: 1 } });
    const d = data(hb);
    check((hb.status === 200 || hb.status === 201) && !!d?.rotate?.password, 'its staged rotation is handed out', `${hb.status} ${J(Object.keys(d ?? {}))}`);
  }

  section('The migration to the signed agent is still offered');
  {
    const card = await req('GET', `/endpoints/${std.id}/agent`, { s: A1 });
    const c = data(card);
    check(card.status === 200 && !!c?.readOnly?.text && /migrat/i.test(c.readOnly.text), 'the Agent card says read-only until migrated', J(c?.readOnly));
    check(c?.migration?.possible === true && !c?.migration?.code, 'and offers Upgrade to full agent', J(c?.migration));
    check(c?.update?.possible === false && c?.portal?.legacyRetired === true && /retired/.test(c?.portal?.modeLabel ?? ''), 'Update agent is not offered; the mode says Legacy allowed retired', J({ u: c?.update, p: c?.portal }));
    const n = await req('GET', '/admin/update-trust/standard-agents', { s: A1 });
    check(n.status === 200 && data(n).count >= 1 && data(n).legacyRetired === true, 'the fleet notice counts the standard agents left', J(data(n)));
    const mig = await req('POST', `/endpoints/${std.id}/agent/migrate`, { s: A2, body: { reason: 'e2e: move to the signed agent' } });
    check(mig.status === 200, 'Upgrade to full agent is accepted', `${mig.status} ${mig.text.slice(0, 200)}`);
    const open = await prisma.agentMigration.findFirst({ where: { endpointId: std.id, completedAt: null, cancelledAt: null } });
    const hb = await stdBeat();
    const d = data(hb);
    check(!!open && d?.reinstallAgent?.nonce === open.nonce, 'the next heartbeat hands it its own migration, by nonce', J({ r: d?.reinstallAgent, n: open?.nonce?.slice(0, 8) }));
    check(d?.updateRustdesk === null && d?.rotate === null, 'and still nothing else', J({ u: d?.updateRustdesk, r: !!d?.rotate }));
    const ps = await req('GET', `/public/install/windows.ps1?updateNonce=${encodeURIComponent(open?.nonce ?? '')}`);
    check(ps.text.includes(agentSha) && /migrate --portal 'portal\.scratch\.example\.com'/.test(ps.text) && /Get-FileHash/.test(ps.text),
      'windows.ps1 for that nonce is the migration script, pinned to the published signed agent', ps.text.slice(0, 200));
    await prisma.agentMigration.updateMany({ where: { endpointId: std.id, completedAt: null, cancelledAt: null }, data: { cancelledAt: new Date() } });
  }
}

let crashed = null;
try { await main(); } catch (e) { crashed = e; console.error(e); }
finally {
  await stopApi();
  try {
    await prisma.trustChangeRequest.deleteMany({ where: { kind: 'update_trust', requestedById: { in: created.users } } });
    await prisma.agentMigration.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }).catch(async () => {
      await prisma.endpoint.updateMany({ where: { id: { in: created.endpoints } }, data: { status: 'ARCHIVED' } });
    });
    if (created.business) await prisma.customer.delete({ where: { id: created.business } }).catch(() => undefined);
    // Put the database's mode back as this suite found it (legacy_allowed on run-e2e.sh's database).
    if (saved) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: saved.updateTrustMode, legacyPortalMigration: saved.legacyPortalMigration, legacyRetiredAt: saved.legacyRetiredAt } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => undefined);
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}
if (crashed) { console.log(`\n${pass} passed, ${fail + 1} FAILED (crashed)`); if (api?.log) console.log(api.log.slice(-2000)); process.exit(1); }
if (fail) { console.log(`\n${pass} passed, ${fail} FAILED`); for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
console.log(`\n${pass} passed, 0 failed`);
