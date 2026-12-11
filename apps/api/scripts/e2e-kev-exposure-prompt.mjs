#!/usr/bin/env node
/**
 * End-to-end proof of 0.137 (Lookout, §129) against a scratch API and a
 * loopback KEV stand-in, with the score sweep OFF, so every row recorded
 * here is recorded by a prompt path:
 *   - sec.kev-exposure-on-scan: a Windows Update scan result (the standard
 *     agent's UPDATE_SCAN through /enrollment/command-result, and the signed
 *     agent's patch posture through its heartbeat) records the KEV exposure
 *     that began or ended with it before the request returns; every hold
 *     still holds (the feed off, not fetched, stale; an agent older than
 *     0.118; not Windows; a posture that carried an error); a recording
 *     failure never fails the scan, which stays stored, and the next caller
 *     records what it missed; after a successful KEV refresh only computers
 *     whose stored scan (or history) names a CVE that entered or left the
 *     catalogue are asked (every one when the feed was not fresh before), an
 *     unknown computer still holds, and a CVE dropped from the catalogue
 *     ends as kev_removed;
 *   - the race: the scan path and the sweep's call (the compiled service,
 *     in this process, as the score sweep calls it) on one computer at once
 *     record one row per transition, never two, and the history refuses a
 *     copy written straight to the database at the same moment;
 *   - sec.kev-exposure-history-view: GET
 *     /endpoints/:id/security-vulnerabilities/kev-history is computers:view,
 *     scoped (another business's computer and an unassigned technician get
 *     nothing), newest first, the last 90 days, at most 100 (`more` when
 *     cut), says why recording is held (feed off, unknown and its reason,
 *     not assessed) and has no write twin.
 *
 * Ports 4311 (the API: the feed sweep every 2 s against the stand-in),
 * 4312 (the KEV stand-in); 4313 reserved. Scratch or test database only.
 * The feeds' settings and the KEV catalogue are global: the suite saves
 * them, uses made-up CVE ids and restores both.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.KEV_PROMPT_API_PORT ?? 4311);
const STUB_PORT = PORT + 1;
for (const p of [PORT, STUB_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
const prisma2 = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'lookout-e2e-password-123';
const DAY = 86_400_000;
const HOUR = 3_600_000;
// Made-up ids. K1..K3 may be in the catalogue; N1 never is.
const K1 = 'CVE-2098-0001', K2 = 'CVE-2098-0002', K3 = 'CVE-2098-0003', N1 = 'CVE-2098-0009';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);
const sha = (b) => createHash('sha256').update(b).digest('hex');
async function waitFor(fn, ms = 20_000) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(250); } return null; }

// ── The KEV stand-in ─────────────────────────────────────────────────────────
const stub = { kev: 0, ids: [K1, K2] };
const kevRow = (cveID) => ({ cveID, vendorProject: 'Fixture', product: 'Fixture', vulnerabilityName: 'x', dateAdded: '2098-01-10', shortDescription: 'x', requiredAction: 'x', dueDate: '2098-01-31', knownRansomwareCampaignUse: 'Unknown', notes: '' });
const stubServer = createServer((q, s) => {
  const u = new globalThis.URL(q.url, `http://127.0.0.1:${STUB_PORT}`);
  if (q.method === 'GET' && u.pathname === '/kev.json') {
    stub.kev++;
    s.writeHead(200, { 'content-type': 'application/json' });
    s.end(J({ title: 'Fixture KEV', catalogVersion: `2098.01.${String(stub.kev).padStart(2, '0')}`, dateReleased: '2098-01-10T00:00:00.000Z', count: stub.ids.length, vulnerabilities: stub.ids.map(kevRow) }));
    return;
  }
  s.writeHead(404); s.end();
});

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test',
  // The score sweep is off: nothing here is recorded by it.
  SCORE_SWEEP: 'off',
  VULN_FEED_SWEEP: 'on', VULN_FEED_SWEEP_SECONDS: '2', VULN_FEED_TEST_BASE_URL: `http://127.0.0.1:${STUB_PORT}`,
  SECURITY_WEBHOOK_SWEEP: 'off', MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off',
  PATCH_POLICY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const responses = [];
async function req(method, p, { s, body } = {}) {
  await sleep(30);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  responses.push(text);
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { businesses: [], users: [] };
let saved = null, savedKev = null;
const day = (s) => new Date(`${s}T00:00:00.000Z`);
const kevFeed = (o) => prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: o });
const freshFeed = () => kevFeed({ enabled: true, lastSuccessAt: new Date(Date.now() - HOUR), lastAttemptAt: new Date(), lastResult: 'OK' });
const setCatalogue = async (ids) => {
  await prisma.vulnKev.deleteMany({});
  if (ids.length) await prisma.vulnKev.createMany({ data: ids.map((cveId) => ({ cveId, dateAdded: day('2098-01-10'), dueDate: day('2098-01-31'), ransomware: false, fetchedAt: new Date() })) });
};

async function all() {
  await new Promise((r, j) => { stubServer.once('error', j); stubServer.listen(STUB_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): the KEV feed fresh, a catalogue of two made-up CVEs, two businesses');
  saved = await prisma.vulnFeedSetting.findMany();
  savedKev = await prisma.vulnKev.findMany();
  await setCatalogue([K1, K2]);
  // EPSS off for the whole run: the stand-in serves only KEV.
  await prisma.vulnFeedSetting.update({ where: { feed: 'epss' }, data: { enabled: false } });
  await freshFeed();
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Lookout Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Lookout Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [] } = {}) => {
    const u = await prisma.user.create({ data: { email: `lookout-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Lookout', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('ownera', A, roleOwner);
  const ownerB = await mkUser('ownerb', B, roleOwner);
  const noView = await mkUser('noview', A, roleUser, { capabilities: ['security:view'] });
  const tech = await mkUser('tech', null, null);
  const mkEp = async (hostname, customer, { agentVersion = '0.136.0', platform = 'Windows 11 Pro' } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform, agentVersion, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: 'signed', signedSeenAt: new Date() } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, version: '1.4.7', agentSecretHash: sha(secret) } });
    return { ...e, rid, secret };
  };
  const pc = {
    scan: await mkEp(`LOOKOUT-SCAN-${sfx}`, A),
    posture: await mkEp(`LOOKOUT-POSTURE-${sfx}`, A),
    old: await mkEp(`LOOKOUT-OLDAGENT-${sfx}`, A, { agentVersion: '0.117.0' }),
    mac: await mkEp(`LOOKOUT-MAC-${sfx}`, A, { platform: 'macOS 15' }),
    held: await mkEp(`LOOKOUT-HELD-${sfx}`, A),
    fail: await mkEp(`LOOKOUT-FAIL-${sfx}`, A),
    race: await mkEp(`LOOKOUT-RACE-${sfx}`, A),
    r1: await mkEp(`LOOKOUT-REFRESH1-${sfx}`, A),
    r2: await mkEp(`LOOKOUT-REFRESH2-${sfx}`, A),
    r3: await mkEp(`LOOKOUT-REFRESH3-${sfx}`, A),
    rStale: await mkEp(`LOOKOUT-REFRESHSTALE-${sfx}`, A),
    hist: await mkEp(`LOOKOUT-HIST-${sfx}`, A),
    b: await mkEp(`LOOKOUT-BRAVO-${sfx}`, B),
  };
  const mine = Object.values(pc).map((e) => e.id);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view'], endpointIds: [pc.held.id] } });
  const TITLE = `Cumulative update for LOOKOUT-${sfx}`;
  const rows = (ep) => prisma.securityKevExposureChange.findMany({ where: { endpointId: ep.id }, orderBy: [{ at: 'asc' }, { id: 'asc' }] });
  // A scan written straight to the database (no path asks the history): a stored scan from before.
  const storeScan = (ep, cves, ageMs = HOUR) => prisma.endpointInventory.upsert({
    where: { endpointId: ep.id },
    create: { endpointId: ep.id, pendingUpdates: [{ title: TITLE, kb: 'KB9800001', severity: 'Critical', cves }], pendingUpdateCount: 1, updatesCheckedAt: new Date(Date.now() - ageMs) },
    update: { pendingUpdates: [{ title: TITLE, kb: 'KB9800001', severity: 'Critical', cves }], pendingUpdateCount: 1, updatesCheckedAt: new Date(Date.now() - ageMs) },
  });
  // The standard agent's UPDATE_SCAN result, the way heartbeat.ps1 posts it.
  const scanResult = async (ep, cves) => {
    const cmd = await prisma.endpointCommand.create({ data: { endpointId: ep.id, tenantId: tenant.id, customerId: ep.customerId, type: 'UPDATE_SCAN', status: 'DISPATCHED', expiresAt: new Date(Date.now() + HOUR) } });
    return req('POST', '/enrollment/command-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, commandId: cmd.id, ok: true, updates: { rebootRequired: false, pending: cves === null ? [] : [{ title: TITLE, kb: 'KB9800001', severity: 'Critical', sizeBytes: 10, cves }] } } });
  };
  // The signed agent's heartbeat with a patch posture.
  const live = { loggedOnUser: 'PC\\user', uptimeSeconds: 7200, cpuLoadPercent: 4, memoryTotalMb: 16000, memoryFreeMb: 9000, rustdeskSessions: 0 };
  const u = (cves) => ({ updateId: '11111111-2222-3333-4444-555555555555', revision: 1, kb: 'KB9800002', title: TITLE, classification: '0fa1201d-4330-4fa8-8ae9-b877473b6441', className: 'Security Updates', severity: 'Important', downloaded: false, rebootBehavior: 1, userInput: false, eulaAccepted: true, browseOnly: false, sizeBytes: 5, cves });
  const posture = (updates, extra = {}) => ({ schema: 'rem0te-patch-posture/1', scannedAt: new Date().toISOString(), updates, history: [], reboot: { pending: false, sources: [] }, managers: [], autoUpdate: 'enabled', ...extra });
  const beat = (ep, p) => req('POST', '/enrollment/heartbeat', { body: {
    rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', agentVersion: ep.agentVersion, rustdeskVersion: '1.4.7',
    updateChannel: 'signed', trustRootVersion: 1, targetsVersion: 7, agentSha256: 'c'.repeat(64), ...live, patchPosture: p } });

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), noView: await login(noView.email), tech: await login(tech.email) };
  // The score sweep's own call, compiled, in this process (the sweep is off in the API).
  const { SecurityKevExposureService } = await import(path.join(dist, 'security-center', 'security-kev-exposure.service.js'));
  const sweepSvc = new SecurityKevExposureService(prisma2);

  section('A standard UPDATE_SCAN result records the change before it returns (the score sweep is off)');
  let r = await scanResult(pc.scan, [K1, N1]);
  check(r.status === 200 && r.data?.accepted === true, 'the scan result is accepted', msg(r));
  let h = await rows(pc.scan);
  check(h.length === 1 && h[0].cveId === K1 && h[0].exposed && h[0].cause === 'offered' && h[0].previousId === null && h[0].customerId === A.id,
    'one open, K1, recorded by the scan itself (N1, not in the catalogue, opens nothing)', J(h.map((x) => [x.cveId, x.exposed, x.cause])));
  await scanResult(pc.scan, [K1, N1]);
  check((await rows(pc.scan)).length === 1, 'the same scan again records nothing more');
  r = await scanResult(pc.scan, null);
  h = await rows(pc.scan);
  check(r.data?.accepted === true && h.length === 2 && !h[1].exposed && h[1].cause === 'not_offered' && h[1].previousId === h[0].id,
    'a scan that no longer names it ends it (not_offered), following the open', J(h.map((x) => [x.exposed, x.cause])));

  section('Every hold still holds on the scan path');
  await kevFeed({ enabled: false });
  r = await scanResult(pc.held, [K1]);
  check(r.data?.accepted === true && (await rows(pc.held)).length === 0, 'feed off: the scan is stored, nothing recorded');
  await kevFeed({ enabled: true, lastSuccessAt: null, lastAttemptAt: new Date() });
  await scanResult(pc.held, [K1]);
  check((await rows(pc.held)).length === 0, 'feed on but never fetched: nothing');
  await kevFeed({ enabled: true, lastSuccessAt: new Date(Date.now() - 4 * DAY), lastAttemptAt: new Date() });
  await scanResult(pc.held, [K1]);
  check((await rows(pc.held)).length === 0, 'feed stale (four days): nothing');
  await freshFeed();
  r = await scanResult(pc.old, [K1]);
  check(r.data?.accepted === true && (await rows(pc.old)).length === 0, 'an agent older than 0.118 (unknown): nothing');
  r = await scanResult(pc.mac, [K1]);
  check(r.data?.accepted === true && (await rows(pc.mac)).length === 0, 'not Windows (not assessed): nothing');

  section('The signed agent\'s patch posture records the change too');
  r = await beat(pc.posture, posture([u([K2])]));
  h = await rows(pc.posture);
  check(r.status === 200 && h.length === 1 && h[0].cveId === K2 && h[0].exposed, 'a posture naming K2 opens it, within the heartbeat', `${msg(r)} ${J(h.map((x) => [x.cveId, x.exposed]))}`);
  r = await beat(pc.posture, posture([], { error: 'Windows Update could not be reached' }));
  check(r.status === 200 && (await rows(pc.posture)).length === 1, 'a posture that carried an error stores no scan and ends nothing');
  await sleep(1100);
  r = await beat(pc.posture, posture([]));
  h = await rows(pc.posture);
  check(r.status === 200 && h.length === 2 && !h[1].exposed && h[1].cause === 'not_offered', 'a later posture naming nothing ends it', J(h.map((x) => [x.exposed, x.cause])));

  section('A recording failure never fails the scan, and is left to the next caller');
  await prisma.$executeRawUnsafe(`CREATE OR REPLACE FUNCTION lookout_e2e_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW."endpointId" = '${pc.fail.id}' THEN RAISE EXCEPTION 'lookout e2e: recording refused'; END IF; RETURN NEW; END $$;`);
  await prisma.$executeRawUnsafe('CREATE TRIGGER lookout_e2e_fail BEFORE INSERT ON "SecurityKevExposureChange" FOR EACH ROW EXECUTE FUNCTION lookout_e2e_fail();');
  try {
    r = await scanResult(pc.fail, [K1]);
    const inv = await prisma.endpointInventory.findUnique({ where: { endpointId: pc.fail.id } });
    check(r.status === 200 && r.data?.accepted === true, 'the scan result is still accepted', msg(r));
    check(inv?.pendingUpdates?.[0]?.cves?.[0] === K1 && (await rows(pc.fail)).length === 0, 'the scan is stored, and nothing was recorded');
    const cmd = await prisma.endpointCommand.findFirst({ where: { endpointId: pc.fail.id }, orderBy: { createdAt: 'desc' } });
    check(cmd?.status === 'SUCCEEDED', 'the command completed', cmd?.status);
  } finally {
    await prisma.$executeRawUnsafe('DROP TRIGGER IF EXISTS lookout_e2e_fail ON "SecurityKevExposureChange";');
    await prisma.$executeRawUnsafe('DROP FUNCTION IF EXISTS lookout_e2e_fail();');
  }
  check(await sweepSvc.record(pc.fail.id) === 1 && (await rows(pc.fail)).length === 1, 'the sweep\'s call records it afterwards');

  section('The race: the scan path and the sweep\'s call at once record each transition once');
  await storeScan(pc.race, [K1, K2]);
  const sweepThen = Date.now() - 60_000; // a sweep pass that began a minute ago, with that clock
  const [rr] = await Promise.all([
    scanResult(pc.race, [K1, K2]),
    ...Array.from({ length: 6 }, (_, i) => (i % 2 ? sweepSvc.record(pc.race.id) : sweepSvc.record(pc.race.id, sweepThen)).catch((e) => `threw ${e.message}`)),
  ]);
  h = await rows(pc.race);
  check(rr.data?.accepted === true && h.length === 2 && J(h.map((x) => x.cveId).sort()) === J([K1, K2]) && h.every((x) => x.exposed && x.previousId === null),
    'opens: one row per CVE, never two', J(h.map((x) => [x.cveId, x.exposed])));
  const results = await Promise.all([
    scanResult(pc.race, [K2]),
    ...Array.from({ length: 6 }, (_, i) => (i % 2 ? sweepSvc.record(pc.race.id) : sweepSvc.record(pc.race.id, sweepThen)).catch((e) => `threw ${e.message}`)),
  ]);
  h = await rows(pc.race);
  const ends = h.filter((x) => !x.exposed);
  check(results[0].data?.accepted === true && h.length === 3 && ends.length === 1 && ends[0].cveId === K1 && ends[0].cause === 'not_offered',
    'the end: one row, whichever caller wrote it', J(h.map((x) => [x.cveId, x.exposed])));
  check(!results.slice(1).some((x) => typeof x === 'string'), 'no caller failed', J(results.slice(1)));
  // Two writers that do not take the service's lock, straight into the table, at the same moment.
  const lastK2 = h.find((x) => x.cveId === K2);
  const endRow = () => ({ id: randomBytes(16).toString('hex'), endpointId: pc.race.id, tenantId: tenant.id, customerId: A.id, cveId: K2, exposed: false, cause: 'not_offered', previousId: lastK2.id, scannedAt: new Date(), at: new Date() });
  const raw = await Promise.allSettled([prisma.securityKevExposureChange.create({ data: endRow() }), prisma2.securityKevExposureChange.create({ data: endRow() })]);
  check(raw.filter((x) => x.status === 'fulfilled').length === 1 && (await prisma.securityKevExposureChange.count({ where: { previousId: lastK2.id } })) === 1,
    'two raw inserts of the same end at once: one row', J(raw.map((x) => x.status)));

  section('A KEV refresh asks only the computers whose CVEs moved');
  // r1 names K2 (in the catalogue throughout); r2 names K3 (not yet); r3 names K1; rStale names K3 with a stale scan.
  await storeScan(pc.r1, [K2]);
  await storeScan(pc.r2, [K3]);
  await storeScan(pc.r3, [K1]);
  await storeScan(pc.rStale, [K3], 40 * HOUR);
  // The feed stale before the refresh: every computer was held, so every catalogue id counts.
  await kevFeed({ enabled: true, lastSuccessAt: new Date(Date.now() - 4 * DAY), lastAttemptAt: null, lastResult: null });
  stub.ids = [K1, K2];
  const n0 = stub.kev;
  // 0.190: the refresh records r1 and r3 one after the other, so wait for both
  // (bounded, as for r1) before judging r3; r2 is then judged as "nothing".
  let got = await waitFor(async () => stub.kev > n0 && (await rows(pc.r1)).length > 0 && (await rows(pc.r3)).length > 0, 20_000);
  check(!!got, 'the feed was not fresh before: after the refresh, r1 (K2) is recorded');
  check((await rows(pc.r3)).length === 1 && (await rows(pc.r2)).length === 0, 'r3 (K1) too; r2 (K3, not listed) nothing');
  // Fresh before the next refresh: only K3, entering, counts. r1 now names K1 too (stored with no path asking):
  // asked, it would open K1; it is not asked, because K1 did not move.
  await storeScan(pc.r1, [K2, K1]);
  const r1Before = (await rows(pc.r1)).length;
  stub.ids = [K1, K2, K3];
  await kevFeed({ lastAttemptAt: null });
  const n1 = stub.kev;
  got = await waitFor(async () => stub.kev > n1 && (await rows(pc.r2)).length > 0, 20_000);
  h = await rows(pc.r2);
  check(!!got && h.length === 1 && h[0].cveId === K3 && h[0].exposed && h[0].cause === 'offered', 'K3 entered the catalogue: r2 opens K3 at once', J(h.map((x) => [x.cveId, x.exposed])));
  await sleep(1500);
  check((await rows(pc.r1)).length === r1Before, 'r1 (K1 and K2, neither of which moved) is not asked: bounded to the CVEs that moved', String((await rows(pc.r1)).length));
  check((await rows(pc.rStale)).length === 0, 'rStale (a stale scan naming K3, unknown) holds');
  stub.ids = [K1, K2];
  await kevFeed({ lastAttemptAt: null });
  const n2 = stub.kev;
  got = await waitFor(async () => stub.kev > n2 && (await rows(pc.r2)).length > 1, 20_000);
  h = await rows(pc.r2);
  check(!!got && h.length === 2 && !h[1].exposed && h[1].cause === 'kev_removed' && h[1].previousId === h[0].id, 'K3 left the catalogue: r2 ends it as kev_removed', J(h.map((x) => [x.exposed, x.cause])));
  check((await rows(pc.rStale)).length === 0, 'rStale still holds');
  check(/KEV refresh: \d+ exposure change/.test(api.log), 'the refresh logs counts');

  section('GET /endpoints/:id/security-vulnerabilities/kev-history');
  const H = (ep) => `/endpoints/${ep.id}/security-vulnerabilities/kev-history`;
  await freshFeed();
  await storeScan(pc.hist, [K1]);
  const base = { endpointId: pc.hist.id, tenantId: tenant.id, customerId: A.id, scannedAt: new Date() };
  const open = (cveId, prev, ageMs) => ({ ...base, id: randomBytes(16).toString('hex'), cveId, exposed: true, cause: 'offered', previousId: prev, kevDateAdded: day('2098-01-10'), kevDueDate: day('2098-01-31'), ransomware: true, at: new Date(Date.now() - ageMs) });
  const end = (cveId, prev, ageMs, cause = 'not_offered') => ({ ...base, id: randomBytes(16).toString('hex'), cveId, exposed: false, cause, previousId: prev, at: new Date(Date.now() - ageMs) });
  const chain = [];
  const add = async (row) => { await prisma.securityKevExposureChange.create({ data: row }); chain.push(row); return row.id; };
  let prev = await add(open(K1, null, 100 * DAY));
  prev = await add(end(K1, prev, 95 * DAY));
  prev = await add(open(K1, prev, 2 * DAY));
  const k2 = await add(open(K2, null, 3 * HOUR));
  await add(end(K2, k2, 2 * HOUR, 'kev_removed'));
  r = await req('GET', H(pc.hist), { s: s.ownerA });
  let d = r.data;
  check(r.status === 200 && d.changes.length === 3 && d.changes.every((c, i) => i === 0 || Date.parse(d.changes[i - 1].at) >= Date.parse(c.at)), 'owner A: newest first, the last 90 days only', msg(r));
  check(J(Object.keys(d.changes[0])) === J(['cveId', 'exposed', 'cause', 'scannedAt', 'kevDateAdded', 'kevDueDate', 'ransomware', 'at']) && d.changes[0].cause === 'kev_removed' && d.changes[0].kevDateAdded === null,
    'closed fields; an end has no catalogue facts', J(d.changes[0]));
  check(d.changes.some((c) => c.exposed && c.kevDateAdded === '2098-01-10' && c.ransomware === true), 'an open carries the catalogue\'s date and flag');
  check(d.recording === null && d.feed === 'fresh' && d.exposureState === 'exposed' && d.days === 90 && d.max === 100 && d.more === false, 'recording now; 90 days, at most 100', J({ rec: d.recording, feed: d.feed, st: d.exposureState }));
  check(d.open.count === 1 && d.open.cves[0].cveId === K1 && d.open.more === false, 'open as last recorded: K1 (from the whole history), not K2', J(d.open));
  check(!r.text.includes(pc.hist.hostname) && !r.text.includes('KB9800001') && !r.text.includes('Cumulative'), 'never the hostname, the update or its KB');
  let p2 = prev;
  const many = [];
  // Between K1's open two days ago and K2's rows three hours ago, each following the last (the chain trigger checks the order).
  for (let i = 0; i < 104; i++) { const row = i % 2 ? open(K1, p2, (40 - i * 0.3) * HOUR) : end(K1, p2, (40 - i * 0.3) * HOUR); many.push(row); p2 = row.id; }
  for (const row of many) await prisma.securityKevExposureChange.create({ data: row });
  r = await req('GET', H(pc.hist), { s: s.ownerA });
  check(r.status === 200 && r.data.changes.length === 100 && r.data.more === true && r.data.changes[0].cveId === K2, 'bounded: 100, the newest kept, and `more` says older ones were left out', J({ n: r.data?.changes?.length, more: r.data?.more }));

  await kevFeed({ enabled: false });
  r = await req('GET', H(pc.hist), { s: s.ownerA });
  check(r.status === 200 && r.data.recording === 'feed_off' && r.data.changes.length > 0, 'the feed off: recording held (feed_off), the history still shown', J(r.data?.recording));
  await freshFeed();
  r = await req('GET', H(pc.old), { s: s.ownerA });
  check(r.status === 200 && r.data.recording === 'unknown' && r.data.exposureReason === 'agent_too_old' && r.data.changes.length === 0, 'an agent older than 0.118: held as unknown, with the reason, nothing listed', J(r.data));
  await storeScan(pc.held, [K1], 40 * HOUR);
  r = await req('GET', H(pc.held), { s: s.tech });
  check(r.status === 200 && r.data.recording === 'unknown' && r.data.exposureReason === 'stale_scan', 'a stale scan: held as unknown (the assigned technician reads it)', J(r.data));
  r = await req('GET', H(pc.mac), { s: s.ownerA });
  check(r.status === 200 && r.data.recording === 'not_assessed', 'not Windows: not assessed', J(r.data?.recording));
  r = await req('GET', H(pc.hist), { s: s.ownerB });
  check([403, 404].includes(r.status) && !r.text.includes(K1), 'another business\'s owner: refused, nothing read', msg(r));
  r = await req('GET', H(pc.hist), { s: s.tech });
  check([403, 404].includes(r.status), 'a technician assigned only another computer: refused', msg(r));
  r = await req('GET', H(pc.hist), { s: s.noView });
  check(r.status === 403, 'without computers:view: refused', msg(r));
  r = await req('GET', `/endpoints/${randomBytes(12).toString('hex')}/security-vulnerabilities/kev-history`, { s: s.ownerA });
  check([403, 404].includes(r.status), 'an unknown computer: nothing', msg(r));
  for (const verb of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    r = await req(verb, H(pc.hist), { s: s.ownerA, body: {} });
    check(r.status === 404, `no write twin (${verb} is 404)`, msg(r));
  }

  // Prisma's own error line for the refused insert names the query site and the database's message, never the values.
  check(mine.length > 0 && !api.log.includes(K1) && !api.log.includes(K2) && !api.log.includes(K3) && !Object.values(pc).some((e) => api.log.includes(e.hostname) || api.log.includes(e.id)),
    'the API logged no CVE id, computer id or hostname (the recording failure included)');
}

async function cleanup() {
  await stopApi();
  try { stubServer.close(); } catch { /* closed */ }
  try {
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    // Deleting a computer takes its exposure history, inventory, node and commands.
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  try {
    if (savedKev) { await prisma.vulnKev.deleteMany({}); if (savedKev.length) await prisma.vulnKev.createMany({ data: savedKev }); }
    for (const f of saved ?? []) {
      await prisma.vulnFeedSetting.update({ where: { feed: f.feed }, data: { enabled: f.enabled, updatedById: f.updatedById, updatedAt: f.updatedAt, lastAttemptAt: f.lastAttemptAt, lastSuccessAt: f.lastSuccessAt, lastResult: f.lastResult, rows: f.rows, dropped: f.dropped, sourceVersion: f.sourceVersion } });
    }
  } catch (e) { console.error('restore feeds:', e.message); }
  await prisma.$disconnect();
  await prisma2.$disconnect();
}

const t0 = Date.now();
all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m (${Math.round((Date.now() - t0) / 1000)} s)`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
