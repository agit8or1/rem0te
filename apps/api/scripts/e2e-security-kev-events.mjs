#!/usr/bin/env node
/**
 * End-to-end proof of 0.136 (Beacon, §128) against a scratch API and a
 * loopback receiver:
 *   - kev.exposure_changed (sec.webhooks-kev-events): with the KEV feed off,
 *     switched on but not fetched, or stale, the score sweep records nothing
 *     and nothing is sent; with it fresh, a decided scan naming a KEV CVE
 *     opens an exposure (one history row, one signed event of ids, a CVE id,
 *     closed values and dates, never a hostname or an update title); a CVE
 *     the catalogue does not list opens nothing; an unknown computer (a stale
 *     scan, an agent older than 0.118) never opens or ends one; a stale scan
 *     ends nothing; a fresh scan that no longer names the CVE ends it
 *     (not_offered); reopened, then dropped from the catalogue, it ends as
 *     kev_removed; each business's webhook hears only its own computers; the
 *     history refuses an edit, a non-change, an end with nothing open,
 *     another business and an open without the catalogue's facts; and the
 *     database still refuses the test event as a delivery;
 *   - the band history (sec.score-band-history-view): GET
 *     /endpoints/:id/security-score/band-changes is computers:view, scoped
 *     (another business's computer and an unassigned technician get nothing),
 *     newest first, the last 90 days, at most 100 (`more` when cut), with
 *     not_enough_evidence in words and its direction unknown; there is no
 *     write twin.
 *
 * Ports 4301 (the API: webhook sweep every second, score sweep every 5 s)
 * and 4302 (the receiver); 4303 reserved. Scratch or test database only.
 * The KEV feed's setting and the catalogue are global: the suite saves them,
 * puts in a catalogue of its own (made-up CVE ids) and restores both.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createHmac, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_KEV_EVENTS_API_PORT ?? 4301);
const RX_PORT = PORT + 1;
for (const p of [PORT, RX_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'beacon-e2e-password-123';
const DAY = 86_400_000;
const HOUR = 3_600_000;
// Made-up ids (the catalogue the suite puts in holds only these two).
const K1 = 'CVE-2099-0001', K2 = 'CVE-2099-0002', N1 = 'CVE-2099-0003';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

const received = [];
const rx = createServer((q, s) => {
  let b = '';
  q.on('data', (c) => { b += c; });
  q.on('end', () => { received.push({ path: q.url, headers: q.headers, body: b }); s.writeHead(200, { 'content-type': 'application/json' }); s.end('{"ok":true}'); });
});
const RX = (p) => `http://127.0.0.1:${RX_PORT}${p}`;
const at = (p) => received.filter((r) => r.path === p);
async function waitFor(fn, ms = 20_000) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(250); } return null; }
const verify = (secret, r) => {
  const ts = r.headers['x-rem0te-timestamp'];
  return r.headers['x-rem0te-signature'] === `sha256=${createHmac('sha256', secret).update(`${ts}.${r.body}`).digest('hex')}` && Math.abs(Date.now() / 1000 - Number(ts)) < 300;
};

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test',
  SECURITY_WEBHOOK_SWEEP: 'on', SECURITY_WEBHOOK_SWEEP_SECONDS: '1',
  SCORE_SWEEP_SECONDS: '5',
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off',
};
// run-e2e.sh exports SCORE_SWEEP=off for every other suite; this one turns it on, fast, for its own API.
delete env.SCORE_SWEEP;
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const responses = [];
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  responses.push(text);
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${BASE}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const mm = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: mm[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { businesses: [], users: [] };
let savedKevSetting = null, savedKev = null;
const refused = async (fn, re) => { try { await fn(); return 'no error'; } catch (e) { return re.test(String(e.message)) ? true : String(e.message).slice(0, 300); } };
const day = (s) => new Date(`${s}T00:00:00.000Z`);
const kevFeed = (o) => prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: o });

async function all() {
  await new Promise((r, j) => { rx.once('error', j); rx.listen(RX_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): the KEV feed off, a catalogue of two made-up CVEs, two businesses');
  savedKevSetting = await prisma.vulnFeedSetting.findUnique({ where: { feed: 'kev' } });
  savedKev = await prisma.vulnKev.findMany();
  await prisma.vulnKev.deleteMany({});
  await prisma.vulnKev.createMany({ data: [
    { cveId: K1, dateAdded: day('2099-01-10'), dueDate: day('2099-01-31'), ransomware: true, fetchedAt: new Date() },
    { cveId: K2, dateAdded: day('2099-02-01'), dueDate: day('2099-02-22'), ransomware: false, fetchedAt: new Date() },
  ] });
  await kevFeed({ enabled: false, lastSuccessAt: null, lastAttemptAt: null, lastResult: null });
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `KEV Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `KEV Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [] } = {}) => {
    const u = await prisma.user.create({ data: { email: `kev-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Beacon', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('ownera', A, roleOwner);
  const ownerB = await mkUser('ownerb', B, roleOwner);
  const noView = await mkUser('noview', A, roleUser, { capabilities: ['security:view'] });
  const tech = await mkUser('tech', null, null);
  const mkEp = async (hostname, customer, { agentVersion = '0.136.0' } = {}) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', agentVersion, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
  const pcA1 = await mkEp(`KEV-ALICE-PC-${sfx}`, A);
  const pcA2 = await mkEp(`KEV-STALE-${sfx}`, A);
  const pcA3 = await mkEp(`KEV-OLDAGENT-${sfx}`, A, { agentVersion: '0.117.0' });
  const pcB = await mkEp(`KEV-BRAVO-${sfx}`, B);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: tech.id, capabilities: ['computers:view'], endpointIds: [pcA2.id] } });
  const TITLE = `Cumulative update for KEV-ALICE-PC-${sfx}`;
  const upd = (cves) => ({ title: TITLE, kb: 'KB9900001', severity: 'Critical', cves });
  const scan = (ep, pending, ageMs = HOUR) => prisma.endpointInventory.upsert({
    where: { endpointId: ep.id },
    create: { endpointId: ep.id, pendingUpdates: pending, pendingUpdateCount: pending.length, updatesCheckedAt: new Date(Date.now() - ageMs) },
    update: { pendingUpdates: pending, pendingUpdateCount: pending.length, updatesCheckedAt: new Date(Date.now() - ageMs) },
  });
  await scan(pcA1, [upd([K1, N1])]);
  await scan(pcA2, [upd([K2])], 40 * HOUR);
  await scan(pcA3, [upd([K1])]);
  await scan(pcB, [upd([K2])]);
  const mine = [pcA1.id, pcA2.id, pcA3.id, pcB.id];
  const rows = (where = {}) => prisma.securityKevExposureChange.findMany({ where: { endpointId: { in: mine }, ...where }, orderBy: [{ at: 'asc' }, { id: 'asc' }] });

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), noView: await login(noView.email), tech: await login(tech.email) };
  const W = '/security/webhooks';
  const SECRET = `whsec-${randomBytes(12).toString('hex')}`;
  const TOK = `tok${randomBytes(8).toString('hex')}`;
  const upA = await stepUp(s.ownerA);
  const upB = await stepUp(s.ownerB);

  section('Subscribing');
  let r = await req('POST', W, { s: upA, body: { url: RX(`/a/${TOK}`), secret: SECRET, events: ['kev.exposure_changed'] } });
  check(r.status === 201, 'owner A subscribes to kev.exposure_changed', msg(r));
  r = await req('POST', W, { s: upB, body: { url: RX(`/b/${TOK}`), secret: SECRET, events: ['kev.exposure_changed'] } });
  check(r.status === 201, 'owner B subscribes too', msg(r));
  r = await req('POST', W, { s: upA, body: { url: RX(`/t/${TOK}`), secret: SECRET, events: ['webhook.test'] } });
  check(r.status === 400, 'the test event is still not subscribable', msg(r));
  r = await req('GET', W, { s: s.ownerA });
  check(r.status === 200 && r.data.events.length === 8 && r.data.events[6].id === 'kev.exposure_changed', 'eight events offered (0.156 added remediation.closed last), kev.exposure_changed seventh', J(r.data?.events?.map((e) => e.id)));

  // One score-sweep visit to every fixture: age today's rows past the six-hour refresh and wait for all four to be rewritten.
  const revisit = async () => {
    const before = new Map((await prisma.endpointScoreDaily.findMany({ where: { endpointId: { in: mine } } })).map((x) => [x.endpointId, x.computedAt.getTime()]));
    await prisma.endpointScoreDaily.updateMany({ where: { endpointId: { in: mine } }, data: { computedAt: new Date(Date.now() - 7 * HOUR) } });
    const ok = await waitFor(async () => {
      const now = await prisma.endpointScoreDaily.findMany({ where: { endpointId: { in: mine } } });
      return now.length === mine.length && now.every((x) => x.computedAt.getTime() > (before.get(x.endpointId) ?? 0) && x.computedAt.getTime() > Date.now() - 60_000);
    }, 40_000);
    // The KEV record runs after each snapshot in the same pass.
    await sleep(2500);
    return !!ok;
  };

  section('The KEV feed off, then on but not fetched, then stale: nothing is recorded or sent');
  check(await revisit(), 'the score sweep visited every fixture (feed off)');
  check((await rows()).length === 0, 'feed off: no exposure recorded');
  await kevFeed({ enabled: true, lastSuccessAt: null });
  check(await revisit(), 'visited again (feed on, never fetched)');
  check((await rows()).length === 0, 'feed on but not fetched yet: nothing recorded');
  await kevFeed({ enabled: true, lastSuccessAt: new Date(Date.now() - 4 * DAY), lastResult: 'OK' });
  check(await revisit(), 'visited again (feed stale, four days old)');
  check((await rows()).length === 0, 'feed stale: nothing recorded');
  await sleep(1500);
  check(at(`/a/${TOK}`).length === 0 && at(`/b/${TOK}`).length === 0, 'and nothing sent');

  section('The KEV feed fresh: a decided scan naming a KEV CVE opens an exposure');
  await kevFeed({ enabled: true, lastSuccessAt: new Date(Date.now() - HOUR), lastResult: 'OK' });
  check(await revisit(), 'visited again (feed fresh)');
  const open1 = await rows({ endpointId: pcA1.id });
  check(open1.length === 1 && open1[0].cveId === K1 && open1[0].exposed && open1[0].cause === 'offered' && open1[0].previousId === null && open1[0].ransomware === true
    && open1[0].kevDateAdded?.toISOString().slice(0, 10) === '2099-01-10' && open1[0].customerId === A.id,
    'pcA1: one open, K1 (the CVE the catalogue does not list opens nothing)', J(open1.map((x) => [x.cveId, x.exposed, x.cause])));
  check((await rows({ endpointId: pcA2.id })).length === 0, 'pcA2 (stale scan, unknown): its unconfirmed KEV CVE opens nothing');
  check((await rows({ endpointId: pcA3.id })).length === 0, 'pcA3 (agent older than 0.118, unknown): nothing');
  const openB = await rows({ endpointId: pcB.id });
  check(openB.length === 1 && openB[0].cveId === K2 && openB[0].customerId === B.id, 'pcB: its own open, in its own business', J(openB.map((x) => [x.cveId, x.customerId])));
  const gotA = await waitFor(() => at(`/a/${TOK}`).find((x) => JSON.parse(x.body).data?.cve_id === K1));
  const ea = gotA ? JSON.parse(gotA.body) : null;
  check(!!ea && verify(SECRET, gotA) && ea.type === 'kev.exposure_changed' && ea.business_id === A.id
    && J(Object.keys(ea.data)) === J(['device_id', 'cve_id', 'exposed', 'cause', 'kev_date_added', 'kev_due_date', 'known_ransomware', 'scanned_at', 'changed_at'])
    && ea.data.device_id === pcA1.id && ea.data.exposed === true && ea.data.cause === 'offered' && ea.data.kev_date_added === '2099-01-10' && ea.data.kev_due_date === '2099-01-31' && ea.data.known_ransomware === true,
    'sent to A, signed: ids, the CVE id, closed values and dates only', J(ea?.data));
  check(!!gotA && !gotA.body.includes(pcA1.hostname) && !gotA.body.includes('KB9900001') && !gotA.body.includes('Cumulative') && !gotA.body.includes(N1), 'never the hostname, the update, its KB or a CVE the catalogue does not list');
  const gotB = await waitFor(() => at(`/b/${TOK}`).find((x) => JSON.parse(x.body).data?.cve_id === K2));
  check(!!gotB && JSON.parse(gotB.body).data.device_id === pcB.id, 'B hears its own computer');
  check(!at(`/a/${TOK}`).some((x) => JSON.parse(x.body).data?.device_id === pcB.id) && !at(`/b/${TOK}`).some((x) => JSON.parse(x.body).data?.device_id !== pcB.id), 'each business\'s webhook hears only its own computers');

  section('Unknown is never "not exposed": a stale scan ends nothing');
  await scan(pcA1, [], 40 * HOUR);
  check(await revisit(), 'visited again (pcA1\'s scan stale, naming nothing)');
  check((await rows({ endpointId: pcA1.id })).length === 1, 'pcA1: still one row, the exposure stays open');
  await kevFeed({ enabled: false });
  await scan(pcA1, []);
  check(await revisit(), 'visited again (feed switched off, a fresh scan naming nothing)');
  check((await rows({ endpointId: pcA1.id })).length === 1, 'feed off: the exposure is not ended either');

  section('A fresh scan that no longer names it ends it');
  await kevFeed({ enabled: true, lastSuccessAt: new Date(Date.now() - HOUR) });
  check(await revisit(), 'visited again (feed fresh, the update installed)');
  const ended = await rows({ endpointId: pcA1.id });
  check(ended.length === 2 && !ended[1].exposed && ended[1].cause === 'not_offered' && ended[1].previousId === ended[0].id && ended[1].kevDateAdded === null,
    'pcA1: ended, not_offered, following the open', J(ended.map((x) => [x.exposed, x.cause])));
  const gotEnd = await waitFor(() => at(`/a/${TOK}`).find((x) => JSON.parse(x.body).data?.exposed === false));
  check(!!gotEnd && JSON.parse(gotEnd.body).data.cause === 'not_offered' && JSON.parse(gotEnd.body).data.kev_date_added === null && verify(SECRET, gotEnd), 'sent: exposed false, not_offered, no catalogue facts');

  section('Reopened, then dropped from the catalogue: kev_removed');
  await scan(pcA1, [upd([K1])]);
  check(await revisit(), 'visited again (K1 offered again)');
  await prisma.vulnKev.delete({ where: { cveId: K1 } });
  check(await revisit(), 'visited again (K1 no longer in the catalogue)');
  const chain = await rows({ endpointId: pcA1.id });
  check(chain.length === 4 && chain[2].exposed && chain[2].previousId === chain[1].id && !chain[3].exposed && chain[3].cause === 'kev_removed' && chain[3].previousId === chain[2].id,
    'pcA1: open, end, open, end (kev_removed), each following the last', J(chain.map((x) => [x.exposed, x.cause])));
  const gotRm = await waitFor(() => at(`/a/${TOK}`).find((x) => JSON.parse(x.body).data?.cause === 'kev_removed'));
  check(!!gotRm, 'kev_removed is sent');
  check(at(`/a/${TOK}`).length === 4, 'four events to A in all, one per row', String(at(`/a/${TOK}`).length));

  section('The history refuses what the sweep never does');
  const base = { endpointId: pcA1.id, tenantId: tenant.id, customerId: A.id, scannedAt: new Date() };
  const id = () => randomBytes(16).toString('hex');
  let x = await refused(() => prisma.securityKevExposureChange.update({ where: { id: chain[0].id }, data: { cause: 'not_offered' } }), /never edited/);
  check(x === true, 'an exposure change is never edited', x);
  x = await refused(() => prisma.securityKevExposureChange.create({ data: { ...base, id: id(), cveId: K1, exposed: false, cause: 'not_offered', previousId: chain[3].id } }), /says the opposite/);
  check(x === true, 'a second end in a row is refused', x);
  x = await refused(() => prisma.securityKevExposureChange.create({ data: { ...base, id: id(), cveId: K2, exposed: false, cause: 'not_offered', previousId: null } }), /a first row opens an exposure|SecurityKevExposureChange_follows/i);
  check(x === true, 'an end with nothing open is refused', x);
  x = await refused(() => prisma.securityKevExposureChange.create({ data: { ...base, id: id(), cveId: K1, exposed: true, cause: 'offered', previousId: chain[3].id } }), /SecurityKevExposureChange_shape|check constraint/i);
  check(x === true, 'an open without the catalogue\'s facts is refused', x);
  x = await refused(() => prisma.securityKevExposureChange.create({ data: { ...base, id: id(), customerId: B.id, cveId: K2, exposed: true, cause: 'offered', kevDateAdded: day('2099-02-01'), kevDueDate: day('2099-02-22'), ransomware: false } }), /not a computer of business/);
  check(x === true, 'another business than the computer\'s is refused', x);
  x = await refused(() => prisma.securityKevExposureChange.create({ data: { ...base, id: id(), cveId: 'CVE-99-1', exposed: true, cause: 'offered', kevDateAdded: day('2099-02-01'), kevDueDate: day('2099-02-22'), ransomware: false } }), /SecurityKevExposureChange_cve|check constraint/i);
  check(x === true, 'a malformed CVE id is refused', x);
  const hookA = await prisma.securityWebhook.findFirst({ where: { customerId: A.id } });
  x = await refused(() => prisma.securityWebhookDelivery.create({ data: { id: id(), webhookId: hookA.id, tenantId: tenant.id, customerId: A.id, type: 'webhook.test', sequence: 999, sourceKey: `kev_exposure:${id()}`, body: '{}' } }), /SecurityWebhookDelivery_type|check constraint/i);
  check(x === true, 'the database still refuses the test event as a delivery', x);

  section('Band history: GET /endpoints/:id/security-score/band-changes');
  const bands = [];
  const bc = (score, fromBand, toBand, ageMs) => ({ id: id(), endpointId: pcA1.id, tenantId: tenant.id, customerId: A.id, score, fromBand, toBand, scoresVersion: 1, at: new Date(Date.now() - ageMs) });
  bands.push(bc('posture', 'good', null, 2 * HOUR), bc('health', 'poor', 'good', 3 * HOUR), bc('posture', 'excellent', 'good', 2 * DAY), bc('posture', 'good', 'critical', 95 * DAY));
  await prisma.securityScoreBandChange.createMany({ data: bands });
  const BC = (ep) => `/endpoints/${ep.id}/security-score/band-changes`;
  r = await req('GET', BC(pcA1), { s: s.ownerA });
  const ch = r.data?.changes ?? [];
  check(r.status === 200 && ch.length >= 3 && ch.every((c, i) => i === 0 || Date.parse(ch[i - 1].at) >= Date.parse(c.at)), 'owner A: newest first', msg(r));
  check(!ch.some((c) => c.from === 'good' && c.to === 'critical'), 'a change older than 90 days is left out');
  const nee = ch.find((c) => c.from === 'good' && c.to === 'not_enough_evidence');
  check(!!nee && nee.from === 'good' && nee.direction === 'unknown' && nee.score === 'posture', 'not enough evidence in words, direction unknown', J(nee));
  check(ch.some((c) => c.score === 'health' && c.from === 'poor' && c.to === 'good' && c.direction === 'better') && ch.some((c) => c.from === 'excellent' && c.to === 'good' && c.direction === 'worse'), 'better and worse between two bands');
  check(J(Object.keys(ch[0] ?? {})) === J(['score', 'from', 'to', 'direction', 'scoresVersion', 'at']) && r.data.days === 90 && r.data.max === 100 && r.data.more === false, 'closed fields; 90 days, at most 100', J(Object.keys(ch[0] ?? {})));
  const many = Array.from({ length: 105 }, (_, i) => bc(i % 2 ? 'health' : 'posture', i % 2 ? 'good' : 'poor', i % 2 ? 'poor' : 'good', 4 * DAY + i * 60_000));
  await prisma.securityScoreBandChange.createMany({ data: many });
  r = await req('GET', BC(pcA1), { s: s.ownerA });
  check(r.status === 200 && r.data.changes.length === 100 && r.data.more === true && r.data.changes.some((c) => c.from === 'good' && c.to === 'not_enough_evidence'), 'bounded: 100, the newest kept, and `more` says older ones were left out', J({ n: r.data?.changes?.length, more: r.data?.more }));
  r = await req('GET', BC(pcA1), { s: s.ownerB });
  check([403, 404].includes(r.status) && !r.text.includes('not_enough_evidence'), 'another business\'s owner: refused, nothing read', msg(r));
  r = await req('GET', BC(pcA1), { s: s.tech });
  check([403, 404].includes(r.status), 'a technician assigned only another computer: refused', msg(r));
  r = await req('GET', BC(pcA2), { s: s.tech });
  check(r.status === 200 && r.data.changes.length === 0, 'the same technician reads their own computer (none yet)', msg(r));
  r = await req('GET', BC(pcA1), { s: s.noView });
  check(r.status === 403, 'without computers:view: refused', msg(r));
  for (const verb of ['POST', 'PUT', 'PATCH', 'DELETE']) {
    r = await req(verb, BC(pcA1), { s: upA, body: {} });
    check(r.status === 404, `no write twin (${verb} is 404)`, msg(r));
  }

  check(!responses.some((t) => t.includes(SECRET) || t.includes(TOK)), 'no response carried a secret or a URL path');
  check(!api.log.includes(K1) && !api.log.includes(pcA1.hostname), 'the API logged no CVE id or hostname');
}

async function cleanup() {
  await stopApi();
  try { rx.close(); } catch { /* closed */ }
  try {
    await prisma.securityWebhookScan.deleteMany({});
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    // Deleting a computer takes its exposure and band history; a customer its webhooks and deliveries.
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  try {
    if (savedKev) { await prisma.vulnKev.deleteMany({}); if (savedKev.length) await prisma.vulnKev.createMany({ data: savedKev }); }
    if (savedKevSetting) {
      const f = savedKevSetting;
      await prisma.vulnFeedSetting.update({ where: { feed: 'kev' }, data: { enabled: f.enabled, updatedById: f.updatedById, updatedAt: f.updatedAt, lastAttemptAt: f.lastAttemptAt, lastSuccessAt: f.lastSuccessAt, lastResult: f.lastResult, rows: f.rows, dropped: f.dropped, sourceVersion: f.sourceVersion } });
    }
  } catch (e) { console.error('restore feeds:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
