#!/usr/bin/env node
/**
 * End-to-end proof of the Security Posture and Endpoint Health scores
 * (v0.122, §115):
 *   - GET /endpoints/:id/security-score answers the live scores computed from
 *     the stored findings and health facts, exactly as scores.ts computes
 *     them from the same rows;
 *   - a failed critical control caps the posture score at 49; findings gone
 *     stale leave no number ("Not enough evidence"), never a low one;
 *   - a Mac with no macOS finding yet (0.126) has no posture score and is
 *     never failing; a Windows computer
 *     never checked has none either;
 *   - the route is scoped exactly as the findings route: another business's
 *     computer, a computer the user was not given and no session are refused;
 *   - the daily sweep writes today's row for every assigned computer with
 *     SCORE_SWEEP on, and none with SCORE_SWEEP=off; it never writes a pooled
 *     computer's; the GET returns it as history;
 *   - the database refuses another day, a band that is not the score's, a
 *     number under 50% coverage and a row naming another business (0114),
 *     and a moved computer leaves its rows behind.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-scores.mjs
 *
 * Ports 4161 (the API, sweeping every 5 s) and 4162 (an API with SCORE_SWEEP=off).
 *
 * INTEGRATION, not Windows: findings and health facts are written to the
 * database the way the findings service and the heartbeat write them. No
 * score has been computed from a real fleet.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SCORE_API_PORT ?? 4161);
const PORT_OFF = Number(process.env.SCORE_API_PORT_OFF ?? 4162);
for (const p of [PORT, PORT_OFF]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const S = require(path.join(dist, 'security-center', 'scores.js'));
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'secscore-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

const baseEnv = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off',
};
const apis = [];
function startApi(port, extra = {}) {
  const env = { ...baseEnv, PORT: String(port), ...extra };
  // run-e2e.sh exports SCORE_SWEEP=off for every other suite; this one turns it on, fast, for its main API.
  if (!('SCORE_SWEEP' in extra)) { delete env.SCORE_SWEEP; env.SCORE_SWEEP_SECONDS = '5'; }
  const a = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  a.log = ''; a.stdout.on('data', (d) => { a.log += d; }); a.stderr.on('data', (d) => { a.log += d; });
  a.base = `http://127.0.0.1:${port}/api/v1`;
  apis.push(a);
  return a;
}
async function stop(a) { if (a.exitCode !== null || a.signalCode !== null) return; await new Promise((r) => { a.once('exit', r); a.kill('SIGTERM'); }); }
async function stopAll() { for (const a of apis) await stop(a); }
async function waitUp(a) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${a.base}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${a.log.slice(-3000)}`);
}
let API;
async function req(method, p, { s, body, base = API.base } = {}) {
  await sleep(60);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${base}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
async function login(email, base) {
  const s = { ip: ip() };
  const r = await fetch(`${base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const created = { businesses: [], users: [], endpoints: [] };

/** What the API should answer for a computer, from the same rows, through the same pure module. */
async function expected(endpointId, windows) {
  const rows = windows ? await prisma.endpointSecurityFinding.findMany({ where: { endpointId } }) : [];
  const by = new Map(rows.map((r) => [r.controlId, r]));
  const now = Date.now();
  return S.postureScore(K.CONTROLS.filter((c) => !c.policyOnly).map((c) => {
    const r = by.get(c.id);
    // 0.126: a Windows computer is judged on the Windows controls; the macOS and Linux ones are unsupported there.
    return { controlId: c.id, category: c.category, severity: c.severity, critical: c.critical, freshnessMs: c.freshnessMs, status: windows && c.platform === 'windows' ? (r?.status ?? null) : 'unsupported', checkedAt: r ? r.checkedAt.getTime() : null };
  }), now);
}
async function setFindings(ep, tenantId, customerId, statusOf, ageMs = HOUR) {
  await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: ep.id } });
  const at = new Date(Date.now() - ageMs);
  await prisma.endpointSecurityFinding.createMany({
    data: K.FINDING_CONTROLS.filter((c) => c.platform === 'windows').map((c) => ({
      endpointId: ep.id, tenantId, customerId, controlId: c.id, category: c.category, severity: c.severity, status: statusOf(c),
      evidence: 'fixture', basis: { fixture: true }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: at, statusSince: at,
    })),
  });
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, an owner each, a view-only user; Windows computers, a Mac, a pooled computer');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SS Acme ${sfx}` } });
  const other = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SS Other ${sfx}` } });
  created.businesses.push(acme.id, other.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `ss-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SS', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen-owner'), olga = await mkUser('olga-other'), uma = await mkUser('uma-viewer');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: other.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });
  const version = JSON.parse((await import('node:fs')).readFileSync(baseEnv.VERSION_FILE, 'utf8')).version;
  const mkEp = async (hostname, { platform = 'Windows', customerId = acme.id, tenantId = tenant.id, lastSeenAt = new Date(), agentVersion = version } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId, customerId, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt, deviceClass: 'WORKSTATION', agentVersion } });
    created.endpoints.push(e.id);
    return e;
  };
  const pc = await mkEp(`SS-PC-${sfx}`);
  const unseen = await mkEp(`SS-UNSEEN-${sfx}`, { lastSeenAt: null, agentVersion: null });
  const mac = await mkEp(`SS-MAC-${sfx}`, { platform: 'macOS' });
  const pooled = await mkEp(`SS-POOL-${sfx}`, { customerId: null });
  const otherPc = await mkEp(`SS-OTHER-${sfx}`, { customerId: other.id });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: pc.id, userId: uma.id } });
  const now = new Date();
  for (const e of [pc, mac, otherPc]) {
    await prisma.endpointInventory.create({ data: { endpointId: e.id, systemDiskTotalMb: 100_000, systemDiskFreeMb: 40_000, liveSampledAt: now, rebootRequired: e.id === mac.id ? null : false, updatesCheckedAt: e.id === mac.id ? null : now, collectedAt: now } });
    await prisma.endpointMetricSample.createMany({ data: [1, 2, 3].map((k) => ({ endpointId: e.id, at: new Date(now.getTime() - k * 600_000), cpu: 20, memory: 50, disk: 60 })) });
  }
  // All pass but the SMB 1.0 client (unknown) and the PowerShell module logging (fail, low).
  const mostly = (c) => (c.id === 'win.smb1.client_disabled' ? 'unknown' : c.id === 'win.powershell.module_logging' ? 'fail' : 'pass');
  await setFindings(pc, tenant.id, acme.id, mostly);
  await setFindings(otherPc, tenant.id, other.id, mostly);

  section('SCORE_SWEEP=off: an API with the switch off writes no daily row');
  const OFF = startApi(PORT_OFF, { SCORE_SWEEP: 'off', SCORE_SWEEP_SECONDS: '5' });
  await waitUp(OFF);
  await sleep(8000);
  check(await prisma.endpointScoreDaily.count({ where: { endpointId: { in: created.endpoints } } }) === 0, 'eight seconds later, no row for any fixture');
  await stop(OFF);

  API = startApi(PORT);
  await waitUp(API);
  const S_ = { owen: await login(owen.email, API.base), olga: await login(olga.email, API.base), uma: await login(uma.email, API.base) };

  section('GET /endpoints/:id/security-score: the live scores, exactly as scores.ts computes them');
  let r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S_.owen });
  const policyOnly = K.CONTROLS.filter((c) => c.policyOnly);
  check(policyOnly.length > 0 && policyOnly.every((c) => !K.FINDING_CONTROLS.some((f) => f.id === c.id)),
    'policy-only controls never contribute findings to a device score');
  const want = await expected(pc.id, true);
  const d = r.data;
  check(r.status === 200 && d?.supported === true && d.posture.score === want.score && d.posture.band === want.band && d.posture.coverage === want.coverage,
    `the posture score matches the pure module over the same rows (${want.score}, ${want.band}, coverage ${want.coverage})`, msg(r));
  check(d.posture.score >= 90 && d.posture.counts.unknown === 1 && d.posture.counts.fail === 1 && !d.posture.capped && d.posture.label === S.BAND_LABEL[d.posture.band],
    'one low failure and one unknown: still Excellent, the unknown not counted either way', JSON.stringify(d.posture.counts));
  check(typeof d.posture.confidenceReason === 'string' && d.posture.confidence === 'high' && typeof d.posture.oldestAt === 'string', 'confidence high, with its reason in words and the oldest evidence', d.posture.confidenceReason);
  check(d.posture.categories.length === 9 && d.posture.categories.every((c) => typeof c.weight === 'number'), 'nine categories, each with its weight');
  const hin = Object.fromEntries(d.health.inputs.map((x) => [x.input, x]));
  check(d.health.score === 100 && d.health.band === 'excellent' && hin.connectivity.present && hin.disk.present && hin.metrics.present && hin.agent.present && hin.restart.present,
    'health: reporting, 40% disk free, 20% CPU, a current agent and no restart → 100', JSON.stringify(d.health));
  // 0.141: the live score adds what this reader (a Platform Admin) may see — no open alert (100) — and the stored score never does.
  check(!hin.services.present && !hin.shutdowns.present && d.storedHealth.coverage === 0.85 && d.storedHealth.score === 100 && d.health.confidence === 'high',
    'no watched service and no shutdown check: absent, so coverage 85%, not a lower score', JSON.stringify({ c: d.storedHealth.coverage, conf: d.health.confidence }));
  check(hin.alerts?.present && hin.alerts.score === 100 && d.health.coverage === 0.864 && hin.backups && !hin.backups.applicable && d.health.notIncluded.length === 0,
    '0.141: the reader\'s open alerts (none) count in the live score; no backup is linked, so backups do not apply', JSON.stringify({ c: d.health.coverage, r: d.health.readerInputs }));
  check(Array.isArray(d.history.rows) && d.history.days === 90, 'history: up to ninety daily rows');

  section('A failed critical control caps the posture score at 49');
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc.id, controlId: 'win.bitlocker.os_volume' } }, data: { status: 'fail' } });
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S_.owen });
  check(r.data?.posture.score === 49 && r.data.posture.band === 'critical' && r.data.posture.capped === true && r.data.posture.criticalFailures.includes('win.bitlocker.os_volume') && /Capped at 49/.test(r.data.posture.reason),
    'BitLocker off: 49, Critical, and the reason names it', JSON.stringify(r.data?.posture && { s: r.data.posture.score, r: r.data.posture.reason }));
  await prisma.endpointSecurityFinding.update({ where: { endpointId_controlId: { endpointId: pc.id, controlId: 'win.bitlocker.os_volume' } }, data: { checkedAt: new Date(Date.now() - 5 * DAY) } });
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S_.owen });
  check(r.data?.posture.capped === false && r.data.posture.score >= 90 && r.data.posture.counts.stale === 1, 'the same failure, five days old: stale, so neither a failure nor a cap', JSON.stringify(r.data?.posture.counts));

  section('No number under 50% coverage');
  await prisma.endpointSecurityFinding.updateMany({ where: { endpointId: pc.id, controlId: { not: 'win.uac.enabled' } }, data: { checkedAt: new Date(Date.now() - 5 * DAY) } });
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S_.owen });
  check(r.data?.posture.score === null && r.data.posture.band === null && r.data.posture.label === 'Not enough evidence' && r.data.posture.confidence === 'low',
    'every finding but one stale: Not enough evidence, never a low number', JSON.stringify(r.data?.posture && { s: r.data.posture.score, c: r.data.posture.coverage }));
  await setFindings(pc, tenant.id, acme.id, mostly);
  r = await req('GET', `/endpoints/${unseen.id}/security-score`, { s: S_.owen });
  check(r.status === 200 && r.data?.posture.score === null && r.data.posture.coverage === 0 && r.data.health.score === null,
    'a Windows computer never checked and never reporting: no score of either kind', msg(r));
  r = await req('GET', `/endpoints/${mac.id}/security-score`, { s: S_.owen });
  // 0.126 (sec.assessment-posix): a Mac has its five macOS controls; with none reported yet it has no number and fails nothing.
  check(r.status === 200 && r.data?.supported === true && r.data.posture.score === null && r.data.posture.coverage === 0 && r.data.posture.counts.fail === 0 && r.data.health.score === 100,
    'a Mac: its macOS controls apply but none is reported yet (no score, never failing), and its health is scored without the Windows inputs', msg(r));

  section('Scoped exactly as the findings route');
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S_.uma });
  check(r.status === 200 && typeof r.data?.posture === 'object', 'a view-only user given the computer reads it', msg(r));
  r = await req('GET', `/endpoints/${mac.id}/security-score`, { s: S_.uma });
  check(r.status === 404, 'a view-only user not given a computer gets a 404', msg(r));
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S_.olga });
  check(r.status === 404, 'another business\'s owner gets a 404', msg(r));
  r = await req('GET', `/endpoints/${otherPc.id}/security-score`, { s: S_.owen });
  check(r.status === 404, 'and the owner cannot read the other business\'s computer', msg(r));
  r = await req('GET', `/endpoints/${pc.id}/security-score`);
  check(r.status === 401, 'no session is a 401', msg(r));
  r = await req('POST', `/endpoints/${pc.id}/security-score`, { s: S_.owen, body: {} });
  check(r.status === 404, 'there is no write route', msg(r));

  section('The daily sweep writes today\'s row');
  // The sweep may already have written a row while the findings above were being changed; start from none.
  await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: created.endpoints } } });
  let rows = [];
  for (let i = 0; i < 40; i++) {
    rows = await prisma.endpointScoreDaily.findMany({ where: { endpointId: { in: [pc.id, mac.id, unseen.id] } } });
    if (rows.length >= 3) break;
    await sleep(1000);
  }
  const today = new Date(S.utcDay(Date.now())).toISOString().slice(0, 10);
  const row = rows.find((x) => x.endpointId === pc.id);
  check(rows.length === 3 && rows.every((x) => x.day.toISOString().slice(0, 10) === today), 'one row each for the PC, the Mac and the unseen computer, all today (UTC)', JSON.stringify(rows.map((x) => [x.endpointId, x.day])));
  const live = await expected(pc.id, true);
  check(row && row.postureScore === live.score && row.postureBand === live.band && row.healthScore === 100 && row.healthBand === 'excellent' && row.customerId === acme.id && row.tenantId === tenant.id && row.scoresVersion === S.SCORES_VERSION,
    'the PC\'s row holds the same scores, its business and the scores version', JSON.stringify(row));
  const un = rows.find((x) => x.endpointId === unseen.id);
  check(un && un.postureScore === null && un.postureBand === null && un.postureConfidence === 'low' && un.healthScore === null, 'the unseen computer\'s row holds no number, low confidence', JSON.stringify(un));
  check(await prisma.endpointScoreDaily.count({ where: { endpointId: pooled.id } }) === 0, 'the pooled computer has no row');
  check(await prisma.activityLog.count({ where: { resourceId: { in: created.endpoints } } }) === 0, 'nothing is audited');
  r = await req('GET', `/endpoints/${pc.id}/security-score`, { s: S_.owen });
  check(r.data?.history.rows.length === 1 && r.data.history.rows[0].day === today && r.data.history.rows[0].postureScore === live.score, 'the GET returns it as history', JSON.stringify(r.data?.history));
  const before = row.computedAt.getTime();
  await sleep(7000);
  const again = await prisma.endpointScoreDaily.findMany({ where: { endpointId: pc.id } });
  check(again.length === 1 && again[0].computedAt.getTime() === before, 'a row under six hours old is left alone: still one row, not rewritten', JSON.stringify(again.map((x) => x.computedAt)));

  section('The database refuses (0114)');
  const tryWrite = async (fn) => { try { await fn(); return 'written'; } catch (e) { return /check_violation|check constraint|only today|not a computer of business|violates/i.test(String(e.message)) ? 'refused' : `error: ${String(e.message).slice(0, 200)}`; } };
  const base = { endpointId: mac.id, tenantId: tenant.id, customerId: acme.id, scoresVersion: 1, postureConfidence: 'low', healthConfidence: 'low', computedAt: new Date() };
  check(await tryWrite(() => prisma.endpointScoreDaily.create({ data: { ...base, day: new Date(S.utcDay(Date.now()) - DAY) } })) === 'refused', 'a row for yesterday is refused');
  check(await tryWrite(() => prisma.endpointScoreDaily.update({ where: { id: row.id }, data: { day: new Date(S.utcDay(Date.now()) - DAY) } })) === 'refused', 'moving today\'s row to another day is refused');
  check(await tryWrite(() => prisma.endpointScoreDaily.update({ where: { id: row.id }, data: { postureScore: 95, postureBand: 'good' } })) === 'refused', 'a band that is not the score\'s is refused');
  check(await tryWrite(() => prisma.endpointScoreDaily.update({ where: { id: row.id }, data: { postureScore: 95, postureBand: 'excellent', postureCoverage: 0.4 } })) === 'refused', 'a number under 50% coverage is refused');
  check(await tryWrite(() => prisma.endpointScoreDaily.update({ where: { id: row.id }, data: { postureScore: null, postureBand: null, postureConfidence: 'high' } })) === 'refused', 'no number with a confidence above low is refused');
  check(await tryWrite(() => prisma.endpointScoreDaily.update({ where: { id: row.id }, data: { healthScore: 101, healthBand: 'excellent' } })) === 'refused', 'a score over 100 is refused');
  check(await tryWrite(() => prisma.endpointScoreDaily.update({ where: { id: row.id }, data: { customerId: other.id } })) === 'refused', 'a row naming another business is refused');

  section('A computer moved to another business leaves its score history behind');
  await prisma.endpoint.update({ where: { id: pc.id }, data: { customerId: other.id } });
  check(await prisma.endpointScoreDaily.count({ where: { endpointId: pc.id } }) === 0, 'its rows are gone');
}

async function cleanup() {
  await stopAll();
  try {
    const ids = created.endpoints;
    await prisma.endpointScoreDaily.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointMetricSample.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); for (const a of apis) console.error(a.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (API?.log) console.log(`\n── API output (last 6000 characters)\n${API.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
