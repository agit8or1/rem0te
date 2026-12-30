#!/usr/bin/env node
/**
 * End-to-end proof of event log collection (0.316, §327,
 * mon.event-log-collection; the owner's decision of 2026-12-28), through the
 * real API and database:
 *
 *   - off by default: no policy is off, the heartbeat hands out nothing and a
 *     device's batch stores nothing;
 *   - turning it on, changing it and turning it off need Read event logs and
 *     the monitoring configuration reach (a Business Owner, or
 *     monitoring:configure for the whole customer); each change is one audit
 *     row (EVENT_COLLECTION_ENABLED / _POLICY_CHANGED / _DISABLED) with the
 *     closed before and after, written with the change; a repeat writes none;
 *     a refusal writes none;
 *   - the heartbeat hands an ACTIVE Windows device of a collecting customer
 *     its logs, levels, cap and cursors; never a Linux device or another
 *     customer's;
 *   - a batch needs the device secret; only the policy's logs and levels are
 *     kept, the Security log only when named, and then redacted on the server
 *     whatever the device sent; the cursor moves; a repeat stores nothing;
 *   - the central search finds collected events labelled Collected, under the
 *     same scope as the rest (another customer, a Business User not given the
 *     device, a technician limited to another device);
 *   - the size cap (a test cap, NODE_ENV=test only) drops the oldest events
 *     first and counts them; the retention sweep (run from dist against this
 *     database) deletes events older than 30 days, counts them, and deletes
 *     no audit row, monitor fingerprint or command.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-event-log-collection.mjs
 *
 * Port 4988 (EVENT_COLLECT_API_PORT). INTEGRATION, not Windows: batches are
 * posted the way heartbeat.ps1 posts them (unit-event-log-collection.mjs runs
 * the PowerShell itself against stubs). Simulated evidence only.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { createRequire } from 'node:module';
import { URLSearchParams, fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const require = createRequire(import.meta.url);
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.EVENT_COLLECT_API_PORT ?? 4988);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'evcollect-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;
const CAP = 60_000;
const { sweepCollectedEvents } = require(path.join(dist, 'event-log-collection', 'sweep.js'));
const { redactSecurityEvent } = require(path.join(dist, 'event-log-collection', 'redact.js'));

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const J = (x) => JSON.stringify(x);

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off',
  SNAPSHOT_SWEEP: 'off', SNAPSHOT_QUIET: 'off', AGENT_AUTO_UPDATE: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off',
  EVENT_COLLECT_TEST_CAP_BYTES: String(CAP),
};
let API;
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${API.base}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
const msg = (r) => `HTTP ${r.status} ${J(r.body).slice(0, 400)}`;
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API.base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
// 0.321 (§338): changing the policy asks the person to confirm it is them (monitoring.eventcollect).
async function stepUp(s) {
  const r = await fetch(`${API.base}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip, cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { ...s, stepUp: mm[1] };
}
const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== null)).toString();
const created = { businesses: [], users: [], endpoints: [] };

const LOGON = ['An account was successfully logged on.', 'New Logon:', `\tAccount Name:\t\talice-${sfx}`, '\tAccount Domain:\t\tCONTOSO',
  'Network Information:', '\tWorkstation Name:\tLAPTOP-77', '\tSource Network Address:\t192.0.2.45', '\tLogon Type:\t\t3'].join('\r\n');

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): customers Acme and Birch; owners, Business Users and technicians; Windows and Linux devices');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ELC Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ELC Birch ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `elc-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'ELC', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen'), olga = await mkUser('olga'), uma = await mkUser('uma'), mona = await mkUser('mona'), vic = await mkUser('vic');
  const tOne = await mkUser('tech-one'), tNoCfg = await mkUser('tech-nocfg');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:event_logs'] } });
  await prisma.membership.create({ data: { userId: mona.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:event_logs', 'monitoring:configure'] } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'monitoring:configure'] } });
  const now = Date.now();
  const mkEp = async (biz, hostname, extra = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, name: hostname, hostname, platform: 'Windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(now), deviceClass: 'WORKSTATION', agentVersion: '0.316.0', ...extra } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { id: e.id, rid, secret, hostname, platform: extra.platform ?? 'Windows' };
  };
  const a1 = await mkEp(acme, `elc-a1-${sfx}`);
  const a2 = await mkEp(acme, `elc-a2-${sfx}`);
  const aL = await mkEp(acme, `elc-al-${sfx}`, { platform: 'Linux', osVersion: 'Ubuntu 24.04' });
  const b1 = await mkEp(birch, `elc-b1-${sfx}`);
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: a1.id, userId: uma.id } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tOne.id, capabilities: ['computers:view', 'computers:event_logs'], endpointIds: [a2.id] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tNoCfg.id, capabilities: ['computers:view', 'computers:event_logs'], endpointIds: [] } });
  // A monitor fingerprint and a command, which the sweep must never touch.
  await prisma.monitorEventFingerprint.create({ data: { endpointId: a1.id, customerId: acme.id, tenantId: tenant.id, ruleKey: 'event-log-errors', fingerprint: randomBytes(16).toString('hex'), log: 'System', provider: 'disk', eventId: 7, level: 2, class: 'UNKNOWN', basis: 'level', classifierVersion: 1, sample: { message: `monitor ${sfx}` }, firstSeenAt: new Date(now - 60 * DAY), lastSeenAt: new Date(now - 40 * DAY) } });
  await prisma.endpointCommand.create({ data: { endpointId: a1.id, type: 'EVENT_LOG_QUERY', status: 'SUCCEEDED', params: { logName: 'System' }, result: { events: [] }, createdAt: new Date(now - 40 * DAY), completedAt: new Date(now - 40 * DAY), expiresAt: new Date(now - 39 * DAY) } });

  // 0.321 (§338): every confirmation asks, written before the API starts, so the policy change's step-up is proved.
  await confirmEverythingAsks(prisma);
  API = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  API.log = ''; API.stdout.on('data', (d) => { API.log += d; }); API.stderr.on('data', (d) => { API.log += d; });
  API.base = `http://127.0.0.1:${PORT}/api/v1`;
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API.base}/health`); if (r.status < 500) break; } catch { /* not yet */ } await sleep(300); }
  const S = { owen: await login(owen.email), olga: await login(olga.email), uma: await login(uma.email), mona: await login(mona.email), vic: await login(vic.email), tOne: await login(tOne.email), tNoCfg: await login(tNoCfg.email) };
  check(true, 'created 2 customers, 7 users, 4 devices (one Linux)');
  const F = { owen: await stepUp(S.owen), mona: await stepUp(S.mona) };

  const hb = (ep) => req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: ep.platform, agentVersion: '0.316.0', loggedOnUser: 'WS\\user', uptimeSeconds: 600 } });
  const post = (ep, events, secret = ep.secret) => req('POST', '/enrollment/event-collect', { body: { rustdeskId: ep.rid, agentSecret: secret, events } });
  const iso = (ms) => new Date(ms).toISOString();
  const ev = (o) => ({ log: 'System', recordId: '1', eventId: 7, level: 2, provider: 'disk', at: iso(now - HOUR), message: `bad block ${sfx}`, ...o });
  const audits = () => prisma.activityLog.findMany({ where: { customerId: acme.id, action: { in: ['EVENT_COLLECTION_ENABLED', 'EVENT_COLLECTION_DISABLED', 'EVENT_COLLECTION_POLICY_CHANGED'] } }, orderBy: { createdAt: 'asc' } });
  const stored = (where = {}) => prisma.collectedEvent.findMany({ where: { customerId: { in: created.businesses }, ...where }, orderBy: [{ at: 'asc' }, { id: 'asc' }] });
  const put = (s, o) => req('PUT', '/event-logs/collection', { s, body: { customerId: acme.id, enabled: true, logs: ['Application', 'System'], levels: [1, 2, 3], maxBatchKb: 128, ...o } });

  section('Off by default');
  let r = await req('GET', `/event-logs/collection?${qs({ customerId: acme.id })}`, { s: S.owen });
  check(r.status === 200 && r.data.policy.enabled === false && !r.data.policy.logs.includes('Security') && r.data.canConfigure === true && r.data.retentionDays === 30 && r.data.capBytes === CAP,
    'no policy is off; the proposal names no Security log; the owner may change it; 30 days; the cap', msg(r));
  r = await hb(a1);
  check(r.status === 200 && r.data.authenticated === true && !('eventCollect' in r.data), 'the heartbeat hands out nothing while it is off', msg(r).slice(0, 200));
  r = await post(a1, [ev({ recordId: '1' })]);
  check(r.status === 200 && r.data.off === true && r.data.accepted === 0 && (await stored()).length === 0, 'a batch while it is off stores nothing: a device cannot turn it on', msg(r));

  section('Who may turn it on: Read event logs and the monitoring configuration reach; refusals are not audited');
  r = await put(S.vic, {});
  check(r.status === 403, 'a Business User with monitoring:configure but no Read event logs is refused', msg(r));
  r = await put(S.uma, {});
  check(r.status === 403, 'a Business User with Read event logs but no monitoring:configure is refused', msg(r));
  r = await put(S.tNoCfg, {});
  check(r.status === 403, 'a technician without monitoring:configure is refused', msg(r));
  r = await put(S.olga, {});
  check(r.status === 403 || r.status === 404, 'another customer\'s owner is refused', msg(r));
  r = await req('GET', `/event-logs/collection?${qs({ customerId: acme.id })}`, { s: S.olga });
  check(r.status === 403 || r.status === 404, 'and cannot read it either', msg(r));
  r = await req('GET', `/event-logs/collection?${qs({ customerId: acme.id })}`, { s: S.vic });
  check(r.status === 403, 'reading it needs Read event logs', msg(r));
  r = await req('PUT', '/event-logs/collection', { s: S.owen, body: { customerId: acme.id, enabled: true, logs: ['Sysmon'], levels: [2] } });
  check(r.status === 400 && (r.body?.message?.code ?? r.body?.code) === 'BAD_POLICY', 'an unknown log is a 400', msg(r));
  check((await audits()).length === 0 && !(await prisma.eventCollectionPolicy.findUnique({ where: { customerId: acme.id } })), 'none of them wrote a policy or an audit row');

  section('On, changed, unchanged, off: one audit row for each change');
  // 0.321 (§338): without a fresh confirmation the change is refused before anything is read or written; reading never asks.
  r = await put(S.owen, {});
  check(r.status === 403 && (r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code) === 'STEP_UP_REQUIRED' && (r.body?.action ?? r.body?.message?.action ?? r.body?.error?.action) === 'monitoring.eventcollect'
    && (await audits()).length === 0 && !(await prisma.eventCollectionPolicy.findUnique({ where: { customerId: acme.id } })),
    'changing the policy without confirming it is you: STEP_UP_REQUIRED (monitoring.eventcollect), nothing written', msg(r));
  r = await req('GET', `/event-logs/collection?${qs({ customerId: acme.id })}`, { s: S.owen });
  check(r.status === 200, 'reading the policy never asks', msg(r));
  r = await put(F.owen, {});
  let au = await audits();
  check(r.status === 200 && r.data.policy.enabled === true && r.data.changed === 'EVENT_COLLECTION_ENABLED' && au.length === 1 && au[0].action === 'EVENT_COLLECTION_ENABLED'
    && au[0].metadata?.before === null && (({ enabled, logs, levels, maxBatchKb, security }) => J({ enabled, logs, levels, maxBatchKb, security }))(au[0].metadata?.after ?? {}) === J({ enabled: true, logs: ['Application', 'System'], levels: [1, 2, 3], maxBatchKb: 128, security: false }) && au[0].actorId === owen.id && au[0].resource === 'event_collection',
    'the owner turns it on: EVENT_COLLECTION_ENABLED, before none, after the closed policy', J(au.map((a) => [a.action, a.metadata])));
  r = await put(F.owen, {});
  check(r.status === 200 && r.data.changed === null && (await audits()).length === 1, 'the same policy again changes nothing and writes no row', msg(r));
  r = await put(F.mona, { levels: [0, 1, 2, 3] });
  au = await audits();
  check(r.status === 200 && au.length === 2 && au[1].action === 'EVENT_COLLECTION_POLICY_CHANGED' && au[1].actorId === mona.id && J(au[1].metadata?.before?.levels) === J([1, 2, 3]) && J(au[1].metadata?.after?.levels) === J([0, 1, 2, 3]),
    'a Business User with monitoring:configure and Read event logs changes the levels: EVENT_COLLECTION_POLICY_CHANGED with before and after', J(au.map((a) => a.action)));

  section('The heartbeat hands a collecting Windows device its instruction, and nobody else');
  r = await hb(a1);
  const ec = r.data?.eventCollect;
  check(!!ec && J(ec.logs) === J([{ log: 'Application', after: null }, { log: 'System', after: null }]) && J(ec.levels) === J([0, 1, 2, 3]) && ec.maxEvents === 500 && ec.maxBytes === 128 * 1024,
    'a1: Application and System, from the start, its levels, 500 events and 128 KB', J(ec));
  r = await hb(aL);
  check(r.status === 200 && !('eventCollect' in (r.data ?? {})), 'a Linux device of the same customer gets nothing', msg(r).slice(0, 200));
  r = await hb(b1);
  check(r.status === 200 && !('eventCollect' in (r.data ?? {})), 'another customer\'s device gets nothing', msg(r).slice(0, 200));

  section('A batch: the device secret, the policy, the cursor, no duplicates');
  r = await post(a1, [ev({ recordId: '1' })], 'f'.repeat(48));
  check(r.status === 401 && (await stored()).length === 0, 'a wrong device secret is refused and stores nothing', msg(r));
  const rej = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', resourceId: a1.id, metadata: { path: ['reason'], equals: 'event_collect_unauthenticated' } } });
  check(!!rej, 'and the refusal is audited like every device-side refusal', J(rej?.metadata ?? null));
  r = await post(a1, [
    ev({ recordId: '10', at: iso(now - 3 * HOUR) }),
    ev({ recordId: '11', level: 4, at: iso(now - 3 * HOUR) }),
    ev({ log: 'Application', recordId: '5', provider: 'Application Error', eventId: 1000, message: `Faulting app ${sfx}`, at: iso(now - 2 * HOUR) }),
    ev({ log: 'Security', recordId: '900', level: 0, eventId: 4624, provider: 'Microsoft-Windows-Security-Auditing', message: LOGON }),
    ev({ log: 'Setup', recordId: '3' }),
  ]);
  let rows = await stored({ endpointId: a1.id });
  check(r.status === 200 && r.data.accepted === 2 && r.data.refused === 3 && J(rows.map((x) => `${x.log}:${x.recordId}`).sort()) === J(['Application:5', 'System:10']),
    'kept: the System error and the Application error; refused: Information (not in the policy), Security (not named), Setup (not named)', `${msg(r)} ${J(rows.map((x) => `${x.log}:${x.recordId}`))}`);
  r = await post(a1, [ev({ recordId: '10', at: iso(now - 3 * HOUR) })]);
  check(r.status === 200 && r.data.accepted === 0 && r.data.duplicates === 1 && (await stored({ endpointId: a1.id })).length === 2, 'the same record again is stored once', msg(r));
  r = await hb(a1);
  check(J([...(r.data?.eventCollect?.logs ?? [])].sort((x, y) => x.log.localeCompare(y.log))) === J([{ log: 'Application', after: '5' }, { log: 'System', after: '11' }]),
    'the next heartbeat starts after what was kept or refused by the policy (System 11, Application 5)', J(r.data?.eventCollect));
  const pol = await prisma.eventCollectionPolicy.findUnique({ where: { customerId: acme.id } });
  check(Number(pol.refusedEvents) === 3 && Number(pol.storedBytes) === rows.reduce((s, x) => s + x.bytes, 0), 'the refusals are counted; the stored bytes are the rows\' bytes', J({ refused: String(pol.refusedEvents), stored: String(pol.storedBytes) }));

  section('The Security log, once the policy names it: redacted on the server whatever the device sent');
  r = await put(F.owen, { logs: ['Application', 'System', 'Security'], levels: [0, 1, 2, 3] });
  au = await audits();
  check(r.status === 200 && r.data.policy.security === true && au.length === 3 && au[2].action === 'EVENT_COLLECTION_POLICY_CHANGED' && au[2].metadata?.after?.security === true && au[2].metadata?.before?.security === false,
    'adding the Security log is a policy change, audited with before and after', J(au.map((a) => a.action)));
  r = await post(a1, [ev({ log: 'Security', recordId: '901', level: 0, eventId: 4624, provider: 'Microsoft-Windows-Security-Auditing', message: LOGON, at: iso(now - 30 * 60_000) })]);
  const sec = (await stored({ endpointId: a1.id, log: 'Security' }))[0];
  check(r.status === 200 && r.data.accepted === 1 && sec?.redacted === true && sec.message === redactSecurityEvent(LOGON) && !/alice|CONTOSO|LAPTOP-77|192\.0\.2\.45/.test(sec.message) && /Logon Type:\t\t3/.test(sec.message),
    'the unredacted text a device sent is stored redacted: account, domain, workstation and address gone, the logon type kept', sec?.message);

  section('The central search finds collected events, labelled, under the same scope');
  const search = (s, o) => req('GET', `/event-logs/search?${qs(o)}`, { s });
  await post(a2, [ev({ recordId: '50', message: `a2 event ${sfx}`, at: iso(now - HOUR) })]);
  r = await search(S.owen, { text: sfx, source: 'collected' });
  const keys = (x) => (x.data?.rows ?? []).map((y) => `${y.device.id === a1.id ? 'a1' : y.device.id === a2.id ? 'a2' : '?'}:${y.log}:${y.eventId}`).sort();
  check(r.status === 200 && J(keys(r)) === J(['a1:Application:1000', 'a1:System:7', 'a2:System:7']) && r.data.rows.every((y) => y.source === 'collected' && y.sourceLabel === 'Collected'),
    'the owner finds the collected events of both devices, each labelled Collected', J(keys(r)));
  r = await search(S.owen, { source: 'collected', log: 'Security', customerId: acme.id });
  check(r.status === 200 && r.data.rows.length === 1 && r.data.rows[0].redacted === true && !/alice/.test(J(r.data)), 'a Security row says it was redacted, and nothing redacted is in the answer', J(r.data?.rows?.[0] ?? null).slice(0, 300));
  r = await search(S.owen, { text: sfx });
  check(r.status === 200 && r.data.rows.some((y) => y.source === 'collected') && /collected from the devices of customers that turned event log collection on/.test(r.data.statement) && r.data.options.sources.map((o) => o.label).join() === 'Collected,Monitor match,Fetch',
    'by default the search reads all three stores; the statement and the labels say which', J(r.data?.options?.sources));
  r = await search(S.uma, { text: sfx, source: 'collected' });
  check(r.status === 200 && J(keys(r)) === J(['a1:Application:1000', 'a1:System:7']), 'a Business User sees only the device granted to them', J(keys(r)));
  r = await search(S.tOne, { text: sfx, source: 'collected' });
  check(r.status === 200 && J(keys(r)) === J(['a2:System:7']), 'a technician limited to a2 sees only a2\'s', J(keys(r)));
  r = await search(S.olga, { text: sfx, source: 'collected' });
  check(r.status === 200 && r.data.total === 0, 'another customer\'s owner sees none of them', msg(r).slice(0, 200));

  section(`The size cap (${CAP} bytes on this test stack): the oldest dropped first, and counted`);
  const before = await stored();
  const oldestKept = before[0];
  const bulk = (from, n, base) => Array.from({ length: n }, (_, i) => ev({ recordId: String(from + i), message: `${'b'.repeat(1900)} ${sfx}`, at: iso(base + i * 1000) }));
  for (let k = 0; k < 4; k++) {
    r = await post(a2, bulk(1000 + k * 15, 15, now - 50 * 60_000 + k * 60_000));
    if (r.status !== 200) break;
  }
  const after = await stored();
  const p2 = await prisma.eventCollectionPolicy.findUnique({ where: { customerId: acme.id } });
  const sum = after.reduce((s, x) => s + x.bytes, 0);
  check(r.status === 200 && sum <= CAP && Number(p2.storedBytes) === sum, 'after four batches the customer holds no more than its cap, and the counter agrees with the rows', J({ sum, stored: String(p2.storedBytes), status: r.status }));
  check(Number(p2.droppedEvents) > 0 && Number(p2.droppedBytes) > 0 && !!p2.lastDropAt && !after.some((x) => x.id === oldestKept.id), 'the drop is counted (events, bytes, when) and the oldest event went first', J({ dropped: String(p2.droppedEvents), bytes: String(p2.droppedBytes) }));
  check(after.some((x) => x.recordId === 1059n) && after.every((x, i, a) => i === 0 || x.at >= a[i - 1].at), 'the newest event is still there', J(after.slice(-2).map((x) => String(x.recordId))));
  r = await req('GET', `/event-logs/collection?${qs({ customerId: acme.id })}`, { s: S.owen });
  check(r.status === 200 && r.data.stats.droppedEvents === Number(p2.droppedEvents) && r.data.stats.events === after.length && r.data.stats.devicesReporting === 2, 'the console\'s numbers are the server\'s', J(r.data?.stats));

  section('The retention sweep: 30 days, only collected events, never an audit row');
  const t = await prisma.collectedEvent.create({ data: { tenantId: tenant.id, customerId: birch.id, endpointId: b1.id, log: 'System', recordId: 77n, level: 2, at: new Date(now - 31 * DAY), bytes: 100, message: 'old' } });
  await prisma.eventCollectionPolicy.create({ data: { customerId: birch.id, tenantId: tenant.id, enabled: false, logs: ['System'], levels: [2] } });
  const old = await prisma.collectedEvent.create({ data: { tenantId: tenant.id, customerId: acme.id, endpointId: a1.id, log: 'System', recordId: 2n, level: 2, at: new Date(now - 40 * DAY), bytes: 100, message: 'old acme' } });
  const auditCount = await prisma.activityLog.count();
  const fpCount = await prisma.monitorEventFingerprint.count({ where: { endpointId: a1.id } });
  const cmdCount = await prisma.endpointCommand.count({ where: { endpointId: a1.id } });
  const keep = (await stored()).filter((x) => x.at.getTime() > now - 30 * DAY).length;
  const sw = await sweepCollectedEvents(prisma, CAP, new Date());
  const left = await stored();
  const pa = await prisma.eventCollectionPolicy.findUnique({ where: { customerId: acme.id } });
  const pb = await prisma.eventCollectionPolicy.findUnique({ where: { customerId: birch.id } });
  check(!left.some((x) => x.id === old.id || x.id === t.id) && left.length === keep && sw.expired[acme.id] === 1 && sw.expired[birch.id] === 1, 'events older than 30 days are deleted, every customer\'s; the rest stay', J(sw));
  check(Number(pa.expiredEvents) === 1 && Number(pb.expiredEvents) === 1 && Number(pa.storedBytes) === left.filter((x) => x.customerId === acme.id).reduce((s, x) => s + x.bytes, 0), 'each is counted as expired, and the stored bytes are recomputed from the rows');
  check(await prisma.activityLog.count() === auditCount, 'the sweep deleted no audit row', `${auditCount} → ${await prisma.activityLog.count()}`);
  check(await prisma.monitorEventFingerprint.count({ where: { endpointId: a1.id } }) === fpCount && await prisma.endpointCommand.count({ where: { endpointId: a1.id } }) === cmdCount, 'nor a 40-day-old monitor fingerprint or fetched page: only collected events');

  section('Off again: nothing handed out, nothing taken, what is stored stays searchable');
  r = await put(F.owen, { enabled: false, logs: ['Application', 'System', 'Security'], levels: [0, 1, 2, 3] });
  au = await audits();
  check(r.status === 200 && au.at(-1).action === 'EVENT_COLLECTION_DISABLED' && au.at(-1).metadata?.after?.enabled === false, 'turning it off is EVENT_COLLECTION_DISABLED', J(au.map((a) => a.action)));
  r = await hb(a1);
  check(r.status === 200 && !('eventCollect' in r.data), 'the heartbeat hands out nothing');
  const n0 = (await stored()).length;
  r = await post(a1, [ev({ recordId: '5000' })]);
  check(r.status === 200 && r.data.off === true && (await stored()).length === n0, 'a batch stores nothing');
  r = await search(S.owen, { text: sfx, source: 'collected' });
  check(r.status === 200 && r.data.total > 0, 'what was collected is still searchable until it expires');

  // 0.321 (mon.event-log-redaction-monitor-fetch, §337; the owner's decision of 2026-12-29): the same redaction on the
  // Event logs tab's fetch and on the event monitor's samples, on the server, whatever an older device sent.
  section('The Event logs tab\'s fetch: a Security page is stored redacted; a System page is not');
  const fetchPage = async (logName, message) => {
    const c = await prisma.endpointCommand.create({ data: { endpointId: a1.id, type: 'EVENT_LOG_QUERY', status: 'DISPATCHED', params: { logName, sinceHours: 24, maxEvents: 50 }, expiresAt: new Date(Date.now() + HOUR) } });
    const rr = await req('POST', '/enrollment/command-result', { body: { rustdeskId: a1.rid, agentSecret: a1.secret, commandId: c.id, ok: true, events: [{ timeCreated: iso(now - HOUR), eventId: 4624, level: 0, provider: 'Microsoft-Windows-Security-Auditing', message }] } });
    return { rr, row: await prisma.endpointCommand.findUnique({ where: { id: c.id } }) };
  };
  let fp = await fetchPage('Security', LOGON);
  const fm = fp.row?.result?.events?.[0]?.message ?? '';
  // eslint-disable-next-line no-control-regex -- the server's own clamp, reproduced
  check(fp.rr.status === 200 && fp.row?.status === 'SUCCEEDED' && !/alice|CONTOSO|LAPTOP-77|192\.0\.2\.45/.test(fm) && /\[redacted\]/.test(fm) && /Logon Type:/.test(fm) && fm === redactSecurityEvent(LOGON).replace(/[\x00-\x1f\x7f]/g, ' ').trim(),
    'a Security page an older device sent unredacted is stored redacted (the account, domain, workstation and address gone, the logon type kept)', fm);
  fp = await fetchPage('System', LOGON);
  check(fp.rr.status === 200 && /alice/.test(fp.row?.result?.events?.[0]?.message ?? ''), 'a System page is kept as the device sent it, only clamped', fp.row?.result?.events?.[0]?.message);

  section('The event monitor: a Security monitor\'s samples are redacted in the report and the fingerprints; another log\'s are not');
  await prisma.monitorRule.create({ data: { scopeKey: `b:${acme.id}`, customerId: acme.id, key: `sec-logon-${sfx}`, kind: 'EVENT_MATCH', name: 'Logons (redaction)', severity: 'WARNING', params: { log: 'Security', ids: [4624], threshold: 100 }, createdById: owen.id } });
  await prisma.monitorRule.create({ data: { scopeKey: `b:${acme.id}`, customerId: acme.id, key: `sys-disk-${sfx}`, kind: 'EVENT_MATCH', name: 'Disk (no redaction)', severity: 'WARNING', params: { log: 'System', ids: [7], threshold: 100 }, createdById: owen.id } });
  r = await hb(a1);
  check(r.status === 200 && (r.data?.monitor?.events ?? []).some((e) => e.key === `sec-logon-${sfx}` && e.log === 'Security'), 'the heartbeat asks the device for the Security monitor', J(r.data?.monitor));
  const sample = (message, eventId) => ({ eventId, level: 0, provider: 'Microsoft-Windows-Security-Auditing', message, at: iso(now - 5 * 60_000) });
  r = await req('POST', '/enrollment/monitor-report', { body: { rustdeskId: a1.rid, agentSecret: a1.secret, services: [], events: [
    { key: `sec-logon-${sfx}`, checkedAt: iso(now), count: 1, newestAt: iso(now - 5 * 60_000), sample: sample(LOGON, 4624), samples: [sample(LOGON, 4624)] },
    { key: `sys-disk-${sfx}`, checkedAt: iso(now), count: 1, newestAt: iso(now - 5 * 60_000), sample: sample(`disk on alice-${sfx} at 192.0.2.45`, 7), samples: [sample(`disk on alice-${sfx} at 192.0.2.45`, 7)] },
  ] } });
  const inv = await prisma.endpointInventory.findUnique({ where: { endpointId: a1.id } });
  const repEv = (inv?.monitorReport?.events ?? []);
  const secRep = repEv.find((e) => e.key === `sec-logon-${sfx}`), sysRep = repEv.find((e) => e.key === `sys-disk-${sfx}`);
  const secText = J(secRep);
  check(r.status === 200 && !!secRep && !/alice|CONTOSO|LAPTOP-77|192\.0\.2\.45/.test(secText) && /\[redacted\]/.test(secRep.sample?.message ?? '') && /Logon Type:/.test(secRep.samples?.[0]?.message ?? ''),
    'the stored monitor report holds the Security samples redacted', secText.slice(0, 400));
  check(!!sysRep && /alice/.test(sysRep.sample?.message ?? ''), 'a System monitor\'s sample is not redacted', J(sysRep).slice(0, 300));
  const fps = await prisma.monitorEventFingerprint.findMany({ where: { endpointId: a1.id, ruleKey: `sec-logon-${sfx}` } });
  check(fps.length >= 1 && fps.every((f) => !/alice|CONTOSO|LAPTOP-77|192\.0\.2\.45/.test(J(f.sample))), 'the Security monitor\'s fingerprints keep the redacted sample', J(fps.map((f) => f.sample)).slice(0, 300));
}

async function cleanup() {
  if (API && API.exitCode === null) await new Promise((r) => { API.once('exit', r); API.kill('SIGTERM'); });
  try {
    const ids = created.endpoints;
    await prisma.collectedEvent.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.eventCollectionCursor.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.eventCollectionPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.monitorEventFingerprint.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointMonitorState.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.monitorAlert.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.monitorRule.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpointCommand.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (API?.log) console.error(API.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const x of failures) console.log(`  - ${x}`); if (API?.log) console.log(`\n── API output (last 6000 characters)\n${API.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
