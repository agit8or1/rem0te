#!/usr/bin/env node
/**
 * End-to-end proof of central event-log search (0.265, mon.event-log-search,
 * §268), through the real API and database:
 *
 *   - a page fetched through the real path (POST /endpoints/:id/event-log, the
 *     heartbeat hands it out, /enrollment/command-result posts it) is found by
 *     the search, as are events event-log monitors received
 *     (MonitorEventFingerprint rows, written here as the monitor sweep writes
 *     them: synthetic);
 *   - filters: customer, site, device, static and rule group, tag, log,
 *     level (Information is 4 and 0), provider, event id, text (a % is a
 *     literal), source and time range; paging and the total;
 *   - two fetches of the same hours return one copy of each event;
 *   - a device-written sample that is not what it should be (a non-ISO time,
 *     an event id that is text) is shown without a time or id, never fails
 *     the search;
 *   - scope: another customer's owner sees none of them, is refused this
 *     customer's id and gets a 404 for its group; a Business User sees only the computers
 *     granted to them; a Business User without computers:event_logs is
 *     refused; a technician whose grant lacks the capability sees nothing,
 *     and one limited to a computer sees only it; archived computers are
 *     never searched;
 *   - export: CSV and JSON of every matching row, each CSV cell neutralised,
 *     audited as REPORT_EXPORTED (free text recorded only as present) before
 *     it leaves; above EXPORT_MAX_ROWS refused, and nothing audited;
 *   - every search writes one EVENT_LOG_SEARCHED row (counts, ids, closed
 *     filters; text, provider and tag only as present), and a search whose
 *     row cannot be written is refused (503 AUDIT_UNAVAILABLE; a scratch-only
 *     trigger, dropped after);
 *   - an unknown filter value is a 400.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-event-log-search.mjs
 *
 * Port 4987 (MONITOR_SWEEP off: the fingerprints are the suite's own).
 * INTEGRATION, not Windows: results are posted the way heartbeat.ps1 posts them.
 */
import { eventRequestDelay } from './lib/e2e-reference.mjs';
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { URLSearchParams, fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.EVENT_SEARCH_API_PORT ?? 4987);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'evsearch-e2e-password-123';
const HOUR = 3_600_000, DAY = 24 * HOUR;
const { BURST_DEFAULT } = await import(path.join(dist, 'common', 'throttling.js'));
// Exercise validation and tenant isolation without hitting the burst limit first.
// Any unexpected 429 must still fail the original assertion.
const requestDelay = eventRequestDelay(BURST_DEFAULT);
const { EXPORT_MAX_ROWS } = await import(path.join(dist, 'endpoints', 'endpoint-list.service.js'));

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
};
let API;
async function req(method, p, { s, body, raw } = {}) {
  await sleep(requestDelay);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie;
  const r = await fetch(`${API.base}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  if (raw) return { status: r.status, text, headers: r.headers };
  let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data };
}
const msg = (r) => `HTTP ${r.status} ${J(r.body ?? r.text).slice(0, 400)}`;
const code = (r) => r.body?.message?.code ?? r.body?.code;
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API.base}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const qs = (o) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== null)).toString();

const created = { businesses: [], users: [], endpoints: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): customers Acme and Birch, an owner each, two Business Users, three technicians; Windows computers, one archived');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ELS Acme ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `ELS Birch ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const site = await prisma.site.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `ELS HQ ${sfx}` } });
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag) => { const u = await prisma.user.create({ data: { email: `els-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'ELS', lastName: tag, status: 'ACTIVE' } }); created.users.push(u.id); return u; };
  const owen = await mkUser('owen'), olga = await mkUser('olga'), uma = await mkUser('uma'), vic = await mkUser('vic');
  const tWhole = await mkUser('tech-whole'), tOne = await mkUser('tech-one'), tNo = await mkUser('tech-nocap');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: olga.id, tenantId: tenant.id, customerId: birch.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view', 'computers:event_logs'] } });
  await prisma.membership.create({ data: { userId: vic.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: ['computers:view'] } });

  const now = Date.now();
  const mkEp = async (biz, hostname, extra = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, name: hostname, hostname, platform: 'Windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(now), deviceClass: 'WORKSTATION', agentVersion: '0.200.0', ...extra } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { id: e.id, rid, secret, hostname };
  };
  const a1 = await mkEp(acme, `els-a1-${sfx}`, { siteId: site.id });
  const a2 = await mkEp(acme, `els-a2-${sfx}`);
  const a3 = await mkEp(acme, `els-a3-${sfx}`, { status: 'ARCHIVED', isOnline: false });
  const b1 = await mkEp(birch, `els-b1-${sfx}`);
  await prisma.endpointTag.create({ data: { endpointId: a2.id, tag: `vip-${sfx}` } });
  await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: a1.id, userId: uma.id } });
  const staticG = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `ELS front ${sfx}`, members: { create: [{ endpointId: a1.id }] } } });
  const ruleG = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `ELS tagged ${sfx}`, kind: 'RULE', rule: { tag: `vip-${sfx}` } } });
  const alertG = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: acme.id, name: `ELS alerting ${sfx}`, kind: 'RULE', rule: { alerts: 'critical' } } });
  const birchG = await prisma.endpointGroup.create({ data: { tenantId: tenant.id, customerId: birch.id, name: `ELS birch ${sfx}`, members: { create: [{ endpointId: b1.id }] } } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tWhole.id, capabilities: ['computers:view', 'computers:event_logs'], endpointIds: [] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tOne.id, capabilities: ['computers:view', 'computers:event_logs'], endpointIds: [a2.id] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: acme.id, userId: tNo.id, capabilities: ['computers:view'], endpointIds: [] } });

  // Monitor-received events, as MonitoringService.recordFingerprints writes them.
  const fp = (ep, biz, o) => prisma.monitorEventFingerprint.create({ data: {
    endpointId: ep.id, customerId: biz.id, tenantId: tenant.id, ruleKey: o.ruleKey ?? 'event-log-errors', fingerprint: randomBytes(16).toString('hex'),
    log: o.log, provider: o.provider, eventId: o.eventId, level: o.level, class: o.class ?? 'UNKNOWN', basis: 'level', classifierVersion: 1,
    sample: o.sample ?? { eventId: o.eventId, level: o.level, provider: o.provider, message: o.message, at: new Date(o.lastSeen).toISOString() },
    firstSeenAt: new Date(o.firstSeen ?? o.lastSeen), lastSeenAt: new Date(o.lastSeen), seen: o.seen ?? 1,
  } });
  await fp(a1, acme, { log: 'System', provider: 'disk', eventId: 7, level: 2, message: `The device has a bad block ${sfx}`, lastSeen: now - 2 * HOUR, firstSeen: now - 3 * DAY, seen: 9, class: 'CRITICAL' });
  await fp(a2, acme, { log: 'Application', provider: 'Application Error', eventId: 1000, level: 2, message: `Faulting application name: app.exe 100%_done ${sfx}`, lastSeen: now - 5 * HOUR });
  await fp(a2, acme, { log: 'System', provider: 'Service Control Manager', eventId: 7036, level: 4, message: `The Print Spooler service entered the stopped state ${sfx}`, lastSeen: now - 20 * DAY, firstSeen: now - 25 * DAY });
  await fp(a2, acme, { log: 'System', provider: 'weird', eventId: 41, level: 1, message: `odd sample ${sfx}`, lastSeen: now - HOUR, sample: { eventId: 'forty-one', level: 1, provider: 'weird', message: `odd sample ${sfx}`, at: 'yesterday afternoon' } });
  await fp(a3, acme, { log: 'System', provider: 'archived', eventId: 6008, level: 2, message: `archived computer event ${sfx}`, lastSeen: now - HOUR });
  await fp(b1, birch, { log: 'Security', provider: 'Microsoft-Windows-Security-Auditing', eventId: 4625, level: 0, message: `An account failed to log on (birch) ${sfx}`, lastSeen: now - HOUR });

  API = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  API.log = ''; API.stdout.on('data', (d) => { API.log += d; }); API.stderr.on('data', (d) => { API.log += d; });
  API.base = `http://127.0.0.1:${PORT}/api/v1`;
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API.base}/health`); if (r.status < 500) break; } catch { /* not yet */ } await sleep(300); }
  const S = { owen: await login(owen.email), olga: await login(olga.email), uma: await login(uma.email), vic: await login(vic.email), tWhole: await login(tWhole.email), tOne: await login(tOne.email), tNo: await login(tNo.email) };
  check(true, 'created 2 customers, 7 users, 4 computers (1 archived), 4 groups, 6 monitor-received events');

  section('A page fetched through the real path is stored and found');
  const fetchPage = async (ep, events) => {
    let r = await req('POST', `/endpoints/${ep.id}/event-log`, { s: S.owen, body: { logName: 'Security', levels: [], maxEvents: 50, sinceHours: 24 } });
    if (r.status !== 200) throw new Error(`event-log request: ${msg(r)}`);
    const id = r.data.commandId;
    let cmd = null;
    for (let i = 0; i < 4 && !cmd; i++) {
      r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', agentVersion: '0.200.0', loggedOnUser: 'WS\\user', uptimeSeconds: 600 } });
      cmd = (r.data?.commands ?? []).find((c) => c.id === id) ?? null;
    }
    if (!cmd) throw new Error(`the heartbeat never handed out ${id}: ${msg(r)}`);
    r = await req('POST', '/enrollment/command-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, commandId: id, ok: true, events } });
    if (r.status !== 200) throw new Error(`command-result: ${msg(r)}`);
    return id;
  };
  const t1 = new Date(now - 3 * HOUR).toISOString(), t2 = new Date(now - 4 * HOUR).toISOString();
  const page = [
    { timeCreated: t1, eventId: 4625, level: 0, levelName: 'Information', provider: 'Microsoft-Windows-Security-Auditing', message: `An account failed to log on ${sfx}` },
    { timeCreated: t2, eventId: 4624, level: 0, levelName: 'Information', provider: 'Microsoft-Windows-Security-Auditing', message: `=HYPERLINK("http://x") logon ${sfx}` },
  ];
  const c1 = await fetchPage(a1, page);
  const c2 = await fetchPage(a1, page); // the same hours again
  check(!!c1 && !!c2 && c1 !== c2, 'two fetches of the same hours stored as two commands');

  const search = (s, o) => req('GET', `/event-logs/search?${qs(o)}`, { s });
  const keys = (r) => (r.data?.rows ?? []).map((x) => `${x.source}:${x.eventId}`).sort();
  let r = await search(S.owen, { text: sfx });

  section('Each search writes exactly one EVENT_LOG_SEARCHED row: counts, ids and closed filters, never the words');
  const searched = () => prisma.activityLog.findMany({ where: { action: 'EVENT_LOG_SEARCHED', actorId: owen.id }, orderBy: { createdAt: 'asc' } });
  let sa = await searched();
  const m0 = sa[0]?.metadata ?? {};
  check(sa.length === 1 && m0.rows === 5 && m0.total === 5 && m0.devices === 2 && m0.page === 1 && m0.pageSize === 50 && m0.filters?.text === true && m0.filters?.provider === false && m0.filters?.tag === false
    && sa[0].resource === 'event_logs' && sa[0].customerId === acme.id && !J(sa[0].metadata).includes(sfx),
    'one row for the search: rows, total, devices, page, the text recorded only as present, never its words', J(sa.map((a) => a.metadata)));
  await search(S.owen, { text: `secret-${sfx}`, provider: `prov-${sfx}`, tag: `tag-${sfx}`, eventId: '4625', log: 'Security', level: 'information' });
  sa = await searched();
  const m1 = sa[1]?.metadata ?? {};
  check(sa.length === 2 && m1.filters?.text === true && m1.filters?.provider === true && m1.filters?.tag === true && m1.filters?.eventId === 4625 && J(m1.filters?.logs) === J(['Security']) && J(m1.filters?.levels) === J(['information'])
    && !J(sa[1].metadata).includes(sfx), 'a second search, a second row: event id, log and level kept, text, provider and tag only as present', J(m1));
  check(r.status === 200 && /does not collect whole event logs/.test(r.data?.statement ?? ''), 'the response carries the server\'s statement of what is searched', msg(r));
  check(J(keys(r)) === J(['fetched:4624', 'fetched:4625', 'monitored:1000', 'monitored:41', 'monitored:7']), 'the owner finds both fetched events once each and the three recent monitor events; not the archived computer\'s, not 20-day-old ones, not Birch\'s', J(keys(r)));
  check(r.data?.total === 5 && r.data?.scope?.devices === 2, 'total 5 over 2 devices (archived never searched)', J({ total: r.data?.total, scope: r.data?.scope }));
  const odd = (r.data?.rows ?? []).find((x) => x.message === `odd sample ${sfx}`);
  check(!!odd && odd.eventId === 41 && odd.eventAt === null && odd.levelName === 'Critical', 'a sample with a text event id and a non-ISO time: shown with the classified id, no time taken from the sample, the query did not fail', J(odd));
  const mon7 = (r.data?.rows ?? []).find((x) => x.source === 'monitored' && x.eventId === 7);
  check(mon7?.seen === 9 && mon7.class === 'CRITICAL' && mon7.device.id === a1.id && mon7.customer?.id === acme.id && mon7.site?.name === `ELS HQ ${sfx}` && mon7.levelName === 'Error' && !!mon7.firstSeenAt,
    'a monitor row carries times seen, first seen, class, device, customer and site', J(mon7));
  const f4625 = (r.data?.rows ?? []).find((x) => x.source === 'fetched' && x.eventId === 4625);
  check(f4625?.log === 'Security' && f4625.at === t1 && f4625.commandId === c2 && f4625.seen === null, 'a fetched row: its log, the event\'s own time, and the newest fetch\'s copy', J(f4625));

  section('Filters');
  const n = async (o, want, name) => { const x = await search(S.owen, { text: sfx, ...o }); check(x.status === 200 && J(keys(x)) === J(want), name, `${msg(x).slice(0, 120)} ${J(keys(x))}`); };
  await n({ source: 'monitored' }, ['monitored:1000', 'monitored:41', 'monitored:7'], 'source: monitored only');
  await n({ source: 'fetched' }, ['fetched:4624', 'fetched:4625'], 'source: fetched only');
  await n({ log: 'Security' }, ['fetched:4624', 'fetched:4625'], 'log: Security');
  await n({ level: 'information' }, ['fetched:4624', 'fetched:4625'], 'level Information matches level 0 (LogAlways)');
  await n({ level: 'error,critical' }, ['monitored:1000', 'monitored:41', 'monitored:7'], 'levels Error and Critical');
  await n({ eventId: '4625' }, ['fetched:4625'], 'event id');
  await n({ provider: 'control' }, [], 'provider (no recent Service Control Manager event)');
  await n({ provider: 'application err' }, ['monitored:1000'], 'provider, part of the name, any case');
  await n({ customerId: acme.id, siteId: site.id }, ['fetched:4624', 'fetched:4625', 'monitored:7'], 'site');
  await n({ endpointId: a2.id }, ['monitored:1000', 'monitored:41'], 'device');
  await n({ customerId: acme.id, groupId: staticG.id }, ['fetched:4624', 'fetched:4625', 'monitored:7'], 'a static group');
  await n({ customerId: acme.id, groupId: ruleG.id }, ['monitored:1000', 'monitored:41'], 'a rule group (by tag), members computed now');
  await n({ tag: `vip-${sfx}` }, ['monitored:1000', 'monitored:41'], 'tag');
  await n({ from: new Date(now - 30 * DAY).toISOString(), to: new Date(now - 10 * DAY).toISOString() }, ['monitored:7036'], 'time range: the 20-day-old event, alone');
  await n({ from: new Date(now - 3 * DAY - HOUR).toISOString(), to: new Date(now - 2 * DAY).toISOString() }, ['monitored:7'], 'a monitor event counts when its first-to-last-seen span overlaps the window');
  r = await search(S.owen, { text: '100%_done' });
  check(r.status === 200 && J(keys(r)) === J(['monitored:1000']), 'text: % and _ are literal characters, not wildcards', J(keys(r)));
  r = await search(S.owen, { text: `${sfx}`, pageSize: '2', page: '2' });
  check(r.status === 200 && r.data.total === 5 && r.data.rows.length === 2 && r.data.page === 2, 'paging: page 2 of 2 a page, the total unchanged', J({ t: r.data?.total, n: r.data?.rows?.length }));
  r = await search(S.owen, { customerId: acme.id, groupId: alertG.id });
  check(r.status === 400 && code(r) === 'GROUP_NOT_SEARCHABLE', 'a rule group that picks devices by alerts is refused in words, never an empty result', msg(r));
  for (const [o, name] of [[{ level: 'fatal' }, 'level'], [{ log: 'Sysmon' }, 'log'], [{ eventId: 'x' }, 'event id'], [{ text: 'a' }, 'one-character text'], [{ pageSize: '500' }, 'page size'], [{ from: '2020-01-01T00:00:00Z' }, 'a range over 400 days']]) {
    r = await search(S.owen, o);
    check(r.status === 400 && code(r) === 'BAD_FILTER', `an unknown or out-of-range ${name} is a 400`, msg(r));
  }

  section('Scope: customers, Business Users, technicians');
  r = await search(S.olga, { text: sfx });
  check(r.status === 200 && J(keys(r)) === J(['monitored:4625']) && r.data.rows[0].device.id === b1.id, 'Birch\'s owner sees only Birch\'s event', J(keys(r)));
  r = await search(S.olga, { customerId: acme.id });
  check((r.status === 403 || r.status === 404) && !J(r.body).includes(sfx), 'Birch\'s owner naming Acme\'s id is refused (the customer scope\'s own 403) and sees nothing', msg(r));
  r = await search(S.olga, { customerId: birch.id, groupId: staticG.id });
  check(r.status === 404, 'Birch\'s owner naming Acme\'s group gets a 404', msg(r));
  r = await search(S.owen, { customerId: acme.id, groupId: birchG.id });
  check(r.status === 404, 'Acme\'s owner naming Birch\'s group gets a 404', msg(r));
  r = await search(S.uma, { text: sfx });
  check(r.status === 200 && J(keys(r)) === J(['fetched:4624', 'fetched:4625', 'monitored:7']) && r.data.scope.devices === 1, 'a Business User with Read event logs sees only the computer granted to them', J(keys(r)));
  r = await search(S.vic, { text: sfx });
  check(r.status === 403, 'a Business User without Read event logs is refused', msg(r));
  r = await search(S.tWhole, { text: sfx });
  check(r.status === 200 && r.data.total === 5, 'a whole-customer technician with Read event logs sees what the owner sees', J(keys(r)));
  r = await search(S.tOne, { text: sfx });
  check(r.status === 200 && J(keys(r)) === J(['monitored:1000', 'monitored:41']), 'a technician limited to one computer sees only it', J(keys(r)));
  r = await search(S.tNo, { text: sfx });
  check(r.status === 403 || (r.status === 200 && r.data.total === 0), 'a technician whose grant lacks Read event logs sees nothing', msg(r));
  r = await req('GET', `/event-logs/search/export?${qs({ text: sfx, format: 'csv' })}`, { s: S.tNo, raw: true });
  check(r.status === 403 || (r.status === 200 && !r.text.includes(sfx)), 'and cannot export anything', `${r.status}`);

  section('Export: every matching row, neutralised, audited before it leaves');
  const audits = () => prisma.activityLog.findMany({ where: { action: 'REPORT_EXPORTED', resourceId: 'event-logs', actorId: owen.id }, orderBy: { createdAt: 'asc' } });
  r = await req('GET', `/event-logs/search/export?${qs({ text: sfx, format: 'csv' })}`, { s: S.owen, raw: true });
  check(r.headers.get('x-content-type-options') === 'nosniff' && /^attachment;/.test(r.headers.get('content-disposition') ?? '')
    && r.headers.get('content-security-policy') === "default-src 'none'; sandbox", 'CSV: download only, no sniffing or scripts');
  const lines = r.text.replace(/^\uFEFF/, '').trim().split('\r\n');
  check(r.status === 200 && /text\/csv/.test(r.headers.get('content-type') ?? '') && r.headers.get('x-rows') === '5' && lines.length === 6 && /no-store/.test(r.headers.get('cache-control') ?? ''), 'CSV: a header and the five rows, not a page, no-store', `${r.status} ${lines.length} ${r.headers.get('x-rows')}`);
  check(r.text.includes(`"'=HYPERLINK(""http://x"") logon ${sfx}"`), 'a message a spreadsheet would read as a formula is neutralised', lines.find((l) => l.includes('HYPERLINK')) ?? '(missing)');
  r = await req('GET', `/event-logs/search/export?${qs({ customerId: acme.id, text: sfx, provider: 'Security-Auditing', format: 'json' })}`, { s: S.owen, raw: true });
  check(r.headers.get('x-content-type-options') === 'nosniff' && /^attachment;/.test(r.headers.get('content-disposition') ?? '')
    && r.headers.get('content-security-policy') === "default-src 'none'; sandbox", 'JSON: download only, no sniffing or scripts');
  const jb = r.status === 200 ? JSON.parse(r.text) : {};
  check(r.status === 200 && jb.report === 'event-logs' && jb.rows?.length === 2 && /does not collect whole event logs/.test(jb.statement ?? '') && jb.scope?.customer?.id === acme.id, 'JSON: the rows, the statement and the scope', msg(r));
  const au = await audits();
  check(au.length === 2 && au[0].metadata?.format === 'csv' && au[0].metadata?.rows === 5 && au[1].metadata?.rows === 2 && au[1].customerId === acme.id
    && au.every((a) => a.metadata?.filters?.text === true) && au[1].metadata.filters.provider === true && !J(au.map((a) => a.metadata)).includes(sfx) && !J(au.map((a) => a.metadata)).includes('Security-Auditing'),
    'two REPORT_EXPORTED entries: format and rows, the customer, and the free text recorded only as present', J(au.map((a) => a.metadata)));

  section('A search whose audit row cannot be written is refused, and returns no events');
  await prisma.$executeRawUnsafe(`CREATE OR REPLACE FUNCTION els_e2e_refuse_${sfx}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW."action" = 'EVENT_LOG_SEARCHED' AND NEW."actorId" = '${tWhole.id}' THEN RAISE EXCEPTION 'e2e: audit refused'; END IF; RETURN NEW; END $$`);
  await prisma.$executeRawUnsafe(`CREATE TRIGGER els_e2e_refuse_${sfx} BEFORE INSERT ON "ActivityLog" FOR EACH ROW EXECUTE FUNCTION els_e2e_refuse_${sfx}()`);
  created.trigger = true;
  r = await search(S.tWhole, { text: sfx });
  check(r.status === 503 && code(r) === 'AUDIT_UNAVAILABLE' && r.data === undefined && !/failed to log on|bad block|Faulting/.test(J(r.body)), 'a failed audit write refuses the search (503 AUDIT_UNAVAILABLE) with no events in the answer', msg(r));
  await dropTrigger();
  r = await search(S.tWhole, { text: sfx });
  check(r.status === 200 && r.data.total === 5, 'once the audit can be written again, the same search answers', msg(r));

  section(`Above EXPORT_MAX_ROWS (${EXPORT_MAX_ROWS}) the export is refused, never cut, and nothing is audited`);
  const many = [];
  for (let i = 0; i <= EXPORT_MAX_ROWS; i++) many.push({ endpointId: a2.id, customerId: acme.id, tenantId: tenant.id, ruleKey: 'bulk', fingerprint: createHash('md5').update(`bulk-${sfx}-${i}`).digest('hex'), log: 'Application', provider: `bulk-${sfx}`, eventId: 1, level: 3, class: 'UNKNOWN', basis: 'level', classifierVersion: 1, sample: { message: `bulk ${i}` }, firstSeenAt: new Date(now - HOUR), lastSeenAt: new Date(now - HOUR) });
  for (let i = 0; i < many.length; i += 2000) await prisma.monitorEventFingerprint.createMany({ data: many.slice(i, i + 2000) });
  r = await req('GET', `/event-logs/search/export?${qs({ provider: `bulk-${sfx}`, format: 'csv' })}`, { s: S.owen, raw: true });
  check(r.status === 400 && /EXPORT_TOO_LARGE/.test(r.text), `${EXPORT_MAX_ROWS + 1} matching rows: EXPORT_TOO_LARGE`, `${r.status} ${r.text.slice(0, 200)}`);
  check((await audits()).length === 2, 'the refused export wrote no audit entry');
  r = await search(S.owen, { provider: `bulk-${sfx}`, pageSize: '200', page: '51' });
  check(r.status === 200 && r.data.total === EXPORT_MAX_ROWS + 1 && r.data.rows.length === 1, 'the search still pages through them all', J({ t: r.data?.total, n: r.data?.rows?.length }));
  const literal = '<b>test & "quoted"</b> \\u003c';
  r = await req('GET', '/event-logs/search/export?' + qs({ text: literal, format: 'json' }), { s: S.owen, raw: true });
  check(r.status === 200 && !/[<>&]/.test(r.text) && JSON.parse(r.text).filters.text === literal,
    'JSON keeps filter text intact without emitting HTML delimiters');
  const after = await audits();
  check(after.length === 3 && after[2].metadata?.filters?.text === true && !J(after[2].metadata).includes('quoted'),
    'the export audit records only the presence of the filter');
}

async function dropTrigger() {
  if (!created.trigger) return;
  await prisma.$executeRawUnsafe(`DROP TRIGGER IF EXISTS els_e2e_refuse_${sfx} ON "ActivityLog"`);
  await prisma.$executeRawUnsafe(`DROP FUNCTION IF EXISTS els_e2e_refuse_${sfx}()`);
  created.trigger = false;
}

async function cleanup() {
  try { await dropTrigger(); } catch (e) { console.error('cleanup trigger:', e.message); }
  if (API && API.exitCode === null) await new Promise((r) => { API.once('exit', r); API.kill('SIGTERM'); });
  try {
    const ids = created.endpoints;
    await prisma.monitorEventFingerprint.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointCommand.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointGroup.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpointTag.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.site.deleteMany({ where: { customerId: { in: created.businesses } } });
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
