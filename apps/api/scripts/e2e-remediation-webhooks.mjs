#!/usr/bin/env node
/**
 * End-to-end proof of 0.156 (sec.webhooks-remediation-events, §148): a
 * signed `remediation.closed` security webhook event when a PSA's fix
 * request (0.149, §141) is dismissed or resolved (0.153, §145).
 *
 *   - the eight events are offered, and remediation.closed can be
 *     subscribed to; a webhook that did not subscribe gets none;
 *   - dismissing a request in the console queues one signed delivery to the
 *     business's subscribed webhook: exactly the listed keys, state
 *     `dismissed`, no reading time, never the note, the reference, who
 *     dismissed it or the device's name;
 *   - a fresh pass arriving through the ordinary path (the PSA's re-check,
 *     the heartbeat, the result) resolves a request and queues one with
 *     state `resolved` and the passing reading's time;
 *   - each close writes one SecurityRemediationClose row in the same
 *     transaction, matching the request; another business's close goes only
 *     to that business's webhook;
 *   - 0143's triggers refuse a close row that does not match its request, a
 *     second one, and any UPDATE;
 *   - the delivery is the outbox's ordinary row (`remediation_closed:<id>`),
 *     one per event per webhook.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-remediation-webhooks.mjs
 *
 * Port 4601, a loopback receiver on 4602 (4603 reserved). INTEGRATION, not
 * Windows: the real API and database, heartbeats and results posted the way
 * heartbeat.ps1 posts them. It removes everything it created when it finishes.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.REMWH_API_PORT ?? 4601);
const RX_PORT = PORT + 1;
for (const p of [PORT, RX_PORT]) if ([3000, 3001, 443, 4000, 4001].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const HOUR = 3_600_000;
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'remwh-e2e-password-123';
const CONTROL = 'win.defender.realtime';
const KEYS = ['request_id', 'device_id', 'control_id', 'category', 'severity', 'critical', 'state', 'requested_at', 'closed_at', 'pass_checked_at'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(1)[0] % 200;
const freshIp = () => `203.0.113.${((blk + ipN++) % 250) + 1}`;

// ── The loopback receiver ──────────────────────────────────────────────────
const received = [];
const rx = createServer((q, s) => {
  let b = '';
  q.on('data', (c) => { b += c; });
  q.on('end', () => { received.push({ path: q.url, headers: q.headers, body: b, json: (() => { try { return JSON.parse(b); } catch { return null; } })() }); s.writeHead(200, { 'content-type': 'application/json' }); s.end('{"ok":true}'); });
});
const RX = (p) => `http://127.0.0.1:${RX_PORT}${p}`;
const closedAt = (p) => received.filter((r) => r.path === p && r.json?.type === 'remediation.closed');
async function waitFor(fn, ms = 20_000) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(250); } return null; }
const verify = (secret, r) => {
  const ts = r.headers['x-rem0te-timestamp'];
  return r.headers['x-rem0te-signature'] === `sha256=${createHmac('sha256', secret).update(`${ts}.${r.body}`).digest('hex')}`;
};

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SECURITY_POLICY_SWEEP: 'off',
  // This suite's own API sends: the webhook sweep on, every second.
  SECURITY_WEBHOOK_SWEEP: 'on', SECURITY_WEBHOOK_SWEEP_SECONDS: '1', SECURITY_WEBHOOK_BACKOFF_SCALE: '0.0001',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'),
};
delete env.APPROVAL_SIGNER_INTERNAL_URL;
let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, { key, s, body, raw = false } = {}) {
  await sleep(60);
  const h = { 'x-forwarded-for': s?.ip ?? freshIp() };
  if (key) h.authorization = `Bearer ${key}`;
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${raw ? '' : '/pub/v1'}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, setCookie: r.headers.get('set-cookie') ?? '' };
}
const ui = (method, p, s, body) => call(method, p, { s, body, raw: true });
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
async function login(email) {
  const s = { ip: freshIp() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
async function stepUp(s) {
  const r = await ui('POST', '/auth/step-up', s, { password: PW });
  const mm = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: mm[1] };
}
const refused = async (fn, re) => { try { await fn(); return 'no error'; } catch (e) { return re.test(String(e.message)) ? true : String(e.message).slice(0, 300); } };

const created = { businesses: [], users: [], endpoints: [] };

async function all() {
  await new Promise((r, j) => { rx.once('error', j); rx.listen(RX_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.containmentPause.count({ where: { clearedAt: null, scope: 'GLOBAL' } })) throw new Error('a global containment pause is in effect in this database; this suite expects none');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;

  section('Fixtures (synthetic): two businesses, owners, three Windows devices failing real-time protection, API keys');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RWH Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RWH Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b) => {
    const u = await prisma.user.create({ data: { email: `rwh-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RWH', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: roleOwner.id, capabilities: [] } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A), ownerB = await mkUser('owner-b', B);
  const mkKey = async (b, owner, name, scopes) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: b.id, createdById: owner.id, name: `rwh ${name} ${sfx}`, keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes } });
    return raw;
  };
  const REM = await mkKey(A, ownerA, 'remediation', ['security:remediation:request']);
  const RE = await mkKey(A, ownerA, 'reassess', ['security:reassess']);
  const REMB = await mkKey(B, ownerB, 'remediation-b', ['security:remediation:request']);
  const mkEp = async (hostname, customer) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { ...e, rid, secret };
  };
  const win = await mkEp(`RWH-WIN-${sfx}`, A);
  const win2 = await mkEp(`RWH-WIN2-${sfx}`, A);
  const winB = await mkEp(`RWH-WINB-${sfx}`, B);
  const WIN = K.CONTROLS.filter((c) => c.platform === 'windows');
  for (const ep of [win, win2, winB]) {
    const at = new Date(Date.now() - HOUR);
    await prisma.endpointSecurityFinding.createMany({
      data: WIN.map((c) => ({
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: c.id === CONTROL ? 'fail' : 'pass',
        evidence: `fixture ${c.id}`, basis: { fixture: sfx }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: at, statusSince: at,
      })),
    });
  }
  const fid = async (ep) => (await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: ep.id, controlId: CONTROL } } })).id;

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const sA = await login(ownerA.email), sB = await login(ownerB.email);
  const upA = await stepUp(sA), upB = await stepUp(sB);
  const SECRET = `whsec-${randomBytes(12).toString('hex')}`;
  const TOK = `rwh${randomBytes(6).toString('hex')}`;

  section('Subscribing: the eight events, remediation.closed last');
  let r = await ui('GET', '/security/webhooks', sA);
  check(r.status === 200 && r.data.events.length === 8 && r.data.events.at(-1).id === 'remediation.closed' && /dismissed|resolved/.test(r.data.events.at(-1).label ?? ''), 'eight events offered, remediation.closed last, with its label', J(r.data?.events));
  r = await ui('POST', '/security/webhooks', upA, { url: RX(`/a/${TOK}`), secret: SECRET, events: ['remediation.closed'] });
  check(r.status === 201 || r.status === 200, 'business A: a webhook for remediation.closed only', msg(r));
  r = await ui('POST', '/security/webhooks', upA, { url: RX(`/a-findings/${TOK}`), secret: SECRET, events: ['finding.status_changed'] });
  check(r.status === 201 || r.status === 200, 'business A: a second webhook for finding changes only', msg(r));
  r = await ui('POST', '/security/webhooks', upB, { url: RX(`/b/${TOK}`), secret: SECRET, events: ['remediation.closed'] });
  check(r.status === 201 || r.status === 200, 'business B: its own webhook for remediation.closed', msg(r));
  r = await ui('POST', '/security/webhooks', upA, { url: RX(`/bad/${TOK}`), secret: SECRET, events: ['remediation.closed', 'remediation.opened'] });
  check(r.status === 400, 'an unlisted event is refused', msg(r));
  await sleep(1100);

  section('Asking: three open requests (A twice, B once)');
  const NOTE = `Please re-enable real-time protection ${sfx}`;
  const ask = async (ep, key, body) => (await call('POST', `/security/findings/${await fid(ep)}/remediation-requests`, { key, body })).data?.request;
  const req1 = await ask(win, REM, { externalRef: `HALO-${sfx}`, note: NOTE });
  const req2 = await ask(win2, REM, { externalRef: `HALO2-${sfx}`, note: NOTE });
  const reqB = await ask(winB, REMB, {});
  check(!!req1 && !!req2 && !!reqB && [req1, req2, reqB].every((x) => x.state === 'open'), 'three open requests', J([req1, req2, reqB]));
  await sleep(2500);
  check(received.length === 0 || received.every((x) => x.json?.type !== 'remediation.closed'), 'asking sends no remediation.closed', J(received.map((x) => x.json?.type)));

  section('Dismissing in the console: one signed remediation.closed, ids and closed values only');
  r = await ui('POST', `/security/remediation-requests/${req2.id}/dismiss`, sA);
  check(r.status === 200 && r.data.state === 'dismissed', 'the owner dismisses the second device\'s request', msg(r));
  const d1 = await waitFor(() => closedAt(`/a/${TOK}`).find((x) => x.json.data.request_id === req2.id));
  const row2 = await prisma.securityRemediationRequest.findUnique({ where: { id: req2.id } });
  check(!!d1 && verify(SECRET, d1), 'delivered to A\'s webhook, signed', d1 ? J(d1.headers) : 'nothing arrived');
  const data1 = d1?.json?.data ?? {};
  check(J(Object.keys(data1)) === J(KEYS), 'exactly the listed keys, in order', J(Object.keys(data1)));
  const ctl = K.CONTROLS.find((c) => c.id === CONTROL);
  check(data1.state === 'dismissed' && data1.pass_checked_at === null && data1.device_id === win2.id && data1.control_id === CONTROL && data1.category === ctl.category && data1.severity === ctl.severity
    && data1.closed_at === row2.dismissedAt.toISOString() && data1.requested_at === new Date(req2.requestedAt).toISOString(), 'dismissed, no reading time, the device, the control and the times', J(data1));
  check(d1?.json?.business_id === A.id && d1.json.type === 'remediation.closed', 'the envelope names the business and the event', J(d1?.json));
  // The words "note" and "external" are looked for in the payload's key names,
  // at every depth. As bare substrings of the body they also matched random
  // ids: a business cuid starting "cmxnote…" failed a clean payload (0.198.2).
  const keysOf = (o) => (o && typeof o === 'object' ? Object.entries(o).flatMap(([k, v]) => [k, ...keysOf(v)]) : []);
  check(![NOTE, `HALO2-${sfx}`, ownerA.id, ownerA.email, win2.hostname].some((v) => d1.body.includes(v)) && !keysOf(d1?.json).some((k) => /note|external/i.test(k)), 'never the note, the reference, who dismissed it or the device\'s name', d1?.body);
  const close2 = await prisma.securityRemediationClose.findUnique({ where: { requestId: req2.id } });
  check(!!close2 && close2.state === 'dismissed' && close2.evidenceAt === null && +close2.at === +row2.dismissedAt && close2.customerId === A.id && close2.endpointId === win2.id, 'one close row, matching the request', J(close2));

  section('Resolving through the ordinary path: a fresh pass');
  const hb = () => call('POST', '/enrollment/heartbeat', { raw: true, body: { rustdeskId: win.rid, agentSecret: win.secret, hostname: win.hostname, platform: 'Windows' } });
  const post = (body) => call('POST', '/enrollment/diagnostic-result', { raw: true, body: { rustdeskId: win.rid, agentSecret: win.secret, ...body } });
  const defender = (on) => ({ supported: true, amServiceEnabled: true, antivirusEnabled: true, realTimeProtectionEnabled: on, isTamperProtected: true, runningMode: 'Normal', signatureLastUpdated: new Date().toISOString(), signatureAgeDays: 0, quickScanEndAt: new Date().toISOString() });
  const q = await call('POST', `/security/devices/${win.id}/reassess`, { key: RE });
  let run = null;
  for (let i = 0; i < 4 && !run; i++) run = ((await hb()).data?.diagnostics ?? []).find((x) => x.key === 'defender_status') ?? null;
  if (!run) throw new Error(`no defender_status run handed out (${msg(q)})`);
  await post({ runId: run.id, key: 'defender_status', state: 'running' });
  r = await post({ runId: run.id, key: 'defender_status', state: 'completed', result: defender(true) });
  const row1 = await prisma.securityRemediationRequest.findUnique({ where: { id: req1.id } });
  check([200, 201].includes(r.status) && row1.state === 'resolved', 'the request resolves', J({ status: r.status, state: row1.state }));
  const d2 = await waitFor(() => closedAt(`/a/${TOK}`).find((x) => x.json.data.request_id === req1.id));
  check(!!d2 && verify(SECRET, d2) && d2.json.data.state === 'resolved' && d2.json.data.pass_checked_at === row1.resolvedEvidenceAt.toISOString() && d2.json.data.closed_at === row1.resolvedAt.toISOString(),
    'one signed remediation.closed: resolved, with the passing reading\'s time', J(d2?.json));
  check(d2 && !d2.body.includes(NOTE) && !d2.body.includes(`HALO-${sfx}`) && !d2.body.includes(win.hostname), 'never the note, the reference or the device\'s name', d2?.body);
  check(d2?.json?.sequence > d1?.json?.sequence, 'the webhook\'s sequence moves on', J([d1?.json?.sequence, d2?.json?.sequence]));
  const close1 = await prisma.securityRemediationClose.findUnique({ where: { requestId: req1.id } });
  check(!!close1 && close1.state === 'resolved' && +close1.evidenceAt === +row1.resolvedEvidenceAt && +close1.at === +row1.resolvedAt, 'its close row carries the same times', J(close1));
  const fx = await waitFor(() => received.find((x) => x.path === `/a-findings/${TOK}` && x.json?.type === 'finding.status_changed'));
  check(!!fx, 'the finding\'s own change went to the finding webhook');
  check(!received.some((x) => x.path === `/a-findings/${TOK}` && x.json?.type === 'remediation.closed'), 'and the webhook that did not subscribe gets no remediation.closed');

  section('Another business\'s close goes only to its own webhook');
  r = await ui('POST', `/security/remediation-requests/${reqB.id}/dismiss`, sB);
  check(r.status === 200, 'B\'s owner dismisses B\'s request', msg(r));
  const d3 = await waitFor(() => closedAt(`/b/${TOK}`).find((x) => x.json.data.request_id === reqB.id));
  check(!!d3 && d3.json.business_id === B.id && d3.json.data.device_id === winB.id, 'B\'s webhook gets it', J(d3?.json));
  await sleep(2000);
  check(!closedAt(`/a/${TOK}`).some((x) => x.json.data.request_id === reqB.id) && !closedAt(`/b/${TOK}`).some((x) => [req1.id, req2.id].includes(x.json.data.request_id)), 'A never gets B\'s, nor B A\'s');
  check(closedAt(`/a/${TOK}`).length === 2 && closedAt(`/b/${TOK}`).length === 1, 'one delivery per close per webhook', J([closedAt(`/a/${TOK}`).length, closedAt(`/b/${TOK}`).length]));
  const dels = await prisma.securityWebhookDelivery.findMany({ where: { type: 'remediation.closed', webhook: { customerId: { in: [A.id, B.id] } } } });
  check(dels.length === 3 && dels.every((x) => x.sourceKey === `remediation_closed:${JSON.parse(x.body).data.request_id}`) && dels.every((x) => x.state === 'delivered'), 'three outbox rows, keyed remediation_closed:<request>, delivered', J(dels.map((x) => [x.sourceKey, x.state])));

  section('0143: the close history is insert-only and must match its request');
  const req3 = await ask(win2, REM, {});
  check(req3?.state === 'open', 'the dismissed device\'s still-failing finding may be asked about again: a fresh open request', J(req3));
  const base = { tenantId: tenant.id, customerId: A.id, endpointId: win2.id, controlId: CONTROL, requestedAt: new Date() };
  if (req3) {
    check(await refused(() => prisma.securityRemediationClose.create({ data: { ...base, requestId: req3.id, requestedAt: new Date(req3.requestedAt), state: 'dismissed', at: new Date(), evidenceAt: null } }), /match|close|check|violat/i) === true,
      'a close row for a request that is still open is refused');
  }
  check(await refused(() => prisma.securityRemediationClose.create({ data: { ...base, requestId: req2.id, requestedAt: row2.requestedAt, state: 'dismissed', at: row2.dismissedAt, evidenceAt: null } }), /unique|duplicate|P2002|Unique/i) === true, 'a second close row for the same request is refused');
  check(await refused(() => prisma.securityRemediationClose.update({ where: { requestId: req2.id }, data: { at: new Date() } }), /never edited|refus/i) === true, 'any UPDATE is refused');
  check(await refused(() => prisma.securityRemediationClose.create({ data: { ...base, requestId: '0'.repeat(32), state: 'dismissed', at: new Date(), evidenceAt: null } }), /./) === true, 'a close row for no request is refused');
  check(!/HALO|Please re-enable/.test(api.log), 'the API logged no note or reference', api.log.slice(-400));
}

async function cleanup() {
  await stopApi();
  try { rx.close(); } catch { /* closed */ }
  try {
    const ids = created.endpoints;
    await prisma.securityWebhookScan.deleteMany({ where: { sourceKey: { startsWith: 'remediation_closed:' } } }).catch(() => undefined);
    await prisma.securityRemediationRequest.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.apiKey.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    // Deleting a customer takes its webhooks and deliveries with it.
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 4000 characters)\n${api.log.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
