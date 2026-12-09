#!/usr/bin/env node
/**
 * End-to-end proof of 0.153 (sec.remediation-request-act, §145): what
 * becomes of a PSA's fix request (0.149, §141).
 *
 *   - the key that may ask for a fix reads one back
 *     (GET /pub/v1/security/remediation-requests/:id): open, never the note
 *     or who dismissed it; a key without the scope gets the documented 401;
 *     another business's request, an unknown id and a malformed id are 404s;
 *   - a failing reading of the finding leaves the request open;
 *   - a fresh pass, arriving through the ordinary path (the PSA's re-check,
 *     the heartbeat handing it out, the agent's result judged into
 *     findings), closes it: `resolved`, with when and the passing reading's
 *     time, audited once with no actor and no note, in the public read and
 *     in the console's `state=resolved` list, gone from the open list;
 *   - a resolved request cannot be dismissed (409 REQUEST_RESOLVED), and the
 *     database refuses re-opening it and a resolution whose evidence is not
 *     newer than the request (0141);
 *   - a dismissed request stays dismissed when the finding later passes;
 *   - another computer's open request is untouched;
 *   - nothing plans, signs or runs: no approved-action job is created;
 *   - when the control fails again, the PSA may ask again: a new request.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-remediation-act.mjs
 *
 * Port 4515 (4516–4517 reserved for this suite). INTEGRATION, not Windows:
 * the real API and database; heartbeats and results are posted the way
 * heartbeat.ps1 posts them. It removes everything it created when it finishes.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.REMEDIATION_ACT_API_PORT ?? 4515);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const HOUR = 3_600_000;
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'remact-e2e-password-123';
const CONTROL = 'win.defender.realtime';

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let ipN = 0;
const blk = randomBytes(1)[0] % 200;
const freshIp = () => `203.0.113.${((blk + ipN++) % 250) + 1}`;

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AUDIT_SEALER: 'off',
  ACTION_RETRY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', AUTOMATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off', SECURITY_POLICY_SWEEP: 'off',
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
async function call(method, p, { key, s, body, ip = freshIp(), raw = false } = {}) {
  await sleep(60);
  const h = { 'x-forwarded-for': s?.ip ?? ip };
  if (key) h.authorization = `Bearer ${key}`;
  if (s) h.cookie = s.cookie;
  if (body !== undefined) h['content-type'] = 'application/json';
  const r = await fetch(`${API}${raw ? '' : '/pub/v1'}${p}`, { method, headers: h, body: body !== undefined ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
const ui = (method, p, s, body) => call(method, p, { s, body, raw: true });
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const code = (r) => r.body?.code ?? r.body?.message?.code;
async function login(email) {
  const s = { ip: freshIp() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}

const created = { businesses: [], users: [], endpoints: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.containmentPause.count({ where: { clearedAt: null, scope: 'GLOBAL' } })) throw new Error('a global containment pause is in effect in this database; this suite expects none');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;

  section('Fixtures (synthetic): two businesses, their owners, three Windows devices with a failing real-time protection finding, API keys');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RMA Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RMA Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b) => {
    const u = await prisma.user.create({ data: { email: `rma-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RMA', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: roleOwner.id, capabilities: [] } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A), ownerB = await mkUser('owner-b', B);
  const mkKey = async (b, owner, name, scopes) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const row = await prisma.apiKey.create({ data: {
      tenantId: tenant.id, customerId: b.id, createdById: owner.id, name: `rma ${name} ${sfx}`,
      keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes,
    } });
    return { raw, id: row.id };
  };
  const REM = await mkKey(A, ownerA, 'remediation', ['security:remediation:request']);
  const RE = await mkKey(A, ownerA, 'reassess', ['security:reassess']);
  const READ = await mkKey(A, ownerA, 'read', ['security:read']);
  const REMB = await mkKey(B, ownerB, 'remediation-b', ['security:remediation:request']);

  const mkEp = async (hostname, customer) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: version } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { ...e, rid, secret };
  };
  const win = await mkEp(`RMA-WIN-${sfx}`, A);
  const win2 = await mkEp(`RMA-WIN2-${sfx}`, A);
  const winB = await mkEp(`RMA-WINB-${sfx}`, B);
  const WIN = K.CONTROLS.filter((c) => c.platform === 'windows');
  const setFindings = async (ep) => {
    const at = new Date(Date.now() - HOUR);
    await prisma.endpointSecurityFinding.createMany({
      data: WIN.map((c) => ({
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: c.id === CONTROL ? 'fail' : 'pass',
        evidence: `fixture ${c.id}`, basis: { fixture: sfx }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: at, statusSince: at,
      })),
    });
  };
  for (const ep of [win, win2, winB]) await setFindings(ep);
  const fid = async (ep) => (await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: ep.id, controlId: CONTROL } } })).id;

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const t0 = new Date(Date.now() - 1000);
  const audits = (action) => prisma.activityLog.findMany({ where: { action, createdAt: { gte: t0 }, customerId: { in: [A.id, B.id] } }, orderBy: { createdAt: 'asc' } });
  const jobsBefore = await prisma.actionJob.count();
  const NOTE = `Turn real-time protection back on ${sfx}`;

  section('Asking, then reading the request back');
  const ask = async (ep, key, body) => call('POST', `/security/findings/${await fid(ep)}/remediation-requests`, { key, body });
  let r = await ask(win, REM.raw, { externalRef: 'HALO-1001', note: NOTE });
  const req1 = r.data?.request;
  check(r.status === 201 && req1?.state === 'open' && req1.closedAt === null && req1.resolvedEvidenceAt === null, '201: open, closedAt and resolvedEvidenceAt null', msg(r));
  r = await ask(win2, REM.raw, {});
  const req2 = r.data?.request;
  r = await ask(winB, REMB.raw, {});
  const reqB = r.data?.request;
  check(!!req2 && !!reqB, 'a second device and another business each have an open request', J([req2, reqB]));

  r = await call('GET', `/security/remediation-requests/${req1.id}`, { key: REM.raw });
  check(r.status === 200 && r.data?.id === req1.id && r.data.state === 'open' && r.data.hasNote === true && r.data.externalRef === 'HALO-1001' && r.data.closedAt === null
    && !r.text.includes(NOTE) && !/dismissedById|"note"/.test(r.text), 'the key that asked reads it back: open, hasNote, never the note or a person', msg(r));
  for (const [key, what] of [[READ.raw, 'security:read'], [RE.raw, 'security:reassess'], [null, 'no key']]) {
    r = await call('GET', `/security/remediation-requests/${req1.id}`, { key });
    check(r.status === 401, `${what} cannot read a fix request (401)`, msg(r));
  }
  for (const [id, what] of [[reqB.id, 'another business\'s request'], ['0'.repeat(32), 'an unknown id'], ["x' OR 1=1", 'a malformed id']]) {
    r = await call('GET', `/security/remediation-requests/${encodeURIComponent(id)}`, { key: REM.raw });
    check(r.status === 404, `${what}: 404`, msg(r));
  }

  section('The finding read through the ordinary path: a failure leaves it open, a fresh pass resolves it');
  const hb = () => call('POST', '/enrollment/heartbeat', { raw: true, body: { rustdeskId: win.rid, agentSecret: win.secret, hostname: win.hostname, platform: 'Windows' } });
  const post = (body) => call('POST', '/enrollment/diagnostic-result', { raw: true, body: { rustdeskId: win.rid, agentSecret: win.secret, ...body } });
  const defender = (on) => ({ supported: true, amServiceEnabled: true, antivirusEnabled: true, realTimeProtectionEnabled: on, isTamperProtected: true, runningMode: 'Normal', signatureLastUpdated: new Date().toISOString(), signatureAgeDays: 0, quickScanEndAt: new Date().toISOString() });
  /** Ask the PSA's re-check, take the defender run from the heartbeat, post the result. */
  const reading = async (on) => {
    const q = await call('POST', `/security/devices/${win.id}/reassess`, { key: RE.raw });
    let run = null;
    for (let i = 0; i < 4 && !run; i++) run = ((await hb()).data?.diagnostics ?? []).find((d) => d.key === 'defender_status') ?? null;
    if (!run) throw new Error(`no defender_status run handed out (${msg(q)})`);
    await post({ runId: run.id, key: 'defender_status', state: 'running' });
    return post({ runId: run.id, key: 'defender_status', state: 'completed', result: defender(on) });
  };
  r = await reading(false);
  let f = await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: win.id, controlId: CONTROL } } });
  let row = await prisma.securityRemediationRequest.findUnique({ where: { id: req1.id } });
  check([200, 201].includes(r.status) && f.status === 'fail' && f.checkedAt > new Date(req1.requestedAt) && row.state === 'open', 'a fresh failing reading: the request stays open', `${msg(r)} finding ${f.status}, request ${row.state}`);

  r = await reading(true);
  f = await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: win.id, controlId: CONTROL } } });
  row = await prisma.securityRemediationRequest.findUnique({ where: { id: req1.id } });
  check([200, 201].includes(r.status) && f.status === 'pass' && row.state === 'resolved' && row.resolvedAt && +row.resolvedEvidenceAt === +f.checkedAt && row.dismissedAt === null && row.dismissedById === null,
    'a fresh pass resolves it: resolved, with when and the passing reading\'s time', J({ status: r.status, finding: f.status, row }));
  const res = await audits('SECURITY_REMEDIATION_RESOLVED');
  const meta = res[0]?.metadata ?? res[0]?.meta;
  check(res.length === 1 && res[0].actorId === null && res[0].resourceId === req1.id && meta?.via === 'finding_pass' && meta.controlId === CONTROL && meta.findingId === f.id
    && !J(res[0]).includes(NOTE) && !J(res[0]).includes('HALO-1001'), 'audited once, with no actor: ids and the evidence time, never the note or reference', J(res));
  check((await prisma.securityRemediationRequest.findUnique({ where: { id: req2.id } })).state === 'open' && (await prisma.securityRemediationRequest.findUnique({ where: { id: reqB.id } })).state === 'open',
    'another device\'s and another business\'s requests are untouched');

  r = await call('GET', `/security/remediation-requests/${req1.id}`, { key: REM.raw });
  check(r.status === 200 && r.data.state === 'resolved' && r.data.closedAt === row.resolvedAt.toISOString() && r.data.resolvedEvidenceAt === f.checkedAt.toISOString(),
    'the public read says resolved, when, and the passing reading\'s time', msg(r));
  r = await call('POST', `/security/findings/${f.id}/remediation-requests`, { key: REM.raw, body: {} });
  check(r.status === 409 && code(r) === 'FINDING_NOT_FAILING', 'a passing finding cannot be asked about again (409 FINDING_NOT_FAILING)', msg(r));

  section('In the console: resolved leaves the open list, cannot be dismissed, and the database keeps it closed');
  const sA = await login(ownerA.email);
  r = await ui('GET', `/security/remediation-requests?endpointId=${win.id}`, sA);
  check(r.status === 200 && r.data.requests.length === 0, 'the open list no longer shows it, so the card is not drawn', msg(r));
  r = await ui('GET', `/security/remediation-requests?endpointId=${win.id}&state=resolved`, sA);
  check(r.status === 200 && r.data.requests.length === 1 && r.data.requests[0].state === 'resolved' && r.data.requests[0].resolvedAt && r.data.requests[0].canDismiss === false && r.data.requests[0].customerId === A.id,
    'state=resolved lists it, with when, its customer, and no dismiss', msg(r));
  r = await ui('GET', `/security/remediation-requests?endpointId=${win2.id}`, sA);
  check(r.status === 200 && r.data.requests[0]?.customerId === A.id, 'an open request carries its customer, for the card\'s links', msg(r));
  r = await ui('POST', `/security/remediation-requests/${req1.id}/dismiss`, sA);
  check(r.status === 409 && code(r) === 'REQUEST_RESOLVED', 'dismissing a resolved request: 409 REQUEST_RESOLVED', msg(r));
  check((await audits('SECURITY_REMEDIATION_DISMISSED')).length === 0, 'and nothing was audited as dismissed');
  let err = null;
  try { await prisma.securityRemediationRequest.update({ where: { id: req1.id }, data: { state: 'open', resolvedAt: null, resolvedEvidenceAt: null } }); } catch (e) { err = e.message; }
  check(err && /only closed/.test(err), 'the database refuses re-opening a resolved request (0141)', String(err));
  err = null;
  try { await prisma.securityRemediationRequest.update({ where: { id: req2.id }, data: { state: 'resolved', resolvedAt: new Date(), resolvedEvidenceAt: new Date(Date.now() - 2 * HOUR) } }); } catch (e) { err = e.message; }
  check(err && /dismissed_check|check constraint/i.test(err), 'the database refuses a resolution whose evidence is older than the request (0141)', String(err));
  err = null;
  try { await prisma.securityRemediationRequest.update({ where: { id: req2.id }, data: { state: 'resolved', resolvedAt: new Date(), resolvedEvidenceAt: new Date(), dismissedAt: new Date(), dismissedById: ownerA.id } }); } catch (e) { err = e.message; }
  check(err && /check constraint|dismissed_check/i.test(err), 'and one that is both dismissed and resolved', String(err));

  section('A dismissed request stays dismissed when the finding later passes');
  {
    r = await ui('POST', `/security/remediation-requests/${req2.id}/dismiss`, sA);
    check(r.status === 200 && r.data.state === 'dismissed', 'the owner dismisses the second device\'s request', msg(r));
    // The ordinary path for win2: a re-check, its heartbeat, a passing result.
    const q = await call('POST', `/security/devices/${win2.id}/reassess`, { key: RE.raw });
    let run = null;
    for (let i = 0; i < 4 && !run; i++) run = ((await call('POST', '/enrollment/heartbeat', { raw: true, body: { rustdeskId: win2.rid, agentSecret: win2.secret, hostname: win2.hostname, platform: 'Windows' } })).data?.diagnostics ?? []).find((d) => d.key === 'defender_status') ?? null;
    if (run) {
      await call('POST', '/enrollment/diagnostic-result', { raw: true, body: { rustdeskId: win2.rid, agentSecret: win2.secret, runId: run.id, key: 'defender_status', state: 'running' } });
      await call('POST', '/enrollment/diagnostic-result', { raw: true, body: { rustdeskId: win2.rid, agentSecret: win2.secret, runId: run.id, key: 'defender_status', state: 'completed', result: defender(true) } });
    }
    const d = await prisma.securityRemediationRequest.findUnique({ where: { id: req2.id } });
    check(!!run && d.state === 'dismissed' && d.resolvedAt === null && (await audits('SECURITY_REMEDIATION_RESOLVED')).length === 1, 'still dismissed, never resolved, no second audit row', `${msg(q)} ${J(d)}`);
    r = await call('GET', `/security/remediation-requests/${req2.id}`, { key: REM.raw });
    check(r.status === 200 && r.data.state === 'dismissed' && r.data.closedAt === d.dismissedAt.toISOString() && !/dismissedById/.test(r.text) && !r.text.includes(ownerA.id),
      'the public read says dismissed and when, never who', msg(r));
  }

  section('Nothing planned or run; a later failure may be asked about again');
  check((await prisma.actionJob.count()) === jobsBefore, 'no approved-action job was created');
  await reading(false);
  r = await call('POST', `/security/findings/${await fid(win)}/remediation-requests`, { key: REM.raw, body: { externalRef: 'HALO-1002' } });
  check(r.status === 201 && r.data?.deduplicated === false && r.data.request.id !== req1.id && r.data.request.state === 'open', 'failing again: the PSA\'s new ask is a new open request', msg(r));
}

async function cleanup() {
  await stopApi();
  try {
    const ids = created.endpoints;
    await prisma.securityRemediationRequest.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.securityFindingEvent.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: ids } } });
    await prisma.apiKey.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: ids } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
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
