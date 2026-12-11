#!/usr/bin/env node
/**
 * End-to-end proof of 0.149 (sec.api-reassess, sec.api-remediation-request,
 * §141): the security request API for PSA tools, the only two security
 * routes under /api/v1/pub/v1 that are not reads.
 *
 *   - each needs its own scope: a key with security:read (or the other
 *     request scope) gets the public API's documented 401;
 *   - another business's device or finding is a 404, and so is a malformed
 *     id; a pooled computer is never reached;
 *   - re-checking a Windows device queues the six read-only security keys as
 *     ordinary requester-less runs, audited first (ids and keys), and a
 *     second ask while they are open queues nothing and audits nothing; the
 *     device's heartbeat hands them out and a result is judged into findings
 *     by the ordinary path; macOS/Linux and a device that never
 *     authenticated are refused;
 *   - an `integration` containment pause refuses both, before anything is
 *     written;
 *   - the re-check has its own budget (6 a minute per key): the seventh is a
 *     429, and another key is not affected;
 *   - a fix request on a current failure is one open record, audited with
 *     ids and flags (never the note or reference), never echoing the note;
 *     asking again returns it; a pass, a stale failure, a bad reference, a
 *     bad note and an unknown body field are refused;
 *   - neither creates an approved-action job, and a fix request queues no
 *     diagnostic;
 *   - in the console, only security:configure lists or dismisses a request,
 *     another business's is a 404, a dismissal is audited once and is final,
 *     and the PSA may then ask again.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-security-requests.mjs
 *
 * Port 4411 (4412–4413 reserved for this suite). INTEGRATION, not Windows:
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
const PORT = Number(process.env.SECURITY_REQUESTS_API_PORT ?? 4411);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const HOUR = 3_600_000, DAY = 24 * HOUR;
const API = `http://127.0.0.1:${PORT}/api/v1`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const sorted = (o) => (o && typeof o === 'object' && !Array.isArray(o) ? Object.fromEntries(Object.keys(o).sort().map((k) => [k, o[k]])) : o);
const sha = (b) => createHash('sha256').update(b).digest('hex');
const PW = 'secreq-e2e-password-123';
const SIX = ['defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline'];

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
  SSO_SESSION_SWEEP: 'off', STALE_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off',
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
const pub = (p, key, body, ip) => call('POST', p, { key, body, ip });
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

const created = { businesses: [], users: [], endpoints: [], pauses: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.containmentPause.count({ where: { clearedAt: null, scope: 'GLOBAL' } })) throw new Error('a global containment pause is in effect in this database; this suite expects none');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });
  const version = JSON.parse(readFileSync(env.VERSION_FILE, 'utf8')).version;

  section('Fixtures (synthetic): two businesses, their owners, a viewer, Windows, Linux and unbound devices, findings and API keys');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SRQ Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `SRQ Other ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, capabilities = []) => {
    const u = await prisma.user.create({ data: { email: `srq-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'SRQ', lastName: tag, status: 'ACTIVE' } });
    created.users.push(u.id);
    await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const ownerA = await mkUser('owner-a', A, roleOwner), ownerB = await mkUser('owner-b', B, roleOwner);
  const viewer = await mkUser('viewer', A, roleUser, ['computers:view', 'security:view']);
  const mkKey = async (b, owner, name, scopes) => {
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    const row = await prisma.apiKey.create({ data: {
      tenantId: tenant.id, customerId: b.id, createdById: owner.id, name: `srq ${name} ${sfx}`,
      keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes,
    } });
    return { raw, id: row.id };
  };
  const RE = await mkKey(A, ownerA, 'reassess', ['security:reassess']);
  const RE2 = await mkKey(A, ownerA, 'reassess-2', ['security:reassess']);
  const RE3 = await mkKey(A, ownerA, 'reassess-3', ['security:reassess']);
  const RE4 = await mkKey(A, ownerA, 'reassess-4', ['security:reassess']);
  const RE5 = await mkKey(A, ownerA, 'reassess-5', ['security:reassess']);
  const REM = await mkKey(A, ownerA, 'remediation', ['security:remediation:request']);
  const READ = await mkKey(A, ownerA, 'read', ['security:read', 'computers:read']);

  const mkEp = async (hostname, { customer = A, platform = 'Windows 11 Pro', bound = true, agentVersion = version, tenantId = tenant.id } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId, customerId: customer ? customer.id : null, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion } });
    created.endpoints.push(e.id);
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    if (bound) await prisma.rustdeskNode.create({ data: { tenantId, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    return { ...e, rid, secret };
  };
  const win = await mkEp(`SRQ-WIN-${sfx}`);
  const win2 = await mkEp(`SRQ-WIN2-${sfx}`);
  const lin = await mkEp(`SRQ-LIN-${sfx}`, { platform: 'Ubuntu 24.04' });
  const unbound = await mkEp(`SRQ-UNB-${sfx}`, { bound: false });
  const winB = await mkEp(`SRQ-WINB-${sfx}`, { customer: B });
  const pooled = await mkEp(`SRQ-POOL-${sfx}`, { customer: null });

  // Controls no defender_status result judges, so the re-check below leaves them as seeded.
  const WIN = K.CONTROLS.filter((c) => c.platform === 'windows');
  const FAIL = 'win.smb1.client_disabled', PASS = 'win.guest.disabled', STALE = 'win.rdp.nla';
  const setFindings = async (ep, statusOf) => {
    await prisma.endpointSecurityFinding.createMany({
      data: WIN.map((c) => {
        const [st, age] = statusOf(c);
        const at = new Date(Date.now() - age);
        return {
          endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: st,
          evidence: `fixture ${c.id}`, basis: { fixture: sfx }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: at, statusSince: at,
        };
      }),
    });
  };
  const statusOf = (c) => (c.id === FAIL ? ['fail', HOUR] : c.id === STALE ? ['fail', 10 * DAY] : ['pass', HOUR]);
  await setFindings(win, statusOf);
  await setFindings(winB, statusOf);
  const fid = async (ep, controlId) => (await prisma.endpointSecurityFinding.findUnique({ where: { endpointId_controlId: { endpointId: ep.id, controlId } } })).id;
  const fFail = await fid(win, FAIL), fPass = await fid(win, PASS), fStale = await fid(win, STALE), fB = await fid(winB, FAIL);

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const t0 = new Date(Date.now() - 1000);
  const audits = (action) => prisma.activityLog.findMany({ where: { action, createdAt: { gte: t0 }, customerId: { in: [A.id, B.id] } }, orderBy: { createdAt: 'asc' } });
  const runsOf = (ep) => prisma.diagnosticRun.findMany({ where: { endpointId: ep.id }, orderBy: { requestedAt: 'asc' } });
  const jobsBefore = await prisma.actionJob.count();

  section('Each route needs its own scope');
  {
    let r = await pub(`/security/devices/${win.id}/reassess`, READ.raw);
    check(r.status === 401 && /Missing required scopes: security:reassess/.test(r.body?.message ?? ''), 'security:read cannot ask for a re-check (the documented 401)', msg(r));
    r = await pub(`/security/devices/${win.id}/reassess`, REM.raw);
    check(r.status === 401, 'nor can security:remediation:request', msg(r));
    r = await pub(`/security/findings/${fFail}/remediation-requests`, RE.raw, {});
    check(r.status === 401 && /security:remediation:request/.test(r.body?.message ?? ''), 'security:reassess cannot request a fix', msg(r));
    r = await pub(`/security/findings/${fFail}/remediation-requests`, READ.raw, {});
    check(r.status === 401, 'nor can security:read', msg(r));
    r = await pub(`/security/devices/${win.id}/reassess`, null);
    check(r.status === 401, 'no key: 401', msg(r));
    check((await runsOf(win)).length === 0 && (await prisma.securityRemediationRequest.count({ where: { customerId: A.id } })) === 0, 'nothing was written by a refused call');
  }

  section('Scope: another business, a malformed id and a pooled computer are 404s');
  {
    for (const [p, what] of [[`/security/devices/${winB.id}/reassess`, 'another business\'s device'], ['/security/devices/no-such-device/reassess', 'an unknown device'], [`/security/devices/${pooled.id}/reassess`, 'a pooled computer']]) {
      const r = await pub(p, RE3.raw);
      check(r.status === 404, `re-check ${what}: 404`, msg(r));
    }
    const bad = await call('POST', `/security/devices/${encodeURIComponent("x' OR 1=1")}/reassess`, { key: RE3.raw });
    check(bad.status === 404, 'a malformed id: 404', msg(bad));
    let r = await pub(`/security/findings/${fB}/remediation-requests`, REM.raw, {});
    check(r.status === 404, 'a fix for another business\'s finding: 404', msg(r));
    check((await runsOf(winB)).length === 0 && (await runsOf(pooled)).length === 0 && (await prisma.securityRemediationRequest.count({ where: { customerId: B.id } })) === 0, 'nothing reached another business or the pool');
  }

  section('An integration pause refuses both, before anything is written');
  {
    const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['integration'], reason: `SRQ ${sfx}: suspected PSA compromise`, setById: ownerA.id, setBy: 'msp' } });
    created.pauses.push(pause.id);
    let r = await pub(`/security/devices/${win.id}/reassess`, RE3.raw);
    check(r.status === 403 && code(r) === 'CONTAINED', 're-check: 403 CONTAINED', msg(r));
    r = await pub(`/security/findings/${fFail}/remediation-requests`, REM.raw, { externalRef: 'T-1' });
    check(r.status === 403 && code(r) === 'CONTAINED', 'fix request: 403 CONTAINED', msg(r));
    await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearedById: ownerA.id, clearReason: 'test over' } });
    check((await runsOf(win)).length === 0 && (await prisma.securityRemediationRequest.count({ where: { customerId: A.id } })) === 0
      && (await audits('SECURITY_REASSESS_REQUESTED')).length === 0 && (await audits('SECURITY_REMEDIATION_REQUESTED')).length === 0, 'nothing queued, recorded or audited under the pause');
  }

  section('Re-checking a device: the six read-only security keys, requester-less, audited first, never twice');
  {
    let r = await pub(`/security/devices/${win.id}/reassess`, RE.raw);
    check(r.status === 202 && J(r.data?.queued) === J(SIX) && r.data.alreadyPending.length === 0 && r.data.deduplicated === false && typeof r.data.expiresAt === 'string', '202: all six queued', msg(r));
    const runs = await runsOf(win);
    check(runs.length === 6 && runs.every((x) => x.requestedById === null && SIX.includes(x.key) && x.status === 'REQUESTED' && x.params === null && x.customerId === A.id), 'six REQUESTED runs, no requester, no parameters, in the business', J(runs.map((x) => [x.key, x.requestedById, x.status])));
    const a = await audits('SECURITY_REASSESS_REQUESTED');
    const meta = a[0]?.metadata ?? a[0]?.meta;
    check(a.length === 1 && a[0].resourceId === win.id && J(sorted(meta)) === J(sorted({ endpointId: win.id, via: 'api-key', apiKeyId: RE.id, keys: SIX, principal: { kind: 'apikey', apiKeyId: RE.id, businessId: A.id }, apiKeyCreatedById: ownerA.id }))
      // 0.161 (§152): the key is the actor (no person in actorId), its creator recorded apart.
      && a[0].actorId === null && a[0].customerId === A.id,
      'one audit row, before the runs: ids and keys only, the key as the actor and its creator apart', J(a.map((x) => [x.action, x.metadata ?? x.meta, x.actorId, x.resourceId])) + ` want no actor, creator ${ownerA.id}, resource ${win.id}`);
    r = await pub(`/security/devices/${win.id}/reassess`, RE.raw);
    check(r.status === 202 && r.data?.queued.length === 0 && J(r.data.alreadyPending) === J(SIX) && r.data.deduplicated === true && r.data.expiresAt === null, 'asked again while open: nothing queued, all six pending', msg(r));
    check((await runsOf(win)).length === 6 && (await audits('SECURITY_REASSESS_REQUESTED')).length === 1, 'and no second run or audit row');

    // The ordinary path: the heartbeat hands them out, and a result is judged into findings.
    const hb = () => call('POST', '/enrollment/heartbeat', { raw: true, body: { rustdeskId: win.rid, agentSecret: win.secret, hostname: win.hostname, platform: 'Windows' } });
    const h1 = await hb(), h2 = await hb();
    const handed = [...(h1.data?.diagnostics ?? []), ...(h2.data?.diagnostics ?? [])];
    check([200, 201].includes(h1.status) && handed.length === 6 && J(handed.map((d) => d.key).sort()) === J([...SIX].sort()) && handed.every((d) => J(Object.keys(d).sort()) === '["id","key"]'),
      'the device\'s heartbeats hand all six out (id and key only), as they do the daily checks', J([h1.status, handed]));
    const def = handed.find((d) => d.key === 'defender_status');
    const post = (body) => call('POST', '/enrollment/diagnostic-result', { raw: true, body: { rustdeskId: win.rid, agentSecret: win.secret, ...body } });
    await post({ runId: def.id, key: 'defender_status', state: 'running' });
    const done = await post({ runId: def.id, key: 'defender_status', state: 'completed', result: { supported: true, amServiceEnabled: true, antivirusEnabled: true, realTimeProtectionEnabled: true, isTamperProtected: true, runningMode: 'Normal', signatureLastUpdated: new Date().toISOString(), signatureAgeDays: 0, quickScanEndAt: new Date().toISOString() } });
    const judged = await prisma.endpointSecurityFinding.findMany({ where: { endpointId: win.id, assessedAt: { gte: t0 } } });
    check([200, 201].includes(done.status) && judged.length > 0, 'a result is judged into findings by the ordinary path', `${msg(done)} — ${judged.length} assessed`);

    r = await pub(`/security/devices/${lin.id}/reassess`, RE4.raw);
    check(r.status === 409 && code(r) === 'REASSESS_NOT_SUPPORTED', 'a Linux device: 409 REASSESS_NOT_SUPPORTED', msg(r));
    r = await pub(`/security/devices/${unbound.id}/reassess`, RE4.raw);
    check(r.status === 409 && code(r) === 'AGENT_NOT_BOUND', 'a device that never authenticated: 409 AGENT_NOT_BOUND', msg(r));
    check((await runsOf(lin)).length === 0 && (await runsOf(unbound)).length === 0 && (await audits('SECURITY_REASSESS_REQUESTED')).length === 1, 'neither queued nor audited anything');
  }

  section('The re-check\'s own budget: 6 a minute per key');
  {
    const ip = freshIp();
    const got = [];
    for (let i = 0; i < 7; i++) got.push((await pub(`/security/devices/${win2.id}/reassess`, RE2.raw, undefined, ip)).status);
    const other = await pub(`/security/devices/${win2.id}/reassess`, RE5.raw, undefined, ip);
    check(J(got.slice(0, 6)) === J([202, 202, 202, 202, 202, 202]) && got[6] === 429, `six answered, the seventh refused (${got.join(', ')})`);
    check(other.status === 202 && other.data?.deduplicated === true, 'another key from the same address is answered (and finds them pending)', msg(other));
    check((await runsOf(win2)).length === 6 && (await audits('SECURITY_REASSESS_REQUESTED')).filter((a) => a.resourceId === win2.id).length === 1, 'eight asks, six runs and one audit row');
  }

  section('Requesting a fix: a record of a current failure, audited with ids, the note never echoed');
  {
    const NOTE = `Customer ticket says BitLocker must be on ${sfx}`;
    let r = await pub(`/security/findings/${fFail}/remediation-requests`, REM.raw, { externalRef: 'CW-4711', note: NOTE });
    const req1 = r.data?.request;
    check(r.status === 201 && req1?.state === 'open' && req1.hasNote === true && req1.externalRef === 'CW-4711' && req1.deviceId === win.id && req1.controlId === FAIL && r.data.deduplicated === false && !r.text.includes(NOTE),
      '201: one open request, hasNote, the note not echoed', msg(r));
    const rows = await prisma.securityRemediationRequest.findMany({ where: { customerId: A.id } });
    check(rows.length === 1 && rows[0].note === NOTE && rows[0].apiKeyId === REM.id && rows[0].findingId === fFail && rows[0].state === 'open', 'stored once, with the key that asked', J(rows));
    const a = await audits('SECURITY_REMEDIATION_REQUESTED');
    check(a.length === 1 && !J(a[0]).includes(NOTE) && !J(a[0]).includes('CW-4711') && J(a[0].metadata ?? a[0].meta).includes('"hasNote":true'), 'audited once, with ids and flags: never the note or the reference', J(a));
    r = await pub(`/security/findings/${fFail}/remediation-requests`, REM.raw, { note: 'again' });
    check(r.status === 201 && r.data?.deduplicated === true && r.data.request.id === req1.id, 'asked again: the open one, deduplicated', msg(r));
    check((await prisma.securityRemediationRequest.count({ where: { customerId: A.id } })) === 1 && (await audits('SECURITY_REMEDIATION_REQUESTED')).length === 1, 'still one row and one audit row');
    for (const [id, what] of [[fPass, 'a pass'], [fStale, 'a failure older than its freshness limit']]) {
      r = await pub(`/security/findings/${id}/remediation-requests`, REM.raw, {});
      check(r.status === 409 && code(r) === 'FINDING_NOT_FAILING', `${what}: 409 FINDING_NOT_FAILING`, msg(r));
    }
    for (const [body, want, what] of [[{ externalRef: 'has space' }, 'BAD_EXTERNAL_REF', 'a reference with a space'], [{ note: 'evil‮txt' }, 'BAD_NOTE', 'a note with a direction override'], [{ note: 'two\nlines' }, 'BAD_NOTE', 'a note with a line break']]) {
      r = await pub(`/security/findings/${fFail}/remediation-requests`, REM.raw, body);
      check(r.status === 400 && (code(r) === want || /BAD_|externalRef|note/.test(J(r.body))), `${what}: 400`, msg(r));
    }
    r = await pub(`/security/findings/${fFail}/remediation-requests`, REM.raw, { note: 'x', approve: true });
    check(r.status === 400, 'a body field the route does not take (approve): 400', msg(r));
    r = await pub(`/security/findings/${fFail}/remediation-requests`, REM.raw, { note: 'x'.repeat(501) });
    check(r.status === 400, 'a note over 500 characters: 400', msg(r));
    check((await prisma.actionJob.count()) === jobsBefore, 'no approved-action job was created by either route');
    check((await runsOf(win)).length === 6, 'a fix request queued no diagnostic');
  }

  section('In the console: only security:configure reads or dismisses a request; a dismissal is final and audited');
  {
    const sA = await login(ownerA.email), sB = await login(ownerB.email), sV = await login(viewer.email);
    let r = await ui('GET', `/security/remediation-requests?endpointId=${win.id}`, sV);
    check(r.status === 403, 'a viewer without security:configure cannot list them (403)', msg(r));
    r = await ui('GET', `/security/remediation-requests?endpointId=${win.id}`, sA);
    const item = r.data?.requests?.[0];
    check(r.status === 200 && r.data.requests.length === 1 && item.note && item.canDismiss === true && item.externalRef === 'CW-4711' && item.title, 'the owner sees the open request, with its note, and may dismiss it', msg(r));
    r = await ui('GET', '/security/remediation-requests', sB);
    check(r.status === 200 && r.data.requests.length === 0, 'another business\'s owner sees none of them', msg(r));
    r = await ui('POST', `/security/remediation-requests/${item.id}/dismiss`, sB);
    check(r.status === 404, 'nor may dismiss one (404)', msg(r));
    r = await ui('POST', `/security/remediation-requests/${item.id}/dismiss`, sV);
    check(r.status === 403, 'a viewer cannot dismiss (403)', msg(r));
    r = await ui('POST', `/security/remediation-requests/${item.id}/dismiss`, sA);
    check(r.status === 200 && r.data?.state === 'dismissed' && r.data.canDismiss === false, 'the owner dismisses it', msg(r));
    r = await ui('POST', `/security/remediation-requests/${item.id}/dismiss`, sA);
    check(r.status === 409 && code(r) === 'REQUEST_DISMISSED', 'a second dismissal: 409 REQUEST_DISMISSED', msg(r));
    const d = await audits('SECURITY_REMEDIATION_DISMISSED');
    check(d.length === 1 && d[0].actorId === ownerA.id && !J(d[0]).includes('Customer ticket'), 'one dismissal audit row, without the note', J(d));
    let edit = null;
    try { await prisma.securityRemediationRequest.update({ where: { id: item.id }, data: { state: 'open', dismissedAt: null, dismissedById: null } }); } catch (e) { edit = e.message; }
    check(edit && /only closed/.test(edit), 'the database refuses re-opening a dismissed request (0138, 0141)', String(edit));
    r = await pub(`/security/findings/${fFail}/remediation-requests`, REM.raw, { externalRef: 'CW-4712' });
    check(r.status === 201 && r.data?.deduplicated === false && r.data.request.id !== item.id, 'after a dismissal the PSA may ask again: a new open request', msg(r));
    r = await ui('GET', `/security/remediation-requests?endpointId=${win.id}&state=all`, sA);
    check(r.status === 200 && r.data.requests.length === 2 && r.data.requests.filter((x) => x.state === 'open').length === 1, 'the history keeps both', msg(r));
    r = await ui('GET', '/security/remediation-requests?state=everything', sA);
    check(r.status === 400, 'an unknown state filter: 400', msg(r));
  }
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
    await prisma.containmentPause.deleteMany({ where: { id: { in: created.pauses } } });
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
