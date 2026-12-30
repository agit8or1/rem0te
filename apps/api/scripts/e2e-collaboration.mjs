#!/usr/bin/env node
/**
 * End-to-end proof of technician collaboration (0.278, §285,
 * ra.technician-collaboration) through the real API on a scratch database:
 *
 *   Presence    a heartbeat shows you to the others on the device; scoped
 *               exactly as the device page (404 for a device you cannot see,
 *               and no row written); the side rule (a customer's own people
 *               see only their own members); one write per 20 s; expiry
 *               after 75 s; leaving; a remote session (SESSION_STARTED or
 *               CLIENT_OPENED, recent) shown, an ended or old one not; the
 *               25-device limit (not recorded, never an error); the sweep; the rate limit; a heartbeat
 *               with a field refused.
 *   Notes       on a device and on an alert: cleaned text, secrets
 *               redacted, audit rows with lengths and never the text,
 *               replies one level deep in the same thread, edits as new
 *               versions by the author only, append-only in the database
 *               (UPDATE and DELETE refused; a cascade from the device
 *               allowed), length and field limits, capability and scope
 *               (404 across customers and outside a technician's grant).
 *   Mentions    only people who can see the same device or alert; a
 *               customer's own people only their own members; the picker
 *               lists exactly those; mail through the loopback SMTP sink,
 *               never carrying the text; email_off recorded when mail is off.
 *   Regressions the device and alert views the console changed still answer
 *               as before (200 in scope, 404 across customers).
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name with scratch or test> node scripts/e2e-collaboration.mjs
 *
 * Port 4987 (the API) and 4988 (the SMTP sink). It refuses any database
 * whose name lacks "scratch" or "test", and removes what it created.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const dist = join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.COLLAB_API_PORT ?? 4987);
const SINK_PORT = Number(process.env.COLLAB_SMTP_PORT ?? 4988);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const API = `http://127.0.0.1:${PORT}`;
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const PW = 'collaboration-e2e-pw-277';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
let ipN = 0; const blk = randomBytes(2).readUInt16BE(0);
const freshIp = () => { const n = blk + ipN++; return `10.${(n >> 16) & 255}.${(n >> 8) & 255}.${(n & 255) || 1}`; };

const { server: smtp, mailTo, waitMail } = createSmtpSink();
const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', AGENT_AUTO_UPDATE: 'off',
  HBBS_PRESENCE_HOST: '127.0.0.2', GEOIP_DB_PATH: join(here, '.no-geoip.mmdb'),
  VERSION_FILE: resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://console.scratch.example.com:3100',
  PUBLIC_API_URL: `http://scratch.example.com:${PORT}`, SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  // Test only: the presence sweep every second instead of five minutes (read only under NODE_ENV=test).
  PRESENCE_TEST_SWEEP_MS: '1000',
};
for (const k of Object.keys(env)) if (/(_SWEEP|_SEALER)$/.test(k)) delete env[k];
for (const k of ['MONITOR_SWEEP', 'RETENTION_SWEEP', 'SCORE_SWEEP', 'SECURITY_SWEEP', 'SNAPSHOT_SWEEP', 'STALE_SWEEP', 'TRAY_SWEEP', 'CHAT_RETENTION_SWEEP', 'WARRANTY_SWEEP', 'MDM_SWEEP', 'BACKUP_SYNC_SWEEP', 'VULN_FEED_SWEEP', 'SECURITY_WEBHOOK_SWEEP', 'SECURITY_POLICY_SWEEP', 'REPORT_SCHEDULE_SWEEP', 'AUTOMATION_SWEEP', 'RESTART_WINDOW_SWEEP', 'ACTION_RETRY_SWEEP', 'TERMINAL_SWEEP', 'PATCH_POLICY_SWEEP', 'AUTO_MIGRATION_SWEEP', 'WINGET_INDEX_SWEEP', 'SSO_SESSION_SWEEP', 'SCRIPT_OUTPUT_SWEEP', 'METRIC_SWEEP', 'CLIENT_UPDATE_SWEEP', 'AUDIT_SEALER', 'ROTATE_AFTER_USE_SWEEP', 'INTEGRATION_REQUEST_SWEEP']) env[k] = 'off';
delete env.UPDATE_REPO_DIR; delete env.APPROVAL_SIGNER_INTERNAL_URL; delete env.INTEGRATION_PEERS_FILE;

let api = null;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/api/v1/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function call(method, p, { s, body, ip } = {}) {
  const h = { 'x-forwarded-for': ip ?? freshIp() };
  if (s) h.cookie = s.cookie;
  if (body !== undefined && method !== 'GET' && method !== 'DELETE') h['content-type'] = 'application/json';
  const r = await fetch(`${API}/api/v1${p}`, { method, headers: h, body: body !== undefined && method !== 'GET' && method !== 'DELETE' ? J(body) : undefined, redirect: 'manual' });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, text, data: j?.data };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 300)}`;
async function login(email) {
  const r = await fetch(`${API}/api/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': freshIp() }, body: J({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}

const created = { businesses: [], users: [], endpoints: [] };

async function all() {
  await new Promise((r, j) => { smtp.once('error', j); smtp.listen(SINK_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const T = tenant.id;
  // Another suite's leftover relay would mail elsewhere: removed, as e2e-rotation-alerts does (a scratch database only).
  await prisma.smtpSettings.deleteMany({});
  const roleOwner = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { tenantId: T, type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): customers A and B; devices X and Y in A, Z in B; an alert on X and on Z');
  const A = await prisma.customer.create({ data: { tenantId: T, name: `CO Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: T, name: `CO Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, capabilities = [], admin = false) => {
    const u = await prisma.user.create({ data: { email: `co-${tag}-${sfx}@example.test`, passwordHash: hash, firstName: 'Co', lastName: `${tag}-${sfx}`, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: T, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const mkEp = async (tag, c, extra = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: T, customerId: c.id, name: `CO-${tag}-${sfx}`, hostname: `co-${tag}-${sfx}`, platform: 'windows', osVersion: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', ...extra } });
    created.endpoints.push(e.id);
    return e;
  };
  const admin = await mkUser('admin', null, null, [], true);
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, ['computers:view', 'computers:edit', 'monitoring:alerts']);
  const userA2 = await mkUser('user-a2', A, roleUser, ['computers:view', 'computers:edit', 'monitoring:alerts']);
  const viewerA = await mkUser('viewer-a', A, roleUser, ['computers:view']);
  const techFull = await mkUser('tech-full', null, null);
  const techOther = await mkUser('tech-other', null, null);
  const techMany = await mkUser('tech-many', null, null);
  const X = await mkEp('X', A), Y = await mkEp('Y', A), Z = await mkEp('Z', B), W = await mkEp('W', A);
  for (const u of [userA, viewerA]) await prisma.computerAccess.create({ data: { tenantId: T, endpointId: X.id, userId: u.id, grantedBy: ownerA.id } });
  await prisma.computerAccess.create({ data: { tenantId: T, endpointId: Y.id, userId: userA2.id, grantedBy: ownerA.id } });
  const CAPS = ['computers:view', 'computers:edit', 'monitoring:alerts', 'computers:connect'];
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: A.id, userId: techFull.id, capabilities: CAPS, endpointIds: [] } });
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: A.id, userId: techOther.id, capabilities: CAPS, endpointIds: [Y.id] } });
  await prisma.technicianAssignment.create({ data: { tenantId: T, customerId: A.id, userId: techMany.id, capabilities: CAPS, endpointIds: [] } });
  const mkAlert = (e, c) => prisma.monitorAlert.create({ data: { tenantId: T, customerId: c.id, endpointId: e.id, ruleKey: `co-${sfx}`, kind: 'DISK_LOW', dedupKey: `co-${sfx}-${e.id}`, severity: 'WARNING', title: `Disk low on ${e.name}`, detail: {} } });
  const alertX = await mkAlert(X, A), alertY = await mkAlert(Y, A), alertZ = await mkAlert(Z, B);

  api = spawn(process.execPath, [join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const S = {};
  for (const [k, u] of Object.entries({ admin, ownerA, ownerB, userA, userA2, viewerA, techFull, techOther, techMany })) S[k] = await login(u.email);
  const hb = (who, ep, o = {}) => call('POST', `/endpoints/${ep.id}/presence`, { s: S[who], body: {}, ...o });
  const names = (r) => (r.data?.others ?? []).map((o) => o.userId);

  section('Presence: shown to the others on the device, scoped as the device page');
  let r = await hb('techFull', X);
  check(r.status === 200 && r.data.others.length === 0 && r.data.heartbeatSeconds === 30 && r.data.ttlSeconds === 75, 'a technician on X: nobody else yet; the answer carries the heartbeat and TTL', msg(r));
  r = await hb('ownerA', X);
  check(r.status === 200 && !names(r).includes(techFull.id), "A's Business Owner does not see the MSP's technician (the side rule)", msg(r));
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
  check(r.status === 200 && names(r).includes(ownerA.id) && r.data.others.find((o) => o.userId === ownerA.id).activities[0].kind === 'viewing' && r.data.others.find((o) => o.userId === ownerA.id).name === `Co owner-a-${sfx}`, 'the technician sees the owner viewing X, by name', msg(r));
  r = await hb('userA', X);
  check(r.status === 200, "A's Business User (granted X) sends a heartbeat", msg(r));
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.ownerA });
  check(r.status === 200 && names(r).includes(userA.id) && !names(r).includes(techFull.id) && !names(r).includes(ownerA.id), "the owner sees A's own Business User, never the technician and never themself", msg(r));
  // 0.292.2 (the owner's decision of 2026-12-24, R17): a view-only user shows and sends presence, as anyone who can see the device.
  r = await hb('viewerA', X);
  check(r.status === 200 && r.data.limited === false && names(r).includes(userA.id), "a view-only user of A (computers:view only, granted X) sends a heartbeat and sees A's Business User on X", msg(r));
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.ownerA });
  check(r.status === 200 && names(r).includes(viewerA.id) && r.data.others.find((o) => o.userId === viewerA.id).activities.some((a) => a.kind === 'viewing'), 'the owner sees the view-only user viewing X', msg(r));
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
  check(r.status === 200 && names(r).includes(viewerA.id), 'and so does the MSP technician', msg(r));
  r = await call('DELETE', `/endpoints/${X.id}/presence`, { s: S.viewerA });
  check(r.status === 200 && r.data.left === true && (await prisma.devicePresence.count({ where: { endpointId: X.id, userId: viewerA.id } })) === 0, 'the view-only user leaving removes their row', msg(r));
  for (const [who, ep, why] of [['techOther', X, 'a technician whose grant names only Y'], ['userA2', X, 'a Business User not granted X'], ['ownerB', X, "B's Business Owner"], ['techFull', Z, 'a technician of A, on B\'s device']]) {
    const before = await prisma.devicePresence.count({ where: { endpointId: ep.id } });
    const x1 = await hb(who, ep);
    const x2 = await call('GET', `/endpoints/${ep.id}/presence`, { s: S[who] });
    const x3 = await call('DELETE', `/endpoints/${ep.id}/presence`, { s: S[who] });
    check(x1.status === 404 && x2.status === 404 && x3.status === 404 && (await prisma.devicePresence.count({ where: { endpointId: ep.id } })) === before && !x1.text.includes(ep.name), `${why}: 404 for the heartbeat, the read and the leave, nothing written, the name not said`, `${msg(x1)} / ${msg(x2)} / ${msg(x3)}`);
  }
  r = await hb('userA', X, { body: { typing: true } });
  check(r.status === 400, 'a heartbeat with a field is refused (nothing per keystroke)', msg(r));

  section('Presence: bounded writes, expiry, leaving');
  const row1 = await prisma.devicePresence.findUnique({ where: { userId_endpointId: { userId: techFull.id, endpointId: X.id } } });
  await hb('techFull', X); await hb('techFull', X);
  const row2 = await prisma.devicePresence.findUnique({ where: { userId_endpointId: { userId: techFull.id, endpointId: X.id } } });
  check(row1 && row2 && row1.lastSeenAt.getTime() === row2.lastSeenAt.getTime(), 'two more heartbeats inside 20 s write nothing (the row is unchanged)', `${row1?.lastSeenAt.toISOString()} → ${row2?.lastSeenAt.toISOString()}`);
  await prisma.devicePresence.update({ where: { userId_endpointId: { userId: techFull.id, endpointId: X.id } }, data: { lastSeenAt: new Date(Date.now() - 25_000) } });
  await hb('techFull', X);
  const row3 = await prisma.devicePresence.findUnique({ where: { userId_endpointId: { userId: techFull.id, endpointId: X.id } } });
  check(Date.now() - row3.lastSeenAt.getTime() < 5000 && row3.startedAt.getTime() === row1.startedAt.getTime(), 'a heartbeat after 20 s moves the row on and keeps when the visit started', J(row3));
  await prisma.devicePresence.update({ where: { userId_endpointId: { userId: ownerA.id, endpointId: X.id } }, data: { lastSeenAt: new Date(Date.now() - 76_000) } });
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
  check(r.status === 200 && !names(r).includes(ownerA.id) && names(r).includes(userA.id), 'someone silent for more than 75 s is no longer shown (the row is still there; the read ignores it)', msg(r));
  r = await call('DELETE', `/endpoints/${X.id}/presence`, { s: S.userA });
  check(r.status === 200 && r.data.left === true, 'the leave answers that a row was removed', msg(r));
  const gone = await prisma.devicePresence.count({ where: { userId: userA.id, endpointId: X.id } });
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
  check(gone === 0 && !names(r).includes(userA.id), 'leaving deletes the row and the others stop seeing you at once', msg(r));

  section('Presence: remote sessions, read from the sessions themselves');
  const mkSess = (status, at, extra = {}) => prisma.supportSession.create({ data: { tenantId: T, customerId: A.id, technicianId: techFull.id, endpointId: X.id, status, lastSignalAt: at, statusChangedAt: at, ...extra } });
  const old = await mkSess('SESSION_STARTED', new Date(Date.now() - 31 * 60_000));
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
  check(r.data.you.activities.length === 0, 'a session silent for more than 30 minutes is not on the device', msg(r));
  const ended = await mkSess('SESSION_COMPLETED', new Date(), { endedAt: new Date() });
  const launch = await mkSess('LAUNCH_REQUESTED', new Date());
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
  check(r.data.you.activities.length === 0, 'an ended session and a launch nobody opened are not on the device', msg(r));
  const live = await mkSess('SESSION_STARTED', new Date());
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
  check(r.data.you.activities.length === 1 && r.data.you.activities[0].label === 'Remote session: connection confirmed', 'your own confirmed session is said to you', msg(r));
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.admin });
  const tf = r.data?.others.find((o) => o.userId === techFull.id);
  check(r.status === 200 && tf && tf.activities.some((a) => a.kind === 'remote_session' && a.state === 'SESSION_STARTED') && tf.activities.some((a) => a.kind === 'viewing'), 'a Platform Admin sees the technician viewing X and in a remote session on it', msg(r));
  r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.ownerA });
  check(r.status === 200 && !names(r).includes(techFull.id), "the customer's owner is not shown the MSP technician's session (the side rule)", msg(r));
  r = await call('GET', `/endpoints/${Y.id}/presence`, { s: S.techOther });
  check(r.status === 200 && r.data.others.length === 0, 'the session on X is not shown on Y', msg(r));

  section('Presence: background terminals, file transfers and Managed Secure Access sessions (0.301, ra.presence-other-sessions)');
  {
    const hex = (n) => randomBytes(n).toString('hex');
    const now = Date.now();
    await prisma.terminalSession.create({ data: { id: hex(16), endpointId: X.id, businessId: A.id, technicianId: techFull.id, shell: 'powershell', reason: 'co presence', state: 'open', startedAt: new Date(now - 60_000), notAfter: new Date(now + 50 * 60_000) } });
    await prisma.terminalSession.create({ data: { id: hex(16), endpointId: X.id, businessId: A.id, technicianId: techOther.id, shell: 'cmd', reason: 'co ended', state: 'ended', startedAt: new Date(now - 600_000), endedAt: new Date(now - 300_000), endReason: 'closed', notAfter: new Date(now + 30 * 60_000) } }).catch(() => undefined);
    await prisma.fileTransfer.create({ data: { id: hex(16), endpointId: X.id, businessId: A.id, technicianId: userA.id, direction: 'to_computer', size: 10, sha256: 'a'.repeat(64), path: 'C:\\Users\\Public\\co-secret-name.txt', reason: 'co presence', state: 'transferring', maxBytes: 1024, notAfter: new Date(now + 30 * 60_000) } });
    let key = await prisma.msaGrantKey.findFirst({ where: { retiredAt: null } });
    const madeKey = !key;
    // 0.325.9: one timestamp for both, so the database's retiredAt >= createdAt check (0088) holds whatever the clocks say.
    if (!key) { const at = new Date(); key = await prisma.msaGrantKey.create({ data: { keyId: hex(8), publicKey: randomBytes(32).toString('base64'), privateKeyEnc: `${hex(12)}:${hex(16)}:${hex(8)}`, createdAt: at, retiredAt: at } }); }
    await prisma.msaGrant.create({ data: { id: hex(16), endpointId: X.id, businessId: A.id, technicianId: techMany.id, keyId: key.keyId, mode: 'control', permissions: { clipboard: false, files: false, audio: false, tunnel: false, restart: false }, consent: 'required', notBefore: new Date(now - 4 * 60_000), notAfter: new Date(now - 60_000), maxMinutes: 60, idleMinutes: 10, envelopeEnc: `${hex(12)}:${hex(16)}:${hex(8)}`, passwordEnc: `${hex(12)}:${hex(16)}:${hex(8)}`, source: 'connect', launchMode: 'view_only', state: 'applied', deliveredAt: new Date(now - 3 * 60_000), appliedAt: new Date(now - 2 * 60_000), connectedAt: new Date(now - 60_000) } });
    r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.admin });
    const of = (u) => r.data?.others.find((o) => o.userId === u)?.activities ?? [];
    check(r.status === 200 && of(techFull.id).some((a) => a.kind === 'terminal' && a.label === 'Background terminal (PowerShell)'), 'a background terminal open on the device is shown, with its shell', msg(r));
    check(of(userA.id).some((a) => a.kind === 'file_transfer' && a.label === 'File transfer to the device'), 'a file transfer in progress is shown', msg(r));
    check(of(techMany.id).some((a) => a.kind === 'msa_session' && a.label === 'Managed Secure Access session: connected'), 'an applied Managed Secure Access session past its 5-minute delivery window is shown, connected', msg(r));
    check(!of(techOther.id).some((a) => a.kind === 'terminal') && !r.text.includes('co-secret-name') && !r.text.includes('co presence'), 'an ended terminal is not; no path or reason is ever in the answer', msg(r));
    r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.techFull });
    check(r.data?.you.activities.some((a) => a.kind === 'terminal'), 'your own terminal is said to you', msg(r));
    r = await call('GET', `/endpoints/${X.id}/presence`, { s: S.ownerA });
    check(r.status === 200 && !names(r).includes(techFull.id) && !names(r).includes(techMany.id) && (r.data?.others.find((o) => o.userId === userA.id)?.activities ?? []).some((a) => a.kind === 'file_transfer'),
      'the side rule: the customer\'s owner sees their own user\'s transfer, not the MSP technicians\' terminal or session', msg(r));
    r = await call('GET', `/endpoints/${Y.id}/presence`, { s: S.techOther });
    check(r.status === 200 && !(r.data?.others ?? []).some((o) => o.activities.some((a) => a.kind !== 'viewing')), 'work on X is not shown on Y', msg(r));
    await prisma.terminalSession.deleteMany({ where: { endpointId: X.id } });
    await prisma.fileTransfer.deleteMany({ where: { endpointId: X.id } });
    await prisma.msaGrant.deleteMany({ where: { endpointId: X.id } });
    if (madeKey) await prisma.msaGrantKey.delete({ where: { keyId: key.keyId } }).catch(() => undefined);
  }

  section('Presence: at most 25 devices at once, the sweep, the rate limit');
  const many = [];
  for (let i = 0; i < 25; i++) many.push(await mkEp(`M${i}`, A));
  await prisma.devicePresence.createMany({ data: many.map((e) => ({ userId: techMany.id, endpointId: e.id, tenantId: T, customerId: A.id })) });
  r = await hb('techMany', X);
  check(r.status === 200 && r.data.limited === true && (await prisma.devicePresence.count({ where: { userId: techMany.id, endpointId: X.id } })) === 0, 'present on 25 devices: a 26th heartbeat is not recorded and says limited (never an error)', msg(r));
  r = await hb('techMany', many[0]);
  check(r.status === 200 && r.data.limited === false, 'a heartbeat on one of the 25 is recorded', msg(r));
  await prisma.devicePresence.updateMany({ where: { userId: techMany.id, endpointId: { in: many.slice(0, 10).map((e) => e.id) } }, data: { lastSeenAt: new Date(Date.now() - 11 * 60_000) } });
  await prisma.devicePresence.updateMany({ where: { userId: techMany.id, endpointId: { in: many.slice(10, 12).map((e) => e.id) } }, data: { lastSeenAt: new Date(Date.now() - 5 * 60_000) } });
  await sleep(2500);
  const left = await prisma.devicePresence.count({ where: { userId: techMany.id } });
  check(left === 15, 'the sweep deleted the ten rows older than ten minutes and kept the rest (stale for 5 minutes included)', `left ${left}`);
  const ip = freshIp();
  const codes = [];
  // Paced under the global 20-a-second burst limit, so the route's own 240 a minute is what answers.
  for (let i = 0; i < 245; i++) { codes.push((await hb('techFull', X, { ip })).status); await sleep(55); }
  check(codes.indexOf(429) === 240 && codes.slice(0, 240).every((c) => c === 200), `the heartbeat route allows 240 a minute per address and refuses the 241st (first 429 at request ${codes.indexOf(429) + 1} of 245)`, J(codes.filter((c) => c !== 200).slice(0, 5)));

  section('Handoff notes on a device: cleaned, redacted, audited without the text');
  const base = `/endpoints/${X.id}/handoff-notes`;
  r = await call('POST', base, { s: S.techFull, body: { body: 'Spooler hung again.\r\nAdmin password: Sup3rS3cret! — reset it.\u0007‮', kind: 'handoff' } });
  check(r.status === 201 || r.status === 200, 'a technician of A writes a handoff note on X', msg(r));
  const n1 = r.data?.id;
  check(r.data?.redacted === 1, 'the answer says one value that looked like a secret was redacted', msg(r));
  const rev1 = await prisma.handoffNoteRevision.findFirst({ where: { noteId: n1 } });
  check(rev1 && rev1.body === 'Spooler hung again.\nAdmin password: [redacted] — reset it.' && rev1.revision === 1, 'stored: CRLF made LF, the control and bidi characters gone, the password [redacted]', J(rev1?.body));
  const aud1 = await prisma.activityLog.findFirst({ where: { action: 'HANDOFF_NOTE_CREATED', resourceId: n1 } });
  check(aud1 && aud1.actorId === techFull.id && J(aud1).includes('"length"') && !J(aud1).includes('Spooler') && !J(aud1).includes('Sup3rS3cret'), 'HANDOFF_NOTE_CREATED is recorded with the length, never the text or the secret', J(aud1?.metadata ?? null));
  check(!(await prisma.handoffNoteRevision.findMany({})).some((x) => x.body.includes('Sup3rS3cret')), 'the secret is nowhere in the database\'s notes');
  r = await call('POST', base, { s: S.userA, body: { body: 'The user says it printed fine on Monday.' } });
  const n2 = r.data?.id;
  check(!!n2, "A's Business User (granted X, with Edit devices) writes a note", msg(r));
  r = await call('GET', base, { s: S.techFull });
  check(r.status === 200 && r.data.notes.length === 2 && r.data.notes[0].id === n2 && r.data.notes[1].kind === 'handoff' && r.data.notes[1].author.you === true, 'the technician reads both, newest first, with the kind and whose they are', msg(r));
  r = await call('GET', base, { s: S.ownerA });
  check(r.status === 200 && r.data.notes.length === 1 && r.data.notes[0].id === n2, "A's owner reads A's own member's note, not the MSP's (the side rule)", msg(r));
  r = await call('POST', `${base}/${n1}/revisions`, { s: S.ownerA, body: { body: 'probe' } });
  check(r.status === 404, "and cannot reach the MSP's note to edit it (404, as if absent)", msg(r));
  r = await call('GET', base, { s: S.viewerA });
  check(r.status === 200, 'a Business User with View devices only can read', msg(r));
  r = await call('POST', base, { s: S.viewerA, body: { body: 'x' } });
  check(r.status === 403, 'and cannot write (Edit devices)', msg(r));
  for (const [who, why] of [['techOther', 'a technician whose grant names only Y'], ['userA2', 'a Business User not granted X'], ['ownerB', "B's Business Owner"]]) {
    const g = await call('GET', base, { s: S[who] });
    const p = await call('POST', base, { s: S[who], body: { body: 'probe' } });
    check(g.status === 404 && p.status === 404 && !g.text.includes('Spooler'), `${why}: 404 reading and writing X's notes`, `${msg(g)} / ${msg(p)}`);
  }
  check((await prisma.handoffNote.count({ where: { endpointId: X.id } })) === 2, 'no refused write left a note');

  section('Limits and replies');
  r = await call('POST', base, { s: S.techFull, body: { body: 'x'.repeat(4001) } });
  check(r.status === 400 && r.body?.code === 'INVALID_TEXT', 'over 4,000 characters is refused', msg(r));
  r = await call('POST', base, { s: S.techFull, body: { body: '\u0001‮  ' } });
  check(r.status === 400, 'text that is only control characters is refused', msg(r));
  r = await call('POST', base, { s: S.techFull, body: { body: 'x', html: '<b>' } });
  check(r.status === 400, 'an unknown field is refused', msg(r));
  r = await call('POST', base, { s: S.techFull, body: { body: 'On it.', parentId: n1 } });
  const reply = r.data?.id;
  check(!!reply, 'a reply to a root of the thread', msg(r));
  r = await call('POST', base, { s: S.techFull, body: { body: 'nested', parentId: reply } });
  check(r.status === 400 && r.body?.code === 'INVALID_PARENT', 'a reply to a reply is refused (one level)', msg(r));
  const yNote = await call('POST', `/endpoints/${Y.id}/handoff-notes`, { s: S.techFull, body: { body: 'Y note' } });
  r = await call('POST', base, { s: S.techFull, body: { body: 'cross', parentId: yNote.data?.id } });
  check(r.status === 400 && r.body?.code === 'INVALID_PARENT', "a reply on X to Y's note is refused", msg(r));
  r = await call('GET', base, { s: S.techFull });
  check(r.data.notes.find((n) => n.id === n1)?.replies.map((x) => x.id).join() === reply, 'the reply is under its root', msg(r));

  section('Edits: a new version by the author, the earlier one kept');
  r = await call('POST', `${base}/${n1}/revisions`, { s: S.techFull, body: { body: 'Spooler hung again; restarted the service at 10:05.' } });
  check(r.status === 201 || r.status === 200, 'the author saves a second version', msg(r));
  r = await call('GET', base, { s: S.techFull });
  const e1 = r.data.notes.find((n) => n.id === n1);
  check(e1.revision === 2 && e1.body.includes('10:05') && e1.history.length === 1 && e1.history[0].body.startsWith('Spooler hung again.\nAdmin password: [redacted]') && !!e1.editedAt, 'the note shows version 2 and keeps version 1 readable', J(e1));
  const aud2 = await prisma.activityLog.findFirst({ where: { action: 'HANDOFF_NOTE_EDITED', resourceId: n1 } });
  check(aud2 && J(aud2.metadata).includes('"revision":2') && !J(aud2).includes('10:05'), 'HANDOFF_NOTE_EDITED is recorded with the version and lengths, never the text', J(aud2?.metadata ?? null));
  r = await call('POST', `${base}/${n1}/revisions`, { s: S.techFull, body: { body: 'Spooler hung again; restarted the service at 10:05.' } });
  check(r.status === 409 && r.body?.code === 'UNCHANGED', 'the same text again is not a version', msg(r));
  r = await call('POST', `${base}/${n1}/revisions`, { s: S.admin, body: { body: 'rewritten by someone else' } });
  check(r.status === 403 && r.body?.code === 'NOT_AUTHOR', 'nobody but the author edits, not even a Platform Admin', msg(r));
  r = await call('POST', `/endpoints/${Y.id}/handoff-notes/${n1}/revisions`, { s: S.techFull, body: { body: 'through the wrong device' } });
  check(r.status === 404, "X's note through Y's path is 404", msg(r));
  r = await call('POST', `${base}/${n1}/revisions`, { s: S.ownerB, body: { body: 'probe' } });
  check(r.status === 404, "B's owner editing X's note: 404", msg(r));

  section('Append-only in the database');
  const refused = async (fn) => { try { await fn(); return false; } catch (e) { return /HANDOFF_APPEND_ONLY/.test(String(e.message)); } };
  check(await refused(() => prisma.handoffNoteRevision.updateMany({ where: { noteId: n1, revision: 1 }, data: { body: 'tampered' } })), 'UPDATE of a revision\'s text is refused by the trigger');
  check(await refused(() => prisma.handoffNote.updateMany({ where: { id: n1 }, data: { authorId: ownerA.id } })), 'moving a note to another author is refused');
  check(await refused(() => prisma.handoffNote.updateMany({ where: { id: n1 }, data: { kind: 'note' } })), 'changing a note\'s kind is refused');
  check(await refused(() => prisma.handoffNote.deleteMany({ where: { id: n2 } })) && await refused(() => prisma.handoffNoteRevision.deleteMany({ where: { noteId: n2 } })), 'deleting a note or a revision directly is refused');
  let ctlRefused = false;
  try { await prisma.handoffNoteRevision.create({ data: { noteId: n2, revision: 2, body: 'bell\u0007' } }); } catch (e) { ctlRefused = /HandoffNoteRevision_body_check/.test(String(e.message)); }
  check(ctlRefused, 'the database refuses a revision with a control character (CHECK)');
  const wNote = await call('POST', `/endpoints/${W.id}/handoff-notes`, { s: S.techFull, body: { body: 'on W, about to be deleted with W' } });
  await prisma.endpoint.delete({ where: { id: W.id } });
  created.endpoints = created.endpoints.filter((id) => id !== W.id);
  check(!!wNote.data?.id && (await prisma.handoffNote.count({ where: { id: wNote.data.id } })) === 0 && (await prisma.handoffNoteRevision.count({ where: { noteId: wNote.data.id } })) === 0, 'deleting the device deletes its notes and versions (the cascade is allowed)');

  section('Mentions: only people who can see it; mail without the text');
  r = await call('GET', `${base}/mentionable`, { s: S.techFull });
  const mids = (r.data?.people ?? []).map((p) => p.userId);
  check(r.status === 200 && mids.includes(userA.id) && mids.includes(ownerA.id) && mids.includes(admin.id) && mids.includes(viewerA.id) && !mids.includes(techOther.id) && !mids.includes(userA2.id) && !mids.includes(techFull.id) && !mids.includes(ownerB.id), 'the technician is offered those who can see X: never techOther (Y only), the ungranted user, B, or themself', J(r.data));
  r = await call('GET', `${base}/mentionable`, { s: S.ownerA });
  const oids = (r.data?.people ?? []).map((p) => p.userId);
  check(r.status === 200 && oids.includes(userA.id) && !oids.includes(techFull.id) && !oids.includes(admin.id), "A's owner is offered A's own people only", J(r.data));
  r = await call('GET', `${base}/mentionable`, { s: S.viewerA });
  check(r.status === 403, 'the picker needs Edit devices', msg(r));
  const count0 = await prisma.handoffNote.count({ where: { endpointId: X.id } });
  r = await call('POST', base, { s: S.techFull, body: { body: 'see this', mentions: [techOther.id] } });
  check(r.status === 400 && r.body?.code === 'MENTION_NOT_ALLOWED' && (await prisma.handoffNote.count({ where: { endpointId: X.id } })) === count0, 'mentioning someone who cannot see X is refused and nothing is written', msg(r));
  r = await call('POST', base, { s: S.ownerA, body: { body: 'see this', mentions: [techFull.id] } });
  check(r.status === 400 && r.body?.code === 'MENTION_NOT_ALLOWED', "A's owner cannot mention the MSP's technician", msg(r));
  r = await call('POST', base, { s: S.techFull, body: { body: 'Mail is off still: Ada, please look', mentions: [userA.id] } });
  const nOff = r.data?.id;
  let st = null;
  for (let i = 0; i < 40 && st !== 'email_off'; i++) { await sleep(250); st = (await prisma.handoffMention.findFirst({ where: { noteId: nOff } }))?.emailStatus; }
  check(st === 'email_off', 'with mail off the mention is recorded as email_off', st);
  await prisma.smtpSettings.create({ data: { id: 'singleton', enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `collab-${sfx}@example.test`, fromName: 'rem0te', updatedById: admin.id } });
  r = await call('POST', base, { s: S.techFull, body: { body: 'Private detail: the CFO laptop is next. Ada and admin, please check.', mentions: [userA.id, admin.id, userA.id] } });
  check(r.data?.mentions === 2, 'two people mentioned (a repeat counted once)', msg(r));
  const nMail = r.data?.id;
  const m1 = await waitMail((m) => m.to.includes(userA.email) && m.subject.includes(X.name), 20_000).catch(() => null);
  const m2 = await waitMail((m) => m.to.includes(admin.email) && m.subject.includes(X.name), 20_000).catch(() => null);
  check(!!m1 && !!m2, 'each mentioned person is mailed through the loopback relay');
  check(!!m1 && !m1.text.includes('CFO') && !m1.subject.includes('CFO') && m1.text.includes(`/endpoints/${X.id}?tab=handoff`) && m1.subject.includes(`Co tech-full-${sfx} mentioned you on device ${X.name}`), 'the mail says who and where and links to the device, never the note', m1 ? `${m1.subject}\n${m1.text}` : 'no mail');
  await sleep(500);
  const ms = await prisma.handoffMention.findMany({ where: { noteId: nMail } });
  check(ms.length === 2 && ms.every((x) => x.emailStatus === 'sent' && x.notifiedAt), 'both mention rows say sent', J(ms));
  check(mailTo(techOther.email).length === 0 && mailTo(ownerB.email).length === 0, 'nobody else was mailed');
  r = await call('GET', base, { s: S.userA });
  check(r.data.notes.some((n) => n.id === nMail && n.mentions.some((m) => m.you)), "the mentioned person (A's Business User) sees the MSP's note that mentions them, marked as such", msg(r));
  check(!r.data.notes.some((n) => n.id === n1), "and still not the MSP's notes that do not mention them", msg(r));

  section('Handoff notes on an alert: the alert view\'s own scope');
  const abase = `/monitoring/alerts/${alertX.id}/handoff-notes`;
  r = await call('POST', abase, { s: S.techFull, body: { body: 'Cleared temp files; 12 GB free now.', kind: 'handoff', mentions: [userA.id] } });
  const an = r.data?.id;
  check(!!an, 'a technician writes a handoff note on the alert of X', msg(r));
  r = await call('GET', abase, { s: S.admin });
  check(r.status === 200 && r.data.notes.length === 1 && r.data.subject.kind === 'alert', 'a Platform Admin reads it', msg(r));
  r = await call('GET', `/endpoints/${X.id}/handoff-notes`, { s: S.admin });
  check(!r.data.notes.some((n) => n.id === an), 'an alert note is not in the device thread', msg(r));
  for (const [who, why] of [['techOther', 'a technician whose grant names only Y'], ['ownerB', "B's Business Owner"], ['userA2', 'a Business User not granted X']]) {
    const g = await call('GET', abase, { s: S[who] });
    const p = await call('POST', abase, { s: S[who], body: { body: 'probe' } });
    check(g.status === 404 && p.status === 404, `${why}: 404 on X's alert notes`, `${msg(g)} / ${msg(p)}`);
  }
  r = await call('GET', `/monitoring/alerts/${alertY.id}/handoff-notes`, { s: S.techOther });
  check(r.status === 200, "techOther reads Y's alert thread", msg(r));
  r = await call('GET', `/monitoring/alerts/${alertZ.id}/handoff-notes`, { s: S.techFull });
  check(r.status === 404, "A's technician gets 404 on B's alert", msg(r));
  r = await call('POST', `${abase}/${an}/revisions`, { s: S.techFull, body: { body: 'Cleared temp files; 14 GB free now.' } });
  check(r.status === 200 || r.status === 201, 'the author edits the alert note', msg(r));
  r = await call('POST', `/monitoring/alerts/${alertY.id}/handoff-notes/${an}/revisions`, { s: S.techFull, body: { body: 'wrong alert' } });
  check(r.status === 404, "the note through another alert's path is 404", msg(r));
  r = await call('POST', abase, { s: S.techFull, body: { body: 'x', mentions: [techOther.id] } });
  check(r.status === 400 && r.body?.code === 'MENTION_NOT_ALLOWED', 'an alert mention must see the alert too', msg(r));

  section('Regressions: the device and alert views the console changed');
  for (const [who, code] of [['techFull', 200], ['ownerA', 200], ['ownerB', 404], ['techOther', 404]]) {
    const d = await call('GET', `/endpoints/${X.id}`, { s: S[who] });
    const a = await call('GET', `/monitoring/alerts/${alertX.id}`, { s: S[who] });
    check(d.status === code && a.status === code, `${who}: the device view and the alert view answer ${code}`, `${msg(d)} / ${msg(a)}`);
  }
  r = await call('GET', `/notes?endpointId=${X.id}`, { s: S.techFull });
  check(r.status === 200, 'the older device notes still answer', msg(r));
  check(!api.log.includes(PW) && !api.log.includes('Sup3rS3cret'), 'the API printed no password and no secret from a note');

  // Clean-up helpers that the cascade needs: sessions name the technician.
  await prisma.supportSession.deleteMany({ where: { id: { in: [old.id, ended.id, launch.id, live.id] } } });
}

async function cleanup() {
  await stopApi();
  smtp.close();
  const del = async (label, fn) => { try { await fn(); } catch (e) { console.error(`cleanup ${label}:`, String(e.message).slice(-300)); } };
  const ids = created.businesses;
  await del('smtp', () => prisma.smtpSettings.deleteMany({}));
  await del('sessions', () => prisma.supportSession.deleteMany({ where: { customerId: { in: ids } } }));
  // Notes go with their alerts and devices (the cascade the trigger allows).
  await del('alerts', () => prisma.monitorAlert.deleteMany({ where: { customerId: { in: ids } } }));
  await del('endpoints', () => prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }));
  await del('assignments', () => prisma.technicianAssignment.deleteMany({ where: { customerId: { in: ids } } }));
  await del('memberships', () => prisma.membership.deleteMany({ where: { customerId: { in: ids } } }));
  await del('customers', () => prisma.customer.deleteMany({ where: { id: { in: ids } } }));
  await del('audit actors', () => prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }));
  await del('users', () => prisma.user.deleteMany({ where: { id: { in: created.users } } }));
  const leftNotes = await prisma.handoffNote.count({ where: { customerId: { in: ids } } }).catch(() => -1);
  if (leftNotes !== 0) { fail++; failures.push(`cleanup left ${leftNotes} notes`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures.slice(0, 200)) console.log(`  - ${f}`); process.exit(1); }
    process.exit(0);
  });
