#!/usr/bin/env node
/**
 * End-to-end proof of 0.211 (§206, sec.rotation-overdue-notify): an opt-in
 * monitor, CREDENTIAL_ROTATION, raised by the monitoring sweep when a staged
 * RustDesk password rotation has waited too long for the device, or rotate
 * after use gave up, and resolved only when the device acknowledges.
 *
 *   - opt-in: with an overdue rotation and a given-up one on record and no
 *     monitor, nothing is raised; the monitor is not recommended; a Business
 *     User without monitoring:configure cannot add it; a threshold under the
 *     console's 24-hour overdue window is refused;
 *   - raise: an overdue rotation (staged 30 h ago) and a given-up rotation
 *     after use (five failed stagings for the release in force) each raise
 *     one alert on their computer; a rotation staged an hour ago and another
 *     customer's overdue one (no monitor there) raise none;
 *   - notification: business A's policy mails its confirmed NOC address
 *     (a loopback SMTP sink); a computer of business C, which has no policy
 *     of its own, reaches the global policy's loopback webhook;
 *   - hold: a maintenance window on a computer holds its alert's mail (the
 *     alert is still raised, marked suppressed);
 *   - no secret: the permanent password, the staged one, their ciphertext, the
 *     device secret, the RustDesk ID and the staging error are in no alert
 *     title, detail, API view, mail or webhook body;
 *   - lifecycle: staging a new rotation for the given-up computer keeps its
 *     alert open (staged is not done); the device acknowledging through the
 *     real confirm-rotation route resolves both alerts with the
 *     "acknowledged" note, and the NOC is told; removing the monitor closes
 *     the held one with the "no longer applies" note.
 *
 *   - 0.218 (§213, sec.rotation-notify-refusals): REFUSE (staged an hour
 *     ago, not overdue) raises nothing until its device sends a confirmation
 *     with the wrong digest through the real confirm-rotation route; then it
 *     raises (cause refused) within a few sweeps and the NOC is mailed, and
 *     the right confirmation resolves it as acknowledged. REVOKE has no device
 *     secret; its password was shown to a member, whom the owner suspends
 *     through the real route, so revocation rotation records it not staged
 *     (no_device_secret) on an automatic offboarding case; that raises
 *     (cause not_staged), staging a rotation once it has a secret holds the
 *     alert, and the device's acknowledgement resolves it. Neither alert,
 *     view or mail carries a password, secret or RustDesk ID.
 *
 *   - 0.222 (§217, sec.rotation-notify-unrotatable): LINUX (a Linux
 *     computer) and MANAGED (in Managed Secure Access, pending) were shown to
 *     a second member, and WIN2 (Windows, with a device secret) too. The
 *     owner suspends that member through the real route: WIN2 is staged as
 *     before (no unrotatable alert, not attestable), LINUX and MANAGED are
 *     recorded not rotatable and raise (cause unrotatable), saying the
 *     password must be changed on the device, MANAGED with what the server
 *     knows (still opens), and the NOC is mailed. A Business User without
 *     computers:edit is refused (403), one with it but not the case's owner
 *     sees no case (404); with credential.attest set to ask, the owner without
 *     a fresh step-up is refused (STEP_UP_REQUIRED) and nothing is written;
 *     with one, the attestation is audited (ENDPOINT_PASSWORD_CHANGE_ATTESTED,
 *     verifiedByServer false), written on the case row ("attested by"), a
 *     second one is refused, and the alert resolves "attested by <owner>".
 *     MANAGED's agent then reports replacing the permanent password (as
 *     MsaManagedService writes it) and its alert resolves naming that report.
 *     No alert, case view or note says "rotated".
 *
 * Rows are synthetic: the staged rotations and the rotate-after-use job are
 * written to the database the way EndpointsService and RotateAfterUseService
 * write them; the acknowledgement goes through the API's own
 * /enrollment/confirm-rotation with the device secret. **No real Windows
 * computer, RustDesk client, mail server or webhook receiver is involved.**
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-rotation-alerts.mjs
 *
 * Port 4906 (the API) and 4907 (the SMTP sink); the webhook receiver listens
 * on a loopback port the system picks. MONITOR_SWEEP is on (every 2 s,
 * inventory cadence 1 s) because the sweep raises these alerts; the sweep
 * acts on every alert in the database, so the suite refuses a database with
 * global monitors or a global notification policy, and removes the global
 * policy it sets. ROTATE_AFTER_USE_SWEEP is off, so nothing but the suite
 * stages a rotation.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createCipheriv, createHash, randomBytes } from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSmtpSink } from './lib/smtp-sink.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.ROTATION_ALERTS_API_PORT ?? 4906);
const SINK_PORT = Number(process.env.ROTATION_ALERTS_SMTP_PORT ?? 4907);
for (const p of [PORT, SINK_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'rotalert-e2e-password-123';
const HOUR = 3_600_000;
const ERROR_MARKER = `staging-error-${sfx}-SECRETMARK`;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);
const sha = (t) => createHash('sha256').update(t).digest('hex');
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));
const KEY = randomBytes(32);
const enc = (text) => {
  const iv = randomBytes(12); const c = createCipheriv('aes-256-gcm', KEY, iv);
  const e = Buffer.concat([c.update(text, 'utf8'), c.final()]);
  return `${iv.toString('hex')}:${c.getAuthTag().toString('hex')}:${e.toString('hex')}`;
};

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: KEY.toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), AUDIT_SEALER: 'off', SMTP_ALLOW_LOCAL_RELAY: 'loopback',
  MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', MONITOR_INVENTORY_SECONDS: '1',
  ROTATE_AFTER_USE_SWEEP: 'off', SCORE_SWEEP: 'off',
  SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  SECURITY_WEBHOOK_SWEEP: 'off', WINGET_INDEX_SWEEP: 'off', AUTOMATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', RESTART_WINDOW_SWEEP: 'off', ACTION_RETRY_SWEEP: 'off', TERMINAL_SWEEP: 'off',
  CHAT_RETENTION_SWEEP: 'off', SCRIPT_OUTPUT_SWEEP: 'off', TRAY_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', SSO_SESSION_SWEEP: 'off', RETENTION_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', WARRANTY_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', MDM_SWEEP: 'off',
};
delete env.INTEGRATION_PEERS_FILE; delete env.UPDATE_REPO_DIR; delete env.MSA_GRANTS;
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
const { server, mailTo, waitMail } = createSmtpSink();
const hooks = [];
const hookServer = http.createServer((q, s) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { hooks.push({ path: q.url, body: b }); s.writeHead(200); s.end('ok'); }); });
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': s?.ip ?? ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${BASE}${p}`, { method, headers: h, body: body ? J(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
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
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const waitFor = async (fn, ms = 30_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(500); } };
const created = { businesses: [], users: [], endpoints: [] };
let setGlobalPolicy = false;
let savedAttest; // 0.222: the credential.attest confirm row as found (run-e2e.sh sets every key to ask)

async function all() {
  await new Promise((r, j) => { server.once('error', j); server.listen(SINK_PORT, '127.0.0.1', r); });
  await new Promise((r) => hookServer.listen(0, '127.0.0.1', r));
  const HOOK = `http://127.0.0.1:${hookServer.address().port}/rotation-${sfx}`;
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.monitorRule.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has global monitors, and the monitoring sweep would act on them');
  if (await prisma.monitorNotifyPolicy.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has a global notification policy');
  if (await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } })) await prisma.smtpSettings.delete({ where: { id: 'singleton' } });
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): three businesses, six Windows computers with rotation state');
  const mkBiz = async (tag) => { const c = await prisma.customer.create({ data: { tenantId: tenant.id, name: `RA ${tag} ${sfx}` } }); created.businesses.push(c.id); return c; };
  const A = await mkBiz('Acme'), B = await mkBiz('Bravo'), C = await mkBiz('Charlie');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `ra-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'RA', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const userA = await mkUser('user-a', A, roleUser, { capabilities: ['computers:view', 'monitoring:alerts'] });
  const pcs = {};
  const secrets = [];
  const mkPc = async (tag, biz, rot, { noSecret = false, platform = 'Windows 11 Pro' } = {}) => {
    const permanent = `${tag}-permanent-${sfx}-PWMARK`; const staged = `${tag}-staged-${sfx}-PWMARK`; const secret = randomBytes(32).toString('base64url'); const r = rid();
    const permanentCt = enc(permanent), stagedCt = rot.pendingAt ? enc(staged) : null;
    const ep = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name: `RA-${tag}-${sfx}`, hostname: `RA-${tag}`, platform, status: 'ACTIVE',
      isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION',
      rustdeskNode: { create: {
        tenantId: tenant.id, rustdeskId: r, permanentPassword: permanentCt, agentSecretHash: noSecret ? null : sha(secret),
        passwordDisclosedAt: rot.disclosedAt ?? null, pendingPassword: stagedCt, pendingPasswordAt: rot.pendingAt ?? null,
        rotationRequestedAt: rot.pendingAt ?? null,
      } },
    }, include: { rustdeskNode: true } });
    created.endpoints.push(ep.id);
    secrets.push(permanent, staged, permanentCt, secret, r, ...(stagedCt ? [stagedCt] : []));
    pcs[tag] = { ...ep, permanent, staged, secret, rid: r };
    return pcs[tag];
  };
  const over = await mkPc('OVER', A, { disclosedAt: new Date(Date.now() - 31 * HOUR), pendingAt: new Date(Date.now() - 30 * HOUR) });
  const failPc = await mkPc('FAIL', A, { disclosedAt: new Date(Date.now() - 5 * HOUR) });
  const freshPc = await mkPc('FRESH', A, { disclosedAt: new Date(Date.now() - 2 * HOUR), pendingAt: new Date(Date.now() - HOUR) });
  const heldPc = await mkPc('HELD', A, { disclosedAt: new Date(Date.now() - 40 * HOUR), pendingAt: new Date(Date.now() - 36 * HOUR) });
  const bPc = await mkPc('BRAVO', B, { disclosedAt: new Date(Date.now() - 50 * HOUR), pendingAt: new Date(Date.now() - 48 * HOUR) });
  const hookPc = await mkPc('HOOK', C, { disclosedAt: new Date(Date.now() - 30 * HOUR), pendingAt: new Date(Date.now() - 26 * HOUR) });
  // 0.218: REFUSE is staged an hour ago (not overdue); REVOKE has no device secret and was shown to a member.
  const refusePc = await mkPc('REFUSE', A, { disclosedAt: new Date(Date.now() - 2 * HOUR), pendingAt: new Date(Date.now() - HOUR) });
  const revokePc = await mkPc('REVOKE', A, { disclosedAt: new Date(Date.now() - 3 * HOUR) }, { noSecret: true });
  const member = await mkUser('member-a', A, roleUser, { capabilities: ['computers:view', 'computers:connect'] });
  await prisma.activityLog.create({ data: { tenantId: tenant.id, customerId: A.id, actorId: member.id, action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: revokePc.id, createdAt: new Date(Date.now() - 3 * HOUR) } });
  // 0.222: LINUX, MANAGED and WIN2, each shown to a second member.
  const linuxPc = await mkPc('LINUX', A, { disclosedAt: new Date(Date.now() - 3 * HOUR) }, { platform: 'Linux (Ubuntu 24.04)' });
  const msaPc = await mkPc('MANAGED', A, { disclosedAt: new Date(Date.now() - 3 * HOUR) });
  const win2Pc = await mkPc('WIN2', A, { disclosedAt: new Date(Date.now() - 3 * HOUR) });
  await prisma.msaManagedComputer.create({ data: { endpointId: msaPc.id, state: 'pending', requestedById: admin.id } });
  // WIN2 runs the signed agent, so revocation rotation stages it (a standard agent is not staged, §205).
  await prisma.endpoint.update({ where: { id: win2Pc.id }, data: { updateChannel: 'signed', signedSeenAt: new Date() } });
  const member2 = await mkUser('member2-a', A, roleUser, { capabilities: ['computers:view', 'computers:connect'] });
  for (const pc of [linuxPc, msaPc, win2Pc]) await prisma.activityLog.create({ data: { tenantId: tenant.id, customerId: A.id, actorId: member2.id, action: 'ENDPOINT_PASSWORD_REVEALED', resource: 'endpoint', resourceId: pc.id, createdAt: new Date(Date.now() - 2 * HOUR) } });
  const userEdit = await mkUser('user-edit-a', A, roleUser, { capabilities: ['computers:view', 'computers:edit', 'monitoring:alerts'] });
  // Rotate after use gave up on FAIL's release: five failed stagings (RotateAfterUseService's row, with its error text).
  await prisma.rotateAfterUseJob.create({ data: { nodeId: failPc.rustdeskNode.id, endpointId: failPc.id, disclosedAt: failPc.rustdeskNode.passwordDisclosedAt, state: 'failed', attempts: 5, lastError: ERROR_MARKER, lastAttemptAt: new Date(Date.now() - HOUR) } });
  secrets.push(ERROR_MARKER);
  check(true, 'A: OVER (staged 30 h, not acknowledged), FAIL (rotate after use gave up), FRESH (staged 1 h), HELD (staged 36 h, maintenance window); B: BRAVO (overdue, no monitor); C: HOOK (overdue, global webhook)');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = { admin: await login(admin.email), ownerA: await login(ownerA.email), userA: await login(userA.email), userEdit: await login(userEdit.email) };
  const up = { admin: await stepUp(s.admin), ownerA: await stepUp(s.ownerA) };
  const rotAlerts = () => prisma.monitorAlert.findMany({ where: { kind: 'CREDENTIAL_ROTATION', customerId: { in: created.businesses } }, orderBy: { firstSeenAt: 'asc' } });

  section('Opt-in: overdue and failed rotations on record, no monitor, no alert');
  await sleep(6000); // three monitoring sweeps
  check((await rotAlerts()).length === 0, 'no CREDENTIAL_ROTATION alert exists until someone adds the monitor');
  let r = await req('GET', `/monitoring/rules?businessId=${A.id}`, { s: s.ownerA });
  check(r.status === 200 && !r.data.recommended.some((x) => x.kind === 'CREDENTIAL_ROTATION'), 'it is not among the recommended monitors', msg(r));

  section('Notification: A mails its NOC (loopback SMTP); the global policy posts to a loopback webhook; a maintenance window on HELD');
  r = await req('PUT', '/email/settings', { s: up.admin, body: { enabled: true, host: '127.0.0.1', port: SINK_PORT, tlsMode: 'none', fromAddress: `alerts-${sfx}@example.test`, fromName: 'rem0te' } });
  check(r.status === 200, 'outbound mail goes to this test\'s loopback sink', msg(r));
  const noc = `noc-${sfx}@acme.example`;
  const recNoc = await prisma.emailRecipient.create({ data: { scopeKey: `b:${A.id}`, customerId: A.id, address: noc, verifiedAt: new Date(), addedById: ownerA.id } });
  r = await req('PUT', '/monitoring/notify-policy', { s: up.ownerA, body: { scope: 'business', businessId: A.id, levels: [{ afterMinutes: 0, minSeverity: 'INFO', destinations: [{ label: 'NOC', recipientId: recNoc.id }] }] } });
  check(r.status === 200, 'business A notifies its NOC address (a confirmed recipient)', msg(r));
  r = await req('PUT', '/monitoring/notify-policy', { s: up.admin, body: { scope: 'global', levels: [{ afterMinutes: 0, minSeverity: 'INFO', destinations: [{ label: 'Relay', url: HOOK }] }] } });
  setGlobalPolicy = r.status === 200;
  check(r.status === 200, 'the global policy posts to a loopback webhook (C has no policy of its own)', msg(r));
  r = await req('POST', '/monitoring/suppressions', { s: s.ownerA, body: { scope: 'endpoint', endpointId: heldPc.id, reason: `Rebuild ${sfx}`, endsAt: new Date(Date.now() + 2 * HOUR).toISOString() } });
  check(r.status === 201 || r.status === 200, 'a maintenance window on HELD', msg(r));

  section('Configuring the monitor: monitoring:configure, the 24-hour floor, audited');
  const body = (b, key = 'rotation') => ({ scope: 'business', businessId: b.id, key, kind: 'CREDENTIAL_ROTATION', name: 'Credential rotation', severity: 'WARNING', params: {} });
  r = await req('POST', '/monitoring/rules', { s: s.userA, body: body(A) });
  check(r.status === 403, 'a Business User without monitoring:configure cannot add it (403)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: { ...body(A), params: { hours: 1 } } });
  check(r.status === 400, 'a threshold under the console\'s 24-hour overdue window is refused (400)', msg(r));
  const t0 = new Date(Date.now() - 1000);
  r = await req('POST', '/monitoring/rules', { s: s.ownerA, body: body(A) });
  const ruleA = r.data;
  check(r.status === 201 && J(ruleA?.params) === J({ hours: 24, failed: true, refused: true, notStaged: true }), 'owner A adds the monitor (24 hours; failed, refused and notStaged on)', msg(r));
  r = await req('POST', '/monitoring/rules', { s: s.admin, body: body(C) });
  check(r.status === 201, 'and the Platform Admin adds it for C', msg(r));
  const audit = await prisma.activityLog.findMany({ where: { action: 'MONITOR_RULE_CHANGED', createdAt: { gte: t0 }, customerId: { in: [A.id, C.id] } } });
  check(audit.length === 2 && audit.every((x) => x.metadata?.kind === 'CREDENTIAL_ROTATION'), 'both are audited (MONITOR_RULE_CHANGED)', J(audit.map((x) => x.metadata)));

  section('Raise: overdue and failed, one alert per computer');
  await waitFor(async () => ((await rotAlerts()).length >= 4 ? true : null));
  await sleep(4000);
  const alerts = await rotAlerts();
  const by = (pc) => alerts.find((a) => a.endpointId === pc.id);
  const aOver = by(over), aFail = by(failPc), aHeld = by(heldPc), aHook = by(hookPc);
  check(alerts.length === 4 && aOver && aFail && aHeld && aHook, 'four alerts: OVER, FAIL, HELD and HOOK; none for FRESH (staged an hour ago) or BRAVO (no monitor in B)', J(alerts.map((a) => [a.endpointId, a.title])));
  check(aOver?.dedupKey === `rotation:${over.id}` && aOver.state === 'OPEN' && aOver.detail?.cause === 'overdue' && aOver.title.startsWith(`${over.name}: password rotation not acknowledged`), 'OVER: keyed by monitor and computer, cause overdue', J(aOver));
  check(aFail?.detail?.cause === 'failed' && aFail.title === `${failPc.name}: automatic password rotation failed` && aFail.detail.attempts === 5, 'FAIL: cause failed, five attempts', J(aFail));
  check(aHeld?.suppressed === true, 'HELD\'s alert is raised but held by its maintenance window', J(aHeld));
  const m1 = await waitMail((m) => m.to.includes(noc) && m.subject.includes(over.name), 20_000);
  const m2 = await waitMail((m) => m.to.includes(noc) && m.subject.includes(failPc.name), 20_000);
  check(!!m1 && !!m2, 'the NOC is mailed OVER\'s and FAIL\'s alerts', J([m1?.subject, m2?.subject]));
  const hook = await waitFor(async () => hooks.find((h) => h.body.includes(hookPc.id)) ?? null, 20_000);
  check(!!hook && JSON.parse(hook.body).alert?.kind === 'CREDENTIAL_ROTATION', 'HOOK\'s alert reaches the global loopback webhook', hook?.body?.slice(0, 300));
  await sleep(4000);
  check(!mailTo(noc).some((m) => m.subject.includes(heldPc.name)) && !hooks.some((h) => h.body.includes(heldPc.id)), 'nothing about HELD: the maintenance window held it');
  check(!hooks.some((h) => h.body.includes(over.id) || h.body.includes(failPc.id)), 'A\'s alerts go to A\'s policy only, not the global one');

  section('No secret in an alert, its API view, a mail or a webhook');
  r = await req('GET', `/monitoring/alerts/${aFail.id}`, { s: s.ownerA });
  const views = [];
  for (const a of [aOver, aFail, aHeld, aHook]) { const v = await req('GET', `/monitoring/alerts/${a.id}`, { s: a === aHook ? s.admin : s.ownerA }); views.push(v.text); }
  const list = await req('GET', '/monitoring/alerts?kind=CREDENTIAL_ROTATION', { s: s.admin });
  const haystack = [J(await rotAlerts()), ...views, list.text, ...mailTo(noc).map((m) => `${m.subject}\n${m.text}`), ...hooks.map((h) => h.body)].join('\n');
  const leaked = secrets.filter((x) => haystack.includes(x));
  check(r.status === 200 && list.status === 200 && leaked.length === 0 && !/PWMARK|SECRETMARK/.test(haystack), 'no password, ciphertext, device secret, RustDesk ID or staging error anywhere', `${leaked.length} leaked`);
  check(r.data?.freshness === 'stored', 'its evidence is the server\'s stored record, never "fresh"', J(r.data?.freshness));

  section('0.218: a refused confirmation raises without waiting the hours; the acknowledgement resolves it');
  const confirmAt = (pc, digest) => req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: pc.rid, sha256: digest, agentSecret: pc.secret } });
  check(!(await prisma.monitorAlert.count({ where: { endpointId: refusePc.id } })), 'REFUSE (staged an hour ago) has no alert before its device answers');
  r = await confirmAt(refusePc, sha(`not-the-staged-password-${sfx}`));
  check(r.status === 200 && r.data?.confirmed === false && r.data?.reason === 'digest_mismatch', 'REFUSE\'s device sends the wrong digest: refused (digest_mismatch), recorded as ENDPOINT_CREDENTIAL_ROTATION_FAILED', msg(r));
  const aRefuse = await waitFor(async () => prisma.monitorAlert.findFirst({ where: { endpointId: refusePc.id, kind: 'CREDENTIAL_ROTATION', state: { not: 'RESOLVED' } } }), 20_000);
  check(aRefuse?.detail?.cause === 'refused' && aRefuse.detail.reason === 'digest_mismatch' && aRefuse.title === `${refusePc.name}: password rotation refused at the device's confirmation` && aRefuse.dedupKey === `rotation:${refusePc.id}`, 'it raises at once (an hour after staging, not 24): cause refused, one alert keyed by monitor and computer', J(aRefuse));
  const mRefuse = await waitMail((m) => m.to.includes(noc) && m.subject.includes(refusePc.name), 20_000);
  check(!!mRefuse, 'the NOC is mailed it through A\'s policy', J(mRefuse?.subject));

  section('0.218: a rotation after access was revoked that could not be staged raises; staged is not done; the acknowledgement resolves it');
  r = await req('PATCH', `/users/${member.id}/suspend`, { s: up.ownerA });
  check([200, 201].includes(r.status), 'owner A suspends the member REVOKE\'s password was shown to (the real route)', msg(r));
  const kase = await waitFor(async () => prisma.offboardingCase.findFirst({ where: { subjectUserId: member.id, customerId: A.id }, orderBy: { startedAt: 'desc' } }), 15_000);
  const kRow = kase?.steps?.rotations?.find((x) => x.endpointId === revokePc.id);
  check(kRow?.notStaged === 'no_device_secret' && !kRow.stagedAt, 'revocation rotation records REVOKE as not staged (no device secret) on an automatic case', J(kase?.steps));
  const aRevoke = await waitFor(async () => prisma.monitorAlert.findFirst({ where: { endpointId: revokePc.id, kind: 'CREDENTIAL_ROTATION', state: { not: 'RESOLVED' } } }), 20_000);
  check(aRevoke?.detail?.cause === 'not_staged' && aRevoke.detail.reason === 'no_device_secret' && aRevoke.title === `${revokePc.name}: password not rotated after access was revoked (no device secret)` && aRevoke.detail.revokedAt === kase?.startedAt?.toISOString(), 'it raises: cause not_staged, the reason, the revocation\'s time', J(aRevoke));
  const mRevoke = await waitMail((m) => m.to.includes(noc) && m.subject.includes(revokePc.name), 20_000);
  check(!!mRevoke, 'the NOC is mailed it', J(mRevoke?.subject));
  {
    const views = [];
    for (const a of [aRefuse, aRevoke].filter(Boolean)) views.push((await req('GET', `/monitoring/alerts/${a.id}`, { s: s.ownerA })).text);
    const hay = [J(await rotAlerts()), ...views, ...mailTo(noc).map((m) => `${m.subject}\n${m.text}`)].join('\n');
    const leak = secrets.filter((x) => hay.includes(x));
    check(views.length === 2 && leak.length === 0 && !/PWMARK|SECRETMARK/.test(hay), 'no password, ciphertext, device secret or RustDesk ID in these alerts, their API views or the mail', `${leak.length} leaked`);
  }
  // The installer is re-run (a device secret), then a rotation is staged, as EndpointsService writes them.
  const revStaged = `REVOKE-staged-${sfx}-PWMARK`;
  revokePc.secret = randomBytes(32).toString('base64url');
  secrets.push(revokePc.secret);
  await prisma.rustdeskNode.update({ where: { id: revokePc.rustdeskNode.id }, data: { agentSecretHash: sha(revokePc.secret), pendingPassword: enc(revStaged), pendingPasswordAt: new Date(), rotationRequestedAt: new Date() } });
  const revHeld = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aRevoke?.id ?? '' } }); return /a new password rotation is staged, not yet acknowledged/.test(a?.title ?? '') ? a : null; });
  check(revHeld?.state === 'OPEN', 'a rotation staged after the revocation keeps REVOKE\'s alert open (staged is not done)', J(revHeld));
  r = await confirmAt(revokePc, sha(revStaged));
  check(r.status === 200 && r.data?.confirmed === true, 'REVOKE\'s device acknowledges', msg(r));
  r = await confirmAt(refusePc, sha(refusePc.staged));
  check(r.status === 200 && r.data?.confirmed === true, 'REFUSE\'s device sends the right digest and acknowledges', msg(r));
  for (const [tag, a] of [['REFUSE', aRefuse], ['REVOKE', aRevoke]]) {
    const done = await waitFor(async () => { const x = await prisma.monitorAlert.findUnique({ where: { id: a?.id ?? '' } }); return x?.state === 'RESOLVED' ? x : null; });
    check(/^Cleared: the device acknowledged a new password/.test(done?.resolveNote ?? '') && done.resolvedById === null, `${tag} resolved by the monitor, naming the acknowledgement`, J(done));
  }

  section('0.222: a password the server cannot rotate raises; an attestation with a step-up, audited, ends it');
  const noRotated = (x) => !/\brotated\b/i.test(typeof x === 'string' ? x : J(x));
  r = await req('PATCH', `/users/${member2.id}/suspend`, { s: up.ownerA });
  check([200, 201].includes(r.status), 'owner A suspends the second member LINUX, MANAGED and WIN2 were shown to (the real route)', msg(r));
  const kase2 = await waitFor(async () => prisma.offboardingCase.findFirst({ where: { subjectUserId: member2.id, customerId: A.id }, orderBy: { startedAt: 'desc' } }), 15_000);
  const row2 = (pc) => kase2?.steps?.rotations?.find((x) => x.endpointId === pc.id);
  check(row2(linuxPc)?.notStaged === 'read_only_agent' && row2(msaPc)?.notStaged === 'msa_managed' && !!row2(win2Pc)?.stagedAt && !!row2(linuxPc)?.disclosedAt,
    'revocation rotation records LINUX (Linux) and MANAGED (Managed Secure Access) as not rotatable, with the disclosure time, and stages WIN2 as before', J(kase2?.steps?.rotations));
  const aLinux = await waitFor(async () => prisma.monitorAlert.findFirst({ where: { endpointId: linuxPc.id, kind: 'CREDENTIAL_ROTATION', state: { not: 'RESOLVED' } } }), 20_000);
  const aMsa = await waitFor(async () => prisma.monitorAlert.findFirst({ where: { endpointId: msaPc.id, kind: 'CREDENTIAL_ROTATION', state: { not: 'RESOLVED' } } }), 20_000);
  check(aLinux?.detail?.cause === 'unrotatable' && aLinux.detail.reason === 'read_only_agent' && aLinux.title === `${linuxPc.name}: password must be changed on the device after access was revoked (Linux or macOS)`
      && aLinux.detail.revokedAt === kase2?.startedAt?.toISOString() && /change the password on the device/.test(aLinux.detail.note) && /does not verify/.test(aLinux.detail.note) && aLinux.dedupKey === `rotation:${linuxPc.id}`,
    'LINUX raises: cause unrotatable, it says the server cannot change it and someone must change it on the device', J(aLinux));
  check(aMsa?.detail?.cause === 'unrotatable' && aMsa.detail.reason === 'msa_managed' && aMsa.detail.managedSecureAccess?.stillOpens === 'still_opens' && aMsa.detail.managedSecureAccess.state === 'pending'
      && /As far as the server knows, the disclosed password still opens the device/.test(aMsa.detail.note) && /cannot read the RustDesk password back/.test(aMsa.detail.note),
    'MANAGED raises and states what the server knows: as far as it knows the disclosed password still opens the device, and it cannot read it back', J(aMsa));
  check(noRotated(aLinux) && noRotated(aMsa) && /does not end a session already open/.test(aLinux?.detail?.note ?? ''), 'neither alert says "rotated", and neither claims a session ended');
  await sleep(4000);
  check(!(await prisma.monitorAlert.count({ where: { endpointId: win2Pc.id } })), 'Windows path unchanged: WIN2 is staged and raises no alert');
  const mLinux = await waitMail((m) => m.to.includes(noc) && m.subject.includes(linuxPc.name), 20_000);
  check(!!mLinux && noRotated(`${mLinux.subject}\n${mLinux.text}`), 'the NOC is mailed LINUX\'s alert, which does not say rotated', J(mLinux?.subject));
  {
    const views = [];
    for (const a of [aLinux, aMsa].filter(Boolean)) views.push((await req('GET', `/monitoring/alerts/${a.id}`, { s: s.ownerA })).text);
    const hay = [J(await rotAlerts()), ...views, ...mailTo(noc).map((m) => `${m.subject}\n${m.text}`)].join('\n');
    const leak = secrets.filter((x) => hay.includes(x));
    check(views.length === 2 && leak.length === 0 && !/PWMARK|SECRETMARK/.test(hay), 'no password, ciphertext, device secret or RustDesk ID in these alerts, their API views or the mail', `${leak.length} leaked`);
  }
  r = await req('GET', `/offboarding/${kase2?.id}`, { s: s.ownerA });
  const vLinux = r.data?.rotations?.find((x) => x.endpointId === linuxPc.id);
  const vMsa = r.data?.rotations?.find((x) => x.endpointId === msaPc.id);
  check(r.status === 200 && vLinux?.state === 'not_staged' && vLinux.unrotatable === true && vLinux.canAttest === true && vMsa?.managedSecureAccess?.stillOpens === 'still_opens' && r.data.rotationSummary.awaitingAttestation === 2,
    'the case shows both as to change on the device, attestable, MANAGED with what the server knows', msg(r));
  const attestUrl = (pc) => `/offboarding/${kase2?.id}/rotations/${pc.id}/attest`;
  const attestRows = () => prisma.activityLog.count({ where: { action: 'ENDPOINT_PASSWORD_CHANGE_ATTESTED', resourceId: { in: [linuxPc.id, msaPc.id, win2Pc.id] } } });
  r = await req('POST', attestUrl(linuxPc), { s: s.userA });
  check(r.status === 403, 'a Business User without computers:edit cannot attest (403)', msg(r));
  r = await req('POST', attestUrl(linuxPc), { s: s.userEdit });
  check(r.status === 404, 'a Business User with computers:edit who is not the case\'s owner sees no case (404)', msg(r));
  r = await req('POST', attestUrl(win2Pc), { s: await stepUp(s.ownerA) });
  check(r.status === 409 && r.body?.code === 'NOT_ATTESTABLE', 'WIN2 (Windows, rotated by the server) cannot be attested (409 NOT_ATTESTABLE)', msg(r));
  savedAttest = (await prisma.confirmPolicy.findUnique({ where: { key: 'credential.attest' } })) ?? null;
  r = await req('PUT', '/security/confirm-policy', { s: await stepUp(s.admin), body: { values: { 'credential.attest': 'ask' } } });
  check(r.status === 200, 'the Platform Admin sets "Attesting a password changed on the device" to ask', msg(r));
  r = await req('POST', attestUrl(linuxPc), { s: s.ownerA });
  check(r.status === 403 && r.body?.code === 'STEP_UP_REQUIRED' && r.body?.action === 'credential.attest', 'owner A without a fresh step-up is refused (STEP_UP_REQUIRED, credential.attest)', msg(r));
  check((await attestRows()) === 0 && !(await prisma.offboardingCase.findUnique({ where: { id: kase2?.id ?? '' } }))?.steps?.rotations?.some((x) => x.attestedAt), 'nothing was audited or written by the refused attempts');
  check((await prisma.monitorAlert.findUnique({ where: { id: aLinux?.id ?? '' } }))?.state !== 'RESOLVED', 'LINUX\'s alert is still open');
  const tAttest = new Date(Date.now() - 1000);
  r = await req('POST', attestUrl(linuxPc), { s: await stepUp(s.ownerA) });
  const vAtt = r.data?.rotations?.find((x) => x.endpointId === linuxPc.id);
  check(r.status === 200 && vAtt?.state === 'attested' && vAtt.attestedBy === ownerA.email && /^Changed on the device, attested by /.test(vAtt.status ?? '') && noRotated(vAtt.status) && vAtt.canAttest === false,
    'with a step-up, owner A attests: the case row reads "attested by" them, never rotated', msg(r));
  const attRow = await prisma.activityLog.findFirst({ where: { action: 'ENDPOINT_PASSWORD_CHANGE_ATTESTED', resourceId: linuxPc.id, createdAt: { gte: tAttest } } });
  check(attRow?.actorId === ownerA.id && attRow.metadata?.verifiedByServer === false && attRow.metadata?.attestedBy === ownerA.email && attRow.metadata?.reason === 'read_only_agent' && attRow.metadata?.caseIds?.includes(kase2?.id),
    'audited: ENDPOINT_PASSWORD_CHANGE_ATTESTED, by owner A, verifiedByServer false, naming the case', J({ actorId: attRow?.actorId, metadata: attRow?.metadata }));
  const stored = (await prisma.offboardingCase.findUnique({ where: { id: kase2?.id ?? '' } }))?.steps?.rotations?.find((x) => x.endpointId === linuxPc.id);
  check(stored?.attestedById === ownerA.id && stored.attestedBy === ownerA.email && !!stored.attestedAt && stored.notStaged === 'read_only_agent' && !stored.stagedAt, 'recorded on the offboarding case\'s row (who, when), still not staged', J(stored));
  r = await req('POST', attestUrl(linuxPc), { s: await stepUp(s.ownerA) });
  check(r.status === 409 && r.body?.code === 'ALREADY_ATTESTED', 'a second attestation is refused (409 ALREADY_ATTESTED)', msg(r));
  const okLinux = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aLinux?.id ?? '' } }); return a?.state === 'RESOLVED' ? a : null; });
  check(okLinux?.resolveNote?.startsWith(`Cleared: attested by ${ownerA.email} at `) && /did not change it and cannot verify it/.test(okLinux.resolveNote) && noRotated(okLinux.resolveNote) && okLinux.resolvedById === null,
    'LINUX\'s alert resolves on the attestation: "attested by" owner A, and the server says it did not change or verify it', J(okLinux));
  await sleep(4000);
  check(!(await prisma.monitorAlert.count({ where: { endpointId: linuxPc.id, state: { not: 'RESOLVED' } } })), 'and it is not raised again');
  // MANAGED's agent reports replacing the permanent password (MsaManagedService writes verified, then legacySecuredAt).
  await prisma.msaManagedComputer.update({ where: { endpointId: msaPc.id }, data: { state: 'verified', verifiedAt: new Date(), verifiedById: admin.id, legacySecuredAt: new Date() } });
  const okMsa = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aMsa?.id ?? '' } }); return a?.state === 'RESOLVED' ? a : null; });
  check(/^Cleared: the Managed Secure Access agent reported replacing the permanent password/.test(okMsa?.resolveNote ?? '') && noRotated(okMsa?.resolveNote ?? ''), 'MANAGED\'s alert resolves when its agent reports replacing the permanent password, naming that report', J(okMsa));
  r = await req('GET', `/offboarding/${kase2?.id}`, { s: s.ownerA });
  check(r.data?.rotations?.find((x) => x.endpointId === msaPc.id)?.managedSecureAccess?.stillOpens === 'replaced_reported', 'the case says, as far as the server knows, MANAGED\'s disclosed password no longer opens it', msg(r));

  section('Lifecycle: staged again is not done; the device acknowledging resolves');
  // A rotation is staged for FAIL (as EndpointsService.stagePendingPassword writes it).
  const failStaged = `FAIL-restaged-${sfx}-PWMARK`;
  await prisma.rustdeskNode.update({ where: { id: failPc.rustdeskNode.id }, data: { pendingPassword: enc(failStaged), pendingPasswordAt: new Date(), rotationRequestedAt: new Date(), rotationDeliveredAt: null } });
  const restaged = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aFail.id } }); return /a new rotation is staged/.test(a?.title ?? '') ? a : null; });
  check(restaged?.state === 'OPEN', 'FAIL\'s alert stays open and says a new rotation is staged, not yet acknowledged', J(restaged));
  const confirm = (pc, plain) => req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: pc.rid, sha256: sha(plain), agentSecret: pc.secret } });
  r = await req('POST', '/enrollment/confirm-rotation', { body: { rustdeskId: over.rid, sha256: sha('wrong'), agentSecret: over.secret } });
  check(r.status === 200 && r.data?.confirmed === false, 'a wrong digest is refused and acknowledges nothing', msg(r));
  await sleep(4000);
  check((await prisma.monitorAlert.findUnique({ where: { id: aOver.id } }))?.state === 'OPEN', 'OVER\'s alert is still open after the refused confirmation');
  r = await confirm(over, over.staged);
  check(r.status === 200 && r.data?.confirmed === true, 'OVER\'s device acknowledges (confirm-rotation, with its device secret)', msg(r));
  r = await confirm(failPc, failStaged);
  check(r.status === 200 && r.data?.confirmed === true, 'FAIL\'s device acknowledges', msg(r));
  const okOver = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aOver.id } }); return a?.state === 'RESOLVED' ? a : null; });
  const okFail = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aFail.id } }); return a?.state === 'RESOLVED' ? a : null; });
  check(/^Cleared: the device acknowledged a new password/.test(okOver?.resolveNote ?? '') && okOver.resolvedById === null, 'OVER resolved by the monitor, naming the acknowledgement', J(okOver));
  check(/^Cleared: the device acknowledged a new password/.test(okFail?.resolveNote ?? ''), 'FAIL resolved the same way', J(okFail));
  const resolvedMail = await waitMail((m) => m.to.includes(noc) && /Resolved/.test(m.subject) && m.subject.includes(over.name), 20_000);
  check(!!resolvedMail, 'the NOC is told OVER resolved', resolvedMail?.subject);
  check(!mailTo(noc).some((m) => secrets.concat(failStaged).some((x) => m.text.includes(x))), 'and no mail carries a password');

  section('Removing the monitor closes the rest');
  r = await req('DELETE', `/monitoring/rules/${ruleA.id}`, { s: s.ownerA });
  check(r.status === 200 || r.status === 204, 'owner A removes the monitor', msg(r));
  const closed = await waitFor(async () => { const a = await prisma.monitorAlert.findUnique({ where: { id: aHeld.id } }); return a?.state === 'RESOLVED' ? a : null; });
  check(/^Closed: the monitor no longer applies/.test(closed?.resolveNote ?? ''), 'HELD\'s alert is closed: the monitor no longer applies (never "acknowledged")', J(closed));
  check(!(await prisma.monitorAlert.count({ where: { endpointId: freshPc.id } })) && !(await prisma.monitorAlert.count({ where: { endpointId: bPc.id } })), 'FRESH and BRAVO never had an alert');
}

async function cleanup() {
  await stopApi();
  server.close(); hookServer.close();
  try {
    const ids = created.businesses;
    const eps = created.endpoints;
    const alerts = (await prisma.monitorAlert.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((a) => a.id);
    await prisma.monitorAlertEvent.deleteMany({ where: { alertId: { in: alerts } } });
    await prisma.monitorAlert.deleteMany({ where: { id: { in: alerts } } });
    await prisma.endpointMonitorState.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => undefined);
    await prisma.monitorRule.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.monitorSuppression.deleteMany({ where: { customerId: { in: ids } } }).catch(() => undefined);
    await prisma.monitorNotifyPolicy.deleteMany({ where: { scopeKey: { in: ids.map((i) => `b:${i}`) } } }).catch(() => undefined);
    if (setGlobalPolicy) await prisma.monitorNotifyPolicy.deleteMany({ where: { scopeKey: 'global' } });
    await prisma.rotateAfterUseJob.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.msaManagedComputer.deleteMany({ where: { endpointId: { in: eps } } }).catch(() => undefined);
    if (savedAttest !== undefined) {
      await prisma.confirmPolicy.deleteMany({ where: { key: 'credential.attest' } }).catch(() => undefined);
      if (savedAttest) await prisma.confirmPolicy.create({ data: { key: 'credential.attest', value: savedAttest.value, updatedById: savedAttest.updatedById } }).catch(() => undefined);
    }
    await prisma.offboardingCase.deleteMany({ where: { subjectUserId: { in: created.users } } });
    await prisma.emailRecipient.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.smtpSettings.deleteMany({});
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps } } }).catch((e) => console.error('nodes:', e.message.slice(0, 300)));
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } }).catch((e) => console.error('endpoints:', e.message.slice(0, 300)));
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }).catch((e) => console.error('businesses:', e.message.slice(0, 300)));
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', e.message.slice(0, 300)));
  } catch (e) { console.error('cleanup:', e.message); fail++; failures.push(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    const logs = api?.log ?? '';
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); console.log(`\n── API output (last 6000 characters)\n${logs.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
