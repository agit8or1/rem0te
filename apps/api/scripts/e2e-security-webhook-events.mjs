#!/usr/bin/env node
/**
 * End-to-end proof of 0.134 (Relay, §126) against a scratch API and a
 * loopback receiver:
 *   - resend (sec.webhooks-replay): a delivery that failed after its six
 *     tries is sent again on request — the same event id and the same body
 *     bytes, a fresh signature, `x-rem0te-resend` naming the series; it
 *     needs security:configure and whole-business reach (another business's
 *     webhook or delivery is a 404), never a fresh sign-in, is audited with
 *     ids only, and is recorded with who asked; at most three per delivery;
 *     never a waiting, delivered or cancelled one; refused for a webhook that
 *     is off, deleted or has an unreadable secret, and for a computer that
 *     left the business; an expired delivery resent gets a new 72 hours; a
 *     notifications pause holds a resent delivery exactly as any other; the
 *     database refuses every way back but the recorded one; the route is
 *     rate-limited;
 *   - exception.expiring (sec.webhook-exception-expiring): an open exception
 *     reaching its 3-day threshold is sent, with ids, control, scope, expiry
 *     and threshold and never the reason, while outbound mail is off (the
 *     mail reminder is held, the webhook is not); one that never lived past
 *     the threshold, an ended one and another business's are not sent; a
 *     notifications pause holds it;
 *   - score.band_changed (sec.webhooks-score-events): the score sweep's first
 *     row records no change; a critical failure records posture → critical
 *     and sends it; losing the evidence records → not enough evidence with
 *     direction `unknown`; the history refuses an edit, a non-change and
 *     another business.
 *
 * Ports 4281 (the API: webhook sweep every second, score sweep every 5 s)
 * and 4282 (the receiver); 4283 reserved. Scratch or test database only:
 * the fixtures are written directly, as the Center's services write them.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { createHmac, randomBytes } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SECURITY_WEBHOOK_EVENTS_API_PORT ?? 4281);
const RX_PORT = PORT + 1;
for (const p of [PORT, RX_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'whevents-e2e-password-123';
const DAY = 86_400_000;
const HOUR = 3_600_000;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

// ── The loopback receiver: /flaky fails while `failing` is set ─────────────
const received = [];
let failing = true;
const rx = createServer((q, s) => {
  let b = '';
  q.on('data', (c) => { b += c; });
  q.on('end', () => {
    received.push({ path: q.url, headers: q.headers, body: b, at: Date.now() });
    if (q.url.startsWith('/flaky') && failing) { s.writeHead(503, { 'content-type': 'text/plain' }); return s.end('busy, with a server message the portal must never store'); }
    s.writeHead(200, { 'content-type': 'application/json' }); s.end('{"ok":true}');
  });
});
const RX = (p) => `http://127.0.0.1:${RX_PORT}${p}`;
const at = (p) => received.filter((r) => r.path === p);
async function waitFor(fn, ms = 20_000) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(250); } return null; }
const verify = (secret, r) => {
  const ts = r.headers['x-rem0te-timestamp'];
  const want = `sha256=${createHmac('sha256', secret).update(`${ts}.${r.body}`).digest('hex')}`;
  return r.headers['x-rem0te-signature'] === want && Math.abs(Date.now() / 1000 - Number(ts)) < 300;
};

const env = {
  ...process.env, NODE_ENV: 'test', DATABASE_URL: DB, PORT: String(PORT),
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test',
  SECURITY_WEBHOOK_SWEEP: 'on', SECURITY_WEBHOOK_SWEEP_SECONDS: '1', SECURITY_WEBHOOK_BACKOFF_SCALE: '0.0001',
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
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${(typeof r.body === 'string' ? r.body : J(r.body)).slice(0, 400)}`;
const created = { businesses: [], users: [], pauses: [] };
const refused = async (fn, re) => { try { await fn(); return 'no error'; } catch (e) { return re.test(String(e.message)) ? true : String(e.message).slice(0, 300); } };

async function all() {
  await new Promise((r, j) => { rx.once('error', j); rx.listen(RX_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a Business User and a technician with one device');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WE Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WE Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `we-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'Relay', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('ownera', A, roleOwner);
  const ownerB = await mkUser('ownerb', B, roleOwner);
  const userView = await mkUser('userview', A, roleUser, { capabilities: ['computers:view', 'security:view'] });
  const techSplit = await mkUser('techsplit', null, null);
  const mkEp = async (hostname, customer) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
  const pcA1 = await mkEp(`WE-ALICE-PC-${sfx}`, A);
  const pcA2 = await mkEp(`WE-PC2-${sfx}`, A);
  const pcA3 = await mkEp(`WE-PC3-${sfx}`, A);
  const pcB = await mkEp(`WE-PCB-${sfx}`, B);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['computers:view', 'security:view', 'security:configure'], endpointIds: [pcA1.id] } });
  const CTRL = K.CONTROLS.find((c) => c.platform === 'windows' && !c.critical);
  const CRIT = K.CONTROLS.find((c) => c.platform === 'windows' && c.critical);
  const FP = randomBytes(32).toString('hex');
  const findingEvent = (ep, fromStatus, toStatus) => prisma.securityFindingEvent.create({ data: { endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: CTRL.id, fromStatus, toStatus, fingerprint: FP, checkedAt: new Date() } });
  const setFindings = async (ep, statusOf, ageMs = HOUR) => {
    await prisma.endpointSecurityFinding.deleteMany({ where: { endpointId: ep.id } });
    const t = new Date(Date.now() - ageMs);
    await prisma.endpointSecurityFinding.createMany({
      data: K.CONTROLS.filter((c) => c.platform === 'windows').map((c) => ({
        endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: c.id, category: c.category, severity: c.severity, status: statusOf(c),
        evidence: 'fixture', basis: { fixture: true }, fingerprint: randomBytes(32).toString('hex'), method: c.method, checkedAt: t, statusSince: t,
      })),
    });
  };
  // Every Windows control passing on pcA1 before the API starts: the score sweep's first row for it is Excellent (or close).
  await setFindings(pcA1, () => 'pass');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email),
    userView: await login(userView.email), techSplit: await login(techSplit.email),
  };
  const W = '/security/webhooks';
  const SECRET = `whsec-${randomBytes(12).toString('hex')}`;
  const PATH_TOKEN = `tok${randomBytes(8).toString('hex')}`;
  const upA = await stepUp(s.ownerA);
  const upB = await stepUp(s.ownerB);

  section('Mail is off on this scratch server, and stays off');
  const smtp = await prisma.smtpSettings.findUnique({ where: { id: 'singleton' } });
  check(!smtp || smtp.enabled === false, 'outbound mail is not switched on (so the mail reminders are held)', J(smtp ? { enabled: smtp.enabled } : null));

  // ── Resend ─────────────────────────────────────────────────────────────────
  section('Resend: a delivery that failed after its six tries');
  let r = await req('POST', W, { s: upA, body: { url: RX(`/flaky/${PATH_TOKEN}`), secret: SECRET, events: ['finding.status_changed'], label: 'Flaky PSA' } });
  check(r.status === 201, 'owner A adds a webhook to a receiver that is failing', msg(r));
  const hookF = r.data;
  await findingEvent(pcA2, 'pass', 'fail');
  const failed = await waitFor(async () => prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookF.id, state: 'failed' } }), 40_000);
  check(!!failed && failed.attempts === 6 && failed.series === 0, 'six tries, then failed (series 0)', J(failed && { attempts: failed.attempts, state: failed.state }));
  const firstTries = at(`/flaky/${PATH_TOKEN}`).filter((x) => x.headers['x-rem0te-event-id'] === failed?.id);
  check(firstTries.length === 6 && firstTries.every((x) => x.body === failed.body && !x.headers['x-rem0te-resend']), 'each try sent the stored body, with no resend header');

  r = await req('GET', `${W}/${hookF.id}/deliveries`, { s: s.ownerA });
  const row0 = r.data?.deliveries?.find((x) => x.id === failed?.id);
  check(r.status === 200 && row0?.resendable === true && row0.series === 0 && J(row0.resends) === '[]' && !('body' in row0), 'the delivery list says it may be resent, with no resend yet and no body', msg(r));

  const RS = (hookId, deliveryId) => `${W}/${hookId}/deliveries/${deliveryId}/resend`;
  r = await req('POST', RS(hookF.id, failed.id), { s: s.userView });
  check(r.status === 403, 'a Business User without security:configure: 403', msg(r));
  r = await req('POST', RS(hookF.id, failed.id), { s: s.techSplit });
  check(r.status === 404, 'a technician whose grant names one device: 404 (no whole-business reach)', msg(r));
  r = await req('POST', RS(hookF.id, failed.id), { s: upB });
  check(r.status === 404, 'another business\'s owner: 404', msg(r));
  r = await req('POST', RS(hookF.id, failed.id));
  check(r.status === 401, 'no session: 401', msg(r));
  r = await req('POST', RS(hookF.id, 'not a valid id!'), { s: s.ownerA });
  check(r.status === 404, 'a malformed delivery id: 404', msg(r));

  failing = false;
  r = await req('POST', RS(hookF.id, failed.id), { s: s.ownerA });
  check(r.status === 200 && r.data?.series === 1 && r.data?.eventId === failed.id && r.data?.held === false, 'owner A resends it without a fresh sign-in: series 1, the same event id', msg(r));
  const resendRow = await prisma.securityWebhookResend.findFirst({ where: { deliveryId: failed.id } });
  check(!!resendRow && resendRow.series === 1 && resendRow.previousState === 'failed' && resendRow.previousAttempts === 6 && resendRow.requestedById === ownerA.id && resendRow.previousResult === 'HTTP 503',
    'the series before it is recorded: failed after six tries (HTTP 503), and who asked', J(resendRow));
  const got = await waitFor(() => at(`/flaky/${PATH_TOKEN}`).find((x) => x.headers['x-rem0te-event-id'] === failed.id && x.headers['x-rem0te-resend'] === '1'));
  check(!!got && got.body === failed.body, 'the receiver gets the same event id and the same body bytes, marked as resend 1');
  check(!!got && verify(SECRET, got) && got.headers['x-rem0te-signature'] !== firstTries[0]?.headers['x-rem0te-signature'], 'signed afresh at send time (a new timestamp, a new signature that verifies)');
  check(!!got && got.headers['x-rem0te-attempt'] === '1', 'the new series counts its tries from one');
  const after = await waitFor(async () => { const d = await prisma.securityWebhookDelivery.findUnique({ where: { id: failed.id } }); return d?.state === 'delivered' ? d : null; });
  check(!!after && after.series === 1 && after.attempts === 1 && after.body === failed.body && after.sequence === failed.sequence, 'delivered; the row keeps its body and sequence, series 1 after one try');
  const audit = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_WEBHOOK_RESENT', resourceId: hookF.id }, orderBy: { createdAt: 'desc' } });
  check(!!audit && audit.actorId === ownerA.id && audit.metadata?.deliveryId === failed.id && audit.metadata?.series === 1 && audit.metadata?.previousState === 'failed',
    'audited (SECURITY_WEBHOOK_RESENT) by owner A, with ids', J(audit?.metadata));
  check(!!audit && !J(audit.metadata).includes(SECRET) && !J(audit.metadata).includes(PATH_TOKEN) && !J(audit.metadata).includes('"data"') && !('body' in (audit.metadata ?? {})), 'the audit carries no body, secret or URL');
  r = await req('GET', `${W}/${hookF.id}/deliveries`, { s: s.ownerA });
  const row1 = r.data?.deliveries?.find((x) => x.id === failed.id);
  check(row1?.series === 1 && row1.resends?.length === 1 && row1.resends[0].requestedBy === 'Relay ownera' && row1.resends[0].previousState === 'failed' && row1.resendable === false,
    'the list shows it was resent, by whom, and that a delivered one is not resendable', J(row1));
  r = await req('POST', RS(hookF.id, failed.id), { s: s.ownerA });
  check(r.status === 409 && code(r) === 'DELIVERY_NOT_FINAL', 'a delivered delivery is not resent: DELIVERY_NOT_FINAL', msg(r));

  section('Resend: at most three times');
  // The resend route allows ten a minute per caller: a fresh session (its own address) per section.
  s.ownerA = await login(ownerA.email); s.ownerB = await login(ownerB.email);
  failing = true;
  await findingEvent(pcA2, 'fail', 'pass');
  const d2 = await waitFor(async () => prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookF.id, state: 'failed', id: { not: failed.id } } }), 40_000);
  let limitOk = !!d2;
  for (let i = 1; d2 && i <= 3; i++) {
    r = await req('POST', RS(hookF.id, d2.id), { s: s.ownerA });
    if (r.status !== 200 || r.data?.series !== i) { limitOk = false; break; }
    const back = await waitFor(async () => { const d = await prisma.securityWebhookDelivery.findUnique({ where: { id: d2.id } }); return d?.state === 'failed' && d.series === i ? d : null; }, 40_000);
    if (!back) { limitOk = false; break; }
  }
  check(limitOk, 'three resends of a delivery that keeps failing, each its own series of six tries');
  r = await req('POST', RS(hookF.id, d2?.id ?? 'x'), { s: s.ownerA });
  check(r.status === 409 && code(r) === 'RESEND_LIMIT', 'the fourth is refused: RESEND_LIMIT', msg(r));
  check(d2 && await prisma.securityWebhookResend.count({ where: { deliveryId: d2.id } }) === 3, 'three resend records, one per series');
  failing = false;

  section('Resend: an expired delivery gets a new 72 hours');
  // The resend route allows ten a minute per caller: a fresh session (its own address) per section.
  s.ownerA = await login(ownerA.email); s.ownerB = await login(ownerB.email);
  const insertDelivery = async (hook, extra) => {
    const id = randomBytes(16).toString('hex');
    await prisma.securityWebhookDelivery.create({ data: {
      id, webhookId: hook.id, tenantId: tenant.id, customerId: hook.customerId, type: 'finding.status_changed', sequence: 900_000 + ((Math.random() * 90_000) | 0),
      sourceKey: `finding:${randomBytes(8).toString('hex')}`, body: J({ id, type: 'finding.status_changed', version: 1, sequence: 1, data: {} }), ...extra,
    } });
    return id;
  };
  const oldId = await insertDelivery(hookF, { createdAt: new Date(Date.now() - 73 * HOUR), nextAttemptAt: new Date(Date.now() + 365 * DAY) });
  const exp = await waitFor(async () => (await prisma.securityWebhookDelivery.findUnique({ where: { id: oldId } }))?.state === 'expired');
  check(!!exp, 'queued 73 hours ago: expired unsent');
  r = await req('POST', RS(hookF.id, oldId), { s: s.ownerA });
  check(r.status === 200 && r.data?.series === 1, 'an expired delivery may be resent', msg(r));
  const expDone = await waitFor(async () => (await prisma.securityWebhookDelivery.findUnique({ where: { id: oldId } }))?.state === 'delivered');
  check(!!expDone && !!at(`/flaky/${PATH_TOKEN}`).find((x) => x.headers['x-rem0te-event-id'] === oldId), 'delivered: its expiry counts from the resend, not from when it was first queued');
  const oldRec = await prisma.securityWebhookResend.findFirst({ where: { deliveryId: oldId } });
  check(oldRec?.previousState === 'expired', 'the record says the earlier series expired');

  section('Resend: what is never resent');
  // The resend route allows ten a minute per caller: a fresh session (its own address) per section.
  s.ownerA = await login(ownerA.email); s.ownerB = await login(ownerB.email);
  const cancelledId = await insertDelivery(hookF, { state: 'cancelled', finishedAt: new Date(), lastResult: 'DISABLED' });
  r = await req('POST', RS(hookF.id, cancelledId), { s: s.ownerA });
  check(r.status === 409 && code(r) === 'DELIVERY_CANCELLED', 'a cancelled delivery: DELIVERY_CANCELLED', msg(r));
  const pendingId = await insertDelivery(hookF, { nextAttemptAt: new Date(Date.now() + 365 * DAY) });
  r = await req('POST', RS(hookF.id, pendingId), { s: s.ownerA });
  check(r.status === 409 && code(r) === 'DELIVERY_NOT_FINAL', 'a waiting delivery: DELIVERY_NOT_FINAL', msg(r));
  const tooOldId = await insertDelivery(hookF, { state: 'failed', attempts: 6, finishedAt: new Date(), createdAt: new Date(Date.now() - 31 * DAY) });
  r = await req('POST', RS(hookF.id, tooOldId), { s: s.ownerA });
  check(r.status === 409 && code(r) === 'DELIVERY_TOO_OLD', 'queued more than 30 days ago: DELIVERY_TOO_OLD', msg(r));

  // A second webhook of B, for the cross-business delivery id and the off / deleted / secret refusals.
  r = await req('POST', W, { s: upB, body: { url: RX(`/b/${PATH_TOKEN}`), secret: `${SECRET}-b`, events: ['finding.status_changed'] } });
  const hookB = r.data;
  const bFailed = await insertDelivery(hookB, { state: 'failed', attempts: 6, finishedAt: new Date() });
  r = await req('POST', RS(hookF.id, bFailed), { s: s.ownerA });
  check(r.status === 404, 'another business\'s delivery id under one\'s own webhook: 404', msg(r));
  r = await req('POST', RS(hookB.id, bFailed), { s: s.ownerA });
  check(r.status === 404, 'another business\'s webhook: 404', msg(r));
  r = await req('POST', RS(hookB.id, failed.id), { s: s.ownerB });
  check(r.status === 404, 'owner B naming A\'s delivery under B\'s webhook: 404', msg(r));

  const failedF = await insertDelivery(hookF, { state: 'failed', attempts: 6, finishedAt: new Date() });
  r = await req('PATCH', `${W}/${hookF.id}`, { s: s.ownerA, body: { enabled: false } });
  check(r.status === 200 && r.data?.enabled === false, 'owner A switches the webhook off (never asks)', msg(r));
  r = await req('POST', RS(hookF.id, failedF), { s: s.ownerA });
  check(r.status === 409 && code(r) === 'WEBHOOK_DISABLED', 'a webhook that is off: WEBHOOK_DISABLED', msg(r));
  r = await req('PATCH', `${W}/${hookF.id}`, { s: upA, body: { enabled: true } });
  check(r.status === 200 && r.data?.enabled === true, 'switched back on (with a fresh sign-in, as any change)', msg(r));

  const hookBRow = await prisma.securityWebhook.findUnique({ where: { id: hookB.id } });
  await prisma.securityWebhook.update({ where: { id: hookB.id }, data: { secretEnc: `${randomBytes(12).toString('hex')}:${randomBytes(16).toString('hex')}:${randomBytes(20).toString('hex')}` } });
  r = await req('POST', RS(hookB.id, bFailed), { s: s.ownerB });
  check(r.status === 409 && code(r) === 'SECRET_UNREADABLE', 'a secret this server cannot open: SECRET_UNREADABLE', msg(r));
  await prisma.securityWebhook.update({ where: { id: hookB.id }, data: { secretEnc: hookBRow.secretEnc } });
  r = await req('DELETE', `${W}/${hookB.id}`, { s: s.ownerB });
  check(r.status === 200 || r.status === 204, 'owner B deletes its webhook', msg(r));
  r = await req('POST', RS(hookB.id, bFailed), { s: s.ownerB });
  check(r.status === 409 && code(r) === 'WEBHOOK_DELETED', 'a deleted webhook: WEBHOOK_DELETED', msg(r));
  check(await prisma.securityWebhookResend.count({ where: { deliveryId: { in: [cancelledId, pendingId, tooOldId, bFailed, failedF] } } }) === 0, 'nothing refused left a resend record');

  section('Resend: a notifications pause holds it exactly as any delivery');
  // The resend route allows ten a minute per caller: a fresh session (its own address) per section.
  s.ownerA = await login(ownerA.email); s.ownerB = await login(ownerB.email);
  const pause = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['notifications'], reason: 'e2e resend pause', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(pause.id);
  r = await req('POST', RS(hookF.id, failedF), { s: s.ownerA });
  check(r.status === 200 && r.data?.held === true, 'resend under a pause is queued, and the answer says a pause holds it', msg(r));
  await sleep(3500);
  const heldRow = await prisma.securityWebhookDelivery.findUnique({ where: { id: failedF } });
  check(heldRow?.state === 'pending' && heldRow.attempts === 0 && !at(`/flaky/${PATH_TOKEN}`).some((x) => x.headers['x-rem0te-event-id'] === failedF), 'held: not tried, no try spent', J({ state: heldRow?.state, attempts: heldRow?.attempts }));
  await prisma.containmentPause.update({ where: { id: pause.id }, data: { clearedAt: new Date(), clearReason: 'e2e' } });
  check(!!(await waitFor(async () => (await prisma.securityWebhookDelivery.findUnique({ where: { id: failedF } }))?.state === 'delivered')), 'lifting the pause sends it');

  section('Resend: a computer that left the business');
  // The resend route allows ten a minute per caller: a fresh session (its own address) per section.
  s.ownerA = await login(ownerA.email); s.ownerB = await login(ownerB.email);
  failing = true;
  await findingEvent(pcA3, 'pass', 'fail');
  const d3 = await waitFor(async () => prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookF.id, endpointId: pcA3.id, state: 'failed' } }), 40_000);
  failing = false;
  await prisma.endpoint.update({ where: { id: pcA3.id }, data: { customerId: B.id } });
  r = await req('POST', RS(hookF.id, d3?.id ?? 'x'), { s: s.ownerA });
  check(!!d3 && r.status === 409 && code(r) === 'COMPUTER_MOVED', 'its event is not resent to the old business: COMPUTER_MOVED', msg(r));

  section('Resend: the database refuses every way back but the recorded one');
  const dbFailed = await insertDelivery(hookF, { state: 'failed', attempts: 6, finishedAt: new Date() });
  let x = await refused(() => prisma.securityWebhookDelivery.update({ where: { id: dbFailed }, data: { state: 'pending', finishedAt: null, attempts: 0, series: 1, seriesStartedAt: new Date() } }), /stays finished/);
  check(x === true, 'failed → pending without a resend record is refused', x);
  x = await refused(() => prisma.securityWebhookResend.create({ data: { id: randomBytes(16).toString('hex'), deliveryId: dbFailed, webhookId: hookF.id, tenantId: tenant.id, customerId: A.id, series: 2, requestedById: ownerA.id, previousState: 'failed', previousAttempts: 6, previousFinishedAt: new Date() } }), /not a final delivery/);
  check(x === true, 'a resend record skipping a series is refused', x);
  x = await refused(() => prisma.securityWebhookResend.create({ data: { id: randomBytes(16).toString('hex'), deliveryId: dbFailed, webhookId: hookF.id, tenantId: tenant.id, customerId: B.id, series: 1, requestedById: ownerA.id, previousState: 'failed', previousAttempts: 6, previousFinishedAt: new Date() } }), /not a final delivery/);
  check(x === true, 'a resend record for another business is refused', x);
  x = await refused(() => prisma.securityWebhookResend.update({ where: { id: resendRow.id }, data: { requestedById: ownerB.id } }), /never edited/);
  check(x === true, 'a resend record is never edited', x);
  x = await refused(() => prisma.securityWebhookResend.delete({ where: { id: resendRow.id } }), /kept as history/);
  check(x === true, 'nor deleted while its business exists', x);
  x = await refused(() => prisma.securityWebhookDelivery.update({ where: { id: pendingId }, data: { series: 1, seriesStartedAt: new Date() } }), /starts only with a resend/);
  check(x === true, 'a series never moves by itself', x);
  x = await refused(() => prisma.securityWebhookDelivery.update({ where: { id: failed.id }, data: { body: '{"id":"forged"}' } }), /never changed/);
  check(x === true, 'the body of a resent delivery is still never changed', x);

  // ── exception.expiring ────────────────────────────────────────────────────
  section('exception.expiring: sent at the threshold, while outbound mail is off');
  r = await req('POST', W, { s: upA, body: { url: RX(`/exp/${PATH_TOKEN}`), secret: SECRET, events: ['exception.expiring', 'exception.granted'] } });
  check(r.status === 201 && J(r.data?.events) === J(['exception.granted', 'exception.expiring']), 'a webhook may subscribe to exception.expiring', msg(r));
  const hookE = r.data;
  r = await req('POST', W, { s: upB, body: { url: RX(`/expb/${PATH_TOKEN}`), secret: SECRET, events: ['exception.expiring'] } });
  const hookEB = r.data;
  await sleep(1200);
  // Its 3-day moment two seconds from now; granted ten days ago, so it lived past every threshold.
  // One open exception per customer, control and scope (0115): each fixture names its own control.
  const EXC_CTRLS = K.CONTROLS.filter((c) => c.platform === 'windows' && !c.critical);
  let excN = 0;
  const mkExc = (customer, owner, createdAt, expiresAt, extra = {}) => prisma.securityException.create({ data: {
    id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: customer.id, controlId: EXC_CTRLS[excN++ % EXC_CTRLS.length].id, scopeKind: 'customer', endpointId: null,
    fingerprint: FP, reason: `secret reason ${sfx}`, createdById: owner.id, createdAt, expiresAt, ...extra,
  } });
  const soon = Date.now() + 3 * DAY + 2500;
  const excA = await mkExc(A, ownerA, new Date(Date.now() - 10 * DAY), new Date(soon));
  const shortExc = await mkExc(A, ownerA, new Date(Date.now() - 1000), new Date(Date.now() + 2.5 * DAY));
  const endedExc = await mkExc(A, ownerA, new Date(Date.now() - 10 * DAY), new Date(soon + 500));
  await prisma.securityException.update({ where: { id: endedExc.id }, data: { endedAt: new Date(), endReason: 'revoked', endedById: ownerA.id } });
  const excB = await mkExc(B, ownerB, new Date(Date.now() - 10 * DAY), new Date(soon + 900));
  const expGot = await waitFor(() => at(`/exp/${PATH_TOKEN}`).find((x) => x.headers['x-rem0te-event'] === 'exception.expiring'), 25_000);
  const expBody = expGot ? JSON.parse(expGot.body) : null;
  check(!!expGot && verify(SECRET, expGot), 'the 3-day moment is sent to its own business\'s webhook, signed');
  check(!!expBody && J(Object.keys(expBody.data)) === J(['exception_id', 'control_id', 'scope', 'device_id', 'group_id', 'expires_at', 'threshold_days'])
    && expBody.data.exception_id === excA.id && expBody.data.threshold_days === 3 && expBody.data.scope === 'customer' && expBody.data.control_id === excA.controlId,
    'ids, control, scope, expiry and the threshold', J(expBody?.data));
  check(!!expGot && !expGot.body.includes('secret reason') && !expGot.body.includes(ownerA.id) && !expGot.body.includes(FP), 'never the reason, who granted it or the fingerprint');
  check(!!expBody && Math.abs(Date.parse(expBody.occurred_at) - (soon - 3 * DAY)) < 1000, 'occurred_at is the threshold moment itself', expBody?.occurred_at);
  check(await prisma.securityExceptionReminder.count({ where: { exceptionId: excA.id } }) === 0, 'mail is off, so the mail reminder is held (nothing claimed) — the webhook did not wait for it');
  const bGot = await waitFor(() => at(`/expb/${PATH_TOKEN}`).find((x) => JSON.parse(x.body).data?.exception_id === excB.id), 15_000);
  check(!!bGot && !at(`/exp/${PATH_TOKEN}`).some((x) => x.body.includes(excB.id)) && !at(`/expb/${PATH_TOKEN}`).some((x) => x.body.includes(excA.id)), 'each business\'s webhook gets only its own exceptions');
  await sleep(3000);
  check(!at(`/exp/${PATH_TOKEN}`).some((x) => x.body.includes(shortExc.id) && x.headers['x-rem0te-event'] === 'exception.expiring'), 'an exception that never lived past a threshold is not sent for it');
  check(!at(`/exp/${PATH_TOKEN}`).some((x) => x.body.includes(endedExc.id) && x.headers['x-rem0te-event'] === 'exception.expiring'), 'an ended exception is not sent');
  check(at(`/exp/${PATH_TOKEN}`).filter((x) => x.body.includes(excA.id) && x.headers['x-rem0te-event'] === 'exception.expiring').length === 1, 'sent once (the outbox marks the moment seen)');

  section('exception.expiring: a notifications pause holds it');
  const p2 = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['notifications'], reason: 'e2e expiring pause', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(p2.id);
  const soon2 = Date.now() + DAY + 1500;
  const excA2 = await mkExc(A, ownerA, new Date(Date.now() - 10 * DAY), new Date(soon2));
  const queued2 = await waitFor(async () => prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookE.id, type: 'exception.expiring', sourceKey: `exception_expiring:${excA2.id}-1` } }), 15_000);
  await sleep(2000);
  const q2 = queued2 ? await prisma.securityWebhookDelivery.findUnique({ where: { id: queued2.id } }) : null;
  check(!!q2 && q2.state === 'pending' && q2.attempts === 0 && !at(`/exp/${PATH_TOKEN}`).some((x) => x.body.includes(excA2.id)), 'the 1-day moment is queued and held: not tried, no try spent', J(q2 && { state: q2.state, attempts: q2.attempts }));
  await prisma.containmentPause.update({ where: { id: p2.id }, data: { clearedAt: new Date(), clearReason: 'e2e' } });
  const sent2 = await waitFor(() => at(`/exp/${PATH_TOKEN}`).find((x) => x.body.includes(excA2.id)));
  check(!!sent2 && JSON.parse(sent2.body).data.threshold_days === 1, 'lifting the pause sends it (threshold 1)');

  // ── score.band_changed ────────────────────────────────────────────────────
  section('score.band_changed: recorded at the score sweep\'s daily upsert');
  r = await req('POST', W, { s: upA, body: { url: RX(`/score/${PATH_TOKEN}`), secret: SECRET, events: ['score.band_changed'] } });
  check(r.status === 201, 'a webhook may subscribe to score.band_changed', msg(r));
  const firstRow = await waitFor(async () => prisma.endpointScoreDaily.findFirst({ where: { endpointId: pcA1.id } }), 30_000);
  check(!!firstRow && firstRow.postureBand !== null, 'the score sweep wrote pcA1\'s first row, with a posture band', J(firstRow && { posture: firstRow.postureBand, health: firstRow.healthBand }));
  await sleep(1500);
  check(await prisma.securityScoreBandChange.count({ where: { endpointId: pcA1.id } }) === 0, 'a first row is not a change: nothing recorded');
  const reSnapshot = async () => {
    const before = (await prisma.endpointScoreDaily.findFirst({ where: { endpointId: pcA1.id } }))?.computedAt?.getTime() ?? 0;
    // Today's row (the only one the trigger lets anything write), aged past the six-hour refresh, so the next pass recomputes it.
    await prisma.endpointScoreDaily.updateMany({ where: { endpointId: pcA1.id }, data: { computedAt: new Date(Date.now() - 7 * HOUR) } });
    return waitFor(async () => { const x = await prisma.endpointScoreDaily.findFirst({ where: { endpointId: pcA1.id } }); return x && x.computedAt.getTime() > before ? x : null; }, 30_000);
  };
  const healthBefore = firstRow?.healthBand ?? null;
  // A critical control failing caps the posture score in the Critical band.
  await prisma.endpointSecurityFinding.updateMany({ where: { endpointId: pcA1.id, controlId: CRIT.id }, data: { status: 'fail' } });
  const second = await reSnapshot();
  const ch1 = await prisma.securityScoreBandChange.findFirst({ where: { endpointId: pcA1.id, score: 'posture' }, orderBy: { at: 'desc' } });
  check(!!second && second.postureBand === 'critical' && !!ch1 && ch1.fromBand === firstRow.postureBand && ch1.toBand === 'critical' && ch1.customerId === A.id,
    'a critical failure: posture → critical, recorded with the band before it', J(ch1));
  const scoreGot = await waitFor(() => at(`/score/${PATH_TOKEN}`).find((x) => JSON.parse(x.body).data?.to_band === 'critical'));
  const sb = scoreGot ? JSON.parse(scoreGot.body) : null;
  check(!!sb && verify(SECRET, scoreGot) && J(Object.keys(sb.data)) === J(['device_id', 'score', 'from_band', 'to_band', 'direction', 'scores_version', 'changed_at'])
    && sb.data.device_id === pcA1.id && sb.data.score === 'posture' && sb.data.direction === 'worse' && sb.type === 'score.band_changed',
    'sent: ids and closed values only, direction worse', J(sb?.data));
  check(!!scoreGot && !scoreGot.body.includes(pcA1.hostname) && !/"posture_score"|"coverage"|"score":\d/.test(scoreGot.body), 'never the hostname, the score number or the coverage');

  // Every finding older than its freshness limit: no number any more.
  await setFindings(pcA1, (c) => (c.id === CRIT.id ? 'fail' : 'pass'), 30 * DAY);
  const third = await reSnapshot();
  const ch2 = await prisma.securityScoreBandChange.findFirst({ where: { endpointId: pcA1.id, score: 'posture', fromBand: 'critical' } });
  check(!!third && third.postureBand === null && !!ch2 && ch2.toBand === null, 'stale evidence: critical → not enough evidence, recorded as null (its own band)', J(ch2));
  const neeGot = await waitFor(() => at(`/score/${PATH_TOKEN}`).find((x) => JSON.parse(x.body).data?.to_band === 'not_enough_evidence'));
  check(!!neeGot && JSON.parse(neeGot.body).data.direction === 'unknown' && JSON.parse(neeGot.body).data.from_band === 'critical', 'sent as not_enough_evidence with direction unknown: never a pass, never a drop that pretends certainty');
  const healthMoves = await prisma.securityScoreBandChange.count({ where: { endpointId: pcA1.id, score: 'health' } });
  const healthNow = third?.healthBand ?? null;
  check(healthBefore === healthNow ? healthMoves === 0 : healthMoves >= 1, 'the health band is recorded only when it moved', J({ healthBefore, healthNow, healthMoves }));

  section('score.band_changed: the history refuses what the sweep never does');
  x = await refused(() => prisma.securityScoreBandChange.update({ where: { id: ch1.id }, data: { toBand: 'good' } }), /never edited/);
  check(x === true, 'a band change is never edited', x);
  x = await refused(() => prisma.securityScoreBandChange.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pcA1.id, tenantId: tenant.id, customerId: A.id, score: 'posture', fromBand: 'good', toBand: 'good', scoresVersion: 1 } }), /SecurityScoreBandChange_change|check constraint/i);
  check(x === true, 'the same band twice is not a change', x);
  x = await refused(() => prisma.securityScoreBandChange.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pcA1.id, tenantId: tenant.id, customerId: B.id, score: 'posture', fromBand: 'good', toBand: 'poor', scoresVersion: 1 } }), /not a computer of business/);
  check(x === true, 'a change for another business than the computer\'s is refused', x);
  x = await refused(() => prisma.securityScoreBandChange.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pcA1.id, tenantId: tenant.id, customerId: A.id, score: 'overall', fromBand: 'good', toBand: 'poor', scoresVersion: 1 } }), /SecurityScoreBandChange_score|check constraint/i);
  check(x === true, 'only posture and health', x);
  check(!at(`/score/${PATH_TOKEN}`).some((x) => JSON.parse(x.body).business_id !== A.id), 'every band event went to its own business only');

  section('The route is rate-limited, and nothing secret anywhere');
  const burst = [];
  for (let i = 0; i < 14; i++) burst.push((await req('POST', RS(hookF.id, cancelledId), { s: s.ownerA })).status);
  check(burst.includes(429), 'resending is rate-limited (429 within a burst)', burst.join(','));
  check(!responses.some((t) => t.includes(SECRET) || t.includes(PATH_TOKEN)), 'no response carried a secret or a URL path');
  check(!api.log.includes(SECRET) && !api.log.includes(PATH_TOKEN) && !api.log.includes('secret reason'), 'the API logged no secret, URL path or reason');
}

async function cleanup() {
  await stopApi();
  try { rx.close(); } catch { /* closed */ }
  try {
    if (created.pauses.length) await prisma.containmentPause.updateMany({ where: { id: { in: created.pauses }, clearedAt: null }, data: { clearedAt: new Date(), clearReason: 'e2e cleanup' } });
    await prisma.securityWebhookScan.deleteMany({});
    await prisma.securityFindingEvent.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.endpointSecurityFinding.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.containmentPause.deleteMany({ where: { id: { in: created.pauses } } }).catch(() => undefined);
    // Deleting a customer takes its webhooks, deliveries, resend records and exceptions with it; a computer its band history.
    await prisma.endpoint.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (api?.log) console.error(api.log.slice(-3000)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); if (api?.log) console.log(`\n── API output (last 6000 characters)\n${api.log.slice(-6000)}`); process.exit(1); }
    process.exit(0);
  });
