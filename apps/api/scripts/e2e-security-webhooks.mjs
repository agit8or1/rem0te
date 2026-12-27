#!/usr/bin/env node
/**
 * End-to-end proof of security event webhooks (v0.132, sec.webhooks, §124),
 * against a scratch API and a loopback receiver:
 *   - off by default: a fresh database has no webhook, and history written
 *     before one exists is never sent;
 *   - who: security:configure and reach over the whole business (a Business
 *     User without it 403, a technician whose grant names one device
 *     SCOPE_TOO_WIDE, another business's webhook or customer 404, no session
 *     401);
 *   - the destination: a public HTTPS name only (http, localhost, an IP
 *     literal, user info refused), a 16–256 character secret, the closed
 *     event list; creating and changing need a fresh sign-in
 *     (security.webhook); switching off, deleting and testing never do;
 *     nothing returns the URL or the secret, and the audit rows carry the
 *     host only;
 *   - delivery: a finding that starts failing reaches its own business's
 *     webhook, signed (HMAC-SHA256 over "<timestamp>.<body>", verified
 *     here), with ids and listed values only (no fingerprint, evidence,
 *     reason or name); another business's event never does; exception
 *     granted and ended and policy drift arrive; pass ↔ unknown churn is not
 *     sent; the sequence increases;
 *   - retries: a 500 is tried again with backoff (the same event id and
 *     body, a new signature), then failed after six tries; a redirect is
 *     refused and never followed;
 *   - containment: an `integration` or a `notifications` pause holds every
 *     delivery (no try spent) and refuses Send test; lifting it sends;
 *   - disabling cancels what was waiting and events while off are never
 *     sent; a new URL needs a new secret; the queue cap counts what it
 *     drops; a delivery older than 72 hours expires unsent; a computer that
 *     moves business takes no queued event with it; deleting keeps the row
 *     and its log, drops the URL and the secret, and the row cannot be
 *     deleted from the database.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-webhooks.mjs
 *
 * Port 4261 (the API) and 4262 (the receiver); 4263 is reserved for this
 * suite. SECURITY_WEBHOOK_SWEEP is on, every second, with the backoff
 * shortened (NODE_ENV=test only). History rows are written the way the
 * Center's services write them.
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
const PORT = Number(process.env.SECURITY_WEBHOOKS_API_PORT ?? 4261);
const RX_PORT = PORT + 1;
for (const p of [PORT, RX_PORT]) if ([3000, 3001, 4000, 4001, 443].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const require = createRequire(import.meta.url);
const K = require(path.join(dist, 'security-center', 'controls.js'));
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'secwebhooks-e2e-password-123';
const DAY = 86_400_000;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const J = (x) => JSON.stringify(x);

// ── The loopback receiver ───────────────────────────────────────────────────
const received = [];
let redirectFollowed = 0;
const rx = createServer((q, s) => {
  let b = '';
  q.on('data', (c) => { b += c; });
  q.on('end', () => {
    if (q.url.startsWith('/followed')) { redirectFollowed++; s.writeHead(200); return s.end('{}'); }
    received.push({ path: q.url, headers: q.headers, body: b, at: Date.now() });
    if (q.url.startsWith('/fail')) { s.writeHead(500, { 'content-type': 'text/plain' }); return s.end('internal error with a long server message the portal must never store'); }
    if (q.url.startsWith('/redirect')) { s.writeHead(302, { location: `http://127.0.0.1:${RX_PORT}/followed` }); return s.end(); }
    s.writeHead(200, { 'content-type': 'application/json' }); s.end('{"ok":true}');
  });
});
const RX = (p) => `http://127.0.0.1:${RX_PORT}${p}`;
const at = (p) => received.filter((r) => r.path === p);
async function waitFor(fn, ms = 15_000) { const end = Date.now() + ms; while (Date.now() < end) { const v = await fn(); if (v) return v; await sleep(200); } return null; }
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
  MONITOR_SWEEP: 'off', AUDIT_SEALER: 'off', SNAPSHOT_SWEEP: 'off', SECURITY_SWEEP: 'off', SCORE_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  AGENT_AUTO_UPDATE: 'off', STALE_SWEEP: 'off', METRIC_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off',
};
let api = null;
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const responses = [];
async function req(method, p, { s, business, body } = {}) {
  await sleep(40);
  const h = { 'x-forwarded-for': s?.ip ?? ip(), 'content-type': 'application/json' };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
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

  section('Off by default');
  check(await prisma.securityWebhook.count() === 0, 'a fresh database has no security webhook (the migration creates none)');

  section('Fixtures (synthetic): two businesses, owners, a Business User and technicians');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WH Acme ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `WH Bravo ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `wh-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'WH', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', B, roleOwner);
  const userView = await mkUser('user-view', A, roleUser, { capabilities: ['computers:view', 'computers:edit', 'security:view'] });
  const techSplit = await mkUser('tech-split', null, null);
  const techWhole = await mkUser('tech-whole', null, null);
  const mkEp = async (hostname, customer) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: customer.id, name: hostname, hostname, platform: 'Windows 11 Pro', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION' } });
  const pcA1 = await mkEp(`WH-ALICE-PC-${sfx}`, A);
  const pcA2 = await mkEp(`WH-PC2-${sfx}`, A);
  const pcB = await mkEp(`WH-PCB-${sfx}`, B);
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techSplit.id, capabilities: ['computers:view', 'security:view', 'security:configure'], endpointIds: [pcA1.id] } });
  await prisma.technicianAssignment.create({ data: { tenantId: tenant.id, customerId: A.id, userId: techWhole.id, capabilities: ['computers:view', 'security:view', 'security:configure'] } });
  const CTRL = K.CONTROLS.find((c) => c.platform === 'windows' && !c.critical);
  const FP = randomBytes(32).toString('hex');
  const findingEvent = (ep, fromStatus, toStatus) => prisma.securityFindingEvent.create({ data: { endpointId: ep.id, tenantId: ep.tenantId, customerId: ep.customerId, controlId: CTRL.id, fromStatus, toStatus, fingerprint: FP, checkedAt: new Date() } });

  // History written before any webhook exists is never sent.
  await findingEvent(pcA1, 'pass', 'fail');

  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  await waitUp();
  const s = {
    admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email),
    userView: await login(userView.email), techSplit: await login(techSplit.email), techWhole: await login(techWhole.email),
  };
  const W = '/security/webhooks';
  const SECRET = `whsec-${randomBytes(12).toString('hex')}`;
  const PATH_TOKEN = `tok${randomBytes(8).toString('hex')}`;

  section('Who may manage one');
  let r = await req('GET', W, { s: s.userView });
  check(r.status === 403, 'a Business User with security:view but not security:configure: 403', msg(r));
  r = await req('POST', W, { s: await stepUp(s.userView), body: { url: RX('/ok'), secret: SECRET, events: ['finding.status_changed'] } });
  check(r.status === 403, '…and cannot create one', msg(r));
  r = await req('GET', W, { s: s.techSplit, business: A.id });
  check(r.status === 403 && code(r) === 'SCOPE_TOO_WIDE', 'a technician whose grant names one device: SCOPE_TOO_WIDE', msg(r));
  r = await req('GET', `${W}?customerId=${B.id}`, { s: s.ownerA });
  check(r.status === 404, 'owner A naming business B: 404', msg(r));
  r = await req('GET', W);
  check(r.status === 401, 'no session: 401', msg(r));
  r = await req('GET', W, { s: s.ownerA });
  check(r.status === 200 && r.data.webhooks.length === 0 && r.data.events.length === 8, 'owner A: none yet, and the eight events offered (0.134 added exception.expiring and score.band_changed, 0.136 kev.exposure_changed, 0.156 remediation.closed)', msg(r));

  section('The destination and the fresh sign-in');
  const upA = await stepUp(s.ownerA);
  const good = { url: RX(`/ok/${PATH_TOKEN}`), secret: SECRET, events: ['finding.status_changed', 'exception.granted', 'exception.ended', 'policy.drift'], label: 'Halo PSA' };
  for (const [url, why] of [['http://psa.example.com/hook', 'plain http'], ['https://localhost/hook', 'localhost'], ['https://10.1.2.3/hook', 'an IP literal'], ['https://user:pw@psa.example.com/hook', 'user info'], ['https://psa.internal/hook', 'an internal name'], ['http://127.0.0.2:4262/x', 'loopback other than the test address']]) {
    r = await req('POST', W, { s: upA, body: { ...good, url } });
    check(r.status === 400 && code(r) === 'INVALID_URL', `refused: ${why}`, msg(r));
  }
  r = await req('POST', W, { s: upA, body: { ...good, secret: 'short' } });
  check(r.status === 400 && code(r) === 'INVALID_SECRET', 'a secret under 16 characters is refused', msg(r));
  r = await req('POST', W, { s: upA, body: { ...good, events: ['webhook.test'] } });
  check(r.status === 400 && code(r) === 'INVALID_EVENTS', 'the test event cannot be subscribed to', msg(r));
  r = await req('POST', W, { s: upA, body: { ...good, events: [] } });
  check(r.status === 400 && code(r) === 'INVALID_EVENTS', 'no event is refused', msg(r));
  r = await req('POST', W, { s: upA, body: { ...good, extra: 1 } });
  check(r.status === 400, 'an unknown field is refused', msg(r));
  r = await req('POST', W, { s: s.ownerA, body: good });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'creating without a fresh sign-in: STEP_UP_REQUIRED (security.webhook)', msg(r));
  check(await prisma.securityWebhook.count({ where: { customerId: A.id } }) === 0 && await prisma.activityLog.count({ where: { action: 'SECURITY_WEBHOOK_CREATED', customerId: A.id } }) === 0, 'a refused create writes nothing and audits nothing');
  r = await req('POST', W, { s: upA, body: good });
  const hookA = r.data;
  check(r.status === 201 && hookA?.host === `127.0.0.1:${RX_PORT}` && hookA.signed === true && hookA.enabled === true, 'owner A creates one, signed and on', msg(r));
  check(!r.text.includes(PATH_TOKEN) && !r.text.includes(SECRET) && !('url' in hookA) && !('secretEnc' in hookA), 'the answer carries the host, never the URL or the secret', r.text.slice(0, 300));
  const rowA = await prisma.securityWebhook.findUnique({ where: { id: hookA.id } });
  check(!!rowA.secretEnc && !rowA.secretEnc.includes(SECRET) && /^[0-9a-f]{24}:[0-9a-f]{32}:[0-9a-f]+$/.test(rowA.secretEnc), 'the secret is stored sealed');
  const aud = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_WEBHOOK_CREATED', resourceId: hookA.id } });
  check(aud?.actorId === ownerA.id && aud.metadata.host === hookA.host && !J(aud.metadata).includes(PATH_TOKEN) && !J(aud.metadata).includes(SECRET) && !J(aud.metadata).includes('Halo'),
    'audited (SECURITY_WEBHOOK_CREATED): ids, host and events; never the URL path, the secret or the label', J(aud?.metadata));
  r = await req('GET', W, { s: s.ownerB });
  check(r.status === 200 && r.data.webhooks.length === 0, 'owner B does not see A\'s webhook', msg(r));
  for (const [m, p] of [['PATCH', `${W}/${hookA.id}`], ['DELETE', `${W}/${hookA.id}`], ['POST', `${W}/${hookA.id}/test`], ['GET', `${W}/${hookA.id}/deliveries`]]) {
    r = await req(m, p, { s: await stepUp(s.ownerB), body: m === 'PATCH' ? { enabled: false } : undefined });
    check(r.status === 404, `owner B: ${m} ${p.replace(hookA.id, ':id')} on A's webhook is a 404`, msg(r));
  }
  r = await req('GET', W, { s: s.techWhole, business: A.id });
  check(r.status === 200 && r.data.webhooks.length === 1, 'a technician whose grant covers all of A sees it', msg(r));
  // B's webhook subscribes only to exception events.
  const upB = await stepUp(s.ownerB);
  r = await req('POST', W, { s: upB, body: { url: RX('/b'), secret: `${SECRET}-b`, events: ['exception.granted'] } });
  const hookB = r.data;
  check(r.status === 201, 'owner B creates one for exception.granted only', msg(r));

  section('Delivery: signed, its own business only, ids and listed values only');
  check((await sleep(2500), at(`/ok/${PATH_TOKEN}`).length === 0), 'the finding written before the webhook existed is never sent');
  await findingEvent(pcA1, 'pass', 'fail');
  await findingEvent(pcA2, 'pass', 'unknown');
  await findingEvent(pcB, 'pass', 'fail');
  const got = await waitFor(() => at(`/ok/${PATH_TOKEN}`)[0]);
  check(!!got, 'the failing finding reaches A\'s webhook');
  const ev = got ? JSON.parse(got.body) : {};
  check(got && verify(SECRET, got), 'signed: sha256=HMAC(secret, "<timestamp>.<body>"), timestamp fresh', J(got?.headers));
  check(got?.headers['x-rem0te-event'] === 'finding.status_changed' && got.headers['x-rem0te-event-id'] === ev.id && got.headers['x-rem0te-attempt'] === '1' && got.headers['user-agent'] === 'rem0te-security-webhooks/1',
    'the event, its id and the try in the headers', J(got?.headers));
  check(J(Object.keys(ev)) === J(['id', 'type', 'version', 'sequence', 'occurred_at', 'business_id', 'data']) && ev.business_id === A.id && ev.sequence === 1
    && ev.data.device_id === pcA1.id && ev.data.control_id === CTRL.id && ev.data.from_status === 'pass' && ev.data.to_status === 'fail', 'the body: A\'s, sequence 1, pcA1, pass → fail', got?.body);
  check(!got?.body.includes(FP) && !got?.body.includes('ALICE') && !got?.body.includes(A.name) && !/evidence|fingerprint|basis|reason|email/.test(got?.body ?? ''), 'no fingerprint, evidence, name or reason', got?.body);
  await sleep(2500);
  check(at(`/ok/${PATH_TOKEN}`).length === 1, 'pass → unknown is not sent, and B\'s finding never reaches A', J(at(`/ok/${PATH_TOKEN}`).map((x) => x.body)));
  check(at('/b').length === 0, 'B\'s webhook does not subscribe to findings: nothing', J(at('/b')));
  const d1 = await prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookA.id } });
  check(d1?.state === 'delivered' && d1.attempts === 1 && d1.lastResult === 'HTTP 200' && d1.id === ev.id, 'the delivery is recorded delivered', J(d1));

  // Exceptions and drift.
  const exc = await prisma.securityException.create({ data: {
    id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, controlId: CTRL.id, scopeKind: 'endpoint', endpointId: pcA1.id,
    fingerprint: FP, reason: `secret reason ${sfx}`, createdById: ownerA.id, expiresAt: new Date(Date.now() + 30 * DAY),
  } });
  await prisma.securityException.update({ where: { id: exc.id }, data: { endedAt: new Date(), endReason: 'revoked', endedById: ownerA.id } });
  const pol = randomBytes(16).toString('hex');
  await prisma.securityPolicy.create({ data: { id: pol, tenantId: tenant.id, customerId: A.id, name: `WH Workstations ${sfx}`, mode: 'audit', createdById: ownerA.id } });
  const dr1 = await prisma.securityPolicyDrift.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pcA1.id, tenantId: tenant.id, customerId: A.id, policyId: pol, revision: 1, fromState: null, toState: 'compliant' } });
  await prisma.securityPolicyDrift.create({ data: { id: randomBytes(16).toString('hex'), endpointId: pcA1.id, tenantId: tenant.id, customerId: A.id, policyId: pol, revision: 1, fromState: 'compliant', toState: 'not_compliant', previousId: dr1.id } });
  const four = await waitFor(() => at(`/ok/${PATH_TOKEN}`).length >= 4 && at(`/ok/${PATH_TOKEN}`));
  const types = (four || at(`/ok/${PATH_TOKEN}`)).map((x) => JSON.parse(x.body));
  const byType = Object.fromEntries(types.map((t) => [t.type, t]));
  check(!!byType['exception.granted'] && !!byType['exception.ended'] && !!byType['policy.drift'], 'exception granted and ended, and policy drift, arrive', J(types.map((t) => t.type)));
  check(byType['exception.ended']?.data.cause === 'revoked' && byType['exception.granted']?.data.exception_id === exc.id && !J(types).includes('secret reason') && !J(types).includes(ownerA.id),
    'the exception events: its id and the cause; never the reason or who', J(byType['exception.ended']));
  check(byType['policy.drift']?.data.to_state === 'not_compliant' && byType['policy.drift'].data.policy_id === pol && !J(types).includes('WH Workstations'), 'the drift event: compliant → not compliant, the policy by id, never its name', J(byType['policy.drift']));
  check(types.filter((t) => t.type === 'policy.drift').length === 1, 'a policy first covering a compliant device is not sent');
  const seqs = types.map((t) => t.sequence).sort((a, b) => a - b);
  check(J(seqs) === J([1, 2, 3, 4]), 'the sequence increases by one per event', J(seqs));
  const bGot = await waitFor(() => at('/b')[0]);
  check(!bGot, 'B\'s webhook gets none of A\'s exceptions', J(bGot?.body));
  const excB = await prisma.securityException.create({ data: {
    id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: B.id, controlId: CTRL.id, scopeKind: 'endpoint', endpointId: pcB.id,
    fingerprint: FP, reason: 'b reason', createdById: ownerB.id, expiresAt: new Date(Date.now() + 30 * DAY),
  } });
  const bGot2 = await waitFor(() => at('/b')[0]);
  check(bGot2 && JSON.parse(bGot2.body).data.exception_id === excB.id && JSON.parse(bGot2.body).business_id === B.id && verify(`${SECRET}-b`, bGot2), 'B\'s own exception reaches B, under B\'s own secret');

  section('Send test');
  r = await req('POST', `${W}/${hookA.id}/test`, { s: s.ownerA });
  const tst = await waitFor(() => received.find((x) => x.headers['x-rem0te-event'] === 'webhook.test'));
  check(r.status === 200 && r.data.ok === true && r.data.result === 'HTTP 200', 'Send test needs no fresh sign-in and reports the answer', msg(r));
  check(tst && verify(SECRET, tst) && JSON.parse(tst.body).type === 'webhook.test' && J(JSON.parse(tst.body).data) === '{}', 'a signed webhook.test with no data arrives');
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'SECURITY_WEBHOOK_TESTED', resourceId: hookA.id, actorId: ownerA.id } })), 'audited (SECURITY_WEBHOOK_TESTED)');
  check(await prisma.securityWebhookDelivery.count({ where: { webhookId: hookA.id } }) === 4, 'a test queues nothing');

  section('Retries, backoff and a refused redirect');
  r = await req('POST', W, { s: upA, body: { url: RX('/fail'), secret: `${SECRET}-f`, events: ['finding.status_changed'] } });
  const hookF = r.data;
  r = await req('POST', W, { s: upA, body: { url: RX('/redirect'), secret: `${SECRET}-r`, events: ['finding.status_changed'] } });
  const hookR = r.data;
  await findingEvent(pcA1, 'fail', 'pass');
  const failed = await waitFor(async () => { const d = await prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookF.id } }); return d?.state === 'failed' && d; }, 40_000);
  const tries = at('/fail');
  check(failed?.attempts === 6 && failed.lastResult === 'HTTP 500' && tries.length === 6, 'a 500 is tried six times, then failed', J({ d: failed, tries: tries.length }));
  check(new Set(tries.map((t) => t.headers['x-rem0te-event-id'])).size === 1 && new Set(tries.map((t) => t.body)).size === 1 && J(tries.map((t) => t.headers['x-rem0te-attempt'])) === J(['1', '2', '3', '4', '5', '6']),
    'every try sends the same event id and body, numbered', J(tries.map((t) => t.headers['x-rem0te-attempt'])));
  check(tries.every((t) => verify(`${SECRET}-f`, t)) && tries.slice(1).every((t, i) => t.at > tries[i].at), 'each try is signed afresh, after the last');
  check(!J(failed).includes('internal error'), 'the server\'s text is never stored, only HTTP 500');
  const hf = await prisma.securityWebhook.findUnique({ where: { id: hookF.id } });
  check(hf.failuresInRow === 6 && hf.lastResult === 'HTTP 500' && !hf.lastSuccessAt, 'the webhook\'s health says so', J({ f: hf.failuresInRow, r: hf.lastResult }));
  const redir = await waitFor(async () => { const d = await prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookR.id } }); return d?.attempts >= 1 && d; });
  check(redir?.lastResult === 'REDIRECT_REFUSED' && redirectFollowed === 0, 'a redirect is refused and never followed', J(redir));
  // Off with nothing else: no fresh sign-in needed, and what was waiting is cancelled.
  const hR = await prisma.securityWebhook.findUnique({ where: { id: hookR.id } });
  const waitingR = await prisma.securityWebhookDelivery.create({ data: {
    id: `wait-${sfx}-r`.padEnd(12, '0'), webhookId: hookR.id, tenantId: tenant.id, customerId: A.id, type: 'finding.status_changed', sequence: hR.lastSequence + 1,
    sourceKey: `finding:waitfill${sfx}`, body: '{}', nextAttemptAt: new Date(Date.now() + DAY),
  } });
  await prisma.securityWebhook.update({ where: { id: hookR.id }, data: { lastSequence: hR.lastSequence + 1 } });
  r = await req('PATCH', `${W}/${hookR.id}`, { s: s.ownerA, body: { enabled: false } });
  const rc = await prisma.securityWebhookDelivery.findUnique({ where: { id: waitingR.id } });
  check(r.status === 200 && r.data.enabled === false && rc.state === 'cancelled' && rc.lastResult === 'DISABLED', 'switching off needs no fresh sign-in and cancels what was waiting', msg(r));
  const offAud = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_WEBHOOK_CHANGED', resourceId: hookR.id } });
  check(offAud?.metadata.op === 'disabled' && offAud.metadata.cancelled === 1, 'audited as disabled, with the count cancelled', J(offAud?.metadata));

  section('Containment: integration and notifications pauses hold every delivery');
  for (const kind of ['integration', 'notifications']) {
    const before = at(`/ok/${PATH_TOKEN}`).length;
    const p = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: [kind], reason: `e2e webhook ${kind} pause`, setById: admin.id, setBy: 'msp' } });
    created.pauses.push(p.id);
    await findingEvent(pcA2, 'pass', 'fail');
    const queued = await waitFor(async () => prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookA.id, state: 'pending' } }));
    await sleep(2500);
    const held = await prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookA.id, state: 'pending' } });
    const hw = await prisma.securityWebhook.findUnique({ where: { id: hookA.id } });
    check(!!queued && held?.attempts === 0 && at(`/ok/${PATH_TOKEN}`).length === before && hw.lastResult === 'PAUSED', `a ${kind} pause: queued, never tried, no try spent`, J({ held, last: hw.lastResult }));
    r = await req('POST', `${W}/${hookA.id}/test`, { s: s.ownerA });
    check(r.status === 409 && code(r) === 'PAUSED', `…and Send test is refused under it`, msg(r));
    await prisma.containmentPause.update({ where: { id: p.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'e2e' } });
    // Receiving the request precedes the worker committing the delivery.
    const sent = await waitFor(async () => at(`/ok/${PATH_TOKEN}`).length > before &&
      (await prisma.securityWebhookDelivery.findUnique({ where: { id: held.id } }))?.state === 'delivered');
    check(!!sent, `lifting the ${kind} pause sends it`);
    await findingEvent(pcA2, 'fail', 'pass');
    await waitFor(async () => !(await prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookA.id, state: 'pending' } })));
  }
  const gp = await prisma.containmentPause.create({ data: { scope: 'GLOBAL', kinds: ['integration'], reason: 'e2e webhook global pause', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(gp.id);
  r = await req('POST', `${W}/${hookB.id}/test`, { s: s.ownerB });
  check(r.status === 409 && code(r) === 'PAUSED', 'a global integration pause holds every business', msg(r));
  await prisma.containmentPause.update({ where: { id: gp.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'e2e' } });

  section('Changing one');
  r = await req('PATCH', `${W}/${hookA.id}`, { s: s.ownerA, body: { label: 'Renamed' } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'a change other than switching off needs a fresh sign-in', msg(r));
  r = await req('PATCH', `${W}/${hookA.id}`, { s: upA, body: { url: RX(`/ok2/${PATH_TOKEN}`) } });
  check(r.status === 400 && code(r) === 'SECRET_REQUIRED', 'a new URL needs a new secret', msg(r));
  const SECRET2 = `whsec2-${randomBytes(12).toString('hex')}`;
  r = await req('PATCH', `${W}/${hookA.id}`, { s: upA, body: { url: RX(`/ok2/${PATH_TOKEN}`), secret: SECRET2 } });
  const chAud = await prisma.activityLog.findFirst({ where: { action: 'SECURITY_WEBHOOK_CHANGED', resourceId: hookA.id }, orderBy: { createdAt: 'desc' } });
  check(r.status === 200 && J(chAud?.metadata.changed) === J(['url', 'secret']) && chAud.metadata.secret === 'replaced' && !J(chAud.metadata).includes(SECRET2) && !J(chAud.metadata).includes(PATH_TOKEN),
    'with one: changed, audited by host with the secret replaced (never its value)', J(chAud?.metadata));
  r = await req('PATCH', `${W}/${hookA.id}`, { s: s.ownerA, body: { enabled: false } });
  check(r.status === 200, 'switching off needs no fresh sign-in', msg(r));
  await findingEvent(pcA1, 'pass', 'fail');
  await sleep(2500);
  check(await prisma.securityWebhookDelivery.count({ where: { webhookId: hookA.id, state: 'pending' } }) === 0, 'an event while switched off is not queued');
  r = await req('PATCH', `${W}/${hookA.id}`, { s: s.ownerA, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'switching back on needs a fresh sign-in', msg(r));
  r = await req('PATCH', `${W}/${hookA.id}`, { s: upA, body: { enabled: true } });
  await sleep(2500);
  check(r.status === 200 && at(`/ok2/${PATH_TOKEN}`).length === 0, '…and the event from while it was off is never sent', J(at(`/ok2/${PATH_TOKEN}`).map((x) => x.body)));
  await findingEvent(pcA1, 'fail', 'pass');
  const at2 = await waitFor(() => at(`/ok2/${PATH_TOKEN}`)[0]);
  check(at2 && verify(SECRET2, at2) && !verify(SECRET, at2), 'the next event goes to the new URL under the new secret');

  section('The queue cap, expiry, and a computer that moves');
  // Fill hookA's queue to the cap with deliveries due far in the future.
  const hA = await prisma.securityWebhook.findUnique({ where: { id: hookA.id } });
  const fill = Array.from({ length: 1000 }, (_, i) => ({
    id: `cap-${sfx}-${i}`.padEnd(12, '0'), webhookId: hookA.id, tenantId: tenant.id, customerId: A.id, type: 'finding.status_changed', sequence: hA.lastSequence + 1 + i,
    sourceKey: `finding:capfill${sfx}${String(i).padStart(4, '0')}`, body: '{}', nextAttemptAt: new Date(Date.now() + 30 * DAY),
  }));
  await prisma.securityWebhookDelivery.createMany({ data: fill });
  await prisma.securityWebhook.update({ where: { id: hookA.id }, data: { lastSequence: hA.lastSequence + 1000 } });
  await findingEvent(pcA1, 'pass', 'fail');
  const dropped = await waitFor(async () => (await prisma.securityWebhook.findUnique({ where: { id: hookA.id } })).droppedCount >= 1);
  check(!!dropped && await prisma.securityWebhookDelivery.count({ where: { webhookId: hookA.id, state: 'pending' } }) === 1000, 'with 1,000 waiting, a new event is not queued and is counted as dropped');
  r = await req('GET', W, { s: s.ownerA });
  check(r.data.webhooks.find((w) => w.id === hookA.id)?.health.dropped >= 1 && r.data.webhooks.find((w) => w.id === hookA.id).queue.pending === 1000, 'the list shows the queue and what was dropped', J(r.data.webhooks.find((w) => w.id === hookA.id)));
  // Expire them: a delivery older than 72 hours is never sent.
  await prisma.securityWebhookDelivery.updateMany({ where: { webhookId: hookA.id, state: 'pending' }, data: { createdAt: new Date(Date.now() - 73 * 3_600_000), nextAttemptAt: new Date() } });
  const exp = await waitFor(async () => (await prisma.securityWebhookDelivery.count({ where: { webhookId: hookA.id, state: 'expired' } })) === 1000);
  check(!!exp && !at(`/ok2/${PATH_TOKEN}`).some((x) => x.body === '{}'), 'older than 72 hours: expired, never sent');
  // A computer that moves business takes no queued event with it.
  const p2 = await prisma.containmentPause.create({ data: { scope: 'BUSINESS', customerId: A.id, kinds: ['integration'], reason: 'e2e hold for the move', setById: admin.id, setBy: 'msp' } });
  created.pauses.push(p2.id);
  await findingEvent(pcA2, 'pass', 'fail');
  const q2 = await waitFor(async () => prisma.securityWebhookDelivery.findFirst({ where: { webhookId: hookA.id, state: 'pending', endpointId: pcA2.id } }));
  await prisma.endpoint.update({ where: { id: pcA2.id }, data: { customerId: B.id } });
  const moved = await prisma.securityWebhookDelivery.findUnique({ where: { id: q2?.id ?? 'none' } });
  check(moved?.state === 'cancelled' && moved.lastResult === 'COMPUTER_MOVED', 'a computer moved to another business: its waiting event is cancelled', J(moved));
  await prisma.containmentPause.update({ where: { id: p2.id }, data: { clearedAt: new Date(), clearedById: admin.id, clearReason: 'e2e' } });

  section('The database refuses what the service never does');
  let x = await refused(() => prisma.securityWebhookDelivery.update({ where: { id: d1.id }, data: { body: '{"tampered":true}' } }), /never changed/);
  check(x === true, 'a queued body is never changed', x);
  x = await refused(() => prisma.securityWebhookDelivery.update({ where: { id: d1.id }, data: { state: 'pending', finishedAt: null, deliveredAt: null } }), /stays finished/);
  check(x === true, 'a finished delivery stays finished', x);
  x = await refused(() => prisma.securityWebhook.create({ data: { id: randomBytes(16).toString('hex'), tenantId: tenant.id, customerId: A.id, url: RX('/x'), host: '127.0.0.1:1', secretEnc: rowA.secretEnc, events: ['webhook.test'], activeSince: new Date(), createdById: ownerA.id } }), /SecurityWebhook_events|check constraint/i);
  check(x === true, '0121 refuses the test event as a subscription', x);
  x = await refused(() => prisma.securityWebhookDelivery.create({ data: { id: randomBytes(16).toString('hex'), webhookId: hookA.id, tenantId: tenant.id, customerId: B.id, type: 'policy.drift', sequence: 99999, sourceKey: `drift:${randomBytes(8).toString('hex')}`, body: '{}' } }), /business/);
  check(x === true, 'a delivery for another business than its webhook\'s is refused', x);
  x = await refused(() => prisma.securityWebhook.update({ where: { id: hookA.id }, data: { customerId: B.id } }), /never moves/);
  check(x === true, 'a webhook never moves to another business', x);

  section('Deleting keeps the history');
  r = await req('DELETE', `${W}/${hookA.id}`, { s: s.ownerA });
  const gone = await prisma.securityWebhook.findUnique({ where: { id: hookA.id } });
  check(r.status === 200 && !!gone.deletedAt && gone.url === null && gone.secretEnc === null && gone.enabled === false && gone.host === hookA.host, 'delete needs no fresh sign-in: marked deleted, URL and secret dropped, host kept', msg(r));
  check(await prisma.securityWebhookDelivery.count({ where: { webhookId: hookA.id } }) > 1000, 'its delivery log is kept');
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'SECURITY_WEBHOOK_DELETED', resourceId: hookA.id } })), 'audited (SECURITY_WEBHOOK_DELETED)');
  r = await req('GET', W, { s: s.ownerA });
  check(!r.data.webhooks.some((w) => w.id === hookA.id), 'it leaves the list');
  r = await req('GET', `${W}?deleted=true`, { s: s.ownerA });
  check(r.data.webhooks.some((w) => w.id === hookA.id && w.deleted), '…and is listed with deleted=true');
  r = await req('PATCH', `${W}/${hookA.id}`, { s: upA, body: { enabled: true } });
  check(r.status === 409 && code(r) === 'WEBHOOK_DELETED', 'a deleted webhook cannot be switched back on', msg(r));
  x = await refused(() => prisma.securityWebhook.delete({ where: { id: hookA.id } }), /kept as history/);
  check(x === true, 'the row cannot be deleted from the database while its business exists', x);
  x = await refused(() => prisma.securityWebhookDelivery.deleteMany({ where: { webhookId: hookA.id } }), /kept as history/);
  check(x === true, 'nor its deliveries', x);

  section('The cap per business, and nothing secret anywhere');
  const extra = [];
  for (let i = 0; i < 6; i++) { r = await req('POST', W, { s: upB, body: { url: RX(`/cap${i}`), secret: `${SECRET}-c${i}`, events: ['policy.drift'] } }); extra.push(r); }
  check(extra.slice(0, 4).every((e) => e.status === 201) && extra[4].status === 409 && code(extra[4]) === 'TOO_MANY_WEBHOOKS', 'five live webhooks per business, then TOO_MANY_WEBHOOKS', extra.map((e) => e.status).join(','));
  const auditMeta = J((await prisma.activityLog.findMany({ where: { action: { in: ['SECURITY_WEBHOOK_CREATED', 'SECURITY_WEBHOOK_CHANGED', 'SECURITY_WEBHOOK_DELETED', 'SECURITY_WEBHOOK_TESTED'] } } })).map((a) => a.metadata));
  check(![SECRET, SECRET2, PATH_TOKEN].some((t) => auditMeta.includes(t)), 'no audit row carries a secret or a URL path');
  check(!responses.some((t) => t.includes(SECRET) || t.includes(SECRET2) || t.includes(PATH_TOKEN)), 'no response carried a secret or a URL path');
  check(!/whsec|tok[0-9a-f]{16}/.test(api.log), 'the API logged no secret or URL path');
}

async function cleanup() {
  await stopApi();
  try { rx.close(); } catch { /* closed */ }
  try {
    if (created.pauses.length) await prisma.containmentPause.updateMany({ where: { id: { in: created.pauses }, clearedAt: null }, data: { clearedAt: new Date(), clearReason: 'e2e cleanup' } });
    await prisma.securityWebhookScan.deleteMany({});
    await prisma.securityFindingEvent.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.technicianAssignment.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.containmentPause.deleteMany({ where: { id: { in: created.pauses } } }).catch(() => undefined);
    // Deleting a customer takes its webhooks, deliveries, exceptions, policies and drift with it (0121, 0118).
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
