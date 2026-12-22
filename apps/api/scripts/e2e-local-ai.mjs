#!/usr/bin/env node
/**
 * End-to-end proof of local AI, the Ollama provider and per-customer AI
 * policy (0.263, §266), against the real built API and a loopback Ollama
 * stand-in only — never a real Ollama, never a real provider.
 *
 *   - Local AI servers: Platform Admin only, adding one needs fresh
 *     authentication; cloud metadata (169.254.169.254, fd00:ec2::254,
 *     100.100.100.200, IPv4-mapped spellings, metadata names), link-local,
 *     0.0.0.0 and public addresses are refused; nothing is written for a
 *     refusal; every add and remove is audited;
 *   - a private base URL that is not listed is refused exactly as before
 *     (INVALID_BASE_URL); once listed it is accepted;
 *   - Ollama: keyless, /api/chat on the listed address, the redacted entry
 *     only, no key header; an OpenAI-compatible provider on a listed endpoint
 *     too;
 *   - DNS rebinding: a listed name that resolves off its list (localhost
 *     listed as 127.0.0.2) is refused at send time and nothing is connected
 *     to;
 *   - removing the listing stops the provider at once;
 *   - per-customer AI: a customer with AI off is refused (403
 *     AI_OFF_FOR_CUSTOMER, AI_REFUSED audited, nothing reaches the model,
 *     preview refused too); inherit and the MSP default; switching AI on
 *     needs fresh authentication, switching it off does not; every change
 *     audited; a Business Owner can change nothing.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<scratch or test> node scripts/e2e-local-ai.mjs
 *
 * Ports 4741 (API), 4742 (the Ollama stand-in on 127.0.0.2), 4743 (a
 * listener on 127.0.0.1 that must never be reached).
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.LOCALAI_API_PORT ?? 4741);
const OLL_PORT = PORT + 1, TRAP_PORT = PORT + 2;
for (const p of [PORT, OLL_PORT, TRAP_PORT]) if (p < 4741 || p > 4749) { console.error(`Refusing port ${p}: this suite uses 4741–4749.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const OLL = `http://127.0.0.2:${OLL_PORT}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'localai-e2e-password-123';
const ANSWER = `What it means: a service stopped. Local-${sfx}.`;
const KEY = `proxy-e2e-${randomBytes(10).toString('hex')}`;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;

// ── Stand-ins ───────────────────────────────────────────────────────────────
const hits = [];
const ollama = http.createServer((req, res) => {
  let b = ''; req.on('data', (c) => { b += c; });
  req.on('end', () => {
    hits.push({ path: req.url, headers: req.headers, body: b, local: req.socket.localAddress });
    let j = {}; try { j = JSON.parse(b); } catch { /* */ }
    res.setHeader('content-type', 'application/json');
    if (req.url === '/api/chat') return res.end(JSON.stringify({ model: j.model, created_at: new Date().toISOString(), message: { role: 'assistant', content: ANSWER }, done: true, prompt_eval_count: 210, eval_count: 30 }));
    if (req.url === '/v1/chat/completions') return res.end(JSON.stringify({ id: 'c1', model: j.model, choices: [{ index: 0, message: { role: 'assistant', content: ANSWER } }], usage: { prompt_tokens: 200, completion_tokens: 30 } }));
    res.statusCode = 404; res.end(JSON.stringify({ error: 'not found' }));
  });
});
const trapHits = [];
const trap = http.createServer((req, res) => { trapHits.push(req.url); res.end('{}'); });

// ── API ─────────────────────────────────────────────────────────────────────
const JWT = randomBytes(32).toString('hex'), LTS = randomBytes(32).toString('hex'), ENC = randomBytes(32).toString('hex');
let api;
function startApi() {
  const p = spawn(process.execPath, [path.join(dist, 'main.js')], {
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, JWT_SECRET: JWT, LAUNCHER_TOKEN_SECRET: LTS, ENCRYPTION_KEY: ENC,
      TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2', VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'https://rmm.example.test',
      AI_TEST_BASE_URL: '', AI_ASK_PER_HOUR: '40',
      INTEGRATION_PEERS_FILE: '', MONITOR_SWEEP: 'off', REPORT_SCHEDULE_SWEEP: 'off', AUDIT_SEALER: 'off', ENDPOINT_STALE_SWEEP: 'off', STALE_SWEEP: 'off',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  return p;
}
async function waitUp() {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function req(method, p, { s, body } = {}) {
  await sleep(40);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  return { cookie: `access_token=${mm[1]}` };
}
async function stepUp(s) {
  const r = await fetch(`${API}/auth/step-up`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip(), cookie: s.cookie }, body: JSON.stringify({ password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/step_up=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`step-up: ${r.status} ${await r.text()}`);
  return { ...s, stepUp: mm[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${typeof r.body === 'string' ? r.body.slice(0, 300) : JSON.stringify(r.body).slice(0, 400)}`;
const created = { businesses: [], users: [] };

async function all() {
  await new Promise((r, j) => { ollama.once('error', j); ollama.listen(OLL_PORT, '127.0.0.2', r); });
  await new Promise((r, j) => { trap.once('error', j); trap.listen(TRAP_PORT, '127.0.0.1', r); });
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.aiSettings.findUnique({ where: { id: 'singleton' } })) throw new Error('This database already has AI settings; use a fresh scratch database.');
  if (await prisma.aiLocalEndpoint.count()) throw new Error('This database already lists local AI endpoints; use a fresh scratch database.');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (A) and Birch (B)');
  const A = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Acme Local ${sfx}` } });
  const B = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Birch Local ${sfx}` } });
  created.businesses.push(A.id, B.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `la-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'LA', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const ownerA = await mkUser('owner-a'), userA = await mkUser('user-a'), userB = await mkUser('user-b');
  const caps = ['computers:view', 'computers:event_logs', 'monitoring:alerts'];
  await prisma.membership.create({ data: { userId: ownerA.id, tenantId: tenant.id, customerId: A.id, roleId: roleOwner.id } });
  await prisma.membership.create({ data: { userId: userA.id, tenantId: tenant.id, customerId: A.id, roleId: roleUser.id, capabilities: caps } });
  await prisma.membership.create({ data: { userId: userB.id, tenantId: tenant.id, customerId: B.id, roleId: roleUser.id, capabilities: caps } });
  const NAME_A = `ACME-LOCAL-${sfx.toUpperCase()}`, NAME_B = `BIRCH-LOCAL-${sfx.toUpperCase()}`;
  const mkEp = (biz, name) => prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: biz.id, name, hostname: `${name.toLowerCase()}.corp.example.net`, osVersion: 'Windows 11 Pro', platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, lastSeenAt: new Date(), accessMode: 'COMPANY_WIDE' } });
  const a1 = await mkEp(A, NAME_A), b1 = await mkEp(B, NAME_B);
  const ev = (i, name) => ({ timeCreated: new Date(Date.now() - i * 60_000).toISOString(), eventId: 7031 + i, level: 2, levelName: 'Error', provider: 'Service Control Manager', message: `The Print Spooler service on ${name} terminated unexpectedly (${i}). Contact admin@acme.example.org from 192.168.7.${i + 1}.` });
  const mkCmd = (ep, biz, name) => prisma.endpointCommand.create({ data: { endpointId: ep.id, tenantId: tenant.id, customerId: biz.id, type: 'EVENT_LOG_QUERY', status: 'SUCCEEDED', params: { logName: 'System', sinceHours: 24, maxEvents: 50 }, result: { events: Array.from({ length: 8 }, (_, i) => ev(i, name)) }, completedAt: new Date(), expiresAt: new Date(Date.now() + 3600_000) } });
  const cmdA = await mkCmd(a1, A, NAME_A), cmdB = await mkCmd(b1, B, NAME_B);
  const evSrc = (c, i) => ({ source: 'event', commandId: c.id, index: i });

  api = startApi();
  await waitUp();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email), userA: await login(userA.email), userB: await login(userB.email) };
  const up = { admin: await stepUp(S.admin), ownerA: await stepUp(S.ownerA) };

  // ── The list ──────────────────────────────────────────────────────────────
  section('Local AI servers: Platform Admin only, adding one needs fresh authentication');
  const listing = (url, extra = {}) => ({ url, label: `GPU box ${sfx}`, ...extra });
  let r = await req('GET', '/ai/settings/local-endpoints', { s: S.ownerA });
  check(r.status === 403, 'a Business Owner cannot read the list', msg(r));
  r = await req('POST', '/ai/settings/local-endpoints', { s: up.ownerA, body: listing(OLL) });
  check(r.status === 403, 'nor add to it, even freshly authenticated', msg(r));
  r = await req('POST', '/ai/settings/local-endpoints', { s: S.admin, body: listing(OLL) });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'a Platform Admin without fresh authentication is refused', msg(r));
  check((await prisma.aiLocalEndpoint.count()) === 0, 'and nothing was listed');

  section('Never listable: metadata, link-local, unspecified, public, metadata names');
  const refusals = [
    [listing('http://169.254.169.254:80'), 'the AWS/Azure/GCP metadata address'],
    [listing('http://[fd00:ec2::254]:80'), 'AWS IPv6 metadata (fd00:ec2::254)'],
    [listing('http://100.100.100.200:80'), 'Alibaba metadata (100.100.100.200)'],
    [listing('http://[::ffff:169.254.169.254]:80'), 'metadata as IPv4-mapped IPv6'],
    [listing('http://0.0.0.0:11434'), '0.0.0.0'],
    [listing('http://[::]:11434'), '::'],
    [listing('http://[fe80::1]:11434'), 'link-local fe80::1'],
    [listing('http://169.254.10.10:11434'), 'link-local 169.254/16'],
    [listing('http://8.8.8.8:11434'), 'a public address'],
    [listing('http://metadata.google.internal:80', { addresses: ['10.0.0.5'] }), 'metadata.google.internal'],
    [listing('http://ollama.lan:11434'), 'a name without its addresses'],
    [listing('http://ollama.lan:11434', { addresses: ['10.0.0.5', '169.254.169.254'] }), 'a name listing the metadata address'],
    [listing('http://ollama.lan:11434', { addresses: ['fd00:ec2::254'] }), 'a name listing fd00:ec2::254'],
    [listing('http://10.0.0.5:11434/v1'), 'a path in the listing'],
    [listing('ftp://10.0.0.5:21'), 'another scheme'],
  ];
  for (const [body, why] of refusals) {
    r = await req('POST', '/ai/settings/local-endpoints', { s: up.admin, body });
    check(r.status === 400 && code(r) === 'ENDPOINT_REFUSED', `refused: ${why}`, msg(r));
  }
  check((await prisma.aiLocalEndpoint.count()) === 0, 'nothing was listed by any refusal');
  check((await prisma.activityLog.count({ where: { action: 'AI_LOCAL_ENDPOINT_ADDED' } })) === 0, 'and no AI_LOCAL_ENDPOINT_ADDED row was written');

  section('A private base URL that is not listed is refused exactly as before');
  const ollamaCfg = (baseUrl, o = {}) => ({ enabled: true, provider: 'ollama', model: 'llama3.1:8b', baseUrl, ...o });
  for (const [u, why] of [[OLL, 'loopback 127.0.0.2'], ['http://10.20.30.40:11434', 'RFC 1918'], ['http://169.254.169.254:80', 'metadata'], ['http://[fd00:ec2::254]:80', 'IPv6 metadata']]) {
    r = await req('PUT', '/ai/settings', { s: up.admin, body: ollamaCfg(u) });
    check(r.status === 400 && code(r) === 'INVALID_BASE_URL' && /Local AI servers/.test(r.body?.message ?? ''), `not listed, refused: ${why} (and the message says how to list it)`, msg(r));
  }
  check(!(await prisma.aiSettings.findUnique({ where: { id: 'singleton' } })), 'no AI settings were saved');

  section('Listing the stand-in');
  r = await req('POST', '/ai/settings/local-endpoints', { s: up.admin, body: listing(OLL) });
  const listed = r.data;
  check(r.status === 201 || r.status === 200, 'a Platform Admin lists http://127.0.0.2 with fresh authentication', msg(r));
  check(listed?.origin === `http://127.0.0.2:${OLL_PORT}` && JSON.stringify(listed?.addresses) === '["127.0.0.2"]', 'exact scheme, host and port; an IP lists only itself', msg(r));
  r = await req('POST', '/ai/settings/local-endpoints', { s: up.admin, body: listing(`${OLL}/`) });
  check(r.status === 409 && code(r) === 'ALREADY_LISTED', 'the same origin twice is refused', msg(r));
  const addRow = await prisma.activityLog.findFirst({ where: { action: 'AI_LOCAL_ENDPOINT_ADDED', resourceId: listed?.id } });
  check(addRow?.actorId === admin.id && addRow?.metadata?.origin === `http://127.0.0.2:${OLL_PORT}`, 'AI_LOCAL_ENDPOINT_ADDED records who and the origin', JSON.stringify(addRow?.metadata));

  section('Ollama on the listed endpoint: keyless, /api/chat, the redacted entry only');
  r = await req('PUT', '/ai/settings', { s: up.admin, body: ollamaCfg('http://127.0.0.2:4749') });
  check(r.status === 400 && code(r) === 'INVALID_BASE_URL', 'another port on the same address is not listed', msg(r));
  r = await req('PUT', '/ai/settings', { s: up.admin, body: ollamaCfg(OLL) });
  check(r.status === 200 && r.data?.provider === 'ollama' && r.data?.destination === 'local' && r.data?.keySet === false && r.data?.keyless === true, 'saved without a key; destination local', msg(r));
  r = await req('GET', '/ai/status', { s: S.userA });
  check(r.status === 200 && r.data?.enabled === true && r.data?.provider === 'ollama' && !('baseUrl' in (r.data ?? {})), 'ai/status: on, Ollama, no address', msg(r));
  r = await req('POST', '/ai/settings/test', { s: S.admin });
  const tHit = hits.at(-1);
  check(r.status === 200 && r.data?.ok === true && tHit?.path === '/api/chat' && tHit.local === '127.0.0.2', 'Test reaches /api/chat on the listed address', msg(r));
  check(tHit && !('authorization' in tHit.headers) && JSON.parse(tHit.body).stream === false && JSON.parse(tHit.body).options?.num_predict === 16, 'no key header, stream false, num_predict 16');
  let before = hits.length;
  r = await req('POST', `/endpoints/${a1.id}/ai/explain`, { s: S.userA, body: evSrc(cmdA, 0) });
  check(r.status === 200 && r.data?.answer === ANSWER && r.data?.provider === 'ollama' && r.data?.cached === false, 'Ask AI answers through Ollama', msg(r));
  const sent = hits[before]?.body ?? '';
  check(hits.length === before + 1 && hits[before].path === '/api/chat', 'exactly one request reached the stand-in');
  const leaks = [NAME_A, NAME_A.toLowerCase(), 'admin@acme.example.org', '192.168.7.1', A.name, a1.id].filter((x) => sent.toLowerCase().includes(x.toLowerCase()));
  check(leaks.length === 0 && /Event ID: 7031/.test(sent), 'redaction applies exactly as for a cloud provider (no name, e-mail, address, business or id)', `leaked: ${leaks.join(', ')}`);

  section('OpenAI-compatible on a listed endpoint (Ollama /v1, vLLM, LM Studio)');
  r = await req('PUT', '/ai/settings', { s: up.admin, body: { enabled: true, provider: 'openai_compatible', model: 'llama3.1:8b', baseUrl: `${OLL}/v1`, apiKey: KEY } });
  check(r.status === 200 && r.data?.destination === 'local', 'saved on the listed origin with a path', msg(r));
  before = hits.length;
  r = await req('POST', `/endpoints/${a1.id}/ai/explain`, { s: S.userA, body: evSrc(cmdA, 1) });
  const cHit = hits[before];
  check(r.status === 200 && cHit?.path === '/v1/chat/completions' && cHit.headers.authorization === `Bearer ${KEY}`, '/v1/chat/completions with its Bearer key', msg(r));
  check(!api.log.includes(KEY), 'the key is in no line of the API\'s output');

  section('DNS rebinding: a listed name that resolves off its list');
  r = await req('POST', '/ai/settings/local-endpoints', { s: up.admin, body: { url: `http://localhost:${TRAP_PORT}`, addresses: ['127.0.0.2'], label: `rebind ${sfx}` } });
  const rebind = r.data;
  check(r.status === 201 || r.status === 200, 'localhost listed as 127.0.0.2 (what it was "when it was set up")', msg(r));
  r = await req('PUT', '/ai/settings', { s: up.admin, body: ollamaCfg(`http://localhost:${TRAP_PORT}`) });
  check(r.status === 200 && r.data?.destination === 'local', 'the provider saves on it', msg(r));
  before = hits.length;
  r = await req('POST', '/ai/settings/test', { s: S.admin });
  check(r.status === 200 && r.data?.ok === false && r.data?.status === 'ADDRESS_REFUSED', 'at send time localhost resolves to 127.0.0.1 / ::1, not listed: ADDRESS_REFUSED', msg(r));
  r = await req('POST', `/endpoints/${a1.id}/ai/explain`, { s: S.userA, body: evSrc(cmdA, 2) });
  check(r.status === 502 && /ADDRESS_REFUSED/.test(r.body?.message ?? ''), 'Ask AI fails the same way', msg(r));
  check(trapHits.length === 0 && hits.length === before, 'nothing was connected to on 127.0.0.1 or anywhere else');
  r = await req('DELETE', `/ai/settings/local-endpoints/${rebind?.id}`, { s: S.admin });
  check(r.status === 200 && r.data?.inUse === true, 'removing it needs no fresh authentication and says it was in use', msg(r));

  section('Removing the listing stops the provider at once');
  r = await req('GET', '/ai/settings', { s: S.admin });
  check(r.status === 200 && r.data?.destination === 'not_listed', 'Settings says the endpoint is not listed', msg(r));
  r = await req('GET', '/ai/status', { s: S.userA });
  check(r.status === 200 && r.data?.enabled === false, 'Ask AI is unavailable', msg(r));
  r = await req('POST', `/endpoints/${a1.id}/ai/explain`, { s: S.userA, body: evSrc(cmdA, 3) });
  check(r.status === 409 && code(r) === 'AI_NOT_CONFIGURED', 'asking is refused before anything is sent', msg(r));
  const rmRow = await prisma.activityLog.findFirst({ where: { action: 'AI_LOCAL_ENDPOINT_REMOVED', resourceId: rebind?.id } });
  check(rmRow?.metadata?.inUse === true && rmRow?.metadata?.origin === `http://localhost:${TRAP_PORT}`, 'AI_LOCAL_ENDPOINT_REMOVED records the origin and that it was in use', JSON.stringify(rmRow?.metadata));
  r = await req('PUT', '/ai/settings', { s: up.admin, body: ollamaCfg(OLL) });
  check(r.status === 200 && r.data?.destination === 'local', 'back on the stand-in', msg(r));

  // ── Per customer ──────────────────────────────────────────────────────────
  section('Per-customer AI: Platform Admin only; off needs no step-up, on does');
  r = await req('GET', '/ai/settings/customer-policy', { s: S.ownerA });
  check(r.status === 403, 'a Business Owner cannot read the customer policy', msg(r));
  r = await req('PUT', `/ai/settings/customer-policy/customers/${A.id}`, { s: up.ownerA, body: { enabled: false } });
  check(r.status === 403, 'nor change it for their own customer', msg(r));
  r = await req('GET', '/ai/settings/customer-policy', { s: S.admin });
  const rowOf = (id) => r.data?.customers?.find((c) => c.id === id);
  check(r.status === 200 && r.data?.customerDefault === true && rowOf(A.id)?.setting === null && rowOf(B.id)?.effective === true, 'every customer inherits the default, which is on', msg(r));
  r = await req('PUT', `/ai/settings/customer-policy/customers/${B.id}`, { s: S.admin, body: { enabled: false } });
  check(r.status === 200 && r.data?.effective === false, 'switching AI off for Birch needs no fresh authentication', msg(r));
  const polRow = await prisma.activityLog.findFirst({ where: { action: 'AI_CUSTOMER_POLICY_CHANGED', customerId: B.id } });
  check(polRow?.actorId === admin.id && polRow?.metadata?.before === null && polRow?.metadata?.after === false, 'AI_CUSTOMER_POLICY_CHANGED: who, the customer, before and after', JSON.stringify(polRow?.metadata));

  section('A customer with AI off: a clear refusal, nothing sent');
  before = hits.length;
  r = await req('POST', `/endpoints/${b1.id}/ai/explain`, { s: S.userB, body: evSrc(cmdB, 0) });
  check(r.status === 403 && code(r) === 'AI_OFF_FOR_CUSTOMER' && /switched off for this customer/.test(r.body?.message ?? ''), '403 AI_OFF_FOR_CUSTOMER, in words', msg(r));
  r = await req('POST', `/endpoints/${b1.id}/ai/explain`, { s: S.admin, body: evSrc(cmdB, 1) });
  check(r.status === 403 && code(r) === 'AI_OFF_FOR_CUSTOMER', 'for a Platform Admin too', msg(r));
  r = await req('POST', `/endpoints/${b1.id}/ai/preview`, { s: S.userB, body: evSrc(cmdB, 0) });
  check(r.status === 403 && code(r) === 'AI_OFF_FOR_CUSTOMER', 'the preview is refused as well', msg(r));
  check(hits.length === before, 'nothing about Birch reached the model');
  const refused = await prisma.activityLog.findMany({ where: { action: 'AI_REFUSED', customerId: B.id } });
  check(refused.length === 2 && refused.every((x) => x.metadata?.code === 'AI_OFF_FOR_CUSTOMER' && !/Print Spooler|BIRCH/i.test(JSON.stringify(x.metadata))), 'AI_REFUSED recorded for each ask, with ids and no text', JSON.stringify(refused.map((x) => x.metadata)));
  check((await prisma.activityLog.count({ where: { action: 'AI_ASKED', customerId: B.id } })) === 0, 'and no AI_ASKED for Birch');
  r = await req('GET', `/endpoints/${b1.id}/ai/policy`, { s: S.userB });
  check(r.status === 200 && r.data?.allowed === false && r.data?.source === 'customer', 'the device says AI is off for its customer (the button\'s reason)', msg(r));
  r = await req('GET', `/endpoints/${b1.id}/ai/policy`, { s: S.userA });
  check(r.status === 404, 'another business\'s device is a 404', msg(r));
  before = hits.length;
  r = await req('POST', `/endpoints/${a1.id}/ai/explain`, { s: S.userA, body: evSrc(cmdA, 4) });
  check(r.status === 200 && hits.length === before + 1, 'Acme, inheriting the default, still asks', msg(r));

  section('Inherit, and the MSP default');
  r = await req('PUT', `/ai/settings/customer-policy/customers/${B.id}`, { s: S.admin, body: { enabled: null } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'back to inherit (which is on) needs fresh authentication', msg(r));
  r = await req('PUT', `/ai/settings/customer-policy/customers/${B.id}`, { s: up.admin, body: { enabled: null } });
  check(r.status === 200 && r.data?.setting === null && r.data?.effective === true, 'with it, Birch inherits again', msg(r));
  check(!(await prisma.aiCustomerPolicy.findUnique({ where: { customerId: B.id } })), 'and its own row is gone');
  r = await req('PUT', '/ai/settings/customer-policy/default', { s: S.admin, body: { enabled: false } });
  check(r.status === 200 && r.data?.customerDefault === false, 'the MSP default switched off, without a step-up', msg(r));
  check(!!(await prisma.activityLog.findFirst({ where: { action: 'AI_CUSTOMER_DEFAULT_CHANGED', actorId: admin.id } })), 'AI_CUSTOMER_DEFAULT_CHANGED recorded');
  before = hits.length;
  r = await req('POST', `/endpoints/${a1.id}/ai/explain`, { s: S.userA, body: evSrc(cmdA, 5) });
  check(r.status === 403 && code(r) === 'AI_OFF_FOR_CUSTOMER' && hits.length === before, 'Acme, inheriting, is now refused and nothing is sent', msg(r));
  r = await req('PUT', `/ai/settings/customer-policy/customers/${A.id}`, { s: S.admin, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'switching Acme on needs fresh authentication', msg(r));
  r = await req('PUT', `/ai/settings/customer-policy/customers/${A.id}`, { s: up.admin, body: { enabled: true } });
  check(r.status === 200 && r.data?.effective === true, 'Acme on, against the default', msg(r));
  r = await req('POST', `/endpoints/${a1.id}/ai/explain`, { s: S.userA, body: evSrc(cmdA, 5) });
  check(r.status === 200 && hits.length === before + 1, 'and Acme asks again', msg(r));
  r = await req('POST', `/endpoints/${b1.id}/ai/explain`, { s: S.userB, body: evSrc(cmdB, 2) });
  check(r.status === 403 && code(r) === 'AI_OFF_FOR_CUSTOMER' && hits.length === before + 1, 'Birch, inheriting the default, is refused', msg(r));
  r = await req('PUT', '/ai/settings/customer-policy/default', { s: S.admin, body: { enabled: true } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'the default back on needs fresh authentication', msg(r));
  r = await req('PUT', `/ai/settings/customer-policy/customers/nope-${sfx}`, { s: S.admin, body: { enabled: false } });
  check(r.status === 404, 'an unknown customer is a 404', msg(r));
  r = await req('PUT', `/ai/settings/customer-policy/customers/${A.id}`, { s: up.admin, body: { enabled: 'yes' } });
  check(r.status === 400, 'a malformed setting is a 400', msg(r));

  section('Audit: ids and settings, never a key or any text');
  const rows = await prisma.activityLog.findMany({ where: { action: { in: ['AI_LOCAL_ENDPOINT_ADDED', 'AI_LOCAL_ENDPOINT_REMOVED', 'AI_CUSTOMER_DEFAULT_CHANGED', 'AI_CUSTOMER_POLICY_CHANGED', 'AI_REFUSED', 'AI_SETTINGS_CHANGED', 'AI_ASKED', 'AI_ANSWERED'] }, OR: [{ actorId: { in: created.users } }, { customerId: { in: created.businesses } }] } });
  const blob = JSON.stringify(rows.map((x) => x.metadata));
  check(!blob.includes(KEY) && !/Print Spooler|admin@acme|ANSWER|Local-/.test(blob), 'no key, entry or answer text in any row', blob.slice(0, 300));
  check(trapHits.length === 0, 'the 127.0.0.1 listener was never reached');
}

async function cleanup() {
  if (api && api.exitCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); });
  ollama.close(); trap.close();
  try {
    const ids = created.businesses;
    const eps = (await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((e) => e.id);
    await prisma.aiSettings.deleteMany({});
    await prisma.aiAnswer.deleteMany({});
    await prisma.aiLocalEndpoint.deleteMany({});
    await prisma.aiCustomerPolicy.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.endpointCommand.deleteMany({ where: { endpointId: { in: eps } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: eps } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch((e) => console.error('users:', e.message.slice(0, 200)));
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); })
  .finally(async () => {
    const logs = api?.log ?? '';
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); console.log(`\n── API output (last 4000 characters)\n${logs.slice(-4000)}`); process.exit(1); }
    process.exit(0);
  });
