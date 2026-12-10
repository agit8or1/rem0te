#!/usr/bin/env node
/**
 * End-to-end proof of the 0.185 portal and host-deployment security fixes
 * (§175, docs/SECURITY-AUDIT.md "0.185"), over the real routes of a scratch
 * API:
 *
 *   - M:  the posture reports the API's running unit against the shipped
 *         sandbox (host.api_sandbox), from the fixture host: the hand-edited
 *         pre-0.185 unit fails, property by property; a test process changes
 *         nothing on its host;
 *   - M1: a standard computer's per-user tray keys are bound to their Windows
 *         account. The per-computer key opens no chat, the account a body
 *         names is ignored for a per-user key, a second account neither sees
 *         nor joins the first's chat, a protocol-2 heartbeat is never asked to
 *         pair the per-computer key, only hashes are stored, and the keys go
 *         with the computer;
 *   - L1: the token-less pool is capped per source address and answers
 *         nothing about hbbs; refused authentications write one audit row a
 *         minute per computer and reason, then carry the count;
 *   - L3: an anonymous request's typed RustDesk ID matches only its own
 *         business's computer;
 *   - L4: Quick Connect's download names only a platform from the closed
 *         list (`toString` and friends are 404) and a switched-off one is 404;
 *   - Info: a hostname's bidi override is stripped at the heartbeat, and a
 *         formula behind a leading space is neutralised in the device CSV.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-security-audit-0185.mjs
 *
 * Self-starting: its own API from dist/ on SEC185_API_PORT (4781; 4782–4789
 * reserved). INTEGRATION, not a real host or Windows: the host is a fixture,
 * the tray and heartbeat are simulated over their routes.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.SEC185_API_PORT ?? 4781);
if (PORT < 4781 || PORT > 4789) { console.error(`Refusing port ${PORT}: 4781–4789 only.`); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'sec185-e2e-password-123456';

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const rid = () => String(100000000 + ((Math.random() * 899999999) | 0));

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  SECURITY_HOST_FIXTURE: path.join(here, 'fixtures', 'host-security.json'),
  MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off', TRAY_SWEEP: 'off',
  RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', SCORE_SWEEP: 'off', SECURITY_SWEEP: 'off', VULN_FEED_SWEEP: 'off',
  MDM_SWEEP: 'off', BACKUP_SYNC_SWEEP: 'off', TERMINAL_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', WARRANTY_SWEEP: 'off', SECURITY_WEBHOOK_SWEEP: 'off',
};
let api;
function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
}
async function stopApi() { if (!api || api.exitCode !== null) return; await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
const pace = () => new Promise((res) => setTimeout(res, 60));
async function req(method, p, { s, body, headers = {}, cookie, from } = {}) {
  await pace();
  const h = { 'x-forwarded-for': from ?? s?.ip ?? ip(), ...headers };
  if (body !== undefined) h['content-type'] = 'application/json';
  const c = [s?.cookie, cookie].filter(Boolean).join('; ');
  if (c) h.cookie = c;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body !== undefined ? JSON.stringify(body) : undefined, redirect: 'manual' });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, data: j?.data, text, headers: r.headers };
}
async function login(email) {
  const s = { ip: ip() };
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': s.ip }, body: JSON.stringify({ email, password: PW }) });
  const mm = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !mm) throw new Error(`login ${email}: ${r.status} ${await r.text()}`);
  s.cookie = `access_token=${mm[1]}`;
  return s;
}
const code = (r) => r.body?.code ?? r.body?.message?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body ?? '').slice(0, 400)}`;

const created = { businesses: [], users: [], endpoints: [] };
let savedQc = null;

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const startedAt = new Date();

  section('Fixtures (synthetic): two businesses, a Platform Admin, a standard computer and two signed ones');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Acme 185 ${sfx}` } });
  const birch = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Birch 185 ${sfx}` } });
  created.businesses.push(acme.id, birch.id);
  const admin = await prisma.user.create({ data: { email: `sec185-admin-${sfx}@test.invalid`, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: 'Admin', lastName: '185', status: 'ACTIVE', isPlatformAdmin: true } });
  created.users.push(admin.id);
  const mkEp = async (biz, hostname, channel = 'signed') => {
    const e = await prisma.endpoint.create({ data: {
      tenantId: tenant.id, customerId: biz.id, name: hostname, hostname, platform: 'Windows 11', status: 'ACTIVE', isOnline: true, isManaged: true,
      lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: channel, agentVersion: '0.185.0',
      chatProtocol: channel === 'signed' ? 2 : null, trayProtocol: channel === 'signed' ? 1 : null,
    } });
    created.endpoints.push(e.id);
    const r = rid(), secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: r, agentSecretHash: sha(secret) } });
    return { id: e.id, rid: r, secret, hostname };
  };
  const std = await mkEp(acme, `STD-${sfx}`, 'legacy');
  const aPC = await mkEp(acme, `ACME-${sfx}`);
  const bPC = await mkEp(birch, `BIRCH-${sfx}`);
  savedQc = (await prisma.platformSettings.findUnique({ where: { id: 'singleton' }, select: { quickConnectWindows: true, quickConnectMacos: true, quickConnectLinux: true } }));
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, create: { id: 'singleton', quickConnectWindows: true, quickConnectLinux: false }, update: { quickConnectWindows: true, quickConnectLinux: false } });

  startApi();
  await waitUp();
  const S = { admin: await login(admin.email) };
  let r;

  // ── M: the posture ─────────────────────────────────────────────────────────
  section('M: the API\'s own sandbox, judged from the fixture host');
  r = await req('GET', '/admin/security/posture', { s: S.admin });
  const f = (r.data?.findings ?? []).find((x) => x.id === 'host.api_sandbox');
  check(r.status === 200 && f?.status === 'fail' && f.severity === 'high', 'the pre-0.185 hand-edited unit (sandbox off) is a high-severity failure', msg(r).slice(0, 300) + JSON.stringify(f));
  check(!!f && ['NoNewPrivileges', 'PrivateTmp', 'ProtectSystem', 'CapabilityBoundingSet'].every((k) => f.evidence.includes(`${k}=`)) && /rem0te-hostd\.socket is inactive/.test(f.evidence),
    'its evidence names each property that differs, and the helper\'s socket state', JSON.stringify(f?.evidence));
  r = await req('POST', '/admin/security/findings/host.api_sandbox/accept', { s: S.admin, body: { reason: 'try to hide it' } });
  check(r.status >= 400, 'the sandbox finding cannot be accepted as a risk (not on the closed list)', msg(r));

  // ── M1: per-user tray keys ─────────────────────────────────────────────────
  section('M1: per-user tray keys on a standard computer');
  const ALICE = 'ACME\\alice', BOB = 'ACME\\bob';
  const pair = (localUser) => req('POST', '/tray/pair', { body: { rustdeskId: std.rid, agentSecret: std.secret, ...(localUser ? { localUser } : {}) } });
  const pa = await pair(ALICE), pb = await pair(BOB), ps = await pair(null);
  const kA = pa.data?.trayKey, kB = pb.data?.trayKey, kS = ps.data?.trayKey;
  check(pa.status === 200 && pb.status === 200 && ps.status === 200 && new Set([kA, kB, kS]).size === 3, 'the heartbeat pairs a key for each account, and the per-computer key still pairs (older scripts)', [msg(pa), msg(pb), msg(ps)].join(' | '));
  const rows = await prisma.trayUserKey.findMany({ where: { endpointId: std.id }, orderBy: { localUser: 'asc' } });
  check(rows.length === 2 && rows[0].localUser === ALICE && rows[0].keyHash === sha(kA.split('.')[1]) && !JSON.stringify(rows).includes(kA.split('.')[1]), 'two TrayUserKey rows, account and hash only', JSON.stringify(rows.map((x) => x.localUser)));
  const pairedAudit = await prisma.activityLog.findMany({ where: { action: 'TRAY_PAIRED', resourceId: std.id, createdAt: { gte: startedAt } } });
  check(pairedAudit.length === 3 && pairedAudit.every((a) => !/alice|bob/i.test(JSON.stringify(a.metadata))) && pairedAudit.filter((a) => a.metadata.perUser === true).length === 2, 'TRAY_PAIRED for each, naming no account', JSON.stringify(pairedAudit.map((a) => a.metadata)));
  r = await req('POST', '/tray/chat-code', { body: { trayKey: kS, localUser: ALICE } });
  check(r.status === 403 && code(r) === 'TRAY_USER_KEY_REQUIRED', 'the per-computer key (readable by every local user) opens no chat, whatever account it names', msg(r));
  r = await req('POST', '/tray/chat-code', { body: { trayKey: kB, localUser: ALICE } });
  check(r.status === 200, 'Bob\'s key asks for a code naming Alice…', msg(r));
  const codeRow = r.data?.code ? await prisma.assistCode.findUnique({ where: { codeHash: sha(r.data.code) } }) : null;
  check(codeRow?.localUser === BOB, '…and gets Bob\'s: the body\'s account is ignored for a per-user key', JSON.stringify(codeRow?.localUser));
  // Alice opens a chat from her own window.
  const open = async (key) => {
    const c = await req('POST', '/tray/chat-code', { body: { trayKey: key } });
    const o = await fetch(`${API}/assist/open?c=${encodeURIComponent(c.data?.code ?? '')}`, { redirect: 'manual', headers: { 'x-forwarded-for': ip() } });
    const m = (o.headers.get('set-cookie') ?? '').match(/rem0te_assist=([^;]+)/);
    return m ? `rem0te_assist=${m[1]}` : null;
  };
  const cA = await open(kA), cB = await open(kB);
  r = await req('POST', '/assist/api/start', { cookie: cA, headers: { 'x-assist': '1' }, body: { text: 'Alice needs help', clientId: randomBytes(9).toString('hex') } });
  check(r.status === 201 || r.status === 200, 'Alice starts a chat from her window', msg(r));
  const conv = await prisma.chatConversation.findFirst({ where: { endpointId: std.id, status: 'OPEN' } });
  check(conv?.deviceUser === ALICE, 'the chat is Alice\'s', JSON.stringify(conv?.deviceUser));
  r = await req('GET', '/assist/api/state', { cookie: cB });
  check(r.status === 200 && !JSON.stringify(r.body).includes('Alice needs help'), 'Bob\'s window does not see Alice\'s transcript', msg(r).slice(0, 300));
  r = await req('POST', '/assist/api/start', { cookie: cB, headers: { 'x-assist': '1' }, body: { text: 'I am Alice', clientId: randomBytes(9).toString('hex') } });
  check(r.status === 409 && code(r) === 'CHAT_OTHER_USER', 'Bob cannot start or join it', msg(r));
  r = await req('POST', '/tray/status', { body: { trayKey: kS, localUser: ALICE } });
  check(r.status === 200 && (r.data?.chat?.open !== true || r.data?.chat?.otherUser === true), 'the per-computer key\'s status does not show Alice\'s chat as its own', JSON.stringify(r.data?.chat));
  r = await req('POST', '/tray/status', { body: { trayKey: kA, localUser: BOB } });
  check(r.status === 200 && r.data?.chat?.open === true && !r.data.chat.otherUser, 'Alice\'s key shows her chat (whatever account the body names)', JSON.stringify(r.data?.chat));
  r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: std.rid, agentSecret: std.secret, hostname: std.hostname, platform: 'Windows', updateChannel: 'legacy', agentTray: 2 } });
  const tp = await prisma.endpoint.findUnique({ where: { id: std.id }, select: { trayProtocol: true } });
  check(r.status === 200 && r.data?.tray === null && tp.trayProtocol === 2, 'a protocol-2 heartbeat is not asked to pair the per-computer key, and the tray is recorded', `${msg(r).slice(0, 200)} ${JSON.stringify(tp)}`);
  r = await req('POST', '/tray/pair', { body: { rustdeskId: aPC.rid, agentSecret: aPC.secret, localUser: ALICE } });
  check(r.status === 409 && code(r) === 'TRAY_SIGNED', 'the signed agent\'s tray gets no per-user key either', msg(r));

  // ── L1: the pool and refused authentications ───────────────────────────────
  section('L1: the token-less pool is bounded; refusals are aggregated');
  const SRC = `10.185.${(Math.random() * 250) | 0}.7`;
  const filler = [];
  for (let i = 0; i < 49; i++) filler.push({ tenantId: null, name: `fill-${sfx}-${i}`, status: 'PENDING_ENROLLMENT', arrivedVia: 'heartbeat', sourceIp: SRC });
  await prisma.endpoint.createMany({ data: filler });
  const hbNew = (from) => req('POST', '/enrollment/heartbeat', { from, body: { rustdeskId: rid(), agentSecret: randomBytes(24).toString('hex'), hostname: `POOL-${sfx}`, platform: 'Windows' } });
  r = await hbNew(SRC);
  check(r.status === 200 && r.data?.found === false && r.data.authenticated === true && !('rustdeskRegistered' in r.data), 'the 50th from one address is admitted, and told nothing about hbbs', msg(r));
  r = await hbNew(SRC);
  check(r.status === 429 && code(r) === 'POOL_FULL' && /unassigned pool full \(source_full\)/.test(api.log), 'the 51st from that address is refused (429 POOL_FULL, logged as the per-address cap), and nothing is created', msg(r));
  const fromSrc = await prisma.endpoint.count({ where: { sourceIp: SRC, tenantId: null } });
  check(fromSrc === 50, 'exactly 50 pending from that address', String(fromSrc));
  r = await hbNew(ip());
  check(r.status === 200 && r.data?.found === false, 'another address still may', msg(r));
  await prisma.endpoint.deleteMany({ where: { OR: [{ sourceIp: SRC, tenantId: null }, { name: `POOL-${sfx}` }, { hostname: `POOL-${sfx}` }] } });

  const before = await prisma.activityLog.count({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', resourceId: aPC.id } });
  for (let i = 0; i < 6; i++) await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: aPC.rid, agentSecret: randomBytes(24).toString('hex'), hostname: aPC.hostname, platform: 'Windows' } });
  const after = await prisma.activityLog.count({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', resourceId: aPC.id } });
  check(after - before === 1, 'six refused heartbeats for one computer in a minute: one sealed row, not six', String(after - before));
  const unknownBefore = await prisma.activityLog.count({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', createdAt: { gte: startedAt }, metadata: { path: ['reason'], equals: 'tray_key_unauthenticated' } } });
  for (let i = 0; i < 6; i++) await req('POST', '/tray/status', { body: { trayKey: `tk_${randomBytes(12).toString('hex')}.${'A'.repeat(43)}` } });
  const unknownAfter = await prisma.activityLog.count({ where: { action: 'ENDPOINT_HEARTBEAT_REJECTED', createdAt: { gte: startedAt }, metadata: { path: ['reason'], equals: 'tray_key_unauthenticated' } } });
  check(unknownAfter - unknownBefore <= 1, 'six guessed tray keys (each a new id): at most one row — the id is the caller\'s to vary', String(unknownAfter - unknownBefore));

  // ── L3: support intake matches ─────────────────────────────────────────────
  section('L3: an anonymous request\'s typed ID matches only its own business');
  const mkReq = (biz, reported) => prisma.supportRequest.create({ data: { tenantId: tenant.id, customerId: biz.id, origin: 'PUBLIC', description: 'help', reportedRustdeskId: reported, statusTokenHash: sha(randomBytes(16)), statusExpiresAt: new Date(Date.now() + 86400_000) } });
  const inBirch = await mkReq(birch, aPC.rid), inAcme = await mkReq(acme, aPC.rid);
  r = await req('GET', `/support-requests/${inBirch.id}`, { s: S.admin });
  check(r.status === 200 && r.data?.computer === null, 'a Birch request naming Acme\'s computer\'s ID shows no computer (it did, to anyone seeing both)', msg(r).slice(0, 300));
  r = await req('GET', `/support-requests/${inAcme.id}`, { s: S.admin });
  check(r.status === 200 && r.data?.computer?.id === aPC.id, 'the same ID on an Acme request is Acme\'s computer', msg(r).slice(0, 300));
  r = await req('GET', `/support-requests?businessId=${birch.id}`, { s: S.admin });
  const listed = (r.data ?? []).find?.((x) => x.id === inBirch.id) ?? (r.data?.items ?? []).find?.((x) => x.id === inBirch.id);
  check(r.status === 200 && listed && listed.computer === null, 'and the queue says the same', msg(r).slice(0, 300));

  // ── L4: Quick Connect ──────────────────────────────────────────────────────
  section('L4: Quick Connect names only a platform it offers');
  for (const os of ['toString', 'constructor', '__proto__', 'hasOwnProperty']) {
    r = await req('GET', `/public/quick-connect/download/${os}`);
    check(r.status === 404, `download/${os}: 404, never a launcher`, msg(r).slice(0, 200));
  }
  r = await req('GET', '/public/quick-connect/download/linux');
  check(r.status === 404 && code(r) === 'NOT_FOUND', 'a switched-off platform: 404', msg(r).slice(0, 200));

  // ── Info: device text and CSV ──────────────────────────────────────────────
  section('Info: device text at the heartbeat, CSV cells in the export');
  r = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: bPC.rid, agentSecret: bPC.secret, hostname: `BI\u202ERCH\u200B-${sfx}`, platform: 'Windows' } });
  const h = await prisma.endpoint.findUnique({ where: { id: bPC.id }, select: { hostname: true } });
  check(r.status === 200 && h.hostname === `BIRCH-${sfx}`, 'a bidi override and a zero-width space are stripped from a reported hostname', JSON.stringify(h.hostname));
  await prisma.endpoint.update({ where: { id: aPC.id }, data: { name: ' =HYPERLINK("http://x")' } });
  const er = await fetch(`${API}/endpoints/list/export.csv?businessId=${acme.id}`, { headers: { cookie: S.admin.cookie, 'x-forwarded-for': S.admin.ip } });
  const csv = await er.text();
  check(er.status === 200 && csv.includes(`"' =HYPERLINK(""http://x"")"`) && !csv.includes(`," =HYPERLINK`), 'a formula behind a leading space is neutralised in the device CSV', csv.split('\n').find((l) => l.includes('HYPERLINK')) ?? csv.slice(0, 300));

  // ── Cascade ────────────────────────────────────────────────────────────────
  section('The keys go with the computer');
  await prisma.endpoint.delete({ where: { id: std.id } });
  created.endpoints = created.endpoints.filter((x) => x !== std.id);
  check(await prisma.trayUserKey.count({ where: { endpointId: std.id } }) === 0, 'deleting the computer deletes its per-user tray keys');
}

try {
  await all();
} catch (e) {
  fail++; failures.push(`crashed: ${e.stack ?? e}`);
  console.error(e);
  if (api?.log) console.error(api.log.slice(-2000));
} finally {
  await stopApi();
  try {
    if (savedQc) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: savedQc });
    await prisma.supportRequest.deleteMany({ where: { customerId: { in: created.businesses } } });
    await prisma.chatConversation.deleteMany({ where: { endpointId: { in: created.endpoints } } }).catch(() => {});
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } });
    await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error(`cleanup: ${e.message}`); }
  await prisma.$disconnect();
}
console.log(`\n${pass} passed, ${fail} failed`);
if (fail) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
