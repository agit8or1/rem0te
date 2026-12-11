#!/usr/bin/env node
/**
 * The tray's chat page through Caddy (0.190, ops.next-rewrite-body-limit, §180).
 *
 * Next 16 forwards a rewritten request body through a 10 MB clone, so a chat
 * attachment near its 10 MiB cap sent to /assist through the web app's
 * rewrite arrived cut (found in 0.177). From 0.190 Caddy sends /assist/*
 * straight to the API, as /api/* always was. This suite runs a real Caddy on
 * loopback with the Caddyfiles Rem0te ships, rendered as install.sh writes
 * them (its plain-HTTP site) and as deploy/caddy/Caddyfile has it (its main
 * site, with the domain and ports moved to loopback), in front of its own API
 * from dist/ and a stub standing in for the web app, and proves:
 *
 *   - a 10 MiB − 1 KiB file sent from the page (/assist/api/attachments)
 *     arrives whole: stored with its exact size and SHA-256, read back equal;
 *   - the page itself still loads (/assist/open → 303 chat, /assist/chat,
 *     its script and style), and none of it reaches the web app;
 *   - /api/* still reaches the API and everything else the web app;
 *   - every rendered Caddyfile (both install.sh sites and the shipped one)
 *     adapts, and the access log redacts the page's one-time code, keeping
 *     the `?c=` prefix (install.sh 0.189 wrote the domain in its place).
 *
 *   cd apps/api && npx nest build
 *   CADDY_BIN=/path/to/caddy DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-assist-caddy.mjs
 *
 * Ports: ASSIST_CADDY_PORT_BASE (4781): API +0, Caddy (install.sh site) +1,
 * web stub +2, Caddy (shipped site) +3. Loopback only. Not production's Caddy
 * and not a TLS site: the HTTPS install.sh site is only adapted.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, '..', '..', '..');
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const CADDY = process.env.CADDY_BIN ?? '';
if (!CADDY || !existsSync(CADDY)) { console.error('CADDY_BIN must name a Caddy binary (2.11.9, as CI fetches it).'); process.exit(2); }
const BASE = Number(process.env.ASSIST_CADDY_PORT_BASE ?? 4781);
const [API_PORT, CADDY_PORT, WEB_PORT, SHIPPED_PORT] = [BASE, BASE + 1, BASE + 2, BASE + 3];
for (const p of [API_PORT, CADDY_PORT, WEB_PORT, SHIPPED_PORT]) if ([3000, 3001, 4000, 4001, 443, 80].includes(p)) { console.error(`Refusing port ${p}`); process.exit(2); }
const API = `http://127.0.0.1:${API_PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'assist-caddy-e2e-password-123456';
const FILE_BYTES = 10 * 1024 * 1024 - 1024;

let pass = 0, fail = 0;
const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (b) => createHash('sha256').update(b).digest('hex');
const tmp = mkdtempSync(path.join(tmpdir(), 'rem0te-assist-caddy-'));

const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(API_PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2',
  VERSION_FILE: path.join(repo, 'version.json'), MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off',
  TRAY_SWEEP: 'off', RETENTION_SWEEP: 'off', SNAPSHOT_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', AUTO_MIGRATION_SWEEP: 'off', CHAT_RETENTION_SWEEP: 'off',
  GEOIP_DB_PATH: path.join(here, 'no-geoip.mmdb'),
};
const procs = [];
function start(name, cmd, args, env) {
  const p = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  p.name = name; procs.push(p);
  return p;
}
async function stopAll() {
  for (const p of procs) if (p.exitCode === null) await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); setTimeout(() => { if (p.exitCode === null) p.kill('SIGKILL'); }, 5000); });
}
async function waitHttp(url, p) {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(url, { redirect: 'manual' }); if (r.status < 500) return; } catch { /* not yet */ } if (p.exitCode !== null) break; await sleep(200); }
  throw new Error(`${p.name} did not come up:\n${p.log.slice(-3000)}`);
}

// ── The Caddyfiles under test ───────────────────────────────────────────────
/** install.sh's Caddyfile heredocs, rendered by bash exactly as the installer writes them. */
function renderInstall(scheme, domain) {
  const src = readFileSync(path.join(repo, 'deploy/scripts/install.sh'), 'utf8');
  const blocks = [...src.matchAll(/cat > \/etc\/caddy\/Caddyfile << EOF\n([\s\S]*?)\nEOF\n/g)].map((m) => m[1]);
  if (blocks.length !== 2) throw new Error(`install.sh has ${blocks.length} Caddyfile heredocs, expected 2`);
  const body = scheme === 'http' ? blocks[0] : blocks[1];
  // `set --` makes $1 the domain, as `install.sh <domain>` does: a bare ${1} in the heredoc would expand to it.
  const r = spawnSync('bash', ['-c', `set -- "$DOMAIN"\ncat <<EOF\n${body}\nEOF`], { env: { PATH: process.env.PATH, DOMAIN: domain, SERVER_IP: '192.0.2.10' }, encoding: 'utf8' });
  if (r.status !== 0) throw new Error(`bash: ${r.stderr}`);
  return r.stdout;
}
/** The shipped Caddyfile's main site, moved to loopback. */
function shippedSite() {
  const t = readFileSync(path.join(repo, 'deploy/caddy/Caddyfile'), 'utf8');
  const i = t.indexOf('\nyour-domain.example.com {');
  let depth = 0, j = i + 1;
  for (; j < t.length; j++) { if (t[j] === '{') depth++; else if (t[j] === '}') { depth--; if (depth === 0) break; } }
  return t.slice(i + 1, j + 1);
}
const toLoopback = (site, port) => site
  .replace(/localhost:3001/g, `127.0.0.1:${API_PORT}`).replace(/localhost:3000/g, `127.0.0.1:${WEB_PORT}`)
  .replace(/^(http:\/\/)?[^\s{]+ \{/, `http://127.0.0.1:${port} {`)
  .replace(/output file \/var\/log\/caddy\/reboot-remote\.log/g, `output file ${path.join(tmp, `access-${port}.log`)}`)
  .replace(/root \* \/opt\/reboot-remote/g, `root * ${tmp}`);
const GLOBAL = '{\n    admin off\n    auto_https off\n    persist_config off\n}\n';

const created = { businesses: [], users: [] };
const webHits = [];
let webServer = null;

async function all() {
  section('The Caddyfiles: rendered, adapted, and routing /assist/* to the API');
  const installHttp = renderInstall('http', `127.0.0.1:${CADDY_PORT}`);
  const installHttps = renderInstall('https', 'rem0te.example.com');
  const shipped = readFileSync(path.join(repo, 'deploy/caddy/Caddyfile'), 'utf8');
  for (const [name, text] of [['install.sh (plain HTTP)', installHttp], ['install.sh (HTTPS)', installHttps], ['deploy/caddy/Caddyfile', shipped]]) {
    const f = path.join(tmp, `${name.replace(/\W+/g, '-')}.caddyfile`);
    writeFileSync(f, text);
    const a = spawnSync(CADDY, ['adapt', '--config', f, '--adapter', 'caddyfile'], { encoding: 'utf8' });
    check(a.status === 0, `${name}: caddy adapt accepts it`, a.stderr.slice(-600));
    const j = a.status === 0 ? a.stdout : '';
    check(/"uri":"\/api\/v1\{http\.request\.uri\}"/.test(j) && /"path":\["\/assist\/\*"\]/.test(j), `${name}: /assist/* is rewritten to /api/v1{uri}`, j.slice(0, 300));
    check((text.match(/"\$\{1\}REDACTED"/g) ?? []).length === 2, `${name}: the access log keeps the \`?c=\` prefix (\${1}REDACTED), never the domain`, text.match(/"[^"]*REDACTED"/g)?.join(' ') ?? 'none');
    check(!/rem0te\.example\.comREDACTED|127\.0\.0\.1:\d+REDACTED/.test(text), `${name}: no domain where the capture group belongs`);
  }

  section('Fixtures (synthetic): one business, its owner, one signed computer');
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `Caddy Dental ${sfx}` } });
  created.businesses.push(biz.id);
  const owner = await prisma.user.create({ data: { email: `assist-caddy-${sfx}@test.invalid`, passwordHash: await argon2.hash(PW, { type: argon2.argon2id }), firstName: 'Olive', lastName: 'Caddy', status: 'ACTIVE' } });
  created.users.push(owner.id);
  await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: biz.id, roleId: roleOwner.id } });
  const e = await prisma.endpoint.create({ data: {
    tenantId: tenant.id, customerId: biz.id, name: `FRONTDESK-${sfx}`, hostname: `FRONTDESK-${sfx}`, platform: 'Windows 11', status: 'ACTIVE', isOnline: true, isManaged: true,
    accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', updateChannel: 'signed', chatProtocol: 2, trayProtocol: 1, agentVersion: '0.44.0',
  } });
  const rid = String(100000000 + ((Math.random() * 899999999) | 0));
  const secret = randomBytes(24).toString('hex');
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });

  // The web app's stand-in: records every request; /assist must never reach it.
  const web = createServer((q, s) => { webHits.push(q.url); q.resume(); q.on('end', () => { s.writeHead(200, { 'content-type': 'text/plain' }); s.end('web'); }); });
  await new Promise((r) => web.listen(WEB_PORT, '127.0.0.1', r));
  webServer = web;

  const api = start('api', process.execPath, [path.join(dist, 'main.js')], apiEnv);
  await waitHttp(`${API}/health`, api);
  const cf1 = path.join(tmp, 'install-http.caddyfile');
  writeFileSync(cf1, GLOBAL + toLoopback(installHttp, CADDY_PORT));
  const cf2 = path.join(tmp, 'shipped.caddyfile');
  writeFileSync(cf2, GLOBAL + toLoopback(shippedSite(), SHIPPED_PORT));
  const c1 = start('caddy (install.sh)', CADDY, ['run', '--config', cf1, '--adapter', 'caddyfile'], { ...process.env, HOME: tmp, XDG_DATA_HOME: tmp, XDG_CONFIG_HOME: tmp });
  const c2 = start('caddy (shipped)', CADDY, ['run', '--config', cf2, '--adapter', 'caddyfile'], { ...process.env, HOME: tmp, XDG_DATA_HOME: tmp, XDG_CONFIG_HOME: tmp });
  await waitHttp(`http://127.0.0.1:${CADDY_PORT}/api/v1/health`, c1);
  await waitHttp(`http://127.0.0.1:${SHIPPED_PORT}/api/v1/health`, c2);

  for (const [name, port] of [['install.sh site', CADDY_PORT], ['shipped site', SHIPPED_PORT]]) {
    const ORIGIN = `http://127.0.0.1:${port}`;
    section(`Through Caddy (${name}, :${port})`);
    const hitsBefore = webHits.length;
    // The technician starts a chat through /api/*.
    const lr = await fetch(`${ORIGIN}/api/v1/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: owner.email, password: PW }) });
    const at = (lr.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/)?.[1];
    check(lr.status === 200 && !!at, '/api/* reaches the API: the owner signs in', `${lr.status}`);
    const sr = await fetch(`${ORIGIN}/api/v1/endpoints/${e.id}/chat/conversations`, { method: 'POST', headers: { 'content-type': 'application/json', cookie: `access_token=${at}` }, body: '{}' });
    const conv = (await sr.json().catch(() => ({})))?.data?.conversation;
    check(sr.status === 201 && conv?.id, 'a chat is started on the computer', `${sr.status}`);
    // The tray's one-time code, then the page, all under /assist.
    const cc = await fetch(`${API}/tray/chat-code`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ rustdeskId: rid, agentSecret: secret, localUser: 'CADDY\\alice' }) });
    const code = (await cc.json().catch(() => ({})))?.data?.code;
    check(cc.status === 200 && !!code, 'the tray mints a one-time /assist code', `${cc.status}`);
    const op = await fetch(`${ORIGIN}/assist/open?c=${encodeURIComponent(code)}`, { redirect: 'manual' });
    const cookie = (op.headers.get('set-cookie') ?? '').match(/rem0te_assist=([^;]+)/)?.[1];
    check(op.status === 303 && op.headers.get('location') === 'chat' && !!cookie && /Path=\/assist/.test(op.headers.get('set-cookie') ?? ''), '/assist/open: 303 to the page, with the /assist cookie', `${op.status} ${op.headers.get('location')}`);
    const pg = await fetch(`${ORIGIN}/assist/chat`);
    const html = await pg.text();
    check(pg.status === 200 && /text\/html/.test(pg.headers.get('content-type') ?? '') && /assist\.js/.test(html) && /default-src 'none'/.test(pg.headers.get('content-security-policy') ?? ''), 'the page loads, with its own strict CSP', `${pg.status} ${pg.headers.get('content-type')}`);
    const js = await fetch(`${ORIGIN}/assist/assist.js`), css = await fetch(`${ORIGIN}/assist/assist.css`);
    check(js.status === 200 && /javascript/.test(js.headers.get('content-type') ?? '') && css.status === 200 && /text\/css/.test(css.headers.get('content-type') ?? ''), 'its script and style load');
    const st = await fetch(`${ORIGIN}/assist/api/state`, { headers: { cookie: `rem0te_assist=${cookie}` } });
    check(st.status === 200, 'the page reads its chat with its cookie', `${st.status}`);

    const file = randomBytes(FILE_BYTES);
    const fd = new FormData();
    fd.append('clientId', randomBytes(9).toString('hex'));
    fd.append('file', new Blob([file], { type: 'application/octet-stream' }), `big-${sfx}.bin`);
    const up = await fetch(`${ORIGIN}/assist/api/attachments`, { method: 'POST', headers: { cookie: `rem0te_assist=${cookie}`, 'x-assist': '1' }, body: fd });
    const ub = await up.json().catch(() => ({}));
    const aid = ub?.data?.attachment?.id;
    check((up.status === 201 || up.status === 200) && !!aid, `a ${FILE_BYTES.toLocaleString('en')}-byte file (10 MiB − 1 KiB) uploads from the page`, `${up.status} ${JSON.stringify(ub).slice(0, 300)}`);
    const row = aid ? await prisma.chatAttachment.findUnique({ where: { id: aid }, select: { sizeBytes: true, sha256: true } }) : null;
    check(row?.sizeBytes === FILE_BYTES && row?.sha256 === sha(file), '…and arrives whole: the stored size and SHA-256 are the file\'s', JSON.stringify(row));
    const back = aid ? await fetch(`${ORIGIN}/assist/api/attachments/${aid}`, { headers: { cookie: `rem0te_assist=${cookie}` } }) : null;
    const bb = back ? Buffer.from(await back.arrayBuffer()) : Buffer.alloc(0);
    check(back?.status === 200 && bb.length === FILE_BYTES && bb.equals(file), '…and reads back byte for byte through /assist', `${back?.status} ${bb.length}`);
    const tooBig = new FormData();
    tooBig.append('clientId', randomBytes(9).toString('hex'));
    tooBig.append('file', new Blob([randomBytes(10 * 1024 * 1024 + 1)]), 'over.bin');
    const ov = await fetch(`${ORIGIN}/assist/api/attachments`, { method: 'POST', headers: { cookie: `rem0te_assist=${cookie}`, 'x-assist': '1' }, body: tooBig });
    check(ov.status === 413, 'one byte over the 10 MiB cap is still refused by the API (413), not cut on the way', `${ov.status}`);

    const root = await fetch(`${ORIGIN}/dashboard`);
    check(root.status === 200 && (await root.text()) === 'web', 'everything else still reaches the web app');
    const mine = webHits.slice(hitsBefore);
    check(mine.length === 1 && mine[0] === '/dashboard' && !mine.some((u) => u.startsWith('/assist') || u.startsWith('/api')), 'no /assist or /api request reached the web app', JSON.stringify(mine));
    await fetch(`${ORIGIN}/api/v1/endpoints/${e.id}/chat/conversations/${conv?.id}/end`, { method: 'POST', headers: { cookie: `access_token=${at}` } }).catch(() => {});
    await sleep(1200);
    const log = existsSync(path.join(tmp, `access-${port}.log`)) ? readFileSync(path.join(tmp, `access-${port}.log`), 'utf8') : '';
    check(log.includes('/assist/open?c=REDACTED') && !log.includes(code), 'the access log has /assist/open?c=REDACTED and never the code', log.split('\n').find((l) => l.includes('/assist/open')) ?? 'no line');
  }
}

async function cleanup() {
  await stopAll();
  if (webServer) { webServer.closeAllConnections?.(); await new Promise((r) => webServer.close(r)); }
  try {
    const ids = created.businesses;
    const eps = await prisma.endpoint.findMany({ where: { customerId: { in: ids } }, select: { id: true } });
    const epIds = eps.map((x) => x.id);
    await prisma.chatConversation.deleteMany({ where: { endpointId: { in: epIds } } });
    await prisma.assistSession.deleteMany({ where: { endpointId: { in: epIds } } });
    await prisma.assistCode.deleteMany({ where: { endpointId: { in: epIds } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: epIds } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: epIds } } });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } });
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (err) { console.error('cleanup:', err.message); }
  await prisma.$disconnect();
  rmSync(tmp, { recursive: true, force: true });
}

all().catch((err) => { fail++; failures.push(`crashed: ${err.stack ?? err}`); console.error(err); })
  .finally(async () => {
    const logs = procs.filter((p) => p.log).map((p) => `── ${p.name}\n${p.log.slice(-3000)}`).join('\n');
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); console.log(`\n${logs}`); process.exit(1); }
    process.exit(0);
  });
