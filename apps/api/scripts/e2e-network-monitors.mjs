#!/usr/bin/env node
/**
 * End-to-end proof of 0.270 (§273, mon.snmp-network): basic network
 * monitoring through the real API, its sweep and the existing alert pipeline,
 * against loopback stand-ins only:
 *
 *   - a TCP listener, an HTTP server and an SNMP responder (v2c, and v3 with
 *     HMAC-SHA-256-192 and AES-128-CFB) written in this file, independently of
 *     the API's own SNMP code, on 127.0.0.1 ports the system picks;
 *   - the server's SSRF rule: metadata and link-local targets refused at save,
 *     loopback refused at probe time (unknown, never down, no alert) until a
 *     Platform Admin allows 127.0.0.0/8, which only a Platform Admin may set
 *     only after a fresh confirmation (network.allowlist, on by default), and
 *     which takes no public, link-local or metadata range;
 *   - failures raise ONE MonitorAlert (kind NETWORK_MONITOR, the customer, no
 *     computer) after the monitor's threshold, the customer's notification
 *     policy posts it to a loopback webhook, two good checks resolve it and the
 *     webhook is told; a maintenance window naming the monitor holds it;
 *   - HTTP status and keyword; SNMP v2c and v3 thresholds; a wrong v3
 *     passphrase is snmp_auth; the community and passphrases are never in an
 *     API answer, an alert, a webhook, an audit row or the database in clear;
 *   - an agent check: staged as a tcp_port diagnostic run requested by the
 *     person who saved the monitor, handed out by an authenticated heartbeat,
 *     answered as heartbeat.ps1 answers, feeding the same alert; not audited
 *     run by run and not in the computer's run history; a saver who loses
 *     access stops the check (not_delivered: unknown, never down);
 *   - scope: another business's owner gets 404 on every monitor route, a
 *     view-only user 403 on writes; caps per customer.
 *   - 0.302 (mon.network-https-e2e): HTTPS against a loopback TLS server whose
 *     certificates a throwaway test CA made with openssl in a temporary
 *     directory. Only the scratch API this suite starts trusts that CA
 *     (NODE_EXTRA_CA_CERTS on its own process; nothing in the API changes and
 *     nothing else on the host is told). The monitor types `localhost`; a
 *     certificate for that name and long-lived is up with its days left; one
 *     inside the expiry window is cert_expiring; a certificate for another
 *     name, one from an untrusted CA and a TLS 1.1-only server are tls_failed.
 *
 *   cd apps/api && npx nest build
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-network-monitors.mjs
 *
 * Port 5091 (the API; 5092 reserved). MONITOR_SWEEP on every 2 s and
 * NETWORK_MONITOR_TICK_SECONDS=1. It refuses a database whose name lacks
 * "scratch" or "test" and removes what it created. No outside host is ever
 * contacted.
 */
import { PrismaClient } from '@prisma/client';
import argon2 from 'argon2';
import { execFileSync, spawn } from 'node:child_process';
import { createCipheriv, createDecipheriv, createHash, createHmac, randomBytes } from 'node:crypto';
import dgram from 'node:dgram';
import { lookup } from 'node:dns/promises';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const PORT = Number(process.env.NETMON_API_PORT ?? 5091);
if ([3000, 3001, 4000, 4001, 443].includes(PORT)) { console.error(`Refusing port ${PORT}`); process.exit(2); }
const BASE = `http://127.0.0.1:${PORT}/api/v1`;
const prisma = new PrismaClient();
const sfx = randomBytes(3).toString('hex');
const PW = 'netmon-e2e-password-271';
const COMMUNITY = `nm-community-${sfx}`;
const AUTHPASS = `nm-auth-pass-${sfx}`;
const PRIVPASS = `nm-priv-pass-${sfx}`;
const SECRETS = [COMMUNITY, AUTHPASS, PRIVPASS];

let pass = 0, fail = 0;
const failures = [];
// Only report the test name and an optional HTTP status. A response or error body can contain line
// breaks, terminal controls or credentials, including on a failing check.
const label = (value) => JSON.stringify(String(value)).slice(1, -1).replace(/[\r\n\u007f-\u009f\u2028\u2029]/g, ' ');
const check = (c, n, detail) => {
  const name = label(n);
  if (c) { pass++; console.log('✓ %s', name); }
  else {
    fail++;
    const status = typeof detail === 'string' && /^HTTP [1-5][0-9]{2}$/.test(detail) ? Number(detail.slice(5)) : null;
    const line = status ? name + ' HTTP ' + status : name;
    failures.push(line);
    console.log('✗ %s', line);
  }
};
const controlCodes = [...Array.from({ length: 32 }, (_, i) => i), ...Array.from({ length: 33 }, (_, i) => i + 127), 0x2028, 0x2029];
const probeLabel = label('probe' + String.fromCharCode(...controlCodes) + '[31m');
check(probeLabel.startsWith('probe') && probeLabel.endsWith('[31m')
  && controlCodes.every((code) => !probeLabel.includes(String.fromCharCode(code))), 'monitor log labels stay on one line');
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const J = (x) => JSON.stringify(x, (_k, v) => (typeof v === 'bigint' ? String(v) : v));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const noSecret = (x) => { const s = typeof x === 'string' ? x : J(x); return !SECRETS.some((k) => s.includes(k)); };

// ── Loopback stand-ins ───────────────────────────────────────────────────────

const listen = (srv) => new Promise((r) => srv.listen(0, '127.0.0.1', () => r(srv.address().port)));
let tcpServer = net.createServer((s) => s.end());
const TCP_PORT = await listen(tcpServer);
const tcpUp = async (on) => {
  if (on && !tcpServer.listening) { tcpServer = net.createServer((s) => s.end()); await new Promise((r) => tcpServer.listen(TCP_PORT, '127.0.0.1', r)); }
  if (!on && tcpServer.listening) await new Promise((r) => tcpServer.close(r));
};
let webState = { status: 200, body: 'service status: HEALTHY' };
const webSeen = [];
const web = http.createServer((q, s) => { webSeen.push({ url: q.url, host: q.headers.host }); s.writeHead(webState.status, { 'content-type': 'text/plain' }); s.end(webState.body); });
const WEB_PORT = await listen(web);
const hooks = [];
const hookServer = http.createServer((q, s) => { let b = ''; q.on('data', (d) => { b += d; }); q.on('end', () => { hooks.push(b); s.writeHead(200); s.end('ok'); }); });
const HOOK_PORT = await listen(hookServer);

// 0.302 (mon.network-https-e2e): a throwaway test CA and an HTTPS server on loopback. The CA's
// certificate is handed to the scratch API alone (NODE_EXTRA_CA_CERTS in its env below).
const pki = fs.mkdtempSync(path.join(os.tmpdir(), 'nm-https-'));
const ossl = (...a) => execFileSync('openssl', a, { cwd: pki, stdio: ['ignore', 'pipe', 'pipe'] });
function mkCa(tag) {
  ossl('req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${tag}.key`, '-out', `${tag}.crt`, '-days', '400',
    '-subj', `/CN=Rem0te e2e ${tag} ${sfx}`, '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign');
  return tag;
}
function mkLeaf(ca, name, days, tag) {
  fs.writeFileSync(path.join(pki, `${tag}.ext`), `subjectAltName=DNS:${name}\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n`);
  ossl('req', '-new', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', `${tag}.key`, '-out', `${tag}.csr`, '-subj', `/CN=${name}`);
  ossl('x509', '-req', '-in', `${tag}.csr`, '-CA', `${ca}.crt`, '-CAkey', `${ca}.key`, '-set_serial', String(1000 + Math.floor(Math.random() * 1e6)), '-days', String(days), '-out', `${tag}.crt`, '-extfile', `${tag}.ext`);
  return { key: fs.readFileSync(path.join(pki, `${tag}.key`)), cert: fs.readFileSync(path.join(pki, `${tag}.crt`)) };
}
const TEST_CA = mkCa('ca');
mkCa('rogue');
const LEAF = {
  good: mkLeaf(TEST_CA, 'localhost', 365, 'good'),
  soon: mkLeaf(TEST_CA, 'localhost', 10, 'soon'),
  wrongName: mkLeaf(TEST_CA, `other-${sfx}.example.com`, 365, 'wrongname'),
  rogue: mkLeaf('rogue', 'localhost', 365, 'rogueleaf'),
};
const httpsSeen = [];
const tlsApp = (q, s) => { httpsSeen.push({ url: q.url, host: q.headers.host, sni: q.socket.servername }); s.writeHead(200, { 'content-type': 'text/plain' }); s.end('service status: HEALTHY'); };
// One server per address `localhost` may resolve to here, on the same port, so the probe finds it whichever comes first.
const tlsServers = [https.createServer({ ...LEAF.good, minVersion: 'TLSv1.2' }, tlsApp)];
const TLS_PORT = await listen(tlsServers[0]);
const localhostAddrs = (await lookup('localhost', { all: true, verbatim: true }).catch(() => [])).map((x) => x.address);
if (localhostAddrs.includes('::1')) {
  const v6 = https.createServer({ ...LEAF.good, minVersion: 'TLSv1.2' }, tlsApp);
  if (await new Promise((r) => { v6.once('error', () => r(false)); v6.listen(TLS_PORT, '::1', () => r(true)); })) tlsServers.push(v6);
}
/** Serve `leaf` (and optionally only TLS 1.1) on every new connection from now on. */
const tlsServe = (leaf, { tls11 = false } = {}) => { for (const srv of tlsServers) srv.setSecureContext({ ...leaf, ...(tls11 ? { minVersion: 'TLSv1', maxVersion: 'TLSv1.1', ciphers: 'DEFAULT:@SECLEVEL=0' } : { minVersion: 'TLSv1.2' }) }); };

// An SNMP responder written from the RFCs, sharing no code with the API.
const B = {
  len: (n) => (n < 128 ? Buffer.from([n]) : n < 256 ? Buffer.from([0x81, n]) : Buffer.from([0x82, n >> 8, n & 255])),
  tlv: (t, v) => Buffer.concat([Buffer.from([t]), B.len(v.length), v]),
  seq: (...p) => B.tlv(0x30, Buffer.concat(p)),
  oct: (v) => B.tlv(0x04, Buffer.isBuffer(v) ? v : Buffer.from(v)),
  int: (n) => { const b = []; let x = n; do { b.unshift(x & 255); x = Math.floor(x / 256); } while (x > 0); if (b[0] & 0x80) b.unshift(0); return B.tlv(0x02, Buffer.from(b)); },
  read: (buf, o) => { let l = buf[o + 1], p = o + 2; if (l & 0x80) { const n = l & 0x7f; l = 0; for (let i = 0; i < n; i++) l = l * 256 + buf[p + i]; p += n; } return { tag: buf[o], at: p, end: p + l, v: buf.subarray(p, p + l) }; },
  kids: (buf, n) => { const out = []; for (let p = n.at; p < n.end;) { const c = B.read(buf, p); out.push(c); p = c.end; } return out; },
  uint: (n) => { let x = 0; for (const b of n.v) x = x * 256 + b; return x; },
  oidStr: (v) => { const a = [Math.floor(v[0] / 40), v[0] % 40]; let x = 0; for (const b of v.subarray(1)) { x = x * 128 + (b & 0x7f); if (!(b & 0x80)) { a.push(x); x = 0; } } return a.join('.'); },
  oid: (s) => { const a = s.split('.').map(Number); const o = [a[0] * 40 + a[1]]; for (const x of a.slice(2)) { const g = [x & 0x7f]; for (let y = Math.floor(x / 128); y > 0; y = Math.floor(y / 128)) g.unshift((y & 0x7f) | 0x80); o.push(...g); } return B.tlv(0x06, Buffer.from(o)); },
};
const snmpValues = new Map([
  ['1.3.6.1.2.1.2.2.1.8.1', () => B.int(snmpState.ifOper)],
  ['1.3.6.1.2.1.1.5.0', () => B.oct(`core-sw-${sfx}`)],
  ['1.3.6.1.2.1.2.2.1.10.1', () => B.tlv(0x41, Buffer.from([0x00, 0xde, 0xad, 0xbe, 0xef]))],
]);
const snmpState = { ifOper: 1, requests: 0, v3Auth: 0, v3Bad: 0 };
const ENGINE = Buffer.concat([Buffer.from('80001f8804', 'hex'), randomBytes(6)]);
const BOOTS = 7, T0 = Date.now();
const kdf = (pw) => { const p = Buffer.from(pw); const big = Buffer.alloc(1048576); for (let i = 0; i < big.length; i++) big[i] = p[i % p.length]; const ku = createHash('sha256').update(big).digest(); return createHash('sha256').update(Buffer.concat([ku, ENGINE, ku])).digest(); };
const AUTHKEY = kdf(AUTHPASS), PRIVKEY = kdf(PRIVPASS);
const vbList = (oids) => B.seq(...oids.map((o) => B.seq(B.oid(o), snmpValues.has(o) ? snmpValues.get(o)() : Buffer.from([0x80, 0]))));
const snmp = dgram.createSocket('udp4');
snmp.on('message', (msg, rinfo) => {
  try {
    snmpState.requests++;
    const top = B.read(msg, 0); const k = B.kids(msg, top);
    const ver = B.uint(k[0]);
    const reply = (b) => snmp.send(b, rinfo.port, rinfo.address);
    if (ver === 1) {
      if (k[1].v.toString() !== COMMUNITY) return; // a wrong community gets silence, as from a real agent
      const pdu = B.kids(msg, k[2]); const rid = B.uint(pdu[0]);
      const oids = B.kids(msg, pdu[3]).map((vb) => B.oidStr(B.kids(msg, vb)[0].v));
      reply(B.seq(B.int(1), B.oct(COMMUNITY), B.tlv(0xa2, Buffer.concat([B.int(rid), B.int(0), B.int(0), vbList(oids)]))));
      return;
    }
    if (ver !== 3) return;
    const g = B.kids(msg, k[1]); const msgId = B.uint(g[0]); const flags = g[2].v[0];
    const spNode = B.read(msg, k[2].at); const sp = B.kids(msg, spNode);
    const time = Math.floor((Date.now() - T0) / 1000) + 100;
    const report = (oid) => reply(B.seq(B.int(3), B.seq(B.int(msgId), B.int(65507), B.oct(Buffer.from([0])), B.int(3)),
      B.oct(B.seq(B.oct(ENGINE), B.int(BOOTS), B.int(time), B.oct(''), B.oct(''), B.oct(''))),
      B.seq(B.oct(ENGINE), B.oct(''), B.tlv(0xa8, Buffer.concat([B.int(0), B.int(0), B.int(0), B.seq(B.seq(B.oid(oid), B.tlv(0x41, Buffer.from([1]))))])))));
    if (!(flags & 1)) { report('1.3.6.1.6.3.15.1.1.4.0'); return; } // discovery: unknown engine id
    if (sp[3].v.toString() !== 'nmuser') { report('1.3.6.1.6.3.15.1.1.3.0'); return; }
    const copy = Buffer.from(msg); copy.fill(0, sp[4].at, sp[4].end);
    const mac = createHmac('sha256', AUTHKEY).update(copy).digest().subarray(0, 24);
    if (!mac.equals(sp[4].v)) { snmpState.v3Bad++; report('1.3.6.1.6.3.15.1.1.5.0'); return; }
    snmpState.v3Auth++;
    const iv = Buffer.alloc(16); iv.writeUInt32BE(B.uint(sp[1]), 0); iv.writeUInt32BE(B.uint(sp[2]), 4); sp[5].v.copy(iv, 8);
    const d = createDecipheriv('aes-128-cfb', PRIVKEY.subarray(0, 16), iv);
    const plain = Buffer.concat([d.update(k[3].v), d.final()]);
    const sc = B.kids(plain, B.read(plain, 0)); const pdu = B.kids(plain, sc[2]); const rid = B.uint(pdu[0]);
    const oids = B.kids(plain, pdu[3]).map((vb) => B.oidStr(B.kids(plain, vb)[0].v));
    const scoped = B.seq(B.oct(ENGINE), B.oct(''), B.tlv(0xa2, Buffer.concat([B.int(rid), B.int(0), B.int(0), vbList(oids)])));
    const salt = randomBytes(8);
    const iv2 = Buffer.alloc(16); iv2.writeUInt32BE(BOOTS, 0); iv2.writeUInt32BE(time, 4); salt.copy(iv2, 8);
    const c = createCipheriv('aes-128-cfb', PRIVKEY.subarray(0, 16), iv2);
    const enc = Buffer.concat([c.update(scoped), c.final()]);
    const mark = randomBytes(24);
    const out = B.seq(B.int(3), B.seq(B.int(msgId), B.int(65507), B.oct(Buffer.from([0x03])), B.int(3)),
      B.oct(B.seq(B.oct(ENGINE), B.int(BOOTS), B.int(time), B.oct('nmuser'), B.oct(mark), B.oct(salt))), B.oct(enc));
    const at = out.indexOf(mark); out.fill(0, at, at + 24);
    createHmac('sha256', AUTHKEY).update(out).digest().subarray(0, 24).copy(out, at);
    reply(out);
  } catch { /* a malformed request gets silence */ }
});
await new Promise((r) => snmp.bind(0, '127.0.0.1', r));
const SNMP_PORT = snmp.address().port;

// ── The API ──────────────────────────────────────────────────────────────────

const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback', HBBS_PRESENCE_HOST: '127.0.0.2', AGENT_AUTO_UPDATE: 'off',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'), FRONTEND_URL: 'http://scratch.example.com:3100',
  MONITOR_SWEEP: 'on', MONITOR_SWEEP_SECONDS: '2', NETWORK_MONITOR_TICK_SECONDS: '1', AUDIT_SEALER: 'off',
  // 0.302: the test CA is trusted by this scratch API process only.
  NODE_EXTRA_CA_CERTS: path.join(pki, `${TEST_CA}.crt`),
};
for (const k of Object.keys(env)) if (/_SWEEP$/.test(k) && !['MONITOR_SWEEP'].includes(k)) delete env[k];
delete env.NETWORK_MONITOR_SWEEP; delete env.INTEGRATION_PEERS_FILE; delete env.MSA_GRANTS;
let api = null;
async function startApi() {
  api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
  for (let i = 0; i < 120; i++) { try { const r = await fetch(`${BASE}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`api did not come up:\n${api.log.slice(-3000)}`);
}
async function stopApi() { if (api && api.exitCode === null && api.signalCode === null) await new Promise((r) => { api.once('exit', r); api.kill('SIGTERM'); }); }
async function req(method, p, { s, body } = {}) {
  await sleep(50);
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
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const stepAction = (r) => r.body?.action ?? r.body?.message?.action ?? r.body?.error?.action;
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status} ${J(r.body)}`);
  return { ...s, stepUp: m[1] };
}
const msg = (r) => `HTTP ${r.status}`;
const waitFor = async (fn, ms = 20_000) => { const end = Date.now() + ms; for (;;) { const v = await fn(); if (v) return v; if (Date.now() > end) return null; await sleep(300); } };
const created = { businesses: [], users: [], endpoints: [] };
let setGlobalPolicy = false;

/** Run `n` more checks of a monitor, each started now (after whatever the caller changed), and return the row after the last. */
async function checks(id, n = 1, ms = 20_000) {
  let m = null;
  for (let i = 0; i < n; i++) {
    // Settle: a check already claimed by the sweep finishes first, so it is not mistaken for ours.
    await sleep(1200);
    const seen = (await prisma.networkMonitor.findUnique({ where: { id } }))?.lastCheckedAt?.getTime() ?? 0;
    await prisma.networkMonitor.update({ where: { id }, data: { nextRunAt: new Date() } });
    m = await waitFor(async () => { const x = await prisma.networkMonitor.findUnique({ where: { id } }); return x && (x.lastCheckedAt?.getTime() ?? 0) > seen ? x : null; }, ms);
    if (!m) return null;
    await settled(m, ms);
  }
  return m;
}
const openAlert = (id) => prisma.monitorAlert.findFirst({ where: { dedupKey: `net:${id}`, state: { not: 'RESOLVED' } } });
/**
 * 0.302 (ops.e2e-network-monitors-alert-race): NetworkMonitorsService.record writes the check's row first and
 * raises or clears the alert after, so a suite that reads the alert as soon as lastCheckedAt moves can read
 * before it exists. Wait for the alert to agree with the row: a failure at or over the threshold has an open
 * alert seen at this check; two good answers in a row leave none open. Bounded; a wrong outcome still fails
 * the check that reads it, with the alert as it stands.
 */
async function settled(row, ms = 20_000) {
  const at = row.lastCheckedAt?.getTime() ?? 0;
  if (row.lastStatus === 'down' && row.consecutiveFailures >= row.failuresBeforeAlert) {
    await waitFor(async () => { const a = await openAlert(row.id); return a && a.lastSeenAt.getTime() >= at ? a : null; }, ms);
  } else if (row.lastStatus === 'up' && row.consecutiveOk >= 2) {
    await waitFor(async () => !(await openAlert(row.id)), ms);
  }
}

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.networkProbeSettings.count()) throw new Error('refusing: this database already has a network probe allowlist');
  if (await prisma.monitorNotifyPolicy.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has a global notification policy');
  if (await prisma.monitorRule.count({ where: { scopeKey: 'global' } })) throw new Error('refusing: this database has global monitors, and the monitoring sweep would act on them');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): two businesses, owners, a view-only user, a technician-like user, a Platform Admin, one bound Windows computer');
  const mkBiz = async (tag) => { const c = await prisma.customer.create({ data: { tenantId: tenant.id, name: `NM ${tag} ${sfx}` } }); created.businesses.push(c.id); return c; };
  const A = await mkBiz('Acme'), Bz = await mkBiz('Bravo');
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, b, role, { capabilities = [], admin = false } = {}) => {
    const u = await prisma.user.create({ data: { email: `nm-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'NM', lastName: tag, status: 'ACTIVE', isPlatformAdmin: admin } });
    created.users.push(u.id);
    if (b) await prisma.membership.create({ data: { userId: u.id, tenantId: tenant.id, customerId: b.id, roleId: role.id, capabilities } });
    return u;
  };
  const admin = await mkUser('admin', null, null, { admin: true });
  const ownerA = await mkUser('owner-a', A, roleOwner);
  const ownerB = await mkUser('owner-b', Bz, roleOwner);
  const viewer = await mkUser('viewer-a', A, roleUser, { capabilities: ['computers:view'] });
  const config = await mkUser('config-a', A, roleUser, { capabilities: ['computers:view', 'computers:connect', 'monitoring:configure'] });
  const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: A.id, name: `NM-PROBE-${sfx}`, hostname: 'NM-PROBE', platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), deviceClass: 'SERVER', agentVersion: '0.270.0' } });
  created.endpoints.push(e.id);
  const rid = String(100000000 + ((Math.random() * 899999999) | 0));
  const secret = randomBytes(24).toString('hex');
  await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
  const grant = await prisma.computerAccess.create({ data: { tenantId: tenant.id, endpointId: e.id, userId: config.id } });
  const ep = { id: e.id, rid, secret, hostname: 'NM-PROBE' };

  await startApi();
  const S = { admin: await login(admin.email), ownerA: await login(ownerA.email), ownerB: await login(ownerB.email), viewer: await login(viewer.email), config: await login(config.email) };
  const create = (s, body) => req('POST', '/network-monitors', { s, body: { businessId: A.id, intervalSeconds: 60, timeoutMs: 1500, failuresBeforeAlert: 2, ...body } });

  section('Listing and who may configure');
  let r = await req('GET', `/network-monitors?businessId=${A.id}`, { s: S.ownerA });
  check(r.status === 200 && r.data.monitors.length === 0 && r.data.may.configure === true && r.data.agents.some((x) => x.id === e.id), 'the owner sees an empty list, may configure, and the bound Windows computer is an agent candidate', msg(r));
  r = await req('GET', `/network-monitors?businessId=${A.id}`, { s: S.viewer });
  check(r.status === 403, 'a user with neither monitoring:configure nor whole-customer alerts cannot read them', msg(r));
  r = await req('GET', `/network-monitors?businessId=${A.id}`, { s: S.ownerB });
  check(r.status === 403, 'another business\'s owner cannot read them', msg(r));

  section('What may be monitored (refused at save)');
  for (const [host, why] of [['169.254.169.254', 'the metadata address'], ['metadata.google.internal', 'a metadata name'], ['fe80::1', 'link-local IPv6'], ['224.0.0.1', 'multicast'], ['http://example.com/', 'a URL instead of a host']]) {
    r = await create(S.ownerA, { name: `bad ${host}`, kind: 'TCP', host, port: 80 });
    check(r.status === 400, `refused: ${why}`, msg(r));
  }
  r = await create(S.ownerA, { name: 'agent ping', kind: 'PING', probe: 'AGENT', agentEndpointId: e.id, host: '10.0.0.1', intervalSeconds: 300 });
  check(r.status === 400, 'an agent check is TCP only', msg(r));
  r = await create(S.ownerA, { name: 'no community', kind: 'SNMP', host: '127.0.0.1', port: SNMP_PORT, snmp: { version: '2c', checks: [{ oid: '1.3.6.1.2.1.1.5.0', label: 'name' }] } });
  check(r.status === 400, 'SNMP v2c without a community is refused', msg(r));
  r = await create(S.viewer, { name: 'viewer', kind: 'TCP', host: '127.0.0.1', port: TCP_PORT });
  check(r.status === 403, 'a view-only user cannot create one', msg(r));
  r = await create(S.ownerB, { name: 'cross', kind: 'TCP', host: '127.0.0.1', port: TCP_PORT });
  check(r.status === 403 || r.status === 404, 'another business\'s owner cannot create one for this business', msg(r));

  section('Server probes and the allowlist: loopback is refused until a Platform Admin allows it');
  r = await create(S.ownerA, { name: 'Database port', kind: 'TCP', host: '127.0.0.1', port: TCP_PORT });
  check(r.status === 201 || r.status === 200, 'a server TCP monitor on loopback is saved', msg(r));
  const tcpMon = r.data;
  let m = await checks(tcpMon.id);
  check(m?.lastStatus === 'unknown' && m.lastReason === 'not_allowlisted' && m.consecutiveFailures === 0, 'probed without the allowlist: unknown (not_allowlisted), never down', J(m && { s: m.lastStatus, r: m.lastReason }));
  await checks(tcpMon.id, 2);
  check(!(await openAlert(tcpMon.id)), 'unknown raises nothing, however often');
  r = await req('PUT', '/network-monitors/settings', { s: S.ownerA, body: { cidrs: ['127.0.0.0/8'] } });
  check(r.status === 403, 'only a Platform Admin may change the allowlist (an owner gets 403)', msg(r));
  for (const bad of [['169.254.0.0/16'], ['8.8.8.0/24'], ['0.0.0.0/0'], ['fe80::/10']]) {
    r = await req('PUT', '/network-monitors/settings', { s: S.admin, body: { cidrs: bad } });
    check(r.status === 400, `the allowlist refuses ${bad[0]}`, msg(r));
  }
  // 0.270 (owner, 2026-12-23): changing the allowlist asks the Platform Admin to confirm it is them, on by default.
  r = await req('PUT', '/network-monitors/settings', { s: S.admin, body: { cidrs: ['127.0.0.0/8'] } });
  check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED' && stepAction(r) === 'network.allowlist', 'without a fresh confirmation the allowlist change is refused (STEP_UP_REQUIRED, network.allowlist)', msg(r));
  check((await prisma.networkProbeSettings.count()) === 0, 'and nothing was written');
  S.admin = await stepUp(S.admin);
  const tAllow = new Date();
  r = await req('PUT', '/network-monitors/settings', { s: S.admin, body: { cidrs: ['127.0.0.0/8'] } });
  check(r.status === 200 && J(r.data.cidrs) === J(['127.0.0.0/8']), 'with a fresh confirmation, a Platform Admin allows 127.0.0.0/8', msg(r));
  const allowAudit = await prisma.activityLog.findFirst({ where: { action: 'NETWORK_PROBE_ALLOWLIST_CHANGED', createdAt: { gte: tAllow } } });
  check(J(allowAudit?.metadata?.after) === J(['127.0.0.0/8']) && J(allowAudit?.metadata?.before) === J([]), 'the change is audited with before and after', J(allowAudit?.metadata));
  r = await req('POST', `/network-monitors/${tcpMon.id}/check`, { s: S.ownerA });
  check(r.status === 200 && r.data.queued === true, 'check now only queues the check', msg(r));
  m = await checks(tcpMon.id);
  check(m?.lastStatus === 'up' && m.lastReason === 'ok' && typeof m.lastLatencyMs === 'number', 'now allowed: up', J(m && { s: m.lastStatus, r: m.lastReason }));

  section('The existing alert pipeline: threshold, notification, recovery');
  // A customer policy takes only a public https destination; the global one takes the loopback stand-in under NODE_ENV=test (as e2e-disk-forecast does).
  r = await req('PUT', '/monitoring/notify-policy', { s: S.admin, body: { scope: 'global', levels: [{ afterMinutes: 0, minSeverity: 'INFO', destinations: [{ label: 'Hook', url: `http://127.0.0.1:${HOOK_PORT}/nm-${sfx}` }] }] } });
  setGlobalPolicy = r.status === 200;
  check(r.status === 200, 'the global notification policy posts to a loopback webhook (A has none of its own)', msg(r));
  await tcpUp(false);
  m = await checks(tcpMon.id);
  check(m?.lastStatus === 'down' && m.lastReason === 'refused' && m.consecutiveFailures === 1 && !(await openAlert(tcpMon.id)), 'one failure is under the threshold of two: no alert', J(m && { s: m.lastStatus, r: m.lastReason, f: m.consecutiveFailures }));
  await checks(tcpMon.id);
  let a = await openAlert(tcpMon.id);
  check(!!a && a.kind === 'NETWORK_MONITOR' && a.customerId === A.id && a.endpointId === null && a.ruleKey === tcpMon.ruleKey && a.severity === 'WARNING' && /Database port \(TCP 127\.0\.0\.1:\d+\): connection refused/.test(a.title), 'the second failure raises one MonitorAlert: the customer, no computer, the monitor\'s rule key', J(a));
  r = await req('GET', `/monitoring/alerts?businessId=${A.id}`, { s: S.ownerA });
  check(r.status === 200 && J(r.data).includes(a?.id ?? 'x'), 'it is in the ordinary alert list', msg(r));
  r = await req('GET', `/monitoring/alerts/${a?.id}?businessId=${A.id}`, { s: S.ownerA });
  check(r.status === 200 && /network check failed/i.test(J(r.data)), 'the alert page explains it as a network check', msg(r));
  const told = await waitFor(async () => hooks.find((h) => h.includes(a?.id ?? 'x') && h.includes('alert.notify')) ?? null);
  check(!!told && JSON.parse(told).alert.kind === 'NETWORK_MONITOR', 'the customer\'s notification policy posts it to the webhook', hooks.slice(-2).join(' | ').slice(0, 300));
  await checks(tcpMon.id);
  const again = await prisma.monitorAlert.findUnique({ where: { id: a.id } });
  check(again.occurrences === 2 && (await prisma.monitorAlert.count({ where: { dedupKey: `net:${tcpMon.id}` } })) === 1, 'a further failure repeats the same alert (occurrences 2), never a second one', J({ o: again.occurrences }));
  await tcpUp(true);
  m = await checks(tcpMon.id);
  check(m?.lastStatus === 'up' && (await openAlert(tcpMon.id))?.id === a.id, 'one good check does not clear it', J(m && { s: m.lastStatus, r: m.lastReason, ok: m.consecutiveOk, d: m.lastDetail }));
  await checks(tcpMon.id);
  const resolved = await prisma.monitorAlert.findUnique({ where: { id: a.id } });
  check(resolved.state === 'RESOLVED' && resolved.resolvedById === null && /answered as expected/.test(resolved.resolveNote ?? ''), 'two good checks resolve it, by the monitor', J({ s: resolved.state, n: resolved.resolveNote }));
  const toldResolved = await waitFor(async () => hooks.find((h) => h.includes(a.id) && h.includes('alert.resolved')) ?? null);
  check(!!toldResolved, 'the webhook is told it resolved');

  section('A maintenance window naming the monitor holds the notification, not the alert');
  r = await req('POST', '/monitoring/suppressions', { s: S.ownerA, body: { scope: 'business', businessId: A.id, ruleKeys: [tcpMon.ruleKey], reason: `Switch swap ${sfx}`, endsAt: new Date(Date.now() + 3_600_000).toISOString() } });
  check(r.status === 201 || r.status === 200, 'a window on this monitor\'s rule key', msg(r));
  await tcpUp(false);
  await checks(tcpMon.id, 2);
  a = await openAlert(tcpMon.id);
  const held = await waitFor(async () => { const x = await prisma.monitorAlert.findUnique({ where: { id: a?.id ?? 'x' } }); return x?.suppressed ? x : null; });
  check(!!a && !!held, 'the alert is raised and marked suppressed', J(a && { id: a.id }));
  if (!a) throw new Error('no alert to hold; stopping');
  await sleep(3000);
  check(!hooks.some((h) => h.includes(a?.id ?? 'x') && h.includes('alert.notify')), 'nobody is told while the window lasts');
  await tcpUp(true);
  await checks(tcpMon.id, 2);
  check((await prisma.monitorAlert.findUnique({ where: { id: a.id } })).state === 'RESOLVED', 'it resolves on recovery as usual');
  await prisma.monitorSuppression.deleteMany({ where: { customerId: A.id } });

  section('HTTP: status and keyword');
  r = await create(S.ownerA, { name: 'Intranet', kind: 'HTTP', host: '127.0.0.1', port: WEB_PORT, failuresBeforeAlert: 1, severity: 'CRITICAL', http: { scheme: 'http', path: '/healthz', keyword: 'HEALTHY' } });
  check(r.status === 201 || r.status === 200, 'an HTTP monitor', msg(r));
  const httpMon = r.data;
  m = await checks(httpMon.id);
  check(m?.lastStatus === 'up' && m.lastDetail?.httpStatus === 200 && webSeen.some((w) => w.url === '/healthz'), 'up: 200 with the keyword', J(m && m.lastDetail));
  webState = { status: 200, body: 'service status: DEGRADED' };
  m = await checks(httpMon.id);
  a = await openAlert(httpMon.id);
  check(m?.lastReason === 'keyword_missing' && a?.severity === 'CRITICAL', 'the keyword gone: down and a critical alert at a threshold of one', J(m && { r: m.lastReason }));
  webState = { status: 503, body: 'service status: HEALTHY' };
  m = await checks(httpMon.id);
  check(m?.lastReason === 'status_mismatch' && m.lastDetail?.httpStatus === 503, '503 is down (status_mismatch)', J(m && m.lastDetail));
  check(!J(m?.lastDetail).includes('service status'), 'no body is stored');
  webState = { status: 200, body: 'service status: HEALTHY' };

  section('HTTPS: the certificate checked against the typed name, TLS 1.2+, and the expiry window (mon.network-https-e2e)');
  if (localhostAddrs.includes('::1')) {
    r = await req('PUT', '/network-monitors/settings', { s: S.admin, body: { cidrs: ['127.0.0.0/8', '::1/128'] } });
    if (code(r) === 'STEP_UP_REQUIRED') { S.admin = await stepUp(S.admin); r = await req('PUT', '/network-monitors/settings', { s: S.admin, body: { cidrs: ['127.0.0.0/8', '::1/128'] } }); }
    check(r.status === 200, 'this host resolves localhost to ::1 as well: the allowlist takes ::1/128 too', msg(r));
  }
  tlsServe(LEAF.good);
  r = await create(S.ownerA, { name: 'Portal', kind: 'HTTP', host: 'localhost', port: TLS_PORT, failuresBeforeAlert: 1, http: { scheme: 'https', path: '/status', keyword: 'HEALTHY', certDays: 30 } });
  check(r.status === 201 || r.status === 200, 'an HTTPS monitor of the typed name localhost with a 30-day expiry window', msg(r));
  const tlsMon = r.data;
  m = await checks(tlsMon.id);
  check(m?.lastStatus === 'up' && m.lastReason === 'ok' && m.lastDetail?.httpStatus === 200 && m.lastDetail?.certDaysLeft >= 360 && m.lastDetail?.certDaysLeft <= 365,
    'a certificate for localhost from the CA only the scratch API trusts: verified, up, with its days left', J(m && { s: m.lastStatus, r: m.lastReason, d: m.lastDetail }));
  check(httpsSeen.some((h) => h.url === '/status' && h.host === `localhost:${TLS_PORT}` && h.sni === 'localhost'), 'the typed name is the TLS server name and the Host header', J(httpsSeen.slice(-1)));
  tlsServe(LEAF.soon);
  m = await checks(tlsMon.id);
  a = await openAlert(tlsMon.id);
  check(m?.lastStatus === 'down' && m.lastReason === 'cert_expiring' && m.lastDetail?.certDaysLeft >= 8 && m.lastDetail?.certDaysLeft <= 10 && !!a && /certificate expires soon/.test(a.title),
    'a valid certificate with ten days left, inside the 30-day window: down (cert_expiring), and the alert says so', J(m && { s: m.lastStatus, r: m.lastReason, d: m.lastDetail }));
  r = await req('PATCH', `/network-monitors/${tlsMon.id}`, { s: S.ownerA, body: { http: { scheme: 'https', path: '/status', keyword: 'HEALTHY', certDays: 7 } } });
  check(r.status === 200, 'the window narrowed to seven days', msg(r));
  m = await checks(tlsMon.id);
  check(m?.lastStatus === 'up' && m.lastDetail?.certDaysLeft >= 8, 'the same certificate outside a seven-day window: up', J(m && { s: m.lastStatus, r: m.lastReason, d: m.lastDetail }));
  for (const [leaf, opts, what] of [[LEAF.wrongName, {}, 'a certificate from the trusted CA for another name'], [LEAF.rogue, {}, 'a certificate for localhost from a CA the API does not trust'], [LEAF.good, { tls11: true }, 'a server that speaks only TLS 1.1']]) {
    tlsServe(leaf, opts);
    m = await checks(tlsMon.id);
    check(m?.lastStatus === 'down' && m.lastReason === 'tls_failed' && !('certDaysLeft' in (m.lastDetail ?? {})), `${what}: down (tls_failed), never read as up`, J(m && { s: m.lastStatus, r: m.lastReason, d: m.lastDetail }));
  }
  tlsServe(LEAF.good);
  m = await checks(tlsMon.id, 2);
  check(m?.lastStatus === 'up' && !(await openAlert(tlsMon.id)), 'the good certificate back: up, and two good checks resolve its alert', J(m && { s: m.lastStatus, r: m.lastReason }));
  r = await req('DELETE', `/network-monitors/${tlsMon.id}`, { s: S.ownerA });
  check(r.status === 200, 'the HTTPS monitor is deleted (it does not count toward the cap below)', msg(r));

  section('SNMP v2c with a threshold; the community never leaves the server');
  r = await create(S.ownerA, { name: 'Core switch', kind: 'SNMP', host: '127.0.0.1', port: SNMP_PORT, failuresBeforeAlert: 1, snmp: { version: '2c', checks: [{ oid: '1.3.6.1.2.1.2.2.1.8.1', label: 'uplink up', op: 'eq', value: 1 }, { oid: '1.3.6.1.2.1.1.5.0', label: 'name', op: 'contains', value: 'core-sw' }, { oid: '1.3.6.1.2.1.2.2.1.10.1', label: 'in octets', op: 'gt', value: 0 }] }, secrets: { community: COMMUNITY } });
  check((r.status === 201 || r.status === 200) && r.data.secretSet === true && noSecret(r.body), 'saved; the answer says a secret is set and does not carry it', msg(r));
  const v2 = r.data;
  m = await checks(v2.id);
  check(m?.lastStatus === 'up' && J(m.lastDetail).includes(`core-sw-${sfx}`) && J(m.lastDetail).includes(String(0xdeadbeef)), 'up: every OID within its threshold (a Counter32 read)', J(m && m.lastDetail).slice(0, 300));
  snmpState.ifOper = 2;
  m = await checks(v2.id);
  a = await openAlert(v2.id);
  check(m?.lastStatus === 'down' && m.lastReason === 'threshold' && !!a, 'the uplink down (2): a threshold alert', J(m && { r: m.lastReason }));
  snmpState.ifOper = 1;
  const row = await prisma.networkMonitor.findUnique({ where: { id: v2.id } });
  check(!!row.secretEnc && noSecret(row.secretEnc) && noSecret(row.params), 'the community is sealed in the database, and not in params', '');
  r = await req('GET', `/network-monitors?businessId=${A.id}`, { s: S.ownerA });
  check(r.status === 200 && noSecret(r.text) && !r.text.includes('secretEnc'), 'the list carries no secret and no sealed value');
  r = await req('PATCH', `/network-monitors/${v2.id}`, { s: S.ownerA, body: { name: 'Core switch 1' } });
  check(r.status === 200 && r.data.secretSet === true, 'a rename keeps the stored community', msg(r));
  m = await checks(v2.id, 2);
  check(m?.lastStatus === 'up', 'and the check still authenticates with it');

  section('SNMP v3 authPriv (SHA-256, AES-128) against the independent responder');
  r = await create(S.ownerA, { name: 'Core router', kind: 'SNMP', host: '127.0.0.1', port: SNMP_PORT, failuresBeforeAlert: 1, snmp: { version: '3', user: 'nmuser', auth: 'sha256', priv: 'aes128', checks: [{ oid: '1.3.6.1.2.1.2.2.1.8.1', label: 'uplink up', op: 'eq', value: 1 }] }, secrets: { authKey: AUTHPASS, privKey: PRIVPASS } });
  check(r.status === 201 || r.status === 200, 'a v3 monitor', msg(r));
  const v3 = r.data;
  m = await checks(v3.id);
  check(m?.lastStatus === 'up' && snmpState.v3Auth > 0, 'up: discovered, authenticated, decrypted, answered', J(m && { s: m.lastStatus, r: m.lastReason, d: m.lastDetail }));
  r = await req('PATCH', `/network-monitors/${v3.id}`, { s: S.ownerA, body: { secrets: { authKey: 'wrong-passphrase-1', privKey: PRIVPASS } } });
  check(r.status === 200, 'the passphrase is replaced', msg(r));
  m = await checks(v3.id);
  check(m?.lastStatus === 'down' && m.lastReason === 'snmp_auth' && snmpState.v3Bad > 0, 'a wrong passphrase: down (snmp_auth), from the agent\'s own wrongDigests report', J(m && { r: m.lastReason }));
  const leak = await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM "ActivityLog" WHERE "metadata"::text LIKE '%${AUTHPASS}%' OR "metadata"::text LIKE '%${COMMUNITY}%' OR "metadata"::text LIKE '%wrong-passphrase-1%'`);
  const alertLeak = await prisma.$queryRawUnsafe(`SELECT count(*)::int AS n FROM "MonitorAlert" WHERE "detail"::text LIKE '%${AUTHPASS}%' OR "detail"::text LIKE '%${COMMUNITY}%' OR "title" LIKE '%${COMMUNITY}%'`);
  check(leak[0].n === 0 && alertLeak[0].n === 0 && hooks.every((h) => noSecret(h)) && noSecret(api.log), 'no secret in the audit log, an alert, a webhook or the API\'s own log', J({ leak, alertLeak }));

  section('An agent check: a tcp_port run through the existing read-only diagnostic path');
  r = await create(S.config, { name: 'Branch printer', kind: 'TCP', probe: 'AGENT', agentEndpointId: e.id, host: '192.168.50.20', port: 9100, intervalSeconds: 300, failuresBeforeAlert: 1 });
  check(r.status === 201 || r.status === 200, 'a user with monitoring:configure and connect access to the computer saves an agent check', msg(r));
  const ag = r.data;
  r = await create(S.ownerA, { name: 'other computer', kind: 'TCP', probe: 'AGENT', agentEndpointId: 'cm0000000000000000000000', host: '192.168.50.21', port: 9100, intervalSeconds: 300 });
  check(r.status === 404, 'a computer that is not this customer\'s is refused', msg(r));
  const run = await waitFor(async () => prisma.diagnosticRun.findFirst({ where: { networkMonitorId: ag.id } }));
  check(run?.key === 'tcp_port' && run.requestedById === config.id && run.endpointId === e.id && J(run.params) === J({ host: '192.168.50.20', port: 9100, timeoutSeconds: 2 }), 'staged as tcp_port, requested by the person who saved it, with the catalog\'s parameters', J(run));
  const hb = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows' } });
  const handed = (hb.data?.diagnostics ?? hb.body?.diagnostics ?? []).find((d) => d.id === run?.id);
  check(!!handed && handed.key === 'tcp_port' && J(handed.params) === J(run.params), 'an authenticated heartbeat hands it out like any run', msg(hb));
  r = await req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId: run.id, key: 'tcp_port', state: 'completed', result: { host: '192.168.50.20', port: 9100, timeoutSeconds: 2, outcome: 'refused', latencyMs: 3 } } });
  check(r.status === 200 || r.status === 201, 'the agent answers as heartbeat.ps1 does', msg(r));
  m = await waitFor(async () => { const x = await prisma.networkMonitor.findUnique({ where: { id: ag.id } }); return x?.lastCheckedAt ? x : null; });
  if (m) await settled(m);
  a = await openAlert(ag.id);
  check(m?.lastStatus === 'down' && m.lastReason === 'refused' && !!a && a.endpointId === null, 'the refused port is down and raises the same kind of alert', J(m && { s: m.lastStatus, r: m.lastReason }));
  const runAudit = await prisma.activityLog.count({ where: { action: 'ENDPOINT_DIAGNOSTIC_COMPLETED', resourceId: e.id } });
  check(runAudit === 0, 'the monitor\'s runs are not audited one by one (the monitor\'s changes are)');
  r = await req('GET', `/endpoints/${e.id}/diagnostics/runs`, { s: S.ownerA });
  check(r.status === 200 && !J(r.data).includes(run.id), 'they are not in the computer\'s diagnostics history', msg(r));
  // Two good answers clear it.
  for (let i = 0; i < 2; i++) {
    await prisma.networkMonitor.update({ where: { id: ag.id }, data: { nextRunAt: new Date() } });
    const nx = await waitFor(async () => prisma.diagnosticRun.findFirst({ where: { networkMonitorId: ag.id, status: 'REQUESTED' } }));
    await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows' } });
    await req('POST', '/enrollment/diagnostic-result', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, runId: nx?.id, key: 'tcp_port', state: 'completed', result: { host: '192.168.50.20', port: 9100, timeoutSeconds: 2, outcome: 'open', latencyMs: 2, remoteAddress: '192.168.50.20' } } });
    await waitFor(async () => !(await prisma.networkMonitor.findUnique({ where: { id: ag.id } })).pendingRunId);
  }
  // 0.302 (ops.e2e-network-monitors-alert-race): the alert is resolved after the row is written; wait for it.
  check(!!(await waitFor(async () => (await prisma.monitorAlert.findUnique({ where: { id: a.id } })).state === 'RESOLVED')), 'two open answers resolve it');
  // The saver loses access to the computer: the next run is not delivered, and the monitor says so.
  await prisma.computerAccess.delete({ where: { id: grant.id } });
  await prisma.networkMonitor.update({ where: { id: ag.id }, data: { nextRunAt: new Date() } });
  const nx = await waitFor(async () => prisma.diagnosticRun.findFirst({ where: { networkMonitorId: ag.id, status: 'REQUESTED' } }));
  const hb2 = await req('POST', '/enrollment/heartbeat', { body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows' } });
  check(!J(hb2.body).includes(nx?.id ?? 'x'), 'a saver without access any more: the heartbeat does not hand the run out', msg(hb2));
  m = await waitFor(async () => { const x = await prisma.networkMonitor.findUnique({ where: { id: ag.id } }); return x?.lastReason === 'not_delivered' ? x : null; });
  check(m?.lastStatus === 'unknown' && !(await openAlert(ag.id)), 'the monitor reports unknown (not_delivered), never down, and raises nothing', J(m && { s: m.lastStatus, r: m.lastReason }));

  section('Scope and caps');
  for (const [method, p, body] of [['PATCH', `/network-monitors/${tcpMon.id}`, { name: 'x' }], ['DELETE', `/network-monitors/${tcpMon.id}`], ['POST', `/network-monitors/${tcpMon.id}/check`]]) {
    r = await req(method, p, { s: S.ownerB, body });
    check(r.status === 404, `another business's owner: ${method} ${p.replace(tcpMon.id, ':id')} is 404`, msg(r));
  }
  r = await req('PATCH', `/network-monitors/${tcpMon.id}`, { s: S.viewer, body: { name: 'x' } });
  check(r.status === 404 || r.status === 403, 'a view-only user cannot change one', msg(r));
  const have = await prisma.networkMonitor.count({ where: { customerId: A.id } });
  await prisma.networkMonitor.createMany({ data: Array.from({ length: 50 - have }, (_, i) => ({ tenantId: tenant.id, customerId: A.id, name: `filler ${i}`, kind: 'TCP', host: '127.0.0.1', port: 1, params: {}, enabled: false, probeOwnerId: ownerA.id, createdById: ownerA.id })) });
  r = await create(S.ownerA, { name: 'one too many', kind: 'TCP', host: '127.0.0.1', port: TCP_PORT });
  check(r.status === 409 && code(r) === 'NETWORK_MONITOR_LIMIT', 'the 51st monitor of a customer is refused', msg(r));
  await prisma.networkMonitor.deleteMany({ where: { customerId: A.id, name: { startsWith: 'filler ' } } });

  section('Turning off and deleting close the alert; every change is audited');
  await tcpUp(false);
  await checks(tcpMon.id, 2);
  a = await openAlert(tcpMon.id);
  r = await req('PATCH', `/network-monitors/${tcpMon.id}`, { s: S.ownerA, body: { enabled: false } });
  check(r.status === 200 && a && (await prisma.monitorAlert.findUnique({ where: { id: a.id } })).state === 'RESOLVED', 'turning it off closes its alert', msg(r));
  r = await req('DELETE', `/network-monitors/${httpMon.id}`, { s: S.ownerA });
  check(r.status === 200 && !(await openAlert(httpMon.id)), 'deleting closes its alert', msg(r));
  const audits = await prisma.activityLog.groupBy({ by: ['action'], where: { customerId: A.id, action: { in: ['NETWORK_MONITOR_CREATED', 'NETWORK_MONITOR_UPDATED', 'NETWORK_MONITOR_DELETED'] } }, _count: true });
  const byAction = Object.fromEntries(audits.map((x) => [x.action, x._count]));
  // 0.302: six created and two deleted, with the HTTPS monitor (mon.network-https-e2e).
  check(byAction.NETWORK_MONITOR_CREATED === 6 && byAction.NETWORK_MONITOR_UPDATED >= 4 && byAction.NETWORK_MONITOR_DELETED === 2, 'created, updated and deleted are audited', J(byAction));
  await tcpUp(true);

  section('0.286 (§293): a site and dependent computers, inside the customer and the saver\'s view');
  const siteA = await prisma.site.create({ data: { tenantId: tenant.id, customerId: A.id, name: `NM site ${sfx}` } });
  const siteB = await prisma.site.create({ data: { tenantId: tenant.id, customerId: Bz.id, name: `NM site B ${sfx}` } });
  const mk = async (b, tag, extra = {}) => { const x = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: b.id, name: `NM-${tag}-${sfx}`, hostname: `NM-${tag}`, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'ASSIGNED_USERS', lastSeenAt: new Date(), ...extra } }); created.endpoints.push(x.id); return x; };
  const atSite = await mk(A, 'DEP1', { siteId: siteA.id }), atSite2 = await mk(A, 'DEP2', { siteId: siteA.id }), noSite = await mk(A, 'DEP3'), other = await mk(Bz, 'DEPB', { siteId: siteB.id });
  r = await req('GET', `/network-monitors?businessId=${A.id}`, { s: S.ownerA });
  check(r.status === 200 && r.data.placement?.sites.some((x) => x.id === siteA.id) && !r.data.placement.sites.some((x) => x.id === siteB.id) && r.data.placement.computers.some((x) => x.id === atSite.id) && !r.data.placement.computers.some((x) => x.id === other.id),
    'the owner is offered this customer\'s sites and computers, never another\'s', msg(r));
  const placed = (body) => create(S.ownerA, { kind: 'TCP', host: '127.0.0.1', port: TCP_PORT, enabled: false, ...body });
  r = await placed({ name: 'dep other site', siteId: siteB.id });
  check(r.status === 400, 'another customer\'s site is refused', msg(r));
  r = await placed({ name: 'dep other cust', dependentEndpointIds: [other.id] });
  check(r.status === 400 && !JSON.stringify(r.body).includes(other.name), 'another customer\'s computer is refused, without naming it', msg(r));
  r = await placed({ name: 'dep wrong site', siteId: siteA.id, dependentEndpointIds: [atSite.id, noSite.id] });
  check(r.status === 400, 'a dependent not at the monitor\'s site is refused', msg(r));
  r = await req('POST', '/network-monitors', { s: S.config, body: { businessId: A.id, kind: 'TCP', host: '127.0.0.1', port: TCP_PORT, enabled: false, name: 'dep unseen', dependentEndpointIds: [atSite.id], intervalSeconds: 60, timeoutMs: 1500 } });
  check(r.status === 400 && code(r) === 'INVALID_NETWORK_MONITOR', 'a computer the saver cannot see is refused like one that does not exist', msg(r));
  r = await placed({ name: 'site firewall', siteId: siteA.id, dependentEndpointIds: [atSite.id, atSite2.id, atSite.id] });
  check(r.status === 201 && r.data.siteId === siteA.id && J(r.data.dependentEndpointIds) === J([atSite.id, atSite2.id].sort()), 'a site and two dependents are saved (a repeat counted once)', msg(r));
  const fw = r.data;
  r = await req('GET', `/network-monitors?businessId=${A.id}`, { s: S.ownerA });
  const listed = r.data?.monitors?.find((m) => m.id === fw?.id);
  check(listed?.site?.id === siteA.id && listed?.dependentEndpointIds.length === 2, 'the list shows the site and its dependents', msg(r));
  r = await req('PATCH', `/network-monitors/${fw?.id}`, { s: S.ownerA, body: { siteId: null } });
  check(r.status === 200 && r.data.siteId === null && r.data.dependentEndpointIds.length === 2, 'clearing the site keeps the dependents', msg(r));
  r = await req('PATCH', `/network-monitors/${fw?.id}`, { s: S.ownerA, body: { dependentEndpointIds: [noSite.id] } });
  check(r.status === 200 && J(r.data.dependentEndpointIds) === J([noSite.id]), 'replacing the dependents replaces them', msg(r));
  check((await prisma.networkMonitorDependent.count({ where: { monitorId: fw?.id } })) === 1, 'exactly the new set is stored');
  r = await req('PATCH', `/network-monitors/${fw?.id}`, { s: S.ownerB, body: { dependentEndpointIds: [other.id] } });
  check(r.status === 404, 'another business\'s owner cannot place it', msg(r));
  const upd = await prisma.activityLog.findFirst({ where: { action: 'NETWORK_MONITOR_UPDATED', resourceId: fw?.id }, orderBy: { createdAt: 'desc' } });
  check(upd?.metadata?.before?.dependents === 2 && upd?.metadata?.after?.dependents === 1, 'the change of dependents is audited, as counts', J(upd?.metadata));
  let trig = false;
  try { await prisma.networkMonitor.update({ where: { id: fw.id }, data: { siteId: siteB.id } }); } catch { trig = true; }
  check(trig, 'the database refuses a site of another customer even when written directly');
}

async function cleanup() {
  await stopApi();
  for (const s of [web, hookServer]) s.close();
  if (tcpServer.listening) tcpServer.close();
  snmp.close();
  try {
    const ids = created.businesses;
    const alerts = (await prisma.monitorAlert.findMany({ where: { customerId: { in: ids } }, select: { id: true } })).map((x) => x.id);
    await prisma.monitorAlertEvent.deleteMany({ where: { alertId: { in: alerts } } });
    await prisma.monitorAlert.deleteMany({ where: { id: { in: alerts } } });
    await prisma.monitorSuppression.deleteMany({ where: { customerId: { in: ids } } });
    if (setGlobalPolicy) await prisma.monitorNotifyPolicy.deleteMany({ where: { scopeKey: 'global' } });
    await prisma.networkMonitor.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.networkProbeSettings.deleteMany({});
    await prisma.diagnosticRun.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.computerAccess.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: created.endpoints } } });
    await prisma.endpoint.deleteMany({ where: { id: { in: created.endpoints } } }).catch(() => { fail++; failures.push('cleanup failed for endpoints'); });
    await prisma.membership.deleteMany({ where: { customerId: { in: ids } } });
    await prisma.customer.deleteMany({ where: { id: { in: ids } } }).catch(() => { fail++; failures.push('cleanup failed for businesses'); });
    await prisma.activityLog.updateMany({ where: { actorId: { in: created.users } }, data: { actorId: null } }).catch(() => undefined);
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => { fail++; failures.push('cleanup failed for users'); });
  } catch { fail++; failures.push('cleanup failed'); }
  await prisma.$disconnect();
}

all().catch(() => { fail++; failures.push('monitor test crashed'); })
  .finally(async () => {
    await cleanup();
    fs.rmSync(pki, { recursive: true, force: true });
    console.log(`\n${pass} passed, ${fail} failed`);
    if (fail) { for (const f of failures) console.log('  - %s', f); process.exit(1); }
    process.exit(0);
  });
