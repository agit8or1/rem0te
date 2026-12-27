#!/usr/bin/env node
/**
 * End-to-end proof of third-party application patching (0.264, §267,
 * pm.third-party-patching): detection against the winget index, the
 * customer's setting (off by default, per-application include and exclude,
 * automatic in a maintenance window), a person's update through the curated
 * install path, verification from a later inventory only, deferrals, a
 * customer-wide update, and the automatic sweep (signed mode only, never in
 * direct mode, never under a blackout or a deferral, never twice).
 *
 * Self-contained, like e2e-curated-catalog.mjs (whose stand-ins it reuses):
 * a signed update repository from the offline release tool, the approval
 * signer as its own process (Acme in direct mode, set with the signer's CLI;
 * Globex signed), the compiled API on its own port (5141) against a scratch
 * database with THIRD_PARTY_SWEEP_SECONDS=2, a loopback winget source (5144)
 * and winget-pkgs (5145). Nothing is fetched from the internet.
 * rem0te-action-sim is the agent's real verifier and executor with the stub
 * winget and the stub Authenticode check. Inventories are written as the
 * stored rows an agent's report produces.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o $B/rem0te-release ./cmd/rem0te-release \
 *      && go build -o $B/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=$B/rem0te-release ACTION_SIM=$B/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-third-party-patching.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour: winget, WinVerifyTrust and the
 * Windows inventory are simulated, and no third-party application has been
 * updated on a real Windows computer.
 */
import { PrismaClient } from '@prisma/client';
import { confirmEverythingAsks } from './lib/confirm-asks.mjs';
import argon2 from 'argon2';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { createServer } from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync, existsSync } from 'node:fs';
import { deflateRawSync } from 'node:zlib';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { seedBuiltInPresets } from './lib/presets.mjs';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const W = require(path.join(dist, 'software/winget-index.js'));

const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) {
  console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`);
  process.exit(2);
}
const BIN = process.env.RELEASE_BIN, SIM = process.env.ACTION_SIM;
if (!BIN || !SIM) { console.error('RELEASE_BIN (rem0te-release) and ACTION_SIM (rem0te-action-sim) are required'); process.exit(2); }
if (spawnSync('sqlite3', ['-version']).status !== 0) { console.error('the sqlite3 tool is required (the API reads the index with it)'); process.exit(2); }
const PORT = Number(process.env.TPP_API_PORT ?? 5141);
const SIGNER_PUBLIC = Number(process.env.TPP_SIGNER_PUBLIC_PORT ?? 5142);
const SIGNER_INTERNAL = Number(process.env.TPP_SIGNER_INTERNAL_PORT ?? 5143);
const INDEX = Number(process.env.TPP_INDEX_PORT ?? 5144);
const MANIFESTS = Number(process.env.TPP_MANIFEST_PORT ?? 5145);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL, INDEX, MANIFESTS].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'third-party-patching-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-tpp-'));

// ── The winget source stand-in (as e2e-software-catalog.mjs) ─────────────────
function buildIndexDb() {
  const f = path.join(work, 'index.db');
  const rows = [
    ['Mozilla.Firefox', 'Mozilla Firefox', 'firefox', '130.0', 'mozilla'],
    ['Google.Chrome', 'Google Chrome', 'chrome', '131.0.1', 'google'],
    ['7zip.7zip', '7-Zip', '7zip', '24.09', 'igorpavlov'],
  ];
  const q = (v) => (v === null ? 'NULL' : `'${String(v).replace(/'/g, "''")}'`);
  const sql = [
    'CREATE TABLE metadata(name TEXT PRIMARY KEY, value TEXT);',
    "INSERT INTO metadata VALUES ('majorVersion','2'),('minorVersion','0'),('lastwritetime','1763000000');",
    'CREATE TABLE packages(rowid INTEGER PRIMARY KEY, id TEXT NOT NULL, name TEXT NOT NULL, moniker TEXT, latest_version TEXT NOT NULL, arp_min_version TEXT, arp_max_version TEXT, hash BLOB);',
    'CREATE TABLE norm_publishers2(norm_publisher TEXT NOT NULL, package INT64 NOT NULL);',
    ...rows.map(([id, name, mon, v, pub], i) => `INSERT INTO packages(rowid,id,name,moniker,latest_version) VALUES (${i + 1},${q(id)},${q(name)},${q(mon)},${q(v)}); INSERT INTO norm_publishers2 VALUES (${q(pub)},${i + 1});`),
  ].join('\n');
  execFileSync('sqlite3', [f, sql]);
  return readFileSync(f);
}
function makeZip(entries) {
  const locals = [], cds = []; let off = 0;
  for (const e of entries) {
    const data = Buffer.from(e.data), comp = deflateRawSync(data), crc = W.crc32(data), name = Buffer.from(e.name);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0); lh.writeUInt16LE(20, 4); lh.writeUInt16LE(8, 6); lh.writeUInt16LE(8, 8); lh.writeUInt16LE(name.length, 26);
    const dd = Buffer.alloc(16); dd.writeUInt32LE(0x08074b50, 0); dd.writeUInt32LE(crc, 4); dd.writeUInt32LE(comp.length, 8); dd.writeUInt32LE(data.length, 12);
    const cd = Buffer.alloc(46);
    cd.writeUInt32LE(0x02014b50, 0); cd.writeUInt16LE(20, 4); cd.writeUInt16LE(20, 6); cd.writeUInt16LE(8, 8); cd.writeUInt16LE(8, 10);
    cd.writeUInt32LE(crc, 16); cd.writeUInt32LE(comp.length, 20); cd.writeUInt32LE(data.length, 24); cd.writeUInt16LE(name.length, 28); cd.writeUInt32LE(off, 42);
    locals.push(lh, name, comp, dd); cds.push(cd, name); off += 30 + name.length + comp.length + 16;
  }
  const cdBuf = Buffer.concat(cds), eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(entries.length, 8); eocd.writeUInt16LE(entries.length, 10); eocd.writeUInt32LE(cdBuf.length, 12); eocd.writeUInt32LE(off, 16);
  return Buffer.concat([...locals, cdBuf, eocd]);
}
const MSIX = makeZip([{ name: 'AppxManifest.xml', data: '<Package/>' }, { name: 'Public/index.db', data: buildIndexDb() }]);
const indexServer = createServer((rq, rs) => {
  if (rq.method !== 'GET' || rq.url !== '/cache/source2.msix') { rs.writeHead(404); rs.end(); return; }
  rs.writeHead(200, { 'content-type': 'application/msix', 'content-length': String(MSIX.length) }); rs.end(MSIX);
});

// ── The winget-pkgs stand-in ────────────────────────────────────────────────
const FF = { id: 'Mozilla.Firefox', v: '130.0', old: '128.0', x64: 'Firefox 130.0 x64 nullsoft (synthetic)', x64old: 'Firefox 128.0 x64 nullsoft (synthetic)', x86: 'Firefox 130.0 x86 (synthetic)' };
const CHROME = { id: 'Google.Chrome', v: '131.0.1', x64: 'Chrome 131.0.1 x64 msi (synthetic)' };
const up = (s) => sha(s).toUpperCase();
const ffManifest = (v, x64) => `PackageIdentifier: Mozilla.Firefox
PackageVersion: "${v}"
InstallerType: nullsoft
Scope: machine
ProductCode: Mozilla Firefox
Installers:
- Architecture: x86
  InstallerUrl: https://download-installer.cdn.mozilla.net/pub/firefox/releases/${v}/win32/en-US/Firefox%20Setup%20${v}.exe
  InstallerSha256: ${up(FF.x86)}
- Architecture: x64
  InstallerUrl: https://download-installer.cdn.mozilla.net/pub/firefox/releases/${v}/win64/en-US/Firefox%20Setup%20${v}.exe
  InstallerSha256: ${up(x64)}
ManifestType: installer
ManifestVersion: 1.10.0
`;
const fixtures = {
  'm/Mozilla/Firefox/130.0/Mozilla.Firefox.installer.yaml': ffManifest(FF.v, FF.x64),
  'm/Mozilla/Firefox/128.0/Mozilla.Firefox.installer.yaml': ffManifest(FF.old, FF.x64old),
  'g/Google/Chrome/131.0.1/Google.Chrome.installer.yaml': `PackageIdentifier: Google.Chrome\nPackageVersion: 131.0.1\nInstallerType: wix\nScope: machine\nInstallers:\n- Architecture: x64\n  InstallerUrl: https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi\n  InstallerSha256: ${up(CHROME.x64)}\n  ProductCode: '{3BB9EA8C-8ED1-32BE-B987-81824D84FA03}'\nManifestType: installer\n`,
};
const fetched = [];
const manifestServer = createServer((rq, rs) => {
  fetched.push({ url: rq.url, auth: rq.headers.authorization ?? null, cookie: rq.headers.cookie ?? null });
  const rel = (rq.url ?? '').replace(/^\/manifests\//, '');
  if (rq.method !== 'GET' || !fixtures[rel]) { rs.writeHead(404); rs.end('404: Not Found'); return; }
  rs.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' }); rs.end(fixtures[rel]);
});

// ── The release machine ─────────────────────────────────────────────────────
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const files = path.join(work, 'files'); mkdirSync(files);
const signerDir = path.join(work, 'signer'); mkdirSync(signerDir, { mode: 0o700 });
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
const signerCli = (args) => spawnSync(process.execPath, [path.join(dist, 'approval-signer', 'main.js'), ...args], { encoding: 'utf8', env: { ...process.env, APPROVAL_SIGNER_DIR: signerDir } });
for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', path.join(keys, `${k}.pem`));
rel('init', '-repo', repo, '-root-key', path.join(keys, 'r1.pem'), '-root-key', path.join(keys, 'r2.pem'), '-root-key', path.join(keys, 'r3.pem'),
  '-root-threshold', '2', '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'));
const slot = Buffer.concat([Buffer.from('REM0TE_INST_URL:'), Buffer.alloc(240)]);
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.264 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
const keysFile = path.join(files, 'approval-keys.json');
writeFileSync(keysFile, kg.stdout, { flag: 'wx', mode: 0o600 });
rel('release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`);

// ── Processes ───────────────────────────────────────────────────────────────
const kids = {};
function start(name, script, env) {
  const p = spawn(process.execPath, [script, ...(name === 'signer' ? ['serve'] : [])], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  p.log = ''; p.stdout.on('data', (d) => { p.log += d; }); p.stderr.on('data', (d) => { p.log += d; });
  kids[name] = p; return p;
}
async function stop(name) { const p = kids[name]; if (!p || p.exitCode !== null) return; await new Promise((r) => { p.once('exit', r); p.kill('SIGTERM'); }); }
const signerEnv = { ...process.env, APPROVAL_SIGNER_DIR: signerDir, APPROVAL_ORIGIN: ORIGIN, APPROVAL_RP_ID: '127.0.0.1', APPROVAL_PUBLIC_PORT: String(SIGNER_PUBLIC), APPROVAL_INTERNAL_PORT: String(SIGNER_INTERNAL) };
delete signerEnv.DATABASE_URL;
const apiEnv = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo,
  MONITOR_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', AGENT_AUTO_UPDATE: 'off', WINGET_INDEX_SWEEP: 'off',
  // 0.264 (§267): the third-party sweep every 2 seconds, for this API only.
  THIRD_PARTY_SWEEP: 'on', THIRD_PARTY_SWEEP_SECONDS: '2', AUTOMATION_SWEEP: 'off',
  WEBAUTHN_RP_ID: '127.0.0.1', APPROVAL_SIGNER_INTERNAL_URL: `http://127.0.0.1:${SIGNER_INTERNAL}`,
  WINGET_MANIFEST_BASE: `http://127.0.0.1:${MANIFESTS}/manifests`,
  WINGET_INDEX_URL: `http://127.0.0.1:${INDEX}/cache/source2.msix`,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
};
async function waitUp(url, name) {
  for (let i = 0; i < 120; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`${name} did not come up:\n${kids[name]?.log.slice(-3000)}`);
}

// ── HTTP helpers ────────────────────────────────────────────────────────────
async function req(method, p, { s, body, business } = {}) {
  await sleep(60);
  const h = { 'content-type': 'application/json', 'x-forwarded-for': ip() };
  if (s) h.cookie = s.cookie + (s.stepUp ? `; step_up=${s.stepUp}` : '');
  if (business) h['x-rem0te-business'] = business;
  const r = await fetch(`${API}${p}`, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text(); let j; try { j = JSON.parse(text); } catch { j = text; }
  return { status: r.status, body: j, setCookie: r.headers.get('set-cookie') ?? '' };
}
async function login(email) {
  const r = await fetch(`${API}/auth/login`, { method: 'POST', headers: { 'content-type': 'application/json', 'x-forwarded-for': ip() }, body: JSON.stringify({ email, password: PW }) });
  const m = (r.headers.get('set-cookie') ?? '').match(/access_token=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`login: ${r.status}`);
  return { cookie: `access_token=${m[1]}` };
}
async function stepUp(s) {
  const r = await req('POST', '/auth/step-up', { s, body: { password: PW } });
  const m = r.setCookie.match(/step_up=([^;]+)/);
  if (r.status !== 200 || !m) throw new Error(`step-up: ${r.status}`);
  return { ...s, stepUp: m[1] };
}
const code = (r) => r.body?.code ?? r.body?.message?.code ?? r.body?.error?.code;
const msg = (r) => `HTTP ${r.status} ${JSON.stringify(r.body).slice(0, 400)}`;
const heartbeat = (ep, extra = {}) => req('POST', '/enrollment/heartbeat', {
  body: { rustdeskId: ep.rid, agentSecret: ep.secret, hostname: ep.hostname, platform: 'Windows', updateChannel: 'signed', agentActions: ALL_ACTIONS, agentSha256: AGENT_SHA, ...extra },
});
function resultsOf(ep) {
  const d = path.join(ep.state, 'actions', 'results');
  if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => /^[0-9a-f]{32}\.json$/.test(f)).map((f) => JSON.parse(readFileSync(path.join(d, f), 'utf8')));
}
const stateFile = (ep) => path.join(ep.state, 'winget.json');
const setState = (ep, st) => writeFileSync(stateFile(ep), JSON.stringify(st));
const stateNow = (ep) => JSON.parse(readFileSync(stateFile(ep), 'utf8'));
function runAgent(ep, jobId, envelope) {
  const args = ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', '-', '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-winget', stateFile(ep), '-portal', `127.0.0.1:${PORT}`];
  return JSON.parse(execFileSync(SIM, args, { input: JSON.stringify({ envelope }), encoding: 'utf8', timeout: 120_000 }).trim());
}
const deliver = async (ep, jobId) => ((await heartbeat(ep)).body?.data?.actions ?? []).find((d) => d.jobId === jobId)?.envelope;
const report = async (ep) => {
  const h = await heartbeat(ep, { actionResults: resultsOf(ep) });
  for (const a of h.body?.data?.actionAcks ?? []) rmSync(path.join(ep.state, 'actions', 'results', `${a}.json`), { force: true });
  return h;
};
const WINGET = 'v1.9.25200';
const ffPkg = (installer, signature) => ({ installer, displayName: 'Mozilla Firefox (x64 en-US)', displayVersion: installer === FF.x64old ? FF.old : FF.v, uninstallKey: 'Mozilla Firefox', ...(signature ? { signature } : {}) });
const MOZ = { status: 'valid', signer: 'Mozilla Corporation' };

const created = { businesses: [], users: [] };
const FFNAME = 'Mozilla Firefox (x64 en-US)';
const swRow = (name, version, key = null) => ({ name, version, publisher: null, key, view: key ? '64' : null });
const setInv = (ep, software, at = new Date()) => prisma.endpointInventory.update({ where: { endpointId: ep.id }, data: { software, softwareCount: software.length, collectedAt: at } });
const hhmm = (d) => `${String(d.getUTCHours()).padStart(2, '0')}:${String(d.getUTCMinutes()).padStart(2, '0')}`;
const ALL_DAYS = ['sun', 'mon', 'tue', 'wed', 'thu', 'fri', 'sat'];
const until = async (fn, ms = 20_000) => { const t = Date.now() + ms; for (;;) { const v = await fn(); if (v || Date.now() > t) return v; await sleep(500); } };
const appOf = (view, id) => view?.apps?.find((a) => a.curatedId === id);

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.wingetPackage.count()) throw new Error('the scratch database already holds a winget index (an earlier run that did not clean up?)');
  // "Available since" is this suite's to decide: an earlier suite's API may have recorded a version.
  await prisma.thirdPartyRelease.deleteMany({});
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
  const roleUser = await prisma.role.findFirst({ where: { type: 'BUSINESS_USER' } });

  section('Fixtures (synthetic): Acme (direct mode) and Globex (signed)');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `TPP Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `TPP Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `tpp-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'TPP', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owen = await mkUser('owen-owner'), bob = await mkUser('bob-globex-owner'), uma = await mkUser('uma-acme-user');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: uma.id, tenantId: tenant.id, customerId: acme.id, roleId: roleUser.id, capabilities: [] } });
  await seedBuiltInPresets(prisma);
  const ffInstalled = (v) => [{ view: '64', key: 'Mozilla Firefox', displayName: FFNAME, displayVersion: v }];
  const mkEp = async (hostname, business, { platform = 'Windows', software = [], at = new Date(), state = {}, inventory = true } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform, status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.264.0' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    if (inventory) await prisma.endpointInventory.create({ data: { endpointId: e.id, collectedAt: at, osArch: '64-bit', software, softwareCount: software.length } });
    const ep = { id: e.id, rid, secret, hostname, agentVersion: '0.264.0', platform, state: path.join(work, `agent-${hostname}`) };
    mkdirSync(ep.state);
    setState(ep, { version: WINGET, ...state });
    return ep;
  };
  const offerFF = { packages: { [`${FF.id}@${FF.v}`]: ffPkg(FF.x64, MOZ) } };
  const old = await mkEp('TPP-OLD', acme, { software: [swRow(FFNAME, '128.0', 'Mozilla Firefox'), swRow('Google Chrome', '130.0.1', '{CHROME}')], state: { ...offerFF, installed: ffInstalled('128.0') } });
  const noeff = await mkEp('TPP-NOEFFECT', acme, { software: [swRow(FFNAME, '128.0', 'Mozilla Firefox')], state: { packages: { [`${FF.id}@${FF.v}`]: { ...ffPkg(FF.x64, MOZ), noEffect: true } }, installed: ffInstalled('128.0') } });
  const cur = await mkEp('TPP-CURRENT', acme, { software: [swRow(FFNAME, '130.0', 'Mozilla Firefox')], state: offerFF });
  const stale = await mkEp('TPP-STALE', acme, { software: [swRow(FFNAME, '128.0', 'Mozilla Firefox')], at: new Date(Date.now() - 20 * 86_400_000), state: offerFF });
  const lin = await mkEp('TPP-LINUX', acme, { platform: 'Linux', software: [swRow('firefox', '128.0')] });
  const g1 = await mkEp('TPP-G1', globex, { software: [swRow(FFNAME, '128.0', 'Mozilla Firefox'), swRow('Google Chrome', '130.0.1', '{CHROME}')], state: offerFF });
  const g2 = await mkEp('TPP-G2', globex, { software: [swRow(FFNAME, '128.0', 'Mozilla Firefox')], state: offerFF });
  check(true, 'two businesses, seven devices (one Linux), four people');

  await new Promise((r) => indexServer.listen(INDEX, '127.0.0.1', r));
  await new Promise((r) => manifestServer.listen(MANIFESTS, '127.0.0.1', r));
  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [k, u] of Object.entries({ admin, owen, bob, uma })) S[k] = await login(u.email);
  {
    const metas = readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a));
    const targets = await (await fetch(`${API}/public/updates/metadata/${metas[0]}`)).json();
    const t = targets.signed.targets['approval/keys.json'];
    // Compare the served target to the original local fixture. Never install a downloaded key.
    const expectedKeys = Buffer.from(kg.stdout);
    const digest = sha(expectedKeys);
    if (t.hashes.sha256 !== digest) throw new Error('unexpected approval target digest');
    const response = await fetch(`${API}/public/updates/targets/approval/${digest}.keys.json`, { redirect: 'error' });
    if (!response.ok || !expectedKeys.equals(Buffer.from(await response.arrayBuffer()))) throw new Error('approval key target mismatch');
  }
  const set = signerCli(['policy', 'set', '--business', acme.id, '--approval', 'direct']);
  check(set.status === 0, 'the signer\'s operator puts Acme in direct mode (its CLI); Globex stays signed', set.stderr);
  for (const ep of [old, noeff, cur, stale, g1, g2]) await heartbeat(ep, { agentVersion: ep.agentVersion });
  for (const ep of [old, noeff, cur, stale, lin, g1, g2]) await prisma.endpoint.update({ where: { id: ep.id }, data: { agentVersion: ep.agentVersion, isOnline: true } });
  const r0 = await req('POST', '/software/winget/refresh', { s: S.admin });
  check(r0.status === 200 && r0.body.data.packages === 3, 'the winget index stand-in is read (Firefox 130.0 is the newest)', msg(r0));
  S.owenF = await stepUp(S.owen); S.bobF = await stepUp(S.bob);
  const dev = async (ep, s = S.owen) => (await req('GET', `/endpoints/${ep.id}/software/third-party`, { s })).body?.data;
  const view = async (b, s) => (await req('GET', `/software/third-party?businessId=${b.id}`, { s })).body?.data;

  section('Off by default: detection is shown, nothing can be updated');
  {
    const v = await view(acme, S.owen);
    check(v && v.setting.enabled === false && v.setting.revision === 0 && v.auto === null, 'Acme has no setting: off', JSON.stringify(v?.setting));
    const d = await dev(old);
    const f = appOf(d, 'mozilla-firefox');
    check(f?.state === 'update_available' && f.installed === '128.0' && f.latest === '130.0', 'TPP-OLD: Firefox 128.0 against the index\'s 130.0 is "update available"', JSON.stringify(f));
    check(f?.update.possible === false && f.update.code === 'THIRD_PARTY_OFF' && f.rule === 'off', 'no update is offered while third-party patching is off, and the reason says so', JSON.stringify(f?.update));
    const before = await prisma.actionJob.count({ where: { customerId: acme.id } });
    const r = await req('POST', `/endpoints/${old.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0' } });
    check(r.status === 409 && code(r) === 'THIRD_PARTY_OFF', 'a request while off → 409 THIRD_PARTY_OFF', msg(r));
    check(before === await prisma.actionJob.count({ where: { customerId: acme.id } }), 'nothing was written');
    const cv = await dev(cur), sv = await dev(stale), lv = await dev(lin);
    check(appOf(cv, 'mozilla-firefox')?.state === 'current', 'TPP-CURRENT: Firefox 130.0 is current');
    const s1 = appOf(sv, 'mozilla-firefox');
    check(s1?.state === 'unknown' && s1.unknown === 'stale_inventory' && /more than 14 days old/.test(s1.unknownWords) && sv.counts.current === 0 && sv.counts.unknown === 1, 'TPP-STALE (inventory 20 days old): unknown, said why, never counted current', JSON.stringify(sv?.counts));
    check(lv?.supported === false && /Windows only/.test(lv.reason), 'a Linux device is not assessed (Windows only)', JSON.stringify(lv));
  }

  section('The setting: who may change it, and how');
  const W = { days: ALL_DAYS, start: hhmm(new Date(Date.now() - 3_600_000)), end: hhmm(new Date(Date.now() + 3 * 3_600_000)), timezone: 'UTC' };
  const base = { enabled: true, defaultMode: 'manual', apps: { 'google-chrome': { mode: 'excluded' } }, ringDays: 0, window: W };
  {
    let r = await req('POST', '/software/third-party/settings', { s: S.uma, body: { businessId: acme.id, settings: base, revision: 0, reason: 'turn it on' } });
    check(r.status === 403, 'a Business User (no Approve updates) → 403', msg(r));
    r = await req('POST', '/software/third-party/settings', { s: S.bobF, body: { businessId: acme.id, settings: base, revision: 0, reason: 'turn it on' } });
    check(r.status === 403 || r.status === 404, 'another customer\'s owner → refused', msg(r));
    r = await req('POST', '/software/third-party/settings', { s: S.owen, body: { businessId: acme.id, settings: base, revision: 0, reason: 'turn it on' } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'the owner without a fresh sign-in → 403 STEP_UP_REQUIRED', msg(r));
    r = await req('POST', '/software/third-party/settings', { s: S.owenF, body: { businessId: acme.id, settings: { ...base, apps: { 'mozilla-firefox': { mode: 'auto', afterDays: 1 } }, window: null }, revision: 0, reason: 'auto without window' } });
    check(r.status === 400 && /maintenance window/.test(JSON.stringify(r.body)), 'automatic with no maintenance window → 400', msg(r));
    r = await req('POST', '/software/third-party/settings', { s: S.owenF, body: { businessId: acme.id, settings: { ...base, apps: { 'seven-zip': { mode: 'manual' } } }, revision: 0, reason: 'unknown app' } });
    check(r.status === 400 && code(r) === 'UNKNOWN_APP', 'an application not in the curated catalog → 400 UNKNOWN_APP', msg(r));
    r = await req('POST', '/software/third-party/settings', { s: S.owenF, body: { businessId: acme.id, settings: base, revision: 0, reason: 'turn it on for Acme' } });
    check(r.status === 200 && r.body.data.setting.enabled === true && r.body.data.setting.revision === 1, 'the owner, fresh: saved, revision 1', msg(r));
    const a = await prisma.activityLog.findFirst({ where: { action: 'THIRD_PARTY_SETTINGS_CHANGED', customerId: acme.id }, orderBy: { createdAt: 'desc' } });
    check(a?.actorId === owen.id && a.metadata?.before === null && a.metadata?.after?.enabled === true && a.metadata?.reason === 'turn it on for Acme', 'audited with before, after and the reason', JSON.stringify(a?.metadata));
    r = await req('POST', '/software/third-party/settings', { s: S.owenF, body: { businessId: acme.id, settings: base, revision: 0, reason: 'stale' } });
    check(r.status === 409 && code(r) === 'SETTINGS_CHANGED', 'a stale revision → 409 SETTINGS_CHANGED', msg(r));
  }

  section('A person\'s update: closed, exact, through the curated install path');
  let jobId;
  {
    const d = await dev(old);
    const f = appOf(d, 'mozilla-firefox'), c = appOf(d, 'google-chrome');
    check(f?.update.possible === true && f.rule === 'manual', 'Firefox on TPP-OLD may now be updated (manual rule)', JSON.stringify(f?.update));
    check(c?.rule === 'excluded' && c.update.possible === false && (c.update.code === 'APP_EXCLUDED' || c.state !== 'update_available'), 'Chrome is excluded for Acme: no update offered', JSON.stringify(c));
    const at = `/endpoints/${old.id}/software/third-party/mozilla-firefox/update`;
    for (const [why, body] of [['a package id', { version: '130.0', packageId: FF.id }], ['a URL', { version: '130.0', url: 'https://example.com/x.exe' }], ['a hash', { version: '130.0', installerSha256: sha('x') }]]) {
      const r = await req('POST', at, { s: S.owenF, body });
      check(r.status === 400 && code(r) === 'INVALID_REQUEST', `naming ${why} → 400`, msg(r));
    }
    let r = await req('POST', at, { s: S.owenF, body: { version: '129.0' } });
    check(r.status === 409 && code(r) === 'LATEST_CHANGED', 'a version that is not the index\'s newest → 409 LATEST_CHANGED', msg(r));
    r = await req('POST', `/endpoints/${cur.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0' } });
    check(r.status === 409 && code(r) === 'NOT_UPDATE_AVAILABLE', 'a current device → 409 NOT_UPDATE_AVAILABLE', msg(r));
    r = await req('POST', `/endpoints/${stale.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0' } });
    check(r.status === 409 && code(r) === 'STATE_UNKNOWN', 'an unknown device → 409 STATE_UNKNOWN (unknown is never updated blind)', msg(r));
    r = await req('POST', `/endpoints/${g1.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0' } });
    check(r.status === 404, 'another customer\'s device looks missing', msg(r));
    r = await req('POST', at, { s: S.owen, body: { version: '130.0' } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'direct mode without a fresh sign-in → 403 STEP_UP_REQUIRED', msg(r));
    r = await req('POST', at, { s: S.owenF, body: { version: '130.0', reason: 'browser patch' } });
    const job = r.body?.data?.job;
    jobId = job?.id;
    check(r.status === 201 && job.status === 'APPROVED' && job.direct === true && job.action?.id === 'windows.software.install', 'requested: the ordinary windows.software.install@1, signed at once in direct mode', msg(r));
    const row = jobId ? await prisma.actionJob.findUnique({ where: { id: jobId } }) : null;
    check(row?.params?.packageId === FF.id && row.params.version === '130.0' && row.params.installerSha256 === sha(FF.x64), 'the plan pins Firefox 130.0 and the x64 installer\'s SHA-256 from the manifest', JSON.stringify(row?.params));
    const au = await prisma.activityLog.findFirst({ where: { action: 'THIRD_PARTY_UPDATE_REQUESTED', resourceId: old.id } });
    check(au?.actorId === owen.id && au.metadata?.from === '128.0' && au.metadata?.to === '130.0' && au.metadata?.jobId === jobId, 'audited THIRD_PARTY_UPDATE_REQUESTED with from, to and the plan', JSON.stringify(au?.metadata));
    const ce = await prisma.activityLog.findFirst({ where: { action: 'SOFTWARE_CATALOG_CREATED', customerId: acme.id }, orderBy: { createdAt: 'desc' } });
    check(ce?.metadata?.via === 'third_party' && ce.metadata.version === '130.0', 'the customer\'s catalog entry is made through the curated path (via third_party)', JSON.stringify(ce?.metadata));
    const v1 = appOf(await dev(old), 'mozilla-firefox');
    check(v1?.runs?.[0]?.jobId === jobId && v1.runs[0].verification === 'in_progress', 'the device shows the update in progress', JSON.stringify(v1?.runs?.[0]));
  }

  section('Verification: only a later inventory showing 130.0 is success');
  {
    const res = runAgent(old, jobId, await deliver(old, jobId));
    check(res.outcome === 'succeeded' && res.observed?.publisherVerified === 'true' && res.observed.detectedAfter === 'installed', 'the device checks the hash and the publisher, installs 130.0, and its own detection holds', JSON.stringify(res).slice(0, 400));
    await report(old);
    let f = appOf(await dev(old), 'mozilla-firefox');
    check(f?.runs[0]?.verification === 'awaiting_inventory' && f.state === 'update_available', 'the agent\'s success alone: "awaiting inventory", still update available', JSON.stringify(f?.runs?.[0]));
    await sleep(50);
    await setInv(old, [swRow(FFNAME, '128.0', 'Mozilla Firefox'), swRow('Google Chrome', '130.0.1', '{CHROME}')]);
    f = appOf(await dev(old), 'mozilla-firefox');
    check(f?.runs[0]?.verification === 'not_verified' && /does not show the new version/.test(f.runs[0].words), 'a later inventory still at 128.0: NOT verified', JSON.stringify(f?.runs?.[0]));
    await setInv(old, [swRow(FFNAME, '130.0', 'Mozilla Firefox'), swRow('Google Chrome', '130.0.1', '{CHROME}')]);
    f = appOf(await dev(old), 'mozilla-firefox');
    check(f?.runs[0]?.verification === 'verified' && f.state === 'current', 'a later inventory at 130.0: verified, and Firefox is current', JSON.stringify(f));
    const r = await req('POST', `/endpoints/${old.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0' } });
    check(r.status === 409 && code(r) === 'NOT_UPDATE_AVAILABLE', 'asked again once current → 409', msg(r));
  }

  section('An installer that exits 0 and changes nothing is not success');
  {
    const r = await req('POST', `/endpoints/${noeff.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0' } });
    check(r.status === 201, 'requested on TPP-NOEFFECT', msg(r));
    const res = runAgent(noeff, r.body.data.job.id, await deliver(noeff, r.body.data.job.id));
    check(res.outcome !== 'succeeded' && res.observed?.detectedAfter === 'outdated', 'winget says success, the version did not move: the agent does not report success', JSON.stringify(res).slice(0, 400));
    await report(noeff);
    const f = appOf(await dev(noeff), 'mozilla-firefox');
    check(f?.runs[0]?.verification === 'failed' && f.state === 'update_available', 'the console says failed, and Firefox still needs the update', JSON.stringify(f?.runs?.[0]));
  }

  section('Deferral');
  {
    // NOEFFECT has a failed plan for 130.0; a deferral still holds a person's request.
    let r = await req('POST', '/software/third-party/deferrals', { s: S.uma, body: { businessId: acme.id, curatedId: 'mozilla-firefox', endpointId: noeff.id, days: 7, reason: 'user asked' } });
    check(r.status === 403, 'a Business User may not defer', msg(r));
    r = await req('POST', '/software/third-party/deferrals', { s: S.owen, body: { businessId: acme.id, curatedId: 'mozilla-firefox', endpointId: noeff.id, days: 91, reason: 'too long' } });
    check(r.status === 400, 'more than 90 days → 400', msg(r));
    r = await req('POST', '/software/third-party/deferrals', { s: S.owen, body: { businessId: acme.id, curatedId: 'mozilla-firefox', endpointId: noeff.id, days: 7, reason: 'user presenting all week' } });
    const defId = r.body?.data?.id;
    check(r.status === 201 && defId, 'the owner defers Firefox on TPP-NOEFFECT for 7 days', msg(r));
    const f = appOf(await dev(noeff), 'mozilla-firefox');
    check(f?.deferral?.id === defId && f.update.possible === false && f.update.code === 'THIRD_PARTY_DEFERRED', 'the device shows the deferral, and no update is offered', JSON.stringify(f));
    r = await req('POST', `/endpoints/${noeff.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0' } });
    check(r.status === 409 && code(r) === 'THIRD_PARTY_DEFERRED', 'a request during the deferral → 409 THIRD_PARTY_DEFERRED', msg(r));
    r = await req('POST', `/software/third-party/deferrals/${defId}/end`, { s: S.owen });
    check(r.status === 200, 'the deferral is ended', msg(r));
    const au = await prisma.activityLog.findMany({ where: { resourceId: defId }, select: { action: true } });
    check(au.map((x) => x.action).sort().join() === 'THIRD_PARTY_DEFERRAL_ENDED,THIRD_PARTY_UPDATE_DEFERRED', 'both audited', JSON.stringify(au));
    r = await req('POST', `/software/third-party/deferrals/${defId}/end`, { s: S.owen });
    check(r.status === 409, 'ending it twice → 409', msg(r));
  }

  section('Several devices: one plan each, a result per device');
  {
    const r = await req('POST', '/software/third-party/mozilla-firefox/update', { s: S.owenF, body: { businessId: acme.id, endpointIds: [noeff.id, cur.id, g1.id], version: '130.0', reason: 'fleet patch' } });
    const by = Object.fromEntries((r.body?.data?.results ?? []).map((x) => [x.endpointId, x]));
    check(r.status === 200 && by[noeff.id]?.ok === true && by[cur.id]?.ok === false && by[cur.id].code === 'NOT_UPDATE_AVAILABLE' && by[g1.id]?.ok === false, 'NOEFFECT requested; the current device and another customer\'s refused, each with its code', msg(r));
  }

  section('In the next maintenance window: the plan\'s signed window opens then');
  {
    const tomorrow = new Date(Date.now() + 26 * 3_600_000);
    const later = { ...base, window: { days: [ALL_DAYS[tomorrow.getUTCDay()]], start: '03:00', end: '05:00', timezone: 'UTC' } };
    let r = await req('POST', '/software/third-party/settings', { s: S.owenF, body: { businessId: acme.id, settings: later, revision: 1, reason: 'night window' } });
    check(r.status === 200, 'Acme\'s window moves to 03:00–05:00 UTC', msg(r));
    await setInv(stale, [swRow(FFNAME, '128.0', 'Mozilla Firefox')]);
    r = await req('POST', `/endpoints/${stale.id}/software/third-party/mozilla-firefox/update`, { s: S.owenF, body: { version: '130.0', when: 'next_window' } });
    const nb = r.body?.data?.job?.window?.notBefore ?? r.body?.data?.job?.notBefore;
    const d = nb ? new Date(nb) : null;
    check(r.status === 201 && d && d.getUTCHours() === 3 && d.getUTCMinutes() === 0 && d > new Date(), 'scheduled: the plan\'s notBefore is the next 03:00 UTC', `${msg(r).slice(0, 300)} notBefore=${nb}`);
  }

  section('Automatic requests: Globex (signed), after N days, in the window, once');
  {
    // Globex: Firefox automatic after 2 days; Chrome excluded; TPP-G2 deferred.
    const s = { enabled: true, defaultMode: 'manual', apps: { 'mozilla-firefox': { mode: 'auto', afterDays: 2 }, 'google-chrome': { mode: 'excluded' } }, ringDays: 0, window: W };
    let r = await req('POST', '/software/third-party/settings', { s: S.bobF, body: { businessId: globex.id, settings: s, revision: 0, reason: 'auto browsers' } });
    check(r.status === 200 && r.body.data.auto?.windowOpen === true && !r.body.data.auto.blockedBy, 'Globex saved; the window is open and nothing blocks automatic requests', msg(r));
    r = await req('POST', '/software/third-party/deferrals', { s: S.bob, body: { businessId: globex.id, curatedId: 'mozilla-firefox', endpointId: g2.id, days: 7, reason: 'kiosk freeze' } });
    check(r.status === 201, 'Firefox deferred on TPP-G2', msg(r));
    const rel = await until(() => prisma.thirdPartyRelease.findUnique({ where: { curatedId_version: { curatedId: 'mozilla-firefox', version: '130.0' } } }));
    check(!!rel, 'the sweep records when it first saw Firefox 130.0 as the newest', JSON.stringify(rel));
    await sleep(5000);
    check(await prisma.thirdPartyAutoRequest.count({ where: { customerId: globex.id } }) === 0, 'seen today, due after 2 days: nothing requested yet');
    await prisma.thirdPartyRelease.update({ where: { curatedId_version: { curatedId: 'mozilla-firefox', version: '130.0' } }, data: { firstSeenAt: new Date(Date.now() - 3 * 86_400_000) } });
    const got = await until(async () => (await prisma.thirdPartyAutoRequest.findMany({ where: { customerId: globex.id, jobId: { not: null } } })).length > 0, 30_000);
    const rows = await prisma.thirdPartyAutoRequest.findMany({ where: { customerId: globex.id } });
    const g1row = rows.find((x) => x.endpointId === g1.id);
    check(got && g1row?.jobId && g1row.version === '130.0' && g1row.attempt === 1 && g1row.code === 'REQUESTED', 'first seen 3 days ago: TPP-G1 gets one automatic request', JSON.stringify(rows));
    const job = g1row?.jobId ? await prisma.actionJob.findUnique({ where: { id: g1row.jobId } }) : null;
    check(job?.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && job.params?.version === '130.0', 'its plan waits for two approvers on the signer: nothing is approved automatically', JSON.stringify({ s: job?.status, a: job?.approvalsRequired }));
    check(!(await deliver(g1, g1row?.jobId)), 'nothing is delivered before it is approved');
    check(!rows.some((x) => x.endpointId === g2.id) && !rows.some((x) => x.curatedId === 'google-chrome'), 'the deferred device and the excluded application get nothing', JSON.stringify(rows));
    const au = await prisma.activityLog.findFirst({ where: { action: 'THIRD_PARTY_AUTO_PROPOSED', resourceId: g1.id } });
    check(au?.actorId === bob.id && au.metadata?.jobId === g1row?.jobId && au.metadata?.afterDays === 2, 'audited THIRD_PARTY_AUTO_PROPOSED, on behalf of the setting\'s author', JSON.stringify(au?.metadata));
    const ce = await prisma.activityLog.findFirst({ where: { action: 'SOFTWARE_CATALOG_CREATED', customerId: globex.id } });
    check(ce?.metadata?.via === 'third_party_auto', 'the catalog entry was made under the setting\'s standing authority (via third_party_auto), though every step-up asks', JSON.stringify(ce?.metadata));
    await sleep(6000);
    check(await prisma.thirdPartyAutoRequest.count({ where: { customerId: globex.id } }) === rows.length && await prisma.actionJob.count({ where: { customerId: globex.id } }) === 1, 'later passes ask nothing more: one plan per device and version');
    const gv = appOf(await dev(g1, S.bob), 'mozilla-firefox');
    check(gv?.runs?.[0]?.verification === 'awaiting_approval' && gv.runs[0].approvalUrl, 'TPP-G1 shows the update awaiting approval, with the signer\'s link', JSON.stringify(gv?.runs?.[0]));
  }

  section('Never under a blackout; never in direct mode');
  {
    const g3 = await mkEp('TPP-G3', globex, { software: [swRow(FFNAME, '128.0', 'Mozilla Firefox')], state: offerFF });
    await heartbeat(g3, { agentVersion: g3.agentVersion });
    await prisma.endpoint.update({ where: { id: g3.id }, data: { agentVersion: g3.agentVersion, isOnline: true } });
    const bo = await prisma.patchBlackout.create({ data: { tenantId: tenant.id, customerId: globex.id, name: `Freeze ${sfx}`, startsAt: new Date(Date.now() - 60_000), endsAt: new Date(Date.now() + 3_600_000), createdById: bob.id } });
    const v = await view(globex, S.bob);
    check(/blackout/.test(v?.auto?.blockedBy ?? ''), 'the customer view says the blackout holds automatic requests', JSON.stringify(v?.auto));
    await sleep(6000);
    check(await prisma.thirdPartyAutoRequest.count({ where: { endpointId: g3.id } }) === 0, 'TPP-G3 is due but the blackout holds it: nothing requested');
    await prisma.patchBlackout.update({ where: { id: bo.id }, data: { endedAt: new Date(), endedById: bob.id } });
    const got = await until(async () => (await prisma.thirdPartyAutoRequest.count({ where: { endpointId: g3.id, jobId: { not: null } } })) > 0, 30_000);
    check(got, 'the blackout ended: TPP-G3 is requested');
    // Acme is in direct mode: make Firefox automatic there, with the window open now.
    const cv = await view(acme, S.owen);
    let r = await req('POST', '/software/third-party/settings', { s: S.owenF, body: { businessId: acme.id, settings: { ...base, apps: { 'mozilla-firefox': { mode: 'auto', afterDays: 0 } } }, revision: cv.setting.revision, reason: 'try auto in direct' } });
    check(r.status === 200 && /direct mode/.test(r.body.data.auto?.blockedBy ?? ''), 'Acme (direct mode): saved, and the view says automatic requests are never made in direct mode', msg(r));
    // A fresh Acme device with Firefox 128.0 and no plan of any kind: only direct mode keeps the sweep away.
    const a5 = await mkEp('TPP-A5', acme, { software: [swRow(FFNAME, '128.0', 'Mozilla Firefox')], state: offerFF });
    await heartbeat(a5, { agentVersion: a5.agentVersion });
    await prisma.endpoint.update({ where: { id: a5.id }, data: { agentVersion: a5.agentVersion, isOnline: true } });
    check(appOf(await dev(a5), 'mozilla-firefox')?.update.possible === true, 'TPP-A5 is due and a person could update it');
    await sleep(6000);
    check(await prisma.thirdPartyAutoRequest.count({ where: { customerId: acme.id } }) === 0 && await prisma.actionJob.count({ where: { endpointId: a5.id } }) === 0, 'in direct mode the sweep asks nothing (the signer would sign with no person)');
  }

  section('The customer view');
  {
    const v = await view(globex, S.bob);
    const f = v?.apps?.find((a) => a.curatedId === 'mozilla-firefox');
    check(v && f && f.rule === 'auto' && f.afterDays === 2 && f.latest === '130.0' && f.counts.update_available === 3 && f.devices.length === 3, 'Globex: Firefox automatic after 2 days, three devices to update', JSON.stringify(f?.counts));
    check(v.autoRequests.length >= 2 && v.autoRequests.every((x) => x.version === '130.0'), 'the automatic requests are listed', JSON.stringify(v?.autoRequests));
    check(v.deferrals.length === 1 && v.deferrals[0].endpointId === g2.id, 'the deferral is listed', JSON.stringify(v?.deferrals));
    let r = await req('GET', `/software/third-party?businessId=${globex.id}`, { s: S.owen });
    check(r.status === 403 || r.status === 404, 'Acme\'s owner cannot read Globex', msg(r));
    r = await req('GET', `/endpoints/${g1.id}/software/third-party`, { s: S.owen });
    check(r.status === 403 || r.status === 404, 'nor a Globex device', msg(r));
    r = await req('GET', `/software/third-party?businessId=${acme.id}`);
    check(r.status === 401, 'without a session: 401', msg(r));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  await new Promise((r) => indexServer.close(() => r())).catch(() => undefined);
  await new Promise((r) => manifestServer.close(() => r())).catch(() => undefined);
  try {
    if (created.businesses.length) {
      await prisma.thirdPartyAutoRequest.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.thirdPartyDeferral.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.thirdPartyPatchSetting.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.patchBlackout.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.softwareDeployment.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.softwareCatalogEntry.deleteMany({ where: { customerId: { in: created.businesses } } });
    }
    await prisma.thirdPartyRelease.deleteMany({});
    await prisma.wingetPackage.deleteMany({});
    await prisma.wingetIndexState.deleteMany({});
    if (created.businesses.length) {
      const eps = await prisma.endpoint.findMany({ where: { customerId: { in: created.businesses } }, select: { id: true } });
      await prisma.endpointInventory.deleteMany({ where: { endpointId: { in: eps.map((e) => e.id) } } });
      await prisma.rustdeskNode.deleteMany({ where: { endpointId: { in: eps.map((e) => e.id) } } });
      await prisma.endpoint.deleteMany({ where: { id: { in: eps.map((e) => e.id) } } });
      await prisma.membership.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.customer.deleteMany({ where: { id: { in: created.businesses } } });
    }
    if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } });
  } catch (e) { console.error('cleanup:', e.message); }
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}

all().catch((e) => { fail++; failures.push(`crashed: ${e.stack ?? e}`); console.error(e); if (kids.api) console.error(kids.api.log.slice(-2500)); if (kids.signer) console.error(kids.signer.log.slice(-1500)); })
  .finally(async () => {
    await cleanup();
    console.log(`\n${fail ? '\x1b[31m' : '\x1b[32m'}${pass} passed, ${fail} failed\x1b[0m`);
    if (failures.length) { for (const f of failures) console.log(`  - ${f}`); process.exit(1); }
  });
