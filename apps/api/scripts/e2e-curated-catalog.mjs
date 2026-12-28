#!/usr/bin/env node
/**
 * End-to-end proof of the curated application catalog (0.255, §257,
 * sw.third-party-catalog): the list with its validation state in words, the
 * closed install request, and the device refusing an installer whose
 * Authenticode signer is not the catalog's.
 *
 * Self-contained, like e2e-software-catalog.mjs: a signed update repository
 * from the offline release tool, the approval signer as its own process
 * (Acme in direct mode, set with the signer's CLI; Globex signed), the
 * compiled API on its own port (4971) against a scratch database, and two
 * loopback stand-ins: the winget source (4974, a real SQLite schema-2
 * index.db zipped the way an MSIX is) and raw.githubusercontent.com/microsoft/
 * winget-pkgs (4975). Nothing is fetched from the internet.
 * rem0te-action-sim is the agent's real verifier and executor
 * (internal/action) with the stub winget and the stub Authenticode check:
 * each stub package says what WinVerifyTrust and the signer certificate
 * would answer for its installer.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o $B/rem0te-release ./cmd/rem0te-release \
 *      && go build -o $B/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=$B/rem0te-release ACTION_SIM=$B/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-curated-catalog.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour. winget, WinVerifyTrust and the
 * signer certificate are simulated; none of it has run on a real Windows
 * computer, and no curated application has been installed on one.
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
const PORT = Number(process.env.CUR_API_PORT ?? 4971);
const SIGNER_PUBLIC = Number(process.env.CUR_SIGNER_PUBLIC_PORT ?? 4972);
const SIGNER_INTERNAL = Number(process.env.CUR_SIGNER_INTERNAL_PORT ?? 4973);
const INDEX = Number(process.env.CUR_INDEX_PORT ?? 4974);
const MANIFESTS = Number(process.env.CUR_MANIFEST_PORT ?? 4975);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL, INDEX, MANIFESTS].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'curated-catalog-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1', 'windows.storage.removable@1', 'windows.localadmin.rotate@1', 'windows.applocker.apply@1', 'windows.applocker.enforce@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-cur-'));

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
const agentBin = Buffer.concat([Buffer.from('MZ stand-in signed agent 0.255 '), randomBytes(64), slot]);
writeFileSync(path.join(files, 'agent.exe'), agentBin);
const AGENT_SHA = sha(agentBin);
const kg = signerCli(['keygen']);
if (kg.status !== 0) throw new Error(`signer keygen: ${kg.stderr}`);
writeFileSync(path.join(files, 'approval-keys.json'), kg.stdout);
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
let keysFile;
const stateFile = (ep) => path.join(ep.state, 'winget.json');
const setState = (ep, st) => writeFileSync(stateFile(ep), JSON.stringify(st));
const stateNow = (ep) => JSON.parse(readFileSync(stateFile(ep), 'utf8'));
function runAgent(ep, jobId, envelope) {
  const envFile = path.join(work, `env-${jobId}-${randomBytes(3).toString('hex')}.json`);
  writeFileSync(envFile, JSON.stringify(envelope));
  const args = ['-state', ep.state, '-keys', keysFile, '-job', jobId, '-envelope', envFile, '-rustdesk-id', ep.rid, '-secret', ep.secret, '-product-type', '1', '-self-sha', AGENT_SHA, '-winget', stateFile(ep), '-portal', `127.0.0.1:${PORT}`];
  return JSON.parse(execFileSync(SIM, args, { encoding: 'utf8', timeout: 120_000 }).trim());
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

const created = { businesses: [], users: [], entries: [] };

async function all() {
  const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
  if (!tenant) throw new Error('seed the scratch database first (prisma db seed)');
  if (await prisma.wingetPackage.count()) throw new Error('the scratch database already holds a winget index (an earlier run that did not clean up?)');
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('Fixtures (synthetic): Acme (direct mode) and Globex (signed)');
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `CUR Acme ${sfx}` } });
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `CUR Globex ${sfx}` } });
  created.businesses.push(acme.id, globex.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `cur-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'CUR', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const owen = await mkUser('owen-owner'), bob = await mkUser('bob-globex-owner'), nobody = await mkUser('nobody');
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await seedBuiltInPresets(prisma);
  const mkEp = async (hostname, business, { agentVersion = '0.255.0', state = {} } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    await prisma.endpointInventory.create({ data: { endpointId: e.id, collectedAt: new Date(), osArch: '64-bit', software: [], softwareCount: 0 } });
    const ep = { id: e.id, rid, secret, hostname, agentVersion, state: path.join(work, `agent-${hostname}`) };
    mkdirSync(ep.state);
    setState(ep, { version: WINGET, ...state });
    return ep;
  };
  const good = await mkEp('CUR-GOOD', acme, { state: { packages: { [`${FF.id}@${FF.v}`]: ffPkg(FF.x64, MOZ) } } });
  const evil = await mkEp('CUR-EVIL', acme, { state: { packages: { [`${FF.id}@${FF.v}`]: ffPkg(FF.x64, { status: 'valid', signer: 'Evil Corp' }) } } });
  const unsigned = await mkEp('CUR-UNSIGNED', acme, { state: { packages: { [`${FF.id}@${FF.v}`]: ffPkg(FF.x64, null) } } });
  const old = await mkEp('CUR-OLDAGENT', acme, { agentVersion: '0.254.0', state: { packages: { [`${FF.id}@${FF.v}`]: ffPkg(FF.x64, MOZ) } } });
  const back = await mkEp('CUR-ROLLBACK', acme, { state: { packages: { [`${FF.id}@${FF.old}`]: ffPkg(FF.x64old, MOZ) } } });
  const gpc = await mkEp('CUR-GLOBEX', globex, { state: { packages: { [`${FF.id}@${FF.v}`]: ffPkg(FF.x64, MOZ) } } });
  check(true, 'two businesses, six computers, four people');

  await new Promise((r) => indexServer.listen(INDEX, '127.0.0.1', r));
  await new Promise((r) => manifestServer.listen(MANIFESTS, '127.0.0.1', r));
  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [k, u] of Object.entries({ admin, owen, bob, nobody })) S[k] = await login(u.email);
  {
    const metas = readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a));
    const targets = await (await fetch(`${API}/public/updates/metadata/${metas[0]}`)).json();
    const t = targets.signed.targets['approval/keys.json'];
    keysFile = path.join(work, 'keys.json');
    writeFileSync(keysFile, Buffer.from(await (await fetch(`${API}/public/updates/targets/approval/${t.hashes.sha256}.keys.json`)).arrayBuffer()));
  }
  const set = signerCli(['policy', 'set', '--business', acme.id, '--approval', 'direct']);
  check(set.status === 0, 'the signer\'s operator puts Acme in direct mode (its CLI); Globex stays signed', set.stderr);
  for (const ep of [good, evil, unsigned, old, back, gpc]) await heartbeat(ep, { agentVersion: ep.agentVersion });
  // The heartbeat records the reported label; the gate reads the endpoint row.
  for (const ep of [good, evil, unsigned, old, back, gpc]) await prisma.endpoint.update({ where: { id: ep.id }, data: { agentVersion: ep.agentVersion } });
  const r0 = await req('POST', '/software/winget/refresh', { s: S.admin });
  check(r0.status === 200 && r0.body.data.packages === 3, 'the winget index stand-in is read (three packages)', msg(r0));
  S.owenF = await stepUp(S.owen); S.bobF = await stepUp(S.bob);

  section('The list: twelve applications, each untested, in words');
  let list;
  {
    const r = await req('GET', '/software/curated', { s: S.owen });
    list = r.body?.data;
    const shipped = JSON.parse(readFileSync(path.join(here, '..', 'src', 'software', 'curated-apps.json'), 'utf8'));
    check(r.status === 200 && list.entries.length === shipped.entries.length && list.catalogVersion === shipped.catalogVersion && list.schema === 1, 'GET /software/curated answers the shipped catalog', msg(r));
    check(list.entries.every((e) => e.validation.state === 'untested' && /^Untested: not yet run on a real device\./.test(e.validation.words) && !/support/i.test(e.validation.words)),
      'every entry is untested, says so in words, and none is called supported');
    const ff = list.entries.find((e) => e.wingetId === FF.id), ch = list.entries.find((e) => e.wingetId === CHROME.id);
    check(ff?.signers?.[0] === 'Mozilla Corporation' && ff.vendorRollback.supported === true && ch?.vendorRollback.supported === false && /unversioned/.test(ch.vendorRollback.reason),
      'Firefox expects Mozilla Corporation and keeps older versions; Chrome says no vendor rollback, and why', JSON.stringify({ ff: ff?.signers, ch: ch?.vendorRollback }));
    const n = await req('GET', '/software/curated', { s: S.nobody });
    check(n.status === 401 || n.status === 403, 'someone with no business and no View devices is refused (no active membership: 401)', msg(n));
    const anon = await req('GET', '/software/curated');
    check(anon.status === 401, 'without a session: 401', msg(anon));
  }

  section('The request is closed, and refused before anything is written');
  {
    const before = { entries: await prisma.softwareCatalogEntry.count({ where: { customerId: acme.id } }), jobs: await prisma.actionJob.count({ where: { customerId: acme.id } }) };
    const at = `/endpoints/${good.id}/software/curated-install`;
    let r = await req('POST', at, { s: S.owen, body: { curatedId: 'mozilla-firefox' } });
    check(r.status === 403 && code(r) === 'STEP_UP_REQUIRED', 'without a fresh sign-in (direct mode) → 403 STEP_UP_REQUIRED', msg(r));
    for (const [why, body] of [['a package id', { packageId: FF.id }], ['a URL', { curatedId: 'mozilla-firefox', url: 'https://example.com/x.exe' }], ['a hash', { curatedId: 'mozilla-firefox', installerSha256: sha('x') }], ['a signer', { curatedId: 'mozilla-firefox', signers: ['Evil Corp'] }]]) {
      r = await req('POST', at, { s: S.owenF, body });
      check(r.status === 400 && code(r) === 'INVALID_REQUEST', `naming ${why} → 400`, msg(r));
    }
    r = await req('POST', at, { s: S.owenF, body: { curatedId: 'no-such-app' } });
    check(r.status === 404 && code(r) === 'CURATED_NOT_FOUND', 'an id not in the catalog → 404 CURATED_NOT_FOUND', msg(r));
    r = await req('POST', at, { s: S.owenF, body: { curatedId: 'google-chrome', version: '130.0.1' } });
    check(r.status === 409 && code(r) === 'NO_VENDOR_ROLLBACK', 'an older Chrome → 409 NO_VENDOR_ROLLBACK', msg(r));
    r = await req('POST', `/endpoints/${old.id}/software/curated-install`, { s: S.owenF, body: { curatedId: 'mozilla-firefox' } });
    check(r.status === 409 && code(r) === 'AGENT_TOO_OLD_FOR_PUBLISHER_CHECK', 'a device whose agent predates 0.255 (no publisher check) → 409, never installed unchecked', msg(r));
    r = await req('POST', `/endpoints/${gpc.id}/software/curated-install`, { s: S.owenF, body: { curatedId: 'mozilla-firefox' } });
    check(r.status === 404, 'another business\'s computer looks missing', msg(r));
    check(before.entries === await prisma.softwareCatalogEntry.count({ where: { customerId: acme.id } }) && before.jobs === await prisma.actionJob.count({ where: { customerId: acme.id } }), 'none of those wrote an entry or a plan');
  }

  section('Firefox, signed by Mozilla Corporation: installed');
  let entryId;
  {
    const r = await req('POST', `/endpoints/${good.id}/software/curated-install`, { s: S.owenF, body: { curatedId: 'mozilla-firefox' } });
    const d = r.body?.data;
    entryId = d?.entry?.id;
    if (entryId) created.entries.push(entryId);
    const e = entryId ? await prisma.softwareCatalogEntry.findUnique({ where: { id: entryId } }) : null;
    check(r.status === 201 && d.entry.change === 'created' && e?.customerId === acme.id && e.name === 'Mozilla Firefox' && e.publisher === 'Mozilla' && e.version === FF.v && e.installerSha256 === sha(FF.x64) && e.hashSource === 'WINGET_PKGS'
      && JSON.stringify(e.detection) === JSON.stringify({ kind: 'display_name', name: 'Mozilla Firefox', match: 'prefix', compare: 'gte', version: FF.v }),
    'the business entry is made from the manifest with the curated name, publisher and detection rule (the manifest gives none to derive)', `${msg(r)} ${JSON.stringify(e)}`);
    check(d?.curated?.id === 'mozilla-firefox' && d.curated.validation === 'untested' && d.curated.signers[0] === 'Mozilla Corporation', 'the answer names the curated entry, untested, and the signer the device will require', JSON.stringify(d?.curated));
    check(d?.job?.status === 'APPROVED' && d.job.direct === true && d.job.risk === 'high' && d.job.action?.id === 'windows.software.install' && d.job.action?.version === 1, 'the ordinary windows.software.install@1, signed at once in direct mode, high risk', JSON.stringify(d?.job).slice(0, 300));
    const job = await prisma.actionJob.findUnique({ where: { id: d.job.id } });
    check(JSON.stringify(Object.keys(job.params).sort()) === JSON.stringify(['detection', 'installerSha256', 'packageId', 'scope', 'version']), 'the plan signs exactly the five software parameters: no signer, no URL', JSON.stringify(job.params));
    const audit = await prisma.activityLog.findFirst({ where: { action: 'SOFTWARE_CATALOG_CREATED', resourceId: entryId } });
    check(audit?.actorId === owen.id && audit.metadata?.via === 'curated', 'the new entry is audited as made from the curated catalog', JSON.stringify(audit?.metadata));
    check(fetched.some((f) => f.url === '/manifests/m/Mozilla/Firefox/130.0/Mozilla.Firefox.installer.yaml') && fetched.every((f) => !f.auth && !f.cookie), 'the manifest read was the winget-pkgs layout, no credentials');
    const res = runAgent(good, d.job.id, await deliver(good, d.job.id));
    check(res.outcome === 'succeeded' && res.observed?.publisherVerified === 'true' && res.observed.signer === 'Mozilla Corporation' && res.observed.signature === 'valid' && res.observed.publisherExpected === 'Mozilla Corporation' && res.observed.detectedAfter === 'installed',
      'the device checks the hash, then the Authenticode signer (Mozilla Corporation, as expected), then installs; the curated rule detects it', JSON.stringify(res).slice(0, 500));
    await report(good);
    const j = await req('GET', `/actions/${d.job.id}`, { s: S.owen });
    check(j.body?.data?.status === 'SUCCEEDED', 'recorded SUCCEEDED', msg(j));
  }

  section('Every other path refuses a curated package to an agent with no publisher check (0.301, sw.curated-publisher-other-paths-old-agents)');
  {
    const jobs0 = await prisma.actionJob.count({ where: { customerId: acme.id } });
    const deps0 = await prisma.softwareDeployment.count({ where: { customerId: acme.id } });
    let r = await req('POST', `/endpoints/${old.id}/software/${entryId}/install`, { s: S.owenF, body: { reason: 'install the browser from the catalog entry' } });
    check(r.status === 409 && code(r) === 'AGENT_TOO_OLD_FOR_PUBLISHER_CHECK' && /^CUR-OLDAGENT: /.test(r.body?.message ?? ''), 'the Firefox catalog entry (as the winget search makes it) on the pre-0.255 device → 409, never installed hash-pinned only', msg(r));
    r = await req('POST', '/software/deployments', { s: S.owenF, body: { entryId, operation: 'install', rings: [[good.id], [old.id]], soakHours: 0, failureThreshold: 0 } });
    check(r.status === 409 && code(r) === 'AGENT_TOO_OLD_FOR_PUBLISHER_CHECK' && /^CUR-OLDAGENT: /.test(r.body?.message ?? ''), 'a ring deployment naming the pre-0.255 device in a later ring → 409 when it is made', msg(r));
    r = await req('POST', '/software/deployments', { s: S.owenF, body: { entryId, operation: 'uninstall', rings: [[old.id]], soakHours: 0, failureThreshold: 0 } });
    check(code(r) !== 'AGENT_TOO_OLD_FOR_PUBLISHER_CHECK', 'an uninstall is not held by the publisher check (there is no installer to check)', msg(r));
    if (r.body?.data?.id) await prisma.softwareDeployment.delete({ where: { id: r.body.data.id } }).catch(() => undefined);
    check(jobs0 === await prisma.actionJob.count({ where: { customerId: acme.id } }) && deps0 === await prisma.softwareDeployment.count({ where: { customerId: acme.id } }), 'the refused requests wrote no plan and no deployment');
  }

  section('The same Firefox, its installer signed by someone else: refused, nothing run');
  for (const [ep, reason, what] of [[evil, 'publisher_mismatch', 'signed by "Evil Corp"'], [unsigned, 'publisher_unsigned', 'not signed at all']]) {
    const r = await req('POST', `/endpoints/${ep.id}/software/curated-install`, { s: S.owenF, body: { curatedId: 'mozilla-firefox' } });
    check(r.status === 201 && r.body.data.entry.change === 'reused' && r.body.data.entry.id === entryId, `a second device reuses the business entry (${what})`, msg(r));
    const res = runAgent(ep, r.body.data.job.id, await deliver(ep, r.body.data.job.id));
    const calls = (stateNow(ep).calls ?? []).map((c) => c[0]);
    check(res.outcome === 'refused' && res.reason === reason && res.observed?.publisherVerified === undefined && !calls.includes('install') && !calls.includes('settings') && !(stateNow(ep).installed ?? []).length,
      `installer ${what} → refused ${reason}; winget was never asked to install, nor its settings touched`, `${JSON.stringify(res).slice(0, 400)} calls=${calls}`);
    if (reason === 'publisher_mismatch') check(/"Evil Corp"/.test(res.detail) && /Mozilla Corporation/.test(res.detail), 'the refusal names the signer found and the one expected', res.detail);
    await report(ep);
    const j = await req('GET', `/actions/${r.body.data.job.id}`, { s: S.owen });
    check(j.body?.data?.status === 'FAILED' || j.body?.data?.status === 'REFUSED' || j.body?.data?.targets?.[0]?.outcome === 'refused' || /refused/i.test(JSON.stringify(j.body?.data ?? {})), 'the portal records the refusal', msg(j).slice(0, 300));
  }

  section('Going back: an older Firefox (the vendor keeps them), the same path');
  {
    const r = await req('POST', `/endpoints/${back.id}/software/curated-install`, { s: S.owenF, body: { curatedId: 'mozilla-firefox', version: FF.old } });
    const d = r.body?.data;
    if (d?.entry?.id && !created.entries.includes(d.entry.id)) created.entries.push(d.entry.id);
    check(r.status === 201 && d.entry.version === FF.old && d.entry.change === 'updated' && /older version/.test(d.job?.reason ?? JSON.stringify(d.job)), 'an older version for an entry with vendor rollback: the business entry moves to 128.0, the request says it is older', msg(r));
    const res = runAgent(back, d.job.id, await deliver(back, d.job.id));
    check(res.outcome === 'succeeded' && res.observed?.publisherVerified === 'true' && res.observed.installerSha256 === sha(FF.x64old), 'the device installs 128.0 after the same hash and publisher checks', JSON.stringify(res).slice(0, 300));
    await report(back);
  }

  section('Globex (signed): the same request waits for two approvers');
  {
    const r = await req('POST', `/endpoints/${gpc.id}/software/curated-install`, { s: S.bobF, body: { curatedId: 'mozilla-firefox', reason: 'standard browser' } });
    const job = r.body?.data?.job;
    if (r.body?.data?.entry?.id) created.entries.push(r.body.data.entry.id);
    check(r.status === 201 && job.status === 'AWAITING_APPROVAL' && job.approvalsRequired === 2 && !job.direct, 'signed mode: AWAITING_APPROVAL, two approvers on the signer, nothing approved here', msg(r));
    check(!(await deliver(gpc, job.id)), 'nothing is delivered before it is approved');
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  await new Promise((r) => indexServer.close(() => r())).catch(() => undefined);
  await new Promise((r) => manifestServer.close(() => r())).catch(() => undefined);
  try {
    if (created.businesses.length) {
      await prisma.actionJob.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.softwareDeployment.deleteMany({ where: { customerId: { in: created.businesses } } });
    }
    if (created.entries.length) await prisma.softwareCatalogEntry.deleteMany({ where: { id: { in: created.entries } } });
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
