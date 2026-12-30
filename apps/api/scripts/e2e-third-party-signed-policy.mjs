#!/usr/bin/env node
/**
 * End-to-end proof of curated third-party update policies approved once on
 * the approval signer (0.317, §328, pm.third-party-signed-policy; the
 * owner's decisions of 2026-12-28 and 2026-12-29).
 *
 * Self-contained, like e2e-third-party-patching.mjs (whose stand-ins it
 * reuses): a signed update repository from the offline release tool, now
 * carrying the curated version feed (thirdparty/curated-versions.json; the
 * tool refuses a feed naming an application outside the curated catalog);
 * the approval signer as its own process, with the repository's root pinned
 * by its operator CLI and two approvers on its roster; the compiled API on
 * its own port (5151) with THIRD_PARTY_SWEEP_SECONDS=2, a loopback winget
 * source (5154) and winget-pkgs (5155). Nothing is fetched from the internet.
 *
 * It proves: the portal proposes a customer's policy, revision-checked and
 * audited; two people approve it on the signer's page; the sweep relays the
 * repository and the signer verifies the feed itself; a plan is then signed
 * by the signer with no further approvers, at the feed's version and hash,
 * and the agent's real executor (rem0te-action-sim, stub winget, stub
 * Authenticode) installs it; a device that already has a newer version
 * refuses it as older than installed and reports it refused; a plan the
 * signer refuses (a re-enrolled device) falls back to waiting for approvers;
 * in direct mode the policy is active at once and its plans are signed with
 * no approvers, as a Windows patch policy's; a revoked policy signs nothing
 * more; and the Platform Admin feed view and proposal.
 *
 *   cd apps/api && npx nest build
 *   (cd ../../tools/windows-installer && go build -o $B/rem0te-release ./cmd/rem0te-release \
 *      && go build -o $B/rem0te-action-sim ./cmd/rem0te-action-sim)
 *   RELEASE_BIN=$B/rem0te-release ACTION_SIM=$B/rem0te-action-sim \
 *   DATABASE_URL=postgresql://…/reboot_remote_it_scratch node scripts/e2e-third-party-signed-policy.mjs
 *
 * What it proves is FIXTURE-TESTED behaviour: winget, WinVerifyTrust, the
 * Windows inventory and the release machine are simulated, and no
 * third-party application has been updated on a real Windows computer.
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
import { syntheticPasskey } from './lib/synthetic-passkey.mjs';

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
const PORT = Number(process.env.TSP_API_PORT ?? 5151);
const SIGNER_PUBLIC = Number(process.env.TSP_SIGNER_PUBLIC_PORT ?? 5152);
const SIGNER_INTERNAL = Number(process.env.TSP_SIGNER_INTERNAL_PORT ?? 5153);
const INDEX = Number(process.env.TSP_INDEX_PORT ?? 5154);
const MANIFESTS = Number(process.env.TSP_MANIFEST_PORT ?? 5155);
if ([PORT, SIGNER_PUBLIC, SIGNER_INTERNAL, INDEX, MANIFESTS].some((p) => [3000, 3001, 443, 3201, 3202, 4000, 4001].includes(p))) { console.error('refusing a production port'); process.exit(2); }
const API = `http://127.0.0.1:${PORT}/api/v1`;
const ORIGIN = `http://127.0.0.1:${SIGNER_PUBLIC}`;
const prisma = new PrismaClient();
await confirmEverythingAsks(prisma);
const sfx = randomBytes(3).toString('hex');
const PW = 'third-party-signed-policy-e2e-password-123';
const ALL_ACTIONS = ['windows.service.start@1', 'windows.update.install@1', 'windows.service.restart@1', 'windows.reboot.schedule@1', 'windows.reboot.cancel@1', 'windows.logs.collect@1', 'windows.script.run@1', 'windows.software.install@1', 'windows.software.uninstall@1', 'windows.software.remove@1', 'windows.service.control@1', 'windows.process.stop@1', 'windows.agent.remove@1', 'windows.update.uninstall@1'];

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(`${n} — ${d}`); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${d}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ip = () => `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-tsp-'));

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
// 0.317 (§328): the curated version feed the release owner signs: Firefox 130.0 and Chrome 131.0.1, their installers' and manifests' SHA-256.
const isoS = (ms) => new Date(Math.floor(ms / 1000) * 1000).toISOString().replace('.000Z', 'Z');
const FF_MANIFEST_SHA = sha(Buffer.from(fixtures['m/Mozilla/Firefox/130.0/Mozilla.Firefox.installer.yaml']));
const feedFor = (over = {}) => ({
  schema: 'rem0te-curated-versions/1', sequence: 1, issuedAt: isoS(Date.now() - 3_600_000), expiresAt: isoS(Date.now() + 30 * 86_400_000), catalogVersion: '2026.12.21',
  apps: [
    { id: 'mozilla-firefox', wingetId: 'Mozilla.Firefox', version: '130.0', detectionVersion: '130.0', manifestSha256: FF_MANIFEST_SHA, detection: { kind: 'display_name', name: 'Mozilla Firefox', match: 'prefix' }, installers: [{ architecture: 'x64', sha256: sha(FF.x64) }, { architecture: 'x86', sha256: sha(FF.x86) }, { architecture: 'arm64', sha256: sha(FF.x64) }] },
    { id: 'google-chrome', wingetId: 'Google.Chrome', version: '131.0.1', detectionVersion: '131.0.1', manifestSha256: sha(Buffer.from(fixtures['g/Google/Chrome/131.0.1/Google.Chrome.installer.yaml'])), detection: { kind: 'display_name', name: 'Google Chrome', match: 'exact' }, installers: [{ architecture: 'x64', sha256: sha(CHROME.x64) }] },
  ],
  ...over,
});
writeFileSync(path.join(files, 'curated-versions.json'), JSON.stringify(feedFor(), null, 2));
const badFeed = feedFor({ apps: [{ ...feedFor().apps[0], id: 'seven-zip', wingetId: '7zip.7zip' }] });
writeFileSync(path.join(files, 'bad-curated-versions.json'), JSON.stringify(badFeed));
const relArgs = ['release', '-repo', repo, '-targets-key', path.join(keys, 'targets.pem'), '-snapshot-key', path.join(keys, 'snapshot.pem'), '-timestamp-key', path.join(keys, 'timestamp.pem')];
const refusedRelease = spawnSync(BIN, [...relArgs, '-add', `thirdparty/curated-versions.json=${path.join(files, 'bad-curated-versions.json')}`], { encoding: 'utf8' });
rel(...relArgs, '-add', `windows/rem0te-agent.exe=${path.join(files, 'agent.exe')}`, '-add', `approval/keys.json=${path.join(files, 'approval-keys.json')}`,
  '-add', `thirdparty/curated-versions.json=${path.join(files, 'curated-versions.json')}`);
const ROOT1_SHA = sha(readFileSync(path.join(repo, 'metadata', '1.root.json')));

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
  await prisma.thirdPartyRelease.deleteMany({});
  const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });

  section('The release machine: the curated version feed is signed into the update repository');
  check(refusedRelease.status !== 0 && /not an application of the curated catalog/.test(refusedRelease.stderr), 'rem0te-release refuses a feed naming an application outside the curated catalog, and signs nothing', refusedRelease.stderr.slice(0, 300));
  const tg = JSON.parse(readFileSync(path.join(repo, 'metadata', readdirSync(path.join(repo, 'metadata')).filter((f) => /^\d+\.targets\.json$/.test(f)).sort((a, b) => parseInt(b) - parseInt(a))[0]), 'utf8'));
  check(!!tg.signed.targets['thirdparty/curated-versions.json'], 'the signed targets list thirdparty/curated-versions.json');

  section('Fixtures (synthetic): Globex (signed), Acme (direct mode), two approvers on the signer');
  const globex = await prisma.customer.create({ data: { tenantId: tenant.id, name: `TSP Globex ${sfx}` } });
  const acme = await prisma.customer.create({ data: { tenantId: tenant.id, name: `TSP Acme ${sfx}` } });
  created.businesses.push(globex.id, acme.id);
  const hash = await argon2.hash(PW, { type: argon2.argon2id });
  const mkUser = async (tag, extra = {}) => { const u = await prisma.user.create({ data: { email: `tsp-${tag}-${sfx}@test.invalid`, passwordHash: hash, firstName: 'TSP', lastName: tag, status: 'ACTIVE', ...extra } }); created.users.push(u.id); return u; };
  const admin = await mkUser('admin', { isPlatformAdmin: true });
  const bob = await mkUser('bob-globex-owner'), owen = await mkUser('owen-acme-owner');
  const olivia = await mkUser('olivia-approver', { platformPermissions: ['technicians:manage'] });
  const percy = await mkUser('percy-approver', { platformPermissions: ['technicians:manage'] });
  await prisma.membership.create({ data: { userId: bob.id, tenantId: tenant.id, customerId: globex.id, roleId: roleOwner.id, capabilities: [] } });
  await prisma.membership.create({ data: { userId: owen.id, tenantId: tenant.id, customerId: acme.id, roleId: roleOwner.id, capabilities: [] } });
  const pk = { olivia: syntheticPasskey({ userId: olivia.id, name: 'TSP olivia' }), percy: syntheticPasskey({ userId: percy.id, name: 'TSP percy' }) };
  for (const [u, k] of [[olivia, pk.olivia], [percy, pk.percy]]) {
    await prisma.userMfaMethod.create({ data: { userId: u.id, type: 'WEBAUTHN', isActive: true, credentialId: k.credentialId, publicKey: Buffer.from(k.publicKey, 'base64url'), signCount: 0, name: 'Test key' } });
  }
  await seedBuiltInPresets(prisma);
  const mkEp = async (hostname, business, { software = [], state = {} } = {}) => {
    const e = await prisma.endpoint.create({ data: { tenantId: tenant.id, customerId: business.id, name: hostname, hostname, platform: 'Windows', status: 'ACTIVE', isOnline: true, isManaged: true, accessMode: 'COMPANY_WIDE', lastSeenAt: new Date(), deviceClass: 'WORKSTATION', agentVersion: '0.317.0' } });
    const rid = String(100000000 + ((Math.random() * 899999999) | 0));
    const secret = randomBytes(24).toString('hex');
    await prisma.rustdeskNode.create({ data: { tenantId: tenant.id, endpointId: e.id, rustdeskId: rid, agentSecretHash: sha(secret) } });
    await prisma.endpointInventory.create({ data: { endpointId: e.id, collectedAt: new Date(), osArch: '64-bit', software, softwareCount: software.length } });
    const ep = { id: e.id, rid, secret, hostname, agentVersion: '0.317.0', state: path.join(work, `agent-${hostname}`) };
    mkdirSync(ep.state);
    setState(ep, { version: WINGET, ...state });
    return ep;
  };
  const ffInstalled = (v) => [{ view: '64', key: 'Mozilla Firefox', displayName: FFNAME, displayVersion: v }];
  const offerFF = { packages: { [`${FF.id}@${FF.v}`]: ffPkg(FF.x64, MOZ) } };
  const inv128 = [swRow(FFNAME, '128.0', 'Mozilla Firefox')];
  const g1 = await mkEp('TSP-G1', globex, { software: inv128, state: { ...offerFF, installed: ffInstalled('128.0') } });
  // The device already has 131.0, newer than the feed's 130.0; its last inventory (read before) still says 128.0.
  const g3 = await mkEp('TSP-G3-NEWER', globex, { software: inv128, state: { ...offerFF, installed: ffInstalled('131.0') } });
  const g4 = await mkEp('TSP-G4-REENROL', globex, { software: inv128, state: offerFF });
  const a1 = await mkEp('TSP-A1', acme, { software: inv128, state: { ...offerFF, installed: ffInstalled('128.0') } });
  check(true, 'two customers, four Windows devices, four people');

  await new Promise((r) => indexServer.listen(INDEX, '127.0.0.1', r));
  await new Promise((r) => manifestServer.listen(MANIFESTS, '127.0.0.1', r));
  start('signer', path.join(dist, 'approval-signer', 'main.js'), signerEnv);
  start('api', path.join(dist, 'main.js'), apiEnv);
  await waitUp(`http://127.0.0.1:${SIGNER_INTERNAL}/internal/v1/keys`, 'signer');
  await waitUp(`${API}/health`, 'api');
  const S = {};
  for (const [k, u] of Object.entries({ admin, bob, owen, olivia, percy })) S[k] = await login(u.email);
  for (const who of ['olivia', 'percy']) {
    const list = await req('GET', '/auth/passkeys', { s: S[who] });
    const mine = (list.body?.data ?? list.body ?? [])[0];
    const add = signerCli(['roster', 'add', '--export', mine.approvalExport, '--approve', '*', '--confirm-fingerprint', mine.approvalFingerprint]);
    if (add.status !== 0) throw new Error(`roster add: ${add.stderr}`);
  }
  check(signerCli(['policy', 'set', '--business', acme.id, '--approval', 'direct']).status === 0, 'the signer\'s operator puts Acme in direct mode; Globex stays signed');
  for (const ep of [g1, g3, g4, a1]) await heartbeat(ep, { agentVersion: ep.agentVersion });
  // Offline until the policy is approved, so the ordinary automatic path does not ask first.
  for (const ep of [g1, g3, g4, a1]) await prisma.endpoint.update({ where: { id: ep.id }, data: { agentVersion: ep.agentVersion, isOnline: false } });
  const r0 = await req('POST', '/software/winget/refresh', { s: S.admin });
  check(r0.status === 200, 'the winget index stand-in is read', msg(r0));
  S.bobF = await stepUp(S.bob); S.owenF = await stepUp(S.owen);
  const W = { days: ALL_DAYS, start: hhmm(new Date(Date.now() - 3_600_000)), end: hhmm(new Date(Date.now() + 3 * 3_600_000)), timezone: 'UTC' };
  const settings = { enabled: true, defaultMode: 'manual', apps: { 'mozilla-firefox': { mode: 'auto', afterDays: 0 } }, ringDays: 0, window: W };
  for (const [b, s] of [[globex, S.bobF], [acme, S.owenF]]) {
    const r = await req('POST', '/software/third-party/settings', { s, body: { businessId: b.id, settings, revision: 0, reason: 'Firefox automatic' } });
    check(r.status === 200, `${b.name}: Firefox automatic in an open window`, msg(r));
  }
  const spView = async (b, s) => (await req('GET', `/software/third-party/signed-policy?businessId=${b.id}`, { s })).body?.data;
  const signerInternal = async (p) => { const r = await fetch(`http://127.0.0.1:${SIGNER_INTERNAL}${p}`); return r.json(); };

  section('The signer pins the update repository\'s root (its operator CLI); the feed is verified from it');
  {
    const wrong = signerCli(['update-root', 'pin', '--file', path.join(repo, 'metadata', '1.root.json'), '--sha256', 'f'.repeat(64)]);
    check(wrong.status !== 0, 'a root whose SHA-256 is not the one read out is not pinned', wrong.stderr);
    const pin = signerCli(['update-root', 'pin', '--file', path.join(repo, 'metadata', '1.root.json'), '--sha256', ROOT1_SHA]);
    check(pin.status === 0, 'the operator pins metadata/1.root.json with its SHA-256', pin.stderr);
    const held = await until(async () => { const f = await signerInternal('/internal/v1/curated-feed'); return f.feed?.usable ? f : null; }, 20_000);
    check(held?.feed?.sequence === 1 && held.feed.apps.some((a) => a.id === 'mozilla-firefox' && a.version === '130.0'), 'the sweep relays the repository and the signer verifies the feed from rem0te-release\'s own chain', JSON.stringify(held ?? {}).slice(0, 300));
    const fv = await req('GET', '/software/third-party/curated-feed', { s: S.admin });
    check(fv.status === 200 && fv.body.data.published?.sequence === 1 && fv.body.data.signer?.feed?.usable === true, 'a Platform Admin sees the feed as published and as the signer holds it', msg(fv));
    const nf = await req('GET', '/software/third-party/curated-feed', { s: S.bob });
    check(nf.status === 403, 'a Business Owner does not', msg(nf));
    const pr = await req('GET', '/software/third-party/curated-feed/proposal', { s: S.admin });
    const ffp = pr.body?.data?.proposal?.apps?.find((a) => a.id === 'mozilla-firefox');
    check(pr.status === 200 && pr.body.data.proposal.sequence === 2 && ffp?.version === '130.0' && ffp.manifestSha256 === FF_MANIFEST_SHA && ffp.installers.find((i) => i.architecture === 'x64')?.sha256 === sha(FF.x64)
      && pr.body.data.skipped.some((x) => x.id === 'zoom-workplace'), 'the proposal of the next feed comes from the index and winget-pkgs, sequence 2, and says what it left out', msg(pr).slice(0, 400));
  }

  section('The policy: proposed by the customer\'s owner, approved once by two people on the signer');
  let pid;
  {
    let v = await spView(globex, S.bob);
    check(v?.signer === true && v.current === null && v.mayPropose === true && v.draft?.apps?.[0]?.id === 'mozilla-firefox' && v.draft.rings.flat().length === 4 - 1, 'the draft: Firefox, the three Globex devices in one ring, the window', JSON.stringify(v?.draft ?? v?.draftProblem));
    let r = await req('POST', '/software/third-party/signed-policy', { s: S.owenF, body: { businessId: globex.id, revision: 0, expiresInDays: 30, reason: 'not mine' } });
    check(r.status === 403 || r.status === 404, 'another customer\'s owner cannot propose it', msg(r));
    r = await req('POST', '/software/third-party/signed-policy', { s: S.bobF, body: { businessId: globex.id, revision: 3, expiresInDays: 30, reason: 'stale revision' } });
    check(r.status === 409 && code(r) === 'POLICY_CHANGED', 'a revision other than the one seen → 409 POLICY_CHANGED', msg(r));
    r = await req('POST', '/software/third-party/signed-policy', { s: S.bobF, body: { businessId: globex.id, revision: 0, expiresInDays: 30, reason: 'Keep Firefox current' } });
    pid = r.body?.data?.id;
    check(r.status === 200 && r.body.data.status === 'AWAITING_APPROVAL' && r.body.data.revision === 1 && /\/approve\/third-party\//.test(r.body.data.approvalUrl), 'proposed: revision 1 awaits two approvers on the signer', msg(r));
    const au = await prisma.activityLog.findFirst({ where: { action: 'THIRD_PARTY_SIGNED_POLICY_PROPOSED', customerId: globex.id } });
    check(au?.actorId === bob.id && au.metadata?.revision === 1 && au.metadata?.apps?.[0]?.id === 'mozilla-firefox', 'audited THIRD_PARTY_SIGNED_POLICY_PROPOSED', JSON.stringify(au?.metadata));
    const post = (p, body) => fetch(`${ORIGIN}/approve/third-party/${pid}${p}`, { method: 'POST', headers: { 'content-type': 'application/json', origin: ORIGIN }, body: JSON.stringify(body) }).then((x) => x.json());
    const approve = async (who) => { const c = await post('/challenge', { decision: 'approve', role: 'approver' }); return post('/decide', { challengeId: c.challengeId, assertion: who.assert(c.options, { origin: ORIGIN }) }); };
    const d1 = await approve(pk.olivia), d2 = await approve(pk.percy);
    check(d1.status === 'AWAITING_APPROVAL' && d2.status === 'ACTIVE', 'two approvals on the signer\'s own page make it active', JSON.stringify([d1.status, d2.status, d2.error]));
    v = await spView(globex, S.bob);
    check(v?.current?.status === 'ACTIVE' && v.feed?.usable === true, 'the page mirrors the signer: active, with a usable feed', JSON.stringify(v?.current));
  }

  section('Automatic updates under the policy: signed by the signer, from the feed');
  let g1Job, g3Job;
  {
    // TSP-G4 is re-enrolled after the approval: it is no longer the device the approvers saw.
    await prisma.rustdeskNode.update({ where: { endpointId: g4.id }, data: { agentSecretHash: sha('re-enrolled'), enrolmentSecretSha256: sha('re-enrolled-binding') } });
    for (const ep of [g1, g3, g4]) await prisma.endpoint.update({ where: { id: ep.id }, data: { isOnline: true, lastSeenAt: new Date() } });
    const req1 = await until(async () => prisma.thirdPartyAutoRequest.findFirst({ where: { endpointId: g1.id, jobId: { not: null } } }), 30_000);
    g1Job = req1?.jobId;
    const job = g1Job ? await prisma.actionJob.findUnique({ where: { id: g1Job } }) : null;
    check(req1?.code === 'SIGNED_UNDER_POLICY' && job?.params?.version === '130.0' && job.params.installerSha256 === sha(FF.x64) && job.plan?.display?.policy?.id === pid, 'TSP-G1: the sweep asks under the policy and the signer signs Firefox 130.0 at the feed\'s hash', JSON.stringify({ code: req1?.code, msg: req1?.message, params: job?.params }));
    const sj = await signerInternal(`/internal/v1/plans/${g1Job}`);
    check(sj.status === 'SIGNED' && (sj.decisions ?? []).filter((x) => x.decision === 'approve').length === 2, 'signed at once on the signer, carrying the policy\'s two approvals', JSON.stringify(sj).slice(0, 300));
    const hb = await heartbeat(g1);
    const env1 = (hb.body?.data?.actions ?? []).find((x) => x.jobId === g1Job)?.envelope;
    const res = runAgent(g1, g1Job, env1);
    check(res.outcome === 'succeeded' && res.observed?.publisherVerified === 'true' && res.observed.versionAfter === '130.0', 'the agent accepts it through the ordinary signed-plan verification, checks the hash and publisher, and installs it', JSON.stringify(res).slice(0, 300));
    await report(g1);
    const req3 = await until(async () => prisma.thirdPartyAutoRequest.findFirst({ where: { endpointId: g3.id, jobId: { not: null } } }), 30_000);
    g3Job = req3?.jobId;
    check(req3?.code === 'SIGNED_UNDER_POLICY', 'TSP-G3 (inventory says 128.0): signed under the policy', JSON.stringify(req3));
    const res3 = runAgent(g3, g3Job, await deliver(g3, g3Job));
    check(res3.outcome === 'refused' && res3.reason === 'older_than_installed' && res3.observed?.versionBefore === '131.0', 'TSP-G3 has 131.0: the agent refuses 130.0 as older than installed, and runs nothing', JSON.stringify(res3).slice(0, 300));
    await report(g3);
    const t3 = await until(async () => { const t = await prisma.actionTarget.findFirst({ where: { jobId: g3Job } }); return t && t.status !== 'PENDING' && t.status !== 'DISPATCHED' ? t : null; }, 10_000);
    check(t3 && t3.status !== 'SUCCEEDED' && /older_than_installed/.test(`${t3.statusReason ?? ''} ${JSON.stringify(t3.result ?? {})}`), 'and it is reported refused, never succeeded', JSON.stringify(t3));
    const req4 = await until(async () => prisma.thirdPartyAutoRequest.findFirst({ where: { endpointId: g4.id, jobId: { not: null } } }), 30_000);
    const j4 = req4?.jobId ? await prisma.actionJob.findUnique({ where: { id: req4.jobId } }) : null;
    check(req4?.code === 'REQUESTED' && /computer_not_in_policy/.test(req4.message) && j4?.status === 'AWAITING_APPROVAL' && !j4.plan?.display?.policy, 'TSP-G4 (re-enrolled): the signer refuses it under the policy, and the same version falls back to an ordinary plan awaiting approvers', JSON.stringify({ code: req4?.code, m: req4?.message, s: j4?.status }));
    const refusedAudit = await prisma.activityLog.findFirst({ where: { action: 'THIRD_PARTY_AUTO_REFUSED', resourceId: g4.id } });
    check(refusedAudit?.metadata?.signerCode === 'computer_not_in_policy' && refusedAudit.metadata.underPolicy === pid, 'the refusal is audited with the signer\'s code', JSON.stringify(refusedAudit?.metadata));
  }

  section('Direct mode: as a Windows patch policy, active at once, its plans signed with no approvers');
  {
    const r = await req('POST', '/software/third-party/signed-policy', { s: S.owenF, body: { businessId: acme.id, revision: 0, expiresInDays: 30, reason: 'Acme Firefox' } });
    check(r.status === 200 && r.body.data.status === 'ACTIVE' && r.body.data.direct === true, 'Acme (direct mode): the policy is active at admission', msg(r));
    await prisma.endpoint.update({ where: { id: a1.id }, data: { isOnline: true, lastSeenAt: new Date() } });
    const ra = await until(async () => prisma.thirdPartyAutoRequest.findFirst({ where: { endpointId: a1.id, jobId: { not: null } } }), 30_000);
    const sj = ra?.jobId ? await signerInternal(`/internal/v1/plans/${ra.jobId}`) : null;
    check(ra?.code === 'SIGNED_UNDER_POLICY' && sj?.status === 'SIGNED', 'TSP-A1: signed under the direct-mode policy', JSON.stringify({ ra, s: sj?.status }));
    const res = runAgent(a1, ra.jobId, await deliver(a1, ra.jobId));
    check(res.outcome === 'succeeded', 'and the agent installs it', JSON.stringify(res).slice(0, 300));
    await report(a1);
  }

  section('Revoked: nothing more is signed under it');
  {
    let r = await req('POST', '/software/third-party/signed-policy/revoke', { s: S.bob, body: { businessId: globex.id, reason: 'stop automatic approval' } });
    check(r.status === 200 && r.body.data.status === 'REVOKED', 'Globex\'s owner revokes it', msg(r));
    const st = await signerInternal(`/internal/v1/third-party-policies/${pid}`);
    check(st.status === 'REVOKED', 'the signer holds it revoked', JSON.stringify(st).slice(0, 200));
    const au = await prisma.activityLog.findFirst({ where: { action: 'THIRD_PARTY_SIGNED_POLICY_REVOKED', customerId: globex.id } });
    check(au?.metadata?.confirmedBySigner === true, 'audited THIRD_PARTY_SIGNED_POLICY_REVOKED', JSON.stringify(au?.metadata));
    const g5 = await mkEp('TSP-G5', globex, { software: inv128, state: offerFF });
    await heartbeat(g5, { agentVersion: g5.agentVersion });
    await prisma.endpoint.update({ where: { id: g5.id }, data: { agentVersion: g5.agentVersion, isOnline: true } });
    const r5 = await until(async () => prisma.thirdPartyAutoRequest.findFirst({ where: { endpointId: g5.id, jobId: { not: null } } }), 30_000);
    const j5 = r5?.jobId ? await prisma.actionJob.findUnique({ where: { id: r5.jobId } }) : null;
    check(r5?.code === 'REQUESTED' && j5?.status === 'AWAITING_APPROVAL' && !j5.plan?.display?.policy, 'a new Globex device: requested as before 0.317, waiting for its approvers', JSON.stringify({ c: r5?.code, s: j5?.status }));
    r = await req('GET', `/software/third-party/signed-policy?businessId=${globex.id}`, { s: S.owen });
    check(r.status === 403 || r.status === 404, 'Acme\'s owner cannot read Globex\'s policy', msg(r));
  }
}

async function cleanup() {
  await stop('api'); await stop('signer');
  await new Promise((r) => indexServer.close(() => r())).catch(() => undefined);
  await new Promise((r) => manifestServer.close(() => r())).catch(() => undefined);
  try {
    if (created.businesses.length) {
      await prisma.thirdPartySignedPolicy.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.thirdPartyAutoRequest.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.thirdPartyDeferral.deleteMany({ where: { customerId: { in: created.businesses } } });
      await prisma.thirdPartyPatchSetting.deleteMany({ where: { customerId: { in: created.businesses } } });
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
    if (created.users.length) {
      await prisma.userMfaMethod.deleteMany({ where: { userId: { in: created.users } } });
      await prisma.user.deleteMany({ where: { id: { in: created.users } } });
    }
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
