#!/usr/bin/env node
/**
 * End-to-end: the verified Windows first install (0.209,
 * sec.windows-install-pinned-bootstrap, docs/security-invariants.md §204).
 *
 * A real TUF repository signed by the release tool (RELEASE_BIN, throwaway
 * keys in a temporary directory) carrying a stand-in signed agent and the
 * real Windows bootstrap built by build-signed-posix-installers.mjs, a
 * scratch API serving it (UPDATE_REPO_DIR), and the bootstrap run against that
 * API under real PowerShell (PWSH, or pwsh on PATH):
 *
 *   - the API serves the bootstrap as the signed target, byte for byte, and
 *     the info route gives the verified Windows command's two pins (the
 *     root's and the bootstrap's SHA-256) and offers the commands that trust
 *     the portal's TLS except in signed_only;
 *   - the bootstrap's Ed25519 verifier accepts what go-tuf signed through the
 *     API's canonical view: a genuine agent verifies (-VerifyOnly: this host
 *     is not Windows and runs nothing);
 *   - refused: a changed agent on the portal, a wrong root pin, an expired
 *     timestamp (the release tool's refresh with a two-second lifetime), and
 *     a timestamp older than one this computer has seen (rollback);
 *   - a root rotation by the release tool is followed;
 *   - no per-device value is in any signed byte;
 *   - 0.217 (§212, sec.windows-install-relay-pin): the info route says the
 *     published bootstrap takes -RelayHost/-RelayKey (windowsRelayPin) and
 *     gives the relay; the bootstrap verifies with them; a published
 *     bootstrap without those parameters (0.209-0.216) is reported as not
 *     taking them, and windows-params.json still names the relay for agents
 *     run without the flags.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/path/to/rem0te-release PWSH=/path/to/pwsh \
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-windows-verified-install.mjs
 *
 * Scratch databases only; port 4902 (WINDOWS_INSTALL_API_PORT). Never runs
 * the agent: there is no Windows here (the Windows lab runs the unit suite,
 * whose genuine run does, under Windows PowerShell 5.1).
 */
import { PrismaClient } from '@prisma/client';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { clearTimeout } from 'node:timers';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const BIN = process.env.RELEASE_BIN;
if (!BIN) { console.error('RELEASE_BIN (rem0te-release) is required'); process.exit(2); }
const PS = process.env.PWSH || spawnSync('sh', ['-c', 'command -v pwsh'], { encoding: 'utf8' }).stdout.trim();
if (!PS) { console.error('PowerShell (PWSH, or pwsh on PATH) is required'); process.exit(2); }
const PORT = Number(process.env.WINDOWS_INSTALL_API_PORT ?? 4902);
if ([3000, 3001, 443, 4000, 4001].includes(PORT)) { console.error(`Refusing port ${PORT}: that is a production port.`); process.exit(2); }
const PORTAL = `http://127.0.0.1:${PORT}`;
const API = `${PORTAL}/api/v1`;
const prisma = new PrismaClient();

let pass = 0, fail = 0; const failures = [];
const check = (c, n, d = '') => { if (c) { pass++; console.log(`  \x1b[32m✓\x1b[0m ${n}`); } else { fail++; failures.push(n); console.log(`  \x1b[31m✗\x1b[0m ${n}\n      ${String(d).slice(0, 1500)}`); } };
const section = (t) => console.log(`\n\x1b[1m${t}\x1b[0m`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha = (b) => createHash('sha256').update(b).digest('hex');

// ── The release machine: throwaway keys and a repository ────────────────────
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-win-e2e-'));
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const K = (n) => path.join(keys, `${n}.pem`);
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', K(k));
rel('init', '-repo', repo, '-root-key', K('r1'), '-root-key', K('r2'), '-root-key', K('r3'), '-root-threshold', '2',
  '-targets-key', K('targets'), '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'));
const files = path.join(work, 'files');
execFileSync(process.execPath, [path.join(here, 'build-signed-posix-installers.mjs'), '--out-dir', files], { stdio: ['ignore', 'ignore', 'ignore'] });
const AGENT = Buffer.concat([Buffer.from('MZ'), randomBytes(4096)]);
writeFileSync(path.join(files, 'rem0te-agent.exe'), AGENT);
const custom = JSON.stringify({ version: '99.2.0', commit: 'b'.repeat(40) });
rel('release', '-repo', repo, '-targets-key', K('targets'), '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'),
  '-add', `windows/rem0te-agent.exe=${path.join(files, 'rem0te-agent.exe')}`, '-custom', `windows/rem0te-agent.exe=${custom}`,
  '-add', `windows/bootstrap.ps1=${path.join(files, 'windows-bootstrap.ps1')}`, '-custom', `windows/bootstrap.ps1=${custom}`);
const ROOT_PIN = sha(readFileSync(path.join(repo, 'metadata', '1.root.json')));
const bootBytes = readFileSync(path.join(files, 'windows-bootstrap.ps1'));
const agentTarget = path.join(repo, 'targets', 'windows', `${sha(AGENT)}.rem0te-agent.exe`);

// ── API ─────────────────────────────────────────────────────────────────────
const env = {
  ...process.env, NODE_ENV: 'test', PORT: String(PORT), DATABASE_URL: DB, UPDATE_REPO_DIR: repo,
  JWT_SECRET: randomBytes(32).toString('hex'), LAUNCHER_TOKEN_SECRET: randomBytes(32).toString('hex'),
  ENCRYPTION_KEY: process.env.ENCRYPTION_KEY ?? randomBytes(32).toString('hex'), TRUSTED_PROXIES: 'loopback',
  VERSION_FILE: path.resolve(here, '..', '..', '..', 'version.json'),
  MONITOR_SWEEP: 'off', CLIENT_UPDATE_SWEEP: 'off', AUTO_MIGRATION_SWEEP: 'off', PATCH_POLICY_SWEEP: 'off', METRIC_SWEEP: 'off', RETENTION_SWEEP: 'off',
};
const api = spawn(process.execPath, [path.join(dist, 'main.js')], { env, stdio: ['ignore', 'pipe', 'pipe'] });
api.log = ''; api.stdout.on('data', (d) => { api.log += d; }); api.stderr.on('data', (d) => { api.log += d; });
async function waitUp() {
  for (let i = 0; i < 150; i++) { try { const r = await fetch(`${API}/health`); if (r.status < 500) return; } catch { /* not yet */ } await sleep(300); }
  throw new Error(`API did not come up:\n${api.log.slice(-3000)}`);
}
const get = async (p) => { const r = await fetch(`${API}${p}`); return { status: r.status, buf: Buffer.from(await r.arrayBuffer()), headers: r.headers }; };

const TOKEN = randomBytes(16).toString('hex');
const BOOT = path.join(work, 'rem0te-install-verified.ps1');
let stateN = 0;
function boot({ pin = ROOT_PIN, state = path.join(work, `state-${++stateN}`), relay = [] } = {}) {
  return new Promise((resolve) => {
    const c = spawn(PS, ['-NoProfile', '-NonInteractive', '-File', BOOT, '-Portal', PORTAL, '-RootSha256', pin, '-Token', TOKEN, ...relay, '-StateFile', state, '-VerifyOnly'],
      { cwd: work, env: { PATH: process.env.PATH, HOME: work, TMPDIR: work } });
    let out = ''; c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { out += d; });
    const t = setTimeout(() => c.kill('SIGKILL'), 300_000);
    c.on('close', (code) => { clearTimeout(t); resolve({ code, out, state }); });
  });
}
const refused = (r, re) => r.code !== 0 && /rem0te: refused:/.test(r.out) && re.test(r.out);

let saved = null;
async function main() {
  saved = { platform: await prisma.platformSettings.findUnique({ where: { id: 'singleton' } }) };
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, update: { updateTrustMode: 'legacy_allowed' }, create: { id: 'singleton', updateTrustMode: 'legacy_allowed' } });
  await waitUp();

  section('What the console is given');
  {
    const b = await get('/public/install/windows/bootstrap.ps1');
    writeFileSync(BOOT, b.buf);
    check(b.status === 200 && b.buf.equals(bootBytes) && b.headers.get('x-content-sha256') === sha(b.buf) && b.headers.get('cache-control') === 'no-store',
      'the bootstrap served is the signed target windows/bootstrap.ps1, byte for byte, with its digest, never cached', `${b.status}`);
    check(bootBytes.equals(readFileSync(path.resolve(here, '..', '..', '..', 'tools', 'windows-bootstrap', 'rem0te-install-verified.ps1'))),
      'and it is tools/windows-bootstrap/rem0te-install-verified.ps1, byte for byte');
    const info = async () => (await (await fetch(`${API}/public/install/posix/info`)).json()).data;
    let i = await info();
    check(i.windowsVerified === true && i.rootSha256 === ROOT_PIN && i.windowsBootstrapSha256 === sha(bootBytes) && i.windowsSignedAgent === true,
      'info: the verified Windows command is available, with the root pin and the bootstrap pin', JSON.stringify(i));
    check(i.windowsLegacyOffered === true, 'legacy_allowed: the commands that trust the portal are still offered (labelled)', JSON.stringify(i));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: 'signed_only' } });
    i = await info();
    check(i.windowsLegacyOffered === false && i.windowsVerified === true, 'signed_only: only the verified Windows command is offered', JSON.stringify(i));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: 'legacy_allowed' } });
    const signedAll = [bootBytes, AGENT, ...readdirSync(path.join(repo, 'metadata')).map((f) => readFileSync(path.join(repo, 'metadata', f)))];
    check(!signedAll.some((x) => x.includes(TOKEN)), 'no signed byte holds a token: it is an argument');
  }

  section('A genuine agent verifies (go-tuf signatures, checked by the PowerShell verifier)');
  {
    const r = await boot();
    check(r.code === 0 && new RegExp(`verified: windows/rem0te-agent\\.exe, release 99\\.2\\.0 \\(commit b{40}\\), sha256 ${sha(AGENT)}`).test(r.out),
      'verified through the scratch API (-VerifyOnly: this host runs nothing)', r.out);
  }

  section('The relay is the command\'s (0.217, §212)');
  {
    const ts = await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } });
    check(!!ts, 'the scratch database has tenant settings to hold the relay');
    if (ts) {
      saved.relay = { id: ts.id, rustdeskRelayHost: ts.rustdeskRelayHost, rustdeskPublicKey: ts.rustdeskPublicKey };
      const RELAY_KEY = 'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=';
      await prisma.tenantSettings.update({ where: { id: ts.id }, data: { rustdeskRelayHost: 'relay.example.com', rustdeskPublicKey: RELAY_KEY } });
      const i = (await (await fetch(`${API}/public/install/posix/info`)).json()).data;
      check(i.windowsRelayPin === true && i.relayHost === 'relay.example.com' && i.relayKey === RELAY_KEY,
        'info: the published bootstrap takes the relay, and the relay the command passes is given', JSON.stringify(i));
      const r = await boot({ relay: ['-RelayHost', i.relayHost, '-RelayKey', i.relayKey] });
      check(r.code === 0 && /verified: windows\/rem0te-agent\.exe/.test(r.out), 'the bootstrap verifies with -RelayHost and -RelayKey', r.out);
      const bad = await boot({ relay: ['-RelayHost', 'relay.example.com:21117', '-RelayKey', i.relayKey] });
      check(refused(bad, /-RelayHost/), 'a relay host with a port is refused by the bootstrap', bad.out);
      const wp = (await (await fetch(`${API}/public/install/windows-params.json`)).json()).data;
      check(wp?.schema === 'rem0te-install-params/1' && wp.host === 'relay.example.com' && wp.key === RELAY_KEY && /^\d+\.\d+\.\d+$/.test(wp.rustdeskVersion ?? ''),
        'windows-params.json is unchanged for agents run without the flags (relay and RustDesk version)', JSON.stringify(wp));
      // A release whose bootstrap predates the parameters: not offered them.
      const oldBoot = path.join(work, 'bootstrap-0.216.ps1');
      writeFileSync(oldBoot, bootBytes.toString('latin1').replace("    [string]$RelayHost = '',\n    [string]$RelayKey = '',\n", ''), 'latin1');
      const relAdd = (f) => rel('release', '-repo', repo, '-targets-key', K('targets'), '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'),
        '-add', `windows/bootstrap.ps1=${f}`, '-custom', `windows/bootstrap.ps1=${custom}`);
      relAdd(oldBoot);
      const o = (await (await fetch(`${API}/public/install/posix/info`)).json()).data;
      check(o.windowsRelayPin === false && o.windowsVerified === true && o.windowsBootstrapSha256 === sha(readFileSync(oldBoot)),
        'info: a published bootstrap without -RelayHost/-RelayKey is reported as not taking them (the console then leaves them out)', JSON.stringify(o));
      relAdd(path.join(files, 'windows-bootstrap.ps1'));
      const back = (await (await fetch(`${API}/public/install/posix/info`)).json()).data;
      check(back.windowsRelayPin === true && back.windowsBootstrapSha256 === sha(bootBytes), 'and the current one again', JSON.stringify(back));
    }
  }

  section('Refused before anything runs');
  {
    const orig = readFileSync(agentTarget);
    const t = Buffer.from(orig); t[100] ^= 1; writeFileSync(agentTarget, t);
    let r = await boot();
    check(refused(r, /windows\/rem0te-agent\.exe does not match signed targets metadata/), 'a changed agent on the portal', r.out);
    writeFileSync(agentTarget, orig);
    r = await boot({ pin: sha('another root') });
    check(refused(r, /the portal's root of trust/) && !/verified:/.test(r.out), 'a root that is not the pinned one', r.out);
    rel('refresh', '-repo', repo, '-timestamp-key', K('timestamp'), '-timestamp-expires', '2s');
    await sleep(3000);
    r = await boot();
    check(refused(r, /timestamp metadata has expired/), 'an expired timestamp (the release tool\'s refresh, two-second lifetime)', r.out);
    rel('refresh', '-repo', repo, '-timestamp-key', K('timestamp'));
    const oldTs = readFileSync(path.join(repo, 'metadata', 'timestamp.json'));
    const st = path.join(work, 'state-rollback');
    await boot({ state: st });
    const v1 = Number(/timestamp=(\d+)/.exec(readFileSync(st, 'utf8'))?.[1]);
    rel('refresh', '-repo', repo, '-timestamp-key', K('timestamp'));
    r = await boot({ state: st });
    check(r.code === 0 && Number(/timestamp=(\d+)/.exec(readFileSync(st, 'utf8'))?.[1]) === v1 + 1, `a newer timestamp is accepted and recorded (v${v1 + 1})`, r.out);
    const newTs = readFileSync(path.join(repo, 'metadata', 'timestamp.json'));
    writeFileSync(path.join(repo, 'metadata', 'timestamp.json'), oldTs);
    r = await boot({ state: st });
    check(refused(r, new RegExp(`timestamp version ${v1}, older than version ${v1 + 1}`)), 'the portal serving the previous (still unexpired) timestamp: refused as a rollback', r.out);
    writeFileSync(path.join(repo, 'metadata', 'timestamp.json'), newTs);
  }

  section('Root rotation by the release tool');
  {
    rel('rotate-root', '-repo', repo, '-old-root-key', K('r1'), '-old-root-key', K('r2'));
    rel('refresh', '-repo', repo, '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'));
    const r = await boot();
    check(r.code === 0 && /root v2/.test(r.out), 'root v2, signed by the old and new root keys, is followed from the pinned v1', r.out);
  }
}

let crashed = null;
try { await main(); } catch (e) { crashed = e; console.error(e); }
finally {
  try {
    if (saved?.platform) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: saved.platform.updateTrustMode } });
    if (saved?.relay) await prisma.tenantSettings.update({ where: { id: saved.relay.id }, data: { rustdeskRelayHost: saved.relay.rustdeskRelayHost, rustdeskPublicKey: saved.relay.rustdeskPublicKey } });
  } catch (e) { console.error('restore failed', e); }
  api.kill('SIGTERM');
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} FAILED`.replace(', 0 FAILED', ''));
if (crashed || fail) { for (const f of failures) console.log(`  ✗ ${f}`); if (crashed) console.log(api.log.slice(-2000)); process.exit(1); }
console.log('ALL PASSED');
