#!/usr/bin/env node
/**
 * End-to-end: the verified Linux and macOS install (0.204,
 * sec.posix-install-trust, docs/security-invariants.md §197).
 *
 * A real TUF repository signed by the release tool (RELEASE_BIN, throwaway
 * keys in a temporary directory) carrying the real signed installers and
 * bootstrap built from dist, a scratch API serving it (UPDATE_REPO_DIR), and
 * the real bootstrap run against that API under every POSIX shell here:
 *
 *   - the POSIX metadata view is byte for byte what go-tuf signed: every
 *     role's served canonical bytes verify with the keys in the pinned root
 *     (Node's Ed25519), so the shell verifier and the Go client agree;
 *   - the bootstrap the API serves is the signed target, and the info route
 *     gives the two pins (the root's and the bootstrap's SHA-256), the relay,
 *     and offers the unverified one-liner except in signed_only;
 *   - a genuine installer verifies and runs (as this user, the real
 *     linux/install.sh gets as far as its root check: proof it ran with valid
 *     parameters, without installing anything on this host);
 *   - refused before anything runs: a changed installer (one that would
 *     create a marker file), a wrong root pin, an expired timestamp (the
 *     release tool's refresh with a two-second lifetime), and a timestamp
 *     older than one this computer has seen (rollback);
 *   - a root rotation by the release tool is followed;
 *   - no per-device value is in any signed byte;
 *   - 0.212 (§207, sec.posix-rustdesk-signed-digest): the RustDesk version
 *     and package digests come from the signed posix/rustdesk.txt, not the
 *     portal's params (which here name an older release the portal pins);
 *     an older genuine file served in its place is refused, and so is
 *     replaying the previous release's metadata to bring the older RustDesk
 *     back (rollback);
 *   - 0.212 (§207, sec.posix-verified-everywhere): the public API's
 *     enrolment answer carries the verified command (install.verifiedCommand,
 *     the console's text), `command` is it in signed_only, and it runs.
 *
 *   cd apps/api && npx nest build
 *   RELEASE_BIN=/path/to/rem0te-release \
 *   DATABASE_URL=postgresql://…/<name containing scratch or test> node scripts/e2e-posix-verified-install.mjs
 *
 *   - 0.229 (sec.posix-install-macos-verifier): macOS's case — no openssl
 *     that verifies Ed25519 (a stand-in for LibreSSL 3.3 first on PATH), so
 *     the bootstrap's own JavaScript verifier, run by a Node stand-in for
 *     osascript (lib/posix-jxa-standin.mjs), verifies the release tool's
 *     signatures: a genuine installer verifies and runs under every shell, a
 *     changed one and a wrong root pin are refused, a root rotation is
 *     followed. **Node is not osascript: real osascript on a real Mac has
 *     not run this.**
 *
 * Scratch databases only; port 4887 (POSIX_INSTALL_API_PORT). Never runs the
 * installer as root: as root it only verifies (--verify-only). macOS is not
 * exercised: there is no Mac here, and the macOS installer is only verified.
 */
import { PrismaClient } from '@prisma/client';
import { execFileSync, spawn } from 'node:child_process';
import { createHash, createPublicKey, randomBytes, verify as edVerify } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { clearTimeout } from 'node:timers';
import { jxaStandin } from './lib/posix-jxa-standin.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const DB = process.env.DATABASE_URL ?? '';
const dbName = DB.split('/').pop()?.split('?')[0] ?? '';
if (!/scratch|test/.test(dbName)) { console.error(`Refusing to run against database "${dbName}": name must contain "scratch" or "test".`); process.exit(2); }
const BIN = process.env.RELEASE_BIN;
if (!BIN) { console.error('RELEASE_BIN (rem0te-release) is required'); process.exit(2); }
const PORT = Number(process.env.POSIX_INSTALL_API_PORT ?? 4887);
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
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-posix-e2e-'));
const keys = path.join(work, 'keys'); mkdirSync(keys);
const repo = path.join(work, 'repo');
const K = (n) => path.join(keys, `${n}.pem`);
const rel = (...a) => execFileSync(BIN, a, { encoding: 'utf8' });
for (const k of ['r1', 'r2', 'r3', 'targets', 'snapshot', 'timestamp']) rel('keygen', '-out', K(k));
rel('init', '-repo', repo, '-root-key', K('r1'), '-root-key', K('r2'), '-root-key', K('r3'), '-root-threshold', '2',
  '-targets-key', K('targets'), '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'));
const files = path.join(work, 'files');
execFileSync(process.execPath, [path.join(here, 'build-signed-posix-installers.mjs'), '--out-dir', files], { stdio: ['ignore', 'ignore', 'ignore'] });
const custom = JSON.stringify({ version: '99.1.0', commit: 'a'.repeat(40) });
// 0.212 (§207): the RustDesk version and GitHub's package digests, as rustdesk-asset.mjs writes them.
const rdFile = (v, d) => Buffer.from(`schema=rem0te-posix-rustdesk/1\nversion=${v}\nlinux_x86_64=${d}\nlinux_aarch64=${d}\nmacos_x86_64=${d}\nmacos_aarch64=${d}\n`);
const RD1 = rdFile('1.4.6', sha('genuine 1.4.6 packages'));
const RD_OLD = rdFile('1.4.5', sha('genuine 1.4.5 packages'));
const RD2 = rdFile('1.4.7', sha('genuine 1.4.7 packages'));
writeFileSync(path.join(files, 'rustdesk-1.txt'), RD1);
writeFileSync(path.join(files, 'rustdesk-2.txt'), RD2);
rel('release', '-repo', repo, '-targets-key', K('targets'), '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'),
  '-add', `linux/install.sh=${path.join(files, 'linux-install.sh')}`, '-custom', `linux/install.sh=${custom}`,
  '-add', `macos/install.sh=${path.join(files, 'macos-install.sh')}`, '-custom', `macos/install.sh=${custom}`,
  '-add', `posix/bootstrap.sh=${path.join(files, 'bootstrap.sh')}`, '-custom', `posix/bootstrap.sh=${custom}`,
  '-add', `posix/rustdesk.txt=${path.join(files, 'rustdesk-1.txt')}`, '-custom', `posix/rustdesk.txt=${custom}`);
const meta = (f) => JSON.parse(readFileSync(path.join(repo, 'metadata', f), 'utf8'));
const ROOT_PIN = sha(readFileSync(path.join(repo, 'metadata', '1.root.json')));
const linuxBytes = readFileSync(path.join(files, 'linux-install.sh'));
const linuxTarget = path.join(repo, 'targets', 'linux', `${sha(linuxBytes)}.install.sh`);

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
const get = async (p) => { const r = await fetch(`${API}${p}`, { redirect: 'error' }); return { status: r.status, buf: Buffer.from(await r.arrayBuffer()), headers: r.headers }; };

// ── The bootstrap, as the operator's command runs it ────────────────────────
const which = (c) => { try { return execFileSync('sh', ['-c', `command -v ${c}`], { encoding: 'utf8' }).trim(); } catch { return ''; } };
const busybox = which('busybox');
const shells = [['dash', which('dash')], ['bash', which('bash')], ...(busybox ? [['busybox sh', `${busybox} sh`]] : [])].filter(([, p]) => p);
const IS_ROOT = process.getuid?.() === 0;
const RELAY = 'relay.posix-e2e.example.com';
const RKEY = 'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=';
const TOKEN = randomBytes(16).toString('hex');
const BOOT = path.join(work, 'rem0te-install-verified.sh');
let stateN = 0;
// One bootstrap run is about a dozen requests from one address. The API allows
// 20 a second per address (BURST_DEFAULT, common/throttling.ts); a computer runs
// the bootstrap once, but this suite runs it back to back, so each run waits
// out the previous one's second rather than meeting a 429 the bootstrap refuses on.
const pace = () => new Promise((r) => setTimeout(r, 1100));
async function boot({ shell = shells[0][1], pin = ROOT_PIN, args = [], state = path.join(work, `state-${++stateN}`), pathPrefix = '' } = {}) {
  const [cmd, ...pre] = shell.split(' ');
  await pace();
  return new Promise((resolve) => {
    const c = spawn(cmd, [...pre, BOOT, '--portal', PORTAL, '--root-sha256', pin, '--relay-host', RELAY, '--relay-key', RKEY, '--token', TOKEN,
      '--platform', 'linux', '--state-file', state, ...(IS_ROOT ? ['--verify-only'] : []), ...args],
    { cwd: work, env: { PATH: pathPrefix ? `${pathPrefix}:${process.env.PATH}` : process.env.PATH, HOME: work, TMPDIR: work } });
    let out = ''; c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { out += d; });
    const t = setTimeout(() => c.kill('SIGKILL'), 180_000);
    c.on('close', (code) => { clearTimeout(t); resolve({ code, out, state }); });
  });
}

let saved = null;
const created = { business: null, users: [] };
// Only numeric version components belong in a mirror filename or request.
function metadataVersion(value) {
  if (!Number.isSafeInteger(value) || value < 1) throw new Error('Invalid fixture metadata version');
  return String(Number(value));
}

// Keep the executable input local. A failed check normally allows the next
// test to run, so abort here before creating a script on any mismatch.
function stageBootstrap(response, fixture, destination) {
  if (!fixture.length || response.status !== 200 || !fixture.equals(response.buf)
    || response.headers.get('x-content-sha256') !== sha(fixture)) {
    throw new Error('Bootstrap response does not match the local fixture');
  }
  writeFileSync(destination, fixture, { flag: 'wx', mode: 0o600 });
}

async function main() {
  const sample = Buffer.from('local fixture');
  const valid = { status: 200, buf: sample, headers: new Map([['x-content-sha256', sha(sample)]]) };
  const probe = path.join(work, 'rejected-bootstrap');
  for (const variant of [{ status: 404 }, { buf: Buffer.from('different') }, { headers: new Map() },
    { headers: new Map([['x-content-sha256', sha('different')]]) }]) {
    let refused = false;
    try { stageBootstrap({ ...valid, ...variant }, sample, probe); }
    catch (e) { refused = e.message === 'Bootstrap response does not match the local fixture'; }
    check(refused && !existsSync(probe), 'a mismatched bootstrap is refused before any file is written');
  }
  const accepted = path.join(work, 'accepted-bootstrap');
  stageBootstrap(valid, sample, accepted);
  let exclusive = false;
  try { stageBootstrap(valid, sample, accepted); } catch (e) { exclusive = e.code === 'EEXIST'; }
  check(exclusive && readFileSync(accepted).equals(sample), 'a matching bootstrap is staged once without overwriting an existing file');
  check(metadataVersion(42) === '42' && [0, -1, 1.5, '2', null, Number.MAX_SAFE_INTEGER + 1].every((v) => {
    try { metadataVersion(v); return false; } catch { return true; }
  }), 'metadata filenames take only positive safe integer versions');

  saved = {
    platform: await prisma.platformSettings.findUnique({ where: { id: 'singleton' } }),
    tenant: await prisma.tenantSettings.findFirst({ orderBy: { createdAt: 'asc' } }),
  };
  await prisma.platformSettings.upsert({ where: { id: 'singleton' }, update: { updateTrustMode: 'legacy_allowed', rustdeskPinnedVersion: '1.4.5' }, create: { id: 'singleton', updateTrustMode: 'legacy_allowed', rustdeskPinnedVersion: '1.4.5' } });
  if (!saved.tenant) throw new Error('seed the scratch database first (prisma db seed)');
  await prisma.tenantSettings.update({ where: { id: saved.tenant.id }, data: { rustdeskRelayHost: RELAY, rustdeskPublicKey: RKEY } });
  await waitUp();

  section('The POSIX view of the metadata is exactly what go-tuf signed');
  {
    const root = meta('1.root.json').signed;
    const keyOf = (id) => createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(root.keys[id].keyval.public, 'hex')]), format: 'der', type: 'spki' });
    const ts = meta('timestamp.json').signed;
    const snapV = metadataVersion(ts.meta['snapshot.json'].version);
    const tgV = metadataVersion(meta(`${snapV}.snapshot.json`).signed.meta['targets.json'].version);
    for (const [role, stem] of [['timestamp', 'timestamp'], ['snapshot', `${snapV}.snapshot`], ['targets', `${tgV}.targets`]]) {
      const s = await get(`/public/updates/posix/${stem}.signed`);
      const g = await get(`/public/updates/posix/${stem}.sigs`);
      const lines = g.buf.toString('utf8').trim().split('\n').map((l) => l.split(' '));
      const ok = s.status === 200 && lines.length >= 1 && lines.every(([kid, sig]) => root.roles[role].keyids.includes(kid) && edVerify(null, s.buf, keyOf(kid), Buffer.from(sig, 'hex')));
      check(ok, `${stem}: the served canonical bytes carry valid ${role} signatures from the pinned root's keys`, `${s.status} ${g.buf}`);
    }
    check((await get('/public/updates/posix/timestamp.signed')).headers.get('cache-control') === 'no-store', 'the timestamp view is never cacheable (a cached one is a freeze)');
    for (const p of ['0.root.signed', '1.root.json', '..%2Ftimestamp.signed', 'timestamp.json.signed', '99.targets.signed', 'root.signed']) {
      check((await get(`/public/updates/posix/${p}`)).status === 404, `404: posix/${p}`);
    }
    let out; try { out = rel('verify', '-trusted-root', path.join(repo, 'metadata', '1.root.json'), '-mirror', `${API}/public/updates`); } catch (e) { out = String(e.stdout ?? '') + String(e.stderr ?? e); }
    check(/verified: root v1, targets v\d+, 4 target\(s\)/.test(out), 'and the agents\' own Go client verifies the same mirror', out.trim().slice(-300));
  }

  section('What the console is given');
  {
    const b = await get('/public/install/posix/bootstrap.sh');
    const fixture = readFileSync(path.join(files, 'bootstrap.sh'));
    stageBootstrap(b, fixture, BOOT);
    check(readFileSync(BOOT).equals(b.buf) && b.headers.get('x-content-sha256') === sha(b.buf),
      'the bootstrap served is the signed target, byte for byte, with its digest', `${b.status}`);
    const info = async () => (await (await fetch(`${API}/public/install/posix/info`)).json()).data;
    let i = await info();
    check(i.verified === true && i.rootSha256 === ROOT_PIN && i.bootstrapSha256 === sha(b.buf) && i.relayHost === RELAY && i.relayKey === RKEY
      && i.platforms.linux && i.platforms.macos && i.release === '99.1.0' && i.rustdeskVersion === '1.4.6',
    'info: verified, the root and bootstrap pins, the relay, both platforms, and the SIGNED RustDesk version (1.4.6, not the portal\'s pin)', JSON.stringify(i));
    check(i.legacyOffered === true, 'legacy_allowed: the unverified one-liner is still offered (labelled)', JSON.stringify(i));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: 'signed_only' } });
    i = await info();
    check(i.legacyOffered === false && i.verified === true, 'signed_only: only the verified command is offered', JSON.stringify(i));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: 'legacy_allowed' } });
    const p = await get('/public/install/posix/params/linux');
    const lines = p.buf.toString('utf8').trim().split('\n');
    check(p.status === 200 && lines[0] === 'RUSTDESK_VERSION=1.4.5' && lines.every((l) => /^(RUSTDESK_VERSION=\d+\.\d+\.\d+|RD_SHA_(x86_64|aarch64)=([0-9a-f]{64})?)$/.test(l)) && lines.length === 3,
      'params (read only by 0.204–0.211 bootstraps): three KEY=VALUE lines of data (the pinned, OLDER RustDesk version and GitHub\'s digests), no relay, no token', p.buf.toString());
    check((await get('/public/install/posix/params/windows')).status === 404, 'params for anything but linux and macos: 404');
    const signedAll = [linuxBytes, readFileSync(path.join(files, 'macos-install.sh')), b.buf, ...readdirSync(path.join(repo, 'metadata')).map((f) => readFileSync(path.join(repo, 'metadata', f)))];
    check(!signedAll.some((x) => [TOKEN, RELAY, RKEY].some((v) => x.includes(v))), 'no signed byte holds the relay, its key or a token: they are arguments');
  }

  section(`A genuine installer verifies and runs (${shells.map(([n]) => n).join(', ')})`);
  for (const [n, sp] of shells) {
    const r = await boot({ shell: sp });
    const verifiedLine = new RegExp(`verified: linux/install\\.sh, release 99\\.1\\.0 \\(commit a{40}\\), sha256 ${sha(linuxBytes)}[^]*verified: RustDesk 1\\.4\\.6, linux (x86_64|aarch64) package sha256 ${sha('genuine 1.4.6 packages')}`);
    if (IS_ROOT) check(r.code === 0 && verifiedLine.test(r.out), `${n}: verified (as root this suite only verifies)`, r.out);
    else check(verifiedLine.test(r.out) && /running linux\/install\.sh/.test(r.out) && /ERROR: Run as root/.test(r.out) && !/Nothing was changed/.test(r.out),
      `${n}: verified (with the signed RustDesk 1.4.6, not the portal's 1.4.5), then the signed linux/install.sh ran, accepted its parameters, and stopped at its root check`, r.out);
  }

  section('Refused before anything runs');
  {
    const marker = path.join(work, 'm');
    const orig = readFileSync(linuxTarget);
    const line = '# Re-run this script at any time to update the server config.';
    const evil = `touch ${marker} #`.padEnd(line.length, 'x');
    check(evil.length === line.length && orig.includes(line), '(a same-length change that would create a marker file)');
    writeFileSync(linuxTarget, Buffer.from(orig.toString('utf8').replace(line, evil)));
    let r = await boot();
    check(r.code !== 0 && /refused: linux\/install\.sh does not match signed targets metadata/.test(r.out) && !existsSync(marker), 'a changed installer on the portal: refused, the marker never created', r.out);
    writeFileSync(linuxTarget, orig);
    r = await boot({ pin: sha('another root') });
    check(r.code !== 0 && /refused: the portal's root of trust/.test(r.out) && !/verified:/.test(r.out), 'a root that is not the pinned one: refused', r.out);
    rel('refresh', '-repo', repo, '-timestamp-key', K('timestamp'), '-timestamp-expires', '2s');
    await sleep(3000);
    r = await boot();
    check(r.code !== 0 && /refused: timestamp metadata has expired/.test(r.out), 'an expired timestamp (the release tool\'s refresh, two-second lifetime): refused', r.out);
    rel('refresh', '-repo', repo, '-timestamp-key', K('timestamp'));
    const oldTs = readFileSync(path.join(repo, 'metadata', 'timestamp.json'));
    const st = path.join(work, 'state-rollback');
    await boot({ state: st, args: ['--verify-only'] });
    const v1 = Number(/timestamp=(\d+)/.exec(readFileSync(st, 'utf8'))?.[1]);
    rel('refresh', '-repo', repo, '-timestamp-key', K('timestamp'));
    r = await boot({ state: st, args: ['--verify-only'] });
    check(r.code === 0 && Number(/timestamp=(\d+)/.exec(readFileSync(st, 'utf8'))?.[1]) === v1 + 1, `a newer timestamp is accepted and recorded (v${v1 + 1})`, r.out);
    const newTs = readFileSync(path.join(repo, 'metadata', 'timestamp.json'));
    writeFileSync(path.join(repo, 'metadata', 'timestamp.json'), oldTs);
    r = await boot({ state: st, args: ['--verify-only'] });
    check(r.code !== 0 && new RegExp(`timestamp version ${v1}, older than version ${v1 + 1}`).test(r.out), 'the portal serving the previous (still unexpired) timestamp: refused as a rollback', r.out);
    writeFileSync(path.join(repo, 'metadata', 'timestamp.json'), newTs);
  }

  section('The RustDesk version comes from the signed release, and an older one is refused (§207)');
  {
    const rdTarget = path.join(repo, 'targets', 'posix', `${sha(RD1)}.rustdesk.txt`);
    const orig = readFileSync(rdTarget);
    check(orig.equals(RD1) && RD_OLD.length === RD1.length, '(the signed file is served as a target; the older genuine one is the same length)');
    writeFileSync(rdTarget, RD_OLD);
    let r = await boot({ args: ['--verify-only'] });
    check(r.code !== 0 && /refused: posix\/rustdesk\.txt does not match signed targets metadata/.test(r.out), 'the portal serving RustDesk 1.4.5\'s genuine digests in place of the signed file: refused', r.out);
    writeFileSync(rdTarget, orig);
    // A new release signs RustDesk 1.4.7; a computer that has seen it refuses the previous release's metadata.
    const st = path.join(work, 'state-rd');
    r = await boot({ state: st, args: ['--verify-only'] });
    check(r.code === 0 && /verified: RustDesk 1\.4\.6/.test(r.out), '(release 1: RustDesk 1.4.6 verified and recorded)', r.out);
    const oldTs = readFileSync(path.join(repo, 'metadata', 'timestamp.json'));
    rel('release', '-repo', repo, '-targets-key', K('targets'), '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'),
      '-add', `posix/rustdesk.txt=${path.join(files, 'rustdesk-2.txt')}`, '-custom', `posix/rustdesk.txt=${custom}`);
    r = await boot({ state: st, args: ['--verify-only'] });
    check(r.code === 0 && /verified: RustDesk 1\.4\.7/.test(r.out), 'release 2 signs RustDesk 1.4.7: verified and recorded', r.out);
    const newTs = readFileSync(path.join(repo, 'metadata', 'timestamp.json'));
    writeFileSync(path.join(repo, 'metadata', 'timestamp.json'), oldTs);
    r = await boot({ state: st, args: ['--verify-only'] });
    check(r.code !== 0 && /refused: the portal served timestamp version \d+, older than version \d+ this computer has already seen \(a rollback\)/.test(r.out) && !/RustDesk 1\.4\.6/.test(r.out),
      'the portal replaying release 1\'s signed metadata to bring RustDesk 1.4.6 back: refused as a rollback', r.out);
    writeFileSync(path.join(repo, 'metadata', 'timestamp.json'), newTs);
    const i = (await (await fetch(`${API}/public/install/posix/info`)).json()).data;
    check(i.rustdeskVersion === '1.4.7', 'info names the newly signed RustDesk version', JSON.stringify(i));
  }

  section('The public API\'s enrolment answer carries the verified command (§207)');
  {
    const tenant = await prisma.tenant.findFirst({ orderBy: { createdAt: 'asc' } });
    const roleOwner = await prisma.role.findFirst({ where: { type: 'BUSINESS_OWNER' } });
    const sfx = randomBytes(4).toString('hex');
    const biz = await prisma.customer.create({ data: { tenantId: tenant.id, name: `POSIXAPI ${sfx}` } });
    created.business = biz.id;
    const owner = await prisma.user.create({ data: { email: `posixapi-${sfx}@test.invalid`, passwordHash: 'x', firstName: 'POSIXAPI', lastName: 'Owner', status: 'ACTIVE' } });
    created.users.push(owner.id);
    await prisma.membership.create({ data: { userId: owner.id, tenantId: tenant.id, customerId: biz.id, roleId: roleOwner.id, capabilities: [] } });
    const raw = `rk_${randomBytes(24).toString('hex')}`;
    await prisma.apiKey.create({ data: { tenantId: tenant.id, customerId: biz.id, createdById: owner.id, name: `posixapi ${sfx}`,
      keyHash: sha(raw), keyPrefix: raw.slice(0, 12), scopes: ['enrollment:write'] } });
    const mint = async (platform, extra = {}) => {
      const r = await fetch(`${API}/pub/v1/enrollment/tokens`, { method: 'POST', headers: { authorization: `Bearer ${raw}`, 'content-type': 'application/json' },
        body: JSON.stringify({ accessMode: 'COMPANY_WIDE', platform, ...extra }) });
      return { status: r.status, body: await r.json().catch(() => null) };
    };
    const bootSha = sha(readFileSync(BOOT));
    // The console's text (apps/web/lib/posix-verified.ts verifiedCommand), spelled out.
    const expected = (token, check = 'sha256sum -c -') => [
      `curl -fsSLo rem0te-install-verified.sh '${PORTAL}/api/v1/public/install/posix/bootstrap.sh' \\`,
      `  && echo '${bootSha}  rem0te-install-verified.sh' | ${check} \\`,
      `  && sudo sh rem0te-install-verified.sh --portal '${PORTAL}' --root-sha256 ${ROOT_PIN} \\`,
      `     --relay-host '${RELAY}' --relay-key '${RKEY}' --token '${token}'`,
    ].join('\n');
    let m = await mint('linux');
    let ins = m.body?.data?.install ?? {};
    check(m.status === 201 && ins.verifiedCommand === expected(m.body.data.token) && ins.commandVerified === false
      && ins.command === `curl -fsSL ${PORTAL}/api/v1/public/install/linux/${m.body.data.token} | sudo bash` && ins.url === `${PORTAL}/api/v1/public/install/linux/${m.body.data.token}`,
    'legacy_allowed, linux: verifiedCommand is the console\'s verified command; command and url are unchanged (compatibility)', JSON.stringify(m.body));
    m = await mint('macos');
    ins = m.body?.data?.install ?? {};
    check(m.status === 201 && ins.verifiedCommand === expected(m.body.data.token, 'shasum -a 256 -c -') && ins.commandVerified === false, 'macos: the same command, checked with shasum', JSON.stringify(m.body));
    m = await mint('windows');
    ins = m.body?.data?.install ?? {};
    check(m.status === 201 && ins.verifiedCommand === null && ins.commandVerified === false && /^irm /.test(ins.command), 'windows: verifiedCommand null, command unchanged', JSON.stringify(m.body));
    // 0.300 (linux.headless-add-device-option): the Linux installer's --headless and --worker.
    m = await mint('linux', { headless: true, worker: true });
    ins = m.body?.data?.install ?? {};
    check(m.status === 201 && ins.verifiedCommand === `${expected(m.body.data.token)} --headless --worker`
      && ins.command === `curl -fsSL ${PORTAL}/api/v1/public/install/linux/${m.body.data.token} | sudo bash -s -- --headless --worker`,
    '0.300 linux, headless and worker: both commands end with the installer\'s options', JSON.stringify(m.body));
    // 0.313 (macos.worker-add-device-option): the macOS installer's --worker, on both commands.
    m = await mint('macos', { worker: true });
    ins = m.body?.data?.install ?? {};
    check(m.status === 201 && ins.verifiedCommand === `${expected(m.body.data.token, 'shasum -a 256 -c -')} --worker`
      && ins.command === `curl -fsSL ${PORTAL}/api/v1/public/install/mac/${m.body.data.token} | sudo bash -s -- --worker`,
    '0.313 macos, worker: both commands end with --worker', JSON.stringify(m.body));
    const tokensBefore = await prisma.deviceClaimToken.count({ where: { customerId: biz.id } }).catch(() => null);
    for (const [platform, extra] of [['macos', { headless: true }], ['macos', { headless: true, worker: true }], ['windows', { worker: true }], [undefined, { headless: true }], [undefined, { worker: true }]]) {
      m = await mint(platform, extra);
      check(m.status === 400 && m.body?.code === 'LINUX_ONLY_OPTION', `0.300 ${platform ?? 'no platform'} with ${Object.keys(extra).join(' and ')}: refused (LINUX_ONLY_OPTION)`, JSON.stringify(m.body));
    }
    const tokensAfter = await prisma.deviceClaimToken.count({ where: { customerId: biz.id } }).catch(() => null);
    check(tokensBefore !== null && tokensBefore === tokensAfter, '0.300: a refused option mints no token', `${tokensBefore} → ${tokensAfter}`);
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: 'signed_only' } });
    m = await mint('linux');
    ins = m.body?.data?.install ?? {};
    check(m.status === 201 && ins.command === ins.verifiedCommand && ins.commandVerified === true && ins.verifiedCommand === expected(m.body.data.token),
      'signed_only, linux: command IS the verified command (the one-liner is not offered), as in the console', JSON.stringify(m.body));
    await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: 'legacy_allowed' } });
    // Run what the API handed out, as given, except: no sudo here, only verify, this suite's state file.
    const dir = mkdtempSync(path.join(work, 'cmd-'));
    const cmd = `${ins.verifiedCommand.replace('&& sudo sh ', '&& sh ')} --platform linux --state-file '${path.join(dir, 'state')}' --verify-only`;
    const out = await new Promise((resolve) => {
      const c = spawn('sh', ['-c', cmd], { cwd: dir, env: { PATH: process.env.PATH, HOME: dir, TMPDIR: dir } });
      let o = ''; c.stdout.on('data', (d) => { o += d; }); c.stderr.on('data', (d) => { o += d; });
      c.on('close', (code) => resolve({ code, o }));
    });
    check(out.code === 0 && /rem0te-install-verified\.sh: OK/.test(out.o) && /verified: linux\/install\.sh/.test(out.o) && /verified: RustDesk 1\.4\.7/.test(out.o),
      'the API\'s verified command runs: the bootstrap\'s digest checks, then the signed chain and the signed RustDesk version verify', out.o);
  }

  section('macOS\'s case: no openssl verifies Ed25519, so the bootstrap\'s own JavaScript verifier (Node standing in for osascript)');
  {
    const JXA = jxaStandin(path.join(work, 'jxa'));
    const JXA_LINE = /verifier: this installer's Ed25519 \(JavaScript\) under \S*osascript, SHA-512 by \S*openssl/;
    for (const [n, sp] of shells) {
      const r = await boot({ shell: sp, pathPrefix: JXA });
      const ok = JXA_LINE.test(r.out) && /verified: linux\/install\.sh, release 99\.1\.0/.test(r.out) && /verified: RustDesk 1\.4\.7/.test(r.out);
      if (IS_ROOT) check(r.code === 0 && ok, `${n}: the JavaScript verifier verifies the release tool's signatures (as root this suite only verifies)`, r.out);
      else check(ok && /ERROR: Run as root/.test(r.out) && !/Nothing was changed/.test(r.out), `${n}: the JavaScript verifier verifies the release tool's signatures, then the signed linux/install.sh ran as far as its root check`, r.out);
    }
    const linuxTarget2 = path.join(repo, 'targets', 'linux', `${sha(linuxBytes)}.install.sh`);
    const orig = readFileSync(linuxTarget2);
    const marker = path.join(work, 'm-jxa');
    const line = '# Re-run this script at any time to update the server config.';
    writeFileSync(linuxTarget2, Buffer.from(orig.toString('utf8').replace(line, `touch ${marker} #`.padEnd(line.length, 'x'))));
    let r = await boot({ pathPrefix: JXA });
    check(r.code !== 0 && JXA_LINE.test(r.out) && /refused: linux\/install\.sh does not match signed targets metadata/.test(r.out) && !existsSync(marker), 'through it: a changed installer is refused, the marker never created', r.out);
    writeFileSync(linuxTarget2, orig);
    r = await boot({ pathPrefix: JXA, pin: sha('another root') });
    check(r.code !== 0 && /refused: the portal's root of trust/.test(r.out), 'through it: a root that is not the pinned one is refused', r.out);
    r = await boot({ pathPrefix: jxaStandin(path.join(work, 'jxa-accept-all'), 'accept-all'), args: ['--verify-only'] });
    check(r.code !== 0 && /refused: no openssl on this computer verifies Ed25519 signatures, and neither does this installer's own verifier/.test(r.out) && !/verified:/.test(r.out),
      'an osascript that says "valid" to everything is never used: refused before anything is verified', r.out);
  }

  section('Root rotation by the release tool');
  {
    rel('rotate-root', '-repo', repo, '-old-root-key', K('r1'), '-old-root-key', K('r2'));
    rel('refresh', '-repo', repo, '-snapshot-key', K('snapshot'), '-timestamp-key', K('timestamp'));
    const r = await boot({ args: ['--verify-only'] });
    check(r.code === 0 && /root v2/.test(r.out), 'root v2, signed by the old and new root keys, is followed from the pinned v1', r.out);
    const j = await boot({ args: ['--verify-only'], pathPrefix: jxaStandin(path.join(work, 'jxa-rot')) });
    check(j.code === 0 && /root v2/.test(j.out) && /\(JavaScript\) under/.test(j.out), 'and with the JavaScript verifier (Node standing in for osascript)', j.out);
  }
}

let crashed = null;
try { await main(); } catch (e) { crashed = e; console.error(e); }
finally {
  try {
    if (saved?.platform) await prisma.platformSettings.update({ where: { id: 'singleton' }, data: { updateTrustMode: saved.platform.updateTrustMode, rustdeskPinnedVersion: saved.platform.rustdeskPinnedVersion } });
    if (saved?.tenant) await prisma.tenantSettings.update({ where: { id: saved.tenant.id }, data: { rustdeskRelayHost: saved.tenant.rustdeskRelayHost, rustdeskPublicKey: saved.tenant.rustdeskPublicKey } });
  } catch (e) { console.error('restore failed', e); }
  if (created.business) {
    await prisma.apiKey.deleteMany({ where: { customerId: created.business } }).catch(() => {});
    await prisma.membership.deleteMany({ where: { customerId: created.business } }).catch(() => {});
    await prisma.deviceClaimToken.deleteMany({ where: { customerId: created.business } }).catch(() => {});
  }
  if (created.users.length) await prisma.user.deleteMany({ where: { id: { in: created.users } } }).catch(() => {});
  if (created.business) await prisma.customer.delete({ where: { id: created.business } }).catch(() => {});
  api.kill('SIGTERM');
  await prisma.$disconnect();
  rmSync(work, { recursive: true, force: true });
}
console.log(`\n${pass} passed, ${fail} FAILED`.replace(', 0 FAILED', ''));
if (crashed || fail) { for (const f of failures) console.log(`  ✗ ${f}`); if (crashed) console.log(api.log.slice(-2000)); process.exit(1); }
console.log('ALL PASSED');
