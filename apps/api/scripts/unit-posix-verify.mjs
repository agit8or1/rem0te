#!/usr/bin/env node
/**
 * The verified Linux and macOS install (0.204, sec.posix-install-trust, §197),
 * without a database or Go: the bootstrap
 * (tools/posix-installer/rem0te-install-verified.sh) against a loopback
 * stand-in for the portal serving a TUF repository this file signs with
 * throwaway Ed25519 keys (Node's crypto), through the portal's own
 * posix-meta.ts from dist.
 *
 *   cd apps/api && npx nest build
 *   node scripts/unit-posix-verify.mjs
 *
 * Proves, under every POSIX shell on the machine (dash, bash, BusyBox sh) and
 * every awk (mawk, gawk, BusyBox awk):
 *   - a genuine installer verifies and runs, with this server's and this
 *     computer's values in its environment and none of them in its bytes;
 *   - refused before anything runs: a changed installer, a wrong root pin, an
 *     expired timestamp, a timestamp or snapshot older than one already seen
 *     (rollback), a snapshot that is not the one the timestamp names, a
 *     signature by a key root does not give that role, a threshold not met, a
 *     newer root not signed by the old one, an openssl that "verifies"
 *     anything, hostile signature lines and hostile parameters;
 *   - a root rotation signed by both roots is followed;
 *   - canonicalJson matches go-securesystemslib's cjson rules.
 * The real signed Linux installer (from dist) runs its parameter checks
 * against hostile environments, as this user: it stops at "Run as root"
 * with good values and before that with bad ones. macOS paths (Homebrew
 * openssl, /Library/Rem0te) are not exercised here: there is no Mac.
 *
 * 0.229 (sec.posix-install-macos-verifier): macOS's case, with no openssl
 * that verifies Ed25519 (a stand-in for LibreSSL 3.3 first on PATH) and the
 * bootstrap's own JavaScript verifier run by a stand-in for osascript that is
 * Node (lib/posix-jxa-standin.mjs): a genuine installer verifies and runs
 * under every shell, and the refusals hold through it — a changed installer,
 * a signature by the wrong key, bytes one space off, a threshold not met, a
 * newer root not signed by the old one; a verifier that accepts anything, one
 * that errors, a wrong SHA-512, and no osascript at all stop before anything
 * is fetched. **Node is not osascript: real osascript on a real Mac has not
 * run this.** unit-posix-ed25519-js.mjs proves the JavaScript itself.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createHash, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { createServer } from 'node:http';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { clearTimeout } from 'node:timers';
import { jxaStandin } from './lib/posix-jxa-standin.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const { canonicalJson, posixMetaParts, posixMetaSource } = require(path.join(here, '..', 'dist', 'update-trust', 'posix-meta.js'));
const { buildLinuxInstaller, buildMacosInstaller } = require(path.join(here, '..', 'dist', 'public', 'posix-installers.js'));
const BOOT = path.join(ROOT, 'tools', 'posix-installer', 'rem0te-install-verified.sh');

let passed = 0; const failures = [];
// Subprocess output and request paths are data, never terminal or CI commands.
// Bound the work before replacing line breaks, control codes and command markers.
const logField = (value) => String(value).slice(0, 1500)
  .replace(/[\r\n]/g, ' ')
  .replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}#]|::/gu, '?');
const check = (ok, name, detail = '') => {
  const label = logField(name);
  if (ok) {
    passed++;
    console.log(`  \x1b[32m✓\x1b[0m ${label}`);
  } else {
    failures.push(label);
    console.log(`  \x1b[31m✗\x1b[0m ${label} — ${logField(detail)}`);
  }
};

check(logField('shell\r\n::warning::\x1b[2J\u0085\u2028\u2029\u202e##[error]') === 'shell  ?warning??[2J??????[error]',
  'diagnostics stay on one line without terminal controls or CI commands');
check(logField('é: /tmp/example') === 'é: /tmp/example' && logField('x'.repeat(1501)) === 'x'.repeat(1500),
  'diagnostics preserve ordinary text and cap long output');
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-posix-unit-'));

// ── canonical JSON ──────────────────────────────────────────────────────────
console.log('\ncanonicalJson (go-securesystemslib cjson)');
check(canonicalJson({ b: 1, a: [true, null, 'x"y\\z'], 'A': {} }) === '{"A":{},"a":[true,null,"x\\"y\\\\z"],"b":1}', 'keys sorted by bytes, no whitespace, only \\ and " escaped');
check(canonicalJson({ s: 'a\nb<>&é' }) === '{"s":"a\nb<>&é"}', 'control characters and non-ASCII written raw, as cjson writes them');
let threw = false; try { canonicalJson({ x: 1.5 }); } catch { threw = true; }
check(threw, 'a non-integer number is refused (cjson panics on it)');
check(posixMetaSource('timestamp.signed')?.metadataFile === 'timestamp.json' && posixMetaSource('3.targets.sigs')?.part === 'sigs'
  && posixMetaSource('2.root.signed')?.metadataFile === '2.root.json'
  && ['0.root.signed', '../x.signed', 'root.signed', '1.targets.json', 'timestamp.sigs.x', '1e3.snapshot.signed'].every((f) => posixMetaSource(f) === null),
'only the closed set of names maps to a metadata file');
check(posixMetaParts('{"signed":{"_type":"x"},"signatures":[{"keyid":"' + 'a'.repeat(64) + '","sig":"' + 'b'.repeat(128) + '"},{"keyid":"x; rm -rf /","sig":"zz"}]}')?.sigs === `${'a'.repeat(64)} ${'b'.repeat(128)}\n`,
  'a signature whose keyid or sig is not hex of the right length is not served');
check(posixMetaParts('not json') === null && posixMetaParts('{"signed":[],"signatures":[]}') === null, 'malformed metadata has no POSIX view');

// ── A throwaway repository ──────────────────────────────────────────────────
const key = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
  const obj = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: pub } };
  return { id: sha(canonicalJson(obj)), obj, privateKey };
};
const K = { r1: key(), r2: key(), r3: key(), r4: key(), targets: key(), snapshot: key(), timestamp: key(), timestamp2: key() };
const iso = (ms) => new Date(Date.now() + ms).toISOString().replace(/\.\d+Z$/, 'Z');
const DAY = 86400_000;
const signDoc = (signed, keys) => ({ signatures: keys.map((k) => ({ keyid: k.id, sig: edSign(null, Buffer.from(canonicalJson(signed)), k.privateKey).toString('hex') })), signed });
const rootSigned = (version, rootKeys, tsKey, extra = {}) => ({
  _type: 'root', consistent_snapshot: true, expires: iso(365 * DAY), spec_version: '1.0.31', version,
  keys: Object.fromEntries([...rootKeys, K.targets, K.snapshot, tsKey].map((k) => [k.id, k.obj])),
  roles: { root: { keyids: rootKeys.map((k) => k.id), threshold: 2 }, targets: { keyids: [K.targets.id], threshold: 1 },
    snapshot: { keyids: [K.snapshot.id], threshold: 1 }, timestamp: { keyids: [tsKey.id], threshold: 1 } },
  ...extra,
});

const OUT = path.join(work, 'ran.txt');
const STANDIN = Buffer.from(`#!/usr/bin/env bash
# A stand-in for linux/install.sh: records what it was given.
{ echo "args=$*"; env | grep -E '^REM0TE_(RELAY_HOST|RELAY_KEY|TOKEN|RUSTDESK_VERSION|RD_SHA_x86_64|RD_SHA_aarch64)='; } > "$REM0TE_UNIT_OUT"
echo "stand-in ran"
`);
const RELAY = 'relay.unit.example.com';
const RKEY = 'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=';
const TOKEN = 'abcdef0123456789abcdef0123456789';

/** A world: what the stand-in portal serves. Every case starts from a fresh one. */
// 0.212 (§207): the RustDesk version and package digests, signed in as posix/rustdesk.txt.
const RD_SIGNED = (v = '1.4.6', x = 'b'.repeat(64), a = 'c'.repeat(64)) => Buffer.from(`schema=rem0te-posix-rustdesk/1\nversion=${v}\nlinux_x86_64=${x}\nlinux_aarch64=${a}\nmacos_x86_64=${x}\nmacos_aarch64=${a}\n`);
function world({ installer = STANDIN, tsExpires = 7 * DAY, tsVersion = 5, snapVersion = 4, tgVersion = 3, tsKey = K.timestamp, tsSigner, rootV2 = null, params, rustdesk = RD_SIGNED() } = {}) {
  const meta = {};
  const root1 = signDoc(rootSigned(1, [K.r1, K.r2, K.r3], K.timestamp), [K.r1, K.r2, K.r3]);
  meta['1.root.json'] = JSON.stringify(root1, null, 2);
  if (rootV2) meta['2.root.json'] = JSON.stringify(rootV2);
  const targets = { _type: 'targets', expires: iso(90 * DAY), spec_version: '1.0.31', version: tgVersion,
    targets: { 'linux/install.sh': { length: installer.length, hashes: { sha256: sha(installer) }, custom: { version: '9.9.9', commit: 'c'.repeat(40) } },
      ...(rustdesk ? { 'posix/rustdesk.txt': { length: rustdesk.length, hashes: { sha256: sha(rustdesk) }, custom: { version: '9.9.9', commit: 'c'.repeat(40) } } } : {}) } };
  meta[`${tgVersion}.targets.json`] = JSON.stringify(signDoc(targets, [K.targets]), null, 2);
  const snap = { _type: 'snapshot', expires: iso(30 * DAY), spec_version: '1.0.31', version: snapVersion, meta: { 'targets.json': { version: tgVersion } } };
  meta[`${snapVersion}.snapshot.json`] = JSON.stringify(signDoc(snap, [K.snapshot]), null, 2);
  const ts = { _type: 'timestamp', expires: iso(tsExpires), spec_version: '1.0.31', version: tsVersion, meta: { 'snapshot.json': { version: snapVersion } } };
  meta['timestamp.json'] = JSON.stringify(signDoc(ts, [tsSigner ?? tsKey]), null, 2);
  // The portal's params (what 0.204–0.211 bootstraps read) name an OLDER genuine release: the bootstrap must never use them.
  return { meta, files: { [`linux/${sha(installer)}.install.sh`]: installer, ...(rustdesk ? { [`posix/${sha(rustdesk)}.rustdesk.txt`]: rustdesk } : {}) },
    params: params ?? `RUSTDESK_VERSION=1.4.1\nRD_SHA_x86_64=${'a'.repeat(64)}\nRD_SHA_aarch64=${'a'.repeat(64)}\n` };
}

let W = world();
// Only retain the facts used by the assertions. Never store request URLs.
function requestCounts() {
  return { total: 0, followUps: 0, params: 0 };
}
function countRequest(counts, url) {
  counts.total++;
  if (/posix|targets|params/.test(url)) counts.followUps++;
  if (url.includes('/install/posix/params')) counts.params++;
}
const sample = requestCounts();
for (const url of ['/metadata/1.root.json', '/posix/timestamp.signed', '/targets/example',
  '/install/posix/params/linux?example=private']) countRequest(sample, url);
check(JSON.stringify(sample) === '{"total":4,"followUps":3,"params":1}',
  'request diagnostics retain counts without paths or query values');
let requests = requestCounts();
const server = createServer((req, res) => {
  countRequest(requests, req.url);
  const u = decodeURIComponent(req.url.split('?')[0]);
  const send = (b) => { res.writeHead(200, { 'content-type': 'application/octet-stream' }); res.end(b); };
  let m;
  if ((m = /^\/api\/v1\/public\/updates\/metadata\/([0-9a-z.]+)$/.exec(u)) && W.meta[m[1]]) return send(W.meta[m[1]]);
  if ((m = /^\/api\/v1\/public\/updates\/posix\/([0-9a-z.]+)$/.exec(u))) {
    const src = posixMetaSource(m[1]);
    const raw = src && W.meta[src.metadataFile];
    const parts = raw && posixMetaParts(raw);
    if (parts) return send(src.part === 'signed' ? (W.mangleSigned ? Buffer.concat([parts.signed, Buffer.from(' ')]) : parts.signed) : (W.extraSigs ?? '') + parts.sigs);
  }
  if ((m = /^\/api\/v1\/public\/updates\/targets\/(.+)$/.exec(u)) && W.files[m[1]]) {
    if (m[1].endsWith('.rustdesk.txt')) return send(W.serveRustdesk ?? W.files[m[1]]);
    return send(W.serveInstaller ?? W.files[m[1]]);
  }
  if (u === '/api/v1/public/install/posix/params/linux') return send(W.params);
  res.writeHead(404); res.end('not found');
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const PORTAL = `http://127.0.0.1:${server.address().port}`;
const ROOT_PIN = () => sha(W.meta['1.root.json']);

// Shells and awks: each found on this machine is used; BusyBox gives both.
const which = (c) => spawnSync('sh', ['-c', `command -v ${c}`], { encoding: 'utf8' }).stdout.trim();
const busybox = which('busybox');
const shells = [['dash', which('dash')], ['bash', which('bash')], ...(busybox ? [['busybox sh', `${busybox} sh`]] : [])].filter(([, p]) => p);
const awks = [['mawk', which('mawk')], ['gawk', which('gawk')], ...(busybox ? [['busybox awk', `${busybox} awk`]] : [])].filter(([, p]) => p);
function awkDir(cmd) {
  const d = path.join(work, `awk-${sha(cmd).slice(0, 8)}`);
  if (!existsSync(d)) { mkdirSync(d); writeFileSync(path.join(d, 'awk'), `#!/bin/sh\nexec ${cmd} "$@"\n`); chmodSync(path.join(d, 'awk'), 0o755); }
  return d;
}

let stateN = 0;
async function boot({ shell = shells[0][1], awk = null, args = [], pin = ROOT_PIN(), state = path.join(work, `state-${++stateN}`), extraEnv = {}, pathPrefix = '' } = {}) {
  rmSync(OUT, { force: true });
  requests = requestCounts();
  const [cmd, ...pre] = shell.split(' ');
  const PATHV = [pathPrefix, awk ? awkDir(awk) : '', process.env.PATH].filter(Boolean).join(':');
  // Asynchronous: the stand-in portal is in this process and must keep answering.
  const r = await new Promise((resolve) => {
    const c = spawn(cmd, [...pre, BOOT, '--portal', PORTAL, '--root-sha256', pin, '--relay-host', RELAY, '--relay-key', RKEY, '--token', TOKEN,
      '--platform', 'linux', '--state-file', state, ...args], { env: { PATH: PATHV, HOME: work, TMPDIR: work, REM0TE_UNIT_OUT: OUT, ...extraEnv } });
    let out = ''; c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { out += d; });
    const t = setTimeout(() => c.kill('SIGKILL'), 120_000);
    c.on('close', (code) => { clearTimeout(t); resolve({ status: code, out }); });
  });
  return { code: r.status, out: r.out, ran: existsSync(OUT) ? readFileSync(OUT, 'utf8') : null, state };
}
const refused = (r, re) => r.code !== 0 && r.ran === null && /refused:/.test(r.out) && (!re || re.test(r.out));

// ── Genuine, under every shell and awk ──────────────────────────────────────
console.log(`\nA genuine installer verifies and runs (shells: ${shells.map(([n]) => n).join(', ')}; awks: ${awks.map(([n]) => n).join(', ')})`);
for (const [sn, sp] of shells) {
  for (const [an, ap] of awks) {
    W = world();
    const r = await boot({ shell: sp, awk: ap });
    check(r.code === 0 && r.ran?.includes(`REM0TE_RELAY_HOST=${RELAY}`) && r.ran.includes(`REM0TE_TOKEN=${TOKEN}`) && r.ran.includes(`REM0TE_RELAY_KEY=${RKEY}`)
      && r.ran.includes('REM0TE_RUSTDESK_VERSION=1.4.6') && r.ran.includes(`REM0TE_RD_SHA_x86_64=${'b'.repeat(64)}`) && r.ran.includes(`REM0TE_RD_SHA_aarch64=${'c'.repeat(64)}`)
      && /verified: linux\/install\.sh, release 9\.9\.9/.test(r.out) && /verified: RustDesk 1\.4\.6, linux /.test(r.out) && requests.params === 0,
    `${sn} + ${an}: verified, ran, and got the relay, key, token and the SIGNED RustDesk version and digests in its environment (the portal's params never asked)`, r.out);
  }
}
{
  W = world();
  const r = await boot();
  const st = readFileSync(r.state, 'utf8');
  check(st === 'root=1\ntimestamp=5\nsnapshot=4\ntargets=3\n', 'the verified versions are recorded for the next run', st);
  const signedBytes = W.files[Object.keys(W.files)[0]];
  check(![TOKEN, RELAY, RKEY].some((v) => signedBytes.includes(v)) && !Object.values(W.meta).some((m) => [TOKEN, RELAY].some((v) => m.includes(v))),
    'per-device values are in no signed byte: not the installer, not the metadata');
  const r2 = await boot({ args: ['--verify-only'] });
  check(r2.code === 0 && r2.ran === null && /--verify-only: not running it/.test(r2.out), '--verify-only verifies and runs nothing', r2.out);
}

// ── Refusals ────────────────────────────────────────────────────────────────
console.log('\nRefused before anything runs');
{
  W = world(); W.serveInstaller = Buffer.concat([STANDIN, Buffer.from('touch /tmp/pwned\n')]);
  check(refused(await boot(), /length|does not match|could not fetch/), 'a changed installer (longer)');
  W = world(); const t = Buffer.from(STANDIN); t[t.length - 2] = 0x21; W.serveInstaller = t;
  check(refused(await boot(), /does not match signed targets metadata/), 'a changed installer (same length, one byte)');
  W = world();
  const wr = await boot({ pin: 'f'.repeat(64) });
  check(refused(wr, /not the f{64} you pinned/) && requests.followUps === 0, 'a wrong root pin: refused before any other request', `requests: ${requests.total}, follow-ups: ${requests.followUps}`);
  check(refused(await boot({ pin: 'ABC' }), /64 lower-case hex/), 'a malformed root pin');
  W = world({ tsExpires: -60_000 });
  check(refused(await boot(), /timestamp metadata has expired/), 'an expired timestamp');
  W = world();
  const seen = path.join(work, 'state-seen'); writeFileSync(seen, 'root=1\ntimestamp=9\nsnapshot=4\ntargets=3\n');
  check(refused(await boot({ state: seen }), /timestamp version 5, older than version 9/), 'a timestamp older than the one this computer saw (rollback)');
  writeFileSync(seen, 'root=1\ntimestamp=1\nsnapshot=7\ntargets=3\n');
  check(refused(await boot({ state: seen }), /snapshot version 4, older than version 7/), 'a snapshot older than the one this computer saw (rollback)');
  writeFileSync(seen, 'root=1\ntimestamp=1\nsnapshot=1\ntargets=8\n');
  check(refused(await boot({ state: seen }), /targets version 3, older than version 8/), 'targets older than the ones this computer saw (rollback)');
  W = world();
  const good = path.join(work, 'state-ok'); check((await boot({ state: good })).code === 0, '(a run that records timestamp v5)');
  W = world({ tsVersion: 4 });
  check(refused(await boot({ state: good }), /older than version 5/), 'then a portal serving the previous timestamp is refused');
  W = world(); W.meta['timestamp.json'] = W.meta['timestamp.json'].replace('"version": 4', '"version": 3');
  const te = await boot();
  check(refused(te, /not signed/), 'a timestamp edited to name another snapshot fails its signature', te.out);
  W = world({ tsSigner: K.targets });
  check(refused(await boot(), /timestamp metadata is not signed by a threshold of the timestamp keys/), 'a timestamp signed by the targets key (not a timestamp key)');
  W = world(); W.mangleSigned = true;
  check(refused(await boot(), /not signed/), 'canonical bytes that differ by one space from what was signed');
  W = world(); W.extraSigs = `${K.timestamp.id} ${'0'.repeat(128)}\n$(touch /tmp/x) ${'1'.repeat(128)}\n`;
  check((await boot()).code === 0, 'a bad signature and a hostile line next to the real one change nothing (the real one still counts)');
  W = world(); W.meta['timestamp.json'] = JSON.stringify({ ...JSON.parse(W.meta['timestamp.json']), signatures: [] });
  check(refused(await boot(), /not signed/), 'a timestamp with no signatures');
  // 0.212 (§207): the RustDesk version and digests come only from the signed posix/rustdesk.txt.
  W = world({ rustdesk: null });
  const nr = await boot();
  check(refused(nr, /does not sign the RustDesk version and package digests .*releases before 0\.212.*sudo rem0te-signed-publish --republish/) && requests.params === 0,
    'a release that signs no posix/rustdesk.txt: refused, and the portal\'s params are not used instead', nr.out);
  W = world(); W.serveRustdesk = RD_SIGNED('1.4.1', 'a'.repeat(64), 'a'.repeat(64));
  check(refused(await boot(), /posix\/rustdesk\.txt is not the length|posix\/rustdesk\.txt does not match signed targets metadata/), 'the portal serving an older genuine RustDesk version and its digests in place of the signed file: refused');
  W = world(); { const t = Buffer.from(RD_SIGNED()); t[t.indexOf('linux_x86_64=') + 13] = 0x61; W.serveRustdesk = t; }
  check(refused(await boot(), /posix\/rustdesk\.txt does not match signed targets metadata/), 'one changed digest character (same length): refused');
  W = world({ rustdesk: Buffer.from(`schema=rem0te-posix-rustdesk/1\nversion=1.4.6;id\nlinux_x86_64=${'b'.repeat(64)}\n`) });
  check(refused(await boot(), /signed RustDesk version is not x\.y\.z/), 'a signed version with a shell metacharacter is still refused');
  W = world({ rustdesk: Buffer.from('schema=rem0te-posix-rustdesk/1\nversion=1.4.6\nlinux_x86_64=$(id)\nlinux_aarch64=\n') });
  check(refused(await boot(), /has no digest for RustDesk 1\.4\.6's linux (x86_64|aarch64) package/), 'a signed file with no usable digest for this computer\'s architecture: refused');
  W = world({ rustdesk: Buffer.from(`version=1.4.6\nlinux_x86_64=${'b'.repeat(64)}\n`) });
  check(refused(await boot(), /not a RustDesk digest list/), 'a signed file without the schema line: refused');
  W = world({ rustdesk: null });
  const un = await boot({ args: ['--uninstall'] });
  check(un.code === 0 && un.ran?.includes('args=--uninstall'), '--uninstall needs no RustDesk digests (it installs nothing)', un.out);
  W = world();
  check(refused(await boot({ args: ['--portal', 'http://example.com'] }), /must be https/), 'plain http to anything but this computer');
  check((await Promise.all(['https://example.com/x?y', 'https://user@example.com', 'https://exa]mple.com', 'https://a b'].map((u) => boot({ args: ['--portal', u] })))).every((r) => refused(r, /no path/)),
  'a portal address with a path, a user, a bracket or a space');
  check(refused(await boot({ args: ['--relay-host', 'x;id'] }), /--relay-host/) && refused(await boot({ args: ['--token', 'zz'] }), /--token/), 'hostile relay host or token arguments');
  // An openssl that says yes to everything fails the known-answer check.
  const fake = path.join(work, 'fake-openssl'); mkdirSync(fake, { recursive: true });
  writeFileSync(path.join(fake, 'openssl'), '#!/bin/sh\ncase "$1" in dgst) exec /usr/bin/env openssl "$@" ;; base64) exec /usr/bin/env openssl "$@" ;; esac\nexit 0\n'); chmodSync(path.join(fake, 'openssl'), 0o755);
  check(refused(await boot({ args: ['--openssl', path.join(fake, 'openssl')] }), /cannot verify Ed25519/), 'an openssl that "verifies" anything is not used');
}

// ── macOS's case: no openssl verifies Ed25519; the bootstrap's own verifier ─
console.log('\nNo openssl verifies Ed25519 (macOS\'s LibreSSL 3.3): the bootstrap\'s JavaScript verifier, under a Node stand-in for osascript');
{
  const JXA = jxaStandin(path.join(work, 'jxa-good'));
  const jx = (o = {}) => boot({ ...o, pathPrefix: JXA });
  const JXA_LINE = /verifier: this installer's Ed25519 \(JavaScript\) under \S*osascript, SHA-512 by \S*openssl/;
  for (const [sn, sp] of shells) {
    W = world();
    const r = await jx({ shell: sp });
    check(r.code === 0 && JXA_LINE.test(r.out) && r.ran?.includes(`REM0TE_RELAY_HOST=${RELAY}`) && r.ran.includes('REM0TE_RUSTDESK_VERSION=1.4.6')
      && /verified: linux\/install\.sh, release 9\.9\.9/.test(r.out), `${sn}: the JavaScript verifier is chosen, the chain verifies, the installer runs`, r.out);
  }
  W = world(); W.serveInstaller = Buffer.concat([STANDIN, Buffer.from('touch /tmp/pwned\n')]);
  check(refused(await jx(), /length|does not match|could not fetch/), 'through it: a changed installer is refused');
  W = world({ tsSigner: K.targets });
  check(refused(await jx(), /timestamp metadata is not signed by a threshold of the timestamp keys/), 'through it: a timestamp signed by the targets key is refused');
  W = world(); W.mangleSigned = true;
  check(refused(await jx(), /not signed/), 'through it: canonical bytes one space off what was signed are refused');
  W = world(); W.extraSigs = `${K.timestamp.id} ${'0'.repeat(128)}\n`;
  check((await jx()).code === 0, 'through it: a bad signature next to the real one changes nothing');
  W = world(); W.meta['timestamp.json'] = JSON.stringify({ ...JSON.parse(W.meta['timestamp.json']), signatures: [] });
  check(refused(await jx(), /not signed/), 'through it: a timestamp with no signatures is refused');
  const v2 = rootSigned(2, [K.r2, K.r3, K.r4], K.timestamp2);
  W = world({ rootV2: signDoc(v2, [K.r1, K.r2, K.r3, K.r4]), tsKey: K.timestamp2 });
  check((await jx()).code === 0, 'through it: a root rotation signed by both roots is followed');
  W = world({ rootV2: signDoc(v2, [K.r4, K.r2]), tsKey: K.timestamp2 });
  check(refused(await jx(), /root version 2 is not signed by a threshold of root version 1/), 'through it: a newer root signed by only one old root key is refused');
  // A verifier that does not work is never used, and nothing is fetched.
  W = world();
  for (const [variant, why] of [['accept-all', 'an osascript that says "valid" to everything'], ['error', 'an osascript that fails (as one without BigInt would)']]) {
    const r = await boot({ pathPrefix: jxaStandin(path.join(work, `jxa-${variant}`), variant) });
    check(refused(r, /no openssl on this computer verifies Ed25519 signatures, and neither does this installer's own verifier under osascript/) && requests.total === 0,
      `${why}: refused before any request, nothing run`, r.out);
  }
  // The first openssl on PATH computing a wrong SHA-512 is passed over: /usr/bin/openssl (macOS's own) if it is right, otherwise nothing.
  const bad = await boot({ pathPrefix: jxaStandin(path.join(work, 'jxa-bad-sha512'), 'bad-sha512'), args: ['--verify-only'] });
  if (existsSync('/usr/bin/openssl')) check(bad.code === 0 && /SHA-512 by \/usr\/bin\/openssl/.test(bad.out), 'an openssl first on PATH whose SHA-512 is wrong is passed over for /usr/bin/openssl', bad.out);
  else check(refused(bad, /neither does this installer's own verifier/) && requests.total === 0, 'an openssl whose SHA-512 is wrong, and no other: refused before any request', bad.out);
  // No osascript at all (Linux without an Ed25519 openssl, or a Mac where it is missing): stops as before 0.229.
  const noOsa = path.join(work, 'jxa-none'); jxaStandin(noOsa); rmSync(path.join(noOsa, 'osascript'));
  const r = await boot({ pathPrefix: noOsa });
  check(refused(r, /no openssl on this computer verifies Ed25519 signatures.*brew install openssl@3/) && requests.total === 0, 'no osascript and no Ed25519 openssl: refused before any request, as before', r.out);
  // --openssl names one: no fallback to the JavaScript verifier.
  const lib = await boot({ pathPrefix: JXA, args: ['--openssl', path.join(JXA, 'openssl')] });
  check(refused(lib, /cannot verify Ed25519/) && !JXA_LINE.test(lib.out), '--openssl naming one that cannot verify Ed25519: refused, the JavaScript verifier is not tried instead', lib.out);
}

// ── Root rotation ───────────────────────────────────────────────────────────
console.log('\nRoot rotation');
{
  const v2 = rootSigned(2, [K.r2, K.r3, K.r4], K.timestamp2);
  W = world({ rootV2: signDoc(v2, [K.r1, K.r2, K.r3, K.r4]), tsKey: K.timestamp2 });
  const r = await boot();
  check(r.code === 0 && /root v2/.test(r.out), 'a newer root signed by a threshold of the old root and of itself is followed (and its new timestamp key used)', r.out);
  W = world({ rootV2: signDoc(v2, [K.r1, K.r2, K.r3, K.r4]), tsKey: K.timestamp2, tsSigner: K.timestamp });
  check(refused(await boot(), /timestamp keys/), 'after it, the old timestamp key no longer counts');
  W = world({ rootV2: signDoc(v2, [K.r4, K.r2]), tsKey: K.timestamp2 });
  check(refused(await boot(), /root version 2 is not signed by a threshold of root version 1/), 'a newer root signed by only one old root key');
  W = world({ rootV2: signDoc(v2, [K.r1, K.r2]), tsKey: K.timestamp2 });
  check(refused(await boot(), /root version 2 is not signed by a threshold of its own keys/), 'a newer root not signed by a threshold of its own keys');
  W = world({ rootV2: signDoc({ ...v2, version: 3 }, [K.r1, K.r2, K.r3, K.r4]), tsKey: K.timestamp2 });
  check(refused(await boot(), /does not say it is root version 2/), 'a root served as version 2 that says it is version 3');
}

// ── The real signed installers' parameter checks ────────────────────────────
console.log('\nThe signed installers check what they are given');
{
  const lin = buildLinuxInstaller('9.9.9', { mode: 'signed' });
  const mac = buildMacosInstaller('9.9.9', { mode: 'signed' });
  check(!/relay\.|OeVu|CLAIM_TOKEN="[0-9a-f]/.test(lin + mac) && lin.includes("AGENT_VERSION='9.9.9'"), 'the signed installers carry the agent version and no server or computer value');
  const f = path.join(work, 'signed-linux.sh'); writeFileSync(f, lin);
  const fm = path.join(work, 'signed-macos.sh'); writeFileSync(fm, mac);
  const good = { REM0TE_RELAY_HOST: RELAY, REM0TE_RELAY_KEY: RKEY, REM0TE_RUSTDESK_VERSION: '1.4.6', REM0TE_TOKEN: TOKEN };
  const run = (file, env) => { const r = spawnSync('bash', [file], { encoding: 'utf8', env: { PATH: process.env.PATH, HOME: work, ...env }, timeout: 30_000 }); return `${r.stdout}${r.stderr}`; };
  const isRoot = process.getuid?.() === 0;
  if (!isRoot) check(/Run as root/.test(run(f, good)), 'Linux, good values, as a user: gets as far as the root check');
  const bad = [
    ['REM0TE_RELAY_HOST', 'relay.example.com;id'], ['REM0TE_RELAY_HOST', ''], ['REM0TE_RELAY_HOST', 'a\nb'], ['REM0TE_RELAY_KEY', "k'ey$(id)" + 'x'.repeat(20)],
    ['REM0TE_RUSTDESK_VERSION', '1.4.6;id'], ['REM0TE_RUSTDESK_VERSION', '../1.4'], ['REM0TE_TOKEN', 'nothex-nothex-nothex'],
  ];
  for (const [k, v] of bad) {
    for (const [n, file] of [['Linux', f], ['macOS', fm]]) {
      const o = run(file, { ...good, [k]: v });
      check(/Nothing was changed/.test(o) && !/Run as root|Installing|Downloading/.test(o), `${n}: ${k}=${JSON.stringify(v)} stops before anything`, o);
    }
  }
}

server.close();
rmSync(work, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
