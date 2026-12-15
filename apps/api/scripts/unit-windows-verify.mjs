#!/usr/bin/env node
/**
 * The verified Windows first install (0.209, sec.windows-install-pinned-bootstrap,
 * docs/security-invariants.md §204), without a database or Go: the bootstrap
 * (tools/windows-bootstrap/rem0te-install-verified.ps1) under real PowerShell,
 * against a loopback stand-in for the portal serving a TUF repository this
 * file signs with throwaway Ed25519 keys (Node's crypto), through the portal's
 * own posix-meta.ts, and the console's own command (apps/web/lib/posix-verified.ts).
 *
 *   node --experimental-strip-types --no-warnings apps/api/scripts/unit-windows-verify.mjs [--powershell EXE]
 *
 * PowerShell: --powershell, else PWSH, else pwsh on PATH (PowerShell 7; the CI
 * image has it). The Windows lab (lab-windows.yml) runs it with
 * powershell.exe: Windows PowerShell 5.1 on .NET Framework, the shell a stock
 * Windows 10 or 11 computer has, and the one the verifier exists for.
 *
 * Proves:
 *   - the pure-PowerShell Ed25519 verifier: the RFC 8032 test vectors (whose
 *     public keys and signatures Node derives here from the RFC's secret
 *     keys, so the constants in the bootstrap are checked, not trusted), 40
 *     signatures Node made over messages of 0 to 2,000 bytes, and refusals:
 *     a flipped bit in R, in S, in the key and in the message, S + L (the
 *     malleable twin of a valid signature), a key that is not a point or not
 *     canonical, and wrong lengths;
 *   - a genuine agent verifies; refused before anything runs: a changed
 *     agent (same length and longer), a wrong or malformed root pin (before
 *     any other request), an expired timestamp, a timestamp, snapshot or
 *     targets older than one this computer saw (rollback), a timestamp edited
 *     to name another snapshot, a signature by a key root does not give that
 *     role, canonical bytes one space off, no signatures, no agent in the
 *     release, hostile signature lines (ignored), a hostile portal or token;
 *   - root rotation: followed when signed by a threshold of the old and new
 *     roots, refused otherwise;
 *   - the console's one-line command: runs the bootstrap only when its
 *     SHA-256 is the pinned one, and passes the portal, the root pin and the
 *     token; a changed bootstrap on the portal is refused before it runs.
 * On Windows (the lab), as administrator: the genuine run writes the verified
 * agent into a new folder only SYSTEM and Administrators can write and runs
 * it — a stand-in, whoami.exe, signed into the repository in the agent's
 * place, which exits non-zero on `install` and is reported as the agent's
 * exit code — records the versions in HKLM\SOFTWARE\Rem0te\InstallTrust,
 * and a rollback is then refused from that record. The registry key is
 * removed afterwards. Elsewhere the full run stops at "this is not Windows"
 * and every check uses -VerifyOnly.
 */
import { spawn, spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign } from 'node:crypto';
import { createServer } from 'node:http';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { clearTimeout } from 'node:timers';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, '..', '..', '..');
const BOOT_SRC = path.join(ROOT, 'tools', 'windows-bootstrap', 'rem0te-install-verified.ps1');
let meta, web;
try {
  meta = await import(pathToFileURL(path.join(ROOT, 'apps', 'api', 'src', 'update-trust', 'posix-meta.ts')).href);
  web = await import(pathToFileURL(path.join(ROOT, 'apps', 'web', 'lib', 'posix-verified.ts')).href);
} catch (e) {
  console.error(`Could not load the TypeScript sources (run node with --experimental-strip-types): ${e.message}`);
  process.exit(2);
}
const { canonicalJson, posixMetaParts, posixMetaSource } = meta;
const { windowsVerifiedCommand, windowsVerifiedAvailable, windowsLegacyOffered } = web;

const argv = process.argv.slice(2);
const opt = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const which = (c) => spawnSync(process.platform === 'win32' ? 'where' : 'sh', process.platform === 'win32' ? [c] : ['-c', `command -v ${c}`], { encoding: 'utf8' }).stdout?.split(/\r?\n/)[0]?.trim() ?? '';
const PS = opt('--powershell') || process.env.PWSH || which('pwsh');
if (!PS) { console.error('No PowerShell: pass --powershell, set PWSH, or put pwsh on PATH.'); process.exit(2); }
const ON_WINDOWS = process.platform === 'win32';

let passed = 0; const failures = [];
const check = (ok, name, detail = '') => { if (ok) { passed++; console.log(`  \x1b[32m✓\x1b[0m ${name}`); } else { failures.push(name); console.log(`  \x1b[31m✗\x1b[0m ${name}\n      ${String(detail).slice(0, 1500)}`); } };
const sha = (b) => createHash('sha256').update(b).digest('hex');
const work = mkdtempSync(path.join(tmpdir(), 'rem0te-win-unit-'));
const bootBytes = readFileSync(BOOT_SRC);
const BOOT = path.join(work, 'rem0te-install-verified.ps1');
writeFileSync(BOOT, bootBytes);

function ps(args, input) {
  return new Promise((resolve) => {
    // Windows PowerShell 5.1 started from a PowerShell 7 step inherits 7's PSModulePath and cannot autoload
    // its own modules (Get-Acl: CouldNotAutoloadMatchingModule). A stock 5.1 session has its own; give it that.
    const env = { ...process.env };
    if (/^powershell(\.exe)?$/i.test(path.basename(PS))) delete env.PSModulePath;
    const c = spawn(PS, ['-NoProfile', '-NonInteractive', ...(ON_WINDOWS ? ['-ExecutionPolicy', 'Bypass'] : []), ...args], { cwd: work, env });
    let out = ''; c.stdout.on('data', (d) => { out += d; }); c.stderr.on('data', (d) => { out += d; });
    if (input) c.stdin.end(input); else c.stdin.end();
    const t = setTimeout(() => c.kill('SIGKILL'), 600_000);
    c.on('close', (code) => { clearTimeout(t); resolve({ code, out }); });
  });
}
const version = (await ps(['-Command', '$PSVersionTable.PSVersion.ToString() + " " + $PSVersionTable.PSEdition'])).out.trim();
console.log(`PowerShell: ${PS} (${version})`);

// ── The file itself ─────────────────────────────────────────────────────────
console.log('\nThe bootstrap file');
check(!bootBytes.some((b) => b > 0x7e || (b < 0x20 && b !== 0x0a && b !== 0x0d && b !== 0x09)) && bootBytes[0] !== 0xef,
  'ASCII only, no byte order mark: the command decodes it as UTF-8 and Windows PowerShell 5.1 reads it the same way');
const src = bootBytes.toString('utf8');
const code = src.split(/\r?\n/).filter((l) => !/^\s*#/.test(l)).join('\n');
check(!/Invoke-Expression|\biex\b|DownloadString|Start-Process|-EncodedCommand|Add-Type\s+-TypeDefinition|\[scriptblock\]::Create/i.test(code),
  'it evaluates nothing it fetches, compiles nothing, and starts nothing but the verified agent');
const order = ['# ---- 1. A verifier that works', '# ---- 2. The pinned root', '# ---- 3. Newer roots', "Get-Rem0teRole 'timestamp'", "Get-Rem0teRole 'snapshot'", "Get-Rem0teRole 'targets'",
  '# ---- 4. The agent', '$got -cne $tSha', '# ---- 5. Run it', '& $exe install'].map((m) => src.indexOf(m));
check(order.every((i, n) => i > 0 && (n === 0 || i > order[n - 1])), 'its steps are in order: verifier, pinned root, newer roots, timestamp, snapshot, targets, the agent digest, then the run', JSON.stringify(order));

// ── Ed25519 ─────────────────────────────────────────────────────────────────
console.log('\nThe Ed25519 verifier');
const region = src.slice(src.indexOf('# region ed25519'), src.indexOf('# endregion ed25519'));
const fromSeed = (hex) => createPrivateKey({ key: Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.from(hex, 'hex')]), format: 'der', type: 'pkcs8' });
const pubHex = (k) => (k.type === 'public' ? k : createPublicKey(k)).export({ format: 'der', type: 'spki' }).subarray(12).toString('hex');
// RFC 8032 section 7.1: the secret keys and messages of tests 1, 2 and 3.
const RFC = [['9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60', ''], ['4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb', '72'], ['c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7', 'af82']];
const rfc = RFC.map(([seed, msg]) => { const k = fromSeed(seed); return [pubHex(k), edSign(null, Buffer.from(msg, 'hex'), k).toString('hex'), msg]; });
check(rfc.every(([p, s, m]) => src.includes(`@('${p}', '${s}', '${m}', $true)`)), 'the bootstrap\'s own known-answer table is RFC 8032 tests 1-3 (derived here from the RFC\'s secret keys)');
const L = (1n << 252n) + 27742317777372353535851937790883648493n;
const le = (n) => { const b = Buffer.alloc(32); for (let i = 0; i < 32; i++) { b[i] = Number(n & 0xffn); n >>= 8n; } return b; };
const fromLe = (b) => { let n = 0n; for (let i = b.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(b[i]); return n; };
const cases = rfc.map(([p, s, m], i) => [p, s, m, true, `RFC 8032 test ${i + 1}`]);
for (let i = 0; i < 40; i++) {
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const len = [0, 1, 31, 32, 33, 64, 127, 128, 1000, 2000][i % 10];
  const m = Buffer.alloc(len, i * 7 + 3); for (let j = 0; j < len; j++) m[j] = (m[j] + j * 13) & 0xff;
  const s = edSign(null, m, privateKey);
  const p = pubHex(publicKey);
  cases.push([p, s.toString('hex'), m.toString('hex'), true, `Node signature ${i} (${len}-byte message)`]);
  if (i < 10) {
    const r = Buffer.from(s); r[i] ^= 1 << (i % 8); cases.push([p, r.toString('hex'), m.toString('hex'), false, `bit flipped in R (${i})`]);
    const t = Buffer.from(s); t[40 + i] ^= 1 << (i % 8); cases.push([p, t.toString('hex'), m.toString('hex'), false, `bit flipped in S (${i})`]);
    if (len) { const mm = Buffer.from(m); mm[len - 1] ^= 1; cases.push([p, s.toString('hex'), mm.toString('hex'), false, `bit flipped in the message (${i})`]); }
    const pk = Buffer.from(p, 'hex'); pk[i] ^= 2; cases.push([pk.toString('hex'), s.toString('hex'), m.toString('hex'), false, `bit flipped in the key (${i})`]);
  }
  if (i === 0 || i === 1) {
    const sPlusL = le(fromLe(s.subarray(32)) + L);
    if (fromLe(sPlusL) < (1n << 256n)) cases.push([p, Buffer.concat([s.subarray(0, 32), sPlusL]).toString('hex'), m.toString('hex'), false, `S + L, the malleable twin (${i})`]);
  }
}
const [p0, s0, m0] = rfc[1];
cases.push([`${'ff'.repeat(31)}7f`, s0, m0, false, 'a key whose y is not below p (not canonical)']);
cases.push([`02${'00'.repeat(31)}`, s0, m0, false, 'an unrelated key (y = 2)']);
cases.push([p0.slice(2), s0, m0, false, 'a 31-byte key']);
cases.push([p0, s0.slice(2), m0, false, 'a 63-byte signature']);
let psCases = `${region}\n`;
for (const [p, s, m] of cases) psCases += `Write-Output ([string](Test-Rem0teEd25519 (ConvertFrom-Rem0teHex '${p}') (ConvertFrom-Rem0teHex '${s}') (ConvertFrom-Rem0teHex '${m}')))\n`;
const edFile = path.join(work, 'ed.ps1'); writeFileSync(edFile, psCases);
const t0 = Date.now();
const ed = await ps(['-File', edFile]);
const got = ed.out.trim().split(/\r?\n/).map((l) => l.trim());
const ms = Math.round((Date.now() - t0) / cases.length);
const wrong = cases.filter((c, i) => (got[i] === 'True') !== c[3]).map((c) => c[4]);
check(got.length === cases.length && wrong.length === 0, `${cases.length} cases: ${cases.filter((c) => c[3]).length} valid signatures accepted, ${cases.filter((c) => !c[3]).length} invalid ones refused (about ${ms} ms each)`, `${wrong.join('; ')}\n${ed.out.slice(-800)}`);

// ── A throwaway repository ──────────────────────────────────────────────────
const key = () => {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const obj = { keytype: 'ed25519', scheme: 'ed25519', keyval: { public: pubHex(publicKey) } };
  return { id: sha(canonicalJson(obj)), obj, privateKey };
};
const K = { r1: key(), r2: key(), r3: key(), r4: key(), targets: key(), snapshot: key(), timestamp: key(), timestamp2: key() };
const iso = (ms) => new Date(Date.now() + ms).toISOString().replace(/\.\d+Z$/, 'Z');
const DAY = 86400_000;
const signDoc = (signed, keys) => ({ signatures: keys.map((k) => ({ keyid: k.id, sig: edSign(null, Buffer.from(canonicalJson(signed)), k.privateKey).toString('hex') })), signed });
const rootSigned = (v, rootKeys, tsKey) => ({
  _type: 'root', consistent_snapshot: true, expires: iso(365 * DAY), spec_version: '1.0.31', version: v,
  keys: Object.fromEntries([...rootKeys, K.targets, K.snapshot, tsKey].map((k) => [k.id, k.obj])),
  roles: { root: { keyids: rootKeys.map((k) => k.id), threshold: 2 }, targets: { keyids: [K.targets.id], threshold: 1 },
    snapshot: { keyids: [K.snapshot.id], threshold: 1 }, timestamp: { keyids: [tsKey.id], threshold: 1 } },
});
// The agent: on Windows a real program that exits non-zero on `install`
// (whoami.exe), elsewhere bytes that are never run.
const AGENT = ON_WINDOWS ? readFileSync(path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'whoami.exe')) : Buffer.from('MZ stand-in agent: never run off Windows\n'.repeat(50));
const TOKEN = 'abcdef0123456789abcdef0123456789';
const RELAY_HOST = 'relay.example.com';
const RELAY_KEY = 'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=';

function world({ agent = AGENT, tsExpires = 7 * DAY, tsVersion = 5, snapVersion = 4, tgVersion = 3, tsKey = K.timestamp, tsSigner, rootV2 = null, noAgent = false } = {}) {
  const m = {};
  m['1.root.json'] = JSON.stringify(signDoc(rootSigned(1, [K.r1, K.r2, K.r3], K.timestamp), [K.r1, K.r2, K.r3]), null, 2);
  if (rootV2) m['2.root.json'] = JSON.stringify(rootV2);
  const tg = { 'windows/bootstrap.ps1': { length: bootBytes.length, hashes: { sha256: sha(bootBytes) }, custom: { version: '9.9.9', commit: 'c'.repeat(40) } } };
  if (!noAgent) tg['windows/rem0te-agent.exe'] = { length: agent.length, hashes: { sha256: sha(agent) }, custom: { version: '9.9.9', commit: 'c'.repeat(40) } };
  m[`${tgVersion}.targets.json`] = JSON.stringify(signDoc({ _type: 'targets', expires: iso(90 * DAY), spec_version: '1.0.31', version: tgVersion, targets: tg }, [K.targets]), null, 2);
  m[`${snapVersion}.snapshot.json`] = JSON.stringify(signDoc({ _type: 'snapshot', expires: iso(30 * DAY), spec_version: '1.0.31', version: snapVersion, meta: { 'targets.json': { version: tgVersion } } }, [K.snapshot]), null, 2);
  m['timestamp.json'] = JSON.stringify(signDoc({ _type: 'timestamp', expires: iso(tsExpires), spec_version: '1.0.31', version: tsVersion, meta: { 'snapshot.json': { version: snapVersion } } }, [tsSigner ?? tsKey]), null, 2);
  return { meta: m, files: { [`windows/${sha(agent)}.rem0te-agent.exe`]: agent, [`windows/${sha(bootBytes)}.bootstrap.ps1`]: bootBytes } };
}

let W = world();
const requests = [];
const server = createServer((req, res) => {
  requests.push(req.url);
  const u = decodeURIComponent(req.url.split('?')[0]);
  const send = (b) => { res.writeHead(200, { 'content-type': 'application/octet-stream' }); res.end(b); };
  let mm;
  if ((mm = /^\/api\/v1\/public\/updates\/metadata\/([0-9a-z.]+)$/.exec(u)) && W.meta[mm[1]]) return send(W.meta[mm[1]]);
  if ((mm = /^\/api\/v1\/public\/updates\/posix\/([0-9a-z.]+)$/.exec(u))) {
    const s = posixMetaSource(mm[1]);
    const raw = s && W.meta[s.metadataFile];
    const parts = raw && posixMetaParts(raw);
    if (parts) return send(s.part === 'signed' ? (W.mangleSigned ? Buffer.concat([parts.signed, Buffer.from(' ')]) : parts.signed) : (W.extraSigs ?? '') + parts.sigs);
  }
  if ((mm = /^\/api\/v1\/public\/updates\/targets\/(.+)$/.exec(u)) && W.files[mm[1]]) return send(mm[1].endsWith('.exe') && W.serveAgent ? W.serveAgent : W.files[mm[1]]);
  if (u === '/api/v1/public/install/windows/bootstrap.ps1') return send(W.serveBootstrap ?? bootBytes);
  res.writeHead(404); res.end('not found');
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const PORTAL = `http://127.0.0.1:${server.address().port}`;
const PIN = () => sha(W.meta['1.root.json']);

let stateN = 0;
async function boot({ pin = PIN(), portal = PORTAL, token = TOKEN, state = path.join(work, `state-${++stateN}`), verifyOnly = true, noState = false, relayHost, relayKey } = {}) {
  requests.length = 0;
  const relay = [...(relayHost !== undefined ? ['-RelayHost', relayHost] : []), ...(relayKey !== undefined ? ['-RelayKey', relayKey] : [])];
  const r = await ps(['-File', BOOT, '-Portal', portal, '-RootSha256', pin, '-Token', token, ...relay, ...(noState ? [] : ['-StateFile', state]), ...(verifyOnly ? ['-VerifyOnly'] : [])]);
  return { ...r, state };
}
const refused = (r, re) => r.code !== 0 && /rem0te: refused:/.test(r.out) && /nothing was installed/.test(r.out) && !/running windows\/rem0te-agent\.exe/.test(r.out) && (!re || re.test(r.out));
const VERIFIED = () => new RegExp(`verified: windows/rem0te-agent\\.exe, release 9\\.9\\.9 \\(commit c{40}\\), sha256 ${sha(AGENT)}`);

console.log('\nA genuine agent verifies');
{
  W = world();
  const r = await boot();
  check(r.code === 0 && VERIFIED().test(r.out) && /-VerifyOnly: not running it/.test(r.out) && /verifier: Ed25519 \(RFC 8032 vectors pass\)/.test(r.out), 'verified, and -VerifyOnly runs nothing', r.out);
  const st = existsSync(r.state) ? readFileSync(r.state, 'utf8').replace(/\r/g, '') : '';
  check(st === 'root=1\ntimestamp=5\nsnapshot=4\ntargets=3\n', 'the verified versions are recorded for the next run', st);
  check(requests.every((q) => /^\/api\/v1\/public\/updates\/(metadata\/1\.root\.json|posix\/(timestamp|\d+\.(root|snapshot|targets))\.(signed|sigs)|targets\/windows\/[0-9a-f]{64}\.rem0te-agent\.exe)$/.test(q)),
    'it asks the portal only for the pinned root, the canonical metadata views and the agent by its signed digest', requests.join('\n'));
  if (!ON_WINDOWS) {
    const f = await boot({ verifyOnly: false });
    check(refused(f, /this is not Windows/), 'without -VerifyOnly off Windows: refused before anything is fetched', f.out);
  }
}

console.log('\nRefused before anything runs');
{
  W = world(); W.serveAgent = Buffer.concat([AGENT, Buffer.from('more')]);
  check(refused(await boot(), /larger than|length/), 'a changed agent (longer)');
  W = world(); const t = Buffer.from(AGENT); t[t.length - 2] ^= 1; W.serveAgent = t;
  check(refused(await boot(), /does not match signed targets metadata/), 'a changed agent (same length, one bit)');
  W = world();
  const wr = await boot({ pin: 'f'.repeat(64) });
  check(refused(wr, /not the f{64} you pinned/) && requests.length === 1, 'a wrong root pin: refused before any other request', `${wr.out}\n${requests.join('\n')}`);
  check(refused(await boot({ pin: 'ABC' }), /64 lower-case hex/), 'a malformed root pin');
  W = world({ tsExpires: -60_000 });
  check(refused(await boot(), /timestamp metadata has expired/), 'an expired timestamp');
  W = world();
  const seen = path.join(work, 'state-seen');
  writeFileSync(seen, 'root=1\ntimestamp=9\nsnapshot=4\ntargets=3\n');
  check(refused(await boot({ state: seen }), /timestamp version 5, older than version 9/), 'a timestamp older than the one this computer saw (rollback)');
  writeFileSync(seen, 'root=1\ntimestamp=1\nsnapshot=7\ntargets=3\n');
  check(refused(await boot({ state: seen }), /snapshot version 4, older than version 7/), 'a snapshot older than the one this computer saw');
  writeFileSync(seen, 'root=1\ntimestamp=1\nsnapshot=1\ntargets=8\n');
  check(refused(await boot({ state: seen }), /targets version 3, older than version 8/), 'targets older than the ones this computer saw');
  writeFileSync(seen, 'root=3\ntimestamp=1\nsnapshot=1\ntargets=1\n');
  check(refused(await boot({ state: seen }), /root version 1, older than version 3/), 'a root older than the one this computer saw');
  W = world(); W.meta['timestamp.json'] = W.meta['timestamp.json'].replace('"version": 4', '"version": 3');
  check(refused(await boot(), /timestamp metadata is not signed/), 'a timestamp edited to name another snapshot fails its signature');
  W = world({ tsSigner: K.targets });
  check(refused(await boot(), /timestamp metadata is not signed by a threshold of the timestamp keys/), 'a timestamp signed by the targets key');
  W = world(); W.mangleSigned = true;
  check(refused(await boot(), /not signed/), 'canonical bytes one space off what was signed');
  W = world(); W.meta['timestamp.json'] = JSON.stringify({ ...JSON.parse(W.meta['timestamp.json']), signatures: [] });
  check(refused(await boot(), /not signed/), 'a timestamp with no signatures');
  W = world(); W.extraSigs = `${K.timestamp.id} ${'0'.repeat(128)}\n$(whoami) ${'1'.repeat(128)}\n${K.timestamp.id} ${'2'.repeat(128)}\n`;
  check((await boot()).code === 0, 'bad signatures and a hostile line next to the real one change nothing (the real one still counts)');
  W = world({ noAgent: true });
  check(refused(await boot(), /signed release has no windows\/rem0te-agent\.exe/), 'a release with no signed agent');
  W = world();
  check(refused(await boot({ portal: 'http://example.com' }), /must be https/), 'plain http to anything but this computer');
  for (const u of ['https://example.com/x', 'https://user@example.com', "https://exa'mple.com", 'https://a b', 'https://a..b']) {
    check(refused(await boot({ portal: u }), /-Portal/), `a portal address that is not https://host[:port]: ${u}`);
  }
  check(refused(await boot({ verifyOnly: false, token: "x'; whoami; '" }), /-Token/), 'a hostile token');
  check(refused(await boot({ state: 'relative.state' }), /absolute path/), 'a relative state file');
}

console.log('\nThe relay on the command line (0.217, section 212)');
{
  W = world();
  const r = await boot({ relayHost: RELAY_HOST, relayKey: RELAY_KEY });
  check(r.code === 0 && VERIFIED().test(r.out), 'a relay host and key in the form the portal stores them are accepted', r.out);
  for (const [name, h, k] of [
    ['a relay host with a quote', "relay.example.com'; whoami; '", RELAY_KEY],
    ['a relay host with a port', 'relay.example.com:21117', RELAY_KEY],
    ['a relay host with a scheme', 'https://relay.example.com', RELAY_KEY],
    ['a relay host with ..', 'relay..example.com', RELAY_KEY],
    ['a relay host with a leading dot', '.relay.example.com', RELAY_KEY],
    ['a relay host with a trailing newline', 'relay.example.com\n', RELAY_KEY],
    ['a relay key that is not base64', RELAY_HOST, 'not base64 at all!!'],
    ['a relay key that is too short', RELAY_HOST, 'c2hvcnQ='],
    ['a relay key with a trailing newline', RELAY_HOST, `${RELAY_KEY}\n`],
    ['a relay host with no key', RELAY_HOST, undefined],
    ['a relay key with no host', undefined, RELAY_KEY],
  ]) {
    const x = await boot({ relayHost: h, relayKey: k });
    check(refused(x, /-Relay(Host|Key)/) && requests.length === 0, `${name}: refused before anything is fetched`, x.out);
  }
}

{
  // Why the console passes the relay only to a bootstrap that takes it
  // (windowsRelayPin): one from 0.209-0.216 binds its parameters strictly.
  const old = path.join(work, 'bootstrap-0.216.ps1');
  // A Windows checkout has CRLF line ends; the two lines must really be gone or the test proves nothing.
  const cur = readFileSync(BOOT, 'utf8');
  const pre217 = cur.replace(/ {4}\[string\]\$RelayHost = '',\r?\n {4}\[string\]\$RelayKey = '',\r?\n/, '');
  check(pre217 !== cur && !pre217.includes('$RelayHost = '), '(the 0.209-0.216 form: the two parameters removed)');
  writeFileSync(old, pre217);
  const o = await ps(['-File', old, '-Portal', PORTAL, '-RootSha256', PIN(), '-Token', TOKEN, '-RelayHost', RELAY_HOST, '-RelayKey', RELAY_KEY, '-VerifyOnly']);
  check(o.code !== 0 && /RelayHost/.test(o.out) && !/verified: windows/.test(o.out), 'a bootstrap without the parameters refuses -RelayHost (so the console leaves it out for one)', o.out);
}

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

console.log("\nThe console's command");
{
  W = world();
  const info = { verified: false, legacyOffered: true, rootSha256: PIN(), bootstrapSha256: null, release: null, platforms: { linux: false, macos: false }, relayHost: RELAY_HOST, relayKey: RELAY_KEY,
    windowsSignedAgent: true, windowsVerified: true, windowsBootstrapSha256: sha(bootBytes), windowsLegacyOffered: false, windowsRelayPin: true };
  check(windowsVerifiedAvailable(info) && !windowsLegacyOffered(info) && windowsLegacyOffered(null) && !windowsVerifiedAvailable({ ...info, windowsBootstrapSha256: 'x' }),
    'the command is offered only with both pins; signed_only offers nothing else');
  const cmd = windowsVerifiedCommand(PORTAL, info, TOKEN);
  check(!cmd.includes('"') && !/\birm\b|\biex\b|Invoke-Expression|-OutFile/.test(cmd) && cmd.includes(`-RootSha256 '${PIN()}'`) && cmd.includes(sha(bootBytes)),
    'one line, no double quote, no irm | iex, no file between the check and the run; both pins in it', cmd);
  check(cmd.endsWith(` -RelayHost '${RELAY_HOST}' -RelayKey '${RELAY_KEY}' }`), 'the relay host and key are arguments of the pinned bootstrap (0.217, section 212)', cmd);
  let threw = 0;
  for (const [o, tk] of [["https://x'; whoami", TOKEN], [PORTAL, "x'; whoami; '"], ['https://a.example/path', TOKEN]]) { try { windowsVerifiedCommand(o, info, tk); } catch { threw++; } }
  check(threw === 3, 'a hostile origin, token or path is refused when the command is built');
  const r = await ps(['-Command', `${cmd}; Write-Output ('code=' + $LASTEXITCODE)`]);
  if (ON_WINDOWS) {
    check(VERIFIED().test(r.out) && /running windows\/rem0te-agent\.exe install --portal 127\.0\.0\.1:\d+ --relay-host relay\.example\.com/.test(r.out) && /the agent exited with [1-9]/.test(r.out) && /code=[1-9]/.test(r.out),
      'the command ran the pinned bootstrap, which verified the agent, ran it from its locked folder and reported its exit code', r.out);
    const reg = await ps(['-Command', "$p = Get-ItemProperty 'HKLM:\\SOFTWARE\\Rem0te\\InstallTrust'; 'ts=' + $p.timestamp"]);
    check(/ts=5/.test(reg.out), 'the verified versions are recorded in HKLM\\SOFTWARE\\Rem0te\\InstallTrust', reg.out);
    const acl = await ps(['-Command', "Get-ChildItem $env:ProgramData -Directory -Filter 'Rem0te-install-*' | Sort-Object LastWriteTime | Select-Object -Last 1 | ForEach-Object { (Get-Acl $_.FullName).Access | ForEach-Object { $_.IdentityReference.Value } }"]);
    const ids = acl.out.trim().split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
    check(ids.length > 0 && ids.every((i) => /SYSTEM|Administrators/i.test(i)), 'the folder the agent ran from grants only SYSTEM and Administrators', acl.out);
    W = world({ tsVersion: 4 });
    const rb = await boot({ noState: true });
    check(refused(rb, /timestamp version 4, older than version 5/), 'then a portal serving an older timestamp is refused from that record', rb.out);
    await ps(['-Command', "Remove-Item -Path 'HKLM:\\SOFTWARE\\Rem0te\\InstallTrust' -Recurse -Force; Get-ChildItem $env:ProgramData -Directory -Filter 'Rem0te-install-*' | Remove-Item -Recurse -Force"]);
    W = world();
  } else {
    check(/rem0te: refused: this is not Windows/.test(r.out) && /code=1/.test(r.out), 'the command ran the pinned bootstrap with its arguments, the relay accepted (here it stops: this is not Windows)', r.out);
  }
  W.serveBootstrap = Buffer.concat([bootBytes, Buffer.from('\nWrite-Output CHANGED\n')]);
  const c2 = await ps(['-Command', `${cmd}; Write-Output ('code=' + $LASTEXITCODE)`]);
  check(/Refused: the bootstrap SHA-256 is [0-9a-f]{64}, not the pinned one\. Nothing was run\./.test(c2.out) && !/rem0te:|CHANGED/.test(c2.out) && /code=1/.test(c2.out),
    'a changed bootstrap on the portal: refused by the command before it runs', c2.out);
  W.serveBootstrap = undefined;
}

server.close();
rmSync(work, { recursive: true, force: true });
console.log(`\n${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); process.exit(1); }
console.log('ALL PASSED');
