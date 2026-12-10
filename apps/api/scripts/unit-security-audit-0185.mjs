#!/usr/bin/env node
// The 0.185 portal and host-deployment security fixes (§175,
// docs/SECURITY-AUDIT.md "0.185"), run against dist:
//
//   node apps/api/scripts/unit-security-audit-0185.mjs
//
// Pure modules, the host helper's own parser and serve(), and the runner
// talking to serve() over a real unix socket in a temporary directory (no
// process is started: the helper's spawn is a stub). With PWSH set, the
// standard installer and its heartbeat are parsed by PowerShell.

import { setImmediate } from 'node:timers';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { readFileSync, mkdtempSync, writeFileSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { createServer } from 'node:net';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, '..', '..', '..');
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const POOL = dist('common', 'pool-limits.js');
const RJ = dist('common', 'rejection-audit.js');
const QC = dist('quick-connect', 'platform.js');
const CC = dist('integration', 'client-cert.js');
const AT = dist('mdm', 'apple', 'attested-id.js');
const PKI = dist('mdm', 'setup', 'pki.js');
const IB = dist('public', 'installer-base.js');
const DT = dist('enrollment', 'device-text.js');
const EL = dist('endpoints', 'endpoint-list.service.js');
const SR = dist('support-requests', 'support-requests.service.js');
const W = dist('public', 'windows-script.js');
const hostd = require(join(repo, 'deploy', 'sbin', 'rem0te-hostd'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const J = JSON.stringify;

// ── L1: the unassigned pool is bounded, and refusals are aggregated ─────────
{
  check('pool: room is admitted', POOL.poolRefusal(0, 0) === null && POOL.poolRefusal(POOL.POOL_MAX_PENDING - 1, POOL.POOL_MAX_PENDING_PER_SOURCE - 1) === null);
  check('pool: full globally', POOL.poolRefusal(POOL.POOL_MAX_PENDING, 0) === 'pool_full');
  check('pool: full from one address', POOL.poolRefusal(3, POOL.POOL_MAX_PENDING_PER_SOURCE) === 'source_full');
  check('pool: a count that is not a count refuses', POOL.poolRefusal(NaN, 0) === 'pool_full' && POOL.poolRefusal(0, -1) === 'source_full' && POOL.poolRefusal(1.5, 0) === 'pool_full');
  check('pool: the limits are 1000 and 50', POOL.POOL_MAX_PENDING === 1000 && POOL.POOL_MAX_PENDING_PER_SOURCE === 50);

  const g = new RJ.RejectionGate(60_000, 3);
  const k = RJ.RejectionGate.keyOf('ep1', 'secret_mismatch');
  check('rejections: the first is written', J(g.admit(k, 1000)) === J({ write: true, suppressed: 0 }));
  check('rejections: the rest of the minute are not', !g.admit(k, 2000).write && !g.admit(k, 59_000).write);
  check('rejections: the next row carries how many were not written', J(g.admit(k, 61_000)) === J({ write: true, suppressed: 2 }));
  check('rejections: another computer or reason is its own window', g.admit(RJ.RejectionGate.keyOf('ep2', 'secret_mismatch'), 61_500).write && g.admit(RJ.RejectionGate.keyOf('ep1', 'secret_missing'), 61_500).write);
  check('rejections: an unknown ID is keyed by reason alone, so varying the ID buys nothing',
    RJ.RejectionGate.keyOf(null, 'tray_key_unauthenticated') === RJ.RejectionGate.keyOf(undefined, 'tray_key_unauthenticated'));
  check('rejections: the map is bounded', g.size <= 3);
  check('rejections: a clock that went backwards opens a window rather than suppressing for ever', g.admit(k, 10).write);
  const enr = readFileSync(join(here, '..', 'src', 'enrollment', 'enrollment.service.ts'), 'utf8');
  const hb = enr.slice(enr.indexOf('    if (!node) {\n      // Auto-create'), enr.indexOf('    // Which agent this computer runs'));
  check('pool: the found:false reply names nothing about hbbs', hb.length > 500 && !/rustdeskRegistered/.test(hb.replace(/^\s*\/\/.*$/gm, '')) && /found: false,\s*\n\s*authenticated: true,\s*\n\s*\};/.test(hb));
  check('pool: counted and inserted under one advisory lock', /pg_advisory_xact_lock\(hashtext\('rem0te-pool-create'\)\)/.test(hb) && /poolRefusal\(all, fromHere\)/.test(hb) && /HttpStatus\.TOO_MANY_REQUESTS/.test(hb));
}

// ── L4: Quick Connect's platform is a closed list ───────────────────────────
{
  const on = { quickConnectWindows: true, quickConnectMacos: true, quickConnectLinux: true };
  const off = { quickConnectWindows: false, quickConnectMacos: false, quickConnectLinux: false };
  check('quick connect: the three platforms', ['windows', 'macos', 'linux'].every((p) => QC.quickConnectPlatform(p, on) === p));
  check('quick connect: a prototype name is unknown, never a platform', ['toString', 'constructor', '__proto__', 'hasOwnProperty', 'valueOf'].every((p) => QC.quickConnectPlatform(p, on) === 'unknown'));
  check('quick connect: a switched-off platform is disabled', ['windows', 'macos', 'linux'].every((p) => QC.quickConnectPlatform(p, off) === 'disabled'));
  check('quick connect: anything else is unknown', [undefined, null, 1, '', 'Windows', 'linux '].every((p) => QC.quickConnectPlatform(p, on) === 'unknown'));
  check('quick connect: a truthy non-boolean switch is not on', QC.quickConnectPlatform('linux', { ...off, quickConnectLinux: 'yes' }) === 'disabled');
}

// ── L5: the client certificate header counts only from the mTLS site ────────
{
  const fp = 'ab'.repeat(32);
  const marker = 'm'.repeat(40);
  const H = (extra = {}) => ({ 'x-client-cert-sha256': fp, 'x-rem0te-mtls-site': marker, ...extra });
  check('mtls: the mTLS site\'s request is accepted', CC.forwardedClientCert(H(), '127.0.0.1', { INTEGRATION_MTLS_MARKER: marker }) === fp);
  check('mtls: colons and upper case are normalised', CC.forwardedClientCert(H({ 'x-client-cert-sha256': fp.toUpperCase().match(/../g).join(':') }), '::1', { INTEGRATION_MTLS_MARKER: marker }) === fp);
  check('mtls: no marker configured, no fingerprint (fail closed)', CC.forwardedClientCert(H(), '127.0.0.1', {}) === null);
  check('mtls: a short marker is not a marker', CC.forwardedClientCert(H({ 'x-rem0te-mtls-site': 'short' }), '127.0.0.1', { INTEGRATION_MTLS_MARKER: 'short' }) === null);
  check('mtls: the fingerprint alone (the ordinary site) is refused', CC.forwardedClientCert({ 'x-client-cert-sha256': fp }, '127.0.0.1', { INTEGRATION_MTLS_MARKER: marker }) === null);
  check('mtls: a wrong marker is refused', CC.forwardedClientCert(H({ 'x-rem0te-mtls-site': 'n'.repeat(40) }), '127.0.0.1', { INTEGRATION_MTLS_MARKER: marker }) === null);
  check('mtls: from anywhere but loopback, nothing', CC.forwardedClientCert(H(), '192.0.2.5', { INTEGRATION_MTLS_MARKER: marker }) === null);
  check('mtls: a repeated header is refused', CC.forwardedClientCert(H({ 'x-client-cert-sha256': [fp, fp] }), '127.0.0.1', { INTEGRATION_MTLS_MARKER: marker }) === null);
  check('mtls: a malformed fingerprint is refused', CC.forwardedClientCert(H({ 'x-client-cert-sha256': 'ab'.repeat(31) }), '127.0.0.1', { INTEGRATION_MTLS_MARKER: marker }) === null);
  const caddy = readFileSync(join(repo, 'deploy', 'caddy', 'Caddyfile'), 'utf8');
  const main = caddy.slice(caddy.indexOf('\nyour-domain.example.com {'), caddy.indexOf('# Uploaded branding.'));
  check('mtls: the shipped site strips both headers before anything is proxied', /request_header -X-Client-Cert-Sha256/.test(main) && /request_header -X-Rem0te-Mtls-Site/.test(main));
}

// ── L6: the attested identifier ─────────────────────────────────────────────
{
  const { seq, oid, ctx, tlv, utf8, octets, derInt } = PKI;
  const pid = (v) => tlv(0xa0, oid(AT.PERMANENT_IDENTIFIER_OID), ctx(0, false, seq(utf8(v))));
  const certWith = (names) => {
    const san = seq(oid('2.5.29.17'), octets(seq(...names)));
    const tbs = seq(ctx(0, false, derInt(2)), derInt(1), seq(oid('1.2.840.10045.4.3.2')), seq(), seq(), seq(), seq(), ctx(3, false, seq(san)));
    return seq(tbs, seq(oid('1.2.840.10045.4.3.2')), tlv(0x03, Buffer.from([0])));
  };
  const udid = '00008110-000A1B2C3D4E5F60';
  check('attest: a PermanentIdentifier is read', J(AT.permanentIdentifiers(certWith([pid(udid)]))) === J([udid]));
  check('attest: a dNSName is not one', J(AT.permanentIdentifiers(certWith([tlv(0x82, Buffer.from('a.example'))]))) === '[]');
  check('attest: no extensions is none', J(AT.permanentIdentifiers(seq(seq(derInt(1)), seq(), tlv(0x03, Buffer.from([0]))))) === '[]');
  check('attest: garbage is unreadable (null)', AT.permanentIdentifiers(Buffer.from('not der')) === null);
  check('attest: the UDID the certificate names passes', !AT.attestedIdMismatch([udid], udid, null));
  check('attest: the serial the certificate names passes', !AT.attestedIdMismatch(['C02XYZ'], udid, 'c02xyz'));
  check('attest: another UDID is refused', AT.attestedIdMismatch([udid], '00008110-FFFFFFFFFFFFFFFF', 'SERIAL'));
  check('attest: unreadable is refused', AT.attestedIdMismatch(null, udid, null));
  check('attest: nothing attested is not refused here (its link\'s business bounds it)', !AT.attestedIdMismatch([], udid, null));
  const svc = readFileSync(join(here, '..', 'src', 'mdm', 'apple', 'apple-mdm.service.ts'), 'utf8');
  const auth = svc.slice(svc.indexOf("if (m.type === 'Authenticate') {"), svc.indexOf("const dev = await this.prisma.appleDevice.findFirst({ where: { udid: m.udid, certSha256"));
  const tx = auth.slice(auth.indexOf('this.prisma.$transaction'), auth.indexOf('}).catch(() => null);'));
  check('apple: no refusal inside the transaction returns (each throws, so the link is not spent)', tx.length > 500 && !/return null;/.test(tx) && (tx.match(/throw new EnrollRefused\(\)/g) ?? []).length === 3);
  check('apple: supersede is scoped to the link\'s business, and another business\'s live enrollment refuses', /live\.some\(\(o\) => o\.customerId !== link\.customerId\)\) throw new EnrollRefused\(\)/.test(tx) && /customerId: link\.customerId \}, data: \{ state: 'checked_out'/.test(tx));
  check('apple: the attestation is checked before the link is touched', auth.indexOf('attestedIdMismatch(') > 0 && auth.indexOf('attestedIdMismatch(') < auth.indexOf('consume(tx'));
}

// ── Info: installer base, device text, CSV cells ────────────────────────────
{
  const B = IB.installerBase;
  check('installer base: a configured https address', B('https://portal.example.com', {}, true) === 'https://portal.example.com' && B('https://portal.example.com:8443/x', {}, true) === 'https://portal.example.com:8443/x');
  check('installer base: a configured address with anything after the host is not used', B('https://portal.example.com" -x', { host: 'h.example.com' }, true) === 'https://h.example.com' && B('https://a.example.com@evil.example', { host: 'h.example.com' }, true) === 'https://h.example.com');
  check('installer base: http is refused in production', B('http://portal.example.com', { host: 'h.example.com' }, true) === 'https://h.example.com');
  check('installer base: a Host header is matched whole', B(null, { host: 'good.example:@evil.example' }, true) === null && B(null, { host: 'good.example:443' }, true) === 'https://good.example:443' && B(null, { host: 'a b' }, true) === null);
  check('installer base: the forwarded host is matched whole too', B(null, { host: 'h.example.com', 'x-forwarded-host': 'evil.example/x' }, true) === null);
  check('installer base: outside production only http or https', B(null, { host: 'localhost:3001', 'x-forwarded-proto': 'javascript' }, false) === 'https://localhost:3001' && B(null, { host: 'localhost:3001', 'x-forwarded-proto': 'http' }, false) === 'http://localhost:3001');
  check('device text: bidi overrides and isolates are removed', DT.deviceText('ab\u202Etxt.exe\u2066x\u2069', 64) === 'abtxt.exex');
  check('device text: zero-width characters are removed', DT.deviceText('P\u200BC\u200D-\uFEFF1\u2060', 64) === 'PC-1');
  check('device text: only invisible is not reported', DT.deviceText('\u200B\u202E', 64) === undefined);
  check('device text: controls still become a space', DT.deviceText('a\nb\tc', 64) === 'a b c');
  const C = EL.csvCell;
  check('csv: a formula is neutralised', C('=1+1') === `"'=1+1"` && C('@SUM(A1)') === `"'@SUM(A1)"`);
  check('csv: also after leading spaces or a line feed', C(' =cmd|x') === `"' =cmd|x"` && C('\n=1') === `"'\n=1"` && C('  +1') === `"'  +1"`);
  check('csv: a leading line feed alone is neutralised', C('\nhello') === `"'\nhello"`);
  check('csv: ordinary text and numbers are untouched', C('hello world') === '"hello world"' && C(-3) === '"-3"' && C('a-b') === '"a-b"');
}

// ── L3: a support request's computer is its own business's ─────────────────
{
  const m = new Map([[SR.computerKey('cA', 'rd', '123456789'), { id: 'eA' }], [SR.computerKey('cB', 'ep', 'eB'), { id: 'eB' }]]);
  check('support: the typed ID matches only in the request\'s business', SR.computerFor(m, { customerId: 'cA', endpointId: null, reportedRustdeskId: '123456789' })?.id === 'eA'
    && SR.computerFor(m, { customerId: 'cB', endpointId: null, reportedRustdeskId: '123456789' }) === null);
  check('support: a named computer of another business is not shown', SR.computerFor(m, { customerId: 'cA', endpointId: 'eB', reportedRustdeskId: null }) === null);
  check('support: no business, no computer', SR.computerFor(m, { customerId: null, endpointId: 'eB', reportedRustdeskId: '123456789' }) === null);
  const src = readFileSync(join(here, '..', 'src', 'support-requests', 'support-requests.service.ts'), 'utf8');
  check('support: the match query carries the businesses', /\{ customerId: \{ in: customers \} \},/.test(src) && !/match\.get\(`(ep|rd):/.test(src));
}

// ── M1: per-user tray keys (the standard installer) ─────────────────────────
const SHA = 'a'.repeat(64);
const legacy = W.buildLegacyWindowsScript({ version: '1.4.6', host: 'relay.example.com', key: 'OeVuKk5nlHiXp+APNn0Y3pC1Iwpwn44JGqrQCsWqmBw=', enrollToken: '', clientSha256: SHA, updateNonce: null, agentVersion: '0.185.0', fallbackVersion: '1.4.6', traySha256: SHA });
const hb = (/\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(legacy) ?? ['', ''])[1];
{
  const hook = hb.slice(hb.indexOf("$TRAY_USERS = 'C:\\ProgramData\\Rem0te\\tray\\users'"));
  check('tray: the heartbeat writes one key per account into users\\', hook.length > 500 && /\/api\/v1\/tray\/pair/.test(hook) && /localUser = \[string\]\$tacct/.test(hook));
  check('tray: the users folder is SYSTEM and Administrators only', /icacls \$TRAY_USERS \/inheritance:r \/grant:r '\*S-1-5-18:\(OI\)\(CI\)\(F\)' '\*S-1-5-32-544:\(OI\)\(CI\)\(F\)' \*>\$null/.test(hook));
  check('tray: each key file is readable only by its own account', /icacls \$tmp \/inheritance:r \/grant:r '\*S-1-5-18:\(F\)' '\*S-1-5-32-544:\(F\)' \('\*' \+ \$tsid \+ ':\(R\)'\)/.test(hook));
  check('tray: no key file grants BUILTIN\\Users anything', !/S-1-5-32-545:\(R\)/.test(legacy));
  check('tray: the account is the owner of explorer.exe, a user SID only', /GetOwnerSid/.test(hook) && /'\^S-1-5-21\(-\[0-9\]\{1,10\}\)\{4\}\$'/.test(hook));
  check('tray: the shared tray.json is removed', /Remove-Item -LiteralPath \$TRAY_JSON -Force/.test(hook));
  check('tray: protocol 2, and no per-computer key id is reported', /\$body\['agentTray'\] = 2/.test(hb) && !/trayKeyId/.test(hb));
}
const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (pwsh && (pwsh === 'pwsh' || existsSync(pwsh))) {
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-0185-'));
  for (const [n, s] of [['legacy.ps1', legacy], ['legacy-heartbeat.ps1', hb]]) {
    const f = join(dir, n);
    writeFileSync(f, s);
    const r = spawnSync(pwsh, ['-NoProfile', '-Command', `$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile('${f}',[ref]$t,[ref]$e); if ($e.Count) { $e | % { $_.ToString() }; exit 1 }`], { encoding: 'utf8' });
    check(`pwsh parses ${n}`, r.status === 0, (r.stdout + r.stderr).slice(0, 300));
  }
  rmSync(dir, { recursive: true, force: true });
} else {
  console.log('  (PWSH not set: the PowerShell parse was skipped)');
}

// ── M: the host helper, and the runner talking to it ────────────────────────
{
  // serve() with a stub spawn: what it was asked to run, and what it answers.
  const fakeProc = (out, code) => {
    const p = new EventEmitter();
    p.stdout = new PassThrough(); p.stderr = new PassThrough(); p.kill = () => {};
    setImmediate(() => { p.stdout.end(out); p.stderr.end(); setImmediate(() => p.emit('close', code)); });
    return p;
  };
  const serveOnce = (line, out = '', code = 0) => new Promise((resolve) => {
    const input = new PassThrough(); const output = new PassThrough();
    const ran = []; const log = []; let answer = '';
    output.on('data', (d) => { answer += d; });
    hostd.serve(input, output, (m) => log.push(m), (cmd, args, opts) => { ran.push({ cmd, args, opts }); return fakeProc(out, code); }, () => resolve({ ran, log, answer: answer.trim().split('\n').map((l) => JSON.parse(l)) }));
    input.write(line);
  });
  const a = await serveOnce('{"op":"apt.update","args":[]}\n', 'Hit:1 x\nReading package lists...\n', 0);
  check('hostd: runs the operation\'s argv with no shell and a fixed environment', a.ran.length === 1 && a.ran[0].cmd === '/usr/bin/apt-get' && J(a.ran[0].args) === J(['update']) && a.ran[0].opts.shell === false && a.ran[0].opts.env.PATH.startsWith('/usr/local/sbin'), J(a.ran));
  check('hostd: streams the output, then the exit status', J(a.answer) === J([{ out: 'Hit:1 x' }, { out: 'Reading package lists...' }, { exit: 0 }]), J(a.answer));
  check('hostd: logs each request and its outcome', a.log.some((l) => /^run op=apt\.update args=\[\]$/.test(l)) && a.log.some((l) => /^op=apt\.update exit=0$/.test(l)), J(a.log));
  const b = await serveOnce('{"op":"apt.upgrade","args":["-o","APT::Update::Pre-Invoke::=id"]}\n');
  check('hostd: a refusal runs nothing and is logged', b.ran.length === 0 && J(b.answer) === J([{ refused: 'BAD_ARGUMENTS' }]) && b.log.some((l) => l === 'refused BAD_ARGUMENTS'));
  const c = await serveOnce(`${'x'.repeat(hostd.MAX_REQUEST + 10)}`);
  check('hostd: an overlong request is refused before it is parsed', c.ran.length === 0 && J(c.answer) === J([{ refused: 'BAD_REQUEST' }]));

  // The runner (dist) against serve() over a unix socket. Reads only: under
  // NODE_ENV=test without a fixture the runner refuses every change, as §84 says.
  process.env.NODE_ENV = 'test';
  delete process.env.SECURITY_HOST_FIXTURE;
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-hostd-'));
  const sock = join(dir, 'hostd.sock');
  process.env.REM0TE_HOSTD_SOCKET = sock;
  const asked = [];
  const srv = createServer((s) => hostd.serve(s, s, () => {}, (cmd, args) => { asked.push([cmd, ...args].join(' ')); return fakeProc('Status\n|- Number of jail:\t1\n`- Jail list:\tsshd\n', 0); }));
  await new Promise((r) => srv.listen(sock, r));
  const R = dist('admin', 'host-security', 'host-runner.js');
  const runner = new R.HostRunner();
  const st = await runner.run({ id: 'f2b', args: ['status'] });
  check('runner ↔ helper: an f2b read goes over the socket and comes back whole', st.status === 0 && /Jail list:\tsshd/.test(st.stdout) && J(asked) === J(['/usr/local/sbin/rem0te-f2b status']), J({ st, asked }));
  const bad = await runner.run({ id: 'f2b', args: ['set', 'sshd', 'banip', '192.0.2.1'] });
  check('runner: a set dressed as a read never reaches the helper', bad.refused === 'BAD_ARGUMENTS' && asked.length === 1);
  const ch = await runner.change({ id: 'apt.update' });
  check('runner: a test process changes nothing, helper or not', ch.refused === 'HOST_CHANGES_OFF_IN_TEST' && asked.length === 1);
  await new Promise((r) => srv.close(r));
  const gone = await runner.run({ id: 'f2b', args: ['status'] });
  check('runner: no helper is a failure with its reason, never a success', gone.status === -1 && /host helper is not reachable/.test(gone.stderr), J(gone));
  rmSync(dir, { recursive: true, force: true });
}

// ── M: the shipped units ────────────────────────────────────────────────────
{
  const sockUnit = readFileSync(join(repo, 'deploy', 'systemd', 'rem0te-hostd.socket'), 'utf8');
  const svcUnit = readFileSync(join(repo, 'deploy', 'systemd', 'rem0te-hostd@.service'), 'utf8');
  const api = readFileSync(join(repo, 'deploy', 'systemd', 'reboot-remote-api.service'), 'utf8');
  check('units: the socket is root:reboot 0660, one connection per instance', /^ListenStream=\/run\/rem0te-hostd\.sock$/m.test(sockUnit) && /^SocketUser=root$/m.test(sockUnit)
    && /^SocketGroup=reboot$/m.test(sockUnit) && /^SocketMode=0660$/m.test(sockUnit) && /^Accept=yes$/m.test(sockUnit));
  check('units: the helper runs the installed root-owned script on the connection', /^ExecStart=\/usr\/bin\/node \/usr\/local\/sbin\/rem0te-hostd$/m.test(svcUnit) && /^StandardInput=socket$/m.test(svcUnit) && /^User=root$/m.test(svcUnit));
  check('units: the API keeps its sandbox and wants the helper\'s socket', /^NoNewPrivileges=true$/m.test(api) && /^ProtectSystem=strict$/m.test(api) && /^PrivateTmp=true$/m.test(api)
    && /^CapabilityBoundingSet=$/m.test(api) && /^AmbientCapabilities=$/m.test(api) && /^Wants=.*rem0te-hostd\.socket/m.test(api));
}

console.log(`${passed} passed, ${failures.length} failed`);
if (failures.length) {
  for (const f of failures) console.error(`  ✗ ${f}`);
  process.exit(1);
}
