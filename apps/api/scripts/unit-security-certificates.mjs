#!/usr/bin/env node
// Tests for the Windows certificate checks (0.140, sec.certificates, §132),
// run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-certificates.mjs
//
// Pure parts: the closed lists (the four LocalMachine stores, the row's
// fields, the chain states) agree between the catalog and the agent's guard;
// the sanitiser keeps exactly the listed fields from hostile input; every
// judge's rule that unknown is never pass (an agent before 0.140, an unread
// store, a cut list, an unreadable expiry, an untraced issuer, no evidence
// time), the 30-day boundary, renewed certificates, and no subject in any
// evidence. Then the build-time palette guard: a current user's store, a
// fifth store, a private key or an export is refused. With pwsh (on PATH, or
// PWSH=/path/to/pwsh) the agent's own Get-Rem0tePalCerts runs against a stub
// Get-ChildItem in four worlds — a domain computer, a computer whose trust
// stores cannot be read, one whose Personal store cannot be read, and one
// with sixty certificates — checking the chain it traces, the order it cuts
// in, that only the four stores are asked for, that no subject leaves the
// device and that no certificate's private key is ever touched.
//
// SIMULATED: stubs stand in for Windows. The Windows lab
// (tools/lab/windows/diagnostics-lab.mjs) runs the same function for real.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, writeFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { spawnSync } from 'node:child_process';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const c = dist('diagnostics-catalog', 'catalog.js');
const k = dist('security-center', 'controls.js');
const w = dist('public', 'windows-script.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = JSON.stringify;
const AT = '2026-12-08T12:00:00.000Z';
const T = Date.parse(AT);
const DAY = 86_400_000;
const iso = (ms) => new Date(ms).toISOString();
const S = (certificates) => c.sanitizeResult('security_baseline', certificates === undefined ? {} : { certificates });
const IDS = ['win.certs.expiring', 'win.certs.expired', 'win.certs.untrusted'];
const judge = (result, at = AT) => Object.fromEntries(IDS.map((id) => [id, k.controlById(id).judge(result, at)]));
const st = (jj) => Object.fromEntries(Object.entries(jj).map(([id, v]) => [id, v.status]));
const tp = (ch) => ch.repeat(40);
const row = (over = {}) => ({ thumbprint: tp('A'), notAfter: iso(T + 200 * DAY), issuer: 'CN=Contoso Issuing CA, O=Contoso', hasPrivateKey: true, chain: 'root', renewed: false, ...over });
const store = (items, over = {}) => ({ read: true, anchorsRead: true, count: items.length, items, anchors: { root: 40, authRoot: 3, ca: 6 }, ...over });

// ── Closed lists ────────────────────────────────────────────────────────────
{
  check('the four LocalMachine stores, the same in the catalog and the agent guard', j(c.CERT_STORES) === j(['My', 'Root', 'AuthRoot', 'CA']) && j([...w.PALETTE_CERT_STORES]) === j([...c.CERT_STORES]));
  check('the row fields and chain states are closed lists', j(c.CERT_FIELDS) === j(['thumbprint', 'notAfter', 'issuer', 'hasPrivateKey', 'chain', 'renewed']) && j(c.CERT_CHAINS) === j(['root', 'self_signed', 'untrusted_root', 'issuer_not_found', 'too_deep']));
  check('at most fifty certificates, issuers of 160 characters, the 0.140 heartbeat', c.MAX_CERTS === 50 && c.CERT_ISSUER_MAX === 160 && c.CERTS_MIN_AGENT === '0.140.0');
  check('the three controls: security_baseline, configuration, observations (no desired state, no authority), never critical',
    IDS.every((id) => { const x = k.controlById(id); return x && x.platform === 'windows' && x.key === 'security_baseline' && x.method === 'baseline_v1' && x.category === 'configuration' && !x.desired && !x.authority && !x.critical && x.freshnessMs === k.DEFAULT_FRESHNESS_MS; }));
  check('the expiring threshold is 30 days', k.CERT_EXPIRING_DAYS === 30);
  check('the catalog entry names the certificate read and still says simulated only', /certificates in its Personal store/.test(c.catalogEntry('security_baseline').description) && c.catalogEntry('security_baseline').evidence === 'simulated_only');
}

// ── The sanitiser ───────────────────────────────────────────────────────────
{
  const none = S(undefined).certificates;
  check('an agent before 0.140 sends no certificates: reported false, nothing read', none.reported === false && none.read === false && none.count === null && none.items.length === 0);
  const hostile = S({ read: true, anchorsRead: true, count: 3, anchors: { root: 5, authRoot: 'x', ca: -1 }, privateKey: 'SECRET-KEY', subjects: ['CN=SECRET-SUBJECT'],
    items: [
      { ...row(), subject: 'CN=SECRET-SUBJECT', privateKey: 'SECRET-KEY', rawData: 'MIIB', friendlyName: 'SECRET-NAME', thumbprint: tp('a') },
      { ...row({ thumbprint: 'not-a-thumbprint' }) },
      { ...row({ thumbprint: tp('B'), chain: 'trusted_by_me', notAfter: '+275760-09-13T00:00:00.000Z', issuer: `CN=${'Contoso '.repeat(40)}` }) },
      'a string', null, [1],
    ] }).certificates;
  const t = j(hostile);
  check('sanitiser: exactly the listed fields per row; subject, key, raw data and friendly name are dropped', hostile.items.every((x) => j(Object.keys(x)) === j(c.CERT_FIELDS)) && !/SECRET|MIIB|subject|privateKey|rawData|friendlyName/.test(t), t);
  check('sanitiser: a thumbprint must be 40 hex digits (upper-cased); a row without one is dropped', hostile.items.length === 2 && hostile.items[0].thumbprint === tp('A'));
  check('sanitiser: a chain outside the closed list is null, an impossible date is null, an issuer is cut to 160', hostile.items[1].chain === null && hostile.items[1].notAfter === null && hostile.items[1].issuer.length === 160);
  check('sanitiser: an anchor count that is not a count is null', hostile.anchors.root === 5 && hostile.anchors.authRoot === null && hostile.anchors.ca === null);
  const noAnchors = S(store([row()], { anchorsRead: false })).certificates;
  check('sanitiser: with the trust stores unread, no chain is kept', noAnchors.anchorsRead === false && noAnchors.items[0].chain === null && noAnchors.anchors.root === null);
  const unread = S({ read: false, count: 4, items: [row()], error: 'Access is denied.' }).certificates;
  check('sanitiser: an unread store keeps no rows and no count, only its error', unread.read === false && unread.count === null && unread.items.length === 0 && unread.error === 'Access is denied.');
  const many = S(store(Array.from({ length: 80 }, (_, i) => row({ thumbprint: i.toString(16).toUpperCase().padStart(40, '0') })), { count: 80 })).certificates;
  check('sanitiser: at most fifty rows', many.items.length === 50 && many.count === 80);
  check('sanitiser: a year-9999 expiry is kept (a root may outlive 2100)', S(store([row({ notAfter: '9999-12-31T23:59:59Z' })])).certificates.items[0].notAfter === '9999-12-31T23:59:59.000Z');
  check('sanitised: the whole result fits the cap with fifty rows', c.capResult(S(store(Array.from({ length: 50 }, (_, i) => row({ thumbprint: i.toString(16).toUpperCase().padStart(40, '0'), issuer: `CN=${'I'.repeat(150)}` })))), c.resultCapFor('security_baseline')).truncated === false);
}

// ── Unknown is never pass ───────────────────────────────────────────────────
{
  const all = (r, at) => Object.values(st(judge(r, at)));
  check('unknown: an agent before 0.140 (nothing reported), and the evidence says so', all(S(undefined)).every((s) => s === 'unknown') && /older than 0\.140/.test(judge(S(undefined))['win.certs.expiring'].evidence));
  check('unknown: an unread Personal store', all(S({ read: false })).every((s) => s === 'unknown'));
  check('unknown: no count', all(S({ read: true, anchorsRead: true, items: [] })).every((s) => s === 'unknown'));
  check('unknown: no evidence time', all(S(store([row()])), null).every((s) => s === 'unknown') && all(S(store([row()])), 'not a date').every((s) => s === 'unknown'));
  check('unknown: a result too large to keep, raw input, null', [{ tooLarge: true }, null, {}, 'x', []].every((x) => all(x).every((s) => s === 'unknown')));
  const cut = st(judge(S(store([row()], { count: 60 }))));
  check('unknown: a list cut short with nothing failing in it', Object.values(cut).every((s) => s === 'unknown'), j(cut));
  const undated = st(judge(S(store([row({ notAfter: 'garbage' })]))));
  check('unknown: an expiry that could not be read (expiring, expired); the chain still decides trust', undated['win.certs.expiring'] === 'unknown' && undated['win.certs.expired'] === 'unknown' && undated['win.certs.untrusted'] === 'pass', j(undated));
  for (const ch of ['issuer_not_found', 'too_deep', null]) {
    const x = judge(S(store([row({ chain: ch })])));
    check(`unknown: an issuer ${ch ?? 'with no chain'} is never trusted`, x['win.certs.untrusted'].status === 'unknown' && (ch !== 'issuer_not_found' || /may still fetch/.test(x['win.certs.untrusted'].evidence)), j(x['win.certs.untrusted']));
  }
  check('unknown: trust stores unread → trust is unknown, expiry still decided', (() => { const x = st(judge(S(store([row()], { anchorsRead: false })))); return x['win.certs.untrusted'] === 'unknown' && x['win.certs.expiring'] === 'pass'; })());
}

// ── Decisions ───────────────────────────────────────────────────────────────
{
  const empty = st(judge(S(store([]))));
  check('an empty Personal store: nothing to expire or distrust → pass', Object.values(empty).every((s) => s === 'pass'), j(empty));
  const good = judge(S(store([row(), row({ thumbprint: tp('B'), notAfter: iso(T + 400 * DAY) })])));
  check('two current certificates from a trusted root → pass all three', Object.values(st(good)).every((s) => s === 'pass'), j(good));
  check('a pass says what it did not check', /signatures and revocation are not checked/.test(good['win.certs.untrusted'].evidence));
  const edge = (ms) => st(judge(S(store([row({ notAfter: iso(T + ms) })]))));
  check('expiring: exactly 30 days is a failure, a millisecond later is not', edge(30 * DAY)['win.certs.expiring'] === 'fail' && edge(30 * DAY + 1)['win.certs.expiring'] === 'pass');
  check('expired: at the moment of reading it has expired (expired fails, expiring does not count it)', edge(0)['win.certs.expired'] === 'fail' && edge(0)['win.certs.expiring'] === 'pass' && edge(1)['win.certs.expired'] === 'pass' && edge(1)['win.certs.expiring'] === 'fail');
  const renewed = st(judge(S(store([row({ notAfter: iso(T - 10 * DAY), renewed: true }), row({ thumbprint: tp('C'), notAfter: iso(T + 5 * DAY), renewed: true }), row({ thumbprint: tp('D') })]))));
  check('a renewed certificate is not counted, expired or expiring', Object.values(renewed).every((s) => s === 'pass'), j(renewed));
  const self = judge(S(store([row({ chain: 'self_signed', issuer: 'CN=WIN-LAB01' }), row({ thumbprint: tp('E'), chain: 'untrusted_root' }), row({ thumbprint: tp('F'), chain: 'issuer_not_found' })])));
  check('untrusted: a self-signed or untrusted-root certificate fails, even beside an untraced one', self['win.certs.untrusted'].status === 'fail' && /1 self-signed, 1 from an untrusted root/.test(self['win.certs.untrusted'].evidence), j(self['win.certs.untrusted']));
  const expSelf = st(judge(S(store([row({ chain: 'self_signed', notAfter: iso(T - DAY) })]))));
  check('untrusted: an expired self-signed certificate is the expired control\'s, not this one\'s', expSelf['win.certs.untrusted'] === 'pass' && expSelf['win.certs.expired'] === 'fail', j(expSelf));
  const cutFail = st(judge(S(store([row({ chain: 'self_signed', notAfter: iso(T + 2 * DAY) })], { count: 60 }))));
  check('a failure in a cut list still fails (what was read is enough to fail)', cutFail['win.certs.untrusted'] === 'fail' && cutFail['win.certs.expiring'] === 'fail' && cutFail['win.certs.expired'] === 'unknown', j(cutFail));
  const fails = judge(S(store([row({ notAfter: iso(T + 3 * DAY) }), row({ thumbprint: tp('B'), notAfter: iso(T - 3 * DAY), issuer: 'CN=Old CA,DC=corp' })])));
  check('a failure names the issuer\'s common name, a short thumbprint and the date — never a subject', /Contoso Issuing CA \(thumbprint AAAAAAAA…, expires 20\d\d-\d\d-\d\d\)/.test(fails['win.certs.expiring'].evidence) && /Old CA \(thumbprint BBBBBBBB…, expired/.test(fails['win.certs.expired'].evidence));
  check('the basis is the failing certificates\' thumbprints and dates, with the controls version', fails['win.certs.expiring'].basis.v === k.CONTROLS_VERSION && j(fails['win.certs.expiring'].basis.certificates) === j([{ thumbprint: tp('A'), notAfter: iso(T + 3 * DAY) }]));
  const fp1 = k.fingerprintOf('win.certs.expiring', 'fail', fails['win.certs.expiring'].basis);
  const fp2 = k.fingerprintOf('win.certs.expiring', 'fail', judge(S(store([row({ notAfter: iso(T + 3 * DAY) }), row({ thumbprint: tp('B'), notAfter: iso(T - 3 * DAY) })])), '2026-12-09T00:00:00.000Z')['win.certs.expiring'].basis);
  check('the same failing certificate read a day later keeps its fingerprint (an exception holds)', fp1 === fp2);
  const big = judge(S(store(Array.from({ length: 5 }, (_, i) => row({ thumbprint: String(i).repeat(40), notAfter: iso(T + (i + 1) * DAY) })))));
  check('more than three failing certificates are summarised', /and 2 more\.$/.test(big['win.certs.expiring'].evidence));
  check('the Diagnostics tab shows the three controls with the rest of security_baseline', IDS.every((id) => k.baselineInterpretation(S(store([row()])), AT).findings.some((f) => f.id === id)));
}

// ── The palette guard ───────────────────────────────────────────────────────
const signed = w.buildSignedWindowsScript('0.140.0');
{
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  const pal = hb.slice(hb.indexOf(`\n${w.PALETTE_BLOCK_START}`), hb.indexOf(`\n${w.SNAPSHOT_BLOCK_START}`));
  const fn = pal.slice(pal.indexOf('function Get-Rem0tePalCerts {'), pal.indexOf('function Get-Rem0tePalBaseline {'));
  check('Get-Rem0tePalCerts is inside the guarded palette block, before the baseline, and called once, by it', fn.length > 1000 && (signed.match(/Get-Rem0tePalCerts\b/g) ?? []).length === 2 && /certificates = \(Get-Rem0tePalCerts\) \}/.test(pal));
  check('it reads exactly the four LocalMachine stores, each once, by fixed path', j([...fn.matchAll(/'Cert:\\LocalMachine\\([A-Za-z]+)'/g)].map((m) => m[1]).sort()) === j(['AuthRoot', 'CA', 'My', 'Root']) && (fn.match(/Cert:/g) ?? []).length === 4);
  check('it reads no private key, no subject into a row, no current user\'s store, and calls only Get-ChildItem, Sort-Object, Select-Object and its own helpers',
    !/\.PrivateKey\b|PrivateKey\(|CurrentUser|\.Export\(|RawData|FriendlyName|SubjectName|DnsNameList/.test(fn) && !/subject\s*=/.test(fn)
      && [...new Set([...fn.replace(/'[^'\n]*'/g, "''").matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)].map((m) => m[0]))].every((x) => ['Get-ChildItem', 'Sort-Object', 'Select-Object', 'Get-Rem0teDiagErrText', 'Get-Rem0tePalIso', 'Get-Rem0tePalMatch', 'Get-Rem0tePalText', 'Get-Rem0tePalBool', 'Get-Rem0tePalCerts'].includes(x)));
  check('it reports exactly the catalog\'s fields', new RegExp(`Select-Object -Property ${c.CERT_FIELDS.join(', ')}\\)`).test(fn) && /Select-Object -First 50 \|/.test(fn));
  check('the guard passes the shipped script', w.assertPaletteBlockSafe(signed) === signed);
  const refuses = (label, from, to) => {
    const i = signed.indexOf(from, signed.indexOf('function Get-Rem0tePalCerts'));
    if (i < 0 || i > signed.indexOf('function Get-Rem0tePalBaseline')) { failures.push(`guard mutation "${label}": anchor not found`); return; }
    let threw = null;
    try { w.assertPaletteBlockSafe(signed.slice(0, i) + to + signed.slice(i + from.length)); } catch (e) { threw = String(e.message); }
    check(`the palette guard refuses ${label}`, !!threw, 'it accepted the mutated script');
  };
  refuses('a current user\'s store', "'Cert:\\LocalMachine\\My'", "'Cert:\\CurrentUser\\My'");
  refuses('another LocalMachine store in place of one', "'Cert:\\LocalMachine\\CA'", "'Cert:\\LocalMachine\\Disallowed'");
  refuses('a fifth store', '$mine = @()', "$mine = @(); $x = @(Get-ChildItem -LiteralPath 'Cert:\\LocalMachine\\TrustedPeople' -ErrorAction Stop)");
  refuses('a store read twice', '$mine = @()', "$mine = @(); $x = @(Get-ChildItem -LiteralPath 'Cert:\\LocalMachine\\My' -ErrorAction Stop)");
  refuses('reading a private key', 'hasPrivateKey = (Get-Rem0tePalBool $c.HasPrivateKey)', 'hasPrivateKey = (Get-Rem0tePalBool $c.PrivateKey)');
  refuses('a private-key method', '$mine = @()', '$mine = @(); $k = $c.GetRSAPrivateKey()');
  refuses('an export', '$mine = @()', "$mine = @(); $b = $c.Export('Pfx')");
  refuses('a certificate removed', '$mine = @()', "$mine = @(); Remove-Item -LiteralPath 'x'");
}

// ── PowerShell: the agent's function against a stub Get-ChildItem ───────────
const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the PowerShell is not run)');
else {
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-certs-'));
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  const diag = hb.slice(hb.indexOf('# ---- Diagnostics catalog (0.31)'), hb.indexOf('# ---- Monitoring (0.29)'));
  const asked = join(dir, 'asked.txt');
  const touched = join(dir, 'touched.txt');
  // A certificate: thumbprint, subject, issuer and expiry (days from AT). Every one carries a PrivateKey property that records being read.
  const cert = (t, subject, issuer, days, extra = '') => `(New-Rem0teStubCert '${t}' '${subject}' '${issuer}' ${days} ${extra || '$true'})`;
  const worlds = {
    domain: {
      Root: [cert(tp('1'), 'CN=Contoso Root CA', 'CN=Contoso Root CA', 4000)],
      AuthRoot: [cert(tp('2'), 'CN=Public Root', 'CN=Public Root', 4000)],
      CA: [cert(tp('3'), 'CN=Contoso Issuing CA', 'CN=Contoso Root CA', 2000), cert(tp('4'), 'CN=Rogue CA', 'CN=Rogue CA', 2000)],
      My: [
        cert(tp('A'), 'CN=SECRET-SUBJECT-pc1.corp', 'CN=Contoso Issuing CA', 10),
        cert(tp('B'), 'CN=SECRET-SUBJECT-pc1.corp', 'CN=Contoso Issuing CA', -20),
        cert(tp('C'), 'CN=SECRET-SUBJECT-web', 'CN=Contoso Issuing CA', 300),
        cert(tp('D'), 'CN=SECRET-SUBJECT-selfsigned', 'CN=SECRET-SUBJECT-selfsigned', 700),
        cert(tp('E'), 'CN=SECRET-SUBJECT-rogue', 'CN=Rogue CA', 700),
        cert(tp('F'), 'CN=SECRET-SUBJECT-public', 'CN=Public Root', 500, '$false'),
        cert(tp('9'), 'CN=SECRET-SUBJECT-lost', 'CN=Nowhere CA', 500),
        cert(tp('1'), 'CN=Contoso Root CA', 'CN=Contoso Root CA', 4000),
      ],
    },
    noAnchors: { Root: 'THROW', AuthRoot: [], CA: [], My: [cert(tp('A'), 'CN=SECRET-SUBJECT-x', 'CN=Contoso Issuing CA', 100)] },
    noStore: { Root: [], AuthRoot: [], CA: [], My: 'THROW' },
    many: { Root: [cert(tp('1'), 'CN=R', 'CN=R', 4000)], AuthRoot: [], CA: [], My: Array.from({ length: 60 }, (_, i) => (i % 20 === 7 ? cert(i.toString(16).toUpperCase().padStart(40, '0'), `CN=SECRET-SUBJECT-self${i}`, `CN=SECRET-SUBJECT-self${i}`, 400 + i) : cert(i.toString(16).toUpperCase().padStart(40, '0'), `CN=SECRET-SUBJECT-n${i}`, 'CN=R', 100 + i))) },
  };
  const run = (name) => {
    const x = worlds[name];
    const list = (v) => (v === 'THROW' ? "throw 'Access is denied.'" : `@(${v.join(', ')})`);
    rmSync(asked, { force: true }); rmSync(touched, { force: true });
    const out = join(dir, `${name}.json`);
    writeFileSync(join(dir, 'run.ps1'), `
$ErrorActionPreference = 'Continue'
$resp = $null; $state = [pscustomobject]@{ agentSecret = $null; host = 'portal.test' }
$base = [datetime]::Parse('${AT}').ToUniversalTime()
function New-Rem0teStubCert($t, $subject, $issuer, $days, $hasKey) {
  $o = [pscustomobject]@{ Thumbprint = $t; Subject = $subject; Issuer = $issuer; NotAfter = $base.AddDays($days); HasPrivateKey = $hasKey; FriendlyName = 'SECRET-FRIENDLY' }
  $o | Add-Member -MemberType ScriptProperty -Name PrivateKey -Value { Add-Content -LiteralPath '${touched}' -Value 'PrivateKey'; 'SECRET-PRIVATE-KEY' }
  $o | Add-Member -MemberType ScriptMethod -Name Export -Value { Add-Content -LiteralPath '${touched}' -Value 'Export'; 'SECRET-EXPORT' }
  return $o
}
function Get-ChildItem { param($LiteralPath, $Path, $ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value ([string]$LiteralPath + '|' + [string]$Path)
  switch -Exact ([string]$LiteralPath) {
    'Cert:\\LocalMachine\\Root' { ${list(x.Root)} }
    'Cert:\\LocalMachine\\AuthRoot' { ${list(x.AuthRoot)} }
    'Cert:\\LocalMachine\\CA' { ${list(x.CA)} }
    'Cert:\\LocalMachine\\My' { ${list(x.My)} }
    default { throw 'not a stubbed store' }
  }
}
${diag}
$r = Get-Rem0tePalCerts
[IO.File]::WriteAllText('${out}', ($r | ConvertTo-Json -Depth 8 -Compress))
`);
    const rr = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000, env: { ...process.env, TZ: 'UTC' } });
    if (rr.status !== 0 || !existsSync(out)) { failures.push(`pwsh ${name}: exit ${rr.status} ${rr.stderr.slice(0, 600)}`); return { raw: null, asked: [], touched: '' }; }
    return {
      raw: JSON.parse(readFileSync(out, 'utf8').replace(/^\uFEFF/, '')),
      asked: existsSync(asked) ? readFileSync(asked, 'utf8').trim().split(/\r?\n/) : [],
      touched: existsSync(touched) ? readFileSync(touched, 'utf8') : '',
    };
  };
  const R = Object.fromEntries(Object.keys(worlds).map((n) => [n, run(n)]));
  const text = j(Object.values(R).map((x) => x.raw));
  check('pwsh: no subject, friendly name, private key or export leaves the function', !/SECRET/.test(text), text.match(/.{40}SECRET.{20}/)?.[0]);
  check('pwsh: no certificate\'s private key or export is ever touched', Object.values(R).every((x) => x.touched === ''), Object.values(R).map((x) => x.touched).join('|'));
  check('pwsh: only the four LocalMachine stores are asked for, by -LiteralPath, never a current user\'s',
    Object.values(R).every((x) => x.asked.every((a) => /^Cert:\\LocalMachine\\(My|Root|AuthRoot|CA)\|$/.test(a))) && j(R.domain.asked) === j(['Cert:\\LocalMachine\\Root|', 'Cert:\\LocalMachine\\AuthRoot|', 'Cert:\\LocalMachine\\CA|', 'Cert:\\LocalMachine\\My|']), j(R.domain.asked));
  const d = R.domain.raw;
  const by = Object.fromEntries((d?.items ?? []).map((x) => [x.thumbprint[0], x]));
  check('pwsh domain: the stores are read, with their counts', d?.read === true && d.anchorsRead === true && d.count === 8 && d.anchors.root === 1 && d.anchors.authRoot === 1 && d.anchors.ca === 2, j(d));
  check('pwsh domain: chains traced by name — via the intermediate to the root, to a third-party root, a root in My, self-signed, an untrusted root, an issuer not on the device',
    by.A?.chain === 'root' && by.C?.chain === 'root' && by.F?.chain === 'root' && by['1']?.chain === 'root' && by.D?.chain === 'self_signed' && by.E?.chain === 'untrusted_root' && by['9']?.chain === 'issuer_not_found', j(d?.items));
  check('pwsh domain: the older certificate for the same subject and issuer is renewed; the others are not', by.B?.renewed === true && by.A?.renewed === false && by.D?.renewed === false);
  check('pwsh domain: the issuer is sent, except a self-signed certificate\'s (it is the subject)', by.A?.issuer === 'CN=Contoso Issuing CA' && by.D?.issuer === null && by['1']?.issuer === null, j([by.A?.issuer, by.D?.issuer]));
  check('pwsh domain → server: a self-signed failure is named "Self-signed", never by its subject', /Self-signed \(thumbprint DDDDDDDD…/.test(judge(S(d))['win.certs.untrusted'].evidence), judge(S(d))['win.certs.untrusted'].evidence);
  check('pwsh domain: the private-key flag, as a flag',by.A?.hasPrivateKey === true && by.F?.hasPrivateKey === false);
  check('pwsh domain: the untrusted come first, then by expiry, renewed last', d?.items?.[0]?.chain !== 'root' && d?.items?.[1]?.chain !== 'root' && d?.items?.at(-1)?.thumbprint === tp('B') && d.items[2].thumbprint === tp('A'), j(d?.items?.map((x) => x.thumbprint[0])));
  const dj = st(judge(S(d)));
  check('pwsh domain → server: expiring fails (A in 10 days), expired passes (B was renewed), untrusted fails (D, E)', dj['win.certs.expiring'] === 'fail' && dj['win.certs.expired'] === 'pass' && dj['win.certs.untrusted'] === 'fail', j(dj));
  const na = R.noAnchors.raw;
  check('pwsh trust stores unreadable: Personal still read, no chain, the error kept', na?.read === true && na.anchorsRead === false && na.items[0].chain === null && /denied/.test(na.error ?? ''), j(na));
  const naj = st(judge(S(na)));
  check('pwsh trust stores unreadable → server: trust unknown, expiry decided', naj['win.certs.untrusted'] === 'unknown' && naj['win.certs.expiring'] === 'pass', j(naj));
  const ns = R.noStore.raw;
  check('pwsh Personal store unreadable: read false, nothing listed', ns?.read === false && ns.items.length === 0 && ns.count === null && /denied/.test(ns.error ?? ''), j(ns));
  check('pwsh Personal store unreadable → server: all three unknown', Object.values(st(judge(S(ns)))).every((s) => s === 'unknown'));
  const m = R.many.raw;
  check('pwsh sixty certificates: fifty reported, the count says sixty, the three self-signed first', m?.count === 60 && m.items.length === 50 && m.items.slice(0, 3).every((x) => x.chain === 'self_signed'), j(m?.items?.slice(0, 4)));
  const mj = st(judge(S(m)));
  check('pwsh sixty → server: untrusted fails on what was read; expiry is unknown, not pass, for the ten not reported', mj['win.certs.untrusted'] === 'fail' && mj['win.certs.expiring'] === 'unknown' && mj['win.certs.expired'] === 'unknown', j(mj));
  rmSync(dir, { recursive: true, force: true });
}

for (const f of failures) console.log(`  ✗ ${f}`);
console.log(`unit-security-certificates: ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
