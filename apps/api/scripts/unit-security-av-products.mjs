#!/usr/bin/env node
// Tests for third-party antivirus through Windows Security Center (0.254,
// sec.edr-integrations, §256), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-av-products.mjs
//
// Pure parts: productState decoding (unofficial: Microsoft does not document
// the bit layout; see interpret.ts decodeProductState) against published
// example values; the judgement of the four Defender controls with a
// third-party product on, off, out of date, unrecognised or silent, Defender
// on, passive, off, not running and not installed, and Windows Server (no
// Security Center); the old (pre-0.254) result shape; the sanitiser keeping
// only a name and a number per product; the finding naming the product it
// was judged on (providerOf) and the device view. Then the palette guard
// over the new functions. With pwsh (on PATH, or PWSH=/path/to/pwsh): the
// agent's own Get-Rem0tePalDefender runs against stub CIM and Defender
// cmdlets in five worlds (client with a third-party antivirus, Defender
// alone, Windows Server, Security Center unreadable, Defender not running).
//
// SYNTHESIZED: every productState here is either a value published as an
// example (Defender 0x061100 / 0x060100 / 0x061110 / 0x060110, a third-party
// product 0x041000 / 0x040000, as in the sources 0.254's changelog cites) or
// made up to exercise a bit. No sample from a real Windows computer is in
// the repository, and nothing here has run on Windows.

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
const ip = dist('diagnostics-catalog', 'interpret.js');
const k = dist('security-center', 'controls.js');
const w = dist('public', 'windows-script.js');
const fsvc = dist('security-center', 'security-findings.service.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = JSON.stringify;
const AT = '2026-12-20T12:00:00.000Z';
const AT_MS = Date.parse(AT);
const IDS = { antivirus: 'win.defender.realtime', tamper: 'win.defender.tamper', signatures: 'win.defender.signatures', scan: 'win.defender.scan' };

// ── Fixtures (synthesized) ──────────────────────────────────────────────────
const DEF_ON = 0x061100, DEF_OFF = 0x060100, DEF_ON_OLD = 0x061110, DEF_OFF_OLD = 0x060110;
const TP_ON = 0x041000, TP_OFF = 0x040000, TP_ON_OLD = 0x041010, TP_ODD = 0x043000, TP_ODD_SIG = 0x041001;
const p = (name, productState) => ({ name, productState });
const sc = (antivirus, extra = {}) => ({ state: 'read', error: null, antivirus, antispyware: [], firewall: [], ...extra });
const fresh = new Date(AT_MS - 86_400_000).toISOString();
const defender = (over = {}) => ({
  supported: true, amServiceEnabled: true, antivirusEnabled: true, realTimeProtectionEnabled: true, behaviorMonitorEnabled: true,
  isTamperProtected: true, runningMode: 'Normal', signatureVersion: '1.2.3', signatureLastUpdated: fresh, signatureAgeDays: 1,
  quickScanEndAt: fresh, fullScanEndAt: null, ...over,
});
// Defender turned off for another antivirus: real-time off, mode Not running, signatures weeks old, no recent scan, tamper off.
const defenderOffFor3p = (over = {}) => defender({ antivirusEnabled: false, realTimeProtectionEnabled: false, runningMode: 'Not running', isTamperProtected: false,
  signatureLastUpdated: new Date(AT_MS - 40 * 86_400_000).toISOString(), signatureAgeDays: 40, quickScanEndAt: new Date(AT_MS - 60 * 86_400_000).toISOString(), ...over });
const S = (raw) => c.sanitizeResult('defender_status', raw);
const judge = (raw) => Object.fromEntries(Object.entries(IDS).map(([f, id]) => [f, k.controlById(id).judge(S(raw), AT)]));
const st = (jj) => Object.fromEntries(Object.entries(jj).map(([f, v]) => [f, v.status]));

// ── Decoding ────────────────────────────────────────────────────────────────
{
  const d = ip.decodeProductState;
  check('decode: Defender on and up to date (0x061100), Microsoft\'s own', j(d(DEF_ON)) === j({ scanner: 'on', signatures: 'up_to_date', owner: 'microsoft', hex: '0x061100' }), j(d(DEF_ON)));
  check('decode: Defender off (0x060100), on and out of date (0x061110), off and out of date (0x060110)',
    d(DEF_OFF).scanner === 'off' && d(DEF_ON_OLD).scanner === 'on' && d(DEF_ON_OLD).signatures === 'out_of_date' && d(DEF_OFF_OLD).scanner === 'off' && d(DEF_OFF_OLD).signatures === 'out_of_date');
  check('decode: a third-party product on (0x041000, 266240) and off (0x040000, 262144), another vendor',
    d(266240).scanner === 'on' && d(266240).owner === 'other_vendor' && d(266240).signatures === 'up_to_date' && d(262144).scanner === 'off' && d(TP_ON) .hex === '0x041000');
  check('decode: a scanner nibble other than 0 or 1 is unrecognised, never on', d(TP_ODD).scanner === 'unrecognised' && d(0x042000).scanner === 'unrecognised' && d(0x04f000).scanner === 'unrecognised');
  check('decode: a signature byte other than 0x00 or 0x10 is unrecognised', d(TP_ODD_SIG).signatures === 'unrecognised' && d(0x041011).signatures === 'unrecognised');
  check('decode: nothing, a string, a fraction, a negative or more than 24 bits is not reported',
    [null, undefined, '397568', 1.5, -1, 0x1000000, NaN].every((v) => j(d(v)) === j({ scanner: 'not_reported', signatures: 'not_reported', owner: 'not_reported', hex: null })));
  check('avProductState (0.76) still agrees: enabled and upToDate from the same reading; unrecognised is neither',
    ip.avProductState(0x61100).enabled === true && ip.avProductState(0x60100).enabled === false && ip.avProductState(0x61110).upToDate === false
      && ip.avProductState(TP_ODD).enabled === false && ip.avProductState(null).enabled === null);
}

// ── Sanitiser ───────────────────────────────────────────────────────────────
{
  const raw = defender({ securityCenter: { state: 'read', error: 'x', antivirus: [{ name: 'Contoso AV', productState: TP_ON, path: 'C:\\SECRET', instanceGuid: '{SECRET}' }, { productState: 1 }],
    antispyware: [p('Contoso AV', TP_ON)], firewall: [p('Contoso Firewall', 0x101000), p('Huge', 0x7fffffff)], extra: 'SECRET' } });
  const s = S(raw);
  check('sanitiser: a name and a number per product, nothing else; an unnamed product dropped; a number past 24 bits is null',
    j(s.securityCenter) === j({ state: 'read', error: null, antivirus: [p('Contoso AV', TP_ON)], antispyware: [p('Contoso AV', TP_ON)], firewall: [p('Contoso Firewall', 0x101000), p('Huge', null)] }), j(s.securityCenter));
  check('sanitiser: the 0.76 fields follow the new list', s.securityCenterRead === true && j(s.registeredAntivirus) === j([p('Contoso AV', TP_ON)]) && !j(s).includes('SECRET'));
  const srv = S(defender({ securityCenter: { state: 'not_available', error: 'Invalid namespace', antivirus: [p('Ghost', TP_ON)] } }));
  check('sanitiser: not_available keeps no list and no error', j(srv.securityCenter) === j({ state: 'not_available', error: null, antivirus: [], antispyware: [], firewall: [] }) && srv.securityCenterRead === false);
  const bad = S(defender({ securityCenter: { state: 'hacked', error: 'Access denied' } }));
  check('sanitiser: an unknown state is unreadable, with its error', bad.securityCenter.state === 'unreadable' && bad.securityCenter.error === 'Access denied');
  const nr = S({ supported: false, reason: 'not_running', error: 'x', securityCenter: sc([p('Contoso AV', TP_ON)]) });
  check('sanitiser: a Defender that did not answer keeps the Security Center list', nr.supported === false && nr.securityCenter.antivirus.length === 1 && nr.registeredAntivirus[0].name === 'Contoso AV');
  const old = S(defender({ securityCenterRead: true, registeredAntivirus: [p('Old AV', TP_ON)] }));
  check('sanitiser: a pre-0.254 result keeps its two fields and has no securityCenter', old.securityCenter === null && old.securityCenterRead === true && old.registeredAntivirus[0].name === 'Old AV');
}

// ── Judgement ───────────────────────────────────────────────────────────────
{
  const cases = [
    ['Defender alone, on and current: all pass, as before', defender({ securityCenter: sc([p('Windows Defender', DEF_ON)]) }), { antivirus: 'pass', tamper: 'pass', signatures: 'pass', scan: 'pass' }],
    ['THE FIX: Defender off for a third-party antivirus that reports on and up to date: real-time and signatures pass on it, tamper not applicable, scan unknown',
      defenderOffFor3p({ securityCenter: sc([p('Windows Defender', DEF_OFF_OLD), p('Contoso Endpoint', TP_ON)]) }), { antivirus: 'pass', tamper: 'not_applicable', signatures: 'pass', scan: 'unknown' }],
    ['third-party on but out of date: real-time passes, signatures fail',
      defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_ON_OLD)]) }), { antivirus: 'pass', tamper: 'not_applicable', signatures: 'fail', scan: 'unknown' }],
    ['third-party on, signature state not recognised: signatures unknown, never pass',
      defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_ODD_SIG)]) }), { antivirus: 'pass', tamper: 'not_applicable', signatures: 'unknown', scan: 'unknown' }],
    ['third-party registered but off, Defender off: real-time fails naming it; Defender\'s own signatures and scan judged',
      defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_OFF)]) }), { antivirus: 'fail', tamper: 'fail', signatures: 'fail', scan: 'fail' }],
    ['third-party in a state not recognised, Defender off: fails (never read as on)',
      defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_ODD)]) }), { antivirus: 'fail', tamper: 'fail', signatures: 'fail', scan: 'fail' }],
    ['third-party reporting no state at all, Defender off: fails, naming it',
      defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', null)]) }), { antivirus: 'fail', tamper: 'fail', signatures: 'fail', scan: 'fail' }],
    ['Defender passive (Defender for Endpoint) with a third-party on: passes on it; tamper still judged on Defender',
      defenderOffFor3p({ runningMode: 'Passive Mode', isTamperProtected: true, securityCenter: sc([p('Contoso Endpoint', TP_ON)]) }), { antivirus: 'pass', tamper: 'pass', signatures: 'pass', scan: 'unknown' }],
    ['Defender on and a third-party also on: Defender is judged, unchanged',
      defender({ securityCenter: sc([p('Contoso Endpoint', TP_OFF)]) }), { antivirus: 'pass', tamper: 'pass', signatures: 'pass', scan: 'pass' }],
    ['Defender off, nothing else registered: fails, as before', defenderOffFor3p({ securityCenter: sc([p('Windows Defender', DEF_OFF)]) }), { antivirus: 'fail', tamper: 'fail', signatures: 'fail', scan: 'fail' }],
    ['Windows Server (no Security Center), Defender off: fails as before; nothing is inferred',
      defenderOffFor3p({ securityCenter: { state: 'not_available', antivirus: [], antispyware: [], firewall: [] } }), { antivirus: 'fail', tamper: 'fail', signatures: 'fail', scan: 'fail' }],
    ['Defender did not answer, a third-party on: passes on it, signatures from it, scan unknown, tamper not reported',
      { supported: false, reason: 'not_running', securityCenter: sc([p('Contoso Endpoint', TP_ON)]) }, { antivirus: 'pass', tamper: 'unknown', signatures: 'pass', scan: 'unknown' }],
    ['Defender not installed, a third-party registered but off: fails, naming it',
      { supported: false, reason: 'not_installed', securityCenter: sc([p('Contoso Endpoint', TP_OFF)]) }, { antivirus: 'fail', tamper: 'unknown', signatures: 'unknown', scan: 'unknown' }],
    ['Defender not installed, nothing registered: not applicable, as before',
      { supported: false, reason: 'not_installed', securityCenter: sc([]) }, { antivirus: 'not_applicable', tamper: 'unknown', signatures: 'unknown', scan: 'unknown' }],
    ['a pre-0.254 result (securityCenterRead, registeredAntivirus) with Defender off and a third-party on: passes on it',
      defenderOffFor3p({ securityCenterRead: true, registeredAntivirus: [p('Contoso Endpoint', TP_ON)] }), { antivirus: 'pass', tamper: 'not_applicable', signatures: 'pass', scan: 'unknown' }],
  ];
  for (const [name, raw, want] of cases) { const got = st(judge(raw)); check(`judge: ${name}`, j(got) === j(want), j(got)); }

  const fix = judge(defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_ON)]) }));
  check('judge: the passing real-time evidence names the product and says it is Security Center\'s word, not "Defender off"',
    /Contoso Endpoint reports real-time protection on \(Windows Security Center\)/.test(fix.antivirus.evidence) && fix.antivirus.basis.product === 'Contoso Endpoint', j(fix.antivirus));
  check('judge: the scan evidence says Security Center does not report its scans', /does not report its scans/.test(fix.scan.evidence) && fix.scan.basis.product === 'Contoso Endpoint');
  const off = judge(defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_OFF), p('Fabrikam AV', null)]) }));
  check('judge: the failure names each product and what it reported', /Contoso Endpoint reports off; Fabrikam AV reports no state/.test(off.antivirus.evidence) && off.antivirus.basis.product === 'Contoso Endpoint, Fabrikam AV', off.antivirus.evidence);
  const odd = judge(defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_ODD)]) }));
  check('judge: an unrecognised state is said with its value', /does not recognise as on \(productState 0x043000\)/.test(odd.antivirus.evidence), odd.antivirus.evidence);
  const old = judge(defenderOffFor3p({ securityCenter: sc([p('Contoso Endpoint', TP_ON_OLD)]) }));
  check('judge: out-of-date signatures name the product', /Contoso Endpoint reports its signatures out of date/.test(old.signatures.evidence));

  // Fingerprints of what was already judged on Defender do not move: no `product` in the basis, the same words.
  const def = judge(defender({ securityCenter: sc([p('Windows Defender', DEF_ON)]) }));
  const defOld = judge(defender({ securityCenterRead: true, registeredAntivirus: [p('Windows Defender', DEF_ON)] }));
  check('judge: a Defender reading\'s basis carries no product, and is the same from a 0.254 and a pre-0.254 agent',
    Object.values(def).every((x) => !('product' in x.basis)) && j(def) === j(defOld));
  const offOld = judge(defenderOffFor3p({ securityCenter: sc([]) }));
  check('judge: Defender off with nothing registered keeps its 0.76 words ("Off.")', offOld.antivirus.evidence === 'Off.');
}

// ── The product a finding names ─────────────────────────────────────────────
{
  const rt = k.controlById(IDS.antivirus);
  check('providerOf: a Defender control judged on a third-party product names it, as Security Center\'s', k.providerOf(rt, { basis: { product: 'Contoso Endpoint' } }) === 'Contoso Endpoint (Windows Security Center)');
  check('providerOf: otherwise the control\'s own product, and none for a control without one',
    k.providerOf(rt, { basis: { key: 'defender_status' } }) === 'Microsoft Defender Antivirus' && k.providerOf(rt, null) === 'Microsoft Defender Antivirus'
      && k.providerOf(k.controlById('win.firewall.profile.public'), { basis: { product: 'X' } }) === null && k.providerOf(k.controlById('mac.xprotect.current'), { basis: { product: 'X' } }) === 'XProtect');
}

// ── The device view ─────────────────────────────────────────────────────────
{
  const now = AT_MS;
  const run = (raw, ageMs = 3_600_000) => ({ result: S(raw), at: new Date(now - ageMs) });
  const v = fsvc.antivirusProductsView('windows', run(defenderOffFor3p({ securityCenter: sc([p('Windows Defender', DEF_OFF), p('Contoso Endpoint', TP_ON)], { firewall: [p('Contoso Firewall', 0x101000)] }) })), now);
  check('view: Windows, read: the products decoded, the one protecting named, Defender\'s state',
    v.reason === null && v.securityCenter.state === 'read' && j(v.protectedBy) === j(['Contoso Endpoint']) && v.defender.realTimeProtection === false
      && v.securityCenter.antivirus[1].scanner === 'on' && v.securityCenter.antivirus[1].productState === '0x041000' && v.securityCenter.firewall[0].name === 'Contoso Firewall' && v.stale === false, j(v));
  const on = fsvc.antivirusProductsView('windows', run(defender({ securityCenter: sc([p('Contoso Endpoint', TP_ON)]) })), now);
  check('view: Defender on: nothing is judged in its place', on.protectedBy.length === 0);
  const srv = fsvc.antivirusProductsView('windows', run(defender({ securityCenter: { state: 'not_available' } }), 5 * 86_400_000), now);
  check('view: Windows Server: not_available, no list, stale after four days', srv.securityCenter.state === 'not_available' && srv.securityCenter.antivirus.length === 0 && srv.stale === true);
  const pre = fsvc.antivirusProductsView('windows', { result: { supported: false, reason: 'not_running' }, at: new Date(now) }, now);
  check('view: a pre-0.254 result that never read Security Center: not_reported, never "none"', pre.securityCenter.state === 'not_reported');
  check('view: never checked, macOS, Linux and another platform say so',
    fsvc.antivirusProductsView('windows', null, now).reason === 'not_checked' && fsvc.antivirusProductsView('macos', null, now).reason === 'not_collected'
      && fsvc.antivirusProductsView('linux', null, now).reason === 'not_collected' && fsvc.antivirusProductsView(null, null, now).reason === 'unsupported');
}

// ── Catalog wording and the palette guard ───────────────────────────────────
const signed = w.buildSignedWindowsScript('0.254.0');
{
  const entry = c.catalogEntry('defender_status');
  check('catalog: the Defender check says it lists Security Center\'s products and that Server has none', /Windows Security Center/.test(entry.description) && /not available on Windows Server/.test(entry.description));
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  const pal = hb.slice(hb.indexOf(`\n${w.PALETTE_BLOCK_START}`), hb.indexOf(`\n${w.SNAPSHOT_BLOCK_START}`));
  const fn = (n) => new RegExp(`function ${n}(\\([^)]*\\))? \\{[\\s\\S]*?\\n\\}\\n`).exec(pal)?.[0] ?? '';
  const scFn = fn('Get-Rem0tePalSecurityCenter') + fn('Get-Rem0tePalWscList');
  // 0.302 (sec.third-party-firewall-judgement): the firewall check calls it too, for the FirewallProduct list.
  check('the two Security Center functions are inside the guarded palette block; the Defender check and the firewall check each call them once', scFn.length > 800 && (signed.match(/Get-Rem0tePalSecurityCenter\b/g) ?? []).length === 3
    && (fn('Get-Rem0tePalDefender').match(/Get-Rem0tePalSecurityCenter\b/g) ?? []).length === 1 && (fn('Get-Rem0tePalFirewall').match(/Get-Rem0tePalSecurityCenter\b/g) ?? []).length === 1);
  const cmds = [...new Set([...scFn.replace(/'[^'\n]*'/g, "''").matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)].map((m) => m[0]))].sort();
  check('they call only reads: Get-CimInstance, Select-Object and the palette\'s own helpers',
    j(cmds) === j(['Get-CimInstance', 'Get-Rem0teDiagErrText', 'Get-Rem0tePalInt', 'Get-Rem0tePalSecurityCenter', 'Get-Rem0tePalText', 'Get-Rem0tePalWscList', 'Select-Object']), j(cmds));
  check('only displayName and productState are read from a product, and ProductType from the OS',
    j([...new Set([...scFn.matchAll(/\$p\.([A-Za-z]+)/g)].map((m) => m[1]))].sort()) === j(['displayName', 'productState']) && /\)\.ProductType/.test(scFn)
      && /'AntiVirusProduct'/.test(scFn) && /'AntiSpywareProduct'/.test(scFn) && /'FirewallProduct'/.test(scFn));
  check('no empty catch in either function, or in the Defender check', !/catch\s*\{\s*\}/.test(scFn + fn('Get-Rem0tePalDefender')));
  check('the guard passes the shipped script', w.assertPaletteBlockSafe(signed) === signed);
  const refuses = (label, to) => {
    const at = "\\$sc['antivirus'] = Get-Rem0tePalWscList 'AntiVirusProduct'".replace(/\\\$/g, '$');
    const i = signed.indexOf(at);
    if (i < 0) { failures.push(`guard mutation "${label}": anchor not found`); return; }
    let threw = null;
    try { w.assertPaletteBlockSafe(signed.slice(0, i) + to + at + signed.slice(i + at.length)); } catch (e) { threw = String(e.message); }
    check(`the palette guard refuses ${label}`, !!threw, 'it accepted the mutated script');
  };
  refuses('a CIM write (Set-CimInstance)', "Set-CimInstance -Namespace 'root/SecurityCenter2' -Query 'x' -Property @{}; ");
  refuses('a product removed (Remove-CimInstance)', "Remove-CimInstance -Namespace 'root/SecurityCenter2' -Query 'x'; ");
  refuses('a method called (Invoke-CimMethod)', "Invoke-CimMethod -ClassName 'x' -MethodName 'y'; ");
}

// ── PowerShell: the agent's own function against stubs ─────────────────────
const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the PowerShell is not run) — NOT RUN');
else {
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-avprod-'));
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  const diag = hb.slice(hb.indexOf('# ---- Diagnostics catalog (0.31)'), hb.indexOf('# ---- Monitoring (0.29)'));
  const asked = join(dir, 'asked.txt');
  const prod = (name, state, extra = '') => `[pscustomobject]@{ displayName = '${name}'; productState = ${state}; pathToSignedProductExe = 'C:\\SECRET\\x.exe'; instanceGuid = '{SECRET}'${extra} }`;
  const mp = (over = '') => `[pscustomobject]@{ AMServiceEnabled = $true; AntivirusEnabled = $false; RealTimeProtectionEnabled = $false; BehaviorMonitorEnabled = $false; IsTamperProtected = $false; AMRunningMode = 'Not running'; AntivirusSignatureVersion = '1.2.3'; AntivirusSignatureLastUpdated = [datetime]'2026-11-01'; AntivirusSignatureAge = 40; QuickScanEndTime = $null; FullScanEndTime = $null${over} }`;
  const worlds = {
    client3p: { productType: 1, av: [prod('Windows Defender', DEF_OFF), prod('Contoso Endpoint', TP_ON)], as: [prod('Contoso Endpoint', TP_ON)], fw: [prod('Contoso Firewall', 0x101000)], mp: mp() },
    defenderAlone: { productType: 1, av: [prod('Windows Defender', DEF_ON)], as: [prod('Windows Defender', DEF_ON)], fw: [], mp: mp() },
    server: { productType: 3, av: 'THROW_NS', as: 'THROW_NS', fw: 'THROW_NS', mp: mp() },
    unreadable: { productType: 1, av: 'THROW_DENIED', as: 'THROW_DENIED', fw: 'THROW_DENIED', mp: mp() },
    notRunning: { productType: 1, av: [prod('Contoso Endpoint', TP_ON)], as: [], fw: [], mp: 'THROW' },
    noNamespace: { productType: 'THROW', av: 'THROW_NS', as: 'THROW_NS', fw: 'THROW_NS', mp: mp() },
  };
  const list = (v) => (v === 'THROW_NS' ? "throw 'Invalid namespace (HRESULT 0x8004100E)'" : v === 'THROW_DENIED' ? "throw 'Access denied'" : `return @(${v.join(', ')})`);
  const run = (name) => {
    const x = worlds[name];
    rmSync(asked, { force: true });
    const out = join(dir, `${name}.json`);
    writeFileSync(join(dir, 'run.ps1'), `
$ErrorActionPreference = 'Continue'
$resp = $null; $state = [pscustomobject]@{ agentSecret = $null; host = 'portal.test' }
function Get-CimInstance { param($Namespace, $ClassName, $ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value ('cim|' + [string]$Namespace + '|' + [string]$ClassName)
  if ($ClassName -eq 'Win32_OperatingSystem') { ${x.productType === 'THROW' ? "throw 'RPC server unavailable'" : `return [pscustomobject]@{ ProductType = ${x.productType} }`} }
  if ($ClassName -eq 'AntiVirusProduct') { ${list(x.av)} }
  if ($ClassName -eq 'AntiSpywareProduct') { ${list(x.as)} }
  if ($ClassName -eq 'FirewallProduct') { ${list(x.fw)} }
  throw 'unexpected class'
}
function Get-MpComputerStatus { param($ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value 'mp'
  ${x.mp === 'THROW' ? "throw 'The service cannot be started'" : `return ${x.mp}`}
}
${diag}
$r = Get-Rem0tePalDefender
[IO.File]::WriteAllText('${out}', ($r | ConvertTo-Json -Depth 8 -Compress))
`);
    const rr = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000 });
    if (rr.status !== 0 || !existsSync(out)) { failures.push(`pwsh ${name}: exit ${rr.status} ${rr.stderr.slice(0, 600)}`); return { raw: null, text: '', asked: [] }; }
    const text = readFileSync(out, 'utf8').replace(/^\uFEFF/, '');
    return { raw: JSON.parse(text), text, asked: existsSync(asked) ? readFileSync(asked, 'utf8').trim().split(/\r?\n/) : [] };
  };
  const R = Object.fromEntries(Object.keys(worlds).map((n) => [n, run(n)]));
  const C3 = R.client3p.raw;
  // A hashtable's keys come out in no fixed order: compare name and number.
  const np = (l) => j((l ?? []).map((x) => [x.name, x.productState, Object.keys(x).sort().join(',')]));
  const want = (...xs) => j(xs.map((x) => [x.name, x.productState, 'name,productState']));
  check('pwsh client + third-party: all three lists read, by name and number only',
    C3?.securityCenter?.state === 'read' && np(C3.securityCenter.antivirus) === want(p('Windows Defender', DEF_OFF), p('Contoso Endpoint', TP_ON))
      && np(C3.securityCenter.antispyware) === want(p('Contoso Endpoint', TP_ON)) && np(C3.securityCenter.firewall) === want(p('Contoso Firewall', 0x101000))
      && C3.securityCenterRead === true && C3.registeredAntivirus.length === 2, R.client3p.text.slice(0, 600));
  check('pwsh: no path or GUID leaves the function', !Object.values(R).some((x) => /SECRET/.test(x.text)));
  check('pwsh client + third-party → server: the four controls pass, not applicable, pass, unknown (not "Defender off")',
    j(st(judge(C3))) === j({ antivirus: 'pass', tamper: 'not_applicable', signatures: 'pass', scan: 'unknown' }), j(st(judge(C3))));
  check('pwsh Defender alone: read, one entry', R.defenderAlone.raw?.securityCenter?.state === 'read' && R.defenderAlone.raw.securityCenter.antivirus.length === 1);
  check('pwsh Windows Server: not_available without asking SecurityCenter2, never an empty "read"',
    R.server.raw?.securityCenter?.state === 'not_available' && R.server.raw.securityCenterRead === false && !R.server.asked.some((a) => /SecurityCenter2/.test(a)), j(R.server.asked));
  check('pwsh namespace missing (OS type unread): not_available, from the "Invalid namespace" error', R.noNamespace.raw?.securityCenter?.state === 'not_available', R.noNamespace.text.slice(0, 300));
  check('pwsh access denied: unreadable, with the error', R.unreadable.raw?.securityCenter?.state === 'unreadable' && /Access denied/.test(R.unreadable.raw.securityCenter.error ?? ''), R.unreadable.text.slice(0, 300));
  const NR = R.notRunning.raw;
  check('pwsh Defender not running: Security Center still read, and the third-party product judged on',
    NR?.supported === false && NR.reason === 'not_running' && NR.securityCenter.state === 'read' && NR.securityCenter.antivirus[0].name === 'Contoso Endpoint'
      && st(judge(NR)).antivirus === 'pass', R.notRunning.text.slice(0, 400));
  check('pwsh: only Win32_OperatingSystem and the three SecurityCenter2 classes are asked for',
    Object.values(R).flatMap((x) => x.asked).filter((a) => a.startsWith('cim|')).every((a) => ['cim||Win32_OperatingSystem', 'cim|root/SecurityCenter2|AntiVirusProduct', 'cim|root/SecurityCenter2|AntiSpywareProduct', 'cim|root/SecurityCenter2|FirewallProduct'].includes(a)));
  rmSync(dir, { recursive: true, force: true });
}

console.log(`\nunit-security-av-products: ${passed} passed, ${failures.length} failed`);
for (const f of failures) console.log(`  ✗ ${f}`);
process.exit(failures.length ? 1 : 0);
