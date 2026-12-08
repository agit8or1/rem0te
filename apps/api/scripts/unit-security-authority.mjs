#!/usr/bin/env node
// Tests for management authority and policy drift, audit only (0.128,
// sec.policy-authority, sec.policy-drift, §121), run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-authority.mjs
//
// Pure. Covered: the collector's authority list is closed, presence-only and
// names only Group Policy and MDM locations; the rendered lines are in the
// signed script exactly; the sanitiser keeps only closed states and a closed
// tamper source; every settable Windows control declares how another
// authority is detected, and only those; detectAuthority (presence decides,
// MDM before Group Policy, anything unread or undetectable is unknown and
// never none, an old agent is unknown, Defender's tamper source); stale
// authority is unknown; a revision's per-control authority (closed, the
// default not stored so a 0.127 document keeps its digest, a different
// authority at one level is a conflict); authorityCompliance (external_ignore
// is never compliant and is counted apart, rem0te against another authority
// and a failure under another authority are conflicts, unknown authority
// never lets an ignore pass); driftChange; and migration 0119 agrees with
// the modules. With pwsh (on PATH, or PWSH=/path/to/pwsh) the collector runs
// against stub cmdlets in three worlds. No database.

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
const K = dist('security-center', 'controls.js');
const P = dist('security-center', 'policies.js');
const w = dist('public', 'windows-script.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const DAY = 86_400_000;
const NOW = Date.parse('2026-12-04T12:00:00.000Z');

// ── The collector's list ────────────────────────────────────────────────────
{
  const H = c.AUTHORITY_HINTS;
  check('nine authority hints with unique ids', H.length === 9 && new Set(c.AUTHORITY_HINT_IDS).size === 9, j(c.AUTHORITY_HINT_IDS));
  const gp = /^HKLM:\\SOFTWARE\\Policies\\Microsoft\\[A-Za-z0-9 \\-]+$/;
  const mdm = /^HKLM:\\(SOFTWARE\\Microsoft\\PolicyManager\\current\\device\\[A-Za-z0-9_]+|SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\Mdm\\[A-Za-z]+Profile)$/;
  check('every Group Policy path is under HKLM\\SOFTWARE\\Policies', H.every((h) => gp.test(h.policy.path)), j(H.map((h) => h.policy.path)));
  check('every MDM path is PolicyManager\\current\\device or the firewall\'s MDM store', H.every((h) => mdm.test(h.mdm.path)), j(H.map((h) => h.mdm.path)));
  check('every value name is a plain word', H.every((h) => /^[A-Za-z0-9_]{1,64}$/.test(h.policy.name) && /^[A-Za-z0-9_]{1,64}$/.test(h.mdm.name)));
  const sp = c.psSpecLines();
  check('psSpecLines renders one authority line per hint, with nothing PowerShell would expand', sp.authority.split('\n').length === H.length && !/[`$"]/.test(sp.authority));
  const signed = w.buildSignedWindowsScript('0.128.0');
  check('the signed script holds every authority line exactly as psSpecLines renders it', signed.includes(`    foreach ($a in @(\n${sp.authority}\n    )) {`));
  const fn = /function Get-Rem0tePalPresent[\s\S]*?\n}\n/.exec(signed)?.[0] ?? '';
  check('Get-Rem0tePalPresent reads presence only: no value, no GetValue, four answers', fn.length > 0 && !/\.Value\b|GetValue|ToString|Write-|Out-File|Set-/.test(fn)
    && [...fn.matchAll(/return '([a-z]+)'/g)].map((m) => m[1]).join(',') === 'nokey,unreadable,absent,set', fn);
  check('Get-Rem0tePalPresent is called only by the authority loop (two calls)', (signed.match(/Get-Rem0tePalPresent \$a\[/g) ?? []).length === 2 && (signed.match(/Get-Rem0tePalPresent\b/g) ?? []).length === 3);
  check('the tamper source is read as a short word through Get-Rem0tePalMatch', /\$tps = Get-Rem0tePalMatch \(Get-MpComputerStatus -ErrorAction Stop\)\.TamperProtectionSource '\^\[A-Za-z0-9 \]\{1,32\}\$' 32/.test(signed));
  check('the palette guard still accepts the block', (() => { try { w.assertPaletteBlockSafe?.(signed); return true; } catch { return false; } })());
  check('TAMPER_SOURCES is closed and ends in other', c.TAMPER_SOURCES.at(-1) === 'other' && c.TAMPER_SOURCES.includes('Intune') && c.TAMPER_SOURCES.includes('ATP'));
}

// ── The sanitiser ───────────────────────────────────────────────────────────
const S = (r) => c.sanitizeResult('security_baseline', r);
{
  const hostile = S({ authority: { read: true, tamperSource: 'C:\\evil path', hints: { firewallPublic: { policyState: 'set', mdmState: 'S-1-5-21', value: 'SECRET' }, madeUp: { policyState: 'set' } }, extra: 'x' }, registry: {} });
  const t = j(hostile);
  check('sanitiser: authority hints are the closed list, unknown ones dropped', j(Object.keys(hostile.authority.hints)) === j(c.AUTHORITY_HINT_IDS) && !/madeUp|SECRET|S-1-5|extra/.test(t), t);
  check('sanitiser: a state outside the closed list is unreadable, never set', hostile.authority.hints.firewallPublic.policyState === 'set' && hostile.authority.hints.firewallPublic.mdmState === 'unreadable');
  check('sanitiser: a missing hint is unreadable', hostile.authority.hints.vbs.policyState === 'unreadable' && hostile.authority.hints.vbs.mdmState === 'unreadable');
  check('sanitiser: an unknown tamper source is "other"', hostile.authority.tamperSource === 'other');
  const old = S({ registry: {} });
  check('sanitiser: an agent before 0.128 sends no authority → read false', old.authority.read === false && old.authority.tamperSource === null);
  check('sanitiser: a known tamper source is kept', S({ authority: { read: true, tamperSource: 'Intune', hints: {} } }).authority.tamperSource === 'Intune');
}

// ── Declarations ────────────────────────────────────────────────────────────
{
  const settable = K.CONTROLS.filter((x) => x.platform === 'windows' && x.desired);
  check('every settable Windows control declares how another authority is detected', settable.length === 28 && settable.every((x) => x.authority), j(settable.filter((x) => !x.authority).map((x) => x.id)));
  // 0.145 (sec.posix-authority, §137): every settable macOS and Linux control declares one too, from the agents' presence facts.
  const posixSettable = K.CONTROLS.filter((x) => x.platform !== 'windows' && x.desired);
  check('every settable macOS and Linux control declares one (0.145), and no other control does', posixSettable.length === 11 && posixSettable.every((x) => x.authority)
    && K.CONTROLS.filter((x) => x.authority).length === settable.length + posixSettable.length);
  const regIds = new Set(c.REG_VALUES.filter((s) => s.policy || s.mdm).map((s) => s.id));
  const ok = settable.every((x) => x.authority.sources.every((s) => ('reg' in s ? regIds.has(s.reg) : 'defender' in s ? c.DEFENDER_HINT_IDS.includes(s.defender) : 'hint' in s ? c.AUTHORITY_HINT_IDS.includes(s.hint) : s.tamper === true)));
  check('every source names a registry spec with a policy location, a Defender hint, an authority hint, or the tamper source', ok);
  check('a control with no source says why', settable.filter((x) => x.authority.sources.length === 0).every((x) => typeof x.authority.undetectable === 'string' && x.authority.undetectable.length > 20));
  check('AUTHORITIES has no "rem0te": Rem0te sets nothing', !K.AUTHORITIES.includes('rem0te') && K.AUTHORITIES.at(-1) === 'unknown' && K.AUTHORITIES[0] === 'none');
  check('EXTERNAL_AUTHORITIES is the four, never none or unknown', j(K.EXTERNAL_AUTHORITIES) === j(['group_policy', 'mdm', 'configmgr', 'defender_portal']));
}

// ── detectAuthority ─────────────────────────────────────────────────────────
const allHints = (over = {}) => Object.fromEntries(c.AUTHORITY_HINT_IDS.map((id) => [id, { policyState: 'nokey', mdmState: 'nokey', ...(over[id] ?? {}) }]));
const R = (over = {}, extra = {}) => ({ authority: { read: true, hints: allHints(over), tamperSource: 'UI' }, ...extra });
{
  const D = K.detectAuthority;
  const fw = { sources: [{ hint: 'firewallPublic' }] };
  check('nothing present, everything read → none', D(fw, R()) === 'none');
  check('the Group Policy value present → group_policy', D(fw, R({ firewallPublic: { policyState: 'set' } })) === 'group_policy');
  check('the MDM value present → mdm', D(fw, R({ firewallPublic: { mdmState: 'set' } })) === 'mdm');
  check('both present → mdm (the priority order)', D(fw, R({ firewallPublic: { policyState: 'set', mdmState: 'set' } })) === 'mdm');
  check('a value present beats an unreadable one', D(fw, R({ firewallPublic: { policyState: 'set', mdmState: 'unreadable' } })) === 'group_policy');
  check('one location unreadable, nothing present → unknown, never none', D(fw, R({ firewallPublic: { mdmState: 'unreadable' } })) === 'unknown');
  check('absent and nokey both read as not present', D(fw, R({ firewallPublic: { policyState: 'absent' } })) === 'none');
  check('an agent before 0.128 (no authority section) → unknown', D(fw, { registry: {} }) === 'unknown' && D(fw, S({ registry: {} })) === 'unknown');
  check('a result too large to keep → unknown', D(fw, { ...R({ firewallPublic: { policyState: 'set' } }), tooLarge: true }) === 'unknown');
  check('nothing at all → unknown', D(fw, null) === 'unknown' && D(fw, 'x') === 'unknown');
  const uac = K.CONTROLS.find((x) => x.id === 'win.uac.enabled').authority;
  check('a control with an undetectable path: nothing present → unknown', D(uac, { registry: { uacEnableLua: { state: 'set', mdmState: 'absent' } } }) === 'unknown');
  check('…but a present MDM value still names MDM', D(uac, { registry: { uacEnableLua: { state: 'set', mdmState: 'set' } } }) === 'mdm');
  const rdp = K.CONTROLS.find((x) => x.id === 'win.rdp.nla').authority;
  check('registry source: Group Policy value present → group_policy', D(rdp, { registry: { rdpUserAuthentication: { state: 'set', policyState: 'set' } } }) === 'group_policy');
  check('registry source: missing entry → unknown', D(rdp, { registry: {} }) === 'unknown');
  const asr = K.CONTROLS.find((x) => x.id === 'win.defender.asr').authority;
  check('Defender source: read false → unknown', D(asr, { defender: { read: false, hints: {} } }) === 'unknown');
  check('Defender source: MDM hint set → mdm', D(asr, { defender: { read: true, hints: { asr: { policyState: 'absent', mdmState: 'set' } } } }) === 'mdm');
  const tamper = K.CONTROLS.find((x) => x.id === 'win.defender.tamper').authority;
  const T = (src) => D(tamper, { authority: { read: true, hints: {}, tamperSource: src } });
  check('tamper source: UI and Signatures → none; Intune → mdm; ATP → defender_portal; ConfigMgr → configmgr; other, Unknown and null → unknown',
    T('UI') === 'none' && T('Signatures') === 'none' && T('Intune') === 'mdm' && T('ATP') === 'defender_portal' && T('ConfigMgr') === 'configmgr' && T('other') === 'unknown' && T('Unknown') === 'unknown' && T(null) === 'unknown');
  const sb = K.CONTROLS.find((x) => x.id === 'win.secureboot.enabled').authority;
  check('a control with no source is always unknown', D(sb, R()) === 'unknown');
  const fwc = K.CONTROLS.find((x) => x.id === 'win.firewall.profile.public');
  check('effectiveAuthority: fresh is kept, stale is unknown, garbage is unknown, a missing time is unknown',
    K.effectiveAuthority(fwc, 'group_policy', NOW - DAY, NOW) === 'group_policy' && K.effectiveAuthority(fwc, 'group_policy', NOW - 30 * DAY, NOW) === 'unknown'
      && K.effectiveAuthority(fwc, 'rem0te', NOW, NOW) === 'unknown' && K.effectiveAuthority(fwc, null, NOW, NOW) === 'unknown' && K.effectiveAuthority(fwc, 'mdm', null, NOW) === 'unknown');
}

// ── A revision's authority ──────────────────────────────────────────────────
const FW = 'win.firewall.profile.public', UAC = 'win.uac.enabled';
{
  const base = { schema: 1, settings: [{ control: FW, value: 'required' }, { control: UAC, value: 'required' }] };
  const a = P.parseRevision(base);
  const b = P.parseRevision({ schema: 1, settings: [{ control: FW, value: 'required', authority: 'external_audit' }, { control: UAC, value: 'required' }] });
  check('the default authority is not stored: a 0.127 document and the same with external_audit have one digest', a.ok && b.ok && P.digestOf(a.doc) === P.digestOf(b.doc) && !('authority' in b.doc.settings[0]));
  check('…and that digest is the 0.127 canonical form (no authority key anywhere)', !JSON.stringify(a.doc).includes('authority'));
  const r = P.parseRevision({ schema: 1, settings: [{ control: FW, value: 'required', authority: 'external_ignore' }] });
  check('another authority is kept and changes the digest', r.ok && r.doc.settings[0].authority === 'external_ignore' && P.digestOf(r.doc) !== P.digestOf(P.parseRevision({ schema: 1, settings: [{ control: FW, value: 'required' }] }).doc));
  check('rem0te is kept', P.parseRevision({ schema: 1, settings: [{ control: FW, value: 'required', authority: 'rem0te' }] }).doc.settings[0].authority === 'rem0te');
  const bad = (x) => { const q = P.parseRevision({ schema: 1, settings: [{ control: FW, value: 'required', authority: x }] }); return q.ok ? 'ok' : q.problem; };
  check('an authority outside the three is refused, never repaired', bad('gpo') === 'bad_authority' && bad(true) === 'bad_authority' && bad(null) === 'bad_authority' && bad('Rem0te') === 'bad_authority');
  check('AUTHORITY_SETTINGS is the three, external_audit the default', j(P.AUTHORITY_SETTINGS) === j(['rem0te', 'external_audit', 'external_ignore']) && P.DEFAULT_AUTHORITY === 'external_audit');
}

// ── Precedence with authority ───────────────────────────────────────────────
{
  const dev = { id: 'e1', tenantId: 't', customerId: 'c1', siteId: null, groupIds: new Set(), os: 'windows', deviceType: 'workstation' };
  const pol = (id, settings, customerId = 'c1') => ({ id, name: id, customerId, revision: 1, digest: 'x', settings });
  const asg = (id, policyId, scopeKind = 'customer') => ({ id, policyId, customerId: 'c1', scopeKind, siteId: null, groupId: null, endpointId: null, value: scopeKind === 'os' ? 'windows' : null, exclude: false });
  const e = P.effectivePolicy(dev, [pol('A', [{ control: FW, value: 'required' }]), pol('B', [{ control: FW, value: 'required', authority: 'external_ignore' }])], [asg('a1', 'A'), asg('a2', 'B')]);
  const s = e.settings.find((x) => x.controlId === FW);
  check('the same value under a different authority at one level is a conflict, with no value and no authority', s.state === 'conflict' && s.value === null && s.authority === null);
  check('…and the reason says which authority each says', /audit another authority/.test(s.reason) && /ignore it where another authority manages it/.test(s.reason), s.reason);
  const e2 = P.effectivePolicy(dev, [pol('A', [{ control: FW, value: 'required' }]), pol('B', [{ control: FW, value: 'required', authority: 'rem0te' }])], [asg('a1', 'A'), asg('a2', 'B', 'os')]);
  check('a more specific assignment decides the authority too', (() => { const x = e2.settings.find((y) => y.controlId === FW); return x.state === 'set' && x.authority === 'rem0te'; })());
  const e3 = P.effectivePolicy(dev, [pol('A', [{ control: FW, value: 'required' }])], [asg('a1', 'A')]);
  check('no authority in the document is external_audit', e3.settings[0].authority === 'external_audit' && e3.settings[0].candidates[0].authority === 'external_audit');
}

// ── authorityCompliance ─────────────────────────────────────────────────────
{
  const A = P.authorityCompliance;
  const set = (authority, value = 'required') => ({ state: 'set', value, authority });
  check('external_audit, no other authority: the judgement unchanged', ['compliant', 'not_compliant', 'unknown', 'excepted', 'not_applicable'].every((b) => j(A(b, set('external_audit'), 'none')) === j({ compliance: b, authority: 'none', external: false, conflict: null })));
  check('external_audit, Group Policy, passing: compliant and shown as managed, no conflict', j(A('compliant', set('external_audit'), 'group_policy')) === j({ compliance: 'compliant', authority: 'group_policy', external: true, conflict: null }));
  check('external_audit, Group Policy, failing: not compliant and a value conflict', (() => { const r = A('not_compliant', set('external_audit'), 'group_policy'); return r.compliance === 'not_compliant' && r.conflict === 'value'; })());
  check('rem0te, MDM: judged as usual and an authority conflict, passing or failing', A('compliant', set('rem0te'), 'mdm').conflict === 'authority' && A('compliant', set('rem0te'), 'mdm').compliance === 'compliant' && A('not_compliant', set('rem0te'), 'mdm').conflict === 'authority');
  check('rem0te, none or unknown: no conflict', A('compliant', set('rem0te'), 'none').conflict === null && A('compliant', set('rem0te'), 'unknown').conflict === null);
  const ext = ['group_policy', 'mdm', 'configmgr', 'defender_portal'];
  check('external_ignore under any other authority: external_ignored, whatever the finding', ext.every((a) => ['compliant', 'not_compliant', 'unknown', 'excepted', 'not_applicable'].every((b) => A(b, set('external_ignore'), a).compliance === 'external_ignored')));
  check('external_ignore, authority unknown: a pass or a failure is unknown, never compliant', A('compliant', set('external_ignore'), 'unknown').compliance === 'unknown' && A('not_compliant', set('external_ignore'), 'unknown').compliance === 'unknown' && A('compliant', set('external_ignore'), null).compliance === 'unknown');
  check('external_ignore, no other authority: judged as usual', A('compliant', set('external_ignore'), 'none').compliance === 'compliant' && A('not_compliant', set('external_ignore'), 'none').compliance === 'not_compliant');
  check('a conflict or Not required is never touched', A('conflict', { state: 'conflict', value: null, authority: null }, 'mdm').compliance === 'conflict' && A('not_required', set('external_ignore', 'not_required'), 'mdm').compliance === 'not_required');
  check('external_ignored never makes a device compliant', P.deviceCompliance(['external_ignored']) !== 'compliant' && P.deviceCompliance(['external_ignored', 'external_ignored']) !== 'compliant');
  check('…and does not hide a failure or an unknown next to it', P.deviceCompliance(['external_ignored', 'not_compliant']) === 'not_compliant' && P.deviceCompliance(['external_ignored', 'unknown']) === 'unknown' && P.deviceCompliance(['external_ignored', 'compliant']) === 'compliant');
  check('CONTROL_COMPLIANCE ends with external_ignored', P.CONTROL_COMPLIANCE.at(-1) === 'external_ignored');
}

// ── Drift ───────────────────────────────────────────────────────────────────
{
  const D = P.driftChange;
  check('the same state is no change', P.DRIFT_STATES.every((s) => !D(s, s)));
  check('a first state is a change, except not covered', D(null, 'compliant') && D(null, 'not_compliant') && !D(null, 'not_covered'));
  check('any different state is a change', D('compliant', 'not_compliant') && D('not_compliant', 'not_covered') && D('not_covered', 'compliant'));
  check('DRIFT_STATES is the device states then not_covered', j(P.DRIFT_STATES) === j([...P.DEVICE_COMPLIANCE, 'not_covered']));
}

// ── Migration 0119 agrees ───────────────────────────────────────────────────
{
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0119_security_authority_drift', 'migration.sql'), 'utf8');
  const listOf = (re) => [...(re.exec(sql)?.[1] ?? '').matchAll(/'([a-z0-9_]+)'/g)].map((m) => m[1]);
  check('0119: the authority CHECK is AUTHORITIES, in order', j(listOf(/"EndpointSecurityFinding_authority_check"\s+CHECK \("authority" IN \(([^)]*)\)\)/)) === j(K.AUTHORITIES));
  check('0119: an existing finding starts unknown', /ADD COLUMN "authority" TEXT NOT NULL DEFAULT 'unknown'/.test(sql));
  check('0119: both drift CHECKs are DRIFT_STATES, in order', j(listOf(/"SecurityPolicyDrift_to_check" CHECK \("toState" IN \(([^)]*)\)\)/)) === j(P.DRIFT_STATES)
    && j(listOf(/"SecurityPolicyDrift_from_check" CHECK \("fromState" IS NULL OR "fromState" IN \(([^)]*)\)\)/)) === j(P.DRIFT_STATES));
  check('0119: a row is a change, chained, and never first as not covered', /"fromState" IS DISTINCT FROM "toState"/.test(sql) && /\("previousId" IS NULL\) = \("fromState" IS NULL\)/.test(sql) && /"fromState" IS NOT NULL OR "toState" <> 'not_covered'/.test(sql));
  check('0119: same business, same policy, never updated, forgotten on a move',
    /security_policy_drift_same_business BEFORE INSERT ON "SecurityPolicyDrift"/.test(sql) && /security_policy_drift_same_policy BEFORE INSERT/.test(sql)
      && /BEFORE UPDATE ON "SecurityPolicyDrift"/.test(sql) && /AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"/.test(sql));
}

// ── The collector under pwsh (optional) ─────────────────────────────────────
const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the collector is not executed)');
else {
  const signed = w.buildSignedWindowsScript('0.128.0');
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  const pal = hb.slice(hb.indexOf(`\n${w.PALETTE_BLOCK_START}`) + 1, hb.indexOf(`\n${w.SNAPSHOT_BLOCK_START}`) + 1);
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-psauth-'));
  const H = Object.fromEntries(c.AUTHORITY_HINTS.map((h) => [h.id, h]));
  const put = (m, path, name, value) => { (m[path] ??= {})[name] = value; };
  // managed: the firewall by Group Policy, realtime by MDM, BitLocker's policy key unreadable, Intune tamper.
  const managed = {};
  put(managed, H.firewallPublic.policy.path, 'EnableFirewall', 1);
  put(managed, H.firewallPublic.policy.path, 'SecretOtherValue', 'SECRET-CONTENT');
  put(managed, H.defenderRealtime.mdm.path, 'AllowRealtimeMonitoring', 1);
  managed[H.bitlockerOs.policy.path] = 'THROW';
  // empty: nothing anywhere.
  const worlds = { managed: { reg: managed, tamper: 'Intune' }, empty: { reg: {}, tamper: 'UI' }, nodefender: { reg: {}, tamper: null } };
  const R2 = {};
  for (const [name, x] of Object.entries(worlds)) {
    writeFileSync(join(dir, `reg-${name}.json`), JSON.stringify(x.reg));
    writeFileSync(join(dir, 'run.ps1'), `
$ErrorActionPreference = 'Continue'
$regWorld = Get-Content -Raw '${join(dir, `reg-${name}.json`)}' | ConvertFrom-Json -AsHashtable
function Test-Path { param($LiteralPath, $Path, $PathType) return $regWorld.ContainsKey([string]$LiteralPath) }
function Get-ItemProperty { param($LiteralPath, $ErrorAction) $v = $regWorld[[string]$LiteralPath]; if ($v -is [string]) { throw 'Requested registry access is not allowed.' }; [pscustomobject]$v }
function Get-SmbServerConfiguration { param($ErrorAction) throw 'not here' }
function Get-CimInstance { param($ClassName, $Namespace, $Filter, $ErrorAction) throw 'not here' }
function Get-LocalUser { param($ErrorAction) @() }
function Get-Process { param($Name, [switch]$IncludeUserName, $ErrorAction) @() }
function Get-NetTCPConnection { param($State, $ErrorAction) @() }
${x.tamper ? `function Get-MpComputerStatus { param($ErrorAction) [pscustomobject]@{ TamperProtectionSource = '${x.tamper}'; IsTamperProtected = $true } }` : ''}
${pal}
Get-Rem0tePalBaseline | ConvertTo-Json -Depth 10 -Compress
`);
    const rr = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000 });
    if (rr.status !== 0) failures.push(`pwsh ${name}: ${rr.stderr}`);
    try { R2[name] = JSON.parse(rr.stdout.trim().split('\n').at(-1)); } catch { failures.push(`pwsh ${name}: no JSON — ${rr.stdout.slice(-400)} ${rr.stderr.slice(-400)}`); }
  }
  rmSync(dir, { recursive: true, force: true });
  if (R2.managed && R2.empty && R2.nodefender) {
    const m = S(R2.managed), e = S(R2.empty), n = S(R2.nodefender);
    check('pwsh: the raw output never carries a value\'s content', !/SECRET-CONTENT/.test(JSON.stringify(R2.managed)));
    check('pwsh managed: firewall Group Policy set, MDM nokey', m.authority.hints.firewallPublic.policyState === 'set' && m.authority.hints.firewallPublic.mdmState === 'nokey', j(m.authority.hints.firewallPublic));
    check('pwsh managed: realtime MDM set', m.authority.hints.defenderRealtime.mdmState === 'set');
    check('pwsh managed: BitLocker\'s unreadable policy key is unreadable', m.authority.hints.bitlockerOs.policyState === 'unreadable');
    check('pwsh managed: the tamper source arrives', m.authority.read === true && m.authority.tamperSource === 'Intune');
    const auth = (id, r) => K.detectAuthority(K.CONTROLS.find((x) => x.id === id).authority, r);
    check('pwsh managed → server: firewall Group Policy, realtime MDM, BitLocker unknown, tamper MDM',
      auth('win.firewall.profile.public', m) === 'group_policy' && auth('win.defender.realtime', m) === 'mdm' && auth('win.bitlocker.os_volume', m) === 'unknown' && auth('win.defender.tamper', m) === 'mdm');
    check('pwsh empty → server: nothing present reads as none for the hint controls', ['win.firewall.profile.public', 'win.defender.realtime', 'win.bitlocker.os_volume', 'win.vbs.running', 'win.powershell.module_logging'].every((id) => auth(id, e) === 'none') && auth('win.defender.tamper', e) === 'none');
    check('pwsh no Defender → server: tamper source unknown', n.authority.tamperSource === null && auth('win.defender.tamper', n) === 'unknown');
    check('pwsh: every hint has a closed state', [m, e, n].every((r) => Object.values(r.authority.hints).every((h) => ['set', 'absent', 'nokey', 'unreadable'].includes(h.policyState) && ['set', 'absent', 'nokey', 'unreadable'].includes(h.mdmState))));
  }
}

if (failures.length) { for (const f of failures) console.log(`  ✗ ${f}`); console.log(`unit-security-authority: ${passed} passed, ${failures.length} failed`); process.exit(1); }
console.log(`✓ unit-security-authority: ${passed} passed`);
