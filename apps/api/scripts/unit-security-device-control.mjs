#!/usr/bin/env node
// Tests for device-control reporting (0.243, sec.device-control, §239), run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-device-control.mjs
//
// Pure parts: the closed lists (the removable-storage classes and values,
// AppLocker's collections and modes) agree between the catalog, the agent's
// spec lines and the signed script; the sanitiser keeps exactly the listed
// readings and drops anything a rule could carry (a path, a publisher, a
// hash, a user); the report's words, and the two controls' rule that unknown
// is never mapped to allowed or blocked: an agent before 0.243, an unread
// value, an unread AppLocker policy, an unknown mode and an unread Code
// Integrity state are unknown unless a denial or an enforcement was read.
// Then the build-time palette guard: a write (Set-, New-, Remove-, a
// registry write, Set-AppLockerPolicy) inserted in the function is refused.
// With pwsh (on PATH, or PWSH=/path/to/pwsh): the whole signed installer and
// its heartbeat parse with the PowerShell Parser API with no error, and the
// agent's own Get-Rem0tePalDeviceControl runs against stub registry,
// AppLocker, service and CIM reads in four worlds — locked down, open,
// unreadable and partial — checking what it reports, that it asks only for
// the listed values, that no rule content leaves it and that nothing it
// calls writes.
//
// SIMULATED: stubs stand in for Windows. Nothing here has run on a real
// Windows computer (sec.device-control-windows-validation).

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
const fsvc = dist('security-center', 'security-findings.service.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = JSON.stringify;
const AT = '2026-12-20T12:00:00.000Z';
const IDS = ['win.removable_storage.write_denied', 'win.app_control.enforced'];
const S = (deviceControl) => c.sanitizeResult('security_baseline', deviceControl === undefined ? {} : { deviceControl });
const judge = (result) => Object.fromEntries(IDS.map((id) => [id, k.controlById(id).judge(result, AT)]));
const st = (jj) => Object.fromEntries(Object.entries(jj).map(([id, v]) => [id, v.status]));
const set = (value) => ({ state: 'set', value });
const ABSENT = { state: 'absent' }, NOKEY = { state: 'nokey' }, UNREAD = { state: 'unreadable' };
/** Every listed value not set (absent or no key), the USB driver enabled: nothing denies anything. */
const openRs = (over = {}) => ({ ...Object.fromEntries(c.DEVICE_CONTROL_VALUE_IDS.map((id) => [id, NOKEY])), usbstorStart: set(3), ...over });
const dc = (over = {}) => ({
  removableStorage: openRs(),
  appLocker: { read: true, collections: [{ type: 'Exe', mode: 'NotConfigured', rules: 0 }, { type: 'Script', mode: 'NotConfigured', rules: 0 }], error: null },
  appIdService: { read: true, status: 'Stopped', startType: 'Manual', error: null },
  codeIntegrity: { read: true, kernel: 2, usermode: 0, error: null },
  ...over,
});

// ── Closed lists ────────────────────────────────────────────────────────────
{
  check('the five classes, by the GUIDs RemovableStorage.admx uses, with the rights it can deny',
    j(c.DC_CLASSES.map((x) => [x.id, x.guid, x.access])) === j([
      ['removableDisks', '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', ['read', 'write', 'execute']],
      ['cdDvd', '{53f56308-b6bf-11d0-94f2-00a0c91efb8b}', ['read', 'write', 'execute']],
      ['wpd', '{6AC27878-A6FA-4155-BA85-F98F491D4F33}', ['read', 'write']],
      ['tape', '{53f5630b-b6bf-11d0-94f2-00a0c91efb8b}', ['read', 'write', 'execute']],
      ['floppy', '{53f56311-b6bf-11d0-94f2-00a0c91efb8b}', ['read', 'write', 'execute']],
    ]));
  check('seventeen values: Deny_All, fourteen Deny_*, the MDM Storage policy and USBSTOR Start; all under HKLM',
    c.DEVICE_CONTROL_VALUES.length === 17 && c.DEVICE_CONTROL_VALUES[0].name === 'Deny_All' && c.DEVICE_CONTROL_VALUES.every((v) => v.path.startsWith('HKLM:\\'))
      && c.DEVICE_CONTROL_VALUES.filter((v) => /^Deny_(Read|Write|Execute)$/.test(v.name)).length === 14
      && c.DEVICE_CONTROL_VALUES.some((v) => v.id === 'usbstorStart' && v.path === 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR' && v.name === 'Start')
      && c.DEVICE_CONTROL_VALUES.some((v) => v.id === 'mdmRemovableDiskDenyWrite' && /PolicyManager\\current\\device\\Storage$/.test(v.path) && v.name === 'RemovableDiskDenyWriteAccess'));
  check('0.313 sources: six machine values (the second WPD key, the Custom Classes switches, Defender device control), all under HKLM, the two lists under Custom',
    j(c.DEVICE_CONTROL_SOURCE_VALUES.map((v) => [v.id, v.name])) === j([['wpdSecondRead', 'Deny_Read'], ['wpdSecondWrite', 'Deny_Write'], ['customDenyRead', 'Deny_Read'], ['customDenyWrite', 'Deny_Write'], ['defenderDcEnabled', 'DeviceControlEnabled'], ['defenderDcDefault', 'DefaultEnforcement']])
      && c.DEVICE_CONTROL_SOURCE_VALUES.every((v) => v.path.startsWith('HKLM:\\')) && c.DEVICE_CONTROL_SOURCE_VALUES[0].path.endsWith('{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}')
      && c.DEVICE_CONTROL_SOURCE_VALUES[4].path === 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager'
      && c.DC_CUSTOM_LISTS.denyWrite === `${c.DC_RS_ROOT}\\Custom\\Deny_Write\\List` && c.DC_PER_USER_MAX === 20 && c.DEVICE_CONTROL_SOURCES_MIN_AGENT === '0.313.0');
  check('AppLocker: five collections, three modes; the 0.243 heartbeat', j(c.APPLOCKER_COLLECTIONS) === j(['Exe', 'Msi', 'Script', 'Dll', 'Appx']) && j(c.APPLOCKER_MODES) === j(['NotConfigured', 'AuditOnly', 'Enabled']) && c.DEVICE_CONTROL_MIN_AGENT === '0.243.0');
  const sp = c.psSpecLines();
  check('psSpecLines renders one device-control line per value, with nothing PowerShell would expand', sp.deviceControl.split('\n').length === 17 && !/[`$"]/.test(sp.deviceControl));
  const signed = w.buildSignedWindowsScript('0.243.0');
  check('the signed script holds every device-control line exactly as psSpecLines renders it', signed.includes(`    foreach ($s in @(\n${sp.deviceControl}\n    )) {\n        $rs[$s[0]] = Get-Rem0tePalReg $s[1] $s[2]`));
  check('0.313: the signed script holds every source line exactly as psSpecLines renders it, and both lists', sp.deviceControlSources.split('\n').length === 6 && !/[`$"]/.test(sp.deviceControlSources)
    && signed.includes(`    foreach ($s in @(\n${sp.deviceControlSources}\n    )) {\n        $more[$s[0]] = Get-Rem0tePalReg $s[1] $s[2]`)
    && signed.includes(`denyRead = (Get-Rem0tePalGuidList '${c.DC_CUSTOM_LISTS.denyRead}')`) && signed.includes(`denyWrite = (Get-Rem0tePalGuidList '${c.DC_CUSTOM_LISTS.denyWrite}')`));
  check('the two controls: security_baseline, baseline_v1, settable (audit mode), low, never critical, no authority claimed',
    IDS.every((id) => { const x = k.controlById(id); return x && x.platform === 'windows' && x.key === 'security_baseline' && x.method === 'baseline_v1' && x.desired === 'state' && x.severity === 'low' && !x.critical && x.authority && x.authority.sources.length === 0 && typeof x.authority.undetectable === 'string'; })
      && k.controlById(IDS[0]).category === 'hardening' && k.controlById(IDS[1]).category === 'application');
  check('the fixes say Rem0te does not change the setting', IDS.every((id) => /Rem0te reports this setting and does not change it\./.test(k.controlById(id).fix)));
  check('the catalog entry names the device-control read and still says simulated only', /reports device control, reading only/.test(c.catalogEntry('security_baseline').description) && c.catalogEntry('security_baseline').evidence === 'simulated_only');
  check('a policy may name both (settableControls)', (() => { const p = dist('security-center', 'policies.js'); const ids = p.settableControls().map((x) => x.id); return IDS.every((id) => ids.includes(id)); })());
}

// ── The sanitiser ───────────────────────────────────────────────────────────
{
  const none = S(undefined).deviceControl;
  check('an agent before 0.243 sends none: reported false, every reading unreadable (never absent), nothing read',
    none.reported === false && Object.values(none.removableStorage).every((x) => x.state === 'unreadable') && none.appLocker.read === false && none.appIdService.read === false && none.codeIntegrity.read === false);
  const hostile = S({
    removableStorage: { ...openRs({ denyAll: set('1; Remove-Item'), removableDisksWrite: set(1), cdDvdRead: { state: 'maybe', value: 1 } }), extra: set(1), 'HKLM:\\SOFTWARE\\Evil': set(1) },
    appLocker: { read: true, error: null, rules: [{ path: 'C:\\SECRET-PATH\\*' }],
      collections: [
        { type: 'Exe', mode: 'Enabled', rules: 3, path: 'C:\\SECRET-PATH\\app.exe', publisher: 'O=SECRET-PUBLISHER', hash: 'SECRET-HASH', user: 'S-1-5-21-SECRET' },
        { type: 'Exe', mode: 'AuditOnly', rules: 1 },
        { type: 'Driver', mode: 'Enabled', rules: 1 },
        { type: 'Script', mode: 'Blocking', rules: -4 },
        'a string', null,
      ] },
    appIdService: { read: true, status: 'Hacked', startType: 'Automatic', binaryPath: 'C:\\SECRET-PATH\\svc.exe' },
    codeIntegrity: { read: true, kernel: 7, usermode: '2', policies: ['SECRET-POLICY'] },
    secret: 'SECRET-TOP',
  }).deviceControl;
  const t = j(hostile);
  check('sanitiser: no path, publisher, hash, user, policy name or unlisted value reaches the result', !/SECRET|Evil|extra|Driver|binaryPath/.test(t), t);
  check('sanitiser: exactly the seventeen readings, in order', j(Object.keys(hostile.removableStorage)) === j(c.DEVICE_CONTROL_VALUE_IDS));
  check('sanitiser: a non-number value or an unlisted state is unreadable or null, never a denial', hostile.removableStorage.denyAll.value === null && hostile.removableStorage.cdDvdRead.state === 'unreadable' && hostile.removableStorage.removableDisksWrite.value === 1);
  check('sanitiser: one row per listed collection (the first), a listed mode or null, a count or null', j(hostile.appLocker.collections) === j([{ type: 'Exe', mode: 'Enabled', rules: 3 }, { type: 'Script', mode: null, rules: null }]), j(hostile.appLocker.collections));
  check('sanitiser: a service state outside the list is Unknown; Code Integrity 0–2 or null', hostile.appIdService.status === 'Unknown' && hostile.codeIntegrity.kernel === null && hostile.codeIntegrity.usermode === 2);
  const unread = S({ appLocker: { read: false, collections: [{ type: 'Exe', mode: 'Enabled', rules: 1 }], error: 'Access is denied.' } }).deviceControl;
  check('sanitiser: an unread AppLocker policy keeps no collections, only its error', unread.appLocker.read === false && unread.appLocker.collections.length === 0 && unread.appLocker.error === 'Access is denied.');
  check('sanitised: the whole result fits the cap', c.capResult(S(dc()), c.resultCapFor('security_baseline')).truncated === false);
  // 0.313 (sec.device-control-sources).
  check('0.313 sanitiser: an agent before 0.313 sends no sources: reported false, nothing else', j(S(dc()).deviceControl.sources) === j({ reported: false }) && j(S(undefined).deviceControl.sources) === j({ reported: false }));
  const G = '{53F5630D-B6BF-11D0-94F2-00A0C91EFB8B}';
  const hs = S(dc({ sources: {
    values: { wpdSecondWrite: set(1), customDenyWrite: set('1; x'), defenderDcEnabled: set(1), extra: set(1) },
    customLists: { denyWrite: { state: 'set', guids: [G.toLowerCase(), 'C:\\SECRET-PATH', '{not-a-guid}', G, 42] }, denyRead: { state: 'odd', guids: [G] }, other: { state: 'set', guids: [G] } },
    perUser: { read: true, accounts: 99, unreadable: -3, denyAll: 1, diskWrite: 2, denied: 2, error: null, sids: ['S-1-5-21-1-2-3-SECRET'], names: ['SECRET-USER'] },
    secret: 'SECRET-TOP',
  } })).deviceControl.sources;
  check('0.313 sanitiser: only the six values, the two lists as unique upper-case class GUIDs, the per-user counts clamped; no SID, name or path',
    hs.reported === true && j(Object.keys(hs.values)) === j(c.DEVICE_CONTROL_SOURCE_VALUES.map((v) => v.id)) && hs.values.customDenyWrite.value === null && hs.values.wpdSecondWrite.value === 1
      && j(hs.customLists.denyWrite) === j({ state: 'set', guids: [G] }) && j(hs.customLists.denyRead) === j({ state: 'unreadable', guids: [] }) && !('other' in hs.customLists)
      && hs.perUser.accounts <= 20 && hs.perUser.unreadable === 0 && hs.perUser.denied === 2 && !/SECRET|S-1-5-21|sids|names/.test(j(hs)), j(hs));

}

// ── The report and the rule: unknown is never allowed or blocked ────────────
{
  check('dcState: 1 denied, 0 not denied, absent/nokey not set, unreadable or no number unknown',
    k.dcState(set(1)) === 'denied' && k.dcState(set(0)) === 'not_denied' && k.dcState(ABSENT) === 'not_set' && k.dcState(NOKEY) === 'not_set'
      && k.dcState(UNREAD) === 'unknown' && k.dcState({ state: 'set', value: null }) === 'unknown' && k.dcState(undefined) === 'unknown' && k.dcState('set') === 'unknown');
  check('usbDriverState: 4 disabled, 0–3 enabled, no key not registered, an absent Start or anything else unknown',
    k.usbDriverState(set(4)) === 'disabled' && k.usbDriverState(set(3)) === 'enabled' && k.usbDriverState(NOKEY) === 'not_registered'
      && k.usbDriverState(ABSENT) === 'unknown' && k.usbDriverState(UNREAD) === 'unknown' && k.usbDriverState(set(9)) === 'unknown');
  const old = k.deviceControlReport(S(undefined));
  check('report: an agent before 0.243 is not reported, and every state is unknown',
    old.reported === false && old.removableStorage.denyAll === 'unknown' && old.removableStorage.classes.every((x) => Object.values(x.access).every((s) => s === 'unknown'))
      && old.removableStorage.usbStorageDriver === 'unknown' && old.applicationControl.codeIntegrity.usermode === 'unknown' && old.applicationControl.appIdService.running === null);
  check('report: a result too large to keep is not reported', k.deviceControlReport({ tooLarge: true, deviceControl: { reported: true } }).reported === false);
  const all = (r) => Object.values(st(judge(r)));
  check('unknown: an agent before 0.243, saying so', all(S(undefined)).every((s) => s === 'unknown') && IDS.every((id) => /older than 0\.243/.test(judge(S(undefined))[id].evidence)));
  check('unknown: a result too large to keep, raw input, null', [{ tooLarge: true }, null, {}, 'x', []].every((x) => all(x).every((s) => s === 'unknown')));

  // Removable storage.
  const rs = (over) => st(judge(S(dc({ removableStorage: openRs(over) }))))[IDS[0]];
  check('removable: nothing set and the driver enabled → fail, saying what is not read', rs({}) === 'fail' && /Defender for Endpoint device control and third-party tools are not read/.test(judge(S(dc()))[IDS[0]].evidence));
  check('removable: Deny_All 1 → pass', rs({ denyAll: set(1) }) === 'pass');
  check('removable: Removable Disks Deny_Write 1 → pass', rs({ removableDisksWrite: set(1) }) === 'pass');
  check('removable: the MDM Storage policy 1 → pass', rs({ mdmRemovableDiskDenyWrite: set(1) }) === 'pass');
  check('removable: USBSTOR disabled → pass, saying memory-card readers are not covered', rs({ usbstorStart: set(4) }) === 'pass' && /not covered/.test(judge(S(dc({ removableStorage: openRs({ usbstorStart: set(4) }) })))[IDS[0]].evidence));
  check('removable: denying only reading (or only CD/DVD) is not a write denial → fail', rs({ removableDisksRead: set(1), cdDvdWrite: set(1) }) === 'fail');
  check('removable: Deny_All set to 0 → not denied → fail', rs({ denyAll: set(0) }) === 'fail');
  for (const id of ['denyAll', 'removableDisksWrite', 'mdmRemovableDiskDenyWrite', 'usbstorStart']) {
    check(`unknown: ${id} unreadable and nothing denies → unknown, never fail or pass`, rs({ [id]: UNREAD }) === 'unknown');
  }
  check('unknown: USBSTOR with no Start value is unknown (not guessed)', rs({ usbstorStart: ABSENT }) === 'unknown');
  check('partial: a denial read beside an unreadable value still decides (pass)', rs({ denyAll: set(1), removableDisksWrite: UNREAD, usbstorStart: UNREAD }) === 'pass');
  check('removable: a USB driver that was never registered is not a denial → fail', rs({ usbstorStart: NOKEY }) === 'fail');
  check('removable: an unrelated class unreadable does not decide it', rs({ floppyRead: UNREAD }) === 'fail');
  // 0.313 (sec.device-control-sources): with the sources reported.
  const G2 = '{53F5630D-B6BF-11D0-94F2-00A0C91EFB8B}';
  const src = (over = {}) => ({
    values: { ...Object.fromEntries(c.DEVICE_CONTROL_SOURCE_VALUES.map((v) => [v.id, NOKEY])), ...(over.values ?? {}) },
    customLists: { denyRead: NOKEY, denyWrite: NOKEY, ...(over.customLists ?? {}) },
    perUser: { read: true, accounts: 2, unreadable: 0, denyAll: 0, diskWrite: 0, denied: 0, error: null, ...(over.perUser ?? {}) },
  });
  const rj = (over, rsOver = {}) => judge(S(dc({ removableStorage: openRs(rsOver), sources: src(over) })))[IDS[0]];
  check('0.313 removable: every source read and none denies → fail, saying each was read and only third-party tools are not',
    rj({}).status === 'fail' && /Custom Classes deny-write list does not name removable disks, and Defender for Endpoint device control is not turned on\. Third-party tools are not read\./.test(rj({}).evidence), rj({}).evidence);
  check('0.313 removable: Custom Classes deny-write on, its list naming the removable-disk class → pass',
    rj({ values: { customDenyWrite: set(1) }, customLists: { denyWrite: { state: 'set', guids: [G2] } } }).status === 'pass'
      && /Custom Classes deny-write policy lists the removable-disk class/.test(rj({ values: { customDenyWrite: set(1) }, customLists: { denyWrite: { state: 'set', guids: [G2] } } }).evidence));
  check('0.313 removable: Custom Classes deny-write on for other classes only → fail', rj({ values: { customDenyWrite: set(1) }, customLists: { denyWrite: { state: 'set', guids: ['{6AC27878-A6FA-4155-BA85-F98F491D4F33}'] } } }).status === 'fail');
  check('0.313 unknown: Custom Classes deny-write on but its list unreadable or missing → unknown, never fail',
    rj({ values: { customDenyWrite: set(1) }, customLists: { denyWrite: UNREAD } }).status === 'unknown' && rj({ values: { customDenyWrite: set(1) } }).status === 'unknown');
  check('0.313 unknown: the Custom Classes switch or Defender\'s value unreadable → unknown', rj({ values: { customDenyWrite: UNREAD } }).status === 'unknown' && rj({ values: { defenderDcEnabled: UNREAD } }).status === 'unknown');
  const def = rj({ values: { defenderDcEnabled: set(1), defenderDcDefault: set(2) } });
  check('0.313 unknown: Defender device control on (its rules unread) → unknown, never fail, saying so', def.status === 'unknown' && /Defender for Endpoint device control is turned on \(default enforcement: deny\)\. Its rules are not read/.test(def.evidence), def.evidence);
  check('0.313 removable: Defender device control set off (0) → still fail', rj({ values: { defenderDcEnabled: set(0) } }).status === 'fail');
  const pu = rj({ perUser: { accounts: 3, denied: 1, diskWrite: 1 } });
  check('0.313 removable: a per-user denial for some accounts is said, and is not a device-wide pass', pu.status === 'fail' && /A per-user policy denies it for 1 of 3 signed-in accounts; that covers only those accounts, not the device\./.test(pu.evidence), pu.evidence);
  check('0.313 removable: per-user policy unreadable is said', /signed-in accounts' own policy could not be read/.test(rj({ perUser: { read: false, error: 'x' } }).evidence));
  check('0.313 partial: a machine denial still decides beside unread sources (pass)', rj({ values: { customDenyWrite: UNREAD, defenderDcEnabled: UNREAD } }, { denyAll: set(1) }).status === 'pass');
  const rep = k.deviceControlReport(S(dc({ sources: src({ values: { wpdSecondRead: set(1), defenderDcEnabled: set(1), defenderDcDefault: set(1) }, perUser: { denied: 2 } }) })));
  check('0.313 report: the second WPD key, Defender (on, default allow) and the per-user counts in words; an older agent\'s sources are null',
    rep.sources?.wpdSecond.read === 'denied' && rep.sources.wpdSecond.write === 'not_set' && rep.sources.defender.enabled === 'on' && rep.sources.defender.defaultEnforcement === 'allow' && rep.sources.perUser.denied === 2
      && k.deviceControlReport(S(dc())).sources === null, j(rep.sources));


  // Application control.
  const ac = (over) => st(judge(S(dc(over))))[IDS[1]];
  const col = (type, mode, rules = 2) => ({ type, mode, rules });
  check('apps: AppLocker not configured, user-mode CI off → fail, in words', ac({}) === 'fail' && /AppLocker has no rule collection enforced; App Control user-mode code integrity is off/.test(judge(S(dc()))[IDS[1]].evidence));
  check('apps: AppLocker Exe enforced and Application Identity running → pass', ac({ appLocker: { read: true, collections: [col('Exe', 'Enabled')] }, appIdService: { read: true, status: 'Running', startType: 'Automatic' } }) === 'pass');
  check('apps: AppLocker enforced but Application Identity stopped → fail ("blocks nothing")', ac({ appLocker: { read: true, collections: [col('Exe', 'Enabled')] } }) === 'fail'
    && /Application Identity service is not running \(Stopped\), so it blocks nothing/.test(judge(S(dc({ appLocker: { read: true, collections: [col('Exe', 'Enabled')] } })))[IDS[1]].evidence));
  check('apps: AppLocker enforced and the service unread → unknown', ac({ appLocker: { read: true, collections: [col('Exe', 'Enabled')] }, appIdService: { read: false, error: 'x' } }) === 'unknown');
  check('apps: AppLocker audit only → fail, saying audit', ac({ appLocker: { read: true, collections: [col('Exe', 'AuditOnly')] } }) === 'fail' && /only audits \(Exe\)/.test(judge(S(dc({ appLocker: { read: true, collections: [col('Exe', 'AuditOnly')] } })))[IDS[1]].evidence));
  check('apps: user-mode code integrity enforced (App Control) → pass, whatever AppLocker says', ac({ codeIntegrity: { read: true, kernel: 2, usermode: 2 }, appLocker: { read: false } }) === 'pass');
  check('apps: kernel-mode code integrity alone (a driver block list) is not an allow list → fail', ac({ codeIntegrity: { read: true, kernel: 2, usermode: 0 } }) === 'fail');
  check('apps: user-mode audit → fail, saying audit', /user-mode code integrity is in audit mode/.test(judge(S(dc({ codeIntegrity: { read: true, kernel: 0, usermode: 1 } })))[IDS[1]].evidence));
  check('unknown: AppLocker unread, nothing enforced → unknown, with the error', ac({ appLocker: { read: false, error: 'The AppLocker module could not be loaded.' } }) === 'unknown'
    && /could not be read \(The AppLocker module could not be loaded\.\)/.test(judge(S(dc({ appLocker: { read: false, error: 'The AppLocker module could not be loaded.' } })))[IDS[1]].evidence));
  check('unknown: an AppLocker mode outside the list → unknown', ac({ appLocker: { read: true, collections: [col('Exe', 'Sideways')] } }) === 'unknown');
  check('unknown: Code Integrity unread, AppLocker not enforcing → unknown', ac({ codeIntegrity: { read: false, error: 'Invalid namespace' } }) === 'unknown');
  check('unknown: Code Integrity user-mode state outside 0–2 → unknown', ac({ codeIntegrity: { read: true, kernel: 0, usermode: 9 } }) === 'unknown');
  check('partial: AppLocker enforced with its service running decides even when Code Integrity is unread (pass)', ac({ appLocker: { read: true, collections: [col('Script', 'Enabled')] }, appIdService: { read: true, status: 'Running' }, codeIntegrity: { read: false } }) === 'pass');

  // Fingerprints: the same reading a day later keeps its fingerprint (an exception holds).
  const b1 = judge(S(dc()));
  const b2 = IDS.map((id) => k.controlById(id).judge(S(dc()), '2026-12-21T12:00:00.000Z'));
  check('the same reading read a day later keeps its fingerprint', IDS.every((id, i) => k.fingerprintOf(id, b1[id].status, b1[id].basis) === k.fingerprintOf(id, b2[i].status, b2[i].basis)));
  check('the Diagnostics tab shows the two controls with the rest of security_baseline', IDS.every((id) => k.baselineInterpretation(S(dc()), AT).findings.some((f) => f.id === id)));

  // The device view.
  const now = Date.parse(AT);
  check('view: macOS and Linux say not collected, with no report', ['macos', 'linux'].every((p) => { const v = fsvc.deviceControlView(p, null, now); return v.collected === false && v.reason === 'not_collected' && v.report === null; }));
  check('view: Windows never checked → not checked', fsvc.deviceControlView('windows', null, now).reason === 'not_checked');
  const vOld = fsvc.deviceControlView('windows', { result: S(undefined), at: new Date(now - 3_600_000) }, now);
  check('view: an agent before 0.243 → agent_too_old, not collected', vOld.collected === false && vOld.reason === 'agent_too_old');
  const vNew = fsvc.deviceControlView('windows', { result: S(dc()), at: new Date(now - 5 * 86_400_000) }, now);
  check('view: a 0.243 reading → collected, with its time, stale after four days', vNew.collected === true && vNew.reason === null && vNew.stale === true && vNew.checkedAt === new Date(now - 5 * 86_400_000).toISOString());
}

// ── The palette guard ───────────────────────────────────────────────────────
const signed = w.buildSignedWindowsScript('0.243.0');
{
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  const pal = hb.slice(hb.indexOf(`\n${w.PALETTE_BLOCK_START}`), hb.indexOf(`\n${w.SNAPSHOT_BLOCK_START}`));
  const fn = /function Get-Rem0tePalDeviceControl \{[\s\S]*?\n\}\n/.exec(pal)?.[0] ?? '';
  check('Get-Rem0tePalDeviceControl is inside the guarded palette block and called once, by the baseline', fn.length > 1000 && (signed.match(/Get-Rem0tePalDeviceControl\b/g) ?? []).length === 2 && /deviceControl = \(Get-Rem0tePalDeviceControl\); certificates = \(Get-Rem0tePalCerts\) \}/.test(pal));
  const cmds = [...new Set([...fn.replace(/'[^'\n]*'/g, "''").matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)].map((m) => m[0]))].sort();
  check('it calls only reads: Get-Command, Get-AppLockerPolicy, Get-Service, Get-CimInstance, Select-Object and the palette\'s own helpers',
    j(cmds) === j(['Get-AppLockerPolicy', 'Get-ChildItem', 'Get-CimInstance', 'Get-Command', 'Get-Rem0teDiagErrText', 'Get-Rem0tePalDeviceControl', 'Get-Rem0tePalGuidList', 'Get-Rem0tePalInt', 'Get-Rem0tePalMatch', 'Get-Rem0tePalReg', 'Get-Service', 'Select-Object']), j(cmds));
  check('0.313: Get-ChildItem only lists HKEY_USERS, once; a hive is read only for a user SID, at most 20, by two fixed values',
    (fn.match(/Get-ChildItem/g) ?? []).length === 1 && fn.includes("Get-ChildItem -LiteralPath 'Registry::HKEY_USERS' -ErrorAction Stop") && fn.includes("-cnotmatch '^S-1-5-21(-[0-9]{1,10}){4}$'")
      && fn.includes("if ($pu['accounts'] -ge 20) { break }") && fn.includes("Get-Rem0tePalReg $ur 'Deny_All'") && fn.includes("Get-Rem0tePalReg ($ur + '\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}') 'Deny_Write'")
      && !/sid\s*=\s*\$sid|accounts\s*=\s*@|Translate|NTAccount/.test(fn.replace(/^\s*#.*$/gm, '')));
  const gl = /function Get-Rem0tePalGuidList\(\[string\]\$path\) \{[\s\S]*?\n\}\n/.exec(pal)?.[0] ?? '';
  check('0.313: Get-Rem0tePalGuidList is in the palette and keeps only GUID-shaped data, at most 32, never a value name',
    gl.length > 100 && /Get-Rem0tePalMatch \$pr\.Value '\^\\\{\[0-9A-Fa-f\]\{8\}/.test(gl) && gl.includes('if ($g.Count -ge 32) { break }') && !/\$g \+= \$pr\.Name|Set-|New-|Remove-/.test(gl), gl.slice(0, 300));
  check('AppLocker is read -Effective -Xml, and only a collection\'s Type, EnforcementMode and its children\'s names are touched',
    /\[xml\]\$doc = Get-AppLockerPolicy -Effective -Xml -ErrorAction Stop/.test(fn) && j([...new Set([...fn.matchAll(/\$(?:rc|k)\.([A-Za-z]+)/g)].map((m) => m[1]))].sort()) === j(['ChildNodes', 'EnforcementMode', 'LocalName', 'Type'])
      && !/FilePathCondition|FilePublisherCondition|FileHashCondition|UserOrGroupSid|\.Path\b|PublisherName|SourceFileHash|\.Name\b/.test(fn));
  check('no tool is run and nothing is written: no call operator, no reg.exe, no CiTool, no -Value',
    !/&\s*[$'"(]|reg(\.exe)?\s+add|CiTool|-Value\b|Set-|New-Item|Remove-|Add-|Clear-|Enable-|Disable-|Invoke-/.test(fn.replace(/^\s*#.*$/gm, '')));
  check('the guard passes the shipped script', w.assertPaletteBlockSafe(signed) === signed);
  const refuses = (label, from, to) => {
    const i = signed.indexOf(from, signed.indexOf('function Get-Rem0tePalDeviceControl'));
    if (i < 0 || i > signed.indexOf('function Get-Rem0tePalCerts')) { failures.push(`guard mutation "${label}": anchor not found`); return; }
    let threw = null;
    try { w.assertPaletteBlockSafe(signed.slice(0, i) + to + signed.slice(i + from.length)); } catch (e) { threw = String(e.message); }
    check(`the palette guard refuses ${label}`, !!threw, 'it accepted the mutated script');
  };
  const at = '$al = @{ read = $false; collections = @(); error = $null }';
  refuses('a registry write (Set-ItemProperty)', at, `Set-ItemProperty -LiteralPath 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices' -Name Deny_All -Value 0; ${at}`);
  refuses('a key created (New-Item)', at, `New-Item -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices' -Force; ${at}`);
  refuses('a value removed (Remove-ItemProperty)', at, `Remove-ItemProperty -LiteralPath 'HKLM:\\x' -Name Deny_All; ${at}`);
  refuses('an AppLocker policy set', at, `Set-AppLockerPolicy -XmlPolicy 'x'; ${at}`);
  refuses('a tool run (CiTool)', at, `& 'CiTool.exe' '--remove-policy' 'x'; ${at}`);
  refuses('the Application Identity service started', at, `Start-Service -Name 'AppIDSvc'; ${at}`);
}

// ── PowerShell: the Parser API over the shipped scripts, and the agent's function against stubs ──
const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the PowerShell is not parsed or run)');
else {
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-devctl-'));
  const hb = /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(signed)[1];
  writeFileSync(join(dir, 'installer.ps1'), signed);
  writeFileSync(join(dir, 'heartbeat.ps1'), hb);
  const legacy = typeof w.buildLegacyWindowsScript === 'function' ? w.buildLegacyWindowsScript('0.243.0') : null;
  if (legacy) writeFileSync(join(dir, 'legacy.ps1'), legacy);
  const files = ['installer.ps1', 'heartbeat.ps1', ...(legacy ? ['legacy.ps1'] : [])].map((f) => join(dir, f));
  writeFileSync(join(dir, 'parse.ps1'), "$bad = 0\nforeach ($f in $args) { $t = $null; $e = $null; [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e) | Out-Null; if ($e.Count) { $bad++; Write-Output (\"$f : \" + $e[0].Message + ' @ line ' + $e[0].Extent.StartLineNumber) } }\nexit $bad\n");
  const pr = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(dir, 'parse.ps1'), ...files], { encoding: 'utf8', timeout: 180_000 });
  check(`pwsh Parser API: the signed installer, its heartbeat${legacy ? ' and the legacy installer' : ''} parse with no error`, pr.status === 0, `${pr.stdout}${pr.stderr}`.slice(0, 600));

  const diag = hb.slice(hb.indexOf('# ---- Diagnostics catalog (0.31)'), hb.indexOf('# ---- Monitoring (0.29)'));
  const asked = join(dir, 'asked.txt'), wrote = join(dir, 'wrote.txt');
  const RS = c.DC_RS_ROOT;
  const disks = `${RS}\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`;
  const xml = (cols) => `<AppLockerPolicy Version="1">${cols}</AppLockerPolicy>`;
  const USER1 = 'S-1-5-21-111-222-333-1001';
  const rule = (n) => `<FilePathRule Id="${n}" Name="SECRET-RULE-${n}" Description="SECRET-DESC" UserOrGroupSid="S-1-1-0" Action="Allow"><Conditions><FilePathCondition Path="C:\\SECRET-PATH\\${n}\\*" /></Conditions></FilePathRule>`;
  const worlds = {
    locked: {
      reg: {
        [RS]: { Deny_All: 1 }, [disks]: { Deny_Write: 1, Deny_Read: 0 }, 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR': { Start: 4 },
        // 0.313 (sec.device-control-sources): the Custom Classes deny-write list naming removable disks, Defender device control, one account's own policy.
        [`${RS}\\Custom\\Deny_Write`]: { Deny_Write: 1 }, [c.DC_CUSTOM_LISTS.denyWrite]: { 1: '{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}', 2: 'C:\\SECRET-PATH', PSPath: 'SECRET-PSPATH' },
        [`${RS}\\{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}`]: { Deny_Read: 1, Deny_Write: 1 },
        'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows Defender\\Policy Manager': { DeviceControlEnabled: 1, DefaultEnforcement: 2, PolicyRules: 'SECRET-RULES' },
        [`Registry::HKEY_USERS\\${USER1}\\Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}`]: { Deny_Write: 1 },
      },
      hives: [USER1, 'S-1-5-21-111-222-333-1002', 'S-1-5-18', `${USER1}_Classes`, '.DEFAULT'],
      applocker: xml(`<RuleCollection Type="Exe" EnforcementMode="Enabled">${rule(1)}${rule(2)}${rule(3)}<RuleCollectionExtensions><ThresholdExtensions><Services EnforcementMode="Enabled" /></ThresholdExtensions></RuleCollectionExtensions></RuleCollection><RuleCollection Type="Script" EnforcementMode="AuditOnly">${rule(4)}</RuleCollection><RuleCollection Type="Msi" EnforcementMode="NotConfigured" />`),
      service: "[pscustomobject]@{ Status = 'Running'; StartType = 'Automatic'; BinaryPathName = 'C:\\SECRET-PATH\\svchost.exe' }",
      cim: '[pscustomobject]@{ CodeIntegrityPolicyEnforcementStatus = 2; UsermodeCodeIntegrityPolicyEnforcementStatus = 2 }',
    },
    open: {
      reg: { 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR': { Start: 3, ImagePath: 'SECRET' } },
      hives: ['S-1-5-21-111-222-333-1001'],
      applocker: xml('<RuleCollection Type="Exe" EnforcementMode="NotConfigured" />'),
      service: "[pscustomobject]@{ Status = 'Stopped'; StartType = 'Manual' }",
      cim: '[pscustomobject]@{ CodeIntegrityPolicyEnforcementStatus = 0; UsermodeCodeIntegrityPolicyEnforcementStatus = 0 }',
    },
    broken: { reg: 'THROW', applocker: 'THROW', service: 'THROW', cim: 'THROW', hives: 'THROW' },
    partial: { reg: { [RS]: {}, 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\USBSTOR': 'THROW' }, applocker: null, service: "[pscustomobject]@{ Status = 'Stopped'; StartType = 'Manual' }", cim: '$null', hives: [] },
  };
  const psq = (s) => `'${String(s).replace(/'/g, "''")}'`;
  const run = (name) => {
    const x = worlds[name];
    rmSync(asked, { force: true }); rmSync(wrote, { force: true });
    const out = join(dir, `${name}.json`);
    const regTable = x.reg === 'THROW' ? '$null' : `@{ ${Object.entries(x.reg).map(([p, v]) => `${psq(p)} = ${v === 'THROW' ? "'THROW'" : `@{ ${Object.entries(v).map(([n, val]) => `${psq(n)} = ${typeof val === 'number' ? val : psq(val)}`).join('; ')} }`}`).join('; ')} }`;
    writeFileSync(join(dir, 'run.ps1'), `
$ErrorActionPreference = 'Continue'
$resp = $null; $state = [pscustomobject]@{ agentSecret = $null; host = 'portal.test' }
$reg = ${regTable}
$regThrows = ${x.reg === 'THROW' ? '$true' : '$false'}
function Test-Path { param($LiteralPath, $Path)
  Add-Content -LiteralPath '${asked}' -Value ('test|' + [string]$LiteralPath)
  if ($regThrows) { return $true }
  return $reg.ContainsKey([string]$LiteralPath)
}
function Get-ChildItem { param($LiteralPath, $Path, $ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value ('children|' + [string]$LiteralPath)
  ${x.hives === 'THROW' ? "throw 'Requested registry access is not allowed.'" : `return @(${(x.hives ?? []).map((h) => `[pscustomobject]@{ PSChildName = ${psq(h)} }`).join(', ')})`}
}
function Get-ItemProperty { param($LiteralPath, $Path, $Name, $ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value ('get|' + [string]$LiteralPath)
  if ($regThrows -or $reg[[string]$LiteralPath] -eq 'THROW') { throw 'Access is denied.' }
  return [pscustomobject]$reg[[string]$LiteralPath]
}
foreach ($v in @('Set-ItemProperty', 'New-Item', 'New-ItemProperty', 'Remove-Item', 'Remove-ItemProperty', 'Set-AppLockerPolicy', 'Start-Service', 'Set-Service', 'Stop-Service')) {
  Set-Item -Path ('function:global:' + $v) -Value ([scriptblock]::Create("Add-Content -LiteralPath '${wrote}' -Value '$v'"))
}
${x.applocker === null ? '' : `function Get-AppLockerPolicy { param([switch]$Effective, [switch]$Xml, $ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value ('applocker|' + [string]$Effective + '|' + [string]$Xml)
  ${x.applocker === 'THROW' ? "throw 'The AppLocker policy could not be read.'" : `return ${psq(x.applocker)}`}
}`}
function Get-Service { param($Name, $ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value ('service|' + [string]$Name)
  ${x.service === 'THROW' ? "throw 'Cannot find any service with service name AppIDSvc.'" : `return ${x.service}`}
}
function Get-CimInstance { param($Namespace, $ClassName, $ErrorAction)
  Add-Content -LiteralPath '${asked}' -Value ('cim|' + [string]$Namespace + '|' + [string]$ClassName)
  ${x.cim === 'THROW' ? "throw 'Invalid namespace'" : `return ${x.cim}`}
}
${diag}
$r = Get-Rem0tePalDeviceControl
[IO.File]::WriteAllText('${out}', ($r | ConvertTo-Json -Depth 8 -Compress))
`);
    const rr = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000 });
    if (rr.status !== 0 || !existsSync(out)) { failures.push(`pwsh ${name}: exit ${rr.status} ${rr.stderr.slice(0, 600)}`); return { raw: null, asked: [], wrote: '' }; }
    return {
      raw: JSON.parse(readFileSync(out, 'utf8').replace(/^\uFEFF/, '')),
      asked: existsSync(asked) ? readFileSync(asked, 'utf8').trim().split(/\r?\n/) : [],
      wrote: existsSync(wrote) ? readFileSync(wrote, 'utf8') : '',
    };
  };
  const R = Object.fromEntries(Object.keys(worlds).map((n) => [n, run(n)]));
  const text = j(Object.values(R).map((x) => x.raw));
  check('pwsh: no rule name, description, path, SID, service binary or other value leaves the function', !/SECRET|S-1-1-0|svchost/.test(text), text.match(/.{40}SECRET.{20}/)?.[0]);
  check('pwsh: nothing that writes is ever called', Object.values(R).every((x) => x.wrote === ''), Object.values(R).map((x) => x.wrote).join('|'));
  const listed = new Set([...c.DEVICE_CONTROL_VALUES, ...c.DEVICE_CONTROL_SOURCE_VALUES].map((v) => v.path).concat(Object.values(c.DC_CUSTOM_LISTS)));
  const userKey = /^Registry::HKEY_USERS\\S-1-5-21(-[0-9]{1,10}){4}\\Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices(\\\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b\})?$/;
  check('pwsh: only the listed registry keys are asked for, AppLocker -Effective -Xml, AppIDSvc and Win32_DeviceGuard',
    Object.values(R).every((x) => x.asked.every((a) => {
      const [kind, p, q] = a.split('|');
      if (kind === 'test' || kind === 'get') return listed.has(p) || userKey.test(p);
      if (kind === 'children') return p === 'Registry::HKEY_USERS';
      if (kind === 'applocker') return p === 'True' && q === 'True';
      if (kind === 'service') return p === 'AppIDSvc';
      if (kind === 'cim') return p === 'root/Microsoft/Windows/DeviceGuard' && q === 'Win32_DeviceGuard';
      return false;
    })), j(R.locked.asked.filter((a) => !/^(test|get)\|/.test(a))));
  const L = R.locked.raw;
  const sL = S(L);
  check('pwsh locked: Deny_All 1, Removable Disks write denied and read not denied, USBSTOR 4, the rest not set',
    L?.removableStorage?.denyAll?.state === 'set' && L.removableStorage.denyAll.value === 1 && L.removableStorage.removableDisksWrite.value === 1 && L.removableStorage.removableDisksRead.value === 0
      && L.removableStorage.usbstorStart.value === 4 && L.removableStorage.cdDvdRead.state === 'nokey', j(L?.removableStorage));
  check('pwsh locked: AppLocker collections by type, mode and rule count only (the extension is not a rule)',
    j(L?.appLocker?.collections?.map((x) => [x.type, x.mode, x.rules])) === j([['Exe', 'Enabled', 3], ['Script', 'AuditOnly', 1], ['Msi', 'NotConfigured', 0]]) && L.appLocker.read === true, j(L?.appLocker));
  check('pwsh locked: AppIDSvc running, Code Integrity enforced in both modes', L?.appIdService?.status === 'Running' && L.codeIntegrity.read === true && L.codeIntegrity.kernel === 2 && L.codeIntegrity.usermode === 2);
  check('pwsh locked → server: both controls pass', Object.values(st(judge(sL))).every((s) => s === 'pass'), j(st(judge(sL))));
  const LS = L?.sources;
  check('pwsh locked (0.313): the second WPD key, the Custom Classes switch and its list (the class GUID only), Defender on with default deny',
    LS?.values?.wpdSecondRead?.value === 1 && LS.values.wpdSecondWrite.value === 1 && LS.values.customDenyWrite.value === 1 && LS.values.customDenyRead.state === 'nokey'
      && LS.customLists.denyWrite.state === 'set' && j(LS.customLists.denyWrite.guids) === j(['{53F5630D-B6BF-11D0-94F2-00A0C91EFB8B}']) && LS.customLists.denyRead.state === 'nokey'
      && LS.values.defenderDcEnabled.value === 1 && LS.values.defenderDcDefault.value === 2, j(LS));
  check('pwsh locked (0.313): two user hives read of five listed (no SYSTEM, no _Classes, no .DEFAULT), one denying; counts only, no SID',
    Object.entries({ read: true, accounts: 2, unreadable: 0, denyAll: 0, diskWrite: 1, denied: 1, error: null }).every(([kk, v]) => LS?.perUser?.[kk] === v) && Object.keys(LS?.perUser ?? {}).length === 7 && !/S-1-5-21/.test(j(L)), j(LS?.perUser));
  const repL = k.deviceControlReport(sL).sources;
  check('pwsh locked → server (0.313): the report reads the sources', repL?.wpdSecond.write === 'denied' && repL.custom.write === 'denied' && repL.defender.enabled === 'on' && repL.defender.defaultEnforcement === 'deny' && repL.perUser.denied === 1, j(repL));
  const O = R.open.raw;
  check('pwsh open: every Deny_* key missing (nokey), USBSTOR 3, AppLocker not configured, AppIDSvc stopped, CI off',
    Object.entries(O?.removableStorage ?? {}).filter(([id]) => id !== 'usbstorStart').every(([, v]) => v.state === 'nokey') && O.removableStorage.usbstorStart.value === 3
      && O.appLocker.collections[0].mode === 'NotConfigured' && O.appIdService.status === 'Stopped' && O.codeIntegrity.usermode === 0, j(O));
  check('pwsh open → server: both controls fail', Object.values(st(judge(S(O)))).every((s) => s === 'fail'), j(st(judge(S(O)))));
  const B = R.broken.raw;
  check('pwsh broken: every value unreadable, AppLocker, the service and CIM unread with their errors',
    Object.values(B?.removableStorage ?? {}).every((v) => v.state === 'unreadable') && B.appLocker.read === false && /could not be read/.test(B.appLocker.error)
      && B.appIdService.read === false && /AppIDSvc/.test(B.appIdService.error) && B.codeIntegrity.read === false && /Invalid namespace/.test(B.codeIntegrity.error), j(B));
  check('pwsh broken → server: both unknown, never pass or fail', Object.values(st(judge(S(B)))).every((s) => s === 'unknown'), j(st(judge(S(B)))));
  check('pwsh broken (0.313): every source value and both lists unreadable, the per-user read failed with its error',
    Object.values(B?.sources?.values ?? {}).every((v) => v.state === 'unreadable') && B.sources.customLists.denyWrite.state === 'unreadable' && B.sources.perUser.read === false && /not allowed/.test(B.sources.perUser.error ?? ''), j(B?.sources));
  const O2 = R.open.raw?.sources;
  check('pwsh open (0.313): every source key missing, one account read with nothing set', Object.values(O2?.values ?? {}).every((v) => v.state === 'nokey') && O2.customLists.denyWrite.state === 'nokey'
    && O2.perUser.accounts === 1 && O2.perUser.denied === 0, j(O2));
  const P = R.partial.raw;
  check('pwsh partial: the policy key with no values reads absent, USBSTOR unreadable, AppLocker not available here, CIM empty',
    P?.removableStorage?.denyAll?.state === 'absent' && P.removableStorage.usbstorStart.state === 'unreadable' && P.appLocker.read === false && /not available/.test(P.appLocker.error)
      && P.codeIntegrity.read === false && /returned nothing/.test(P.codeIntegrity.error), j(P));
  check('pwsh partial → server: both unknown (what decides could not be read)', Object.values(st(judge(S(P)))).every((s) => s === 'unknown'), j(st(judge(S(P)))));
  rmSync(dir, { recursive: true, force: true });
}

for (const f of failures) console.log(`  ✗ ${f}`);
console.log(`unit-security-device-control: ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
