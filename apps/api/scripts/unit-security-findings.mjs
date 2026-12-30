#!/usr/bin/env node
// Tests for Windows security checks and stored findings (0.120, §114), run
// against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-security-findings.mjs
//
// Pure parts: the control catalog (closed lists that agree with migration
// 0113, ids, categories, severities), every judge's rule that unknown and
// stale are never pass, the Windows defaults said out loud, the fingerprint,
// coverage, the security_baseline sanitizer against hostile input, and the
// daily randomised schedule. Then the build-time palette guard over the new
// collector. With pwsh (on PATH, or PWSH=/path/to/pwsh) it parses the
// heartbeat and runs the collector against stub cmdlets in three worlds — a
// hardened desktop, a weak one with unreadable keys, and a Server without
// Defender — checking every post, the judgement of each world, and that no
// exclusion path, command line, executable path or SID reaches a result.
//
// SIMULATED: stubs stand in for Windows. Nothing here has run on Windows.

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
const b = c; // the collector's lists live in catalog.ts (0.120)
const sch = dist('diagnostics-catalog', 'security-schedule.js');
const k = dist('security-center', 'controls.js');
const w = dist('public', 'windows-script.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const AT = '2026-12-03T12:00:00.000Z';
const NOW = Date.parse(AT);
const S = (r) => c.sanitizeResult('security_baseline', r);
const judgeAll = (result, key = 'security_baseline', at = AT) => Object.fromEntries(k.controlsForKey(key).map((x) => [x.id, x.judge(result, at)]));
const statuses = (j) => Object.fromEntries(Object.entries(j).map(([id, v]) => [id, v.status]));

// ── The catalog ─────────────────────────────────────────────────────────────
const SECURITY_SIX = ['defender_status', 'firewall_status', 'bitlocker_status', 'secure_boot_tpm', 'local_admins', 'security_baseline'];
{
  check('security_baseline follows the twenty-five, and (0.269) app_control_audit follows it', c.DIAGNOSTIC_KEYS.length === 27 && c.DIAGNOSTIC_KEYS[25] === 'security_baseline' && c.DIAGNOSTIC_KEYS[26] === 'app_control_audit');
  const e = c.catalogEntry('security_baseline');
  check('security_baseline: read-only, no impact, no approvals, Windows, security group, agent 0.120.0, simulated only',
    e && e.capability === 'computers:view' && e.supportedOs.length === 1 && e.supportedOs[0] === 'windows' && e.risk === 'read_only' && e.expectedImpact === 'none' && e.group === 'security' && e.minAgent === '0.120.0' && e.evidence === 'simulated_only' && !e.params && !e.tab, JSON.stringify(e));
  check('agentTooOld: 0.119.3 is too old for security_baseline, 0.120.0 is not', c.agentTooOld(e, '0.119.3') && !c.agentTooOld(e, '0.120.0'));
  check('Run all security checks is exactly the six security keys', JSON.stringify(c.SECURITY_KEYS) === JSON.stringify(SECURITY_SIX));
  // 0.303 (the owner's decision of 2026-12-27): app_control_audit joins them, last (unit-app-control.mjs holds the rest).
  check('SECURITY_SCAN_KEYS is the same six, AUTOMATIC_KEYS the three snapshot keys, the six and (0.303) app_control_audit',
    JSON.stringify(sch.SECURITY_SCAN_KEYS) === JSON.stringify(SECURITY_SIX) && JSON.stringify(sch.AUTOMATIC_KEYS) === JSON.stringify([...c.SNAPSHOT_KEYS, ...SECURITY_SIX, 'app_control_audit']));
  check('isAutomaticKey: the ten and nothing else', sch.AUTOMATIC_KEYS.every((x) => sch.isAutomaticKey(x)) && ['refresh_inventory', 'recent_system_errors', 'dns_lookup', 'tcp_port', 'scheduled_tasks', 'signed_in_sessions', 'run_script', '', null, 5].every((x) => !sch.isAutomaticKey(x)));
  check('isSecurityScanKey: the six only', SECURITY_SIX.every((x) => sch.isSecurityScanKey(x)) && !sch.isSecurityScanKey('process_list') && !sch.isSecurityScanKey('dns_lookup'));
}

// ── Migration 0113 agrees with the TS ───────────────────────────────────────
{
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0113_security_findings', 'migration.sql'), 'utf8');
  const listOf = (re) => [...(re.exec(sql)?.[1] ?? '').matchAll(/'([a-z0-9_]+)'/g)].map((m) => m[1]);
  check('0113: the key CHECK is the catalog, in order', JSON.stringify(listOf(/"DiagnosticRun_key_catalog" CHECK \("key" IN \(([\s\S]*?)\)\);/)) === JSON.stringify(c.DIAGNOSTIC_KEYS.filter((k) => k !== 'app_control_audit')) && c.DIAGNOSTIC_KEYS.at(-1) === 'app_control_audit'); // 0.269: 0216 redefines it with app_control_audit (unit-diagnostics-catalog reads 0216)
  check('0113: a requester-less run is one of the nine automatic keys, in order (0244 adds the tenth)', JSON.stringify(listOf(/"DiagnosticRun_automatic_keys_only" CHECK \(\s*"requestedById" IS NOT NULL OR "key" IN \(([\s\S]*?)\)\s*\);/)) === JSON.stringify(sch.AUTOMATIC_KEYS.slice(0, 9)));
  check('0113: drops 0059\'s snapshot-only CHECK (the widening is explicit)', /DROP CONSTRAINT "DiagnosticRun_automatic_snapshot_only";/.test(sql));
  check('0113: statuses, severities, categories and methods agree with controls.ts, in order',
    JSON.stringify(listOf(/"EndpointSecurityFinding_status_check" CHECK \("status" IN \(([^)]*)\)\)/)) === JSON.stringify(k.CONTROL_STATUSES)
      && JSON.stringify(listOf(/"EndpointSecurityFinding_severity_check" CHECK \("severity" IN \(([^)]*)\)\)/)) === JSON.stringify(k.SEVERITIES)
      && JSON.stringify(listOf(/"EndpointSecurityFinding_category_check" CHECK \("category" IN \(([^)]*)\)\)/)) === JSON.stringify(k.CATEGORIES)
      // 0117 (0.126) widens the methods with inventory_v1 for macOS and Linux; unit-security-posix.mjs checks it against METHODS.
      && JSON.stringify(listOf(/"EndpointSecurityFinding_method_check" CHECK \("method" IN \(([^)]*)\)\)/)) === JSON.stringify(k.METHODS.filter((m) => m !== 'inventory_v1'))
      && JSON.stringify(listOf(/"EndpointSecurityFinding_managed_check" CHECK \("managedBy" IS NULL OR "managedBy" IN \(([^)]*)\)\)/)) === JSON.stringify(k.MANAGED_BY));
  check('0113: a finding stays in its computer\'s business, and a moved computer leaves its findings behind',
    /CREATE TRIGGER security_finding_same_business BEFORE INSERT OR UPDATE ON "EndpointSecurityFinding"/.test(sql) && /CREATE TRIGGER security_finding_event_same_business BEFORE INSERT OR UPDATE ON "SecurityFindingEvent"/.test(sql)
      && /AFTER UPDATE OF "customerId", "tenantId" ON "Endpoint"/.test(sql));
  check('0113: an event is a change (from differs from to)', /"fromStatus" IS DISTINCT FROM "toStatus"/.test(sql));
}

// ── Controls ────────────────────────────────────────────────────────────────
{
  const ids = k.CONTROLS.map((x) => x.id);
  const ctlRe = /^[a-z0-9_]+(\.[a-z0-9_]+){1,5}$/;
  check('control ids are unique and pass 0113\'s rule', new Set(ids).size === ids.length && ids.every((id) => ctlRe.test(id) && id.length <= 80), ids.join(','));
  check('titles are unique (no control counted twice)', new Set(k.CONTROLS.map((x) => x.title)).size === ids.length);
  check('every control has a closed category, severity and method, words for why and fix, and a freshness limit',
    k.CONTROLS.every((x) => k.CATEGORIES.includes(x.category) && k.SEVERITIES.includes(x.severity) && k.METHODS.includes(x.method) && x.why.length > 20 && x.fix.length > 10 && x.title.length > 5 && x.freshnessMs > 0 && typeof x.judge === 'function' && x.path));
  // 0.126: the macOS and Linux controls read the agent's inventory (unit-security-posix.mjs); the Windows ones read the six.
  const WIN = k.CONTROLS.filter((x) => x.platform === 'windows');
  check('every Windows control reads one of the six security keys, and every one of them feeds a control', WIN.every((x) => SECURITY_SIX.includes(x.key)) && SECURITY_SIX.every((x) => k.ASSESSED_KEYS.includes(x)));
  check('a critical control has critical severity', k.CONTROLS.filter((x) => x.critical).every((x) => x.severity === 'critical') && k.CONTROLS.filter((x) => x.critical).length >= 4);
  check('palette_v1 for the five 0.76 keys, baseline_v1 for security_baseline', k.CONTROLS.every((x) => (x.key === 'security_baseline') === (x.method === 'baseline_v1')));
  check('at least thirty controls', ids.length >= 30, String(ids.length));
  check('the default freshness is four days', k.DEFAULT_FRESHNESS_MS === 4 * 86_400_000);
}

// ── Unknown is never pass ───────────────────────────────────────────────────
{
  const inputs = [['null', null], ['an empty object', {}], ['a string', 'x'], ['too large', { tooLarge: true }], ['an array', []]];
  for (const x of k.CONTROLS) {
    for (const [label, input] of inputs) {
      const j = x.judge(input, AT);
      check(`${x.id}: ${label} is not pass`, j.status !== 'pass', JSON.stringify(j));
    }
    if (x.platform !== 'windows') continue; // macOS and Linux have no diagnostics result (unit-security-posix.mjs)
    const j = x.judge(x.key === 'security_baseline' ? S({}) : c.sanitizeResult(x.key, {}), AT);
    check(`${x.id}: a sanitised empty result is not pass`, j.status !== 'pass', JSON.stringify(j));
  }
  const all = statuses(judgeAll(S({})));
  check('security_baseline: everything unreadable is unknown (nothing guessed)', Object.values(all).every((s) => s === 'unknown'), JSON.stringify(all));
  check('every judgement carries the controls version in its basis', k.CONTROLS.every((x) => x.judge({}, AT).basis.v === k.CONTROLS_VERSION));
}

// ── Defaults said out loud, Group Policy wins, nokey rules ──────────────────
const reg = (over) => Object.fromEntries(b.REG_VALUES.map((s) => [s.id, { state: 'absent', ...(s.policy ? { policyState: 'nokey' } : {}), ...(s.mdm ? { mdmState: 'nokey' } : {}), ...(over[s.id] ?? {}) }]));
const base = (over = {}, extra = {}) => S({ registry: reg(over), smb1Server: { read: true, enabled: false }, deviceGuard: { read: true, vbsStatus: 2, servicesRunning: [1, 2] }, guest: { read: true, found: true, enabled: false },
  defender: { read: true, supported: true, asrRules: [{ id: '56A863A9-875E-4185-98A7-B882C64B5CE5', action: 1 }], puaProtection: 1, mapsReporting: 2, networkProtection: 1, controlledFolderAccess: 1, exclusionCounts: { path: 0, extension: 0, process: 0 }, hints: {} },
  listeners: { read: true, count: 0, ports: [] }, ...extra });
{
  const j = judgeAll(base());
  check('UAC not set → Windows default on → pass, and the evidence says it is the default', j['win.uac.enabled'].status === 'pass' && /Windows' default/.test(j['win.uac.enabled'].evidence));
  check('LmCompatibilityLevel not set → default 3 → pass', j['win.ntlm.lm_compat'].status === 'pass' && j['win.ntlm.lm_compat'].basis.source === 'default');
  check('RunAsPPL not set → unknown (Windows 11 may turn it on without the value)', j['win.lsa.protection'].status === 'unknown');
  check('script block and module logging not set → fail', j['win.powershell.script_block_logging'].status === 'fail' && j['win.powershell.module_logging'].status === 'fail');
  check('AutoRun not set → default 0x91 → fail', j['win.autorun.disabled'].status === 'fail' && /145/.test(j['win.autorun.disabled'].evidence));
  check('RDP not set → off → not applicable', j['win.rdp.nla'].status === 'not_applicable');
  check('RestrictAnonymousSAM not set → default 1 → pass; RestrictAnonymous not set → default 0 → fail', j['win.anonymous.sam'].status === 'pass' && j['win.anonymous.shares'].status === 'fail');
  check('SMB1 client: key missing → not installed → pass; set to 2 → fail', judgeAll(base({ smb1ClientStart: { state: 'nokey' } }))['win.smb1.client_disabled'].status === 'pass' && judgeAll(base({ smb1ClientStart: { state: 'set', value: 2 } }))['win.smb1.client_disabled'].status === 'fail');
  check('the hardened baseline passes every Defender, guest, VBS, SMB server and Credential Guard control',
    ['win.smb1.server_disabled', 'win.credential_guard.running', 'win.vbs.running', 'win.guest.disabled', 'win.defender.asr', 'win.defender.pua', 'win.defender.cloud', 'win.defender.network_protection', 'win.defender.controlled_folders', 'win.defender.exclusions'].every((id) => j[id].status === 'pass'),
    JSON.stringify(statuses(j)));
  const rdpOn = judgeAll(base({ rdpDenyConnections: { state: 'set', value: 0 }, rdpUserAuthentication: { state: 'set', value: 0 } }));
  check('RDP on without NLA → fail', rdpOn['win.rdp.nla'].status === 'fail');
  const rdpGpo = judgeAll(base({ rdpDenyConnections: { state: 'set', value: 0 }, rdpUserAuthentication: { state: 'set', value: 0, policyState: 'set', policyValue: 1 } }));
  check('RDP: a Group Policy value wins over the local one and is named', rdpGpo['win.rdp.nla'].status === 'pass' && rdpGpo['win.rdp.nla'].managedBy === 'group_policy' && /Group Policy/.test(rdpGpo['win.rdp.nla'].evidence));
  check('RDP: an unreadable deny value → unknown', judgeAll(base({ rdpDenyConnections: { state: 'unreadable' } }))['win.rdp.nla'].status === 'unknown');
  check('RDP: an unreadable Group Policy value → unknown, never the local value', judgeAll(base({ rdpDenyConnections: { state: 'set', value: 0 }, rdpUserAuthentication: { state: 'set', value: 1, policyState: 'unreadable' } }))['win.rdp.nla'].status === 'unknown');
  check('an MDM hint names the MDM as the manager', judgeAll(base({ uacEnableLua: { state: 'set', value: 1, mdmState: 'set' } }))['win.uac.enabled'].managedBy === 'mdm');
  check('UAC off → fail; an unreadable value → unknown', judgeAll(base({ uacEnableLua: { state: 'set', value: 0 } }))['win.uac.enabled'].status === 'fail' && judgeAll(base({ uacEnableLua: { state: 'unreadable' } }))['win.uac.enabled'].status === 'unknown');
  check('ConsentPromptBehaviorAdmin 0 → fail', judgeAll(base({ uacConsentPromptBehaviorAdmin: { state: 'set', value: 0 } }))['win.uac.admin_prompt'].status === 'fail');
  check('RunAsPPL 1 or 2 → pass, 0 → fail', judgeAll(base({ lsaRunAsPpl: { state: 'set', value: 2 } }))['win.lsa.protection'].status === 'pass' && judgeAll(base({ lsaRunAsPpl: { state: 'set', value: 0 } }))['win.lsa.protection'].status === 'fail');
  const noDef = judgeAll(base({}, { defender: { read: true, supported: false } }));
  check('Defender absent → its six controls are not applicable', ['win.defender.asr', 'win.defender.pua', 'win.defender.cloud', 'win.defender.network_protection', 'win.defender.controlled_folders', 'win.defender.exclusions'].every((id) => noDef[id].status === 'not_applicable'));
  const hidden = judgeAll(base({}, { defender: { read: true, supported: true, exclusionCounts: { path: null, extension: 0, process: 0 }, hints: {} } }));
  check('exclusions Windows would not show → unknown, never "none"', hidden['win.defender.exclusions'].status === 'unknown');
  const asrAudit = judgeAll(base({}, { defender: { read: true, supported: true, asrRules: [{ id: '56a863a9-875e-4185-98a7-b882c64b5ce5', action: 2 }], exclusionCounts: { path: 3, extension: 0, process: 0 }, hints: { asr: { policyState: 'set', mdmState: 'nokey' } } } }));
  check('ASR in audit only → fail, managed by Group Policy; three exclusions → fail', asrAudit['win.defender.asr'].status === 'fail' && asrAudit['win.defender.asr'].managedBy === 'group_policy' && asrAudit['win.defender.exclusions'].status === 'fail' && /3 exclusions/.test(asrAudit['win.defender.exclusions'].evidence));
  check('guest: not found → unknown; enabled → fail', judgeAll(base({}, { guest: { read: true, found: false } }))['win.guest.disabled'].status === 'unknown' && judgeAll(base({}, { guest: { read: true, found: true, enabled: true } }))['win.guest.disabled'].status === 'fail');
  check('VBS configured but not running → fail', judgeAll(base({}, { deviceGuard: { read: true, vbsStatus: 1, servicesRunning: [] } }))['win.vbs.running'].status === 'fail');
}

// ── The five 0.76 keys, through interpret.ts ────────────────────────────────
{
  const RUN_AT = new Date(NOW - 3_600_000).toISOString();
  const def = c.sanitizeResult('defender_status', { supported: true, amServiceEnabled: true, antivirusEnabled: true, realTimeProtectionEnabled: true, isTamperProtected: false, runningMode: 'Normal', signatureLastUpdated: RUN_AT, signatureAgeDays: 0, quickScanEndAt: RUN_AT });
  const j = judgeAll(def, 'defender_status', AT);
  check('Defender: real-time on → pass; tamper off → fail', j['win.defender.realtime'].status === 'pass' && j['win.defender.tamper'].status === 'fail', JSON.stringify(statuses(j)));
  const fw = c.sanitizeResult('firewall_status', { profiles: [{ name: 'Domain', enabled: true }, { name: 'Private', enabled: true }, { name: 'Public', enabled: false }], service: { status: 'Running' } });
  const f = judgeAll(fw, 'firewall_status');
  check('firewall: Public off → fail (critical), Private on → pass', f['win.firewall.profile.public'].status === 'fail' && f['win.firewall.profile.private'].status === 'pass', JSON.stringify(statuses(f)));
  const bl = c.sanitizeResult('bitlocker_status', { supported: true, volumes: [{ mountPoint: 'C:', volumeType: 'OperatingSystem', protectionStatus: 'On', volumeStatus: 'FullyEncrypted', encryptionPercentage: 100, protectorTypes: ['Tpm'] }] });
  check('BitLocker: the Windows volume protected → pass', judgeAll(bl, 'bitlocker_status')['win.bitlocker.os_volume'].status === 'pass', JSON.stringify(judgeAll(bl, 'bitlocker_status')));
  const blNone = c.sanitizeResult('bitlocker_status', { supported: true, volumes: [{ mountPoint: 'D:', volumeType: 'Data', protectionStatus: 'On' }] });
  check('BitLocker: no Windows volume reported → unknown', judgeAll(blNone, 'bitlocker_status')['win.bitlocker.os_volume'].status === 'unknown');
  const blOff = c.sanitizeResult('bitlocker_status', { supported: false, reason: 'not_installed' });
  check('BitLocker not installed is never pass', judgeAll(blOff, 'bitlocker_status')['win.bitlocker.os_volume'].status !== 'pass');
}

// ── Fingerprint, staleness, coverage ────────────────────────────────────────
{
  const f1 = k.fingerprintOf('win.uac.enabled', 'pass', { b: 1, a: [2, { y: 1, x: 2 }] });
  const f2 = k.fingerprintOf('win.uac.enabled', 'pass', { a: [2, { x: 2, y: 1 }], b: 1 });
  check('the fingerprint is sha256 hex and independent of key order', /^[0-9a-f]{64}$/.test(f1) && f1 === f2);
  check('the fingerprint changes with the status, the control and the basis', f1 !== k.fingerprintOf('win.uac.enabled', 'fail', { b: 1, a: [2, { y: 1, x: 2 }] }) && f1 !== k.fingerprintOf('win.uac.other', 'pass', { b: 1, a: [2, { y: 1, x: 2 }] }) && f1 !== k.fingerprintOf('win.uac.enabled', 'pass', { b: 2, a: [2, { y: 1, x: 2 }] }));
  const x = k.controlById('win.uac.enabled');
  check('a finding inside the freshness limit keeps its status', k.effectiveStatus(x, 'pass', new Date(NOW - 3 * 86_400_000), NOW) === 'pass' && k.effectiveStatus(x, 'fail', new Date(NOW - 86_400_000), NOW) === 'fail');
  check('a stale finding is unknown, pass and not applicable alike', k.effectiveStatus(x, 'pass', new Date(NOW - 5 * 86_400_000), NOW) === 'unknown' && k.effectiveStatus(x, 'not_applicable', new Date(NOW - 5 * 86_400_000), NOW) === 'unknown');
  check('no time, an unparsable time and an unknown status are unknown', k.effectiveStatus(x, 'pass', null, NOW) === 'unknown' && k.effectiveStatus(x, 'pass', 'not a date', NOW) === 'unknown' && k.effectiveStatus(x, 'great', new Date(NOW), NOW) === 'unknown');
  const cov = k.coverageOf(['pass', 'fail', 'unknown', 'not_applicable', 'pass']);
  check('coverage: decided = pass + fail; applicable leaves out not applicable', cov.decided === 3 && cov.applicable === 4 && cov.passed === 2 && cov.failed === 1 && cov.unknown === 1 && cov.notApplicable === 1);
  const bi = k.baselineInterpretation(base({ uacEnableLua: { state: 'set', value: 0 } }), AT);
  check('the Diagnostics tab reads security_baseline through its controls (a failed critical one is Critical)', bi.overall === 'critical' && bi.findings.length === k.controlsForKey('security_baseline').length && bi.findings.find((f) => f.id === 'win.uac.enabled').state === 'critical');
}

// ── Sanitising security_baseline ────────────────────────────────────────────
{
  const hostile = S({
    registry: { uacEnableLua: { state: 'set', value: '1; rm' }, lmCompatibilityLevel: { state: 'weird', value: 5 }, extra: { state: 'set', value: 1 }, rdpUserAuthentication: { state: 'set', value: 1, policyState: 'set', policyValue: 99999999999 } },
    smb1Server: { read: 'yes', enabled: true },
    deviceGuard: { read: true, vbsStatus: 7, servicesRunning: [1, 'x', 99, 2, 2, 3, 4, 5, 6, 7, 8, 9] },
    guest: { read: true, found: true, enabled: 'no', sid: 'S-1-5-21-1-2-3-501', name: 'Gast' },
    defender: { read: true, supported: true, asrRules: [{ id: 'not-a-guid', action: 1 }, { id: '56A863A9-875E-4185-98A7-B882C64B5CE5', action: 3 }], puaProtection: 9, exclusionCounts: { path: 2 }, ExclusionPath: ['C:\\secret-exclusion'], exclusionPaths: ['C:\\secret-exclusion'], hints: { asr: { policyState: 'drop table', mdmState: 'set' }, evil: { policyState: 'set' } } },
    listeners: { read: true, count: 3, ports: [{ address: '0.0.0.0', port: 445, process: 'System', commandLine: 'C:\\secret.exe --token=hunter2', path: 'C:\\Windows\\secret.exe' }, { address: 'evil; rm', port: 99999, process: 'C:\\x\\y.exe' }, { address: '::', port: 3389, process: 'svchost' }] },
    shares: ['C$'],
  });
  const t = JSON.stringify(hostile);
  check('sanitiser: every registry id is present; unknown ids are dropped', b.REG_VALUE_IDS.every((id) => hostile.registry[id]) && !('extra' in hostile.registry));
  check('sanitiser: a non-integer value is no value; an unknown state is unreadable; a value out of range is dropped',
    hostile.registry.uacEnableLua.value === null && hostile.registry.lmCompatibilityLevel.state === 'unreadable' && hostile.registry.rdpUserAuthentication.policyValue === null, t);
  check('sanitiser: an unread SMB configuration has no value', hostile.smb1Server.read === false && hostile.smb1Server.enabled === null);
  check('sanitiser: VBS status is 0–2; service ids bounded and capped', hostile.deviceGuard.vbsStatus === null && hostile.deviceGuard.servicesRunning.every((n) => Number.isInteger(n) && n >= 0 && n <= 16) && hostile.deviceGuard.servicesRunning.length <= 8, t);
  check('sanitiser: the guest is a boolean or nothing, and no SID or name is kept', hostile.guest.enabled === null && !/S-1-5|Gast/.test(t));
  check('sanitiser: ASR ids are GUIDs (lowercased), actions from the closed list', hostile.defender.asrRules.length === 1 && hostile.defender.asrRules[0].id === '56a863a9-875e-4185-98a7-b882c64b5ce5' && hostile.defender.asrRules[0].action === null);
  check('sanitiser: no exclusion path survives; counts only, and missing counts are no count', !/secret-exclusion|exclusionPaths|ExclusionPath/.test(t) && hostile.defender.exclusionCounts.path === 2 && hostile.defender.exclusionCounts.extension === null);
  check('sanitiser: Defender hints are the closed list with closed states', JSON.stringify(Object.keys(hostile.defender.hints)) === JSON.stringify(b.DEFENDER_HINT_IDS) && hostile.defender.hints.asr.policyState === 'unreadable' && hostile.defender.hints.asr.mdmState === 'set');
  check('sanitiser: listeners keep an address, a port and a process name — no command line, no path', !/secret\.exe|hunter2|commandLine|C:\\\\x/.test(t) && hostile.listeners.ports.length === 2 && hostile.listeners.ports[0].process === 'System' && hostile.listeners.ports[1].address === '::', t);
  check('sanitiser: nothing outside the shape survives (0.128 adds the authority readings, §121; 0.140 the certificates, §132; 0.243 device control, §239; 0.268 the LAPS readings, §271; 0.282 the identity section, §289; 0.321 the CiTool policy list, §86)', !('shares' in hostile) && JSON.stringify(Object.keys(hostile)) === '["authority","identity","registry","smb1Server","deviceGuard","guest","defender","listeners","certificates","deviceControl","laps","appControlPolicies"]');
  const many = S({ listeners: { read: true, count: 500, ports: Array.from({ length: 500 }, (_, i) => ({ address: '0.0.0.0', port: i + 1, process: 'svc' })) }, defender: { read: true, supported: true, asrRules: Array.from({ length: 80 }, () => ({ id: '56a863a9-875e-4185-98a7-b882c64b5ce5', action: 1 })) } });
  check('sanitiser: at most 100 listeners and 32 ASR rules, and the result fits the cap', many.listeners.ports.length === b.MAX_LISTENERS && many.defender.asrRules.length === b.MAX_ASR_RULES && c.capResult(many, c.resultCapFor('security_baseline')).truncated === false);
  check('the process-name rule is the same text in the portal and the agent', b.PROCESS_NAME_PS === b.PROCESS_NAME_RE.source && w.buildSignedWindowsScript('0.120.0').includes(`'${b.PROCESS_NAME_PS}'`));
  check('psSpecLines renders every registry and hint spec, with nothing PowerShell would expand', (() => { const s = b.psSpecLines(); return s.reg.split('\n').length === b.REG_VALUES.length && s.hints.split('\n').length === b.DEFENDER_HINTS.length && !/[`$]/.test(s.reg + s.hints); })());
}

// ── The schedule ────────────────────────────────────────────────────────────
{
  const ids = Array.from({ length: 2000 }, (_, i) => `cm${i.toString(36).padStart(8, '0')}endpoint`);
  const slots = ids.map((id) => sch.slotMinute(id));
  check('slotMinute: 0–1439 and stable', slots.every((m) => Number.isInteger(m) && m >= 0 && m < 1440) && sch.slotMinute(ids[7]) === slots[7]);
  const hours = new Array(24).fill(0); for (const m of slots) hours[Math.floor(m / 60)]++;
  check('slotMinute: 2,000 computers spread over every hour of the day (no hour above twice its share)', hours.every((n) => n > 0 && n < (2000 / 24) * 2), hours.join(','));
  const id = ids[3];
  const slot = sch.lastSlotAt(id, NOW);
  check('lastSlotAt: at or before now, within a day, at the computer\'s minute', slot <= NOW && NOW - slot < 86_400_000 && ((slot % 86_400_000) / 60_000) === sch.slotMinute(id));
  const H = (o = {}) => ({ lastCompletedAt: null, lastAutoRequestedAt: null, lastAutoFailed: false, open: false, ...o });
  const all = (h) => Object.fromEntries(SECURITY_SIX.map((x) => [x, h]));
  check('due: never run → all six', sch.dueSecurityKeys(id, NOW, all(H()), () => false).length === 6);
  check('due: completed since the slot (by anyone) → not due', sch.dueSecurityKeys(id, NOW, all(H({ lastCompletedAt: new Date(slot + 1) })), () => false).length === 0);
  check('due: completed before the slot → due', sch.dueSecurityKeys(id, NOW, all(H({ lastCompletedAt: new Date(slot - 1) })), () => false).length === 6);
  check('due: an open run → not due', sch.dueSecurityKeys(id, NOW, all(H({ open: true })), () => false).length === 0);
  check('due: an automatic run since the slot still pending or done → not due', sch.dueSecurityKeys(id, NOW, all(H({ lastAutoRequestedAt: new Date(slot + 1) })), () => false).length === 0);
  check('due: a failed automatic run → retried only after six hours',
    sch.securityKeyDue(id, H({ lastAutoRequestedAt: new Date(NOW - 60_000), lastAutoFailed: true }), NOW) === (NOW - 60_000 < slot)
      && sch.securityKeyDue(id, H({ lastAutoRequestedAt: new Date(Math.max(slot, NOW - 7 * 3_600_000)), lastAutoFailed: true }), Math.max(slot, NOW - 7 * 3_600_000) + 7 * 3_600_000));
  check('due: an agent too old for a key is never asked for it', JSON.stringify(sch.dueSecurityKeys(id, NOW, all(H()), (x) => x === 'security_baseline')) === JSON.stringify(SECURITY_SIX.slice(0, 5)));
  const q = sch.securityQuietUntil(id, all(H({ lastCompletedAt: new Date(slot + 1) })), NOW, 3_600_000);
  check('quiet: until the next slot, capped at an hour; none while a run is open', q !== null && q > NOW && q <= NOW + 3_600_000 && sch.securityQuietUntil(id, all(H({ open: true })), NOW, 3_600_000) === null);
  check('SECURITY_SWEEP: only the exact word "off" turns it off', !sch.securitySweepEnabled({ SECURITY_SWEEP: 'off' }) && sch.securitySweepEnabled({}) && sch.securitySweepEnabled({ SECURITY_SWEEP: 'OFF' }) && sch.securitySweepEnabled({ SECURITY_SWEEP: 'false' }));
  check('at most 60 scheduled security runs a minute per API process', sch.SECURITY_PER_MINUTE === 60 && sch.SECURITY_RETRY_MINUTES === 360);
}

// ── The palette guard over the new collector ────────────────────────────────
const signed = w.buildSignedWindowsScript('0.120.0');
const legacy = w.buildLegacyWindowsScript({ version: '1.4.1', host: 'portal.example.com', key: 'A'.repeat(43) + '=', agentVersion: '0.120.0', fallbackVersion: '1.4.1' });
for (const script of [signed, legacy]) {
  const reporting = script.slice(script.indexOf('$aus = Get-Content'), script.indexOf('$TRAY_EXE =', script.indexOf('$aus = Get-Content')));
  check('optional heartbeat fields have fixed, non-sensitive fallback messages',
    (reporting.match(/catch \{ Write-Verbose '[A-Za-z ]+ unavailable\.' \}/g) ?? []).length === 7 && !/catch\s*\{\s*\}/.test(reporting));
}
check('only the signed agent has metric buffer fallbacks',
  (signed.match(/Write-Verbose 'Metric buffer /g) ?? []).length === 3 && !legacy.includes("Write-Verbose 'Metric buffer "));
// ── The agent block holds the catalog's spec lines, written out ──────────────
{
  const sp = b.psSpecLines();
  check('windows-script.ts imports nothing (the signed installer and the Windows lab load it alone)', !/^import\s/m.test(readFileSync(join(here, '..', 'src', 'public', 'windows-script.ts'), 'utf8')));
  check('the signed script holds every registry spec line exactly as psSpecLines renders it', signed.includes(`    $specs = @(\n${sp.reg}\n    )`));
  check('the signed script holds every Defender hint line exactly as psSpecLines renders it', signed.includes(`foreach ($h in @(\n${sp.hints}\n            ))`));
}
const hbOf = (s) => /\$hbBody = @'\r?\n([\s\S]*?)\r?\n'@/.exec(s)[1];
const palOf = (hb) => hb.slice(hb.indexOf(`\n${w.PALETTE_BLOCK_START}`) + 1, hb.indexOf(`\n${w.SNAPSHOT_BLOCK_START}`) + 1);
const diagOf = (hb) => hb.slice(hb.indexOf('# ---- Diagnostics catalog (0.31)'), hb.indexOf('# ---- Monitoring (0.29)'));
{
  const pal = palOf(hbOf(signed));
  const fn = pal.slice(pal.indexOf('function Get-Rem0tePalBaseline'));
  check('the collector is inside the guarded palette block, in both installer variants', pal.includes('function Get-Rem0tePalBaseline {') && pal === palOf(hbOf(legacy)));
  check('the guard passes the shipped script', w.assertPaletteBlockSafe(signed) === signed);
  check('the switch calls it once, with no parameters', /'security_baseline' \{ \$out = Get-Rem0tePalBaseline \}/.test(diagOf(hbOf(signed))) && /\$diagKeys = @\([^)]*'signed_in_sessions', 'security_baseline', 'app_control_audit'\)/.test(diagOf(hbOf(signed))));
  check('the collector reads exclusions only through the counter', (fn.match(/Exclusion(Path|Extension|Process)/g) ?? []).length === 3 && /Get-Rem0tePalCount \$m\.ExclusionPath\)/.test(fn) && !/\$m\.Exclusion\w+\s*[|;\]]/.test(fn));
  check('the collector names no command line, executable path, SID value or user', !/CommandLine|\.Path\b|ExecutablePath|\.UserName|IncludeUserName/.test(fn) && (fn.match(/\.SID\b/g) ?? []).length === 1);
  check('the collector changes nothing: Get-*, Test-Path and its own helpers only', [...new Set([...fn.replace(/'[^'\n]*'/g, "''").matchAll(/\b[A-Z][a-z]+-[A-Z][A-Za-z0-9]+\b/g)].map((m) => m[0]))].every((x) => /^Get-/.test(x) || x === 'Test-Path' || x === 'Select-Object'));
  const refuses = (label, from, to) => {
    const i = signed.indexOf(from, signed.indexOf('function Get-Rem0tePalBaseline'));
    if (i < 0 || i > signed.indexOf(`\n${w.SNAPSHOT_BLOCK_START}`)) { failures.push(`guard mutation "${label}": anchor not found in the collector`); return; }
    const mutated = signed.slice(0, i) + to + signed.slice(i + from.length);
    let threw = null;
    try { w.assertPaletteBlockSafe(mutated); } catch (e) { threw = String(e.message); }
    check(`the palette guard refuses ${label} in the collector`, !!threw, 'it accepted the mutated script');
  };
  const A = "$smb = @{ read = $false; enabled = $null; error = $null }";
  refuses('Set-MpPreference', A, `${A}; Set-MpPreference -DisableRealtimeMonitoring $true`);
  refuses('Set-ItemProperty', A, `${A}; Set-ItemProperty -LiteralPath 'HKLM:\\x' -Name y -Value 0`);
  refuses('Disable-LocalUser', A, `${A}; Disable-LocalUser -Name Guest`);
  refuses('Set-SmbServerConfiguration', A, `${A}; Set-SmbServerConfiguration -EnableSMB1Protocol $false`);
  refuses('a command line read', A, `${A}; $q = (Get-CimInstance Win32_Process).CommandLine`);
  refuses('an environment read', A, `${A}; $q = $env:USERNAME`);
  refuses('a second call operator', A, `${A}; & 'reg.exe' 'query' 'HKLM'`);
}

// ── PowerShell: parse, then run the collector against stubs (optional) ─────
const pwsh = process.env.PWSH || (spawnSync('pwsh', ['-v']).status === 0 ? 'pwsh' : null);
if (!pwsh || (process.env.PWSH && !existsSync(process.env.PWSH))) console.log('  (pwsh not found: the PowerShell is not parsed or executed)');
else {
  const dir = mkdtempSync(join(tmpdir(), 'rem0te-pssec-'));
  writeFileSync(join(dir, 'signed.ps1'), signed);
  writeFileSync(join(dir, 'legacy.ps1'), legacy);
  writeFileSync(join(dir, 'hb.ps1'), hbOf(signed));
  writeFileSync(join(dir, 'parse.ps1'), `
$bad = 0
foreach ($f in $args) { $t = $null; $e = $null; [System.Management.Automation.Language.Parser]::ParseFile($f, [ref]$t, [ref]$e) | Out-Null; if ($e.Count) { $bad++; Write-Output ("$f : " + $e[0].Message + ' @ line ' + $e[0].Extent.StartLineNumber) } }
exit $bad`);
  const pr = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, 'parse.ps1'), join(dir, 'signed.ps1'), join(dir, 'legacy.ps1'), join(dir, 'hb.ps1')], { encoding: 'utf8' });
  check('pwsh: the signed and legacy installers and the heartbeat parse with no errors', pr.status === 0, pr.stdout + pr.stderr);

  // Registry worlds: path → values (or THROW for a key that exists but cannot be read).
  const MDM = b.MDM_ROOT;
  const put = (m, path, name, value) => { (m[path] ??= {})[name] = value; };
  const GOOD = { uacEnableLua: 1, uacConsentPromptBehaviorAdmin: 2, uacPromptOnSecureDesktop: 1, smb1ClientStart: 4, lmCompatibilityLevel: 5, restrictSendingNtlm: 1, rdpDenyConnections: 0, rdpUserAuthentication: 1, lsaRunAsPpl: 2, psScriptBlockLogging: 1, psModuleLogging: 1, noDriveTypeAutoRun: 255, restrictAnonymous: 1, restrictAnonymousSam: 1 };
  const hardenedReg = {};
  for (const s of b.REG_VALUES) put(hardenedReg, s.path, s.name, GOOD[s.id]);
  put(hardenedReg, b.REG_VALUES.find((s) => s.id === 'rdpUserAuthentication').policy.path, 'UserAuthentication', 1);
  put(hardenedReg, `${MDM}\\LocalPoliciesSecurityOptions`, 'UserAccountControl_RunAllAdministratorsInAdminApprovalMode', 1);
  for (const h of b.DEFENDER_HINTS.filter((x) => x.id === 'asr')) put(hardenedReg, `${MDM}\\${h.mdm.area}`, h.mdm.name, 1);
  // 0.243 (§239): every removable storage class denied by policy.
  put(hardenedReg, b.DC_RS_ROOT, 'Deny_All', 1);
  const weakReg = {};
  put(weakReg, 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 'EnableLUA', 0);
  put(weakReg, 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System', 'ConsentPromptBehaviorAdmin', 0);
  weakReg['HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'] = 'THROW';
  put(weakReg, 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\mrxsmb10', 'Start', 2);
  put(weakReg, 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server', 'fDenyTSConnections', 0);
  put(weakReg, 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp', 'UserAuthentication', 0);
  const worlds = {
    hardened: { reg: hardenedReg, smb: '$false', dg: '[pscustomobject]@{ VirtualizationBasedSecurityStatus = 2; SecurityServicesRunning = @(1, 2); SecurityServicesConfigured = @(1, 2); CodeIntegrityPolicyEnforcementStatus = 2; UsermodeCodeIntegrityPolicyEnforcementStatus = 2 }', guestEnabled: '$false', mp: { asr: "@('56A863A9-875E-4185-98A7-B882C64B5CE5', 'D4F940AB-401B-4EFC-AADC-AD5F3C50688A')", acts: '@(1, 6)', pua: 1, maps: 2, np: 1, cfa: 1, exPath: '$null', exExt: '$null', exProc: '$null' }, tcp: true, certs: 'good' },
    weak: { reg: weakReg, smb: '$true', dg: 'throw "Invalid namespace"', guestEnabled: '$true', mp: { asr: "@('56A863A9-875E-4185-98A7-B882C64B5CE5')", acts: '@(2)', pua: 0, maps: 0, np: 0, cfa: 0, exPath: "@('C:\\secret-exclusion', 'D:\\another-secret')", exExt: "@('.secretext')", exProc: "@('secretproc.exe')" }, tcp: true, certs: 'bad' },
    server: { reg: {}, smb: 'THROW', dg: '[pscustomobject]@{ VirtualizationBasedSecurityStatus = 0; SecurityServicesRunning = @(0); SecurityServicesConfigured = @() }', guestEnabled: null, mp: null, tcp: false, certs: 'THROW' },
  };
  const posts = join(dir, 'posts.txt');
  const blk = diagOf(hbOf(signed));
  // 0.140 (§132): the LocalMachine certificate stores, dated from AT (the judges' evidence time).
  const certStub = (kind) => {
    if (kind === 'THROW') return "throw 'Access is denied.'";
    const at = `[datetime]::Parse('${AT}').ToUniversalTime()`;
    const cert = (t, subj, iss, days) => `[pscustomobject]@{ Thumbprint = '${t.repeat(40)}'; Subject = '${subj}'; Issuer = '${iss}'; NotAfter = (${at}).AddDays(${days}); HasPrivateKey = $true }`;
    const my = kind === 'good' ? [cert('A', 'CN=SECRET-SUBJECT-pc', 'CN=Lab Root', 400)] : [cert('B', 'CN=SECRET-SUBJECT-self', 'CN=SECRET-SUBJECT-self', 5), cert('C', 'CN=SECRET-SUBJECT-old', 'CN=Lab Root', -3)];
    return `switch -Exact ([string]$LiteralPath) { 'Cert:\\LocalMachine\\Root' { @(${cert('1', 'CN=Lab Root', 'CN=Lab Root', 4000)}) } 'Cert:\\LocalMachine\\My' { @(${my.join(', ')}) } default { @() } }`;
  };
  const stubs = (name) => {
    const x = worlds[name];
    writeFileSync(join(dir, `reg-${name}.json`), JSON.stringify(x.reg));
    return `
$ErrorActionPreference = 'Continue'
$id = '123456789'; $state = [pscustomobject]@{ agentSecret = 'secretsecretsecret'; host = 'portal.test' }
$resp = Get-Content -Raw '${join(dir, 'resp.json')}' | ConvertFrom-Json
$regWorld = Get-Content -Raw '${join(dir, `reg-${name}.json`)}' | ConvertFrom-Json -AsHashtable
function Invoke-RestMethod { param($Uri, $Method, $Body, $ContentType, [switch]$UseBasicParsing, $TimeoutSec, $ErrorAction) Add-Content -LiteralPath '${posts}' -Value ($Uri + ' ' + $Body) }
function Test-Path { param($LiteralPath, $Path, $PathType) return $regWorld.ContainsKey([string]$LiteralPath) }
function Get-ItemProperty { param($LiteralPath, $ErrorAction) $v = $regWorld[[string]$LiteralPath]; if ($v -is [string]) { throw 'Requested registry access is not allowed.' }; [pscustomobject]$v }
function Get-SmbServerConfiguration { param($ErrorAction) ${x.smb === 'THROW' ? "throw 'The term Get-SmbServerConfiguration is not recognized'" : `[pscustomobject]@{ EnableSMB1Protocol = ${x.smb}; EnableSMB2Protocol = $true }`} }
function Get-CimInstance { param($ClassName, $Namespace, $Filter, $ErrorAction) ${x.dg} }
function Get-LocalUser { param($ErrorAction) @(
  [pscustomobject]@{ Name = 'Administrator'; SID = 'S-1-5-21-1111-2222-3333-500'; Enabled = $false },
  ${x.guestEnabled === null ? '' : `[pscustomobject]@{ Name = 'Gast-renamed'; SID = 'S-1-5-21-1111-2222-3333-501'; Enabled = ${x.guestEnabled} },`}
  [pscustomobject]@{ Name = 'alice'; SID = 'S-1-5-21-1111-2222-3333-1001'; Enabled = $true }) }
${x.mp ? `function Get-MpPreference { param($ErrorAction) [pscustomobject]@{ AttackSurfaceReductionRules_Ids = ${x.mp.asr}; AttackSurfaceReductionRules_Actions = ${x.mp.acts}; PUAProtection = ${x.mp.pua}; MAPSReporting = ${x.mp.maps}; EnableNetworkProtection = ${x.mp.np}; EnableControlledFolderAccess = ${x.mp.cfa}; ExclusionPath = ${x.mp.exPath}; ExclusionExtension = ${x.mp.exExt}; ExclusionProcess = ${x.mp.exProc} } }` : ''}
function Get-Process { param($Name, [switch]$IncludeUserName, $ErrorAction) @(
  [pscustomobject]@{ Id = 4; ProcessName = 'System'; CommandLine = 'SECRET-CMDLINE'; Path = 'C:\\SECRET-PATH\\x.exe' },
  [pscustomobject]@{ Id = 1200; ProcessName = 'svchost'; CommandLine = 'svchost.exe -k SECRET-CMDLINE'; Path = 'C:\\Windows\\System32\\svchost.exe' },
  [pscustomobject]@{ Id = 3000; ProcessName = 'evil;rm'; CommandLine = 'x'; Path = 'C:\\SECRET-PATH\\e.exe' }) }
function Get-NetTCPConnection { param($State, $ErrorAction) ${x.tcp ? `@(
  [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 445; OwningProcess = 4 },
  [pscustomobject]@{ LocalAddress = '::'; LocalPort = 445; OwningProcess = 4 },
  [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 445; OwningProcess = 4 },
  [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 3389; OwningProcess = 1200 },
  [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 9999; OwningProcess = 3000 })` : "throw 'Get-NetTCPConnection: access denied'"} }
function Get-ChildItem { param($LiteralPath, $ErrorAction) ${certStub(x.certs)} }
${blk}
`;
  };
  const runWorld = (name) => {
    writeFileSync(join(dir, 'run.ps1'), stubs(name));
    writeFileSync(join(dir, 'resp.json'), JSON.stringify({ data: { diagnostics: [{ id: 'secaaaaaaaaaaaaaaaaaaaaaa', key: 'security_baseline' }] } }));
    rmSync(posts, { force: true });
    const rr = spawnSync(pwsh, ['-NoProfile', '-File', join(dir, 'run.ps1')], { encoding: 'utf8', timeout: 120_000 });
    if (rr.status !== 0) failures.push(`pwsh ${name}: ${rr.stderr}`);
    const ls = existsSync(posts) ? readFileSync(posts, 'utf8').trim().split('\n').filter(Boolean) : [];
    return ls.map((l) => { const sp = l.indexOf(' '); return { uri: l.slice(0, sp), ...JSON.parse(l.slice(sp + 1)) }; });
  };
  const R = {};
  for (const name of Object.keys(worlds)) {
    const seq = runWorld(name);
    R[name] = seq;
    check(`pwsh ${name}: security_baseline reports running, then completed, to /enrollment/diagnostic-result with the device secret`,
      seq.length === 2 && seq[0].state === 'running' && seq[1].state === 'completed' && seq.every((x) => x.uri === 'https://portal.test/api/v1/enrollment/diagnostic-result' && x.agentSecret === 'secretsecretsecret'), JSON.stringify(seq).slice(0, 600));
  }
  const raw = (name) => R[name]?.find((x) => x.state === 'completed')?.result ?? null;
  const J = (name) => statuses(judgeAll(S(raw(name))));
  const allText = JSON.stringify(R);
  check('pwsh: no exclusion, command line, executable path, account name or SID in any post',
    !/secret-exclusion|another-secret|secretext|secretproc|SECRET-CMDLINE|SECRET-PATH|Gast-renamed|alice|S-1-5-21/.test(allText), allText.match(/.{30}(secret|SECRET|S-1-5-21|Gast|alice).{20}/i)?.[0]);
  for (const name of Object.keys(worlds)) {
    const s = S(raw(name));
    check(`pwsh ${name} → server: sanitises and fits the cap`, !!s && c.capResult(s, c.resultCapFor('security_baseline')).truncated === false);
  }
  const hard = J('hardened');
  const baselineIds = k.controlsForKey('security_baseline').map((x) => x.id);
  check('pwsh hardened: every baseline control passes', baselineIds.every((id) => hard[id] === 'pass'), JSON.stringify(hard));
  const hj = judgeAll(S(raw('hardened')));
  check('pwsh hardened: RDP is named as Group Policy\'s, UAC and ASR as the MDM\'s', hj['win.rdp.nla'].managedBy === 'group_policy' && hj['win.uac.enabled'].managedBy === 'mdm' && hj['win.defender.asr'].managedBy === 'mdm', JSON.stringify([hj['win.rdp.nla'], hj['win.uac.enabled'], hj['win.defender.asr']]));
  const hs = S(raw('hardened'));
  check('pwsh hardened: listeners de-duplicated, process names kept only when they pass the rule', hs.listeners.read === true && hs.listeners.count === 4 && hs.listeners.ports.length === 4 && hs.listeners.ports.find((p) => p.port === 3389)?.process === 'svchost' && hs.listeners.ports.find((p) => p.port === 9999)?.process === null, JSON.stringify(hs.listeners));
  const weak = J('weak');
  check('pwsh weak: UAC, admin prompt, SMB1 server and client, RDP NLA, guest, logging, AutoRun, ASR, PUA, cloud, network protection, CFA and exclusions fail',
    ['win.uac.enabled', 'win.uac.admin_prompt', 'win.smb1.server_disabled', 'win.smb1.client_disabled', 'win.rdp.nla', 'win.guest.disabled', 'win.powershell.script_block_logging', 'win.powershell.module_logging', 'win.autorun.disabled', 'win.defender.asr', 'win.defender.pua', 'win.defender.cloud', 'win.defender.network_protection', 'win.defender.controlled_folders', 'win.defender.exclusions'].every((id) => weak[id] === 'fail'), JSON.stringify(weak));
  check('pwsh weak: the unreadable Lsa key and Device Guard are unknown, never a default', ['win.ntlm.lm_compat', 'win.lsa.protection', 'win.anonymous.sam', 'win.anonymous.shares', 'win.credential_guard.running', 'win.vbs.running'].every((id) => weak[id] === 'unknown'), JSON.stringify(weak));
  check('pwsh weak: a self-signed certificate expiring in five days and an expired one fail all three certificate controls (0.140, §132)', ['win.certs.expiring', 'win.certs.expired', 'win.certs.untrusted'].every((id) => weak[id] === 'fail'), JSON.stringify(weak));
  check('pwsh: no certificate subject in any post (0.140, §132)', !/SECRET-SUBJECT/.test(allText));
  const ws = S(raw('weak'));
  check('pwsh weak: exclusions arrive as counts (2 paths, 1 extension, 1 process)', ws.defender.exclusionCounts.path === 2 && ws.defender.exclusionCounts.extension === 1 && ws.defender.exclusionCounts.process === 1);
  const serv = J('server');
  check('pwsh server: no Defender → its controls are not applicable; SMB unreadable, no guest, no keys → unknown; VBS off → fail',
    ['win.defender.asr', 'win.defender.pua', 'win.defender.cloud', 'win.defender.network_protection', 'win.defender.controlled_folders', 'win.defender.exclusions'].every((id) => serv[id] === 'not_applicable')
      && ['win.smb1.server_disabled', 'win.guest.disabled', 'win.lsa.protection', 'win.rdp.nla'].every((id) => serv[id] === 'unknown') && serv['win.vbs.running'] === 'fail' && serv['win.credential_guard.running'] === 'fail', JSON.stringify(serv));
  const ss = S(raw('server'));
  check('pwsh server: a listener list Windows refused is unread, with its error', ss.listeners.read === false && ss.listeners.ports.length === 0 && !!ss.listeners.error);
  rmSync(dir, { recursive: true, force: true });
}

for (const f of failures) console.log(`  ✗ ${f}`);
console.log(`unit-security-findings: ${passed} passed, ${failures.length} failed`);
process.exit(failures.length ? 1 : 0);
