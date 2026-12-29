#!/usr/bin/env node
/**
 * Removable storage (0.267, §270, sec.removable-storage):
 * windows.storage.removable@1, the portal half.
 *
 *   - the catalog entry: high impact, one device, not direct, not offered to
 *     ClientSt0r, undone by itself (restore), safe to repeat, the warnings
 *     that matter, the agent's same flags;
 *   - the closed parameters take exactly what the agent's Go parser takes,
 *     and refuse the same hostile values; the classes, GUIDs, tokens and what
 *     each mode sets are the agent's, character for character;
 *   - the refusal reasons the console explains are the agent's own;
 *   - storage.removable is a confirm key, off by default;
 *   - the three policy-only controls: settable, never stored as findings or
 *     scored, judged from the baseline's deviceControl section; unknown is
 *     never a pass; a policy requires at most one mode, and two required on
 *     one device from different assignments are a conflict;
 *   - the device page's view: who set the values, and the restore a run
 *     offers is exactly the values it read before writing.
 *
 * No database, no signer, no agent. Needs `nest build` (reads dist/).
 */
import path from 'node:path';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const here = path.dirname(fileURLToPath(import.meta.url));
const dist = path.join(here, '..', 'dist');
const ROOT = path.join(here, '..', '..', '..');
const cat = require(path.join(dist, 'actions/catalog.js'));
const k = require(path.join(dist, 'security-center/controls.js'));
const pol = require(path.join(dist, 'security-center/policies.js'));
const rsv = require(path.join(dist, 'removable-storage/removable-storage.js'));
const confirm = require(path.join(dist, 'security-controls/confirm-catalog.js'));
const goSrc = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/removablestorage.go'), 'utf8');
const goCat = readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/catalog.go'), 'utf8');
const svcSrc = readFileSync(path.join(ROOT, 'apps/api/src/removable-storage/removable-storage.service.ts'), 'utf8');

let passed = 0; const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);
const P = cat.RemovableStorageParams;
const ok = (v) => P.safeParse(v).success;

// ── The catalog entry ──────────────────────────────────────────────────────
const a = cat.REMOVABLE_STORAGE;
check('it is the fifteenth action, after the update uninstall and before the local administrator rotation (0.268), the two application-control actions (0.269) and the Linux actions', cat.CATALOG.length === 38 && cat.CATALOG[14] === a && cat.CATALOG[13] === cat.UPDATE_UNINSTALL && cat.CATALOG[15] === cat.LOCAL_ADMIN_ROTATE && cat.CATALOG[16] === cat.APPLOCKER_APPLY && cat.CATALOG[18] === cat.DISK_CLEANUP && cat.CATALOG[19] === cat.LINUX_HEALTH_CHECK && a.id === 'windows.storage.removable' && a.version === 1);
check('high impact anywhere, one device, not from the Actions tab, not offered to ClientSt0r',
  a.risk([{ deviceClass: 'WORKSTATION' }]) === 'high' && a.maxTargets === 1 && a.direct === false && a.integration === false && /Security tab/.test(a.indirectVia));
check('undone by itself (restore), and safe to repeat', a.rollback.kind === 'inverse' && a.rollback.via === a.id && a.repeat.safe === true);
check('the agent declares the same: id, one target, high, its Precheck, inverse rollback via itself, repeatable',
  /ID: "windows\.storage\.removable", Version: 1, MaxTargets: 1,\s*ParamsOK:\s+storageParamsOK,\s*Risk:\s+func\(int, int\) string \{ return "high" \},\s*Precheck:\s+removableStoragePrecheck,[\s\S]{0,200}?Rollback:\s+Rollback\{Kind: RollbackInverse, Via: "windows\.storage\.removable"\},\s*Repeatable:\s+true,/.test(goCat));
check('never direct (neverDirect, the owner\'s decision of 2026-12-22, beside 0.268\'s local administrator rotation, 0.269\'s application control and 0.275\'s Proxmox VE node maintenance and reboot and, changed in 0.315.0 at the owner\'s decision of 2026-12-28, installing and removing a Linux package and (0.315.1) reinstalling RustDesk on Linux: validatePlanAction refuses a direct plan at the portal and the signer), not destructive; the portal and the agent refuse direct mode too',
  a.neverDirect === true && a.destructive === undefined && cat.CATALOG.filter((x) => x.neverDirect).map((x) => x.id).join() === 'windows.agent.remove,windows.storage.removable,windows.localadmin.rotate,windows.applocker.apply,windows.applocker.enforce,linux.pve.node.maintenance,linux.pve.node.reboot,linux.software.install,linux.software.uninstall,linux.rustdesk.reinstall'
  && cat.validatePlanAction({ action: { id: a.id, version: 1 }, params: { mode: 'block', classes: ['removable_disks'] }, targets: [{ endpointId: 'e', rustdeskId: '123456789', deviceClass: 'WORKSTATION' }], artifact: { target: 'windows/rem0te-agent.exe' }, policy: { risk: 'high', approvalsRequired: 0, customerSignoff: false, approval: 'direct' }, window: { notBefore: '2026-12-22T10:00:00Z', notAfter: '2026-12-22T11:00:00Z' } }).reason === 'direct_not_allowed' && /approval === 'direct'\) return no\(/.test(svcSrc) && /if p\.Policy\.Approval != "" \{\s*return refuse\("direct_not_allowed"/.test(goSrc));
check('the warnings say who is affected, connected drives, Group Policy or MDM replaces it, it never fights another manager, removing the agent leaves it, and it is unproven',
  [/stops everyone/, /already connected/, /next refresh/, /never fights another manager/, /Removing the Rem0te agent/, /not yet blocked a real USB drive/].every((re) => a.warnings.some((w) => re.test(w))), j(a.warnings));
check('it says what it never proves: a drive refused, a refresh, Defender device control', a.doesNotProve.length === 3 && /drive/.test(a.doesNotProve[0]));

// ── The closed parameters, the same as the agent's ─────────────────────────
const goClasses = [...goSrc.matchAll(/\{"([a-z_]+)", "(\{[0-9A-Fa-f-]+\})"\}/g)].map((m) => [m[1], m[2]]);
check('the classes and their GUIDs are the agent\'s, in order', j(goClasses) === j(cat.STORAGE_CLASSES.map((c) => [c, cat.STORAGE_CLASS_INFO[c].guid])), j(goClasses));
check('the tokens are the agent\'s', /var StorageTokens = \[\]string\{"absent", "0", "1"\}/.test(goSrc) && j(cat.STORAGE_TOKENS) === j(['absent', '0', '1']));
check('the modes are the agent\'s (restore only built from a recorded run)', /var StorageModes = \[\]string\{"block", "read_only", "allow", "restore"\}/.test(goSrc) && j(cat.STORAGE_MODES) === j(['block', 'read_only', 'allow']));
check('what each mode sets is the agent\'s',
  /case "block":\s*return StoragePair\{Read: "1", Write: "1"\}\s*case "read_only":\s*return StoragePair\{Read: "absent", Write: "1"\}\s*case "allow":\s*return StoragePair\{Read: "absent", Write: "absent"\}/.test(goSrc)
  && j(cat.STORAGE_TARGET) === j({ block: { read: '1', write: '1' }, read_only: { read: 'absent', write: '1' }, allow: { read: 'absent', write: 'absent' } }));
check('the agent writes only Deny_Read and Deny_Write under the one key', /const StoragePolicyKey = `SOFTWARE\\Policies\\Microsoft\\Windows\\RemovableStorageDevices`/.test(goSrc)
  && !/Deny_Execute"\s*\)/.test(goSrc) && /if name != ValueDenyRead && name != ValueDenyWrite \{/.test(goSrc));
const good = [
  { mode: 'block', classes: ['removable_disks'] },
  { mode: 'allow', classes: ['removable_disks', 'cd_dvd', 'wpd', 'tape'] },
  { mode: 'read_only', classes: ['cd_dvd'] },
  { mode: 'restore', classes: ['wpd'], previous: { wpd: { read: '0', write: 'absent' } } },
];
for (const g of good) check(`accepts ${j(g)}`, ok(g));
const bad = [
  {}, { mode: 'Block', classes: ['removable_disks'] }, { mode: 'deny', classes: ['removable_disks'] }, { mode: 'block' }, { mode: 'block', classes: [] },
  { mode: 'block', classes: ['floppy'] }, { mode: 'block', classes: ['cd_dvd', 'removable_disks'] }, { mode: 'block', classes: ['removable_disks', 'removable_disks'] },
  { mode: 'block', classes: 'removable_disks' }, { mode: 'block', classes: ['removable_disks'], denyAll: true }, { mode: 'block', classes: ['removable_disks'], previous: {} },
  { mode: 'block', classes: ['{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}'] }, { mode: 'allow', classes: ['removable_disks\\..\\..\\Run'] },
  { mode: 'restore', classes: ['removable_disks'] },
  { mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: '2', write: '1' } } },
  { mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: '1' } } },
  { mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: '1', write: '1', execute: '1' } } },
  { mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: '1', write: '1' }, cd_dvd: { read: '1', write: '1' } } },
  { mode: 'restore', classes: ['removable_disks'], previous: { cd_dvd: { read: '1', write: '1' } } },
  { mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: 1, write: '1' } } },
];
for (const b of bad) check(`refuses ${j(b)}`, !ok(b));
check('the Go test refuses the same hostile list (twenty-one cases there, twenty here plus a non-object)', (readFileSync(path.join(ROOT, 'tools/windows-installer/internal/action/removablestorage_test.go'), 'utf8').match(/^\t\t\{"mode"|^\t\t\{\},/gm) ?? []).length >= 20);

// ── The refusals the console explains are the agent's ──────────────────────
const goReasons = new Set([...goSrc.matchAll(/Reason: "([a-z_]+)"/g)].map((m) => m[1]).concat([...goSrc.matchAll(/refuse\("([a-z_]+)"/g)].map((m) => m[1])).concat([...goSrc.matchAll(/r\.Reason, r\.Detail = "[a-z]+", "([a-z_]+)"/g)].map((m) => m[1])));
const words = Object.keys(cat.REMOVABLE_STORAGE_REFUSALS);
check('every reason explained is one the agent gives', words.every((w) => goReasons.has(w)), words.filter((w) => !goReasons.has(w)).join(', '));
check('every reason the agent gives a person (not params or availability) is explained',
  [...goReasons].filter((x) => !['params_not_allowed', 'no_storage_policy'].includes(x)).every((x) => words.includes(x)), [...goReasons].filter((x) => !words.includes(x)).join(', '));

// ── The confirm key ────────────────────────────────────────────────────────
const key = confirm.CONFIRM_CATALOG.find((x) => x.key === 'storage.removable');
check('storage.removable is a confirm key, off by default', key?.default === 'off' && /0\.267/.test(key.description));
check('the request asks for it before createPlan', svcSrc.indexOf("assertFresh(freshMethod, { action: 'storage.removable'") > 0 && svcSrc.indexOf("assertFresh(freshMethod, { action: 'storage.removable'") < svcSrc.indexOf('this.actions.createPlan('));

// ── The policy-only controls ───────────────────────────────────────────────
const IDS = ['win.removable_storage.blocked', 'win.removable_storage.read_only', 'win.removable_storage.allowed'];
const cs = IDS.map((id) => k.controlById(id));
check('three settable Windows controls, policy only', cs.every((c) => c && c.platform === 'windows' && c.desired === 'state' && c.policyOnly === true && c.authority && c.severity === 'low'));
check('never stored as findings or scored: not in controlsForPlatform, controlsForKey or FINDING_CONTROLS', !k.controlsForPlatform('windows').some((c) => IDS.includes(c.id)) && !k.controlsForKey('security_baseline').some((c) => IDS.includes(c.id)) && !k.FINDING_CONTROLS.some((c) => IDS.includes(c.id)) && k.FINDING_CONTROLS.length === k.CONTROLS.length - 3);
check('a policy may name them', pol.settableControls().filter((c) => IDS.includes(c.id)).length === 3);
const set = (value) => ({ state: 'set', value });
const NOKEY = { state: 'nokey' }, UNREAD = { state: 'unreadable' };
const VALUE_IDS = ['denyAll', 'removableDisksRead', 'removableDisksWrite', 'removableDisksExecute', 'cdDvdRead', 'cdDvdWrite', 'cdDvdExecute', 'wpdRead', 'wpdWrite', 'tapeRead', 'tapeWrite', 'tapeExecute', 'floppyRead', 'floppyWrite', 'floppyExecute', 'mdmRemovableDiskDenyWrite', 'usbstorStart'];
const result = (over = {}, reported = true) => ({ deviceControl: { reported, removableStorage: { ...Object.fromEntries(VALUE_IDS.map((id) => [id, NOKEY])), usbstorStart: set(3), ...over }, appLocker: { read: false, collections: [], error: null }, appIdService: { read: false }, codeIntegrity: { read: false } } });
const mode = (over, reported) => k.storageMode(k.deviceControlReport(result(over, reported))).mode;
const status = (over, reported) => IDS.map((id) => k.controlById(id).judge(result(over, reported), '2026-12-22T00:00:00Z').status).join(',');
check('nothing set: allow', mode({}) === 'allow' && status({}) === 'fail,fail,pass');
check('Deny_Read and Deny_Write 1: block', mode({ removableDisksRead: set(1), removableDisksWrite: set(1) }) === 'block' && status({ removableDisksRead: set(1), removableDisksWrite: set(1) }) === 'pass,fail,fail');
check('Deny_Write 1 only: read-only', mode({ removableDisksWrite: set(1) }) === 'read_only' && status({ removableDisksWrite: set(1) }) === 'fail,pass,fail');
check('the MDM deny-write: read-only, and managed by the MDM', mode({ mdmRemovableDiskDenyWrite: set(1) }) === 'read_only' && k.controlById(IDS[1]).judge(result({ mdmRemovableDiskDenyWrite: set(1) }), null).managedBy === 'mdm');
check('Deny_All 1: block, whatever else is unread', mode({ denyAll: set(1), removableDisksRead: UNREAD }) === 'block');
check('USBSTOR disabled: block', mode({ usbstorStart: set(4) }) === 'block');
check('Deny_Read only: custom, none of the three passes', mode({ removableDisksRead: set(1) }) === 'custom' && status({ removableDisksRead: set(1) }) === 'fail,fail,fail');
check('Deny_* set to 0: not denied, allow', mode({ removableDisksRead: set(0), removableDisksWrite: set(0) }) === 'allow');
for (const id of ['denyAll', 'removableDisksRead', 'removableDisksWrite', 'mdmRemovableDiskDenyWrite', 'usbstorStart']) {
  check(`unknown: ${id} unreadable and nothing denied → unknown, never a pass`, mode({ [id]: UNREAD }) === 'unknown' && status({ [id]: UNREAD }) === 'unknown,unknown,unknown');
}
check('unknown: an agent before 0.243 → unknown', mode({}, false) === 'unknown' && status({}, false) === 'unknown,unknown,unknown');
check('unknown: a result too large → unknown', k.controlById(IDS[2]).judge({ tooLarge: true }, null).status === 'unknown');
check('unknown is never compliant (policies.controlCompliance)', pol.controlCompliance({ controlId: IDS[0], state: 'set', value: 'required' }, { status: 'unknown', checkedAt: Date.now(), excepted: false }, 'windows', Date.now()) === 'unknown'
  && pol.controlCompliance({ controlId: IDS[0], state: 'set', value: 'required' }, null, 'windows', Date.now()) === 'unknown');

// ── A policy requires at most one mode ─────────────────────────────────────
const rev = (settings) => pol.parseRevision({ schema: 1, settings });
check('one mode required: accepted', rev([{ control: IDS[0], value: 'required' }]).ok && rev([{ control: IDS[0], value: 'required' }, { control: IDS[2], value: 'not_required' }]).ok);
check('two modes required: refused conflicting_choice', rev([{ control: IDS[0], value: 'required' }, { control: IDS[1], value: 'required' }]).problem === 'conflicting_choice' && /at most one removable-storage mode/.test(pol.REVISION_PROBLEM_TEXT.conflicting_choice));
check('STORAGE_CHOICE is the three, with the action\'s modes', j(pol.STORAGE_CHOICE) === j(IDS) && j(Object.values(pol.STORAGE_CHOICE_MODE)) === j(['block', 'read_only', 'allow']));
{
  const device = { id: 'd1', customerId: 'c1', siteId: 's1', groupIds: [], os: 'windows', deviceType: 'workstation' };
  const policies = [
    { id: 'p1', name: 'Site block', customerId: 'c1', revision: 1, digest: 'x', settings: [{ control: IDS[0], value: 'required' }] },
    { id: 'p2', name: 'Device allow', customerId: 'c1', revision: 1, digest: 'y', settings: [{ control: IDS[2], value: 'required' }] },
  ];
  const as = [
    { id: 'a1', policyId: 'p1', scopeKind: 'site', customerId: 'c1', siteId: 's1', groupId: null, endpointId: null, value: null, exclude: false },
    { id: 'a2', policyId: 'p2', scopeKind: 'endpoint', customerId: 'c1', siteId: null, groupId: null, endpointId: 'd1', value: null, exclude: false },
  ];
  const eff = pol.effectivePolicy(device, policies, as);
  const two = eff.settings.filter((x) => IDS.includes(x.controlId));
  check('two modes required on one device from different assignments: both a conflict, never a winner, with the reason',
    two.length === 2 && two.every((x) => x.state === 'conflict' && x.value === null && /a device is in one mode/.test(x.reason)), j(two));
  const one = pol.effectivePolicy(device, policies, [as[0]]).settings.find((x) => x.controlId === IDS[0]);
  check('one mode required: set, as usual', one?.state === 'set' && one.value === 'required');
}

// ── The device page's view and the restore ─────────────────────────────────
const obs = (o) => ({ outcome: 'succeeded', observed: { effective: 'true', changed: '2', ...o } });
const run = rsv.appliedRun('j1', 1000, { mode: 'block', classes: ['removable_disks'] }, obs({ 'before.removable_disks.read': 'absent', 'before.removable_disks.write': '0', 'after.removable_disks.read': '1', 'after.removable_disks.write': '1' }));
check('a run: its classes and the values before and after', run && j(run.before) === j({ removable_disks: { read: 'absent', write: '0' } }) && j(run.after) === j({ removable_disks: { read: '1', write: '1' } }));
check('not a run: not succeeded, not effective, a token outside the list, an unknown class',
  rsv.appliedRun('j', 1, { mode: 'block', classes: ['removable_disks'] }, { outcome: 'failed', observed: {} }) === null
  && rsv.appliedRun('j', 1, { mode: 'block', classes: ['removable_disks'] }, obs({ effective: 'false' })) === null
  && rsv.appliedRun('j', 1, { mode: 'block', classes: ['removable_disks'] }, obs({ 'before.removable_disks.read': 'other', 'before.removable_disks.write': '0', 'after.removable_disks.read': '1', 'after.removable_disks.write': '1' })) === null
  && rsv.appliedRun('j', 1, { mode: 'block', classes: ['floppy'] }, obs({})) === null);
const rp = rsv.restoreParams(run);
check('the restore names exactly the values read before, and the catalog accepts it', j(rp) === j({ mode: 'restore', classes: ['removable_disks'], previous: { removable_disks: { read: 'absent', write: '0' } } }) && ok(rp));
check('a run that wrote nothing offers no restore', rsv.restoreParams({ ...run, changed: 0 }) === null);
const view = (over, at, last) => rsv.storageView(k.deviceControlReport(result(over)), at, last);
check('who set it: Rem0te, when the values are what it read back', view({ removableDisksRead: set(1), removableDisksWrite: set(1) }, 2000, run).managedBy === 'rem0te');
check('who set it: changed since Rem0te set it', view({ removableDisksRead: set(0), removableDisksWrite: set(1) }, 2000, run).managedBy === 'changed');
check('who set it: not read since Rem0te\'s change (the report is older)', view({}, 500, run).managedBy === 'not_read_since');
check('who set it: something else, never Rem0te, when no run applied it', view({ removableDisksWrite: set(1) }, 2000, null).managedBy === 'other');
check('who set it: nobody', view({}, 2000, null).managedBy === 'none' && view({}, 2000, null).mode === 'allow');
check('who set it: an MDM, said as one', view({ mdmRemovableDiskDenyWrite: set(1) }, 2000, null).managedBy === 'other' && /MDM/.test(view({ mdmRemovableDiskDenyWrite: set(1) }, 2000, null).managedWords));
check('who set it: unknown when a class value could not be read', view({ cdDvdWrite: UNREAD }, 2000, null).managedBy === 'unknown');
check('the service refuses where the newest report shows an MDM, before any plan', /STORAGE_MANAGED_ELSEWHERE/.test(svcSrc) && svcSrc.indexOf('STORAGE_MANAGED_ELSEWHERE') < svcSrc.indexOf('this.actions.createPlan('));
check('the restore is built only from the newest recorded run, never from the request body', /const params = last && last\.jobId === p\.data\.jobId \? restoreParams\(last\) : null;/.test(svcSrc) && /RestoreDto = z\.object\(\{ jobId: z\.string\(\)\.regex\(\/\^\[a-f0-9\]\{32\}\$\/\), reason: Reason, windowHours: WindowHours \}\)\.strict\(\)/.test(svcSrc));

if (failures.length) { console.error(`unit-removable-storage: ${passed} passed, ${failures.length} failed`); for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
console.log(`unit-removable-storage: ${passed} passed`);
