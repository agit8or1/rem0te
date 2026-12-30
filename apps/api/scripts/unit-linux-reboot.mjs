#!/usr/bin/env node
// Tests for Linux reboots, service restarts and Linux deployment rings
// (0.261, §263, pm.linux-reboot, pm.linux-reboot-policy,
// pm.linux-reboot-verify, pm.linux-services-restart, pm.linux-rings), run
// against dist:
//
//   node apps/api/scripts/unit-linux-reboot.mjs
//
// The pure rules: rebootDecision (unknown never reboots, never a Proxmox
// node or a container, one in flight, cooldown and the daily limit,
// deferral and escalation, the policy modes and their windows), the portal's
// own verdict on the worker's signed check (boot id, kernel, package
// database, required services), the reboot-check signature, restartRefusal
// (only units the scan listed), the Linux ring gate (unknown verification
// blocks, failure-threshold suspension, a fresh scan and a health check),
// maintenance slots (site concurrency, redundancy groups), the
// per-distribution manifests, and both catalog entries. No database, no
// portal, no network.

import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deviceKey, signStatement } from './lib/device-sign.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const R = require(join(here, '..', 'dist', 'linux-updates', 'linux-reboot.js'));
const G = require(join(here, '..', 'dist', 'linux-updates', 'linux-rings.js'));
const P = require(join(here, '..', 'dist', 'actions', 'patch-policy.js'));
const DR = require(join(here, '..', 'dist', 'actions', 'device-result.js'));
const C = require(join(here, '..', 'dist', 'actions', 'catalog.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = JSON.stringify;

const T0 = new Date('2026-12-21T10:00:00Z');
const inv = (over = {}) => ({ source: 'worker_signed', scannedAt: T0, rebootRequired: true, rebootReason: 'packages: linux-image-6.1.0-21-amd64', kernelRunning: '6.1.0-18-amd64', kernelNewest: '6.1.0-21-amd64', virt: { kind: 'kvm', container: false, privileged: null }, proxmox: null, ...over });
const policy = (over = {}) => ({ ...R.NO_POLICY, ...over });
const ctx = (over = {}) => ({
  policy: policy(), policySet: true, trigger: 'person', basis: 'required', inventory: inv(), inFlight: false, lastRebootAt: null, rebootsLast24h: 0, deferrals: 0,
  technicianSessions: 0, overrideLimits: false, ignoreSessions: false, installWindow: null, direct: false, now: T0, ...over,
});
const code = (d) => (d.ok ? 'ok' : d.code);

// ── Unknown never reboots ───────────────────────────────────────────────────
for (const trigger of ['person', 'schedule']) {
  for (const mode of ['when_required', 'install_window', 'reboot_window', 'when_authorized', 'manual_approval']) {
    const p = policy({ mode, rebootWindow: mode === 'reboot_window' ? { days: ['sun'], start: '02:00', end: '03:00', timezone: 'America/New_York' } : null });
    const d = R.rebootDecision(ctx({ trigger, policy: p, inventory: inv({ rebootRequired: null, rebootReason: 'no /run/reboot-required' }), installWindow: { notBefore: T0, notAfter: new Date(T0.getTime() + 3_600_000) } }));
    check(`required:null never leads to a reboot on the required basis (${trigger}, ${mode})`, !d.ok && (d.code === 'REBOOT_STATE_UNKNOWN' || d.code === 'AUTOMATION_NOT_ALLOWED'), code(d));
  }
}
check('automation never authorizes a reboot (the only way past an unknown requirement)', code(R.rebootDecision(ctx({ trigger: 'schedule', basis: 'authorized', policy: policy({ mode: 'when_required' }), inventory: inv({ rebootRequired: null }) }))) === 'AUTOMATION_NEEDS_REQUIRED');
check('automation only under a mode that lets it ask', code(R.rebootDecision(ctx({ trigger: 'schedule', policy: policy({ mode: 'manual_approval' }) }))) === 'AUTOMATION_NOT_ALLOWED'
  && code(R.rebootDecision(ctx({ trigger: 'schedule', policy: policy({ mode: 'when_authorized' }) }))) === 'AUTOMATION_NOT_ALLOWED');
check('a person may authorize a reboot over an unknown requirement where the policy allows it', R.rebootDecision(ctx({ basis: 'authorized', inventory: inv({ rebootRequired: null }) })).ok);
check('false is no reboot', code(R.rebootDecision(ctx({ inventory: inv({ rebootRequired: false }) }))) === 'NO_REBOOT_REQUIRED');
check('no signed scan, no reboot', code(R.rebootDecision(ctx({ inventory: null }))) === 'NO_SIGNED_SCAN' && code(R.rebootDecision(ctx({ inventory: inv({ source: 'readonly_agent' }) }))) === 'NO_SIGNED_SCAN');

// ── Never a node or a container ─────────────────────────────────────────────
const node = R.rebootDecision(ctx({ basis: 'authorized', inventory: inv({ proxmox: { node: 'pve1', pveVersion: '8.3.2', cluster: 'lab' } }) }));
check('a Proxmox VE node is refused, even authorized, and the refusal names batch 12', code(node) === 'PROXMOX_NODE' && /batch 12/.test(node.message) && /rolling-maintenance/.test(node.message));
const ct = R.rebootDecision(ctx({ basis: 'authorized', inventory: inv({ virt: { kind: 'lxc', container: true, privileged: false } }) }));
check('an LXC container is refused with "restart the container from its host"', code(ct) === 'LXC_CONTAINER' && /Restart the container from its host/.test(ct.message));
check('a container whose kind is lxc but whose flag is unknown is a container', code(R.rebootDecision(ctx({ inventory: inv({ virt: { kind: 'lxc', container: null } }) }))) === 'LXC_CONTAINER');
check('a computer that cannot tell whether it is a container is refused', code(R.rebootDecision(ctx({ inventory: inv({ virt: { kind: 'unknown', container: null } }) }))) === 'CONTAINER_UNKNOWN');

// ── Loops and duplicates ───────────────────────────────────────────────────
check('one reboot in flight per computer', code(R.rebootDecision(ctx({ inFlight: true }))) === 'REBOOT_IN_FLIGHT' && code(R.rebootDecision(ctx({ inFlight: true, overrideLimits: true }))) === 'REBOOT_IN_FLIGHT');
const recent = new Date(T0.getTime() - 2 * 3_600_000);
check('no second reboot inside the cooldown', code(R.rebootDecision(ctx({ lastRebootAt: recent }))) === 'COOLDOWN');
check('a person may override the cooldown explicitly; automation may not', R.rebootDecision(ctx({ lastRebootAt: recent, overrideLimits: true })).ok
  && code(R.rebootDecision(ctx({ trigger: 'schedule', policy: policy({ mode: 'when_required' }), lastRebootAt: recent, overrideLimits: true }))) === 'COOLDOWN');
const ahead = new Date(T0.getTime() + 15 * 60_000);
check('a reboot scheduled for later still counts for the cooldown; a cooldown of 0 is none', code(R.rebootDecision(ctx({ lastRebootAt: ahead }))) === 'COOLDOWN'
  && R.rebootDecision(ctx({ lastRebootAt: ahead, policy: policy({ cooldownHours: 0 }) })).ok);
check('the daily counter halts automation', code(R.rebootDecision(ctx({ trigger: 'schedule', policy: policy({ mode: 'when_required' }), rebootsLast24h: 2 }))) === 'DAILY_LIMIT'
  && code(R.rebootDecision(ctx({ rebootsLast24h: 2 }))) === 'DAILY_LIMIT' && R.rebootDecision(ctx({ rebootsLast24h: 2, overrideLimits: true })).ok);

// ── Sessions, deferral, escalation ─────────────────────────────────────────
const tech = R.rebootDecision(ctx({ technicianSessions: 1 }));
check('a connected technician defers the reboot', code(tech) === 'TECHNICIAN_CONNECTED' && tech.defer === true && !tech.escalate);
const last = R.rebootDecision(ctx({ technicianSessions: 1, deferrals: 2 }));
check('the deferral that reaches the maximum escalates (people are notified)', code(last) === 'TECHNICIAN_CONNECTED' && last.escalate === true);
check('automation stops at the maximum deferrals', code(R.rebootDecision(ctx({ trigger: 'schedule', policy: policy({ mode: 'when_required' }), deferrals: 3 }))) === 'ESCALATED');
check('never forced over sessions unless the policy says so', code(R.rebootDecision(ctx({ ignoreSessions: true, deferrals: 5 }))) === 'IGNORE_SESSIONS_NOT_ALLOWED'
  && code(R.rebootDecision(ctx({ ignoreSessions: true, deferrals: 1, policy: policy({ forceAfterMaxDeferrals: true }) }))) === 'IGNORE_SESSIONS_NOT_ALLOWED'
  && R.rebootDecision(ctx({ ignoreSessions: true, deferrals: 3, technicianSessions: 1, policy: policy({ forceAfterMaxDeferrals: true }) })).ok
  && code(R.rebootDecision(ctx({ trigger: 'schedule', ignoreSessions: true, deferrals: 3, policy: policy({ mode: 'when_required', forceAfterMaxDeferrals: true }) }))) === 'IGNORE_SESSIONS_NOT_ALLOWED');

// ── Modes and windows ──────────────────────────────────────────────────────
check('never reboot', code(R.rebootDecision(ctx({ policy: policy({ mode: 'never' }) }))) === 'REBOOT_POLICY_NEVER' && code(R.rebootDecision(ctx({ basis: 'authorized', policy: policy({ mode: 'never' }) }))) === 'REBOOT_POLICY_NEVER');
check('"only when required" refuses an authorization', code(R.rebootDecision(ctx({ basis: 'authorized', policy: policy({ mode: 'when_required' }) }))) === 'AUTHORIZED_NOT_ALLOWED');
check('"manual approval" is never signed in direct mode', code(R.rebootDecision(ctx({ direct: true }))) === 'DIRECT_NOT_ALLOWED' && R.rebootDecision(ctx({ direct: true, policy: policy({ mode: 'when_authorized' }) })).ok);
const now4 = R.rebootDecision(ctx({ policy: policy({ mode: 'when_authorized' }) }));
check('"immediately when authorized" signs a window from now, four hours at most', now4.ok && now4.window.startsAt.getTime() === T0.getTime() && now4.window.endsAt.getTime() === T0.getTime() + 4 * 3_600_000, j(now4));
check('"install window" needs an install plan whose window is open or ahead', code(R.rebootDecision(ctx({ policy: policy({ mode: 'install_window' }) }))) === 'NO_INSTALL_WINDOW');
const iw = R.rebootDecision(ctx({ policy: policy({ mode: 'install_window' }), installWindow: { notBefore: new Date(T0.getTime() + 3_600_000), notAfter: new Date(T0.getTime() + 3 * 3_600_000) } }));
check('"install window" signs the install plan\'s window', iw.ok && iw.window.startsAt.getTime() === T0.getTime() + 3_600_000 && iw.window.endsAt.getTime() === T0.getTime() + 3 * 3_600_000);
const owner = R.REBOOT_POLICY_TEMPLATES.find((t) => t.id === 'owner-sunday');
check('the owner\'s template is a valid policy: Sunday 2–3 AM America/New_York, only when required', !!owner && R.LinuxRebootPolicy.safeParse(owner.policy).success && owner.policy.mode === 'reboot_window' && owner.policy.rebootWindow.timezone === 'America/New_York');
const rw = R.rebootDecision(ctx({ policy: owner.policy }));
// 2026-12-21 is a Monday; the next Sunday is 12-27, 02:00 EST = 07:00Z.
check('"reboot window" signs the next occurrence of the separate window', rw.ok && rw.window.startsAt.toISOString() === '2026-12-27T07:00:00.000Z' && rw.window.endsAt.toISOString() === '2026-12-27T08:00:00.000Z', rw.ok ? `${rw.window.startsAt.toISOString()} ${rw.window.endsAt.toISOString()}` : code(rw));
check('a reboot window is set exactly when the mode is reboot_window', !R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, mode: 'reboot_window' }).success && !R.LinuxRebootPolicy.safeParse({ ...owner.policy, mode: 'when_required' }).success);
check('the policy is closed: no free-text message, no zero-minute warning', !R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, message: 'hi' }).success && !R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, graceMinutes: 0 }).success);
// 0.301 (pm.linux-overdue-threshold-setting): the overdue bound, optional and bounded.
check('overdueHours is optional (a policy saved before 0.301 still reads) and bounded 12 to 720, whole hours',
  R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY }).success && R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, overdueHours: 24 }).success && R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, overdueHours: 720 }).success
  && !R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, overdueHours: 11 }).success && !R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, overdueHours: 721 }).success && !R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, overdueHours: 24.5 }).success && !R.LinuxRebootPolicy.safeParse({ ...R.NO_POLICY, overdueHours: '24' }).success);
check('no policy row is people deciding, never a template applied', R.NO_POLICY.mode === 'manual_approval' && R.readPolicy({ junk: true }) === null);
check('the expected kernel is the newest installed when it is not the one running', now4.expectedKernel === '6.1.0-21-amd64' && R.expectedKernelOf({ kernelRunning: 'x', kernelNewest: 'x' }) === null && R.expectedKernelOf({ kernelRunning: 'x', kernelNewest: null }) === null);

// ── The check after the reboot ─────────────────────────────────────────────
const A = '0d6d3f3a-1b2c-4d5e-8f90-a1b2c3d4e5f6', B = '7c1e2d3f-4a5b-4c6d-9e8f-0a1b2c3d4e5f';
const st = (over = {}) => ({
  schema: R.REBOOT_CHECK_SCHEMA, endpointId: 'cmlinuxep000000001', identity: 'a'.repeat(64), jobId: '0123456789abcdef0123456789abcdef', checkedAt: '2026-12-21T10:20:00Z',
  scheduledFor: '2026-12-21T10:10:00Z', bootIdBefore: A, bootIdNow: B, rebooted: true, kernelBefore: '6.1.0-18-amd64', kernelRunning: '6.1.0-21-amd64',
  expectedKernel: '6.1.0-21-amd64', newestInstalled: '6.1.0-21-amd64', pm: 'apt', pmDbOk: true, scanErrors: [], units: [{ name: 'ssh.service', state: 'active' }], verified: true, failures: [], ...over,
});
const rec = { bootIdBefore: A, expectedKernel: '6.1.0-21-amd64', requiredUnits: ['ssh.service'] };
check('the statement schema is closed', R.RebootCheckStatement.safeParse(st()).success && !R.RebootCheckStatement.safeParse({ ...st(), extra: 1 }).success);
check('a good reboot verifies', j(R.rebootFailures(rec, st())) === '[]');
check('the boot id unchanged is a failed reboot, whatever the worker says', j(R.rebootFailures(rec, st({ bootIdNow: A, rebooted: true, verified: true }))) === '["boot_id_unchanged"]');
check('a check about another boot is refused as a mismatch', R.rebootFailures(rec, st({ bootIdBefore: B, bootIdNow: A })).includes('boot_id_mismatch'));
check('the wrong kernel fails', j(R.rebootFailures(rec, st({ kernelRunning: '6.1.0-18-amd64' }))) === '["kernel_mismatch"]');
check('an unknown package database never passes; an unhealthy one fails', j(R.rebootFailures(rec, st({ pmDbOk: null }))) === '["pm_db_unknown"]' && j(R.rebootFailures(rec, st({ scanErrors: ['pm_db_unhealthy'] }))) === '["pm_db_unhealthy"]');
check('a required service down, or not reported, fails', j(R.rebootFailures(rec, st({ units: [{ name: 'ssh.service', state: 'failed' }] }))) === '["unit_not_active:ssh.service"]' && j(R.rebootFailures(rec, st({ units: [] }))) === '["unit_not_reported:ssh.service"]');
check('failure codes read in words', /did not reboot/.test(R.failureWords('boot_id_unchanged')) && /ssh\.service/.test(R.failureWords('unit_not_active:ssh.service')));
const dev = deviceKey(), other = deviceKey();
const CP = 'rem0te-device-linux-reboot-check-v1\n';
check('the check verifies under the pinned key and its own prefix', DR.openLinuxRebootCheck(signStatement(dev, 'scan', st(), { prefix: CP }), dev.key).ok);
check('the check under another key is refused', DR.openLinuxRebootCheck(signStatement(other, 'scan', st(), { prefix: CP }), dev.key).code === 'check_key_changed'
  && DR.openLinuxRebootCheck(signStatement(other, 'scan', st(), { prefix: CP, claimKey: dev.key }), dev.key).code === 'check_signature_invalid');
check('a Linux scan or a result is never read as a reboot check', DR.openLinuxRebootCheck(signStatement(dev, 'scan', st(), { prefix: 'rem0te-device-linux-scan-v1\n' }), dev.key).code === 'check_signature_invalid'
  && DR.openLinuxRebootCheck(signStatement(dev, 'result', st()), dev.key).code === 'check_signature_invalid');

// ── Service restarts ───────────────────────────────────────────────────────
check('only units the latest scan listed', R.restartRefusal(['ssh.service'], ['ssh.service', 'cron.service']).ok && R.restartRefusal(['nginx.service'], ['ssh.service']).code === 'UNIT_NOT_LISTED');
check('a scan that could not tell names none', R.restartRefusal(['ssh.service'], null).code === 'RESTART_STATE_UNKNOWN');
check('never the worker, the bus, the journal, logind or session units', ['rem0te-linux-worker.service', 'dbus.service', 'systemd-logind.service', 'user@1000.service', 'getty@tty1.service', 'gdm.service'].every((u) => R.restartRefusal([u], [u]).code === 'UNIT_NOT_RESTARTABLE'));
check('names are systemd service units only', ['ssh', 'ssh.socket', '-x.service', 'a b.service', '../x.service'].every((u) => !R.restartableUnit(u)) && R.restartableUnit('postgresql@15-main.service'));

// ── The catalog entries ────────────────────────────────────────────────────
const lr = C.LINUX_REBOOT, ls = C.LINUX_SERVICES_RESTART;
const good = { basis: 'required', graceMinutes: 10, ignoreSessions: false, expectedKernel: null, requiredUnits: [] };
check('linux.reboot@1: high risk, one device, four-hour window, Linux, not direct, not safe to repeat', lr.risk([{ deviceClass: 'WORKSTATION' }]) === 'high' && lr.maxTargets === 1 && lr.maxWindowHours === 4 && lr.platform === 'linux' && !lr.direct && !lr.repeat.safe);
check('linux.reboot@1: closed parameters', lr.params.safeParse(good).success && !lr.params.safeParse({ ...good, message: 'x' }).success && !lr.params.safeParse({ ...good, graceMinutes: 0 }).success
  && !lr.params.safeParse({ ...good, basis: 'whenever' }).success && !lr.params.safeParse({ ...good, expectedKernel: '6.1; reboot' }).success && !lr.params.safeParse({ ...good, requiredUnits: ['a.service', 'a.service'] }).success);
check('linux.services.restart@1: high risk (two approvers; the contract\'s "medium" has no level of its own), closed units', ls.risk([{ deviceClass: 'WORKSTATION' }]) === 'high' && ls.platform === 'linux' && !ls.direct
  && ls.params.safeParse({ units: ['ssh.service'] }).success && !ls.params.safeParse({ units: [] }).success && !ls.params.safeParse({ units: ['ssh'] }).success && !ls.params.safeParse({ units: ['ssh.service'], restart: true }).success);

// ── The Linux ring gate ────────────────────────────────────────────────────
const H = (h) => new Date(T0.getTime() + h * 3_600_000);
const devOk = (id, over = {}) => ({ endpointId: id, install: { at: H(0), outcome: 'succeeded', verified: true }, scan: { at: H(1), ok: true }, health: { at: H(1), ok: true }, ...over });
const gate = (devices, over = {}, now = H(30)) => P.evaluateLinuxRingGate({ ring: 0, opened: true, devices, failureThreshold: 0, soakHours: 24, requireHealthCheck: true, ...over }, now);
check('a ring passes when every device is verified, scanned since, healthy and soaked', gate([devOk('a'), devOk('b')]).ok);
check('an unknown verification blocks advancing, never passes', gate([devOk('a'), devOk('b', { install: { at: H(0), outcome: 'succeeded', verified: null } })], { failureThreshold: 1 }).reason === 'verification_unknown');
check('exit 0 without verification is unknown', gate([devOk('a', { install: { at: H(0), outcome: 'succeeded', verified: null } })], { failureThreshold: 5 }).reason === 'verification_unknown');
check('unknowns count against the threshold: the ring suspends', gate([devOk('a', { install: { at: H(0), outcome: 'succeeded', verified: null } })]).reason === 'too_many_failures');
check('failures over the threshold suspend the deployment', gate([devOk('a', { install: { at: H(0), outcome: 'failed', verified: false } }), devOk('b')]).reason === 'too_many_failures');
check('failures within the threshold do not', gate([devOk('a', { install: { at: H(0), outcome: 'failed', verified: false } }), devOk('b')], { failureThreshold: 1 }).ok);
check('a device that has not installed keeps the ring in progress', gate([devOk('a', { install: null })]).reason === 'in_progress');
check('a scan from before the install is not fresh', gate([devOk('a', { scan: { at: H(-1), ok: true } })]).reason === 'in_progress');
check('a failed health check fails the device; an unknown one blocks', gate([devOk('a', { health: { at: H(1), ok: false } })]).reason === 'too_many_failures' && gate([devOk('a', { health: { at: H(1), ok: null } })], { failureThreshold: 1 }).reason === 'verification_unknown');
check('the health check is required only when the deployment says so', gate([devOk('a', { health: null })], { requireHealthCheck: false }).ok && gate([devOk('a', { health: null })]).reason === 'in_progress');
const soak = gate([devOk('a')], {}, H(10));
check('soaking until the last evidence plus the soak', soak.reason === 'soaking' && soak.until === H(25).toISOString());
check('a ring not opened is not requested', P.evaluateLinuxRingGate({ ring: 1, opened: false, devices: [], failureThreshold: 0, soakHours: 0, requireHealthCheck: false }, T0).reason === 'not_requested');
check('install verification is read only from the contract field (the worker\'s linuxPackages, kind install), verified by the package database', G.installVerification({ linuxPackages: { kind: 'install', verified: true, verifiedBy: 'package-db' } }) === true
  && G.installVerification({ linuxPackages: { kind: 'install', verified: true } }) === null && G.installVerification({ outcome: 'succeeded' }) === null && G.installVerification({ linuxPackages: { kind: 'install', verified: false } }) === false
  && G.installVerification({ linuxPackages: { kind: 'download', verified: true, verifiedBy: 'package-db' } }) === null && G.installVerification({ linuxInstall: { verified: true, verifiedBy: 'package-db' } }) === null);
check('a health result: the database check ok and no lock held; unknown otherwise', G.healthVerdict('succeeded', { linuxHealth: { pmDbOk: true, pmLock: 'free' } }) === true
  && G.healthVerdict('succeeded', { linuxHealth: { pmDbOk: null, pmLock: 'free' } }) === null && G.healthVerdict('failed', {}) === false && G.healthVerdict('refused', {}) === null);

// ── Slots: per-site concurrency and redundancy groups ──────────────────────
const devs = [
  { endpointId: 'db1', siteId: 's1', inMaintenance: true, done: false },
  { endpointId: 'db2', siteId: 's2', inMaintenance: false, done: false },
  { endpointId: 'web1', siteId: 's1', inMaintenance: false, done: false },
  { endpointId: 'web2', siteId: 's2', inMaintenance: false, done: false },
  { endpointId: 'web3', siteId: 's2', inMaintenance: false, done: false },
];
const groups = [{ name: 'postgres', endpointIds: ['db1', 'db2'] }];
const slots = G.maintenanceSlots(devs, ['db2', 'web1', 'web2', 'web3'], 1, groups);
check('never two members of one redundancy group in maintenance at once', !slots[0].may && /postgres/.test(slots[0].why));
check('per-site concurrency: site s1 is full, s2 takes one', !slots[1].may && /limit/.test(slots[1].why) && slots[2].may && !slots[3].may, j(slots));
check('with a higher site limit, both s2 web servers may start', G.maintenanceSlots(devs, ['web2', 'web3'], 2, groups).every((s) => s.may));
check('settings: a computer in two rings, or a group naming one in no ring, is refused', !G.CreateLinuxDeployment.safeParse({ businessId: 'cmbusiness0001', name: 'x y z', rings: [{ kind: 'canary', name: null, endpointIds: ['ep000001a'] }, { kind: 'production', name: null, endpointIds: ['ep000001a'] }], soakHours: 1, failureThreshold: 0, siteConcurrency: 1, redundancyGroups: [], requireHealthCheck: true }).success
  && !G.CreateLinuxDeployment.safeParse({ businessId: 'cmbusiness0001', name: 'x y z', rings: [{ kind: 'canary', name: null, endpointIds: ['ep000001a'] }], soakHours: 1, failureThreshold: 0, siteConcurrency: 1, redundancyGroups: [{ name: 'g', endpointIds: ['ep000001a', 'ep000002b'] }], requireHealthCheck: true }).success
  && G.CreateLinuxDeployment.safeParse({ businessId: 'cmbusiness0001', name: 'x y z', rings: [{ kind: 'canary', name: null, endpointIds: ['ep000001a'] }, { kind: 'custom', name: 'Web tier', endpointIds: ['ep000002b'] }], soakHours: 1, failureThreshold: 0, siteConcurrency: 1, redundancyGroups: [{ name: 'g', endpointIds: ['ep000001a', 'ep000002b'] }], requireHealthCheck: true }).success);

// ── Manifests per distribution and version ─────────────────────────────────
const pk = (name, candidate) => ({ name, arch: 'amd64', installed: null, candidate, repo: 'main', kernel: false, security: true });
const groupsOut = G.manifestGroups([
  { endpointId: 'a', pm: 'apt', osId: 'debian', versionId: '12', arch: 'amd64', packages: [pk('openssl', '3.0.15-1')] },
  { endpointId: 'b', pm: 'apt', osId: 'debian', versionId: '12', arch: 'amd64', packages: [pk('openssl', '3.0.15-1'), pk('curl', '7.88.1-10')] },
  { endpointId: 'c', pm: 'apt', osId: 'ubuntu', versionId: '24.04', arch: 'amd64', packages: [pk('openssl', '3.0.13-0ubuntu3.4')] },
  { endpointId: 'd', pm: 'apt', osId: 'debian', versionId: '12', arch: 'arm64', packages: [] },
  { endpointId: 'e', pm: null, osId: 'debian', versionId: '12', arch: 'amd64', packages: [] },
]);
check('grouped by (package manager, OS id, version id, architecture); unknown never merged', groupsOut.length === 4 && j(groupsOut.find((g) => g.key === 'apt|debian|12|amd64').endpointIds) === '["a","b"]' && groupsOut.some((g) => g.unknown && g.endpointIds[0] === 'e'));
check('each group\'s packages carry their own candidate version and a device count', j(groupsOut.find((g) => g.key === 'apt|debian|12|amd64').packages.map((p) => `${p.name}=${p.candidate}x${p.devices}`)) === '["curl=7.88.1-10x1","openssl=3.0.15-1x2"]'
  && groupsOut.find((g) => g.key === 'apt|ubuntu|24.04|amd64').packages[0].candidate === '3.0.13-0ubuntu3.4');

// ── 0.312 (pm.linux-reboot-policy, pm.linux-reboot-automation): the 'schedule' trigger is called ──
// The maintenance sweep's reboot dispatcher (linux-dispatchers.ts, from dist) asks LinuxRebootService.requestReboot
// with the schedule (basis 'required', never over logged-in users, never past the limits, bounded by the window's
// end, under the signed schedule's binding), as the policy's last editor; a refusal is recorded with its code,
// retried in the window only when it may clear. requestReboot itself refuses a schedule asking anything else.
{
  const { LinuxMaintenanceDispatchers } = require(join(here, '..', 'dist', 'linux-maintenance', 'linux-dispatchers.js'));
  const { LinuxRebootService } = require(join(here, '..', 'dist', 'linux-updates', 'linux-reboot.service.js'));
  const { ConflictException } = require('@nestjs/common');
  const registered = new Map();
  const calls = [];
  let behaviour = 'ok';
  const binding = { scheduleId: 'sched-1', digest: 'e'.repeat(64) };
  const actor = { userId: 'u-editor', tenantId: 't1' };
  const prisma = { linuxMaintenancePolicy: { findUnique: async () => ({ name: 'Weekend nights', updatedById: 'u-editor', customerId: 'cu1' }) } };
  const actors = { contextFor: async (uid, tid, cid) => (uid === 'u-editor' && cid === 'cu1' ? actor : null) };
  const maintenance = { registerDispatcher: (ph, fn) => registered.set(ph, fn), binding: async () => binding };
  const reboots = { requestReboot: async (...a) => {
    calls.push(a);
    if (behaviour === 'tech') throw new ConflictException({ code: 'TECHNICIAN_CONNECTED', message: '1 technician session(s) are open on this computer, so the reboot is deferred.' });
    if (behaviour === 'notallowed') throw new ConflictException({ code: 'AUTOMATION_NOT_ALLOWED', message: 'This customer\'s policy does not let automation ask for a reboot.' });
    return { job: { id: 'job-r1' } };
  } };
  const d = new LinuxMaintenanceDispatchers(prisma, actors, maintenance, {}, reboots);
  d.onModuleInit();
  const notAfter = new Date('2026-12-27T07:00:00Z');
  const req = { phase: 'reboot', runId: 'run1', tenantId: 't1', customerId: 'cu1', endpointId: 'ep1', policyId: 'pol1', policyRevision: 3, windowKey: '2026-12-27T06:00:00.000Z', window: { start: new Date('2026-12-27T06:00:00Z'), end: notAfter }, notAfter, attempt: 1, catchUp: false, bandwidthKBps: null, zone: 'America/New_York' };
  check('0.312 schedule trigger: every phase, the reboot among them, has a dispatcher', ['scan', 'download', 'install', 'reboot'].every((p) => registered.has(p)));
  const out = await registered.get('reboot')(req);
  const [a0, ep0, body0, fresh0, , sched0] = calls[0] ?? [];
  check('0.312 schedule trigger: the reboot phase asks requestReboot as the policy\'s last editor, for this computer, with the schedule', a0 === actor && ep0 === 'ep1' && fresh0 === null && sched0?.notAfter === notAfter && sched0?.linuxSchedule === binding, j({ ep0, fresh0, sched0 }));
  check('0.312 schedule trigger: basis required, never over logged-in users, never past the limits', body0?.basis === 'required' && body0.ignoreSessions === false && body0.overrideLimits === false && /Weekend nights/.test(body0.reason) && /reboot window/.test(body0.reason), j(body0));
  check('0.312 schedule trigger: a plan asked for is recorded with its job, for approval', out.ok === true && out.code === 'reboot_requested' && out.jobId === 'job-r1' && /approval/.test(out.message), j(out));
  behaviour = 'tech';
  const deferred = await registered.get('reboot')(req);
  check('0.312 schedule trigger: a technician connected is recorded and retried inside the window', deferred.ok === false && deferred.code === 'technician_connected' && deferred.retryable === true, j(deferred));
  behaviour = 'notallowed';
  const refused = await registered.get('reboot')(req);
  check('0.312 schedule trigger: a policy that does not let automation reboot is recorded and not retried', refused.ok === false && refused.code === 'automation_not_allowed' && refused.retryable === false, j(refused));
  // requestReboot's own guard: a schedule never authorizes, never ignores sessions, never overrides the limits.
  const svc = Object.create(LinuxRebootService.prototype);
  svc.endpoint = async () => ({ id: 'ep1', customerId: 'cu1', tenantId: 't1' });
  let reached = false;
  svc.sync = async () => { reached = true; };
  const refusedBy = async (body) => { try { await svc.requestReboot(actor, 'ep1', { reason: 'scheduled reboot', ...body }, null, new Date(), { notAfter }); return null; } catch (e) { return e?.getResponse?.()?.code ?? String(e); } };
  const codes = [await refusedBy({ basis: 'authorized' }), await refusedBy({ basis: 'required', ignoreSessions: true }), await refusedBy({ basis: 'required', overrideLimits: true })];
  check('0.312 requestReboot: a schedule asking to authorize, to ignore sessions or to override the limits is refused before anything is read', codes.every((c) => c === 'INVALID_REQUEST') && !reached, j(codes));
}

console.log(`unit-linux-reboot: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
