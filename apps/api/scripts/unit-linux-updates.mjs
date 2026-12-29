#!/usr/bin/env node
// Tests for the Linux update inventory, compliance and approval rules (0.258,
// §260, pm.linux-update-inventory, pm.linux-approval-rules,
// pm.linux-package-approvals), run against dist:
//
//   node apps/api/scripts/unit-linux-updates.mjs
//
// The pure rules in src/linux-updates/linux-updates.ts and the Linux scan
// verifier in src/actions/device-result.ts: the signed statement (genuine,
// forged, another key, another prefix, another device), its bounds, the
// read-only agent's mapping (security always unknown), compliance (unknown is
// never compliant), the rule evaluation with time travel (24 h, 72 h, 7 days,
// an exclusion until a date, kernel always manual, an emergency), and an
// approval bound to its exact version. No database, no portal, no network.

import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deviceKey, signStatement } from './lib/device-sign.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const L = require(join(here, '..', 'dist', 'linux-updates', 'linux-updates.js'));
const DR = require(join(here, '..', 'dist', 'actions', 'device-result.js'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };

const T0 = new Date('2026-12-21T10:00:00Z');
const at = (h) => new Date(T0.getTime() + h * 3_600_000);
const EP = 'cmlinuxep000000001';
const ID = 'a'.repeat(64);
const LINUX_PREFIX = 'rem0te-device-linux-scan-v1\n';

const update = (over = {}) => ({
  name: 'openssl', arch: 'amd64', installed: '3.0.2-0ubuntu1.15', candidate: '3.0.2-0ubuntu1.18', repo: 'jammy-security', origin: 'Ubuntu',
  sizeBytes: 1_234_567, security: true, severity: 'important', cves: ['CVE-2024-0727'], advisories: [{ id: 'USN-6622-1', url: 'https://ubuntu.com/security/notices/USN-6622-1' }],
  kernel: false, essential: false, held: false, protected: false, ...over,
});
const statement = (over = {}) => ({
  schema: 'rem0te-linux-scan/1', endpointId: EP, identity: ID, scannedAt: T0.toISOString(), bootId: '0f6c1b8e-4c1e-4c51-9d0e-3a5c2b7d9e11', uptimeSec: 3600,
  os: { id: 'ubuntu', idLike: ['debian'], versionId: '22.04', codename: 'jammy', family: 'debian', pretty: 'Ubuntu 22.04.4 LTS' },
  arch: 'amd64', kernel: { running: '5.15.0-105-generic', newestInstalled: '5.15.0-107-generic' },
  virt: { kind: 'kvm', container: false, privileged: null }, proxmox: null,
  pm: { kind: 'apt', version: '2.4.12', caps: { security: 'full', severity: true, cves: true, downloadOnly: true, versionSelect: true, simulate: true, holds: true } },
  refresh: { at: T0.toISOString(), ok: true, errors: [] },
  updates: [update()], holds: [], reboot: { required: false, reason: null, mechanism: '/run/reboot-required' },
  restartServices: [], autoUpdaters: [{ name: 'unattended-upgrades', enabled: true, active: null }],
  health: { rootFreeBytes: 10_000_000_000, rootInodesFree: 500_000, varFreeBytes: 5_000_000_000, pmLock: 'free', pmDbOk: true }, errors: [], ...over,
});

// ── The signed statement ────────────────────────────────────────────────────
{
  const dev = deviceKey(), other = deviceKey();
  const env = signStatement(dev, 'scan', statement(), { prefix: LINUX_PREFIX });
  const o = DR.openLinuxScan(env, dev.key);
  check('a genuine statement opens under its key', o.ok === true && o.key === dev.key);
  check('the claimed key is read from a well-formed envelope', DR.linuxScanClaimedKey(env) === dev.key && DR.linuxScanClaimedKey({ x: 1 }) === null);
  const p = L.parseLinuxScan(o.bytes, { endpointId: EP, identity: ID }, at(0.1));
  check('a genuine statement parses for its device', p.ok === true && p.statement.updates.length === 1, JSON.stringify(p).slice(0, 200));
  check('a statement under another key is wrong_device, never trusted for the key it names',
    DR.openLinuxScan(env, other.key).ok === false && DR.openLinuxScan(env, other.key).code === 'scan_wrong_device');
  const forged = signStatement(other, 'scan', statement(), { prefix: LINUX_PREFIX, claimKey: dev.key });
  check('a forger naming the device key fails the signature', DR.openLinuxScan(forged, dev.key).code === 'scan_signature_invalid');
  const winPrefix = signStatement(dev, 'scan', statement());
  check('a statement signed under the Windows scan prefix is refused (domain separation)', DR.openLinuxScan(winPrefix, dev.key).code === 'scan_signature_invalid');
  const resultPrefix = signStatement(dev, 'result', statement());
  check('a statement signed under the result prefix is refused', DR.openLinuxScan(resultPrefix, dev.key).ok === false);
  const winOpen = DR.openDeviceStatement('scan', env, dev.key);
  check('a Linux statement is never read as a Windows scan', winOpen.ok === false);
  check('another device\'s statement is refused (endpoint id)', L.parseLinuxScan(o.bytes, { endpointId: 'cmotherdevice00001', identity: ID }, at(0)).code === 'scan_wrong_device');
  check('another enrolment identity is refused', L.parseLinuxScan(o.bytes, { endpointId: EP, identity: 'b'.repeat(64) }, at(0)).code === 'scan_wrong_device');
  check('a scan dated in the future is refused', L.parseLinuxScan(Buffer.from(JSON.stringify(statement({ scannedAt: at(1).toISOString() }))), { endpointId: EP, identity: ID }, T0).code === 'scan_in_future');
  check('a scan older than seven days is refused (replay)', L.parseLinuxScan(Buffer.from(JSON.stringify(statement())), { endpointId: EP, identity: ID }, at(24 * 8)).code === 'scan_too_old');
  const parse = (over) => L.parseLinuxScan(Buffer.from(JSON.stringify(statement(over))), { endpointId: EP, identity: ID }, at(0));
  check('an unknown key is refused (strict)', parse({ extra: 1 }).code === 'scan_malformed');
  check('a package name outside the contract is refused', parse({ updates: [update({ name: 'bad name; rm -rf /' })] }).code === 'scan_malformed');
  check('a version outside the contract is refused', parse({ updates: [update({ candidate: '1.0$(id)' })] }).code === 'scan_malformed');
  check('a control character in a repository is refused', parse({ updates: [update({ repo: 'jammy\u0007' })] }).code === 'scan_malformed');
  check('an advisory link that is not https is refused', parse({ updates: [update({ advisories: [{ id: 'USN-1-1', url: 'http://example.com' }] })] }).code === 'scan_malformed');
  check('a package listed twice is refused', parse({ updates: [update(), update()] }).code === 'scan_duplicate_package');
  check('the same name on two architectures is two packages', parse({ updates: [update(), update({ arch: 'i386' })] }).ok === true);
  check('security null and severity null are accepted (unknown)', parse({ updates: [update({ security: null, severity: null })] }).ok === true);
  check('more than 2000 updates are refused', parse({ updates: Array.from({ length: 2001 }, (_, i) => update({ name: `pkg${i}` })) }).code === 'scan_malformed');
}

// ── Inventory facts ─────────────────────────────────────────────────────────
{
  const s = statement({ pm: { kind: 'apk', version: '2.14', caps: { security: 'none', severity: false, cves: false, downloadOnly: false, versionSelect: false, simulate: true, holds: true } }, updates: [update({ security: true, severity: 'critical' })] });
  const row = L.packageFromStatement(s, s.updates[0]);
  check('a package manager with no security metadata leaves security and severity unknown, whatever the row said', row.security === null && row.severity === null);
  const f = L.inventoryFromStatement(statement({ errors: [{ code: 'apt_lock', message: 'dpkg lock held' }] }));
  check('a statement with errors is a failed scan', f.scanOk === false && f.errors.length === 1);
  const n = L.inventoryFromStatement(statement({ pm: { kind: 'none', version: '', caps: { security: 'none', severity: false, cves: false, downloadOnly: false, versionSelect: false, simulate: false, holds: false } } }));
  check('no package manager is a failed scan with security unknown', n.scanOk === false && n.securityCoverage === null);
}

// ── The read-only agent's UPDATE_SCAN ───────────────────────────────────────
{
  const m = L.packagesFromReadonly({ pending: [
    { title: 'openssl 3.0.2-0ubuntu1.18 (installed 3.0.2-0ubuntu1.15)', severity: 'Security' },
    { title: 'curl 8.5.0-2.fc40' },
    { title: 'linux-image-generic 5.15.0.107.107 (installed 5.15.0.105.105)' },
    { title: 'evil;name 1.0' }, { title: 'just-a-title' },
  ], rebootRequired: true });
  check('apt and dnf titles map to name, candidate and installed', m.rows.length === 3 && m.rows[0].name === 'openssl' && m.rows[0].installed === '3.0.2-0ubuntu1.15' && m.rows[1].installed === null);
  check('the read-only agent never sets security or severity, even with apt\'s "Security" hint', m.rows.every((r) => r.security === null && r.severity === null));
  check('repository and architecture are unknown', m.rows.every((r) => r.repo === 'unknown' && r.arch === 'unknown'));
  check('titles that are not a package and version are dropped and counted', m.dropped === 2);
  check('the reboot flag is carried; absent is unknown', m.rebootRequired === true && L.packagesFromReadonly({ pending: [] }).rebootRequired === null);
  check('a kernel image is flagged as kernel', m.rows[2].kernel === true);
}

// ── Compliance: unknown is never compliant ─────────────────────────────────
{
  const facts = (over = {}) => ({ source: 'worker_signed', scannedAt: T0, securityCoverage: 'full', refreshAt: T0, refreshOk: true, rebootRequired: false, restartServices: [], scanOk: true, errors: [], ...over });
  const c = (inv, ups = [], now = at(1)) => L.linuxCompliance(inv, ups, now);
  check('a fresh, complete scan with nothing pending is compliant', c(facts()).compliant === true && c(facts()).state === 'compliant');
  check('no scan is never compliant', c(null).compliant === false && c(null).state === 'unknown');
  check('a failed scan is never compliant', c(facts({ scanOk: false })).compliant === false && c(facts({ scanOk: false })).reasons.some((r) => r.code === 'scan_failed'));
  check('a stale scan (over 24 h) is never compliant', c(facts(), [], at(25)).compliant === false && c(facts(), [], at(25)).state === 'unknown');
  check('a scan 23 h old is still fresh', c(facts(), [], at(23)).compliant === true);
  check('unknown security coverage is never compliant', c(facts({ securityCoverage: null })).compliant === false && c(facts({ securityCoverage: 'partial' })).compliant === false);
  check('one update whose security is unknown is never compliant', c(facts(), [{ security: null }]).compliant === false);
  check('the read-only agent is never compliant (security unknown)', c(facts({ source: 'readonly_agent', securityCoverage: null })).reasons.some((r) => r.code === 'security_unknown'));
  check('an unknown restart state is never compliant', c(facts({ rebootRequired: null })).compliant === false && c(facts({ rebootRequired: null })).state === 'unknown');
  check('a failed repository refresh is never compliant', c(facts({ refreshOk: false })).compliant === false);
  check('an unknown repository refresh is never compliant', c(facts({ refreshOk: null })).compliant === false);
  check('a required restart is not compliant (known)', c(facts({ rebootRequired: true })).state === 'not_compliant');
  check('a pending security update is not compliant (known)', c(facts(), [{ security: true }]).state === 'not_compliant');
  check('a pending ordinary update alone stays compliant', c(facts(), [{ security: false }]).compliant === true);
  check('every reason is said in words', c(null).reasons.every((r) => typeof r.words === 'string' && r.words.length > 10));
}

// ── Rules: templates, bounds ───────────────────────────────────────────────
const tpl = L.LINUX_RULE_TEMPLATES.find((t) => t.id === 'balanced').rules;
{
  check('the balanced template is 24 h / 72 h / 7 days, and parses', tpl.criticalSecurityAfterHours === 24 && tpl.securityAfterHours === 72 && tpl.ordinaryAfterDays === 7 && L.LinuxApprovalRules.safeParse(tpl).success);
  check('every template parses', L.LINUX_RULE_TEMPLATES.every((t) => L.LinuxApprovalRules.safeParse(t.rules).success));
  for (const [name, bad] of [['an unknown key', { ...tpl, silent: true }], ['721 hours', { ...tpl, securityAfterHours: 721 }], ['91 days valid', { ...tpl, approvalValidDays: 91 }],
    ['an excluded name with a space', { ...tpl, exclusions: [{ name: 'a b', until: null, reason: 'nope' }] }], ['a package excluded twice', { ...tpl, exclusions: [{ name: 'a', until: null, reason: 'one' }, { name: 'a', until: null, reason: 'two' }] }],
    ['an emergency over 24 h', { ...tpl, emergency: { until: at(5).toISOString(), reason: 'zero day', securityAfterHours: 25 } }]]) {
    check(`rules refused: ${name}`, !L.LinuxApprovalRules.safeParse(bad).success);
  }
  check('unreadable stored rules read as none (nothing is approved by a rule)', L.readRules({ schema: 'x' }) === null);
}

// ── The decision for one update, with time travel ──────────────────────────
const u = (over = {}) => ({ name: 'openssl', arch: 'amd64', candidate: '3.0.2-0ubuntu1.18', repo: 'jammy-security', source: 'worker_signed', security: true, severity: 'important', kernel: false, essential: false, held: false, protected: false, firstSeenAt: T0, ...over });
const D = (upd, rules, recs, h) => L.decideUpdate(upd, rules, recs ?? [], at(h));
{
  // Critical security: 24 hours.
  const crit = u({ severity: 'critical' });
  check('critical security waits until 24 h after first seen', D(crit, tpl, [], 23.9).state === 'waiting' && D(crit, tpl, [], 23.9).at.getTime() === at(24).getTime());
  check('critical security is approved by the rule at 24 h', D(crit, tpl, [], 24).state === 'auto_approved');
  // Other security: 72 hours.
  check('other security is still waiting at 71 h', D(u(), tpl, [], 71).state === 'waiting');
  check('other security is approved by the rule at 72 h', D(u(), tpl, [], 72).state === 'auto_approved');
  check('security with no severity counts as other security (72 h), never critical', D(u({ severity: null }), tpl, [], 24).state === 'waiting' && D(u({ severity: null }), tpl, [], 72).state === 'auto_approved');
  // Ordinary: 7 days.
  const ord = u({ security: false, severity: 'none', repo: 'jammy-updates' });
  check('an ordinary update is held for 7 days', D(ord, tpl, [], 24 * 7 - 1).state === 'waiting');
  check('an ordinary update is approved by the rule after 7 days', D(ord, tpl, [], 24 * 7).state === 'auto_approved');
  // Unknown security.
  check('security unknown is never approved by a rule, at any age', D(u({ security: null, severity: null }), tpl, [], 24 * 365).state === 'needs_approval');
  // Kernel, protected, essential.
  const kern = u({ name: 'linux-image-generic', kernel: true, severity: 'critical' });
  check('a kernel update always needs a person, even critical and a year old', D(kern, tpl, [], 24 * 365).state === 'needs_approval' && D(kern, tpl, [], 24 * 365).kernel === true);
  check('a kernel update needs a person even under an emergency policy', D(kern, { ...tpl, emergency: { until: at(48).toISOString(), reason: 'zero day', securityAfterHours: 0 } }, [], 1).state === 'needs_approval');
  check('a protected (infrastructure) package always needs a person', D(u({ name: 'proxmox-ve', protected: true }), tpl, [], 24 * 365).state === 'needs_approval');
  check('an essential package always needs a person', D(u({ name: 'libc6', essential: true }), tpl, [], 24 * 365).state === 'needs_approval');
  // No rules: no defaults.
  check('no rule set: a person approves everything (templates are not defaults)', D(u({ severity: 'critical' }), null, [], 24 * 365).state === 'needs_approval');
  check('manual-only customer: nothing is approved by a rule', D(u({ severity: 'critical' }), { ...tpl, manualOnly: true }, [], 24 * 365).state === 'needs_approval');
  // Exclusions.
  const ex = { ...tpl, exclusions: [{ name: 'openssl', until: at(100).toISOString(), reason: 'vendor app pins OpenSSL' }] };
  check('an exclusion until a date holds it before the date', D(u(), ex, [], 99).state === 'excluded' && D(u(), ex, [], 99).decidable === false);
  check('an exclusion expires at its date, and the rule applies again', D(u(), ex, [], 100).state === 'auto_approved');
  const exForever = { ...tpl, exclusions: [{ name: 'openssl', until: null, reason: 'never' }] };
  check('an indefinite exclusion holds for ever', D(u(), exForever, [], 24 * 3650).state === 'excluded');
  // Repositories.
  check('a repository rule "manual" needs a person', D(u(), { ...tpl, repositories: [{ repo: 'jammy-security', rule: 'manual' }] }, [], 24 * 30).state === 'needs_approval');
  check('a repository rule "exclude" excludes', D(u(), { ...tpl, repositories: [{ repo: 'jammy-security', rule: 'exclude' }] }, [], 1).state === 'excluded');
  check('a repository rule names one repository only', D(u({ repo: 'jammy-updates' }), { ...tpl, repositories: [{ repo: 'jammy-security', rule: 'exclude' }] }, [], 72).state === 'auto_approved');
  // Emergency.
  const em = { ...tpl, emergency: { until: at(48).toISOString(), reason: 'actively exploited', securityAfterHours: 0 } };
  check('an emergency policy approves security updates at once', D(u(), em, [], 0).state === 'auto_approved');
  check('an emergency policy ends at its date', D(u({ firstSeenAt: at(49) }), em, [], 50).state === 'waiting');
  check('an emergency policy never approves an ordinary update', D(ord, em, [], 1).state === 'waiting');
  check('an emergency never overrides a manual-only customer', D(u(), { ...em, manualOnly: true }, [], 1).state === 'needs_approval');
  // Held on the device, and the read-only agent.
  check('a hold on the device is respected and not decidable', D(u({ held: true }), tpl, [], 1000).state === 'held_on_device');
  check('a read-only agent row is not managed', D(u({ source: 'readonly_agent', security: null }), tpl, [], 1000).state === 'not_managed');
}

// ── People's records, bound to an exact version ────────────────────────────
{
  const rec = (over = {}) => ({ id: 'appr000000000001', version: '3.0.2-0ubuntu1.18', repo: 'jammy-security', kind: 'package', status: 'approved', requestedById: 'tech', decidedById: 'boss', decidedAt: T0, reason: 'ok', deferUntil: null, expiresAt: at(24 * 14), ...over });
  const kernelish = u({ kernel: true, name: 'linux-image-generic', candidate: '5.15.0.107.107', repo: 'jammy-security' });
  check('an approval of the exact version applies', D(u(), null, [rec()], 1).state === 'approved');
  const newer = u({ candidate: '3.0.2-0ubuntu1.19', firstSeenAt: at(10) });
  const dn = D(newer, null, [rec()], 11);
  check('a different candidate version later is NOT covered: it needs a new approval and says why', dn.state === 'needs_approval' && dn.supersededVersion === '3.0.2-0ubuntu1.18' && /candidate changed/.test(dn.words), JSON.stringify(dn));
  const dr = D(newer, tpl, [rec()], 11);
  check('with rules, the new candidate waits on its own first-seen time, not the old approval', dr.state === 'waiting' && dr.at.getTime() === at(10 + 72).getTime() && dr.supersededVersion === '3.0.2-0ubuntu1.18');
  check('an approval for another repository does not apply', D(u({ repo: 'jammy-updates' }), null, [rec()], 1).state === 'needs_approval');
  check('an approval past its expiry no longer applies', D(u(), null, [rec({ expiresAt: at(2) })], 3).state === 'needs_approval');
  check('a denial of this version holds against the rules', D(u({ severity: 'critical' }), tpl, [rec({ status: 'denied', reason: 'breaks app' })], 100).state === 'denied');
  check('a deferral holds until its date, then the rules apply', D(u(), tpl, [rec({ status: 'deferred', deferUntil: at(80), reason: 'wait' })], 79).state === 'deferred' && D(u(), tpl, [rec({ status: 'deferred', deferUntil: at(80), reason: 'wait' })], 80).state === 'auto_approved');
  check('a revoked approval no longer applies', D(u(), null, [rec({ status: 'revoked' })], 1).state === 'needs_approval');
  check('a request waits for an approver', D(u(), null, [rec({ status: 'requested', decidedById: null, expiresAt: null })], 1).state === 'requested');
  // itemRefusal: the binding and the separations.
  const decision = (recs, upd = u()) => L.decideUpdate(upd, null, recs, at(1));
  const requested = rec({ status: 'requested', decidedById: null, expiresAt: null });
  const cur = (r, upd = u()) => ({ candidate: upd.candidate, decision: decision(r ? [r] : [], upd), record: r });
  check('approving a version the device no longer reports is refused (version_changed)', L.itemRefusal('approve', { version: '3.0.2-0ubuntu1.17' }, cur(requested), { userId: 'boss', kernelAck: false })?.code === 'version_changed');
  check('approving one\'s own request is refused (no self-approval)', L.itemRefusal('approve', { version: '3.0.2-0ubuntu1.18' }, cur(requested), { userId: 'tech', kernelAck: false })?.code === 'self_approval');
  check('someone else approves the request', L.itemRefusal('approve', { version: '3.0.2-0ubuntu1.18' }, cur(requested), { userId: 'boss', kernelAck: false }) === null);
  check('approving with no request is refused (an approval answers someone else\'s request)', L.itemRefusal('approve', { version: '3.0.2-0ubuntu1.18' }, cur(null), { userId: 'boss', kernelAck: false })?.code === 'not_requested');
  const kreq = rec({ status: 'requested', decidedById: null, expiresAt: null, version: kernelish.candidate, kind: 'kernel' });
  check('a kernel update is approved only as a kernel approval', L.itemRefusal('approve', { version: kernelish.candidate }, cur(kreq, kernelish), { userId: 'boss', kernelAck: false })?.code === 'kernel_separate'
    && L.itemRefusal('approve', { version: kernelish.candidate }, cur(kreq, kernelish), { userId: 'boss', kernelAck: true }) === null);
  check('a kernel approval never carries an ordinary package', L.itemRefusal('approve', { version: '3.0.2-0ubuntu1.18' }, cur(requested), { userId: 'boss', kernelAck: true })?.code === 'kernel_separate');
  check('a package the device does not report is refused', L.itemRefusal('request', { version: '1' }, null, { userId: 'tech', kernelAck: false })?.code === 'not_available');
  check('an excluded package cannot be requested', L.itemRefusal('request', { version: '3.0.2-0ubuntu1.18' }, { candidate: '3.0.2-0ubuntu1.18', decision: L.decideUpdate(u(), { ...tpl, exclusions: [{ name: 'openssl', until: null, reason: 'no' }] }, [], at(1)), record: null }, { userId: 'tech', kernelAck: false })?.code === 'not_decidable');
  check('requesting twice is refused', L.itemRefusal('request', { version: '3.0.2-0ubuntu1.18' }, cur(requested), { userId: 'x', kernelAck: false })?.code === 'already_requested');
  check('a denial is revoked before it is decided again', L.itemRefusal('deny', { version: '3.0.2-0ubuntu1.18' }, cur(rec({ status: 'denied' })), { userId: 'boss', kernelAck: false })?.code === 'already_decided');
  // DecisionInput bounds.
  const item = { endpointId: EP, name: 'openssl', arch: 'amd64', version: '3.0.2-0ubuntu1.18' };
  check('a decision needs a reason', !L.DecisionInput.safeParse({ action: 'approve', items: [item], reason: '' }).success);
  check('a deferral needs its end', !L.DecisionInput.safeParse({ action: 'defer', items: [item], reason: 'later please' }).success);
  check('kernel is set only to approve', !L.DecisionInput.safeParse({ action: 'deny', items: [item], reason: 'no thanks', kernel: true }).success);
  check('a package listed twice is refused', !L.DecisionInput.safeParse({ action: 'request', items: [item, item], reason: 'please' }).success);
  check('at most 200 items', !L.DecisionInput.safeParse({ action: 'request', items: Array.from({ length: 201 }, (_, i) => ({ ...item, name: `p${i}` })), reason: 'please' }).success);
  check('a deferral ends within 90 days and in the future', L.deferUntilOk(at(24).toISOString(), T0) && !L.deferUntilOk(at(-1).toISOString(), T0) && !L.deferUntilOk(at(24 * 91).toISOString(), T0));
}

// 0.258.1 (owner decision 2026-12-21, pm.linux-cve-osv-candidates): the distribution's
// fixed-in-installed verdict, read only through the device's third-party view.
{
  const S = require(join(here, '..', 'dist', 'linux-updates', 'linux-updates.service.js'));
  const feeds = { views: async () => [], kevIds: () => new Set(['CVE-2024-0002']) };
  const row = (installed, cves) => ({ name: 'openssl', arch: 'amd64', installed, candidate: '3.0.2-0ubuntu1.18', cves });
  const fixedView = { matches: [{ package: { name: 'openssl', version: '3.0.2-0ubuntu1.15' }, distroFixed: [{ cve: 'CVE-2024-0001', advisory: 'USN-6000-1' }] }], withdrawn: [] };
  const mk = (forDevice) => new S.LinuxUpdatesService(null, null, null, feeds, { forDevice });
  const actor = { userId: 'u1' };
  let asked = null;
  let f = await mk(async (a, id) => { asked = [a, id]; return fixedView; }).cveContext(actor, 'ep1', [row('3.0.2-0ubuntu1.15', ['CVE-2024-0001', 'CVE-2024-0002'])]);
  let v = f(row('3.0.2-0ubuntu1.15', ['CVE-2024-0001', 'CVE-2024-0002']));
  check('the view is read with the caller and the device', asked?.[0] === actor && asked?.[1] === 'ep1');
  check('a CVE the distribution fixed in exactly the installed build reads fixed_in_installed, naming the advisory',
    v[0].match === 'fixed_in_installed' && /USN-6000-1/.test(v[0].words) && /3\.0\.2-0ubuntu1\.15/.test(v[0].words), JSON.stringify(v[0]));
  check('a CVE the distribution did not fix stays possible, KEV still marked', v[1].match === 'possible' && v[1].kev === true);
  v = f(row('3.0.2-0ubuntu1.14', ['CVE-2024-0001']));
  check('a fix in another build is not this build\'s: possible', v[0].match === 'possible');
  v = f(row(null, ['CVE-2024-0001']));
  check('no installed version: possible', v[0].match === 'possible');
  f = await mk(async () => { throw new Error('feed off'); }).cveContext(actor, 'ep1', [row('3.0.2-0ubuntu1.15', ['CVE-2024-0001'])]);
  check('the view failing leaves every CVE possible', f(row('3.0.2-0ubuntu1.15', ['CVE-2024-0001']))[0].match === 'possible');
  asked = null;
  await mk(async (a, id) => { asked = [a, id]; return fixedView; }).cveContext(actor, 'ep1', [row('3.0.2-0ubuntu1.15', [])]);
  check('no CVEs: the view is not asked', asked === null);
}

if (failures.length) {
  for (const f of failures) console.error(`  ✗ ${f}`);
  console.error(`unit-linux-updates: ${passed} passed, ${failures.length} failed`);
  process.exit(1);
}
console.log(`unit-linux-updates: ${passed} passed, 0 failed`);
