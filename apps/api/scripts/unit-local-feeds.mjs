#!/usr/bin/env node
// Tests for 0.286 (§293; rep.services-rollup, dm.device-class-suggest,
// mon.netmon-dependencies, dm.network-facts, dm.device-protection-summary):
// the pure halves of the local feeds, run against dist:
//
//   cd apps/api && npx nest build && node scripts/unit-local-feeds.mjs
//
//   - endpoints/device-class.ts: a suggestion only from what the computer
//     reported; never RMM_HOST; never out of a protected class; only from
//     UNKNOWN or towards protection; nothing from too little (a bare Linux
//     caption); P24's closed device_class;
//   - endpoint-inventory/network-facts.ts: MAC, IPv4 and gateway normalised;
//     junk refused; a prefix read only when given, a subnet never guessed;
//     the association key (subnet, else gateway, else none); one row per
//     adapter key, first kept;
//   - monitoring/outage-dependencies.ts: a down network monitor groups its
//     dependents' offline alerts, never another customer's; the earliest
//     monitor wins, the same on every pass; a computer no longer a
//     dependent is released; nothing already grouped is moved again;
//   - device-feeds/protection.ts: unknown is never pass, any fail fails, a
//     stale (unknown) control keeps a group unknown; the backup verdict is
//     the worst asset's; no asset is unknown, not "not backed up"; a restore
//     is verified only by a verified drill, never by a job.
//
// No database, no network.

import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { tmpdir } from 'node:os';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const dist = (...p) => require(join(here, '..', 'dist', ...p));
const DC = dist('endpoints', 'device-class.js');
const NF = dist('endpoint-inventory', 'network-facts.js');
const OD = dist('monitoring', 'outage-dependencies.js');
const PR = dist('device-feeds', 'protection.js');
const ST = dist('backups', 'state.js');

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = (x) => JSON.stringify(x);

// ── Device class ─────────────────────────────────────────────────────────────
const F = (o) => ({ platform: null, osCaption: null, chassisType: null, manufacturer: null, model: null, services: [], software: [], ...o });
const sug = (o) => DC.suggestDeviceClass(F(o))?.suggested ?? null;
check('Windows 11 is a workstation', sug({ platform: 'windows', osCaption: 'Microsoft Windows 11 Pro' }) === 'WORKSTATION');
check('Windows Server is a server', sug({ platform: 'windows', osCaption: 'Microsoft Windows Server 2022 Standard' }) === 'SERVER');
check('NTDS on Windows Server is a domain controller', sug({ platform: 'windows', osCaption: 'Microsoft Windows Server 2019 Datacenter', services: ['W32Time', 'NTDS'] }) === 'DOMAIN_CONTROLLER');
check('NTDS on a workstation proves nothing more than a workstation', sug({ platform: 'windows', osCaption: 'Microsoft Windows 10 Pro', services: ['NTDS'] }) === 'WORKSTATION');
check('vmms on Windows Server is a hypervisor', sug({ platform: 'windows', osCaption: 'Microsoft Windows Server 2022 Datacenter', services: ['vmms'] }) === 'HYPERVISOR');
check('Proxmox VE is a hypervisor', sug({ platform: 'linux', osCaption: 'Proxmox VE 8.2' }) === 'HYPERVISOR');
check('Veeam B&R on Windows Server is a backup server', sug({ platform: 'windows', osCaption: 'Microsoft Windows Server 2022 Standard', software: ['Veeam Backup & Replication'] }) === 'BACKUP_SERVER');
check('macOS is a workstation', sug({ platform: 'macos', osCaption: 'macOS 14.5' }) === 'WORKSTATION');
check('a bare Linux caption suggests nothing (unknown stays unknown)', sug({ platform: 'linux', osCaption: 'Ubuntu 22.04.4 LTS' }) === null);
check('Linux on a laptop chassis is a workstation', sug({ platform: 'linux', osCaption: 'Fedora Linux 40', chassisType: 'Notebook' }) === 'WORKSTATION');
check('Linux on a rack chassis is a server', sug({ platform: 'linux', osCaption: 'Debian GNU/Linux 12', chassisType: 'Rack Mount Chassis' }) === 'SERVER');
check('Linux in a VM with no desktop chassis is a server', sug({ platform: 'linux', osCaption: 'Rocky Linux 9', manufacturer: 'QEMU', model: 'Standard PC (Q35 + ICH9, 2009)' }) === 'SERVER');
check('nothing at all suggests nothing', sug({}) === null);
check('a virtual machine is said to be one', DC.suggestDeviceClass(F({ platform: 'windows', osCaption: 'Microsoft Windows Server 2022', manufacturer: 'VMware, Inc.', model: 'VMware7,1' })).virtual === true);
const s = (x) => ({ suggested: x, basis: ['b'], virtual: false });
check('offered from UNKNOWN', DC.offeredSuggestion('UNKNOWN', s('SERVER'))?.suggested === 'SERVER');
check('never offered out of a protected class', DC.offeredSuggestion('DOMAIN_CONTROLLER', s('SERVER')) === null && DC.offeredSuggestion('HYPERVISOR', s('WORKSTATION')) === null);
check('offered towards protection', DC.offeredSuggestion('SERVER', s('DOMAIN_CONTROLLER'))?.suggested === 'DOMAIN_CONTROLLER');
check('never a sideways move between unprotected classes', DC.offeredSuggestion('WORKSTATION', s('SERVER')) === null);
check('a policy that protects SERVER makes WORKSTATION → SERVER towards protection', DC.offeredSuggestion('WORKSTATION', s('SERVER'), ['SERVER', ...DC.PROTECTED_BY_DEFAULT])?.suggested === 'SERVER');
check('never RMM_HOST, never UNKNOWN, never the class it has', DC.offeredSuggestion('UNKNOWN', s('RMM_HOST')) === null && DC.offeredSuggestion('UNKNOWN', s('UNKNOWN')) === null && DC.offeredSuggestion('SERVER', s('SERVER')) === null);
check('no suggestion is no offer', DC.offeredSuggestion('UNKNOWN', null) === null);
check('P24 classes', DC.p24DeviceClassOf('WORKSTATION', false, 'windows') === 'workstation' && DC.p24DeviceClassOf('DOMAIN_CONTROLLER', false, 'windows') === 'server'
  && DC.p24DeviceClassOf('SERVER', true, 'linux') === 'virtual_machine' && DC.p24DeviceClassOf('UNKNOWN', true, null) === 'unknown'
  && DC.p24DeviceClassOf('UNKNOWN', false, 'ios') === 'mobile' && DC.P24_DEVICE_CLASSES.join() === 'workstation,server,virtual_machine,mobile,other,unknown');
check('device-class.ts imports nothing and writes nothing', !/^import /m.test(readFileSync(join(here, '..', 'src', 'endpoints', 'device-class.ts'), 'utf8')));

// ── Network facts ────────────────────────────────────────────────────────────
check('MAC normalised', NF.normaliseMac('aa-bb-cc-dd-ee-0f') === 'AA:BB:CC:DD:EE:0F' && NF.normaliseMac('AA:BB:CC:DD:EE:FF') === 'AA:BB:CC:DD:EE:FF');
check('junk MAC refused', NF.normaliseMac('zz:bb:cc:dd:ee:ff') === null && NF.normaliseMac('00:00:00:00:00:00') === null && NF.normaliseMac(42) === null && NF.normaliseMac('AA:BB') === null);
check('IPv4 normalised and checked', NF.normaliseIpv4(' 10.0.0.5 ') === '10.0.0.5' && NF.normaliseIpv4('10.0.0.256') === null && NF.normaliseIpv4('fe80::1') === null && NF.normaliseIpv4('10.0.0') === null);
check('subnet of', NF.subnetOf('192.168.10.77', 24) === '192.168.10.0/24' && NF.subnetOf('10.1.2.3', 8) === '10.0.0.0/8' && NF.subnetOf('10.1.2.3', 32) === '10.1.2.3/32' && NF.subnetOf('10.1.2.3', 0) === '0.0.0.0/0');
const facts = NF.networkFactsOf([
  { name: 'Intel Ethernet', mac: 'aa-bb-cc-00-00-01', ipv4: '192.168.10.20', gateway: '192.168.10.1', dhcp: true },
  { name: 'Wi-Fi', mac: 'AA:BB:CC:00:00:02', ipv4: '10.20.0.9/22', gateway: '', dhcp: false },
  { name: 'Loopback-ish', mac: null, ipv4: 'not an ip', gateway: '0.0.0.0', dhcp: 'yes' },
  { name: 'Duplicate', mac: 'AA:BB:CC:00:00:01', ipv4: '172.16.0.1', gateway: null, dhcp: null },
  { name: '', mac: 'AA:BB:CC:00:00:03' },
]);
check('one fact per adapter key, first kept, unnamed dropped', facts.length === 3 && facts[0].adapterName === 'Intel Ethernet', j(facts.map((f) => f.adapterName)));
check('no prefix: subnet unknown, association by gateway', facts[0].prefixLength === null && facts[0].subnet === null && facts[0].networkKey === 'gateway:192.168.10.1' && facts[0].mac === 'AA:BB:CC:00:00:01' && facts[0].dhcp === true);
check('a reported prefix gives the subnet and the key', facts[1].ipv4 === '10.20.0.9' && facts[1].prefixLength === 22 && facts[1].subnet === '10.20.0.0/22' && facts[1].networkKey === 'subnet:10.20.0.0/22');
check('nothing known: no key, dhcp only a boolean', facts[2].ipv4 === null && facts[2].gateway === '0.0.0.0' && facts[2].networkKey === null && facts[2].dhcp === null && facts[2].factKey === 'name:loopback-ish');
check('not a list is no facts', NF.networkFactsOf(null).length === 0 && NF.networkFactsOf({}).length === 0);
check('capped', NF.networkFactsOf(Array.from({ length: 40 }, (_, i) => ({ name: `n${i}` }))).length === NF.MAX_FACTS);
check('network-facts.ts imports nothing (no socket, no DNS, no process)', !/^import /m.test(readFileSync(join(here, '..', 'src', 'endpoint-inventory', 'network-facts.ts'), 'utf8')));

// ── 0.313 (dm.network-facts-prefix): the Windows agent's prefix length ──────
{
  const f2 = NF.networkFactsOf([
    { name: 'Ethernet', mac: 'AA:BB:CC:00:00:11', ipv4: '192.168.10.20', prefixLength: 24, gateway: '192.168.10.1', dhcp: true },
    { name: 'Both', mac: 'AA:BB:CC:00:00:12', ipv4: '10.1.2.3/16', prefixLength: 24, gateway: '' },
    { name: 'Zero', mac: 'AA:BB:CC:00:00:13', ipv4: '10.9.9.9', prefixLength: 0, gateway: '10.9.9.1' },
    { name: 'Junk', mac: 'AA:BB:CC:00:00:14', ipv4: '10.9.9.9', prefixLength: '24', gateway: '10.9.9.1' },
    { name: 'NoAddress', mac: 'AA:BB:CC:00:00:15', ipv4: '', prefixLength: 24, gateway: '' },
    { name: 'TooLong', mac: 'AA:BB:CC:00:00:16', ipv4: '10.9.9.9', prefixLength: 33, gateway: '' },
  ]);
  check('a reported prefixLength gives the subnet and the key', f2[0].prefixLength === 24 && f2[0].subnet === '192.168.10.0/24' && f2[0].networkKey === 'subnet:192.168.10.0/24');
  check('an a.b.c.d/n address wins over prefixLength', f2[1].prefixLength === 16 && f2[1].subnet === '10.1.0.0/16');
  check('prefixLength 0, a string, 33 or with no address: unknown, never guessed', f2[2].subnet === null && f2[2].networkKey === 'gateway:10.9.9.1' && f2[3].subnet === null && f2[3].prefixLength === null
    && f2[4].prefixLength === null && f2[4].subnet === null && f2[5].prefixLength === null);
  const pwsh = process.env.PWSH || 'pwsh';
  let have = true; try { execFileSync(pwsh, ['-NoProfile', '-Command', '1'], { stdio: 'ignore' }); } catch { have = false; }
  const W = dist('public', 'windows-script.js');
  for (const [variant, script] of [['signed', W.buildSignedWindowsScript('0.313.0')], ['standard', W.buildLegacyWindowsScript({ host: 'rem0te.example.com', key: 'k'.repeat(44), version: '1.4.1', agentVersion: '0.313.0', fallbackVersion: '1.4.1' })]]) {
    const a = script.indexOf('function Get-Rem0teInventory'), b = script.indexOf('function Get-Rem0tePendingUpdates');
    const fn = script.slice(a, b);
    check(`${variant}: the collector sends prefixLength from IPSubnet, a contiguous mask only`, a > 0 && b > a && fn.includes("$masks = @($n.IPSubnet)") && fn.includes("$bits -match '^1+0*$'") && fn.includes('prefixLength = $pl;'));
    if (!have || variant !== 'signed') continue;
    const dir = mkdtempSync(join(tmpdir(), 'netprefix-'));
    try {
      const fx = [
        { Description: 'Two stacks', MACAddress: 'AA:BB:CC:00:01:01', IPAddress: ['192.168.10.20', 'fe80::1'], IPSubnet: ['255.255.255.0', '64'], DefaultIPGateway: ['192.168.10.1'], DHCPEnabled: true },
        { Description: 'v6 first', MACAddress: 'AA:BB:CC:00:01:02', IPAddress: ['fe80::2', '10.20.0.9'], IPSubnet: ['64', '255.255.252.0'], DefaultIPGateway: null, DHCPEnabled: false },
        { Description: 'Not contiguous', MACAddress: 'AA:BB:CC:00:01:03', IPAddress: ['10.0.0.5'], IPSubnet: ['255.0.255.0'], DefaultIPGateway: ['10.0.0.1'], DHCPEnabled: true },
        { Description: 'Zero mask', MACAddress: 'AA:BB:CC:00:01:04', IPAddress: ['10.0.0.6'], IPSubnet: ['0.0.0.0'], DefaultIPGateway: null, DHCPEnabled: true },
        { Description: 'No mask', MACAddress: 'AA:BB:CC:00:01:05', IPAddress: ['10.0.0.7'], IPSubnet: null, DefaultIPGateway: null, DHCPEnabled: true },
        { Description: 'Scalar', MACAddress: 'AA:BB:CC:00:01:06', IPAddress: '172.16.0.5', IPSubnet: '255.255.0.0', DefaultIPGateway: null, DHCPEnabled: false },
        { Description: 'Host', MACAddress: 'AA:BB:CC:00:01:07', IPAddress: ['10.0.0.8'], IPSubnet: ['255.255.255.255'], DefaultIPGateway: null, DHCPEnabled: false },
        { Description: 'Junk mask', MACAddress: 'AA:BB:CC:00:01:08', IPAddress: ['10.0.0.9'], IPSubnet: ['255.255.x.0'], DefaultIPGateway: null, DHCPEnabled: false },
        { Description: 'v6 only', MACAddress: 'AA:BB:CC:00:01:09', IPAddress: ['fe80::9'], IPSubnet: ['64'], DefaultIPGateway: null, DHCPEnabled: false },
      ];
      writeFileSync(join(dir, 'fx.json'), JSON.stringify(fx));
      writeFileSync(join(dir, 'run.ps1'), `
$fx = Get-Content -Raw -LiteralPath '${join(dir, 'fx.json')}' | ConvertFrom-Json
function Get-CimInstance { $ClassName = [string]$args[0]
  if ($ClassName -ne 'Win32_NetworkAdapterConfiguration') { return $null }
  return @($fx | ForEach-Object { $_ })
}
function Get-ItemProperty { return @() }
function Get-TimeZone { return [pscustomobject]@{ Id = 'UTC' } }
function Get-Rem0teRemovalKind { return 'none' }
${fn}
$i = Get-Rem0teInventory
@{ inventory = $i } | ConvertTo-Json -Depth 8 -Compress
`);
      const inv = JSON.parse(execFileSync(pwsh, ['-NoProfile', '-NonInteractive', '-File', join(dir, 'run.ps1')], { encoding: 'utf8' })).inventory;
      const by = Object.fromEntries((inv.networks ?? []).map((n) => [n.name, n]));
      check('collector (pwsh): a dotted mask beside the first IPv4 gives its prefix length, wherever v4 sits in the list',
        by['Two stacks']?.prefixLength === 24 && by['Two stacks']?.ipv4 === '192.168.10.20' && by['v6 first']?.prefixLength === 22 && by['v6 first']?.ipv4 === '10.20.0.9'
          && by.Scalar?.prefixLength === 16 && by.Host?.prefixLength === 32, j(inv.networks));
      check('collector (pwsh): a mask that is not contiguous, zero, junk or missing, or no IPv4 at all, is null (unknown)',
        by['Not contiguous']?.prefixLength === null && by['Zero mask']?.prefixLength === null && by['No mask']?.prefixLength === null && by['Junk mask']?.prefixLength === null
          && by['v6 only']?.prefixLength === null && by['v6 only']?.ipv4 === '', j(inv.networks));
      const facts3 = NF.networkFactsOf(inv.networks);
      const fb = Object.fromEntries(facts3.map((f) => [f.adapterName, f]));
      check('collector (pwsh) → network facts: subnets from the agent\'s own masks; the rest stay unknown',
        fb['Two stacks']?.subnet === '192.168.10.0/24' && fb['v6 first']?.subnet === '10.20.0.0/22' && fb.Scalar?.subnet === '172.16.0.0/16' && fb['Not contiguous']?.subnet === null
          && fb['Not contiguous']?.networkKey === 'gateway:10.0.0.1', j(facts3));
    } finally { rmSync(dir, { recursive: true, force: true }); }
  }
  if (!have) console.log('  (pwsh not found: the network collector fixture run is skipped; set PWSH)');
}

// ── Network monitor as outage parent ─────────────────────────────────────────
const t0 = new Date('2026-12-24T10:00:00Z'), t1 = new Date('2026-12-24T10:05:00Z');
const open = [{ id: 'netA', monitorId: 'monA', customerId: 'c1', firstSeenAt: t1 }, { id: 'netB', monitorId: 'monB', customerId: 'c1', firstSeenAt: t0 }, { id: 'netX', monitorId: 'monX', customerId: 'c2', firstSeenAt: t0 }];
const deps = [
  { monitorId: 'monA', endpointId: 'e1', customerId: 'c1' }, { monitorId: 'monB', endpointId: 'e1', customerId: 'c1' },
  { monitorId: 'monA', endpointId: 'e2', customerId: 'c1' },
  { monitorId: 'monX', endpointId: 'e3', customerId: 'c2' },
];
const off = [
  { id: 'o1', endpointId: 'e1', customerId: 'c1', parentId: null },
  { id: 'o2', endpointId: 'e2', customerId: 'c1', parentId: 'netA' },
  { id: 'o3', endpointId: 'e3', customerId: 'c1', parentId: null },
  { id: 'o4', endpointId: 'e4', customerId: 'c1', parentId: 'netA' },
  { id: 'o5', endpointId: 'e5', customerId: 'c1', parentId: 'site-outage-1' },
];
const g = OD.netmonGrouping(open, deps, off);
check('the earliest monitor down is the parent', g.adopt.some((x) => x.alertId === 'o1' && x.parentId === 'netB' && x.monitorId === 'monB'));
check('already grouped is not moved again, but counted', !g.adopt.some((x) => x.alertId === 'o2') && g.grouped.has('o2'));
check('never another customer\'s', !g.grouped.has('o3') && !g.adopt.some((x) => x.alertId === 'o3'));
check('no longer a dependent: released', g.release.includes('o4') && !g.grouped.has('o4'));
check('a site outage child is not touched', !g.release.includes('o5') && !g.grouped.has('o5'));
check('the same answer on every pass', j(OD.netmonGrouping(open, deps, off).adopt) === j(g.adopt));
check('nothing down, nothing grouped', OD.netmonGrouping([], deps, off).grouped.size === 0 && OD.netmonGrouping([], deps, off).adopt.length === 0);
check('a dependent row of another customer than its monitor is ignored', OD.netmonGrouping([{ id: 'n', monitorId: 'm', customerId: 'c1', firstSeenAt: t0 }], [{ monitorId: 'm', endpointId: 'e9', customerId: 'c2' }], [{ id: 'o9', endpointId: 'e9', customerId: 'c2', parentId: null }]).grouped.size === 0);

// ── Protection summary ──────────────────────────────────────────────────────
check('rollup: no evidence is unknown', PR.rollupStatus([]) === 'unknown');
check('rollup: any fail fails', PR.rollupStatus(['pass', 'fail', 'unknown']) === 'fail');
check('rollup: pass with an unknown is unknown (never pass)', PR.rollupStatus(['pass', 'unknown']) === 'unknown');
check('rollup: every decided passes is pass', PR.rollupStatus(['pass', 'pass', 'not_applicable']) === 'pass');
check('rollup: all not applicable', PR.rollupStatus(['not_applicable']) === 'not_applicable');
const now = new Date('2026-12-24T12:00:00Z');
const ps = PR.protectionSummary({
  findings: [
    { controlId: 'win.defender.realtime', status: 'pass', checkedAt: '2026-12-24T08:00:00Z', provider: 'Microsoft Defender Antivirus' },
    { controlId: 'win.defender.signatures', status: 'unknown', checkedAt: '2026-12-10T08:00:00Z' },
    { controlId: 'win.firewall.profile.domain', status: 'pass', checkedAt: '2026-12-24T07:00:00Z' },
    { controlId: 'win.firewall.profile.private', status: 'pass', checkedAt: '2026-12-24T07:00:00Z' },
    { controlId: 'win.firewall.profile.public', status: 'fail', checkedAt: '2026-12-24T07:00:00Z' },
    { controlId: 'win.bitlocker.os_volume', status: 'pass', checkedAt: '2026-12-23T07:00:00Z' },
    { controlId: 'win.secureboot.enabled', status: 'pass', checkedAt: '2026-12-24T07:00:00Z' },
  ],
  thirdPartyAv: [], missingSecurityUpdates: 2, patchScanAt: now, containment: { kinds: ['actions'], scope: 'business' },
});
check('P33 groups in P17 values', ps.av === 'pass' && ps.firewall === 'fail' && ps.encryption === 'pass', j(ps));
check('a stale (unknown) signature check stays unknown', ps.signatures === 'unknown');
check('a control never read is unknown', ps.tpm === 'unknown' && ps.secure_boot === 'pass');
check('observed_at is the oldest decided evidence of the P33 groups', ps.observed_at === '2026-12-23T07:00:00.000Z');
check('product, updates, containment', ps.av_product === 'Microsoft Defender Antivirus' && ps.missing_security_updates === 2 && ps.containment.paused && ps.containment.kinds.join() === 'actions');
check('a third-party product named by Security Center wins', PR.protectionSummary({ findings: [], thirdPartyAv: ['Sophos'], missingSecurityUpdates: null, patchScanAt: null, containment: null }).av_product === 'Sophos');
check('no scan: missing updates unknown, not zero', PR.protectionSummary({ findings: [], thirdPartyAv: [], missingSecurityUpdates: null, patchScanAt: null, containment: null }).missing_security_updates === null);

// ── Backup verdict ──────────────────────────────────────────────────────────
const H = 3_600_000;
const asset = (jobs, drills = [], firstSeenAt = new Date(now.getTime() - 100 * H)) => ({
  state: ST.assetState({ firstSeenAt, jobs, points: [], drills, objective: null, businessObjective: null }, now),
  providerKind: 'st0r', providerLastSyncAt: new Date(now.getTime() - H),
});
const ok = { id: 'j1', startedAt: new Date(now.getTime() - 3 * H), finishedAt: new Date(now.getTime() - 2 * H), completion: 'succeeded', integrity: 'verified', restoreTest: 'passed' };
const failed = { id: 'j2', startedAt: new Date(now.getTime() - 3 * H), finishedAt: new Date(now.getTime() - 2 * H), completion: 'failed', integrity: 'unknown', restoreTest: 'not_run' };
const none = PR.backupSummary([]);
check('no linked asset is unknown, not "not backed up"', none.verdict === 'unknown' && none.linked === 0 && none.restore === 'unknown');
const one = PR.backupSummary([asset([ok])]);
check('a successful job is ok', one.verdict === 'ok' && one.last_success_at === ok.finishedAt.toISOString() && one.provider_kind === 'st0r');
check('a job that says its restore test passed is still never a verified restore', one.restore === 'never_tested' && one.restore_verified_at === null, j(one));
const drill = { id: 'd1', startedAt: new Date(now.getTime() - 5 * H), finishedAt: new Date(now.getTime() - 4 * H), result: 'passed', simulated: false, validation: 'files', target: 'sandbox', scope: 'file', elapsedSeconds: 600, recoveryPointId: null, recoveryPointAt: null };
check('only a real, validating, passed drill verifies a restore', PR.backupSummary([asset([ok], [drill])]).restore === 'verified');
check('a simulated drill never verifies', PR.backupSummary([asset([ok], [{ ...drill, simulated: true }])]).restore === 'simulated_only');
check('a passed drill that validated nothing is not verified', PR.backupSummary([asset([ok], [{ ...drill, validation: 'none' }])]).restore === 'never_tested');
const two = PR.backupSummary([asset([ok], [drill]), asset([failed])]);
check('the worst asset decides', two.verdict === 'failing' && two.linked === 2 && two.restore === 'never_tested');
check('a provider that never reported makes the age unknown', PR.backupSummary([{ ...asset([ok]), providerLastSyncAt: null }]).observed_at === null);
check('protection.ts reads no job for a restore', !/restoreTest|completion/.test(readFileSync(join(here, '..', 'src', 'device-feeds', 'protection.ts'), 'utf8')));

// 0.297.1 (§305, the owner's decision of 2026-12-24): the services roll-up's customer-level flags only for a reader
// who sees every computer of the customer; the per-device counts for anyone.
{
  const SV = dist('reports', 'services-visibility.js');
  const tech = (endpointIds, caps = ['computers:view']) => ({ isPlatformAdmin: false, businessId: 'A', technician: { businessId: 'A', sources: [{ endpointIds, capabilities: caps }] } });
  const yes = { canViewComputers: true, isBusinessOwner: false };
  const owner = { canViewComputers: true, isBusinessOwner: true };
  check('whole customer: a Platform Admin (even for computers with no customer)', SV.seesWholeCustomer({ isPlatformAdmin: true }, 'A', yes) && SV.seesWholeCustomer({ isPlatformAdmin: true }, null, yes));
  check('whole customer: the Business Owner of it, not of another', SV.seesWholeCustomer({ isPlatformAdmin: false, businessId: 'A' }, 'A', owner) && !SV.seesWholeCustomer({ isPlatformAdmin: false, businessId: 'B' }, 'A', owner));
  check('not whole: a Business User (limited by computer access)', !SV.seesWholeCustomer({ isPlatformAdmin: false, businessId: 'A' }, 'A', yes));
  check('whole: a technician whose computers:view grant covers the whole customer', SV.seesWholeCustomer(tech(null), 'A', yes));
  check('not whole: a technician granted some computers (a site\'s, or a few)', !SV.seesWholeCustomer(tech(['e1', 'e2']), 'A', yes));
  check('not whole: a whole-customer grant that does not carry computers:view', !SV.seesWholeCustomer(tech(null, ['monitoring:alerts']), 'A', yes));
  check('not whole: another customer, a row with no customer, or no View devices', !SV.seesWholeCustomer(tech(null), 'B', yes) && !SV.seesWholeCustomer(tech(null), null, yes) && !SV.seesWholeCustomer(tech(null), 'A', { canViewComputers: false, isBusinessOwner: false }));
  check('an API key of the customer is whole; of another is not', SV.seesWholeCustomer({ isPlatformAdmin: false, businessId: 'A', machine: {} }, 'A', yes) && !SV.seesWholeCustomer({ isPlatformAdmin: false, businessId: 'B', machine: {} }, 'A', yes));
  const row = { business: { id: 'A' }, computers: 4, lapsEscrowed: 1, monitorRules: { customer: 2, global: 1 }, mdm: { connectors: 1, mobileDevices: 3 }, sessionRecording: { mode: 'off', source: 'default' }, lapsPolicy: 'on', remediation: { state: 'off', activeRules: 0 } };
  const shown = SV.visibleServicesRow(row, true);
  const hidden = SV.visibleServicesRow(row, false);
  check('shown: the row unchanged, customerLevel shown', j({ ...row, customerLevel: 'shown' }) === j(shown));
  check('withheld: every customer-level field null (never off or zero), the per-device counts kept', hidden.customerLevel === 'withheld' && SV.CUSTOMER_LEVEL_FIELDS.every((k) => hidden[k] === null) && hidden.computers === 4 && hidden.lapsEscrowed === 1 && hidden.business.id === 'A', j(hidden));
  check('the customer-level fields are exactly the five', j(SV.CUSTOMER_LEVEL_FIELDS) === j(['monitorRules', 'mdm', 'sessionRecording', 'lapsPolicy', 'remediation']));
}

console.log(`unit-local-feeds: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
