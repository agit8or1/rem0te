#!/usr/bin/env node
// Tests for Proxmox VE discovery, rolling node maintenance and LXC Method B
// (0.275, §278, §279, §280; pve.discovery, pve.rolling-maintenance,
// pve.lxc-method-b, pve.ct-identity), run against dist:
//
//   node apps/api/scripts/unit-proxmox.mjs
//
// The portal's copy of the cluster safety rules and the evacuation plan,
// held to the worker's own answers on the same discoveries
// (tools/windows-installer/internal/pve/testdata/golden.json, which the Go
// test holds the worker to); the statement shapes; guest identity (a VM's
// UUID and creation time, a container's fingerprint, a CTID that came back);
// the rollout policy; the six catalog entries; and the statement signature
// with its own prefixes. No database, no portal, no network.
//
// Every discovery here is the worker's reading of TRANSCRIBED fixtures:
// SIMULATED, never a real Proxmox VE node.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deviceKey, signStatement } from './lib/device-sign.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const M = require(join(here, '..', 'dist', 'proxmox', 'pve-model.js'));
const C = require(join(here, '..', 'dist', 'actions', 'catalog.js'));
const DR = require(join(here, '..', 'dist', 'actions', 'device-result.js'));
const golden = JSON.parse(readFileSync(join(here, '..', '..', '..', 'tools', 'windows-installer', 'internal', 'pve', 'testdata', 'golden.json'), 'utf8'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = JSON.stringify;

// ── The same rules as the worker, on the same discoveries ────────────────────
{
  let compared = 0, differ = [];
  for (const g of golden) {
    const p = M.PveDiscovery.safeParse(g.discovery);
    check(`${g.scenario}: the worker's discovery is a valid rem0te-pve-discovery/1`, p.success, p.success ? '' : j(p.error.issues.slice(0, 3)));
    if (!p.success) continue;
    for (const c of g.checks) {
      const codes = M.clusterRefusals(p.data, c.node, c.purpose, c.downtime).map((r) => r.code);
      let moves = [];
      if (c.purpose === 'enter') {
        const ev = M.evacuation(p.data, c.node, c.vmPolicy, c.ctPolicy, c.downtime);
        codes.push(...ev.refusals.map((r) => r.code));
        moves = ev.moves;
      }
      codes.sort();
      compared++;
      if (j(codes) !== j(c.refusals) || j(moves) !== j(c.moves)) differ.push(`${g.scenario} ${c.node} ${c.purpose} downtime=${c.downtime} ${c.vmPolicy}: portal ${j(codes)} ${j(moves)} worker ${j(c.refusals)} ${j(c.moves)}`);
    }
  }
  check(`the portal's safety rules and evacuation plan agree with the worker's on every one of ${compared} checks over ${golden.length} scenarios`, compared > 200 && differ.length === 0, differ.slice(0, 5).join('\n      '));
  const find = (sc, node, purpose, downtime, vm = 'migrate') => golden.find((g) => g.scenario === sc).checks.find((c) => c.node === node && c.purpose === purpose && c.downtime === downtime && c.vmPolicy === vm);
  check('a healthy three-node cluster: pve1 enters with two guests moved (the HA VM is the HA manager\'s)', j(find('cluster3', 'pve1', 'enter', true).refusals) === '[]' && find('cluster3', 'pve1', 'enter', true).moves.length === 2);
  check('a two-node cluster without a QDevice is refused, with that reason', find('cluster2', 'pve1', 'enter', true).refusals.includes('two_node_no_qdevice'));
  check('a two-node cluster with a QDevice keeps quorum without one node', !find('cluster2-qdevice', 'pve1', 'enter', true).refusals.includes('two_node_no_qdevice') && !find('cluster2-qdevice', 'pve1', 'enter', true).refusals.includes('quorum_without_node'));
  check('degraded Ceph refuses every step, exit included', ['enter', 'reboot', 'exit'].every((pp) => find('ceph-warn', 'pve1', pp, true).refusals.includes('ceph_not_healthy')));
  check('no quorum refuses', find('not-quorate', 'pve1', 'enter', true).refusals.includes('not_quorate'));
  check('an HA resource in error refuses', find('ha-error', 'pve1', 'enter', true).refusals.includes('ha_unresolved'));
  check('no room on the other nodes refuses', find('full', 'pve1', 'enter', true).refusals.includes('insufficient_capacity'));
  check('a standalone host needs downtime, and with it nothing else refuses', find('standalone', 'pve1', 'enter', false).refusals.includes('standalone_needs_downtime') && j(find('standalone', 'pve1', 'enter', true).refusals) === '[]');
  check('the operator policy refuses while guests still run', find('cluster3', 'pve1', 'enter', true, 'operator').refusals.includes('operator_evacuation_incomplete'));
}

// ── Unknown refuses ─────────────────────────────────────────────────────────
{
  const base = M.PveDiscovery.parse(golden.find((g) => g.scenario === 'cluster3').discovery);
  const mod = (f) => { const d = JSON.parse(j(base)); f(d); return M.PveDiscovery.parse(d); };
  const codes = (d, pp = 'enter') => M.clusterRefusals(d, 'pve1', pp, true).map((r) => r.code);
  check('quorum unknown refuses', codes(mod((d) => { d.cluster.quorate = null; })).includes('quorum_unknown'));
  check('votes unknown refuse', codes(mod((d) => { d.nodes[0].votes = null; })).includes('votes_unknown'));
  check('HA unknown refuses', codes(mod((d) => { d.ha = null; })).includes('ha_unknown'));
  check('Ceph configured but unreadable refuses', codes(mod((d) => { d.ceph.health = null; })).includes('ceph_unknown'));
  check('running tasks unknown refuse entering', codes(mod((d) => { d.tasks = null; })).includes('tasks_unknown'));
  check('a running migration anywhere refuses entering', codes(mod((d) => { d.tasks.migrations.push({ node: 'pve3', type: 'qmigrate', id: '300' }); })).includes('migration_running'));
  check('a backup on the node refuses entering', codes(mod((d) => { d.tasks.backups.push({ node: 'pve1', type: 'vzdump', id: null }); })).includes('backup_running'));
  check('another node already in maintenance refuses entering', codes(mod((d) => { d.nodes[2].lrm = 'maintenance mode'; })).includes('another_node_in_maintenance'));
  check('guests unreadable is a failed discovery', codes(mod((d) => { d.guests = null; })).includes('discovery_failed'));
  check('a locked guest on the node refuses its evacuation', M.evacuation(mod((d) => { d.guests.find((g) => g.vmid === 101).lock = 'backup'; }), 'pve1', 'migrate', 'migrate_restart', true).refusals.some((r) => r.code === 'guest_locked'));
}

// ── Statement shapes ────────────────────────────────────────────────────────
{
  const d = golden.find((g) => g.scenario === 'cluster3').discovery;
  check('an extra field is refused (strict)', !M.PveDiscovery.safeParse({ ...d, command: 'id' }).success);
  check('a node name that is not a token is refused', !M.PveDiscovery.safeParse({ ...d, node: 'pve1; reboot' }).success);
  check('more than 2000 guests are refused', !M.PveDiscovery.safeParse({ ...d, guests: Array.from({ length: 2001 }, () => d.guests[0]) }).success);
  const r = { kind: 'enter', node: 'pve1', cluster: 'lab', posted: true, postError: null, discoveredAt: '2026-12-21T22:00:00Z', refusals: [], moved: [{ kind: 'qemu', vmid: 101, from: 'pve1', to: 'pve3', ok: true, error: null }], remaining: [], bootId: null, kernel: null, ctid: null, fingerprint: null, packages: null };
  check('the worker\'s result shape parses', M.PveResultShape.safeParse(r).success);
  check('a result kind outside the list is refused', !M.PveResultShape.safeParse({ ...r, kind: 'shell' }).success);
  check('more than 40 refusals are refused (the worker bounds them first)', !M.PveResultShape.safeParse({ ...r, refusals: Array.from({ length: 41 }, () => ({ code: 'x', message: 'y' })) }).success);
}

// ── Guest identity ──────────────────────────────────────────────────────────
{
  const row = { id: 'g1', kind: 'qemu', vmid: 101, generation: 1, node: 'pve1', uuid: '7b4f0d2f-1c8e-4d3b-a04f-2e3d4c5b6a71', ctime: '1712345999', ostype: 'l26', unprivileged: null, fingerprint: null, missingSince: null };
  const fact = (over = {}) => ({ kind: 'qemu', vmid: 101, name: 'db', node: 'pve1', status: 'running', template: false, lock: null, haState: null, maxmem: 1, detail: { unprivileged: null, ostype: 'l26', uuid: row.uuid, ctime: 1712345999, hwaddrs: [] }, ...over });
  check('the same VM on another node is the same VM (a migration)', M.sameGuest(row, fact({ node: 'pve3' })).same);
  check('a VM seen from another node (no detail) is the same', M.sameGuest(row, fact({ detail: null })).same);
  check('a new SMBIOS UUID under the old VMID is another VM', !M.sameGuest(row, fact({ detail: { ...fact().detail, uuid: '00000000-0000-4000-8000-000000000000' } })).same);
  check('a new creation time under the old VMID is another VM', !M.sameGuest(row, fact({ detail: { ...fact().detail, ctime: 1800000000 } })).same);
  const ct = { ...row, kind: 'lxc', vmid: 200, uuid: null, ctime: null, ostype: 'debian', unprivileged: true, fingerprint: 'a'.repeat(64) };
  const cf = (over = {}) => fact({ kind: 'lxc', vmid: 200, detail: { unprivileged: true, ostype: 'debian', uuid: null, ctime: null, hwaddrs: [] }, ...over });
  check('a container that moved is the same container', M.sameGuest(ct, cf({ node: 'pve2' })).same);
  check('a container that became privileged is another container', !M.sameGuest(ct, cf({ detail: { unprivileged: false, ostype: 'debian', uuid: null, ctime: null, hwaddrs: [] } })).same);
  check('a container of another OS type is another container', !M.sameGuest(ct, cf({ detail: { unprivileged: true, ostype: 'alpine', uuid: null, ctime: null, hwaddrs: [] } })).same);
  check('a CTID that was gone and came back is another container until its fingerprint says otherwise', !M.sameGuest({ ...ct, missingSince: new Date() }, cf()).same);
  check('a VMID now naming a container is another guest', !M.sameGuest(row, cf({ vmid: 101 })).same);
  check('fingerprints: first, same, replaced, unknown', M.sameContainer(null, 'b'.repeat(64)) === 'first' && M.sameContainer('b'.repeat(64), 'b'.repeat(64)) === 'same' && M.sameContainer('b'.repeat(64), 'c'.repeat(64)) === 'replaced' && M.sameContainer('b'.repeat(64), null) === 'unknown');
}

// ── The rollout policy ──────────────────────────────────────────────────────
{
  const good = { schema: 'rem0te-pve-rollout/1', order: ['pve1', 'pve2', 'pve3'], vmPolicy: 'migrate', ctPolicy: 'operator', downtime: false, reboot: 'if_required', graceMinutes: 5, soakMinutes: 30, install: true };
  check('a valid policy', M.PveRolloutPolicy.safeParse(good).success);
  check('a node twice is refused', !M.PveRolloutPolicy.safeParse({ ...good, order: ['pve1', 'pve1'] }).success);
  check('an open guest policy is refused', !M.PveRolloutPolicy.safeParse({ ...good, vmPolicy: 'shutdown' }).success && !M.PveRolloutPolicy.safeParse({ ...good, ctPolicy: 'stop' }).success);
  check('an extra field is refused', !M.PveRolloutPolicy.safeParse({ ...good, skipFailed: true }).success);
  check('the steps run enter, install, reboot, exit, soak, and then the next node', j(M.STEPS) === '["enter","install","reboot","exit","soak"]' && M.nextStep('soak') === null && M.nextStep('install') === 'reboot');
  check('the lab blocker is the roadmap\'s', M.PVE_LAB_BLOCKER === 'needs a real PVE lab (standalone + 3-node cluster, plus a 2-node one to prove the refusal)');
}

// ── The catalog ─────────────────────────────────────────────────────────────
{
  const ids = ['linux.pve.discover', 'linux.pve.node.maintenance', 'linux.pve.node.reboot', 'linux.pve.ct.packages.scan', 'linux.pve.ct.packages.install', 'linux.pve.ct.restart'];
  const acts = ids.map((id) => C.catalogEntry(id, 1));
  // 0.276 moves this pin, disclosed: the snapshot (§282) follows the six, and the catalog is 28 (unit-pve-backup.mjs checks it).
  check('the six Proxmox actions of 0.275 come next to last, in order, then 0.276\'s snapshot', j(C.CATALOG.slice(-7, -1).map((a) => a.id)) === j(ids) && C.CATALOG.at(-1).id === 'linux.pve.snapshot' && C.CATALOG.length === 33);
  check('every one is the Linux worker\'s, one device per plan, never direct-requestable, never offered to ClientSt0r', acts.every((a) => a.platform === 'linux' && a.maxTargets === 1 && !a.direct && !a.integration));
  check('discover and a container scan are low risk; the rest high', j(acts.map((a) => a.risk([{ deviceClass: 'SERVER' }]))) === j(['low', 'high', 'high', 'low', 'high', 'high']));
  check('a node\'s maintenance step and reboot are never signed in direct mode', acts[1].neverDirect === true && acts[2].neverDirect === true && !acts[0].neverDirect);
  const step = { step: 'enter', cluster: 'lab', node: 'pve1', vmPolicy: 'migrate', ctPolicy: 'operator', downtime: false, expectedKernel: null, bootIdBefore: null, restore: [] };
  check('the maintenance step\'s parameters are closed', acts[1].params.safeParse(step).success && !acts[1].params.safeParse({ ...step, command: 'id' }).success
    && !acts[1].params.safeParse({ ...step, node: 'pve1;reboot' }).success && !acts[1].params.safeParse({ ...step, restore: [{ kind: 'qemu', vmid: 101, from: 'pve1', to: 'pve3' }] }).success
    && acts[1].params.safeParse({ ...step, step: 'exit', restore: [{ kind: 'qemu', vmid: 101, from: 'pve1', to: 'pve3' }] }).success);
  check('a container scan names a CTID token and, past the first scan, a fingerprint', acts[3].params.safeParse({ ctid: '200', fingerprint: null, mode: 'scan' }).success
    && !acts[3].params.safeParse({ ctid: '200', fingerprint: null, mode: 'preview', downloadOnly: false, packages: [{ name: 'openssl', arch: 'amd64', version: '3' }] }).success
    && !acts[3].params.safeParse({ ctid: '20', fingerprint: null, mode: 'scan' }).success && !acts[3].params.safeParse({ ctid: '200', fingerprint: null, mode: 'scan', exec: 'sh' }).success);
  check('a container restart needs the fingerprint', !acts[5].params.safeParse({ ctid: '200', fingerprint: null }).success && acts[5].params.safeParse({ ctid: '200', fingerprint: 'a'.repeat(64) }).success);
  const plan = (id, approval) => ({ action: { id, version: 1 }, params: id === 'linux.pve.discover' ? {} : step, targets: [{ endpointId: 'ep-pve1-0001', businessId: 'b-000000001', businessName: 'x', hostname: 'pve1', deviceClass: 'SERVER', rustdeskId: '', managementId: `rm-${'0'.repeat(32)}`, deviceSecretSha256: 'a'.repeat(64) }],
    artifact: { target: 'linux/amd64/rem0te-linux-worker', sha256: 'b'.repeat(64) }, policy: { risk: id === 'linux.pve.discover' ? 'low' : 'high', approvalsRequired: approval ? 0 : 2, customerSignoff: false, ...(approval ? { approval } : {}) },
    window: { notBefore: '2026-12-21T22:00:00.000Z', notAfter: '2026-12-21T23:00:00.000Z' } });
  check('validatePlanAction: a node step with two approvers is valid; in direct mode it is refused', C.validatePlanAction(plan('linux.pve.node.maintenance')).ok === true && C.validatePlanAction(plan('linux.pve.node.maintenance', 'direct')).reason === 'direct_not_allowed');
  check('validatePlanAction: a Proxmox action naming the Windows agent is refused', C.validatePlanAction({ ...plan('linux.pve.discover'), artifact: { target: 'windows/rem0te-agent.exe', sha256: 'b'.repeat(64) } }).reason === 'artifact_mismatch');
}

// ── The statement signatures ────────────────────────────────────────────────
{
  const dev = deviceKey();
  const d = golden.find((g) => g.scenario === 'cluster3').discovery;
  const disc = signStatement(dev, 'scan', d, { prefix: 'rem0te-device-pve-discovery-v1\n' });
  const op = DR.openPveStatement(disc, dev.key, 'discovery');
  check('a discovery signed under its prefix opens under the pinned key', op.ok && JSON.parse(op.bytes.toString()).node === 'pve1');
  check('the same bytes are not a container scan (prefixes differ)', !DR.openPveStatement(disc, dev.key, 'ctScan').ok);
  check('a discovery signed as a Linux scan is refused', !DR.openPveStatement(signStatement(dev, 'scan', d, { prefix: 'rem0te-device-linux-scan-v1\n' }), dev.key, 'discovery').ok);
  check('another key is refused even if the envelope names the pinned one', !DR.openPveStatement(signStatement(deviceKey(), 'scan', d, { prefix: 'rem0te-device-pve-discovery-v1\n', claimKey: dev.key }), dev.key, 'discovery').ok);
  check('a key that is not the pinned one is pve_key_changed', DR.openPveStatement(disc, deviceKey().key, 'discovery').code === 'pve_key_changed');
}

console.log(`unit-proxmox: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
