#!/usr/bin/env node
// Tests for Proxmox VE backup prerequisites and the snapshot before patching
// (0.276, §281, §282; pve.backup-evidence, pve.backup-prerequisites,
// pve.pre-patch-snapshot), run against dist:
//
//   node apps/api/scripts/unit-pve-backup.mjs
//
// The worker's backup evidence as the portal reads it (the golden discoveries
// the Go test holds the worker to), each guest graded fresh, stale, missing,
// not verified or unknown, the refusals a policy makes (unknown always
// refuses), the snapshot requirement, the policy's closed shape, and the
// snapshot action's closed parameters. No database, no portal, no network.
//
// Every discovery here is the worker's reading of TRANSCRIBED fixtures:
// SIMULATED, never a real Proxmox VE node or Proxmox Backup Server.

import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);
const M = require(join(here, '..', 'dist', 'proxmox', 'pve-model.js'));
const B = require(join(here, '..', 'dist', 'proxmox', 'pve-backup.js'));
const C = require(join(here, '..', 'dist', 'actions', 'catalog.js'));
const golden = JSON.parse(readFileSync(join(here, '..', '..', '..', 'tools', 'windows-installer', 'internal', 'pve', 'testdata', 'golden.json'), 'utf8'));

let passed = 0;
const failures = [];
const check = (name, ok, detail = '') => { if (ok) passed++; else failures.push(`${name}${detail ? ` — ${detail}` : ''}`); };
const j = JSON.stringify;

const d0 = M.PveDiscovery.parse(golden.find((g) => g.scenario === 'cluster3').discovery);
// The fixtures' backups were taken around 2026-12-21T02:00Z: the clock is passed, never read.
const at = (iso) => new Date(iso);
const NOW = at('2026-12-21T10:00:00Z');
const pol = (o = {}) => ({ schema: 'rem0te-pve-backup-policy/1', maxAgeHours: 24, requireVerified: false, rollouts: true, guestInstalls: true, snapshotHours: null, ...o });
const ev = (d, kind, vmid, hours = 24, verified = false, now = NOW) => B.guestEvidence(d, { kind, vmid }, hours, verified, now);

// ── The worker's evidence, as the portal reads it ───────────────────────────
{
  const bad = golden.filter((g) => !M.PveDiscovery.safeParse(g.discovery).success).map((g) => g.scenario);
  check('every golden discovery, backups included, is a valid rem0te-pve-discovery/1', bad.length === 0, bad.join(', '));
  check('the evidence lists every guest but the template, with the storages and the coverage gaps', d0.backups.complete === true && d0.backups.guests.length === 5 && j(d0.backups.notCovered) === '[102]' && j(d0.backups.storages.map((s) => s.id)) === '["local","pbs"]');
  const legacy = { ...d0 }; delete legacy.backups;
  check('a 0.275 discovery (no backups field) still parses, and its evidence is unknown', M.PveDiscovery.safeParse(legacy).success && ev(legacy, 'qemu', 100).state === 'unknown');
}

// ── Grading one guest ───────────────────────────────────────────────────────
{
  check('vm 100: a PBS backup 8 h old is fresh against 24 h', ev(d0, 'qemu', 100).state === 'fresh' && ev(d0, 'qemu', 100).ageHours === 8);
  check('vm 100: stale against 6 h', ev(d0, 'qemu', 100, 6).state === 'stale');
  check('vm 102: no backup anywhere and the evidence complete: missing', ev(d0, 'qemu', 102).state === 'missing' && ev(d0, 'qemu', 102).coveredByJob === false);
  check('vm 101: fresh; with verification required, its newest failed and the one verified is 32 h old: not verified', ev(d0, 'qemu', 101).state === 'fresh' && ev(d0, 'qemu', 101, 24, true).state === 'not_verified' && /failed verification/.test(ev(d0, 'qemu', 101, 24, true).words));
  check('vm 101: verified within 48 h', ev(d0, 'qemu', 101, 48, true).state === 'fresh');
  check('ct 200: the newest is a vzdump on local (never verified by PBS): fresh, not verified when required within 24 h', ev(d0, 'lxc', 200).state === 'fresh' && ev(d0, 'lxc', 200, 24, true).state === 'not_verified' && j(ev(d0, 'lxc', 200).excludedVolumes) === '["mp0"]');
  check('ct 202, a template, is not graded: unknown (the discovery does not list it)', ev(d0, 'lxc', 202).state === 'unknown');
  const early = ev(d0, 'qemu', 100, 24, false, at('2026-12-20T00:00:00Z'));
  check('a backup time after the server\'s clock is not believed: unknown', early.state === 'unknown' && /after this server/.test(early.words));
  const inc = JSON.parse(j(d0)); inc.backups.complete = false;
  check('evidence incomplete (a storage unreadable) and nothing found: unknown, never missing', ev(inc, 'qemu', 102).state === 'unknown');
  check('evidence incomplete but a backup found: still graded on it', ev(inc, 'qemu', 100).state === 'fresh');
  const nob = { ...d0, backups: null };
  check('backups null (the guests could not be read): unknown', ev(nob, 'qemu', 100).state === 'unknown');
  check('a snapshot is never a backup: vm 100\'s snapshot is counted apart', ev(d0, 'qemu', 100).snapshots === 1 && ev(d0, 'qemu', 100).backups === 1);
}

// ── The refusals a policy makes ─────────────────────────────────────────────
{
  const on1 = B.guestsOfNode(d0, 'pve1');
  check('the guests of pve1: every non-template guest on it (the stopped one too)', j(on1.map((g) => `${g.kind}:${g.vmid}`).sort()) === j(['lxc:200', 'qemu:100', 'qemu:101', 'qemu:102']));
  const r = B.backupRefusals(d0, on1, pol(), NOW);
  check('pve1 under a 24 h policy: refused for vm 102 (missing) and nothing else', j(r.map((x) => x.code)) === '["backup_missing"]' && /qemu 102/.test(r[0].message));
  const r2 = B.backupRefusals(d0, on1, pol({ requireVerified: true }), NOW);
  check('with verification required: vm 101 and ct 200 not verified too', j(r2.map((x) => x.code).sort()) === j(['backup_missing', 'backup_not_verified']) && /qemu 101, lxc 200/.test(r2.find((x) => x.code === 'backup_not_verified').message));
  const r3 = B.backupRefusals(d0, [{ kind: 'qemu', vmid: 100 }], pol({ maxAgeHours: 1 }), NOW);
  check('a 1 h policy: stale', j(r3.map((x) => x.code)) === '["backup_stale"]');
  check('unknown refuses: no evidence at all', B.backupRefusals({ ...d0, backups: null }, [{ kind: 'qemu', vmid: 100 }], pol(), NOW)[0]?.code === 'backup_evidence_unavailable');
  check('moved guests are covered too (the install step after an evacuation)', B.guestsOfNode(d0, 'pve3', [{ kind: 'qemu', vmid: 101 }]).some((g) => g.vmid === 101));
  check('a guest named twice is graded once', B.backupRefusals(d0, [{ kind: 'qemu', vmid: 102 }, { kind: 'qemu', vmid: 102 }], pol(), NOW)[0].message.match(/qemu 102/g).length === 1);
}

// ── The snapshot requirement ────────────────────────────────────────────────
{
  const p = pol({ snapshotHours: 4 });
  check('no snapshot required: nothing', B.snapshotRefusal(pol(), null, 'container 200', NOW) === null);
  check('required and none taken: snapshot_required', B.snapshotRefusal(p, null, 'container 200', NOW)?.code === 'snapshot_required');
  check('required and one not verified on the node: snapshot_required', B.snapshotRefusal(p, { takenAt: at('2026-12-21T09:00:00Z'), verified: false }, 'container 200', NOW)?.code === 'snapshot_required');
  check('one an hour old: fine', B.snapshotRefusal(p, { takenAt: at('2026-12-21T09:00:00Z'), verified: true }, 'container 200', NOW) === null);
  check('one five hours old: snapshot_stale', B.snapshotRefusal(p, { takenAt: at('2026-12-21T05:00:00Z'), verified: true }, 'container 200', NOW)?.code === 'snapshot_stale');
  check('one taken in the future: snapshot_stale', B.snapshotRefusal(p, { takenAt: at('2026-12-22T05:00:00Z'), verified: true }, 'container 200', NOW)?.code === 'snapshot_stale');
}

// ── The policy and the view ─────────────────────────────────────────────────
{
  check('the policy is closed: an unknown key, a 0 h age or a 100 h snapshot window is refused',
    B.PveBackupPolicy.safeParse(pol()).success && !B.PveBackupPolicy.safeParse({ ...pol(), restore: true }).success && !B.PveBackupPolicy.safeParse(pol({ maxAgeHours: 0 })).success && !B.PveBackupPolicy.safeParse(pol({ snapshotHours: 100 })).success);
  check('readBackupPolicy: null for none, null for one that does not read', B.readBackupPolicy(null) === null && B.readBackupPolicy({ schema: 'x' }) === null && B.readBackupPolicy(pol())?.maxAgeHours === 24);
  const v = B.evidenceView(d0, B.guestsOfNode(d0, 'pve1').concat([{ kind: 'lxc', vmid: 201 }]), null, NOW);
  check('the view without a policy grades against 24 h and says so', v.policySet === false && v.gradedAgainstHours === 24 && v.counts.fresh === 4 && v.counts.missing === 1 && /never restores/.test(v.words));
}

// ── The snapshot action ─────────────────────────────────────────────────────
{
  const a = C.catalogEntry('linux.pve.snapshot', 1);
  const ok = { node: 'pve1', kind: 'lxc', vmid: '200', name: 'rem0te-g2-1' };
  check('linux.pve.snapshot@1: the catalog\'s last before the Linux RustDesk rotation (0.309), high risk, the worker\'s, one device, never direct-requestable, never offered to ClientSt0r, not repeatable',
    C.CATALOG.at(-6) === a && C.CATALOG.length === 38 && a.risk([{ deviceClass: 'SERVER' }]) === 'high' && a.platform === 'linux' && a.maxTargets === 1 && !a.direct && !a.integration && a.repeat.safe === false && a.rollback.kind === 'none');
  check('its parameters are closed: a node, a kind, a VMID and a Rem0te name only', a.params.safeParse(ok).success && !a.params.safeParse({ ...ok, name: 'nightly' }).success
    && !a.params.safeParse({ ...ok, vmstate: true }).success && !a.params.safeParse({ ...ok, kind: 'openvz' }).success && !a.params.safeParse({ ...ok, vmid: '20' }).success);
  check('no catalog action restores, rolls back or deletes a snapshot', !C.CATALOG.some((x) => /restore|rollback|delsnapshot|vzdump/i.test(x.id)));
}

// ── 0.300 (pm.pve-backup-other-node-local): every node's evidence, merged ───
{
  const b1 = JSON.parse(j(d0.backups));
  // pve2's own discovery: it sees pbs (shared) and its own local, where the only backup of vm 102 is.
  const b2 = { readAt: '2026-12-21T09:30:00.000Z', complete: true, notCovered: [102], storages: [{ id: 'local', type: 'dir', shared: false, active: true, availBytes: 1, totalBytes: 2, read: true }, { id: 'nfs2', type: 'nfs', shared: true, active: true, availBytes: null, totalBytes: null, read: true }],
    guests: b1.guests.map((g) => g.kind === 'qemu' && g.vmid === 102 ? { ...g, backups: 1, lastBackupAt: '2026-12-21T06:00:00.000Z', lastBackupStorage: 'local', snapshots: null, lastSnapshotAt: null, excludedVolumes: [] } : { ...g, snapshots: null, lastSnapshotAt: null, excludedVolumes: [] }) };
  check('merge: the fixture pieces are valid evidence', M.PveBackups.safeParse(b1).success && M.PveBackups.safeParse(b2).success);
  const m = B.mergeBackups([b1, b2]);
  check('merge: one discovery is returned unchanged (a standalone node)', B.mergeBackups([b1]) === b1 && B.mergeBackups([]) === null);
  check('merge: the result is valid evidence', M.PveBackups.safeParse(m).success, j(M.PveBackups.safeParse(m).error?.issues?.slice(0, 2)));
  const dm = { ...d0, backups: m };
  check('merge: vm 102, whose only backup is on pve2\'s local storage, is no longer missing', ev(d0, 'qemu', 102).state === 'missing' && ev(dm, 'qemu', 102).state === 'fresh' && ev(dm, 'qemu', 102).lastBackupStorage === 'local');
  check('merge: the policy no longer refuses pve1 for it', B.backupRefusals(dm, B.guestsOfNode(d0, 'pve1'), pol(), NOW).length === 0);
  check('merge: the hosting node\'s snapshots and excluded volumes are kept; counts are never added', ev(dm, 'qemu', 100).snapshots === 1 && j(ev(dm, 'lxc', 200).excludedVolumes) === '["mp0"]' && ev(dm, 'qemu', 100).backups === ev(d0, 'qemu', 100).backups);
  check('merge: the oldest readAt, each storage once, the newest discovery\'s coverage gaps', m.readAt === [b1.readAt, b2.readAt].sort()[0] && j(m.storages.map((x) => x.id)) === j(['local', 'pbs', 'nfs2']) && j(m.notCovered) === j(b1.notCovered));
  check('merge: complete only if every node\'s was; incomplete and nothing found stays unknown', B.mergeBackups([b1, { ...b2, complete: false, guests: [] }]).complete === false && ev({ ...d0, backups: B.mergeBackups([b1, { ...b2, complete: false, guests: [] }]) }, 'qemu', 102).state === 'unknown');
  check('merge: a node whose discovery is not in the list (old, missing) adds nothing: vm 102 stays missing', ev({ ...d0, backups: B.mergeBackups([b1]) }, 'qemu', 102).state === 'missing');
  const many = Array.from({ length: 20 }, (_, i) => ({ ...b2, storages: [{ ...b2.storages[1], id: `s${String(i).padStart(2, '0')}x` }] }));
  check('merge: at most 16 storages listed', B.mergeBackups([b1, ...many]).storages.length === 16 && M.PveBackups.safeParse(B.mergeBackups([b1, ...many])).success);
  const svc = readFileSync(join(here, '..', 'src', 'proxmox', 'proxmox.service.ts'), 'utf8');
  check('ingest: the node keeps its own evidence, and the cluster\'s discovery carries the merge of every recent node\'s', /backups: \(d\.backups \?\? Prisma\.DbNull\) as Prisma\.InputJsonValue/.test(svc) && /await this\.mergeClusterBackups\(tx, cluster\.id, now\);/.test(svc)
    && /discoveredAt: \{ gte: new Date\(now\.getTime\(\) - DISCOVERY_MAX_AGE_MINUTES \* 60_000\) \}/.test(svc) && /const merged = mergeBackups\(\[ownB\.data, \.\.\.others\]\);/.test(svc));
  const sql = readFileSync(join(here, '..', 'prisma', 'migrations', '0241_pve_node_backups', 'migration.sql'), 'utf8');
  check('0241: one nullable column, nothing else', /ALTER TABLE "PveNode" ADD COLUMN "backups" JSONB;/.test(sql) && !/DROP|UPDATE|DELETE|NOT NULL/i.test(sql.replace(/^--.*$/gm, '')));
}

console.log(`unit-pve-backup: ${passed} passed, ${failures.length} failed`);
if (failures.length) { for (const f of failures) console.error(`  ✗ ${f}`); process.exit(1); }
