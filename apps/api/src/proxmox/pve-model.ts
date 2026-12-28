import { z } from 'zod';
import { LinuxPackagesResult } from '../linux-updates/linux-packages';
import { LinuxScanStatement } from '../linux-updates/linux-updates';

/**
 * Proxmox VE (0.275, §278, §279, §280): what the Linux management worker
 * posts about a node, the safety rules a rolling maintenance is held to,
 * how guests keep (or lose) their identity, and the rollout policy. Pure:
 * no database, no clock but the one passed in.
 *
 * The safety rules are the worker's (tools/windows-installer/internal/pve
 * safety.go), checked here from the latest signed discovery before a step
 * is asked for, and again on the node, from a discovery made the moment
 * the step runs. Unknown always refuses.
 *
 * Everything was tested against transcribed fixtures shaped from Proxmox
 * VE's documented API schema: SIMULATED. None of it has run against a real
 * Proxmox VE node or cluster.
 */

export const PVE_DISCOVERY_SCHEMA = 'rem0te-pve-discovery/1';
export const PVE_CT_SCAN_SCHEMA = 'rem0te-pve-ct-scan/1';
/** Said wherever Proxmox management is offered or described. */
export const PVE_UNPROVEN = 'Proxmox VE discovery, rolling node maintenance and container (LXC) patching have been tested against transcribed pvesh, pvecm, ha-manager and ceph output shaped from Proxmox VE\'s documented interfaces, and a simulated worker, only. None of it has run against a real Proxmox VE node or cluster.';
/** The roadmap's blocker, verbatim, on every Proxmox item. */
export const PVE_LAB_BLOCKER = 'needs a real PVE lab (standalone + 3-node cluster, plus a 2-node one to prove the refusal)';

/** A node name is a DNS label (internal/pve nodeRE): 1 to 63, not starting or ending with a hyphen. */
export const NODE_RE = /^[A-Za-z0-9][A-Za-z0-9-]{0,62}$/;
export const CTID_RE = /^[1-9][0-9]{2,8}$/;
const Node = z.string().regex(NODE_RE).refine((s) => !s.endsWith('-'), 'a node name does not end with a hyphen');
const Text = (n: number) => z.string().max(n).refine((s) => /^[\x20-\x7e]*$/.test(s), 'printable ASCII');
const Int = z.number().int();
const NInt = z.union([Int, z.null()]);
const NBool = z.union([z.boolean(), z.null()]);
/** Milliseconds (0.275): a node's statements only move forward, and two in one second are still told apart. */
const Iso = z.string().regex(/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9][0-9][0-9])?Z$/);

const NIso = z.union([Iso, z.null()]);
const NBig = z.union([z.number().int().min(0), z.null()]);
/** internal/pve Backups, bounded as the worker bounds it. */
export const PveBackups = z.object({
  readAt: Iso,
  storages: z.array(z.object({
    id: z.string().regex(/^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$/), type: z.union([z.literal(''), z.string().regex(/^[a-z][a-z0-9]{0,15}$/)]), shared: NBool, active: NBool,
    availBytes: NBig, totalBytes: NBig, read: z.boolean(),
  }).strict()).max(16),
  complete: z.boolean(),
  guests: z.array(z.object({
    kind: z.enum(['qemu', 'lxc']), vmid: Int.min(100).max(999_999_999), backups: Int.min(0).max(1_000_000), lastBackupAt: NIso,
    lastBackupStorage: z.union([z.string().regex(/^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$/), z.null()]), lastVerification: z.union([z.enum(['ok', 'failed']), z.null()]),
    lastVerifiedAt: NIso, snapshots: z.union([Int.min(0).max(100_000), z.null()]), lastSnapshotAt: NIso,
    excludedVolumes: z.array(z.string().regex(/^(mp[0-9]{1,3}|scsi[0-9]{1,2}|virtio[0-9]{1,2}|sata[0-9]|ide[0-9]|efidisk0|tpmstate0)$/)).max(16),
  }).strict()).max(2000),
  notCovered: z.union([z.array(Int.min(100).max(999_999_999)).max(2000), z.null()]),
}).strict();
export type PveBackups = z.infer<typeof PveBackups>;
const StorageId = z.string().regex(/^[a-z][a-z0-9_.-]{0,62}[a-z0-9]$/);
/** 0.305.2 (pm.pve-snapshot-space-check): internal/pve Space (space.go), bounded as the worker bounds it. */
export const PveSpace = z.object({
  readAt: Iso,
  storages: z.array(z.object({
    id: StorageId, type: z.union([z.literal(''), z.string().regex(/^[a-z][a-z0-9]{0,15}$/)]), shared: NBool, active: NBool, availBytes: NBig, totalBytes: NBig,
    thin: z.union([z.null(), z.object({ dataSize: NBig, dataUsed: NBig, metaSize: NBig, metaUsed: NBig }).strict()]),
  }).strict()).max(64),
  complete: z.boolean(),
}).strict();

export const PveDiscovery = z.object({
  schema: z.literal(PVE_DISCOVERY_SCHEMA),
  endpointId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  identity: z.string().regex(/^[0-9a-f]{64}$/),
  discoveredAt: Iso,
  node: Node,
  pveVersion: z.union([Text(64), z.null()]),
  cluster: z.union([z.null(), z.object({ name: Node, quorate: NBool, expectedVotes: NInt, totalVotes: NInt, quorum: NInt, qdevice: NBool }).strict()]),
  nodes: z.array(z.object({ name: Node, nodeid: NInt, online: NBool, local: z.boolean(), votes: NInt, maxmem: NInt, mem: NInt, lrm: z.union([Text(64), z.null()]),
    /** 0.305.3: the node's CPUs (absent before 0.305.3: not known). */
    maxcpu: z.union([Int.min(1).max(4096), z.null()]).optional() }).strict()).min(1).max(64),
  ha: z.union([z.null(), z.object({
    quorum: z.union([z.enum(['ok', 'lost']), z.null()]), master: z.union([Node, z.null()]),
    resources: z.array(z.object({ sid: z.string().regex(/^(ct|vm):[1-9][0-9]{2,8}$/), node: Node, state: z.string().regex(/^[a-z_]{1,32}$/) }).strict()).max(2000),
  }).strict()]),
  ceph: z.union([z.null(), z.object({
    health: z.union([z.enum(['HEALTH_OK', 'HEALTH_WARN', 'HEALTH_ERR']), z.null()]), checks: z.array(z.string().regex(/^[A-Z0-9_]{1,64}$/)).max(64),
    pgsTotal: NInt, pgsActiveClean: NInt,
  }).strict()]),
  guests: z.union([z.null(), z.array(z.object({
    kind: z.enum(['qemu', 'lxc']), vmid: Int.min(100).max(999_999_999), name: Text(128), node: Node, status: Text(128), template: z.boolean(),
    lock: z.union([z.string().regex(/^[a-z-]{1,32}$/), z.null()]), haState: z.union([z.string().regex(/^[a-z-]{1,32}$/), z.null()]), maxmem: NInt,
    /** 0.305.3: the guest's vCPUs (absent before 0.305.3: not known). */
    maxcpu: z.union([Int.min(1).max(4096), z.null()]).optional(),
    detail: z.union([z.null(), z.object({
      unprivileged: NBool, ostype: z.union([z.string().regex(/^[a-z0-9]{1,16}$/), z.null()]),
      uuid: z.union([z.string().regex(/^[0-9a-f-]{36}$/), z.null()]), ctime: NInt,
      hwaddrs: z.array(z.string().regex(/^[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}:[0-9a-f]{2}$/)).max(16),
      // 0.305.2: the storages the guest's volumes are on, and how many are a host path (absent before 0.305.2).
      storages: z.union([z.array(StorageId).max(16), z.null()]).optional(), pathVolumes: Int.min(0).max(64).optional(),
    }).strict()]),
  }).strict()).max(2000)]),
  tasks: z.union([z.null(), z.object({
    migrations: z.array(z.object({ node: Node, type: Text(32), id: z.union([z.string().regex(CTID_RE), z.null()]) }).strict()).max(200),
    backups: z.array(z.object({ node: Node, type: Text(32), id: z.union([z.string().regex(CTID_RE), z.null()]) }).strict()).max(200),
  }).strict()]),
  /**
   * 0.276 (§281, pve.backup-evidence): backup and snapshot evidence (internal/pve backups.go). Absent from a
   * discovery made before 0.276, and null when the guests could not be read: both are unknown (pve-backup.ts).
   */
  backups: z.union([z.null(), PveBackups]).optional(),
  /** 0.305.2: this node's storages, their configuration and thin pools (space.go). Absent before 0.305.2: unknown. */
  space: z.union([z.null(), PveSpace]).optional(),
  errors: z.array(z.object({ code: z.string().regex(/^[a-z_]{1,64}$/), message: Text(400) }).strict()).max(64),
}).strict();
export type PveDiscovery = z.infer<typeof PveDiscovery>;
export type PveGuestFact = NonNullable<PveDiscovery['guests']>[number];

export const PveCTScan = z.object({
  schema: z.literal(PVE_CT_SCAN_SCHEMA),
  endpointId: z.string().regex(/^[A-Za-z0-9_-]{8,64}$/),
  identity: z.string().regex(/^[0-9a-f]{64}$/),
  node: Node,
  ctid: z.string().regex(CTID_RE),
  fingerprint: z.union([z.string().regex(/^[0-9a-f]{64}$/), z.null()]),
  scannedAt: Iso,
  scan: LinuxScanStatement,
}).strict();
export type PveCTScan = z.infer<typeof PveCTScan>;

const Refusal = z.object({ code: z.string().regex(/^[a-z_]{1,64}$/), message: z.string().max(500) }).strict();
const Move = z.object({ kind: z.enum(['qemu', 'lxc']), vmid: Int.min(100).max(999_999_999), from: Node, to: Node }).strict();
/** The result's pve field (action.PveResult), bounded; kept only for linux.pve.* jobs. */
export const PveResultShape = z.object({
  kind: z.enum(['discover', 'enter', 'exit', 'reboot', 'ct-scan', 'ct-preview', 'ct-verify', 'ct-install', 'ct-restart', 'snapshot']),
  node: z.union([z.string().max(64), z.null()]),
  cluster: z.union([z.string().max(64), z.null()]),
  posted: NBool,
  postError: z.union([z.string().max(500), z.null()]),
  discoveredAt: z.union([z.string().max(40), z.null()]),
  refusals: z.array(Refusal).max(40),
  moved: z.array(Move.extend({ ok: z.boolean(), error: z.union([z.string().max(400), z.null()]) }).strict()).max(200),
  remaining: z.array(z.string().max(32)).max(200),
  bootId: z.union([z.string().max(64), z.null()]),
  kernel: z.union([z.string().max(64), z.null()]),
  ctid: z.union([z.string().regex(CTID_RE), z.null()]),
  fingerprint: z.union([z.string().regex(/^[0-9a-f]{64}$/), z.null()]),
  packages: z.union([LinuxPackagesResult, z.null()]),
  /** 0.276 (§282): linux.pve.snapshot's snapshot. Absent from a 0.275 worker's result. */
  snapshot: z.union([z.null(), z.object({
    kind: z.enum(['qemu', 'lxc']), vmid: z.string().regex(CTID_RE), name: z.string().regex(/^rem0te-g[1-9][0-9]{0,5}-[1-9][0-9]{0,5}$/), takenAt: Iso, verified: z.boolean(),
  }).strict()]).optional(),
}).strict();
export type PveResult = z.infer<typeof PveResultShape>;

// ── Safety ──────────────────────────────────────────────────────────────────

export type Purpose = 'enter' | 'reboot' | 'exit';
export interface Refusal { code: string; message: string }
export const UNRESOLVED_HA = new Set(['error', 'fence', 'recovery']);
const FATAL = new Set(['not_proxmox', 'cluster_status_unreadable', 'local_node_unknown', 'guests_unreadable']);

export const inMaintenance = (n: { lrm: string | null } | undefined): boolean | null => (!n || n.lrm === null ? null : n.lrm.startsWith('maintenance'));
const label = (g: { kind: string; vmid: number }) => `${g.kind} ${g.vmid}`;
function haManaged(d: PveDiscovery, kind: string, vmid: number): boolean {
  const sid = `${kind === 'lxc' ? 'ct' : 'vm'}:${vmid}`;
  return !!d.ha?.resources.some((r) => r.sid === sid);
}

/** internal/pve Safety, rule for rule. */
export function clusterRefusals(d: PveDiscovery, node: string, purpose: Purpose, downtime: boolean): Refusal[] {
  const out: Refusal[] = [];
  const add = (code: string, message: string) => out.push({ code, message });
  if (d.errors.some((e) => FATAL.has(e.code)) || d.guests === null) { add('discovery_failed', 'the cluster could not be read, so nothing about its safety is known'); return out; }
  const n = d.nodes.find((x) => x.name === node);
  if (!n) { add('node_unknown', `the cluster does not list ${node}`); return out; }
  if (!d.cluster) {
    if (purpose !== 'exit' && !downtime) add('standalone_needs_downtime', 'this is a standalone Proxmox VE host: its guests stop while it is maintained, so its maintenance needs an explicit downtime authorization');
  } else {
    const c = d.cluster;
    if (c.quorate === null) add('quorum_unknown', 'whether the cluster is quorate could not be read');
    else if (!c.quorate) add('not_quorate', 'the cluster is not quorate');
    if (d.nodes.length === 2 && c.qdevice !== true) add('two_node_no_qdevice', 'a two-node cluster without a QDevice loses quorum when one node goes down: Rem0te never maintains one (add a QDevice first)');
    if (purpose !== 'exit') {
      const off = d.nodes.filter((o) => o.name !== node && o.online !== true).map((o) => o.name).sort();
      if (off.length) add('node_offline', `other nodes are offline or unknown: ${off.join(', ')}`);
      if (c.totalVotes === null || n.votes === null || (c.quorum === null && c.expectedVotes === null)) add('votes_unknown', 'the votes could not be read, so quorum without this node cannot be shown');
      else {
        const q = c.quorum ?? Math.floor(c.expectedVotes! / 2) + 1;
        if (c.totalVotes - n.votes < q) add('quorum_without_node', `without ${node} the cluster would have ${c.totalVotes - n.votes} of the ${q} votes quorum needs`);
      }
    } else if (n.online !== true) add('node_not_back', `${node} is not online in the cluster`);
    if (!d.ha) add('ha_unknown', 'the HA manager\'s state could not be read');
    else {
      if (d.ha.quorum === null) add('ha_unknown', 'the HA manager\'s quorum could not be read');
      else if (d.ha.quorum !== 'ok') add('ha_quorum_lost', 'the HA manager reports no quorum');
      const bad = d.ha.resources.filter((r) => UNRESOLVED_HA.has(r.state)).map((r) => `${r.sid} (${r.state})`);
      if (bad.length) add('ha_unresolved', `HA resources need a person first: ${bad.join(', ')}`);
      if (purpose === 'enter') for (const o of d.nodes) if (o.name !== node && inMaintenance(o) === true) add('another_node_in_maintenance', `${o.name} is already in maintenance mode: one node at a time`);
    }
  }
  if (d.ceph) {
    if (d.ceph.health === null) add('ceph_unknown', 'Ceph is configured but its health could not be read');
    else if (d.ceph.health !== 'HEALTH_OK') add('ceph_not_healthy', `Ceph reports ${d.ceph.health}${d.ceph.checks.length ? ` (${d.ceph.checks.join(', ')})` : ''}`);
    if (d.ceph.pgsTotal === null || d.ceph.pgsActiveClean === null) add('ceph_unknown', 'Ceph\'s placement groups could not be read');
    else if (d.ceph.pgsActiveClean !== d.ceph.pgsTotal) add('ceph_pgs_not_clean', `${d.ceph.pgsTotal - d.ceph.pgsActiveClean} placement group(s) are not active+clean`);
  }
  if (purpose === 'enter') {
    if (!d.tasks) add('tasks_unknown', 'running migrations and backups could not be read');
    else {
      if (d.tasks.migrations.length) add('migration_running', 'a migration is running in the cluster');
      if (d.tasks.backups.some((b) => b.node === node)) add('backup_running', `a backup is running on ${node}`);
    }
  }
  return out;
}

export interface PveMove { kind: 'qemu' | 'lxc'; vmid: number; from: string; to: string }
export const VM_POLICIES = ['migrate', 'operator'] as const;
export const CT_POLICIES = ['migrate_restart', 'operator'] as const;

/** internal/pve Evacuation, rule for rule: who moves where, and why not. */
export function evacuation(d: PveDiscovery, node: string, vmPolicy: string, ctPolicy: string, downtime: boolean): { moves: PveMove[]; refusals: Refusal[] } {
  const refusals: Refusal[] = [];
  const add = (code: string, message: string) => refusals.push({ code, message });
  if (!d.cluster || !d.guests) return { moves: [], refusals };
  const free = new Map<string, number>();
  const cpus = new Map<string, number>();
  for (const o of d.nodes) {
    if (o.name === node || o.online !== true || inMaintenance(o) === true) continue;
    if (o.maxmem === null || o.mem === null) { add('capacity_unknown', `the free memory of ${o.name} could not be read`); continue; }
    // 0.305.3 (pm.pve-capacity-beyond-memory): and its CPUs.
    if (o.maxcpu === undefined || o.maxcpu === null) { add('capacity_unknown', `the CPUs of ${o.name} could not be read`); continue; }
    free.set(o.name, o.maxmem - o.mem);
    cpus.set(o.name, o.maxcpu);
  }
  const names = [...free.keys()].sort();
  const want: { g: PveGuestFact; ha: boolean; bytes: number; cpu: number }[] = [];
  const operator: string[] = [], locked: string[] = [], noDowntime: string[] = [], local: string[] = [];
  for (const g of d.guests) {
    if (g.node !== node || g.status !== 'running' || g.template) continue;
    if (g.lock !== null) { locked.push(`${label(g)} (${g.lock})`); continue; }
    const ha = haManaged(d, g.kind, g.vmid);
    if (!ha) {
      if ((g.kind === 'qemu' && vmPolicy !== 'migrate') || (g.kind === 'lxc' && ctPolicy !== 'migrate_restart')) { operator.push(label(g)); continue; }
      if (g.kind === 'lxc' && !downtime) { noDowntime.push(label(g)); continue; }
    }
    if (g.maxmem === null) { add('capacity_unknown', `the memory of ${label(g)} could not be read`); continue; }
    if (g.maxcpu === undefined || g.maxcpu === null) { add('capacity_unknown', `the vCPUs of ${label(g)} could not be read`); continue; }
    // 0.305.3: a guest with a volume on storage only this node has (or a host path) cannot migrate; known only from the
    // node's own discovery, which reads its guests' configuration (the node decides at the step).
    if (d.node === node) {
      const isLocal = g.detail?.storages ? onLocalStorage(d.space, g.detail.storages, g.detail.pathVolumes ?? 0) : null;
      if (isLocal === null) { add('capacity_unknown', `the storages of ${label(g)} could not be read`); continue; }
      if (isLocal) { local.push(label(g)); continue; }
    }
    want.push({ g, ha, bytes: g.maxmem, cpu: g.maxcpu });
  }
  if (locked.length) add('guest_locked', `guests on ${node} are locked (a backup, snapshot or migration): ${locked.join(', ')}`);
  if (operator.length) add('operator_evacuation_incomplete', `under the operator policy these guests must be moved off ${node} first: ${operator.join(', ')}`);
  if (noDowntime.length) add('ct_downtime_not_authorized', `moving a running container restarts it (downtime), which was not authorized: ${noDowntime.join(', ')}`);
  if (local.length) add('guest_on_local_storage', `these guests have a volume on storage only ${node} has, or on a host path, and cannot migrate: ${local.join(', ')}`);
  // Stable sort, largest first, as the worker's sort.SliceStable.
  want.sort((a, b) => b.bytes - a.bytes);
  const moves: PveMove[] = [], nowhere: string[] = [], noCpu: string[] = [];
  for (const w of want) {
    let best = '', fits = false;
    for (const nm of names) {
      // 0.305.3: a hard limit, no load threshold: a node with fewer CPUs than the guest's vCPUs is never a target.
      if (cpus.get(nm)! < w.cpu) continue;
      fits = true;
      if (free.get(nm)! >= w.bytes + Math.floor(w.bytes / 10) && (best === '' || free.get(nm)! > free.get(best)!)) best = nm;
    }
    if (!fits) { noCpu.push(label(w.g)); continue; }
    if (!best) { nowhere.push(label(w.g)); continue; }
    free.set(best, free.get(best)! - w.bytes);
    if (!w.ha) moves.push({ kind: w.g.kind, vmid: w.g.vmid, from: node, to: best });
  }
  if (nowhere.length) add('insufficient_capacity', `the other nodes have no room (with 10% headroom) for: ${nowhere.join(', ')}`);
  if (noCpu.length) add('insufficient_cpu', `no other node has as many CPUs as these guests have vCPUs: ${noCpu.join(', ')}`);
  moves.sort((a, b) => a.vmid - b.vmid);
  return { moves, refusals };
}

export const runningOn = (d: PveDiscovery, node: string) => (d.guests ?? []).filter((g) => g.node === node && g.status === 'running').map(label);

// ── Guests: identity, migration, CTID reuse ─────────────────────────────────

export interface GuestRow {
  id: string; kind: string; vmid: number; generation: number; node: string; uuid: string | null; ctime: string | null;
  ostype: string | null; unprivileged: boolean | null; fingerprint: string | null; missingSince: Date | null;
}

/**
 * Whether a discovered guest is the row's guest. A VM carries its own
 * identity (smbios1 uuid and creation time), so a VM recreated under an old
 * VMID differs. A container carries none in its configuration: one whose
 * operating system type or privilege changed is another, and one that
 * vanished from discovery and came back is treated as another until its own
 * fingerprint (read inside it by Method B) says it is the same
 * (sameContainer). Unknown is never "the same" for a container that was
 * gone.
 */
export function sameGuest(row: GuestRow, g: PveGuestFact): { same: boolean; why: string | null } {
  if (row.kind !== g.kind) return { same: false, why: 'the VMID now names a guest of another kind' };
  const dt = g.detail;
  if (g.kind === 'qemu') {
    if (dt?.uuid && row.uuid && dt.uuid !== row.uuid) return { same: false, why: 'the VM\'s SMBIOS UUID changed: a new VM under an old VMID' };
    if (dt?.ctime !== null && dt?.ctime !== undefined && row.ctime !== null && String(dt.ctime) !== row.ctime) return { same: false, why: 'the VM\'s creation time changed: a new VM under an old VMID' };
    return { same: true, why: null };
  }
  if (dt?.ostype && row.ostype && dt.ostype !== row.ostype) return { same: false, why: 'the container\'s operating system type changed: a new container under an old CTID' };
  if (dt && dt.unprivileged !== null && row.unprivileged !== null && dt.unprivileged !== row.unprivileged) return { same: false, why: 'the container changed between privileged and unprivileged: a new container under an old CTID' };
  if (row.missingSince) return { same: false, why: 'the CTID was gone from the cluster and came back: a new container until its own fingerprint shows otherwise' };
  return { same: true, why: null };
}

/** A container's fingerprint against the row's: the same, another container, or the first one known. */
export function sameContainer(rowFp: string | null, scanFp: string | null): 'same' | 'replaced' | 'first' | 'unknown' {
  if (scanFp === null) return 'unknown';
  if (rowFp === null) return 'first';
  return rowFp === scanFp ? 'same' : 'replaced';
}

// ── The rollout policy ──────────────────────────────────────────────────────

export const PVE_ROLLOUT_SCHEMA = 'rem0te-pve-rollout/1';
export const PveRolloutPolicy = z.object({
  schema: z.literal(PVE_ROLLOUT_SCHEMA),
  /** Nodes in the order they are maintained; every node of the cluster, each once. */
  order: z.array(Node).min(1).max(64),
  vmPolicy: z.enum(VM_POLICIES),
  ctPolicy: z.enum(CT_POLICIES),
  /** People authorized downtime: containers restart to move, a standalone host's guests stop. */
  downtime: z.boolean(),
  /** 'never': no reboot; 'if_required': only when the node's signed scan says required (unknown never reboots); 'always': people authorized one each. */
  reboot: z.enum(['never', 'if_required', 'always']),
  graceMinutes: z.number().int().min(1).max(60),
  soakMinutes: z.number().int().min(0).max(24 * 60),
  /** Install the node's approved, previewed updates (Linux updates), or maintain without installing. */
  install: z.boolean(),
}).strict().refine((p) => new Set(p.order).size === p.order.length, { message: 'each node once' });
export type PveRolloutPolicy = z.infer<typeof PveRolloutPolicy>;

export const STEPS = ['enter', 'install', 'reboot', 'exit', 'soak'] as const;
export type Step = (typeof STEPS)[number];
export const nextStep = (s: Step): Step | null => (STEPS[STEPS.indexOf(s) + 1] ?? null);

/** The words a rollout's step is shown with. */
export const STEP_WORDS: Record<Step, string> = {
  enter: 'Enter maintenance (evacuate)', install: 'Install approved updates', reboot: 'Reboot', exit: 'Verify and leave maintenance', soak: 'Soak',
};

/** How long a discovery stays good enough to decide a step from. */
export const DISCOVERY_MAX_AGE_MINUTES = 6 * 60;
/** How fresh a discovery must be to start a rollout. */
export const START_MAX_AGE_MINUTES = 30;

/**
 * 0.305.2 (pm.pve-snapshot-space-check) and 0.305.3 (pm.pve-capacity-beyond-memory): internal/pve space.go, rule for
 * rule. A snapshot needs SNAPSHOT_MIN_FREE_PERCENT free on each of the guest's storages and, on LVM-thin, in its thin
 * pool's data and metadata; anything not known refuses.
 */
export const SNAPSHOT_MIN_FREE_PERCENT = 15;
type Space = NonNullable<PveDiscovery['space']>;
const storageOf = (sp: Space | null | undefined, id: string) => sp?.storages.find((s) => s.id === id) ?? null;
/** Whether free is under the minimum share of size; null when either is not known. */
const freeBelow = (free: number | null, size: number | null): boolean | null =>
  free === null || size === null || size <= 0 || free < 0 ? null : free * 100 < SNAPSHOT_MIN_FREE_PERCENT * size;

export function snapshotSpaceRefusal(sp: Space | null | undefined, storages: string[] | null | undefined, paths: number, label: string): Refusal | null {
  if (!sp) return { code: 'snapshot_space_unknown', message: `the storage space of ${label} could not be read` };
  if (paths > 0) return { code: 'snapshot_space_unknown', message: `${label} has a volume on a host path, whose space is not known` };
  if (!storages || storages.length === 0) return { code: 'snapshot_space_unknown', message: `the storages of ${label} are not known` };
  const min = `${SNAPSHOT_MIN_FREE_PERCENT}%`;
  for (const id of storages) {
    const st = storageOf(sp, id);
    if (!st || st.active !== true) return { code: 'snapshot_space_unknown', message: `storage ${id} of ${label} was not read, or is not active` };
    const low = freeBelow(st.availBytes, st.totalBytes);
    if (low === null) return { code: 'snapshot_space_unknown', message: `the free space of storage ${id} is not known` };
    if (low) return { code: 'snapshot_space_low', message: `storage ${id} of ${label} has under ${min} free` };
    if (st.type === 'lvmthin') {
      const t = st.thin;
      if (!t || t.dataSize === null || t.dataUsed === null || t.metaSize === null || t.metaUsed === null) return { code: 'snapshot_space_unknown', message: `the thin pool of storage ${id} (data and metadata) was not read` };
      if (freeBelow(t.dataSize - t.dataUsed, t.dataSize) !== false) return { code: 'snapshot_space_low', message: `the thin pool of storage ${id} has under ${min} of its data space free` };
      if (freeBelow(t.metaSize - t.metaUsed, t.metaSize) !== false) return { code: 'snapshot_space_low', message: `the thin pool of storage ${id} has under ${min} of its metadata space free` };
    }
  }
  return null;
}

/** Whether a guest cannot move because a volume is on storage this node does not share (or a host path); null: not known. */
export function onLocalStorage(sp: Space | null | undefined, storages: string[] | null | undefined, paths: number): boolean | null {
  if (paths > 0) return true;
  if (!sp || !storages) return null;
  for (const id of storages) {
    const st = storageOf(sp, id);
    if (!st || st.shared === null) return null;
    if (!st.shared) return true;
  }
  return false;
}
