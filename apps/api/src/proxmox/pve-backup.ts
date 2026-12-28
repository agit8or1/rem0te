import { z } from 'zod';
import type { PveBackups, PveDiscovery, Refusal } from './pve-model';

/**
 * Backup prerequisites (0.276, §281, pve.backup-prerequisites): a cluster's
 * backup policy, what its latest signed discovery shows about each guest's
 * backups and snapshots, and the refusals a step meets when that evidence is
 * missing, stale, unverified or unknown. Pure: no database, no clock but the
 * one passed in.
 *
 * Three things are kept apart and never stand in for one another
 * (internal/pve backups.go): a snapshot, a successful backup (an archive on
 * a backup storage) and a verified backup (Proxmox Backup Server checked its
 * chunks). None of them is a tested restore, and Rem0te never restores.
 *
 * Unknown always refuses: no evidence in the discovery (a 0.275 worker, the
 * guests unreadable), a backup storage whose content could not be read and
 * no archive found elsewhere, or a backup time in the future.
 *
 * The evidence was tested against transcribed pvesh output shaped from
 * Proxmox VE's documented API schema: SIMULATED. No real Proxmox VE node or
 * Proxmox Backup Server has been read.
 */

export const PVE_BACKUP_POLICY_SCHEMA = 'rem0te-pve-backup-policy/1';

export const PveBackupPolicy = z.object({
  schema: z.literal(PVE_BACKUP_POLICY_SCHEMA),
  /** A guest's newest successful backup may be at most this old. */
  maxAgeHours: z.number().int().min(1).max(720),
  /** And it must be one Proxmox Backup Server verified ("ok") within the same age. */
  requireVerified: z.boolean(),
  /** Before each node's enter and install steps of a rolling maintenance: every guest on the node, and those moved off it. */
  rollouts: z.boolean(),
  /** Before an install in a container: from its node (Method B), or by the worker inside a linked container (Method A). */
  guestInstalls: z.boolean(),
  /** Before an install in a container, a snapshot Rem0te took of that container identity within this many hours; null: none required. */
  snapshotHours: z.union([z.number().int().min(1).max(72), z.null()]),
}).strict();
export type PveBackupPolicy = z.infer<typeof PveBackupPolicy>;

export function readBackupPolicy(raw: unknown): PveBackupPolicy | null {
  if (raw === null || raw === undefined) return null;
  const p = PveBackupPolicy.safeParse(raw);
  return p.success ? p.data : null;
}

/** A backup time this far after the server's clock is not believed. */
const FUTURE_SKEW_MS = 10 * 60_000;
/** What the evidence view grades against when the cluster has no policy. */
export const DEFAULT_VIEW_HOURS = 24;

export type BackupState = 'fresh' | 'stale' | 'missing' | 'not_verified' | 'unknown';
export const BACKUP_STATE_WORDS: Record<BackupState, string> = {
  fresh: 'Backed up within the policy\'s age',
  stale: 'Newest backup is older than the policy allows',
  missing: 'No backup found on any backup storage',
  not_verified: 'No backup verified by Proxmox Backup Server within the policy\'s age',
  unknown: 'Not known: the evidence could not be read',
};

export interface GuestRef { kind: string; vmid: number }
export interface GuestEvidence {
  kind: string; vmid: number; state: BackupState; words: string;
  lastBackupAt: string | null; ageHours: number | null; lastBackupStorage: string | null; backups: number | null;
  lastVerification: 'ok' | 'failed' | null; lastVerifiedAt: string | null;
  snapshots: number | null; lastSnapshotAt: string | null; excludedVolumes: string[]; coveredByJob: boolean | null;
}

const ageH = (at: string, now: Date) => Math.round(((now.getTime() - Date.parse(at)) / 3_600_000) * 10) / 10;

/** One guest's evidence, graded against `maxAgeHours` (and verification when required). */
export function guestEvidence(d: PveDiscovery | null, g: GuestRef, maxAgeHours: number, requireVerified: boolean, now: Date): GuestEvidence {
  const b = d?.backups ?? null;
  const e = b?.guests.find((x) => x.kind === g.kind && x.vmid === g.vmid) ?? null;
  const base: GuestEvidence = {
    kind: g.kind, vmid: g.vmid, state: 'unknown', words: BACKUP_STATE_WORDS.unknown, lastBackupAt: e?.lastBackupAt ?? null, ageHours: null,
    lastBackupStorage: e?.lastBackupStorage ?? null, backups: e?.backups ?? null, lastVerification: e?.lastVerification ?? null, lastVerifiedAt: e?.lastVerifiedAt ?? null,
    snapshots: e?.snapshots ?? null, lastSnapshotAt: e?.lastSnapshotAt ?? null, excludedVolumes: e?.excludedVolumes ?? [],
    coveredByJob: b?.notCovered ? !b.notCovered.includes(g.vmid) : null,
  };
  const set = (state: BackupState, why?: string) => ({ ...base, state, words: why ? `${BACKUP_STATE_WORDS[state]}: ${why}` : BACKUP_STATE_WORDS[state] });
  if (!b) return set('unknown', 'the discovery carries no backup evidence (discover the cluster again with a 0.276 worker)');
  if (!e) return set('unknown', 'the discovery does not list this guest');
  if (!e.lastBackupAt) return b.complete ? set('missing') : set('unknown', 'not every backup storage could be read, and none that could holds a backup of it');
  const at = Date.parse(e.lastBackupAt);
  if (!Number.isFinite(at) || at > now.getTime() + FUTURE_SKEW_MS) return set('unknown', 'its newest backup carries a time after this server\'s clock');
  base.ageHours = ageH(e.lastBackupAt, now);
  if (now.getTime() - at > maxAgeHours * 3_600_000) return set('stale', `${base.ageHours} h old, ${maxAgeHours} h allowed`);
  if (requireVerified) {
    const v = e.lastVerifiedAt ? Date.parse(e.lastVerifiedAt) : NaN;
    if (!Number.isFinite(v) || v > now.getTime() + FUTURE_SKEW_MS || now.getTime() - v > maxAgeHours * 3_600_000) {
      return set('not_verified', e.lastVerification === 'failed' ? 'the newest backup failed verification' : 'none verified within the age');
    }
  }
  return set('fresh', `${base.ageHours} h old`);
}

const REFUSAL_CODE: Record<Exclude<BackupState, 'fresh'>, string> = {
  stale: 'backup_stale', missing: 'backup_missing', not_verified: 'backup_not_verified', unknown: 'backup_evidence_unavailable',
};

/** The refusals the policy makes for these guests: one per state, naming the guests. Unknown refuses. */
export function backupRefusals(d: PveDiscovery | null, guests: GuestRef[], p: PveBackupPolicy, now: Date): Refusal[] {
  const by = new Map<string, string[]>();
  const seen = new Set<string>();
  for (const g of guests) {
    const k = `${g.kind}:${g.vmid}`;
    if (seen.has(k)) continue;
    seen.add(k);
    const ev = guestEvidence(d, g, p.maxAgeHours, p.requireVerified, now);
    if (ev.state === 'fresh') continue;
    const code = REFUSAL_CODE[ev.state];
    by.set(code, [...(by.get(code) ?? []), `${g.kind} ${g.vmid}`]);
  }
  const say: Record<string, string> = {
    backup_stale: `the newest backup is older than ${p.maxAgeHours} h`,
    backup_missing: 'no backup was found on any backup storage',
    backup_not_verified: `no backup verified by Proxmox Backup Server within ${p.maxAgeHours} h`,
    backup_evidence_unavailable: 'the backup evidence could not be read, and unknown is never backed up',
  };
  return [...by.entries()].map(([code, list]) => ({ code, message: `The cluster's backup policy requires a recent backup: ${say[code]} for ${list.slice(0, 20).join(', ')}${list.length > 20 ? ` and ${list.length - 20} more` : ''}` }));
}

/** The guests a node's maintenance step covers: every non-template guest on it now, and those Rem0te moved off it. */
export function guestsOfNode(d: PveDiscovery, node: string, moved: GuestRef[] = []): GuestRef[] {
  const on = (d.guests ?? []).filter((g) => g.node === node && !g.template).map((g) => ({ kind: g.kind, vmid: g.vmid }));
  return [...on, ...moved.map((m) => ({ kind: m.kind, vmid: m.vmid }))];
}

/** The evidence view of a cluster: each guest graded against the policy (or the default age), the storages, and the coverage gaps. */
export function evidenceView(d: PveDiscovery | null, guests: GuestRef[], p: PveBackupPolicy | null, now: Date) {
  const b = d?.backups ?? null;
  const hours = p?.maxAgeHours ?? DEFAULT_VIEW_HOURS;
  const list = guests.map((g) => guestEvidence(d, g, hours, p?.requireVerified ?? false, now));
  const count = (s: BackupState) => list.filter((x) => x.state === s).length;
  return {
    readAt: b?.readAt ?? null, complete: b ? b.complete : null, gradedAgainstHours: hours, policySet: !!p,
    storages: b?.storages ?? [], notCovered: b?.notCovered ?? null,
    counts: { fresh: count('fresh'), stale: count('stale'), missing: count('missing'), notVerified: count('not_verified'), unknown: count('unknown') },
    guests: list,
    words: 'A snapshot, a successful backup and a verified backup are shown apart. None of them proves the guest can be restored, and Rem0te never restores.',
  };
}

/** Rem0te's snapshot of one container identity within the policy's hours, or why not. */
export function snapshotRefusal(p: PveBackupPolicy, latest: { takenAt: Date; verified: boolean } | null, label: string, now: Date): Refusal | null {
  if (p.snapshotHours === null) return null;
  if (!latest || !latest.verified) return { code: 'snapshot_required', message: `The cluster's backup policy requires a snapshot Rem0te took of ${label} within ${p.snapshotHours} h before an install: take one first (Snapshot, on the container).` };
  const age = now.getTime() - latest.takenAt.getTime();
  if (age > p.snapshotHours * 3_600_000 || age < -FUTURE_SKEW_MS) return { code: 'snapshot_stale', message: `The newest snapshot Rem0te took of ${label} is older than the ${p.snapshotHours} h the cluster's backup policy allows: take another first.` };
  return null;
}

/**
 * 0.300 (pm.pve-backup-other-node-local): one cluster's backup evidence from
 * every node's recent discovery. A discovery reads the storages its own node
 * sees: shared storage (PBS, NFS) shows every guest's backups, but a vzdump
 * on another node's local directory is seen only by that node. Merged:
 *
 *   - readAt is the oldest of them, and complete only if every one is;
 *   - a guest's newest backup (and its storage and verification) is the
 *     newest any node saw; its count the largest any node saw (shared
 *     storage is seen by every node, so counts are never added);
 *   - its snapshots and excluded volumes come from the node that hosts it
 *     (the only one that reads them);
 *   - the coverage gaps (backup jobs are cluster-wide) are the newest
 *     discovery's; the storages are listed once each, at most 16.
 *
 * The first entry is the newest discovery. One entry is returned unchanged,
 * so a standalone node's evidence is exactly its own. A node whose
 * discovery is missing or old is simply not in the list: what only it could
 * see stays unseen, so a guest whose only backup is there stays missing
 * (refused), never passed.
 */
export function mergeBackups(list: PveBackups[]): PveBackups | null {
  if (list.length === 0) return null;
  if (list.length === 1) return list[0];
  const t = (s: string | null) => (s ? Date.parse(s) : NaN);
  const newer = (a: string | null, b: string | null) => (!Number.isFinite(t(b)) ? a : !Number.isFinite(t(a)) || t(b) > t(a) ? b : a);
  const readAt = list.map((b) => b.readAt).reduce((a, b) => (t(b) < t(a) ? b : a));
  const storages: PveBackups['storages'] = [];
  for (const b of list) for (const s of b.storages) {
    const i = storages.findIndex((x) => x.id === s.id);
    if (i < 0) { if (storages.length < 16) storages.push(s); } else if (!storages[i].read && s.read) storages[i] = s;
  }
  const guests = new Map<string, PveBackups['guests'][number]>();
  for (const b of list) for (const g of b.guests) {
    const k = `${g.kind}:${g.vmid}`;
    const cur = guests.get(k);
    if (!cur) { guests.set(k, { ...g, excludedVolumes: [...g.excludedVolumes] }); continue; }
    const take = newer(cur.lastBackupAt, g.lastBackupAt) !== cur.lastBackupAt;
    const host = cur.snapshots === null && g.snapshots !== null;
    guests.set(k, {
      ...cur,
      backups: Math.max(cur.backups, g.backups),
      ...(take ? { lastBackupAt: g.lastBackupAt, lastBackupStorage: g.lastBackupStorage, lastVerification: g.lastVerification } : {}),
      lastVerifiedAt: newer(cur.lastVerifiedAt, g.lastVerifiedAt),
      ...(host ? { snapshots: g.snapshots, lastSnapshotAt: g.lastSnapshotAt } : {}),
      excludedVolumes: [...new Set([...cur.excludedVolumes, ...g.excludedVolumes])].sort().slice(0, 16),
    });
    if (guests.size >= 2000) break;
  }
  return { readAt, storages, complete: list.every((b) => b.complete), guests: [...guests.values()].slice(0, 2000), notCovered: list[0].notCovered };
}
