import type { PrismaService } from '../prisma/prisma.service';
import { DISCOVERY_MAX_AGE_MINUTES, PveDiscovery, type Refusal } from './pve-model';
import { backupRefusals, readBackupPolicy, snapshotRefusal, type PveBackupPolicy } from './pve-backup';

/**
 * 0.276 (§281, §282): the backup prerequisites a cluster's policy puts on
 * patching its guests, read from the database. Nothing here writes. The
 * rules themselves are pve-backup.ts's; a stored policy that does not read
 * refuses (it was set, so something is required, and what is not known).
 */

export function policyOf(raw: unknown): { policy: PveBackupPolicy | null; unreadable: boolean } {
  if (raw === null || raw === undefined) return { policy: null, unreadable: false };
  const p = readBackupPolicy(raw);
  return { policy: p, unreadable: !p };
}

export const POLICY_UNREADABLE: Refusal = { code: 'backup_policy_unreadable', message: 'The cluster\'s stored backup policy cannot be read, so what it requires is not known: set it again.' };
const EVIDENCE_OLD: Refusal = { code: 'backup_evidence_unavailable', message: `The cluster's latest discovery is unreadable or more than ${DISCOVERY_MAX_AGE_MINUTES / 60} hours old, so its backups are not known: discover it again. Unknown is never backed up.` };

/**
 * Before an install in a container (Method B, or the worker inside a linked
 * container): the cluster's policy, when it covers guest installs, needs a
 * recent (and, if asked, verified) backup of the container, and, if asked,
 * a snapshot Rem0te took of this container identity within its hours.
 */
export async function guestBackupHold(prisma: PrismaService, g: { id: string; clusterId: string; kind: string; vmid: number }, now: Date): Promise<{ code: string; message: string } | null> {
  const c = await prisma.pveCluster.findUnique({ where: { id: g.clusterId }, select: { backupPolicy: true, discovery: true, discoveredAt: true } });
  if (!c) return null;
  const { policy: p, unreadable } = policyOf(c.backupPolicy);
  const up = (r: Refusal[]) => ({ code: r[0].code.toUpperCase(), message: r.map((x) => x.message).join('; ').slice(0, 900) });
  if (unreadable) return up([POLICY_UNREADABLE]);
  if (!p || !p.guestInstalls) return null;
  const d = PveDiscovery.safeParse(c.discovery);
  const refusals = !d.success || now.getTime() - c.discoveredAt.getTime() > DISCOVERY_MAX_AGE_MINUTES * 60_000
    ? [EVIDENCE_OLD] : backupRefusals(d.data, [{ kind: g.kind, vmid: g.vmid }], p, now);
  if (refusals.length) return up(refusals);
  if (p.snapshotHours !== null) {
    const s = await prisma.pveSnapshot.findFirst({ where: { guestId: g.id, status: 'succeeded', verified: true, takenAt: { not: null } }, orderBy: { takenAt: 'desc' }, select: { takenAt: true } });
    const r = snapshotRefusal(p, s?.takenAt ? { takenAt: s.takenAt, verified: true } : null, `${g.kind === 'lxc' ? 'container' : 'VM'} ${g.vmid}`, now);
    if (r) return up([r]);
  }
  return null;
}

/** The same for a computer whose own worker runs inside a linked container (Method A): every live guest linked to it. */
export async function linkedGuestBackupHold(prisma: PrismaService, endpointId: string, now = new Date()): Promise<{ code: string; message: string } | null> {
  const guests = await prisma.pveGuest.findMany({ where: { linkedEndpointId: endpointId, retiredAt: null }, select: { id: true, clusterId: true, kind: true, vmid: true }, take: 5 });
  for (const g of guests) {
    const h = await guestBackupHold(prisma, g, now);
    if (h) return h;
  }
  return null;
}
