import type { PrismaService } from '../prisma/prisma.service';

/**
 * 0.275 (§279, §280): the holds Proxmox VE puts on the Linux package actions
 * of 0.259, which know nothing of clusters. LinuxPackagesService asks before
 * it requests an install or a download; nothing here writes.
 *
 *  - A Proxmox VE node (a PveNode row names its endpoint, or its signed scan
 *    says it runs Proxmox VE) installs only as the install step of its own
 *    cluster's rolling maintenance: one node per cluster under maintenance,
 *    including manually started jobs (the directive's rule), and a standalone
 *    host only through a maintenance with its downtime authorized.
 *  - A container's own endpoint (Method A, linked to its guest) is held while
 *    its node is under maintenance (never host and guest maintenance at once)
 *    and while a Method B install or restart of the same container is in
 *    flight (never the same container through both methods).
 */
export const ACTIVE_ROLLOUT = ['running', 'halted'] as const;

export async function pveInstallHold(prisma: PrismaService, endpointId: string): Promise<{ code: string; message: string } | null> {
  const [node, inv] = await Promise.all([
    prisma.pveNode.findUnique({ where: { endpointId }, select: { name: true, clusterId: true } }),
    prisma.linuxUpdateInventory.findUnique({ where: { endpointId }, select: { proxmox: true } }),
  ]);
  const isNode = !!node || (inv?.proxmox !== null && inv?.proxmox !== undefined && typeof inv.proxmox === 'object');
  if (isNode) {
    const r = node ? await prisma.pveRollout.findFirst({ where: { clusterId: node.clusterId, state: 'running' }, select: { policy: true, current: true, step: true } }) : null;
    const order = (r?.policy as { order?: string[] } | null)?.order ?? [];
    if (!node || !r || order[r.current] !== node.name || r.step !== 'install') {
      return {
        code: 'PVE_NODE_NEEDS_ROLLOUT',
        message: 'This computer is a Proxmox VE node. Its updates are installed only as the install step of its cluster\'s rolling maintenance (Patching → Proxmox), one node at a time, after the node has been evacuated; never on its own. Discover it first if it is not listed there.',
      };
    }
    return null;
  }
  const guests = await prisma.pveGuest.findMany({ where: { linkedEndpointId: endpointId, retiredAt: null }, select: { id: true, clusterId: true, node: true, vmid: true }, take: 5 });
  for (const g of guests) {
    const inFlight = await prisma.pveCtTxn.findFirst({ where: { guestId: g.id, status: 'requested', kind: { in: ['install', 'restart'] } }, select: { id: true } });
    if (inFlight) return { code: 'MANAGED_FROM_NODE', message: `Container ${g.vmid} has an install or restart from its Proxmox VE node in flight. One container is never patched through both its node and its own worker at once.` };
    const r = await prisma.pveRollout.findFirst({ where: { clusterId: g.clusterId, state: { in: [...ACTIVE_ROLLOUT] } }, select: { policy: true, current: true } });
    const order = (r?.policy as { order?: string[] } | null)?.order ?? [];
    if (r && order[r.current] === g.node) return { code: 'HOST_IN_MAINTENANCE', message: `This container's node, ${g.node}, is under maintenance. Its containers are not patched until the node is back.` };
  }
  return null;
}
