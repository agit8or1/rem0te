import type { PveFacts } from './schedule';

/**
 * 0.306 (pm.linux-schedule-proxmox-targets): which Proxmox VE guest each
 * Linux device of one customer is, for the cluster, node and container
 * assignments (schedule.ts applies). Pure, so the unit suite proves it.
 *
 * A device is a guest when that guest is managed from inside (Method A), by
 * the rule the Proxmox page uses (ProxmoxService.methodsOf): the guest is
 * linked to the device, or, failing that, the device is the only one of the
 * customer's devices with a worker that carries one of the guest's MAC
 * addresses. Only devices with a worker count, retired guest identities
 * never. A device two guests claim is none of them (never a guess). Its node
 * is the node row the latest discovery puts the guest on; its container id
 * is the guest's own id when the guest is a container (lxc).
 */
export interface PveGuestFact { id: string; clusterId: string; node: string; kind: string; linkedEndpointId: string | null; hwaddrs: unknown; retiredAt: Date | null }
export interface PveNodeFact { id: string; clusterId: string; name: string; endpointId: string | null }
export interface PveDeviceFact { id: string; macAddress: string | null; hasWorker: boolean }

export function pveFactsByDevice(devices: readonly PveDeviceFact[], guests: readonly PveGuestFact[], nodes: readonly PveNodeFact[]): Map<string, PveFacts> {
  const withWorker = devices.filter((d) => d.hasWorker);
  const ids = new Set(withWorker.map((d) => d.id));
  // A node's own computer is never a guest (rolling maintenance only).
  const nodeComputers = new Set(nodes.map((n) => n.endpointId).filter((x): x is string => !!x));
  const nodeOf = new Map(nodes.map((n) => [`${n.clusterId}\u0000${n.name}`, n.id]));
  const claims = new Map<string, PveGuestFact[]>();
  for (const g of guests) {
    if (g.retiredAt) continue;
    let ep: string | null = null;
    if (g.linkedEndpointId && ids.has(g.linkedEndpointId)) ep = g.linkedEndpointId;
    else {
      const macs = Array.isArray(g.hwaddrs) ? (g.hwaddrs as unknown[]).filter((m): m is string => typeof m === 'string').map((m) => m.toLowerCase()) : [];
      const m = withWorker.filter((d) => d.macAddress && macs.includes(d.macAddress.toLowerCase()));
      if (m.length === 1) ep = m[0].id;
    }
    if (!ep || nodeComputers.has(ep)) continue;
    claims.set(ep, [...(claims.get(ep) ?? []), g]);
  }
  const out = new Map<string, PveFacts>();
  for (const [ep, gs] of claims) {
    if (gs.length !== 1) continue;
    const g = gs[0];
    out.set(ep, { clusterId: g.clusterId, nodeId: nodeOf.get(`${g.clusterId}\u0000${g.node}`) ?? null, containerId: g.kind === 'lxc' ? g.id : null });
  }
  return out;
}
