import type { PrismaService } from '../prisma/prisma.service';
import type { ClientSt0rChannel } from './integration-key-scopes';

/**
 * 0.288 (sec.integration-key-scopes, §295): per business, the channels it is
 * mapped to ClientSt0r on, from this server's own rows: a live ticket-rmm-v1
 * organization mapping, or an active Agit8or Connect grant or customer link.
 * Read only; the API keys list uses it to decide its warning.
 */
export async function clientSt0rChannels(prisma: PrismaService, customerIds: string[]): Promise<Map<string, ClientSt0rChannel[]>> {
  const out = new Map<string, ClientSt0rChannel[]>();
  if (!customerIds.length) return out;
  const add = (id: string, c: ClientSt0rChannel) => out.set(id, [...(out.get(id) ?? []), c]);
  const [orgs, grants, links] = await Promise.all([
    prisma.integrationOrgMapping.findMany({ where: { customerId: { in: customerIds }, revokedAt: null }, select: { customerId: true } }),
    prisma.connectTenantGrant.findMany({ where: { customerId: { in: customerIds }, revokedAt: null, status: 'active' }, select: { customerId: true } }),
    prisma.connectCustomerLink.findMany({ where: { customerId: { in: customerIds } }, select: { customerId: true } }),
  ]);
  for (const o of orgs) add(o.customerId, 'ticket-rmm-v1');
  for (const g of [...grants, ...links]) add(g.customerId, 'connect');
  return out;
}
