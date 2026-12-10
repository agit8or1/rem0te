import type { PrismaService } from '../prisma/prisma.service';
import { policyFrom, strictestPolicy, type PasswordPolicy } from './password-policy';

/**
 * Which tenant's settings govern a password (0.178, §168). The decisions are
 * in `password-policy.ts`; this only reads the settings rows.
 *
 *   - a person with active memberships: their tenants' settings, the
 *     strictest of them;
 *   - anyone else (a Platform Admin, a technician whose access is only
 *     through assignments, a registration): the platform's own tenant, the
 *     first active one, as a sign-in's requireMfa is read for them;
 *   - an invitation: the invitation's tenant.
 *
 * A tenant with no settings row is the floor alone.
 */
const SELECT = { passwordMinLength: true, passwordRequireMixed: true, passwordRequireSpecial: true } as const;

export async function passwordPolicyForTenant(prisma: PrismaService, tenantId: string | null): Promise<PasswordPolicy> {
  if (!tenantId) return policyFrom(null);
  const s = await prisma.tenantSettings.findUnique({ where: { tenantId }, select: SELECT });
  return policyFrom(s);
}

export async function passwordPolicyForUser(prisma: PrismaService, userId: string | null): Promise<PasswordPolicy> {
  if (userId) {
    const ms = await prisma.membership.findMany({ where: { userId, isActive: true }, select: { tenantId: true } });
    if (ms.length) {
      const rows = await prisma.tenantSettings.findMany({ where: { tenantId: { in: [...new Set(ms.map((m) => m.tenantId))] } }, select: SELECT });
      return strictestPolicy(rows.map((r) => policyFrom(r)));
    }
  }
  const t = await prisma.tenant.findFirst({ where: { isActive: true }, orderBy: { createdAt: 'asc' }, select: { id: true } });
  return passwordPolicyForTenant(prisma, t?.id ?? null);
}
