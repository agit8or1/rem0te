/**
 * Per-customer AI policy (0.263, §266): is AI allowed for this customer?
 *
 * A customer's own row (AiCustomerPolicy) wins; with none, the MSP default
 * (AiSettings.customerDefault, true until a Platform Admin changes it, so a
 * server upgraded to 0.263 behaves exactly as before). A device with no
 * customer follows the default.
 *
 * Asked server-side before anything about the customer's devices or tickets
 * goes to any AI: Ask AI (ai.service.ts: explain and preview, and the cached
 * answer a ticket may include), the ClientSt0r device summary
 * (integration/timeline.service.ts gate) and ClientSt0r ticket analysis
 * (integration/worker.service.ts revalidate, before every paid call). Off is
 * a refusal with code AI_OFF_FOR_CUSTOMER, never a silent skip.
 */
import { ForbiddenException } from '@nestjs/common';
import type { PrismaService } from '../prisma/prisma.service';

export const AI_OFF_FOR_CUSTOMER = 'AI_OFF_FOR_CUSTOMER';
export const AI_OFF_MESSAGE = 'AI is switched off for this customer, so nothing about its devices is sent to any AI. A Platform Admin can change it under Administration → AI → Customers.';

export type CustomerAiPolicy = { allowed: boolean; source: 'customer' | 'default' };

export async function customerAiPolicy(prisma: Pick<PrismaService, 'aiCustomerPolicy' | 'aiSettings'>, customerId: string | null): Promise<CustomerAiPolicy> {
  if (customerId) {
    const own = await prisma.aiCustomerPolicy.findUnique({ where: { customerId }, select: { enabled: true } });
    if (own) return { allowed: own.enabled, source: 'customer' };
  }
  const s = await prisma.aiSettings.findUnique({ where: { id: 'singleton' }, select: { customerDefault: true } });
  return { allowed: s?.customerDefault ?? true, source: 'default' };
}

export const aiOffRefusal = () => new ForbiddenException({ code: AI_OFF_FOR_CUSTOMER, message: AI_OFF_MESSAGE });
