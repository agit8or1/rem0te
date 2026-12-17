import type { PrismaService } from '../prisma/prisma.service';
import type { AccessRevocationEvents, RevocationTrigger } from './access-revocation-events';

/**
 * 0.230 (§201, sec.access-loss-event-gaps): who lost reach when access was
 * narrowed rather than taken away outright, so the narrowing paths can emit
 * AccessRevokedEvent like the ten triggers 0.207 wired.
 *
 * Every helper here names the people who MAY have lost something, scoped to
 * the customer (and the computers) the change touched. It never decides that
 * a person lost a particular computer: the listeners do that, computer by
 * computer, from the person's live access after the change
 * (RevocationRotationService.stillReaches, MsaSessionService.personStillReaches),
 * so a grant or a password on a computer the person still reaches is left
 * alone whatever the event names.
 */

/**
 * The capabilities a person's reach of a computer depends on. A member needs
 * computers:view and computers:connect to hold a managed session, and
 * computers:connect or computers:edit to be handed a password; a technician
 * needs computers:view from the grant that covers the computer. Losing any
 * other capability (reports, alerts, scripts) narrows nothing either listener
 * acts on, so it emits nothing.
 */
export const REACH_CAPABILITIES = ['computers:view', 'computers:connect', 'computers:edit'] as const;

/** The reach capabilities `before` had and `after` lacks. Empty for a widening or a no-op. */
export function reachCapabilitiesLost(before: readonly string[], after: readonly string[]): string[] {
  return REACH_CAPABILITIES.filter((c) => before.includes(c) && !after.includes(c));
}

/** One person's loss in one customer: `endpointIds` null = every computer the grants covered there. */
export interface LossScope { userId: string; customerId: string; endpointIds: string[] | null }

type Db = Pick<PrismaService, 'technicianAssignment' | 'membership'>;
type UserDb = Pick<PrismaService, 'user'>;

/**
 * The people holding the counted (approved or approval-free, not revoked)
 * technician assignments matching `where`, one row per person and customer.
 * A group assignment counts for every member of the group. Read BEFORE the
 * change when the change deletes the rows (a group's delete cascades).
 */
export async function assignmentHolders(prisma: Db, where: Record<string, unknown>): Promise<LossScope[]> {
  const rows = await prisma.technicianAssignment.findMany({
    where: { ...where, revokedAt: null, approvalStatus: { in: ['APPROVED', 'NOT_REQUIRED'] } },
    select: { userId: true, customerId: true, endpointIds: true, group: { select: { members: { select: { userId: true } } } } },
    take: 5000,
  });
  const out = new Map<string, LossScope>();
  for (const a of rows) {
    const people = a.userId ? [a.userId] : (a.group?.members ?? []).map((m) => m.userId);
    for (const userId of people) {
      const key = `${userId}|${a.customerId}`;
      const cur = out.get(key);
      const eps = a.endpointIds.length ? [...a.endpointIds] : null;
      if (!cur) out.set(key, { userId, customerId: a.customerId, endpointIds: eps });
      else cur.endpointIds = cur.endpointIds === null || eps === null ? null : [...new Set([...cur.endpointIds, ...eps])];
    }
  }
  return [...out.values()];
}

/**
 * Everyone but a Platform Admin who reaches a customer: its members and the
 * technicians assigned to it. For a change that takes the whole customer away
 * (archived, disabled). A Platform Admin is not named: nothing about a
 * customer's state stops one connecting into it.
 */
export async function peopleOfCustomer(prisma: Db, customerId: string): Promise<LossScope[]> {
  const members = await prisma.membership.findMany({
    where: { customerId, user: { isPlatformAdmin: false } }, select: { userId: true }, take: 5000,
  });
  const out = new Map<string, LossScope>(members.map((m) => [m.userId, { userId: m.userId, customerId, endpointIds: null }]));
  for (const t of await assignmentHolders(prisma, { customerId })) out.set(t.userId, { ...t, endpointIds: null });
  return [...out.values()];
}

/**
 * A customer's Business Users (not its owners, not Platform Admins): the
 * people whose reach of a computer can come from its being company-wide.
 */
export async function usersOfCustomer(prisma: Db, customerId: string, endpointIds: string[]): Promise<LossScope[]> {
  const rows = await prisma.membership.findMany({
    where: { customerId, role: { type: 'BUSINESS_USER' }, user: { isPlatformAdmin: false } }, select: { userId: true }, take: 5000,
  });
  return rows.map((m) => ({ userId: m.userId, customerId, endpointIds }));
}

/**
 * Everyone who could have reached one computer: the customer's members and
 * technicians, anyone with a per-computer grant on it (`grantees`, read before
 * the grants are deleted) and every active Platform Admin. For a change that
 * takes the computer away from everyone (archiving it).
 */
export async function peopleOfComputer(prisma: Db & UserDb, customerId: string, endpointId: string, grantees: string[]): Promise<LossScope[]> {
  const out = new Map<string, LossScope>();
  for (const p of await peopleOfCustomer(prisma, customerId)) out.set(p.userId, { ...p, endpointIds: [endpointId] });
  for (const userId of grantees) out.set(userId, { userId, customerId, endpointIds: [endpointId] });
  const admins = await prisma.user.findMany({ where: { isPlatformAdmin: true, status: 'ACTIVE' }, select: { id: true }, take: 500 });
  for (const a of admins) out.set(a.id, { userId: a.id, customerId, endpointIds: [endpointId] });
  return [...out.values()];
}

/** Emit one event per person and customer, in turn (each listener is awaited; none of them throws). */
export async function emitLosses(
  events: AccessRevocationEvents | undefined, losses: LossScope[], trigger: RevocationTrigger, actor: { userId: string; ip?: string } | null,
): Promise<void> {
  if (!events) return;
  for (const l of losses) {
    await events.emit({ userId: l.userId, customerId: l.customerId, endpointIds: l.endpointIds, trigger, actorId: actor?.userId ?? null, actorIp: actor?.ip });
  }
}
