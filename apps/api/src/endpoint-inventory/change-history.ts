import type { PrismaService } from '../prisma/prisma.service';
import type { Change } from '../monitoring/engine';

/**
 * 0.284 (§291, dm.change-history-complete): one writer shape for a
 * computer's change history (EndpointChange) from the places outside the
 * inventory pass that change what the computer is: its hostname on a
 * heartbeat, its console name, its warranty end date, a re-enrolment and an
 * agent replacement. Each is written beside the audit row its path already
 * writes; the audit row stays the record of who did it, this row is the
 * computer's history. Text is cut to 200 characters as the inventory pass
 * cuts it. The customer is the computer's at the time, so a history row is
 * scoped like the computer was.
 *
 * Best effort: a history row must never cost the change it describes, so a
 * failure is returned for the caller to log and nothing is thrown.
 */
export async function recordChanges(prisma: Pick<PrismaService, 'endpointChange'>, endpointId: string, customerId: string | null, changes: readonly Change[]): Promise<Error | null> {
  if (!changes.length) return null;
  try {
    await prisma.endpointChange.createMany({
      data: changes.map((c) => ({
        endpointId, customerId, category: c.category, change: c.change,
        subject: c.subject.slice(0, 200), before: c.before?.slice(0, 200) ?? null, after: c.after?.slice(0, 200) ?? null,
      })),
    });
    return null;
  } catch (e) {
    return e instanceof Error ? e : new Error(String(e));
  }
}

/** A date as the history keeps it: the day, UTC. */
export const dayOf = (d: Date | null | undefined): string | null => (d ? d.toISOString().slice(0, 10) : null);
