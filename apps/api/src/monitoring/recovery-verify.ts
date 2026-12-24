/**
 * Recovery verification (0.280, §287, au.recovery-verification): did the
 * problem an action was run for actually clear? One judgement, used by
 * automatic remediation (0.266, §269: an attempt is `cleared` only when the
 * monitor resolved the alert) and by ClientSt0r proposals and fixes (an
 * integration plan that SUCCEEDED is `verified`, `unresolved` or
 * `unavailable`). An action finishing is never the answer: only the monitor
 * resolving the alert itself is.
 *
 * Pure but for `recoveryAlertFor`, which reads one alert row. No clock, no
 * environment: the caller passes `now` and the window.
 */
import type { PrismaClient } from '@prisma/client';

/** The alert fields the judgement reads. `resolvedById` null means the monitor resolved it. */
export interface RecoveryAlert {
  state: string;
  resolvedAt: Date | null;
  resolvedById: string | null;
  /** The monitor's last evaluation that still saw the problem (MonitorAlert.lastSeenAt). */
  lastSeenAt?: Date | null;
}

/**
 * - `cleared`: the monitor resolved the alert itself.
 * - `resolved_by_person`: someone closed it; the monitor never confirmed.
 * - `still_open`: the window has passed with the alert open.
 * - `observed_open`: inside the window, the monitor evaluated the alert after
 *   the result and still saw the problem.
 * - `waiting`: inside the window, not evaluated since the result.
 */
export type RecoveryJudgement = 'cleared' | 'resolved_by_person' | 'still_open' | 'observed_open' | 'waiting';

export function judgeRecovery(alert: RecoveryAlert, at: { resultAt: Date; verifyBy: Date | null; now: Date }): RecoveryJudgement {
  if (alert.state === 'RESOLVED') return alert.resolvedById === null ? 'cleared' : 'resolved_by_person';
  if (at.verifyBy && at.verifyBy <= at.now) return 'still_open';
  if (alert.lastSeenAt && alert.lastSeenAt > at.resultAt) return 'observed_open';
  return 'waiting';
}

/** Automatic remediation's reading of a judgement, for a `verifying` attempt (unchanged from 0.266). */
export function remediationOutcome(j: RecoveryJudgement): { state: 'cleared' | 'not_cleared'; code: 'monitor_cleared' | 'resolved_by_person' | 'still_open' } | null {
  if (j === 'cleared') return { state: 'cleared', code: 'monitor_cleared' };
  if (j === 'resolved_by_person') return { state: 'not_cleared', code: 'resolved_by_person' };
  if (j === 'still_open') return { state: 'not_cleared', code: 'still_open' };
  return null;
}

export const RECOVERY_VERDICTS = ['pending', 'verified', 'unresolved', 'unavailable'] as const;
export type RecoveryVerdict = (typeof RECOVERY_VERDICTS)[number];

/** How long an integration plan's alert has to clear after the result, minutes (bounded; 15 by default). */
export const RECOVERY_WINDOW = { min: 1, max: 1440, default: 15 } as const;
export function recoveryWindowMinutes(raw: string | undefined): number {
  const n = Number(raw);
  return Number.isInteger(n) && n >= RECOVERY_WINDOW.min && n <= RECOVERY_WINDOW.max ? n : RECOVERY_WINDOW.default;
}

/** The plan facts an integration verdict reads. */
export interface RecoveryJob {
  status: string;
  endpointId: string;
  resultAt: Date | null;
  updatedAt: Date;
  recoveryAlertId: string | null;
  recoveryVerifyBy: Date | null;
}

/** Plan states that never succeed: nothing to verify. */
const NEVER_SUCCEEDS = ['REJECTED', 'CANCELED', 'EXPIRED', 'FAILED', 'REFUSED_BY_ENDPOINT', 'NOT_EXECUTED', 'UNKNOWN'];

/**
 * An integration plan's recovery verdict now. `final` stops the sweep looking
 * again; `unresolved` before the window ends is not final, because the
 * monitor may still clear the alert, and then it is `verified`. A plan that
 * did not succeed has no verdict (null): nothing ran that could have fixed it,
 * and its failure is its own status.
 */
export function integrationVerdict(
  job: RecoveryJob,
  alert: (RecoveryAlert & { endpointId: string | null }) | null,
  now: Date,
  windowMinutes: number,
): { verification: RecoveryVerdict | null; reason: string | null; verifyBy: Date | null; final: boolean } {
  if (NEVER_SUCCEEDS.includes(job.status)) return { verification: null, reason: `action_${job.status.toLowerCase()}`, verifyBy: null, final: true };
  if (job.status !== 'SUCCEEDED') return { verification: 'pending', reason: null, verifyBy: null, final: false };
  const resultAt = job.resultAt ?? job.updatedAt;
  const verifyBy = job.recoveryVerifyBy ?? new Date(resultAt.getTime() + windowMinutes * 60_000);
  if (!job.recoveryAlertId) return { verification: 'unavailable', reason: 'no_alert_named', verifyBy, final: true };
  // Deleted, or (never by construction) another computer's: not evidence about this one.
  if (!alert || alert.endpointId !== job.endpointId) return { verification: 'unavailable', reason: 'alert_missing', verifyBy, final: true };
  const j = judgeRecovery(alert, { resultAt, verifyBy, now });
  switch (j) {
    case 'cleared': return { verification: 'verified', reason: 'monitor_cleared', verifyBy, final: true };
    case 'resolved_by_person': return { verification: 'unavailable', reason: 'resolved_by_person', verifyBy, final: true };
    // The window passed with the alert open: unresolved if the monitor looked again after the result, else it could not say.
    case 'still_open': return alert.lastSeenAt && alert.lastSeenAt > resultAt
      ? { verification: 'unresolved', reason: 'still_open', verifyBy, final: true }
      : { verification: 'unavailable', reason: 'not_evaluated', verifyBy, final: true };
    case 'observed_open': return { verification: 'unresolved', reason: 'still_open', verifyBy, final: false };
    default: return { verification: 'pending', reason: null, verifyBy, final: false };
  }
}

/**
 * The open alert on this computer that the request's ticket names: an alert
 * this peer linked to that ticket (alert-ticket-link, `ticket_id`). Null when
 * none does; the plan is then verified as `unavailable`, never as success.
 */
export async function recoveryAlertFor(
  prisma: Pick<PrismaClient, 'monitorAlert'>,
  peerId: string, endpointId: string, ticketIds: (string | null | undefined)[],
): Promise<string | null> {
  const ids = [...new Set(ticketIds.filter((t): t is string => typeof t === 'string' && t.length > 0))];
  if (!ids.length) return null;
  const a = await prisma.monitorAlert.findFirst({
    where: { endpointId, ticketPeerId: peerId, ticketId: { in: ids }, state: { not: 'RESOLVED' } },
    select: { id: true }, orderBy: { firstSeenAt: 'desc' },
  });
  return a?.id ?? null;
}
