import { Injectable, Logger, type OnModuleDestroy, type OnModuleInit } from '@nestjs/common';
import { Prisma, type ActionJob, type ActionTarget } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { ActorResolverService } from '../rbac/actor-resolver.service';
import { ContainmentService } from '../containment/containment.service';
import { HEARTBEAT_STALE_MS } from '../common/connectivity';
import { ActionsService } from './actions.service';
import { catalogEntry, type Plan } from './catalog';
import { RETRY_DELAY_MS, TRANSIENT_FAILED, TRANSIENT_NOT_EXECUTED, UNDELIVERED, retryDue, transientReason } from './retry';

/**
 * Bounded retry (0.116, roadmap 2.2, §110): the portal's half. It decides
 * WHEN a target that ended for a passing reason (actions/retry.ts) is asked
 * for again; the approval signer decides WHETHER, and signs the retry with
 * the approvals of the root job or refuses it.
 *
 * One pass, every ACTION_RETRY_SWEEP_SECONDS (60), never twice at once here:
 *   1. close the windows of jobs that allow retries (rollup), so a target
 *      nobody reached is marked window_closed;
 *   2. for each target that ended for a passing reason and has no retry
 *      decision yet, ask retryDue; out of retries or past the horizon is
 *      written as `exhausted`, once;
 *   3. while the `actions` pause holds, wait;
 *   4. claim the target (one conditional update from NULL), then make the
 *      retry through ActionsService.createPlan as the root's requester, with
 *      every ordinary check (scope, live access, protected class, readiness,
 *      one at a time), and the signer's;
 *   5. record `requested` with the retry's job, or `refused` with the code.
 *      A check that only says "not yet" (another request in flight, the
 *      agent updating) gives the claim back for the next pass.
 *
 * ACTION_RETRY_SWEEP=off is exact and stops all of it (run-e2e.sh, e2e-ui).
 * Every retry, refusal and exhaustion is audited on the root job.
 */
@Injectable()
export class ActionRetryService implements OnModuleInit, OnModuleDestroy {
  private readonly log = new Logger('ActionRetry');
  private timer: ReturnType<typeof setInterval> | null = null;
  private first: ReturnType<typeof setTimeout> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly actors: ActorResolverService,
    private readonly containment: ContainmentService,
    private readonly actions: ActionsService,
  ) {}

  static sweepEnabled() { return process.env.ACTION_RETRY_SWEEP !== 'off'; }
  static sweepSeconds() { return Math.max(2, Number(process.env.ACTION_RETRY_SWEEP_SECONDS) || 60); }
  /** The wait after a failure on the computer. Only a test may shorten it (NODE_ENV=test). */
  static delayMs() {
    const t = Number(process.env.ACTION_RETRY_DELAY_SECONDS);
    return process.env.NODE_ENV === 'test' && Number.isFinite(t) && t >= 0 ? t * 1000 : RETRY_DELAY_MS;
  }

  onModuleInit() {
    if (!ActionRetryService.sweepEnabled()) return;
    const every = ActionRetryService.sweepSeconds() * 1000;
    this.first = setTimeout(() => { void this.sweep(); }, Math.min(30_000, every));
    this.timer = setInterval(() => { void this.sweep(); }, every);
  }
  onModuleDestroy() { if (this.timer) clearInterval(this.timer); if (this.first) clearTimeout(this.first); }

  async sweep(now = new Date()) {
    if (this.busy) return;
    this.busy = true;
    try {
      const inChain: Prisma.ActionJobWhereInput = { OR: [{ retryMax: { not: null } }, { retryOfId: { not: null } }] };
      // 1. Windows that closed with targets nobody reached.
      const closing = await this.prisma.actionJob.findMany({ where: { AND: [inChain, { status: { in: ['APPROVED', 'DISPATCHED', 'UNKNOWN'] } }, { notAfter: { lte: now } }] }, select: { id: true }, take: 100 });
      for (const j of closing) await this.actions.rollup(j.id, now).catch((e) => this.log.warn(`rollup ${j.id}: ${(e as Error).message}`));
      // 2. Targets that ended for a passing reason, with no retry decision yet.
      const rows = await this.prisma.actionTarget.findMany({
        where: {
          retryState: null, job: inChain,
          OR: [
            { status: 'CANCELED', statusReason: UNDELIVERED },
            { status: 'NOT_EXECUTED', statusReason: { in: [...TRANSIENT_NOT_EXECUTED] } },
            { status: 'FAILED', statusReason: { in: [...TRANSIENT_FAILED] } },
          ],
        },
        include: { job: true }, orderBy: { updatedAt: 'asc' }, take: 100,
      });
      for (const t of rows) {
        try { await this.consider(t, now); } catch (e) { this.log.warn(`target ${t.id}: ${(e as Error).message}`); }
      }
    } finally { this.busy = false; }
  }

  private async consider(t: ActionTarget & { job: ActionJob }, now: Date) {
    const reason = transientReason(t);
    if (!reason) return;
    const root = t.job.retryOfId ? await this.prisma.actionJob.findUnique({ where: { id: t.job.retryOfId } }) : t.job;
    if (!root?.retryMax) return this.settle(t, 'exhausted', 'the job it retried no longer allows retries', root ?? t.job, now);
    const action = catalogEntry(root.actionId, root.actionVersion);
    if (!action) return this.settle(t, 'refused', 'the action is no longer in the catalog', root, now);
    const used = await this.prisma.actionTarget.count({ where: { endpointId: t.endpointId, job: { retryOfId: root.id } } });
    const ep = await this.prisma.endpoint.findUnique({ where: { id: t.endpointId }, select: { lastSeenAt: true, isOnline: true } });
    const reporting = !!ep?.isOnline && !!ep.lastSeenAt && now.getTime() - ep.lastSeenAt.getTime() < HEARTBEAT_STALE_MS;
    const d = retryDue({
      reason, allowance: { max: root.retryMax, withinHours: 24 }, used, rootNotAfter: root.notAfter,
      windowMs: root.notAfter.getTime() - root.notBefore.getTime(), endedAt: t.resultAt ?? t.updatedAt,
      lastSeenAt: ep?.lastSeenAt ?? null, reporting, now, delayMs: ActionRetryService.delayMs(),
    });
    if (!d.due) { if (d.final) await this.settle(t, 'exhausted', d.why, root, now); return; }
    if (await this.containment.blocking('actions', root.customerId)) return; // wait out the pause
    const claimed = await this.prisma.actionTarget.updateMany({ where: { id: t.id, retryState: null }, data: { retryState: 'claimed', retryAt: now } });
    if (!claimed.count) return;
    const attempt = used + 1;
    try {
      const actor = await this.actors.contextFor(root.requestedById, root.tenantId ?? '', root.customerId);
      if (!actor) throw Object.assign(new Error('the person who asked no longer has access to this customer'), { code: 'requester_no_longer_authorized' });
      const rootPlan = root.plan as unknown as Plan;
      const windowMs = d.window.notAfter.getTime() - d.window.notBefore.getTime();
      const job = await this.actions.createPlan(actor, {
        action, endpointIds: [t.endpointId], params: root.params as Record<string, unknown>, reason: root.reason,
        startsInMinutes: 0, windowHours: Math.min(action.maxWindowHours ?? 72, Math.max(1, Math.ceil(windowMs / 3_600_000))), window: d.window,
        origin: { kind: root.origin as 'technician' | 'ai_suggestion', ticketRef: root.ticketRef, via: root.via as 'portal' | 'clientst0r' },
        ...(rootPlan.display ? { display: rootPlan.display } : {}),
        retryOf: { rootId: root.id, attempt, rootPlan },
      });
      await this.prisma.actionTarget.updateMany({ where: { id: t.id, retryState: 'claimed' }, data: { retryState: 'requested', retryJobId: job.id, retryNote: `attempt ${attempt} of ${root.retryMax} after ${reason}`, retryAt: now } });
      await this.audit.log({ tenantId: root.tenantId ?? undefined, customerId: root.customerId, action: 'ACTION_RETRY_REQUESTED', resource: 'action_job', resourceId: root.id, meta: { retryJobId: job.id, endpointId: t.endpointId, fromJobId: t.jobId, attempt, of: root.retryMax, reason } });
    } catch (e) {
      const code = errCode(e);
      if (WAIT_CODES.has(code)) { await this.prisma.actionTarget.updateMany({ where: { id: t.id, retryState: 'claimed' }, data: { retryState: null, retryAt: null } }); return; }
      await this.prisma.actionTarget.updateMany({ where: { id: t.id, retryState: 'claimed' }, data: { retryState: 'refused', retryNote: `${code}: ${errMessage(e)}`.slice(0, 300), retryAt: now } });
      await this.audit.log({ tenantId: root.tenantId ?? undefined, customerId: root.customerId, action: 'ACTION_RETRY_REFUSED', resource: 'action_job', resourceId: root.id, meta: { endpointId: t.endpointId, fromJobId: t.jobId, attempt, code } });
    }
  }

  /** A target that will not be retried: written once, audited once. */
  private async settle(t: ActionTarget, state: 'exhausted' | 'refused', why: string, root: ActionJob, now: Date) {
    const u = await this.prisma.actionTarget.updateMany({ where: { id: t.id, retryState: null }, data: { retryState: state, retryNote: why.slice(0, 300), retryAt: now } });
    if (u.count) await this.audit.log({ tenantId: root.tenantId ?? undefined, customerId: root.customerId, action: state === 'exhausted' ? 'ACTION_RETRY_EXHAUSTED' : 'ACTION_RETRY_REFUSED', resource: 'action_job', resourceId: root.id, meta: { endpointId: t.endpointId, fromJobId: t.jobId, why } });
  }
}

/** createPlan answers that mean "not yet", not "never": the claim is given back. */
const WAIT_CODES = new Set(['ACTION_PENDING', 'ENDPOINT_NOT_READY', 'CONTAINED', 'BLACKOUT_ACTIVE']);

function errCode(e: unknown): string {
  const r = (e as { getResponse?: () => unknown }).getResponse?.();
  const c = (r && typeof r === 'object' ? (r as { signerCode?: unknown; code?: unknown }).signerCode ?? (r as { code?: unknown }).code : null) ?? (e as { code?: unknown }).code;
  return typeof c === 'string' ? c : 'error';
}
function errMessage(e: unknown): string {
  const r = (e as { getResponse?: () => unknown }).getResponse?.();
  const m = r && typeof r === 'object' ? (r as { message?: unknown }).message : (e as Error).message;
  return typeof m === 'string' ? m : 'refused';
}
