import { Injectable, Logger, OnModuleDestroy, OnModuleInit } from '@nestjs/common';
import { Prisma, type IntegrationRequest } from '@prisma/client';
import { PrismaService } from '../prisma/prisma.service';
import { ActionsService } from '../actions/actions.service';
import { DiagnosticsCatalogService } from '../diagnostics-catalog/diagnostics-catalog.service';
import { loadTrust } from './peers';
import { redactForPeer } from './timeline';
import { boundResult, diagnosticSteps, fixErrorFor, fixSteps, type DiagnosticState, type FixState, type PlanFacts } from './revision3';
import { IntegrationRevision3Service } from './revision3.service';
import { ProposalEventsService } from './proposal-events.service';

/** INTEGRATION_REQUEST_SWEEP=off stops it (exact). Never set it in production: no diagnostic or fix event would follow its request. */
export function requestSweepEnabled(env: NodeJS.ProcessEnv): boolean {
  return env.INTEGRATION_REQUEST_SWEEP !== 'off';
}
const PASS_LIMIT = 100;

/**
 * Revision 3's progress (0.158, P3 and P5): moves each open diagnostic and
 * fix request to where its DiagnosticRun or ActionJob now is, and appends a
 * signed event for every state passed through, in order. It reads runs and
 * plans and writes only IntegrationRequest and IntegrationRequestEvent rows:
 * it asks the approval signer for a plan's status (ActionsService.refresh,
 * what every read of a plan does) and nothing else, and it sends nothing —
 * the integration worker delivers the events, holding them under an
 * `integration` pause. Each move is a conditional write from the state it
 * read, so two passes never report a step twice.
 */
@Injectable()
export class IntegrationRevision3SweepService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger('IntegrationRequests');
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly prisma: PrismaService,
    private readonly actions: ActionsService,
    private readonly diagnostics: DiagnosticsCatalogService,
    private readonly proposalEvents: ProposalEventsService,
  ) {}

  onModuleInit() {
    if (!requestSweepEnabled(process.env) || !loadTrust()) return;
    const ms = Math.min(Math.max(Number(process.env.INTEGRATION_REQUEST_POLL_MS ?? 15_000) || 15_000, 1_000), 300_000);
    this.timer = setInterval(() => { void this.tick(); }, ms);
    this.timer.unref?.();
  }

  onModuleDestroy() { if (this.timer) clearInterval(this.timer); }

  private async tick() {
    if (this.busy) return;
    this.busy = true;
    try { await this.pass(); } catch (e) { this.logger.warn(`pass failed: ${(e as Error).message}`); } finally { this.busy = false; }
  }

  async pass(): Promise<{ diagnostics: number; fixes: number }> {
    let diagnostics = 0, fixes = 0;
    const openDiag = await this.prisma.integrationRequest.findMany({ where: { kind: 'diagnostic', state: { in: ['accepted', 'running'] } }, orderBy: { updatedAt: 'asc' }, take: PASS_LIMIT });
    for (const row of openDiag) if (await this.diagnostic(row)) diagnostics++;
    const openFix = await this.prisma.integrationRequest.findMany({ where: { kind: 'fix', fixKind: 'proposal', state: { in: ['received', 'approved', 'running'] } }, orderBy: { updatedAt: 'asc' }, take: PASS_LIMIT });
    for (const row of openFix) if (await this.fix(row)) fixes++;
    // 0.295 (§302, PROPOSED P28): proposal status events, a step of this sweep (no timer of its own); nothing while switched off.
    await this.proposalEvents.pass().catch((e) => this.logger.warn(`proposal events: ${(e as Error).message}`));
    return { diagnostics, fixes };
  }

  private async diagnostic(row: IntegrationRequest): Promise<boolean> {
    await this.diagnostics.expire({ endpointId: row.endpointId });
    const run = row.diagnosticRunId ? await this.prisma.diagnosticRun.findUnique({ where: { id: row.diagnosticRunId } }) : null;
    const steps = diagnosticSteps(row.state as DiagnosticState, run?.status ?? 'FAILED');
    if (steps.length === 0) return false;
    const final = steps[steps.length - 1];
    const finalData: Prisma.IntegrationRequestUpdateManyMutationInput = {};
    if (final === 'completed') {
      const b = boundResult(run!.result, row.maxResultBytes ?? 16_384);
      Object.assign(finalData, { result: b.result as Prisma.InputJsonValue, resultBytes: b.bytes, truncated: b.truncated, completedAt: run!.completedAt ?? new Date() });
    } else if (final === 'failed') {
      Object.assign(finalData, {
        errorCode: !run ? 'RUN_MISSING' : run.status === 'EXPIRED' ? 'EXPIRED' : 'FAILED',
        errorMessage: run?.error ? redactForPeer(run.error.slice(0, 600)).text.slice(0, 300) : (run ? 'The computer reported that the diagnostic failed.' : 'The diagnostic run no longer exists.'),
        completedAt: run?.completedAt ?? new Date(),
      });
    }
    return this.step(row, steps, finalData, null, 'diagnostic');
  }

  private async fix(row: IntegrationRequest): Promise<boolean> {
    let job = row.actionJobId ? await this.prisma.actionJob.findUnique({ where: { id: row.actionJobId } }) : null;
    if (!job) return this.step(row, ['failed'], { errorCode: 'PLAN_MISSING', errorMessage: 'The plan no longer exists.', completedAt: new Date() }, null, 'fix');
    // What every read of a plan does: pull the approval signer's decision in.
    if (job.status === 'AWAITING_APPROVAL') job = { ...job, ...(await this.actions.refresh(job)) };
    const steps = fixSteps(row.state as FixState, job.status);
    if (steps.length === 0) return false;
    const final = steps[steps.length - 1];
    const finalData: Prisma.IntegrationRequestUpdateManyMutationInput = {};
    if (final === 'succeeded' || final === 'failed') {
      const observed = (job.result as { observed?: Record<string, string> } | null)?.observed ?? null;
      Object.assign(finalData, { verification: { outcome: job.outcome ?? null, observed, reported_at: job.updatedAt.toISOString() }, completedAt: new Date() });
    }
    if (final === 'failed' || final === 'rejected') {
      const err = fixErrorFor(job.status, job.statusReason);
      Object.assign(finalData, { errorCode: err?.code ?? 'FAILED', errorMessage: err?.message ?? 'The plan did not complete.', completedAt: new Date() });
    }
    const plan: PlanFacts = { id: job.id, risk: job.risk, approvalUrl: job.approvalUrl, digest: job.digest, approvalsRequired: job.approvalsRequired };
    return this.step(row, steps, finalData, plan, 'fix');
  }

  /** One transaction: each step is a conditional write from the state before it, then its event. */
  private async step(row: IntegrationRequest, steps: string[], finalData: Prisma.IntegrationRequestUpdateManyMutationInput, plan: PlanFacts | null, kind: 'diagnostic' | 'fix'): Promise<boolean> {
    return this.prisma.$transaction(async (tx) => {
      let from = row.state;
      for (const [i, s] of steps.entries()) {
        const last = i === steps.length - 1;
        const r = await tx.integrationRequest.updateMany({ where: { id: row.id, state: from }, data: { state: s, ...(last ? finalData : {}) } });
        if (r.count !== 1) return false; // another pass moved it first
        await IntegrationRevision3Service.appendEvent(tx, row.id, `${kind}.${s}` as never, plan);
        from = s;
      }
      return true;
    });
  }
}
