import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { PrismaService } from '../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { MonitoringService } from '../monitoring/monitoring.service';
import { integrationVerdict, recoveryWindowMinutes } from '../monitoring/recovery-verify';

/** A plan waits at most its window (INTEGRATION_RECOVERY_MINUTES, 15 by default), so this many is plenty. */
const PASS_LIMIT = 500;

/**
 * Recovery verification for ClientSt0r proposals and fixes (0.280, §287,
 * au.recovery-verification). One step of the monitoring sweep, so
 * MONITOR_SWEEP=off stops it with the monitor it reads: for each integration
 * plan still waiting for a verdict, the verdict now (monitoring/recovery-verify.ts,
 * the judgement automatic remediation uses). It writes only the plan's five
 * recovery columns, by a conditional update from what it read, and one audit
 * row per verdict it records, in the same transaction. It sends nothing to ClientSt0r: the verdict is
 * local until proposal P25/P28 carries it, and no ticket-rmm-v1 view or event
 * reads these columns.
 */
@Injectable()
export class RecoveryVerificationService implements OnModuleInit {
  private readonly logger = new Logger('RecoveryVerification');

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly monitoring: MonitoringService,
  ) {}

  onModuleInit() { this.monitoring.addSweepStep('integration-recovery', (now) => this.pass(now)); }

  /** One pass. Never throws; each plan on its own. */
  async pass(now = new Date()): Promise<{ looked: number; recorded: number }> {
    const window = recoveryWindowMinutes(process.env.INTEGRATION_RECOVERY_MINUTES);
    const rows = await this.prisma.actionJob.findMany({
      // Only plans that have finished one way or another: one awaiting approval or delivery has nothing to judge yet.
      where: { recoveryVerification: { in: ['pending', 'unresolved'] }, recoveryCheckedAt: null, integrationPeer: { not: null }, status: { notIn: ['AWAITING_APPROVAL', 'APPROVED', 'DISPATCHED'] } },
      select: { id: true, tenantId: true, customerId: true, endpointId: true, requestedById: true, status: true, resultAt: true, updatedAt: true, integrationPeer: true, recoveryAlertId: true, recoveryVerification: true, recoveryReason: true, recoveryVerifyBy: true },
      orderBy: { createdAt: 'asc' }, take: PASS_LIMIT,
    });
    let recorded = 0;
    for (const j of rows) {
      try {
        const alert = j.recoveryAlertId
          ? await this.prisma.monitorAlert.findUnique({ where: { id: j.recoveryAlertId }, select: { endpointId: true, state: true, resolvedAt: true, resolvedById: true, lastSeenAt: true } })
          : null;
        const v = integrationVerdict(j, alert, now, window);
        const changed = v.verification !== j.recoveryVerification || v.reason !== j.recoveryReason || (v.verifyBy?.getTime() ?? null) !== (j.recoveryVerifyBy?.getTime() ?? null) || v.final;
        if (!changed) continue;
        // A verdict worth recording: a word that changed, or the final one. A plan that did not succeed has none.
        const record = !!v.verification && v.verification !== 'pending' && (v.verification !== j.recoveryVerification || v.final);
        // One transaction: the verdict and its audit row land together or not at all. Raw, so the plan's
        // updatedAt (what revision 3's fix view reports as reported_at) does not move.
        const wrote = await this.prisma.$transaction(async (tx) => {
          const c = await tx.$executeRaw`UPDATE "ActionJob" SET "recoveryVerification" = ${v.verification}, "recoveryReason" = ${v.reason}, "recoveryVerifyBy" = ${v.verifyBy}, "recoveryCheckedAt" = ${v.final ? now : null}
            WHERE "id" = ${j.id} AND "recoveryVerification" = ${j.recoveryVerification} AND "recoveryCheckedAt" IS NULL`;
          if (c !== 1) return false;
          if (record) {
            await tx.activityLog.create({ data: this.audit.entry({
              tenantId: j.tenantId ?? undefined, customerId: j.customerId, actorId: j.requestedById, action: 'ACTION_RECOVERY_VERIFIED', resource: 'action_job', resourceId: j.id,
              meta: { endpointId: j.endpointId, alertId: j.recoveryAlertId, verification: v.verification, reason: v.reason, final: v.final, peer: j.integrationPeer },
            }) });
          }
          return true;
        });
        if (wrote && record) recorded++;
      } catch (e) { this.logger.warn(`recovery verification ${j.id}: ${(e as Error).message}`); }
    }
    return { looked: rows.length, recorded };
  }
}
