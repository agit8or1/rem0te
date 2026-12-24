import { Module, OnApplicationBootstrap } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { IntegrationActionsController, IntegrationAlertsController, IntegrationController } from './integration.controller';
import { ActionProposalsService } from './action-proposals.service';
import { IntegrationAdminController } from './integration-admin.controller';
import { IntegrationStatusController } from './integration-status.controller';
import { IntegrationAuthGuard } from './integration-auth.guard';
import { IntegrationJobsService } from './jobs.service';
import { DelegationService } from './delegation.service';
import { ReplayGuardService } from './replay-guard.service';
import { IntegrationWorkerService } from './worker.service';
import { AiTimelineController } from './timeline.controller';
import { AiTimelineService } from './timeline.service';
import { NotesModule } from '../notes/notes.module';
import { IntegrationRevision3Controller } from './revision3.controller';
import { IntegrationRevision3Service } from './revision3.service';
import { IntegrationRevision3SweepService } from './revision3-sweep.service';
import { ProposalEventsService } from './proposal-events.service';
import { RecoveryVerificationService } from './recovery-verification.service';
import { InventoryModule } from '../inventory/inventory.module';
import { IntegrationInventoryController } from './inventory-peer.controller';
import { InventoryPeerService } from './inventory-peer.service';
import { LinuxUpdatesModule } from '../linux-updates/linux-updates.module';
import { ReportsModule } from '../reports/reports.module';
import { DeviceFeedsModule } from '../device-feeds/device-feeds.module';
import { IntegrationPeriodSummaryController } from './period-summary-peer.controller';
import { PeriodSummaryPeerService } from './period-summary-peer.service';

/**
 * API-side integration: intake, polling, mapping administration, and (0.34)
 * the device page's AI summary, requested through the peer's gateway. The
 * worker normally runs as its own process (worker.main.ts, systemd unit
 * reboot-remote-integration-worker); INTEGRATION_WORKER_INLINE=true runs it
 * in the API process instead, for a single-box lab. (0.280, §287) Recovery
 * verification of its plans runs as a step of the monitoring sweep. 0.289 (§296): PROPOSED P24's
 * inventory reads and event writer, behind P19 (inventory-peer.service.ts). 0.296
 * (§303): PROPOSED P32's reads and P33's summary groups, behind P19
 * (period-summary-peer.service.ts, revision3.service.ts).
 */
@Module({
  // 0.293 (§300): LinuxUpdatesModule for the two gated Linux actions a proposal is routed to (P25, off unless switched on).
  imports: [AuditModule, NotesModule, InventoryModule, LinuxUpdatesModule, ReportsModule, DeviceFeedsModule],
  controllers: [IntegrationController, IntegrationActionsController, IntegrationAlertsController, IntegrationAdminController, IntegrationStatusController, AiTimelineController, IntegrationRevision3Controller, IntegrationInventoryController, IntegrationPeriodSummaryController],
  providers: [IntegrationAuthGuard, IntegrationJobsService, ActionProposalsService, DelegationService, ReplayGuardService, IntegrationWorkerService, AiTimelineService, IntegrationRevision3Service, IntegrationRevision3SweepService, RecoveryVerificationService, InventoryPeerService, ProposalEventsService, PeriodSummaryPeerService],
})
export class IntegrationModule implements OnApplicationBootstrap {
  constructor(private readonly worker: IntegrationWorkerService) {}
  onApplicationBootstrap() {
    if (process.env.INTEGRATION_WORKER_INLINE === 'true') this.worker.start();
  }
}
