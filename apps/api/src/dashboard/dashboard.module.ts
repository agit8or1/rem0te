import { Module } from '@nestjs/common';
import { DashboardService } from './dashboard.service';
import { DashboardOverviewService } from './overview.service';
import { QueueCausesService } from './queue-causes.service';
import { DashboardController } from './dashboard.controller';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
// 0.92: MonitoringAdminService asks PsaService.configuredFor for an alert's ticket question; PsaService is not global.
import { PsaModule } from '../psa/psa.module';
// 0.165 (§156): the work queue reads each cause through its own page's service.
import { SecurityCenterModule } from '../security-center/security-center.module';
import { OffboardingModule } from '../offboarding/offboarding.module';
import { PendingApprovalsModule } from '../pending-approvals/pending-approvals.module';
import { PatchingModule } from '../patching/patching.module';

/**
 * MonitoringAdminService is provided here (it is stateless: no timers, no
 * caches) so the overview can call its alertWhere — the alerts list's own
 * visibility rule — instead of a copy that could drift from it. The
 * monitoring module does not export it, and its dependencies are global.
 *
 * 0.165: the security causes read through SecurityComplianceService.scope and
 * SecurityExceptionsService, overdue rotations through OffboardingService,
 * approvals through PendingApprovalsService and blocked rings through
 * PatchingService — each the service behind that cause's own page.
 */
@Module({
  imports: [PsaModule, SecurityCenterModule, OffboardingModule, PendingApprovalsModule, PatchingModule],
  controllers: [DashboardController],
  providers: [DashboardService, DashboardOverviewService, QueueCausesService, MonitoringAdminService],
})
export class DashboardModule {}
