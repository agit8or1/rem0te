import { Module } from '@nestjs/common';
import { ReportsController } from './reports.controller';
import { ReportsService } from './reports.service';
import { PeriodSummaryService } from './period-summary.service';
import { PeriodSummaryController } from './period-summary.controller';
import { DRILL_SET_TOKEN } from './drilldowns';
import { ReportSchedulesController } from './report-schedules.controller';
import { ReportSchedulesService } from './report-schedules.service';
import { SavedFiltersController } from './saved-filters.controller';
import { SavedFiltersService } from './saved-filters.service';
import { MonitoringAdminService } from '../monitoring/monitoring-admin.service';
// 0.92: MonitoringAdminService asks PsaService.configuredFor for an alert's ticket question; PsaService is not global.
import { PsaModule } from '../psa/psa.module';
// 0.131: a scheduled security report attaches the Center's own audited PDF export.
import { SecurityCenterModule } from '../security-center/security-center.module';

/**
 * MonitoringAdminService is provided here, as in DashboardModule, so the alert
 * reports call its alertWhere — the alerts list's own visibility rule —
 * instead of a copy that could drift from it. It is stateless.
 */
@Module({
  imports: [PsaModule, SecurityCenterModule],
  // ReportSchedulesController and (0.174) SavedFiltersController first: their paths must not be read as a report name.
  // 0.284: PeriodSummaryController (reports/period-summary) beside them.
  controllers: [ReportSchedulesController, SavedFiltersController, PeriodSummaryController, ReportsController],
  // 0.182 (rep.drilldowns-health): the device list resolves a report figure's computers through
  // ReportsService.drillSet, looked up by DRILL_SET_TOKEN so it never imports this module's files.
  providers: [ReportsService, PeriodSummaryService, ReportSchedulesService, SavedFiltersService, MonitoringAdminService, { provide: DRILL_SET_TOKEN, useExisting: ReportsService }],
  // 0.296 (§303): PeriodSummaryService for PROPOSED P32's peer read (integration/period-summary-peer.service.ts), so the figures are computed once.
  exports: [DRILL_SET_TOKEN, PeriodSummaryService],
})
export class ReportsModule {}
