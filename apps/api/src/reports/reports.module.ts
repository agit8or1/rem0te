import { Module } from '@nestjs/common';
import { ReportsController } from './reports.controller';
import { ReportsService } from './reports.service';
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
  controllers: [ReportSchedulesController, SavedFiltersController, ReportsController],
  providers: [ReportsService, ReportSchedulesService, SavedFiltersService, MonitoringAdminService],
})
export class ReportsModule {}
