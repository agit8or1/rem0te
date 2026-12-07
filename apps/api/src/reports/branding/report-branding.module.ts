import { Module } from '@nestjs/common';
import { ReportBrandingController } from './report-branding.controller';
import { ReportBrandingService } from './report-branding.service';
import { CustomerReportBrandingController } from './customer-report-branding.controller';
import { CustomerReportBrandingService } from './customer-report-branding.service';

/**
 * Report branding (0.131, sec.reports): its own module, so the Security Center and the schedules can both read it without a cycle.
 * 0.135 (sec.reports-customer-branding): a customer's own branding, which the report prefers on that customer's report.
 */
@Module({
  controllers: [ReportBrandingController, CustomerReportBrandingController],
  providers: [ReportBrandingService, CustomerReportBrandingService],
  exports: [ReportBrandingService, CustomerReportBrandingService],
})
export class ReportBrandingModule {}
