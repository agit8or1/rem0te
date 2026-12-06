import { Module } from '@nestjs/common';
import { ReportBrandingController } from './report-branding.controller';
import { ReportBrandingService } from './report-branding.service';

/** Report branding (0.131, sec.reports): its own module, so the Security Center and the schedules can both read it without a cycle. */
@Module({
  controllers: [ReportBrandingController],
  providers: [ReportBrandingService],
  exports: [ReportBrandingService],
})
export class ReportBrandingModule {}
