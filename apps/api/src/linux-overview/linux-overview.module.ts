import { Module } from '@nestjs/common';
import { LinuxMaintenanceModule } from '../linux-maintenance/linux-maintenance.module';
import { LinuxOverviewController } from './linux-overview.controller';
import { LinuxOverviewService } from './linux-overview.service';

// 0.277 (§283): the Linux patching overview across customers. LinuxMaintenanceModule for the calendar.
// The notices (§284) are LinuxNoticesModule's, which ProxmoxModule imports for a halt's notice.
@Module({ imports: [LinuxMaintenanceModule], controllers: [LinuxOverviewController], providers: [LinuxOverviewService] })
export class LinuxOverviewModule {}
