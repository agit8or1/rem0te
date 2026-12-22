import { Module } from '@nestjs/common';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { LinuxUpdatesController, LinuxUpdatesDeviceController } from './linux-updates.controller';
import { LinuxUpdatesService } from './linux-updates.service';

// 0.258 (§260): EndpointInventoryModule imports this to map the read-only agent's UPDATE_SCAN on Linux.
// SecurityCenterModule: VulnFeedService, for the KEV ids while that feed is on.
@Module({ imports: [SecurityCenterModule], controllers: [LinuxUpdatesController, LinuxUpdatesDeviceController], providers: [LinuxUpdatesService], exports: [LinuxUpdatesService] })
export class LinuxUpdatesModule {}
