import { Module } from '@nestjs/common';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { LinuxUpdatesController, LinuxUpdatesDeviceController } from './linux-updates.controller';
import { LinuxUpdatesService } from './linux-updates.service';
import { LinuxPackagesController } from './linux-packages.controller';
import { LinuxPackagesService } from './linux-packages.service';

// 0.258 (§260): EndpointInventoryModule imports this to map the read-only agent's UPDATE_SCAN on Linux.
// 0.259 (§261): LinuxPackagesService uses ActionsService and SignerClient (ActionsModule is global).
// SecurityCenterModule: VulnFeedService, for the KEV ids while that feed is on.
@Module({ imports: [SecurityCenterModule], controllers: [LinuxUpdatesController, LinuxUpdatesDeviceController, LinuxPackagesController], providers: [LinuxUpdatesService, LinuxPackagesService], exports: [LinuxUpdatesService] })
export class LinuxUpdatesModule {}
