import { Module } from '@nestjs/common';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { LinuxUpdatesController, LinuxUpdatesDeviceController } from './linux-updates.controller';
import { LinuxUpdatesService } from './linux-updates.service';
import { LinuxPackagesController } from './linux-packages.controller';
import { LinuxPackagesService } from './linux-packages.service';
import { LinuxSoftwareService } from './linux-software.service';
import { LinuxRebootController, LinuxRebootDeviceController, LinuxRolloutController } from './linux-reboot.controller';
import { LinuxRebootService } from './linux-reboot.service';
import { LinuxRingsService } from './linux-rings.service';

// 0.258 (§260): EndpointInventoryModule imports this to map the read-only agent's UPDATE_SCAN on Linux.
// 0.259 (§261): LinuxPackagesService uses ActionsService and SignerClient (ActionsModule is global).
// SecurityCenterModule: VulnFeedService, for the KEV ids while that feed is on.
// 0.259 (§261): Linux package actions. 0.261 (§263): Linux reboots, service restarts and Linux deployment rings.
// 0.315 (pm.linux-new-package-install): LinuxSoftwareService, install or remove one package.
// Exported for 0.260's maintenance sweep, which registers their dispatchers (integration).
@Module({
  imports: [SecurityCenterModule],
  controllers: [LinuxUpdatesController, LinuxUpdatesDeviceController, LinuxPackagesController, LinuxRebootController, LinuxRolloutController, LinuxRebootDeviceController],
  providers: [LinuxUpdatesService, LinuxPackagesService, LinuxSoftwareService, LinuxRebootService, LinuxRingsService],
  exports: [LinuxUpdatesService, LinuxPackagesService, LinuxRebootService, LinuxRingsService],
})
export class LinuxUpdatesModule {}
