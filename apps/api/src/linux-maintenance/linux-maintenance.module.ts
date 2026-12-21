import { Module } from '@nestjs/common';
import { PatchingModule } from '../patching/patching.module';
import { LinuxUpdatesModule } from '../linux-updates/linux-updates.module';
import { LinuxMaintenanceController } from './linux-maintenance.controller';
import { LinuxMaintenanceService } from './linux-maintenance.service';
import { LinuxMaintenanceDispatchers } from './linux-dispatchers';

// 0.260 (§262): PatchingModule for PatchPolicyService (its sweep calls tick, no
// timer here); LinuxUpdatesModule for the Linux approvers' rule (approverRefusal).
// Exported so the package-action releases can register their dispatchers.
// Integration (batch 11): LinuxMaintenanceDispatchers registers 0.259's scan, download and install and 0.261's reboot.
@Module({ imports: [PatchingModule, LinuxUpdatesModule], controllers: [LinuxMaintenanceController], providers: [LinuxMaintenanceService, LinuxMaintenanceDispatchers], exports: [LinuxMaintenanceService] })
export class LinuxMaintenanceModule {}
