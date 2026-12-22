import { Module } from '@nestjs/common';
import { PatchingModule } from '../patching/patching.module';
import { LinuxUpdatesModule } from '../linux-updates/linux-updates.module';
import { LinuxMaintenanceController } from './linux-maintenance.controller';
import { LinuxMaintenanceService } from './linux-maintenance.service';

// 0.260 (§262): PatchingModule for PatchPolicyService (its sweep calls tick, no
// timer here); LinuxUpdatesModule for the Linux approvers' rule (approverRefusal).
// Exported so the package-action releases can register their dispatchers.
@Module({ imports: [PatchingModule, LinuxUpdatesModule], controllers: [LinuxMaintenanceController], providers: [LinuxMaintenanceService], exports: [LinuxMaintenanceService] })
export class LinuxMaintenanceModule {}
