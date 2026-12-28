import { Module } from '@nestjs/common';
import { RbacModule } from '../rbac/rbac.module';
import { PatchingModule } from '../patching/patching.module';
import { AutomationModule } from '../automation/automation.module';
import { TechniciansModule } from '../technicians/technicians.module';
import { LinuxUpdatesModule } from '../linux-updates/linux-updates.module';
import { PendingApprovalsController } from './pending-approvals.controller';
import { PendingApprovalsService } from './pending-approvals.service';

@Module({
  // 0.301 (pm.linux-pending-indicator): LinuxUpdatesService for requested Linux package approvals.
  imports: [RbacModule, PatchingModule, AutomationModule, TechniciansModule, LinuxUpdatesModule],
  controllers: [PendingApprovalsController],
  providers: [PendingApprovalsService],
  // 0.165: the dashboard's work queue reads every approval queue through it (§156).
  exports: [PendingApprovalsService],
})
export class PendingApprovalsModule {}
