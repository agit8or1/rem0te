import { Module } from '@nestjs/common';
import { LinuxUpdatesModule } from '../linux-updates/linux-updates.module';
import { ProxmoxController, ProxmoxDeviceController } from './proxmox.controller';
import { ProxmoxService } from './proxmox.service';
import { PveRolloutService } from './pve-rollout.service';

// 0.275 (§278–§280): Proxmox VE discovery, rolling node maintenance and LXC Method B.
// LinuxUpdatesModule: the Linux approvers' rule (approverRefusal) and the package install the rollout's
// install step asks for (LinuxPackagesService.scheduled). ActionsService, ContainmentService, BlackoutService,
// EmailService and ActorResolverService are global.
@Module({ imports: [LinuxUpdatesModule], controllers: [ProxmoxController, ProxmoxDeviceController], providers: [ProxmoxService, PveRolloutService], exports: [ProxmoxService, PveRolloutService] })
export class ProxmoxModule {}
