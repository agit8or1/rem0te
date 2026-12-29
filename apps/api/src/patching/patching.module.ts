import { Module } from '@nestjs/common';
import { PatchingController } from './patching.controller';
import { PatchingService } from './patching.service';
import { PatchPolicyService } from './policies.service';
import { PatchSeriesService } from './series.service';
import { EffectivePatchPolicyController } from './effective-policy.controller';
import { EffectivePatchPolicyService } from './effective-policy.service';
import { UserNoticeModule } from './user-notice.module';

@Module({
  // 0.253 (§254): notices to the person at the device, read by the sweep before a plan.
  imports: [UserNoticeModule],
  controllers: [PatchingController, EffectivePatchPolicyController],
  providers: [PatchingService, PatchPolicyService, PatchSeriesService, EffectivePatchPolicyService],
  // 0.87: global search reads policies through PatchPolicyService.findVisibleByName (scoped()).
  // 0.165: the dashboard's work queue reads blocked pilot rings through PatchingService.blockedRings (read-only, §156).
  exports: [PatchPolicyService, PatchingService],
})
export class PatchingModule {}
