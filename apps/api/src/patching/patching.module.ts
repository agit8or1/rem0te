import { Module } from '@nestjs/common';
import { PatchingController } from './patching.controller';
import { PatchingService } from './patching.service';
import { PatchPolicyService } from './policies.service';
import { PatchSeriesService } from './series.service';
import { EffectivePatchPolicyController } from './effective-policy.controller';
import { EffectivePatchPolicyService } from './effective-policy.service';

@Module({
  controllers: [PatchingController, EffectivePatchPolicyController],
  providers: [PatchingService, PatchPolicyService, PatchSeriesService, EffectivePatchPolicyService],
  // 0.87: global search reads policies through PatchPolicyService.findVisibleByName (scoped()).
  // 0.165: the dashboard's work queue reads blocked pilot rings through PatchingService.blockedRings (read-only, §156).
  exports: [PatchPolicyService, PatchingService],
})
export class PatchingModule {}
