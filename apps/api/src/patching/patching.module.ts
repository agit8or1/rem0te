import { Module } from '@nestjs/common';
import { PatchingController } from './patching.controller';
import { PatchingService } from './patching.service';
import { PatchPolicyService } from './policies.service';
import { PatchSeriesService } from './series.service';

@Module({
  controllers: [PatchingController],
  providers: [PatchingService, PatchPolicyService, PatchSeriesService],
  // 0.87: global search reads policies through PatchPolicyService.findVisibleByName (scoped()).
  // 0.165: the dashboard's work queue reads blocked pilot rings through PatchingService.blockedRings (read-only, §156).
  exports: [PatchPolicyService, PatchingService],
})
export class PatchingModule {}
