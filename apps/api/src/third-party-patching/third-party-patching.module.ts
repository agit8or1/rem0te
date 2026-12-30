import { Module } from '@nestjs/common';
import { SoftwareModule } from '../software/software.module';
import { SecurityCenterModule } from '../security-center/security-center.module';
import { ThirdPartyPatchingController } from './third-party-patching.controller';
import { ThirdPartyPatchingService } from './third-party-patching.service';

/**
 * Third-party application patching (0.264, §267). SoftwareModule: the curated
 * install path and the winget index. SecurityCenterModule: VulnAppsService,
 * read for the possible CVEs tied to each application (never counted as
 * exposed). ActionsService, SignerClient, BlackoutService and the RBAC
 * services are global.
 */
@Module({
  imports: [SoftwareModule, SecurityCenterModule],
  controllers: [ThirdPartyPatchingController],
  providers: [ThirdPartyPatchingService],
})
export class ThirdPartyPatchingModule {}
