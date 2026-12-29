import { Module } from '@nestjs/common';
import { OffboardingService } from './offboarding.service';
import { AccessReviewService } from './access-review.service';
import { OffboardingController } from './offboarding.controller';
import { RevocationRotationService } from './revocation-rotation.service';
import { AuditModule } from '../audit/audit.module';
import { RbacModule } from '../rbac/rbac.module';
import { EndpointsModule } from '../endpoints/endpoints.module';
import { SupportInvitationsModule } from '../support-invitations/support-invitations.module';

@Module({
  imports: [AuditModule, RbacModule, EndpointsModule, SupportInvitationsModule],
  controllers: [OffboardingController],
  providers: [OffboardingService, AccessReviewService, RevocationRotationService],
  // 0.165: the work queue's overdue-rotation cause reads OffboardingService.unresolvedRotations (§156).
  exports: [OffboardingService],
})
export class OffboardingModule {}
