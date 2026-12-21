import { Module } from '@nestjs/common';
import { QuickConnectModule } from '../quick-connect/quick-connect.module';
import { SupportInvitationsController, PublicSupportInvitationsController } from './support-invitations.controller';
import { SupportInvitationsService } from './support-invitations.service';

/** 0.241 (§237, ra.support-invitations): single-use, expiring support invitations. */
@Module({
  imports: [QuickConnectModule],
  controllers: [SupportInvitationsController, PublicSupportInvitationsController],
  providers: [SupportInvitationsService],
  // 0.244.1 (§241): offboarding revokes a departing technician's waiting invitations.
  exports: [SupportInvitationsService],
})
export class SupportInvitationsModule {}
