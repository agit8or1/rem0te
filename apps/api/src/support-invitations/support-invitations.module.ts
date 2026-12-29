import { Module } from '@nestjs/common';
import { QuickConnectModule } from '../quick-connect/quick-connect.module';
import { SupportInvitationsController, PublicSupportInvitationsController } from './support-invitations.controller';
import { SupportInvitationsService } from './support-invitations.service';

/** 0.241 (§237, ra.support-invitations): single-use, expiring support invitations. */
@Module({
  imports: [QuickConnectModule],
  controllers: [SupportInvitationsController, PublicSupportInvitationsController],
  providers: [SupportInvitationsService],
})
export class SupportInvitationsModule {}
