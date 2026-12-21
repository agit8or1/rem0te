import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { RbacModule } from '../rbac/rbac.module';
import { UserNoticeService } from './user-notice.service';

/** 0.253 (§254): notices to the person at the device, shared by the patch policy sweep and the tray. */
@Module({
  imports: [AuditModule, RbacModule],
  providers: [UserNoticeService],
  exports: [UserNoticeService],
})
export class UserNoticeModule {}
