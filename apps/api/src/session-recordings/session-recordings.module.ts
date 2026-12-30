import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { RbacModule } from '../rbac/rbac.module';
import { EnrollmentModule } from '../enrollment/enrollment.module';
import { SessionRecordingDeviceController, SessionRecordingSettingsController, SessionRecordingsController } from './session-recordings.controller';
import { SessionRecordingsService } from './session-recordings.service';

// Session recording (0.262, §265): the signed agent's recording uploads, the
// console's recordings and player, and the recording settings. The tray
// status reads the setting through the exported service.
@Module({
  imports: [AuditModule, RbacModule, EnrollmentModule],
  controllers: [SessionRecordingDeviceController, SessionRecordingsController, SessionRecordingSettingsController],
  providers: [SessionRecordingsService],
  exports: [SessionRecordingsService],
})
export class SessionRecordingsModule {}
