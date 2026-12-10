import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { InstallDetectController } from './install-detect.controller';
import { InstallDetectService } from './install-detect.service';

/** Install detection (0.172, §162): off by default, signatures only, observations only. */
@Module({
  imports: [AuditModule],
  controllers: [InstallDetectController],
  providers: [InstallDetectService],
})
export class InstallDetectModule {}
