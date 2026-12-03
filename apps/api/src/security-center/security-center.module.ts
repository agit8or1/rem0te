import { Module } from '@nestjs/common';
import { SecurityFindingsController } from './security-findings.controller';
import { SecurityFindingsService } from './security-findings.service';

/**
 * The Endpoint Security & Compliance Center (0.120 onwards; design:
 * docs/security-center-design.md). S1: the control catalog (controls.ts)
 * and stored findings. Exported so the diagnostics service can hand it each
 * security check's result, the one place assessment starts.
 */
@Module({
  controllers: [SecurityFindingsController],
  providers: [SecurityFindingsService],
  exports: [SecurityFindingsService],
})
export class SecurityCenterModule {}
