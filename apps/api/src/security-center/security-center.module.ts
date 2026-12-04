import { Module } from '@nestjs/common';
import { SecurityFindingsController } from './security-findings.controller';
import { SecurityFindingsService } from './security-findings.service';
import { SecurityScoresController } from './security-scores.controller';
import { SecurityScoresService } from './security-scores.service';
import { SecurityComplianceController } from './security-compliance.controller';
import { SecurityComplianceService } from './security-compliance.service';
import { SecurityExceptionsController } from './security-exceptions.controller';
import { SecurityExceptionsService } from './security-exceptions.service';

/**
 * The Endpoint Security & Compliance Center (0.120 onwards; design:
 * docs/security-center-design.md). S1: the control catalog (controls.ts)
 * and stored findings. Exported so the diagnostics service can hand it each
 * security check's result, the one place assessment starts. S2a (0.122): the
 * Security Posture and Endpoint Health scores (scores.ts) and their daily
 * snapshots. S2b (0.123): the Center's roll-ups, findings across devices
 * and JSON/CSV reports (security-compliance.*, rollups.ts), under
 * security:view. 0.124 (sec.exceptions): finding exceptions
 * (exceptions.ts, security-exceptions.*), granted under security:configure.
 */
@Module({
  controllers: [SecurityFindingsController, SecurityScoresController, SecurityComplianceController, SecurityExceptionsController],
  providers: [SecurityFindingsService, SecurityScoresService, SecurityComplianceService, SecurityExceptionsService],
  exports: [SecurityFindingsService],
})
export class SecurityCenterModule {}
