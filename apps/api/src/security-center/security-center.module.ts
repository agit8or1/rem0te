import { Module } from '@nestjs/common';
import { SecurityFindingsController } from './security-findings.controller';
import { SecurityFindingsService } from './security-findings.service';
import { SecurityScoresController } from './security-scores.controller';
import { SecurityScoresService } from './security-scores.service';

/**
 * The Endpoint Security & Compliance Center (0.120 onwards; design:
 * docs/security-center-design.md). S1: the control catalog (controls.ts)
 * and stored findings. Exported so the diagnostics service can hand it each
 * security check's result, the one place assessment starts. S2a (0.122): the
 * Security Posture and Endpoint Health scores (scores.ts) and their daily
 * snapshots.
 */
@Module({
  controllers: [SecurityFindingsController, SecurityScoresController],
  providers: [SecurityFindingsService, SecurityScoresService],
  exports: [SecurityFindingsService],
})
export class SecurityCenterModule {}
