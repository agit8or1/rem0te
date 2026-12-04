import { Module } from '@nestjs/common';
import { SecurityFindingsController } from './security-findings.controller';
import { SecurityFindingsService } from './security-findings.service';
import { SecurityScoresController } from './security-scores.controller';
import { SecurityScoresService } from './security-scores.service';
import { SecurityComplianceController } from './security-compliance.controller';
import { SecurityComplianceService } from './security-compliance.service';
import { SecurityExceptionsController } from './security-exceptions.controller';
import { SecurityExceptionsService } from './security-exceptions.service';
import { DeviceVulnerabilitiesController, SecurityVulnerabilitiesController, VulnFeedSettingsController } from './security-vulnerabilities.controller';
import { SecurityVulnerabilitiesService } from './security-vulnerabilities.service';
import { VulnFeedService } from './feeds/vuln-feed.service';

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
 * 0.125 (sec.vulnerabilities): exposure from Windows Update's CVE ids
 * (vulnerabilities.ts, security-vulnerabilities.*) and the KEV and EPSS
 * feeds, off until a Platform Admin switches one on (feeds/).
 */
@Module({
  controllers: [
    SecurityFindingsController, SecurityScoresController, SecurityComplianceController, SecurityExceptionsController,
    SecurityVulnerabilitiesController, DeviceVulnerabilitiesController, VulnFeedSettingsController,
  ],
  providers: [SecurityFindingsService, SecurityScoresService, SecurityComplianceService, SecurityExceptionsService, SecurityVulnerabilitiesService, VulnFeedService],
  exports: [SecurityFindingsService],
})
export class SecurityCenterModule {}
