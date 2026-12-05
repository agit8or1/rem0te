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
import { SecurityPoliciesController } from './security-policies.controller';
import { SecurityPoliciesService } from './security-policies.service';
import { SecurityPolicyDriftService } from './security-policy-drift.service';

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
 * feeds, off until a Platform Admin switches one on (feeds/). 0.127
 * (sec.policy-engine): security policies in audit mode (policies.ts,
 * security-policies.*): revisions, assignment, conflicts and compliance.
 * 0.128 (sec.policy-authority, sec.policy-drift): who manages each setting
 * (controls.ts detectAuthority), per-control authority in a policy, and
 * drift history (security-policy-drift.service.ts, from the score sweep).
 */
@Module({
  controllers: [
    SecurityFindingsController, SecurityScoresController, SecurityComplianceController, SecurityExceptionsController,
    SecurityVulnerabilitiesController, DeviceVulnerabilitiesController, VulnFeedSettingsController, SecurityPoliciesController,
  ],
  providers: [SecurityFindingsService, SecurityScoresService, SecurityComplianceService, SecurityExceptionsService, SecurityVulnerabilitiesService, VulnFeedService, SecurityPoliciesService, SecurityPolicyDriftService],
  // 0.130 (in.security-api): the public API's security reads go through the Center's own services and scope().
  exports: [SecurityFindingsService, SecurityComplianceService, SecurityExceptionsService, SecurityPoliciesService, VulnFeedService],
})
export class SecurityCenterModule {}
