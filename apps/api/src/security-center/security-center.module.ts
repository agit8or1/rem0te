import { AdminModule } from '../admin/admin.module';
import { InstallationHealthController } from './installation-health.controller';
import { InstallationHealthService } from './installation-health.service';
import { Module } from '@nestjs/common';
import { SecurityFindingsController } from './security-findings.controller';
import { SecurityFindingsService } from './security-findings.service';
import { SecurityScoresController } from './security-scores.controller';
import { SecurityScoresService } from './security-scores.service';
import { SecurityScoreBandsController } from './security-score-bands.controller';
import { SecurityScoreBandsService } from './security-score-bands.service';
import { SecurityKevExposureService } from './security-kev-exposure.service';
import { SecurityKevHistoryController } from './security-kev-history.controller';
import { SecurityKevHistoryService } from './security-kev-history.service';
import { SecurityComplianceController } from './security-compliance.controller';
import { SecurityComplianceService } from './security-compliance.service';
import { SecurityExceptionsController } from './security-exceptions.controller';
import { SecurityExceptionsService } from './security-exceptions.service';
import { DeviceVulnerabilitiesController, SecurityVulnerabilitiesController, VulnFeedSettingsController } from './security-vulnerabilities.controller';
import { SecurityVulnerabilitiesService } from './security-vulnerabilities.service';
import { VulnFeedService } from './feeds/vuln-feed.service';
import { NvdKeyService } from './feeds/nvd-key.service';
import { NvdKeyController } from './feeds/nvd-key.controller';
import { VulnAssessService } from './vuln-assess.service';
import { VulnExceptionsController } from './vuln-exceptions.controller';
import { DeviceVulnAppsController, VulnAppsController } from './vuln-apps.controller';
import { VulnAppsService } from './vuln-apps.service';
import { AppLifecycleController, DeviceAppLifecycleController } from './app-lifecycle.controller';
import { AppLifecycleService } from './app-lifecycle.service';
import { AppLifecycleExportController } from './app-lifecycle-export.controller';
import { VulnExceptionsService } from './vuln-exceptions.service';
import { SecurityPoliciesController } from './security-policies.controller';
import { SecurityPoliciesService } from './security-policies.service';
import { SecurityPolicyRolloutsController } from './security-policy-rollouts.controller';
import { SecurityPolicyRolloutsService } from './security-policy-rollouts.service';
import { SecurityPolicyDriftService } from './security-policy-drift.service';
import { SecurityPolicyScheduleService } from './security-policy-schedule.service';
import { SecurityExceptionRemindersService } from './security-exception-reminders.service';
import { SecurityReportsController } from './security-reports.controller';
import { SecurityReportsService } from './security-reports.service';
import { ReportBrandingModule } from '../reports/branding/report-branding.module';
import { BackupsModule } from '../backups/backups.module';
import { SecurityScoreWeightsController } from './security-score-weights.controller';
import { SecurityScoreWeightsService } from './security-score-weights.service';
import { SecurityRemediationRequestsController } from './security-remediation-requests.controller';
import { SecurityRemediationRequestsService } from './security-remediation-requests.service';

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
 * 0.131 (sec.reports): the Center's report as a PDF (security-report.ts,
 * security-reports.*), branded with the MSP's stored name and logo, and
 * exported so a scheduled report can attach it. 0.133
 * (sec.exception-reminders): exception expiry reminders by mail
 * (exception-reminders.ts, security-exception-reminders.service.ts, from the
 * score sweep). 0.136: KEV exposure history (kev-exposure.ts,
 * security-kev-exposure.service.ts, from the score sweep) and a device's
 * band changes (security-score-bands.*). 0.137: the KEV exposure history is
 * also asked after a stored scan and a KEV refresh, and shown on the
 * device's Security tab (security-kev-history.*). 0.141: a customer's score
 * weights (score-weights.ts, security-score-weights.*), the KEV exposure
 * factor in the posture score (score-factors.ts), and backups and alerts as
 * reader-gated health inputs (BackupsModule's and MonitoringModule's read
 * rules, asked as the reader).
 * 0.143 (§135): CVSS from the NVD and Windows builds matched against the Microsoft
 * Security Update Guide (two more feeds, off by default; vuln-cvss.ts, vuln-msrc.ts,
 * vuln-assess.service.ts), vulnerability exceptions (vuln-exceptions.*) and
 * the Center's KEV exposure changes.
 * 0.147 (§139): the NVD's optional API key (feeds/nvd-key.*).
 * 0.148 (§140): possible CVEs for third-party applications (vuln-apps.*), a fifth feed, off by default.
 * 0.149 (§141): remediation requests a PSA made through the public API
 * (remediation-request.ts, security-remediation-requests.*), a record only.
 */
@Module({
  // AdminModule (0.319, §331): installation health shows the Server security posture to a Platform Admin, read through its cache.
  imports: [ReportBrandingModule, BackupsModule, AdminModule],
  controllers: [
    SecurityFindingsController, SecurityScoresController, SecurityComplianceController, SecurityExceptionsController,
    SecurityVulnerabilitiesController, DeviceVulnerabilitiesController, VulnFeedSettingsController, SecurityPoliciesController, SecurityPolicyRolloutsController,
    SecurityReportsController, SecurityScoreBandsController, SecurityKevHistoryController, SecurityScoreWeightsController, VulnExceptionsController,
    VulnAppsController, DeviceVulnAppsController,
    // 0.242 (sec.app-lifecycle, §238): installed-application end of support, read-only, from the bundled table.
    AppLifecycleController, DeviceAppLifecycleController,
    // 0.251 (sec.app-lifecycle-exports, §252): its two exports, CSV or JSON, audited.
    AppLifecycleExportController,
    NvdKeyController, SecurityRemediationRequestsController,
    // 0.319 (sec.installation-health, §331): installation health, apart from endpoint compliance.
    InstallationHealthController,
  ],
  providers: [SecurityFindingsService, SecurityScoresService, SecurityComplianceService, SecurityExceptionsService, SecurityVulnerabilitiesService, VulnFeedService, SecurityPoliciesService, SecurityPolicyRolloutsService, SecurityPolicyDriftService, SecurityPolicyScheduleService, SecurityReportsService, SecurityExceptionRemindersService, SecurityKevExposureService, SecurityScoreBandsService, SecurityKevHistoryService, SecurityScoreWeightsService, VulnAssessService, VulnExceptionsService, NvdKeyService, VulnAppsService, SecurityRemediationRequestsService, AppLifecycleService, InstallationHealthService],
  // 0.130 (in.security-api): the public API's security reads go through the Center's own services and scope().
  // 0.137 (sec.kev-exposure-on-scan, §129): EndpointInventoryService asks the KEV exposure history after a stored scan.
  // 0.146: SecurityVulnerabilitiesService for a scheduled vulnerability export (ReportSchedulesService.deliver).
  // 0.149 (§141): the public API's remediation request reaches the one writer, SecurityRemediationRequestsService.
  // 0.152 (§144): VulnAppsService for a scheduled third-party export (ReportSchedulesService.deliver).
  // 0.251 (§252): AppLifecycleService for a scheduled end-of-support export (the same).
  exports: [SecurityFindingsService, SecurityComplianceService, SecurityExceptionsService, SecurityPoliciesService, VulnFeedService, SecurityReportsService, SecurityKevExposureService, SecurityVulnerabilitiesService, SecurityRemediationRequestsService, VulnAppsService, AppLifecycleService],
})
export class SecurityCenterModule {}
