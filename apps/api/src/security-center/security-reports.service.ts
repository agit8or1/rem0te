import { Injectable, Logger } from '@nestjs/common';
import { AuditService } from '../audit/audit.service';
import type { ActorContext } from '../rbac/access-control.service';
import { CustomerReportBrandingService } from '../reports/branding/customer-report-branding.service';
import { REPORT_FONTS, REPORT_FONTS_ERROR } from '../reports/pdf/fonts-file';
import { SecurityComplianceService, type CenterQuery } from './security-compliance.service';
import { renderSecurityReport, type ReportRollup } from './security-report';
import { VulnAppsService } from './vuln-apps.service';
import { AppLifecycleService } from './app-lifecycle.service';

/** The PDF report's key, in the audit row and in a schedule (0120's CHECK). */
export const SECURITY_SUMMARY_REPORT = 'security-summary';

type Rollupish = { score: number | null; label: string; coverage: number | null; confidence: string; devices: number; scored: number; notEnoughEvidence: number; noSnapshot: number; notApplicable: number; excepted: number };
const roll = (r: Rollupish): ReportRollup => ({
  score: r.score, label: r.label, coverage: r.coverage, confidence: r.confidence, devices: r.devices, scored: r.scored,
  notEnoughEvidence: r.notEnoughEvidence, noSnapshot: r.noSnapshot, notApplicable: r.notApplicable, excepted: r.excepted,
});
const pct = (x: number | null) => (x === null ? '—' : `${Math.round(x * 100)}%`);
const scoreText = (x: { state: string; stateLabel: string; score: number | null }) => (x.state === 'scored' && x.score !== null ? String(x.score) : x.stateLabel);

/**
 * The Security & Compliance report as a PDF (0.131, sec.reports, §123;
 * docs/security-reports.md). Read-only, display only.
 *
 * The figures are SecurityComplianceService.reportData's, read through the
 * Center's own scope() (security:view, the business, endpointVisibilityWhere
 * AND a grant carrying security:view), so a PDF never shows more than the
 * Center would. The layout is security-report.ts (pure); the branding is
 * the MSP's stored name and logo, or (0.135, sec.reports-customer-branding)
 * on a report about one customer that customer's own, with the MSP's name
 * in the footer as "Prepared by" (reports/branding/precedence.ts). The export is audited as REPORT_EXPORTED
 * with logOrFail after it is rendered and before it is returned: the meta
 * is the report, the format, the device count, the filters (ids), whether
 * it was branded and, for a schedule, its id and recipient count. Never a
 * name, a score or evidence.
 *
 * A person downloads it from the Center; a schedule (report-schedules)
 * attaches the same export, evaluated as the schedule's owner rebuilt from
 * the database.
 *
 * 0.151 (sec.reports-unicode): the layout is handed the embedded DejaVu
 * fonts, read once at start by reports/pdf/fonts-file.ts, so a Cyrillic,
 * Greek or other non-Latin name prints as itself. If they could not be
 * read, the report is still made with Helvetica (a character it cannot
 * show prints as "?"), and that is logged once, here, with the reason only.
 *
 * 0.156 (sec.vuln-third-party-pdf, §148): while the third-party application
 * feed is on, the report has a section for the possible matches
 * (VulnAppsService.reportSection, the same scope()), every row labelled
 * possible, never counted as exposed, Unknown with its reasons in words;
 * above PDF_MAX_THIRD_PARTY_PRODUCTS rows the report is refused, never cut.
 * With the feed off there is no section and the bytes are 0.155's. The
 * audit meta gains only `thirdParty` (a flag) and `thirdPartyRows` (a count).
 *
 * 0.251 (sec.app-lifecycle-exports, §252): every report has an "Application
 * end of support" section (AppLifecycleService.reportSection, the same
 * scope()): the table's checked date, the lifecycle-reporting sentence, the
 * devices by state with each Unknown reason in words, and the product lines
 * past or near their end with their vendors' pages. The bundled table has no
 * switch, so the section is always there; the audit meta is unchanged.
 */
@Injectable()
export class SecurityReportsService {
  private readonly log = new Logger(SecurityReportsService.name);

  constructor(
    private readonly center: SecurityComplianceService,
    private readonly branding: CustomerReportBrandingService,
    private readonly audit: AuditService,
    private readonly apps: VulnAppsService,
    private readonly lifecycle: AppLifecycleService,
  ) {
    if (REPORT_FONTS_ERROR) this.log.warn(`report fonts not loaded, PDF reports fall back to Helvetica: ${REPORT_FONTS_ERROR}`);
  }

  async exportPdf(actor: ActorContext, q: CenterQuery, via?: { scheduleId: string; recipients: number }): Promise<{ filename: string; body: Buffer; contentType: string; rows: number }> {
    const d = await this.center.reportData(actor, q);
    // 0.156 (sec.vuln-third-party-pdf): the third-party possible matches, only while that feed is on; null leaves the PDF as it was.
    const thirdParty = await this.apps.reportSection(actor, q, d.generatedAt);
    // 0.251 (§252): application end of support, through the same scope(); always drawn (the table is bundled).
    const appLifecycle = await this.lifecycle.reportSection(actor, q, d.generatedAt);
    // The customer's own branding on a report about one customer (or one of its sites), else the MSP's, else none.
    // A tenant's report (0.146) is about several customers, so it is the MSP's, as the organisation's is.
    const brand = await this.branding.forReport(d.level === 'organisation' || d.level === 'tenant' ? null : d.customer?.id ?? null);
    const body = renderSecurityReport({
      generatedAt: d.generatedAt,
      level: d.level, ...(d.level === 'tenant' ? { tenant: d.tenant?.name ?? null } : {}), customer: d.customer?.name ?? null, site: d.site?.name ?? null,
      branding: { source: brand.source === 'customer' ? 'customer' : 'msp', name: brand.name, logo: brand.logo ? { image: brand.logo.image, width: brand.logo.width, height: brand.logo.height } : null, preparedBy: brand.preparedBy },
      posture: roll(d.posture), health: roll(d.health),
      children: d.children.map((c) => ({ name: c.ref?.name ?? null, kind: c.kind, devices: c.devices, posture: roll(c.posture), health: roll(c.health) })),
      counts: d.counts,
      failingControls: d.failingControls,
      devices: d.devices.map((r) => ({
        name: r.device.name, customer: r.customer?.name ?? null, site: r.site?.name ?? null, platform: r.platform,
        posture: scoreText(r.posture), health: scoreText(r.health), coverage: `${pct(r.posture.coverage)} / ${pct(r.health.coverage)}`,
        failing: r.failing, snapshotDay: r.snapshotDay,
      })),
      statement: d.statement,
      versions: d.version,
      ...(thirdParty ? { thirdParty } : {}),
      appLifecycle,
    }, REPORT_FONTS);
    const rows = d.devices.length;
    await this.audit.logOrFail({
      action: 'REPORT_EXPORTED', actorId: actor.userId, actorIp: actor.ip,
      tenantId: actor.tenantId ?? undefined, customerId: d.auditCustomerId ?? undefined,
      resource: 'report', resourceId: SECURITY_SUMMARY_REPORT,
      meta: {
        report: SECURITY_SUMMARY_REPORT, format: 'pdf', rows,
        filters: { tenantId: q.tenantId ?? null, customerId: q.customerId, siteId: q.siteId },
        branded: !!(brand.name || brand.logo),
        // 0.156: whether the third-party section was printed (the feed on) and how many possible-match rows it had. Never a name or a CVE.
        thirdParty: !!thirdParty, thirdPartyRows: thirdParty ? thirdParty.products.length : 0,
        viaTechnicianAssignment: !!actor.technician,
        ...(via ? { via: 'schedule', scheduleId: via.scheduleId, recipients: via.recipients } : {}),
      },
    });
    const stamp = new Date(d.generatedAt).toISOString().slice(0, 16).replace(/[:T]/g, '-');
    return { filename: `${SECURITY_SUMMARY_REPORT}-${stamp}.pdf`, body, contentType: 'application/pdf', rows };
  }
}
