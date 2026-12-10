'use client';

/**
 * Shared pieces of the Security & Compliance Center pages (0.123, §116): the
 * one-row-per-score summary, the audited JSON/CSV export buttons, the PDF
 * report button (0.131), the pager and (0.138) "Schedule this export". Display
 * only: every figure is the server's.
 */
import * as React from 'react';
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { CalendarClock, Download, FileText, Loader2 } from 'lucide-react';
import { api, reportSchedulesApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { refusalMessage } from '@/components/endpoints/list/api';
import { ago, useMayOwnSchedules } from '@/components/reports/report-kit';
import { exportScheduleHref, isTenantLinkReport, mayScheduleExport, type CenterView, type ScheduleLinkReport } from '@/lib/schedule-export-link';
import { BAND_TONE, CONFIDENCE_LABEL, CONFIDENCE_TONE, pct, type Rollup } from '@/lib/security-compliance';
import { SCORE_NAMES, SCORES_APART } from '@/lib/score-names';

/** One row per score: the figure, its band, coverage and confidence, and the devices without a number, each counted apart. */
export function LevelSummary({ posture, health, testId }: { posture: Rollup; health: Rollup; testId: string }) {
  const rows: [string, string, Rollup][] = [[SCORE_NAMES.posture, 'posture', posture], [SCORE_NAMES.health, 'health', health]];
  return (
    <div className="space-y-2" data-testid={testId}>
      <ScrollRegion label="Summary by score" className="rounded-md border bg-background overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-muted/50 text-left">
              <th scope="col" className="px-3 py-2 font-medium">Score</th>
              <th scope="col" className="px-3 py-2 font-medium">Figure</th>
              <th scope="col" className="px-3 py-2 font-medium">Coverage</th>
              <th scope="col" className="px-3 py-2 font-medium">Confidence</th>
              <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">With a score</th>
              <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">Not enough evidence</th>
              <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">No recent snapshot</th>
              <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">Excepted controls</th>
              <th scope="col" className="px-3 py-2 font-medium whitespace-nowrap">Oldest snapshot</th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {rows.map(([label, id, r]) => (
              <tr key={id} data-score={id} data-value={r.score ?? ''}>
                <th scope="row" className="px-3 py-2 text-left font-medium whitespace-nowrap">{label}</th>
                <td className="px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-lg font-semibold tabular-nums" data-testid={`${testId}-${id}-value`}>{r.score === null ? '—' : r.score}</span>
                    <StatusBadge tone={r.band ? BAND_TONE[r.band] : 'unknown'} label={r.label} />
                  </div>
                </td>
                <td className="px-3 py-2 tabular-nums">{pct(r.coverage)}</td>
                <td className="px-3 py-2"><StatusBadge tone={CONFIDENCE_TONE[r.confidence]} label={CONFIDENCE_LABEL[r.confidence]} /></td>
                <td className="px-3 py-2 tabular-nums">{r.scored} of {r.devices}</td>
                <td className="px-3 py-2 tabular-nums">{r.notEnoughEvidence}</td>
                <td className="px-3 py-2 tabular-nums">{r.noSnapshot}</td>
                <td className="px-3 py-2 tabular-nums" data-testid={`${testId}-${id}-excepted`}>{id === 'posture' ? r.excepted : '—'}</td>
                <td className="px-3 py-2 whitespace-nowrap">{r.oldestAt ? ago(r.oldestAt) : 'none'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <ul className="space-y-1 text-xs text-muted-foreground">
        <li><span className="font-medium text-foreground">{SCORE_NAMES.posture}:</span> {posture.reason} {posture.confidenceReason}{posture.notApplicable ? ` ${posture.notApplicable} device${posture.notApplicable === 1 ? '' : 's'} not assessed (security controls are checked on Windows, macOS and Linux).` : ''}</li>
        <li><span className="font-medium text-foreground">{SCORE_NAMES.health}:</span> {health.reason} {health.confidenceReason}</li>
        <li data-testid={`${testId}-apart`}>{SCORES_APART}</li>
        {posture.excepted > 0 && <li>{posture.excepted} security control{posture.excepted === 1 ? '' : 's'} on these devices {posture.excepted === 1 ? 'is' : 'are'} excepted: counted apart, neither passed nor failed, and each still shows its real status.</li>}
      </ul>
    </div>
  );
}

/** Download an export as CSV or JSON. The server records every export in the audit log before it sends it, and refuses one it cannot record. */
export function ExportButtons({ path, params, disabled, testId }: { path: string; params: Record<string, string>; disabled?: boolean; testId: string }) {
  const { toast } = useToast();
  const [busy, setBusy] = React.useState<null | 'csv' | 'json'>(null);
  async function run(format: 'csv' | 'json') {
    setBusy(format);
    try {
      const r = await api.get(path, { params: { ...params, format }, responseType: 'blob' });
      const name = /filename="([^"]+)"/.exec(String(r.headers['content-disposition'] ?? ''))?.[1] ?? `export.${format}`;
      const rows = Number(r.headers['x-rows'] ?? 0);
      const url = URL.createObjectURL(r.data as Blob);
      const a = document.createElement('a');
      a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({ title: `Exported ${rows} row${rows === 1 ? '' : 's'}`, description: 'The export is recorded in the audit log.' });
    } catch (e) {
      toast({ title: 'Export refused', description: await refusalMessage(e, 'The export failed.'), variant: 'destructive' });
    } finally {
      setBusy(null);
    }
  }
  return (
    <div className="flex flex-wrap items-center gap-2" data-testid={testId}>
      {(['csv', 'json'] as const).map((f) => (
        <Button key={f} variant="outline" size="sm" className="h-9" onClick={() => run(f)} disabled={!!busy || disabled}
          title={`Download as ${f.toUpperCase()}. Recorded in the audit log.`}>
          {busy === f ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : <Download className="h-4 w-4 mr-1.5" />}Export {f.toUpperCase()}
        </Button>
      ))}
    </div>
  );
}

/**
 * Download the Security & Compliance report for this level as a PDF (0.131,
 * sec.reports). The server reads it through the Center's own scope, prints
 * the MSP branding a Platform Admin set, and records the export in the
 * audit log before it sends it.
 */
export function PdfReportButton({ params, testId }: { params: Record<string, string>; testId: string }) {
  const { toast } = useToast();
  const [busy, setBusy] = React.useState(false);
  async function run() {
    setBusy(true);
    try {
      const r = await api.get('/security/compliance/report/pdf', { params, responseType: 'blob' });
      const name = /filename="([^"]+)"/.exec(String(r.headers['content-disposition'] ?? ''))?.[1] ?? 'security-summary.pdf';
      const rows = Number(r.headers['x-rows'] ?? 0);
      const url = URL.createObjectURL(r.data as Blob);
      const a = document.createElement('a');
      a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({ title: `Report downloaded (${rows} device${rows === 1 ? '' : 's'})`, description: 'The export is recorded in the audit log.' });
    } catch (e) {
      toast({ title: 'Report refused', description: await refusalMessage(e, 'The report could not be made.'), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  }
  return (
    <Button variant="outline" size="sm" className="h-9" onClick={run} disabled={busy} data-testid={testId} title="Download this view as a PDF report. Recorded in the audit log.">
      {busy ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : <FileText className="h-4 w-4 mr-1.5" />}Download PDF
    </Button>
  );
}

/**
 * "Schedule this export" (0.138, sec.reports-export-schedule-link, §130):
 * Reports → Scheduled reports with this view's filters and a format filled
 * in. It only links: the schedule page fills its form from the address bar
 * and saves nothing until its own Create, which asks the server as always.
 *
 * Drawn only on the server's word (mayScheduleExport): the view's own read
 * succeeded, and GET /reports/schedules for that business, the read the
 * schedule page makes itself (same query key), said `may.create`. The
 * browser's role check only spares people who are not owners that read.
 */
export function ScheduleExportLink({ report, view, viewLoaded, format, label = 'Schedule this export', testId }: {
  report: ScheduleLinkReport; view: CenterView; viewLoaded: boolean; format?: string | null; label?: string; testId: string;
}) {
  const { isPlatformAdmin, businessId: own } = usePermissions();
  const mayOwn = useMayOwnSchedules();
  const businessId = view.customerId || (isPlatformAdmin ? null : own);
  // 0.150 (§142): a tenant's level, a Platform Admin's, for the reports that read one; the server says whether.
  const tenantId = !businessId && isPlatformAdmin && view.tenantId && isTenantLinkReport(report) ? view.tenantId : null;
  const atTenantOnly = !businessId && !!view.tenantId && !tenantId;
  const schedules = useQuery<{ may?: { create?: boolean } }>({
    queryKey: ['report-schedules', businessId, tenantId],
    queryFn: () => reportSchedulesApi.list(businessId, tenantId).then((r) => r.data.data),
    enabled: mayOwn && viewLoaded && !atTenantOnly,
    retry: false,
    staleTime: 60_000,
  });
  if (atTenantOnly || !mayScheduleExport(viewLoaded, schedules.data)) return null;
  return (
    <Button asChild variant="outline" size="sm" className="h-9">
      <Link href={exportScheduleHref(report, { ...view, customerId: businessId, tenantId }, format)} data-testid={testId}
        title="Email this every week or month, with these filters. Opens Reports → Scheduled reports with the form filled in; nothing is saved until you create it.">
        <CalendarClock className="h-4 w-4 mr-1.5" />{label}
      </Link>
    </Button>
  );
}

export function Pager({ page, pageSize, total, onPage, label }: { page: number; pageSize: number; total: number; onPage: (p: number) => void; label: string }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  if (total <= pageSize) return <p className="text-xs text-muted-foreground">{total} {label}</p>;
  return (
    <nav className="flex flex-wrap items-center gap-2 text-sm" aria-label={`${label} pages`}>
      <Button variant="outline" size="sm" onClick={() => onPage(page - 1)} disabled={page <= 1}>Previous</Button>
      <span className="tabular-nums text-muted-foreground">Page {page} of {pages} ({total} {label})</span>
      <Button variant="outline" size="sm" onClick={() => onPage(page + 1)} disabled={page >= pages}>Next</Button>
    </nav>
  );
}
