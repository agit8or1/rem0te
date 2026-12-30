'use client';

import { Suspense, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'next/navigation';
import { linuxOverviewApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { PermissionChecking } from '@/components/reports/report-kit';
import { Button } from '@/components/ui/button';
import { ScrollRegion } from '@/components/common/scroll-region';
import { formatDate } from '@/lib/utils';

/**
 * The Linux patching report's print view (0.277, §283, roadmap
 * `pm.linux-compliance-report`): the same rows as the CSV export, scoped like
 * the device list, read once with purpose=print, which the server records in
 * the audit log (REPORT_EXPORTED, format print) before it answers. Unknown
 * is written as "Not known", never left blank or shown as compliant.
 */
interface Row {
  customer: string; site: string | null; device: string; distribution: string | null; packageManager: string | null; kernelRunning: string | null; kernelNewest: string | null;
  lastScan: string | null; source: string | null; compliance: string; reasons: string; updates: number; securityUpdates: number; securityUnknown: number;
  rebootRequired: boolean | null; rebootRequiredSince: string | null; proxmox: string | null;
}
interface Report { generatedAt: string; scope: string; rows: Row[]; statement: string }

const yn = (b: boolean | null) => (b === null ? 'Not known' : b ? 'Yes' : 'No');

// useSearchParams needs a Suspense boundary under the App Router.
export default function LinuxReportPrintPage() {
  return (
    <Suspense fallback={<div className="p-6 text-sm text-muted-foreground">Loading…</div>}>
      <LinuxReportPrint />
    </Suspense>
  );
}

function LinuxReportPrint() {
  const { can, isLoading } = usePermissions();
  const q = useSearchParams();
  const businessId = q.get('businessId') ?? undefined;
  const [data, setData] = useState<Report | null>(null);
  const [error, setError] = useState<string | null>(null);
  const allowed = can(CAP.COMPUTERS_VIEW);
  // One read per visit: each read is an audited export, so a re-render or a permissions refresh never asks again.
  const asked = useRef<string | null>(null);
  useEffect(() => {
    if (!allowed || asked.current === (businessId ?? '')) return;
    asked.current = businessId ?? '';
    linuxOverviewApi.printReport(businessId).then((r) => setData(r.data.data as Report))
      .catch((e: { response?: { data?: { message?: string } } }) => setError(e?.response?.data?.message ?? 'The report could not be read.'));
  }, [allowed, businessId]);
  if (!allowed) return permissionGate(isLoading, false) === 'checking' ? <div className="p-6"><PermissionChecking /></div> : <div className="p-6 text-sm text-muted-foreground">You need View devices to see the Linux report.</div>;
  return (
    <div className="p-4 md:p-6 space-y-3 text-sm print:p-0" data-testid="linux-report-print">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-lg font-semibold">Linux patching report</h1>
        <Button size="sm" variant="outline" className="print:hidden" onClick={() => window.print()} disabled={!data}>Print</Button>
      </div>
      {error && <p role="alert">{error}</p>}
      {data && (
        <>
          <p className="text-xs">{data.scope}. Generated {formatDate(data.generatedAt)}. {data.rows.length} device(s). This view is recorded in the audit log.</p>
          <p className="text-xs">{data.statement}</p>
          <ScrollRegion label="Linux patching report" className="relative overflow-x-auto print:overflow-visible">
            <table className="w-full text-left text-xs" data-testid="linux-report-table">
              <thead>
                <tr className="border-b">
                  <th className="py-1 pr-2 font-medium">Customer</th><th className="py-1 pr-2 font-medium">Device</th><th className="py-1 pr-2 font-medium">Distribution</th>
                  <th className="py-1 pr-2 font-medium">Kernel</th><th className="py-1 pr-2 font-medium">Last scan</th><th className="py-1 pr-2 font-medium">Compliance</th>
                  <th className="py-1 pr-2 font-medium">Updates (security, not known)</th><th className="py-1 pr-2 font-medium">Reboot required</th><th className="py-1 font-medium">Proxmox VE</th>
                </tr>
              </thead>
              <tbody>
                {data.rows.map((r, i) => (
                  <tr key={i} className="border-b align-top break-inside-avoid" data-testid="linux-report-row">
                    <td className="py-1 pr-2">{r.customer}{r.site ? <div>{r.site}</div> : null}</td>
                    <td className="py-1 pr-2">{r.device}</td>
                    <td className="py-1 pr-2">{r.distribution ?? 'Not known'}{r.packageManager ? <div>{r.packageManager}</div> : null}</td>
                    <td className="py-1 pr-2">{r.kernelRunning ?? 'Not known'}{r.kernelNewest && r.kernelNewest !== r.kernelRunning ? <div>newest installed {r.kernelNewest}</div> : null}</td>
                    <td className="py-1 pr-2">{r.lastScan ? formatDate(r.lastScan) : 'Never'}{r.source ? <div>{r.source === 'worker_signed' ? 'signed worker scan' : 'read-only agent'}</div> : null}</td>
                    <td className="py-1 pr-2">{r.compliance}{r.reasons ? <div>{r.reasons}</div> : null}</td>
                    <td className="py-1 pr-2">{r.updates} ({r.securityUpdates}, {r.securityUnknown})</td>
                    <td className="py-1 pr-2">{yn(r.rebootRequired)}{r.rebootRequiredSince ? <div>since {formatDate(r.rebootRequiredSince)}</div> : null}</td>
                    <td className="py-1">{r.proxmox ?? ''}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        </>
      )}
    </div>
  );
}
