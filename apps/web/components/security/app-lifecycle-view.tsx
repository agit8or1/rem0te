'use client';

/**
 * The Vulnerabilities page's "End of support" view (0.242,
 * sec.app-lifecycle, §238): installed applications past or within the
 * window of their vendor's end-of-support date across the visible devices,
 * by product line or by device, read-only, from GET
 * /security/compliance/application-lifecycle (security:view, the Center's
 * scope()).
 *
 * Every line links to its vendor's page and says when it was checked. Kept
 * apart from the CVE views: end of support is not a vulnerability finding.
 * Unknown and Not assessed are counted with their reasons, so an empty list
 * never reads as "everything is supported". The whole table is listed under
 * "What the table covers" so a reader can see what is and is not assessed.
 *
 * 0.251 (sec.app-lifecycle-exports, §252): each grouping exports as CSV or
 * JSON (the same filters and scope as the view, never the page; audited,
 * refused above the row cap, never cut; Unknown kept Unknown), and
 * "Schedule this export" fills Reports → Scheduled reports with it, drawn
 * only on the server's word.
 */
import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api-client';
import { StatusBadge } from '@/components/common/status-badge';
import { Empty, Refused, Table } from '@/components/reports/report-kit';
import { ExportButtons, Pager, ScheduleExportLink } from '@/components/security/compliance-kit';
import { cn } from '@/lib/utils';
import { DEVICE_LIFECYCLE_ORDER, DEVICE_LIFECYCLE_TONE, DEVICE_LIFECYCLE_WORD, LIFECYCLE_TONE, type DeviceLifecycleState, type LifecycleList } from '@/lib/app-lifecycle';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;

export function AppLifecycleView({ base }: { base: Record<string, string> }) {
  const [by, setBy] = React.useState<'products' | 'devices'>('products');
  const [state, setState] = React.useState<DeviceLifecycleState | ''>('');
  const [page, setPage] = React.useState(1);
  const params: Record<string, string | number> = { ...base, view: by, page, pageSize: 50, ...(by === 'devices' && state ? { state } : {}) };
  // The export reads the same view, every row: the business, site, tenant and (devices) state, never the page.
  const exportParams: Record<string, string> = { ...base, ...(by === 'devices' && state ? { state } : {}) };
  const report = by === 'products' ? 'security-app-lifecycle' : 'security-app-lifecycle-devices';
  const q = useQuery({
    queryKey: ['vulnerabilities', 'app-lifecycle', params],
    queryFn: () => api.get('/security/compliance/application-lifecycle', { params }).then((r) => r.data?.data as LifecycleList),
    placeholderData: keepPreviousData, retry,
  });
  const d = q.data;
  const s = d?.summary;
  return (
    <section className="space-y-3" data-testid="app-lifecycle">
      <div className="flex flex-wrap items-end gap-3">
        <div role="group" aria-label="Group by" className="flex gap-1">
          {([['products', 'By product'], ['devices', 'By device']] as const).map(([k, l]) => (
            <button key={k} type="button" aria-pressed={by === k} onClick={() => { setBy(k); setPage(1); }}
              className={cn('h-9 rounded-md border px-3 text-sm', by === k ? 'border-primary bg-primary/10' : 'bg-background hover:bg-muted')}>{l}</button>
          ))}
        </div>
        {by === 'devices' && (
          <label className="flex flex-col gap-1 text-xs text-muted-foreground">
            State
            <select className={cn(selectClass, 'w-[220px]')} value={state} onChange={(e) => { setState(e.target.value as DeviceLifecycleState | ''); setPage(1); }} data-testid="app-lifecycle-state">
              <option value="">Every state</option>
              {DEVICE_LIFECYCLE_ORDER.map((k) => <option key={k} value={k}>{DEVICE_LIFECYCLE_WORD[k]}</option>)}
            </select>
          </label>
        )}
        <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
          <ExportButtons path={by === 'products' ? '/security/compliance/application-lifecycle/export' : '/security/compliance/application-lifecycle/devices/export'}
            params={exportParams} disabled={!q.data?.summary?.devices} testId={by === 'products' ? 'app-lifecycle-export' : 'app-lifecycle-devices-export'} />
          <ScheduleExportLink report={report} view={exportParams} viewLoaded={q.isSuccess} testId={by === 'products' ? 'app-lifecycle-schedule' : 'app-lifecycle-devices-schedule'} />
        </div>
      </div>
      {q.error ? <Refused error={q.error} /> : null}
      {!d && !q.error && <p className="text-sm text-muted-foreground">Loading…</p>}
      {d && s && (
        <>
          <ul className="flex flex-wrap gap-2 text-sm" aria-label="Devices by application end of support" data-testid="app-lifecycle-summary">
            <li><StatusBadge tone="critical" label={`Past end of support: ${s.ended}`} /></li>
            <li><StatusBadge tone="warning" label={`Ending within ${d.soonDays} days: ${s.ending}`} /></li>
            <li><StatusBadge tone="info" label={`None found: ${s.noneFound}`} /></li>
            <li><StatusBadge tone="unknown" label={`Unknown: ${s.unknown}`} /></li>
            <li><StatusBadge tone="neutral" label={`Not assessed: ${s.notAssessed}`} /></li>
          </ul>
          <p className="text-xs text-muted-foreground" data-testid="app-lifecycle-statement">{d.statement}</p>
          {d.total === 0 ? (
            <Empty>{by === 'products'
              ? 'No recognised application is past or near its end of support. Programs the table does not cover are not assessed: see the Unknown and Not assessed counts above and the table below.'
              : 'No devices match.'}</Empty>
          ) : (
            <>
              <Pager page={d.page} pageSize={d.pageSize} total={d.total} onPage={setPage} label={by === 'products' ? 'product lines' : 'devices'} />
              {by === 'products' && d.products && (
                <Table
                  head={['Product line', 'State', 'End of support', 'Devices', 'As installed', 'Source']}
                  empty="No product lines."
                  rows={d.products.map((p) => [
                    <span key="l" className="font-medium" data-testid="app-lifecycle-product" data-product={p.productId} data-line={p.line}>{p.label}</span>,
                    <StatusBadge key="s" tone={LIFECYCLE_TONE[p.state]} label={p.stateLabel} />,
                    p.endsOnText,
                    p.devices,
                    <span key="n" className="whitespace-normal text-xs text-muted-foreground">{p.names.join(' · ')}</span>,
                    <span key="src" className="text-xs"><a href={p.source} target="_blank" rel="noopener noreferrer" className="underline">Vendor page</a> <span className="text-muted-foreground">(checked {p.checked})</span></span>,
                  ])}
                />
              )}
              {by === 'devices' && d.devices && (
                <Table
                  head={['Device', 'Customer · site', 'State', 'Recognised', 'Past or near end']}
                  empty="No devices."
                  rows={d.devices.map((r) => [
                    <Link key="d" href={`/endpoints/${r.device.id}?tab=security`} className="font-medium hover:underline">{r.device.name}</Link>,
                    [r.customer?.name, r.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                    <span key="s" data-testid="app-lifecycle-device-state" data-state={r.state}>
                      <StatusBadge tone={DEVICE_LIFECYCLE_TONE[r.state]} label={r.stateLabel} />
                      {r.reasonLabel && <span className="block whitespace-normal text-xs text-muted-foreground">{r.reasonLabel}</span>}
                    </span>,
                    `${r.recognised} of ${r.programs}`,
                    <span key="w" className="whitespace-normal text-xs">{r.worst.length ? r.worst.map((w) => `${w.label} (${w.state === 'ended' ? 'ended' : 'ends'} ${w.endsOnText})`).join('; ') : '—'}</span>,
                  ])}
                />
              )}
            </>
          )}
          <details className="rounded-md border p-3 text-sm" data-testid="app-lifecycle-catalog">
            <summary className="cursor-pointer font-medium">What the table covers (checked {d.tableReviewed})</summary>
            <p className="mt-2 text-xs text-muted-foreground">Windows installs only. Anything not listed here is not assessed. Adobe Acrobat and Reader, Java, Microsoft 365 Apps and 7-Zip are not in the table: their vendors publish no per-version date this table could take as written.</p>
            <ul className="mt-2 space-y-2">
              {d.catalog.map((p) => (
                <li key={p.id}>
                  <span className="font-medium">{p.vendor} {p.product}</span>{' '}
                  <a href={p.source} target="_blank" rel="noopener noreferrer" className="text-xs underline">source</a>
                  <span className="block text-xs text-muted-foreground">{p.lines.map((l) => `${l.label}: ${l.endsOnText}`).join(' · ')}</span>
                </li>
              ))}
            </ul>
          </details>
        </>
      )}
    </section>
  );
}
