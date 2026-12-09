'use client';

/**
 * The Vulnerabilities page's third-party view (0.148, sec.vuln-third-party,
 * §140): possible CVEs for third-party applications across the visible
 * devices, by product or by device, read-only, from GET
 * /security/compliance/third-party-vulnerabilities (security:view, the
 * Center's scope()).
 *
 * Every match is labelled "possible" and kept apart from Windows Update's
 * exposure: nothing here is added to the page's exposed counts. Unknown is
 * counted with its reasons, so an empty list never reads as "nothing
 * vulnerable".
 *
 * 0.152 (sec.vuln-third-party-exports, §144): each grouping exports as CSV
 * or JSON (every row labelled "possible", audited, refused above the row
 * cap, never cut), and "Schedule this export" fills Reports → Scheduled
 * reports with it, drawn only on the server's word.
 *
 * 0.157 (sec.vuln-third-party-backports, §149): one line about the
 * distribution advisory feed, and the products a Linux distribution fixed in
 * the installed version under "Fixed by the distribution", each CVE with its
 * advisory. They are never counted as possible on those devices.
 */
import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api-client';
import { StatusBadge } from '@/components/common/status-badge';
import { Empty, Refused, Table } from '@/components/reports/report-kit';
import { ExportButtons, Pager, ScheduleExportLink } from '@/components/security/compliance-kit';
import { cn } from '@/lib/utils';
import { feedAge } from '@/lib/vulnerabilities';
import { APP_STATE_ORDER, APP_STATE_TONE, APP_STATE_WORD, cveCountText, distroCvesText, distroLine, productText, type AppState, type ThirdPartyList } from '@/lib/vuln-third-party';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;

export function ThirdPartyView({ base, isPlatformAdmin }: { base: Record<string, string>; isPlatformAdmin: boolean }) {
  const [by, setBy] = React.useState<'products' | 'devices'>('products');
  const [state, setState] = React.useState<AppState | ''>('');
  const [page, setPage] = React.useState(1);
  const params: Record<string, string | number> = { ...base, view: by, page, pageSize: 50, ...(by === 'devices' && state ? { state } : {}) };
  // The export reads the same view, every row: the business, site and (devices) state, never the page.
  const exportParams: Record<string, string> = { ...base, ...(by === 'devices' && state ? { state } : {}) };
  const report = by === 'products' ? 'security-third-party' : 'security-third-party-devices';
  const q = useQuery({
    queryKey: ['vulnerabilities', 'third-party', params],
    queryFn: () => api.get('/security/compliance/third-party-vulnerabilities', { params }).then((r) => r.data?.data as ThirdPartyList),
    placeholderData: keepPreviousData, retry,
  });
  const d = q.data;
  const s = d?.summary;
  return (
    <section className="space-y-3" data-testid="third-party-vulnerabilities">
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
            <select className={cn(selectClass, 'w-[220px]')} value={state} onChange={(e) => { setState(e.target.value as AppState | ''); setPage(1); }} data-testid="third-party-state">
              <option value="">Every state</option>
              {APP_STATE_ORDER.map((k) => <option key={k} value={k}>{APP_STATE_WORD[k]}</option>)}
            </select>
          </label>
        )}
        <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
          <ExportButtons path={by === 'products' ? '/security/compliance/third-party-vulnerabilities/export' : '/security/compliance/third-party-vulnerabilities/devices/export'}
            params={exportParams} disabled={!q.data?.total} testId={by === 'products' ? 'third-party-export' : 'third-party-devices-export'} />
          <ScheduleExportLink report={report} view={exportParams} viewLoaded={q.isSuccess} testId={by === 'products' ? 'third-party-schedule' : 'third-party-devices-schedule'} />
        </div>
      </div>
      {q.error ? <Refused error={q.error} /> : null}
      {!d && !q.error && <p className="text-sm text-muted-foreground">Loading…</p>}
      {d && s && (
        <>
          <p className="text-sm" data-testid="third-party-feed">
            <StatusBadge tone={d.feed.enabled ? (d.feed.state === 'fresh' ? 'success' : 'warning') : 'neutral'} label={d.feed.enabled ? `Feed on · ${feedAge(d.feed)}` : 'Feed off'} />{' '}
            {!d.feed.enabled && <>The third-party application feed is off, so every device is Unknown here.{isPlatformAdmin && <> <Link href="/settings/security/vulnerability-feeds" className="underline">Feed settings</Link></>}</>}
          </p>
          <ul className="flex flex-wrap gap-2 text-sm" aria-label="Devices by third-party state" data-testid="third-party-summary">
            <li><StatusBadge tone="warning" label={`Possible matches: ${s.possible}`} /></li>
            <li><StatusBadge tone="unknown" label={`Unknown: ${s.unknown}`} /></li>
            <li><StatusBadge tone="info" label={`No possible match found: ${s.noneFound}`} /></li>
            <li><StatusBadge tone="neutral" label={`Not assessed: ${s.notAssessed}`} /></li>
          </ul>
          <p className="text-xs text-muted-foreground" data-testid="third-party-statement">{d.statement}</p>
          {d.distro && (
            <p className="text-sm" data-testid="third-party-distro" data-enabled={d.distro.feed.enabled ? 'yes' : 'no'}>
              <StatusBadge tone={d.distro.feed.enabled ? (d.distro.feed.state === 'fresh' ? 'success' : 'warning') : 'neutral'} label={d.distro.feed.enabled ? `Distribution advisories on · ${feedAge(d.distro.feed)}` : 'Distribution advisories off'} />{' '}
              {distroLine(d.distro)}
            </p>
          )}
          {by === 'products' && d.withdrawn && d.withdrawn.length > 0 && (
            <div className="space-y-2" data-testid="third-party-withdrawn">
              <h3 className="text-sm font-medium">Fixed by the distribution</h3>
              <p className="text-xs text-muted-foreground">The NVD lists these CVEs for the upstream version, but the Linux distribution&apos;s own advisory says the installed package is fixed (a backported fix). They are not counted as possible on these devices.</p>
              <Table
                head={['Program', 'Looked up as', 'Devices', 'Fixed CVEs (advisory)']}
                empty="None."
                rows={d.withdrawn.map((w) => [
                  <span key="n" className="font-medium" data-testid="third-party-withdrawn-product" data-product={w.product}>{w.names.join(' · ')}</span>,
                  <span key="l" className="text-xs text-muted-foreground">{productText(w)}</span>,
                  w.devices,
                  <span key="c" className="whitespace-normal">
                    <StatusBadge tone="info" label={`Fixed by the distribution: ${w.fixedCount}`} />
                    <span className="block font-mono text-xs">{distroCvesText(w.fixes)}{w.fixedCount > w.fixes.length ? ' …' : ''}</span>
                  </span>,
                ])}
              />
            </div>
          )}
          {d.total === 0 ? (
            <Empty>{by === 'products'
              ? 'No possible match to show. This is not a statement that nothing is vulnerable: see the Unknown count above.'
              : 'No devices match.'}</Empty>
          ) : (
            <>
              <Pager page={d.page} pageSize={d.pageSize} total={d.total} onPage={setPage} label={by === 'products' ? 'products' : 'devices'} />
              {by === 'products' && d.products && (
                <Table
                  head={['Program', 'Looked up as', 'Devices', 'Possible CVEs']}
                  empty="No products."
                  rows={d.products.map((p) => [
                    <span key="n" className="font-medium" data-testid="third-party-product" data-product={p.product}>{p.names.join(' · ')}</span>,
                    <span key="l" className="text-xs text-muted-foreground">{productText(p)}</span>,
                    p.devices,
                    <span key="c" className="whitespace-normal">
                      <StatusBadge tone="warning" label={`Possible: ${cveCountText(p.cveCount, p.truncated)}`} />
                      <span className="block font-mono text-xs">{p.cves.join(', ')}{p.cveCount > p.cves.length ? ' …' : ''}</span>
                    </span>,
                  ])}
                />
              )}
              {by === 'devices' && d.devices && (
                <Table
                  head={['Device', 'Customer · site', 'State', 'Products', 'Possible']}
                  empty="No devices."
                  rows={d.devices.map((r) => [
                    <Link key="d" href={`/endpoints/${r.device.id}?tab=security`} className="font-medium hover:underline">{r.device.name}</Link>,
                    [r.customer?.name, r.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                    <span key="s" data-testid="third-party-device-state" data-state={r.state}>
                      <StatusBadge tone={APP_STATE_TONE[r.state]} label={r.stateLabel} />
                      {r.reasonLabel && <span className="block whitespace-normal text-xs text-muted-foreground">{r.reasonLabel}</span>}
                    </span>,
                    r.products,
                    <span key="p">
                      {r.state === 'possible' ? r.possible : r.unconfirmed ? `${r.unconfirmed} unconfirmed` : '—'}
                      {r.fixedByDistribution ? <span className="block text-xs text-muted-foreground">{r.fixedByDistribution} fixed by the distribution</span> : null}
                    </span>,
                  ])}
                />
              )}
            </>
          )}
        </>
      )}
    </section>
  );
}
