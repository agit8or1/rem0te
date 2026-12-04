'use client';

/**
 * Vulnerabilities (0.125, sec.vulnerabilities, §118; docs/vulnerabilities.md):
 * the CVEs that updates Windows Update still offers the visible computers
 * name, ranked, and the computers by exposure, with JSON and CSV exports the
 * server audits.
 *
 * Display only. A computer is exposed to a CVE when a pending update names
 * it; that is all this page claims. A computer with no recent scan, or an
 * agent older than 0.118, is Unknown and is never shown as not exposed. The
 * KEV and EPSS feeds are off until a Platform Admin switches one on (D2):
 * with both off the page works from Windows Update alone and says so in one
 * line. The route checks security:view and the visibility rule itself.
 */
import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Definition, Empty, Refused, Table, ago } from '@/components/reports/report-kit';
import { ExportButtons, Pager } from '@/components/security/compliance-kit';
import { cn } from '@/lib/utils';
import type { Child } from '@/lib/security-compliance';
import { cveLinks } from '@/lib/patch-references';
import {
  FEED_TONE, STATE_LABEL, STATE_TONE, epssText, feedAge, feedsLine,
  type CveDetail, type DeviceState, type DevicesPage, type VulnList,
} from '@/lib/vulnerabilities';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;
const STATES: DeviceState[] = ['exposed', 'unknown', 'none_reported', 'not_applicable'];

export default function VulnerabilitiesPage() {
  const { can, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW);
  const [view, setView] = React.useState<'cves' | 'devices'>('cves');
  const [customerId, setCustomerId] = React.useState('');
  const [kevOnly, setKevOnly] = React.useState(false);
  const [state, setState] = React.useState<DeviceState | ''>('');
  const [page, setPage] = React.useState(1);
  const [selected, setSelected] = React.useState<string | null>(null);
  const base: Record<string, string> = { ...(customerId ? { customerId } : {}) };
  const cveParams: Record<string, string> = { ...base, ...(kevOnly ? { kev: 'only' } : {}) };
  const devParams: Record<string, string> = { ...base, ...(state ? { state } : {}) };

  const list = useQuery({
    queryKey: ['vulnerabilities', 'cves', cveParams, page],
    queryFn: () => api.get('/security/compliance/vulnerabilities', { params: { ...cveParams, page, pageSize: 50 } }).then((r) => r.data?.data as VulnList),
    enabled: allowed, placeholderData: keepPreviousData, retry,
  });
  const devices = useQuery({
    queryKey: ['vulnerabilities', 'devices', devParams, page],
    queryFn: () => api.get('/security/compliance/vulnerabilities/devices', { params: { ...devParams, page, pageSize: 50 } }).then((r) => r.data?.data as DevicesPage),
    enabled: allowed && view === 'devices', placeholderData: keepPreviousData, retry,
  });
  const detail = useQuery({
    queryKey: ['vulnerabilities', 'cve', selected, base],
    queryFn: () => api.get(`/security/compliance/vulnerabilities/cve/${encodeURIComponent(selected!)}`, { params: base }).then((r) => r.data?.data as CveDetail),
    enabled: allowed && !!selected, retry,
  });
  const customers = useQuery({
    queryKey: ['security-compliance', 'customers'],
    queryFn: () => api.get('/security/compliance/customers').then((r) => r.data?.data?.customers as Child[]),
    enabled: allowed && isPlatformAdmin, retry,
  });
  const d = list.data;
  const kevOn = !!d?.feeds.find((f) => f.feed === 'kev')?.enabled;
  const reset = () => { setPage(1); setSelected(null); };

  return (
    <div className="p-6 space-y-6" data-testid="vulnerabilities-page">
      <PageHeader
        title="Vulnerabilities"
        description="The CVEs named by updates Windows Update still offers your devices, and which devices they are on."
        actions={(
          <div className="flex flex-wrap gap-2">
            <Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance">Security & Compliance</Link></Button>
          </div>
        )}
      />
      {!allowed ? (
        <Refused error={{ response: { status: 403, data: { message: 'Vulnerabilities need the See the Security & Compliance Center permission.' } } }} />
      ) : (
        <>
          {d && (
            <p className="text-sm text-muted-foreground" data-testid="vulnerability-feeds-line">
              {feedsLine(d.feeds)}
              {d.feeds.some((f) => f.state === 'stale') && <> <StatusBadge tone="warning" label="Feed data is stale" className="ml-1" /></>}
              {isPlatformAdmin && <> <Link href="/settings/security/vulnerability-feeds" className="underline">Feed settings</Link></>}
            </p>
          )}
          <div className="flex flex-wrap items-end gap-3" data-testid="vulnerabilities-filters">
            <div role="group" aria-label="Show" className="flex gap-1">
              {([['cves', 'By CVE'], ['devices', 'By device']] as const).map(([k, l]) => (
                <button key={k} type="button" aria-pressed={view === k} onClick={() => { setView(k); reset(); }}
                  className={cn('h-9 rounded-md border px-3 text-sm', view === k ? 'border-primary bg-primary/10' : 'bg-background hover:bg-muted')}>{l}</button>
              ))}
            </div>
            {isPlatformAdmin && (
              <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                Customer
                <select className={cn(selectClass, 'w-[200px]')} value={customerId} onChange={(e) => { setCustomerId(e.target.value); reset(); }}>
                  <option value="">All customers</option>
                  {(customers.data ?? []).filter((c) => c.ref).map((c) => <option key={c.ref!.id} value={c.ref!.id}>{c.ref!.name}</option>)}
                </select>
              </label>
            )}
            {view === 'cves' && kevOn && (
              <label className="flex h-9 items-center gap-2 text-sm">
                <input type="checkbox" checked={kevOnly} onChange={(e) => { setKevOnly(e.target.checked); reset(); }} />Known exploited (KEV) only
              </label>
            )}
            {view === 'devices' && (
              <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                Exposure
                <select className={cn(selectClass, 'w-[170px]')} value={state} onChange={(e) => { setState(e.target.value as DeviceState | ''); reset(); }}>
                  <option value="">Any</option>
                  {STATES.map((s) => <option key={s} value={s}>{STATE_LABEL[s]}</option>)}
                </select>
              </label>
            )}
            <div className="sm:ml-auto">
              {view === 'cves'
                ? <ExportButtons path="/security/compliance/vulnerabilities/export" params={cveParams} disabled={!d?.total} testId="vulnerabilities-export" />
                : <ExportButtons path="/security/compliance/vulnerabilities/devices/export" params={devParams} disabled={!devices.data?.total} testId="vulnerable-devices-export" />}
            </div>
          </div>

          {list.error ? <Refused error={list.error} /> : null}
          {list.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && (
            <>
              <ul className="flex flex-wrap gap-2" aria-label="Devices by exposure" data-testid="vulnerabilities-summary">
                {([['exposed', d.summary.exposed], ['unknown', d.summary.unknown], ['none_reported', d.summary.noneReported], ['not_applicable', d.summary.notApplicable]] as const).map(([s, n]) => (
                  <li key={s} data-state={s} data-count={n}>
                    <button type="button" onClick={() => { setView('devices'); setState(s); reset(); }}
                      className="rounded-md border bg-background px-3 py-1.5 text-sm hover:bg-muted">
                      <StatusBadge tone={STATE_TONE[s]} label={STATE_LABEL[s]} /> <span className="tabular-nums font-semibold">{n}</span>
                    </button>
                  </li>
                ))}
              </ul>
              <Definition>
                <p>{d.statement}</p>
                <p>
                  Unknown: {d.summary.unknownBy.stale_scan} with a scan older than 36 hours, {d.summary.unknownBy.no_scan} never scanned,
                  {' '}{d.summary.unknownBy.agent_too_old} with an agent older than 0.118, {d.summary.unknownBy.agent_version_unknown} with no agent version.
                  A stale scan&apos;s CVEs are listed as unconfirmed, never as exposed. Not assessed is every device that is not Windows.
                </p>
              </Definition>
            </>
          )}

          {view === 'cves' && d && (
            d.total === 0 ? (
              <Empty>{kevOnly ? 'No CVE in the KEV catalogue is named by a pending update.' : 'No pending update on these devices names a CVE. Devices counted as Unknown above are not covered by this.'}</Empty>
            ) : (
              <>
                <Pager page={d.page} pageSize={d.pageSize} total={d.total} onPage={(p) => { setPage(p); setSelected(null); }} label="CVEs" />
                <Table
                  head={['CVE', 'Exposed', 'Unconfirmed', 'Known exploited', 'EPSS', 'Updates']}
                  empty="No CVEs."
                  rows={d.cves.map((c) => [
                    <button key="c" type="button" className="font-mono font-medium underline-offset-2 hover:underline" data-testid="vulnerability-cve" aria-expanded={selected === c.cve}
                      onClick={() => setSelected(selected === c.cve ? null : c.cve)}>{c.cve}</button>,
                    <span key="e" data-testid="vulnerability-exposed">{c.exposed}</span>,
                    c.unconfirmed,
                    c.kev ? <StatusBadge key="k" tone="critical" label={`KEV${c.kev.ransomware ? ', ransomware' : ''}`} data-testid="vulnerability-kev" /> : <span key="k" className="text-muted-foreground">{kevOn ? 'No' : '—'}</span>,
                    epssText(c.epss),
                    <span key="u" className="font-mono text-xs">{c.kbs.join(' ') || '—'}</span>,
                  ])}
                />
              </>
            )
          )}

          {view === 'cves' && selected && (
            <section aria-labelledby="cve-detail" className="space-y-2 rounded-md border p-4" data-testid="vulnerability-detail">
              <h2 id="cve-detail" className="text-base font-semibold font-mono">{selected}</h2>
              {detail.error ? <Refused error={detail.error} /> : null}
              {detail.data && (
                <>
                  <p className="text-sm text-muted-foreground">
                    {detail.data.kev ? `In the CISA KEV catalogue since ${detail.data.kev.dateAdded}${detail.data.kev.dueDate ? ` (federal due date ${detail.data.kev.dueDate})` : ''}${detail.data.kev.ransomware ? '; known to be used in ransomware campaigns' : ''}. ` : ''}
                    {detail.data.epss ? `EPSS ${epssText(detail.data.epss)}${detail.data.epss.scoreDate ? ` on ${detail.data.epss.scoreDate}` : ''}. ` : ''}
                    {detail.data.exposedTotal} device{detail.data.exposedTotal === 1 ? '' : 's'} exposed; {detail.data.unconfirmedTotal} unconfirmed; {detail.data.unknown} unknown (not covered).
                    {cveLinks(detail.data.cve).map((l) => <React.Fragment key={l.href}>{' '}<a href={l.href} target="_blank" rel="noopener noreferrer" className="underline">{l.label}</a></React.Fragment>)}
                  </p>
                  <Table
                    head={['Device', 'Customer · site', 'Exposure', 'Updates that fix it', 'Last scan']}
                    empty="No device you can see reports this CVE."
                    rows={[...detail.data.exposed, ...detail.data.unconfirmed].map((x) => [
                      <Link key="d" href={`/endpoints/${x.device.id}?tab=security`} className="font-medium hover:underline">{x.device.name}</Link>,
                      [x.customer?.name, x.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                      <StatusBadge key="s" tone={x.state === 'exposed' ? 'critical' : 'unknown'} label={x.state === 'exposed' ? 'Exposed' : 'Unconfirmed (stale scan)'} />,
                      <span key="u" className="block text-left text-xs">{x.updates.map((u) => u.kb ?? u.title).join(', ')}</span>,
                      x.scannedAt ? ago(x.scannedAt) : 'never',
                    ])}
                  />
                </>
              )}
            </section>
          )}

          {view === 'devices' && (
            devices.error ? <Refused error={devices.error} />
              : !devices.data ? <p className="text-sm text-muted-foreground">Loading…</p>
                : devices.data.total === 0 ? <Empty>No devices match.</Empty> : (
                  <>
                    <Pager page={devices.data.page} pageSize={devices.data.pageSize} total={devices.data.total} onPage={setPage} label="devices" />
                    <Table
                      head={['Device', 'Customer · site', 'Exposure', 'CVEs', 'Known exploited', 'Highest EPSS', 'Last scan']}
                      empty="No devices."
                      rows={devices.data.devices.map((r) => [
                        <Link key="d" href={`/endpoints/${r.device.id}?tab=security`} className="font-medium hover:underline">{r.device.name}</Link>,
                        [r.customer?.name, r.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                        <span key="s" data-testid="vulnerable-device-state" data-state={r.state}>
                          <StatusBadge tone={STATE_TONE[r.state]} label={r.stateLabel} />
                          {r.reasonLabel && <span className="block whitespace-normal text-xs text-muted-foreground">{r.reasonLabel}</span>}
                        </span>,
                        r.state === 'exposed' ? r.cves : r.unconfirmed ? `${r.unconfirmed} unconfirmed` : '—',
                        r.state === 'exposed' ? r.kev : '—',
                        r.topEpss === null ? '—' : r.topEpss.toFixed(2),
                        r.scannedAt ? ago(r.scannedAt) : 'never',
                      ])}
                    />
                  </>
                )
          )}
          {d && d.feeds.some((f) => f.enabled) && (
            <ul className="flex flex-wrap gap-2 text-xs text-muted-foreground" aria-label="Feeds">
              {d.feeds.filter((f) => f.enabled).map((f) => (
                <li key={f.feed}><StatusBadge tone={FEED_TONE[f.state]} label={`${f.label}: ${f.stateLabel}`} /> {feedAge(f)}</li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}
