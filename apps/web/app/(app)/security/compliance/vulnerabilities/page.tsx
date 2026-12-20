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
 *
 * 0.143 (§135): CVSS from the NVD and build matches against the Microsoft
 * Security Update Guide (each its own feed, off by default; a build match is
 * labelled as one and counted apart, never as exposed), accepted risks
 * (shown beside an exposure, never removing it from a count; granted only
 * where the server says canExcept) and the KEV exposure changes across
 * devices.
 *
 * 0.146 (§138, sec.reports-vulnerability-exports-schedule): beside each
 * export, "Schedule this export" (ScheduleExportLink, §130): Reports →
 * Scheduled reports with this view's customer, filter and format filled in,
 * drawn only when the view's own read succeeded and the server says this
 * person may create the schedule. The page reads its customer, KEV filter and
 * exposure state from the address bar once, so a scheduled mail's link opens
 * the same view.
 *
 * 0.148 (§140, sec.vuln-third-party): a "Third-party (possible)" view of
 * possible CVEs for third-party applications, from its own feed (off by
 * default). Labelled possible and kept apart: nothing in it is added to the
 * exposed counts above.
 *
 * 0.242 (§238, sec.app-lifecycle): an "End of support" view of installed
 * applications past or near their vendor's end-of-support date, from a
 * bundled, sourced table. Not a vulnerability finding: kept apart from the
 * CVE views and counted in none of them.
 */
import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useQuery, useQueryClient } from '@tanstack/react-query';
import { api } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Definition, Empty, PermissionChecking, Refused, Table, ago } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';
import { ExportButtons, Pager, ScheduleExportLink } from '@/components/security/compliance-kit';
import { cn } from '@/lib/utils';
import type { Child } from '@/lib/security-compliance';
import { cveLinks } from '@/lib/patch-references';
import {
  BUILD_TONE, FEED_TONE, STATE_LABEL, STATE_TONE, cvssText, epssText, feedAge, feedsLine, heldText,
  type CveDetail, type CveDevice, type DeviceState, type DevicesPage, type VulnList,
} from '@/lib/vulnerabilities';
import { VulnAcceptDialog, type ExceptableExposure } from '@/components/security/vuln-accept-dialog';
import { AcceptedRisksView, KevChangesView } from '@/components/security/vuln-views';
import { ThirdPartyView } from '@/components/security/vuln-third-party';
import { AppLifecycleView } from '@/components/security/app-lifecycle-view';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;
const STATES: DeviceState[] = ['exposed', 'unknown', 'none_reported', 'not_applicable'];

/** One query parameter of the address when `ok` accepts it, '' otherwise. */
function urlParam(search: string, name: string, ok: (v: string) => boolean): string {
  try { const v = new URLSearchParams(search).get(name); return v && ok(v) ? v : ''; } catch { return ''; /* no URL state */ }
}

export default function VulnerabilitiesPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const [accepting, setAccepting] = React.useState<ExceptableExposure | null>(null);
  const qc = useQueryClient();
  // 0.146: a view named in the address bar (a scheduled mail's link), read once after mount; unknown values are ignored.
  // 0.198.2: read without an effect, each value the address's until it is changed here.
  const search = useLocationSearch();
  const urlCustomer = useBrowserValue(() => urlParam(search, 'customerId', (c) => /^[A-Za-z0-9_-]{8,64}$/.test(c)), '');
  const urlKev = useBrowserValue(() => urlParam(search, 'kev', (k) => k === 'only') === 'only', false);
  const urlState = useBrowserValue(() => urlParam(search, 'state', (st) => (STATES as string[]).includes(st)) as DeviceState | '', '');
  const [viewSet, setView] = React.useState<'cves' | 'devices' | 'kev' | 'risks' | 'apps' | 'lifecycle' | null>(null);
  const view = viewSet ?? (urlState ? 'devices' : 'cves');
  const [customerSet, setCustomerId] = React.useState<string | null>(null);
  const customerId = customerSet ?? urlCustomer;
  const [kevSet, setKevOnly] = React.useState<boolean | null>(null);
  const kevOnly = kevSet ?? urlKev;
  const [stateSet, setState] = React.useState<DeviceState | '' | null>(null);
  const state = stateSet ?? urlState;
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
  const nvdOn = !!d?.feeds.find((f) => f.feed === 'nvd')?.enabled;
  const msrcOn = !!d?.feeds.find((f) => f.feed === 'msrc')?.enabled;
  const acceptButton = (x: CveDevice) => (x.exception
    ? <StatusBadge key="a" tone="info" label={heldText(x.exception)} data-testid="vulnerability-accepted" />
    : x.canExcept && x.source && detail.data
      ? (
        <Button key="a" size="sm" variant="outline" className="h-7 px-2 text-xs" data-testid="vulnerability-accept"
          onClick={() => setAccepting({ endpointId: x.device.id, device: x.device.name, cve: detail.data!.cve, source: x.source!, kev: detail.data!.kevStatus, canWiden: x.canWiden })}>
          Accept risk
        </Button>
      )
      : <span key="a" />);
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
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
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
            <div role="group" aria-label="Show" className="flex flex-wrap gap-1">
              {([['cves', 'By CVE'], ['devices', 'By device'], ['kev', 'KEV changes'], ['risks', 'Accepted risks'], ['apps', 'Third-party (possible)'], ['lifecycle', 'End of support']] as const).map(([k, l]) => (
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
            <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
              {view === 'kev' || view === 'risks' || view === 'apps' || view === 'lifecycle' ? null : view === 'cves'
                ? <ExportButtons path="/security/compliance/vulnerabilities/export" params={cveParams} disabled={!d?.total} testId="vulnerabilities-export" />
                : <ExportButtons path="/security/compliance/vulnerabilities/devices/export" params={devParams} disabled={!devices.data?.total} testId="vulnerable-devices-export" />}
              {/* 0.146 (§138): the schedule form, filled with this view; drawn only on the server's word. */}
              {view === 'cves' && <ScheduleExportLink report="security-vulnerabilities" view={cveParams} viewLoaded={list.isSuccess} testId="vulnerabilities-schedule" />}
              {view === 'devices' && <ScheduleExportLink report="security-vulnerable-devices" view={devParams} viewLoaded={devices.isSuccess} testId="vulnerable-devices-schedule" />}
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
                <p data-testid="vulnerabilities-builds">
                  {msrcOn
                    ? <>Build matches (the Microsoft Security Update Guide): {d.builds.matched} device{d.builds.matched === 1 ? '' : 's'} on a Windows build missing a fix, {d.builds.noMatch} with no missing fix found, {d.builds.unknown} unknown (an agent older than 0.143, no recent inventory, or a build the stored months do not list). A build match is counted apart, never as exposed by Windows Update.</>
                    : 'Windows builds are not matched against the Microsoft Security Update Guide: that feed is off, so every build is Unknown, never "no match".'}
                  {d.excepted > 0 && <> {d.excepted} exposure{d.excepted === 1 ? ' is' : 's are'} an accepted risk and still counted as exposed.</>}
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
                  head={['CVE', 'Exposed', 'Unconfirmed', 'Build matches', 'Known exploited', 'EPSS', 'CVSS', 'Updates']}
                  empty="No CVEs."
                  rows={d.cves.map((c) => [
                    <button key="c" type="button" className="font-mono font-medium underline-offset-2 hover:underline" data-testid="vulnerability-cve" aria-expanded={selected === c.cve}
                      onClick={() => setSelected(selected === c.cve ? null : c.cve)}>{c.cve}</button>,
                    <span key="e" data-testid="vulnerability-exposed">{c.exposed}{c.excepted ? <span className="block text-xs text-muted-foreground">{c.excepted} accepted</span> : null}</span>,
                    c.unconfirmed,
                    <span key="b" data-testid="vulnerability-build-matched">{msrcOn ? c.buildMatched : '—'}</span>,
                    c.kev ? <StatusBadge key="k" tone="critical" label={`KEV${c.kev.ransomware ? ', ransomware' : ''}`} data-testid="vulnerability-kev" /> : <span key="k" className="text-muted-foreground">{kevOn ? 'No' : '—'}</span>,
                    epssText(c.epss),
                    <span key="v" data-testid="vulnerability-cvss">{nvdOn ? cvssText(c.cvss) : '—'}</span>,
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
                    {detail.data.cvss ? `CVSS ${cvssText(detail.data.cvss)} from the NVD. ` : ''}
                    {detail.data.exposedTotal} device{detail.data.exposedTotal === 1 ? '' : 's'} exposed; {detail.data.unconfirmedTotal} unconfirmed; {detail.data.unknown} unknown (not covered).
                    {msrcOn ? ` ${detail.data.buildMatchedTotal} build match${detail.data.buildMatchedTotal === 1 ? '' : 'es'}; ${detail.data.buildUnknown} build${detail.data.buildUnknown === 1 ? '' : 's'} unknown.` : ''}
                    {cveLinks(detail.data.cve).map((l) => <React.Fragment key={l.href}>{' '}<a href={l.href} target="_blank" rel="noopener noreferrer" className="underline">{l.label}</a></React.Fragment>)}
                  </p>
                  <Table
                    head={['Device', 'Customer · site', 'Exposure', 'Updates that fix it', 'Last scan', 'Accepted risk']}
                    empty="No device you can see reports this CVE."
                    rows={[...detail.data.exposed, ...detail.data.unconfirmed].map((x) => [
                      <Link key="d" href={`/endpoints/${x.device.id}?tab=security`} className="font-medium hover:underline">{x.device.name}</Link>,
                      [x.customer?.name, x.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                      <StatusBadge key="s" tone={x.state === 'exposed' ? 'critical' : 'unknown'} label={x.state === 'exposed' ? 'Exposed' : 'Unconfirmed (stale scan)'} />,
                      <span key="u" className="block text-left text-xs">{x.updates.map((u) => u.kb ?? u.title).join(', ')}</span>,
                      x.scannedAt ? ago(x.scannedAt) : 'never',
                      acceptButton(x),
                    ])}
                  />
                  {detail.data.buildMatchedTotal > 0 && (
                    <>
                      <h3 className="pt-2 text-sm font-semibold">Build matches</h3>
                      <p className="text-xs text-muted-foreground">These devices run a Windows build below the one the Microsoft Security Update Guide says fixes this CVE. That is a build match, not a Windows Update report; it never changes the exposure above.</p>
                      <Table
                        head={['Device', 'Customer · site', 'Build', 'Fixed in', 'Accepted risk']}
                        empty="None."
                        rows={detail.data.buildMatched.map((x) => [
                          <Link key="d" href={`/endpoints/${x.device.id}?tab=security`} className="font-medium hover:underline">{x.device.name}</Link>,
                          [x.customer?.name, x.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                          <span key="b" className="font-mono text-xs" data-testid="vulnerability-build">{x.build.build}.{x.build.revision}</span>,
                          <span key="f" className="font-mono text-xs">{x.fix ? `${x.build.build}.${x.fix.fixedRevision}${x.fix.kb ? ` (${x.fix.kb})` : ''}` : '—'}</span>,
                          acceptButton(x),
                        ])}
                      />
                    </>
                  )}
                </>
              )}
            </section>
          )}
          {view === 'kev' && <KevChangesView base={base} />}
          {view === 'risks' && <AcceptedRisksView base={base} />}
          {view === 'apps' && <ThirdPartyView base={base} isPlatformAdmin={isPlatformAdmin} />}
          {view === 'lifecycle' && <AppLifecycleView base={base} />}
          <VulnAcceptDialog exposure={accepting} onClose={() => setAccepting(null)}
            onDone={() => { setAccepting(null); qc.invalidateQueries({ queryKey: ['vulnerabilities'] }); qc.invalidateQueries({ queryKey: ['vuln-exceptions'] }); }} />

          {view === 'devices' && (
            devices.error ? <Refused error={devices.error} />
              : !devices.data ? <p className="text-sm text-muted-foreground">Loading…</p>
                : devices.data.total === 0 ? <Empty>No devices match.</Empty> : (
                  <>
                    <Pager page={devices.data.page} pageSize={devices.data.pageSize} total={devices.data.total} onPage={setPage} label="devices" />
                    <Table
                      head={['Device', 'Customer · site', 'Exposure', 'CVEs', 'Known exploited', 'Highest EPSS', 'Highest CVSS', 'Build', 'Last scan']}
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
                        r.topCvss === null ? '—' : r.topCvss.toFixed(1),
                        <span key="b" data-testid="vulnerable-device-build" data-state={r.build.state}>
                          <StatusBadge tone={BUILD_TONE[r.build.state]} label={r.build.state === 'matched' ? `Build match (${r.buildCves})` : r.build.stateLabel} />
                          {r.build.reasonLabel && r.build.reason !== 'feed_off' && <span className="block whitespace-normal text-xs text-muted-foreground">{r.build.reasonLabel}</span>}
                        </span>,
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
