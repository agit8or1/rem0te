'use client';

/**
 * Security & Compliance (0.123, ux.security-center; docs/security-center.md).
 * The drill-down: all customers, then a customer, then a site, then a device
 * (its Security tab). Each level shows one summary row per score (security
 * posture and device health: the figure, coverage and confidence), the
 * 90-day trend, its children and its devices.
 *
 * Display only. Every figure is GET /security/compliance/…'s, rolled up by
 * the server from the stored daily snapshots (rollups.ts). A device without
 * a number is counted on its own line and never averaged in; a day with no
 * snapshot is a gap in the trend. The routes check security:view and the
 * visibility rule themselves; this page only hides what it cannot show.
 *
 * 0.141: a Platform Admin whose view spans more than one tenant sees one row
 * per tenant and can open a tenant (sec.rollup-tenant-level); a customer's
 * level shows its score weights (sec.score-weights, ScoreWeightsCard).
 *
 * 0.146 (sec.rollup-tenant-views, §138): a tenant's level is a whole level:
 * its devices, the findings link, both exports and Download PDF carry the
 * tenant, and the server scopes each read to it. From 0.150
 * (sec.reports-schedule-tenant-level, §142) Schedule this report and Schedule
 * this export are drawn there too: level0 carries the tenant, and
 * ScheduleExportLink asks the server whether this person may create a
 * schedule for that tenant (a Platform Admin's only).
 */
import * as React from 'react';
import { useHydrated, useLocationSearch } from '@/lib/client-hooks';
import Link from 'next/link';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { ChevronRight } from 'lucide-react';
import { api } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { HistoryChart } from '@/components/common/history-chart';
import { Definition, Empty, PermissionChecking, Refused, Section, Table, ago } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { ExportButtons, LevelSummary, Pager, PdfReportButton, ScheduleExportLink } from '@/components/security/compliance-kit';
import { ScoreWeightsCard } from '@/components/security/score-weights-card';
import { SCORE_NAMES } from '@/lib/score-names';
import {
  BAND_TONE, LEVEL_LABEL, centerParams, deviceScoreText, pct, trendSeries,
  type Child, type DevicesPage, type Summary,
} from '@/lib/security-compliance';

/** `tenantId` is a Platform Admin's tenant (0.141); from 0.146 every read of the level takes it. */
interface Level { tenantId: string; customerId: string; siteId: string }

/** The level, kept in the address bar so a view can be bookmarked (the server scopes it for whoever opens it). */
function useLevel() {
  const [level, setLevel] = React.useState<Level>({ tenantId: '', customerId: '', siteId: '' });
  const [ready, setReady] = React.useState(false);
  // Read once, on arrival: the first render after hydration, during render rather than in an effect (0.198.2).
  const hydrated = useHydrated();
  const search = useLocationSearch();
  if (hydrated && !ready) {
    setReady(true);
    try {
      const q = new URLSearchParams(search);
      setLevel({ tenantId: q.get('tenantId') ?? '', customerId: q.get('customerId') ?? '', siteId: q.get('siteId') ?? '' });
    } catch { /* no URL state */ }
  }
  React.useEffect(() => {
    if (!ready) return;
    const s = new URLSearchParams(centerParams({ tenantId: level.tenantId, customerId: level.customerId, siteId: level.siteId })).toString();
    window.history.replaceState(null, '', `${window.location.pathname}${s ? `?${s}` : ''}`);
  }, [level, ready]);
  return { level, setLevel, ready };
}

function ChildCell({ r }: { r: Child['posture'] }) {
  return (
    <span className="inline-flex items-center gap-2">
      <span className="tabular-nums">{r.score === null ? '—' : r.score}</span>
      <StatusBadge tone={r.band ? BAND_TONE[r.band] : 'unknown'} label={r.label} />
    </span>
  );
}

export default function SecurityCompliancePage() {
  const { can, isLoading: permsLoading, isBusinessOwner, technician } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const { level, setLevel: setLevelOnly, ready } = useLevel();
  const [page, setPage] = React.useState(1);
  const setLevel = (l: Level) => { setLevelOnly(l); setPage(1); };
  // 0.146: the tenant goes to every read of the level (summary, devices, findings, exports, PDF).
  const params = centerParams({ tenantId: level.tenantId, customerId: level.customerId, siteId: level.siteId });
  // 0.150 (§142): a schedule may name a tenant (a Platform Admin's), so the links are drawn at a
  // tenant's level too, with the tenant, when the server says this person may create one there.

  const summary = useQuery({
    queryKey: ['security-compliance', 'summary', params],
    queryFn: () => api.get('/security/compliance/summary', { params }).then((r) => r.data?.data as Summary),
    enabled: ready && allowed,
    placeholderData: keepPreviousData,
    retry: (n, e) => ![403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2,
  });
  const devices = useQuery({
    queryKey: ['security-compliance', 'devices', params, page],
    queryFn: () => api.get('/security/compliance/devices', { params: { ...params, page, pageSize: 50 } }).then((r) => r.data?.data as DevicesPage),
    enabled: ready && allowed,
    placeholderData: keepPreviousData,
    retry: (n, e) => ![403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2,
  });
  const d = summary.data;
  const findingsHref = `/security/compliance/findings${Object.keys(params).length ? `?${new URLSearchParams(params)}` : ''}`;
  // 0.131: Reports → Scheduled reports, prefilled with this level. 0.138 (§130): through
  // ScheduleExportLink, drawn only when the server says this person may create the schedule.
  const level0 = { tenantId: d?.level === 'tenant' ? d?.tenant?.id ?? null : null, customerId: d?.customer?.id ?? null, siteId: d?.site?.id ?? null };

  const crumbs: { label: string; go: Level | null }[] = [];
  if (d) {
    crumbs.push({ label: LEVEL_LABEL.organisation, go: d.level === 'organisation' ? null : { tenantId: '', customerId: '', siteId: '' } });
    if (d.tenant) crumbs.push({ label: d.tenant.name, go: d.level === 'tenant' ? null : { tenantId: d.tenant.id, customerId: '', siteId: '' } });
    if (d.customer) crumbs.push({ label: d.customer.name, go: d.level === 'customer' ? null : { tenantId: level.tenantId, customerId: d.customer.id, siteId: '' } });
    if (d.site) crumbs.push({ label: d.site.name, go: null });
  }
  const drill = (c: Child) => {
    if (!c.ref) return;
    setLevel(c.kind === 'tenant' ? { tenantId: c.ref.id, customerId: '', siteId: '' }
      : c.kind === 'customer' ? { tenantId: level.tenantId, customerId: c.ref.id, siteId: '' }
        : { tenantId: level.tenantId, customerId: d?.customer?.id ?? level.customerId, siteId: c.ref.id });
  };

  return (
    <div className="p-6 space-y-6" data-testid="security-compliance-page">
      <PageHeader
        title="Security & Compliance"
        description="The Security Posture and Endpoint Health scores, two separate figures, rolled up from each device's daily snapshot: by customer, by site and by device."
        actions={(
          <div className="flex flex-wrap gap-2">
            <Button asChild variant="outline" size="sm" className="h-9"><Link href={findingsHref} data-testid="security-findings-link">Security findings</Link></Button>
            <Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance/vulnerabilities" data-testid="vulnerabilities-link">Vulnerabilities</Link></Button>
            <Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance/policies" data-testid="security-policies-link">Security policies</Link></Button>
            {/* 0.319 (§331): this installation's own configuration, apart from device scores; the route allows a Business Owner or a Platform Admin. */}
            {isBusinessOwner && !technician && <Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance/installation-health" data-testid="installation-health-link">Installation health</Link></Button>}
            {allowed && ready && <PdfReportButton params={params} testId="security-report-pdf" />}
            {allowed && <ScheduleExportLink report="security-summary" view={level0} viewLoaded={summary.isSuccess} label="Schedule this report" testId="security-report-schedule" />}
          </div>
        )}
      />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
        <Refused error={{ response: { status: 403, data: { message: 'The Security & Compliance Center needs the See the Security & Compliance Center permission.' } } }} />
      ) : (
        <>
          {crumbs.length > 0 && (
            <nav aria-label="Level" className="flex flex-wrap items-center gap-1 text-sm" data-testid="security-compliance-crumbs">
              {crumbs.map((c, i) => (
                <span key={i} className="inline-flex items-center gap-1">
                  {i > 0 && <ChevronRight className="h-4 w-4 text-muted-foreground" aria-hidden />}
                  {c.go ? (
                    <button type="button" className="text-primary underline-offset-2 hover:underline" onClick={() => setLevel(c.go!)}>{c.label}</button>
                  ) : (
                    <span className="font-medium" aria-current="page">{c.label}</span>
                  )}
                </span>
              ))}
            </nav>
          )}
          {summary.error ? <Refused error={summary.error} /> : null}
          {summary.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && d.devices === 0 && <Empty>No active devices in this view. The Center is computed from the devices you can see.</Empty>}
          {d && d.devices > 0 && (
            <>
              <Section title={d.site ? `Site: ${d.site.name}` : d.customer ? `Customer: ${d.customer.name}` : d.tenant ? `Tenant: ${d.tenant.name}` : 'All customers'} note={`${d.devices} device${d.devices === 1 ? '' : 's'}`}>
                <LevelSummary posture={d.posture} health={d.health} testId="security-level-summary" />
              </Section>
              <Definition>
                <p>{d.statement}</p>
                <p>A level&apos;s figure is the mean of its devices that have a number. Devices with Not enough evidence or no recent snapshot are counted apart and never averaged in as 0, and below 50% coverage the level shows Not enough evidence too. Computed {new Date(d.computedAt).toLocaleString()} from stored daily snapshots.</p>
              </Definition>

              <div className="grid gap-4 lg:grid-cols-2">
                {([[`${SCORE_NAMES.posture}, 90 days`, 'compliance-trend-posture', d.trend.posture], [`${SCORE_NAMES.health}, 90 days`, 'compliance-trend-health', d.trend.health]] as const).map(([t, id, pts]) => (
                  <Card key={id} data-testid={id}>
                    <CardHeader className="pb-2">
                      <CardTitle className="text-sm">{t}</CardTitle>
                      <p className="text-xs text-muted-foreground">The mean of the stored daily snapshots, one point a day (UTC). A day with no snapshot is a gap; a day without enough evidence breaks the line.</p>
                    </CardHeader>
                    <CardContent className="pb-4">
                      <HistoryChart s={trendSeries(pts, d.trend.from, d.trend.to)} label={t} unit="" gapNote="No daily snapshot that day" testId={`${id}-chart`} />
                    </CardContent>
                  </Card>
                ))}
              </div>

              {d.level === 'customer' && d.customer && <ScoreWeightsCard customerId={d.customer.id} atLevel={d.weights} />}
              {d.level !== 'customer' && d.level !== 'site' && d.weights && d.weights.customised > 0 && (
                <p className="text-sm text-muted-foreground" data-testid="score-weights-mixed">
                  {d.weights.customised} of {d.weights.customers} customer{d.weights.customers === 1 ? '' : 's'} here set their own score weights, so their devices are scored on their own terms. Open a customer to see its weights.
                </p>
              )}

              {(d.tenants ?? []).length > 0 && (
                <Section title="By tenant" note="Shown to a Platform Admin whose view spans more than one tenant.">
                  <Table
                    head={['Tenant', 'Devices', SCORE_NAMES.posture, 'Posture coverage', SCORE_NAMES.health, 'Health coverage', 'Without a number']}
                    empty="Nothing to break down."
                    rows={(d.tenants ?? []).map((c) => [
                      c.ref ? (
                        <button key="n" type="button" className="font-medium text-primary underline-offset-2 hover:underline text-left" onClick={() => drill(c)} data-testid="security-drill-tenant">{c.ref.name}</button>
                      ) : <span key="n" className="text-muted-foreground">No tenant</span>,
                      c.devices,
                      <ChildCell key="p" r={c.posture} />,
                      pct(c.posture.coverage),
                      <ChildCell key="h" r={c.health} />,
                      pct(c.health.coverage),
                      c.posture.notEnoughEvidence + c.posture.noSnapshot,
                    ])}
                  />
                </Section>
              )}

              {d.children.length > 0 && (
                <Section title={d.level === 'customer' ? 'By site' : 'By customer'}>
                  <Table
                    head={[d.level === 'customer' ? 'Site' : 'Customer', 'Devices', SCORE_NAMES.posture, 'Posture coverage', SCORE_NAMES.health, 'Health coverage', 'Without a number']}
                    empty="Nothing to break down."
                    rows={d.children.map((c) => [
                      c.ref ? (
                        <button key="n" type="button" className="font-medium text-primary underline-offset-2 hover:underline text-left" onClick={() => drill(c)} data-testid="security-drill">{c.ref.name}</button>
                      ) : <span key="n" className="text-muted-foreground">{c.kind === 'site' ? 'No site' : 'No customer'}</span>,
                      c.devices,
                      <ChildCell key="p" r={c.posture} />,
                      pct(c.posture.coverage),
                      <ChildCell key="h" r={c.health} />,
                      pct(c.health.coverage),
                      c.posture.notEnoughEvidence + c.posture.noSnapshot,
                    ])}
                  />
                </Section>
              )}
            </>
          )}

          {devices.error ? <Refused error={devices.error} /> : null}
          {devices.data && devices.data.total > 0 && (
            <Section title="Devices" note="Open a device for its findings and evidence.">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <Pager page={devices.data.page} pageSize={devices.data.pageSize} total={devices.data.total} onPage={setPage} label="devices" />
                <div className="flex flex-wrap items-center gap-2">
                  <ExportButtons path="/security/compliance/devices/export" params={params} testId="security-devices-export" />
                  <ScheduleExportLink report="security-devices" view={level0} viewLoaded={devices.isSuccess} testId="security-devices-schedule" />
                </div>
              </div>
              <Table
                head={['Device', 'Customer · site', SCORE_NAMES.posture, SCORE_NAMES.health, 'Coverage', 'Snapshot']}
                empty="No devices."
                rows={devices.data.devices.map((r) => [
                  <Link key="d" href={`/endpoints/${r.device.id}?tab=security`} className="font-medium hover:underline" data-testid="security-device-link">{r.device.name}</Link>,
                  [r.customer?.name, r.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                  <span key="p" data-state={r.posture.state}>{deviceScoreText(r.posture)}</span>,
                  <span key="h" data-state={r.health.state}>{deviceScoreText(r.health)}</span>,
                  `${pct(r.posture.coverage)} / ${pct(r.health.coverage)}`,
                  r.computedAt ? ago(r.computedAt) : 'none',
                ])}
              />
            </Section>
          )}
        </>
      )}
    </div>
  );
}

