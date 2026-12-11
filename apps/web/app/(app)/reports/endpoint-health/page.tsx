'use client';

import Link from 'next/link';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { usePermissions, CAP } from '@/lib/auth';
import {
  Definition, FilterBar, Figure, Generated, PermissionChecking, Refused, Section, Table, Empty, ago, where,
  useReport, useReportFilters, type Facets, type Ref, type ReportFilters,
} from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { HEALTH_REPORT_NOTE } from '@/lib/score-names';
import { drillHref, isDrill } from '@/lib/report-drilldowns';

/**
 * Endpoint health (0.106, UX P1-15; benchmark B10): one state per device,
 * judged by the server (`apps/api/src/reports/endpoint-health.ts`) from what
 * it stores. A missing fact is Unknown, never healthy. The page draws what
 * came back; the CSV carries every device.
 */
type State = 'unhealthy' | 'attention' | 'unknown' | 'healthy';
interface Counts { total: number; unhealthy: number; attention: number; unknown: number; healthy: number }
interface Reason { code: string; level: Exclude<State, 'healthy'>; text: string }
interface Row {
  device: Ref; business: Ref | null; site: Ref | null; platform: string | null; lastSeenAt: string | null;
  state: State; reasons: Reason[];
}
interface Data {
  generatedAt: string; silentDays: number; definition: string; alertsVisible: boolean;
  totals: Counts;
  reasons: { code: string; level: Exclude<State, 'healthy'>; count: number }[];
  bySite: (Counts & { business: Ref | null; site: Ref | null })[];
  devices: Row[]; devicesTotal: number;
  facets: Facets;
}
const KEYS: (keyof ReportFilters)[] = ['businessId', 'siteId', 'silentDays'];

const HEALTH: Record<State, { tone: Tone; label: string }> = {
  unhealthy: { tone: 'critical', label: 'Unhealthy' },
  attention: { tone: 'warning', label: 'Needs attention' },
  unknown: { tone: 'unknown', label: 'Unknown' },
  healthy: { tone: 'success', label: 'Healthy' },
};
const REASON: Record<string, string> = {
  critical_alert: 'Open critical alert', disk_critical: 'System disk under 5% free', silent: 'Not heard from in the silent period',
  not_reporting: 'Not reporting now', updates_missing: 'Updates waiting', scan_stale: 'Windows Update scan out of date', restart_pending: 'Restart pending',
  warning_alert: 'Open warning alert', disk_low: 'System disk low', no_agent: 'No agent',
  never_reported: 'Never reported', no_scan: 'No Windows Update scan', disk_unknown: 'Disk space not reported', alerts_hidden: 'Alerts not visible to you',
};

export default function EndpointHealthPage() {
  const { can, isLoading: permsLoading } = usePermissions();
  const { filters, set, params, ready, applySaved } = useReportFilters(KEYS);
  const allowed = can(CAP.COMPUTERS_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const { data, error, isLoading } = useReport<Data>('endpoint-health', params, ready && allowed);
  const t = data?.totals;
  // 0.182 (rep.drilldowns-health): the report's own customer, site and silent period go with every link.
  const win = { ...filters, silentDays: data ? String(data.silentDays) : filters.silentDays };

  return (
    <div className="p-6 space-y-6">
      <PageHeader title="Device health" description="One state per device: reporting, agent, updates, disk space and open alerts." />
      <p className="text-xs text-muted-foreground" data-testid="device-health-not-score">{HEALTH_REPORT_NOTE}</p>
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : <Refused error={{ response: { status: 403, data: { message: 'Device health needs the View devices permission.' } } }} /> : (
        <>
          <FilterBar facets={data?.facets} filters={filters} set={set} applySaved={applySaved} silent report="endpoint-health" params={params} disabled={!t?.total} />
          {error ? <Refused error={error} /> : null}
          {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {t && t.total === 0 && <Empty>No active devices in this view. Device health is computed from the devices you can see.</Empty>}
          {data && t && t.total > 0 && (
            <>
              <div className="grid gap-3 grid-cols-2 lg:grid-cols-4" data-testid="health-totals">
                <Figure label="Healthy" value={t.healthy} href={drillHref('health.healthy', win)} tone="good" hint={`of ${t.total} devices`} />
                <Figure label="Needs attention" value={t.attention} href={drillHref('health.attention', win)} tone={t.attention ? 'warn' : 'good'} />
                <Figure label="Unhealthy" value={t.unhealthy} href={drillHref('health.unhealthy', win)} tone={t.unhealthy ? 'bad' : 'good'} />
                <Figure label="Unknown" value={t.unknown} href={drillHref('health.unknown', win)} hint="A fact is missing; never counted as healthy" />
              </div>
              <Definition>
                <p>{data.definition}</p>
                {!data.alertsVisible && <p>Alerts are not visible to you (they need the monitoring:alerts permission), so no device here can be Healthy.</p>}
                <p>Read from each device&apos;s current record. <Generated at={data.generatedAt} />.</p>
                <p>Each figure opens the devices it counts, judged by this report&apos;s own rule with the open alerts you may see.</p>
              </Definition>
              <Section title="Why devices are not healthy">
                <Table head={['Reason', 'Level', 'Devices']} empty="Every device in this view is healthy."
                  rows={data.reasons.map((r) => [REASON[r.code] ?? r.code, <StatusBadge key="l" tone={HEALTH[r.level].tone} label={HEALTH[r.level].label} />,
                    isDrill(`health.${r.code}`) && r.count
                      ? <Link key="c" href={drillHref(`health.${r.code}` as Parameters<typeof drillHref>[0], win)} className="underline underline-offset-4" aria-label={`${r.count} device${r.count === 1 ? '' : 's'} (${REASON[r.code] ?? r.code}): show them`} data-testid="reason-drill">{r.count}</Link>
                      : r.count])} />
              </Section>
              <Section title="By site">
                <Table head={['Customer · site', 'Devices', 'Healthy', 'Needs attention', 'Unhealthy', 'Unknown']} empty="No sites."
                  rows={data.bySite.map((g) => [where(g.business, g.site), g.total, g.healthy, g.attention, g.unhealthy, g.unknown])} />
              </Section>
              <Section title="Devices that are not healthy">
                <Table head={['Device', 'Customer · site', 'Health', 'Why', 'Last seen']} empty="Every device in this view is healthy."
                  rows={data.devices.map((r) => [
                    <Link key="d" href={`/endpoints/${r.device.id}`} className="font-medium hover:underline">{r.device.name}</Link>,
                    where(r.business, r.site),
                    <span key="s" data-testid="health-state" data-state={r.state}><StatusBadge tone={HEALTH[r.state].tone} label={HEALTH[r.state].label} /></span>,
                    <span key="w" className="text-sm">{r.reasons.map((x) => x.text).join(' ')}</span>,
                    ago(r.lastSeenAt),
                  ])} />
                {data.devicesTotal > data.devices.length && <p className="text-xs text-muted-foreground">Showing {data.devices.length} of {data.devicesTotal}; the export has every device.</p>}
              </Section>
            </>
          )}
        </>
      )}
    </div>
  );
}
