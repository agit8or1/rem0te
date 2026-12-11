'use client';

import Link from 'next/link';
import { PageHeader } from '@/components/common/page-header';
import { usePermissions, CAP } from '@/lib/auth';
import {
  Definition, Empty, FilterBar, Figure, Generated, PermissionChecking, Refused, Section, Table, ago, where,
  useReport, useReportFilters, type Facets, type Ref, type ReportFilters,
} from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { drillHref } from '@/lib/report-drilldowns';

/**
 * Software compliance (0.34): per software catalog entry, each Windows
 * computer it applies to — compliant, outdated, missing or unknown — from
 * the newest stored evidence (inventory for display-name rules, or the
 * detection a computer reported when a software plan ran there). The
 * definition is the server's, shown as it is.
 */
interface Tally { total: number; compliant: number; outdated: number; missing: number; unknown: number }
interface Data {
  generatedAt: string; definition: string; staleAfterDays: number; notWindows: number;
  totals: Tally;
  entries: (Tally & { unknownStale: number; entry: { id: string; name: string; packageId: string; version: string; scope: string; business: Ref | null; rule: string | null } })[];
  devices: { entry: Ref; device: Ref; business: Ref | null; site: Ref | null; state: 'outdated' | 'missing' | 'unknown'; stale: boolean; evidence: string | null; evidenceAt: string | null; detectedVersion: string | null }[];
  devicesTotal: number;
  /** 0.182: how many devices have any catalog entry in each state (each figure's link). */
  drills: Record<'software.compliant' | 'software.outdated' | 'software.missing' | 'software.unknown', number>;
  facets: Facets;
}
const KEYS: (keyof ReportFilters)[] = ['businessId', 'siteId'];
const STATE: Record<string, string> = { outdated: 'Outdated', missing: 'Missing', unknown: 'Unknown', compliant: 'Compliant' };
const RULE: Record<string, string> = { display_name: 'Display name', uninstall_key: 'Uninstall key', file_version: 'File version' };
const share = (n: number, of: number) => (of ? `${Math.round((n / of) * 100)}%` : 'No data');

export default function SoftwareCompliancePage() {
  const { can, isLoading: permsLoading } = usePermissions();
  const { filters, set, params, ready, applySaved } = useReportFilters(KEYS);
  const allowed = can(CAP.COMPUTERS_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const { data, error, isLoading } = useReport<Data>('software-compliance', params, ready && allowed);
  const t = data?.totals;

  return (
    <div className="p-6 space-y-6">
      <PageHeader title="Software compliance" description="Whether each software catalog entry is installed, at the version its detection rule accepts, on the devices it applies to." />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : <Refused error={{ response: { status: 403, data: { message: 'Software compliance needs the View devices permission.' } } }} /> : (
        <>
          <FilterBar facets={data?.facets} filters={filters} set={set} applySaved={applySaved} report="software-compliance" params={params} disabled={!t?.total} />
          {error ? <Refused error={error} /> : null}
          {data && (
            <Definition>
              <p>{data.definition}</p>
              <p>
                Unknown is a coverage gap, never counted as compliant or as non-compliant.
                {data.notWindows ? ` ${data.notWindows} device${data.notWindows === 1 ? ' is' : 's are'} not Windows and not counted.` : ''} <Generated at={data.generatedAt} />.
              </p>
            </Definition>
          )}
          {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {data && data.entries.length === 0 && <Empty>The software catalog has no entries for this view. Add one under <Link className="underline" href="/automation/software">Automation → Software catalog</Link>.</Empty>}
          {t && data!.entries.length > 0 && t.total === 0 && <Empty>No Windows devices in this view. Compliance is computed for the devices you can see; clear the site filter or enroll one.</Empty>}
          {t && t.total > 0 && (
            <>
              <div className="grid gap-3 grid-cols-2 lg:grid-cols-4">
                <Figure label="Compliant" value={share(t.compliant, t.total - t.unknown)} href={drillHref('software.compliant', filters)} devices={data!.drills['software.compliant']} tone={t.total - t.unknown === 0 ? undefined : t.compliant / (t.total - t.unknown) >= 0.9 ? 'good' : t.compliant / (t.total - t.unknown) >= 0.6 ? 'warn' : 'bad'}
                  hint={`${t.compliant} of ${t.total - t.unknown} entry × device pairs with evidence`} />
                <Figure label="Outdated" value={t.outdated} href={drillHref('software.outdated', filters)} devices={data!.drills['software.outdated']} tone={t.outdated ? 'warn' : undefined} hint="Found, at a version the rule does not accept" />
                <Figure label="Missing" value={t.missing} href={drillHref('software.missing', filters)} devices={data!.drills['software.missing']} tone={t.missing ? 'warn' : undefined} hint="Not found" />
                <Figure label="Unknown" value={t.unknown} href={drillHref('software.unknown', filters)} devices={data!.drills['software.unknown']} tone={t.unknown ? 'warn' : undefined} hint={`No evidence, or none newer than ${data!.staleAfterDays} days`} />
              </div>
              <Section title="By catalog entry">
                <Table
                  head={['Software', 'Version', 'Catalog', 'Rule', 'Devices', 'Compliant', 'Outdated', 'Missing', 'Unknown', 'Unknown (stale)']}
                  empty="No entries."
                  rows={data!.entries.map((e) => [
                    <Link key="e" href={`/automation/software/${e.entry.id}`} className="font-medium hover:underline">{e.entry.name}</Link>,
                    <span key="v" className="font-mono">{e.entry.version}</span>,
                    e.entry.scope === 'global' ? 'Global' : e.entry.business?.name ?? 'Customer',
                    e.entry.rule ? RULE[e.entry.rule] ?? e.entry.rule : '—',
                    e.total,
                    // 0.182: per entry the figures are devices, so each opens that entry's devices in that state.
                    ...(['compliant', 'outdated', 'missing', 'unknown'] as const).map((st) => (e[st]
                      ? <Link key={st} href={drillHref(`software.${st}`, { ...filters, entryId: e.entry.id })} className="underline underline-offset-4" aria-label={`${e[st]} device${e[st] === 1 ? '' : 's'} (${e.entry.name}, ${STATE[st]}): show them`} data-testid="entry-drill">{e[st]}</Link>
                      : e[st])),
                    e.unknownStale,
                  ])}
                />
              </Section>
              <Section title="Devices needing attention" note={data!.devicesTotal > data!.devices.length ? `Showing ${data!.devices.length} of ${data!.devicesTotal}; the export has every device` : undefined}>
                <Table
                  head={['Device', 'Customer · site', 'Software', 'State', 'Detected version', 'Evidence', 'Evidence age']}
                  empty="Every device in this view has every catalog entry it should."
                  rows={data!.devices.map((d) => [
                    <Link key="d" href={`/endpoints/${d.device.id}?tab=software`} className="font-medium hover:underline">{d.device.name}</Link>,
                    where(d.business, d.site),
                    d.entry.name,
                    <span key="s" className={d.state === 'unknown' ? 'text-muted-foreground' : 'text-status-warning'}>{STATE[d.state] ?? d.state}{d.stale ? ' (stale)' : ''}</span>,
                    d.detectedVersion ?? '—',
                    d.evidence === 'agent' ? 'Software plan' : d.evidence === 'inventory' ? 'Inventory' : '—',
                    d.evidenceAt ? ago(d.evidenceAt) : '—',
                  ])}
                />
              </Section>
            </>
          )}
        </>
      )}
    </div>
  );
}
