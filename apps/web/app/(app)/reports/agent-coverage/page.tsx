'use client';
import { agentVersionTitle, shownAgentVersion, type AgentVersionView } from '@/lib/agent-version';

import Link from 'next/link';
import { PageHeader } from '@/components/common/page-header';
import { usePermissions, CAP } from '@/lib/auth';
import {
  Definition, FilterBar, Figure, Generated, PermissionChecking, Refused, Section, Table, Empty, ago, where,
  useReport, useReportFilters, type Facets, type Ref, type ReportFilters,
} from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { drillHref } from '@/lib/report-drilldowns';

/**
 * Agent coverage (0.32): which agent each device runs and at what version,
 * devices without a bound device secret, devices not heard from in N days,
 * and non-Windows devices that have never sent inventory.
 */
interface Summary { total: number; signed: number; standard: number; none: number; noDeviceSecret: number; silent: number; nonWindowsNoInventory: number }
interface Row { device: Ref; business: Ref | null; site: Ref | null; platform: string | null; agent: { type: string; version: string | null; versionView?: AgentVersionView }; secret: string; lastSeenAt: string | null; isOnline: boolean; inventoryAt: string | null }
interface List { total: number; rows: Row[] }
interface Data {
  generatedAt: string; silentDays: number;
  definitions: { agent: string; deviceSecret: string; silent: string; nonWindowsNoInventory: string };
  totals: Summary;
  /** 0.70.1: grouped by the version shown; `recorded` lists the labels the computers last recorded. */
  versions: { type: string; version: string | null; current?: boolean | null; recorded?: string[]; count: number }[];
  bySite: (Summary & { business: Ref | null; site: Ref | null })[];
  noDeviceSecret: List; silent: List; nonWindowsNoInventory: List;
  /** 0.286 (§293, rep.services-rollup): what each customer's devices are covered by. Counts and settings only. */
  services?: { definitions: Record<string, string>; byCustomer: ServicesRow[] };
  facets: Facets;
}
interface ServicesRow {
  business: Ref | null; computers: number; agent: { signed: number; standard: number; none: number }; signedActions: number;
  patch: { covered: number; excluded: number }; backupsLinked: number; lapsEscrowed: number;
  // 0.297.1 (§305): the customer-level flags are null, and customerLevel 'withheld', for a reader who does not see every device of the customer.
  customerLevel: 'shown' | 'withheld';
  monitorRules: { customer: number; global: number } | null; mdm: { connectors: number; mobileDevices: number } | null;
  sessionRecording: { mode: string; source: 'customer' | 'default' } | null; lapsPolicy: 'on' | 'off' | 'not_configured' | null;
  remediation: { state: 'on' | 'off' | 'not_configured'; activeRules: number } | null;
}
/** A customer-level flag the server withheld (§305): said in words, never drawn as off or zero. */
const NOT_SHOWN = 'Not shown';
const SETTING: Record<string, string> = { on: 'On', off: 'Off', not_configured: 'Not configured' };
const KEYS: (keyof ReportFilters)[] = ['businessId', 'siteId', 'silentDays'];
const AGENT: Record<string, string> = { signed: 'Signed agent', standard: 'Standard agent', none: 'No agent report' };
const SECRET: Record<string, string> = { bound: 'Bound', none: 'Not bound', no_rustdesk_record: 'No RustDesk record' };

function DeviceTable({ list, empty, extra }: { list: List; empty: string; extra: { head: string; cell: (r: Row) => React.ReactNode } }) {
  return (
    <>
      <Table head={['Device', 'Customer · site', 'Platform', 'Agent', extra.head]} empty={empty}
        rows={list.rows.map((r) => [
          <Link key="d" href={`/endpoints/${r.device.id}`} className="font-medium hover:underline">{r.device.name}</Link>,
          where(r.business, r.site), r.platform ?? 'Not reported', <span key="a" title={agentVersionTitle(r.agent.versionView)}>{`${AGENT[r.agent.type] ?? r.agent.type}${shownAgentVersion(r.agent.versionView, r.agent.version) ? ` ${shownAgentVersion(r.agent.versionView, r.agent.version)}` : ''}`}</span>, extra.cell(r),
        ])} />
      {list.total > list.rows.length && <p className="text-xs text-muted-foreground">Showing {list.rows.length} of {list.total}; the export has every device.</p>}
    </>
  );
}

export default function AgentCoveragePage() {
  const { can, isLoading: permsLoading } = usePermissions();
  const { filters, set, params, ready, applySaved } = useReportFilters(KEYS);
  const allowed = can(CAP.COMPUTERS_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const { data, error, isLoading } = useReport<Data>('agent-coverage', params, ready && allowed);
  const t = data?.totals;

  return (
    <div className="p-6 space-y-6">
      <PageHeader title="Agent coverage" description="Which agent each device runs, and the devices whose agent cannot be relied on." />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : <Refused error={{ response: { status: 403, data: { message: 'Agent coverage needs the View devices permission.' } } }} /> : (
        <>
          <FilterBar facets={data?.facets} filters={filters} set={set} applySaved={applySaved} silent report="agent-coverage" params={params} disabled={!t?.total} />
          {error ? <Refused error={error} /> : null}
          {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {t && t.total === 0 && <Empty>No active devices in this view. Agent coverage is computed from the devices you can see.</Empty>}
          {data && t && t.total > 0 && (
            <>
              <div className="grid gap-3 grid-cols-2 lg:grid-cols-4">
                <Figure label="Devices" value={t.total} href={drillHref('agent.all', filters)} hint={`${t.signed} signed · ${t.standard} standard · ${t.none} no agent report`} />
                <Figure label="No device secret" value={t.noDeviceSecret} href={drillHref('agent.no_device_secret', filters)} tone={t.noDeviceSecret ? 'warn' : 'good'} hint="Heartbeats accepted as online; nothing they report is written" />
                <Figure label={`Not heard from in ${data.silentDays} d`} value={t.silent} href={drillHref('agent.silent', { ...filters, silentDays: String(data.silentDays) })} tone={t.silent ? 'warn' : 'good'} hint="Includes devices that never checked in" />
                <Figure label="Non-Windows, no inventory" value={t.nonWindowsNoInventory} href={drillHref('agent.non_windows_no_inventory', filters)} hint="Installed before the Linux or macOS agent existed" />
              </div>
              <Definition>
                <p>{data.definitions.agent}</p>
                <p>{data.definitions.deviceSecret}</p>
                <p>Read from each device&apos;s current record, which data retention never removes, so there is no window. <Generated at={data.generatedAt} />.</p>
              </Definition>
              <Section title="Agent type and version">
                <Table head={['Agent', 'Version', 'Current', 'Devices']} empty="No devices."
                  rows={data.versions.map((v) => [
                    AGENT[v.type] ?? v.type,
                    <span key="v">{v.version ?? '—'}{v.current === true && v.recorded?.some((x) => x !== v.version) ? <span className="text-muted-foreground"> (recorded as {v.recorded.join(', ')}; the same agent)</span> : null}</span>,
                    v.current === true ? 'Yes' : v.current === false ? 'Update due' : '—',
                    v.count,
                  ])} />
              </Section>
              <Section title="By site">
                <Table head={['Customer · site', 'Devices', 'Signed', 'Standard', 'No agent', 'No secret', `Silent ${data.silentDays} d`, 'Non-Windows, no inventory']} empty="No sites."
                  rows={data.bySite.map((g) => [where(g.business, g.site), g.total, g.signed, g.standard, g.none, g.noDeviceSecret, g.silent, g.nonWindowsNoInventory])} />
              </Section>
              {data.services && (
                <Section title="Services by customer" note={data.services.definitions.unknown}>
                  <Table head={['Customer', 'Devices', 'Agent (signed · standard · none)', 'Signed actions', 'Patch policy (covered · excluded)', 'Backup linked', 'LAPS (policy · escrowed)', 'Monitor rules (own · global)', 'MDM (connectors · devices)', 'Session recording', 'Auto-remediation']} empty="No customers."
                    rows={data.services.byCustomer.map((r) => [
                      r.business?.name ?? 'No customer', r.computers, `${r.agent.signed} · ${r.agent.standard} · ${r.agent.none}`, r.signedActions,
                      `${r.patch.covered} · ${r.patch.excluded}`, r.backupsLinked, `${r.lapsPolicy ? SETTING[r.lapsPolicy] : NOT_SHOWN} · ${r.lapsEscrowed}`,
                      r.monitorRules ? `${r.monitorRules.customer} · ${r.monitorRules.global}` : NOT_SHOWN,
                      r.mdm ? `${r.mdm.connectors} · ${r.mdm.mobileDevices}` : NOT_SHOWN,
                      r.sessionRecording ? `${r.sessionRecording.mode}${r.sessionRecording.source === 'default' ? ' (MSP default)' : ''}` : NOT_SHOWN,
                      r.remediation ? `${SETTING[r.remediation.state]}${r.remediation.activeRules ? ` · ${r.remediation.activeRules} rules` : ''}` : NOT_SHOWN,
                    ])} />
                  <Definition>
                    {Object.entries(data.services.definitions).filter(([k]) => k !== 'unknown').map(([k, v]) => <p key={k}>{v}</p>)}
                  </Definition>
                </Section>
              )}
              <Section title="No device secret">
                <DeviceTable list={data.noDeviceSecret} empty="Every device in this view has a bound device secret."
                  extra={{ head: 'Secret', cell: (r) => SECRET[r.secret] ?? r.secret }} />
              </Section>
              <Section title={`Not heard from in ${data.silentDays} day${data.silentDays === 1 ? '' : 's'}`} note={data.definitions.silent}>
                <DeviceTable list={data.silent} empty={`Every device in this view has sent a heartbeat in the last ${data.silentDays} day${data.silentDays === 1 ? '' : 's'}.`}
                  extra={{ head: 'Last seen', cell: (r) => ago(r.lastSeenAt) }} />
              </Section>
              <Section title="Non-Windows devices with no inventory" note={data.definitions.nonWindowsNoInventory}>
                <DeviceTable list={data.nonWindowsNoInventory} empty="No non-Windows device in this view is missing inventory."
                  extra={{ head: 'Last seen', cell: (r) => ago(r.lastSeenAt) }} />
              </Section>
            </>
          )}
        </>
      )}
    </div>
  );
}
