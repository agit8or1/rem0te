'use client';

/**
 * Security findings (0.123, ux.security-center; docs/security-center.md):
 * every stored finding across the devices this person can see, filtered by
 * status, severity, category, control and customer, with JSON and CSV
 * exports that the server audits.
 *
 * Display only. A stale finding (older than its control's freshness limit)
 * is shown as Stale and counts as unknown: never as the pass or fail it once
 * said, which is kept beside it in words. The route checks security:view and
 * the visibility rule itself.
 *
 * 0.124 (sec.exceptions): an excepted finding keeps its real status and shows
 * "Excepted until …" beside it. Accept risk… is drawn only on a row the
 * server marked canExcept (security:configure, the device, an exceptable
 * control); the server checks it all again when asked.
 *
 * 0.146 (sec.rollup-tenant-views, §138): a Platform Admin's tenant, opened
 * from the Center's tenant level, narrows the list, its counts, its customer
 * picker and both exports; the server scopes each read to it. Schedule this
 * export stays absent at a tenant without a customer: a schedule has no
 * tenant.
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
import { ExportButtons, Pager, ScheduleExportLink } from '@/components/security/compliance-kit';
import { AcceptRiskDialog, type ExceptableFinding } from '@/components/security/accept-risk-dialog';
import { exceptedLabel } from '@/lib/security-exceptions';
import { FindingKindLines } from '@/components/security/finding-kind-lines';
import { cn } from '@/lib/utils';
import { SavedFilters } from '@/components/reports/saved-filters';
import { useBrowserValue, useHydrated } from '@/lib/client-hooks';
import {
  CATEGORY_LABEL, FILTER_LABEL, SEVERITY_LABEL, centerParams, findingBadge,
  type FindingFilter, type FindingsPage, type Child,
} from '@/lib/security-compliance';

const KEYS = ['tenantId', 'customerId', 'siteId', 'status', 'severity', 'category', 'controlId'] as const;
type Filters = Record<(typeof KEYS)[number], string>;
const EMPTY: Filters = { tenantId: '', customerId: '', siteId: '', status: '', severity: '', category: '', controlId: '' };
const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;

export default function SecurityFindingsPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const qc = useQueryClient();
  const [accepting, setAccepting] = React.useState<(ExceptableFinding & { canWiden: boolean }) | null>(null);
  const allowed = can(CAP.SECURITY_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  // 0.198.2: the filters in the address until one is changed here, read
  // without an effect; the address then follows the filters (below).
  const search = useBrowserValue(() => window.location.search, '');
  const urlF = React.useMemo<Filters>(() => {
    try {
      const q = new URLSearchParams(search);
      return { ...EMPTY, ...Object.fromEntries(KEYS.filter((k) => q.get(k)).map((k) => [k, q.get(k)!])) };
    } catch { return EMPTY; /* no URL state */ }
  }, [search]);
  const [fSet, setF] = React.useState<Filters | null>(null);
  const f = fSet ?? urlF;
  const [page, setPage] = React.useState(1);
  const ready = useHydrated();
  React.useEffect(() => {
    if (!ready) return;
    const s = new URLSearchParams(centerParams(f)).toString();
    window.history.replaceState(null, '', `${window.location.pathname}${s ? `?${s}` : ''}`);
  }, [f, ready]);
  const set = (k: keyof Filters, v: string) => { setF((x) => ({ ...(x ?? f), [k]: v, ...(k === 'customerId' ? { siteId: '' } : {}) })); setPage(1); };
  const params = centerParams(f);

  const list = useQuery({
    queryKey: ['security-compliance', 'findings', params, page],
    queryFn: () => api.get('/security/compliance/findings', { params: { ...params, page, pageSize: 50 } }).then((r) => r.data?.data as FindingsPage),
    enabled: ready && allowed,
    placeholderData: keepPreviousData,
    retry,
  });
  // A Platform Admin picks a customer from the ones the Center can see.
  // 0.146: inside a tenant, only that tenant's customers.
  const customers = useQuery({
    queryKey: ['security-compliance', 'customers', f.tenantId],
    queryFn: () => api.get('/security/compliance/customers', { params: centerParams({ tenantId: f.tenantId }) }).then((r) => r.data?.data?.customers as Child[]),
    enabled: ready && allowed && isPlatformAdmin,
    retry,
  });
  const d = list.data;
  const controls = (d?.facets.controls ?? []).filter((c) => !f.category || c.category === f.category);

  return (
    <div className="p-6 space-y-6" data-testid="security-findings-page">
      <PageHeader
        title="Security findings"
        description="Every security control's stored judgement across the devices you can see, with the evidence it was made on."
        actions={(
          <div className="flex flex-wrap gap-2">
            <Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance/exceptions">Exceptions</Link></Button>
            <Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance">Security & Compliance</Link></Button>
          </div>
        )}
      />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
        <Refused error={{ response: { status: 403, data: { message: 'Security findings need the See the Security & Compliance Center permission.' } } }} />
      ) : (
        <>
          <div className="flex flex-wrap items-end gap-3" data-testid="security-findings-filters">
            {f.tenantId && d?.tenant && (
              <p className="flex h-9 items-center text-sm" data-testid="security-findings-tenant">Tenant: <span className="ml-1 font-medium">{d.tenant.name}</span></p>
            )}
            {isPlatformAdmin && (
              <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                Customer
                <select className={cn(selectClass, 'w-[200px]')} value={f.customerId} onChange={(e) => set('customerId', e.target.value)}>
                  <option value="">All customers</option>
                  {(customers.data ?? []).filter((c) => c.ref).map((c) => <option key={c.ref!.id} value={c.ref!.id}>{c.ref!.name}</option>)}
                </select>
              </label>
            )}
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Status
              <select className={cn(selectClass, 'w-[150px]')} value={f.status} onChange={(e) => set('status', e.target.value)}>
                <option value="">Any status</option>
                {(Object.keys(FILTER_LABEL) as FindingFilter[]).map((s) => <option key={s} value={s}>{FILTER_LABEL[s]}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Severity
              <select className={cn(selectClass, 'w-[130px]')} value={f.severity} onChange={(e) => set('severity', e.target.value)}>
                <option value="">Any severity</option>
                {['critical', 'high', 'medium', 'low'].map((s) => <option key={s} value={s}>{SEVERITY_LABEL[s]}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Category
              <select className={cn(selectClass, 'w-[200px]')} value={f.category} onChange={(e) => { set('category', e.target.value); set('controlId', ''); }}>
                <option value="">Any category</option>
                {Object.entries(CATEGORY_LABEL).map(([k, l]) => <option key={k} value={k}>{l}</option>)}
              </select>
            </label>
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Control
              <select className={cn(selectClass, 'w-[240px]')} value={f.controlId} onChange={(e) => set('controlId', e.target.value)}>
                <option value="">Any control</option>
                {controls.map((c) => <option key={c.id} value={c.id}>{c.title}</option>)}
              </select>
            </label>
            {/* 0.174 (rep.saved-filters): a saved filter only fills these filters; never at a tenant's level (a filter has no tenant). */}
            {!f.tenantId && (
              <SavedFilters report="security-findings" businessId={f.customerId}
                current={{ siteId: f.siteId, status: f.status, severity: f.severity, category: f.category, controlId: f.controlId }}
                apply={(businessId, saved) => { setF({ ...EMPTY, customerId: businessId ?? f.customerId, ...Object.fromEntries(['siteId', 'status', 'severity', 'category', 'controlId'].filter((k) => typeof saved[k] === 'string').map((k) => [k, saved[k]])) }); setPage(1); }} />
            )}
            {Object.values(f).some(Boolean) && <Button variant="ghost" size="sm" className="h-9" onClick={() => { setF(EMPTY); setPage(1); }}>Clear filters</Button>}
            <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
              <ExportButtons path="/security/compliance/findings/export" params={params} disabled={!d?.total} testId="security-findings-export" />
              {/* 0.138 (§130): the schedule form, filled with these filters; drawn only on the server's word. */}
              {/* 0.150 (§142): at a tenant's level too, with the tenant, on the server's word. */}
              <ScheduleExportLink report="security-findings" view={f} viewLoaded={list.isSuccess} testId="security-findings-schedule" />
            </div>
          </div>

          {list.error ? <Refused error={list.error} /> : null}
          {list.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && (
            <>
              <ul className="flex flex-wrap gap-2" aria-label="Findings by status" data-testid="security-findings-counts">
                {(Object.keys(FILTER_LABEL) as FindingFilter[]).map((s) => (
                  <li key={s}>
                    <button type="button" onClick={() => set('status', f.status === s ? '' : s)} aria-pressed={f.status === s}
                      className={cn('rounded-md border px-3 py-1.5 text-sm', f.status === s ? 'border-primary bg-primary/10' : 'bg-background hover:bg-muted')}>
                      {FILTER_LABEL[s]} <span className="tabular-nums font-semibold">{d.counts[s]}</span>
                    </button>
                  </li>
                ))}
              </ul>
              <Definition>
                <p>{d.statement}</p>
                <p>Counts follow the other filters. A finding older than its control&apos;s freshness limit (four days) is Stale and counts as unknown. An excepted finding is a failure someone accepted the risk of until a date: it is still counted under Fail and never as Pass.</p>
                <p>Each finding says in words what kind of result it is, with its times: stale (and since when), unknown, excepted (and until when), managed by another authority (and when that was read), and a partial count (what it leaves out). Rem0te reports and changes nothing on a device.</p>
              </Definition>
              {d.total === 0 ? (
                <Empty>No findings match. Findings come from the security checks Windows devices run daily, and from the inventory macOS and Linux agents send every six hours.</Empty>
              ) : (
                <>
                  <Pager page={d.page} pageSize={d.pageSize} total={d.total} onPage={setPage} label="findings" />
                  <Table
                    head={['Device', 'Customer · site', 'Control', 'Status', 'Severity', 'Evidence', 'Checked', ...(d.canConfigure ? ['Risk'] : [])]}
                    empty="No findings."
                    rows={d.findings.map((r) => {
                      const b = findingBadge(r);
                      return [
                        <Link key="d" href={`/endpoints/${r.device.id}?tab=security`} className="font-medium hover:underline">{r.device.name}</Link>,
                        <span key="w" className="whitespace-nowrap">{[r.customer?.name, r.site?.name ?? 'No site'].filter(Boolean).join(' · ')}</span>,
                        <span key="c" className="block text-left min-w-[180px]">{r.title}<span className="block text-xs text-muted-foreground">{CATEGORY_LABEL[r.category] ?? r.category}{r.provider ? ` · ${r.provider}` : ''}</span>
                          {r.partial && <span className="mt-1 block"><StatusBadge tone="info" label="Partial count" data-testid="security-finding-partial" /></span>}</span>,
                        <span key="s" data-testid="security-finding-status" data-status={r.status} data-stale={r.stale ? 'true' : 'false'}>
                          <StatusBadge tone={b.tone} label={b.label} />
                          {r.stale && <span className="block text-xs text-muted-foreground">said {FILTER_LABEL[r.stored as FindingFilter] ?? r.stored}; too old to count</span>}
                          {r.exception && <span className="mt-1 block"><StatusBadge tone="info" label={exceptedLabel(r.exception)} data-testid="security-finding-excepted" /></span>}
                        </span>,
                        <StatusBadge key="v" tone="neutral" label={`${SEVERITY_LABEL[r.severity] ?? r.severity}${r.critical ? ', critical control' : ''}`} />,
                        <span key="e" className="block text-left text-xs text-muted-foreground min-w-[220px] whitespace-normal space-y-1">
                          <span className="block">{r.evidence}</span>
                          <FindingKindLines ago={ago} f={{ status: r.status, stale: r.stale, stored: { status: r.stored, checkedAt: r.checkedAt }, staleAt: r.staleAt ?? null, exception: r.exception, authority: r.authority ?? null, authorityCheckedAt: r.authorityCheckedAt ?? null, partial: r.partial ?? null }} />
                        </span>,
                        ago(r.checkedAt),
                        ...(!d.canConfigure ? [] : [r.canExcept && r.status === 'fail' && !r.exception ? (
                          <Button key="x" size="sm" variant="outline" className="h-7 px-2 text-xs whitespace-nowrap" data-testid="security-finding-accept"
                            onClick={() => setAccepting({ id: r.id, title: r.title, evidence: r.evidence, device: r.device.name, canWiden: !!r.canWiden })}>Accept risk…</Button>
                        ) : r.status === 'fail' && !r.exceptable ? <span key="x" className="text-xs text-muted-foreground">Cannot be excepted</span> : <span key="x" className="text-xs text-muted-foreground">—</span>]),
                      ];
                    })}
                  />
                </>
              )}
            </>
          )}
        </>
      )}
      <AcceptRiskDialog finding={accepting} canWiden={!!accepting?.canWiden} onClose={() => setAccepting(null)}
        onDone={() => { setAccepting(null); qc.invalidateQueries({ queryKey: ['security-compliance'] }); }} />
    </div>
  );
}
