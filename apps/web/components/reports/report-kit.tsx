'use client';

/**
 * Shared pieces of the Reports pages (0.32): the filter bar (business for a
 * Platform Admin or anyone in several, site, period), the audited CSV export
 * button, figures, definitions and empty states.
 *
 * Every number on these pages comes from GET /reports/<report>, which scopes
 * it server side; nothing here computes, fills in or simulates a value. A
 * figure the server returns as null is drawn as "No data", never as zero.
 */
import * as React from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { CalendarClock, Download, Info, Loader2 } from 'lucide-react';
import { api } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { refusalMessage } from '@/components/endpoints/list/api';
import { cn } from '@/lib/utils';
import { useHydrated, useLocationSearch } from '@/lib/client-hooks';
import { ScrollRegion } from '@/components/common/scroll-region';
import { SavedFilters } from '@/components/reports/saved-filters';

export type Ref = { id: string; name: string };
export interface Facets { businesses: Ref[]; sites: (Ref & { businessId: string })[] }
export interface ReportFilters { businessId: string; siteId: string; days: string; silentDays: string }
export const EMPTY_FILTERS: ReportFilters = { businessId: '', siteId: '', days: '30', silentDays: '7' };

export const PERIODS: [string, string][] = [['1', 'Last 24 hours'], ['7', 'Last 7 days'], ['30', 'Last 30 days'], ['90', 'Last 90 days'], ['365', 'Last 365 days']];
export const SILENT: [string, string][] = [['1', '1 day'], ['3', '3 days'], ['7', '7 days'], ['14', '14 days'], ['30', '30 days'], ['90', '90 days']];

/**
 * Scheduled reports (0.34, linked from each report from 0.35). The four the
 * API schedules (report-schedules.service.ts SCHEDULABLE_REPORTS) and the
 * capability each needs (REPORT_CAPABILITY). Software compliance is not one.
 */
export const SCHEDULABLE: Record<string, typeof CAP[keyof typeof CAP]> = {
  'patch-compliance': CAP.COMPUTERS_VIEW, 'agent-coverage': CAP.COMPUTERS_VIEW,
  'alert-frequency': CAP.ALERTS_VIEW, 'offline-time': CAP.ALERTS_VIEW,
};

/**
 * Who may own a schedule, as the API decides it (mayOwn): a Platform Admin,
 * or a Business Owner of their business in their own right — never through a
 * technician assignment. The Scheduled reports page and the "Schedule this
 * report" link both ask this, so the link is never offered to someone the
 * page would turn away.
 */
export function useMayOwnSchedules(): boolean {
  const { user, isPlatformAdmin, isBusinessOwner, technician } = usePermissions();
  return !!user && (isPlatformAdmin || (isBusinessOwner && !technician));
}

/**
 * Reports → Scheduled reports, prefilled with this report and its filters.
 * A site implies its business (a Platform Admin may pick a site with "All
 * businesses" chosen); the period goes along so the schedule page can say
 * which frequency matches it.
 */
export function scheduleHref(report: string, filters: ReportFilters, facets: Facets | undefined): string {
  const q = new URLSearchParams({ report });
  const site = filters.siteId ? facets?.sites.find((x) => x.id === filters.siteId) : undefined;
  const businessId = filters.businessId || site?.businessId || '';
  if (businessId) q.set('businessId', businessId);
  if (filters.siteId && (!site || !businessId || site.businessId === businessId)) q.set('siteId', filters.siteId);
  if (report === 'agent-coverage' && filters.silentDays) q.set('silentDays', filters.silentDays);
  if ((report === 'alert-frequency' || report === 'offline-time') && filters.days) q.set('days', filters.days);
  return `/reports/schedules?${q}`;
}

export function ScheduleLink({ report, filters, facets }: { report: string; filters: ReportFilters; facets: Facets | undefined }) {
  const { can } = usePermissions();
  const may = useMayOwnSchedules();
  const cap = SCHEDULABLE[report];
  if (!cap || !may || !can(cap)) return null;
  return (
    <Button asChild variant="outline" size="sm" className="h-9">
      <Link href={scheduleHref(report, filters, facets)} data-testid="schedule-report" title="Email this report every week or month, with these filters. Opens Reports → Scheduled reports.">
        <CalendarClock className="h-4 w-4 mr-1.5" />Schedule this report
      </Link>
    </Button>
  );
}

/** The filters, kept in the address bar so a report can be bookmarked or shared (the server scopes it for whoever opens it). */
export function useReportFilters(keys: (keyof ReportFilters)[]) {
  const [filters, setFilters] = React.useState<ReportFilters>(EMPTY_FILTERS);
  const [ready, setReady] = React.useState(false);
  // Read once, on arrival: the first render after hydration, during render rather than in an effect (0.198.2).
  const hydrated = useHydrated();
  const search = useLocationSearch();
  if (hydrated && !ready) {
    setReady(true);
    try {
      const q = new URLSearchParams(search);
      setFilters((f) => ({ ...f, ...Object.fromEntries(keys.filter((k) => q.get(k)).map((k) => [k, q.get(k)!])) }));
    } catch { /* no URL state */ }
  }
  React.useEffect(() => {
    if (!ready) return;
    const p = new URLSearchParams();
    for (const k of keys) if (filters[k] && filters[k] !== EMPTY_FILTERS[k]) p.set(k, filters[k]);
    const s = p.toString();
    window.history.replaceState(null, '', `${window.location.pathname}${s ? `?${s}` : ''}`);
  }, [filters, keys, ready]);
  const params = React.useMemo(() => {
    const p: Record<string, string> = {};
    for (const k of keys) if (filters[k]) p[k] = filters[k];
    return p;
  }, [filters, keys]);
  const set = (k: keyof ReportFilters, v: string) => setFilters((f) => ({ ...f, [k]: v, ...(k === 'businessId' ? { siteId: '' } : {}) }));
  /** 0.174: a saved filter's customer and keys, replacing this page's (keys it does not hold go back to their defaults). */
  const applySaved = (businessId: string | null, saved: Record<string, string>) => setFilters((f) => {
    const next: ReportFilters = { ...EMPTY_FILTERS, businessId: businessId ?? f.businessId };
    for (const k of keys) if (k !== 'businessId' && typeof saved[k] === 'string') next[k] = saved[k];
    return next;
  });
  return { filters, set, params, ready, applySaved };
}

export function useReport<T>(report: string, params: Record<string, string>, enabled: boolean) {
  return useQuery({
    queryKey: ['report', report, params],
    queryFn: () => api.get(`/reports/${report}`, { params }).then((r) => r.data?.data as T),
    enabled,
    placeholderData: keepPreviousData,
    retry: (n, e) => (e as { response?: { status?: number } })?.response?.status !== 403 && n < 2,
  });
}

export function apiMessage(e: unknown, fallback: string) {
  const m = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  if (typeof m === 'string') return m;
  if (m && typeof (m as { message?: unknown }).message === 'string') return (m as { message: string }).message;
  return fallback;
}

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';

export function FilterBar({ facets, filters, set, period, silent, report, params, disabled, applySaved }: {
  facets: Facets | undefined;
  filters: ReportFilters;
  set: (k: keyof ReportFilters, v: string) => void;
  period?: boolean;
  silent?: boolean;
  report: string;
  params: Record<string, string>;
  disabled?: boolean;
  /** 0.174 (rep.saved-filters): useReportFilters' applySaved; without it no saved filters are offered. */
  applySaved?: (businessId: string | null, filters: Record<string, string>) => void;
}) {
  const { isPlatformAdmin } = usePermissions();
  const businesses = facets?.businesses ?? [];
  const sites = (facets?.sites ?? []).filter((s) => !filters.businessId || s.businessId === filters.businessId);
  return (
    <div className="flex flex-wrap items-end gap-3">
      {(isPlatformAdmin || businesses.length > 1) && (
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Customer
          <select id="rp-business" className={cn(selectClass, 'w-[200px]')} value={filters.businessId} onChange={(e) => set('businessId', e.target.value)}>
            <option value="">All customers</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </label>
      )}
      {sites.length > 0 && (
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Site
          <select id="rp-site" className={cn(selectClass, 'w-[180px]')} value={filters.siteId} onChange={(e) => set('siteId', e.target.value)}>
            <option value="">All sites</option>
            {sites.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </label>
      )}
      {period && (
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Period
          <select id="rp-days" className={cn(selectClass, 'w-[160px]')} value={filters.days} onChange={(e) => set('days', e.target.value)}>
            {PERIODS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
      )}
      {silent && (
        <label className="flex flex-col gap-1 text-xs text-muted-foreground">
          Not heard from in
          <select id="rp-silent" className={cn(selectClass, 'w-[120px]')} value={filters.silentDays} onChange={(e) => set('silentDays', e.target.value)}>
            {SILENT.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
        </label>
      )}
      {applySaved && (
        <SavedFilters report={report} businessId={filters.businessId} apply={applySaved}
          current={{ siteId: filters.siteId, ...(period ? { days: filters.days } : {}), ...(silent ? { silentDays: filters.silentDays } : {}) }} />
      )}
      <div className="flex flex-wrap items-center gap-2 sm:ml-auto">
        <ScheduleLink report={report} filters={filters} facets={facets} />
        <ExportButton report={report} params={params} disabled={disabled} />
      </div>
    </div>
  );
}

/** Download the report as CSV. The server audits every export before sending it, and refuses one it cannot record. */
export function ExportButton({ report, params, disabled }: { report: string; params: Record<string, string>; disabled?: boolean }) {
  const { toast } = useToast();
  const [busy, setBusy] = React.useState(false);
  async function run() {
    setBusy(true);
    try {
      const r = await api.get(`/reports/${report}/export.csv`, { params, responseType: 'blob' });
      const name = /filename="([^"]+)"/.exec(String(r.headers['content-disposition'] ?? ''))?.[1] ?? `${report}.csv`;
      const rows = Number(r.headers['x-rows'] ?? 0);
      const url = URL.createObjectURL(r.data as Blob);
      const a = document.createElement('a');
      a.href = url; a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({ title: `Exported ${rows} row${rows === 1 ? '' : 's'}`, description: 'The export is recorded in the audit log.' });
    } catch (e) {
      toast({ title: 'Export refused', description: await refusalMessage(e, 'The export failed.'), variant: 'destructive' });
    } finally {
      setBusy(false);
    }
  }
  return (
    <Button variant="outline" size="sm" className="h-9" onClick={run} disabled={busy || disabled} title="Download this report as CSV. Recorded in the audit log.">
      {busy ? <Loader2 className="h-4 w-4 mr-1.5 animate-spin" /> : <Download className="h-4 w-4 mr-1.5" />}Export CSV
    </Button>
  );
}

/**
 * One figure. 0.174 (rep.drilldowns): `href` (lib/report-drilldowns.ts
 * drillHref) links it to the device list showing exactly the computers it
 * counts, classified by the report's own rule on the server.
 *
 * 0.182 (rep.drilldowns-health): a figure that counts something other than
 * devices (alerts, minutes, catalog entry × device pairs) passes `devices`,
 * the server's own count of the computers behind it (`drills`). The value is
 * then not a link; a separate "N devices" link under it is, so the number on
 * the figure is never presented as the list's length.
 *
 * 0.190 (ux.report-drill-label-mismatch): a link's accessible name starts
 * with its visible text (WCAG 2.5.3, axe label-content-name-mismatch), so a
 * person using speech input can say what they see. The figure link carries
 * no aria-label: its name is the visible value followed by screen-reader
 * text naming the figure; the device link's label starts with "N devices".
 */
export function Figure({ label, value, hint, tone, href, devices }: { label: string; value: React.ReactNode; hint?: React.ReactNode; tone?: 'good' | 'warn' | 'bad'; href?: string; devices?: number | null }) {
  const shown = (
    <div className={cn('mt-1 text-2xl font-semibold tabular-nums',
      tone === 'good' && 'text-status-success', tone === 'warn' && 'text-status-warning', tone === 'bad' && 'text-status-critical')}>
      {value}
    </div>
  );
  return (
    <div className="rounded-lg border bg-card p-4 min-w-0">
      <div className="text-xs text-muted-foreground">{label}</div>
      {href && devices === undefined ? (
        <Link href={href} className="block w-fit underline-offset-4 hover:underline" data-testid="figure-drill">
          {shown}
          <span className="sr-only"> {label}: show these devices</span>
        </Link>
      ) : shown}
      {href && typeof devices === 'number' && (
        <Link href={href} className="mt-1 block w-fit text-xs underline underline-offset-4" aria-label={`${devices} device${devices === 1 ? '' : 's'} (${label}): show them`} data-testid="figure-drill" data-devices={devices}>
          {devices} device{devices === 1 ? '' : 's'}
        </Link>
      )}
      {hint && <div className="mt-1 text-xs text-muted-foreground">{hint}</div>}
    </div>
  );
}

export function Definition({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex gap-2 rounded-md border bg-muted/40 p-3 text-xs text-muted-foreground">
      <Info className="h-4 w-4 shrink-0 mt-0.5" />
      <div className="space-y-1">{children}</div>
    </div>
  );
}

export function Empty({ children }: { children: React.ReactNode }) {
  return <p className="rounded-md border border-dashed p-6 text-center text-sm text-muted-foreground">{children}</p>;
}

export function Section({ title, note, children }: { title: string; note?: React.ReactNode; children: React.ReactNode }) {
  return (
    <section className="space-y-2">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h2 className="text-base font-semibold">{title}</h2>
        {note && <span className="text-xs text-muted-foreground">{note}</span>}
      </div>
      {children}
    </section>
  );
}

/** A plain table that scrolls inside its own box rather than widening the page. */
export function Table({ head, rows, empty }: { head: React.ReactNode[]; rows: React.ReactNode[][]; empty: React.ReactNode }) {
  if (!rows.length) return <Empty>{empty}</Empty>;
  return (
    <ScrollRegion label="Table" className="rounded-md border bg-background overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="border-b bg-muted/50">
            {head.map((h, i) => <th key={i} className={cn('px-3 py-2 font-medium whitespace-nowrap', i === 0 ? 'text-left' : 'text-right')}>{h}</th>)}
          </tr>
        </thead>
        <tbody className="divide-y">
          {rows.map((r, i) => (
            <tr key={i}>
              {r.map((c, j) => <td key={j} className={cn('px-3 py-2', j === 0 ? 'text-left' : 'text-right tabular-nums whitespace-nowrap')}>{c}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollRegion>
  );
}

/**
 * 0.166 (ux.security-center-refusal-flash): drawn while the session's
 * permissions are still being read, so a page never refuses someone it is
 * about to allow (lib/permission-gate.ts).
 */
export function PermissionChecking() {
  return (
    <p role="status" data-testid="permission-checking" className="text-sm text-muted-foreground">
      Checking your permissions…
    </p>
  );
}

export function Refused({ error }: { error: unknown }) {
  const status = (error as { response?: { status?: number } } | null)?.response?.status;
  return (
    <div className="rounded-md border border-destructive/40 bg-destructive/5 p-4 text-sm">
      {status === 403 ? 'This report is not available to you: ' : 'The report could not be loaded: '}
      {apiMessage(error, 'try again shortly.')}
    </div>
  );
}

export const pct = (n: number | null | undefined) => (n === null || n === undefined ? 'No data' : `${n}%`);
export const where = (b: Ref | null | undefined, s?: Ref | null) => [b?.name ?? 'No customer', s === undefined ? null : s?.name ?? 'No site'].filter(Boolean).join(' · ');

export function duration(min: number | null | undefined): string {
  if (min === null || min === undefined) return '—';
  if (min < 1) return '< 1 min';
  if (min < 90) return `${Math.round(min)} min`;
  const h = min / 60;
  if (h < 48) return `${Math.round(h * 10) / 10} h`;
  return `${Math.round((h / 24) * 10) / 10} d`;
}

export function ago(iso: string | null | undefined): string {
  if (!iso) return 'never';
  const s = Math.max(0, Math.round((Date.now() - Date.parse(iso)) / 1000));
  if (s < 3600) return `${Math.max(1, Math.floor(s / 60))} min ago`;
  const h = Math.floor(s / 3600);
  if (h < 48) return `${h} h ago`;
  return `${Math.floor(h / 24)} d ago`;
}

export function Generated({ at }: { at: string | undefined }) {
  return at ? <span>Computed {new Date(at).toLocaleString()} from stored data</span> : null;
}

/**
 * What data retention (0.34) leaves an alert report able to see. Resolved
 * alerts are deleted RETENTION_ALERT_DAYS after they were resolved, so every
 * alert first raised inside that many days is still stored, and a longer
 * period is incomplete. Said on the page, never left for the reader to guess.
 */
export interface RetentionCoverage { alertDays: number; periodDays: number; complete: boolean; coversDays: number }
export function RetentionNote({ r }: { r?: RetentionCoverage }) {
  if (!r) return null;
  return (
    <div className={`flex gap-2 rounded-md border p-3 text-xs ${r.complete ? 'bg-muted/40 text-muted-foreground' : 'border-status-warning-base/40 bg-status-warning-soft'}`} data-testid="retention-note">
      <Info className="h-4 w-4 shrink-0 mt-0.5" />
      <p>
        {r.complete
          ? <>Resolved alerts are kept for {r.alertDays} days after they are resolved (data retention), so this report can cover the last {r.alertDays} days and this {r.periodDays}-day period is complete.</>
          : <>Resolved alerts are deleted {r.alertDays} days after they are resolved (data retention). This report can cover only the last {r.coversDays} days: for the rest of this {r.periodDays}-day period, alerts that were resolved are no longer stored and are not counted.</>}
      </p>
    </div>
  );
}
