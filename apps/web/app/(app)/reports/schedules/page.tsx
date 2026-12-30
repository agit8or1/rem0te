'use client';

import { DeliveryDiagnostics } from '@/components/reports/delivery-diagnostics';
import { SavedFilters, SAVED_FILTER_REPORTS } from '@/components/reports/saved-filters';
import { useState } from 'react';
import { useHydrated, useLocationSearch } from '@/lib/client-hooks';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Trash2 } from 'lucide-react';
import { api, businessesApi, reportSchedulesApi, sitesApi, type ReportScheduleInput, type ScheduledReportKey, type ScheduleFormat } from '@/lib/api-client';
import { APP_DEVICE_STATES, LIFECYCLE_DEVICE_STATES, TENANT_LINK_REPORTS, VULN_DEVICE_STATES, controlOptions, keepCatalogControl, readExportPrefill, type CatalogControl } from '@/lib/schedule-export-link';
import { STATE_LABEL, type DeviceState } from '@/lib/vulnerabilities';
import { CATEGORY_LABEL, FILTER_LABEL, SEVERITY_LABEL } from '@/lib/security-compliance';
import { usePermissions, CAP } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { apiError } from '@/components/security-controls/shared';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';
import { EmailOffNotice } from '@/components/email/recipients-card';
import { useMayOwnSchedules } from '@/components/reports/report-kit';

/**
 * Scheduled reports (0.34): a report emailed weekly or monthly to confirmed
 * addresses. Evaluated as the schedule's owner at send time — their access is
 * re-checked then, and the schedule switches itself off if they lost it.
 * Creating or changing one needs fresh authentication.
 *
 * 0.131 (sec.reports): the Security & Compliance report is offered only to
 * someone holding security:view, as the server requires; its file is a PDF
 * and it is a snapshot of the current scores and findings, not a period.
 *
 * 0.135 (sec.reports-scheduled-exports): the Center's findings and device
 * score exports too, attached as CSV or JSON (the format the server
 * offers each report, SCHEDULE_FORMATS), a findings schedule with the
 * Center's status, severity and category filters. Like the PDF, they need
 * security:view and are a snapshot, not a period.
 *
 * 0.138 (§130): the control filter too (sec.reports-schedule-control-filter),
 * a picker offering only the catalog the server sends with the findings read
 * (facets.controls); and the Center's "Schedule this export" link
 * (sec.reports-export-schedule-link) arrives here with the view's filters
 * and a format, which only fill the form (readExportPrefill).
 *
 * 0.146 (§138, sec.reports-vulnerability-exports-schedule): the
 * Vulnerabilities page's two exports too, CSV or JSON, each with its one
 * closed filter: the CVE list's "known exploited only" and the device list's
 * exposure state. The server checks both with the vulnerability service's
 * own parser.
 *
 * 0.152 (§144, sec.vuln-third-party-exports): the third-party (possible)
 * view's two exports, CSV or JSON: by product (no filter) and by device (one
 * third-party state). Every row of either file says "possible".
 *
 * 0.251 (§252, sec.app-lifecycle-exports): the End of support view's two
 * exports, CSV or JSON: by product line (no filter) and by device (one
 * end-of-support state). Lifecycle reporting, never a vulnerability finding.
 */
const REPORTS: { id: ScheduledReportKey; label: string }[] = [
  { id: 'patch-compliance', label: 'Patch compliance' }, { id: 'agent-coverage', label: 'Agent coverage' },
  { id: 'alert-frequency', label: 'Alert frequency' }, { id: 'offline-time', label: 'Offline time' },
  // 0.284 (rep.period-summary, §291): one customer's figures over the period, as data.
  { id: 'period-summary', label: 'Period summary (JSON)' },
  { id: 'security-summary', label: 'Security & Compliance (PDF)' },
  { id: 'security-findings', label: 'Security findings (CSV or JSON)' },
  { id: 'security-devices', label: 'Security device scores (CSV or JSON)' },
  { id: 'security-vulnerabilities', label: 'Vulnerabilities by CVE (CSV or JSON)' },
  { id: 'security-vulnerable-devices', label: 'Vulnerabilities by device (CSV or JSON)' },
  { id: 'security-app-lifecycle', label: 'Application end of support by product line (CSV or JSON)' },
  { id: 'security-app-lifecycle-devices', label: 'Application end of support by device (CSV or JSON)' },
  { id: 'security-third-party', label: 'Third-party applications: possible CVEs by product (CSV or JSON)' },
  { id: 'security-third-party-devices', label: 'Third-party applications: possible CVEs by device (CSV or JSON)' },
];
const SECURITY = 'security-summary';
/** The security reports: security:view, a snapshot of the current scores and findings. */
const SECURITY_REPORTS: readonly string[] = ['security-summary', 'security-findings', 'security-devices', 'security-vulnerabilities', 'security-vulnerable-devices', 'security-app-lifecycle', 'security-app-lifecycle-devices', 'security-third-party', 'security-third-party-devices'];
/** 0.146: the Vulnerabilities page's two exports, each with its one filter; 0.152: the third-party devices export's state; 0.251: the end-of-support devices export's. */
const VULN_REPORTS: readonly string[] = ['security-vulnerabilities', 'security-vulnerable-devices', 'security-third-party-devices', 'security-app-lifecycle-devices'];
/** 0.251: the end-of-support device states in words (the web's DEVICE_LIFECYCLE_WORD). */
const LIFECYCLE_STATE_TEXT: Record<string, string> = { ended: 'Past end of support', ending: 'Ending soon', none_found: 'None found', unknown: 'Unknown', not_assessed: 'Not assessed' };
/** 0.152: the third-party states in words (the API's APP_STATE_LABEL). */
const APP_STATE_TEXT: Record<string, string> = { possible: 'Possible matches', none_found: 'No possible match found', unknown: 'Unknown', not_applicable: 'Not assessed' };
/** The formats each report is attached as, the first being the default (the server's SCHEDULE_FORMATS). */
const FORMATS: Record<ScheduledReportKey, readonly ScheduleFormat[]> = {
  'patch-compliance': ['csv'], 'agent-coverage': ['csv'], 'alert-frequency': ['csv'], 'offline-time': ['csv'],
  'security-summary': ['pdf'], 'security-findings': ['csv', 'json'], 'security-devices': ['csv', 'json'],
  'security-vulnerabilities': ['csv', 'json'], 'security-vulnerable-devices': ['csv', 'json'],
  'security-app-lifecycle': ['csv', 'json'], 'security-app-lifecycle-devices': ['csv', 'json'],
  'security-third-party': ['csv', 'json'], 'security-third-party-devices': ['csv', 'json'],
  'period-summary': ['json'],
};
const FORMAT_LABEL: Record<ScheduleFormat, string> = { csv: 'CSV', pdf: 'PDF', json: 'JSON' };
const DAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday'];
const STATUS: Record<string, string> = { sending: 'sending (interrupted if old)', sent: 'sent', partial: 'partly sent', failed: 'failed', blocked: 'blocked by containment', missed: 'missed' };

type Delivery = { period: string; status: string; dueAt: string; finishedAt: string | null; rows: number | null; detail: { reason?: string; why?: string } | null };
type Schedule = {
  id: string; report: ScheduledReportKey; businessId: string | null; tenantId?: string | null; siteId: string | null; params: { silentDays?: number };
  frequency: 'weekly' | 'monthly'; dayOfWeek: number | null; dayOfMonth: number | null; time: string; timeZone: string; describe: string | null; periodDays: number;
  attachCsv: boolean; format: ScheduleFormat; filters: { status?: string; severity?: string; category?: string; controlId?: string; kev?: string; state?: string } | null;
  enabled: boolean; disabledReason: string | null; nextRunAt: string | null; ownerId: string;
  recipients: { id: string; address: string | null; label: string | null; confirmed: boolean }[]; deliveries: Delivery[];
};
type ListData = { schedules: Schedule[]; recipients: { id: string; address: string; label: string | null }[]; email: { enabled: boolean }; may: { create: boolean }; tenants?: { id: string; name: string }[] };

/**
 * "Schedule this report" on a report page (0.35) opens this page with the
 * report and its filters in the address bar. Read once, after mount; nothing
 * here is trusted — the server validates the schedule as it would any other.
 * A schedule covers 7 days (weekly) or 30 (monthly), so a report open on
 * another period is prefilled weekly and the page says so.
 */
type Prefill = { businessId: string | null; tenantId: string | null; form: Partial<ReportScheduleInput>; label: string; periodNote: string | null };
function readPrefill(search: string): Prefill | null {
  try {
    const q = new URLSearchParams(search);
    const r = REPORTS.find((x) => x.id === q.get('report'));
    if (!r) return null;
    const id = (k: string) => (/^[A-Za-z0-9_-]{8,64}$/.test(q.get(k) ?? '') ? q.get(k)! : null);
    const silent = Number(q.get('silentDays'));
    const days = q.get('days');
    const monthly = days === '30';
    // 0.138: a Center export link's format and filters, closed values only (unknown ones are dropped).
    const exp = readExportPrefill(search);
    return {
      businessId: id('businessId'),
      // 0.150 (§142): a tenant's level, from a Center link only (readExportPrefill: the three reports, a well-formed id).
      tenantId: exp && exp.report === r.id ? exp.tenantId : null,
      label: r.label,
      form: {
        report: r.id, siteId: id('siteId'),
        ...(r.id === 'agent-coverage' && [1, 3, 7, 14, 30, 90].includes(silent) ? { silentDays: silent } : {}),
        ...(monthly ? { frequency: 'monthly' as const, dayOfMonth: 1, dayOfWeek: null } : {}),
        ...(exp && exp.report === r.id ? { format: exp.format as ScheduleFormat, filters: exp.filters, ...(exp.attach ? { attachCsv: true } : {}) } : {}),
      },
      periodNote: days && days !== '7' && days !== '30'
        ? `The report was open on the last ${days === '1' ? '24 hours' : `${days} days`}. A schedule covers the last 7 days (weekly) or 30 days (monthly), so check Every below.`
        : null,
    };
  } catch {
    return null;
  }
}

const browserZone = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch { return 'UTC'; } };
const blank = (): ReportScheduleInput => ({ report: 'patch-compliance', frequency: 'weekly', dayOfWeek: 1, dayOfMonth: null, time: '08:00', timeZone: browserZone(), attachCsv: false, recipientIds: [], enabled: true });

export default function ReportSchedulesPage() {
  const { user, isPlatformAdmin, businessId: ownBusiness, can } = usePermissions();
  const offered = REPORTS.filter((r) => !SECURITY_REPORTS.includes(r.id) || can(CAP.SECURITY_VIEW));
  const qc = useQueryClient();
  // A Platform Admin picks every customer (''), one customer (its id) or, from 0.150, one tenant ('t:' + its id).
  const [picked, setPicked] = useState('');
  const tenantId = isPlatformAdmin && picked.startsWith('t:') ? picked.slice(2) : null;
  const businessId = isPlatformAdmin ? (tenantId ? null : picked || null) : ownBusiness;
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const fail = (e: unknown) => setNotice({ ok: false, text: apiError(e).message });
  // The same rule as the "Schedule this report" link (report-kit.tsx), mirroring the API's mayOwn.
  const allowed = useMayOwnSchedules();
  // undefined until the address bar has been read (after mount).
  const [prefill, setPrefill] = useState<Prefill | null | undefined>(undefined);
  // 0.198.2: this and the adjustments below happen during render, each when what it follows changes, not in effects.
  const hydrated = useHydrated();
  const search = useLocationSearch();
  if (hydrated && prefill === undefined) setPrefill(readPrefill(search));
  // A Platform Admin arrives on the report's business; anyone else always works in their own.
  const [pickedFor, setPickedFor] = useState({ prefill, isPlatformAdmin });
  if (pickedFor.prefill !== prefill || pickedFor.isPlatformAdmin !== isPlatformAdmin) {
    setPickedFor({ prefill, isPlatformAdmin });
    if (isPlatformAdmin) {
      if (prefill?.businessId) setPicked(prefill.businessId);
      else if (prefill?.tenantId) setPicked(`t:${prefill.tenantId}`);
    }
  }

  const { data, error } = useQuery<ListData>({ queryKey: ['report-schedules', businessId, tenantId], queryFn: () => reportSchedulesApi.list(businessId, tenantId).then((r) => r.data.data), enabled: allowed, retry: false });
  // 0.150: a tenant's schedule names only the Center's three reports that read a tenant.
  // 0.284: a period summary is one customer's, so it is offered only once a customer is chosen.
  const shown = tenantId ? offered.filter((r) => (TENANT_LINK_REPORTS as readonly string[]).includes(r.id)) : businessId ? offered : offered.filter((r) => r.id !== 'period-summary');
  const tenantName = (id: string) => data?.tenants?.find((t) => t.id === id)?.name ?? 'a tenant';
  const { data: businesses } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['businesses-for-schedules'], queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])), enabled: isPlatformAdmin,
  });
  const { data: sites } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['sites-for-schedules', businessId], queryFn: () => sitesApi.list(businessId ?? undefined).then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])), enabled: !!businessId,
  });
  // 0.138: the control catalog for the findings filter, from the findings read's facets (the server's CONTROLS).
  const wantsCatalog = can(CAP.SECURITY_VIEW) && !!data;
  const { data: catalog } = useQuery<CatalogControl[]>({
    queryKey: ['security-compliance', 'controls-catalog', businessId, tenantId],
    queryFn: () => api.get('/security/compliance/findings', { params: { page: 1, pageSize: 1, ...(businessId ? { customerId: businessId } : tenantId ? { tenantId } : {}) } }).then((r) => (r.data?.data?.facets?.controls ?? []) as CatalogControl[]),
    enabled: wantsCatalog, retry: false, staleTime: 300_000,
  });
  const controlTitle = (id: string) => catalog?.find((c) => c.id === id)?.title ?? id;
  const bizName = (id: string | null) => (id ? businesses?.find((b) => b.id === id)?.name ?? (id === ownBusiness ? 'Your customer' : id) : 'All customers');

  const [editing, setEditing] = useState<string | null>(null);
  // A schedule keeps its business; an edit names the one it already has.
  const [editingBiz, setEditingBiz] = useState<string | null>(null);
  const [editingTenant, setEditingTenant] = useState<string | null>(null);
  const [form, setForm] = useState<ReportScheduleInput>(blank());
  // 0.174 (rep.delivery-diagnostics): which schedule's delivery history is open.
  const [diagOpen, setDiagOpen] = useState<string | null>(null);
  const askSchedule = useAsks('reports.schedule');
  const prefillApplies = !!prefill && (isPlatformAdmin ? prefill.businessId === businessId && (prefill.tenantId ?? null) === tenantId : !!businessId && !prefill.tenantId);
  // The form starts again when the business, tenant or prefill changes (and once after hydration, as on mount).
  const [formFor, setFormFor] = useState<{ businessId: string | null; tenantId: string | null; prefill: Prefill | null | undefined; prefillApplies: boolean } | null>(null);
  if (hydrated && (!formFor || formFor.businessId !== businessId || formFor.tenantId !== tenantId || formFor.prefill !== prefill || formFor.prefillApplies !== prefillApplies)) {
    setFormFor({ businessId, tenantId, prefill, prefillApplies });
    setEditing(null);
    const base = tenantId ? { ...blank(), report: 'security-summary' as ScheduledReportKey, format: 'pdf' as ScheduleFormat } : blank();
    setForm(prefill && prefillApplies ? { ...base, ...prefill.form } : base);
  }
  // A prefilled control the catalog does not list (in its category) is dropped once the catalog is read; an edit keeps what is stored.
  const controlId = form.filters?.controlId;
  const [checkedFor, setCheckedFor] = useState<{ catalog: CatalogControl[] | undefined; editing: string | null; controlId: string | null | undefined } | null>(null);
  if (!checkedFor || checkedFor.catalog !== catalog || checkedFor.editing !== editing || checkedFor.controlId !== controlId) {
    setCheckedFor({ catalog, editing, controlId });
    if (catalog && !editing) {
      setForm((f) => (f.filters?.controlId && !keepCatalogControl(f.filters.controlId, catalog, f.filters.category) ? { ...f, filters: { ...f.filters, controlId: null } } : f));
    }
  }
  const refresh = () => qc.invalidateQueries({ queryKey: ['report-schedules'] });
  const save = useMutation({
    mutationFn: () => {
      const body: ReportScheduleInput = {
        ...form, businessId: businessId ?? null, ...(tenantId ? { tenantId } : {}), siteId: tenantId ? null : form.siteId || null,
        dayOfWeek: form.frequency === 'weekly' ? form.dayOfWeek ?? 1 : null, dayOfMonth: form.frequency === 'monthly' ? form.dayOfMonth ?? 1 : null,
        ...(form.report === 'agent-coverage' ? {} : { silentDays: undefined }),
        format: FORMATS[form.report].includes(form.format ?? FORMATS[form.report][0]) ? form.format ?? FORMATS[form.report][0] : FORMATS[form.report][0],
        filters: form.report === 'security-findings' || VULN_REPORTS.includes(form.report) ? form.filters ?? null : null,
      };
      return (editing ? reportSchedulesApi.update(editing, { ...body, businessId: editingBiz, tenantId: editingTenant }) : reportSchedulesApi.create(body)).then(() => undefined);
    },
    onSuccess: () => {
      setNotice({ ok: true, text: editing ? 'Schedule saved. You are now its owner: it is evaluated with your access.' : 'Schedule created.' });
      setEditing(null); setForm(blank()); refresh();
      // Used: a reload must not prefill it again.
      if (prefill) { setPrefill(null); try { window.history.replaceState(null, '', window.location.pathname); } catch { /* no history */ } }
    },
    onError: fail,
  });
  const toggle = useMutation({ mutationFn: (s: Schedule) => reportSchedulesApi.update(s.id, { enabled: !s.enabled }), onSuccess: () => refresh(), onError: fail });
  const remove = useMutation({ mutationFn: (id: string) => reportSchedulesApi.remove(id), onSuccess: () => { setNotice({ ok: true, text: 'Schedule deleted.' }); refresh(); }, onError: fail });
  const edit = (s: Schedule) => {
    setEditing(s.id);
    setEditingBiz(s.businessId);
    setEditingTenant(s.tenantId ?? null);
    setForm({ report: s.report, siteId: s.siteId, frequency: s.frequency, dayOfWeek: s.dayOfWeek, dayOfMonth: s.dayOfMonth, time: s.time, timeZone: s.timeZone, attachCsv: s.attachCsv, format: s.format, filters: s.filters, recipientIds: s.recipients.map((r) => r.id), enabled: s.enabled, ...(s.params?.silentDays ? { silentDays: s.params.silentDays } : {}) });
  };
  const set = (p: Partial<ReportScheduleInput>) => setForm((f) => ({ ...f, ...p }));

  if (!user) return null;
  return (
    <div className="space-y-4 p-4 md:p-6">
      <PageHeader title="Scheduled reports" description="A report emailed every week or month to confirmed addresses, computed with its owner's access at the time it is sent." />
      {!allowed ? <p className="text-sm text-muted-foreground">Scheduled reports are set up by a Business Owner, or by a Platform Admin.</p> : (
        <>
          {isPlatformAdmin && (
            <div className="space-y-1">
              <Label htmlFor="sched-business">Customer</Label>
              <select id="sched-business" className="w-full rounded-md border bg-background p-2 text-sm md:w-96" value={picked} onChange={(e) => { setPicked(e.target.value); setNotice(null); }}>
                <option value="">All customers (platform-wide reports)</option>
                {(data?.tenants?.length ?? 0) > 0 && (
                  <optgroup label="One tenant (Security & Compliance reports)">
                    {data!.tenants!.map((t) => <option key={`t:${t.id}`} value={`t:${t.id}`}>{`Tenant: ${t.name}`}</option>)}
                  </optgroup>
                )}
                <optgroup label="One customer">
                  {(businesses ?? []).map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                </optgroup>
              </select>
            </div>
          )}
          {notice && <div className={`rounded-md border p-3 text-sm ${notice.ok ? 'border-status-success-base/40 bg-status-success-soft text-status-success' : 'border-destructive/40 bg-destructive/10 text-status-critical'}`}>{notice.text}</div>}
          {error ? <p className="text-sm text-muted-foreground">{apiError(error).message}</p> : null}
          <EmailOffNotice enabled={data?.email.enabled} />
          <Card data-testid="report-schedules">
            <CardHeader><CardTitle className="text-sm">Schedules {tenantId ? `for the tenant ${tenantName(tenantId)}` : businessId ? `for ${bizName(businessId)}` : isPlatformAdmin ? '(every customer)' : ''}</CardTitle></CardHeader>
            <CardContent className="space-y-2 text-sm">
              {data && data.schedules.length === 0 && <p className="text-muted-foreground">No scheduled reports yet.</p>}
              {data?.schedules.map((s) => (
                <div key={s.id} className="space-y-1 rounded-md border p-3">
                  <div className="flex flex-wrap items-center gap-2">
                    <strong>{REPORTS.find((r) => r.id === s.report)?.label ?? s.report}</strong>
                    <span className="text-muted-foreground">{s.tenantId ? `Tenant: ${tenantName(s.tenantId)}` : bizName(s.businessId)}{s.siteId ? ` · ${sites?.find((x) => x.id === s.siteId)?.name ?? 'one site'}` : ''}</span>
                    {s.enabled ? <Badge>on</Badge> : <Badge variant="outline">off</Badge>}
                    {s.attachCsv && <Badge variant="secondary">{`${FORMAT_LABEL[s.format] ?? (s.report === SECURITY ? 'PDF' : 'CSV')} attached`}</Badge>}
                    {/* 0.190 (ux.report-schedules-phone-overflow): the four actions wrap on a phone instead of pushing the row sideways. */}
                    <div className="ml-auto flex flex-wrap justify-end gap-1">
                      {s.businessId === businessId && (s.tenantId ?? null) === tenantId
                        ? <Button size="sm" variant="outline" onClick={() => edit(s)}>Edit</Button>
                        : <Button size="sm" variant="outline" onClick={() => setPicked(s.tenantId ? `t:${s.tenantId}` : s.businessId ?? '')}>{s.tenantId ? 'Open its tenant' : 'Open its customer'}</Button>}
                      <Button size="sm" variant="outline" disabled={toggle.isPending} onClick={() => toggle.mutate(s)}>{s.enabled ? 'Switch off' : 'Switch on'}</Button>
                      <Button size="sm" variant="outline" aria-expanded={diagOpen === s.id} data-testid="delivery-diagnostics-open" onClick={() => setDiagOpen(diagOpen === s.id ? null : s.id)}>Deliveries</Button>
                      <Button size="sm" variant="ghost" aria-label="Delete schedule" disabled={remove.isPending} onClick={() => remove.mutate(s.id)}><Trash2 className="h-4 w-4" /></Button>
                    </div>
                  </div>
                  <p className="text-muted-foreground">{s.describe ?? `${s.frequency} at ${s.time} (${s.timeZone})`} · {SECURITY_REPORTS.includes(s.report) ? 'the current scores and findings' : `covers the last ${s.periodDays} days`}{s.filters && Object.keys(s.filters).length ? ` · ${[s.filters.status ? FILTER_LABEL[s.filters.status as keyof typeof FILTER_LABEL] ?? s.filters.status : null, s.filters.severity ? SEVERITY_LABEL[s.filters.severity] ?? s.filters.severity : null, s.filters.category ? CATEGORY_LABEL[s.filters.category] ?? s.filters.category : null, s.filters.controlId ? controlTitle(s.filters.controlId) : null, s.filters.kev === 'only' ? 'known exploited (KEV)' : null, s.filters.state ? (s.report === 'security-third-party-devices' ? APP_STATE_TEXT[s.filters.state] : s.report === 'security-app-lifecycle-devices' ? LIFECYCLE_STATE_TEXT[s.filters.state] : STATE_LABEL[s.filters.state as DeviceState]) ?? s.filters.state : null].filter(Boolean).join(', ')} only` : ''} · next: {s.nextRunAt ? new Date(s.nextRunAt).toLocaleString() : '—'}</p>
                  {s.disabledReason && <p className="text-xs text-destructive">{s.disabledReason}</p>}
                  <p className="text-xs">To: {s.recipients.map((r) => (r.address ? `${r.address}${r.confirmed ? '' : ' (not confirmed)'}` : 'a removed address')).join(', ')}</p>
                  {diagOpen === s.id && <DeliveryDiagnostics scheduleId={s.id} />}
                  {s.deliveries.length > 0 && (
                    <ul className="text-xs text-muted-foreground">
                      {s.deliveries.map((d) => (
                        <li key={d.period}>{new Date(d.dueAt).toLocaleString()} — {STATUS[d.status] ?? d.status}{d.rows !== null ? ` · ${d.rows} ${s.report === SECURITY || s.report === 'security-devices' || s.report === 'security-vulnerable-devices' || s.report === 'security-third-party-devices' || s.report === 'security-app-lifecycle-devices' || s.report === 'period-summary' ? 'devices' : 'rows'}` : ''}{d.detail?.why ? ` · ${d.detail.why}` : d.detail?.reason ? ` · ${d.detail.reason}` : ''}</li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </CardContent>
          </Card>
          {(data?.may.create || editing) && data && (
            <Card data-testid="report-schedule-form">
              <CardHeader><CardTitle className="text-sm">{editing ? 'Edit schedule' : 'New schedule'}</CardTitle></CardHeader>
              <CardContent className="space-y-3 text-sm">
                {!editing && prefill && prefillApplies && (
                  <div className="rounded-md border bg-muted/40 p-3 text-xs" data-testid="schedule-prefill">
                    Prefilled from the {prefill.label} report with its filters. Choose when it is sent and who receives it.
                    {prefill.periodNote ? <> {prefill.periodNote}</> : null}
                  </div>
                )}
                <div className="grid gap-3 md:grid-cols-3">
                  <div className="space-y-1"><Label htmlFor="sf-report">Report</Label>
                    <select id="sf-report" className="w-full rounded-md border bg-background p-2" value={form.report} onChange={(e) => { const report = e.target.value as ScheduledReportKey; set({ report, format: FORMATS[report][0], filters: null }); }}>{shown.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}</select>
                  </div>
                  {businessId && form.report !== 'period-summary' && (
                    <div className="space-y-1"><Label htmlFor="sf-site">Site</Label>
                      <select id="sf-site" className="w-full rounded-md border bg-background p-2" value={form.siteId ?? ''} onChange={(e) => set({ siteId: e.target.value || null })}>
                        <option value="">Every site</option>{(sites ?? []).map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
                      </select>
                    </div>
                  )}
                  {FORMATS[form.report].length > 1 && (
                    <div className="space-y-1"><Label htmlFor="sf-format">Attach as</Label>
                      <select id="sf-format" data-testid="schedule-format" className="w-full rounded-md border bg-background p-2" value={form.format ?? FORMATS[form.report][0]} onChange={(e) => set({ format: e.target.value as ScheduleFormat })}>
                        {FORMATS[form.report].map((f) => <option key={f} value={f}>{FORMAT_LABEL[f]}</option>)}
                      </select>
                    </div>
                  )}
                  {form.report === 'agent-coverage' && (
                    <div className="space-y-1"><Label htmlFor="sf-silent">Not heard from in</Label>
                      <select id="sf-silent" className="w-full rounded-md border bg-background p-2" value={form.silentDays ?? 7} onChange={(e) => set({ silentDays: Number(e.target.value) })}>{[1, 3, 7, 14, 30, 90].map((n) => <option key={n} value={n}>{n} days</option>)}</select>
                    </div>
                  )}
                </div>
                {/* 0.174 (rep.saved-filters): a saved filter only fills this form; Create or Save is checked as any other. */}
                {!tenantId && (SAVED_FILTER_REPORTS as readonly string[]).includes(form.report) && (
                  <SavedFilters report={form.report} businessId={businessId ?? ''} allowSave={false} current={{}}
                    apply={(savedBiz, f) => set({
                      ...(f.siteId && savedBiz && savedBiz === businessId ? { siteId: f.siteId } : {}),
                      ...(f.silentDays && form.report === 'agent-coverage' ? { silentDays: Number(f.silentDays) } : {}),
                      ...(form.report === 'security-findings' ? { filters: { status: f.status ?? null, severity: f.severity ?? null, category: f.category ?? null, controlId: f.controlId ?? null } } : {}),
                    })} />
                )}
                {form.report === 'security-findings' && (
                  <div className="grid gap-3 md:grid-cols-4" data-testid="schedule-findings-filters">
                    <div className="space-y-1"><Label htmlFor="sf-status">Status</Label>
                      <select id="sf-status" className="w-full rounded-md border bg-background p-2" value={form.filters?.status ?? ''} onChange={(e) => set({ filters: { ...form.filters, status: e.target.value || null } })}>
                        <option value="">Every status</option>{Object.entries(FILTER_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                      </select>
                    </div>
                    <div className="space-y-1"><Label htmlFor="sf-severity">Severity</Label>
                      <select id="sf-severity" className="w-full rounded-md border bg-background p-2" value={form.filters?.severity ?? ''} onChange={(e) => set({ filters: { ...form.filters, severity: e.target.value || null } })}>
                        <option value="">Every severity</option>{Object.entries(SEVERITY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                      </select>
                    </div>
                    <div className="space-y-1"><Label htmlFor="sf-category">Category</Label>
                      <select id="sf-category" className="w-full rounded-md border bg-background p-2" value={form.filters?.category ?? ''}
                        onChange={(e) => { const category = e.target.value || null; set({ filters: { ...form.filters, category, controlId: keepCatalogControl(form.filters?.controlId, catalog, category) } }); }}>
                        <option value="">Every category</option>{Object.entries(CATEGORY_LABEL).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                      </select>
                    </div>
                    <div className="space-y-1"><Label htmlFor="sf-control">Control</Label>
                      <select id="sf-control" data-testid="schedule-control" className="w-full rounded-md border bg-background p-2" value={form.filters?.controlId ?? ''} onChange={(e) => set({ filters: { ...form.filters, controlId: e.target.value || null } })}>
                        <option value="">Every control</option>
                        {controlOptions(catalog, form.filters?.category).map((c) => <option key={c.id} value={c.id}>{c.title}</option>)}
                        {form.filters?.controlId && !keepCatalogControl(form.filters.controlId, catalog, form.filters.category)
                          ? <option value={form.filters.controlId}>{`${form.filters.controlId} (${catalog ? 'not in the catalog: saving is refused' : 'loading the catalog'})`}</option> : null}
                      </select>
                    </div>
                  </div>
                )}
                {form.report === 'security-vulnerabilities' && (
                  <label className="flex items-center gap-2" data-testid="schedule-vuln-filters">
                    <input type="checkbox" checked={form.filters?.kev === 'only'} onChange={(e) => set({ filters: e.target.checked ? { kev: 'only' } : null })} data-testid="schedule-kev" />
                    Known exploited (KEV) only (needs the KEV feed on; with it off the list is empty)
                  </label>
                )}
                {form.report === 'security-vulnerable-devices' && (
                  <div className="grid gap-3 md:grid-cols-3" data-testid="schedule-vuln-filters">
                    <div className="space-y-1"><Label htmlFor="sf-state">Exposure</Label>
                      <select id="sf-state" data-testid="schedule-state" className="w-full rounded-md border bg-background p-2" value={form.filters?.state ?? ''} onChange={(e) => set({ filters: e.target.value ? { state: e.target.value } : null })}>
                        <option value="">Every device</option>{VULN_DEVICE_STATES.map((k) => <option key={k} value={k}>{STATE_LABEL[k]}</option>)}
                      </select>
                    </div>
                  </div>
                )}
                {form.report === 'security-third-party-devices' && (
                  <div className="grid gap-3 md:grid-cols-3" data-testid="schedule-vuln-filters">
                    <div className="space-y-1"><Label htmlFor="sf-app-state">Third-party state</Label>
                      <select id="sf-app-state" data-testid="schedule-app-state" className="w-full rounded-md border bg-background p-2" value={form.filters?.state ?? ''} onChange={(e) => set({ filters: e.target.value ? { state: e.target.value } : null })}>
                        <option value="">Every device</option>{APP_DEVICE_STATES.map((k) => <option key={k} value={k}>{APP_STATE_TEXT[k]}</option>)}
                      </select>
                    </div>
                  </div>
                )}
                {form.report === 'security-app-lifecycle-devices' && (
                  <div className="grid gap-3 md:grid-cols-3" data-testid="schedule-vuln-filters">
                    <div className="space-y-1"><Label htmlFor="sf-lifecycle-state">End-of-support state</Label>
                      <select id="sf-lifecycle-state" data-testid="schedule-lifecycle-state" className="w-full rounded-md border bg-background p-2" value={form.filters?.state ?? ''} onChange={(e) => set({ filters: e.target.value ? { state: e.target.value } : null })}>
                        <option value="">Every device</option>{LIFECYCLE_DEVICE_STATES.map((k) => <option key={k} value={k}>{LIFECYCLE_STATE_TEXT[k]}</option>)}
                      </select>
                    </div>
                  </div>
                )}
                {(form.report === 'security-app-lifecycle' || form.report === 'security-app-lifecycle-devices') && (
                  <p className="text-xs text-muted-foreground" data-testid="schedule-lifecycle-note">This is lifecycle reporting, not vulnerability management: vendor end-of-support dates for recognised applications. Unknown stays Unknown in the file, never supported.</p>
                )}
                {form.report === 'period-summary' && (
                  <p className="text-xs text-muted-foreground" data-testid="schedule-period-summary-note">The whole customer&apos;s figures for the {form.frequency === 'weekly' ? '7' : '30'} whole days before it is sent, as a JSON file: availability minutes, patch compliance, security and health bands, encryption, warranty, end of support, alerts, remote support, remediation and monitoring coverage. Every figure says its source, how complete it is and how much is unknown; a day nobody observed is unknown, never available or compliant.</p>
                )}
                {(form.report === 'security-third-party' || form.report === 'security-third-party-devices') && (
                  <p className="text-xs text-muted-foreground" data-testid="schedule-third-party-note">Every row of this file is a possible match, a lead to check: never a confirmed vulnerability, and never counted as exposed.</p>
                )}
                <div className="grid gap-3 md:grid-cols-4">
                  <div className="space-y-1"><Label htmlFor="sf-freq">Every</Label>
                    <select id="sf-freq" className="w-full rounded-md border bg-background p-2" value={form.frequency} onChange={(e) => set({ frequency: e.target.value as 'weekly' | 'monthly' })}><option value="weekly">Week (covers 7 days)</option><option value="monthly">Month (covers 30 days)</option></select>
                  </div>
                  {form.frequency === 'weekly' ? (
                    <div className="space-y-1"><Label htmlFor="sf-dow">On</Label>
                      <select id="sf-dow" className="w-full rounded-md border bg-background p-2" value={form.dayOfWeek ?? 1} onChange={(e) => set({ dayOfWeek: Number(e.target.value) })}>{DAYS.map((d, i) => <option key={d} value={i}>{d}</option>)}</select>
                    </div>
                  ) : (
                    <div className="space-y-1"><Label htmlFor="sf-dom">On day</Label>
                      <select id="sf-dom" className="w-full rounded-md border bg-background p-2" value={form.dayOfMonth ?? 1} onChange={(e) => set({ dayOfMonth: Number(e.target.value) })}>{Array.from({ length: 28 }, (_, i) => i + 1).map((n) => <option key={n} value={n}>{n}</option>)}</select>
                    </div>
                  )}
                  <div className="space-y-1"><Label htmlFor="sf-time">At</Label><Input id="sf-time" type="time" value={form.time} onChange={(e) => set({ time: e.target.value })} /></div>
                  <div className="space-y-1"><Label htmlFor="sf-tz">Time zone</Label><Input id="sf-tz" value={form.timeZone} onChange={(e) => set({ timeZone: e.target.value })} /></div>
                </div>
                <p className="text-xs text-muted-foreground">Days of the month stop at 28 so every month has the day. A time skipped by a daylight-saving change is sent at the change; a time that happens twice is sent once, the first time.</p>
                <div className="space-y-1">
                  <Label>Send to (confirmed addresses of {businessId ? 'this customer' : 'the MSP'})</Label>
                  {data.recipients.length === 0 && <p className="text-xs text-muted-foreground">No confirmed address yet. Add and confirm one under {businessId ? 'Monitoring → Monitoring policies → Notifications' : 'Administration → Email'}.</p>}
                  {data.recipients.map((r) => (
                    <label key={r.id} className="flex items-center gap-2"><input type="checkbox" checked={form.recipientIds.includes(r.id)} onChange={(e) => set({ recipientIds: e.target.checked ? [...form.recipientIds, r.id] : form.recipientIds.filter((x) => x !== r.id) })} />{r.address}{r.label ? <span className="text-muted-foreground"> — {r.label}</span> : null}</label>
                  ))}
                </div>
                <label className="flex items-center gap-2"><input type="checkbox" checked={form.attachCsv} onChange={(e) => set({ attachCsv: e.target.checked })} data-testid="schedule-attach" />{form.report === SECURITY
                  ? 'Attach the report as PDF (the same audited export as Download PDF in the Security & Compliance Center, read as you when it is sent)'
                  : SECURITY_REPORTS.includes(form.report)
                    ? `Attach the export as ${FORMAT_LABEL[form.format ?? FORMATS[form.report][0]]} (the same audited export as the Security & Compliance Center's, read as you when it is sent; refused, never cut, above the row limit)`
                    : 'Attach the report as CSV (the same audited export as Download CSV, with the same row limit)'}</label>
                <div className="flex gap-2">
                  <Button disabled={save.isPending || form.recipientIds.length === 0} onClick={() => save.mutate()}>{`${editing ? 'Save' : 'Create'}${reauthSuffix(askSchedule)}`}</Button>
                  {editing && <Button variant="ghost" onClick={() => { setEditing(null); setForm(blank()); }}>Cancel</Button>}
                </div>
                <p className="text-xs text-muted-foreground">Without an attached file the email carries only a link: recipients sign in to see the report. <Link className="underline" href="/docs">How scheduled reports work</Link>.</p>
              </CardContent>
            </Card>
          )}
        </>
      )}
    </div>
  );
}
