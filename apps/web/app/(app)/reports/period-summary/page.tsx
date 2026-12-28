'use client';

import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { PageHeader } from '@/components/common/page-header';
import { ScrollRegion } from '@/components/common/scroll-region';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Definition, Empty, Figure, Generated, PermissionChecking, Section, apiMessage } from '@/components/reports/report-kit';
import { api, businessesApi } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { permissionGate } from '@/lib/permission-gate';
import { useToast } from '@/hooks/use-toast';
import { cn } from '@/lib/utils';

/**
 * Reports → Period summary (0.301, rep.period-summary-view): a read-only
 * page over GET /reports/period-summary (0.284, §291). The server works out
 * every figure, its source, newest evidence, completeness and unknowns; this
 * page draws them and invents nothing: a figure the reader may not see is
 * shown as left out with the server's reason, never as zero, and a day nobody
 * observed is drawn as unobserved, never as online or compliant.
 *
 * The two per-day charts are hand-drawn SVG like the metric history
 * (components/common/history-chart.tsx): one stacked column a day, each
 * segment a state in the status hues with its word in the legend, hover or
 * arrow keys show the day's numbers, and the same numbers are in a table.
 */

interface Fig {
  source: string; observed_at: string | null; completeness_percent: number; unknown: number;
  values: Record<string, number>; included: boolean; note: string | null;
}
interface Day {
  day: string;
  availability: { online: number; agent_silent: number; offline: number; observed: number; expected: number };
  patch: { compliant: number; not_compliant: number; unknown: number; unobserved: number };
}
interface Summary {
  generatedAt: string; definition: string; business: { id: string; name: string };
  from: string; to: string; days: number; devices: number;
  figures: Record<string, Fig>; series: Day[];
}

const FIGURES: [string, string][] = [
  ['device_counts', 'Device counts'], ['availability_minutes', 'Availability (minutes)'], ['patch_compliance', 'Patch compliance (device-days)'],
  ['security_score_bands', 'Security posture bands'], ['health_score_bands', 'Endpoint health bands'], ['encryption_coverage', 'Encryption'],
  ['warranty', 'Warranty'], ['end_of_support', 'End of support'], ['alerts_by_kind', 'Alerts by kind'],
  ['remote_support', 'Remote support'], ['remediation_outcomes', 'Remediation outcomes'], ['monitoring_coverage', 'Monitoring coverage'],
];
const SOURCE: Record<string, string> = {
  endpoints: 'Devices', staleness_sweep: 'Staleness sweep', patch_history: 'Patch history', security_scores: 'Daily scores',
  security_findings: 'Security checks', warranty: 'Warranty dates', os_servicing: 'OS servicing table', monitor_alerts: 'Monitor alerts',
  support_sessions: 'Support sessions', auto_remediation: 'Automatic remediation', monitor_rules: 'Monitoring policies',
};
const word = (k: string) => {
  const t = k.replace(/^recurring_devices:/, 'devices with recurring ').replace(/_/g, ' ');
  return t.charAt(0).toUpperCase() + t.slice(1);
};
const num = (n: number) => n.toLocaleString();
const when = (s: string | null) => (s ? new Date(s).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : 'No evidence');
const shortDay = (d: string) => new Date(`${d}T00:00:00Z`).toLocaleDateString(undefined, { day: 'numeric', month: 'short', timeZone: 'UTC' });
const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

interface Part { key: string; label: string; fill: string; swatch: string }
const AV_PARTS: Part[] = [
  { key: 'online', label: 'Online', fill: 'fill-status-success-base', swatch: 'bg-status-success-base' },
  { key: 'agent_silent', label: 'Agent silent', fill: 'fill-status-warning-base', swatch: 'bg-status-warning-base' },
  { key: 'offline', label: 'Offline', fill: 'fill-status-critical-base', swatch: 'bg-status-critical-base' },
  { key: 'unobserved', label: 'Unobserved (unknown)', fill: 'fill-status-unknown-base', swatch: 'bg-status-unknown-base' },
];
const PATCH_PARTS: Part[] = [
  { key: 'compliant', label: 'Compliant', fill: 'fill-status-success-base', swatch: 'bg-status-success-base' },
  { key: 'not_compliant', label: 'Not compliant', fill: 'fill-status-critical-base', swatch: 'bg-status-critical-base' },
  { key: 'unknown', label: 'Unknown (stale or no scan)', fill: 'fill-status-warning-base', swatch: 'bg-status-warning-base' },
  { key: 'unobserved', label: 'Unobserved (no row)', fill: 'fill-status-unknown-base', swatch: 'bg-status-unknown-base' },
];

/** One day's parts for a chart: numbers in the order of `parts`, and the total they are a share of. */
type Row = { day: string; v: number[]; total: number };

function Legend({ parts }: { parts: Part[] }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground">
      {parts.map((p) => (
        <li key={p.key} className="flex items-center gap-1.5"><span className={cn('inline-block h-3 w-3 rounded-sm', p.swatch)} aria-hidden="true" />{p.label}</li>
      ))}
    </ul>
  );
}

const CH = 140, PAD_TOP = 6, PAD_BOTTOM = 20, PAD_LEFT = 34;

/** Stacked columns, one a day, each the share of that day's total. A day with nothing expected is drawn as an empty slot. */
function DayColumns({ id, title, rows, parts, unit }: { id: string; title: string; rows: Row[]; parts: Part[]; unit: string }) {
  const [active, setActive] = React.useState<number | null>(null);
  const width = Math.max(320, rows.length * 18 + PAD_LEFT + 8);
  const slot = (width - PAD_LEFT - 8) / Math.max(1, rows.length);
  const bar = Math.max(2, Math.min(28, slot - 2));
  const plotH = CH - PAD_TOP - PAD_BOTTOM;
  const labelEvery = Math.max(1, Math.ceil(rows.length / 8));
  const cur = active !== null ? rows[active] : null;
  const onKey = (e: React.KeyboardEvent) => {
    if (!rows.length) return;
    if (e.key === 'ArrowRight') { e.preventDefault(); setActive((a) => (a === null ? 0 : Math.min(rows.length - 1, a + 1))); }
    if (e.key === 'ArrowLeft') { e.preventDefault(); setActive((a) => (a === null ? rows.length - 1 : Math.max(0, a - 1))); }
    if (e.key === 'Escape') setActive(null);
  };
  return (
    <div className="space-y-2">
      <Legend parts={parts} />
      <div
        role="group" tabIndex={0} aria-label={`${title}, one column a day. Use the arrow keys to read a day.`} onKeyDown={onKey}
        onBlur={() => setActive(null)} className="rounded-md border bg-card p-2 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        data-testid={`period-chart-${id}`}
      >
        <ScrollRegion label={`${title} chart`} className="overflow-x-auto">
          <svg width={width} height={CH} role="img" aria-label={`${title}: ${rows.length} days`} onMouseLeave={() => setActive(null)}>
            {[0, 50, 100].map((g) => {
              const y = PAD_TOP + plotH - (g / 100) * plotH;
              return (
                <g key={g}>
                  <line x1={PAD_LEFT} x2={width - 4} y1={y} y2={y} className="stroke-border" strokeWidth={1} />
                  <text x={PAD_LEFT - 4} y={y + 4} textAnchor="end" className="fill-muted-foreground text-xs">{g}%</text>
                </g>
              );
            })}
            {rows.map((r, i) => {
              const x = PAD_LEFT + i * slot + (slot - bar) / 2;
              let y = PAD_TOP + plotH;
              return (
                <g key={r.day} onMouseEnter={() => setActive(i)} data-day={r.day}>
                  <rect x={PAD_LEFT + i * slot} y={PAD_TOP} width={slot} height={plotH} className={cn('fill-transparent', active === i && 'fill-muted')} />
                  {r.total > 0 && parts.map((p, j) => {
                    const h = (r.v[j] / r.total) * plotH;
                    if (h <= 0) return null;
                    y -= h;
                    return <rect key={p.key} x={x} y={y} width={bar} height={h} className={cn(p.fill, 'stroke-card')} strokeWidth={h > 3 ? 1 : 0} />;
                  })}
                  {i % labelEvery === 0 && <text x={PAD_LEFT + i * slot + slot / 2} y={CH - 6} textAnchor="middle" className="fill-muted-foreground text-xs">{shortDay(r.day)}</text>}
                </g>
              );
            })}
          </svg>
        </ScrollRegion>
        <p className="mt-1 min-h-5 text-xs text-muted-foreground" aria-live="polite" data-testid={`period-chart-${id}-readout`}>
          {cur
            ? cur.total > 0
              ? `${shortDay(cur.day)}: ${parts.map((p, j) => `${p.label} ${num(cur.v[j])}`).join(', ')} of ${num(cur.total)} ${unit}`
              : `${shortDay(cur.day)}: nothing expected (no device was enrolled and active)`
            : 'Point at a day, or focus the chart and use the arrow keys, to read its numbers.'}
        </p>
      </div>
      <details className="text-sm">
        <summary className="cursor-pointer text-xs text-muted-foreground">{title} as a table</summary>
        <ScrollRegion label={`${title} table`} className="mt-2 max-h-80 overflow-auto rounded-md border">
          <table className="w-full text-sm">
            <caption className="sr-only">{title}, by day</caption>
            <thead className="bg-muted/50 text-xs">
              <tr>
                <th scope="col" className="px-3 py-2 text-left font-medium">Day (UTC)</th>
                {parts.map((p) => <th key={p.key} scope="col" className="px-3 py-2 text-right font-medium">{p.label}</th>)}
                <th scope="col" className="px-3 py-2 text-right font-medium">Expected</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {rows.map((r) => (
                <tr key={r.day}>
                  <td className="px-3 py-1.5">{r.day}</td>
                  {r.v.map((n, j) => <td key={j} className="px-3 py-1.5 text-right tabular-nums">{num(n)}</td>)}
                  <td className="px-3 py-1.5 text-right tabular-nums">{num(r.total)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      </details>
    </div>
  );
}

function FigureCard({ k, label, f }: { k: string; label: string; f: Fig | undefined }) {
  if (!f) return null;
  return (
    <div className="rounded-lg border bg-card p-4 min-w-0 space-y-2" data-testid={`period-figure-${k}`} data-included={f.included ? 'true' : 'false'}>
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h3 className="text-sm font-semibold">{label}</h3>
        <span className="text-xs text-muted-foreground">{SOURCE[f.source] ?? f.source}</span>
      </div>
      {!f.included ? (
        <p className="text-sm text-muted-foreground" data-testid="period-figure-left-out">Left out: {f.note}</p>
      ) : (
        <>
          <p className="text-xs text-muted-foreground">
            {f.completeness_percent}% complete · {num(f.unknown)} unknown · newest evidence {when(f.observed_at)}
          </p>
          {Object.keys(f.values).length ? (
            <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 gap-y-0.5 text-sm">
              {Object.entries(f.values).map(([vk, v]) => (
                <React.Fragment key={vk}>
                  <dt className="truncate text-muted-foreground" title={word(vk)}>{word(vk)}</dt>
                  <dd className="text-right tabular-nums">{num(v)}</dd>
                </React.Fragment>
              ))}
            </dl>
          ) : <p className="text-sm text-muted-foreground">No values.</p>}
          {f.note && <p className="text-xs text-muted-foreground">{f.note}</p>}
        </>
      )}
    </div>
  );
}

export default function PeriodSummaryPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin, technician, assignedBusinesses } = usePermissions();
  const { toast } = useToast();
  const allowed = can(CAP.COMPUTERS_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const picks = isPlatformAdmin || (!!technician && assignedBusinesses.length > 1);
  const [picked, setPicked] = React.useState('');
  const [from, setFrom] = React.useState('');
  const [to, setTo] = React.useState('');
  const [asked, setAsked] = React.useState<{ from: string; to: string }>({ from: '', to: '' });
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', 'context-list'],
    enabled: isPlatformAdmin,
    staleTime: 5 * 60_000,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const choices = isPlatformAdmin ? businesses : assignedBusinesses;
  const ready = allowed && (!picks || !!picked);
  const params = React.useMemo(() => {
    const p: Record<string, string> = {};
    if (picks && picked) p.businessId = picked;
    if (asked.from && asked.to) { p.from = asked.from; p.to = asked.to; }
    return p;
  }, [picks, picked, asked]);
  const q = useQuery({
    queryKey: ['report', 'period-summary', params],
    enabled: ready,
    retry: false,
    queryFn: () => api.get('/reports/period-summary', { params }).then((r) => r.data?.data as Summary),
  });
  const [exporting, setExporting] = React.useState(false);
  async function exportJson() {
    setExporting(true);
    try {
      const r = await api.get('/reports/period-summary/export.json', { params, responseType: 'blob' });
      const m = /filename="([^"]+)"/.exec(String(r.headers['content-disposition'] ?? ''));
      const url = URL.createObjectURL(r.data as Blob);
      const a = document.createElement('a');
      a.href = url; a.download = m?.[1] ?? 'period-summary.json'; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10_000);
      toast({ title: 'Exported', description: 'The export is recorded in the audit log.' });
    } catch (e) {
      toast({ title: 'Export refused', description: apiMessage(e, 'The export failed.'), variant: 'destructive' });
    } finally {
      setExporting(false);
    }
  }

  const d = q.data;
  const av = d?.figures.availability_minutes, pc = d?.figures.patch_compliance;
  const avRows: Row[] = (d?.series ?? []).map((s) => {
    const a = s.availability;
    return { day: s.day, v: [a.online, a.agent_silent, a.offline, Math.max(0, a.expected - a.observed)], total: Math.max(a.expected, a.observed) };
  });
  const pRows: Row[] = (d?.series ?? []).map((s) => {
    const p = s.patch;
    const v = [p.compliant, p.not_compliant, p.unknown, p.unobserved];
    return { day: s.day, v, total: v.reduce((x, y) => x + y, 0) };
  });
  const periodBad = (from && !to) || (!from && to);

  return (
    <div className="p-4 sm:p-6 space-y-5" data-testid="period-summary-page">
      <PageHeader
        title="Period summary"
        description="One customer's figures over a period of whole UTC days: availability, patch compliance, scores, encryption, warranty, alerts, remote support and remediation, each with where it came from, how complete it is and how much is unknown. Read-only; nothing here is a score or a verdict."
      />
      {gate !== 'allowed' ? (gate === 'checking' ? <PermissionChecking /> : <p className="text-sm text-muted-foreground">This report needs the View devices permission.</p>) : (
        <>
          <form
            className="flex flex-wrap items-end gap-3"
            onSubmit={(e) => { e.preventDefault(); if (!periodBad) setAsked({ from, to }); }}
          >
            {picks && (
              <div className="w-full max-w-xs space-y-1">
                <Label htmlFor="period-summary-business">Customer</Label>
                <select id="period-summary-business" className={selectClass} value={picked} onChange={(e) => setPicked(e.target.value)} data-testid="period-summary-business">
                  <option value="">Choose a customer</option>
                  {choices.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                </select>
              </div>
            )}
            <div className="space-y-1">
              <Label htmlFor="period-summary-from">From (UTC)</Label>
              <Input id="period-summary-from" type="date" value={from} onChange={(e) => setFrom(e.target.value)} className="w-44" />
            </div>
            <div className="space-y-1">
              <Label htmlFor="period-summary-to">To (UTC)</Label>
              <Input id="period-summary-to" type="date" value={to} onChange={(e) => setTo(e.target.value)} className="w-44" />
            </div>
            <Button type="submit" size="sm" variant="outline" disabled={!!periodBad} data-testid="period-summary-apply">Show this period</Button>
            {(asked.from || asked.to) && (
              <Button type="button" size="sm" variant="ghost" onClick={() => { setFrom(''); setTo(''); setAsked({ from: '', to: '' }); }}>Last 30 days</Button>
            )}
            {d && <Button type="button" size="sm" variant="outline" onClick={exportJson} disabled={exporting} data-testid="period-summary-export">Export JSON</Button>}
          </form>
          {periodBad && <p className="text-xs text-muted-foreground">Choose both dates, or neither for the last 30 whole days.</p>}
          {picks && !picked && <p className="text-sm text-muted-foreground">Choose a customer: a period summary is one customer&apos;s.</p>}
          {q.isError && <p className="text-sm text-status-critical" role="alert">{apiMessage(q.error, 'The period summary could not be loaded.')}</p>}
          {q.isLoading && ready && <p className="text-sm text-muted-foreground" role="status">Loading…</p>}
          {d && (
            <>
              <Definition>
                <p>{d.definition}</p>
                <p>{d.business.name}, {d.from} to {d.to} ({d.days} day{d.days === 1 ? '' : 's'}, UTC). <Generated at={d.generatedAt} />.</p>
              </Definition>
              <div className="grid gap-3 grid-cols-2 lg:grid-cols-4" data-testid="period-summary-headline">
                <Figure label="Active devices now" value={num(d.devices)} hint="Enrolled and not archived; archived devices are not in this summary" />
                <Figure label="Online, of observed minutes"
                  value={av?.included && av.values.online_percent_of_observed !== undefined ? `${av.values.online_percent_of_observed}%` : 'No data'}
                  hint={av?.included ? `Observed ${av.completeness_percent}% of expected minutes; the rest is unknown` : av?.note ?? undefined} />
                <Figure label="Compliant, of known days"
                  value={pc?.included && pc.values.compliance_percent_of_known !== undefined ? `${pc.values.compliance_percent_of_known}%` : 'No data'}
                  hint={pc?.included ? `${pc.completeness_percent}% of device-days known; ${num(pc.unknown)} unknown or unobserved` : pc?.note ?? undefined} />
                <Figure label="Alerts raised" value={d.figures.alerts_by_kind?.included ? num(d.figures.alerts_by_kind.values.total ?? 0) : 'Left out'}
                  hint={d.figures.alerts_by_kind?.included ? 'In the period, every monitor kind' : d.figures.alerts_by_kind?.note ?? undefined} />
              </div>
              {d.series.length === 0 ? <Empty>No days in this period.</Empty> : (
                <div className="grid gap-6 xl:grid-cols-2 [&>*]:min-w-0">
                  <Section title="Availability per day" note="Share of each day's expected minutes">
                    <DayColumns id="availability" title="Availability per day" rows={avRows} parts={AV_PARTS} unit="expected minutes" />
                  </Section>
                  <Section title="Patch compliance per day" note="Share of each day's expected devices">
                    <DayColumns id="patch" title="Patch compliance per day" rows={pRows} parts={PATCH_PARTS} unit="devices" />
                  </Section>
                </div>
              )}
              <Section title="Every figure" note="Completeness and unknowns as the server reported them">
                <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
                  {FIGURES.map(([k, label]) => <FigureCard key={k} k={k} label={label} f={d.figures[k]} />)}
                </div>
              </Section>
            </>
          )}
        </>
      )}
    </div>
  );
}
