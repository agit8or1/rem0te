'use client';

/**
 * The Linux patching overview (0.277, §283, §284, pm.linux-dashboard,
 * pm.linux-compliance-report, pm.linux-notices): across the customers this
 * person sees, Linux compliance, pending and overdue reboots, Linux
 * deployment rings, Proxmox VE rolling maintenance in progress or halted,
 * backup evidence, failed steps, open notices and the maintenance calendar.
 * Every figure is the server's, counted from the same records the device list
 * and the Linux and Proxmox pages read; unknown is counted apart and said in
 * words, never folded into compliant.
 *
 * Read only: nothing here asks for anything. The CSV export and the print
 * view are each recorded in the audit log by the server before they are sent.
 */

import Link from 'next/link';
import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { linuxOverviewApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { ExportButtons } from '@/components/security/compliance-kit';
import { formatDate } from '@/lib/utils';
import { PHASE_TONE, dayOf, noticeKind, notifiedWord } from '@/lib/linux-overview';
import { Bell, CalendarDays, LayoutDashboard, Printer } from 'lucide-react';

const selectClass = 'flex h-9 rounded-md border border-input bg-background px-2 text-sm';

export interface CustomerRow {
  id: string; name: string; devices: number;
  compliance: { compliant: number; notCompliant: number; unknown: number };
  securityPending: number;
  reboots: { required: number; unknown: number; overdue: number; escalated: number; failed: number; overdueHours?: number };
  rings: { active: number; paused: number; pausedAutomatically: number };
  rollouts: { running: number; halted: number; halts: { id: string; cluster: string; node: string | null; code: string | null }[] };
  backups: { clustersWithPolicy: number; guestsNotFresh: number; guestsUnknown: number };
  failed7d: { installs: number; containerChanges: number; reboots: number; snapshots: number };
  notices: number;
}
interface Summary { generatedAt: string; customers: CustomerRow[]; more: boolean; overdueRebootHours: number; unproven: string }
interface CalEntry { customerId: string; customer: string; policy: string; phase: string; label: string; tz: string; start: string; end: string; startLocal: string; endLocal: string; held: boolean; heldBy: string[]; devices: number; rebootRequired?: number; rebootUnknown?: number }
interface Calendar { from: string; until: string; days: number; entries: CalEntry[]; more: boolean; rollouts: { id: string; customer: string; cluster: string; state: string; node: string | null; step: string }[] }
interface Notice { id: string; customerId: string; customer: string; kind: string; title: string; detail: string; openedAt: string; lastSeenAt: string; resolvedAt: string | null; notifiedAt: string | null; sent: number; failed: number; recipients: number; status: string | null }

const sum = (rows: CustomerRow[], f: (r: CustomerRow) => number) => rows.reduce((a, r) => a + f(r), 0);

export function LinuxOverview({ businessId, customers }: { businessId: string; customers: { id: string; name: string }[] | null }) {
  const [picked, setPicked] = useState(businessId);
  const scope = picked || undefined;
  const { data, isError } = useQuery<Summary>({ queryKey: ['linux-overview', scope ?? 'all'], queryFn: () => linuxOverviewApi.summary(scope).then((r) => r.data.data), retry: false, refetchInterval: 60_000 });
  return (
    <div className="space-y-4" data-testid="linux-overview">
      <div className="flex flex-wrap items-end gap-3">
        {customers && (
          <div>
            <Label className="text-xs" htmlFor="linux-overview-customer">Customer</Label>
            <select id="linux-overview-customer" className={selectClass} value={picked} onChange={(e) => setPicked(e.target.value)}>
              <option value="">Every customer I can see</option>
              {customers.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
            </select>
          </div>
        )}
        <ExportButtons path="/linux-overview/report" params={scope ? { businessId: scope } : {}} testId="linux-overview-export" />
        <Link href={`/patching/linux/report${scope ? `?businessId=${encodeURIComponent(scope)}` : ''}`} className="inline-flex h-9 items-center gap-1.5 rounded-md border px-3 text-sm hover:bg-accent" data-testid="linux-overview-print-link">
          <Printer className="h-4 w-4" aria-hidden />Print view
        </Link>
      </div>
      {isError ? <p className="text-sm text-muted-foreground">The Linux overview could not be read.</p> : !data ? null : <SummaryCard s={data} />}
      <NoticesCard scope={scope} />
      <CalendarCard scope={scope} />
    </div>
  );
}

function SummaryCard({ s }: { s: Summary }) {
  const rows = s.customers;
  return (
    <Card data-testid="linux-overview-summary">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><LayoutDashboard className="h-4 w-4" />Linux patching by customer</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-xs">
        <p data-testid="linux-overview-totals">
          {sum(rows, (r) => r.devices)} Linux device(s): {sum(rows, (r) => r.compliance.compliant)} compliant, {sum(rows, (r) => r.compliance.notCompliant)} not compliant, {sum(rows, (r) => r.compliance.unknown)} not known (counted as not compliant).
          {' '}{sum(rows, (r) => r.reboots.required)} need a reboot ({sum(rows, (r) => r.reboots.overdue)} overdue, past {s.overdueRebootHours} h unless the customer&apos;s reboot policy sets another bound); {sum(rows, (r) => r.rollouts.halted)} Proxmox maintenance(s) halted; {sum(rows, (r) => r.notices)} open notice(s).
        </p>
        {rows.length === 0 ? <p className="text-muted-foreground">No customer in view.</p> : (
          <ScrollRegion label="Linux patching by customer" className="relative overflow-x-auto max-h-[28rem]">
            <table className="w-full text-left text-xs">
              <thead className="text-muted-foreground">
                <tr>
                  <th className="py-1 pr-2 font-medium">Customer</th><th className="py-1 pr-2 font-medium">Compliance</th><th className="py-1 pr-2 font-medium">Reboots</th>
                  <th className="py-1 pr-2 font-medium">Rings</th><th className="py-1 pr-2 font-medium">Proxmox maintenance</th><th className="py-1 pr-2 font-medium">Backups</th>
                  <th className="py-1 pr-2 font-medium">Failed (7 days)</th><th className="py-1 font-medium">Notices</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.id} className="border-t align-top" data-testid="linux-overview-row">
                    <td className="py-1 pr-2 font-medium">{r.name}<div className="text-muted-foreground font-normal">{r.devices} Linux device(s)</div></td>
                    <td className="py-1 pr-2 space-y-0.5">
                      <div className="flex flex-wrap gap-1">
                        <StatusBadge tone={r.compliance.notCompliant || r.compliance.unknown ? 'warning' : r.devices ? 'success' : 'neutral'} label={`${r.compliance.compliant} of ${r.devices} compliant`} />
                        {r.compliance.unknown > 0 && <StatusBadge tone="unknown" label={`${r.compliance.unknown} not known`} />}
                      </div>
                      {r.securityPending > 0 && <div>{r.securityPending} with security updates pending</div>}
                    </td>
                    <td className="py-1 pr-2">
                      {r.reboots.required} required{r.reboots.overdue ? `, ${r.reboots.overdue} overdue (past ${r.reboots.overdueHours ?? s.overdueRebootHours} h)` : ''}{r.reboots.unknown ? `, ${r.reboots.unknown} not known` : ''}
                      {r.reboots.escalated ? <div>{r.reboots.escalated} escalated (deferred too often)</div> : null}
                      {r.reboots.failed ? <div>{r.reboots.failed} failed, waiting for a person</div> : null}
                    </td>
                    <td className="py-1 pr-2">{r.rings.active} running{r.rings.paused ? `, ${r.rings.paused} paused${r.rings.pausedAutomatically ? ` (${r.rings.pausedAutomatically} automatically)` : ''}` : ''}</td>
                    <td className="py-1 pr-2">
                      {r.rollouts.running} running
                      {r.rollouts.halts.map((h) => <div key={h.id}><StatusBadge tone="critical" label="Halted" /> {h.cluster}{h.node ? ` at ${h.node}` : ''}{h.code ? `: ${h.code.toLowerCase().replace(/_/g, ' ')}` : ''}</div>)}
                    </td>
                    <td className="py-1 pr-2">{r.backups.clustersWithPolicy === 0 ? 'No backup policy' : `${r.backups.guestsNotFresh} guest(s) not recently backed up${r.backups.guestsUnknown ? ` (${r.backups.guestsUnknown} not known)` : ''}`}</td>
                    <td className="py-1 pr-2">{r.failed7d.installs + r.failed7d.containerChanges + r.failed7d.reboots + r.failed7d.snapshots === 0 ? 'None' : [
                      r.failed7d.installs ? `${r.failed7d.installs} install(s)` : '', r.failed7d.containerChanges ? `${r.failed7d.containerChanges} container change(s)` : '',
                      r.failed7d.reboots ? `${r.failed7d.reboots} reboot(s)` : '', r.failed7d.snapshots ? `${r.failed7d.snapshots} snapshot(s)` : ''].filter(Boolean).join(', ')}</td>
                    <td className="py-1">{r.notices}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
        {s.more && <p className="text-muted-foreground">More customers than this view shows: choose one.</p>}
        <p className="text-muted-foreground" data-testid="linux-overview-unproven">{s.unproven}</p>
      </CardContent>
    </Card>
  );
}

function NoticesCard({ scope }: { scope: string | undefined }) {
  const { data, isError } = useQuery<{ notices: Notice[] }>({ queryKey: ['linux-overview-notices', scope ?? 'all'], queryFn: () => linuxOverviewApi.notices(scope).then((r) => r.data.data), retry: false, refetchInterval: 60_000 });
  if (isError) return <p className="text-sm text-muted-foreground">The Linux notices could not be read.</p>;
  if (!data) return null;
  const open = data.notices.filter((n) => !n.resolvedAt);
  const closed = data.notices.filter((n) => n.resolvedAt);
  return (
    <Card data-testid="linux-overview-notices">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><Bell className="h-4 w-4" />Notices</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-xs">
        <p className="text-muted-foreground">Halted rollouts, failed steps, backups that are not recent and overdue reboots are emailed once to each customer&apos;s confirmed recipients when they open, and closed here when they clear.</p>
        {open.length === 0 ? <p data-testid="linux-overview-notices-none">No open notice.</p> : (
          <ul className="space-y-1">{open.map((n) => <NoticeLine key={n.id} n={n} />)}</ul>
        )}
        {closed.length > 0 && <details><summary className="cursor-pointer">Closed in the last 7 days ({closed.length})</summary><ul className="mt-1 space-y-1">{closed.map((n) => <NoticeLine key={n.id} n={n} />)}</ul></details>}
      </CardContent>
    </Card>
  );
}

function NoticeLine({ n }: { n: Notice }) {
  const k = noticeKind(n.kind);
  return (
    <li className="flex flex-wrap items-start gap-2" data-testid="linux-overview-notice">
      <StatusBadge tone={n.resolvedAt ? 'neutral' : k.tone} label={n.resolvedAt ? 'Closed' : k.label} />
      <span><span className="font-medium">{n.customer}: {n.title}</span> {n.detail} <span className="text-muted-foreground">Opened {formatDate(n.openedAt)}{n.resolvedAt ? `, closed ${formatDate(n.resolvedAt)}` : ''}. {notifiedWord(n)}.</span></span>
    </li>
  );
}

function CalendarCard({ scope }: { scope: string | undefined }) {
  const [days, setDays] = useState(14);
  const { data, isError } = useQuery<Calendar>({ queryKey: ['linux-overview-calendar', scope ?? 'all', days], queryFn: () => linuxOverviewApi.calendar(scope, days).then((r) => r.data.data), retry: false });
  const byDay = useMemo(() => {
    const m = new Map<string, CalEntry[]>();
    for (const e of data?.entries ?? []) { const d = dayOf(e); m.set(d, [...(m.get(d) ?? []), e]); }
    return m;
  }, [data]);
  const dates = useMemo(() => {
    if (!data) return [];
    const out: string[] = [];
    const start = new Date(`${data.from.slice(0, 10)}T00:00:00Z`);
    for (let i = 0; i < data.days; i++) out.push(new Date(start.getTime() + i * 86_400_000).toISOString().slice(0, 10));
    return out;
  }, [data]);
  return (
    <Card data-testid="linux-overview-calendar">
      <CardHeader className="pb-3 flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><CalendarDays className="h-4 w-4" />Maintenance calendar</CardTitle>
        <div><Label htmlFor="linux-overview-days" className="sr-only">Days shown</Label>
          <select id="linux-overview-days" className={selectClass} value={days} onChange={(e) => setDays(Number(e.target.value))}>{[7, 14, 28].map((d) => <option key={d} value={d}>Next {d} days</option>)}</select></div>
      </CardHeader>
      <CardContent className="space-y-2 text-xs">
        {isError ? <p className="text-muted-foreground">The calendar could not be read.</p> : !data ? null : (
          <>
            <p className="text-muted-foreground">Each window on the day it starts, in its own time zone. A window a blackout or an excluded day holds says so; a window is when maintenance may run, not a promise that it will.</p>
            {data.rollouts.length > 0 && <p data-testid="linux-overview-calendar-rollouts">Proxmox maintenance in progress: {data.rollouts.map((r) => `${r.customer} ${r.cluster} (${r.state}${r.node ? `, ${r.node}` : ''})`).join('; ')}.</p>}
            <ScrollRegion label="Maintenance calendar" className="relative overflow-x-auto">
              <div className="grid min-w-[42rem] grid-cols-7 gap-1">
                {dates.map((d) => (
                  <div key={d} className="min-h-20 rounded border p-1 align-top" data-testid="linux-overview-day">
                    <div className="font-medium">{new Date(`${d}T12:00:00Z`).toLocaleDateString(undefined, { weekday: 'short', month: 'short', day: 'numeric', timeZone: 'UTC' })}</div>
                    {(byDay.get(d) ?? []).map((e, i) => (
                      <div key={`${e.customerId}-${e.policy}-${e.phase}-${e.start}-${i}`} className="mt-1 space-y-0.5" data-testid="linux-overview-window">
                        <StatusBadge tone={e.held ? 'neutral' : PHASE_TONE[e.phase] ?? 'info'} label={e.held ? `${e.label} (held)` : e.label} />
                        <div>{e.customer}: {e.policy}</div>
                        <div className="text-muted-foreground">{e.startLocal.replace(/^\w+ \d{4}-\d{2}-\d{2} /, '')} to {e.endLocal.replace(/^\w+ \d{4}-\d{2}-\d{2} /, '')}; {e.devices} device(s){e.phase === 'reboot' && e.rebootRequired !== undefined ? `, ${e.rebootRequired} need a reboot` : ''}</div>
                      </div>
                    ))}
                  </div>
                ))}
              </div>
            </ScrollRegion>
            {data.entries.length === 0 && <p data-testid="linux-overview-calendar-empty">No maintenance window in the next {data.days} days.</p>}
            {data.more && <p className="text-muted-foreground">More windows than this view shows: choose a customer or fewer days.</p>}
          </>
        )}
      </CardContent>
    </Card>
  );
}
