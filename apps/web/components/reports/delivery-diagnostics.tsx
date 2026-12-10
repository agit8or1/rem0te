'use client';

/**
 * Delivery diagnostics for one scheduled report (0.174,
 * rep.delivery-diagnostics; docs/reports.md). Read-only: GET
 * /reports/schedules/:id/deliveries, which decides who sees what. Someone
 * who may set the schedule up sees the masked recipient addresses; anyone
 * else who may read the report sees the outcomes by position ("recipient 2")
 * only. Every run's cause is the server's closed code, in its own words.
 */
import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api-client';
import { StatusBadge } from '@/components/common/status-badge';

interface Outcome { n: number; ok: boolean; status: string; to?: string | null }
interface Run {
  period: string; dueAt: string; claimedAt: string; finishedAt: string | null; status: string; code: string; exportCode: string | null; text: string;
  rows: number | null; recipients: { total: number; sent: number; failed: number; notice: boolean; outcomes: Outcome[] }; disabled: boolean;
}
interface Diagnostics {
  schedule: { id: string; enabled: boolean; disabledReason: string | null; describe: string | null; valid: boolean };
  recipients: { total: number; confirmed: number; list?: { n: number; address: string | null; label: string | null; confirmed: boolean }[] };
  addresses: boolean;
  email: { enabled: boolean };
  current: { period: string; dueAt: string; claimed: boolean; status: string | null; beforeCreated: boolean } | null;
  next: { period: string | null; dueAt: string | null; claimed: boolean | null };
  runs: Run[];
  tally: Record<string, number>;
}

const GOOD = new Set(['sent']);
const WAIT = new Set(['sending', 'partial', 'missed', 'interrupted', 'contained']);
const tone = (code: string) => (GOOD.has(code) ? 'success' : WAIT.has(code) ? 'warning' : 'critical') as 'success' | 'warning' | 'critical';
const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : '—');

export function DeliveryDiagnostics({ scheduleId }: { scheduleId: string }) {
  const q = useQuery({
    queryKey: ['report-schedule-deliveries', scheduleId],
    queryFn: () => api.get(`/reports/schedules/${scheduleId}/deliveries`).then((r) => r.data?.data as Diagnostics),
    retry: false,
  });
  if (q.isLoading) return <p className="text-xs text-muted-foreground">Loading delivery history…</p>;
  if (q.isError || !q.data) return <p className="text-xs text-muted-foreground">The delivery history could not be read.</p>;
  const d = q.data;
  return (
    <div className="space-y-2 rounded-md border bg-muted/30 p-3 text-xs" data-testid="delivery-diagnostics">
      <ul className="space-y-0.5">
        <li>
          Outbound email: {d.email.enabled ? 'on' : <span className="text-status-critical">off: nothing can be sent until Administration → Email is set up.</span>}
        </li>
        <li>Recipients: {d.recipients.confirmed} of {d.recipients.total} confirmed{d.recipients.confirmed === 0 ? ' (a schedule with no confirmed recipient sends nothing)' : ''}.</li>
        {d.current && (
          <li>
            Last period due ({d.current.period}, {when(d.current.dueAt)}):{' '}
            {d.current.claimed ? `claimed by the schedule sweep${d.current.status ? `, ${d.runs.find((r) => r.period === d.current!.period)?.text ?? d.current.status}` : ''}`
              : d.current.beforeCreated ? 'before this schedule was created, so not sent.' : 'not claimed yet: the sweep claims a period within a few minutes of when it falls due.'}
          </li>
        )}
        <li>
          Next period: {d.next.period ? `${d.next.period}, due ${when(d.next.dueAt)}, ${d.next.claimed ? 'already claimed' : 'not claimed yet'}.` : 'none: the schedule is switched off.'}
        </li>
      </ul>
      {d.addresses && d.recipients.list && (
        <p data-testid="delivery-recipients">Recipients in order: {d.recipients.list.map((r) => `${r.n}. ${r.address ?? 'a removed address'}${r.confirmed ? '' : ' (not confirmed)'}`).join(' · ')}</p>
      )}
      {!d.addresses && <p className="text-muted-foreground">Recipients are shown by position: their addresses are visible to whoever may set this schedule up.</p>}
      {d.runs.length === 0 ? <p className="text-muted-foreground">No run yet.</p> : (
        <table className="w-full text-left">
          <caption className="sr-only">The last runs of this schedule</caption>
          <thead><tr className="text-muted-foreground"><th className="pr-2 font-normal">Period</th><th className="pr-2 font-normal">Outcome</th><th className="pr-2 font-normal">Why</th><th className="font-normal">Recipients</th></tr></thead>
          <tbody>
            {d.runs.map((r) => (
              <tr key={r.period} className="align-top border-t" data-testid="delivery-run">
                <td className="pr-2 py-1 whitespace-nowrap">{r.period}<br /><span className="text-muted-foreground">{when(r.dueAt)}</span></td>
                <td className="pr-2 py-1"><StatusBadge tone={tone(r.code)} label={r.code.replace(/_/g, ' ')} /></td>
                <td className="pr-2 py-1">{r.text}{r.exportCode ? ` (${r.exportCode})` : ''}{r.rows !== null ? ` ${r.rows} rows.` : ''}{r.disabled ? ' The schedule was switched off.' : ''}</td>
                <td className="py-1">
                  {r.recipients.notice ? 'Told it did not come: ' : ''}
                  {r.recipients.outcomes.length ? r.recipients.outcomes.map((o) => `${o.n}${o.to ? ` ${o.to}` : ''}: ${o.ok ? 'sent' : o.status.replace(/_/g, ' ')}`).join(' · ') : '—'}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}
