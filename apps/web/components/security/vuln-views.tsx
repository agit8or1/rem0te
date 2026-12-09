'use client';

/**
 * Two views of the Vulnerabilities page (0.143, §135):
 *
 *   KevChangesView (sec.kev-exposure-center-view): the recorded KEV exposure
 *   changes across the visible devices, newest first, read-only and bounded
 *   by the server. It says when recording is held (the KEV feed off or not
 *   current) and how many devices are Unknown, so an empty list never reads
 *   as "no new exposure".
 *
 *   AcceptedRisksView (sec.vuln-exceptions): vulnerability exceptions, who
 *   granted each, why, where it applies and when it ends. Ending one asks
 *   here with useConfirm and never asks to confirm it is you.
 */
import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, vulnExceptionsApi } from '@/lib/api-client';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Empty, Refused, Table, ago } from '@/components/reports/report-kit';
import { Pager } from '@/components/security/compliance-kit';
import { cn } from '@/lib/utils';
import { SCOPE_LABEL, shortDate } from '@/lib/security-exceptions';
import {
  CAUSE_LABEL, END_LABEL, HELD_TEXT, SOURCE_LABEL,
  type KevChanges, type VulnExceptionList, type VulnExceptionRow,
} from '@/lib/vulnerabilities';

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;
function apiMessage(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  if (typeof d === 'string') return d;
  if (d && typeof d === 'object' && typeof (d as { message?: unknown }).message === 'string') return (d as { message: string }).message;
  return fallback;
}

export function KevChangesView({ base }: { base: Record<string, string> }) {
  const [days, setDays] = React.useState(30);
  const q = useQuery({
    queryKey: ['vulnerabilities', 'kev-changes', base, days],
    queryFn: () => api.get('/security/compliance/vulnerabilities/kev-changes', { params: { ...base, days } }).then((r) => r.data?.data as KevChanges),
    placeholderData: keepPreviousData, retry,
  });
  const d = q.data;
  return (
    <section className="space-y-3" data-testid="kev-changes">
      <label className="flex w-fit flex-col gap-1 text-xs text-muted-foreground">
        Over the last
        <select className={cn(selectClass, 'w-[140px]')} value={days} onChange={(e) => setDays(Number(e.target.value))} data-testid="kev-changes-days">
          {[7, 30, 90].map((n) => <option key={n} value={n}>{n} days</option>)}
        </select>
      </label>
      {q.error ? <Refused error={q.error} /> : null}
      {!d && !q.error && <p className="text-sm text-muted-foreground">Loading…</p>}
      {d && (
        <>
          {d.held && <p className="text-sm" role="status" data-testid="kev-changes-held"><StatusBadge tone="warning" label="Recording held" /> {HELD_TEXT[d.held]}</p>}
          <p className="text-sm text-muted-foreground">
            {d.devices} device{d.devices === 1 ? '' : 's'} in view; {d.unknown} with Unknown exposure (no recent scan or an older agent), whose changes cannot be recorded, and {d.notAssessed} not assessed.
          </p>
          {d.changes.length === 0 ? (
            <Empty>No KEV exposure change recorded in the last {d.days} days. This is not a statement that nothing changed: see above for what is held or unknown.</Empty>
          ) : (
            <Table
              head={['When', 'Device', 'Customer · site', 'CVE', 'Change', 'KEV due date']}
              empty="No changes."
              rows={d.changes.map((c) => [
                ago(c.at),
                <Link key="d" href={`/endpoints/${c.device.id}?tab=security`} className="font-medium hover:underline">{c.device.name}</Link>,
                [c.customer?.name, c.site?.name ?? 'No site'].filter(Boolean).join(' · '),
                <span key="c" className="font-mono">{c.cve}</span>,
                <span key="x" data-testid="kev-change" data-exposed={c.exposed ? 'yes' : 'no'}>
                  <StatusBadge tone={c.exposed ? 'critical' : 'neutral'} label={c.exposed ? 'Exposed' : 'Ended'} />
                  <span className="block whitespace-normal text-xs text-muted-foreground">{CAUSE_LABEL[c.cause]}{c.kev?.ransomware ? '; known ransomware use' : ''}</span>
                </span>,
                c.kev?.dueDate ?? '—',
              ])}
            />
          )}
          {d.more && <p className="text-xs text-muted-foreground">Showing the newest {d.changes.length}. Pick a customer or a shorter window to see the rest.</p>}
          <p className="text-xs text-muted-foreground">{d.statement}</p>
        </>
      )}
    </section>
  );
}

export function AcceptedRisksView({ base }: { base: Record<string, string> }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const [state, setState] = React.useState<'active' | 'ended' | 'all'>('active');
  const [page, setPage] = React.useState(1);
  const params = { ...base, state, page };
  const q = useQuery({
    queryKey: ['vuln-exceptions', params],
    queryFn: () => vulnExceptionsApi.list(params).then((r) => r.data?.data as VulnExceptionList),
    placeholderData: keepPreviousData, retry,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => vulnExceptionsApi.revoke(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['vuln-exceptions'] });
      qc.invalidateQueries({ queryKey: ['vulnerabilities'] });
      toast({ title: 'Exception ended', description: 'The exposure is no longer shown as an accepted risk. Recorded in the audit log.' });
    },
    onError: (e) => toast({ title: 'Not ended', description: apiMessage(e, 'The exception could not be ended.'), variant: 'destructive' }),
  });
  async function endEarly(e: VulnExceptionRow) {
    const ok = await confirmAsk({
      title: `End the exception for ${e.cveId}?`,
      description: `${e.target.name}: the exposure is no longer shown as an accepted risk from now. An exception is never edited; grant another from the exposure if you need one.`,
      confirmLabel: 'End it', destructive: true,
    });
    if (ok) revoke.mutate(e.id);
  }
  const d = q.data;
  return (
    <section className="space-y-3" data-testid="vuln-exceptions">
      <label className="flex w-fit flex-col gap-1 text-xs text-muted-foreground">
        Show
        <select className={cn(selectClass, 'w-[140px]')} value={state} onChange={(e) => { setState(e.target.value as typeof state); setPage(1); }}>
          <option value="active">Active</option><option value="ended">Ended or expired</option><option value="all">All</option>
        </select>
      </label>
      {q.error ? <Refused error={q.error} /> : null}
      {!d && !q.error && <p className="text-sm text-muted-foreground">Loading…</p>}
      {d && (d.total === 0 ? (
        <Empty>{state === 'active' ? 'No vulnerability is an accepted risk. Accept one from a CVE\'s detail on the By CVE view.' : 'None.'}</Empty>
      ) : (
        <>
          <Pager page={d.page} pageSize={d.pageSize} total={d.total} onPage={setPage} label="exceptions" />
          <Table
            head={['CVE', 'Applies to', 'Why', 'Known exploited when granted', 'Ends', '']}
            empty="None."
            rows={d.exceptions.map((e) => [
              <span key="c" className="font-mono">{e.cveId}<span className="block font-sans text-xs text-muted-foreground">{SOURCE_LABEL[e.source]}</span></span>,
              <span key="t">{SCOPE_LABEL[e.scopeKind]}: {e.target.name}<span className="block text-xs text-muted-foreground">{e.customer.name}</span></span>,
              <span key="r" className="block max-w-[28rem] whitespace-normal text-left text-xs">{e.reason}<span className="block text-muted-foreground">{e.createdBy ? `by ${e.createdBy}, ` : ''}{shortDate(e.createdAt)}</span></span>,
              e.kevAtGrant === 'listed' ? 'Yes, acknowledged' : e.kevAtGrant === 'unknown' ? 'Unknown, acknowledged' : 'No',
              <span key="e" data-testid="vuln-exception-state" data-state={e.state}>
                {e.state === 'active' ? `${shortDate(e.expiresAt)}` : <StatusBadge tone="neutral" label={e.endReason ? END_LABEL[e.endReason] : 'Expired'} />}
              </span>,
              e.canRevoke && e.state === 'active'
                ? <Button key="x" size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={revoke.isPending} onClick={() => endEarly(e)} data-testid="vuln-exception-revoke">End early</Button>
                : <span key="x" />,
            ])}
          />
        </>
      ))}
      <p className="text-xs text-muted-foreground">An accepted risk is still counted as exposed everywhere. It ends on its own when it expires, when the evidence it was granted on changes, and (unless acknowledged) when its CVE enters the CISA KEV catalogue.</p>
    </section>
  );
}
