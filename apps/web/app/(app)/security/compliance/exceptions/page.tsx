'use client';

/**
 * Security exceptions (0.124, sec.exceptions, §117; docs/security-exceptions.md):
 * the accepted risks on security controls this person may read, with their
 * reason, scope, expiry and who granted them, and End early for the ones the
 * server says this person may end (canRevoke).
 *
 * Ending one asks here with useConfirm and never asks to confirm it is you.
 * An exception is never edited: end it and grant another from the finding.
 * The route checks security:view, the business and the visibility rule.
 */
import * as React from 'react';
import Link from 'next/link';
import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, securityExceptionsApi } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { Definition, Empty, PermissionChecking, Refused, Table } from '@/components/reports/report-kit';
import { permissionGate } from '@/lib/permission-gate';
import { Pager } from '@/components/security/compliance-kit';
import { cn } from '@/lib/utils';
import { centerParams, type Child } from '@/lib/security-compliance';
import { SCOPE_LABEL, shortDate, stateText, type ExceptionRow, type ExceptionsPage } from '@/lib/security-exceptions';
import { scopeParam } from '@/lib/scope-param';
import { useBrowserValue, useLocationSearch } from '@/lib/client-hooks';

const STATES = [['active', 'Active'], ['ended', 'Ended or expired'], ['all', 'All']] as const;
const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const retry = (n: number, e: unknown) => ![400, 403, 404].includes((e as { response?: { status?: number } })?.response?.status ?? 0) && n < 2;
const STATE_TONE: Record<ExceptionRow['state'], Tone> = { active: 'info', expired: 'neutral', ended: 'neutral' };

function apiMessage(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  return typeof d === 'string' ? d : fallback;
}

export default function SecurityExceptionsPage() {
  const { can, isLoading: permsLoading, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.SECURITY_VIEW);
  const gate = permissionGate(permsLoading, allowed);
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const [state, setState] = React.useState<'active' | 'ended' | 'all'>('active');
  const [page, setPage] = React.useState(1);
  // 0.165 (ux.queue-links): ?customerId=… from the work queue; the Center's scope() applies its own rule to it.
  // Read from the browser after hydration; a customer picked here overrides it (0.198.2).
  const search = useLocationSearch();
  const urlCustomerId = useBrowserValue(() => scopeParam(search, 'customerId'), null);
  const [customerChoice, setCustomerId] = React.useState<string | null>(null);
  const customerId = customerChoice ?? urlCustomerId ?? '';
  const params = centerParams({ state, customerId, page });

  const list = useQuery({
    queryKey: ['security-exceptions', params],
    queryFn: () => securityExceptionsApi.list(params).then((r) => r.data?.data as ExceptionsPage),
    enabled: allowed,
    placeholderData: keepPreviousData,
    retry,
  });
  const customers = useQuery({
    queryKey: ['security-compliance', 'customers'],
    queryFn: () => api.get('/security/compliance/customers').then((r) => r.data?.data?.customers as Child[]),
    enabled: allowed && isPlatformAdmin,
    retry,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => securityExceptionsApi.revoke(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ['security-exceptions'] });
      qc.invalidateQueries({ queryKey: ['security-compliance'] });
      toast({ title: 'Exception ended', description: 'The finding counts against the Security Posture score again. Recorded in the audit log.' });
    },
    onError: (e) => toast({ title: 'Not ended', description: apiMessage(e, 'The exception could not be ended.'), variant: 'destructive' }),
  });
  const d = list.data;

  async function endEarly(e: ExceptionRow) {
    const ok = await confirmAsk({
      title: `End the exception for “${e.title}”?`,
      description: `${e.target.name}: the finding counts against the Security Posture score again from now. An exception is never edited; grant another from the finding if you need one.`,
      confirmLabel: 'End it', destructive: true,
    });
    if (ok) revoke.mutate(e.id);
  }

  return (
    <div className="p-6 space-y-6" data-testid="security-exceptions-page">
      <PageHeader
        title="Security exceptions"
        description="Accepted risks on failing security controls: who accepted each, why, where it applies and when it ends."
        actions={<Button asChild variant="outline" size="sm" className="h-9"><Link href="/security/compliance/findings">Security findings</Link></Button>}
      />
      {gate !== 'allowed' ? gate === 'checking' ? <PermissionChecking /> : (
        <Refused error={{ response: { status: 403, data: { message: 'Security exceptions need the See the Security & Compliance Center permission.' } } }} />
      ) : (
        <>
          <div className="flex flex-wrap items-end gap-3" data-testid="security-exceptions-filters">
            {isPlatformAdmin && (
              <label className="flex flex-col gap-1 text-xs text-muted-foreground">
                Customer
                <select className={cn(selectClass, 'w-[200px]')} value={customerId} onChange={(e) => { setCustomerId(e.target.value); setPage(1); }}>
                  <option value="">All customers</option>
                  {(customers.data ?? []).filter((c) => c.ref).map((c) => <option key={c.ref!.id} value={c.ref!.id}>{c.ref!.name}</option>)}
                </select>
              </label>
            )}
            <label className="flex flex-col gap-1 text-xs text-muted-foreground">
              Show
              <select className={cn(selectClass, 'w-[180px]')} value={state} onChange={(e) => { setState(e.target.value as typeof state); setPage(1); }} data-testid="security-exceptions-state">
                {STATES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </label>
          </div>
          <Definition>
            <p>An exception accepts the risk of one failing security control until a date, at most a year away. The finding keeps its real status (Fail) and is shown as excepted; it is left out of the Security Posture score, never counted as passing. It holds on a device only while that device&apos;s evidence is the evidence it was accepted on, and it ends on its own when it expires or, for a single device, when the evidence changes.</p>
            <p>Critical controls (antivirus real-time protection, the Public firewall profile, BitLocker on the Windows volume, User Account Control, FileVault on a Mac, an encrypted Linux root filesystem) can never be excepted. Grant an exception with Accept risk… on a failing finding.</p>
          </Definition>
          {list.error ? <Refused error={list.error} /> : null}
          {list.isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {d && (d.total === 0 ? (
            <Empty>{state === 'active' ? 'No exception is active.' : 'No exception matches.'}</Empty>
          ) : (
            <>
              <Pager page={d.page} pageSize={d.pageSize} total={d.total} onPage={setPage} label="exceptions" />
              <Table
                head={['Control', 'Applies to', 'Reason', 'Expires', 'Granted', 'State', ...(d.canConfigure ? ['End'] : [])]}
                empty="No exceptions."
                rows={d.exceptions.map((e) => [
                  <span key="c" className="block text-left min-w-[180px]" data-testid="security-exception-row" data-id={e.id} data-state={e.state}>{e.title}<span className="block text-xs text-muted-foreground">{e.customer.name}</span></span>,
                  <span key="t" className="block text-left min-w-[160px]">
                    {e.target.kind === 'endpoint' && e.target.id
                      ? <Link href={`/endpoints/${e.target.id}?tab=security`} className="font-medium hover:underline">{e.target.name}</Link>
                      : <span className="font-medium">{e.target.name}</span>}
                    <span className="block text-xs text-muted-foreground">{SCOPE_LABEL[e.scopeKind]}</span>
                  </span>,
                  <span key="r" className="block text-left text-xs min-w-[220px] whitespace-normal break-words">{e.reason}</span>,
                  <span key="x" className="whitespace-nowrap">{shortDate(e.expiresAt)}</span>,
                  <span key="g" className="block text-left text-xs whitespace-nowrap">{shortDate(e.createdAt)}<span className="block text-muted-foreground">{e.createdBy ?? 'unknown'}</span></span>,
                  <span key="s" className="whitespace-nowrap">
                    <StatusBadge tone={STATE_TONE[e.state]} label={stateText(e)} />
                    {e.endedAt && <span className="block text-xs text-muted-foreground">{shortDate(e.endedAt)}{e.endedBy ? `, ${e.endedBy}` : ''}</span>}
                  </span>,
                  ...(d.canConfigure ? [e.canRevoke
                    ? <Button key="e" size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={revoke.isPending} onClick={() => endEarly(e)} data-testid="security-exception-revoke">End early</Button>
                    : <span key="e" className="text-xs text-muted-foreground">—</span>] : []),
                ])}
              />
            </>
          ))}
        </>
      )}
    </div>
  );
}
