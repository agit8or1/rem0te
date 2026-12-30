'use client';

import * as React from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { DUPLICATE_BASIS_LABEL, DUPLICATE_STATE_LABEL, DUPLICATE_STATE_TONE, DuplicateActions } from '@/components/endpoints/duplicates';
import { duplicatesApi, type DuplicateSuggestion } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { formatDate } from '@/lib/utils';
import { useToast } from '@/hooks/use-toast';
import { apiError } from '@/components/security-controls/shared';

/**
 * Devices → Possible duplicates (0.283, §290, dm.duplicate-detection): every
 * suggestion whose two devices this person can see (the device list's rule,
 * on the server). Open by default; the other states are the record. Confirm
 * and dismiss are drawn only for someone who may use them.
 */
const FILTERS = ['open', 'dismissed', 'confirmed', 'cleared', 'all'] as const;
type Filter = (typeof FILTERS)[number];
const FILTER_LABEL: Record<Filter, string> = { ...DUPLICATE_STATE_LABEL, all: 'All' };

function Device({ d, role }: { d: DuplicateSuggestion['older']; role: string }) {
  return (
    <div className="min-w-0">
      <p className="text-xs text-muted-foreground">{role}</p>
      <Link href={`/endpoints/${d.id}`} className="font-medium hover:underline break-all">{d.name}</Link>
      <p className="text-xs text-muted-foreground">
        Enrolled {formatDate(d.createdAt)} · {d.lastSeenAt ? `last seen ${formatDate(d.lastSeenAt)}` : 'never seen'}
        {d.status === 'ARCHIVED' ? ` · retired${d.retiredReason === 'replaced' ? ' as replaced' : ''}` : ''}
      </p>
    </div>
  );
}

export default function DuplicatesPage() {
  const { can, isPlatformAdmin } = usePermissions();
  const allowed = can(CAP.COMPUTERS_VIEW);
  const qc = useQueryClient();
  const { toast } = useToast();
  // A Platform Admin may run a sweep pass now (it runs on its own every few minutes).
  const scan = useMutation({
    mutationFn: () => duplicatesApi.scan().then((r) => r.data?.data),
    onSuccess: (d) => {
      qc.invalidateQueries({ queryKey: ['device-duplicates'] });
      toast({ title: 'Scan finished', description: d ? `${d.created} new, ${d.reopened} matching again, ${d.cleared} no longer matching.` : undefined });
    },
    onError: (e) => toast({ title: 'Scan failed', description: apiError(e).message, variant: 'destructive' }),
  });
  const [state, setState] = React.useState<Filter>('open');
  const { data, isLoading, isError } = useQuery({
    queryKey: ['device-duplicates', state],
    queryFn: () => duplicatesApi.list({ state }).then((r) => r.data?.data),
    enabled: allowed,
  });
  const rows = data?.suggestions ?? [];

  return (
    <div className="p-4 sm:p-6 space-y-5">
      <PageHeader
        title="Possible duplicates"
        description="Two devices of the same customer that report the same serial number, Entra device ID or MDM enrolment ID, usually one machine re-installed and enrolled again. Nothing is merged or deleted: confirming retires the older device as replaced and links it to the newer one."
      />
      {!allowed ? <p className="text-sm text-muted-foreground">This page needs the View devices permission.</p> : (
        <>
          <div className="flex flex-wrap items-end gap-3">
            <div className="space-y-1">
              <Label htmlFor="duplicate-state">Show</Label>
              <select id="duplicate-state" className="h-9 rounded-md border bg-background px-2 text-sm" value={state}
                onChange={(e) => setState(e.target.value as Filter)} data-testid="duplicate-state-filter">
                {FILTERS.map((f) => <option key={f} value={f}>{FILTER_LABEL[f]}</option>)}
              </select>
            </div>
            {data && <p className="text-xs text-muted-foreground">Checked every {data.sweepMinutes} minutes, inside each customer only.</p>}
            {isPlatformAdmin && (
              <Button type="button" size="sm" variant="outline" className="ml-auto" disabled={scan.isPending} onClick={() => scan.mutate()} data-testid="duplicates-scan">
                Run a scan
              </Button>
            )}
          </div>
          {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}
          {isError && <p className="text-sm text-status-critical" role="alert">Suggestions could not be loaded.</p>}
          {data && (
            <Card>
              <CardContent className="p-0">
                {rows.length === 0 ? (
                  <p className="p-4 text-sm text-muted-foreground" data-testid="duplicates-empty">
                    {state === 'open' ? 'No possible duplicates right now.' : 'None.'}
                  </p>
                ) : (
                  <ul className="divide-y" data-testid="duplicates-rows">
                    {rows.map((s) => (
                      <li key={s.id} className="grid gap-3 p-3 text-sm md:grid-cols-[1fr_1fr_auto]" data-suggestion={s.id} data-state={s.state}>
                        <Device d={s.older} role={`Older · ${s.business.name}`} />
                        <Device d={s.newer} role="Newer" />
                        <div className="flex flex-col items-start gap-1.5 md:items-end">
                          <StatusBadge tone={DUPLICATE_STATE_TONE[s.state]} label={DUPLICATE_STATE_LABEL[s.state]} />
                          <p className="text-xs text-muted-foreground">Same {DUPLICATE_BASIS_LABEL[s.basis]} <span className="font-mono">{s.matchKey}</span></p>
                          {s.reopenedAt && <p className="text-xs text-muted-foreground">Reopened {formatDate(s.reopenedAt)}{s.reopenedBy ? ` by ${s.reopenedBy}` : ''} (restored)</p>}
                          {s.decidedAt && <p className="text-xs text-muted-foreground">{DUPLICATE_STATE_LABEL[s.state]} {formatDate(s.decidedAt)}{s.decidedBy ? ` by ${s.decidedBy}` : ''}</p>}
                          <DuplicateActions s={s} />
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
                {data.truncated && <p className="border-t p-3 text-xs text-muted-foreground">Showing the first 500.</p>}
              </CardContent>
            </Card>
          )}
          <p className="text-xs text-muted-foreground">
            How suggestions are made: <Link className="underline" href="/docs/clients">Clients → Re-enrolment and duplicates</Link>.
          </p>
        </>
      )}
    </div>
  );
}
