'use client';

import { useState } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';

interface ShareStatus {
  feature: string; configured: boolean; available: boolean; code: string; message: string;
  peerId: string | null; organizationId: string | null; canShare: boolean;
  fields: { field: string; from: string }[]; notSent: string[];
  preview: { findings: unknown[]; counts: { total: number; fail: number; unknown: number; stale: number; excepted: number }; truncated: boolean };
}

/**
 * Send this device's security summary to ClientSt0r (0.154, cs.security;
 * PROPOSED P17, not agreed by ClientSt0r). Standalone first: with the
 * integration not configured at all, nothing is drawn. Configured but not
 * usable now (not mapped, paused, the peer not offering it) keeps the card
 * with the server's reason and no button. The server decides everything
 * (GET /endpoints/:id/security-share) and checks it all again on send.
 * A peer records; nothing here changes the device.
 */
export function SecurityShareCard({ endpointId }: { endpointId: string }) {
  const { can } = usePermissions();
  const allowed = can('security:view');
  const confirmAsk = useConfirm();
  const [open, setOpen] = useState(false);
  const q = useQuery<ShareStatus>({
    queryKey: ['endpoint-security-share', endpointId],
    queryFn: () => endpointsApi.securityShare(endpointId).then((r) => r.data?.data),
    enabled: allowed,
    retry: false,
  });
  const send = useMutation({ mutationFn: () => endpointsApi.shareSecurity(endpointId).then((r) => r.data?.data as { eventId: string; findings: number }) });
  const d = q.data;
  if (!allowed || !d || !d.configured) return null;
  const err = (send.error as { response?: { data?: { message?: string } } } | null)?.response?.data?.message;
  return (
    <Card data-testid="security-share" data-code={d.code}>
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          Share with ClientSt0r
          <StatusBadge tone={d.available ? 'success' : 'neutral'} label={d.available ? 'Available' : 'Not available'} />
        </CardTitle>
        <p className="text-xs text-muted-foreground">
          Sends this device’s security findings and scores, once, to the ClientSt0r organization this customer is mapped to, so a ticket can show them. ClientSt0r only records it; nothing changes on the device.
        </p>
      </CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p className={d.available ? '' : 'text-muted-foreground'} data-testid="security-share-reason">{d.message}</p>
        <p className="text-muted-foreground">
          {d.preview.counts.total} finding{d.preview.counts.total === 1 ? '' : 's'} ({d.preview.counts.fail} failing, {d.preview.counts.unknown} unknown, {d.preview.counts.stale} stale, {d.preview.counts.excepted} excepted){d.preview.truncated ? `; only the first ${d.preview.findings.length} are sent` : ''}.
        </p>
        <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
          {open ? 'Hide what is sent' : 'What is sent'}
        </Button>
        {open && (
          <div className="grid gap-2 md:grid-cols-2" data-testid="security-share-fields">
            <ul className="list-disc space-y-1 pl-5" aria-label="Sent">
              {d.fields.map((f) => <li key={f.field}><span className="font-mono text-xs">{f.field}</span>: {f.from}</li>)}
            </ul>
            <ul className="list-disc space-y-1 pl-5 text-muted-foreground" aria-label="Never sent">
              {d.notSent.map((x) => <li key={x}>Never sent: {x}</li>)}
            </ul>
          </div>
        )}
        {send.isSuccess && <p data-testid="security-share-sent">Sent to ClientSt0r ({send.data.findings} findings). Event {send.data.eventId}.</p>}
        {send.isError && <p className="text-destructive" data-testid="security-share-error">{err ?? 'Could not send the summary.'}</p>}
        {d.available && d.canShare && (
          <Button size="sm" disabled={send.isPending} data-testid="security-share-send"
            onClick={async () => {
              if (await confirmAsk({ title: 'Send this device’s security summary to ClientSt0r?', description: `It goes to organization ${d.organizationId ?? ''} on ${d.peerId ?? 'ClientSt0r'}, and the send is recorded in the audit log. No names, evidence or exception reasons are included.`, confirmLabel: 'Send' })) send.mutate();
            }}>
            {send.isPending ? 'Sending…' : 'Send to ClientSt0r'}
          </Button>
        )}
        {d.available && !d.canShare && <p className="text-muted-foreground">Sending needs Edit devices as well.</p>}
      </CardContent>
    </Card>
  );
}
