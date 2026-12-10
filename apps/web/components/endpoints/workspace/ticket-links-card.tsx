'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import {
  FRESHNESS_VIEW, cardShown, stateWord, subjectLabel, ticketLabel,
  type SubjectLinksData,
} from '@/lib/ticket-subject-links';

const when = (s: string | null) => (s ? new Date(s).toLocaleString() : 'never');

/**
 * Tickets linked to this device's security findings or state (0.173,
 * cs.ticket-subject-links, §163). A link records stable ids and the time
 * the state was observed, and says on every read whether the device still
 * reports it. It sends nothing to any PSA or to ClientSt0r and changes
 * nothing on the device.
 *
 * Standalone first: with no ticket on this device (no PSA connector, no
 * ClientSt0r) and no link, nothing is drawn. Linking needs tickets:create;
 * the server checks everything again.
 */
export function TicketLinksCard({ endpointId }: { endpointId: string }) {
  const { can } = usePermissions();
  const allowed = can('computers:view');
  const qc = useQueryClient();
  const key = ['endpoint-ticket-links', endpointId];
  const q = useQuery<SubjectLinksData>({
    queryKey: key,
    queryFn: () => endpointsApi.ticketLinks(endpointId).then((r) => r.data?.data),
    enabled: allowed,
    retry: false,
  });
  const [ticket, setTicket] = useState('');
  const [subject, setSubject] = useState('device');
  const link = useMutation({
    mutationFn: () => {
      const [source, id] = ticket.split(':') as ['psa' | 'clientst0r', string];
      const subj = subject === 'device' ? { kind: 'device' as const } : { kind: 'finding' as const, controlId: subject.slice('finding:'.length) };
      return endpointsApi.linkTicket(endpointId, { ticket: { source, id }, subject: subj });
    },
    onSuccess: () => { void qc.invalidateQueries({ queryKey: key }); },
  });
  const unlink = useMutation({
    mutationFn: (linkId: string) => endpointsApi.unlinkTicket(endpointId, linkId),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: key }); },
  });
  const d = q.data;
  if (!allowed || !cardShown(d) || !d) return null;
  const err = ((link.error ?? unlink.error) as { response?: { data?: { message?: string } } } | null)?.response?.data?.message;
  return (
    <Card data-testid="ticket-links">
      <CardHeader className="pb-2">
        <CardTitle className="text-sm">Tickets about this device</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          A ticket linked to a security finding or to the device&apos;s state, with what the device reported when it was linked. Each link says whether that is still what it reports. Nothing is sent and nothing changes on the device.
        </p>
        {d.links.length === 0 ? <p className="text-muted-foreground" data-testid="ticket-links-none">No ticket is linked yet.</p> : (
          <ul className="divide-y" data-testid="ticket-links-list">
            {d.links.map((l) => {
              const f = FRESHNESS_VIEW[l.freshness];
              return (
                <li key={l.id} className="flex flex-col gap-1 py-2 sm:flex-row sm:items-start sm:justify-between" data-testid="ticket-link-row" data-freshness={l.freshness}>
                  <div className="min-w-0 space-y-0.5">
                    <p><span className="font-medium">{ticketLabel(l.ticket)}</span> about <span className="font-medium">{subjectLabel(l.subject)}</span>{l.subject.kind === 'finding' && <> <span className="font-mono text-xs">{l.subject.controlId}</span></>}</p>
                    <p className="text-muted-foreground">When linked: {stateWord(l.observed.status)} (as of {when(l.observed.at)}). Now: {stateWord(l.now.status)} (as of {when(l.now.at)}).</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <StatusBadge tone={f.tone} label={f.label} />
                    {d.canLink && <Button size="sm" variant="ghost" onClick={() => unlink.mutate(l.id)} disabled={unlink.isPending} aria-label={`Remove the link from ${ticketLabel(l.ticket)}`}>Remove</Button>}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
        {d.more && <p className="text-muted-foreground">Only the newest links are shown.</p>}
        {d.canLink && d.tickets.length > 0 && (
          <div className="flex flex-wrap items-end gap-2" data-testid="ticket-links-form">
            <div className="space-y-1">
              <Label htmlFor={`tl-ticket-${endpointId}`} className="text-xs">Ticket</Label>
              <select id={`tl-ticket-${endpointId}`} className="h-9 max-w-full rounded-md border bg-background px-2 text-sm" value={ticket} onChange={(e) => setTicket(e.target.value)}>
                <option value="">Choose a ticket</option>
                {d.tickets.map((t) => <option key={`${t.source}:${t.id}`} value={`${t.source}:${t.id}`}>{ticketLabel(t)}</option>)}
              </select>
            </div>
            <div className="space-y-1">
              <Label htmlFor={`tl-subject-${endpointId}`} className="text-xs">About</Label>
              <select id={`tl-subject-${endpointId}`} className="h-9 max-w-full rounded-md border bg-background px-2 text-sm" value={subject} onChange={(e) => setSubject(e.target.value)}>
                <option value="device">Device state ({stateWord(d.device.state)})</option>
                {d.findings.map((f) => <option key={f.controlId} value={`finding:${f.controlId}`}>{f.title ?? f.controlId} ({stateWord(f.status)})</option>)}
              </select>
            </div>
            <Button size="sm" onClick={() => link.mutate()} disabled={!ticket || link.isPending} data-testid="ticket-links-link">Link</Button>
          </div>
        )}
        {err && <p className="text-status-critical" role="alert">{err}</p>}
      </CardContent>
    </Card>
  );
}
