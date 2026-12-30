'use client';

/**
 * ClientSt0r tickets correlated with alerts over Agit8or Connect (0.274, §277,
 * K4: rem0te-clientst0r/1, clientst0r.ticket.status). Shown on the alert, the
 * computer and the business. The ticket's state is the hub's word for its own
 * ticket and nothing more: a resolved ticket never says the alert is resolved
 * or the computer healthy. With Connect off, or nothing correlated, nothing is
 * drawn (STANDALONE_REQUIREMENTS.md). The contract carries no ticket address,
 * so the ticket number is text, not a link.
 */
import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { connectApi, TICKET_STATE_TONE, TICKET_STATE_WORD, type LinkedTicket } from '@/lib/connect';
import { formatDate } from '@/lib/utils';

export function LinkedTicketsList({ rows, showAlert = true }: { rows: LinkedTicket[]; showAlert?: boolean }) {
  return (
    <ul className="divide-y text-sm" data-testid="connect-linked-tickets">
      {rows.map((t) => (
        <li key={t.id} className="flex flex-wrap items-center gap-2 py-2">
          <span className="font-mono">{t.ticketId}</span>
          <StatusBadge tone={TICKET_STATE_TONE[t.state] ?? 'unknown'} label={TICKET_STATE_WORD[t.state] ?? t.state} />
          <span className="text-muted-foreground">from {t.source}</span>
          {showAlert && t.alertId && (
            <Link className="underline" href={`/alerts?alert=${encodeURIComponent(t.alertId)}`}>{t.alertTitle ?? 'the alert'}</Link>
          )}
          <span className="text-xs text-muted-foreground">updated {formatDate(t.updatedAt)}</span>
        </li>
      ))}
    </ul>
  );
}

/** The computer's or the business's linked tickets (monitoring/connect-tickets); nothing while there are none. */
export function ConnectLinkedTickets({ endpointId, businessId }: { endpointId?: string; businessId?: string }) {
  const q = useQuery({
    queryKey: ['connect-linked-tickets', endpointId ?? null, businessId ?? null],
    queryFn: () => connectApi.linkedTickets({ ...(endpointId ? { endpointId } : {}), ...(businessId ? { businessId } : {}) }).then((r) => r.data.data),
    retry: false,
    staleTime: 30_000,
  });
  if (!q.data?.enabled || !q.data.tickets.length) return null;
  return (
    <Card data-testid="connect-linked-tickets-card">
      <CardHeader className="pb-2"><CardTitle className="text-sm">ClientSt0r tickets</CardTitle></CardHeader>
      <CardContent>
        <p className="mb-2 text-xs text-muted-foreground">Correlated over Agit8or Connect. A ticket&apos;s state is ClientSt0r&apos;s; it never resolves an alert here or marks a device healthy.</p>
        <LinkedTicketsList rows={q.data.tickets} />
      </CardContent>
    </Card>
  );
}
