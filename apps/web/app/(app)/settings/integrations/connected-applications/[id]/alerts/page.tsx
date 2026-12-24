'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { ErrorState } from '@/components/common/error-state';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { apiError } from '@/components/security-controls/shared';
import { useConfirm } from '@/components/providers/confirm-provider';
import { ROUTE_REASON_WORD, TICKET_STATE_TONE, TICKET_STATE_WORD, connectApi, type AlertsSummary } from '@/lib/connect';

/**
 * Alerts and tickets of one connected application (0.274, §277, K4):
 * rem0te-clientst0r/1 and the controlled migration from ticket-rmm-v1.
 *
 * Per linked business: where its alerts go now (ticket-rmm-v1, the default,
 * or Agit8or Connect), whether ticket-rmm-v1 maps it, and the switch. Every
 * fact and every allowed switch is the server's. Switching asks first, then
 * `connect.pair`; going back asks first. An alert keeps the path it was
 * raised on, so nothing is ever sent over both. Below: the ClientSt0r tickets
 * correlated on this connection, each the hub's view of its own ticket.
 */
const REASON_WORD: Record<string, string> = {
  not_negotiated: 'The other installation did not offer rem0te-clientst0r/1 when this connection was paired.',
  send_not_granted: 'The other installation has not granted events:publish to this server, so alerts cannot be sent to it.',
  receive_not_granted: 'events:publish is not granted to the other installation here, so its ticket status cannot be received (Customers, Permissions).',
};
const when = (v: string | null) => (v ? new Date(v).toLocaleString() : 'never');

export default function AlertsAndTicketsPage() {
  const { id } = useParams<{ id: string }>();
  const { isPlatformAdmin } = usePermissions();
  const q = useQuery({ queryKey: ['connect-alerts', id], queryFn: () => connectApi.alerts(id).then((r) => r.data.data), enabled: isPlatformAdmin && !!id, retry: false });
  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground">Connected applications are set up by a Platform Admin.</div>;
  if (q.isLoading) return <div className="p-6 text-sm text-muted-foreground">Loading…</div>;
  if (q.isError) return <div className="p-6"><ErrorState title="Alerts and tickets could not be loaded." retry={() => void q.refetch()} retrySafe testId="connect-alerts-error" /></div>;
  const back = <Link href={`/settings/integrations/connected-applications/${encodeURIComponent(id)}`} className="text-sm underline">Back to the connection</Link>;
  if (!q.data) {
    return (
      <div className="max-w-5xl space-y-4 p-6">
        <PageHeader title="Alerts and tickets" description="This connection does not exchange alerts and tickets." actions={back} />
      </div>
    );
  }
  return <Body id={id} d={q.data} back={back} />;
}

function Body({ id, d, back }: { id: string; d: AlertsSummary; back: React.ReactNode }) {
  const qc = useQueryClient();
  const ask = useConfirm();
  const [note, setNote] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // 0.295 (§302, P31): per customer, whether the person acknowledged that ticket-rmm-v1 is also paired.
  const [acked, setAcked] = useState<Record<string, boolean>>({});
  const refresh = () => { void qc.invalidateQueries({ queryKey: ['connect-alerts', id] }); void qc.invalidateQueries({ queryKey: ['connect-conn', id] }); };
  const fail = (e: unknown) => { setNote(null); setError(apiError(e).message); };
  const sw = useMutation({
    mutationFn: (customerId: string) => connectApi.switchAlerts(id, customerId, acked[customerId] === true).then((r) => r.data.data),
    onSuccess: () => { setError(null); setNote('Switched. New alerts this connection carries go over Agit8or Connect; ticket-rmm-v1 no longer raises them.'); refresh(); },
    onError: fail,
  });
  const rv = useMutation({
    mutationFn: (customerId: string) => connectApi.revertAlerts(id, customerId).then((r) => r.data.data),
    onSuccess: (r) => { setError(null); setNote(`Back to ticket-rmm-v1 for new alerts. ${r.alertsStayingOnConnect} alert${r.alertsStayingOnConnect === 1 ? '' : 's'} already raised over Agit8or Connect finish there.`); refresh(); },
    onError: fail,
  });
  const reasons = d.reasons.filter((r) => REASON_WORD[r]);
  return (
    <div className="max-w-6xl space-y-6 p-6">
      <PageHeader title="Alerts and tickets" description="Device alerts and device health sent to ClientSt0r, and its ticket status received, over rem0te-clientst0r/1. A ticket never resolves an alert here or marks a device healthy." actions={back} />
      {reasons.length > 0 && (
        <ul className="space-y-1 rounded-md border border-status-info-base bg-status-info-soft p-3 text-sm" data-testid="connect-alerts-reasons">
          {reasons.map((r) => <li key={r}>{REASON_WORD[r]}</li>)}
        </ul>
      )}
      {note && <p className="text-sm" role="status" data-testid="connect-alerts-note">{note}</p>}
      {error && <p className="text-sm text-status-critical" role="alert" data-testid="connect-alerts-error-msg">{error}</p>}

      <Card data-testid="connect-alerts-routes">
        <CardHeader><CardTitle className="text-sm">Where each customer&apos;s alerts go</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          <p className="text-muted-foreground">
            Until you switch a customer, its alerts reach ClientSt0r over ticket-rmm-v1 exactly as before. After the switch, a new device-offline or overdue-patch alert goes over Agit8or Connect and never over both; other alerts stay on ticket-rmm-v1. A maintenance window holds alerts on both paths.
          </p>
          {d.businesses.length === 0 ? <p className="text-muted-foreground">No customer is linked on this connection yet (Customers).</p> : (
            <ScrollRegion label="Customers and their alert path" className="max-h-[32rem] overflow-y-auto">
              <ul className="divide-y">
                {d.businesses.map((b) => (
                  <li key={b.customerId} className="space-y-1 py-2" data-testid="connect-alerts-row">
                    <p className="flex flex-wrap items-center gap-2">
                      <span className="font-medium">{b.name}</span>
                      <StatusBadge tone={b.route === 'connect' ? 'info' : 'neutral'} label={b.route === 'connect' ? 'Alerts over Agit8or Connect' : 'Alerts over ticket-rmm-v1'} />
                      {b.fallingBack && <StatusBadge tone="warning" label="No connection can take them now: new alerts use ticket-rmm-v1" />}
                    </p>
                    <p className="text-muted-foreground">
                      ticket-rmm-v1 {b.legacyMappings ? `maps it (${b.legacyMappings} organization${b.legacyMappings === 1 ? '' : 's'})` : 'does not map it'}. {b.connectAlerts} alert{b.connectAlerts === 1 ? '' : 's'} sent over Agit8or Connect.
                      {b.switchedAt ? ` Switched ${when(b.switchedAt)}${b.switchedHere === false ? ' on another connection\'s page' : ''}.` : ''}
                    </p>
                    {b.canSwitch && b.legacyMappings > 0 && (
                      <div className="space-y-1 rounded-md border border-status-warning-base bg-status-warning-soft p-2" data-testid="connect-alerts-pairing-warning">
                        <p>Warning: ticket-rmm-v1 is also paired for this customer. ClientSt0r may then open no ticket for the alerts switched to Agit8or Connect, because it suppresses Agit8or Connect tickets for a customer with an active rem0te ticket integration (proposal P31, not yet answered).</p>
                        <label className="flex items-center gap-2">
                          <input type="checkbox" checked={acked[b.customerId] === true} onChange={(e) => setAcked((x) => ({ ...x, [b.customerId]: e.target.checked }))} data-testid="connect-alerts-pairing-ack" />
                          <span>I understand, and want to switch this customer anyway</span>
                        </label>
                      </div>
                    )}
                    {!b.canSwitch && b.route === 'legacy' && b.reasons.length > 0 && (
                      <ul className="list-disc pl-5 text-muted-foreground">{b.reasons.map((r) => <li key={r}>{ROUTE_REASON_WORD[r] ?? r}</li>)}</ul>
                    )}
                    <div className="flex flex-wrap gap-2">
                      {b.canSwitch && (
                        <Button size="sm" variant="outline" disabled={sw.isPending || (b.legacyMappings > 0 && acked[b.customerId] !== true)} onClick={async () => {
                          if (!(await ask({ title: `Send “${b.name}” alerts over Agit8or Connect?`, description: `New device-offline and overdue-patch alerts for this customer go to ClientSt0r over Agit8or Connect instead of ticket-rmm-v1, never over both. Alerts already raised keep their path. ${b.legacyMappings ? 'ticket-rmm-v1 stays configured and keeps carrying the other alert kinds.' : ''}`, confirmLabel: 'Switch' }))) return;
                          sw.mutate(b.customerId);
                        }} aria-label={`Switch to Agit8or Connect: ${b.name}`} data-testid="connect-alerts-switch">Switch to Agit8or Connect</Button>
                      )}
                      {b.canRevert && (
                        <Button size="sm" variant="outline" disabled={rv.isPending} onClick={async () => {
                          if (!(await ask({ title: `Back to ticket-rmm-v1 for “${b.name}”?`, description: 'New alerts for this customer go over ticket-rmm-v1 again. Alerts already raised over Agit8or Connect finish there and are never re-sent.', confirmLabel: 'Go back' }))) return;
                          rv.mutate(b.customerId);
                        }} aria-label={`Back to ticket-rmm-v1: ${b.name}`} data-testid="connect-alerts-revert">Back to ticket-rmm-v1</Button>
                      )}
                    </div>
                  </li>
                ))}
              </ul>
            </ScrollRegion>
          )}
        </CardContent>
      </Card>

      <Card data-testid="connect-alerts-tickets">
        <CardHeader><CardTitle className="text-sm">ClientSt0r tickets on this connection ({d.tickets.length})</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          {d.tickets.length === 0 ? <p className="text-muted-foreground">No ticket status has been received for an alert of a linked customer.</p> : (
            <ScrollRegion label="ClientSt0r tickets" className="max-h-[28rem] overflow-y-auto">
              <ul className="divide-y">
                {d.tickets.map((t) => (
                  <li key={t.id} className="flex flex-wrap items-center gap-2 py-2" data-testid="connect-alerts-ticket">
                    <span className="font-mono">{t.ticketId}</span>
                    <StatusBadge tone={TICKET_STATE_TONE[t.state] ?? 'unknown'} label={TICKET_STATE_WORD[t.state] ?? t.state} />
                    <span>{t.business ?? 'a customer'}</span>
                    {t.alertId && <Link className="underline" href={`/alerts?alert=${encodeURIComponent(t.alertId)}`}>the alert</Link>}
                    <span className="text-xs text-muted-foreground">updated {when(t.updatedAt)}</span>
                  </li>
                ))}
              </ul>
            </ScrollRegion>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
