'use client';

import { useQuery } from '@tanstack/react-query';
import { integrationLaunchApi } from '@/lib/api-client';
import { StatusBadge } from '@/components/common/status-badge';

interface LaunchView { id: string; endpointId: string; ticketRef: string; expiresAt: string | null; expired: boolean; sessionId: string | null }

/**
 * Says this page was opened from a ClientSt0r launch link (0.158, P6), and
 * for which ticket. Display only: Connect below is the ordinary Connect, and
 * the link only labels the session it starts with the ticket. Drawn only when
 * the server says the link is this person's, for this computer.
 */
export function IntegrationLaunchBanner({ launchId, endpointId }: { launchId: string; endpointId: string }) {
  const { data } = useQuery<LaunchView | null>({
    queryKey: ['integration-launch', launchId],
    queryFn: () => integrationLaunchApi.get(launchId).then((r) => (r.data?.data as LaunchView) ?? null).catch(() => null),
    retry: false,
    staleTime: 30_000,
  });
  if (!data || data.endpointId !== endpointId) return null;
  return (
    <div role="note" className="flex flex-wrap items-center gap-2 rounded-md border border-status-info-base/30 bg-status-info-soft px-3 py-2 text-sm text-status-info">
      <StatusBadge tone="info" label="From ClientSt0r" />
      <span>
        Opened from ticket <span className="font-medium">{data.ticketRef}</span>.
        {' '}
        {data.sessionId
          ? 'The session you started is recorded against it.'
          : data.expired
            ? 'The link has expired; Connect still works as usual, without the ticket label.'
            : 'Connect works as usual; the session it starts is recorded against the ticket.'}
      </span>
    </div>
  );
}
