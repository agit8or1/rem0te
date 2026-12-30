'use client';

import * as React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Users } from 'lucide-react';
import { collaborationApi } from '@/lib/api-client';
import { StatusBadge } from '@/components/common/status-badge';

/**
 * Who else is on this device right now (0.278, ra.technician-collaboration,
 * §285), under the device header.
 *
 *   - One heartbeat every HEARTBEAT_SECONDS while the page is visible (the
 *     query does not run in a hidden tab), and one on return to it. Never per
 *     keystroke or per click; the server writes at most once every 20 s.
 *   - The page closing says so (DELETE), so the others stop seeing you at
 *     once; a tab that just disappears stops counting after 75 s anyway.
 *   - Drawn only when someone else is here or you have a remote session open
 *     yourself: with nobody, nothing (standalone: nothing that cannot help).
 *   - The server decides who you may see (the device's own scope, and the
 *     MSP's people only for the MSP), never the browser.
 */

/** The console's interval; the API's HEARTBEAT_SECONDS (collab-policy.ts) says the same. */
export const HEARTBEAT_SECONDS = 30;

// 0.301 (ra.presence-other-sessions): and a background terminal, a file transfer or a Managed Secure Access session in use.
type Activity = { kind: 'viewing'; since: string; lastSeenAt: string } | { kind: 'remote_session'; state: string; label: string; since: string }
  | { kind: 'terminal' | 'file_transfer' | 'msa_session'; label: string; since: string };
interface PresenceView {
  heartbeatSeconds: number; ttlSeconds: number;
  others: { userId: string; name: string; activities: Activity[] }[];
  you: { activities: Activity[] };
}

function ActivityBadge({ a }: { a: Activity }) {
  return a.kind === 'viewing'
    ? <StatusBadge tone="info" label="Viewing this device" data-activity="viewing" />
    : <StatusBadge tone="warning" label={a.label} data-activity={a.kind} />;
}

export function PresenceBar({ endpointId }: { endpointId: string }) {
  const q = useQuery<PresenceView>({
    queryKey: ['device-presence', endpointId],
    queryFn: () => collaborationApi.heartbeat(endpointId).then((r) => r.data?.data),
    refetchInterval: HEARTBEAT_SECONDS * 1000,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
    retry: false,
  });

  React.useEffect(() => {
    // keepalive: a navigation away does not cancel it, so the others stop seeing you at once.
    const leave = () => { void fetch(`/api/v1/endpoints/${encodeURIComponent(endpointId)}/presence`, { method: 'DELETE', keepalive: true, credentials: 'same-origin' }).catch(() => undefined); };
    window.addEventListener('pagehide', leave);
    return () => { window.removeEventListener('pagehide', leave); leave(); };
  }, [endpointId]);

  const v = q.data;
  if (!v || (v.others.length === 0 && v.you.activities.length === 0)) return null;
  // Anyone working on the device (not only viewing it): a remote session, a terminal, a file transfer or an MSA session.
  const sessions = v.others.filter((o) => o.activities.some((a) => a.kind !== 'viewing')).length;
  return (
    <section
      aria-label="Who else is on this device"
      className="rounded-md border bg-muted/30 px-3 py-2"
      data-testid="device-presence"
      data-others={v.others.length}
      data-sessions={sessions}
    >
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-sm">
        <span className="inline-flex items-center gap-1.5 font-medium">
          <Users className="h-4 w-4" aria-hidden="true" />
          {v.others.length ? 'Also on this device' : 'You'}
        </span>
        {v.others.map((o) => (
          <span key={o.userId} className="inline-flex flex-wrap items-center gap-1.5" data-testid="presence-person">
            <span>{o.name}</span>
            {o.activities.map((a, i) => <ActivityBadge key={i} a={a} />)}
          </span>
        ))}
        {v.you.activities.map((a, i) => (
          <span key={`you-${i}`} className="inline-flex items-center gap-1.5" data-testid="presence-you">
            <span className="text-muted-foreground">You:</span>
            <ActivityBadge a={a} />
          </span>
        ))}
      </div>
      {sessions > 0 && (
        <p className="mt-1 text-xs text-muted-foreground" data-testid="presence-session-note">
          Someone else is working on this device (a remote session, a terminal, a file transfer or a Managed Secure Access session). Talk to them before you connect or change anything, or leave a handoff note.
        </p>
      )}
    </section>
  );
}
