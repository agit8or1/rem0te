'use client';

import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { securityRemediationApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';

interface RemediationRequest {
  id: string; findingId: string; deviceId: string; controlId: string; title: string;
  externalRef: string | null; note: string | null; state: 'open' | 'dismissed';
  requestedAt: string; dismissedAt: string | null; canDismiss: boolean;
}
interface RequestList { state: string; requests: RemediationRequest[]; more: boolean }

/**
 * Fix requests from an integration (0.149, sec.api-remediation-request,
 * §141; docs/PUBLIC-API.md): what a PSA asked, through the public API, to be
 * fixed on this device. **A peer requests and records; Rem0te authorizes,
 * approves and executes.** This card only shows the request and lets a
 * person dismiss it: there is no button that fixes, approves or runs
 * anything. A fix goes through the flows that already exist.
 *
 * Drawn only for someone with security:configure, and only when there is an
 * open request: with no integration asking, nothing is drawn.
 */
export function RemediationRequestsCard({ endpointId }: { endpointId: string }) {
  const { can } = usePermissions();
  const allowed = can('security:configure');
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const q = useQuery<RequestList>({
    queryKey: ['endpoint-remediation-requests', endpointId],
    queryFn: () => securityRemediationApi.list({ endpointId, state: 'open' }).then((r) => r.data?.data),
    enabled: allowed,
  });
  const dismiss = useMutation({
    mutationFn: (id: string) => securityRemediationApi.dismiss(id),
    onSettled: () => qc.invalidateQueries({ queryKey: ['endpoint-remediation-requests', endpointId] }),
  });
  if (!allowed || !q.data || q.data.requests.length === 0) return null;
  return (
    <Card data-testid="remediation-requests">
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          Fix requests from an integration
          <StatusBadge tone="info" label={`${q.data.requests.length} open`} />
        </CardTitle>
        <p className="text-xs text-muted-foreground">
          A connected tool asked for these findings to be fixed. Nothing has been fixed, approved or run: decide here, and fix through the usual tools (approved actions, scripts, policies) if you agree.
        </p>
      </CardHeader>
      <CardContent className="space-y-2">
        {dismiss.isError && <p className="text-sm text-destructive">Could not dismiss that request. It may have been dismissed already.</p>}
        <ul className="divide-y rounded-md border text-sm" aria-label="Open fix requests">
          {q.data.requests.map((r) => (
            <li key={r.id} className="space-y-1 px-3 py-2" data-testid="remediation-request" data-control={r.controlId}>
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{r.title}</span>
                {r.externalRef && <span className="font-mono text-xs text-muted-foreground">Reference {r.externalRef}</span>}
                <time className="text-xs text-muted-foreground" dateTime={r.requestedAt}>Asked {new Date(r.requestedAt).toLocaleString()}</time>
                {r.canDismiss && (
                  <Button size="sm" variant="outline" className="ml-auto h-7 px-2 text-xs" disabled={dismiss.isPending}
                    data-testid={`remediation-dismiss-${r.controlId}`}
                    onClick={async () => {
                      if (await confirmAsk({ title: `Dismiss the request for “${r.title}”?`, description: 'The request is kept as history and nothing changes on the device. The integration can ask again.', confirmLabel: 'Dismiss' })) dismiss.mutate(r.id);
                    }}>Dismiss</Button>
                )}
              </div>
              {r.note && <p className="whitespace-pre-wrap break-words text-muted-foreground" data-testid="remediation-request-note">{r.note}</p>}
            </li>
          ))}
        </ul>
        {q.data.more && <p className="text-xs text-muted-foreground">Only the newest 100 are shown.</p>}
      </CardContent>
    </Card>
  );
}
