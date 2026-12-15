'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import { updateApi } from '@/lib/api-client';
import { HOLD_LABEL } from '@/lib/client-updates';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { MonitorDown, RefreshCw, Loader2, CheckCircle2, AlertCircle, HelpCircle } from 'lucide-react';
import { connectivityFrom, connectivityHint, connectivityLabel, CONNECTIVITY_DOT } from '@/lib/connectivity';

type Row = {
  endpointId: string | null;
  name: string;
  hostname: string | null;
  platform: string | null;
  isOnline: boolean;
  /** 0.35: from the endpoint's own heartbeat — a client update request goes out on the agent's next heartbeat. */
  connectivity?: 'online' | 'agent_silent' | 'offline';
  agentLastSeenAt?: string | null;
  rustdeskId: string;
  version: string | null;
  updatePending: boolean;
  updateTargetVersion: string | null;
  /** 0.32: 'manual' goes on the next heartbeat; 'policy' waits for the business's update window. */
  updateSource?: 'manual' | 'policy' | null;
  updateRequestedBy?: { id: string; name: string } | null;
  updateHoldReason?: string | null;
  /** 0.210 (§205): a read-only standard agent: handed no update until migrated. */
  standardAgent?: boolean;
  updateNotDelivered?: boolean;
  notDeliveredText?: string | null;
  business?: { id: string; name: string } | null;
  /** null = the endpoint has never reported a version, so we genuinely do not know. */
  upToDate: boolean | null;
};

type Status = {
  latestVersion: string | null;
  total: number;
  outdated: number;
  unknown: number;
  endpoints: Row[];
};

/** Numeric-segment compare, same rules as the API's compareVersions. */
function cmp(a: string, b: string): number {
  const pa = a.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  const pb = b.replace(/^v/, '').split('.').map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

/**
 * Per-endpoint RustDesk versions against the latest release, with an Update
 * button per row.
 *
 * `compact` is the dashboard variant: same data and actions, but it fills its
 * container and scrolls internally instead of growing the page, and drops the
 * explanatory footer that the About page carries.
 */
export function RustdeskUpdates({
  isPlatformAdmin,
  compact = false,
}: {
  isPlatformAdmin: boolean;
  compact?: boolean;
}) {
  const qc = useQueryClient();
  const [msg, setMsg] = useState<string | null>(null);

  const { data, isFetching, refetch } = useQuery({
    queryKey: ['rustdesk-updates'],
    queryFn: () => updateApi.rustdesk().then((r) => r.data?.data as Status),
    enabled: isPlatformAdmin,
    refetchInterval: 60_000,
  });

  const stage = useMutation({
    mutationFn: (endpointIds?: string[]) => updateApi.updateRustdesk(endpointIds),
    onSuccess: (r) => {
      const d = r.data?.data as { requested: number; skipped: number; targetVersion: string; notDelivered?: { name: string | null }[] };
      const nd = d.notDelivered?.length ?? 0;
      // 0.210 (§205): devices on the read-only standard agent are not queued, and said so.
      const ndText = nd ? ` Not delivered to ${nd} device${nd === 1 ? '' : 's'} (${d.notDelivered!.map((x) => x.name ?? '?').slice(0, 5).join(', ')}${nd > 5 ? ', …' : ''}): standard agent, migrate to the signed agent.` : '';
      setMsg(
        (d.requested === 0
          ? (nd ? 'Nothing queued.' : `Nothing to do - every selected device is already on v${d.targetVersion}.`)
          : `Queued ${d.requested} device${d.requested === 1 ? '' : 's'} for v${d.targetVersion}` +
            (d.skipped - nd ? ` (${d.skipped - nd} already current or not updatable)` : '') +
            '. Each applies on its next heartbeat, within about 3 minutes.') + ndText,
      );
      qc.invalidateQueries({ queryKey: ['rustdesk-updates'] });
    },
    onError: (e: unknown) => setMsg(e instanceof Error ? e.message : 'Failed to queue update'),
  });

  const cancel = useMutation({
    mutationFn: (endpointId: string) => updateApi.cancelRustdesk(endpointId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['rustdesk-updates'] }),
  });

  if (!isPlatformAdmin) return null;

  const rows = data?.endpoints ?? [];
  const latest = data?.latestVersion ?? null;
  /** Queued for a version older than the latest release - worth re-queuing. */
  const staleTarget = (r: Row) =>
    !!(r.updatePending && latest && r.updateTargetVersion && cmp(r.updateTargetVersion, latest) < 0);

  return (
    <Card className={compact ? 'flex flex-col lg:flex-1 lg:min-h-0 overflow-hidden' : undefined}>
      <CardHeader className={compact ? 'py-2 shrink-0' : undefined}>
        <CardTitle className="text-sm flex items-center gap-2">
          <MonitorDown className="h-4 w-4" />
          {compact ? 'RustDesk clients' : 'RustDesk Client Updates'}
        </CardTitle>
      </CardHeader>
      <CardContent className={compact ? 'pt-0 space-y-2 overflow-y-auto' : 'space-y-4'}>
        <div className="flex items-center justify-between gap-2 flex-wrap">
          <div className="text-sm">
            <span className="text-muted-foreground">{compact ? 'Latest: ' : 'Latest release: '}</span>
            <span className="font-mono font-semibold">
              {data?.latestVersion ? `v${data.latestVersion}` : '-'}
            </span>
            {data && (
              <>
                {data.outdated > 0 ? (
                  <Badge variant="default" className="ml-2 text-xs">{data.outdated} outdated</Badge>
                ) : (
                  <Badge variant="secondary" className="ml-2 text-xs">All current</Badge>
                )}
                {data.unknown > 0 && (
                  <Badge variant="outline" className="ml-2 text-xs">{data.unknown} unknown</Badge>
                )}
              </>
            )}
          </div>
          <div className="flex gap-2">
            <Button variant="outline" size="sm" onClick={() => refetch()} disabled={isFetching}
              title="Check for a newer RustDesk release">
              {isFetching
                ? <Loader2 className={`h-3.5 w-3.5 animate-spin${compact ? '' : ' mr-1.5'}`} />
                : <RefreshCw className={`h-3.5 w-3.5${compact ? '' : ' mr-1.5'}`} />}
              {!compact && 'Check'}
            </Button>
            <Button
              size="sm"
              onClick={() => { setMsg(null); stage.mutate(undefined); }}
              disabled={stage.isPending || !data?.latestVersion || data.outdated === 0}
            >
              {stage.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin mr-1.5" />}
              {compact ? 'Update all' : 'Update all outdated'}
            </Button>
          </div>
        </div>

        {msg && (
          <div className="rounded-md border bg-muted/50 p-3 text-xs text-muted-foreground">{msg}</div>
        )}

        {data && data.latestVersion === null && (
          <div className="rounded-md border p-3 text-xs text-muted-foreground">
            Could not reach GitHub to determine the latest RustDesk release, so nothing can be
            staged right now. Device versions below are still accurate.
          </div>
        )}

        {rows.length === 0 ? (
          <p className="text-xs text-muted-foreground">No enrolled devices.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs">
              <thead className="text-muted-foreground border-b">
                <tr>
                  <th className="text-left font-medium py-2 pr-3">Device</th>
                  <th className="text-left font-medium py-2 pr-3">{compact ? 'Version' : 'RustDesk'}</th>
                  <th className="text-left font-medium py-2 pr-3">Status</th>
                  <th className="text-right font-medium py-2">Action</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.rustdeskId} className="border-b last:border-0">
                    <td className="py-2 pr-3">
                      <div className="font-medium flex items-center gap-1.5">
                        <span
                          className={`h-1.5 w-1.5 rounded-full shrink-0 ${CONNECTIVITY_DOT[connectivityFrom({ connectivity: r.connectivity, isOnline: r.isOnline, lastSeenAt: r.agentLastSeenAt })]}`}
                          data-connectivity={connectivityFrom({ connectivity: r.connectivity, isOnline: r.isOnline, lastSeenAt: r.agentLastSeenAt })}
                          title={`${connectivityLabel(connectivityFrom({ connectivity: r.connectivity, isOnline: r.isOnline, lastSeenAt: r.agentLastSeenAt }), r.agentLastSeenAt)}. ${connectivityHint(connectivityFrom({ connectivity: r.connectivity, isOnline: r.isOnline, lastSeenAt: r.agentLastSeenAt }))}`}
                        />
                        {r.endpointId ? (
                          <Link href={`/endpoints/${r.endpointId}`} className="hover:underline truncate">{r.name}</Link>
                        ) : (
                          <span className="truncate">{r.name}</span>
                        )}
                      </div>
                      <div className="text-muted-foreground font-mono">{r.rustdeskId}</div>
                    </td>
                    <td className="py-2 pr-3 font-mono">{r.version ? `v${r.version}` : '-'}</td>
                    <td className="py-2 pr-3">
                      {r.standardAgent ? (
                        <span className="flex items-center gap-1 text-status-warning" title={r.notDeliveredText ?? undefined} data-testid="rustdesk-update-not-delivered">
                          <AlertCircle className="h-3 w-3" />
                          {r.updateNotDelivered ? `Queued to v${r.updateTargetVersion}, not delivered: standard agent` : 'Standard agent: migrate to the signed agent to update'}
                        </span>
                      ) : r.updatePending ? (
                        <span
                          className="flex items-center gap-1 text-primary"
                          title={staleTarget(r) ? `Queued before v${latest} was released - click Update to target v${latest}` : undefined}
                        >
                          <Loader2 className="h-3 w-3 animate-spin" />
                          Queued to v{r.updateTargetVersion}
                          {staleTarget(r) && <span className="text-status-warning">(v{latest} out)</span>}
                          {r.updateSource === 'policy' ? (
                            <span className="text-muted-foreground" title="Queued by the customer's update policy: handed out only inside its update window. Click Update to send it now.">
                              · auto{r.updateHoldReason ? `, waiting: ${HOLD_LABEL[r.updateHoldReason] ?? r.updateHoldReason}` : ''}
                            </span>
                          ) : (
                            <span className="text-muted-foreground">
                              · by {r.updateRequestedBy?.name ?? 'hand'}
                            </span>
                          )}
                        </span>
                      ) : r.upToDate === true ? (
                        <span className="flex items-center gap-1 text-muted-foreground">
                          <CheckCircle2 className="h-3 w-3" /> Current
                        </span>
                      ) : r.upToDate === false ? (
                        <span className="flex items-center gap-1 text-status-warning">
                          <AlertCircle className="h-3 w-3" /> Outdated
                        </span>
                      ) : (
                        <span
                          className="flex items-center gap-1 text-muted-foreground"
                          title="This device has not reported a RustDesk version yet"
                        >
                          <HelpCircle className="h-3 w-3" /> Unknown
                        </span>
                      )}
                    </td>
                    <td className="py-2 text-right whitespace-nowrap">
                      {r.standardAgent ? (
                        r.updateNotDelivered ? (
                          <Button variant="ghost" size="sm" onClick={() => r.endpointId && cancel.mutate(r.endpointId)} disabled={cancel.isPending}>
                            Withdraw
                          </Button>
                        ) : r.endpointId ? (
                          <Link href={`/endpoints/${r.endpointId}`} className="text-xs underline">Migrate</Link>
                        ) : null
                      ) : <>
                      {(staleTarget(r) || r.updateSource === 'policy') && (
                        <Button
                          variant="outline"
                          size="sm"
                          className="mr-1"
                          onClick={() => { setMsg(null); if (r.endpointId) stage.mutate([r.endpointId]); }}
                          disabled={stage.isPending}
                          title={r.updateSource === 'policy' ? 'Send it on the next heartbeat instead of waiting for the update window' : undefined}
                        >
                          {r.updateSource === 'policy' && !staleTarget(r) ? 'Update now' : 'Update'}
                        </Button>
                      )}
                      {r.updatePending ? (
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => r.endpointId && cancel.mutate(r.endpointId)}
                          disabled={cancel.isPending}
                        >
                          Cancel
                        </Button>
                      ) : (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => { setMsg(null); if (r.endpointId) stage.mutate([r.endpointId]); }}
                          disabled={stage.isPending || !data?.latestVersion || r.upToDate === true}
                        >
                          Update
                        </Button>
                      )}
                      </>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {!compact && <p className="text-xs text-muted-foreground">
          Updates queued here are picked up on the device&apos;s next heartbeat (about 3 minutes) and
          applied by re-running the installer. An offline device applies it when it next checks
          in. A queued update clears itself once the device reports the target version, so a
          failed install retries rather than being silently dropped. Updates marked <em>auto</em> were
          queued by a customer&apos;s update policy and wait for its window —
          see <Link href="/settings/client-updates" className="underline">Patching → Client updates</Link>.
        </p>}
      </CardContent>
    </Card>
  );
}
