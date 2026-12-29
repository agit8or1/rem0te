'use client';

import { useQuery } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { DEVICE_LIFECYCLE_TONE, LIFECYCLE_TONE, endsText, lifecycleLine, type DeviceLifecycle } from '@/lib/app-lifecycle';

/**
 * Application end of support (0.242, sec.app-lifecycle, §238). Display only,
 * from GET /endpoints/:id/application-lifecycle (computers:view).
 *
 * Each recognised program with its vendor's end-of-support date and a link
 * to the vendor's page. A program the bundled table does not recognise is
 * not listed and is never called supported; the count says how many there
 * were. Unknown says why.
 */
export function AppLifecycleCard({ endpointId }: { endpointId: string }) {
  const q = useQuery<DeviceLifecycle>({
    queryKey: ['endpoint-app-lifecycle', endpointId],
    queryFn: () => endpointsApi.applicationLifecycle(endpointId).then((r) => r.data?.data),
  });
  const d = q.data;
  return (
    <Card data-testid="device-app-lifecycle">
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          Application end of support
          {d && <StatusBadge tone={DEVICE_LIFECYCLE_TONE[d.state]} label={d.stateLabel} data-testid="device-app-lifecycle-state" data-state={d.state} data-reason={d.reason ?? ''} />}
        </CardTitle>
        <p className="text-xs text-muted-foreground">The vendor&apos;s published end-of-support date for recognised applications, from a table bundled with Rem0te{d ? ` (checked ${d.tableReviewed})` : ''}. Not a vulnerability scan.</p>
      </CardHeader>
      <CardContent className="space-y-2">
        {q.isError && <p className="text-sm text-destructive">Could not load application end of support for this device.</p>}
        {!d && !q.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
        {d && (
          <>
            <p className="text-sm text-muted-foreground" data-testid="device-app-lifecycle-line">{lifecycleLine(d)}</p>
            {d.matches.length > 0 && (
              <ul className="divide-y rounded-md border text-sm" aria-label="Recognised applications and their end of support">
                {d.matches.map((m) => (
                  <li key={`${m.name}:${m.version ?? ''}`} className="space-y-1 px-3 py-2" data-testid="device-app-lifecycle-match" data-product={m.productId} data-state={m.state}>
                    <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                      <span className="font-medium">{m.name}</span>
                      <StatusBadge tone={d.state === 'unknown' && m.state !== 'unknown' ? 'unknown' : LIFECYCLE_TONE[m.state]} label={d.state === 'unknown' && m.state !== 'unknown' ? `${m.stateLabel} (unconfirmed)` : m.stateLabel} />
                      <span className="text-xs text-muted-foreground">{m.label ?? m.product}: {endsText(m)}</span>
                    </div>
                    <p className="text-xs text-muted-foreground">
                      {m.detail}{' '}
                      <a href={m.source} target="_blank" rel="noopener noreferrer" className="underline">Source</a> (checked {m.checked})
                    </p>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </CardContent>
    </Card>
  );
}
