'use client';

/**
 * One device's effective patch policy, explained (0.169,
 * patch.effective-policy, §159). Read-only: which source won and why each
 * other one lost, the next eligible install window with blackouts taken out,
 * the KB holds in force on the device, and whether another tool manages its
 * updates. The setting itself is changed in the Patch policy card.
 */

import { useQuery } from '@tanstack/react-query';
import { kbHoldsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { formatDate } from '@/lib/utils';
import { Layers } from 'lucide-react';

interface Candidate { kind: string; label: string; detail: string; present: boolean; won: boolean; why: string }
interface Effective {
  state: string; why: string; source: Candidate; candidates: Candidate[];
  policy: { id: string; name: string; revision: number | null; ring: number } | null;
  window: { description: string; timezone: string } | null;
  nextWindow: { start: string; end: string } | null;
  nextEligible: { start: string; end: string; delayedBy: string[]; skipped: number } | null;
  blackouts: { id: string; name: string; startsAt: string; endsAt: string; scope: 'customer' | 'all'; inForce: boolean }[];
  kbHolds: { id: string; kb: string; scope: string; expiresAt: string; reason: string }[];
  managedElsewhere: { managers: string[]; text: string } | null;
}

export function EffectivePatchPolicyCard({ endpointId }: { endpointId: string }) {
  const { data, isError } = useQuery<Effective>({
    queryKey: ['effective-patch-policy', endpointId],
    queryFn: () => kbHoldsApi.effective(endpointId).then((r) => r.data.data),
    retry: false, refetchInterval: 60_000,
  });
  if (isError) return null;
  if (!data) return null;
  return (
    <Card data-testid="effective-patch-policy">
      <CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm"><Layers className="h-4 w-4" />Effective patch policy</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        {data.managedElsewhere && (
          <p className="rounded-md border p-2" data-testid="effective-managed-elsewhere">
            <StatusBadge tone="neutral" label="Excluded: managed elsewhere" /> <span className="block mt-1">{data.managedElsewhere.text}</span>
          </p>
        )}
        <div>
          <p><strong>Source:</strong> {data.source.label} — {data.source.detail}. <span className="text-muted-foreground">{data.source.why}</span></p>
          <ol className="mt-1 space-y-0.5" data-testid="effective-candidates" aria-label="Sources in order of precedence">
            {data.candidates.map((c, i) => (
              <li key={c.kind} className="flex flex-wrap items-center gap-2">
                <span className="text-muted-foreground">{i + 1}.</span>
                <StatusBadge tone={c.won ? 'success' : 'neutral'} label={c.won ? 'Wins' : c.present ? 'Overridden' : 'Not set'} />
                <span>{c.label}: {c.detail}</span>
                {!c.won && <span className="text-muted-foreground">{c.why}</span>}
              </li>
            ))}
          </ol>
        </div>
        {data.window && (
          <p data-testid="effective-next-eligible">
            <strong>Next eligible window:</strong>{' '}
            {data.nextEligible ? <>{formatDate(data.nextEligible.start)} – {formatDate(data.nextEligible.end)}</> : 'none in the next eight windows'}
            {data.nextEligible && data.nextEligible.delayedBy.length > 0 && <span className="block text-muted-foreground">Later than the policy window ({data.nextWindow ? formatDate(data.nextWindow.start) : '—'}) because of the blackout {data.nextEligible.delayedBy.map((n) => `"${n}"`).join(', ')}.</span>}
            <span className="block text-muted-foreground">Window: {data.window.description}</span>
          </p>
        )}
        {data.blackouts.length > 0 && (
          <ul className="space-y-0.5" aria-label="Blackouts">
            {data.blackouts.map((b) => <li key={b.id}><StatusBadge tone={b.inForce ? 'warning' : 'info'} label={b.inForce ? 'Blackout in force' : 'Blackout scheduled'} /> {b.name}{b.scope === 'all' ? ' (every customer)' : ''}: {formatDate(b.startsAt)} – {formatDate(b.endsAt)}</li>)}
          </ul>
        )}
        {data.kbHolds.length > 0 ? (
          <ul className="space-y-0.5" data-testid="effective-kb-holds" aria-label="KB holds on this device">
            {data.kbHolds.map((h) => <li key={h.id}><StatusBadge tone="warning" label="Held" /> <span className="font-mono">{h.kb}</span> until {formatDate(h.expiresAt)} <span className="text-muted-foreground">({h.reason})</span></li>)}
          </ul>
        ) : <p className="text-muted-foreground">No KB is held on this device.</p>}
      </CardContent>
    </Card>
  );
}
