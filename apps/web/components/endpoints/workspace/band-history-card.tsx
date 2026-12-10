'use client';

import { useQuery } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { BAND_WORD, DIRECTION_TONE, DIRECTION_WORD, SCORE_WORD, type BandHistoryView } from '@/lib/score-bands';

/**
 * Score band history (0.136, sec.score-band-history-view, §128): each time
 * the device's Security Posture or Endpoint Health score moved to another band,
 * as the score sweep recorded it (0.134, SecurityScoreBandChange). Display
 * only, from GET /endpoints/:id/security-score/band-changes (computers:view):
 * the last 90 days, newest first, at most 100.
 *
 * "Not enough evidence" is a band of its own and is said in words, never as
 * a number; a change to or from it has no direction, and says so.
 */
export function ScoreBandHistoryCard({ endpointId }: { endpointId: string }) {
  const q = useQuery<BandHistoryView>({
    queryKey: ['endpoint-security-score-bands', endpointId],
    queryFn: () => endpointsApi.securityScoreBands(endpointId).then((r) => r.data?.data),
  });
  const d = q.data;
  return (
    <Card data-testid="score-band-history">
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Score band changes</CardTitle>
        <p className="text-xs text-muted-foreground">Each time a score moved to another band, newest first: the last 90 days, at most 100. A move inside a band is not listed.</p>
      </CardHeader>
      <CardContent className="space-y-2">
        {q.isError && <p className="text-sm text-destructive">Could not load the band changes for this device.</p>}
        {!d && !q.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
        {d && d.changes.length === 0 && <p className="text-sm text-muted-foreground" data-testid="score-band-history-empty">No band changes in the last {d.days} days.</p>}
        {d && d.changes.length > 0 && (
          <ul className="divide-y rounded-md border text-sm" aria-label="Score band changes">
            {d.changes.map((c, i) => (
              <li key={`${c.at}-${c.score}-${i}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2" data-testid="score-band-change" data-score={c.score} data-from={c.from} data-to={c.to} data-direction={c.direction}>
                <span className="font-medium">{SCORE_WORD[c.score]}</span>
                <span>{BAND_WORD[c.from]} to {BAND_WORD[c.to]}</span>
                <StatusBadge tone={DIRECTION_TONE[c.direction]} label={DIRECTION_WORD[c.direction]} />
                <time className="text-xs text-muted-foreground" dateTime={c.at}>{new Date(c.at).toLocaleString()}</time>
              </li>
            ))}
          </ul>
        )}
        {d?.more && <p className="text-xs text-muted-foreground" data-testid="score-band-history-more">Only the newest {d.max} are shown; older changes in the last {d.days} days are left out.</p>}
      </CardContent>
    </Card>
  );
}
