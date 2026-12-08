'use client';

import { useQuery } from '@tanstack/react-query';
import { endpointsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { CAUSE_WORD, emptyLine, recordingLine, type KevHistoryView } from '@/lib/kev-history';

/**
 * Known-exploited exposure history (0.137, sec.kev-exposure-history-view,
 * §129): each time the device's exposure to a CVE on the CISA KEV catalogue
 * began or ended, as SecurityKevExposureService recorded it (0.136). Display
 * only, from GET /endpoints/:id/security-vulnerabilities/kev-history
 * (computers:view): the last 90 days, newest first, at most 100.
 *
 * Absence is never "not exposed": when recording is held (the KEV feed off
 * or stale, the device unknown or not assessed) the card says so in words,
 * and that what it shows is as last recorded.
 */
export function KevExposureHistoryCard({ endpointId }: { endpointId: string }) {
  const q = useQuery<KevHistoryView>({
    queryKey: ['endpoint-kev-history', endpointId],
    queryFn: () => endpointsApi.kevExposureHistory(endpointId).then((r) => r.data?.data),
  });
  const d = q.data;
  return (
    <Card data-testid="kev-history">
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          Known-exploited exposure history
          {d && <StatusBadge tone={d.recording === null ? 'info' : 'unknown'} label={d.recording === null ? 'Recording' : 'Held'} data-testid="kev-history-recording" data-recording={d.recording ?? 'recording'} />}
        </CardTitle>
        <p className="text-xs text-muted-foreground">When an exposure to a CVE on the CISA KEV catalogue began or ended, newest first: the last 90 days, at most 100.</p>
      </CardHeader>
      <CardContent className="space-y-2">
        {q.isError && <p className="text-sm text-destructive">Could not load the known-exploited exposure history for this device.</p>}
        {!d && !q.isError && <p className="text-sm text-muted-foreground">Loading…</p>}
        {d && (
          <>
            <p className="text-sm text-muted-foreground" data-testid="kev-history-line">{recordingLine(d)}</p>
            {d.open.count > 0 && (
              <p className="text-sm" data-testid="kev-history-open">
                Open as last recorded: <span className="font-mono">{d.open.cves.map((c) => c.cveId).join(', ')}</span>{d.open.more ? `, and ${d.open.count - d.open.cves.length} more` : ''}.
              </p>
            )}
            {d.changes.length === 0 && <p className="text-sm text-muted-foreground" data-testid="kev-history-empty">{emptyLine(d)}</p>}
            {d.changes.length > 0 && (
              <ul className="divide-y rounded-md border text-sm" aria-label="Known-exploited exposure changes">
                {d.changes.map((c, i) => (
                  <li key={`${c.at}-${c.cveId}-${i}`} className="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-2" data-testid="kev-history-change" data-cve={c.cveId} data-exposed={String(c.exposed)} data-cause={c.cause}>
                    <span className="font-mono font-medium">{c.cveId}</span>
                    <StatusBadge tone={c.exposed ? 'critical' : 'neutral'} label={c.exposed ? 'Began' : 'Ended'} />
                    <span>{CAUSE_WORD[c.cause]}</span>
                    {c.exposed && c.kevDueDate && <span className="text-xs text-muted-foreground">CISA due {c.kevDueDate}{c.ransomware ? ', known ransomware use' : ''}</span>}
                    <time className="text-xs text-muted-foreground" dateTime={c.at}>{new Date(c.at).toLocaleString()}</time>
                  </li>
                ))}
              </ul>
            )}
            {d.more && <p className="text-xs text-muted-foreground" data-testid="kev-history-more">Only the newest {d.max} are shown; older changes in the last {d.days} days are left out.</p>}
          </>
        )}
      </CardContent>
    </Card>
  );
}
