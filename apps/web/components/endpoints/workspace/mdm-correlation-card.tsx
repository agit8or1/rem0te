'use client';

import { useQuery } from '@tanstack/react-query';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { StatusBadge } from '@/components/common/status-badge';
import { DeviceAge, MatchBadge, matchedByText, reasonText, ReviewAnswer, type CandidateView, type MatchWord } from '@/components/mobile/correlation-ui';
import { mdmCorrelationApi } from '@/lib/api-client';
import { relativeAge } from '@/lib/device-freshness';
import { useNow } from '@/lib/client-hooks';
import { formatDate } from '@/lib/utils';

interface LinkView {
  id: string; current: boolean; match: MatchWord; matchedBy: string | null; reason: string; review: string | null;
  serial: string | null; competingEndpoints: number; device: CandidateView | null; targetLabel: string | null;
  candidates: CandidateView[]; movedFromEndpointId: string | null; reviewedAt: string | null;
  evaluatedAt: string; createdAt: string; endedAt: string | null; endedReason: string | null;
}
interface CorrelationView {
  identity: {
    entraDeviceId: string | null; entraJoinType: string | null; mdmEnrollmentState: string | null;
    mdmEnrollmentId: string | null; mdmDeviceId: string | null; mdmProvider: string | null;
    readAt: string; ageSeconds: number | null; stale: boolean;
  } | null;
  mdmInUse: boolean; canSeeMobile: boolean; canReview: boolean;
  current: LinkView | null; history: LinkView[];
  staleAfterDays: { identity: number; mdm: number };
}

const JOIN: Record<string, string> = {
  azure_ad: 'Microsoft Entra joined', hybrid: 'Hybrid joined (Entra and the domain)', workplace: 'Entra registered (workplace joined)', none: 'Not joined to Entra', unknown: 'Unknown',
};
const ENROLMENT: Record<string, string> = { enrolled: 'Enrolled', not_enrolled: 'Not enrolled', unknown: 'Unknown' };
const ENDED: Record<string, string> = {
  rematched: 'replaced by a newer decision', reviewed: 'answered by a person', endpoint_retired: 'the device was archived', business_changed: 'the device moved customer',
};

/**
 * Device page, Overview (0.282, mdm.endpoint-correlation, §289): who this
 * computer says it is to Microsoft Entra and to its MDM, read on the device by
 * the Security settings check (never from Microsoft Graph or Intune), and
 * which of its customer's mobile devices it matches. Drawn only when there is
 * something to show: an identity read, or a match. The MDM half only when the
 * customer uses Rem0te's MDM. Every reading says how old it is, and a stale
 * one says so in words.
 */
export function MdmCorrelationCard({ endpointId, computerName }: { endpointId: string; computerName: string }) {
  const now = useNow();
  const q = useQuery<CorrelationView>({
    queryKey: ['mdm-correlation', endpointId],
    queryFn: () => mdmCorrelationApi.device(endpointId).then((r) => r.data?.data),
    retry: false,
  });
  const d = q.data;
  if (!d || (!d.identity && !d.current && d.history.length === 0)) return null;
  const id = d.identity;
  const cur = d.current;
  const showMatch = d.mdmInUse && (cur || d.history.length > 0);
  return (
    <Card data-testid="mdm-correlation" data-match={cur?.match ?? 'unread'}>
      <CardHeader className="pb-2">
        <CardTitle className="flex flex-wrap items-center gap-2 text-base">
          Entra and MDM identity
          {showMatch && cur && <MatchBadge match={cur.match} review={cur.review} />}
        </CardTitle>
        <p className="text-xs text-muted-foreground">
          Read on the device itself by the Security settings check. Rem0te does not ask Microsoft Entra or Intune.
        </p>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        {id ? (
          <dl className="grid grid-cols-1 gap-x-4 gap-y-1 text-xs sm:grid-cols-2" data-testid="mdm-identity">
            <div><dt className="text-muted-foreground">Entra join</dt><dd>{JOIN[id.entraJoinType ?? 'unknown'] ?? id.entraJoinType}</dd></div>
            <div><dt className="text-muted-foreground">Entra device id</dt><dd className="font-mono break-all">{id.entraDeviceId ?? 'None reported'}</dd></div>
            <div><dt className="text-muted-foreground">MDM enrolment</dt><dd>{ENROLMENT[id.mdmEnrollmentState ?? 'unknown'] ?? id.mdmEnrollmentState}{id.mdmProvider ? ` (${id.mdmProvider})` : ''}</dd></div>
            <div><dt className="text-muted-foreground">MDM device id</dt><dd className="font-mono break-all">{id.mdmDeviceId ?? 'None reported'}</dd></div>
            <div className="sm:col-span-2" data-testid="mdm-identity-age" data-stale={id.stale ? 'yes' : 'no'}>
              <dt className="sr-only">Read</dt>
              <dd className="text-muted-foreground">
                Read {now !== null ? relativeAge(id.readAt, now) : formatDate(id.readAt)}
                {id.stale ? ` — stale: older than ${d.staleAfterDays.identity} days, so it may no longer be true` : ''}
              </dd>
            </div>
          </dl>
        ) : (
          <p className="text-xs text-muted-foreground">This device has not reported its Entra and MDM identity yet (it needs the Security settings check from agent 0.282).</p>
        )}

        {showMatch && cur && (
          <div className="space-y-2 border-t pt-2" data-testid="mdm-match">
            <p className="text-xs">{reasonText(cur.reason)}</p>
            {cur.match === 'exact' && cur.device && (
              <p className="text-xs" data-testid="mdm-match-device" data-stale={cur.device.stale ? 'yes' : 'no'}>
                {cur.device.hidden ? 'Matched to a mobile device (seeing it needs the View mobile devices permission).'
                  : cur.device.gone ? `Matched to ${cur.targetLabel ?? 'a mobile device'}, which is no longer in Rem0te.`
                    : <>Matched by {matchedByText(cur.matchedBy)} to <span className="font-medium">{cur.device.label}</span>: <DeviceAge c={cur.device} now={now} /></>}
              </p>
            )}
            {cur.movedFromEndpointId && <p className="text-xs text-muted-foreground">This match moved here from an archived device record (a reimage); that record keeps its history.</p>}
            {cur.match === 'ambiguous' && cur.review === 'pending' && d.canReview && (
              <ReviewAnswer endpointId={endpointId} linkId={cur.id} candidates={cur.candidates} computerName={computerName} />
            )}
            {cur.match === 'ambiguous' && cur.review === 'pending' && !d.canReview && (
              <p className="text-xs text-muted-foreground">A person with Edit devices and View mobile devices can review it.</p>
            )}
            <p className="text-xs text-muted-foreground">Checked {now !== null ? relativeAge(cur.evaluatedAt, now) : formatDate(cur.evaluatedAt)}.</p>
          </div>
        )}

        {showMatch && d.history.length > 0 && (
          <details className="text-xs" data-testid="mdm-history">
            <summary className="cursor-pointer text-muted-foreground">Earlier matches ({d.history.length})</summary>
            <ul className="mt-1 space-y-1">
              {d.history.map((h) => (
                <li key={h.id} className="flex flex-wrap items-center gap-2">
                  <StatusBadge tone="neutral" label={h.match === 'exact' ? 'Matched' : h.match === 'ambiguous' ? 'Needed review' : 'No match'} />
                  <span>{h.targetLabel ?? reasonText(h.reason)}</span>
                  <span className="text-muted-foreground">{formatDate(h.createdAt)}{h.endedAt ? ` until ${formatDate(h.endedAt)}` : ''}{h.endedReason ? ` (${ENDED[h.endedReason] ?? h.endedReason})` : ''}</span>
                </li>
              ))}
            </ul>
          </details>
        )}
      </CardContent>
    </Card>
  );
}
