'use client';

import Link from 'next/link';
import { useQuery } from '@tanstack/react-query';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { DeviceAge, reasonText, ReviewAnswer, type CandidateView } from '@/components/mobile/correlation-ui';
import { mdmCorrelationApi } from '@/lib/api-client';
import { usePermissions, CAP } from '@/lib/auth';
import { useNow } from '@/lib/client-hooks';

interface ReviewItem {
  id: string; endpoint: { id: string; name: string; hostname: string | null }; business: { id: string; name: string | null };
  reason: string; serial: string | null; competingEndpoints: number; createdAt: string; candidates: CandidateView[];
}

/**
 * Devices → Mobile devices, "Devices to match" (0.282, §289): computers
 * whose match to a mobile device is ambiguous, for a person to confirm one
 * candidate or dismiss them. Drawn only when there is something to review.
 * The list is the server's (GET /mdm-correlation/review: computers the caller
 * can see, in a customer whose mobile devices the caller can see); answering
 * needs Edit devices as well, and asks first.
 */
export function CorrelationReview() {
  const { can } = usePermissions();
  const allowed = can(CAP.MOBILE_VIEW) && can(CAP.COMPUTERS_VIEW);
  const canAnswer = can(CAP.COMPUTERS_EDIT);
  const now = useNow();
  const q = useQuery<{ items: ReviewItem[]; truncated: boolean }>({
    queryKey: ['mdm-correlation-review'],
    queryFn: () => mdmCorrelationApi.review().then((r) => r.data?.data),
    enabled: allowed,
    retry: false,
  });
  const items = q.data?.items ?? [];
  if (!allowed || items.length === 0) return null;
  return (
    <Card data-testid="mdm-review">
      <CardHeader className="pb-2">
        <CardTitle className="text-base">Devices to match ({items.length}{q.data?.truncated ? '+' : ''})</CardTitle>
        <p className="text-xs text-muted-foreground">
          Rem0te matches a managed device to its customer’s mobile device records by the Entra or MDM device id the device reported, then by serial number, never by name. These could not be decided alone.
        </p>
      </CardHeader>
      <CardContent className="p-0">
        <ul className="divide-y" aria-label="Devices to match">
          {items.map((it) => (
            <li key={it.id} className="space-y-1.5 p-3 text-xs" data-testid="mdm-review-item" data-reason={it.reason}>
              <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <Link href={`/endpoints/${it.endpoint.id}`} className="text-sm font-medium hover:underline break-all">{it.endpoint.hostname || it.endpoint.name}</Link>
                {it.business.name && <span className="text-muted-foreground">{it.business.name}</span>}
                {it.serial && <span className="text-muted-foreground">Serial <span className="font-mono">{it.serial}</span></span>}
              </div>
              <p>{reasonText(it.reason)}</p>
              <ul className="space-y-0.5">
                {it.candidates.map((c) => <li key={c.id}>{c.label} — <DeviceAge c={c} now={now} /></li>)}
              </ul>
              {canAnswer
                ? <ReviewAnswer endpointId={it.endpoint.id} linkId={it.id} candidates={it.candidates} computerName={it.endpoint.hostname || it.endpoint.name} />
                : <p className="text-muted-foreground">Answering needs the Edit devices permission.</p>}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
