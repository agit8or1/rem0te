'use client';

import { useMutation, useQueryClient } from '@tanstack/react-query';
import { Button } from '@/components/ui/button';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { mdmCorrelationApi } from '@/lib/api-client';
import { relativeAge } from '@/lib/device-freshness';

/**
 * Shared pieces of the computer ↔ MDM device correlation (0.282, §289): the
 * match in a word, why, and a person's answer to an ambiguous match. The
 * server decides everything (GET /endpoints/:id/mdm-correlation and
 * /mdm-correlation/review); confirming or dismissing asks first
 * (useConfirm) and is recorded in the audit log. Nothing here changes a
 * device, an MDM or anything in Microsoft 365.
 */

export type MatchWord = 'exact' | 'ambiguous' | 'none';

export interface CandidateView {
  id: string | null; label?: string; hidden?: boolean; gone?: boolean;
  enrollmentState?: string; lastCheckInAt?: string | null; ageSeconds?: number | null; stale?: boolean;
}

export function MatchBadge({ match, review }: { match: MatchWord; review: string | null }) {
  const [tone, label]: [Tone, string] =
    match === 'exact' ? ['success', review === 'confirmed' ? 'Matched (confirmed)' : 'Matched']
      : match === 'ambiguous' ? ['warning', 'Needs review']
        : ['neutral', review === 'dismissed' ? 'No match (dismissed)' : 'No match'];
  return <StatusBadge tone={tone} label={label} data-match={match} />;
}

const REASON: Record<string, string> = {
  no_customer: 'The device is not in a customer, so it is not matched.',
  no_identifier: 'The device reported no usable serial number or identifier.',
  no_device: 'No mobile device record of this customer has this device’s identifiers or serial number.',
  several_devices: 'More than one mobile device record of this customer has this device’s identifier or serial number.',
  several_computers: 'Another device of this customer reports the same identifier or serial number (often a reimage whose old record is not archived yet).',
  identifier: 'Matched by an identifier the device reported (its Entra or MDM device id).',
  serial: 'Matched by serial number, within this customer.',
  confirmed: 'A person confirmed this match.',
  dismissed: 'A person dismissed the suggested matches.',
};
export const reasonText = (r: string) => REASON[r] ?? r;

const MATCHED_BY: Record<string, string> = {
  entra_device_id: 'Entra device id', mdm_device_id: 'MDM device id', serial: 'serial number', manual: 'a person',
};
export const matchedByText = (m: string | null) => (m ? MATCHED_BY[m] ?? m : '');

/** "checked in 3 days ago", with the stale label in words. */
export function DeviceAge({ c, now }: { c: CandidateView; now: number | null }) {
  if (c.hidden || c.gone || !c.id) return null;
  const when = c.lastCheckInAt && now !== null ? `checked in ${relativeAge(c.lastCheckInAt, now)}` : 'check-in time unknown';
  return (
    <span className="text-muted-foreground">
      {when}{c.stale ? '; stale (not current)' : ''}{c.enrollmentState && c.enrollmentState !== 'enrolled' ? `; ${c.enrollmentState.replace(/_/g, ' ')}` : ''}
    </span>
  );
}

/** Confirm one candidate, or dismiss them all. Asks first; refreshes both views after. */
export function ReviewAnswer({ endpointId, linkId, candidates, computerName }: { endpointId: string; linkId: string; candidates: CandidateView[]; computerName: string }) {
  const confirmAsk = useConfirm();
  const qc = useQueryClient();
  const done = () => {
    void qc.invalidateQueries({ queryKey: ['mdm-correlation', endpointId] });
    void qc.invalidateQueries({ queryKey: ['mdm-correlation-review'] });
  };
  const confirm = useMutation({ mutationFn: (id: string) => mdmCorrelationApi.confirm(endpointId, linkId, id), onSuccess: done });
  const dismiss = useMutation({ mutationFn: () => mdmCorrelationApi.dismiss(endpointId, linkId), onSuccess: done });
  const err = ((confirm.error ?? dismiss.error) as { response?: { data?: { message?: string } } } | null)?.response?.data?.message;
  const busy = confirm.isPending || dismiss.isPending;
  return (
    <div className="space-y-2" data-testid="mdm-review-answer">
      <ul className="space-y-1">
        {candidates.filter((c) => c.id && !c.hidden && !c.gone).map((c) => (
          <li key={c.id} className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-medium">{c.label}</span>
            <Button size="sm" variant="outline" className="h-7 px-2 text-xs" disabled={busy} data-testid="mdm-review-confirm"
              onClick={async () => {
                if (await confirmAsk({ title: `Confirm that ${computerName} is ${c.label}?`, description: 'Rem0te will link this device to that mobile device record until the records in question change. The answer is recorded in the audit log; nothing changes on either device.', confirmLabel: 'Confirm match' })) confirm.mutate(c.id!);
              }}>
              This is the device
            </Button>
          </li>
        ))}
      </ul>
      <Button size="sm" variant="ghost" className="h-7 px-2 text-xs" disabled={busy} data-testid="mdm-review-dismiss"
        onClick={async () => {
          if (await confirmAsk({ title: `Dismiss the suggested matches for ${computerName}?`, description: 'The device stays unmatched until the records in question change. The answer is recorded in the audit log.', confirmLabel: 'Dismiss' })) dismiss.mutate();
        }}>
        None of these
      </Button>
      {err && <p className="text-xs text-destructive" role="alert">{err}</p>}
    </div>
  );
}
