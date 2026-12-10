'use client';

import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useAsks } from '@/lib/confirm-policy';
import { DEFAULT_POLICY_DAYS, REVIEW_EVERY_DAYS, type ExpiryDraft } from '@/lib/policy-expiry';

/**
 * How long a signed policy stands (0.188, §178). It expires after 90 days by
 * default; "Never expires" is an exception, never ticked by default, that
 * asks to confirm it is you and is reviewed every 90 days. Renewing is a new
 * policy or revision, approved as before.
 */
export function ExpiryChoice({ id, value, onChange, minDays = 1, noun = 'policy', revisions = false }: {
  id: string; value: ExpiryDraft; onChange: (v: ExpiryDraft) => void; minDays?: number; noun?: string; revisions?: boolean;
}) {
  const asks = useAsks('policy.neverexpire');
  return (
    <div className="space-y-2 max-w-xl" data-testid={`${id}-expiry`} role="group" aria-labelledby={`${id}-expiry-label`}>
      <p id={`${id}-expiry-label`} className="text-xs font-medium">Expiry</p>
      {!revisions && (
        <div className="flex items-center gap-2 text-xs">
          <Label htmlFor={`${id}-expiry-days`} className="text-xs">Expires after (days)</Label>
          <Input id={`${id}-expiry-days`} data-testid={`${id}-expiry-days`} type="number" min={minDays} max={DEFAULT_POLICY_DAYS} className="h-8 w-20" disabled={value.never}
            value={value.days} onChange={(e) => onChange({ ...value, days: Math.round(Number(e.target.value) || minDays) })} />
        </div>
      )}
      <p className="text-xs text-muted-foreground">
        {revisions
          ? `Each revision expires after ${DEFAULT_POLICY_DAYS} days and is renewed by a new revision a week before, approved as before.`
          : `The ${noun} stops at its expiry (at most ${DEFAULT_POLICY_DAYS} days). To keep it, create a new one before then; it is approved as before. Reminders go out 14, 3 and 1 days before.`}
      </p>
      <label className="flex items-start gap-2 text-xs">
        <input type="checkbox" className="mt-0.5" data-testid={`${id}-never-expires`} checked={value.never} onChange={(e) => onChange({ ...value, never: e.target.checked })} />
        <span>
          <span className="font-medium">Never expires (an exception)</span> — it stands until someone revokes it. The choice is recorded in the audit log and
          shown on the {noun}, and it is due for review every {REVIEW_EVERY_DAYS} days{asks ? '. You will be asked to confirm it is you' : ''}.
        </span>
      </label>
    </div>
  );
}
