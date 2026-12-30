'use client';

import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Copy } from 'lucide-react';
import { duplicatesApi, type DuplicateComputer, type DuplicateSuggestion } from '@/lib/api-client';
import { CAP, usePermissions } from '@/lib/auth';
import { useConfirm } from '@/components/providers/confirm-provider';
import { apiError } from '@/components/security-controls/shared';
import type { Tone } from '@/components/common/status-badge';
import { Button } from '@/components/ui/button';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';

/**
 * 0.283 (§290, dm.duplicate-detection): suggested duplicate computers. The
 * server decides what is suggested (one customer, the same serial by the
 * warranty rule, or from 0.291 the same Entra device id or MDM enrolment id
 * read on the device) and who may see it (both computers visible); this only shows
 * it and asks. Confirming retires the OLDER computer as replaced and links it
 * to the newer; dismissing keeps the suggestion dismissed for good. Neither
 * merges, moves or deletes anything, and both are recorded in the audit log.
 * Each control is drawn only for someone who may use it.
 */

export const DUPLICATE_STATE_LABEL: Record<DuplicateSuggestion['state'], string> = {
  open: 'Open', dismissed: 'Dismissed', confirmed: 'Confirmed', cleared: 'No longer matching',
};
/** What both computers report, in words (0.291, §297). */
export const DUPLICATE_BASIS_LABEL: Record<DuplicateSuggestion['basis'], string> = {
  serial: 'serial number', entra_device_id: 'Entra device ID', mdm_enrollment_id: 'MDM enrolment ID',
};

export const DUPLICATE_STATE_TONE: Record<DuplicateSuggestion['state'], Tone> = {
  open: 'warning', dismissed: 'neutral', confirmed: 'success', cleared: 'unknown',
};

function seen(c: DuplicateComputer) {
  return c.lastSeenAt ? `last seen ${formatDate(c.lastSeenAt)}` : 'never seen';
}

/** Confirm and dismiss, through the console's confirmation; both invalidate what they change. */
export function useDuplicateDecision() {
  const ask = useConfirm();
  const qc = useQueryClient();
  const { toast } = useToast();
  const done = () => {
    qc.invalidateQueries({ queryKey: ['device-duplicates'] });
    qc.invalidateQueries({ queryKey: ['endpoint-duplicates'] });
    qc.invalidateQueries({ queryKey: ['endpoint'] });
    qc.invalidateQueries({ queryKey: ['device-list'] });
  };
  const confirm = useMutation({
    mutationFn: (id: string) => duplicatesApi.confirm(id),
    onSuccess: () => { done(); toast({ title: 'Duplicate confirmed', description: 'The older device was retired as replaced and linked to the newer one.' }); },
    onError: (e) => { done(); toast({ title: 'Not confirmed', description: apiError(e).message, variant: 'destructive' }); },
  });
  const dismiss = useMutation({
    mutationFn: (id: string) => duplicatesApi.dismiss(id),
    onSuccess: () => { done(); toast({ title: 'Suggestion dismissed', description: 'These two devices will not be suggested again.' }); },
    onError: (e) => { done(); toast({ title: 'Not dismissed', description: apiError(e).message, variant: 'destructive' }); },
  });
  return {
    pending: confirm.isPending || dismiss.isPending,
    async askConfirm(s: DuplicateSuggestion) {
      const ok = await ask({
        title: 'Retire the older device as replaced?',
        description: `${s.older.name} (enrolled ${formatDate(s.older.createdAt)}) will be archived with the reason Replaced and linked to ${s.newer.name}, which stays as it is. Nothing is merged or deleted, and the older device's history stays with it. This is recorded in the audit log.`,
        confirmLabel: 'Retire as replaced',
        destructive: true,
      });
      if (ok) confirm.mutate(s.id);
    },
    async askDismiss(s: DuplicateSuggestion) {
      const ok = await ask({
        title: 'Dismiss this suggestion?',
        description: `${s.older.name} and ${s.newer.name} will not be suggested as duplicates again. Both devices stay as they are. This is recorded in the audit log.`,
        confirmLabel: 'Dismiss',
      });
      if (ok) dismiss.mutate(s.id);
    },
  };
}

export function DuplicateActions({ s }: { s: DuplicateSuggestion }) {
  const { can } = usePermissions();
  const d = useDuplicateDecision();
  if (s.state !== 'open') return null;
  const mayConfirm = can(CAP.COMPUTERS_REMOVE);
  const mayDismiss = can(CAP.COMPUTERS_EDIT);
  if (!mayConfirm && !mayDismiss) return null;
  return (
    <span className="inline-flex flex-wrap gap-2">
      {mayConfirm && (
        <Button type="button" size="sm" variant="outline" disabled={d.pending} onClick={() => void d.askConfirm(s)} data-testid="duplicate-confirm">
          Retire older as replaced…
        </Button>
      )}
      {mayDismiss && (
        <Button type="button" size="sm" variant="ghost" disabled={d.pending} onClick={() => void d.askDismiss(s)} data-testid="duplicate-dismiss">
          Not a duplicate
        </Button>
      )}
    </span>
  );
}

/**
 * The device page: "Possible duplicate of …" for each open suggestion, and
 * the replacement lineage (replaced by, replaces). Nothing is drawn when
 * there is none.
 */
export function DuplicateNotice({ endpointId }: { endpointId: string }) {
  const { data } = useQuery({
    queryKey: ['endpoint-duplicates', endpointId],
    queryFn: () => duplicatesApi.forEndpoint(endpointId).then((r) => r.data?.data),
    retry: false,
  });
  if (!data) return null;
  const { open, replacedBy, replaces, replacedByHidden } = data;
  if (!open.length && !replacedBy && !replaces.length && !replacedByHidden) return null;
  return (
    <div className="space-y-2" data-testid="device-duplicates">
      {open.map((s) => {
        const other = s.older.id === endpointId ? s.newer : s.older;
        const thisIsOlder = s.older.id === endpointId;
        return (
          <div key={s.id} role="status" className="rounded-md border border-status-warning-base bg-status-warning-soft p-3 text-sm" data-testid="duplicate-notice" data-suggestion={s.id}>
            <p className="flex flex-wrap items-center gap-2 font-medium">
              <Copy className="h-4 w-4 text-status-warning" aria-hidden="true" />
              <span>Possible duplicate of <Link className="underline" href={`/endpoints/${other.id}`}>{other.name}</Link></span>
            </p>
            <p className="mt-1 text-muted-foreground">
              Both report {DUPLICATE_BASIS_LABEL[s.basis]} <span className="font-mono">{s.matchKey}</span> in {s.business.name}.
              {s.reopenedAt ? ` Reopened ${formatDate(s.reopenedAt)}${s.reopenedBy ? ` by ${s.reopenedBy}` : ''}: the device retired as replaced was restored, so decide again.` : ''} {other.name} was enrolled {formatDate(other.createdAt)}, {seen(other)}.
              {' '}If this is the same machine re-installed, confirm it: the {thisIsOlder ? 'older one, this device,' : `older one, ${other.name},`} is retired as replaced and linked to the newer.
            </p>
            <div className="mt-2"><DuplicateActions s={s} /></div>
          </div>
        );
      })}
      {(replacedBy || replacedByHidden) && (
        <p className="rounded-md border p-3 text-sm" data-testid="duplicate-replaced-by">
          Replaced by{' '}
          {replacedBy ? <Link className="underline" href={`/endpoints/${replacedBy.id}`}>{replacedBy.name}</Link> : 'a device you cannot see'}.
          {' '}This device is retired and is not counted; its history stays here.
        </p>
      )}
      {replaces.length > 0 && (
        <p className="rounded-md border p-3 text-sm" data-testid="duplicate-replaces">
          Replaces{' '}
          {replaces.map((r, i) => (
            <span key={r.id}>{i > 0 ? ', ' : ''}<Link className="underline" href={`/endpoints/${r.id}`}>{r.name}</Link>{r.retiredAt ? ` (retired ${formatDate(r.retiredAt)})` : ''}</span>
          ))}.
        </p>
      )}
    </div>
  );
}
