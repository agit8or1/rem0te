'use client';

/**
 * Accept the risk of a failing security control (0.124, sec.exceptions,
 * §117; docs/security-exceptions.md). Opened only where the server said this
 * person may (canConfigure / canExcept) and only for a control it marked
 * exceptable. The server decides everything again: the scope, the critical
 * controls it refuses, the reason, the expiry (at most a year) and whether
 * to ask the person to confirm it is them (security.exception).
 *
 * An exception never turns a finding into a pass: the finding keeps its
 * status and shows "Excepted until …" beside it.
 */
import * as React from 'react';
import { useMutation } from '@tanstack/react-query';
import { securityExceptionsApi } from '@/lib/api-client';
import { useAsks, confirmSentence } from '@/lib/confirm-policy';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { DEFAULT_EXPIRY_DAYS, EXPIRY_CHOICES, REASON_MAX, reasonOk, type ScopeKind } from '@/lib/security-exceptions';

export interface ExceptableFinding {
  /** The stored finding's id. */
  id: string;
  title: string;
  evidence: string;
  device: string;
}

function apiMessage(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  if (typeof d === 'string') return d;
  if (d && typeof d === 'object' && typeof (d as { message?: unknown }).message === 'string') return (d as { message: string }).message;
  return fallback;
}

export function AcceptRiskDialog({ finding, groups, canWiden, onClose, onDone }: {
  finding: ExceptableFinding | null;
  /** The device's groups, for a group-wide exception. Offered only when canWiden. */
  groups?: { id: string; name: string }[];
  /** The server's answer: this person reaches every device of the customer. */
  canWiden: boolean;
  onClose: () => void;
  onDone: () => void;
}) {
  const asks = useAsks('security.exception');
  const [reason, setReason] = React.useState('');
  const [days, setDays] = React.useState(DEFAULT_EXPIRY_DAYS);
  const [scope, setScope] = React.useState<ScopeKind>('endpoint');
  const [groupId, setGroupId] = React.useState('');
  // A new finding (or group list) starts the form again; adjusted during render
  // rather than in an effect (0.198.2).
  const [seen, setSeen] = React.useState<{ finding: ExceptableFinding | null; groups?: { id: string; name: string }[] } | null>(null);
  if (!seen || seen.finding !== finding || seen.groups !== groups) {
    setSeen({ finding, groups });
    if (finding) { setReason(''); setDays(DEFAULT_EXPIRY_DAYS); setScope('endpoint'); setGroupId(groups?.[0]?.id ?? ''); }
  }
  const m = useMutation({
    mutationFn: () => securityExceptionsApi.create({
      findingId: finding!.id, scope, ...(scope === 'group' ? { groupId } : {}), reason: reason.trim(), expiresInDays: days,
    }),
    onSuccess: () => { m.reset(); onDone(); },
  });
  const close = () => { m.reset(); onClose(); };
  const len = reason.trim().length;
  const valid = reasonOk(reason) && (scope !== 'group' || !!groupId);
  const scopes: [ScopeKind, string, string][] = [
    ['endpoint', 'This device only', 'Holds on this device while its evidence stays the same.'],
    ...(canWiden && groups?.length ? [['group', 'A device group', 'Holds on each member whose evidence is the same as this one.'] as [ScopeKind, string, string]] : []),
    ...(canWiden ? [['customer', 'Every device of this customer', 'Holds on each device of the customer whose evidence is the same as this one.'] as [ScopeKind, string, string]] : []),
  ];
  return (
    <Dialog open={!!finding} onOpenChange={(o) => { if (!o) close(); }}>
      <DialogContent className="max-w-[calc(100vw-2rem)] sm:max-w-lg" data-testid="accept-risk-dialog">
        <DialogHeader>
          <DialogTitle>Accept this risk</DialogTitle>
          <DialogDescription className="break-words">{finding?.title} on {finding?.device}</DialogDescription>
        </DialogHeader>
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (valid && !m.isPending) m.mutate(); }}>
          <p className="text-xs text-muted-foreground break-words">{finding?.evidence}</p>
          <p className="text-xs text-muted-foreground">
            The finding keeps its status (Fail) and is shown as excepted. It stops counting against the Security Posture score,
            and is never counted as passing. It ends on its own when it expires or when the evidence changes. Recorded in the audit
            log; your reason is kept with the exception, not in the audit log. {confirmSentence(asks)}
          </p>
          {scopes.length > 1 && (
            <fieldset className="space-y-1">
              <legend className="text-xs font-medium">Applies to</legend>
              {scopes.map(([k, l, d]) => (
                <label key={k} className="flex items-start gap-2 text-sm">
                  <input type="radio" name="accept-risk-scope" value={k} checked={scope === k} onChange={() => setScope(k)} className="mt-1" data-testid={`accept-risk-scope-${k}`} />
                  <span>{l}<span className="block text-xs text-muted-foreground">{d}</span></span>
                </label>
              ))}
              {scope === 'group' && (
                <div className="space-y-1 pl-6">
                  <Label htmlFor="accept-risk-group" className="text-xs">Group</Label>
                  <select id="accept-risk-group" className="w-full rounded-md border bg-background p-2 text-sm" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                    {(groups ?? []).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                  </select>
                </div>
              )}
            </fieldset>
          )}
          <div className="space-y-1">
            <Label htmlFor="accept-risk-reason" className="text-xs">Why this risk is acceptable (3–{REASON_MAX} characters)</Label>
            <Textarea id="accept-risk-reason" maxLength={REASON_MAX} value={reason} onChange={(e) => setReason(e.target.value)} data-testid="accept-risk-reason" />
            <p className="text-xs text-muted-foreground">{len}/{REASON_MAX}</p>
          </div>
          <div className="space-y-1">
            <Label htmlFor="accept-risk-expiry" className="text-xs">Expires after</Label>
            <select id="accept-risk-expiry" className="w-full rounded-md border bg-background p-2 text-sm" value={days} onChange={(e) => setDays(Number(e.target.value))} data-testid="accept-risk-expiry">
              {EXPIRY_CHOICES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </div>
          {m.isError && <p className="text-sm text-destructive" role="alert" data-testid="accept-risk-error">{apiMessage(m.error, 'The exception was refused.')}</p>}
          <DialogFooter className="gap-2">
            <Button type="button" variant="outline" onClick={close}>Cancel</Button>
            <Button type="submit" disabled={!valid || m.isPending} data-testid="accept-risk-confirm">{m.isPending ? 'Accepting…' : 'Accept risk'}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
