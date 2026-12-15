'use client';

/**
 * Accept the risk of one vulnerability (0.143, sec.vuln-exceptions, §135;
 * docs/vulnerabilities.md). Opened only where the server said this person
 * may (canExcept), for a current exposure. The server decides everything
 * again: the scope, the evidence, the reason, the expiry (at most a year),
 * the KEV acknowledgement and whether to ask the person to confirm it is
 * them (vulnerability.exception).
 *
 * An accepted risk is never "not exposed": the device stays counted as
 * exposed and shows the exception beside it.
 */
import * as React from 'react';
import { useMutation } from '@tanstack/react-query';
import { vulnExceptionsApi } from '@/lib/api-client';
import { useAsks, confirmSentence } from '@/lib/confirm-policy';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { DEFAULT_EXPIRY_DAYS, EXPIRY_CHOICES, REASON_MAX, reasonOk, type ScopeKind } from '@/lib/security-exceptions';
import { SOURCE_LABEL, type VulnSource } from '@/lib/vulnerabilities';

export interface ExceptableExposure {
  endpointId: string;
  device: string;
  cve: string;
  source: VulnSource;
  /** What the server said of the CVE's KEV status now; listed or unknown needs the acknowledgement. */
  kev: 'listed' | 'not_listed' | 'unknown';
  /** The server's answer: this person reaches every device of the customer. */
  canWiden: boolean;
}

function apiMessage(e: unknown, fallback: string) {
  const d = (e as { response?: { data?: { message?: unknown } } })?.response?.data?.message;
  if (typeof d === 'string') return d;
  if (d && typeof d === 'object' && typeof (d as { message?: unknown }).message === 'string') return (d as { message: string }).message;
  return fallback;
}

export function VulnAcceptDialog({ exposure, groups, onClose, onDone }: {
  exposure: ExceptableExposure | null;
  /** The device's groups, for a group-wide exception. Offered only when canWiden. */
  groups?: { id: string; name: string }[];
  onClose: () => void;
  onDone: () => void;
}) {
  const asks = useAsks('vulnerability.exception');
  const [reason, setReason] = React.useState('');
  const [days, setDays] = React.useState(DEFAULT_EXPIRY_DAYS);
  const [scope, setScope] = React.useState<ScopeKind>('endpoint');
  const [groupId, setGroupId] = React.useState('');
  const [ack, setAck] = React.useState(false);
  // Cleared for each exposure opened (or new group list). 0.198.2: during
  // render, from the last values seen, not in an effect.
  const [seen, setSeen] = React.useState<{ exposure: ExceptableExposure | null; groups?: { id: string; name: string }[] }>({ exposure: null, groups: undefined });
  if (seen.exposure !== exposure || seen.groups !== groups) {
    setSeen({ exposure, groups });
    if (exposure) { setReason(''); setDays(DEFAULT_EXPIRY_DAYS); setScope('endpoint'); setGroupId(groups?.[0]?.id ?? ''); setAck(false); }
  }
  const needsAck = !!exposure && exposure.kev !== 'not_listed';
  const m = useMutation({
    mutationFn: () => vulnExceptionsApi.create({
      endpointId: exposure!.endpointId, cve: exposure!.cve, source: exposure!.source, scope, ...(scope === 'group' ? { groupId } : {}),
      reason: reason.trim(), expiresInDays: days, ...(needsAck ? { acknowledgeKev: ack } : {}),
    }),
    onSuccess: () => { m.reset(); onDone(); },
  });
  const close = () => { m.reset(); onClose(); };
  const len = reason.trim().length;
  const valid = reasonOk(reason) && (scope !== 'group' || !!groupId) && (!needsAck || ack);
  const scopes: [ScopeKind, string, string][] = [
    ['endpoint', 'This device only', 'Holds on this device while the same updates fix it.'],
    ...(exposure?.canWiden && groups?.length ? [['group', 'A device group', 'Holds on each member exposed to this CVE the same way.'] as [ScopeKind, string, string]] : []),
    ...(exposure?.canWiden ? [['customer', 'Every device of this customer', 'Holds on each device of the customer exposed to this CVE the same way.'] as [ScopeKind, string, string]] : []),
  ];
  return (
    <Dialog open={!!exposure} onOpenChange={(o) => { if (!o) close(); }}>
      <DialogContent className="max-w-[calc(100vw-2rem)] sm:max-w-lg" data-testid="vuln-accept-dialog">
        <DialogHeader>
          <DialogTitle>Accept this vulnerability&apos;s risk</DialogTitle>
          <DialogDescription className="break-words">{exposure?.cve} on {exposure?.device} ({exposure ? SOURCE_LABEL[exposure.source] : ''})</DialogDescription>
        </DialogHeader>
        <form className="space-y-3" onSubmit={(e) => { e.preventDefault(); if (valid && !m.isPending) m.mutate(); }}>
          <p className="text-xs text-muted-foreground">
            The device stays counted as exposed, and the exposure is shown as an accepted risk until the exception expires. It ends on its own
            when it expires, when the updates that fix it change or the device is no longer exposed, and, unless you acknowledge it below, when
            the CVE enters the CISA KEV catalogue. Recorded in the audit log; your reason is kept with the exception, not in the audit log. {confirmSentence(asks)}
          </p>
          {scopes.length > 1 && (
            <fieldset className="space-y-1">
              <legend className="text-xs font-medium">Applies to</legend>
              {scopes.map(([k, l, d]) => (
                <label key={k} className="flex items-start gap-2 text-sm">
                  <input type="radio" name="vuln-accept-scope" value={k} checked={scope === k} onChange={() => setScope(k)} className="mt-1" data-testid={`vuln-accept-scope-${k}`} />
                  <span>{l}<span className="block text-xs text-muted-foreground">{d}</span></span>
                </label>
              ))}
              {scope === 'group' && (
                <div className="space-y-1 pl-6">
                  <Label htmlFor="vuln-accept-group" className="text-xs">Group</Label>
                  <select id="vuln-accept-group" className="w-full rounded-md border bg-background p-2 text-sm" value={groupId} onChange={(e) => setGroupId(e.target.value)}>
                    {(groups ?? []).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                  </select>
                </div>
              )}
            </fieldset>
          )}
          <div className="space-y-1">
            <Label htmlFor="vuln-accept-reason" className="text-xs">Why this risk is acceptable (3–{REASON_MAX} characters)</Label>
            <Textarea id="vuln-accept-reason" maxLength={REASON_MAX} value={reason} onChange={(e) => setReason(e.target.value)} data-testid="vuln-accept-reason" />
            <p className="text-xs text-muted-foreground">{len}/{REASON_MAX}</p>
          </div>
          <div className="space-y-1">
            <Label htmlFor="vuln-accept-expiry" className="text-xs">Expires after</Label>
            <select id="vuln-accept-expiry" className="w-full rounded-md border bg-background p-2 text-sm" value={days} onChange={(e) => setDays(Number(e.target.value))} data-testid="vuln-accept-expiry">
              {EXPIRY_CHOICES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </div>
          {needsAck && (
            <label className="flex items-start gap-2 rounded-md border border-status-critical-base/40 bg-status-critical-soft p-2 text-sm" data-testid="vuln-accept-kev">
              <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} className="mt-1" />
              <span>
                {exposure?.kev === 'listed'
                  ? 'I understand this CVE is in the CISA Known Exploited Vulnerabilities catalogue: it is being exploited.'
                  : 'I understand that whether this CVE is being exploited cannot be told now (the CISA KEV feed is off or not current), and that it may be.'}
              </span>
            </label>
          )}
          {m.isError && <p className="text-sm text-destructive" role="alert" data-testid="vuln-accept-error">{apiMessage(m.error, 'The exception was refused.')}</p>}
          <DialogFooter className="gap-2">
            <Button type="button" variant="outline" onClick={close}>Cancel</Button>
            <Button type="submit" disabled={!valid || m.isPending} data-testid="vuln-accept-confirm">{m.isPending ? 'Accepting…' : 'Accept risk'}</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
