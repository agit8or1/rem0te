'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Loader2, RefreshCw, ShieldCheck, Undo2 } from 'lucide-react';
import Link from 'next/link';
import { appControlApi, endpointsApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { useAsks } from '@/lib/confirm-policy';
import { formatDate } from '@/lib/utils';
import {
  COLLECTION_LABEL, DONE_TARGET, MANAGED_LABEL, MODE_LABEL, OPEN_JOB, READINESS_LABEL, SUMMARY_LABEL, apiMessage, eventWhat, jobWords,
  type DeviceAppControl,
} from '@/lib/app-control';

/**
 * 0.269 (§272, sec.application-control): application control on one Windows
 * device. What the newest audit read says (who sets AppLocker here, each
 * collection's mode, the Application Identity service), how far the device is
 * from enforcement (audit period, events, a recorded review), its
 * would-have-been-blocked events with a way to turn one into an allow rule,
 * and the requests: apply the customer's rule set in audit mode, record the
 * review, enforce, or return to audit mode. Each request is an approved action
 * (windows.applocker.apply@1 / .enforce@1): two approvers sign it on the
 * approval signer, never in direct mode. The device refuses where an MDM, a
 * domain Group Policy or anything but Rem0te sets AppLocker. Nothing here
 * changes a device itself.
 *
 * Drawn only when the server offers it (a Windows device, and someone who
 * sees the Security & Compliance Center for it) or has a request to follow.
 */
export function AppControlCard({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const asksApply = useAsks('appcontrol.apply');
  const asksEnforce = useAsks('appcontrol.enforce');
  const asksRules = useAsks('appcontrol.rules');
  const [reason, setReason] = React.useState('');
  const [note, setNote] = React.useState('');
  const [enforceSet, setEnforceSet] = React.useState<Set<string>>(new Set(['Exe']));
  const key = ['endpoint-app-control', endpointId];
  const q = useQuery<DeviceAppControl>({ queryKey: key, queryFn: () => endpointsApi.appControl(endpointId).then((r) => r.data?.data), retry: false });
  const refresh = () => qc.invalidateQueries({ queryKey: key });
  const fail = (title: string) => (e: unknown) => toast({ title, description: apiMessage(e, 'The request failed.'), variant: 'destructive' });
  const requested = (title: string) => () => { setReason(''); refresh(); toast({ title, description: 'Two approvers sign it on the approval signer. The device applies it at its next check-in after that.' }); };
  const collect = useMutation({ mutationFn: () => endpointsApi.collectAppControlAudit(endpointId), onSuccess: () => { refresh(); toast({ title: 'Audit read requested', description: 'The device reads its AppLocker policy and events at its next check-in.' }); }, onError: fail('Not requested') });
  const apply = useMutation({ mutationFn: () => endpointsApi.applyAppControl(endpointId, { reason: reason.trim() }), onSuccess: requested('Apply requested'), onError: fail('Not requested') });
  const auditMode = useMutation({ mutationFn: () => endpointsApi.appControlAuditMode(endpointId, { reason: reason.trim() }), onSuccess: requested('Return to audit mode requested'), onError: fail('Not requested') });
  const enforce = useMutation({ mutationFn: (collections: string[]) => endpointsApi.enforceAppControl(endpointId, { collections, reason: reason.trim(), acknowledge: true }), onSuccess: requested('Enforcement requested'), onError: fail('Not requested') });
  const review = useMutation({ mutationFn: (sha: string) => endpointsApi.reviewAppControl(endpointId, { note: note.trim(), auditedSha256: sha }), onSuccess: () => { setNote(''); refresh(); toast({ title: 'Review recorded' }); }, onError: fail('Not recorded') });
  const fromEvent = useMutation({
    mutationFn: (b: { key: string; kind: 'publisher' | 'hash' }) => appControlApi.ruleFromEvent({ endpointId, ...b }),
    onSuccess: () => { refresh(); toast({ title: 'Allow rule added', description: 'It reaches this device with the next approved apply of the rule set.' }); },
    onError: fail('Not added'),
  });

  const d = q.data;
  if (!d || !d.offered) return null;
  const jobs = d.jobs ?? [];
  const busy = jobs.some((j) => OPEN_JOB.includes(j.jobStatus) && !DONE_TARGET.includes(j.status));
  const pending = apply.isPending || auditMode.isPending || enforce.isPending;
  const s = d.state!;
  const r = d.readiness!;
  const covered = (d.ruleSet?.collections ?? []);
  const enforceOrder = covered.filter((c) => enforceSet.has(c));
  const reasonOk = reason.trim().length >= 3;

  const askApply = async () => {
    const ok = await confirmAsk({
      title: 'Apply application control in audit mode?',
      description: [...(d.action?.apply.warnings ?? []), `Two approvers sign it before it runs.${asksApply ? ' You will be asked to confirm it is you.' : ''}`].join(' '),
      confirmLabel: 'Ask for approval',
    });
    if (ok) apply.mutate();
  };
  const askAuditMode = async () => {
    const ok = await confirmAsk({
      title: 'Return this device to audit mode?',
      description: `Every collection Rem0te enforces here goes back to audit only: nothing is blocked, and what would have been is logged. Two approvers sign it before it runs.${asksApply ? ' You will be asked to confirm it is you.' : ''}`,
      confirmLabel: 'Ask for approval',
    });
    if (ok) auditMode.mutate();
  };
  const askEnforce = async () => {
    const names = enforceOrder.map((c) => COLLECTION_LABEL[c] ?? c).join(', ');
    const ok = await confirmAsk({
      title: 'Enforce application control on this device?',
      description: [d.action?.enforce.destructive ?? '', `Collections: ${names}.`, ...(d.action?.enforce.warnings ?? []).slice(1), `Two approvers sign it before it runs.${asksEnforce ? ' You will be asked to confirm it is you.' : ''}`].join(' '),
      confirmLabel: 'Ask for approval',
      destructive: true,
    });
    if (ok) enforce.mutate(enforceOrder);
  };
  const askRule = async (eventKey: string, kind: 'publisher' | 'hash', what: string) => {
    const ok = await confirmAsk({
      title: `Allow ${what}?`,
      description: `${kind === 'publisher' ? 'A publisher rule allows this product and program from this signer, from this version up.' : 'A hash rule allows exactly this file, and nothing else.'} It is added to the customer's rule set and reaches a device only with the next approved apply.${asksRules ? ' You will be asked to confirm it is you.' : ''}`,
      confirmLabel: 'Add the rule',
    });
    if (ok) fromEvent.mutate({ key: eventKey, kind });
  };

  return (
    <Card data-testid="app-control">
      <CardHeader className="pb-3">
        <CardTitle className="flex items-center gap-2 text-sm"><ShieldCheck className="h-4 w-4" aria-hidden="true" />Application control</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        {!s.read && <p className="text-muted-foreground" data-testid="app-control-unread">Not read yet: no application-control audit has been collected from this device, so who sets AppLocker here is unknown (never assumed compliant).</p>}
        <div className="space-y-1" data-testid="app-control-state" data-managed={s.managedBy} data-summary={s.summary}>
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge tone={SUMMARY_LABEL[s.summary].tone} label={`Now: ${SUMMARY_LABEL[s.summary].label}`} />
            <StatusBadge tone={MANAGED_LABEL[s.managedBy].tone} label={MANAGED_LABEL[s.managedBy].label} />
            {d.readAt && <span className="text-muted-foreground">read {formatDate(d.readAt)}{d.stale ? ' (stale: older than two days)' : ''}</span>}
          </div>
          <p className="text-muted-foreground">{s.managedWords}</p>
          {s.read && (
            <ul className="space-y-0.5" aria-label="AppLocker rule collections as read">
              {s.collections.map((c) => <li key={c.type}>{COLLECTION_LABEL[c.type] ?? c.type}: {MODE_LABEL[c.mode]}{c.rules ? `, ${c.rules} rule${c.rules === 1 ? '' : 's'}` : ''}</li>)}
              <li>Application Identity service: {s.service.status ?? 'unknown'}{s.service.startType ? ` (${s.service.startType})` : ''}</li>
            </ul>
          )}
        </div>

        <div className="space-y-1" data-testid="app-control-readiness" data-state={r.state}>
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-medium">Enforcement:</span>
            <StatusBadge tone={READINESS_LABEL[r.state].tone} label={READINESS_LABEL[r.state].label} />
            {d.wouldBlock && <span className="text-muted-foreground">{d.wouldBlock.events} would-have-been-blocked run{d.wouldBlock.events === 1 ? '' : 's'} of {d.wouldBlock.groups} file{d.wouldBlock.groups === 1 ? '' : 's'} in the last 30 days</span>}
          </div>
          <p>{r.words}</p>
          {d.ruleSet && !d.ruleSet.present && d.canConfigure && <p><Link className="underline" href={`/security/compliance/application-control?customerId=${encodeURIComponent(d.customerId ?? '')}`}>Create the customer&apos;s rule set</Link> first.</p>}
        </div>

        {d.events && (
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">Would have been blocked</span>
              <Button size="sm" variant="outline" disabled={collect.isPending} onClick={() => collect.mutate()} data-testid="app-control-collect">
                {collect.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <RefreshCw className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />}
                Collect audit
              </Button>
            </div>
            {d.events.length === 0 && <p className="text-muted-foreground">{s.read ? 'Nothing in the newest read.' : 'Collect the audit to see them.'}</p>}
            {d.events.length > 0 && (
              <ul className="space-y-1" aria-label="Would-have-been-blocked events" data-testid="app-control-events">
                {d.events.slice(0, 20).map((e) => (
                  <li key={e.key} className="rounded-md border p-2" data-testid="app-control-event" data-kind={e.kind}>
                    <div className="flex flex-wrap items-center gap-2">
                      <StatusBadge tone={e.kind === 'blocked' ? 'critical' : 'warning'} label={e.kind === 'blocked' ? 'Blocked' : 'Would have been blocked'} />
                      <span className="font-medium">{eventWhat(e)}</span>
                      <span className="text-muted-foreground">{e.count}× · {COLLECTION_LABEL[e.collection ?? ''] ?? e.collection ?? 'unknown collection'}{e.lastAt ? ` · last ${formatDate(e.lastAt)}` : ''}</span>
                    </div>
                    {e.filePath && <p className="break-all text-muted-foreground">{e.filePath}</p>}
                    {e.publisher && <p className="break-all text-muted-foreground">Signed by {e.publisher}</p>}
                    {e.coveredBy && <p>An allow rule for it is in the rule set; it applies here with the next approved apply.</p>}
                    {!e.coveredBy && d.canConfigure && e.canBecome.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-2">
                        {e.canBecome.includes('publisher') && <Button size="sm" variant="outline" disabled={fromEvent.isPending} onClick={() => askRule(e.key, 'publisher', eventWhat(e))} data-testid="app-control-allow-publisher">Allow by publisher…</Button>}
                        {e.canBecome.includes('hash') && <Button size="sm" variant="outline" disabled={fromEvent.isPending} onClick={() => askRule(e.key, 'hash', eventWhat(e))} data-testid="app-control-allow-hash">Allow this file (hash)…</Button>}
                      </div>
                    )}
                  </li>
                ))}
              </ul>
            )}
            {d.eventsCapped && <p className="text-muted-foreground">The device has more events than one read returns; the most frequent are shown.</p>}
          </div>
        )}

        {d.canConfigure && r.state === 'needs_review' && d.events && d.ruleSet?.sha256 && (
          <div className="space-y-2 rounded-md border p-2" data-testid="app-control-review">
            <Label htmlFor={`app-control-note-${endpointId}`}>Review of the would-have-been-blocked events (recorded with your name)</Label>
            <Input id={`app-control-note-${endpointId}`} value={note} onChange={(e) => setNote(e.target.value)} maxLength={1000} data-testid="app-control-review-note" />
            <Button size="sm" variant="outline" disabled={review.isPending || note.trim().length < 3} onClick={() => review.mutate(d.ruleSet!.sha256!)} data-testid="app-control-review-record">
              {review.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
              Record the review
            </Button>
          </div>
        )}

        {(d.apply?.offered || d.enforce?.offered) && (
          <div className="space-y-2 rounded-md border p-2" data-testid="app-control-form">
            {d.apply?.offered && !d.apply.possible && <p className="text-muted-foreground" data-testid="app-control-blocked"><span className="font-medium text-foreground">Apply:</span> {d.apply.reason}{d.apply.fix ? ` What to do: ${d.apply.fix}` : ''}</p>}
            {d.apply?.possible && !busy && (
              <>
                <div className="space-y-1">
                  <Label htmlFor={`app-control-reason-${endpointId}`}>Reason (the approvers see it)</Label>
                  <Input id={`app-control-reason-${endpointId}`} value={reason} onChange={(e) => setReason(e.target.value)} maxLength={500} data-testid="app-control-reason" />
                </div>
                <div className="flex flex-wrap gap-2">
                  {d.ruleSet?.sha256 && !d.rollback && (r.state === 'not_applied' || r.state === 'outdated') && (
                    <Button size="sm" variant="outline" disabled={pending || !reasonOk} onClick={askApply} data-testid="app-control-apply">
                      {apply.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                      Apply in audit mode…
                    </Button>
                  )}
                  {d.rollback && (
                    <Button size="sm" variant="outline" disabled={pending || !reasonOk} onClick={askAuditMode} data-testid="app-control-audit-mode">
                      {auditMode.isPending ? <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" /> : <Undo2 className="mr-1.5 h-3.5 w-3.5" aria-hidden="true" />}
                      Return to audit mode…
                    </Button>
                  )}
                </div>
                {d.enforce?.possible && (r.state === 'ready' || r.state === 'enforced') && (
                  <fieldset className="space-y-1" data-testid="app-control-enforce-form">
                    <legend className="font-medium">Enforce these collections</legend>
                    {covered.map((c) => (
                      <label key={c} className="flex min-h-6 items-center gap-2">
                        <input type="checkbox" checked={enforceSet.has(c)} data-testid={`app-control-enforce-${c}`}
                          onChange={(e) => setEnforceSet((x) => { const n = new Set(x); if (e.target.checked) n.add(c); else n.delete(c); return n; })} />
                        {COLLECTION_LABEL[c] ?? c}
                      </label>
                    ))}
                    <Button size="sm" variant="destructive" disabled={pending || !reasonOk || enforceOrder.length === 0} onClick={askEnforce} data-testid="app-control-enforce">
                      {enforce.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                      Enforce…
                    </Button>
                  </fieldset>
                )}
                {d.enforce?.offered && !d.enforce.possible && <p className="text-muted-foreground"><span className="font-medium text-foreground">Enforce:</span> {d.enforce.reason}</p>}
              </>
            )}
          </div>
        )}

        {jobs.slice(0, 5).map((j) => {
          const w = jobWords(j);
          return (
            <div key={j.jobId} className="space-y-0.5 rounded-md border p-2" data-testid="app-control-job" data-status={j.status} data-outcome={j.outcome ?? ''} data-action={j.action}>
              <div className="flex flex-wrap items-center gap-2">
                <StatusBadge tone={w.tone} label={w.label} />
                <span>{j.action === 'enforce' ? 'Enforce' : 'Apply (audit only)'}</span>
                <span className="text-muted-foreground">{formatDate(j.at)}</span>
              </div>
              <p>{w.text}</p>
              {j.status === 'UNKNOWN' && !j.reconciledAt && <p className="text-muted-foreground">Check the device, then record what you found on the Actions tab (Reconcile).</p>}
            </div>
          );
        })}
        {d.unproven && <p className="text-muted-foreground">{d.unproven}</p>}
      </CardContent>
    </Card>
  );
}
