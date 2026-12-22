'use client';

/**
 * One remediation rule (0.266, §269): what it does, where, its limits, its
 * standing on the approval signer, every attempt, and the two changes that
 * are made here: dry run ↔ live (live only once approved, with a fresh
 * sign-in) and revoke (one-way). Approval is on the signer's own page.
 */
import { useState } from 'react';
import Link from 'next/link';
import { useParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ExternalLink, Loader2, ShieldOff } from 'lucide-react';
import { remediationApi } from '@/lib/api-client';
import { formatDate } from '@/lib/utils';
import { useAsks } from '@/lib/confirm-policy';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { apiMessage } from '@/components/automation/schedule-ui';
import { AttemptsTable, RuleBadges, type AttemptRow } from '@/components/automation/remediation-ui';

interface Detail {
  id: string; name: string; businessId: string; businessName: string; status: string; mode: string; direct: boolean; risk: 'low' | 'high';
  trigger: string; task: string; scope: string; limits: string; expiresAt: string; createdAt: string; approvalUrl: string; mayManage: boolean;
  digest: string; approvals: { name: string; role: string; at: string }[]; revokedAt: string | null; revokeReason: string | null; enabledForBusiness: boolean;
  signer: { reachable: boolean; status: string | null; signedPlans: number | null; refusals: { at: string; code: string; message: string }[] };
  attempts: AttemptRow[]; attemptsHidden: number;
}

export default function RemediationRulePage() {
  const { id } = useParams<{ id: string }>();
  const { toast } = useToast();
  const qc = useQueryClient();
  const askChange = useAsks('automation.policy');
  const [why, setWhy] = useState('');
  const [revoking, setRevoking] = useState(false);
  const { data: d, isLoading, error } = useQuery({
    queryKey: ['remediation-rule', id],
    queryFn: () => remediationApi.get(id).then((r) => r.data.data as Detail),
    retry: false,
    refetchInterval: 15_000,
  });
  const done = (title: string) => () => { toast({ title }); setRevoking(false); setWhy(''); qc.invalidateQueries({ queryKey: ['remediation-rule', id] }); qc.invalidateQueries({ queryKey: ['remediation-rules'] }); };
  const fail = (e: unknown) => toast({ title: 'Refused', description: apiMessage(e, 'The request was refused.'), variant: 'destructive' });
  const mode = useMutation({ mutationFn: (m: 'dry_run' | 'live') => remediationApi.mode(id, m), onSuccess: done('Mode changed'), onError: fail });
  const revoke = useMutation({ mutationFn: () => remediationApi.revoke(id, why.trim()), onSuccess: done('Revoked'), onError: fail });

  if (isLoading) return <div className="p-6 text-sm text-muted-foreground">Loading…</div>;
  if (error || !d) return <div className="p-6 text-sm text-destructive" data-testid="remediation-rule-error">{apiMessage(error, 'Could not load this rule.')} <Link className="underline" href="/automation/remediation">All remediation rules</Link></div>;
  const live = d.status === 'ACTIVE' || d.status === 'AWAITING_APPROVAL';
  return (
    <div className="max-w-5xl space-y-4 p-4 sm:p-6" data-testid="remediation-rule" data-rule-id={d.id}>
      <PageHeader title={d.name} description={`${d.trigger}: ${d.task}`}>
        <RuleBadges status={d.status} mode={d.mode} />
      </PageHeader>
      <p className="text-sm"><Link className="text-primary hover:underline" href="/automation/remediation">All remediation rules</Link></p>
      {!d.enabledForBusiness && live && <p className="rounded-md border p-3 text-sm" data-testid="remediation-business-off">Automatic remediation is off for {d.businessName}: this rule does nothing, not even a dry run, until it is turned on from the rules list.</p>}
      {d.status === 'AWAITING_APPROVAL' && (
        <p className="rounded-md border border-status-pending-base/40 bg-status-pending-soft p-3 text-sm" data-testid="remediation-awaiting">
          Waiting for {d.risk === 'low' ? 'one approver' : 'two approvers'} on the approval signer. Until then it can only be a dry run.{' '}
          <a className="inline-flex items-center text-primary hover:underline" href={d.approvalUrl} target="_blank" rel="noopener noreferrer">Open the approval page<ExternalLink className="ml-1 h-3 w-3" aria-hidden /></a>
        </p>
      )}
      {d.status === 'REVOKED' && <p className="rounded-md border border-destructive/50 p-3 text-sm">Revoked {d.revokedAt ? formatDate(d.revokedAt) : ''}{d.revokeReason ? `: ${d.revokeReason}` : ''}. Nothing more is signed under it.</p>}
      <Card>
        <CardHeader><CardTitle className="text-base">The rule</CardTitle></CardHeader>
        <CardContent className="space-y-1 text-sm">
          <p><span className="text-muted-foreground">Customer:</span> {d.businessName}</p>
          <p><span className="text-muted-foreground">When:</span> {d.trigger}</p>
          <p><span className="text-muted-foreground">Does:</span> {d.task}</p>
          <p><span className="text-muted-foreground">Where:</span> {d.scope}</p>
          <p><span className="text-muted-foreground">Limits:</span> {d.limits}</p>
          <p><span className="text-muted-foreground">Approval:</span> {d.direct ? 'direct mode on the approval signer (no approvers)' : `${d.risk} risk, ${d.risk === 'low' ? 'one approver' : 'two approvers'}`}{d.approvals.length ? ` — approved by ${d.approvals.map((a) => a.name).join(', ')}` : ''}</p>
          <p><span className="text-muted-foreground">Expires:</span> {formatDate(d.expiresAt)}; make a new rule before then to keep it.</p>
          <p className="text-xs text-muted-foreground [overflow-wrap:anywhere]">Digest <code className="break-all">{d.digest}</code>{d.signer.reachable ? ` · the approval signer has signed ${d.signer.signedPlans ?? 0} plan(s) under it` : ' · the approval signer is not answering'}</p>
          {d.signer.refusals.length > 0 && (
            <div className="text-xs" data-testid="remediation-signer-refusals">
              <p className="text-muted-foreground">The approval signer&apos;s latest refusals under this rule:</p>
              <ul className="list-disc pl-5">{d.signer.refusals.slice(-5).map((f, i) => <li key={i}>{formatDate(f.at)} — {f.code.replace(/_/g, ' ')}: {f.message}</li>)}</ul>
            </div>
          )}
          {d.mayManage && live && (
            <div className="flex flex-wrap gap-2 pt-2">
              {d.mode === 'dry_run' && d.status === 'ACTIVE' && <Button size="sm" disabled={mode.isPending} onClick={() => mode.mutate('live')} data-testid="remediation-go-live">Go live{askChange ? ' (confirm it is you)' : ''}</Button>}
              {d.mode === 'live' && <Button size="sm" variant="outline" disabled={mode.isPending} onClick={() => mode.mutate('dry_run')} data-testid="remediation-dry-run">Back to a dry run</Button>}
              <Button size="sm" variant="destructive" onClick={() => setRevoking(true)} data-testid="remediation-revoke"><ShieldOff className="h-4 w-4 mr-1" />Revoke</Button>
            </div>
          )}
          {revoking && (
            <div className="space-y-2 rounded-md border p-3">
              <Label htmlFor="rem-why" className="text-xs">Why revoke it? This is one-way: nothing more is ever signed under it.</Label>
              <Input id="rem-why" value={why} maxLength={300} onChange={(e) => setWhy(e.target.value)} />
              <div className="flex gap-2">
                <Button size="sm" variant="destructive" disabled={why.trim().length < 3 || revoke.isPending} onClick={() => revoke.mutate()} data-testid="remediation-revoke-confirm">{revoke.isPending && <Loader2 className="h-4 w-4 mr-1 animate-spin" />}Revoke</Button>
                <Button size="sm" variant="outline" onClick={() => setRevoking(false)}>Cancel</Button>
              </div>
            </div>
          )}
        </CardContent>
      </Card>
      <Card>
        <CardHeader><CardTitle className="text-base">Attempts</CardTitle></CardHeader>
        <CardContent>
          {d.attempts.length === 0 ? <p className="text-sm text-muted-foreground" data-testid="remediation-no-attempts">Nothing yet. An attempt is recorded when an alert this rule matches opens on a device it covers.</p> : <AttemptsTable rows={d.attempts} showComputer />}
          {d.attemptsHidden > 0 && <p className="mt-1 text-xs text-muted-foreground">{d.attemptsHidden} more on devices you cannot see.</p>}
        </CardContent>
      </Card>
    </div>
  );
}
