'use client';

/**
 * A customer's third-party update policy, approved once on the approval
 * signer (0.317, §328, pm.third-party-signed-policy).
 *
 * ThirdPartySignedPolicyCard shows the policy the signer holds (its status,
 * applications, rings, days and window), what a new revision would carry,
 * and proposes or revokes one. Two people approve it on the signer's own
 * page; in direct mode the signer activates it at once, as it does a Windows
 * patch policy. CuratedFeedCard (Platform Admins only) shows the curated
 * version feed as the update repository publishes it and as the signer
 * verified it, and offers a proposal of the next one to hand to the release
 * owner, who publishes it on the release machine. Nothing here approves,
 * signs or publishes; with no approval signer configured neither card is drawn.
 */

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { thirdPartyApi, type TpCuratedFeedStatus, type TpSignedPolicyView } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { PATCHING_REASON_BOUNDS } from '@/lib/reason-field';

const STATUS_TONE: Record<string, Tone> = { AWAITING_APPROVAL: 'pending', ACTIVE: 'success', REJECTED: 'critical', REVOKED: 'neutral', EXPIRED: 'neutral' };
const STATUS_LABEL: Record<string, string> = { AWAITING_APPROVAL: 'Awaiting approval', ACTIVE: 'Active', REJECTED: 'Rejected', REVOKED: 'Revoked', EXPIRED: 'Expired' };
const EXPIRY_DAYS = [30, 60, 90];
const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

function Rings({ rings, ringDays }: { rings: string[][]; ringDays: number | null }) {
  return (
    <ul className="space-y-0.5">
      {rings.map((r, i) => (
        <li key={i}>Ring {i}: {r.join(', ')}{i > 0 && ringDays ? <span className="text-muted-foreground"> ({i * ringDays} more day{i * ringDays === 1 ? '' : 's'})</span> : null}</li>
      ))}
    </ul>
  );
}

function Apps({ apps }: { apps: { id: string; afterDays: number }[] }) {
  return <span>{apps.map((a) => `${a.id} (${a.afterDays ? `${a.afterDays} day${a.afterDays === 1 ? '' : 's'}` : 'at once'})`).join(', ')}</span>;
}

export function ThirdPartySignedPolicyCard({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [reason, setReason] = useState('');
  const [days, setDays] = useState(30);
  const { data: v, isLoading, error } = useQuery({
    queryKey: ['third-party-signed-policy', businessId],
    queryFn: () => thirdPartyApi.signedPolicy(businessId).then((r) => (r.data as { data: TpSignedPolicyView }).data),
  });
  const done = () => { void qc.invalidateQueries({ queryKey: ['third-party-signed-policy', businessId] }); void qc.invalidateQueries({ queryKey: ['third-party-customer', businessId] }); };
  const propose = useMutation({
    mutationFn: () => thirdPartyApi.proposeSignedPolicy({ businessId, revision: v?.current?.revision ?? 0, expiresInDays: days, reason: reason.trim() }),
    onSuccess: (r) => {
      const d = (r.data as { data: { status: string; direct: boolean } }).data;
      toast({ title: 'Proposed to the approval signer', description: d.direct ? 'This customer is in direct mode: the signer activated it at once, as it does a Windows patch policy.' : 'Two people other than you approve it on the approval signer\'s page.' });
      setReason(''); done();
    },
    onError: (e) => toast({ title: 'Not proposed', description: apiMessage(e, 'The proposal was refused.'), variant: 'destructive' }),
  });
  const revoke = useMutation({
    mutationFn: (why: string) => thirdPartyApi.revokeSignedPolicy({ businessId, reason: why }),
    onSuccess: () => { toast({ title: 'Revoked', description: 'The approval signer signs nothing more under it. Automatic updates wait for their approvers again.' }); done(); },
    onError: (e) => toast({ title: 'Not revoked', description: apiMessage(e, 'The revocation was refused.'), variant: 'destructive' }),
  });

  if (isLoading) return null;
  if (error || !v) return <Card><CardContent className="p-4 text-sm text-muted-foreground">The third-party update policy could not be read: {apiMessage(error, 'no answer')}.</CardContent></Card>;
  if (!v.signer) return null;
  const cur = v.current;
  const live = cur && !cur.revokedAt && cur.status !== 'REVOKED' && cur.status !== 'REJECTED' && cur.status !== 'EXPIRED' ? cur : null;
  return (
    <Card data-testid="tp-signed-policy">
      <CardHeader className="pb-2"><CardTitle className="text-base">Third-party update policy on the approval signer</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          Approved once by two people on the approval signer, after which the signer itself signs each automatic update inside it. The version and installer hash of every update come from the curated version feed the release owner signs into the update repository, which the signer verifies itself; the portal cannot choose them. With no verified feed, or anything the signer refuses, updates wait for their approvers as before. Each device refuses a version older than the one it has.
        </p>
        {cur ? (
          <div className="space-y-1" data-testid="tp-signed-policy-current">
            <p className="flex flex-wrap items-center gap-2">
              <StatusBadge tone={STATUS_TONE[cur.status] ?? 'unknown'} label={STATUS_LABEL[cur.status] ?? cur.status} />
              <span>Revision {cur.revision}{cur.direct ? ' (active in direct mode, as a Windows patch policy)' : ''}</span>
              {cur.expiresAt && <span className="text-muted-foreground">expires {formatDate(cur.expiresAt)}</span>}
              {cur.approvalUrl && <a className="underline" href={cur.approvalUrl} target="_blank" rel="noopener noreferrer">Open on the approval signer</a>}
            </p>
            <p>Applications: <Apps apps={cur.apps} /></p>
            <Rings rings={cur.rings} ringDays={cur.ringDays} />
            {cur.window && <p>Window: {cur.window}</p>}
            {cur.revokedAt && <p className="text-muted-foreground">Revoked {formatDate(cur.revokedAt)}: {cur.revokeReason}</p>}
            {cur.message && <p className="text-muted-foreground">{cur.message}</p>}
            {cur.checkedAt && <p className="text-xs text-muted-foreground">Status as the signer last answered, {formatDate(cur.checkedAt)}.</p>}
          </div>
        ) : <p>No policy has been proposed for this customer.</p>}
        {v.feed && (
          <p data-testid="tp-signed-policy-feed">
            Curated version feed on the signer:{' '}
            {!v.feed.pinnedRoot ? 'the signer\'s operator has not pinned the update repository\'s root, so no feed is accepted.'
              : v.feed.usable ? `sequence ${v.feed.sequence}, verified, expires ${v.feed.expiresAt ? formatDate(v.feed.expiresAt) : 'unknown'}.`
                : 'none usable (not published, expired, or its metadata has not been verified recently). Updates wait for their approvers.'}
            {v.feed.lastRefusal && <span className="text-muted-foreground"> Last refusal: {v.feed.lastRefusal.code}.</span>}
          </p>
        )}
        {v.mayPropose ? (
          <div className="space-y-2 border-t pt-3">
            {v.draft ? (
              <div className="space-y-1" data-testid="tp-signed-policy-draft">
                <p className="font-medium">A new revision would carry</p>
                <p>Applications: <Apps apps={v.draft.apps} /></p>
                <Rings rings={v.draft.rings} ringDays={v.draft.ringDays} />
                <p>Window: {v.draft.window}</p>
                <p className="text-xs text-muted-foreground">From the setting above (applications set to automatic, their days and window) and the Windows devices running a signed agent, by patch policy ring. Proposing it revokes the current revision.</p>
              </div>
            ) : <p data-testid="tp-signed-policy-problem">Nothing can be proposed now: {v.draftProblem?.message}</p>}
            {v.draft && (
              <div className="grid gap-2 md:grid-cols-3">
                <div>
                  <Label htmlFor="tp-sp-days" className="text-xs">Expires after</Label>
                  <select id="tp-sp-days" className={selectClass} value={days} onChange={(e) => setDays(Number(e.target.value))}>
                    {EXPIRY_DAYS.map((d) => <option key={d} value={d}>{d} days</option>)}
                  </select>
                </div>
                <div className="md:col-span-2">
                  <Label htmlFor="tp-sp-reason" className="text-xs">Reason</Label>
                  <Textarea id="tp-sp-reason" value={reason} onChange={(e) => setReason(e.target.value)} rows={2} maxLength={300} />
                </div>
              </div>
            )}
            <div className="flex flex-wrap gap-2">
              {v.draft && <Button size="sm" disabled={reason.trim().length < 3 || propose.isPending} onClick={() => propose.mutate()}>Propose to the approval signer</Button>}
              {live && (
                <Button size="sm" variant="outline" disabled={revoke.isPending} onClick={async () => {
                  const why = await confirmAsk({ title: 'Revoke the third-party update policy?', description: 'The approval signer signs nothing more under it, and it cannot be undone: a new revision has to be approved again.', confirmLabel: 'Revoke', destructive: true, reason: { label: 'Why revoke it?', ...PATCHING_REASON_BOUNDS } });
                  if (why !== null) revoke.mutate(why);
                }}>Revoke</Button>
              )}
            </div>
          </div>
        ) : <p className="text-muted-foreground">{v.refusal}</p>}
        {v.history.length > 1 && (
          <details>
            <summary className="cursor-pointer text-xs text-muted-foreground">Earlier revisions</summary>
            <ul className="mt-1 space-y-0.5 text-xs">
              {v.history.slice(1).map((h) => <li key={h.id}>Revision {h.revision}: {STATUS_LABEL[h.status] ?? h.status}{h.revokeReason ? ` — ${h.revokeReason}` : ''}, proposed {formatDate(h.createdAt)}</li>)}
            </ul>
          </details>
        )}
      </CardContent>
    </Card>
  );
}

/** Platform Admins: the curated version feed, and a proposal of the next one for the release owner. */
export function CuratedFeedCard() {
  const { toast } = useToast();
  const { data: v, isLoading, error } = useQuery({
    queryKey: ['curated-feed'],
    queryFn: () => thirdPartyApi.curatedFeed().then((r) => (r.data as { data: TpCuratedFeedStatus }).data),
  });
  const proposal = useMutation({
    mutationFn: () => thirdPartyApi.curatedFeedProposal().then((r) => (r.data as { data: { proposal: unknown; skipped: { id: string; reason: string }[] } }).data),
    onSuccess: (d) => {
      const blob = new Blob([`${JSON.stringify(d.proposal, null, 2)}\n`], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob); a.download = 'curated-versions.json'; a.click(); URL.revokeObjectURL(a.href);
      toast({ title: 'Proposal downloaded', description: d.skipped.length ? `${d.skipped.length} application(s) left out: ${d.skipped.map((x) => x.id).join(', ')}.` : 'Check it, then publish it on the release machine.' });
    },
    onError: (e) => toast({ title: 'No proposal', description: apiMessage(e, 'The proposal could not be made.'), variant: 'destructive' }),
  });
  if (isLoading) return null;
  if (error || !v) return null;
  const f = v.signer?.feed ?? null;
  return (
    <Card data-testid="tp-curated-feed">
      <CardHeader className="pb-2"><CardTitle className="text-base">Curated version feed (Platform Admin)</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p className="text-muted-foreground">The versions and installer hashes third-party policies install. The release owner publishes them in the signed update repository (<code>sudo rem0te-signed-publish --curated-versions FILE</code>); the approval signer verifies them from its own pinned root. The proposal below comes from this server&apos;s winget index and winget-pkgs, and is trusted by nothing until it is checked and signed there.</p>
        <p>Published: {v.published ? `sequence ${v.published.sequence ?? 'unreadable'}, expires ${v.published.expiresAt ? formatDate(v.published.expiresAt) : 'unknown'}` : 'none in the update repository this server serves.'}</p>
        <p>On the approval signer: {!v.signer ? 'no answer.' : !v.signer.pinnedRoot ? 'no update repository root pinned (approval-signer update-root pin).' : f ? `sequence ${f.sequence}, ${f.usable ? 'usable' : 'not usable (expired, or its metadata expired)'}, verified ${formatDate(f.verifiedAt)}.` : 'no feed held.'}</p>
        {v.signer?.lastRefusal && <p>Last refusal: <StatusBadge tone="critical" label={v.signer.lastRefusal.code} /> {v.signer.lastRefusal.message}</p>}
        {f && (
          <ScrollRegion label="Applications in the verified feed" className="max-h-48">
            <table className="w-full text-xs">
              <thead><tr className="text-left"><th className="py-1">Application</th><th>Version</th><th>First seen by the signer</th><th>Architectures</th></tr></thead>
              <tbody>{f.apps.map((a) => <tr key={a.id}><td className="py-0.5">{a.id}</td><td className="font-mono">{a.version}</td><td>{a.firstSeenAt ? formatDate(a.firstSeenAt) : 'unknown'}</td><td>{a.architectures.join(', ')}</td></tr>)}</tbody>
            </table>
          </ScrollRegion>
        )}
        <Button size="sm" variant="outline" disabled={proposal.isPending} onClick={() => proposal.mutate()}>Download a proposal of the next feed</Button>
      </CardContent>
    </Card>
  );
}
