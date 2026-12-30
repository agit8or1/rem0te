'use client';

import { useEffect, useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { usePermissions } from '@/lib/auth';
import { useLocationSearch } from '@/lib/client-hooks';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { apiError } from '@/components/security-controls/shared';
import { connectApi, type InvitationReview } from '@/lib/connect';

/**
 * Quick Connect, this server as the responder (0.271, §274; QUICK_CONNECT_UI.md
 * B1). Another application's administrator sent their browser here with a
 * signed invitation. The invitation is only a request to review: it grants
 * nothing, and this server fetches nothing from the other application until a
 * Platform Admin approves here (with connect.pair). Approving sends the browser
 * back to the other application with a single-use code; the connection then
 * waits on its own page for the verification-code comparison and approval.
 */
export default function AuthorizePage() {
  const { isPlatformAdmin } = usePermissions();
  const search = useLocationSearch();
  const params = new URLSearchParams(search);
  const invitation = params.get('invitation') ?? '';
  const state = params.get('state') ?? '';
  const [review, setReview] = useState<InvitationReview | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState('');
  const load = useMutation({
    mutationFn: () => connectApi.review(invitation).then((r) => r.data.data),
    onSuccess: (d) => { setReview(d); setName(d.claimedApp.displayName.slice(0, 80)); },
    onError: (e) => setError(apiError(e).message),
  });
  const { mutate: loadReview, isIdle } = load;
  useEffect(() => { if (isPlatformAdmin && invitation && isIdle) loadReview(); }, [isPlatformAdmin, invitation, isIdle, loadReview]);
  const decide = useMutation({
    mutationFn: (approve: boolean) => connectApi.decide({ invitation, state, name, approve }).then((r) => r.data.data),
    onSuccess: (d) => window.location.assign(d.redirect),
    onError: (e) => setError(apiError(e).message),
  });
  if (!isPlatformAdmin) return <div className="p-6 text-sm text-muted-foreground">Only a Platform Admin can authorise a connected application.</div>;
  return (
    <div className="max-w-3xl space-y-6 p-6">
      <PageHeader title="Authorise a connected application" description="Another application asks to connect to this server. Review it; nothing is granted here, and the final approval happens after both administrators compare a verification code." />
      {!invitation && <p className="text-sm text-muted-foreground" data-testid="connect-authorize-none">There is no invitation in this address.</p>}
      {error && <p className="text-sm text-status-critical" role="alert" data-testid="connect-authorize-error">{error}</p>}
      {review && (
        <Card data-testid="connect-authorize-review">
          <CardHeader><CardTitle className="text-sm">{review.claimedApp.displayName || 'Unnamed application'}</CardTitle></CardHeader>
          <CardContent className="space-y-3 text-sm">
            <dl className="grid grid-cols-1 gap-x-4 gap-y-1 sm:grid-cols-[14rem_1fr]">
              <dt className="text-muted-foreground">Its address</dt><dd className="break-all font-mono text-xs leading-5">{review.initiatorBase}</dd>
              <dt className="text-muted-foreground">Claimed installation id</dt><dd className="break-all font-mono text-xs leading-5">{review.claimedInstallationId}</dd>
              <dt className="text-muted-foreground">Application</dt><dd>{review.claimedApp.type} {review.claimedApp.version}</dd>
              <dt className="text-muted-foreground">Its egress addresses</dt><dd>{review.egress.map((e) => `${e.net}${e.private ? ' (private network)' : ''}`).join(', ')}</dd>
              <dt className="text-muted-foreground">It asks for</dt><dd>{[...review.grantable.map((g) => g.scope), ...review.refused.map((r) => `${r.scope} (will not be granted: ${r.reason})`)].join(', ') || 'Nothing'}</dd>
              <dt className="text-muted-foreground">Expires</dt><dd>{new Date(review.expiresAt * 1000).toLocaleTimeString()}</dd>
            </dl>
            {!review.allowedPeer && <p className="flex items-center gap-2"><StatusBadge tone="critical" label="Not allowed" /> This server only connects to the applications its kit allows.</p>}
            {review.alreadyConnected && <p className="flex items-center gap-2"><StatusBadge tone="warning" label="Already connected" /> That installation is already connected to this tenant; revoke the existing connection first.</p>}
            {!review.ownEgressDeclared && <p className="flex items-center gap-2"><StatusBadge tone="warning" label="No egress" /> This server has no declared egress (CONNECT_EGRESS), so Quick Connect cannot complete.</p>}
            <div className="space-y-1"><Label htmlFor="authorize-name">Name for the connection</Label><Input id="authorize-name" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} /></div>
            <div className="flex flex-wrap gap-2">
              <Button onClick={() => decide.mutate(true)} disabled={decide.isPending || !name.trim() || !review.allowedPeer || review.alreadyConnected || !review.ownEgressDeclared} data-testid="connect-authorize-approve">Approve and return</Button>
              <Button variant="outline" onClick={() => decide.mutate(false)} disabled={decide.isPending} data-testid="connect-authorize-decline">Decline</Button>
            </div>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
