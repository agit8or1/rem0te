'use client';

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ShieldAlert } from 'lucide-react';
import { scriptRunsApi } from '@/lib/api-client';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { useConfirm } from '@/components/providers/confirm-provider';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { apiMessage, shortHash } from './script-ui';

/**
 * 0.213 (§208, sec.script-proposal-orphans): entries on the approval
 * signer's allowlist that this portal has no record of, for a Platform
 * Admin. Read only until someone revokes one, which goes through the
 * signer's one-way revocation with a reason. Drawn only when the signer is
 * configured and can list its entries.
 */
interface Orphan {
  id: string; status: string; direct: boolean; name: string; version: number; risk: string; businessName: string | null; businessId: string | null;
  contentSha256: string; createdAt: string; revokedAt: string | null; reviewAttested: boolean;
  portalVersion: { scriptId: string; version: number; sameContent: boolean } | null; revocable: boolean;
}
interface OrphanData { signerConfigured: boolean; supported: boolean; checked: number; entries: Orphan[] }

export function SignerOrphans() {
  const { toast } = useToast();
  const qc = useQueryClient();
  const ask = useConfirm();
  const [reason, setReason] = useState<Record<string, string>>({});
  const { data, error } = useQuery({
    queryKey: ['script-orphans'],
    queryFn: () => scriptRunsApi.orphans().then((r) => r.data.data as OrphanData),
    retry: false,
    staleTime: 60_000,
  });
  const revoke = useMutation({
    mutationFn: (id: string) => scriptRunsApi.revokeOrphan(id, (reason[id] ?? '').trim()),
    onSuccess: () => { toast({ title: 'Revoked on the approval signer', description: 'This content can never be allowlisted or run again. Agents are told with the next revocation statement.' }); qc.invalidateQueries({ queryKey: ['script-orphans'] }); },
    onError: (e) => toast({ title: 'Not revoked', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });

  if (error) return <p className="mb-4 text-xs text-muted-foreground" data-testid="script-orphans-error">The approval signer&apos;s allowlist could not be checked against the portal: {apiMessage(error, 'no answer')}.</p>;
  if (!data || !data.signerConfigured || !data.supported) return null;
  const live = data.entries.filter((e) => e.revocable);
  if (!data.entries.length) {
    return <p className="mb-4 text-xs text-muted-foreground" data-testid="script-orphans-none">Every entry on the approval signer&apos;s allowlist ({data.checked}) is one the portal recorded.</p>;
  }
  return (
    <Card className="mb-4" data-testid="script-orphans">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><ShieldAlert className="h-4 w-4 text-status-warning" />Signer entries the portal has no record of · {data.entries.length}{live.length !== data.entries.length ? ` (${live.length} live)` : ''}</CardTitle></CardHeader>
      <CardContent className="space-y-2 text-sm">
        <p className="text-xs text-muted-foreground">These are on the approval signer&apos;s allowlist, but the portal never recorded them: proposals the signer stored while the portal did not, before 0.206. No run the portal requests names one, but each stays on the signer until it is revoked. Revoking is permanent: that content can never be allowlisted again.</p>
        <ul className="space-y-2">{data.entries.map((e) => (
          <li key={e.id} className="rounded-md border p-2 text-xs space-y-1" data-orphan={e.id}>
            <div className="flex flex-wrap items-center gap-2">
              <strong className="break-all">{e.name}</strong><span>v{e.version}</span>
              <StatusBadge tone={e.revocable ? 'warning' : 'neutral'} label={e.status.replace(/_/g, ' ').toLowerCase()} />
              <span>{e.risk} risk</span><span>{e.businessName ?? (e.businessId ? 'a customer' : 'master catalog')}</span>
            </div>
            <p className="text-muted-foreground">Entry <code className="font-mono">{e.id}</code> · content <code className="font-mono">{shortHash(e.contentSha256)}</code> · stored {formatDate(e.createdAt)}{e.direct ? ' · added in direct mode' : ''}
              {e.portalVersion ? ` · the portal has that version (v${e.portalVersion.version})${e.portalVersion.sameContent ? '' : ' with different content'}` : ' · the portal has no such version'}{e.revokedAt ? ` · revoked ${formatDate(e.revokedAt)}` : ''}</p>
            {e.revocable && (
              <div className="flex flex-wrap items-end gap-2">
                <div className="space-y-1"><Label htmlFor={`orph-${e.id}`} className="text-xs">Reason</Label>
                  <Input id={`orph-${e.id}`} className="h-8 w-72" maxLength={300} value={reason[e.id] ?? ''} onChange={(x) => setReason({ ...reason, [e.id]: x.target.value })} /></div>
                <Button size="sm" variant="destructive" disabled={(reason[e.id] ?? '').trim().length < 3 || revoke.isPending}
                  onClick={async () => { if (await ask({ title: `Revoke “${e.name}” v${e.version} on the approval signer?`, description: 'Revocation is permanent: this content can never be allowlisted or run again.', confirmLabel: 'Revoke', destructive: true })) revoke.mutate(e.id); }}>Revoke</Button>
              </div>
            )}
          </li>
        ))}</ul>
      </CardContent>
    </Card>
  );
}
