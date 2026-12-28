'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery } from '@tanstack/react-query';
import { FileCode2, Flag, Plus } from 'lucide-react';
import { businessesApi, scriptsApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { PageHeader } from '@/components/common/page-header';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { ScriptFilterBar } from '@/components/automation/guide';
import { EMPTY_SCRIPT_FILTER, filterScripts, type ScriptFilter } from '@/lib/automation-guide';
import { ReviewBadge, ScriptRunNotice, RiskBadge, StatusBadge, VersionEditor, apiMessage, selectClass } from '@/components/scripts/script-ui';
import { SignerOrphans } from '@/components/scripts/signer-orphans';

/**
 * The script library (docs/script-library.md): scripts for this business and
 * the global ones, with their latest version and review state. Writing,
 * editing and reviewing here. A run is requested from an approved version's
 * page (0.34) and approved on the approval signer; the notice says how.
 */

interface Row {
  id: string; name: string; scope: 'global' | 'business'; businessId: string | null; businessName: string | null;
  latest: { version: number; status: string; risk: string; createdAt: string };
  approved: { version: number; contentSha256: string; automatic?: boolean; notIndependentlyReviewed?: boolean } | null;
  /** 0.197: flags nobody has resolved yet. */
  openFlags?: number;
  inReview: number; versions: number; waitingForSecondPerson?: number; view: 'full' | 'approved_only';
  /** 0.111: shipped by Rem0te in the master catalog's starter set. */
  starter?: boolean;
}
interface ListData { scripts: Row[]; you: { canCreateBusiness: boolean; canCreateGlobal: boolean; canEnableCatalog?: boolean; canEnableBusiness?: boolean; businessId: string | null } }

export default function ScriptLibraryPage() {
  const { isPlatformAdmin } = usePermissions();
  const [picked, setPicked] = useState('');
  const [creating, setCreating] = useState(false);
  const [filter, setFilter] = useState<ScriptFilter>(EMPTY_SCRIPT_FILTER);
  const { data: businesses = [] } = useQuery({
    queryKey: ['businesses', ''],
    enabled: isPlatformAdmin,
    queryFn: () => businessesApi.list().then((r) => ((r.data as { data?: { id: string; name: string }[] })?.data ?? [])),
  });
  const { data, isLoading, error, refetch } = useQuery({
    queryKey: ['scripts', picked],
    queryFn: () => scriptsApi.list(picked || null).then((r) => r.data.data as ListData),
    retry: false,
  });
  const canCreate = !!data && (data.you.canCreateBusiness || data.you.canCreateGlobal);

  return (
    <div className="p-4 md:p-6">
      <PageHeader title="Script library" description="PowerShell scripts for Windows and POSIX sh scripts for Linux, versioned and approved automatically when saved, except high-risk ones, which wait for a second person. Only Platform Admins edit or delete them; anyone can flag one.">
        {canCreate && !creating && <Button size="sm" onClick={() => setCreating(true)}><Plus className="h-4 w-4 mr-1" />New script</Button>}
      </PageHeader>
      <ScriptRunNotice />
      {data && (
        <p className="mb-4 text-xs text-muted-foreground max-w-3xl" data-testid="script-catalog-note">
          The <strong className="text-foreground">master catalog</strong> holds scripts for every customer, including a starter set
          Rem0te ships. A script is <strong className="text-foreground">approved automatically</strong> when it is saved and sent to the
          approval signer within a minute; the signer&apos;s own rule decides when it can run (at once in direct mode). A
          <strong className="text-foreground"> high-risk</strong> version, one whose content has a danger static-check finding (0.216),
          or one that lowers a script&apos;s risk from high, waits for a
          <strong className="text-foreground"> second person</strong> who did not write it to approve it first, in every mode. See something
          wrong? Open the script and <strong className="text-foreground">flag</strong> it with your reason.
        </p>
      )}

      {isPlatformAdmin && (
        <div className="mb-4 max-w-sm">
          <Label htmlFor="sl-biz" className="text-xs">Customer</Label>
          <select id="sl-biz" className={selectClass} value={picked} onChange={(e) => { setPicked(e.target.value); setCreating(false); }}>
            <option value="">Every customer, and the master catalog</option>
            {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
          </select>
        </div>
      )}

      {/* 0.213 (§208): signer allowlist entries the portal never recorded (Platform Admins). */}
      {isPlatformAdmin && <SignerOrphans />}

      {creating && data && <CreateScript you={data.you} businesses={businesses} onDone={() => { setCreating(false); refetch(); }} />}

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm">Scripts</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          {isLoading ? <p className="text-muted-foreground">Loading…</p>
            : error ? <p className="text-muted-foreground">{apiMessage(error, 'The script library could not be loaded.')}</p>
            : !data?.scripts.length ? <p className="text-muted-foreground">No scripts yet.</p>
            : <>
              <ScriptFilterBar value={filter} onChange={setFilter} shown={filterScripts(data.scripts, filter).length} total={data.scripts.length} />
              {filterScripts(data.scripts, filter).length === 0 && <p className="text-muted-foreground" data-testid="script-no-match">No script matches. Clear the search or a filter to see the rest.</p>}
              {filterScripts(data.scripts, filter).map((s) => (
              <Link key={s.id} href={`/automation/scripts/${s.id}`} className="block rounded-md border p-3 hover:bg-muted/50" data-script-row>
                <div className="flex flex-wrap items-center gap-2">
                  <FileCode2 className="h-4 w-4 text-muted-foreground" />
                  <strong className="break-all">{s.name}</strong>
                  <Badge variant="outline">{s.scope === 'global' ? 'Master catalog' : s.businessName ?? 'Customer'}</Badge>
                  {s.starter && <Badge variant="secondary" data-testid="script-starter">Starter</Badge>}
                  <StatusBadge status={s.latest.status} />
                  <RiskBadge risk={s.latest.risk} />
                  {!!s.waitingForSecondPerson && <ReviewBadge review={{ required: true, independent: false, waitingForSecondPerson: true, notIndependentlyReviewed: false }} />}
                  {s.approved?.notIndependentlyReviewed && <ReviewBadge review={{ required: true, independent: false, waitingForSecondPerson: false, notIndependentlyReviewed: true }} />}
                  {!!s.openFlags && <Badge variant="outline" className="text-status-warning" data-testid="script-flagged"><Flag className="h-3 w-3 mr-1" />{s.openFlags} flag{s.openFlags === 1 ? '' : 's'}</Badge>}
                </div>
                <p className="text-xs text-muted-foreground mt-1">
                  Version {s.latest.version} · {formatDate(s.latest.createdAt)}
                  {s.approved ? ` · approved: version ${s.approved.version}${s.approved.automatic ? ' (automatically)' : ''}` : ' · nothing approved yet'}
                  {s.inReview ? ` · ${s.inReview} in review` : ''}
                  {s.view === 'approved_only' ? ' · read-only (approved master catalog versions)' : ''}
                </p>
              </Link>
              ))}
            </>}
        </CardContent>
      </Card>
    </div>
  );
}

function CreateScript({ you, businesses, onDone }: { you: ListData['you']; businesses: { id: string; name: string }[]; onDone: () => void }) {
  const { toast } = useToast();
  const router = useRouter();
  const { isPlatformAdmin } = usePermissions();
  const [name, setName] = useState('');
  const [scope, setScope] = useState<'business' | 'global'>(you.canCreateBusiness ? 'business' : 'global');
  const [businessId, setBusinessId] = useState(you.businessId ?? '');
  const create = useMutation({
    mutationFn: (v: Parameters<typeof scriptsApi.create>[0]) => scriptsApi.create(v),
    onSuccess: (r) => {
      const d = r.data.data as { id: string; status: string; reason?: string };
      toast(d.status === 'IN_REVIEW'
        ? { title: 'Script added: waiting for a second person', description: `${d.reason ?? 'It needs an independent review.'} Someone who did not write it must approve it before it can be proposed to the approval signer.` }
        : { title: 'Script added and approved', description: 'Approved automatically. It goes to the approval signer within a minute.' });
      onDone(); router.push(`/automation/scripts/${d.id}`);
    },
    onError: (e) => toast({ title: 'Not added', description: apiMessage(e, 'The script was refused.'), variant: 'destructive' }),
  });
  return (
    <Card className="mb-4">
      <CardHeader className="pb-3"><CardTitle className="text-sm">New script</CardTitle></CardHeader>
      <CardContent>
        <VersionEditor submitLabel="Add (approved automatically unless high risk)" busy={create.isPending} onCancel={onDone}
          onSubmit={(v) => create.mutate({ ...v, name: name.trim(), scope, ...(scope === 'business' && isPlatformAdmin ? { businessId } : {}) })}>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-2xl">
            <div className="space-y-1 sm:col-span-1">
              <Label htmlFor="ns-name" className="text-xs">Name</Label>
              <Input id="ns-name" maxLength={120} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Clear print queue" />
            </div>
            {you.canCreateGlobal && (
              <div className="space-y-1">
                <Label htmlFor="ns-scope" className="text-xs">Scope</Label>
                <select id="ns-scope" className={selectClass} value={scope} onChange={(e) => setScope(e.target.value as 'business' | 'global')}>
                  <option value="business">One customer</option>
                  <option value="global">Master catalog (every customer)</option>
                </select>
              </div>
            )}
            {scope === 'business' && isPlatformAdmin && (
              <div className="space-y-1">
                <Label htmlFor="ns-biz" className="text-xs">Customer</Label>
                <select id="ns-biz" className={selectClass} value={businessId} onChange={(e) => setBusinessId(e.target.value)}>
                  <option value="">Choose…</option>
                  {businesses.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
                </select>
              </div>
            )}
          </div>
        </VersionEditor>
      </CardContent>
    </Card>
  );
}
