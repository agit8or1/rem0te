'use client';

import { Suspense, useMemo, useState } from 'react';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  AlertTriangle, ArrowRight, Check, Clock, Info, KeyRound, Loader2, UserMinus, Wifi, WifiOff,
} from 'lucide-react';
import { businessesApi, offboardingApi, techniciansApi, usersApi } from '@/lib/api-client';
import { PageHeader } from '@/components/common/page-header';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import {
  Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle,
} from '@/components/ui/dialog';
import {
  Select, SelectContent, SelectItem, SelectTrigger, SelectValue,
} from '@/components/ui/select';
import { useToast } from '@/hooks/use-toast';
import { usePermissions } from '@/lib/auth';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { cn, formatDate } from '@/lib/utils';
import { connectivityHint, connectivityLabel, connectivityOf } from '@/lib/connectivity';
import { scopeParam } from '@/lib/scope-param';

// ─── Types (apps/api/src/offboarding/offboarding.service.ts) ─────────────────

interface RotationSummary { total: number; confirmed: number; pending: number; failed: number; offlinePending: number }
interface CaseRow {
  id: string;
  subjectEmail: string | null;
  businessId: string | null;
  startedAt: string;
  completedAt: string | null;
  rotation: RotationSummary;
}
interface PendingRotation {
  endpointId: string; name: string; businessName: string | null; online: boolean; lastSeenAt: string | null; stagedAt: string;
  /** 0.162 (§153): durable evidence. Delivered is not done; only an acknowledgement is. */
  state?: 'staged' | 'delivered'; deliveredAt?: string | null; lastAcknowledgedAt?: string | null; overdue?: boolean;
  /** 0.210 (§205): staged on a read-only standard agent, which is handed no rotation. */
  notDelivered?: boolean; text?: string;
}
interface DisclosedItem {
  endpointId: string; name: string; businessName: string | null; online: boolean; lastSeenAt: string | null;
  disclosedAt: string | null; lastAcknowledgedAt: string | null; pending: boolean; overdue: boolean; needsRotation: boolean; canRotate: boolean;
  /** 0.210 (§205): the read-only standard agent: exposed, and not rotatable until migrated. */
  standardAgent?: boolean; notDeliveredText?: string | null;
}
interface Disclosed { items: DisclosedItem[]; needsRotation: number; notDeliverable?: number; max: number }
interface Credential {
  endpointId: string; name: string; businessId: string | null; businessName: string | null;
  lastObtainedAt: string; how: string[]; online: boolean; lastSeenAt: string | null;
  canRotate: boolean; rotationAlreadyPending: boolean;
  /** 0.210 (§205): the read-only standard agent: handed no rotation. */
  standardAgent?: boolean; notDeliveredText?: string | null;
  /** 0.207 (§201): the last time the password itself was disclosed to this person. */
  passwordDisclosedAt?: string | null;
  /** Staged by the offboarding whatever is ticked: shown the password, not rotated since, none pending. */
  rotatesAutomatically?: boolean;
  rotatedSinceDisclosure?: boolean;
}
interface Preview {
  subject: { id: string; email: string; name: string; status: string };
  scope: 'business' | 'platform';
  businessId: string | null;
  willRevoke: {
    membership: boolean; computerGrants: number; technicianAssignments: number; groupMemberships: number;
    unredeemedLauncherTokens: number; unredeemedConnectionGrants: number;
    /** 0.244.1 (§241): waiting support invitations this person made, in scope. */
    supportInvitations?: number;
  };
  canSuspendAccount: boolean;
  suspendBlockedReason: string | null;
  credentialsObtained: Credential[];
  sharedPasswords: { computers: { endpointId: string; name: string }[] }[];
  limits: string[];
}
interface Membership {
  id: string;
  user: { id: string; email: string; firstName: string | null; lastName: string | null; isPlatformAdmin: boolean; status: string };
  business: { id: string; name: string } | null;
}
interface Person { id: string; email: string; firstName: string | null; lastName: string | null; ownBusiness: { id: string; name: string } | null }

type ApiErr = { response?: { status?: number; data?: { message?: string | string[] } } };
function errMsg(e: unknown): string | undefined {
  const m = (e as ApiErr)?.response?.data?.message;
  return Array.isArray(m) ? m.join('; ') : m;
}

function personName(u: { firstName?: string | null; lastName?: string | null; email: string }) {
  return `${u.firstName ?? ''} ${u.lastName ?? ''}`.trim() || u.email;
}

function CheckBox({ on, disabled }: { on: boolean; disabled?: boolean }) {
  return (
    <span className={cn(
      'mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border',
      on ? 'border-primary bg-primary text-primary-foreground' : 'border-muted-foreground/40',
      disabled && 'opacity-40',
    )}>
      {on && <Check className="h-3 w-3" />}
    </span>
  );
}

function RotationText({ r }: { r: RotationSummary }) {
  if (r.total === 0) return <span className="text-xs text-muted-foreground">No rotations</span>;
  return (
    <div className="flex flex-wrap gap-1">
      {r.confirmed > 0 && <Badge variant="success">{r.confirmed} confirmed</Badge>}
      {r.pending > 0 && <Badge variant="warning">{r.pending} pending{r.offlinePending ? ` (${r.offlinePending} offline)` : ''}</Badge>}
      {r.failed > 0 && <Badge variant="destructive">{r.failed} failed</Badge>}
    </div>
  );
}

/**
 * 0.162 (§153): devices whose permanent password was handed out since their
 * last acknowledged rotation, and one button to rotate them all. The server
 * scopes it to what this person can see and edit, caps it, audits it, and
 * may ask to confirm it is you (credential.rotate).
 */
function DisclosedCredentials({ businessId, isPlatformAdmin }: { businessId?: string; isPlatformAdmin: boolean }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const ask = useAsks('credential.rotate');
  const confirmAsk = useConfirm();
  const { data, error } = useQuery<Disclosed>({
    queryKey: ['offboarding', 'disclosed', businessId ?? 'all'],
    queryFn: () => offboardingApi.disclosedCredentials(businessId).then((r) => r.data?.data),
    refetchInterval: 30_000, retry: false,
  });
  const rotate = useMutation({
    mutationFn: () => offboardingApi.rotateDisclosed(businessId ? { businessId } : {}).then((r) => r.data?.data as { requested: number; staged: number; remaining: number; notDelivered?: number }),
    onSuccess: (r) => {
      toast({ title: `${r.staged} of ${r.requested} rotations staged`, description: `Each device applies its new password at its next check-in; until it acknowledges, the old password still works.${r.remaining ? ` ${r.remaining} more remain: run it again.` : ''}${r.notDelivered ? ` Not delivered to ${r.notDelivered} device(s): standard agent, migrate to the signed agent. Their password is unchanged.` : ''}` });
      qc.invalidateQueries({ queryKey: ['offboarding'] });
    },
    onError: (e) => toast({ title: 'Not rotated', description: errMsg(e) ?? 'Could not stage the rotations', variant: 'destructive' }),
  });
  const items = data?.items ?? [];
  return (
    <Card data-testid="disclosed-credentials">
      <CardHeader>
        <CardTitle className="text-base">Previously disclosed passwords ({data?.needsRotation ?? 0} to rotate{data?.notDeliverable ? `, ${data.notDeliverable} on the standard agent` : ''})</CardTitle>
        <CardDescription>
          Devices whose permanent password was handed to someone since their last acknowledged rotation. Rotating stages a new password; the device applies it
          at its next check-in, and the old one keeps working until the device acknowledges. Rotating does not end a session that is already open.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3 p-0">
        {error ? <p className="p-4 text-sm text-muted-foreground">{errMsg(error) ?? 'Could not load disclosed passwords.'}</p>
          : items.length === 0 ? <p className="p-4 text-sm text-muted-foreground">None.</p>
            : (
              <ScrollRegion label="Previously disclosed passwords" className="overflow-x-auto"><table className="w-full text-sm">
                <thead className="border-b bg-muted/50 text-left text-xs uppercase tracking-wide text-muted-foreground">
                  <tr>
                    <th className="px-4 py-2 font-medium">Device</th>
                    {isPlatformAdmin && <th className="px-4 py-2 font-medium">Customer</th>}
                    <th className="px-4 py-2 font-medium">Last handed out</th>
                    <th className="px-4 py-2 font-medium">Last acknowledged rotation</th>
                    <th className="px-4 py-2 font-medium">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {items.map((d) => (
                    <tr key={d.endpointId} data-endpoint={d.endpointId}>
                      <td className="px-4 py-2"><Link className="hover:underline" href={`/endpoints/${d.endpointId}`}>{d.name}</Link></td>
                      {isPlatformAdmin && <td className="px-4 py-2 text-muted-foreground">{d.businessName ?? '—'}</td>}
                      <td className="px-4 py-2 text-xs text-muted-foreground">{d.disclosedAt ? formatDate(d.disclosedAt) : '—'}</td>
                      <td className="px-4 py-2 text-xs text-muted-foreground">{d.lastAcknowledgedAt ? formatDate(d.lastAcknowledgedAt) : 'Never recorded'}</td>
                      <td className="px-4 py-2 text-xs">
                        {d.standardAgent ? <span title={d.notDeliveredText ?? undefined} data-testid="disclosed-not-delivered"><StatusBadge tone="warning" label="Not delivered: standard agent" /> <span className="text-muted-foreground">migrate to the signed agent; the password handed out still works</span></span>
                          : d.pending ? <StatusBadge tone={d.overdue ? 'warning' : 'pending'} label={d.overdue ? 'Rotation pending, overdue' : 'Rotation pending'} />
                          : !d.canRotate ? <span className="text-muted-foreground">No device secret: re-run its installer first</span>
                            : <StatusBadge tone="warning" label="Not rotated since" />}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table></ScrollRegion>
            )}
        {(data?.needsRotation ?? 0) > 0 && (
          <div className="px-4 pb-4">
            <Button
              disabled={rotate.isPending}
              className="h-auto min-h-10 max-w-full whitespace-normal py-2 text-left"
              data-testid="rotate-disclosed"
              onClick={async () => {
                if (await confirmAsk({
                  title: 'Rotate previously disclosed passwords?',
                  description: `A new RustDesk password is staged on up to ${data!.max} devices listed as not rotated since. Each one changes at the device's next check-in. Open sessions are not ended.`,
                  confirmLabel: 'Stage rotations',
                })) rotate.mutate();
              }}
            >
              {rotate.isPending ? <Loader2 className="mr-2 h-4 w-4 animate-spin" /> : <KeyRound className="mr-2 h-4 w-4" />}
              {`Rotate previously disclosed passwords${reauthSuffix(ask)}`}
            </Button>
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ─── Page ────────────────────────────────────────────────────────────────────

export default function OffboardingPage() {
  // useSearchParams needs a Suspense boundary under the App Router.
  return (
    <Suspense fallback={<div className="p-6 text-sm text-muted-foreground">Loading…</div>}>
      <OffboardingInner />
    </Suspense>
  );
}

function OffboardingInner() {
  const params = useSearchParams();
  const { isLoading, isPlatformAdmin, accessLevel, businessId, businessName, technician, canManageTechnicians } = usePermissions();
  const isOwner = accessLevel === 'Business Owner';
  const allowed = isPlatformAdmin || isOwner || canManageTechnicians;

  // 0.165 (ux.queue-links): a Platform Admin opening ?businessId=… from the work queue starts on that customer.
  const [filter, setFilter] = useState<string>(() => scopeParam(`?${params.toString()}`) ?? 'all');

  const { data: businesses = [] } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['businesses', ''],
    queryFn: () => businessesApi.list().then((r) => r.data?.data ?? []),
    enabled: isPlatformAdmin,
  });
  const businessNames = useMemo(() => {
    const m = new Map(businesses.map((b) => [b.id, b.name]));
    if (businessId && businessName) m.set(businessId, businessName);
    return m;
  }, [businesses, businessId, businessName]);

  const listScope = isPlatformAdmin ? (filter === 'all' ? undefined : filter) : undefined;
  const { data: cases = [], isLoading: loadingCases, error: casesError } = useQuery<CaseRow[]>({
    queryKey: ['offboarding', 'list', listScope ?? 'all'],
    queryFn: () => offboardingApi.list(listScope).then((r) => r.data?.data ?? []),
    enabled: allowed && !technician,
    refetchInterval: 30_000,
  });
  const { data: pending = [], error: pendingError } = useQuery<PendingRotation[]>({
    queryKey: ['offboarding', 'pending-rotations', listScope ?? 'all'],
    queryFn: () => offboardingApi.pendingRotations(listScope).then((r) => r.data?.data ?? []),
    enabled: allowed && !technician && (isPlatformAdmin || !!businessId),
    refetchInterval: 30_000,
    retry: false,
  });

  if (isLoading) return <div className="p-6 text-sm text-muted-foreground">Loading…</div>;

  if (technician) {
    return (
      <div className="p-6">
        <PageHeader title="Offboarding" />
        <Card><CardContent className="flex items-start gap-2 p-6 text-sm">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-status-warning" />
          You are working in {technician.businessName} as a technician. Switch back to your own customer to offboard people.
        </CardContent></Card>
      </div>
    );
  }
  if (!allowed) {
    return (
      <div className="p-6">
        <PageHeader title="Offboarding" />
        <Card><CardContent className="p-6 text-sm text-muted-foreground">
          Only a Business Owner (or a Platform Admin) can offboard people.
        </CardContent></Card>
      </div>
    );
  }

  return (
    <div className="space-y-6 p-6">
      <PageHeader
        title="Offboarding"
        description="Remove a person's access, and deal with the device passwords they already had."
      >
        {isPlatformAdmin && (
          <Select value={filter} onValueChange={setFilter}>
            <SelectTrigger className="w-56" aria-label="Show offboarding for"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All customers</SelectItem>
              {businesses.map((b) => <SelectItem key={b.id} value={b.id}>{b.name}</SelectItem>)}
            </SelectContent>
          </Select>
        )}
      </PageHeader>

      <StartOffboarding
        initialUserId={params.get('userId') ?? ''}
        initialBusinessId={params.get('businessId') ?? ''}
        isPlatformAdmin={isPlatformAdmin}
        isOwner={isOwner}
        canManageTechnicians={canManageTechnicians}
        ownBusinessId={businessId}
        ownBusinessName={businessName}
        businesses={businesses}
      />

      <Card>
        <CardHeader>
          <CardTitle className="text-base">Devices with an unacknowledged rotation ({pending.length})</CardTitle>
          <CardDescription>
            A new password has been staged but the device has not confirmed it yet. Until it does, its old password still works.
            An offline device stays here until it comes back. Handed to the device is not done: only the device&apos;s acknowledgement is.
            A rotation pending for more than a day is marked overdue.
          </CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          {pendingError ? (
            <p className="p-4 text-sm text-muted-foreground">{errMsg(pendingError) ?? 'Could not load pending rotations.'}</p>
          ) : !isPlatformAdmin && !businessId ? (
            <p className="p-4 text-sm text-muted-foreground">Pending rotations are listed per customer; your account has none of its own.</p>
          ) : pending.length === 0 ? (
            <p className="p-4 text-sm text-muted-foreground">None.</p>
          ) : (
            <ScrollRegion label="Devices with an unacknowledged rotation" className="overflow-x-auto"><table className="w-full text-sm">
              <thead className="border-b bg-muted/50 text-left text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  <th className="px-4 py-2 font-medium">Device</th>
                  {isPlatformAdmin && <th className="px-4 py-2 font-medium">Customer</th>}
                  <th className="px-4 py-2 font-medium">Connectivity</th>
                  <th className="px-4 py-2 font-medium">Staged</th>
                  <th className="px-4 py-2 font-medium">Handed to the device</th>
                  <th className="px-4 py-2 font-medium">Last acknowledged</th>
                </tr>
              </thead>
              <tbody className="divide-y">
                {pending.map((p) => (
                  <tr key={p.endpointId}>
                    <td className="px-4 py-2"><Link className="hover:underline" href={`/endpoints/${p.endpointId}`}>{p.name}</Link></td>
                    {isPlatformAdmin && <td className="px-4 py-2 text-muted-foreground">{p.businessName ?? '—'}</td>}
                    <td className="px-4 py-2">
                      {p.online
                        ? <span className="flex items-center gap-1 text-status-success"><Wifi className="h-3.5 w-3.5" />Online, waiting for check-in</span>
                        : <span className="flex items-center gap-1 text-muted-foreground"><WifiOff className="h-3.5 w-3.5" />Offline{p.lastSeenAt ? ` since ${formatDate(p.lastSeenAt)}` : ''}</span>}
                    </td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">
                      {formatDate(p.stagedAt)}
                      {p.notDelivered && <> <StatusBadge tone="warning" label="Not delivered: standard agent" title={p.text} data-testid="pending-rotation-not-delivered" /></>}
                      {p.overdue && <> <StatusBadge tone="warning" label="Overdue" data-testid="pending-rotation-overdue" /></>}
                    </td>
                    <td className="px-4 py-2 text-xs text-muted-foreground" data-testid="pending-rotation-delivered">
                      {p.deliveredAt ? `${formatDate(p.deliveredAt)}, not yet acknowledged` : 'Not yet'}
                    </td>
                    <td className="px-4 py-2 text-xs text-muted-foreground" data-testid="pending-rotation-ack">
                      {p.lastAcknowledgedAt ? formatDate(p.lastAcknowledgedAt) : 'Never recorded'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table></ScrollRegion>
          )}
        </CardContent>
      </Card>

      {(isPlatformAdmin || !!businessId) && <DisclosedCredentials businessId={listScope} isPlatformAdmin={isPlatformAdmin} />}

      <Card>
        <CardHeader><CardTitle className="text-base">Past offboarding</CardTitle></CardHeader>
        <CardContent className="p-0">
          {loadingCases ? <p className="p-4 text-sm text-muted-foreground">Loading…</p> : casesError ? (
            <p className="p-4 text-sm text-destructive">{errMsg(casesError) ?? 'Could not load offboarding history.'}</p>
          ) : cases.length === 0 ? (
            <p className="p-4 text-sm text-muted-foreground">No one has been offboarded yet.</p>
          ) : (
            <ScrollRegion label="Past offboarding" className="overflow-x-auto"><table className="w-full text-sm">
              <thead className="border-b bg-muted/50 text-left text-xs uppercase tracking-wide text-muted-foreground">
                <tr>
                  <th className="px-4 py-2 font-medium">Person</th>
                  <th className="px-4 py-2 font-medium">Scope</th>
                  <th className="px-4 py-2 font-medium">Started</th>
                  <th className="px-4 py-2 font-medium">Credential rotation</th>
                  <th className="px-4 py-2 font-medium">Status</th>
                  <th className="px-4 py-2" />
                </tr>
              </thead>
              <tbody className="divide-y">
                {cases.map((c) => (
                  <tr key={c.id} className="hover:bg-muted/30">
                    <td className="px-4 py-2">{c.subjectEmail ?? '—'}</td>
                    <td className="px-4 py-2 text-muted-foreground">
                      {c.businessId ? businessNames.get(c.businessId) ?? 'One customer' : 'Every customer'}
                    </td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">{formatDate(c.startedAt)}</td>
                    <td className="px-4 py-2"><RotationText r={c.rotation} /></td>
                    <td className="px-4 py-2">
                      {c.completedAt
                        ? <Badge variant="success">Complete</Badge>
                        : <Badge variant="warning"><Clock className="mr-1 h-3 w-3" />In progress</Badge>}
                    </td>
                    <td className="px-4 py-2 text-right">
                      <Button asChild variant="ghost" size="sm">
                        <Link href={`/offboarding/${c.id}`}>Open<ArrowRight className="ml-1 h-3.5 w-3.5" /></Link>
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table></ScrollRegion>
          )}
        </CardContent>
      </Card>
    </div>
  );
}

// ─── Start ───────────────────────────────────────────────────────────────────

function StartOffboarding({
  initialUserId, initialBusinessId, isPlatformAdmin, isOwner, canManageTechnicians,
  ownBusinessId, ownBusinessName, businesses,
}: {
  initialUserId: string; initialBusinessId: string;
  isPlatformAdmin: boolean; isOwner: boolean; canManageTechnicians: boolean;
  ownBusinessId: string | null; ownBusinessName: string | null;
  businesses: { id: string; name: string }[];
}) {
  const router = useRouter();
  const qc = useQueryClient();
  const { toast } = useToast();
  const { user } = usePermissions();

  // Business scope needs a Business Owner (own business) or Platform Admin (any).
  // Every-business scope needs a Platform Admin, or technicians:manage for an
  // account with no business membership.
  const canBusiness = isPlatformAdmin || (isOwner && !!ownBusinessId);
  const canPlatform = isPlatformAdmin || canManageTechnicians;

  const [scope, setScope] = useState<'business' | 'platform'>(canBusiness ? 'business' : 'platform');
  const [pickedBusiness, setPickedBusiness] = useState(isPlatformAdmin ? initialBusinessId : '');
  const [userId, setUserId] = useState(initialUserId);
  const [rotate, setRotate] = useState<string[] | null>(null); // null = not yet seeded from the preview
  const [suspend, setSuspend] = useState(false);
  const [notes, setNotes] = useState('');
  const [confirming, setConfirming] = useState(false);

  const businessId = scope === 'business' ? (isPlatformAdmin ? pickedBusiness : ownBusinessId ?? '') : '';

  const { data: members = [] } = useQuery<Membership[]>({
    queryKey: ['users', businessId || 'all'],
    queryFn: () => usersApi.list(businessId || undefined).then((r) => r.data?.data ?? []),
    enabled: scope === 'business' ? !!businessId : isPlatformAdmin,
  });
  const { data: techPeople = [] } = useQuery<Person[]>({
    queryKey: ['technicians', 'people'],
    queryFn: () => techniciansApi.people().then((r) => r.data?.data ?? []),
    enabled: scope === 'platform' && canManageTechnicians,
    retry: false,
  });

  const candidates = useMemo(() => {
    const m = new Map<string, string>();
    if (scope === 'business' || isPlatformAdmin) {
      for (const x of members) {
        if (x.user.isPlatformAdmin && !isPlatformAdmin) continue;
        m.set(x.user.id, `${personName(x.user)} · ${x.user.email}${scope === 'platform' && x.business ? ` (${x.business.name})` : ''}`);
      }
    }
    if (scope === 'platform') {
      for (const p of techPeople) {
        // A technicians:manage holder may offboard only accounts with no business of their own.
        if (!isPlatformAdmin && p.ownBusiness) continue;
        if (!m.has(p.id)) m.set(p.id, `${personName(p)} · ${p.email}${p.ownBusiness ? '' : ' (technician account)'}`);
      }
    }
    if (user) m.delete(user.id);
    return [...m.entries()].map(([id, label]) => ({ id, label })).sort((a, b) => a.label.localeCompare(b.label));
  }, [members, techPeople, scope, isPlatformAdmin, user]);

  const ready = !!userId && (scope === 'platform' || !!businessId);
  const { data: preview, isLoading: loadingPreview, error: previewError } = useQuery<Preview>({
    queryKey: ['offboarding', 'preview', userId, businessId || null],
    queryFn: () => offboardingApi.preview(userId, businessId || undefined).then((r) => r.data?.data),
    enabled: ready,
    retry: false,
  });

  // Seed the rotation choice once per preview: every computer that can rotate.
  const [seededFor, setSeededFor] = useState<string | null>(null);
  const previewKey = preview ? `${preview.subject.id}:${preview.businessId ?? ''}` : null;
  if (previewKey !== seededFor) {
    setSeededFor(previewKey);
    setRotate(preview ? preview.credentialsObtained.filter((c) => c.canRotate).map((c) => c.endpointId) : null);
    setSuspend(false);
  }
  const rotateIds = rotate ?? [];

  const execute = useMutation({
    mutationFn: () => offboardingApi.execute({
      userId,
      ...(businessId ? { businessId } : {}),
      suspendAccount: suspend,
      rotateEndpointIds: rotateIds,
      ...(notes.trim() ? { notes: notes.trim() } : {}),
    }),
    onSuccess: (res) => {
      const id = res.data?.data?.id;
      toast({ title: 'Offboarding started', description: 'Access is removed. Rotations stay pending until each device confirms.' });
      qc.invalidateQueries({ queryKey: ['offboarding'] });
      qc.invalidateQueries({ queryKey: ['users'] });
      qc.invalidateQueries({ queryKey: ['technicians'] });
      setConfirming(false);
      if (id) router.push(`/offboarding/${id}`);
    },
    onError: (e) => toast({ title: 'Offboarding failed', description: errMsg(e), variant: 'destructive' }),
  });

  const notRotated = preview ? preview.credentialsObtained.filter((c) => !rotateIds.includes(c.endpointId) && !c.rotatesAutomatically && !c.rotatedSinceDisclosure).length : 0;
  const knownUser = candidates.some((c) => c.id === userId);

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base"><UserMinus className="h-4 w-4" />Offboard someone</CardTitle>
        <CardDescription>Choose who, see exactly what will happen, then confirm.</CardDescription>
      </CardHeader>
      <CardContent className="space-y-5 text-sm">
        {canBusiness && canPlatform && (
          <div className="space-y-1.5">
            <Label>Scope</Label>
            <div className="flex flex-wrap gap-2">
              <Button size="sm" variant={scope === 'business' ? 'default' : 'outline'} onClick={() => { setScope('business'); setUserId(''); }}>
                One customer
              </Button>
              <Button size="sm" variant={scope === 'platform' ? 'default' : 'outline'} onClick={() => { setScope('platform'); setUserId(''); }}>
                Every customer (whole account)
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">
              {scope === 'business'
                ? 'Removes their access to one customer only: membership, device grants, technician assignments into it, unused tokens for its devices, and rotation of its devices.'
                : isPlatformAdmin
                  ? 'Removes every membership, assignment and group membership, and all unused tokens.'
                  : 'For MSP technician accounts (no customer of their own): every assignment and group membership, the account, all unused tokens.'}
            </p>
          </div>
        )}
        {!canBusiness && canPlatform && (
          <p className="text-xs text-muted-foreground">
            With &ldquo;Manage technician access&rdquo; you can offboard MSP technician accounts (people with no customer of their own) across every customer.
          </p>
        )}

        <div className="grid gap-3 sm:grid-cols-2">
          {scope === 'business' && (
            <div className="space-y-1.5">
              <Label>Customer</Label>
              {isPlatformAdmin ? (
                <Select value={pickedBusiness} onValueChange={(v) => { setPickedBusiness(v); setUserId(''); }}>
                  <SelectTrigger aria-label="Customer"><SelectValue placeholder="Choose a customer" /></SelectTrigger>
                  <SelectContent>{businesses.map((b) => <SelectItem key={b.id} value={b.id}>{b.name}</SelectItem>)}</SelectContent>
                </Select>
              ) : (
                <div className="rounded-md border bg-muted/30 px-3 py-2">{ownBusinessName ?? 'Your customer'}</div>
              )}
            </div>
          )}
          <div className="space-y-1.5">
            <Label>Person</Label>
            <Select value={userId} onValueChange={setUserId}>
              <SelectTrigger aria-label="Person"><SelectValue placeholder={scope === 'business' && !businessId ? 'Choose a customer first' : 'Choose a person'} /></SelectTrigger>
              <SelectContent>
                {!knownUser && userId && <SelectItem value={userId}>{preview?.subject.email ?? 'Selected person'}</SelectItem>}
                {candidates.map((c) => <SelectItem key={c.id} value={c.id}>{c.label}</SelectItem>)}
              </SelectContent>
            </Select>
            {scope === 'business' && (
              <p className="text-xs text-muted-foreground">
                Lists this customer&apos;s members. A technician with access here but no membership can be opened from a link with their user ID.
              </p>
            )}
          </div>
        </div>

        {ready && (loadingPreview ? (
          <p className="text-muted-foreground"><Loader2 className="mr-2 inline h-4 w-4 animate-spin" />Working out what this person has…</p>
        ) : previewError ? (
          <p className="text-destructive">{errMsg(previewError) ?? 'Could not prepare the offboarding.'}</p>
        ) : preview && (
          <PreviewBody
            preview={preview}
            rotate={rotateIds} setRotate={setRotate}
            suspend={suspend} setSuspend={setSuspend}
            notes={notes} setNotes={setNotes}
            notRotated={notRotated}
            onExecute={() => setConfirming(true)}
          />
        ))}
      </CardContent>

      <Dialog open={confirming} onOpenChange={(o) => !execute.isPending && setConfirming(o)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Offboard {preview?.subject.name}?</DialogTitle>
            <DialogDescription>
              {preview?.scope === 'business' ? 'Their access to this customer is removed now.' : 'Their access to every customer is removed now.'}
            </DialogDescription>
          </DialogHeader>
          <ul className="list-disc space-y-1 pl-5 text-sm">
            <li>{suspend ? 'Their account is suspended and every signed-in session ends.' : 'Their account stays active.'}</li>
            <li>
              {rotateIds.length
                ? `${rotateIds.length} device credential(s) will be rotated. Each stays pending, and the old password keeps working there, until the device confirms.`
                : 'No credentials will be rotated.'}
            </li>
            {notRotated > 0 && <li className="text-status-warning">{notRotated} device(s) they had a password for will NOT be rotated. That password keeps working.</li>}
            <li>Sessions already open are not ended.</li>
          </ul>
          <p className="text-xs text-muted-foreground">You may be asked to confirm your identity first.</p>
          <DialogFooter>
            <Button variant="outline" disabled={execute.isPending} onClick={() => setConfirming(false)}>Cancel</Button>
            <Button variant="destructive" disabled={execute.isPending} onClick={() => execute.mutate()}>
              {execute.isPending && <Loader2 className="mr-2 h-4 w-4 animate-spin" />}Offboard now
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </Card>
  );
}

function PreviewBody({
  preview, rotate, setRotate, suspend, setSuspend, notes, setNotes, notRotated, onExecute,
}: {
  preview: Preview;
  rotate: string[]; setRotate: (v: string[]) => void;
  suspend: boolean; setSuspend: (v: boolean) => void;
  notes: string; setNotes: (v: string) => void;
  notRotated: number;
  onExecute: () => void;
}) {
  const w = preview.willRevoke;
  const rows: { label: string; value: string }[] = [
    { label: preview.scope === 'business' ? 'Membership of this customer' : 'Customer memberships', value: w.membership ? 'Disabled' : 'None active' },
    { label: 'Per-device access grants', value: String(w.computerGrants) },
    { label: 'Technician assignments (direct)', value: String(w.technicianAssignments) },
    ...(preview.scope === 'platform' ? [{ label: 'Technician group memberships', value: String(w.groupMemberships) }] : []),
    {
      label: preview.scope === 'business' ? 'Unused launcher tokens (only those for this customer are revoked)' : 'Unused launcher tokens',
      value: preview.scope === 'business' ? `up to ${w.unredeemedLauncherTokens}` : String(w.unredeemedLauncherTokens),
    },
    { label: 'Unused connection grants', value: String(w.unredeemedConnectionGrants) },
    { label: 'Waiting support invitations', value: String(w.supportInvitations ?? 0) },
  ];
  const rotatable = preview.credentialsObtained.filter((c) => c.canRotate).map((c) => c.endpointId);

  return (
    <div className="space-y-5 border-t pt-4">
      <div>
        <div className="font-medium">{preview.subject.name}</div>
        <div className="text-xs text-muted-foreground">{preview.subject.email} · account {preview.subject.status.toLowerCase()}</div>
      </div>

      <section className="space-y-2">
        <h3 className="font-semibold">Access that will be removed</h3>
        <div className="divide-y rounded-md border">
          {rows.map((r) => (
            <div key={r.label} className="flex justify-between gap-3 px-3 py-1.5">
              <span className="text-muted-foreground">{r.label}</span><span className="font-medium">{r.value}</span>
            </div>
          ))}
        </div>
        {preview.scope === 'business' && (
          <p className="text-xs text-muted-foreground">
            If they reach this customer through a technician group, that access stays until they are removed from the group or the group&apos;s assignment is revoked. The result will say so.
          </p>
        )}
      </section>

      <section className="space-y-2">
        <h3 className="flex items-center gap-2 font-semibold"><KeyRound className="h-4 w-4" />Device passwords they obtained ({preview.credentialsObtained.length})</h3>
        <p className="text-xs text-muted-foreground">
          Removing access does not change these passwords. Every device whose password this person was shown, and that has not been rotated since, is rotated automatically. Tick any other device to rotate it too. Only devices with a Rem0te agent bound to them can be rotated from here.
        </p>
        {preview.credentialsObtained.length === 0 ? (
          <p className="text-muted-foreground">No record of this person revealing or being given a device password{preview.scope === 'business' ? ' in this customer' : ''}.</p>
        ) : (
          <>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={() => setRotate(rotatable)}>Select all that can rotate</Button>
              <Button size="sm" variant="ghost" onClick={() => setRotate([])}>Select none</Button>
            </div>
            <div className="divide-y rounded-md border">
              {preview.credentialsObtained.map((c) => {
                const auto = !!c.rotatesAutomatically;
                const on = auto || rotate.includes(c.endpointId);
                return (
                  <button
                    key={c.endpointId} type="button" disabled={!c.canRotate || auto}
                    onClick={() => setRotate(on ? rotate.filter((x) => x !== c.endpointId) : [...rotate, c.endpointId])}
                    className={cn('flex w-full items-start gap-3 px-3 py-2 text-left', c.canRotate ? 'hover:bg-muted/40' : 'cursor-not-allowed')}
                  >
                    <CheckBox on={on} disabled={!c.canRotate || auto} />
                    <span className="min-w-0 flex-1 space-y-0.5">
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="font-medium">{c.name}</span>
                        {preview.scope === 'platform' && c.businessName && <span className="text-xs text-muted-foreground">{c.businessName}</span>}
                        {c.online && connectivityOf(c.online, c.lastSeenAt) === 'agent_silent'
                          ? <Badge variant="warning" className="font-normal" title={connectivityHint('agent_silent')}><Wifi className="mr-1 h-3 w-3" />{connectivityLabel('agent_silent', c.lastSeenAt)}</Badge>
                          : c.online
                          ? <Badge variant="success" className="font-normal"><Wifi className="mr-1 h-3 w-3" />Online</Badge>
                          : <Badge variant="secondary" className="font-normal"><WifiOff className="mr-1 h-3 w-3" />Offline{c.lastSeenAt ? ` · seen ${formatDate(c.lastSeenAt)}` : ''}</Badge>}
                        {c.rotationAlreadyPending && <Badge variant="warning" className="font-normal">A rotation is already pending</Badge>}
                        {auto && <Badge variant="outline" className="font-normal">Rotates automatically: they were shown the password</Badge>}
                        {c.rotatedSinceDisclosure && <Badge variant="secondary" className="font-normal">Already rotated since they saw it</Badge>}
                      </span>
                      <span className="block text-xs text-muted-foreground">
                        {c.how.join(', ')} · last {formatDate(c.lastObtainedAt)}
                      </span>
                      {!c.canRotate && c.standardAgent && (
                        <span className="block text-xs text-status-warning" data-testid="offboarding-not-delivered">
                          Not delivered: standard agent, migrate to the signed agent. It is handed no rotation, so the password this person had keeps working on it.
                        </span>
                      )}
                      {!c.canRotate && !c.standardAgent && (
                        <span className="block text-xs text-status-warning">
                          Cannot rotate from here: no agent is bound to this device. Change its RustDesk password on the device itself.
                        </span>
                      )}
                      {c.canRotate && !c.online && on && (
                        <span className="block text-xs text-muted-foreground">Offline: the rotation stays pending, and the old password keeps working, until it comes back.</span>
                      )}
                    </span>
                  </button>
                );
              })}
            </div>
            {notRotated > 0 && (
              <p className="text-xs text-status-warning">
                {notRotated} device(s) will keep the password this person saw.
              </p>
            )}
          </>
        )}
      </section>

      {preview.sharedPasswords.length > 0 && (
        <section className="space-y-2 rounded-md border border-status-warning-base/40 bg-status-warning-soft p-3 text-status-warning">
          <h3 className="flex items-center gap-2 font-semibold"><AlertTriangle className="h-4 w-4" />Shared passwords</h3>
          <p className="text-xs">
            These devices use the same password. Rotating one changes only that one; the others keep the password this person may know.
            Rotate each of them (from its device page if it is not listed above).
          </p>
          {preview.sharedPasswords.map((g, i) => (
            <div key={i} className="flex flex-wrap gap-1">
              {g.computers.map((c) => (
                <Link key={c.endpointId} href={`/endpoints/${c.endpointId}`}>
                  <Badge variant="outline" className="border-status-warning-base/40 font-normal">{c.name}</Badge>
                </Link>
              ))}
            </div>
          ))}
        </section>
      )}

      <section className="space-y-2">
        <h3 className="font-semibold">Account</h3>
        <button
          type="button" disabled={!preview.canSuspendAccount}
          onClick={() => setSuspend(!suspend)}
          className={cn('flex items-start gap-3 rounded-md border p-2.5 text-left', preview.canSuspendAccount ? 'hover:bg-muted/40' : 'cursor-not-allowed')}
        >
          <CheckBox on={suspend} disabled={!preview.canSuspendAccount} />
          <span>
            <span className="block font-medium">Suspend the account and end every signed-in session</span>
            <span className="block text-xs text-muted-foreground">
              {preview.canSuspendAccount
                ? 'They cannot sign in to Rem0te at all. This does not end a RustDesk session already open.'
                : preview.suspendBlockedReason}
            </span>
          </span>
        </button>
      </section>

      <section className="space-y-1.5">
        <Label htmlFor="ob-notes">Notes (kept with the record)</Label>
        <Textarea id="ob-notes" rows={2} maxLength={1000} value={notes} onChange={(e) => setNotes(e.target.value)} />
      </section>

      <section className="space-y-1.5 rounded-md border bg-muted/40 p-3">
        <h3 className="flex items-center gap-2 font-semibold"><Info className="h-4 w-4" />What this does not do</h3>
        <ul className="list-disc space-y-1 pl-5 text-xs text-muted-foreground">
          {preview.limits.map((l) => <li key={l}>{l}</li>)}
        </ul>
      </section>

      <div className="flex justify-end">
        <Button variant="destructive" onClick={onExecute}><UserMinus className="mr-2 h-4 w-4" />Offboard…</Button>
      </div>
    </div>
  );
}
