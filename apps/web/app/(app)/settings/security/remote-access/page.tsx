'use client';

/**
 * Settings → Security → Remote access (0.162, §153).
 *
 * The remote access policy: may a Connect or a reveal hand out a device's
 * permanent RustDesk password? Owner decision of 2026-12-09: prefer verified
 * one-time access (Managed Secure Access, managed and verified); the
 * permanent password is a fallback, allowed only where a policy here allows
 * it. The most specific policy wins: a site, then the customer, then the
 * server. No policy means off. Every customer that existed at 0.162 was set
 * to allowed, so nothing stopped working.
 *
 * Who: the server-wide policy is a Platform Admin's; a customer's or a site's,
 * its Business Owner's or a Platform Admin's. The server checks it all.
 * Allowing the password may ask to confirm it is you (remote.fallback);
 * not allowing it never does. Every change is audited.
 *
 * The table below is what each way of connecting actually enforces
 * (lib/session-modes.ts, the API's own copy).
 *
 * 0.194 (§182): each policy also says how long after the permanent password
 * was last handed out a rotation is staged (rotate after use): off, 1–72
 * hours, or the next policy up; no policy anywhere is 24 hours. Turning it off
 * or a longer hold may ask to confirm it is you (remote.fallback); a shorter
 * hold never does. The server decides both.
 */
import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft } from 'lucide-react';
import { businessesApi, remoteAccessApi } from '@/lib/api-client';
import { usePermissions } from '@/lib/auth';
import { PageHeader } from '@/components/common/page-header';
import { StatusBadge } from '@/components/common/status-badge';
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { apiError } from '@/components/security-controls/shared';
import { SessionModeTable } from '@/components/security-controls/session-mode-table';
import { reauthSuffix, useAsks } from '@/lib/confirm-policy';

type Value = 'allowed' | 'off';
interface PolicyRow { id: string; scope: 'global' | 'business' | 'site'; passwordFallback: Value | null; rotateAfterUseHours: number | null; updatedAt: string }
interface Decision { value: Value; source: 'global' | 'business' | 'site' | 'default'; text: string }
interface Rotation { hours: number; source: 'global' | 'business' | 'site' | 'default'; text: string }
interface Overview {
  msaGrants: boolean;
  defaultValue: Value;
  defaultRotateAfterUseHours: number;
  maxRotateAfterUseHours: number;
  global: PolicyRow | null;
  globalRotation: Rotation;
  mayEditGlobal: boolean;
  business: null | {
    id: string; name: string; policy: PolicyRow | null; effective: Decision; rotation: Rotation; mayEdit: boolean;
    sites: { id: string; name: string; policy: PolicyRow | null; effective: Decision; rotation: Rotation }[];
  };
  /** 0.205 (§199): what rotate after use is doing, in counts. */
  rotationQueue?: RotationQueue;
}
interface RotationQueue {
  enabled: boolean;
  pending: number; overdue: number; failed: number; retrying: number; held: number;
  overdueHours: number; maxAttempts: number;
  lastRunAt: string | null;
  lastPass: null | { passes: number; wraps: number; lastWrapAt: string | null; visited: number; staged: number; held: number; failed: number; notDue: number };
}

const when = (iso: string | null) => (iso ? new Date(iso).toLocaleString() : 'never');

/**
 * Rotate after use, in counts (0.205, §199). A staged rotation is not done
 * until the device acknowledges it, so pending and overdue are counted
 * separately from staged, and a staging the sweep gave up on is counted as
 * failed, never hidden.
 */
function RotationQueueCard({ q, scopeName }: { q: RotationQueue; scopeName: string }) {
  const n = (v: number, one: string, many = `${one}s`) => `${v} ${v === 1 ? one : many}`;
  return (
    <Card data-testid="remote-access-rotation-queue">
      <CardHeader>
        <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
          Rotation after use: {scopeName}
          {q.overdue + q.failed > 0
            ? <StatusBadge tone="warning" label={`${q.overdue + q.failed} need attention`} data-testid="remote-access-rotation-queue-state" />
            : <StatusBadge tone="success" label="Nothing overdue or failed" data-testid="remote-access-rotation-queue-state" />}
        </CardTitle>
        <CardDescription>
          A staged rotation is done only when the device acknowledges it. Overdue is pending for more than {q.overdueHours} hours; failed is a rotation the sweep
          could not stage after {q.maxAttempts} attempts and no longer retries. Overdue and failed devices are on the dashboard&apos;s work queue.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-1 text-sm">
        <ul className="grid gap-1 sm:grid-cols-2" data-testid="remote-access-rotation-queue-counts">
          <li>{n(q.pending, 'rotation')} staged, waiting for the device to acknowledge</li>
          <li>{n(q.overdue, 'rotation')} overdue</li>
          <li>{n(q.retrying, 'device')} retrying after a failed staging</li>
          <li>{n(q.failed, 'device')} failed: rotate these by hand</li>
          <li>{n(q.held, 'device')} held by a remote containment pause</li>
        </ul>
        <p className="text-xs text-muted-foreground" data-testid="remote-access-rotation-queue-sweep">
          {q.enabled ? `Last pass: ${when(q.lastRunAt)}.` : 'The rotate-after-use sweep is switched off on this server (ROTATE_AFTER_USE_SWEEP=off): nothing is rotated automatically.'}
          {q.enabled && q.lastPass ? ` It visited ${n(q.lastPass.visited, 'device')} and staged ${q.lastPass.staged}; it has gone round every device ${n(q.lastPass.wraps, 'time')}, last ${when(q.lastPass.lastWrapAt)}.` : ''}
        </p>
      </CardContent>
    </Card>
  );
}

const HOUR_CHOICES = [1, 2, 4, 8, 12, 24, 48, 72];
const INHERIT = '__inherit';
const hoursWords = (h: number) => (h === 0 ? 'off' : `${h} hour${h === 1 ? '' : 's'}`);

const SOURCE: Record<Decision['source'], string> = { global: 'server-wide policy', business: "customer's policy", site: "site's policy", default: 'default: no policy' };

function ValueBadge({ v, testId }: { v: Value; testId?: string }) {
  return <StatusBadge tone={v === 'allowed' ? 'warning' : 'success'} label={v === 'allowed' ? 'Permanent password allowed' : 'Permanent password not handed out'} data-testid={testId} />;
}

/** One policy row: allow, not allow, or remove so the next one up applies. */
function PolicyControls({ row, target, mayEdit, onDone, testId }: {
  row: PolicyRow | null;
  target: { scope: 'global' | 'business' | 'site'; businessId?: string; siteId?: string };
  mayEdit: boolean;
  onDone: (ok: boolean, text: string) => void;
  testId: string;
}) {
  const qc = useQueryClient();
  const ask = useAsks('remote.fallback');
  const done = (text: string) => { onDone(true, text); qc.invalidateQueries({ queryKey: ['remote-access'] }); };
  const set = useMutation({
    mutationFn: (v: Value) => remoteAccessApi.set({ ...target, passwordFallback: v }),
    onSuccess: (_r, v) => done(v === 'allowed' ? 'The permanent password may now be handed out where this policy governs. Every release is audited.' : 'The permanent password is no longer handed out where this policy governs. Legacy Connect opens RustDesk without it.'),
    onError: (e) => onDone(false, apiError(e).message),
  });
  const remove = useMutation({
    mutationFn: () => remoteAccessApi.remove(row!.id),
    onSuccess: () => done('The policy is removed; the next one up applies.'),
    onError: (e) => onDone(false, apiError(e).message),
  });
  if (!mayEdit) return null;
  const busy = set.isPending || remove.isPending;
  return (
    <div className="flex flex-wrap gap-2" data-testid={testId}>
      {row?.passwordFallback !== 'allowed' && (
        <Button size="sm" variant="outline" disabled={busy} onClick={() => set.mutate('allowed')}>{`Allow the permanent password${reauthSuffix(ask)}`}</Button>
      )}
      {row?.passwordFallback !== 'off' && (
        <Button size="sm" disabled={busy} onClick={() => set.mutate('off')}>Do not hand it out</Button>
      )}
      {row && target.scope !== 'business' && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => remove.mutate()}>{`Remove this policy${removeMayAsk(row) ? reauthSuffix(ask) : ''}`}</Button>
      )}
      {row && target.scope === 'business' && (
        <Button size="sm" variant="ghost" disabled={busy} onClick={() => remove.mutate()}>{`Use the server-wide policy${removeMayAsk(row) ? reauthSuffix(ask) : ''}`}</Button>
      )}
    </div>
  );
}

/** Removing a row may loosen either setting; the server decides whether it asks. */
const removeMayAsk = (row: PolicyRow) => (row.passwordFallback !== null && row.passwordFallback !== 'allowed') || row.rotateAfterUseHours !== null;

/**
 * Rotate after use for one policy: the next policy up, off, or a number of
 * hours. Choosing "the next policy up" on a row that sets nothing else
 * removes the row.
 */
function RotationControl({ row, target, mayEdit, onDone, effective, id }: {
  row: PolicyRow | null;
  target: { scope: 'global' | 'business' | 'site'; businessId?: string; siteId?: string };
  mayEdit: boolean;
  onDone: (ok: boolean, text: string) => void;
  effective: Rotation;
  id: string;
}) {
  const qc = useQueryClient();
  const ask = useAsks('remote.fallback');
  const save = useMutation({
    mutationFn: (v: number | null) => (v === null && row && row.passwordFallback === null
      ? remoteAccessApi.remove(row.id)
      : remoteAccessApi.set({ ...target, rotateAfterUseHours: v })),
    onSuccess: (_r, v) => {
      onDone(true, v === null ? 'Rotate after use now comes from the next policy up.'
        : v === 0 ? 'A handed-out permanent password is no longer rotated automatically where this policy governs.'
          : `A rotation is now staged ${hoursWords(v)} after the permanent password was last handed out, where this policy governs. It takes effect when the device acknowledges it and never ends an open session.`);
      qc.invalidateQueries({ queryKey: ['remote-access'] });
    },
    onError: (e) => onDone(false, apiError(e).message),
  });
  const current = row?.rotateAfterUseHours ?? null;
  const value = current === null ? INHERIT : String(current);
  return (
    <div className="space-y-1">
      <Label htmlFor={id}>Rotate after use</Label>
      <div className="flex flex-wrap items-center gap-2">
        <Select value={value} disabled={!mayEdit || save.isPending} onValueChange={(v) => save.mutate(v === INHERIT ? null : Number(v))}>
          <SelectTrigger id={id} className="w-64"><SelectValue /></SelectTrigger>
          <SelectContent>
            <SelectItem value={INHERIT}>{target.scope === 'global' ? 'Not set (the default)' : 'The next policy up'}</SelectItem>
            <SelectItem value="0">Off: never rotate automatically</SelectItem>
            {HOUR_CHOICES.map((h) => <SelectItem key={h} value={String(h)}>{`${hoursWords(h)} after it was handed out`}</SelectItem>)}
          </SelectContent>
        </Select>
        <span className="text-xs text-muted-foreground" data-testid={`${id}-effective`}>Now: {hoursWords(effective.hours)} ({SOURCE[effective.source]}).</span>
      </div>
      {mayEdit && ask && <p className="text-xs text-muted-foreground">Turning it off, or a longer hold, asks you to confirm it is you. A shorter hold never does.</p>}
    </div>
  );
}

export default function RemoteAccessPage() {
  const { user, isPlatformAdmin, isBusinessOwner, canManageTechnicians, technician } = usePermissions();
  const allowed = !technician && (!!isPlatformAdmin || !!canManageTechnicians || !!isBusinessOwner);
  const [businessId, setBusinessId] = useState<string>('');
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const onDone = (ok: boolean, text: string) => setNotice({ ok, text });
  const { data: businesses = [] } = useQuery<{ id: string; name: string }[]>({
    queryKey: ['businesses', ''],
    queryFn: () => businessesApi.list().then((r) => r.data?.data ?? []),
    enabled: !!isPlatformAdmin || !!canManageTechnicians,
  });
  const { data, error } = useQuery<Overview>({
    queryKey: ['remote-access', businessId || 'own'],
    queryFn: () => remoteAccessApi.overview(businessId || undefined).then((r) => r.data.data),
    enabled: allowed, retry: false,
  });
  if (!user) return null;
  return (
    <div className="max-w-5xl space-y-4 p-4 md:p-6" data-testid="remote-access-page">
      <Link href="/settings" className="inline-flex items-center text-sm text-muted-foreground hover:underline"><ArrowLeft className="mr-1 h-4 w-4" />Settings</Link>
      <PageHeader title="Remote access" description="Whether a Connect may hand out a device's permanent RustDesk password, and what each way of connecting actually enforces." />
      {!allowed && <p className="text-sm text-muted-foreground">The remote access policy is visible to Platform Admins, technician managers and Business Owners, from their own account.</p>}
      {notice && <div role="status" className={`rounded-md border p-3 text-sm ${notice.ok ? 'border-status-success-base/40 bg-status-success-soft text-status-success' : 'border-destructive/40 bg-destructive/10 text-status-critical'}`}>{notice.text}</div>}
      {error ? <p className="text-sm text-muted-foreground">{apiError(error).message}</p> : null}
      {data && (
        <>
          <Card>
            <CardContent className="space-y-2 pt-6 text-sm text-muted-foreground">
              <p>
                Verified one-time access is preferred: on a device that is managed and verified under Managed Secure Access, Connect issues a signed grant with a
                one-time password and the permanent password is never handed out. Everywhere else Connect is Legacy, and the permanent password is a fallback this
                policy allows or not. Without it, Connect still opens RustDesk, but a device installed by Rem0te accepts only its permanent password, so in practice
                Legacy Connect does not sign in there.
              </p>
              <p data-testid="remote-access-msa-line">
                {data.msaGrants
                  ? 'Managed Secure Access is switched on on this server (for testing): only devices a Platform Admin moved in and verified use one-time access.'
                  : 'Managed Secure Access is off on this server (MSA_GRANTS), so every device connects the Legacy way and this policy decides whether the permanent password is handed out.'}
                {' '}The most specific policy wins: a site, then the customer, then the server. With none, the permanent password is not handed out.
                This policy binds everyone, Platform Admins included; a preset technician is never handed the password either way.
              </p>
            </CardContent>
          </Card>

          <Card data-testid="remote-access-global">
            <CardHeader>
              <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
                Server-wide
                {data.global?.passwordFallback ? <ValueBadge v={data.global.passwordFallback} testId="remote-access-global-state" /> : <StatusBadge tone="neutral" label={data.global ? 'Fallback not set' : 'No policy'} data-testid="remote-access-global-state" />}
              </CardTitle>
              <CardDescription>Applies to every customer without a policy of its own, including customers added later. Only a Platform Admin changes it.</CardDescription>
            </CardHeader>
            <CardContent>
              <div className="space-y-4">
                <PolicyControls row={data.global} target={{ scope: 'global' }} mayEdit={data.mayEditGlobal} onDone={onDone} testId="remote-access-global-controls" />
                <RotationControl row={data.global} target={{ scope: 'global' }} mayEdit={data.mayEditGlobal} onDone={onDone} effective={data.globalRotation} id="remote-access-global-rotation" />
              </div>
            </CardContent>
          </Card>

          {(isPlatformAdmin || canManageTechnicians) && (
            <div className="space-y-1">
              <Label htmlFor="remote-access-business">Customer</Label>
              <Select value={businessId || '__none'} onValueChange={(v) => setBusinessId(v === '__none' ? '' : v)}>
                <SelectTrigger id="remote-access-business" className="w-72"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="__none">Choose a customer…</SelectItem>
                  {businesses.map((b) => <SelectItem key={b.id} value={b.id}>{b.name}</SelectItem>)}
                </SelectContent>
              </Select>
            </div>
          )}

          {data.business && (
            <Card data-testid="remote-access-business-card">
              <CardHeader>
                <CardTitle className="flex flex-wrap items-center gap-2 text-sm">
                  {data.business.name}
                  <ValueBadge v={data.business.effective.value} testId="remote-access-business-state" />
                </CardTitle>
                <CardDescription>From the {SOURCE[data.business.effective.source]}. {data.business.effective.text} {data.business.rotation.text}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-4 text-sm">
                <PolicyControls row={data.business.policy} target={{ scope: 'business', businessId: data.business.id }} mayEdit={data.business.mayEdit} onDone={onDone} testId="remote-access-business-controls" />
                <RotationControl row={data.business.policy} target={{ scope: 'business', businessId: data.business.id }} mayEdit={data.business.mayEdit} onDone={onDone} effective={data.business.rotation} id="remote-access-business-rotation" />
                {data.business.sites.length > 0 && (
                  <div className="space-y-2">
                    <p className="font-medium">Sites</p>
                    <ul className="divide-y rounded-md border" data-testid="remote-access-sites">
                      {data.business.sites.map((s) => (
                        <li key={s.id} className="flex flex-wrap items-center justify-between gap-2 px-3 py-2" data-site={s.id}>
                          <div className="min-w-0">
                            <p className="font-medium">{s.name}</p>
                            <p className="text-xs text-muted-foreground">Fallback from the {SOURCE[s.effective.source]}: {s.effective.value === 'allowed' ? 'permanent password allowed' : 'not handed out'}. Rotate after use: {hoursWords(s.rotation.hours)}, from the {SOURCE[s.rotation.source]}.</p>
                          </div>
                          <div className="flex flex-wrap items-end gap-3">
                            <PolicyControls row={s.policy} target={{ scope: 'site', businessId: data.business!.id, siteId: s.id }} mayEdit={data.business!.mayEdit} onDone={onDone} testId={`remote-access-site-${s.id}`} />
                            <RotationControl row={s.policy} target={{ scope: 'site', businessId: data.business!.id, siteId: s.id }} mayEdit={data.business!.mayEdit} onDone={onDone} effective={s.rotation} id={`remote-access-site-${s.id}-rotation`} />
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                )}
              </CardContent>
            </Card>
          )}

          {data.rotationQueue && <RotationQueueCard q={data.rotationQueue} scopeName={data.business ? data.business.name : 'every customer'} />}

          <Card>
            <CardHeader>
              <CardTitle className="text-sm">What each way of connecting enforces</CardTitle>
              <CardDescription>
                Legacy blocks new sessions only partly, and ends open sessions only all at once, through Unlock remote desktop. Managed Secure Access ends a live session once the agent polls. A device&apos;s own page says which way its Connect goes.
              </CardDescription>
            </CardHeader>
            <CardContent><SessionModeTable /></CardContent>
          </Card>
        </>
      )}
    </div>
  );
}
