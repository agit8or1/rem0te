'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { patchingApi, type PatchPolicySettingInput } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { useToast } from '@/hooks/use-toast';
import { useConfirm } from '@/components/providers/confirm-provider';
import { PATCHING_REASON_BOUNDS } from '@/lib/reason-field';
import { formatDate } from '@/lib/utils';
import { CLASS_NAMES, DEFAULT_POLICY_CLASSES, DRIVERS_CLASS, POLICY_STATUS, describeWindow, type PolicyWindowInput } from '@/lib/patching';
import { WindowEditor, defaultWindowDraft, draftReady, windowFromDraft } from '@/components/patching/window-editor';
import { PolicyTemplatePicker, templateWindow } from '@/components/patching/policy-template';
import { RebootChoice, type RebootRule } from '@/components/patching/patch-reboot-choice';
import { PolicyRestartEditor, defaultPolicyRestart, policyRestartBody, policyRestartReady } from '@/components/patching/policy-restart';
import { ExpiryChoice } from '@/components/policies/expiry-choice';
import { defaultExpiryDraft, REVIEW_STATE_WORDS, type ReviewState } from '@/lib/policy-expiry';
import { EFFECTIVE_LABEL, type EffectivePolicy } from '@/components/patching/patch-policy-setting';
import { Building2, Loader2, Plus } from 'lucide-react';
import { describeOccurrence } from '@/lib/tasks';
import { MAX_PER_PLAN, StagingChoice } from '@/components/patching/staging-choice';
import { useApprovalMode } from '@/hooks/use-approval-mode';
import { DIRECT_DEFAULT_REASON } from '@/lib/direct-mode';

/**
 * Company-wide and assignable patch policies (0.50), and every computer's
 * Patch policy setting, for one business.
 *
 * The portal writes each revision's computers itself and proposes a
 * revision when the computers change (or, for a revision made before 0.63, when
 * it nears its expiry; every revision from 0.63 never expires).
 * By default (0.62) they all install together in the window; with "Test on
 * one computer first", a canary it picks and the rest in rings of at most 25
 * that wait for it. Each revision is an ordinary signed policy, admitted on
 * the approval signer like one made by hand.
 */

interface LeftOut { endpointId: string; hostname: string; code: string; message: string }
interface Series {
  id: string; scope: SeriesScope; targetId?: string | null; target?: string | null; name: string; status: 'active' | 'retired'; createdAt: string; retireReason: string | null;
  settings: { window: PolicyWindowInput; reboot: string; staging?: 'none' | 'canary' };
  computersSetToUse: number;
  /** 0.188 (§178): the never-expire exception and its review, when the series carries one. */
  neverExpire?: { review: ReviewState; reviewDueAt: string | null } | null;
  /** 0.52: when the running revision next installs (null when nothing runs, or it expires first). */
  nextWindow?: { start: string; end: string } | null;
  /** 0.54: installs and restarts in plain words, and the next restart window. */
  schedule?: string | null; nextRestartWindow?: { start: string; end: string } | null;
  lastCheck: { at: string; code: string; message: string; members: number; rings: number[]; canary: { hostname: string; why: string } | null; leftOut: LeftOut[]; lastRingOnly: string[]; promotion?: { code: string; message: string } | null } | null;
  revisions: { id: string; revision: number; status: string; expiresAt: string | null; createdAt: string; running: boolean; computers: number; approvalUrl: string }[];
  bounds: { revisionMinutes: number; settleMinutes: number; maxComputers: number };
  mayManage: boolean;
}
interface Targets { groups: { id: string; name: string }[]; sites: { id: string; name: string }[]; tags: string[] }
interface Listing { series: Series[]; computers: { id: string; hostname: string; mode: 'inherit' | 'exclude' | 'policy'; seriesId: string | null; effective: EffectivePolicy['effective'] }[]; targets?: Targets; mayManage: boolean; mayEdit: boolean }
type SeriesScope = 'business' | 'assigned' | 'group' | 'tag' | 'site';
type TargetKind = 'group' | 'tag' | 'site';
/** 0.304: what each kind of series is called in the console. */
const SCOPE_WORD: Record<SeriesScope, string> = { business: 'company-wide', assigned: 'assignable', group: 'device group', tag: 'tag', site: 'site' };

const selectClass = 'h-8 rounded-md border border-input bg-background px-2 text-xs';
function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

export function CompanyPoliciesCard({ businessId }: { businessId: string }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const [creating, setCreating] = useState<'business' | 'assigned' | 'target' | null>(null);
  const { data, isLoading } = useQuery({
    queryKey: ['patch-series', businessId],
    queryFn: () => patchingApi.series(businessId).then((r) => r.data.data as Listing),
    refetchInterval: 30_000,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['patch-series', businessId] });
  const retire = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) => patchingApi.retireSeries(id, reason),
    onSuccess: () => { refresh(); toast({ title: 'Policy retired', description: 'Its revisions are revoked on the approval signer; nothing more is proposed under it.' }); },
    onError: (e) => toast({ title: 'Not retired', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  // 0.249 (ux.patching-reason-prompts): the console's own dialog, not window.prompt; the bounds are the API's (3 to 300 characters, trimmed).
  const confirmAsk = useConfirm();
  const askRetire = async (s: Series) => {
    const reason = await confirmAsk({
      title: `Retire “${s.name}”?`,
      description: 'It cannot be undone: its revisions are revoked on the approval signer and nothing more is proposed under it.',
      confirmLabel: 'Retire policy', destructive: true,
      reason: { label: 'Why retire it?', hint: 'Recorded in the audit log and shown on the retired policy.', ...PATCHING_REASON_BOUNDS },
    });
    if (reason !== null) retire.mutate({ id: s.id, reason });
  };
  const setting = useMutation({
    mutationFn: ({ id, body }: { id: string; body: PatchPolicySettingInput }) => patchingApi.setEndpointPolicy(id, body),
    onSuccess: () => { refresh(); toast({ title: 'Patch policy saved', description: 'It applies by revision.' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const active = (data?.series ?? []).filter((s) => s.status === 'active');
  const hasBusiness = active.some((s) => s.scope === 'business');
  const assigned = active.filter((s) => s.scope === 'assigned');

  return (
    <>
      {creating && <CreateSeries businessId={businessId} scope={creating} computers={data?.computers ?? []} targets={data?.targets ?? { groups: [], sites: [], tags: [] }} onDone={() => { setCreating(null); refresh(); }} />}
      <Card className="mb-4" data-testid="company-policies">
        <CardHeader className="pb-3 flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
          <CardTitle className="text-sm flex items-center gap-2"><Building2 className="h-4 w-4" />Company-wide patch policy</CardTitle>
          {data?.mayManage && !creating && (
            <div className="flex flex-wrap gap-2">
              {!hasBusiness && <Button size="sm" variant="outline" onClick={() => setCreating('business')}><Plus className="h-4 w-4 mr-1" />Company-wide policy</Button>}
              <Button size="sm" variant="outline" onClick={() => setCreating('assigned')}><Plus className="h-4 w-4 mr-1" />Assignable policy</Button>
              <Button size="sm" variant="outline" data-testid="series-new-target" onClick={() => setCreating('target')}><Plus className="h-4 w-4 mr-1" />Group, tag or site policy</Button>
            </div>
          )}
        </CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p className="text-xs text-muted-foreground">
            A company-wide policy covers every device of the customer whose Patch policy is Inherit: Windows, on the signed agent, not archived. They all install together in the window — or, with &ldquo;Test on one device first&rdquo;, the portal picks a test device (the one that checks in most reliably, unless you chose one) and puts the rest in rings of at most 25 that wait for it. It proposes a new revision when devices join or leave. Each revision expires after 90 days and is renewed by a new revision a week before, approved as before — unless the policy was made to never expire, an exception reviewed every 90 days. Each revision is a signed, closed list, admitted on the approval signer exactly like a policy made by hand. An assignable policy covers only the devices set to use it — a separate policy for servers, say. A group, tag or site policy covers the Inherit devices its target holds (a group before a tag before a site, each before the company-wide one); each revision copies the members as they are then.
          </p>
          {isLoading || !data ? <p className="text-muted-foreground">Loading…</p> : data.series.length === 0 ? <p className="text-muted-foreground">None yet.</p> : data.series.map((s) => (
            <div key={s.id} className="rounded-md border p-3 space-y-2">
              <div className="flex flex-wrap items-center gap-2">
                <strong>{s.name}</strong>
                <Badge variant="outline">{SCOPE_WORD[s.scope] ?? s.scope}{s.target ? `: ${s.target}` : ''}</Badge>
                <Badge variant={s.status === 'active' ? 'success' : 'outline'}>{s.status}</Badge>
                <Badge variant="outline" data-testid="series-staging">{s.settings.staging === 'none' ? 'all at once' : 'one device first'}</Badge>
                <span className="text-xs text-muted-foreground">{s.schedule ?? `${describeWindow(s.settings.window)} · ${s.settings.reboot === 'never' ? 'never restarts' : 'restarts if required, in the window'}`} {s.scope === 'assigned' ? ` · ${s.computersSetToUse} device(s) set to use it` : ''}{s.neverExpire ? ` · never expires (exception) · ${REVIEW_STATE_WORDS[s.neverExpire.review]}${s.neverExpire.reviewDueAt ? `, review due ${formatDate(s.neverExpire.reviewDueAt)}` : ''}` : ''}</span>
                {s.nextRestartWindow && <span className="w-full text-xs" data-testid="series-next-restart">Next restart window: <strong>{describeOccurrence(s.nextRestartWindow, s.settings.window.timezone)}</strong></span>}
                <span className="w-full text-xs" data-testid="series-next-window">{s.nextWindow ? <>Next install window: <strong>{describeOccurrence(s.nextWindow, s.settings.window.timezone)}</strong></> : <span className="text-muted-foreground">No install window coming up{s.status === 'active' ? ' — no revision is running' : ''}.</span>}</span>
                {s.status === 'active' && s.mayManage && (
                  <Button size="sm" variant="ghost" className="ml-auto" disabled={retire.isPending} onClick={() => askRetire(s)}>Retire</Button>
                )}
              </div>
              {s.status === 'retired' && s.retireReason && <p className="text-xs text-muted-foreground">Retired: {s.retireReason}</p>}
              {s.lastCheck && s.status === 'active' && (
                <div className="text-xs space-y-1">
                  <p><span className="text-muted-foreground">Last check {formatDate(s.lastCheck.at)}:</span> {s.lastCheck.message}</p>
                  {s.lastCheck.promotion && <p><span className="text-muted-foreground">Take-over:</span> {s.lastCheck.promotion.message}</p>}
                  {s.lastCheck.members > 0 && <p className="text-muted-foreground">Next revision would name {s.lastCheck.members} device(s){s.settings.staging === 'none' ? `, all at once${s.lastCheck.rings.length > 1 ? ` (plans of ${s.lastCheck.rings.join(', ')})` : ''}` : ` in rings of ${s.lastCheck.rings.join(', ')}`}{s.lastCheck.canary ? `; test device ${s.lastCheck.canary.hostname} (${s.lastCheck.canary.why})` : ''}{s.lastCheck.lastRingOnly.length ? `; in the last ring only, with no result key: ${s.lastCheck.lastRingOnly.join(', ')}` : ''}.</p>}
                  {s.lastCheck.leftOut.length > 0 && (
                    <details><summary className="cursor-pointer">Left out: {s.lastCheck.leftOut.length} device(s)</summary>
                      <ul className="mt-1 space-y-0.5">{s.lastCheck.leftOut.map((x) => <li key={x.endpointId}><Link className="underline" href={`/endpoints/${x.endpointId}`}>{x.hostname}</Link> — {x.message}</li>)}</ul>
                    </details>
                  )}
                </div>
              )}
              {s.revisions.length > 0 && (
                <ul className="text-xs space-y-0.5">
                  {s.revisions.map((r) => (
                    <li key={r.id} className="flex flex-wrap items-center gap-2">
                      <Link className="underline" href={`/patching/policies/${r.id}`}>Revision {r.revision}</Link>
                      <Badge variant={POLICY_STATUS[r.status] ?? 'outline'}>{r.status.toLowerCase().replace(/_/g, ' ')}</Badge>
                      {r.running && <Badge variant="secondary">running</Badge>}
                      <span className="text-muted-foreground">{r.computers} device(s) · proposed {formatDate(r.createdAt)}{r.expiresAt ? ` · expires ${formatDate(r.expiresAt)}` : ' · never expires'}</span>
                    </li>
                  ))}
                </ul>
              )}
              <p className="text-xs text-muted-foreground">Bounds: a change is proposed after it has held {s.bounds.settleMinutes} min, at most one revision pass per {s.bounds.revisionMinutes} min for the customer, never during a deployment; at most {s.bounds.maxComputers} devices.</p>
            </div>
          ))}

          {data && data.computers.length > 0 && (
            <details>
              <summary className="cursor-pointer text-xs font-medium">Each device&apos;s Patch policy ({data.computers.length})</summary>
              <div className="mt-2 space-y-1">
                {data.computers.map((c) => {
                  const st = EFFECTIVE_LABEL[c.effective.state];
                  const value = c.mode === 'policy' ? `policy:${c.seriesId}` : c.mode;
                  return (
                    <div key={c.id} className="flex flex-wrap items-center gap-2 text-xs">
                      <select aria-label={`Patch policy for ${c.hostname}`} className={selectClass} value={value} disabled={!data.mayEdit || setting.isPending}
                        onChange={(e) => { const v = e.target.value; setting.mutate({ id: c.id, body: v.startsWith('policy:') ? { mode: 'policy', seriesId: v.slice(7) } : { mode: v as 'inherit' | 'exclude' } }); }}>
                        <option value="inherit">Inherit</option>
                        <option value="exclude">Exclude</option>
                        {assigned.map((s) => <option key={s.id} value={`policy:${s.id}`}>Use &quot;{s.name}&quot;</option>)}
                        {c.mode === 'policy' && !assigned.some((s) => s.id === c.seriesId) && <option value={value}>Use a retired policy</option>}
                      </select>
                      <Link className="underline" href={`/endpoints/${c.id}`}>{c.hostname}</Link>
                      <Badge variant={st.variant}>{st.label}</Badge>
                      <span className="text-muted-foreground">{c.effective.why}</span>
                    </div>
                  );
                })}
              </div>
            </details>
          )}
        </CardContent>
      </Card>
    </>
  );
}

function CreateSeries({ businessId, scope: kind, computers, targets, onDone }: { businessId: string; scope: 'business' | 'assigned' | 'target'; computers: Listing['computers']; targets: Targets; onDone: () => void }) {
  const { toast } = useToast();
  const [name, setName] = useState('');
  // 0.304: a group, tag or site policy names its target; its revisions copy the target's members.
  const [targetKind, setTargetKind] = useState<TargetKind>('group');
  const [targetId, setTargetId] = useState('');
  const scope: SeriesScope = kind === 'target' ? targetKind : kind;
  const choices = targetKind === 'tag' ? targets.tags.map((t) => ({ id: t, name: t })) : targets[targetKind === 'group' ? 'groups' : 'sites'];
  // 0.62: all at once unless "Test on one computer first" is ticked.
  const [testFirst, setTestFirst] = useState(false);
  const direct = useApprovalMode({ businessId }) === 'direct';
  const [classes, setClasses] = useState<Set<string>>(new Set(DEFAULT_POLICY_CLASSES));
  const [win, setWin] = useState(defaultWindowDraft);
  const [soakHours, setSoakHours] = useState(24);
  const [failureThreshold, setFailureThreshold] = useState(0);
  const [reboot, setReboot] = useState<RebootRule>('never');
  const [restart, setRestart] = useState(defaultPolicyRestart);
  const [canary, setCanary] = useState('');
  const [reason, setReason] = useState('');
  const [expiry, setExpiry] = useState(defaultExpiryDraft);
  const toggle = (set: Set<string>, v: string, on: boolean) => { const n = new Set(set); if (on) n.add(v); else n.delete(v); return n; };
  const create = useMutation({
    mutationFn: () => patchingApi.createSeries({
      businessId, scope, ...(kind === 'target' ? { targetId } : {}), name: name.trim(), allow: { classifications: [...classes] }, staging: testFirst ? 'canary' : 'none',
      // All at once: no soak, and one computer's failure does not hold the rest of the window back.
      soakHours: testFirst ? soakHours : 0, failureThreshold: testFirst ? failureThreshold : MAX_PER_PLAN,
      reboot, reason: direct ? (reason.trim() || DIRECT_DEFAULT_REASON) : reason.trim(),
      window: windowFromDraft(win), ...policyRestartBody(restart, reboot), ...(testFirst && canary ? { canaryEndpointId: canary } : {}),
      // 0.188 (§178): revisions expire (90 days, renewed by revision) unless the exception is ticked.
      ...(expiry.never ? { neverExpires: true as const } : {}),
    }),
    onSuccess: () => {
      toast({
        title: `${SCOPE_WORD[scope].charAt(0).toUpperCase()}${SCOPE_WORD[scope].slice(1)} policy created`,
        description: scope !== 'assigned'
          ? (direct ? 'It is active now (direct mode) for the devices it covers.' : 'Its first revision is proposed on the approval signer once it covers a device.')
          : (direct ? 'Set devices to use it; it is active for them as soon as they are (direct mode).' : 'Set devices to use it; its first revision follows.'),
      });
      onDone();
    },
    onError: (e) => toast({ title: 'Not created', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const ok = (kind !== 'target' || !!targetId) && name.trim().length >= 3 && classes.size > 0 && draftReady(win) && policyRestartReady(restart) && (direct || reason.trim().length >= 3);
  return (
    <Card className="mb-4">
      <CardHeader className="pb-3"><CardTitle className="text-sm">New {kind === 'target' ? 'group, tag or site' : SCOPE_WORD[scope]} patch policy</CardTitle></CardHeader>
      <CardContent className="space-y-4 text-sm">
        {/* 0.94 (UX P1-8): never sets a restart or a test device, never creates the policy. */}
        <PolicyTemplatePicker id="ser" onApply={(t) => {
          if (!name.trim()) setName(t.name);
          setClasses(new Set(t.classes)); setTestFirst(t.testFirst);
          setSoakHours(t.testFirst ? t.soakHours : 24); setFailureThreshold(t.failureThreshold); setWin((w) => templateWindow(t, w));
        }} />
        {kind === 'target' && (
          <div className="flex flex-wrap gap-3" data-testid="ser-target">
            <div className="space-y-1"><Label htmlFor="ser-target-kind" className="text-xs">Covers</Label>
              <select id="ser-target-kind" className={`${selectClass} h-9`} value={targetKind} onChange={(e) => { setTargetKind(e.target.value as TargetKind); setTargetId(''); }}>
                <option value="group">A device group</option><option value="tag">A tag</option><option value="site">A site</option>
              </select></div>
            <div className="space-y-1"><Label htmlFor="ser-target-id" className="text-xs">Which</Label>
              <select id="ser-target-id" className={`${selectClass} h-9`} value={targetId} onChange={(e) => setTargetId(e.target.value)}>
                <option value="">Choose…</option>
                {choices.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
              </select></div>
            <p className="w-full text-xs text-muted-foreground">Each revision names the devices it holds then, approved as usual. A device that joins waits for the next revision; one that leaves is left out at once.</p>
          </div>
        )}
        <div className="max-w-md space-y-1"><Label htmlFor="ser-name" className="text-xs">Name</Label><Input id="ser-name" maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder={scope === 'business' ? 'e.g. All devices, Saturday night' : 'e.g. Servers, Sunday early morning'} /></div>
        <div className="space-y-1">
          <p className="text-xs font-medium">Classes it may install</p>
          {Object.entries(CLASS_NAMES).map(([id, n]) => <label key={id} className="flex items-center gap-2 text-xs"><input type="checkbox" checked={classes.has(id)} onChange={(e) => setClasses((s) => toggle(s, id, e.target.checked))} />{n}</label>)}
          {classes.has(DRIVERS_CLASS) && <p className="text-xs text-muted-foreground">Drivers install as Windows Update offers them, on every device in each ring. Needs the 0.42 agent.</p>}
        </div>
        <StagingChoice id="ser" value={testFirst} onChange={setTestFirst} />
        <WindowEditor id="ser" value={win} onChange={setWin} />
        {testFirst && (
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 max-w-2xl">
            <div className="space-y-1"><Label htmlFor="cp-soak" className="text-xs">Soak between rings (hours)</Label><Input id="cp-soak" type="number" min={0} max={168} value={soakHours} onChange={(e) => setSoakHours(Number(e.target.value))} /></div>
            <div className="space-y-1"><Label htmlFor="cp-failures" className="text-xs">Failed devices allowed per ring</Label><Input id="cp-failures" type="number" min={0} max={25} value={failureThreshold} onChange={(e) => setFailureThreshold(Number(e.target.value))} /></div>
          </div>
        )}
        <div className="max-w-xl"><RebootChoice id="ser-reboot" value={reboot} onChange={setReboot} scope="policy" /></div>
        <PolicyRestartEditor id="ser" value={restart} onChange={setRestart} reboot={reboot} />

        <ExpiryChoice id="ser" value={expiry} onChange={setExpiry} noun="policy" revisions />
        {testFirst && <div className="max-w-md space-y-1">
          <Label htmlFor="ser-canary" className="text-xs">Test device</Label>
          <select id="ser-canary" className={`${selectClass} w-full h-9`} value={canary} onChange={(e) => setCanary(e.target.value)}>
            <option value="">Let the portal pick (checks in most reliably)</option>
            {computers.map((c) => <option key={c.id} value={c.id}>{c.hostname}</option>)}
          </select>
          <p className="text-xs text-muted-foreground">Used while it is eligible; otherwise the portal picks another and says why.</p>
        </div>}
        {!direct && <div className="space-y-1 max-w-xl"><Label htmlFor="ser-reason" className="text-xs">Reason (written into every revision the approvers see)</Label><Input id="ser-reason" data-testid="ser-reason" maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)} /></div>}
        <p className="text-xs text-muted-foreground">These settings stay fixed for the policy&apos;s life; to change them, retire it and create another. Creating needs a fresh sign-in.{direct ? ' Direct mode is on for this customer: each revision is active as soon as it is made.' : ''}</p>
        <div className="flex gap-2">
          <Button size="sm" data-testid="ser-submit" disabled={!ok || create.isPending} onClick={() => create.mutate()}>{create.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}{direct ? 'Create policy' : 'Create'}</Button>
          <Button size="sm" variant="ghost" onClick={onDone}>Cancel</Button>
        </div>
      </CardContent>
    </Card>
  );
}
