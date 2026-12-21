'use client';

import { useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMutation, useQuery } from '@tanstack/react-query';
import { patchingApi } from '@/lib/api-client';
import { deviceGroupsApi, deviceListApi } from '@/components/endpoints/list/api';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { useApprovalMode } from '@/hooks/use-approval-mode';
import { useAsks } from '@/lib/confirm-policy';
import { formatDate } from '@/lib/utils';
import { describeWindow } from '@/lib/patching';
import { WindowEditor, defaultWindowDraft, draftReady, windowFromDraft } from '@/components/patching/window-editor';
import {
  FEATURE_RELEASE_IDS, MAX_FEATURE_UPGRADE_DAYS, MAX_FEATURE_UPGRADE_DEVICES, addGroup, checkWords, eligibleWords, formReady,
  policyStatusWords, proposable, refusalComputers, refusalOf,
  type EligibilityView, type FeatureRelease, type FeatureUpgradeRow, type WindowOutcome,
} from '@/lib/feature-upgrades';
import { Info, Loader2, Plus } from 'lucide-react';

/**
 * Feature upgrade policies and each device's eligibility (0.247, §246,
 * roadmap `pm.feature-upgrade-console`), over the 0.245 routes (§242).
 *
 * Wherever a policy is shown, so is the server's own sentence about what it
 * does (`unvalidated`): in this release a feature upgrade policy judges
 * eligibility in each window and installs nothing. This file writes no
 * sentence of its own about an upgrade happening, and no control here starts
 * one: proposing sends the policy to the approval signer, and every window's
 * outcome is the server's code and message.
 */

const selectClass = 'flex h-10 w-full rounded-md border border-input bg-background px-3 py-2 text-sm';

/** The server's sentence, as it sent it. Drawn only once a response carried it: never a guess. */
export function UnvalidatedNotice({ text, testId = 'fu-unvalidated' }: { text: string | null | undefined; testId?: string }) {
  if (!text) return null;
  return (
    <p role="note" data-testid={testId} className="flex gap-2 rounded-md border border-status-info-base/30 bg-status-info-soft p-2 text-xs text-status-info">
      <Info className="h-3.5 w-3.5 shrink-0 mt-0.5" aria-hidden />
      <span>{text}</span>
    </p>
  );
}

/** A window's outcome: the server's code and message, and each device it judged. */
export function WindowOutcomeView({ outcome }: { outcome: WindowOutcome | null }) {
  if (!outcome) return <p className="text-xs text-muted-foreground" data-testid="fu-last-window">No window has opened under it yet.</p>;
  const judged = outcome.featureUpgrade?.computers ?? [];
  return (
    <div className="space-y-1 text-xs" data-testid="fu-last-window" data-code={outcome.code}>
      <p>Last window ({formatDate(outcome.at)}, <code>{outcome.code}</code>): {outcome.message}</p>
      {judged.length > 0 && (
        <ul className="space-y-0.5 pl-1">
          {judged.map((c) => (
            <li key={c.endpointId} className="flex flex-wrap items-center gap-2">
              <span>{c.hostname}</span>
              <StatusBadge {...eligibleWords(c.eligible)} />
              {c.outOfServicing && <StatusBadge tone="warning" label={`Out of servicing since ${c.outOfServicing.endsOn}`} />}
              {!c.eligible && c.reasons.length > 0 && <span className="text-muted-foreground">{c.reasons.join(' ')}</span>}
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function FeatureUpgradeConsole({ businessId, mayCreate }: { businessId: string; mayCreate: boolean }) {
  const [release, setRelease] = useState<FeatureRelease>(FEATURE_RELEASE_IDS[0]);
  const [creating, setCreating] = useState(false);
  const { data: rows = [], isLoading, error, refetch } = useQuery({
    queryKey: ['feature-upgrades', businessId],
    queryFn: () => patchingApi.featureUpgrades(businessId).then((r) => r.data.data as FeatureUpgradeRow[]),
  });
  const elig = useQuery({
    queryKey: ['feature-eligibility', businessId, release],
    queryFn: () => patchingApi.featureEligibility(businessId, release).then((r) => r.data.data as EligibilityView),
  });
  // The server's sentence, from whichever of its answers arrived.
  const unvalidated = elig.data?.unvalidated ?? rows[0]?.unvalidated ?? null;
  const newButton = useRef<HTMLButtonElement>(null);
  const giveBack = useRef(false);
  useEffect(() => {
    if (!creating && giveBack.current) { giveBack.current = false; newButton.current?.focus(); }
  }, [creating]);

  return (
    <div className="space-y-4">
      <UnvalidatedNotice text={unvalidated} />

      {creating && mayCreate && (
        <CreateFeatureUpgrade businessId={businessId} release={release} setRelease={setRelease} eligibility={elig.data ?? null}
          onDone={() => { giveBack.current = true; setCreating(false); refetch(); }} />
      )}

      <Card data-testid="fu-policies">
        <CardHeader className="pb-3 flex flex-row items-center justify-between space-y-0">
          <CardTitle className="text-sm">Feature upgrade policies</CardTitle>
          {mayCreate && !creating && <Button ref={newButton} size="sm" variant="outline" data-testid="fu-new" onClick={() => setCreating(true)}><Plus className="h-4 w-4 mr-1" />New feature upgrade policy</Button>}
        </CardHeader>
        <CardContent className="space-y-2 text-sm">
          <p className="text-xs text-muted-foreground">
            Approved once on the approval signer, like any patch policy, and always expiring within {MAX_FEATURE_UPGRADE_DAYS} days. Each one names a target release and up to {MAX_FEATURE_UPGRADE_DEVICES} devices. Detail and revocation are on the policy&apos;s own page.
          </p>
          {isLoading ? <p className="text-muted-foreground">Loading…</p>
            : error ? <p className="text-xs text-status-critical" role="alert">{refusalOf(error).message}</p>
            : rows.length === 0 ? <p className="text-muted-foreground" data-testid="fu-none">No feature upgrade policies.</p>
            : rows.map((p) => {
              const st = policyStatusWords(p.status);
              return (
                <div key={p.id} className="rounded-md border p-3 space-y-1.5" data-testid="fu-row" data-status={p.status}>
                  <div className="flex flex-wrap items-center gap-2">
                    <Link href={`/patching/policies/${p.id}`} className="font-semibold underline">{p.name}</Link>
                    <StatusBadge tone={st.tone} label={st.label} data-testid="fu-status" />
                    <span className="text-xs text-muted-foreground">
                      Target {p.featureUpgrade ? `Windows 11, version ${p.featureUpgrade.release}` : 'not recorded'} · {p.computers} device{p.computers === 1 ? '' : 's'} · {describeWindow(p.window)}{p.expiresAt ? ` · expires ${formatDate(p.expiresAt)}` : ''}
                    </span>
                  </div>
                  <UnvalidatedNotice text={p.unvalidated} testId="fu-row-unvalidated" />
                  {p.nextWindow && <p className="text-xs text-muted-foreground">Next window: {formatDate(p.nextWindow.start)} – {formatDate(p.nextWindow.end)}</p>}
                  <WindowOutcomeView outcome={p.lastProposal} />
                </div>
              );
            })}
        </CardContent>
      </Card>

      <EligibilityCard view={elig.data ?? null} loading={elig.isLoading} error={elig.error} release={release} setRelease={setRelease} />
    </div>
  );
}

function ReleaseSelect({ id, value, onChange }: { id: string; value: FeatureRelease; onChange: (r: FeatureRelease) => void }) {
  return (
    <div className="max-w-xs space-y-1">
      <Label htmlFor={id} className="text-xs">Target release</Label>
      <select id={id} className={selectClass} value={value} onChange={(e) => onChange(e.target.value as FeatureRelease)}>
        {FEATURE_RELEASE_IDS.map((r) => <option key={r} value={r}>Windows 11, version {r}</option>)}
      </select>
    </div>
  );
}

function EligibilityCard({ view, loading, error, release, setRelease }: { view: EligibilityView | null; loading: boolean; error: unknown; release: FeatureRelease; setRelease: (r: FeatureRelease) => void }) {
  return (
    <Card data-testid="fu-eligibility">
      <CardHeader className="pb-3"><CardTitle className="text-sm">Eligibility, from what each device reported</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <ReleaseSelect id="fu-elig-release" value={release} onChange={setRelease} />
        <p className="text-xs text-muted-foreground">
          Nine checks, each Pass, Fail or Unknown. A device is eligible only when every check passes: a fact never reported, or older than 30 days, is Unknown, and Unknown is never eligible. Read only.
        </p>
        {loading ? <p className="text-muted-foreground">Loading…</p>
          : error ? <p className="text-xs text-status-critical" role="alert">{refusalOf(error).message}</p>
          : !view ? null
          : (
            <>
              <p className="text-xs" data-testid="fu-elig-summary">{view.eligible} of {view.computers.length} device{view.computers.length === 1 ? '' : 's'} eligible for Windows 11, version {view.release} · {view.outOfServicing} out of servicing</p>
              {view.computers.length === 0 ? <p className="text-muted-foreground">No devices.</p> : (
                <ul className="space-y-2">
                  {view.computers.map((c) => {
                    const pass = c.checks.filter((x) => x.state === 'pass').length;
                    const fail = c.checks.filter((x) => x.state === 'fail').length;
                    const unknown = c.checks.length - pass - fail;
                    return (
                      <li key={c.endpointId} className="rounded-md border p-2 space-y-1" data-testid="fu-elig-device" data-endpoint={c.endpointId} data-eligible={c.eligible ? 'yes' : 'no'}>
                        <div className="flex flex-wrap items-center gap-2">
                          <Link className="underline" href={`/endpoints/${c.endpointId}`}>{c.hostname}</Link>
                          <StatusBadge {...eligibleWords(c.eligible)} />
                          {c.outOfServicing && <StatusBadge tone="warning" label="Out of servicing" data-testid="fu-out-of-servicing" />}
                        </div>
                        {c.outOfServicing && <p className="text-xs text-muted-foreground">{c.outOfServicing.detail}</p>}
                        <details className="text-xs">
                          <summary className="cursor-pointer">{c.checks.length} checks: {pass} pass, {fail} fail, {unknown} unknown</summary>
                          <ul className="mt-1 space-y-1">
                            {c.checks.map((k) => (
                              <li key={k.id} className="flex flex-wrap items-start gap-2" data-testid="fu-check" data-check={k.id} data-state={k.state}>
                                <span className="font-medium min-w-36">{k.label}</span>
                                <StatusBadge {...checkWords(k.state)} />
                                <span className="text-muted-foreground min-w-0 flex-1">{k.detail}</span>
                              </li>
                            ))}
                          </ul>
                        </details>
                      </li>
                    );
                  })}
                </ul>
              )}
            </>
          )}
      </CardContent>
    </Card>
  );
}

function CreateFeatureUpgrade({ businessId, release, setRelease, eligibility, onDone }: {
  businessId: string; release: FeatureRelease; setRelease: (r: FeatureRelease) => void; eligibility: EligibilityView | null; onDone: () => void;
}) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => { box.current?.focus(); }, []);
  const { toast } = useToast();
  const router = useRouter();
  const confirmAsk = useConfirm();
  const direct = useApprovalMode({ businessId }) === 'direct';
  const askFresh = useAsks('patching.policy');
  const [name, setName] = useState('');
  const [reason, setReason] = useState('');
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [win, setWin] = useState(defaultWindowDraft);
  const [days, setDays] = useState(MAX_FEATURE_UPGRADE_DAYS);
  const [groupId, setGroupId] = useState('');
  const [groupNote, setGroupNote] = useState('');
  const [refusal, setRefusal] = useState<{ code: string | null; message: string; computers: { hostname: string | null; reasons: string[] }[] } | null>(null);
  const groups = useQuery({
    queryKey: ['device-groups', businessId],
    queryFn: () => deviceGroupsApi.list(businessId).then((d) => d.groups.filter((g) => !g.legacy)),
  });
  const candidates = proposable(eligibility?.computers ?? []);
  const eligibleIds = new Set(candidates.map((c) => c.endpointId));
  const notEligible = (eligibility?.computers.length ?? 0) - candidates.length;
  // A release change re-reads eligibility; a device no longer eligible for it leaves the selection.
  const chosen = [...picked].filter((id) => eligibleIds.has(id));

  const addGroupMembers = useMutation({
    mutationFn: () => deviceListApi.list({ businessId, groupId, pageSize: '200' }).then((d) => d.rows.map((r) => r.id)),
    onSuccess: (ids) => {
      const r = addGroup(new Set(chosen), ids, eligibleIds);
      setPicked(r.next);
      setGroupNote(`Added ${r.added} eligible device${r.added === 1 ? '' : 's'} from the group${r.skipped ? `; ${r.skipped} not eligible for this release, left out` : ''}.`);
    },
    onError: (e) => setGroupNote(refusalOf(e).message),
  });

  const create = useMutation({
    mutationFn: () => patchingApi.createFeatureUpgrade({
      businessId, name: name.trim(), release, computers: chosen, window: windowFromDraft(win), expiresInDays: days,
      reason: reason.trim(),
    }),
    onSuccess: (r) => {
      const d = r.data.data as { id: string; status: string; direct?: boolean };
      toast({ title: d.status === 'ACTIVE' ? 'Policy approved' : 'Policy proposed', description: d.status === 'ACTIVE' ? 'Approved now (direct mode).' : 'Two approvers now approve it on the approval signer.' });
      onDone();
      router.push(`/patching/policies/${d.id}`);
    },
    onError: (e) => setRefusal({ ...refusalOf(e), computers: refusalComputers(e) }),
  });

  const ready = formReady({ name, reason, devices: chosen.length, expiresInDays: days, windowReady: draftReady(win) });
  const propose = async () => {
    setRefusal(null);
    const ok = await confirmAsk({
      title: direct ? 'Create this feature upgrade policy?' : 'Propose this feature upgrade policy?',
      description: `${eligibility?.unvalidated ?? ''} ${direct ? 'Direct mode is on for this customer: it is approved as soon as you create it' : 'Two approvers then approve it on the approval signer'}${askFresh ? ', after you confirm it is you' : ''}.`.trim(),
      confirmLabel: direct ? 'Create policy' : 'Propose for approval',
    });
    if (ok) create.mutate();
  };

  return (
    <div ref={box} tabIndex={-1} role="group" aria-label="New feature upgrade policy" data-testid="fu-form" className="outline-none">
      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm">New feature upgrade policy</CardTitle></CardHeader>
        <CardContent className="space-y-4 text-sm">
          <UnvalidatedNotice text={eligibility?.unvalidated} testId="fu-form-unvalidated" />
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-w-2xl">
            <div className="space-y-1">
              <Label htmlFor="fu-name" className="text-xs">Name</Label>
              <Input id="fu-name" data-testid="fu-name" maxLength={120} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Windows 11 readiness, office PCs" />
            </div>
            <ReleaseSelect id="fu-release" value={release} onChange={setRelease} />
          </div>

          <div className="space-y-2" role="group" aria-labelledby="fu-devices-label">
            <p id="fu-devices-label" className="text-xs font-medium">Devices: eligible for Windows 11, version {release} now (up to {MAX_FEATURE_UPGRADE_DEVICES})</p>
            {!eligibility ? <p className="text-xs text-muted-foreground">Loading…</p>
              : candidates.length === 0 ? <p className="text-xs text-muted-foreground" data-testid="fu-no-eligible">No device is eligible for this release now. The eligibility list below says why for each one.</p>
              : candidates.map((c) => (
                <label key={c.endpointId} className="flex flex-wrap items-center gap-2 text-xs">
                  <input type="checkbox" data-testid={`fu-pick-${c.endpointId}`} checked={picked.has(c.endpointId)}
                    onChange={(e) => setPicked((s) => { const n = new Set(s); if (e.target.checked) n.add(c.endpointId); else n.delete(c.endpointId); return n; })} />
                  <span>{c.hostname}</span>
                  {c.outOfServicing && <StatusBadge tone="warning" label="Out of servicing" />}
                </label>
              ))}
            {notEligible > 0 && <p className="text-xs text-muted-foreground">{notEligible} device{notEligible === 1 ? ' is' : 's are'} not eligible and cannot be named; the server refuses them too.</p>}
            {(groups.data?.length ?? 0) > 0 && (
              <div className="flex flex-wrap items-end gap-2">
                <div className="space-y-1 min-w-48">
                  <Label htmlFor="fu-group" className="text-xs">Add a device group&apos;s eligible devices</Label>
                  <select id="fu-group" className={selectClass} value={groupId} onChange={(e) => { setGroupId(e.target.value); setGroupNote(''); }}>
                    <option value="">Choose a group…</option>
                    {groups.data!.map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
                  </select>
                </div>
                <Button size="sm" variant="outline" disabled={!groupId || addGroupMembers.isPending} onClick={() => addGroupMembers.mutate()}>Add from group</Button>
              </div>
            )}
            {groupNote && <p className="text-xs text-muted-foreground" role="status" data-testid="fu-group-note">{groupNote}</p>}
            <p className="text-xs text-muted-foreground">The policy names these exact devices; a group is read once, now.</p>
            {chosen.length > MAX_FEATURE_UPGRADE_DEVICES && <p className="text-xs text-destructive">At most {MAX_FEATURE_UPGRADE_DEVICES} devices in one policy.</p>}
          </div>

          <WindowEditor id="fu" value={win} onChange={setWin} title="Window in which it judges eligibility" />

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 max-w-2xl">
            <div className="space-y-1">
              <Label htmlFor="fu-days" className="text-xs">Expires after (days, 1–{MAX_FEATURE_UPGRADE_DAYS})</Label>
              <Input id="fu-days" data-testid="fu-days" type="number" min={1} max={MAX_FEATURE_UPGRADE_DAYS} value={days} onChange={(e) => setDays(Number(e.target.value))} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="fu-reason" className="text-xs">Reason (shown to the approvers)</Label>
              <Input id="fu-reason" data-testid="fu-reason" maxLength={500} value={reason} onChange={(e) => setReason(e.target.value)} />
            </div>
          </div>

          {refusal && (
            <div role="alert" data-testid="fu-refusal" className="rounded-md border border-status-critical-base/30 bg-status-critical-soft p-2 text-xs text-status-critical space-y-1">
              <p>{refusal.code && <code className="mr-1">{refusal.code}</code>}{refusal.message}</p>
              {refusal.computers.length > 0 && (
                <ul className="list-disc pl-5">
                  {refusal.computers.map((c, i) => <li key={`${c.hostname}-${i}`}>{c.hostname ?? 'A device'}: {c.reasons.join(' ')}</li>)}
                </ul>
              )}
            </div>
          )}

          <div className="flex gap-2">
            <Button size="sm" data-testid="fu-submit" disabled={!ready || create.isPending} onClick={propose}>
              {create.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}{direct ? 'Create policy' : 'Propose for approval'}
            </Button>
            <Button size="sm" variant="ghost" onClick={onDone}>Cancel</Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
