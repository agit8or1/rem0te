'use client';

/**
 * Third-party application patching (0.264, §267, pm.third-party-patching):
 * the curated catalog's applications on Windows devices, each "Update
 * available", "Current" or "Unknown" (never counted as current), against the
 * newest version the server's winget index names.
 *
 * ThirdPartyDeviceCard is the device's Patches tab; ThirdPartyCustomerPanel
 * is Patching → Third-party updates. Every update is a signed plan that
 * waits on the approval signer; a button is drawn only when the server says
 * the request would be accepted, and otherwise the reason is said in words.
 * An update counts as done only when a later inventory shows the new
 * version: the agent's own success is "waiting for a fresh inventory".
 */

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  thirdPartyApi,
  type TpAppRule, type TpCustomerApp, type TpCustomerView, type TpDeviceApp, type TpDeviceView, type TpRun, type TpSettings, type TpState, type TpVerification,
} from '@/lib/api-client';
import type { PolicyWindowInput } from '@/lib/patching';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { Textarea } from '@/components/ui/textarea';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { RequestDialog } from '@/components/endpoints/workspace/managed-software';
import { WindowEditor, defaultWindowDraft, draftReady, windowFromDraft, type WindowDraft } from '@/components/patching/window-editor';
import { AppWindow } from 'lucide-react';

const STATE_TONE: Record<TpState, Tone> = { update_available: 'warning', current: 'success', unknown: 'unknown', not_installed: 'neutral' };
const STATE_LABEL: Record<TpState, string> = { update_available: 'Update available', current: 'Current', unknown: 'Unknown', not_installed: 'Not installed' };
const VERIFY_TONE: Record<TpVerification, Tone> = {
  awaiting_approval: 'pending', in_progress: 'pending', verified: 'success', awaiting_inventory: 'pending', not_verified: 'critical', failed: 'critical', not_run: 'neutral', unknown: 'unknown',
};
const VERIFY_LABEL: Record<TpVerification, string> = {
  awaiting_approval: 'Awaiting approval', in_progress: 'In progress', verified: 'Verified', awaiting_inventory: 'Awaiting inventory', not_verified: 'Not verified', failed: 'Failed', not_run: 'Not run', unknown: 'Unknown',
};
const DEFER_DAYS = [7, 14, 30, 60, 90];

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

function RunLine({ r }: { r: TpRun }) {
  return (
    <span className="flex flex-wrap items-center gap-1" data-testid="tp-run" data-verification={r.verification}>
      <StatusBadge tone={VERIFY_TONE[r.verification]} label={VERIFY_LABEL[r.verification]} />
      <span className="font-mono">{r.version}</span>
      <span className="text-muted-foreground">{r.words}</span>
      {r.approvalUrl && <a className="underline" href={r.approvalUrl} target="_blank" rel="noopener noreferrer">Open on the approval signer</a>}
    </span>
  );
}

function CveNote({ cve }: { cve: { possible: number; cves: string[] } | null }) {
  if (!cve) return <span className="text-muted-foreground">Not read here</span>;
  if (!cve.possible) return <span className="text-muted-foreground">No possible match</span>;
  return <span data-testid="tp-cve">{cve.possible} possible CVE{cve.possible === 1 ? '' : 's'} ({cve.cves.slice(0, 3).join(', ')}{cve.cves.length > 3 ? ', …' : ''}), not confirmed</span>;
}

/** Defer one application's updates: a number of days and a reason. */
function DeferDialog({ title, onSend, onClose }: { title: string; onSend: (days: number, reason: string) => Promise<unknown>; onClose: () => void }) {
  const { toast } = useToast();
  const [days, setDays] = useState(14);
  const [reason, setReason] = useState('');
  const m = useMutation({
    mutationFn: () => onSend(days, reason.trim()),
    onSuccess: () => { toast({ title: 'Deferred', description: `No update is requested for ${days} days unless the deferral is ended.` }); onClose(); },
    onError: (e) => toast({ title: 'Not deferred', description: apiMessage(e, 'The deferral was refused.'), variant: 'destructive' }),
  });
  return (
    <Dialog open onOpenChange={(o) => { if (!o) onClose(); }}>
      <DialogContent className="max-w-md">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription>While it lasts, no automatic request is made and a person&apos;s request is refused. Ending it early is audited.</DialogDescription>
        </DialogHeader>
        <div className="space-y-3 text-sm">
          <div className="space-y-1">
            <Label htmlFor="tp-defer-days" className="text-xs">Defer for</Label>
            <select id="tp-defer-days" className="flex h-9 w-40 rounded-md border border-input bg-background px-2 text-sm" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              {DEFER_DAYS.map((d) => <option key={d} value={d}>{d} days</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor="tp-defer-reason" className="text-xs">Why (recorded in the audit log)</Label>
            <Textarea id="tp-defer-reason" rows={2} maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)} />
          </div>
          <DialogFooter>
            <Button size="sm" variant="outline" onClick={onClose}>Cancel</Button>
            <Button size="sm" disabled={reason.trim().length < 3 || m.isPending} onClick={() => m.mutate()}>Defer</Button>
          </DialogFooter>
        </div>
      </DialogContent>
    </Dialog>
  );
}

// ── The device's Patches tab ────────────────────────────────────────────────

export function ThirdPartyDeviceCard({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [asking, setAsking] = useState<{ app: TpDeviceApp; when: 'now' | 'next_window' } | null>(null);
  const [deferring, setDeferring] = useState<TpDeviceApp | null>(null);
  const { data, isLoading, isError } = useQuery({
    queryKey: ['third-party-device', endpointId],
    queryFn: () => thirdPartyApi.device(endpointId).then((r) => r.data.data as TpDeviceView),
    retry: false,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['third-party-device', endpointId] });
  const end = useMutation({
    mutationFn: (id: string) => thirdPartyApi.endDeferral(id),
    onSuccess: () => { refresh(); toast({ title: 'Deferral ended' }); },
    onError: (e) => toast({ title: 'Not ended', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isLoading) return null;
  if (isError || !data) return <Card data-testid="third-party-device"><CardContent className="pt-4 text-sm text-muted-foreground">Third-party applications could not be read.</CardContent></Card>;
  if (!data.supported) return null;
  const s = data.setting;
  return (
    <Card data-testid="third-party-device">
      <CardHeader className="pb-3">
        <CardTitle className="text-sm flex items-center gap-2"><AppWindow className="h-4 w-4" />Third-party applications</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-muted-foreground">
          The curated catalog&apos;s applications on this device, compared with the newest version the server&apos;s winget index names
          {data.inventoryAt ? <> (inventory {formatDate(data.inventoryAt)})</> : ' (no inventory yet)'}. Unknown is never counted as current.{' '}
          {s.enabled ? <>Third-party patching is <span className="font-medium">on</span> for this customer{s.windowWords ? <>; maintenance window: {s.windowWords}</> : ''}.</>
            : <>Third-party patching is <span className="font-medium">off</span> for this customer: nothing is updated (<Link className="underline" href="/patching/third-party">Patching → Third-party updates</Link>).</>}
        </p>
        <div className="flex flex-wrap gap-2" data-testid="tp-device-counts">
          <StatusBadge tone="warning" label={`${data.counts.update_available} update${data.counts.update_available === 1 ? '' : 's'} available`} />
          <StatusBadge tone="success" label={`${data.counts.current} current`} />
          <StatusBadge tone="unknown" label={`${data.counts.unknown} unknown`} />
        </div>
        {data.apps.length === 0 ? <p className="text-muted-foreground">None of the {data.notInstalled} curated applications is installed here.</p> : (
          <ScrollRegion label="Third-party applications on this device" className="relative overflow-x-auto">
            <table className="w-full text-left text-xs" data-testid="tp-device-apps">
              <thead className="text-muted-foreground"><tr>
                <th className="py-1 pr-2">Application</th><th className="py-1 pr-2">Installed</th><th className="py-1 pr-2">Newest</th><th className="py-1 pr-2">State</th>
                <th className="py-1 pr-2">Rule</th><th className="py-1 pr-2">Possible CVEs</th><th className="py-1 pr-2">Last update</th><th className="py-1"><span className="sr-only">Actions</span></th>
              </tr></thead>
              <tbody>
                {data.apps.map((a) => (
                  <tr key={a.curatedId} className="border-t align-top" data-testid="tp-device-app" data-app={a.curatedId} data-state={a.state}>
                    <td className="py-1 pr-2">{a.name}<span className="block text-muted-foreground">{a.validation === 'untested' ? 'Untested catalog entry' : 'Validated catalog entry'}</span></td>
                    <td className="py-1 pr-2 font-mono">{a.installed ?? '—'}</td>
                    <td className="py-1 pr-2 font-mono">{a.latest ?? '—'}{a.firstSeenAt && <span className="block text-muted-foreground font-sans">seen {formatDate(a.firstSeenAt)}</span>}</td>
                    <td className="py-1 pr-2"><StatusBadge tone={STATE_TONE[a.state]} label={STATE_LABEL[a.state]} />{a.unknownWords && <span className="block text-muted-foreground" data-testid="tp-unknown-why">{a.unknownWords}</span>}</td>
                    <td className="py-1 pr-2">{a.ruleWords}{a.dueAt && <span className="block text-muted-foreground">Due {formatDate(a.dueAt)}</span>}
                      {a.deferral && <span className="block" data-testid="tp-deferred">Deferred until {formatDate(a.deferral.until)}{a.deferral.wholeCustomer ? ' (whole customer)' : ''}: {a.deferral.reason}</span>}</td>
                    <td className="py-1 pr-2"><CveNote cve={a.cve} /></td>
                    <td className="py-1 pr-2">{a.runs[0] ? <RunLine r={a.runs[0]} /> : <span className="text-muted-foreground">None</span>}</td>
                    <td className="py-1 whitespace-nowrap text-right space-y-1">
                      {a.update.possible ? (
                        <>
                          <Button size="sm" variant="outline" className="h-7 text-xs mr-1" onClick={() => setAsking({ app: a, when: 'now' })}>Update</Button>
                          {s.settings?.window && <Button size="sm" variant="outline" className="h-7 text-xs mr-1" onClick={() => setAsking({ app: a, when: 'next_window' })}>Update in the window</Button>}
                        </>
                      ) : (a.state === 'update_available' || a.state === 'unknown') && a.update.reason ? <span className="block whitespace-normal text-left text-muted-foreground max-w-xs" data-testid="tp-why-not">{a.update.reason}</span> : null}
                      {data.mayDefer && s.enabled && !a.deferral && a.state === 'update_available' && <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setDeferring(a)}>Defer</Button>}
                      {data.mayDefer && a.deferral && !a.deferral.wholeCustomer && (
                        <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={async () => { if (await confirmAsk({ title: `End the deferral of ${a.name}?`, description: 'Updates may then be requested again, by a person or automatically.', confirmLabel: 'End deferral' })) end.mutate(a.deferral!.id); }}>End deferral</Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
      </CardContent>
      {asking && (
        <RequestDialog
          endpointId={endpointId} direct={false} actionId="windows.software.install" warning={null}
          title={`Update ${asking.app.name} to ${asking.app.latest}${asking.when === 'next_window' ? ' in the next maintenance window' : ''}`}
          fallback={`Installs ${asking.app.wingetId} ${asking.app.latest} on this device.`}
          verb="update"
          note={`The server reads ${asking.app.wingetId} ${asking.app.latest}'s installer manifest from winget-pkgs and pins the installer's SHA-256; the device hashes what winget downloads and refuses the installer unless its Authenticode signer is the catalog's. It counts as done only when a later inventory shows ${asking.app.latest}.${asking.when === 'next_window' ? ` It may run from the next opening of the maintenance window (${s.windowWords ?? ''}).` : ''}`}
          send={(reason, windowHours) => thirdPartyApi.update(endpointId, asking.app.curatedId, { version: asking.app.latest!, ...(reason ? { reason } : {}), windowHours, when: asking.when })}
          optionalReason
          onClose={() => { setAsking(null); refresh(); }}
        />
      )}
      {deferring && (
        <DeferDialog title={`Defer ${deferring.name} on this device`} onClose={() => { setDeferring(null); refresh(); }}
          onSend={(days, reason) => thirdPartyApi.defer({ businessId: data.businessId, curatedId: deferring.curatedId, endpointId, days, reason })} />
      )}
    </Card>
  );
}

// ── Patching → Third-party updates ──────────────────────────────────────────

type RuleChoice = 'default' | 'manual' | 'auto' | 'excluded';

function draftFrom(w: PolicyWindowInput | null | undefined): WindowDraft {
  const d = defaultWindowDraft();
  if (!w) return d;
  if ('days' in w) return { ...d, kind: 'weekly', days: new Set(w.days), start: w.start, end: w.end, timezone: w.timezone };
  if ('day' in w) return { ...d, kind: 'monthly', monthly: 'day', day: w.day, start: w.start, end: w.end, timezone: w.timezone };
  return { ...d, kind: 'monthly', monthly: 'weekday', week: w.week, weekday: w.weekday, offsetDays: w.offsetDays, start: w.start, end: w.end, timezone: w.timezone };
}

function SettingsEditor({ v, onDone }: { v: TpCustomerView; onDone: () => void }) {
  const { toast } = useToast();
  const cur = v.setting.settings;
  const [enabled, setEnabled] = useState(cur?.enabled ?? false);
  const [defaultMode, setDefaultMode] = useState<'manual' | 'excluded'>(cur?.defaultMode ?? 'manual');
  const [rules, setRules] = useState<Record<string, { choice: RuleChoice; afterDays: number }>>(() => Object.fromEntries(v.apps.map((a) => {
    const r = cur?.apps[a.curatedId];
    return [a.curatedId, { choice: (r?.mode ?? 'default') as RuleChoice, afterDays: r?.mode === 'auto' ? r.afterDays : 7 }];
  })));
  const [ringDays, setRingDays] = useState(cur?.ringDays ?? 0);
  const [hasWindow, setHasWindow] = useState(!!cur?.window);
  const [draft, setDraft] = useState<WindowDraft>(() => draftFrom(cur?.window));
  const [reason, setReason] = useState('');
  const anyAuto = Object.values(rules).some((r) => r.choice === 'auto');
  const ready = reason.trim().length >= 3 && (!hasWindow || draftReady(draft)) && (!anyAuto || hasWindow) && ringDays >= 0 && ringDays <= 14
    && Object.values(rules).every((r) => r.choice !== 'auto' || (Number.isInteger(r.afterDays) && r.afterDays >= 0 && r.afterDays <= 60));
  const save = useMutation({
    mutationFn: () => {
      const apps: Record<string, TpAppRule> = {};
      for (const [id, r] of Object.entries(rules)) {
        if (r.choice === 'manual' || r.choice === 'excluded') apps[id] = { mode: r.choice };
        else if (r.choice === 'auto') apps[id] = { mode: 'auto', afterDays: r.afterDays };
      }
      const settings: TpSettings = { enabled, defaultMode, apps, ringDays, window: hasWindow ? windowFromDraft(draft) : null };
      return thirdPartyApi.saveSettings({ businessId: v.business.id, settings, revision: v.setting.revision, reason: reason.trim() });
    },
    onSuccess: () => { toast({ title: 'Saved', description: 'Third-party patching for this customer was changed and audited.' }); onDone(); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'The change was refused.'), variant: 'destructive' }),
  });
  return (
    <div className="min-w-0 max-w-full space-y-3 rounded-md border p-3 text-sm" data-testid="tp-settings-form">
      <label className="flex items-center gap-2"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} data-testid="tp-enabled" />Third-party patching is on for this customer</label>
      <div className="space-y-1">
        <Label htmlFor="tp-default-mode" className="text-xs">Applications not listed below</Label>
        <select id="tp-default-mode" className="flex h-9 w-full md:w-96 rounded-md border border-input bg-background px-2 text-sm" value={defaultMode} onChange={(e) => setDefaultMode(e.target.value as 'manual' | 'excluded')}>
          <option value="manual">Included: a person requests each update</option>
          <option value="excluded">Excluded (only the applications set below are included)</option>
        </select>
      </div>
      <ScrollRegion label="Each application's rule" className="relative overflow-x-auto">
        <table className="w-full text-left text-xs" data-testid="tp-rules">
          <thead className="text-muted-foreground"><tr><th className="py-1 pr-2">Application</th><th className="py-1 pr-2">Rule</th><th className="py-1">Days after first seen</th></tr></thead>
          <tbody>
            {v.apps.map((a) => {
              const r = rules[a.curatedId];
              return (
                <tr key={a.curatedId} className="border-t">
                  <td className="py-1 pr-2">{a.name}</td>
                  <td className="py-1 pr-2">
                    <select aria-label={`Rule for ${a.name}`} className="h-8 rounded-md border border-input bg-background px-2 text-xs" value={r.choice} onChange={(e) => setRules({ ...rules, [a.curatedId]: { ...r, choice: e.target.value as RuleChoice } })} data-testid={`tp-rule-${a.curatedId}`}>
                      <option value="default">As the default above</option>
                      <option value="manual">A person requests each update</option>
                      <option value="auto">Request automatically in the window</option>
                      <option value="excluded">Excluded</option>
                    </select>
                  </td>
                  <td className="py-1">
                    {r.choice === 'auto' ? <Input aria-label={`Days to wait for ${a.name}`} type="number" min={0} max={60} className="h-8 w-24 text-xs" value={r.afterDays} onChange={(e) => setRules({ ...rules, [a.curatedId]: { ...r, afterDays: Number(e.target.value) } })} /> : <span className="text-muted-foreground">—</span>}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </ScrollRegion>
      <div className="space-y-1 w-64">
        <Label htmlFor="tp-ring-days" className="text-xs">Extra days per patch policy ring (0–14)</Label>
        <Input id="tp-ring-days" type="number" min={0} max={14} value={ringDays} onChange={(e) => setRingDays(Number(e.target.value))} />
      </div>
      <label className="flex items-center gap-2"><input type="checkbox" checked={hasWindow} onChange={(e) => setHasWindow(e.target.checked)} data-testid="tp-has-window" />A maintenance window (automatic requests are made only inside it)</label>
      {hasWindow && <WindowEditor id="tp-window" value={draft} onChange={setDraft} title="Third-party maintenance window" />}
      {anyAuto && !hasWindow && <p className="text-status-warning">Automatic requests need a maintenance window.</p>}
      <p className="text-xs text-muted-foreground">An automatic request is a signed plan like any other: it waits for its approvers on the approval signer. In direct mode none is made. A request never names a version other than the index&apos;s newest, and never runs during a blackout or a deferral.</p>
      <div className="space-y-1">
        <Label htmlFor="tp-reason" className="text-xs">Why (recorded in the audit log)</Label>
        <Textarea id="tp-reason" rows={2} maxLength={300} value={reason} onChange={(e) => setReason(e.target.value)} />
      </div>
      <Button size="sm" disabled={!ready || save.isPending} onClick={() => save.mutate()} data-testid="tp-save">Save</Button>
    </div>
  );
}

function AppDevices({ v, a, onDone }: { v: TpCustomerView; a: TpCustomerApp; onDone: () => void }) {
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const eligible = a.devices.filter((d) => d.eligible);
  const bulk = useMutation({
    mutationFn: (reason: string) => thirdPartyApi.bulk(a.curatedId, { businessId: v.business.id, endpointIds: [...picked], version: a.latest!, reason }),
    onSuccess: (r) => {
      const d = r.data.data as { requested: number; refused: number };
      toast({ title: `${d.requested} requested, ${d.refused} refused`, description: 'Each device has its own signed plan; nothing runs until it is approved on the approval signer.' });
      setPicked(new Set()); onDone();
    },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  return (
    <div className="min-w-0 space-y-2" data-testid="tp-app-devices">
      {a.devices.length === 0 ? <p className="text-muted-foreground">No Windows device of this customer has it.</p> : (
        <ScrollRegion label={`Devices with ${a.name}`} className="relative overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-muted-foreground"><tr><th className="py-1 pr-2"><span className="sr-only">Choose</span></th><th className="py-1 pr-2">Device</th><th className="py-1 pr-2">Installed</th><th className="py-1 pr-2">State</th><th className="py-1">Last update</th></tr></thead>
            <tbody>
              {a.devices.map((d) => (
                <tr key={d.endpointId} className="border-t align-top" data-testid="tp-app-device" data-state={d.state}>
                  <td className="py-1 pr-2">{d.eligible && <input type="checkbox" aria-label={`Choose ${d.name}`} checked={picked.has(d.endpointId)} onChange={(e) => { const n = new Set(picked); if (e.target.checked) n.add(d.endpointId); else n.delete(d.endpointId); setPicked(n); }} />}</td>
                  <td className="py-1 pr-2"><Link className="underline" href={`/endpoints/${d.endpointId}?tab=patches`}>{d.name}</Link>{!d.online && <span className="block text-muted-foreground">Offline</span>}</td>
                  <td className="py-1 pr-2 font-mono">{d.installed ?? '—'}</td>
                  <td className="py-1 pr-2"><StatusBadge tone={STATE_TONE[d.state]} label={STATE_LABEL[d.state]} />{d.unknownWords && <span className="block text-muted-foreground">{d.unknownWords}</span>}{d.deferred && <span className="block">Deferred</span>}{d.problem && <span className="block text-muted-foreground" data-testid="tp-device-problem">{d.problem}</span>}</td>
                  <td className="py-1">{d.last ? <RunLine r={d.last} /> : <span className="text-muted-foreground">None</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollRegion>
      )}
      {eligible.length > 0 && a.latest && (
        <Button size="sm" variant="outline" disabled={!picked.size || bulk.isPending} data-testid="tp-update-selected"
          onClick={async () => {
            const why = await confirmAsk({
              title: `Update ${a.name} to ${a.latest} on ${picked.size} device${picked.size === 1 ? '' : 's'}?`,
              description: 'One signed plan per device, each checked as if requested alone; each waits on the approval signer.',
              confirmLabel: 'Request updates', reason: { label: 'Why (shown to the approvers)', minLength: 3, maxLength: 400, required: true },
            });
            if (why !== null) bulk.mutate(why);
          }}>Update selected</Button>
      )}
    </div>
  );
}

export function ThirdPartyCustomerPanel({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [editing, setEditing] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [deferring, setDeferring] = useState<TpCustomerApp | null>(null);
  const { data: v, isLoading, isError, error } = useQuery({
    queryKey: ['third-party-customer', businessId],
    queryFn: () => thirdPartyApi.customer(businessId).then((r) => r.data.data as TpCustomerView),
    retry: false,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['third-party-customer', businessId] });
  const end = useMutation({
    mutationFn: (id: string) => thirdPartyApi.endDeferral(id),
    onSuccess: () => { refresh(); toast({ title: 'Deferral ended' }); },
    onError: (e) => toast({ title: 'Not ended', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isLoading) return <p className="text-sm text-muted-foreground">Loading…</p>;
  if (isError || !v) return <p className="text-sm text-muted-foreground">{apiMessage(error, 'Third-party updates could not be read.')}</p>;
  const s = v.setting;
  return (
    <div className="grid min-w-0 grid-cols-1 gap-4" data-testid="tp-customer">
      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm">Third-party patching for {v.business.name}</CardTitle></CardHeader>
        <CardContent className="space-y-3 text-sm">
          <p data-testid="tp-setting-state">
            {s.invalid ? 'The stored setting does not validate, so third-party patching is treated as off. Save it again.'
              : s.enabled ? <>On. {s.windowWords ? <>Maintenance window: {s.windowWords}.</> : 'No maintenance window: nothing is requested automatically.'}{s.settings?.ringDays ? ` ${s.settings.ringDays} extra days per patch policy ring.` : ''}</>
                : 'Off (the default): nothing is updated by third-party patching. Detection below is shown either way.'}
            {s.updatedAt && <span className="text-muted-foreground"> Last changed {formatDate(s.updatedAt)}.</span>}
          </p>
          <div className="flex flex-wrap gap-2" data-testid="tp-totals">
            <StatusBadge tone="warning" label={`${v.totals.update_available} update${v.totals.update_available === 1 ? '' : 's'} available`} />
            <StatusBadge tone="success" label={`${v.totals.current} current`} />
            <StatusBadge tone="unknown" label={`${v.totals.unknown} unknown`} />
            <span className="text-xs text-muted-foreground">across {v.devices} Windows device{v.devices === 1 ? '' : 's'}{v.notWindows ? `; ${v.notWindows} other device${v.notWindows === 1 ? ' is' : 's are'} not assessed` : ''}.</span>
          </div>
          <p className="text-xs text-muted-foreground">Newest versions from the winget index{v.index.refreshedAt ? `, read ${formatDate(v.index.refreshedAt)}` : ', which has not been read yet'}.{v.index.lastError ? ` Last read failed: ${v.index.lastError}` : ''} &quot;Available since&quot; counts from when this server first saw a version.</p>
          {v.auto && (
            <p data-testid="tp-auto-state">{v.auto.blockedBy ? <>Automatic requests are not made now: {v.auto.blockedBy}</> : v.auto.windowOpen ? 'The maintenance window is open: due updates are requested automatically and wait for approval on the approval signer.' : `Automatic requests wait for the maintenance window${v.auto.nextWindow ? `, next ${formatDate(v.auto.nextWindow.start)}` : ''}.`}</p>
          )}
          {v.mayEdit ? (editing ? <SettingsEditor v={v} onDone={() => { setEditing(false); refresh(); }} /> : <Button size="sm" variant="outline" onClick={() => setEditing(true)} data-testid="tp-edit">Change</Button>)
            : <p className="text-xs text-muted-foreground" data-testid="tp-edit-refusal">{v.editRefusal}</p>}
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3"><CardTitle className="text-sm">Applications</CardTitle></CardHeader>
        <CardContent className="space-y-2 text-sm">
          <ScrollRegion label="Curated applications for this customer" className="relative overflow-x-auto">
            <table className="w-full text-left text-xs" data-testid="tp-apps">
              <thead className="text-muted-foreground"><tr>
                <th className="py-1 pr-2">Application</th><th className="py-1 pr-2">Newest</th><th className="py-1 pr-2">Devices</th><th className="py-1 pr-2">Rule</th><th className="py-1 pr-2">Possible CVEs</th><th className="py-1"><span className="sr-only">Actions</span></th>
              </tr></thead>
              <tbody>
                {v.apps.map((a) => (
                  <tr key={a.curatedId} className="border-t align-top" data-testid="tp-app" data-app={a.curatedId}>
                    <td className="py-1 pr-2">{a.name}<span className="block text-muted-foreground">{a.validation === 'untested' ? 'Untested catalog entry' : 'Validated catalog entry'}</span></td>
                    <td className="py-1 pr-2 font-mono">{a.latest ?? '—'}{a.firstSeenAt && <span className="block text-muted-foreground font-sans">since {formatDate(a.firstSeenAt)}</span>}</td>
                    <td className="py-1 pr-2 space-x-1">
                      {a.counts.update_available > 0 && <StatusBadge tone="warning" label={`${a.counts.update_available} to update`} />}
                      {a.counts.current > 0 && <StatusBadge tone="success" label={`${a.counts.current} current`} />}
                      {a.counts.unknown > 0 && <StatusBadge tone="unknown" label={`${a.counts.unknown} unknown`} />}
                      {!a.counts.update_available && !a.counts.current && !a.counts.unknown && <span className="text-muted-foreground">Not installed</span>}
                    </td>
                    <td className="py-1 pr-2">{a.ruleWords}{a.afterDays !== null ? ` after ${a.afterDays} day${a.afterDays === 1 ? '' : 's'}` : ''}{a.deferral && <span className="block">Deferred until {formatDate(a.deferral.until)}: {a.deferral.reason}</span>}</td>
                    <td className="py-1 pr-2"><CveNote cve={a.cve} /></td>
                    <td className="py-1 whitespace-nowrap text-right">
                      {a.devices.length > 0 && <Button size="sm" variant="ghost" className="h-7 text-xs" aria-expanded={open === a.curatedId} onClick={() => setOpen(open === a.curatedId ? null : a.curatedId)}>{open === a.curatedId ? 'Hide devices' : 'Devices'}</Button>}
                      {v.mayDefer && s.enabled && !a.deferral && a.counts.update_available > 0 && <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setDeferring(a)}>Defer</Button>}
                      {v.mayDefer && a.deferral && <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={async () => { if (await confirmAsk({ title: `End the deferral of ${a.name}?`, description: 'Updates may then be requested again.', confirmLabel: 'End deferral' })) end.mutate(a.deferral!.id); }}>End deferral</Button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
          {open && v.apps.find((a) => a.curatedId === open) && <AppDevices v={v} a={v.apps.find((a) => a.curatedId === open)!} onDone={refresh} />}
          <p className="text-xs text-muted-foreground">Possible CVEs come from the third-party application feed (Security → Vulnerabilities) when it is on and you may read it; they are possible matches, never counted as confirmed.</p>
        </CardContent>
      </Card>

      {(v.deferrals.length > 0 || v.autoRequests.length > 0) && (
        <Card>
          <CardHeader className="pb-3"><CardTitle className="text-sm">Deferrals and automatic requests</CardTitle></CardHeader>
          <CardContent className="space-y-2 text-xs">
            {v.deferrals.length > 0 && (
              <ul className="list-disc pl-5" data-testid="tp-deferrals">
                {v.deferrals.map((d) => (
                  <li key={d.id}>{v.apps.find((a) => a.curatedId === d.curatedId)?.name ?? d.curatedId}{d.device ? ` on ${d.device}` : ' (whole customer)'} until {formatDate(d.until)}: {d.reason}
                    {v.mayDefer && d.endpointId && <Button size="sm" variant="ghost" className="h-6 text-xs ml-1" onClick={async () => { if (await confirmAsk({ title: 'End this deferral?', description: 'Updates may then be requested again.', confirmLabel: 'End deferral' })) end.mutate(d.id); }}>End</Button>}
                  </li>
                ))}
              </ul>
            )}
            {v.autoRequests.length > 0 && (
              <ul className="list-disc pl-5" data-testid="tp-auto-requests">
                {v.autoRequests.map((r, i) => <li key={i}>{formatDate(r.at)}: {v.apps.find((a) => a.curatedId === r.curatedId)?.name ?? r.curatedId} {r.version} on {r.device ?? r.endpointId} (attempt {r.attempt}) — {r.jobId ? r.message : `not requested: ${r.message}`}</li>)}
              </ul>
            )}
          </CardContent>
        </Card>
      )}
      {deferring && (
        <DeferDialog title={`Defer ${deferring.name} for ${v.business.name}`} onClose={() => { setDeferring(null); refresh(); }}
          onSend={(days, reason) => thirdPartyApi.defer({ businessId: v.business.id, curatedId: deferring.curatedId, days, reason })} />
      )}
    </div>
  );
}
