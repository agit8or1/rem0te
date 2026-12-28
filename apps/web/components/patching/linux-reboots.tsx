'use client';

/**
 * Linux reboots, service restarts, the reboot policy and Linux deployment
 * rings (0.261, §263, pm.linux-reboot, pm.linux-services-restart,
 * pm.linux-reboot-policy, pm.linux-rings, pm.linux-maintenance-console).
 *
 * A button is drawn only where it can work: Reboot and Restart services
 * appear on a Linux device this person may ask for them on, and each says
 * why it cannot be pressed now in the server's own words (a Proxmox node,
 * a container, an unknown reboot requirement, a reboot already in flight,
 * the policy). Pressing one asks for a plan its approvers sign; nothing here
 * reboots or restarts anything itself.
 */

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { endpointsApi, linuxRebootsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { useNow } from '@/lib/client-hooks';
import { deviceState, gateLabel, rebootState, RING_KIND_WORDS, soakLeft } from '@/lib/linux-reboots';
import { Layers, Power, RotateCw } from 'lucide-react';

const REASON = { required: true, minLength: 3, maxLength: 300 } as const;
const selectClass = 'flex h-9 rounded-md border border-input bg-background px-2 text-sm';

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

interface RebootRow {
  id: string; jobId: string | null; state: string; basis: string; trigger: string; reason: string | null; graceMinutes: number;
  expectedKernel: string | null; kernelBefore: string | null; kernelAfter: string | null; scheduledFor: string | null; returnDeadline: string | null;
  checkedAt: string | null; failures: { code: string; words: string }[]; resolvedAt: string | null; resolveNote: string | null; createdAt: string;
  endpointId?: string; device?: string;
}
interface Decision { possible: boolean; reason: string | null; window?: { startsAt: string; endsAt: string }; expectedKernel?: string | null }
interface DeviceView {
  offered: boolean;
  host: { proxmoxNode: boolean; container: boolean | null } | null;
  reboot: null | {
    required: boolean | null; requiredReason: string | null; scannedAt: string | null; deferrals: number;
    policy: { mode: string; words: string; set: boolean; unreadable: boolean; graceMinutes: number; maxDeferrals: number; forceAfterMaxDeferrals: boolean };
    asRequired: Decision; asAuthorized: Decision;
  };
  restart: null | { listed: string[] | null; possible: boolean; reason: string | null };
  history: RebootRow[];
  action?: { reboot: { warnings: string[]; acknowledge: string }; restart: { warnings: string[]; acknowledge: string } };
  unproven: string;
}

function RebootHistory({ rows, onResolve }: { rows: RebootRow[]; onResolve?: (r: RebootRow) => void }) {
  if (!rows.length) return <p className="text-muted-foreground">No reboot has been asked for here.</p>;
  return (
    <ScrollRegion label="Reboots" className="relative overflow-x-auto">
      <table className="w-full text-left text-xs">
        <thead className="text-muted-foreground">
          <tr>
            {rows.some((r) => r.device) && <th className="py-1 pr-2 font-medium">Device</th>}
            <th className="py-1 pr-2 font-medium">Asked</th><th className="py-1 pr-2 font-medium">Basis</th><th className="py-1 pr-2 font-medium">State</th>
            <th className="py-1 pr-2 font-medium">Scheduled</th><th className="py-1 pr-2 font-medium">Verification</th>{onResolve && <th className="py-1 font-medium"><span className="sr-only">Recovery</span></th>}
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const st = rebootState(r.state);
            return (
              <tr key={r.id} className="border-t align-top" data-testid="linux-reboot-row">
                {rows.some((x) => x.device) && <td className="py-1 pr-2">{r.device}</td>}
                <td className="py-1 pr-2">{formatDate(r.createdAt)}</td>
                <td className="py-1 pr-2">{r.basis === 'required' ? 'Required' : 'Authorized by people'}{r.trigger === 'schedule' ? ', by schedule' : ''}</td>
                <td className="py-1 pr-2"><StatusBadge tone={st.tone} label={st.label} />{r.reason && r.state !== 'requested' && r.state !== 'verified' ? <div className="text-muted-foreground mt-0.5">{r.reason}</div> : null}</td>
                <td className="py-1 pr-2">{r.scheduledFor ? formatDate(r.scheduledFor) : 'Not yet'}{r.expectedKernel ? <div className="text-muted-foreground">For kernel {r.expectedKernel}</div> : null}</td>
                <td className="py-1 pr-2">
                  {r.state === 'verified' && <span>Boot id changed{r.kernelAfter ? `, running ${r.kernelAfter}` : ''}, packages consistent, required services active</span>}
                  {r.failures.length > 0 && <ul className="list-disc pl-4 text-status-critical">{r.failures.map((f) => <li key={f.code}>{f.words}</li>)}</ul>}
                  {r.state === 'scheduled' && r.returnDeadline && <span>Waiting for the device&apos;s check, until {formatDate(r.returnDeadline)}</span>}
                  {r.resolvedAt && <div className="text-muted-foreground">Recovered {formatDate(r.resolvedAt)}: {r.resolveNote}</div>}
                </td>
                {onResolve && <td className="py-1">{(r.state === 'failed' || r.state === 'escalated') && <Button size="sm" variant="outline" onClick={() => onResolve(r)}>Record recovery</Button>}</td>}
              </tr>
            );
          })}
        </tbody>
      </table>
    </ScrollRegion>
  );
}

/** The device's Linux reboot and service restart card (endpoint Patches tab). Not drawn where neither can be asked for and nothing was. */
export function LinuxRebootCard({ endpointId }: { endpointId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [units, setUnits] = useState<Set<string>>(new Set());
  const { data, isError } = useQuery<DeviceView>({
    queryKey: ['linux-reboot', endpointId], queryFn: () => linuxRebootsApi.device(endpointId).then((r) => r.data.data), retry: false, refetchInterval: 60_000,
  });
  const done = () => qc.invalidateQueries({ queryKey: ['linux-reboot'] });
  const reboot = useMutation({
    mutationFn: (b: { basis: 'required' | 'authorized'; reason: string }) => linuxRebootsApi.reboot(endpointId, b),
    onSuccess: () => { done(); toast({ title: 'Reboot requested', description: 'It waits for its approvers, then for the device.' }); },
    onError: (e) => { done(); toast({ title: 'Not requested', description: apiMessage(e, 'Refused.'), variant: 'destructive' }); },
  });
  const restart = useMutation({
    mutationFn: (b: { units: string[]; reason: string }) => linuxRebootsApi.restart(endpointId, b),
    onSuccess: () => { setUnits(new Set()); done(); toast({ title: 'Service restart requested', description: 'It waits for its approvers, then for the device.' }); },
    onError: (e) => toast({ title: 'Not requested', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const resolve = useMutation({
    mutationFn: (b: { id: string; note: string }) => linuxRebootsApi.resolve(b.id, b.note),
    onSuccess: () => { done(); toast({ title: 'Recovery recorded' }); },
    onError: (e) => toast({ title: 'Not recorded', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isError) return <Card data-testid="linux-reboot"><CardContent className="pt-4 text-xs text-muted-foreground">The Linux reboot state could not be read.</CardContent></Card>;
  if (!data || (!data.offered && data.history.length === 0)) return null;
  const rb = data.reboot;
  const ask = async (basis: 'required' | 'authorized') => {
    const d = basis === 'required' ? rb!.asRequired : rb!.asAuthorized;
    const reason = await confirmAsk({
      title: basis === 'required' ? 'Reboot this device (required)?' : 'Authorize a reboot of this device?',
      description: [...(data.action?.reboot.warnings ?? []), d.window ? `The plan's window: ${formatDate(d.window.startsAt)} to ${formatDate(d.window.endsAt)}.` : '', d.expectedKernel ? `It is expected to come back on kernel ${d.expectedKernel}.` : ''].filter(Boolean).join(' '),
      confirmLabel: 'Request reboot', destructive: true, reason: { label: 'Reason', hint: 'Shown to the approvers and recorded.', ...REASON },
    });
    if (reason) reboot.mutate({ basis, reason });
  };
  const askRestart = async () => {
    const reason = await confirmAsk({
      title: `Restart ${units.size} service(s)?`, description: (data.action?.restart.warnings ?? []).join(' '),
      confirmLabel: 'Request restart', reason: { label: 'Reason', hint: 'Shown to the approvers and recorded.', ...REASON },
    });
    if (reason) restart.mutate({ units: [...units], reason });
  };
  const askResolve = async (r: RebootRow) => {
    const note = await confirmAsk({ title: 'Record the recovery', description: 'Say what you found on the device and what you did (docs: Linux updates, Failed reboot recovery). Nothing is run.', confirmLabel: 'Record', reason: { label: 'What was found and done', hint: 'Recorded in the audit log.', ...REASON } });
    if (note) resolve.mutate({ id: r.id, note });
  };
  return (
    <Card data-testid="linux-reboot">
      <CardHeader className="pb-3 flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><Power className="h-4 w-4" />Reboot and services</CardTitle>
        {rb && <StatusBadge tone={rb.required === true ? 'warning' : rb.required === false ? 'neutral' : 'unknown'} label={rb.required === true ? 'Reboot required' : rb.required === false ? 'No reboot required' : 'Reboot requirement not known'} />}
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">{data.unproven}</p>
        {data.host?.proxmoxNode && <p>This is a Proxmox VE node: Rem0te never reboots a node through this action. Node maintenance arrives with batch 12.</p>}
        {data.host?.container === true && <p>This is a container: restart it from its host.</p>}
        {rb && (
          <>
            <p>Reboot policy: {rb.policy.words}{rb.policy.set ? '' : ' (no policy set: people decide every reboot)'}{rb.policy.unreadable ? '. The stored policy does not read, so people decide every reboot.' : ''}. Warning {rb.policy.graceMinutes} min; deferred {rb.deferrals} of {rb.policy.maxDeferrals} time(s).</p>
            {rb.requiredReason && <p className="text-muted-foreground">The latest scan{rb.scannedAt ? ` (${formatDate(rb.scannedAt)})` : ''}: {rb.requiredReason}</p>}
            {data.offered && (
              <div className="flex flex-wrap gap-3">
                <div className="space-y-1 min-w-0 max-w-full">
                  <Button size="sm" variant="destructive" disabled={!rb.asRequired.possible || reboot.isPending} onClick={() => ask('required')} data-testid="linux-reboot-required"><Power className="h-3.5 w-3.5 mr-1" />Reboot (required)</Button>
                  {!rb.asRequired.possible && rb.asRequired.reason && <p className="max-w-full sm:max-w-md text-muted-foreground break-words" data-testid="linux-reboot-required-why">{rb.asRequired.reason}</p>}
                </div>
                <div className="space-y-1 min-w-0 max-w-full">
                  <Button size="sm" variant="outline" disabled={!rb.asAuthorized.possible || reboot.isPending} onClick={() => ask('authorized')} data-testid="linux-reboot-authorized"><Power className="h-3.5 w-3.5 mr-1" />Authorize a reboot</Button>
                  {!rb.asAuthorized.possible && rb.asAuthorized.reason && <p className="max-w-full sm:max-w-md text-muted-foreground break-words" data-testid="linux-reboot-authorized-why">{rb.asAuthorized.reason}</p>}
                </div>
              </div>
            )}
          </>
        )}
        {data.offered && data.restart && (
          <div className="space-y-1 border-t pt-2">
            <p className="font-medium">Services the latest scan says need a restart</p>
            {data.restart.listed && data.restart.listed.length > 0 && (
              <ul className="flex flex-wrap gap-3">
                {data.restart.listed.map((u) => (
                  <li key={u}><label className="flex items-center gap-1"><input type="checkbox" aria-label={`Restart ${u}`} checked={units.has(u)} onChange={(e) => { const n = new Set(units); if (e.target.checked) n.add(u); else n.delete(u); setUnits(n); }} />{u}</label></li>
                ))}
              </ul>
            )}
            {data.restart.possible
              ? <Button size="sm" variant="outline" disabled={units.size === 0 || restart.isPending} onClick={askRestart} data-testid="linux-restart-services"><RotateCw className="h-3.5 w-3.5 mr-1" />Restart services</Button>
              : <p className="text-muted-foreground" data-testid="linux-restart-why">{data.restart.reason}</p>}
          </div>
        )}
        <div className="border-t pt-2"><p className="font-medium mb-1">Reboots</p><RebootHistory rows={data.history} onResolve={askResolve} /></div>
      </CardContent>
    </Card>
  );
}

/** One customer's upcoming reboots, the ones that need a person, and the history. */
export function LinuxRebootsPanel({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const confirmAsk = useConfirm();
  const { toast } = useToast();
  const { data, isError } = useQuery<{ upcoming: RebootRow[]; attention: RebootRow[]; history: RebootRow[]; unproven: string }>({
    queryKey: ['linux-reboots', businessId], queryFn: () => linuxRebootsApi.reboots(businessId).then((r) => r.data.data), retry: false, refetchInterval: 60_000,
  });
  const resolve = useMutation({
    mutationFn: (b: { id: string; note: string }) => linuxRebootsApi.resolve(b.id, b.note),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['linux-reboots'] }); toast({ title: 'Recovery recorded' }); },
    onError: (e) => toast({ title: 'Not recorded', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isError) return <p className="text-sm text-muted-foreground">Linux reboots could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const askResolve = async (r: RebootRow) => {
    const note = await confirmAsk({ title: 'Record the recovery', description: 'Say what you found on the device and what you did. Nothing is run.', confirmLabel: 'Record', reason: { label: 'What was found and done', hint: 'Recorded in the audit log.', ...REASON } });
    if (note) resolve.mutate({ id: r.id, note });
  };
  return (
    <Card data-testid="linux-reboots">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><Power className="h-4 w-4" />Linux reboots</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">{data.unproven}</p>
        <div><p className="font-medium mb-1">Upcoming</p><RebootHistory rows={data.upcoming} /></div>
        {data.attention.length > 0 && <div><p className="font-medium mb-1 text-status-critical">Needs a person</p><RebootHistory rows={data.attention} onResolve={askResolve} /></div>}
        <div><p className="font-medium mb-1">History</p><RebootHistory rows={data.history.slice(0, 50)} /></div>
      </CardContent>
    </Card>
  );
}

interface PolicyShape {
  schema: string; mode: string; graceMinutes: number; maxDeferrals: number; forceAfterMaxDeferrals: boolean; cooldownHours: number; maxPerDay: number;
  returnTimeoutMinutes: number; requiredUnits: string[]; rebootWindow: { days: string[]; start: string; end: string; timezone: string } | null;
  /** 0.301 (pm.linux-overdue-threshold-setting): hours before a required reboot is overdue; absent is 72. */
  overdueHours?: number;
}
interface PolicyView { policy: PolicyShape | null; applied: PolicyShape; set: boolean; unreadable: boolean; revision: number | null; mayEdit: boolean; why: string | null; modes: { mode: string; words: string }[]; templates: { id: string; name: string; description: string; policy: PolicyShape }[] }
const DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'];

/** The customer's Linux reboot policy, edited from a template; never applied until saved. */
export function LinuxRebootPolicyEditor({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const { data, isError } = useQuery<PolicyView>({ queryKey: ['linux-reboot-policy', businessId], queryFn: () => linuxRebootsApi.policy(businessId).then((r) => r.data.data), retry: false });
  const [draft, setDraft] = useState<PolicyShape | null>(null);
  const save = useMutation({
    mutationFn: (policy: PolicyShape | null) => linuxRebootsApi.setPolicy({ businessId, policy, revision: data?.revision ?? null }),
    onSuccess: () => { setDraft(null); qc.invalidateQueries({ queryKey: ['linux-reboot-policy'] }); qc.invalidateQueries({ queryKey: ['linux-reboot'] }); toast({ title: 'Reboot policy saved' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isError) return <p className="text-sm text-muted-foreground">The Linux reboot policy could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const p = draft ?? data.policy;
  const set = (patch: Partial<PolicyShape>) => setDraft({ ...(p ?? data.applied), ...patch });
  const num = (k: keyof PolicyShape, label: string, min: number, max: number) => (
    <div><Label className="text-xs" htmlFor={`lrp-${k}`}>{label}</Label><Input id={`lrp-${k}`} type="number" min={min} max={max} disabled={!data.mayEdit} value={String(p?.[k] ?? '')} onChange={(e) => set({ [k]: Number(e.target.value) } as Partial<PolicyShape>)} /></div>
  );
  return (
    <Card data-testid="linux-reboot-policy">
      <CardHeader className="pb-3"><CardTitle className="text-sm">Linux reboot policy</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        {!data.set && !draft && <p>No policy is set: nothing reboots on its own, and people ask for and approve every reboot. Start from a template to set one.</p>}
        {data.unreadable && <p className="text-status-warning">The stored policy does not read, so people decide every reboot until it is saved again.</p>}
        {!data.mayEdit && data.why && <p className="text-muted-foreground">{data.why}</p>}
        {data.mayEdit && (
          <div className="flex flex-wrap items-end gap-2">
            <div className="min-w-0 max-w-full"><Label className="text-xs" htmlFor="lrp-template">Start from a template</Label>
              <select id="lrp-template" className={`${selectClass} w-full max-w-full`} value="" onChange={(e) => { const t = data.templates.find((x) => x.id === e.target.value); if (t) setDraft(structuredClone(t.policy)); }}>
                <option value="">Choose…</option>{data.templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
              </select>
            </div>
          </div>
        )}
        {p && (
          <div className="grid gap-2 sm:grid-cols-3">
            <div className="sm:col-span-3"><Label className="text-xs" htmlFor="lrp-mode">When</Label>
              <select id="lrp-mode" className={`${selectClass} w-full max-w-full`} disabled={!data.mayEdit} value={p.mode} onChange={(e) => set({ mode: e.target.value, rebootWindow: e.target.value === 'reboot_window' ? (p.rebootWindow ?? { days: ['sun'], start: '02:00', end: '03:00', timezone: 'UTC' }) : null })}>
                {data.modes.map((m) => <option key={m.mode} value={m.mode}>{m.words}</option>)}
              </select>
            </div>
            {num('graceMinutes', 'Warning before the reboot (minutes)', 1, 240)}
            {num('maxDeferrals', 'Deferrals before escalating', 0, 20)}
            {num('cooldownHours', 'Cooldown between reboots (hours)', 0, 168)}
            {num('maxPerDay', 'Reboots per day, at most', 1, 10)}
            {num('returnTimeoutMinutes', 'Time to come back and check (minutes)', 10, 720)}
            <div><Label className="text-xs" htmlFor="lrp-overdueHours">A required reboot is overdue after (hours)</Label><Input id="lrp-overdueHours" type="number" min={12} max={720} disabled={!data.mayEdit} value={String(p.overdueHours ?? 72)} onChange={(e) => set({ overdueHours: Number(e.target.value) })} data-testid="lrp-overdue-hours" /></div>
            <div className="flex items-end gap-2"><input id="lrp-force" type="checkbox" disabled={!data.mayEdit} checked={p.forceAfterMaxDeferrals} onChange={(e) => set({ forceAfterMaxDeferrals: e.target.checked })} /><Label className="text-xs" htmlFor="lrp-force">After the last deferral, a person may reboot over logged-in users</Label></div>
            <div className="sm:col-span-3"><Label className="text-xs" htmlFor="lrp-units">Services that must be active afterwards (comma-separated .service units)</Label>
              <Input id="lrp-units" disabled={!data.mayEdit} value={p.requiredUnits.join(', ')} onChange={(e) => set({ requiredUnits: e.target.value.split(',').map((x) => x.trim()).filter(Boolean) })} />
            </div>
            {p.mode === 'reboot_window' && p.rebootWindow && (
              <fieldset className="sm:col-span-3 grid gap-2 sm:grid-cols-4 border rounded-md p-2">
                <legend className="px-1">Reboot window (weekly)</legend>
                <div className="sm:col-span-4 flex flex-wrap gap-2">{DAYS.map((d) => (
                  <label key={d} className="flex items-center gap-1"><input type="checkbox" disabled={!data.mayEdit} checked={p.rebootWindow!.days.includes(d)} onChange={(e) => set({ rebootWindow: { ...p.rebootWindow!, days: e.target.checked ? [...p.rebootWindow!.days, d] : p.rebootWindow!.days.filter((x) => x !== d) } })} />{d}</label>
                ))}</div>
                <div><Label className="text-xs" htmlFor="lrp-start">Starts</Label><Input id="lrp-start" disabled={!data.mayEdit} value={p.rebootWindow.start} onChange={(e) => set({ rebootWindow: { ...p.rebootWindow!, start: e.target.value } })} /></div>
                <div><Label className="text-xs" htmlFor="lrp-end">Ends</Label><Input id="lrp-end" disabled={!data.mayEdit} value={p.rebootWindow.end} onChange={(e) => set({ rebootWindow: { ...p.rebootWindow!, end: e.target.value } })} /></div>
                <div className="sm:col-span-2"><Label className="text-xs" htmlFor="lrp-tz">Time zone</Label><Input id="lrp-tz" disabled={!data.mayEdit} value={p.rebootWindow.timezone} onChange={(e) => set({ rebootWindow: { ...p.rebootWindow!, timezone: e.target.value } })} /></div>
              </fieldset>
            )}
          </div>
        )}
        {data.mayEdit && (
          <div className="flex flex-wrap gap-2">
            {draft && <Button size="sm" disabled={save.isPending} onClick={() => save.mutate(draft)}>Save policy</Button>}
            {draft && <Button size="sm" variant="outline" onClick={() => setDraft(null)}>Discard</Button>}
            {data.set && !draft && <Button size="sm" variant="outline" disabled={save.isPending} onClick={() => save.mutate(null)}>Remove the policy</Button>}
          </div>
        )}
      </CardContent>
    </Card>
  );
}

// ── Linux deployment rings ─────────────────────────────────────────────────

interface RingDevice { endpointId: string; name: string; site: string | null; state: string; install: { at: string; verified: boolean | null; outcome: string | null } | null; installPending: boolean; scanAt: string | null; health: { at: string; ok: boolean | null } | null; mayStart: boolean; waitReason: string | null }
interface ManifestGroupView { key: string; pm: string; osId: string; versionId: string; arch: string; unknown: boolean; endpointIds: { endpointId: string; name: string }[]; packages: { name: string; arch: string; candidate: string; repo: string; kernel: boolean; security: boolean | null; devices: number }[]; more: number }
interface RingView { index: number; kind: string; name: string; openedAt: string | null; gate: { ok: boolean; reason: string; detail: string; until: string | null }; progress: { devices: number; verified: number; failed: number; unknown: number; inMaintenance: number }; devices: RingDevice[]; manifests: ManifestGroupView[] }
interface DeploymentView { id: string; name: string; status: string; pausedReason: string | null; soakHours: number; failureThreshold: number; siteConcurrency: number; requireHealthCheck: boolean; redundancyGroups: { name: string; devices: { name: string }[] }[]; rings: RingView[]; next: { ring: number; may: boolean; why: string | null } | null; may: { manage: boolean } }

function DeploymentDetail({ id }: { id: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const nowTick = useNow(30_000);
  const { data, isError } = useQuery<DeploymentView>({ queryKey: ['linux-deployment', id], queryFn: () => linuxRebootsApi.deployment(id).then((r) => r.data.data), retry: false, refetchInterval: 30_000 });
  const done = () => { qc.invalidateQueries({ queryKey: ['linux-deployment'] }); qc.invalidateQueries({ queryKey: ['linux-deployments'] }); };
  const act = useMutation({
    mutationFn: (a: { kind: 'advance' | 'pause' | 'resume' | 'cancel'; reason?: string }) => a.kind === 'advance' ? linuxRebootsApi.advance(id) : a.kind === 'pause' ? linuxRebootsApi.pause(id, a.reason!) : a.kind === 'cancel' ? linuxRebootsApi.cancel(id, a.reason!) : linuxRebootsApi.resume(id, a.reason!),
    onSuccess: () => done(),
    onError: (e) => toast({ title: 'Refused', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isError) return <p className="text-muted-foreground">This deployment could not be read.</p>;
  if (!data) return <p className="text-muted-foreground">Loading…</p>;
  const ask = async (kind: 'pause' | 'resume' | 'cancel') => {
    const words = {
      pause: { title: 'Pause this deployment?', description: 'No ring opens and no device starts maintenance while it is paused.', label: 'Pause' },
      resume: { title: 'Resume this deployment?', description: 'A ring still over its failure threshold suspends it again.', label: 'Resume' },
      cancel: { title: 'Cancel this deployment?', description: 'It cannot be undone. Plans already asked for run to their own result; no further ring opens.', label: 'Cancel deployment' },
    }[kind];
    const reason = await confirmAsk({ title: words.title, description: words.description, confirmLabel: words.label, destructive: kind === 'cancel', reason: { label: 'Reason', hint: 'Recorded in the audit log.', ...REASON } });
    if (reason) act.mutate({ kind, reason });
  };
  return (
    <div className="space-y-3" data-testid="linux-deployment">
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={data.status === 'ACTIVE' ? 'info' : data.status === 'PAUSED' ? 'warning' : data.status === 'COMPLETED' ? 'success' : 'neutral'} label={data.status.toLowerCase()} />
        <span>Soak {data.soakHours} h · failures allowed per ring {data.failureThreshold} · at most {data.siteConcurrency} per site in maintenance{data.requireHealthCheck ? ' · health check required' : ''}</span>
      </div>
      {data.pausedReason && <p className="text-status-warning" data-testid="linux-deployment-paused">{data.pausedReason}</p>}
      {data.redundancyGroups.length > 0 && <p>Redundancy groups: {data.redundancyGroups.map((g) => `${g.name} (${g.devices.map((d) => d.name).join(', ')})`).join('; ')}</p>}
      {data.may.manage && (
        <div className="flex flex-wrap gap-2">
          {data.status === 'ACTIVE' && <Button size="sm" variant="outline" onClick={() => ask('pause')}>Pause</Button>}
          {data.status === 'PAUSED' && <Button size="sm" variant="outline" onClick={() => ask('resume')}>Resume</Button>}
          {(data.status === 'ACTIVE' || data.status === 'PAUSED') && <Button size="sm" variant="outline" onClick={() => ask('cancel')}>Cancel</Button>}
          {data.next && (data.next.may
            ? <Button size="sm" onClick={() => act.mutate({ kind: 'advance' })}>Open ring {data.next.ring}</Button>
            : <span className="text-muted-foreground">Ring {data.next.ring} cannot open yet: {data.next.why ?? 'the previous ring has not passed'}</span>)}
        </div>
      )}
      {data.rings.map((r) => {
        const g = gateLabel(r.gate.reason);
        const left = nowTick === null ? null : soakLeft(r.gate.until, nowTick);
        return (
          <div key={r.index} className="border rounded-md p-2 space-y-2" data-testid="linux-ring">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium">{r.name}</span><span className="text-muted-foreground">({RING_KIND_WORDS[r.kind] ?? r.kind}{r.openedAt ? `, opened ${formatDate(r.openedAt)}` : ', not open'})</span>
              <StatusBadge tone={g.tone} label={g.label} />
              <span>{r.progress.verified} of {r.progress.devices} verified · {r.progress.failed} failed · {r.progress.unknown} not known · {r.progress.inMaintenance} in maintenance</span>
              {left && <span>Soak: {left}</span>}
            </div>
            <p className="text-muted-foreground">{r.gate.detail}</p>
            <ScrollRegion label={`${r.name} devices`} className="relative overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-muted-foreground"><tr><th className="py-1 pr-2 font-medium">Device</th><th className="py-1 pr-2 font-medium">Site</th><th className="py-1 pr-2 font-medium">State</th><th className="py-1 pr-2 font-medium">Installed</th><th className="py-1 pr-2 font-medium">Scanned since</th><th className="py-1 pr-2 font-medium">Health</th><th className="py-1 font-medium">May start</th></tr></thead>
                <tbody>
                  {r.devices.map((d) => {
                    const s = deviceState(d.state);
                    return (
                      <tr key={d.endpointId} className="border-t align-top">
                        <td className="py-1 pr-2">{d.name}</td><td className="py-1 pr-2">{d.site ?? 'No site'}</td>
                        <td className="py-1 pr-2"><StatusBadge tone={s.tone} label={s.label} /></td>
                        <td className="py-1 pr-2">{d.install ? `${formatDate(d.install.at)}: ${d.install.verified === true ? 'verified by the package database' : d.install.verified === false ? 'not verified' : 'verification not known'}` : d.installPending ? 'Install in progress' : 'Not yet'}</td>
                        <td className="py-1 pr-2">{d.scanAt ? formatDate(d.scanAt) : 'No signed scan'}</td>
                        <td className="py-1 pr-2">{d.health ? (d.health.ok === true ? 'Passed' : d.health.ok === false ? 'Failed' : 'Not known') : 'Not checked'}</td>
                        <td className="py-1">{d.mayStart ? 'Yes' : d.waitReason ?? 'No'}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </ScrollRegion>
            {r.manifests.length > 0 && (
              <details>
                <summary className="cursor-pointer">Manifests by distribution ({r.manifests.length})</summary>
                {r.manifests.map((m) => (
                  <div key={m.key} className="mt-1">
                    <p className="font-medium">{m.unknown ? 'Not identified by its scan' : `${m.osId} ${m.versionId}, ${m.arch}, ${m.pm}`}: {m.endpointIds.map((e) => e.name).join(', ')}</p>
                    {m.packages.length === 0 ? <p className="text-muted-foreground">No pending packages reported.</p> : (
                      <ul className="pl-4 list-disc">{m.packages.map((p) => <li key={`${p.name}-${p.arch}-${p.candidate}`}>{p.name} {p.candidate} ({p.repo}){p.kernel ? ', kernel' : ''}{p.security === null ? ', security not known' : p.security ? ', security' : ''} · {p.devices} device(s)</li>)}{m.more > 0 && <li>and {m.more} more</li>}</ul>
                    )}
                  </div>
                ))}
              </details>
            )}
          </div>
        );
      })}
    </div>
  );
}

interface DeviceOption { id: string; name: string; hostname: string | null; platform: string | null }

function CreateDeployment({ businessId, onCreated }: { businessId: string; onCreated: (id: string) => void }) {
  const { toast } = useToast();
  const [name, setName] = useState('');
  const [ringOf, setRingOf] = useState<Record<string, number>>({});
  const [kinds, setKinds] = useState<string[]>(['canary', 'production']);
  const [soak, setSoak] = useState(24);
  const [threshold, setThreshold] = useState(0);
  const [perSite, setPerSite] = useState(1);
  const [health, setHealth] = useState(true);
  const [groups, setGroups] = useState('');
  const { data: devices = [] } = useQuery<DeviceOption[]>({
    queryKey: ['linux-ring-devices', businessId],
    queryFn: () => endpointsApi.list({ businessId, limit: '200' }).then((r) => ((r.data?.data?.endpoints ?? []) as DeviceOption[]).filter((d) => (d.platform ?? '').toLowerCase().startsWith('linux'))),
  });
  const create = useMutation({
    mutationFn: () => {
      const rings = kinds.map((k, i) => ({ kind: k, name: k === 'custom' ? `Ring ${i}` : null, endpointIds: Object.entries(ringOf).filter(([, r]) => r === i).map(([e]) => e) }));
      const byName = new Map(devices.map((d) => [(d.hostname ?? d.name).toLowerCase(), d.id]));
      const redundancyGroups = groups.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
        const [g, list] = l.split(':');
        return { name: g.trim(), endpointIds: (list ?? '').split(',').map((x) => byName.get(x.trim().toLowerCase()) ?? x.trim()).filter(Boolean) };
      });
      return linuxRebootsApi.createDeployment({ businessId, name, rings, soakHours: soak, failureThreshold: threshold, siteConcurrency: perSite, redundancyGroups, requireHealthCheck: health });
    },
    onSuccess: (r) => { toast({ title: 'Deployment created', description: 'Its first ring is open.' }); onCreated(r.data.data.id); },
    onError: (e) => toast({ title: 'Not created', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  return (
    <div className="space-y-2 border rounded-md p-2" data-testid="linux-deployment-create">
      <div className="grid gap-2 sm:grid-cols-3">
        <div className="sm:col-span-3"><Label className="text-xs" htmlFor="ld-name">Name</Label><Input id="ld-name" value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div><Label className="text-xs" htmlFor="ld-soak">Soak (hours)</Label><Input id="ld-soak" type="number" min={0} max={168} value={soak} onChange={(e) => setSoak(Number(e.target.value))} /></div>
        <div><Label className="text-xs" htmlFor="ld-threshold">Failures allowed per ring</Label><Input id="ld-threshold" type="number" min={0} max={50} value={threshold} onChange={(e) => setThreshold(Number(e.target.value))} /></div>
        <div><Label className="text-xs" htmlFor="ld-site">At most per site at once</Label><Input id="ld-site" type="number" min={1} max={50} value={perSite} onChange={(e) => setPerSite(Number(e.target.value))} /></div>
        <div className="flex items-end gap-2"><input id="ld-health" type="checkbox" checked={health} onChange={(e) => setHealth(e.target.checked)} /><Label className="text-xs" htmlFor="ld-health">Require a passing health check</Label></div>
      </div>
      <div className="flex flex-wrap items-end gap-2">
        {kinds.map((k, i) => (
          <div key={i}><Label className="text-xs" htmlFor={`ld-kind-${i}`}>Ring {i}</Label>
            <select id={`ld-kind-${i}`} className={selectClass} value={k} onChange={(e) => setKinds(kinds.map((x, j) => (j === i ? e.target.value : x)))}>
              {Object.entries(RING_KIND_WORDS).map(([v, w]) => <option key={v} value={v}>{w}</option>)}
            </select>
          </div>
        ))}
        {kinds.length < 5 && <Button size="sm" variant="outline" onClick={() => setKinds([...kinds, 'pilot'])}>Add a ring</Button>}
      </div>
      {devices.length === 0 ? <p className="text-muted-foreground">This customer has no Linux devices.</p> : (
        <ScrollRegion label="Linux devices" className="relative max-h-60 overflow-y-auto">
          <ul className="space-y-1">{devices.map((d) => (
            <li key={d.id} className="flex items-center gap-2">
              <label className="sr-only" htmlFor={`ld-ring-${d.id}`}>Ring for {d.hostname ?? d.name}</label>
              <select id={`ld-ring-${d.id}`} className={selectClass} value={ringOf[d.id] ?? -1} onChange={(e) => { const n = { ...ringOf }; const v = Number(e.target.value); if (v < 0) delete n[d.id]; else n[d.id] = v; setRingOf(n); }}>
                <option value={-1}>Not included</option>{kinds.map((_, i) => <option key={i} value={i}>Ring {i}</option>)}
              </select>
              <span>{d.hostname ?? d.name}</span>
            </li>
          ))}</ul>
        </ScrollRegion>
      )}
      <div><Label className="text-xs" htmlFor="ld-groups">Redundancy groups, one per line: name: device, device</Label>
        <textarea id="ld-groups" className="w-full rounded-md border border-input bg-background p-2 text-xs" rows={2} value={groups} onChange={(e) => setGroups(e.target.value)} />
      </div>
      <Button size="sm" disabled={create.isPending || name.trim().length < 3} onClick={() => create.mutate()}>Create deployment</Button>
    </div>
  );
}

/** One customer's Linux deployments: rings with progress, soak timers, suspension reasons, pause and resume. */
export function LinuxRingsPanel({ businessId }: { businessId: string }) {
  const [open, setOpen] = useState<string | null>(null);
  const [creating, setCreating] = useState(false);
  const qc = useQueryClient();
  const { data, isError } = useQuery<{ id: string; name: string; status: string; pausedReason: string | null; rings: number[]; opened: number; createdAt: string }[]>({
    queryKey: ['linux-deployments', businessId], queryFn: () => linuxRebootsApi.deployments(businessId).then((r) => r.data.data), retry: false, refetchInterval: 60_000,
  });
  if (isError) return <p className="text-sm text-muted-foreground">Linux deployments could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  return (
    <Card data-testid="linux-rings">
      <CardHeader className="pb-3 flex flex-row flex-wrap items-center justify-between gap-2 space-y-0">
        <CardTitle className="text-sm flex items-center gap-2"><Layers className="h-4 w-4" />Linux deployment rings</CardTitle>
        <Button size="sm" variant="outline" onClick={() => setCreating(!creating)}>{creating ? 'Close' : 'New deployment'}</Button>
      </CardHeader>
      <CardContent className="space-y-3 text-xs">
        <p className="text-muted-foreground">A ring opens only when the one before it passed: every device&apos;s install verified by its package database, a signed scan since, and (when required) a passing health check. Unknown never passes.</p>
        {creating && <CreateDeployment businessId={businessId} onCreated={(id) => { setCreating(false); setOpen(id); qc.invalidateQueries({ queryKey: ['linux-deployments'] }); }} />}
        {data.length === 0 && !creating && <p>No Linux deployments yet.</p>}
        <ul className="space-y-2">
          {data.map((d) => (
            <li key={d.id} className="border rounded-md p-2">
              <button type="button" className="text-left w-full flex flex-wrap items-center gap-2" aria-expanded={open === d.id} onClick={() => setOpen(open === d.id ? null : d.id)}>
                <span className="font-medium">{d.name}</span>
                <StatusBadge tone={d.status === 'ACTIVE' ? 'info' : d.status === 'PAUSED' ? 'warning' : d.status === 'COMPLETED' ? 'success' : 'neutral'} label={d.status.toLowerCase()} />
                <span>{d.opened} of {d.rings.length} ring(s) open · {d.rings.reduce((a, b) => a + b, 0)} device(s)</span>
              </button>
              {d.pausedReason && open !== d.id && <p className="text-status-warning mt-1">{d.pausedReason}</p>}
              {open === d.id && <div className="mt-2"><DeploymentDetail id={d.id} /></div>}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
