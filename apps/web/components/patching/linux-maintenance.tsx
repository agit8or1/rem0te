'use client';

/**
 * Linux maintenance schedules (0.260, §262, pm.linux-schedule-*): the
 * schedule editor and assignments on Patching → Linux patching, the
 * maintenance calendar, and one device's effective schedule with its next
 * scan, download, install and reboot.
 *
 * Everything drawn is the server's own answer (LinuxMaintenanceService); no
 * window is computed here. A schedule only decides when the patch policy
 * sweep asks for a plan: what runs, and whether the action exists in this
 * build, is said with each phase. Nothing here installs, scans or restarts.
 */

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { linuxMaintenanceApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge } from '@/components/common/status-badge';
import { ScrollRegion } from '@/components/common/scroll-region';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { CalendarClock, CalendarDays, Clock } from 'lucide-react';
import { RUN_STATUS, PHASES, WEEKDAYS, WEEKDAY_NAME, WEEKS, blankSchedule, type Phase, type Schedule, type Win } from '@/lib/linux-maintenance';

const selectClass = 'flex h-9 rounded-md border border-input bg-background px-2 text-sm';
function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

/** 0.304: the schedule's standing on the approval signer (the server's own words). */
interface SignerState { state: 'no_signer' | 'unsigned' | 'changed' | 'signed' | 'awaiting' | 'not_signed'; message: string; approvalUrl: string | null; revision: number | null }
interface Policy { id: string; name: string; revision: number; schedule: Schedule | null; unreadable: boolean; words: Record<Phase, string> | null; assignments: number; signer: SignerState | null }
const SIGNER_BADGE: Record<SignerState['state'], { tone: 'success' | 'info' | 'warning' | 'neutral'; label: string }> = {
  signed: { tone: 'success', label: 'Window signed' }, awaiting: { tone: 'info', label: 'Awaiting signer approval' },
  changed: { tone: 'warning', label: 'Changed since signed' }, not_signed: { tone: 'warning', label: 'Not signed' },
  unsigned: { tone: 'neutral', label: 'Portal hold only' }, no_signer: { tone: 'neutral', label: 'Portal hold only' },
};
interface Assignment { id: string; targetKind: string; targetId: string; target: string | null; mode: 'assign' | 'exclude'; policyId: string | null; priority: number | null }
interface ListView {
  businessId: string; timezone: string | null; mayEdit: boolean; why: string | null; dispatchable: Record<Phase, boolean>;
  policies: Policy[]; assignments: Assignment[]; templates: { id: string; name: string; description: string; schedule: Schedule }[];
  targets: {
    sites: { id: string; name: string; timezone: string | null }[]; groups: { id: string; name: string }[]; devices: { id: string; name: string }[]; tags: string[];
    /** 0.306: Proxmox VE targets; empty (and not offered) for a customer with none. */
    clusters?: { id: string; name: string }[]; nodes?: { id: string; name: string }[]; containers?: { id: string; name: string }[];
  };
}

const PHASE_LABEL: Record<Phase, string> = { scan: 'Scan', download: 'Download', install: 'Install', reboot: 'Reboot when required' };
const KIND_LABEL: Record<string, string> = { customer: 'Customer', site: 'Site', tag: 'Tag', group: 'Device group', cluster: 'Proxmox cluster', node: 'Proxmox node', container: 'Proxmox container', endpoint: 'Device' };
const PVE_KINDS: Record<string, 'clusters' | 'nodes' | 'containers'> = { cluster: 'clusters', node: 'nodes', container: 'containers' };

/** One phase's window: its kind, then the fields that kind has. */
function WindowFields({ id, phase, value, onChange }: { id: string; phase: Phase; value: Win | null; onChange: (w: Win | null) => void }) {
  const kind = value?.kind ?? '';
  const times = (w: Win) => ({ start: w.start, end: w.end });
  const pick = (k: string) => {
    const t = value ? times(value) : { start: '22:00', end: '02:00' };
    if (!k) onChange(null);
    else if (k === 'once') onChange({ kind: 'once', date: new Date(Date.now() + 7 * 86_400_000).toISOString().slice(0, 10), ...t });
    else if (k === 'daily') onChange({ kind: 'daily', ...t });
    else if (k === 'weekly') onChange({ kind: 'weekly', days: ['sat'], ...t });
    else if (k === 'monthly_day') onChange({ kind: 'monthly_day', day: 1, ...t });
    else onChange({ kind: 'monthly_weekday', week: 'second', weekday: 'tue', ...t });
  };
  return (
    <fieldset className="space-y-2 rounded-md border p-2" data-testid={`${id}-${phase}`}>
      <legend className="px-1 text-xs font-medium">{PHASE_LABEL[phase]}</legend>
      <div className="flex flex-wrap items-end gap-2">
        <div className="space-y-1">
          <Label htmlFor={`${id}-${phase}-kind`} className="text-xs">{PHASE_LABEL[phase]} schedule</Label>
          <select id={`${id}-${phase}-kind`} className={selectClass} value={kind} onChange={(e) => pick(e.target.value)}>
            <option value="">Not scheduled</option>
            <option value="once">Once</option>
            <option value="daily">Every day</option>
            <option value="weekly">Weekly</option>
            <option value="monthly_day">Monthly, on a day</option>
            <option value="monthly_weekday">Monthly, on a weekday</option>
          </select>
        </div>
        {value && (
          <>
            {value.kind === 'once' && (
              <div className="space-y-1"><Label htmlFor={`${id}-${phase}-date`} className="text-xs">Date</Label>
                <Input id={`${id}-${phase}-date`} type="date" className="h-9" value={value.date} onChange={(e) => onChange({ ...value, date: e.target.value })} /></div>
            )}
            {value.kind === 'monthly_day' && (
              <div className="space-y-1"><Label htmlFor={`${id}-${phase}-day`} className="text-xs">Day of the month (1–28)</Label>
                <Input id={`${id}-${phase}-day`} type="number" min={1} max={28} className="h-9 w-24" value={value.day} onChange={(e) => onChange({ ...value, day: Number(e.target.value) })} /></div>
            )}
            {value.kind === 'monthly_weekday' && (
              <>
                <div className="space-y-1"><Label htmlFor={`${id}-${phase}-week`} className="text-xs">Which</Label>
                  <select id={`${id}-${phase}-week`} className={selectClass} value={value.week} onChange={(e) => onChange({ ...value, week: e.target.value as typeof value.week })}>
                    {WEEKS.map((w) => <option key={w} value={w}>{w === 'fifth' ? 'fifth (skips months without one)' : w}</option>)}
                  </select></div>
                <div className="space-y-1"><Label htmlFor={`${id}-${phase}-weekday`} className="text-xs">Weekday</Label>
                  <select id={`${id}-${phase}-weekday`} className={selectClass} value={value.weekday} onChange={(e) => onChange({ ...value, weekday: e.target.value as typeof value.weekday })}>
                    {WEEKDAYS.map((d) => <option key={d} value={d}>{WEEKDAY_NAME[d]}</option>)}
                  </select></div>
              </>
            )}
            <div className="space-y-1"><Label htmlFor={`${id}-${phase}-start`} className="text-xs">Opens</Label>
              <Input id={`${id}-${phase}-start`} type="time" className="h-9" value={value.start} onChange={(e) => onChange({ ...value, start: e.target.value })} /></div>
            <div className="space-y-1"><Label htmlFor={`${id}-${phase}-end`} className="text-xs">Closes</Label>
              <Input id={`${id}-${phase}-end`} type="time" className="h-9" value={value.end} onChange={(e) => onChange({ ...value, end: e.target.value })} /></div>
          </>
        )}
      </div>
      {value?.kind === 'weekly' && (
        <div className="flex flex-wrap gap-3" role="group" aria-label={`${PHASE_LABEL[phase]} days`}>
          {WEEKDAYS.map((d) => (
            <label key={d} className="flex min-h-6 min-w-6 items-center gap-1 text-xs">
              <input type="checkbox" checked={value.days.includes(d)} onChange={(e) => onChange({ ...value, days: e.target.checked ? WEEKDAYS.filter((x) => x === d || value.days.includes(x)) : value.days.filter((x) => x !== d) })} />
              {WEEKDAY_NAME[d]}
            </label>
          ))}
        </div>
      )}
      {value && value.end <= value.start && <p className="text-xs text-muted-foreground">Closes the next day (across midnight).</p>}
    </fieldset>
  );
}

const num = (v: string) => (v.trim() === '' ? null : Number(v));

function PolicyForm({ businessId, data, editing, onDone }: { businessId: string; data: ListView; editing: Policy | null; onDone: () => void }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [name, setName] = useState(editing?.name ?? '');
  const [s, setS] = useState<Schedule>(editing?.schedule ? structuredClone(editing.schedule) : blankSchedule());
  const [tpl, setTpl] = useState('');
  const set = (patch: Partial<Schedule>) => setS((x) => ({ ...x, ...patch }));
  const save = useMutation({
    mutationFn: async (): Promise<unknown> => (editing ? linuxMaintenanceApi.update(editing.id, { name, schedule: s, revision: editing.revision }) : linuxMaintenanceApi.create({ businessId, name, schedule: s })),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['linux-maintenance'] }); toast({ title: 'Maintenance policy saved', description: 'Its devices follow it from the next sweep.' }); onDone(); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  return (
    <form className="space-y-3 rounded-md border p-3" data-testid="linux-maint-form" onSubmit={async (e) => {
      e.preventDefault();
      if (await confirmAsk({ title: editing ? 'Save this maintenance policy?' : 'Create this maintenance policy?', description: 'It decides when installs and reboots may happen on every device it is assigned to. The change is recorded in the audit log.', confirmLabel: 'Save policy' })) save.mutate();
    }}>
      {!editing && data.templates.length > 0 && (
        <div className="flex flex-wrap items-end gap-2">
          <div className="space-y-1">
            <Label htmlFor="lm-template" className="text-xs">Start from a template (optional)</Label>
            <select id="lm-template" className={selectClass} value={tpl} onChange={(e) => setTpl(e.target.value)}>
              <option value="">An empty schedule</option>
              {data.templates.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
            </select>
          </div>
          <Button type="button" size="sm" variant="outline" disabled={!tpl} data-testid="linux-maint-apply-template"
            onClick={() => { const t = data.templates.find((x) => x.id === tpl); if (t) { setS(structuredClone(t.schedule)); if (!name) setName(t.name); } }}>Use template</Button>
          {tpl && <p className="w-full text-xs text-muted-foreground">{data.templates.find((x) => x.id === tpl)?.description} Every field stays editable; nothing is saved until you save.</p>}
        </div>
      )}
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1"><Label htmlFor="lm-name" className="text-xs">Name</Label><Input id="lm-name" value={name} maxLength={100} onChange={(e) => setName(e.target.value)} required /></div>
        <div className="space-y-1"><Label htmlFor="lm-tz" className="text-xs">Time zone (blank: the device&apos;s site, then the customer&apos;s)</Label>
          <Input id="lm-tz" value={s.timezone ?? ''} placeholder="e.g. America/New_York" onChange={(e) => set({ timezone: e.target.value.trim() ? e.target.value.trim() : null })} /></div>
      </div>
      <div className="grid gap-2 lg:grid-cols-2">
        {PHASES.map((p) => <WindowFields key={p} id="lm" phase={p} value={s[p]} onChange={(w) => set({ [p]: w } as Partial<Schedule>)} />)}
      </div>
      <div className="space-y-1">
        <p className="text-xs font-medium" id="lm-excluded-label">No install or reboot on</p>
        <div className="flex flex-wrap gap-3" role="group" aria-labelledby="lm-excluded-label">
          {WEEKDAYS.map((d) => (
            <label key={d} className="flex min-h-6 min-w-6 items-center gap-1 text-xs">
              <input type="checkbox" checked={s.excludedWeekdays.includes(d)} onChange={(e) => set({ excludedWeekdays: e.target.checked ? WEEKDAYS.filter((x) => x === d || s.excludedWeekdays.includes(x)) : s.excludedWeekdays.filter((x) => x !== d) })} />
              {WEEKDAY_NAME[d]}
            </label>
          ))}
        </div>
      </div>
      <div className="grid gap-3 sm:grid-cols-3">
        <div className="space-y-1"><Label htmlFor="lm-retries" className="text-xs">Retries inside the window (0–5)</Label>
          <Input id="lm-retries" type="number" min={0} max={5} value={s.retry.maxAttempts} onChange={(e) => set({ retry: { ...s.retry, maxAttempts: Number(e.target.value) } })} /></div>
        <div className="space-y-1"><Label htmlFor="lm-backoff" className="text-xs">First retry after (minutes, doubles)</Label>
          <Input id="lm-backoff" type="number" min={5} max={240} value={s.retry.backoffMinutes} onChange={(e) => set({ retry: { ...s.retry, backoffMinutes: Number(e.target.value) } })} /></div>
        <div className="space-y-1"><Label htmlFor="lm-jitter" className="text-xs">Random start within (minutes, 0–240)</Label>
          <Input id="lm-jitter" type="number" min={0} max={240} value={s.jitterMinutes} onChange={(e) => set({ jitterMinutes: Number(e.target.value) })} /></div>
        <div className="space-y-1"><Label htmlFor="lm-max" className="text-xs">Installs at once, this policy (blank: no limit)</Label>
          <Input id="lm-max" type="number" min={1} max={500} value={s.maxConcurrent ?? ''} onChange={(e) => set({ maxConcurrent: num(e.target.value) })} /></div>
        <div className="space-y-1"><Label htmlFor="lm-max-site" className="text-xs">Installs at once, per site (blank: no limit)</Label>
          <Input id="lm-max-site" type="number" min={1} max={500} value={s.maxConcurrentPerSite ?? ''} onChange={(e) => set({ maxConcurrentPerSite: num(e.target.value) })} /></div>
        <div className="space-y-1"><Label htmlFor="lm-bw" className="text-xs">Download limit, KB/s (blank: none)</Label>
          <Input id="lm-bw" type="number" min={0} max={1000000} value={s.bandwidthKBps ?? ''} onChange={(e) => set({ bandwidthKBps: num(e.target.value) })} /></div>
        <div className="space-y-1"><Label htmlFor="lm-deadline" className="text-xs">Install approved updates within (days, blank: no deadline)</Label>
          <Input id="lm-deadline" type="number" min={1} max={90} value={s.deadlineDays ?? ''} onChange={(e) => set({ deadlineDays: num(e.target.value) })} /></div>
      </div>
      <p className="text-xs text-muted-foreground">A device that is offline for its whole window is never installed or restarted late: it waits for the next window. Only a scan runs when it comes back. A deadline is reported, never met by working outside a window.</p>
      <div className="flex gap-2">
        <Button type="submit" size="sm" disabled={save.isPending || !name.trim()}>Save policy</Button>
        <Button type="button" size="sm" variant="ghost" onClick={onDone}>Cancel</Button>
      </div>
    </form>
  );
}

function AssignForm({ businessId, data }: { businessId: string; data: ListView }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const [kind, setKind] = useState('customer');
  const [target, setTarget] = useState('');
  const [mode, setMode] = useState<'assign' | 'exclude'>('assign');
  const [policyId, setPolicyId] = useState(data.policies[0]?.id ?? '');
  const [priority, setPriority] = useState('1');
  const ranked = kind === 'group' || kind === 'tag';
  const targetId = kind === 'customer' ? businessId : target;
  const go = useMutation({
    mutationFn: () => linuxMaintenanceApi.assign({ businessId, targetKind: kind, targetId, mode, policyId: mode === 'assign' ? policyId : null, priority: ranked ? Number(priority) : null }),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['linux-maintenance'] }); toast({ title: mode === 'assign' ? 'Assigned' : 'Excluded' }); setTarget(''); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const options = kind === 'site' ? data.targets.sites : kind === 'group' ? data.targets.groups : kind === 'endpoint' ? data.targets.devices : kind === 'tag' ? data.targets.tags.map((t) => ({ id: t, name: t }))
    : PVE_KINDS[kind] ? data.targets[PVE_KINDS[kind]] ?? [] : [];
  // A Proxmox kind is offered only when the customer has one to name.
  const kinds = Object.entries(KIND_LABEL).filter(([k]) => !PVE_KINDS[k] || (data.targets[PVE_KINDS[k]] ?? []).length > 0);
  return (
    <div className="flex flex-wrap items-end gap-2" data-testid="linux-maint-assign">
      <div className="space-y-1"><Label htmlFor="la-kind" className="text-xs">Applies to</Label>
        <select id="la-kind" className={selectClass} value={kind} onChange={(e) => { setKind(e.target.value); setTarget(''); }}>
          {kinds.map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select></div>
      {kind !== 'customer' && (
        <div className="space-y-1"><Label htmlFor="la-target" className="text-xs">{KIND_LABEL[kind]}</Label>
          <select id="la-target" className={selectClass} value={target} onChange={(e) => setTarget(e.target.value)}>
            <option value="">{options.length ? 'Choose…' : 'None to choose'}</option>
            {options.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
          </select></div>
      )}
      <div className="space-y-1"><Label htmlFor="la-mode" className="text-xs">What</Label>
        <select id="la-mode" className={selectClass} value={mode} onChange={(e) => setMode(e.target.value as 'assign' | 'exclude')}>
          <option value="assign">Use a policy</option>
          <option value="exclude">Exclude (nothing scheduled)</option>
        </select></div>
      {mode === 'assign' && (
        <div className="space-y-1"><Label htmlFor="la-policy" className="text-xs">Policy</Label>
          <select id="la-policy" className={selectClass} value={policyId} onChange={(e) => setPolicyId(e.target.value)}>
            {data.policies.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
          </select></div>
      )}
      {ranked && (
        <div className="space-y-1"><Label htmlFor="la-priority" className="text-xs">Priority (1 first)</Label>
          <Input id="la-priority" type="number" min={1} max={999} className="h-9 w-24" value={priority} onChange={(e) => setPriority(e.target.value)} /></div>
      )}
      <Button size="sm" variant="outline" disabled={go.isPending || !targetId || (mode === 'assign' && !policyId)} onClick={() => go.mutate()}>Save assignment</Button>
    </div>
  );
}

/** Patching → Linux patching: one customer's maintenance policies, their assignments and its time zone. */
export function LinuxMaintenancePolicies({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const { data, isError } = useQuery<ListView>({ queryKey: ['linux-maintenance', 'list', businessId], queryFn: () => linuxMaintenanceApi.list(businessId).then((r) => r.data.data), retry: false });
  const [editing, setEditing] = useState<Policy | 'new' | null>(null);
  const [tz, setTz] = useState<string | null>(null);
  const saveTz = useMutation({
    mutationFn: (v: string | null) => linuxMaintenanceApi.setTimezone(businessId, v),
    onSuccess: () => { setTz(null); qc.invalidateQueries({ queryKey: ['linux-maintenance'] }); toast({ title: 'Time zone saved' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const del = useMutation({
    mutationFn: (p: Policy) => linuxMaintenanceApi.remove(p.id, p.revision),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['linux-maintenance'] }); toast({ title: 'Policy deleted' }); },
    onError: (e) => toast({ title: 'Not deleted', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const sign = useMutation({
    mutationFn: (p: Policy) => linuxMaintenanceApi.sign(p.id),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['linux-maintenance'] }); toast({ title: 'Sent to the approval signer', description: 'Two other approvers approve it there.' }); },
    onError: (e) => toast({ title: 'Not sent', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  const unassign = useMutation({
    mutationFn: (id: string) => linuxMaintenanceApi.unassign(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['linux-maintenance'] }),
    onError: (e) => toast({ title: 'Not removed', description: apiMessage(e, 'Refused.'), variant: 'destructive' }),
  });
  if (isError) return <p className="text-sm text-muted-foreground">The Linux maintenance policies could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const pname = (id: string | null) => data.policies.find((p) => p.id === id)?.name ?? '';
  const notBuilt = PHASES.filter((p) => !data.dispatchable[p]);
  return (
    <Card data-testid="linux-maintenance">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><CalendarClock className="h-4 w-4" />Linux maintenance schedules</CardTitle></CardHeader>
      <CardContent className="space-y-4 text-xs">
        <p className="text-muted-foreground">When each device may scan, download, install and reboot. Approvals decide what installs; a schedule decides only when. The most specific assignment wins: device, then device group, tag, site, customer.</p>
        {notBuilt.length > 0 && <p data-testid="linux-maint-not-built">Not yet run by this release: {notBuilt.map((p) => PHASE_LABEL[p]).join(', ')}. Their windows are kept and shown; when one is due, the device records that nothing was sent.</p>}
        {!data.mayEdit && data.why && <p className="text-muted-foreground">{data.why}</p>}

        <section className="space-y-1" aria-labelledby="lm-tz-h">
          <h3 id="lm-tz-h" className="text-xs font-semibold">Customer time zone</h3>
          <p>{data.timezone ? <>This customer&apos;s schedules read in <span className="font-mono">{data.timezone}</span> unless a policy or a site sets another.</> : 'None set: a policy or the device\'s site must name one, or nothing is scheduled.'}</p>
          {data.mayEdit && (tz === null
            ? <Button size="sm" variant="outline" onClick={() => setTz(data.timezone ?? '')}>Change the time zone</Button>
            : (
              <form className="flex flex-wrap items-end gap-2" onSubmit={(e) => { e.preventDefault(); saveTz.mutate(tz.trim() ? tz.trim() : null); }}>
                <div className="space-y-1"><Label htmlFor="lm-customer-tz" className="text-xs">IANA time zone (blank: none)</Label>
                  <Input id="lm-customer-tz" className="h-9" value={tz} placeholder="e.g. America/New_York" onChange={(e) => setTz(e.target.value)} /></div>
                <Button type="submit" size="sm" disabled={saveTz.isPending}>Save</Button>
                <Button type="button" size="sm" variant="ghost" onClick={() => setTz(null)}>Cancel</Button>
              </form>
            ))}
        </section>

        <section className="space-y-2" aria-labelledby="lm-pol-h">
          <h3 id="lm-pol-h" className="text-xs font-semibold">Policies</h3>
          {data.policies.length === 0 && <p data-testid="linux-maint-none">No maintenance policy: nothing is scheduled for this customer&apos;s Linux devices.</p>}
          {data.policies.map((p) => (
            <div key={p.id} className="rounded-md border p-2 space-y-1" data-testid="linux-maint-policy">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{p.name}</span>
                <StatusBadge tone="neutral" label={`${p.assignments} assignment${p.assignments === 1 ? '' : 's'}`} />
                {p.unreadable && <StatusBadge tone="critical" label="Unreadable: schedules nothing" />}
                {p.schedule?.timezone && <span className="font-mono">{p.schedule.timezone}</span>}
                {p.signer && <StatusBadge tone={SIGNER_BADGE[p.signer.state].tone} label={SIGNER_BADGE[p.signer.state].label} />}
              </div>
              {p.signer && (
                <p data-testid="linux-maint-signer">{p.signer.message}{p.signer.approvalUrl && <> <a className="underline" href={p.signer.approvalUrl} target="_blank" rel="noreferrer">Open on the approval signer</a></>}</p>
              )}
              {p.words && (
                <ul className="pl-4 list-disc">
                  {PHASES.map((ph) => <li key={ph}>{PHASE_LABEL[ph]}: {p.words![ph]}</li>)}
                  {p.schedule && p.schedule.excludedWeekdays.length > 0 && <li>No install or reboot on {p.schedule.excludedWeekdays.map((d) => WEEKDAY_NAME[d]).join(', ')}</li>}
                </ul>
              )}
              {data.mayEdit && editing === null && (
                <div className="flex gap-2">
                  <Button size="sm" variant="outline" onClick={() => setEditing(p)}>Edit</Button>
                  {p.signer && ['unsigned', 'changed', 'not_signed'].includes(p.signer.state) && !p.unreadable && (
                    <Button size="sm" variant="outline" data-testid="linux-maint-sign" disabled={sign.isPending} onClick={() => sign.mutate(p)}>Send to approval signer</Button>
                  )}
                  <Button size="sm" variant="ghost" disabled={del.isPending} onClick={async () => {
                    if (await confirmAsk({ title: `Delete "${p.name}"?`, description: `Its ${p.assignments} assignment(s) are removed with it, and the devices they covered have nothing scheduled until another policy applies.`, confirmLabel: 'Delete policy', destructive: true })) del.mutate(p);
                  }}>Delete</Button>
                </div>
              )}
              {editing !== null && editing !== 'new' && editing.id === p.id && <PolicyForm businessId={businessId} data={data} editing={p} onDone={() => setEditing(null)} />}
            </div>
          ))}
          {data.mayEdit && editing === null && <Button size="sm" variant="outline" data-testid="linux-maint-new" onClick={() => setEditing('new')}>New maintenance policy</Button>}
          {editing === 'new' && <PolicyForm businessId={businessId} data={data} editing={null} onDone={() => setEditing(null)} />}
        </section>

        <section className="space-y-2" aria-labelledby="lm-asg-h">
          <h3 id="lm-asg-h" className="text-xs font-semibold">Assignments</h3>
          {data.assignments.length === 0 ? <p>None: no device has a maintenance policy.</p> : (
            <ScrollRegion label="Maintenance assignments">
              <table className="w-full text-left">
                <thead><tr className="border-b"><th className="py-1 pr-2">Applies to</th><th className="py-1 pr-2">What</th><th className="py-1 pr-2">Priority</th>{data.mayEdit && <th className="py-1"><span className="sr-only">Actions</span></th>}</tr></thead>
                <tbody>
                  {data.assignments.map((a) => (
                    <tr key={a.id} className="border-b last:border-0">
                      <td className="py-1 pr-2">{KIND_LABEL[a.targetKind] ?? a.targetKind}: {a.target ?? a.targetId}</td>
                      <td className="py-1 pr-2">{a.mode === 'exclude' ? <StatusBadge tone="neutral" label="Excluded" /> : pname(a.policyId)}</td>
                      <td className="py-1 pr-2">{a.priority ?? '—'}</td>
                      {data.mayEdit && <td className="py-1"><Button size="sm" variant="ghost" aria-label={`Remove the assignment of ${a.target ?? a.targetId}`} onClick={() => unassign.mutate(a.id)}>Remove</Button></td>}
                    </tr>
                  ))}
                </tbody>
              </table>
            </ScrollRegion>
          )}
          {data.mayEdit && (data.policies.length > 0 ? <AssignForm businessId={businessId} data={data} /> : <p className="text-muted-foreground">Create a policy before assigning one. An exclusion needs no policy, but there is nothing to exclude from yet.</p>)}
        </section>
      </CardContent>
    </Card>
  );
}

interface CalEntry { policyId: string; policy: string; phase: Phase; label: string; tz: string; start: string; end: string; startLocal: string; endLocal: string; segments: { start: string; end: string }[]; heldBy: string[]; held: boolean; devices: number; rebootRequired?: number; rebootUnknown?: number }
interface CalView { days: number; devices: number; unscheduled: { noPolicy: number; excluded: number; noZone: number; unreadable: number }; entries: CalEntry[]; more: boolean; blackouts: { name: string; startsAt: string; endsAt: string }[] }

/** The maintenance calendar: one customer's upcoming windows and reboots, per policy and zone. */
export function LinuxMaintenanceCalendar({ businessId }: { businessId: string }) {
  const [days, setDays] = useState(14);
  const { data, isError } = useQuery<CalView>({ queryKey: ['linux-maintenance', 'calendar', businessId, days], queryFn: () => linuxMaintenanceApi.calendar(businessId, days).then((r) => r.data.data), retry: false });
  if (isError) return <p className="text-sm text-muted-foreground">The maintenance calendar could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  const u = data.unscheduled;
  return (
    <Card data-testid="linux-maint-calendar">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><CalendarDays className="h-4 w-4" />Maintenance calendar</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        <div className="flex flex-wrap items-end gap-2">
          <div className="space-y-1"><Label htmlFor="lm-cal-days" className="text-xs">Show the next</Label>
            <select id="lm-cal-days" className={selectClass} value={days} onChange={(e) => setDays(Number(e.target.value))}>
              <option value={7}>7 days</option><option value={14}>14 days</option><option value={31}>31 days</option>
            </select></div>
          <p>{data.devices} Linux device{data.devices === 1 ? '' : 's'}; not scheduled: {u.noPolicy} with no policy, {u.excluded} excluded, {u.noZone} with no time zone{u.unreadable ? `, ${u.unreadable} under an unreadable policy` : ''}.</p>
        </div>
        {data.entries.length === 0 ? <p data-testid="linux-maint-calendar-empty">No maintenance window in the next {data.days} days.</p> : (
          <ScrollRegion label="Upcoming maintenance windows">
            <table className="w-full text-left">
              <thead><tr className="border-b"><th className="py-1 pr-2">When (device time)</th><th className="py-1 pr-2">What</th><th className="py-1 pr-2">Policy</th><th className="py-1 pr-2">Devices</th><th className="py-1">Held</th></tr></thead>
              <tbody>
                {data.entries.map((e) => (
                  <tr key={`${e.policyId}-${e.phase}-${e.tz}-${e.start}`} className="border-b last:border-0 align-top" data-testid="linux-maint-calendar-entry">
                    <td className="py-1 pr-2">{e.startLocal} → {e.endLocal.replace(` ${e.tz}`, '')}</td>
                    <td className="py-1 pr-2">{e.label}</td>
                    <td className="py-1 pr-2">{e.policy}</td>
                    <td className="py-1 pr-2">{e.devices}{e.phase === 'reboot' ? ` (${e.rebootRequired ?? 0} need a restart, ${e.rebootUnknown ?? 0} not known)` : ''}</td>
                    <td className="py-1">{e.held ? <StatusBadge tone="warning" label="Held: does not run" /> : e.heldBy.length ? <span>Shortened: {e.heldBy.join('; ')}</span> : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </ScrollRegion>
        )}
        {data.more && <p>More windows than are shown: choose fewer days.</p>}
        {data.blackouts.length > 0 && <p>Blackouts in this period: {data.blackouts.map((b) => `${b.name} (${new Date(b.startsAt).toLocaleString()} to ${new Date(b.endsAt).toLocaleString()})`).join('; ')}.</p>}
      </CardContent>
    </Card>
  );
}

interface PhaseView { phase: Phase; label: string; window: string; action: string; dispatchable: boolean; none: string | null; next: { start: string; end: string; startLocal: string; endLocal: string; openNow: boolean; heldBy: string[]; skipped: number; plannedAt: string | null; onlyIfRequired: boolean } | null }
interface DeviceView {
  linux: boolean; policy: { id: string; name: string; revision: number; unreadable: boolean } | null; excluded: boolean; why: string;
  candidates: { targetKind: string; target: string; mode: string; policy: string | null; priority: number | null; won: boolean; why: string }[];
  zone: { tz: string; source: string; ignored: string[] } | null; zoneWhy: string | null;
  phases: PhaseView[]; excludedWeekdays: string[]; bandwidth: { kbps: number | null; words: string };
  deadline: { days: number; state: string; due: string | null; words: string } | null;
  recent: { phase: string; windowStart: string; plannedAt: string; status: string; attempt: number; catchUp: boolean; code: string | null; message: string | null }[];
}

/** One Linux device's effective maintenance policy and its next runs, in its own zone. */
export function LinuxDeviceSchedule({ endpointId }: { endpointId: string }) {
  const { data, isError } = useQuery<DeviceView>({ queryKey: ['linux-maintenance', 'device', endpointId], queryFn: () => linuxMaintenanceApi.device(endpointId).then((r) => r.data.data), retry: false });
  if (isError) return <p className="text-sm text-muted-foreground">This device&apos;s maintenance schedule could not be read.</p>;
  if (!data) return <p className="text-sm text-muted-foreground">Loading…</p>;
  if (!data.linux) return null;
  return (
    <Card data-testid="linux-schedule">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><Clock className="h-4 w-4" />Maintenance schedule</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-xs">
        <div className="flex flex-wrap items-center gap-2">
          {data.policy ? <StatusBadge tone="info" label={`Policy: ${data.policy.name}`} /> : <StatusBadge tone={data.excluded ? 'neutral' : 'unknown'} label={data.excluded ? 'Excluded' : 'No policy'} />}
          {data.zone && <span>Times in <span className="font-mono">{data.zone.tz}</span> (from the {data.zone.source})</span>}
        </div>
        <p>{data.why}</p>
        {data.zoneWhy && <p className="text-status-critical">{data.zoneWhy}</p>}
        {data.zone?.ignored.map((x) => <p key={x}>Ignored: {x}.</p>)}
        {data.candidates.length > 0 && (
          <details>
            <summary className="cursor-pointer">Which assignment won and why ({data.candidates.length})</summary>
            <ul className="mt-1 list-disc pl-5">
              {data.candidates.map((c, i) => <li key={i}>{KIND_LABEL[c.targetKind] ?? c.targetKind} {c.target}: {c.mode === 'exclude' ? 'excluded' : c.policy ?? 'a policy'}{c.priority ? ` (priority ${c.priority})` : ''}. {c.won ? 'Wins. ' : ''}{c.why}</li>)}
            </ul>
          </details>
        )}
        <ul className="space-y-1" data-testid="linux-schedule-next">
          {data.phases.map((p) => (
            <li key={p.phase} className="rounded-md border p-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-medium">{p.label}</span>
                {p.next?.openNow && <StatusBadge tone="info" label="Window open now" />}
                {p.next && !p.dispatchable && <StatusBadge tone="unknown" label="Not run by this release" />}
              </div>
              <p>{p.window}</p>
              {p.next ? (
                <p>Next: {p.next.startLocal} to {p.next.endLocal}{p.next.onlyIfRequired ? ', only if the device reports a restart is required (never on unknown)' : ''}.{p.next.plannedAt ? ` Planned start ${new Date(p.next.plannedAt).toLocaleString()}.` : ''}{p.next.heldBy.length ? ` Held: ${p.next.heldBy.join('; ')}.` : ''}{p.next.skipped ? ` ${p.next.skipped} window(s) before it are held entirely.` : ''}</p>
              ) : <p>None scheduled. {p.none}</p>}
              {p.next && !p.dispatchable && <p className="text-muted-foreground">{p.action} is not in this release: when this window opens, nothing is sent and the device records why.</p>}
            </li>
          ))}
        </ul>
        {data.excludedWeekdays.length > 0 && <p>No install or reboot on {data.excludedWeekdays.map((d) => WEEKDAY_NAME[d as keyof typeof WEEKDAY_NAME]).join(', ')}.</p>}
        {data.policy && <p>Bandwidth: {data.bandwidth.words}</p>}
        {data.deadline && <p data-testid="linux-schedule-deadline">Deadline ({data.deadline.days} days): {data.deadline.words}{data.deadline.due ? ` Due ${new Date(data.deadline.due).toLocaleString()}.` : ''}</p>}
        {data.recent.length > 0 && (
          <details>
            <summary className="cursor-pointer">Recent windows ({data.recent.length})</summary>
            <ul className="mt-1 space-y-1">
              {data.recent.map((r, i) => {
                const st = RUN_STATUS[r.status] ?? { tone: 'unknown' as const, label: 'Not known' };
                return <li key={i} className="flex flex-wrap items-center gap-2"><span>{PHASE_LABEL[r.phase as Phase] ?? r.phase}, {new Date(r.windowStart).toLocaleString()}</span><StatusBadge tone={st.tone} label={st.label} />{r.catchUp && <span>(on return)</span>}{r.message && <span>{r.message}</span>}</li>;
              })}
            </ul>
          </details>
        )}
      </CardContent>
    </Card>
  );
}
