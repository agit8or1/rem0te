'use client';

/**
 * Monitoring profiles (0.109, UX P1-14; directive §20).
 *
 * Choosing a profile and a target shows nothing until *Preview*, which asks
 * the server what it would add and what is already there (a read). Only
 * *Add* writes, after a confirmation that names the count, and the server
 * adds exactly the monitors that preview listed or refuses (PROFILE_CHANGED).
 * A monitor already at the scope is never changed. *Undo* removes the
 * monitors this added, one ordinary audited delete each, after its own
 * confirmation. No profile runs anything on a device or grants anything.
 */

import { useState } from 'react';
import { useMutation } from '@tanstack/react-query';
import { LayoutTemplate, Undo2 } from 'lucide-react';
import { monitoringApi, type MonitorProfileId, type MonitorProfileView, type ProfilePreview, type ProfileTarget } from '@/lib/api-client';
import { useConfirm } from '@/components/providers/confirm-provider';
import { apiError } from '@/components/security-controls/shared';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';

type Group = { id: string; name: string; legacy?: boolean };

export function ProfilesCard({ businessId, profiles, groups, mayGlobal, paramsText, ok, fail, onChanged }: {
  businessId: string | null;
  profiles: readonly MonitorProfileView[];
  groups: readonly Group[];
  mayGlobal: boolean;
  paramsText: (p: Record<string, unknown>) => string;
  ok: (t: string) => void;
  fail: (e: unknown) => void;
  onChanged: () => void;
}) {
  const confirmAsk = useConfirm();
  const [profile, setProfile] = useState<MonitorProfileId | ''>('');
  const [groupId, setGroupId] = useState('');
  const [priority, setPriority] = useState('');
  const [preview, setPreview] = useState<ProfilePreview | null>(null);
  const [applied, setApplied] = useState<{ label: string; ids: string[] } | null>(null);
  const p = profiles.find((x) => x.id === profile) ?? null;
  const group = groups.find((g) => g.id === groupId) ?? null;
  const reset = () => setPreview(null);

  const target = (): ProfileTarget | null => {
    if (!profile) return null;
    if (groupId && businessId) return { profile, scope: 'group', businessId, groupId, priority: priority === '' ? undefined : Number(priority) };
    return businessId ? { profile, scope: 'business', businessId } : { profile, scope: 'global' };
  };
  const whereText = group ? `to the device group ${group.name} (priority ${priority || '—'})` : businessId ? 'to this customer' : 'globally, for every customer';

  const look = useMutation({
    mutationFn: (t: ProfileTarget) => monitoringApi.previewProfile(t).then((r) => r.data.data),
    onSuccess: setPreview, onError: (e) => { setPreview(null); fail(e); },
  });
  const add = useMutation({
    mutationFn: (v: { t: ProfileTarget; keys: string[] }) => monitoringApi.addProfile({ ...v.t, confirm: v.keys }).then((r) => r.data.data),
    onSuccess: (r) => {
      setApplied({ label: p?.label ?? r.profile, ids: r.added.map((x) => x.id) });
      setPreview(null);
      ok(r.added.length ? `Added ${r.added.length} monitor${r.added.length === 1 ? '' : 's'} from ${p?.label ?? 'the profile'}${r.kept.length ? `; ${r.kept.length} already here kept as they are` : ''}.` : 'Nothing to add: every monitor in that profile is here already.');
      onChanged();
    },
    onError: (e) => {
      if (apiError(e).code === 'PROFILE_CHANGED') { const t = target(); if (t) look.mutate(t); }
      fail(e);
    },
  });
  const undo = useMutation({
    mutationFn: async (ids: string[]) => {
      let removed = 0, gone = 0;
      for (const id of ids) {
        try { await monitoringApi.deleteRule(id); removed++; } catch (e) { if ((e as { response?: { status?: number } }).response?.status === 404) gone++; else throw e; }
      }
      return { removed, gone };
    },
    onSuccess: (r) => { setApplied(null); ok(`Removed ${r.removed} monitor${r.removed === 1 ? '' : 's'}${r.gone ? `; ${r.gone} had already been removed` : ''}.`); onChanged(); },
    onError: (e) => { fail(e); onChanged(); },
  });

  const confirmAdd = async () => {
    const t = target();
    if (!t || !preview || !p) return;
    const n = preview.add.length;
    const yes = await confirmAsk({
      title: `Add ${n} monitor${n === 1 ? '' : 's'} from ${p.label}?`,
      description: `They are added ${whereText}.${preview.keep.length ? ` The ${preview.keep.length} with a key already here are kept exactly as they are.` : ''} Monitors only read what the agent already reports: nothing runs on a device and no one gains access. You can undo this from this card, or remove any monitor below.`,
      confirmLabel: `Add ${n} monitor${n === 1 ? '' : 's'}`,
    });
    if (yes) add.mutate({ t, keys: preview.keys });
  };
  const confirmUndo = async () => {
    if (!applied) return;
    const n = applied.ids.length;
    const yes = await confirmAsk({
      title: `Remove the ${n} monitor${n === 1 ? '' : 's'} ${applied.label} added?`,
      description: 'Each one is removed as if you removed it below, including any change made to it since. Monitors that were already here before are not touched. Open alerts they raised stay in the alert history.',
      confirmLabel: 'Remove them', destructive: true,
    });
    if (yes) undo.mutate(applied.ids);
  };

  const scopeOk = businessId ? true : mayGlobal;
  return (
    <details className="rounded-md border p-3" data-testid="mon-profiles">
      <summary className="cursor-pointer font-medium"><LayoutTemplate className="mr-1 inline h-4 w-4" aria-hidden />Monitoring profiles</summary>
      <div className="mt-2 space-y-3">
        <p className="text-xs text-muted-foreground">Starting sets for workstations, servers and critical infrastructure. Preview one first: it lists what would be added and what is already here, and a monitor already here is never changed. Every monitor it adds is an ordinary one you can edit or remove below.</p>
        <div className="flex flex-wrap gap-3" role="radiogroup" aria-label="Monitoring profile">
          {profiles.map((x) => (
            <label key={x.id} className="flex items-center gap-1.5 text-sm">
              <input type="radio" name="mon-profile" value={x.id} checked={profile === x.id} onChange={() => { setProfile(x.id); reset(); }} data-testid={`mon-profile-${x.id}`} />
              {x.label}
            </label>
          ))}
        </div>
        {p && (
          <div className="space-y-1 text-xs">
            <p>{p.forWhat}</p>
            <p className="text-muted-foreground">Where: {p.where}</p>
          </div>
        )}
        {p && businessId && groups.length > 0 && (
          <div className="grid gap-2 md:grid-cols-3">
            <div className="space-y-1">
              <Label htmlFor="mon-profile-target">Add to</Label>
              <select id="mon-profile-target" className="w-full rounded-md border bg-background p-2 text-sm" value={groupId} onChange={(e) => { setGroupId(e.target.value); reset(); }} data-testid="mon-profile-target">
                <option value="">The whole customer</option>
                {groups.filter((g) => !g.legacy).map((g) => <option key={g.id} value={g.id}>Group: {g.name}</option>)}
              </select>
            </div>
            {groupId && (
              <div className="space-y-1">
                <Label htmlFor="mon-profile-priority">Priority (1 first)</Label>
                <Input id="mon-profile-priority" type="number" min={1} max={999} value={priority} placeholder="e.g. 10" onChange={(e) => { setPriority(e.target.value); reset(); }} data-testid="mon-profile-priority" />
              </div>
            )}
          </div>
        )}
        {p && (
          <Button size="sm" variant="outline" disabled={!scopeOk || look.isPending || (!!groupId && priority === '')} onClick={() => { const t = target(); if (t) look.mutate(t); }} data-testid="mon-profile-preview">
            Preview
          </Button>
        )}
        {preview && p && (
          <div className="space-y-3 rounded-md border p-3 text-xs" data-testid="mon-profile-plan">
            <div>
              <p className="font-medium">Would add {preview.add.length} {whereText}</p>
              {preview.add.length === 0 ? <p className="text-muted-foreground">Nothing: every monitor in this profile already has a key here.</p> : (
                <ul className="mt-1 space-y-1">
                  {preview.add.map((r) => (
                    <li key={r.key} data-add={r.key}>
                      <span className="font-medium">{r.name}</span> <code className="text-muted-foreground">{r.key}</code> <Badge variant="secondary">{r.severity.toLowerCase()}</Badge>{' '}
                      <span className="text-muted-foreground">{paramsText(r.params)}</span>
                      <p className="text-muted-foreground">{r.why}</p>
                    </li>
                  ))}
                </ul>
              )}
            </div>
            {preview.keep.length > 0 && (
              <div>
                <p className="font-medium">Already here, kept as they are ({preview.keep.length})</p>
                <ul className="mt-1 space-y-1">
                  {preview.keep.map((k) => (
                    <li key={k.key} data-keep={k.key}>
                      <code>{k.key}</code> {k.same ? <span className="text-muted-foreground">: the same as the profile.</span> : (
                        <span className="text-muted-foreground">: here {k.existing.severity.toLowerCase()}{k.existing.enabled ? '' : ', switched off'}, {paramsText(k.existing.params)}; the profile would have {k.profile.severity.toLowerCase()}, {paramsText(k.profile.params)}. Edit it below if you want the profile&apos;s value.</span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {preview.priorityTaken.length > 0 && (
              <p className="text-status-critical" data-testid="mon-profile-priority-taken">Another group in this customer already uses priority {priority} for {preview.priorityTaken.join(', ')}. Choose a different priority.</p>
            )}
            {!preview.fits && <p className="text-status-critical">There is not room for these at this scope (at most 64 monitors at one scope).</p>}
            <Button size="sm" disabled={!preview.add.length || preview.priorityTaken.length > 0 || !preview.fits || add.isPending} onClick={confirmAdd} data-testid="mon-profile-add">
              Add {preview.add.length} monitor{preview.add.length === 1 ? '' : 's'}
            </Button>
          </div>
        )}
        {applied && applied.ids.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 rounded-md border p-3 text-xs" data-testid="mon-profile-applied">
            <span>{applied.label} added {applied.ids.length} monitor{applied.ids.length === 1 ? '' : 's'}.</span>
            <Button size="sm" variant="outline" className="ml-auto" disabled={undo.isPending} onClick={confirmUndo} data-testid="mon-profile-undo"><Undo2 className="mr-1 h-4 w-4" aria-hidden />Undo</Button>
          </div>
        )}
      </div>
    </details>
  );
}
