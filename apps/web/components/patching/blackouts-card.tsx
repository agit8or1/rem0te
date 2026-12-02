'use client';

/**
 * Blackout windows (0.117, §111): date ranges in which this customer's
 * updates, software deployment rings and scheduled plans (patch policies,
 * automation schedules, restart windows) wait. The portal holds them; the
 * approval signer and the agent do not know about blackouts, so a plan
 * already delivered runs as signed. A person's own request on the Actions
 * tab is not held.
 *
 * Setting one never asks to confirm it is you. Ending one early does when
 * the policy says so (patching.blackout), because what it held then goes
 * ahead. A blackout is never edited: end it and set another.
 */

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { blackoutsApi } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useAsks, reauthSuffix } from '@/lib/confirm-policy';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { CalendarOff, Loader2 } from 'lucide-react';

type State = 'scheduled' | 'in_force' | 'over' | 'ended';
interface Blackout { id: string; scope: 'customer' | 'all'; customerId: string | null; name: string; startsAt: string; endsAt: string; createdAt: string; endedAt: string | null; state: State }
interface View { blackouts: Blackout[]; active: Blackout | null; canEdit: boolean; canEditAll: boolean; refusal: string | null }

const STATE: Record<State, { tone: Tone; label: string }> = {
  in_force: { tone: 'warning', label: 'In force' },
  scheduled: { tone: 'info', label: 'Scheduled' },
  over: { tone: 'neutral', label: 'Over' },
  ended: { tone: 'neutral', label: 'Ended early' },
};

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}
/** A datetime-local value (the browser's own time zone) as ISO 8601, or null. */
function toIso(local: string): string | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(local)) return null;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

export function BlackoutsCard({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const asks = useAsks('patching.blackout');
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState('');
  const [startsAt, setStartsAt] = useState('');
  const [endsAt, setEndsAt] = useState('');
  const [everyone, setEveryone] = useState(false);
  const { data, isError } = useQuery<View>({
    queryKey: ['patch-blackouts', businessId],
    queryFn: () => blackoutsApi.list(businessId).then((r) => r.data.data),
    retry: false, refetchInterval: 60_000,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['patch-blackouts'] });
  const create = useMutation({
    mutationFn: () => blackoutsApi.create({ businessId: everyone ? null : businessId, name: name.trim(), startsAt: toIso(startsAt)!, endsAt: toIso(endsAt)! }),
    onSuccess: () => { setAdding(false); setName(''); setStartsAt(''); setEndsAt(''); setEveryone(false); refresh(); toast({ title: 'Blackout set', description: 'Updates, deployments and scheduled plans wait while it is in force.' }); },
    onError: (e) => toast({ title: 'Not set', description: apiMessage(e, 'The blackout was refused.'), variant: 'destructive' }),
  });
  const end = useMutation({
    mutationFn: (id: string) => blackoutsApi.end(id),
    onSuccess: () => { refresh(); toast({ title: 'Blackout ended', description: 'What it held goes ahead at the next check.' }); },
    onError: (e) => toast({ title: 'Not ended', description: apiMessage(e, 'The blackout could not be ended.'), variant: 'destructive' }),
  });
  if (isError || !data) return null;
  const open = data.blackouts.filter((b) => b.state === 'scheduled' || b.state === 'in_force');
  const past = data.blackouts.filter((b) => b.state === 'over' || b.state === 'ended').slice(0, 5);
  const mayEnd = (b: Blackout) => (b.scope === 'all' ? data.canEditAll : data.canEdit);
  const valid = name.trim().length > 0 && !!toIso(startsAt) && !!toIso(endsAt);
  const row = (b: Blackout) => (
    <li key={b.id} className="flex flex-wrap items-center gap-2 rounded-md border p-2 text-xs" data-testid="blackout-row" data-state={b.state}>
      <StatusBadge tone={STATE[b.state].tone} label={STATE[b.state].label} />
      <span className="font-medium">{b.name}</span>
      {b.scope === 'all' && <span className="text-muted-foreground">(every customer)</span>}
      <span className="text-muted-foreground">{formatDate(b.startsAt)} – {formatDate(b.endsAt)}</span>
      {b.endedAt && <span className="text-muted-foreground">ended {formatDate(b.endedAt)}</span>}
      {(b.state === 'scheduled' || b.state === 'in_force') && mayEnd(b) && (
        <Button size="sm" variant="outline" className="ml-auto h-7 text-xs" disabled={end.isPending} data-testid="blackout-end"
          onClick={async () => {
            const ok = await confirmAsk({
              title: b.state === 'in_force' ? `End “${b.name}” now?` : `Cancel “${b.name}”?`,
              description: 'The updates, restarts and deployments it holds go ahead at the next check. Plans whose window closed while it held them do not come back; ask for them again.',
              confirmLabel: (b.state === 'in_force' ? 'End it' : 'Cancel it') + reauthSuffix(asks), destructive: true,
            });
            if (ok) end.mutate(b.id);
          }}>
          {b.state === 'in_force' ? 'End now' : 'Cancel'}
        </Button>
      )}
    </li>
  );
  return (
    <Card className="mb-4" data-testid="patch-blackouts">
      <CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm"><CalendarOff className="h-4 w-4" />Blackout windows</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        {data.active
          ? <p className="text-xs" data-testid="blackout-active"><strong>In force: {data.active.name}</strong>, until {formatDate(data.active.endsAt)}. Update installs, software deployment rings, patch policies, automation schedules and restart windows wait. A request for a single action on the Actions tab is not held.</p>
          : <p className="text-xs text-muted-foreground">During a blackout the portal asks for and hands over no update install, software deployment ring, or plan under a patch policy, automation schedule or restart window for this customer. A plan already handed to a device runs as signed.</p>}
        {open.length > 0 && <ul className="space-y-1.5">{open.map(row)}</ul>}
        {past.length > 0 && (
          <details className="text-xs">
            <summary className="cursor-pointer text-muted-foreground">Recent blackouts ({past.length})</summary>
            <ul className="mt-2 space-y-1.5">{past.map(row)}</ul>
          </details>
        )}
        {!data.canEdit && data.refusal && <p className="text-xs text-muted-foreground">{data.refusal}</p>}
        {data.canEdit && !adding && <Button size="sm" variant="outline" onClick={() => setAdding(true)} data-testid="blackout-add">Set a blackout</Button>}
        {data.canEdit && adding && (
          <form className="grid gap-3 rounded-md border p-3 sm:grid-cols-3" onSubmit={(e) => { e.preventDefault(); if (valid) create.mutate(); }} data-testid="blackout-form">
            <div className="space-y-1 sm:col-span-3">
              <Label htmlFor="blackout-name" className="text-xs">Name</Label>
              <Input id="blackout-name" maxLength={120} value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Year-end close" />
            </div>
            <div className="space-y-1">
              <Label htmlFor="blackout-start" className="text-xs">Starts</Label>
              <Input id="blackout-start" type="datetime-local" value={startsAt} onChange={(e) => setStartsAt(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="blackout-end" className="text-xs">Ends</Label>
              <Input id="blackout-end" type="datetime-local" value={endsAt} onChange={(e) => setEndsAt(e.target.value)} />
            </div>
            <p className="self-end text-xs text-muted-foreground">Times are in this browser&apos;s time zone. At most 31 days.</p>
            {data.canEditAll && (
              <label className="flex items-center gap-2 text-xs sm:col-span-3">
                <input type="checkbox" checked={everyone} onChange={(e) => setEveryone(e.target.checked)} data-testid="blackout-everyone" />
                Every customer, not only this one
              </label>
            )}
            <div className="flex gap-2 sm:col-span-3">
              <Button type="submit" size="sm" disabled={!valid || create.isPending}>{create.isPending && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}Set blackout</Button>
              <Button type="button" size="sm" variant="ghost" onClick={() => setAdding(false)}>Cancel</Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}
