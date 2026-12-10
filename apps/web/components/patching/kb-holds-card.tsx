'use client';

/**
 * KB holds (0.169, patch.kb-hold, §159): "do not install this update here
 * until a date", for one device, a device group, a site or the whole
 * customer, with a reason and an expiry of 1 to 90 days.
 *
 * The portal's hold, like a blackout: an update install that names a held KB
 * for a held device is refused before anything is asked of the approval
 * signer, and the patch policy sweep leaves it out. A plan already handed to
 * a device runs as signed. Setting one may ask to confirm it is you
 * (patching.kbhold); ending one early never does. A hold is never edited:
 * end it and set another.
 */

import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { kbHoldsApi, patchingApi, type KbHoldScope } from '@/lib/api-client';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { StatusBadge, type Tone } from '@/components/common/status-badge';
import { useConfirm } from '@/components/providers/confirm-provider';
import { useToast } from '@/hooks/use-toast';
import { formatDate } from '@/lib/utils';
import { HOLD_SCOPES, HOLD_SCOPE_LABEL, KB_RE } from '@/lib/patch-device-states';
import { Loader2, PauseOctagon } from 'lucide-react';

type HoldState = 'in_force' | 'expired' | 'revoked';
interface Hold {
  id: string; scope: KbHoldScope; target: string | null; kb: string; reason: string; expiresAt: string; createdAt: string;
  endedAt: string | null; endReason: string | null; state: HoldState; mayEnd: boolean; affected: number | null;
}
interface View {
  holds: Hold[]; canSetWide: boolean; refusal: string | null;
  limits: { reasonMin: number; reasonMax: number; expiryMinDays: number; expiryMaxDays: number };
  groups: { id: string; name: string }[]; sites: { id: string; name: string }[];
}
interface Affected { covered: number; devices: { id: string; hostname: string; scannedAt: string | null }[] }

const STATE: Record<HoldState, { tone: Tone; label: string }> = {
  in_force: { tone: 'warning', label: 'Holding' },
  expired: { tone: 'neutral', label: 'Expired' },
  revoked: { tone: 'neutral', label: 'Ended early' },
};
const selectClass = 'flex h-9 w-full rounded-md border border-input bg-background px-2 text-sm';

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

function AffectedList({ id }: { id: string }) {
  const { data, isError } = useQuery<Affected>({ queryKey: ['kb-hold-affected', id], queryFn: () => kbHoldsApi.affected(id).then((r) => r.data.data), retry: false });
  if (isError) return <p className="text-xs text-muted-foreground">The affected devices could not be read.</p>;
  if (!data) return <p className="text-xs text-muted-foreground">Reading…</p>;
  return (
    <div className="text-xs" data-testid="kb-hold-affected">
      <p className="text-muted-foreground">The hold covers {data.covered} device(s) you can see; {data.devices.length} of them were offered this update at their last scan.</p>
      {data.devices.length > 0 && (
        <ul className="mt-1 list-disc pl-5">
          {data.devices.slice(0, 50).map((d) => <li key={d.id}><a className="underline" href={`/endpoints/${d.id}`}>{d.hostname}</a>{d.scannedAt && <span className="text-muted-foreground"> · scanned {formatDate(d.scannedAt)}</span>}</li>)}
        </ul>
      )}
    </div>
  );
}

export function KbHoldsCard({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const confirmAsk = useConfirm();
  const [adding, setAdding] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [scope, setScope] = useState<KbHoldScope>('customer');
  const [targetId, setTargetId] = useState('');
  const [kb, setKb] = useState('');
  const [reason, setReason] = useState('');
  const [days, setDays] = useState('30');
  const { data, isError } = useQuery<View>({
    queryKey: ['kb-holds', businessId],
    queryFn: () => kbHoldsApi.list(businessId).then((r) => r.data.data),
    retry: false, refetchInterval: 60_000,
  });
  const { data: devices } = useQuery<{ id: string; hostname: string }[]>({
    queryKey: ['kb-hold-devices', businessId],
    queryFn: () => patchingApi.candidates(businessId).then((r) => (r.data.data.computers as { id: string; hostname: string }[]).map((c) => ({ id: c.id, hostname: c.hostname }))),
    enabled: adding && scope === 'endpoint', retry: false,
  });
  const refresh = () => qc.invalidateQueries({ queryKey: ['kb-holds'] });
  const create = useMutation({
    mutationFn: () => kbHoldsApi.create({ businessId, scope, targetId: scope === 'customer' ? null : targetId, kb: kb.trim().toUpperCase(), reason: reason.trim(), expiresInDays: Number(days) }),
    onSuccess: () => { setAdding(false); setKb(''); setReason(''); setTargetId(''); refresh(); toast({ title: 'KB hold set', description: 'That update is not installed on the devices it covers until the hold expires or is ended.' }); },
    onError: (e) => toast({ title: 'Not set', description: apiMessage(e, 'The hold was refused.'), variant: 'destructive' }),
  });
  const end = useMutation({
    mutationFn: (id: string) => kbHoldsApi.end(id),
    onSuccess: () => { refresh(); toast({ title: 'KB hold ended', description: 'The update may be installed again at the next deployment or policy window.' }); },
    onError: (e) => toast({ title: 'Not ended', description: apiMessage(e, 'The hold could not be ended.'), variant: 'destructive' }),
  });
  if (isError || !data) return null;
  const l = data.limits;
  const live = data.holds.filter((h) => h.state === 'in_force');
  const past = data.holds.filter((h) => h.state !== 'in_force').slice(0, 10);
  const nDays = Number(days);
  const valid = KB_RE.test(kb.trim().toUpperCase()) && reason.trim().length >= l.reasonMin && reason.trim().length <= l.reasonMax
    && Number.isInteger(nDays) && nDays >= l.expiryMinDays && nDays <= l.expiryMaxDays && (scope === 'customer' || !!targetId);
  const targets = scope === 'group' ? data.groups.map((g) => ({ id: g.id, name: g.name })) : scope === 'site' ? data.sites.map((s) => ({ id: s.id, name: s.name })) : (devices ?? []).map((d) => ({ id: d.id, name: d.hostname }));
  const row = (h: Hold) => (
    <li key={h.id} className="rounded-md border p-2 text-xs" data-testid="kb-hold-row" data-state={h.state}>
      <div className="flex flex-wrap items-center gap-2">
        <StatusBadge tone={STATE[h.state].tone} label={STATE[h.state].label} />
        <span className="font-mono font-medium">{h.kb}</span>
        <span>{HOLD_SCOPE_LABEL[h.scope]}{h.scope !== 'customer' && h.target ? `: ${h.target}` : ''}</span>
        <span className="text-muted-foreground">{h.state === 'in_force' ? `until ${formatDate(h.expiresAt)}` : h.endedAt ? `ended ${formatDate(h.endedAt)}` : `expired ${formatDate(h.expiresAt)}`}</span>
        {h.affected !== null && <span className="text-muted-foreground">{h.affected} device(s) offered it</span>}
        <span className="ml-auto flex gap-1">
          {h.state === 'in_force' && <Button size="sm" variant="ghost" className="h-7 text-xs" onClick={() => setOpen(open === h.id ? null : h.id)} aria-expanded={open === h.id}>Affected devices</Button>}
          {h.mayEnd && (
            <Button size="sm" variant="outline" className="h-7 text-xs" disabled={end.isPending} data-testid="kb-hold-end"
              onClick={async () => {
                const ok = await confirmAsk({ title: `End the hold on ${h.kb}?`, description: 'The update may then be installed on these devices by the next deployment ring or policy window. Nothing is installed by ending the hold itself.', confirmLabel: 'End the hold', destructive: true });
                if (ok) end.mutate(h.id);
              }}>End now</Button>
          )}
        </span>
      </div>
      <p className="mt-1 text-muted-foreground">Reason: {h.reason}</p>
      {open === h.id && <div className="mt-2"><AffectedList id={h.id} /></div>}
    </li>
  );
  return (
    <Card className="mb-4" data-testid="kb-holds">
      <CardHeader className="pb-3"><CardTitle className="flex items-center gap-2 text-sm"><PauseOctagon className="h-4 w-4" />KB holds</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <p className="text-xs text-muted-foreground">A held update is not installed on the devices the hold covers until it expires: an install, a deployment ring or a patch policy window that would install it there is refused or leaves it out. A plan already handed to a device runs as signed. A hold never allows anything that was not already allowed.</p>
        {live.length > 0 ? <ul className="space-y-1.5">{live.map(row)}</ul> : <p className="text-xs text-muted-foreground">No update is held for this customer.</p>}
        {past.length > 0 && (
          <details className="text-xs">
            <summary className="cursor-pointer text-muted-foreground">Recent holds ({past.length})</summary>
            <ul className="mt-2 space-y-1.5">{past.map(row)}</ul>
          </details>
        )}
        {!data.canSetWide && data.refusal && <p className="text-xs text-muted-foreground">{data.refusal}</p>}
        {!adding && <Button size="sm" variant="outline" onClick={() => setAdding(true)} data-testid="kb-hold-add">Hold an update</Button>}
        {adding && (
          <form className="grid gap-3 rounded-md border p-3 sm:grid-cols-2" onSubmit={(e) => { e.preventDefault(); if (valid) create.mutate(); }} data-testid="kb-hold-form">
            <div className="space-y-1">
              <Label htmlFor="kb-hold-kb" className="text-xs">KB number</Label>
              <Input id="kb-hold-kb" maxLength={12} value={kb} onChange={(e) => setKb(e.target.value)} placeholder="KB5034441" />
            </div>
            <div className="space-y-1">
              <Label htmlFor="kb-hold-days" className="text-xs">Expires after (days, {l.expiryMinDays}–{l.expiryMaxDays})</Label>
              <Input id="kb-hold-days" type="number" min={l.expiryMinDays} max={l.expiryMaxDays} value={days} onChange={(e) => setDays(e.target.value)} />
            </div>
            <div className="space-y-1">
              <Label htmlFor="kb-hold-scope" className="text-xs">Holds it on</Label>
              <select id="kb-hold-scope" className={selectClass} value={scope} onChange={(e) => { setScope(e.target.value as KbHoldScope); setTargetId(''); }}>
                {HOLD_SCOPES.map((s) => <option key={s} value={s}>{HOLD_SCOPE_LABEL[s]}</option>)}
              </select>
            </div>
            {scope !== 'customer' && (
              <div className="space-y-1">
                <Label htmlFor="kb-hold-target" className="text-xs">{HOLD_SCOPE_LABEL[scope]}</Label>
                <select id="kb-hold-target" className={selectClass} value={targetId} onChange={(e) => setTargetId(e.target.value)}>
                  <option value="">Choose…</option>
                  {targets.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                </select>
              </div>
            )}
            <div className="space-y-1 sm:col-span-2">
              <Label htmlFor="kb-hold-reason" className="text-xs">Reason ({l.reasonMin}–{l.reasonMax} characters)</Label>
              <Input id="kb-hold-reason" maxLength={l.reasonMax} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="e.g. breaks the line-of-business app's printing" />
            </div>
            <div className="flex gap-2 sm:col-span-2">
              <Button type="submit" size="sm" disabled={!valid || create.isPending}>{create.isPending && <Loader2 className="mr-1 h-3.5 w-3.5 animate-spin" />}Set hold</Button>
              <Button type="button" size="sm" variant="ghost" onClick={() => setAdding(false)}>Cancel</Button>
            </div>
          </form>
        )}
      </CardContent>
    </Card>
  );
}
