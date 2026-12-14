'use client';

import { useState } from 'react';
import Link from 'next/link';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { patchingApi, type PatchPolicySettingInput } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { useToast } from '@/hooks/use-toast';
import { CalendarClock, Loader2 } from 'lucide-react';
import { describeOccurrence } from '@/lib/tasks';
import { describeWindow, type PolicyWindowInput } from '@/lib/patching';

/**
 * One computer's Patch policy setting (0.50), on its Patches tab and in the
 * business's policy view: Inherit (the company-wide policy), Exclude (no
 * automatic patching) or Use policy X (an assignable policy of the same
 * business). A change applies by revision of the policies involved, under
 * their bounds; Exclude also stops the sweep from planning the computer at
 * once. Saving needs Edit computers and a fresh sign-in.
 */

export interface EffectivePolicy {
  setting: { mode: 'inherit' | 'exclude' | 'policy'; seriesId: string | null; seriesName: string | null };
  effective: { state: 'covered' | 'pending' | 'left_out' | 'excluded' | 'none'; why: string; policy: { id: string; name: string; revision: number | null; ring: number } | null; series: { id: string; name: string; scope: string } | null;
    /** 0.52: the covering policy's window (0.53: weekly or monthly), and when it next opens. */
    window?: PolicyWindowInput | null; nextWindow?: { start: string; end: string } | null };
  choices: { id: string; name: string }[];
  /** 0.54: what the policy patching this computer will do about a restart, in words. */
  restart?: { words: string; text: string; rule: string | null; ignoreRemoteSession: boolean; nextRestartWindow: { start: string; end: string } | null } | null;
  companyWide: { id: string; name: string } | null;
  mayEdit: boolean;
}

export const EFFECTIVE_LABEL: Record<EffectivePolicy['effective']['state'], { label: string; variant: 'success' | 'warning' | 'outline' | 'secondary' | 'destructive' }> = {
  covered: { label: 'Patched automatically', variant: 'success' },
  pending: { label: 'Pending a revision', variant: 'warning' },
  left_out: { label: 'Left out', variant: 'destructive' },
  excluded: { label: 'Excluded', variant: 'outline' },
  none: { label: 'No automatic patching', variant: 'outline' },
};

const selectClass = 'h-9 rounded-md border border-input bg-background px-2 text-sm';
const encode = (s: EffectivePolicy['setting']) => (s.mode === 'policy' ? `policy:${s.seriesId}` : s.mode);
const decode = (v: string): PatchPolicySettingInput => (v.startsWith('policy:') ? { mode: 'policy', seriesId: v.slice(7) } : { mode: v as 'inherit' | 'exclude' });

function apiMessage(e: unknown, fallback: string) {
  return (e as { response?: { data?: { message?: string | string[] } } })?.response?.data?.message?.toString() ?? fallback;
}

export function PatchPolicySetting({ endpointId }: { endpointId: string }) {
  const { toast } = useToast();
  const qc = useQueryClient();
  const { data: p } = useQuery({
    queryKey: ['endpoint-patch-policy', endpointId],
    queryFn: () => patchingApi.endpointPolicy(endpointId).then((r) => r.data.data as EffectivePolicy),
  });
  // Each answer from the server resets the choice to what it holds; adjusted
  // during render rather than in an effect (0.198.2).
  const [value, setValue] = useState('');
  const [seenP, setSeenP] = useState<EffectivePolicy | undefined>(undefined);
  if (seenP !== p) {
    setSeenP(p);
    if (p) setValue(encode(p.setting));
  }
  const save = useMutation({
    mutationFn: () => patchingApi.setEndpointPolicy(endpointId, decode(value)),
    onSuccess: () => { qc.invalidateQueries({ queryKey: ['endpoint-patch-policy', endpointId] }); qc.invalidateQueries({ queryKey: ['patch-series'] }); toast({ title: 'Patch policy saved', description: 'It applies by revision of the policies involved; this card shows where that stands.' }); },
    onError: (e) => toast({ title: 'Not saved', description: apiMessage(e, 'The setting was refused.'), variant: 'destructive' }),
  });
  if (!p) return null;
  const st = EFFECTIVE_LABEL[p.effective.state];
  return (
    <Card data-testid="patch-policy-setting">
      <CardHeader className="pb-3"><CardTitle className="text-sm flex items-center gap-2"><CalendarClock className="h-4 w-4" />Patch policy</CardTitle></CardHeader>
      <CardContent className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-2"><Badge variant={st.variant}>{st.label}</Badge><span className="text-xs">{p.effective.why}</span></div>
        {p.effective.policy && <p className="text-xs"><Link className="underline" href={`/patching/policies/${p.effective.policy.id}`}>Open the policy</Link></p>}
        {p.effective.window && (
          <p className="text-xs" data-testid="policy-next-window">
            {p.effective.nextWindow ? <>Next install window: <strong>{describeOccurrence(p.effective.nextWindow, p.effective.window.timezone)}</strong></> : <span className="text-muted-foreground">No install window coming up for this device.</span>}
            <span className="block text-muted-foreground">Window: {describeWindow(p.effective.window)}</span>
          </p>
        )}
        {p.restart && (
          <p className="text-xs" data-testid="policy-restart-plan">
            {p.restart.text}
            {p.restart.ignoreRemoteSession && <span className="block text-muted-foreground">This policy restarts even if a technician is connected through RustDesk.</span>}
            <span className="block text-muted-foreground">A signed-in user does not stop the restart. They see the 15-minute warning, and unsaved work is lost.</span>
          </p>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <select aria-label="Patch policy" className={`${selectClass} max-w-full min-w-0`} value={value} disabled={!p.mayEdit} onChange={(e) => setValue(e.target.value)}>
            <option value="inherit">Inherit{p.companyWide ? ` — the company-wide policy "${p.companyWide.name}"` : ' (this customer has no company-wide policy)'}</option>
            <option value="exclude">Exclude — no automatic patching</option>
            {p.choices.map((c) => <option key={c.id} value={`policy:${c.id}`}>Use policy &quot;{c.name}&quot;</option>)}
            {p.setting.mode === 'policy' && !p.choices.some((c) => c.id === p.setting.seriesId) && <option value={encode(p.setting)}>Use policy &quot;{p.setting.seriesName ?? 'retired'}&quot; (retired)</option>}
          </select>
          <Button size="sm" disabled={!p.mayEdit || save.isPending || value === encode(p.setting)} onClick={() => save.mutate()}>{save.isPending && <Loader2 className="h-3.5 w-3.5 mr-1 animate-spin" />}Save</Button>
        </div>
        <p className="text-xs text-muted-foreground">
          The device&apos;s own setting comes first, then the customer&apos;s company-wide policy. A device is in one policy at a time. A change reaches the signed policy by revision — after it has held a few minutes, at most once an hour per customer, and never in the middle of a deployment — and, in signed mode, after two approvals. Exclude stops automatic patching at once.
          {!p.mayEdit && ' Changing it needs Edit devices.'} <Link className="underline" href="/docs/staged-patching">Staged patching</Link>
        </p>
      </CardContent>
    </Card>
  );
}
