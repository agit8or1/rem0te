'use client';

import * as React from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Loader2 } from 'lucide-react';
import { businessesApi } from '@/lib/api-client';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { ScrollRegion } from '@/components/common/scroll-region';
import { StatusBadge } from '@/components/common/status-badge';
import { useToast } from '@/hooks/use-toast';
import { useAsks } from '@/lib/confirm-policy';

interface Policy {
  enabled: boolean; accountName: string; createIfMissing: boolean; passwordLength: number; charset: 'alnum' | 'alnum_symbols';
  rotationDays: number; rotateAfterReveal: boolean; revealRotationHours: number;
}
interface PolicyRead { policy: Policy; set: boolean; revision: number; updatedAt: string | null; may: { edit: boolean; reason: string | null }; unproven: string; escrowKeyList?: { schema: string; keys: { kid: string; x25519: string }[] } | null }

const LENGTHS = [16, 20, 24, 32];
const DAYS = [7, 14, 30, 60, 90];
const HOURS = [1, 4, 8, 24, 72];

/**
 * 0.268 (§271, sec.local-admin-passwords): a customer's local administrator
 * password policy, on the customer's own page. Off by default. The account,
 * length, character set, interval and the rotation after a reveal are
 * closed values the device's signed plan carries; each rotation, scheduled
 * or asked for, waits for two approvers. Who may change it (a Business Owner
 * or Platform Admin) and whether a confirmation is asked are the server's
 * decisions. Drawn only when the server answers the read.
 */
export function LocalAdminPolicyCard({ businessId }: { businessId: string }) {
  const qc = useQueryClient();
  const { toast } = useToast();
  const asks = useAsks('localadmin.manage');
  const { data, isError } = useQuery<PolicyRead>({
    queryKey: ['local-admin-policy', businessId],
    queryFn: () => businessesApi.localAdminPolicy(businessId).then((r) => r.data?.data),
    retry: false,
  });
  const [draft, setDraft] = React.useState<Policy | null>(null);
  const save = useMutation({
    mutationFn: (p: Policy) => businessesApi.setLocalAdminPolicy(businessId, { ...p }),
    onSuccess: () => {
      setDraft(null);
      qc.invalidateQueries({ queryKey: ['local-admin-policy', businessId] });
      qc.invalidateQueries({ queryKey: ['endpoint-local-admin'] });
      toast({ title: 'Saved', description: 'The local administrator password policy is changed. Rotations still need two approvers each.' });
    },
    onError: (e) => toast({ title: 'Not saved', description: (e as { response?: { data?: { message?: string } } })?.response?.data?.message ?? 'The request failed.', variant: 'destructive' }),
  });
  if (isError || !data) return null;
  const p = draft ?? data.policy;
  const edit = data.may.edit;
  const set = <K extends keyof Policy>(k: K, v: Policy[K]) => setDraft({ ...p, [k]: v });
  const id = (s: string) => `local-admin-${s}-${businessId}`;
  return (
    <Card data-testid="local-admin-policy-card">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-sm"><KeyRound className="h-4 w-4" aria-hidden="true" /> Local administrator passwords</CardTitle>
      </CardHeader>
      <CardContent className="space-y-3 text-sm">
        <div className="flex flex-wrap items-center gap-2">
          <StatusBadge tone={data.policy.enabled ? 'success' : 'neutral'} label={data.policy.enabled ? 'On' : 'Off'} />
          <span className="text-muted-foreground">
            A unique password for one managed local administrator account on each Windows device, drawn on the device and escrowed here
            encrypted. Off by default. Devices where Windows LAPS or legacy LAPS manages the password are left to it. Every rotation is an
            approved action two approvers sign; nothing is rotated outside approval.
          </span>
        </div>
        <fieldset className="grid gap-3 md:grid-cols-2" disabled={!edit || save.isPending}>
          <legend className="sr-only">Policy</legend>
          <label className="flex min-h-6 items-center gap-2 md:col-span-2">
            <input type="checkbox" checked={p.enabled} onChange={(e) => set('enabled', e.target.checked)} data-testid="local-admin-policy-enabled" />
            Manage the local administrator password on this customer&apos;s Windows devices
          </label>
          <div className="space-y-1">
            <Label htmlFor={id('account')}>Managed account</Label>
            <Input id={id('account')} value={p.accountName} maxLength={20} onChange={(e) => set('accountName', e.target.value)} data-testid="local-admin-policy-account" />
          </div>
          <label className="flex min-h-6 items-center gap-2">
            <input type="checkbox" checked={p.createIfMissing} onChange={(e) => set('createIfMissing', e.target.checked)} data-testid="local-admin-policy-create" />
            Create it as a local administrator where it is missing
          </label>
          <div className="space-y-1">
            <Label htmlFor={id('length')}>Password length</Label>
            <select id={id('length')} className="w-full rounded-md border bg-background p-2 text-sm" value={p.passwordLength} onChange={(e) => set('passwordLength', Number(e.target.value))}>
              {LENGTHS.map((n) => <option key={n} value={n}>{n} characters</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor={id('charset')}>Characters</Label>
            <select id={id('charset')} className="w-full rounded-md border bg-background p-2 text-sm" value={p.charset} onChange={(e) => set('charset', e.target.value as Policy['charset'])}>
              <option value="alnum_symbols">Letters, digits and symbols</option>
              <option value="alnum">Letters and digits</option>
            </select>
          </div>
          <div className="space-y-1">
            <Label htmlFor={id('days')}>Rotate every</Label>
            <select id={id('days')} className="w-full rounded-md border bg-background p-2 text-sm" value={p.rotationDays} onChange={(e) => set('rotationDays', Number(e.target.value))} data-testid="local-admin-policy-days">
              {DAYS.map((n) => <option key={n} value={n}>{n} days</option>)}
            </select>
          </div>
          <div className="space-y-1">
            <label className="flex min-h-6 items-center gap-2">
              <input type="checkbox" checked={p.rotateAfterReveal} onChange={(e) => set('rotateAfterReveal', e.target.checked)} data-testid="local-admin-policy-after-reveal" />
              Rotate after each reveal
            </label>
            <Label htmlFor={id('hours')}>Request that rotation after</Label>
            <select id={id('hours')} className="w-full rounded-md border bg-background p-2 text-sm" value={p.revealRotationHours} disabled={!p.rotateAfterReveal} onChange={(e) => set('revealRotationHours', Number(e.target.value))}>
              {HOURS.map((n) => <option key={n} value={n}>{n} hour{n === 1 ? '' : 's'}</option>)}
            </select>
          </div>
        </fieldset>
        {edit && (
          <div className="flex flex-wrap items-center gap-2">
            <Button size="sm" disabled={!draft || save.isPending} onClick={() => draft && save.mutate(draft)} data-testid="local-admin-policy-save">
              {save.isPending && <Loader2 className="mr-1.5 h-3.5 w-3.5 animate-spin" aria-hidden="true" />}Save
            </Button>
            {draft && <Button size="sm" variant="outline" onClick={() => setDraft(null)}>Discard</Button>}
            {asks && <span className="text-xs text-muted-foreground">Saving asks you to confirm it is you.</span>}
          </div>
        )}
        {!edit && data.may.reason && <p className="text-xs text-muted-foreground">{data.may.reason}</p>}
        <p className="text-xs text-muted-foreground">
          Only devices with a confirmed escrowed password are rotated on the schedule; the first rotation of each device is asked for on its
          Security tab. Revealing a password needs the Reveal local administrator passwords permission and a reason, and is audited. The
          passwords are never exported, reported, synced to another application or included in a server backup. {data.unproven}
        </p>
        {data.escrowKeyList && (
          <details className="text-xs" data-testid="local-admin-escrow-key-list">
            <summary className="cursor-pointer text-muted-foreground">Escrow key list for the signed release (Platform Admins)</summary>
            <p className="mt-1 text-muted-foreground">
              Save this as a file and publish it with <code>sudo rem0te-signed-publish --escrow-keys FILE</code>. Once it is published, devices
              refuse a rotation that names any other escrow key; until then they use the key the signed plan names.
            </p>
            <ScrollRegion label="Escrow key list" className="mt-1 overflow-x-auto rounded bg-muted p-2">
              <pre className="font-mono text-xs">{JSON.stringify(data.escrowKeyList, null, 2)}</pre>
            </ScrollRegion>
          </details>
        )}
      </CardContent>
    </Card>
  );
}
